/**
 * @file lib/syslogs.js
 * @brief Local logs and events for troubleshooting (issue #14, v5.8.0): read the error/warning events of a
 * device (Windows event logs, Linux journal/syslog) plus, per device, admin-configured log FILE paths; store
 * them on this server; search them across the fleet, per location or per device; optionally collect on a
 * schedule; and correlate identical events across devices so a problem that hits more than one machine is
 * visible as such.
 *
 * The collection is strictly READ-ONLY (Get-WinEvent / journalctl / tail of the configured files) and bounded:
 * at most SY_MAX_EVENTS events of the last SY_MAX_AGE_DAYS days, at most SY_MAX_FILE_LINES lines per custom
 * file, messages capped on the device. Nothing is sent off-server and no event text is written to a log file
 * of this plugin (the plugin log records counts only) - the events themselves live in
 * data/<node>/syslog.json, which is what the search and the correlation read.
 *
 * Custom file paths are configured PER DEVICE by an administrator (syslog-custom.json), not in a shared
 * curated table: maximum freedom without shipping one machine's paths to every server. They are validated
 * server-side (absolute path, charset, count and line caps) and only ever used as a LiteralPath to tail.
 *
 * Transport is the shared one: Windows runcommands type 1 via obj.wgTransport, Linux type 3 via
 * obj.osLinuxTransport, sessions `invscanner-sy-<node>` on the routeAgentCommand hook, marker @@INVSYL@@.
 * A node with a syslog run in flight is skipped by every other pump and refuses every other dispatch.
 *
 * Part of the MeshCentral Inventory & Vulnerability Scanner plugin; see ../inventoryscanner.js
 * for the module list and the attach order. Every member is attached to the shared plugin
 * object, so cross-module calls go through obj.name(...) and stay replaceable at runtime.
 */

"use strict";

const fs = require('fs');
const path = require('path');

/**
 * @brief Attach this module's members to one plugin instance.
 * @param {object} obj - The plugin object created by the entry point.
 */
module.exports.attach = function (obj) {
    /** @brief marker of the one-line JSON answer of a syslog collection script. */
    obj.SY_MARKER = '@@INVSYL@@';

    /** @brief session/responseid prefix of a syslog collection command. */
    obj.SY_SESSION_PREFIX = 'invscanner-sy-';

    /** @type {number} reading four event logs or a journal is fast, tailing files is bounded. */
    obj.SY_TIMEOUT_MS = 6 * 60 * 1000;

    /** @type {Array<string>} the Windows logs this engine reads (verified to exist and to be queryable). */
    obj.SY_WIN_LOGS = ['System', 'Application', 'Setup', 'Microsoft-Windows-WindowsUpdateClient/Operational'];

    /** @type {number} caps: what one run may bring home and what the store keeps.
     *  The custom-file COUNT is a default, not a wall (v5.8.1): the maintainer asked why it was five, and the
     *  honest answer is that it bounds the device ANSWER. That answer is now bounded on its own by
     *  SY_MAX_FILE_EVENTS file-derived lines, so the count is configurable per server within
     *  SY_CUSTOM_FILES_MIN..SY_CUSTOM_FILES_MAX - 5 was never a technical limit, only an assumed one. */
    obj.SY_MAX_EVENTS = 400;
    obj.SY_MAX_AGE_DAYS = 14;
    obj.SY_MAX_CUSTOM_FILES = 12;
    obj.SY_CUSTOM_FILES_MIN = 1;
    obj.SY_CUSTOM_FILES_MAX = 50;
    obj.SY_MAX_FILE_LINES = 200;
    obj.SY_MAX_FILE_EVENTS = 600;
    obj.SY_MAX_MSG = 400;
    obj.SY_MAX_SEARCH = 500;
    obj.SY_MAX_GROUPS = 50;

    /** @type {Object<string, object>} nodeid -> live { sid, since, timer, kind }. */
    obj.syPending = {};
    /** @type {Object<string, object>} safeNodeDir -> stored { time, platform, events:[], error }. */
    obj.syInventory = {};
    /** @type {Object<string, Array<string>>} nodeid -> admin-configured log file paths for that device. */
    obj.syCustom = {};

    // ---- per-device custom log file paths (admin-editable, server-side validated) ----

    /**
     * @brief Validate a list of log file paths for one device. Absolute paths only, a charset that cannot
     * carry shell or PowerShell metacharacters, capped count and length. A bad entry is dropped, the rest
     * survive - configuring logs must not be all-or-nothing.
     * @param {Array<string>} list - Raw paths from the request.
     * @param {number} [cap] - How many to accept; default the configured per-server maximum. Loading the
     *        stored file passes SY_CUSTOM_FILES_MAX so a lowered setting does not FORGET paths, it only stops
     *        sending them (raising the setting again brings them back).
     * @returns {Array<string>} The clean list.
     */
    obj.sySanitizePaths = function (list, cap) {
        if (!Array.isArray(list)) { return []; }
        var limit = (typeof cap === 'number' && cap >= obj.SY_CUSTOM_FILES_MIN && cap <= obj.SY_CUSTOM_FILES_MAX)
            ? cap : obj.syConfig().maxCustomFiles;
        var out = [];
        for (var i = 0; i < list.length && out.length < limit; i++) {
            var p = String(list[i] || '').trim().substring(0, 300);
            if (p === '') { continue; }
            // Windows drive/UNC path or POSIX absolute path; no quotes, no shell metacharacters, no wildcard
            if (!/^[A-Za-z]:\\[^\r\n"*<>|?;`$&]+$/.test(p) && !/^\\\\[^\r\n"*<>|?;`$&]+$/.test(p) && !/^\/[^\r\n"*<>|?;`$&]+$/.test(p)) { continue; }
            if (out.indexOf(p) < 0) { out.push(p); }
        }
        return out;
    };

    obj.syLoadCustom = function () {
        obj.syCustom = {};
        try {
            if (fs.existsSync(obj.syCustomPath)) {
                var d = JSON.parse(fs.readFileSync(obj.syCustomPath, 'utf8'));
                if (d && typeof d === 'object' && !Array.isArray(d)) {
                    for (var k in d) {
                        if (!Object.prototype.hasOwnProperty.call(d, k)) { continue; }
                        var clean = obj.sySanitizePaths(d[k], obj.SY_CUSTOM_FILES_MAX);
                        if (clean.length) { obj.syCustom[k] = clean; }
                    }
                }
            }
        } catch (e) { obj.syCustom = {}; }
    };
    obj.sySaveCustom = function (cb) {
        try {
            fs.writeFileSync(obj.syCustomPath, JSON.stringify(obj.syCustom, null, 2));
            if (cb) { cb(null); }
        } catch (e) { if (cb) { cb(e); } }
    };

    // ---- generated device scripts (read-only, bounded) ----

    /**
     * @brief Read-only Windows collection: Error+Warning events of the last SY_MAX_AGE_DAYS days from the
     * four supported logs, plus the tail of every configured custom file. One statement per line.
     * @param {Array<string>} customPaths - Validated per-device log file paths.
     * @returns {string} PowerShell source.
     */
    obj.syBuildWinScript = function (customPaths) {
        var blob = obj.rbB64 ? obj.rbB64(JSON.stringify({ files: customPaths || [], max: obj.SY_MAX_EVENTS, days: obj.SY_MAX_AGE_DAYS, lines: obj.SY_MAX_FILE_LINES, fcap: obj.SY_MAX_EVENTS + obj.SY_MAX_FILE_EVENTS, msgcap: obj.SY_MAX_MSG }))
            : Buffer.from(JSON.stringify({ files: customPaths || [], max: obj.SY_MAX_EVENTS, days: obj.SY_MAX_AGE_DAYS, lines: obj.SY_MAX_FILE_LINES, fcap: obj.SY_MAX_EVENTS + obj.SY_MAX_FILE_EVENTS, msgcap: obj.SY_MAX_MSG }), 'utf8').toString('base64');
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ events = @(); error = '' }",
            "$invR = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + blob + "')) | ConvertFrom-Json",
            "$invMsg = { param($m) if ($m -eq $null) { return '' }; $v = ([string]$m -replace '[\\r\\n\\t]+', ' ').Trim(); if ($v.Length -gt $invR.msgcap) { $v = $v.Substring(0, $invR.msgcap) }; return $v }",
            // LevelDisplayName is LOCALIZED ("Warnung"/"Fehler" on a German box) - the NUMBER is not, so the
            // canonical word is derived from it and level filters/correlation work on every language.
            "$invLvl = { param($n) if ($n -eq 2) { return 'Error' }; if ($n -eq 3) { return 'Warning' }; if ($n -eq 1) { return 'Critical' }; return 'Information' }",
            "$invLogs = @('System', 'Application', 'Setup', 'Microsoft-Windows-WindowsUpdateClient/Operational')",
            "try { foreach ($invE in (Get-WinEvent -FilterHashtable @{ LogName = $invLogs; Level = 2, 3; StartTime = (Get-Date).AddDays(-[int]$invR.days) } -MaxEvents ([int]$invR.max) -ErrorAction Stop)) { $invOut.events += @{ t = $invE.TimeCreated.ToString('yyyy-MM-ddTHH:mm:ss'); src = [string]$invE.LogName; lvl = (& $invLvl ([int]$invE.Level)); id = [string]$invE.Id; prov = [string]$invE.ProviderName; msg = (& $invMsg $invE.Message) } } } catch { $invOut.error = 'event log read failed: ' + (& $invMsg $_.Exception.Message) }",
            "foreach ($invF in $invR.files) { try { foreach ($invL in (Get-Content -LiteralPath ([string]$invF) -Tail ([int]$invR.lines) -ErrorAction Stop)) { if ($invOut.events.Count -ge ([int]$invR.fcap)) { break }; $invOut.events += @{ t = ''; src = [string]$invF; lvl = ''; id = ''; prov = 'file'; msg = (& $invMsg $invL) } } } catch { $invOut.events += @{ t = ''; src = [string]$invF; lvl = 'Error'; id = ''; prov = 'file'; msg = (& $invMsg ('could not read: ' + $_.Exception.Message)) } } }",
            // v5.8.1: the payload is BASE64 of the UTF-8 JSON (obj.wgAnswerPs) - event messages carry Umlaute
            // and the agent decodes child-process stdout with the CONSOLE CODE PAGE, which mangled every
            // non-ASCII byte when the JSON travelled as plain text: on a German Windows the reported DCOM 10016
            // message lost its u-umlaut on the way (the word arrived as "f" + space + "r").
            obj.wgAnswerPs(obj.SY_MARKER, '$invOut', 6)
        ].join(String.fromCharCode(10));
    };

    /**
     * @brief Read-only Linux collection: journal warnings and worse of the last SY_MAX_AGE_DAYS days when
     * journalctl exists, otherwise the error/warning lines of /var/log/syslog and /var/log/messages, plus the
     * tail of every configured custom file. The level is derived from the line's own keyword, never invented.
     * All loops read from here-docs so they run in the CURRENT shell (a pipe into while would lose the
     * collected events in a subshell), and no temporary file is used anywhere.
     * @param {Array<string>} customPaths - Validated per-device log file paths.
     * @returns {string} POSIX shell source.
     */
    obj.syBuildLinuxScript = function (customPaths) {
        var blob = Buffer.from(JSON.stringify({ files: customPaths || [], max: obj.SY_MAX_EVENTS, days: obj.SY_MAX_AGE_DAYS, lines: obj.SY_MAX_FILE_LINES, fcap: obj.SY_MAX_EVENTS + obj.SY_MAX_FILE_EVENTS, msgcap: obj.SY_MAX_MSG }), 'utf8').toString('base64');
        return [
            'inv_rb64="' + blob + '"',
            'inv_dec=$(printf "%s" "$inv_rb64" | base64 -d 2>/dev/null)',
            'inv_max=$(printf "%s" "$inv_dec" | sed -n \'s/.*"max":\\([0-9]*\\).*/\\1/p\')',
            'inv_days=$(printf "%s" "$inv_dec" | sed -n \'s/.*"days":\\([0-9]*\\).*/\\1/p\')',
            'inv_lines=$(printf "%s" "$inv_dec" | sed -n \'s/.*"lines":\\([0-9]*\\).*/\\1/p\')',
            'inv_cap=$(printf "%s" "$inv_dec" | sed -n \'s/.*"msgcap":\\([0-9]*\\).*/\\1/p\')',
            'inv_fcap=$(printf "%s" "$inv_dec" | sed -n \'s/.*"fcap":\\([0-9]*\\).*/\\1/p\')',
            'inv_files=$(printf "%s" "$inv_dec" | sed -n \'s/.*"files":\\[\\(.*\\)\\].*/\\1/p\' | tr -d \'"\')',
            '[ -n "$inv_cap" ] || inv_cap=400',
            '[ -n "$inv_fcap" ] || inv_fcap=1000',
            'inv_ev=""; inv_cnt=0',
            'inv_q() { printf "%s" "$1" | tr -d \'\\\\"`\' | tr \'\\n\\r\\t\' \'   \' | cut -c1-$inv_cap; }',
            'inv_lvl() { case "$1" in *emerg*|*alert*|*crit*|*error*|*err*|*fail*|*FAIL*) printf Error;; *warn*|*WARN*) printf Warning;; *) printf "";; esac; }',
            'inv_add() { inv_cnt=$((inv_cnt+1)); inv_ev="$inv_ev,{\\"t\\":\\""$(inv_q "$1")"\\",\\"src\\":\\""$(inv_q "$2")"\\",\\"lvl\\":\\""$(inv_q "$3")"\\",\\"id\\":\\"\\",\\"prov\\":\\""$(inv_q "$4")"\\",\\"msg\\":\\""$(inv_q "$5")"\\"}"; }',
            'inv_j=""; inv_mode="file"',
            'if command -v journalctl >/dev/null 2>&1; then inv_j=$(journalctl -p warning -n "${inv_max:-400}" --since "${inv_days:-14} days ago" --no-pager -o short-iso 2>/dev/null); if [ -n "$inv_j" ]; then inv_mode="journal"; fi; fi',
            'if [ "$inv_mode" = "file" ]; then inv_j=""; for inv_c in /var/log/syslog /var/log/messages; do if [ -f "$inv_c" ]; then inv_j="$inv_j',
            '$(grep -Ei \'(err|warn|crit|alert|emerg|fail)\' "$inv_c" 2>/dev/null | tail -n "${inv_max:-400}" | sed "s|^|$inv_c|")"; fi; done; fi',
            'while IFS= read -r inv_l; do',
            '  [ -n "$inv_l" ] || continue',
            '  if [ "$inv_mode" = "journal" ]; then',
            '    inv_t=$(printf "%s" "$inv_l" | cut -c1-19); inv_rest=$(printf "%s" "$inv_l" | cut -c21-)',
            '    inv_unit=$(printf "%s" "$inv_rest" | awk \'{print $2}\' | sed \'s/\\[[0-9]*\\]:$//; s/:$//\')',
            '    inv_msg=$(printf "%s" "$inv_rest" | sed \'s/^[^ ]* [^ ]* [^ ]*: //\')',
            '    inv_add "$inv_t" "journal:${inv_unit:-system}" "$(inv_lvl "$inv_msg")" "journal" "$inv_msg"',
            '  else',
            '    inv_src=$(printf "%s" "$inv_l" | cut -d\'|\' -f1); inv_msg=$(printf "%s" "$inv_l" | cut -d\'|\' -f2-)',
            '    inv_add "" "$inv_src" "$(inv_lvl "$inv_msg")" "syslog" "$inv_msg"',
            '  fi',
            'done <<INVSYEOF',
            '$inv_j',
            'INVSYEOF',
            // custom files: comma-separated in the blob, iterated line by line so paths with spaces survive
            'inv_fl=$(printf "%s" "$inv_files" | tr \',\' \'\\n\')',
            'while IFS= read -r inv_f; do',
            '  [ -n "$inv_f" ] || continue',
            '  if [ -f "$inv_f" ]; then inv_ft=$(tail -n "${inv_lines:-200}" -- "$inv_f" 2>/dev/null); else inv_ft="could not read: no such file"; fi',
            '  while IFS= read -r inv_l2; do',
            '    [ -n "$inv_l2" ] || continue',
            '    [ "$inv_cnt" -lt "${inv_fcap:-1000}" ] || break',
            '    inv_add "" "$inv_f" "$(inv_lvl "$inv_l2")" "file" "$inv_l2"',
            '  done <<INVSYF2',
            '$inv_ft',
            'INVSYF2',
            'done <<INVSYF3',
            '$inv_fl',
            'INVSYF3',
            // v5.8.1: base64 of the UTF-8 JSON (obj.wgAnswerSh) - see the Windows builder for the code-page reason
            'inv_json=$(printf \'{"events":[%s],"error":""}\' "${inv_ev#,}")',
            obj.wgAnswerSh(obj.SY_MARKER, 'inv_json')
        ].join(String.fromCharCode(10));
    };

    // ---- transport + storage ----

    /** @brief Append a line to the syslog log (rotated ~5 MB). Counts only, never event text. */
    obj.syLog = function (line) {
        try {
            var dir = path.dirname(obj.syLogPath);
            if (!fs.existsSync(dir)) { fs.mkdirSync(dir, { recursive: true }); }
            try { if (fs.existsSync(obj.syLogPath) && (fs.statSync(obj.syLogPath).size > 5 * 1024 * 1024)) { fs.renameSync(obj.syLogPath, obj.syLogPath + '.old'); } } catch (e) { }
            fs.appendFileSync(obj.syLogPath, new Date().toISOString() + ' ' + String(line).replace(/\r?\n/g, ' ') + String.fromCharCode(10));
        } catch (e) { }
    };

    obj.syLoadInventory = function () {
        obj.syInventory = {};
        try {
            if (!fs.existsSync(obj.inventoryDataPath)) { return; }
            var dirs = fs.readdirSync(obj.inventoryDataPath, { withFileTypes: true });
            for (var i = 0; i < dirs.length; i++) {
                if (!dirs[i].isDirectory()) { continue; }
                try {
                    var f = path.join(obj.inventoryDataPath, dirs[i].name, 'syslog.json');
                    if (fs.existsSync(f)) { var d = JSON.parse(fs.readFileSync(f, 'utf8')); if (d && typeof d === 'object') { obj.syInventory[dirs[i].name] = d; } }
                } catch (e) { }
            }
        } catch (e) { }
    };
    obj.sySaveForNode = function (nodeid, entry) {
        try {
            var dir = path.join(obj.inventoryDataPath, obj.safeNodeDir(nodeid));
            fs.mkdirSync(dir, { recursive: true });
            fs.writeFileSync(path.join(dir, 'syslog.json'), JSON.stringify(entry, null, 2));
        } catch (e) { obj.syLog(nodeid + ' - could not save: ' + e.message); }
    };

    /**
     * @brief Send the read-only collection to one online, idle node of a supported platform.
     * @returns {object} { started } | { busy: true } | { error }.
     */
    obj.syDispatch = function (nodeid, platform) {
        try {
            var ws = obj.meshServer.webserver;
            if (!obj.routeHookInstalled) { try { obj.installRouteHook(); } catch (e) { } }
            var agent = (ws != null && ws.wsagents != null) ? ws.wsagents[nodeid] : null;
            if ((agent == null) || (typeof agent.send !== 'function')) { return { error: 'offline' }; }
            if ((obj.syPending[nodeid] != null) || (obj.licPending != null && obj.licPending[nodeid] != null) ||
                (obj.luPending != null && obj.luPending[nodeid] != null) || (obj.rbPending != null && obj.rbPending[nodeid] != null) ||
                (obj.wuPending != null && obj.wuPending[nodeid] != null) || (obj.devPending != null && obj.devPending[nodeid] != null) ||
                (obj.wgPending != null && obj.wgPending[nodeid] != null) || (obj.osPending != null && obj.osPending[nodeid] != null) ||
                (obj.swPending != null && obj.swPending[nodeid] != null) || (obj.netPending != null && obj.netPending[nodeid] != null) || (obj.tskPending != null && obj.tskPending[nodeid] != null) || (obj.staPending != null && obj.staPending[nodeid] != null) || (obj.svcPending != null && obj.svcPending[nodeid] != null) || (obj.shPending != null && obj.shPending[nodeid] != null) || (obj.gpPending != null && obj.gpPending[nodeid] != null) || (obj.srPending != null && obj.srPending[nodeid] != null || (obj.prPending != null && obj.prPending[nodeid] != null))) { return { busy: true }; }
            var custom = (obj.syCustom[nodeid] || []).slice(0, obj.syConfig().maxCustomFiles);
            var script = (platform === 'linux') ? obj.syBuildLinuxScript(custom) : obj.syBuildWinScript(custom);
            var sid = obj.SY_SESSION_PREFIX + obj.safeNodeDir(nodeid);
            var entry = { nodeid: nodeid, sid: sid, since: Date.now(), platform: platform };
            entry.timer = setTimeout(function () { obj.syTimeout(entry); }, obj.SY_TIMEOUT_MS);
            obj.syPending[nodeid] = entry;
            // this engine only reads, so every run of it is a collection (v6.8.0, issue #19)
            var low = true;
            var cmd = (platform === 'linux')
                ? { action: 'runcommands', type: 3, cmds: obj.osLinuxTransport(script, low), runAsUser: 0, reply: true, sessionid: sid, responseid: sid }
                : { action: 'runcommands', type: 1, cmds: obj.wgTransport(script, low), runAsUser: 0, reply: true, sessionid: sid, responseid: sid };
            try { agent.send(JSON.stringify(cmd)); }
            catch (ex) { clearTimeout(entry.timer); delete obj.syPending[nodeid]; return { error: 'send-failed: ' + ex.message }; }
            return { started: true, sid: sid };
        } catch (e) { return { error: e.message }; }
    };

    /** @brief True when a node currently has a syslog run in flight. */
    obj.syIsBusy = function (nodeid) { return (nodeid != null) && (obj.syPending != null) && (obj.syPending[nodeid] != null); };

    /** @brief Answer of a syslog session (consumed by lib/collector.js). Stores events, never to the plugin log. */
    obj.syHandleResponse = function (nodeid, command) {
        var entry = obj.syPending[nodeid];
        if (entry == null) { return; }
        if (entry.timer) { clearTimeout(entry.timer); }
        delete obj.syPending[nodeid];
        var text = (typeof command.result === 'string') ? command.result : JSON.stringify(command.result || '');
        // v5.8.1: the payload is base64 of the UTF-8 JSON (code-page proof); a plain-JSON payload from a
        // device still running an older script is accepted as well.
        var data = obj.wgPayloadFromTextB64(text, obj.SY_MARKER);
        if ((data == null) && (typeof entry.cbuf === 'string')) { data = obj.wgPayloadFromTextB64(entry.cbuf, obj.SY_MARKER); }
        var s = function (v, n) { return String(v == null ? '' : v).substring(0, n); };
        var rec = { time: new Date().toISOString(), platform: s(entry.platform, 10) };
        if (data == null) {
            rec.error = (text.indexOf(obj.SY_MARKER) >= 0) ? 'unparsable' : 'no-marker';
            rec.events = [];
        } else {
            rec.events = Array.isArray(data.events) ? data.events.slice(0, obj.SY_MAX_EVENTS).map(function (e) {
                return { t: s(e && e.t, 30), src: s(e && e.src, 200), lvl: s(e && e.lvl, 20), id: s(e && e.id, 20), prov: s(e && e.prov, 120), msg: s(e && e.msg, obj.SY_MAX_MSG) };
            }) : [];
            if (data.error) { rec.error = s(data.error, 200); }
        }
        obj.syInventory[obj.safeNodeDir(nodeid)] = rec;
        obj.sySaveForNode(nodeid, rec);
        obj.syLog(nodeid + ' - collected ' + rec.events.length + ' event(s)' + (rec.error ? (' error=' + rec.error) : ''));
        obj.wgRaiseNodeEvent(nodeid, 'Logs & events: ' + rec.events.length + ' error/warning entr(ies) read and stored on this server.');
    };

    /** @brief Watchdog for a syslog session that never answered. */
    obj.syTimeout = function (entry) {
        if ((entry == null) || (obj.syPending[entry.nodeid] !== entry)) { return; }
        delete obj.syPending[entry.nodeid];
        var rec = { time: new Date().toISOString(), platform: String(entry.platform || ''), events: [], error: 'timeout' };
        obj.syInventory[obj.safeNodeDir(entry.nodeid)] = rec;
        obj.sySaveForNode(entry.nodeid, rec);
        obj.syLog(entry.nodeid + ' - no answer within the timeout');
    };

    // ---- search + cross-device correlation over the STORED events ----

    /**
     * @brief Normalize one event message for correlation: digits and GUID-ish runs become '#', so the same
     * problem on two devices groups together even when timestamps/PIDs differ. A heuristic, and labeled as
     * one in the panel - it groups, it does not diagnose.
     * @param {string} msg - The event message.
     * @returns {string} The shape key.
     */
    obj.syShape = function (msg) {
        return String(msg || '').toLowerCase().replace(/[0-9a-f]{8}-[0-9a-f-]{9,}/g, '#').replace(/[0-9]+/g, '#').substring(0, 80);
    };

    /**
     * @brief Search the stored events of all devices (or one location / one device).
     * @param {object} q - { text, level, source, meshId, nodeId, from, to }.
     * @param {Object<string, object>} nodeById - safeNodeDir -> node record (for the device label).
     * @returns {Array<object>} Hits, newest first, capped at SY_MAX_SEARCH.
     */
    obj.sySearch = function (q, nodeById) {
        var text = String((q && q.text) || '').toLowerCase();
        var level = String((q && q.level) || '');
        var source = String((q && q.source) || '').toLowerCase();
        var from = (q && q.from) ? Date.parse(q.from) : 0;
        var to = (q && q.to) ? Date.parse(q.to) : Infinity;
        var out = [];
        for (var dir in obj.syInventory) {
            if (!Object.prototype.hasOwnProperty.call(obj.syInventory, dir)) { continue; }
            var node = (nodeById || {})[dir];
            if (q && q.nodeId && (!node || node._id !== q.nodeId)) { continue; }
            if (q && q.meshId && (!node || node.meshid !== q.meshId)) { continue; }
            var rec = obj.syInventory[dir];
            var evs = (rec && rec.events) || [];
            for (var i = 0; i < evs.length; i++) {
                var e = evs[i];
                if (level && String(e.lvl || '').toLowerCase() !== level.toLowerCase()) { continue; }
                if (source && String(e.src || '').toLowerCase().indexOf(source) < 0 && String(e.prov || '').toLowerCase().indexOf(source) < 0) { continue; }
                var ts = e.t ? Date.parse(e.t) : 0;
                if (from && ts && ts < from) { continue; }
                if ((to !== Infinity) && ts && ts > to) { continue; }
                if (text && (String(e.msg || '') + ' ' + String(e.prov || '') + ' ' + String(e.src || '')).toLowerCase().indexOf(text) < 0) { continue; }
                out.push({
                    nodeId: node ? node._id : dir, device: node ? (node.given || node.host) : dir, group: node ? node.group : '',
                    time: e.t || (rec ? rec.time : ''), src: e.src, lvl: e.lvl, id: e.id, prov: e.prov, msg: e.msg
                });
                if (out.length >= obj.SY_MAX_SEARCH) { return out; }
            }
        }
        out.sort(function (a, b) { return String(b.time).localeCompare(String(a.time)); });
        return out;
    };

    /**
     * @brief Group the stored events by source + id + level + message shape and return the groups seen on
     * MORE THAN ONE device, biggest first. A correlation hint, not a diagnosis.
     * @param {Object<string, object>} nodeById - safeNodeDir -> node record.
     * @returns {Array<object>} Groups { key, src, id, lvl, shape, devices, deviceNames, count, newest }.
     */
    obj.syCorrelate = function (nodeById) {
        var groups = {};
        for (var dir in obj.syInventory) {
            if (!Object.prototype.hasOwnProperty.call(obj.syInventory, dir)) { continue; }
            var rec = obj.syInventory[dir];
            var evs = (rec && rec.events) || [];
            var node = (nodeById || {})[dir];
            var label = node ? (node.given || node.host) : dir;
            for (var i = 0; i < evs.length; i++) {
                var e = evs[i];
                if (!e.id && !e.prov) { continue; }   // file tails correlate per file, event logs per provider+id
                var key = String(e.src || '') + '|' + String(e.id || '') + '|' + String(e.lvl || '') + '|' + (e.prov ? obj.syShape(e.prov) : '') + '|' + obj.syShape(e.msg);
                var g = groups[key] || (groups[key] = { key: key, src: e.src, id: e.id, lvl: e.lvl, prov: e.prov, shape: obj.syShape(e.msg), devs: {}, count: 0, newest: '' });
                g.count++;
                g.devs[label] = 1;
                if (String(e.t || '') > g.newest) { g.newest = e.t; }
            }
        }
        var out = [];
        for (var k in groups) {
            if (!Object.prototype.hasOwnProperty.call(groups, k)) { continue; }
            var gr = groups[k];
            var names = Object.keys(gr.devs);
            if (names.length < 2) { continue; }
            out.push({ key: gr.key, src: gr.src, id: gr.id, lvl: gr.lvl, prov: gr.prov, shape: gr.shape, devices: names.length, deviceNames: names.slice(0, 12), count: gr.count, newest: gr.newest });
        }
        out.sort(function (a, b) { return (b.devices - a.devices) || (b.count - a.count); });
        return out.slice(0, obj.SY_MAX_GROUPS);
    };

    // ---- config + schedule ----

    /** @brief The syslog config (inventoryScanner section). Opt-in schedule, default off like the license one. */
    obj.syConfig = function () {
        var cfg = null;
        try { cfg = obj.effectiveSectionConfig('inventoryScanner'); } catch (e) { }
        var out = { collectIntervalHours: 0, maxCustomFiles: obj.SY_MAX_CUSTOM_FILES };
        if (cfg && typeof cfg === 'object') {
            if (typeof cfg.syslogCollectIntervalHours === 'number' && cfg.syslogCollectIntervalHours >= 0) { out.collectIntervalHours = cfg.syslogCollectIntervalHours; }
            if (typeof cfg.syslogMaxCustomFiles === 'number' && cfg.syslogMaxCustomFiles >= obj.SY_CUSTOM_FILES_MIN && cfg.syslogMaxCustomFiles <= obj.SY_CUSTOM_FILES_MAX) { out.maxCustomFiles = cfg.syslogMaxCustomFiles; }
        }
        return out;
    };

    /**
     * @brief One pass over all ONLINE Windows/Linux devices: dispatch the read-only collection. Used by BOTH
     * the "collect all" route and the optional scheduler - one implementation, no copy.
     * @param {string} by - who/what triggered the run (for the log).
     * @param {function} cb - <code>(err, {candidates, started})</code>.
     */
    obj.sySweepOnce = function (by, cb) {
        var ws = obj.meshServer.webserver;
        obj.db.GetAllType('node', function (nerr, nodes) {
            if (nerr) { if (cb) { cb(nerr); } return; }
            var cands = [];
            if (nodes && ws && ws.wsagents) {
                for (var i = 0; i < nodes.length; i++) {
                    var n = nodes[i];
                    if ((n == null) || (n._id == null) || (n.deleted != null)) { continue; }
                    var pf = '';
                    try { pf = obj.osPlatformOf(n); } catch (e) { pf = ''; }
                    if ((pf !== 'windows') && (pf !== 'linux')) { continue; }
                    if (ws.wsagents[n._id] == null) { continue; }
                    if ((obj.syPending[n._id] != null) || (obj.netPending != null && obj.netPending[n._id] != null) || (obj.tskPending != null && obj.tskPending[n._id] != null) || (obj.staPending != null && obj.staPending[n._id] != null) || (obj.svcPending != null && obj.svcPending[n._id] != null) || (obj.shPending != null && obj.shPending[n._id] != null) || (obj.gpPending != null && obj.gpPending[n._id] != null) || (obj.srPending != null && obj.srPending[n._id] != null || (obj.prPending != null && obj.prPending[n._id] != null))) { continue; }
                    cands.push({ n: n, pf: pf });
                }
            }
            var started = 0;
            var finish = function () {
                obj.syLog('syslog collect (all online) started on ' + started + ' of ' + cands.length + ' device(s) by ' + by);
                if (cb) { cb(null, { candidates: cands.length, started: started }); }
            };
            if (cands.length === 0) { return finish(); }
            obj.pacedEach(cands, function (c, done) {
                var r = obj.syDispatch(c.n._id, c.pf);
                if (r.started) { started++; }
                done();
            }, finish, 8);
        });
    };

    /** @brief The OPTIONAL syslog schedule: runs only when syslogCollectIntervalHours > 0 (default 0 = off). */
    obj.syScheduleCollection = function () {
        var sc = obj.syConfig();
        if (!(sc.collectIntervalHours > 0)) { return; }
        var gen = obj.timerGen;
        obj.longTimeout(function () {
            if (!obj.timerValid(gen)) { return; }
            obj.sySweepOnce('the schedule (every ' + sc.collectIntervalHours + 'h)', function () {
                if (!obj.timerValid(gen)) { return; }
                obj.syScheduleCollection();
            });
        }, sc.collectIntervalHours * 3600 * 1000);
    };

    // ---- routes ----

    /** @brief POST sy_status: every supported device with its last collection summary + pending. */
    obj.syStatusHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        try {
            obj.db.GetAllType('mesh', function (merr, meshes) {
                var meshNames = {};
                if (!merr && meshes) { for (var mi = 0; mi < meshes.length; mi++) { var mm = meshes[mi]; if (mm && mm._id && mm.deleted == null) { meshNames[mm._id] = mm.name || mm._id; } } }
                obj.db.GetAllType('node', function (nerr, nodes) {
                    var ws = obj.meshServer.webserver, devices = [];
                    if (!nerr && nodes) {
                        for (var i = 0; i < nodes.length && devices.length < 2000; i++) {
                            var n = nodes[i];
                            if ((n == null) || (n._id == null) || (n.deleted != null)) { continue; }
                            var pf = '';
                            try { pf = obj.osPlatformOf(n); } catch (e) { pf = ''; }
                            if ((pf !== 'windows') && (pf !== 'linux')) { continue; }
                            var e = obj.syInventory[obj.safeNodeDir(n._id)];
                            var errs = 0;
                            if (e && Array.isArray(e.events)) { for (var u = 0; u < e.events.length; u++) { if (/^error$/i.test(String(e.events[u].lvl || ''))) { errs++; } } }
                            devices.push({
                                id: n._id, host: obj.getHostName(n), given: (typeof n.name === 'string') ? n.name.trim() : '',
                                group: meshNames[n.meshid] || n.meshid || '', meshid: n.meshid || '', os: String(n.osdesc || '').substring(0, 120), platform: pf,
                                online: (ws != null && ws.wsagents != null && ws.wsagents[n._id] != null),
                                custom: (obj.syCustom[n._id] || []).length,
                                last: e ? { time: e.time, events: (e.events || []).length, errors: errs, error: e.error || '' } : null,
                                pending: obj.syPending[n._id] ? { since: obj.syPending[n._id].since } : null
                            });
                        }
                    }
                    devices.sort(function (a, b) { return (a.group === b.group) ? String(a.given || a.host).localeCompare(String(b.given || a.host)) : String(a.group).localeCompare(String(b.group)); });
                    send({ devices: devices, intervalHours: obj.syConfig().collectIntervalHours, maxCustomFiles: obj.syConfig().maxCustomFiles, running: (function () { for (var k in obj.syPending) { if (obj.syPending[k] != null) { return true; } } return false; })() });
                });
            });
        } catch (ex) { send({ error: ex.message }); }
    };

    /** @brief POST sy_collect: collect on one device (nodeId) or all online supported devices (all=true). */
    obj.syCollectHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        if (body.nodeId != null && String(body.nodeId) !== '') {
            var nodeid = String(body.nodeId);
            if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
            obj.db.Get(nodeid, function (err, docs) {
                if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
                var pf = '';
                try { pf = obj.osPlatformOf(docs[0]); } catch (e) { pf = ''; }
                if ((pf !== 'windows') && (pf !== 'linux')) { return send({ error: 'Logs and events are read on Windows and Linux devices.' }); }
                var r = obj.syDispatch(nodeid, pf);
                if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
                if (r.busy) { return send({ error: 'Another task is running on this device - try again later.' }); }
                obj.syLog(nodeid + ' - collect dispatched by ' + ((user && user.name) || '?'));
                send({ started: true });
            });
            return;
        }
        obj.sySweepOnce(((user && user.name) || '?'), function (serr, r) {
            if (serr) { return send({ error: serr.message }); }
            send({ started: true, devices: r.started });
        });
    };

    /** @brief POST sy_get: the stored events of one device (no device traffic). */
    obj.syGetHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var nodeid = String((req.body || {}).nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var e = obj.syInventory[obj.safeNodeDir(nodeid)] || null;
        send({ nodeId: nodeid, data: e, custom: obj.syCustom[nodeid] || [], maxCustomFiles: obj.syConfig().maxCustomFiles, pending: obj.syPending[nodeid] ? { since: obj.syPending[nodeid].since } : null });
    };

    /** @brief POST sy_search: search the STORED events across all devices, one location or one device. */
    obj.sySearchHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeById = {};
        obj.db.GetAllType('mesh', function (merr, meshes) {
            var meshNames = {};
            if (!merr && meshes) { for (var mi = 0; mi < meshes.length; mi++) { var mm = meshes[mi]; if (mm && mm._id && mm.deleted == null) { meshNames[mm._id] = mm.name || mm._id; } } }
            obj.db.GetAllType('node', function (nerr, nodes) {
                if (nerr) { return send({ error: nerr.message }); }
                for (var i = 0; i < (nodes || []).length; i++) {
                    var n = nodes[i];
                    if (!n || !n._id || n.deleted != null) { continue; }
                    nodeById[obj.safeNodeDir(n._id)] = { _id: n._id, given: (typeof n.name === 'string') ? n.name.trim() : '', host: obj.getHostName(n), group: meshNames[n.meshid] || n.meshid || '', meshid: n.meshid || '' };
                }
                var q = {
                    text: String(body.text || '').substring(0, 200),
                    level: String(body.level || ''),
                    source: String(body.source || '').substring(0, 100),
                    meshId: String(body.meshId || ''),
                    nodeId: String(body.nodeId || ''),
                    from: String(body.from || ''),
                    to: String(body.to || '')
                };
                if (q.meshId && !/^mesh\/[^:]{1,200}$/.test(q.meshId)) { return send({ error: 'Invalid location id.' }); }
                if (q.nodeId && !/^node\/[^:]{1,100}$/.test(q.nodeId)) { return send({ error: 'Invalid node id.' }); }
                var hits = obj.sySearch(q, nodeById);
                send({ hits: hits, total: hits.length, groups: (body.groups === '1') ? obj.syCorrelate(nodeById) : undefined });
            });
        });
    };

    /** @brief POST sy_correlate: the cross-device groups over the stored events (the "more than one device" hint). */
    obj.syCorrelateHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var nodeById = {};
        obj.db.GetAllType('node', function (nerr, nodes) {
            if (nerr) { return send({ error: nerr.message }); }
            for (var i = 0; i < (nodes || []).length; i++) {
                var n = nodes[i];
                if (!n || !n._id || n.deleted != null) { continue; }
                nodeById[obj.safeNodeDir(n._id)] = { given: (typeof n.name === 'string') ? n.name.trim() : '', host: obj.getHostName(n) };
            }
            send({ groups: obj.syCorrelate(nodeById) });
        });
    };

    /** @brief POST sy_custom_get: the configured log file paths of one device. */
    obj.syCustomGetHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var nodeid = String((req.body || {}).nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        send({ nodeId: nodeid, paths: obj.syCustom[nodeid] || [], maxCustomFiles: obj.syConfig().maxCustomFiles });
    };

    /** @brief POST sy_custom_save: replace the configured log file paths of one device (validated, capped). */
    obj.syCustomSaveHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var raw = body.paths;
        if (typeof raw === 'string') { raw = raw.split(/[\r\n]+/); }
        var clean = obj.sySanitizePaths(raw);
        if (Array.isArray(raw)) {
            var dropped = raw.filter(function (p) { return String(p || '').trim() !== '' && clean.indexOf(String(p).trim()) < 0; });
            if (dropped.length) { return send({ error: 'Refused (absolute paths only, no wildcards or shell characters, max ' + obj.syConfig().maxCustomFiles + ' per device - the maximum is a server setting): ' + dropped.slice(0, 3).join(' | ') }); }
        }
        if (clean.length) { obj.syCustom[nodeid] = clean; } else { delete obj.syCustom[nodeid]; }
        obj.sySaveCustom(function (err) {
            if (err) { return send({ error: err.message }); }
            obj.syLog(nodeid + ' - custom log files set to ' + clean.length + ' by ' + ((user && user.name) || '?'));
            send({ success: true, paths: clean });
        });
    };
};
