/**
 * @file The DEVICE log of this plugin (v7.3.25, issue #27): the transcripts the agent writes on the device.
 *
 * Every engine that runs a PowerShell or shell script on a device writes what it printed into a protected file on that
 * device: invscanner-<area>.log beside the agent, or under ProgramData\InventoryScanner when the agent folder is not
 * reachable. The server never read these files. This module reads ONE of them on request: it runs a read-only script
 * on the device that opens exactly one file from the fixed list below, keeps the last lines, caps the size, and sends
 * the text back as base64 (the same answer transport as every other engine).
 *
 * Rules (each asserted by tools/test-plugin.js):
 *   - the file NAME comes from CLIENT_LOG_NAMES only; a request can pick an area, never a path or a name.
 *   - read-only: no write, no delete, no rotation. The script never creates a file.
 *   - the answer is capped: the last CLIENT_LOG_MAX_LINES lines and CLIENT_LOG_MAX_BYTES bytes, so a 5 MB log does not
 *     travel to the server.
 *   - Windows: runs at the lowered priority of its kind ('clientlog' is a read); Linux: the device log of the Linux
 *     engines is written by the same scripts into /var/log (not protected by this module; reported as not available).
 *   - one session at a time per device (a busy device is refused with the reason, like every read).
 *
 * This module owns its own session prefix ('invscanner-cl-'), marker ('@@INVCL@@'), pending map (clPending) and
 * timeout. It stores nothing on the server except the last result per device (clientlog.json).
 */
'use strict';
const fs = require('fs');
const path = require('path');

module.exports.attach = function (obj) {

    /** @brief The only device log files this module may read. The area key is what the admin picks. Exactly the
     * transcripts the engines write (measured against the code): the local-accounts and the logs engines write none. */
    obj.CLIENT_LOG_NAMES = {
        grouppolicy: 'invscanner-grouppolicy.log', winget: 'invscanner-winget.log', osupdate: 'invscanner-osupdate.log',
        deploy: 'invscanner-deploy.log', devreset: 'invscanner-devreset.log', wutroubleshoot: 'invscanner-wutroubleshoot.log',
        network: 'invscanner-network.log', tasksched: 'invscanner-tasksched.log', startup: 'invscanner-startup.log',
        services: 'invscanner-services.log', shares: 'invscanner-shares.log', printers: 'invscanner-printers.log',
        softrestrict: 'invscanner-softrestrict.log'
    };
    obj.CLIENT_LOG_MAX_LINES = 200;
    obj.CLIENT_LOG_MAX_BYTES = 60 * 1024;
    obj.CL_MARKER = '@@INVCL@@';
    obj.CL_SESSION_PREFIX = 'invscanner-cl-';
    obj.CL_TIMEOUT_MS = 60 * 1000;
    obj.clPending = obj.clPending || {};

    /** @brief Where the last device-log answers are kept on the server (one object per device). */
    obj.clStateFile = function () { return path.join(obj.inventoryDataPath, 'clientlog.json'); };
    obj.clResults = obj.clResults || null;
    obj.clLoad = function () {
        if (obj.clResults != null) { return obj.clResults; }
        try { obj.clResults = JSON.parse(fs.readFileSync(obj.clStateFile(), 'utf8')) || {}; } catch (e) { obj.clResults = {}; }
        return obj.clResults;
    };
    obj.clSave = function () {
        try { fs.writeFileSync(obj.clStateFile(), JSON.stringify(obj.clResults || {})); } catch (e) { }
    };

    /**
     * @brief The read-only script for ONE device log. The file name comes from CLIENT_LOG_NAMES (validated before the
     * script is built), the directories it may live in are the two protected ones of the agent, and the answer is the
     * last lines of that one file, capped.
     * @param {string} area - a key of CLIENT_LOG_NAMES.
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.clBuildScript = function (area) {
        var fileName = obj.CLIENT_LOG_NAMES[area];
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ area = '" + area + "'; file = '" + fileName + "'; lines = @(); found = $false; where = ''; size = 0; time = ''; truncated = $false; error = '' }",
            "$invOut.time = (Get-Date).ToString('o')"
        ].concat([
            "$invCands = @()",
            "try { $invQ = $PID; for ($invHop = 0; $invHop -lt 4; $invHop++) { $invPP = 0; try { $invPP = (Get-CimInstance Win32_Process -Filter ('ProcessId={0}' -f $invQ) -ErrorAction Stop).ParentProcessId } catch { break }; if (-not $invPP) { break }; $invPX = $null; try { $invPX = (Get-Process -Id $invPP -ErrorAction Stop).Path } catch { break }; if ($invPX -and ((Split-Path $invPX -Leaf) -imatch '^(meshagent|meshcentral)[a-z0-9_-]*\\.exe$')) { $invCands += (Split-Path $invPX); break }; $invQ = $invPP } } catch { }",
            "$invCands += (Join-Path $env:ProgramData 'InventoryScanner')",
            "$invPick = $null",
            "foreach ($invD in $invCands) { $invF = Join-Path $invD '" + fileName + "'; if (Test-Path -LiteralPath $invF) { $invI = Get-Item -LiteralPath $invF -Force; if (-not ($invI.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $invPick = $invF; $invOut.where = $invD; break } } }",
            "if ($invPick -eq $null) { $invOut.error = 'no device log of this area yet - the area has not run on this device' } else {",
            "$invOut.found = $true",
            "$invFI = Get-Item -LiteralPath $invPick -Force",
            "$invOut.size = [int64]$invFI.Length",
            "$invAll = @(Get-Content -LiteralPath $invPick -Encoding UTF8 -Tail " + obj.CLIENT_LOG_MAX_LINES + " -ErrorAction SilentlyContinue)",
            "if ($invFI.Length -gt " + obj.CLIENT_LOG_MAX_BYTES + ") { $invOut.truncated = $true }",
            "$invOut.lines = @($invAll | ForEach-Object { if ($_ -ne $null) { ([string]$_).Substring(0, [Math]::Min(400, ([string]$_).Length)) } })",
            "}"
        ], [
            obj.wgAnswerPs(obj.CL_MARKER, '$invOut', 6)
        ]).join(String.fromCharCode(10));
    };

    /**
     * @brief Start one device-log read on ONE device (POST client_log). The device must be online and free; a busy
     * device is refused with the reason (obj.busyMessage), like every other read.
     * @returns {object} { started, sid } | { busy: true } | { error }.
     */
    obj.clDispatch = function (nodeid, area) {
        var agent = null;
        try {
            var ws = obj.meshServer.webserver;
            agent = (ws && ws.wsagents) ? ws.wsagents[nodeid] : null;
        } catch (e) { agent = null; }
        if (agent == null) { return { error: 'offline' }; }
        if (obj.dtHeldBy(nodeid) !== '' || obj.clPending[nodeid] != null) { return { busy: true }; }
        var sid = obj.CL_SESSION_PREFIX + obj.safeNodeDir(nodeid);
        var entry = { nodeid: nodeid, sid: sid, since: Date.now(), area: area, kind: 'clientlog' };
        entry.timer = setTimeout(function () { obj.clTimeout(entry); }, obj.CL_TIMEOUT_MS);
        obj.clPending[nodeid] = entry;
        var script = obj.clBuildScript(area);
        var low = obj.lowPriorityKind('clientlog');
        var cmd = { action: 'runcommands', type: 1, cmds: obj.wgTransport(script, low), runAsUser: 0, reply: true, sessionid: sid, responseid: sid };
        try { agent.send(JSON.stringify(cmd)); }
        catch (ex) { clearTimeout(entry.timer); delete obj.clPending[nodeid]; return { error: 'send-failed: ' + ex.message }; }
        return { started: true, sid: sid };
    };

    /** @brief Answer of a device-log session (consumed by lib/collector.js). Keeps the lines, never a path from the device. */
    obj.clHandleResponse = function (nodeid, command) {
        var entry = obj.clPending[nodeid];
        if (entry == null) { return; }
        if (entry.timer) { clearTimeout(entry.timer); }
        delete obj.clPending[nodeid];
        var text = (typeof command.result === 'string') ? command.result : JSON.stringify(command.result || '');
        var data = obj.wgPayloadFromTextB64(text, obj.CL_MARKER, nodeid);
        if ((data == null) && (typeof entry.cbuf === 'string')) { data = obj.wgPayloadFromTextB64(entry.cbuf, obj.CL_MARKER, nodeid); }
        var rec = { time: new Date().toISOString(), area: String(entry.area || '') };
        if (data == null) {
            rec.error = (text.indexOf(obj.CL_MARKER) >= 0) ? 'unparsable' : 'no-marker';
            rec.lines = []; rec.found = false;
        } else {
            rec.file = String(data.file || '').substring(0, 80);
            rec.found = data.found === true;
            rec.size = Number(data.size) || 0;
            rec.truncated = data.truncated === true;
            rec.lines = Array.isArray(data.lines) ? data.lines.slice(-obj.CLIENT_LOG_MAX_LINES).map(function (l) { return String(l == null ? '' : l).substring(0, 400); }) : [];
            rec.error = String(data.error || '').substring(0, 300);
        }
        obj.clLoad();
        obj.clResults[obj.safeNodeDir(nodeid)] = rec;
        obj.clSave();
        obj.gpLog(nodeid + ' - device log ' + rec.area + ' read: ' + (rec.found ? (rec.lines.length + ' line(s)') : ('not found: ' + rec.error)));
    };

    /** @brief A device-log read that never answered: the device is released and the timeout is written. */
    obj.clTimeout = function (entry) {
        if ((entry == null) || (obj.clPending[entry.nodeid] !== entry)) { return; }
        delete obj.clPending[entry.nodeid];
        obj.clLoad();
        obj.clResults[obj.safeNodeDir(entry.nodeid)] = { time: new Date().toISOString(), area: String(entry.area || ''), found: false, lines: [], error: 'timeout - the device did not answer in time' };
        obj.clSave();
    };

    /** @brief The stored last device-log answer of one device (no device traffic). */
    obj.clGet = function (nodeid) {
        obj.clLoad();
        return obj.clResults[obj.safeNodeDir(nodeid)] || null;
    };

    /**
     * @brief The regular collection of the device logs (v7.3.26, the 'devlog' collection of infocollection.js): read
     * EVERY area one after another on ONE device. The device runs one session at a time, so each area waits for its
     * answer (or its timeout) before the next one starts. Reports done when every area has answered, and is refused
     * with the reason when a read is already running.
     * @param {string} nodeid
     * @param {function} done - called with { started } or { error }.
     */
    obj.clCollectAll = function (nodeid, done) {
        if (obj.clPending[nodeid] != null) { return done({ error: obj.busyMessage(nodeid) }); }
        var areas = Object.keys(obj.CLIENT_LOG_NAMES);
        var i = 0;
        var first = obj.clDispatch(nodeid, areas[0]);
        if (first.error || first.busy) { return done({ error: first.error || obj.busyMessage(nodeid) }); }
        i = 1;
        done({ started: true, areas: areas.length });
        var wait = function () {
            if (obj.clPending[nodeid] != null) { return setTimeout(wait, 1000); }
            if (i >= areas.length) { return; }
            var r = obj.clDispatch(nodeid, areas[i++]);
            if (r.error || r.busy) { obj.gpLog(nodeid + ' - device log run stopped at ' + areas[i - 1] + ': ' + (r.error || 'busy')); return; }
            setTimeout(wait, 1000);
        };
        setTimeout(wait, 1000);
    };

    /** @brief POST client_log: read ONE device log of ONE device. The area must be a key of CLIENT_LOG_NAMES. */
    obj.clStartHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var area = String(body.area || '');
        if (!Object.prototype.hasOwnProperty.call(obj.CLIENT_LOG_NAMES, area)) {
            return send({ error: 'Unknown device log. Choose one of: ' + Object.keys(obj.CLIENT_LOG_NAMES).join(', ') + '.' });
        }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            if (!obj.gpPlatformOf(docs[0])) { return send({ error: 'The device logs of this plugin are read from Windows devices here; the Linux engines write their logs in /var/log.' }); }
            var r = obj.clDispatch(nodeid, area);
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: obj.busyMessage(nodeid) }); }
            obj.gpLog(nodeid + ' - device log ' + area + ' requested by ' + ((user && user.name) || '?'));
            send({ started: true, area: area });
        });
    };

    /** @brief POST client_log_get: the stored last answer for one device (no device traffic). */
    obj.clGetHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var nodeid = String(((req.body || {}).nodeId) || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        send({ nodeId: nodeid, data: obj.clGet(nodeid), pending: obj.clPending[nodeid] ? { since: obj.clPending[nodeid].since, area: obj.clPending[nodeid].area } : null, areas: Object.keys(obj.CLIENT_LOG_NAMES) });
    };

    /**
     * @brief POST client_log_all (v7.5.0): the "Show all" read behind the device log's button. WITHOUT the poll flag
     * it starts obj.clCollectAll - every area one after another on the device, one session at a time, exactly the
     * runs the information-collection automation performs. WITH poll:'1' it answers the stored answer of EVERY area
     * (no device traffic) plus whether a run is still in flight and which area it is on, so the browser can poll
     * until the whole set is fresh and then render the merged view. The stored answers are those of THIS run once
     * the poll says done - the caller renders only after that.
     */
    obj.clAllHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        if (String(body.poll || '') === '1') {
            var areas = {}, keys = Object.keys(obj.CLIENT_LOG_NAMES);
            keys.forEach(function (a) { var r = obj.clGet(nodeid); if (r && r.area === a) { areas[a] = r; } else { areas[a] = { found: false, lines: [], error: 'not read yet' }; } });
            var pend = obj.clPending[nodeid] || null;
            return send({ nodeId: nodeid, running: pend != null, current: pend ? String(pend.area || '') : '', areas: areas, order: keys });
        }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            if (!obj.gpPlatformOf(docs[0])) { return send({ error: 'The device logs of this plugin are read from Windows devices here; the Linux engines write their logs in /var/log.' }); }
            obj.clCollectAll(nodeid, function (r) {
                if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
                obj.gpLog(nodeid + ' - device log show-all requested by ' + ((user && user.name) || '?') + ': ' + r.areas + ' area(s)');
                send({ started: true, areas: r.areas });
            });
        });
    };
};
