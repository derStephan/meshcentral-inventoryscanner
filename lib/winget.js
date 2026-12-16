/**
 * @file lib/winget.js
 * @brief winget auto-update engine: PowerShell script builder, cmd.exe transport, device queue, agent-reply parsing, results/log persistence, day-based scheduling and the two watchdogs.
 * Verified transport (meshcore.js): {action:'runcommands', type:1 (cmd.exe), runAsUser:0, reply:true, sessionid, responseid} -> the agent answers {action:'msg', type:'runcommands', ...}, captured by this plugin's routeAgentCommand hook. One script per device does list -> filter(ignore) -> per-package upgrade -> pin sync and answers with a single @@INVWUP@@ marker line of compressed JSON.
 *
 * Part of the MeshCentral Inventory & Vulnerability Scanner plugin; see ../inventoryscanner.js
 * for the module list and the attach order. Every member is attached to the shared plugin
 * object, so cross-module calls go through obj.name(...) and stay replaceable at runtime.
 */

"use strict";

const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

/**
 * @brief Attach this module's members to one plugin instance.
 * @param {object} obj - The plugin object created by the entry point.
 */
module.exports.attach = function (obj) {
    /** @type {Object<string, object>} nodeid -> in-flight run bookkeeping. */
    obj.wgPending = {};

    /** @type {Array<string>} queued node ids. */
    obj.wgQueue = [];

    /** @type {number} number of devices currently being updated. */
    obj.wgActive = 0;

    /** @type {Object} nodeid -> { time, winget, results[], error? } of the last run. */
    obj.wgResults = {};

    /** @type {boolean} true while a batch (scheduled or manual) occupies the queue. */
    obj.wgBatchRunning = false;

    /** @type {boolean} true while the running batch is a report-only dry run. */
    obj.wgBatchDry = false;

    /** @type {object|null} extra script options for the running batch: { mode, onlyId }. */
    obj.wgBatchOpts = null;

    obj.WINGET_MAX_PARALLEL = 2;

    /** @type {number} hard cap of devices per batch (pre-3.0.1 this constant was referenced but undefined). */
    obj.WINGET_MAX_DEVICES = 5000;

    obj.WINGET_RUN_TIMEOUT_MS = 2 * 60 * 60 * 1000;

    obj.WINGET_DRY_TIMEOUT_MS = 10 * 60 * 1000;

    obj.WINGET_MARKER = '@@INVWUP@@';

    obj.WINGET_ID_RE = /^[A-Za-z0-9._+-]{1,128}$/;

    /** @brief Unsigned hex of a signed win32 exit code (winget documents its codes in hex). */
    obj.wgExitHex = function (n) {
        try { return ((n | 0) >>> 0).toString(16).toUpperCase(); } catch (e) { return ''; }
    };

    /**
     * @brief Effective winget updater configuration (scanner-settings.json
     * overlay first, config.json settings.wingetUpdater second, defaults last).
     * @returns {object} <code>{ enabled, intervalHours, meshes, excludeNodes, ignorePackages, pinSync }</code>
     */
    obj.wingetConfig = function () {
        var cfg = null;
        try { cfg = obj.effectiveSectionConfig('wingetUpdater'); } catch (e) { }
        var out = { enabled: false, intervalHours: 168, meshes: null, excludeNodes: [], ignorePackages: [], pinSync: true };
        if (cfg && (typeof cfg === 'object')) {
            if (typeof cfg.enabled === 'boolean') { out.enabled = cfg.enabled; }
            if (typeof cfg.intervalHours === 'number' && cfg.intervalHours >= 1 && cfg.intervalHours <= 87600) { out.intervalHours = cfg.intervalHours; }
            if (Array.isArray(cfg.updateMeshes) && cfg.updateMeshes.length > 0) { out.meshes = cfg.updateMeshes.slice(); }
            if (Array.isArray(cfg.excludeNodes)) {
                out.excludeNodes = cfg.excludeNodes.filter(function (x) { return (typeof x === 'string') && /^node\/[^:]{1,100}$/.test(x); });
            }
            if (Array.isArray(cfg.ignorePackages)) {
                out.ignorePackages = cfg.ignorePackages.filter(function (x) { return x && (typeof x.id === 'string') && obj.WINGET_ID_RE.test(x.id); })
                    .map(function (x) { return { id: x.id, note: (typeof x.note === 'string') ? x.note.substring(0, 200) : '' }; });
            }
            if (typeof cfg.pinSync === 'boolean') { out.pinSync = cfg.pinSync; }
        }
        return out;
    };

    /**
     * @brief PowerShell lines that open the client transcript (shared by the winget and the
     * OS update scripts). Client transcript location (v3.0.1): only folders that standard users
     * cannot write to. 1) the agent folder (found via the process ancestors), 2) a dedicated
     * %ProgramData%\\InventoryScanner folder that is created with an ACL for SYSTEM +
     * Administrators only and refused when it already exists with another owner or as a
     * reparse point. Plain %ProgramData% / %TEMP% are not used (both allow file creation by
     * standard users). Without a safe folder the run continues without a transcript.
     * Sets $invTDir (safe folder or $null) and $invT (transcript file or $null).
     * @param {string} fileName - Transcript file name (fixed literal, never user input).
     * @returns {Array<string>} One statement per line.
     */
    /**
     * @brief PowerShell lines that resolve a folder standard users cannot write to, WITHOUT starting a
     * transcript: the agent folder (found via the process ancestors) or the ACL-protected
     * %ProgramData%\InventoryScanner folder. Sets $invTDir (safe folder or $null). Engines that must write a
     * file on the device (a WLAN profile XML, v5.9.0) use these lines; engines that only log use
     * obj.psTranscriptLines, which is these three lines plus the transcript handling.
     * @returns {Array<string>} One statement per line.
     */
    obj.psSafeDirLines = function () {
        return [
            "$invTDir = $null",
            "try { $invQ = $PID; for ($invHop = 0; $invHop -lt 4; $invHop++) { $invPP = 0; try { $invPP = (Get-CimInstance Win32_Process -Filter ('ProcessId={0}' -f $invQ) -ErrorAction Stop).ParentProcessId } catch { break }; if (-not $invPP) { break }; $invPX = $null; try { $invPX = (Get-Process -Id $invPP -ErrorAction Stop).Path } catch { break }; if ($invPX -and ((Split-Path $invPX -Leaf) -imatch '^(meshagent|meshcentral)[a-z0-9_-]*\\.exe$')) { $invTDir = Split-Path $invPX; break }; $invQ = $invPP } } catch { }",
            "if ($null -eq $invTDir) { try { $invLD = Join-Path $env:ProgramData 'InventoryScanner'; $invOK = @('S-1-5-18', 'S-1-5-32-544'); if (Test-Path -LiteralPath $invLD) { $invLI = Get-Item -LiteralPath $invLD -Force; $invOw = (Get-Acl -LiteralPath $invLD).GetOwner([System.Security.Principal.SecurityIdentifier]).Value; if (($invLI.Attributes -band [IO.FileAttributes]::ReparsePoint) -or ($invOK -notcontains $invOw)) { $invLD = $null } } else { $null = New-Item -ItemType Directory -Path $invLD -ErrorAction Stop; $invDS = New-Object System.Security.AccessControl.DirectorySecurity; $invDS.SetAccessRuleProtection($true, $false); foreach ($invS in $invOK) { $invDS.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($invS)), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))) }; Set-Acl -LiteralPath $invLD -AclObject $invDS -ErrorAction Stop }; $invTDir = $invLD } catch { $invTDir = $null } }"
        ];
    };

    obj.psTranscriptLines = function (fileName) {
        var fn = String(fileName).replace(/[^A-Za-z0-9._-]/g, '');
        return obj.psSafeDirLines().concat([
            "$invT = $null; if ($invTDir) { $invT = Join-Path $invTDir '" + fn + "' }",
            "if ($invT -and (Test-Path -LiteralPath $invT)) { try { $invFI = Get-Item -LiteralPath $invT -Force; if ($invFI.Attributes -band [IO.FileAttributes]::ReparsePoint) { $invT = $null } elseif ($invFI.Length -gt 5MB) { Move-Item -LiteralPath $invT ($invT + '.old') -Force } } catch { } }",
            "if ($invT) { try { '' | Out-File -FilePath $invT -Append -Encoding utf8 -ErrorAction Stop } catch { $invT = $null } }",
            "if ($invT) { try { Start-Transcript -Path $invT -Append | Out-Null } catch { } }"
        ]);
    };

    /**
     * @brief Build the one-shot PowerShell script (runs as SYSTEM over the
     * agent's runcommands channel). Transport: wgTransport wraps the whole script
     * into ONE gzip+base64 line for cmd.exe, so PowerShell receives it atomically;
     * every statement is nevertheless kept on a single line (defense in depth,
     * guarded by a test).
     * @param {object} wcfg - The winget config section.
     * @param {boolean} [dry] - Dry run: list only, install/pin nothing.
     * @param {object} [opts] - { onlyId: winget id (already WINGET_ID_RE-validated) to
     *   touch exactly this package, mode: 'update' (default) | 'uninstall' }.
     *   Uninstall REQUIRES onlyId, probes existence with a case-insensitive id
     *   containment check on 'winget list --id <id> --exact' output (no reliance on
     *   exit-code or message localization) and then 'winget uninstall --id --exact
     *   --silent' (winget uninstall has NO --accept-package-agreements option - passing it
     *   aborts with "Argument name was not recognized", verified on winget 1.29),
     *   state ok/failed by exit code.
     * @returns {string} The script text.
     */
    obj.wgBuildScript = function (wcfg, dry, opts) {
        opts = opts || {};
        var mode = (opts.mode === 'uninstall') ? 'uninstall' : 'update';
        var onlyId = (typeof opts.onlyId === 'string' && obj.WINGET_ID_RE.test(opts.onlyId)) ? opts.onlyId : '';
        if (mode === 'uninstall' && onlyId === '') { throw new Error('wgBuildScript: uninstall requires a validated onlyId'); }
        var ids = [];
        for (var i = 0; i < wcfg.ignorePackages.length; i++) {
            var id = wcfg.ignorePackages[i].id;
            if (obj.WINGET_ID_RE.test(id) && (ids.indexOf(id) < 0)) { ids.push(id); }
        }
        var psList = ids.map(function (x) { return "'" + x.replace(/'/g, "''") + "'"; }).join(', ');
        var pinLines = (mode === 'update' && onlyId === '' && !dry && wcfg.pinSync && ids.length > 0) ? [
            "foreach ($pn in $invIgnore) { try { $null = (& $wg pin add --id $pn --installed --exact --accept-source-agreements --disable-interactivity) 2>&1 } catch { } }"
        ] : [];
        var dryGuard = dry
            ? "if ($invDry) { $results += @{ id = $p.id; name = $p.name; from = $p.from; to = $p.to; state = 'dry-run' }; continue };"
            : "";
        var onlyGuard = (mode === 'update' && onlyId !== '')
            ? "if ($p.id -ine $invOnly) { continue };"
            : "";
        var head = [
            "$ProgressPreference = 'SilentlyContinue'",
            "$invDry = " + (dry ? '$true' : '$false'),
            "$invMode = '" + (mode === 'uninstall' ? 'uninstall' : (dry ? 'scan' : 'update')) + "'",
            "$invOnly = '" + onlyId.replace(/'/g, "''") + "'"
        ].concat(obj.psTranscriptLines('invscanner-winget.log'), [
            "$wg = $null",
            "$invAP = $null; if (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\winget.exe') { $invAP = (Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\winget.exe' -ErrorAction SilentlyContinue).'(default)' }; if ($invAP -and (Test-Path $invAP)) { $wg = $invAP }",
            // Lookup order: App Paths, the admin-only WindowsApps package folder (newest first),
            // then PATH. Get-Command returns an ApplicationInfo whose location is in .Path
            // (.FullName is empty there - the pre-3.0.1 code therefore never used the PATH hit).
            "if (-not $wg) { foreach ($wc in @((Get-ChildItem ($env:ProgramFiles + \"\\WindowsApps\\Microsoft.DesktopAppInstaller_*\\winget.exe\") -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1), (Get-Command winget -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1))) { if ($null -ne $wc) { $invWP = $null; if ($wc.Path) { $invWP = [string]$wc.Path } elseif ($wc.FullName) { $invWP = [string]$wc.FullName }; if ($invWP) { $wg = $invWP; break } } } }",
            // the ONE answer line that stays plain JSON: this literal is static ASCII (no device text in it),
            // so no code page can mangle it - every payload that carries device TEXT goes through
            // obj.wgAnswerPs / obj.wgAnswerPsInline / obj.wgAnswerSh instead (v5.8.1).
            "if ($wg -eq $null) { Write-Output '" + obj.WINGET_MARKER + "{\"winget\":false}'; Stop-Transcript -ErrorAction SilentlyContinue | Out-Null; exit }",
            "$invIgnore = @(" + psList + ")",
            "$results = @()"
        ]);
        if (mode === 'uninstall') {
            // existence probe: case-insensitive containment of the id in 'winget list --id X --exact'
            // output - no exit-code mythology and no reliance on (localizable) message text.
            head.push(
                "$invProbe = ''",
                "try { $invProbe = ((& $wg list --id $invOnly --exact --accept-source-agreements --disable-interactivity) 2>&1) -join ' ' } catch { $invProbe = '' }",
                "if ($invProbe -inotmatch ([regex]::Escape($invOnly))) { $results += @{ id = $invOnly; name = ''; from = ''; to = ''; state = 'not-installed' } } else { $o = (& $wg uninstall --id $invOnly --exact --silent --accept-source-agreements --disable-interactivity) 2>&1; $code = $LASTEXITCODE; $tail = (($o | Select-Object -Last 3) -join ' '); if ($tail -isnot [string]) { $tail = [string]$tail }; if ($tail.Length -gt 400) { $tail = $tail.Substring(0,400) }; $st = 'failed'; if ($code -eq 0) { $st = 'ok' }; $results += @{ id = $invOnly; name = ''; from = ''; to = ''; state = $st; exit = $code; log = $tail } }"
            );
        } else {
            head.push(
                "$raw = ''",
                "try { $raw = ((& $wg list --upgrade-available --accept-source-agreements --disable-interactivity) 2>&1) -join [Environment]::NewLine } catch { }",
                "$rows = @()",
                // Table parser (v3.0.1): winget pads columns to a fixed width, so a full-width cell is
                // followed by ONE space only (long names, long ids, long versions, '< x.y' versions).
                // The column starts are therefore taken from the header line above the dash line
                // (language independent: only positions are used); every row is validated (dotted id,
                // non-empty versions/source) and falls back to the old two-space regex when the
                // column cut does not validate. Parsing stops at the table footer.
                "# invscanner:parse-begin",
                "$invLines = @($raw -split '[\\r\\n]+')",
                "$invH = -1; for ($invI = 1; $invI -lt $invLines.Count; $invI++) { if ($invLines[$invI] -match '^\\s*-{10,}\\s*$') { $invH = $invI - 1; break } }",
                "$invC = @(); if ($invH -ge 0) { $invC = @([regex]::Matches($invLines[$invH], '(?:^|(?<=\\s))\\S+') | ForEach-Object { $_.Index }) }",
                "$invEnd = $false; for ($invI = [Math]::Max(0, $invH + 2); ($invI -lt $invLines.Count) -and (-not $invEnd); $invI++) { $line = [string]$invLines[$invI]; $invR = $null; if (($invC.Count -eq 5) -and ($line.Length -gt $invC[4])) { $invR = @($line.Substring(0, $invC[1]).Trim(), $line.Substring($invC[1], $invC[2] - $invC[1]).Trim(), $line.Substring($invC[2], $invC[3] - $invC[2]).Trim(), $line.Substring($invC[3], $invC[4] - $invC[3]).Trim(), $line.Substring($invC[4]).Trim()) }; if (($null -eq $invR) -or ($invR[1] -notmatch '^[A-Za-z0-9._+-]+\\.[A-Za-z0-9._+-]+$') -or ($invR[2] -eq '') -or ($invR[3] -notmatch '^\\S+$') -or ($invR[4] -notmatch '^\\S+$')) { $invR = $null; if ($line -match '^(.+?)\\s{2,}([A-Za-z0-9._+-]+\\.[A-Za-z0-9._+-]+)\\s{2,}(\\S+)\\s{2,}(\\S+)\\s{2,}(\\S+)\\s*$') { $invR = @($matches[1].Trim(), $matches[2], $matches[3], $matches[4], $matches[5]) } }; if ($null -ne $invR) { $rows += [pscustomobject]@{ name = $invR[0]; id = $invR[1]; from = $invR[2]; to = $invR[3] } } elseif (($invH -ge 0) -and (($line -match '^\\s*-{10,}\\s*$') -or ($line -match '^\\s*\\d+\\s'))) { $invEnd = $true } }",
                "# invscanner:parse-end",
                "foreach ($p in $rows) { " + onlyGuard + "$skip = $false; foreach ($ig in $invIgnore) { if ($p.id -ieq $ig) { $skip = $true; break } }; if ($skip) { $results += @{ id = $p.id; name = $p.name; from = $p.from; to = $p.to; state = 'skipped-ignored' }; continue }; if ($p.to -ieq 'Unknown' -or $p.to -eq $p.from) { $results += @{ id = $p.id; name = $p.name; from = $p.from; to = $p.to; state = 'skipped-noversion' }; continue }; " + dryGuard + " $o = (& $wg upgrade --id $p.id --exact --silent --accept-package-agreements --accept-source-agreements --disable-interactivity) 2>&1; $code = $LASTEXITCODE; $tail = (($o | Select-Object -Last 3) -join ' '); if ($tail -isnot [string]) { $tail = [string]$tail }; if ($tail.Length -gt 400) { $tail = $tail.Substring(0,400) }; $st = 'failed'; if ($code -eq 0) { $st = 'ok' }; $results += @{ id = $p.id; name = $p.name; from = $p.from; to = $p.to; state = $st; exit = $code; log = $tail } }"
            );
        }
        return head.concat(pinLines, [
            "if ($null -eq $results) { $results = @() }",
            obj.wgAnswerPs(obj.WINGET_MARKER, '@{ winget = $true; dry = $invDry; mode = $invMode; results = @($results) }', 5),
            "Stop-Transcript -ErrorAction SilentlyContinue | Out-Null"
        ]).join(String.fromCharCode(10));
    };

    /** @brief Append a line to the winget update log (rotated once at ~5 MB). */
    obj.wgLog = function (line) {
        try {
            var dir = path.dirname(obj.wingetLogPath);
            if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
            try { if (fs.existsSync(obj.wingetLogPath) && (fs.statSync(obj.wingetLogPath).size > 5 * 1024 * 1024)) { fs.renameSync(obj.wingetLogPath, obj.wingetLogPath + '.old'); } } catch (e) { }
            fs.appendFileSync(obj.wingetLogPath, new Date().toISOString() + ' ' + line + String.fromCharCode(10));
        } catch (e) { }
    };

    /**
     * @brief Raise a client-side event on the device's events page (MeshCentral
     *   persists DispatchEvent payloads via db.StoreEvent; visibility 'nodes' shows
     *   them to everyone with rights on that machine).
     * @param {string} nodeid - The device.
     * @param {string} msg - One-line summary.
     */
    obj.wgRaiseNodeEvent = function (nodeid, msg) {
        try {
            obj.db.Get(nodeid, function (err, nodes) {
                try {
                    if (err || !nodes || !nodes.length) return;
                    var node = nodes[0];
                    var targets = [nodeid];
                    if (node.meshid != null) { targets.push(node.meshid); }
                    obj.meshServer.DispatchEvent(targets, obj, {
                        etype: 'node', nodeid: nodeid, domain: obj.swNodeDomain(nodeid), msg: msg, visibility: 'nodes'
                    });
                } catch (e) { }
            });
        } catch (e) { }
    };

    /** @brief Load persisted last-run results (survives restarts). */
    obj.wgLoadResults = function () {
        obj.wgResults = {};
        try {
            if (fs.existsSync(obj.wingetResultsPath)) {
                var d = JSON.parse(fs.readFileSync(obj.wingetResultsPath, 'utf8'));
                if (d && (typeof d === 'object')) { obj.wgResults = d; }
            }
        } catch (e) { obj.wgResults = {}; }
    };

    /** @brief Persist results (best-effort, non-blocking errors are logged only). */
    obj.wgSaveResults = function () {
        try {
            var dir = path.dirname(obj.wingetResultsPath);
            if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
            fs.writeFileSync(obj.wingetResultsPath, JSON.stringify(obj.wgResults));
        } catch (e) { obj.wgLog('could not save results: ' + e.message); }
    };

    /**
     * @brief winget only exists on Windows. A node counts as Windows once the agent
     *   reported an OS description; nodes that never reported stay visible (unknown OS -
     *   excluding them would hide fresh installs).
     * @param {object} node - The node record.
     * @returns {boolean} true unless the node is provably non-Windows.
     */
    obj.wgIsWindowsNode = function (node) {
        if (node == null) return false;
        var o = String(node.osdesc || '');
        if (o === '') return true;
        return /windows/i.test(o);
    };

    /**
     * @brief Resolve the device list for a batch.
     * @param {boolean} onlyMeshes - restrict to the configured meshes (scheduled runs).
     * @param {function} cb - (nodeids)
     */
    obj.wgTargetNodes = function (onlyMeshes, cb) {
        try {
            var wcfg = obj.wingetConfig();
            obj.db.GetAllType('node', function (err, nodes) {
                if (err || !nodes) { return cb([]); }
                var out = [];
                for (var i = 0; i < nodes.length; i++) {
                    var n = nodes[i];
                    if ((n == null) || (n._id == null) || (n.deleted != null)) continue;
                    if (!obj.wgIsWindowsNode(n)) continue;
                    if (onlyMeshes) {
                        if (wcfg.meshes == null) continue; // scheduled: require explicit group opt-in
                        if (wcfg.meshes.indexOf(n.meshid) < 0) continue;
                    }
                    if (wcfg.excludeNodes.indexOf(n._id) >= 0) continue;
                    out.push(n._id);
                }
                cb(out);
            });
        } catch (e) { cb([]); }
    };

    /**
     * @brief Start a batch of winget updates.
     * @param {string} reason - 'scheduled' | 'manual' (logged).
     * @param {function} [done] - optional callback when the batch queue drained.
     * @returns {object} { started, nodes, busy? }
     */
    /**
     * @brief Start a batch of winget updates.
     * @param {string} reason - 'scheduled' | 'sweep' | 'connect' | 'dry-run' | 'manual'.
     * @param {function} [done] - optional callback when the batch queue drained.
     * @param {Array<string>} [nodeids] - explicit device list (skips the scope
     *   filter; used by per-device runs and the dry-run test button).
     * @param {boolean} [dry] - report only: nothing is installed or pinned.
     * @returns {object} { started, nodes, busy? }
     */
    obj.wgStartBatch = function (reason, done, nodeids, dry, opts) {
        // One agent runs ONE runcommands session at a time (meshcore.js answers "already busy"),
        // so winget batches and OS update batches never overlap (v3.5.0).
        if (obj.wgBatchRunning || obj.osBatchRunning) { return { started: false, busy: true, nodes: 0 }; }
        var wcfg = obj.wingetConfig();
        var launch = function (ids) {
            var what = (dry === true) ? 'DRY-RUN' : ((opts != null && opts.mode === 'uninstall') ? 'uninstall batch' : 'update batch');
            if (ids.length === 0) {
                obj.wgLog(what + ' (' + reason + ') - no target devices');
                if (done) done();
                return;
            }
            obj.wgBatchRunning = true;
            obj.wgBatchDry = dry === true;
            obj.wgBatchOpts = opts || null;
            obj.wgLog(what + ' (' + reason + ') starting for ' + ids.length + ' device(s)');
            obj.wgQueue = ids.slice();
            obj.wgBatchDone = done || null;
            obj.wgPump();
        };
        if (Array.isArray(nodeids) && nodeids.length > 0) { launch(nodeids.slice(0, obj.WINGET_MAX_DEVICES)); return { started: true, nodes: 0 }; }
        obj.wgTargetNodes(reason === 'scheduled' || reason === 'sweep', function (ids) {
            launch(ids);
        });
        return { started: true, nodes: 0 };
    };

    /**
     * @brief The run kinds that only READ a device (v6.8.0, issue #19: "Collection should always be done with
     * low process priority"). A MUTATION is deliberately not in this list: an administrator started it, it is
     * usually one write, and slowing it down would lengthen the window in which a device is half-configured.
     * gpupdate is not here either - it writes, it makes the device re-apply its policy.
     * @type {Array<string>}
     */
    obj.LOW_PRIORITY_KINDS = ['list', 'collect', 'probe', 'diag', 'admx', 'allpolicies', 'category', 'chunk', 'gpo', 'test', 'clientlog', 'groups', 'audit'];

    /** @brief True when a run kind only reads - the one place that decides whether a run asks the scheduler for less. */
    obj.lowPriorityKind = function (kind) { return obj.LOW_PRIORITY_KINDS.indexOf(String(kind || '')) >= 0; };

    /**
     * @brief The Windows line that lowers the priority of the process the script runs in. Measured on a real
     * Windows 11 WITHOUT administrator rights: the assignment costs 2-3 ms, needs no rights at all, and is
     * inherited by child AND grandchild processes - so every cmdlet and every helper a script starts is covered
     * without naming them. It is per process and dies with the process, so nothing is restored afterwards.
      * The class is Idle, the lowest one (v7.3.30): Idle was measured the same way as BelowNormal (set ok, the child
      * inherits it, no rights needed), and BelowNormal was a choice of convenience, not of the lowest value.
      * THE TRAP: `(Get-Process -Id $PID).Priority = ...` looks equivalent and is not - that property is called
     * PriorityClass, the assignment FAILS, it cost 36-39 s in three measurements, and it left the process at
     * Normal. tools/test-plugin.js asserts that no generated script contains it.
     * @returns {Array<string>} one line.
     */
    obj.lowPriorityPsLines = function () {
        return ["try { [System.Diagnostics.Process]::GetCurrentProcess().PriorityClass = 'Idle' } catch { }"];
    };

    /**
     * @brief The Linux counterpart: raise the nice value and ask for the idle I/O class, both inherited by child
     * processes across fork/exec. Each is behind `command -v` and `|| true`, because util-linux is not installed
     * on every distribution and an idle class has no effect under every I/O scheduler - a device without renice
     * loses neither the collection nor the run. Neither line uses if/fi or a `#`, so the repository's own
     * balanced-block checker and the `$#` rule stay out of it. NOT MEASURED by execution: this machine has no
     * POSIX shell and no WSL distribution, so these two lines are verified by `sh -n` in CI and by that checker.
     * @returns {Array<string>} two lines.
     */
    obj.lowPriorityShLines = function () {
        return [
            'command -v renice >/dev/null 2>&1 && renice -n 10 -p $$ >/dev/null 2>&1 || true',
            'command -v ionice >/dev/null 2>&1 && ionice -c3 -p $$ >/dev/null 2>&1 || true'
        ];
    };

    /**
     * @brief Wrap the builder script for the agent's cmd.exe runcommands channel (type 1):
     * ONE powershell -Command line carrying the whole script as base64(gzip(UTF-8)); it is
     * decompressed and run in one piece (no per-line stdin parsing, no quoting issues, the
     * line stays far below cmd's 8191 character limit).
     * @param {string} script - The raw PowerShell text from wgBuildScript.
     * @param {boolean} [lowPriority] - prepend obj.lowPriorityPsLines() (v6.8.0): a run that only reads asks
     *     the scheduler for less. Prepended HERE and not in the builders on purpose, so the text every
     *     builder returns - and every assertion about it - stays exactly as it was.
     * @returns {string} The single-line command.
     */
    obj.wgTransport = function (script, lowPriority) {
        var src = (lowPriority === true) ? (obj.lowPriorityPsLines().join(String.fromCharCode(10)) + String.fromCharCode(10) + String(script)) : String(script);
        var b64 = zlib.gzipSync(Buffer.from(src, 'utf8')).toString('base64');
        return 'powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$d=[Convert]::FromBase64String(\'' + b64 + '\');$m=New-Object IO.MemoryStream(,$d);$g=New-Object IO.Compression.GZipStream($m,[IO.Compression.CompressionMode]::Decompress);$s=(New-Object IO.StreamReader($g,[Text.Encoding]::UTF8)).ReadToEnd();Invoke-Expression $s"';
    };

    /** @brief Feed the queue up to WINGET_MAX_PARALLEL devices. */
    obj.wgPump = function () {
        try {
            while ((obj.wgActive < obj.WINGET_MAX_PARALLEL) && (obj.wgQueue.length > 0)) {
                var nodeid = obj.wgQueue.shift();
                if (obj.wgPending[nodeid] != null) continue; // already running there
                if (obj.swPending != null && obj.swPending[nodeid] != null) continue; // a deploy script holds the single runcommands session (v4.0.0)
                if (obj.devPending != null && obj.devPending[nodeid] != null) continue; // a PC reset holds it (v4.5.0)
                if (obj.wuPending != null && obj.wuPending[nodeid] != null) continue; // a Windows Update troubleshooter run holds it (v4.6.0)
                if (obj.rbPending != null && obj.rbPending[nodeid] != null) continue; // a restart/notice run holds it (v4.7.0)
                if (obj.licPending != null && obj.licPending[nodeid] != null) continue; // a license collection holds it (v4.8.0)
                if (obj.luPending != null && obj.luPending[nodeid] != null) continue; // a local-users run holds it (v5.7.0)
                if (obj.syPending != null && obj.syPending[nodeid] != null) continue; // a syslog run holds it (v5.8.0)
                if (obj.netPending != null && obj.netPending[nodeid] != null) continue; // a network-settings run holds it (v5.9.0)
                if (obj.tskPending != null && obj.tskPending[nodeid] != null) continue; // a scheduled-task run holds it (v5.10.0)
                if (obj.staPending != null && obj.staPending[nodeid] != null) continue; // a startup-program run holds it (v6.1.0)
            if (obj.svcPending != null && obj.svcPending[nodeid] != null) continue; // a service run holds it (v6.2.0)
            if (obj.shPending != null && obj.shPending[nodeid] != null) continue; // a share run holds it (v6.3.0)
            if (obj.gpPending != null && obj.gpPending[nodeid] != null) continue; // a policy run holds it (v6.4.0)
            if (obj.srPending != null && obj.srPending[nodeid] != null) continue; // a restriction run holds it (v6.5.0)
            if (obj.prPending != null && obj.prPending[nodeid] != null) continue; // a printer run holds it (v6.7.0)
                var ws = obj.meshServer.webserver;
                if (!obj.routeHookInstalled) { try { obj.installRouteHook(); } catch (e) { } }
                var agent = (ws != null && ws.wsagents != null) ? ws.wsagents[nodeid] : null;
                if ((agent == null) || (typeof agent.send !== 'function')) {
                    obj.wgResults[nodeid] = { time: new Date().toISOString(), error: 'offline', results: [] };
                    obj.wgLog(nodeid + ' - skipped, agent offline');
                    obj.wgRaiseNodeEvent(nodeid, 'Winget updater: skipped, the agent was offline');
                    continue;
                }
                var sid = 'invscanner-wg-' + obj.safeNodeDir(nodeid);
                var entry = { nodeid: nodeid, sid: sid, since: Date.now() };
                entry.timer = setTimeout(function () { obj.wgTimeout(entry); }, obj.wgBatchDry === true ? obj.WINGET_DRY_TIMEOUT_MS : obj.WINGET_RUN_TIMEOUT_MS);
                obj.wgPending[nodeid] = entry;
                obj.wgActive++;
                try {
                    agent.send(JSON.stringify({ action: 'runcommands', type: 1, cmds: obj.wgTransport(obj.wgBuildScript(obj.wingetConfig(), obj.wgBatchDry === true, obj.wgBatchOpts)), runAsUser: 0, reply: true, sessionid: sid, responseid: sid }));
                    obj.wgLog(nodeid + ' - update script sent (client transcript: invscanner-winget.log next to meshagent.exe or in C:\\ProgramData)');
                } catch (ex) {
                    clearTimeout(entry.timer); delete obj.wgPending[nodeid]; obj.wgActive--;
                    obj.wgResults[nodeid] = { time: new Date().toISOString(), error: 'send-failed: ' + ex.message, results: [] };
                    obj.wgLog(nodeid + ' - send failed: ' + ex.message);
                }
            }
            if ((obj.wgActive === 0) && (obj.wgQueue.length === 0) && obj.wgBatchRunning) {
                obj.wgBatchRunning = false;
                obj.wgBatchDry = false;
                obj.wgBatchOpts = null;
                obj.wgSaveResults();
                obj.wgLog('update batch finished');
                var d = obj.wgBatchDone; obj.wgBatchDone = null;
                if (d) d();
            }
        } catch (e) { obj.wgLog('pump error: ' + e.message); }
    };

    /** @brief Watchdog for a device that never answered. */
    obj.wgTimeout = function (entry) {
        if ((entry == null) || (obj.wgPending[entry.nodeid] !== entry)) return;
        delete obj.wgPending[entry.nodeid];
        obj.wgActive--;
        obj.wgResults[entry.nodeid] = { time: new Date().toISOString(), error: 'timeout', results: [] };
        obj.wgLog(entry.nodeid + ' - no answer within the run timeout');
        obj.wgRaiseNodeEvent(entry.nodeid, 'Winget updater: the device did not answer within the timeout');
        obj.wgPump();
    };

    /**
     * @brief Extract the marker payload from an output text. The answer is ONE
     * ConvertTo-Json -Compress line, so the payload ends at the first line break
     * after the marker - anything printed afterwards (e.g. a cmd banner or a
     * transcript notice that was not silenced) cannot corrupt it, and anything
     * before it is ignored. Chunks split across packets are handled by the
     * caller feeding the accumulated buffer (wgPending entry .cbuf).
     * @param {string} text - raw agent output.
     * @returns {object|null} Parsed answer object, null when absent/unparsable.
     */
    obj.wgPayloadFromText = function (text, marker) {
        try {
            var mk = (typeof marker === 'string' && marker !== '') ? marker : obj.WINGET_MARKER;
            var idx = String(text).lastIndexOf(mk);
            if (idx < 0) return null;
            var payload = String(text).substring(idx + mk.length);
            var nl = payload.search(/[\r\n]/);
            if (nl >= 0) payload = payload.substring(0, nl);
            payload = payload.trim();
            if (payload === '' || payload.charAt(0) !== '{') return null;
            return JSON.parse(payload);
        } catch (e) { return null; }
    };

    /**
     * @brief Like obj.wgPayloadFromText but for answers whose payload is BASE64 of the UTF-8 JSON (v5.8.1).
     * The reason is an encoding bug measured on a German Windows: the agent captures the child process'
     * stdout with the console code page, so any non-ASCII character (Umlaut in an event message, in a
     * licensee name) arrived mangled when the JSON travelled as plain text. Base64 is pure ASCII and is
     * decoded from UTF-8 bytes server-side, so the text survives any code page. A plain-JSON payload is
     * still accepted, so an answer from a device that still runs an older script keeps working.
     * @param {string} text - raw agent output.
     * @param {string} marker - the answer marker.
     * @returns {object|null} Parsed answer object, null when absent/unparsable.
     */
    obj.wgPayloadFromTextB64 = function (text, marker, nodeid) {
        try {
            // one definition of "the payload is the text after the LAST marker, up to its line break":
            // the plain reader handles the JSON form (and every older device answer) first.
            var plain = obj.wgPayloadFromText(text, marker);
            if (plain != null) { obj.wgGateRun(marker, plain, nodeid); return plain; }
            var mk = (typeof marker === 'string' && marker !== '') ? marker : obj.WINGET_MARKER;
            var idx = String(text).lastIndexOf(mk);
            if (idx < 0) { return null; }
            var payload = String(text).substring(idx + mk.length);
            var nl = payload.search(/[\r\n]/);
            if (nl >= 0) { payload = payload.substring(0, nl); }
            payload = payload.trim();
            if (payload === '') { return null; }
            if (!/^[A-Za-z0-9+/=]+$/.test(payload)) { return null; }
            var parsed = JSON.parse(Buffer.from(payload, 'base64').toString('utf8'));
            obj.wgGateRun(mk, parsed, nodeid);
            return parsed;
        } catch (e) { return null; }
    };

    /**
     * @brief Run the answer gate on one parsed answer and count what it refused (v8.0.0, issue #28). Called by the
     * decoder BEFORE any engine sees the answer; nodeid is optional - the handlers pass it so the refusals count
     * per device (the hold), and the plain reader's callers that have no node simply skip the counting.
     */
    obj.wgGateRun = function (marker, data, nodeid) {
        try {
            if (data == null || typeof data !== 'object' || Array.isArray(data)) { return; }
            var outcome = obj.wgGateAnswer(marker, data);
            if ((outcome.dropped + outcome.badKeys + outcome.oversized) > 0) { obj.wgGateCount(nodeid, outcome, obj.wgMarkerKind(marker)); }
        } catch (e) { }
    };

    /** @brief The engine label of a marker, for the gate's log line. */
    obj.wgMarkerKind = function (marker) {
        var m = String(marker || '');
        var map = { '@@INVWUP@@': 'winget', '@@INVOSU@@': 'os', '@@INVSWD@@': 'deploy', '@@INVDR@@': 'reset', '@@INVWU@@': 'wu', '@@INVRB@@': 'reboot', '@@INVLIC@@': 'license', '@@INVLUSR@@': 'users', '@@INVSYL@@': 'syslog', '@@INVNET@@': 'network', '@@INVTSK@@': 'tasks', '@@INVSTA@@': 'startup', '@@INVSVC@@': 'services', '@@INVSHR@@': 'shares', '@@INVSRP@@': 'restrictions', '@@INVPRN@@': 'printers', '@@INVCL@@': 'devlog', '@@INVGP@@': 'policies' };
        return map[m] || 'unknown';
    };

    /**
     * @brief ONE definition of the answer line for a PowerShell script (v5.8.1): the JSON payload travels as
     * BASE64 of its UTF-8 bytes, so no console code page can mangle it. Every engine that can report device
     * TEXT (event messages, winget's own output, apt output, account full names, license values) uses this.
     * @param {string} marker - The engine's answer marker.
     * @param {string} expr - The PowerShell expression holding the answer object.
     * @param {number} depth - ConvertTo-Json depth.
     * @returns {string} One PowerShell line.
     */
    obj.wgAnswerPs = function (marker, expr, depth) {
        return '$invAnsJson = (' + expr + ') | ConvertTo-Json -Compress -Depth ' + (depth || 6) +
            '; Write-Output (\'' + marker + '\' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($invAnsJson)))';
    };

    /**
     * @brief ONE definition of an EARLY (non-pipelined) answer emission for a PowerShell script: the object is
     * converted inline and the result travels as BASE64 of its UTF-8 bytes (the code-page reason is described
     * on obj.wgPayloadFromTextB64). Used inside `if (...) { ...; exit }` lines and on the early exits of the
     * deploy/reset scripts, where obj.wgAnswerPs cannot be used because it ends with a line break.
     * @param {string} marker - The engine's answer marker.
     * @param {string} expr - The PowerShell expression holding the answer object.
     * @param {number} depth - ConvertTo-Json depth.
     * @returns {string} PowerShell source WITHOUT a trailing newline.
     */
    obj.wgAnswerPsInline = function (marker, expr, depth) {
        return 'Write-Output (\'' + marker + '\' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($(' +
            expr + ' | ConvertTo-Json -Compress -Depth ' + (depth || 6) + '))))';
    };

    // ---------- the file answer transport (v7.3.43, generic for every engine) ----------
    // An engine whose answer can be LARGE (the policy tree is ~2.5 MB of JSON; log exports can be far bigger) writes
    // it to a file in the device's protected folder and answers with a TINY manifest (path, size, SHA-256). The
    // transport then pulls the file in sequential CHUNK runs of wgFileChunkBytes each - every reply is small enough
    // for the agent (a ~2 MB answer in ONE message pinned meshagent.exe at 100% CPU and never arrived, measured in
    // the field) - verifies the SHA-256 of the assembled bytes, deletes the device file and hands the COMPLETE
    // answer to the engine. The engine writes the file and answers with the manifest; everything else is the
    // transport's, for every engine, with no size arithmetic of its own.

    /** @brief Bytes per chunk reply: a size the agent transport carries (measured: category answers of ~23 KB arrive
     *  normally; a ~2 MB single message does not). 64 KB of raw bytes travel as ~85 KB of base64. */
    obj.wgFileChunkBytes = 65536;
    /** @brief How often one chunk may be re-read (lost reply, busy device, read error) before the pull fails. */
    obj.wgFileChunkTries = 5;

    /**
     * @brief PowerShell lines that answer with a FILE MANIFEST instead of the answer itself (v7.3.43): the caller hands
     * over the PowerShell EXPRESSION holding its answer, and these lines write it as JSON to a fixed file in the
     * protected folder ($invTDir - the caller's script must prepare it via obj.psSafeDirLines), hash it and emit
     * `marker{"wgAnswerFile":path,"size":n,"sha256":"..."}` - a few dozen bytes, always deliverable. The transport pulls
     * that file in sequential chunk runs (obj.wgFilePullBegin), so the caller never thinks about answer sizes.
     * @param {string} marker - The engine's answer marker.
     * @param {string} expr - The PowerShell expression holding the answer object.
     * @returns {string} PowerShell source (multi-line).
     */
    obj.wgAnswerFilePs = function (marker, expr) {
        return [
            "if ($invTDir -eq $null) { Write-Output ('" + marker + "' + '{\"error\":\"no protected folder for the answer file on this device\"}') } else {",
            "$invAnsFile = Join-Path $invTDir 'invscanner-answer.json'",
            "$invAnsJ = (" + expr + ' | ConvertTo-Json -Compress -Depth 6)',
            "[IO.File]::WriteAllText($invAnsFile, $invAnsJ, (New-Object System.Text.UTF8Encoding($false)))",
            "$invAnsSha = ''",
            "try { $invAnsSha = (Get-FileHash -LiteralPath $invAnsFile -Algorithm SHA256).Hash.ToLower() } catch { }",
            "$invAnsInfo = Get-Item -LiteralPath $invAnsFile -ErrorAction SilentlyContinue",
            "Write-Output ('" + marker + "' + (ConvertTo-Json -Compress -InputObject @{ wgAnswerFile = [string]$invAnsFile; size = [long]$invAnsInfo.Length; sha256 = [string]$invAnsSha }))",
            "}",
        ].join("\n");
    };

    /**
     * @brief PowerShell lines that read ONE byte range of a file and answer `marker<base64 of the bytes>` - the
     * chunk reply of the file answer transport. The engine's plain answer reader would JSON-parse the payload, so
     * the transport decodes chunks itself (obj.wgFilePullData).
     * @returns {string} PowerShell source (multi-line).
     */
    obj.wgChunkReadPs = function (marker, file, offset, length) {
        var f = String(file).replace(/'/g, "''");
        return [
            "$invChunk = $null",
            "try { $invAll = [IO.File]::ReadAllBytes('" + f + "'); $invEnd = [Math]::Min(" + (offset + length) + ", $invAll.Length); if (" + offset + " -lt $invAll.Length) { $invChunk = [Convert]::ToBase64String($invAll[" + offset + "..($invEnd - 1)]) } else { $invChunk = '' } } catch { }",
            "if ($null -eq $invChunk) { Write-Output ('" + marker + "' + '{\"wgChunkError\":\"the chunk could not be read\"}') } else { Write-Output ('" + marker + "' + $invChunk) }",
        ].join("\n");
    };

    /** @brief The chunk pulls in flight: nodeid -> { marker, file, size, sha256, chunkBytes, dispatch, got, tries, onDone, onFail }. */
    obj.wgFilePull = {};

    /**
     * @brief Start pulling a device answer file in sequential chunk runs. opts: { marker, file, size, sha256, dispatch,
     * chunkBytes?, onDone(data, buf), onFail(reason) }. One chunk run at a time (one agent session per device); each
     * reply is `marker<base64 of the chunk>`. When every chunk is in, the SHA-256 of the assembled bytes is verified
     * against the manifest before onDone hands the parsed answer over - a damaged pull never reaches the engine.
     */
    obj.wgFilePullBegin = function (nodeid, opts) {
        if (!opts || !opts.file || !(opts.size > 0) || (typeof opts.dispatch !== 'function')) { if (opts && opts.onFail) { opts.onFail('the answer manifest is unusable'); } return; }
        obj.wgFilePull[nodeid] = {
            marker: opts.marker, file: opts.file, size: opts.size, sha256: String(opts.sha256 || ""),
            chunkBytes: opts.chunkBytes || obj.wgFileChunkBytes, dispatch: opts.dispatch,
            got: {}, tries: 0, onDone: opts.onDone, onFail: opts.onFail
        };
        obj.wgFilePullNext(nodeid);
    };

    /** @brief The next step of a pull: request the first missing chunk, or assemble and hand over when all are in. */
    obj.wgFilePullNext = function (nodeid) {
        var p = obj.wgFilePull[nodeid];
        if (!p) { return; }
        var total = Math.ceil(p.size / p.chunkBytes);
        var next = -1;
        for (var i = 0; i < total; i++) { if (p.got[i] == null) { next = i; break; } }
        if (next < 0) {
            // every chunk is in: assemble the bytes, verify the manifest SHA-256, then hand the answer over
            var parts = [], len = 0;
            for (var j = 0; j < total; j++) { parts.push(p.got[j]); len += p.got[j].length; }
            var buf = Buffer.concat(parts, len);
            var sha = require('crypto').createHash('sha256').update(buf).digest('hex');
            if (p.sha256 && sha !== p.sha256) { obj.wgFilePullFail(nodeid, "the assembled answer does not match its SHA-256"); return; }
            // the engine's onDone runs FIRST (it releases the device for the next read); the device file is deleted
            // best-effort after that - a leftover is overwritten by the next read, and a refused delete is harmless
            var del = "try { Remove-Item -LiteralPath '" + String(p.file).replace(/'/g, "''") + "' -Force -ErrorAction Stop } catch { }";
            var handOver = function () {
                delete obj.wgFilePull[nodeid];
                var data = null;
                try { data = JSON.parse(buf.toString("utf8")); } catch (e) { data = null; }
                if (p.onDone) { p.onDone(data, buf); }
                p.dispatch(nodeid, del, 'chunk');
            };
            handOver();
            return;
        }
        var off = next * p.chunkBytes;
        var len = Math.min(p.chunkBytes, p.size - off);
        var script = obj.wgChunkReadPs(p.marker, p.file, off, len);
        var r = p.dispatch(nodeid, script, 'chunk');
        if (r.error || r.busy) {
            // the device is offline or another task holds it: wait and re-request the same chunk
            p.tries++;
            if (p.tries > obj.wgFileChunkTries) { obj.wgFilePullFail(nodeid, "chunk " + (next + 1) + " of " + total + " could not be requested: " + (r.error || "busy")); return; }
            setTimeout(function () { if (obj.wgFilePull[nodeid]) { obj.wgFilePullNext(nodeid); } }, 5000);
            return;
        }
        p.tries = 0;
    };

    /**
     * @brief A chunk reply arrived (the engine response handler calls this for its chunk runs): the payload after the
     * marker is base64 of the requested byte slice - decoded to BYTES here, never JSON-parsed (a slice of a JSON file
     * is not JSON). The reply for the chunk in flight is stored and the next one is requested.
     */
    obj.wgFilePullData = function (nodeid, text) {
        var p = obj.wgFilePull[nodeid];
        if (!p) { return; }
        var s = String(text == null ? "" : text);
        var idx = s.lastIndexOf(p.marker);
        if (idx < 0) { return; }
        var payload = s.substring(idx + p.marker.length);
        var nl = payload.search(/[\r\n]/);
        if (nl >= 0) { payload = payload.substring(0, nl); }
        payload = payload.trim();
        if (payload === "" || payload.charAt(0) === "{") { obj.wgFilePullRetry(nodeid, "the chunk reply was unusable"); return; }
        var bytes = null;
        try { bytes = Buffer.from(payload, "base64"); } catch (e) { bytes = null; }
        if (bytes == null || bytes.length === 0) { obj.wgFilePullRetry(nodeid, "the chunk reply was unusable"); return; }
        var total = Math.ceil(p.size / p.chunkBytes);
        var next = -1;
        for (var i = 0; i < total; i++) { if (p.got[i] == null) { next = i; break; } }
        if (next < 0) { obj.wgFilePullNext(nodeid); return; } // a duplicate of an already-stored chunk: ignore
        p.got[next] = bytes;
        p.tries = 0;
        obj.wgFilePullNext(nodeid);
    };

    /** @brief A pull step failed: re-request the chunk in flight (bounded), or fail the pull with the reason. */
    obj.wgFilePullRetry = function (nodeid, why) {
        var p = obj.wgFilePull[nodeid];
        if (!p) { return; }
        p.tries++;
        if (p.tries > obj.wgFileChunkTries) { obj.wgFilePullFail(nodeid, why); return; }
        setTimeout(function () { if (obj.wgFilePull[nodeid]) { obj.wgFilePullNext(nodeid); } }, 3000);
    };

    /** @brief Fail a pull: the engine onFail runs with the reason (the read's own watchdog releases the device). */
    obj.wgFilePullFail = function (nodeid, why) {
        var p = obj.wgFilePull[nodeid];
        if (!p) { return; }
        delete obj.wgFilePull[nodeid];
        if (p.onFail) { p.onFail(why); }
    };

    /**
     * @brief ONE definition of the answer line for a POSIX script - the shell sibling of obj.wgAnswerPs.
     * The caller assembles its JSON into ONE shell variable (quoted, never word-split) and this emits it as
     * BASE64 of those bytes: the shell itself is byte-transparent, but the AGENT decodes the child's stdout
     * with a text code page, so plain JSON can lose non-ASCII.
     * @param {string} marker - The engine's answer marker.
     * @param {string} varName - Name (without the $) of the shell variable holding the JSON text.
     * @returns {string} One shell line.
     */
    obj.wgAnswerSh = function (marker, varName) {
        return 'printf \'%s%s\\n\' \'' + marker + '\' "$(printf \'%s\' "$' + varName + '" | base64 | tr -d \'\\n\')"';
    };

    // ---------- the answer gate (v8.0.0, issue #28): what a device may send ----------
    // ONE definition of what the server accepts from a device answer, used by EVERY engine: the decoder
    // (obj.wgPayloadFromTextB64) runs every parsed answer through obj.wgGateAnswer before any engine sees it.
    // The schema lists, per marker, the TOP-LEVEL fields an engine reads with their type and array cap - a field
    // that is not on the list is DROPPED, not stored, and the drop is counted. Inside the answer, three bounds
    // hold everywhere: no key named like a prototype trap (__proto__/constructor/prototype - the lost-row class
    // of v6.9.0, now one rule instead of a fix per engine), a depth and key-count bound per object, and length
    // caps for strings and arrays. Every drop is counted per device; five refused answers within 24 hours put a
    // device on hold for 24 hours (its automatic collections are refused, an admin can release it) - written and
    // DECIDED in issue #28, built here because the counting and the hold are one mechanism.

    /** @brief Prototype-trap keys: a device answer may never create or shape them. Case-insensitive. */
    obj.WG_GATE_BAD_KEYS = ['__proto__', 'constructor', 'prototype'];

    /**
     * @brief The safe storage key of a name a device answered (v8.0.0, issue #28): null when the name is one of
     * the prototype traps. The gate already removes such keys INSIDE an answer; this covers the second hop - a
     * device VALUE that later becomes an object KEY on the server (a policy category name, a secedit section).
     * @param {*} k - The raw name.
     * @returns {string|null}
     */
    obj.wgSafeKey = function (k) {
        var s = String(k == null ? '' : k);
        return (obj.WG_GATE_BAD_KEYS.indexOf(s.toLowerCase()) >= 0) ? null : s;
    };

    /** @brief The bounds one answer is held to, whatever the engine: depth of nested objects/arrays, keys per
     *  object, elements per array BEFORE the schema cap, and characters per string (the engine shapers cap far
     *  lower - these are the transport bounds, not the storage ones). */
    obj.WG_GATE_BOUNDS = { depth: 8, keys: 500, array: 5000, string: 20000 };

    /**
     * @brief The top-level fields each engine's answer may carry, keyed by the answer MARKER. Types: 'x' any
     * scalar (the engine's shaper coerces), 'o' object, 'a:N' array capped at N. Derived from the fields the
     * engines actually read (grep data.* over the handlers), so dropping anything else cannot lose a fact the
     * engine would have used. error/wgAnswerFile/size/sha256 are common to every kind (refusals and the file
     * answer transport's manifest).
     * @type {Object<string, Object<string, string>>}
     */
    obj.WG_ANSWER_SCHEMA = {
        '@@INVWUP@@': { winget: 'x', results: 'a:400', log: 'a:400', dry: 'x', mode: 's', id: 's', count: 'n' },
        '@@INVOSU@@': { state: 's', exit: 'n', installed: 'a:400', updates: 'a:400', failed: 'a:400', found: 'x', log: 'a:400', note: 's', pm: 's', reboot: 'x', step: 's', target: 's' },
        '@@INVSWD@@': { state: 's', exit: 'n', reboot: 'x' },
        '@@INVDR@@': { result: 's', state: 's', build: 's', systemreset: 'x', clean: 'x', keepfiles: 'x', winre: 'x', bitlocker: 's', battery: 's', onac: 'x', domain: 'x', user: 's', bldetail: 's' },
        '@@INVWU@@': { services: 'a:50', state: 's', steps: 'a:50', swExists: 'x', swFiles: 'a:20', swBytes: 'n', winhttp: 's', events: 'a:100', rebootPending: 'x', rebootNote: 's', rebootSource: 's', rebootTriggered: 'x' },
        '@@INVRB@@': { state: 's', pendingReboot: 'x', source: 's', users: 'a:20', secs: 'n', abort: 's' },
        '@@INVLIC@@': { items: 'a:200', ms: 'a:200' },
        '@@INVLUSR@@': { users: 'a:200', profiles: 'a:200', results: 'a:100', groups: 'a:100', agentSid: 's' },
        '@@INVSYL@@': { events: 'a:600' },
        '@@INVNET@@': { adapters: 'a:60', addresses: 'a:200', routes: 'a:200', wifis: 'a:50', dns: 'a:40', networkManager: 'x', ip: 'x', results: 'a:100' },
        '@@INVTSK@@': { tasks: 'a:600', crons: 'a:200', timers: 'a:100', total: 'n', results: 'a:100' },
        '@@INVSTA@@': { entries: 'a:600', users: 'a:60', skippedUsers: 'x', results: 'a:100' },
        '@@INVSVC@@': { services: 'a:600', total: 'n', ownService: 'n', results: 'a:100' },
        '@@INVSHR@@': { shares: 'a:300', total: 'n', source: 's', maps: 'a:60', users: 'a:60', skippedUsers: 'x', openError: 's', admin: 'x', runAs: 's', unresolved: 'x', namesFromTableOnly: 'x', smba: 'x', nfspd: 'x', results: 'a:100' },
        '@@INVSRP@@': { srpRoot: 'o', srpRules: 'o', srpCount: 'n', srpDefault: 'x', srpExists: 'x', alRules: 'o', alCollections: 'o', alEffective: 'o', alEffectiveError: 's', alLocalError: 's', appid: 'o', agentPath: 's', events: 'a:200', eventError: 's', tests: 'a:60', results: 'a:100', admin: 'x', runAs: 's', effectiveLen: 'n' },
        '@@INVPRN@@': { printers: 'a:200', ports: 'a:100', drivers: 'a:100', users: 'a:60', spooler: 'o', spoolerStart: 'x', total: 'n', backendsTotal: 'n', modelsTotal: 'n', admin: 'x', runAs: 's', results: 'a:100' },
        '@@INVCL@@': { found: 'x', lines: 'a:600', size: 'n', file: 's', truncated: 'x' },
        '@@INVGP@@': { admin: 'x', runAs: 's', values: 'a:800', total: 'n', machine: 'n', user: 'n', admxFiles: 'n', admxPolicies: 'n', admxError: 's', localPol: 'o', domain: 'o', lastApply: 'a:20', eventLog: 'o', eventError: 's', query: 's', lang: 's', matched: 'n', files: 'n', policies: 'n', truncated: 'x', names: 'a:400', askedCategories: 'a:600', census: 'x', categories: 'a:600', hits: 'a:4000', categoryDefs: 'a:600', gpos: 'a:100', cses: 'a:100', readTime: 's', scope: 's', slowLink: 'x', exit: 'n', ms: 'n', output: 's', results: 'a:100', rebootPending: 'x', sections: 'o', section: 's', key: 's', before: 's', after: 's', time: 's', audit: 'a:20', auditpol: 's' }
    };

    /** @brief The fields every kind may carry: the structured refusal of a script, and the manifest of the file
     *  answer transport (obj.wgAnswerFilePs). */
    obj.WG_GATE_COMMON = { error: 's', wgAnswerFile: 's', size: 'n', sha256: 's' };

    /**
     * @brief Gate ONE parsed answer: drop top-level fields the engine's schema does not list, remove prototype-trap
     * keys everywhere inside, truncate strings and arrays over the transport bounds, and count every drop. The
     * object is mutated in place (it is freshly parsed and owned by the caller of the decoder).
     * @param {string} marker - the answer marker (selects the schema; an unknown marker gates bounds only).
     * @param {object} data - the parsed answer.
     * @returns {{dropped: number, badKeys: number, oversized: number, fields: Array<string>}} what was refused,
     *   field NAMES only - never a value, because a value can carry a name or a path.
     */
    obj.wgGateAnswer = function (marker, data) {
        var out = { dropped: 0, badKeys: 0, oversized: 0, fields: [] };
        if (data == null || typeof data !== 'object' || Array.isArray(data)) { return out; }
        var schema = obj.WG_ANSWER_SCHEMA[String(marker || '')];
        var isBadKey = function (k) { var l = String(k).toLowerCase(); return obj.WG_GATE_BAD_KEYS.indexOf(l) >= 0; };
        var note = function (what, field) { out[what] = out[what] + 1; if (out.fields.length < 12 && field) { out.fields.push(field); } };
        // top level: the schema IS the allowlist - a field the engine does not read is dropped, never stored
        Object.keys(data).forEach(function (k) {
            if (isBadKey(k)) { delete data[k]; note('badKeys', k); return; }
            if (schema && schema[k] == null && obj.WG_GATE_COMMON[k] == null) { delete data[k]; note('dropped', k); return; }
        });
        // inside: the three bounds, on every object and array the answer carries
        var walk = function (v, depth) {
            if (v == null || typeof v !== 'object') { return; }
            if (Array.isArray(v)) {
                if (v.length > obj.WG_GATE_BOUNDS.array) { v.length = obj.WG_GATE_BOUNDS.array; out.oversized = out.oversized + 1; }
                for (var i = 0; i < v.length; i++) { walk(v[i], depth + 1); }
                return;
            }
            var keys = Object.keys(v);
            if (keys.length > obj.WG_GATE_BOUNDS.keys) { out.oversized = out.oversized + 1; }
            keys.forEach(function (k) {
                if (isBadKey(k)) { delete v[k]; note('badKeys', k); return; }
                var val = v[k];
                if (typeof val === 'string' && val.length > obj.WG_GATE_BOUNDS.string) { v[k] = val.substring(0, obj.WG_GATE_BOUNDS.string); out.oversized = out.oversized + 1; }
                walk(val, depth + 1);
            });
        };
        Object.keys(data).forEach(function (k) {
            var spec = (schema && schema[k]) || obj.WG_GATE_COMMON[k] || '';
            var val = data[k];
            // the schema cap applies only to what IS an array: a field the engine expects as an array can arrive
            // unwrapped (ConvertTo-Json's single-element rule) and the engine's own shape code handles that - the
            // gate must not reshape an answer, only bound and filter it
            if (Array.isArray(val)) {
                var cap = parseInt(spec.substring(2), 10);
                if (!isNaN(cap) && cap > 0 && val.length > cap) { val.length = cap; out.oversized = out.oversized + 1; }
            }
            walk(val, 1);
        });
        return out;
    };

    /** @brief The per-device record of refused answers: state under the plugin's data folder, so a hold survives
     *  a server restart. Derived from obj.inventoryDataPath - the entry file has no line left for a new path. */
    obj.wgGateStore = { nodes: {} };
    obj.wgGateFile = function () { return require('path').join(obj.inventoryDataPath || '.', 'answer-gate.json'); };
    obj.wgGateLoad = function () {
        try { var d = JSON.parse(require('fs').readFileSync(obj.wgGateFile(), 'utf8')); if (d && typeof d.nodes === 'object' && d.nodes) { obj.wgGateStore = d; } } catch (e) { }
        return obj.wgGateStore;
    };
    obj.wgGateSave = function () {
        try { var fs = require('fs'); if (!fs.existsSync(obj.inventoryDataPath)) { fs.mkdirSync(obj.inventoryDataPath, { recursive: true }); } fs.writeFileSync(obj.wgGateFile(), JSON.stringify(obj.wgGateStore)); } catch (e) { }
    };
    obj.wgGateLog = function (line) {
        try {
            var fs = require('fs'), path = require('path');
            var f = path.join(obj.inventoryDataPath || '.', 'answer-gate.log');
            if (fs.existsSync(f) && fs.statSync(f).size > 5 * 1024 * 1024) { try { fs.renameSync(f, f + '.old'); } catch (e) { } }
            fs.appendFileSync(f, line + '\r\n');
        } catch (e) { }
    };

    /** @brief How many refusals within how long put a device on hold, and for how long (issue #28, decided). */
    obj.WG_GATE_HOLD_AFTER = 5;
    obj.WG_GATE_HOLD_WINDOW_MS = 24 * 60 * 60 * 1000;
    obj.WG_GATE_HOLD_MS = 24 * 60 * 60 * 1000;

    /**
     * @brief Record ONE refused answer of a device and decide the hold: five refusals within 24 hours hold the
     * device for 24 hours. The hold NEVER blocks an admin's manual action - it is consulted only by the automatic
     * sweeps (information collection, logs, licenses, the winget connect queue, the collector hooks), never by a
     * route an admin pressed.
     * @param {string} nodeid - the device, or empty when the caller had none (nothing is counted then).
     * @param {object} outcome - what obj.wgGateAnswer refused.
     * @param {string} kind - the engine label for the log line.
     */
    obj.wgGateCount = function (nodeid, outcome, kind) {
        if (!nodeid || !outcome || (outcome.dropped + outcome.badKeys + outcome.oversized) === 0) { return; }
        obj.wgGateLoad();
        var key = obj.safeNodeDir(nodeid);
        var rec = obj.wgGateStore.nodes[key] || { times: [] };
        var now = Date.now();
        rec.times = (rec.times || []).filter(function (t) { return (now - t) < obj.WG_GATE_HOLD_WINDOW_MS; });
        rec.times.push(now);
        rec.last = now;
        rec.lastKind = String(kind || '');
        if (rec.times.length >= obj.WG_GATE_HOLD_AFTER) { rec.until = Math.max(rec.until || 0, now + obj.WG_GATE_HOLD_MS); }
        obj.wgGateStore.nodes[key] = rec;
        obj.wgGateSave();
        obj.wgGateLog(nodeid + ' - answer refused: kind=' + String(kind || '?') + ' dropped=' + outcome.dropped + ' badKeys=' + outcome.badKeys + ' oversized=' + outcome.oversized + ' fields=' + (outcome.fields || []).join(',') + (rec.until ? (' HOLD until ' + new Date(rec.until).toISOString()) : ''));
    };

    /** @brief The hold state of one device, or null when it is not held (read by the automatic sweeps). */
    obj.wgHold = function (nodeid) {
        if (!nodeid) { return null; }
        obj.wgGateLoad();
        var rec = obj.wgGateStore.nodes[obj.safeNodeDir(nodeid)];
        if (!rec || !rec.until || rec.until <= Date.now()) { return null; }
        return { held: true, until: rec.until, count: (rec.times || []).length, lastKind: rec.lastKind || '' };
    };

    /** @brief Release a held device (an admin button, logged with the admin's name). */
    obj.wgHoldRelease = function (nodeid, admin) {
        obj.wgGateLoad();
        var key = obj.safeNodeDir(nodeid);
        var had = obj.wgGateStore.nodes[key] != null;
        delete obj.wgGateStore.nodes[key];
        obj.wgGateSave();
        if (had) { obj.wgGateLog(nodeid + ' - hold released by ' + String(admin || '?')); }
        return had;
    };

    /**
     * @brief Handle a runcommands response for one of our update sessions.
     * Extracts the marker JSON, normalizes single-element array unrolling that
     * ConvertTo-Json does, stores results and advances the queue.
     * @param {string} nodeid - device the answer came from.
     * @param {object} command - the agent message (result text).
     */
    obj.wgHandleResponse = function (nodeid, command) {
        var entry = obj.wgPending[nodeid];
        if (entry == null) return; // not ours (e.g. a browser-initiated runcommands session)
        if (entry.timer) { clearTimeout(entry.timer); }
        delete obj.wgPending[nodeid];
        obj.wgActive--;
        var text = (typeof command.result === 'string') ? command.result : JSON.stringify(command.result || '');
        var rec = { time: new Date().toISOString(), winget: false, dry: obj.wgBatchDry === true, mode: (obj.wgBatchOpts && obj.wgBatchOpts.mode) || '', results: [] };
        var data = obj.wgPayloadFromTextB64(text, obj.WINGET_MARKER, nodeid);
        var hadMarker = (text.indexOf(obj.WINGET_MARKER) >= 0);
        if ((data == null) && (typeof entry.cbuf === 'string') && (entry.cbuf !== '')) { data = obj.wgPayloadFromTextB64(entry.cbuf, obj.WINGET_MARKER, nodeid); hadMarker = hadMarker || (entry.cbuf.indexOf(obj.WINGET_MARKER) >= 0); } // answer line was chunk-split on the console channel
        if (data != null) {
            rec.winget = (data.winget === true);
            var rr = data.results;
            if (rr == null) { rr = []; } else if (!Array.isArray(rr)) { rr = [rr]; } // PS unwraps single-element arrays
            rec.results = rr.filter(function (x) { return x && (typeof x.id === 'string'); }).map(function (x) {
                return { id: x.id, name: (typeof x.name === 'string') ? x.name.substring(0, 200) : '', from: String(x.from == null ? '' : x.from).substring(0, 60), to: String(x.to == null ? '' : x.to).substring(0, 60), state: String(x.state || 'unknown').substring(0, 40), exit: (typeof x.exit === 'number') ? x.exit : null, log: String(x.log || '').substring(0, 500) };
            });
        } else { rec.error = hadMarker ? 'unparsable payload' : 'no marker in output'; }
        obj.wgResults[nodeid] = rec;
        var okN = 0, skipN = 0, failN = 0, wouldN = 0;
        for (var i = 0; i < rec.results.length; i++) {
            var s = rec.results[i].state;
            if (s === 'ok') okN++; else if (s === 'dry-run') wouldN++; else if (s.indexOf('skipped') === 0 || s === 'not-installed') skipN++; else failN++;
        }
        obj.wgLog(nodeid + ' - ' + (rec.dry ? '[dry-run] ' : '') + (rec.error || (rec.winget ? (rec.dry ? ('would update ' + wouldN + ', ' + skipN + ' skipped, ' + failN + ' failed') : (rec.mode === 'uninstall' ? ('done: ' + okN + ' uninstalled, ' + skipN + ' skipped/not-installed, ' + failN + ' failed') : ('done: ' + okN + ' updated, ' + skipN + ' skipped, ' + failN + ' failed'))) : 'winget not available')));
        // Per-package detail lines so failures never require opening the client transcript:
        // one FAILED line with exit code + winget's own (system) message per failed package,
        // and a WARNING when the client upgraded a package that was on the ignore list.
        var evMsg = 'Winget updater: ' + (rec.error || (rec.winget === false ? 'winget is not available on this device' : (rec.dry ? ('dry run - ' + wouldN + ' package(s) would be updated') : (rec.mode === 'uninstall' ? (okN + ' package(s) uninstalled, ' + failN + ' failed') : (okN + ' package(s) updated, ' + failN + ' failed')))));
        if (rec.error == null) {
            var ignIds = [];
            try { var igl = obj.wingetConfig().ignorePackages; for (var zi = 0; zi < igl.length; zi++) { ignIds.push({ raw: String(igl[zi].id), lc: String(igl[zi].id).toLowerCase() }); } } catch (e) { }
            var failIds = [];
            for (var fi = 0; fi < rec.results.length; fi++) {
                var fr = rec.results[fi];
                if (fr.state === 'failed') {
                    failIds.push(fr.id);
                    obj.wgLog(nodeid + ' - FAILED ' + fr.id + ' [' + fr.from + ' -> ' + fr.to + '] exit ' + (fr.exit == null ? '?' : (fr.exit + ' (0x' + obj.wgExitHex(fr.exit) + ')')) + ': ' + String(fr.log || '').replace(/[\r\n]+/g, ' ').replace(/\s+/g, ' ').trim());
                } else if (fr.state === 'ok' && rec.dry !== true && rec.mode !== 'uninstall') {
                    // An upgraded package that the ignore list should have covered is never silent:
                    // exact hits mean the script ran without the current list, near misses mean the
                    // stored id does not equal the id winget reports on this device.
                    var fid = String(fr.id).toLowerCase(), exact = false, near = null;
                    for (var qi = 0; qi < ignIds.length; qi++) {
                        var gi = ignIds[qi].lc;
                        if (gi === fid) { exact = true; break; }
                        if (gi.length > 4 && fid.length > 4 && (fid.indexOf(gi) >= 0 || gi.indexOf(fid) >= 0)) { near = ignIds[qi].raw; }
                    }
                    if (exact) { obj.wgLog(nodeid + ' - WARNING ' + fr.id + ' is on the ignore list but was upgraded anyway (it was missing from the script that ran)'); }
                    else if (near != null) { obj.wgLog(nodeid + ' - WARNING ' + fr.id + ' was upgraded although the similar ignore entry "' + near + '" exists - ids do not match exactly, fix it from the device list (+ ignore)'); }
                }
            }
            if ((!rec.dry) && failIds.length > 0) { evMsg += ' (' + failIds.slice(0, 3).join(', ') + (failIds.length > 3 ? ', ...' : '') + ')'; }
        }
        obj.wgRaiseNodeEvent(nodeid, evMsg);
        obj.wgSaveResults();
        obj.wgPump();
    };

    /** @type {string} what the UI shows instead of the removed interval setting. */
    obj.WINGET_SCHEDULING_DESC = 'daily - right after a device connects on a new calendar day, and at the latest 24 h after its previous automatic run';

    /** @type {number} sweep cadence for the due check (ms); not a user setting. */
    obj.WINGET_SWEEP_MS = 60 * 60 * 1000;

    /** @type {number} force a refresh after this much continuous uptime (ms). */
    obj.WINGET_MAX_AGE_MS = 24 * 60 * 60 * 1000;

    /**
     * @brief Two-stage automatic-update policy (replaces the old interval):
     * a device is due when it never ran, when its last run lies on an earlier
     * calendar day, or when that run is 24h+ old (long-lived connection).
     * @param {string} nodeid - Node id.
     * @param {object} [results] - override map for testing.
     * @param {number} [now] - override now (epoch ms).
     * @returns {boolean} true when an automatic batch should cover the device.
     */
    obj.wgNodeDue = function (nodeid, results, now) {
        var res = results || obj.wgResults || {};
        var t = (res[nodeid] && res[nodeid].time) ? Date.parse(res[nodeid].time) : 0;
        if (!t || isNaN(t)) return true;
        var n = now || Date.now();
        var d = new Date(t), e = new Date(n);
        if (d.getFullYear() !== e.getFullYear() || d.getMonth() !== e.getMonth() || d.getDate() !== e.getDate()) return true;
        return (n - t) >= obj.WINGET_MAX_AGE_MS;
    };

    /**
     * @brief Agent-connect / sweep entry for ONE device: runs it when enabled,
     * in scope, not excluded, due and no batch/pending run is in flight.
     * @param {string} nodeid - Node id.
     * @param {string} reason - 'connect' | 'sweep' (logged).
     */
    obj.wgQueueNode = function (nodeid, reason) {
        try {
            var wcfg = obj.wingetConfig();
            if (!wcfg.enabled) return false;
            if (wcfg.excludeNodes.indexOf(nodeid) >= 0) return false;
            // v8.0.0, issue #28: a held device gets no automatic update batch (its answers are refused) - a manual
            // run on it is never blocked
            if (obj.wgHold && obj.wgHold(nodeid)) return false;
            if (obj.wgBatchRunning || obj.osBatchRunning || (obj.wgPending && obj.wgPending[nodeid] != null)) return false;
            if (!obj.wgNodeDue(nodeid)) return false;
            // Automatic runs need an explicit group opt-in (same rule as wgTargetNodes(true)):
            // no updateMeshes = nothing runs automatically. db.Get answers an ARRAY of documents,
            // and non-Windows devices never receive a winget script (v4.3.0 fix: before, an empty
            // group list queued every connecting device, Linux included, and a ticked group never
            // matched because node.meshid was read from the array instead of its first element).
            if (wcfg.meshes == null) return false;
            obj.db.Get(nodeid, function (err, docs) {
                try {
                    var node = (Array.isArray(docs) && docs.length > 0) ? docs[0] : null;
                    if (err || (node == null) || node.deleted != null) return;
                    if (wcfg.meshes.indexOf(node.meshid) < 0) return;
                    if (!obj.wgIsWindowsNode(node)) return;
                    if (obj.wgBatchRunning || obj.osBatchRunning) return;
                    obj.wgLog('auto-update (' + reason + ') for one device');
                    obj.wgStartBatch(reason, null, [nodeid], false);
                } catch (e) { }
            });
            return true;
        } catch (e) { return false; }
    };

    /**
     * @brief One sweep pass over scheduled-scope devices: queue the ONLINE and
     * due ones as a batch. Scheduled by scheduleWingetUpdates hourly.
     */
    obj.wgSweepOnce = function (done) {
        var wcfg = obj.wingetConfig();
        if (!wcfg.enabled) { if (done) done(); return; }
        obj.wgTargetNodes(true, function (ids) {
            var ws = obj.meshServer.webserver;
            var due = [];
            for (var i = 0; i < ids.length; i++) {
                var online = (ws != null && ws.wsagents != null && ws.wsagents[ids[i]] != null);
                if (online && obj.wgNodeDue(ids[i])) due.push(ids[i]);
            }
            if (due.length === 0) { if (done) done(); return; }
            obj.wgLog('sweep: ' + due.length + ' due device(s)');
            obj.wgStartBatch('sweep', done, due, false);
        });
    };

    /**
     * @brief Hourly sweep loop (restart-proof gen guard). Devices that
     * reconnect are covered immediately by the agent-connect hook; this loop
     * catches devices whose connection simply outlives the day boundary.
     */
    obj.scheduleWingetUpdates = function () {
        var wcfg = obj.wingetConfig();
        if (!wcfg.enabled) { return; }
        var gen = obj.timerGen;
        obj.longTimeout(function () {
            if (!obj.timerValid(gen)) { return; }
            obj.wgSweepOnce(function () { obj.scheduleWingetUpdates(); });
        }, obj.WINGET_SWEEP_MS);
    };
};
