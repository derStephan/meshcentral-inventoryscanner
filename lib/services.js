/**
 * @file lib/services.js
 * @brief Services of a device (issue #16, v6.2.0): list what runs as a service, and create, change, start,
 * stop, enable or disable one - the issue's "create/change/disable services that run on devices".
 *
 * Scope decisions, all of them measured on a real Windows 11 (build 26300) before the first line was written:
 *  - Windows services are read from `Win32_Service` (303 rows on the audit machine, every field readable
 *    without elevation), NOT from `Get-Service`: reading `StartType` through `Get-Service` THREW for one
 *    service (`McmSvc`, "cannot be opened on the computer") as a standard user, which would have dropped that
 *    row from the listing. Kernel drivers live in a different class (`Win32_SystemDriver`, 416 rows there,
 *    including the Boot/System start types) and are deliberately NOT listed: this engine manages services, and
 *    a boot-start driver that is switched off can make the machine unbootable.
 *  - Four services on the audit machine report `StartMode = Unknown` with an empty `PathName` (LSM, McmSvc,
 *    NetSetupSvc, PlutonQcService) - their configuration is not readable. They are LISTED (with what is known)
 *    but refused for every mutation: the plugin never changes something whose current state it cannot prove.
 *  - Delayed automatic start is a separate flag (`DelayedAutoStart`, 25 services on the audit machine) and
 *    `Set-Service -StartupType` CANNOT express it, so that one value goes through `sc.exe config <name>
 *    start= delayed-auto`. Measured argument parsing: `sc.exe` REJECTS option and value in one argv
 *    (`'start= disabled'` -> "invalid field start=", exit 1639) and accepts them as separate argv elements
 *    (`'start=' 'disabled'` -> reaches OpenService, exit 1060 for a nonexistent service). Passing the name as
 *    its own argv element is also what makes injection impossible - no quoting of caller text at all.
 *  - THE AGENT'S OWN SERVICE IS TABOO. Stopping or disabling the service that runs the agent would cut the
 *    only way back to that device, and no remote action could undo it. The script therefore walks its own
 *    process ancestry (up to 8 hops) and refuses stop/restart/disable/change for any service whose ProcessId
 *    is in that chain OR whose binary is an ancestor's executable. Both rules were measured against the real
 *    `Mesh Agent` service on the audit machine (ProcessId 4516, PathName
 *    `"C:\Program Files\Mesh Agent\MeshAgent.exe" ` - quoted AND with a trailing space, which is why the
 *    comparison normalizes quotes, arguments and case instead of splitting on the first space).
 *  - NO delete. The issue does not ask for one, and a service this plugin deleted could not be restored: the
 *    registration carries a binary path, an account, dependencies, recovery actions and ACLs that a listing
 *    does not fully capture. `disable` is the reversible answer to "this should not run".
 *  - No credential is ever handled. A service is created to run as LocalSystem (the default `New-Service`
 *    uses); changing the logon account needs a password, so it is not offered - the same rule the scheduled
 *    task engine follows with its S4U logon.
 *  - Linux services are systemd units: listed from `systemctl list-units` joined with `list-unit-files`
 *    (runtime state + enablement in two calls, not one `systemctl show` per unit), start/stop/restart/
 *    enable/disable for any unit, but a unit FILE is only written inside `/etc/systemd/system` - package units
 *    under `/usr/lib/systemd/system` are listed read-only for `change`, because a distribution update would
 *    silently undo the edit (the same rule the autostart and cron engines follow). The agent's own unit is
 *    read from `/proc/self/cgroup` and is taboo like on Windows. `mask` is not offered: masking hides a unit
 *    from every other management tool too, and `disable` already answers the question.
 *
 * Listing is read-only and separate from applying; an apply run never wipes the stored listing. Nothing is
 * scheduled by this plugin and no sweep exists - reading can be batched, changing is always one device.
 * Transport is the shared one: Windows runcommands type 1 via obj.wgTransport, Linux type 3 via
 * obj.osLinuxTransport, sessions `invscanner-svc-<node>` on the routeAgentCommand hook, marker @@INVSVC@@.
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
    /** @brief marker of the one-line JSON answer of a service script. */
    obj.SVC_MARKER = '@@INVSVC@@';

    /** @brief session/responseid prefix of a service command. */
    obj.SVC_SESSION_PREFIX = 'invscanner-svc-';

    /** @type {number} reading a few hundred services is fast; changing them is not. */
    obj.SVC_TIMEOUT_MS = 5 * 60 * 1000;

    /** @type {number} caps so one answer can neither be giant nor built from a giant request. */
    obj.SVC_MAX_SERVICES = 500;
    obj.SVC_MAX_OPS = 20;
    obj.SVC_MAX_RESULTS = 20;
    obj.SVC_MAX_DEPENDS = 8;
    obj.SVC_MAX_ANCESTRY_HOPS = 8;

    /** @brief the operations this engine offers - deliberately no delete. */
    obj.SVC_OPS = ['start', 'stop', 'restart', 'enable', 'disable', 'change', 'create'];

    /** @brief the startup types a caller may ask for (Windows start types; Linux maps them to enable/disable). */
    obj.SVC_START_TYPES = ['automatic', 'automaticdelayed', 'manual', 'disabled'];

    /** @brief the Windows start modes a listing can report; `Unknown` means "configuration not readable". */
    obj.SVC_WIN_STARTMODES = ['Auto', 'Manual', 'Disabled', 'Boot', 'System', 'Unknown'];

    /** @type {Object<string, object>} nodeid -> live { sid, since, timer, kind }. */
    obj.svcPending = {};
    /** @type {Object<string, object>} safeNodeDir -> last stored answer (services.json). */
    obj.svcResults = {};

    // ---- validation ----

    /**
     * @brief Validate a service name. On Windows a service name is free text (measured: `Mesh Agent`,
     * `meshcentral.exe`), so the charset is a blacklist - the name travels base64 inside the operation blob and
     * is handed to the cmdlets and to sc.exe as ONE argv element, never as script text. On Linux it is a
     * systemd unit file name.
     * @param {string} v - The name.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {boolean}
     */
    obj.svcValidName = function (v, platform) {
        var s = String(v == null ? '' : v);
        if (s.length < 1 || s.length > 200) { return false; }
        if (/[\u0000-\u001f\u007f]/.test(s)) { return false; }
        if (platform === 'linux') { return /^[A-Za-z0-9@:_.\-]+\.service$/.test(s) && s.indexOf('..') < 0; }
        return s.indexOf('\\') < 0 && s.indexOf('/') < 0 && s.indexOf('"') < 0 && s.indexOf("'") < 0 &&
            s.indexOf('$') < 0 && s.indexOf('`') < 0;
    };

    /**
     * @brief Clean a free-text field (display name, description): control characters become spaces, length is
     * capped. The text is never script text - it travels base64 and is used as a cmdlet parameter.
     * @param {*} v - The raw value.
     * @param {number} max - The maximum length.
     * @returns {string|null} null when nothing usable is left.
     */
    obj.svcCleanText = function (v, max) {
        if (v == null) { return null; }
        var s = String(v).replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
        if (s === '') { return null; }
        if (s.length > max) { return null; }
        return s;
    };

    /**
     * @brief Clean a binary path. Quoting and arguments are legitimate here (measured: the agent's own service
     * is registered as `"C:\Program Files\Mesh Agent\MeshAgent.exe" ` - quoted AND with a trailing space), so
     * only control characters are refused and the length is capped; the drive-letter check looks at the part
     * inside one pair of quotes, otherwise the Edit button would hand back a path this engine then refuses.
     * On Linux the path must be absolute - a relative ExecStart is refused by systemd anyway, and refusing it
     * here names the reason.
     * @param {*} v - The raw path.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {string|null}
     */
    obj.svcCleanPath = function (v, platform) {
        var s = obj.svcCleanText(v, 500);
        if (s == null) { return null; }
        if (platform === 'linux') { return (s.indexOf('/') === 0 && s.indexOf('..') < 0) ? s : null; }
        var inner = s;
        if (inner.charAt(0) === '"') {
            var q = inner.indexOf('"', 1);
            if (q < 2) { return null; }
            inner = inner.substring(1, q);
        }
        return /^[A-Za-z]:[\\/]/.test(inner) ? s : null;
    };

    /**
     * @brief Validate and normalize one operation object. An op names a service by name; what else it carries
     * depends on the operation. The handler additionally refuses a service that the stored listing does not
     * contain (and a `create` for a name it DOES contain), so nothing is changed that a previous read did not
     * report.
     * @param {object} r - The raw operation.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {object|null}
     */
    obj.svcSanitizeOp = function (r, platform) {
        if (!r || typeof r !== 'object') { return null; }
        var op = String(r.op || '');
        if (obj.SVC_OPS.indexOf(op) < 0) { return null; }
        var name = String(r.name || '');
        if (!obj.svcValidName(name, platform)) { return null; }
        var out = { op: op, name: name };

        // the startup type, where the operation carries one
        var wantsStart = (op === 'enable' || op === 'disable' || op === 'change' || op === 'create');
        if (op === 'enable' || op === 'disable') {
            // enable/disable are the issue's words: disable always means the Disabled start type, enable needs
            // to know WHICH running type to restore (the old one is not stored anywhere)
            out.start = (op === 'disable') ? 'disabled' : String(r.start || 'automatic');
            if (op === 'enable' && obj.SVC_START_TYPES.indexOf(out.start) < 0) { return null; }
            if (op === 'enable' && out.start === 'disabled') { return null; }
            wantsStart = false;
        } else if (r.start != null && String(r.start) !== '') {
            out.start = String(r.start);
            if (obj.SVC_START_TYPES.indexOf(out.start) < 0) { return null; }
        } else if (op === 'create') {
            out.start = 'automatic';
        }
        if (wantsStart && (out.start != null) && obj.SVC_START_TYPES.indexOf(out.start) < 0) { return null; }

        if (op === 'change' || op === 'create') {
            var dn = obj.svcCleanText(r.displayName, 300);
            if (dn != null) { out.displayName = dn; }
            var de = obj.svcCleanText(r.description, 1000);
            if (de != null) { out.description = de; }
            if (r.path != null && String(r.path) !== '') {
                var p = obj.svcCleanPath(r.path, platform);
                if (p == null) { return null; }
                out.path = p;
            }
            // a create without a binary is no service, and a change must change SOMETHING
            if (op === 'create' && out.path == null) { return null; }
            if (op === 'change' && (out.displayName == null && out.description == null && out.path == null &&
                out.start == null && out.depends == null && r.depends == null)) { return null; }
            if (r.depends != null) {
                var raw = Array.isArray(r.depends) ? r.depends : String(r.depends).split(/[\s,;]+/);
                var deps = [];
                for (var i = 0; i < raw.length; i++) {
                    var d = String(raw[i] == null ? '' : raw[i]).trim();
                    if (d === '') { continue; }
                    if (!obj.svcValidName(d, platform)) { return null; }
                    if (deps.indexOf(d) < 0) { deps.push(d); }
                    if (deps.length > obj.SVC_MAX_DEPENDS) { return null; }
                }
                if (deps.length) { out.depends = deps; }
                else if (op === 'change') { out.depends = []; }   // an empty list clears the dependencies
            }
        }
        return out;
    };

    /**
     * @brief Validate a whole operation list. Refuses the ENTIRE list when one op is unusable - a half-applied
     * request would be worse to explain than a refused one.
     * @param {Array<object>} ops - Raw operations.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {Array<object>|null}
     */
    obj.svcSanitizeOps = function (ops, platform) {
        if (!Array.isArray(ops) || ops.length === 0 || ops.length > obj.SVC_MAX_OPS) { return null; }
        var out = [];
        for (var i = 0; i < ops.length; i++) {
            var c = obj.svcSanitizeOp(ops[i], platform);
            if (c == null) { return null; }
            out.push(c);
        }
        return out;
    };

    /**
     * @brief The operations that need the device name typed: everything that can stop a machine from working
     * or change what it runs. `start` and `enable` only turn something on, so they ask for a plain
     * confirmation in the panel and nothing on the server.
     * @param {string} op - The operation.
     * @returns {boolean}
     */
    obj.svcNeedsConfirm = function (op) {
        return ['stop', 'restart', 'disable', 'change', 'create'].indexOf(String(op || '')) >= 0;
    };

    /**
     * @brief Refuse an operation on a service the stored listing does not report - and a `create` for a name it
     * DOES report. The listing is the proof of what exists on this device; without it a request could change a
     * service nobody ever saw, or overwrite an existing registration.
     * @param {string} nodeid - The node id.
     * @param {Array<object>} ops - Sanitized operations.
     * @returns {string} an error message, or '' when every operation is consistent with the listing.
     */
    obj.svcUnknownTarget = function (nodeid, ops) {
        var rec = obj.svcResults[obj.safeNodeDir(nodeid)];
        if (!rec || !Array.isArray(rec.services)) { return ''; }   // never listed: the device answers instead
        for (var i = 0; i < ops.length; i++) {
            var found = false;
            for (var j = 0; j < rec.services.length; j++) {
                if (String(rec.services[j].name || '') === String(ops[i].name || '')) { found = true; break; }
            }
            if (ops[i].op === 'create') {
                if (found) { return 'a service named "' + ops[i].name + '" already exists on this device - change it instead of creating it'; }
                continue;
            }
            if (!found) { return '"' + ops[i].name + '" is not in the stored listing of this device - read the services again first'; }
        }
        return '';
    };

    /**
     * @brief Refuse an operation the DEVICE would refuse anyway, so the admin gets an answer immediately instead
     * of a failed run five minutes later: the service that runs the agent (stopping it would cut the only way
     * back to that machine) and a service whose configuration Windows will not show. Both are re-checked inside
     * the device script, because a stale listing must not be the only gate.
     * @param {string} nodeid - The node id.
     * @param {Array<object>} ops - Sanitized operations.
     * @returns {string} an error message, or '' when nothing is protected.
     */
    obj.svcProtectedTarget = function (nodeid, ops) {
        var rec = obj.svcResults[obj.safeNodeDir(nodeid)];
        if (!rec || !Array.isArray(rec.services)) { return ''; }   // never listed: the device answers instead
        for (var i = 0; i < ops.length; i++) {
            var op = ops[i];
            if (op.op === 'create') { continue; }
            for (var j = 0; j < rec.services.length; j++) {
                var s = rec.services[j];
                if (String(s.name || '') !== String(op.name || '')) { continue; }
                if (s.isOwn === true && op.op !== 'start') {
                    return '"' + op.name + '" is the service that runs the MeshCentral agent on this device - stopping or changing it would cut the only way back, so it is refused here and again on the device';
                }
                if (s.unknownConfig === true && op.op !== 'start') {
                    return 'the configuration of "' + op.name + '" is not readable (Windows reports start mode Unknown), so this plugin never changes it';
                }
            }
        }
        return '';
    };

    // ---- generated device scripts ----

    /**
     * @brief The ancestry block every Windows service script starts with: the process ids and executable paths
     * of this script's own ancestors, which is how the agent's own service is recognised. Measured on a real
     * Windows 11: a service PathName is quoted and can carry a trailing space and arguments, so the comparison
     * normalizes instead of splitting on the first space.
     * @returns {Array<string>} PowerShell lines.
     */
    obj.svcOwnServiceLines = function () {
        return [
            "$invAncPids = @(); $invAncExes = @()",
            "try { $invP = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $PID) -ErrorAction Stop; $invHop = 0; while (($invP -ne $null) -and ($invHop -lt " + obj.SVC_MAX_ANCESTRY_HOPS + ")) { $invAncPids += [int]$invP.ProcessId; if ([string]$invP.ExecutablePath -ne '') { $invAncExes += [string]$invP.ExecutablePath }; $invP = Get-CimInstance Win32_Process -Filter ('ProcessId=' + [int]$invP.ParentProcessId) -ErrorAction SilentlyContinue; $invHop = $invHop + 1 } } catch { }",
            // normalize: strip one pair of quotes, trim, lowercase; an unquoted path may still carry arguments
            "$invNormBin = { param($p) $s = ([string]$p).Trim(); if ($s.StartsWith('\"')) { $q = $s.IndexOf('\"', 1); if ($q -gt 1) { $s = $s.Substring(1, $q - 1) } }; return $s.Trim().ToLower() }",
            "$invSameBin = { param($a, $b) $x = & $invNormBin $a; $y = & $invNormBin $b; if (($x -eq '') -or ($y -eq '')) { return $false }; if ($x -eq $y) { return $true }; return $x.StartsWith($y + ' ') }",
            "$invIsOwn = { param($svcPid, $svcPath) if (($svcPid -ne $null) -and ([int]$svcPid -ne 0) -and ($invAncPids -contains [int]$svcPid)) { return $true }; foreach ($ex in $invAncExes) { if (& $invSameBin $svcPath $ex) { return $true } }; return $false }"
        ];
    };

    /**
     * @brief Read-only Windows listing of every service: name, display name, state, start mode, the delayed
     * flag, the account, the binary path, the description, process id and exit code - plus which of them is the
     * agent's own service and which ones have an unreadable configuration. Kernel drivers are not listed (they
     * live in Win32_SystemDriver and switching one off can make the machine unbootable).
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.svcBuildWinListScript = function () {
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ services = @(); total = 0; ownService = ''; results = @(); error = '' }"
        ].concat(obj.svcOwnServiceLines(), [
            // Win32_Service, not Get-Service: reading StartType through Get-Service threw for one service on the
            // audit machine (measured), which would have dropped that row entirely
            "$invAll = @(); try { $invAll = @(Get-CimInstance Win32_Service -ErrorAction Stop) } catch { $invOut.error = 'the service list could not be read: ' + [string]$_.Exception.Message }",
            "$invOut.total = $invAll.Count",
            "foreach ($invS in $invAll) { if ($invOut.services.Count -ge " + obj.SVC_MAX_SERVICES + ") { break }; $invOwn = & $invIsOwn $invS.ProcessId $invS.PathName; if ($invOwn -and ($invOut.ownService -eq '')) { $invOut.ownService = [string]$invS.Name }",
            "$invDep = 0; try { $invDep = @(Get-Service -Name ([string]$invS.Name) -ErrorAction Stop).DependentServices.Count } catch { }",
            "$invOut.services += @{ name = [string]$invS.Name; displayName = [string]$invS.DisplayName; state = [string]$invS.State; startMode = [string]$invS.StartMode; delayed = ($invS.DelayedAutoStart -eq $true); startName = [string]$invS.StartName; path = [string]$invS.PathName; description = [string]$invS.Description; pid = [int]$invS.ProcessId; exitCode = [int]$invS.ExitCode; serviceType = [string]$invS.ServiceType; acceptStop = ($invS.AcceptStop -eq $true); unknownConfig = ([string]$invS.StartMode -eq 'Unknown'); dependents = $invDep; isOwn = $invOwn } }",
            // v5.8.1 transport: base64 of the UTF-8 JSON - descriptions and paths are user text ("Verknüpfung").
            obj.svcAnswer()
        ]).join(String.fromCharCode(10));
    };

    /** @brief The one answer line of a Windows script (shared so the marker and depth stay identical). */
    obj.svcAnswer = function () { return obj.wgAnswerPs(obj.SVC_MARKER, '$invOut', 6); };

    /**
     * @brief Mutating Windows run. Every operation is one entry of the validated op list; the service name and
     * every text field travel base64 inside the blob and are handed to the cmdlets and to sc.exe as single
     * argv elements, so no caller text ever becomes script text or a quoted command line.
     * The device refuses again: its own service, a service whose configuration is not readable, a `create` for
     * an existing name and any operation on a service that does not exist.
     * @param {Array<object>} ops - obj.svcSanitizeOps output.
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.svcBuildWinApplyScript = function (ops) {
        var blob = Buffer.from(JSON.stringify({ ops: ops }), 'utf8').toString('base64');
        var lines = [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ services = @(); total = 0; ownService = ''; results = @(); error = '' }"
        ].concat(obj.psTranscriptLines('invscanner-services.log'), obj.svcOwnServiceLines(), [
            "$invR = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + blob + "')) | ConvertFrom-Json",
            "$invSc = Join-Path $env:SystemRoot 'System32\\sc.exe'",
            // the start type: Automatic/Manual/Disabled through Set-Service, delayed automatic only through
            // sc.exe (measured: Set-Service -StartupType cannot express it, and sc.exe wants 'start=' and its
            // value as SEPARATE argv elements)
            "$invSetStart = { param($name, $kind) $invT = 'Automatic'; if ($kind -eq 'manual') { $invT = 'Manual' }; if ($kind -eq 'disabled') { $invT = 'Disabled' }; Set-Service -Name $name -StartupType $invT -ErrorAction Stop; if ($kind -eq 'automaticdelayed') { & $invSc 'config' $name 'start=' 'delayed-auto' | Out-Null; if ($LASTEXITCODE -ne 0) { throw ('sc.exe config start= delayed-auto failed with exit code ' + $LASTEXITCODE) } } elseif ($kind -eq 'automatic') { & $invSc 'config' $name 'start=' 'auto' | Out-Null; if ($LASTEXITCODE -ne 0) { throw ('sc.exe config start= auto failed with exit code ' + $LASTEXITCODE) } } }",
            "foreach ($invOp in $invR.ops) { $invOk = $false; $invErr = ''; $invNote = ''; $invKind = [string]$invOp.op; $invTg = [string]$invOp.name; try {",
            "$invSvc = $null; try { $invSvc = Get-CimInstance Win32_Service -Filter (\"Name='\" + ($invTg.Replace(\"'\", \"''\")) + \"'\") -ErrorAction Stop } catch { }",
            "if (($invKind -eq 'create') -and ($invSvc -ne $null)) { $invErr = 'a service with that name already exists on this device' }",
            "elseif (($invSvc -eq $null) -and ($invKind -ne 'create')) { $invErr = 'no such service on this device - read the services again' }",
            // the two hard rules, re-checked here: our own service, and a service whose config is not readable
            "elseif (($invKind -ne 'create') -and (& $invIsOwn $invSvc.ProcessId $invSvc.PathName)) { $invErr = 'that is the service which runs this agent - stopping or changing it would cut the only way back to this device' }",
            "elseif (([string]$invSvc.StartMode -eq 'Unknown') -and ($invKind -ne 'start') -and ($invKind -ne 'create')) { $invErr = 'the configuration of this service is not readable (start mode Unknown), so it is never changed' }",
            "else {",
            "if ($invKind -eq 'start') { Start-Service -Name $invTg -ErrorAction Stop }",
            "elseif ($invKind -eq 'stop') { $invDep = @(); try { $invDep = @(Get-Service -Name $invTg -ErrorAction Stop).DependentServices | ForEach-Object { [string]$_.Name } } catch { }; if ($invDep.Count -gt 0) { $invNote = 'dependent service(s) stopped too: ' + ($invDep -join ', ') }; Stop-Service -Name $invTg -Force -ErrorAction Stop }",
            "elseif ($invKind -eq 'restart') { Restart-Service -Name $invTg -Force -ErrorAction Stop }",
            "elseif ($invKind -eq 'disable') { & $invSetStart $invTg 'disabled' }",
            "elseif ($invKind -eq 'enable') { & $invSetStart $invTg ([string]$invOp.start) }",
            "elseif ($invKind -eq 'change') {",
            "$invArgs = @('-Name', $invTg); if ([string]$invOp.displayName -ne '') { $invArgs += @('-DisplayName', [string]$invOp.displayName) }; if ([string]$invOp.description -ne '') { $invArgs += @('-Description', [string]$invOp.description) }; if ($invArgs.Count -gt 2) { Set-Service @invArgs -ErrorAction Stop }",
            "if ([string]$invOp.start -ne '') { & $invSetStart $invTg ([string]$invOp.start) }",
            "if ([string]$invOp.path -ne '') { & $invSc 'config' $invTg 'binPath=' ([string]$invOp.path) | Out-Null; if ($LASTEXITCODE -ne 0) { throw ('sc.exe config binPath= failed with exit code ' + $LASTEXITCODE) } }",
            "if ($invOp.depends -ne $null) { $invDeps = @($invOp.depends | ForEach-Object { [string]$_ }); if ($invDeps.Count -eq 0) { & $invSc 'config' $invTg 'depend=' '/' | Out-Null } else { foreach ($invD in $invDeps) { & $invSc 'config' $invTg 'depend=' $invD | Out-Null } }; if ($LASTEXITCODE -ne 0) { throw ('sc.exe config depend= failed with exit code ' + $LASTEXITCODE) } }",
            "}",
            "elseif ($invKind -eq 'create') {",
            "$invNew = @('-Name', $invTg, '-BinaryPathName', [string]$invOp.path); if ([string]$invOp.displayName -ne '') { $invNew += @('-DisplayName', [string]$invOp.displayName) }; if ([string]$invOp.description -ne '') { $invNew += @('-Description', [string]$invOp.description) }",
            "$invT = 'Automatic'; if ([string]$invOp.start -eq 'manual') { $invT = 'Manual' }; if ([string]$invOp.start -eq 'disabled') { $invT = 'Disabled' }; $invNew += @('-StartupType', $invT)",
            "if ($invOp.depends -ne $null) { $invNew += @('-DependsOn', @($invOp.depends | ForEach-Object { [string]$_ })) }",
            "New-Service @invNew -ErrorAction Stop | Out-Null",
            "if ([string]$invOp.start -eq 'automaticdelayed') { & $invSc 'config' $invTg 'start=' 'delayed-auto' | Out-Null; if ($LASTEXITCODE -ne 0) { throw ('sc.exe config start= delayed-auto failed with exit code ' + $LASTEXITCODE) } }",
            "$invNote = 'created to run as LocalSystem - changing the logon account needs a password, which this plugin never handles'",
            "}",
            "$invOk = ($invErr -eq '') }",
            "} catch { if ($invErr -eq '') { $invErr = [string]$_.Exception.Message } }",
            "$invOut.results += @{ op = $invKind; target = $invTg; ok = $invOk; error = $invErr; note = $invNote } }",
            obj.svcAnswer(),
            'Stop-Transcript | Out-Null'
        ]).join(String.fromCharCode(10));
        return lines;
    };

    /**
     * @brief Read-only Linux listing: the systemd service units with their runtime state (list-units) joined
     * with their enablement (list-unit-files), plus whether the unit file is the administrator's own (in
     * /etc/systemd/system, therefore changeable here) and which unit runs this agent. Two systemctl calls, not
     * one `systemctl show` per unit - a device can have two hundred units.
     * @returns {string} POSIX shell source.
     */
    obj.svcBuildLinuxListScript = function () {
        return [
            'inv_clean() { printf "%s" "$1" | tr -d \'\\\\"`\' | tr \'\\n\\r\\t\' \'   \' | cut -c1-300; }',
            'inv_svc=""; inv_total=0; inv_own=""',
            'if ! command -v systemctl >/dev/null 2>&1; then',
            '  inv_ansJson=$(printf \'{"services":[],"total":0,"ownService":"","results":[],"error":"this device has no systemd (systemctl not found)"}\')',
            '  ' + obj.wgAnswerSh(obj.SVC_MARKER, 'inv_ansJson'),
            '  exit 0',
            'fi',
            // the unit that runs this agent: its cgroup path names it (read-only, and the reliable way on Linux)
            'inv_cg=$(sed -n \'s#.*\\(/[^/]*\\.service\\)$#\\1#p\' /proc/self/cgroup 2>/dev/null | tail -n 1)',
            'inv_own=$(printf "%s" "$inv_cg" | sed \'s#^/##\')',
            // runtime state: UNIT LOAD ACTIVE SUB DESCRIPTION
            'inv_state=""',
            'while read -r inv_u inv_load inv_act inv_sub inv_rest; do',
            '  [ -n "$inv_u" ] || continue',
            '  case "$inv_u" in *.service) ;; *) continue;; esac',
            '  inv_state="$inv_state$inv_u=$(inv_clean "$inv_load")|$(inv_clean "$inv_act")|$(inv_clean "$inv_sub")|$(inv_clean "$inv_rest")',
            '"',
            'done <<INVSVCU',
            '$(systemctl list-units --type=service --all --no-legend --plain 2>/dev/null)',
            'INVSVCU',
            // enablement: UNIT STATE PRESET
            'while read -r inv_u2 inv_st inv_pre; do',
            '  [ -n "$inv_u2" ] || continue',
            '  case "$inv_u2" in *.service) ;; *) continue;; esac',
            '  inv_total=$((inv_total+1))',
            '  inv_load="not-found"; inv_act="inactive"; inv_sub="dead"; inv_desc=""',
            '  inv_line=$(printf "%s" "$inv_state" | tr \'\\n\' \\"\\\\001\\" | grep -a "^$inv_u2=" | head -n 1)',
            '  if [ -n "$inv_line" ]; then',
            '    inv_val=$(printf "%s" "$inv_line" | sed "s/^[^=]*=//")',
            '    inv_load=$(printf "%s" "$inv_val" | cut -d\'|\' -f1)',
            '    inv_act=$(printf "%s" "$inv_val" | cut -d\'|\' -f2)',
            '    inv_sub=$(printf "%s" "$inv_val" | cut -d\'|\' -f3)',
            '    inv_desc=$(printf "%s" "$inv_val" | cut -d\'|\' -f4)',
            '  fi',
            '  inv_edit=false; if [ -f "/etc/systemd/system/$inv_u2" ]; then inv_edit=true; fi',
            '  inv_isown=false; if [ -n "$inv_own" ] && [ "$inv_own" = "$inv_u2" ]; then inv_isown=true; fi',
            '  [ $inv_total -gt ' + obj.SVC_MAX_SERVICES + ' ] && break',
            '  inv_svc="$inv_svc,{\\"name\\":\\""$(inv_clean "$inv_u2")"\\",\\"displayName\\":\\""$(inv_clean "$inv_u2")"\\",\\"description\\":\\"$inv_desc\\",\\"state\\":\\"$inv_act\\",\\"sub\\":\\""$(inv_clean "$inv_sub")"\\",\\"load\\":\\""$(inv_clean "$inv_load")"\\",\\"startMode\\":\\""$(inv_clean "$inv_st")"\\",\\"preset\\":\\""$(inv_clean "$inv_pre")"\\",\\"editable\\":$inv_edit,\\"isOwn\\":$inv_isown}"',
            'done <<INVSVCF',
            '$(systemctl list-unit-files --type=service --no-legend --plain 2>/dev/null)',
            'INVSVCF',
            'inv_ansJson=$(printf \'{"services":[%s],"total":%s,"ownService":"%s","results":[],"error":""}\' "${inv_svc#,}" "$inv_total" "$(inv_clean "$inv_own")")',
            obj.wgAnswerSh(obj.SVC_MARKER, 'inv_ansJson')
        ].join(String.fromCharCode(10));
    };

    /**
     * @brief Mutating Linux run: systemctl start/stop/restart/enable/disable for any unit, and a unit FILE only
     * inside /etc/systemd/system (a package unit under /usr/lib is refused for `change`, because a distribution
     * update would silently undo the edit). The agent's own unit is refused like on Windows, an existing name is
     * refused for `create`, and after writing a file `systemctl daemon-reload` runs so systemd sees it.
     * @param {Array<object>} ops - obj.svcSanitizeOps output.
     * @returns {string} POSIX shell source.
     */
    obj.svcBuildLinuxApplyScript = function (ops) {
        // one line per operation, tab separated: op, name, start, displayName, description, path, depends(csv)
        var lines = (ops || []).map(function (o) {
            // unit separator, not tab: POSIX read collapses empty TAB fields (a service without a description shifted
            // every later field); svcCleanText strips control characters, so U+001F cannot occur inside a field
            return [o.op, o.name || '', o.start || '', o.displayName || '', o.description || '', o.path || '',
            (o.depends == null ? '' : o.depends.join(','))].join(String.fromCharCode(31));
        }).join(String.fromCharCode(10));
        var opsB64 = Buffer.from(lines, 'utf8').toString('base64');
        return [
            'inv_opsb64="' + opsB64 + '"',
            'inv_res=""',
            'inv_q() { printf "%s" "$1" | tr -d \'\\\\"`\' | tr \'\\n\\r\\t\' \'   \' | cut -c1-300; }',
            // the unit name and every text field are re-validated HERE: the server validated them, but a device
            // must not trust a server-side view of what is safe to write into a file name
            'inv_safename() { case "$1" in */*|.*|\'\') return 1;; esac; printf "%s" "$1" | grep -Eq \'^[A-Za-z0-9@:_.-]+[.]service$\' || return 1; return 0; }',
            'inv_own=$(sed -n \'s#.*[./]\\([^/]*\\.service\\)$#\\1#p\' /proc/self/cgroup 2>/dev/null | tail -n 1)',
            'inv_frag() { systemctl show -p FragmentPath --value "$1" 2>/dev/null | head -n 1; }',
            // a unit file is written from validated fields only, one line per key - never from free text
            'inv_write_unit() {',
            '  inv_f="/etc/systemd/system/$1"; inv_exec="$2"; inv_desc="$3"; inv_after="$4"',
            '  { printf \'%s\\n\' \'[Unit]\';',
            '    if [ -n "$inv_desc" ]; then printf \'Description=%s\\n\' "$inv_desc"; fi',
            '    printf \'After=%s\\n\' "${inv_after:-network.target}";',
            '    printf \'%s\\n\' \'[Service]\';',
            '    printf \'Type=simple\\n\';',
            '    printf \'ExecStart=%s\\n\' "$inv_exec";',
            '    printf \'Restart=on-failure\\n\';',
            '    printf \'%s\\n\' \'[Install]\';',
            '    printf \'WantedBy=multi-user.target\\n\'; } > "$inv_f.invnew" 2>/dev/null || return 1',
            // root writes the file, so hand it to the admin-owned directory with the standard unit mode
            '  mv -f -- "$inv_f.invnew" "$inv_f" 2>/dev/null || { rm -f -- "$inv_f.invnew" 2>/dev/null; return 1; }',
            '  chmod 0644 -- "$inv_f" 2>/dev/null',
            '  return 0',
            '}',
            'inv_one() {',
            '  inv_op="$1"; inv_nm="$2"; inv_start="$3"; inv_dn="$4"; inv_desc="$5"; inv_path="$6"; inv_deps="$7"',
            '  inv_ok=false; inv_err=""; inv_note=""',
            '  if ! inv_safename "$inv_nm"; then inv_err="unusable unit name"',
            '  elif [ -n "$inv_own" ] && [ "$inv_own" = "$inv_nm" ] && [ "$inv_op" != "start" ] && [ "$inv_op" != "enable" ]; then inv_err="that is the unit which runs this agent - stopping or changing it would cut the only way back to this device"',
            '  elif [ "$inv_op" = "create" ]; then',
            '    if [ -e "/etc/systemd/system/$inv_nm" ] || [ -n "$(inv_frag "$inv_nm")" ]; then inv_err="a unit with that name already exists on this device"',
            '    elif [ -z "$inv_path" ]; then inv_err="a new unit needs the program to run (an absolute path)"',
            '    elif ! inv_write_unit "$inv_nm" "$inv_path" "${inv_desc:-$inv_dn}" "$inv_deps"; then inv_err="the unit file could not be written"',
            '    else systemctl daemon-reload 2>/dev/null; if [ "$inv_start" != "disabled" ]; then systemctl enable "$inv_nm" >/dev/null 2>&1 || inv_note="created but could not be enabled"; fi; inv_ok=true; fi',
            '  elif [ "$inv_op" = "change" ]; then',
            '    inv_fr=$(inv_frag "$inv_nm")',
            '    case "$inv_fr" in',
            '      /etc/systemd/system/*) if ! inv_write_unit "$inv_nm" "${inv_path:-$(systemctl show -p ExecStart --value "$inv_nm" 2>/dev/null | sed -n \'s/^.*path=\\([^ ;]*\\).*/\\1/p\' | head -n 1)}" "${inv_desc:-$(systemctl show -p Description --value "$inv_nm" 2>/dev/null | head -n 1)}" ""; then inv_err="the unit file could not be rewritten"',
            '        else systemctl daemon-reload 2>/dev/null; inv_ok=true; fi;;',
            '      "") inv_err="that unit has no file on this device (a generated or a not-found unit) - nothing to change";;',
            '      *) inv_err="that unit file belongs to a package ($inv_fr) - only units in /etc/systemd/system are changed here, because a distribution update would silently undo the edit";;',
            '    esac',
            '    if [ "$inv_ok" = "true" ] && [ -n "$inv_start" ]; then if [ "$inv_start" = "disabled" ]; then systemctl disable "$inv_nm" >/dev/null 2>&1 || inv_note="changed but could not be disabled"; else systemctl enable "$inv_nm" >/dev/null 2>&1 || inv_note="changed but could not be enabled"; fi; fi',
            '  elif [ -z "$(systemctl list-unit-files --type=service --no-legend --plain 2>/dev/null | awk -v u="$inv_nm" \'$1==u {print $1}\')" ]; then inv_err="no such service unit on this device - read the services again"',
            '  else',
            '    case "$inv_op" in',
            '      start) if systemctl start "$inv_nm" 2>/dev/null; then inv_ok=true; else inv_err="systemctl start refused or failed"; fi;;',
            '      stop) if systemctl stop "$inv_nm" 2>/dev/null; then inv_ok=true; else inv_err="systemctl stop refused or failed (a masked or a critical unit cannot be stopped)"; fi;;',
            '      restart) if systemctl restart "$inv_nm" 2>/dev/null; then inv_ok=true; else inv_err="systemctl restart refused or failed"; fi;;',
            '      enable) if systemctl enable "$inv_nm" >/dev/null 2>&1; then inv_ok=true; else inv_err="systemctl enable refused (a static or masked unit has no [Install] section)"; fi;;',
            '      disable) if systemctl disable "$inv_nm" >/dev/null 2>&1; then inv_ok=true; else inv_err="systemctl disable refused or failed"; fi;;',
            '      *) inv_err="unknown operation";;',
            '    esac',
            '  fi',
            '  inv_res="$inv_res,{\\"op\\":\\""$(inv_q "$inv_op")"\\",\\"target\\":\\""$(inv_q "$inv_nm")"\\",\\"ok\\":$inv_ok,\\"error\\":\\""$(inv_q "$inv_err")"\\",\\"note\\":\\""$(inv_q "$inv_note")"\\"}"',
            '}',
            // here-doc, not a pipe: a pipeline would run the loop in a subshell and lose inv_res
            'inv_dec=$(printf "%s" "$inv_opsb64" | base64 -d 2>/dev/null)',
            'inv_us=$(printf \'\\037\')',
            'while IFS="$inv_us" read -r inv_o1 inv_o2 inv_o3 inv_o4 inv_o5 inv_o6 inv_o7; do',
            '  [ -n "$inv_o1" ] || continue',
            '  inv_one "$inv_o1" "$inv_o2" "$inv_o3" "$inv_o4" "$inv_o5" "$inv_o6" "$inv_o7"',
            'done <<INVSVCEOF',
            '$inv_dec',
            'INVSVCEOF',
            'inv_ansJson=$(printf \'{"services":[],"total":0,"ownService":"","results":[%s],"error":""}\' "${inv_res#,}")',
            obj.wgAnswerSh(obj.SVC_MARKER, 'inv_ansJson')
        ].join(String.fromCharCode(10));
    };

    // ---- transport, storage, handlers ----

    /** @brief Append a line to the service log (rotated ~5 MB). Records operations and outcomes. */
    obj.svcLog = function (line) {
        try {
            var dir = path.dirname(obj.svcLogPath);
            if (!fs.existsSync(dir)) { fs.mkdirSync(dir, { recursive: true }); }
            try { if (fs.existsSync(obj.svcLogPath) && (fs.statSync(obj.svcLogPath).size > 5 * 1024 * 1024)) { fs.renameSync(obj.svcLogPath, obj.svcLogPath + '.old'); } } catch (e) { }
            fs.appendFileSync(obj.svcLogPath, new Date().toISOString() + ' ' + String(line).replace(/\r?\n/g, ' ') + String.fromCharCode(10));
        } catch (e) { }
    };

    obj.svcLoadResults = function () {
        obj.svcResults = {};
        try {
            if (fs.existsSync(obj.svcResultsPath)) {
                var d = JSON.parse(fs.readFileSync(obj.svcResultsPath, 'utf8'));
                if (d && typeof d === 'object' && !Array.isArray(d)) { obj.svcResults = d; }
            }
        } catch (e) { obj.svcResults = {}; }
    };
    obj.svcSaveResults = function () {
        try { fs.writeFileSync(obj.svcResultsPath, JSON.stringify(obj.svcResults, null, 2)); } catch (e) { }
    };

    /**
     * @brief Send a service script to one online, idle node of a supported platform.
     * @param {string} nodeid - The node id.
     * @param {string} script - The generated script.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {object} { started } | { busy: true } | { error }.
     */
    obj.svcDispatch = function (nodeid, script, platform, kind) {
        try {
            var ws = obj.meshServer.webserver;
            if (!obj.routeHookInstalled) { try { obj.installRouteHook(); } catch (e) { } }
            var agent = (ws != null && ws.wsagents != null) ? ws.wsagents[nodeid] : null;
            if ((agent == null) || (typeof agent.send !== 'function')) { return { error: 'offline' }; }
            if ((obj.svcPending[nodeid] != null) || (obj.staPending != null && obj.staPending[nodeid] != null) ||
                (obj.tskPending != null && obj.tskPending[nodeid] != null) || (obj.netPending != null && obj.netPending[nodeid] != null) ||
                (obj.luPending != null && obj.luPending[nodeid] != null) || (obj.syPending != null && obj.syPending[nodeid] != null) ||
                (obj.licPending != null && obj.licPending[nodeid] != null) || (obj.rbPending != null && obj.rbPending[nodeid] != null) ||
                (obj.wuPending != null && obj.wuPending[nodeid] != null) || (obj.devPending != null && obj.devPending[nodeid] != null) ||
                (obj.wgPending != null && obj.wgPending[nodeid] != null) || (obj.osPending != null && obj.osPending[nodeid] != null) ||
                (obj.swPending != null && obj.swPending[nodeid] != null) || (obj.shPending != null && obj.shPending[nodeid] != null) || (obj.gpPending != null && obj.gpPending[nodeid] != null) || (obj.srPending != null && obj.srPending[nodeid] != null || (obj.prPending != null && obj.prPending[nodeid] != null))) { return { busy: true }; }
            var sid = obj.SVC_SESSION_PREFIX + obj.safeNodeDir(nodeid);
            var entry = { nodeid: nodeid, sid: sid, since: Date.now() };
            entry.timer = setTimeout(function () { obj.svcTimeout(entry); }, obj.SVC_TIMEOUT_MS);
            obj.svcPending[nodeid] = entry;
            // v6.8.0 (issue #19): a run that only READS lowers its own process priority on the device.
            var low = obj.lowPriorityKind(kind);
            var cmd = (platform === 'linux')
                ? { action: 'runcommands', type: 3, cmds: obj.osLinuxTransport(script, low), runAsUser: 0, reply: true, sessionid: sid, responseid: sid }
                : { action: 'runcommands', type: 1, cmds: obj.wgTransport(script, low), runAsUser: 0, reply: true, sessionid: sid, responseid: sid };
            try { agent.send(JSON.stringify(cmd)); }
            catch (ex) { clearTimeout(entry.timer); delete obj.svcPending[nodeid]; return { error: 'send-failed: ' + ex.message }; }
            return { started: true, sid: sid };
        } catch (e) { return { error: e.message }; }
    };

    /** @brief True when a node currently has a service run in flight. */
    obj.svcIsBusy = function (nodeid) { return (nodeid != null) && (obj.svcPending != null) && (obj.svcPending[nodeid] != null); };

    /** @brief Shape one stored answer into the bounded record this plugin keeps. */
    obj.svcShape = function (data, entry) {
        var s = function (v, n) { return String(v == null ? '' : v).substring(0, n); };
        var b = function (v) { return v === true; };
        var i = function (v) { var n = parseInt(v, 10); return isNaN(n) ? 0 : n; };
        var rec = { time: new Date().toISOString(), platform: s(entry.platform, 10) };
        if (data == null) {
            rec.error = 'unparsable';
            rec.services = []; rec.results = []; rec.total = 0; rec.ownService = '';
            return rec;
        }
        rec.services = Array.isArray(data.services) ? data.services.slice(0, obj.SVC_MAX_SERVICES).map(function (x) {
            return {
                name: s(x && x.name, 200), displayName: s(x && x.displayName, 300), description: s(x && x.description, 1000),
                state: s(x && x.state, 30), sub: s(x && x.sub, 30), load: s(x && x.load, 30),
                startMode: s(x && x.startMode, 30), preset: s(x && x.preset, 30),
                delayed: b(x && x.delayed), startName: s(x && x.startName, 200), path: s(x && x.path, 600),
                pid: i(x && x.pid), exitCode: i(x && x.exitCode), serviceType: s(x && x.serviceType, 30),
                acceptStop: b(x && x.acceptStop), unknownConfig: b(x && x.unknownConfig),
                dependents: i(x && x.dependents), editable: b(x && x.editable), isOwn: b(x && x.isOwn)
            };
        }) : [];
        rec.total = i(data.total);
        rec.ownService = s(data.ownService, 200);
        rec.results = Array.isArray(data.results) ? data.results.slice(0, obj.SVC_MAX_RESULTS).map(function (r) {
            return { op: s(r && r.op, 20), target: s(r && r.target, 200), ok: b(r && r.ok), error: s(r && r.error, 300), note: s(r && r.note, 300) };
        }) : [];
        if (data.error) { rec.error = s(data.error, 300); }
        return rec;
    };

    /** @brief Answer of a service session (consumed by lib/collector.js). */
    obj.svcHandleResponse = function (nodeid, command) {
        var entry = obj.svcPending[nodeid];
        if (entry == null) { return; }
        if (entry.timer) { clearTimeout(entry.timer); }
        delete obj.svcPending[nodeid];
        var text = (typeof command.result === 'string') ? command.result : JSON.stringify(command.result || '');
        var data = obj.wgPayloadFromTextB64(text, obj.SVC_MARKER);
        if ((data == null) && (typeof entry.cbuf === 'string')) { data = obj.wgPayloadFromTextB64(entry.cbuf, obj.SVC_MARKER); }
        var rec = obj.svcShape((data == null) ? null : data, entry);
        if (data == null) { rec.error = (text.indexOf(obj.SVC_MARKER) >= 0) ? 'unparsable' : 'no-marker'; }
        var okCount = rec.results.filter(function (x) { return x.ok; }).length;
        // an APPLY run answers no listing - it must not wipe the last one (same rule as every other engine)
        var prev = obj.svcResults[obj.safeNodeDir(nodeid)];
        if (entry.kind === 'list') {
            rec.listTime = rec.time;
        } else if (prev) {
            rec.services = prev.services || []; rec.total = prev.total || 0;
            rec.ownService = prev.ownService || ''; rec.listTime = prev.listTime || prev.time;
        } else {
            rec.listTime = '';
        }
        obj.svcResults[obj.safeNodeDir(nodeid)] = rec;
        obj.svcSaveResults();
        obj.svcLog(nodeid + ' - ' + (entry.kind || 'list') + ': ' + rec.services.length + ' service(s) of ' +
            rec.total + ', ' + okCount + '/' + rec.results.length + ' operation(s) ok' +
            (rec.error ? (' error=' + rec.error) : ''));
        obj.wgRaiseNodeEvent(nodeid, 'Services: ' + (entry.kind === 'list'
            ? (rec.services.length + ' service(s) listed.')
            : (okCount + ' of ' + rec.results.length + ' operation(s) succeeded.')));
    };

    /** @brief Watchdog for a service session that never answered. */
    obj.svcTimeout = function (entry) {
        if ((entry == null) || (obj.svcPending[entry.nodeid] !== entry)) { return; }
        delete obj.svcPending[entry.nodeid];
        var rec = { time: new Date().toISOString(), platform: String(entry.platform || ''), services: [], results: [], total: 0, ownService: '', error: 'timeout' };
        var prev = obj.svcResults[obj.safeNodeDir(entry.nodeid)];
        if (prev) {
            rec.services = prev.services || []; rec.total = prev.total || 0; rec.ownService = prev.ownService || '';
            rec.listTime = prev.listTime || prev.time || '';
        }
        obj.svcResults[obj.safeNodeDir(entry.nodeid)] = rec;
        obj.svcSaveResults();
        obj.svcLog(entry.nodeid + ' - no answer within the timeout');
    };

    /** @brief The platform a service run may target: windows or linux, nothing else. */
    obj.svcPlatformOf = function (node) {
        var p = '';
        try { p = obj.osPlatformOf(node); } catch (e) { p = ''; }
        return (p === 'windows' || p === 'linux') ? p : '';
    };

    /** @brief POST svc_list: dispatch the read-only listing on one device. */
    obj.svcListHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            var pf = obj.svcPlatformOf(docs[0]);
            if (!pf) { return send({ error: 'Services are managed on Windows and Linux devices.' }); }
            var script = (pf === 'linux') ? obj.svcBuildLinuxListScript() : obj.svcBuildWinListScript();
            var r = obj.svcDispatch(nodeid, script, pf, 'list');
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: 'Another task is running on this device - try again later.' }); }
            if (obj.svcPending[nodeid]) { obj.svcPending[nodeid].kind = 'list'; obj.svcPending[nodeid].platform = pf; }
            obj.svcLog(nodeid + ' - list dispatched by ' + ((user && user.name) || '?'));
            send({ started: true });
        });
    };

    /**
     * @brief POST svc_apply: run a validated DATA-ONLY operation list on ONE device. The typed device name is
     * required for every operation that can stop the machine from working (stop, restart, disable, change,
     * create) and is re-checked here, so a bypassed browser prompt is still refused.
     */
    obj.svcApplyHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var rawOps = body.ops;
        if (typeof rawOps === 'string') { try { rawOps = JSON.parse(rawOps); } catch (e) { return send({ error: 'The operation list is not valid JSON.' }); } }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            var node = docs[0];
            var pf = obj.svcPlatformOf(node);
            if (!pf) { return send({ error: 'Services are managed on Windows and Linux devices.' }); }
            var ops = obj.svcSanitizeOps(rawOps, pf);
            if (ops == null) {
                return send({ error: 'The operation list is unusable - nothing was sent to the device. Start, stop, restart, enable, disable, change and create are the only operations, and there is no delete.' });
            }
            // the typed device name for everything that can stop this machine from working
            var needsConfirm = ops.some(function (o) { return obj.svcNeedsConfirm(o.op); });
            if (needsConfirm) {
                var want = String((typeof node.name === 'string' && node.name.trim() !== '') ? node.name.trim() : (node.rname || node.name || ''));
                var got = String(body.confirm || '').trim();
                if (got.toLowerCase() !== String(want).toLowerCase()) {
                    return send({ error: 'Confirmation does not match the device name - nothing was sent to the device.' });
                }
            }
            var unknown = obj.svcUnknownTarget(nodeid, ops);
            if (unknown !== '') { return send({ error: unknown.charAt(0).toUpperCase() + unknown.substring(1) + '.' }); }
            var prot = obj.svcProtectedTarget(nodeid, ops);
            if (prot !== '') { return send({ error: prot.charAt(0).toUpperCase() + prot.substring(1) + '.' }); }
            var script = (pf === 'linux') ? obj.svcBuildLinuxApplyScript(ops) : obj.svcBuildWinApplyScript(ops);
            var r = obj.svcDispatch(nodeid, script, pf);
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: 'Another task is running on this device - try again later.' }); }
            if (obj.svcPending[nodeid]) { obj.svcPending[nodeid].kind = 'apply'; obj.svcPending[nodeid].platform = pf; }
            // the log names the operation, the service and the actor - never a binary path or a description,
            // which can carry a token or a share name
            obj.svcLog(nodeid + ' - apply dispatched by ' + ((user && user.name) || '?') +
                (needsConfirm ? ' (device name confirmed)' : '') + ': ' +
                ops.map(function (o) { return o.op + ' ' + o.name; }).join(','));
            send({ started: true, ops: ops.length });
        });
    };

    /** @brief POST svc_get: the STORED listing of one device - no device traffic. */
    obj.svcGetHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var nodeid = String((req.body || {}).nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var e = obj.svcResults[obj.safeNodeDir(nodeid)] || null;
        var p = obj.svcPending[nodeid];
        send({ nodeId: nodeid, data: e, pending: p ? { since: p.since, kind: p.kind || '' } : null });
    };

    /** @brief POST svc_status: every supported device with the counts of its stored listing. */
    obj.svcStatusHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        try {
            obj.db.GetAllType('mesh', function (merr, meshes) {
                var meshNames = {};
                if (!merr && meshes) { for (var mi = 0; mi < meshes.length; mi++) { var mm = meshes[mi]; if (mm && mm._id && mm.deleted == null) { meshNames[mm._id] = mm.name || mm._id; } } }
                obj.db.GetAllType('node', function (nerr, nodes) {
                    var ws = obj.meshServer.webserver, devices = [];
                    if (!nerr && nodes) {
                        for (var i = 0; i < nodes.length && devices.length < 2000; i++) {
                            var nd = nodes[i];
                            if ((nd == null) || (nd._id == null) || (nd.deleted != null)) { continue; }
                            var pf = obj.svcPlatformOf(nd);
                            if (!pf) { continue; }
                            var e = obj.svcResults[obj.safeNodeDir(nd._id)];
                            var run = 0, stoppedAuto = 0, dis = 0, failed = 0, own = 0;
                            if (e && Array.isArray(e.services)) {
                                for (var k = 0; k < e.services.length; k++) {
                                    var sv = e.services[k];
                                    var running = (pf === 'linux') ? (String(sv.state || '') === 'active') : (String(sv.state || '') === 'Running');
                                    if (running) { run++; }
                                    if (pf === 'linux') {
                                        if (String(sv.sub || '') === 'failed') { failed++; }
                                        if (String(sv.startMode || '') === 'disabled') { dis++; }
                                    } else {
                                        if (String(sv.startMode || '') === 'Auto' && !running) { stoppedAuto++; }
                                        if (String(sv.startMode || '') === 'Disabled') { dis++; }
                                    }
                                    if (sv.isOwn === true) { own++; }
                                }
                            }
                            devices.push({
                                id: nd._id, host: obj.getHostName(nd), given: (typeof nd.name === 'string') ? nd.name.trim() : '',
                                group: meshNames[nd.meshid] || nd.meshid || '', os: String(nd.osdesc || '').substring(0, 120), platform: pf,
                                online: (ws != null && ws.wsagents != null && ws.wsagents[nd._id] != null),
                                last: e ? {
                                    time: e.time, listTime: e.listTime || e.time, services: (e.services || []).length, total: e.total || 0,
                                    running: run, stoppedAuto: stoppedAuto, disabled: dis, failed: failed, own: own,
                                    ops: (e.results || []).length, error: e.error || ''
                                } : null,
                                pending: obj.svcPending[nd._id] ? { since: obj.svcPending[nd._id].since, kind: obj.svcPending[nd._id].kind || '' } : null
                            });
                        }
                    }
                    send({ devices: devices, running: Object.keys(obj.svcPending || {}).length > 0 });
                });
            });
        } catch (e) { send({ error: e.message }); }
    };
};
