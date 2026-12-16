/**
 * @file lib/swdeploy.js
 * @brief Software deployment engine (v4.0.0): the install scripts (Windows PowerShell / POSIX sh), the agent dispatch (wget + runcommands), the reconnect queue with its sweep, the per-device answer handling and the admin feedback events.
 * Delivery is MeshCentral's own mechanism (verified in webserver.js handleUploadFileBatch and
 * agents/meshcore.js case 'wget'/serverFetchFile): a wget command makes the agent HTTPS-GET a
 * cookie-authenticated URL from ITS OWN server target - TLS is checked against the control-channel
 * certificate hash, so no device needs any certificate import - and write the body to a fixed path.
 * The agent answers wget with NOTHING (failures only appear as session-less console text), so the
 * install script here polls for the file and verifies the task's SHA-256 BEFORE executing anything:
 * a missing or corrupt download ends as state 'no-file', never as a silent success, and the script
 * removes the file again. While a device only waits, the wget is re-sent with a fresh cookie
 * (swWgetRetry, v4.3.3 - the ticket lives 5 minutes) and the agent's own console words are put into
 * the device note (swWgetCrumbs), so 'no-file' names the reason instead of guessing. Sessions use the invscanner-sw- prefix and the @@INVSWD@@ marker over the
 * same routeAgentCommand hook as the winget/OS engines; one agent runs ONE command session at a
 * time, so all three pumps skip nodes the others hold. Installs run as SYSTEM (Windows) / root
 * (Linux), silently; no device is ever rebooted (exit 3010/1641 -> ok + reboot pending). Offline
 * devices stay queued and are dispatched by the agent-connect hook or the periodic sweep.
 *
 * Part of the MeshCentral Inventory & Vulnerability Scanner plugin; see ../inventoryscanner.js
 * for the module list and the attach order. Every member is attached to the shared plugin
 * object, so cross-module calls go through obj.name(...) and stay replaceable at runtime.
 */

"use strict";

/**
 * @brief Attach this module's members to one plugin instance.
 * @param {object} obj - The plugin object created by the entry point.
 */
module.exports.attach = function (obj) {
    /** @type {Array<object>} dispatch queue entries { taskId, nodeid }. */
    obj.swQueue = [];
    /** @type {Object<string, object>} nodeid -> in-flight deploy session. */
    obj.swPending = {};
    /** @type {number} devices with a deploy script currently running. */
    obj.swActive = 0;

    obj.SW_MARKER = '@@INVSWD@@';
    obj.SW_SESSION_PREFIX = 'invscanner-sw-';
    obj.SW_MAX_PARALLEL = 2;
    obj.SW_RUN_TIMEOUT_MS = 2 * 60 * 60 * 1000;
    /** @type {number} minutes the on-device script waits for the wget download to land. */
    obj.SW_FILE_WAIT_MIN = 15;
    /** @type {number} while a device is only waiting for its file, the wget is RE-sent this often with
     *  a freshly minted cookie. Reasons (all seen in practice): the agentdownload ticket lives only
     *  5 MINUTES (webserver.js decodeCookie(.., 5)), an agent drops a wget that arrives while its own
     *  4-HTTPS-request cap is used up (meshcore.js serverFetchFile), and a proxy/restart between the
     *  dispatch and the agent's request answers 404 once and for all. Re-sending costs nothing: the
     *  device still has overwrite:true plus the same name, and the install script only ever acts on
     *  a matching SHA-256, so a duplicate download is harmless. */
    obj.SW_WGET_RETRY_MS = 90 * 1000;
    /** @type {number} hard cap of re-sends per device and attempt. An agent tracks its own downloads by
     *  urlpath (meshcore.js serverFetchFile: at most 4, entries are removed when a request ends), so
     *  re-sending forever could pile up and jam the agent's downloader - 4 re-sends (5 tickets total)
     *  is what MeshCentral's own batch upload would put on the wire for ONE task anyway. */
    obj.SW_WGET_RETRIES_MAX = 4;
    /** @type {number} hard cap of devices per task. */
    obj.SW_MAX_DEVICES = 500;
    /** @type {number} sweep cadence for the reconnect queue. */
    obj.SW_SWEEP_MS = 10 * 60 * 1000;

    // ---- scripts (one statement per line; every value is server-generated or fully quoted) ----

    /**
     * @brief Body of a PowerShell single-quoted literal. PowerShell treats U+2018, U+2019, U+201A
     * and U+201B exactly like the ASCII apostrophe as quote characters (verified on PS 5.1), so
     * every one of them is doubled - doubling only the ASCII quote (pre-4.3.0) let a typographic
     * quote in a file name or argument string end the literal early.
     */
    obj.swPsQuote = function (s) { return String(s).replace(/['\u2018\u2019\u201A\u201B]/g, '$&$&'); };

    /**
     * @brief Windows PowerShell script: wait for the wget file, verify SHA-256, install silently
     * (msiexec /i or /update with /qn /norestart; other types through Start-Process -Wait), clean
     * up, answer ONE marker line. Never reboots; 3010/1641 are reported as ok + reboot pending.
     * @param {object} task - Task record (stageFile/sha256/ext/args must already be validated).
     * @returns {string} The script text.
     */
    obj.swBuildWindowsScript = function (task) {
        var p = obj.swStagePaths(task);
        var args = obj.swSafeArgs(task.args || '');
        var psq = obj.swPsQuote;
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$invStage = '" + psq(p.winPath) + "'",
            "$invHash = '" + String(task.sha256 || '').toLowerCase().replace(/[^a-f0-9]/g, '') + "'",
            "$invExt = '" + String(task.ext || 'exe').replace(/[^a-z0-9]/g, '') + "'",
            "$invName = '" + psq(obj.swSanitizeName(task.fileName)) + "'",
            "$invArgs = '" + psq(args) + "'",
            "$invWaitMin = " + obj.SW_FILE_WAIT_MIN
        ].concat(obj.psTranscriptLines('invscanner-deploy.log'), [
            "$invGot = $false; $invFs = $null; $invSaw = 0; $invSeen = ''; $invDeadline = (Get-Date).AddMinutes($invWaitMin)",
            // The staged file is opened with FileShare.Read and stays open until the installer finished:
            // nobody can modify, replace or delete it between the SHA-256 check and the execution
            // (v4.3.0, closes the check-then-use window; while wget still writes, the open fails and the loop waits).
            "while ((Get-Date) -lt $invDeadline) { if (Test-Path -LiteralPath $invStage) { $invSaw = 1; try { $invFs = [System.IO.File]::Open($invStage, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read); $invH = (Get-FileHash -InputStream $invFs -Algorithm SHA256).Hash; if ($invH -and ($invH.Replace('-','') -ieq $invHash)) { $invGot = $true; break }; $invSeen = [string]$invH; $invFs.Dispose(); $invFs = $null } catch { if ($null -ne $invFs) { $invFs.Dispose(); $invFs = $null } } }; Start-Sleep -Seconds 3 }",
            "$invSeenS = $invSeen; if ($invSeenS.Length -gt 16) { $invSeenS = $invSeenS.Substring(0, 16) }; $invWhy = $(if ($invSaw -eq 1) { 'a file appeared at ' + $invStage + ' but its SHA-256 never matched (last seen ' + $invSeenS + '*) - a partial, replaced or corrupt download' } else { 'nothing ever appeared at ' + $invStage + ' - the agent never fetched the file (wget blocked, ticket expired, or still queued after ' + $invWaitMin + ' minutes)' })",
            "if (-not $invGot) { try { Remove-Item -LiteralPath $invStage -Force -ErrorAction SilentlyContinue } catch { }; " + obj.wgAnswerPsInline(obj.SW_MARKER, "@{ deploy=$true; state='no-file'; name=$invName; exit=$null; reboot=$false; error=('the download never arrived on the device: ' + $invWhy) }", 3) + "; Stop-Transcript -ErrorAction SilentlyContinue | Out-Null; exit }",
            // v4.3.1: never START the installer from C:\Windows\Temp. Standard users may create files there, and
            // Windows loads DLLs from the folder of the started program first (DLL search order, CWE-427) - a
            // planted DLL next to a SYSTEM installer would run as SYSTEM. The verified bytes are therefore copied
            // into a fresh folder that is created atomically with a protected ACL (SYSTEM + Administrators only,
            // no inheritance), re-hashed there through a write-locked handle and started from that folder, which
            // is also the working directory. A folder that already existed or does not carry exactly that ACL is
            // refused (nothing runs).
            "$invRunDir = $null; $invRun = $null; $invRunFs = $null; $invPrivErr = ''",
            "try { $invRunDir = Join-Path ([System.IO.Path]::GetDirectoryName($invStage)) ('invsw-run-' + [guid]::NewGuid().ToString('N')); if (Test-Path -LiteralPath $invRunDir) { throw 'private folder already exists' }; $invDS = New-Object System.Security.AccessControl.DirectorySecurity; $invDS.SetAccessRuleProtection($true, $false); foreach ($invS in @('S-1-5-18', 'S-1-5-32-544')) { $invDS.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($invS)), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))) }; $null = [System.IO.Directory]::CreateDirectory($invRunDir, $invDS); $invRA = Get-Acl -LiteralPath $invRunDir; $invBad = @($invRA.Access | Where-Object { @('S-1-5-18', 'S-1-5-32-544') -notcontains $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value }); if ((-not $invRA.AreAccessRulesProtected) -or ($invBad.Count -gt 0)) { throw 'private folder ACL not as expected' }; $invRun = Join-Path $invRunDir ('setup.' + $invExt); $invOut = [System.IO.File]::Open($invRun, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None); try { $invFs.Position = 0; $invFs.CopyTo($invOut) } finally { $invOut.Dispose() }; $invRunFs = [System.IO.File]::Open($invRun, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read); $invH2 = (Get-FileHash -InputStream $invRunFs -Algorithm SHA256).Hash; if (-not ($invH2 -and ($invH2.Replace('-','') -ieq $invHash))) { throw 'hash of the private copy does not match' } } catch { $invPrivErr = [string]$_; if ($invPrivErr.Length -gt 200) { $invPrivErr = $invPrivErr.Substring(0,200) }; $invRun = $null }",
            "try { if ($null -ne $invFs) { $invFs.Dispose(); $invFs = $null } } catch { }; try { Remove-Item -LiteralPath $invStage -Force -ErrorAction SilentlyContinue } catch { }",
            "if ($null -eq $invRun) { try { if ($null -ne $invRunFs) { $invRunFs.Dispose() } } catch { }; try { if ($invRunDir -and (Test-Path -LiteralPath $invRunDir)) { Remove-Item -LiteralPath $invRunDir -Recurse -Force -ErrorAction SilentlyContinue } } catch { }; " + obj.wgAnswerPsInline(obj.SW_MARKER, "@{ deploy=$true; state='error'; name=$invName; exit=$null; reboot=$false; error=('could not prepare the protected run folder, nothing was executed: ' + $invPrivErr) }", 3) + "; Stop-Transcript -ErrorAction SilentlyContinue | Out-Null; exit }",
            "$invState = 'failed'; $invExit = $null; $invErr = ''; $invReboot = $false",
            "try { if ($invExt -eq 'msi' -or $invExt -eq 'msp') { $invCL = $(if ($invExt -eq 'msp') { '/update \"' + $invRun + '\" /quiet /norestart' } else { '/i \"' + $invRun + '\" /qn /norestart' }); if ($invArgs) { $invCL = $invCL + ' ' + $invArgs }; $invP = Start-Process -FilePath 'msiexec.exe' -ArgumentList $invCL -WorkingDirectory $invRunDir -Wait -PassThru } elseif ($invArgs) { $invP = Start-Process -FilePath $invRun -ArgumentList $invArgs -WorkingDirectory $invRunDir -Wait -PassThru } else { $invP = Start-Process -FilePath $invRun -WorkingDirectory $invRunDir -Wait -PassThru }; $invExit = [int]$invP.ExitCode; if ($invExit -eq 0) { $invState = 'ok' } elseif (($invExit -eq 3010) -or ($invExit -eq 1641)) { $invState = 'ok'; $invReboot = $true } else { $invState = 'failed' } } catch { $invState = 'error'; $invErr = [string]$_.Exception.Message; if ($invErr.Length -gt 300) { $invErr = $invErr.Substring(0,300) } }",
            "try { if ($null -ne $invRunFs) { $invRunFs.Dispose(); $invRunFs = $null } } catch { }",
            "try { if ($invRunDir -and (Test-Path -LiteralPath $invRunDir)) { Remove-Item -LiteralPath $invRunDir -Recurse -Force -ErrorAction SilentlyContinue } } catch { }",
            obj.wgAnswerPs(obj.SW_MARKER, '@{ deploy=$true; state=$invState; name=$invName; exit=$invExit; reboot=$invReboot; error=$invErr }', 3),
            "Stop-Transcript -ErrorAction SilentlyContinue | Out-Null"
        ]).join(String.fromCharCode(10));
    };

    /**
     * @brief Linux script (POSIX sh as root through osLinuxTransport): wait for the wget file,
     * verify sha256sum, install by type (dpkg -i / rpm -Uvh / sh / direct exec - arguments are
     * word-split on spaces, quotes inside them stay literal), log to /var/log/invscanner-deploy.log,
     * answer the marker via printf. Windows packages on Linux: refused, never "executed". No reboot.
     * @param {object} task - Task record (validated).
     * @returns {string} The script text.
     */
    obj.swBuildLinuxScript = function (task) {
        var p = obj.swStagePaths(task);
        var args = obj.swSafeArgs(task.args || '');
        var shq = function (s) { return String(s).split("'").join("'\\''"); };
        var ext = String(task.ext || 'bin').replace(/[^a-z0-9]/g, '');
        return [
            "F='" + shq(p.linPath) + "'",
            "HASH='" + String(task.sha256 || '').toLowerCase().replace(/[^a-f0-9]/g, '') + "'",
            "NAME='" + shq(obj.swSanitizeName(task.fileName)) + "'",
            "ARGS='" + shq(args) + "'",
            "EXT='" + ext + "'",
            "LOG=/var/log/invscanner-deploy.log",
            "[ -L \"$LOG\" ] && LOG=/dev/null",
            "if [ -f \"$LOG\" ] && [ \"$(wc -c < \"$LOG\")\" -gt 5242880 ]; then mv -f \"$LOG\" \"$LOG.old\"; fi",
            "DEADLINE=$(( $(date +%s) + " + (obj.SW_FILE_WAIT_MIN * 60) + " ))",
            // v4.3.0: the verified bytes are what runs. A matching download is copied into a fresh
            // root-only directory (mktemp -d, mode 700) and hashed AGAIN there; only that private
            // copy is executed, so nothing in the world-writable /var/tmp can be swapped between
            // the check and the execution (check-then-use, CWE-367).
            "umask 077",
            "P=''; PD=$(mktemp -d /var/tmp/invsw-run.XXXXXXXX 2>/dev/null) && chmod 700 \"$PD\" && P=\"$PD/pkg.$EXT\"",
            "GOT=0; SAW=0; SEEN=''",
            "while [ -n \"$P\" ] && [ \"$(date +%s)\" -lt \"$DEADLINE\" ]; do if [ -f \"$F\" ] && [ ! -L \"$F\" ]; then SAW=1; H=$(sha256sum \"$F\" 2>/dev/null | cut -d' ' -f1); SEEN=\"$H\"; if [ \"$H\" = \"$HASH\" ] && cp \"$F\" \"$P\" 2>/dev/null; then H2=$(sha256sum \"$P\" 2>/dev/null | cut -d' ' -f1); if [ \"$H2\" = \"$HASH\" ]; then GOT=1; break; fi; fi; rm -f \"$P\" 2>/dev/null; fi; sleep 2; done",
            "rm -f \"$F\" 2>/dev/null",
            "STATE=; EXIT=-1; NOTE=''",
            "if [ \"$GOT\" != \"1\" ]; then STATE=no-file; SE=\"$SEEN\"; if [ ${#SE} -gt 16 ]; then SE=$(printf '%s' \"$SE\" | cut -c1-16); fi; if [ \"$SAW\" = \"1\" ]; then NOTE=\"a file appeared at $F but its sha256 never matched, last seen $SE - partial or replaced download\"; else NOTE=\"nothing ever appeared at $F - the agent never fetched the file, wget failed or its ticket expired\"; fi; else",
            "  if [ \"$EXT\" != 'deb' ] && [ \"$EXT\" != 'rpm' ] && [ \"$EXT\" != 'msi' ] && [ \"$EXT\" != 'msp' ]; then chmod 700 \"$P\" 2>/dev/null; fi",
            "  export DEBIAN_FRONTEND=noninteractive",
            "  case \"$EXT\" in",
            "    deb) set -- dpkg -i \"$P\" $ARGS ;;",
            "    rpm) set -- rpm -Uvh \"$P\" $ARGS ;;",
            "    sh) set -- sh \"$P\" $ARGS ;;",
            "    bin) set -- \"$P\" $ARGS ;;",
            "    msi) STATE=failed; NOTE='this is a Windows installer and cannot be deployed to Linux';;",
            "    msp) STATE=failed; NOTE='this is a Windows installer and cannot be deployed to Linux';;",
            "    *) set -- \"$P\" $ARGS ;;",
            "  esac",
            "  if [ -z \"$STATE\" ]; then \"$@\" >> \"$LOG\" 2>&1 < /dev/null; EXIT=$?; if [ \"$EXIT\" = \"0\" ]; then STATE=ok; else STATE=failed; fi; fi",
            "fi",
            "[ -n \"$PD\" ] && rm -rf \"$PD\" 2>/dev/null",
            "NOTE=$(printf '%s' \"$NOTE\" | tr -d '\\\\\"')",
            "TAIL=$(tail -n 4 \"$LOG\" 2>/dev/null | tr '\\n\\r\\t' '   ' | tr -d '\\000-\\037\\\\\"' | cut -c1-300)",
            "inv_ansJson=$(printf '{\"deploy\":true,\"state\":\"%s\",\"name\":\"%s\",\"exit\":%d,\"reboot\":false,\"error\":\"%s %s\"}' \"$STATE\" \"$(printf '%s' \"$NAME\" | tr -d '\\\\\"')\" \"$EXIT\" \"$NOTE\" \"$TAIL\")",
            obj.wgAnswerSh(obj.SW_MARKER, 'inv_ansJson')
        ].join(String.fromCharCode(10));
    };

    // ---- dispatch ----

    /** @brief The agent wget command (shape verified in webserver.js handleUploadFileBatch). */
    obj.swWgetCommand = function (task, nodeid, platform) {
        var p = obj.swStagePaths(task);
        var c = obj.swDownloadCookie(nodeid, p.file);
        if (c == null) return null;
        var hash = null;
        try {
            if (!(obj.meshServer.args != null && obj.meshServer.args.ignoreagenthashcheck === true)) {
                var h = obj.meshServer.webserver != null ? obj.meshServer.webserver.webCertificateFullHashs : null;
                if (h != null) { hash = Buffer.from(h[obj.swNodeDomain(nodeid)] || h[''] || '', 'binary').toString('hex'); if (hash === '') hash = null; }
            }
        } catch (e) { hash = null; }
        return {
            action: 'wget', userid: 'server', username: 'inventoryscanner', remoteaddr: '', consent: 0,
            overwrite: true, createFolder: false,
            urlpath: obj.swDomainUrlPrefix(obj.swNodeDomain(nodeid)) + 'agentdownload.ashx?c=' + c,
            path: platform === 'windows' ? p.winPath : p.linPath,
            folder: platform === 'windows' ? 'C:\\Windows\\Temp' : '/var/tmp',
            servertlshash: hash
        };
    };

    /**
     * @brief Re-send the wget of a device whose install script is still waiting for the file, with a
     * FRESH cookie (the ticket expires after 5 minutes) and after making sure the staged copy is
     * still on the server (a swept file would answer 404 forever). Stops by itself when the session
     * ended, the device went offline (connect hook / sweep re-dispatch) or the wait window is over.
     * @param {object} entry - the pending session.
     * @param {number} deadline - epoch ms until which re-sending makes sense.
     */
    obj.swWgetRetry = function (entry, deadline) {
        try {
            if ((entry == null) || (obj.swPending[entry.nodeid] !== entry)) return;
            entry.dlTimer = null; // this call IS the timer that was armed for it
            var task = obj.swTasks[entry.taskId];
            if ((task == null) || task.done === true) return;
            var dev = task.devices[entry.nodeid];
            if ((dev == null) || dev.state !== 'running') return;
            var ws = obj.meshServer.webserver;
            var agent = (ws != null && ws.wsagents != null) ? ws.wsagents[entry.nodeid] : null;
            if ((agent == null) || (typeof agent.send !== 'function')) return; // offline - reconnect/sweep runs it
            obj.swEnsureStaged(task, function (serr) {
                try {
                    if (serr || (obj.swPending[entry.nodeid] !== entry)) return;
                    var cmd = obj.swWgetCommand(task, entry.nodeid, entry.platform);
                    if (cmd == null) return;
                        entry.wgetTries = (entry.wgetTries || 0) + 1;
                        agent.send(JSON.stringify(cmd));
                        obj.swLog(entry.nodeid + ' - download ticket re-sent (attempt ' + entry.wgetTries + ', fresh cookie)');
                        // stop when more would be pointless: the agent's own downloader cap, or the device
                        // script is about to reach its own wait window (it answers no-file by itself then)
                        if (entry.wgetTries >= obj.SW_WGET_RETRIES_MAX) {
                            obj.swLog(entry.nodeid + ' - no further download re-sends (re-send cap), the device script reaches its own timeout');
                        } else if (Date.now() + obj.SW_WGET_RETRY_MS >= deadline) {
                            obj.swLog(entry.nodeid + ' - no further download re-sends, the device script reaches its own timeout');
                        } else {
                            entry.dlTimer = setTimeout(function () { obj.swWgetRetry(entry, deadline); }, obj.SW_WGET_RETRY_MS);
                        }
                } catch (e) { obj.swLog(entry.nodeid + ' - download re-send failed: ' + e.message); }
            });
        } catch (e) { }
    };

    /**
     * @brief Distil the agent's session-less console text of a deploy session into what it says about
     * the download. wget answers NOTHING on the runcommands channel (verified in meshcore.js
     * serverFetchFile) - it only prints 'Batch upload failed, because the server replied with HTTP nnn',
     * a 'BadCert' from the TLS pin check or a socket error there. That text is the ONLY evidence of why
     * a file never arrived, so it is kept for the device note instead of being dropped with the buffer.
     * @param {string} cbuf - the buffered console text.
     * @returns {string} up to 3 relevant lines joined, '' when the device said nothing about it.
     */
    obj.swWgetCrumbs = function (cbuf) {
        var t = String(cbuf == null ? '' : cbuf);
        if (t === '') return '';
        var keep = [];
        var lines = t.split(/[\r\n]+/);
        for (var i = 0; i < lines.length; i++) {
            var x = lines[i].trim();
            if ((x === '') || (x.indexOf(obj.SW_MARKER) >= 0)) continue;
            if (/batch upload failed|badcert|unable to verify|certificate|self[- ]signed|ECONN|ENOTFOUND|EHOST|ETIMEDOUT|socket hang|reset by peer|connection refused|network unreachable|timed out|HTTP [45][0-9][0-9]|error/i.test(x)) keep.push(x.substring(0, 160));
        }
        return keep.slice(-3).join(' | ').substring(0, 300);
    };

    /** @brief True when a device state needs no further action. */
    obj.swIsFinal = function (state) { return ['ok', 'failed', 'error', 'no-file', 'timeout', 'cancelled', 'unsupported'].indexOf(String(state)) >= 0; };

    /** @brief Queue an explicit device list of a task (used by sw_create_task / sw_retry_task). */
    obj.swEnqueueDevices = function (taskId, nodeids) {
        var task = obj.swTasks[taskId];
        if (task == null) return 0;
        for (var i = 0; i < nodeids.length; i++) {
            var nid = nodeids[i];
            task.devices[nid] = { state: 'queued', time: new Date().toISOString() };
            obj.swQueue.push({ taskId: taskId, nodeid: nid });
        }
        obj.swSaveTasks();
        if (nodeids.length > 0) { obj.swPump(); }
        return nodeids.length;
    };

    /** @brief Feed the deploy queue up to SW_MAX_PARALLEL devices; conflicting sessions requeue at the tail. */
    obj.swPump = function () {
        try {
            var waited = [];
            while ((obj.swActive < obj.SW_MAX_PARALLEL) && obj.swQueue.length > 0) {
                var job = obj.swQueue.shift();
                var task = obj.swTasks[job.taskId];
                if ((task == null) || (task.done === true)) continue;
                var dev = task.devices[job.nodeid];
                if ((dev == null) || (dev.state !== 'queued')) continue;
                if (obj.swPending[job.nodeid] != null || (obj.wgPending && obj.wgPending[job.nodeid] != null) || (obj.osPending && obj.osPending[job.nodeid] != null) || (obj.devPending && obj.devPending[job.nodeid] != null) || (obj.wuPending && obj.wuPending[job.nodeid] != null) || (obj.rbPending && obj.rbPending[job.nodeid] != null) || (obj.licPending && obj.licPending[job.nodeid] != null) || (obj.luPending && obj.luPending[job.nodeid] != null) || (obj.syPending && obj.syPending[job.nodeid] != null) || (obj.netPending && obj.netPending[job.nodeid] != null) || (obj.tskPending && obj.tskPending[job.nodeid] != null) || (obj.staPending && obj.staPending[job.nodeid] != null) || (obj.svcPending && obj.svcPending[job.nodeid] != null) || (obj.shPending && obj.shPending[job.nodeid] != null) || (obj.gpPending && obj.gpPending[job.nodeid] != null) || (obj.srPending && obj.srPending[job.nodeid] != null || (obj.prPending != null && obj.prPending[job.nodeid] != null))) {
                    waited.push(job); // that device is busy with another engine's session
                    continue;
                }
                // Reserve BOTH the parallel slot and the node's single runcommands session NOW,
                // synchronously like wgPump/osPump do - dispatch then resolves asynchronously
                // (db.Get, staging), and the winget/OS pumps must see the node taken in that window.
                var entry = { nodeid: job.nodeid, taskId: job.taskId, sid: obj.SW_SESSION_PREFIX + obj.safeNodeDir(job.nodeid), since: Date.now() };
                entry.timer = setTimeout(function () { obj.swTimeout(entry); }, obj.SW_RUN_TIMEOUT_MS);
                obj.swPending[job.nodeid] = entry;
                obj.swActive++;
                obj.swDispatchNode(task, job.nodeid, dev, entry);
            }
            for (var i = 0; i < waited.length; i++) { obj.swQueue.push(waited[i]); }
            if (obj.swActive === 0 && obj.swQueue.length > 0 && waited.length === obj.swQueue.length) {
                // Only blocked entries are left (all parallel slots idle): stop churning -
                // the connect hook, the sweeps and every finished session pump again.
                obj.swQueue.length = 0;
                setTimeout(function () { obj.swPump(); }, 60000);
            }
        } catch (e) { obj.swLog('deploy pump error: ' + e.message); }
    };

    /**
     * @brief Release a reserved session that never reached the wire: frees the slot, closes or
     * re-queues the device. Every early path of swDispatchNode goes through here so the pump
     * accounting stays exact (one ++ in the pump, exactly one -- here or in response/watchdog).
     */
    obj.swAbortDispatch = function (entry, task, dev, state, note, requeue) {
        try {
            if (entry == null) return;
            if (entry.timer) { clearTimeout(entry.timer); }
            if (entry.dlTimer) { clearTimeout(entry.dlTimer); entry.dlTimer = null; }
            if (obj.swPending[entry.nodeid] === entry) { delete obj.swPending[entry.nodeid]; }
            obj.swActive--;
            if (dev != null && state != null) {
                dev.state = state; dev.time = new Date().toISOString();
                if (note) { dev.note = String(note).substring(0, 300); }
            }
            obj.swSaveTasks();
            if (task != null) { obj.swTaskDoneCheck(task); }
            if (requeue && task != null) { obj.swQueue.push({ taskId: task.id, nodeid: entry.nodeid }); }
        } catch (e) { }
        obj.swPump();
    };

    /** @brief Send wget + the install script for ONE device (slot and session ALREADY RESERVED by the pump). */
    obj.swDispatchNode = function (task, nodeid, dev, entry) {
        try {
            var ws = obj.meshServer.webserver;
            var agent = (ws != null && ws.wsagents != null) ? ws.wsagents[nodeid] : null;
            if ((agent == null) || (typeof agent.send !== 'function')) { obj.swAbortDispatch(entry, task, null); return; } // stays queued, reconnect/sweep will run it
            obj.db.Get(nodeid, function (gerr, docs) {
                try {
                    if (gerr || !docs || !docs.length || docs[0].deleted != null) {
                        obj.swLog(nodeid + ' - task ' + task.id + ' - device gone');
                        obj.swAbortDispatch(entry, task, dev, 'error', 'the device no longer exists');
                        return;
                    }
                    var node = docs[0];
                    var platform = obj.osPlatformOf(node);
                    if (platform == null) {
                        obj.swAbortDispatch(entry, task, dev, 'unsupported', 'no Windows/Linux OS reported by the agent yet');
                        return;
                    }
                    obj.swEnsureStaged(task, function (serr) {
                        try {
                            if (serr) {
                                obj.swLog(nodeid + ' - task ' + task.id + ' - staging failed: ' + serr.message);
                                obj.swAbortDispatch(entry, task, dev, 'error', serr.message);
                                return;
                            }
                            var wgetCmd = obj.swWgetCommand(task, nodeid, platform);
                            if (wgetCmd == null) {
                                obj.swLog(nodeid + ' - task ' + task.id + ' - cookie failed (encodeCookie unavailable)');
                                obj.swAbortDispatch(entry, task, dev, 'error', 'the server could not issue an agent download cookie');
                                return;
                            }
                            if (!obj.routeHookInstalled) { try { obj.installRouteHook(); } catch (e) { } }
                            entry.platform = platform;
                            var script = platform === 'windows' ? obj.swBuildWindowsScript(task) : obj.swBuildLinuxScript(task);
                            var msg = platform === 'windows'
                                ? { action: 'runcommands', type: 1, cmds: obj.wgTransport(script), runAsUser: 0, reply: true, sessionid: entry.sid, responseid: entry.sid }
                                : { action: 'runcommands', type: 3, cmds: obj.osLinuxTransport(script), runAsUser: 0, reply: true, sessionid: entry.sid, responseid: entry.sid };
                            try {
                                agent.send(JSON.stringify(wgetCmd));
                                agent.send(JSON.stringify(msg));
                                dev.state = 'running'; dev.time = new Date().toISOString(); dev.platform = platform;
                                entry.wgetTries = 0;
                                // The device now waits up to SW_FILE_WAIT_MIN for the file - keep the ticket alive
                                // while it does (see swWgetRetry), one minute before the script gives up.
                                entry.dlTimer = setTimeout(function () { obj.swWgetRetry(entry, Date.now() + (obj.SW_FILE_WAIT_MIN * 60000) - 60000); }, obj.SW_WGET_RETRY_MS);
                                obj.swLog(nodeid + ' - deploying ' + task.fileName + ' (' + platform + ', ' + (task.size || 0) + ' bytes, sha256 ' + String(task.sha256 || '').substring(0, 12) + '...)');
                                obj.swSaveTasks();
                            } catch (ex) {
                                obj.swLog(nodeid + ' - send failed: ' + ex.message);
                                obj.swAbortDispatch(entry, task, dev, 'queued', null, true);
                            }
                        } catch (e2) {
                            obj.swAbortDispatch(entry, task, dev, 'error', e2.message);
                        }
                    });
                } catch (ex) {
                    obj.swAbortDispatch(entry, task, dev, 'error', ex.message);
                }
            });
        } catch (ex) {
            obj.swAbortDispatch(entry, task, dev, 'error', ex.message);
        }
    };

    /** @brief Watchdog for a device whose install script never answered. */
    obj.swTimeout = function (entry) {
        if ((entry == null) || (obj.swPending[entry.nodeid] !== entry)) return;
        delete obj.swPending[entry.nodeid];
        if (entry.dlTimer) { clearTimeout(entry.dlTimer); entry.dlTimer = null; }
        obj.swActive--;
        var task = obj.swTasks[entry.taskId];
        var dev = (task != null) ? task.devices[entry.nodeid] : null;
        if (dev != null) { dev.state = 'timeout'; dev.time = new Date().toISOString(); dev.note = 'the device did not answer within the run timeout'; }
        obj.swLog(entry.nodeid + ' - no answer within the run timeout');
        obj.wgRaiseNodeEvent(entry.nodeid, 'Software deploy: the device did not answer within the timeout');
        obj.swSaveTasks();
        if (task != null) { obj.swTaskDoneCheck(task); }
        obj.swPump();
    };

    /** @brief Answer of one deploy session: store the outcome, log it, notify on the device, advance. */
    obj.swHandleResponse = function (nodeid, command) {
        var entry = obj.swPending[nodeid];
        if (entry == null) return;
        if (entry.timer) { clearTimeout(entry.timer); }
        if (entry.dlTimer) { clearTimeout(entry.dlTimer); entry.dlTimer = null; }
        delete obj.swPending[nodeid];
        obj.swActive--;
        var task = obj.swTasks[entry.taskId];
        var text = (typeof command.result === 'string') ? command.result : JSON.stringify(command.result || '');
        var data = obj.wgPayloadFromTextB64(text, obj.SW_MARKER, nodeid);
        if ((data == null) && (typeof entry.cbuf === 'string') && (entry.cbuf !== '')) { data = obj.wgPayloadFromTextB64(entry.cbuf, obj.SW_MARKER, nodeid); }
        var rec = { time: new Date().toISOString(), state: 'error', exit: null, reboot: false, note: '' };
        if (data == null) {
            rec.note = (text.indexOf(obj.SW_MARKER) >= 0) ? 'unparsable payload' : 'no marker in output';
        } else {
            var states = ['ok', 'failed', 'error', 'no-file'];
            rec.state = (states.indexOf(String(data.state)) >= 0) ? String(data.state) : 'error';
            rec.exit = (typeof data.exit === 'number') ? data.exit : null;
            rec.reboot = data.reboot === true;
            rec.note = String(data.error || '').substring(0, 300);
            if (rec.reboot && rec.state === 'ok') { rec.note = 'ok (3010/1641: a reboot is pending - the plugin never reboots)'; }
        }
        // wget answers NOTHING on the command channel, so when the file never arrived the agent's own
        // session-less console text is the ONLY witness (HTTP status, BadCert, socket error). Without it
        // the admin sees "no-file" and three guesses; with it the reason is on the device row.
        if ((rec.state === 'no-file') || ((rec.state === 'error') && (/download|wget|staged/i.test(rec.note)))) {
            var crumbs = obj.swWgetCrumbs(entry.cbuf);
            rec.note = String(rec.note) + (crumbs !== '' ? (' - the device said: ' + crumbs)
                : ' - the agent never reported a download attempt: its MeshServer URL must serve /agentdownload.ashx (a proxy in front of this server can block or redirect it)');
            if ((entry.wgetTries || 0) > 0) { rec.note += ' (download ticket already re-sent ' + entry.wgetTries + ' time(s))'; }
            if (rec.note.length > 400) { rec.note = rec.note.substring(0, 400); }
        }
        if (task != null && task.devices[nodeid] != null) {
            var dev = task.devices[nodeid];
            dev.state = rec.state; dev.time = rec.time; dev.exit = rec.exit; dev.note = rec.note; dev.platform = entry.platform; dev.reboot = rec.reboot === true;
        }
        var label = (task != null) ? task.fileName : 'task ' + entry.taskId;
        obj.swLog(nodeid + ' - ' + label + ': ' + rec.state + (rec.exit != null ? (' (exit ' + rec.exit + (rec.exit !== 0 ? ' / 0x' + obj.wgExitHex(rec.exit) + ')' : ')')) : '') + (rec.note ? (' - ' + rec.note.replace(/[\r\n]+/g, ' ')) : ''));
        obj.wgRaiseNodeEvent(nodeid, 'Software deploy: ' + label + ' - ' + rec.state + (rec.exit != null ? ' (exit ' + rec.exit + ')' : '') + (rec.reboot ? ' - REBOOT PENDING' : ''));
        obj.swSaveTasks();
        if (task != null) { obj.swTaskDoneCheck(task); }
        obj.swPump();
    };

    /** @brief When every device of a task reached a final state: close it, delete the staged copy, notify. */
    obj.swTaskDoneCheck = function (task) {
        try {
            if (task.done === true) return;
            var counts = { ok: 0, failed: 0, other: 0, open: 0 };
            for (var nid in task.devices) {
                var d = task.devices[nid];
                if (d == null) continue;
                if (d.state === 'ok') counts.ok++;
                else if (d.state === 'failed' || d.state === 'timeout' || d.state === 'no-file' || d.state === 'error') counts.failed++;
                else if (d.state === 'unsupported' || d.state === 'cancelled') counts.other++;
                else counts.open++;
            }
            if (counts.open > 0) return;
            task.done = true; task.finishTime = new Date().toISOString(); task.counts = counts;
            obj.swLog('task ' + task.id + ' (' + task.fileName + ') finished: ' + counts.ok + ' ok, ' + counts.failed + ' failed/skipped, ' + counts.other + ' cancelled/unsupported');
            obj.swDeleteStage(task);
            obj.swSaveTasks();
            obj.swPruneTasks();
            var msg = 'Software deploy "' + task.fileName + '": ' + counts.ok + ' device(s) ok, ' + counts.failed + ' failed' + (counts.other ? (', ' + counts.other + ' cancelled/not supported') : '');
            try {
                obj.meshServer.DispatchEvent(['*'], obj, { etype: 'server', action: 'msg', type: 'notify', domain: '', id: Math.random(), tag: 'ServerNotify', value: msg, title: 'Software Deploy' });
            } catch (e) { }
        } catch (e) { }
    };

    // ---- reconnect queue ----

    /** @brief Agent-connect entry: run everything this device still has queued. */
    obj.swOnNodeConnect = function (nodeid) {
        try {
            var hit = 0;
            for (var tid in obj.swTasks) {
                var task = obj.swTasks[tid];
                if ((task == null) || task.done === true || task.devices == null) continue;
                var d = task.devices[nodeid];
                if (d == null) continue;
                // 'running' WITHOUT a pending session: the old connection died mid-script - queue again.
                if (d.state === 'running' && obj.swPending[nodeid] == null) { d.state = 'queued'; }
                if (d.state === 'queued') {
                    obj.swQueue.push({ taskId: tid, nodeid: nodeid });
                    hit++;
                }
            }
            if (hit > 0) { obj.swLog('device reconnected - ' + hit + ' queued deploy(s) now running'); obj.swPump(); }
            return hit;
        } catch (e) { return 0; }
    };

    /** @brief One sweep pass: dispatch queued devices whose agent is online again. */
    obj.swSweepOnce = function (done) {
        try {
            var open = [];
            for (var tid in obj.swTasks) {
                var task = obj.swTasks[tid];
                if ((task == null) || task.done === true || task.devices == null) continue;
                for (var nid in task.devices) {
                    var d = task.devices[nid];
                    if (d == null) continue;
                    if (d.state === 'running' && obj.swPending[nid] == null) { d.state = 'queued'; } // session lost
                    if (d.state === 'queued') open.push({ taskId: tid, nodeid: nid });
                }
            }
            if (open.length === 0) { if (done) done(); return; }
            var ws = obj.meshServer.webserver;
            var now = 0;
            for (var i = 0; i < open.length; i++) {
                if (ws != null && ws.wsagents != null && ws.wsagents[open[i].nodeid] != null && obj.swPending[open[i].nodeid] == null) {
                    obj.swQueue.push(open[i]); now++;
                }
            }
            if (now > 0) { obj.swLog('sweep: ' + now + ' queued device deploy(s) picked up'); obj.swPump(); }
            obj.swCleanStaleStaging();
            obj.swSaveTasks();
            if (done) done();
        } catch (e) { if (done) done(); }
    };

    /** @brief Sweep loop (restart-proof gen guard, same pattern as the winget sweep). */
    obj.scheduleSwSweep = function () {
        var gen = obj.timerGen;
        obj.longTimeout(function () {
            if (!obj.timerValid(gen)) { return; }
            obj.swSweepOnce(function () { obj.scheduleSwSweep(); });
        }, obj.SW_SWEEP_MS);
    };

    // ---- task building / UI shape ----

    /**
     * @brief Create a deploy task record (does NOT queue it - swEnqueueDevices does).
     * @param {object} src - { type:'library', fileId } or { type:'serverfile', meshId, name }.
     * @param {string} args - Raw install parameters (sanitized here).
     * @param {string} fileName - Display name.
     * @param {object} user - The creating admin (audit fields).
     * @returns {object} The task record, registered in obj.swTasks.
     */
    obj.swCreateTask = function (src, args, fileName, user) {
        var tid = obj.swRand(8);
        var ext = obj.swExtOf(fileName);
        var task = {
            id: tid,
            created: new Date().toISOString(),
            createdBy: (user && typeof user.name === 'string') ? user.name.substring(0, 100) : '',
            createdById: (user && typeof user._id === 'string') ? user._id.substring(0, 100) : '',
            source: src,
            fileName: obj.swSanitizeName(fileName),
            ext: ext,
            args: obj.swSafeArgs(args),
            stageFile: 'invsw-' + tid + '-' + obj.swRand(6) + '.' + ext,
            sha256: '', size: 0,
            done: false,
            devices: {}
        };
        obj.swTasks[tid] = task;
        return task;
    };

    /** @brief UI shape of one task: counts over ALL devices, device rows capped at 150. */
    obj.swTaskView = function (task) {
        var ids = Object.keys(task.devices || {});
        var counts = { ok: 0, failed: 0, queued: 0, running: 0, other: 0 };
        for (var i = 0; i < ids.length; i++) {
            var d = task.devices[ids[i]] || {};
            if (d.state === 'ok') counts.ok++;
            else if (['failed', 'error', 'no-file', 'timeout'].indexOf(d.state) >= 0) counts.failed++;
            else if (d.state === 'queued') counts.queued++;
            else if (d.state === 'running') counts.running++;
            else counts.other++;
        }
        var devs = ids.slice(0, 150).map(function (nid) {
            var x = task.devices[nid] || {};
            return { node: nid, state: x.state || '?', time: x.time || '', exit: (typeof x.exit === 'number') ? x.exit : null, note: String(x.note || '').substring(0, 300), platform: x.platform || '', reboot: x.reboot === true };
        });
        return {
            id: task.id, created: task.created, fileName: task.fileName, ext: task.ext, args: task.args,
            size: task.size || 0, sha256: task.sha256 || '', done: task.done === true,
            sourceType: (task.source && task.source.type) || '', createdBy: task.createdBy || '',
            counts: counts, devices: devs, total: ids.length
        };
    };
};
