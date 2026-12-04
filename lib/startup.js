/**
 * @file lib/startup.js
 * @brief Startup programs of a device (issue #15, v6.1.0): list what runs when the machine or a user starts,
 * and enable or disable an entry - the OneDrive case the issue names.
 *
 * Scope decisions, all of them measured on a real Windows 11 before the first line was written:
 *  - Windows startup lives in FOUR places: the Run keys (machine `HKLM`, its 32-bit `WOW6432Node` twin and the
 *    same two per user), the RunOnce keys, the all-users Startup folder and each user's Startup folder.
 *    Enabled/disabled is not a property of those entries - it lives in
 *    `...\Explorer\StartupApproved\{Run,Run32,StartupFolder}` as a 12-byte value whose FIRST byte is the state
 *    followed by a FILETIME. Measured on a real Windows 11 (build 26300): `0x02` = enabled (FILETIME zero),
 *    `0x03` = disabled (FILETIME = when it was switched off) and `0x04` = enabled as well - the HKLM
 *    `SecurityHealth` entry carries it and `SecurityHealthSystray.exe` really ran at logon, so ONLY `0x03`
 *    counts as disabled and every other byte is reported as enabled together with its raw value (the panel
 *    never claims a state it cannot prove). A 32-bit Run entry keeps its state in `Run32`, not in `Run`, so
 *    the listing DISCOVERS which of the two holds the value and the mutation writes back to that same one -
 *    guessing would have read a disabled 32-bit entry as enabled and written its disable into a place Windows
 *    ignores. That is the mechanism Windows' own Task Manager uses, so this engine writes the same bytes and
 *    the two views agree instead of fighting.
 *  - The agent runs as SYSTEM, where `HKCU` is the SYSTEM account's hive - reading it would silently report
 *    the wrong user's startup list. Per-user entries are therefore read from `Registry::HKEY_USERS\<SID>` for
 *    every LOADED hive (the same rule as the license engine), and hives are NEVER mounted: a loaded hive is a
 *    `Test-Path` away, mounting one would be a system change.
 *  - Only enable and disable are offered. NO delete: a vendor's startup entry could not be restored by this
 *    plugin, and disabling is reversible - which is also all Task Manager does. NO create: a program that
 *    should start at logon is a scheduled task with an at-logon trigger, and the Scheduled tasks branch
 *    already does that; two ways to do the same thing is how a fleet ends up with both.
 *  - RunOnce entries are listed and marked, but not mutable: Windows removes them after one run, so there is
 *    nothing to disable.
 *  - Linux startup entries are XDG autostart `.desktop` files. Only the ones in a USER's
 *    `~/.config/autostart` are mutable (by setting `Hidden=true`, the standard way); the system-wide
 *    `/etc/xdg/autostart` files belong to packages and are listed read-only. An entry is therefore addressed
 *    by the USER NAME that owns it (the `sid` field of a Linux operation carries a name, not a SID), and the
 *    home directory is re-derived from that name ON the device - a path is never built from browser input.
 *    systemd timers are their own branch and `@reboot` cron lines are the Cron branch - one mechanism per
 *    branch, no overlap.
 *
 * Listing is read-only and separate from applying. Nothing is scheduled by this plugin and no sweep exists.
 * Transport is the shared one: Windows runcommands type 1 via obj.wgTransport, Linux type 3 via
 * obj.osLinuxTransport, sessions `invscanner-sta-<node>` on the routeAgentCommand hook, marker @@INVSTA@@.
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
    /** @brief marker of the one-line JSON answer of a startup script. */
    obj.STA_MARKER = '@@INVSTA@@';

    /** @brief session/responseid prefix of a startup command. */
    obj.STA_SESSION_PREFIX = 'invscanner-sta-';

    /** @type {number} registry walks are fast; a device with many profiles still gets room. */
    obj.STA_TIMEOUT_MS = 5 * 60 * 1000;

    /** @type {number} caps so one answer can neither be giant nor built from a giant request. */
    obj.STA_MAX_ENTRIES = 200;
    obj.STA_MAX_USERS = 20;
    obj.STA_MAX_OPS = 20;
    obj.STA_MAX_RESULTS = 20;

    /**
     * @brief the StartupApproved state bytes, measured on a real Windows 11 build 26300 (byte 0 of a 12-byte
     * value): 0x02 enabled with a zero FILETIME, 0x03 disabled with the FILETIME of the change, and 0x04 also
     * enabled (the HKLM SecurityHealth entry carries it while its process really starts at logon). Only 0x03
     * is therefore treated as disabled; any other byte is reported as enabled TOGETHER with its raw value.
     */
    obj.STA_STATE_ENABLED = 2;
    obj.STA_STATE_DISABLED = 3;

    /** @brief the registry paths a startup entry can live in - relative, so they work under HKLM and a user hive. */
    obj.STA_WIN_MACHINE_RUN = 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run';
    obj.STA_WIN_MACHINE_RUN32 = 'SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run';
    obj.STA_WIN_APPROVED = 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved';
    obj.STA_WIN_ALLUSERS_FOLDER = 'Microsoft\\Windows\\Start Menu\\Programs\\StartUp';
    obj.STA_WIN_USER_FOLDER = 'AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup';

    /**
     * @brief the StartupApproved subkeys a state can live in: a 64-bit Run entry is approved under `Run`, a
     * 32-bit one under `Run32`, a Startup-folder shortcut under `StartupFolder`. The listing DISCOVERS which
     * one holds the value and reports it (`appr`), and a mutation writes back to exactly that one - writing
     * the state of a 32-bit entry into `Run` would be a silent no-op that looks like a success.
     */
    obj.STA_APPROVED_SUBS = ['Run', 'Run32', 'StartupFolder'];

    /** @brief the operations this engine offers - deliberately only the reversible pair. */
    obj.STA_OPS = ['enable', 'disable'];
    /**
     * @brief the MUTABLE entry kinds per platform. `runonce` is listed but never mutable (Windows removes it
     * after one run), and a Linux `.desktop` entry is only mutable in a user's own directory.
     */
    obj.STA_KINDS = { windows: ['run', 'folder'], linux: ['desktop'] };
    /** @brief every kind a listing can report. */
    obj.STA_ALL_KINDS = ['run', 'runonce', 'folder', 'desktop'];

    /** @type {Object<string, object>} nodeid -> live { sid, since, timer, kind }. */
    obj.staPending = {};
    /** @type {Object<string, object>} safeNodeDir -> last stored answer (startup-programs.json). */
    obj.staResults = {};

    // ---- validation ----

    /**
     * @brief Validate an entry name: a registry value name ("KeePass 2 PreLoad"), a shortcut file name
     * ("Total Commander 64 bit.lnk") or a Linux desktop file name. All of them are user text that can carry
     * spaces and Umlaute, so the charset is a blacklist - the name travels inside the base64 operation blob
     * and is used as a variable, never as script text.
     * @param {string} v - The name.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {boolean}
     */
    obj.staValidName = function (v, platform) {
        var s = String(v || '');
        if (s.length < 1 || s.length > 200) { return false; }
        if (/[\u0000-\u001f\u007f]/.test(s)) { return false; }
        if (platform === 'linux') { return /\.desktop$/.test(s) && s.indexOf('/') < 0 && s.indexOf('\\') < 0; }
        return s.indexOf('\\') < 0 && s.indexOf('/') < 0;
    };

    /** @brief A user SID this engine accepts for a Windows hive: a real domain/local account, or '' = machine. */
    obj.staValidSid = function (v) {
        var s = String(v == null ? '' : v);
        if (s === '') { return true; }
        return /^S-1-5-21-[0-9-]{5,80}$/.test(s);
    };

    /**
     * @brief A Linux account name this engine accepts as the owner of an autostart directory. The name is
     * looked up with `getent passwd` ON the device and the home directory comes from there - never from the
     * request - so the charset rule (the one `useradd` uses, same as lib/localusers.js) is the second gate.
     * @param {string} v - The account name.
     * @returns {boolean}
     */
    obj.staValidUser = function (v) {
        return /^[a-z_][a-z0-9_-]{0,31}$/.test(String(v == null ? '' : v));
    };

    /**
     * @brief Validate and normalize one operation object. An op names an entry by kind, scope, owner and name -
     * and the handler additionally refuses an entry that the stored listing does not contain, so nothing is
     * written to a place a previous read did not report.
     * @param {object} r - The raw operation.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {object|null}
     */
    obj.staSanitizeOp = function (r, platform) {
        if (!r || typeof r !== 'object') { return null; }
        var op = String(r.op || '');
        if (obj.STA_OPS.indexOf(op) < 0) { return null; }
        var kind = String(r.kind || '');
        // the whitelist is per platform: a Linux entry is a .desktop file, a Windows one a Run value or a
        // shortcut, and a RunOnce entry is never mutable because Windows removes it after one run
        var allowed = (platform === 'linux') ? obj.STA_KINDS.linux : obj.STA_KINDS.windows;
        if (allowed.indexOf(kind) < 0) { return null; }
        var name = String(r.name || '');
        if (!obj.staValidName(name, platform)) { return null; }
        var sid = String(r.sid == null ? '' : r.sid);
        var out = { op: op, kind: kind, name: name };
        if (platform === 'windows') {
            if (!obj.staValidSid(sid)) { return null; }
            // machine entries live in HKLM, user entries in a loaded HKEY_USERS hive - nothing else
            out.scope = (sid === '') ? 'machine' : 'user';
            if (sid !== '') { out.sid = sid; }
            if (r.wow === true) { out.wow = true; }                       // the 32-bit Run key
            var appr = String(r.appr == null ? '' : r.appr);
            if (appr !== '' && obj.STA_APPROVED_SUBS.indexOf(appr) < 0) { return null; }
            if (appr !== '') { out.appr = appr; }                         // where the listing found the state
        } else {
            // a Linux entry belongs to a user; the system-wide autostart directory is read-only here
            if (!obj.staValidUser(sid)) { return null; }
            out.sid = sid;
            out.scope = 'user';
        }
        return out;
    };

    /**
     * @brief Validate a whole operation list. Refuses the ENTIRE list when one op is unusable.
     * @param {Array<object>} ops - Raw operations.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {Array<object>|null}
     */
    obj.staSanitizeOps = function (ops, platform) {
        if (!Array.isArray(ops) || ops.length === 0 || ops.length > obj.STA_MAX_OPS) { return null; }
        var out = [];
        for (var i = 0; i < ops.length; i++) {
            var c = obj.staSanitizeOp(ops[i], platform);
            if (c == null) { return null; }
            out.push(c);
        }
        return out;
    };

    /**
     * @brief Refuse an operation on an entry the stored listing does not contain. The listing is the proof
     * that this entry exists on this device in this scope - without it a request could write a
     * StartupApproved value for a name that was never there, or touch a file path built from a guess. The
     * bitness must match too: the same name can exist in the 64-bit and the 32-bit Run key, and they are two
     * different entries with two different approval subkeys.
     * @param {string} nodeid - The node id.
     * @param {Array<object>} ops - Sanitized operations.
     * @returns {string} the name of the first unknown entry, or '' when all are known.
     */
    obj.staUnknownTarget = function (nodeid, ops) {
        var rec = obj.staResults[obj.safeNodeDir(nodeid)];
        if (!rec || !Array.isArray(rec.entries)) { return ''; }   // never listed: the device answers instead
        for (var i = 0; i < ops.length; i++) {
            var found = false;
            for (var j = 0; j < rec.entries.length; j++) {
                var e = rec.entries[j];
                if (e.name === ops[i].name && e.kind === ops[i].kind && String(e.sid || '') === String(ops[i].sid || '') &&
                    ((e.wow === true) === (ops[i].wow === true))) { found = true; break; }
            }
            if (!found) { return String(ops[i].name); }
        }
        return '';
    };

    // ---- generated device scripts ----

    /**
     * @brief Read-only Windows listing of every startup place: machine Run/RunOnce (each with its 32-bit
     * `WOW6432Node` twin), the StartupApproved state of every entry, the all-users Startup folder, and the same
     * for every LOADED user hive. Hives are never mounted - a profile that is not loaded is simply not listed,
     * and the answer says how many profiles were not read (not loaded, or beyond the profile cap).
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.staBuildWinListScript = function () {
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ entries = @(); users = 0; skippedUsers = 0; results = @(); error = '' }",
            // The state of an entry lives in StartupApproved, not in the Run key, and a 32-bit entry keeps it in
            // the Run32 twin - so the subkey is DISCOVERED, in the order the entry's own bitness suggests, and
            // reported with the entry: a mutation writes back to exactly the subkey the state was found in.
            // Byte 0 is the state; only 3 means disabled (2 and 4 were both measured enabled, see STA_STATE_*).
            "$invAppr = { param($apprRoot, $name, $subs) foreach ($invS in $subs) { try { $invK = Get-Item -LiteralPath ($apprRoot + '\\' + $invS) -ErrorAction Stop; $invB = $invK.GetValue($name); if (($invB -ne $null) -and ($invB.Length -ge 1)) { return @([int]$invB[0], $invS) } } catch { } }; return @(-1, $subs[0]) }",
            "$invRunOrder = { param($wow) if ($wow) { return @('Run32', 'Run') }; return @('Run', 'Run32') }",
            "$invRunValues = { param($root, $runSub, $apprRoot, $scope, $sid, $user, $kind, $wow) try { $invK = Get-Item -LiteralPath ($root + '\\' + $runSub) -ErrorAction Stop } catch { return }; $invSubs = & $invRunOrder $wow; foreach ($invN in $invK.Property) { if ($invOut.entries.Count -ge " + obj.STA_MAX_ENTRIES + ") { break }; $invV = ''; try { $invV = [string]$invK.GetValue($invN) } catch { }; $invA = & $invAppr $apprRoot $invN $invSubs; $invOut.entries += @{ kind = $kind; scope = $scope; sid = $sid; user = $user; name = [string]$invN; command = $invV; path = ''; state = $invA[0]; appr = $invA[1]; wow = $wow; enabled = ($invA[0] -ne " + obj.STA_STATE_DISABLED + "); hive = $root } } }",
            "$invFolderItems = { param($dir, $apprRoot, $scope, $sid, $user) if (-not (Test-Path -LiteralPath $dir)) { return }; try { $invF = Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop } catch { return }; foreach ($invI in $invF) { if ($invI.PSIsContainer) { continue }; if ([string]$invI.Name -eq 'desktop.ini') { continue }; if ($invOut.entries.Count -ge " + obj.STA_MAX_ENTRIES + ") { break }; $invA = & $invAppr $apprRoot ([string]$invI.Name) @('StartupFolder'); $invTgt = ''; try { if ([string]$invI.Extension -eq '.lnk') { $invSh = New-Object -ComObject WScript.Shell; $invLnk = $invSh.CreateShortcut([string]$invI.FullName); $invTgt = [string]$invLnk.TargetPath + ' ' + [string]$invLnk.Arguments } } catch { }; $invOut.entries += @{ kind = 'folder'; scope = $scope; sid = $sid; user = $user; name = [string]$invI.Name; command = $invTgt; path = [string]$invI.FullName; state = $invA[0]; appr = $invA[1]; wow = $false; enabled = ($invA[0] -ne " + obj.STA_STATE_DISABLED + "); hive = '' } } }",
            "$invRunOnce = { param($root, $scope, $sid, $user) try { $invK = Get-Item -LiteralPath ($root + '\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce') -ErrorAction Stop } catch { return }; foreach ($invN in $invK.Property) { if ($invOut.entries.Count -ge " + obj.STA_MAX_ENTRIES + ") { break }; $invV = ''; try { $invV = [string]$invK.GetValue($invN) } catch { }; $invOut.entries += @{ kind = 'runonce'; scope = $scope; sid = $sid; user = $user; name = [string]$invN; command = $invV; path = ''; state = -1; appr = ''; wow = $false; enabled = $true; hive = $root } } }",
            // ---- machine scope (HKLM), both bitness views ----
            "$invMAppr = 'HKLM:\\" + obj.STA_WIN_APPROVED + "'",
            "& $invRunValues 'HKLM:\\' '" + obj.STA_WIN_MACHINE_RUN + "' $invMAppr 'machine' '' '' 'run' $false",
            "& $invRunValues 'HKLM:\\' '" + obj.STA_WIN_MACHINE_RUN32 + "' $invMAppr 'machine' '' '' 'run' $true",
            "& $invRunOnce 'HKLM:\\' 'machine' '' ''",
            "& $invFolderItems (Join-Path $env:ProgramData '" + obj.STA_WIN_ALLUSERS_FOLDER + "') $invMAppr 'machine' '' ''",
            // ---- every LOADED user hive (as SYSTEM, HKCU would be the service account's own hive) ----
            "try { $invPl = 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList'; $invSids = @(); foreach ($invP in (Get-ChildItem -LiteralPath $invPl -ErrorAction Stop)) { $invS = [string]$invP.PSChildName; if ($invS -eq '.DEFAULT' -or $invS.EndsWith('_Classes')) { continue }; if ($invS -eq 'S-1-5-18' -or $invS -eq 'S-1-5-19' -or $invS -eq 'S-1-5-20') { continue }; $invSids += $invS } } catch { }",
            "$invWalked = 0",
            "foreach ($invSid in $invSids) { if ($invWalked -ge " + obj.STA_MAX_USERS + ") { $invOut.skippedUsers = $invOut.skippedUsers + ($invSids.Count - $invWalked); break }; $invWalked = $invWalked + 1; $invRoot = 'Registry::HKEY_USERS\\' + $invSid; if (-not (Test-Path -LiteralPath $invRoot)) { $invOut.skippedUsers = $invOut.skippedUsers + 1; continue }; $invOut.users = $invOut.users + 1",
            "$invName = ''; try { $invName = [string](New-Object System.Security.Principal.SecurityIdentifier($invSid)).Translate([System.Security.Principal.NTAccount]).Value } catch { $invName = $invSid }",
            "$invUAppr = $invRoot + '\\' + '" + obj.STA_WIN_APPROVED + "'",
            "& $invRunValues $invRoot '" + obj.STA_WIN_MACHINE_RUN + "' $invUAppr 'user' $invSid $invName 'run' $false",
            "& $invRunValues $invRoot '" + obj.STA_WIN_MACHINE_RUN32 + "' $invUAppr 'user' $invSid $invName 'run' $true",
            "& $invRunOnce $invRoot 'user' $invSid $invName",
            "$invHome = ''; try { $invHome = [string](Get-ItemProperty -LiteralPath ('HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\' + $invSid) -Name ProfileImagePath -ErrorAction Stop).ProfileImagePath } catch { }",
            "if ($invHome -ne '') { $invHome = [Environment]::ExpandEnvironmentVariables($invHome); & $invFolderItems (Join-Path $invHome '" + obj.STA_WIN_USER_FOLDER + "') $invUAppr 'user' $invSid $invName }",
            "}",
            // v5.8.1 transport: base64 of the UTF-8 JSON - entry names and commands are user text ("Verknüpfung").
            obj.wgAnswerPs(obj.STA_MARKER, '$invOut', 6)
        ].join(String.fromCharCode(10));
    };

    /**
     * @brief Mutating Windows run: writes the StartupApproved state byte for the named entry, into the SAME
     * approval subkey the listing found it in (`Run`, `Run32` or `StartupFolder`) and in the hive the entry
     * belongs to. The entry itself must exist (a Run value / a shortcut file), a user hive that is not loaded
     * is refused (this plugin never mounts one), and a RunOnce entry is refused because Windows removes it
     * after one run. The transcript is started BEFORE the work, like in every other engine.
     * @param {Array<object>} ops - obj.staSanitizeOps output.
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.staBuildWinApplyScript = function (ops) {
        var blob = Buffer.from(JSON.stringify({ ops: ops }), 'utf8').toString('base64');
        var lines = [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ entries = @(); users = 0; skippedUsers = 0; results = @(); error = '' }"
        ].concat(obj.psTranscriptLines('invscanner-startup.log'), [
            "$invR = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + blob + "')) | ConvertFrom-Json",
            // which Run key the entry lives in: the 32-bit twin when the listing said so
            "$invRunKey = { param($root, $wow) if ($wow) { return ($root + '\\' + '" + obj.STA_WIN_MACHINE_RUN32 + "') }; return ($root + '\\' + '" + obj.STA_WIN_MACHINE_RUN + "') }",
            // the approval subkey the state belongs to: the one the listing found it in, else the bitness default
            "$invApprKey = { param($root, $kind, $appr, $wow) $invSub = 'StartupFolder'; if ([string]$kind -eq 'run') { $invSub = 'Run'; if ($wow) { $invSub = 'Run32' }; if (([string]$appr -eq 'Run') -or ([string]$appr -eq 'Run32')) { $invSub = [string]$appr } }; return ($root + '\\' + '" + obj.STA_WIN_APPROVED + "' + '\\' + $invSub) }",
            // measured byte layout: 12 bytes, byte 0 the state, bytes 1-8 the FILETIME of the change (zero when enabled)
            "$invApprove = { param($path, $name, $state) if (-not (Test-Path -LiteralPath $path)) { New-Item -Path $path -Force -ErrorAction Stop | Out-Null }; $invB = New-Object byte[] 12; $invB[0] = [byte]$state; if ($state -eq " + obj.STA_STATE_DISABLED + ") { $invT = [BitConverter]::GetBytes([long][DateTime]::UtcNow.ToFileTime()); for ($invI = 0; $invI -lt 8; $invI++) { $invB[$invI + 1] = $invT[$invI] } }; Set-ItemProperty -LiteralPath $path -Name $name -Value $invB -ErrorAction Stop }",
            "foreach ($invOp in $invR.ops) { $invOk = $false; $invErr = ''; $invKind = [string]$invOp.op; $invTg = [string]$invOp.name; try {",
            "if ($invKind -ne 'enable' -and $invKind -ne 'disable') { $invErr = 'unknown operation' }",
            "elseif (([string]$invOp.kind) -eq 'runonce') { $invErr = 'a RunOnce entry is removed by Windows after one run - there is nothing to disable' }",
            "else { $invRoot = 'HKLM:'; if ([string]$invOp.sid -ne '') { $invRoot = 'Registry::HKEY_USERS\\' + [string]$invOp.sid; if (-not (Test-Path -LiteralPath $invRoot)) { $invErr = 'that user hive is not loaded (the user is not logged on) - this plugin never mounts a hive' } }",
            "if ($invErr -eq '') { $invWow = ([string]$invOp.wow -eq 'True')",
            // the entry must really be there, otherwise we would invent a StartupApproved value for nothing
            "if (([string]$invOp.kind) -eq 'folder') { $invFound = $false; if ([string]$invOp.sid -ne '') { $invH = ''; try { $invH = [Environment]::ExpandEnvironmentVariables([string](Get-ItemProperty -LiteralPath ('HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\' + [string]$invOp.sid) -Name ProfileImagePath -ErrorAction Stop).ProfileImagePath) } catch { }; if ($invH -ne '') { $invFound = Test-Path -LiteralPath (Join-Path (Join-Path $invH '" + obj.STA_WIN_USER_FOLDER + "') $invTg) } } else { $invFound = Test-Path -LiteralPath (Join-Path (Join-Path $env:ProgramData '" + obj.STA_WIN_ALLUSERS_FOLDER + "') $invTg) }",
            "if (-not $invFound) { $invErr = 'no such startup folder item on this device' }",
            "} else { $invK = $null; try { $invK = Get-Item -LiteralPath (& $invRunKey $invRoot $invWow) -ErrorAction Stop } catch { }; if (($invK -eq $null) -or ($invK.GetValue($invTg) -eq $null)) { $invErr = 'no such Run entry on this device - read the startup programs again' } }",
            "if ($invErr -eq '') { $invSt = " + obj.STA_STATE_ENABLED + "; if ($invKind -eq 'disable') { $invSt = " + obj.STA_STATE_DISABLED + " }",
            "if ($invErr -eq '') { & $invApprove (& $invApprKey $invRoot ([string]$invOp.kind) ([string]$invOp.appr) $invWow) $invTg $invSt; $invOk = $true } } } }",
            "} catch { if ($invErr -eq '') { $invErr = [string]$_.Exception.Message } }",
            "$invOut.results += @{ op = $invKind; target = $invTg; ok = $invOk; error = $invErr } }",
            obj.wgAnswerPs(obj.STA_MARKER, '$invOut', 6),
            'Stop-Transcript | Out-Null'
        ]).join(String.fromCharCode(10));
        return lines;
    };

    /**
     * @brief Read-only Linux listing: XDG autostart entries. The system-wide directory is reported as
     * read-only (those files belong to packages), a user's own directory as editable. Entries are the
     * standard keys of a .desktop file; nothing is interpreted beyond them.
     * @returns {string} POSIX shell source.
     */
    obj.staBuildLinuxListScript = function () {
        return [
            'inv_clean() { printf "%s" "$1" | tr -d \'\\\\"`\' | tr \'\\n\\r\\t\' \'   \' | cut -c1-300; }',
            'inv_ent=""; inv_users=0',
            'inv_desktop() {',
            '  inv_dir="$1"; inv_scope="$2"; inv_sid="$3"; inv_user="$4"; inv_edit="$5"',
            '  [ -d "$inv_dir" ] || return 0',
            '  for inv_f in "$inv_dir"/*.desktop; do',
            '    [ -f "$inv_f" ] || continue',
            '    inv_nm=$(basename "$inv_f")',
            '    inv_name=$(sed -n \'s/^Name=//p\' "$inv_f" 2>/dev/null | head -n 1)',
            '    inv_exec=$(sed -n \'s/^Exec=//p\' "$inv_f" 2>/dev/null | head -n 1)',
            '    inv_hid=$(sed -n \'s/^Hidden=//p\' "$inv_f" 2>/dev/null | head -n 1)',
            '    inv_nod=$(sed -n \'s/^NoDisplay=//p\' "$inv_f" 2>/dev/null | head -n 1)',
            '    inv_try=$(sed -n \'s/^TryExec=//p\' "$inv_f" 2>/dev/null | head -n 1)',
            '    inv_en=true; case "$inv_hid" in true|True|1) inv_en=false;; esac',
            '    inv_ent="$inv_ent,{\\"kind\\":\\"desktop\\",\\"scope\\":\\"$inv_scope\\",\\"sid\\":\\""$(inv_clean "$inv_sid")"\\",\\"user\\":\\""$(inv_clean "$inv_user")"\\",\\"name\\":\\""$(inv_clean "$inv_nm")"\\",\\"title\\":\\""$(inv_clean "${inv_name:-$inv_nm}")"\\",\\"command\\":\\""$(inv_clean "$inv_exec")"\\",\\"path\\":\\""$(inv_clean "$inv_f")"\\",\\"tryExec\\":\\""$(inv_clean "$inv_try")"\\",\\"noDisplay\\":\\""$(inv_clean "$inv_nod")"\\",\\"enabled\\":$inv_en,\\"editable\\":$inv_edit}"',
            '  done',
            '}',
            'inv_desktop /etc/xdg/autostart system "" "" false',
            // every user with a real home directory: their own autostart dir is theirs to change
            'while IFS=: read -r inv_un inv_x inv_uid inv_gid inv_ge inv_home inv_sh; do',
            '  case "$inv_sh" in */nologin|*/false) continue;; esac',
            '  [ -d "$inv_home" ] || continue',
            '  inv_users=$((inv_users+1))',
            '  inv_desktop "$inv_home/.config/autostart" user "$inv_un" "$inv_un" true',
            'done < /etc/passwd',
            'inv_ansJson=$(printf \'{"entries":[%s],"users":%s,"skippedUsers":0,"results":[],"error":""}\' "${inv_ent#,}" "$inv_users")',
            obj.wgAnswerSh(obj.STA_MARKER, 'inv_ansJson')
        ].join(String.fromCharCode(10));
    };

    /**
     * @brief Mutating Linux run: sets or removes `Hidden=true` in a .desktop file inside a USER's own
     * autostart directory - the standard way a desktop environment disables an autostart entry, and reversible.
     * System-wide files are refused (they belong to a package, and a distribution update would silently undo
     * the change). The home directory is re-derived from the account name ON the device (`getent passwd`), so
     * no path ever comes from the browser, and the file name passes the `inv_safe` blacklist before it is used.
     * The rewrite goes through a redirect rather than a temporary file + `mv`: the agent runs as root, and a mv
     * would leave the user's own file owned by root.
     * @param {Array<object>} ops - obj.staSanitizeOps output.
     * @returns {string} POSIX shell source.
     */
    obj.staBuildLinuxApplyScript = function (ops) {
        var lines = (ops || []).map(function (o) {
            return [o.op, o.name || '', o.sid || ''].join(String.fromCharCode(9));
        }).join(String.fromCharCode(10));
        var opsB64 = Buffer.from(lines, 'utf8').toString('base64');
        return [
            'inv_opsb64="' + opsB64 + '"',
            'inv_res=""',
            'inv_q() { printf "%s" "$1" | tr -d \'\\\\"`\' | tr \'\\n\\r\\t\' \'   \' | cut -c1-300; }',
            // A name from the request is only ever used as a FILE NAME inside that user's own autostart
            // directory, always quoted. The gate is a BLACKLIST (path separators, a leading dot, the three
            // shell-dangerous characters) and deliberately not an ASCII whitelist: a real desktop file can be
            // named "Wetterübersicht.desktop" - the same lesson the task-name validator learned in v5.10.0.
            'inv_safe() { case "$1" in \'\'|.*|*/*|*\\\\*) return 1;; esac; case "$1" in *.desktop) ;; *) return 1;; esac; printf "%s" "$1" | grep -q \'[`"$]\' && return 1; return 0; }',
            // the file is rewritten through a redirect, NOT via a temporary file + mv: the agent runs as root,
            // and a mv would leave the user's own autostart entry owned by root (they could no longer edit it).
            // A redirect truncates in place, so owner, group and mode stay exactly as they were.
            'inv_write() { if [ -n "$2" ]; then printf \'%s\\n\' "$2" > "$1" 2>/dev/null; else : > "$1" 2>/dev/null; fi; }',
            'inv_one() {',
            '  inv_op="$1"; inv_nm="$2"; inv_user="$3"; inv_ok=false; inv_err=""',
            '  inv_home=$(getent passwd "$inv_user" 2>/dev/null | cut -d: -f6)',
            '  if ! inv_safe "$inv_nm"; then inv_err="unusable desktop file name"',
            '  elif [ -z "$inv_home" ] || [ ! -d "$inv_home" ]; then inv_err="that user has no home directory on this device"',
            '  else',
            '    inv_f="$inv_home/.config/autostart/$inv_nm"',
            '    if [ ! -f "$inv_f" ]; then inv_err="no such autostart entry in that user\'s own directory (system entries under /etc/xdg/autostart are read-only here)"',
            '    elif [ "$inv_op" = "disable" ]; then if grep -Eq \'^Hidden=(true|True|1)$\' "$inv_f"; then inv_ok=true; else inv_new=$( { grep -Ev \'^Hidden=\' "$inv_f" 2>/dev/null; printf \'%s\\n\' \'Hidden=true\'; } ); if inv_write "$inv_f" "$inv_new"; then inv_ok=true; else inv_err="the desktop file could not be rewritten"; fi; fi',
            '    elif [ "$inv_op" = "enable" ]; then if ! grep -Eq \'^Hidden=(true|True|1)$\' "$inv_f"; then inv_ok=true; else inv_new=$(grep -Ev \'^Hidden=\' "$inv_f" 2>/dev/null); if inv_write "$inv_f" "$inv_new"; then inv_ok=true; else inv_err="the desktop file could not be rewritten"; fi; fi',
            '    else inv_err="unknown operation"; fi',
            '  fi',
            '  inv_res="$inv_res,{\\"op\\":\\""$(inv_q "$inv_op")"\\",\\"target\\":\\""$(inv_q "$inv_nm")"\\",\\"ok\\":$inv_ok,\\"error\\":\\""$(inv_q "$inv_err")"\\"}"',
            '}',
            // here-doc, not a pipe: a pipeline would run the loop in a subshell and lose inv_res
            'inv_dec=$(printf "%s" "$inv_opsb64" | base64 -d 2>/dev/null)',
            'inv_tab=$(printf \'\\t\')',
            'while IFS="$inv_tab" read -r inv_o1 inv_o2 inv_o3; do',
            '  [ -n "$inv_o1" ] || continue',
            '  inv_one "$inv_o1" "$inv_o2" "$inv_o3"',
            'done <<INVSTAEOF',
            '$inv_dec',
            'INVSTAEOF',
            'inv_ansJson=$(printf \'{"entries":[],"users":0,"skippedUsers":0,"results":[%s],"error":""}\' "${inv_res#,}")',
            obj.wgAnswerSh(obj.STA_MARKER, 'inv_ansJson')
        ].join(String.fromCharCode(10));
    };

    // ---- transport, storage, handlers ----

    /** @brief Append a line to the startup log (rotated ~5 MB). Records operations and outcomes. */
    obj.staLog = function (line) {
        try {
            var dir = path.dirname(obj.staLogPath);
            if (!fs.existsSync(dir)) { fs.mkdirSync(dir, { recursive: true }); }
            try { if (fs.existsSync(obj.staLogPath) && (fs.statSync(obj.staLogPath).size > 5 * 1024 * 1024)) { fs.renameSync(obj.staLogPath, obj.staLogPath + '.old'); } } catch (e) { }
            fs.appendFileSync(obj.staLogPath, new Date().toISOString() + ' ' + String(line).replace(/\r?\n/g, ' ') + String.fromCharCode(10));
        } catch (e) { }
    };

    obj.staLoadResults = function () {
        obj.staResults = {};
        try {
            if (fs.existsSync(obj.staResultsPath)) {
                var d = JSON.parse(fs.readFileSync(obj.staResultsPath, 'utf8'));
                if (d && typeof d === 'object' && !Array.isArray(d)) { obj.staResults = d; }
            }
        } catch (e) { obj.staResults = {}; }
    };
    obj.staSaveResults = function () {
        try { fs.writeFileSync(obj.staResultsPath, JSON.stringify(obj.staResults, null, 2)); } catch (e) { }
    };

    /**
     * @brief Send a startup script to one online, idle node of a supported platform.
     * @param {string} nodeid - The node id.
     * @param {string} script - The generated script.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {object} { started } | { busy: true } | { error }.
     */
    obj.staDispatch = function (nodeid, script, platform, kind) {
        try {
            var ws = obj.meshServer.webserver;
            if (!obj.routeHookInstalled) { try { obj.installRouteHook(); } catch (e) { } }
            var agent = (ws != null && ws.wsagents != null) ? ws.wsagents[nodeid] : null;
            if ((agent == null) || (typeof agent.send !== 'function')) { return { error: 'offline' }; }
            if ((obj.staPending[nodeid] != null) || (obj.tskPending != null && obj.tskPending[nodeid] != null) ||
                (obj.netPending != null && obj.netPending[nodeid] != null) || (obj.luPending != null && obj.luPending[nodeid] != null) ||
                (obj.syPending != null && obj.syPending[nodeid] != null) || (obj.licPending != null && obj.licPending[nodeid] != null) ||
                (obj.rbPending != null && obj.rbPending[nodeid] != null) || (obj.wuPending != null && obj.wuPending[nodeid] != null) ||
                (obj.devPending != null && obj.devPending[nodeid] != null) || (obj.wgPending != null && obj.wgPending[nodeid] != null) ||
                (obj.osPending != null && obj.osPending[nodeid] != null) || (obj.swPending != null && obj.swPending[nodeid] != null) || (obj.svcPending != null && obj.svcPending[nodeid] != null) || (obj.shPending != null && obj.shPending[nodeid] != null) || (obj.gpPending != null && obj.gpPending[nodeid] != null) || (obj.srPending != null && obj.srPending[nodeid] != null || (obj.prPending != null && obj.prPending[nodeid] != null))) { return { busy: true }; }
            var sid = obj.STA_SESSION_PREFIX + obj.safeNodeDir(nodeid);
            var entry = { nodeid: nodeid, sid: sid, since: Date.now() };
            entry.timer = setTimeout(function () { obj.staTimeout(entry); }, obj.STA_TIMEOUT_MS);
            obj.staPending[nodeid] = entry;
            // v6.8.0 (issue #19): a run that only READS lowers its own process priority on the device.
            var low = obj.lowPriorityKind(kind);
            var cmd = (platform === 'linux')
                ? { action: 'runcommands', type: 3, cmds: obj.osLinuxTransport(script, low), runAsUser: 0, reply: true, sessionid: sid, responseid: sid }
                : { action: 'runcommands', type: 1, cmds: obj.wgTransport(script, low), runAsUser: 0, reply: true, sessionid: sid, responseid: sid };
            try { agent.send(JSON.stringify(cmd)); }
            catch (ex) { clearTimeout(entry.timer); delete obj.staPending[nodeid]; return { error: 'send-failed: ' + ex.message }; }
            return { started: true, sid: sid };
        } catch (e) { return { error: e.message }; }
    };

    /** @brief True when a node currently has a startup run in flight. */
    obj.staIsBusy = function (nodeid) { return (nodeid != null) && (obj.staPending != null) && (obj.staPending[nodeid] != null); };

    /** @brief Shape one stored answer into the bounded record this plugin keeps. */
    obj.staShape = function (data, entry) {
        var s = function (v, n) { return String(v == null ? '' : v).substring(0, n); };
        var b = function (v) { return v === true; };
        var rec = { time: new Date().toISOString(), platform: s(entry.platform, 10) };
        if (data == null) {
            rec.error = 'unparsable';
            rec.entries = []; rec.results = []; rec.users = 0; rec.skippedUsers = 0;
            return rec;
        }
        rec.entries = Array.isArray(data.entries) ? data.entries.slice(0, obj.STA_MAX_ENTRIES).map(function (e) {
            var st = (e && e.state != null) ? parseInt(e.state, 10) : -1;
            if (isNaN(st)) { st = -1; }
            // `appr` is the StartupApproved subkey the listing FOUND the state in - it must survive the store,
            // because a mutation writes back to exactly that subkey (a 32-bit entry lives in Run32)
            var appr = s(e && e.appr, 20);
            if (obj.STA_APPROVED_SUBS.indexOf(appr) < 0) { appr = ''; }
            return {
                kind: s(e && e.kind, 20), scope: s(e && e.scope, 20), sid: s(e && e.sid, 120), user: s(e && e.user, 120),
                name: s(e && e.name, 200), title: s(e && e.title, 200), command: s(e && e.command, 400),
                path: s(e && e.path, 400), tryExec: s(e && e.tryExec, 300), noDisplay: s(e && e.noDisplay, 10),
                hive: s(e && e.hive, 200), state: st, appr: appr, wow: b(e && e.wow),
                // only the measured 0x03 counts as disabled; an unknown byte is reported as enabled WITH the
                // raw state, so the panel never claims a state it cannot prove
                enabled: (st !== obj.STA_STATE_DISABLED) && (e && e.enabled !== false),
                editable: b(e && e.editable)
            };
        }) : [];
        rec.users = (data.users != null) ? parseInt(data.users, 10) : 0;
        rec.skippedUsers = (data.skippedUsers != null) ? parseInt(data.skippedUsers, 10) : 0;
        rec.results = Array.isArray(data.results) ? data.results.slice(0, obj.STA_MAX_RESULTS).map(function (r) {
            return { op: s(r && r.op, 20), target: s(r && r.target, 200), ok: b(r && r.ok), error: s(r && r.error, 240) };
        }) : [];
        if (data.error) { rec.error = s(data.error, 200); }
        return rec;
    };

    /** @brief Answer of a startup session (consumed by lib/collector.js). */
    obj.staHandleResponse = function (nodeid, command) {
        var entry = obj.staPending[nodeid];
        if (entry == null) { return; }
        if (entry.timer) { clearTimeout(entry.timer); }
        delete obj.staPending[nodeid];
        var text = (typeof command.result === 'string') ? command.result : JSON.stringify(command.result || '');
        var data = obj.wgPayloadFromTextB64(text, obj.STA_MARKER);
        if ((data == null) && (typeof entry.cbuf === 'string')) { data = obj.wgPayloadFromTextB64(entry.cbuf, obj.STA_MARKER); }
        var rec = obj.staShape((data == null) ? null : data, entry);
        if (data == null) { rec.error = (text.indexOf(obj.STA_MARKER) >= 0) ? 'unparsable' : 'no-marker'; }
        var okCount = rec.results.filter(function (x) { return x.ok; }).length;
        // an APPLY run answers no listing - it must not wipe the last one (same rule as every other engine)
        var prev = obj.staResults[obj.safeNodeDir(nodeid)];
        if (entry.kind === 'list') {
            rec.listTime = rec.time;
        } else if (prev) {
            rec.entries = prev.entries || []; rec.users = prev.users || 0;
            rec.skippedUsers = prev.skippedUsers || 0; rec.listTime = prev.listTime || prev.time;
        } else {
            rec.listTime = '';
        }
        obj.staResults[obj.safeNodeDir(nodeid)] = rec;
        obj.staSaveResults();
        obj.staLog(nodeid + ' - ' + (entry.kind || 'list') + ': ' + rec.entries.length + ' startup entr(y/ies) over ' +
            rec.users + ' user(s)' + (rec.skippedUsers ? (' (' + rec.skippedUsers + ' profile(s) not loaded)') : '') + ', ' +
            okCount + '/' + rec.results.length + ' operation(s) ok' + (rec.error ? (' error=' + rec.error) : ''));
        obj.wgRaiseNodeEvent(nodeid, 'Startup programs: ' + (entry.kind === 'list'
            ? (rec.entries.length + ' startup entr(y/ies) listed.')
            : (okCount + ' of ' + rec.results.length + ' operation(s) succeeded.')));
    };

    /** @brief Watchdog for a startup session that never answered. */
    obj.staTimeout = function (entry) {
        if ((entry == null) || (obj.staPending[entry.nodeid] !== entry)) { return; }
        delete obj.staPending[entry.nodeid];
        var rec = { time: new Date().toISOString(), platform: String(entry.platform || ''), entries: [], results: [], users: 0, skippedUsers: 0, error: 'timeout' };
        var prev = obj.staResults[obj.safeNodeDir(entry.nodeid)];
        if (prev) {
            rec.entries = prev.entries || []; rec.users = prev.users || 0; rec.skippedUsers = prev.skippedUsers || 0;
            rec.listTime = prev.listTime || prev.time || '';
        }
        obj.staResults[obj.safeNodeDir(entry.nodeid)] = rec;
        obj.staSaveResults();
        obj.staLog(entry.nodeid + ' - no answer within the timeout');
    };

    /** @brief The platform a startup run may target: windows or linux, nothing else. */
    obj.staPlatformOf = function (node) {
        var p = '';
        try { p = obj.osPlatformOf(node); } catch (e) { p = ''; }
        return (p === 'windows' || p === 'linux') ? p : '';
    };

    /** @brief POST sta_list: dispatch the read-only listing on one device. */
    obj.staListHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            var pf = obj.staPlatformOf(docs[0]);
            if (!pf) { return send({ error: 'Startup programs are managed on Windows and Linux devices.' }); }
            var script = (pf === 'linux') ? obj.staBuildLinuxListScript() : obj.staBuildWinListScript();
            var r = obj.staDispatch(nodeid, script, pf, 'list');
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: 'Another task is running on this device - try again later.' }); }
            if (obj.staPending[nodeid]) { obj.staPending[nodeid].kind = 'list'; obj.staPending[nodeid].platform = pf; }
            obj.staLog(nodeid + ' - list dispatched by ' + ((user && user.name) || '?'));
            send({ started: true });
        });
    };

    /**
     * @brief POST sta_apply: enable or disable startup entries on ONE device. Only entries a previous listing
     * reported are accepted, RunOnce entries and unloaded user hives are refused, and on Linux only a user's
     * own autostart directory is writable.
     */
    obj.staApplyHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var rawOps = body.ops;
        if (typeof rawOps === 'string') { try { rawOps = JSON.parse(rawOps); } catch (e) { return send({ error: 'The operation list is not valid JSON.' }); } }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            var node = docs[0];
            var pf = obj.staPlatformOf(node);
            if (!pf) { return send({ error: 'Startup programs are managed on Windows and Linux devices.' }); }
            var ops = obj.staSanitizeOps(rawOps, pf);
            if (ops == null) { return send({ error: 'The operation list is unusable - nothing was sent to the device. Enable and disable are the only operations, and a RunOnce entry cannot be disabled.' }); }
            var unknown = obj.staUnknownTarget(nodeid, ops);
            if (unknown !== '') {
                return send({ error: '"' + unknown + '" is not in the stored listing of this device - read the startup programs again first.' });
            }
            var script = (pf === 'linux') ? obj.staBuildLinuxApplyScript(ops) : obj.staBuildWinApplyScript(ops);
            var r = obj.staDispatch(nodeid, script, pf);
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: 'Another task is running on this device - try again later.' }); }
            if (obj.staPending[nodeid]) { obj.staPending[nodeid].kind = 'apply'; obj.staPending[nodeid].platform = pf; }
            obj.staLog(nodeid + ' - apply dispatched by ' + ((user && user.name) || '?') + ': ' +
                ops.map(function (o) { return o.op + ' ' + o.name; }).join(','));
            send({ started: true, ops: ops.length });
        });
    };

    /** @brief POST sta_get: the STORED listing of one device - no device traffic. */
    obj.staGetHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var nodeid = String((req.body || {}).nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var e = obj.staResults[obj.safeNodeDir(nodeid)] || null;
        var p = obj.staPending[nodeid];
        send({ nodeId: nodeid, data: e, pending: p ? { since: p.since, kind: p.kind || '' } : null });
    };

    /** @brief POST sta_status: every supported device with the counts of its stored listing. */
    obj.staStatusHandler = function (req, res, user) {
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
                            var pf = obj.staPlatformOf(nd);
                            if (!pf) { continue; }
                            var e = obj.staResults[obj.safeNodeDir(nd._id)];
                            var dis = 0, once = 0;
                            if (e && Array.isArray(e.entries)) {
                                for (var k = 0; k < e.entries.length; k++) {
                                    if (e.entries[k].enabled === false) { dis++; }
                                    if (e.entries[k].kind === 'runonce') { once++; }
                                }
                            }
                            devices.push({
                                id: nd._id, host: obj.getHostName(nd), given: (typeof nd.name === 'string') ? nd.name.trim() : '',
                                group: meshNames[nd.meshid] || nd.meshid || '', os: String(nd.osdesc || '').substring(0, 120), platform: pf,
                                online: (ws != null && ws.wsagents != null && ws.wsagents[nd._id] != null),
                                last: e ? {
                                    time: e.time, listTime: e.listTime || e.time, entries: (e.entries || []).length,
                                    disabled: dis, runonce: once, users: e.users || 0, skippedUsers: e.skippedUsers || 0,
                                    ops: (e.results || []).length, error: e.error || ''
                                } : null,
                                pending: obj.staPending[nd._id] ? { since: obj.staPending[nd._id].since, kind: obj.staPending[nd._id].kind || '' } : null
                            });
                        }
                    }
                    send({ devices: devices, running: Object.keys(obj.staPending || {}).length > 0 });
                });
            });
        } catch (e) { send({ error: e.message }); }
    };
};
