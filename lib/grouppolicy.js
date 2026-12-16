/**
 * @file Group policies of a Windows device (issue #20, v6.4.0).
 *
 * WHAT THIS ENGINE IS: the per-device workplace for the local group-policy state of a Windows machine - what
 * policy values are set, which policy definition each one comes from, which GPOs the device applies, and the two
 * things an admin without domain access can still do: set or remove a LOCAL policy value, and force the device to
 * re-read its policy (`gpupdate /force`). Both are available per device AND as one bulk run, because the issue
 * asks for enforcement in bulk and the maintainer manages home-office machines without a domain controller.
 *
 * WHAT WAS MEASURED FIRST (a real Windows 11 26H2, domain member, standard user - every number below is from
 * executing the real command on that machine, not from documentation):
 *   - reading HKLM\SOFTWARE\Policies recursively: 25 ms for 124 keys / 165 values, WITH the value kind. This is
 *     the cheap source, so it is what the device-list column and the branch render.
 *   - C:\Windows\PolicyDefinitions holds 224 .admx files (4 MB) defining 3560 policies (1723 Machine, 1084 Both,
 *     753 User); parsing ALL of them costs 351 ms. Each definition carries the exact `key`, `valueName`, `class`
 *     and, for enums, the allowed decimal values - so the "templates" of this engine are RESOLVED ON THE DEVICE
 *     from Microsoft's own definition files instead of being a list somebody invented.
 *   - 3514 of those 3560 policies (98.7 %) live under SOFTWARE\Policies or
 *     SOFTWARE\Microsoft\Windows\CurrentVersion\Policies. The other 46 live under System\CurrentControlSet\...
 *     (services, EventLog, GraphicsDrivers), Software\Microsoft\Windows NT\CurrentVersion\Windows, wcmsvc, IE and
 *     OneDrive. Those roots are REFUSED with the reason: a "group policy" engine must not become a way to write
 *     service or driver configuration.
 *   - `gpresult /x <file> /f /scope:user` : 2.7 s. Without /scope it fetches BOTH and takes 45 to 84 s on a domain
 *     member (it contacts a domain controller). `/scope:computer` answers "access denied" for a standard user in
 *     140 ms - the agent runs as SYSTEM on a real device, where it is expected to work, but that is NOT measurable
 *     from this account and is reported as an error rather than assumed.
 *   - `gpupdate /force` : 75 s, exit 0, works without administrator rights, refreshes computer AND user policy.
 *   - the local policy files (%SystemRoot%\System32\GroupPolicy\{Machine,User}\Registry.pol, gpt.ini) are the
 *     only trace of a policy set through gpedit.msc; they are read, never written - this engine writes registry
 *     values, which is what a policy IS, and never fabricates a .pol file.
 *   - Microsoft-Windows-GroupPolicy/Operational is not readable by a standard user (and can be disabled); the
 *     listing therefore reports "not readable" instead of letting an empty answer look like "never applied".
 *   - no `lgpo.exe`, no RSAT GroupPolicy module, no WMI namespace root\policy\v2 or root\Microsoft\Windows\GroupPolicy
 *     exists on a default Windows 11 - gpresult plus the registry plus the ADMX files are the only sources.
 *
 * SAFETY RULES (each one is asserted by tools/test-plugin.js):
 *   1. The listing scripts are READ-ONLY: no registry write, no gpupdate, no gpresult in the fast listing.
 *   2. A write path must be inside one of the two policy roots above, in HKLM or HKCU, and the DEVICE re-checks
 *      that root before writing - a stale server view cannot widen it.
 *   3. Only a VALUE is ever written or removed. A key is never deleted, and nothing outside the roots is touched.
 *   4. The result of a `set` names the PREVIOUS value, so a change can be undone from the answer alone.
 *   5. A local value is overwritten by a domain GPO at the next refresh - the pane says so, and the result note
 *      repeats it, because an admin without domain access is exactly the one who needs to know.
 *   6. `gpupdate /force` and the RSOP read are SLOW (75 s and up to 84 s, measured) so they are their own run
 *      kinds with their own watchdogs and are never part of a listing, a column or a sweep.
 *   7. Whether the agent may write at all is measured (IsInRole(Administrator), 110 ms) and reported, and the
 *      write gate sits AT the write, so a run without rights still gets every structural refusal.
 *   8. No credential, no /S remote system, no /U or /P: gpresult is only ever run against the local device
 *      (its help states /U and /P cannot be combined with /X anyway).
 *
 * Windows only, like the PC reset and the Windows Update troubleshooter: Linux has no group policy. The branch is
 * still listed for a Linux device, with that reason.
 *
 * @module lib/grouppolicy
 */
'use strict';
const fs = require('fs');
const path = require('path');

module.exports.attach = function (obj) {

    // ---- constants ----

    /** @brief The marker line of a group-policy answer. */
    obj.GP_MARKER = '@@INVGP@@';
    // v7.3.43: the block format is the TRANSPORT's — superseded by the file answer transport (wgAnswerFilePs +
    // wgFilePull*), so the engine answers small runs inline again and big runs through the file.

    /** @brief runcommands session id prefix of this engine. */
    obj.GP_SESSION_PREFIX = 'invscanner-gp-';

    /**
     * @brief Watchdog of the FAST listing: registry (25 ms measured) plus the ADMX index (351 ms measured) plus
     * the event log and the local policy files. Three minutes is generous and still short enough that a device
     * which never answers does not block its own slot for long.
     * @type {number}
     */
    obj.GP_TIMEOUT_MS = 3 * 60 * 1000;

    /**
     * @brief Watchdog of the SLOW runs. Measured: `gpresult` without a scope took 84 s, with /scope:computer it is
     * expected to be similar on a domain member, and `gpupdate /force` took 75 s - on a slow domain link either can
     * take minutes. Ten minutes, because a watchdog that fires early throws away an answer the device already paid
     * for (the same reasoning as obj.shApplyTimeoutMs).
     * @type {number}
     */
    obj.GP_SLOW_TIMEOUT_MS = 10 * 60 * 1000;

    /** @brief Maximum policy values one listing reports (a managed device can carry thousands). */
    obj.GP_MAX_VALUES = 800;
    /** @brief Maximum operations in one apply run. */
    obj.GP_MAX_OPS = 20;
    /** @brief Maximum policy definitions one ADMX search returns. */
    obj.GP_MAX_ADMX_HITS = 40;
    /** @type {number} How many policy NAMES one batched ADMX lookup may name (v6.10.0). A batch exists because
     *  a privacy inventory of ~274 machine-scope policies would otherwise be 274 single searches at ~3 s each. */
    obj.GP_MAX_ADMX_NAMES = 200;
    /** @type {number} Category rows the census answers. Measured on a real Windows 11: 382 distinct categories. */
    obj.GP_MAX_ADMX_CATEGORIES = 600;
    /** @brief Maximum .admx files parsed in one run (224 measured on Windows 11 26H2). */
    obj.GP_MAX_ADMX_FILES = 400;
    /** @brief The most policies ONE read of every category answers (v7.3.4). The system holds 3560; the bound is above that,
     *  so a full read is never cut short, and the server keeps the answer only as a summary plus references. */
    obj.GP_MAX_ADMX_ALL = 4000;
    /** @brief Maximum devices in one bulk run. */
    obj.GP_MAX_BULK = 200;
    /** @brief Maximum GPO / client-side-extension rows of one RSOP report. */
    obj.GP_MAX_GPOS = 60;

    /** @brief The operations an apply run accepts. A KEY is never deleted, only a value. */
    obj.GP_OPS = ['set', 'remove'];

    /** @brief Registry value kinds this engine writes, as one closed vocabulary. */
    obj.GP_TYPES = ['dword', 'string', 'expandstring', 'multistring'];

    /**
     * @brief The registry roots a policy value may live in - derived, not guessed: 3514 of the 3560 policy
     * definitions in C:\Windows\PolicyDefinitions of a real Windows 11 use one of these two (measured). The other
     * 46 use System\CurrentControlSet\..., Windows NT\CurrentVersion\Windows, wcmsvc, Internet Explorer or
     * OneDrive, and are refused with the reason: writing service, driver or shell configuration through a policy
     * engine is not what an admin means by "group policy", and a wrong value there can stop a machine from booting.
     */
    obj.GP_ROOTS = ['software\\policies\\', 'software\\microsoft\\windows\\currentversion\\policies\\'];

    /** @brief The hives a policy value may live in (the ADMX `class` decides which one applies). */
    obj.GP_HIVES = ['hklm', 'hkcu'];

    /** @type {Object<string, object>} nodeid -> live { sid, since, timer, kind, platform }. */
    obj.gpPending = {};
    /** @type {Object<string, object>} safeNodeDir -> last stored answer (group-policies.json). */
    obj.gpResults = {};

    // ---- validation ----

    /**
     * @brief Validate and normalize a registry path of a policy value. The path is relative to its hive, must sit
     * inside one of the two policy roots, and must not contain a quoting character, a `..` or a wildcard - it is
     * handed to the registry provider as one value and re-checked on the device, never used as script text.
     * @param {*} v - The raw path.
     * @returns {string|null} The normalized path (backslashes, no trailing separator) or null.
     */
    obj.gpCleanPath = function (v) {
        var s = String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
        if (s.length < 4 || s.length > 400) { return null; }
        s = s.replace(/^[\\/]+/, '').replace(/[\\/]+$/, '');
        s = s.replace(/\//g, '\\');
        if (s.indexOf('..') >= 0) { return null; }
        if (/["'`$;|&<>()*?]/.test(s)) { return null; }
        var low = (s + '\\').toLowerCase();
        var ok = false;
        for (var i = 0; i < obj.GP_ROOTS.length; i++) { if (low.indexOf(obj.GP_ROOTS[i]) === 0) { ok = true; } }
        return ok ? s : null;
    };

    /**
     * @brief Validate a registry VALUE name. Like a share or a task name this is user text, so the rule is a
     * blacklist of control and quoting characters rather than an ASCII whitelist - the v5.10.0 lesson, where an
     * ASCII whitelist refused real localized names.
     * @param {*} v - The raw name.
     * @returns {boolean}
     */
    obj.gpValidName = function (v) {
        var s = String(v == null ? '' : v);
        if (s.length < 1 || s.length > 200) { return false; }
        if (/[\u0000-\u001f\u007f]/.test(s)) { return false; }
        if (/["'`$;|&<>()]/.test(s)) { return false; }
        if (s === '.' || s === '..') { return false; }
        return true;
    };

    /**
     * @brief Validate the DATA of one operation against its declared kind. A dword must fit in 32 bits (decimal or
     * 0x hex), a string is capped, a multi-string is a capped list of capped strings. Nothing here is ever
     * concatenated into script text: the whole op list travels base64 and each field becomes one cmdlet argument.
     * @param {string} type - One of obj.GP_TYPES.
     * @param {*} value - The raw value.
     * @returns {{type: string, value: *}|null}
     */
    obj.gpCleanValue = function (type, value) {
        var t = String(type || '').toLowerCase();
        if (obj.GP_TYPES.indexOf(t) < 0) { return null; }
        if (t === 'dword') {
            var s = String(value == null ? '' : value).trim();
            if (!/^(\d+|0[xX][0-9a-fA-F]+)$/.test(s)) { return null; }
            var n = /^0[xX]/.test(s) ? parseInt(s.substring(2), 16) : parseInt(s, 10);
            if (isNaN(n) || n < 0 || n > 4294967295) { return null; }
            return { type: t, value: n };
        }
        if (t === 'multistring') {
            var arr = Array.isArray(value) ? value : String(value == null ? '' : value).split(/[\r\n]+/);
            var out = [];
            for (var i = 0; i < arr.length; i++) {
                var one = obj.gpCleanText(arr[i], 500);
                if (one == null) { continue; }
                out.push(one);
                if (out.length >= 20) { break; }
            }
            if (out.length < 1) { return null; }
            return { type: t, value: out };
        }
        var txt = obj.gpCleanText(value, 1000);
        if (txt == null) { return null; }
        return { type: t, value: txt };
    };

    /**
     * @brief Clean a free-text field: control characters become spaces, whitespace collapses, length is capped.
     * @param {*} v - The raw value.
     * @param {number} max - Maximum length.
     * @returns {string|null}
     */
    obj.gpCleanText = function (v, max) {
        if (v == null) { return null; }
        var s = String(v).replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
        if (s === '') { return null; }
        if (s.length > max) { return null; }
        return s;
    };

    /**
     * @brief Validate and normalize ONE operation. `set` needs hive, path, name, type and value; `remove` needs
     * hive, path and name. An unknown op, an unusable path or a value that does not match its kind yields null,
     * which refuses the WHOLE list (the rule every data-only engine of this plugin follows).
     * @param {*} r - The raw operation.
     * @returns {object|null}
     */
    obj.gpSanitizeOp = function (r) {
        if (!r || typeof r !== 'object') { return null; }
        var op = String(r.op || '').toLowerCase();
        if (obj.GP_OPS.indexOf(op) < 0) { return null; }
        var hive = String(r.hive || '').toLowerCase();
        if (obj.GP_HIVES.indexOf(hive) < 0) { return null; }
        var p = obj.gpCleanPath(r.path);
        if (p == null) { return null; }
        if (!obj.gpValidName(r.name)) { return null; }
        var out = { op: op, hive: hive, path: p, name: String(r.name) };
        if (op === 'set') {
            var cv = obj.gpCleanValue(r.type, r.value);
            if (cv == null) { return null; }
            out.type = cv.type; out.value = cv.value;
            // v8.0.0, issue #28: the blocklist is the first gate of the fleet-write boundary - a SET of a setting
            // that hands the machine to an attacker is refused like any unusable op (REMOVE is always allowed:
            // undoing such a setting is the repair). The precise reason comes from obj.gpBlockReason.
            if (obj.gpBlockHit(out) != null) { return null; }
        }
        return out;
    };

    /**
     * @brief The blocklist of the fleet-write boundary (v8.0.0, issue #28): settings that hand the machine to an
     * attacker, all of them inside the two writable roots. A SET whose value matches is refused everywhere this
     * plugin writes policy values - device-sourced (policy copy) or admin-typed (the decision in issue #28);
     * REMOVE is never blocked. Entries may carry `values`: the refusal applies only to those values (EnableLUA = 1
     * is the healthy setting, = 0 hands the machine over), so the repair direction stays writable.
     * @type {Array<{path: string, name: string, values?: Array<string>, why: string}>}
     */
    obj.GP_BLOCKLIST = [
        { path: 'software\\policies\\microsoft\\windows\\installer', name: 'alwaysinstallelevated', why: 'AlwaysInstallElevated lets a non-administrator install packages as SYSTEM - the classic privilege-escalation switch.' },
        { path: 'software\\microsoft\\windows\\currentversion\\policies\\system', name: 'enablelua', values: ['0'], why: 'EnableLUA = 0 turns User Account Control off - every program of every user runs with full rights.' },
        { path: 'software\\microsoft\\windows\\currentversion\\policies\\system', name: 'consentpromptbehavioradmin', values: ['0'], why: 'ConsentPromptBehaviorAdmin = 0 elevates silently - no prompt, no password, for every administrator process.' },
        { path: 'software\\microsoft\\windows\\currentversion\\policies\\system', name: 'promptonsecuredesktop', values: ['0'], why: 'PromptOnSecureDesktop = 0 lets other processes fake the elevation prompt (credential theft).' },
        { path: 'software\\policies\\microsoft\\windows defender', name: 'disableantispyware', values: ['1'], why: 'DisableAntiSpyware = 1 turns Windows Defender off fleet-wide.' },
        { path: 'software\\policies\\microsoft\\windows defender', name: 'disableantivirus', values: ['1'], why: 'DisableAntiVirus = 1 turns Windows Defender off fleet-wide.' }
    ];

    /**
     * @brief The blocklist reason of ONE operation, or null when it is not blocked. Accepts the raw op (from a
     * request) or the sanitized one - the lookup needs op, path, name and value only.
     * @param {object} o - One operation.
     * @returns {string|null}
     */
    obj.gpBlockHit = function (o) {
        if (!o || typeof o !== 'object') { return null; }
        if (String(o.op || '').toLowerCase() !== 'set') { return null; }
        var p = String(o.path || '').toLowerCase(), n = String(o.name || '').toLowerCase();
        var v = (o.value == null) ? '' : String(Array.isArray(o.value) ? o.value.join('\u0001') : o.value);
        for (var i = 0; i < obj.GP_BLOCKLIST.length; i++) {
            var e = obj.GP_BLOCKLIST[i];
            if (p !== e.path || n !== e.name) { continue; }
            if (e.values && e.values.indexOf(String(o.value == null ? '' : o.value).trim()) < 0) { continue; }
            return 'This write is refused by the plugin\'s blocklist: ' + e.why + ' (removing the value again is always allowed.)';
        }
        return null;
    };

    /**
     * @brief The blocklist reason of an OPERATION LIST, for the handlers that answer an admin: the first blocked
     * set op names itself, so the refusal is precise instead of a generic "unusable op".
     * @param {Array} ops - The raw op list.
     * @returns {string|null}
     */
    obj.gpBlockReason = function (ops) {
        if (!Array.isArray(ops)) { return null; }
        for (var i = 0; i < ops.length; i++) { var r = obj.gpBlockHit(ops[i]); if (r != null) { return 'Operation ' + (i + 1) + ': ' + r; } }
        return null;
    };

    /**
     * @brief Security settings write (v7.3.14, issue #27): ONE setting of the password policy, the account lockout or
     * the user rights, validated against a fixed list of keys. The agent's own protection is checked HERE, before any
     * script is built: a right that could lock the agent out (logon, deny-logon, service logon, debug) must keep
     * SYSTEM (S-1-5-18) in its list, and a right that shuts the machine down or reads backups must keep the
     * Administrators group (S-1-5-32-544). The change is applied by `secedit /configure` from a file in the
     * ACL-protected folder, and the previous value is reported.
     * @returns {object|null} { section, key, value } or null when refused.
     */
    obj.SEC_RIGHTS_LOCKOUT = ['SeDenyNetworkLogonRight', 'SeDenyInteractiveLogonRight', 'SeDenyServiceLogonRight', 'SeInteractiveLogonRight', 'SeNetworkLogonRight', 'SeServiceLogonRight', 'SeDebugPrivilege', 'SeTcbPrivilege'];
    obj.SEC_RIGHTS_ADMIN = ['SeRemoteShutdownPrivilege', 'SeBackupPrivilege', 'SeRestorePrivilege', 'SeTakeOwnershipPrivilege', 'SeLoadDriverPrivilege'];
    obj.SEC_SYSTEM_KEYS = ['MinimumPasswordAge', 'MaximumPasswordAge', 'MinimumPasswordLength', 'PasswordComplexity', 'PasswordHistorySize', 'ClearTextPassword', 'LockoutBadCount', 'LockoutDuration', 'ResetLockoutCount', 'RequireLogonToChangePassword', 'ForceLogoffWhenHourExpire', 'EnableGuestAccount', 'EnableAdminAccount', 'NewAdministratorName', 'NewGuestName', 'LSAAnonymousNameLookup', 'AllowAdministratorLockout'];
    obj.SEC_NUMERIC_MAX = { MinimumPasswordAge: 998, MaximumPasswordAge: 999999, MinimumPasswordLength: 14, PasswordComplexity: 1, PasswordHistorySize: 24, ClearTextPassword: 1, LockoutBadCount: 999, LockoutDuration: 99999, ResetLockoutCount: 99999, RequireLogonToChangePassword: 1, ForceLogoffWhenHourExpire: 1, EnableGuestAccount: 1, EnableAdminAccount: 1, LSAAnonymousNameLookup: 1, AllowAdministratorLockout: 1 };
    obj.sanitizeSecOp = function (r) {
        if (!r || typeof r !== 'object' || String(r.op || '') !== 'sec_set') { return null; }
        var section = String(r.section || '');
        var key = String(r.key || '');
        var value = String(r.value == null ? '' : r.value).trim();
        if (value === '' || value.length > 600 || /[\r\n\x00-\x1f]/.test(value)) { return null; }
        if (section === 'System Access') {
            if (obj.SEC_SYSTEM_KEYS.indexOf(key) < 0) { return null; }
            if (/^(NewAdministratorName|NewGuestName)$/.test(key)) {
                var nm = value.replace(/^"(.*)"$/, '$1');
                if (nm === '' || nm.length > 20 || /["\\\/\[\]:;|=,+*?<>]/.test(nm)) { return null; }
                return { section: section, key: key, value: '"' + nm + '"' };
            }
            if (!/^\d{1,6}$/.test(value)) { return null; }
            var max = obj.SEC_NUMERIC_MAX[key];
            if (max != null && parseInt(value, 10) > max) { return null; }
            return { section: section, key: key, value: String(parseInt(value, 10)) };
        }
        if (section === 'Privilege Rights') {
            if (obj.SEC_RIGHTS_LOCKOUT.indexOf(key) < 0 && obj.SEC_RIGHTS_ADMIN.indexOf(key) < 0) { return null; }
            var sids = value.split(',').map(function (x) { return x.trim(); }).filter(function (x) { return x !== ''; });
            if (sids.length === 0 || sids.length > 60) { return null; }
            var clean = [];
            for (var i = 0; i < sids.length; i++) {
                var sid = sids[i].replace(/^\*/, '');
                if (!/^S-1-\d+(-\d+)*$/.test(sid)) { return null; }
                clean.push('*' + sid);
            }
            var joined = clean.join(',');
            // THE AGENT'S OWN PROTECTION: the logon rights keep SYSTEM, the deny rights never list it, the debug right keeps
            // Administrators, the shutdown and backup rights keep Administrators.
            var logonRight = /^Se(Network|Interactive|Service)LogonRight$/.test(key);
            if (logonRight && clean.indexOf('*S-1-5-18') < 0) { return { error: 'SYSTEM (S-1-5-18) must keep ' + key + ': without it the agent cannot log on and the device cannot be reached.' }; }
            if (/^SeDeny/.test(key) && clean.indexOf('*S-1-5-18') >= 0) { return { error: 'SYSTEM (S-1-5-18) must not appear in ' + key + ': a deny right on SYSTEM blocks the agent.' }; }
            if (key === 'SeDebugPrivilege' && clean.indexOf('*S-1-5-32-544') < 0) { return { error: 'Administrators (S-1-5-32-544) must keep SeDebugPrivilege: the agent needs it to read the other processes.' }; }
            if (obj.SEC_RIGHTS_ADMIN.indexOf(key) >= 0 && clean.indexOf('*S-1-5-32-544') < 0) { return { error: 'Administrators (S-1-5-32-544) must keep ' + key + ': without it the administrators lose the means to shut down or repair the device.' }; }
            return { section: section, key: key, value: joined };
        }
        return null;
    };

    /**
     * @brief The security write (v7.3.14): ONE setting per run, applied with `secedit /configure` from a file in the
     * ACL-protected folder. The previous value is read first and returned, so a change can be undone from the answer.
     * secedit applies only the area it is asked for (SECURITYPOLICY or USER_RIGHTS); the file is deleted afterwards.
     * @param {object} op - the output of obj.sanitizeSecOp (section, key, value).
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.gpBuildSecurityWriteScript = function (op) {
        var sec = op && op.section === 'Privilege Rights' ? 'Privilege Rights' : 'System Access';
        var area = sec === 'Privilege Rights' ? 'USER_RIGHTS' : 'SECURITYPOLICY';
        var key = String(op.key).replace(/[^A-Za-z0-9]/g, '');
        var val = String(op.value).replace(/'/g, "''");
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ before = ''; after = ''; exit = -1; error = ''; section = '" + sec + "'; key = '" + key + "'; admin = $false; runAs = '' }",
            "$invSelf = ''; $invIsAdmin = $false; try { $invSelfId = [Security.Principal.WindowsIdentity]::GetCurrent(); $invSelf = [string]$invSelfId.Name; $invIsAdmin = (New-Object Security.Principal.WindowsPrincipal $invSelfId).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { }",
            "$invOut.admin = $invIsAdmin; $invOut.runAs = $invSelf"
        ].concat(obj.psTranscriptLines('invscanner-grouppolicy.log'), obj.psSafeDirLines(), [
            "if (-not $invIsAdmin) { $invOut.error = 'this agent has no administrator rights - nothing was written' }",
            "elseif ($invTDir -eq $null) { $invOut.error = 'no protected folder for the write on this device - nothing was written' }",
            "else {",
            "$invExp = Join-Path $invTDir 'invsecw-cur.inf'; $invApl = Join-Path $invTDir 'invsecw-new.inf'; $invDb = Join-Path $invTDir 'invsecw.sdb'",
            "& secedit.exe /export /cfg $invExp /areas " + area + " 2>&1 | Out-Null",
            "$invSecName = '" + sec + "'; $invKey = '" + key + "'; $invVal = '" + val + "'",
            "$invCur = @(Get-Content -LiteralPath $invExp -Encoding Unicode -ErrorAction SilentlyContinue)",
            "$invIn = $false; foreach ($invL in $invCur) { $invT = $invL.Trim(); if ($invT -match '^\\[(.+)\\]$') { $invIn = ($Matches[1] -eq $invSecName); continue }; if ($invIn -and $invT -match ('^' + [regex]::Escape($invKey) + '\\s*=')) { $invOut.before = ($invT.Substring($invT.IndexOf('=') + 1)).Trim() } }",
            "$invLines = @('[Unicode]', 'Unicode=yes', '[Version]', 'signature=\"$CHICAGO$\"', 'Revision=1', ('[' + $invSecName + ']'), ($invKey + ' = ' + $invVal))",
            "Set-Content -LiteralPath $invApl -Value $invLines -Encoding Unicode",
            "$invRes = & secedit.exe /configure /db $invDb /cfg $invApl /areas " + area + " /quiet 2>&1",
            "$invOut.exit = $LASTEXITCODE",
            "if ($invOut.exit -ne 0) { $invOut.error = ('secedit refused the change (exit ' + $invOut.exit + '): ' + ((([string]($invRes | Out-String)) -replace \"`r`n\", ' ') -replace '\\s+', ' ').Trim()) }",
            "& secedit.exe /export /cfg $invExp /areas " + area + " 2>&1 | Out-Null",
            "$invCur2 = @(Get-Content -LiteralPath $invExp -Encoding Unicode -ErrorAction SilentlyContinue)",
            "$invIn = $false; foreach ($invL in $invCur2) { $invT = $invL.Trim(); if ($invT -match '^\\[(.+)\\]$') { $invIn = ($Matches[1] -eq $invSecName); continue }; if ($invIn -and $invT -match ('^' + [regex]::Escape($invKey) + '\\s*=')) { $invOut.after = ($invT.Substring($invT.IndexOf('=') + 1)).Trim() } }",
            "foreach ($invDel in @($invExp, $invApl, $invDb)) { try { Remove-Item -LiteralPath $invDel -Force -ErrorAction Stop } catch { } }",
            "}",
            obj.gpAnswer(),
            'Stop-Transcript | Out-Null'
        ]).join(String.fromCharCode(10));
    };

    /**
     * @brief Validate a whole operation list: one unusable operation refuses everything, an empty list is refused,
     * and more than GP_MAX_OPS operations is refused - half-applied policy is worse than none.
     * @param {*} ops - The raw list (array or JSON text).
     * @returns {Array<object>|null}
     */
    obj.gpSanitizeOps = function (ops) {
        var list = ops;
        if (typeof list === 'string') { try { list = JSON.parse(list); } catch (e) { return null; } }
        if (!Array.isArray(list) || list.length < 1 || list.length > obj.GP_MAX_OPS) { return null; }
        var out = [];
        for (var i = 0; i < list.length; i++) {
            var one = obj.gpSanitizeOp(list[i]);
            if (one == null) { return null; }
            out.push(one);
        }
        return out;
    };

    /**
     * @brief Validate the search text of an ADMX lookup. It is matched against policy names, display names, value
     * names and keys ON the device, so it only has to be free of control characters - a quoting character is out
     * because the text travels inside the base64 op blob and is used as one -match operand.
     * @param {*} v - The raw query.
     * @returns {string|null}
     */
    obj.gpCleanQuery = function (v) {
        var s = obj.gpCleanText(v, 120);
        if (s == null) { return null; }
        if (/["'`$]/.test(s)) { return null; }
        return s;
    };

    /**
     * @brief Validate the name list of a BATCHED ADMX lookup (v6.10.0). A policy name is an identifier, so the
     * charset is narrow and one unusable name refuses the WHOLE list - a silently dropped name would look like
     * "this device does not define that policy", which is the exact answer the privacy layer must not fake.
     * @param {*} v - An array or a comma-separated string of policy names.
     * @returns {Array<string>|null} the de-duplicated names, or null when the list is unusable or too long.
     */
    obj.gpCleanAdmxNames = function (v) {
        var raw = Array.isArray(v) ? v : String(v == null ? '' : v).split(',');
        var out = [];
        for (var i = 0; i < raw.length; i++) {
            var t = String(raw[i] == null ? '' : raw[i]).trim();
            if (t === '') { continue; }
            if (t.length > 120) { return null; }
            if (!/^[A-Za-z0-9_.\-]+$/.test(t)) { return null; }
            var seen = false;
            for (var j = 0; j < out.length; j++) { if (out[j].toLowerCase() === t.toLowerCase()) { seen = true; } }
            if (!seen) { out.push(t); }
            if (out.length > obj.GP_MAX_ADMX_NAMES) { return null; }
        }
        return out;
    };

    /**
     * @brief Validate the category list of a category-filtered ADMX lookup (v6.10.1). A category reference is an
     * identifier (`AppPrivacy`, `DataCollectionAndPreviewBuilds`, `CAT_WindowsErrorReporting`), matched against the
     * `parentCategory/@ref` of each policy with any namespace prefix stripped. As with names, ONE unusable entry
     * refuses the whole list: a silently dropped category would answer "this build has no such policies", which is
     * the one thing a coverage report must never say by accident.
     * @param {*} v - An array or a comma-separated string of category references.
     * @returns {Array<string>|null}
     */
    obj.gpCleanAdmxCategories = function (v) {
        var raw = Array.isArray(v) ? v : String(v == null ? '' : v).split(',');
        var out = [];
        for (var i = 0; i < raw.length; i++) {
            var t = String(raw[i] == null ? '' : raw[i]).trim();
            if (t === '') { continue; }
            if (t.length > 120) { return null; }
            if (!/^[A-Za-z0-9_.\-]+$/.test(t)) { return null; }
            var seen = false;
            for (var j = 0; j < out.length; j++) { if (out[j].toLowerCase() === t.toLowerCase()) { seen = true; } }
            if (!seen) { out.push(t); }
            if (out.length > obj.GP_MAX_ADMX_CATEGORIES) { return null; }
        }
        return out;
    };

    /**
     * @brief Which runs need the device name typed. Setting or removing a policy value changes what a machine does
     * at the next logon and can lock a user out of a feature, so it is gated like the other destructive changes;
     * `gpupdate /force` changes nothing itself (it re-reads policy) and asks for a plain confirmation instead.
     * @param {string} what - 'apply' | 'update'.
     * @returns {boolean}
     */
    obj.gpNeedsConfirm = function (what) { return (what === 'apply'); };

    // ---- the device scripts ----
    // v7.3.43: the block answer FORMAT is the transport's (lib/winget.js: wgBlockMarkerOf/wgBlockSum/wgBlockEncode/
    // wgBlockJoin/wgAnswerBlocksPs, reassembly inside wgPayloadFromTextB64). The engine keeps only the opt-in.

    /** @brief The one answer line of every group-policy script (shared so marker and depth stay identical). */
    obj.gpAnswer = function () { return obj.wgAnswerPs(obj.GP_MARKER, '$invOut', 6); };

    /**
     * @brief PowerShell lines that build the ADMX index of THIS device: for every policy definition in
     * %SystemRoot%\PolicyDefinitions, its name, class, the .admx file it comes from, its own `valueName` AND the
     * value names of its child elements - because a policy like `AutoUpdateCfg` carries `AUOptions`,
     * `ScheduledInstallDay` and five more as element value names, and those are exactly the names an admin sees in
     * the registry. Measured: 224 files / 3560 policies in 351 ms on a real Windows 11 26H2.
     *
     * The index is a hashtable keyed "<key lowercase>|<valuename lowercase>", so joining a registry value to the
     * policy that defines it is one lookup. This is why the "templates" of this engine are not a list somebody
     * invented: every suggestion comes from the definition files of the device it is shown on.
     * @returns {Array<string>} PowerShell lines, one statement per line.
     */
    obj.gpAdmxIndexLines = function () {
        return [
            "$invMap = @{}",
            "$invAdmxDir = (Join-Path $env:SystemRoot 'PolicyDefinitions')",
            "$invAdmxFiles = @()",
            "try { $invAdmxFiles = @(Get-ChildItem -LiteralPath $invAdmxDir -Filter '*.admx' -File -ErrorAction Stop) } catch { $invOut.admxError = ('the policy definitions could not be listed: ' + [string]$_.Exception.Message) }",
            "if ($invAdmxFiles.Count > " + obj.GP_MAX_ADMX_FILES + ") { $invAdmxFiles = @($invAdmxFiles[0.." + (obj.GP_MAX_ADMX_FILES - 1) + "]) }",
            "$invOut.admxFiles = $invAdmxFiles.Count",
            "foreach ($invAf in $invAdmxFiles) {",
            "try { $invAx = [xml](Get-Content -LiteralPath $invAf.FullName -Raw -Encoding UTF8 -ErrorAction Stop) } catch { $invAx = $null }",
            "if ($invAx -eq $null) { continue }",
            "$invAps = @($invAx.policyDefinitions.policies.policy)",
            // ONE try per policy, never one around the whole file: a definition without <elements> made
            // GetAttribute() throw on $null, and with a file-wide try that silently dropped every policy after
            // it - measured on this machine as 458 of 3560 definitions. Same lesson as the per-profile try of
            // the license engine in v5.5.1.
            "foreach ($invAp in $invAps) {",
            // @($null) is an array holding ONE $null element, so an ADMX that defines no policy at all iterates
            // once with a null element. Measured on a real Windows 11: 2 of the 224 files (Windows.admx and
            // WindowsProducts.admx declare categories and products only) made this loop report admxPolicies = 3562
            // where the true count is 3560. The index map itself was unaffected - a null policy yields no value
            // name and adds no entry - so ONLY the count was wrong. But that count is the evidence that the index
            // is complete, so it has to be true. Same family as the per-policy try below.
            "if ($invAp -eq $null) { continue }",
            "try {",
            "$invOut.admxPolicies = $invOut.admxPolicies + 1",
            "$invAKey = [string]$invAp.key",
            "$invAName = [string]$invAp.name",
            "$invAClass = [string]$invAp.class",
            // one definition can carry several value names: its own plus one per element (measured: the policy
            // AutoUpdateCfg declares AUOptions, ScheduledInstallDay and five more that way)
            "$invANames = @()",
            "if ([string]$invAp.valueName -ne '') { $invANames += ([string]$invAp.valueName) }",
            "if ($invAp.elements -ne $null) { foreach ($invAe in @($invAp.elements.ChildNodes)) { if ($invAe -ne $null) { $invAvn = [string]$invAe.GetAttribute('valueName'); if ($invAvn -ne '') { $invANames += $invAvn } } } }",
            "foreach ($invAn in $invANames) {",
            "$invAk = ($invAKey.ToLower() + '|' + $invAn.ToLower())",
            "if (-not $invMap.ContainsKey($invAk)) { $invMap[$invAk] = @{ policy = $invAName; admx = [string]$invAf.Name; pclass = $invAClass; key = $invAKey } }",
            "}",
            "} catch { }",
            "}",
            "}"
        ];
    };

    /**
     * @brief Read-only listing of the local group-policy state of one Windows device: every policy value under the
     * two roots that 98.7 % of all policy definitions use (HKLM and HKCU, with its registry kind), joined to the
     * policy definition that declares it; the local policy files that gpedit.msc would have written; whether the
     * device is domain-joined; the last policy processing the event log reports; and whether this agent may write
     * at all. Nothing is changed - no gpupdate, no gpresult, no write of any kind. The answer travels as a FILE
     * in the protected folder since v7.3.50 (answered with a tiny manifest): the values of a managed device are
     * several hundred KB, and one message that size never arrived intact (measured in the field).
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.gpBuildListScript = function () {
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ values = @(); total = 0; machine = 0; user = 0; admxFiles = 0; admxPolicies = 0; admxError = ''; localPol = @{}; domain = @{}; lastApply = @(); eventLog = @{}; eventError = ''; admin = $false; runAs = '' }",
            // WHO runs this decides whether anything can be changed, and - just as important - whose HKCU values
            // these are: an agent running as SYSTEM reads the SYSTEM hive, not the interactive user's.
            "$invSelf = ''; $invIsAdmin = $false; try { $invSelfId = [Security.Principal.WindowsIdentity]::GetCurrent(); $invSelf = [string]$invSelfId.Name; $invIsAdmin = (New-Object Security.Principal.WindowsPrincipal $invSelfId).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { }",
            "$invOut.admin = $invIsAdmin; $invOut.runAs = $invSelf"
        ].concat(obj.psTranscriptLines('invscanner-grouppolicy.log'), obj.gpAdmxIndexLines(), [
            // the four base paths the two allowed roots give under both hives
            "$invBases = @('HKLM:\\SOFTWARE\\Policies', 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies', 'HKCU:\\SOFTWARE\\Policies', 'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies')",
            "foreach ($invB in $invBases) {",
            "if (-not (Test-Path -LiteralPath $invB)) { continue }",
            "$invHv = 'hkcu'; if ($invB.StartsWith('HKLM')) { $invHv = 'hklm' }",
            "$invKeys = @(Get-Item -LiteralPath $invB); $invKeys += @(Get-ChildItem -LiteralPath $invB -Recurse -ErrorAction SilentlyContinue)",
            "foreach ($invK in $invKeys) {",
            "foreach ($invN in @($invK.Property)) {",
            "$invOut.total = $invOut.total + 1",
            "if ($invOut.values.Count -ge " + obj.GP_MAX_VALUES + ") { continue }",
            "$invRel = [string]$invK.Name",
            "$invRel = $invRel.Replace('HKEY_LOCAL_MACHINE\\', '').Replace('HKEY_CURRENT_USER\\', '')",
            "$invKind = 'Unknown'; try { $invKind = [string]$invK.GetValueKind($invN) } catch { }",
            "$invVal = $null; try { $invVal = $invK.GetValue($invN) } catch { }",
            "$invStr = ''",
            "if ($invVal -is [byte[]]) { $invStr = ('binary ' + $invVal.Length + ' byte(s)') } elseif ($invKind -eq 'MultiString') { $invStr = [string]::Join(' | ', @($invVal)) } else { $invStr = [string]$invVal }",
            "if ($invStr.Length -gt 300) { $invStr = $invStr.Substring(0, 300) }",
            // the join that turns a bare registry value into the policy an admin can recognize
            "$invDef = $invMap[($invRel.ToLower() + '|' + ([string]$invN).ToLower())]",
            "$invPn = ''; $invPa = ''; $invPc = ''",
            "if ($invDef -ne $null) { $invPn = [string]$invDef.policy; $invPa = [string]$invDef.admx; $invPc = [string]$invDef.pclass }",
            "if ($invHv -eq 'hklm') { $invOut.machine = $invOut.machine + 1 } else { $invOut.user = $invOut.user + 1 }",
            "$invOut.values += @{ hive = $invHv; path = $invRel; name = [string]$invN; kind = $invKind; value = $invStr; policy = $invPn; admx = $invPa; pclass = $invPc }",
            "}",
            "}",
            "}",
            // the local policy files: the only trace of a setting made through gpedit.msc. Read, never written -
            // this engine writes registry values (which is what a policy IS) and never fabricates a .pol file.
            "$invGpDir = (Join-Path $env:SystemRoot 'System32\\GroupPolicy')",
            "foreach ($invSide in @('Machine', 'User')) {",
            "$invPol = (Join-Path (Join-Path $invGpDir $invSide) 'Registry.pol')",
            "$invE = @{ exists = $false; size = 0; time = '' }",
            "if (Test-Path -LiteralPath $invPol) { try { $invFi = Get-Item -LiteralPath $invPol -Force -ErrorAction Stop; $invE.exists = $true; $invE.size = [int64]$invFi.Length; $invE.time = $invFi.LastWriteTime.ToString('yyyy-MM-dd HH:mm') } catch { } }",
            "$invOut.localPol[$invSide.ToLower()] = $invE",
            "}",
            "$invIni = (Join-Path $invGpDir 'gpt.ini')",
            "if (Test-Path -LiteralPath $invIni) { try { $invOut.localPol['gptini'] = @{ text = ((Get-Content -LiteralPath $invIni -Raw) -replace \"`r`n\", ' ') } } catch { } }",
            // domain membership decides whether a local value survives: a domain GPO overwrites it at the next refresh
            "try { $invCs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop; $invOut.domain = @{ joined = [bool]$invCs.PartOfDomain; name = [string]$invCs.Domain; workgroup = [string]$invCs.Workgroup } } catch { $invOut.domain = @{ joined = $false; name = ''; workgroup = '' } }",
            // the last policy processing. Two honest cases, and they must not be confused: the log cannot be
            // queried at all (rights, or it does not exist), or it CAN be queried and holds no processing event
            // (it is switched off on many machines). Neither is proof that policy was never applied, and neither
            // may be answered by matching a localized message text.
            "$invLogOk = $false",
            "try { $invLg = Get-WinEvent -ListLog 'Microsoft-Windows-GroupPolicy/Operational' -ErrorAction Stop; if ($invLg -ne $null) { $invLogOk = $true; $invOut.eventLog = @{ enabled = [bool]$invLg.IsEnabled; records = [int]$invLg.RecordCount } } } catch { $invOut.eventError = ('the GroupPolicy event log could not be queried: ' + [string]$_.Exception.Message) }",
            "if ($invLogOk) {",
            "$invEv = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-GroupPolicy/Operational'; Id = 1500, 1501, 1502, 1503, 7017 } -MaxEvents 6 -ErrorAction SilentlyContinue)",
            "if ($invEv.Count -eq 0) { $invOut.eventError = 'the GroupPolicy log holds no processing event - it can be switched off, so this is not proof that policy was never applied' }",
            "foreach ($invE2 in $invEv) { $invOut.lastApply += @{ time = $invE2.TimeCreated.ToString('yyyy-MM-dd HH:mm'); id = [int]$invE2.Id; level = [int]$invE2.Level } }",
            "}",
            // v7.3.50: the answer travels as a FILE (the values of a managed device are several hundred KB - one
            // message that size never arrived intact, measured in the field), answered with a tiny manifest
            obj.wgAnswerFilePs(obj.GP_MARKER, '$invOut'),
            'Stop-Transcript | Out-Null'
        ]).join(String.fromCharCode(10));
    };

    /**
     * @brief Search the policy definitions OF THIS DEVICE for a name, a display name, a registry key or a value
     * name, and answer with the exact key, the value names and - for enums and booleans - the values that mean
     * enabled or disabled. This is where the "templates" of the panel come from: nothing is curated on the
     * server, every suggestion is a definition Microsoft shipped with that machine (3560 of them, 351 ms to
     * index, measured). Display names live in the .adml of the operating-system language, so they are resolved
     * there (falling back to en-US) and are read ONLY for the policies that matched.
     * @param {string} query - The search text (validated by obj.gpCleanQuery, travels base64).
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.gpBuildAdmxScript = function (query, names, census, categories) {
        var nl = obj.gpCleanAdmxNames(names) || [];
        var cl = obj.gpCleanAdmxCategories(categories) || [];
        var blob = Buffer.from(JSON.stringify({ q: String(query == null ? '' : query), n: nl, c: (census === true || String(census) === 'true'), k: cl }), 'utf8').toString('base64');
        // a batch answers up to one hit per requested name, and a category can hold more policies than a
        // free-text search should return (measured: the Search category alone has 50), so both use the wide cap
        var hitCap = ((nl.length > 0) || (cl.length > 0)) ? obj.GP_MAX_ADMX_NAMES : obj.GP_MAX_ADMX_HITS;
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ hits = @(); matched = 0; files = 0; policies = 0; query = ''; lang = ''; error = ''; categories = @() }"
        ].concat(obj.psTranscriptLines('invscanner-grouppolicy.log'), [
            "$invR = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + blob + "')) | ConvertFrom-Json",
            "$invQ = ([string]$invR.q).ToLower()",
// the requested policy names, as a case-insensitive set. @($null) holds ONE $null element, so every element is
// tested before it is used - the same trap that inflated admxPolicies until v6.9.1.
"$invNSet = @{}",
"foreach ($invNn in @($invR.n)) { if ($invNn -eq $null) { continue }; $invNs = ([string]$invNn).ToLower(); if (($invNs -ne '') -and (-not $invNSet.ContainsKey($invNs))) { $invNSet[$invNs] = 1 } }",
"$invDoCensus = ([string]$invR.c -eq 'True')",
            "$invKSet = @{}",
            "foreach ($invKk in @($invR.k)) { if ($invKk -eq $null) { continue }; $invKs = ([string]$invKk).ToLower(); if (($invKs -ne '') -and (-not $invKSet.ContainsKey($invKs))) { $invKSet[$invKs] = 1 } }",
"$invCats = @{}",
            "$invOut.query = [string]$invR.q",
            "$invOut.names = @($invR.n)",
            "$invOut.askedCategories = @($invR.k)",
            "$invOut.census = $invDoCensus",
            "$invAdmxDir = (Join-Path $env:SystemRoot 'PolicyDefinitions')",
            // display names live in the .adml of a language folder BESIDE the .admx files, and which languages
            // exist is a property of the device: this machine has de-DE only and NO en-US (measured), so the
            // fallback walks the folders that are really there instead of assuming an English one.
            "$invLangs = @()",
            "foreach ($invLg in @((Get-UICulture).Name, (Get-Culture).Name)) { if (([string]$invLg -ne '') -and ($invLangs -notcontains [string]$invLg)) { $invLangs += [string]$invLg } }",
            "foreach ($invLd in @(Get-ChildItem -LiteralPath $invAdmxDir -Directory -ErrorAction SilentlyContinue)) { if ($invLangs.Count -ge 4) { break }; if ($invLangs -notcontains [string]$invLd.Name) { $invLangs += [string]$invLd.Name } }",
            "$invOut.lang = ($invLangs -join ',')",
            "$invAdml = @{}",
            "$invStrings = { param($base) if ($invAdml.ContainsKey($base)) { return $invAdml[$base] }; $m = @{}; foreach ($lg in $invLangs) { $p = Join-Path (Join-Path $invAdmxDir $lg) ($base + '.adml'); if (-not (Test-Path -LiteralPath $p)) { continue }; try { $x = New-Object System.Xml.XmlDocument; $x.Load($p); foreach ($s in @($x.policyDefinitionResources.resources.stringTable.string)) { if ($s -ne $null) { $m[[string]$s.GetAttribute('id')] = [string]$s.InnerText } }; if ($m.Count -gt 0) { break } } catch { } }; $invAdml[$base] = $m; return $m }",
            // a reference like $(string.DisableSync) becomes the text of THIS device's language; anything that is
            // not a reference is returned as it is, so a missing translation never turns into an empty cell
            "$invLabel = { param($base, $ref) $t = [string]$ref; if ($t -notmatch '^\\$\\(string\\.(.+)\\)$') { return $t }; $id = $Matches[1]; $m = & $invStrings $base; if ($m.ContainsKey($id)) { return [string]$m[$id] }; return $t }",
            "$invFiles = @(Get-ChildItem -LiteralPath $invAdmxDir -Filter '*.admx' -File -ErrorAction SilentlyContinue)",
            "if ($invFiles.Count > " + obj.GP_MAX_ADMX_FILES + ") { $invFiles = @($invFiles[0.." + (obj.GP_MAX_ADMX_FILES - 1) + "]) }",
            "$invOut.files = $invFiles.Count",
            "foreach ($invF in $invFiles) {",
            "$invAx = $null; try { $invAx = [xml](Get-Content -LiteralPath $invF.FullName -Raw -Encoding UTF8 -ErrorAction Stop) } catch { $invAx = $null }",
            "if ($invAx -eq $null) { continue }",
            "$invBase = [IO.Path]::GetFileNameWithoutExtension($invF.Name)",
            "foreach ($invAp in @($invAx.policyDefinitions.policies.policy)) {",
            // the same @($null) guard as in gpAdmxIndexLines: a category-only ADMX would otherwise add a phantom
            // policy to the count this run reports (measured: 2 such files, 3562 instead of 3560)
            "if ($invAp -eq $null) { continue }",
            "try {",
            "$invOut.policies = $invOut.policies + 1",
            "$invAKey = [string]$invAp.key; $invAName = [string]$invAp.name; $invAClass = [string]$invAp.class",
// the category this policy hangs under, with any namespace prefix stripped: it is the unit the census counts,
// and it is what lets the server say 'this build has a category the plugin has no opinion about' without a
// keyword list that a future Windows release would outgrow.
"$invACat = ''; try { $invACat = [string]$invAp.parentCategory.ref } catch { $invACat = '' }",
"if ($invACat.Contains(':')) { $invACat = $invACat.Substring($invACat.IndexOf(':') + 1) }",
"if ($invDoCensus -and ($invACat -ne '')) { if ($invCats.ContainsKey($invACat)) { $invCats[$invACat] = [int]$invCats[$invACat] + 1 } else { $invCats[$invACat] = 1 } }",
            "$invADisp = & $invLabel $invBase ([string]$invAp.displayName)",
            "$invANames = @(); if ([string]$invAp.valueName -ne '') { $invANames += ([string]$invAp.valueName) }",
            // where the values of a policy come from, measured: a BOOLEAN element carries its own
            // enabledValue/disabledValue (SkyDrive.admx: 1 and 0), an ENUM carries items with a decimal value and
            // a display-name reference, and a policy-level enabledList/disabledList exists in the schema but was
            // empty for every policy of this machine - so both are reported, and the element wins in the pane.
            // When a boolean states no values of its own, 1/0 is the documented convention and is flagged as
            // implied rather than presented as a fact of that definition.
            "$invAOpts = @()",
            // v6.10.1: the ELEMENT value names belong in $invANames too, not only in the options list below. They
            // were read for the options but never appended here, so a search hit for any policy whose value name
            // lives in <elements> instead of on <policy> answered an empty `valueNames` - measured on a real
            // Windows 11 for AllowTelemetry and the whole LetAppsAccess* family, i.e. exactly the privacy
            // policies. gpAdmxIndexLines (the listing join) always did both, which is why gp_list was unaffected
            // and this went unnoticed from v6.4.0 until the privacy browse needed the value name to write to.
            "if ($invAp.elements -ne $null) { foreach ($invAe in @($invAp.elements.ChildNodes)) { if ($invAe -eq $null) { continue }; if ($invAOpts.Count -ge 12) { break }; try { $invAevn = [string]$invAe.GetAttribute('valueName'); if (($invAevn -ne '') -and ($invANames -notcontains $invAevn)) { $invANames += $invAevn }; $invAkind = [string]$invAe.LocalName; $invAvals = @(); $invAimpl = $false; if ($invAkind -eq 'boolean') { $invAd1 = $invAe.SelectSingleNode(\"*[local-name()='enabledValue']/*[local-name()='decimal']\"); $invAd2 = $invAe.SelectSingleNode(\"*[local-name()='disabledValue']/*[local-name()='decimal']\"); $invAvon = ''; $invAvoff = ''; if ($invAd1 -ne $null) { $invAvon = [string]$invAd1.GetAttribute('value') }; if ($invAd2 -ne $null) { $invAvoff = [string]$invAd2.GetAttribute('value') }; if (($invAvon -eq '') -or ($invAvoff -eq '')) { $invAimpl = $true }; if ($invAvon -eq '') { $invAvon = '1' }; if ($invAvoff -eq '') { $invAvoff = '0' }; $invAvals += @{ label = 'enabled'; value = $invAvon }; $invAvals += @{ label = 'disabled'; value = $invAvoff } } else { foreach ($invAi in @($invAe.SelectNodes(\".//*[local-name()='item']\"))) { if ($invAvals.Count -ge 12) { break }; $invAv = $invAi.SelectSingleNode(\".//*[local-name()='decimal']\"); $invAvv = ''; if ($invAv -ne $null) { $invAvv = [string]$invAv.GetAttribute('value') }; $invAvals += @{ label = (& $invLabel $invBase ([string]$invAi.GetAttribute('displayName'))); value = $invAvv } } }; $invAOpts += @{ id = [string]$invAe.GetAttribute('id'); kind = $invAkind; valueName = $invAevn; implied = $invAimpl; values = $invAvals } } catch { } } }",
            // v7.3.37: a policy without <elements> but with a value name on the <policy> itself is a plain on/off switch
            // (Windows shows Enabled/Disabled for it): the device reports ONE boolean element with the implied 1/0 values,
            // so the editor offers the radio and the write is validated against declared values like every other policy.
            "if (($invAOpts.Count -eq 0) -and ([string]$invAp.valueName -ne '')) { $invAOpts += @{ id = ''; kind = 'boolean'; valueName = [string]$invAp.valueName; implied = $true; values = @(@{ label = 'enabled'; value = '1' }, @{ label = 'disabled'; value = '0' }) } }",
            "$invAOn = ''; $invAOff = ''",
            "try { $invAOn = [string]$invAp.enabledList.item.value.decimal.value } catch { }",
            "try { $invAOff = [string]$invAp.disabledList.item.value.decimal.value } catch { }",
            "$invAHay = ($invAName + ' ' + $invAKey + ' ' + $invADisp + ' ' + ($invANames -join ' ')).ToLower()",
            "if ($invNSet.Count -gt 0) { if (-not $invNSet.ContainsKey($invAName.ToLower())) { continue } } elseif ($invKSet.Count -gt 0) { if (-not $invKSet.ContainsKey($invACat.ToLower())) { continue } } elseif ($invQ -ne '') { if ($invAHay.IndexOf($invQ) -lt 0) { continue } }",
            "$invOut.matched = $invOut.matched + 1",
            "if ($invOut.hits.Count -ge " + hitCap + ") { continue }",
            "$invOut.hits += @{ name = $invAName; display = $invADisp; admx = [string]$invF.Name; pclass = $invAClass; key = $invAKey; valueNames = $invANames; listOn = $invAOn; listOff = $invAOff; options = $invAOpts; category = $invACat }",
            "} catch { }",
            "}",
            "}",
            "if ($invDoCensus) { foreach ($invCk in $invCats.Keys) { if ($invOut.categories.Count -ge " + obj.GP_MAX_ADMX_CATEGORIES + ") { break }; $invOut.categories += @{ name = [string]$invCk; policies = [int]$invCats[$invCk] } } }",
            // v7.3.50: a wide category or a 200-name batch can answer several hundred KB - the file transport,
            // like every other read of this engine
            obj.wgAnswerFilePs(obj.GP_MARKER, '$invOut'),
            'Stop-Transcript | Out-Null'
        ]).join(String.fromCharCode(10));
    };

    /**
     * @brief ONE read of every policy of the device (v7.3.4): the PolicyDefinitions folder is parsed ONCE, and every
     * policy comes back with its category. The per-category read parsed all 224 files for each of its 384 runs; this
     * does the work once. It is read-only and runs at the lowered priority of its kind ('admx').
     * The answer is capped at GP_MAX_ADMX_ALL policies; a cut answer says so (`truncated`), never silently.
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.gpBuildAllPoliciesScript = function () {
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ hits = @(); categories = @(); files = 0; policies = 0; lang = ''; truncated = $false; error = '' }",
        ].concat(obj.psTranscriptLines('invscanner-grouppolicy.log'), obj.psSafeDirLines(), [
            "$invAdmxDir = (Join-Path $env:SystemRoot 'PolicyDefinitions')",
            "$invLangs = @()",
            "foreach ($invLg in @((Get-UICulture).Name, (Get-Culture).Name)) { if (([string]$invLg -ne '') -and ($invLangs -notcontains [string]$invLg)) { $invLangs += [string]$invLg } }",
            "foreach ($invLd in @(Get-ChildItem -LiteralPath $invAdmxDir -Directory -ErrorAction SilentlyContinue)) { if ($invLangs.Count -ge 4) { break }; if ($invLangs -notcontains [string]$invLd.Name) { $invLangs += [string]$invLd.Name } }",
            "$invOut.lang = ($invLangs -join ',')",
            "$invAdml = @{}",
            "$invStrings = { param($base) if ($invAdml.ContainsKey($base)) { return $invAdml[$base] }; $m = @{}; foreach ($lg in $invLangs) { $p = Join-Path (Join-Path $invAdmxDir $lg) ($base + '.adml'); if (-not (Test-Path -LiteralPath $p)) { continue }; try { $x = New-Object System.Xml.XmlDocument; $x.Load($p); foreach ($s in @($x.policyDefinitionResources.resources.stringTable.string)) { if ($s -ne $null) { $m[[string]$s.GetAttribute('id')] = [string]$s.InnerText } }; if ($m.Count -gt 0) { break } } catch { } }; $invAdml[$base] = $m; return $m }",
            "$invLabel = { param($base, $ref) $t = [string]$ref; if ($t -notmatch '^\\$\\(string\\.(.+)\\)$') { return $t }; $id = $Matches[1]; $m = & $invStrings $base; if ($m.ContainsKey($id)) { return [string]$m[$id] }; return $t }",
            "$invFiles = @(Get-ChildItem -LiteralPath $invAdmxDir -Filter '*.admx' -File -ErrorAction SilentlyContinue)",
            "if ($invFiles.Count > " + obj.GP_MAX_ADMX_FILES + ") { $invFiles = @($invFiles[0.." + (obj.GP_MAX_ADMX_FILES - 1) + "]) }",
            "$invOut.files = $invFiles.Count",
            "$invCats = @{}",
            // the category TREE (v7.3.13): every <category> with its display name and its parent, so the editor can
            // build gpedit.msc's nesting. A policy names only its DIRECT parent; the parents are defined here.
            "$invCatDefs = @()",
            "foreach ($invF in $invFiles) {",
            "$invAx = $null; try { $invAx = [xml](Get-Content -LiteralPath $invF.FullName -Raw -Encoding UTF8 -ErrorAction Stop) } catch { $invAx = $null }",
            "if ($invAx -eq $null) { continue }",
            "$invBase = [IO.Path]::GetFileNameWithoutExtension($invF.Name)",
            "foreach ($invCd in @($invAx.policyDefinitions.categories.category)) { if ($invCd -eq $null) { continue }; try { $invCdP = ''; try { $invCdP = [string]$invCd.parentCategory.ref } catch { $invCdP = '' }; if ($invCdP.Contains(':')) { $invCdP = $invCdP.Substring($invCdP.IndexOf(':') + 1) }; $invCatDefs += @{ name = [string]$invCd.name; display = (& $invLabel $invBase ([string]$invCd.displayName)); parent = $invCdP; admx = [string]$invF.Name } } catch { } }",
            "foreach ($invAp in @($invAx.policyDefinitions.policies.policy)) {",
            "if ($invAp -eq $null) { continue }",
            "try {",
            "$invOut.policies = $invOut.policies + 1",
            "$invAKey = [string]$invAp.key; $invAName = [string]$invAp.name; $invAClass = [string]$invAp.class",
            "$invACat = ''; try { $invACat = [string]$invAp.parentCategory.ref } catch { $invACat = '' }",
            "if ($invACat.Contains(':')) { $invACat = $invACat.Substring($invACat.IndexOf(':') + 1) }",
            "if ($invACat -ne '') { if ($invCats.ContainsKey($invACat)) { $invCats[$invACat] = [int]$invCats[$invACat] + 1 } else { $invCats[$invACat] = 1 } }",
            // v7.3.43: $invANames is initialized PER POLICY here (the same line the search script carries) - without it the
            // value names of every earlier policy accumulate into this one's answer, and this script is the read path now
            "$invANames = @(); if ([string]$invAp.valueName -ne '') { $invANames += ([string]$invAp.valueName) }",
            "$invAOpts = @()",
            // v6.10.1: the ELEMENT value names belong in $invANames too, not only in the options list below. They
            // were read for the options but never appended here, so a search hit for any policy whose value name
            // lives in <elements> instead of on <policy> answered an empty `valueNames` - measured on a real
            // Windows 11 for AllowTelemetry and the whole LetAppsAccess* family, i.e. exactly the privacy
            // policies. gpAdmxIndexLines (the listing join) always did both, which is why gp_list was unaffected
            // and this went unnoticed from v6.4.0 until the privacy browse needed the value name to write to.
            "if ($invAp.elements -ne $null) { foreach ($invAe in @($invAp.elements.ChildNodes)) { if ($invAe -eq $null) { continue }; if ($invAOpts.Count -ge 12) { break }; try { $invAevn = [string]$invAe.GetAttribute('valueName'); if (($invAevn -ne '') -and ($invANames -notcontains $invAevn)) { $invANames += $invAevn }; $invAkind = [string]$invAe.LocalName; $invAvals = @(); $invAimpl = $false; if ($invAkind -eq 'boolean') { $invAd1 = $invAe.SelectSingleNode(\"*[local-name()='enabledValue']/*[local-name()='decimal']\"); $invAd2 = $invAe.SelectSingleNode(\"*[local-name()='disabledValue']/*[local-name()='decimal']\"); $invAvon = ''; $invAvoff = ''; if ($invAd1 -ne $null) { $invAvon = [string]$invAd1.GetAttribute('value') }; if ($invAd2 -ne $null) { $invAvoff = [string]$invAd2.GetAttribute('value') }; if (($invAvon -eq '') -or ($invAvoff -eq '')) { $invAimpl = $true }; if ($invAvon -eq '') { $invAvon = '1' }; if ($invAvoff -eq '') { $invAvoff = '0' }; $invAvals += @{ label = 'enabled'; value = $invAvon }; $invAvals += @{ label = 'disabled'; value = $invAvoff } } else { foreach ($invAi in @($invAe.SelectNodes(\".//*[local-name()='item']\"))) { if ($invAvals.Count -ge 12) { break }; $invAv = $invAi.SelectSingleNode(\".//*[local-name()='decimal']\"); $invAvv = ''; if ($invAv -ne $null) { $invAvv = [string]$invAv.GetAttribute('value') }; $invAvals += @{ label = (& $invLabel $invBase ([string]$invAi.GetAttribute('displayName'))); value = $invAvv } } }; $invAOpts += @{ id = [string]$invAe.GetAttribute('id'); kind = $invAkind; valueName = $invAevn; implied = $invAimpl; values = $invAvals } } catch { } } }",
            "$invAOn = ''; $invAOff = ''",
            "try { $invAOn = [string]$invAp.enabledList.item.value.decimal.value } catch { }",
            "try { $invAOff = [string]$invAp.disabledList.item.value.decimal.value } catch { }",
            "$invADisp = & $invLabel $invBase ([string]$invAp.displayName)",
            "$invAExplain = & $invLabel $invBase ([string]$invAp.explainText)",
            "try { $invAOn = [string]$invAp.enabledList.item.value.decimal.value } catch { }",
            "try { $invAOff = [string]$invAp.disabledList.item.value.decimal.value } catch { }",
            // v7.3.17: a policy with NO <elements> is a plain on/off switch (Windows shows Enabled / Disabled). The
            // definition then carries no values of its own, so the convention 1 = enabled, 0 = disabled is used and
            // marked as implied - the same rule the boolean elements already follow. Without this a switch looked like
            // a number field to the admin.
            "if (($invAOpts.Count -eq 0) -and ($invANames.Count -gt 0)) { $invAOpts += @{ id = ''; kind = 'boolean'; valueName = $invANames[0]; implied = $true; values = @(@{ label = 'enabled'; value = '1' }, @{ label = 'disabled'; value = '0' }) } }",
            "if ($invOut.hits.Count -ge " + obj.GP_MAX_ADMX_ALL + ") { $invOut.truncated = $true; continue }",
            "$invOut.hits += @{ name = $invAName; display = $invADisp; explain = $invAExplain; admx = [string]$invF.Name; pclass = $invAClass; key = $invAKey; valueNames = $invANames; listOn = $invAOn; listOff = $invAOff; options = $invAOpts; category = $invACat }",
            "} catch { }",
            "}",
            "}",
            "foreach ($invCk in $invCats.Keys) { $invOut.categories += @{ name = [string]$invCk; policies = [int]$invCats[$invCk] } }",
            "$invOut.categoryDefs = @($invCatDefs)",
            // v7.3.43: the answer is written to a file in the protected folder and answered with a TINY manifest
            // (path, size, SHA-256) - the transport pulls it in sequential chunk runs, because a ~2.5 MB answer in
            // one message pins the agent and never arrived. The lines are the transport's (obj.wgAnswerFilePs).
            obj.wgAnswerFilePs(obj.GP_MARKER, '$invOut'),
            'Stop-Transcript | Out-Null'
        ]).join(String.fromCharCode(10));
    };
    /**
     * @brief The Advanced Audit Policy read (v8.2.0, issue #32): `auditpol /get /category:*` answers the nine
     * audit categories with their subcategories and what each records. The output is LOCALIZED text, so the
     * parser works on the STRUCTURE, never on words: the first line is the header, a line starting at column 0
     * opens a category, an indented line is its subcategory, and the setting is what follows the padding.
     * Read-only - the write direction is a later step. The answer travels through the file transport like every
     * other read of this engine.
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.gpBuildAuditScript = function () {
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ categories = @(); error = ''; admin = $false; runAs = ''; auditpol = '' }",
            "$invSelf = ''; $invIsAdmin = $false; try { $invSelfId = [Security.Principal.WindowsIdentity]::GetCurrent(); $invSelf = [string]$invSelfId.Name; $invIsAdmin = (New-Object Security.Principal.WindowsPrincipal $invSelfId).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { }",
            "$invOut.admin = $invIsAdmin; $invOut.runAs = $invSelf"
        ].concat(obj.psTranscriptLines('invscanner-grouppolicy.log'), [
            "$invSplit = { param($t) $i = $t.LastIndexOf('  '); if ($i -lt 1) { return @($t.Trim(), '') }; return @($t.Substring(0, $i).Trim(), $t.Substring($i).Trim()) }",
            "$invCat = $null; $invFirst = $true; $invRow = 0",
            "try { $invAp = & auditpol.exe /get /category:* 2>&1; $invOut.exit = $LASTEXITCODE; foreach ($invL in $invAp) { $invRow = $invRow + 1; if ($invRow -gt 120) { break }; $invT = ([string]$invL).TrimEnd(); if ($invT.Trim() -eq '') { continue }; if ($invFirst) { $invFirst = $false; $invOut.auditpol = $invT.Substring(0, [Math]::Min(80, $invT.Length)); continue }; $invLead = $invT.Length - $invT.TrimStart().Length; $invParts = & $invSplit $invT; if ($invLead -eq 0) { if ($invOut.categories.Count -ge 12) { break }; $invCat = @{ name = [string]$invParts[0]; setting = [string]$invParts[1]; sub = @() }; $invOut.categories += $invCat } else { if ($invCat -eq $null) { continue }; if ($invCat.sub.Count -ge 20) { continue }; $invCat.sub += @{ name = [string]$invParts[0]; setting = [string]$invParts[1] } } } } catch { if ($invOut.error -eq '') { $invOut.error = ('the audit policy could not be read: ' + [string]$_.Exception.Message) } }",
            "if (($invOut.categories.Count -eq 0) -and ($invOut.error -eq '')) { $invOut.error = 'the audit policy answered no category - auditpol may be refused on this device (exit ' + $invOut.exit + ')' }",
            obj.wgAnswerFilePs(obj.GP_MARKER, '$invOut'),
            'Stop-Transcript | Out-Null'
        ]).join(String.fromCharCode(10));
    };

    /**
     * @brief The SLOW read: which group policy objects this device really applies, from `gpresult /x`. Measured on
     * a domain member: 2.7 s with /scope:user, 45-84 s when both scopes are fetched, and `/scope:computer` answers
     * "access denied" for a standard account - the agent runs as SYSTEM on a real device, where it is expected to
     * work, and a refusal is reported verbatim instead of being guessed away. The report is written into the
     * ACL-protected folder, parsed and DELETED again; without such a folder the run does not start at all, because
     * %TEMP% would let a standard user pre-create a file that a SYSTEM process then writes through.
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.gpBuildGpoScript = function () {
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ gpos = @(); cses = @(); readTime = ''; scope = ''; slowLink = $false; exit = -1; output = ''; error = ''; admin = $false; runAs = '' }",
            "$invSelf = ''; $invIsAdmin = $false; try { $invSelfId = [Security.Principal.WindowsIdentity]::GetCurrent(); $invSelf = [string]$invSelfId.Name; $invIsAdmin = (New-Object Security.Principal.WindowsPrincipal $invSelfId).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { }",
            "$invOut.admin = $invIsAdmin; $invOut.runAs = $invSelf"
        ].concat(obj.psTranscriptLines('invscanner-grouppolicy.log'), [
            "if ($invTDir -eq $null) {",
            "$invOut.error = 'no protected folder for the report on this device - the run was not started (a report in a world-writable folder could be swapped before it is read)'",
            "} else {",
            "$invF = Join-Path $invTDir 'invgp.xml'",
            // gpresult /x refuses a report path of 128 characters or more: measured on a real Windows 11, a
            // 127-character path works and a 128-character one fails in ~25 ms with exit 1 and NO output at all.
            // The file name is therefore short, and a folder so deep that the limit would be hit is reported with
            // the reason instead of leaving an admin with an empty answer.
            "if ($invF.Length -gt 127) {",
            "$invOut.error = ('the protected folder of this device leaves no room for the report path: ' + $invF.Length + ' of at most 127 characters (gpresult refuses a longer one silently)')",
            "} else {",
            // separate argv elements: no caller text and no path of an admin ever reaches a command line
            "$invT0 = Get-Date",
            "$invRes = & gpresult.exe /x $invF /f /scope:computer 2>&1",
            "$invOut.exit = $LASTEXITCODE",
            "$invOut.ms = [int]((Get-Date) - $invT0).TotalMilliseconds",
            "$invOut.output = ((([string]($invRes | Out-String)) -replace \"`r`n\", ' ') -replace '\\s+', ' ').Trim()",
            "if ($invOut.output.Length -gt 400) { $invOut.output = $invOut.output.Substring(0, 400) }",
            "if (-not (Test-Path -LiteralPath $invF)) {",
            "if ($invOut.error -eq '') { $invOut.error = ('gpresult wrote no report (exit ' + $invOut.exit + ' after ' + $invOut.ms + ' ms): ' + $invOut.output) }",
            "} else {",
            "try {",
            "$invX = New-Object System.Xml.XmlDocument",
            "$invX.Load($invF)",
            "$invRt = $invX.SelectSingleNode(\"//*[local-name()='ReadTime']\"); if ($invRt -ne $null) { $invOut.readTime = [string]$invRt.InnerText }",
            "$invSec = $invX.SelectSingleNode(\"//*[local-name()='ComputerResults']\"); $invOut.scope = 'computer'",
            "if ($invSec -eq $null) { $invSec = $invX.SelectSingleNode(\"//*[local-name()='UserResults']\"); $invOut.scope = 'user' }",
            "if ($invSec -eq $null) { $invOut.error = 'the report holds neither computer nor user results' } else {",
            "$invSl = $invSec.SelectSingleNode(\"*[local-name()='SlowLink']\"); if ($invSl -ne $null) { $invOut.slowLink = ([string]$invSl.InnerText -eq 'true') }",
            "$invDm = $invSec.SelectSingleNode(\"*[local-name()='Domain']\"); if ($invDm -ne $null) { $invOut.domain = [string]$invDm.InnerText }",
            "foreach ($invG in $invSec.SelectNodes(\".//*[local-name()='GPO']\")) {",
            "$invGn = [string]$invG.SelectSingleNode(\"*[local-name()='Name']\").InnerText; if ($invGn -eq '') { continue }",
            "if ($invOut.gpos.Count -ge " + obj.GP_MAX_GPOS + ") { break }",
            "$invGl = $invG.SelectSingleNode(\"*[local-name()='Link']\")",
            "$invSom = ''; $invAo = ''; $invLe = ''; $invNo = ''",
            "if ($invGl -ne $null) { $invSn = $invGl.SelectSingleNode(\"*[local-name()='SOMPath']\"); if ($invSn -ne $null) { $invSom = [string]$invSn.InnerText }; $invAn = $invGl.SelectSingleNode(\"*[local-name()='AppliedOrder']\"); if ($invAn -ne $null) { $invAo = [string]$invAn.InnerText }; $invEn = $invGl.SelectSingleNode(\"*[local-name()='Enabled']\"); if ($invEn -ne $null) { $invLe = [string]$invEn.InnerText }; $invNn = $invGl.SelectSingleNode(\"*[local-name()='NoOverride']\"); if ($invNn -ne $null) { $invNo = [string]$invNn.InnerText } }",
            "$invOut.gpos += @{ name = [string]$invG.SelectSingleNode(\"*[local-name()='Name']\").InnerText; path = [string]$invG.SelectSingleNode(\"*[local-name()='Path']\").InnerText; enabled = [string]$invG.SelectSingleNode(\"*[local-name()='Enabled']\").InnerText; isValid = [string]$invG.SelectSingleNode(\"*[local-name()='IsValid']\").InnerText; filterAllowed = [string]$invG.SelectSingleNode(\"*[local-name()='FilterAllowed']\").InnerText; accessDenied = [string]$invG.SelectSingleNode(\"*[local-name()='AccessDenied']\").InnerText; somPath = $invSom; appliedOrder = $invAo; linkEnabled = $invLe; noOverride = $invNo }",
            "}",
            "foreach ($invC in $invSec.SelectNodes(\".//*[local-name()='ExtensionStatus']\")) {",
            "if ($invOut.cses.Count -ge " + obj.GP_MAX_GPOS + ") { break }",
            "$invCi = $invC.SelectSingleNode(\"*[local-name()='Identifier']\"); $invCn = $invC.SelectSingleNode(\"*[local-name()='Name']\"); $invCe = $invC.SelectSingleNode(\"*[local-name()='Error']\")",
            "$invCb = $invC.SelectSingleNode(\"*[local-name()='BeginTime']\"); $invCee = $invC.SelectSingleNode(\"*[local-name()='EndTime']\")",
            "$invOut.cses += @{ id = $(if ($invCi -ne $null) { [string]$invCi.InnerText } else { '' }); name = $(if ($invCn -ne $null) { [string]$invCn.InnerText } else { '' }); begin = $(if ($invCb -ne $null) { [string]$invCb.InnerText } else { '' }); end = $(if ($invCee -ne $null) { [string]$invCee.InnerText } else { '' }); error = $(if ($invCe -ne $null) { [string]$invCe.InnerText } else { '' }) }",
            "}",
            "}",
            "} catch { $invOut.error = ('the report could not be parsed: ' + [string]$_.Exception.Message) }",
            "try { Remove-Item -LiteralPath $invF -Force -ErrorAction Stop } catch { }",
            "}",
            "}",
            "}",
            // v7.3.50: the answer travels through the file transport like every other read of this engine
            obj.wgAnswerFilePs(obj.GP_MARKER, '$invOut'),
            'Stop-Transcript | Out-Null'
        ]).join(String.fromCharCode(10));
    };

    /**
     * @brief The security-settings read (v7.3.13, issue #27): the password policy, the account lockout and the
     * user-rights assignments of the device, exported with `secedit /export` into the ACL-protected folder, parsed
     * for two sections only, and DELETED again. READ-ONLY: secedit writes its export, nothing is imported, and no
     * `/configure` is ever built. Account names in the user rights travel as the SIDs the export gives (identities
     * are SIDs everywhere in this plugin), never as names resolved here. Measured on the audit machine: NOT yet -
     * the run is the open check on the device. Its own run kind ('secedit'), its own watchdog and the same
     * protected folder rule as the policy and restriction reads.
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.gpBuildSecurityScript = function () {
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ sections = @{}; total = 0; admin = $false; runAs = ''; exit = -1; error = ''; time = '' }",
            "$invSelf = ''; $invIsAdmin = $false; try { $invSelfId = [Security.Principal.WindowsIdentity]::GetCurrent(); $invSelf = [string]$invSelfId.Name; $invIsAdmin = (New-Object Security.Principal.WindowsPrincipal $invSelfId).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { }",
            "$invOut.admin = $invIsAdmin; $invOut.runAs = $invSelf; $invOut.time = (Get-Date).ToString('o')"
        ].concat(obj.psTranscriptLines('invscanner-grouppolicy.log'), obj.psSafeDirLines(), [
            "if ($invTDir -eq $null) {",
            "$invOut.error = 'no protected folder for the export on this device - the run was not started (an export in a world-writable folder could be swapped before it is read)'",
            "} else {",
            "$invF = Join-Path $invTDir 'invsec.inf'",
            "if ($invF.Length -gt 200) {",
            "$invOut.error = 'the protected folder of this device leaves no room for the export path'",
            "} else {",
            // secedit takes its switches and paths as separate argv elements; nothing of the admin reaches the command line
            "$invRes = & secedit.exe /export /cfg $invF /areas SECURITYPOLICY USER_RIGHTS 2>&1",
            "$invOut.exit = $LASTEXITCODE",
            "if (-not (Test-Path -LiteralPath $invF)) {",
            "$invOut.error = ('secedit wrote no export (exit ' + $invOut.exit + '): ' + ((([string]($invRes | Out-String)) -replace \"`r`n\", ' ') -replace '\\s+', ' ').Trim().Substring(0, [Math]::Min(300, (((([string]($invRes | Out-String)) -replace \"`r`n\", ' ') -replace '\\s+', ' ').Trim()).Length)))",
            "} else {",
            "try {",
            "$invSec = ''; foreach ($invLine in @(Get-Content -LiteralPath $invF -Encoding Unicode -ErrorAction Stop)) {",
            "$invT = $invLine.Trim()",
            "if ($invT -match '^\\[(.+)\\]$') { $invSec = $Matches[1]; if (($invSec -ne 'System Access') -and ($invSec -ne 'Privilege Rights')) { $invSec = '' } ; if ($invSec -ne '' -and -not $invOut.sections.ContainsKey($invSec)) { $invOut.sections[$invSec] = @{} }; continue }",
            "if ($invSec -eq '' -or $invT -eq '' -or $invT.StartsWith(';')) { continue }",
            "$invEq = $invT.IndexOf('='); if ($invEq -lt 1) { continue }",
            "$invK = $invT.Substring(0, $invEq).Trim(); $invV = $invT.Substring($invEq + 1).Trim()",
            "if ($invOut.sections[$invSec].Count -ge 200) { continue }",
            "$invOut.sections[$invSec][$invK] = $invV; $invOut.total = $invOut.total + 1",
            "}",
            "} catch { $invOut.error = ('the export could not be read: ' + [string]$_.Exception.Message) }",
            "try { Remove-Item -LiteralPath $invF -Force -ErrorAction Stop } catch { }",
            "}",
            "}",
            "}",
            // v7.3.50: the answer travels through the file transport like every other read of this engine
            obj.wgAnswerFilePs(obj.GP_MARKER, '$invOut'),
            'Stop-Transcript | Out-Null'
        ]).join(String.fromCharCode(10));
    };

    /**
     * @brief The user-scope write of a Windows policy file (v7.3.33): Registry.pol of the user part of the local group
     * policy, %SystemRoot%\System32\GroupPolicy\User\Registry.pol. It is the file the local Group Policy Editor writes
     * for "User Configuration"; a value in it applies to EVERY user at the next logon or refresh, which is the
     * behaviour the editor's user branch is meant to have. Format (MS-GPREG, measured on a real Windows 11 file):
     * the signature "PReg", the version 1 as a little-endian uint32, then entries of the form
     * [ key ; value ; type ; size ; data ] where key and value are UTF-16LE with a terminating null, type and size are
     * uint32 LE, and the data is the raw value. A new entry replaces an old one with the same key and value name.
     * The script keeps a copy of the file before it writes, reads the result back and compares it, and puts the copy
     * back when the comparison fails.
     * @param {string} key - the policy key under SOFTWARE\Policies (validated by gpSanitizeOp: a group-policy root).
     * @param {string} name - the value name.
     * @param {string} type - dword, string, expandstring or multistring.
     * @param {string} value - the value as the operation carries it.
     * @returns {string[]} PowerShell lines, one statement per line.
     */
    obj.gpRegPolWriteLines = function (key, name, type, value, op) {
        var k = String(key).replace(/'/g, "''"), n = String(name).replace(/'/g, "''");
        var t = String(type).toLowerCase();
        var v = (t === 'dword') ? String(parseInt(value, 10) >>> 0) : String(value);
        var rec = Buffer.from(JSON.stringify({ key: key, name: name, type: t, value: v, op: op === 'remove' ? 'remove' : 'set' }), 'utf8').toString('base64');
        return [
            "$invPolPath = Join-Path $env:SystemRoot 'System32\\GroupPolicy\\User\\Registry.pol'",
            "$invPolDir = Split-Path -Parent $invPolPath",
            "if (-not (Test-Path -LiteralPath $invPolDir)) { New-Item -ItemType Directory -Path $invPolDir -Force | Out-Null }",
            "$invPolBak = $invPolPath + '.invscanner-bak'",
            "$invPolWas = Test-Path -LiteralPath $invPolPath",
            "if ($invPolWas) { Copy-Item -LiteralPath $invPolPath -Destination $invPolBak -Force }",
            "$invPolIn = $null; if ($invPolWas) { $invPolIn = [IO.File]::ReadAllBytes($invPolPath) }",
            "$invPolEnc = [Text.Encoding]::Unicode",
            "$invPolRec = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + rec + "')) | ConvertFrom-Json",
            "$invPolEnc = [Text.Encoding]::Unicode",
            "$invPolEntries = New-Object System.Collections.ArrayList",
            "if ($invPolIn -ne $null) { if ($invPolIn.Length -lt 8 -or [Text.Encoding]::ASCII.GetString($invPolIn, 0, 4) -ne 'PReg') { throw 'the user Registry.pol has no PReg header - nothing was changed' }; $invPolPos = 8; while ($invPolPos -lt $invPolIn.Length) { $invPolStart = $invPolPos; if ($invPolIn[$invPolPos] -ne 0x5B) { throw ('unexpected byte at ' + $invPolPos + ' - nothing was changed') }; $invPolPos += 2; $invPolStr = @(); for ($invPolF = 0; $invPolF -lt 2; $invPolF++) { $invPolS = $invPolPos; while (-not ($invPolIn[$invPolPos] -eq 0 -and $invPolIn[$invPolPos + 1] -eq 0)) { if ($invPolPos + 1 -ge $invPolIn.Length) { throw 'a string runs past the end - nothing was changed' }; $invPolPos += 2 }; $invPolStr += $invPolEnc.GetString($invPolIn, $invPolS, $invPolPos - $invPolS); $invPolPos += 2; $invPolPos += 2 }; $invPolType = [BitConverter]::ToUInt32($invPolIn, $invPolPos); $invPolPos += 6; $invPolSize = [BitConverter]::ToUInt32($invPolIn, $invPolPos); $invPolPos += 6; if ($invPolPos + $invPolSize -gt $invPolIn.Length) { throw 'the data runs past the end - nothing was changed' }; $invPolData = New-Object byte[] $invPolSize; [Array]::Copy($invPolIn, $invPolPos, $invPolData, 0, $invPolSize); $invPolPos += $invPolSize + 2; if ($invPolPos -le $invPolStart) { throw 'no progress reading the file - nothing was changed' }; [void]$invPolEntries.Add(@{ key = $invPolStr[0]; name = $invPolStr[1]; type = $invPolType; data = $invPolData }) } }",
            "$invPolKeep = New-Object System.Collections.ArrayList; foreach ($invPolX in $invPolEntries) { if (-not (([string]$invPolX.key -ieq $invPolRec.key) -and ([string]$invPolX.name -ieq $invPolRec.name))) { [void]$invPolKeep.Add($invPolX) } }; $invPolEntries = $invPolKeep",
            "$invPolNew = @{ key = $invPolRec.key; name = $invPolRec.name; type = $(if ($invPolRec.type -eq 'dword') { 4 } elseif ($invPolRec.type -eq 'expandstring') { 2 } elseif ($invPolRec.type -eq 'multistring') { 7 } else { 1 }); data = $null }",
            "if ($invPolNew.type -eq 4) { $invPolNew.data = [BitConverter]::GetBytes([uint32]$invPolRec.value) } elseif ($invPolNew.type -eq 7) { $invPolNew.data = $invPolEnc.GetBytes(([string]$invPolRec.value) + [char]0 + [char]0) } else { $invPolNew.data = $invPolEnc.GetBytes(([string]$invPolRec.value) + [char]0) }",
            "if ([string]$invPolRec.op -ne 'remove') { [void]$invPolEntries.Add($invPolNew) }",
            "$invPolOut = New-Object System.Collections.Generic.List[byte]",
            "$invPolOut.AddRange([Text.Encoding]::ASCII.GetBytes('PReg')); $invPolOut.AddRange([BitConverter]::GetBytes([uint32]1))",
            "foreach ($invPolE in $invPolEntries) { $invPolOut.AddRange([byte[]]@(0x5B, 0)); $invPolOut.AddRange($invPolEnc.GetBytes([string]$invPolE.key + [char]0)); $invPolOut.AddRange([byte[]]@(0x3B, 0)); $invPolOut.AddRange($invPolEnc.GetBytes([string]$invPolE.name + [char]0)); $invPolOut.AddRange([byte[]]@(0x3B, 0)); $invPolOut.AddRange([BitConverter]::GetBytes([uint32]$invPolE.type)); $invPolOut.AddRange([byte[]]@(0x3B, 0)); $invPolOut.AddRange([BitConverter]::GetBytes([uint32]$invPolE.data.Length)); $invPolOut.AddRange([byte[]]@(0x3B, 0)); $invPolOut.AddRange([byte[]]$invPolE.data); $invPolOut.AddRange([byte[]]@(0x5D, 0)) }",
            "$invPolBytes = $invPolOut.ToArray()",
            "try { [IO.File]::WriteAllBytes($invPolPath, $invPolBytes); $invPolCheck = [IO.File]::ReadAllBytes($invPolPath); if ($invPolCheck.Length -ne $invPolBytes.Length) { throw 'the written file has another length' }; if ($invPolCheck[0] -ne 0x50 -or $invPolCheck[1] -ne 0x52) { throw 'the written file has no PReg signature' } }",
            "catch { if ($invPolWas -and (Test-Path -LiteralPath $invPolBak)) { Copy-Item -LiteralPath $invPolBak -Destination $invPolPath -Force }; throw ('the write was checked and failed - the previous file is back: ' + $_.Exception.Message) }"
        ];
    };

    /**
     * @brief The Registry.pol SYNC of the machine apply (v7.3.51): the lines of a PowerShell scriptblock that checks
     * whether the MACHINE local policy file (%SystemRoot%\System32\GroupPolicy\Machine\Registry.pol - the file the
     * local Group Policy Editor writes for "Computer Configuration") holds the value an apply run just wrote or
     * removed, and if it does, updates the FILE the same way - the entry is dropped on a remove, replaced on a set.
     * WHY: a machine value that gpedit.msc (or a tool) once wrote into that file is re-written from it at EVERY
     * policy refresh, so removing only the registry value does not stick - measured in the field: the editor's
     * "Not configured" on NoDesktop was undone by the next policy refresh, and the device's 172-byte Machine
     * Registry.pol holds exactly one entry whose byte arithmetic matches that value. The registry write stays the
     * primary effect; the file is repaired ONLY when it really holds the value, so a value the plugin authored
     * (no file entry) behaves exactly as before. The scriptblock is self-contained: it never throws (every problem
     * returns a warning string the caller appends to the result note), it never touches a file without the PReg
     * header or one it cannot parse, it backs the file up and puts the backup back when the read-back check fails.
     * The file path is a parameter so the test suite can execute the block against a fabricated file.
     * @returns {string[]} PowerShell lines - the BODY of a scriptblock (the caller opens and closes the braces).
     */
    obj.gpRegPolSyncPsLines = function () {
        return [
            "param($invSo, $invPolPath)",
            "if (($invSo -eq $null) -or ($invPolPath -eq $null)) { return '' }",
            "if (-not (Test-Path -LiteralPath $invPolPath)) { return '' }",
            "try {",
            "$invPolIn = [IO.File]::ReadAllBytes($invPolPath)",
            "if (($invPolIn -eq $null) -or ($invPolIn.Length -lt 8) -or ([Text.Encoding]::ASCII.GetString($invPolIn, 0, 4) -ne 'PReg')) { return '' }",
            "$invPolEnc = [Text.Encoding]::Unicode",
            "$invPolEntries = New-Object System.Collections.ArrayList",
            "$invPolBad = $false",
            "$invPolPos = 8",
            "while ((-not $invPolBad) -and ($invPolPos -lt $invPolIn.Length)) {",
            "$invPolStart = $invPolPos",
            "if ($invPolIn[$invPolPos] -ne 0x5B) { $invPolBad = $true; break }",
            "$invPolPos += 2",
            "$invPolStr = @()",
            "for ($invPolF = 0; $invPolF -lt 2; $invPolF++) {",
            "$invPolS = $invPolPos",
            "while (-not ($invPolIn[$invPolPos] -eq 0 -and $invPolIn[$invPolPos + 1] -eq 0)) { if ($invPolPos + 1 -ge $invPolIn.Length) { $invPolBad = $true; break }; $invPolPos += 2 }",
            "if ($invPolBad) { break }",
            "$invPolStr += $invPolEnc.GetString($invPolIn, $invPolS, $invPolPos - $invPolS)",
            "$invPolPos += 2",
            "$invPolPos += 2",
            "}",
            "if ($invPolBad) { break }",
            "$invPolType = [BitConverter]::ToUInt32($invPolIn, $invPolPos)",
            "$invPolPos += 6",
            "$invPolSize = [BitConverter]::ToUInt32($invPolIn, $invPolPos)",
            "$invPolPos += 6",
            "if ($invPolPos + $invPolSize -gt $invPolIn.Length) { $invPolBad = $true; break }",
            "$invPolData = New-Object byte[] $invPolSize",
            "[Array]::Copy($invPolIn, $invPolPos, $invPolData, 0, $invPolSize)",
            "$invPolPos += $invPolSize + 2",
            "if ($invPolPos -le $invPolStart) { $invPolBad = $true; break }",
            "[void]$invPolEntries.Add(@{ key = [string]$invPolStr[0]; name = [string]$invPolStr[1]; type = $invPolType; data = $invPolData })",
            "}",
            "if ($invPolBad) { return '' }",
            "$invPolHit = $null",
            "foreach ($invPolX in $invPolEntries) { if (([string]$invPolX.key -ieq [string]$invSo.path) -and ([string]$invPolX.name -ieq [string]$invSo.name)) { $invPolHit = $invPolX; break } }",
            "if ($invPolHit -eq $null) { return '' }",
            "$invPolKeep = New-Object System.Collections.ArrayList",
            "foreach ($invPolX in $invPolEntries) { if (([string]$invPolX.key -ieq [string]$invSo.path) -and ([string]$invPolX.name -ieq [string]$invSo.name)) { continue }; [void]$invPolKeep.Add($invPolX) }",
            "if ([string]$invSo.op -ne 'remove') {",
            "$invPolT = 1",
            "if ([string]$invSo.type -eq 'dword') { $invPolT = 4 } elseif ([string]$invSo.type -eq 'expandstring') { $invPolT = 2 } elseif ([string]$invSo.type -eq 'multistring') { $invPolT = 7 }",
            "$invPolD = $null",
            "if ($invPolT -eq 4) { $invPolD = [BitConverter]::GetBytes([uint32]$invSo.value) } elseif ($invPolT -eq 7) { $invPolD = $invPolEnc.GetBytes(([string]$invSo.value) + [char]0 + [char]0) } else { $invPolD = $invPolEnc.GetBytes(([string]$invSo.value) + [char]0) }",
            "[void]$invPolKeep.Add(@{ key = [string]$invSo.path; name = [string]$invSo.name; type = $invPolT; data = $invPolD })",
            "}",
            "$invPolOut = New-Object System.Collections.Generic.List[byte]",
            "$invPolOut.AddRange([Text.Encoding]::ASCII.GetBytes('PReg'))",
            "$invPolOut.AddRange([BitConverter]::GetBytes([uint32]1))",
            "foreach ($invPolE in $invPolKeep) { $invPolOut.AddRange([byte[]]@(0x5B, 0)); $invPolOut.AddRange($invPolEnc.GetBytes([string]$invPolE.key + [char]0)); $invPolOut.AddRange([byte[]]@(0x3B, 0)); $invPolOut.AddRange($invPolEnc.GetBytes([string]$invPolE.name + [char]0)); $invPolOut.AddRange([byte[]]@(0x3B, 0)); $invPolOut.AddRange([BitConverter]::GetBytes([uint32]$invPolE.type)); $invPolOut.AddRange([byte[]]@(0x3B, 0)); $invPolOut.AddRange([BitConverter]::GetBytes([uint32]$invPolE.data.Length)); $invPolOut.AddRange([byte[]]@(0x3B, 0)); $invPolOut.AddRange([byte[]]$invPolE.data); $invPolOut.AddRange([byte[]]@(0x5D, 0)) }",
            "$invPolNew = $invPolOut.ToArray()",
            "$invPolBak = $invPolPath + '.invscanner-bak'",
            "try { Copy-Item -LiteralPath $invPolPath -Destination $invPolBak -Force } catch { }",
            "try { [IO.File]::WriteAllBytes($invPolPath, $invPolNew); $invPolChk = [IO.File]::ReadAllBytes($invPolPath); if ($invPolChk.Length -ne $invPolNew.Length) { throw 'the written file has another length' }; if ($invPolChk[0] -ne 0x50 -or $invPolChk[1] -ne 0x52) { throw 'the written file has no PReg signature' } }",
            "catch { if (Test-Path -LiteralPath $invPolBak) { try { Copy-Item -LiteralPath $invPolBak -Destination $invPolPath -Force } catch { } }; return ('the local policy file could not be updated and keeps its old entry - a policy refresh can therefore restore the value: ' + $_.Exception.Message) }",
            "if ([string]$invSo.op -eq 'remove') { return 'The local policy file (Machine Registry.pol) held this value - its entry was removed too, so a policy refresh no longer restores it.' }",
            "return 'The local policy file (Machine Registry.pol) held this value - its entry was updated to the new value, so a policy refresh no longer restores the old one.'",
            "} catch { return ('the local policy file could not be checked: ' + $_.Exception.Message) }",
        ];
    };
    /**
     * @brief The Registry.pol user write of the policy editor (v7.3.33): every operation is one value of the USER part
     * of the local group policy. Only a set is accepted here (a remove of a user policy value is the same file edit
     * with the entry dropped - not built yet, so the editor refuses it instead of guessing). Each operation is
     * validated by gpSanitizeOps before this function is called, and the policy key must lie under a group-policy root.
     * The script runs as the agent does everything else: administrator rights are checked, the result is answered in
     * the standard policy answer format, and a failed write is reported with the previous file put back.
     * @param {Array<object>} ops - validated set operations (hive hkcu, a group-policy path, a value name, a type, a value).
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.gpRegPolUserScript = function (ops) {
        var head = [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ results = @(); error = ''; admin = $false; runAs = ''; mode = 'user-policy-file' }",
            "$invSelf = ''; $invIsAdmin = $false; try { $invSelfId = [Security.Principal.WindowsIdentity]::GetCurrent(); $invSelf = [string]$invSelfId.Name; $invIsAdmin = (New-Object Security.Principal.WindowsPrincipal $invSelfId).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { }",
            "$invOut.admin = $invIsAdmin; $invOut.runAs = $invSelf"
        ].concat(obj.psTranscriptLines('invscanner-grouppolicy.log'));
        var body = [];
        (ops || []).forEach(function (o) {
            body.push("try {");
            body.push("if (-not $invIsAdmin) { throw ('this agent runs as ' + $invSelf + ' without administrator rights - nothing was changed') }");
            Array.prototype.push.apply(body, obj.gpRegPolWriteLines(o.path, o.name, o.type, o.value, o.op));
            body.push("$invOut.results += @{ op = '" + (o.op === "remove" ? "remove" : "set") + "'; target = 'HKU-ALL ' + " + JSON.stringify(String(o.path)) + " + ' :: ' + " + JSON.stringify(String(o.name)) + "; ok = $true; error = ''; note = '" + (o.op === "remove" ? "removed from the user part of the local group policy - the value is gone for every user at the next logon or refresh" : "written to the user part of the local group policy - applies to every user at the next logon or refresh") + "' }");
            body.push("} catch { $invOut.results += @{ op = 'set'; target = ''; ok = $false; error = [string]$_.Exception.Message; note = '' } }");
        });
        return head.concat(body, [obj.gpAnswer(), 'Stop-Transcript | Out-Null']).join(String.fromCharCode(10));
    };
    obj.gpBuildApplyScript = function (ops) {
        var blob = Buffer.from(JSON.stringify({ ops: ops }), 'utf8').toString('base64');
        // v8.0.0, issue #28: the LAST line of the blocklist. Every writer funnels through this builder, so a
        // blocked op that slipped past every validation still never reaches the registry: the script answers one
        // refusal result and touches nothing.
        for (var bi = 0; bi < (ops || []).length; bi++) {
            var br = obj.gpBlockHit(ops[bi]);
            if (br != null) {
                return [
                    "$ProgressPreference = 'SilentlyContinue'",
                    "$ErrorActionPreference = 'SilentlyContinue'",
                    "$invOut = @{ results = @(); error = ''; admin = $false; runAs = '' }",
                    "$invOut.results += @{ op = 'set'; target = 'blocked by the server'; ok = $false; error = '" + br.replace(/\\/g, '\\\\').replace(/'/g, "''") + "'; note = '' }",
                    obj.gpAnswer(),
                    'Stop-Transcript | Out-Null'
                ].join(String.fromCharCode(10));
            }
        }
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ results = @(); error = ''; admin = $false; runAs = '' }",
            "$invSelf = ''; $invIsAdmin = $false; try { $invSelfId = [Security.Principal.WindowsIdentity]::GetCurrent(); $invSelf = [string]$invSelfId.Name; $invIsAdmin = (New-Object Security.Principal.WindowsPrincipal $invSelfId).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { }",
            "$invOut.admin = $invIsAdmin; $invOut.runAs = $invSelf"
        ].concat(obj.psTranscriptLines('invscanner-grouppolicy.log'), [
            "$invMustWrite = { if ($invIsAdmin) { return }; throw ('this agent runs as ' + $invSelf + ' without administrator rights - Windows refuses a write to a policy key, so nothing was changed') }",
            // the same two roots the server validates, spelled out again here: 3514 of the 3560 policy
            // definitions of a real Windows 11 live under them, and the other 46 (services, drivers, shell) are
            // refused with the reason instead of being written
            "$invRoots = @('software\\policies\\', 'software\\microsoft\\windows\\currentversion\\policies\\')",
            "$invInRoot = { param($p) $x = ([string]$p).ToLower(); foreach ($r in $invRoots) { if ($x.StartsWith($r)) { return $true } }; return $false }",
            "$invKindOf = { param($t) if ($t -eq 'dword') { return 'DWord' }; if ($t -eq 'expandstring') { return 'ExpandString' }; if ($t -eq 'multistring') { return 'MultiString' }; return 'String' }"
        ]).concat(['$invPolSync = {'], obj.gpRegPolSyncPsLines(), ['}'], [
            "$invR = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + blob + "')) | ConvertFrom-Json",
            "foreach ($invOp in $invR.ops) { $invOk = $false; $invErr = ''; $invNote = ''; $invTg = ''; try {",
            "$invHive = ([string]$invOp.hive).ToLower(); $invPath = [string]$invOp.path; $invName = [string]$invOp.name",
            "$invTg = ($invHive.ToUpper() + '\\' + $invPath + ' :: ' + $invName)",
            "if (($invHive -ne 'hklm') -and ($invHive -ne 'hkcu')) { $invErr = 'not a hive this plugin writes - only HKLM and HKCU' }",
            "elseif (-not (& $invInRoot $invPath)) { $invErr = ('this path is not under a group-policy root, and a policy engine writes policy keys and nothing else: ' + $invPath) }",
            "elseif ($invName -eq '') { $invErr = 'the value has no name' }",
            "else {",
            "$invRoot = 'HKCU:\\'; if ($invHive -eq 'hklm') { $invRoot = 'HKLM:\\' }",
            "$invFull = $invRoot + $invPath",
            "$invKind = ''; $invPrev = ''; $invHad = $false",
            // what stood here before: the undo information, read before anything is written
            "try { $invK = Get-Item -LiteralPath $invFull -ErrorAction Stop; if (@($invK.Property) -contains $invName) { $invHad = $true; $invKind = [string]$invK.GetValueKind($invName); $invV0 = $invK.GetValue($invName); if ($invV0 -is [byte[]]) { $invPrev = ('binary ' + $invV0.Length + ' byte(s)') } elseif ($invKind -eq 'MultiString') { $invPrev = [string]::Join(' | ', @($invV0)) } else { $invPrev = [string]$invV0 } } } catch { }",
            "if ([string]$invOp.op -eq 'remove') {",
            "if (-not $invHad) { $invErr = 'this value is not there - read the policies again' }",
            "else { & $invMustWrite; Remove-ItemProperty -LiteralPath $invFull -Name $invName -ErrorAction Stop | Out-Null; $invOk = $true; $invNote = ('removed; to restore it, set ' + $invKind + ' = ' + $invPrev) }",
            "} else {",
            "$invType = ([string]$invOp.type).ToLower()",
            "& $invMustWrite",
            "if (-not (Test-Path -LiteralPath $invFull)) { New-Item -Path $invFull -Force -ErrorAction Stop | Out-Null }",
            "if ($invType -eq 'multistring') { New-ItemProperty -LiteralPath $invFull -Name $invName -Value ([string[]]@($invOp.value)) -PropertyType (& $invKindOf $invType) -Force -ErrorAction Stop | Out-Null }",
            "else { New-ItemProperty -LiteralPath $invFull -Name $invName -Value $invOp.value -PropertyType (& $invKindOf $invType) -Force -ErrorAction Stop | Out-Null }",
            "$invOk = $true",
            "$invNote = ('was: ' + $(if ($invHad) { ($invKind + ' = ' + $invPrev) } else { 'not set before' }) + ' - a domain policy overwrites a local value again at the next refresh')",
            "}",
            // v7.3.51: a machine value the LOCAL policy file holds is re-written from it at every policy refresh - the
            // field case: "Not configured" on NoDesktop was undone by the next refresh and the desktop stayed hidden.
            // The sync drops the file entry on a remove and replaces it on a set, so the change survives a refresh.
            "if ($invOk -and ($invHive -eq 'hklm')) { $invSyncNote = & $invPolSync $invOp (Join-Path $env:SystemRoot 'System32\\GroupPolicy\\Machine\\Registry.pol'); if ([string]$invSyncNote -ne '') { $invNote = ([string]$invNote + ' ' + $invSyncNote) } }",
            "}",
            "} catch { if ($invErr -eq '') { $invErr = [string]$_.Exception.Message } }",
            "$invOut.results += @{ op = [string]$invOp.op; target = $invTg; ok = $invOk; error = $invErr; note = $invNote } }",
            obj.gpAnswer(),
            'Stop-Transcript | Out-Null'
        ]).join(String.fromCharCode(10));
    };

    /**
     * @brief Force the device to re-read its policy: `gpupdate /force`. Measured on a real domain member: 75 s and
     * exit 0, and it works WITHOUT administrator rights (it refreshes computer and user policy). Its output is in
     * the language of the device, so it is reported VERBATIM and never parsed - whether a restart is pending comes
     * from the same two registry keys the other engines read, not from a localized sentence.
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.gpBuildUpdateScript = function () {
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ exit = -1; output = ''; ms = 0; rebootPending = $false; error = ''; admin = $false; runAs = '' }",
            "$invSelf = ''; $invIsAdmin = $false; try { $invSelfId = [Security.Principal.WindowsIdentity]::GetCurrent(); $invSelf = [string]$invSelfId.Name; $invIsAdmin = (New-Object Security.Principal.WindowsPrincipal $invSelfId).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { }",
            "$invOut.admin = $invIsAdmin; $invOut.runAs = $invSelf"
        ].concat(obj.psTranscriptLines('invscanner-grouppolicy.log'), [
            "$invT0 = Get-Date",
            "$invRes = & gpupdate.exe /force 2>&1",
            "$invOut.exit = $LASTEXITCODE",
            "$invOut.ms = [int]((Get-Date) - $invT0).TotalMilliseconds",
            "$invOut.output = ((([string]($invRes | Out-String)) -replace \"`r`n\", ' ') -replace '\\s+', ' ').Trim()",
            "if ($invOut.output.Length -gt 400) { $invOut.output = $invOut.output.Substring(0, 400) }",
            "try { if (Test-Path -LiteralPath 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired') { $invOut.rebootPending = $true } } catch { }",
            "try { $invCbs = Get-Item -LiteralPath 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing' -ErrorAction Stop; if (@($invCbs.Property) -contains 'RebootPending') { $invOut.rebootPending = $true } } catch { }",
            obj.gpAnswer(),
            'Stop-Transcript | Out-Null'
        ]).join(String.fromCharCode(10));
    };

    // ---- transport, storage ----

    /** @brief Append a line to the policy log (rotated ~5 MB). Operations and outcomes, never a value. */
    obj.gpLog = function (line) {
        try {
            var dir = path.dirname(obj.gpLogPath);
            if (!fs.existsSync(dir)) { fs.mkdirSync(dir, { recursive: true }); }
            try { if (fs.existsSync(obj.gpLogPath) && (fs.statSync(obj.gpLogPath).size > 5 * 1024 * 1024)) { fs.renameSync(obj.gpLogPath, obj.gpLogPath + '.old'); } } catch (e) { }
            fs.appendFileSync(obj.gpLogPath, new Date().toISOString() + ' ' + String(line).replace(/\r?\n/g, ' ') + String.fromCharCode(10));
        } catch (e) { }
    };

    /** @brief One file per device (v7.3.4): the shared file was rewritten whole on every save, so one device's answer
     *  rewrote the state of the whole fleet. Each device keeps its own record in its own file. */
    obj.gpResultsDir = function () { return require('path').join(obj.inventoryDataPath, 'group-policies'); };
    obj.gpResultFile = function (key) { return require('path').join(obj.gpResultsDir(), String(key).replace(/[^A-Za-z0-9._-]/g, '_') + '.json'); };
    obj.gpLoadResults = function () {
        obj.gpResults = {};
        try {
            var dir = obj.gpResultsDir();
            if (fs.existsSync(dir)) {
                fs.readdirSync(dir).forEach(function (f) {
                    if (!/\.json$/.test(f)) { return; }
                    try {
                        var d = JSON.parse(fs.readFileSync(require('path').join(dir, f), 'utf8'));
                        if (d && typeof d === 'object' && !Array.isArray(d)) { obj.gpResults[f.replace(/\.json$/, '')] = d; }
                    } catch (e) { }
                });
            }
            // the older shared file is read once, when the per-device files do not exist yet; it is never written again
            if (Object.keys(obj.gpResults).length === 0 && fs.existsSync(obj.gpResultsPath)) {
                var old = JSON.parse(fs.readFileSync(obj.gpResultsPath, 'utf8'));
                if (old && typeof old === 'object' && !Array.isArray(old)) { obj.gpResults = old; }
            }
        } catch (e) { obj.gpResults = {}; }
    };
    /** @brief Write ONE device's record to its own file. key is the safe node directory name. */
    obj.gpSaveResult = function (key) {
        try {
            if (!fs.existsSync(obj.gpResultsDir())) { fs.mkdirSync(obj.gpResultsDir(), { recursive: true }); }
            if (obj.gpResults[key] != null) { fs.writeFileSync(obj.gpResultFile(key), JSON.stringify(obj.gpResults[key])); }
        } catch (e) { }
    };
    /** @brief Save the records that changed. With a key only that device's file is written; without one, every record
     *  is written (used at startup after a migration). */
    obj.gpSaveResults = function (key) {
        if (key != null) { obj.gpSaveResult(key); return; }
        Object.keys(obj.gpResults || {}).forEach(function (k) { obj.gpSaveResult(k); });
    };

    /**
     * @brief The watchdog of one run, by kind. Measured: the listing is ~1.4 s and the ADMX search ~3 s, but
     * `gpresult` took 45 s warm and 67 s cold, and `gpupdate /force` took 75 s - on a slow domain link both can
     * take minutes, so the two slow kinds get ten minutes. A watchdog that fires early throws away an answer the
     * device already paid for.
     * @param {string} kind - 'list' | 'admx' | 'gpo' | 'apply' | 'update'.
     * @returns {number} milliseconds.
     */
    obj.gpTimeoutMs = function (kind) {
        return ((kind === 'gpo') || (kind === 'update') || (kind === 'allpolicies') || (kind === 'secedit') || (kind === 'secwrite')) ? obj.GP_SLOW_TIMEOUT_MS : (kind === 'category' ? 90 * 1000 : obj.GP_TIMEOUT_MS);
    };

    /**
     * @brief Send a policy script to one online, idle WINDOWS node. Group policy is a Windows facility, so unlike
     * most engines there is no Linux variant - a Linux device is refused with the reason and its branch says so.
     * @param {string} nodeid - The node id.
     * @param {string} script - The generated PowerShell source.
     * @param {string} kind - 'list' | 'admx' | 'gpo' | 'apply' | 'update'.
     * @returns {object} { started, sid } | { busy: true } | { error }.
     */
    obj.gpDispatch = function (nodeid, script, kind) {
        try {
            var ws = obj.meshServer.webserver;
            if (!obj.routeHookInstalled) { try { obj.installRouteHook(); } catch (e) { } }
            var agent = (ws != null && ws.wsagents != null) ? ws.wsagents[nodeid] : null;
            if ((agent == null) || (typeof agent.send !== 'function')) { return { error: 'offline' }; }
            if ((obj.gpPending[nodeid] != null) || (obj.shPending != null && obj.shPending[nodeid] != null) ||
                (obj.svcPending != null && obj.svcPending[nodeid] != null) ||
                (obj.staPending != null && obj.staPending[nodeid] != null) ||
                (obj.tskPending != null && obj.tskPending[nodeid] != null) || (obj.netPending != null && obj.netPending[nodeid] != null) ||
                (obj.luPending != null && obj.luPending[nodeid] != null) || (obj.syPending != null && obj.syPending[nodeid] != null) ||
                (obj.licPending != null && obj.licPending[nodeid] != null) || (obj.rbPending != null && obj.rbPending[nodeid] != null) ||
                (obj.wuPending != null && obj.wuPending[nodeid] != null) || (obj.devPending != null && obj.devPending[nodeid] != null) ||
                (obj.wgPending != null && obj.wgPending[nodeid] != null) || (obj.osPending != null && obj.osPending[nodeid] != null) ||
                (obj.swPending != null && obj.swPending[nodeid] != null) ||
                (obj.srPending != null && obj.srPending[nodeid] != null || (obj.prPending != null && obj.prPending[nodeid] != null))) { return { busy: true }; }
            var sid = obj.GP_SESSION_PREFIX + obj.safeNodeDir(nodeid);
            var entry = { nodeid: nodeid, sid: sid, since: Date.now(), kind: kind, platform: 'windows' };
            entry.timer = setTimeout(function () { obj.gpTimeout(entry); }, obj.gpTimeoutMs(kind));
            obj.gpPending[nodeid] = entry;
            var cmd = { action: 'runcommands', type: 1, cmds: obj.wgTransport(script, obj.lowPriorityKind(kind)), runAsUser: 0, reply: true, sessionid: sid, responseid: sid };
            try { agent.send(JSON.stringify(cmd)); }
            catch (ex) { clearTimeout(entry.timer); delete obj.gpPending[nodeid]; return { error: 'send-failed: ' + ex.message }; }
            return { started: true, sid: sid };
        } catch (e) { return { error: e.message }; }
    };

    /** @brief True when a node currently has a policy run in flight. */
    obj.gpIsBusy = function (nodeid) { return (nodeid != null) && (obj.gpPending != null) && (obj.gpPending[nodeid] != null); };

    /** @brief The platform a policy run may target: Windows only - Linux has no group policy. */
    obj.gpPlatformOf = function (node) {
        var p = '';
        try { p = obj.osPlatformOf(node); } catch (e) { p = ''; }
        return (p === 'windows') ? 'windows' : '';
    };

    /**
     * @brief Shape one device answer into the stored record, field by field and length-capped. Which fields are
     * filled depends on the kind of run: a listing refreshes the values, an ADMX search only its hits, an RSOP run
     * only the GPO list, an update only its outcome, an apply only its results - so the other parts of the record
     * survive (the caller copies them over, exactly like every other engine of this plugin).
     * @param {object|null} data - The decoded answer, or null when it did not parse.
     * @param {object} entry - The pending-session entry (carries the kind).
     * @returns {object} The record to store.
     */
    obj.gpShape = function (data, entry) {
        var kind = String((entry && entry.kind) || 'list');
        var s = function (v, max) { return (typeof v === 'string') ? v.substring(0, max) : (v == null ? '' : String(v).substring(0, max)); };
        var i = function (v) { var n = parseInt(v, 10); return isNaN(n) ? 0 : n; };
        var b = function (v) { return (v === true) || (v === 'true'); };
        var rec = { time: new Date().toISOString(), kind: kind, platform: 'windows' };
        if (data == null) {
            rec.error = 'unparsable';
            // no answer to read: the fields this run did not produce stay undefined, so the carry-over below keeps
            // the last stored values instead of replacing them with empty lists
            return rec;
        }
        rec.admin = b(data.admin);
        rec.runAs = s(data.runAs, 200);
        if (kind === 'list') {
            rec.values = Array.isArray(data.values) ? data.values.slice(0, obj.GP_MAX_VALUES).map(function (v) {
                return {
                    hive: s(v && v.hive, 8), path: s(v && v.path, 400), name: s(v && v.name, 200),
                    kind: s(v && v.kind, 20), value: s(v && v.value, 320),
                    policy: s(v && v.policy, 200), admx: s(v && v.admx, 120), pclass: s(v && v.pclass, 20)
                };
            }) : [];
            rec.total = i(data.total); rec.machine = i(data.machine); rec.user = i(data.user);
            rec.admxFiles = i(data.admxFiles); rec.admxPolicies = i(data.admxPolicies);
            rec.admxError = s(data.admxError, 300);
            var lp = (data.localPol && typeof data.localPol === 'object') ? data.localPol : {};
            rec.localPol = {};
            ['machine', 'user'].forEach(function (side) {
                var e = lp[side] || {};
                rec.localPol[side] = { exists: b(e.exists), size: i(e.size), time: s(e.time, 40) };
            });
            rec.localPol.gptini = s((lp.gptini && lp.gptini.text) || '', 300);
            var dm = (data.domain && typeof data.domain === 'object') ? data.domain : {};
            rec.domain = { joined: b(dm.joined), name: s(dm.name, 200), workgroup: s(dm.workgroup, 200) };
            rec.lastApply = Array.isArray(data.lastApply) ? data.lastApply.slice(0, 8).map(function (e) {
                return { time: s(e && e.time, 40), id: i(e && e.id), level: i(e && e.level) };
            }) : [];
            var el = (data.eventLog && typeof data.eventLog === 'object') ? data.eventLog : {};
            rec.eventLog = { enabled: b(el.enabled), records: i(el.records) };
            rec.eventError = s(data.eventError, 300);
            rec.listTime = rec.time;
        }
        if (kind === 'admx') {
            rec.admxQuery = s(data.query, 120);
            rec.admxLang = s(data.lang, 60);
            rec.admxMatched = i(data.matched);
            rec.admxFiles = i(data.files);
            rec.admxPolicies = i(data.policies);
            rec.admxTime = rec.time;
            rec.admxNames = Array.isArray(data.names) ? data.names.slice(0, obj.GP_MAX_ADMX_NAMES).map(function (x) { return s(x, 120); }) : [];
            // what this run ASKED for, kept beside the hits: a category browse and an availability check write the
            // same `admxHits` field, and without this the pane could not tell which one it is looking at
            rec.admxAskedCategories = Array.isArray(data.askedCategories) ? data.askedCategories.slice(0, obj.GP_MAX_ADMX_CATEGORIES).map(function (x) { return s(x, 120); }) : [];
            rec.admxCensus = (data.census === true);
            rec.admxCategories = Array.isArray(data.categories) ? data.categories.slice(0, obj.GP_MAX_ADMX_CATEGORIES).map(function (c) {
                return { name: s(c && c.name, 120), policies: i(c && c.policies) };
            }) : [];
            // a batch answers up to GP_MAX_ADMX_NAMES hits, a free-text search up to GP_MAX_ADMX_HITS - the store
            // keeps the larger bound so a batch is not truncated on the way in
            rec.admxHits = Array.isArray(data.hits) ? data.hits.slice(0, obj.GP_MAX_ADMX_NAMES).map(function (h) {
                return {
                    name: s(h && h.name, 200), display: s(h && h.display, 400), admx: s(h && h.admx, 120),
                    pclass: s(h && h.pclass, 20), key: s(h && h.key, 400),
                    valueNames: Array.isArray(h && h.valueNames) ? h.valueNames.slice(0, 12).map(function (x) { return s(x, 200); }) : [],
                    listOn: s(h && h.listOn, 20), listOff: s(h && h.listOff, 20),
                    options: Array.isArray(h && h.options) ? h.options.slice(0, 12).map(function (o) {
                        return {
                            id: s(o && o.id, 120), kind: s(o && o.kind, 20), valueName: s(o && o.valueName, 200),
                            implied: b(o && o.implied),
                            values: Array.isArray(o && o.values) ? o.values.slice(0, 12).map(function (v) {
                                return { label: s(v && v.label, 200), value: s(v && v.value, 40) };
                            }) : []
                        };
                    }) : []
                };
            }) : [];
        }
        if (kind === 'secedit') {
            // the security settings read (v7.3.13): sections of text, capped per section and per value, never a file
            rec.sections = {};
            var secData = (data && data.sections && typeof data.sections === 'object') ? data.sections : {};
            Object.keys(secData).slice(0, 4).forEach(function (sec) {
                var entries = secData[sec] || {};
                var out = {};
                Object.keys(entries).slice(0, 200).forEach(function (k) {
                    // v8.0.0, issue #28: a secedit key is a device VALUE that becomes a storage KEY - prototype
                    // traps are dropped (the gate already removed them inside the answer; this is the shaper's own line)
                    var sk = obj.wgSafeKey ? obj.wgSafeKey(k) : String(k);
                    if (sk == null) { return; }
                    out[s(sk, 120)] = s(entries[k], 300);
                });
                var secKey = obj.wgSafeKey ? obj.wgSafeKey(sec) : s(sec, 60);
                if (secKey != null) { rec.sections[s(secKey, 60)] = out; }
            });
            rec.secTotal = Math.max(0, parseInt(data.total, 10) || 0);
            rec.secTime = s(data.time, 40);
            rec.secExit = (typeof data.exit === 'number') ? data.exit : -1;
            rec.secAdmin = b(data.admin);
            rec.secRunAs = s(data.runAs, 200);
            rec.secError = s(data.error, 300);
        }
        if (kind === 'secwrite') {
            rec.secWriteSection = s(data.section, 60);
            rec.secWriteKey = s(data.key, 80);
            rec.secWriteBefore = s(data.before, 300);
            rec.secWriteAfter = s(data.after, 300);
            rec.secWriteExit = (typeof data.exit === 'number') ? data.exit : -1;
            rec.secWriteAdmin = b(data.admin);
            rec.secWriteError = s(data.error, 400);
            rec.secWriteTime = new Date().toISOString();
        }
        if (kind === 'audit') {
            // v8.2.0 (issue #32): the Advanced Audit Policy - one entry per category with its subcategories. The
            // names and settings are DEVICE text (localized), capped like every other device answer.
            rec.audit = Array.isArray(data.categories) ? data.categories.slice(0, 12).map(function (c) {
                return {
                    name: s(c && c.name, 120), setting: s(c && c.setting, 120),
                    sub: Array.isArray(c && c.sub) ? c.sub.slice(0, 20).map(function (sc) {
                        return { name: s(sc && sc.name, 120), setting: s(sc && sc.setting, 120) };
                    }) : []
                };
            }) : [];
            rec.auditTime = rec.time;
            rec.auditpol = s(data.auditpol, 80);
        }
        if (kind === 'gpo') {
            rec.gpos = Array.isArray(data.gpos) ? data.gpos.filter(function (g) { return g && String(g.name || '').trim() !== ''; }).slice(0, obj.GP_MAX_GPOS).map(function (g) {
                return {
                    name: s(g && g.name, 300), path: s(g && g.path, 300), enabled: s(g && g.enabled, 10),
                    isValid: s(g && g.isValid, 10), filterAllowed: s(g && g.filterAllowed, 10),
                    accessDenied: s(g && g.accessDenied, 10), somPath: s(g && g.somPath, 300),
                    appliedOrder: s(g && g.appliedOrder, 10), linkEnabled: s(g && g.linkEnabled, 10),
                    noOverride: s(g && g.noOverride, 10)
                };
            }) : [];
            rec.cses = Array.isArray(data.cses) ? data.cses.slice(0, obj.GP_MAX_GPOS).map(function (c) {
                return { id: s(c && c.id, 80), name: s(c && c.name, 200), begin: s(c && c.begin, 40), end: s(c && c.end, 40), error: s(c && c.error, 200) };
            }) : [];
            rec.gpoReadTime = s(data.readTime, 40);
            rec.gpoScope = s(data.scope, 10);
            rec.gpoSlowLink = b(data.slowLink);
            rec.gpoDomain = s(data.domain, 200);
            rec.gpoExit = i(data.exit);
            rec.gpoMs = i(data.ms);
            rec.gpoOutput = s(data.output, 400);
            rec.gpoError = s(data.error, 400);
            rec.gpoTime = rec.time;
        }
        if (kind === 'update') {
            rec.updateExit = i(data.exit);
            rec.updateOutput = s(data.output, 400);
            rec.updateMs = i(data.ms);
            rec.rebootPending = b(data.rebootPending);
            rec.updateTime = rec.time;
        }
        rec.results = Array.isArray(data.results) ? data.results.slice(0, obj.GP_MAX_OPS).map(function (r) {
            return { op: s(r && r.op, 20), target: s(r && r.target, 500), ok: b(r && r.ok), error: s(r && r.error, 400), note: s(r && r.note, 600) };
        }) : [];
        if (data.error) { rec.error = s(data.error, 400); }
        return rec;
    };

    /** @brief Answer of a policy session (consumed by lib/collector.js). */
    obj.gpHandleResponse = function (nodeid, command) {
        var entry = obj.gpPending[nodeid];
        if (entry == null) { return; }
        if (entry.timer) { clearTimeout(entry.timer); }
        delete obj.gpPending[nodeid];
        var text = (typeof command.result === 'string') ? command.result : JSON.stringify(command.result || '');
        var data = obj.wgPayloadFromTextB64(text, obj.GP_MARKER, nodeid);
        if ((data == null) && (typeof entry.cbuf === 'string')) { data = obj.wgPayloadFromTextB64(entry.cbuf, obj.GP_MARKER, nodeid); }
        // v7.3.43: a full read of every policy is ONE definition run whose answer travels as a FILE pulled in chunks;
        // nothing of its answer is kept in the shared record - only a summary - so the record does not grow with the fleet.
        var allPend = obj.peReadPending && obj.peReadPending[nodeid];
        if (entry.kind === 'allpolicies') {
            // v7.3.43: the run answers with a FILE MANIFEST (path, size, SHA-256) - the transport pulls the file in
            // sequential chunk runs and hands the COMPLETE answer over; a damaged pull never reaches the storing
            if (data && data.wgAnswerFile) {
                // the chain watchdog scales with the pull: a 100 MB answer is ~1600 chunk runs, and the 15-minute
                // default would release the device mid-pull
                if (allPend && allPend.chainTimer) { clearTimeout(allPend.chainTimer); }
                var pullChunks = Math.ceil((Number(data.size) || 0) / obj.wgFileChunkBytes);
                if (allPend) {
                    allPend.chainTimer = setTimeout(function () {
                        if (obj.peReadPending && obj.peReadPending[nodeid] === allPend) {
                            delete obj.peReadPending[nodeid];
                            if (obj.wgFilePull) { delete obj.wgFilePull[nodeid]; }
                            if (typeof allPend.finish === 'function') { allPend.finish('the answer pull did not finish in time - the device was released'); }
                        }
                    }, Math.max(15 * 60 * 1000, pullChunks * 45 * 1000));
                }
                obj.wgFilePullBegin(nodeid, {
                    marker: obj.GP_MARKER, file: String(data.wgAnswerFile), size: Number(data.size) || 0,
                    sha256: String(data.sha256 || ''), dispatch: obj.gpDispatch,
                    onDone: function (data2) {
                        var allStored = (data2 == null) ? null : obj.peStoreAllPolicies(nodeid, data2, new Date().toISOString());
                        if (allStored == null) { obj.peSummaryForAll(nodeid, { lang: '' }, { policies: 0, categories: 0, truncated: false }); }
                        else { obj.peSummaryForAll(nodeid, data2, allStored); }
                        var allLine = allStored ? (allStored.policies + ' policy(ies) in ' + allStored.categories + ' categories' + (allStored.truncated ? ', CUT at the bound' : '')) : 'the answer could not be parsed';
                        obj.gpLog(nodeid + ' - all policies read: ' + allLine);
                        var pend = obj.peReadPending && obj.peReadPending[nodeid];
                        if (obj.peReadPending) { delete obj.peReadPending[nodeid]; }
                        if (pend && typeof pend.finish === 'function') { pend.finish(allStored ? ('read ' + allStored.policies + ' policies in ' + allStored.categories + ' categories') : 'the answer could not be parsed'); }
                    },
                    onFail: function (why) {
                        obj.gpLog(nodeid + ' - all policies read FAILED: ' + why);
                        var pend = obj.peReadPending && obj.peReadPending[nodeid];
                        if (obj.peReadPending) { delete obj.peReadPending[nodeid]; }
                        if (pend && typeof pend.finish === 'function') { pend.finish('the answer pull failed: ' + why); }
                    }
                });
                return;
            }
            // the inline answer (an older device script): stored as before
            var allStored = (data == null) ? null : obj.peStoreAllPolicies(nodeid, data, new Date().toISOString());
            if (allStored == null) { obj.peSummaryForAll(nodeid, { lang: '' }, { policies: 0, categories: 0, truncated: false }); }
            else { obj.peSummaryForAll(nodeid, data, allStored); }
            var allLine = allStored ? (allStored.policies + ' policy(ies) in ' + allStored.categories + ' categories' + (allStored.truncated ? ', CUT at the bound' : '')) : ('no answer (' + (text.indexOf(obj.GP_MARKER) >= 0 ? 'unparsable' : 'no marker') + ')');
            obj.gpLog(nodeid + ' - all policies read: ' + allLine);
            // the read-all run of this device is finished: its finish note releases the device for the next read
            var pend = obj.peReadPending && obj.peReadPending[nodeid];
            if (obj.peReadPending) { delete obj.peReadPending[nodeid]; }
            if (pend && typeof pend.finish === 'function') { pend.finish(allStored ? ('read ' + allStored.policies + ' policies in ' + allStored.categories + ' categories') : ('no answer (' + (text.indexOf(obj.GP_MARKER) >= 0 ? 'unparsable' : 'no marker') + ')')); }
            return;
        }
        if (entry.kind === 'chunk') {
            // v7.3.43: a chunk reply of a file answer pull - the transport stores it and asks for the next one
            obj.wgFilePullData(nodeid, text);
            return;
        }
        if (entry.kind === 'copy') {
            // v7.3.47: one run of a policy copy answered - the next run of that target follows, or the copy is complete
            obj.peCopyNext(nodeid);
            return;
        }
        // v7.3.50: EVERY read answer travels as a FILE MANIFEST (path, size, SHA-256) now - the values answer of a
        // managed device is several hundred KB and ONE message that size never arrived intact (measured in the
        // field: the device wrote 216 values, the server stored none of them). The transport pulls the file in
        // sequential chunk runs, verifies the SHA-256 and hands the COMPLETE answer over; the store below keeps
        // working unchanged for a device that still runs an older script and answers inline.
        if (data && data.wgAnswerFile) {
            obj.wgFilePullBegin(nodeid, {
                marker: obj.GP_MARKER, file: String(data.wgAnswerFile), size: Number(data.size) || 0,
                sha256: String(data.sha256 || ''), dispatch: obj.gpDispatch,
                onDone: function (data2) { obj.gpStoreAnswer(nodeid, data2, entry, ''); },
                onFail: function (why) {
                    obj.gpLog(nodeid + ' - ' + (entry.kind || 'list') + ' answer pull FAILED: ' + why);
                    // a values run of a read-all must not hang until the chain watchdog: release it with the reason
                    var fp = obj.peReadPending && obj.peReadPending[nodeid];
                    if (fp && fp.stage === 'values') {
                        if (fp.chainTimer) { clearTimeout(fp.chainTimer); }
                        delete obj.peReadPending[nodeid];
                        if (typeof fp.finish === 'function') { fp.finish('the values answer pull failed: ' + why); }
                    }
                    obj.gpStoreAnswer(nodeid, null, entry, 'the answer pull failed: ' + why);
                }
            });
            return;
        }
        obj.gpStoreAnswer(nodeid, data, entry, (text.indexOf(obj.GP_MARKER) >= 0) ? 'unparsable' : 'no-marker');
    };

    /**
     * @brief Store one COMPLETE policy answer: shape it, carry the fields of the other runs over, keep the category
     * browses in the device's own tree, log and raise the event. Moved out of gpHandleResponse in v7.3.50 so the
     * file answer pull (whose onDone arrives long after the manifest) uses exactly the path the inline answer uses.
     * @param {string} nodeid - device the answer came from.
     * @param {object|null} data - the decoded answer, or null when it never arrived.
     * @param {object} entry - the pending-session entry (carries the kind).
     * @param {string} noAnswerWhy - the reason to store when data is null.
     */
    obj.gpStoreAnswer = function (nodeid, data, entry, noAnswerWhy) {
        var rec = obj.gpShape((data == null) ? null : data, entry);
        if (data == null) { rec.error = noAnswerWhy || 'unparsable'; }
        var key = obj.safeNodeDir(nodeid);
        var prev = obj.gpResults[key];
        // only the part of the record this run produced is new; everything else is carried over, so reading a
        // GPO list never wipes the policy values and an apply never wipes either. A FAILED read also carries the
        // list fields over (v7.3.50): a listing that never arrived must not erase the values of the last good one.
        if (prev && ((entry.kind !== 'list') || (data == null))) {
            ['values', 'total', 'machine', 'user', 'admxFiles', 'admxPolicies', 'admxError', 'localPol', 'domain',
                'lastApply', 'eventLog', 'eventError', 'listTime', 'sections', 'secTotal', 'secTime', 'secExit', 'secAdmin', 'secRunAs', 'secError', 'secWriteSection', 'secWriteKey', 'secWriteBefore', 'secWriteAfter', 'secWriteExit', 'secWriteAdmin', 'secWriteError', 'secWriteTime'].forEach(function (f) {
                    if (rec[f] === undefined) { rec[f] = prev[f]; }
                });
        }
        if (prev) {
            if (entry.kind !== 'admx') { ['admxQuery', 'admxLang', 'admxMatched', 'admxTime', 'admxHits', 'admxNames', 'admxAskedCategories', 'admxCensus', 'admxCategories'].forEach(function (f) { if (rec[f] === undefined) { rec[f] = prev[f]; } }); }
            if (entry.kind !== 'gpo') { ['gpos', 'cses', 'gpoReadTime', 'gpoScope', 'gpoSlowLink', 'gpoDomain', 'gpoExit', 'gpoMs', 'gpoOutput', 'gpoError', 'gpoTime'].forEach(function (f) { if (rec[f] === undefined) { rec[f] = prev[f]; } }); }
            if (entry.kind !== 'audit') { ['audit', 'auditTime', 'auditpol'].forEach(function (f) { if (rec[f] === undefined) { rec[f] = prev[f]; } }); }
            if (entry.kind !== 'update') { ['updateExit', 'updateOutput', 'updateMs', 'rebootPending', 'updateTime'].forEach(function (f) { if (rec[f] === undefined) { rec[f] = prev[f]; } }); }
            if ((entry.kind !== 'apply') && Array.isArray(prev.results) && (rec.results || []).length === 0) { rec.results = prev.results; }
            if (rec.admin === undefined) { rec.admin = prev.admin; rec.runAs = prev.runAs; }
        }
        // v7.2.0: a category browse keeps its policies in the device's own tree file, one category at a time, with the
        // time it was read. The shared record then keeps only the category list, so the store does not grow with the fleet.
        if (entry.kind === 'admx' && Array.isArray(rec.admxAskedCategories) && rec.admxAskedCategories.length > 0 && obj.peStoreCategory) {
            var peTime = rec.admxTime || rec.time;
            // a browse asks ONE category (pv_browse), so every hit of this run belongs to that category
            if (rec.admxAskedCategories.length === 1) { obj.peStoreCategoryCatalogue(nodeid, rec.admxAskedCategories[0], rec.admxHits || [], peTime); }
            rec.admxHits = [];
            rec.admxStoredTo = 'policytree';
        }
        obj.gpResults[key] = rec;
        obj.gpSaveResults(key);
        // v7.3.42: the values run of a read-all stores its answer ABOVE (before, the stage check ran first and
        // DISCARDED the values - the editor showed stale values after every read); the definitions follow on the same
        // hold. v7.3.50: the pending is re-read HERE, because in the file-transport path this runs long after the
        // manifest answered - the closure of gpHandleResponse no longer holds it.
        var allPend = obj.peReadPending && obj.peReadPending[nodeid];
        if (allPend && allPend.stage === 'values') { return obj.peReadStartCensus(nodeid); }
        if (entry.kind === 'apply' && obj.gpoAfterApply) { obj.gpoAfterApply(nodeid, rec); }
        var okCount = (rec.results || []).filter(function (x) { return x.ok; }).length;
        // the log names the run kind, the counts and the actor - never a registry value, because a policy value
        // can be a path, an account name or a server address
        obj.gpLog(nodeid + ' - ' + (entry.kind || 'list') + ': ' +
            ((entry.kind === 'list') ? ((rec.values || []).length + ' of ' + (rec.total || 0) + ' policy value(s), ' + (rec.admxPolicies || 0) + ' definition(s) indexed')
                : ((entry.kind === 'admx') ? ((rec.admxHits || []).length + ' of ' + (rec.admxMatched || 0) + ' definition(s) matched')
                    : ((entry.kind === 'gpo') ? ((rec.gpos || []).length + ' group policy object(s), exit ' + rec.gpoExit)
                        : ((entry.kind === 'update') ? ('gpupdate exit ' + rec.updateExit + ' in ' + rec.updateMs + ' ms' + (rec.rebootPending ? ', a reboot is pending' : ''))
                            : (okCount + '/' + (rec.results || []).length + ' operation(s) ok'))))) +
            (rec.error ? (' error=' + rec.error) : ''));
        obj.wgRaiseNodeEvent(nodeid, 'Group policy: ' + (entry.kind === 'list'
            ? ((rec.values || []).length + ' policy value(s) listed.')
            : (entry.kind === 'update'
                ? ('gpupdate finished with exit code ' + rec.updateExit + '.')
                : (okCount + ' of ' + (rec.results || []).length + ' operation(s) succeeded.'))));
    };

    /** @brief Watchdog for a policy session that never answered. */
    obj.gpTimeout = function (entry) {
        if ((entry == null) || (obj.gpPending[entry.nodeid] !== entry)) { return; }
        delete obj.gpPending[entry.nodeid];
        // v7.3.43: a timed-out CHUNK run of a file answer pull re-requests the same chunk (bounded by the transport)
        if (entry.kind === 'chunk' && obj.wgFilePull && obj.wgFilePull[entry.nodeid]) {
            obj.wgFilePullRetry(entry.nodeid, 'a chunk run did not answer in time');
            return;
        }
        // v7.3.47: a timed-out COPY run fails the copy for that target - the remaining runs are abandoned
        if (entry.kind === 'copy' && obj.peCopy && obj.peCopy[entry.nodeid]) {
            var cpNote = 'copy run ' + (obj.peCopy[entry.nodeid].idx + 1) + ' of ' + obj.peCopy[entry.nodeid].runs.length + ' did not answer in time';
            delete obj.peCopy[entry.nodeid];
            obj.gpLog(entry.nodeid + ' - policy copy FAILED: ' + cpNote);
            return;
        }
        var key = obj.safeNodeDir(entry.nodeid);
        var prev = obj.gpResults[key] || {};
        // a timeout must not erase what an earlier run measured - it only adds its own verdict
        var rec = Object.assign({}, prev, {
            time: new Date().toISOString(), kind: String(entry.kind || ''), platform: 'windows',
            error: 'timeout'
        });
        obj.gpResults[key] = rec;
        obj.gpSaveResults(key);
        // a timed-out apply never reaches gpHandleResponse: drop its pending verdict so it cannot pile up
        if (obj.policyEnforcePending) { delete obj.policyEnforcePending[entry.nodeid]; }
        // v8.6.1: a timed-out apply also drops its remaining chunk chain (gpoeditor.js) - a chain whose run
        // timed out must never dispatch its next run against a device that never answered
        if (obj.pbChunks) { delete obj.pbChunks[entry.nodeid]; }
        // a timed-out read releases the device with the reason, so the status line can say it
        var tPend = obj.peReadPending && obj.peReadPending[entry.nodeid];
        if (obj.peReadPending) { delete obj.peReadPending[entry.nodeid]; }
        if (tPend && typeof tPend.finish === 'function') { tPend.finish('timeout - the device did not answer in time'); }
        obj.gpLog(entry.nodeid + ' - no answer within the timeout of a ' + (entry.kind || 'list') + ' run');
    };

    // ---- handlers ----

    /** @brief POST gp_status: every Windows device with the counts of its stored policy state. */
    obj.gpStatusHandler = function (req, res, user) {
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
                            if (!obj.gpPlatformOf(nd)) { continue; }
                            var e = obj.gpResults[obj.safeNodeDir(nd._id)];
                            var resolved = 0, untyped = 0;
                            if (e && Array.isArray(e.values)) {
                                for (var k = 0; k < e.values.length; k++) {
                                    if (String(e.values[k].policy || '') !== '') { resolved++; }
                                    if (String(e.values[k].kind || '') === 'Unknown') { untyped++; }
                                }
                            }
                            devices.push({
                                id: nd._id, host: obj.getHostName(nd), given: (typeof nd.name === 'string') ? nd.name.trim() : '',
                                group: meshNames[nd.meshid] || nd.meshid || '', os: String(nd.osdesc || '').substring(0, 120), platform: 'windows',
                                online: (ws != null && ws.wsagents != null && ws.wsagents[nd._id] != null),
                                last: e ? {
                                    time: e.time, listTime: e.listTime || e.time,
                                    values: (e.values || []).length, total: e.total || 0, machine: e.machine || 0, user: e.user || 0,
                                    resolved: resolved, unknownKind: untyped,
                                    admxPolicies: e.admxPolicies || 0, admxFiles: e.admxFiles || 0,
                                    localPol: !!((e.localPol && e.localPol.machine && e.localPol.machine.exists) || (e.localPol && e.localPol.user && e.localPol.user.exists)),
                                    domain: !!(e.domain && e.domain.joined), domainName: (e.domain && e.domain.name) || '',
                                    admin: (e.admin === true), runAs: e.runAs || '',
                                    gpoTime: e.gpoTime || '', gpos: (e.gpos || []).length, gpoError: e.gpoError || '',
                                    updateTime: e.updateTime || '', updateExit: (e.updateExit === undefined) ? '' : e.updateExit,
                                    ops: (e.results || []).length, error: e.error || ''
                                } : null,
                                pending: obj.gpPending[nd._id] ? { since: obj.gpPending[nd._id].since, kind: obj.gpPending[nd._id].kind || '' } : null
                            });
                        }
                    }
                    send({ devices: devices, running: Object.keys(obj.gpPending || {}).length > 0 });
                });
            });
        } catch (e) { send({ error: e.message }); }
    };

    /** @brief POST gp_get: the STORED policy state of one device - no device traffic. */
    obj.gpGetHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var nodeid = String((req.body || {}).nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var e = obj.gpResults[obj.safeNodeDir(nodeid)] || null;
        var p = obj.gpPending[nodeid];
        send({ nodeId: nodeid, data: e, pending: p ? { since: p.since, kind: p.kind || '' } : null });
    };

    /** @brief POST gp_list: dispatch the FAST read-only listing (registry + ADMX index, ~1.4 s measured). */
    /**
     * @brief POST gp_secedit: the security-settings read of ONE device (v7.3.13). Answers at once and the stored
     * result arrives on the route hook. Read-only, its own run kind and watchdog, and refused on Linux.
     */
    obj.gpSecHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            if (!obj.gpPlatformOf(docs[0])) { return send({ error: 'Security settings are a Windows facility.' }); }
            var r = obj.gpDispatch(nodeid, obj.gpBuildSecurityScript(), 'secedit');
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: obj.busyMessage(nodeid) }); }
            obj.gpLog(nodeid + ' - security settings read dispatched by ' + ((user && user.name) || '?'));
            send({ started: true, slow: true });
        });
    };

    /**
     * @brief POST gp_audit (v8.2.0, issue #32): the Advanced Audit Policy read of ONE device (auditpol). Read-only,
     * fast (~100 ms measured on a real machine), its own run kind ('audit'), refused on Linux.
     */
    obj.gpAuditHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            if (!obj.gpPlatformOf(docs[0])) { return send({ error: 'The audit policy is a Windows facility.' }); }
            var r = obj.gpDispatch(nodeid, obj.gpBuildAuditScript(), 'audit');
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: obj.busyMessage(nodeid) }); }
            obj.gpLog(nodeid + ' - audit policy read dispatched by ' + ((user && user.name) || '?'));
            send({ started: true });
        });
    };

    /**
     * @brief POST gp_sec_set (v7.3.14): write ONE security setting on ONE device. The device name is typed (as for every
     * write of this plugin), the setting is validated by sanitizeSecOp (which refuses the change that would lock the
     * agent out), and the device runs the write itself. Its answer names the value before and after.
     */
    obj.gpSecSetHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var op = obj.sanitizeSecOp({ op: 'sec_set', section: body.section, key: body.key, value: body.value });
        if (op == null) { return send({ error: 'That security setting or value is not one this plugin writes. Only the password policy, the account lockout and the user rights in the list are offered.' }); }
        if (op.error) { return send({ error: op.error }); }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            if (!obj.gpPlatformOf(docs[0])) { return send({ error: 'Security settings are a Windows facility.' }); }
            var name = String((docs[0].rname || docs[0].name || nodeid.split('/').pop()));
            if (String(body.confirm || '').trim().toLowerCase() !== name.trim().toLowerCase()) {
                return send({ error: 'Type the device name (' + name + ') to confirm this change - it changes what the device enforces.' });
            }
            var r = obj.gpDispatch(nodeid, obj.gpBuildSecurityWriteScript(op), 'secwrite');
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: obj.busyMessage(nodeid) }); }
            obj.gpLog(nodeid + ' - security setting ' + op.key + ' written by ' + ((user && user.name) || '?'));
            send({ started: true, slow: true, section: op.section, key: op.key });
        });
    };

    obj.gpListHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            if (!obj.gpPlatformOf(docs[0])) { return send({ error: 'Group policy is a Windows facility - a Linux device has no registry policies and no gpupdate.' }); }
            var r = obj.gpDispatch(nodeid, obj.gpBuildListScript(), 'list');
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: obj.busyMessage(nodeid) }); }
            obj.gpLog(nodeid + ' - list dispatched by ' + ((user && user.name) || '?'));
            send({ started: true });
        });
    };

    /**
     * @brief POST gp_admx: search the policy definitions OF THAT DEVICE. The query travels base64 and is only ever
     * used as a -match operand, never as script text. Measured: 3562 definitions indexed and searched in ~3 s.
     */
    obj.gpAdmxHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var census = (String(body.census || '') === 'true' || body.census === true);
        var cats = obj.gpCleanAdmxCategories(body.categories);
        if (cats == null) {
            return send({ error: 'A category reference is an identifier of 1 to 120 characters (letters, digits, underscore, dot, hyphen), and at most ' + obj.GP_MAX_ADMX_CATEGORIES + ' of them per run. One unusable entry refuses the whole list, because a silently dropped category would answer "this build has no such policies".' });
        }
        var names = obj.gpCleanAdmxNames(body.names);
        if (names == null) {
            return send({ error: 'A policy name is an identifier of 1 to 120 characters (letters, digits, underscore, dot, hyphen), and at most ' + obj.GP_MAX_ADMX_NAMES + ' of them per run. One unusable name refuses the whole list, because a silently dropped name would answer "this device does not define that policy".' });
        }
        var q = obj.gpCleanQuery(body.query);
        if (q == null) {
            // a batch of names or a census needs no free-text query; a plain search does
            if ((names.length === 0) && (cats.length === 0) && !census) { return send({ error: 'The search text is unusable: 1 to 120 characters, no quoting characters.' }); }
            q = '';
        }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            if (!obj.gpPlatformOf(docs[0])) { return send({ error: 'Group policy is a Windows facility - a Linux device has no policy definitions to search.' }); }
            var r = obj.gpDispatch(nodeid, obj.gpBuildAdmxScript(q, names, census, cats), 'admx');
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: obj.busyMessage(nodeid) }); }
            // the query is a search term an admin typed - it is not secret, but it is also not the log's business
            obj.gpLog(nodeid + ' - policy definition search dispatched by ' + ((user && user.name) || '?') +
                (names.length ? (' for ' + names.length + ' named polic' + (names.length === 1 ? 'y' : 'ies')) : '') +
                (cats.length ? (' for ' + cats.length + ' categor' + (cats.length === 1 ? 'y' : 'ies')) : '') +
                (census ? ' with the category census' : ''));
            send({ started: true });
        });
    };

    /**
     * @brief POST gp_gpo: the SLOW read of which GPOs this device applies (gpresult /x, 45-84 s measured on a
     * domain member). Its own run kind with its own watchdog, and never part of a listing or a bulk run.
     */
    obj.gpGpoHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            if (!obj.gpPlatformOf(docs[0])) { return send({ error: 'Group policy is a Windows facility - a Linux device applies no group policy object.' }); }
            var r = obj.gpDispatch(nodeid, obj.gpBuildGpoScript(), 'gpo');
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: obj.busyMessage(nodeid) }); }
            obj.gpLog(nodeid + ' - rsop read dispatched by ' + ((user && user.name) || '?'));
            send({ started: true, slow: true });
        });
    };

    /** @brief POST gp_update: force this device to re-read its policy (gpupdate /force, 75 s measured). */
    obj.gpUpdateHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            if (!obj.gpPlatformOf(docs[0])) { return send({ error: 'Group policy is a Windows facility - there is no gpupdate on Linux.' }); }
            var r = obj.gpDispatch(nodeid, obj.gpBuildUpdateScript(), 'update');
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: obj.busyMessage(nodeid) }); }
            obj.gpLog(nodeid + ' - gpupdate dispatched by ' + ((user && user.name) || '?'));
            send({ started: true, slow: true });
        });
    };

    /**
     * @brief POST gp_apply: set or remove policy VALUES on ONE device. The typed device name is re-checked here, so
     * a bypassed browser prompt is still refused. What may be written is bounded twice - by the server-side
     * validation and again by the root check inside the device script.
     */
    obj.gpApplyHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var ops = obj.gpSanitizeOps(body.ops);
        if (ops == null) {
            var rawList = body.ops;
            if (typeof rawList === 'string') { try { rawList = JSON.parse(rawList); } catch (e) { rawList = null; } }
            var blockReason = obj.gpBlockReason(rawList);
            if (blockReason != null) { return send({ error: blockReason }); }
            return send({ error: 'The operation list is unusable - nothing was sent to the device. Only set and remove are allowed, only under the group-policy roots of HKLM or HKCU, and only a value is ever written, never a key.' });
        }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            var node = docs[0];
            if (!obj.gpPlatformOf(node)) { return send({ error: 'Group policy is a Windows facility - a Linux device has no registry policies.' }); }
            var want = String((typeof node.name === 'string' && node.name.trim() !== '') ? node.name.trim() : (node.rname || node.name || ''));
            var got = String(body.confirm || '').trim();
            if (got.toLowerCase() !== String(want).toLowerCase()) {
                return send({ error: 'Confirmation does not match the device name - nothing was sent to the device.' });
            }
            var r = obj.gpDispatch(nodeid, obj.gpBuildApplyScript(ops), 'apply');
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: obj.busyMessage(nodeid) }); }
            // the log names the operation, the value NAME and the actor - never the value itself, which can be a
            // path, a server address or an account name
            obj.gpLog(nodeid + ' - apply dispatched by ' + ((user && user.name) || '?') + ' (device name confirmed): ' +
                ops.map(function (o) { return o.op + ' ' + o.hive + '\\' + o.name; }).join(','));
            send({ started: true, ops: ops.length });
        });
    };

    /**
     * @brief The node ids of a bulk request, validated one by one. Deliberately NOT obj.parseMeshIds: that helper
     * parses MESH ids (a location), while a bulk policy run is addressed by device ids - the same convention the
     * asset push and the deploy routes use.
     * @param {*} v - The raw nodeIds field (a comma separated list).
     * @returns {Array<string>} The usable node ids, de-duplicated.
     */
    obj.gpBulkNodeIds = function (v) {
        var out = [];
        String(v == null ? '' : v).split(',').forEach(function (x) {
            var id = String(x || '').trim();
            if (!/^node\/[^:]{1,100}$/.test(id)) { return; }
            if (out.indexOf(id) < 0) { out.push(id); }
        });
        return out;
    };

    /**
     * @brief The shared body of the two bulk runs: validate the node ids, then dispatch ONE run per online,
     * supported and idle device. Offline, non-Windows and busy devices are reported in `skipped` with a reason and
     * are NEVER queued - a bulk run answers immediately and reports what it started (the lu_setpw pattern).
     * @param {Array<string>} nodeIds - Requested devices.
     * @param {function} build - Returns the script for one device.
     * @param {string} kind - Run kind for the session and the log.
     * @param {function} done - Called with { started, devices, skipped }.
     */
    obj.gpBulkRun = function (nodeIds, build, kind, done) {
        var ids = (nodeIds || []).slice(0, obj.GP_MAX_BULK + 1);
        if (ids.length < 1) { return done({ error: 'No usable device was selected.' }); }
        if (ids.length > obj.GP_MAX_BULK) { return done({ error: 'At most ' + obj.GP_MAX_BULK + ' devices per bulk run.' }); }
        obj.db.GetAllType('node', function (err, nodes) {
            var byId = {};
            if (!err && nodes) { for (var k = 0; k < nodes.length; k++) { if (nodes[k] && nodes[k]._id) { byId[nodes[k]._id] = nodes[k]; } } }
            var started = [], skipped = [];
            for (var j = 0; j < ids.length; j++) {
                var nd = byId[ids[j]];
                if ((nd == null) || (nd.deleted != null)) { skipped.push({ node: ids[j], reason: 'unknown device' }); continue; }
                if (!obj.gpPlatformOf(nd)) { skipped.push({ node: ids[j], reason: 'not a Windows device' }); continue; }
                var r = obj.gpDispatch(ids[j], build(nd), kind);
                if (r.error) { skipped.push({ node: ids[j], reason: (r.error === 'offline') ? 'offline' : r.error }); continue; }
                if (r.busy) { skipped.push({ node: ids[j], reason: 'busy with another task' }); continue; }
                started.push(ids[j]);
            }
            done({ started: started.length, devices: started, skipped: skipped });
        });
    };

    /**
     * @brief POST gp_bulk_apply: write ONE policy value definition to every selected device, one run each. The
     * issue asks for enforcement in bulk, and this is the shape that keeps it reviewable: a single definition, an
     * explicit acknowledgement of how many devices it touches, and one result per device.
     */
    obj.gpBulkApplyHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        if (String(body.riskAck || '') !== 'true') {
            return send({ error: 'A bulk write needs an explicit acknowledgement - it changes every selected device.' });
        }
        var op = obj.gpSanitizeOp({ op: 'set', hive: body.hive, path: body.path, name: body.name, type: body.type, value: body.value });
        if (op == null) {
            var blockReason = obj.gpBlockHit({ op: 'set', path: body.path, name: body.name, value: body.value });
            if (blockReason != null) { return send({ error: blockReason }); }
            return send({ error: 'This policy definition is unusable: hive HKLM or HKCU, a path under SOFTWARE\\Policies or SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies, a value name, a kind (dword, string, expandstring, multistring) and a value that fits it.' });
        }
        var nodeIds = obj.gpBulkNodeIds(body.nodeIds);
        obj.gpBulkRun(nodeIds, function () { return obj.gpBuildApplyScript([op]); }, 'apply', function (r) {
            if (r.error) { return send({ error: r.error }); }
            obj.gpLog('bulk apply dispatched by ' + ((user && user.name) || '?') + ': set ' + op.hive + '\\' + op.name +
                ' on ' + r.started + ' device(s), ' + (r.skipped || []).length + ' skipped');
            send({ started: r.started, devices: r.devices, skipped: r.skipped, background: true });
        });
    };

    /**
     * @brief POST gp_bulk_update: run `gpupdate /force` on every selected device, one run each. It writes no value
     * of its own - it makes the device re-read the policy it already has - so no typed confirmation is demanded,
     * but it is SLOW (75 s measured) and the answer says so.
     */
    obj.gpBulkUpdateHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeIds = obj.gpBulkNodeIds(body.nodeIds);
        obj.gpBulkRun(nodeIds, function () { return obj.gpBuildUpdateScript(); }, 'update', function (r) {
            if (r.error) { return send({ error: r.error }); }
            obj.gpLog('bulk gpupdate dispatched by ' + ((user && user.name) || '?') + ': ' + r.started +
                ' device(s), ' + (r.skipped || []).length + ' skipped');
            send({ started: r.started, devices: r.devices, skipped: r.skipped, background: true, slow: true });
        });
    };
};
