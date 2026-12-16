/**
 * @file lib/localusers.js
 * @brief Local user and profile management on managed devices (issue #11, v5.7.0): list, add, change,
 * enable/disable, rename and delete local users, highlight which of them are administrators, set one
 * administrator password across many devices at once, and permanently remove old user profiles from disk.
 *
 * This is the FIRST engine that mutates accounts and deletes data, so it is gated harder than the rest:
 *  - Listing is read-only and separate from applying; the panel always lists before it can change anything.
 *  - Every mutating run is per device and explicit. Profile deletion additionally needs the device name
 *    typed (same rule as PC reset / force restart) and only accepts SIDs that a previous list reported.
 *  - Nothing is ever scheduled and nothing runs automatically: there is no switch, no interval, no sweep.
 *    A run exists only because an administrator pressed a button for chosen devices (like Deploy).
 *  - A password is typed in the panel (twice, compared SERVER-side), is embedded base64 in the one-shot
 *    script, and is never written to a log, never stored and never returned in any answer. This engine
 *    deliberately writes NO transcript on the device (every other engine does): the transcript file would
 *    contain the script and therefore the password.
 *  - The device refuses, on its own, to disable/delete/rename the last enabled administrator and to touch
 *    the built-in administrator account (RID 500) in any way except setting its password - a fleet must not
 *    be able to lock itself out.
 *
 * Transport is the shared one: Windows runcommands type 1 via obj.wgTransport, Linux type 3 via
 * obj.osLinuxTransport, sessions `invscanner-lu-<node>` on the routeAgentCommand hook, marker @@INVLUSR@@.
 * A node with a user run in flight is skipped by every other pump and refuses every other dispatch.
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
    /** @brief marker of the one-line JSON answer of a local-users script. */
    obj.LU_MARKER = '@@INVLUSR@@';

    /** @brief session/responseid prefix of a local-users command. */
    obj.LU_SESSION_PREFIX = 'invscanner-lu-';

    /** @type {number} profile deletion can take minutes on large profiles; listing is fast. */
    obj.LU_TIMEOUT_MS = 10 * 60 * 1000;

    /** @type {number} caps so one request can neither build a giant script nor touch a giant fleet. */
    obj.LU_MAX_OPS = 40;
    obj.LU_MAX_DEVICES = 200;
    obj.LU_MAX_PROFILES = 60;
    obj.LU_MAX_USERS_REPORTED = 200;
    obj.LU_MAX_PROFILES_REPORTED = 200;

    /** @brief the well-known SID of the local Administrators group (locale independent). */
    obj.LU_ADMINS_GROUP_SID = 'S-1-5-32-544';

    /** @type {Object<string, object>} nodeid -> live { sid, since, timer }. */
    obj.luPending = {};
    /** @type {Object<string, object>} safeNodeDir -> last stored answer (local-users.json). */
    obj.luResults = {};

    // ---- validation (the browser can only ever send DATA, never command text) ----

    /**
     * @brief Validate a local account name for one platform. Deliberately narrow: the name travels into
     * a generated shell/PowerShell script and into OS APIs, so anything outside the charset is refused
     * server-side before a device ever sees it.
     * @param {string} name - The account name.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {boolean}
     */
    obj.luValidName = function (name, platform) {
        var n = String(name || '');
        if (platform === 'linux') { return /^[a-z_][a-z0-9_-]{0,31}$/.test(n); }
        return /^[A-Za-z0-9._ -]{1,32}$/.test(n) && (n.indexOf('  ') < 0);
    };

    /**
     * @brief Validate and normalize one operation object from a request. Returns a clean op or null.
     * Allowed ops: list is done by its own route; here only mutations:
     * add{name, admin?, enabled?, fullName?, description?}, setpw{name}, enable{name}, disable{name},
     * rename{name, newName}, delete{name}, deleteprofile{sid}.
     * @param {object} r - The raw operation.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {object|null}
     */
    obj.luSanitizeOp = function (r, platform) {
        if (!r || typeof r !== 'object') { return null; }
        var op = String(r.op || '');
        var name = String(r.name || '').substring(0, 64);
        var s = function (v, n) { return (typeof v === 'string') ? v.substring(0, n) : ''; };
        if (op === 'deleteprofile') {
            // no account name involved: the target is a SID from a previous listing, resolved on the device
            var sid0 = s(r.sid, 120);
            if (!/^S-1-[0-9-]{4,80}$/.test(sid0) && !/^lu-linux-uid-[0-9]{1,7}$/.test(sid0)) { return null; }
            return { op: 'deleteprofile', sid: sid0 };
        }
        if (!obj.luValidName(name, platform)) { return null; }
        if (op === 'add') {
            var o = { op: 'add', name: name, admin: (r.admin === true), enabled: (r.enabled !== false) };
            var fn = s(r.fullName, 120), de = s(r.description, 200);
            if (fn) { o.fullName = fn; }
            if (de) { o.description = de; }
            return o;
        }
        if (op === 'setpw' || op === 'enable' || op === 'disable' || op === 'delete') {
            var o2 = { op: op, name: name };
            // builtinTarget: resolve the account ON the device (RID 500 / uid 0) instead of trusting a name
            if (op === 'setpw' && r.builtinTarget === true) { o2.builtinTarget = true; }
            return o2;
        }
        if (op === 'rename') {
            var nn = String(r.newName || '').substring(0, 64);
            if (!obj.luValidName(nn, platform) || (nn === name)) { return null; }
            return { op: 'rename', name: name, newName: nn };
        }
        return null;
    };

    /**
     * @brief Validate a whole operation list. Refuses the ENTIRE list when one op is unusable - a half
     * applied request would be worse to explain than a refused one.
     * @param {Array<object>} ops - Raw operations.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {Array<object>|null}
     */
    obj.luSanitizeOps = function (ops, platform) {
        if (!Array.isArray(ops) || ops.length === 0 || ops.length > obj.LU_MAX_OPS) { return null; }
        var out = [];
        for (var i = 0; i < ops.length; i++) {
            var c = obj.luSanitizeOp(ops[i], platform);
            if (c == null) { return null; }
            out.push(c);
        }
        return out;
    };

    /** @brief A password the plugin accepts: long enough to be a password, short enough for one script line. */
    obj.luValidPassword = function (pw) {
        var p = String(pw == null ? '' : pw);
        return (p.length >= 8) && (p.length <= 120);
    };

    // ---- group membership (issue #31, v8.1.0) ----
    // The local-groups read and apply live in THIS engine (same session family, same marker, same store file)
    // because the accounts and the groups are one domain: the engine that knows the accounts resolves their SIDs.
    // Windows only - the Linux side already reports the admin groups (sudo/wheel/admin) as account flags, and a
    // group membership change there is an edit of /etc/group, which is the shares-engine's file-model territory.

    /** @type {number} caps for the groups read: one request can neither flood the answer nor the pane. */
    obj.LU_MAX_GROUPS = 50;
    obj.LU_MAX_MEMBERS = 200;

    /** @brief The member shape of one group entry, for the sanitizer and the pane. */
    obj.LU_GROUP_MEMBER_KEYS = ['sid', 'name', 'class', 'source'];

    /**
     * @brief Read-only Windows listing of the local groups: every group with its members as SIDs (never just
     * names - a member is identified by its SID everywhere in this plugin), every local account with its enabled
     * and built-in flags (the add candidates), and the SID the agent itself runs as - the one identity no group
     * change may touch.
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.luBuildGroupsScript = function () {
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ groups = @(); users = @(); agentSid = ''; error = '' }",
            "$invSelf = ''; try { $invSelf = [string]([Security.Principal.WindowsIdentity]::GetCurrent().User.Value) } catch { }",
            "$invOut.agentSid = $invSelf",
            "try { foreach ($invU in (Get-LocalUser)) { $invOut.users += @{ name = [string]$invU.Name; sid = [string]$invU.SID.Value; enabled = ($invU.Enabled -eq $true); builtin = ([string]$invU.SID.Value).EndsWith('-500') } } } catch { $invOut.error = 'user list failed' }",
            "try { foreach ($invG in (Get-LocalGroup)) { if ($invOut.groups.Count -ge " + obj.LU_MAX_GROUPS + ") { continue }; $invGsid = [string]$invG.SID.Value; $invMembers = @(); try { foreach ($invM in (Get-LocalGroupMember -Group $invG)) { if ($invMembers.Count -ge " + obj.LU_MAX_MEMBERS + ") { break }; $invMembers += @{ sid = [string]$invM.SID.Value; name = [string]$invM.Name; class = [string]$invM.ObjectClass; source = [string]$invM.PrincipalSource } } } catch { }; $invOut.groups += @{ sid = $invGsid; name = [string]$invG.Name; admin = ($invGsid -eq '" + obj.LU_ADMINS_GROUP_SID + "'); members = $invMembers } } } catch { if ($invOut.error -eq '') { $invOut.error = 'group list failed' } }",
            obj.wgAnswerPs(obj.LU_MARKER, '$invOut', 6)
        ].join(String.fromCharCode(10));
    };

    /**
     * @brief The group-membership apply run: add/remove a member SID in a group SID. The device re-checks the
     * guards itself (a server-side check could be stale): the agent's own account is never touched, the built-in
     * administrator's membership is never changed, and removing the last enabled administrator from the
     * Administrators group is refused (the simulation counts the members that keep access: an enabled local user
     * or a nested group or a domain account). SIDs travel as op DATA and become cmdlet parameters - no caller
     * text reaches a command line. NO transcript, like every mutating local-users run.
     * @param {Array<object>} ops - obj.luGroupSanitizeOps output.
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.luBuildGroupsApplyScript = function (ops) {
        var blob = Buffer.from(JSON.stringify({ ops: ops }), 'utf8').toString('base64');
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ groups = @(); users = @(); results = @(); error = '' }",
            "$invSelf = ''; try { $invSelf = [string]([Security.Principal.WindowsIdentity]::GetCurrent().User.Value) } catch { }",
            "$invR = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + blob + "')) | ConvertFrom-Json",
            "foreach ($invOp in $invR.ops) { $invOk = $false; $invErr = ''; $invTg = ('group ' + [string]$invOp.groupSid + ' :: ' + [string]$invOp.memberSid); try { if ([string]$invOp.memberSid -eq $invSelf) { $invErr = 'refused: the account this agent runs as is never touched' } else { $invG = $null; try { $invG = Get-LocalGroup -SID ([string]$invOp.groupSid) -ErrorAction Stop } catch { }; if ($invG -eq $null) { $invErr = 'group not found on the device - read the groups again' } else { $invCur = @(); try { foreach ($invM in (Get-LocalGroupMember -Group $invG)) { $invCur += @{ sid = [string]$invM.SID.Value; class = [string]$invM.ObjectClass; source = [string]$invM.PrincipalSource } } } catch { }; $invIsMember = $false; foreach ($invM2 in $invCur) { if ($invM2.sid -eq [string]$invOp.memberSid) { $invIsMember = $true } }; $invBuiltin = $false; try { $invB = Get-LocalUser | Where-Object { ([string]$_.SID.Value).EndsWith('-500') } | Select-Object -First 1; if (($invB -ne $null) -and ([string]$invB.SID.Value -eq [string]$invOp.memberSid)) { $invBuiltin = $true } } catch { }; if ($invBuiltin) { $invErr = 'the built-in administrator group membership is never changed' } elseif ($invOp.op -eq 'add') { if ($invIsMember) { $invErr = 'already a member' } else { Add-LocalGroupMember -Group $invG -Member ([string]$invOp.memberSid) -ErrorAction Stop; $invOk = $true } } elseif ($invOp.op -eq 'remove') { if (-not $invIsMember) { $invErr = 'not a member - read the groups again' } elseif ([string]$invOp.groupSid -eq 'S-1-5-32-544') { $invLeft = 0; foreach ($invM3 in $invCur) { if ($invM3.sid -eq [string]$invOp.memberSid) { continue }; if ($invM3.'class' -eq 'Group') { $invLeft = $invLeft + 1 } elseif (($invM3.'class' -eq 'User') -and ([string]$invM3.'source' -match 'ActiveDirectory')) { $invLeft = $invLeft + 1 } else { $invU3 = $null; try { $invU3 = Get-LocalUser | Where-Object { ([string]$_.SID.Value -eq $invM3.sid) } | Select-Object -First 1 } catch { }; if (($invU3 -ne $null) -and ($invU3.Enabled -eq $true)) { $invLeft = $invLeft + 1 } } }; if ($invLeft -eq 0) { $invErr = 'refused: this would leave the device without an enabled administrator (no other enabled user, domain account or nested group remains)' } else { Remove-LocalGroupMember -Group $invG -Member ([string]$invOp.memberSid) -ErrorAction Stop; $invOk = $true } } else { Remove-LocalGroupMember -Group $invG -Member ([string]$invOp.memberSid) -ErrorAction Stop; $invOk = $true } } else { $invErr = 'unknown operation' } } } } catch { if ($invErr -eq '') { $invErr = [string]$_.Exception.Message } }; if ($invErr.Length -gt 250) { $invErr = $invErr.Substring(0, 250) }; $invOut.results += @{ op = [string]$invOp.op; target = $invTg; ok = $invOk; error = $invErr } }",
            obj.wgAnswerPs(obj.LU_MARKER, '$invOut', 6)
        ].join(String.fromCharCode(10));
    };

    // ---- generated device scripts ----

    /**
     * @brief Read-only Windows listing: every local user with its admin flag (membership of the
     * Administrators group resolved through its SID, so a localized group name cannot break it; one level
     * of local-group nesting is expanded), plus every non-special user profile on disk with the flag
     * whether its account still exists. Dates leave the device as plain strings.
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.luBuildWinListScript = function () {
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ users = @(); profiles = @(); results = @(); error = '' }",
            "$invStr = { param($v) if ($v -eq $null) { return '' }; try { if ($v -is [datetime]) { if ($v.Year -le 1601) { return '' }; return $v.ToString('yyyy-MM-dd HH:mm') } } catch { }; return [string]$v }",
            "$invAdm = @{}; $invAdmName = ''",
            "try { $invG = Get-LocalGroup | Where-Object { [string]$_.SID.Value -eq '" + obj.LU_ADMINS_GROUP_SID + "' }; if ($invG) { $invAdmName = [string]$invG.Name; foreach ($invM in (Get-LocalGroupMember -Group $invAdmName)) { $invNm = [string]$invM.Name; if ($invNm.Contains('\\')) { $invNm = $invNm.Substring($invNm.LastIndexOf('\\') + 1) }; $invAdm[$invNm] = 1; if ([string]$invM.ObjectClass -eq 'Group') { foreach ($invM2 in (Get-LocalGroupMember -Group ([string]$invM.Name))) { $invNm2 = [string]$invM2.Name; if ($invNm2.Contains('\\')) { $invNm2 = $invNm2.Substring($invNm2.LastIndexOf('\\') + 1) }; $invAdm[$invNm2] = 1 } } } } } catch { }",
            "$invProf = @{}; try { foreach ($invP in (Get-CimInstance -ClassName Win32_UserProfile)) { if ($invP.Special -eq $true) { continue }; $invProf[[string]$invP.SID] = @{ path = [string]$invP.LocalPath; loaded = ($invP.Loaded -eq $true); last = & $invStr ($invP.LastUseTime) } } } catch { }",
            "$invKnown = @{}",
            "try { foreach ($invU in (Get-LocalUser)) { $invKnown[[string]$invU.SID.Value] = 1; $invSidV = [string]$invU.SID.Value; $invIsAdm = ($invAdm.ContainsKey([string]$invU.Name) -or $invSidV.EndsWith('-500')); $invPr = $invProf[$invSidV]; $invOut.users += @{ name = [string]$invU.Name; sid = $invSidV; enabled = ($invU.Enabled -eq $true); admin = $invIsAdm; builtin = $invSidV.EndsWith('-500'); fullName = & $invStr ($invU.FullName); description = & $invStr ($invU.Description); lastLogon = & $invStr ($invU.LastLogon); pwLastSet = & $invStr ($invU.PasswordLastSet); pwExpires = & $invStr ($invU.PasswordExpires); mayChange = ($invU.UserMayChangePassword -eq $true); profilePath = [string]$(if ($invPr) { $invPr.path } else { '' }); profileLast = [string]$(if ($invPr) { $invPr.last } else { '' }) } } } catch { $invOut.error = 'user list failed' }",
            "try { foreach ($invK in $invProf.Keys) { if ($invKnown[$invK]) { continue }; $invDir = $invProf[$invK].path; $invMtime = ''; try { $invMtime = & $invStr ((Get-Item -LiteralPath $invDir -ErrorAction Stop).LastWriteTime) } catch { }; $invOut.profiles += @{ sid = $invK; name = ''; path = $invDir; loaded = $invProf[$invK].loaded; last = $invProf[$invK].last; dirMtime = $invMtime; orphan = $true } } } catch { }",
            "try { foreach ($invK in $invProf.Keys) { if (-not $invKnown[$invK]) { continue }; $invU2 = Get-LocalUser | Where-Object { [string]$_.SID.Value -eq $invK } | Select-Object -First 1; if ($invU2 -eq $null) { continue }; $invDir2 = $invProf[$invK].path; $invMtime2 = ''; try { $invMtime2 = & $invStr ((Get-Item -LiteralPath $invDir2 -ErrorAction Stop).LastWriteTime) } catch { }; $invOut.profiles += @{ sid = $invK; name = [string]$invU2.Name; path = $invDir2; loaded = $invProf[$invK].loaded; last = $invProf[$invK].last; dirMtime = $invMtime2; orphan = $false } } } catch { }",
            // v5.8.1: base64 of the UTF-8 JSON (obj.wgAnswerPs, same code-page reason as every other engine) -
            // an account's FULL NAME is user text and carries Umlaute on a German device.
            obj.wgAnswerPs(obj.LU_MARKER, '$invOut', 6)
        ].join(String.fromCharCode(10));
    };

    /**
     * @brief Mutating Windows run: applies the validated op list. The device re-checks the lockout guards
     * itself (never the last enabled administrator, never delete/disable/rename of the built-in RID-500
     * account) because a server-side check could be stale. NO transcript on purpose - see the file header.
     * @param {Array<object>} ops - obj.luSanitizeOps output.
     * @param {string} pw - The new password ('' when this run sets none).
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.luBuildWinApplyScript = function (ops, pw) {
        var blob = obj.rbB64 ? obj.rbB64(JSON.stringify({ ops: ops, pw: String(pw || '') })) : Buffer.from(JSON.stringify({ ops: ops, pw: String(pw || '') }), 'utf8').toString('base64');
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ users = @(); profiles = @(); results = @(); error = '' }",
            "$invR = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + blob + "')) | ConvertFrom-Json",
            "$invAdm = @{}; $invAdmName = ''",
            "try { $invG = Get-LocalGroup | Where-Object { [string]$_.SID.Value -eq '" + obj.LU_ADMINS_GROUP_SID + "' }; if ($invG) { $invAdmName = [string]$invG.Name; foreach ($invM in (Get-LocalGroupMember -Group $invAdmName)) { $invNm = [string]$invM.Name; if ($invNm.Contains('\\')) { $invNm = $invNm.Substring($invNm.LastIndexOf('\\') + 1) }; $invAdm[$invNm] = 1 } } } catch { }",
            "$invEnAdm = 0; try { foreach ($invU in (Get-LocalUser)) { if (($invU.Enabled -eq $true) -and ($invAdm.ContainsKey([string]$invU.Name) -or ([string]$invU.SID.Value).EndsWith('-500'))) { $invEnAdm = $invEnAdm + 1 } } } catch { }",
            "$invIsAdmFn = { param($n) if ($invAdm.ContainsKey([string]$n)) { return $true }; try { $invX = Get-LocalUser -Name ([string]$n) -ErrorAction Stop; return ([string]$invX.SID.Value).EndsWith('-500') } catch { return $false } }",
            "$invBuiltinFn = { param($n) try { $invX = Get-LocalUser -Name ([string]$n) -ErrorAction Stop; return ([string]$invX.SID.Value).EndsWith('-500') } catch { return $false } }",
            "$invSecPw = $null; if ([string]$invR.pw -ne '') { $invSecPw = ConvertTo-SecureString -String ([string]$invR.pw) -AsPlainText -Force }",
            "foreach ($invOp in $invR.ops) { $invOk = $false; $invErr = ''; $invTg = [string]$invOp.name; if ($invOp.builtinTarget -eq $true) { try { $invB = Get-LocalUser | Where-Object { ([string]$_.SID.Value).EndsWith('-500') } | Select-Object -First 1; if ($invB -ne $null) { $invTg = [string]$invB.Name } } catch { } }; try { if ($invOp.op -eq 'setpw') { if ($invSecPw -eq $null) { $invErr = 'no password in this run' } else { Set-LocalUser -Name $invTg -Password $invSecPw -ErrorAction Stop; $invOk = $true } } elseif ($invOp.op -eq 'enable') { Enable-LocalUser -Name $invTg -ErrorAction Stop; $invOk = $true } elseif ($invOp.op -eq 'disable') { if (& $invBuiltinFn ($invTg)) { $invErr = 'the built-in administrator account is never disabled' } elseif ((& $invIsAdmFn ($invTg)) -and ($invEnAdm -le 1)) { $invErr = 'refused: this is the last enabled administrator on the device' } else { Disable-LocalUser -Name $invTg -ErrorAction Stop; $invOk = $true } } elseif ($invOp.op -eq 'rename') { if (& $invBuiltinFn ($invTg)) { $invErr = 'the built-in administrator account is never renamed' } elseif ((& $invIsAdmFn ($invTg)) -and ($invEnAdm -le 1)) { $invErr = 'refused: this is the last enabled administrator on the device' } else { Rename-LocalUser -Name $invTg -NewName ([string]$invOp.newName) -ErrorAction Stop; $invOk = $true } } elseif ($invOp.op -eq 'delete') { if (& $invBuiltinFn ($invTg)) { $invErr = 'the built-in administrator account is never deleted' } elseif ((& $invIsAdmFn ($invTg)) -and ($invEnAdm -le 1)) { $invErr = 'refused: this is the last enabled administrator on the device' } else { Remove-LocalUser -Name $invTg -ErrorAction Stop; $invOk = $true } } elseif ($invOp.op -eq 'add') { $invEx = $null; try { $invEx = Get-LocalUser -Name $invTg -ErrorAction Stop } catch { }; if ($invEx -ne $null) { $invErr = 'account already exists' } else { if ($invSecPw -ne $null) { New-LocalUser -Name $invTg -Password $invSecPw -FullName ([string]$invOp.fullName) -Description ([string]$invOp.description) -ErrorAction Stop | Out-Null } else { New-LocalUser -Name $invTg -NoPassword -FullName ([string]$invOp.fullName) -Description ([string]$invOp.description) -ErrorAction Stop | Out-Null; Disable-LocalUser -Name $invTg -ErrorAction Stop }; if ($invOp.enabled -eq $false) { Disable-LocalUser -Name $invTg -ErrorAction Stop }; if ($invOp.admin -eq $true) { Add-LocalGroupMember -Group $invAdmName -Member $invTg -ErrorAction Stop }; $invOk = $true } } elseif ($invOp.op -eq 'deleteprofile') { $invSid = [string]$invOp.sid; $invP = $null; try { $invP = Get-CimInstance -ClassName Win32_UserProfile -Filter ('SID = ''' + $invSid.Replace('\\', '\\\\') + '''') } catch { }; if ($invP -eq $null) { $invErr = 'profile not found' } elseif ($invP.Special -eq $true) { $invErr = 'system profiles are never deleted' } elseif ($invP.Loaded -eq $true) { $invErr = 'profile is in use by a logged-on session' } else { $invPath = [string]$invP.LocalPath; try { $invP | Invoke-CimMethod -MethodName Delete -ErrorAction Stop | Out-Null } catch { $invErr = [string]$_.Exception.Message }; try { if (Test-Path -LiteralPath $invPath) { Remove-Item -LiteralPath $invPath -Recurse -Force -ErrorAction Stop } } catch { if ($invErr -eq '') { $invErr = [string]$_.Exception.Message } }; if ($invErr -eq '') { $invOk = $true } } } else { $invErr = 'unknown operation' } } catch { if ($invErr -eq '') { $invErr = [string]$_.Exception.Message } }; if ($invErr.Length -gt 200) { $invErr = $invErr.Substring(0, 200) }; $invOut.results += @{ op = [string]$invOp.op; target = $invTg; ok = $invOk; error = $invErr } }",
            // v5.8.1: base64 of the UTF-8 JSON (obj.wgAnswerPs, same code-page reason as every other engine) -
            // an account's FULL NAME is user text and carries Umlaute on a German device.
            obj.wgAnswerPs(obj.LU_MARKER, '$invOut', 6)
        ].join(String.fromCharCode(10));
    };

    /**
     * @brief Validate a group-membership op list against the STORED groups listing (the listing is the contract,
     * like in every engine): the group must be one the listing reported, a remove must name a member the listing
     * saw in that group, an add must name a member that exists somewhere the listing reported (a local account, a
     * local group or a member SID another group showed - domain accounts), and the three lockout guards run
     * server-side too: the agent's own SID, the built-in administrator, and the only-enabled-administrator
     * estimate for the Administrators group. The device re-checks all of this authoritatively.
     * @param {Array<object>} ops - The raw op list ({ op: 'add'|'remove', groupSid, memberSid }).
     * @param {string} nodeid - The device (its stored listing decides).
     * @returns {Array<object>|null}
     */
    obj.luGroupSanitizeOps = function (ops, nodeid) {
        if (!Array.isArray(ops) || ops.length === 0 || ops.length > obj.LU_MAX_OPS) { return null; }
        var rec = obj.luResults[obj.safeNodeDir(nodeid)] || null;
        if ((rec == null) || !Array.isArray(rec.groups) || rec.groups.length === 0) { return null; }
        var groups = {}, users = {};
        (rec.groups || []).forEach(function (g) { if (g && g.sid) { groups[String(g.sid)] = g; } });
        // the known accounts: the rich listing (users) AND the groups read's own candidates (groupUsers) - a
        // groups-only device still knows who exists
        (rec.users || []).forEach(function (u) { if (u && u.sid) { users[String(u.sid)] = u; } });
        (rec.groupUsers || []).forEach(function (u) { if (u && u.sid && !users[String(u.sid)]) { users[String(u.sid)] = u; } });
        var agentSid = String(rec.agentSid || '');
        var sidOk = function (s) { return /^S-1-[0-9-]{4,80}$/.test(String(s || '')); };
        var out = [];
        for (var i = 0; i < ops.length; i++) {
            var r = ops[i];
            if (!r || typeof r !== 'object') { return null; }
            var op = String(r.op || '');
            if ((op !== 'add') && (op !== 'remove')) { return null; }
            var gs = String(r.groupSid || ''), ms = String(r.memberSid || '');
            if (!sidOk(gs) || !sidOk(ms)) { return null; }
            var g = groups[gs];
            if (g == null) { return null; }
            var isMember = false;
            (g.members || []).forEach(function (m) { if (m && (String(m.sid) === ms)) { isMember = true; } });
            if (ms === agentSid) { return null; }
            var u = users[ms];
            if (u && u.builtin) { return null; }
            if (op === 'remove') {
                if (!isMember) { return null; }
                if (String(gs) === obj.LU_ADMINS_GROUP_SID) {
                    var others = (g.members || []).filter(function (m) {
                        if (!m || (String(m.sid) === ms)) { return false; }
                        if (String(m.class) === 'Group') { return true; }
                        if ((String(m.class) === 'User') && /ActiveDirectory/i.test(String(m.source || ''))) { return true; }
                        var lu = users[String(m.sid)];
                        return (lu != null) && (lu.enabled === true);
                    });
                    if (others.length === 0) { return null; }
                }
            } else {
                if (isMember) { return null; }
                var known = (u != null) || (groups[ms] != null);
                if (!known) {
                    (rec.groups || []).forEach(function (g2) { (g2.members || []).forEach(function (m2) { if (m2 && (String(m2.sid) === ms)) { known = true; } }); });
                }
                if (!known) { return null; }
            }
            out.push({ op: op, groupSid: gs, memberSid: ms });
        }
        return out;
    };

    /** @brief POST lg_list: dispatch the groups read on one Windows device (Windows only - the Linux side
     *  reports its admin groups as account flags, and /etc/group edits are not in scope). */
    obj.lgListHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            if (obj.luPlatformOf(docs[0]) !== 'windows') { return send({ error: 'Group membership is read on Windows devices here; a Linux device reports its admin groups as account flags in the Users branch.' }); }
            var r = obj.luDispatch(nodeid, obj.luBuildGroupsScript(), 'windows', 'groups');
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: obj.busyMessage(nodeid) }); }
            if (obj.luPending[nodeid]) { obj.luPending[nodeid].kind = 'groups'; obj.luPending[nodeid].platform = 'windows'; }
            obj.luLog(nodeid + ' - groups read dispatched by ' + ((user && user.name) || '?'));
            send({ started: true });
        });
    };

    /** @brief POST lg_apply: change group membership on ONE device. Every op needs the device name typed
     *  (a membership change can lock an admin out) - the server re-checks it like every gated write. */
    obj.lgApplyHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var ops = body.ops;
        if (typeof ops === 'string') { try { ops = JSON.parse(ops); } catch (e) { ops = null; } }
        var clean = obj.luGroupSanitizeOps(ops, nodeid);
        if (clean == null) {
            return send({ error: 'The group operation list is unusable - nothing was sent. Read the groups again: ops are add/remove of a member SID in a group SID the last listing reported, and the agent\'s own account, the built-in administrator and the last enabled administrator of a device are protected.' });
        }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            var node = docs[0];
            if (obj.luPlatformOf(node) !== 'windows') { return send({ error: 'Group membership is changed on Windows devices here.' }); }
            var want = String((typeof node.name === 'string' && node.name.trim() !== '') ? node.name.trim() : (node.rname || node.name || ''));
            var got = String(body.confirm || '').trim();
            if (got.toLowerCase() !== want.toLowerCase()) { return send({ error: 'Confirmation does not match the device name - nothing was sent to the device.' }); }
            var r = obj.luDispatch(nodeid, obj.luBuildGroupsApplyScript(clean), 'windows', 'groupsapply');
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: obj.busyMessage(nodeid) }); }
            if (obj.luPending[nodeid]) { obj.luPending[nodeid].kind = 'groupsapply'; obj.luPending[nodeid].platform = 'windows'; }
            obj.luLog(nodeid + ' - group ops dispatched by ' + ((user && user.name) || '?') + ' (device name confirmed): ' +
                clean.map(function (o) { return o.op + ' ' + o.memberSid.substring(o.memberSid.lastIndexOf('-') + 1) + ' in ' + o.groupSid; }).join(','));
            send({ started: true, ops: clean.length });
        });
    };

    /**
     * @brief Read-only Linux listing from /etc/passwd, /etc/shadow (root), the sudo/wheel/admin groups and
     * lastlog; home directories become the "profiles", orphans are homes whose uid is gone from passwd.
     * @returns {string} POSIX shell source.
     */
    obj.luBuildLinuxListScript = function () {
        return [
            'inv_clean() { printf "%s" "$1" | tr -d \'\\\\"`\' | tr \'\\n\\r\\t\' \'   \' | cut -c1-200; }',
            'inv_adm="root"',
            'for inv_g in sudo wheel admin; do inv_m=$(getent group "$inv_g" 2>/dev/null | cut -d: -f4); if [ -n "$inv_m" ]; then inv_adm="$inv_adm $(printf "%s" "$inv_m" | tr \',\' \' \')"; fi; done',
            'inv_ll=""; if command -v lastlog >/dev/null 2>&1; then inv_ll=$(lastlog 2>/dev/null | tail -n +2); fi',
            'inv_users=""; inv_profiles=""',
            'while IFS=: read -r inv_n inv_x inv_u inv_gid inv_ge inv_h inv_sh; do',
            '  inv_en=1; inv_pwlast=""; inv_s=$(getent shadow "$inv_n" 2>/dev/null); if [ -n "$inv_s" ]; then inv_f2=$(printf "%s" "$inv_s" | cut -d: -f2); case "$inv_f2" in \'!\'*|\'*\'*) inv_en=0;; esac; fi',
            '  inv_isa=0; case " $inv_adm " in *" $inv_n "*) inv_isa=1;; esac; if [ "$inv_u" = "0" ]; then inv_isa=1; fi',
            '  inv_last=""; if [ -n "$inv_ll" ]; then inv_row=$(printf "%s\\n" "$inv_ll" | awk -v u="$inv_n" \'$1==u {print; exit}\'); inv_last=$(printf "%s" "$inv_row" | sed \'s/^[^ ]*[[:space:]]*//\' | cut -c1-40); case "$inv_last" in *\'Never logged in\'*) inv_last="";; esac; fi',
            '  inv_logged=false; if who 2>/dev/null | awk -v u="$inv_n" \'$1==u {found=1; exit} END {exit found?0:1}\'; then inv_logged=true; fi',
            '  inv_mt=""; if [ -d "$inv_h" ]; then inv_mt=$(date -r "$inv_h" \'+%Y-%m-%d %H:%M\' 2>/dev/null); fi',
            '  inv_users="$inv_users,{\\"name\\":\\""$(inv_clean "$inv_n")"\\",\\"sid\\":\\"lu-linux-uid-$inv_u\\",\\"enabled\\":$([ "$inv_en" = "1" ] && printf true || printf false),\\"admin\\":$([ "$inv_isa" = "1" ] && printf true || printf false),\\"builtin\\":$([ "$inv_u" = "0" ] && printf true || printf false),\\"fullName\\":\\""$(inv_clean "$inv_ge")"\\",\\"description\\":\\"\\",\\"lastLogon\\":\\""$(inv_clean "$inv_last")"\\",\\"pwLastSet\\":\\"\\",\\"pwExpires\\":\\"\\",\\"mayChange\\":true,\\"profilePath\\":\\""$(inv_clean "$inv_h")"\\",\\"profileLast\\":\\""$(inv_clean "$inv_mt")"\\"}"',
            'done < /etc/passwd',
            'for inv_d in /home/* /root; do',
            '  [ -d "$inv_d" ] || continue',
            '  inv_own=$(stat -c %u "$inv_d" 2>/dev/null); inv_un=$(getent passwd "$inv_own" 2>/dev/null | cut -d: -f1)',
            '  inv_orph=$([ -z "$inv_un" ] && printf true || printf false)',
            '  inv_ld=false; if [ -n "$inv_un" ] && who 2>/dev/null | awk -v u="$inv_un" \'$1==u {found=1; exit} END {exit found?0:1}\'; then inv_ld=true; fi',
            '  inv_mt2=$(date -r "$inv_d" \'+%Y-%m-%d %H:%M\' 2>/dev/null)',
            '  inv_sid="lu-linux-uid-${inv_own:-0}"',
            '  inv_profiles="$inv_profiles,{\\"sid\\":\\""$(inv_clean "$inv_sid")"\\",\\"name\\":\\""$(inv_clean "${inv_un:-}")"\\",\\"path\\":\\""$(inv_clean "$inv_d")"\\",\\"loaded\\":$inv_ld,\\"last\\":\\"\\",\\"dirMtime\\":\\""$(inv_clean "$inv_mt2")"\\",\\"orphan\\":$inv_orph}"',
            'done',
            // v5.8.1: the payload is BASE64 of the UTF-8 JSON (obj.wgAnswerSh) - a full name (gecos) carries
            // Umlaute and the agent decodes the child's stdout with a text code page.
            'inv_ansJson=$(printf \'{"users":[%s],"profiles":[%s],"results":[],"error":""}\' "${inv_users#,}" "${inv_profiles#,}")',
            obj.wgAnswerSh(obj.LU_MARKER, 'inv_ansJson')
        ].join(String.fromCharCode(10));
    };

    /**
     * @brief Mutating Linux run for the validated op list. The operations travel as a base64-encoded
     * tab-separated line list (op, name, newName, sid) because parsing JSON in POSIX shell is fragile; the
     * password travels in its own base64 variable and reaches chpasswd through stdin, never an argument
     * list. A profile is removed by UID only: the script re-derives the home directory from the file owner
     * and refuses unless the account is gone and exactly one directory belongs to that uid - no path ever
     * comes from the browser. Same lockout guards as the Windows script. NO transcript.
     * @param {Array<object>} ops - obj.luSanitizeOps output.
     * @param {string} pw - The new password ('' when this run sets none).
     * @returns {string} POSIX shell source.
     */
    obj.luBuildLinuxApplyScript = function (ops, pw) {
        var lines = (ops || []).map(function (o) {
            // third field: the new NAME for rename, the full name (gecos/comment) for add
            var third = (o.op === 'add') ? (o.fullName || '') : (o.newName || '');
            return [o.op, o.name || '', third, o.sid || '', (o.builtinTarget === true ? 'true' : '')].join(String.fromCharCode(31));
        }).join(String.fromCharCode(10));
        var opsB64 = Buffer.from(lines, 'utf8').toString('base64');
        var pwB64 = Buffer.from(String(pw || ''), 'utf8').toString('base64');
        return [
            'inv_opsb64="' + opsB64 + '"',
            'inv_pwb64="' + pwB64 + '"',
            'inv_pw=$(printf "%s" "$inv_pwb64" | base64 -d 2>/dev/null)',
            'inv_res=""',
            'inv_adm="root"',
            'for inv_g in sudo wheel admin; do inv_m=$(getent group "$inv_g" 2>/dev/null | cut -d: -f4); if [ -n "$inv_m" ]; then inv_adm="$inv_adm $(printf "%s" "$inv_m" | tr \',\' \' \')"; fi; done',
            'inv_enadm=0; for inv_n in $inv_adm; do if [ -n "$inv_n" ] && id "$inv_n" >/dev/null 2>&1; then inv_s=$(getent shadow "$inv_n" 2>/dev/null | cut -d: -f2); case "$inv_s" in \'!\'*|\'*\'*) ;; *) inv_enadm=$((inv_enadm+1));; esac; fi; done',
            'inv_isadm() { case " $inv_adm " in *" $1 "*) return 0;; esac; [ "$(id -u "$1" 2>/dev/null)" = "0" ]; }',
            'inv_q() { printf "%s" "$1" | tr -d \'\\\\"`\' | tr \'\\n\\r\\t\' \'   \' | cut -c1-200; }',
            'inv_one() {',
            '  inv_op="$1"; inv_n="$2"; inv_new="$3"; inv_sid="$4"; inv_bi="$5"; inv_ok=false; inv_err=""',
            '  if [ "$inv_bi" = "true" ]; then inv_n=$(getent passwd | awk -F: \'$3==0 {print $1; exit}\'); fi',
            '  if [ -z "$inv_n" ]; then inv_err="no such account on this device"',
            '  elif [ "$inv_op" != "add" ] && [ "$inv_op" != "deleteprofile" ] && ! id "$inv_n" >/dev/null 2>&1; then inv_err="account does not exist"',
            '  elif [ "$inv_op" = "setpw" ]; then if [ -z "$inv_pw" ]; then inv_err="no password in this run"; elif printf "%s:%s\\n" "$inv_n" "$inv_pw" | chpasswd 2>/dev/null; then inv_ok=true; else inv_err="chpasswd failed"; fi',
            '  elif [ "$inv_op" = "enable" ]; then if usermod -U "$inv_n" 2>/dev/null; then inv_ok=true; else inv_err="usermod -U failed"; fi',
            '  elif [ "$inv_op" = "disable" ]; then if inv_isadm "$inv_n" && [ "$inv_enadm" -le 1 ]; then inv_err="refused: this is the last enabled administrator on the device"; elif usermod -L "$inv_n" 2>/dev/null; then inv_ok=true; else inv_err="usermod -L failed"; fi',
            '  elif [ "$inv_op" = "rename" ]; then if inv_isadm "$inv_n" && [ "$inv_enadm" -le 1 ]; then inv_err="refused: this is the last enabled administrator on the device"; elif usermod -l "$inv_new" "$inv_n" 2>/dev/null; then inv_ok=true; else inv_err="usermod -l failed (the home directory is NOT moved)"; fi',
            '  elif [ "$inv_op" = "delete" ]; then if inv_isadm "$inv_n" && [ "$inv_enadm" -le 1 ]; then inv_err="refused: this is the last enabled administrator on the device"; elif userdel "$inv_n" 2>/dev/null; then inv_ok=true; else inv_err="userdel failed"; fi',
            '  elif [ "$inv_op" = "add" ]; then if id "$inv_n" >/dev/null 2>&1; then inv_err="account already exists"; elif useradd -m -c "$inv_new" "$inv_n" 2>/dev/null; then if [ -n "$inv_pw" ]; then printf "%s:%s\\n" "$inv_n" "$inv_pw" | chpasswd 2>/dev/null; else usermod -L "$inv_n" 2>/dev/null; fi; inv_ok=true; else inv_err="useradd failed"; fi',
            '  elif [ "$inv_op" = "deleteprofile" ]; then inv_uid=$(printf "%s" "$inv_sid" | sed -n \'s/^lu-linux-uid-\\([0-9]\\{1,7\\}\\)$/\\1/p\'); if [ -z "$inv_uid" ]; then inv_err="unusable profile id"; elif getent passwd "$inv_uid" >/dev/null 2>&1; then inv_err="the account still exists - delete the account first"; else inv_cnt=0; inv_dir=""; for inv_d in /home/* /root; do [ -d "$inv_d" ] || continue; if [ "$(stat -c %u "$inv_d" 2>/dev/null)" = "$inv_uid" ]; then inv_cnt=$((inv_cnt+1)); inv_dir="$inv_d"; fi; done; if [ "$inv_cnt" != "1" ]; then inv_err="found $inv_cnt home directories for that uid - refusing to guess"; elif rm -rf -- "$inv_dir" 2>/dev/null && [ ! -d "$inv_dir" ]; then inv_ok=true; else inv_err="removal failed"; fi; fi',
            '  else inv_err="unknown operation"; fi',
            '  inv_res="$inv_res,{\\"op\\":\\""$(inv_q "$inv_op")"\\",\\"target\\":\\""$(inv_q "$inv_n")"\\",\\"ok\\":$inv_ok,\\"error\\":\\""$(inv_q "$inv_err")"\\"}"',
            '}',
            // A pipeline (base64 | while read) would run the loop in a SUBSHELL and lose inv_res; a here-doc
            // keeps it in the current shell. The delimiter cannot appear in the decoded data: every field is
            // server-validated against a charset/op whitelist before it is encoded. No /tmp file is used -
            // a world-writable path next to a root script is a symlink attack surface.
            'inv_dec=$(printf "%s" "$inv_opsb64" | base64 -d 2>/dev/null)',
            'inv_us=$(printf \'\\037\')',
            'while IFS="$inv_us" read -r inv_op inv_n inv_new inv_sid inv_bi; do',
            '  [ -n "$inv_op" ] || continue',
            '  inv_one "$inv_op" "$inv_n" "$inv_new" "$inv_sid" "$inv_bi"',
            'done <<INVLUEOF',
            '$inv_dec',
            'INVLUEOF',
            'inv_ansJson=$(printf \'{"users":[],"profiles":[],"results":[%s],"error":""}\' "${inv_res#,}")',
            obj.wgAnswerSh(obj.LU_MARKER, 'inv_ansJson')
        ].join(String.fromCharCode(10));
    };

    // ---- transport, storage, handlers ----

    /** @brief Append a line to the local-users log (rotated ~5 MB). Records outcomes, NEVER a password. */
    obj.luLog = function (line) {
        try {
            var dir = path.dirname(obj.luLogPath);
            if (!fs.existsSync(dir)) { fs.mkdirSync(dir, { recursive: true }); }
            try { if (fs.existsSync(obj.luLogPath) && (fs.statSync(obj.luLogPath).size > 5 * 1024 * 1024)) { fs.renameSync(obj.luLogPath, obj.luLogPath + '.old'); } } catch (e) { }
            fs.appendFileSync(obj.luLogPath, new Date().toISOString() + ' ' + String(line).replace(/\r?\n/g, ' ') + String.fromCharCode(10));
        } catch (e) { }
    };

    obj.luLoadResults = function () {
        obj.luResults = {};
        try {
            if (fs.existsSync(obj.luResultsPath)) {
                var d = JSON.parse(fs.readFileSync(obj.luResultsPath, 'utf8'));
                if (d && typeof d === 'object' && !Array.isArray(d)) { obj.luResults = d; }
            }
        } catch (e) { obj.luResults = {}; }
    };
    obj.luSaveResults = function () {
        try { fs.writeFileSync(obj.luResultsPath, JSON.stringify(obj.luResults, null, 2)); } catch (e) { }
    };

    /**
     * @brief Send a local-users script to one online, idle node of a supported platform.
     * @param {string} nodeid - The node id.
     * @param {string} script - The generated script.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {object} { started } | { busy: true } | { error }.
     */
    obj.luDispatch = function (nodeid, script, platform, kind) {
        try {
            var ws = obj.meshServer.webserver;
            if (!obj.routeHookInstalled) { try { obj.installRouteHook(); } catch (e) { } }
            var agent = (ws != null && ws.wsagents != null) ? ws.wsagents[nodeid] : null;
            if ((agent == null) || (typeof agent.send !== 'function')) { return { error: 'offline' }; }
            if ((obj.luPending[nodeid] != null) || (obj.licPending != null && obj.licPending[nodeid] != null) ||
                (obj.rbPending != null && obj.rbPending[nodeid] != null) || (obj.wuPending != null && obj.wuPending[nodeid] != null) ||
                (obj.devPending != null && obj.devPending[nodeid] != null) || (obj.wgPending != null && obj.wgPending[nodeid] != null) ||
                (obj.osPending != null && obj.osPending[nodeid] != null) || (obj.swPending != null && obj.swPending[nodeid] != null) || (obj.syPending != null && obj.syPending[nodeid] != null) || (obj.netPending != null && obj.netPending[nodeid] != null) || (obj.tskPending != null && obj.tskPending[nodeid] != null) || (obj.staPending != null && obj.staPending[nodeid] != null) || (obj.svcPending != null && obj.svcPending[nodeid] != null) || (obj.shPending != null && obj.shPending[nodeid] != null) || (obj.gpPending != null && obj.gpPending[nodeid] != null) || (obj.srPending != null && obj.srPending[nodeid] != null || (obj.prPending != null && obj.prPending[nodeid] != null))) { return { busy: true }; }
            var sid = obj.LU_SESSION_PREFIX + obj.safeNodeDir(nodeid);
            var entry = { nodeid: nodeid, sid: sid, since: Date.now() };
            entry.timer = setTimeout(function () { obj.luTimeout(entry); }, obj.LU_TIMEOUT_MS);
            obj.luPending[nodeid] = entry;
            // v6.8.0 (issue #19): a run that only READS lowers its own process priority on the device.
            var low = obj.lowPriorityKind(kind);
            var cmd = (platform === 'linux')
                ? { action: 'runcommands', type: 3, cmds: obj.osLinuxTransport(script, low), runAsUser: 0, reply: true, sessionid: sid, responseid: sid }
                : { action: 'runcommands', type: 1, cmds: obj.wgTransport(script, low), runAsUser: 0, reply: true, sessionid: sid, responseid: sid };
            try { agent.send(JSON.stringify(cmd)); }
            catch (ex) { clearTimeout(entry.timer); delete obj.luPending[nodeid]; return { error: 'send-failed: ' + ex.message }; }
            return { started: true, sid: sid };
        } catch (e) { return { error: e.message }; }
    };

    /** @brief True when a node currently has a local-users run in flight. */
    obj.luIsBusy = function (nodeid) { return (nodeid != null) && (obj.luPending != null) && (obj.luPending[nodeid] != null); };

    /** @brief Answer of a local-users session (consumed by lib/collector.js). Stores counts and metadata, never a password. */
    obj.luHandleResponse = function (nodeid, command) {
        var entry = obj.luPending[nodeid];
        if (entry == null) { return; }
        if (entry.timer) { clearTimeout(entry.timer); }
        delete obj.luPending[nodeid];
        var text = (typeof command.result === 'string') ? command.result : JSON.stringify(command.result || '');
        // v5.8.1: base64 payload (code-page proof, see the script builders); a plain-JSON payload from a device
        // still running an older script is accepted as well.
        var data = obj.wgPayloadFromTextB64(text, obj.LU_MARKER, nodeid);
        if ((data == null) && (typeof entry.cbuf === 'string')) { data = obj.wgPayloadFromTextB64(entry.cbuf, obj.LU_MARKER, nodeid); }
        var s = function (v, n) { return String(v == null ? '' : v).substring(0, n); };
        var rec = { time: new Date().toISOString(), platform: s(entry.platform, 10) };
        if (data == null) {
            rec.error = (text.indexOf(obj.LU_MARKER) >= 0) ? 'unparsable' : 'no-marker';
            rec.users = []; rec.profiles = []; rec.results = [];
        } else if (entry.kind === 'groups') {
            // v8.1.0 (issue #31): the groups read answers its OWN user shape (name/sid/enabled/builtin - the
            // add candidates). It is stored as `groupUsers` so the rich account listing (full name, profile,
            // dates) of the Users branch is never degraded by a groups read.
            rec.groups = Array.isArray(data.groups) ? data.groups.slice(0, obj.LU_MAX_GROUPS).map(function (g) {
                return {
                    sid: s(g && g.sid, 120), name: s(g && g.name, 80), admin: (g && g.admin) === true,
                    members: Array.isArray(g && g.members) ? g.members.slice(0, obj.LU_MAX_MEMBERS).map(function (m) {
                        return { sid: s(m && m.sid, 120), name: s(m && m.name, 120), class: s(m && m['class'], 20), source: s(m && m.source, 40) };
                    }) : []
                };
            }) : [];
            rec.groupUsers = Array.isArray(data.users) ? data.users.slice(0, obj.LU_MAX_USERS_REPORTED).map(function (u) {
                return { name: s(u && u.name, 64), sid: s(u && u.sid, 120), enabled: (u && u.enabled) === true, builtin: (u && u.builtin) === true };
            }) : [];
            rec.agentSid = s(data.agentSid, 120);
            rec.users = []; rec.profiles = [];
            rec.results = [];
        } else {
            rec.users = Array.isArray(data.users) ? data.users.slice(0, obj.LU_MAX_USERS_REPORTED).map(function (u) {
                return {
                    name: s(u && u.name, 64), sid: s(u && u.sid, 120), enabled: (u && u.enabled) === true,
                    admin: (u && u.admin) === true, builtin: (u && u.builtin) === true,
                    fullName: s(u && u.fullName, 120), description: s(u && u.description, 200),
                    lastLogon: s(u && u.lastLogon, 40), pwLastSet: s(u && u.pwLastSet, 40), pwExpires: s(u && u.pwExpires, 40),
                    mayChange: (u && u.mayChange) !== false, profilePath: s(u && u.profilePath, 300), profileLast: s(u && u.profileLast, 40)
                };
            }) : [];
            rec.profiles = Array.isArray(data.profiles) ? data.profiles.slice(0, obj.LU_MAX_PROFILES_REPORTED).map(function (p) {
                return { sid: s(p && p.sid, 120), name: s(p && p.name, 64), path: s(p && p.path, 300), loaded: (p && p.loaded) === true, last: s(p && p.last, 40), dirMtime: s(p && p.dirMtime, 40), orphan: (p && p.orphan) === true };
            }) : [];
            rec.results = Array.isArray(data.results) ? data.results.slice(0, obj.LU_MAX_OPS).map(function (r) {
                return { op: s(r && r.op, 20), target: s(r && r.target, 120), ok: (r && r.ok) === true, error: s(r && r.error, 200) };
            }) : [];
        }
        if ((data != null) && data.error) { rec.error = s(data.error, 200); }
        var okCount = rec.results.filter(function (x) { return x.ok; }).length;
        // An APPLY run answers no users/profiles - it must not wipe the last LISTING, or an admin who listed,
        // changed a password and then wanted to clean profiles would be told "refresh first" for no reason.
        // The listing keeps its own timestamp so the panel can say how old it is. The group runs carry the same
        // rule (v8.1.0): a groups read keeps the account listing (its own user shape lands in groupUsers), and a
        // groups apply keeps the groups read - every run only adds its own part of the record.
        var prev = obj.luResults[obj.safeNodeDir(nodeid)];
        if (entry.kind === 'list') { rec.listTime = rec.time; }
        if (entry.kind === 'groups') { rec.groupsTime = rec.time; }
        if ((entry.kind !== 'list') && prev) {
            rec.users = prev.users || []; rec.profiles = prev.profiles || []; rec.listTime = prev.listTime || prev.time || '';
        } else if ((entry.kind !== 'list') && (prev == null)) { rec.listTime = ''; }
        if ((entry.kind !== 'groups') && prev && (prev.groups || prev.groupUsers)) {
            rec.groups = prev.groups || []; rec.groupUsers = prev.groupUsers || [];
            rec.agentSid = prev.agentSid || ''; rec.groupsTime = prev.groupsTime || '';
        }
        obj.luResults[obj.safeNodeDir(nodeid)] = rec;
        obj.luSaveResults();
        obj.luLog(nodeid + ' - ' + (entry.kind || 'list') + ': ' + (rec.users || []).length + ' user(s), ' + (rec.profiles || []).length + ' profile(s), ' +
            ((rec.groups || []).length ? (' ' + rec.groups.length + ' group(s), ') : '') +
            okCount + '/' + rec.results.length + ' operation(s) ok' + (rec.error ? (' error=' + rec.error) : ''));
        obj.wgRaiseNodeEvent(nodeid, 'Local users: ' + (entry.kind === 'list' ? (rec.users.length + ' account(s) and ' + rec.profiles.length + ' profile(s) listed.') : (entry.kind === 'groups' ? (rec.groups.length + ' group(s) with ' + rec.groups.reduce(function (a, g) { return a + g.members.length; }, 0) + ' member(s) read.') : (okCount + ' of ' + rec.results.length + ' operation(s) succeeded.'))));
    };

    /** @brief Watchdog for a local-users session that never answered. */
    obj.luTimeout = function (entry) {
        if ((entry == null) || (obj.luPending[entry.nodeid] !== entry)) { return; }
        delete obj.luPending[entry.nodeid];
        var rec = { time: new Date().toISOString(), platform: String(entry.platform || ''), users: [], profiles: [], results: [], error: 'timeout' };
        var prev = obj.luResults[obj.safeNodeDir(entry.nodeid)];
        if (prev) {
            rec.users = prev.users || []; rec.profiles = prev.profiles || []; rec.listTime = prev.listTime || prev.time || '';
            if (prev.groups || prev.groupUsers) {
                rec.groups = prev.groups || []; rec.groupUsers = prev.groupUsers || [];
                rec.agentSid = prev.agentSid || ''; rec.groupsTime = prev.groupsTime || '';
            }
        }
        obj.luResults[obj.safeNodeDir(entry.nodeid)] = rec;
        obj.luSaveResults();
        obj.luLog(entry.nodeid + ' - no answer within the timeout');
    };

    /** @brief The platform a local-users run may target: windows or linux, nothing else. */
    obj.luPlatformOf = function (node) {
        var p = '';
        try { p = obj.osPlatformOf(node); } catch (e) { p = ''; }
        return (p === 'windows' || p === 'linux') ? p : '';
    };

    /** @brief POST lu_list: dispatch the read-only listing on one device. */
    obj.luListHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            var pf = obj.luPlatformOf(docs[0]);
            if (!pf) { return send({ error: 'Local users are managed on Windows and Linux devices.' }); }
            var script = (pf === 'linux') ? obj.luBuildLinuxListScript() : obj.luBuildWinListScript();
            var r = obj.luDispatch(nodeid, script, pf, 'list');
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: obj.busyMessage(nodeid) }); }
            if (obj.luPending[nodeid]) { obj.luPending[nodeid].kind = 'list'; obj.luPending[nodeid].platform = pf; }
            obj.luLog(nodeid + ' - list dispatched by ' + ((user && user.name) || '?'));
            send({ started: true });
        });
    };

    /** @brief POST lu_status: every supported device with its last local-users result and pending state. */
    obj.luStatusHandler = function (req, res, user) {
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
                            var pf = obj.luPlatformOf(n);
                            if (!pf) { continue; }
                            var e = obj.luResults[obj.safeNodeDir(n._id)];
                            var admins = 0;
                            if (e && Array.isArray(e.users)) { for (var u = 0; u < e.users.length; u++) { if (e.users[u].admin && e.users[u].enabled) { admins++; } } }
                            devices.push({
                                id: n._id, host: obj.getHostName(n), given: (typeof n.name === 'string') ? n.name.trim() : '',
                                group: meshNames[n.meshid] || n.meshid || '', os: String(n.osdesc || '').substring(0, 120), platform: pf,
                                online: (ws != null && ws.wsagents != null && ws.wsagents[n._id] != null),
                                last: e ? { time: e.time, listTime: e.listTime || e.time, users: (e.users || []).length, admins: admins, profiles: (e.profiles || []).length, orphans: (e.profiles || []).filter(function (p) { return p.orphan; }).length, ops: (e.results || []).length, groups: (e.groups || []).length, groupsTime: e.groupsTime || '', error: e.error || '' } : null,
                                pending: obj.luPending[n._id] ? { since: obj.luPending[n._id].since, kind: obj.luPending[n._id].kind || '' } : null
                            });
                        }
                    }
                    devices.sort(function (a, b) { return (a.group === b.group) ? String(a.given || a.host).localeCompare(String(b.given || a.host)) : String(a.group).localeCompare(String(b.group)); });
                    send({ devices: devices, running: (function () { for (var k in obj.luPending) { if (obj.luPending[k] != null) { return true; } } return false; })() });
                });
            });
        } catch (ex) { send({ error: ex.message }); }
    };

    /** @brief POST lu_get: the stored last listing of one device (no device traffic). */
    obj.luGetHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var nodeid = String((req.body || {}).nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var e = obj.luResults[obj.safeNodeDir(nodeid)] || null;
        send({ nodeId: nodeid, data: e, pending: obj.luPending[nodeid] ? { since: obj.luPending[nodeid].since, kind: obj.luPending[nodeid].kind || '' } : null });
    };

    /**
     * @brief POST lu_apply: run validated operations on ONE device. The password (when the ops need one) is
     * typed twice in the panel and compared here; it is embedded in the one-shot script and nowhere else.
     */
    obj.luApplyHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var pw = String(body.password || '');
        var pw2 = String(body.password2 || '');
        if (pw !== pw2) { return send({ error: 'The two password fields do not match.' }); }
        if ((pw !== '') && !obj.luValidPassword(pw)) { return send({ error: 'The password must be 8 to 120 characters long.' }); }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            var pf = obj.luPlatformOf(docs[0]);
            if (!pf) { return send({ error: 'Local users are managed on Windows and Linux devices.' }); }
            var ops;
            try { ops = JSON.parse(String(body.ops || '[]')); } catch (e) { return send({ error: 'Operations must be a JSON array: ' + e.message }); }
            var clean = obj.luSanitizeOps(ops, pf);
            if (clean == null) { return send({ error: 'Operations must be 1-' + obj.LU_MAX_OPS + ' entries of op add/setpw/enable/disable/rename/delete/deleteprofile with valid names; deleteprofile needs a SID from a previous listing.' }); }
            var needsPw = clean.some(function (o) { return (o.op === 'setpw') || (o.op === 'add'); });
            if (needsPw && pw === '') { return send({ error: 'These operations need a new password.' }); }
            var script = (pf === 'linux') ? obj.luBuildLinuxApplyScript(clean, pw) : obj.luBuildWinApplyScript(clean, pw);
            var r = obj.luDispatch(nodeid, script, pf);
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: obj.busyMessage(nodeid) }); }
            if (obj.luPending[nodeid]) { obj.luPending[nodeid].kind = 'apply'; obj.luPending[nodeid].platform = pf; }
            obj.luLog(nodeid + ' - apply (' + clean.map(function (o) { return o.op; }).join(',') + ') dispatched by ' + ((user && user.name) || '?'));
            send({ started: true, ops: clean.length });
        });
    };

    /**
     * @brief POST lu_setpw: set ONE password for the chosen administrator account on many devices at once.
     * Target is the built-in administrator (RID 500 / uid 0) by default or a typed account name. Every
     * device gets its own run; offline and unsupported devices are reported, never queued silently.
     */
    obj.luSetPwHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var pw = String(body.password || '');
        var pw2 = String(body.password2 || '');
        if (pw !== pw2) { return send({ error: 'The two password fields do not match.' }); }
        if (!obj.luValidPassword(pw)) { return send({ error: 'The password must be 8 to 120 characters long.' }); }
        var target = String(body.target || 'builtin').trim();
        var acct = (target === 'named') ? String(body.accountName || '').trim() : '';
        if (target !== 'builtin' && target !== 'named') { return send({ error: 'Target must be "builtin" or "named".' }); }
        var nodeList = String(body.nodeIds || '');
        var wanted = nodeList.split(',').map(function (x) { return x.trim(); }).filter(function (x) { return x !== ''; });
        if (wanted.length === 0 || wanted.length > obj.LU_MAX_DEVICES) { return send({ error: 'Select between 1 and ' + obj.LU_MAX_DEVICES + ' devices.' }); }
        for (var w = 0; w < wanted.length; w++) { if (!/^node\/[^:]{1,100}$/.test(wanted[w])) { return send({ error: 'Invalid node id in the selection.' }); } }
        obj.db.GetAllType('node', function (nerr, nodes) {
            if (nerr) { return send({ error: nerr.message }); }
            var byId = {};
            for (var i = 0; i < (nodes || []).length; i++) { if (nodes[i] && nodes[i]._id) { byId[nodes[i]._id] = nodes[i]; } }
            var started = 0, skipped = [];
            var finish = function () {
                obj.luLog('setpw on ' + started + ' device(s), skipped: ' + skipped.length + ' by ' + ((user && user.name) || '?'));
                send({ started: started, devices: wanted.length, skipped: skipped });
            };
            var idx = 0;
            var step = function () {
                if (idx >= wanted.length) { return finish(); }
                var nodeid = wanted[idx++];
                var n = byId[nodeid];
                if (!n || n.deleted != null) { skipped.push({ id: nodeid, why: 'unknown device' }); return step(); }
                var pf = obj.luPlatformOf(n);
                if (!pf) { skipped.push({ id: nodeid, why: 'unsupported platform' }); return step(); }
                var ws = obj.meshServer.webserver;
                if (!ws || !ws.wsagents || !ws.wsagents[nodeid]) { skipped.push({ id: nodeid, why: 'offline' }); return step(); }
                if ((target === 'named') && !obj.luValidName(acct, pf)) { skipped.push({ id: nodeid, why: 'invalid account name' }); return step(); }
                // 'builtin' is resolved ON the device (RID 500 / uid 0), so a renamed built-in administrator is
                // still hit; the placeholder name is only a fallback for devices that cannot resolve it.
                var ops = [{ op: 'setpw', name: (target === 'named' ? acct : (pf === 'linux' ? 'root' : 'Administrator')), builtinTarget: (target === 'builtin') }];
                var clean = obj.luSanitizeOps(ops, pf);
                if (clean == null) { skipped.push({ id: nodeid, why: 'invalid account name' }); return step(); }
                var script = (pf === 'linux') ? obj.luBuildLinuxApplyScript(clean, pw) : obj.luBuildWinApplyScript(clean, pw);
                var r = obj.luDispatch(nodeid, script, pf);
                if (r.busy) { skipped.push({ id: nodeid, why: 'busy' }); return step(); }
                if (r.error) { skipped.push({ id: nodeid, why: r.error }); return step(); }
                if (obj.luPending[nodeid]) { obj.luPending[nodeid].kind = 'setpw'; obj.luPending[nodeid].platform = pf; }
                started++;
                return step();
            };
            step();
        });
    };

    /**
     * @brief POST lu_delprofiles: permanently remove ticked profiles on ONE device. Needs the device name
     * typed (the reboot-policy style of confirmation) and SIDs that a previous listing reported.
     */
    obj.luDelProfilesHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var confirm = String(body.confirm || '').trim();
        var sids = String(body.sids || '').split(',').map(function (x) { return x.trim(); }).filter(function (x) { return x !== ''; });
        if (sids.length === 0 || sids.length > obj.LU_MAX_PROFILES) { return send({ error: 'Tick between 1 and ' + obj.LU_MAX_PROFILES + ' profiles.' }); }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            var n = docs[0];
            var pf = obj.luPlatformOf(n);
            if (!pf) { return send({ error: 'Local users are managed on Windows and Linux devices.' }); }
            var devName = (typeof n.name === 'string' && n.name.trim()) ? n.name.trim() : obj.getHostName(n);
            if (confirm.toLowerCase() !== String(devName).toLowerCase()) { return send({ error: 'Type the device name (' + devName + ') to confirm deleting profiles.' }); }
            var stored = obj.luResults[obj.safeNodeDir(nodeid)];
            var known = {};
            if (stored && Array.isArray(stored.profiles)) { for (var p = 0; p < stored.profiles.length; p++) { known[stored.profiles[p].sid] = stored.profiles[p]; } }
            var ops = [];
            for (var i = 0; i < sids.length; i++) {
                if (!known[sids[i]]) { return send({ error: 'SID ' + sids[i] + ' is not in the last listing of this device - refresh the list first.' }); }
                if (known[sids[i]].loaded) { return send({ error: 'The profile of ' + (known[sids[i]].name || sids[i]) + ' is in use by a logged-on session.' }); }
                var o = { op: 'deleteprofile', sid: sids[i] };
                if (pf === 'linux') { o.name = known[sids[i]].name; }
                ops.push(o);
            }
            var clean = obj.luSanitizeOps(ops, pf);
            if (clean == null) { return send({ error: 'The profile selection is not usable.' }); }
            var script = (pf === 'linux') ? obj.luBuildLinuxApplyScript(clean, '') : obj.luBuildWinApplyScript(clean, '');
            var r = obj.luDispatch(nodeid, script, pf);
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: obj.busyMessage(nodeid) }); }
            if (obj.luPending[nodeid]) { obj.luPending[nodeid].kind = 'delprofiles'; obj.luPending[nodeid].platform = pf; }
            obj.luLog(nodeid + ' - delete ' + clean.length + ' profile(s), confirmed by ' + ((user && user.name) || '?'));
            send({ started: true, profiles: clean.length });
        });
    };
};
