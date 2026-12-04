/**
 * @file Software restriction policies (SRP) and AppLocker of a Windows device (issue #21, v6.5.0).
 *
 * WHAT THIS ENGINE IS: the per-device workplace for the two mechanisms Windows has to decide whether a program
 * may run at all - the legacy Software Restriction Policies (registry based, still functional on Windows 11) and
 * AppLocker. Read what is configured, and create, change or delete a rule; per device AND in bulk, because the
 * issue asks for both and the maintainer manages machines without a domain controller.
 *
 * EVERYTHING BELOW WAS MEASURED on a real Windows 11 26H2 Professional, domain member, standard user account -
 * a machine that happens to have a REAL configured SRP, so the parser could be checked against reality instead
 * of against a construct:
 *   - the SRP root HKLM\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers carries DefaultLevel=262144
 *     (Unrestricted), PolicyScope=1, TransparentEnabled=1, authenticodeenabled=0 and an ExecutableTypes list;
 *     rules live as GUID subkeys under <level>\Paths and <level>\Hashes. A path rule holds Description,
 *     LastModified (a FILETIME), SaferFlags and ItemData (the pattern). A hash rule holds the same plus
 *     FriendlyName, ItemSize, HashAlg=32771 (SHA1) and ItemData (the hash bytes), and a SHA256 SUBKEY with
 *     HashAlg=32780 and its own 32-byte ItemData. The three Disallowed rules on that machine are the classic
 *     hardening paths (C:\Windows\tracing, C:\Windows\Registration\CRMLog, C:\Windows\System32\spool\drivers\color).
 *   - `Get-AppLockerPolicy -Effective -Xml` works WITHOUT administrator rights (113 ms) and answers
 *     `<AppLockerPolicy Version="1" />` when nothing is configured. `Get-AppLockerPolicy -Local -Xml` needs
 *     rights: it throws E_ACCESSDENIED (0x80070005) for a standard account. Two different facts, so they are read
 *     and reported separately - "not readable" must never look like "not configured".
 *   - `Test-AppLockerPolicy -XmlPolicy <file> -Path <exe> -User <sid>` answers an `AppLockerPolicyDecision` with
 *     PolicyDecision = Allowed | Denied and the NAME of the matching rule, and it works without rights. That is
 *     what makes the lock-out guard exact instead of heuristic: a candidate policy is tested against the agent's
 *     own executable BEFORE it is applied, and a Denied answer refuses the run.
 *   - `-User 'Everyone'` FAILS on a German machine (ResolvingUserException: the name does not resolve), so a
 *     user is always given as a SID - the same lesson the shared-folders engine learned in v6.3.0.
 *   - a rule Id must be a GUID WITHOUT braces ([Guid]::NewGuid().ToString('D')); the braced form is rejected by
 *     the schema validator, and the allowed children of a RuleCollection are FilePublisherRule, FilePathRule,
 *     FileHashRule and RuleCollectionExtensions.
 *   - there is NO cmdlet that loads a policy OBJECT from a file: `Get-AppLockerPolicy -Xml` is an output switch
 *     and `New-AppLockerPolicy -Xml <file>` creates rules FOR that file. So the write path is: build a candidate
 *     file, test it, `Set-AppLockerPolicy -XmlPolicy`, delete the file.
 *   - `Set-AppLockerPolicy` takes XmlPolicy, PolicyObject, Ldap, Merge, WhatIf and Confirm - so it supports the
 *     same -WhatIf probe the SMB cmdlets do.
 *   - the AppID service is what enforces AppLocker, and on this machine it is STOPPED (Manual). It is reachable
 *     under TWO names: `AppID` via Get-Service and `AppIDSvc` via Win32_Service. A policy that nothing enforces
 *     is a fact an admin must see, so both are read.
 *   - `Get-AppLockerFileInformation -Path <exe>` works without rights (49 ms) and answers the normalized path,
 *     the full publisher string and the SHA256 hash - so a publisher or hash rule is built from what the device
 *     says about a file, never from a guess.
 *   - `secedit /export` is refused without administrator rights, so it is not a read path; the registry is.
 *   - the AppLocker event logs (EXE and DLL, MSI and Script, Packaged app-Execution/-Deployment) exist and are
 *     readable without rights; their messages are localized and some of them are about Smart App Control rather
 *     than classic AppLocker rules, so ids and text are reported verbatim and never interpreted.
 *
 * SAFETY RULES (each one asserted by tools/test-plugin.js):
 *   1. The listing script is READ-ONLY: no registry write, no Set-AppLockerPolicy, no service change, no reboot.
 *   2. THE AGENT MUST NOT BE LOCKED OUT. This is the taboo of this engine, the counterpart of the agent's own
 *      service in v6.2.0: a rule that blocks MeshAgent.exe cuts the only way back to the device, and no remote
 *      action could undo it. AppLocker is checked exactly (Test-AppLockerPolicy against the candidate), SRP is
 *      checked by evaluating the candidate rules against the agent's own path and hash, including a DefaultLevel
 *      of Disallowed that no Unrestricted rule covers.
 *   3. Only rule subkeys are created or removed, and only under <level>\Paths or <level>\Hashes of the SRP root.
 *      Nothing else in the registry is touched, and the roots are re-checked on the device.
 *   4. Identities are SIDs. A name is never resolved to a SID anywhere in this module - measured: that direction
 *      fails or costs tens of seconds on a localized machine.
 *   5. A candidate AppLocker policy is written only into the ACL-protected folder, tested, applied and deleted;
 *      without such a folder the run does not start (a world-writable folder could be swapped before it is read).
 *   6. Whether the agent may write at all is measured and answered, and the gate sits AT the write, so a run
 *      without rights still receives every structural refusal.
 *   7. What cannot be read is reported as unreadable: the local AppLocker policy without rights, the AppID
 *      service when it is missing, an event log that answers with an error.
 *
 * Windows only: neither SRP nor AppLocker exists on Linux, so a Linux device is refused with the reason and both
 * branches are listed for it anyway, marked n/a.
 *
 * @module lib/softrestrict
 */
'use strict';
const fs = require('fs');
const path = require('path');

module.exports.attach = function (obj) {

    // ---- constants ----

    /** @brief The marker line of a software-restriction answer. */
    obj.SR_MARKER = '@@INVSRP@@';

    /** @brief runcommands session id prefix of this engine. */
    obj.SR_SESSION_PREFIX = 'invscanner-sr-';

    /**
     * @brief Watchdog of the fast runs. Measured: the SRP registry read ~50 ms, the effective AppLocker policy
     * 113 ms, the event logs 30-70 ms, Get-AppLockerFileInformation 49 ms - so a listing is well under a second
     * and a single-file test is similar.
     * @type {number}
     */
    obj.SR_TIMEOUT_MS = 3 * 60 * 1000;

    /**
     * @brief Watchdog of a run that hashes files or applies a policy. Hashing a large installer takes seconds per
     * file, and Set-AppLockerPolicy makes the AppID service re-read the policy; five minutes is generous without
     * holding a device slot for long.
     * @type {number}
     */
    obj.SR_SLOW_TIMEOUT_MS = 5 * 60 * 1000;

    /** @brief Maximum rules one listing reports. */
    obj.SR_MAX_RULES = 300;
    /** @brief Maximum operations in one apply run. */
    obj.SR_MAX_OPS = 20;
    /** @brief Maximum files one "would this run?" test accepts. */
    obj.SR_MAX_TEST_FILES = 12;
    /** @brief Maximum AppLocker events one listing reports. */
    obj.SR_MAX_EVENTS = 20;
    /** @brief Maximum devices in one bulk run. */
    obj.SR_MAX_BULK = 200;

    /** @brief The operations an apply run accepts - SRP first, then AppLocker. */
    obj.SR_OPS = ['srp_default', 'srp_add_path', 'srp_add_hash', 'srp_del', 'srp_flag',
        'al_add_path', 'al_add_publisher', 'al_add_hash', 'al_del', 'al_mode'];

    /**
     * @brief The SRP security levels, by their numeric value: 0 = Disallowed, 131072 = Basic user,
     * 262144 = Unrestricted. The default level of a machine decides what happens to a program that no rule
     * mentions, which is why changing it is the most dangerous operation this engine offers.
     */
    obj.SR_LEVELS = ['0', '131072', '262144'];

    /** @brief The SRP rule kinds - a zone rule is a URL rule, which this engine lists but does not create. */
    obj.SR_KINDS = ['paths', 'hashes', 'zones'];

    /** @brief The AppLocker rule collections. */
    obj.SR_COLLECTIONS = ['exe', 'dll', 'msi', 'script', 'appx'];

    /** @brief What a rule does. */
    obj.SR_ACTIONS = ['allow', 'deny'];

    /** @brief The three enforcement modes of an AppLocker collection. */
    obj.SR_MODES = ['notconfigured', 'auditonly', 'enabled'];

    /** @brief The rule TYPES the AppLocker schema allows inside a RuleCollection (measured from the validator). */
    obj.SR_RULE_TYPES = ['FilePathRule', 'FilePublisherRule', 'FileHashRule'];

    /** @brief The SRP root, relative to HKLM. Everything this engine writes sits below it. */
    obj.SR_ROOT = 'SOFTWARE\\Policies\\Microsoft\\Windows\\Safer\\CodeIdentifiers';

    /** @brief Hash algorithms SRP uses, by the number it stores in HashAlg (measured on a real rule). */
    obj.SR_HASH_ALG = { sha1: 32771, sha256: 32780 };

    /** @brief The SID of Everyone - the identity most rules are written for, and never a name (measured). */
    obj.SR_SID_EVERYONE = 'S-1-1-0';

    /** @type {Object<string, object>} nodeid -> live { sid, since, timer, kind }. */
    obj.srPending = {};
    /** @type {Object<string, object>} safeNodeDir -> last stored answer (software-restrictions.json). */
    obj.srResults = {};

    // ---- validation ----

    /**
     * @brief Clean a free-text field: control characters become spaces, whitespace collapses, length is capped.
     * @param {*} v - The raw value.
     * @param {number} max - Maximum length.
     * @returns {string|null}
     */
    obj.srCleanText = function (v, max) {
        if (v == null) { return null; }
        var s = String(v).replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
        if (s === '') { return null; }
        if (s.length > max) { return null; }
        return s;
    };

    /**
     * @brief Validate an SRP path pattern. Measured against a REAL configured machine, four forms exist and all
     * four must be accepted: a drive-letter path (`C:\Windows\tracing`), an environment variable form
     * (`%SYSTEM32%\*` - and the variable name may contain digits, which a letters-only pattern refused), a UNC
     * path (`\\10.0.0.17\tfserv$\TeleForm`) and a BARE FILE NAME (`TIF-stempeler.exe`, `*.exe`), which SRP matches
     * anywhere on the machine. Quoting characters are out: the pattern becomes one registry value and is matched
     * by the device, never used as script text.
     * @param {*} v - The raw pattern.
     * @returns {string|null}
     */
    /**
     * @brief Windows' own folders that a BLOCKING rule must never cover. Blocking them would stop Windows itself,
     * not just the program the admin meant. Names come from the registry values the device reports (SystemRoot,
     * ProgramFilesDir, ProgramFilesDir (x86), ProgramW6432Dir) and from their usual spelling, because a rule is
     * stored as the pattern the admin typed, not as the resolved path.
     */
    obj.SR_PROTECTED_PATHS = [
        '%SystemRoot%', '%WinDir%', '%windir%', '%SYSTEMROOT%',
        '%ProgramFiles%', '%ProgramFiles(x86)%', '%ProgramW6432%', '%ProgramFilesDir%', '%ProgramFilesDir (x86)%', '%ProgramW6432Dir%',
        'C:\\Windows', 'C:\\Program Files', 'C:\\Program Files (x86)', 'C:\\ProgramData'
    ];

    /**
     * @brief Does a pattern point at (or into) one of the protected Windows folders? Compared case-insensitively,
     * with a trailing backslash removed, so `C:\Windows\` and `C:\windows\system32\*` are both caught.
     */
    obj.srIsProtectedPattern = function (pattern) {
        var p = String(pattern || '').replace(/[\\\/]+$/, '').toLowerCase();
        if (p === '') { return false; }
        for (var i = 0; i < obj.SR_PROTECTED_PATHS.length; i++) {
            var q = obj.SR_PROTECTED_PATHS[i].replace(/[\\\/]+$/, '').toLowerCase();
            if (p === q) { return true; }
            if (p.indexOf(q + '\\') === 0 || p.indexOf(q + '/') === 0) { return true; }
        }
        return false;
    };

    obj.srCleanPattern = function (v) {
        var s = obj.srCleanText(v, 400);
        if (s == null) { return null; }
        if (s.length < 2) { return null; }
        // a `$` is legal and common: a hidden share in a UNC rule is spelled `\\server\share$` (measured on a real
        // machine). It is data here - the pattern travels base64 and becomes one registry value, never script text.
        if (/["'`;|&<>()]/.test(s)) { return null; }
        if (s.indexOf('..') >= 0) { return null; }
        // a bare `*` (or `*.*`) would be a rule about every file on every drive - refused, because the effect is
        // the same as switching the default level, and that has its own operation with its own guard
        if (s === '*' || s === '*.*') { return null; }
        if (/^[A-Za-z]:[\\/]/.test(s)) { return s; }
        if (/^%[A-Za-z0-9_]+%/.test(s)) { return s; }
        if (s.indexOf('\\\\') === 0) { return s; }
        // a bare file name (no separator at all), optionally with a wildcard: SRP matches it anywhere on the
        // machine, and a real configuration carries both `TIF-stempeler.exe` and `*.exe`
        if (s.indexOf('\\') < 0 && s.indexOf('/') < 0 && /^[\w .@+*-]+$/.test(s) && /\w/.test(s)) { return s; }
        return null;
    };

    /**
     * @brief Validate the absolute path of a file whose hash or publisher a rule is built from. The device reads
     * that file, so it must be a plain absolute path - no wildcard, no quoting character.
     * @param {*} v - The raw path.
     * @returns {string|null}
     */
    obj.srCleanFilePath = function (v) {
        var s = obj.srCleanText(v, 500);
        if (s == null) { return null; }
        if (s.indexOf('*') >= 0 || s.indexOf('?') >= 0) { return null; }
        if (/["'`;|&<>()]/.test(s)) { return null; }
        if (s.indexOf('..') >= 0) { return null; }
        // the same three forms as a rule pattern, minus the wildcards: a drive path, an environment variable (whose
        // name may contain digits - %SYSTEM32%) or a UNC path to a file on a share
        if (!/^[A-Za-z]:[\\/]/.test(s) && !/^%[A-Za-z0-9_]+%/.test(s) && s.indexOf('\\\\') !== 0) { return null; }
        return s;
    };

    /**
     * @brief A rule identifier: a GUID without braces, because that is the form the AppLocker schema validator
     * accepts (measured: the braced form is rejected) and the form SRP uses for its rule subkeys.
     * @param {*} v - The raw id.
     * @returns {string|null}
     */
    obj.srCleanGuid = function (v) {
        var s = String(v == null ? '' : v).trim().toLowerCase().replace(/^[{]|}$/g, '');
        return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(s) ? s : null;
    };

    /**
     * @brief An identity for a rule. ALWAYS a SID: measured on a German machine, `Everyone` does not resolve in
     * the AppLocker cmdlets at all, and a name-to-SID lookup costs tens of seconds or fails. The panel therefore
     * offers the well-known SIDs as choices instead of a name field.
     * @param {*} v - The raw identity.
     * @returns {string|null}
     */
    obj.srCleanSid = function (v) {
        var s = String(v == null ? '' : v).trim().toUpperCase();
        return /^S-1-[0-5](-\d{1,10}){1,16}$/.test(s) ? s : null;
    };

    /**
     * @brief Validate and normalize ONE operation. Every field is checked against a closed vocabulary, and the
     * shape depends on the operation: an SRP rule names a level and a kind, an AppLocker rule names a collection,
     * an action and a SID, and a publisher or hash rule names the FILE the device derives it from - never a
     * publisher string or a hash that somebody typed, because both must come from the file itself.
     * @param {*} r - The raw operation.
     * @returns {object|null}
     */
    obj.srSanitizeOp = function (r) {
        if (!r || typeof r !== 'object') { return null; }
        var op = String(r.op || '').toLowerCase();
        if (obj.SR_OPS.indexOf(op) < 0) { return null; }
        var out = { op: op };

        if (op === 'srp_default') {
            var lv = String(r.level == null ? '' : r.level);
            if (obj.SR_LEVELS.indexOf(lv) < 0) { return null; }
            out.level = lv;
            return out;
        }
        if (op === 'srp_flag') {
            var nm = String(r.name || '').toLowerCase();
            if (['transparentenabled', 'authenticodeenabled', 'policyscope'].indexOf(nm) < 0) { return null; }
            var vv = parseInt(r.value, 10);
            if (isNaN(vv) || vv < 0 || vv > 2) { return null; }
            out.name = nm; out.value = vv;
            return out;
        }
        if (op === 'srp_del') {
            var dl = String(r.level == null ? '' : r.level);
            if (obj.SR_LEVELS.indexOf(dl) < 0) { return null; }
            var dk = String(r.kind || '').toLowerCase();
            if (obj.SR_KINDS.indexOf(dk) < 0) { return null; }
            var dg = obj.srCleanGuid(r.guid);
            if (dg == null) { return null; }
            out.level = dl; out.kind = dk; out.guid = dg;
            return out;
        }
        if ((op === 'srp_add_path') || (op === 'srp_add_hash')) {
            var al = String(r.level == null ? '' : r.level);
            if (obj.SR_LEVELS.indexOf(al) < 0) { return null; }
            out.level = al;
            var ds = obj.srCleanText(r.description, 300);
            if (ds != null) { out.description = ds; }
            if (op === 'srp_add_path') {
                var pt = obj.srCleanPattern(r.path);
                if (pt == null) { return null; }
                // a BLOCKING rule on one of Windows' own folders would stop Windows itself - refused, whatever the admin meant
                if ((al === '0') && obj.srIsProtectedPattern(pt)) { return null; }
                out.path = pt;
                return out;
            }
            var fp = obj.srCleanFilePath(r.file);
            if (fp == null) { return null; }
            out.file = fp;
            return out;
        }
        // ---- AppLocker ----
        var col = String(r.collection || '').toLowerCase();
        if (obj.SR_COLLECTIONS.indexOf(col) < 0) { return null; }
        out.collection = col;
        if (op === 'al_mode') {
            var md = String(r.mode || '').toLowerCase();
            if (obj.SR_MODES.indexOf(md) < 0) { return null; }
            out.mode = md;
            return out;
        }
        if (op === 'al_del') {
            var rid = obj.srCleanGuid(r.ruleId);
            if (rid == null) { return null; }
            out.ruleId = rid;
            return out;
        }
        var ac = String(r.action || '').toLowerCase();
        if (obj.SR_ACTIONS.indexOf(ac) < 0) { return null; }
        out.action = ac;
        var sid = obj.srCleanSid(r.sid);
        if (sid == null) { return null; }
        out.sid = sid;
        var rn = obj.srCleanText(r.name, 200);
        if (rn == null) { return null; }
        out.name = rn;
        var rd = obj.srCleanText(r.description, 300);
        if (rd != null) { out.description = rd; }
        if (op === 'al_add_path') {
            var ap = obj.srCleanPattern(r.path);
            if (ap == null) { return null; }
            if ((ac === 'deny') && obj.srIsProtectedPattern(ap)) { return null; }
            out.path = ap;
            return out;
        }
        if (op === 'al_add_hash') {
            var hf = obj.srCleanFilePath(r.file);
            if (hf == null) { return null; }
            out.file = hf;
            return out;
        }
        if (op === 'al_add_publisher') {
            var pf = obj.srCleanFilePath(r.file);
            if (pf == null) { return null; }
            out.file = pf;
            var bn = obj.srCleanText(r.binaryName, 200);
            if (bn != null) { out.binaryName = bn; }
            // a version range is optional; when it is given it must be two dotted numbers or a star
            if (r.lowVersion != null || r.highVersion != null) {
                var lo = String(r.lowVersion == null ? '' : r.lowVersion).trim();
                var hi = String(r.highVersion == null ? '' : r.highVersion).trim();
                var vok = function (x) { return (x === '*') || (/^\d{1,10}(\.\d{1,10}){0,3}$/.test(x)); };
                if (!vok(lo) || !vok(hi)) { return null; }
                out.lowVersion = lo || '*'; out.highVersion = hi || '*';
            }
            return out;
        }
        return null;
    };

    /**
     * @brief Validate a whole operation list: one unusable operation refuses everything, an empty list is refused,
     * and more than SR_MAX_OPS operations is refused - a half-applied restriction policy is worse than none.
     * @param {*} ops - The raw list (array or JSON text).
     * @returns {Array<object>|null}
     */
    obj.srSanitizeOps = function (ops) {
        var list = ops;
        if (typeof list === 'string') { try { list = JSON.parse(list); } catch (e) { return null; } }
        if (!Array.isArray(list) || list.length < 1 || list.length > obj.SR_MAX_OPS) { return null; }
        var out = [];
        for (var i = 0; i < list.length; i++) {
            var one = obj.srSanitizeOp(list[i]);
            if (one == null) { return null; }
            out.push(one);
        }
        return out;
    };

    /**
     * @brief Validate the files of a "would this program run?" test: absolute paths, no wildcards, capped.
     * @param {*} files - An array or a comma/newline separated list.
     * @returns {Array<string>|null}
     */
    obj.srCleanTestFiles = function (files) {
        var arr = Array.isArray(files) ? files : String(files == null ? '' : files).split(/[,\r\n]+/);
        var out = [];
        for (var i = 0; i < arr.length; i++) {
            var p = obj.srCleanFilePath(arr[i]);
            if (p == null) { continue; }
            if (out.indexOf(p) < 0) { out.push(p); }
            if (out.length >= obj.SR_MAX_TEST_FILES) { break; }
        }
        return out.length ? out : null;
    };

    /**
     * @brief Which runs need the device name typed. Everything that changes what a machine is allowed to execute
     * can lock it - or lock this plugin out of it - so all mutations are gated; the read-only test is not.
     * @param {string} what - 'apply' | 'test'.
     * @returns {boolean}
     */
    obj.srNeedsConfirm = function (what) { return (what === 'apply'); };

    /**
     * @brief The watchdog of one run, by kind. A test that hashes files and an apply that makes the AppID service
     * re-read a policy are slower than a listing, but nothing in this engine is as slow as gpresult, so both kinds
     * stay in minutes rather than the ten minutes the group-policy engine needs.
     * @param {string} kind - 'list' | 'test' | 'apply'.
     * @returns {number} milliseconds.
     */
    obj.srTimeoutMs = function (kind) {
        return ((kind === 'apply') || (kind === 'test')) ? obj.SR_SLOW_TIMEOUT_MS : obj.SR_TIMEOUT_MS;
    };

    /**
     * @brief An SRP level as the word an admin reads, with the number beside it. The number is what the registry
     * holds, the word is what the console shows - both, so neither has to be translated by the reader.
     * @param {string|number} level - 0, 131072 or 262144.
     * @returns {string}
     */
    obj.srLevelText = function (level) {
        var s = String(level == null ? '' : level);
        if (s === '0') { return 'Disallowed (0)'; }
        if (s === '131072') { return 'Basic user (131072)'; }
        if (s === '262144') { return 'Unrestricted (262144)'; }
        return s;
    };

    // ---- the device scripts ----

    /** @brief The one answer line of every software-restriction script (shared so marker and depth stay identical). */
    obj.srAnswer = function () { return obj.wgAnswerPs(obj.SR_MARKER, '$invOut', 7); };

    /**
     * @brief The PowerShell lines that find the executable of the agent that runs this script, by walking up its
     * own process ancestry (measured: four hops are enough, and the walk works without administrator rights). The
     * path is what the lock-out guard tests every candidate rule against - blocking it would cut the only way back
     * to the device, exactly like stopping the agent's own service would (v6.2.0).
     * @returns {Array<string>} PowerShell lines, one statement per line.
     */
    obj.srAgentPathLines = function () {
        return [
            "$invAgent = ''",
            "try { $invQ = $PID; for ($invHop = 0; $invHop -lt 8; $invHop++) { $invPP = 0; try { $invPP = (Get-CimInstance Win32_Process -Filter ('ProcessId={0}' -f $invQ) -ErrorAction Stop).ParentProcessId } catch { break }; if (-not $invPP) { break }; $invPX = ''; try { $invPX = [string](Get-Process -Id $invPP -ErrorAction Stop).Path } catch { }; if ($invPX -ne '') { if ((Split-Path $invPX -Leaf) -imatch '^(meshagent|meshcentral)[a-z0-9_-]*\\.exe$') { $invAgent = $invPX; break } }; $invQ = $invPP } } catch { }",
            // a script run by hand (not by the agent) has no agent in its ancestry
            "if ($invAgent -eq '') { try { $invSelfPx = [string](Get-Process -Id $PID -ErrorAction Stop).Path; if ((Split-Path $invSelfPx -Leaf) -imatch '^(meshagent|meshcentral)[a-z0-9_-]*\\.exe$') { $invAgent = $invSelfPx } } catch { } }",
            // and the third source: the service registration of the agent. A real PathName is quoted AND carries a
            // trailing space (measured in v6.2.0 on the `Mesh Agent` service), so the file part is taken out of the
            // quotes when there are any, and otherwise grown word by word until it ends in .exe.
            "if ($invAgent -eq '') { try { foreach ($invSv in @(Get-CimInstance Win32_Service -ErrorAction Stop)) { $invBp = ([string]$invSv.PathName).Trim(); if ($invBp -eq '') { continue }; if ($invBp -notmatch '(?i)mesh(agent|central)[a-z0-9_-]*\\.exe') { continue }; $invCand = $invBp; if ($invCand.StartsWith('\"')) { $invEnd = $invCand.IndexOf('\"', 1); if ($invEnd -gt 1) { $invCand = $invCand.Substring(1, $invEnd - 1) } } elseif ($invCand -notmatch '\\.exe$') { $invAcc = ''; foreach ($invPt in ($invCand -split ' ')) { if ($invAcc -eq '') { $invAcc = $invPt } else { $invAcc = ($invAcc + ' ' + $invPt) }; if ($invAcc -match '\\.exe$') { $invCand = $invAcc; break } } }; $invCand = $invCand.Trim('\"').Trim(); if ((Test-Path -LiteralPath $invCand)) { $invAgent = $invCand; break } } } catch { } }"
        ];
    };

    /**
     * @brief Read-only listing of everything that decides whether a program may run on this device: the Software
     * Restriction Policies with every rule, the AppLocker policy (effective AND local, read separately because the
     * local one needs rights the effective one does not), the AppID service that enforces AppLocker, the recent
     * AppLocker events, and the agent's own executable for the lock-out guard. Nothing is written.
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.srBuildListScript = function () {
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ srpExists = $false; srpRoot = @{}; srpRules = @{}; srpCount = 0; alEffective = ''; alEffectiveError = ''; alLocal = ''; alLocalError = ''; alRules = @(); alCollections = @(); appid = @{}; events = @(); eventError = ''; agentPath = ''; admin = $false; runAs = ''; error = '' }",
            "$invSelf = ''; $invIsAdmin = $false; try { $invSelfId = [Security.Principal.WindowsIdentity]::GetCurrent(); $invSelf = [string]$invSelfId.Name; $invIsAdmin = (New-Object Security.Principal.WindowsPrincipal $invSelfId).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { }",
            "$invOut.admin = $invIsAdmin; $invOut.runAs = $invSelf"
        ].concat(obj.psTranscriptLines('invscanner-softrestrict.log'), obj.srAgentPathLines(), [
            "$invOut.agentPath = $invAgent",
            // ---- SRP: the root values and every rule, read from the registry (secedit needs rights, this does not)
            "$invSrpRoot = 'HKLM:\\" + obj.SR_ROOT.replace(/\\/g, '\\\\') + "'",
            "if (Test-Path -LiteralPath $invSrpRoot) {",
            "$invOut.srpExists = $true",
            "$invK = Get-Item -LiteralPath $invSrpRoot",
            "$invRt = @{}",
            "foreach ($invVn in @($invK.Property)) { try { $invRt[$invVn] = [string]$invK.GetValue($invVn) } catch { } }",
            "$invOut.srpRoot = $invRt",
            // the levels and kinds SRP knows; a zone rule is listed like the others but never created here
            "foreach ($invLvl in @('0', '131072', '262144')) {",
            "foreach ($invKind in @('Paths', 'Hashes', 'Internet Sites')) {",
            "$invP = (Join-Path (Join-Path $invSrpRoot $invLvl) $invKind)",
            "if (-not (Test-Path -LiteralPath $invP)) { continue }",
            "$invLst = @()",
            "foreach ($invR in @(Get-ChildItem -LiteralPath $invP)) {",
            "if ($invOut.srpCount -ge " + obj.SR_MAX_RULES + ") { break }",
            "$invOut.srpCount = $invOut.srpCount + 1",
            "try {",
            "$invRk = Get-Item -LiteralPath $invR.PSPath",
            "$invOne = @{ guid = [string]$invR.PSChildName; level = $invLvl; kind = $invKind; description = ''; itemData = ''; saferFlags = ''; lastModified = ''; friendlyName = ''; itemSize = ''; hashAlg = ''; sha256 = '' }",
            "foreach ($invVn2 in @($invRk.Property)) { $invVv = $invRk.GetValue($invVn2); if ($invVv -is [byte[]]) { $invOne[$invVn2.ToLower()] = ([BitConverter]::ToString($invVv) -replace '-', '') } elseif ($invVn2 -eq 'LastModified') { try { $invOne.lastModified = [DateTime]::FromFileTime([int64]$invVv).ToString('yyyy-MM-dd HH:mm') } catch { $invOne.lastModified = [string]$invVv } } else { $invOne[$invVn2.ToLower()] = [string]$invVv } }",
            // the SHA256 twin of a hash rule lives in a subkey of the rule (measured on a real rule)
            "$invSh = (Join-Path $invR.PSPath 'SHA256')",
            "if (Test-Path -LiteralPath $invSh) { try { $invShk = Get-Item -LiteralPath $invSh; $invShd = $invShk.GetValue('ItemData'); if ($invShd -is [byte[]]) { $invOne.sha256 = ([BitConverter]::ToString($invShd) -replace '-', '') } } catch { } }",
            "$invLst += $invOne",
            "} catch { }",
            "}",
            "$invOut.srpRules[($invLvl + '|' + $invKind)] = $invLst",
            "}",
            "}",
            "}",
            // ---- AppLocker: effective AND local, separately, because they need different rights (measured:
            // -Effective works for a standard account, -Local answers E_ACCESSDENIED)
            "try { $invOut.alEffective = [string](Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop) } catch { $invOut.alEffectiveError = ('the effective policy could not be read: ' + [string]$_.Exception.Message) }",
            "try { $invOut.alLocal = [string](Get-AppLockerPolicy -Local -Xml -ErrorAction Stop) } catch { $invOut.alLocalError = ('the LOCAL policy could not be read: ' + [string]$_.Exception.Message) }",
            // the rules of whichever policy could be read, as objects rather than as one XML blob
            "$invSrc = $invOut.alLocal; if ($invSrc -eq '') { $invSrc = $invOut.alEffective }",
            "if ($invSrc -ne '') {",
            "try {",
            "$invX = New-Object System.Xml.XmlDocument",
            "$invX.LoadXml($invSrc)",
            "foreach ($invRc in @($invX.SelectNodes('//RuleCollection'))) {",
            "$invTy = [string]$invRc.GetAttribute('Type'); $invMd = [string]$invRc.GetAttribute('EnforcementMode')",
            "$invRs = @($invRc.SelectNodes('.//FilePathRule | .//FilePublisherRule | .//FileHashRule'))",
            "$invOut.alCollections += @{ type = $invTy; mode = $invMd; count = $invRs.Count }",
            "foreach ($invRu in $invRs) {",
            "if ($invOut.alRules.Count -ge " + obj.SR_MAX_RULES + ") { break }",
            "$invCond = ''",
            "foreach ($invC in @($invRu.SelectNodes('.//FilePathCondition | .//FilePublisherCondition | .//FileHashCondition'))) { $invCond = ($invCond + ' ' + [string]$invC.LocalName + ': ' + [string]$invC.GetAttribute('Path') + [string]$invC.GetAttribute('PublisherName') + [string]$invC.GetAttribute('BinaryName') + [string]$invC.GetAttribute('Data') + [string]$invC.GetAttribute('Type')).Trim() }",
            "$invOut.alRules += @{ collection = $invTy; mode = $invMd; id = [string]$invRu.GetAttribute('Id'); name = [string]$invRu.GetAttribute('Name'); description = [string]$invRu.GetAttribute('Description'); action = [string]$invRu.GetAttribute('Action'); sid = [string]$invRu.GetAttribute('UserOrGroupSid'); ruleType = [string]$invRu.LocalName; condition = $invCond }",
            "}",
            "}",
            "} catch { $invOut.error = ('the AppLocker policy could not be parsed: ' + [string]$_.Exception.Message) }",
            "}",
            // ---- the service that enforces AppLocker, under BOTH of its names (measured: Get-Service says AppID,
            // Win32_Service says AppIDSvc). A policy nothing enforces is a fact an admin must see.
            "try { $invSvc = @(Get-CimInstance Win32_Service -Filter \"Name='AppIDSvc'\" -ErrorAction Stop); foreach ($invS in $invSvc) { $invOut.appid = @{ name = [string]$invS.Name; state = [string]$invS.State; startMode = [string]$invS.StartMode; startName = [string]$invS.StartName } } } catch { }",
            "if ($invOut.appid.Count -eq 0) { try { $invSvc2 = Get-Service -Name AppID -ErrorAction Stop; $invOut.appid = @{ name = [string]$invSvc2.Name; state = [string]$invSvc2.Status; startMode = [string]$invSvc2.StartType; startName = '' } } catch { $invOut.appid = @{ name = ''; state = 'not found'; startMode = ''; startName = '' } } }",
            // ---- what the enforcement actually did recently. Messages are localized and some are about Smart App
            // Control rather than classic AppLocker rules, so they are reported verbatim and never interpreted.
            "foreach ($invLog in @('Microsoft-Windows-AppLocker/EXE and DLL', 'Microsoft-Windows-AppLocker/MSI and Script')) {",
            "try {",
            "$invEv = @(Get-WinEvent -LogName $invLog -MaxEvents " + Math.ceil(obj.SR_MAX_EVENTS / 2) + " -ErrorAction Stop)",
            "foreach ($invE in $invEv) { if ($invOut.events.Count -ge " + obj.SR_MAX_EVENTS + ") { break }; $invMsg = [string]$invE.Message; if ($invMsg.Length -gt 300) { $invMsg = $invMsg.Substring(0, 300) }; $invOut.events += @{ time = $invE.TimeCreated.ToString('yyyy-MM-dd HH:mm'); id = [int]$invE.Id; level = [int]$invE.Level; log = $invLog; message = ($invMsg -replace \"`r`n\", ' ') } }",
            "} catch { if ($invOut.eventError -eq '') { $invOut.eventError = ('the AppLocker event logs could not be read: ' + [string]$_.Exception.Message) } }",
            "}",
            obj.srAnswer(),
            'Stop-Transcript | Out-Null'
        ]).join(String.fromCharCode(10));
    };

    /**
     * @brief Read-only answer to "would THIS program be allowed to run on that device?" for a list of files: the
     * AppLocker verdict from `Test-AppLockerPolicy` (measured: it answers PolicyDecision Allowed|Denied plus the
     * name of the matching rule, and it works without administrator rights) and the SRP verdict computed on the
     * device from the rules that are really in its registry, plus the two hashes of each file.
     *
     * The SRP part is an INDICATION, not a guarantee, and the pane says so: SRP itself decides, and its path rules
     * are matched here as "the file, everything under a folder rule, a wildcard match, or a bare file name that
     * matches the leaf" - which is how the real rules of a measured machine are written (a folder path such as
     * `C:\Windows\tracing`, a UNC share, a bare `TIF-stempeler.exe`).
     * @param {Array<string>} files - Validated absolute file paths (obj.srCleanTestFiles).
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.srBuildTestScript = function (files) {
        var blob = Buffer.from(JSON.stringify({ files: files || [] }), 'utf8').toString('base64');
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ tests = @(); agentPath = ''; srpDefault = ''; srpExists = $false; effectiveFile = ''; effectiveLen = 0; error = ''; admin = $false; runAs = '' }",
            "$invSelf = ''; $invIsAdmin = $false; try { $invSelfId = [Security.Principal.WindowsIdentity]::GetCurrent(); $invSelf = [string]$invSelfId.Name; $invIsAdmin = (New-Object Security.Principal.WindowsPrincipal $invSelfId).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { }",
            "$invOut.admin = $invIsAdmin; $invOut.runAs = $invSelf"
        ].concat(obj.psTranscriptLines('invscanner-softrestrict.log'), obj.srAgentPathLines(), [
            "$invOut.agentPath = $invAgent",
            // Test-AppLockerPolicy REQUIRES a policy: it has no "use the effective one" default (measured - without
            // -XmlPolicy it answers "at least one mandatory parameter is missing"). So the effective policy is
            // written into a file in the protected folder, tested against, and deleted again. Without such a folder
            // the AppLocker half is reported as not testable rather than guessed.
            "$invEff = ''",
            "try { $invEff = [string](Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop) } catch { $invOut.error = ('the effective AppLocker policy could not be read: ' + [string]$_.Exception.Message) }",
            "$invEffFile = ''",
            "if (($invEff -ne '') -and ($invTDir -ne $null)) { $invEffFile = (Join-Path $invTDir 'invsr-eff.xml'); try { [IO.File]::WriteAllText($invEffFile, $invEff) } catch { $invEffFile = '' } }",
            "$invOut.effectiveFile = $invEffFile; $invOut.effectiveLen = $invEff.Length",
            // does a rule pattern cover this file? Four forms, all of them measured on a real configuration.
            "$invPathHits = { param($pat, $file) $pl = ([string]$pat).TrimEnd('\\'); if ($pl -eq '') { return $false }; $pll = $pl.ToLower(); $fl = ([string]$file).ToLower(); if ($fl -eq $pll) { return $true }; if ($fl.StartsWith($pll + '\\')) { return $true }; if (($pl.IndexOf('*') -ge 0) -or ($pl.IndexOf('?') -ge 0)) { if ($fl -like $pll) { return $true } }; if ($pl.IndexOf('\\') -lt 0) { $leaf = [string](Split-Path $fl -Leaf); if ($leaf -eq $pll) { return $true }; if ((($pl.IndexOf('*') -ge 0) -or ($pl.IndexOf('?') -ge 0)) -and ($leaf -like $pll)) { return $true } }; return $false }",
            // the SRP verdict, computed from the rules that are in THIS registry right now, not from a stored copy
            "$invSrpEval = { param($file, $h1, $h2) $r = @{ decision = 'unknown'; rule = ''; level = '' }; $root = 'HKLM:\\" + obj.SR_ROOT.replace(/\\/g, '\\\\') + "'; if (-not (Test-Path -LiteralPath $root)) { $r.decision = 'no SRP configured on this device'; return $r }; $k = Get-Item -LiteralPath $root; $def = [string]$k.GetValue('DefaultLevel'); $r.level = $def; foreach ($lvl in @('0', '262144')) { foreach ($kind in @('Paths', 'Hashes')) { $p = (Join-Path (Join-Path $root $lvl) $kind); if (-not (Test-Path -LiteralPath $p)) { continue }; foreach ($ru in @(Get-ChildItem -LiteralPath $p)) { try { $rk = Get-Item -LiteralPath $ru.PSPath; if ($kind -eq 'Paths') { $pat = [string]$rk.GetValue('ItemData'); if (($pat -ne '') -and (& $invPathHits $pat $file)) { if ($lvl -eq '0') { $r.decision = 'blocked'; $r.rule = $pat; return $r }; $r.decision = 'allowed'; $r.rule = $pat; return $r } } else { $d = $rk.GetValue('ItemData'); $hx = ''; if ($d -is [byte[]]) { $hx = ([BitConverter]::ToString($d) -replace '-', '') }; if (($hx -ne '') -and ($h1 -ne '') -and ($hx -ieq $h1)) { if ($lvl -eq '0') { $r.decision = 'blocked'; $r.rule = ('SHA1 ' + $hx); return $r }; $r.decision = 'allowed'; $r.rule = ('SHA1 ' + $hx); return $r }; $sh = (Join-Path $ru.PSPath 'SHA256'); if (Test-Path -LiteralPath $sh) { $sk = Get-Item -LiteralPath $sh; $sd = $sk.GetValue('ItemData'); $sx = ''; if ($sd -is [byte[]]) { $sx = ([BitConverter]::ToString($sd) -replace '-', '') }; if (($sx -ne '') -and ($h2 -ne '') -and ($sx -ieq $h2)) { if ($lvl -eq '0') { $r.decision = 'blocked'; $r.rule = ('SHA256 ' + $sx); return $r }; $r.decision = 'allowed'; $r.rule = ('SHA256 ' + $sx); return $r } } } } catch { } } } }; if ($def -eq '0') { $r.decision = 'blocked by the default level (nothing allows it)'; return $r }; if ($def -eq '262144') { $r.decision = 'allowed by the default level (no rule mentioned it)'; return $r }; $r.decision = ('no rule mentioned it; the default level is ' + $def); return $r }",
            "$invR = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + blob + "')) | ConvertFrom-Json",
            "if (Test-Path -LiteralPath 'HKLM:\\" + obj.SR_ROOT.replace(/\\/g, '\\\\') + "') { $invOut.srpExists = $true; try { $invOut.srpDefault = [string](Get-Item -LiteralPath 'HKLM:\\" + obj.SR_ROOT.replace(/\\/g, '\\\\') + "').GetValue('DefaultLevel') } catch { } }",
            "foreach ($invF in @($invR.files)) {",
            "$invOne = @{ file = [string]$invF; exists = $false; alDecision = ''; alRule = ''; alError = ''; srpDecision = ''; srpRule = ''; srpLevel = ''; sha1 = ''; sha256 = '' }",
            "if (Test-Path -LiteralPath $invF) { $invOne.exists = $true }",
            // the AppLocker verdict comes from the cmdlet itself, so it is exactly what Windows would decide -
            // against the EFFECTIVE policy written to a file, because the cmdlet has no default policy
            "if ($invEffFile -eq '') { $invOne.alError = 'the effective AppLocker policy could not be written into the protected folder of this device, so it was not tested' }",
            "else { try { $invDec = Test-AppLockerPolicy -XmlPolicy $invEffFile -Path $invF -User '" + obj.SR_SID_EVERYONE + "' -ErrorAction Stop; if ($invDec -ne $null) { $invOne.alDecision = [string]$invDec.PolicyDecision; $invOne.alRule = [string]$invDec.MatchingRule } else { $invOne.alDecision = 'no verdict (an empty policy allows everything)'; $invOne.alRule = '' } } catch { $invOne.alError = ('AppLocker could not answer: ' + [string]$_.Exception.Message) } }",
            "if ($invOne.exists) { try { $invOne.sha1 = [string](Get-FileHash -LiteralPath $invF -Algorithm SHA1 -ErrorAction Stop).Hash } catch { }; try { $invOne.sha256 = [string](Get-FileHash -LiteralPath $invF -Algorithm SHA256 -ErrorAction Stop).Hash } catch { } }",
            "$invEv = & $invSrpEval $invF $invOne.sha1 $invOne.sha256",
            "$invOne.srpDecision = [string]$invEv.decision; $invOne.srpRule = [string]$invEv.rule; $invOne.srpLevel = [string]$invEv.level",
            "$invOut.tests += $invOne",
            "}",
            // the copy of the effective policy is deleted again - it is a snapshot, not something to leave behind
            "if ($invEffFile -ne '') { try { Remove-Item -LiteralPath $invEffFile -Force -ErrorAction Stop } catch { } }",
            obj.srAnswer(),
            'Stop-Transcript | Out-Null'
        ]).join(String.fromCharCode(10));
    };

    /**
     * @brief Mutating run: create, change or delete an SRP rule or an AppLocker rule. Two guards run BEFORE any
     * write, in this order, so that a structural refusal is never hidden behind the rights message:
     *
     *   1. THE LOCK-OUT GUARD. A rule that blocks the agent's own executable cuts the only way back to the device
     *      and nothing could undo it remotely - the counterpart of the agent-service taboo of v6.2.0. For
     *      AppLocker the check is exact: the candidate policy is written to a file and `Test-AppLockerPolicy` is
     *      asked about the agent's executable (measured: it answers PolicyDecision Denied plus the matching rule
     *      name, and `AllowedByDefault` when no rule mentions the file). For SRP there is no cmdlet, so the
     *      candidate rules are evaluated against the agent's path and hash on the device: a Disallowed rule that
     *      covers the agent, or a default level of Disallowed that no Unrestricted rule covers, is refused. When
     *      the agent's executable cannot be determined at all, EVERY mutation is refused - not knowing is not the
     *      same as being safe.
     *   2. THE RIGHTS GATE, at the write itself ($invMustWrite), so a run without administrator rights still
     *      receives every structural refusal and only the statement that really would have written answers with
     *      the honest reason (the v6.3.1 lesson).
     *
     * Only rule subkeys below <level>\Paths or <level>\Hashes of the SRP root are created or removed, the roots
     * are re-checked here, and every result names what it changed so it can be undone.
     * @param {Array<object>} ops - obj.srSanitizeOps output.
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.srBuildApplyScript = function (ops) {
        var blob = Buffer.from(JSON.stringify({ ops: ops }), 'utf8').toString('base64');
        var root = obj.SR_ROOT.replace(/\\/g, '\\\\');
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ results = @(); agentPath = ''; srpDefault = ''; error = ''; admin = $false; runAs = '' }",
            "$invSelf = ''; $invIsAdmin = $false; try { $invSelfId = [Security.Principal.WindowsIdentity]::GetCurrent(); $invSelf = [string]$invSelfId.Name; $invIsAdmin = (New-Object Security.Principal.WindowsPrincipal $invSelfId).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { }",
            "$invOut.admin = $invIsAdmin; $invOut.runAs = $invSelf"
        ].concat(obj.psTranscriptLines('invscanner-softrestrict.log'), obj.srAgentPathLines(), [
            "$invOut.agentPath = $invAgent",
            "$invMustWrite = { if ($invIsAdmin) { return }; throw ('this agent runs as ' + $invSelf + ' without administrator rights - Windows refuses a write to a restriction policy, so nothing was changed') }",
            "$invSrpRoot = 'HKLM:\\" + root + "'",
            "if (Test-Path -LiteralPath $invSrpRoot) { try { $invOut.srpDefault = [string](Get-Item -LiteralPath $invSrpRoot).GetValue('DefaultLevel') } catch { } }",
            // the same pattern matcher the read-only test uses, so a guard and an answer cannot disagree
            "$invPathHits = { param($pat, $file) $pl = ([string]$pat).TrimEnd('\\'); if ($pl -eq '') { return $false }; $pll = $pl.ToLower(); $fl = ([string]$file).ToLower(); if ($fl -eq $pll) { return $true }; if ($fl.StartsWith($pll + '\\')) { return $true }; if (($pl.IndexOf('*') -ge 0) -or ($pl.IndexOf('?') -ge 0)) { if ($fl -like $pll) { return $true } }; if ($pl.IndexOf('\\') -lt 0) { $leaf = [string](Split-Path $fl -Leaf); if ($leaf -eq $pll) { return $true }; if ((($pl.IndexOf('*') -ge 0) -or ($pl.IndexOf('?') -ge 0)) -and ($leaf -like $pll)) { return $true } }; return $false }",
            // does any rule of one level cover the agent? That is the question the default-level guard asks.
            "$invCovers = { param($lvl, $file) if (-not (Test-Path -LiteralPath $invSrpRoot)) { return '' }; foreach ($kd in @('Paths', 'Hashes')) { $p = (Join-Path (Join-Path $invSrpRoot $lvl) $kd); if (-not (Test-Path -LiteralPath $p)) { continue }; foreach ($ru in @(Get-ChildItem -LiteralPath $p)) { try { $rk = Get-Item -LiteralPath $ru.PSPath; if ($kd -eq 'Paths') { $pat = [string]$rk.GetValue('ItemData'); if (($pat -ne '') -and (& $invPathHits $pat $file)) { return $pat } } } catch { } } }; return '' }",
            // the two hashes of the agent, computed once: a Disallowed hash rule is only detectable by comparing
            "$invAgentSha1 = ''; $invAgentSha256 = ''",
            "if ($invAgent -ne '') { try { $invAgentSha1 = [string](Get-FileHash -LiteralPath $invAgent -Algorithm SHA1 -ErrorAction Stop).Hash } catch { }; try { $invAgentSha256 = [string](Get-FileHash -LiteralPath $invAgent -Algorithm SHA256 -ErrorAction Stop).Hash } catch { } }",
            "$invR = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + blob + "')) | ConvertFrom-Json",
            "foreach ($invOp in $invR.ops) { $invOk = $false; $invErr = ''; $invNote = ''; $invTg = [string]$invOp.op; try {",
            "$invKind = [string]$invOp.op",
            // ---- guard 1: nothing is changed while the agent's own executable is unknown ----
            "if ($invAgent -eq '') { $invErr = 'the executable of the agent that runs this script could not be determined, so it cannot be checked whether a rule would lock this plugin out of the device - nothing was changed' }",
            "elseif ($invKind -eq 'srp_default') {",
            "$invTg = ('SRP default level -> ' + [string]$invOp.level)",
            // switching the default level to Disallowed blocks EVERYTHING no Unrestricted rule covers - including
            // the agent, unless one of those rules covers it. That is checked, not assumed.
            "if (([string]$invOp.level -eq '0') -and ((& $invCovers '262144' $invAgent) -eq '')) { $invErr = ('a default level of Disallowed would block every program no Unrestricted rule covers, and no rule of this device covers the agent (' + $invAgent + ') - that would cut the only way back, so it is refused') }",
            "elseif (-not (Test-Path -LiteralPath $invSrpRoot)) { $invErr = 'this device has no software restriction policy at all - create a rule first, which creates the policy with it' }",
            "else { $invOld = $invOut.srpDefault; & $invMustWrite; New-ItemProperty -LiteralPath $invSrpRoot -Name 'DefaultLevel' -Value ([int]$invOp.level) -PropertyType DWord -Force -ErrorAction Stop | Out-Null; $invOk = $true; $invNote = ('was ' + $invOld + ' - to undo, set it back') }",
            "}",
            "elseif ($invKind -eq 'srp_flag') {",
            "$invTg = ('SRP ' + [string]$invOp.name + ' -> ' + [string]$invOp.value)",
            "if (-not (Test-Path -LiteralPath $invSrpRoot)) { $invErr = 'this device has no software restriction policy - there is nothing to set a flag on' }",
            "else { $invOldF = ''; try { $invOldF = [string](Get-Item -LiteralPath $invSrpRoot).GetValue([string]$invOp.name) } catch { }; & $invMustWrite; New-ItemProperty -LiteralPath $invSrpRoot -Name ([string]$invOp.name) -Value ([int]$invOp.value) -PropertyType DWord -Force -ErrorAction Stop | Out-Null; $invOk = $true; $invNote = ('was ' + $invOldF + ' - to undo, set it back') }",
            "}",
            "elseif ($invKind -eq 'srp_add_path') {",
            "$invTg = ('SRP ' + [string]$invOp.level + '\\Paths -> ' + [string]$invOp.path)",
            // a Disallowed rule that covers the agent is the lock-out case, and it is refused before anything else
            "if (([string]$invOp.level -eq '0') -and (& $invPathHits ([string]$invOp.path) $invAgent)) { $invErr = ('this Disallowed rule covers the agent that runs this script (' + $invAgent + ') - applying it would cut the only way back to the device, so it is refused') }",
            "else {",
            "$invDir = (Join-Path (Join-Path $invSrpRoot ([string]$invOp.level)) 'Paths')",
            "$invNew = [string]([Guid]::NewGuid().ToString('B'))",
            "$invKey = (Join-Path $invDir $invNew)",
            "& $invMustWrite",
            "New-Item -Path $invKey -Force -ErrorAction Stop | Out-Null",
            "New-ItemProperty -LiteralPath $invKey -Name 'ItemData' -Value ([string]$invOp.path) -PropertyType String -Force -ErrorAction Stop | Out-Null",
            "New-ItemProperty -LiteralPath $invKey -Name 'SaferFlags' -Value 0 -PropertyType DWord -Force -ErrorAction Stop | Out-Null",
            "New-ItemProperty -LiteralPath $invKey -Name 'LastModified' -Value ([DateTime]::Now.ToFileTime()) -PropertyType QWord -Force -ErrorAction Stop | Out-Null",
            "if ([string]$invOp.description -ne '') { New-ItemProperty -LiteralPath $invKey -Name 'Description' -Value ([string]$invOp.description) -PropertyType String -Force -ErrorAction Stop | Out-Null }",
            "$invOk = $true; $invNote = ('rule ' + $invNew + ' created at level ' + [string]$invOp.level + ' - to undo, delete that rule')",
            "}",
            "}",
            "elseif ($invKind -eq 'srp_add_hash') {",
            "$invTg = ('SRP ' + [string]$invOp.level + '\\Hashes -> ' + [string]$invOp.file)",
            "if (-not (Test-Path -LiteralPath ([string]$invOp.file))) { $invErr = ('no such file on this device: ' + [string]$invOp.file) }",
            "else {",
            "$invH1 = ''; $invH2 = ''",
            "try { $invH1 = [string](Get-FileHash -LiteralPath ([string]$invOp.file) -Algorithm SHA1 -ErrorAction Stop).Hash } catch { }",
            "try { $invH2 = [string](Get-FileHash -LiteralPath ([string]$invOp.file) -Algorithm SHA256 -ErrorAction Stop).Hash } catch { }",
            "if ($invH1 -eq '') { $invErr = 'the hash of that file could not be computed, so no rule can be built from it' }",
            // blocking the agent BY HASH is the same lock-out, just harder to see - so the hashes are compared
            "elseif (([string]$invOp.level -eq '0') -and ((($invH1 -ne '') -and ($invH1 -ieq $invAgentSha1)) -or (($invH2 -ne '') -and ($invH2 -ieq $invAgentSha256)))) { $invErr = 'that file IS the agent that runs this script - a Disallowed hash rule for it would cut the only way back to the device, so it is refused' }",
            "else {",
            "$invDirH = (Join-Path (Join-Path $invSrpRoot ([string]$invOp.level)) 'Hashes')",
            "$invNewH = [string]([Guid]::NewGuid().ToString('B'))",
            "$invKeyH = (Join-Path $invDirH $invNewH)",
            "$invB1 = @(); for ($invI = 0; $invI -lt $invH1.Length; $invI += 2) { $invB1 += [Convert]::ToByte($invH1.Substring($invI, 2), 16) }",
            "$invFi = Get-Item -LiteralPath ([string]$invOp.file)",
            "& $invMustWrite",
            "New-Item -Path $invKeyH -Force -ErrorAction Stop | Out-Null",
            "New-ItemProperty -LiteralPath $invKeyH -Name 'ItemData' -Value ([byte[]]$invB1) -PropertyType Binary -Force -ErrorAction Stop | Out-Null",
            "New-ItemProperty -LiteralPath $invKeyH -Name 'HashAlg' -Value " + obj.SR_HASH_ALG.sha1 + " -PropertyType DWord -Force -ErrorAction Stop | Out-Null",
            "New-ItemProperty -LiteralPath $invKeyH -Name 'ItemSize' -Value ([int64]$invFi.Length) -PropertyType DWord -Force -ErrorAction Stop | Out-Null",
            "New-ItemProperty -LiteralPath $invKeyH -Name 'SaferFlags' -Value 0 -PropertyType DWord -Force -ErrorAction Stop | Out-Null",
            "New-ItemProperty -LiteralPath $invKeyH -Name 'LastModified' -Value ([DateTime]::Now.ToFileTime()) -PropertyType QWord -Force -ErrorAction Stop | Out-Null",
            "New-ItemProperty -LiteralPath $invKeyH -Name 'FriendlyName' -Value ([string]$invFi.Name + ' ' + [string]$invFi.Length + ' bytes') -PropertyType String -Force -ErrorAction Stop | Out-Null",
            "if ([string]$invOp.description -ne '') { New-ItemProperty -LiteralPath $invKeyH -Name 'Description' -Value ([string]$invOp.description) -PropertyType String -Force -ErrorAction Stop | Out-Null }",
            // the SHA256 twin lives in a subkey of the rule, exactly as a real rule carries it (measured)
            "if ($invH2 -ne '') { $invKeyS = (Join-Path $invKeyH 'SHA256'); New-Item -Path $invKeyS -Force -ErrorAction Stop | Out-Null; $invB2 = @(); for ($invJ = 0; $invJ -lt $invH2.Length; $invJ += 2) { $invB2 += [Convert]::ToByte($invH2.Substring($invJ, 2), 16) }; New-ItemProperty -LiteralPath $invKeyS -Name 'ItemData' -Value ([byte[]]$invB2) -PropertyType Binary -Force -ErrorAction Stop | Out-Null; New-ItemProperty -LiteralPath $invKeyS -Name 'HashAlg' -Value " + obj.SR_HASH_ALG.sha256 + " -PropertyType DWord -Force -ErrorAction Stop | Out-Null }",
            "$invOk = $true; $invNote = ('hash rule ' + $invNewH + ' created at level ' + [string]$invOp.level + ' (SHA1 ' + $invH1.Substring(0, 12) + '...) - to undo, delete that rule')",
            "}",
            "}",
            "}",
            "elseif ($invKind -eq 'srp_del') {",            "$invTg = ('SRP ' + [string]$invOp.level + '\\' + [string]$invOp.kind + ' -> ' + [string]$invOp.guid)",
            "$invKindDir = 'Paths'; if ([string]$invOp.kind -eq 'hashes') { $invKindDir = 'Hashes' }; if ([string]$invOp.kind -eq 'zones') { $invKindDir = 'Internet Sites' }",
            "$invDelKey = (Join-Path (Join-Path (Join-Path $invSrpRoot ([string]$invOp.level)) $invKindDir) ('{' + [string]$invOp.guid + '}'))",
            "if (-not (Test-Path -LiteralPath $invDelKey)) { $invErr = 'this rule is not there - read the restrictions again' }",
            "else {",
            // deleting the Unrestricted rule that covers the agent while the default level is Disallowed locks the
            // device out just as surely as adding a Disallowed rule would
            "$invWasCover = (& $invPathHits ([string](Get-Item -LiteralPath $invDelKey).GetValue('ItemData')) $invAgent)",
            "if (([string]$invOp.level -eq '262144') -and ($invOut.srpDefault -eq '0') -and $invWasCover) { $invErr = ('the default level of this device is Disallowed and this Unrestricted rule is what still lets the agent (' + $invAgent + ') run - deleting it would cut the only way back, so it is refused') }",
            "else { $invOldData = [string](Get-Item -LiteralPath $invDelKey).GetValue('ItemData'); & $invMustWrite; Remove-Item -LiteralPath $invDelKey -Recurse -Force -ErrorAction Stop; $invOk = $true; $invNote = ('rule deleted; it was ' + $invOldData + ' - to undo, create the same rule again') }",
            "}",
            "}",
            // ---- AppLocker: read the LOCAL policy, change ONE thing in it, test the result against the agent,
            // and only then apply it. The local policy needs rights the effective one does not (measured), and a
            // change is refused when it cannot be read - replacing rules this plugin has not seen is not safe.
            "elseif ($invKind -like 'al_*') {",
            "$invTg = ('AppLocker ' + [string]$invOp.collection + ' -> ' + $invKind)",
            "$invLoc = ''",
            "try { $invLoc = [string](Get-AppLockerPolicy -Local -Xml -ErrorAction Stop) } catch { $invErr = ('the LOCAL AppLocker policy could not be read (' + [string]$_.Exception.Message + '), so it is not changed - replacing rules this plugin has not seen would be a guess') }",
            "if (($invErr -eq '') -and ($invTDir -eq $null)) { $invErr = 'no protected folder for the candidate policy on this device - the run was not started (a candidate in a world-writable folder could be swapped before it is applied)' }",
            "if ($invErr -eq '') {",
            "if ($invLoc -eq '') { $invLoc = '<AppLockerPolicy Version=\"1\" />' }",
            "$invX = New-Object System.Xml.XmlDocument",
            "$invX.LoadXml($invLoc)",
            "$invCol = 'Exe'; if ([string]$invOp.collection -eq 'dll') { $invCol = 'Dll' }; if ([string]$invOp.collection -eq 'msi') { $invCol = 'Msi' }; if ([string]$invOp.collection -eq 'script') { $invCol = 'Script' }; if ([string]$invOp.collection -eq 'appx') { $invCol = 'Appx' }",
            "$invRc = $invX.SelectSingleNode(\"//RuleCollection[@Type='\" + $invCol + \"']\")",
            "if ($invRc -eq $null) { $invRc = $invX.CreateElement('RuleCollection'); $invRc.SetAttribute('Type', $invCol); $invRc.SetAttribute('EnforcementMode', 'NotConfigured'); [void]$invX.DocumentElement.AppendChild($invRc) }",
            "$invAct = 'Allow'; if ([string]$invOp.action -eq 'deny') { $invAct = 'Deny' }",
            "$invEsc = { param($t) [System.Security.SecurityElement]::Escape([string]$t) }",
            "if ($invKind -eq 'al_mode') {",
            "$invMd = 'NotConfigured'; if ([string]$invOp.mode -eq 'auditonly') { $invMd = 'AuditOnly' }; if ([string]$invOp.mode -eq 'enabled') { $invMd = 'Enabled' }",
            "$invTg = ('AppLocker ' + $invCol + ' enforcement -> ' + $invMd)",
            "$invOldMode = [string]$invRc.GetAttribute('EnforcementMode')",
            "$invRc.SetAttribute('EnforcementMode', $invMd)",
            // switching a collection to Enabled or AuditOnly makes its rules real, so the agent is tested against
            // the result exactly like for a new rule
            "$invNote = ('was ' + $invOldMode)",
            "}",
            "elseif ($invKind -eq 'al_del') {",
            "$invRu = $invX.SelectSingleNode(\"//RuleCollection[@Type='\" + $invCol + \"']//*[self::FilePathRule or self::FilePublisherRule or self::FileHashRule][@Id='\" + [string]$invOp.ruleId + \"']\")",
            "$invTg = ('AppLocker ' + $invCol + ' rule -> ' + [string]$invOp.ruleId)",
            "if ($invRu -eq $null) { $invErr = 'this rule is not in the local policy of this device - read the restrictions again' }",
            "else { $invNote = ('deleted the rule \"' + [string]$invRu.GetAttribute('Name') + '\" (' + [string]$invRu.GetAttribute('Action') + ')'); [void]$invRu.ParentNode.RemoveChild($invRu) }",
            "}",
            "else {",
            "$invId = [string]([Guid]::NewGuid().ToString('D'))",
            "$invNm = & $invEsc ([string]$invOp.name)",
            "$invDs = & $invEsc ([string]$invOp.description)",
            "$invCond = ''",
            "$invElem = 'FilePathRule'",
            "if ($invKind -eq 'al_add_path') { $invCond = (\"<Conditions><FilePathCondition Path='\" + (& $invEsc ([string]$invOp.path)) + \"' /></Conditions>\") }",
            "elseif ($invKind -eq 'al_add_hash') {",
            "if (-not (Test-Path -LiteralPath ([string]$invOp.file))) { $invErr = ('no such file on this device: ' + [string]$invOp.file) }",
            "else {",
            // the hash MUST come from Get-AppLockerFileInformation, not from Get-FileHash: measured on the same
            // file, AppLocker answers 0x2C486E04... where Get-FileHash answers 0x2D0B3948... - AppLocker compares
            // its own PE digest, so a rule built from Get-FileHash would be accepted by the schema and match
            // nothing, forever. The Data attribute needs the 0x prefix and the condition needs a FileHash CHILD.
            "$invInfH = $null; try { $invInfH = Get-AppLockerFileInformation -Path ([string]$invOp.file) -ErrorAction Stop } catch { }",
            "$invHx = ''; if ($invInfH -ne $null) { $invHx = [string]$invInfH.Hash }",
            "$invSp = $invHx.IndexOf(' '); if ($invSp -gt 0) { $invHx = $invHx.Substring($invSp + 1) }",
            "if ($invHx -eq '') { $invErr = 'AppLocker reports no hash for that file, so no hash rule can be built from it' }",
            "else {",
            "if ($invHx -notlike '0x*') { $invHx = ('0x' + $invHx) }",
            "$invLen = [int64](Get-Item -LiteralPath ([string]$invOp.file)).Length",
            "$invElem = 'FileHashRule'",
            "$invCond = (\"<Conditions><FileHashCondition><FileHash Type='SHA256' Data='\" + $invHx + \"' SourceFileName='\" + (& $invEsc ([string](Split-Path ([string]$invOp.file) -Leaf))) + \"' SourceFileLength='\" + $invLen + \"' /></FileHashCondition></Conditions>\")",
            "}",
            "}",
            "}",
            "elseif ($invKind -eq 'al_add_publisher') {",
            "if (-not (Test-Path -LiteralPath ([string]$invOp.file))) { $invErr = ('no such file on this device: ' + [string]$invOp.file) }",
            "else {",
            // the publisher string comes FROM THE FILE (measured: Get-AppLockerFileInformation answers it without
            // administrator rights), never from something an admin typed. Its form is
            // <certificate subject>\<product>\<binary>,<version> and the rule needs exactly those four parts:
            // measured against the schema validator AND against the file, a PublisherName holding the WHOLE
            // string is accepted but matches nothing - only the subject alone matches.
            "$invInf = $null; try { $invInf = Get-AppLockerFileInformation -Path ([string]$invOp.file) -ErrorAction Stop } catch { }",
            "$invPubRaw = ''; if ($invInf -ne $null) { $invPubRaw = [string]$invInf.Publisher }",
            "if ($invPubRaw -eq '') { $invErr = 'that file carries no publisher information (it is not signed), so no publisher rule can be built from it - use a path or a hash rule instead' }",
            "else {",
            "$invPub = $invPubRaw; $invVer = ''",
            "$invCm = $invPub.LastIndexOf(',')",
            "if ($invCm -gt 0) { $invVer = $invPub.Substring($invCm + 1); $invPub = $invPub.Substring(0, $invCm) }",
            "$invParts = @($invPub -split '\\\\')",
            "if ($invParts.Count -lt 3) { $invErr = ('the publisher string of that file does not carry a product and a binary name (' + $invPubRaw + '), so no publisher rule can be built from it') }",
            "else {",
            "$invSubject = [string]$invParts[0]; $invProd = [string]$invParts[1]; $invBin = [string]$invParts[2]",
            "if ($invVer -eq '') { $invVer = '*' }",
            "$invLo = [string]$invOp.lowVersion; if ($invLo -eq '') { $invLo = $invVer }",
            "$invHi = [string]$invOp.highVersion; if ($invHi -eq '') { $invHi = '*' }",
            "$invElem = 'FilePublisherRule'",
            "$invCond = (\"<Conditions><FilePublisherCondition PublisherName='\" + (& $invEsc $invSubject) + \"' ProductName='\" + (& $invEsc $invProd) + \"' BinaryName='\" + (& $invEsc $invBin.ToUpper()) + \"'><BinaryVersionRange LowSection='\" + (& $invEsc $invLo) + \"' HighSection='\" + (& $invEsc $invHi) + \"' /></FilePublisherCondition></Conditions>\")",
            "$invTg = ('AppLocker ' + $invCol + ' publisher rule -> ' + $invBin)",
            "}",
            "}",
            "}",
            "}",
            "if ($invErr -eq '') {",
            "$invFrag = $invX.CreateDocumentFragment()",
            "$invFrag.InnerXml = (\"<\" + $invElem + \" Id='\" + $invId + \"' UserOrGroupSid='\" + [string]$invOp.sid + \"' Action='\" + $invAct + \"' Name='\" + $invNm + \"' Description='\" + $invDs + \"'>\" + $invCond + \"</\" + $invElem + \">\")",
            "[void]$invRc.AppendChild($invFrag)",
            "$invTg = ('AppLocker ' + $invCol + ' ' + $invElem + ' ' + $invAct + ' -> ' + [string]$invOp.name)",
            "$invNote = ('rule ' + $invId + ' added')",
            "}",
            "}",
            // the candidate is written, TESTED against the agent, and only then applied
            "if ($invErr -eq '') {",
            "$invCand = (Join-Path $invTDir ('invsr-cand-' + [string]([Guid]::NewGuid().ToString('N')).Substring(0, 8) + '.xml'))",
            "try { $invX.Save($invCand) } catch { $invErr = ('the candidate policy could not be written: ' + [string]$_.Exception.Message) }",
            "if ($invErr -eq '') {",
            "$invDec = $null",
            "try { $invDec = Test-AppLockerPolicy -XmlPolicy $invCand -Path $invAgent -User '" + obj.SR_SID_EVERYONE + "' -ErrorAction Stop } catch { $invErr = ('the candidate policy could not be tested: ' + [string]$_.Exception.Message) }",
            "if (($invErr -eq '') -and ($invDec -ne $null)) {",
            "$invDc = [string]$invDec.PolicyDecision",
            // measured verdicts: Allowed, AllowedByDefault, Denied - anything starting with Denied is a lock-out
            "if ($invDc.ToLower().StartsWith('denied')) { $invErr = ('this change would BLOCK the agent that runs it (' + $invAgent + '): the candidate policy answers \"' + $invDc + '\"' + $(if ([string]$invDec.MatchingRule -ne '') { ' through the rule \"' + [string]$invDec.MatchingRule + '\"' } else { '' }) + ' - nothing was applied, because that would cut the only way back to the device') }",
            "}",
            // the candidate is deleted in a FINALLY block: the rights gate throws, and a throw must not leave a
            // policy file behind in the protected folder (measured: it did)
            "try { if ($invErr -eq '') { & $invMustWrite; Set-AppLockerPolicy -XmlPolicy $invCand -ErrorAction Stop; $invOk = $true } } finally { try { Remove-Item -LiteralPath $invCand -Force -ErrorAction Stop } catch { } }",
            "}",
            "}",
            "}",
            "}",
            "else { $invErr = 'this operation is not one of the ten this engine offers' }",
            "} catch { if ($invErr -eq '') { $invErr = [string]$_.Exception.Message } }",
            "$invOut.results += @{ op = $invKind; target = $invTg; ok = $invOk; error = $invErr; note = $invNote } }",
            obj.srAnswer(),
            'Stop-Transcript | Out-Null'
        ]).join(String.fromCharCode(10));
    };

    // ---- transport, storage ----

    /** @brief Append a line to the restriction log (rotated ~5 MB). Run kinds, rule names and outcomes. */
    obj.srLog = function (line) {
        try {
            var dir = path.dirname(obj.srLogPath);
            if (!fs.existsSync(dir)) { fs.mkdirSync(dir, { recursive: true }); }
            try { if (fs.existsSync(obj.srLogPath) && (fs.statSync(obj.srLogPath).size > 5 * 1024 * 1024)) { fs.renameSync(obj.srLogPath, obj.srLogPath + '.old'); } } catch (e) { }
            fs.appendFileSync(obj.srLogPath, new Date().toISOString() + ' ' + String(line).replace(/\r?\n/g, ' ') + String.fromCharCode(10));
        } catch (e) { }
    };

    obj.srLoadResults = function () {
        obj.srResults = {};
        try {
            if (fs.existsSync(obj.srResultsPath)) {
                var d = JSON.parse(fs.readFileSync(obj.srResultsPath, 'utf8'));
                if (d && typeof d === 'object' && !Array.isArray(d)) { obj.srResults = d; }
            }
        } catch (e) { obj.srResults = {}; }
    };
    obj.srSaveResults = function () {
        try { fs.writeFileSync(obj.srResultsPath, JSON.stringify(obj.srResults, null, 2)); } catch (e) { }
    };

    /** @brief True when a node currently has a restriction run in flight. */
    obj.srIsBusy = function (nodeid) { return (nodeid != null) && (obj.srPending != null) && (obj.srPending[nodeid] != null); };

    /** @brief The platform a restriction run may target: Windows only - neither SRP nor AppLocker exists elsewhere. */
    obj.srPlatformOf = function (node) {
        var p = '';
        try { p = obj.osPlatformOf(node); } catch (e) { p = ''; }
        return (p === 'windows') ? 'windows' : '';
    };

    /**
     * @brief Send a restriction script to one online, idle WINDOWS node.
     * @param {string} nodeid - The node id.
     * @param {string} script - The generated PowerShell source.
     * @param {string} kind - 'list' | 'test' | 'apply'.
     * @returns {object} { started, sid } | { busy: true } | { error }.
     */
    obj.srDispatch = function (nodeid, script, kind) {
        try {
            var ws = obj.meshServer.webserver;
            if (!obj.routeHookInstalled) { try { obj.installRouteHook(); } catch (e) { } }
            var agent = (ws != null && ws.wsagents != null) ? ws.wsagents[nodeid] : null;
            if ((agent == null) || (typeof agent.send !== 'function')) { return { error: 'offline' }; }
            if ((obj.srPending[nodeid] != null) || (obj.gpPending != null && obj.gpPending[nodeid] != null) ||
                (obj.shPending != null && obj.shPending[nodeid] != null) ||
                (obj.svcPending != null && obj.svcPending[nodeid] != null) ||
                (obj.staPending != null && obj.staPending[nodeid] != null) ||
                (obj.tskPending != null && obj.tskPending[nodeid] != null) || (obj.netPending != null && obj.netPending[nodeid] != null) ||
                (obj.luPending != null && obj.luPending[nodeid] != null) || (obj.syPending != null && obj.syPending[nodeid] != null) ||
                (obj.licPending != null && obj.licPending[nodeid] != null) || (obj.rbPending != null && obj.rbPending[nodeid] != null) ||
                (obj.wuPending != null && obj.wuPending[nodeid] != null) || (obj.devPending != null && obj.devPending[nodeid] != null) ||
                (obj.wgPending != null && obj.wgPending[nodeid] != null) || (obj.osPending != null && obj.osPending[nodeid] != null) ||
                (obj.swPending != null && obj.swPending[nodeid] != null) ||
                (obj.prPending != null && obj.prPending[nodeid] != null)) { return { busy: true }; }
            var sid = obj.SR_SESSION_PREFIX + obj.safeNodeDir(nodeid);
            var entry = { nodeid: nodeid, sid: sid, since: Date.now(), kind: kind, platform: 'windows' };
            entry.timer = setTimeout(function () { obj.srTimeout(entry); }, obj.srTimeoutMs(kind));
            obj.srPending[nodeid] = entry;
            var cmd = { action: 'runcommands', type: 1, cmds: obj.wgTransport(script, obj.lowPriorityKind(kind)), runAsUser: 0, reply: true, sessionid: sid, responseid: sid };
            try { agent.send(JSON.stringify(cmd)); }
            catch (ex) { clearTimeout(entry.timer); delete obj.srPending[nodeid]; return { error: 'send-failed: ' + ex.message }; }
            return { started: true, sid: sid };
        } catch (e) { return { error: e.message }; }
    };

    /**
     * @brief Shape one device answer into the stored record, field by field and length-capped. Which fields are
     * new depends on the run kind, so a test never wipes the listing and an apply never wipes either.
     * @param {object|null} data - The decoded answer, or null when it did not parse.
     * @param {object} entry - The pending-session entry (carries the kind).
     * @returns {object} The record to store.
     */
    obj.srShape = function (data, entry) {
        var kind = String((entry && entry.kind) || 'list');
        var s = function (v, max) { return (typeof v === 'string') ? v.substring(0, max) : (v == null ? '' : String(v).substring(0, max)); };
        var i = function (v) { var n = parseInt(v, 10); return isNaN(n) ? 0 : n; };
        var b = function (v) { return (v === true) || (v === 'true'); };
        var rec = { time: new Date().toISOString(), kind: kind, platform: 'windows' };
        if (data == null) {
            rec.error = 'unparsable';
            rec.srpRules = {}; rec.alRules = []; rec.events = []; rec.tests = []; rec.results = [];
            return rec;
        }
        rec.admin = b(data.admin);
        rec.runAs = s(data.runAs, 200);
        rec.agentPath = s(data.agentPath, 500);
        if (kind === 'list') {
            rec.srpExists = b(data.srpExists);
            rec.srpCount = i(data.srpCount);
            var rt = (data.srpRoot && typeof data.srpRoot === 'object') ? data.srpRoot : {};
            rec.srpRoot = {
                defaultLevel: s(rt.DefaultLevel != null ? rt.DefaultLevel : rt.defaultlevel, 10),
                policyScope: s(rt.PolicyScope != null ? rt.PolicyScope : rt.policyscope, 10),
                transparentEnabled: s(rt.TransparentEnabled != null ? rt.TransparentEnabled : rt.transparentenabled, 10),
                authenticodeEnabled: s(rt.authenticodeenabled != null ? rt.authenticodeenabled : rt.AuthenticodeEnabled, 10),
                executableTypes: s(rt.ExecutableTypes != null ? rt.ExecutableTypes : rt.executabletypes, 600)
            };
            rec.srpRules = {};
            var rr = (data.srpRules && typeof data.srpRules === 'object') ? data.srpRules : {};
            Object.keys(rr).forEach(function (k) {
                if (!/^\d+\|(Paths|Hashes|Internet Sites)$/.test(k)) { return; }
                rec.srpRules[k.substring(0, 40)] = (Array.isArray(rr[k]) ? rr[k] : []).slice(0, obj.SR_MAX_RULES).map(function (x) {
                    return {
                        guid: s(x && x.guid, 60), level: s(x && x.level, 10), kind: s(x && x.kind, 20),
                        description: s(x && x.description, 300), itemData: s(x && x.itemData, 500),
                        saferFlags: s(x && x.saferFlags, 20), lastModified: s(x && x.lastModified, 40),
                        friendlyName: s(x && x.friendlyName, 400), itemSize: s(x && x.itemSize, 20),
                        hashAlg: s(x && x.hashAlg, 20), sha256: s(x && x.sha256, 80)
                    };
                });
            });
            rec.alEffectiveLen = i(data.effectiveLen != null ? data.effectiveLen : (data.alEffective || '').length);
            rec.alEffectiveError = s(data.alEffectiveError, 300);
            rec.alLocalError = s(data.alLocalError, 300);
            rec.alCollections = Array.isArray(data.alCollections) ? data.alCollections.slice(0, 12).map(function (c) {
                return { type: s(c && c.type, 20), mode: s(c && c.mode, 20), count: i(c && c.count) };
            }) : [];
            rec.alRules = Array.isArray(data.alRules) ? data.alRules.slice(0, obj.SR_MAX_RULES).map(function (x) {
                return {
                    collection: s(x && x.collection, 20), mode: s(x && x.mode, 20), id: s(x && x.id, 60),
                    name: s(x && x.name, 300), description: s(x && x.description, 400), action: s(x && x.action, 10),
                    sid: s(x && x.sid, 60), ruleType: s(x && x.ruleType, 30), condition: s(x && x.condition, 500)
                };
            }) : [];
            var ap = (data.appid && typeof data.appid === 'object') ? data.appid : {};
            rec.appid = { name: s(ap.name, 40), state: s(ap.state, 30), startMode: s(ap.startMode, 30), startName: s(ap.startName, 120) };
            rec.events = Array.isArray(data.events) ? data.events.slice(0, obj.SR_MAX_EVENTS).map(function (e) {
                return { time: s(e && e.time, 40), id: i(e && e.id), level: i(e && e.level), log: s(e && e.log, 80), message: s(e && e.message, 320) };
            }) : [];
            rec.eventError = s(data.eventError, 300);
            rec.listTime = rec.time;
        }
        if (kind === 'test') {
            rec.tests = Array.isArray(data.tests) ? data.tests.slice(0, obj.SR_MAX_TEST_FILES).map(function (t) {
                return {
                    file: s(t && t.file, 500), exists: b(t && t.exists), alDecision: s(t && t.alDecision, 40),
                    alRule: s(t && t.alRule, 300), alError: s(t && t.alError, 300), srpDecision: s(t && t.srpDecision, 200),
                    srpRule: s(t && t.srpRule, 500), srpLevel: s(t && t.srpLevel, 10), sha1: s(t && t.sha1, 64), sha256: s(t && t.sha256, 80)
                };
            }) : [];
            rec.srpDefault = s(data.srpDefault, 10);
            rec.srpExists = b(data.srpExists);
            rec.testTime = rec.time;
        }
        rec.results = Array.isArray(data.results) ? data.results.slice(0, obj.SR_MAX_OPS).map(function (r) {
            return { op: s(r && r.op, 20), target: s(r && r.target, 500), ok: b(r && r.ok), error: s(r && r.error, 500), note: s(r && r.note, 600) };
        }) : [];
        if (data.error) { rec.error = s(data.error, 400); }
        return rec;
    };

    /** @brief Answer of a restriction session (consumed by lib/collector.js). */
    obj.srHandleResponse = function (nodeid, command) {
        var entry = obj.srPending[nodeid];
        if (entry == null) { return; }
        if (entry.timer) { clearTimeout(entry.timer); }
        delete obj.srPending[nodeid];
        var text = (typeof command.result === 'string') ? command.result : JSON.stringify(command.result || '');
        var data = obj.wgPayloadFromTextB64(text, obj.SR_MARKER);
        if ((data == null) && (typeof entry.cbuf === 'string')) { data = obj.wgPayloadFromTextB64(entry.cbuf, obj.SR_MARKER); }
        var key = obj.safeNodeDir(nodeid);
        var prev = obj.srResults[key];
        if (data == null) {
            // A reply that could not be parsed KEEPS the last good read and says why. Erasing twelve measured
            // rules because one answer was garbled would be the same lie this engine refuses everywhere else:
            // "nothing was read" must never be reported as "nothing is configured" (the timeout does the same).
            var bad = Object.assign({}, prev || {}, {
                time: new Date().toISOString(), kind: String(entry.kind || 'list'), platform: 'windows',
                error: (text.indexOf(obj.SR_MARKER) >= 0) ? 'unparsable' : 'no-marker'
            });
            obj.srResults[key] = bad;
            obj.srSaveResults();
            obj.srLog(nodeid + ' - ' + (entry.kind || 'list') + ': the answer could not be read (' + bad.error + '), so the last read of this device is kept');
            return;
        }
        var rec = obj.srShape(data, entry);
        // only what this run produced is new; the rest is carried over, so a test never wipes the listing
        if (prev) {
            if (entry.kind !== 'list') {
                ['srpExists', 'srpCount', 'srpRoot', 'srpRules', 'alEffectiveLen', 'alEffectiveError', 'alLocalError',
                    'alCollections', 'alRules', 'appid', 'events', 'eventError', 'listTime'].forEach(function (f) {
                        if (rec[f] === undefined) { rec[f] = prev[f]; }
                    });
            }
            if (entry.kind !== 'test') { ['tests', 'srpDefault', 'testTime'].forEach(function (f) { if (rec[f] === undefined) { rec[f] = prev[f]; } }); }
            if ((entry.kind !== 'apply') && Array.isArray(prev.results) && (rec.results || []).length === 0) { rec.results = prev.results; }
            if (rec.agentPath === '' && prev.agentPath) { rec.agentPath = prev.agentPath; }
        }
        obj.srResults[key] = rec;
        obj.srSaveResults();
        var okCount = (rec.results || []).filter(function (x) { return x.ok; }).length;
        // the log names the run kind, the counts and the actor - never a rule pattern or a file path, because a
        // restriction rule names exactly the programs an organisation does not want running
        var counted = (entry.kind === 'list')
            ? ((rec.srpCount || 0) + ' SRP rule(s), ' + (rec.alRules || []).length + ' AppLocker rule(s)')
            : ((entry.kind === 'test')
                ? ((rec.tests || []).length + ' file(s) tested')
                : (okCount + '/' + (rec.results || []).length + ' operation(s) ok'));
        obj.srLog(nodeid + ' - ' + (entry.kind || 'list') + ': ' + counted + (rec.error ? (' error=' + rec.error) : ''));
        obj.wgRaiseNodeEvent(nodeid, 'Software restrictions: ' + (entry.kind === 'list'
            ? ((rec.srpCount || 0) + ' SRP and ' + (rec.alRules || []).length + ' AppLocker rule(s) listed.')
            : (entry.kind === 'test'
                ? ((rec.tests || []).length + ' file(s) checked against the policy of this device.')
                : (okCount + ' of ' + (rec.results || []).length + ' operation(s) succeeded.'))));
    };

    /** @brief Watchdog for a restriction session that never answered - it never erases what was measured before. */
    obj.srTimeout = function (entry) {
        if ((entry == null) || (obj.srPending[entry.nodeid] !== entry)) { return; }
        delete obj.srPending[entry.nodeid];
        var key = obj.safeNodeDir(entry.nodeid);
        var prev = obj.srResults[key] || {};
        obj.srResults[key] = Object.assign({}, prev, {
            time: new Date().toISOString(), kind: String(entry.kind || ''), platform: 'windows', error: 'timeout'
        });
        obj.srSaveResults();
        obj.srLog(entry.nodeid + ' - no answer within the timeout of a ' + (entry.kind || 'list') + ' run');
    };

    // ---- handlers ----

    /** @brief POST sr_status: every Windows device with the counts of its stored restriction state. */
    obj.srStatusHandler = function (req, res, user) {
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
                            if (!obj.srPlatformOf(nd)) { continue; }
                            var e = obj.srResults[obj.safeNodeDir(nd._id)];
                            var dis = 0, unr = 0;
                            if (e && e.srpRules) {
                                Object.keys(e.srpRules).forEach(function (k) {
                                    var n = (e.srpRules[k] || []).length;
                                    if (k.indexOf('0|') === 0) { dis += n; }
                                    if (k.indexOf('262144|') === 0) { unr += n; }
                                });
                            }
                            var deny = 0;
                            if (e && Array.isArray(e.alRules)) { deny = e.alRules.filter(function (r) { return String(r.action || '').toLowerCase() === 'deny'; }).length; }
                            devices.push({
                                id: nd._id, host: obj.getHostName(nd), given: (typeof nd.name === 'string') ? nd.name.trim() : '',
                                group: meshNames[nd.meshid] || nd.meshid || '', os: String(nd.osdesc || '').substring(0, 120), platform: 'windows',
                                online: (ws != null && ws.wsagents != null && ws.wsagents[nd._id] != null),
                                last: e ? {
                                    time: e.time, listTime: e.listTime || e.time,
                                    srpExists: !!e.srpExists, srpCount: e.srpCount || 0, srpDisallowed: dis, srpUnrestricted: unr,
                                    srpDefault: (e.srpRoot && e.srpRoot.defaultLevel) || '',
                                    alRules: (e.alRules || []).length, alDeny: deny,
                                    alMode: (function () { var m = []; (e.alCollections || []).forEach(function (c) { if (c.mode && c.mode !== 'NotConfigured') { m.push(c.type + '=' + c.mode); } }); return m.join(','); })(),
                                    alLocalError: e.alLocalError || '', appidState: (e.appid && e.appid.state) || '',
                                    agentKnown: !!e.agentPath, admin: (e.admin === true), runAs: e.runAs || '',
                                    testTime: e.testTime || '', ops: (e.results || []).length, error: e.error || ''
                                } : null,
                                pending: obj.srPending[nd._id] ? { since: obj.srPending[nd._id].since, kind: obj.srPending[nd._id].kind || '' } : null
                            });
                        }
                    }
                    send({ devices: devices, running: Object.keys(obj.srPending || {}).length > 0 });
                });
            });
        } catch (e) { send({ error: e.message }); }
    };

    /** @brief POST sr_get: the STORED restriction state of one device - no device traffic. */
    obj.srGetHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var nodeid = String((req.body || {}).nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var e = obj.srResults[obj.safeNodeDir(nodeid)] || null;
        var p = obj.srPending[nodeid];
        send({ nodeId: nodeid, data: e, pending: p ? { since: p.since, kind: p.kind || '' } : null });
    };

    /**
     * @brief The gate every single-device run passes: a valid id, a known undeleted node, and Windows.
     * @returns {function} A function that takes the rest of the handler body.
     */
    obj.srOneDevice = function (body, send, run) {
        var nodeid = String((body || {}).nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            if (!obj.srPlatformOf(docs[0])) { return send({ error: 'Software restriction policies and AppLocker are Windows facilities - a Linux device has neither.' }); }
            run(nodeid, docs[0]);
        });
    };

    /** @brief POST sr_list: dispatch the read-only listing of SRP and AppLocker. */
    obj.srListHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        obj.srOneDevice(req.body || {}, send, function (nodeid) {
            var r = obj.srDispatch(nodeid, obj.srBuildListScript(), 'list');
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: 'Another task is running on this device - try again later.' }); }
            obj.srLog(nodeid + ' - list dispatched by ' + ((user && user.name) || '?'));
            send({ started: true });
        });
    };

    /** @brief POST sr_test: ask the device whether given programs would be allowed to run (read-only). */
    obj.srTestHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var files = obj.srCleanTestFiles(body.files);
        if (files == null) {
            return send({ error: 'Name at least one file: an absolute path on that device, at most ' + obj.SR_MAX_TEST_FILES + ', no wildcards.' });
        }
        obj.srOneDevice(body, send, function (nodeid) {
            var r = obj.srDispatch(nodeid, obj.srBuildTestScript(files), 'test');
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: 'Another task is running on this device - try again later.' }); }
            // the file names are the interesting part of a test, but they are also the programs an organisation
            // restricts - so the log records the COUNT, not the paths
            obj.srLog(nodeid + ' - test dispatched by ' + ((user && user.name) || '?') + ': ' + files.length + ' file(s)');
            send({ started: true, files: files.length, slow: true });
        });
    };

    /** @brief POST sr_apply: create, change or delete rules on ONE device (typed device name required). */
    obj.srApplyHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var ops = obj.srSanitizeOps(body.ops);
        if (ops == null) {
            return send({ error: 'The operation list is unusable - nothing was sent to the device. Allowed are the ten operations of this engine (SRP: default level, flag, path rule, hash rule, delete; AppLocker: path, publisher and hash rule, delete, enforcement mode), a level of 0, 131072 or 262144, a rule path under the SRP root or an AppLocker collection, and an identity as a SID. A BLOCKING rule (level 0, or deny) on Windows own folders - %SystemRoot%, the Program Files folders, C:\\Windows, C:\\ProgramData - is refused, because it would stop Windows itself.' });
        }
        obj.srOneDevice(body, send, function (nodeid, node) {
            var want = String((typeof node.name === 'string' && node.name.trim() !== '') ? node.name.trim() : (node.rname || node.name || ''));
            var got = String(body.confirm || '').trim();
            if (got.toLowerCase() !== String(want).toLowerCase()) {
                return send({ error: 'Confirmation does not match the device name - nothing was sent to the device.' });
            }
            var r = obj.srDispatch(nodeid, obj.srBuildApplyScript(ops), 'apply');
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: 'Another task is running on this device - try again later.' }); }
            // the log names the operation and its kind, never a rule pattern or a file path
            obj.srLog(nodeid + ' - apply dispatched by ' + ((user && user.name) || '?') + ' (device name confirmed): ' +
                ops.map(function (o) { return o.op; }).join(','));
            send({ started: true, ops: ops.length });
        });
    };

    /**
     * @brief The node ids of a bulk request, validated one by one (a comma separated list of DEVICE ids - not
     * obj.parseMeshIds, which parses locations).
     * @param {*} v - The raw nodeIds field.
     * @returns {Array<string>}
     */
    obj.srBulkNodeIds = function (v) {
        var out = [];
        String(v == null ? '' : v).split(',').forEach(function (x) {
            var id = String(x || '').trim();
            if (!/^node\/[^:]{1,100}$/.test(id)) { return; }
            if (out.indexOf(id) < 0) { out.push(id); }
        });
        return out;
    };

    /**
     * @brief The shared body of a bulk run: ONE definition to every selected online Windows device, one run each.
     * Offline, non-Windows and busy devices are reported in `skipped` with a reason and are never queued.
     */
    obj.srBulkRun = function (nodeIds, build, kind, done) {
        var ids = (nodeIds || []).slice(0, obj.SR_MAX_BULK + 1);
        if (ids.length < 1) { return done({ error: 'No usable device was selected.' }); }
        if (ids.length > obj.SR_MAX_BULK) { return done({ error: 'At most ' + obj.SR_MAX_BULK + ' devices per bulk run.' }); }
        obj.db.GetAllType('node', function (err, nodes) {
            var byId = {};
            if (!err && nodes) { for (var k = 0; k < nodes.length; k++) { if (nodes[k] && nodes[k]._id) { byId[nodes[k]._id] = nodes[k]; } } }
            var started = [], skipped = [];
            for (var j = 0; j < ids.length; j++) {
                var nd = byId[ids[j]];
                if ((nd == null) || (nd.deleted != null)) { skipped.push({ node: ids[j], reason: 'unknown device' }); continue; }
                if (!obj.srPlatformOf(nd)) { skipped.push({ node: ids[j], reason: 'not a Windows device' }); continue; }
                var r = obj.srDispatch(ids[j], build(nd), kind);
                if (r.error) { skipped.push({ node: ids[j], reason: (r.error === 'offline') ? 'offline' : r.error }); continue; }
                if (r.busy) { skipped.push({ node: ids[j], reason: 'busy with another task' }); continue; }
                started.push(ids[j]);
            }
            done({ started: started.length, devices: started, skipped: skipped });
        });
    };

    /**
     * @brief POST sr_bulk_apply: write ONE rule definition to every selected device, one run per device. The issue
     * asks for bulk enforcement, and this is the shape that keeps it reviewable: a single operation, an explicit
     * acknowledgement, and one result per device. The lock-out guard still runs on EVERY device, against that
     * device's own agent executable - a bulk run is not a way around it.
     */
    obj.srBulkApplyHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        if (String(body.riskAck || '') !== 'true') {
            return send({ error: 'A bulk change to what programs may run needs an explicit acknowledgement - it is applied to every selected device.' });
        }
        // the definition travels as JSON TEXT, exactly like the `ops` list of a per-device run does (the panel
        // posts urlencoded form fields) - accepting only an object here refused every bulk run, whatever it said
        var rawOp = body.op;
        if (typeof rawOp === 'string') { try { rawOp = JSON.parse(rawOp); } catch (e) { rawOp = null; } }
        var op = obj.srSanitizeOp((rawOp != null && typeof rawOp === 'object') ? rawOp : null);
        if (op == null) {
            return send({ error: 'This rule definition is unusable: one of the ten operations, with a level of 0/131072/262144 or an AppLocker collection, an identity as a SID, and a path or file that fits the operation.' });
        }
        obj.srBulkRun(obj.srBulkNodeIds(body.nodeIds), function () { return obj.srBuildApplyScript([op]); }, 'apply', function (r) {
            if (r.error) { return send({ error: r.error }); }
            obj.srLog('bulk apply dispatched by ' + ((user && user.name) || '?') + ': ' + op.op + ' on ' + r.started +
                ' device(s), ' + (r.skipped || []).length + ' skipped');
            send({ started: r.started, devices: r.devices, skipped: r.skipped, background: true });
        });
    };

    /**
     * @brief POST sr_bulk_test: ask EVERY selected Windows device whether the named programs would run. Read-only:
     * no candidate, no write, so no acknowledgement is asked for. Each device answers into its own sr_get record.
     */
    obj.srBulkTestHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var files = obj.srCleanTestFiles(body.files);
        if (files == null) {
            return send({ error: 'Name at least one file: an absolute path on that device, at most ' + obj.SR_MAX_TEST_FILES + ', no wildcards.' });
        }
        obj.srBulkRun(obj.srBulkNodeIds(body.nodeIds), function () { return obj.srBuildTestScript(files); }, 'test', function (r) {
            if (r.error) { return send({ error: r.error }); }
            obj.srLog('bulk test dispatched by ' + ((user && user.name) || '?') + ': ' + files.length + ' file(s) on ' + r.started +
                ' device(s), ' + (r.skipped || []).length + ' skipped');
            send({ started: r.started, devices: r.devices, skipped: r.skipped, files: files.length, background: true, slow: true });
        });
    };
};
