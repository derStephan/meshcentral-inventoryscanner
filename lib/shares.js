/**
 * @file lib/shares.js
 * @brief Shared folders of a device (issue #17, v6.3.0): list the folders a device shares and WHO may use
 * them, and create, change, remove a share or grant, revoke, block, unblock one identity.
 *
 * Scope decisions, all of them measured on a real Windows 11 (build 26300) before the first line was written.
 * The audit machine had one ordinary share (`Users` -> C:\Users) beside the four built-in ones, which settled
 * every question below with facts instead of assumptions:
 *  - Share facts come from `Get-SmbShare` (MSFT_SmbShare). It answers for a standard user and carries what
 *    `Win32_Share` does not: ShareState, CachingMode, FolderEnumerationMode (the measured values are
 *    `AccessBased`/`Unrestricted`), AvailabilityType (clustered or not), Special, Temporary, CurrentUsers and
 *    the SecurityDescriptor. `Win32_Share` is the fallback for a device without the SmbShare module - there
 *    its `Type` is a BITMASK (measured: 0 = disk, 2147483648 = special disk, 2147483651 = special IPC, i.e.
 *    0x80000000 marks a built-in share and the low bits carry 0/1/3), and the permissions of such a device
 *    are reported as unreadable instead of guessed.
 *  - PERMISSIONS ARE READ FROM THE SDDL, NOT FROM A NAME. `Get-SmbShareAccess` returned the ENGLISH names
 *    (`BUILTIN\Administrators`) for `C$` while it returned the LOCALIZED ones (`Jeder`,
 *    `VORDEFINIERT\Administratoren`) for the share the wizard had created on the same German machine, and the
 *    SID->account translation answers `VORDEFINIERT\Administratoren` for both. So no name can identify a
 *    principal here. The SDDL of `MSFT_SmbShare.SecurityDescriptor` is decoded with .NET
 *    (`Security.AccessControl.RawSecurityDescriptor`, no module needed) and every ACE is keyed by its SID;
 *    a human-readable name is attached as a label only. `Get-SmbShareAccess` is still called - it is the
 *    source of the right name (Full/Change/Read) and a mismatch with the decoded ACE count is reported.
 *  - The right name is derived from the ACCESS MASK, whose values were measured rather than assumed:
 *    GENERIC_ALL = 0x10000000 and FULL_ACCESS = 0x1F01FF (Windows writes GA for its own shares and FA for the
 *    wizard's), 0x1301FF/0x1301BF = change, 0x1200A9 = read, GENERIC_READ = 0x80000000, GENERIC_WRITE =
 *    0x40000000, GENERIC_READ|GENERIC_WRITE = 0xA0000000. Anything else is reported as `custom` together with
 *    the raw hex - never silently labelled. Note that [int64] is required: a PowerShell hex literal at or
 *    above 0x80000000 is an Int32 and therefore negative, which would have broken every generic comparison.
 *  - THE BUILT-IN SHARES ARE TABOO. `ADMIN$`, `C$`, `D$` and `IPC$` (Special = true, or the 0x80000000 bit)
 *    are listed with their permissions but never changed or removed: they are what remote administration and
 *    several installers rely on, and Windows recreates them from the registry on the next boot, so an edit
 *    here is either pointless or a machine you can no longer reach. A CLUSTERED share (AvailabilityType other
 *    than NonClustered) is refused too - the cluster owns it, not this node.
 *  - THE FOLDER'S OWN (NTFS) PERMISSIONS ARE READ-ONLY HERE, and that is a deliberate limit rather than a gap:
 *    they are what really decides access (a share granting Full in front of a folder granting Read reaches
 *    nothing), but they belong to the file system, not to the share - they keep applying after the share is
 *    gone, they are inherited down the tree, and a wrong ACE locks users out of their own data with no share
 *    left to fix it from. So the pane shows both columns (share right + folder right for the SAME SID) and
 *    says that a mutation touches the share only.
 *  - Delete IS offered, unlike the service engine: a share's whole definition (name, path, description and the
 *    complete permission list) is captured by one read, so a removed share can be created again exactly as it
 *    was - the listing of a removed share is kept and the branch offers the create that undoes it. The folder
 *    and its data are never touched (there is no code path to a delete of a file, asserted). Deleting a share
 *    with open files is refused until the run is acknowledged, because it disconnects people mid-work.
 *  - No credential is handled anywhere: the cmdlets take account NAMES, so neither a password nor a
 *    `-Credential` parameter can appear (asserted). Mapped network drives of the logged-on users are listed
 *    READ-ONLY from `Registry::HKEY_USERS\<sid>\Network` (a hive is never mounted, the v6.1.0 rule) - this
 *    engine manages the shares this device offers, and an outbound mapping belongs to the user, not to it.
 *  - `Get-SmbOpenFile`/`Get-SmbSession` answered "Zugriff verweigert" for the audit account; the agent runs as
 *    SYSTEM, so on a device they usually work. A refusal is therefore reported as `openError`, never as "no
 *    one is using it" - an empty table that is really a denied read is the kind of quiet lie this plugin has
 *    been fixed for before.
 *  - On Linux, shares come from two places with nothing in common. NFS exports are managed here: one drop-in
 *    file per export in /etc/exports.d (the same rule as /etc/cron.d in v5.10.0), then `exportfs -r`, and
 *    only files this plugin created are ever changed or removed. Samba is listed READ-ONLY and says why: its
 *    shares live in /etc/samba/smb.conf or the registry backend, and both `net conf` and a text edit rewrite
 *    the administrator's own file - dropping its comments - which no read-only inventory tool has a right to
 *    do to a hand-maintained configuration.
 *
 * Listing is read-only and separate from applying; an apply run never wipes the stored listing. Nothing is
 * scheduled by this plugin and no sweep exists - reading can be batched, changing is always one device.
 * Transport is the shared one: Windows runcommands type 1 via obj.wgTransport, Linux type 3 via
 * obj.osLinuxTransport, sessions `invscanner-sh-<node>` on the routeAgentCommand hook, marker @@INVSHR@@.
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
    /** @brief marker of the one-line JSON answer of a share script. */
    obj.SH_MARKER = '@@INVSHR@@';

    /** @brief session/responseid prefix of a share command. */
    obj.SH_SESSION_PREFIX = 'invscanner-sh-';

    /** @type {number} reading a few dozen shares with their ACLs is fast (measured: 112 ms for five). */
    obj.SH_TIMEOUT_MS = 5 * 60 * 1000;

    /**
     * @type {number} the worst measured cost of ONE Windows account lookup that cannot be mapped: 42 s for
     * 'Everyone' on a German machine, 64 s for a SID whose domain controller does not answer. An apply run's
     * watchdog is derived from it (shApplyTimeoutMs) instead of being guessed, because a run of twenty
     * operations can legitimately need a quarter of an hour and a watchdog firing earlier would throw away
     * an answer for work the device had already done.
     */
    obj.SH_LOOKUP_WORST_MS = 75 * 1000;

    /**
     * @brief The watchdog of one apply run: the listing timeout as the floor, and otherwise the worst-case
     * account lookup of EVERY operation it carries plus a minute for the rest of the script. Derived, never
     * guessed - a run of twenty operations can legitimately need a quarter of an hour, and a watchdog that
     * fired earlier would throw away the answer of work the device had already done.
     * @param {number} opCount - Operations in this run.
     * @returns {number} milliseconds.
     */
    obj.shApplyTimeoutMs = function (opCount) {
        var n = parseInt(opCount, 10);
        if (isNaN(n) || n < 1) { n = 1; }
        return Math.min(Math.max(obj.SH_TIMEOUT_MS, (n * obj.SH_LOOKUP_WORST_MS) + 60 * 1000), 60 * 60 * 1000);
    };

    /**
     * @type {number} how long one script may spend turning SIDS into account NAMES. An existing account
     * costs 1-20 ms (measured); a SID whose account is GONE costs 63 SECONDS (measured) because the LSA
     * waits for a domain controller that never answers. Past this budget the answer says that names are
     * missing instead of the run answering nothing at all.
     */
    obj.SH_NAME_BUDGET_MS = 10000;

    /** @type {number} caps so one answer can neither be giant nor be built from a giant request. */
    obj.SH_MAX_SHARES = 200;
    obj.SH_MAX_OPS = 20;
    obj.SH_MAX_RESULTS = 20;
    obj.SH_MAX_ACES = 30;
    obj.SH_MAX_PERMS = 20;
    obj.SH_MAX_MAPS = 60;
    obj.SH_MAX_USERS = 20;

    /** @brief the operations this engine offers. */
    obj.SH_OPS = ['create', 'change', 'delete', 'grant', 'revoke', 'block', 'unblock'];

    /** @brief the share rights that can be granted (the cmdlet's `Custom` is deliberately not offered). */
    obj.SH_RIGHTS = ['full', 'change', 'read'];

    /** @brief the caching modes MSFT_SmbShare accepts (measured enum; `Unknown` is a read value, not a choice). */
    obj.SH_CACHING = ['none', 'manual', 'documents', 'programs', 'branchcache'];

    /** @brief the two folder-enumeration modes (measured enum of -FolderEnumerationMode). */
    obj.SH_FOLDERENUM = ['accessbased', 'unrestricted'];

    /**
     * @brief the well-known SIDs that need no sign-in at all (or only the guest account) - the red number in
     * the Shares column counts a share that lets one of these write. Measured on a real Windows 11 by
     * translating each SID: Everyone is S-1-5-7's neighbour S-1-1-0, ANONYMOUS LOGON is S-1-5-7, and S-1-5-2 is
     * NETWORK LOGON - an authenticated account, so it belongs to the WIDE list below, not here. A first draft
     * of this file had it here, which would have flagged every ordinary file server as exposed.
     */
    obj.SH_OPEN_SIDS = ['S-1-1-0', 'S-1-5-7', 'S-1-5-32-546'];

    /** @brief identities that stand for "every account on this machine or this domain" (S-1-5-2 = any network sign-in). */
    obj.SH_WIDE_SIDS = ['S-1-5-11', 'S-1-5-32-545', 'S-1-5-2'];

    /** @type {Object<string, object>} nodeid -> live { sid, since, timer, kind }. */
    obj.shPending = {};
    /** @type {Object<string, object>} safeNodeDir -> last stored answer (shared-folders.json). */
    obj.shResults = {};

    // ---- validation ----

    /**
     * @brief Validate a share name. Windows allows almost anything a folder name allows (a trailing `$` marks
     * a HIDDEN share and is legitimate, `data$` is common), so this is a blacklist; the name never becomes
     * script text - it travels base64 and is passed to the cmdlets as one parameter value.
     * On Linux it is the name of the drop-in file this plugin writes, so it stays strictly lower-case ASCII:
     * no dot at all means no `..` and no hidden file, and cron's "a dotted name is ignored" lesson (v5.10.0)
     * applies to exports.d the same way.
     * @param {string} v - The name.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {boolean}
     */
    obj.shValidName = function (v, platform) {
        var s = String(v == null ? '' : v);
        if (platform === 'linux') { return /^[a-z0-9][a-z0-9_-]{0,39}$/.test(s); }
        if (s.length < 1 || s.length > 128) { return false; }
        if (/[\u0000-\u001f\u007f]/.test(s)) { return false; }
        if (s === '.' || s === '..') { return false; }
        // the characters Windows itself refuses in a share name. A `$` is legal ONLY as the last character
        // (that is how a hidden share like `data$` is spelled), and the quoting characters of this transport
        // are out as well - the name still reaches the cmdlet as one value, never as script text.
        if (s.indexOf('$') >= 0 && !/^[^$]*\$$/.test(s)) { return false; }
        return (s.indexOf('\\') < 0) && (s.indexOf('/') < 0) && (s.indexOf('"') < 0) && (s.indexOf("'") < 0) &&
            (s.indexOf('`') < 0) && (s.indexOf(':') < 0) && (s.indexOf('|') < 0) && (s.indexOf('<') < 0) &&
            (s.indexOf('>') < 0) && (s.indexOf('*') < 0) && (s.indexOf('?') < 0) && (s.indexOf('[') < 0) &&
            (s.indexOf(']') < 0) && (s.indexOf('+') < 0) && (s.indexOf('=') < 0) && (s.indexOf(',') < 0) &&
            (s.indexOf(';') < 0) && (s.indexOf('&') < 0);
    };

    /**
     * @brief Validate the folder a share points at. Windows: an absolute local path (a share of a REMOTE path
     * is a DFS namespace root, which needs its own setup and is not what this form means); quoting is
     * irrelevant because the value never enters a command line. Linux: an absolute path, no `..`, and none of
     * the characters /etc/exports would read as syntax.
     * @param {*} v - The raw path.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {string|null}
     */
    obj.shCleanPath = function (v, platform) {
        var s = obj.shCleanText(v, 500);
        if (s == null) { return null; }
        if (platform === 'linux') {
            if (s.indexOf('/') !== 0) { return null; }
            if (s === '/') { return null; }
            if (s.indexOf('..') >= 0) { return null; }
            return (/^[A-Za-z0-9._/+-]+$/.test(s)) ? s : null;
        }
        if (s.indexOf('"') >= 0 || s.indexOf("'") >= 0 || s.indexOf('`') >= 0) { return null; }
        if (s.indexOf('\\\\') === 0) { return null; }
        return /^[A-Za-z]:[\\/]/.test(s) ? s : null;
    };

    /**
     * @brief Clean a free-text field (description). Control characters become spaces, length is capped; the
     * text is used as one cmdlet parameter value and never as script text.
     * @param {*} v - The raw value.
     * @param {number} max - Maximum length.
     * @returns {string|null}
     */
    obj.shCleanText = function (v, max) {
        if (v == null) { return null; }
        var s = String(v).replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
        if (s === '') { return null; }
        if (s.length > max) { return null; }
        return s;
    };

    /**
     * @brief Validate the identity a permission is for. It may be an account, a group or a machine account,
     * LOCALIZED or in UPN form (measured: the same ACE reads `Jeder` and `BUILTIN\Administrators` on one
     * German machine), so this is a blacklist of control and quoting characters - not a character whitelist,
     * which is how the task-name validator failed real names in v5.10.0. The SID form is accepted as well and
     * is what a permission taken from a listing carries, because only the SID identifies an account here.
     * @param {string} v - The raw principal.
     * @returns {boolean}
     */
    obj.shValidWho = function (v) {
        var s = String(v == null ? '' : v);
        if (s.length < 1 || s.length > 200) { return false; }
        if (/[\u0000-\u001f\u007f"'`$;|&<>()]/.test(s)) { return false; }
        if (obj.shValidSid(s)) { return true; }
        return (s.indexOf('..') < 0) && (/[A-Za-z0-9\u0080-\uffff]/.test(s));
    };

    /**
     * @brief A revision-prefixed SID string, the only form that identifies an account across languages.
     * @param {string} v - The raw value.
     * @returns {boolean}
     */
    obj.shValidSid = function (v) {
        return /^S-1-[0-5](-\d{1,10}){1,16}$/.test(String(v == null ? '' : v).toUpperCase());
    };

    /**
     * @brief Validate the client specification of an NFS export: a host, an IP, a CIDR net, a wildcard name
     * or a `[net/mask]` pair. Nothing shell-like can survive it, and `*` alone is allowed on purpose (an open
     * export is a real thing an admin has to be able to see and to close - the red number then names it).
     * @param {string} v - The raw client.
     * @returns {boolean}
     */
    obj.shValidClient = function (v) {
        var s = String(v == null ? '' : v);
        if (s.length < 1 || s.length > 200) { return false; }
        // the bracket form takes a PREFIX LENGTH or a dotted mask - /etc/exports documents both, and refusing
        // the dotted one would send an admin back to the device for a spelling the daemon accepts
        return /^(\*|\[\d{1,3}(\.\d{1,3}){3}\/(\d{1,3}|\d{1,3}(\.\d{1,3}){3})\]|(\d{1,3}(\.\d{1,3}){3})(\/\d{1,3})?|(\*\.)?[A-Za-z0-9._-]+)$/.test(s);
    };

    /**
     * @brief Validate and normalize one operation. An op names a share; what else it carries depends on it.
     * The handler additionally refuses a share the stored listing does not contain (and a `create` for a name
     * it DOES contain), so nothing is changed that a previous read did not report.
     * @param {object} r - The raw operation.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {object|null}
     */
    obj.shSanitizeOp = function (r, platform) {
        if (!r || typeof r !== 'object') { return null; }
        var op = String(r.op || '');
        if (obj.SH_OPS.indexOf(op) < 0) { return null; }
        var name = String(r.name || '');
        if (!obj.shValidName(name, platform)) { return null; }
        var out = { op: op, name: name };

        if (op === 'grant' || op === 'revoke' || op === 'block' || op === 'unblock') {
            var who = obj.shCleanText(r.who, 200);
            if (who == null && obj.shValidSid(r.sid)) { who = String(r.sid).toUpperCase(); }
            if (who == null || !obj.shValidWho(who)) { return null; }
            out.who = who;
            if (obj.shValidSid(who)) { out.sid = who.toUpperCase(); }
            else if (obj.shValidSid(r.sid)) { out.sid = String(r.sid).toUpperCase(); }
            if (op === 'grant') {
                out.right = String(r.right || '').toLowerCase();
                if (obj.SH_RIGHTS.indexOf(out.right) < 0) { return null; }
            }
            if (platform === 'linux') {
                // an NFS export names CLIENTS, not accounts, and it has no DENY entry: a grant/revoke carries
                // the client specification, block/unblock have no meaning and are refused here, not silently
                if ((op === 'block') || (op === 'unblock')) { return null; }
                var cl = obj.shCleanText(r.client, 200);
                if (cl == null && obj.shValidClient(who)) { cl = who; }
                if (cl == null || !obj.shValidClient(cl)) { return null; }
                out.who = cl; out.client = cl; delete out.sid;
                if (op === 'grant') { out.right = ((out.right === 'read') ? 'ro' : 'rw'); }
            }
            return out;
        }

        if (op === 'create') {
            var p = obj.shCleanPath(r.path, platform);
            if (p == null) { return null; }
            out.path = p;
            var d = obj.shCleanText(r.description, 500);
            if (d != null) { out.description = d; }
            if (platform === 'linux') {
                if (!obj.shValidClient(r.client)) { return null; }
                out.client = String(r.client);
                out.right = (String(r.right || 'ro').toLowerCase() === 'rw' || String(r.right || '').toLowerCase() === 'full' ||
                    String(r.right || '').toLowerCase() === 'change') ? 'rw' : 'ro';
                return out;
            }
            // a new share needs at least one permission - Windows refuses it otherwise, so say it here
            var ps = Array.isArray(r.perms) ? r.perms : [];
            if (ps.length < 1 || ps.length > obj.SH_MAX_PERMS) { return null; }
            out.perms = [];
            for (var i = 0; i < ps.length; i++) {
                var w = obj.shCleanText(ps[i] && ps[i].who, 200);
                if (w == null || !obj.shValidWho(w)) { return null; }
                var one = { who: w };
                if (obj.shValidSid(ps[i].sid)) { one.sid = String(ps[i].sid).toUpperCase(); }
                one.right = String(ps[i].right || '').toLowerCase();
                if (obj.SH_RIGHTS.indexOf(one.right) < 0) { return null; }
                out.perms.push(one);
            }
            if (r.caching != null && String(r.caching) !== '') {
                out.caching = String(r.caching).toLowerCase();
                if (obj.SH_CACHING.indexOf(out.caching) < 0) { return null; }
            }
            if (r.folderEnum != null && String(r.folderEnum) !== '') {
                out.folderEnum = String(r.folderEnum).toLowerCase();
                if (obj.SH_FOLDERENUM.indexOf(out.folderEnum) < 0) { return null; }
            }
            return out;
        }

        if (op === 'change') {
            var d2 = obj.shCleanText(r.description, 500);
            if (d2 != null) { out.description = d2; }
            if (platform === 'linux') {
                if (!obj.shValidClient(r.client)) { return null; }
                out.client = String(r.client);
                out.right = (String(r.right || 'ro').toLowerCase() === 'rw') ? 'rw' : 'ro';
                return out;
            }
            if (r.caching != null && String(r.caching) !== '') {
                out.caching = String(r.caching).toLowerCase();
                if (obj.SH_CACHING.indexOf(out.caching) < 0) { return null; }
            }
            if (r.folderEnum != null && String(r.folderEnum) !== '') {
                out.folderEnum = String(r.folderEnum).toLowerCase();
                if (obj.SH_FOLDERENUM.indexOf(out.folderEnum) < 0) { return null; }
            }
            // a change must change something
            if (out.description == null && out.caching == null && out.folderEnum == null) { return null; }
            return out;
        }

        // delete
        if (r.forceAck === true || String(r.forceAck) === 'true') { out.forceAck = true; }
        return out;
    };

    /**
     * @brief Validate a whole operation list: one unusable op refuses the whole list instead of applying half
     * of it, because half-applied permissions are worse than none.
     * @param {*} ops - The raw list.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {Array<object>|null}
     */
    obj.shSanitizeOps = function (ops, platform) {
        if (!Array.isArray(ops) || ops.length < 1 || ops.length > obj.SH_MAX_OPS) { return null; }
        var out = [];
        for (var i = 0; i < ops.length; i++) {
            var o = obj.shSanitizeOp(ops[i], platform);
            if (o == null) { return null; }
            out.push(o);
        }
        return out;
    };

    /**
     * @brief The operations that need the device name typed: everything that puts a folder on the network,
     * takes one off it, or widens what one identity may do there. revoke and block narrow access and are
     * covered by the plain confirmation.
     * @param {string} op - Operation name.
     * @returns {boolean}
     */
    obj.shNeedsConfirm = function (op) {
        return (op === 'create' || op === 'delete' || op === 'change' || op === 'grant');
    };

    /**
     * @brief Refuse an operation on a share the stored listing does not contain (and a `create` for a name it
     * DOES contain): a stale browser view must not be able to invent or overwrite a share.
     * @param {string} nodeid - The device.
     * @param {Array<object>} ops - Sanitized operations.
     * @returns {string} '' when every target is known, else the reason.
     */
    obj.shUnknownTarget = function (nodeid, ops) {
        var e = obj.shResults[obj.safeNodeDir(nodeid)];
        if (e == null || !Array.isArray(e.shares) || e.shares.length === 0) {
            return 'read the shares of this device first - an operation has to name a share the listing reported';
        }
        // prototype-free: a share is named by whoever created it, and `names['__proto__'] = true` would set
        // the PROTOTYPE instead of a key - the lookup below then answered "not a share this listing reported".
        // The same class as the v5.5.1 fleet-index fix; found by the v6.9.0 by-name view, which is the first
        // surface that groups every stored name of the fleet in one place.
        var names = Object.create(null);
        for (var i = 0; i < e.shares.length; i++) { names[String(e.shares[i].name).toLowerCase()] = true; }
        for (var k = 0; k < ops.length; k++) {
            var o = ops[k], has = names[String(o.name).toLowerCase()] === true;
            if (o.op === 'create' && has) { return ('a share named ' + o.name + ' already exists on this device - it is not overwritten'); }
            if (o.op !== 'create' && !has) { return (o.name + ' is not a share this listing reported - read the shares again'); }
        }
        return '';
    };

    /**
     * @brief Refuse a mutation the device would have to be edited through: a built-in administrative share,
     * a clustered share (the cluster owns it) and, on Linux, an export or Samba share this plugin does not
     * own. The SAME rules are re-checked inside the device script, because the listing may be stale.
     * @param {string} nodeid - The device.
     * @param {Array<object>} ops - Sanitized operations.
     * @returns {string} '' when nothing is protected, else the reason.
     */
    obj.shProtectedTarget = function (nodeid, ops) {
        var e = obj.shResults[obj.safeNodeDir(nodeid)];
        if (e == null || !Array.isArray(e.shares)) { return ''; }
        var by = Object.create(null);   // prototype-free, for the same reason as in shUnknownTarget
        for (var i = 0; i < e.shares.length; i++) { by[String(e.shares[i].name).toLowerCase()] = e.shares[i]; }
        for (var k = 0; k < ops.length; k++) {
            var s = by[String(ops[k].name).toLowerCase()];
            if (s == null) { continue; }
            if (s.special === true) {
                return (s.name + ' is one of the built-in administrative shares of this device - Windows recreates it on every boot, so it is never changed or removed here');
            }
            if (s.clustered === true) { return (s.name + ' is a clustered share - the failover cluster owns it, not this node'); }
            // on Linux the provider decides everything: a Samba share lives in a file this plugin will not
            // rewrite, an NFS export only in the drop-in file it created itself
            if (String(s.provider || '') === 'samba') {
                return (s.name + ' is a Samba share: its definition lives in the smb.conf of this device, which this plugin never rewrites - see the Samba branch for what to do instead');
            }
            if ((String(s.provider || '') === 'nfs') && (s.editable !== true)) {
                return (s.name + ' is an NFS export this plugin did not create, so its file is not ours to write - change it in /etc/exports.d on the device');
            }
        }
        return '';
    };

    // ---- generated device scripts ----

    /**
     * @brief SIDS the script can label without asking anyone: the identities that exist on every Windows.
     * EVERY entry below was measured on a real Windows 11 by translating the SID itself (the list of names it
     * returned is in the comment) - the first draft of this table had five of them wrong, which is exactly why
     * a SID table is not something to write from memory. It is only the FALLBACK: the device answers these in
     * 0 to 8 ms and gives the localized spelling an admin recognizes, so asking is preferred (see shWinHelperLines).
     */
    obj.SH_KNOWN_SIDS = {
        // logon-session authorities, measured: NETWORK, BATCH, INTERAKTIV, DIENST, ANONYMOUS-ANMELDUNG, SELBST
        'S-1-1-0': 'Everyone', 'S-1-5-2': 'Network logon', 'S-1-5-3': 'Batch logon',
        'S-1-5-4': 'Interactive logon', 'S-1-5-5': 'Logon session', 'S-1-5-6': 'Service logon',
        'S-1-5-7': 'Anonymous logon', 'S-1-5-9': 'Enterprise domain controllers', 'S-1-5-10': 'Self',
        'S-1-5-11': 'Authenticated users', 'S-1-5-13': 'Terminal services user',
        'S-1-5-14': 'Remote interactive logon', 'S-1-5-15': 'This organization (same forest)',
        'S-1-5-18': 'NT AUTHORITY\\SYSTEM', 'S-1-5-19': 'NT AUTHORITY\\LOCAL SERVICE',
        'S-1-5-20': 'NT AUTHORITY\\NETWORK SERVICE', 'S-1-5-32-544': 'BUILTIN\\Administrators',
        // creator SIDs live under S-1-3, NOT under S-1-5 (the first draft had S-1-5-3 here by mistake)
        'S-1-3-0': 'Creator owner', 'S-1-3-1': 'Creator group', 'S-1-3-2': 'Creator owner server',
        'S-1-3-3': 'Creator group server', 'S-1-5-33': 'Write restricted',
        // the built-in local groups, by RID: a German box names them VORDEFINIERT\..., an English one BUILTIN\...
        'S-1-5-32-545': 'BUILTIN\\Users', 'S-1-5-32-546': 'BUILTIN\\Guests',
        'S-1-5-32-547': 'BUILTIN\\Power Users', 'S-1-5-32-548': 'BUILTIN\\Account Operators',
        'S-1-5-32-549': 'BUILTIN\\Server Operators', 'S-1-5-32-550': 'BUILTIN\\Print Operators',
        'S-1-5-32-551': 'BUILTIN\\Backup Operators', 'S-1-5-32-552': 'BUILTIN\\Replicator',
        'S-1-5-32-554': 'BUILTIN\\Pre-Windows 2000 Compatible Access', 'S-1-5-32-555': 'BUILTIN\\Remote Desktop Users',
        'S-1-5-32-556': 'BUILTIN\\Network Configuration Operators', 'S-1-5-32-557': 'BUILTIN\\Incoming Backup Operators',
        'S-1-5-32-558': 'BUILTIN\\Performance Monitor Users', 'S-1-5-32-559': 'BUILTIN\\Performance Log Users',
        'S-1-5-32-560': 'BUILTIN\\Windows Authorization Access Group', 'S-1-5-32-561': 'BUILTIN\\Terminal Server License Servers',
        'S-1-5-32-562': 'BUILTIN\\Distributed COM Users', 'S-1-5-32-568': 'BUILTIN\\IIS_IUSRS',
        'S-1-5-32-569': 'BUILTIN\\Cryptographic Operators', 'S-1-5-32-573': 'BUILTIN\\Event Log Readers',
        'S-1-5-32-574': 'BUILTIN\\Certificate Service DCA Access', 'S-1-5-32-575': 'BUILTIN\\System Managed Virtual Machines',
        'S-1-5-32-576': 'BUILTIN\\Remote Management Users with Filter', 'S-1-5-32-577': 'BUILTIN\\Read-only Domain Controllers',
        'S-1-5-32-578': 'BUILTIN\\Intune Onboarding', 'S-1-5-32-579': 'BUILTIN\\Access Control Assistance Operators',
        'S-1-5-32-580': 'BUILTIN\\Remote Management Users',
        // application capability SIDs: they name what an app may do, never who, and the 65536 form costs 42 s
        'S-1-15-1-1': 'All packages', 'S-1-15-2-1': 'All application packages',
        'S-1-15-2-2': 'All restricted application packages', 'S-1-15-3-1': 'Internet client (capability)',
        // integrity levels are SACL material, never an account
        'S-1-16-4096': 'Integrity: low', 'S-1-16-8192': 'Integrity: medium', 'S-1-16-8448': 'Integrity: medium plus',
        'S-1-16-12288': 'Integrity: high', 'S-1-16-16384': 'Integrity: system', 'S-1-16-20480': 'Integrity: protected process',
        'S-1-16-24576': 'Integrity: enterprise', 'S-1-16-28672': 'Integrity: validated'
    };

    /**
     * @brief SID forms the script never asks a device about, because the answer is not an account and the
     * lookup is the expensive kind. Measured on a German domain member: `S-1-15-3-65536-<hash>` took 42 SECONDS
     * and threw, while every account form answered in 0 to 8 ms. These SIDs still get their label from the
     * table above when they are one of the well-known capability forms.
     * @param {string} sid - The SID string.
     * @returns {boolean} True when only the table may name it.
     */
    obj.shSidNeverTranslate = function (sid) {
        var s = String(sid || '').toUpperCase();
        // app containers with a SID history (S-1-15-3-65536-...) and the integrity labels of S-1-16
        return (/^S-1-15-3-\d{4,}-/.test(s)) || (/^S-1-16-/.test(s));
    };

    /**
     * @brief The PowerShell helpers every share script needs: the access mask as an unsigned number, the right
     * name that mask stands for, the LABEL of a SID, and the two exposure tests. Kept in one place so the list
     * and the apply script cannot disagree about a right or about what counts as an open identity.
     *
     * The label lookup is the delicate part and is budgeted on purpose. Measured on a real domain member:
     * an existing SID (local or domain) resolves in 1 to 20 ms, but a SID whose account is GONE costs 63
     * SECONDS - the LSA walks the trust and waits for a domain controller that does not answer. A folder ACL
     * of a machine that saw a rejoin or a deleted employee holds several of those, and every share ACE list
     * repeats the same handful of SIDs. So: (1) cache per run, (2) take the built-in table for the identities
     * that exist on every Windows, (3) ask the device only while the time budget lasts and say afterwards
     * that names are missing - never let one dead SID turn into a listing that answers nothing at all.
     * @returns {Array<string>} PowerShell lines.
     */
    obj.shWinHelperLines = function () {
        var known = [];
        for (var k in obj.SH_KNOWN_SIDS) { known.push("'" + k + "' = '" + obj.SH_KNOWN_SIDS[k] + "'"); }
        return [
            // [int64] on purpose: a hex literal at or above 0x80000000 is an Int32 in PowerShell 5.1
            "$invMaskOf = { param($a) $x = [int64]$a; if ($x -lt 0) { $x = $x + 4294967296 }; return $x }",
            // measured masks (see the file header): GA/FA = full, 0x1301ff + generic write = change, 0x1200a9 + generic read = read
            "$invRightOf = { param($x) if (([int64]$x -band [int64]0x10000000) -ne 0) { return 'full' }; if (([int64]$x -band [int64]0x1F01FF) -eq [int64]0x1F01FF) { return 'full' }; if (([int64]$x -band [int64]0x40000000) -ne 0) { return 'change' }; if (([int64]$x -eq [int64]0x1301FF) -or ([int64]$x -eq [int64]0x1301BF)) { return 'change' }; if (([int64]$x -band [int64]0x80000000) -ne 0) { return 'read' }; if ([int64]$x -eq [int64]0x1200A9) { return 'read' }; if (([int64]$x -band [int64]0x16) -ne 0) { return 'change' }; if (([int64]$x -band [int64]0x21) -ne 0) { return 'read' }; return 'custom' }",
            "$invKnown = @{" + known.join('; ') + '}',
            "$invCache = @{ cache = @{}; t0 = Get-Date; out = $false; unresolved = 0; budgetMs = " + obj.SH_NAME_BUDGET_MS + ' }',
            // WHO runs this script decides whether a share can be changed at all, and saying it is better than
            // letting every operation answer the localized "Zugriff verweigert" (measured on a machine whose
            // agent runs as a plain domain account: the listing is perfect, every write is refused). Costs
            // 110 ms, needs no lookup and never touches the network. SecurityOperator is NOT asked: it throws
            // for a machine without that right (measured), which is the common case.
            "$invSelf = ''; $invIsAdmin = $false; try { $invSelfId = [Security.Principal.WindowsIdentity]::GetCurrent(); $invSelf = [string]$invSelfId.Name; $invIsAdmin = (New-Object Security.Principal.WindowsPrincipal $invSelfId).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { }",
            // the label of a SID: cache first, then ONE device lookup while the budget lasts (that answers the
            // FIRST the built-in table (instant, and share ACEs are overwhelmingly made of those SIDs), THEN
            // the device, and only while the time budget lasts; a SID nothing answers stays a SID, counted.
            // The table names a well-known SID in its English form - the localized spelling would cost one
            // Translate() call each, measured at up to 42 s per call on a domain member whose controller does
            // not answer, and the SID is what identifies the account here, not its label (the pane shows both).
            "$invNameOf = { param($id) $s = [string]$id.Value; if ($invCache.cache.ContainsKey($s)) { return [string]$invCache.cache[$s] }; $v = ''; $invAsk = $true; if ($s -like 'S-1-16-*') { $invAsk = $false }; if ($s -match '^S-1-15-3-[0-9]{4,}-') { $invAsk = $false }; if ($invAsk) { if (([int]((Get-Date) - $invCache.t0).TotalMilliseconds) -le [int]$invCache.budgetMs) { try { $v = [string]$id.Translate([Security.Principal.NTAccount]).Value } catch { $v = '' } } else { $invCache.out = $true } }; if ($v -eq '') { if ($invKnown.ContainsKey($s)) { $v = [string]$invKnown[$s] } else { $invCache.unresolved = [int]$invCache.unresolved + 1 } }; $invCache.cache[$s] = $v; return $v }",
            // NOTHING in this file ever asks Windows "what is the SID of this name" (name -> SID). Measured on
            // a German domain member: that direction took 42 s for 'Everyone' and 21 s for
            // 'BUILTIN\Administrators' and then FAILED - a localized machine does not resolve the English
            // spelling of a well-known identity, and the LSA timeout varies with the domain controller. The
            // SID -> name direction is 10 ms. So every identity this engine acts on was NAMED BY THE DEVICE
            // itself in a previous read; when an admin types a name, the name goes to the cmdlet directly and
            // Windows does its own single lookup, exactly like in the share wizard's own dialog.
            // the two exposure rules, GENERATED from the lists above so the script and this file cannot disagree
            // about what counts as open. The RID forms are the domain equivalents of the same two identities
            // (501 = the domain guest, 513 = Domain Users), measured on a domain member.
            "$invOpenSid = { param($s) " + obj.SH_OPEN_SIDS.map(function (x) { return "if ($s -eq '" + x + "') { return $true };"; }).join(' ') + " if ($s -match '-501$') { return $true }; return $false }",
            "$invWideSid = { param($s) " + obj.SH_WIDE_SIDS.map(function (x) { return "if ($s -eq '" + x + "') { return $true };"; }).join(' ') + " if ($s -match '-513$') { return $true }; return $false }",
            // one SDDL -> the permission list, keyed by SID. Returns @{ perms = ...; perr = ... }. The helper is
            // named so that no CALLER can overwrite it: a local variable answering to the same name as a
            // scriptblock would silently turn the SECOND call into "& <array>", i.e. permissions missing from
            // every share after the first one (this is how the first draft of this file failed).
            "$invReadSddl = { param($sddl) $o = @{ perms = @(); perr = '' }; if ([string]::IsNullOrEmpty($sddl)) { $o.perr = 'this share reports no permission descriptor'; return $o }; try { $sd = New-Object Security.AccessControl.RawSecurityDescriptor ([string]$sddl); foreach ($ace in $sd.DiscretionaryAcl) { if ($o.perms.Count -ge " + obj.SH_MAX_ACES + ") { break }; try { $id = $ace.SecurityIdentifier; if ($id -eq $null) { continue }; $x = & $invMaskOf $ace.AccessMask; $s = [string]$id.Value; $o.perms += @{ sid = $s; name = (& $invNameOf $id); allow = (([int]$ace.AceQualifier -band 1) -eq 0); right = (& $invRightOf $x); mask = ('0x' + ('{0:x8}' -f $x)); inherited = ($ace.IsInherited -eq $true); open = (& $invOpenSid $s); wide = (& $invWideSid $s) } } catch { } } } catch { if ($o.perms.Count -eq 0) { $o.perr = 'the permissions of this share could not be decoded: ' + [string]$_.Exception.Message } } return $o }"
        ];
    };

    /** @brief The one answer line of a Windows script (shared so marker and depth stay identical). */
    obj.shAnswer = function () { return obj.wgAnswerPs(obj.SH_MARKER, '$invOut', 6); };

    /**
     * @brief Read-only Windows listing of every share: the share facts (MSFT_SmbShare, Win32_Share as the
     * fallback), its permissions decoded from the SDDL by SID, the folder's OWN NTFS permissions read-only,
     * whether the folder is still there, who currently has files open, and the mapped drives of the loaded
     * user profiles. Nothing is written.
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.shBuildWinListScript = function () {
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ shares = @(); total = 0; results = @(); error = ''; source = ''; maps = @(); users = 0; skippedUsers = 0; openError = '' }"
        ].concat(obj.shWinHelperLines(), [
            "$invAll = @(); try { $invAll = @(Get-SmbShare -ErrorAction Stop); $invOut.source = 'smb' } catch { try { $invAll = @(Get-CimInstance Win32_Share -ErrorAction Stop); $invOut.source = 'cim' } catch { $invOut.error = 'the share list could not be read: ' + [string]$_.Exception.Message } }",
            "$invOut.total = $invAll.Count",
            // the open files, read ONCE for the whole machine (a per-share call would be one CIM query each);
            // a refusal is an answer of its own - never an empty table (measured: standard users are denied)
            "$invOfs = @{}; try { foreach ($f in @(Get-SmbOpenFile -ErrorAction Stop)) { $k = [string]$f.ShareName; if (-not $invOfs.ContainsKey($k)) { $invOfs[$k] = @{ n = 0; who = @() } }; $invOfs[$k].n = $invOfs[$k].n + 1; if ($invOfs[$k].who.Count -lt 8) { $invOfs[$k].who += (([string]$f.ClientUserName + '@' + [string]$f.ClientComputerName)) } } } catch { $invOut.openError = [string]$_.Exception.Message }",
            "foreach ($invS in $invAll) { if ($invOut.shares.Count -ge " + obj.SH_MAX_SHARES + ") { break }; $invN = [string]$invS.Name; $invP = [string]$invS.Path; $invD = [string]$invS.Description; $invKind = 'disk'; $invState = 'online'; $invSpecial = $false; $invCluster = $false; $invCach = ''; $invFem = ''; $invUsers = 0; $invTemp = $false; $invSddl = ''; $invPermErr = ''; $invSib = ''",
            "if ($invOut.source -eq 'smb') { $invSpecial = ($invS.Special -eq $true); $invCluster = (([string]$invS.AvailabilityType -ne '') -and ([string]$invS.AvailabilityType -ne 'NonClustered')); $invState = ([string]$invS.ShareState).ToLower(); $invCach = ([string]$invS.CachingMode).ToLower(); $invFem = ([string]$invS.FolderEnumerationMode).ToLower(); $invUsers = [int]$invS.CurrentUsers; $invTemp = ($invS.Temporary -eq $true); $invSddl = [string]$invS.SecurityDescriptor; $invT = [string]$invS.ShareType; if ($invT -eq 'PrinterShare') { $invKind = 'printer' }; if ($invT -eq 'InterprocessCommunication') { $invKind = 'ipc' }; if ($invT -eq 'NonDirectoryStore') { $invKind = 'file' } } else { $invT = & $invMaskOf $invS.Type; $invSpecial = (([int64]$invT -band [int64]0x80000000) -ne 0); $invLow = ([int64]$invT -band [int64]7); if ($invLow -eq 1) { $invKind = 'printer' }; if ($invLow -eq 3) { $invKind = 'ipc' }; if ([string]$invS.Status -eq 'Error') { $invState = 'offline' } }",
            "$invPr = & $invReadSddl $invSddl; $invPermErr = [string]$invPr.perr; $invPermList = @($invPr.perms)",
            // the friendly-name source cross-check: the SAME rights, but a name the admin may know. It is NOT
            // used to identify anything (measured: it answers English names on a German machine for C$).
            "if ($invOut.source -eq 'smb') { try { $invRows = @(Get-SmbShareAccess -Name $invN -ErrorAction Stop); if (($invRows.Count -gt 0) -and ($invPermList.Count -ne $invRows.Count)) { $invPermErr = ('the share reports ' + $invRows.Count + ' permission entry(ies) but its descriptor holds ' + $invPermList.Count) } } catch { if ($invPermList.Count -eq 0) { $invPermErr = 'the permissions of this share are not readable: ' + [string]$_.Exception.Message } } }",
            // the folder's own permissions - READ ONLY here, and the script never gets a path that would write them
            "$invNtfs = @(); $invOwner = ''; $invNtfsErr = ''; $invExists = $false",
            "if ($invP -eq '') { $invNtfsErr = 'this share has no folder on this device' } elseif (-not (Test-Path -LiteralPath $invP)) { $invExists = $false; $invNtfsErr = 'the folder of this share does not exist (a missing drive or a renamed folder)' } else { $invExists = $true; try { $invAcl = Get-Acl -LiteralPath $invP -ErrorAction Stop; $invOwner = [string]$invAcl.Owner; $invNt = & $invReadSddl ([string]$invAcl.Sddl); $invNtfs = @($invNt.perms); if ($invNtfs.Count -eq 0) { $invNtfsErr = [string]$invNt.perr } } catch { $invNtfsErr = 'the folder permissions could not be read: ' + [string]$_.Exception.Message } }",
            "$invOpen = 0; $invWho = @(); if ($invOfs.ContainsKey($invN)) { $invOpen = [int]$invOfs[$invN].n; $invWho = @($invOfs[$invN].who) }",
            "$invExposed = $false; $invWide = $false; foreach ($pe in $invPermList) { if ($pe.allow -and ($pe.right -ne 'read') -and ($pe.open -eq $true)) { $invExposed = $true }; if ($pe.allow -and ($pe.right -ne 'read') -and ($pe.wide -eq $true)) { $invWide = $true } }",
            "$invOut.shares += @{ name = $invN; path = $invP; description = $invD; kind = $invKind; state = $invState; special = $invSpecial; clustered = $invCluster; hidden = $invN.EndsWith('$'); caching = $invCach; folderEnum = $invFem; currentUsers = $invUsers; temporary = $invTemp; provider = 'smb'; perms = $invPermList; permError = $invPermErr; ntfs = $invNtfs; ntfsOwner = $invOwner; ntfsError = $invNtfsErr; pathExists = $invExists; openCount = $invOpen; openWho = $invWho; exposed = $invExposed; wide = $invWide; editable = ((-not $invSpecial) -and (-not $invCluster)) } }",
            // the outbound half, read-only and per LOADED user only: HKU\<sid>\Network. A hive is never
            // mounted (the v6.1.0 rule), and only a REAL user SID counts - .DEFAULT and the _Classes twins
            // would inflate the profile count with things that are not users (measured on the audit machine).
            // A session-only mapping (net use without -persistent:yes) is not in the registry, so the pane
            // says "persisted" instead of letting an empty list look like "this device connects to nothing".
            "foreach ($hk in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) { $s = [string]$hk.PSChildName; if ($s -notmatch '^S-1-5-2[0-5]-[0-9]+-[0-9]+-[0-9]+-[0-9]+$') { continue }; if ($s -match '^S-1-5-(18|19|20)$') { continue }; if ($invOut.users -ge " + obj.SH_MAX_USERS + ") { break }; $invOut.users = $invOut.users + 1; $un = ''; try { $un = & $invNameOf (New-Object Security.Principal.SecurityIdentifier $s) } catch { }; try { $nk = $hk.OpenSubKey('Network'); if ($nk -eq $null) { continue }; foreach ($dn in $nk.GetSubKeyNames()) { if ($invOut.maps.Count -ge " + obj.SH_MAX_MAPS + ") { break }; $k2 = $nk.OpenSubKey($dn); if ($k2 -eq $null) { continue }; $av = $k2.GetValue('UserName'); $acc = ''; if (($av -is [string]) -and ([string]$av -ne '')) { $acc = [string]$av }; $invOut.maps += @{ drive = [string]$dn; remote = [string]$k2.GetValue('RemotePath'); user = $un; account = $acc } } } catch { $invOut.skippedUsers = $invOut.skippedUsers + 1 } }",
            // can this agent change anything at all? said once, honestly, instead of in eight error strings
            "$invOut.admin = $invIsAdmin; $invOut.runAs = $invSelf",
            // what the name lookups cost: an honest marker when the budget ran out, so a listing that shows a
            // bare SID says so instead of looking like an account with no name
            "$invOut.unresolved = [int]$invCache.unresolved; $invOut.namesFromTableOnly = [bool]$invCache.out",
            // v5.8.1 transport: base64 of the UTF-8 JSON - account and folder names are user text.
            obj.shAnswer()
        ]).join(String.fromCharCode(10));
    };

    /**
     * @brief Mutating Windows run. Every operation is one entry of the validated op list; the share name, the
     * folder, the description and every principal travel base64 inside the blob and reach the cmdlets as a
     * parameter value, so no caller text ever becomes script text. The device refuses again: its built-in
     * shares, a clustered share, a share that does not exist, a `create` for a name that does, a folder that
     * is not there, a delete of a share people are using while unacknowledged, and a principal it cannot
     * resolve. No password and no -Credential exists anywhere in it (asserted).
     * @param {Array<object>} ops - obj.shSanitizeOps output.
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.shBuildWinApplyScript = function (ops) {
        var blob = Buffer.from(JSON.stringify({ ops: ops }), 'utf8').toString('base64');
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ shares = @(); total = 0; results = @(); error = ''; source = ''; maps = @(); users = 0; skippedUsers = 0; openError = ''; admin = $false }"
        ].concat(obj.psTranscriptLines('invscanner-shares.log'), obj.shWinHelperLines(), [
            "$invOut.admin = $invIsAdmin; $invOut.runAs = $invSelf",
            "$invR = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + blob + "')) | ConvertFrom-Json",
            // one lookup, shared by every refusal: the share as it EXISTS NOW, not as the browser remembers it
            "$invFind = { param($n) try { $x = @(Get-SmbShare -Name $n -ErrorAction Stop); if ($x.Count -gt 0) { return $x[0] } } catch { }; return $null }",
            "$invAceOf = { param($sddl, $sid, $who) $r = @{ found = $false; allow = $false; sid = '' }; if ([string]::IsNullOrEmpty($sddl)) { return $r }; try { $sd = New-Object Security.AccessControl.RawSecurityDescriptor ([string]$sddl); foreach ($ace in $sd.DiscretionaryAcl) { $id = $ace.SecurityIdentifier; if ($id -eq $null) { continue }; $cur = [string]$id.Value; $hit = $false; if (($sid -ne '') -and ($cur -ieq [string]$sid)) { $hit = $true } elseif (([string]$who -ne '') -and (-not $hit) -and ((& $invNameOf $id) -ieq [string]$who)) { $hit = $true }; if ($hit) { $r.found = $true; $r.allow = (([int]$ace.AceQualifier -band 1) -eq 0); $r.sid = $cur; break } } } catch { }; return $r }",
            // the account form the cmdlets get: always a NAME THIS DEVICE produced (its own listing, or the
            // fast SID -> name direction). Never a name the browser invented, never a name -> SID query.
            "$invAcctName = { param($w, $s) $v = [string]$w; if ($v -match '^S-1-[0-5](-[0-9]{1,10}){1,16}$') { $v = [string]$s }; if ([string]$s -ne '') { $v = [string]$s }; if ($v -match '^S-1-[0-5](-[0-9]{1,10}){1,16}$') { try { $n = & $invNameOf (New-Object Security.Principal.SecurityIdentifier $v); if ([string]$n -ne '') { return [string]$n } } catch { } }; if ([string]$w -ne '') { return [string]$w }; return $v }",
            // One honest refusal for the whole run instead of eight identical error strings: without the
            // administrator right every one of these cmdlets answers "Zugriff verweigert" (measured), and a
            // device whose agent runs as a plain account can read shares all day but never change one.
            // WHERE the write happens, not before the guards: a run without the right still gets every
            // structural refusal the device would give it (a built-in share, a missing folder, an entry that
            // is not there), and only the operation that really would have written answers the honest
            // rights message. A throw lands in the run's own catch, so ok stays false and no cmdlet runs.
            "$invMustWrite = { if ($invIsAdmin) { return }; throw ('this agent runs as ' + $invSelf + ' without administrator rights - Windows refuses every change to a share, so nothing was written') }",
            "foreach ($invOp in $invR.ops) { $invOk = $false; $invErr = ''; $invNote = ''; $invKind = [string]$invOp.op; $invTg = [string]$invOp.name; try {",
            "$invCur = & $invFind $invTg",
            "if ($invKind -eq 'create') {",
            "$invP = [string]$invOp.path",
            "if ($invCur -ne $null) { $invErr = 'a share with that name already exists on this device' }",
            "elseif (-not (Test-Path -LiteralPath $invP -PathType Container)) { $invErr = ('no such folder on this device: ' + $invP) }",
            "else {",
            "$invArgs = @{ Name = $invTg; Path = $invP }; if ([string]$invOp.description -ne '') { $invArgs.Description = [string]$invOp.description }",
            "$invFu = @(); $invCh = @(); $invRe = @()",
            "foreach ($pe in @($invOp.perms)) { $nm = & $invAcctName ([string]$pe.who) ([string]$pe.sid); if ([string]$pe.right -eq 'full') { $invFu += $nm } elseif ([string]$pe.right -eq 'change') { $invCh += $nm } else { $invRe += $nm } }",
            "if ($invFu.Count -gt 0) { $invArgs.FullAccess = $invFu }; if ($invCh.Count -gt 0) { $invArgs.ChangeAccess = $invCh }; if ($invRe.Count -gt 0) { $invArgs.ReadAccess = $invRe }",
            "if ($invFu.Count -eq 0) { $invErr = 'a new share needs at least one permission - nothing was created' }",
            "else { & $invMustWrite; New-SmbShare @invArgs -ErrorAction Stop | Out-Null; if ($invOp.caching -ne $null) { Set-SmbShare -Name $invTg -CachingMode ([string]$invOp.caching) -Force -ErrorAction Stop }; if ($invOp.folderEnum -ne $null) { $invFem = 'Unrestricted'; if ([string]$invOp.folderEnum -eq 'accessbased') { $invFem = 'AccessBased' }; Set-SmbShare -Name $invTg -FolderEnumerationMode $invFem -Force -ErrorAction Stop }; $invNote = 'the folder keeps its own permissions - what an identity can really touch is the tighter of the two'; $invOk = $true } }",
            "} elseif ($invCur -eq $null) { $invErr = 'no such share on this device - read the shares again' }",
            // the two structural refusals, re-checked here like in every other engine
            "elseif (([bool]$invCur.Special) -or ($invTg -match '^[A-Za-z]:\\$$') -or (@('ADMIN$','IPC$','PRINT$') -contains $invTg.ToUpper())) { $invErr = ('' + $invTg + ' is a built-in administrative share - Windows recreates it on every boot, so it is never changed or removed') }",
            "elseif ((([string]$invCur.AvailabilityType -ne '') -and ([string]$invCur.AvailabilityType -ne 'NonClustered'))) { $invErr = 'this is a clustered share - the failover cluster owns it, not this node' }",
            "else {",
            "if ($invKind -eq 'change') {",
            "$invArgs = @{ Name = $invTg; Force = $true }; if ([string]$invOp.description -ne '') { $invArgs.Description = [string]$invOp.description }",
            "if ($invOp.caching -ne $null) { $invArgs.CachingMode = ([string]$invOp.caching) }; if ($invOp.folderEnum -ne $null) { $invFem = 'Unrestricted'; if ([string]$invOp.folderEnum -eq 'accessbased') { $invFem = 'AccessBased' }; $invArgs.FolderEnumerationMode = $invFem }",
            "& $invMustWrite; Set-SmbShare @invArgs -ErrorAction Stop | Out-Null",
            "$invNote = 'a share cannot point at another folder - that is a new share, and this plugin never moves a folder'; $invOk = $true",
            "} elseif ($invKind -eq 'delete') {",
            "$invOpen = 0; try { $invOpen = @(Get-SmbOpenFile -ErrorAction Stop | Where-Object { [string]$_.ShareName -eq $invTg }).Count } catch { }",
            "if (($invOpen -gt 0) -and (-not [bool]$invOp.forceAck)) { $invErr = (([string]$invOpen + ' file(s) of this share are open right now - acknowledge it to disconnect those users')) }",
            // the whole definition lands in the RESULT, so a removed share can be created again exactly as it
            // was: a share IS name + folder + description + permissions, and one read captures all four.
            // (No ternary here: PowerShell 5.1 has none - `? :` is a parse error, only PS 7 knows it.)
            "else { $invDef = ([string]$invCur.Path + ' | ' + [string]$invCur.Description); $invSd2 = & $invReadSddl ([string]$invCur.SecurityDescriptor); $invTxt = @(); foreach ($pe2 in @($invSd2.perms)) { $in = ([string]$pe2.sid + '=' + [string]$pe2.right); if ($pe2.allow -ne $true) { $in = ($in + '-deny') }; $invTxt += $in }; if ($invTxt.Count -gt 0) { $invDef = ($invDef + ' | ' + ($invTxt -join ',')) }; & $invMustWrite; Remove-SmbShare -Name $invTg -Force -ErrorAction Stop; $invNote = ('removed, the folder and its data are untouched - to undo, create it again with ' + $invDef); $invOk = $true }",
            "} else {",
            "$invW = [string]$invOp.who; $invSid = ''; if ($invOp.sid -ne $null) { $invSid = [string]$invOp.sid }; $invAcct = & $invAcctName $invW $invSid",
            "$invAce = & $invAceOf ([string]$invCur.SecurityDescriptor) $invSid $invW",
            "if ($invAcct -eq '') { $invErr = 'no account given for this operation' }",
            "elseif (($invKind -eq 'revoke' -or $invKind -eq 'unblock') -and (-not $invAce.found)) { $invErr = ('' + $invAcct + ' has no entry in the permissions of this share - read the shares again') }",
            "elseif (($invKind -eq 'block') -and ($invAce.found -and (-not $invAce.allow))) { $invErr = ('' + $invAcct + ' is already denied on this share') }",
            "else { & $invMustWrite;",
            "if ($invKind -eq 'grant') { $invAr = 'Read'; if ([string]$invOp.right -eq 'full') { $invAr = 'Full' }; if ([string]$invOp.right -eq 'change') { $invAr = 'Change' }; Grant-SmbShareAccess -Name $invTg -AccountName $invAcct -AccessRight $invAr -Force -ErrorAction Stop | Out-Null }",
            "elseif ($invKind -eq 'revoke') { Revoke-SmbShareAccess -Name $invTg -AccountName $invAcct -Force -ErrorAction Stop | Out-Null }",
            "elseif ($invKind -eq 'block') { Block-SmbShareAccess -Name $invTg -AccountName $invAcct -Force -ErrorAction Stop | Out-Null }",
            "else { Unblock-SmbShareAccess -Name $invTg -AccountName $invAcct -Force -ErrorAction Stop | Out-Null }",
            "$invNote = ('entry for ' + $invAcct + ' (' + [string]$invAce.sid + ')'); $invOk = $true } } }",
            "} catch { if ($invErr -eq '') { $invErr = [string]$_.Exception.Message } }",
            "$invOut.results += @{ op = $invKind; target = $invTg; ok = $invOk; error = $invErr; note = $invNote } }",
            obj.shAnswer(),
            'Stop-Transcript | Out-Null'
        ]).join(String.fromCharCode(10));
    };

    /**
     * @brief Read-only Linux listing of what this device shares, from the two places that exist: Samba
     * (`testparm -s`, which reports the RUNNING configuration of smbd, including a registry backend, so no
     * file is parsed by us) and NFS (`exportfs -v`, with /var/lib/nfs/etab as the fallback when the daemon is
     * down). Which file defines an export is looked up so a Samba or a hand-written export can be marked
     * read-only with its reason instead of looking like a share the plugin could edit.
     * @returns {string} POSIX shell source.
     */
    obj.shBuildLinuxListScript = function () {
        return [
            'inv_clean() { printf "%s" "$1" | tr -d \'\\\\"`\' | tr \'\\n\\r\\t\' \'   \' | cut -c1-300; }',
            'inv_json=""; inv_total=0; inv_sh=0',
            // is either server even running - "no shares" and "no sharing software" are different answers
            'inv_smb="absent"; inv_nfs="absent"',
            // can this agent change anything at all? (root yes, a user service no) - said once, honestly
            'inv_admin=false; if [ "$(id -u)" = "0" ]; then inv_admin=true; fi',
            'if command -v pgrep >/dev/null 2>&1; then pgrep -x smbd >/dev/null 2>&1 && inv_smb=running || inv_smb=stopped; pgrep -x nfsd >/dev/null 2>&1 && inv_nfs=running || inv_nfs=stopped; fi',
            'if command -v rpcinfo >/dev/null 2>&1; then rpcinfo -p localhost 2>/dev/null | grep -q nfs && inv_nfs=running; fi',
            'inv_samba_err=""; inv_nfs_err=""',
            // ---- Samba: testparm prints [section] plus "  key = value", which is the loaded configuration
            'if command -v testparm >/dev/null 2>&1; then',
            '  inv_sec=""; inv_path=""; inv_cmt=""; inv_ro=""; inv_wl=""; inv_vu=""; inv_iu=""; inv_g=""; inv_ha=""',
            '  inv_flush() {',
            '    [ -n "$inv_sec" ] || return 0',
            '    case "$inv_sec" in global|homes|printers|print$) return 0;; esac',
            '    [ -n "$inv_path" ] || return 0',
            '    [ $inv_sh -ge 200 ] && return 0',
            '    inv_pj=""',
            '    for inv_u in $inv_vu; do inv_pj="$inv_pj,{\\"sid\\":\\"\\",\\"name\\":\\"$(inv_clean "$inv_u")\\",\\"allow\\":true,\\"right\\":\\"change\\",\\"open\\":false}"; done',
            '    for inv_u in $inv_wl; do inv_pj="$inv_pj,{\\"sid\\":\\"\\",\\"name\\":\\"$(inv_clean "$inv_u")\\",\\"allow\\":true,\\"right\\":\\"full\\",\\"open\\":false}"; done',
            '    if [ "$inv_g" = "yes" ] || [ "$inv_g" = "true" ]; then inv_pj="$inv_pj,{\\"sid\\":\\"\\",\\"name\\":\\"guest (no sign-in)\\",\\"allow\\":true,\\"right\\":\\"$( [ "$inv_ro" = "no" ] && echo full || echo read )\\",\\"open\\":true}"; fi',
            '    inv_open=false; case "$inv_vu" in *\"*"*) inv_open=true;; esac',
            '    if [ "$inv_g" = "yes" ] || [ "$inv_g" = "true" ]; then inv_open=true; fi',
            // does the folder still exist? the same honest check the Windows listing does - a share of a
            // deleted directory is the case an admin has a reason to see, and "no answer" must not read as
            // "missing", so the flag is only ever false when the directory really is not there.
            '    inv_pe=false; if [ -d "$inv_path" ]; then inv_pe=true; fi',
            '    inv_json="$inv_json,{\\"name\\":\\"$(inv_clean "$inv_sec")\\",\\"path\\":\\"$(inv_clean "$inv_path")\\",\\"description\\":\\"$(inv_clean "$inv_cmt")\\",\\"provider\\":\\"samba\\",\\"kind\\":\\"disk\\",\\"state\\":\\"$inv_smb\\",\\"special\\":false,\\"clustered\\":false,\\"hidden\\":false,\\"readonly\\":\\"$(inv_clean "$inv_ro")\\",\\"writeList\\":\\"$(inv_clean "$inv_wl")\\",\\"validUsers\\":\\"$(inv_clean "$inv_vu")\\",\\"guest\\":\\"$(inv_clean "$inv_g")\\",\\"hostsAllow\\":\\"$(inv_clean "$inv_ha")\\",\\"editable\\":false,\\"pathExists\\":$inv_pe,\\"exposed\\":$inv_open,\\"perms\\":[${inv_pj#,}]}"',
            '    inv_sh=$((inv_sh+1))',
            '  }',
            '  while read -r inv_l; do',
            '    case "$inv_l" in',
            '      \\[*\\]*) inv_flush; inv_sec=$(printf "%s" "$inv_l" | sed \'s/^\\[//; s/\\].*//\'); inv_path=""; inv_cmt=""; inv_ro=""; inv_wl=""; inv_vu=""; inv_iu=""; inv_g=""; inv_ha="";;',
            '      *" = "*)',
            '        inv_k=$(printf "%s" "$inv_l" | cut -d\'=\' -f1 | tr -d \' \\t\')',
            '        inv_v=$(printf "%s" "$inv_l" | cut -d\'=\' -f2- | sed \'s/^ *//\')',
            '        case "$inv_k" in path) inv_path="$inv_v";; comment) inv_cmt="$inv_v";; *"read only") inv_ro="$inv_v";; *"write list") inv_wl="$inv_v";; *"valid users") inv_vu="$inv_v";; *"invalid users") inv_iu="$inv_v";; *"guest ok") inv_g="$inv_v";; *"hosts allow") inv_ha="$inv_v";; esac',
            '      ;;',
            '    esac',
            '  done <<INVSMB',
            '$(testparm -s 2>/dev/null)',
            'INVSMB',
            '  inv_flush',
            'else',
            '  inv_samba_err="samba is not installed on this device (testparm not found)"',
            'fi',
            // ---- NFS: one export per line. exportfs -v is the daemon's own answer; etab is the file it
            // reads, so a stopped daemon still gets a truthful listing instead of an empty table.
            'inv_src=""',
            'if command -v exportfs >/dev/null 2>&1; then inv_src=$(exportfs -v 2>/dev/null | tr \'\\n\' \'\\036\')',
            'elif [ -r /var/lib/nfs/etab ]; then inv_src=$(cat /var/lib/nfs/etab 2>/dev/null | tr \'\\n\' \'\\036\')',
            'else inv_nfs_err="no NFS export tool on this device (exportfs not found, /var/lib/nfs/etab unreadable)"; fi',
            'inv_own=$(ls /etc/exports.d/invscanner-*.exports 2>/dev/null | tr \'\\n\' \'\\036\')',
            'inv_ours=""',
            'for inv_f in /etc/exports.d/invscanner-*.exports; do',
            '  [ -f "$inv_f" ] || continue',
            '  inv_n=$(basename "$inv_f" | sed \'s/^invscanner-//; s/\\.exports$//\')',
            '  while read -r inv_e; do',
            '    [ -n "$inv_e" ] || continue',
            '    inv_ours="$inv_ours$inv_e=$inv_n\\036"',
            '  done <<INVO',
            '$(awk \'{ if ($1 ~ /^\\//) print $1 }\' "$inv_f" 2>/dev/null)',
            'INVO',
            'done',
            // A here-doc, NEVER a pipe into `while read`: a pipe puts the loop in a subshell and everything it
            // collected is gone when the loop ends (the v5.8.0 syslog lesson, and this listing had it wrong -
            // every NFS export vanished from the answer while the Samba sections stayed).
            'while read -r inv_x; do',
            '  [ -n "$inv_x" ] || continue',
            '  inv_p=$(printf "%s" "$inv_x" | awk \'{print $1}\')',
            '  case "$inv_p" in /*) ;; *) continue;; esac',
            '  inv_c=$(printf "%s" "$inv_x" | cut -d\' \' -f2- | sed \'s/[ \\t]*$//\')',
            '  [ $inv_sh -ge 200 ] && break',
            '  inv_nj=""; inv_open=false',
            '  inv_cl=$(printf "%s" "$inv_c" | sed \'s/([a-zA-Z0-9_,=.+-]*)//g\')',
            '  for inv_e in $inv_cl; do',
            '    [ -n "$inv_e" ] || continue',
            '    inv_rt=$(printf "%s" "$inv_x" | grep -o -e "(.*rw.*" -e "(.*" | head -n 1)',
            '    inv_r=read; case "$inv_x" in *"("*) case "$inv_x" in *",rw,"*|*"rw,"*|*"rw)"*) inv_r=full;; esac;; esac',
            '    if [ "$inv_e" = "*" ]; then inv_open=true; fi',
            '    inv_nj="$inv_nj,{\\"sid\\":\\"\\",\\"name\\":\\"$(inv_clean "$inv_e")\\",\\"allow\\":true,\\"right\\":\\"$inv_r\\",\\"open\\":$inv_open}"',
            '  done',
            '  inv_nm=$(printf "%s" "$inv_ours" | tr \'\\036\' \'\\n\' | grep -a "^$inv_p=" | head -n 1 | cut -d\'=\' -f2)',
            '  inv_ed=false; if [ -n "$inv_nm" ]; then inv_ed=true; else inv_nm=$(basename "$inv_p" | tr -c \'A-Za-z0-9_-\' \'-\'); fi',
            '  inv_pe=false; if [ -d "$inv_p" ]; then inv_pe=true; fi',
            '  inv_json="$inv_json,{\\"name\\":\\"$(inv_clean "$inv_nm")\\",\\"path\\":\\"$(inv_clean "$inv_p")\\",\\"description\\":\\"\\",\\"provider\\":\\"nfs\\",\\"kind\\":\\"disk\\",\\"state\\":\\"$inv_nfs\\",\\"special\\":false,\\"clustered\\":false,\\"hidden\\":false,\\"guest\\":\\"\\",\\"clients\\":\\"$(inv_clean "$inv_cl")\\",\\"editable\\":$inv_ed,\\"pathExists\\":$inv_pe,\\"exposed\\":$inv_open,\\"perms\\":[${inv_nj#,}]}"',
            '  inv_sh=$((inv_sh+1))',
            'done <<INVNFS',
            '$(printf "%s" "$inv_src" | tr \'\\036\' \'\\n\')',
            'INVNFS',
            'inv_json=$(printf "%s" "$inv_json" | sed \'s/^{,//\')',
            'inv_total=$inv_sh',
            'inv_err=""',
            'if [ "$inv_smb" = "absent" ] && [ "$inv_nfs" = "absent" ]; then inv_err="this device runs no file server: neither samba nor an NFS export tool is installed"; else inv_err="$inv_samba_err$inv_nfs_err"; fi',
            'inv_ansJson=$(printf \'{"shares":[%s],"total":%s,"results":[],"error":"%s","smba":"%s","nfspd":"%s","admin":%s}\' "$inv_json" "$inv_total" "$(inv_clean "$inv_err")" "$inv_smb" "$inv_nfs" "$inv_admin")',
            obj.wgAnswerSh(obj.SH_MARKER, 'inv_ansJson')
        ].join(String.fromCharCode(10));
    };

    /**
     * @brief Mutating Linux run: NFS exports ONLY, and only inside /etc/exports.d/invscanner-<name>.exports -
     * one file per export the plugin created (the /etc/cron.d rule of v5.10.0). /etc/exports itself is never
     * written, an export another file defines is never removed, and every Samba share is refused with the
     * reason: its definition lives in the administrator's own smb.conf, and both `net conf` and a text edit
     * rewrite that file - dropping the comments in it. `exportfs -r` afterwards makes the daemon read the
     * directory again, and the run verifies the answer instead of trusting the exit code.
     * @param {Array<object>} ops - obj.shSanitizeOps output.
     * @returns {string} POSIX shell source.
     */
    obj.shBuildLinuxApplyScript = function (ops) {
        var lines = (ops || []).map(function (o) {
            return [o.op, o.name || '', o.path || '', o.client || o.who || '', o.right || '',
            (o.description || '')].join(String.fromCharCode(31));
        }).join(String.fromCharCode(10));
        var b64 = Buffer.from(lines, 'utf8').toString('base64');
        return [
            'inv_opsb64="' + b64 + '"',
            'inv_res=""',
            'inv_q() { printf "%s" "$1" | tr -d \'\\\\"`\' | tr \'\\n\\r\\t\' \'   \' | cut -c1-300; }',
            // the rights check AT THE WRITE, not before the guards: a run without root still answers every
            // structural refusal the device would give it (a name that is not ours, a folder that is not
            // exported, an export another file defines) and only the statement that really writes reports it
            'inv_must_write() { if [ "$inv_admin" = "true" ]; then return 0; fi; inv_err="this agent runs without root rights - the operating system refuses every change of an export, so nothing was written"; return 1; }',
            'inv_dir=/etc/exports.d',
            'inv_note=""',
            // the same honest refusal as on Windows: an exportfs -r without root changes nothing at all
            'inv_admin=false; if [ "$(id -u)" = "0" ]; then inv_admin=true; fi',
            'printf "%s" "$inv_opsb64" | base64 -d | tr \'\\n\' \'\\036\' > /dev/null 2>&1',
            'inv_ops=$(printf "%s" "$inv_opsb64" | base64 -d 2>/dev/null)',
            'inv_us=$(printf \'\\037\')',
            'while IFS="$inv_us" read -r inv_op inv_name inv_path inv_client inv_right inv_cmt; do',
            '  [ -n "$inv_op" ] || continue',
            '  inv_ok=false; inv_err=""; inv_note=""',
            '  case "$inv_name" in *[!A-Za-z0-9_-]*|""|.) inv_err="the share name is not usable as an exports.d file name";; esac',
            '  if [ -z "$inv_err" ]; then',
            '  inv_f="$inv_dir/invscanner-$inv_name.exports"',
            '  case "$inv_op" in block|unblock) inv_err="an NFS export has no deny entry - revoke the client instead";;',
            '  *)',
            '  if ! command -v exportfs >/dev/null 2>&1; then inv_err="exportfs is not available on this device - the NFS server is not installed"; else',
            '  if [ ! -d "$inv_dir" ]; then inv_err="/etc/exports.d does not exist on this device - this plugin never writes /etc/exports itself"; else',
            '  inv_ismine=false; if [ -f "$inv_f" ]; then inv_ismine=true; fi',
            '  inv_is_samba=false',
            '  if [ "$inv_ismine" = "false" ]; then if grep -hE "^[ \\t]*\\[$inv_name\\]" /etc/samba/smb.conf 2>/dev/null | grep -q .; then inv_is_samba=true; fi; fi',
            '  if [ "$inv_is_samba" = "true" ]; then inv_err="this is a Samba share: its definition lives in /etc/samba/smb.conf, which this plugin never rewrites"; else',
            '  case "$inv_op" in',
            '    create)',
            '      if [ "$inv_ismine" = "true" ]; then inv_err="this plugin already exports under that name"; fi',
            '      if [ -z "$inv_err" ]; then if [ ! -d "$inv_path" ]; then inv_err="no such folder on this device: $(inv_q "$inv_path")"; fi; fi',
            '      if [ -z "$inv_err" ]; then if exportfs -v 2>/dev/null | awk \'{print $1}\' | grep -Fxq "$inv_path"; then inv_err="that folder is already exported by another file - this plugin only manages exports it created"; fi; fi',
            '      if [ -z "$inv_err" ] && inv_must_write; then printf "%s %s(%s,sync,wdelay,root_squash,no_subtree_check)\\n" "$inv_path" "$inv_client" "$inv_right" > "$inv_f" && chmod 0644 "$inv_f" && chown root:root "$inv_f" && exportfs -r 2>/dev/null && inv_ok=true; fi',
            '      if [ "$inv_ok" = "true" ]; then inv_note="exported in $(inv_q "$inv_f") - the folder permissions (POSIX ACLs) are unchanged"; fi',
            '      ;;',
            '    change)',
            '      if [ "$inv_ismine" = "false" ]; then inv_err="this export is not defined by a file of this plugin"; fi',
            '      if [ -z "$inv_err" ] && inv_must_write; then printf "%s %s(%s,sync,wdelay,root_squash,no_subtree_check)\\n" "$inv_path" "$inv_client" "$inv_right" > "$inv_f" && exportfs -r 2>/dev/null && inv_ok=true; fi',
            '      ;;',
            '    delete)',
            '      if [ "$inv_ismine" = "false" ]; then inv_err="this export is not defined by a file of this plugin, so it is not removed"; fi',
            '      if [ -z "$inv_err" ] && inv_must_write; then if rm -f "$inv_f" && exportfs -r 2>/dev/null; then inv_ok=true; inv_note="the file and its data are untouched - only the export was withdrawn"; fi; fi',
            '      ;;',
            '    grant)',
            '      if [ "$inv_ismine" = "false" ]; then inv_err="this export is not defined by a file of this plugin"; fi',
            '      if [ -z "$inv_err" ] && inv_must_write; then if grep -q "^[ \\t]*$inv_path " "$inv_f" 2>/dev/null; then sed -i.bak "s#^\\([ \\t]*$inv_path\\)[ \\t].*#\\1 $inv_client($( [ "$inv_right" = "ro" ] && echo ro || echo rw ),sync,wdelay,root_squash,no_subtree_check)#" "$inv_f"; else printf "%s %s(%s,sync,wdelay,root_squash,no_subtree_check)\\n" "$inv_path" "$inv_client" "$inv_right" >> "$inv_f"; fi; exportfs -r 2>/dev/null && inv_ok=true; fi',
            '      if [ -z "$inv_err" ]; then rm -f "$inv_f.bak"; fi',
            '      ;;',
            '    revoke)',
            '      if [ "$inv_ismine" = "false" ]; then inv_err="this export is not defined by a file of this plugin"; fi',
            '      if [ -z "$inv_err" ] && inv_must_write; then if sed -i.bak "/^[ \\t]*$inv_path[ \\t]/d" "$inv_f" 2>/dev/null; then rm -f "$inv_f.bak"; if exportfs -r 2>/dev/null; then inv_ok=true; inv_note="the client no longer appears in the file - an empty export file exports nothing"; fi; fi; fi',
            '      ;;',
            '  esac',
            '  fi;',
            '  fi;',
            '  fi;',
            '  ;;',
            '  esac',
            // closes the "nothing refused so far" guard of this iteration - without it the whole script is a
            // syntax error, which only a real shell reports (sh -n in CI): the PowerShell parser cannot see it
            '  fi',
            '  inv_res="$inv_res{\\"op\\":\\"$(inv_q "$inv_op")\\",\\"target\\":\\"$(inv_q "$inv_name")\\",\\"ok\\":$inv_ok,\\"error\\":\\"$(inv_q "$inv_err")\\",\\"note\\":\\"$(inv_q "$inv_note")\\"},"',
            'done <<INVEOF',
            '$inv_ops',
            'INVEOF',
            'inv_res=$(printf "%s" "$inv_res" | sed \'s/,$//\')',
            'inv_ansJson=$(printf \'{"shares":[],"total":0,"results":[%s],"error":""}\' "$inv_res")',
            obj.wgAnswerSh(obj.SH_MARKER, 'inv_ansJson')
        ].join(String.fromCharCode(10));
    };

    // ---- transport, storage, handlers ----

    /** @brief Append a line to the share log (rotated ~5 MB). Records operations and outcomes. */
    obj.shLog = function (line) {
        try {
            var dir = path.dirname(obj.shLogPath);
            if (!fs.existsSync(dir)) { fs.mkdirSync(dir, { recursive: true }); }
            try { if (fs.existsSync(obj.shLogPath) && (fs.statSync(obj.shLogPath).size > 5 * 1024 * 1024)) { fs.renameSync(obj.shLogPath, obj.shLogPath + '.old'); } } catch (e) { }
            fs.appendFileSync(obj.shLogPath, new Date().toISOString() + ' ' + String(line).replace(/\r?\n/g, ' ') + String.fromCharCode(10));
        } catch (e) { }
    };

    obj.shLoadResults = function () {
        obj.shResults = {};
        try {
            if (fs.existsSync(obj.shResultsPath)) {
                var d = JSON.parse(fs.readFileSync(obj.shResultsPath, 'utf8'));
                if (d && typeof d === 'object' && !Array.isArray(d)) { obj.shResults = d; }
            }
        } catch (e) { obj.shResults = {}; }
    };
    obj.shSaveResults = function () {
        try { fs.writeFileSync(obj.shResultsPath, JSON.stringify(obj.shResults, null, 2)); } catch (e) { }
    };

    /**
     * @brief Send a share script to one online, idle node of a supported platform.
     * @param {string} nodeid - The node id.
     * @param {string} script - The generated script.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {object} { started } | { busy: true } | { error }.
     */
    obj.shDispatch = function (nodeid, script, platform, kind) {
        try {
            var ws = obj.meshServer.webserver;
            if (!obj.routeHookInstalled) { try { obj.installRouteHook(); } catch (e) { } }
            var agent = (ws != null && ws.wsagents != null) ? ws.wsagents[nodeid] : null;
            if ((agent == null) || (typeof agent.send !== 'function')) { return { error: 'offline' }; }
            if ((obj.shPending[nodeid] != null) || (obj.svcPending != null && obj.svcPending[nodeid] != null) ||
                (obj.staPending != null && obj.staPending[nodeid] != null) ||
                (obj.tskPending != null && obj.tskPending[nodeid] != null) || (obj.netPending != null && obj.netPending[nodeid] != null) ||
                (obj.luPending != null && obj.luPending[nodeid] != null) || (obj.syPending != null && obj.syPending[nodeid] != null) ||
                (obj.licPending != null && obj.licPending[nodeid] != null) || (obj.rbPending != null && obj.rbPending[nodeid] != null) ||
                (obj.wuPending != null && obj.wuPending[nodeid] != null) || (obj.devPending != null && obj.devPending[nodeid] != null) ||
                (obj.wgPending != null && obj.wgPending[nodeid] != null) || (obj.osPending != null && obj.osPending[nodeid] != null) ||
                (obj.swPending != null && obj.swPending[nodeid] != null) ||
                (obj.gpPending != null && obj.gpPending[nodeid] != null) || (obj.srPending != null && obj.srPending[nodeid] != null || (obj.prPending != null && obj.prPending[nodeid] != null))) { return { busy: true }; }
            var sid = obj.SH_SESSION_PREFIX + obj.safeNodeDir(nodeid);
            var entry = { nodeid: nodeid, sid: sid, since: Date.now() };
            entry.timer = setTimeout(function () { obj.shTimeout(entry); }, obj.SH_TIMEOUT_MS);
            obj.shPending[nodeid] = entry;
            // v6.8.0 (issue #19): a run that only READS lowers its own process priority on the device.
            var low = obj.lowPriorityKind(kind);
            var cmd = (platform === 'linux')
                ? { action: 'runcommands', type: 3, cmds: obj.osLinuxTransport(script, low), runAsUser: 0, reply: true, sessionid: sid, responseid: sid }
                : { action: 'runcommands', type: 1, cmds: obj.wgTransport(script, low), runAsUser: 0, reply: true, sessionid: sid, responseid: sid };
            try { agent.send(JSON.stringify(cmd)); }
            catch (ex) { clearTimeout(entry.timer); delete obj.shPending[nodeid]; return { error: 'send-failed: ' + ex.message }; }
            return { started: true, sid: sid };
        } catch (e) { return { error: e.message }; }
    };

    /** @brief True when a node currently has a share run in flight. */
    obj.shIsBusy = function (nodeid) { return (nodeid != null) && (obj.shPending != null) && (obj.shPending[nodeid] != null); };

    /** @brief Shape one stored answer into the bounded record this plugin keeps. */
    obj.shShape = function (data, entry) {
        var s = function (v, n) { return String(v == null ? '' : v).substring(0, n); };
        var b = function (v) { return v === true; };
        var i = function (v) { var n = parseInt(v, 10); return isNaN(n) ? 0 : n; };
        var aceList = function (arr, cap) {
            if (!Array.isArray(arr)) { return []; }
            return arr.slice(0, cap).map(function (x) {
                return {
                    sid: s(x && x.sid, 120), name: s(x && x.name, 300), allow: b(x && x.allow),
                    right: s(x && x.right, 10), mask: s(x && x.mask, 14), inherited: b(x && x.inherited),
                    open: b(x && x.open), wide: b(x && x.wide)
                };
            });
        };
        var rec = { time: new Date().toISOString(), platform: s(entry.platform, 10) };
        if (data == null) {
            rec.error = 'unparsable';
            rec.shares = []; rec.results = []; rec.total = 0; rec.maps = [];
            return rec;
        }
        rec.shares = Array.isArray(data.shares) ? data.shares.slice(0, obj.SH_MAX_SHARES).map(function (x) {
            var perms = aceList(x && x.perms, obj.SH_MAX_ACES);
            var sh = {
                name: s(x && x.name, 200), path: s(x && x.path, 600), description: s(x && x.description, 500),
                provider: s(x && x.provider, 10), kind: s(x && x.kind, 12), state: s(x && x.state, 20),
                special: b(x && x.special), clustered: b(x && x.clustered), hidden: b(x && x.hidden),
                caching: s(x && x.caching, 20), folderEnum: s(x && x.folderEnum, 20),
                currentUsers: i(x && x.currentUsers), temporary: b(x && x.temporary),
                perms: perms, permError: s(x && x.permError, 300),
                ntfs: aceList(x && x.ntfs, obj.SH_MAX_ACES), ntfsOwner: s(x && x.ntfsOwner, 300),
                ntfsError: s(x && x.ntfsError, 300),
                pathExists: b(x && x.pathExists), openCount: i(x && x.openCount),
                openWho: Array.isArray(x && x.openWho) ? x.openWho.slice(0, 8).map(function (w) { return s(w, 300); }) : [],
                exposed: b(x && x.exposed), wide: b(x && x.wide), editable: b(x && x.editable)
            };
            // a Linux answer names its provider and its clients instead of the SMB-only fields
            if (x && (x.provider === 'samba')) {
                sh.readonly = s(x.readonly, 10); sh.writeList = s(x.writeList, 300);
                sh.validUsers = s(x.validUsers, 300); sh.guest = s(x.guest, 10); sh.hostsAllow = s(x.hostsAllow, 300);
            }
            if (x && (x.provider === 'nfs')) { sh.clients = s(x.clients, 300); }
            return sh;
        }) : [];
        rec.total = i(data.total);
        rec.maps = Array.isArray(data.maps) ? data.maps.slice(0, obj.SH_MAX_MAPS).map(function (m) {
            return { drive: s(m && m.drive, 10), remote: s(m && m.remote, 400), user: s(m && m.user, 300), account: s(m && m.account, 200) };
        }) : [];
        rec.users = i(data.users);
        rec.skippedUsers = i(data.skippedUsers);
        rec.openError = s(data.openError, 300);
        rec.source = s(data.source, 10);
        // whether this agent may change anything at all, and what the name lookups cost - both are said in the
        // branch instead of arriving as a row of identical error strings
        rec.admin = (data.admin === true);
        rec.runAs = s(data.runAs, 200);
        rec.unresolved = i(data.unresolved);
        rec.namesFromTableOnly = (data.namesFromTableOnly === true);
        if (data.smba != null) { rec.samba = s(data.smba, 10); }
        if (data.nfspd != null) { rec.nfsd = s(data.nfspd, 10); }
        rec.results = Array.isArray(data.results) ? data.results.slice(0, obj.SH_MAX_RESULTS).map(function (r) {
            return { op: s(r && r.op, 20), target: s(r && r.target, 200), ok: b(r && r.ok), error: s(r && r.error, 300), note: s(r && r.note, 600) };
        }) : [];
        if (data.error) { rec.error = s(data.error, 300); }
        return rec;
    };

    /** @brief Answer of a share session (consumed by lib/collector.js). */
    obj.shHandleResponse = function (nodeid, command) {
        var entry = obj.shPending[nodeid];
        if (entry == null) { return; }
        if (entry.timer) { clearTimeout(entry.timer); }
        delete obj.shPending[nodeid];
        var text = (typeof command.result === 'string') ? command.result : JSON.stringify(command.result || '');
        var data = obj.wgPayloadFromTextB64(text, obj.SH_MARKER);
        if ((data == null) && (typeof entry.cbuf === 'string')) { data = obj.wgPayloadFromTextB64(entry.cbuf, obj.SH_MARKER); }
        var rec = obj.shShape((data == null) ? null : data, entry);
        if (data == null) { rec.error = (text.indexOf(obj.SH_MARKER) >= 0) ? 'unparsable' : 'no-marker'; }
        var okCount = rec.results.filter(function (x) { return x.ok; }).length;
        // an APPLY run answers no listing - it must not wipe the last one (same rule as every other engine)
        var prev = obj.shResults[obj.safeNodeDir(nodeid)];
        if (entry.kind === 'list') {
            rec.listTime = rec.time;
        } else if (prev) {
            rec.shares = prev.shares || []; rec.total = prev.total || 0; rec.maps = prev.maps || [];
            rec.users = prev.users || 0; rec.skippedUsers = prev.skippedUsers || 0; rec.source = prev.source || '';
            rec.samba = prev.samba; rec.nfsd = prev.nfsd; rec.listTime = prev.listTime || prev.time;
        } else {
            rec.listTime = '';
        }
        obj.shResults[obj.safeNodeDir(nodeid)] = rec;
        obj.shSaveResults();
        obj.shLog(nodeid + ' - ' + (entry.kind || 'list') + ': ' + rec.shares.length + ' share(s) of ' +
            rec.total + ', ' + okCount + '/' + rec.results.length + ' operation(s) ok' +
            (rec.error ? (' error=' + rec.error) : ''));
        obj.wgRaiseNodeEvent(nodeid, 'Shared folders: ' + (entry.kind === 'list'
            ? (rec.shares.length + ' share(s) listed.')
            : (okCount + ' of ' + rec.results.length + ' operation(s) succeeded.')));
    };

    /** @brief Watchdog for a share session that never answered. */
    obj.shTimeout = function (entry) {
        if ((entry == null) || (obj.shPending[entry.nodeid] !== entry)) { return; }
        delete obj.shPending[entry.nodeid];
        var rec = { time: new Date().toISOString(), platform: String(entry.platform || ''), shares: [], results: [], total: 0, maps: [], error: 'timeout' };
        var prev = obj.shResults[obj.safeNodeDir(entry.nodeid)];
        if (prev) {
            rec.shares = prev.shares || []; rec.total = prev.total || 0; rec.maps = prev.maps || [];
            rec.samba = prev.samba; rec.nfsd = prev.nfsd; rec.listTime = prev.listTime || prev.time || '';
        }
        obj.shResults[obj.safeNodeDir(entry.nodeid)] = rec;
        obj.shSaveResults();
        obj.shLog(entry.nodeid + ' - no answer within the timeout');
    };

    /** @brief The platform a share run may target: windows or linux, nothing else. */
    obj.shPlatformOf = function (node) {
        var p = '';
        try { p = obj.osPlatformOf(node); } catch (e) { p = ''; }
        return (p === 'windows' || p === 'linux') ? p : '';
    };

    /** @brief POST sh_list: dispatch the read-only listing on one device. */
    obj.shListHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            var pf = obj.shPlatformOf(docs[0]);
            if (!pf) { return send({ error: 'Shared folders are managed on Windows and Linux devices.' }); }
            var script = (pf === 'linux') ? obj.shBuildLinuxListScript() : obj.shBuildWinListScript();
            var r = obj.shDispatch(nodeid, script, pf, 'list');
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: 'Another task is running on this device - try again later.' }); }
            if (obj.shPending[nodeid]) { obj.shPending[nodeid].kind = 'list'; obj.shPending[nodeid].platform = pf; }
            obj.shLog(nodeid + ' - list dispatched by ' + ((user && user.name) || '?'));
            send({ started: true });
        });
    };

    /**
     * @brief POST sh_apply: run a validated DATA-ONLY operation list on ONE device. The typed device name is
     * required for everything that puts a folder on the network, takes one off it or widens an identity
     * (create, change, delete, grant) and is re-checked here, so a bypassed browser prompt is still refused.
     */
    obj.shApplyHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var rawOps = body.ops;
        if (typeof rawOps === 'string') { try { rawOps = JSON.parse(rawOps); } catch (e) { return send({ error: 'The operation list is not valid JSON.' }); } }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            var node = docs[0];
            var pf = obj.shPlatformOf(node);
            if (!pf) { return send({ error: 'Shared folders are managed on Windows and Linux devices.' }); }
            var ops = obj.shSanitizeOps(rawOps, pf);
            if (ops == null) {
                return send({ error: 'The operation list is unusable - nothing was sent to the device. Create, change, delete, grant, revoke, block and unblock are the only operations, and a folder permission is never one of them.' });
            }
            var needsConfirm = ops.some(function (o) { return obj.shNeedsConfirm(o.op); });
            if (needsConfirm) {
                var want = String((typeof node.name === 'string' && node.name.trim() !== '') ? node.name.trim() : (node.rname || node.name || ''));
                var got = String(body.confirm || '').trim();
                if (got.toLowerCase() !== String(want).toLowerCase()) {
                    return send({ error: 'Confirmation does not match the device name - nothing was sent to the device.' });
                }
            }
            var unknown = obj.shUnknownTarget(nodeid, ops);
            if (unknown !== '') { return send({ error: unknown.charAt(0).toUpperCase() + unknown.substring(1) + '.' }); }
            var prot = obj.shProtectedTarget(nodeid, ops);
            if (prot !== '') { return send({ error: prot.charAt(0).toUpperCase() + prot.substring(1) + '.' }); }
            var script = (pf === 'linux') ? obj.shBuildLinuxApplyScript(ops) : obj.shBuildWinApplyScript(ops);
            var r = obj.shDispatch(nodeid, script, pf);
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: 'Another task is running on this device - try again later.' }); }
            if (obj.shPending[nodeid]) { obj.shPending[nodeid].kind = 'apply'; obj.shPending[nodeid].platform = pf; }
            // the log names the operation, the share and the actor - never a folder path, an account name or
            // a description: a share name can be a person's home folder and the description is free text
            obj.shLog(nodeid + ' - apply dispatched by ' + ((user && user.name) || '?') +
                (needsConfirm ? ' (device name confirmed)' : '') + ': ' +
                ops.map(function (o) { return o.op + ' ' + o.name; }).join(','));
            send({ started: true, ops: ops.length });
        });
    };

    /** @brief POST sh_get: the STORED listing of one device - no device traffic. */
    obj.shGetHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var nodeid = String((req.body || {}).nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var e = obj.shResults[obj.safeNodeDir(nodeid)] || null;
        var p = obj.shPending[nodeid];
        send({ nodeId: nodeid, data: e, pending: p ? { since: p.since, kind: p.kind || '' } : null });
    };

    /** @brief POST sh_status: every supported device with the counts of its stored listing. */
    obj.shStatusHandler = function (req, res, user) {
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
                            var pf = obj.shPlatformOf(nd);
                            if (!pf) { continue; }
                            var e = obj.shResults[obj.safeNodeDir(nd._id)];
                            var open = 0, wide = 0, broken = 0, hid = 0, own = 0;
                            if (e && Array.isArray(e.shares)) {
                                for (var k = 0; k < e.shares.length; k++) {
                                    var sh = e.shares[k];
                                    if (sh.exposed === true) { open++; }
                                    if (sh.wide === true) { wide++; }
                                    if (sh.editable !== true) { own++; }
                                    if ((sh.path !== '') && (sh.pathExists !== true)) { broken++; }
                                    if (sh.hidden === true) { hid++; }
                                }
                            }
                            devices.push({
                                id: nd._id, host: obj.getHostName(nd), given: (typeof nd.name === 'string') ? nd.name.trim() : '',
                                group: meshNames[nd.meshid] || nd.meshid || '', os: String(nd.osdesc || '').substring(0, 120), platform: pf,
                                online: (ws != null && ws.wsagents != null && ws.wsagents[nd._id] != null),
                                last: e ? {
                                    time: e.time, listTime: e.listTime || e.time, shares: (e.shares || []).length, total: e.total || 0,
                                    open: open, wide: wide, broken: broken, hidden: hid, readOnly: own,
                                    admin: (e.admin === true), runAs: e.runAs || '',
                                    maps: (e.maps || []).length, ops: (e.results || []).length, error: e.error || ''
                                } : null,
                                pending: obj.shPending[nd._id] ? { since: obj.shPending[nd._id].since, kind: obj.shPending[nd._id].kind || '' } : null
                            });
                        }
                    }
                    send({ devices: devices, running: Object.keys(obj.shPending || {}).length > 0 });
                });
            });
        } catch (e) { send({ error: e.message }); }
    };
};
