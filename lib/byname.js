/**
 * @file lib/byname.js
 * @brief The FLIPPED VIEW of issue #23 (v6.9.0): not "pick devices, then an action", but "pick a NAME, then the
 * devices that have it". Every listing this plugin already stores is grouped by name across the fleet, so an
 * administrator who has the account `smith` on three machines sees ONE row for `smith` with its three devices -
 * and the operations the device's Manage dialog offers for `smith`, offered for all of them at once.
 *
 * THREE rules shape this module, and each one is a consequence of something that was measured or shipped before:
 *
 *  1. A NAME IS NOT THE SAME OBJECT ON EVERY DEVICE. `smith` on three machines are three different accounts with
 *     three different SIDs; the startup entry "OneDrive" has another path and another bitness on each; the share
 *     "data" points at another folder. So a group row always reports which of its facts DIFFER between the
 *     devices (the `versionVaried` rule of the assessment table, applied to everything), and the per-device
 *     detail names the identity that device reported. Nothing here pretends a name is one object.
 *  2. A MUTATION IS ADDRESSED BY THE IDENTITY THE DEVICE'S OWN LISTING REPORTED - never by the text an admin
 *     typed. `bn_apply` re-reads the stored record of every device at dispatch time and builds the operation
 *     from that record's own SID / path / `appr`+`wow` / hive / next hop. The name in the request only SELECTS
 *     the group; it never becomes a target. That is also why no `target` ever travels to the browser and back.
 *  3. THIS MODULE OWNS NO CHANNEL, exactly like lib/devtemplates.js and lib/infocollection.js: no session
 *     prefix, no marker, no script of its own and no pending map. Every operation is sanitized by the OWNING
 *     engine's sanitizer, checked by the OWNING engine's per-device guards (obj.dtGuardOps), built by the OWNING
 *     engine's builder (obj.dtBuildScript) and sent by the OWNING engine's dispatch (obj.dtDispatchEng). So a
 *     by-name run is indistinguishable on the wire from pressing the same button in that engine's dialog, every
 *     device-side refusal still runs, and none of the seventeen busy checks had to be extended.
 *
 * What this module READS is the stored answer of the owning engine (obj.icResultsMap - the canonical map of all
 * eleven stores, v6.8.0), so building the index sends NO agent command at all. A device that was never listed
 * simply has no rows: the answer reports how many devices were ever read (`listed` against `devices`), because
 * "no device has that account" and "no device was ever asked" must not look the same.
 *
 * What is deliberately NOT offered by name is listed in obj.BN_NOT_BY_NAME, each with its reason - the issue
 * says "there will be options that simply make no sense in bulk", and an omission nobody wrote down is
 * indistinguishable from an oversight (the IC_EXCLUDED rule of v6.8.0).
 *
 * No state file: this module stores nothing of its own. Log: by-name.log (the source, the operation, the counts
 * and the actor; the group NAME is logged only where it is a plain label - never a path, a pattern, a registry
 * key, a SID or a value).
 *
 * Part of the MeshCentral Inventory & Vulnerability Scanner plugin; see ../inventoryscanner.js
 * for the module list and the attach order. Every member is attached to the shared plugin object, so
 * cross-module calls go through obj.name(...) and stay replaceable at runtime.
 *
 * @module lib/byname
 * @version 6.9.0
 */
'use strict';

const fs = require('fs');
const path = require('path');

/**
 * @brief Attach this module's members to one plugin instance.
 * @param {object} obj - The plugin object created by the entry point.
 */
module.exports.attach = function (obj) {

    // ---- bounds ----

    /** @type {number} Devices one index walk looks at (the same bound obj.buildFleetIndex uses). */
    obj.BN_MAX_NODES = 5000;
    /** @type {number} Group rows one index answer carries. Beyond it the answer says it was truncated. */
    obj.BN_MAX_NAMES = 600;
    /** @type {number} Devices one detail answer carries for a single name. */
    obj.BN_MAX_DEVICES = 300;
    /** @type {number} Rows of ONE name on ONE device that become operations. A name can legitimately appear
     *  several times on one machine (a Run key in HKLM and in three loaded user hives), and one run must stay a
     *  small script - so the rest are reported as refused with that reason instead of silently dropped. */
    obj.BN_MAX_ROWS_PER_DEVICE = 8;
    /** @type {number} Devices one by-name run may touch - the bound every bulk mutation of this plugin uses. */
    obj.BN_MAX_APPLY_DEVICES = 200;
    /** @type {number} Distinct values of one fact a group row reports before it says "and N more". */
    obj.BN_MAX_FACT_VALUES = 5;

    // ---- the vocabulary ----

    /**
     * @brief The identities a share permission may be changed for in bulk. ONLY well-known SIDs: a well-known SID
     * means the same account on every device, while a LOCAL account's SID exists only on the machine it was read
     * from (the caveat lib/devtemplates.js states for the same reason). Nothing here ever turns a name into a
     * SID - that direction measured 42 s and then a failure on a German domain member (v6.3.0).
     * @type {Array<object>}
     */
    obj.BN_WHO = [
        { sid: 'S-1-1-0', label: 'Everyone (S-1-1-0)' },
        { sid: 'S-1-5-32-545', label: 'Users (S-1-5-32-545)' },
        { sid: 'S-1-5-32-546', label: 'Guests (S-1-5-32-546)' },
        { sid: 'S-1-5-11', label: 'Authenticated users (S-1-5-11)' },
        { sid: 'S-1-5-7', label: 'Anonymous logon (S-1-5-7)' }
    ];

    /** @brief The start types an `enable` may restore - the owning engine's own vocabulary (obj.SVC_START_TYPES). */
    obj.BN_START_TYPES = ['automatic', 'automaticdelayed', 'manual'];

    /**
     * @brief Every grouping this view offers. One entry per stored listing, and each one says: which engine owns
     * the rows, how a row is read out of that engine's record (`rows`), which facts may DIFFER between devices,
     * which operations make sense by name (`ops`), how an operation becomes the owning engine's own op object
     * (`build`) and what a single row refuses before the device is ever asked (`refuse` - only where the engine
     * has no server-side guard of its own; everything else is left to obj.dtGuardOps and to the device).
     *
     * `target` is the identity of ONE row as that device reported it. It is built here, used here and never sent
     * to a browser: `bn_apply` derives it again from the stored record at dispatch time (rule 2).
     * @type {Array<object>}
     */
    obj.BN_SOURCES = [
        {
            key: 'accounts', eng: 'lu', label: 'Local accounts', noun: 'account', logName: true,
            win: true, nix: true, readonly: false,
            identity: 'the SID on Windows and the uid on Linux - the same NAME is a different account on every device, so the run addresses each device\'s own',
            facts: ['sid', 'enabled', 'admin', 'builtin', 'fullName', 'lastLogon', 'pwLastSet'],
            factLabels: { sid: 'SID / uid', enabled: 'enabled', admin: 'administrator', builtin: 'built-in administrator', fullName: 'full name', lastLogon: 'last logon', pwLastSet: 'password last set' },
            ops: [
                { op: 'enable', label: 'Enable it on every device that has it' },
                { op: 'disable', label: 'Disable it on every device that has it' },
                { op: 'setpw', label: 'Set ONE new password on every device that has it', pw: true },
                { op: 'delete', label: 'DELETE the account on every device that has it', destructive: true }
            ],
            rows: function (rec) {
                var list = (rec && Array.isArray(rec.users)) ? rec.users : [];
                return list.map(function (u) {
                    var nm = String((u && u.name) || '');
                    return {
                        g: nm, label: nm,
                        sub: (u && u.builtin === true) ? 'built-in administrator' : ((u && u.admin === true) ? 'administrator' : ''),
                        note: String((u && u.description) || ''),
                        facts: {
                            sid: String((u && u.sid) || ''), enabled: (u && u.enabled === true), admin: (u && u.admin === true),
                            builtin: (u && u.builtin === true), fullName: String((u && u.fullName) || ''),
                            lastLogon: String((u && u.lastLogon) || ''), pwLastSet: String((u && u.pwLastSet) || '')
                        },
                        target: { name: nm },
                        mutable: (nm !== ''), why: (nm === '') ? 'the listing reported an account without a name' : ''
                    };
                });
            },
            build: function (op, t) { return { op: op, name: t.name }; },
            // the device refuses these too (RID 500 is never disabled or deleted) - answering here saves a run
            refuse: function (op, row) {
                if ((row.facts.builtin === true) && ((op === 'disable') || (op === 'delete'))) {
                    return 'the built-in administrator account is never ' + ((op === 'disable') ? 'disabled' : 'deleted');
                }
                return '';
            }
        },
        {
            key: 'profiles', eng: 'lu', label: 'User profiles', noun: 'profile', logName: false,
            win: true, nix: true, readonly: false,
            identity: 'the profile SID on Windows and the owner uid on Linux - the DIRECTORY is only the label the issue asks for ("C:\\Users\\smith with its 3 devices and their last use date")',
            facts: ['sid', 'name', 'loaded', 'last', 'dirMtime', 'orphan'],
            factLabels: { sid: 'SID / uid', name: 'local account', loaded: 'in use by a session', last: 'last use', dirMtime: 'directory changed', orphan: 'no local account' },
            ops: [
                { op: 'deleteprofile', label: 'DELETE the profile on every device that has it', destructive: true }
            ],
            rows: function (rec) {
                var list = (rec && Array.isArray(rec.profiles)) ? rec.profiles : [];
                return list.map(function (p) {
                    var pt = String((p && p.path) || '');
                    return {
                        g: pt, label: pt,
                        sub: String((p && p.name) || '') || ((p && p.orphan === true) ? 'no local account' : ''),
                        note: '',
                        facts: {
                            sid: String((p && p.sid) || ''), name: String((p && p.name) || ''), loaded: (p && p.loaded === true),
                            last: String((p && p.last) || ''), dirMtime: String((p && p.dirMtime) || ''), orphan: (p && p.orphan === true)
                        },
                        target: { sid: String((p && p.sid) || '') },
                        mutable: (pt !== ''), why: (pt === '') ? 'the listing reported a profile without a directory' : ''
                    };
                });
            },
            build: function (op, t) { return { op: op, sid: t.sid }; },
            refuse: function (op, row) {
                if (row.facts.loaded === true) { return 'the profile is in use by a logged-on session'; }
                if (String(row.target.sid || '') === '') { return 'the listing reported no SID for that profile'; }
                return '';
            }
        },
        {
            key: 'startup', eng: 'sta', label: 'Startup programs', noun: 'startup entry', logName: true,
            win: true, nix: true, readonly: false,
            identity: 'the entry name PLUS the hive, the approval subkey (`appr`) and the bitness (`wow`) that device\'s listing found - a 32-bit entry is never written into the 64-bit Run key',
            facts: ['enabled', 'kind', 'scope', 'user', 'appr', 'wow'],
            factLabels: { enabled: 'enabled', kind: 'kind', scope: 'scope', user: 'user hive', appr: 'state kept in', wow: '32-bit Run key' },
            ops: [
                { op: 'disable', label: 'Disable it on every device that has it (the OneDrive case)' },
                { op: 'enable', label: 'Enable it again on every device that has it' }
            ],
            rows: function (rec) {
                var list = (rec && Array.isArray(rec.entries)) ? rec.entries : [];
                return list.map(function (e) {
                    var nm = String((e && e.name) || '');
                    var ro = (String((e && e.kind) || '') === 'runonce');
                    var sub = String((e && e.scope) || '');
                    if (e && e.user) { sub += ' (' + String(e.user) + ')'; }
                    if (e && e.wow === true) { sub += ', 32-bit'; }
                    return {
                        g: nm, label: nm, sub: sub, note: String((e && e.command) || (e && e.path) || '').substring(0, 300),
                        facts: {
                            enabled: (e && e.enabled === true), kind: String((e && e.kind) || ''), scope: String((e && e.scope) || ''),
                            user: String((e && e.user) || ''), appr: String((e && e.appr) || ''), wow: (e && e.wow === true)
                        },
                        target: { name: nm, kind: String((e && e.kind) || ''), sid: String((e && e.sid) || ''), wow: (e && e.wow === true), appr: String((e && e.appr) || '') },
                        mutable: (!ro && nm !== ''),
                        why: ro ? 'a RunOnce entry is removed by Windows after one run - there is nothing to disable' : ((nm === '') ? 'the listing reported an entry without a name' : '')
                    };
                });
            },
            build: function (op, t) {
                var o = { op: op, kind: t.kind, name: t.name, sid: String(t.sid || ''), wow: (t.wow === true) };
                if (String(t.appr || '') !== '') { o.appr = String(t.appr); }
                return o;
            }
        },
        {
            key: 'services', eng: 'svc', label: 'Services', noun: 'service', logName: true,
            win: true, nix: true, readonly: false,
            identity: 'the service name (Windows) or the systemd unit name (Linux) as that device\'s listing reported it',
            facts: ['state', 'startMode', 'delayed', 'isOwn', 'unknownConfig', 'editable'],
            factLabels: { state: 'state', startMode: 'start type', delayed: 'delayed automatic', isOwn: 'runs the agent', unknownConfig: 'configuration unreadable', editable: 'administrator\'s own unit' },
            ops: [
                { op: 'start', label: 'Start it on every device that has it' },
                { op: 'stop', label: 'Stop it on every device that has it' },
                { op: 'enable', label: 'Enable it on every device that has it', start: true },
                { op: 'disable', label: 'Disable it on every device that has it' }
            ],
            rows: function (rec) {
                var list = (rec && Array.isArray(rec.services)) ? rec.services : [];
                return list.map(function (v) {
                    var nm = String((v && v.name) || '');
                    return {
                        g: nm, label: nm, sub: String((v && v.displayName) || ''), note: String((v && v.path) || '').substring(0, 300),
                        facts: {
                            state: String((v && v.state) || ''), startMode: String((v && v.startMode) || ''), delayed: (v && v.delayed === true),
                            isOwn: (v && v.isOwn === true), unknownConfig: (v && v.unknownConfig === true), editable: (v && v.editable !== false)
                        },
                        target: { name: nm },
                        mutable: (nm !== ''), why: (nm === '') ? 'the listing reported a service without a name' : ''
                    };
                });
            },
            build: function (op, t, extra) {
                var o = { op: op, name: t.name };
                if (op === 'enable') { o.start = String((extra && extra.start) || 'automatic'); }
                return o;
            }
            // no `refuse` here on purpose: obj.svcUnknownTarget and obj.svcProtectedTarget (through obj.dtGuardOps)
            // already answer with the exact reason for the agent's own service and an unreadable configuration
        },
        {
            key: 'tasks', eng: 'tsk', label: 'Scheduled tasks & cron jobs', noun: 'task', logName: true,
            win: true, nix: true, readonly: false,
            identity: 'the task name (Windows, its path re-derived on the device) or the /etc/cron.d file name (Linux)',
            facts: ['enabled', 'state', 'isProtected', 'runAs', 'lastResult', 'source', 'schedule'],
            factLabels: { enabled: 'enabled', state: 'state', isProtected: 'an operating-system task', runAs: 'runs as', lastResult: 'last result', source: 'defined in', schedule: 'schedule' },
            ops: [
                { op: 'enable', label: 'Enable it on every device that has it' },
                { op: 'disable', label: 'Disable it on every device that has it' }
            ],
            rows: function (rec, pf) {
                var out = [];
                if (pf !== 'linux') {
                    ((rec && Array.isArray(rec.tasks)) ? rec.tasks : []).forEach(function (t) {
                        var nm = String((t && t.name) || '');
                        out.push({
                            g: nm, label: nm, sub: String((t && t.path) || ''), note: (String((t && t.action) || '') + ' ' + String((t && t.args) || '')).trim().substring(0, 300),
                            facts: {
                                enabled: (t && t.enabled !== false), state: String((t && t.state) || ''), isProtected: (t && t.isProtected === true),
                                runAs: String((t && t.runAs) || ''), lastResult: String((t && t.lastResult) || ''), source: 'Task Scheduler', schedule: String((t && t.triggers) || '')
                            },
                            target: { name: nm },
                            mutable: (nm !== ''), why: (nm === '') ? 'the listing reported a task without a name' : ''
                        });
                    });
                } else {
                    ((rec && Array.isArray(rec.crons)) ? rec.crons : []).forEach(function (c) {
                        var nm = String((c && c.name) || '');
                        var ed = (c && c.editable !== false);
                        out.push({
                            g: nm, label: nm, sub: String((c && c.source) || '') + (c && c.user ? (' (' + String(c.user) + ')') : ''),
                            note: String((c && c.command) || '').substring(0, 300),
                            facts: {
                                enabled: (c && c.enabled !== false), state: '', isProtected: false, runAs: String((c && c.user) || ''),
                                lastResult: '', source: String((c && c.source) || ''), schedule: String((c && c.schedule) || '')
                            },
                            target: { name: nm },
                            mutable: (ed && nm !== ''),
                            why: ed ? ((nm === '') ? 'the listing reported a cron job without a name' : '') : 'only the entries in /etc/cron.d are writable here - /etc/crontab, a user crontab and a systemd timer are read-only'
                        });
                    });
                }
                return out;
            },
            build: function (op, t) { return { op: op, name: t.name }; }
            // no `refuse`: obj.tskProtectedTarget (through obj.dtGuardOps) names an operating-system task itself
        },
        {
            key: 'shares', eng: 'sh', label: 'Shared folders', noun: 'share', logName: true,
            win: true, nix: false, readonly: false,
            identity: 'the share name, and a permission change always travels as a WELL-KNOWN SID - a well-known SID means the same account on every device, a local account\'s SID does not',
            facts: ['kind', 'special', 'clustered', 'hidden', 'exposed', 'wide', 'editable', 'pathExists', 'currentUsers'],
            factLabels: { kind: 'kind', special: 'built-in administrative share', clustered: 'clustered', hidden: 'hidden', exposed: 'open to Everyone/Anonymous/Guests', wide: 'open to every authenticated account', editable: 'writable by this agent', pathExists: 'folder still there', currentUsers: 'open files' },
            ops: [
                { op: 'block', label: 'Deny one well-known identity access', who: true, win: true },
                { op: 'unblock', label: 'Lift a deny entry again', who: true, win: true }
            ],
            rows: function (rec) {
                // a printer share belongs to the Printers branch and an IPC$-type share is no folder - neither is a
                // shared folder, so neither is grouped here (v7.0.2: the shares grouping showed printer shares)
                var list = (rec && Array.isArray(rec.shares)) ? rec.shares.filter(function (v) {
                    var k = String((v && v.kind) || '');
                    return k !== 'printer' && k !== 'ipc';
                }) : [];
                return list.map(function (v) {
                    var nm = String((v && v.name) || '');
                    return {
                        g: nm, label: nm, sub: String((v && v.path) || ''), note: String((v && v.description) || '').substring(0, 300),
                        facts: {
                            kind: String((v && v.kind) || ''), special: (v && v.special === true), clustered: (v && v.clustered === true),
                            hidden: (v && v.hidden === true), exposed: (v && v.exposed === true), wide: (v && v.wide === true),
                            editable: (v && v.editable !== false), pathExists: (v && v.pathExists !== false), currentUsers: String((v && v.currentUsers) || '0')
                        },
                        target: { name: nm },
                        mutable: (nm !== ''), why: (nm === '') ? 'the listing reported a share without a name' : ''
                    };
                });
            },
            build: function (op, t, extra) { return { op: op, name: t.name, who: String((extra && extra.who) || '') }; }
            // no `refuse`: obj.shUnknownTarget and obj.shProtectedTarget name a built-in administrative share, a
            // clustered share and a share this plugin does not own themselves
        },
        {
            key: 'printers', eng: 'pr', label: 'Printers', noun: 'printer', logName: true,
            win: true, nix: true, readonly: false,
            identity: 'the printer (Windows) or CUPS queue (Linux) name as that device reported it - the driver and the port beside it are per-device facts and are shown as such',
            facts: ['shared', 'shareName', 'status', 'jobs', 'scope', 'driver', 'port'],
            factLabels: { shared: 'shared', shareName: 'share name', status: 'state (in the device\'s own words)', jobs: 'queued jobs', scope: 'belongs to', driver: 'driver', port: 'port / device URI' },
            ops: [
                { op: 'share', label: 'Share it under one share name', shareName: true },
                { op: 'unshare', label: 'Stop sharing it' }
            ],
            rows: function (rec) {
                var list = (rec && Array.isArray(rec.printers)) ? rec.printers : [];
                return list.map(function (v) {
                    var nm = String((v && v.name) || '');
                    var conn = (String((v && v.scope) || '') === 'connection');
                    return {
                        g: nm, label: nm, sub: (String((v && v.driver) || '') + ' / ' + String((v && v.port) || '')).trim(),
                        note: (String((v && v.comment) || '') + ' ' + String((v && v.location) || '')).trim().substring(0, 300),
                        facts: {
                            shared: (v && v.shared === true), shareName: String((v && v.shareName) || ''), status: String((v && v.status) || ''),
                            jobs: String((v && v.jobs) || '0'), scope: String((v && v.scope) || 'machine'),
                            driver: String((v && v.driver) || ''), port: String((v && v.port) || '')
                        },
                        target: { name: nm },
                        mutable: (!conn && nm !== ''),
                        why: conn ? 'a CONNECTION to another machine\'s share is never changed - it belongs to the server that shares it' : ((nm === '') ? 'the listing reported a printer without a name' : '')
                    };
                });
            },
            build: function (op, t, extra) {
                var o = { op: op, name: t.name };
                if (op === 'share') { o.shareName = String((extra && extra.shareName) || ''); }
                return o;
            }
            // no `refuse`: obj.prUnknownTarget and obj.prProtectedTarget answer for a connection and for a queue
            // that still has jobs in it
        },
        {
            key: 'netif', eng: 'net', label: 'Network adapters (DNS / DHCP)', noun: 'adapter', logName: true,
            win: true, nix: true, readonly: false,
            identity: 'the adapter name as that device reported it - Windows resolves it to its own ifIndex, Linux to its own interface; a name is never an address',
            facts: ['status', 'dhcp', 'isDefault', 'dns', 'mac'],
            factLabels: { status: 'status', dhcp: 'DHCP', isDefault: 'carries the default route', dns: 'DNS servers', mac: 'MAC address' },
            ops: [
                { op: 'setdns', label: 'Set the DNS servers of that adapter', servers: true },
                { op: 'setdhcp', label: 'Switch that adapter back to DHCP' }
            ],
            rows: function (rec) {
                var dns = Object.create(null);
                ((rec && Array.isArray(rec.dns)) ? rec.dns : []).forEach(function (d) {
                    var k = String((d && d.iface) || '');
                    if (k === '') { return; }
                    if (dns[k] == null) { dns[k] = []; }
                    ((d && Array.isArray(d.servers)) ? d.servers : []).forEach(function (x) {
                        var v = String(x || '');
                        if ((v !== '') && (dns[k].indexOf(v) < 0)) { dns[k].push(v); }
                    });
                });
                return ((rec && Array.isArray(rec.adapters)) ? rec.adapters : []).map(function (a) {
                    var nm = String((a && a.name) || '');
                    var sv = (dns[nm] || []).join(', ');
                    return {
                        g: nm, label: nm, sub: String((a && a.desc) || ''), note: '',
                        facts: {
                            status: String((a && a.status) || ''), dhcp: String((a && a.dhcp) === true ? 'yes' : (a && a.dhcp) === false ? 'no' : String((a && a.dhcp) || '')),
                            isDefault: (a && a.isDefault === true), dns: sv, mac: String((a && a.mac) || '')
                        },
                        target: { iface: nm },
                        mutable: (nm !== ''), why: (nm === '') ? 'the listing reported an adapter without a name' : ''
                    };
                });
            },
            build: function (op, t, extra) {
                if (op === 'setdns') { return { op: op, iface: t.iface, servers: String((extra && extra.servers) || '') }; }
                return { op: op, iface: t.iface };
            },
            refuse: function (op, row) {
                // setdns keeps a device reachable as long as the servers answer; switching the adapter that
                // carries the default route to DHCP hands the address to infrastructure this plugin cannot see
                if ((op === 'setdhcp') && (row.facts.isDefault === true)) {
                    return 'this adapter carries the default route - switching it to DHCP could take the device off the network, so it stays a per-device action with the device name typed';
                }
                return '';
            }
        },
        {
            key: 'netroute', eng: 'net', label: 'Routes', noun: 'route', logName: false,
            win: true, nix: true, readonly: false,
            identity: 'the destination prefix of that device\'s own routing table. A device can have several routes to the same prefix with a different next hop - each of them is its own row here and is deleted with its own next hop, because deleting by destination alone would guess which one is meant',
            facts: ['nextHop', 'iface', 'metric', 'proto', 'isDefault'],
            factLabels: { nextHop: 'next hop', iface: 'interface', metric: 'metric', proto: 'protocol', isDefault: 'the default route' },
            ops: [
                { op: 'delroute', label: 'DELETE the route on every device that has it', destructive: true }
            ],
            rows: function (rec) {
                return ((rec && Array.isArray(rec.routes)) ? rec.routes : []).map(function (r) {
                    var dest = String((r && r.dest) || '');
                    var pl = (r && r.prefixLen != null) ? String(r.prefixLen) : '';
                    var g = (pl === '') ? dest : (dest + '/' + pl);
                    var nh = String((r && r.nextHop) || '');
                    return {
                        g: g, label: g, sub: (nh === '') ? 'no next hop' : ('via ' + nh), note: '',
                        facts: {
                            nextHop: nh, iface: String((r && r.iface) || ''), metric: String((r && r.metric) || ''),
                            proto: String((r && r.proto) || ''), isDefault: (r && r.isDefault === true)
                        },
                        target: { dest: dest, prefixLen: (pl === '') ? null : parseInt(pl, 10), nextHop: nh, iface: String((r && r.iface) || '') },
                        mutable: (dest !== ''), why: (dest === '') ? 'the listing reported a route without a destination' : ''
                    };
                });
            },
            build: function (op, t) {
                var o = { op: op, dest: t.dest, prefixLen: t.prefixLen, nextHop: t.nextHop };
                if (String(t.iface || '') !== '') { o.iface = t.iface; }
                return o;
            },
            refuse: function (op, row) {
                if (row.facts.isDefault === true) { return 'the default route is never deleted in bulk - it is the way back to the device'; }
                if (String(row.target.nextHop || '') === '') { return 'a route without a next hop (a link-local or a directly attached route) is not one this engine deletes'; }
                return '';
            }
        },
        {
            key: 'policies', eng: 'gp', label: 'Group policy values', noun: 'policy value', logName: false,
            win: true, nix: false, readonly: false,
            identity: 'the hive, the full registry path and the value name as that device reported them - the group is keyed by path and name, so a value of the same NAME under another path is another group',
            facts: ['hive', 'kind', 'value', 'policy', 'pclass'],
            factLabels: { hive: 'hive', kind: 'registry kind', value: 'value on that device', policy: 'declared by', pclass: 'policy class' },
            ops: [
                { op: 'set', label: 'Set ONE value on every device that declares it', gpValue: true },
                { op: 'remove', label: 'REMOVE the value on every device that has it', destructive: true }
            ],
            rows: function (rec) {
                return ((rec && Array.isArray(rec.values)) ? rec.values : []).map(function (v) {
                    var p = String((v && v.path) || '');
                    var nm = String((v && v.name) || '');
                    return {
                        g: p + '\\' + nm, label: nm, sub: p, note: String((v && v.admx) || ''),
                        facts: {
                            hive: String((v && v.hive) || ''), kind: String((v && v.kind) || ''), value: String((v && v.value) || ''),
                            policy: String((v && v.policy) || ''), pclass: String((v && v.pclass) || '')
                        },
                        target: { hive: String((v && v.hive) || ''), path: p, name: nm },
                        mutable: (nm !== '' && p !== ''), why: ((nm === '' || p === '') ? 'the listing reported a value without a path or a name' : '')
                    };
                });
            },
            build: function (op, t, extra) {
                var o = { op: op, hive: t.hive, path: t.path, name: t.name };
                if (op === 'set') { o.type = String((extra && extra.type) || 'dword'); o.value = String((extra && extra.value) || ''); }
                return o;
            }
            // no `refuse`: the writable roots are checked by the owning engine's sanitizer and again on the device
        },
        {
            key: 'restrictions', eng: 'sr', label: 'Restriction rules (SRP & AppLocker)', noun: 'rule', logName: false,
            win: true, nix: false, readonly: true,
            readonlyWhy: 'READ-ONLY on purpose. Writing a rule to many devices already exists as ONE definition (Bulk operations > Software restrictions > Add one restriction rule), and it is the right shape for a rule: a rule is a definition an administrator authors, not a name found on the devices. DELETING one stays per device, because AppLocker is an allow list - a rule that was the only cover for the agent\'s own executable locks that machine out for good, and the guard that proves otherwise runs against THAT device\'s policy. What this view adds is the question the write cannot answer: which devices already have the rule, and do the definitions differ?',
            identity: 'the rule text itself (an SRP pattern or hash, an AppLocker name or condition) with its mechanism and level beside it',
            facts: ['mechanism', 'level', 'action', 'mode', 'collection', 'kind'],
            factLabels: { mechanism: 'mechanism', level: 'level', action: 'action', mode: 'enforcement', collection: 'collection', kind: 'rule kind' },
            ops: [],
            rows: function (rec) {
                var out = [];
                var lvl = function (v) { return (String(v) === '0') ? 'Disallowed' : (String(v) === '262144') ? 'Unrestricted' : (String(v) === '131072') ? 'Basic user' : String(v || ''); };
                var srp = (rec && rec.srpRules && typeof rec.srpRules === 'object') ? rec.srpRules : {};
                Object.keys(srp).forEach(function (k) {
                    var parts = String(k).split('|');
                    (Array.isArray(srp[k]) ? srp[k] : []).forEach(function (r) {
                        var item = String((r && r.itemData) || (r && r.sha256) || (r && r.friendlyName) || '');
                        if (item === '') { return; }
                        out.push({
                            g: 'SRP ' + item, label: item, sub: 'SRP ' + lvl(parts[0]) + ' ' + String(parts[1] || ''),
                            note: String((r && r.description) || '').substring(0, 300),
                            facts: {
                                mechanism: 'SRP', level: lvl((r && r.level) || parts[0]), action: '', mode: '',
                                collection: String(parts[1] || ''), kind: String((r && r.kind) || '')
                            },
                            target: {}, mutable: false, why: 'restriction rules are read-only in this view'
                        });
                    });
                });
                ((rec && Array.isArray(rec.alRules)) ? rec.alRules : []).forEach(function (r) {
                    var nm = String((r && r.name) || (r && r.condition) || (r && r.id) || '');
                    if (nm === '') { return; }
                    out.push({
                        g: 'AppLocker ' + nm, label: nm, sub: 'AppLocker ' + String((r && r.collection) || ''),
                        note: String((r && r.description) || '').substring(0, 300),
                        facts: {
                            mechanism: 'AppLocker', level: '', action: String((r && r.action) || ''), mode: String((r && r.mode) || ''),
                            collection: String((r && r.collection) || ''), kind: String((r && r.ruleType) || '')
                        },
                        target: {}, mutable: false, why: 'restriction rules are read-only in this view'
                    });
                });
                return out;
            }
        }
    ];

    /**
     * @brief Which groupings one branch of the bulk tree offers. A branch with two groupings renders one small
     * select - a property of the VIEW (what to group by), never a device selection: the devices of this pane are
     * the devices that reported the name, which is the whole point of the flipped view.
     * @type {object}
     */
    obj.BN_BRANCHES = {
        bnaccounts: ['accounts'],
        bnprofiles: ['profiles'],
        bnstartup: ['startup'],
        bnservices: ['services'],
        bntasks: ['tasks'],
        bnshares: ['shares'],
        bnprinters: ['printers'],
        bnnetwork: ['netif', 'netroute'],
        bnpolicy: ['policies', 'restrictions']
    };

    /**
     * @brief Everything a device's Manage dialog can do that this view deliberately does NOT offer by name, each
     * with its reason - the answer to the issue's "there will be options that simply make no sense in bulk".
     * Read-only listings are absent from this list because they ARE bulk options already (one group above);
     * this table is about the actions.
     * @type {Array<object>}
     */
    obj.BN_NOT_BY_NAME = [
        {
            area: 'Local accounts', actions: 'add, rename',
            reason: 'An `add` has no name to find - it creates the account on devices that do NOT have it, which is the opposite of a flipped view (and a device template carries no account at all, because creating one needs a password and a password is never stored). A `rename` changes the identity this view groups by: after the run the name no longer exists, so the row an administrator just acted on would point at nothing.'
        },
        {
            area: 'PC reset, force restart', actions: 'dr_reset (both modes), reboot_now',
            reason: 'Never a fleet action, by design and since v4.5.0/v4.7.0: both restart a machine, both are per device, and both need the exact device name typed. There is also nothing to group them by - a reset is not a named object.'
        },
        {
            area: 'Notify the logged-on user', actions: 'reboot_notify',
            reason: 'A message to whoever happens to be signed in is a reaction to the situation on ONE machine. It has no name to group by, and sending one text to 200 devices is a fleet-wide interruption nobody can take back.'
        },
        {
            area: 'Windows Update repair', actions: 'wu_diag, wu_repair',
            reason: 'A repair is the answer to ONE device\'s state (its services, its download cache, its pending reboot). The diagnose half is already batched as a bulk option; the repair restarts services and renames folders, which is a decision per machine.'
        },
        {
            area: 'Software updates, OS updates, OS upgrade, license keys, logs & events, every read-only listing', actions: 'wg_run, os_run, lic_collect, sy_collect, lu_list, net_list, sta_list, svc_list, sh_list, tsk_list, gp_list, sr_list, pr_list, ic_run',
            reason: 'Already bulk options one group above - and none of them has a name to group by: they act on the DEVICE, not on an object found on it. The issue says v6.8.0 makes the bulk READS obsolete; it does not. "Read this now" and "read this every N hours" are two different questions, so both stay.'
        },
        {
            area: 'Group policy', actions: 'gp_admx, gp_gpo, gp_update, gp_edit, gp_use',
            reason: '`gp_admx` and the definition editor are how a form is FILLED (they search one device\'s own ADMX/ADML files), not an action. `gpresult` costs 45-84 s measured and answers a question about ONE machine. `gpupdate /force` is already a bulk option of its own group. Setting and removing a value ARE offered here, by path and name.'
        },
        {
            area: 'Software restrictions', actions: 'sr_test, srp_add_*, srp_default, srp_flag, srp_del, al_add_*, al_mode, al_del',
            reason: '`sr_test` needs the program paths an administrator names and costs about 43 s cold, per device. Every WRITE already exists as ONE definition to many devices (Bulk operations > Software restrictions), which is the right shape for a rule an administrator authors. Both DELETES stay per device: AppLocker is an allow list, and the guard that proves a rule was not the agent\'s only cover runs against that one device\'s policy.'
        },
        {
            area: 'Services', actions: 'restart, change, create',
            reason: 'A `restart` of the same service on 200 devices at once is an outage, not a maintenance run - stop and start are separate operations here on purpose, so an administrator decides whether the fleet is down in between. A `change` writes a binary path, dependencies and a description that are per-device facts. A `create` has no name to find.'
        },
        {
            area: 'Shared folders', actions: 'create, change, delete, grant, revoke, the permission list',
            reason: 'A `create` has no name to find. `delete` is the trap this whole view exists to expose: a share called "data" on five devices points at five DIFFERENT folders, and the removal of all five is one click - so it stays per device, where the folder behind the share is on the screen. `grant`/`revoke` need an identity and a right that differ per device; only the well-known SIDs mean the same account everywhere, and those are what `block`/`unblock` here use.'
        },
        {
            area: 'Scheduled tasks & cron jobs', actions: 'run, delete, create, change',
            reason: '`run` starts a program on every device at the same moment - one command, 200 machines, no schedule to spread it over. `delete` removes a definition this plugin cannot restore from a listing (the command text, the principal, every trigger). `create` has no name to find and `change` writes a command that is a per-device fact. Only the reversible pair - enable and disable - is offered here, exactly as in the device\'s own dialog for a task nobody authored.'
        },
        {
            area: 'Network settings', actions: 'setip, addroute, addwifi, delwifi, connectwifi, disconnectwifi',
            reason: 'A static ADDRESS belongs to exactly one machine and can drop it off the network, so it is never a fleet write (the same reason a device template refuses it). `addroute` has no existing name to find - it is a definition, and a template carries it. `connectwifi`/`disconnectwifi` connect or cut 200 devices from one WLAN at once. `addwifi` needs a passphrase, and this plugin never stores one; `delwifi` removes a profile whose XML is never exported.'
        },
        {
            area: 'Printers', actions: 'add, change, rename, delete, addport, delport, config, enable, disable',
            reason: 'Everything that WRITES a printer definition already exists as ONE definition to many devices (Bulk operations > Printing), validated per device with that device\'s own platform and its own drivers - which is the right shape, because a driver and a port are per-device facts this view can only show, not assume. `rename` and `delete` change or remove the identity every client references and stay per device, as v6.7.0 decided. `share` and `unshare` ARE offered here, because they are keyed by the queue name alone.'
        },
        {
            area: 'Software deployment, device templates', actions: 'sw_create_task, dt_apply',
            reason: 'Both are already fleet features of their own (Software > Deployment, Devices > Templates) and neither is name-grouped: a package or a template is chosen by an administrator, not found on the devices.'
        },
        {
            area: 'Startup programs', actions: 'delete, create',
            reason: 'Neither exists anywhere in this plugin, by the v6.1.0 decision that stands: a vendor entry that was deleted could not be restored, and a program that should start at logon is a scheduled task with an at-logon trigger. Only the reversible pair is offered - here and in the device\'s own dialog.'
        }
    ];

    // ---- log ----

    /**
     * @brief Append a line to the by-name log (rotated ~5 MB). It names the SOURCE, the OPERATION, the counts and
     * the actor. The group name is added only where the source says it is a plain label (`logName`): for a
     * profile it is a directory, for a route an address, for a policy a registry path and for a rule a pattern -
     * exactly the four things every other log of this plugin refuses to carry. A password, a SID and a value are
     * never logged by any source.
     */
    obj.bnLog = function (line) {
        try {
            var dir = path.dirname(obj.bnLogPath);
            if (!fs.existsSync(dir)) { fs.mkdirSync(dir, { recursive: true }); }
            try { if (fs.existsSync(obj.bnLogPath) && (fs.statSync(obj.bnLogPath).size > 5 * 1024 * 1024)) { fs.renameSync(obj.bnLogPath, obj.bnLogPath + '.old'); } } catch (e) { }
            fs.appendFileSync(obj.bnLogPath, new Date().toISOString() + ' ' + String(line).replace(/\r?\n/g, ' ') + String.fromCharCode(10));
        } catch (e) { }
    };

    // ---- lookups ----

    /** @brief The grouping of one key, or null. */
    obj.bnSource = function (key) {
        var k = String(key || '');
        for (var i = 0; i < obj.BN_SOURCES.length; i++) { if (obj.BN_SOURCES[i].key === k) { return obj.BN_SOURCES[i]; } }
        return null;
    };

    /** @brief One operation descriptor of a grouping, or null. */
    obj.bnOp = function (s, op) {
        if ((s == null) || !Array.isArray(s.ops)) { return null; }
        var k = String(op || '');
        for (var i = 0; i < s.ops.length; i++) { if (s.ops[i].op === k) { return s.ops[i]; } }
        return null;
    };

    /** @brief The stored record of one device for one grouping - the owning engine's own store, no copy. */
    obj.bnRecord = function (s, nodeid) {
        var m = obj.icResultsMap(s.eng);
        return (m == null) ? null : (m[obj.safeNodeDir(nodeid)] || null);
    };

    /** @brief One fact as the text it is compared and shown as - a boolean becomes a word, so `false` and an
     *  absent value do not look the same (the difference is what "varied" must not get wrong). */
    obj.bnFactText = function (v) {
        if (v === true) { return 'yes'; }
        if (v === false) { return 'no'; }
        if ((v == null) || (v === '')) { return ''; }
        return String(v).substring(0, 200);
    };

    /**
     * @brief The rows of ONE device for one grouping, with the platform the record came from. A record shape this
     * plugin does not know yet degrades to no rows instead of to an exception - one unreadable device must not
     * empty the whole view.
     * @returns {Array<object>}
     */
    /**
     * @brief Do two names of one grouping denote the same object? Windows account names are case-insensitive, so
     * on Windows accounts they are compared folded. Every grouping, detail and operation of by-name uses this one
     * rule, so the group a name was shown under, the rows its details list and the rows an operation touches can
     * never disagree about which account they mean.
     */
    obj.bnSameGroup = function (s, pf, a, b) {
        if (s.key === 'accounts' && pf === 'windows') { return String(a).toLowerCase() === String(b).toLowerCase(); }
        return String(a) === String(b);
    };

    obj.bnRowsOf = function (s, rec, pf) {
        if ((s == null) || (typeof s.rows !== 'function') || (rec == null)) { return []; }
        var out = [];
        try { out = s.rows(rec, pf) || []; } catch (e) { out = []; }
        if (!Array.isArray(out)) { return []; }
        return out.filter(function (r) { return (r != null) && (String(r.g || '') !== ''); });
    };

    /**
     * @brief Walk every device this grouping can read and answer with its identity, its platform, whether it is
     * online and its stored record. Prototype-free maps everywhere: a share called `__proto__` must not vanish
     * (the v5.5.1 lesson obj.buildFleetIndex records for program names).
     * @param {object} s - a BN_SOURCES entry.
     * @param {function} cb - (err, devices).
     */
    obj.bnWalk = function (s, cb) {
        obj.db.GetAllType('mesh', function (merr, meshes) {
            var meshNames = Object.create(null);
            if (!merr && meshes) {
                for (var mi = 0; mi < meshes.length; mi++) {
                    var mm = meshes[mi];
                    if (mm && mm._id && mm.deleted == null) { meshNames[mm._id] = String(mm.name || mm._id); }
                }
            }
            obj.db.GetAllType('node', function (nerr, nodes) {
                if (nerr) { return cb(nerr); }
                var ws = obj.meshServer.webserver;
                var out = [];
                var list = nodes || [];
                for (var i = 0; i < list.length && out.length < obj.BN_MAX_NODES; i++) {
                    var n = list[i];
                    if ((n == null) || (n._id == null) || (n.deleted != null)) { continue; }
                    var pf = '';
                    try { pf = obj.osPlatformOf(n); } catch (e) { pf = ''; }
                    if ((pf !== 'windows') && (pf !== 'linux')) { continue; }
                    if ((pf === 'windows') && (s.win !== true)) { continue; }
                    if ((pf === 'linux') && (s.nix !== true)) { continue; }
                    out.push({
                        id: n._id, node: n, platform: pf,
                        host: obj.getHostName(n),
                        given: (typeof n.name === 'string') ? n.name.trim() : '',
                        group: (meshNames[n.meshid] || String(n.meshid || '')),
                        online: !!((ws != null) && (ws.wsagents != null) && (ws.wsagents[n._id] != null)),
                        rec: obj.bnRecord(s, n._id)
                    });
                }
                cb(null, out);
            });
        });
    };

    /**
     * @brief Group one device list by name and report, per group, how many devices carry it, how many of those
     * are online, and WHICH FACTS DIFFER between the devices - with up to BN_MAX_FACT_VALUES of the differing
     * values, so "the same name is not the same object" is something an administrator sees and not something a
     * comment claims. The honest aggregation rule of the assessment table (`versionVaried`), applied to every
     * stored listing of this plugin.
     * @returns {object} { names, namesTotal, truncated, listed, devices }
     */
    obj.bnGroup = function (s, devs) {
        var groups = Object.create(null);
        var listed = 0;
        for (var i = 0; i < devs.length; i++) {
            var d = devs[i];
            if (d.rec == null) { continue; }
            listed++;
            var rows = obj.bnRowsOf(s, d.rec, d.platform);
            var counted = Object.create(null);
            for (var j = 0; j < rows.length; j++) {
                var r = rows[j];
                // Windows account names are case-insensitive: "smith" and "Smith" are one account. Only the GROUPING
                // key is folded; the name shown stays the spelling the device reported. Linux names are case-sensitive.
                var gkey = (s.key === 'accounts' && d.platform === 'windows') ? String(r.g).toLowerCase() : String(r.g);
                var g = groups[gkey];
                if (g == null) {
                    g = groups[gkey] = {
                        name: String(r.g), label: String(r.label || r.g), sub: String(r.sub || ''),
                        devices: 0, online: 0, rows: 0, blocked: 0, vals: Object.create(null), sample: Object.create(null)
                    };
                }
                if (counted[gkey] == null) {
                    counted[gkey] = 1;
                    g.devices++;
                    if (d.online) { g.online++; }
                }
                g.rows++;
                if (r.mutable === false) { g.blocked++; }
                if (g.sub === '' && r.sub) { g.sub = String(r.sub); }
                var f = r.facts || {};
                for (var k = 0; k < s.facts.length; k++) {
                    var fk = s.facts[k];
                    var v = obj.bnFactText(f[fk]);
                    if (v === '') { continue; }
                    if (g.vals[fk] == null) { g.vals[fk] = Object.create(null); }
                    g.vals[fk][v] = (g.vals[fk][v] || 0) + 1;
                    if (g.sample[fk] == null) { g.sample[fk] = v; }
                }
            }
        }
        var names = [];
        for (var key in groups) {
            if (!Object.prototype.hasOwnProperty.call(groups, key)) { continue; }
            var b = groups[key];
            var varied = [], diff = {};
            for (var f2 = 0; f2 < s.facts.length; f2++) {
                var fk2 = s.facts[f2];
                var vs = b.vals[fk2];
                if (vs == null) { continue; }
                var list = Object.keys(vs);
                if (list.length < 2) { continue; }
                list.sort(function (x, y) { return (vs[y] - vs[x]) || String(x).localeCompare(String(y)); });
                varied.push(fk2);
                diff[fk2] = {
                    values: list.slice(0, obj.BN_MAX_FACT_VALUES),
                    more: Math.max(0, list.length - obj.BN_MAX_FACT_VALUES)
                };
            }
            names.push({
                name: b.name, label: b.label, sub: b.sub, devices: b.devices, online: b.online,
                rows: b.rows, blocked: b.blocked, varied: varied, diff: diff, sample: b.sample
            });
        }
        names.sort(function (a, b2) { return (b2.devices - a.devices) || (b2.rows - a.rows) || String(a.label).localeCompare(String(b2.label)); });
        var total = names.length;
        var truncated = (total > obj.BN_MAX_NAMES);
        return { names: (truncated ? names.slice(0, obj.BN_MAX_NAMES) : names), namesTotal: total, truncated: truncated, listed: listed, devices: devs.length };
    };

    /** @brief The view of one grouping: what it is, what it groups by, which operations it offers and what the
     *  panel must state beside them. ONE definition, so the pane cannot drift from what `bn_apply` accepts. */
    obj.bnSourceView = function (s) {
        return {
            key: s.key, label: s.label, noun: s.noun, eng: s.eng,
            win: (s.win === true), nix: (s.nix === true),
            readonly: (s.readonly === true), readonlyWhy: String(s.readonlyWhy || ''),
            identity: String(s.identity || ''),
            facts: (s.facts || []).slice(), factLabels: s.factLabels || {},
            ops: (s.ops || []).map(function (o) {
                return {
                    op: o.op, label: o.label, pw: (o.pw === true), destructive: (o.destructive === true),
                    start: (o.start === true), who: (o.who === true), servers: (o.servers === true),
                    shareName: (o.shareName === true), gpValue: (o.gpValue === true),
                    win: (o.win !== false), nix: (o.nix !== false)
                };
            }),
            who: obj.BN_WHO, startTypes: obj.BN_START_TYPES, gpTypes: (obj.GP_TYPES || []).slice()
        };
    };

    // ---- routes ----

    /**
     * @brief POST `bn_index`: the flipped index of ONE grouping - one row per distinct name with how many devices
     * carry it, how many of those are online, how many rows are not mutable and WHICH FACTS DIFFER between the
     * devices. Read-only, no agent command: it answers from the listings the owning engines already stored.
     */
    obj.bnIndexHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        try {
            var s = obj.bnSource(String((req.body || {}).source || ''));
            if (s == null) {
                return send({
                    error: 'Unknown grouping.',
                    sources: obj.BN_SOURCES.map(function (x) { return { key: x.key, label: x.label, readonly: (x.readonly === true) }; })
                });
            }
            obj.bnWalk(s, function (err, devs) {
                if (err) { return send({ error: err.message }); }
                var g;
                try { g = obj.bnGroup(s, devs); } catch (ex) { return send({ error: ex.message }); }
                send({
                    source: obj.bnSourceView(s),
                    names: g.names, namesTotal: g.namesTotal, truncated: g.truncated,
                    devices: g.devices, listed: g.listed, neverListed: Math.max(0, g.devices - g.listed),
                    notBy: obj.BN_NOT_BY_NAME,
                    maxDevices: obj.BN_MAX_APPLY_DEVICES, maxNames: obj.BN_MAX_NAMES,
                    generated: new Date().toISOString()
                });
            });
        } catch (ex2) { send({ error: ex2.message }); }
    };

    /**
     * @brief POST `bn_details`: every device that reported ONE name, with the identity that device's own listing
     * gave it and the facts beside it. This is where "the same name is three different objects" becomes visible
     * before anything is run. Read-only, no agent command.
     *
     * It deliberately does NOT answer the `target` of a row: the identity of a mutation is derived again from the
     * stored record at dispatch time, so a browser can never hand this route an object to act on.
     */
    obj.bnDetailsHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        try {
            var s = obj.bnSource(String((req.body || {}).source || ''));
            if (s == null) { return send({ error: 'Unknown grouping.' }); }
            var name = String((req.body || {}).name || '');
            if ((name === '') || (name.length > 600)) { return send({ error: 'No name given.' }); }
            obj.bnWalk(s, function (err, devs) {
                if (err) { return send({ error: err.message }); }
                var devices = [], never = 0, held = 0;
                for (var i = 0; i < devs.length && devices.length < obj.BN_MAX_DEVICES; i++) {
                    var d = devs[i];
                    if (d.rec == null) { never++; continue; }
                    var rows = obj.bnRowsOf(s, d.rec, d.platform).filter(function (r) { return obj.bnSameGroup(s, d.platform, String(r.g), name); });
                    if (rows.length < 1) { continue; }
                    var hb = '';
                    try { hb = obj.dtHeldBy(d.id); } catch (e) { hb = ''; }
                    if (hb !== '') { held++; }
                    devices.push({
                        id: d.id, host: d.host, given: d.given, group: d.group, platform: d.platform, online: d.online,
                        listTime: String(d.rec.listTime || d.rec.time || ''), heldBy: hb,
                        rows: rows.slice(0, obj.BN_MAX_ROWS_PER_DEVICE).map(function (r) {
                            var f = {};
                            for (var k = 0; k < s.facts.length; k++) { f[s.facts[k]] = obj.bnFactText((r.facts || {})[s.facts[k]]); }
                            return {
                                label: String(r.label || r.g), sub: String(r.sub || ''), note: String(r.note || ''),
                                facts: f, mutable: (r.mutable !== false), why: String(r.why || '')
                            };
                        }),
                        moreRows: Math.max(0, rows.length - obj.BN_MAX_ROWS_PER_DEVICE)
                    });
                }
                send({
                    source: obj.bnSourceView(s), name: name,
                    devices: devices, deviceCount: devices.length,
                    neverListed: never, held: held,
                    notBy: obj.BN_NOT_BY_NAME,
                    generated: new Date().toISOString()
                });
            });
        } catch (ex) { send({ error: ex.message }); }
    };

    /**
     * @brief Validate the fields ONE operation needs, before a single device is touched - an obviously empty
     * field must refuse the WHOLE run, not answer 200 identical per-device refusals (the `gp_bulk_apply` rule).
     * The per-device sanitizer still runs afterwards, with that device's platform.
     * @returns {string} '' when usable, else the reason.
     */
    obj.bnValidateExtra = function (od, extra) {
        if (od.pw === true) {
            if (String(extra.password || '') !== String(extra.password2 || '')) { return 'The two password fields do not match.'; }
            if (!obj.luValidPassword(extra.password)) { return 'The password must be 8 to 120 characters long.'; }
        }
        if (od.servers === true) {
            if (String(extra.servers || '').trim() === '') { return 'Setting the DNS servers needs at least one address (an empty list would reset the adapter to automatic).'; }
        }
        if (od.who === true) {
            var w = String(extra.who || '');
            var known = false;
            for (var i = 0; i < obj.BN_WHO.length; i++) { if (obj.BN_WHO[i].sid === w) { known = true; } }
            if (!known) { return 'A share permission changes for a WELL-KNOWN identity only - a local account\'s SID means nothing on another device.'; }
        }
        if (od.shareName === true) {
            if (String(extra.shareName || '').trim() === '') { return 'Sharing a queue needs the share name it should appear under.'; }
        }
        if (od.gpValue === true) {
            if (String(extra.value || '') === '') { return 'The value is empty - this operation sets a value, it does not remove one (removing is its own operation).'; }
            if ((obj.GP_TYPES || []).indexOf(String(extra.type || '')) < 0) { return 'A policy value needs one of the registry kinds: ' + (obj.GP_TYPES || []).join(', ') + '.'; }
        }
        if (od.start === true) {
            if (obj.BN_START_TYPES.indexOf(String(extra.start || 'automatic')) < 0) { return 'Enabling a service needs the start type to restore: ' + obj.BN_START_TYPES.join(', ') + '.'; }
        }
        return '';
    };

    /**
     * @brief POST `bn_apply`: run ONE operation of ONE name on every device whose stored listing reported it.
     *
     * The shape is the one every bulk mutation of this plugin has had since v6.4.0, with ONE substitution and ONE
     * addition. The substitution: the typed DEVICE name is replaced by an explicit `riskAck` that names the
     * device count, because a run over many devices has no single device name to type - exactly what
     * `gp_bulk_apply`, `sr_bulk_apply`, `pr_bulk_apply` and `dt_apply` do. The addition: an operation that
     * DESTROYS something (deleting an account, deleting a profile, removing a route or a policy value) additionally
     * needs the NAME typed, because that is the object being destroyed and the one thing an administrator must
     * have read before it is gone from a fleet. The name is compared against the group key, case-insensitively.
     *
     * Every device is then handled on its own: platform, online, not held by another task, its own rows for that
     * name, its own refusals, the owning engine's sanitizer with THAT platform, the owning engine's guards, the
     * owning engine's builder and dispatch. One device that trips a guard never stops another, and every refusal
     * is reported with its reason.
     */
    obj.bnApplyHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        try {
            var body = req.body || {};
            var s = obj.bnSource(String(body.source || ''));
            if (s == null) { return send({ error: 'Unknown grouping.' }); }
            if (s.readonly === true) { return send({ error: s.readonlyWhy || 'This grouping is read-only.' }); }
            var name = String(body.name || '');
            if ((name === '') || (name.length > 600)) { return send({ error: 'No name given.' }); }
            var od = obj.bnOp(s, String(body.op || ''));
            if (od == null) {
                return send({ error: 'That operation is not offered for ' + s.label + ' by name. Available: ' + (s.ops || []).map(function (o) { return o.op; }).join(', ') + '.' });
            }
            if (String(body.riskAck || '') !== 'true') {
                return send({ error: 'A run over many devices needs an explicit acknowledgement - it changes every device that reports this ' + s.noun + '.' });
            }
            if (od.destructive === true) {
                var typed = String(body.confirmName || '').trim();
                if (typed.toLowerCase() !== String(name).trim().toLowerCase()) {
                    return send({ error: 'This operation destroys something on every device that has it. Type the name exactly as it is listed (' + name + ') to confirm.' });
                }
            }
            var extra = {
                password: String(body.password || ''), password2: String(body.password2 || ''),
                servers: String(body.servers || ''), who: String(body.who || ''), shareName: String(body.shareName || ''),
                value: String(body.value || ''), type: String(body.type || ''), start: String(body.start || 'automatic')
            };
            var bad = obj.bnValidateExtra(od, extra);
            if (bad !== '') { return send({ error: bad }); }
            var actor = (user && user.name) ? user.name : '?';
            obj.bnWalk(s, function (err, devs) {
                if (err) { return send({ error: err.message }); }
                var started = 0, ids = [], skipped = [], refused = [], noRow = 0;
                for (var i = 0; i < devs.length; i++) {
                    var d = devs[i];
                    if (started >= obj.BN_MAX_APPLY_DEVICES) { skipped.push({ node: d.id, reason: 'more than ' + obj.BN_MAX_APPLY_DEVICES + ' devices report this ' + s.noun + ' - narrow the run down (the rest were not touched)' }); continue; }
                    if (d.rec == null) { noRow++; continue; }
                    if ((od.win === false) && (d.platform === 'windows')) { skipped.push({ node: d.id, reason: 'this operation is Linux-only' }); continue; }
                    if ((od.nix === false) && (d.platform === 'linux')) { skipped.push({ node: d.id, reason: 'this operation is Windows-only' }); continue; }
                    var rows = obj.bnRowsOf(s, d.rec, d.platform).filter(function (r) { return obj.bnSameGroup(s, d.platform, String(r.g), name); });
                    if (rows.length < 1) { noRow++; continue; }
                    if (!d.online) { skipped.push({ node: d.id, reason: 'offline' }); continue; }
                    var held = '';
                    try { held = obj.dtHeldBy(d.id); } catch (e) { held = ''; }
                    if (held !== '') { skipped.push({ node: d.id, reason: 'busy with another task (' + held + ')' }); continue; }
                    // the operation is built from THIS device's own rows - never from the typed name (rule 2)
                    var ops = [], why = [];
                    for (var j = 0; j < rows.length; j++) {
                        if (ops.length >= obj.BN_MAX_ROWS_PER_DEVICE) { why.push('more than ' + obj.BN_MAX_ROWS_PER_DEVICE + ' rows of this name on this device - the rest were not touched'); break; }
                        var r = rows[j];
                        if (r.mutable === false) { why.push(String(r.why || 'this row cannot be changed')); continue; }
                        var rw = (typeof s.refuse === 'function') ? String(s.refuse(od.op, r, d.platform) || '') : '';
                        if (rw !== '') { why.push(rw); continue; }
                        var raw = null;
                        try { raw = s.build(od.op, r.target, extra, d.platform); } catch (e2) { raw = null; }
                        if (raw == null) { why.push('the operation for this row could not be built'); continue; }
                        ops.push(raw);
                    }
                    if (ops.length < 1) {
                        refused.push({ node: d.id, reason: (why[0] || 'nothing on this device could be changed') });
                        continue;
                    }
                    var clean = null;
                    try { clean = obj[s.eng + 'SanitizeOps'](ops, d.platform); } catch (e3) { clean = null; }
                    if (clean == null) {
                        refused.push({ node: d.id, reason: 'the ' + s.eng + ' engine refused this operation for a ' + d.platform + ' device' });
                        continue;
                    }
                    var guard = '';
                    try { guard = obj.dtGuardOps(s.eng, d.id, clean); } catch (e4) { guard = ''; }
                    if (guard !== '') { refused.push({ node: d.id, reason: guard }); continue; }
                    var script = null;
                    try { script = obj.dtBuildScript(s.eng, d.platform, clean, { password: extra.password, ack: true }); } catch (e5) { script = null; }
                    if (typeof script !== 'string' || script === '') { refused.push({ node: d.id, reason: 'the script for this device could not be built' }); continue; }
                    var rr = null;
                    try { rr = obj.dtDispatchEng(s.eng, d.id, script, d.platform, 'apply'); } catch (e6) { rr = { error: e6.message }; }
                    if (rr == null) { refused.push({ node: d.id, reason: 'the engine did not answer' }); continue; }
                    if (rr.busy) { skipped.push({ node: d.id, reason: 'busy with another task' }); continue; }
                    if (rr.error) { skipped.push({ node: d.id, reason: (rr.error === 'offline') ? 'offline' : String(rr.error) }); continue; }
                    started++;
                    ids.push(d.id);
                    if (why.length > 0) { refused.push({ node: d.id, reason: why[0], partial: true, rows: ops.length }); }
                }
                var label = (s.logName === true) ? (' "' + String(name).substring(0, 120) + '"') : '';
                obj.bnLog('by-name run by ' + actor + ': source=' + s.key + ' op=' + od.op + label +
                    ' started=' + started + ' refused=' + refused.length + ' skipped=' + skipped.length +
                    ' withoutRow=' + noRow);
                // one node-id-PREFIXED line per device the run touched, so by-name.log is a device log like every
                // other log of this plugin: a run that goes through this module never passes an owning engine's
                // handler, so without these lines a device's own log would not know it was changed from here
                for (var li = 0; li < ids.length; li++) {
                    obj.bnLog(ids[li] + ' - by-name ' + s.key + ' ' + od.op + label + ' dispatched by ' + actor);
                }
                for (var ri = 0; ri < refused.length; ri++) {
                    obj.bnLog(refused[ri].node + ' - by-name ' + s.key + ' ' + od.op + label + ' REFUSED by ' + actor +
                        ': ' + String(refused[ri].reason || '').substring(0, 200));
                }
                send({
                    started: started, devices: ids, background: true,
                    source: s.key, name: name, op: od.op, noun: s.noun,
                    skipped: skipped, refused: refused, neverListed: noRow,
                    note: 'One run per device, through the engine that owns it. Every device still ran its own guards; ' +
                        'a refusal on one device never stopped another. The result of each run lands in that engine\'s own store and log.'
                });
            });
        } catch (ex) { send({ error: ex.message }); }
    };
};
