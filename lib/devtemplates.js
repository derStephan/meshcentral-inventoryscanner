/**
 * @file Device templates (issue #22, v6.6.0).
 *
 * WHAT THIS ENGINE IS: a STORED definition of what a device should have - deploy packages plus configuration
 * across eight of the existing engines - that can be pushed to one or many devices in one run. The issue asks for
 * exactly that workflow: "with a new device, install agent and then manually push all programs and configuration
 * to that device". A template turns the manual part into one action.
 *
 * WHAT THIS ENGINE IS NOT: it is not a new device channel. It owns NO session prefix, NO marker, NO script of its
 * own and NO agent command. Every section of a template is executed by the engine that owns it, through that
 * engine's own sanitizer, its own guard members, its own script builder and its own dispatch - so a template run
 * is indistinguishable on the wire from an admin clicking the same button in that engine's Manage branch. That is
 * the whole safety argument of this module, and it is why the module is mostly composition and refusal reasons.
 *
 * THE SIX RULES THIS MODULE ENFORCES (each one asserted by tools/test-plugin.js):
 *
 *   1. A TEMPLATE IS ADDITIVE ONLY. It may deploy packages and configure, never destroy. Allowed are the
 *      create/enable/disable/start/change/set/add operations of the eight engines; every delete, remove, stop,
 *      restart, run, revoke and block operation is REFUSED WITH A REASON (obj.dtRefusal) - not silently dropped,
 *      because a definition that vanished without a word would make an admin believe the template is complete.
 *      The reason is the same in every case: on a NEW device there is nothing to remove, and a run over many
 *      devices must not have a delete path at all.
 *
 *   2. LOCAL ACCOUNTS ARE NEVER PART OF A TEMPLATE, and the module says so instead of quietly offering nothing.
 *      Creating an account needs a password, and the rule this plugin has kept since v5.7.0 is that a password is
 *      never stored - it travels base64 inside a one-shot script and appears in no state file. A template IS a
 *      state file, so an account in a template would either be stored with its password (forbidden) or be created
 *      without one (useless). Accounts and profile deletions stay per device in the Manage dialog and in the
 *      existing bulk password option. obj.dtRefusal answers that reason for the 'localusers' section.
 *
 *   3. NO SECRET IS EVER STORED. The one operation that would need it is `net addwifi`: a secured WLAN profile
 *      carries a passphrase, and obj.netWifiProfileXml embeds it base64 in the one-shot script (which is why that
 *      run writes no transcript). A template therefore accepts an `addwifi` definition ONLY with auth 'open' - an
 *      open profile has no secret - and refuses a secured one naming the reason. `connectwifi` (connecting to a
 *      profile that already exists on the device) needs no secret and stays allowed.
 *      Two shapes were MEASURED for this (the sanitizers refuse a definition whose fields are incomplete, and a
 *      template must not store a half-one): `addwifi` needs name, ssid, auth, cipher and autoConnect - an ssid
 *      alone is refused; and `sh create` needs at least one permission entry on Windows (`perms`, because Windows
 *      itself refuses a share without one) and a `client` on Linux. Both facts are why obj.dtSanitizeOp stores the
 *      OWNING engine's sanitized output rather than the submitted object: measured, every one of these sanitizers
 *      is IDEMPOTENT on its own output, and the platform argument only GATES (it refuses an operation that does
 *      not exist on that platform), it never RESHAPES - `tsk` and `net` produce byte-identical output for windows
 *      and linux. Storing the sanitized form is therefore safe, and re-sanitizing it per device (rule 4) is a
 *      check, not a transformation.
 *      What a template stores that a per-device run does not is stated to the admin in obj.DT_CAVEATS, not hidden
 *      in a comment: a share permission travels as a SID (and a LOCAL account's SID means nothing on another
 *      machine), and a scheduled-task definition carries its command text into the state file.
 *
 *   4. A TEMPLATE BYPASSES NO GUARD. The runner calls the owning engine's own guard members before it dispatches:
 *      obj.svcUnknownTarget/obj.svcProtectedTarget, obj.staUnknownTarget, obj.shUnknownTarget/obj.shProtectedTarget,
 *      obj.tskProtectedTarget (the \Microsoft\ taboo), and the platform gate of every engine. The device-side
 *      guards run unchanged, because the script is the engine's own: the restriction lock-out check against the
 *      agent's own executable, the agent-service taboo, the default-route refusal, the administrative-share
 *      refusal. The ONE thing a template substitutes is the typed device name, replaced by an explicit `riskAck`
 *      for the whole run - exactly the substitution gp_bulk_apply and sr_bulk_apply already make, and the only one
 *      that is workable when 50 devices are selected (typing 50 names is not a safeguard, it is friction).
 *
 *   5. ONE DEVICE, ONE SECTION AT A TIME. MeshCentral's agent runs ONE runcommands session at a time, so the
 *      sections of a template are executed SERIALLY per device: dispatch, wait until no engine holds the device
 *      any more, classify the answer, next section. The wait is not a guess - obj.dtHeldBy checks all seventeen
 *      *Pending maps of the plugin, and the classification reads the owning engine's STORED record
 *      (obj.dtResultsMap) to tell "answered" from "timeout" (every engine writes error:'timeout' into its record
 *      when its watchdog fires) and from "never answered" (no record newer than the dispatch). A template run
 *      must never report ok for a section whose engine never answered.
 *
 *   6. CONFIGURATION FIRST, PACKAGES LAST - and packages are ONE deploy task per package for the whole run, not
 *      one task per device. Two reasons, both measured against the existing engines: a deploy task has its own
 *      queue, its own two-hour watchdog, its own SHA-256 verification and its own reconnect handling, so a
 *      template must not reimplement any of it (obj.swCreateTask + obj.swEnqueueDevices are reused verbatim); and
 *      obj.SW_MAX_TASKS is 100, so one task per device per package would overflow the store on a 50-device run
 *      with three packages. An installer that reboots the machine therefore cannot lose configuration that was
 *      already written. The batch is dispatched when every device run of this apply has finished.
 *
 * REFERENCE INTEGRITY: a package is referenced by its library file id, and that id can go stale - a package is
 * deleted from the library while the template lives on. obj.dtMissingPackages resolves every reference against
 * obj.swFiles and the editor shows which ones still exist; an apply with a missing package is REFUSED FOR THE
 * WHOLE RUN naming the package, never silently skipped, because "the template ran ok" while a program was never
 * installed is the one answer that must not happen.
 *
 * NO AUTOMATION: there is no switch, no interval and no sweep. A template runs only because an admin selected
 * devices and acknowledged the run - the same rule every mutating engine of this plugin follows.
 */
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

module.exports.attach = function (obj) {

    // ---- limits ----

    /** @type {number} How many templates the store holds. A template is a fleet-wide definition, not a per-device
     *  record, so fifty is far more than an admin maintains - and a cap keeps the state file reviewable. */
    obj.DT_MAX_TEMPLATES = 50;
    /** @type {number} Devices per apply run - the same cap the two existing bulk mutations use (GP/SR_MAX_BULK). */
    obj.DT_MAX_DEVICES = 200;
    /** @type {number} Definitions per section. Every owning engine caps its own op list at 20 (its *_MAX_OPS). */
    obj.DT_MAX_OPS = 20;
    /** @type {number} Packages per template. */
    obj.DT_MAX_PACKAGES = 20;
    /** @type {number} Template name length. */
    obj.DT_NAME_MAX = 60;
    /** @type {number} Template note length. */
    obj.DT_NOTE_MAX = 300;
    /** @type {RegExp} A template id: twelve hex characters, generated here, never taken from a request. */
    obj.DT_ID_RE = /^[a-f0-9]{12}$/;
    /** @type {number} How often the serial runner looks whether the device is free again. The owning engines'
     *  own watchdogs bound the wait (3-10 min), so a short poll only costs a map lookup. */
    obj.DT_PUMP_MS = 3000;
    /** @type {number} Margin on top of an owning engine's watchdog before a section is given up as no-answer.
     *  Without it a section whose engine watchdog has not fired yet would be classified too early. */
    obj.DT_SECTION_GRACE_MS = 120000;
    /** @type {number} Hard deadline of one device run. Every owning engine bounds its own session with a watchdog
     *  (3-10 min), so this only ever fires when a device stays busy with an unrelated task - and a run that never
     *  ends would keep its batch open, which is what deploys the packages. */
    obj.DT_RUN_MAX_MS = 1800000;

    /**
     * @type {Array<object>} The sections of a template, IN RUN ORDER. The order is deliberate: the fast engines
     * first and the two Windows-only policy engines last, because the first `Test-AppLockerPolicy` of a session
     * costs ~43 s (measured in v6.5.0) and `gpupdate`-class work is slow by nature - a slow section in front
     * would hold every later one behind it on every device. `packages` is not in this list: it is dispatched once
     * per apply through the deploy engine (rule 6).
     */
    obj.DT_SECTIONS = [
        { key: 'startup', eng: 'sta', label: 'Startup programs', win: true, nix: true },
        { key: 'services', eng: 'svc', label: 'Services', win: true, nix: true },
        { key: 'shares', eng: 'sh', label: 'Shared folders', win: true, nix: true },
        { key: 'network', eng: 'net', label: 'Network settings', win: true, nix: true },
        { key: 'tasks', eng: 'tsk', label: 'Scheduled tasks', win: true, nix: true },
        { key: 'printers', eng: 'pr', label: 'Printers', win: true, nix: true },
        { key: 'grouppolicy', eng: 'gp', label: 'Group policies', win: true, nix: false },
        { key: 'restrictions', eng: 'sr', label: 'Software restrictions', win: true, nix: false }
    ];

    /**
     * @type {object} The additive subset per engine: what a template MAY carry. Read from the owning engines'
     * own *_OPS vocabularies (measured, not guessed) and reduced to the operations that create or configure.
     * Anything outside it is refused by obj.dtRefusal with a reason.
     */
    obj.DT_ALLOWED = {
        sta: ['enable', 'disable'],
        svc: ['create', 'start', 'enable', 'disable', 'change'],
        sh: ['create', 'change', 'grant'],
        net: ['setdns', 'setdhcp', 'addroute', 'addwifi', 'connectwifi'],
        tsk: ['create', 'enable', 'disable', 'change'],
        gp: ['set'],
        sr: ['srp_default', 'srp_add_path', 'srp_add_hash', 'srp_flag', 'al_add_path', 'al_add_publisher', 'al_add_hash', 'al_mode'],
        pr: ['add', 'change', 'share', 'config', 'addport']
    };

    /** @type {Array<string>} Every *Pending map of the plugin. A template run holds no session of its own, so
     *  "is this device free?" is answered by looking at all of them - the same list obj.gpDispatch checks. */
    obj.DT_ALL_PENDING = ['staPending', 'svcPending', 'shPending', 'netPending', 'tskPending', 'gpPending', 'srPending',
        'luPending', 'syPending', 'licPending', 'rbPending', 'wuPending', 'devPending', 'wgPending', 'osPending', 'swPending', 'prPending'];

    /** @type {object} The engines a template deliberately does NOT carry, with the reason the UI shows. */
    obj.DT_EXCLUDED = {
        localusers: 'Local accounts are never part of a template: creating one needs a password, and this plugin never stores a password (it travels base64 in a one-shot script and appears in no state file). A template IS a state file. Use the Manage dialog of a device, or the bulk password option.',
        reboot: 'A template never restarts a device. The two rebooting features (PC reset, force restart) stay per device with the device name typed.',
        reset: 'A template never resets a device.'
    };

    /**
     * @type {Array<object>} What a template stores that a per-device run does not - stated in the panel, not hidden
     * in a comment. Each of these was measured against the owning engine, and each one is a consequence of the fact
     * that a template is a FILE that outlives the run:
     */
    obj.DT_CAVEATS = [
        {
            key: 'sid', sections: ['shares'],
            text: 'A share permission travels as a SID, never as a name (resolving a name measured 42 s and then failed on a localized domain member). A WELL-KNOWN SID (Everyone, Users, Authenticated Users) or a DOMAIN SID means the same account on every device - a LOCAL account\'s SID exists only on the machine it was read from, so granting it elsewhere creates an entry for an account that device does not have. The device reports the outcome per operation.'
        },
        {
            key: 'command', sections: ['tasks'],
            text: 'A scheduled-task definition carries its COMMAND TEXT, and a template is stored - so device-templates.json contains that text (capped and stripped of control characters by the task engine, which is the one engine that deliberately accepts a caller-supplied command). It is never written to the log. Do not put a token or a password into a task command.'
        },
        {
            key: 'listing', sections: ['startup', 'services', 'shares', 'tasks'],
            text: 'A definition that names an EXISTING entry is checked against the device\'s stored listing by the owning engine: when the device was never read, the check passes and the DEVICE decides (it reports per operation whether the entry exists), but when a listing exists and does not contain the entry the run is refused here with the reason to read it again. So it is a STALE listing that blocks a template, not a missing one - a brand-new device is the easy case. Definitions that CREATE something need no listing at all.'
        },
        {
            key: 'driver', sections: ['printers'],
            text: 'A printer definition names a DRIVER and a PORT that must already be on the target device - a template carries no driver and never installs one (that would need an inf file on the device plus whatever Point-and-Print restriction it has). Unlike a package reference, which is the same on the server for every device and therefore refuses the WHOLE apply, a driver is per device: each device checks the definition against its own stored listing and reports its own refusal, so one machine without that driver does not stop the others. A port may be created by the same section - the definitions run in the order they are stored.'
        },
        {
            key: 'packages', sections: ['packages'],
            text: 'The packages are handed to the deployment engine as ONE task per package for every device of the run, after the configuration sections have finished - so an installer that restarts the machine cannot lose configuration that was already written. Offline devices install on reconnect exactly as a normal deploy task does, and every delivery is SHA-256 verified on the device before it runs.'
        }
    ];

    // ---- state ----

    /** @type {object} templateId -> the stored template. Server-wide, not per device. */
    obj.dtTemplates = {};
    /** @type {object} safeNodeDir(nodeid) -> the last template run of that device (persisted). */
    obj.dtResults = {};
    /** @type {object} nodeid -> the live serial run (in memory only - a run does not survive a restart, and the
     *  owning engines' own watchdogs close their sessions; pretending otherwise would report a run that is not). */
    obj.dtRuns = {};
    /** @type {object} batchId -> the live apply batch, which carries the packages to deploy once every device run
     *  of this apply has finished (rule 6). */
    obj.dtBatches = {};

    obj.dtLoadState = function () {
        obj.dtTemplates = {};
        obj.dtResults = {};
        try {
            if (fs.existsSync(obj.dtTemplatesPath)) {
                var d = JSON.parse(fs.readFileSync(obj.dtTemplatesPath, 'utf8'));
                if (d && typeof d === 'object' && !Array.isArray(d)) { obj.dtTemplates = d; }
            }
        } catch (e) { obj.dtTemplates = {}; }
        try {
            if (fs.existsSync(obj.dtRunsPath)) {
                var r = JSON.parse(fs.readFileSync(obj.dtRunsPath, 'utf8'));
                if (r && typeof r === 'object' && !Array.isArray(r)) { obj.dtResults = r; }
            }
        } catch (e) { obj.dtResults = {}; }
    };
    obj.dtSaveTemplates = function () {
        try { fs.writeFileSync(obj.dtTemplatesPath, JSON.stringify(obj.dtTemplates, null, 2)); } catch (e) { }
    };
    obj.dtSaveResults = function () {
        try { fs.writeFileSync(obj.dtRunsPath, JSON.stringify(obj.dtResults, null, 2)); } catch (e) { }
    };

    /**
     * @brief Append a line to the template log (rotated ~5 MB). It names the template, the SECTION KEYS, the
     * operation NAMES, the device count and the actor - never a value, a path, a rule pattern, a service program
     * or a package argument, all of which can carry a secret or a token. This is the same discipline every other
     * engine's log follows.
     */
    obj.dtLog = function (line) {
        try {
            var dir = path.dirname(obj.dtLogPath);
            if (!fs.existsSync(dir)) { fs.mkdirSync(dir, { recursive: true }); }
            try { if (fs.existsSync(obj.dtLogPath) && (fs.statSync(obj.dtLogPath).size > 5 * 1024 * 1024)) { fs.renameSync(obj.dtLogPath, obj.dtLogPath + '.old'); } } catch (e) { }
            fs.appendFileSync(obj.dtLogPath, new Date().toISOString() + ' ' + String(line).replace(/\r?\n/g, ' ') + String.fromCharCode(10));
        } catch (e) { }
    };

    // ---- small helpers ----

    /** @brief A new template id, generated here - never taken from a request (prototype-key poisoning guard). */
    obj.dtNewId = function () {
        for (var i = 0; i < 20; i++) {
            var id = crypto.randomBytes(6).toString('hex');
            if (!Object.prototype.hasOwnProperty.call(obj.dtTemplates, id)) { return id; }
        }
        return '';
    };

    /**
     * @brief Clean a template name. It is shown in the panel, written into the log and stored, so control
     * characters and the quoting characters are out - the same discipline obj.rbCleanMessage follows.
     * @returns {string} '' when unusable.
     */
    obj.dtCleanName = function (v) {
        var s = String(v == null ? '' : v).replace(/[\x00-\x1f\x7f]/g, ' ').replace(/["'`$<>\\]/g, '').replace(/\s+/g, ' ').trim();
        if (s.length < 1 || s.length > obj.DT_NAME_MAX) { return ''; }
        return s;
    };

    /** @brief Clean the optional note of a template ('' when it is empty or unusable - a note is never mandatory). */
    obj.dtCleanNote = function (v) {
        var s = String(v == null ? '' : v).replace(/[\x00-\x1f\x7f]/g, ' ').replace(/\s+/g, ' ').trim();
        if (s.length < 1) { return ''; }
        if (s.length > obj.DT_NOTE_MAX) { s = s.substring(0, obj.DT_NOTE_MAX); }
        return s;
    };

    /**
     * @brief The node ids of an apply request, validated one by one. Deliberately NOT obj.parseMeshIds: that
     * helper parses MESH ids (a location), while an apply is addressed by device ids - the convention the two
     * existing bulk mutations and the deploy routes use.
     * @returns {Array<string>} usable, de-duplicated node ids.
     */
    obj.dtNodeIds = function (v) {
        var out = [];
        String(v == null ? '' : v).split(',').forEach(function (x) {
            var id = String(x || '').trim();
            if (!/^node\/[^:]{1,100}$/.test(id)) { return; }
            if (out.indexOf(id) < 0) { out.push(id); }
        });
        return out;
    };

    /** @brief The section record of a key, or null. */
    obj.dtSection = function (key) {
        for (var i = 0; i < obj.DT_SECTIONS.length; i++) { if (obj.DT_SECTIONS[i].key === key) { return obj.DT_SECTIONS[i]; } }
        return null;
    };

    /** @brief True when a section applies to a platform ('windows' | 'linux'). */
    obj.dtSectionSupports = function (key, platform) {
        var s = obj.dtSection(key);
        if (s == null) { return false; }
        return (platform === 'linux') ? (s.nix === true) : (s.win === true);
    };

    /** @brief The owning engine's stored-result map of a section (all of them are keyed by obj.safeNodeDir). */
    obj.dtResultsMap = function (eng) {
        return (eng === 'sta') ? obj.staResults : (eng === 'svc') ? obj.svcResults : (eng === 'sh') ? obj.shResults :
            (eng === 'net') ? obj.netResults : (eng === 'tsk') ? obj.tskResults : (eng === 'gp') ? obj.gpResults :
                (eng === 'sr') ? obj.srResults : (eng === 'pr') ? obj.prResults : null;
    };

    /** @brief The owning engine's pending map of a section. */
    obj.dtPendingMap = function (eng) {
        return (eng === 'sta') ? obj.staPending : (eng === 'svc') ? obj.svcPending : (eng === 'sh') ? obj.shPending :
            (eng === 'net') ? obj.netPending : (eng === 'tsk') ? obj.tskPending : (eng === 'gp') ? obj.gpPending :
                (eng === 'sr') ? obj.srPending : (eng === 'pr') ? obj.prPending : null;
    };

    /**
     * @brief Which engine currently holds a device, or '' when it is free. A template run has no session of its
     * own, so this is the ONLY way it may decide that a section has ended - and it must look at every engine, not
     * just the one it dispatched, because an unrelated admin action can take the device in between.
     */
    obj.dtHeldBy = function (nodeid) {
        if (nodeid == null) { return ''; }
        for (var i = 0; i < obj.DT_ALL_PENDING.length; i++) {
            var m = obj[obj.DT_ALL_PENDING[i]];
            if ((m != null) && (m[nodeid] != null)) { return obj.DT_ALL_PENDING[i]; }
        }
        return '';
    };

    /** @brief What each pending map is, for a person: the words an admin reads in "another task is running" (v7.3.22). */
    obj.BUSY_LABELS = {
        staPending: 'reading startup programs', svcPending: 'working on services', shPending: 'working on shared folders',
        netPending: 'working on network settings', tskPending: 'working on scheduled tasks', gpPending: 'working on group policy',
        srPending: 'working on software restrictions', luPending: 'working on local accounts', syPending: 'collecting logs and events',
        licPending: 'collecting license keys', rbPending: 'restarting or notifying the user', wuPending: 'repairing Windows Update',
        devPending: 'resetting the PC', wgPending: 'updating winget packages', osPending: 'running OS updates',
        swPending: 'deploying software', prPending: 'working on printers', clPending: 'reading the device logs'
    };

    /**
     * @brief The sentence that replaces "Another task is running on this device" (v7.3.22): WHAT holds the device and
     * for how long. The policy read is a separate map (peReadPending), so it is checked first. A holder without a start
     * time is named without a duration instead of an invented one.
     * @param {string} nodeid
     * @returns {string}
     */
    obj.busyMessage = function (nodeid) {
        var t = obj.busyTask(nodeid);
        if (t == null) { return 'Busy with another task - try again in a moment.'; }
        if (!t.since) { return 'Busy: ' + t.what + '. Try again when it has finished.'; }
        var mins = Math.max(0, Math.round((Date.now() - t.since) / 60000));
        return 'Busy: ' + t.what + ', started ' + (mins < 1 ? 'less than a minute' : (mins === 1 ? '1 minute' : mins + ' minutes')) + ' ago. Try again when it has finished.';
    };

    /**
     * @brief The task that holds a device right now, as data (v7.3.25): { what, since } or null when the device is free.
     * The dialog header and the busy message both read it, so they can never disagree about what is running.
     */
    obj.busyTask = function (nodeid) {
        if (obj.peReadPending && obj.peReadPending[nodeid]) {
            return { what: 'reading the policy definitions', since: obj.peReadPending[nodeid].started || obj.peReadPending[nodeid].since || 0 };
        }
        var key = obj.dtHeldBy(nodeid);
        if (key === '') { return null; }
        var holder = obj[key] && obj[key][nodeid];
        return { what: obj.BUSY_LABELS[key] || 'busy with another task', since: (holder && holder.since) || 0 };
    };

    /**
     * @brief POST dev_task (v7.3.25): the task that holds ONE device right now, read from the stored state of the
     * engines (no device traffic). Answers { busy: false, online } or { busy: true, online, what, since, minutes }.
     * The online flag is the live socket of the server, which is also no device traffic. The dialog header and the
     * Overview read it, so what the header says and what a refused action says come from the same place.
     */
    obj.devTaskHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var nodeid = String((req.body && req.body.nodeId) || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var ws = (obj.meshServer && obj.meshServer.webserver) || null;
        var online = !!(ws && ws.wsagents && ws.wsagents[nodeid] != null);
        var t = obj.busyTask(nodeid);
        if (t == null) { return send({ busy: false, online: online }); }
        var mins = t.since ? Math.max(0, Math.round((Date.now() - t.since) / 60000)) : null;
        send({ busy: true, online: online, what: t.what, since: t.since ? new Date(t.since).toISOString() : '', minutes: mins });
    };

    // ---- what a template may carry ----

    /**
     * @brief Why an operation is NOT allowed in a template, or '' when it is. Every refusal names a reason,
     * because a definition that disappears without a word makes an admin believe the template is complete. The
     * reasons are the design decisions of this module, stated where the admin reads them.
     * @param {string} eng - The owning engine prefix, or an excluded section key ('localusers', ...).
     * @param {string} op - The operation name.
     * @returns {string}
     */
    obj.dtRefusal = function (eng, op) {
        if (obj.DT_EXCLUDED[eng] != null) { return obj.DT_EXCLUDED[eng]; }
        var allowed = obj.DT_ALLOWED[eng];
        if (!Array.isArray(allowed)) { return 'That engine is not part of a device template.'; }
        if (allowed.indexOf(op) >= 0) { return ''; }
        if (/^(delete|remove|del|revoke)/.test(op) || /_del$/.test(op) || (op === 'deleteprofile')) {
            return 'A template never deletes: on a new device there is nothing to remove, and a run over many devices must not have a delete path. Removing "' + op + '" stays a per-device action in the Manage dialog.';
        }
        if ((op === 'stop') || (op === 'restart')) {
            return 'Stopping or restarting a service can take a machine out of service - that is a per-device decision, never part of a fleet template.';
        }
        if (op === 'run') {
            return 'Running a task executes its command immediately, outside its schedule. A template creates and configures tasks, it does not start them.';
        }
        if (op === 'setip') {
            return 'A static address belongs to ONE machine and can drop it off the network, so it is never part of a template that runs on many devices. Set the address per device, or use setdhcp/addroute in the template.';
        }
        if ((op === 'block') || (op === 'unblock')) {
            return 'Narrowing or widening who may reach a share is a per-device decision about that share, not something a fleet template should carry.';
        }
        if ((eng === 'pr') && ((op === 'enable') || (op === 'disable'))) {
            return 'Stopping or resuming a print queue is a reaction to a situation on ONE device (and exists only on Linux - Windows has no queue state to set). A template says what a device should HAVE, not what to do about a queue that is stuck.';
        }
        if ((eng === 'pr') && (op === 'rename')) {
            return 'A rename changes the identity every client references. A template names what should exist, so it creates the printer with its final name and never renames one.';
        }
        if ((eng === 'pr') && (op === 'unshare')) {
            return 'Taking a share away is a removal, and on a new device there is nothing to unshare - create the printer shared, or share it per device.';
        }
        if (op === 'disconnectwifi') {
            return 'Disconnecting a device from its WLAN can cut the only way back to it - that is never part of a template.';
        }
        return 'The operation "' + op + '" is not part of the additive vocabulary a template may carry (' + allowed.join(', ') + ').';
    };

    /**
     * @brief Validate ONE definition of a section through the OWNING engine's sanitizer, then through the additive
     * vocabulary. No validation of this module's own is applied to the fields: the owner's sanitizer is the single
     * definition of what a usable operation is, so a template cannot widen an injection surface that the engine
     * already closed.
     *
     * The platform question is answered here once and for all: measured, the platform argument of these sanitizers
     * only GATES (it refuses an operation that does not exist on that platform), it never RESHAPES the output -
     * `tsk` and `net` produce byte-identical results for windows and linux, and `svc create` is simply refused on
     * linux. And every sanitizer is IDEMPOTENT on its own output, which is what makes storing the sanitized form
     * safe: the runner re-sanitizes it per device with that device's real platform (rule 4).
     *
     * @param {string} key - The section key.
     * @param {*} raw - One operation object.
     * @returns {object} { op } | { error }.
     */
    obj.dtSanitizeOp = function (key, raw) {
        // the exclusion list FIRST: an engine a template deliberately does not carry must answer with ITS reason
        // (why accounts are out, why a reboot is out), never with a generic "unknown section" - a refusal without
        // a reason reads like a bug instead of like a decision
        if (obj.DT_EXCLUDED[key] != null) { return { error: obj.DT_EXCLUDED[key] }; }
        var s = obj.dtSection(key);
        if (s == null) { return { error: 'Unknown template section.' }; }
        var one = raw;
        if (typeof one === 'string') { try { one = JSON.parse(one); } catch (e) { return { error: 'The definition is not valid JSON.' }; } }
        if ((one == null) || (typeof one !== 'object') || Array.isArray(one)) { return { error: 'A definition must be one operation object.' }; }
        var opName = String(one.op == null ? '' : one.op);
        var why = obj.dtRefusal(s.eng, opName);
        if (why !== '') { return { error: why }; }
        // windows first: it is the platform every section supports, and the two policy sections are Windows-only
        var fn = s.eng + 'SanitizeOps';
        if (typeof obj[fn] !== 'function') { return { error: 'The engine of this section is not available.' }; }
        var out = obj[fn]([one], 'windows');
        var pf = 'windows';
        if (out == null && s.nix) { out = obj[fn]([one], 'linux'); pf = 'linux'; }
        if (out == null) {
            return { error: 'This definition is unusable for the ' + s.label + ' section - the ' + s.eng + ' engine refused it. Nothing was stored.' };
        }
        var clean = out[0];
        // rule 3: no secret is ever stored - a WLAN profile in a template must be an OPEN one
        if ((s.eng === 'net') && (clean.op === 'addwifi')) {
            if (String(clean.auth || '') !== 'open') {
                return { error: 'A template can only carry an OPEN WLAN profile: a secured one needs a passphrase, and this plugin never stores a secret in a state file. Add the secured profile on the device itself - a template can then connect to it (connectwifi).' };
            }
            delete clean.hasKey;
        }
        return { op: clean, platform: pf };
    };

    /**
     * @brief Validate a whole section list (<= DT_MAX_OPS definitions).
     * @returns {object} { ops } | { error }.
     */
    obj.dtSanitizeSection = function (key, raw) {
        var list = raw;
        if (typeof list === 'string') { try { list = JSON.parse(list); } catch (e) { return { error: 'The ' + key + ' list is not valid JSON.' }; } }
        if (list == null) { list = []; }
        if (!Array.isArray(list)) { return { error: 'The ' + key + ' definitions must be a list.' }; }
        if (list.length > obj.DT_MAX_OPS) { return { error: 'At most ' + obj.DT_MAX_OPS + ' definitions per section.' }; }
        var out = [];
        for (var i = 0; i < list.length; i++) {
            var r = obj.dtSanitizeOp(key, list[i]);
            if (r.error) { return { error: r.error }; }
            out.push(r.op);
        }
        return { ops: out };
    };

    /**
     * @brief Validate the package list of a template. A package is referenced exactly the way obj.swCreateTask
     * needs it (measured in swCreateTaskHandler): a library file id (twelve hex characters that EXIST in
     * obj.swFiles) or a MeshCentral Server file (one group id plus a listed file name whose extension is in
     * SW_EXTS), plus optional arguments through obj.swSafeArgs. The display name and extension are resolved HERE
     * from the library, so the panel can show them without a second request - and so a stale reference is visible.
     * @returns {object} { packages } | { error }.
     */
    obj.dtSanitizePackages = function (raw) {
        var list = raw;
        if (typeof list === 'string') { try { list = JSON.parse(list); } catch (e) { return { error: 'The package list is not valid JSON.' }; } }
        if (list == null) { list = []; }
        if (!Array.isArray(list)) { return { error: 'The packages must be a list.' }; }
        if (list.length > obj.DT_MAX_PACKAGES) { return { error: 'At most ' + obj.DT_MAX_PACKAGES + ' packages per template.' }; }
        var out = [];
        for (var i = 0; i < list.length; i++) {
            var one = list[i];
            if (typeof one === 'string') { try { one = JSON.parse(one); } catch (e) { return { error: 'A package entry is not valid JSON.' }; } }
            if ((one == null) || (typeof one !== 'object')) { return { error: 'A package entry must be an object.' }; }
            var args = obj.swSafeArgs(one.args);
            var src = String(one.source || 'library');
            if (src === 'library') {
                var id = String(one.fileId || '');
                if (!/^[a-f0-9]{12}$/.test(id)) { return { error: 'A library package needs its twelve-character file id.' }; }
                var f = obj.swFiles[id];
                // a MISSING package is not refused here: the reference is stored and reported as missing (see
                // obj.dtMissingPackages). Refusing the save would delete the rest of a template the admin cannot
                // repair, and the honest place to refuse is the apply, which names the package.
                out.push({ source: 'library', fileId: id, name: (f && f.name) ? f.name : (one.name || ''), ext: (f && f.ext) ? f.ext : '', args: args });
            } else if (src === 'serverfile') {
                var mids = obj.parseMeshIds(one.meshId);
                if (mids.length !== 1) { return { error: 'A Server-files package needs exactly one device group.' }; }
                var nm = obj.swSanitizeName(one.fileName);
                if (nm === '') { return { error: 'A Server-files package needs a usable file name.' }; }
                var ext = (nm.indexOf('.') >= 0) ? nm.substring(nm.lastIndexOf('.') + 1).toLowerCase() : '';
                if (obj.SW_EXTS.indexOf(ext) < 0) { return { error: 'The extension of "' + nm + '" is not one this plugin can install (' + obj.SW_EXTS.join(', ') + ').' }; }
                out.push({ source: 'serverfile', meshId: mids[0], fileName: nm, name: nm, ext: ext, args: args });
            } else {
                return { error: 'A package comes from the installer library or from MeshCentral Server files.' };
            }
        }
        return { packages: out };
    };

    /**
     * @brief Which package references of a template no longer resolve. A library id whose file was deleted, or a
     * Server file that was renamed. Reported to the editor (so an admin sees it before running) and to the apply
     * (which refuses the whole run naming the package - never silently skips it).
     * @returns {Array<object>} [{ index, name, reason }]
     */
    obj.dtMissingPackages = function (t) {
        var out = [];
        var list = (t && Array.isArray(t.packages)) ? t.packages : [];
        for (var i = 0; i < list.length; i++) {
            var p = list[i];
            if ((p == null) || (p.source !== 'library')) { continue; }
            if (obj.swFiles[String(p.fileId || '')] == null) {
                out.push({ index: i, name: String(p.name || p.fileId || ''), reason: 'this package is no longer in the installer library' });
            }
        }
        return out;
    };

    /**
     * @brief Validate a whole template body (create or update). One unusable definition refuses the WHOLE
     * template - the same rule every owning engine follows for its op list, because half-stored configuration is
     * worse than a visible refusal.
     * @param {object} body - The request body.
     * @param {object|null} existing - The stored template when updating (keeps ids and creation facts).
     * @returns {object} { template } | { error }.
     */
    obj.dtSanitizeTemplate = function (body, existing) {
        var name = obj.dtCleanName(body.name);
        if (name === '') { return { error: 'A template needs a name (1-' + obj.DT_NAME_MAX + ' characters, no control or quoting characters).' }; }
        var t = {
            id: (existing && existing.id) ? existing.id : '',
            name: name,
            note: obj.dtCleanNote(body.note),
            packages: []
        };
        var pk = obj.dtSanitizePackages(body.packages);
        if (pk.error) { return { error: pk.error }; }
        t.packages = pk.packages;
        var sections = body.sections;
        if (typeof sections === 'string') { try { sections = JSON.parse(sections); } catch (e) { return { error: 'The section definitions are not valid JSON.' }; } }
        if (sections == null) { sections = {}; }
        if ((typeof sections !== 'object') || Array.isArray(sections)) { return { error: 'The section definitions must be an object keyed by section.' }; }
        // an unknown or excluded section key is refused WITH its reason, not dropped
        for (var given in sections) {
            if (!Object.prototype.hasOwnProperty.call(sections, given)) { continue; }
            if (obj.dtSection(given) == null) {
                var why = obj.dtRefusal(given, '');
                return { error: (why !== '' ? why : ('"' + given + '" is not a section of a device template.')) };
            }
        }
        var total = 0;
        for (var i = 0; i < obj.DT_SECTIONS.length; i++) {
            var key = obj.DT_SECTIONS[i].key;
            var r = obj.dtSanitizeSection(key, sections[key]);
            if (r.error) { return { error: r.error }; }
            t[key] = r.ops;
            total += r.ops.length;
        }
        if ((total < 1) && (t.packages.length < 1)) {
            return { error: 'A template needs at least one definition: a package to install, or a configuration entry in one of the eight sections.' };
        }
        if (existing != null) {
            t.created = existing.created; t.createdBy = existing.createdBy;
        } else {
            t.created = new Date().toISOString(); t.createdBy = String((body.actor != null) ? body.actor : '');
        }
        t.modified = new Date().toISOString();
        t.modifiedBy = String((body.actor != null) ? body.actor : '');
        return { template: t };
    };

    /** @brief The stored template as the panel sees it, with the package references resolved against the library. */
    obj.dtTemplateView = function (t) {
        if (t == null) { return null; }
        var v = {
            id: t.id, name: t.name, note: t.note || '', created: t.created || '', createdBy: t.createdBy || '',
            modified: t.modified || '', modifiedBy: t.modifiedBy || '', packages: [], sections: [], counts: {}
        };
        var total = 0;
        for (var i = 0; i < obj.DT_SECTIONS.length; i++) {
            var s = obj.DT_SECTIONS[i];
            var ops = Array.isArray(t[s.key]) ? t[s.key] : [];
            v.counts[s.key] = ops.length;
            total += ops.length;
            v.sections.push({
                key: s.key, label: s.label, platforms: (s.nix ? 'Windows and Linux' : 'Windows only'),
                // `target` is the short label (deliberately without a path, a pattern, a value or a SID - it is what
                // a list row and a log line may show); `full` is the stored definition itself, which the editor
                // needs to re-save the template without losing a single field. Privacy belongs to the log and the
                // label, not to the admin's own editor.
                ops: ops.map(function (o) { return { op: String(o.op || ''), target: obj.dtOpTarget(o), full: o }; })
            });
        }
        v.counts.packages = (Array.isArray(t.packages) ? t.packages.length : 0);
        v.counts.total = total + v.counts.packages;
        var miss = obj.dtMissingPackages(t);
        v.packages = (Array.isArray(t.packages) ? t.packages : []).map(function (p, ix) {
            var f = (p.source === 'library') ? obj.swFiles[String(p.fileId || '')] : null;
            var gone = null;
            for (var k = 0; k < miss.length; k++) { if (miss[k].index === ix) { gone = miss[k].reason; } }
            return {
                source: p.source, fileId: p.fileId || '', meshId: p.meshId || '', fileName: p.fileName || '',
                name: (f && f.name) ? f.name : (p.name || ''), ext: (f && f.ext) ? f.ext : (p.ext || ''),
                size: (f && f.size) ? f.size : 0, args: p.args || '', exists: (p.source !== 'library') ? null : (f != null), missing: gone
            };
        });
        return v;
    };

    /**
     * @brief The one short label of a definition - what an admin recognises it by, WITHOUT the parts that can
     * carry a secret or a token. A service keeps its name, never its binary path; a restriction rule keeps its
     * level or collection, never its pattern; a policy value keeps its name, never its value.
     */
    obj.dtOpTarget = function (o) {
        if (o == null) { return ''; }
        if (o.name != null && String(o.name) !== '') { return String(o.name); }
        if (o.iface != null && String(o.iface) !== '') { return String(o.iface); }
        if (o.ssid != null && String(o.ssid) !== '') { return String(o.ssid); }
        if (o.level != null && String(o.level) !== '') { return ('level ' + String(o.level)); }
        if (o.collection != null && String(o.collection) !== '') { return String(o.collection); }
        if (o.dest != null && String(o.dest) !== '') { return (String(o.dest) + '/' + String(o.prefixLen == null ? '' : o.prefixLen)); }
        // a path or a pattern is deliberately NOT used as a label: it is the part a log must never carry
        return '';
    };

    // ---- the serial runner ----

    /**
     * @brief Run the owning engine's guards for one section on one device, then build its script. Every guard is
     * the engine's own member (rule 4) - this module adds none and skips none.
     * @returns {object} { script, platform } | { error }.
     */
    obj.dtPrepareSection = function (key, nodeid, node, t) {
        var s = obj.dtSection(key);
        if (s == null) { return { error: 'unknown section' }; }
        var stored = Array.isArray(t[key]) ? t[key] : [];
        if (stored.length < 1) { return { error: 'empty' }; }
        var pf = obj.osPlatformOf(node);
        if ((pf !== 'windows') && (pf !== 'linux')) { return { error: 'the platform of this device is not reported - nothing was sent' }; }
        if (!obj.dtSectionSupports(key, pf)) {
            return { error: ((pf === 'linux') ? (s.label + ' are a Windows facility - a Linux device has none') : (s.label + ' are not managed on this platform')) };
        }
        // re-sanitize with THIS device's platform: the stored form was validated for the platform it was authored
        // on, and a definition that does not exist here must be refused here, with a reason
        var ops = obj[s.eng + 'SanitizeOps'](stored, pf);
        if (ops == null) { return { error: 'these definitions do not apply to a ' + pf + ' device - the ' + s.eng + ' engine refused them' }; }
        if (ops.length < 1) { return { error: 'empty' }; }
        // the engine's own per-device guards - ONE definition, shared with the by-name runner (v6.9.0)
        var guard = obj.dtGuardOps(s.eng, nodeid, ops);
        if (guard !== '') { return { error: guard }; }
        // the network section builds its WLAN profile XML here, exactly like obj.netApplyHandler does - from
        // validated fields only, and an open profile only (rule 3), so no key can travel from a stored template
        var wifiXml = '', ack = true;
        if (s.eng === 'net') {
            for (var xi = 0; xi < ops.length; xi++) {
                if (ops[xi].op !== 'addwifi') { continue; }
                if (String(ops[xi].auth || '') !== 'open') { return { error: 'a secured WLAN profile cannot come from a template - a passphrase is never stored' }; }
                wifiXml = obj.netWifiProfileXml(ops[xi], '');
                delete ops[xi].hasKey;
            }
        }
        var script = obj.dtBuildScript(s.eng, pf, ops, { wifiXml: wifiXml, ack: ack });
        if (typeof script !== 'string' || script === '') { return { error: 'the script for this section could not be built' }; }
        return { script: script, platform: pf, ops: ops };
    };

    /**
     * @brief Run the OWNING engine's per-device guards over sanitized operations. Extracted verbatim from
     * obj.dtPrepareSection in v6.9.0 so the by-name bulk runner (lib/byname.js) checks exactly the same things
     * a template run checks - one definition of "what does this engine refuse before it ever reaches a device?".
     * Every guard is the engine's own member; this function adds none and skips none.
     * @param {string} eng - The owning engine prefix (sta, svc, sh, net, tsk, gp, sr, pr).
     * @param {string} nodeid - The device.
     * @param {Array<object>} ops - Operations the engine's own sanitizer already accepted.
     * @returns {string} the reason of the first refusal, or '' when nothing is refused.
     */
    obj.dtGuardOps = function (eng, nodeid, ops) {
        if ((eng === 'svc') && (typeof obj.svcUnknownTarget === 'function')) {
            var su = obj.svcUnknownTarget(nodeid, ops);
            if (su !== '') { return su; }
            var sp = obj.svcProtectedTarget(nodeid, ops);
            if (sp !== '') { return sp; }
        }
        if ((eng === 'sta') && (typeof obj.staUnknownTarget === 'function')) {
            var au = obj.staUnknownTarget(nodeid, ops);
            if (au !== '') { return au; }
        }
        if ((eng === 'sh') && (typeof obj.shUnknownTarget === 'function')) {
            var hu = obj.shUnknownTarget(nodeid, ops);
            if (hu !== '') { return hu; }
            var hp = obj.shProtectedTarget(nodeid, ops);
            if (hp !== '') { return hp; }
        }
        if ((eng === 'pr') && (typeof obj.prUnknownTarget === 'function')) {
            var pu = obj.prUnknownTarget(nodeid, ops);
            if (pu !== '') { return pu; }
            var pp = obj.prProtectedTarget(nodeid, ops);
            if (pp !== '') { return pp; }
        }
        if ((eng === 'tsk') && (typeof obj.tskProtectedTarget === 'function')) {
            var tp = obj.tskProtectedTarget(nodeid, ops);
            if (tp !== '') { return ('"' + tp + '" is an operating-system task (under \\Microsoft\\) - this plugin never changes those'); }
        }
        return '';
    };

    /**
     * @brief Build the apply script of the OWNING engine for one device's platform - the one switch that knows
     * which builder signature each engine has (gp and sr take no platform, net additionally takes its WLAN
     * profile XML and the risk acknowledgement, lu additionally the password of the run). Extracted from
     * obj.dtPrepareSection in v6.9.0; `lu` was added there because the by-name runner is the one caller that
     * drives the account engine (a template never carries one).
     * @param {string} eng - The owning engine prefix.
     * @param {string} pf - 'windows' | 'linux'.
     * @param {Array<object>} ops - Sanitized operations.
     * @param {object} [opts] - { wifiXml, ack, password }.
     * @returns {string|null} the script, or null when it could not be built.
     */
    obj.dtBuildScript = function (eng, pf, ops, opts) {
        var o = opts || {};
        var ack = (o.ack !== false);
        if (eng === 'gp') { return obj.gpBuildApplyScript(ops); }
        if (eng === 'sr') { return obj.srBuildApplyScript(ops); }
        if (eng === 'net') { return (pf === 'linux') ? obj.netBuildLinuxApplyScript(ops, ack) : obj.netBuildWinApplyScript(ops, String(o.wifiXml || ''), ack); }
        if (eng === 'lu') { return (pf === 'linux') ? obj.luBuildLinuxApplyScript(ops, String(o.password || '')) : obj.luBuildWinApplyScript(ops, String(o.password || '')); }
        return (pf === 'linux') ? obj[eng + 'BuildLinuxApplyScript'](ops) : obj[eng + 'BuildWinApplyScript'](ops);
    };

    /**
     * @brief Dispatch through the OWNING engine's own dispatch - the same call its handler makes - and stamp the
     * run kind onto the pending entry the engine just created. Extracted from obj.dtDispatchSection in v6.9.0.
     * The run kind is a MUTATION kind, so the v6.8.0 low-priority rule leaves these scripts alone: a run an
     * administrator started on purpose is not background work.
     * @returns {object} { started } | { busy } | { error }.
     */
    obj.dtDispatchEng = function (eng, nodeid, script, platform, kind) {
        var k = String(kind || 'apply');
        var r;
        if (eng === 'gp') { r = obj.gpDispatch(nodeid, script, k); }
        else if (eng === 'sr') { r = obj.srDispatch(nodeid, script, k); }
        else if (eng === 'sh') { r = obj.shDispatch(nodeid, script, platform, k); }
        else if (eng === 'lu') { r = obj.luDispatch(nodeid, script, platform, k); }
        else { r = obj[eng + 'Dispatch'](nodeid, script, platform); }
        if (r == null) { return { error: 'the engine did not answer' }; }
        if (r.error) { return r; }
        if (r.busy) { return r; }
        // the pending entry carries the run kind, exactly as the owning handler sets it after its dispatch
        var m = (eng === 'lu') ? obj.luPending : obj.dtPendingMap(eng);
        if ((m != null) && (m[nodeid] != null)) { m[nodeid].kind = k; m[nodeid].platform = platform; }
        return { started: true };
    };

    /** @brief Dispatch one prepared section through the OWNING engine's dispatch - the same call its handler makes. */
    obj.dtDispatchSection = function (key, nodeid, script, platform) {
        var s = obj.dtSection(key);
        if (s == null) { return { error: 'unknown section' }; }
        return obj.dtDispatchEng(s.eng, nodeid, script, platform, 'apply');
    };

    /**
     * @brief Classify the section that just ended by reading the OWNING engine's stored record. "The device is no
     * longer held" is all the runner can observe, so the record is what distinguishes an answer from a watchdog
     * timeout and from a run that never answered at all (rule 5). A template run must never say ok for a section
     * whose engine never answered.
     * @returns {object} { state, ok, failed, error }
     */
    obj.dtClassify = function (key, nodeid, since) {
        var s = obj.dtSection(key);
        var m = (s == null) ? null : obj.dtResultsMap(s.eng);
        var rec = (m == null) ? null : m[obj.safeNodeDir(nodeid)];
        if ((rec == null) || (typeof rec !== 'object')) { return { state: 'no-answer', ok: 0, failed: 0, error: 'the engine stored no result for this device' }; }
        var ts = Date.parse(String(rec.time || ''));
        if (isNaN(ts) || (ts + 1000 < since)) { return { state: 'no-answer', ok: 0, failed: 0, error: 'the stored result of this device is older than the run' }; }
        if (String(rec.error || '') === 'timeout') { return { state: 'timeout', ok: 0, failed: 0, error: 'the engine watchdog ended the run without an answer' }; }
        var res = Array.isArray(rec.results) ? rec.results : [];
        var ok = 0, failed = 0, firstErr = '';
        for (var i = 0; i < res.length; i++) {
            if (res[i] && (res[i].ok === true)) { ok++; } else { failed++; if ((firstErr === '') && res[i] && res[i].error) { firstErr = String(res[i].error); } }
        }
        if (String(rec.error || '') !== '') { return { state: 'error', ok: ok, failed: failed, error: String(rec.error) }; }
        if (res.length < 1) { return { state: 'answered', ok: 0, failed: 0, error: '' }; }
        return { state: (failed === 0) ? 'answered' : 'partial', ok: ok, failed: failed, error: firstErr };
    };

    /**
     * @brief Start the serial run of one device. Refused when the device is offline, when its platform is not
     * reported, or when ANY engine holds it - a template never queues a device behind another task, it reports it
     * as skipped (the same rule the two existing bulk mutations follow).
     * @returns {object} { started, sections } | { error } | { busy }
     */
    obj.dtStartRun = function (nodeid, node, t, batchId, actor) {
        if (obj.dtRuns[nodeid] != null) { return { busy: true }; }
        var held = obj.dtHeldBy(nodeid);
        if (held !== '') { return { busy: true }; }
        var order = [];
        for (var i = 0; i < obj.DT_SECTIONS.length; i++) {
            var key = obj.DT_SECTIONS[i].key;
            if (Array.isArray(t[key]) && t[key].length > 0) { order.push(key); }
        }
        var run = {
            nodeid: nodeid, node: node, batchId: batchId, templateId: t.id, templateName: t.name, actor: actor,
            since: Date.now(), order: order, idx: 0, current: null, currentSince: 0, sections: {}, state: 'running', gen: obj.timerGen
        };
        obj.dtRuns[nodeid] = run;
        obj.dtRunSection(nodeid);
        return { started: true, sections: order.length };
    };

    /**
     * @brief Dispatch the next section of a device run, or finish the run. Sections that are refused BEFORE a
     * dispatch (wrong platform, a guard, an unusable definition) are recorded with their reason and the runner
     * moves on immediately - one device must not stall because one section does not apply to it.
     */
    obj.dtRunSection = function (nodeid) {
        var run = obj.dtRuns[nodeid];
        if (run == null) { return; }
        // a guard against unbounded synchronous recursion: several refused sections in a row are walked, not stacked
        for (var guard = 0; guard < (obj.DT_SECTIONS.length + 2); guard++) {
            if (run.idx >= run.order.length) { obj.dtFinishRun(nodeid); return; }
            var key = run.order[run.idx];
            var t = obj.dtTemplates[run.templateId];
            if (t == null) { run.sections[key] = { state: 'refused', reason: 'the template no longer exists' }; run.idx++; continue; }
            var node = run.node;
            var p = obj.dtPrepareSection(key, nodeid, node, t);
            if (p.error) {
                run.sections[key] = { state: (p.error === 'empty') ? 'skipped' : 'refused', reason: p.error };
                run.idx++;
                continue;
            }
            var r = obj.dtDispatchSection(key, nodeid, p.script, p.platform);
            if (r.error) {
                run.sections[key] = { state: 'refused', reason: (r.error === 'offline') ? 'the device went offline' : String(r.error) };
                run.idx++;
                if (r.error === 'offline') { obj.dtFinishRun(nodeid); return; }
                continue;
            }
            if (r.busy) {
                // another task took the device between the start and this section: wait for it instead of losing
                // the section, but only up to the grace, so a run cannot wait forever
                run.sections[key] = run.sections[key] || { state: 'waiting', reason: 'the device is busy with another task' };
                if ((run.busySince || 0) === 0) { run.busySince = Date.now(); }
                if ((Date.now() - run.busySince) > obj.DT_SECTION_GRACE_MS) {
                    run.sections[key] = { state: 'refused', reason: 'the device stayed busy with another task' };
                    run.idx++; run.busySince = 0;
                    continue;
                }
                obj.dtArmPump(nodeid);
                return;
            }
            run.busySince = 0;
            run.current = key;
            run.currentSince = Date.now();
            run.sections[key] = { state: 'running', since: run.currentSince, ops: p.ops.length };
            obj.dtArmPump(nodeid);
            return;
        }
        obj.dtFinishRun(nodeid);
    };

    /** @brief Arm the one pump timer of a device run (generation-guarded like every timer chain of this plugin). */
    obj.dtArmPump = function (nodeid) {
        var run = obj.dtRuns[nodeid];
        if (run == null) { return; }
        if (run.timer != null) { return; }
        var gen = run.gen;
        run.timer = setTimeout(function () {
            run.timer = null;
            if (!obj.timerValid(gen)) { return; }
            obj.dtPump(nodeid);
        }, obj.DT_PUMP_MS);
    };

    /**
     * @brief One tick of the serial runner: while an engine holds the device it waits; as soon as the device is
     * free it classifies the section that ended and dispatches the next one.
     */
    obj.dtPump = function (nodeid) {
        var run = obj.dtRuns[nodeid];
        if (run == null) { return; }
        if (!obj.timerValid(run.gen)) { delete obj.dtRuns[nodeid]; return; }
        // a hard deadline for the WHOLE run: a device that stays busy with an unrelated task would otherwise keep
        // its batch open forever, and the batch is what deploys the packages (rule 6)
        if ((Date.now() - run.since) > obj.DT_RUN_MAX_MS) {
            if (run.current != null) { run.sections[run.current] = { state: 'no-answer', reason: 'the run reached its deadline while this section was in flight' }; }
            obj.dtFinishRun(nodeid);
            return;
        }
        if (obj.dtHeldBy(nodeid) !== '') {
            // still held - by our own section or by an unrelated action. Both are bounded: the owning engine's
            // watchdog closes its session, and the grace below closes ours.
            if ((run.current != null) && ((Date.now() - run.currentSince) > (obj.DT_SECTION_GRACE_MS + obj.SR_SLOW_TIMEOUT_MS))) {
                run.sections[run.current] = { state: 'no-answer', reason: 'the device stayed busy past the grace period' };
                run.current = null; run.idx++;
            }
            obj.dtArmPump(nodeid);
            return;
        }
        if (run.current != null) {
            var c = obj.dtClassify(run.current, nodeid, run.currentSince);
            run.sections[run.current] = { state: c.state, ok: c.ok, failed: c.failed, reason: c.error, ops: (run.sections[run.current] || {}).ops || 0 };
            run.current = null;
            run.idx++;
        }
        obj.dtRunSection(nodeid);
    };

    /** @brief Close one device run: store its record, log it, and tell the batch that one device is done. */
    obj.dtFinishRun = function (nodeid) {
        var run = obj.dtRuns[nodeid];
        if (run == null) { return; }
        if (run.timer != null) { clearTimeout(run.timer); run.timer = null; }
        if (run.current != null) {
            var c = obj.dtClassify(run.current, nodeid, run.currentSince);
            run.sections[run.current] = { state: c.state, ok: c.ok, failed: c.failed, reason: c.error };
            run.current = null;
        }
        var answered = 0, partial = 0, refused = 0, bad = 0;
        for (var i = 0; i < run.order.length; i++) {
            var sec = run.sections[run.order[i]];
            // a section the run never reached (deadline, device went offline) is named as such - counting it as
            // "bad" without a record would leave a hole in the answer the panel shows
            if (sec == null) { sec = { state: 'not-run', reason: 'the run ended before this section was dispatched' }; run.sections[run.order[i]] = sec; }
            if (sec.state === 'answered') { answered++; }
            else if (sec.state === 'partial') { partial++; }
            else if ((sec.state === 'refused') || (sec.state === 'skipped')) { refused++; }
            else { bad++; }
        }
        // a section the DEVICE partly rejected makes the whole run partial: "done" would tell an admin that every
        // definition landed, and one that the device refused is exactly the case that must stay visible
        run.state = (run.order.length < 1) ? 'nothing-to-do'
            : ((bad === 0 && refused === 0 && partial === 0) ? 'done'
                : ((answered + partial + refused > 0) ? 'partial' : 'failed'));
        run.finished = new Date().toISOString();
        obj.dtResults[obj.safeNodeDir(nodeid)] = {
            time: run.finished, templateId: run.templateId, templateName: run.templateName, actor: run.actor,
            state: run.state, sections: run.sections, order: run.order.slice()
        };
        obj.dtSaveResults();
        // the log names the template, the sections and their outcome - never a definition's fields
        obj.dtLog(nodeid + ' - template "' + run.templateName + '" finished (' + run.state + ') by ' + (run.actor || '?') +
            ': ' + run.order.map(function (k) { return k + '=' + ((run.sections[k] || {}).state || '?'); }).join(','));
        delete obj.dtRuns[nodeid];
        var b = obj.dtBatches[run.batchId];
        if (b != null) {
            b.open--;
            b.results[nodeid] = run.state;
            // deploy only once the batch is SEALED: while obj.dtApplyHandler is still walking the selected devices,
            // a run whose sections were all refused synchronously finishes inside that walk, and deploying then
            // would create the tasks with an incomplete device list (or with none at all)
            if ((b.open <= 0) && (b.sealed === true)) { obj.dtDeployBatch(run.batchId); }
        }
    };

    /**
     * @brief The packages of a batch: ONE deploy task per package for every device of this apply (rule 6). The
     * deploy engine is reused verbatim - its own queue, staging, per-dispatch download cookie, SHA-256 check,
     * two-hour watchdog and reconnect handling. A template invents no delivery path of its own.
     */
    obj.dtDeployBatch = function (batchId) {
        var b = obj.dtBatches[batchId];
        if ((b == null) || (b.deployed === true)) { return; }
        b.deployed = true;
        var pkgs = Array.isArray(b.packages) ? b.packages : [];
        var devices = Array.isArray(b.devices) ? b.devices : [];
        if (pkgs.length < 1 || devices.length < 1) { delete obj.dtBatches[batchId]; return; }
        b.taskIds = [];
        for (var i = 0; i < pkgs.length; i++) {
            var p = pkgs[i];
            var f = (p.source === 'library') ? obj.swFiles[String(p.fileId || '')] : null;
            if (f == null && p.source === 'library') {
                // refused for the whole batch at apply time, so this is a package deleted DURING the run
                b.taskIds.push({ package: String(p.name || p.fileId || ''), error: 'the package left the library while the run was in flight' });
                continue;
            }
            var src = (p.source === 'library') ? { type: 'library', fileId: p.fileId } : { type: 'serverfile', meshId: p.meshId, fileName: p.fileName };
            var fileName = (p.source === 'library') ? f.name : p.fileName;
            try {
                var task = obj.swCreateTask(src, p.args || '', fileName, { name: b.actor });
                if (task == null || task.id == null) { b.taskIds.push({ package: String(fileName || ''), error: 'the deploy engine created no task' }); continue; }
                obj.swSaveTasks();
                obj.swEnqueueDevices(task.id, devices.slice(0, obj.SW_MAX_DEVICES));
                obj.dtLog('template "' + b.templateName + '" - deploy task ' + task.id + ' created by ' + (b.actor || '?') +
                    ': ' + fileName + ' on ' + Math.min(devices.length, obj.SW_MAX_DEVICES) + ' device(s)' + (p.args ? ' (arguments: not logged)' : ''));
                b.taskIds.push({ package: String(fileName || ''), taskId: task.id, devices: Math.min(devices.length, obj.SW_MAX_DEVICES) });
            } catch (e) {
                b.taskIds.push({ package: String(fileName || ''), error: String(e.message || e) });
            }
        }
        b.finished = new Date().toISOString();
        obj.dtLog('template "' + b.templateName + '" - batch ' + batchId + ' finished: ' + devices.length +
            ' device(s), ' + pkgs.length + ' package(s), ' + b.taskIds.length + ' deploy task(s)');
    };

    /** @brief The live or last state of one device run, as the panel shows it. */
    obj.dtRunView = function (nodeid) {
        var run = obj.dtRuns[nodeid];
        if (run != null) {
            return {
                running: true, templateId: run.templateId, templateName: run.templateName, since: run.since,
                idx: run.idx, total: run.order.length, current: run.current, sections: run.sections, order: run.order.slice()
            };
        }
        var e = obj.dtResults[obj.safeNodeDir(nodeid)] || null;
        return { running: false, last: e };
    };

    // ---- routes ----

    /** @brief POST dt_list: every template with its counts - no definition detail, no device traffic. */
    obj.dtListHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var ids = Object.keys(obj.dtTemplates).filter(function (id) { return obj.dtTemplates[id] != null && obj.DT_ID_RE.test(id); });
        ids.sort(function (a, b) { return String(obj.dtTemplates[b].modified || '').localeCompare(String(obj.dtTemplates[a].modified || '')); });
        send({
            templates: ids.map(function (id) {
                var v = obj.dtTemplateView(obj.dtTemplates[id]);
                return { id: v.id, name: v.name, note: v.note, modified: v.modified, modifiedBy: v.modifiedBy, counts: v.counts, missing: v.packages.filter(function (p) { return !!p.missing; }).length };
            }),
            sections: obj.DT_SECTIONS.map(function (s) { return { key: s.key, label: s.label, platforms: (s.nix ? 'windows+linux' : 'windows'), allowed: (obj.DT_ALLOWED[s.eng] || []).slice() }; }),
            excluded: obj.DT_EXCLUDED,
            caveats: obj.DT_CAVEATS,
            limits: { templates: obj.DT_MAX_TEMPLATES, devices: obj.DT_MAX_DEVICES, ops: obj.DT_MAX_OPS, packages: obj.DT_MAX_PACKAGES },
            running: Object.keys(obj.dtRuns).length
        });
    };

    /** @brief POST dt_get: ONE template with every definition, plus which package references still resolve. */
    obj.dtGetHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var id = String((req.body || {}).templateId || '');
        if (!obj.DT_ID_RE.test(id) || !Object.prototype.hasOwnProperty.call(obj.dtTemplates, id)) { return send({ error: 'Unknown template.' }); }
        var v = obj.dtTemplateView(obj.dtTemplates[id]);
        // the refusal table and the caveats are properties of TEMPLATES, not of this one - they sit beside it so a
        // reader does not have to guess whether they describe the stored definition or the feature
        send({ template: v, missing: obj.dtMissingPackages(obj.dtTemplates[id]), caveats: obj.DT_CAVEATS, refusals: obj.dtRefusalTable() });
    };

    /** @brief The refusal table the editor shows: every operation a template does NOT carry, with its reason. */
    obj.dtRefusalTable = function () {
        var out = [];
        var VOC = {
            sta: obj.STA_OPS, svc: obj.SVC_OPS, sh: obj.SH_OPS, net: obj.NET_OPS, tsk: obj.TSK_OPS, gp: obj.GP_OPS, sr: obj.SR_OPS
        };
        for (var i = 0; i < obj.DT_SECTIONS.length; i++) {
            var s = obj.DT_SECTIONS[i];
            var all = Array.isArray(VOC[s.eng]) ? VOC[s.eng] : [];
            for (var k = 0; k < all.length; k++) {
                var why = obj.dtRefusal(s.eng, all[k]);
                if (why !== '') { out.push({ section: s.key, label: s.label, op: all[k], reason: why }); }
            }
        }
        Object.keys(obj.DT_EXCLUDED).forEach(function (key) { out.push({ section: key, label: key, op: '*', reason: obj.DT_EXCLUDED[key] }); });
        return out;
    };

    /**
     * @brief POST dt_save: create or update a template. One unusable definition refuses the whole save with the
     * reason (never a half-stored template). `templateId` present = update, absent = create.
     */
    obj.dtSaveHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var id = String(body.templateId || '');
        var existing = null;
        if (id !== '') {
            if (!obj.DT_ID_RE.test(id) || !Object.prototype.hasOwnProperty.call(obj.dtTemplates, id)) { return send({ error: 'Unknown template.' }); }
            existing = obj.dtTemplates[id];
        } else if (Object.keys(obj.dtTemplates).length >= obj.DT_MAX_TEMPLATES) {
            return send({ error: 'At most ' + obj.DT_MAX_TEMPLATES + ' templates - delete one first.' });
        }
        body.actor = String((user && user.name) || '?');
        var r = obj.dtSanitizeTemplate(body, existing);
        if (r.error) { return send({ error: r.error }); }
        var t = r.template;
        if (t.id === '') { t.id = obj.dtNewId(); if (t.id === '') { return send({ error: 'No free template id could be generated.' }); } }
        obj.dtTemplates[t.id] = t;
        obj.dtSaveTemplates();
        var miss = obj.dtMissingPackages(t);
        obj.dtLog('template "' + t.name + '" ' + (existing == null ? 'created' : 'updated') + ' by ' + body.actor + ': ' +
            obj.DT_SECTIONS.map(function (s) { return s.key + '=' + (Array.isArray(t[s.key]) ? t[s.key].length : 0); }).join(',') +
            ', packages=' + t.packages.length + (miss.length ? (' (' + miss.length + ' package reference(s) no longer resolve)') : ''));
        send({ saved: true, template: obj.dtTemplateView(t), missing: miss });
    };

    /**
     * @brief POST dt_add_op: append ONE definition to one section of a template. This is the route that makes the
     * editor cheap and consistent: the op object is assembled by the SAME form the owning engine's Manage branch
     * already has (one button beside its apply button), so no second definition of any operation shape exists in
     * the panel - the "one action, one definition" rule applied to forms.
     */
    obj.dtAddOpHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var id = String(body.templateId || '');
        if (!obj.DT_ID_RE.test(id) || !Object.prototype.hasOwnProperty.call(obj.dtTemplates, id)) { return send({ error: 'Unknown template.' }); }
        var key = String(body.section || '');
        var t = obj.dtTemplates[id];
        var r = obj.dtSanitizeOp(key, body.op);
        if (r.error) { return send({ error: r.error }); }
        var list = Array.isArray(t[key]) ? t[key] : [];
        if (list.length >= obj.DT_MAX_OPS) { return send({ error: 'At most ' + obj.DT_MAX_OPS + ' definitions in the ' + key + ' section.' }); }
        list.push(r.op);
        t[key] = list;
        t.modified = new Date().toISOString();
        t.modifiedBy = String((user && user.name) || '?');
        obj.dtTemplates[id] = t;
        obj.dtSaveTemplates();
        obj.dtLog('template "' + t.name + '" - definition added by ' + t.modifiedBy + ': ' + key + ' ' + String(r.op.op || '') + ' (' + list.length + ' in that section)');
        send({ added: true, section: key, count: list.length, template: obj.dtTemplateView(t) });
    };

    /** @brief POST dt_remove_op: drop ONE definition of a section by its index (the editor lists them). */
    obj.dtRemoveOpHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var id = String(body.templateId || '');
        if (!obj.DT_ID_RE.test(id) || !Object.prototype.hasOwnProperty.call(obj.dtTemplates, id)) { return send({ error: 'Unknown template.' }); }
        var key = String(body.section || '');
        if (obj.dtSection(key) == null) { return send({ error: 'Unknown template section.' }); }
        var ix = parseInt(body.index, 10);
        var t = obj.dtTemplates[id];
        var list = Array.isArray(t[key]) ? t[key] : [];
        if (isNaN(ix) || ix < 0 || ix >= list.length) { return send({ error: 'That definition does not exist in this section.' }); }
        var gone = list.splice(ix, 1)[0];
        t[key] = list;
        t.modified = new Date().toISOString();
        t.modifiedBy = String((user && user.name) || '?');
        obj.dtTemplates[id] = t;
        obj.dtSaveTemplates();
        obj.dtLog('template "' + t.name + '" - definition removed by ' + t.modifiedBy + ': ' + key + ' ' + String((gone && gone.op) || '') + ' (' + list.length + ' left)');
        send({ removed: true, section: key, count: list.length, template: obj.dtTemplateView(t) });
    };

    /** @brief POST dt_delete: remove a template. Refused while a run of it is in flight. */
    obj.dtDeleteHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var id = String((req.body || {}).templateId || '');
        if (!obj.DT_ID_RE.test(id) || !Object.prototype.hasOwnProperty.call(obj.dtTemplates, id)) { return send({ error: 'Unknown template.' }); }
        for (var nid in obj.dtRuns) {
            if (obj.dtRuns[nid] != null && obj.dtRuns[nid].templateId === id) { return send({ error: 'A run of this template is still in flight - it cannot be deleted meanwhile.' }); }
        }
        var name = String(obj.dtTemplates[id].name || '');
        delete obj.dtTemplates[id];
        obj.dtSaveTemplates();
        obj.dtLog('template "' + name + '" deleted by ' + ((user && user.name) || '?'));
        send({ deleted: true, name: name });
    };

    /**
     * @brief POST dt_apply: run ONE template on every selected device. Needs an explicit `riskAck` (it writes on
     * many devices) and refuses the WHOLE run when a package reference no longer resolves - a stale package is
     * named, never silently skipped. Answers immediately with what it started and what it skipped with a reason;
     * offline, unsupported and busy devices are never queued (the existing bulk-mutation pattern).
     */
    obj.dtApplyHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        if (String(body.riskAck || '') !== 'true') {
            return send({ error: 'Applying a template needs an explicit acknowledgement - it writes configuration on every selected device.' });
        }
        var id = String(body.templateId || '');
        if (!obj.DT_ID_RE.test(id) || !Object.prototype.hasOwnProperty.call(obj.dtTemplates, id)) { return send({ error: 'Unknown template.' }); }
        var t = obj.dtTemplates[id];
        // re-validate the STORED template: a section that was usable when it was saved may be unusable now (an
        // engine vocabulary is fixed, but a stored file could have been edited by hand)
        var rv = obj.dtSanitizeTemplate({ name: t.name, note: t.note, packages: t.packages, sections: (function () { var s = {}; for (var i = 0; i < obj.DT_SECTIONS.length; i++) { s[obj.DT_SECTIONS[i].key] = t[obj.DT_SECTIONS[i].key] || []; } return s; })(), actor: String((user && user.name) || '?') }, t);
        if (rv.error) { return send({ error: 'This template is no longer usable and nothing was sent: ' + rv.error }); }
        var miss = obj.dtMissingPackages(t);
        if (miss.length > 0) {
            return send({ error: 'This template references ' + miss.length + ' package(s) that no longer exist in the installer library (' +
                miss.map(function (m) { return m.name; }).join(', ') + '). Nothing was sent to any device - repair the template first.' });
        }
        var nodeIds = obj.dtNodeIds(body.nodeIds);
        if (nodeIds.length < 1) { return send({ error: 'No usable device was selected.' }); }
        if (nodeIds.length > obj.DT_MAX_DEVICES) { return send({ error: 'At most ' + obj.DT_MAX_DEVICES + ' devices per template run.' }); }
        var actor = String((user && user.name) || '?');
        obj.db.GetAllType('node', function (err, nodes) {
            var byId = {};
            var wsT = obj.meshServer.webserver;
            if (!err && nodes) { for (var k = 0; k < nodes.length; k++) { if (nodes[k] && nodes[k]._id) { byId[nodes[k]._id] = nodes[k]; } } }
            var batchId = crypto.randomBytes(8).toString('hex');
            obj.dtBatches[batchId] = {
                id: batchId, templateId: t.id, templateName: t.name, actor: actor, since: Date.now(),
                packages: t.packages.slice(), devices: [], results: {}, open: 0, sealed: false, deployed: false, taskIds: []
            };
            var b = obj.dtBatches[batchId];
            var started = [], skipped = [];
            for (var j = 0; j < nodeIds.length; j++) {
                var nd = byId[nodeIds[j]];
                if ((nd == null) || (nd.deleted != null)) { skipped.push({ node: nodeIds[j], reason: 'unknown device' }); continue; }
                var pf = obj.osPlatformOf(nd);
                if ((pf !== 'windows') && (pf !== 'linux')) { skipped.push({ node: nodeIds[j], reason: 'the platform of this device is not reported' }); continue; }
                // online BEFORE the run starts: an offline device must be reported as skipped, not started into a
                // run whose every section then fails. This is the same test every engine's dispatch does, applied
                // up front so the answer is honest about what was never attempted.
                var agent = (wsT != null && wsT.wsagents != null) ? wsT.wsagents[nodeIds[j]] : null;
                if ((agent == null) || (typeof agent.send !== 'function')) { skipped.push({ node: nodeIds[j], reason: 'offline' }); continue; }
                // counted BEFORE the run starts and decremented again when it did not: a run whose sections are all
                // refused finishes synchronously inside dtStartRun, so the counter has to be right during the walk.
                // There is deliberately ONE counter - re-deriving it from `started` afterwards would count a device
                // that already finished as still open, and the batch would never deploy its packages.
                b.open++;
                var r = obj.dtStartRun(nodeIds[j], nd, t, batchId, actor);
                if (r.busy) { b.open--; skipped.push({ node: nodeIds[j], reason: 'busy with another task' }); continue; }
                if (r.error) { b.open--; skipped.push({ node: nodeIds[j], reason: String(r.error) }); continue; }
                started.push(nodeIds[j]);
            }
            b.devices = started.slice();
            b.sealed = true;
            if (started.length < 1) {
                delete obj.dtBatches[batchId];
                return send({ started: 0, devices: [], skipped: skipped, error: 'No device could be started - every selected one was skipped.' });
            }
            obj.dtLog('template "' + t.name + '" applied by ' + actor + ': ' + started.length + ' device(s), ' +
                skipped.length + ' skipped, sections ' + obj.DT_SECTIONS.filter(function (s) { return (t[s.key] || []).length > 0; }).map(function (s) { return s.key; }).join(',') +
                ', packages=' + t.packages.length + ' (deployed after the configuration runs)');
            // a run whose sections were all refused synchronously can already be finished - deploy in that case too
            if (b.open <= 0) { obj.dtDeployBatch(batchId); }
            send({
                started: started.length, devices: started, skipped: skipped, background: true, batchId: batchId,
                sections: obj.DT_SECTIONS.filter(function (s) { return (t[s.key] || []).length > 0; }).map(function (s) { return s.key; }),
                packages: t.packages.length,
                note: (t.packages.length > 0) ? 'The configuration sections run first, one at a time per device; the packages are handed to the deployment engine when every device run has finished.' : ''
            });
        });
    };

    /**
     * @brief POST dt_status: the live runs, the batches with their deploy tasks, and the last run per device -
     * no device traffic. This is what the panel polls while a run is in flight.
     */
    obj.dtStatusHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var runs = [];
        for (var nid in obj.dtRuns) { if (obj.dtRuns[nid] != null) { runs.push(obj.dtRunView(nid)); } }
        var batches = Object.keys(obj.dtBatches).map(function (bid) {
            var b = obj.dtBatches[bid];
            return {
                id: bid, templateId: b.templateId, templateName: b.templateName, actor: b.actor, since: b.since,
                finished: b.finished || '', open: b.open, devices: b.devices.length, deployed: (b.deployed === true), taskIds: b.taskIds
            };
        });
        var body = (req && req.body) || {};
        var one = String(body.nodeId || '');
        send({
            running: runs.length, runs: runs, batches: batches,
            device: (/^node\/[^:]{1,100}$/.test(one) ? obj.dtRunView(one) : null),
            results: Object.keys(obj.dtResults).length
        });
    };
};
