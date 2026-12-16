/**
 * @file Information collection (issue #19, v6.8.0): ONE automation for every read-only collection this plugin
 * has, instead of one switch per engine. A run walks the included collections of a device SERIALLY - the fast
 * ones first, the two Windows policy engines and the 18-second license read last - and each collection is
 * executed by the engine that owns it, through that engine's own builder, dispatch, session, marker, store and
 * watchdog. So a collection run is indistinguishable on the wire from pressing that engine's own Read button.
 *
 * THIS MODULE OWNS NO CHANNEL, exactly like lib/devtemplates.js: no session prefix, no marker, no script, no
 * agent command and no pending map of its own. Two consequences an agent must respect:
 *   - the device is held by whichever engine is currently reading it, and all seventeen existing busy checks
 *     already see that - so nothing had to be extended for mutual exclusion;
 *   - "is this device free?" is answered by obj.dtHeldBy (the canonical list of every pending map), not by a
 *     second copy of it.
 *
 * Every read this module starts runs at a LOWERED PROCESS PRIORITY on the device, because the issue asks for it
 * and because a collection is background work by definition. The lines live ONCE in lib/winget.js
 * (obj.lowPriorityPsLines / obj.lowPriorityShLines) and are prepended by the two transports when a run kind only
 * reads (obj.lowPriorityKind). Measured on a real Windows 11 without administrator rights: setting the current
 * process' PriorityClass to Idle costs 2-3 ms, needs no rights, and is inherited by children AND
 * grandchildren - so the cmdlets and any helper a script starts are covered too. It is per process and dies with
 * it, so nothing is restored. On Linux the nice value is raised with renice and the I/O class set to idle with
 * ionice, both behind `command -v` and `|| true`: a distribution without util-linux loses neither the collection
 * nor the run. This machine has no POSIX shell and no WSL distribution (measured again for this release), so the
 * Linux lines are verified by `sh -n` in CI and by the balanced-block checker, never by execution.
 *
 * THE TRAP THIS FILE EXISTS WITH: `(Get-Process -Id $PID).Priority = 'BelowNormal'` looks like the same thing and
 * is not - the property is PriorityClass, the assignment FAILS, it cost 36-39 seconds in three measurements, and
 * it left the process at Normal. No generated script may contain it (asserted in tools/test-plugin.js).
 *
 * What is deliberately NOT a collection is listed in obj.IC_EXCLUDED, each with its reason, because the issue
 * asks for ALL collection jobs to be covered - including the ones it does not name. An exclusion that is not
 * written down is indistinguishable from an oversight.
 *
 * State: info-collection.json (the last run per device). Log: info-collection.log (collection keys, states,
 * counts and the actor - never a value any engine read).
 *
 * @module lib/infocollection
 * @version 6.8.0
 */
'use strict';

const fs = require('fs');
const path = require('path');

module.exports.attach = function (obj) {

    // ---- the vocabulary ----

    /**
     * @brief Every read-only collection a device can answer, in RUN ORDER: the cheap ones first, the two Windows
     * policy engines after them and the license read last of all - measured on a real Windows 11, where one full
     * collection costs about 26 s of reads, and 18 s of that is the SoftwareLicensingProduct query alone.
     * `rows` names the fields of the owning engine's record whose lengths are reported as the row count; a field
     * that is not an array counts as nothing, so a record shape change degrades to 0 instead of to a wrong number.
     * `own` names an interval key that already automates this collection (one automation per collection), and
     * `gate` a master switch without which the engine would refuse the run.
     * @type {Array<object>}
     */
    obj.IC_COLLECTIONS = [
        { key: 'startup', eng: 'sta', label: 'Startup programs', win: true, nix: true, rows: ['entries'], own: '', gate: '' },
        { key: 'services', eng: 'svc', label: 'Services', win: true, nix: true, rows: ['services'], own: '', gate: '' },
        { key: 'shares', eng: 'sh', label: 'Shared folders', win: true, nix: true, rows: ['shares'], own: '', gate: '' },
        { key: 'network', eng: 'net', label: 'Network configuration', win: true, nix: true, rows: ['adapters'], own: '', gate: '' },
        { key: 'tasks', eng: 'tsk', label: 'Scheduled tasks / cron jobs', win: true, nix: true, rows: ['tasks', 'crons', 'timers'], own: '', gate: '' },
        { key: 'printers', eng: 'pr', label: 'Printers', win: true, nix: true, rows: ['printers', 'ports', 'drivers'], own: '', gate: '' },
        { key: 'accounts', eng: 'lu', label: 'Local accounts & profiles', win: true, nix: true, rows: ['users', 'profiles'], own: '', gate: '' },
        { key: 'logs', eng: 'sy', label: 'Logs & events', win: true, nix: true, rows: ['events'], own: '', gate: '' },
        { key: 'policies', eng: 'gp', label: 'Group policy values', win: true, nix: false, rows: ['values'], own: '', gate: '' },
        { key: 'policytree', eng: 'pe', label: 'Policy editor tree (read all categories)', win: true, nix: false, rows: ['categoriesRead'], own: '', gate: '' },
        { key: 'restrictions', eng: 'sr', label: 'Software restrictions', win: true, nix: false, rows: ['alRules'], own: '', gate: '' },
        { key: 'license', eng: 'lic', label: 'License keys', win: true, nix: false, rows: ['items', 'ms'], own: 'licenseCollectIntervalHours', gate: 'licenseCollectionEnabled' },
        { key: 'devlog', eng: 'cl', label: 'Device logs (what the agent printed on the device)', win: true, nix: false, rows: ['lines'], own: '', gate: '' }
    ];

    /**
     * @brief The read-only runs that are NOT collections, each with the reason - the answer to the issue's CAVE
     * ("make sure to actually have all collection jobs covered, even if they are not explicitely mentioned").
     * Every one of them was measured; none of them is excluded because it was forgotten.
     * @type {Array<object>}
     */
    obj.IC_EXCLUDED = [
        {
            key: 'software', label: 'Installed programs & Windows updates',
            reason: 'the core inventory already has its own interval (collectIntervalMinutes, daily by default) and its own agent-connect hook - automating the same read twice would be a defect, not a feature'
        },
        {
            key: 'gpos', label: 'Applied group policy objects (gpresult)',
            reason: 'a slow question an admin asks about ONE device, not a state read: gpresult /x costs 45-84 s measured, every round, on every device'
        },
        {
            key: 'restrictiontest', label: 'Would these programs run? (Test-AppLockerPolicy)',
            reason: 'the first Test-AppLockerPolicy of a session costs about 43 s measured, and the answer depends on the program paths an admin names - there is nothing to collect without that list'
        },
        {
            key: 'policyrefresh', label: 'Refresh policy (gpupdate /force)',
            reason: 'not a collection at all: it WRITES, it makes the device re-apply the policy the domain and the machine define (75 s measured)'
        },
        {
            key: 'wudiag', label: 'Windows Update diagnose',
            reason: 'the read-only half of a REPAIR: its result is only meaningful while an admin is looking at that device, and collecting it fleet-wide would fill a store nobody reads'
        },
        {
            key: 'resetprobe', label: 'PC reset check',
            reason: 'the gate of a resetting action and valid for six hours - an automatically collected probe would look like a permission to reset a device nobody asked about'
        }
    ];

    /** @brief Every collection key, in run order - the default include list when the setting is absent. */
    obj.IC_ALL_KEYS = obj.IC_COLLECTIONS.map(function (c) { return c.key; });

    // ---- bounds ----

    /** @type {number} How many devices are collected at the same time. The same bound the winget, OS-update and
     *  deploy engines use: one run per device is serial, and a fleet sweep must not become a load spike. */
    obj.IC_MAX_PARALLEL = 2;
    /** @type {number} How often a run looks whether its current collection answered. A collection answers in
     *  0.2-2 s measured, so a coarser poll would double the wall time of a run. */
    obj.IC_PUMP_MS = 1200;
    /** @type {number} How long a run waits for a FOREIGN task to release the device before it skips that
     *  collection (the run is not lost - the remaining ones still run). */
    obj.IC_SECTION_GRACE_MS = 120000;
    /** @type {number} The hard deadline of one collection: the grace plus the longest watchdog any engine arms
     *  (LU_TIMEOUT_MS and GP_SLOW_TIMEOUT_MS are both 10 min). It must be LONGER than the engine's own watchdog,
     *  so the engine times out first and writes error:'timeout' into its record - which is what icClassify reads.
     *  A shorter value here would report "no answer" for a run that is still going. */
    obj.IC_SECTION_MAX_MS = obj.IC_SECTION_GRACE_MS + (10 * 60 * 1000);
    /** @type {number} The hard deadline of a whole run, so a device that stays busy with unrelated tasks cannot
     *  hold a queue slot forever. A run that hits it names every collection it never reached as 'not-run'. */
    obj.IC_RUN_MAX_MS = 60 * 60 * 1000;
    /** @type {number} How long after a server start the first sweep pass runs. Agents need a moment to
     *  reconnect; the per-device due check makes this pass free when nothing is due. */
    obj.IC_FIRST_DELAY_MS = 90 * 1000;
    /** @type {number} Devices one sweep may queue. Beyond it the rest are reported as skipped and stay due, so
     *  the next pass picks them up - a queue of node documents is bounded on purpose. */
    obj.IC_MAX_QUEUE = 1000;
    /** @type {number} Rows the status route reports about devices (the same bound the other *_status routes use). */
    obj.IC_MAX_DEVICES = 300;

    // ---- state ----

    /** @type {object} Live runs, keyed by node id. A run holds no session of its own - the engine that is
     *  currently reading holds it, and every busy check of the plugin sees that. */
    obj.icRuns = {};
    /** @type {Array<object>} Devices waiting for a slot: { nodeid, node, why, actor }. */
    obj.icQueue = [];
    /** @type {object} The last finished run per device, keyed by obj.safeNodeDir. */
    obj.icResults = {};

    // ---- configuration ----

    /**
     * @brief The effective configuration of this automation, read through the settings overlay like every other
     * engine's config function. `intervalHours` 0 (the default) means OFF: nothing runs automatically, and the
     * two existing per-engine schedules are untouched by this module.
     * @returns {object} { intervalHours, includes: [key] }
     */
    obj.icConfig = function () {
        var cfg = null;
        try { cfg = obj.effectiveSectionConfig('inventoryScanner'); } catch (e) { }
        var out = { intervalHours: 0, includes: obj.IC_ALL_KEYS.slice() };
        if (cfg && typeof cfg === 'object') {
            if (typeof cfg.infoCollectIntervalHours === 'number' && cfg.infoCollectIntervalHours >= 0) { out.intervalHours = cfg.infoCollectIntervalHours; }
            // one definition of "which keys are usable": the same sanitizer the save handler runs
            if (Array.isArray(cfg.infoCollectIncludes)) { out.includes = obj.icSanitizeIncludes(cfg.infoCollectIncludes); }
        }
        return out;
    };

    /**
     * @brief One row per collection with the state it effectively has and the reason - the single definition the
     * settings panel, the Manage branch, the bulk pane and the run order all read, so the panel can never say
     * something the runner does not do. An include that another schedule already owns is NOT run twice: one
     * automation per collection.
     * @returns {Array<object>} { key, label, win, nix, ticked, state, reason }
     */
    obj.icIncludeState = function () {
        var cfg = obj.icConfig();
        var lc = null;
        try { lc = obj.licenseConfig(); } catch (e) { lc = { collectEnabled: false, collectIntervalHours: 0 }; }
        var out = [];
        for (var i = 0; i < obj.IC_COLLECTIONS.length; i++) {
            var c = obj.IC_COLLECTIONS[i];
            var ticked = (cfg.includes.indexOf(c.key) >= 0);
            var state = 'included', reason = '';
            if (!ticked) {
                state = 'unticked';
                reason = 'not selected under Settings > General, so the sweep does not run it';
            } else if ((c.own === 'licenseCollectIntervalHours') && (lc && (lc.collectIntervalHours > 0))) {
                state = 'own-schedule';
                reason = 'license keys already collect themselves every ' + lc.collectIntervalHours + ' hour(s) through their own interval - one automation per collection, so the sweep leaves it to that';
            } else if ((c.gate === 'licenseCollectionEnabled') && (lc && (lc.collectEnabled !== true))) {
                state = 'switched-off';
                reason = 'the license engine is switched off (licenseCollectionEnabled), and it refuses every collection while it is - switch it on under Software > License keys';
            }
            out.push({ key: c.key, label: c.label, win: (c.win === true), nix: (c.nix === true), ticked: ticked, state: state, reason: reason });
        }
        return out;
    };

    /** @brief The collection definition of one key, or null. */
    obj.icCollection = function (key) {
        for (var i = 0; i < obj.IC_COLLECTIONS.length; i++) { if (obj.IC_COLLECTIONS[i].key === key) { return obj.IC_COLLECTIONS[i]; } }
        return null;
    };

    /**
     * @brief Turn the settings field into a stored include list. Accepts an array or a comma-separated string,
     * keeps the RUN ORDER of obj.IC_COLLECTIONS (never the order the browser happened to send), drops duplicates
     * and drops a key no collection has - an unknown key would be stored and then silently do nothing, which is
     * the quiet-loss class this repository keeps getting bitten by. An EMPTY list is a valid answer ("collect
     * nothing automatically") and is kept as one; only an ABSENT field keeps the previously stored value.
     * @param {Array|string} v
     * @returns {Array<string>} collection keys in run order.
     */
    obj.icSanitizeIncludes = function (v) {
        var raw = Array.isArray(v) ? v : String(v == null ? '' : v).split(',');
        var picked = [];
        for (var i = 0; i < raw.length; i++) {
            var k = String(raw[i] || '').trim();
            if ((k === '') || (obj.IC_ALL_KEYS.indexOf(k) < 0) || (picked.indexOf(k) >= 0)) { continue; }
            picked.push(k);
        }
        return obj.IC_ALL_KEYS.filter(function (k) { return picked.indexOf(k) >= 0; });
    };

    /**
     * @brief The collections a sweep run would execute on a device of this platform, in run order. A Windows-only
     * collection on a Linux device is not an error and not a refusal - it simply does not apply, and the run
     * records it as skipped with that reason so the answer is complete.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {Array<object>} { order: [key], skipped: [{ key, reason }] }
     */
    obj.icOrderFor = function (platform) {
        var states = obj.icIncludeState();
        var order = [], skipped = [];
        for (var i = 0; i < states.length; i++) {
            var s = states[i];
            // the platform fact is checked FIRST: it is a truth about this device, while the state is a truth
            // about the server's configuration - telling a Linux device "the license engine is switched off"
            // would answer a question that device does not have
            if ((platform === 'windows') && (s.win !== true)) { skipped.push({ key: s.key, reason: 'this collection is Linux-only' }); continue; }
            if ((platform === 'linux') && (s.nix !== true)) { skipped.push({ key: s.key, reason: 'this collection is Windows-only' }); continue; }
            if (s.state !== 'included') { skipped.push({ key: s.key, reason: s.reason }); continue; }
            order.push(s.key);
        }
        return { order: order, skipped: skipped };
    };

    /** @brief The stored-record map an engine writes its answer into. Two engines keep per-node files and a
     *  differently named member, which is why this is a map and not a convention. */
    obj.icResultsMap = function (eng) {
        return { sta: obj.staResults, svc: obj.svcResults, sh: obj.shResults, net: obj.netResults, tsk: obj.tskResults, pr: obj.prResults, lu: obj.luResults, gp: obj.gpResults, pe: obj.gpResults, sr: obj.srResults, sy: obj.syInventory, lic: obj.licenseInventory, cl: (obj.clLoad ? obj.clLoad() : null) }[eng] || null;
    };

    /** @brief The pending map an engine holds a device with - the same eleven maps the run order uses. */
    obj.icPendingMap = function (eng) {
        return { sta: obj.staPending, svc: obj.svcPending, sh: obj.shPending, net: obj.netPending, tsk: obj.tskPending, pr: obj.prPending, lu: obj.luPending, gp: obj.gpPending, pe: obj.peReadPending, sr: obj.srPending, sy: obj.syPending, lic: obj.licPending, cl: obj.clPending }[eng] || null;
    };

    /** @brief Which engine holds this device right now - the canonical seventeen-map answer, one definition. */
    obj.icHeldBy = function (nodeid) { return obj.dtHeldBy(nodeid); };

    // ---- log and store ----

    /** @brief Append a line to the collection log (rotated ~5 MB). Names collection keys, states, counts and the
     * actor - never a value any engine read, because those belong to the engines' own logs and stores. */
    obj.icLog = function (line) {
        try {
            var dir = path.dirname(obj.icLogPath);
            if (!fs.existsSync(dir)) { fs.mkdirSync(dir, { recursive: true }); }
            try { if (fs.existsSync(obj.icLogPath) && (fs.statSync(obj.icLogPath).size > 5 * 1024 * 1024)) { fs.renameSync(obj.icLogPath, obj.icLogPath + '.old'); } } catch (e) { }
            fs.appendFileSync(obj.icLogPath, new Date().toISOString() + ' ' + String(line).replace(/\r?\n/g, ' ') + String.fromCharCode(10));
        } catch (e) { }
    };

    obj.icLoadResults = function () {
        obj.icResults = {};
        try {
            if (fs.existsSync(obj.icResultsPath)) {
                var d = JSON.parse(fs.readFileSync(obj.icResultsPath, 'utf8'));
                if (d && typeof d === 'object' && !Array.isArray(d)) { obj.icResults = d; }
            }
        } catch (e) { obj.icResults = {}; }
    };
    obj.icSaveResults = function () {
        try { fs.writeFileSync(obj.icResultsPath, JSON.stringify(obj.icResults, null, 2)); } catch (e) { }
    };

    // ---- the serial runner ----

    /**
     * @brief Stamp the run kind onto the pending entry the engine just created. THIS IS NOT COSMETIC: six of the
     * eleven engines decide "is this answer a listing or a mutation?" by that field, and a listing that arrives
     * without it takes the mutation branch - which carries the PREVIOUS rows forward and throws the freshly read
     * ones away. That is the defect class the printer engine shipped with in v6.6.0 and fixed in v6.7.0.
     */
    obj.icStampKind = function (eng, nodeid, kind, platform) {
        var m = obj.icPendingMap(eng);
        if ((m != null) && (m[nodeid] != null)) {
            m[nodeid].kind = kind;
            if (platform) { m[nodeid].platform = platform; }
        }
    };

    /**
     * @brief Start ONE collection through the engine that owns it - its own builder, its own dispatch, its own
     * session, marker and watchdog. The callback is called with that engine's own answer ({ started } | { busy }
     * | { error }), and for the license collection it is called asynchronously, because the license rules are
     * derived from the device's installed programs (obj.licenseAppRules over obj.fetchNodeSoftware).
     * @param {string} key - a collection key of obj.IC_COLLECTIONS.
     * @param {string} nodeid
     * @param {object} node - the node document (the license rules need its software rows).
     * @param {string} platform - 'windows' | 'linux'.
     * @param {function} cb - called exactly once with the dispatch result.
     */
    obj.icDispatchCollection = function (key, nodeid, node, platform, cb) {
        var c = obj.icCollection(key);
        if (c == null) { return cb({ error: 'this collection is not defined' }); }
        var nix = (platform === 'linux');
        try {
            switch (c.eng) {
                case 'sta': return cb(obj.staDispatch(nodeid, nix ? obj.staBuildLinuxListScript() : obj.staBuildWinListScript(), platform, 'list'));
                case 'svc': return cb(obj.svcDispatch(nodeid, nix ? obj.svcBuildLinuxListScript() : obj.svcBuildWinListScript(), platform, 'list'));
                case 'sh': return cb(obj.shDispatch(nodeid, nix ? obj.shBuildLinuxListScript() : obj.shBuildWinListScript(), platform, 'list'));
                case 'net': return cb(obj.netDispatch(nodeid, nix ? obj.netBuildLinuxListScript() : obj.netBuildWinListScript(), platform, 'list'));
                case 'tsk': return cb(obj.tskDispatch(nodeid, nix ? obj.tskBuildLinuxListScript() : obj.tskBuildWinListScript(), platform, 'list'));
                case 'pr': return cb(obj.prDispatch(nodeid, nix ? obj.prBuildLinuxListScript() : obj.prBuildWinListScript(), platform, 'list'));
                case 'lu': return cb(obj.luDispatch(nodeid, nix ? obj.luBuildLinuxListScript() : obj.luBuildWinListScript(), platform, 'list'));
                case 'gp': return cb(obj.gpDispatch(nodeid, obj.gpBuildListScript(), 'list'));
                case 'pe': {
                    // the policy tree (v7.3.3): every category of the device, read one after another by the policy engine
                    if (platform !== 'windows') { return cb({ error: 'group policy is a Windows facility' }); }
                    return obj.peReadAllStart([nodeid], function (r) { cb((r && r.started) ? { started: true } : { error: (r && (r.error || (r.skipped && r.skipped[0] && r.skipped[0].reason))) || 'not started' }); });
                }
                case 'sr': return cb(obj.srDispatch(nodeid, obj.srBuildListScript(), 'list'));
                case 'sy': return cb(obj.syDispatch(nodeid, platform));
                case 'cl': {
                    // the device logs (v7.3.26): every area read one after another, the answer is kept per area
                    if (platform !== 'windows') { return cb({ error: 'the device logs of this plugin are Windows logs' }); }
                    return obj.clCollectAll(nodeid, function (r) { cb(r && r.started ? { started: true } : { error: (r && r.error) || 'not started' }); });
                }
                case 'lic': {
                    // the license engine refuses nothing by itself - the ROUTE checks the master switch, so a
                    // sweep must check it too or it would collect keys on a server that switched the engine off
                    var lc = null;
                    try { lc = obj.licenseConfig(); } catch (e) { lc = null; }
                    if (!lc || (lc.collectEnabled !== true)) { return cb({ error: 'the license engine is switched off' }); }
                    return obj.fetchNodeSoftware(node, function (ferr, got) {
                        if (ferr || !got) { return cb({ error: 'the installed programs of this device could not be read, so no license rule can be matched' }); }
                        try { cb(obj.licDispatch(nodeid, obj.licenseBuildScript(obj.licenseAppRules(got.rows), lc.msKeys))); }
                        catch (e2) { cb({ error: e2.message }); }
                    });
                }
                default: return cb({ error: 'this collection has no engine' });
            }
        } catch (e) { return cb({ error: e.message }); }
    };

    /**
     * @brief Read the verdict of one collection out of the record its engine stored. Three cases are kept apart,
     * because collapsing them is how a run reports success for work that never happened: the engine answered
     * (its record is newer than the dispatch), the engine's own watchdog ended it (error:'timeout'), and the
     * engine never wrote anything at all (no record, or one older than the run).
     * @returns {object} { state, rows, failed, error }
     */
    obj.icClassify = function (key, nodeid, since) {
        var c = obj.icCollection(key);
        var m = (c == null) ? null : obj.icResultsMap(c.eng);
        var rec = (m == null) ? null : m[obj.safeNodeDir(nodeid)];
        if ((rec == null) || (typeof rec !== 'object')) { return { state: 'no-answer', rows: 0, failed: 0, error: 'the engine stored no result for this device' }; }
        var ts = Date.parse(String(rec.time || ''));
        if (isNaN(ts) || ((ts + 1000) < since)) { return { state: 'no-answer', rows: 0, failed: 0, error: 'the stored result of this device is older than this run' }; }
        if (String(rec.error || '') === 'timeout') { return { state: 'timeout', rows: 0, failed: 0, error: 'the engine watchdog ended the run without an answer' }; }
        var rows = 0;
        if (c != null) {
            for (var i = 0; i < c.rows.length; i++) {
                var v = rec[c.rows[i]];
                if (Array.isArray(v)) { rows += v.length; }
            }
        }
        var failed = 0, firstErr = '';
        var res = Array.isArray(rec.results) ? rec.results : [];
        for (var j = 0; j < res.length; j++) {
            if (res[j] && (res[j].ok === true)) { continue; }
            failed++;
            if ((firstErr === '') && res[j] && res[j].error) { firstErr = String(res[j].error); }
        }
        if (String(rec.error || '') !== '') { return { state: 'error', rows: rows, failed: failed, error: String(rec.error) }; }
        if (failed > 0) { return { state: 'partial', rows: rows, failed: failed, error: firstErr }; }
        return { state: 'answered', rows: rows, failed: 0, error: '' };
    };

    /**
     * @brief Start the run of one device: decide the order, then walk it one collection at a time.
     * @returns {object} { started, collections } | { busy } | { error }
     */
    obj.icStartRun = function (nodeid, node, why, actor) {
        if (obj.icRuns[nodeid] != null) { return { busy: true }; }
        var held = obj.icHeldBy(nodeid);
        if (held !== '') { return { busy: true }; }
        var platform = '';
        try { platform = obj.osPlatformOf(node); } catch (e) { platform = ''; }
        if ((platform !== 'windows') && (platform !== 'linux')) { return { error: 'no Windows or Linux operating system reported' }; }
        var plan = obj.icOrderFor(platform);
        var run = {
            nodeid: nodeid, node: node, platform: platform, why: why || '', actor: actor || '',
            since: Date.now(), started: new Date().toISOString(), order: plan.order, skipped: plan.skipped,
            idx: 0, current: null, currentSince: 0, busySince: 0, collections: {}, state: 'running', gen: obj.timerGen
        };
        obj.icRuns[nodeid] = run;
        obj.icRunSection(nodeid);
        return { started: true, collections: plan.order.length };
    };

    /**
     * @brief Dispatch the collection the run is at. Progress is ALWAYS made from the pump timer, never by
     * recursion: a synchronous refusal (offline, busy, switched off) re-arms the pump instead of calling this
     * function again, so eleven refusals in a row cannot build a stack.
     */
    obj.icRunSection = function (nodeid) {
        var run = obj.icRuns[nodeid];
        if (run == null) { return; }
        if (run.idx >= run.order.length) { obj.icFinishRun(nodeid); return; }
        var key = run.order[run.idx];
        var c = obj.icCollection(key);
        if (c == null) {
            run.collections[key] = { state: 'refused', reason: 'this collection is not defined' };
            run.idx++;
            obj.icArmPump(nodeid);
            return;
        }
        run.current = null;
        obj.icDispatchCollection(key, nodeid, run.node, run.platform, function (r) {
            var live = obj.icRuns[nodeid];
            if (live == null) { return; }
            if (r && (r.busy === true)) {
                // another task took the device between the start and this collection: wait for it instead of
                // losing the collection, but only up to the grace (obj.icPump decides)
                live.collections[key] = { state: 'waiting', reason: 'the device is busy with another task' };
                if ((live.busySince || 0) === 0) { live.busySince = Date.now(); }
                obj.icArmPump(nodeid);
                return;
            }
            live.busySince = 0;
            if (!r || (r.started !== true)) {
                var why = (r && r.error) ? ((r.error === 'offline') ? 'the device went offline' : String(r.error)) : 'the engine did not start the run';
                live.collections[key] = { state: 'refused', reason: why };
                live.idx++;
                if (r && (r.error === 'offline')) { obj.icFinishRun(nodeid); return; }
                obj.icArmPump(nodeid);
                return;
            }
            // the answer handler of six engines decides "listing or mutation?" by this field - see icStampKind
            obj.icStampKind(c.eng, nodeid, 'list', live.platform);
            live.current = key;
            live.currentSince = Date.now();
            live.collections[key] = { state: 'running', since: live.currentSince };
            obj.icArmPump(nodeid);
        });
    };

    obj.icArmPump = function (nodeid) {
        var run = obj.icRuns[nodeid];
        if ((run == null) || (run.timer != null)) { return; }
        var gen = run.gen;
        run.timer = setTimeout(function () {
            run.timer = null;
            if (!obj.timerValid(gen)) { return; }
            obj.icPump(nodeid);
        }, obj.IC_PUMP_MS);
    };

    obj.icPump = function (nodeid) {
        var run = obj.icRuns[nodeid];
        if (run == null) { return; }
        if (!obj.timerValid(run.gen)) { delete obj.icRuns[nodeid]; return; }
        if ((Date.now() - run.since) > obj.IC_RUN_MAX_MS) {
            if (run.current != null) { run.collections[run.current] = { state: 'no-answer', reason: 'the run reached its deadline while this collection was in flight' }; }
            obj.icFinishRun(nodeid);
            return;
        }
        if (obj.icHeldBy(nodeid) !== '') {
            if ((run.current != null) && ((Date.now() - run.currentSince) > obj.IC_SECTION_MAX_MS)) {
                // bounded by the engine's own watchdog first - this only fires when that never did
                run.collections[run.current] = { state: 'no-answer', reason: 'the device stayed busy past the grace period' };
                run.current = null; run.idx++;
            } else if ((run.current == null) && ((Date.now() - (run.busySince || run.since)) > obj.IC_SECTION_GRACE_MS)) {
                var k = run.order[run.idx];
                if (k != null) { run.collections[k] = { state: 'refused', reason: 'the device stayed busy with another task' }; run.idx++; }
                run.busySince = 0;
            }
            obj.icArmPump(nodeid);
            return;
        }
        if (run.current != null) {
            var c = obj.icClassify(run.current, nodeid, run.currentSince);
            run.collections[run.current] = { state: c.state, rows: c.rows, failed: c.failed, reason: c.error };
            run.current = null;
            run.idx++;
        }
        obj.icRunSection(nodeid);
    };

    /** @brief Close a run: count what answered, store it, log it and hand the slot back to the queue. */
    obj.icFinishRun = function (nodeid) {
        var run = obj.icRuns[nodeid];
        if (run == null) { return; }
        if (run.timer != null) { clearTimeout(run.timer); run.timer = null; }
        if (run.current != null) {
            var c = obj.icClassify(run.current, nodeid, run.currentSince);
            run.collections[run.current] = { state: c.state, rows: c.rows, failed: c.failed, reason: c.error };
            run.current = null;
        }
        var answered = 0, partial = 0, refused = 0, bad = 0, rows = 0;
        for (var i = 0; i < run.order.length; i++) {
            var sec = run.collections[run.order[i]];
            // a collection the run never reached (deadline, device went offline) is named as such - counting it
            // as refused without a record would leave a hole in the answer the panel shows
            if (sec == null) { sec = { state: 'not-run', reason: 'the run ended before this collection was dispatched' }; run.collections[run.order[i]] = sec; }
            if (sec.state === 'answered') { answered++; }
            else if (sec.state === 'partial') { partial++; }
            else if ((sec.state === 'refused') || (sec.state === 'skipped')) { refused++; }
            else { bad++; }
            rows += (typeof sec.rows === 'number') ? sec.rows : 0;
        }
        // a collection the device only partly answered makes the whole run partial: "done" would tell an admin
        // that every engine stored a fresh listing, and one that timed out is exactly the case that must show
        run.state = (run.order.length < 1) ? 'nothing-to-do'
            : ((bad === 0 && refused === 0 && partial === 0) ? 'done'
                : ((answered + partial + refused > 0) ? 'partial' : 'failed'));
        run.finished = new Date().toISOString();
        obj.icResults[obj.safeNodeDir(nodeid)] = {
            time: run.finished, started: run.started, ms: (Date.now() - run.since), platform: run.platform,
            why: run.why, actor: run.actor, state: run.state, rows: rows,
            order: run.order.slice(), skipped: (run.skipped || []).slice(), collections: run.collections
        };
        obj.icSaveResults();
        obj.icLog(nodeid + ' - information collection finished (' + run.state + ') by ' + (run.actor || run.why || '?') +
            ': ' + run.order.map(function (k) { return k + '=' + ((run.collections[k] || {}).state || '?'); }).join(',') +
            ' rows=' + rows + ' skipped=' + ((run.skipped || []).length));
        delete obj.icRuns[nodeid];
        obj.icStartQueued();
    };

    // ---- the queue ----

    /** @brief How many device runs are live. Counted, not tracked in a counter - a counter that leaks would
     *  either starve the queue or exceed the parallel bound. */
    obj.icActiveCount = function () {
        var n = 0;
        for (var k in obj.icRuns) { if (Object.prototype.hasOwnProperty.call(obj.icRuns, k)) { n++; } }
        return n;
    };

    /** @brief Fill the free slots from the queue. Bounded per call so a run that finishes synchronously (nothing
     *  to do) cannot recurse through the whole queue on one stack. */
    obj.icStartQueued = function () {
        for (var guard = 0; guard < (obj.IC_MAX_PARALLEL + 2); guard++) {
            if (obj.icActiveCount() >= obj.IC_MAX_PARALLEL) { return; }
            var next = obj.icQueue.shift();
            if (next == null) { return; }
            obj.icStartRun(next.nodeid, next.node, next.why, next.actor);
        }
    };

    /**
     * @brief Put devices on the queue, reporting every one that cannot be collected with its reason - offline,
     * unsupported, busy, already queued, nothing included. Nothing is ever queued silently and nothing is ever
     * dropped without a reason, which is the rule every bulk route of this plugin follows.
     * @param {Array<object>} nodes - node documents.
     * @returns {object} { queued, running, skipped: [{ node, reason }] }
     */
    obj.icEnqueue = function (nodes, why, actor) {
        var ws = obj.meshServer.webserver;
        var skipped = [];
        var added = 0;
        for (var i = 0; i < nodes.length; i++) {
            var n = nodes[i];
            if ((n == null) || (n._id == null) || (n.deleted != null)) { continue; }
            if (obj.icRuns[n._id] != null) { skipped.push({ node: n._id, reason: 'a collection run is already in flight' }); continue; }
            var queuedAlready = false;
            for (var q = 0; q < obj.icQueue.length; q++) { if (obj.icQueue[q].nodeid === n._id) { queuedAlready = true; break; } }
            if (queuedAlready) { skipped.push({ node: n._id, reason: 'this device is already queued' }); continue; }
            var pf = '';
            try { pf = obj.osPlatformOf(n); } catch (e) { pf = ''; }
            if ((pf !== 'windows') && (pf !== 'linux')) { skipped.push({ node: n._id, reason: 'no Windows or Linux operating system reported' }); continue; }
            if ((ws == null) || (ws.wsagents == null) || (ws.wsagents[n._id] == null)) { skipped.push({ node: n._id, reason: 'offline - it keeps its last stored answers and is collected when it is back and due' }); continue; }
            var held = obj.icHeldBy(n._id);
            if (held !== '') { skipped.push({ node: n._id, reason: 'busy with another task (' + held + ')' }); continue; }
            if (obj.icOrderFor(pf).order.length < 1) { skipped.push({ node: n._id, reason: 'no included collection applies to this device' }); continue; }
            if ((obj.icQueue.length + obj.icActiveCount()) >= obj.IC_MAX_QUEUE) {
                skipped.push({ node: n._id, reason: 'the collection queue is full (' + obj.IC_MAX_QUEUE + ') - this device stays due and is collected by the next pass' });
                continue;
            }
            obj.icQueue.push({ nodeid: n._id, node: n, why: why || '', actor: actor || '' });
            added++;
        }
        obj.icStartQueued();
        return { queued: obj.icQueue.length, running: obj.icActiveCount(), added: added, skipped: skipped };
    };

    /** @brief True when this device has never been collected, or when its last run is older than the interval. A
     *  FAILED run also counts as run: retrying it every pass would turn one unreachable engine into a loop. */
    obj.icNodeDue = function (nodeid, now, intervalHours) {
        var rec = obj.icResults[obj.safeNodeDir(nodeid)];
        if ((rec == null) || (typeof rec !== 'object')) { return true; }
        var ts = Date.parse(String(rec.time || ''));
        if (isNaN(ts)) { return true; }
        return ((now - ts) >= (intervalHours * 3600 * 1000));
    };

    /**
     * @brief One pass over every online Windows/Linux device that is DUE - the same shape as licSweepOnce and
     * sySweepOnce, except that the devices are queued instead of dispatched at once, because one run here is a
     * chain of up to eleven device sessions and not a single one.
     */
    obj.icSweepOnce = function (by, cb) {
        var cfg = obj.icConfig();
        if (!(cfg.intervalHours > 0)) {
            obj.icLog('information collection sweep not run: the interval is 0 (off) - asked by ' + by);
            if (cb) { cb(null, { candidates: 0, queued: 0, skipped: 0, note: 'infoCollectIntervalHours is 0, so nothing runs automatically' }); }
            return;
        }
        var ws = obj.meshServer.webserver;
        var now = Date.now();
        obj.db.GetAllType('node', function (nerr, nodes) {
            if (nerr) { if (cb) { cb(nerr); } return; }
            var cands = [], notDue = 0;
            if (nodes && ws && ws.wsagents) {
                for (var i = 0; i < nodes.length; i++) {
                    var n = nodes[i];
                    if ((n == null) || (n._id == null) || (n.deleted != null)) { continue; }
                    var pf = '';
                    try { pf = obj.osPlatformOf(n); } catch (e) { pf = ''; }
                    if ((pf !== 'windows') && (pf !== 'linux')) { continue; }
                    if (ws.wsagents[n._id] == null) { continue; }
                    // v8.0.0, issue #28: a held device's automatic collections are refused - an admin's manual
                    // run is never blocked, so the device cannot hide from its administrator
                    if (obj.wgHold && obj.wgHold(n._id)) { continue; }
                    if (!obj.icNodeDue(n._id, now, cfg.intervalHours)) { notDue++; continue; }
                    cands.push(n);
                }
            }
            var r = obj.icEnqueue(cands, by, '');
            obj.icLog('information collection sweep by ' + by + ': ' + r.added + ' of ' + cands.length +
                ' due device(s) queued, ' + notDue + ' not due yet, ' + r.skipped.length + ' skipped');
            if (cb) { cb(null, { candidates: cands.length, queued: r.added, notDue: notDue, skipped: r.skipped.length }); }
        });
    };

    /**
     * @brief Arm the sweep. The first pass runs shortly after a server start (agents need a moment to reconnect)
     * and every later pass one interval after the previous one STARTED - the per-device due check is what makes
     * both cheap, so a restart neither doubles a collection nor skips one that is overdue.
     */
    obj.scheduleInfoCollection = function () {
        var cfg = obj.icConfig();
        if (!(cfg.intervalHours > 0)) { return; }
        var gen = obj.timerGen;
        obj.longTimeout(function () {
            if (!obj.timerValid(gen)) { return; }
            obj.icSweepOnce('the schedule (every ' + cfg.intervalHours + 'h)', function () {
                if (!obj.timerValid(gen)) { return; }
                obj.scheduleInfoCollection();
            });
        }, obj.IC_FIRST_DELAY_MS);
    };

    // ---- routes ----

    /**
     * @brief `ic_status`: the configuration, the effective state of every collection with its reason, the six
     * excluded runs with theirs, and - with a nodeId - the last run of that device. No device traffic.
     */
    obj.icStatusHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var cfg = obj.icConfig();
        var payload = {
            intervalHours: cfg.intervalHours,
            includes: cfg.includes.slice(),
            collections: obj.icIncludeState(),
            excluded: obj.IC_EXCLUDED,
            maxParallel: obj.IC_MAX_PARALLEL,
            running: obj.icActiveCount(),
            queued: obj.icQueue.length
        };
        var nodeId = String(req.body.nodeId || '');
        if (!/^node\/[^:]+$/.test(nodeId)) { return send(payload); }
        obj.db.Get(nodeId, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send(payload); }
            var node = docs[0];
            var pf = '';
            try { pf = obj.osPlatformOf(node); } catch (e) { pf = ''; }
            var ws = obj.meshServer.webserver;
            var rec = obj.icResults[obj.safeNodeDir(nodeId)] || null;
            var due = true;
            if (rec && (cfg.intervalHours > 0)) { due = obj.icNodeDue(nodeId, Date.now(), cfg.intervalHours); }
            payload.device = {
                id: nodeId,
                host: obj.getHostName(node),
                given: node.name || '',
                platform: pf,
                online: !!((ws != null) && (ws.wsagents != null) && (ws.wsagents[nodeId] != null)),
                last: rec,
                running: (obj.icRuns[nodeId] != null),
                heldBy: obj.icHeldBy(nodeId),
                // v8.0.0, issue #28: the device is on the answer-gate hold - its automatic collections are
                // refused until this time (or until an admin releases it); manual runs are never blocked
                gateHold: (obj.wgHold ? obj.wgHold(nodeId) : null),
                due: due,
                order: ((pf === 'windows') || (pf === 'linux')) ? obj.icOrderFor(pf).order : [],
                skipped: ((pf === 'windows') || (pf === 'linux')) ? obj.icOrderFor(pf).skipped : []
            };
            send(payload);
        });
    };

    /**
     * @brief `ic_run`: collect now - one serial run per selected online device, queued at IC_MAX_PARALLEL. Takes
     * `nodeIds` (csv) or a single `nodeId`; answers immediately with what was queued and why anything was not.
     * Nothing is written on any device, so no typed name and no acknowledgement are asked for.
     */
    obj.icRunHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var cfg = obj.icConfig();
        var raw = String(req.body.nodeIds || req.body.nodeId || '');
        var ids = [];
        raw.split(',').forEach(function (x) {
            var t = String(x || '').trim();
            if ((t !== '') && /^node\/[^:]+$/.test(t) && (ids.indexOf(t) < 0)) { ids.push(t); }
        });
        if (ids.length < 1) { return send({ error: 'No device selected.' }); }
        if (ids.length > 200) { return send({ error: 'Too many devices selected (200 is the maximum for one run).' }); }
        var states = obj.icIncludeState();
        var included = states.filter(function (s) { return s.state === 'included'; });
        if (included.length < 1) {
            return send({ error: 'No collection would run: ' + states.map(function (s) { return s.key + ' (' + s.state + ')'; }).join(', ') });
        }
        var actor = (user && user.name) ? user.name : '?';
        obj.db.GetAllType('node', function (err, docs) {
            if (err) { return send({ error: 'The device list could not be read.' }); }
            var byId = {};
            (docs || []).forEach(function (d) { if (d && d._id) { byId[d._id] = d; } });
            var nodes = [], missing = [];
            ids.forEach(function (id) {
                var n = byId[id];
                if ((n == null) || (n.deleted != null)) { missing.push({ node: id, reason: 'this device no longer exists' }); return; }
                nodes.push(n);
            });
            var r = obj.icEnqueue(nodes, 'an administrator (' + actor + ')', actor);
            obj.icLog('information collection started by ' + actor + ' on ' + r.added + ' of ' + ids.length +
                ' device(s): ' + included.map(function (s) { return s.key; }).join(','));
            send({
                started: r.added, queued: r.queued, running: r.running, background: true,
                collections: included.map(function (s) { return s.key; }),
                intervalHours: cfg.intervalHours,
                skipped: r.skipped.concat(missing),
                note: 'Every collection runs at a lowered process priority on the device, one at a time per device, ' +
                    obj.IC_MAX_PARALLEL + ' devices at a time. Nothing is written.'
            });
        });
    };

    /**
     * @brief `ic_release_hold` (v8.0.0, issue #28): an admin releases a device from the answer-gate hold - the
     * automatic collections run again immediately. Logged with the admin's name, per device, never in bulk
     * (releasing is a judgement call about ONE device).
     */
    obj.icReleaseHoldHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var nodeId = String((req.body || {}).nodeId || '');
        if (!/^node\/[^:]+$/.test(nodeId)) { return send({ error: 'Invalid node id.' }); }
        var had = obj.wgHoldRelease(nodeId, (user && user.name) || '?');
        obj.icLog('answer-gate hold ' + (had ? 'released' : 'was not set') + ' for ' + nodeId + ' by ' + ((user && user.name) || '?'));
        send({ released: had === true, nodeId: nodeId });
    };
};
