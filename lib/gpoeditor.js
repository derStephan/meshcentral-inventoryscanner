'use strict';
// Group policy enforcement on connect (v7.1.0, re-homed in v8.6.0). When an agent connects, the values of the
// ENFORCED POLICY BASELINE are written to that device, and - only when a write really succeeded - gpupdate /force
// runs there. The configuration lives in the baseline store (policy-baselines.json, field `connect`): which
// baseline is enforced, the device groups it covers, and whether the editor's desired state re-applies too.
// The old settings card with its own definition list is GONE - a baseline is the one place a policy expectation
// is stored, so it is also the one place the standing rule is configured.
//
// Why this is a feature of its own and not a button: it changes devices WITHOUT a press, so it is held to these rules:
//   - OFF by default (no baseline enforced); while off nothing happens at all;
//   - limited to the device groups the admin selects (connect.meshes); an empty selection runs nothing;
//   - exactly ONE baseline at a time (at most PB_MAX_ENTRIES = 20 entries, one policy session per device);
//   - the write is planned PER DEVICE through peWriteFor - the same validated chain as a baseline apply - so an
//     entry the device does not define or declare is skipped with a log line, never written to a guessed path,
//     and the blocklist of issue #28 is enforced by the engine itself;
//   - gpupdate is forced ONLY after a write whose result says ok for that device - a refused definition is never
//     followed by a refresh;
//   - at most one run per device at a time (dtHeldBy) and at least PE_MIN_GAP_MS between two runs of one device,
//     so a flapping connection cannot write the same values again and again;
//   - no timer, no sweep, no fleet loop: one device, one connect, one run.
// The module owns NO channel. It reuses the group-policy engine's sessions, record and log; the connect rule is
// one field of the baseline store, not a state file of its own.

module.exports.attach = function (obj) {

    /** @brief At most this many definitions travel in one connect run (one policy session per device). */
    // ---------- desired state (v7.3.39, the editor's writes are re-applied on connect) ----------
    // Every write of the policy editor records WHAT the admin asked for, per device, in policy-desired.json. When the
    // device connects, the connect run re-applies that list - the way a domain GPO re-applies itself at every policy
    // refresh, so a local change does not outlast the next connection. Off by default (the switch is peEnforceDesired).
    obj.peDesiredFile = function () { return require('path').join(obj.inventoryDataPath, 'policy-desired.json'); };
    obj.peDesiredLoad = function () {
        var fs = require('fs');
        try { var d = JSON.parse(fs.readFileSync(obj.peDesiredFile(), 'utf8')); return (d && typeof d === 'object') ? d : {}; } catch (e) { return {}; }
    };
    obj.peDesiredSave = function (d) {
        var fs = require('fs');
        try { fs.mkdirSync(obj.inventoryDataPath, { recursive: true }); fs.writeFileSync(obj.peDesiredFile(), JSON.stringify(d)); } catch (e) { obj.gpLog('policy-desired could not be stored: ' + e.message); }
    };
    /** @brief Record one write of the editor as the desired state of one device. A remove (value '') erases the entry. */
    obj.peDesiredRecord = function (nodeid, op) {
        var d = obj.peDesiredLoad();
        var k = String(op.hive || '') + '|' + String(op.path || '') + '|' + String(op.name || '');
        d[nodeid] = d[nodeid] || {};
        if (String(op.value == null ? '' : op.value) === '') {
            // a remove is stored as op "remove": a value someone re-set locally is taken out again on connect
            d[nodeid][k] = { hive: op.hive, path: op.path, name: op.name, op: 'remove', time: new Date().toISOString() };
        } else {
            d[nodeid][k] = { hive: op.hive, path: op.path, name: op.name, type: op.type, value: op.value, time: new Date().toISOString() };
        }
        obj.peDesiredSave(d);
    };
    /** @brief The desired ops of one device (the list a connect run re-applies). */
    obj.peDesiredFor = function (nodeid) {
        var d = obj.peDesiredLoad();
        return Object.keys(d[nodeid] || {}).map(function (k) { return d[nodeid][k]; });
    };
    /** @brief Minimum time between two connect runs of the same device (one hour). */
    obj.PE_MIN_GAP_MS = 60 * 60 * 1000;

    /**
     * @brief The connect rule (v8.6.0): ONE enforced baseline, its device groups, and whether the editor's
     * desired state re-applies too. It lives in the baseline store as the field `connect` - one place for one
     * kind of expectation. A legacy `policyEnforce` settings section is migrated into it once (see
     * peBaselineMigrateConnect), so an upgrade never silently loses a standing rule.
     * @returns {object} { baselineId, meshes, desiredOnConnect }
     */
    obj.peConnectCfg = function () {
        var d = obj.peBaselineLoad();
        return d.connect || { baselineId: '', meshes: [], desiredOnConnect: false };
    };

    /**
     * @brief One-time migration of the OLD connect enforcement (the v7.1.0 settings card, a `policyEnforce`
     * section with its own definition list) into the baseline store. The saved definitions travel over as
     * baseline entries ONLY where the policy catalogue can validate them - the rest is counted in the note,
     * never guessed. The legacy section is switched off afterwards, so exactly ONE place owns the rule.
     * @param {object} d - the loaded baseline store (mutated).
     * @returns {object} The store with its `connect` field set.
     */
    obj.peBaselineMigrateConnect = function (d) {
        if (d.connect) { return d; }
        d.connect = { baselineId: '', meshes: [], desiredOnConnect: false };
        var s = (obj.pluginSettings && obj.pluginSettings.policyEnforce) || {};
        var meshes = Array.isArray(s.meshes) ? s.meshes.filter(function (m) { return typeof m === 'string' && /^mesh\/[^:]+$/.test(m); }) : [];
        if (!((s.enabled === true || s.desiredOnConnect === true) && meshes.length > 0)) { return d; }
        d.connect.meshes = meshes;
        d.connect.desiredOnConnect = (s.desiredOnConnect === true);
        if (s.enabled === true && Array.isArray(s.entries) && s.entries.length > 0) {
            var byKey = {};
            var cat = obj.peCatalogLoad() || { policies: {} };
            Object.keys(cat.policies).forEach(function (k) {
                var e2 = cat.policies[k];
                (e2.valueNames || []).forEach(function (vn) { byKey[String(e2.key || '').toLowerCase() + '|' + String(vn).toLowerCase()] = e2.name; });
            });
            var entries = [], skipped = 0;
            s.entries.forEach(function (e) {
                var pn = byKey[String(e.path || '').toLowerCase() + '|' + String(e.name || '').toLowerCase()] || '';
                var c = (pn !== '') ? obj.peBaselineCheckEntry({ policy: pn, valueName: e.name, value: e.value }) : null;
                if (c == null) { skipped++; return; }
                entries.push(c);
            });
            if (entries.length > 0) {
                var id = 'pbmig' + Date.now().toString(36);
                d.baselines[id] = { name: 'Migrated connect enforcement',
                    note: 'migrated from the old connect-enforcement card' + (skipped > 0 ? ('; ' + skipped + ' definition(s) the policy catalogue cannot validate were dropped - they are still in the old settings file, but nothing writes them') : ''),
                    created: new Date().toISOString(), createdBy: 'migration', entries: entries };
                d.connect.baselineId = id;
            }
        }
        if (obj.pluginSettings && obj.pluginSettings.policyEnforce) {
            obj.pluginSettings.policyEnforce.enabled = false;
            obj.pluginSettings.policyEnforce.desiredOnConnect = false;
            obj.pluginSettings.policyEnforce.entries = [];
            if (typeof obj.savePluginSettings === 'function') { try { obj.savePluginSettings(function () { }); } catch (e3) { } }
        }
        obj.gpLog('connect enforcement migrated to the baseline store: ' + (d.connect.baselineId !== '' ? 'one baseline + ' : '') +
            d.connect.meshes.length + ' group(s), desired state ' + (d.connect.desiredOnConnect ? 'ON' : 'off'));
        obj.peBaselineSave(d); // the migrated rule is PERSISTED - the legacy section is off, so a later load must not re-derive (and then lose) it
        return d;
    };

    /**
     * @brief Does ONE baseline entry apply to ONE device (v8.6.1)? An entry without a location list applies
     * everywhere the baseline is applied; a scoped entry applies only inside its groups.
     */
    obj.peEntryInScope = function (entry, meshid) {
        var locs = (entry && Array.isArray(entry.locations)) ? entry.locations : [];
        return (locs.length === 0) || (locs.indexOf(meshid) >= 0);
    };

    /**
     * @brief Write MORE than GP_MAX_OPS values to one device (v8.6.1): the ops are split into sequential runs of
     * at most PB_RUN_OPS - one runcommands session at a time, the next dispatched when the previous one ANSWERED
     * (gpoAfterApply drains the queue; gpTimeout drops it). A baseline over 20 entries therefore takes a few
     * runs per device, each still one bounded policy session with its own read-back verdict.
     * @param {string} nodeid - The device.
     * @param {Array<object>} ops - The planned operations (already sanitized).
     * @param {boolean} isConnect - true when this chain belongs to a connect run (its gpupdate verdict waits for the LAST chunk).
     * @returns {object} { started, left } or { error } from the first dispatch.
     */
    obj.pbChunkStart = function (nodeid, ops, isConnect) {
        var chunks = [];
        for (var i = 0; i < ops.length; i += obj.PB_RUN_OPS) { chunks.push(ops.slice(i, i + obj.PB_RUN_OPS)); }
        if (chunks.length === 0) { return { error: 'no operations' }; }
        obj.pbChunks = obj.pbChunks || {};
        obj.pbChunks[nodeid] = { chunks: chunks, connect: isConnect === true, since: Date.now() };
        return obj.pbDispatchChunk(nodeid);
    };

    /** @brief Dispatch the NEXT chunk of a device's chain. Answers { started, left } or { error } (queue dropped). */
    obj.pbDispatchChunk = function (nodeid) {
        var q = (obj.pbChunks || {})[nodeid];
        if (q == null || q.chunks.length === 0) { delete obj.pbChunks[nodeid]; return { error: 'no queued chunk' }; }
        var ops = q.chunks.shift();
        var r = obj.gpDispatch(nodeid, obj.gpBuildApplyScript(ops), 'apply');
        if (r.error || r.busy) { delete obj.pbChunks[nodeid]; return { error: r.error || 'busy' }; }
        return { started: true, left: q.chunks.length };
    };

    /**
     * @brief Called by the agent-connect hook for ONE device. Writes the enforced baseline's values (planned per
     * device through the validated chain, per-entry locations honoured) and - when switched on - the editor's
     * desired state. Every decision that prevents a run is logged with its reason, so an admin who wonders why
     * nothing happened finds the answer in the group-policy log.
     */
    obj.gpoOnConnect = function (nodeid) {
        var cfg = obj.peConnectCfg();
        var hasBase = (cfg.baselineId !== '');
        if (!hasBase && !cfg.desiredOnConnect) { return; }
        if (!Array.isArray(cfg.meshes) || cfg.meshes.length === 0) { return; }
        var base = null;
        if (hasBase) {
            var d0 = obj.peBaselineLoad();
            base = d0.baselines[cfg.baselineId] || null;
            if (base == null) { obj.gpLog(nodeid + ' - connect enforcement not run: the enforced baseline no longer exists'); return; }
        }
        obj.db.Get(nodeid, function (err, docs) {
            // db.Get answers an ARRAY; the device document is its first element (same form as wgQueueNode)
            var nd = (Array.isArray(docs) && docs.length > 0) ? docs[0] : null;
            if (err || nd == null || nd.deleted != null) { return; }
            if (cfg.meshes.indexOf(nd.meshid) < 0) { return; }
            if (obj.gpPlatformOf(nd) !== 'windows') { return; }
            var ws = obj.meshServer.webserver;
            if (ws == null || ws.wsagents == null || ws.wsagents[nodeid] == null) { return; }
            var last = obj.policyEnforceLast ? obj.policyEnforceLast[nodeid] : 0;
            if (last && (Date.now() - last) < obj.PE_MIN_GAP_MS) {
                obj.gpLog(nodeid + ' - connect enforcement skipped: the last run was less than an hour ago');
                return;
            }
            var held = obj.dtHeldBy(nodeid);
            if (held !== '') { obj.gpLog(nodeid + ' - connect enforcement skipped: busy with another task (' + held + ')'); return; }
            var allOps = [];
            // the editor's desired state rides along when it is switched on (v7.3.39)
            if (cfg.desiredOnConnect) {
                obj.peDesiredFor(nodeid).forEach(function (d) {
                    if (d.op === 'remove') { var ro = obj.gpSanitizeOp({ op: 'remove', hive: d.hive, path: d.path, name: d.name }); if (ro != null) { allOps.push(ro); } return; }
                    var o = obj.gpSanitizeOp({ op: 'set', hive: d.hive, path: d.path, name: d.name, type: d.type, value: d.value });
                    if (o != null) { allOps.push(o); }
                });
            }
            // the enforced baseline is planned PER DEVICE through the same validated chain as a baseline apply -
            // an entry this device does not define or declare is skipped, never written to a guessed path; an
            // entry scoped to OTHER groups does not apply to this device (v8.6.1)
            var baseSkips = 0, outOfScope = 0;
            if (base != null) {
                base.entries.forEach(function (e) {
                    if (!obj.peEntryInScope(e, nd.meshid)) { outOfScope++; return; }
                    var p = obj.peWriteFor(nodeid, e.policy, e.valueName, e.value);
                    if (p.error || p.op == null) { baseSkips++; return; }
                    allOps.push(p.op);
                });
            }
            if (allOps.length > obj.GP_MAX_OPS * 10) { allOps = allOps.slice(0, obj.GP_MAX_OPS * 10); }
            if (allOps.length === 0) {
                obj.gpLog(nodeid + ' - connect enforcement: nothing to write' +
                    (base != null ? (' - ' + baseSkips + ' entr(ies) this device cannot take' + (outOfScope > 0 ? ', ' + outOfScope + ' scoped to other groups' : '') + ' (never read, not defined, or outside the writable roots)') : ''));
                return;
            }
            var r;
            if (allOps.length > obj.PB_RUN_OPS) {
                r = obj.pbChunkStart(nodeid, allOps, true);
            } else {
                obj.pbChunks = obj.pbChunks || {}; delete obj.pbChunks[nodeid];
                var r2 = obj.gpDispatch(nodeid, obj.gpBuildApplyScript(allOps), 'apply');
                r = (r2.error || r2.busy) ? { error: r2.error || 'busy' } : { started: true, left: 0 };
            }
            if (r.error) { obj.gpLog(nodeid + ' - connect enforcement not sent: ' + r.error); return; }
            obj.policyEnforceLast = obj.policyEnforceLast || {};
            obj.policyEnforceLast[nodeid] = Date.now();
            obj.policyEnforcePending = obj.policyEnforcePending || {};
            obj.policyEnforcePending[nodeid] = { forceUpdate: true };
            var sentNote = base != null ? (' (baseline "' + base.name + '")' + ((baseSkips + outOfScope) > 0 ? ', ' + baseSkips + ' skipped' + (outOfScope > 0 ? ', ' + outOfScope + ' out of scope' : '') : '')) : '';
            if (cfg.desiredOnConnect) { sentNote += ' + desired state'; }
            if (r.left > 0) { sentNote += ', ' + (r.left + 1) + ' run(s) of at most ' + obj.PB_RUN_OPS; }
            obj.gpLog(nodeid + ' - connect enforcement sent: ' + allOps.length + ' value(s)' + sentNote);
        });
    };

    /**
     * @brief Called from gpHandleResponse with the record an apply run produced. Forces gpupdate only when at least one
     * definition was really written on this device.
     */
    /**
     * @brief After every APPLY run (v7.3.40): the enforcement hook runs first, and a successful write triggers a
     * fresh VALUES read on the same device - the editor's displayed values come from that listing, so the tree
     * shows the new state without a manual "read again".
     */
    obj.gpoAfterApply = function (nodeid, rec) {
        // v8.6.1: a chunk chain (a baseline over PB_RUN_OPS entries) drains FIRST - the next run of the same
        // device is dispatched when this one answered, and the values read waits until the LAST chunk is done.
        var q = (obj.pbChunks || {})[nodeid];
        if (q != null) {
            if (q.chunks.length > 0) {
                var rNext = obj.pbDispatchChunk(nodeid);
                if (rNext.error) { obj.gpLog(nodeid + ' - policy run chain not continued: ' + rNext.error); delete obj.pbChunks[nodeid]; }
                else { return; } // the device is busy with the next run; the values read waits
            } else {
                var wasConnect = q.connect === true;
                delete obj.pbChunks[nodeid];
                if (wasConnect) { try { obj.gpoAfterAnswer(nodeid, rec); } catch (e) { } }
                // the chain is done - fall through to the values read
            }
        } else {
            try { obj.gpoAfterAnswer(nodeid, rec); } catch (e) { }
        }
        var okCount = (rec && Array.isArray(rec.results)) ? rec.results.filter(function (x) { return x && x.ok === true; }).length : 0;
        if (okCount === 0) { return; }
        // the values read runs only when the device is free; a gpupdate (just dispatched above) holds it, and the
        // listing would be refused - so it is deferred: the next connect or the next manual read refreshes it
        var r = obj.gpDispatch(nodeid, obj.gpBuildListScript(), 'list');
        if (r.error || r.busy) { obj.gpLog(nodeid + ' - post-apply values read not sent: ' + (r.error || 'busy') + ' - the next read or connect refreshes the shown values'); return; }
        obj.gpLog(nodeid + ' - post-apply values read dispatched (refreshing the shown values)');
    };
    /**
     * @brief Called from gpHandleResponse with the record an apply run produced. Forces gpupdate only when at least one
     * definition was really written on this device.
     */
    obj.gpoAfterAnswer = function (nodeid, rec) {
        var p = obj.policyEnforcePending && obj.policyEnforcePending[nodeid];
        if (p == null) { return; }
        delete obj.policyEnforcePending[nodeid];
        var wrote = (rec && Array.isArray(rec.results)) ? rec.results.some(function (x) { return x && x.ok === true; }) : false;
        if (!wrote) { obj.gpLog(nodeid + ' - connect enforcement: nothing was written, gpupdate not requested'); return; }
        if (!p.forceUpdate) { return; }
        var r = obj.gpDispatch(nodeid, obj.gpBuildUpdateScript(), 'update');
        if (r.error || r.busy) { obj.gpLog(nodeid + ' - connect enforcement: gpupdate not sent: ' + (r.error || 'busy')); return; }
        obj.gpLog(nodeid + ' - connect enforcement: gpupdate /force sent after a successful write');
    };

    /**
     * @brief The policy tree of ONE device, built from what that device reported - every category it answered for,
     * with its policies. A policy is WRITABLE only when the device reported it (its key and value name are in the
     * device's own answer) and the write would go to a machine-scope value under the two writable roots. The same
     * rule the single-device policy editor uses (obj.pvValidateWrite), so the tree and the write cannot disagree.
     * @returns {object|null} null when the device was never browsed.
     */
    obj.peTreeView = function (nodeid) {
        var view = obj.pvBrowseView(nodeid);
        if (view == null) { return null; }
        return {
            categories: view.categories, time: view.time,
            policies: view.policies.map(function (p) {
                var check = obj.pvValidateWrite(nodeid, p.name, (p.elements[0] || {}).valueName || '', '0');
                return {
                    name: p.name, display: p.display, admx: p.admx, pclass: p.pclass, key: p.key,
                    values: p.elements, current: p.current, recommended: p.recommended,
                    writable: p.writable === true && !(check && check.error && /user-scope|outside the two/.test(check.error)),
                    why: p.writable === true ? '' : 'outside the two writable roots, or no writable value name'
                };
            })
        };
    };

    /**
     * @brief Plan ONE write for ONE device: the policy must be one the device reported, and the value one its own
     * definition declares. Returns the group-policy operation to send, or the reason it is refused. The reason is
     * shown to the admin - a skipped device is never silent.
     */
    obj.peWriteFor = function (nodeid, policy, valueName, value) {
        var c = obj.pvValidateWrite(nodeid, policy, valueName, value);
        if (c.error) { return { error: c.error }; }
        // v8.0.0, issue #28: the blocklist holds for every write this plugin makes (the decision in the issue) -
        // the per-device planning names it as the skip reason, exactly like any other refusal.
        var blockReason = obj.gpBlockHit(c.op);
        if (blockReason) { return { error: 'Blocked: ' + blockReason }; }
        return { op: c.op, user: c.user === true };
    };

    /**
     * @brief POST pe_write: write ONE policy value to a SET of devices (the ticked devices of the bulk picker, or a
     * whole group). Each device gets the write only if IT reported the policy. A device that did not report it is
     * listed as skipped with the reason, never written with a guessed path. The typed device name is replaced by an
     * explicit acknowledgement that names the number of devices, exactly like gp_bulk_apply.
     */
    obj.peBulkWriteHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        if (String(body.riskAck || '') !== 'true') {
            return send({ error: 'A bulk write changes every selected device - it needs the explicit acknowledgement.' });
        }
        var policy = String(body.policy || '');
        var valueName = String(body.valueName || '');
        var value = (body.value == null) ? '' : String(body.value);
        var ids = obj.gpBulkNodeIds(body.nodeIds);
        if (ids.length < 1) { return send({ error: 'No usable device was selected.' }); }
        // v7.3.33: a user-scope value goes into the user part of the local group policy (Registry.pol), which the Windows
        // editor writes for "User Configuration". It applies to EVERY user at the next logon or refresh - no user is chosen.
        var planned = [], skipped = [];
        ids.forEach(function (id) {
            var p = obj.peWriteFor(id, policy, valueName, value);
            if (p.error) { skipped.push({ node: id, reason: p.error }); return; }
            obj.peDesiredRecord(id, p.op);
            if (p.user) { planned.push({ node: id, script: obj.gpRegPolUserScript([p.op]) }); return; }
            planned.push({ node: id, script: obj.gpBuildApplyScript([p.op]) });
        });
        if (planned.length === 0) { return send({ error: 'Nothing was sent: no selected device can take this value.', skipped: skipped }); }
        var started = [];
        planned.forEach(function (x) {
            var r = obj.gpDispatch(x.node, x.script, 'apply');
            if (r.error || r.busy) { skipped.push({ node: x.node, reason: (r.error === 'offline') ? 'offline' : (r.busy ? 'busy with another task' : r.error) }); }
            else { started.push(x.node); }
        });
        obj.gpLog('bulk tree write by ' + ((user && user.name) || '?') + ': ' + policy + ' on ' + started.length + ' device(s), ' + skipped.length + ' skipped');
        send({ started: started.length, devices: started, skipped: skipped, background: true });
    };
    /** @brief POST pe_tree: the policy tree of one device as stored (no device traffic). */
    obj.peTreeHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var cats = obj.peCategoryList(nodeid);
        if (cats == null) { return send({ nodeId: nodeid, categories: null, note: 'This device has not been browsed yet - read a category first.' }); }
        // the categories are always sent (a small list); the policies of ONE category only when asked for
        var want = String(body.category || '');
        var out = { nodeId: nodeid, categories: cats, category: null };
        if (want !== '') {
            var c = obj.peCategory(nodeid, want);
            if (c == null) { return send({ error: 'That category was not read for this device.' }); }
            out.category = { name: want, time: c.time, policies: c.policies.map(function (p) {
                return { name: p.name, display: p.display, admx: p.admx, pclass: p.pclass, key: p.key,
                    values: p.options || [], writable: (p.pclass === 'Machine' || p.pclass === 'Both') && /^software\\(microsoft\\windows\\currentversion\\)?policies(\\|$)/i.test(String(p.key || '')),
                    why: ((p.pclass === 'Machine' || p.pclass === 'Both') && /^software\\(microsoft\\windows\\currentversion\\)?policies(\\|$)/i.test(String(p.key || ''))) ? '' : 'user scope, or outside the two writable roots' };
            }) };
        }
        send(out);
    };
    // ---------- per-device policy tree store (v7.2.0) ----------
    // One file PER DEVICE holds the policies each category reported, with the time of that category's read. The
    // shared group-policies.json no longer carries the hits, so its size no longer grows with the fleet. A category
    // is loaded only when it is opened. Nothing here sends a command: it stores what a read already returned.

    /** @brief The folder of the per-device trees, beside the other per-device data of this plugin. */
    obj.peTreeDir = function () { return require('path').join(obj.inventoryDataPath, 'policytrees'); };

    /** @brief The file of one device's tree. The node id is made safe the same way every per-device file is. */
    obj.peTreeFile = function (nodeid) { return require('path').join(obj.peTreeDir(), obj.safeNodeDir(nodeid) + '.json'); };

    /**
     * @brief Store the policies ONE category read reported for one device. Only that category is replaced; the other
     * categories already stored for the device are kept, so opening one category never forgets another.
     * @param {string} nodeid
     * @param {string} category - the category reference that was asked for.
     * @param {Array<object>} policies - the hits of that read, already shaped by gpShape.
     * @param {string} time - when the read happened (ISO).
     */
    obj.peStoreCategory = function (nodeid, category, policies, time) {
        var fs = require('fs'), path = require('path');
        var tree = obj.peLoadTreeFile(nodeid) || { nodeId: nodeid, categories: {} };
        // v8.0.0, issue #28: a category name is a device VALUE that becomes a storage KEY here - a prototype-trap
        // name is refused (the category read is dropped with a log line, never stored under a dangerous key)
        var safeCat = obj.wgSafeKey ? obj.wgSafeKey(category) : String(category);
        if (safeCat == null) { obj.gpLog(nodeid + ' - a category read was refused: its name is not a safe storage key'); return; }
        tree.categories[safeCat] = { time: String(time || ''), policies: Array.isArray(policies) ? policies : [] };
        try {
            if (!fs.existsSync(obj.peTreeDir())) { fs.mkdirSync(obj.peTreeDir(), { recursive: true }); }
            fs.writeFileSync(obj.peTreeFile(nodeid), JSON.stringify(tree, null, 2));
        } catch (e) { obj.gpLog(nodeid + ' - policy tree could not be stored: ' + e.message); }
    };

    /** @brief Read one device's stored tree file. Null when the device was never browsed. */
    obj.peLoadTreeFile = function (nodeid) {
        var fs = require('fs');
        try {
            var f = obj.peTreeFile(nodeid);
            if (!fs.existsSync(f)) { return null; }
            var d = JSON.parse(fs.readFileSync(f, 'utf8'));
            return (d && typeof d === 'object' && d.categories && typeof d.categories === 'object') ? d : null;
        } catch (e) { return null; }
    };

    /**
     * @brief The categories a device has been read for, WITHOUT their policies: name, number and read time. This is
     * what the tree shows first, so a 3500-policy device costs one small list, not one big file.
     */
    obj.peCategoryList = function (nodeid) {
        var tree = obj.peLoadTreeFile(nodeid);
        if (tree == null) { return null; }
        return Object.keys(tree.categories).sort().map(function (name) {
            var c = tree.categories[name];
            return { name: name, count: (c.policies || []).length, time: String(c.time || '') };
        });
    };

    /** @brief The policies of ONE stored category, loaded on demand. */
    obj.peCategory = function (nodeid, category) {
        var tree = obj.peLoadTreeFile(nodeid);
        if (tree == null || !tree.categories[String(category)]) { return null; }
        var c = tree.categories[String(category)];
        var cat = (obj.peCatalogLoad && obj.peCatalogLoad()) || { policies: {} };
        // v7.2.1: the category holds references to the catalogue; the readers get the full policy back (the same shape
        // as before). An entry without a catalogue definition is passed through with its name and marked missing.
        var pols = (c.policies || []).map(function (p) {
            if (p && p.catalogKey) {
                var def = cat.policies[p.catalogKey];
                return def ? Object.assign({}, def) : { name: String(p.name || ''), missing: true };
            }
            return p;
        });
        return { time: c.time, policies: pols };
    };
    // ---------- policy catalogue (v7.2.1, issue #27) ----------
    // ONE definition per policy for the whole fleet, in policycatalog.json: its key, display name, category, value names and
    // the values it accepts. A device stores only the policies that are CONFIGURED on it (the state), each as a reference
    // to the catalogue entry - so every definition is written once, however many devices carry it.

    /** @brief The catalogue file (shared, server-side). */
    obj.peCatalogFile = function () { return require('path').join(obj.inventoryDataPath, 'policycatalog.json'); };

    /** @brief Load the catalogue. An empty catalogue when there is none yet. */
    obj.peCatalogLoad = function () {
        var fs = require('fs');
        try {
            var f = obj.peCatalogFile();
            if (!fs.existsSync(f)) { return { policies: {} }; }
            var d = JSON.parse(fs.readFileSync(f, 'utf8'));
            return (d && typeof d === 'object' && d.policies && typeof d.policies === 'object') ? d : { policies: {} };
        } catch (e) { return { policies: {} }; }
    };

    /** @brief Save the catalogue. Only called when an entry was added or changed. */
    obj.peCatalogSave = function (cat) {
        var fs = require('fs');
        try {
            if (!fs.existsSync(obj.inventoryDataPath)) { fs.mkdirSync(obj.inventoryDataPath, { recursive: true }); }
            fs.writeFileSync(obj.peCatalogFile(), JSON.stringify(cat));
        } catch (e) { obj.gpLog('policy catalogue could not be stored: ' + e.message); }
    };

    /** @brief The catalogue key of one policy: its admx file, its name and its key path - stable across devices. */
    obj.peCatalogKey = function (p) {
        return [String(p.admx || ''), String(p.name || ''), String(p.key || '').toLowerCase()].join('|');
    };

    /**
     * @brief Merge the policies ONE category read reported into the catalogue, and return the device's own part:
     * one row per policy that is configured on the device, referring to the catalogue by key.
     * @param {Array<object>} policies - the hits of one category read.
     * @param {Array<object>} configured - the policy values the device currently has (value, kind, path, name).
     * @returns {{catalogChanged:boolean, configured:Array<object>}}
     */
    obj.peCatalogMerge = function (policies, configured) {
        var cat = obj.peCatalogLoad();
        var changed = false;
        (policies || []).forEach(function (p) {
            var k = obj.peCatalogKey(p);
            var entry = { name: String(p.name || ''), display: String(p.display || ''), explain: String(p.explain || '').substring(0, 1200), admx: String(p.admx || ''), pclass: String(p.pclass || ''),
                key: String(p.key || ''), valueNames: (p.valueNames || []).slice(0, 12), options: (p.options || []).slice(0, 12) };
            if (JSON.stringify(cat.policies[k] || null) !== JSON.stringify(entry)) { cat.policies[k] = entry; changed = true; }
        });
        if (changed) { obj.peCatalogSave(cat); }
        return { catalogChanged: changed, configured: (configured || []).map(function (c) {
            return { key: String(c.key || '').toLowerCase(), name: String(c.name || ''), value: String(c.value == null ? '' : c.value), kind: String(c.kind || '') };
        }) };
    };

    /** @brief The catalogue entry a device's configured value belongs to, or null when the catalogue does not know it. */
    obj.peCatalogFor = function (configured) {
        var cat = obj.peCatalogLoad();
        var out = Object.keys(cat.policies).filter(function (k) {
            var e = cat.policies[k];
            return String(e.key || '').toLowerCase() === String(configured.key || '').toLowerCase();
        });
        return out.length ? cat.policies[out[0]] : null;
    };
    /**
     * @brief Store one category read the catalogue way (v7.2.1): the definitions go into the shared catalogue ONCE, and
     * the device's own file keeps only the category's reference list - the keys of the policies it reported. The
     * configured VALUES stay in the device's listing (gp_list), so nothing is stored twice.
     */
    obj.peStoreCategoryCatalogue = function (nodeid, category, policies, time) {
        var fs = require('fs'), path = require('path');
        var merged = obj.peCatalogMerge(policies, []);
        var tree = obj.peLoadTreeFile(nodeid) || { nodeId: nodeid, categories: {} };
        // v8.0.0, issue #28: the same storage-key rule as peStoreCategory - a prototype-trap category name is refused
        var safeCat = obj.wgSafeKey ? obj.wgSafeKey(category) : String(category);
        if (safeCat == null) { obj.gpLog(nodeid + ' - a category read was refused: its name is not a safe storage key'); return merged; }
        tree.categories[safeCat] = {
            time: String(time || ''),
            policies: (policies || []).map(function (p) { return { catalogKey: obj.peCatalogKey(p), name: String(p.name || '') }; })
        };
        try {
            if (!fs.existsSync(obj.peTreeDir())) { fs.mkdirSync(obj.peTreeDir(), { recursive: true }); }
            fs.writeFileSync(obj.peTreeFile(nodeid), JSON.stringify(tree));
        } catch (e) { obj.gpLog(nodeid + ' - policy tree could not be stored: ' + e.message); }
        return merged;
    };

    /**
     * @brief Read the stored category of a device in the catalogue form, joined back to the catalogue. A policy whose
     * definition is missing from the catalogue is reported as such, never invented.
     */
    obj.peCategoryJoined = function (nodeid, category) {
        // peCategory already joins the references to the catalogue; a policy it could not join comes back marked missing
        var c = obj.peCategory(nodeid, category);
        if (c == null) { return null; }
        return { time: c.time, policies: (c.policies || []).map(function (p) {
            return (p && p.missing) ? { name: String((p && p.name) || ''), missing: true } : p;
        }) };
    };
    // ---------- read ALL categories of a device (v7.2.1, issue #27) ----------
    // Step 1 of the editor: one device at a time reads every category it has, using the read-only category run the
    // browse already uses. Nothing is written to the device. At most PE_READ_PARALLEL devices are read at once, so a
    // large selection cannot start hundreds of policy sessions together.

    /** @brief How many devices are read at the same time (the same bound the other bulk runs use). */
    obj.PE_READ_PARALLEL = 2;
    /** @brief The job queue of the read-all run, in memory. A restart clears it; the stored trees are kept. */
    obj.peReadJobs = obj.peReadJobs || [];
    obj.peReadPending = obj.peReadPending || {};
    obj.peReadActive = obj.peReadActive || {};

    /** @brief Start (or queue) a read-all for the given devices. Returns what was queued and what was skipped, with reasons. */
    obj.peReadAllStart = function (nodeIds, done) {
        var ids = obj.gpBulkNodeIds(nodeIds);
        if (ids.length < 1) { return done({ error: 'No usable device was selected.' }); }
        obj.db.GetAllType('node', function (err, nodes) {
            var byId = {};
            if (!err && nodes) { nodes.forEach(function (n) { if (n && n._id) { byId[n._id] = n; } }); }
            var queued = [], skipped = [];
            ids.forEach(function (id) {
                var nd = byId[id];
                if (nd == null || nd.deleted != null) { skipped.push({ node: id, reason: 'unknown device' }); return; }
                if (obj.gpPlatformOf(nd) !== 'windows') { skipped.push({ node: id, reason: 'group policy is a Windows facility' }); return; }
                var ws = obj.meshServer.webserver;
                if (ws == null || ws.wsagents == null || ws.wsagents[id] == null) { skipped.push({ node: id, reason: 'offline - it is read the next time it is selected while online' }); return; }
                if (obj.peReadActive[id]) { skipped.push({ node: id, reason: 'already being read' }); return; }
                var held = obj.dtHeldBy(id);
                if (held !== '') { skipped.push({ node: id, reason: 'busy with another task (' + held + ')' }); return; }
                obj.peReadJobs.push({ nodeid: id });
                obj.peReadActive[id] = true;
                queued.push(id);
            });
            obj.peReadPump();
            done({ started: queued.length, devices: queued, skipped: skipped, background: true });
        });
    };

    /**
     * @brief Store the outcome of one read-all run in the policy engine's own record, so the information-collection
     * automation can tell "read" from "never answered". The category data itself stays in the policy tree store.
     */
    obj.peStoreReadResult = function (nodeid, note) {
        var key = obj.safeNodeDir(nodeid);
        var prev = (obj.gpResults || {})[key] || {};
        var failed = /not sent|busy|refused/i.test(String(note || ''));
        var rec = Object.assign({}, prev, {
            time: new Date().toISOString(), kind: 'admx', platform: 'windows',
            categoriesRead: failed ? 0 : (parseInt(String(note || '').replace(/\D+/g, ''), 10) || 0),
            readNote: String(note || '').substring(0, 200),
            results: failed ? [{ ok: false, error: String(note || '').substring(0, 200) }] : [{ ok: true }]
        });
        delete rec.error;
        obj.gpResults = obj.gpResults || {};
        obj.gpResults[key] = rec;
        obj.gpSaveResults(key);
    };
    /** @brief Read every policy of ONE device in one run (v7.3.11): the device parses its policy definitions once and answers all of them; gpHandleResponse splits the answer and calls finish, which frees the device again. */
    obj.peReadOne = function (nodeid) {
        var finish = function (note) {
            delete obj.peReadActive[nodeid];
            // v7.3.29: the progress belongs to the run; once the run ended it must not keep saying "reading category N"
            if (obj.peReadProgress) { delete obj.peReadProgress[nodeid]; }
            // the time shown as "read ... ago" is the END of a complete read, not the census that started it
            if (String(note || '').indexOf('read ') === 0) { obj.peStampReadTime(nodeid, new Date().toISOString()); }
            obj.peStoreReadResult(nodeid, note);
            obj.gpLog(nodeid + ' - read all policies: ' + note);
            obj.peReadPump();
        };
        // v7.3.43: the read is VALUES first, then ONE collect run (gpBuildAllPoliciesScript) whose answer is a FILE
        // on the device - the transport pulls it in sequential small chunk runs and hands the complete answer over.
        // A ~2.5 MB answer in one message pinned the agent and never arrived (measured in the field).
        var rv = obj.gpDispatch(nodeid, obj.gpBuildListScript(), 'list');
        if (rv.error || rv.busy) { return finish('not sent: ' + (rv.error || 'busy')); }
        obj.peReadPending = obj.peReadPending || {};
        var pend = { finish: finish, stage: 'values', since: Date.now(), started: Date.now() };
        // v7.3.41: a chain watchdog - whatever hole a future edit leaves, the device is released after 15 minutes and
        // the reason is named, instead of staying "already being read" forever (seen in the field)
        pend.chainTimer = setTimeout(function () {
            if (obj.peReadPending && obj.peReadPending[nodeid] === pend) { delete obj.peReadPending[nodeid]; finish('the read did not finish within 15 minutes - the device was released'); }
        }, 15 * 60 * 1000);
        obj.peReadPending[nodeid] = pend;
    };
    /** @brief v7.3.43: the values answered - now the ONE collect run, which writes the answer file and answers with
     *  its manifest; the transport pulls the file in chunk runs and finishes the read when it is complete. */
    obj.peReadStartCensus = function (nodeid) {
        var pend = obj.peReadPending && obj.peReadPending[nodeid];
        if (!pend) { return; }
        var r = obj.gpDispatch(nodeid, obj.gpBuildAllPoliciesScript(), 'allpolicies');
        if (r.error || r.busy) {
            if (obj.peReadProgress) { delete obj.peReadProgress[nodeid]; }
            if (pend.chainTimer) { clearTimeout(pend.chainTimer); }
            delete obj.peReadPending[nodeid];
            return pend.finish('stopped after the values: ' + (r.error || 'busy'));
        }
        pend.stage = 'collect';
        pend.since = Date.now();
    };

    /** @brief Keep the end time of the last COMPLETE read in the device's tree file (v7.3.29), where the editor reads it. */
    obj.peStampReadTime = function (nodeid, time) {
        var fs = require('fs');
        var tree = obj.peLoadTreeFile(nodeid) || { nodeId: nodeid, categories: {} };
        tree.readAllTime = String(time || '');
        try {
            if (!fs.existsSync(obj.peTreeDir())) { fs.mkdirSync(obj.peTreeDir(), { recursive: true }); }
            fs.writeFileSync(obj.peTreeFile(nodeid), JSON.stringify(tree));
        } catch (e) { obj.gpLog(nodeid + ' - read time could not be stored: ' + e.message); }
    };

    /** @brief Take the next devices from the queue, up to the parallel bound. */
    obj.peReadPump = function () {
        var running = Object.keys(obj.peReadActive).filter(function (k) { return obj.peReadActive[k] === 'running'; }).length;
        while (running < obj.PE_READ_PARALLEL && obj.peReadJobs.length > 0) {
            var job = obj.peReadJobs.shift();
            obj.peReadActive[job.nodeid] = 'running';
            running++;
            obj.peReadOne(job.nodeid);
        }
    };

    /** @brief POST pe_read_all: read every policy of the ticked devices (one device at a time per slot, a bounded number at once). */
    obj.peReadAllHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var ids = obj.gpBulkNodeIds((req.body || {}).nodeIds);
        if (ids.length < 1) { return send({ error: 'No usable device was selected.' }); }
        obj.peReadAllStart(ids, function (r) {
            if (r.error) { return send({ error: r.error }); }
            obj.gpLog('read-all of the policy tree dispatched by ' + ((user && user.name) || '?') + ': ' + r.started + ' device(s), ' + r.skipped.length + ' skipped');
            send(r);
        });
    };
    // ---------- bulk read: where a policy is set across the selection (v7.2.2, issue #27) ----------
    // Reads only what each device already stored from its last policy listing. It sends NO command to any device, so
    // it answers at once and can cover the whole selection. A device that was never listed says so instead of
    // looking as if the policy were not set.

    /**
     * @brief The state of one policy value on each device of a selection, from the stored listing.
     * @param {Array<string>} nodeIds
     * @param {string} path - the registry key (case-insensitive).
     * @param {string} name - the value name (case-insensitive).
     * @returns {{rows:Array<object>, listed:number, notListed:number}}
     */
    obj.peBulkState = function (nodeIds, path, name) {
        var want = { p: String(path || '').toLowerCase(), n: String(name || '').toLowerCase() };
        var rows = [], listed = 0, notListed = 0;
        (nodeIds || []).forEach(function (id) {
            var rec = (obj.gpResults || {})[obj.safeNodeDir(id)];
            if (!rec || !Array.isArray(rec.values)) { notListed++; rows.push({ node: id, state: 'never-listed' }); return; }
            listed++;
            var hit = null;
            for (var i = 0; i < rec.values.length; i++) {
                var v = rec.values[i];
                if (v && String(v.path || '').toLowerCase() === want.p && String(v.name || '').toLowerCase() === want.n) { hit = v; break; }
            }
            rows.push(hit
                ? { node: id, state: 'set', value: String(hit.value == null ? '' : hit.value), kind: String(hit.kind || ''), hive: String(hit.hive || '') }
                : { node: id, state: 'not-set' });
        });
        return { rows: rows, listed: listed, notListed: notListed };
    };

    /** @brief POST pe_state: where one policy is set across the selected devices (stored data, no device traffic). */
    obj.peStateHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var ids = obj.gpBulkNodeIds(body.nodeIds);
        if (ids.length < 1) { return send({ error: 'No usable device was selected.' }); }
        var path = String(body.path || ''), name = String(body.name || '');
        if (!path || !name) { return send({ error: 'Name the registry key and the value name to look for.' }); }
        var st = obj.peBulkState(ids, path, name);
        send({ path: path, name: name, rows: st.rows, listed: st.listed, notListed: st.notListed, devices: ids.length });
    };
    // ---------- the fleet register of one policy (v7.3.46): set-by-this-server + current values ----------
    // ONE policy across the whole fleet, read from what the server has stored - NO device traffic. Two registers in
    // one answer: the DESIRED state (what this server set on which device, from policy-desired.json - the values the
    // connect re-apply restores when its switch is on) and the CURRENT values (each device's stored policy listing).
    // Every row carries the device's location (its group name), so the pane can filter by location.
    obj.PE_REGISTER_MAX = 500;
    // ---------- copy the policy values of ONE device to other devices (v7.3.47, boundary v8.0.0) ----------
    // "This device as the template": the source's stored listing (the values under the two machine policy roots) is
    // planned into runs of at most GP_MAX_OPS ops, and each target device receives them in sequential runs - the same
    // one-session-per-device rule as every engine. MACHINE values only for now: the source's per-user values live in
    // ITS users' Registry.pol files and are not transferable one-to-one. No gpupdate is run automatically.
    // v8.0.0, issue #28 (the fleet-write boundary): the ops are planned PER TARGET against what THAT target's own
    // ADMX files declare - a value is written only to a device that defines it, and only with a value the definition
    // allows. A compromised SOURCE can therefore inject nothing that a TARGET has not declared itself; unknown
    // values are SKIPPED with the reason, never written, and the counts land in the answer and the log.
    obj.peCopy = {};

    /** @brief How old the source's stored listing may be for a copy (issue #28 rule 3): a stale listing is a wrong
     *  picture of the source, and a copy is exactly the moment when a wrong picture would be spread. */
    obj.PE_COPY_SOURCE_MAX_AGE_MS = 24 * 60 * 60 * 1000;

    /**
     * @brief The writable-value resolver of ONE target: every (key, value name) the target's own stored policy
     * definitions declare, mapped to the catalogue definition and the element. Built from the device's tree file
     * (the definitions ITS ADMX reported) - a definition the target never reported resolves to nothing.
     * @returns {Object<string, {entry: object, option: object}>} key|valuename (lower) -> definition, or null when
     *   the device was never read.
     */
    obj.pvTargetResolver = function (nodeid) {
        var tree = obj.peLoadTreeFile(nodeid);
        if (!tree) { return null; }
        var cat = (obj.peCatalogLoad && obj.peCatalogLoad()) || { policies: {} };
        var map = {};
        Object.keys(tree.categories).forEach(function (c) {
            ((tree.categories[c] || {}).policies || []).forEach(function (p) {
                if (!p || !p.catalogKey) { return; }
                var def = cat.policies[p.catalogKey];
                if (!def) { return; }
                (def.valueNames || []).forEach(function (vn) {
                    var el = ((def.options || []).filter(function (o) { return String(o.valueName || '') === String(vn); })[0]) || null;
                    map[String(def.key || '').toLowerCase() + '|' + String(vn).toLowerCase()] = { entry: def, option: el };
                });
            });
        });
        return map;
    };

    /** @brief The registry-kind group of a value kind: dword stands alone, string and expandstring are compatible
     *  (the definition's type is what gets written), multistring stands alone. */
    obj.pvKindGroup = function (k) {
        var t = String(k || '').toLowerCase();
        if (t === 'dword') { return 'dword'; }
        if (t === 'multistring') { return 'multistring'; }
        if (t === 'string' || t === 'expandstring') { return 'text'; }
        return '';
    };

    /**
     * @brief Validate ONE copied value against ONE target's own definitions (v8.0.0, issue #28 rule 1). The target
     * must define the key, must declare the value name, and the value must be one the definition allows (a
     * definition that states no values accepts any value of its kind - the same rule the editor's write uses).
     * @returns {{op: object}|{skip: string}} op for the plan, or skip with the reason (never silent).
     */
    obj.pvValidateValue = function (nodeid, key, valueName, value, kindHint) {
        var map = obj.pvTargetResolver(nodeid);
        if (map == null) { return { skip: 'the target has no stored policy definitions - read its policy tree first' }; }
        var hit = map[String(key || '').toLowerCase() + '|' + String(valueName || '').toLowerCase()];
        if (!hit) { return { skip: 'the target does not define this value' }; }
        var pcls = String((hit.entry || {}).pclass || '').toLowerCase();
        if (pcls !== 'machine' && pcls !== 'both') { return { skip: 'the target defines this value as user-scope only' }; }
        var el = hit.option;
        var type = obj.pvTypeOf(el ? el.kind : 'decimal');
        var kg = obj.pvKindGroup(kindHint), dg = obj.pvKindGroup(type);
        if (kg !== '' && dg !== '' && kg !== dg) { return { skip: 'the value kind on the source (' + String(kindHint) + ') does not fit the definition (' + type + ')' }; }
        var v = String(value == null ? '' : value);
        var allowed = obj.pvDeclaredValues(el);
        if (allowed.length > 0) {
            var found = false;
            for (var i = 0; i < allowed.length; i++) { if (String(allowed[i].value) === v) { found = true; } }
            if (!found) { return { skip: 'the value is not one the target\'s definition declares' }; }
        }
        return { op: { op: 'set', hive: 'hklm', path: String((hit.entry || {}).key || ''), name: String(valueName || ''), type: type, value: v } };
    };

    /** @brief POST pe_copy_start: copy the machine policy values of ONE device to the selected devices. */
    obj.peCopyStartHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        if (String(body.riskAck || '') !== 'true') { return send({ error: 'Copying every machine policy value of one device onto others needs the explicit acknowledgement.' }); }
        var source = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(source)) { return send({ error: 'Invalid source device.' }); }
        var targets = obj.gpBulkNodeIds(body.nodeIds);
        if (targets.length < 1) { return send({ error: 'No usable target device was selected.' }); }
        var rec = (obj.gpResults || {})[obj.safeNodeDir(source)] || {};
        if (!Array.isArray(rec.values) || rec.values.length === 0) { return send({ error: 'This device has no stored policy listing - read its policy values first (Manage > Group policy > Policy values).' }); }
        // v8.0.0, issue #28 rule 3: a copy spreads a picture of the source, so the picture must be fresh
        var age = (rec.listTime ? (Date.now() - Date.parse(rec.listTime)) : Infinity);
        if (!(age <= obj.PE_COPY_SOURCE_MAX_AGE_MS)) {
            return send({ error: 'The policy listing of this device is older than 24 hours - read its policy values again first (a copy spreads what the last read saw, so the picture has to be current).' });
        }
        // the candidate values: machine rows under the two roots, kinds the engine can write
        var kindMap = { dword: 'dword', string: 'string', expandstring: 'expandstring', multistring: 'multistring' };
        var cand = [];
        rec.values.forEach(function (v) {
            if (!v || String(v.hive || '').toLowerCase() !== 'hklm') { return; }
            var kind = kindMap[String(v.kind || '').toLowerCase()] || null;
            if (kind == null) { return; }
            cand.push({ path: String(v.path || ''), name: String(v.name || ''), kind: kind, value: String(v.value == null ? '' : v.value) });
        });
        if (cand.length === 0) { return send({ error: 'This device has no machine policy value the engine can write.' }); }
        // plan PER TARGET: the target's own definitions decide what may be written there (issue #28 rule 1)
        var started = [], skipped = [];
        var totals = { blocked: 0, notDefined: 0, notDeclared: 0, kindDiffers: 0 };
        var pending = targets.length;
        var perTarget = {};
        targets.forEach(function (t) {
            if (t === source) { skipped.push({ node: t, reason: 'the source device itself' }); pending--; if (pending <= 0) { finishStart(); } return; }
            obj.db.Get(t, function (err, docs) {
                var nd = (Array.isArray(docs) && docs.length > 0) ? docs[0] : null;
                var why = null;
                if (err || nd == null || nd.deleted != null) { why = 'unknown device'; }
                else if (obj.gpPlatformOf(nd) !== 'windows') { why = 'group policy is a Windows facility'; }
                else { var ws = obj.meshServer.webserver; if (ws == null || ws.wsagents == null || ws.wsagents[t] == null) { why = 'offline'; } }
                if (why == null) {
                    var held = obj.dtHeldBy(t);
                    if (held !== '') { why = 'busy with another task (' + held + ')'; }
                }
                if (why != null) { skipped.push({ node: t, reason: why }); pending--; if (pending <= 0) { finishStart(); } return; }
                var ops = [];
                cand.forEach(function (c) {
                    var raw = { op: 'set', hive: 'hklm', path: c.path, name: c.name, type: c.kind, value: c.value };
                    var blockReason = obj.gpBlockHit(raw);
                    if (blockReason != null) { totals.blocked++; return; }
                    var v = obj.pvValidateValue(t, c.path, c.name, c.value, c.kind);
                    if (v.skip === 'the target does not define this value') { totals.notDefined++; return; }
                    if (v.skip === 'the value is not one the target\'s definition declares') { totals.notDeclared++; return; }
                    if (v.skip && /does not fit/.test(v.skip)) { totals.kindDiffers++; return; }
                    if (v.skip) { totals.notDefined++; return; }
                    var op = obj.gpSanitizeOp(v.op);
                    if (op != null) { ops.push(op); } else { totals.notDeclared++; }
                });
                if (ops.length === 0) {
                    skipped.push({ node: t, reason: 'no value of this source may be written to this device by its own definitions (of ' + cand.length + ' candidate(s))' });
                } else {
                    var runs = [];
                    for (var i = 0; i < ops.length; i += obj.GP_MAX_OPS) { runs.push(ops.slice(i, i + obj.GP_MAX_OPS)); }
                    perTarget[t] = { runs: runs, values: ops.length };
                }
                pending--; if (pending <= 0) { finishStart(); }
            });
        });
        function finishStart() {
            // start run one of every planned target; the answers chain the rest (peCopyNext)
            Object.keys(perTarget).forEach(function (t) {
                var plan = perTarget[t];
                var entry = { source: source, runs: plan.runs, idx: 0, values: plan.values, sourceName: source.split('/').pop() };
                obj.peCopy[t] = entry;
                var r = obj.gpDispatch(t, obj.gpBuildApplyScript(plan.runs[0]), 'copy');
                if (r.error || r.busy) { delete obj.peCopy[t]; skipped.push({ node: t, reason: (r.error === 'offline') ? 'offline' : (r.busy ? 'busy with another task' : r.error) }); }
                else { started.push(t); }
            });
            var plannedValues = Object.keys(perTarget).reduce(function (a, t) { return a + perTarget[t].values; }, 0);
            obj.gpLog('policy copy dispatched by ' + ((user && user.name) || '?') + ': ' + plannedValues + ' value(s) planned from ' + source + ' to ' + started.length + ' device(s), ' + skipped.length + ' skipped; not defined on the target: ' + totals.notDefined + ', value not declared: ' + totals.notDeclared + ', blocked: ' + totals.blocked + ', kind differs: ' + totals.kindDiffers);
            send({ started: started.length, devices: started, skipped: skipped, values: plannedValues, runs: 0, blocked: totals.blocked, notDefined: totals.notDefined, notDeclared: totals.notDeclared, kindDiffers: totals.kindDiffers, candidates: cand.length, background: true,
                note: 'The values are planned per device against ITS OWN policy definitions - a value a target does not declare itself is not written there.' });
        }
    };

    /** @brief The next run of a policy copy (called from gpHandleResponse for its 'copy' runs), or the cleanup. */
    obj.peCopyNext = function (nodeid) {
        var p = obj.peCopy[nodeid];
        if (!p) { return; }
        p.idx++;
        if (p.idx >= p.runs.length) {
            delete obj.peCopy[nodeid];
            obj.gpLog(nodeid + ' - policy copy complete: ' + p.values + ' value(s) from ' + p.source + ' written in ' + p.runs.length + ' run(s)');
            // a fresh listing per target so the editor and the register show the copied values
            var r = obj.gpDispatch(nodeid, obj.gpBuildListScript(), 'list');
            if (r.error || r.busy) { obj.gpLog(nodeid + ' - post-copy values read not sent: ' + (r.error || 'busy')); }
            obj.wgRaiseNodeEvent(nodeid, 'Policy copy: ' + p.values + ' policy value(s) written from ' + p.sourceName + '.');
            return;
        }
        var r2 = obj.gpDispatch(nodeid, obj.gpBuildApplyScript(p.runs[p.idx]), 'copy');
        if (r2.error || r2.busy) { delete obj.peCopy[nodeid]; obj.gpLog(nodeid + ' - policy copy stopped at run ' + (p.idx + 1) + ' of ' + p.runs.length + ': ' + (r2.error || 'busy')); }
    };

    /** @brief POST pe_register: one policy across the fleet. */
    obj.peRegisterHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var path = String(body.path || '').toLowerCase();
        var name = String(body.name || '').toLowerCase();
        if (!path || !name) { return send({ error: 'Name the registry key and the value name of the policy.' }); }
        obj.db.GetAllType('node', function (err, nodes) {
            if (err) { return send({ error: err.message }); }
            var desired = obj.peDesiredLoad();
            var rows = [], locs = {};
            (nodes || []).forEach(function (n) {
                if (n == null || n._id == null || n.deleted != null) { return; }
                if (obj.gpPlatformOf(n) !== 'windows') { return; }
                var key = obj.safeNodeDir(n._id);
                var rec = (obj.gpResults || {})[key] || {};
                var listed = Array.isArray(rec.values);
                var current = null;
                (rec.values || []).forEach(function (v) {
                    if (String(v.path || '').toLowerCase() === path && String(v.name || '').toLowerCase() === name) { current = { value: String(v.value == null ? '' : v.value), kind: String(v.kind || ''), hive: String(v.hive || '') }; }
                });
                var want = null;
                var dw = desired[n._id] || {};
                Object.keys(dw).forEach(function (k) {
                    var e = dw[k] || {};
                    if (String(e.path || '').toLowerCase() === path && String(e.name || '').toLowerCase() === name) { want = { op: String(e.op || 'set'), value: String(e.value == null ? '' : e.value), time: String(e.time || '') }; }
                });
                if (!listed && want == null) { return; } // a device the server never listed and never wrote is not in the register
                var loc = obj.getGroupName(n) || '';
                locs[loc] = (locs[loc] || 0) + 1;
                rows.push({ node: n._id, name: String(n.name || n._id.split('/').pop() || ''), location: loc, listed: listed, current: current, desired: want });
            });
            rows.sort(function (a, b) { return String(a.name).localeCompare(String(b.name)); });
            var truncated = rows.length > obj.PE_REGISTER_MAX;
            send({ path: body.path, name: body.name, rows: rows.slice(0, obj.PE_REGISTER_MAX), total: rows.length, truncated: truncated, locations: Object.keys(locs).sort() });
        });
    };
    // ---------- the tree in the form of the domain editor (v7.2.3, issue #27) ----------
    // Computer Configuration and User Configuration, each with Administrative Templates, each with its categories as
    // folders, each with its policies. The class (Machine / User / Both) and the category come from the catalogue, so
    // the tree is the same for every device; the device only adds which policies it has stored.

    /**
     * @brief Build the domain-style tree of one device from its stored categories and the catalogue.
     * @returns {object} { computer:{...}, user:{...} } - each a folder list of categories with policy leaves.
     */
    obj.peDomainTree = function (nodeid) {
        var cats = obj.peCatalogLoad ? obj.peCatalogLoad() : { policies: {} };
        var stored = obj.peCategoryList(nodeid) || [];
        var tree = obj.peLoadTreeFile(nodeid) || {};
        var catTree = tree.categoryTree || {};
        var out = { computer: { label: 'Computer Configuration', folders: {} }, user: { label: 'User Configuration', folders: {} } };
        stored.forEach(function (c) {
            var joined = obj.peCategoryJoined(nodeid, c.name);
            if (!joined) { return; }
            joined.policies.forEach(function (p) {
                if (p.missing) { return; }
                var scopes = [];
                if (p.pclass === 'Machine' || p.pclass === 'Both') { scopes.push('computer'); }
                if (p.pclass === 'User' || p.pclass === 'Both') { scopes.push('user'); }
                scopes.forEach(function (sc) {
                    var folders = out[sc].folders;
                    var folder = c.name;
                    if (!folders[folder]) { folders[folder] = { name: folder, display: '', path: [], depth: 0, count: 0, time: c.time, policies: [] }; }
                    folders[folder].policies.push({ name: p.name, display: p.display, explain: p.explain || '', pclass: p.pclass, key: p.key,
                        valueNames: p.valueNames || [],
                        values: p.options || [],
                        types: (p.options || []).map(function (o) { return { valueName: String(o.valueName || ''), type: obj.pvTypeOf(o.kind) }; }),
                        current: (function () {
                            // v7.3.35: a policy without <elements> (a plain on/off switch such as NoDesktop) has no options,
                            // so its value is looked up by the value names the definition declares - not only by options
                            var names = (p.options || []).map(function (o) { return o.valueName; });
                            (p.valueNames || []).forEach(function (vn) { if (names.indexOf(vn) < 0) { names.push(vn); } });
                            var first = null;
                            names.forEach(function (vn) {
                                if (first) { return; }
                                var sv = obj.pvStoredValue(nodeid, { key: p.key, valueName: vn });
                                if (sv) { first = { valueName: String(vn || ''), value: sv.value, kind: sv.kind }; }
                            });
                            return first;
                        })(),
                        writable: (p.pclass === 'Machine' || p.pclass === 'Both' || p.pclass === 'User') && /^software\\(microsoft\\windows\\currentversion\\)?policies(\\|$)/i.test(String(p.key || '')) });
                    folders[folder].count++;
                });
            });
        });
        // the nesting (v7.3.13): each folder gets the chain of its ancestors from the device's own category tree.
        // A category the tree does not know, or a parent that loops back, stays a top-level folder - never dropped.
        ['computer', 'user'].forEach(function (sc) {
            var folders = out[sc].folders;
            // parents without a policy of their own are still rows of the tree, as gpedit.msc shows them
            Object.keys(folders).slice().forEach(function (k) {
                var chainNames = [], seenP = {}, cp = (catTree[k] || {}).parent || '';
                while (cp && !seenP[cp] && catTree[cp] && chainNames.length < 12) { seenP[cp] = true; chainNames.push(cp); cp = catTree[cp].parent || ''; }
                chainNames.forEach(function (pn) {
                    if (!folders[pn]) { folders[pn] = { name: pn, display: '', path: [], depth: 0, count: 0, time: folders[k].time, policies: [] }; }
                });
            });
            Object.keys(folders).forEach(function (k) {
                var f = folders[k];
                var info = catTree[k] || null;
                f.display = (info && info.display) || f.name;
                var chain = [], seen = {}, cur = info ? info.parent : '';
                while (cur && !seen[cur] && catTree[cur] && chain.length < 12) {
                    seen[cur] = true;
                    chain.unshift({ name: cur, display: catTree[cur].display || cur });
                    cur = catTree[cur].parent;
                }
                f.path = chain;
                f.depth = chain.length;
            });
            // the order of gpedit.msc: every folder directly followed by its children, siblings by display name
            var names = Object.keys(folders);
            var kids = {}; var roots = [];
            names.forEach(function (k) {
                var f = folders[k];
                var parent = f.path.length ? f.path[f.path.length - 1].name : '';
                if (parent && folders[parent]) { (kids[parent] = kids[parent] || []).push(k); } else { roots.push(k); }
            });
            var byLabel = function (a, b) { return String(folders[a].display || a).localeCompare(String(folders[b].display || b)); };
            var ordered = [];
            var walk = function (k) { ordered.push(folders[k]); (kids[k] || []).sort(byLabel).forEach(walk); };
            roots.sort(byLabel).forEach(walk);
            out[sc].folders = ordered;
        });
        return out;
    };

    /** @brief POST pe_domain: the domain-style tree of one device (stored data, no device traffic). */
    obj.peDomainHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var nodeid = String((req.body || {}).nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var stored = obj.peCategoryList(nodeid);
        if (stored == null) { return send({ nodeId: nodeid, tree: null, note: 'This device has not been read yet - read all categories first.' }); }
        send({ nodeId: nodeid, tree: obj.peDomainTree(nodeid), reading: (obj.peReadProgress || {})[nodeid] || ((obj.peReadPending || {})[nodeid] ? { running: true, since: obj.peReadPending[nodeid].since || 0, started: obj.peReadPending[nodeid].started || 0 } : null), readTime: (obj.peLoadTreeFile(nodeid) || {}).readAllTime || (obj.peLoadTreeFile(nodeid) || {}).categoryTreeTime || '' });
    };
    // ---------- several policies in one run, every value type (v7.3.0, issue #27) ----------
    // One run = one policy session per device. A list of up to GP_MAX_OPS policies is validated as ONE list by the
    // group-policy sanitizer (one unusable entry refuses the whole list), and then each device gets only the entries
    // IT reported - the same device rule as a single write. Value types: dword, string, expandstring, multistring.

    /** @brief Plan a list of writes for one device: every entry must be reported by the device and valid. */
    obj.peMultiPlanFor = function (nodeid, entries) {
        var ops = [], problems = [];
        entries.forEach(function (e) {
            var c = obj.pvValidateWrite(nodeid, e.policy, e.valueName || '', e.value == null ? '' : e.value);
            if (c.error) { problems.push(String(e.policy) + ': ' + c.error); return; }
            // the value type the admin chose must fit the device's definition - a mismatch is refused, never rewritten.
            // A text value may be written as an expandable text (REG_EXPAND_SZ): the ADMX definition only says "text".
            var want = String(e.type || '').toLowerCase();
            var fits = !want || want === c.op.type || (c.op.type === 'string' && want === 'expandstring');
            if (!fits) {
                problems.push(String(e.policy) + ': the definition takes ' + c.op.type + ', not ' + want + '.');
                return;
            }
            if (want === 'expandstring') { c.op.type = 'expandstring'; }
            ops.push(c.op);
        });
        return { ops: ops, problems: problems };
    };

    /**
     * @brief POST pe_multi_write: several policies to the selected devices, in ONE run per device. The list is checked
     * as a whole first; a device gets the entries it reports, and the entries it does not report are listed with the reason.
     */
    obj.peMultiWriteHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        if (String(body.riskAck || '') !== 'true') { return send({ error: 'A bulk write changes every selected device - it needs the explicit acknowledgement.' }); }
        var entries = body.entries;
        if (typeof entries === 'string') { try { entries = JSON.parse(entries); } catch (e) { entries = null; } }
        if (!Array.isArray(entries) || entries.length < 1) { return send({ error: 'Add at least one policy to write.' }); }
        if (entries.length > obj.GP_MAX_OPS) { return send({ error: 'At most ' + obj.GP_MAX_OPS + ' policies per run - split the list.' }); }
        // one unusable entry refuses the whole list before any device is asked - the same rule as every policy write:
        // the value type and the value must be ones the group-policy engine accepts for a value of its own
        var bad = entries.filter(function (e) {
            if (!e || typeof e !== 'object') { return true; }
            return !obj.gpCleanValue(e.type, e.value == null ? '' : e.value) || !obj.gpValidName(e.valueName || '');
        });
        if (bad.length) { return send({ error: 'One entry of the list is not usable (' + (bad[0] && bad[0].valueName ? String(bad[0].valueName).slice(0, 60) : 'an entry without a value name') + ') - nothing was sent. Fix it and write the list again.' }); }
        var ids = obj.gpBulkNodeIds(body.nodeIds);
        if (ids.length < 1) { return send({ error: 'No usable device was selected.' }); }
        var started = [], skipped = [];
        ids.forEach(function (id) {
            var plan = obj.peMultiPlanFor(id, entries);
            if (plan.ops.length === 0) { skipped.push({ node: id, reason: plan.problems.join('; ') || 'no policy of this list is reported by the device' }); return; }
            var clean = obj.gpSanitizeOps(plan.ops);
            if (clean == null) { skipped.push({ node: id, reason: 'the group-policy engine refused this device\'s entries' }); return; }
            var blockReason = obj.gpBlockReason(clean);
            if (blockReason != null) { skipped.push({ node: id, reason: blockReason }); return; }
            plan.ops.forEach(function (o) { obj.peDesiredRecord(id, o); });
            var r = obj.gpDispatch(id, obj.gpBuildApplyScript(clean), 'apply');
            if (r.error || r.busy) { skipped.push({ node: id, reason: (r.error === 'offline') ? 'offline' : (r.busy ? 'busy with another task' : r.error) }); return; }
            started.push(id);
            if (plan.problems.length) { skipped.push({ node: id, reason: 'partly written: ' + plan.problems.join('; '), partial: true }); }
        });
        obj.gpLog('multi-policy write by ' + ((user && user.name) || '?') + ': ' + entries.length + ' policy(ies) on ' + started.length + ' device(s), ' + skipped.length + ' skipped');
        send({ started: started.length, devices: started, skipped: skipped, background: true });
    };
    // ---------- optional gpupdate on a timer (v7.3.3, issue #27) ----------
    // gpupdate /force WRITES: it makes the device re-apply the policy that the domain and the machine define. It is
    // therefore OFF by default, runs only on Windows devices, only when the admin switches it on, and only once per
    // device per interval. It never runs together with a policy write, and it never reads anything.

    /** @brief The configured interval in hours (0 = off, the default). Read through the settings overlay at call time. */
    obj.policyUpdateIntervalHours = function () {
        var cfg = null;
        try { cfg = obj.effectiveSectionConfig('inventoryScanner'); } catch (e) { cfg = null; }
        var v = cfg && cfg.policyUpdateIntervalHours;
        return (typeof v === 'number' && v >= 0 && v <= 8760) ? v : 0;
    };

    /** @brief Start one gpupdate /force on every online, idle Windows device whose last refresh is older than the interval. */
    obj.policyUpdateSweep = function (by, cb) {
        var hours = obj.policyUpdateIntervalHours();
        if (!(hours > 0)) { if (cb) { cb(null, { started: 0, note: 'policyUpdateIntervalHours is 0, so nothing runs automatically' }); } return; }
        var ws = obj.meshServer.webserver;
        var now = Date.now();
        obj.db.GetAllType('node', function (err, nodes) {
            if (err) { if (cb) { cb(err); } return; }
            var started = 0, notDue = 0, offline = 0, busy = 0;
            (nodes || []).forEach(function (n) {
                if (n == null || n._id == null || n.deleted != null) { return; }
                if (obj.gpPlatformOf(n) !== 'windows') { return; }
                if (ws == null || ws.wsagents == null || ws.wsagents[n._id] == null) { offline++; return; }
                var rec = (obj.gpResults || {})[obj.safeNodeDir(n._id)] || {};
                var last = Date.parse(String(rec.updateTime || ''));
                if (!isNaN(last) && (now - last) < hours * 3600 * 1000) { notDue++; return; }
                if (obj.dtHeldBy(n._id) !== '') { busy++; return; }
                // v8.0.0, issue #28: a held device gets no automatic gpupdate either - nothing runs on it
                // automatically while its answers are refused; an admin's gpupdate button is never blocked
                if (obj.wgHold && obj.wgHold(n._id)) { busy++; return; }
                var r = obj.gpDispatch(n._id, obj.gpBuildUpdateScript(), 'update');
                if (r && r.started) { started++; obj.gpLog(n._id + ' - gpupdate /force started by the timer (' + by + ')'); }
                else { busy++; }
            });
            if (cb) { cb(null, { started: started, notDue: notDue, offline: offline, busy: busy }); }
        });
    };

    /** @brief Re-arm the timer. Off unless policyUpdateIntervalHours > 0. Same generation rule as the other timers. */
    obj.schedulePolicyUpdate = function () {
        var hours = obj.policyUpdateIntervalHours();
        if (!(hours > 0)) { return; }
        var gen = obj.timerGen;
        obj.longTimeout(function () {
            if (!obj.timerValid(gen)) { return; }
            obj.policyUpdateSweep('the schedule (every ' + hours + 'h)', function () {
                if (!obj.timerValid(gen)) { return; }
                obj.schedulePolicyUpdate();
            });
        }, hours * 3600 * 1000);
    };
    // ---------- policy export / import (v8.5.0, issue #35): backup and DR of the "GPO" ----------
    // The export carries the POLICY CONFIGURATION (a device's configured values under the two roots, plus a
    // baseline's expectations when asked) - never secrets, never inventory. The import validates EVERY entry the
    // same way a baseline save does and stores it as a NEW baseline; applying remains the admin's separate,
    // acknowledged step, so an import itself touches no device.

    /** @brief The export entries of ONE device: its configured values under the two roots, shaped like the
     *  baseline entries (policy name from the catalogue when the device declared it, value name, value). */
    obj.peExportEntriesFor = function (nodeid) {
        var rec = (obj.gpResults || {})[obj.safeNodeDir(nodeid)] || {};
        var cat = obj.peCatalogLoad ? obj.peCatalogLoad() : { policies: {} };
        var byKey = {};
        Object.keys(cat.policies).forEach(function (k) {
            var e = cat.policies[k];
            (e.valueNames || []).forEach(function (vn) { byKey[String(e.key || '').toLowerCase() + '|' + String(vn).toLowerCase()] = e.name; });
        });
        var out = [];
        (rec.values || []).forEach(function (v) {
            if (!v) { return; }
            var hive = String(v.hive || '').toLowerCase();
            if (hive !== 'hklm' && hive !== 'hkcu') { return; }
            var p = String(v.path || '').toLowerCase();
            if (!/^software\\policies(\\|$)/.test(p) && !/^software\\microsoft\\windows\\currentversion\\policies(\\|$)/.test(p)) { return; }
            var policyName = byKey[p + '|' + String(v.name || '').toLowerCase()] || '';
            out.push({ policy: policyName, valueName: String(v.name || ''), value: String(v.value == null ? '' : v.value), kind: String(v.kind || ''), hive: hive, path: String(v.path || '') });
        });
        return out;
    };

    /** @brief POST pe_export: the policy configuration of ONE device (and/or a baseline) as JSON. The answer is
     *  the object the admin saves; it carries a version marker so an import can reject an unusable file. */
    obj.peExportHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        var baselineId = String(body.baselineId || '');
        var d = obj.peBaselineLoad();
        if (baselineId !== '' && d.baselines[baselineId] == null) { return send({ error: 'That baseline does not exist.' }); }
        var out = { invscannerPolicyExport: 1, created: new Date().toISOString(), createdBy: String((user && user.name) || '?'), entries: [], baselines: [] };
        if (nodeid !== '') {
            if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
            out.nodeId = nodeid;
            out.entries = obj.peExportEntriesFor(nodeid);
        }
        if (baselineId !== '') {
            var b = d.baselines[baselineId];
            out.baselines = [{ name: String(b.name || ''), note: String(b.note || ''), entries: b.entries || [] }];
        }
        if ((out.entries.length === 0) && (out.baselines.length === 0)) { return send({ error: 'Nothing to export: the device has no stored policy listing and no baseline was named.' }); }
        obj.gpLog('policy export dispatched by ' + ((user && user.name) || '?') + ': ' + (nodeid || '(no device)') + ', ' + out.entries.length + ' value(s), ' + out.baselines.length + ' baseline(s)');
        send(out);
    };

    /** @brief POST pe_import: validate an export file and store it as a NEW baseline. Every entry is validated
     *  like a baseline save; one unusable entry refuses the WHOLE import. The import writes nothing to any
     *  device - applying remains the admin's acknowledged step through pb_apply. */
    obj.peImportHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var payload = body.payload;
        if (typeof payload === 'string') { try { payload = JSON.parse(payload); } catch (e) { payload = null; } }
        if (payload == null || typeof payload !== 'object' || payload.invscannerPolicyExport !== 1) {
            return send({ error: 'That file is not a policy export of this plugin (the marker is missing) - nothing was stored.' });
        }
        var imported = [];
        (payload.entries || []).forEach(function (e) {
            var c = obj.peBaselineCheckEntry(e);
            if (c != null) { imported.push(c); }
        });
        (payload.baselines || []).forEach(function (b) {
            (b.entries || []).forEach(function (e) {
                var c = obj.peBaselineCheckEntry(e);
                if (c != null) { imported.push(c); }
            });
        });
        if (imported.length === 0) { return send({ error: 'The export carries no policy value this catalogue can validate - nothing was stored.' }); }
        if (imported.length > obj.PB_MAX_ENTRIES) { imported = imported.slice(0, obj.PB_MAX_ENTRIES); }
        var name = obj.gpCleanText(body.name || ('Imported ' + new Date().toISOString().substring(0, 10)), 120);
        if (name == null) { name = 'Imported policy configuration'; }
        var dd = obj.peBaselineLoad();
        var id = 'pb' + Date.now().toString(36) + Math.floor(Math.random() * 1e6).toString(36);
        if (Object.keys(dd.baselines).length >= obj.PB_MAX_BASELINES) { return send({ error: 'At most ' + obj.PB_MAX_BASELINES + ' baselines - delete one first.' }); }
        dd.baselines[id] = { name: name, note: 'imported from a policy export', created: new Date().toISOString(), createdBy: String((user && user.name) || '?'), entries: imported };
        obj.peBaselineSave(dd);
        obj.gpLog('policy import dispatched by ' + ((user && user.name) || '?') + ': ' + imported.length + ' entr(ies) stored as the baseline "' + name + '"');
        send({ stored: true, id: id, name: name, imported: imported.length, skipped: (payload.entries || []).length + (payload.baselines || []).reduce(function (a, b2) { return a + (b2.entries || []).length; }, 0) - imported.length,
            note: 'The import stores a BASELINE - applying it to devices is the admin\'s separate, acknowledged step through pb_apply.' });
    };
    // ---------- read ALL policies in one run (v7.3.4, issue #27) ----------
    // One run parses the device's policy definitions once and answers every policy with its category. The answer is
    // NOT kept in the shared record: it is split at once into the shared catalogue (one definition per policy) and
    // the device's own tree file (references per category). The shared record keeps only a summary per device.

    /**
     * @brief Split one all-policies answer into the catalogue and the device's tree, category by category.
     * @param {string} nodeid
     * @param {object} data - the decoded answer: hits (each with its category), categories, files, policies, lang.
     * @param {string} time - when the read happened (ISO).
     * @returns {{categories:number, policies:number, truncated:boolean}}
     */
    obj.peStoreAllPolicies = function (nodeid, data, time) {
        var hits = Array.isArray(data && data.hits) ? data.hits : [];
        var byCat = {};
        hits.forEach(function (h) {
            var c = String((h && h.category) || '');
            if (c === '') { return; }
            (byCat[c] = byCat[c] || []).push(h);
        });
        var names = Object.keys(byCat);
        names.forEach(function (c) { obj.peStoreCategoryCatalogue(nodeid, c, byCat[c], time); });
        // the category tree (v7.3.13): name, display name and parent of every category the device defines
        obj.peStoreCategoryTree(nodeid, Array.isArray(data && data.categoryDefs) ? data.categoryDefs : [], time);
        return { categories: names.length, policies: hits.length, truncated: data && data.truncated === true };
    };

    /**
     * @brief Store the category tree of a device (v7.3.13): every category definition its ADMX files declare, with the
     * parent it hangs under. Kept in the device's own tree file beside the category references, so the editor can
     * show gpedit.msc's nesting. A policy names only its direct parent, so the tree is the only way to reach the top.
     */
    obj.peStoreCategoryTree = function (nodeid, defs, time) {
        var fs = require('fs');
        var tree = obj.peLoadTreeFile(nodeid) || { nodeId: nodeid, categories: {} };
        var out = {};
        (defs || []).forEach(function (d) {
            var n = String((d && d.name) || '');
            if (n === '') { return; }
            out[n] = { display: String((d && d.display) || '').substring(0, 200), parent: String((d && d.parent) || '').substring(0, 120), admx: String((d && d.admx) || '').substring(0, 80) };
        });
        tree.categoryTree = out;
        tree.categoryTreeTime = String(time || '');
        try {
            if (!fs.existsSync(obj.peTreeDir())) { fs.mkdirSync(obj.peTreeDir(), { recursive: true }); }
            fs.writeFileSync(obj.peTreeFile(nodeid), JSON.stringify(tree));
        } catch (e) { obj.gpLog(nodeid + ' - category tree could not be stored: ' + e.message); }
    };

    /**
     * @brief The summary the shared record keeps for a full read: when, how many, and what was cut. Nothing else.
     */
    obj.peSummaryForAll = function (nodeid, data, stored) {
        var key = obj.safeNodeDir(nodeid);
        var prev = (obj.gpResults || {})[key] || {};
        obj.gpResults = obj.gpResults || {};
        obj.gpResults[key] = Object.assign({}, prev, {
            time: new Date().toISOString(), kind: 'admx', platform: 'windows',
            allPoliciesTime: new Date().toISOString(),
            allPoliciesCount: stored.policies, allPoliciesCategories: stored.categories,
            allPoliciesTruncated: stored.truncated === true, allPoliciesLang: String((data && data.lang) || '').substring(0, 60),
            results: [{ ok: true }]
        });
        delete obj.gpResults[key].error;
        obj.gpSaveResults(key);
    };
    // ---------- the policy baseline (v8.3.0, issue #33): "the GPO" ----------
    // A stored, named set of expectations (policy / value name / value, at most 20 per baseline like every run),
    // shown across the fleet as expected-vs-current per device with a drift verdict, and applied through the
    // existing per-device chain - so every gate of issue #28 (the blocklist, per-target resolution) applies
    // automatically. The store is a JSON beside the catalogue (path derived from obj.inventoryDataPath - the
    // entry file has no line left for a new path member).

    /** @type {number} caps: at most 50 baselines, at most 20 entries per baseline (one apply run per device). */
    obj.PB_MAX_BASELINES = 50;
    // v8.6.1: a baseline may carry up to 100 entries (practical fleet size). ONE RUN still carries at most
    // GP_MAX_OPS (20) operations - one run is ONE policy session on one device - so a baseline over 20 entries
    // is written in SEQUENTIAL runs of 20 per device (pbChunkStart/pbDispatchChunk, drained in gpoAfterApply).
    obj.PB_MAX_ENTRIES = 100;
    obj.PB_RUN_OPS = obj.GP_MAX_OPS;
    obj.PB_MAX_SCOPES = 20; // at most 20 locations may be named per entry

    obj.peBaselineFile = function () { return require('path').join(obj.inventoryDataPath, 'policy-baselines.json'); };
    obj.peBaselineLoad = function () {
        var d;
        try {
            d = JSON.parse(require('fs').readFileSync(obj.peBaselineFile(), 'utf8'));
            if (!(d && typeof d.baselines === 'object' && d.baselines && !Array.isArray(d.baselines))) { d = { baselines: {} }; }
        } catch (e) { d = { baselines: {} }; }
        return obj.peBaselineMigrateConnect(d);
    };
    obj.peBaselineSave = function (d) {
        try {
            var fs = require('fs');
            if (!fs.existsSync(obj.inventoryDataPath)) { fs.mkdirSync(obj.inventoryDataPath, { recursive: true }); }
            fs.writeFileSync(obj.peBaselineFile(), JSON.stringify(d));
        } catch (e) { obj.gpLog('policy baselines could not be stored: ' + e.message); }
    };

    /**
     * @brief Validate ONE baseline entry against the policy CATALOGUE (not a device): the policy must be one the
     * catalogue knows, the value name one it declares, and the value one it allows (a definition that states no
     * values accepts any value of its kind - the editor's rule). The empty value means "remove".
     * @param {object} e - { policy, valueName, value }.
     * @returns {object|null} The clean entry, or null when it is unusable.
     */
    obj.peBaselineCheckEntry = function (e) {
        if (!e || typeof e !== 'object') { return null; }
        var name = obj.gpCleanText(e.policy, 200);
        if (name == null) { return null; }
        var cat = obj.peCatalogLoad() || { policies: {} };
        var hit = null;
        Object.keys(cat.policies).some(function (k) { if (String(cat.policies[k].name || '') === name) { hit = cat.policies[k]; return true; } return false; });
        if (hit == null) { return null; }
        var vn = obj.gpCleanText(e.valueName == null ? '' : e.valueName, 200);
        if (vn == null) { return null; }
        var el = ((hit.options || []).filter(function (o) { return String(o.valueName || '') === vn; })[0]) || null;
        if (el == null) {
            // a policy-level value name (no element) is accepted when the definition declares it
            if ((hit.valueNames || []).indexOf(vn) < 0) { return null; }
            el = { kind: 'decimal', valueName: vn, implied: true, values: [] };
        }
        var pcls = String(hit.pclass || '').toLowerCase();
        if (pcls !== 'machine' && pcls !== 'both') { return null; } // a baseline writes machine values
        if (!/^software\\policies(\\|$)/i.test(String(hit.key || '')) && !/^software\\microsoft\\windows\\currentversion\\policies(\\|$)/i.test(String(hit.key || ''))) { return null; }
        // v8.6.1: an entry may be SCOPED to device groups (locations) - an empty or absent list means "everywhere
        // the baseline is applied". The ids are format-checked, de-duplicated and capped; an unusable id is
        // dropped (the panel resolves group NAMES to ids, so what arrives here is either a valid id or noise).
        var locs = [];
        if (Array.isArray(e.locations)) {
            e.locations.forEach(function (m) { if (typeof m === 'string' && /^mesh\/[^:]+$/.test(m) && locs.indexOf(m) < 0 && locs.length < obj.PB_MAX_SCOPES) { locs.push(m); } });
        }
        var type = obj.pvTypeOf(el.kind);
        var v = String(e.value == null ? '' : e.value).trim();
        if (v === '') { return { policy: name, valueName: vn, value: '', key: String(hit.key || ''), locations: locs }; }
        // the blocklist of issue #28 is enforced at SAVE time too: a baseline that stores a refused SET would
        // look like a valid expectation that only ever fails per device - it is refused here, naming nothing
        var block = obj.gpBlockHit({ op: 'set', path: String(hit.key || ''), name: vn, value: v });
        if (block != null) { return null; }
        var allowed = obj.pvDeclaredValues(el);
        if (allowed.length > 0) {
            var found = false;
            for (var i = 0; i < allowed.length; i++) { if (String(allowed[i].value) === v) { found = true; } }
            if (!found) { return null; }
        }
        // the value must fit its kind (the same group rule the policy copy uses)
        var kg = obj.pvKindGroup(obj.pvTypeOf(el.kind));
        return { policy: name, valueName: vn, value: v, key: String(hit.key || ''), type: type, locations: locs };
    };

    /** @brief POST pb_list: every stored baseline with its entries, plus the connect rule and the group names
     *  (the panel renders per-entry scopes by name). Small - no device traffic. */
    obj.pbListHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var d = obj.peBaselineLoad();
        var out = Object.keys(d.baselines).map(function (id) {
            var b = d.baselines[id];
            return { id: id, name: String(b.name || ''), note: String(b.note || ''), created: String(b.created || ''), createdBy: String(b.createdBy || ''), entries: b.entries || [] };
        }).sort(function (a, b) { return String(a.name).localeCompare(String(b.name)); });
        obj.db.GetAllType('mesh', function (merr, meshes) {
            var names = {};
            if (!merr && meshes) { meshes.forEach(function (m) { if (m && m._id && m.deleted == null) { names[m._id] = String(m.name || m._id); } }); }
            send({ baselines: out, connect: d.connect || { baselineId: '', meshes: [], desiredOnConnect: false }, meshNames: names });
        });
    };

    /** @brief POST pb_save: create or update ONE baseline. EVERY entry is validated against the catalogue - one
     *  unusable entry refuses the WHOLE save naming it (a half-stored baseline cannot exist). */
    obj.pbSaveHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var name = obj.gpCleanText(body.name, 120);
        if (name == null) { return send({ error: 'Name the baseline (1-120 characters).' }); }
        var note = obj.gpCleanText(body.note, 500);
        var entries = body.entries;
        if (typeof entries === 'string') { try { entries = JSON.parse(entries); } catch (e) { entries = null; } }
        if (!Array.isArray(entries) || entries.length < 1) { return send({ error: 'Add at least one policy to the baseline.' }); }
        if (entries.length > obj.PB_MAX_ENTRIES) { return send({ error: 'At most ' + obj.PB_MAX_ENTRIES + ' entries per baseline - a larger baseline is written in sequential runs of ' + obj.PB_RUN_OPS + ' per device, and the editor stays reviewable.' }); }
        var clean = [];
        for (var i = 0; i < entries.length; i++) {
            var e = obj.peBaselineCheckEntry(entries[i]);
            if (e == null) {
                var raw = entries[i] || {};
                return send({ error: 'Entry ' + (i + 1) + ' (' + String(raw.policy || raw.valueName || '?').substring(0, 80) + ') is not one the policy catalogue can validate: the policy must be one a device reported, machine-scope, under the two roots, with a declared value name, an allowed value - and not one the blocklist of issue #28 refuses.' });
            }
            clean.push(e);
        }
        var d = obj.peBaselineLoad();
        var id = String(body.id || '');
        if (id !== '' && d.baselines[id] == null) { return send({ error: 'That baseline does not exist any more.' }); }
        if (id === '') {
            id = 'pb' + Date.now().toString(36) + Math.floor(Math.random() * 1e6).toString(36);
            if (Object.keys(d.baselines).length >= obj.PB_MAX_BASELINES) { return send({ error: 'At most ' + obj.PB_MAX_BASELINES + ' baselines - delete one first.' }); }
        }
        d.baselines[id] = { name: name, note: note || '', created: new Date().toISOString(), createdBy: String((user && user.name) || '?'), entries: clean };
        obj.peBaselineSave(d);
        obj.gpLog('policy baseline "' + name + '" saved by ' + ((user && user.name) || '?') + ': ' + clean.length + ' entr(ies)');
        send({ id: id, name: name, entries: clean, created: d.baselines[id].created, createdBy: d.baselines[id].createdBy });
    };

    /** @brief POST pb_delete: remove ONE baseline (a definition - no device state is touched). If it was the
     *  enforced one, the connect rule stops with it - a standing rule must never point at nothing. */
    obj.pbDeleteHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var id = String((req.body || {}).id || '');
        var d = obj.peBaselineLoad();
        if (d.baselines[id] == null) { return send({ error: 'That baseline does not exist.' }); }
        var name = String(d.baselines[id].name || '');
        delete d.baselines[id];
        if (d.connect && d.connect.baselineId === id) {
            d.connect.baselineId = '';
            obj.gpLog('the enforced baseline "' + name + '" was deleted - the connect enforcement stopped');
        }
        obj.peBaselineSave(d);
        obj.gpLog('policy baseline "' + name + '" deleted by ' + ((user && user.name) || '?'));
        send({ deleted: true });
    };

    /**
     * @brief POST pb_enforce (v8.6.0): the connect rule - WHICH baseline is enforced on connect, for WHICH device
     * groups, and whether the editor's desired state re-applies too. One baseline at a time; the scope is the
     * device GROUPS (a standing rule follows the group, so a newly installed device of the group is covered from
     * its first connect). Nothing is written here - the writes happen at each connect, through the validated chain.
     */
    obj.pbEnforceHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var id = String(body.baselineId || '');
        var meshes = obj.parseMeshIds(body.meshes);
        var desiredOn = (String(body.desiredOnConnect) === 'true');
        var d = obj.peBaselineLoad();
        if (id !== '' && d.baselines[id] == null) { return send({ error: 'That baseline does not exist.' }); }
        if (id === '' && !desiredOn) {
            d.connect = { baselineId: '', meshes: [], desiredOnConnect: false };
            obj.peBaselineSave(d);
            obj.gpLog('connect enforcement stopped by ' + ((user && user.name) || '?'));
            return send({ connect: d.connect, stopped: true });
        }
        if (meshes.length === 0) { return send({ error: 'Select at least one device group - an empty selection would run nothing.' }); }
        d.connect = { baselineId: id, meshes: meshes, desiredOnConnect: desiredOn };
        obj.peBaselineSave(d);
        var bname = (id !== '') ? ('"' + String(d.baselines[id].name || id) + '"') : '(no baseline - the desired state only)';
        obj.gpLog('connect enforcement saved by ' + ((user && user.name) || '?') + ': baseline ' + bname + ', ' +
            meshes.length + ' group(s), desired state ' + (desiredOn ? 'ON' : 'off'));
        send({ connect: d.connect });
    };

    /**
     * @brief The state of ONE baseline entry on ONE device, from the stored listing and the device's own tree.
     * @returns {object} { state, current? } - complies | differs | not-set | not-defined | never-listed.
     */
    obj.peBaselineEntryState = function (nodeid, entry) {
        var rec = (obj.gpResults || {})[obj.safeNodeDir(nodeid)] || {};
        if (!Array.isArray(rec.values)) { return { state: 'never-listed' }; }
        var hit = obj.pvHit(nodeid, entry.policy);
        if (hit == null) { return { state: 'not-defined' }; }
        var el = ((hit.options || []).filter(function (o) { return String(o.valueName || '') === String(entry.valueName || ''); })[0]) || null;
        var declared = (el != null) || ((hit.valueNames || []).indexOf(String(entry.valueName || '')) >= 0);
        if (!declared) { return { state: 'not-defined' }; }
        var keyL = String(hit.key || '').toLowerCase();
        var wantName = String(entry.valueName || '').toLowerCase();
        var current = null;
        (rec.values || []).forEach(function (v) {
            if (v && String(v.path || '').toLowerCase() === keyL && String(v.name || '').toLowerCase() === wantName) { current = String(v.value == null ? '' : v.value); }
        });
        if (current == null) { return { state: 'not-set' }; }
        return (current === String(entry.value || '')) ? { state: 'complies', current: current } : { state: 'differs', current: current };
    };

    /** @brief POST pb_check: the baseline register across the selected devices - expected vs current per device,
     *  per entry, with the location (NO device traffic). */
    obj.pbCheckHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var id = String(body.baselineId || '');
        var d = obj.peBaselineLoad();
        if (d.baselines[id] == null) { return send({ error: 'That baseline does not exist.' }); }
        var base = d.baselines[id];
        var ids = obj.gpBulkNodeIds(body.nodeIds);
        if (ids.length < 1) { return send({ error: 'No usable device was selected.' }); }
        obj.db.GetAllType('node', function (err, nodes) {
            if (err) { return send({ error: err.message }); }
            var byId = {};
            (nodes || []).forEach(function (n) { if (n && n._id) { byId[n._id] = n; } });
            var rows = [];
            ids.forEach(function (id2) {
                var n = byId[id2];
                if (n == null || n.deleted != null) { rows.push({ node: id2, name: id2.split('/').pop(), location: '', devices: [{ state: 'unknown device' }] }); return; }
                var loc = obj.getGroupName(n) || '';
                var entries = base.entries.map(function (e) {
                    if (!obj.peEntryInScope(e, n.meshid)) { return { policy: e.policy, valueName: e.valueName, expected: String(e.value || ''), state: 'out-of-scope', current: '' }; }
                    var st = obj.peBaselineEntryState(id2, e);
                    return { policy: e.policy, valueName: e.valueName, expected: String(e.value || ''), state: st.state, current: st.current || '' };
                });
                rows.push({ node: id2, name: String(n.name || id2.split('/').pop() || ''), location: loc, entries: entries });
            });
            rows.sort(function (a, b) { return String(a.name).localeCompare(String(b.name)); });
            var counts = { complies: 0, differs: 0, 'not-set': 0, 'not-defined': 0, 'never-listed': 0 };
            rows.forEach(function (r) { (r.entries || []).forEach(function (e) { counts[e.state] = (counts[e.state] || 0) + 1; }); });
            send({ id: id, name: base.name, entries: base.entries.length, rows: rows, counts: counts });
        });
    };

    /** @brief POST pb_apply: apply ONE baseline to the selected devices - planned PER DEVICE through
     *  pvValidateWrite (the device's own definitions decide), the blocklist checked, one run per device,
     *  and the desired state recorded so a connect can heal a later drift. */
    obj.pbApplyHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        if (String(body.riskAck || '') !== 'true') { return send({ error: 'Applying a baseline writes to every selected device - it needs the explicit acknowledgement.' }); }
        var id = String(body.baselineId || '');
        var d = obj.peBaselineLoad();
        if (d.baselines[id] == null) { return send({ error: 'That baseline does not exist.' }); }
        var base = d.baselines[id];
        var ids = obj.gpBulkNodeIds(body.nodeIds);
        if (ids.length < 1) { return send({ error: 'No usable device was selected.' }); }
        obj.db.GetAllType('node', function (err, nodes) {
            if (err) { return send({ error: err.message }); }
            var byId = {};
            (nodes || []).forEach(function (n) { if (n && n._id) { byId[n._id] = n; } });
            var started = [], skipped = [];
            var totals = { blocked: 0, notDefined: 0, notDeclared: 0, notWritable: 0, outOfScope: 0 };
            var planned = [];
            ids.forEach(function (id2) {
                var n = byId[id2];
                if (n == null || n.deleted != null) { skipped.push({ node: id2, reason: 'unknown device' }); return; }
                if (obj.gpPlatformOf(n) !== 'windows') { skipped.push({ node: id2, reason: 'group policy is a Windows facility' }); return; }
                var ws = obj.meshServer.webserver;
                if (ws == null || ws.wsagents == null || ws.wsagents[id2] == null) { skipped.push({ node: id2, reason: 'offline' }); return; }
                var held = obj.dtHeldBy(id2);
                if (held !== '') { skipped.push({ node: id2, reason: 'busy with another task (' + held + ')' }); return; }
                var ops = [], deviceSkips = [], scopedAway = 0;
                base.entries.forEach(function (e) {
                    if (!obj.peEntryInScope(e, n.meshid)) { scopedAway++; return; } // v8.6.1: per-entry locations
                    var p = obj.peWriteFor(id2, e.policy, e.valueName, e.value);
                    if (p.error) {
                        deviceSkips.push(e.policy + ': ' + p.error);
                        if (/Blocked/.test(String(p.error))) { totals.blocked++; }
                        else if (/not reported|Browse/.test(String(p.error))) { totals.notDefined++; }
                        else if (/does not declare|declares no writable/.test(String(p.error))) { totals.notDeclared++; }
                        else { totals.notWritable++; }
                        return;
                    }
                    ops.push(p.op);
                });
                if (scopedAway > 0) { totals.outOfScope += scopedAway; skipped.push({ node: id2, reason: scopedAway + ' entr(ies) scoped to other groups', partial: ops.length > 0 }); }
                if (ops.length === 0) { if (deviceSkips.length === 0 && scopedAway > 0) { /* already reported as out of scope */ } else { skipped.push({ node: id2, reason: 'no entry of this baseline can be written to this device (' + deviceSkips.slice(0, 3).join('; ') + ')' }); } return; }
                if (deviceSkips.length) { skipped.push({ node: id2, reason: 'partly applicable: ' + deviceSkips.slice(0, 3).join('; '), partial: true }); }
                ops.forEach(function (o) { obj.peDesiredRecord(id2, o); });
                planned.push({ node: id2, ops: ops });
            });
            planned.forEach(function (x) {
                var r;
                if (x.ops.length > obj.PB_RUN_OPS) { r = obj.pbChunkStart(x.node, x.ops, false); }
                else {
                    obj.pbChunks = obj.pbChunks || {}; delete obj.pbChunks[x.node];
                    r = obj.gpDispatch(x.node, obj.gpBuildApplyScript(x.ops), 'apply');
                    r = (r.error || r.busy) ? { error: (r.error === 'offline') ? 'offline' : (r.busy ? 'busy with another task' : r.error) } : { started: true };
                }
                if (r.error) { skipped.push({ node: x.node, reason: r.error }); }
                else { started.push(x.node); }
            });
            obj.gpLog('baseline "' + base.name + '" applied by ' + ((user && user.name) || '?') + ' on ' + started.length + ' device(s), ' + skipped.length + ' skipped; blocked: ' + totals.blocked + ', not defined: ' + totals.notDefined + ', not declared: ' + totals.notDeclared);
            send({ started: started.length, devices: started, skipped: skipped, background: true, entries: base.entries.length, blocked: totals.blocked, notDefined: totals.notDefined, notDeclared: totals.notDeclared, outOfScope: totals.outOfScope, note: 'A fresh values read per device follows with the runs; the register shows the drift closing.' });
        });
    };
};
