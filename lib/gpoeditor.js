'use strict';
// Group policy enforcement on connect (v7.1.0). When an agent connects, the Windows policy values the admin saved are
// written to that device, and - only when a write really succeeded - gpupdate /force runs there.
//
// Why this is a feature of its own and not a button: it changes devices WITHOUT a press, so it is held to these rules:
//   - OFF by default (policyEnforce.enabled = false); while off nothing happens at all;
//   - limited to the device groups the admin selects (meshes); an empty selection runs nothing, like the winget updater;
//   - limited to a fixed list of definitions the admin saved (entries, at most PE_MAX_ENTRIES). The whole list is
//     validated by gpSanitizeOp when it is saved AND again before every run; ONE unusable definition refuses the list;
//   - the write is the SAME one a bulk policy write sends (gpDispatch + gpBuildApplyScript), so the device re-checks
//     the two writable roots itself and every result names the previous value;
//   - gpupdate is forced ONLY after a write whose result says ok for that device - a refused definition is never
//     followed by a refresh;
//   - at most one run per device at a time (dtHeldBy) and at least PE_MIN_GAP_MS between two runs of one device,
//     so a flapping connection cannot write the same values again and again;
//   - no timer, no sweep, no fleet loop: one device, one connect, one run.
// The module owns NO channel and NO state file. It reuses the group-policy engine's sessions, record and log.

module.exports.attach = function (obj) {

    /** @brief At most this many definitions travel in one connect run (one policy session per device). */
    obj.PE_MAX_ENTRIES = 20;
    /** @brief Minimum time between two connect runs of the same device (one hour). */
    obj.PE_MIN_GAP_MS = 60 * 60 * 1000;

    /** @brief The saved configuration (plugin settings section, read at call time, never cached). */
    obj.policyEnforceConfig = function () {
        var s = (obj.pluginSettings && obj.pluginSettings.policyEnforce) || {};
        var entries = Array.isArray(s.entries) ? s.entries.slice(0, obj.PE_MAX_ENTRIES) : [];
        var meshes = Array.isArray(s.meshes) ? s.meshes.filter(function (m) { return typeof m === 'string' && /^mesh\/[^:]+$/.test(m); }) : [];
        return { enabled: s.enabled === true, meshes: meshes, entries: entries, forceUpdate: s.forceUpdate !== false };
    };

    /**
     * @brief Validate the saved definitions. ONE unusable definition refuses the whole list: a half-valid policy set
     * must never reach a device.
     * @returns {{ok:boolean, ops:Array<object>, error:string}}
     */
    obj.policyEnforceValidate = function (entries) {
        if (!Array.isArray(entries) || entries.length < 1) { return { ok: false, ops: [], error: 'no definitions are saved' }; }
        if (entries.length > obj.PE_MAX_ENTRIES) { return { ok: false, ops: [], error: 'at most ' + obj.PE_MAX_ENTRIES + ' definitions' }; }
        var ops = [];
        for (var i = 0; i < entries.length; i++) {
            var e = entries[i] || {};
            var op = obj.gpSanitizeOp({ op: 'set', hive: e.hive, path: e.path, name: e.name, type: e.type, value: e.value });
            if (op == null) { return { ok: false, ops: [], error: 'definition ' + (i + 1) + ' is unusable - nothing is applied' }; }
            ops.push(op);
        }
        return { ok: true, ops: ops, error: '' };
    };

    /**
     * @brief Called by the agent-connect hook for ONE device. Every decision that prevents a run is logged with its
     * reason, so an admin who wonders why nothing happened finds the answer in the group-policy log.
     */
    obj.gpoOnConnect = function (nodeid) {
        var cfg = obj.policyEnforceConfig();
        if (!cfg.enabled) { return; }
        if (cfg.meshes.length === 0) { return; }
        var v = obj.policyEnforceValidate(cfg.entries);
        if (!v.ok) { obj.gpLog(nodeid + ' - connect enforcement not run: ' + v.error); return; }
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
            var r = obj.gpDispatch(nodeid, obj.gpBuildApplyScript(v.ops), 'apply');
            if (r.error || r.busy) { obj.gpLog(nodeid + ' - connect enforcement not sent: ' + (r.error || 'busy')); return; }
            obj.policyEnforceLast = obj.policyEnforceLast || {};
            obj.policyEnforceLast[nodeid] = Date.now();
            obj.policyEnforcePending = obj.policyEnforcePending || {};
            obj.policyEnforcePending[nodeid] = { forceUpdate: cfg.forceUpdate };
            obj.gpLog(nodeid + ' - connect enforcement sent: ' + v.ops.length + ' definition(s)');
        });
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

    /** @brief POST pe_get: the saved connect enforcement, read back for the settings panel. No device traffic. */
    obj.policyEnforceGetHandler = function (req, res, user) {
        var cfg = obj.policyEnforceConfig();
        res.type('json');
        res.json({ enabled: cfg.enabled, meshes: cfg.meshes, entries: cfg.entries, forceUpdate: cfg.forceUpdate,
            maxEntries: obj.PE_MAX_ENTRIES, minGapHours: obj.PE_MIN_GAP_MS / 3600000 });
    };

    /**
     * @brief POST pe_save: validate the whole configuration, then store ONLY this section. A bad entry, an unknown
     * group id or a list over the limit refuses the save - nothing half-stored.
     */
    obj.policyEnforceSaveHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var meshes = obj.parseMeshIds(body.meshes);
        var entries = body.entries;
        if (typeof entries === 'string') { try { entries = JSON.parse(entries); } catch (e) { entries = null; } }
        if (entries == null) { entries = []; }
        if (!Array.isArray(entries)) { return send({ error: 'The definitions must be a list.' }); }
        if (entries.length > 0) {
            var v = obj.policyEnforceValidate(entries);
            if (!v.ok) { return send({ error: 'Not saved: ' + v.error + '. Each definition needs a hive (hklm or hkcu), a path under SOFTWARE\\Policies or SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies, a value name, a kind (dword, string, expandstring or multistring) and a value that fits the kind.' }); }
        }
        if (String(body.enabled) === 'true' && meshes.length === 0) {
            return send({ error: 'Not saved: switch the enforcement on only with at least one device group selected - an empty selection would run nothing.' });
        }
        if (String(body.enabled) === 'true' && entries.length === 0) {
            return send({ error: 'Not saved: switch the enforcement on only with at least one definition saved.' });
        }
        obj.pluginSettings.policyEnforce = {
            enabled: obj.boolSetting(body.enabled, false),
            meshes: meshes,
            entries: entries.map(function (e) {
                return { hive: String(e.hive || ''), path: String(e.path || ''), name: String(e.name || ''),
                    type: String(e.type || ''), value: String(e.value == null ? '' : e.value) };
            }),
            forceUpdate: obj.boolSetting(body.forceUpdate, true)
        };
        obj.savePluginSettings(function (err) {
            if (err) { return send({ error: err.message }); }
            obj.gpLog('connect enforcement saved by ' + ((user && user.name) || '?') + ': ' +
                (obj.pluginSettings.policyEnforce.enabled ? 'ON' : 'off') + ', ' + meshes.length + ' group(s), ' +
                obj.pluginSettings.policyEnforce.entries.length + ' definition(s)');
            obj.policyEnforceGetHandler(req, res, user);
        });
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
        return { op: c.op };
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
        var planned = [], skipped = [];
        ids.forEach(function (id) {
            var p = obj.peWriteFor(id, policy, valueName, value);
            if (p.error) { skipped.push({ node: id, reason: p.error }); } else { planned.push({ node: id, op: p.op }); }
        });
        if (planned.length === 0) { return send({ error: 'No selected device has this policy - nothing was sent.', skipped: skipped }); }
        var started = [];
        planned.forEach(function (x) {
            var r = obj.gpDispatch(x.node, obj.gpBuildApplyScript([x.op]), 'apply');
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
        tree.categories[String(category)] = { time: String(time || ''), policies: Array.isArray(policies) ? policies : [] };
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
        return tree.categories[String(category)];
    };
};
