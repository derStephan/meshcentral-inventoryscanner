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
};
