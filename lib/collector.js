/**
 * @file lib/collector.js
 * @brief Live inventory collection from agents: installed software and pending Windows updates, captured through the routeAgentCommand hook and cached under data/<nodeid>/.
 * Only session-less replies are ours (the plugin sends no sessionid, the agent echoes one) and an error answer never overwrites the last good list.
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
    /** @type {Object<string, boolean>} Set of pending live collection requests (nodeid -> true). */
    obj.pendingCollection = {};

    /** @type {Object<string, boolean>} Set of pending Windows-update collection requests (nodeid -> true). */
    obj.pendingWinUpdates = {};

    /** @type {boolean} True once the webserver.routeAgentCommand hook has been installed. */
    obj.routeHookInstalled = false;

    // ---- Live inventory collection (installed software & patches) ----
    // MeshCentral does NOT persist installed software / patches anywhere in the
    // database (meshagent.js: "Todo - save software into database for offline
    // access but send to web clients for now"). The device-list UI fetches them
    // live from the agent on demand. This plugin therefore collects them from
    // online agents on a schedule and stores them in its own database so that
    // CSV exports and CVE scans can work offline.

    /**
     * @brief Read the live-collection configuration from the server settings.
     * Reads <code>meshserver.config.settings.inventoryScanner</code>:
     * <code>collectIntervalMinutes</code> (default 1440 = daily, 0 disables) and
     * <code>collectOnAgentConnect</code> (default true).
     * @returns {object} <code>{ intervalMinutes, collectOnAgentConnect }</code>.
     */
    obj.collectorConfig = function () {
        var cfg = null;
        try { cfg = obj.effectiveSectionConfig('inventoryScanner'); } catch (e) { }
        var intervalMinutes = 24 * 60; // default: daily (24h)
        var collectOnAgentConnect = true;
        if (cfg && (typeof cfg === 'object')) {
            if (typeof cfg.collectIntervalMinutes === 'number' && cfg.collectIntervalMinutes >= 0) { intervalMinutes = cfg.collectIntervalMinutes; }
            if (typeof cfg.collectOnAgentConnect === 'boolean') { collectOnAgentConnect = cfg.collectOnAgentConnect; }
        }
        return { intervalMinutes: intervalMinutes, collectOnAgentConnect: collectOnAgentConnect };
    };

    /**
     * @brief Build a safe filesystem fragment from a node id.
     * Node ids contain <code>node/&lt;domain&gt;/&lt;id&gt;</code>; the final segment
     * is used, cleaned of path-hostile characters.
     * @param {string} nodeId - The node id.
     * @returns {string} A safe directory name.
     */
    obj.safeNodeDir = function (nodeId) {
        if (!nodeId) return 'unknown';
        var parts = String(nodeId).split('/');
        var last = parts[parts.length - 1] || 'unknown';
        var d = last.replace(/[^A-Za-z0-9._-]/g, '_').substring(0, 120);
        // v5.5.1 (audit 4): '.' and '..' passed the character filter and became a path element of
        // path.join(inventoryDataPath, d) - 'node//..' pointed at the plugin folder itself.
        if (/^\.+$/.test(d)) { d = d.replace(/\./g, '_'); }
        return d;
    };

    /**
     * @brief Path to the collected software file for a node.
     * @param {string} nodeId - The node id.
     * @returns {string} The JSON file path.
     */
    obj.softwarePathForNode = function (nodeId) {
        return path.join(obj.inventoryDataPath, obj.safeNodeDir(nodeId), 'software.json');
    };

    /**
     * @brief Path to the collected Windows-updates state file for a node.
     * @param {string} nodeId - The node id.
     * @returns {string} The JSON file path.
     */
    obj.windowsUpdatesPathForNode = function (nodeId) {
        return path.join(obj.inventoryDataPath, obj.safeNodeDir(nodeId), 'windowsupdates.json');
    };

    /**
     * @brief Path to the collection meta file for a node.
     * @param {string} nodeId - The node id.
     * @returns {string} The JSON file path.
     */
    obj.metaPathForNode = function (nodeId) {
        return path.join(obj.inventoryDataPath, obj.safeNodeDir(nodeId), 'meta.json');
    };

    /**
     * @brief Load all previously collected inventory files into memory.
     */
    obj.loadCollectedInventory = function () {
        try {
            if (!fs.existsSync(obj.inventoryDataPath)) { fs.mkdirSync(obj.inventoryDataPath, { recursive: true }); }
            var dirs = fs.readdirSync(obj.inventoryDataPath, { withFileTypes: true });
            for (var i = 0; i < dirs.length; i++) {
                if (!dirs[i].isDirectory()) continue;
                var dir = path.join(obj.inventoryDataPath, dirs[i].name);
                try {
                    var sf = path.join(dir, 'software.json');
                    if (fs.existsSync(sf)) { obj.softwareInventory[dirs[i].name] = JSON.parse(fs.readFileSync(sf, 'utf8')); }
                } catch (e) { }
                try {
                    var wf = path.join(dir, 'windowsupdates.json');
                    if (fs.existsSync(wf)) { obj.windowsUpdates[dirs[i].name] = JSON.parse(fs.readFileSync(wf, 'utf8')); }
                } catch (e) { }
            }
            obj.debug('plugin:inventory_scanner', 'Loaded collected inventory for', Object.keys(obj.softwareInventory).length, 'nodes');
        } catch (e) {
            obj.debug('plugin:inventory_scanner', 'Error loading collected inventory:', e.message);
        }
    };

    /**
     * @brief Persist the collected software list for a node to disk.
     * @param {string} nodeId - The node id.
     * @param {object} entry - <code>{ time, apps }</code>.
     */
    obj.saveSoftwareInventory = function (nodeId, entry) {
        try {
            var dir = path.join(obj.inventoryDataPath, obj.safeNodeDir(nodeId));
            fs.mkdirSync(dir, { recursive: true });
            fs.writeFileSync(obj.softwarePathForNode(nodeId), JSON.stringify(entry, null, 2));
            fs.writeFileSync(obj.metaPathForNode(nodeId), JSON.stringify({ time: entry.time }, null, 2));
        } catch (e) { obj.debug('plugin:inventory_scanner', 'Error saving software inventory:', e.message); }
    };

    /**
     * @brief Persist the collected Windows-updates state for a node to disk.
     * @param {string} nodeId - The node id.
     * @param {object} entry - <code>{ time, count, updates }</code>.
     */
    obj.saveWindowsUpdates = function (nodeId, entry) {
        try {
            var dir = path.join(obj.inventoryDataPath, obj.safeNodeDir(nodeId));
            fs.mkdirSync(dir, { recursive: true });
            fs.writeFileSync(obj.windowsUpdatesPathForNode(nodeId), JSON.stringify(entry, null, 2));
            fs.writeFileSync(obj.metaPathForNode(nodeId), JSON.stringify({ time: entry.time }, null, 2));
        } catch (e) { obj.debug('plugin:inventory_scanner', 'Error saving Windows updates:', e.message); }
    };

    /**
     * @brief Install a runtime hook on the webserver's routeAgentCommand so that
     * agent responses to this plugin's collection commands are captured
     * server-side. This is injected on every server start and is entirely owned
     * by this plugin (never overwritten by MeshCentral updates).
     */
    obj.installRouteHook = function () {
        try {
            var ws = obj.meshServer.webserver;
            if ((ws == null) || (typeof ws.routeAgentCommand !== 'function')) {
                if (!obj.routeHookRetryPending) {
                    obj.routeHookRetryPending = true;
                    setTimeout(function () { obj.routeHookRetryPending = false; try { obj.installRouteHook(); } catch (e) { } }, 2000);
                }
                return;
            }
            // v7.3.4: the chain is kept per webserver, and each plugin INSTANCE registers itself in it. Before, the
            // first instance set a single flag and every later instance on the same webserver believed the hook was
            // its own - its agent answers then went to the instance that installed it. Every live instance now gets
            // each answer in turn until one takes it; an instance that was replaced by an upgrade is skipped.
            if (!Array.isArray(ws.__inventoryscannerInstances)) { ws.__inventoryscannerInstances = []; }
            // an instance replaced by an upgrade no longer receives answers; drop it so the list does not grow per upgrade
            ws.__inventoryscannerInstances = ws.__inventoryscannerInstances.filter(function (i) { return i && !i.__superseded && i !== obj; });
            ws.__inventoryscannerInstances.push(obj);
            obj.routeHookInstalled = true;
            if (ws.__inventoryscannerHookInstalled === true) { return; }
            var original = ws.routeAgentCommand.bind(ws);
            ws.routeAgentCommand = function (command, domainid, nodeid, meshid) {
                try {
                    if ((command != null) && (typeof command === 'object')) {
                        var live = (ws.__inventoryscannerInstances || []).filter(function (i) { return i && !i.__superseded; });
                        for (var k = 0; k < live.length; k++) {
                            if (live[k].onAgentResponse(command, domainid, nodeid, meshid) === true) { return; }
                        }
                    }
                } catch (e) { }
                return original(command, domainid, nodeid, meshid);
            };
            ws.__inventoryscannerHookInstalled = true;
            obj.debug('plugin:inventory_scanner', 'Installed routeAgentCommand hook for live inventory collection');
        } catch (e) {
            obj.debug('plugin:inventory_scanner', 'Error installing route hook:', e.message);
        }
    };

    /**
     * @brief Handle an agent response routed by the server.
     * Captures software (installed apps / packages) and patch (QFE) responses
     * that belong to this plugin's collection requests.
     * @param {object} command - The response command from the agent.
     * @param {string} domainid - The domain id.
     * @param {string} nodeid - The node id the response came from.
     * @param {string} meshid - The mesh id.
     */
    obj.onAgentResponse = function (command, domainid, nodeid, meshid) {
        if ((nodeid == null) || (command == null)) return false;
        if (command.action === 'software') {
            // Only capture responses to this plugin's own collection requests: the agent answers
            // with sessionid = the request's sessionid, and the plugin sends none, so a reply WITH a
            // sessionid belongs to a browser session (Software tab) and is neither stored nor
            // consumed. Our own session-less reply is consumed, so it is not broadcast to every
            // user session with rights on the node (v3.0.1).
            if ((obj.pendingCollection[nodeid] === true) && (command.sessionid == null)) {
                obj.handleSoftwareResponse(nodeid, command);
                return true;
            }
            return false; // a UI-triggered request: route to the browser
        } else if ((command.action === 'msg') && (command.type === 'runcommands')) {
            // License collection sessions (v4.8.0, issue #7): own prefix, same ownership rules.
            var licOurs = (((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-lic-') === 0)) || ((typeof command.responseid === 'string') && (command.responseid.indexOf('invscanner-lic-') === 0)));
            if (!licOurs && (obj.licPending != null) && (obj.licPending[nodeid] != null) && (command.sessionid == null) && (command.responseid == null)) { licOurs = true; }
            if (licOurs) { obj.licHandleResponse(nodeid, command); return true; }
            // Local-users sessions (v5.7.0, issue #11): own prefix, same ownership rules. Checked before
            // the others because its prefix ('invscanner-lu-') is not a prefix of any older engine's.
            var luOurs = (((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-lu-') === 0)) || ((typeof command.responseid === 'string') && (command.responseid.indexOf('invscanner-lu-') === 0)));
            if (!luOurs && (obj.luPending != null) && (obj.luPending[nodeid] != null) && (command.sessionid == null) && (command.responseid == null)) { luOurs = true; }
            if (luOurs) { obj.luHandleResponse(nodeid, command); return true; }
            // Client-log sessions (v7.3.25): own prefix 'invscanner-cl-', same ownership rules as the local-users session
            var clOurs = (((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-cl-') === 0)) || ((typeof command.responseid === 'string') && (command.responseid.indexOf('invscanner-cl-') === 0)));
            if (!clOurs && (obj.clPending != null) && (obj.clPending[nodeid] != null) && (command.sessionid == null) && (command.responseid == null)) { clOurs = true; }
            if (clOurs) { obj.clHandleResponse(nodeid, command); return true; }
            // Syslog/event sessions (v5.8.0, issue #14): own prefix, same ownership rules.
            var syOurs = (((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-sy-') === 0)) || ((typeof command.responseid === 'string') && (command.responseid.indexOf('invscanner-sy-') === 0)));
            if (!syOurs && (obj.syPending != null) && (obj.syPending[nodeid] != null) && (command.sessionid == null) && (command.responseid == null)) { syOurs = true; }
            if (syOurs) { obj.syHandleResponse(nodeid, command); return true; }
            // Network-settings sessions (v5.9.0, issue #12): own prefix, same ownership rules.
            var netOurs = (((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-net-') === 0)) || ((typeof command.responseid === 'string') && (command.responseid.indexOf('invscanner-net-') === 0)));
            if (!netOurs && (obj.netPending != null) && (obj.netPending[nodeid] != null) && (command.sessionid == null) && (command.responseid == null)) { netOurs = true; }
            if (netOurs) { obj.netHandleResponse(nodeid, command); return true; }
            // Scheduled-task sessions (v5.10.0, issue #13): own prefix, same ownership rules.
            var tskOurs = (((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-tsk-') === 0)) || ((typeof command.responseid === 'string') && (command.responseid.indexOf('invscanner-tsk-') === 0)));
            if (!tskOurs && (obj.tskPending != null) && (obj.tskPending[nodeid] != null) && (command.sessionid == null) && (command.responseid == null)) { tskOurs = true; }
            if (tskOurs) { obj.tskHandleResponse(nodeid, command); return true; }
            // Service sessions (v6.2.0, issue #16): own prefix, same ownership rules.
            var svcOurs = (((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-svc-') === 0)) || ((typeof command.responseid === 'string') && (command.responseid.indexOf('invscanner-svc-') === 0)));
            if (!svcOurs && (obj.svcPending != null) && (obj.svcPending[nodeid] != null) && (command.sessionid == null) && (command.responseid == null)) { svcOurs = true; }
            if (svcOurs) { obj.svcHandleResponse(nodeid, command); return true; }
            // Startup-program sessions (v6.1.0, issue #15): own prefix, same ownership rules.
            var staOurs = (((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-sta-') === 0)) || ((typeof command.responseid === 'string') && (command.responseid.indexOf('invscanner-sta-') === 0)));
            if (!staOurs && (obj.staPending != null) && (obj.staPending[nodeid] != null) && (command.sessionid == null) && (command.responseid == null)) { staOurs = true; }
            if (staOurs) { obj.staHandleResponse(nodeid, command); return true; }
            // Shared-folder sessions (v6.3.0, issue #17): own prefix, same ownership rules.
            var shOurs = (((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-sh-') === 0)) || ((typeof command.responseid === 'string') && (command.responseid.indexOf('invscanner-sh-') === 0)));
            if (!shOurs && (obj.shPending != null) && (obj.shPending[nodeid] != null) && (command.sessionid == null) && (command.responseid == null)) { shOurs = true; }
            if (shOurs) { obj.shHandleResponse(nodeid, command); return true; }
            // Group-policy sessions (v6.4.0, issue #20): own prefix, same ownership rules.
            var gpOurs = (((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-gp-') === 0)) || ((typeof command.responseid === 'string') && (command.responseid.indexOf('invscanner-gp-') === 0)));
            if (!gpOurs && (obj.gpPending != null) && (obj.gpPending[nodeid] != null) && (command.sessionid == null) && (command.responseid == null)) { gpOurs = true; }
            if (gpOurs) { obj.gpHandleResponse(nodeid, command); return true; }
            // Software-restriction sessions (v6.5.0, issue #21): own prefix, same ownership rules.
            var srOurs = (((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-sr-') === 0)) || ((typeof command.responseid === 'string') && (command.responseid.indexOf('invscanner-sr-') === 0)));
            if (!srOurs && (obj.srPending != null) && (obj.srPending[nodeid] != null) && (command.sessionid == null) && (command.responseid == null)) { srOurs = true; }
            if (srOurs) { obj.srHandleResponse(nodeid, command); return true; }
            // Printer sessions (v6.7.0, issue #24): own prefix, same ownership rules.
            var prOurs = (((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-pr-') === 0)) || ((typeof command.responseid === 'string') && (command.responseid.indexOf('invscanner-pr-') === 0)));
            if (!prOurs && (obj.prPending != null) && (obj.prPending[nodeid] != null) && (command.sessionid == null) && (command.responseid == null)) { prOurs = true; }
            if (prOurs) { obj.prHandleResponse(nodeid, command); return true; }
            // Force-restart / user-notice sessions (v4.7.0, issue #6): own prefix, same ownership rules.
            var rbOurs = (((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-rb-') === 0)) || ((typeof command.responseid === 'string') && (command.responseid.indexOf('invscanner-rb-') === 0)));
            if (!rbOurs && (obj.rbPending != null) && (obj.rbPending[nodeid] != null) && (command.sessionid == null) && (command.responseid == null)) { rbOurs = true; }
            if (rbOurs) { obj.rbHandleResponse(nodeid, command); return true; }
            // Windows Update troubleshooter sessions (v4.6.0, issue #3): own prefix, same ownership rules.
            var wuOurs = (((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-wu-') === 0)) || ((typeof command.responseid === 'string') && (command.responseid.indexOf('invscanner-wu-') === 0)));
            if (!wuOurs && (obj.wuPending != null) && (obj.wuPending[nodeid] != null) && (command.sessionid == null) && (command.responseid == null)) { wuOurs = true; }
            if (wuOurs) { obj.wuHandleResponse(nodeid, command); return true; }
            // Device-reset sessions (v4.5.0, issue #4): own prefix, same ownership rules as the others.
            var drOurs = (((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-dr-') === 0)) || ((typeof command.responseid === 'string') && (command.responseid.indexOf('invscanner-dr-') === 0)));
            if (!drOurs && (obj.devPending != null) && (obj.devPending[nodeid] != null) && (command.sessionid == null) && (command.responseid == null)) { drOurs = true; }
            if (drOurs) { obj.devHandleResponse(nodeid, command); return true; }
            // Software deploy sessions (v4.0.0): own prefix, same ownership rules as winget/OS.
            var swOurs = (((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-sw-') === 0)) || ((typeof command.responseid === 'string') && (command.responseid.indexOf('invscanner-sw-') === 0)));
            if (!swOurs && (obj.swPending != null) && (obj.swPending[nodeid] != null) && (command.sessionid == null) && (command.responseid == null)) { swOurs = true; }
            if (swOurs) { obj.swHandleResponse(nodeid, command); return true; }
            // OS update sessions (v3.5.0): own prefix, same ownership rules as winget.
            var osOurs = (((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-os-') === 0)) || ((typeof command.responseid === 'string') && (command.responseid.indexOf('invscanner-os-') === 0)));
            if (!osOurs && (obj.osPending[nodeid] != null) && (command.sessionid == null) && (command.responseid == null)) { osOurs = true; }
            if (osOurs) { obj.osHandleResponse(nodeid, command); return true; }
            // Answer to one of our update sessions (agent builds differ on whether the
            // reply carries sessionid, responseid or both - accept any prefix hit).
            var ours = (((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-wg-') === 0)) || ((typeof command.responseid === 'string') && (command.responseid.indexOf('invscanner-wg-') === 0)));
            // Session-less answers (some agent builds) are only accepted while a run is pending for
            // that node AND the reply carries no session field at all - a reply addressed to another
            // (browser) session is never taken over (v3.0.1).
            if (!ours && (obj.wgPending != null) && (obj.wgPending[nodeid] != null) && (command.sessionid == null) && (command.responseid == null)) { ours = true; }
            if (ours) {
                obj.wgHandleResponse(nodeid, command);
                return true; // consumed - the marker JSON is plugin-internal
            }
            return false;
        } else if ((command.action === 'msg') && (command.type === 'console')) {
            // Winget answers arriving on the console channel (some agent builds emit
            // runcommands output as console text): capture when a wg session is pending.
            // Packets chunk the output, so the answer line can span several packets -
            // text accumulates on the pending entry and is only consumed once the
            // payload is complete and parses (otherwise the runcommands reply or the
            // watchdog finishes the session).
            var swe = obj.swPending[nodeid];
            var swConsoleOurs = (command.sessionid == null) || ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-sw-') === 0));
            if ((typeof command.value === 'string') && (swe != null) && swConsoleOurs) {
                swe.cbuf = (typeof swe.cbuf === 'string' ? swe.cbuf : '') + command.value;
                if (swe.cbuf.length > 262144) swe.cbuf = swe.cbuf.substring(swe.cbuf.length - 131072);
                if (obj.wgPayloadFromTextB64(swe.cbuf, obj.SW_MARKER) != null) { obj.swHandleResponse(nodeid, { result: swe.cbuf }); return true; }
            }
            if ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-sw-') === 0)) {
                var swtext = String(command.value || '').substring(0, 200).replace(/[\r\n]+/g, ' ');
                if (swtext !== '') { obj.swLog(nodeid + ' - agent console: ' + swtext); }
            }
            // Device-reset answers on the console channel (some agent builds): buffer + consume when a
            // dr session is pending, and mirror dr session text into device-reset.log.
            var dre = (obj.devPending != null) ? obj.devPending[nodeid] : null;
            var drConsoleOurs = (command.sessionid == null) || ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-dr-') === 0));
            if ((typeof command.value === 'string') && (dre != null) && drConsoleOurs) {
                dre.cbuf = (typeof dre.cbuf === 'string' ? dre.cbuf : '') + command.value;
                if (dre.cbuf.length > 262144) dre.cbuf = dre.cbuf.substring(dre.cbuf.length - 131072);
                if (obj.wgPayloadFromTextB64(dre.cbuf, obj.DEV_MARKER) != null) { obj.devHandleResponse(nodeid, { result: dre.cbuf }); return true; }
            }
            if ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-dr-') === 0)) {
                var drtext = String(command.value || '').substring(0, 200).replace(/[\r\n]+/g, ' ');
                if (drtext !== '') { obj.devLog(nodeid + ' - agent console: ' + drtext); }
            }
            // Windows Update troubleshooter answers on the console channel (v4.6.0): buffer + consume
            // when a wu session is pending; mirror wu session text into wu-troubleshoot.log.
            var wue = (obj.wuPending != null) ? obj.wuPending[nodeid] : null;
            var wuConsoleOurs = (command.sessionid == null) || ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-wu-') === 0));
            if ((typeof command.value === 'string') && (wue != null) && wuConsoleOurs) {
                wue.cbuf = (typeof wue.cbuf === 'string' ? wue.cbuf : '') + command.value;
                if (wue.cbuf.length > 262144) wue.cbuf = wue.cbuf.substring(wue.cbuf.length - 131072);
                if (obj.wgPayloadFromTextB64(wue.cbuf, obj.WU_MARKER) != null) { obj.wuHandleResponse(nodeid, { result: wue.cbuf }); return true; }
            }
            if ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-wu-') === 0)) {
                var wutext = String(command.value || '').substring(0, 200).replace(/[\r\n]+/g, ' ');
                if (wutext !== '') { obj.wuLog(nodeid + ' - agent console: ' + wutext); }
            }
            // Force-restart / notice answers on the console channel (v4.7.0): buffer + consume when an rb
            // session is pending; mirror rb session text into device-reboot.log.
            var rbe = (obj.rbPending != null) ? obj.rbPending[nodeid] : null;
            var rbConsoleOurs = (command.sessionid == null) || ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-rb-') === 0));
            if ((typeof command.value === 'string') && (rbe != null) && rbConsoleOurs) {
                rbe.cbuf = (typeof rbe.cbuf === 'string' ? rbe.cbuf : '') + command.value;
                if (rbe.cbuf.length > 262144) rbe.cbuf = rbe.cbuf.substring(rbe.cbuf.length - 131072);
                if (obj.wgPayloadFromTextB64(rbe.cbuf, obj.RB_MARKER) != null) { obj.rbHandleResponse(nodeid, { result: rbe.cbuf }); return true; }
            }
            if ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-rb-') === 0)) {
                var rbtext = String(command.value || '').substring(0, 200).replace(/[\r\n]+/g, ' ');
                if (rbtext !== '') { obj.rbLog(nodeid + ' - agent console: ' + rbtext); }
            }
            // License answers on the console channel (v4.8.0): buffer + consume when a lic session is pending.
            var lice = (obj.licPending != null) ? obj.licPending[nodeid] : null;
            var licConsoleOurs = (command.sessionid == null) || ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-lic-') === 0));
            if ((typeof command.value === 'string') && (lice != null) && licConsoleOurs) {
                lice.cbuf = (typeof lice.cbuf === 'string' ? lice.cbuf : '') + command.value;
                if (lice.cbuf.length > 262144) lice.cbuf = lice.cbuf.substring(lice.cbuf.length - 131072);
                if (obj.wgPayloadFromTextB64(lice.cbuf, obj.LIC_MARKER) != null) { obj.licHandleResponse(nodeid, { result: lice.cbuf }); return true; }
            }
            // Local-users answers on the console channel (v5.7.0): same buffering rule as the license engine.
            var lue = (obj.luPending != null) ? obj.luPending[nodeid] : null;
            var luConsoleOurs = (command.sessionid == null) || ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-lu-') === 0));
            if ((typeof command.value === 'string') && (lue != null) && luConsoleOurs) {
                lue.cbuf = (typeof lue.cbuf === 'string' ? lue.cbuf : '') + command.value;
                if (lue.cbuf.length > 262144) lue.cbuf = lue.cbuf.substring(lue.cbuf.length - 131072);
                if (obj.wgPayloadFromTextB64(lue.cbuf, obj.LU_MARKER) != null) { obj.luHandleResponse(nodeid, { result: lue.cbuf }); return true; }
            }
            if ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-lu-') === 0)) {
                var lutext = String(command.value || '').substring(0, 200).replace(/[\r\n]+/g, ' ');
                if (lutext !== '') { obj.luLog(nodeid + ' - agent console: ' + lutext); }
            }
            // Syslog answers on the console channel (v5.8.0): buffer + consume when a sy session is pending.
            // NOTE: unlike the other engines this one does NOT mirror console text into its log - event text
            // can carry machine names and paths, and the plugin log stays counts-only.
            var sye = (obj.syPending != null) ? obj.syPending[nodeid] : null;
            var syConsoleOurs = (command.sessionid == null) || ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-sy-') === 0));
            if ((typeof command.value === 'string') && (sye != null) && syConsoleOurs) {
                sye.cbuf = (typeof sye.cbuf === 'string' ? sye.cbuf : '') + command.value;
                if (sye.cbuf.length > 262144) sye.cbuf = sye.cbuf.substring(sye.cbuf.length - 131072);
                if (obj.wgPayloadFromTextB64(sye.cbuf, obj.SY_MARKER) != null) { obj.syHandleResponse(nodeid, { result: sye.cbuf }); return true; }
            }
            // Network-settings answers on the console channel (v5.9.0): buffer + consume while a net session is
            // pending. Like the syslog engine this one does NOT mirror console text into its log - an SSID, an address
            // or a route is location-identifying, so the plugin log stays operation-kinds-and-counts only.
            var nete = (obj.netPending != null) ? obj.netPending[nodeid] : null;
            var netConsoleOurs = (command.sessionid == null) || ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-net-') === 0));
            if ((typeof command.value === 'string') && (nete != null) && netConsoleOurs) {
                nete.cbuf = (typeof nete.cbuf === 'string' ? nete.cbuf : '') + command.value;
                if (nete.cbuf.length > 262144) nete.cbuf = nete.cbuf.substring(nete.cbuf.length - 131072);
                if (obj.wgPayloadFromTextB64(nete.cbuf, obj.NET_MARKER) != null) { obj.netHandleResponse(nodeid, { result: nete.cbuf }); return true; }
            }
            // Scheduled-task answers on the console channel (v5.10.0): buffer + consume while a tsk session is
            // pending. Console text is NOT mirrored into the log here either - a task command can carry a token,
            // and whatever it printed is not the plugin's to keep.
            var tske = (obj.tskPending != null) ? obj.tskPending[nodeid] : null;
            var tskConsoleOurs = (command.sessionid == null) || ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-tsk-') === 0));
            if ((typeof command.value === 'string') && (tske != null) && tskConsoleOurs) {
                tske.cbuf = (typeof tske.cbuf === 'string' ? tske.cbuf : '') + command.value;
                if (tske.cbuf.length > 262144) tske.cbuf = tske.cbuf.substring(tske.cbuf.length - 131072);
                if (obj.wgPayloadFromTextB64(tske.cbuf, obj.TSK_MARKER) != null) { obj.tskHandleResponse(nodeid, { result: tske.cbuf }); return true; }
            }
            // Startup-program answers on the console channel (v6.1.0): buffer + consume while a sta session is pending.
            // Console text is not mirrored into the log here either - a startup command line can carry a path or an
            // account name that belongs to the device, not to a server-side log file.
            // Service answers on the console channel (v6.2.0): buffer + consume while a svc session is pending.
            // Console text is not mirrored into the log here either - a service binary path can carry a share name or a
            // token, and whatever a start/stop printed is not the plugin's to keep.
            var svce = (obj.svcPending != null) ? obj.svcPending[nodeid] : null;
            var svcConsoleOurs = (command.sessionid == null) || ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-svc-') === 0));
            if ((typeof command.value === 'string') && (svce != null) && svcConsoleOurs) {
                svce.cbuf = (typeof svce.cbuf === 'string' ? svce.cbuf : '') + command.value;
                if (svce.cbuf.length > 262144) svce.cbuf = svce.cbuf.substring(svce.cbuf.length - 131072);
                if (obj.wgPayloadFromTextB64(svce.cbuf, obj.SVC_MARKER) != null) { obj.svcHandleResponse(nodeid, { result: svce.cbuf }); return true; }
            }
            var stae = (obj.staPending != null) ? obj.staPending[nodeid] : null;
            var staConsoleOurs = (command.sessionid == null) || ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-sta-') === 0));
            if ((typeof command.value === 'string') && (stae != null) && staConsoleOurs) {
                stae.cbuf = (typeof stae.cbuf === 'string' ? stae.cbuf : '') + command.value;
                if (stae.cbuf.length > 262144) stae.cbuf = stae.cbuf.substring(stae.cbuf.length - 131072);
                if (obj.wgPayloadFromTextB64(stae.cbuf, obj.STA_MARKER) != null) { obj.staHandleResponse(nodeid, { result: stae.cbuf }); return true; }
            }
            // Share answers on the console channel (v6.3.0): buffer + consume while a sh session is pending.
            // Console text is not mirrored into the log here either - a share path names a person's folder and an
            // account name is not the plugin's to keep in a server-side file.
            var she = (obj.shPending != null) ? obj.shPending[nodeid] : null;
            var shConsoleOurs = (command.sessionid == null) || ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-sh-') === 0));
            if ((typeof command.value === 'string') && (she != null) && shConsoleOurs) {
                she.cbuf = (typeof she.cbuf === 'string' ? she.cbuf : '') + command.value;
                if (she.cbuf.length > 262144) she.cbuf = she.cbuf.substring(she.cbuf.length - 131072);
                if (obj.wgPayloadFromTextB64(she.cbuf, obj.SH_MARKER) != null) { obj.shHandleResponse(nodeid, { result: she.cbuf }); return true; }
            }
            // Policy answers on the console channel (v6.4.0): buffer + consume while a gp session is pending.
            // Console text is not mirrored into the log here either - a policy value can be a path or an account.
            var gpe = (obj.gpPending != null) ? obj.gpPending[nodeid] : null;
            var gpConsoleOurs = (command.sessionid == null) || ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-gp-') === 0));
            if ((typeof command.value === 'string') && (gpe != null) && gpConsoleOurs) {
                // v7.3.36: a block line of a large answer is collected on its own list and never enters the capped text
                // buffer below (that buffer keeps only the last 128 KB once it passes 256 KB, which cut a 2 MB answer)
                if (command.value.indexOf(obj.GP_BLOCK_MARKER) >= 0) {
                    gpe.blocks = gpe.blocks || [];
                    String(command.value).split('\n').forEach(function (l) { if (l.indexOf(obj.GP_BLOCK_MARKER) === 0) { gpe.blocks.push(l.replace(/\r$/, '')); } });
                    var gpj = obj.gpBlockJoin(gpe.blocks);
                    if (gpj.ok) { delete gpe.blocks; obj.gpHandleResponse(nodeid, { result: obj.GP_MARKER + gpj.text }); return true; }
                    return true;
                }
                gpe.cbuf = (typeof gpe.cbuf === 'string' ? gpe.cbuf : '') + command.value;
                if (gpe.cbuf.length > 262144) gpe.cbuf = gpe.cbuf.substring(gpe.cbuf.length - 131072);
                if (obj.wgPayloadFromTextB64(gpe.cbuf, obj.GP_MARKER) != null) { obj.gpHandleResponse(nodeid, { result: gpe.cbuf }); return true; }
            }
            // Restriction answers on the console channel (v6.5.0): buffer + consume while an sr session is
            // pending. Not mirrored into the log - a rule pattern names the programs an organisation restricts.
            var sre = (obj.srPending != null) ? obj.srPending[nodeid] : null;
            var srConsoleOurs = (command.sessionid == null) || ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-sr-') === 0));
            if ((typeof command.value === 'string') && (sre != null) && srConsoleOurs) {
                sre.cbuf = (typeof sre.cbuf === 'string' ? sre.cbuf : '') + command.value;
                if (sre.cbuf.length > 262144) sre.cbuf = sre.cbuf.substring(sre.cbuf.length - 131072);
                if (obj.wgPayloadFromTextB64(sre.cbuf, obj.SR_MARKER) != null) { obj.srHandleResponse(nodeid, { result: sre.cbuf }); return true; }
            }
            // Printer answers on the console channel (v6.7.0): buffer + consume while a pr session is
            // pending. Not mirrored into the log - a device URI or a driver path can name an address.
            var pre = (obj.prPending != null) ? obj.prPending[nodeid] : null;
            var prConsoleOurs = (command.sessionid == null) || ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-pr-') === 0));
            if ((typeof command.value === 'string') && (pre != null) && prConsoleOurs) {
                pre.cbuf = (typeof pre.cbuf === 'string' ? pre.cbuf : '') + command.value;
                if (pre.cbuf.length > 262144) pre.cbuf = pre.cbuf.substring(pre.cbuf.length - 131072);
                if (obj.wgPayloadFromTextB64(pre.cbuf, obj.PR_MARKER) != null) { obj.prHandleResponse(nodeid, { result: pre.cbuf }); return true; }
            }
            var wge = (obj.wgPending != null) ? obj.wgPending[nodeid] : null;
            var ose = obj.osPending[nodeid];
            var osConsoleOurs = (command.sessionid == null) || ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-os-') === 0));
            if ((typeof command.value === 'string') && (ose != null) && osConsoleOurs) {
                ose.cbuf = (typeof ose.cbuf === 'string' ? ose.cbuf : '') + command.value;
                if (ose.cbuf.length > 262144) ose.cbuf = ose.cbuf.substring(ose.cbuf.length - 131072);
                if (obj.wgPayloadFromTextB64(ose.cbuf, obj.OS_MARKER) != null) { obj.osHandleResponse(nodeid, { result: ose.cbuf }); return true; }
            }
            if ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-os-') === 0)) {
                var otext = String(command.value || '').substring(0, 200).replace(/[\r\n]+/g, ' ');
                if (otext !== '') { obj.osLog(nodeid + ' - agent console: ' + otext); }
            }
            // The agent's runcommands child echoes its output with sendConsoleText() WITHOUT a
            // sessionid (verified in meshcore.js), so only session-less console text or text on our
            // own wg session is buffered - console output of an admin's terminal session is left alone.
            var wgConsoleOurs = (command.sessionid == null) || ((typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-wg-') === 0));
            if ((typeof command.value === 'string') && (wge != null) && wgConsoleOurs) {
                wge.cbuf = (typeof wge.cbuf === 'string' ? wge.cbuf : '') + command.value;
                if (wge.cbuf.length > 262144) wge.cbuf = wge.cbuf.substring(wge.cbuf.length - 131072);
                if (obj.wgPayloadFromTextB64(wge.cbuf) != null) {
                    obj.wgLog(nodeid + ' - answer captured via console channel');
                    obj.wgHandleResponse(nodeid, { result: wge.cbuf });
                    return true;
                }
            }
            // Windows-update status responses come back as console text. They are
            // identified by the plugin's own sessionid prefix; when captured we
            // consume them and do NOT forward them to browser clients.
            if ((command.sessionid != null) && (typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-wg-') === 0)) {
                var ctext = String(command.value || '').substring(0, 200).replace(/[\r\n]+/g, ' ');
                if (ctext !== '') { obj.wgLog(nodeid + ' - agent console: ' + ctext); }
            }
            if ((command.sessionid != null) && (typeof command.sessionid === 'string') && (command.sessionid.indexOf('invscanner-') === 0)) {
                if (obj.pendingWinUpdates[nodeid] === true && obj.looksLikeWindowsUpdatesResponse(command.value)) {
                    obj.handleWindowsUpdatesResponse(nodeid, command.value);
                    return true; // consumed, suppress browser forwarding
                }
            }
        }
        return false;
    };

    /**
     * @brief Heuristic check that a console value looks like the result of the
     * agent's <code>winupdates</code> command, i.e. the "Pending Updates (N):"
     * summary produced by <code>getAvailableUpdates()</code>.
     * @param {*} value - The console value.
     * @returns {boolean} True if the value looks like a pending-updates summary.
     */
    obj.looksLikeWindowsUpdatesResponse = function (value) {
        try {
            if (typeof value !== 'string') return false;
            var t = value.trim();
            // The final/meaningful results (the "Checking for pending updates..."
            // interim message is deliberately NOT treated as a result).
            if (/^Pending Updates \(\d+\):/.test(t)) return true;
            if (/^No pending updates\./i.test(t)) return true;
            if (/^Windows updates not supported/.test(t)) return true;
        } catch (e) { }
        return false;
    };

    /**
     * @brief Whether a software response is expected for a node.
     * @param {string} nodeId - The node id.
     * @returns {boolean} True if a collection request is pending.
     */
    obj.hasPendingSoftware = function (nodeId) {
        return obj.pendingCollection[nodeId] === true;
    };

    /**
     * @brief Store the parsed Windows-update status for a node.
     * Parses the "Pending Updates (N):" console summary and stores the count.
     * @param {string} nodeId - The node id.
     * @param {string} value - The console text.
     */
    obj.handleWindowsUpdatesResponse = function (nodeId, value) {
        var updates = [];
        try {
            var text = String(value);
            var lines = text.split('\n');
            for (var i = 0; i < lines.length; i++) {
                var lm = lines[i].match(/^\s*\[\d+\]\s+(.*)$/);
                if (lm) {
                    var title = lm[1];
                    var sev = '';
                    var sM = title.match(/\[(.*)\]$/);
                    if (sM) { sev = sM[1]; title = title.substring(0, sM.index).trim(); }
                    var kbs = [];
                    var kbM = title.match(/KB\d+/gi);
                    if (kbM) { for (var k = 0; k < kbM.length; k++) { kbs.push(kbM[k]); } }
                    updates.push({ title: title, kbArticleIDs: kbs, severity: sev });
                }
            }
        } catch (e) { updates = []; }

        // Count only security-relevant updates (Critical / Important). Optional,
        // Moderate and unknown-severity updates are ignored to avoid false
        // positives from a single optional driver update.
        var sevRank = { 'critical': 2, 'important': 1 };
        var filtered = [];
        for (var u = 0; u < updates.length; u++) {
            var s = String(updates[u].severity || '').trim().toLowerCase();
            if (sevRank[s]) { filtered.push(updates[u]); }
        }
        var count = filtered.length;

        var key = obj.safeNodeDir(nodeId);
        obj.windowsUpdates[key] = { time: new Date().toISOString(), count: count, updates: filtered };
        obj.saveWindowsUpdates(nodeId, obj.windowsUpdates[key]);
        if (obj.pendingWinUpdates) { delete obj.pendingWinUpdates[nodeId]; }
        obj.debug('plugin:inventory_scanner', 'Collected Windows updates status:', count, 'critical/important pending for', nodeId);
    };

    /**
     * @brief Store the parsed software response for a node.
     * @param {string} nodeId - The node id.
     * @param {object} command - The response command (<code>value</code> is a JSON string).
     */
    obj.handleSoftwareResponse = function (nodeId, command) {
        delete obj.pendingCollection[nodeId];
        var apps = null, why = 'unrecognized answer';
        try {
            var raw = command.value;
            if (typeof raw === 'string') {
                var parsed = JSON.parse(raw);
                if (Array.isArray(parsed)) { apps = parsed; }
                else if ((parsed != null) && (typeof parsed === 'object') && Array.isArray(parsed.value)) { apps = parsed.value; }
                else if ((parsed != null) && (typeof parsed === 'object') && (parsed.error != null)) { why = 'agent error: ' + String(parsed.error).substring(0, 120); }
            } else if (Array.isArray(raw)) { apps = raw; }
        } catch (e) { apps = null; why = 'unparsable answer'; }
        // An error answer ("Denied", "Not supported", ...) must never overwrite the last good
        // inventory with an empty list - empty would read as "nothing installed" (v3.0.1).
        if (apps == null) {
            obj.debug('plugin:inventory_scanner', 'Software collection for', nodeId, 'not stored -', why);
            return;
        }
        if (apps.length > 20000) { apps = apps.slice(0, 20000); } // a device never has more; caps disk/memory use
        obj.softwareInventory[obj.safeNodeDir(nodeId)] = { time: new Date().toISOString(), apps: apps };
        obj.saveSoftwareInventory(nodeId, obj.softwareInventory[obj.safeNodeDir(nodeId)]);
        obj.debug('plugin:inventory_scanner', 'Collected', apps.length, 'software entries for', nodeId);
    };

    /**
     * @brief Schedule periodic live inventory collection.
     * Uses <code>collectIntervalMinutes</code> (default 1440 = daily); disabled if 0.
     */
    obj.scheduleInventoryCollection = function () {
        var cfg = obj.collectorConfig();
        if (cfg.intervalMinutes <= 0) { obj.debug('plugin:inventory_scanner', 'Live inventory collection is disabled (collectIntervalMinutes=0)'); return; }
        obj.debug('plugin:inventory_scanner', 'Live inventory collection every', cfg.intervalMinutes, 'minutes');
        var gen = obj.timerGen;
        // First pass shortly after startup (agents may need a moment to reconnect),
        // then keep collecting periodically.
        setTimeout(function () { if (obj.timerValid(gen)) { obj.collectAndReschedule(); } }, 20000);
    };

    /**
     * @brief Run one collection cycle and reschedule the next one after the interval.
     * @param {number} intervalMs - The delay in milliseconds before the next cycle.
     */
    obj.collectAndReschedule = function () {
        var gen = obj.timerGen;
        obj.collectAllOnline();
        // Re-read the config every cycle so settings saved in the UI take effect
        // without a restart; stop the chain if collection was disabled meanwhile.
        var intervalMs = obj.collectorConfig().intervalMinutes * 60 * 1000;
        if (intervalMs <= 0) { return; }
        obj.longTimeout(function () { if (obj.timerValid(gen)) { obj.collectAndReschedule(); } }, intervalMs);
    };

    /**
     * @brief Send collection commands to all currently online agents.
     * Asks each online agent for its installed software and (on Windows) its QFE patches.
     */
    obj.collectAllOnline = function () {
        try {
            var ws = obj.meshServer.webserver;
            if ((ws == null) || (ws.wsagents == null)) return;
            for (var nodeid in ws.wsagents) {
                var agent = ws.wsagents[nodeid];
                if (agent == null) continue;
                obj.collectNodeSequential(nodeid, agent);
            }
        } catch (e) {
            obj.debug('plugin:inventory_scanner', 'Error during inventory collection:', e.message);
        }
    };

    /**
     * @brief Send a software-collection command to a single agent.
     * @param {string} nodeId - The node id.
     * @param {object} agent - The agent websocket object.
     */
    obj.collectNodeSoftware = function (nodeId, agent) {
        try {
            if (typeof agent.send !== 'function') return;
            obj.pendingCollection[nodeId] = true;
            // Since MeshCentral commit cdc9582ada (2026-11-09) the agent refuses 'software'
            // commands without a numeric rights field. The server-side collector sends the least
            // value that permits the inventory read: Remote Control (8), NOT the full-admin mask -
            // uninstall types stay refused by the agent. Older agents ignore the field.
            agent.send(JSON.stringify({ action: 'software', type: 'installedapps', rights: 8, responseid: 'invscanner' }));
            // Clear the interest flag if no answer arrives (offline mid-request, old agent).
            setTimeout(function () { try { delete obj.pendingCollection[nodeId]; } catch (e) { } }, 120000);
        } catch (e) { delete obj.pendingCollection[nodeId]; }
    };

    /**
     * @brief Send a Windows-update status request to a single agent.
     * Uses the agent's console command <code>winupdates</code> (getAvailableUpdates),
     * which reports the number of missing/pending updates.
     * @param {string} nodeId - The node id.
     * @param {object} agent - The agent websocket object.
     */
    obj.collectNodeWindowsUpdates = function (nodeId, agent) {
        try {
            if (typeof agent.send !== 'function') return;
            if (obj.pendingWinUpdates == null) { obj.pendingWinUpdates = {}; }
            obj.pendingWinUpdates[nodeId] = true;
            // Clear the interest flag after a while if no answer arrives.
            setTimeout(function () { try { delete obj.pendingWinUpdates[nodeId]; } catch (e) { } }, 90000);
            // Sent through the agent's console-command channel with the console
            // rights bits (Remote Control 8 | Console 16 = 24) and a unique sessionid
            // so the response is identified and not delivered to any browser session.
            var sid = 'invscanner-' + obj.safeNodeDir(nodeId);
            var rights = 24;
            agent.send(JSON.stringify({ action: 'msg', type: 'console', value: 'winupdates', rights: rights, sessionid: sid }));
        } catch (e) { if (obj.pendingWinUpdates) { delete obj.pendingWinUpdates[nodeId]; } }
    };

    /**
     * @brief Collect software and then the Windows-update status for a single agent.
     * This avoids firing both (potentially expensive) agent commands at once and
     * helps keep per-client load low. The update check can take up to a minute.
     * @param {string} nodeId - The node id.
     * @param {object} agent - The agent websocket object.
     */
    obj.collectNodeSequential = function (nodeId, agent) {
        try {
            if ((nodeId == null) || (agent == null) || (typeof agent.send !== 'function')) return;
            obj.collectNodeSoftware(nodeId, agent);
            setTimeout(function () {
                obj.collectNodeWindowsUpdates(nodeId, agent);
            }, 1500);
        } catch (e) { }
    };

    /**
     * @brief Random stagger delay used when many agents reconnect at once
     * (e.g. right after a server restart). Spreads collection over several
     * minutes so the fleet is not queried as a single "thundering herd".
     * @returns {number} Delay in milliseconds (5s to 5min).
     */
    obj.staggerDelay = function () {
        return 5000 + Math.floor(Math.random() * ((5 * 60 * 1000) - 5000));
    };

    /**
     * @brief MeshCentral hook called once an agent core connection is stable
     * (i.e. the agent just came online). Collects software/patches immediately
     * so fresh data is available shortly after a device reconnects, instead of
     * waiting for the next periodic pass. The request is staggered randomly so a
     * fleet reconnecting after a server restart does not all get queried at once.
     * @param {object} agentObj - The meshagent object (has <code>dbNodeKey</code> and <code>send</code>).
     * @param {object} parent - The meshagent module object.
     */
    obj.hook_agentCoreIsStable = function (agentObj, parent) {
        try {
            if ((agentObj == null) || (agentObj.dbNodeKey == null)) return;
            try {
                var wgNode = agentObj.dbNodeKey;
                setTimeout(function () { try { obj.wgQueueNode(wgNode, 'connect'); } catch (e) { } }, obj.staggerDelay ? obj.staggerDelay() : 60000);
            } catch (e) { }
            try {
                // v7.1.0: group policy enforcement on connect - off unless the admin switched it on and chose the groups
                var peNode = agentObj.dbNodeKey;
                setTimeout(function () { try { obj.gpoOnConnect(peNode); } catch (e) { } }, obj.staggerDelay ? obj.staggerDelay() : 60000);
            } catch (e) { }
            try {
                // v4.0.0: "install as soon as the device is back" - run the queued deploy tasks.
                var swNode = agentObj.dbNodeKey;
                setTimeout(function () { try { obj.swOnNodeConnect(swNode); } catch (e) { } }, obj.staggerDelay ? obj.staggerDelay() : 60000);
            } catch (e) { }
            var cfg = obj.collectorConfig();
            if (cfg.collectOnAgentConnect === false) return;
            if (typeof agentObj.send !== 'function') return;
            // Let the agent fully settle, then spread the query over a random
            // window so a large fleet does not create a load spike on reconnect.
            setTimeout(function () {
                try { obj.collectNodeSequential(agentObj.dbNodeKey, agentObj); } catch (e) { }
            }, obj.staggerDelay());
        } catch (e) { }
    };
};
