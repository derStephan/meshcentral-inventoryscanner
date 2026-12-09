/**
 * @file inventoryscanner.js
 * @brief MeshCentral Inventory & Vulnerability Scanner plugin - ENTRY POINT.
 *
 * Provides:
 *  - CSV exports of hardware and software inventory via the device-list
 *    toolbar (buttons injected into MeshCentral's devicesbarbuttons slot) for the selected devices;
 *  - an offline NVD 2.0 CVE scanner;
 *  - a per-device-group vulnerability assessment admin panel
 *    (<code>pluginadmin.ashx?pin=inventoryscanner&action=show</code>) where the
 *    administrator rates every CVE found in a group. The rating is **group-wide**
 *    (applies to all devices in the group) and requires a mandatory comment.
 *  - printable reports, scheduled scans with notifications, a winget software
 *    updater, OS update/upgrade batches, software deployment, PC reset, force restart,
 *    the Windows Update troubleshooter, license collection and an optional
 *    asset-management push - implemented in lib/, see below.
 *
 * Only existing MeshCentral plugin/DB APIs are used. All actions are gated on a
 * full site administrator of the DEFAULT domain (<code>user.siteadmin === 0xFFFFFFFF</code>
 * and <code>user.domain === ''</code>). By default no inventory data leaves the server;
 * the only outbound data path is the optional, off-by-default asset-management connector.
 * Downloaded: the public NVD feeds, the maintained CPE and license tables and the
 * endoflife.date support dates.
 *
 * @author derStephan
 * @version 7.3.31
 *
 * Transparency: This plugin was created with the assistance of Qwen 3.6 27B and Qwen 3.8 Flash Next;
 * ongoing development is AI-assisted too (since v5.6.0 by Qwen 3.8 Max), all via opencode.
 * Audits: 2026-11-06 (NVIDIA Nemotron 3 550B A55B), 2026-11-11 (Claude Opus 5.5, v3.0.1), 2026-11-14 (Claude Opus 5.5, v4.3.0)
 * and 2026-11-25 (Claude Opus 5.5, v5.5.1) via opencode - see AUDIT.md.
 */

"use strict";

const fs = require('fs');
const path = require('path');

/**
 * Version of the CODE in this module, read ONCE when Node loads the module (v3.0.1).
 * pluginHandler.installPlugin re-requires the plugin after an upgrade, gets the CACHED old
 * module and creates a new instance from it; reading config.json per instance (pre-3.0.1)
 * made that instance report the new version, so the stale code was never noticed or reloaded.
 * This file stays the only reader of the manifest version: lib/ modules must use obj.PLUGIN_VERSION.
 */
var MODULE_CODE_VERSION = 'unknown';
try { MODULE_CODE_VERSION = JSON.parse(fs.readFileSync(path.join(__dirname, 'config.json'), 'utf8')).version || 'unknown'; } catch (ex) { }

/**
 * ARCHITECTURE (v3.5.1) - this file is ONLY the entry point: plugin identity, the on-disk
 * file layout and the wiring. Every feature area lives in its own lib/ module (one concern
 * per file, all of them small enough to read and review in one sitting):
 *
 *   lib/lifecycle.js        server_startup, plugin hot-swap after an upgrade, NVD self-heal
 *   lib/settings.js         settings overlay (scanner-settings.json) + Settings-tab handlers
 *   lib/assessments.js      group ratings + false-positive flags, their store and write handlers
 *   lib/nvd.js              NVD feed download/cache/load + download log
 *   lib/nvdindex.js         CVE index built from the feeds, CPE criteria parsing, version compare
 *   lib/cpetable.js         name -> CPE tables: maintained cpe-table.json (the only curated copy), custom UI rows;
 *                           since v5.6.0 a row may also carry its curated licenseType (SPDX id or
 *                           Proprietary / Freeware / Freeware (non-commercial))
 *   lib/matching.js         software name -> CPE resolution incl. automatic product-token matching, and
 *                           licenseTypeFor (the one resolver for that annotation)
 *   lib/oslifecycle.js      distro packages judged by the OS lifecycle (endoflife.date) + OS-EOL
 *   lib/osscan.js           OS -> CPE mapping and the OS CVE scan (Windows release CPEs + build)
 *   lib/inventory.js        stored software/patches + coexistence-aware pruning
 *   lib/collector.js        live inventory collection from agents via the routeAgentCommand hook
 *   lib/scheduling.js       scheduled group scans, notifications, long-timeout helper
 *   lib/winget.js           winget engine: script builder, transport, queue, replies, scheduling
 *   lib/winget-handlers.js  winget POST handlers (config, batch run, device status, packages)
 *   lib/osupdate.js         OS update / OS release upgrade engine + its handlers
 *   lib/devreset.js         per-device Windows PC reset (systemreset) + its handlers - one of the
 *                           TWO features that reboot a device on purpose (issue #4, v4.5.0)
 *   lib/wutroubleshoot.js   per-device Windows Update troubleshooter (issue #3, v4.6.0): read-only
 *                           diagnose + the WU-component-reset repairs, run directly, no reboot
 *   lib/devreboot.js        per-device force restart + user notice (issue #6, v4.7.0): the second
 *                           EXPLICIT reboot path (grace + message), Windows and Linux
 *   lib/license.js          license keys/info in the software CSV (issue #7, v4.8.0): a curated + remote +
 *                           custom rule table (name -> registry/file/WMI extraction), read-only collection per
 *                           Windows device (on demand, optionally scheduled since v5.2.0), stored locally and
 *                           added to the software CSV. Since v5.6.0 the Microsoft read also returns the license
 *                           TYPE and activation state (key channel, edition family, LicenseStatus) - still only
 *                           the last five characters of a key, never a decoded full product key
 *   lib/fleetindex.js       read-only fleet index for the two unified views (issue #8, v4.9.5): a distinct
 *                           software table and a per-device CVE count, built only from data already on this
 *                           server (stored software + the same matcher the CSV/reports use + winget + licenses);
 *                           no new agent command, no new outbound request
 *   lib/assetmgmt.js        OPTIONAL outbound connector to an external asset-management system (issue #5, v5.0.0):
 *                           pushes the already-aggregated hardware/software/vulnerability lists via REST. OFF by
 *                           default; https-only; credentials in the Settings (never echoed/logged). Generic JSON
 *                           body template + first-class presets for Jira and Snipe-IT. Server-side only - issues
 *                           NO agent command. The plugin's one outbound exit, deliberately configured.
 *   lib/swstore.js          deploy foundation: installer library, upload parts, task store,
 *                           staging in <filespath>/tmp, agentdownload cookie, name/arg quoting
 *   lib/swdeploy.js         deploy engine: install scripts, wget+runcommands dispatch,
 *                           reconnect queue, results and events
 *   lib/swdeploy-handlers.js deploy POST handlers (library, upload, server files, devices, tasks)
 *   lib/reports.js          panel scan aggregation + buildOverallReport + the two report routes
 *   lib/csv.js              CSV helpers, the shared node CSV builder, the export route
 *   lib/nodes.js            node/sysinfo helpers (fetch, group/host names, synthetic findings)
 *   lib/routes.js           pluginadmin.ashx GET/POST dispatch + admin/origin gate + log tailing
 *   lib/browser.js          functions exported to the browser + the device-list toolbar hook
 *
 * Each module exports <code>attach(obj)</code> and puts its functions, constants and state on
 * the shared plugin object, so:
 *  - every cross-module call is <code>obj.name(...)</code> and stays monkey-patchable
 *    (tools/test-plugin.js replaces members like obj.scanDeviceSoftware on purpose);
 *  - state is ALWAYS read from obj at call time - a module must never cache another module's
 *    member in a local variable;
 *  - the attach order below only matters for values read AT attach time (none do today);
 *  - lib/ modules must not use their own __dirname (it points at lib/) - use obj.pluginDir.
 */
const modules = [
    'lifecycle', 'settings', 'assessments', 'nvd', 'nvdindex', 'cpetable', 'matching', 'oslifecycle',
    'osscan', 'inventory', 'collector', 'scheduling', 'winget', 'winget-handlers', 'osupdate', 'devreset', 'wutroubleshoot', 'devreboot', 'license', 'localusers', 'syslogs', 'netsettings', 'tasksched', 'startup', 'services', 'shares', 'grouppolicy', 'softrestrict', 'printers', 'devtemplates', 'infocollection', 'byname', 'privacy', 'gpoeditor', 'fleetindex', 'assetmgmt',
    'swstore', 'swdeploy', 'swdeploy-handlers', 'clientlog',
    'reports', 'csv', 'nodes', 'routes', 'browser'
];

/**
 * @brief Plugin entry point.
 *
 * MeshCentral invokes this with the pluginHandler instance as <code>parent</code>.
 * <code>parent.parent</code> is the meshcentral server object.
 *
 * @param {object} parent - The pluginHandler instance.
 * @returns {object} The plugin object exposing MeshCentral hooks.
 */
module.exports.inventoryscanner = function (parent) {
    var obj = {};
    /** @type {object} Reference to the pluginHandler instance. */
    obj.parent = parent;
    /** @type {object} Reference to the meshcentral server object. */
    obj.meshServer = parent.parent;
    /** @type {object} Reference to the MeshCentral database. */
    obj.db = obj.meshServer.db;
    /** @type {function} MeshCentral debug logger. */
    obj.debug = obj.meshServer.debug;
    /** @type {string} Plugin short name used in the pluginadmin.ashx?pin= URL. */
    obj.shortName = 'inventoryscanner';
    /** @type {string} Folder this plugin is installed in; lib/, cpe-table.json and the plugin's
     *  data files live under it. lib/ modules must use this instead of their own __dirname. */
    obj.pluginDir = __dirname;
    /** @type {string} Version from the manifest beside this file - shown in the panel so stale
     *  deploys (new view, old server code) are visible at a glance. */
    obj.PLUGIN_VERSION = MODULE_CODE_VERSION;
    /** @type {number} Process-wide instance generation (shared across module reloads via global):
     *  only the newest instance may act on its timers - pluginHandler replaces instances on
     *  install/upgrade without telling the old one, whose timer chains would otherwise keep running. */
    global.__inventoryscannerInstanceGen = (global.__inventoryscannerInstanceGen || 0) + 1;
    obj.instanceGen = global.__inventoryscannerInstanceGen;
    /** @brief True while this object is the newest plugin instance in the process. */
    obj.isCurrentInstance = function () { return obj.instanceGen === global.__inventoryscannerInstanceGen; };
    /** @type {number} Timer generation; incremented on every settings save so old chained timers stop themselves. */
    obj.timerGen = 0;
    /** @brief A chained timer started under generation <code>gen</code> may still run. */
    obj.timerValid = function (gen) { return (gen === obj.timerGen) && obj.isCurrentInstance(); };

    /**
     * @brief Functions exported to the web UI (serialized into /pluginHandler.js).
     * @type {Array<string>}
     */
    obj.exports = ['inventoryCsv', 'openAssessment', 'onWebUIStartupEnd'];

    /** @type {number} First year of NVD coverage. */
    obj.FIRST_YEAR = 2002;

    // ---- File layout (the plugin's on-disk contract; everything below the MeshCentral datapath) ----
    /** @type {string} Directory for NVD data under the meshcentral datapath (survives restarts). */
    obj.nvdDataPath = path.join(obj.meshServer.datapath, 'nvd');
    /**
     * @brief Directory for the plugin's own live-collected inventory database.
     * Installed software and patch lists are NOT part of the MeshCentral sysinfo
     * document (meshagent.js leaves "save software into database" as an open TODO),
     * so this plugin collects them directly from the agents and stores them here.
     * Lives under the plugin folder inside the datapath, so it survives MeshCentral
     * updates and is fully independent of the core server.
     * @type {string}
     */
    obj.inventoryDataPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'data');
    /** @type {string} Path to the persisted group-wide assessment ratings file. */
    obj.assessmentsPath = path.join(obj.nvdDataPath, 'assessments.json');
    /** @type {string} Path to the persisted scheduled scan results file. */
    obj.scansPath = path.join(obj.nvdDataPath, 'scans.json');
    /** @type {string} Path to the user-customized CPE mapping entries (plugins/inventoryscanner/custom-cpe.json).
     * Entries added via the admin UI are persisted here and survive MeshCentral updates. */
    obj.customCpePath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'custom-cpe.json');
    /** @type {string} Path to the UI-managed scanner settings (plugins/inventoryscanner/scanner-settings.json).
     * Keys saved from the panel's Settings tab are persisted here and OVERRIDE the same keys in the
     * server's config.json; they take effect without a restart. config.json is never written by the plugin. */
    obj.pluginSettingsPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'scanner-settings.json');
    /** @type {string} Cache of the remotely maintained CPE mapping table (plugins/inventoryscanner/cpe-table.json). */
    obj.cpeTablePath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'cpe-table.json');
    /** @type {string} on-disk cache of the lifecycle data (lib/oslifecycle.js). */
    obj.osLifecyclePath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'os-lifecycle.json');
    /** @type {string} latest winget run results per node (state file, lib/winget.js). */
    obj.wingetResultsPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'winget-results.json');
    /** @type {string} append-only winget update log (shown in the UI, rotated at ~5 MB). */
    obj.wingetLogPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'winget-update.log');
    /** @type {string} last OS run per node (state file, lib/osupdate.js). */
    obj.osResultsPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'os-results.json');
    /** @type {string} OS update log (shown in the UI, rotated at ~5 MB). */
    obj.osLogPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'os-update.log');
    /** @type {string} Index of the installer library (v4.0.0, lib/swdeploy.js). */
    obj.swStorePath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'software.json');
    /** @type {string} Folder holding the stored installer files, one per id (lib/swdeploy.js). */
    obj.swFilesDir = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'software', 'files');
    /** @type {string} Folder holding in-progress chunked uploads (survives a server restart). */
    obj.swPartsDir = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'software', 'parts');
    /** @type {string} Deploy tasks incl. their per-device states (state file, lib/swdeploy.js). */
    obj.swTasksPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'deploy-tasks.json');
    /** @type {string} Software deploy log (shown in the UI, rotated at ~5 MB). */
    obj.swLogPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'software-deploy.log');
    /** @type {string} last probe/reset per Windows node (state file, lib/devreset.js, v4.5.0). */
    obj.devResultsPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'device-reset.json');
    /** @type {string} device-reset audit log (shown on the PC reset page, rotated at ~5 MB). */
    obj.devLogPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'device-reset.log');
    /** @type {string} last diagnose/repair per Windows node (state file, lib/wutroubleshoot.js, v4.6.0). */
    obj.wuResultsPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'wu-troubleshoot.json');
    /** @type {string} Windows Update troubleshooter log (rotated at ~5 MB). */
    obj.wuLogPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'wu-troubleshoot.log');
    /** @type {string} last restart/notice per device (state file, lib/devreboot.js, v4.7.0). */
    obj.rbResultsPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'device-reboot.json');
    /** @type {string} forced-restart / user-notice audit log (rotated at ~5 MB). */
    obj.rbLogPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'device-reboot.log');
    /** @type {string} on-disk cache of the remotely maintained license-extraction table (lib/license.js, v4.8.0). */
    obj.licenseCachePath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'license-table.json');
    /** @type {string} admin-edited license rules (plugins/inventoryscanner/license-custom.json). */
    obj.customLicensePath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'license-custom.json');
    /** @type {string} license collection audit log (the values themselves go to data/<node>/license.json). */
    obj.licenseLogPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'license-collection.log');
    /** @type {string} last local-users listing/run per device (state file, lib/localusers.js, v5.7.0). */
    obj.luResultsPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'local-users.json');
    /** @type {string} local-users audit log - outcomes only, NEVER a password (rotated at ~5 MB). */
    obj.luLogPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'local-users.log');
    /** @type {string} per-device admin-configured log file paths (lib/syslogs.js, v5.8.0). */
    obj.syCustomPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'syslog-custom.json');
    /** @type {string} syslog collection audit log - counts only, never event text (rotated at ~5 MB). */
    obj.syLogPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'syslog-collection.log');
    /** @type {string} last network-settings listing/run per device (state file, lib/netsettings.js, v5.9.0). */
    obj.netResultsPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'network-settings.json');
    /** @type {string} network-settings audit log - operation kinds and outcomes, never an address or a key. */
    obj.netLogPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'network-settings.log');
    /** @type {string} last scheduled-task listing/run per device (state file, lib/tasksched.js, v5.10.0). */
    obj.tskResultsPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'scheduled-tasks.json');
    /** @type {string} scheduled-task audit log - operations and confirmations, never a command line. */
    obj.tskLogPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'scheduled-tasks.log');
    /** @type {string} last startup-program listing/run per device (state file, lib/startup.js, v6.1.0). */
    obj.staResultsPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'startup-programs.json');
    /** @type {string} startup-program audit log - operations and outcomes (rotated at ~5 MB). */
    obj.staLogPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'startup-programs.log');
    /** @type {string} last service listing/run per device (state file, lib/services.js, v6.2.0). */
    obj.svcResultsPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'services.json');
    /** @type {string} service audit log - operations and outcomes (rotated at ~5 MB). */
    obj.svcLogPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'services.log');
    /** @type {string} last share listing/run per device (state file, lib/shares.js, v6.3.0). */
    obj.shResultsPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'shared-folders.json');
    /** @type {string} share audit log - operations, shares and outcomes (rotated at ~5 MB). */
    obj.shLogPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'shared-folders.log');
    /** @type {string} last group-policy state per device (state file, lib/grouppolicy.js, v6.4.0). */
    obj.gpResultsPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'group-policies.json');
    /** @type {string} policy audit log - operations, value names and outcomes, never a value (rotated ~5 MB). */
    obj.gpLogPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'group-policies.log');
    /** @type {string} last software-restriction state per device (state file, lib/softrestrict.js, v6.5.0). */
    obj.srResultsPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'software-restrictions.json');
    /** @type {string} restriction audit log - run kinds, operations and outcomes, never a rule pattern. */
    obj.srLogPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'software-restrictions.log');
    /** @type {string} the device templates themselves (state file, lib/devtemplates.js, v6.6.0). Server-wide: */
    /**              a template is a definition, not a per-device record. */
    obj.dtTemplatesPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'device-templates.json');
    /** @type {string} the last template run per device (state file, lib/devtemplates.js, v6.6.0). */
    obj.dtRunsPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'device-template-runs.json');
    /** @type {string} template audit log - template name, sections, op names, counts, actor. Never a value, a */
    /**              path, a rule pattern or a package argument (rotated at ~5 MB). */
    obj.dtLogPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'device-templates.log');
    /** @type {string} last printer state per device (state file, lib/printers.js, v6.7.0). */
    obj.prResultsPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'printers.json');
    /** @type {string} printer audit log - operations, printer names, outcomes. Never a device URI, a driver */
    /**              path, a share descriptor or a comment (rotated at ~5 MB). */
    obj.prLogPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'printers.log');
    /** @type {string} the last information-collection run per device (lib/infocollection.js, v6.8.0). */
    obj.icResultsPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'info-collection.json');
    /** @type {string} collection audit log - keys, states, counts, actor; never a value an engine read. */
    obj.icLogPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'info-collection.log');
    /** @type {string} by-name bulk audit log - source, operation, counts, actor (lib/byname.js, v6.9.0). */
    obj.bnLogPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'by-name.log');
    /** @type {string} last asset-management push per device (state file, lib/assetmgmt.js, v5.0.0). */
    obj.asResultsPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'asset-sync.json');
    /** @type {string} asset-management push log - status only, never a payload or a secret (rotated ~5 MB). */
    obj.asLogPath = path.join(obj.meshServer.datapath, 'plugins', 'inventoryscanner', 'asset-sync.log');

    // ---- Feature modules (the list at the top of this file documents who does what) ----
    modules.forEach(function (name) {
        require(path.join(obj.pluginDir, 'lib', name + '.js')).attach(obj);
    });

    return obj;
};
