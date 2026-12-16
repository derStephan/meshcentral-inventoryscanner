'use strict';
/**
 * @file tools/test-panel.js
 * @brief Executes the composed panel script (v6.0.0, issue #18) - the one check the other tools cannot do.
 *
 * Why this exists: `check.js` proves the panel script PARSES and that every function it calls is defined, and
 * `test-views.js` proves the rendered page contains the right markup. Neither one ever RUNS the code. But the
 * panel binds ~64 listeners at load time and renders 19 dialog branches from data shapes the server defines -
 * so the failure modes that matter most after a restructure are runtime ones:
 *   - a binding target that no longer exists throws at load and kills the WHOLE panel before any button works,
 *   - a branch renderer that reads `d.reset.modes.keepfiles` on an undefined object only fails when an admin
 *     opens exactly that branch,
 *   - an option that stopped applying to a platform silently disappears instead of explaining itself.
 * This tool runs the real script in Node's `vm` against a minimal DOM stub and then calls the renderers with
 * mock answers whose shapes are taken from the engines (lib/fleetindex.js, lib/localusers.js, lib/syslogs.js,
 * lib/netsettings.js, lib/tasksched.js, lib/startup.js). No dependencies, no network, no files written (so it needs no
 * tools/workdir.js scratch).
 *
 * The internals are reachable because the script is injected with an export hook just before its IIFE closes -
 * the panel itself is untouched.
 */

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.join(__dirname, '..');
let failures = 0;
function check(name, cond, extra) {
    if (cond) { console.log('PASS ' + name); }
    else { failures++; console.log('FAIL ' + name + (extra !== undefined ? ' -> ' + JSON.stringify(extra).substring(0, 200) : '')); }
}

// ---------- compose the panel script exactly the way check.js does ----------
const shell = fs.readFileSync(path.join(ROOT, 'views', 'assessment.handlebars'), 'utf8');
const scripts = require('./html-blocks').extractElements(shell, 'script');
if (scripts.blocks.length !== 1 || !scripts.complete) { console.log('FAIL the panel has no inline <script>, or it is not closed exactly once'); process.exit(1); }
const block = { 1: scripts.blocks[0] };
function inlinePartials(text, depth) {
    if (depth > 6) { return text; }
    return text.replace(/\{\{\s*>\s*([A-Za-z0-9_.\-/]+)\s*\}\}/g, function (all, name) {
        const f = path.join(ROOT, 'views', 'partials', name + '.handlebars');
        return fs.existsSync(f) ? inlinePartials(fs.readFileSync(f, 'utf8'), depth + 1) : all;
    });
}
let code = inlinePartials(block[1], 0).replace(/\{\{shortName\}\}/g, 'inventoryscanner');

// expose the internals to this test: inject right before the IIFE closes
const EXPORTS = ['peApp', 'peRender', 'peAdd', 'peSaveCore', 'peDirty', 'gpTreeHtml', 'gpedPoll', 'gpeditHtml', 'bkSelect', 'bkRun', 'gpWinAct', 'dlTree', 'dlBranchHtml', 'dlSelectBranch', 'dlRenderTree', 'dlCard', 'dlApp', 'dlBrUsers', 'dlMergeServerLogs', 'dlClientRuns', 'dlMergeClientLogs',
    'netIfPane', 'netRoutesPane', 'netWlanPane', 'tskWinPane', 'tskCronPane', 'tskTimersPane',
    'staPane', 'staMutable', 'staState', 'staWhere', 'svcWinPane', 'svcSysdPane', 'svcMayChange', 'svcStateText',
    'shWinPane', 'shNixPane', 'shMayChange', 'shPermCell',
    'gpLocalPane', 'gpGpoPane', 'gpSecPane', 'gpEditorPane', 'gpHitsHtml', 'gpKindText',
    'srSrpPane', 'srAlPane', 'srTestBox', 'srLevelWord', 'srModeWord', 'srSidText', 'srRightsNote', 'srFilterRows',
    'bkTree', 'bkExplain', 'dpData', 'dpRender', 'dpSelection', 'DL_DEVLOGS', 'drCheckText', 'drLastText', 'netIpNum',
    'netIfaceOptions', 'tskHex', 'syRenderEvents',
    'dtApp', 'dtSkeleton', 'DT_SKELETONS', 'dtEditorHtml', 'dtApplyHtml', 'dtFitWl',
    'prQueuePane', 'prPortsPane', 'prWhyNot', 'prStateText', 'prConfigText', 'prRightsNote', 'prFilterRows',
    'icPane', 'icAct', 'icLabel', 'icStateWord', 'icStateHtml', 'icStateTable', 'icFillBulk', 'icRenderIncludes', 'icIncludeField',
    'bnApp', 'bnSourcesOf', 'bnFiltered', 'bnDiffCell', 'bnIdNoteHtml', 'bnCountText', 'bnNamesHtml', 'bnNotByHtml',
    'bnExtraFields', 'bnOpBar', 'bnDevicesHtml', 'bnDetailsHtml', 'BN_BRANCH_NOTE', 'BN_SOURCE_LABELS',
    'pvPane', 'pvRowsHtml', 'pvGapHtml', 'pvExcludedHtml', 'pvStateWord', 'pvStateHtml', 'pvAllowed',
    'pvBulkGroupHtml', 'pvBulkControls', 'pvTicked',
    'pvCoverageHtml', 'pvCategoryListHtml', 'pvBrowseHtml', 'pvChosenValue'];
const hook = ';globalThis.__inv = { ' + EXPORTS.map(function (f) {
    return f + ': (typeof ' + f + ' !== "undefined" ? ' + f + ' : null)';
}).join(', ') + ' };';
const close = code.lastIndexOf('})();');
if (close < 0) { console.log('FAIL the panel script is not a single IIFE'); process.exit(1); }
code = code.slice(0, close) + hook + code.slice(close);

// ---------- the static ids the real markup provides ----------
const ids = {};
const viewFiles = [path.join(ROOT, 'views', 'assessment.handlebars')];
['panels', 'js'].forEach(function (d) {
    fs.readdirSync(path.join(ROOT, 'views', 'partials', d)).forEach(function (f) {
        viewFiles.push(path.join(ROOT, 'views', 'partials', d, f));
    });
});
viewFiles.forEach(function (f) {
    const t = fs.readFileSync(f, 'utf8');
    const re = /id="([A-Za-z0-9_]+)"/g; let m;
    while ((m = re.exec(t)) !== null) { ids[m[1]] = 1; }
});

// ---------- minimal DOM ----------
function makeEl(id, tag) {
    const el = {
        id: id || '', tagName: (tag || 'div').toUpperCase(), value: '', textContent: '', _html: '', className: '',
        checked: false, disabled: false, style: {}, options: [], files: [], children: [],
        setAttribute: function (k, v) { this['_attr_' + k] = String(v); },
        getAttribute: function (k) { return this['_attr_' + k] != null ? this['_attr_' + k] : null; },
        addEventListener: function (t, fn) { (this._l = this._l || {})[t] = fn; },
        querySelector: function () { return null; }, querySelectorAll: function () { return []; },
        appendChild: function (c) { this.children.push(c); return c; },
        closest: function () { return null; }, focus: function () { }, click: function () { },
        classList: { add: function () { }, remove: function () { }, toggle: function () { }, contains: function () { return false; } }
    };
    Object.defineProperty(el, 'innerHTML', {
        get: function () { return this._html; },
        set: function (v) { this._html = String(v == null ? '' : v); }
    });
    return el;
}
const cache = {};
const missingIds = [];
let lookup = function (id) {
    if (!(id in ids)) { if (missingIds.indexOf(id) < 0) { missingIds.push(id); } return null; }
    if (!cache[id]) { cache[id] = makeEl(id); }
    return cache[id];
};
const document = {
    getElementById: function (id) { return lookup(id); },
    querySelector: function () { return null; },
    querySelectorAll: function () { return []; },
    addEventListener: function () { },
    createElement: function (t) { return makeEl('', t); },
    body: makeEl('body', 'body')
};
const sandbox = {
    document: document, console: console,
    location: { hash: '', href: 'https://server/pluginadmin.ashx?pin=inventoryscanner&action=show' },
    navigator: { userAgent: 'node' },
    setTimeout: function () { return 0; }, clearTimeout: function () { }, setInterval: function () { return 0; }, clearInterval: function () { },
    fetch: function () { return Promise.reject(new Error('offline in the panel test')); },
    XMLHttpRequest: function () { this.open = function () { }; this.setRequestHeader = function () { }; this.send = function () { }; },
    FileReader: function () { }, Blob: function () { },
    URL: { createObjectURL: function () { return 'blob:x'; }, revokeObjectURL: function () { } },
    btoa: function (s) { return Buffer.from(s, 'binary').toString('base64'); },
    atob: function (s) { return Buffer.from(s, 'base64').toString('binary'); },
    CSS: { escape: function (s) { return s; } }, Intl: Intl, Uint8Array: Uint8Array, ArrayBuffer: ArrayBuffer,
    alert: function () { }, confirm: function () { return false; }, prompt: function () { return null; }
};
sandbox.window = sandbox;
sandbox.window.addEventListener = function () { };
sandbox.window.location = sandbox.location;
sandbox.window.confirm = sandbox.confirm;
sandbox.window.prompt = sandbox.prompt;
sandbox.window.localStorage = { getItem: function () { return null; }, setItem: function () { } };
sandbox.localStorage = sandbox.window.localStorage;
sandbox.globalThis = sandbox;
sandbox.self = sandbox;

// ---------- 1. the whole panel must survive loading ----------
try {
    vm.createContext(sandbox);
    vm.runInContext(code, sandbox, { timeout: 30000, filename: 'panel.js' });
    check('the composed panel script runs to completion (every load-time binding executed)', true);
} catch (e) {
    check('the composed panel script runs to completion (every load-time binding executed)', false,
        String((e && e.message) || e) + ' | ' + String((e && e.stack) || '').split(String.fromCharCode(10))[1]);
    console.log(String((e && e.stack) || '').split(String.fromCharCode(10)).slice(1, 5).join(String.fromCharCode(10)));
}
const inv = sandbox.__inv;
check('the export hook reached the panel internals', !!inv && typeof inv.dlTree === 'function');
check('no element the script touched at load time is missing from the markup', missingIds.length === 0, missingIds);
check('every function this test needs is defined in the panel',
    EXPORTS.filter(function (f) { return inv && inv[f] == null; }).length === 0,
    inv ? EXPORTS.filter(function (f) { return inv[f] == null; }) : 'no hook');
if (!inv || typeof inv.dlTree !== 'function') {
    console.log(failures === 0 ? String.fromCharCode(10) + 'test-panel: ALL PASSED' : String.fromCharCode(10) + 'test-panel: ' + failures + ' FAILURE(S)');
    process.exit(failures === 0 ? 0 : 1);
}

// ---------- 2. mock answers in the shapes the engines really return ----------
const WIN = {
    id: 'node//w1', host: 'win-host', given: 'Büro-PC 1', group: 'HQ', online: true, platform: 'windows',
    isWindows: true, os: 'Microsoft Windows 11 Pro', osState: 'available', target: '25H2', upgradable: true,
    osNote: '', cve: 3, cveSev: 'HIGH', license: 2, licenseBad: 1, users: 4, usersAdmin: 2, usersOrphan: 1,
    events: 12, eventsErr: 3, netIp: '10.0.2.224', netAdapters: 2, netAddresses: 4, netRoutes: 21, netWifis: 1,
    tskTasks: 199, tskOwn: 9, tskTotal: 199, tskDisabled: 1, tskFailed: 2, excluded: false,
    staEntries: 5, staDisabled: 2, staRunonce: 1, staUsers: 1, staSkipped: 3, staTime: '2026-11-03T10:00:00Z',
    svcTotal: 303, svcRunning: 127, svcStoppedAuto: 4, svcDisabled: 13, svcFailed: 0, svcTime: '2026-11-03T10:10:00Z',
    shTotal: 5, shOpen: 1, shWide: 0, shBroken: 0, shMaps: 1, shAdmin: false, shRunAs: 'SOCRAMETRICS\\herrmann', shTime: '2026-11-03T10:20:00Z',
    gpValues: 214, gpTotal: 214, gpMachine: 214, gpResolved: 57, gpUnknown: 157, gpLocalPol: false,
    gpDomain: 'socrametrics.erfurt', gpAdmin: false, gpRunAs: 'SOCRAMETRICS\\herrmann', gpGpos: 0, gpUpdateExit: '', gpTime: '2026-11-03T10:30:00Z',
    srCount: 12, srDisallowed: 3, srUnrestricted: 9, srDefault: '262144', srAl: 0, srAlDeny: 0, srAlMode: '',
    srAppid: 'Stopped', srAgent: true, srAdmin: false, srRunAs: 'SOCRAMETRICS\\herrmann', srTime: '2026-11-03T10:40:00Z', srError: '',
    appUpdates: 4, appOk: 2, appFailed: 1, usersLast: '2026-11-03T09:00:00Z', syTime: '2026-11-03T09:30:00Z',
    netTime: '2026-11-03T09:40:00Z', tskTime: '2026-11-03T09:50:00Z'
};
const LIN = Object.assign({}, WIN, {
    id: 'node//l1', platform: 'linux', isWindows: false, os: 'Ubuntu 24.04.3 LTS', given: 'Ubuntu-Server',
    tskTasks: 0, tskOwn: 0, tskCrons: 2, tskTimers: 1,
    staEntries: 2, staDisabled: 1, staRunonce: 0, staUsers: 2, staSkipped: 0,
    svcTotal: 2, svcRunning: 1, svcStoppedAuto: 0, svcDisabled: 0, svcFailed: 1,
    shTotal: 3, shOpen: 2, shWide: 0, shBroken: 1, shMaps: 0, shAdmin: true,
    gpValues: null, gpDomain: null, gpAdmin: null,
    srCount: null, srAl: 0, srAdmin: null, srAgent: null
});
const details = {
    device: WIN,
    hardware: { manufacturer: 'LENOVO', model: 'ThinkPad X1', serial: 'PF12345', cpu: 'Intel i7', memoryTotalText: '16 GB', gpus: ['Intel UHD'], storage: [{}, {}], bios: { version: 'N34ET' }, network: { ip: '10.0.2.224' } },
    findings: [{ id: 'CVE-2024-12345', severity: 'HIGH', software: 'Firefox', version: '120.0', status: 'CVE' }],
    coverage: [{ software: 'Acme Driver', status: 'drivers are not covered by CVE data' }],
    software: [{ name: 'Firefox', version: '120.0', licenseType: 'MPL-2.0' }],
    winget: { last: { time: '2026-11-01T10:00:00Z', dry: false }, rows: [{ name: 'Firefox', id: 'Mozilla.Firefox', from: '120.0', to: '121.0', state: 'failed', exit: -1978335189, log: '0x8A15000F' }], pending: null },
    os: { last: { state: 'ok', mode: 'update', time: '2026-11-01T10:00:00Z', platform: 'windows', installed: 3, found: 4 }, pending: null },
    wu: { kind: 'diag', state: 'ok', services: [{ name: 'wuauserv', status: 'Running' }], events: [] }, wuPending: null,
    rb: { kind: 'notify', state: 'sent', time: '2026-11-01T10:00:00Z', users: 'herrmann' }, rbPending: null,
    reset: { hasProbe: true, probe: { state: 'ok', systemreset: true, build: '26100', winre: 'enabled', bitlocker: 'off', domain: false, battery: false, onac: true, user: 'herrmann' }, modes: { clean: true, keepfiles: true }, last: { state: 'resetting', mode: 'keepfiles', time: '2026-10-01T10:00:00Z' } },
    license: { enabled: true, time: '2026-11-02T10:00:00Z', found: 3, ms: 2, msSummary: { total: 2, licensed: 1, notLicensed: 1, unknown: 0 }, msLicenses: [{ product: 'Windows 11 Pro', family: 'Windows-11', channel: 'OEM:DM', channelType: 'Retail', status: '5', statusText: 'notification mode', grace: '120', evalEnd: '' }] }
};
const lu = { data: { time: '2026-11-03T09:00:00Z', users: [{ name: 'Administrator', admin: true, builtin: true, enabled: true, lastLogon: '2026-11-02', profilePath: 'C:\\Users\\Administrator' }], profiles: [{ sid: 'S-1-5-21-1', name: 'Gross', path: 'C:\\Users\\Gross', loaded: false, dirMtime: '2026-01-01', orphan: false }] } };
const sy = { data: { time: '2026-11-03T09:30:00Z', events: [{ t: '2026-11-03 08:00', lvl: 'Error', src: 'DCOM', id: '10016', prov: 'Microsoft-Windows-DistributedCOM', msg: 'Für die Berechtigung wurde keine Freigabe erteilt.' }] }, custom: ['/var/log/syslog'], maxCustomFiles: 12 };
const net = { data: { time: '2026-11-03T09:40:00Z', listTime: '2026-11-03T09:40:00Z', adapters: [{ name: 'Ethernet', desc: 'Intel I219', status: 'Up', mac: 'B8-85-84', speed: '1 Gbps', ifIndex: 14, dhcp: true, isDefault: true }], addresses: [{ iface: 'Ethernet', ip: '10.0.2.224', prefix: 16, family: 'IPv4' }], routes: [{ dest: '0.0.0.0', prefixLen: 0, nextHop: '10.0.0.254', iface: 'Ethernet', metric: 0, isDefault: true }], dns: [{ iface: 'Ethernet', family: 'IPv4', servers: ['10.0.0.16'] }], wifis: [{ name: 'Büro WLAN', ssid: 'Büro WLAN', auth: 'WPA2PSK', cipher: 'AES', mode: 'auto', source: 'registry', connected: true }], results: [], networkManager: false } };
const tsk = { data: { time: '2026-11-03T09:50:00Z', listTime: '2026-11-03T09:50:00Z', tasks: [{ name: 'Backup nächtlich', path: '\\', state: 'Ready', enabled: true, isProtected: false, action: 'C:\\tools\\backup.exe', kind: 'execute', args: '--full', workdir: 'C:\\tools', actions: 1, runAs: 'SYSTEM', logonType: 'ServiceAccount', runLevel: 'Highest', triggers: 'daily', startBoundary: '2026-12-02 03:30', lastRun: '2026-12-01 03:30', nextRun: '2026-12-02 03:30', lastResult: '0', missed: 0 }, { name: 'Windows Update', path: '\\Microsoft\\Windows\\WindowsUpdate\\', state: 'Ready', enabled: true, isProtected: true, action: 'com-handler', kind: 'com-handler', triggers: 'generic', lastResult: '267011' }], crons: [{ name: 'backup', source: 'cron.d', user: 'root', schedule: '30 2 * * *', command: '/usr/local/bin/backup.sh', enabled: true, editable: true }, { name: 'etc-crontab', source: 'crontab', user: 'root', schedule: '*/5 * * * *', command: '/usr/lib/x', enabled: true, editable: false }], timers: [{ name: 'apt-daily.timer', last: 'n/a', next: 'Mon 2026-12-01', comment: 'apt-daily.service' }], total: 199, results: [] } };
// the four shapes a startup listing really produces, all measured on a real Windows 11: a machine Run entry
// whose state byte is 4 (measured ENABLED - its process runs), a per-user entry disabled through
// StartupApproved, a RunOnce entry (never mutable) and a Startup-folder shortcut with an Umlaut in its name
const staWin = {
    data: {
        time: '2026-11-03T10:00:00Z', listTime: '2026-11-03T10:00:00Z', platform: 'windows', users: 1, skippedUsers: 3,
        entries: [
            { kind: 'run', scope: 'machine', sid: '', user: '', name: 'SecurityHealth', command: 'C:\\WINDOWS\\system32\\SecurityHealthSystray.exe', path: '', state: 4, appr: 'Run', wow: false, enabled: true, hive: 'HKLM:\\' },
            { kind: 'run', scope: 'machine', sid: '', user: '', name: 'KeePass 2 PreLoad', command: '"C:\\Program Files\\KeePass 2\\KeePass.exe" --preload', path: '', state: -1, appr: 'Run', wow: false, enabled: true, hive: 'HKLM:\\' },
            { kind: 'run', scope: 'user', sid: 'S-1-5-21-1111-2222-3333-1118', user: 'PC\\alice', name: 'OneDrive', command: 'C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe /background', path: '', state: 3, appr: 'Run', wow: false, enabled: false, hive: 'Registry::HKEY_USERS\\S-1-5-21-1111-2222-3333-1118' },
            { kind: 'runonce', scope: 'machine', sid: '', user: '', name: 'msedge_cleanup_{56EB18F8}', command: 'C:\\Program Files (x86)\\Microsoft\\Edge\\setup.exe', path: '', state: -1, appr: '', wow: false, enabled: true, hive: 'HKLM:\\' },
            { kind: 'folder', scope: 'user', sid: 'S-1-5-21-1111-2222-3333-1118', user: 'PC\\alice', name: 'CLCL.exe - Verknüpfung.lnk', command: 'C:\\tools\\CLCL\\CLCL.exe', path: 'C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\CLCL.exe - Verknüpfung.lnk', state: 3, appr: 'StartupFolder', wow: false, enabled: false, hive: '' }
        ],
        results: [{ op: 'disable', target: 'OneDrive', ok: true, error: '' }], error: ''
    },
    pending: null
};
const staLin = {
    data: {
        time: '2026-11-03T10:00:00Z', listTime: '2026-11-03T10:00:00Z', platform: 'linux', users: 2, skippedUsers: 0,
        entries: [
            { kind: 'desktop', scope: 'system', sid: '', user: '', name: 'org.gnome.SettingsDaemon.desktop', title: 'GNOME Settings Daemon', command: '/usr/libexec/gsd', path: '/etc/xdg/autostart/org.gnome.SettingsDaemon.desktop', state: -1, appr: '', wow: false, enabled: true, editable: false },
            { kind: 'desktop', scope: 'user', sid: 'alice', user: 'alice', name: 'nextcloud.desktop', title: 'Nextcloud', command: '/usr/bin/nextcloud --background', path: '/home/alice/.config/autostart/nextcloud.desktop', state: -1, appr: '', wow: false, enabled: false, editable: true }
        ],
        results: [], error: ''
    },
    pending: null
};

// the four Windows service shapes the listing really reports, all measured on a real Windows 11: a normal
// automatic service, one that is automatic but NOT running (the interesting case), one whose configuration is
// not readable (StartMode Unknown - never changed), and the agent's own service (taboo on the device too)
const svcWin = {
    data: {
        time: '2026-11-03T10:10:00Z', listTime: '2026-11-03T10:10:00Z', platform: 'windows', total: 303, ownService: 'Mesh Agent',
        services: [
            { name: 'Spooler', displayName: 'Druckwarteschlange', description: 'Der Dienst verwaltet alle Druckaufträge.', state: 'Running', startMode: 'Auto', delayed: false, startName: 'LocalSystem', path: 'C:\\WINDOWS\\System32\\spoolsv.exe', pid: 2200, exitCode: 0, serviceType: 'Own Process', acceptStop: true, unknownConfig: false, dependents: 0, isOwn: false },
            { name: 'wuauserv', displayName: 'Windows Update', description: 'Windows Update', state: 'Stopped', startMode: 'Auto', delayed: true, startName: 'LocalSystem', path: 'C:\\WINDOWS\\system32\\svchost.exe -k netsvcs', pid: 0, exitCode: 1067, serviceType: 'Share Process', acceptStop: true, unknownConfig: false, dependents: 0, isOwn: false },
            { name: 'ALG', displayName: 'Gatewaydienst auf Anwendungsebene', description: '', state: 'Stopped', startMode: 'Manual', delayed: false, startName: 'LocalService', path: 'C:\\WINDOWS\\System32\\alg.exe', pid: 0, exitCode: 1077, serviceType: 'Own Process', acceptStop: true, unknownConfig: false, dependents: 0, isOwn: false },
            { name: 'LSM', displayName: 'Lokaler Sitzungs-Manager', description: '', state: 'Running', startMode: 'Unknown', delayed: false, startName: '', path: '', pid: 1648, exitCode: 0, serviceType: 'Share Process', acceptStop: false, unknownConfig: true, dependents: 0, isOwn: false },
            { name: 'Mesh Agent', displayName: 'Mesh Agent', description: 'MeshCentral agent', state: 'Running', startMode: 'Auto', delayed: false, startName: 'LocalSystem', path: '"C:\\Program Files\\Mesh Agent\\MeshAgent.exe" ', pid: 4516, exitCode: 0, serviceType: 'Own Process', acceptStop: true, unknownConfig: false, dependents: 0, isOwn: true }
        ],
        results: [{ op: 'disable', target: 'Spooler', ok: false, error: 'that is the service which runs this agent', note: '' }], error: ''
    },
    pending: null
};
const svcLin = {
    data: {
        time: '2026-11-03T10:10:00Z', listTime: '2026-11-03T10:10:00Z', platform: 'linux', total: 2, ownService: 'meshagent.service',
        services: [
            { name: 'ssh.service', displayName: 'ssh.service', description: 'OpenBSD Secure Shell server', state: 'active', sub: 'running', load: 'loaded', startMode: 'enabled', preset: 'enabled', path: '/lib/systemd/system/ssh.service', editable: false, isOwn: false },
            { name: 'backup.service', displayName: 'backup.service', description: 'Nightly backup', state: 'inactive', sub: 'failed', load: 'loaded', startMode: 'enabled', preset: 'enabled', path: '/etc/systemd/system/backup.service', editable: true, isOwn: false }
        ],
        results: [], error: ''
    },
    pending: null
};

// the shares of one Windows device, EXACTLY as the generated listing answered on the audit machine:
// four built-in administrative shares (no permissions of their own to change) and one ordinary share whose
// ACE gives Everyone full control - the red number. The agent there has no administrator rights (admin:false),
// the open files are denied to it, and two SIDs could not be named within the budget.
const shWin = {
    data: {
        "time": "2026-11-03T10:20:00Z",
        "listTime": "2026-11-03T10:20:00Z",
        "platform": "windows",
        "source": "smb",
        "total": 5,
        "users": 1,
        "skippedUsers": 0,
        "openError": "Zugriff verweigert ",
        "admin": false,
        "runAs": "SOCRAMETRICS\\herrmann",
        "unresolved": 2,
        "namesFromTableOnly": false,
        "shares": [
            {
                "name": "ADMIN$",
                "path": "C:\\WINDOWS",
                "description": "Remoteverwaltung",
                "provider": "smb",
                "kind": "disk",
                "state": "online",
                "special": true,
                "clustered": false,
                "hidden": true,
                "caching": "manual",
                "folderEnum": "unrestricted",
                "currentUsers": 0,
                "temporary": false,
                "perms": [
                    {
                        "sid": "S-1-5-32-544",
                        "name": "VORDEFINIERT\\Administratoren",
                        "allow": true,
                        "right": "full",
                        "mask": "0x10000000",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "S-1-5-32-551",
                        "name": "VORDEFINIERT\\Sicherungs-Operatoren",
                        "allow": true,
                        "right": "full",
                        "mask": "0x10000000",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "S-1-5-4",
                        "name": "NT-AUTORITÄT\\INTERAKTIV",
                        "allow": true,
                        "right": "full",
                        "mask": "0x10000000",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    }
                ],
                "permError": "",
                "ntfs": [
                    {
                        "sid": "S-1-3-0",
                        "name": "ERSTELLER-BESITZER",
                        "allow": true,
                        "right": "full",
                        "mask": "0x10000000",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "S-1-5-18",
                        "name": "NT-AUTORITÄT\\SYSTEM",
                        "allow": true,
                        "right": "full",
                        "mask": "0x10000000",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "S-1-5-18",
                        "name": "NT-AUTORITÄT\\SYSTEM",
                        "allow": true,
                        "right": "change",
                        "mask": "0x001301bf",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "S-1-5-32-544",
                        "name": "VORDEFINIERT\\Administratoren",
                        "allow": true,
                        "right": "full",
                        "mask": "0x10000000",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "S-1-5-32-544",
                        "name": "VORDEFINIERT\\Administratoren",
                        "allow": true,
                        "right": "change",
                        "mask": "0x001301bf",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "S-1-5-32-545",
                        "name": "VORDEFINIERT\\Benutzer",
                        "allow": true,
                        "right": "read",
                        "mask": "0xa0000000",
                        "inherited": false,
                        "open": false,
                        "wide": true
                    }
                ],
                "ntfsOwner": "NT SERVICE\\TrustedInstaller",
                "ntfsError": "",
                "pathExists": true,
                "openCount": 0,
                "openWho": [],
                "exposed": false,
                "wide": false,
                "editable": false
            },
            {
                "name": "C$",
                "path": "C:\\",
                "description": "Standardfreigabe",
                "provider": "smb",
                "kind": "disk",
                "state": "online",
                "special": true,
                "clustered": false,
                "hidden": true,
                "caching": "manual",
                "folderEnum": "unrestricted",
                "currentUsers": 0,
                "temporary": false,
                "perms": [
                    {
                        "sid": "S-1-5-32-544",
                        "name": "VORDEFINIERT\\Administratoren",
                        "allow": true,
                        "right": "full",
                        "mask": "0x10000000",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "S-1-5-32-551",
                        "name": "VORDEFINIERT\\Sicherungs-Operatoren",
                        "allow": true,
                        "right": "full",
                        "mask": "0x10000000",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "S-1-5-4",
                        "name": "NT-AUTORITÄT\\INTERAKTIV",
                        "allow": true,
                        "right": "full",
                        "mask": "0x10000000",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    }
                ],
                "permError": "",
                "ntfs": [
                    {
                        "sid": "S-1-5-11",
                        "name": "NT-AUTORITÄT\\Authentifizierte Benutzer",
                        "allow": true,
                        "right": "change",
                        "mask": "0x00000004",
                        "inherited": false,
                        "open": false,
                        "wide": true
                    },
                    {
                        "sid": "S-1-5-11",
                        "name": "NT-AUTORITÄT\\Authentifizierte Benutzer",
                        "allow": true,
                        "right": "change",
                        "mask": "0xe0010000",
                        "inherited": false,
                        "open": false,
                        "wide": true
                    },
                    {
                        "sid": "S-1-5-18",
                        "name": "NT-AUTORITÄT\\SYSTEM",
                        "allow": true,
                        "right": "full",
                        "mask": "0x001f01ff",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "S-1-5-32-544",
                        "name": "VORDEFINIERT\\Administratoren",
                        "allow": true,
                        "right": "full",
                        "mask": "0x001f01ff",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "S-1-5-32-545",
                        "name": "VORDEFINIERT\\Benutzer",
                        "allow": true,
                        "right": "read",
                        "mask": "0x001200a9",
                        "inherited": false,
                        "open": false,
                        "wide": true
                    },
                    {
                        "sid": "S-1-15-3-65536-1888954469-739942743-1668119174-2468466756-4239452838-1296943325-355587736-700089176",
                        "name": "",
                        "allow": true,
                        "right": "read",
                        "mask": "0x001000a1",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    }
                ],
                "ntfsOwner": "NT SERVICE\\TrustedInstaller",
                "ntfsError": "",
                "pathExists": true,
                "openCount": 0,
                "openWho": [],
                "exposed": false,
                "wide": false,
                "editable": false
            },
            {
                "name": "D$",
                "path": "D:\\",
                "description": "Standardfreigabe",
                "provider": "smb",
                "kind": "disk",
                "state": "online",
                "special": true,
                "clustered": false,
                "hidden": true,
                "caching": "manual",
                "folderEnum": "unrestricted",
                "currentUsers": 0,
                "temporary": false,
                "perms": [
                    {
                        "sid": "S-1-5-32-544",
                        "name": "VORDEFINIERT\\Administratoren",
                        "allow": true,
                        "right": "full",
                        "mask": "0x10000000",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "S-1-5-32-551",
                        "name": "VORDEFINIERT\\Sicherungs-Operatoren",
                        "allow": true,
                        "right": "full",
                        "mask": "0x10000000",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "S-1-5-4",
                        "name": "NT-AUTORITÄT\\INTERAKTIV",
                        "allow": true,
                        "right": "full",
                        "mask": "0x10000000",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    }
                ],
                "permError": "",
                "ntfs": [
                    {
                        "sid": "S-1-5-11",
                        "name": "NT-AUTORITÄT\\Authentifizierte Benutzer",
                        "allow": true,
                        "right": "change",
                        "mask": "0xe0010000",
                        "inherited": false,
                        "open": false,
                        "wide": true
                    },
                    {
                        "sid": "S-1-5-11",
                        "name": "NT-AUTORITÄT\\Authentifizierte Benutzer",
                        "allow": true,
                        "right": "change",
                        "mask": "0x001301bf",
                        "inherited": false,
                        "open": false,
                        "wide": true
                    },
                    {
                        "sid": "S-1-5-18",
                        "name": "NT-AUTORITÄT\\SYSTEM",
                        "allow": true,
                        "right": "full",
                        "mask": "0x001f01ff",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "S-1-5-18",
                        "name": "NT-AUTORITÄT\\SYSTEM",
                        "allow": true,
                        "right": "full",
                        "mask": "0x10000000",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "S-1-5-32-544",
                        "name": "VORDEFINIERT\\Administratoren",
                        "allow": true,
                        "right": "full",
                        "mask": "0x10000000",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "S-1-5-32-544",
                        "name": "VORDEFINIERT\\Administratoren",
                        "allow": true,
                        "right": "full",
                        "mask": "0x001f01ff",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    }
                ],
                "ntfsOwner": "SOCRAMETRICS\\herrmann",
                "ntfsError": "",
                "pathExists": true,
                "openCount": 0,
                "openWho": [],
                "exposed": false,
                "wide": false,
                "editable": false
            },
            {
                "name": "IPC$",
                "path": "",
                "description": "Remote-IPC",
                "provider": "smb",
                "kind": "ipc",
                "state": "online",
                "special": true,
                "clustered": false,
                "hidden": true,
                "caching": "manual",
                "folderEnum": "unrestricted",
                "currentUsers": 0,
                "temporary": false,
                "perms": [
                    {
                        "sid": "S-1-5-32-544",
                        "name": "VORDEFINIERT\\Administratoren",
                        "allow": true,
                        "right": "full",
                        "mask": "0x10000000",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "S-1-5-32-551",
                        "name": "VORDEFINIERT\\Sicherungs-Operatoren",
                        "allow": true,
                        "right": "full",
                        "mask": "0x10000000",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "S-1-5-4",
                        "name": "NT-AUTORITÄT\\INTERAKTIV",
                        "allow": true,
                        "right": "full",
                        "mask": "0x10000000",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    }
                ],
                "permError": "",
                "ntfs": [],
                "ntfsOwner": "",
                "ntfsError": "this share has no folder on this device",
                "pathExists": false,
                "openCount": 0,
                "openWho": [],
                "exposed": false,
                "wide": false,
                "editable": false
            },
            {
                "name": "Users",
                "path": "C:\\Users",
                "description": "",
                "provider": "smb",
                "kind": "disk",
                "state": "online",
                "special": false,
                "clustered": false,
                "hidden": false,
                "caching": "manual",
                "folderEnum": "accessbased",
                "currentUsers": 0,
                "temporary": false,
                "perms": [
                    {
                        "sid": "S-1-5-32-544",
                        "name": "VORDEFINIERT\\Administratoren",
                        "allow": true,
                        "right": "full",
                        "mask": "0x001f01ff",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "S-1-1-0",
                        "name": "Jeder",
                        "allow": true,
                        "right": "full",
                        "mask": "0x001f01ff",
                        "inherited": false,
                        "open": true,
                        "wide": false
                    }
                ],
                "permError": "",
                "ntfs": [
                    {
                        "sid": "S-1-1-0",
                        "name": "Jeder",
                        "allow": true,
                        "right": "read",
                        "mask": "0xa0000000",
                        "inherited": false,
                        "open": true,
                        "wide": false
                    },
                    {
                        "sid": "S-1-1-0",
                        "name": "Jeder",
                        "allow": true,
                        "right": "read",
                        "mask": "0x001200a9",
                        "inherited": false,
                        "open": true,
                        "wide": false
                    },
                    {
                        "sid": "S-1-5-18",
                        "name": "NT-AUTORITÄT\\SYSTEM",
                        "allow": true,
                        "right": "full",
                        "mask": "0x001f01ff",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "S-1-5-32-544",
                        "name": "VORDEFINIERT\\Administratoren",
                        "allow": true,
                        "right": "full",
                        "mask": "0x001f01ff",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "S-1-5-32-545",
                        "name": "VORDEFINIERT\\Benutzer",
                        "allow": true,
                        "right": "read",
                        "mask": "0x001200a9",
                        "inherited": false,
                        "open": false,
                        "wide": true
                    },
                    {
                        "sid": "S-1-5-32-545",
                        "name": "VORDEFINIERT\\Benutzer",
                        "allow": true,
                        "right": "read",
                        "mask": "0xa0000000",
                        "inherited": false,
                        "open": false,
                        "wide": true
                    }
                ],
                "ntfsOwner": "NT-AUTORITÄT\\SYSTEM",
                "ntfsError": "",
                "pathExists": true,
                "openCount": 0,
                "openWho": [],
                "exposed": true,
                "wide": false,
                "editable": true
            }
        ],
        "maps": [
            {
                "drive": "Y",
                "remote": "\\\\10.0.0.16\\data",
                "user": "SOCRAMETRICS\\herrmann",
                "account": ""
            }
        ],
        "results": [
            {
                "op": "delete",
                "target": "C$",
                "ok": false,
                "error": "C$ is a built-in administrative share - Windows recreates it on every boot, so it is never changed or removed",
                "note": ""
            },
            {
                "op": "grant",
                "target": "Users",
                "ok": false,
                "error": "this agent runs as SOCRAMETRICS\\herrmann without administrator rights - Windows refuses every change to a share, so nothing was written",
                "note": ""
            }
        ]
    },
    pending: null
};

const shLin = {
    data: {
        "time": "2026-11-03T10:20:00Z",
        "listTime": "2026-11-03T10:20:00Z",
        "platform": "linux",
        "source": "",
        "total": 3,
        "shares": [
            {
                "name": "team",
                "path": "/srv/team",
                "description": "Team-Freigabe",
                "provider": "samba",
                "kind": "disk",
                "state": "running",
                "special": false,
                "clustered": false,
                "hidden": false,
                "readonly": "no",
                "writeList": "@dev",
                "validUsers": "alice bob",
                "guest": "yes",
                "hostsAllow": "10.0.0.0/24",
                "editable": false,
                "pathExists": true,
                "exposed": true,
                "perms": [
                    {
                        "sid": "",
                        "name": "alice",
                        "allow": true,
                        "right": "change",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "",
                        "name": "bob",
                        "allow": true,
                        "right": "change",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "",
                        "name": "guest (no sign-in)",
                        "allow": true,
                        "right": "full",
                        "inherited": false,
                        "open": true,
                        "wide": false
                    }
                ]
            },
            {
                "name": "backup",
                "path": "/srv/backup",
                "description": "",
                "provider": "samba",
                "kind": "disk",
                "state": "running",
                "special": false,
                "clustered": false,
                "hidden": false,
                "readonly": "yes",
                "writeList": "",
                "validUsers": "",
                "guest": "",
                "hostsAllow": "",
                "editable": false,
                "pathExists": true,
                "exposed": false,
                "perms": []
            },
            {
                "name": "invdata",
                "path": "/srv/data",
                "description": "",
                "provider": "nfs",
                "kind": "disk",
                "state": "running",
                "special": false,
                "clustered": false,
                "hidden": false,
                "guest": "",
                "clients": "10.0.0.0/24 *(ro,sync)",
                "editable": true,
                "pathExists": false,
                "exposed": true,
                "perms": [
                    {
                        "sid": "",
                        "name": "10.0.0.0/24",
                        "allow": true,
                        "right": "read",
                        "inherited": false,
                        "open": false,
                        "wide": false
                    },
                    {
                        "sid": "",
                        "name": "*",
                        "allow": true,
                        "right": "read",
                        "inherited": false,
                        "open": true,
                        "wide": false
                    }
                ]
            }
        ],
        "maps": [],
        "results": [],
        "samba": "running",
        "nfsd": "running",
        "admin": true,
        "error": ""
    },
    pending: null
};

// the policy state of one Windows device, EXACTLY as the generated listing and the ADMX search answered on
// the audit machine: 214 values of which 57 are declared by a definition of that device, a domain member
// whose event log a standard account may not query, an agent without administrator rights, and the two
// refusals a write attempt really produced.
const gpWin = {
    data: {
        "time": "2026-11-03T10:30:00Z",
        "listTime": "2026-11-03T10:30:00Z",
        "platform": "windows",
        "kind": "list",
        "total": 214,
        "machine": 214,
        "user": 0,
        "admxFiles": 224,
        "admxPolicies": 3562,
        "admxError": "",
        "admin": false,
        "runAs": "SOCRAMETRICS\\herrmann",
        "domain": {
            "joined": true,
            "name": "socrametrics.erfurt",
            "workgroup": ""
        },
        "localPol": {
            "machine": {
                "exists": false,
                "size": 0,
                "time": ""
            },
            "user": {
                "exists": false,
                "size": 0,
                "time": ""
            },
            "gptini": ""
        },
        "lastApply": [],
        "eventLog": {
            "enabled": false,
            "records": 0
        },
        "eventError": "the GroupPolicy event log could not be queried: an unauthorized operation was attempted",
        "values": [
            {
                "hive": "hklm",
                "path": "SOFTWARE\\Policies\\Microsoft\\Windows\\AppCompat",
                "name": "DisableInventory",
                "kind": "DWord",
                "value": "1",
                "policy": "AppCompatTurnOffProgramInventory",
                "admx": "AppCompat.admx",
                "pclass": "Machine"
            },
            {
                "hive": "hklm",
                "path": "SOFTWARE\\Policies\\Microsoft\\Dsh",
                "name": "AllowNewsAndInterests",
                "kind": "DWord",
                "value": "0",
                "policy": "AllowNewsAndInterests",
                "admx": "NewsAndInterests.admx",
                "pclass": "Machine"
            },
            {
                "hive": "hklm",
                "path": "SOFTWARE\\Policies\\Microsoft\\Windows\\SomethingOdd",
                "name": "MysteryValue",
                "kind": "String",
                "value": "C:\\tools\\odd.exe",
                "policy": "",
                "admx": "",
                "pclass": ""
            },
            {
                "hive": "hklm",
                "path": "SOFTWARE\\Policies\\Microsoft\\Windows\\VeryLong",
                "name": "LongText",
                "kind": "MultiString",
                "value": "one | two | three",
                "policy": "",
                "admx": "",
                "pclass": ""
            }
        ],
        "admxQuery": "onedrive",
        "admxLang": "de-DE",
        "admxMatched": 7,
        "admxTime": "2026-11-03T10:31:00Z",
        "admxHits": [
            {
                "name": "PreventOnedriveFileSync",
                "display": "Verwendung von OneDrive für die Dateispeicherung verhindern",
                "admx": "SkyDrive.admx",
                "pclass": "Machine",
                "key": "Software\\Policies\\Microsoft\\Windows\\OneDrive",
                "valueNames": [
                    "DisableFileSyncNGSC"
                ],
                "listOn": "",
                "listOff": "",
                "options": [
                    {
                        "id": "OneDriveSetting",
                        "kind": "boolean",
                        "valueName": "DisableFileSyncNGSC",
                        "implied": true,
                        "values": [
                            {
                                "label": "enabled",
                                "value": "1"
                            },
                            {
                                "label": "disabled",
                                "value": "0"
                            }
                        ]
                    }
                ]
            },
            {
                "name": "PreventOneDriveFileSyncOnMeteredNetwork",
                "display": "Synchronisierung über getaktete Verbindungen verhindern",
                "admx": "SkyDrive.admx",
                "pclass": "Machine",
                "key": "Software\\Policies\\Microsoft\\Windows\\OneDrive",
                "valueNames": [
                    "DisableMeteredNetworkFileSync"
                ],
                "listOn": "",
                "listOff": "",
                "options": [
                    {
                        "id": "Metered",
                        "kind": "enum",
                        "valueName": "DisableMeteredNetworkFileSync",
                        "implied": false,
                        "values": [
                            {
                                "label": "alle getakteten Verbindungen blockieren",
                                "value": "0"
                            },
                            {
                                "label": "nur beim Roaming blockieren",
                                "value": "1"
                            }
                        ]
                    }
                ]
            }
        ],
        "gpos": [
            {
                "name": "Richtlinien der lokalen Gruppe",
                "path": "LocalGPO",
                "enabled": "true",
                "isValid": "true",
                "filterAllowed": "true",
                "accessDenied": "false",
                "somPath": "Local",
                "appliedOrder": "0",
                "linkEnabled": "true",
                "noOverride": "false"
            },
            {
                "name": "{31B2F340-016D-11D2-945F-00C04FB984F9}",
                "path": "{31B2F340-016D-11D2-945F-00C04FB984F9}socrametrics.erfurt",
                "enabled": "",
                "isValid": "false",
                "filterAllowed": "false",
                "accessDenied": "false",
                "somPath": "socrametrics.erfurt",
                "appliedOrder": "0",
                "linkEnabled": "true",
                "noOverride": "false"
            }
        ],
        "cses": [
            {
                "id": "{00000000-0000-0000-0000-000000000000}",
                "name": "",
                "begin": "2026-12-02T11:30:14",
                "end": "2026-12-02T11:30:35",
                "error": "0"
            }
        ],
        "gpoReadTime": "2026-12-02T11:49:25Z",
        "gpoScope": "computer",
        "gpoSlowLink": false,
        "gpoDomain": "socrametrics.erfurt",
        "gpoExit": 0,
        "gpoMs": 45219,
        "gpoOutput": "",
        "gpoError": "",
        "gpoTime": "2026-12-02T11:49:25Z",
        "updateExit": 0,
        "updateOutput": "Die Aktualisierung der Computerrichtlinie wurde erfolgreich abgeschlossen.",
        "updateMs": 75364,
        "rebootPending": false,
        "updateTime": "2026-11-03T10:35:00Z",
        "results": [
            {
                "op": "set",
                "target": "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\OneDrive :: DisableFileSyncNGSC",
                "ok": false,
                "error": "this agent runs as SOCRAMETRICS\\herrmann without administrator rights - Windows refuses a write to a policy key, so nothing was changed",
                "note": ""
            },
            {
                "op": "remove",
                "target": "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Nope :: X",
                "ok": false,
                "error": "this value is not there - read the policies again",
                "note": ""
            }
        ],
        "error": ""
    },
    pending: null
};

// the restriction state of one Windows device, EXACTLY as the generated listing, test and apply scripts
// answered on the audit machine, shaped through obj.srShape (so the mock is what sr_get really serves):
// twelve SRP rules in three groups - a UNC rule with an administrative share, a bare-name rule that matches
// in EVERY folder, a hash rule with its SHA256 subkey and the multi-line file name Windows stored, and three
// Disallowed rules with their German descriptions; NO AppLocker rule and a LOCAL policy an ordinary account
// may not read (E_ACCESSDENIED); a stopped AppID service; three tested programs (one blocked, one allowed,
// one that does not exist); and the four refusals a real write attempt produced.
const srWin = {
    data: {
        "time": "2026-11-03T10:40:00Z",
        "kind": "apply",
        "platform": "windows",
        "admin": false,
        "runAs": "SOCRAMETRICS\\herrmann",
        "agentPath": "C:\\Program Files\\Mesh Agent\\MeshAgent.exe",
        "results": [
            {
                "op": "al_add_path",
                "target": "AppLocker exe -> al_add_path",
                "ok": false,
                "error": "the LOCAL AppLocker policy could not be read (Zugriff verweigert (Ausnahme von HRESULT: 0x80070005 (E_ACCESSDENIED))), so it is not changed - replacing rules this plugin has not seen would be a guess",
                "note": ""
            },
            {
                "op": "al_add_publisher",
                "target": "AppLocker exe -> al_add_publisher",
                "ok": false,
                "error": "the LOCAL AppLocker policy could not be read (Zugriff verweigert (Ausnahme von HRESULT: 0x80070005 (E_ACCESSDENIED))), so it is not changed - replacing rules this plugin has not seen would be a guess",
                "note": ""
            },
            {
                "op": "al_add_hash",
                "target": "AppLocker exe -> al_add_hash",
                "ok": false,
                "error": "the LOCAL AppLocker policy could not be read (Zugriff verweigert (Ausnahme von HRESULT: 0x80070005 (E_ACCESSDENIED))), so it is not changed - replacing rules this plugin has not seen would be a guess",
                "note": ""
            },
            {
                "op": "al_del",
                "target": "AppLocker exe -> al_del",
                "ok": false,
                "error": "the LOCAL AppLocker policy could not be read (Zugriff verweigert (Ausnahme von HRESULT: 0x80070005 (E_ACCESSDENIED))), so it is not changed - replacing rules this plugin has not seen would be a guess",
                "note": ""
            }
        ],
        "tests": [
            {
                "file": "C:\\Program Files\\Mesh Agent\\MeshAgent.exe",
                "exists": true,
                "alDecision": "",
                "alRule": "",
                "alError": "the effective AppLocker policy could not be written into the protected folder of this device, so it was not tested",
                "srpDecision": "allowed",
                "srpRule": "C:\\Program Files",
                "srpLevel": "262144",
                "sha1": "FA2400E5B2B3940DF9982EA5A7B3A92EC1C42E1E",
                "sha256": "0ED566137A3034D4839EC3D3734F9E1FF147D53F5527B2D147C72F0245CE7BAB"
            },
            {
                "file": "C:\\Windows\\System32\\notepad.exe",
                "exists": true,
                "alDecision": "",
                "alRule": "",
                "alError": "the effective AppLocker policy could not be written into the protected folder of this device, so it was not tested",
                "srpDecision": "allowed",
                "srpRule": "C:\\Windows",
                "srpLevel": "262144",
                "sha1": "7B379672D69452357D693FBBDD913C4EEEC1CED2",
                "sha256": "2D0B3948C1EDC5C6A1D1F3E3658613252CFBBFA1B98B46CB7CC8E5BF2EFB158F"
            },
            {
                "file": "C:\\Windows\\tracing\\evil.exe",
                "exists": false,
                "alDecision": "",
                "alRule": "",
                "alError": "the effective AppLocker policy could not be written into the protected folder of this device, so it was not tested",
                "srpDecision": "blocked",
                "srpRule": "C:\\Windows\\tracing",
                "srpLevel": "262144",
                "sha1": "",
                "sha256": ""
            }
        ],
        "srpDefault": "262144",
        "srpExists": true,
        "testTime": "2026-11-03T10:41:00Z",
        "srpCount": 12,
        "srpRoot": {
            "defaultLevel": "262144",
            "policyScope": "1",
            "transparentEnabled": "1",
            "authenticodeEnabled": "0",
            "executableTypes": "WSC VB URL SHS SCR REG PIF PCD OCX MST MSP MSI MSC MDE MDB ISP INS INF HTA HLP EXE CRT CPL COM CMD CHM BAT BAS ADP ADE"
        },
        "srpRules": {
            "262144|Paths": [
                {
                    "guid": "{1c83fe0c-2b83-4dae-ba64-d8df17b416e8}",
                    "level": "262144",
                    "kind": "Paths",
                    "description": "",
                    "itemData": "\\\\10.0.0.17\\tfserv$\\TeleForm",
                    "saferFlags": "0",
                    "lastModified": "2017-11-09 11:42",
                    "friendlyName": "",
                    "itemSize": "",
                    "hashAlg": "",
                    "sha256": ""
                },
                {
                    "guid": "{333e7d6f-a718-4d5f-a4da-389b1267366e}",
                    "level": "262144",
                    "kind": "Paths",
                    "description": "",
                    "itemData": "TIF-stempeler.exe",
                    "saferFlags": "0",
                    "lastModified": "2023-02-10 10:56",
                    "friendlyName": "",
                    "itemSize": "",
                    "hashAlg": "",
                    "sha256": ""
                },
                {
                    "guid": "{5e6c3563-4217-4955-8c8c-a05118e5d98e}",
                    "level": "262144",
                    "kind": "Paths",
                    "description": "",
                    "itemData": "\\\\sm_serv_dc\\Data\\Software",
                    "saferFlags": "0",
                    "lastModified": "2017-06-12 08:12",
                    "friendlyName": "",
                    "itemSize": "",
                    "hashAlg": "",
                    "sha256": ""
                }
            ],
            "0|Paths": [
                {
                    "guid": "{2fe6c6eb-ec5b-47b5-92ab-054fc457a231}",
                    "level": "0",
                    "kind": "Paths",
                    "description": "Ordner beschreibbar für normale Benutzer",
                    "itemData": "C:\\Windows\\tracing",
                    "saferFlags": "0",
                    "lastModified": "2017-06-08 15:31",
                    "friendlyName": "",
                    "itemSize": "",
                    "hashAlg": "",
                    "sha256": ""
                },
                {
                    "guid": "{c8d8c43a-5474-49c0-ab7f-bfd2096b004d}",
                    "level": "0",
                    "kind": "Paths",
                    "description": "Ordner beschreibbar für normale Benutzer",
                    "itemData": "C:\\Windows\\Registration\\CRMLog",
                    "saferFlags": "0",
                    "lastModified": "2017-06-08 14:52",
                    "friendlyName": "",
                    "itemSize": "",
                    "hashAlg": "",
                    "sha256": ""
                },
                {
                    "guid": "{e8b2e139-459f-4878-9788-1d9b37be0130}",
                    "level": "0",
                    "kind": "Paths",
                    "description": "Ordner beschreibbar für normale Benutzer",
                    "itemData": "C:\\Windows\\System32\\spool\\drivers\\color",
                    "saferFlags": "0",
                    "lastModified": "2017-06-08 15:31",
                    "friendlyName": "",
                    "itemSize": "",
                    "hashAlg": "",
                    "sha256": ""
                }
            ],
            "262144|Hashes": [
                {
                    "guid": "{6dbfc369-a307-4539-95e9-6ec04e2b4686}",
                    "level": "262144",
                    "kind": "Hashes",
                    "description": "",
                    "itemData": "DC47E10333A36249A93B84E177D1E84C",
                    "saferFlags": "0",
                    "lastModified": "2026-02-19 07:46",
                    "friendlyName": "Restrictor.exe\r\nVersion 1.2.0.0\r\n248 KB\r\n02.08.2023  15:19:12",
                    "itemSize": "253704",
                    "hashAlg": "32771",
                    "sha256": "0F9C59A708E8D4208FB06446AA2CE1F0F7E0857DEAF62503BF6408A9EE0324D3"
                }
            ]
        },
        "alEffectiveLen": 31,
        "alEffectiveError": "",
        "alLocalError": "the LOCAL policy could not be read: Zugriff verweigert (Ausnahme von HRESULT: 0x80070005 (E_ACCESSDENIED))",
        "alCollections": [],
        "alRules": [],
        "appid": {
            "name": "AppIDSvc",
            "state": "Stopped",
            "startMode": "Manual",
            "startName": "NT Authority\\LocalService"
        },
        "events": [
            {
                "time": "2026-04-07 08:52",
                "id": 8001,
                "level": 4,
                "log": "Microsoft-Windows-AppLocker/EXE and DLL",
                "message": "Die AppLocker-Richtlinie wurde erfolgreich auf diesen Computer angewendet."
            },
            {
                "time": "2026-04-07 08:32",
                "id": 8001,
                "level": 4,
                "log": "Microsoft-Windows-AppLocker/EXE and DLL",
                "message": "Die AppLocker-Richtlinie wurde erfolgreich auf diesen Computer angewendet."
            }
        ],
        "eventError": "",
        "listTime": "2026-11-03T10:40:00Z"
    },
    pending: null
};

// The SAME record with AppLocker rules, CONSTRUCTED from the field names the listing parser fills: the
// audit machine has no AppLocker rule at all and its local policy is unreadable without administrator
// rights, so the rule table cannot be mocked from a measurement. Used for one purpose only - proving the
// table, the SID wording, the mode colours and the remove buttons render.
const srWinAl = {
    data: {
        "time": "2026-11-03T10:40:00Z",
        "kind": "apply",
        "platform": "windows",
        "admin": false,
        "runAs": "SOCRAMETRICS\\herrmann",
        "agentPath": "C:\\Program Files\\Mesh Agent\\MeshAgent.exe",
        "results": [
            {
                "op": "al_add_path",
                "target": "AppLocker exe -> al_add_path",
                "ok": false,
                "error": "the LOCAL AppLocker policy could not be read (Zugriff verweigert (Ausnahme von HRESULT: 0x80070005 (E_ACCESSDENIED))), so it is not changed - replacing rules this plugin has not seen would be a guess",
                "note": ""
            },
            {
                "op": "al_add_publisher",
                "target": "AppLocker exe -> al_add_publisher",
                "ok": false,
                "error": "the LOCAL AppLocker policy could not be read (Zugriff verweigert (Ausnahme von HRESULT: 0x80070005 (E_ACCESSDENIED))), so it is not changed - replacing rules this plugin has not seen would be a guess",
                "note": ""
            },
            {
                "op": "al_add_hash",
                "target": "AppLocker exe -> al_add_hash",
                "ok": false,
                "error": "the LOCAL AppLocker policy could not be read (Zugriff verweigert (Ausnahme von HRESULT: 0x80070005 (E_ACCESSDENIED))), so it is not changed - replacing rules this plugin has not seen would be a guess",
                "note": ""
            },
            {
                "op": "al_del",
                "target": "AppLocker exe -> al_del",
                "ok": false,
                "error": "the LOCAL AppLocker policy could not be read (Zugriff verweigert (Ausnahme von HRESULT: 0x80070005 (E_ACCESSDENIED))), so it is not changed - replacing rules this plugin has not seen would be a guess",
                "note": ""
            }
        ],
        "tests": [
            {
                "file": "C:\\Program Files\\Mesh Agent\\MeshAgent.exe",
                "exists": true,
                "alDecision": "",
                "alRule": "",
                "alError": "the effective AppLocker policy could not be written into the protected folder of this device, so it was not tested",
                "srpDecision": "allowed",
                "srpRule": "C:\\Program Files",
                "srpLevel": "262144",
                "sha1": "FA2400E5B2B3940DF9982EA5A7B3A92EC1C42E1E",
                "sha256": "0ED566137A3034D4839EC3D3734F9E1FF147D53F5527B2D147C72F0245CE7BAB"
            },
            {
                "file": "C:\\Windows\\System32\\notepad.exe",
                "exists": true,
                "alDecision": "",
                "alRule": "",
                "alError": "the effective AppLocker policy could not be written into the protected folder of this device, so it was not tested",
                "srpDecision": "allowed",
                "srpRule": "C:\\Windows",
                "srpLevel": "262144",
                "sha1": "7B379672D69452357D693FBBDD913C4EEEC1CED2",
                "sha256": "2D0B3948C1EDC5C6A1D1F3E3658613252CFBBFA1B98B46CB7CC8E5BF2EFB158F"
            },
            {
                "file": "C:\\Windows\\tracing\\evil.exe",
                "exists": false,
                "alDecision": "",
                "alRule": "",
                "alError": "the effective AppLocker policy could not be written into the protected folder of this device, so it was not tested",
                "srpDecision": "blocked",
                "srpRule": "C:\\Windows\\tracing",
                "srpLevel": "262144",
                "sha1": "",
                "sha256": ""
            }
        ],
        "srpDefault": "262144",
        "srpExists": true,
        "testTime": "2026-11-03T10:41:00Z",
        "srpCount": 12,
        "srpRoot": {
            "defaultLevel": "262144",
            "policyScope": "1",
            "transparentEnabled": "1",
            "authenticodeEnabled": "0",
            "executableTypes": "WSC VB URL SHS SCR REG PIF PCD OCX MST MSP MSI MSC MDE MDB ISP INS INF HTA HLP EXE CRT CPL COM CMD CHM BAT BAS ADP ADE"
        },
        "srpRules": {
            "262144|Paths": [
                {
                    "guid": "{1c83fe0c-2b83-4dae-ba64-d8df17b416e8}",
                    "level": "262144",
                    "kind": "Paths",
                    "description": "",
                    "itemData": "\\\\10.0.0.17\\tfserv$\\TeleForm",
                    "saferFlags": "0",
                    "lastModified": "2017-11-09 11:42",
                    "friendlyName": "",
                    "itemSize": "",
                    "hashAlg": "",
                    "sha256": ""
                },
                {
                    "guid": "{333e7d6f-a718-4d5f-a4da-389b1267366e}",
                    "level": "262144",
                    "kind": "Paths",
                    "description": "",
                    "itemData": "TIF-stempeler.exe",
                    "saferFlags": "0",
                    "lastModified": "2023-02-10 10:56",
                    "friendlyName": "",
                    "itemSize": "",
                    "hashAlg": "",
                    "sha256": ""
                },
                {
                    "guid": "{5e6c3563-4217-4955-8c8c-a05118e5d98e}",
                    "level": "262144",
                    "kind": "Paths",
                    "description": "",
                    "itemData": "\\\\sm_serv_dc\\Data\\Software",
                    "saferFlags": "0",
                    "lastModified": "2017-06-12 08:12",
                    "friendlyName": "",
                    "itemSize": "",
                    "hashAlg": "",
                    "sha256": ""
                }
            ],
            "0|Paths": [
                {
                    "guid": "{2fe6c6eb-ec5b-47b5-92ab-054fc457a231}",
                    "level": "0",
                    "kind": "Paths",
                    "description": "Ordner beschreibbar für normale Benutzer",
                    "itemData": "C:\\Windows\\tracing",
                    "saferFlags": "0",
                    "lastModified": "2017-06-08 15:31",
                    "friendlyName": "",
                    "itemSize": "",
                    "hashAlg": "",
                    "sha256": ""
                },
                {
                    "guid": "{c8d8c43a-5474-49c0-ab7f-bfd2096b004d}",
                    "level": "0",
                    "kind": "Paths",
                    "description": "Ordner beschreibbar für normale Benutzer",
                    "itemData": "C:\\Windows\\Registration\\CRMLog",
                    "saferFlags": "0",
                    "lastModified": "2017-06-08 14:52",
                    "friendlyName": "",
                    "itemSize": "",
                    "hashAlg": "",
                    "sha256": ""
                },
                {
                    "guid": "{e8b2e139-459f-4878-9788-1d9b37be0130}",
                    "level": "0",
                    "kind": "Paths",
                    "description": "Ordner beschreibbar für normale Benutzer",
                    "itemData": "C:\\Windows\\System32\\spool\\drivers\\color",
                    "saferFlags": "0",
                    "lastModified": "2017-06-08 15:31",
                    "friendlyName": "",
                    "itemSize": "",
                    "hashAlg": "",
                    "sha256": ""
                }
            ],
            "262144|Hashes": [
                {
                    "guid": "{6dbfc369-a307-4539-95e9-6ec04e2b4686}",
                    "level": "262144",
                    "kind": "Hashes",
                    "description": "",
                    "itemData": "DC47E10333A36249A93B84E177D1E84C",
                    "saferFlags": "0",
                    "lastModified": "2026-02-19 07:46",
                    "friendlyName": "Restrictor.exe\r\nVersion 1.2.0.0\r\n248 KB\r\n02.08.2023  15:19:12",
                    "itemSize": "253704",
                    "hashAlg": "32771",
                    "sha256": "0F9C59A708E8D4208FB06446AA2CE1F0F7E0857DEAF62503BF6408A9EE0324D3"
                }
            ]
        },
        "alEffectiveLen": 1874,
        "alEffectiveError": "",
        "alLocalError": "",
        "alCollections": [
            {
                "type": "Exe",
                "mode": "Enabled",
                "count": 3
            },
            {
                "type": "Dll",
                "mode": "NotConfigured",
                "count": 0
            },
            {
                "type": "Msi",
                "mode": "NotConfigured",
                "count": 0
            },
            {
                "type": "Script",
                "mode": "AuditOnly",
                "count": 1
            },
            {
                "type": "Appx",
                "mode": "NotConfigured",
                "count": 0
            }
        ],
        "alRules": [
            {
                "collection": "Exe",
                "mode": "Enabled",
                "id": "a1b2c3d4-e5f6-4708-8102-030405060708",
                "name": "(Default Rule) The Windows folder",
                "description": "Created by AppLocker default rule",
                "action": "Allow",
                "sid": "S-1-1-0",
                "ruleType": "FilePathRule",
                "condition": "Path: %WINDIR%\\*"
            },
            {
                "collection": "Exe",
                "mode": "Enabled",
                "id": "b2c3d4e5-f6a7-4809-9213-141516171819",
                "name": "Block the portable browser",
                "description": "Ordner beschreibbar für normale Benutzer",
                "action": "Deny",
                "sid": "S-1-5-32-545",
                "ruleType": "FilePathRule",
                "condition": "Path: %OSDRIVE%\\Users\\Public\\Tools\\*"
            },
            {
                "collection": "Exe",
                "mode": "Enabled",
                "id": "c3d4e5f6-a7b8-490a-a324-252627282930",
                "name": "Allow the accounting tool",
                "description": "",
                "action": "Allow",
                "sid": "S-1-5-32-545",
                "ruleType": "FilePublisherRule",
                "condition": "Publisher: O=ACME AG, L=ERFURT, C=DE, Product: ACME BUCHHALTUNG, Binary: ACME.EXE, Version: 10.0.26100.9818"
            }
        ],
        "appid": {
            "name": "AppIDSvc",
            "state": "Running",
            "startMode": "Automatic",
            "startName": "NT Authority\\LocalService"
        },
        "events": [
            {
                "time": "2026-11-03 08:52",
                "id": 8004,
                "level": 3,
                "log": "Microsoft-Windows-AppLocker/EXE and DLL",
                "message": "notepad.exe was prevented from running."
            }
        ],
        "eventError": "",
        "listTime": "2026-11-03T10:40:00Z"
    },
    pending: null
};

// The printer mocks are the measured listing of the audit machine (two local printers, one connection of the
// account the agent runs as, one printer with three jobs in its queue, one in a state that is not "Normal", one
// connection read from a signed-in user hive, ten local ports plus a TCP/IP, a discovered and an unused one,
// three installed drivers) - SHAPED the way prShape stores it, because that is what pr_get answers. The Linux
// mock is constructed and says so: this machine has no POSIX shell and no WSL distribution, so no CUPS answer
// could be measured here (the same situation the shares and restriction mocks document for their Linux half).
const prWin = {
    data: {
        time: "2026-12-03T09:00:00Z", listTime: "2026-12-03T09:00:00Z", platform: "windows", total: 6,
        spooler: "Running", spoolerStart: "Automatic", admin: true, runAs: "NT-AUTORITÄT\\SYSTEM",
        backendsTotal: 0, modelsTotal: 0, defaultPrinter: "", error: "",
        printers: [
            { name: "OneNote (Desktop)", type: "Local", scope: "machine", user: "", driver: "Send to Microsoft OneNote 16 Driver", port: "nul:", shared: false, shareName: "", published: false, status: "Normal", jobs: 0, comment: "", location: "", datatype: "RAW", printProcessor: "winprint", priority: 1, defaultPriority: 0, keepJobs: false, startTime: 0, untilTime: 0, sddl: "", duplex: "OneSided", paper: "A4", color: true, collate: true, cfgError: "", attention: false },
            { name: "Microsoft Print to PDF", type: "Local", scope: "machine", user: "", driver: "Microsoft Print To PDF", port: "PORTPROMPT:", shared: false, shareName: "", published: false, status: "Normal", jobs: 0, comment: "", location: "", datatype: "RAW", printProcessor: "winprint", priority: 1, defaultPriority: 0, keepJobs: false, startTime: 0, untilTime: 0, sddl: "", duplex: "OneSided", paper: "A4", color: true, collate: true, cfgError: "", attention: false },
            { name: "\\\\SM_SERV_DC.socrametrics.erfurt\\SocraMetrics Drucker", type: "Connection", scope: "agent", user: "", driver: "KONICA MINOLTA C554SeriesPCL", port: "SocraMetrics Drucker", shared: true, shareName: "SocraMetrics Drucker", published: true, status: "Normal", jobs: 0, comment: "", location: "2. OG", datatype: "RAW", printProcessor: "KOAYTJ_P", priority: 1, defaultPriority: 0, keepJobs: false, startTime: 60, untilTime: 60, sddl: "", duplex: "TwoSidedLongEdge", paper: "A4", color: true, collate: false, cfgError: "", attention: false },
            { name: "HP LaserJet", type: "Local", scope: "machine", user: "", driver: "HP LaserJet PCL", port: "IP_10.0.0.9", shared: true, shareName: "HP", published: false, status: "Normal", jobs: 3, comment: "Erdgeschoss", location: "Flur", datatype: "RAW", printProcessor: "winprint", priority: 1, defaultPriority: 0, keepJobs: false, startTime: 0, untilTime: 0, sddl: "D:(A;;GA;;;SY)", duplex: "TwoSidedLongEdge", paper: "A4", color: false, collate: true, cfgError: "", attention: false },
            { name: "Broken Printer", type: "Local", scope: "machine", user: "", driver: "HP LaserJet PCL", port: "IP_10.0.0.9", shared: false, shareName: "", published: false, status: "Door Open", jobs: 0, comment: "", location: "", datatype: "RAW", printProcessor: "winprint", priority: 1, defaultPriority: 0, keepJobs: false, startTime: 0, untilTime: 0, sddl: "", duplex: "", paper: "", color: false, collate: false, cfgError: "the configuration of this printer could not be read", attention: true },
            { name: "\\\\srv2\\userqueue", type: "Connection", scope: "user", user: "S-1-5-21-688740154-1118", driver: "", port: "", shared: false, shareName: "", published: false, status: "", jobs: 0, comment: "", location: "", datatype: "", printProcessor: "", priority: 0, defaultPriority: 0, keepJobs: false, startTime: 0, untilTime: 0, sddl: "", duplex: "", paper: "", color: false, collate: false, cfgError: "a connection of a signed-in account - read from its loaded hive", attention: false }
        ],
        ports: [
            { name: "COM1:", monitor: "Local Monitor", description: "Lokaler Port", kind: "local", host: "", number: 0, snmp: false, queue: "", url: "", builtin: true },
            { name: "PORTPROMPT:", monitor: "Local Monitor", description: "Lokaler Port", kind: "local", host: "", number: 0, snmp: false, queue: "", url: "", builtin: true },
            { name: "IP_10.0.0.9", monitor: "Standard TCP/IP Port", description: "", kind: "tcpip", host: "10.0.0.9", number: 9100, snmp: false, queue: "", url: "", builtin: false },
            { name: "WSD-1", monitor: "WSD Port", description: "", kind: "adaptive", host: "", number: 0, snmp: false, queue: "", url: "http://10.0.0.11/ipp", builtin: false },
            { name: "IP_10.0.0.10", monitor: "Standard TCP/IP Port", description: "", kind: "tcpip", host: "10.0.0.10", number: 9100, snmp: false, queue: "", url: "", builtin: false }
        ],
        drivers: [
            { name: "Microsoft Print To PDF", manufacturer: "Microsoft", inf: "C:\\WINDOWS\\System32\\DriverStore\\FileRepository\\prnms009.inf_amd64\\prnms009.inf" },
            { name: "HP LaserJet PCL", manufacturer: "HP", inf: "C:\\WINDOWS\\System32\\DriverStore\\FileRepository\\hp.inf_amd64\\hp.inf" },
            { name: "KONICA MINOLTA C554SeriesPCL", manufacturer: "KONICA MINOLTA", inf: "C:\\WINDOWS\\System32\\DriverStore\\FileRepository\\koaytj__.inf_amd64\\koaytj__.inf" }
        ],
        users: [
            { sid: "S-1-5-21-688740154-1118", defaultPrinter: "\\\\SM_SERV_DC.socrametrics.erfurt\\SocraMetrics Drucker,winspool,Ne01:", connections: [{ server: "\\\\SM_SERV_DC.socrametrics.erfurt", name: "SocraMetrics Drucker", provider: "win32spl.dll" }] }
        ],
        results: [
            { op: "add", target: "InvProbe", ok: true, error: "", note: "created with the driver \"Microsoft Print To PDF\" on the port \"PORTPROMPT:\" - it is not shared" },
            { op: "delete", target: "HP LaserJet", ok: false, error: "this printer still has 3 print job(s) in its queue - deleting it would destroy them", note: "" }
        ]
    },
    pending: null,
    ops: ["add", "change", "rename", "delete", "share", "unshare", "addport", "delport", "config"],
    duplex: ["OneSided", "TwoSidedLongEdge", "TwoSidedShortEdge"],
    portKinds: ["tcpip", "lpr", "local"],
    builtinPorts: ["FILE:", "nul:", "PORTPROMPT:", "COM1:", "LPT1:"]
};
const prLin = {
    data: {
        time: "2026-12-03T09:05:00Z", listTime: "2026-12-03T09:05:00Z", platform: "linux", total: 2,
        spooler: "active", spoolerStart: "enabled", admin: true, runAs: "root",
        backendsTotal: 3, modelsTotal: 1204, defaultPrinter: "HP_LaserJet", error: "",
        printers: [
            { name: "HP_LaserJet", type: "Local", scope: "machine", user: "", driver: "drv:///sample.drv/generic.ppd", port: "socket://10.0.0.9:9100", shared: true, shareName: "", published: false, status: "is idle.  enabled since Mo 01 Dez 2026 08:00:00", jobs: 0, comment: "Erdgeschoss", location: "Flur", datatype: "", printProcessor: "", priority: 0, defaultPriority: 0, keepJobs: false, startTime: 0, untilTime: 0, sddl: "", duplex: "", paper: "", color: false, collate: false, cfgError: "", enabled: true, accepting: true, isDefault: true, attention: false },
            { name: "Etiketten", type: "Local", scope: "machine", user: "", driver: "Zebra EPL2", port: "usb://Zebra", shared: false, shareName: "", published: false, status: "disabled since Mo 01 Dez 2026 09:00:00", jobs: 2, comment: "", location: "", datatype: "", printProcessor: "", priority: 0, defaultPriority: 0, keepJobs: false, startTime: 0, untilTime: 0, sddl: "", duplex: "", paper: "", color: false, collate: false, cfgError: "", enabled: false, accepting: false, isDefault: false, attention: true }
        ],
        ports: [
            { name: "socket", monitor: "network", description: "", kind: "network", host: "", number: 0, snmp: false, queue: "", url: "", builtin: false },
            { name: "usb://Zebra", monitor: "direct", description: "", kind: "direct", host: "", number: 0, snmp: false, queue: "", url: "", builtin: false }
        ],
        drivers: [{ name: "drv:///sample.drv/generic.ppd", manufacturer: "Generic PostScript Printer", inf: "" }],
        users: [], results: []
    },
    pending: null,
    ops: ["add", "change", "delete", "share", "unshare", "config", "enable", "disable"],
    duplex: ["OneSided", "TwoSidedLongEdge", "TwoSidedShortEdge"],
    portKinds: ["tcpip", "lpr", "local"],
    builtinPorts: ["FILE:", "nul:", "PORTPROMPT:", "COM1:", "LPT1:"]
};
const prWinNoRights = { data: Object.assign({}, prWin.data, { admin: false, runAs: "SOCRAMETRICS\\herrmann", spooler: "Stopped" }), pending: null, ops: prWin.ops, duplex: prWin.duplex, portKinds: prWin.portKinds, builtinPorts: prWin.builtinPorts };
// ---------- v6.8.0 (issue #19): the information-collection answer, shaped like the real ic_status(nodeId) ----------
// The Windows one is a PARTIAL run: one engine timed out. That is the case that must stay visible, because a
// green "done" is how a device that never answered comes to look like a device with no printers and no services.
const icCols = function (over) {
    const base = [
        { key: "startup", label: "Startup programs", win: true, nix: true, ticked: true, state: "included", reason: "" },
        { key: "services", label: "Services", win: true, nix: true, ticked: true, state: "included", reason: "" },
        { key: "shares", label: "Shared folders", win: true, nix: true, ticked: true, state: "included", reason: "" },
        { key: "network", label: "Network configuration", win: true, nix: true, ticked: true, state: "included", reason: "" },
        { key: "tasks", label: "Scheduled tasks / cron jobs", win: true, nix: true, ticked: true, state: "included", reason: "" },
        { key: "printers", label: "Printers", win: true, nix: true, ticked: true, state: "included", reason: "" },
        { key: "accounts", label: "Local accounts & profiles", win: true, nix: true, ticked: true, state: "included", reason: "" },
        { key: "logs", label: "Logs & events", win: true, nix: true, ticked: true, state: "included", reason: "" },
        { key: "policies", label: "Group policy values", win: true, nix: false, ticked: true, state: "included", reason: "" },
        { key: "restrictions", label: "Software restrictions", win: true, nix: false, ticked: true, state: "included", reason: "" },
        { key: "license", label: "License keys", win: true, nix: false, ticked: true, state: "included", reason: "" }
    ];
    base.forEach(function (b) { if (over && over[b.key]) { Object.assign(b, over[b.key]); } });
    return base;
};
const icExcluded = [
    { key: "software", label: "Installed programs & Windows updates", reason: "the core inventory already has its own interval (collectIntervalMinutes, daily by default) and its own agent-connect hook - automating the same read twice would be a defect, not a feature" },
    { key: "gpos", label: "Applied group policy objects (gpresult)", reason: "a slow question an admin asks about ONE device, not a state read: gpresult /x costs 45-84 s measured, every round, on every device" },
    { key: "restrictiontest", label: "Would these programs run? (Test-AppLockerPolicy)", reason: "the first Test-AppLockerPolicy of a session costs about 43 s measured, and the answer depends on the program paths an admin names" },
    { key: "policyrefresh", label: "Refresh policy (gpupdate /force)", reason: "not a collection at all: it WRITES, it makes the device re-apply the policy the domain and the local machine define (75 s measured)" },
    { key: "wudiag", label: "Windows Update diagnose", reason: "the read-only half of a REPAIR: its result is only meaningful while an admin is looking at that device" },
    { key: "resetprobe", label: "PC reset check", reason: "the gate of a resetting action and valid for six hours - an automatically collected probe would look like a permission to reset" }
];
const icWin = {
    intervalHours: 24, maxParallel: 2, running: 0, queued: 0,
    includes: ["startup", "services", "shares", "network", "tasks", "printers", "accounts", "logs", "policies", "restrictions", "license"],
    collections: icCols({ license: { state: "own-schedule", reason: "license keys already collect themselves every 12 hour(s) through their own interval - one automation per collection, so the sweep leaves it to that" } }),
    excluded: icExcluded,
    device: {
        id: "node//w1", host: "PC1", given: "PC1", platform: "windows", online: true, running: false, heldBy: "", due: true,
        order: ["startup", "services", "shares", "network", "tasks", "printers", "accounts", "logs", "policies", "restrictions"],
        skipped: [{ key: "license", reason: "license keys already collect themselves every 12 hour(s) through their own interval" }],
        last: {
            time: "2026-12-03T04:05:06.000Z", started: "2026-12-03T04:04:31.000Z", ms: 34820, platform: "windows",
            why: "the schedule (every 24h)", actor: "", state: "partial", rows: 812,
            order: ["startup", "services", "shares", "network", "tasks", "printers", "accounts", "logs", "policies", "restrictions"],
            skipped: [{ key: "license", reason: "license keys already collect themselves every 12 hour(s) through their own interval" }],
            collections: {
                startup: { state: "answered", rows: 5, failed: 0, reason: "" },
                services: { state: "answered", rows: 303, failed: 0, reason: "" },
                shares: { state: "answered", rows: 5, failed: 0, reason: "" },
                network: { state: "answered", rows: 2, failed: 0, reason: "" },
                tasks: { state: "answered", rows: 199, failed: 0, reason: "" },
                printers: { state: "timeout", rows: 0, failed: 0, reason: "the engine watchdog ended the run without an answer" },
                accounts: { state: "answered", rows: 12, failed: 0, reason: "" },
                logs: { state: "partial", rows: 396, failed: 1, reason: "one configured log file could not be read" },
                policies: { state: "answered", rows: 214, failed: 0, reason: "" },
                restrictions: { state: "answered", rows: 13, failed: 0, reason: "" }
            }
        }
    }
};
// The Linux one was NEVER collected, and its three Windows-only collections are named as Windows-only - not as
// "the license engine is switched off", which would answer a question that device does not have.
const icLin = {
    intervalHours: 0, maxParallel: 2, running: 0, queued: 0, includes: icWin.includes,
    collections: icCols({}),
    excluded: icExcluded,
    device: {
        id: "node//l1", host: "srv1", given: "srv1", platform: "linux", online: true, running: false, heldBy: "prPending", due: true,
        order: ["startup", "services", "shares", "network", "tasks", "printers", "accounts", "logs"],
        skipped: [
            { key: "policies", reason: "this collection is Windows-only" },
            { key: "restrictions", reason: "this collection is Windows-only" },
            { key: "license", reason: "this collection is Windows-only" }
        ],
        last: null
    }
};
// ---------- 3. every branch renders, on both platforms, and explains itself when it does not apply ----------
inv.dlApp.byId = { 'node//w1': WIN, 'node//l1': LIN };
[WIN, LIN].forEach(function (row) {
    inv.dlApp.modalId = row.id;
    inv.dlApp.dlg = {
        id: row.id, row: row,
        d: (row.platform === 'linux') ? Object.assign({}, details, { device: LIN }) : details,
        lu: lu, sy: sy, net: net, tsk: tsk, sta: (row.platform === 'linux') ? staLin : staWin, svc: (row.platform === 'linux') ? svcLin : svcWin, sh: (row.platform === 'linux') ? shLin : shWin, gp: gpWin, sr: srWin, pr: (row.platform === 'linux') ? prLin : prWin, ic: (row.platform === 'linux') ? icLin : icWin
    };
    const tree = inv.dlTree();
    const keys = [];
    tree.forEach(function (g) { g.items.forEach(function (it) { keys.push(it.key); }); });
    check('the Manage tree of a ' + row.platform + ' device has 35 branches in 14 groups (v7.3.24: the plugin logs branch joins the diagnostics group; v7.3.13: the security settings branch joins the group policy group)', keys.length === 35 && tree.length === 14, keys.length + '/' + tree.length);
    keys.forEach(function (k) {
        let html = '';
        try { html = inv.dlBranchHtml(k); }
        catch (e) { check('branch "' + k + '" renders on ' + row.platform, false, String((e && e.message) || e)); return; }
        let item = null;
        tree.forEach(function (g) { g.items.forEach(function (it) { if (it.key === k) { item = it; } }); });
        const applies = (item && typeof item.ok === 'function') ? !!item.ok(row) : true;
        check('branch "' + k + '" renders on ' + row.platform + ' (' + html.length + ' chars' + (applies ? '' : ', listed as n/a') + ')',
            typeof html === 'string' && html.length > 40 && html.indexOf('<div class="msec') === 0, html.substring(0, 60));
        if (!applies) {
            check('branch "' + k + '" carries a reason why it does not apply to ' + row.platform,
                !!(item && item.why && item.why.length > 20), item && item.why);
        }
    });
});

// ---------- 4. tree navigation: one branch at a time, n/a panes explain, no data left behind ----------
inv.dlApp.modalId = WIN.id;
inv.dlApp.dlg = { id: WIN.id, row: WIN, d: details, lu: lu, sy: sy, net: net, tsk: tsk, sta: staWin, svc: svcWin, sh: shWin, gp: gpWin, sr: srWin };
inv.dlApp.branch = 'overview'; inv.dlApp.group = 'device';
const paneEl = lookup('dlPane'), treeEl = lookup('dlTree');
try {
    inv.dlRenderTree();
    check('the tree renders groups and items into #dlTree',
        !!treeEl && treeEl.innerHTML.indexOf('mtree-group') >= 0 && treeEl.innerHTML.indexOf('mtree-item') >= 0 && treeEl.innerHTML.indexOf('Overview') >= 0,
        treeEl && treeEl.innerHTML.length);
    inv.dlSelectBranch('cron');
    check('selecting a branch that does not apply shows the explanation, not an empty pane',
        !!paneEl && paneEl.innerHTML.indexOf('Not available on this device') >= 0 && paneEl.innerHTML.indexOf('cron is the Linux scheduler') >= 0,
        paneEl && paneEl.innerHTML.substring(0, 120));
    check('only ONE branch pane is rendered at a time (no second card from the previous branch)',
        (paneEl.innerHTML.match(/<div class="msec/g) || []).length === 1);
    inv.dlSelectBranch('overview');
    check('selecting an applicable branch renders its card', !!paneEl && paneEl.innerHTML.indexOf('State at a glance') >= 0);
    inv.dlSelectBranch('reset');
    check('the PC reset branch shows the stored check facts and both reset buttons (the register is gone)',
        !!paneEl && paneEl.innerHTML.indexOf('systemreset ok') >= 0 && paneEl.innerHTML.indexOf('drkeep') >= 0 && paneEl.innerHTML.indexOf('drclean') >= 0);
    inv.dlSelectBranch('devlogs');
    check('the log branch offers every plugin log (' + inv.DL_DEVLOGS.length + ') as a BUTTON plus the merged show-all, and can filter to this device (v7.5.0: no drop-down any more)',
        !!paneEl && paneEl.innerHTML.indexOf('data-dlact="devlog"') >= 0 && paneEl.innerHTML.indexOf('data-logtype=') >= 0 &&
        paneEl.innerHTML.indexOf('dl-logtype') < 0 && paneEl.innerHTML.indexOf('Show all logs merged') >= 0 &&
        inv.DL_DEVLOGS.length >= 12 && paneEl.innerHTML.indexOf('only the lines of this device') >= 0,
        inv.DL_DEVLOGS.length);
    inv.dlSelectBranch('taskswin');
    check('the task branch marks an operating-system task as protected instead of offering buttons for it',
        !!paneEl && paneEl.innerHTML.indexOf('>protected</span>') >= 0 && paneEl.innerHTML.indexOf('data-dlact="tskdelete"') >= 0);
    // ---- the startup branch (v6.1.0, issue #15) ----
    inv.dlSelectBranch('startup');
    const staHtml = paneEl.innerHTML;
    check('the startup branch offers exactly the reversible pair - Disable on an enabled entry, Enable on a disabled one',
        staHtml.indexOf('data-dlact="stadisable"') >= 0 && staHtml.indexOf('data-dlact="staenable"') >= 0
        && staHtml.indexOf('data-dlact="stadel"') < 0 && staHtml.indexOf('Delete') < 0);
    check('a RunOnce entry is listed but gets no button, with the reason',
        staHtml.indexOf('msedge_cleanup_{56EB18F8}') >= 0 && staHtml.indexOf('gone after one run') >= 0);
    check('the measured state byte 4 is shown as enabled WITH its raw value, never as a state the plugin invented',
        staHtml.indexOf('SecurityHealth') >= 0 && staHtml.indexOf('state 4') >= 0);
    check('an entry with no StartupApproved value is reported as enabled and says it was never switched off',
        staHtml.indexOf('never switched off') >= 0);
    check('the operation carries what the device needs to find the entry again: kind, owner, approval subkey and bitness',
        staHtml.indexOf('data-kind="run"') >= 0 && staHtml.indexOf('data-sid="S-1-5-21-1111-2222-3333-1118"') >= 0
        && staHtml.indexOf('data-appr="StartupFolder"') >= 0 && staHtml.indexOf('data-wow="false"') >= 0);
    check('a startup entry name keeps its Umlaut through the panel', staHtml.indexOf('CLCL.exe - Verknüpfung.lnk') >= 0);
    check('the last change is listed with its outcome', staHtml.indexOf('Last change') >= 0 && staHtml.indexOf('>ok</b>') >= 0);
    check('the branch says how many profiles could not be read (a hive is never mounted)',
        staHtml.indexOf('3 profile(s) not read') >= 0);
    inv.dlApp.modalId = LIN.id;
    inv.dlApp.dlg = { id: LIN.id, row: LIN, d: Object.assign({}, details, { device: LIN }), lu: lu, sy: sy, net: net, tsk: tsk, sta: staLin, svc: svcLin, sh: shLin, gp: { data: null }, sr: { data: null } };
    inv.dlSelectBranch('startup');
    check('on Linux a package-managed autostart entry is read-only while the user\u0027s own is changeable',
        paneEl.innerHTML.indexOf('read-only (package)') >= 0 && paneEl.innerHTML.indexOf('data-dlact="staenable"') >= 0
        && paneEl.innerHTML.indexOf('data-sid="alice"') >= 0);
    inv.dlApp.modalId = WIN.id;
    inv.dlApp.dlg = { id: WIN.id, row: WIN, d: details, lu: lu, sy: sy, net: net, tsk: tsk, sta: staWin, svc: svcWin, sh: shWin, gp: gpWin, sr: srWin };
    // ---- the services branches (v6.2.0, issue #16) ----
    inv.dlSelectBranch('svcwin');
    const svcHtml = paneEl.innerHTML;
    check('the Windows service branch offers start OR stop, restart, enable/disable and edit per service',
        svcHtml.indexOf('data-dlact="svcstop"') >= 0 && svcHtml.indexOf('data-dlact="svcstart"') >= 0 &&
        svcHtml.indexOf('data-dlact="svcrestart"') >= 0 && svcHtml.indexOf('data-dlact="svcdisable"') >= 0 &&
        svcHtml.indexOf('data-dlact="svcedit"') >= 0);
    check('the service branch has NO delete - disabling is the reversible answer, and the pane says why',
        svcHtml.indexOf('svcdel') < 0 && svcHtml.indexOf('deldelete') < 0 && svcHtml.indexOf('no Delete') >= 0);
    check('a service that is automatic but NOT running is flagged, because that is the one worth acting on',
        svcHtml.indexOf('although automatic') >= 0 && svcHtml.indexOf('wuauserv') >= 0);
    check('the delayed-automatic flag is shown as its own start type, not as plain automatic',
        svcHtml.indexOf('automatic (delayed)') >= 0);
    check('the agent\'s OWN service is marked and gets no buttons (the device refuses it a second time)',
        svcHtml.indexOf('>agent</span>') >= 0 && svcHtml.indexOf('stopping or changing it would cut the only way back') >= 0);
    check('a service whose configuration is not readable is listed but never changed, and Start stays possible',
        svcHtml.indexOf('config not readable') >= 0 && svcHtml.indexOf('Lokaler Sitzungs-Manager') >= 0);
    check('a localized service description and name survive into the rendered branch',
        svcHtml.indexOf('Druckwarteschlange') >= 0 && svcHtml.indexOf('verwaltet alle Druckaufträge') >= 0);
    check('the exit code of a stopped service is shown in hex too (1067 -> 0x42B), but 1077 "never started since boot" is suppressed as noise',
        svcHtml.indexOf('0x42B') >= 0 && svcHtml.indexOf('0x435') < 0);
    check('the create/change form names the LocalSystem rule and the missing logon-account option honestly',
        svcHtml.indexOf('LocalSystem') >= 0 && svcHtml.indexOf('never handles one') >= 0);
    inv.dlApp.modalId = LIN.id;
    inv.dlApp.dlg = { id: LIN.id, row: LIN, d: Object.assign({}, details, { device: LIN }), lu: lu, sy: sy, net: net, tsk: tsk, sta: staLin, svc: svcLin, sh: shLin, gp: { data: null }, sr: { data: null } };
    inv.dlSelectBranch('svcsysd');
    const sysdHtml = paneEl.innerHTML;
    check('the systemd branch shows a failed unit in red and marks a package unit file read-only',
        sysdHtml.indexOf('>failed</b>') >= 0 && sysdHtml.indexOf('read-only</span>') >= 0 &&
        sysdHtml.indexOf('backup.service') >= 0);
    check('the systemd branch says that only /etc/systemd/system is written and that masking is not offered',
        sysdHtml.indexOf('/etc/systemd/system') >= 0 && sysdHtml.indexOf('Masking is not offered') >= 0);
    check('a Linux unit with no file on disk is reported as such instead of showing an empty cell',
        inv.svcSysdPane(LIN, { data: { services: [{ name: 'generated.service', state: 'active', sub: 'running', startMode: 'static', path: '', editable: false, isOwn: false }], results: [] } }).indexOf('no file') >= 0);
    inv.dlApp.modalId = WIN.id;
    inv.dlApp.dlg = { id: WIN.id, row: WIN, d: details, lu: lu, sy: sy, net: net, tsk: tsk, sta: staWin, svc: svcWin, sh: shWin, gp: gpWin, sr: srWin };
    check('svcMayChange refuses the agent service and an unreadable configuration, but allows starting the latter',
        inv.svcMayChange({ isOwn: true }, 'stop') === false && inv.svcMayChange({ isOwn: true }, 'start') === false &&
        inv.svcMayChange({ unknownConfig: true }, 'stop') === false && inv.svcMayChange({ unknownConfig: true }, 'start') === true &&
        inv.svcMayChange({ isOwn: false, unknownConfig: false }, 'stop') === true);
    check('the Windows state cell reports a stopped automatic service differently from a stopped manual one',
        /although automatic/.test(inv.svcStateText({ state: 'Stopped', startMode: 'Auto' }, 'windows')) &&
        !/although automatic/.test(inv.svcStateText({ state: 'Stopped', startMode: 'Manual', exitCode: 0 }, 'windows')));
    // ---------- the shared folders of one device (v6.3.0, issue #17) ----------
    inv.dlApp.modalId = WIN.id;
    inv.dlApp.dlg = { id: WIN.id, row: WIN, d: details, lu: lu, sy: sy, net: net, tsk: tsk, sta: staWin, svc: svcWin, sh: shWin, gp: gpWin, sr: srWin };
    inv.dlSelectBranch("shwin");
    check("the Windows share branch lists every share the listing reported",
        !!paneEl && ["C$", "ADMIN$", "IPC$", "Users"].every(function (x) { return paneEl.innerHTML.indexOf(x) >= 0; }), paneEl && paneEl.innerHTML.substring(0, 60));
    check("only the ONE editable share gets buttons; the built-in ones carry their reason instead",
        (paneEl.innerHTML.match(/data-dlact="shdelete"/g) || []).length === 1 &&
        (paneEl.innerHTML.match(/data-dlact="shedit"/g) || []).length === 1 && paneEl.innerHTML.indexOf("built-in") >= 0,
        (paneEl.innerHTML.match(/data-dlact="sh[a-z]+"/g) || []).length + " buttons in the table");
    check("Everyone with full control is named and is the red number of the header",
        paneEl.innerHTML.indexOf("Jeder") >= 0 && paneEl.innerHTML.indexOf("open to everyone or guests") >= 0);
    check("every permission row carries the SID of the identity, because a name can be the wrong account",
        paneEl.innerHTML.indexOf("S-1-1-0") >= 0 && paneEl.innerHTML.indexOf("S-1-5-32-544") >= 0);
    check("the folder permissions are shown next to the share permissions, as the read-only half",
        paneEl.innerHTML.indexOf("Folder permissions") >= 0 && paneEl.innerHTML.indexOf("VORDEFINIERT") >= 0);
    check("a share whose folder cannot be read says why instead of leaving the cell empty",
        paneEl.innerHTML.indexOf("no folder on this device") >= 0);
    check("the pane says what this agent may not do, in the header instead of in eight error lines",
        paneEl.innerHTML.indexOf("no administrator rights here") >= 0 && paneEl.innerHTML.indexOf("SOCRAMETRICS") >= 0);
    check("the open files a standard user cannot read are reported as not readable, not as nobody",
        paneEl.innerHTML.indexOf("open files not readable") >= 0);
    check("an entry nothing could name is shown by its SID, with the reason said out loud",
        paneEl.innerHTML.indexOf("are shown by their SID") >= 0);
    check("the persisted network drive of the logged-on user is listed and named read-only",
        paneEl.innerHTML.indexOf("Network drives") >= 0 && paneEl.innerHTML.indexOf("read-only: these belong to the user") >= 0);
    check("the outcome of the last run is reported per operation, with the refusal of the device",
        paneEl.innerHTML.indexOf("built-in administrative share") >= 0 && paneEl.innerHTML.indexOf("refused") >= 0);
    check("shMayChange refuses exactly what the device refuses: built-in, clustered, Samba, uneditable",
        inv.shMayChange({ special: true, editable: false }) === false && inv.shMayChange({ clustered: true, editable: false }) === false &&
        inv.shMayChange({ provider: "samba", editable: false }) === false && inv.shMayChange({ editable: true, special: false }) === true &&
        inv.shMayChange({ editable: false }) === false && inv.shMayChange(null) === false);
    inv.dlApp.modalId = LIN.id;
    inv.dlApp.dlg = { id: LIN.id, row: LIN, d: Object.assign({}, details, { device: LIN }), lu: lu, sy: sy, net: net, tsk: tsk, sta: staLin, svc: svcLin, sh: shLin, gp: { data: null }, sr: { data: null } };
    inv.dlSelectBranch("shnix");
    check("the Linux branch lists both facilities and names smb.conf as the reason Samba is read-only",
        !!paneEl && paneEl.innerHTML.indexOf("team") >= 0 && paneEl.innerHTML.indexOf("/etc/exports.d") >= 0 && /smb\.conf/.test(paneEl.innerHTML), paneEl && paneEl.innerHTML.substring(0, 60));
    check("a Samba section gets no button and the export of ours does",
        (paneEl.innerHTML.match(/data-name="team"/g) || []).length === 0 &&
        (paneEl.innerHTML.match(/data-name="invdata"/g) || []).length === 2,   // Edit and Remove both name the share
        (paneEl.innerHTML.match(/data-dlact="sh[a-z]+"/g) || []).length + " buttons");
    check("an export whose directory is gone is flagged and its client list is named",
        paneEl.innerHTML.indexOf("folder missing") >= 0 && paneEl.innerHTML.indexOf("10.0.0.0/24") >= 0);
    check("the guest line of a Samba section is shown as needing no sign-in at all",
        paneEl.innerHTML.indexOf("guest (no sign-in)") >= 0);
    // ---------- the group policies of one device (v6.4.0, issue #20) ----------
    inv.dlApp.modalId = WIN.id;
    inv.dlApp.dlg = { id: WIN.id, row: WIN, d: details, lu: lu, sy: sy, net: net, tsk: tsk, sta: staWin, svc: svcWin, sh: shWin, gp: gpWin, sr: srWin };
    inv.dlSelectBranch('gplocal');
    check('the policy branch lists every value the listing reported, with its hive, path and registry kind',
        !!paneEl && ['DisableInventory', 'AllowNewsAndInterests', 'MysteryValue', 'LongText'].every(function (x) { return paneEl.innerHTML.indexOf(x) >= 0; })
        && paneEl.innerHTML.indexOf('SOFTWARE\\Policies\\Microsoft\\Windows\\AppCompat') >= 0
        && paneEl.innerHTML.indexOf('number') >= 0 && paneEl.innerHTML.indexOf('text list') >= 0,
        paneEl && paneEl.innerHTML.substring(0, 60));
    check('a value is joined to the policy definition of THIS device that declares it, and one nobody declares is said to be undefined',
        paneEl.innerHTML.indexOf('AppCompatTurnOffProgramInventory') >= 0 && paneEl.innerHTML.indexOf('AppCompat.admx') >= 0
        && paneEl.innerHTML.indexOf('no definition found') >= 0);
    check('every row offers Edit and Remove, and both carry the hive and the path so the form can be filled',
        (paneEl.innerHTML.match(/data-dlact="gpedit"/g) || []).length === 4
        && (paneEl.innerHTML.match(/data-dlact="gpremove"/g) || []).length === 4
        && /data-dlact="gpedit"[^>]*data-hive="hklm"/.test(paneEl.innerHTML));
    check('the header counts the values, the definitions of the device and the domain membership',
        paneEl.innerHTML.indexOf('214 policy value(s)') >= 0 && paneEl.innerHTML.indexOf('3562 policy definition(s)') >= 0
        && paneEl.innerHTML.indexOf('domain member of socrametrics.erfurt') >= 0);
    check('an unreadable GroupPolicy event log is reported as unreadable, never as "policy was never applied"',
        paneEl.innerHTML.indexOf('last policy processing:') >= 0 && paneEl.innerHTML.indexOf('could not be queried') >= 0);
    check('the pane says what this agent may not do, in the header instead of in one refusal per button',
        paneEl.innerHTML.indexOf('no administrator rights here') >= 0 && paneEl.innerHTML.indexOf('SOCRAMETRICS') >= 0);
    check('the definition search answers with the display name in the language of the device and the values an enum allows',
        paneEl.innerHTML.indexOf('Verwendung von OneDrive') >= 0 && paneEl.innerHTML.indexOf('SkyDrive.admx') >= 0
        && paneEl.innerHTML.indexOf('alle getakteten Verbindungen blockieren') >= 0
        && paneEl.innerHTML.indexOf('data-dlact="gpuse"') >= 0);
    check('a boolean definition whose file states no values of its own is marked as the convention, not as a fact',
        paneEl.innerHTML.indexOf('(convention)') >= 0);
    check('the branch says the two writable roots and that a domain policy overwrites a local value',
        paneEl.innerHTML.indexOf('SOFTWARE\\Policies') >= 0 && paneEl.innerHTML.indexOf('CurrentVersion\\Policies') >= 0
        && paneEl.innerHTML.indexOf('3514 of the 3560') >= 0
        && paneEl.innerHTML.indexOf('a domain policy overwrites a local value') >= 0);
    check('the measured cost of each run stands at its button: the definition search and gpupdate are named as slow',
        paneEl.innerHTML.indexOf('about three seconds') >= 0 && paneEl.innerHTML.indexOf('about 75 seconds') >= 0);
    check('a device that was never read says that the listing is fast and changes nothing',
        inv.gpLocalPane(WIN, { data: null }).indexOf('about two seconds') >= 0
        && inv.gpLocalPane(WIN, { data: null }).indexOf('changes nothing') >= 0
        && inv.gpLocalPane(WIN, { data: null }).indexOf('Read the policies now') >= 0);
    check('v7.3.13 security settings: a device never read shows the read button and says that nothing is written',
        inv.gpSecPane(WIN, { data: null }).indexOf('data-dlact="gpsec"') >= 0 && inv.gpSecPane(WIN, { data: null }).indexOf('Nothing is written') >= 0 && inv.gpSecPane(WIN, { data: null }).indexOf('not read yet') >= 0);
    const secHtml = inv.gpSecPane(WIN, { data: { secTime: '2026-12-07T10:00:00Z', secExit: 0, secAdmin: false, secError: '', sections: { 'System Access': { MinimumPasswordLength: '8', LockoutBadCount: '5' }, 'Privilege Rights': { SeShutdownPrivilege: '*S-1-5-32-544' } } } });
    check('v7.3.13 security settings: both sections are listed setting by setting, and a missing administrator right is named instead of hidden',
        secHtml.indexOf('System Access') >= 0 && secHtml.indexOf('MinimumPasswordLength') >= 0 && secHtml.indexOf('Privilege Rights') >= 0 && secHtml.indexOf('SeShutdownPrivilege') >= 0 && secHtml.indexOf('no administrator rights') >= 0);
    check('v7.3.14 security settings: every setting of the two write sections has an Apply button bound to the write (gpsecset), and a read-only section says so',
        secHtml.indexOf('data-dlact="gpsecset"') >= 0 && secHtml.indexOf('data-secval=') >= 0 &&
        inv.gpSecPane(WIN, { data: { secTime: '2026-12-07T10:00:00Z', secExit: 0, secAdmin: true, sections: { 'Some Other Section': { Foo: '1' } } } }).indexOf('read only') >= 0);
    check('the outcome of the last change is reported per operation, including both refusals the device really gave',
        paneEl.innerHTML.indexOf('without administrator rights') >= 0 && paneEl.innerHTML.indexOf('this value is not there') >= 0
        && paneEl.innerHTML.indexOf('refused') >= 0);
    check('the last gpupdate is reported with its exit code, its duration and the device text verbatim',
        paneEl.innerHTML.indexOf('exit code 0') >= 0 && paneEl.innerHTML.indexOf('75364 ms') >= 0
        && paneEl.innerHTML.indexOf('Computerrichtlinie') >= 0);
    check('gpKindText names the registry kinds in words and keeps the raw kind in the tooltip',
        inv.gpKindText('DWord').indexOf('number') >= 0 && inv.gpKindText('MultiString').indexOf('text list') >= 0
        && inv.gpKindText('ExpandString').indexOf('expandable') >= 0 && inv.gpKindText('DWord').indexOf('title="DWord"') >= 0
        && inv.gpKindText('Weird').indexOf('Weird') >= 0 && inv.gpKindText('').length > 0);
    inv.dlSelectBranch('gpgpo');
    check('the GPO branch lists the local policy object and marks a domain one that filtering excluded',
        !!paneEl && paneEl.innerHTML.indexOf('Richtlinien der lokalen Gruppe') >= 0 && paneEl.innerHTML.indexOf('LocalGPO') >= 0
        && paneEl.innerHTML.indexOf('filtered out') >= 0 && paneEl.innerHTML.indexOf('socrametrics.erfurt') >= 0,
        paneEl && paneEl.innerHTML.substring(0, 60));
    check('the client-side extensions are listed with their run time and any error',
        paneEl.innerHTML.indexOf('Client-side extensions') >= 0 && paneEl.innerHTML.indexOf('2026-12-02T11:30:14') >= 0);
    check('the GPO branch says that the read is slow, started by hand, and that a domain GPO overwrites the local values',
        paneEl.innerHTML.indexOf('45 to 84 seconds') >= 0 && paneEl.innerHTML.indexOf('never polled') >= 0
        && paneEl.innerHTML.indexOf('overwrite') >= 0 && paneEl.innerHTML.indexOf('deleted again') >= 0);
    check('the RSOP report is written into the protected folder only, and a device without one refuses the run',
        paneEl.innerHTML.indexOf('protected folder') >= 0);

    // ---------- the software restrictions of one device (v6.5.0, issue #21) ----------
    inv.dlApp.modalId = WIN.id;
    inv.dlApp.dlg = { id: WIN.id, row: WIN, d: details, lu: lu, sy: sy, net: net, tsk: tsk, sta: staWin, svc: svcWin, sh: shWin, gp: gpWin, sr: srWin };
    inv.dlSelectBranch('srp');
    check('the SRP branch lists every rule group the listing reported, with its level in words',
        !!paneEl && paneEl.innerHTML.indexOf('Unrestricted') >= 0 && paneEl.innerHTML.indexOf('Disallowed') >= 0
        && paneEl.innerHTML.indexOf('12 SRP rule(s)') >= 0 && paneEl.innerHTML.indexOf('C:\\Windows\\tracing') >= 0,
        paneEl && paneEl.innerHTML.substring(0, 60));
    check('the three rule shapes a real machine carries are all rendered: a UNC path with an administrative share, a bare name and a hash',
        paneEl.innerHTML.indexOf('\\\\10.0.0.17\\tfserv$\\TeleForm') >= 0 && paneEl.innerHTML.indexOf('TIF-stempeler.exe') >= 0
        && paneEl.innerHTML.indexOf('DC47E10333A36249A93B84E177D1E84C') >= 0);
    check('a hash rule shows the SHA256 subkey, the file name Windows stored and its size - the three facts a hash rule is identified by',
        paneEl.innerHTML.indexOf('0F9C59A708E8D4208FB06446AA2CE1F0F7E0857DEAF62503BF6408A9EE0324D3') >= 0
        && paneEl.innerHTML.indexOf('Restrictor.exe') >= 0 && paneEl.innerHTML.indexOf('253704 bytes') >= 0);
    check('the German description of a Disallowed rule survives the base64 transport into the rendered row',
        paneEl.innerHTML.indexOf('beschreibbar f') >= 0 && paneEl.innerHTML.indexOf('normale Benutzer') >= 0);
    check('every rule row offers Remove and carries level, kind and GUID so the operation can be built from the row alone',
        (paneEl.innerHTML.match(/data-dlact="srpdel"/g) || []).length === 7
        && /data-dlact="srpdel"[^>]*data-level="0"/.test(paneEl.innerHTML)
        && /data-dlact="srpdel"[^>]*data-kind="hashes"/.test(paneEl.innerHTML)
        && /data-dlact="srpdel"[^>]*data-guid="\{/.test(paneEl.innerHTML),
        (paneEl.innerHTML.match(/data-dlact="srpdel"/g) || []).length + ' remove buttons');
    check('the branch states the default level, the policy scope, the enforcement and how many executable types are covered',
        paneEl.innerHTML.indexOf('policy scope 1') >= 0 && paneEl.innerHTML.indexOf('this machine only') >= 0
        && paneEl.innerHTML.indexOf('executable type(s) covered') >= 0 && paneEl.innerHTML.indexOf('Authenticode check 0') >= 0);
    check('the pane says what this agent may not do, in the header instead of in one refusal per button',
        paneEl.innerHTML.indexOf('no administrator rights here') >= 0 && paneEl.innerHTML.indexOf('SOCRAMETRICS') >= 0);
    check('the lock-out rule is stated where the forms are: a Disallowed rule that covers the agent is refused, on the server and on the device',
        paneEl.innerHTML.indexOf('cut the only way back') >= 0 && paneEl.innerHTML.indexOf('only the rule subkey changes') >= 0);
    check('a device that was never read says the read is fast and changes nothing',
        inv.srSrpPane(WIN, { data: null }).indexOf('about two seconds') >= 0
        && inv.srSrpPane(WIN, { data: null }).indexOf('changes nothing') >= 0
        && inv.srSrpPane(WIN, { data: null }).indexOf('Read the restrictions now') >= 0);
    check('an agent whose executable is unknown is named, because then no rule can be checked and every change is refused',
        inv.srRightsNote({ admin: true, runAs: 'SYSTEM', agentPath: '' }).indexOf('agent executable unknown') >= 0
        && inv.srRightsNote({ admin: true, runAs: 'SYSTEM', agentPath: 'C:\\x\\MeshAgent.exe' }).indexOf('agent executable unknown') < 0
        && inv.srRightsNote({ admin: false, runAs: 'user', agentPath: '' }).indexOf('no administrator rights') >= 0);
    inv.dlSelectBranch('srtest');
    check('the test box reports the computed SRP verdict, the blocked program and the honest AppLocker error of that machine',
        paneEl.innerHTML.indexOf('would these programs run?') >= 0 && paneEl.innerHTML.indexOf('blocked') >= 0
        && paneEl.innerHTML.indexOf('C:\\Windows\\tracing\\evil.exe') >= 0 && paneEl.innerHTML.indexOf('(not on the device)') >= 0
        && paneEl.innerHTML.indexOf('could not be written into the protected folder') >= 0
        && paneEl.innerHTML.indexOf('an indication, not a guarantee') >= 0);
    inv.dlSelectBranch('srp');
    check('the outcome of the last change is reported per operation, with the refusal the device really gave',
        paneEl.innerHTML.indexOf('Last change') >= 0 && paneEl.innerHTML.indexOf('refused') >= 0
        && paneEl.innerHTML.indexOf('E_ACCESSDENIED') >= 0 && paneEl.innerHTML.indexOf('would be a guess') >= 0);
    inv.dlSelectBranch('applocker');
    check('the AppLocker branch says that a stopped AppID service means the rules are NOT enforced, and where to start it',
        !!paneEl && paneEl.innerHTML.indexOf('AppIDSvc') >= 0 && paneEl.innerHTML.indexOf('not enforced') >= 0
        && paneEl.innerHTML.indexOf('Services branch') >= 0, paneEl && paneEl.innerHTML.substring(0, 60));
    check('the unreadable LOCAL policy is reported separately from the EFFECTIVE one, so it never looks like an empty policy',
        paneEl.innerHTML.indexOf('the LOCAL policy could not be read') >= 0 && paneEl.innerHTML.indexOf('EFFECTIVE policy') >= 0
        && paneEl.innerHTML.indexOf('Zugriff verweigert') >= 0);
    check('a machine with no AppLocker rule says so, instead of leaving an empty table that reads like "nothing was read"',
        paneEl.innerHTML.indexOf('no AppLocker rule is configured') >= 0);
    check('the allow-list behaviour is stated where the enforcement button is, with the measured verdict and the SID rule',
        paneEl.innerHTML.indexOf('AppLocker is an allow list') >= 0 && paneEl.innerHTML.indexOf('DeniedByDefault') >= 0
        && paneEl.innerHTML.indexOf('Identities are always SIDs') >= 0 && paneEl.innerHTML.indexOf('cut the only way back') >= 0);
    check('the enforcement events are listed with their German text intact',
        paneEl.innerHTML.indexOf('What the enforcement logged') >= 0
        && paneEl.innerHTML.indexOf('AppLocker-Richtlinie wurde erfolgreich') >= 0 && paneEl.innerHTML.indexOf('event 8001') >= 0);
    inv.dlSelectBranch('srtest');
    check('the test lives in its own branch, and the SRP and AppLocker panes point to it instead of repeating the box, so one run answers for both mechanisms',
        (paneEl.innerHTML.match(/data-dlact="srtest"/g) || []).length === 1
        && paneEl.innerHTML.indexOf('sr-files') >= 0);
    inv.dlApp.dlg = { id: WIN.id, row: WIN, d: details, lu: lu, sy: sy, net: net, tsk: tsk, sta: staWin, svc: svcWin, sh: shWin, gp: gpWin, sr: srWinAl };
    inv.dlSelectBranch('applocker');
    check('a device WITH AppLocker rules lists every collection with its enforcement mode and its rule count',
        !!paneEl && paneEl.innerHTML.indexOf('collections:') >= 0 && paneEl.innerHTML.indexOf('enforcing') >= 0
        && paneEl.innerHTML.indexOf('audit only') >= 0 && paneEl.innerHTML.indexOf('not configured') >= 0
        && paneEl.innerHTML.indexOf('3 rule(s)') >= 0, paneEl && paneEl.innerHTML.substring(0, 60));
    check('every rule row shows its action, its name, its rule type and its condition, and a Deny is coloured as one',
        paneEl.innerHTML.indexOf('Block the portable browser') >= 0 && paneEl.innerHTML.indexOf('FilePathRule') >= 0
        && paneEl.innerHTML.indexOf('FilePublisherRule') >= 0 && paneEl.innerHTML.indexOf('%WINDIR%') >= 0
        && /color:#a33">deny<\/b>/.test(paneEl.innerHTML) && /color:#1d7a3a">allow<\/b>/.test(paneEl.innerHTML));
    check('an identity is shown by its well-known name with the SID in the tooltip, because the SID is what a mutation carries',
        paneEl.innerHTML.indexOf('<span title="S-1-1-0">Everyone</span>') >= 0
        && paneEl.innerHTML.indexOf('<span title="S-1-5-32-545">Users</span>') >= 0);
    check('every rule row offers Remove and carries the collection and the rule id it needs',
        (paneEl.innerHTML.match(/data-dlact="aldel"/g) || []).length === 3
        && /data-dlact="aldel"[^>]*data-collection="Exe"/.test(paneEl.innerHTML)
        && /data-dlact="aldel"[^>]*data-ruleid="a1b2c3d4-/.test(paneEl.innerHTML));
    check('a running AppID service is reported as enforcing, and a German rule description survives into the row',
        paneEl.innerHTML.indexOf('rules are enforced') >= 0 && paneEl.innerHTML.indexOf('beschreibbar f') >= 0
        && paneEl.innerHTML.indexOf('was prevented from running') >= 0);
    check('srLevelWord, srModeWord and srSidText name the raw values in words and never invent one',
        inv.srLevelWord('0').indexOf('Disallowed') >= 0 && inv.srLevelWord('262144').indexOf('Unrestricted') >= 0
        && inv.srLevelWord('131072').indexOf('Basic user') >= 0 && inv.srLevelWord('').indexOf('not set') >= 0
        && inv.srLevelWord('4711').indexOf('4711') >= 0
        && inv.srModeWord('Enabled').indexOf('enforcing') >= 0 && inv.srModeWord('AuditOnly').indexOf('audit only') >= 0
        && inv.srModeWord('NotConfigured').indexOf('not configured') >= 0 && inv.srModeWord('Odd').indexOf('Odd') >= 0
        && inv.srSidText('S-1-5-18').indexOf('SYSTEM') >= 0 && inv.srSidText('S-1-5-21-9').indexOf('S-1-5-21-9') >= 0);
    check('the bulk write explains that EVERY device still checks the candidate against its own agent',
        inv.bkExplain('srset').indexOf('its own agent executable') >= 0 && inv.bkExplain('srset').indexOf('not a way around') >= 0
        && inv.bkExplain('srlist').indexOf('READ-ONLY') >= 0 && inv.bkExplain('srlist').indexOf('Nothing is changed') >= 0);
    inv.dlSelectBranch('devlogs');
    check('the device log branch offers the services, shared-folders, group-policy, restriction and collection logs too',
        inv.DL_DEVLOGS.filter(function (l) { return l.type === 'services'; }).length === 1 &&
        inv.DL_DEVLOGS.filter(function (l) { return l.type === 'shares'; }).length === 1 &&
        inv.DL_DEVLOGS.filter(function (l) { return l.type === 'policies'; }).length === 1 &&
        inv.DL_DEVLOGS.filter(function (l) { return l.type === 'templates'; }).length === 1 &&
        inv.DL_DEVLOGS.filter(function (l) { return l.type === 'restrictions'; }).length === 1 &&
        inv.DL_DEVLOGS.filter(function (l) { return l.type === 'printers'; }).length === 1 &&
        inv.DL_DEVLOGS.filter(function (l) { return l.type === 'collections'; }).length === 1 &&
        inv.DL_DEVLOGS.filter(function (l) { return l.type === 'byname'; }).length === 1 &&
        inv.DL_DEVLOGS.length === 21);

// ---------- v6.8.0 (issue #19): the information-collection branch, executed on both platforms ----------
const icPrevDlg = inv.dlApp.dlg, icPrevModal = inv.dlApp.modalId;
inv.dlApp.modalId = WIN.id;
inv.dlApp.dlg = { id: WIN.id, row: WIN, d: details, lu: lu, sy: sy, net: net, tsk: tsk, sta: staWin, svc: svcWin, sh: shWin, gp: gpWin, sr: srWin, pr: prWin, ic: icWin };
const icHtml = inv.icPane(Object.assign({}, WIN, { id: WIN.id }), icWin);
check("the collection branch renders the last run with its outcome, its duration and who started it",
    icHtml.indexOf("2026-12-03T04:05:06.000Z") >= 0 && icHtml.indexOf("partly answered") >= 0 &&
    icHtml.indexOf("the schedule (every 24h)") >= 0 && icHtml.indexOf("35 s") >= 0, icHtml.substring(0, 120));
check("a collection whose engine timed out is named AS A TIMEOUT, with the engine verdict - never as an empty list",
    icHtml.indexOf("no answer (the engine watchdog ended it)") >= 0 && icHtml.indexOf("Printers") >= 0);
check("the pane shows how many rows each engine stored, so a 0 is a fact and not a hole",
    icHtml.indexOf("303") >= 0 && icHtml.indexOf("199") >= 0 && icHtml.indexOf("214") >= 0);
check("a run is only done when EVERY engine answered - the pane says why partial is not done",
    icHtml.indexOf("partial") >= 0 && icHtml.indexOf("every engine stored a fresh answer") >= 0);
check("one partly answered collection keeps its reason visible",
    icHtml.indexOf("one configured log file could not be read") >= 0);
check("a collection another schedule owns is listed as skipped, WITH that reason (one automation per collection)",
    icHtml.indexOf("already collect themselves every 12 hour(s)") >= 0 && icHtml.indexOf("skipped") >= 0);
check("ALL SIX runs that are deliberately never automatic are listed with their reasons - the CAVE of the issue",
    icExcluded.every(function (x) { return icHtml.indexOf(x.label.replace(/&/g, '&amp;')) >= 0 && icHtml.indexOf(x.reason.substring(0, 40)) >= 0; }) &&
    icHtml.indexOf("never automatic") >= 0);
check("the pane says that a collection runs at a lowered process priority and one at a time per device",
    icHtml.indexOf("lowered process priority") >= 0 && icHtml.indexOf("one at a time per device") >= 0);
check("the pane states the interval and that this device is due",
    icHtml.indexOf("every <b>24</b> hour(s)") >= 0 && icHtml.indexOf("due") >= 0);
check("the run button exists and is a start action, and nothing asks for a typed device name (it writes nothing)",
    icHtml.indexOf('data-dlact="icrun"') >= 0 && icHtml.indexOf("Read everything now") >= 0 &&
    icHtml.indexOf("type=&quot;text&quot;") < 0 && icHtml.toLowerCase().indexOf("type the device name") < 0);
inv.dlApp.dlg = { id: WIN.id, row: Object.assign({}, WIN, { online: false }), d: details, ic: icWin };
check("the run button is disabled while the device is offline - it stays readable, only the action stops",
    inv.icPane(Object.assign({}, WIN, { online: false }), icWin).indexOf('data-dlact="icrun"') >= 0 &&
    /data-dlact="icrun"[^>]*disabled/.test(inv.icPane(Object.assign({}, WIN, { online: false }), icWin)));
inv.dlApp.dlg = icPrevDlg; inv.dlApp.modalId = icPrevModal;
const icLinHtml = inv.icPane(LIN, icLin);
check("a device that was never collected SAYS SO instead of showing an empty table",
    icLinHtml.indexOf("never been collected by this automation") >= 0 && icLinHtml.indexOf("The last run") < 0);
check("on Linux the three Windows-only collections are named as Windows-only, not as a switched-off engine",
    icLinHtml.indexOf("Windows only") >= 0 && icLinHtml.indexOf("Windows-only") >= 0 &&
    icLinHtml.indexOf("the license engine is switched off") < 0);
check("an interval of 0 is reported as OFF, not as an empty number",
    icLinHtml.indexOf(">off</b>") >= 0 && icLinHtml.indexOf("the interval is 0") >= 0);
check("a device another task holds is told which map holds it - one agent runs one command session at a time",
    icLinHtml.indexOf("prPending") >= 0 && icLinHtml.indexOf("one command session at a time") >= 0);
check("an empty answer renders instead of throwing (the branch is fetched with the other eleven and may fail)",
    typeof inv.icPane(WIN, {}) === "string" && inv.icPane(WIN, {}).indexOf('<div class="msec') === 0);
check("a state the server invents later is shown verbatim, never as a blank cell",
    inv.icStateWord("brand-new-state") === "brand-new-state" && inv.icStateWord("") === "?" &&
    inv.icStateWord("timeout").indexOf("watchdog") >= 0);
check("a timeout is red and an answered collection is green - the colour language of the panel",
    inv.icStateHtml("timeout").indexOf("#a33") >= 0 && inv.icStateHtml("answered").indexOf("#1d7a3a") >= 0 &&
    inv.icStateHtml("partial").indexOf("#a57b00") >= 0);
check("an unknown collection key falls back to the key itself, so a label is never blank",
    inv.icLabel(icWin, "nope") === "nope" && inv.icLabel(icWin, "printers") === "Printers" &&
    inv.icLabel(icWin, "gpos") === "Applied group policy objects (gpresult)");
check("the branch is the SECOND group of the Manage tree and the option the second of the bulk tree (one place to look)",
    inv.dlTree()[1].key === "collection" && inv.dlTree()[1].items[0].key === "collections" &&
    inv.bkTree()[1].key === "collection" && inv.bkTree()[1].items[0].key === "icall");
check("the bulk explanation names the lowered priority, the two-device bound, the skipped devices and that nothing is written",
    inv.bkExplain("icall").indexOf("LOWERED PROCESS PRIORITY") >= 0 && inv.bkExplain("icall").indexOf("two devices are collected at a time") >= 0 &&
    inv.bkExplain("icall").indexOf("skipped with a reason, never queued") >= 0 && inv.bkExplain("icall").indexOf("Nothing is written") >= 0);
check("the settings include list and the shared-save guard are defined in the composed panel script",
    typeof inv.icRenderIncludes === "function" && typeof inv.icIncludeField === "function" && typeof inv.icFillBulk === "function");
check("the shared save sends NOTHING for the include list when this view never rendered it - four buttons share doSaveSettings, so an empty field from another panel would have wiped the selection",
    (function () { var f; try { f = inv.icIncludeField(); } catch (e) { f = "threw: " + e.message; } return f === null; })());
    inv.dlSelectBranch('events');
    check('the events branch renders the stored event text with its Umlaut intact',
        !!paneEl && paneEl.innerHTML.indexOf('keine Freigabe erteilt') >= 0);
} catch (e) { check('tree navigation', false, String((e && e.message) || e)); }

// ---------- 5. the bulk register ----------
try {
    const bt = inv.bkTree();
    const bkeys = [];
    bt.forEach(function (g) { g.items.forEach(function (i) { bkeys.push(i.key); }); });
    const want = ['appupdates', 'osupdate', 'osupgrade', 'troubleshoot', 'users', 'setpw', 'netlist', 'tsklist', 'stalist', 'svclist', 'shlist', 'srlist', 'srtest', 'srset', 'prlist', 'prset', 'gplist', 'gpset', 'gpforce', 'licenses', 'syslogs', 'asset'];
    const lost = want.filter(function (k) { return bkeys.indexOf(k) < 0; });
    check('the bulk tree still offers every former batch operation plus the read of every engine (' + bkeys.length + ' in ' + bt.length + ' groups) - the floor grows when a new fleet option arrives (v8.3.0: the policy baseline)',
        lost.length === 0 && bkeys.length >= 35 && bt.length === 15, lost);

    // ---------- v6.6.0 (issue #22): the Templates sub-tab - a stored definition, additive only, applied through
    //           the engines that own it. The pane renderers are executed here, because a renderer that reads a
    //           field the route never sends only fails when an admin opens it. ----------
    check('v6.6.0 the bulk tree offers the template apply, and its explanation says the two things that matter: one section at a time, and never deletes',
        (function () {
            var t = (inv.bkTree() || []).filter(function (g) { return g.key === 'templates'; })[0];
            if (!t) { return false; }
            var it = (t.items || []).filter(function (x) { return x.key === 'dtapply'; })[0];
            var ex = inv.bkExplain('dtapply') || '';
            return !!it && it.help === 'bk.dtapply' && it.online === true && typeof it.fit === 'function' &&
                /ONE AT A TIME/.test(ex) && /never deletes/.test(ex) && /bypasses nothing/.test(ex) &&
                /Devices &gt; Templates/.test(ex);
        })());
    check('v6.6.0 the picker predicate of a template accepts Windows and Linux and refuses anything else - a template is not Windows-only, but two of its sections are',
        inv.dtFitWl({ platform: 'windows' }) === true && inv.dtFitWl({ platform: 'linux' }) === true &&
        inv.dtFitWl({ platform: 'other' }) === false && inv.dtFitWl({}) === false);
    check('v6.6.0 the editor has a field skeleton for EVERY operation a template may carry (33 in eight sections), and each one parses and names its own operation',
        (function () {
            var WANT = {
                startup: ['enable', 'disable'],
                services: ['create', 'start', 'enable', 'disable', 'change'],
                shares: ['create', 'change', 'grant'],
                network: ['setdns', 'setdhcp', 'addroute', 'addwifi', 'connectwifi'],
                tasks: ['create', 'enable', 'disable', 'change'],
                grouppolicy: ['set'],
                restrictions: ['srp_default', 'srp_add_path', 'srp_add_hash', 'srp_flag', 'al_add_path', 'al_add_publisher', 'al_add_hash', 'al_mode'],
                printers: ['add', 'change', 'share', 'config', 'addport']
            };
            var total = 0, bad = [];
            Object.keys(WANT).forEach(function (sec) {
                var have = inv.DT_SKELETONS[sec] || {};
                WANT[sec].forEach(function (op) {
                    total++;
                    var sk = have[op];
                    if (sk == null) { bad.push(sec + '/' + op + ' missing'); return; }
                    if (sk.op !== op) { bad.push(sec + '/' + op + ' names ' + sk.op); return; }
                    var txt = inv.dtSkeleton(sec, op);
                    var back = null;
                    try { back = JSON.parse(txt); } catch (e) { bad.push(sec + '/' + op + ' does not parse'); return; }
                    if (back.op !== op) { bad.push(sec + '/' + op + ' skeleton text names ' + back.op); }
                });
                Object.keys(have).forEach(function (op) {
                    // a skeleton for an operation the server refuses would invite an admin to write a definition
                    // that can never be stored - so the two vocabularies must agree exactly
                    if (WANT[sec].indexOf(op) < 0) { bad.push(sec + '/' + op + ' is NOT in the additive vocabulary'); }
                });
            });
            return total === 33 && bad.length === 0 ? true : (console.log('       skeletons: ' + bad.join('; ')), false);
        })());
    check('v6.6.0 the WLAN skeleton is an OPEN profile - the editor never offers a passphrase field, because a template is stored',
        (function () {
            var w = JSON.parse(inv.dtSkeleton('network', 'addwifi'));
            return w.auth === 'open' && w.cipher === 'none' && JSON.stringify(w).indexOf('key') < 0;
        })());
    var dtMock = {
        template: {
            id: 'aabbccddeeff', name: 'Neuer Arbeitsplatz', note: 'Standard', packages: [
                { source: 'library', fileId: 'bbbbbbbbbbbb', name: 'probe.msi', ext: 'msi', size: 2048, args: '/qn', exists: true, missing: null },
                { source: 'library', fileId: 'deadbeefdead', name: 'gone.msi', ext: 'msi', size: 0, args: '', exists: false, missing: 'this package is no longer in the installer library' }],
            counts: { startup: 1, services: 0, shares: 0, network: 0, tasks: 0, grouppolicy: 1, restrictions: 0, packages: 2, total: 4 },
            sections: [
                { key: 'startup', label: 'Startup programs', platforms: 'Windows and Linux', ops: [{ op: 'disable', target: 'OneDrive', full: { op: 'disable', kind: 'run', name: 'OneDrive' } }] },
                { key: 'services', label: 'Services', platforms: 'Windows and Linux', ops: [] },
                { key: 'shares', label: 'Shared folders', platforms: 'Windows and Linux', ops: [] },
                { key: 'network', label: 'Network settings', platforms: 'Windows and Linux', ops: [] },
                { key: 'tasks', label: 'Scheduled tasks', platforms: 'Windows and Linux', ops: [] },
                { key: 'printers', label: 'Printers', platforms: 'Windows and Linux', ops: [] },
                { key: 'grouppolicy', label: 'Group policies', platforms: 'Windows only', ops: [{ op: 'set', target: 'TargetReleaseVersion', full: { op: 'set', hive: 'hklm', name: 'TargetReleaseVersion' } }] },
                { key: 'restrictions', label: 'Software restrictions', platforms: 'Windows only', ops: [] }]
        },
        missing: [{ index: 1, name: 'gone.msi', reason: 'this package is no longer in the installer library' }],
        caveats: [{ key: 'sid', text: 'A share permission travels as a SID.' }, { key: 'command', text: 'A scheduled-task definition carries its COMMAND TEXT.' }],
        refusals: [{ section: 'services', label: 'Services', op: 'stop', reason: 'Stopping a service can take a machine out of service.' },
            { section: 'localusers', label: 'localusers', op: '*', reason: 'Local accounts are never part of a template.' }]
    };
    inv.dtApp.list = {
        sections: [{ key: 'startup', label: 'Startup programs', allowed: ['enable', 'disable'] },
            { key: 'services', label: 'Services', allowed: ['create', 'start', 'enable', 'disable', 'change'] },
            { key: 'shares', label: 'Shared folders', allowed: ['create', 'change', 'grant'] },
            { key: 'network', label: 'Network settings', allowed: ['setdns', 'setdhcp', 'addroute', 'addwifi', 'connectwifi'] },
            { key: 'tasks', label: 'Scheduled tasks', allowed: ['create', 'enable', 'disable', 'change'] },
            { key: 'printers', label: 'Printers', allowed: ['add', 'change', 'share', 'config', 'addport'] },
            { key: 'grouppolicy', label: 'Group policies', allowed: ['set'] },
            { key: 'restrictions', label: 'Software restrictions', allowed: ['srp_default', 'srp_add_path'] }],
        limits: { templates: 50, devices: 200, ops: 20, packages: 20 }, caveats: dtMock.caveats, templates: []
    };
    inv.dtApp.files = [{ id: 'bbbbbbbbbbbb', name: 'probe.msi', ext: 'msi', size: 2048 }];
    inv.dtApp.current = dtMock;
    check('v6.6.0 the editor renders all eight sections, both packages, a Remove button per stored definition, and the operation select of each section offers ONLY the additive vocabulary',
        (function () {
            var h = inv.dtEditorHtml();
            var ok = ['Startup programs', 'Services', 'Shared folders', 'Network settings', 'Scheduled tasks', 'Printers', 'Group policies', 'Software restrictions']
                .every(function (x) { return h.indexOf(x) >= 0; }) &&
                h.indexOf('probe.msi') >= 0 && h.indexOf('gone.msi') >= 0 &&
                (h.match(/data-dtact="rmdef"/g) || []).length === 2 &&
                (h.match(/data-dtact="rmpkg"/g) || []).length === 2 &&
                (h.match(/class="filter-select dt-op"/g) || []).length === 8 &&
                h.indexOf('value="disable"') >= 0 && h.indexOf('value="setdns"') >= 0;
            // a refused operation must not be selectable anywhere in the editor
            var noBad = ['value="stop"', 'value="delete"', 'value="remove"', 'value="setip"', 'value="run"', 'value="revoke"', 'value="srp_del"', 'value="al_del"', 'value="delwifi"']
                .every(function (x) { return h.indexOf(x) < 0; });
            return ok && noBad;
        })());
    check('v6.7.0 the printer section of the editor offers exactly the five additive operations, and none of the six refused ones is selectable in it',
        (function () {
            var h = inv.dtEditorHtml();
            var want = ['add', 'change', 'share', 'config', 'addport'];
            var refused = ['delete', 'rename', 'unshare', 'delport', 'enable', 'disable'];
            var have = inv.DT_SKELETONS.printers || {};
            var sk = want.map(function (o) { return inv.dtSkeleton('printers', o); }).join(' ');
            // scoped to the printers section: enable and disable are legitimate operations of the startup, service
            // and task sections, so only THIS section's own select proves the printer vocabulary
            var at = h.indexOf('Printers');
            var seg = (at >= 0) ? h.substring(at, at + 1500) : '';
            var ok = Object.keys(have).length === 5 && want.every(function (o) { return have[o] && have[o].op === o; }) &&
                refused.every(function (o) { return have[o] == null; }) &&
                at >= 0 && want.every(function (o) { return seg.indexOf('value="' + o + '"') >= 0; }) &&
                refused.every(function (o) { return seg.indexOf('value="' + o + '"') < 0; }) &&
                h.indexOf('value="delport"') < 0 && h.indexOf('value="rename"') < 0 && h.indexOf('value="unshare"') < 0 &&
                sk.indexOf('sddl') < 0 && sk.indexOf('DriverStore') < 0 && sk.indexOf('inf') < 0;
            return ok ? true : (console.log('       editor: at=' + at + ' have=' + Object.keys(have).join('/') + ' seg=' + seg.substring(0, 200)), false);
        })());
    check('v6.6.0 the editor names a broken package reference loudly, lists what a template stores that a single run does not, and every refused operation with its reason',
        (function () {
            var h = inv.dtEditorHtml();
            return h.indexOf('no longer in the installer library') >= 0 &&
                h.indexOf('What a template stores that a single-device run does not') >= 0 &&
                h.indexOf('A share permission travels as a SID.') >= 0 && h.indexOf('carries its COMMAND TEXT') >= 0 &&
                h.indexOf('What a template never carries') >= 0 &&
                h.indexOf('Stopping a service can take a machine out of service.') >= 0 &&
                h.indexOf('Local accounts are never part of a template.') >= 0;
        })());
    check('v6.6.0 the editor carries the FULL definition of every stored op, so saving cannot drop a field - the short label is what a row shows, not what is stored',
        (function () {
            var secs = inv.dtApp.current.template.sections;
            var st = secs.filter(function (x) { return x.key === 'startup'; })[0];
            var gp = secs.filter(function (x) { return x.key === 'grouppolicy'; })[0];
            return st.ops[0].full.kind === 'run' && st.ops[0].target === 'OneDrive' &&
                gp.ops[0].full.hive === 'hklm' && gp.ops[0].target === 'TargetReleaseVersion';
        })());
    check('v6.6.0 the apply sheet uses the SHARED picker and has no device selection of its own - there is exactly one device picker in this plugin',
        (function () {
            var h = inv.dtApplyHtml();
            return h.indexOf('id="dtTargetBody"') >= 0 && h.indexOf('dtSelInfo') >= 0 &&
                h.indexOf('one at a time') >= 0 && h.indexOf('never deletes, stops or restarts') >= 0 &&
                h.indexOf('deployment engine') >= 0 &&
                (h.match(/<select/g) || []).length === 0;
        })());
    check('v6.6.0 the apply sheet of a template with a broken package says so instead of offering a run that would be refused',
        (function () {
            var h = inv.dtApplyHtml();
            return h.indexOf('This template cannot be applied') >= 0 && h.indexOf('gone.msi') >= 0 &&
                h.indexOf('Repair it in the editor first') >= 0;
        })());
    check('v6.6.0 a template with no broken reference offers the run and names the sections and packages it writes',
        (function () {
            inv.dtApp.current = { template: JSON.parse(JSON.stringify(dtMock.template)), missing: [], caveats: [], refusals: [] };
            inv.dtApp.current.template.packages = [dtMock.template.packages[0]];
            var h = inv.dtApplyHtml();
            var out = h.indexOf('This template cannot be applied') < 0 && h.indexOf('data-dtact="run"') >= 0 &&
                h.indexOf('Startup programs') >= 0 && h.indexOf('Group policies') >= 0 &&
                h.indexOf('1 package(s) are handed to the deployment engine') >= 0;
            inv.dtApp.current = dtMock;
            return out;
        })());
    check('every bulk option has an explanation, a device filter and an online policy',
        bkeys.every(function (k) {
            let it = null;
            bt.forEach(function (g) { g.items.forEach(function (i) { if (i.key === k) { it = i; } }); });
            return !!(it && typeof it.fit === 'function' && typeof it.online === 'boolean' && inv.bkExplain(k).length > 40);
        }));
    check('a bulk option only admits the devices it can use (winget: Windows; asset push: everything)',
        (function () {
            let wgIt = null, asIt = null;
            bt.forEach(function (g) { g.items.forEach(function (i) { if (i.key === 'appupdates') { wgIt = i; } if (i.key === 'asset') { asIt = i; } }); });
            return wgIt.fit({ platform: 'windows' }) === true && wgIt.fit({ platform: 'linux' }) === false && asIt.fit({ platform: 'other' }) === true;
        })());
} catch (e) { check('bulk tree', false, String((e && e.message) || e)); }

// ---------- 6. the shared picker: omit vs show-disabled, and location expansion ----------
try {
    inv.dpData.devices = [
        { id: 'node//w1', host: 'w1', given: 'Win 1', meshid: 'mesh//g1', online: true, platform: 'windows' },
        { id: 'node//l1', host: 'l1', given: 'Lin 1', meshid: 'mesh//g1', online: false, platform: 'linux' },
        { id: 'node//o1', host: 'o1', given: 'Other', meshid: 'mesh//g2', online: true, platform: 'other' }
    ];
    inv.dpData.locations = [{ id: 'mesh//g1', name: 'HQ' }, { id: 'mesh//g2', name: 'Remote' }];
    inv.dpData.loading = null;
    const tbody = makeEl('pk'); tbody.id = 'pk';
    const realLookup = lookup;
    lookup = function (id) { return (id === 'pk') ? tbody : realLookup(id); };
    inv.dpRender('pk', { applicable: function (d) { return d.platform === 'windows'; }, omit: true, why: 'windows only', infoId: null });
    check('picker with omit=true (bulk) leaves a device the option cannot use out entirely',
        tbody.innerHTML.indexOf('Win 1') >= 0 && tbody.innerHTML.indexOf('Lin 1') < 0 && tbody.innerHTML.indexOf('Other') < 0 &&
        tbody.getAttribute('data-dp-hidden') === '2', tbody.getAttribute('data-dp-hidden'));
    inv.dpRender('pk', { applicable: function (d) { return d.platform === 'windows'; }, omit: false, why: 'windows only', infoId: null });
    check('picker with omit=false (deployment) shows the same device disabled, with the reason',
        tbody.innerHTML.indexOf('Other') >= 0 && tbody.innerHTML.indexOf('disabled') >= 0 && tbody.innerHTML.indexOf('windows only') >= 0);
    check('picker flags an offline device instead of hiding it', tbody.innerHTML.indexOf('(offline)') >= 0);
    check('picker offers one select-all box for what the option can use', tbody.innerHTML.indexOf('swAllc') >= 0);
    tbody.querySelectorAll = function (sel) {
        if (sel === 'tr') {
            return [{
                querySelector: function () { return { checked: true, value: 'mesh//g1' }; },
                querySelectorAll: function () { return [{ value: 'node//w1', checked: true, disabled: false }, { value: 'node//l1', checked: true, disabled: false }]; }
            }];
        }
        return [];
    };
    const sel = inv.dpSelection('pk');
    check('a ticked location expands into its device ids, split into online and offline, with a summary',
        sel.nodeIds.join(',') === 'node//w1,node//l1' && sel.meshIds.join(',') === 'mesh//g1' &&
        sel.onlineIds.join(',') === 'node//w1' && sel.offline === 1 && sel.summary.indexOf('whole location') >= 0, sel);
    lookup = realLookup;
} catch (e) { check('shared picker', false, String((e && e.message) || e)); }

// ---------- v6.7.0 (issue #24): printers - both branches executed on both platforms ----------
try {
    const qW = inv.prQueuePane(WIN, prWin);
    const pW = inv.prPortsPane(WIN, prWin);
    const qL = inv.prQueuePane(LIN, prLin);
    const pL = inv.prPortsPane(LIN, prLin);
    check('v6.7.0 both printer branches render on BOTH platforms from a stored answer (a renderer that reads a field the route never sends only fails when an admin opens it)',
        [qW, pW, qL, pL].every(function (h) { return typeof h === 'string' && h.indexOf('<div class="msec wide">') === 0 && h.length > 400; }),
        [qW.length, pW.length, qL.length, pL.length].join('/'));
    check('v6.7.0 the Windows queue pane lists all six rows, names the machine printers apart from the two connections and shows the state in the device OWN word',
        qW.indexOf('OneNote (Desktop)') >= 0 && qW.indexOf('Broken Printer') >= 0 && qW.indexOf('Door Open') >= 0 &&
        (qW.match(/badge-builtin/g) || []).length === 2 && qW.indexOf('user connection') >= 0 &&
        qW.indexOf('4 printer(s) of this device') >= 0 && qW.indexOf('2 connection(s)') >= 0 &&
        qW.indexOf('3 job(s) in the queues') >= 0 && qW.indexOf('1 needing attention') >= 0);
    check('v6.7.0 a CONNECTION gets no buttons at all, and its badge title says why - for a row of a user hive it names that account',
        (function () {
            // the action cell of the connection row: from its badge to the end of THAT row, so the buttons of the
            // next row can neither save nor break the assertion
            const at = qW.indexOf('>connection</span>');
            const row = qW.substring(at, qW.indexOf('</tr>', at));
            const own = inv.prWhyNot(prWin.data.printers[2]);
            const hive = inv.prWhyNot(prWin.data.printers[5]);
            const mach = inv.prWhyNot(prWin.data.printers[3]);
            return at > 0 && row.indexOf('data-dlact=') < 0 &&
                own.indexOf('another machine') >= 0 && own.indexOf('managed on the server that shares it') >= 0 &&
                mach === '' && hive.indexOf('S-1-5-21-688740154-1118') >= 0 && hive.indexOf('loaded hive') >= 0 &&
                hive.indexOf('service') >= 0;
        })());
    check('v6.7.0 a printer with jobs in its queue has a DISABLED Delete whose title names the count, while the same printer keeps its other buttons',
        (function () {
            const at = qW.indexOf('data-name="HP LaserJet" data-help="pr.delete"');
            return at > 0 && qW.substring(at, at + 320).indexOf('disabled') >= 0 &&
                qW.substring(at, at + 500).indexOf('3 print job(s) are in this queue') >= 0 &&
                qW.indexOf('data-dlact="predit" data-id="node//w1" data-name="HP LaserJet"') >= 0;
        })());
    check('v6.7.0 the create form offers a SELECT of the drivers and ports THAT device reported - never a typed driver name, because it must match exactly',
        qW.indexOf('class="pr-driver filter-select"') >= 0 && qW.indexOf('class="pr-port filter-select"') >= 0 &&
        qW.indexOf('<option value="Microsoft Print To PDF">') >= 0 && qW.indexOf('<option value="HP LaserJet PCL">') >= 0 &&
        qW.indexOf('<option value="IP_10.0.0.9">') >= 0 && qW.indexOf('class="pr-driver filter-input"') < 0);
    check('v6.7.0 the Windows port pane marks the three kinds of not-deletable port with their own reason and gives the unused one a button',
        pW.indexOf('built-in') >= 0 && pW.indexOf('a port Windows creates itself is never deleted') >= 0 &&
        pW.indexOf('recreated by Windows automatically') >= 0 && pW.indexOf('HP LaserJet') >= 0 &&
        pW.indexOf('data-dlact="prportdel" data-id="node//w1" data-name="IP_10.0.0.10"') >= 0 &&
        pW.indexOf('data-name="COM1:"') < 0 && pW.indexOf('Standard TCP/IP Port') >= 0);
    check('v6.7.0 the port pane lists the installed drivers with their inf path and says that this engine never installs one',
        pW.indexOf('Installed drivers (3)') >= 0 && pW.indexOf('prnms009.inf') >= 0 &&
        pW.indexOf('never installs a driver') >= 0 && pW.indexOf('differ in case') >= 0);
    check('v6.7.0 the per-account block names the SID, its default printer and its connection, and says a hive is never mounted - because the agent is a service and its own view would be misleading',
        pW.indexOf('S-1-5-21-688740154-1118') >= 0 && pW.indexOf('winspool,Ne01:') >= 0 &&
        pW.indexOf('win32spl.dll') >= 0 && pW.indexOf('a hive is never mounted') >= 0 &&
        pW.indexOf('Signed-in accounts') >= 0);
    check('v6.7.0 the Linux queue pane offers Resume for the stopped queue and NO rename, and shows the queue flags instead of the four Windows configuration words',
        qL.indexOf('data-dlact="prenable"') >= 0 && qL.indexOf('data-dlact="prrename"') < 0 &&
        qL.indexOf('queue stopped') >= 0 && qL.indexOf('not accepting jobs') >= 0 && qL.indexOf('system default') >= 0 &&
        qL.indexOf('socket://10.0.0.9:9100') >= 0 && qL.indexOf('a queue name IS its identity') >= 0 &&
        qL.indexOf('class="pr-opts filter-input"') >= 0 && qL.indexOf('class="pr-duplex filter-select"') < 0);
    check('v6.7.0 the Linux port pane lists the backends and the models an add may name, with the cap said aloud, and states that a queue owns its URI',
        pL.indexOf('lpinfo') >= 0 && pL.indexOf('usb://Zebra') >= 0 && pL.indexOf('drv:///sample.drv/generic.ppd') >= 0 &&
        pL.indexOf('1204') >= 0 && pL.indexOf('owns</b> its device URI') >= 0 && pL.indexOf('data-dlact="prportadd"') < 0);
    check('v6.7.0 the Windows pane offers Rename and the four configuration fields, and never offers enable/disable - Windows has no queue state to stop',
        qW.indexOf('data-dlact="prrename"') >= 0 && qW.indexOf('class="pr-duplex filter-select"') >= 0 &&
        qW.indexOf('TwoSidedShortEdge') >= 0 && qW.indexOf('class="pr-paper filter-input"') >= 0 &&
        qW.indexOf('data-dlact="prenable"') < 0 && qW.indexOf('data-dlact="prdisable"') < 0);
    check('v6.7.0 an agent without rights and a stopped spooler are named ONCE per branch, and the column says it too - instead of eight identical access-denied lines',
        (function () {
            const h = inv.prQueuePane(WIN, prWinNoRights);
            const note = inv.prRightsNote(prWinNoRights.data, false);
            return note.indexOf('without administrator rights') >= 0 && note.indexOf('print spooler service is Stopped') >= 0 &&
                h.indexOf(note) >= 0 && h.indexOf('herrmann') >= 0 &&
                inv.prRightsNote(prWin.data, false) === '';
        })());
    check('v6.7.0 the last run is shown per operation with its outcome, including a refusal that names the queued jobs',
        qW.indexOf('Last change') >= 0 && qW.indexOf('<b style="color:#1d7a3a">ok</b>') >= 0 &&
        qW.indexOf('<b style="color:#a33">refused</b>') >= 0 && qW.indexOf('would destroy them') >= 0);
    check('v6.7.0 a device that was never read still renders both branches, with the Read button and without a table',
        (function () {
            const h1 = inv.prQueuePane(WIN, { data: null, pending: null });
            const h2 = inv.prPortsPane(LIN, {});
            return h1.indexOf('never read') >= 0 && h1.indexOf('data-dlact="prread"') >= 0 && h1.indexOf('<table') < 0 &&
                h2.indexOf('never read') >= 0 && h2.indexOf('<div class="msec wide">') === 0;
        })());
    check('v6.7.0 the state and configuration formatters keep the device own words and mark only what needs a look',
        inv.prStateText({ status: 'Normal', attention: false }, false).indexOf('#1d7a3a') >= 0 &&
        inv.prStateText({ status: 'Door Open', attention: true }, false).indexOf('#a33') >= 0 &&
        inv.prStateText({ status: '', attention: false }, false).indexOf('-') >= 0 &&
        inv.prConfigText({ duplex: 'OneSided', paper: 'A4', color: true, collate: true }, false).indexOf('A4') >= 0 &&
        inv.prConfigText({ cfgError: 'x' }, false).indexOf('not readable') >= 0 &&
        inv.prConfigText({ enabled: false, accepting: true }, true).indexOf('queue stopped') >= 0);
    check('v6.7.0 the bulk explanations say what the run does and what it never does',
        (function () {
            const l = inv.bkExplain('prlist');
            const w = inv.bkExplain('prset');
            return l.indexOf('READ-ONLY') >= 0 && l.indexOf('connections and default printers of the signed-in accounts') >= 0 &&
                w.indexOf('ONE printer definition') >= 0 && w.indexOf('never changed') >= 0 &&
                w.indexOf('never installed') >= 0 && w.indexOf('validated per device') >= 0;
        })());
    check('v6.7.0 the bulk tree has a Printing group of its own, in the same order as the dialog tree',
        (function () {
            const g = (inv.bkTree() || []).filter(function (x) { return x.key === 'printing'; })[0] || { items: [] };
            const t = (inv.dlTree() || []).filter(function (x) { return x.key === 'printing'; })[0] || { items: [] };
            return g.items.length === 3 && g.items[0].key === 'prlist' && g.items[1].key === 'prset' && g.items[2].key === 'bnprinters' &&
                t.items.length === 2 && t.items[0].key === 'prqueue' && t.items[1].key === 'prports' &&
                g.items[0].help === 'bk.prlist' && t.items[0].help === 'br.prqueue';
        })());
} catch (e) { check('v6.7.0 printer branches', false, String((e && e.message) || e)); }

// ---------- 7. small formatters the branches rely on ----------
check('a Windows task result code is shown in hex too (2147806726 -> 0x8004EE06, 267011 -> 0x41303); 0 stays empty',
    inv.tskHex('2147806726') === ' (0x8004EE06)' && inv.tskHex('267011') === ' (0x41303)' && inv.tskHex('0') === '');
check('the Network column sorts an IPv4 address as a NUMBER, so 10.0.0.9 stays before 10.0.0.10',
    inv.netIpNum('10.0.0.9') < inv.netIpNum('10.0.0.10') && inv.netIpNum('fe80::1') === -1 && inv.netIpNum('') === -1);
check('the interface picker lists the adapters of the open device and marks the one with the default route',
    inv.netIfaceOptions([{ name: 'Ethernet', isDefault: true, dhcp: true }, { name: 'WLAN', status: 'Disconnected' }]).indexOf('Ethernet (default route) - DHCP') >= 0);
check('the reset check facts render from a stored probe', inv.drCheckText({ hasProbe: true, probe: details.reset.probe }).indexOf('BitLocker off') >= 0);

// ---------- 8. by name: the flipped view (v6.9.0, issue #23) ----------
// The pane is built from PURE functions over the answer of `bn_index` / `bn_details`, so every one of them is
// executed here with a mock shaped like the real answer. What these assertions pin is the three rules of the
// area: a name is NOT the same object on every device (so the differing facts are named), the devices of a
// name are a RESULT and not a selection, and what the view refuses to offer says why.
try {
    const BN_SRC = {
        key: 'accounts', label: 'Local accounts', noun: 'account', eng: 'lu', win: true, nix: true,
        readonly: false, readonlyWhy: '', identity: 'the SID on Windows and the uid on Linux',
        facts: ['sid', 'enabled', 'admin', 'builtin', 'fullName', 'lastLogon', 'pwLastSet'],
        factLabels: { sid: 'SID / uid', enabled: 'enabled', admin: 'administrator', builtin: 'built-in administrator', fullName: 'full name', lastLogon: 'last logon', pwLastSet: 'password last set' },
        ops: [
            { op: 'enable', label: 'Enable it on every device that has it', pw: false, destructive: false, start: false, who: false, servers: false, shareName: false, gpValue: false, win: true, nix: true },
            { op: 'delete', label: 'DELETE the account on every device that has it', pw: false, destructive: true, start: false, who: false, servers: false, shareName: false, gpValue: false, win: true, nix: true }
        ],
        who: [{ sid: 'S-1-1-0', label: 'Everyone (S-1-1-0)' }], startTypes: ['automatic', 'manual'], gpTypes: ['dword', 'string']
    };
    const BN_IDX = {
        source: BN_SRC,
        names: [{
            name: 'smith', label: 'smith', sub: 'administrator', devices: 3, online: 2, rows: 3, blocked: 1,
            varied: ['sid', 'enabled'],
            diff: { sid: { values: ['S-1-5-21-1111-500', 'S-1-5-21-2222-501', 'S-1-5-21-3333-502'], more: 2 }, enabled: { values: ['yes', 'no'], more: 0 } },
            sample: { sid: 'S-1-5-21-1111-500', enabled: 'yes' }
        }],
        namesTotal: 1, truncated: false, devices: 5, listed: 3, neverListed: 2, maxDevices: 200, maxNames: 600,
        notBy: [{ area: 'PC reset, force restart', actions: 'dr_reset, reboot_now', reason: 'never a fleet action, by design' }],
        generated: '2026-12-03T10:00:00.000Z'
    };
    const BN_DET = {
        source: BN_SRC, name: 'smith', deviceCount: 3, neverListed: 2, held: 1, notBy: BN_IDX.notBy,
        devices: [
            { id: 'node//a1', host: 'PC-1', given: 'Office 1', group: 'HQ', platform: 'windows', online: true, listTime: '2026-12-01 08:00', heldBy: '', moreRows: 0,
              rows: [{ label: 'smith', sub: 'administrator', note: '', mutable: true, why: '', facts: { sid: 'S-1-5-21-1111-500', enabled: 'yes', admin: 'yes', builtin: 'no', fullName: '', lastLogon: '', pwLastSet: '' } }] },
            { id: 'node//a2', host: 'PC-2', given: '', group: 'HQ', platform: 'windows', online: false, listTime: '', heldBy: 'luPending', moreRows: 3,
              rows: [{ label: 'smith', sub: '', note: '', mutable: false, why: 'the built-in administrator account is never deleted', facts: { sid: 'S-1-5-21-2222-501', builtin: 'yes' } }] },
            { id: 'node//a3', host: 'ubu-1', given: 'Ubuntu lab', group: 'Lab', platform: 'linux', online: true, listTime: '2026-12-02 09:00', heldBy: '', moreRows: 0,
              rows: [{ label: 'smith', sub: '', note: '', mutable: true, why: '', facts: { sid: 'lu-linux-uid-1001', enabled: 'no' } }] }
        ]
    };

    check('v6.10.3 the by-name branches sit in the groups of the thing they flip (no separate by-name group), and the bulk tree keeps its order',
        inv.bkTree()[1].key === 'collection' && inv.bkTree().every(function (g) { return g.key !== 'byname'; }) &&
        inv.bkTree().reduce(function (n, g) { return n + g.items.filter(function (i) { return /^bn/.test(i.key); }).length; }, 0) === 9 &&
        inv.bkTree().every(function (g) { return g.items.every(function (i) { return !/^bn/.test(i.key) || (Array.isArray(i.bn) && i.bn.length > 0 && i.online === false); }); }));
    check('v6.9.0 every branch names the groupings it flips, and each of them is a grouping the server knows',
        (function () {
            const all = [];
            inv.bkTree().forEach(function (g) { g.items.forEach(function (i) { if (i.bn) { i.bn.forEach(function (k) { all.push(k); }); } }); });
            return all.length === 11 && (new Set(all)).size === 11 &&
                ['accounts', 'profiles', 'startup', 'services', 'tasks', 'shares', 'printers', 'netif', 'netroute', 'policies', 'restrictions']
                    .every(function (k) { return all.indexOf(k) >= 0 && inv.BN_SOURCE_LABELS[k]; });
        })());
    check('v6.9.0 a branch with two groupings renders a select of WHAT TO GROUP BY - a property of the view, never a device selection',
        inv.bnSourcesOf('bnaccounts').join(',') === 'accounts' && inv.bnSourcesOf('bnprofiles').join(',') === 'profiles' && inv.bnSourcesOf('bnnetwork').join(',') === 'netif,netroute' &&
        inv.bnSourcesOf('bnpolicy').join(',') === 'policies,restrictions' && inv.bnSourcesOf('bnstartup').join(',') === 'startup' &&
        inv.bnSourcesOf('icall').length === 0);
    check('v6.9.0 the eight branches share ONE explanation, and it names the three rules: the flipped view, that a name is not one object, and that the run is addressed by each device\'s own identity',
        (function () {
            const keys = ['bnaccounts', 'bnprofiles', 'bnstartup', 'bnservices', 'bntasks', 'bnshares', 'bnprinters', 'bnnetwork', 'bnpolicy'];
            return keys.every(function (k) {
                const e = inv.bkExplain(k) || '';
                return e.indexOf('FLIPPED') >= 0 && e.indexOf('not the same object') >= 0 &&
                    e.indexOf('NEVER by the name that was clicked') >= 0 && e.indexOf('sends no agent command') >= 0;
            });
        })());

    check('v6.9.0 a group row names the facts that DIFFER between the devices, by their LABEL, with the values - the versionVaried rule applied to every listing',
        (function () {
            const c = inv.bnDiffCell(BN_SRC, BN_IDX.names[0]);
            return c.indexOf('SID / uid') >= 0 && c.indexOf('S-1-5-21-1111-500') >= 0 && c.indexOf('S-1-5-21-3333-502') >= 0 &&
                c.indexOf('(+2 more)') >= 0 && c.indexOf('enabled') >= 0 && c.indexOf('yes') >= 0 && c.indexOf('no') >= 0;
        })());
    check('v6.9.0 a group whose facts are all the same says so in green instead of leaving the cell empty',
        inv.bnDiffCell(BN_SRC, { varied: [], diff: {} }).indexOf('identical on every device') >= 0 &&
        inv.bnDiffCell(BN_SRC, {}).indexOf('identical on every device') >= 0);
    check('v6.9.0 the count line separates "no device has that name" from "no device was ever asked" - an empty list must never read as a clean fleet',
        (function () {
            const t = inv.bnCountText(BN_IDX);
            return t.indexOf('1 distinct name(s)') >= 0 && t.indexOf('3 of 5') >= 0 && t.indexOf('2 of them were NEVER listed') >= 0;
        })());
    check('v6.9.0 an index over devices that were never listed says so in the table itself, and names where to read them',
        inv.bnNamesHtml({ source: BN_SRC, names: [], namesTotal: 0, listed: 0, devices: 5, neverListed: 5 }).indexOf('never asked') >= 0);
    check('v6.9.0 the name table row carries the name ESCAPED in its data attribute, so a name with a quote cannot break out of it',
        (function () {
            inv.bnApp.index = { source: BN_SRC, names: [{ name: 'a"onmouseover=alert(1)', label: 'a"onmouseover', sub: '', devices: 1, online: 1, rows: 1, blocked: 0, varied: [], diff: {} }], listed: 1 };
            inv.bnApp.filter = '';
            const h = inv.bnNamesHtml(inv.bnApp.index);
            return h.indexOf('&quot;') >= 0 && h.indexOf('\"onmouseover') < 0 && h.indexOf('data-bnact=\"name\"') >= 0;
        })());
    check('v6.9.0 the filter narrows the table client-side over the label AND the sub-label, case-insensitively, and sends nothing',
        (function () {
            inv.bnApp.index = BN_IDX;
            inv.bnApp.filter = 'SMI'; const a = inv.bnFiltered().length;
            inv.bnApp.filter = 'zzz'; const b = inv.bnFiltered().length;
            inv.bnApp.filter = ''; const c = inv.bnFiltered().length;
            return a === 1 && b === 0 && c === 1;
        })());
    check('v6.9.0 the exclusion list is rendered from the server\'s own answer, with every area and its reason - an omission nobody wrote down is indistinguishable from an oversight',
        (function () {
            const h = inv.bnNotByHtml(BN_IDX);
            return h.indexOf('PC reset, force restart') >= 0 && h.indexOf('dr_reset, reboot_now') >= 0 &&
                h.indexOf('never a fleet action, by design') >= 0 && h.indexOf('bnNotByBody') >= 0;
        })());
    check('v6.9.0 the identity sentence says what a row is and that building the view sends no agent command',
        inv.bnIdNoteHtml(BN_SRC).indexOf('STORED listing') >= 0 && inv.bnIdNoteHtml(BN_SRC).indexOf('no agent command') >= 0 &&
        inv.bnIdNoteHtml(BN_SRC).indexOf('the SID on Windows and the uid on Linux') >= 0 && inv.bnIdNoteHtml({}).indexOf('this area') >= 0);

    check('v6.9.0 an operation that DESTROYS something renders the field the NAME is typed into, with the name as its placeholder - the device count alone is not enough for a fleet-wide delete',
        (function () {
            inv.bnApp.name = 'smith'; inv.bnApp.op = 'delete';
            const h = inv.bnOpBar(BN_SRC, 3);
            return h.indexOf('id=\"bnConfirm\"') >= 0 && h.indexOf('placeholder=\"smith\"') >= 0 && h.indexOf('id=\"bnAck\"') >= 0 &&
                h.indexOf('3 device(s)') >= 0 && h.indexOf('data-bnact=\"run\"') >= 0;
        })());
    check('v6.9.0 a reversible operation asks for the acknowledgement but NOT for a typed name, and renders no field it does not need',
        (function () {
            inv.bnApp.name = 'smith'; inv.bnApp.op = 'enable';
            const h = inv.bnOpBar(BN_SRC, 3);
            return h.indexOf('id=\"bnAck\"') >= 0 && h.indexOf('bnConfirm') < 0 && h.indexOf('bnPw1') < 0 &&
                h.indexOf('bnServers') < 0 && h.indexOf('bnWho') < 0 && h.indexOf('bnGpValue') < 0 && h.indexOf('bnStart') < 0;
        })());
    check('v6.9.0 the fields of an operation are rendered from the server\'s descriptor: password, DNS servers, well-known identity, share name, policy kind and value, service start type - each ONLY for the operation that needs it',
        (function () {
            const f = function (od) { return inv.bnExtraFields(BN_SRC, od); };
            return f({ pw: true }).indexOf('bnPw1') >= 0 && f({ pw: true }).indexOf('autocomplete=\"new-password\"') >= 0 &&
                f({ servers: true }).indexOf('bnServers') >= 0 && f({ who: true }).indexOf('S-1-1-0') >= 0 &&
                f({ shareName: true }).indexOf('bnShareName') >= 0 &&
                f({ gpValue: true }).indexOf('bnGpType') >= 0 && f({ gpValue: true }).indexOf('multistring') < 0 &&
                f({ gpValue: true }).indexOf('dword') >= 0 && f({ start: true }).indexOf('automaticdelayed') < 0 &&
                f({ start: true }).indexOf('automatic') >= 0 && f({}) === '' && f(null) === '';
        })());
    check('v6.9.0 a READ-ONLY grouping shows the server\'s reason where the run button would be, and offers no operation at all',
        (function () {
            const ro = { key: 'restrictions', readonly: true, readonlyWhy: 'AppLocker is an allow list - deleting a rule stays per device.', ops: [] };
            const h = inv.bnOpBar(ro, 4);
            return h.indexOf('AppLocker is an allow list') >= 0 && h.indexOf('data-bnact=\"run\"') < 0 && h.indexOf('bnAck') < 0 &&
                inv.bnOpBar({ readonly: false, ops: [] }, 4) === '' && inv.bnOpBar(null, 4) === '';
        })());
    check('v6.9.0 an operation that exists on NEITHER platform is never offered - the list comes from the server, so the pane cannot invent one',
        inv.bnOpBar({ readonly: false, ops: [{ op: 'x', label: 'no', win: false, nix: false }] }, 3) === '');

    check('v6.9.0 the detail block states the rule that makes the view safe: the run is addressed by each device\'s own identity and the pane never sends one to the server',
        (function () {
            const h = inv.bnDetailsHtml(BN_DET);
            return h.indexOf('A name is not the same object on every device') >= 0 &&
                h.indexOf('never by the name you clicked') >= 0 && h.indexOf('re-reads each device') >= 0 &&
                h.indexOf('3 device(s), 2 online') >= 0;
        })());
    check('v6.9.0 a device shows the identity IT reported, a busy device names the map that holds it, and an offline one is red - never hidden',
        (function () {
            const h = inv.bnDevicesHtml(BN_DET);
            return h.indexOf('S-1-5-21-1111-500') >= 0 && h.indexOf('lu-linux-uid-1001') >= 0 &&
                h.indexOf('busy (luPending)') >= 0 && h.indexOf('offline') >= 0 && h.indexOf('never listed') >= 0 &&
                h.indexOf('Office 1') >= 0 && h.indexOf('PC-2') >= 0;
        })());
    check('v6.9.0 a row that cannot be changed says WHY in the row, in the warning colour - a refusal that is not written down looks like a bug',
        (function () {
            const h = inv.bnDevicesHtml(BN_DET);
            return h.indexOf('the built-in administrator account is never deleted') >= 0 && h.indexOf('#a57b00') >= 0;
        })());
    check('v6.9.0 a device with more rows of the same name than one run touches says how many were left alone',
        inv.bnDevicesHtml(BN_DET).indexOf('and 3 more row(s) of this name') >= 0);
    check('v6.9.0 an empty detail answer is a sentence, not a blank pane',
        inv.bnDevicesHtml({ devices: [] }) === '' && inv.bnDevicesHtml(null) === '' && inv.bnDetailsHtml(null) === '' &&
        inv.bnNamesHtml(null) === '' && inv.bnNotByHtml(null) === '' && inv.bnCountText(null) === '' &&
        inv.bnDetailsHtml({ name: 'x', deviceCount: 0, devices: [], source: BN_SRC }).indexOf('No device reports this name any more') >= 0);
    check('v6.9.0 every branch of the flipped view has its own sentence in the pane, so an admin knows what the grouping is before the table loads',
        Object.keys(inv.BN_BRANCH_NOTE).length === 9 && inv.bnSourcesOf &&
        ['bnaccounts', 'bnprofiles', 'bnstartup', 'bnservices', 'bntasks', 'bnshares', 'bnprinters', 'bnnetwork', 'bnpolicy']
            .every(function (k) { return String(inv.BN_BRANCH_NOTE[k] || '').length > 60; }));
    check('v6.9.0 the OneDrive case the issue names is reachable: startup by name, and only the reversible pair',
        (function () {
            const it = inv.bkTree().filter(function (g) { return g.key === 'automation'; })[0].items.filter(function (x) { return x.key === 'bnstartup'; })[0];
            return !!it && it.bn.join(',') === 'startup' && it.help === 'bk.bnstartup' &&
                inv.BN_BRANCH_NOTE.bnstartup.indexOf('OneDrive') >= 0 &&
                inv.BN_BRANCH_NOTE.bnstartup.indexOf('reversible pair') >= 0;
        })());
    inv.bnApp.index = null; inv.bnApp.filter = ''; inv.bnApp.name = ''; inv.bnApp.op = '';
} catch (e) { check('v6.9.0 by-name branches', false, String((e && e.message) || e)); }

// ---------- 9. windows privacy: the branch and the bulk pane, executed (v6.10.0, issue #25) ----------
// The pane is built from PURE functions over the answer of `pv_get` / `pv_status`, so every one of them is
// executed here with a mock shaped like the real answer. What these assertions pin are the three rules of the
// feature: the DEVICE is the authority, "not set" and "never read" are different states, and the gap between
// what a build knows and what this plugin recommends is stated instead of hidden.
try {
    const PV_SRC = {
        generated: '2026-12-04T10:00:00.000Z',
        source: { admxFiles: 224, policiesTotal: 3560, machineWritablePrivacy: 309 },
        coverage: { recommended: 46, machineWritablePrivacy: 309 },
        license: 'facts are not copyrightable expression',
        maxOps: 20,
        groups: [{ name: 'Diagnostic data', entries: ['AllowTelemetry', 'DisableAdvertisingId'] }, { name: 'App access', entries: ['LetAppsAccessLocation'] }],
        excluded: [
            { policy: 'AllowCommercialDataPipeline', reason: 'deprecated by Microsoft: works only on Windows 10 1809' },
            { policy: 'DisableDiagnosticDataViewer', reason: 'the name reads like privacy and is the opposite: it hides FROM THE USER what was collected' }
        ]
    };
    const PV = {
        nodeId: 'node//w1', host: 'win-host', given: 'Büro-PC 1', windows: true, loaded: true, tableError: '',
        listed: true, listTime: '2026-12-01 08:00', admxTime: '2026-12-02 09:00', admxPolicies: 3560, admxFiles: 224,
        availability: { checked: true, defined: ['AllowTelemetry'], missing: ['DisableAdvertisingId', 'LetAppsAccessLocation'] },
        census: {
            privacyPolicies: 309, total: 384,
            covered: [{ name: 'AppPrivacy', policies: 30 }],
            uncovered: [{ name: 'SomeBrandNewCopilotCategory', policies: 7 }]
        },
        counts: { total: 3, recommended: 1, differs: 1, notSet: 1, neverListed: 0 },
        maxOps: 20, groups: PV_SRC.groups, excluded: PV_SRC.excluded,
        rows: [
            { id: 'AllowTelemetry', group: 'Diagnostic data', note: 'How much diagnostic data Windows sends.', caveat: 'The stricter value 0 works only on Enterprise and Education editions.', recommend: '1', valueName: 'AllowTelemetry', key: 'Software\\Policies\\Microsoft\\Windows\\DataCollection', gpType: 'dword', allowedValues: ['0', '1', '3'], current: '1', currentKind: 'DWord', state: 'recommended' },
            { id: 'DisableAdvertisingId', group: 'Diagnostic data', note: 'Turns off the advertising ID.', caveat: '', recommend: '1', valueName: 'DisabledByGroupPolicy', key: 'Software\\Policies\\Microsoft\\Windows\\AdvertisingInfo', gpType: 'dword', allowedValues: [], current: '0', currentKind: 'DWord', state: 'differs' },
            { id: 'LetAppsAccessLocation', group: 'App access', note: 'Windows apps may not use location.', caveat: 'FORCE DENY breaks every app that needs a position.', recommend: '2', valueName: 'LetAppsAccessLocation', key: 'Software\\Policies\\Microsoft\\Windows\\AppPrivacy', gpType: 'dword', allowedValues: ['0', '1', '2'], current: '', currentKind: '', state: 'not-set' }
        ]
    };
    // v6.10.1: the category list counts how many recommendations each category holds, so the rows have to say
    // which category they belong to - the server's pvDeviceRows has carried categoryRef since v6.10.0.
    PV.rows.forEach(function (r) { r.categoryRef = 'AppPrivacy'; });

    // v6.10.1: a browse answer shaped exactly like lib/privacy.js pvBrowseView returns one - every policy of ONE
    // category, with the values its OWN definition declares, what the device has now, and the recommendation as
    // a badge. Three cases, because the pane has to tell them apart: writable with a recommendation, writable
    // but outside the two policy roots, and defined without any writable value name.
    const PV_BROWSE = JSON.parse(JSON.stringify(PV));
    PV_BROWSE.browse = {
        categories: ['AppPrivacy'], time: '2026-12-03 10:00',
        policies: [
            {
                name: 'LetAppsAccessLocation', display: 'Windows-App-Zugriff auf den Standort', admx: 'AppPrivacy.admx',
                pclass: 'Machine', key: 'Software\\Policies\\Microsoft\\Windows\\AppPrivacy',
                valueNames: ['LetAppsAccessLocation'],
                elements: [{ valueName: 'LetAppsAccessLocation', kind: 'enum', gpType: 'dword', implied: false, values: [{ value: '0', label: 'user decides' }, { value: '2', label: 'force deny' }] }],
                current: { LetAppsAccessLocation: null },
                recommended: { value: '2', valueName: 'LetAppsAccessLocation', note: 'Windows apps may not use location.', caveat: 'FORCE DENY breaks every app that needs a position.', group: 'App access' },
                writable: true
            },
            {
                name: 'SomeServicePolicy', display: 'Dienst ausserhalb der Wurzeln', admx: 'X.admx', pclass: 'Machine',
                key: 'SYSTEM\\CurrentControlSet\\Services\\SomeSvc', valueNames: ['Start'],
                elements: [{ valueName: 'Start', kind: 'decimal', gpType: 'dword', implied: false, values: [{ value: '4', label: 'disabled' }] }],
                current: { Start: '2' }, recommended: null, writable: false
            },
            {
                name: 'NoValuePolicy', display: 'Ohne Wertnamen', admx: 'Y.admx', pclass: 'Machine',
                key: 'Software\\Policies\\Microsoft\\Windows\\Y', valueNames: [], elements: [],
                current: {}, recommended: null, writable: false
            }
        ]
    };
    const PV_FRESH = JSON.parse(JSON.stringify(PV));
    PV_FRESH.listed = false; PV_FRESH.listTime = ''; PV_FRESH.admxTime = ''; PV_FRESH.admxPolicies = 0;
    PV_FRESH.availability = { checked: false, defined: [], missing: [] };
    PV_FRESH.census = null;
    PV_FRESH.counts = { total: 3, recommended: 0, differs: 0, notSet: 0, neverListed: 3 };
    PV_FRESH.rows.forEach(function (r) { r.state = 'never-listed'; r.current = ''; });

    check('v7.0.2 privacy is its own group in the Manage dialog (not a branch of group policy), Windows-only, and a Linux device still SEES it with the reason instead of losing it',
        (function () {
            const g = (inv.dlTree() || []).filter(function (x) { return x.key === 'privacy'; })[0] || { items: [] };
            const it = (g.items || []).filter(function (x) { return x.key === 'privacy'; })[0];
            return g.items.length === 1 && !!it && it.help === 'br.privacy' && typeof it.ok === 'function' &&
                it.ok(WIN) === true && it.ok(LIN) === false &&
                String(it.why || '').indexOf('Windows privacy settings are group policies') >= 0;
        })());
    check('v7.0.2 the bulk tree has privacy as its own group, the same group as in the Manage dialog, so one option is found in the same place for one device or for many',
        (function () {
            const g = (inv.bkTree() || []).filter(function (x) { return x.key === 'privacy'; })[0] || { items: [] };
            const it = (g.items || []).filter(function (x) { return x.key === 'pvset'; })[0];
            return g.items.length === 1 && !!it && it.help === 'bk.pvset' && it.online === true &&
                typeof it.fit === 'function' && it.fit({ platform: 'windows' }) === true && it.fit({ platform: 'linux' }) === false;
        })());
    check('v6.10.0 the branch renders the FOUR honest states apart - already recommended, set to something else, not set, and never read - and names the current value beside the recommended one',
        (function () {
            const h = inv.pvPane(WIN, PV);
            return h.indexOf('already the recommended value') >= 0 && h.indexOf('set to something else') >= 0 &&
                h.indexOf('not set on this device') >= 0 && h.indexOf('>1<') >= 0 && h.indexOf('= 0</div>') >= 0 &&
                h.indexOf('>2<') >= 0 && h.indexOf('of 0 / 1 / 3') >= 0 && h.indexOf('DisabledByGroupPolicy') >= 0;
        })());
    check('v6.10.0 a device that was NEVER read says so in the headline and in every row - it must not look like a device with clean privacy settings',
        (function () {
            const h = inv.pvPane(WIN, PV_FRESH);
            return h.indexOf('this device was never read') >= 0 && h.indexOf('not <b>clean</b>') >= 0 &&
                h.indexOf('Every row below says') >= 0 && h.indexOf('never-listed') < 0;
        })());
    check('v6.10.0 a recommendation this build does not define is NAMED, so a Windows upgrade shows up instead of silently writing to a path that no longer means anything',
        (function () {
            const h = inv.pvPane(WIN, PV);
            return h.indexOf('2') >= 0 && h.indexOf('NOT defined by this device') >= 0 &&
                h.indexOf('DisableAdvertisingId, LetAppsAccessLocation') >= 0 &&
                h.indexOf('a Windows build difference, not an error') >= 0;
        })());
    check('v6.10.0 an unchecked build says "not asked yet" instead of claiming every recommendation is defined - the absence of evidence is not evidence of absence',
        inv.pvPane(WIN, PV_FRESH).indexOf('not asked yet') >= 0 &&
        inv.pvPane(WIN, PV_FRESH).indexOf('NOT defined by this device') < 0);
    // v6.10.1: the gap stopped being a wall of uncovered categories and became one number plus a list you have
    // to ask for. What it must still say is the reason the number is computed from the DEVICE at all: a category
    // a future Windows release adds shows up here by itself, and the uncovered ones are not blocked.
    check('v6.10.1 the gap is ONE number plus a collapsed list, it names the uncovered categories only when asked, and it says they are not blocked - the v6.10.0 wall of 263 uncovered policies read as a to-do list and hid that every one of them is writable',
        (function () {
            const h = inv.pvGapHtml(PV);
            return h.indexOf('Coverage:') >= 0 && h.indexOf('309') >= 0 && h.indexOf('3') >= 0 &&
                h.indexOf('nobody has written an opinion about yet') >= 0 &&
                h.indexOf('Which categories have no recommendation yet (1)') >= 0 &&
                h.indexOf('pvGapBody') >= 0 && h.indexOf('style="display:none') >= 0 &&
                h.indexOf('SomeBrandNewCopilotCategory (7)') >= 0 &&
                h.indexOf('These are not blocked') >= 0 && h.indexOf('visible instead of silently missing') >= 0;
        })());
    check('v6.10.1 without a census the gap says nothing at all, and the coverage text is the one that asks for a run - reporting a gap of zero policies would claim a fact nobody measured',
        inv.pvGapHtml(PV_FRESH) === '' && inv.pvGapHtml(null) === '' &&
        inv.pvCoverageHtml(PV_FRESH).indexOf('has not been asked what it defines yet') >= 0 &&
        inv.pvCoverageHtml(PV_FRESH).indexOf('Check against this device') >= 0);

    check('v6.10.1 the coverage text counts the DEVICE\'S own definitions and says out loud that all of them are reachable - the number that is small is the number of opinions, not the number of settings',
        (function () {
            const h = inv.pvCoverageHtml(PV);
            return h.indexOf('<b>37</b>') >= 0 && h.indexOf('<b>2</b> categories') >= 0 &&
                h.indexOf('All of them are readable and writable from this branch') >= 0 &&
                h.indexOf('<b>3</b>') >= 0 && h.indexOf('34') >= 0 &&
                h.indexOf('a statement about this table and not a limit') >= 0 &&
                h.indexOf('Policy values') >= 0;
        })());

    check('v6.10.1 every category of the census gets a row with its own policy count, how many recommendations it has, and a browse button - an administrator recognises the names from gpedit.msc, and they come from the device',
        (function () {
            const h = inv.pvCategoryListHtml(PV);
            const appAt = h.indexOf('data-cat="AppPrivacy"'), newAt = h.indexOf('data-cat="SomeBrandNewCopilotCategory"');
            return appAt >= 0 && newAt > appAt && h.indexOf('data-dlact="pvbrowse"') >= 0 &&
                h.indexOf('>Browse<') >= 0 && h.indexOf('<b>3</b>') >= 0 &&
                h.indexOf('none - no opinion yet') >= 0 && inv.pvCategoryListHtml(PV_FRESH) === '';
        })());

    check('v6.10.1 the browsed category shows one row per WRITABLE VALUE with the values the device\'s own definition declares, the recommendation preselected, and what this device has right now',
        (function () {
            const h = inv.pvBrowseHtml(PV_BROWSE);
            return h.indexOf('Browsed: AppPrivacy') >= 0 && h.indexOf('3 policies') >= 0 &&
                h.indexOf('LetAppsAccessLocation') >= 0 && h.indexOf('force deny') >= 0 &&
                h.indexOf('<option value="2" selected>') >= 0 && h.indexOf('recommended: 2') >= 0 &&
                h.indexOf('FORCE DENY breaks every app') >= 0 && h.indexOf('not set') >= 0 &&
                h.indexOf('data-dlact="pvset"') >= 0 && h.indexOf('data-dlact="pvremove"') >= 0 &&
                h.indexOf('data-help="dl.pvval"') >= 0 && inv.pvBrowseHtml(PV) === '';
        })());

    check('v6.10.1 a browsed policy the plugin may not write says so IN ITS ROW instead of offering a button that the server would refuse - and the pane prints no registry path of its own, because the path travels only inside the dispatched operation',
        (function () {
            const h = inv.pvBrowseHtml(PV_BROWSE);
            return h.indexOf('outside the two group-policy roots - read-only here') >= 0 &&
                h.indexOf('declares no writable value name') >= 0 &&
                h.indexOf('CurrentControlSet') < 0 && h.indexOf('Software\\Policies') < 0 &&
                h.indexOf('Set-ItemProperty') < 0;
        })());

    check('v6.10.1 the browse result reaches the pane through pvPane, and a category that was already fetched offers to show it again rather than implying the answer is lost',
        (function () {
            const h = inv.pvPane(WIN, PV_BROWSE);
            return h.indexOf('Everything this build defines') >= 0 && h.indexOf('Browsed: AppPrivacy') >= 0 &&
                h.indexOf('Browsed - show again') >= 0 && inv.pvPane(WIN, PV).indexOf('Browsed:') < 0;
        })());
    check('v6.10.0 what the curation decided AGAINST is rendered from the server\'s own answer with the reason, including the policy whose name reads like privacy and whose effect is the opposite',
        (function () {
            const h = inv.pvExcludedHtml(PV);
            return h.indexOf('Deliberately not recommended (2') >= 0 && h.indexOf('AllowCommercialDataPipeline') >= 0 &&
                h.indexOf('1809') >= 0 && h.indexOf('hides FROM THE USER') >= 0 && h.indexOf('pvNotByBody') >= 0 &&
                inv.pvExcludedHtml({ excluded: [] }) === '';
        })());
    check('v6.10.0 a caveat is shown in the warning colour, because a recommendation without its downside is an advertisement',
        (function () {
            const h = inv.pvRowsHtml(PV, 'node//w1');
            return h.indexOf('#a57b00') >= 0 && h.indexOf('FORCE DENY breaks every app') >= 0 &&
                h.indexOf('Enterprise and Education editions') >= 0 && h.indexOf('class="pv-row"') >= 0 &&
                h.indexOf('class="pv-all"') >= 0;
        })());
    check('v6.10.0 the state colours follow the panel\'s language: green where the device already matches, red where the build does not define it, amber for everything in between',
        inv.pvStateHtml('recommended').indexOf('#1d7a3a') >= 0 && inv.pvStateHtml('defined').indexOf('#1d7a3a') >= 0 &&
        inv.pvStateHtml('missing').indexOf('#a33') >= 0 && inv.pvStateHtml('differs').indexOf('#a57b00') >= 0 &&
        inv.pvStateHtml('never-listed').indexOf('#a57b00') >= 0);
    check('v6.10.0 a state the server invents later is shown verbatim, never as a blank cell',
        inv.pvStateWord('brand-new-state') === 'brand-new-state' && inv.pvStateWord('') === '?');
    check('v6.10.0 a boolean policy with no declared options says "0 or 1" instead of showing an empty choice',
        inv.pvAllowed({ allowedValues: [] }) === '0 or 1' && inv.pvAllowed({ allowedValues: ['0', '1', '2'] }) === '0 / 1 / 2' &&
        inv.pvAllowed(null) === '0 or 1');
    check('v6.10.0 a Linux device is told that group policy is a Windows facility, instead of being shown an empty recommendation list',
        inv.pvPane(LIN, Object.assign({}, PV, { windows: false })).indexOf('Windows facility') >= 0 &&
        inv.pvPane(LIN, Object.assign({}, PV, { windows: false })).indexOf('pv-row') < 0);
    check('v6.10.0 a table that could not be read is REPORTED, never papered over with an empty pane',
        (function () {
            const h = inv.pvPane(WIN, { loaded: false, tableError: 'the curated table could not be read from /x/privacy-table.json: nope' });
            return h.indexOf('could not be read') >= 0 && h.indexOf('nothing is guessed in its place') >= 0 &&
                h.indexOf('pv-row') < 0 && inv.pvPane(WIN, null).indexOf('could not be read') >= 0;
        })());
    check('v6.10.0 the branch names the cap and why it exists, and offers the undo path beside the write',
        (function () {
            const h = inv.pvPane(WIN, PV);
            return h.indexOf('At most 20 per run') >= 0 && h.indexOf('ONE policy session') >= 0 &&
                h.indexOf('data-dlact="pvapply"') >= 0 && h.indexOf('data-dlact="pvrestore"') >= 0 &&
                h.indexOf('Remove the ticked values again') >= 0 && h.indexOf('data-dlact="pvcheck"') >= 0;
        })());
    check('v6.10.0 the bulk pane lists EXACTLY the values a fleet run would write, before anybody confirms it',
        (function () {
            const h = inv.pvBulkGroupHtml({ entries: PV.rows }, 'Diagnostic data');
            return h.indexOf('AllowTelemetry') >= 0 && h.indexOf('DisableAdvertisingId') >= 0 &&
                h.indexOf('LetAppsAccessLocation') < 0 && h.indexOf('>1<') >= 0 &&
                inv.pvBulkGroupHtml({ entries: PV.rows }, '').indexOf('LetAppsAccessLocation') >= 0 &&
                inv.pvBulkGroupHtml({ entries: [] }, '').indexOf('No recommendation') >= 0;
        })());
    check('v6.10.0 the bulk explanation names the three things that matter: the device is the authority, one group per run, and the previous value is reported so it can be undone',
        (function () {
            const e = inv.bkExplain('pvset') || '';
            return e.indexOf('Administrative Templates') >= 0 && e.indexOf('cannot go stale') >= 0 &&
                e.indexOf('ONE policy session per device') >= 0 && e.indexOf('previous value') >= 0 &&
                e.indexOf('skipped, never queued') >= 0;
        })());
    check('v6.10.0 the ticked rows are read from the branch scope only, so a second open dialog cannot contribute rows',
        (function () {
            const scope = { querySelectorAll: function (sel) { return sel === '.pv-row' ? [{ checked: true, value: 'AllowTelemetry' }, { checked: false, value: 'X' }, { checked: true, value: 'LetAppsAccessLocation' }] : []; } };
            return inv.pvTicked(scope).join(',') === 'AllowTelemetry,LetAppsAccessLocation' && inv.pvTicked(null).length === 0;
        })());
} catch (e) { check('v6.10.0 privacy branches', false, String((e && e.message) || e)); }

// ---------- 10. group policy on connect: the settings area, executed (v7.1.0, lib/gpoeditor.js) ----------
try {
    inv.peApp.groups = [{ id: 'mesh//grp1', name: 'HQ' }, { id: 'mesh//grp2', name: 'Lab' }];
    inv.peApp.cfg = { enabled: true, meshes: ['mesh//grp2'], forceUpdate: true,
        entries: [{ hive: 'hklm', path: 'SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection', name: 'AllowTelemetry', type: 'dword', value: '0' }] };
    inv.peRender();
    check('v7.1.0 the settings area shows the saved switch, the selected group ticked, and the definition in its row',
        lookup('peEnabled') && lookup('peEnabled').checked === true && lookup('peRows') && lookup('peRows').innerHTML.indexOf('AllowTelemetry') >= 0 &&
        lookup('peGroups') && lookup('peGroups').innerHTML.indexOf('value="mesh//grp2" checked') >= 0 && lookup('peGroups').innerHTML.indexOf('value="mesh//grp1" checked') < 0);
    inv.peApp.cfg = { enabled: false, meshes: [], forceUpdate: true, entries: [] };
    inv.peRender();
    check('v7.1.0 with nothing saved the area says plainly that no definition exists, and the switch stays off',
        lookup('peEnabled').checked === false && lookup('peRows').innerHTML.indexOf('No definition saved') >= 0);
    if (lookup('peNewPath')) { lookup('peNewPath').value = 'SOFTWARE\\Policies\\Microsoft\\Windows\\X'; }
    if (lookup('peNewName')) { lookup('peNewName').value = 'Y'; }
    if (lookup('peNewValue')) { lookup('peNewValue').value = '1'; }
    inv.peAdd();
    check('v7.1.0 adding a definition puts it in the list in the page and says it is not stored until the page Save',
        inv.peApp.cfg.entries.length === 1 && lookup('peMsg').textContent.indexOf('press the page Save button') >= 0);
    if (lookup('peNewPath')) { lookup('peNewPath').value = ''; }
    inv.peAdd();
    check('v7.1.0 a definition without a path or a value name is refused in the page, before the server is asked',
        inv.peApp.cfg.entries.length === 1 && lookup('peMsg').textContent.indexOf('needs a path and a value name') >= 0);
    inv.peApp.cfg = { enabled: false, meshes: [], forceUpdate: true, entries: [] };
    inv.peRender();
    if (lookup('peEnabled')) { lookup('peEnabled').checked = true; }
    inv.peSaveCore(function () { });
    check('v7.1.0 switching the enforcement ON with no group selected is refused in the page - nothing is sent',
        lookup('peMsg').textContent.indexOf('Select at least one device group') >= 0);
    inv.peApp.cfg = { enabled: false, meshes: [], forceUpdate: true, desiredOnConnect: false, entries: [] };
    inv.peApp.savedEntries = '[]';
    inv.peRender();
    if (lookup('peEnabled')) { lookup('peEnabled').checked = false; }
    check('v7.5.0 the enforcement section is written by the page Save only when it changed: an unchanged section is not dirty, a flipped switch is',
        inv.peDirty() === false && (function () { if (lookup('peEnabled')) { lookup('peEnabled').checked = true; } return inv.peDirty() === true; })());
try {
    const treeHtml = inv.gpTreeHtml({
        computer: { label: 'Computer Configuration', folders: [{ name: 'DataCollection', count: 1, time: '2026-12-04T10:00:00Z', policies: [
            { name: 'AllowTelemetry', display: 'Allow Telemetry', pclass: 'Machine', key: 'SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection', values: [{ valueName: 'AllowTelemetry', values: [{ label: 'Off', value: '0' }] }], writable: true }
        ] }] },
        user: { label: 'User Configuration', folders: [] }
    });
    check('v7.2.3 the tree has the domain structure: Computer and User Configuration, Administrative Templates, the category as a folder, the policy as a line',
        treeHtml.indexOf('Computer Configuration') >= 0 && treeHtml.indexOf('User Configuration') >= 0 && treeHtml.indexOf('Administrative Templates') >= 0 &&
        treeHtml.indexOf('DataCollection') >= 0 && treeHtml.indexOf('Allow Telemetry') >= 0);
    check('v7.2.3 a writable policy says yes in the tree, and a device that was never read says so instead of showing an empty tree',
        treeHtml.indexOf('>yes<') >= 0 && inv.gpTreeHtml(null).indexOf('has not been read yet') >= 0);} catch (e) { check('v7.1.0 policy tree rendering', false, String((e && e.message) || e)); }
    // v7.3.3: the policy editor of ONE device is one read-and-show action, a write area and a list - nothing else
    try {
        const edHtml = inv.gpEditorPane({ id: 'node//dev1', online: true }, { data: null });
        check('v7.3.8 the device policy editor is a window: one read action, no text field for a policy name, no list',
            edHtml.indexOf('data-dlact="gpedrun" data-id="node//dev1"') >= 0 && edHtml.indexOf('gpedPol-') < 0 &&
            edHtml.indexOf('gpedlist') < 0 && edHtml.indexOf('gpedadd') < 0 && edHtml.indexOf('gpedVn-') < 0);
        const edOffline = inv.gpEditorPane({ id: 'node//dev1', online: false }, { data: null });
        check('v7.3.8 an offline device gets its read button disabled',
            edOffline.indexOf('data-dlact="gpedrun" data-id="node//dev1" data-help="gp.edrun" disabled') >= 0);
        const win = inv.gpeditHtml({ computer: { label: 'Computer Configuration', folders: [{ name: 'Drahtlose Anzeige', count: 1, time: '', policies: [
            { name: 'PreventPinLogon', display: 'PIN-Kopplung erforderlich', pclass: 'Machine', key: 'Software\\Policies\\X', writable: true, types: [{ valueName: 'RequirePin', type: 'dword' }], values: [{ id: 'a', kind: 'boolean', valueName: 'RequirePin', values: [{ label: 'enabled', value: '1' }, { label: 'disabled', value: '0' }] }] }
        ] }] }, user: { label: 'User Configuration', folders: [] } }, { folder: 'computer|Drahtlose Anzeige', policy: 'PreventPinLogon', state: 'not' }, 'dev:node//dev1');
        check('v7.3.8 the window lists the folder and the setting, and offers Not configured / Enabled / Disabled as states, like the group-policy editor',
            win.indexOf('PIN-Kopplung erforderlich') >= 0 && win.indexOf('Drahtlose Anzeige') >= 0 && win.indexOf('Not configured') >= 0 &&
            win.indexOf('Enabled') >= 0 && win.indexOf('Disabled') >= 0 && win.indexOf('type="text"') < 0);    } catch (e) { check('v7.3.3 device policy editor branch renders', false, String((e && e.message) || e)); }
    try {
        const bulkHtml = inv.bkTree ? JSON.stringify(inv.bkTree()) : '';
        check('v7.3.3 the bulk tree no longer offers the read-the-tree or where-is-it-set buttons', bulkHtml.indexOf('gtread') < 0 && bulkHtml.indexOf('gtstate') < 0);
    } catch (e) { check('v7.3.3 bulk tree has no removed buttons', false, String((e && e.message) || e)); }
} catch (e) { check('v7.1.0 group policy on connect area', false, String((e && e.message) || e)); }

    // ---------- v7.3.7 the bulk run button: an option that is selected and nothing ticked says so in the page ----------
    try {
        inv.bkSelect('gptree');
        const hasRun = lookup('bkTargetBody') && lookup('bkTargetBody').innerHTML !== undefined;
        check('v7.3.7 selecting the policy editor option renders its run button', (lookup('bkTree') && lookup('bkTree').innerHTML.indexOf('data-bkact="run"') >= 0) || hasRun);
        inv.bkRun('gptree');
        check('v7.3.7 running the policy editor with nothing ticked says so in the page instead of doing nothing',
            (lookup('bkMsg').textContent || '').indexOf('Select devices') >= 0, lookup('bkMsg').textContent);
    } catch (e) { check('v7.3.7 bulk run button renders and reports', false, String((e && e.message) || e)); }
    // v7.3.9: the window is a tree - Computer Configuration, Administrative Templates and the categories as branches
    try {
        const treeWin = inv.gpeditHtml({ computer: { label: 'Computer Configuration', folders: [{ name: 'WirelessDisplay', count: 1, time: '', policies: [{ name: 'PreventPinLogon', display: 'PIN', pclass: 'Machine', key: 'k', writable: true, types: [], values: [{ id: 'a', kind: 'boolean', valueName: 'RequirePin', values: [{ label: 'enabled', value: '1' }, { label: 'disabled', value: '0' }] }] }] }] }, user: { label: 'User Configuration', folders: [] } }, { folder: 'computer|WirelessDisplay', policy: 'PreventPinLogon', state: 'not', open: {} }, 'bk');
        check('v7.3.9 the window is a tree: Computer Configuration, then Administrative Templates, then the category',
            treeWin.indexOf('Computer Configuration') >= 0 && treeWin.indexOf('Administrative Templates') >= 0 && treeWin.indexOf('WirelessDisplay') >= 0 && treeWin.indexOf('data-gpedact="toggle"') >= 0);
        const treeClosed = inv.gpeditHtml({ computer: { label: 'Computer Configuration', folders: [{ name: 'WirelessDisplay', count: 1, time: '', policies: [] }] }, user: { label: 'User Configuration', folders: [] } }, { folder: 'computer|WirelessDisplay', policy: '', state: 'not', open: { 'computer': false } }, 'bk');
        check('v7.3.9 a closed branch hides its children - the tree does not show every folder all the time',
            treeClosed.indexOf('WirelessDisplay') < 0 && treeClosed.indexOf('Computer Configuration') >= 0);
        check('v7.3.9 the scrollable parts carry a marker, so the scroll position survives a redraw',
            treeWin.indexOf('data-gpedscroll="left"') >= 0 && treeWin.indexOf('data-gpedscroll="mid"') >= 0);
    } catch (e) { check('v7.3.9 the window renders as a tree', false, String((e && e.message) || e)); }
    // v7.3.10: a setting that takes a value offers the values its definition declares as a choice, not a text field
    try {
        const valWin = inv.gpeditHtml({ computer: { label: 'Computer Configuration', folders: [{ name: 'AutoPlay', count: 1, time: '', policies: [{ name: 'NoAutorun', display: 'AutoPlay festlegen', pclass: 'Both', key: 'k', writable: true, types: [{ valueName: 'NoAutoRun', type: 'dword' }], values: [{ id: 'v', kind: 'enum', valueName: 'NoAutoRun', values: [{ label: 'Keine AutoAusfuehren-Befehle ausfuehren', value: '1' }, { label: 'AutoAusfuehren-Befehle automatisch ausfuehren', value: '2' }] }] }] }] }, user: { label: 'User Configuration', folders: [] } }, { folder: 'computer|AutoPlay', policy: 'NoAutorun', state: 'not', value: '2', open: {} }, 'bk');
        check('v7.3.10 a value setting offers its declared values as a choice (radio), with the chosen one marked, and no text field',
            valWin.indexOf('type="radio"') >= 0 && valWin.indexOf('value="2" checked') >= 0 && valWin.indexOf('value="1"') >= 0 && valWin.indexOf('type="text"') < 0);
        const freeWin = inv.gpeditHtml({ computer: { label: 'Computer Configuration', folders: [{ name: 'X', count: 1, time: '', policies: [{ name: 'SetLimit', display: 'Limit', pclass: 'Machine', key: 'k', writable: true, types: [], values: [{ id: 'b', kind: 'decimal', valueName: 'Limit', values: [] }] }] }] }, user: { label: 'User Configuration', folders: [] } }, { folder: 'computer|X', policy: 'SetLimit', state: 'not', open: {} }, 'bk');
        check('v7.3.10 a number without fixed values says so and offers one number field - not a silent empty field',
            freeWin.indexOf('names no fixed values') >= 0 && freeWin.indexOf('type="text"') >= 0);
        const nowWin = inv.gpeditHtml({ computer: { label: 'Computer Configuration', folders: [{ name: 'AutoPlay', count: 1, time: '', policies: [{ name: 'NoAutorun', display: 'AutoPlay festlegen', pclass: 'Both', key: 'k', writable: true, current: { valueName: 'NoAutoRun', value: '2', kind: 'dword' }, types: [{ valueName: 'NoAutoRun', type: 'dword' }], values: [{ id: 'v', kind: 'enum', valueName: 'NoAutoRun', values: [{ label: 'Keine', value: '1' }, { label: 'Auto', value: '2' }] }] }] }] }, user: { label: 'User Configuration', folders: [] } }, { folder: 'computer|AutoPlay', policy: 'NoAutorun', state: 'not', open: {} }, 'dev:node//x');
        check('v7.3.12 the setting shows the value the device has now (as of the last read)',
            nowWin.indexOf('Now on this device') >= 0 && nowWin.indexOf('<b>2</b>') >= 0);
        const nestWin = inv.gpeditHtml({ computer: { label: 'Computer Configuration', folders: [
            { name: 'WindowsComponents', display: 'Windows-Komponenten', path: [], depth: 0, count: 0, time: '', policies: [] },
            { name: 'AutoPlay', display: 'AutoPlay-Richtlinien', path: [{ name: 'WindowsComponents', display: 'Windows-Komponenten' }], depth: 1, count: 1, time: '', policies: [{ name: 'NoAutorun', display: 'AutoPlay festlegen', pclass: 'Both', key: 'k', writable: true, types: [], values: [] }] }
        ] }, user: { label: 'User Configuration', folders: [] } }, { folder: 'computer|AutoPlay', policy: 'NoAutorun', state: 'not', open: {} }, 'dev:node//x');
        check('v7.3.13 the tree nests: a child category is indented under its parent and shows its display name',
            nestWin.indexOf('Windows-Komponenten') >= 0 && nestWin.indexOf('AutoPlay-Richtlinien') >= 0 && nestWin.indexOf('padding:2px 4px 2px 52px') >= 0);
        const nestClosed = inv.gpeditHtml({ computer: { label: 'Computer Configuration', folders: [
            { name: 'WindowsComponents', display: 'Windows-Komponenten', path: [], depth: 0, count: 0, time: '', policies: [] },
            { name: 'AutoPlay', display: 'AutoPlay-Richtlinien', path: [{ name: 'WindowsComponents', display: 'Windows-Komponenten' }], depth: 1, count: 1, time: '', policies: [] }
        ] }, user: { label: 'User Configuration', folders: [] } }, { folder: 'computer|WindowsComponents', policy: '', state: '', open: { 'computer|WindowsComponents': false } }, 'dev:node//x');
        check('v7.3.13 a closed parent hides its children, as gpedit.msc does',
            nestClosed.indexOf('AutoPlay-Richtlinien') < 0 && nestClosed.indexOf('Windows-Komponenten') >= 0);
        // v7.3.16: one row per folder - a parent that has children is drawn ONCE (with its arrow), never twice
        const oneRow = inv.gpeditHtml({ computer: { label: 'Computer Configuration', folders: [
            { name: 'WindowsComponents', display: 'Windows-Komponenten', path: [], depth: 0, count: 0, time: '', policies: [] },
            { name: 'AutoPlay', display: 'AutoPlay-Richtlinien', path: [{ name: 'WindowsComponents', display: 'Windows-Komponenten' }], depth: 1, count: 1, time: '', policies: [{ name: 'NoAutorun', display: 'AutoPlay festlegen', pclass: 'Both', key: 'k', writable: true, types: [], values: [] }] }
        ] }, user: { label: 'User Configuration', folders: [] } }, { folder: 'computer|AutoPlay', policy: '', state: '', open: {} }, 'dev:node//x');
        const folderRows = (oneRow.match(/data-gpedact="folder"/g) || []).length;
        check('v7.3.16 the tree draws each folder ONCE - a parent with children is one row with an arrow, not two (Startmenue and Taskleiste showed twice)',
            folderRows === 2 && (oneRow.match(/Windows-Komponenten/g) || []).length === 1 && oneRow.indexOf('data-gpedact="toggle"') >= 0);
        // v7.3.17: the description and the switch type of a policy reach the window (a switch has no number field)
        const explWin = inv.gpeditHtml({ computer: { label: 'Computer Configuration', folders: [{ name: 'Desktop', display: 'Desktop', path: [], depth: 0, count: 1, time: '', policies: [{ name: 'NoDesktop', display: 'Alle Desktopsymbole ausblenden', explain: 'Entfernt Symbole vom Desktop.', pclass: 'Both', key: 'k', writable: true, types: [], values: [{ id: '', kind: 'boolean', valueName: 'NoDesktop', implied: true, values: [{ label: 'enabled', value: '1' }, { label: 'disabled', value: '0' }] }] }] }] }, user: { label: 'User Configuration', folders: [] } }, { folder: 'computer|Desktop', policy: 'NoDesktop', state: '', open: {} }, 'dev:node//x');
        check('v7.3.17 a policy shows its description in the window, and a switch shows Enabled / Disabled as choices - never a number field',
            explWin.indexOf('Entfernt Symbole vom Desktop.') >= 0 && explWin.indexOf('data-gpedstate=') >= 0 && explWin.indexOf('type="text"') < 0);
        // v7.3.18: the table shows the value the device has now (not "writable here"), and a setting that cannot be
        // written keeps its form - disabled, with the reason - so the admin sees what the field would be
        const nowTable = inv.gpeditHtml({ computer: { label: 'Computer Configuration', folders: [{ name: 'Desktop', display: 'Desktop', path: [], depth: 0, count: 1, time: '', policies: [{ name: 'NoDesktop', display: 'Alle Desktopsymbole', pclass: 'Both', key: 'k', writable: true, current: { valueName: 'NoDesktop', value: '1', kind: 'dword' }, types: [], values: [{ id: '', kind: 'boolean', valueName: 'NoDesktop', implied: true, values: [{ label: 'enabled', value: '1' }, { label: 'disabled', value: '0' }] }] }] }] }, user: { label: 'User Configuration', folders: [] } }, { folder: 'computer|Desktop', policy: '', state: '', open: {} }, 'dev:node//x');
        check('v7.3.18 the setting table shows "Now on this device" with the value, not "Writable here"',
            nowTable.indexOf('Now on this device') >= 0 && nowTable.indexOf('Writable here') < 0 && nowTable.indexOf('>1<') >= 0);
        const roForm = inv.gpeditHtml({ computer: { label: 'Computer Configuration', folders: [{ name: 'X', display: 'X', path: [], depth: 0, count: 1, time: '', policies: [{ name: 'Ro', display: 'Nicht schreibbar', pclass: 'User', key: 'k', writable: false, current: null, types: [], values: [{ id: 'b', kind: 'boolean', valueName: 'Ro', implied: false, values: [{ label: 'enabled', value: '1' }, { label: 'disabled', value: '0' }] }] }] }] }, user: { label: 'User Configuration', folders: [] } }, { folder: 'computer|X', policy: 'Ro', state: '', open: {} }, 'dev:node//x');
        check('v7.3.18 a setting that cannot be written keeps its form, disabled, with the reason - it is not hidden',
            roForm.indexOf('data-gpedstate=') >= 0 && roForm.indexOf('disabled') >= 0 && roForm.indexOf('cannot be written here') >= 0);
        // v7.3.52: the tree highlights the branches where something deviates from the default - a policy value
        // EXISTS on the device. One renderer serves the device dialog AND the bulk window, so both get it.
        const setWin = inv.gpeditHtml({ computer: { label: 'Computer Configuration', folders: [
            { name: 'WindowsComponents', display: 'Windows-Komponenten', path: [], depth: 0, count: 0, time: '', policies: [] },
            { name: 'AutoPlay', display: 'AutoPlay-Richtlinien', path: [{ name: 'WindowsComponents' }], depth: 1, count: 1, time: '', policies: [{ name: 'NoAutorun', display: 'AutoPlay', pclass: 'Both', key: 'k', writable: true, current: { valueName: 'NoAutoRun', value: '2', kind: 'dword' }, types: [], values: [] }] }
        ] }, user: { label: 'User Configuration', folders: [
            { name: 'Desktop', display: 'Desktop', path: [], depth: 0, count: 1, time: '', policies: [{ name: 'NoDesktop', display: 'Desktop icons', pclass: 'User', key: 'k', writable: true, current: null, types: [], values: [] }] }
        ] } }, { folder: 'computer|AutoPlay', policy: '', state: '', open: {} }, 'bk');
        check('v7.3.52 the tree marks a category with a set policy ("1 set"), marks its PARENT branch and both roots of that scope with a dot (the count travels up), and leaves the scope without values unmarked',
            setWin.indexOf('AutoPlay-Richtlinien') >= 0 && (setWin.match(/1 set/g) || []).length === 1 &&
            (setWin.match(/&#9679;/g) || []).length === 3 &&
            setWin.indexOf('Windows-Komponenten') >= 0, setWin.substring(0, 200));
        // v7.5.0: the merged log views behind the two "Show all" buttons
        const m1 = inv.dlMergeServerLogs([
            { lines: ['2026-12-16T10:00:05.000Z node//a - second log first line'] },
            { lines: ['2026-12-16T10:00:01.000Z node//a - first', 'continuation line without a time', '2026-12-16T10:00:03.000Z node//a - third'] }
        ]);
        check('v7.5.0 the merged server logs are chronological across files, and a continuation line travels with the timestamp of its predecessor',
            m1.length === 4 && m1[0].indexOf('- first') >= 0 && m1[1].indexOf('continuation line') >= 0 &&
            m1[2].indexOf('- third') >= 0 && m1[3].indexOf('- second') >= 0, m1.join(' | '));
        const runsA = inv.dlClientRuns(['*****', 'Start der Aufzeichnung', 'Startzeit: 20261216085000', 'answer line', '*****', 'Ende der Aufzeichnung', 'Endzeit: 20261216085010']);
        check('v7.5.0 a transcript run keeps its banner, its answer and its end together, and its Startzeit is the sort key',
            runsA.length === 1 && runsA[0].k === '20261216085000' && runsA[0].lines.length === 7, JSON.stringify(runsA).substring(0, 140));
        const mergedCL = inv.dlMergeClientLogs({
            order: ['b', 'a'],
            areas: {
                a: { found: true, lines: ['*****', 'Start der Aufzeichnung', 'Startzeit: 20261216085001', 'A-line'] },
                b: { found: true, lines: ['*****', 'Start der Aufzeichnung', 'Startzeit: 20261216085005', 'B-line'] }
            }
        }, function (x) { return String(x).toUpperCase(); });
        check('v7.5.0 the merged device log is chronological across areas and every run is announced with its area',
            mergedCL.indexOf('A-line') < mergedCL.indexOf('B-line') && mergedCL.indexOf('--- A ---') >= 0 && mergedCL.indexOf('--- B ---') >= 0, mergedCL);
        // v7.3.23: the account branch shows what the device answered for the LAST changes - a refusal names its reason
        const luRes = inv.dlBrUsers({ data: { time: '2026-12-09T08:00:00Z', listTime: '2026-12-09T08:00:00Z', users: [], profiles: [], results: [{ op: 'add', target: 'testhive', ok: false, error: 'The password does not meet the password policy requirements.' }] } }, { platform: 'windows', online: true, id: 'node//p1' }, 'node//p1');
        check('v7.3.23 accounts: the last changes of the device are listed, and a refused account creation shows the reason the device gave',
            luRes.indexOf('Last changes on this device') >= 0 && luRes.indexOf('not done') >= 0 && luRes.indexOf('password policy') >= 0 && luRes.indexOf('testhive') >= 0);
    } catch (e) { check('v7.3.10 value choice renders', false, String((e && e.message) || e)); }
console.log(failures === 0 ? String.fromCharCode(10) + 'test-panel: ALL PASSED' : String.fromCharCode(10) + 'test-panel: ' + failures + ' FAILURE(S)');
process.exit(failures === 0 ? 0 : 1);
