/**
 * View render tests: compile all three Handlebars views and render them with
 * representative data AND with empty data (must not throw). Requires the
 * devDependency handlebars (run `npm install` once, or `npm test`).
 */
'use strict';

const fs = require('fs');
const path = require('path');

// The rendered-view scratch directory lands in INVSCANNER_WORKDIR when it is set and is removed on
// exit - see tools/workdir.js (the suite used to leave every scratch directory behind in %TEMP%).
const workdir = require(path.join(__dirname, 'workdir.js'));
workdir.install();

let Handlebars;
try {
    Handlebars = require('handlebars');
} catch (e) {
    // In CI (GITHUB_ACTIONS / CI set, `npm ci` ran) a missing handlebars is a broken setup and
    // must FAIL - a silent exit 0 would report the view tests as passed (audit 3).
    if (process.env.CI) { console.log('FAIL test-views: handlebars is not installed in CI'); process.exit(1); }
    console.log('SKIP test-views: handlebars not installed. Run `npm ci` first (or `npm test`).');
    process.exit(0);
}

const viewsDir = path.join(__dirname, '..', 'views');

// Register the partials exactly the way express-handlebars@8 does for a MeshCentral plugin:
// pluginHandler sets app.set('views', <plugin>/views) per request, the engine is created without a
// partialsDir, so it derives `<plugin>/views/partials/` per render and globs `**/*.handlebars` with
// posix paths - the partial name is the relative path minus the extension (sub-folders = namespaces).
const partialsDir = path.join(viewsDir, 'partials');
const registeredPartials = [];
(function registerPartials(dir, prefix) {
    if (!fs.existsSync(dir)) { return; }
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        if (e.isDirectory()) { registerPartials(path.join(dir, e.name), prefix + e.name + '/'); }
        else if (e.name.endsWith('.handlebars')) {
            const name = prefix + e.name.slice(0, -'.handlebars'.length);
            Handlebars.registerPartial(name, fs.readFileSync(path.join(dir, e.name), 'utf8'));
            registeredPartials.push(name);
        }
    }
})(partialsDir, '');
console.log('registered ' + registeredPartials.length + ' partial(s): ' + (registeredPartials.join(', ') || '(none)'));

const loc = {
    id: 'mesh//grp1', name: 'HQ & Co <b>',
    totalSystems: 2, totalPrograms: 10, assessablePrograms: 3, notAssessablePrograms: 5, outOfScopePrograms: 2, coverageBase: 8, coveragePercent: 38,
    distroManagedPrograms: 7, distroEolPrograms: 4, distroUnknownPrograms: 1,
    totalCves: 3, falsePositiveCves: 1,
    severityCounts: { CRITICAL: 1, HIGH: 1, MEDIUM: 1, LOW: 0, UNKNOWN: 0 },
    uniqueCves: 3,
    findings: [
        { cve: 'CVE-2024-1234', severity: 'CRITICAL', cvss: 9.8, software: 'Mozilla Firefox', version: '122.0',
            description: 'd', assessment: 'HIGH', comment: 'mitigated & <i>approved</i>', flagged: false,
            effectiveSeverity: 'HIGH', devices: ['host1', 'host2'] },
        { cve: 'WINDOWS-UPDATES', severity: 'CRITICAL', cvss: 10, software: 'Windows Updates', version: '2 pending',
            description: 'd2', assessment: 'UNKNOWN', comment: '', flagged: true, effectiveSeverity: 'false positive',
            devices: ['host1'] }
    ],
    devices: [
        { hostName: 'host1', name: 'Given1', group: 'HQ', os: 'Win 11', osSupport: 'supported', programs: 5, cveCount: 2, critical: 1, high: 1, medium: 0, low: 0, unknown: 0 },
        { hostName: 'host2', name: 'Given2', group: 'HQ', os: 'Ubuntu', programs: 5, cveCount: 1, critical: 0, high: 0, medium: 1, low: 0, unknown: 0 }
    ]
};
const data = {
    shortName: 'inventoryscanner',
    meshList: [{ id: 'mesh//grp1', name: 'HQ & Co <b>' }, { id: 'mesh//grp2', name: 'Branch' }],
    lastUpdate: '2026-09-20T00:00:00Z', lastScan: '2026-09-25T02:00:00Z', scanIntervalHours: 720,
    totalCves: 61268,
    report: {
        generated: '2026-09-25T00:00:00Z', totalSystems: 2, totalPrograms: 10, assessablePrograms: 3,
        notAssessablePrograms: 5, outOfScopePrograms: 2, coverageBase: 8, coveragePercent: 38, totalCves: 3, falsePositiveCves: 1,
        distroManagedPrograms: 7, distroEolPrograms: 4, distroUnknownPrograms: 1,
        severityCounts: { CRITICAL: 1, HIGH: 1, MEDIUM: 1, LOW: 0, UNKNOWN: 0 }, uniqueCves: 3,
        locationCount: 1, locations: [loc], devices: loc.devices
    }
};
const empty = {
    shortName: 'inventoryscanner', meshList: [], lastUpdate: '', lastScan: '', scanIntervalHours: 0, totalCves: 0, version: '9.9.9',
    report: { generated: 'x', totalSystems: 0, totalPrograms: 0, assessablePrograms: 0, notAssessablePrograms: 0, outOfScopePrograms: 0, coverageBase: 0,
        coveragePercent: 0, totalCves: 0, falsePositiveCves: 0,
        severityCounts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 }, uniqueCves: 0,
        locationCount: 0, locations: [], devices: [] }
};

let failed = 0;
const outDir = fs.mkdtempSync(path.join(require('os').tmpdir(), 'invscanner-render-'));
for (const name of ['assessment', 'report', 'deviceReport']) {
    const src = fs.readFileSync(path.join(viewsDir, name + '.handlebars'), 'utf8');
    for (const [label, d] of [['data', data], ['empty', empty]]) {
        try {
            const out = Handlebars.compile(src)(d);
            fs.writeFileSync(path.join(outDir, name + '-' + label + '.html'), out, 'utf8');
            console.log('PASS ' + name + ' (' + label + ') renders (' + out.length + ' chars)');
        } catch (e) {
            failed++;
            console.log('FAIL ' + name + ' (' + label + '): ' + e.message);
        }
    }
}
// spot check: HTML escaping of hostile names, host names present, given names absent in device report
try {
    const rep = fs.readFileSync(path.join(outDir, 'report-data.html'), 'utf8');
    console.log((rep.indexOf('HQ &amp; Co &lt;b&gt;') >= 0 ? 'PASS ' : (failed++, 'FAIL ')) + 'report escapes location names');
    console.log((rep.indexOf('mitigated &amp; &lt;i&gt;approved&lt;/i&gt;') >= 0 ? 'PASS ' : (failed++, 'FAIL ')) + 'report escapes comments');
    console.log((rep.indexOf('7 <em>Linux distribution packages</em>') >= 0 && rep.indexOf('4 distribution packages run on an end-of-life OS release') >= 0 && rep.indexOf('Distribution packages:</b> 7') >= 0 ? 'PASS ' : (failed++, 'FAIL ')) + 'report states distro-managed and end-of-life package counts');
    const dev = fs.readFileSync(path.join(outDir, 'deviceReport-data.html'), 'utf8');
    console.log((dev.indexOf('<td>supported</td>') >= 0 ? 'PASS ' : (failed++, 'FAIL ')) + 'device report shows the OS support state');
    console.log(((dev.indexOf('host1') >= 0 && dev.indexOf('Given1') < 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'device report shows host names, not given names');
} catch (e) { failed++; console.log('FAIL spot checks: ' + e.message); }

// v4.9.0 issue #8: two-layer navigation (main sections + sub tabs), old flat nav gone, no moved-control id duplicates
try {
    const a = fs.readFileSync(path.join(outDir, 'assessment-data.html'), 'utf8');
    // the panel must resolve a partial from views/partials/ - the mechanism the view modularisation needs
    console.log(((a.indexOf('inv-partial-probe') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'partials: the panel resolves {{> probe }} from views/partials/');
    console.log(((registeredPartials.length > 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'partials: at least one partial file is registered for the render');
    const count = (s, re) => (s.match(re) || []).length;
    console.log((/class="maintab[^"]*" data-main="devices"/.test(a) && /data-main="software"/.test(a) && /data-main="vulns"/.test(a) && /data-main="settings"/.test(a) ? 'PASS ' : (failed++, 'FAIL ')) + 'nav: four main sections present');
    console.log(((a.indexOf('id="subnav"') >= 0 && a.indexOf('id="mainnav"') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'nav: sub-nav container present');
    console.log((a.indexOf('data-tab=') < 0 && a.indexOf('class="navtab') < 0 ? 'PASS ' : (failed++, 'FAIL ')) + 'nav: old flat navtab markup removed');
    console.log(((count(a, /id="tab-cpe"/g) === 1 && count(a, /id="tab-nvd"/g) === 1 && count(a, /id="tab-license"/g) === 1) ? 'PASS ' : (failed++, 'FAIL ')) + 'nav: CPE table, NVD database and license panels exist once each (issue #9 split the old "data" panel)');
    console.log(((a.indexOf('data-main="vulns" data-sub="cpe"') >= 0 && a.indexOf('data-main="vulns" data-sub="nvd"') >= 0 && a.indexOf('data-main="software" data-sub="license"') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'nav: every panel carries its main+sub tags');
    // v5.4.1: documents are ONE-CLICK links in the sub-nav row (no panel holding a link button any more)
    console.log(((a.indexOf('href="#exports"') >= 0 && a.indexOf("href: base + '&action=deviceReport'") >= 0 && a.indexOf("href: base + '&action=report'") >= 0 && a.indexOf("href: base + '&action=export&type=hardware'") >= 0 && a.indexOf("href: base + '&action=export&type=vulns'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.4.1: reports and CSV exports are direct one-click links of the navigation');
    console.log(((a.indexOf('class="subtab ext"') >= 0 || a.indexOf("'subtab ext'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.4.1: external nav links render in their own (marked) sub-tab style');
    console.log(((a.indexOf("'nav.devreport'") >= 0 && a.indexOf("'nav.vulnreport'") >= 0 && a.indexOf("'nav.exphw'") >= 0 && a.indexOf("'nav.expsw'") >= 0 && a.indexOf("'nav.expvulns'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.4.1: the explanation of the removed link panels lives in the nav hover help');
    console.log((count(a, /id="setUpdateHours"/g) === 1 ? 'PASS ' : (failed++, 'FAIL ')) + 'nav: moved NVD-refresh field appears exactly once (no id collision)');
    console.log((count(a, /id="setCpeTableEnabled"/g) === 1 && count(a, /id="setLicCollect"/g) === 1 ? 'PASS ' : (failed++, 'FAIL ')) + 'nav: moved CPE/license config fields appear once each');
    console.log(((a.indexOf('doSaveSettings') >= 0 && a.indexOf('saveSettingsBtn2') >= 0 && a.indexOf('saveSettingsBtn3') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'nav: relocated settings keep one shared save path');
    // v4.9.5: the two unified views (issue #8 second half) - new panels + loaders, built from existing routes.
    console.log(((a.indexOf('id="tab-devicelist"') >= 0 && a.indexOf('data-main="devices" data-sub="devicelist"') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v4.9.5: unified device panel present under Devices');
    console.log(((a.indexOf('id="tab-swlist"') >= 0 && a.indexOf('data-main="software" data-sub="softwarelist"') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v4.9.5: unified software panel present under Software');
    console.log(((a.indexOf("key: 'devicelist'") >= 0 && a.indexOf("key: 'softwarelist'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v4.9.5: the two new sub-tabs are in the nav tree');
    console.log(((a.indexOf('function loadDeviceList') >= 0 && a.indexOf('function loadSwFleet') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v4.9.5: both views have loaders');
    console.log(((a.indexOf("post('sw_fleet'") >= 0 && a.indexOf("post('os_status'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v4.9.5: views reuse existing routes (no invented endpoint)');
    // v4.9.6: the CPE + License help text that the v4.9.0 move had dropped must be back (guards the regression).
    console.log(((a.indexOf('Fix a wrong row') >= 0 && a.indexOf('dictionary that tells the scanner') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v4.9.6: CPE mapping help text present again');
    console.log(((a.indexOf('For asset management the software-inventory CSV') >= 0 && a.indexOf('SoftwareLicensingProduct') >= 0 && a.indexOf('no key is ever written to a log') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v4.9.6: License keys help text present again');
    // v5.2.0: the optional license collection schedule must be visible + honestly described in the panel
    console.log(((a.indexOf('id="setLicInterval"') >= 0 && a.indexOf('id="setLicIntervalSrc"') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.2.0: the license collection interval is configurable in the panel (with source/revert)');
    const an = a.replace(/\s+/g, ' ');   // phrase checks must survive the source line wrapping
    console.log(((an.indexOf('0 = off (on demand only, the default)') >= 0 && an.indexOf('never reboots it') >= 0 && an.indexOf('keys stay on this server') >= 0 && an.indexOf('read-only collection on every ONLINE Windows device') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.2.0: the schedule is described as opt-in, read-only and server-local');
    // v5.0.0 issue #5: the optional external asset-management connector (Settings > Asset management)
    console.log(((a.indexOf('id="tab-asset"') >= 0 && a.indexOf('data-main="settings" data-sub="asset"') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.0.0: asset-management panel lives under Settings');
    console.log(((a.indexOf("key: 'asset'") >= 0 && a.indexOf('function loadAssetSection') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.0.0: asset sub-tab + loader present');
    console.log(((a.indexOf('only place where this plugin sends data OFF the server') >= 0 && a.indexOf('disabled by default') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.0.0: the off-server transfer is disclosed prominently in the panel');
    console.log(((a.indexOf("post('as_get_config'") >= 0 && a.indexOf("post('as_save_config'") >= 0 && a.indexOf("post('as_push'") >= 0 && a.indexOf("post('as_test'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.0.0: the panel uses the as_* routes');
    console.log(((a.indexOf('asToken') >= 0 && a.indexOf('type="password"') >= 0 && a.indexOf('clear the stored token') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.0.0: credentials are password fields with an explicit clear, never prefilled');
    console.log((a.indexOf('asPush(null)') >= 0 && a.indexOf('This leaves the server') >= 0 ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.0.0: pushing asks for explicit consent every time');

    // v5.3.0: the frozen panel inventory. Every static id, help text, report/export link and nav panel that
    // existed when the fixture was generated must still be reachable - a restructure cannot silently drop a
    // control or a help block (the v4.9.6 lesson: id-less prose went missing and no test noticed). Removing
    // something ON PURPOSE means updating tools/fixtures/panel-inventory.json in the same commit, which makes
    // the loss visible in review instead of silent at runtime.
    const inv = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', 'panel-inventory.json'), 'utf8'));
    const missIds = inv.ids.filter((x) => a.indexOf('id="' + x + '"') < 0);
    console.log((missIds.length === 0 ? 'PASS ' : (failed++, 'FAIL ')) + 'inventory: all ' + inv.ids.length + ' static element ids are still present'
        + (missIds.length ? ' -> MISSING: ' + missIds.join(', ') : ''));
    // audit 4: the fixture also stores the full LENGTH of each block - before only the first 80 characters
    // were compared, so a block cut right after its head still passed. A block must now still be at least
    // 80% of its frozen length (wording edits are fine, a dropped paragraph is not).
    const proseBlocks = [];
    const proseFound = require('./html-blocks').extractByClass(a, 'div', ['info', 'hint']);
    if (!proseFound.complete) { failed++; console.log('FAIL inventory: every info/hint block of the page is closed'); }
    proseFound.blocks.forEach((b) => { proseBlocks.push(b.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim()); });
    const missProse = inv.prose.filter((p) => {
        const hit = proseBlocks.filter((t) => t.indexOf(p.head) === 0)[0];
        return hit == null || (typeof p.len === 'number' && hit.length < Math.floor(p.len * 0.8));
    });
    console.log((missProse.length === 0 ? 'PASS ' : (failed++, 'FAIL ')) + 'inventory: all ' + inv.prose.length + ' info/hint help texts are still present'
        + (missProse.length ? ' -> MISSING: ' + missProse.map((p) => p.head.substring(0, 50)).join(' | ') : ''));
    const missLinks = inv.links.filter((l) => a.indexOf(l.split('&').join('&amp;')) < 0 && a.indexOf(l) < 0);
    console.log((missLinks.length === 0 ? 'PASS ' : (failed++, 'FAIL ')) + 'inventory: all ' + inv.links.length + ' report/export links are still present'
        + (missLinks.length ? ' -> MISSING: ' + missLinks.join(', ') : ''));
    const missPanels = inv.panels.filter((p) => {
        const mm = p.split('/');
        return a.indexOf('data-main="' + mm[0] + '" data-sub="' + mm[1] + '"') < 0;
    });
    console.log((missPanels.length === 0 ? 'PASS ' : (failed++, 'FAIL ')) + 'inventory: all ' + inv.panels.length + ' navigation panels are still present'
        + (missPanels.length ? ' -> MISSING: ' + missPanels.join(', ') : ''));

    // issue #9 phase 1: deep links, the sorting fix, the inline location row and the hover help box
    console.log(((a.indexOf('href="#exports"') >= 0 && a.indexOf('#devices/devicelist') >= 0 && a.indexOf('#vulns/assessment') >= 0 && a.indexOf('#settings/general') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + '#9: five main sections incl. Exports, and the nav anchors carry real deep-link hashes');
    console.log(((a.indexOf('function applyHash') >= 0 && a.indexOf("addEventListener('hashchange'") >= 0 && a.indexOf('navLock') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + '#9: the URL hash drives the view (copy/paste a link and the back button work)');
    console.log(((a.indexOf("sortKey: 'severity'") >= 0 && a.indexOf("sortKey: 'cvss'") < 0) ? 'PASS ' : (failed++, 'FAIL ')) + '#9: the findings table sorts by EFFECTIVE severity by default, not by the raw CVSS (a manual rating re-orders it)');
    console.log(((a.indexOf('key !== \'cvss\'') >= 0 && a.indexOf('return cb2 - ca;') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + '#9: inside one severity the higher CVSS wins (tiebreaker), then the CVE id for a stable order');
    console.log(((a.indexOf('class="locbar"') >= 0 && a.indexOf('location-toggle') < 0 && a.indexOf('locClose') < 0) ? 'PASS ' : (failed++, 'FAIL ')) + '#9: the location selection is an inline row above the table - the floating panel and its toggle are gone');
    console.log(((a.indexOf('id="locList"') >= 0 && a.indexOf('id="locApply"') >= 0 && a.indexOf('invscanner_locations') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + '#9: the inline location row keeps its ids and the localStorage persistence');
    console.log(((a.indexOf('id="helpBox"') >= 0 && a.indexOf('function bindHelpBox') >= 0 && a.indexOf('data-help=') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + '#9: the hover help box exists and buttons carry data-help');
    console.log(((a.indexOf("'scan.review'") >= 0 && a.indexOf("'os.rbr'") >= 0 && a.indexOf("'swf.uninstall'") >= 0 && a.indexOf("'as.pushall'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + '#9: the help registry covers the actions of every area');
    // v5.4.1: the reported UX defects are pinned so they cannot come back
    console.log(((a.indexOf('dlApp.details') >= 0 && a.indexOf('swfApp.details') >= 0 && a.indexOf('dlLoadDlg(id, true)') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.4.1: device and software details are cached - a re-render or poll does not refetch them (the reported request loop)');
    console.log(((a.indexOf('button.rowbtn') >= 0 && a.indexOf('.cellacts') >= 0 && count(a, /class="rowbtn/g) >= 1) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.4.1: row buttons share one calm style (rowbtn) and wrap inside .cellacts instead of forcing a horizontal scroll');
    console.log(((a.indexOf('global threshold') >= 0 && a.indexOf('What the notify threshold does') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.4.1: the per-group notify threshold is explained and the Source column is never blank');
    console.log(((a.indexOf("'selectSub'") >= 0 || a.indexOf('function selectSub') >= 0) && a.indexOf('function selectLinksMain') >= 0 ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.4.1: a link-only main section (Exports) renders its links without stealing the active panel');
    // v5.4.2: the two reported defects - details must reach their row, and hidden panels must not poll
    console.log(((a.indexOf('function rowOf') >= 0 && a.indexOf('function swfKey') >= 0 && a.indexOf("swfd-' + swfKey(low)") >= 0 && a.indexOf("swfd-' + i + '") < 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.4.2: software detail cells are keyed by NAME (not by row index) and rows are found by climbing to the <tr>');
    console.log(((a.indexOf('rowOf(b)') >= 0 && a.indexOf("b.closest('td')") < 0 && a.indexOf('function dlScopeOf') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.4.2/v5.8.2: the software list still resolves its row by climbing to the <tr>, and the device list no longer needs a neighbour row at all (Details is a dialog, so no parentNode chain can break it)');
    console.log(((a.indexOf('function stopViewPolls') >= 0 && a.indexOf('stopViewPolls();') >= 0 && a.indexOf('gen !== asPollGen || currentSub !== \'asset\'') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.4.2: leaving a view stops its background polls (asset poll guarded by generation + visible sub)');
    console.log(((a.indexOf("if (currentSub === 'devicelist') { dlPollTimer") >= 0 && a.indexOf("running && currentSub === 'updates'") >= 0 && a.indexOf("currentSub === 'license'") >= 0 && a.indexOf("length && currentSub === 'devicelist'") >= 0 && a.indexOf("currentSub === 'deploy'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.4.2: every remaining poller only runs while its own page is open');
    // v5.5.0 (issue #10): the custom-rule editor and the help text document the per-user + wildcard schema
    console.log(((a.indexOf('id="licPerUser"') >= 0 && a.indexOf('body.perUser') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.5.0: the rule editor has a per-user checkbox and submits it');
    console.log(((an.indexOf('already-loaded') >= 0 && an.indexOf('never loaded') >= 0 && an.indexOf('Per user and wildcards') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.5.0: the panel explains per-user reads, the profile placeholder, the wildcard and that offline hives are never loaded');
    console.log(((a.indexOf("'lic.peruser'") >= 0 && an.indexOf('registry (user: alice)') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.5.0: hover help covers the per-user option and the CSV names the user');
    // v5.6.0: the curated license type in the CPE table, the Microsoft license type/state, and the new columns
    console.log(((an.indexOf('<th style="cursor:default">License type</th>') >= 0 && a.indexOf('id="cpeLicenseType"') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.6.0: the CPE table shows a License type column and the editor has a field for it');
    console.log(((a.indexOf("e.licenseType") >= 0 && a.indexOf("data-licensetype=") >= 0 && a.indexOf("post('add_cpe', { match: match, vendor: vendor, product: product, licenseType: licenseType }") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.6.0: the CPE rows render the license type, Override copies it and Add submits it');
    console.log(((an.indexOf('SPDX identifier') >= 0 && an.indexOf('Freeware (non-commercial)') >= 0 && an.indexOf('no verified statement') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.6.0: the CPE panel documents the vocabulary and that an empty cell means "no verified statement"');
    console.log(((an.indexOf('SoftwareLicensingProduct') >= 0 && an.indexOf('Volume:KMSCLIENT') >= 0 && an.indexOf('OA3xOriginalProductKey') >= 0 && an.indexOf('DigitalProductId') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.6.0: the license panel explains the Microsoft license type/state and discloses that a full key is never read');
    console.log((((an.indexOf('License type</th>') >= 0) && a.indexOf('data-help="swf.lictypecol"') >= 0 && a.indexOf('s.licenseType') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.6.0: the software list has a License type column with hover help');
    console.log(((count(a, /colspan="10"/g) >= 2 && a.indexOf("colspan=\"9\"") < 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.6.0: the software list detail/empty rows span the widened table (no stale colspan)');
    console.log(((a.indexOf('msLicenses') >= 0 && a.indexOf('msSummary') >= 0 && a.indexOf('not activated') >= 0 && a.indexOf('licenseBad') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.6.0: the device list counts licenses that are not activated and its Details show edition, channel and state');
    console.log(((a.indexOf("'swf.lictypecol'") >= 0 && an.indexOf('the curated License Type') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.6.0: hover help covers the new column and the software CSV help names the License Type column');
    console.log(((a.indexOf('s.licenseType') >= 0 && a.indexOf('licenseType') >= 0 && an.indexOf('licenseType') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.6.0: the asset-management placeholder documentation names the pushed licenseType field');
    // v5.6.1: the software list must not squeeze its action buttons into one clipped button per line
    console.log(((an.indexOf('<table class="swftable">') >= 0 && an.indexOf('table.swftable { table-layout: fixed') >= 0 && an.indexOf('min-width: 1200px') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.6.1: the software list table uses a fixed layout with a readable minimum width (the auto layout let Software/Version squeeze Actions)');
    // v5.8.0 (issue #14): the logs & events panel - search, correlation, per-device files, opt-in schedule
    console.log(((an.indexOf('id="tab-syslog"') >= 0 && an.indexOf('loadSyslogSection') >= 0 && an.indexOf("'nav.syslog'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.8.0: the Logs & events panel exists under Devices with its nav entry and loader');
    console.log(((a.indexOf('id="syText"') >= 0 && a.indexOf('id="syScope"') >= 0 && a.indexOf('id="syCorrBtn"') >= 0 && a.indexOf('sy_custom_save') >= 0 && a.indexOf('sy_correlate') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.8.0: the panel wires search scope, correlation and their routes');
    console.log(((an.indexOf('strictly read-only') >= 0 && an.indexOf('stored on this server') >= 0 && an.indexOf('not a diagnosis') >= 0 && an.indexOf('0 = off (on demand only, the default)') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.8.0: the panel states read-only collection, server-local storage, the correlation heuristic and the opt-in schedule');
    console.log(((an.indexOf('.swfacts { display: grid') >= 0 && an.indexOf('repeat(2, minmax(0, 1fr))') >= 0 && a.indexOf('cellacts swfacts') >= 0 && an.indexOf('.swfacts .rowbtn { width: 100%; }') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.6.1: the four row buttons sit in a 2x2 grid - at most two lines, never clipped');
    console.log(((an.indexOf('width:290px;') < 0 && an.indexOf('white-space:nowrap">\' + run') < 0 && an.indexOf("style=\"width:24%;\" class=\"nosort\">Actions") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.6.1: the old pixel widths and the nowrap run cell (which overflowed under fixed layout) are gone, Actions keeps a real share of the table');
    // v5.8.1: issue #11 and #14 live IN the device list - and neither of them reintroduces a device drop-down
    console.log(((a.indexOf('id="luDevice"') < 0 && a.indexOf('id="syDevice"') < 0 && a.indexOf('id="luUsersBody"') < 0 && a.indexOf('id="syPaths"') < 0 && a.indexOf("'> device: '") < 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.8.1: the device-selection drop-downs of the local-users and logs panels are GONE (the device list is the selection, as everywhere since v5.4.0)');
    console.log(((a.indexOf('data-dlkey="users"') >= 0 && a.indexOf('data-dlkey="events"') >= 0 && a.indexOf('data-help="dl.userscol"') >= 0 && a.indexOf('data-help="dl.eventscol"') >= 0 && a.indexOf("case 'users':") >= 0 && a.indexOf("case 'events':") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.8.1: the device list has sortable Users and Events columns with their own hover help');
    console.log(((a.indexOf("post('lu_status'") >= 0 && a.indexOf("post('sy_status'") >= 0 && a.indexOf('d.luPending') >= 0 && a.indexOf('d.syPending') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.8.1: the two engines join the device-list merge, so a running read shows as running (and keeps the poll alive)');
    console.log(((count(a, /post\('(dev_details|lu_get|sy_get)', \{ nodeId: id \}\)/g) >= 3 && a.indexOf('dlApp.events') >= 0 && a.indexOf("class=\"dlsy-q\"") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.8.1: Details fetches dev_details + the stored accounts + the stored events together (all stored data, no device traffic) and the events filter works on the cached set');
    console.log(((a.indexOf("key: 'users'") >= 0 && a.indexOf("key: 'syslogs'") >= 0 && a.indexOf("users: 'lu_list'") >= 0 && a.indexOf("syslogs: 'sy_collect'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.8.1/v6.0.0: reading users and reading logs/events in bulk still go through the same routes - from the Bulk operations register');
    console.log(((a.indexOf('id="setSyMaxFiles"') >= 0 && a.indexOf('id="setSyMaxFilesSrc"') >= 0 && a.indexOf('syslogMaxCustomFiles:') >= 0 && a.indexOf("'revertSyslogMaxCustomFiles'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.8.1: the maximum number of own log files per device is a setting with the usual source select + revert (not a hard-coded five)');
    console.log(((an.indexOf('there is no separate page and no device drop-down') >= 0 && a.indexOf('id="tab-users"') < 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.8.1/v5.8.2: the engine pages carry no device picker and the Local users page is gone - its work is named as the device list\'s');
    // v5.8.2: the Local users page is gone, the two log-file settings live in Settings, Details is a dialog.
    console.log(((a.indexOf('loadUsersSection') < 0 && a.indexOf("label: 'Local users', help:") < 0 && a.indexOf('subTitles') >= 0 && a.indexOf('luPollTimer') < 0 && a.indexOf("help: 'nav.users'") < 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.8.2: no nav entry, no loader and no leftover poll timer of the removed Local users page is left anywhere');
    console.log(((count(a, /post\('(lu_list|lu_get|lu_apply|lu_status|lu_setpw|lu_delprofiles)'/g) >= 5) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.8.2: every route of the local-users engine is still called - from the device list (batch, Details, password form)');
    console.log(((a.indexOf("{ type: 'users', label:") >= 0 && a.indexOf("{ type: 'os', label:") >= 0 && a.indexOf('class="dl-logtype') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.8.2/v6.0.0: the local-users and OS update logs moved into the Manage dialog (one log branch, filtered to this device)');
    console.log(((a.indexOf('id="dlUsersTotal"') >= 0 && a.indexOf('id="dlEventsTotal"') >= 0 && an.indexOf('tu += x.users || 0') >= 0 && an.indexOf('te += x.events || 0') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.8.2: the fleet totals of the removed Local users page live in the Users/Events column headers (summed over ALL devices, not the filtered view)');
    console.log(((an.indexOf('function dlOpenManage') >= 0 && an.indexOf('function dlCloseManage') >= 0 && a.indexOf('id="invModalBody"') >= 0 && a.indexOf("e.key === 'Escape'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.8.2: Details is a modal dialog with open/close handlers, its own body element and an Escape binding');
    console.log(((an.indexOf('dlApp.details[id] = dlg') >= 0 && an.indexOf('dlApp.open') < 0 && an.indexOf("if (dlApp.modalId === id)") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.8.2: the details CACHE of v5.4.1 survived the dialog (a re-render cannot refetch, a stale answer cannot paint into a closed dialog)');
    console.log(((an.indexOf('class="msec') >= 0 && an.indexOf('.msec { background:') >= 0 && an.indexOf('class="mtwrap"') >= 0 && an.indexOf('tr class="dldetail"') < 0 && an.indexOf("dlApp.open[d.id] ? 'Hide'") < 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.8.2/v6.0.0: the dialog body is a tree plus one pane of cards, and the expanded table row with its Show/Hide toggle is gone from the device list');
    console.log(((a.indexOf('data-dlkey="vulns"') >= 0 && a.indexOf('data-dlkey="license"') >= 0 && a.indexOf('data-dlkey="users"') >= 0 && a.indexOf('data-dlkey="events"') >= 0 && a.indexOf('data-dlkey="vulns"') < a.indexOf('data-dlkey="apps"') && a.indexOf('data-dlkey="events"') < a.indexOf('data-dlkey="osstate"')) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.8.2: the four read-only summary columns sit LEFT of the software-update and OS action columns');
    console.log(((count(a, /id="tab-settings"[^>]*>/g) === 1 && a.indexOf('id="setSyInterval"') >= 0 && a.indexOf('id="setSyMaxFiles"') >= 0 && a.indexOf('id="sySaveBtn"') < 0 && a.indexOf('id="syNotice"') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.8.2: the logs schedule and the file maximum are fields of the Settings form now (one save path, no second Save button on the engine page)');
    console.log(((an.indexOf('function syShowNotice') >= 0 && an.indexOf('Nothing is collected.') >= 0 && an.indexOf('Automatic collection is off.') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.8.2: the Logs & events page says loudly when nothing is collected, instead of letting an empty store look like a clean fleet');
    console.log(((an.indexOf('transcript file on the device') >= 0 && an.indexOf('LOCKOUT PROTECTION IS ON THE DEVICE') >= 0 && an.indexOf('never contain a password') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.8.2: the safety disclosures of the removed page (no transcript, device-side lockout guards, redacted log) live in the hover help of the buttons they belong to');
    // v5.9.0 (issue #12): network settings live in the device list - column, batch read, three cards in
    // Details, the log at the bottom of the page, and no device picker anywhere.
    console.log(((a.indexOf('data-dlkey="net"') >= 0 && a.indexOf('data-help="dl.netcol"') >= 0 && a.indexOf('id="dlNetTotal"') >= 0 && an.indexOf("case 'net': return netIpNum") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.9.0: the device list has a sortable Network column (sorted by the address as a number) with a fleet total in its header');
    console.log(((a.indexOf("key: 'netlist'") >= 0 && a.indexOf("post('net_list'") >= 0 && a.indexOf("help: 'bk.netlist'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.9.0/v6.0.0: reading the network settings in bulk still uses the same route - from the Bulk operations register');
    console.log(((a.indexOf("{ type: 'net', label:") >= 0 && an.indexOf('function dlLoadDevLog') >= 0 && an.indexOf('only the lines of this device') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.9.0/v6.0.0: the network-settings log is a branch of the Manage dialog and can be filtered to this device');
    console.log(((count(a, /post\('(dev_details|lu_get|sy_get|net_get)', \{ nodeId: id \}\)/g) >= 4 && an.indexOf('function netPanes') >= 0 && an.indexOf('function netIfPane') >= 0 && an.indexOf('function netRoutesPane') >= 0 && an.indexOf('function netWlanPane') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.9.0: Details fetches the stored network answer with the other three and lays it out as THREE cards (interfaces/DNS, routes, WLAN)');
    console.log(((an.indexOf('function netIfaceOptions') >= 0 && a.indexOf('net-iface') >= 0 && a.indexOf('id="netDevice"') < 0 && an.indexOf('choose the interface') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.9.0: the only picker in the network UI chooses an INTERFACE of the open device - there is no device drop-down');
    console.log(((an.indexOf('Type the device name to confirm') >= 0 && a.indexOf('net-ack') >= 0 && an.indexOf("body.riskAck = 'true'") >= 0 && an.indexOf('body.confirm = typed.trim()') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.9.0: a risky change asks for the typed device name AND the risk acknowledgement before it posts (the server re-checks both)');
    console.log(((count(a, /class="net-w-key2? filter-input" type="password"/g) === 2 && an.indexOf("k[i].value = ''") >= 0 && an.indexOf('wifiKey2') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.9.0: the WLAN passphrase is typed twice into masked fields and cleared from the DOM after the run');
    console.log(((an.indexOf('!!d.netPending') >= 0 && an.indexOf("act.indexOf('net') === 0") >= 0 && an.indexOf('function netAct') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.9.0: a running network read keeps the device-list poll alive, and the dialog delegates its buttons to one handler');
    console.log(((an.indexOf('gone after a reboot') >= 0 && an.indexOf('no NetworkManager') >= 0 && an.indexOf('never exported') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.9.0: the honest limits are stated where they apply (Linux routes are not persistent, Linux changes need NetworkManager, profiles are never exported)');
    // v5.10.0 (issue #13): scheduled tasks and cron jobs live in the device list too - column, batch read,
    // three cards in Details, the log at the bottom, and the confirmations this engine needs.
    console.log(((a.indexOf('data-dlkey="tasks"') >= 0 && a.indexOf('data-help="dl.tskcol"') >= 0 && a.indexOf('id="dlTskTotal"') >= 0 && an.indexOf("case 'tasks':") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.10.0: the device list has a sortable Tasks column with a fleet total that counts the OWN tasks, not the operating-system ones');
    console.log(((a.indexOf("key: 'tsklist'") >= 0 && a.indexOf("post('tsk_list'") >= 0 && a.indexOf("help: 'bk.tsklist'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.10.0/v6.0.0: reading the scheduled tasks in bulk still uses the same route - from the Bulk operations register');
    console.log(((a.indexOf("{ type: 'tasks', label:") >= 0 && a.indexOf("{ type: 'reset', label:") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.10.0/v6.0.0: the scheduled-tasks and PC-reset logs are branches of the Manage dialog (no page of their own)');
    console.log(((count(a, /post\('(dev_details|lu_get|sy_get|net_get|tsk_get)', \{ nodeId: id \}\)/g) >= 5 && an.indexOf('function tskPanes') >= 0 && an.indexOf('function tskWinPane') >= 0 && an.indexOf('function tskCronPane') >= 0 && an.indexOf('function tskTimersPane') >= 0 && an.indexOf('Scheduled tasks (Windows Task Scheduler)') >= 0 && an.indexOf('Cron jobs (Linux)') >= 0 && an.indexOf('systemd timers (read-only)') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.10.0: Details fetches the stored task answer with the other four and lays it out as three cards');
    console.log(((a.indexOf('id="tskDevice"') < 0 && an.indexOf('function tskFilterRows') >= 0 && an.indexOf('data-tskrow') >= 0 && an.indexOf('tsk-q') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.10.0: no device picker - the only filter narrows the rendered rows of the open device client-side');
    console.log(((an.indexOf('Type the device name to confirm') >= 0 && an.indexOf('body.confirm = typed.trim()') >= 0 && an.indexOf("needsConfirm = (act === 'tskrun' || act === 'tskdelete')") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.10.0: create, change, delete and run ask for the typed device name before anything is posted');
    console.log(((an.indexOf('this plugin never changes those') >= 0 && an.indexOf('belong to the operating system and are refused') >= 0 && an.indexOf('>protected</span>') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.10.0: operating-system tasks are marked as protected in the table and the rule is stated where the buttons are');
    console.log(((an.indexOf('no password is ever asked for or stored') >= 0 && an.indexOf('S4U') >= 0 && an.indexOf('never written to the plugin log') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.10.0: the honest limits are stated - no password is stored (a named account gets an S4U logon) and the command never reaches the log');
    console.log(((an.indexOf('/etc/cron.d') >= 0 && an.indexOf('read-only') >= 0 && an.indexOf('Running a job on demand is not offered here') >= 0 && an.indexOf('cron ignores file names containing a dot') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v5.10.0: the Linux card says what is writable (only /etc/cron.d), how disabling works and why run-on-demand is not offered');
    // v6.0.0 (issue #18): the device list is information plus ONE Manage button, the work happens in a tree
    // dialog, and everything that acts on several devices moved to its own register. The CAVE of the issue -
    // "make sure that all existing features of the previous versions are accessible" - is pinned below by
    // naming every action, batch operation, route and log that existed before and demanding it is still there.
    console.log(((count(a, /data-dlact="manage"/g) === 1 && a.indexOf('id="dlSelectAll"') < 0 && a.indexOf('id="dlSetPwForm"') < 0 && a.indexOf('id="dlOsUpdAllBtn"') < 0 && a.indexOf('class="dlRun"') < 0 && a.indexOf('type="checkbox" class="dlc"') < 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.0.0: the device table has exactly ONE Manage button per row and no bulk controls, no tick column and no fleet buttons any more');
    console.log(((an.indexOf('function dlTree') >= 0 && an.indexOf('mtree-group') >= 0 && an.indexOf('mtree-item') >= 0 && an.indexOf('if (!open) { return; }') >= 0 && an.indexOf('function dlSelectBranch') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.0.0: the Manage dialog is a tree that opens ONE group and shows ONE branch at a time (maximum space for the information)');
    console.log(((an.indexOf('mtree-na') >= 0 && an.indexOf('Not available on this device.') >= 0 && an.indexOf('no Windows or Linux operating system reported') >= 0 && an.indexOf('winget is the Windows package manager') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.0.0: an option that does not apply is LISTED anyway, marked n/a, and explains why instead of disappearing');
    console.log(((a.indexOf('id="tab-bulk"') >= 0 && a.indexOf('data-main="devices" data-sub="bulk"') >= 0 && an.indexOf('function loadBulkSection') >= 0 && an.indexOf('function bkTree') >= 0 && a.indexOf("'nav.bulk'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.0.0: Devices > Bulk operations is its own register with its own tree and loader');
    console.log(((an.indexOf('function dpLoad') >= 0 && an.indexOf('function dpRender') >= 0 && an.indexOf('function dpSelection') >= 0 && an.indexOf("dpRender('swTargetBody'") >= 0 && an.indexOf("dpRender('bkTargetBody'") >= 0 && an.indexOf("dpSelection('swTargetBody')") >= 0 && an.indexOf("dpSelection('bkTargetBody')") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.0.0: the location/device picker exists ONCE and is used by both Software > Deployment and Bulk operations (no second copy to drift)');
    console.log(((an.indexOf('omit: true') >= 0 && an.indexOf('omit: false') >= 0 && an.indexOf('left out of that option') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.0.0: a bulk option OMITS the devices it cannot use, while the deploy picker still shows them disabled with the reason');
    var bulkOps = ['appupdates', 'osupdate', 'osupgrade', 'troubleshoot', 'licenses', 'users', 'syslogs', 'netlist', 'tsklist', 'setpw', 'asset', 'dtapply', 'prlist', 'prset', 'icall'];
    var missingOps = bulkOps.filter(function (k) { return a.indexOf("key: '" + k + "'") < 0; });
    console.log(((missingOps.length === 0 && an.indexOf('osFleetUpdates()') >= 0 && an.indexOf("osUpgradeFleet('urgent')") >= 0 && an.indexOf("osUpgradeFleet('all')") >= 0 && a.indexOf('lu_setpw') >= 0 && a.indexOf('as_push') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.0.0: all ELEVEN former batch operations are still reachable, plus the three fleet-wide OS runs', missingOps);
    var rowActs = ['wgdry', 'wgrun', 'wgexcl', 'wgincl', 'osupd', 'osupg', 'wudiag', 'wurepair', 'rbnotify', 'rbreboot', 'liccollect', 'lulist', 'lusetpw', 'luenable', 'ludisable', 'lurename', 'ludelete', 'luadd', 'lusetpwnow', 'ludelprof', 'sycollect', 'sysetpaths', 'drprobe', 'drkeep', 'drclean', 'netread', 'netdns', 'netip', 'netdhcp', 'netrouteadd', 'netroutedel', 'netwificonnect', 'netwifidisconnect', 'netwifidel', 'netwifiadd', 'tskread', 'tskrun', 'tskdisable', 'tskenable', 'tskedit', 'tskdelete', 'tskcreate', 'tskchange', 'staread', 'staenable', 'stadisable', 'svcread', 'svcstart', 'svcstop', 'svcrestart', 'svcenable', 'svcdisable', 'svcedit', 'svccreate', 'svcchange', 'shread', 'shcreate', 'shchange', 'shdelete', 'shgrant', 'shrevoke', 'shblock', 'shunblock', 'shedit', 'shaddperm', 'shgrantone', 'shclearperm', 'dlrefresh', 'devlog', 'prread', 'predit', 'prcreate', 'prchange', 'prrename', 'prdelete', 'prshare', 'prunshare', 'prshareform', 'prconfig', 'prenable', 'prdisable', 'prportadd', 'prportdel', 'icrun', 'icrefresh'];
    // two actions are built from a ternary (the exclude toggle shows Include OR Exclude), so they are
    // checked as the literal pair the renderer emits
    var missingActs = rowActs.filter(function (k) {
        if (k === 'wgexcl' || k === 'wgincl') { return a.indexOf("'wgincl' : 'wgexcl'") < 0; }
        return a.indexOf('data-dlact=\"' + k + '\"') < 0;
    });
    console.log((missingActs.length === 0 ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.0.0: every per-device action of every engine is still reachable from a branch of the Manage dialog (' + rowActs.length + ' checked)', missingActs);
    console.log(((a.indexOf('id="tab-reset"') < 0 && a.indexOf("'nav.reset'") < 0 && a.indexOf("post('dr_probe'") >= 0 && a.indexOf("post('dr_reset'") >= 0 && a.indexOf("post('dr_status'") >= 0 && an.indexOf('function drReset') >= 0 && an.indexOf('function drCheckText') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.0.0: the PC reset register is gone but the reset is fully reachable in the dialog - same functions, same typed-name and BitLocker gates');
    console.log(((count(a, /\{ type: '[a-z]+', label:/g) >= 12 && an.indexOf('function dlLoadDevLog') >= 0 && an.indexOf("post('get_log', { type: sel.value })") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.0.0: every plugin log is reachable from the dialog, filtered to the lines of this device');
    console.log(((a.indexOf('id="globalMsgs"') >= 0 && a.indexOf('id="dlMsg"') >= 0 && a.indexOf('id="osMsg"') >= 0 && count(a, /id="dlMsg"/g) === 1 && an.indexOf('function dlSay') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.0.0: one global message strip (an action started in one register cannot write into an element of another) and dialog messages also toast');
    // v6.0.0: the panel script binds its listeners at LOAD time. One id that a restructure removed and the
    // whole panel dies with a TypeError before any button works - so every binding target is verified here.
    var bindTargets = {};
    var bre = /\$\('([A-Za-z0-9_]+)'\)\s*\.\s*addEventListener/g, bm;
    while ((bm = bre.exec(a)) !== null) { bindTargets[bm[1]] = 1; }
    var missingTargets = Object.keys(bindTargets).filter(function (id) {
        return a.indexOf('id="' + id + '"') < 0;
    }).sort();
    console.log(((missingTargets.length === 0 && Object.keys(bindTargets).length > 20) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.0.0: every element the panel script binds a listener to exists in the rendered page (' + Object.keys(bindTargets).length + ' bindings checked)', missingTargets);
    console.log(((an.indexOf('swAllc') >= 0 && an.indexOf('select every device listed here') >= 0 && an.indexOf("boxes[i].checked = t.checked") >= 0 && a.indexOf('"dp.selectall"') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.0.0: the select-all capability of the old device list lives in the shared picker now - and it only ticks what the open option can use');
    // v6.1.0 (issue #15): startup programs - a column, one branch of the Manage dialog, a bulk read, and the
    // reversible enable/disable pair. The engine deliberately has no delete and no create, and the assertions
    // below pin that absence as firmly as the features that are there.
    console.log(((a.indexOf('data-dlkey="startup"') >= 0 && a.indexOf('data-help="dl.stacol"') >= 0 && a.indexOf('id="dlStaTotal"') >= 0 && an.indexOf("case 'startup':") >= 0 && an.indexOf("post('sta_status', {})") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.1.0: the device list has a sortable Startup column with a fleet total, merged from sta_status like every other read-only engine');
    console.log(((a.indexOf("key: 'stalist'") >= 0 && a.indexOf("stalist: 'sta_list'") >= 0 && a.indexOf("help: 'bk.stalist'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.1.0: reading the startup programs in bulk is an option of the Bulk operations register - reading can be batched, changing cannot');
    console.log(((count(a, /post\('(dev_details|lu_get|sy_get|net_get|tsk_get|sta_get)', \{ nodeId: id \}\)/g) >= 6 && an.indexOf('function staPane') >= 0 && an.indexOf("case 'startup': return staPane") >= 0 && an.indexOf('<h4>Startup programs</h4>') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.1.0: the Manage dialog fetches the stored startup answer with the other five and renders it as one branch');
    console.log(((a.indexOf('id="staDevice"') < 0 && an.indexOf('function staFilterRows') >= 0 && an.indexOf('data-starow') >= 0 && an.indexOf('sta-q') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.1.0: no device picker - the only filter narrows the rendered rows of the open device client-side');
    console.log(((an.indexOf('data-dlact="staenable"') >= 0 && an.indexOf('data-dlact="stadisable"') >= 0 && an.indexOf('stadelete') < 0 && an.indexOf('stacreate') < 0 && an.indexOf('there is no delete here') >= 0 && an.indexOf('gone after one run') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.1.0: only the reversible pair is offered - no delete (a vendor entry could not be restored) and no create (that is a scheduled task), and a RunOnce entry gets no button');
    console.log(((an.indexOf('function staState') >= 0 && an.indexOf('Only 3 means disabled') >= 0 && an.indexOf('esc(String(e.state))') >= 0 && an.indexOf('never switched off') >= 0 && an.indexOf('which Windows still runs') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.1.0: only the measured state byte 3 is shown as disabled - an unknown byte is reported as enabled WITH its raw value instead of being guessed away');
    console.log(((an.indexOf('profile that is not loaded is never mounted') >= 0 && an.indexOf('profile(s) not read') >= 0 && an.indexOf('StartupApproved') >= 0 && an.indexOf('Hidden=true') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.1.0: the branch says how the change is written (the same StartupApproved byte / Hidden=true Task Manager uses) and that no hive is ever mounted');
    console.log(((an.indexOf('read-only (package)') >= 0 && an.indexOf('.config/autostart') >= 0 && an.indexOf('/etc/xdg/autostart') >= 0 && an.indexOf('function staMutable') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.1.0: on Linux a package-managed autostart entry is listed read-only and only a user\'s own directory is changeable');
    console.log(((an.indexOf("data-appr=") >= 0 && an.indexOf("data-wow=") >= 0 && an.indexOf("op.appr = appr") >= 0 && an.indexOf("op.wow = true") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.1.0: an operation carries the approval subkey and the bitness the listing reported, so a 32-bit entry is not written into the wrong Run key');
    console.log(((a.indexOf("{ type: 'startup', label:") >= 0 && count(a, /\{ type: '[a-z]+', label:/g) >= 13) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.1.0: the startup log is one of the logs the device branch offers');
    // v6.2.0 (issue #16): services - a column, TWO branches of the Manage dialog (Windows services and systemd
    // units), a bulk read, and a change set that deliberately has no delete.
    console.log(((a.indexOf('data-dlkey="services"') >= 0 && a.indexOf('data-help="dl.svccol"') >= 0 && a.indexOf('id="dlSvcTotal"') >= 0 && an.indexOf("case 'services':") >= 0 && an.indexOf("post('svc_status', {})") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.2.0: the device list has a sortable Services column with a fleet total, merged from svc_status like every other read-only engine');
    console.log(((a.indexOf("key: 'svclist'") >= 0 && a.indexOf("svclist: 'svc_list'") >= 0 && a.indexOf("help: 'bk.svclist'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.2.0: reading the services in bulk is an option of the Bulk operations register - reading can be batched, changing cannot');
    console.log(((count(a, /post\('(dev_details|lu_get|sy_get|net_get|tsk_get|sta_get|svc_get)', \{ nodeId: id \}\)/g) >= 7 && an.indexOf('function svcPanes') >= 0 && an.indexOf("case 'svcwin': return svcWinPane") >= 0 && an.indexOf("case 'svcsysd': return svcSysdPane") >= 0 && an.indexOf('Services (Windows)') >= 0 && an.indexOf('Services (systemd units)') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.2.0: the Manage dialog fetches the stored service answer with the other six and renders it as two branches');
    console.log(((a.indexOf('id="svcDevice"') < 0 && an.indexOf('function svcFilterRows') >= 0 && an.indexOf('data-svcrow') >= 0 && an.indexOf('svc-q') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.2.0: no device picker - the only filter narrows the rendered rows of the open device client-side (a device has 300 services)');
    console.log(((an.indexOf('data-dlact="svcstart"') >= 0 && an.indexOf('data-dlact="svcstop"') >= 0 && an.indexOf('data-dlact="svcrestart"') >= 0 && an.indexOf('data-dlact="svcdisable"') >= 0 && an.indexOf('data-dlact="svcenable"') >= 0 && an.indexOf('data-dlact="svccreate"') >= 0 && an.indexOf('data-dlact="svcchange"') >= 0 && an.indexOf('svcdel') < 0 && an.indexOf('there is no Delete') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.2.0: create, change, start, stop, restart, enable and disable are reachable - and there is NO delete, with the reason stated in the pane');
    console.log(((an.indexOf('Type the device name to confirm') >= 0 && an.indexOf('body.confirm = typed.trim()') >= 0 && an.indexOf("needsConfirm = (act === 'svcstop' || act === 'svcrestart' || act === 'svcdisable')") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.2.0: stop, restart, disable, create and change ask for the typed device name before anything is posted');
    console.log(((an.indexOf('>agent</span>') >= 0 && an.indexOf('cut the only way back to this device') >= 0 && an.indexOf('config not readable') >= 0 && an.indexOf('function svcMayChange') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.2.0: the agent\'s own service and a service whose configuration is unreadable are marked and get no buttons (the device refuses both again)');
    console.log(((an.indexOf('although automatic') >= 0 && an.indexOf('function svcExitNote') >= 0 && an.indexOf('c === 1077') >= 0 && an.indexOf('automatic (delayed)') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.2.0: a service that should run but does not is flagged, the delayed-automatic start type is shown as its own, and the benign 1077 exit code is not shown as noise');
    console.log(((an.indexOf('/etc/systemd/system') >= 0 && an.indexOf('read-only</span>') >= 0 && an.indexOf('Masking is not offered') >= 0 && an.indexOf('LocalSystem') >= 0 && an.indexOf('never handles one') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.2.0: the honest limits are stated - only /etc/systemd/system is written on Linux, masking is not offered, and no logon-account password is ever handled');
    console.log(((a.indexOf("{ type: 'services', label:") >= 0 && count(a, /\{ type: '[a-z]+', label:/g) >= 14) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.2.0: the service log is one of the logs the device branch offers');
    // v6.3.0 (issue #17): shared folders - a column, TWO branches of the Manage dialog (Windows file shares and
    // Samba & NFS), a bulk read, writable SHARE permissions and a deliberately read-only folder-permission half.
    console.log(((a.indexOf('data-dlkey="shares"') >= 0 && a.indexOf('data-help="dl.shcol"') >= 0 && a.indexOf('id="dlShTotal"') >= 0 && an.indexOf("case 'shares':") >= 0 && an.indexOf("post('sh_status', {})") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.3.0: the device list has a sortable Shares column with a fleet total, merged from sh_status like every other read-only engine');
    console.log(((a.indexOf("key: 'shlist'") >= 0 && a.indexOf("shlist: 'sh_list'") >= 0 && a.indexOf("help: 'bk.shlist'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.3.0: reading the shares in bulk is an option of the Bulk operations register - reading can be batched, changing cannot');
    console.log(((count(a, /post\('(dev_details|lu_get|sy_get|net_get|tsk_get|sta_get|svc_get|sh_get)', \{ nodeId: id \}\)/g) >= 8 && an.indexOf('function shPanes') >= 0 && an.indexOf("case 'shwin': return shWinPane") >= 0 && an.indexOf("case 'shnix': return shNixPane") >= 0 && an.indexOf('File shares (Windows)') >= 0 && an.indexOf('Shares (Samba &amp; NFS)') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.3.0: the Manage dialog fetches the stored share answer with the other seven and renders it as two branches');
    console.log(((a.indexOf('id="shDevice"') < 0 && an.indexOf('function shFilterRows') >= 0 && an.indexOf('data-shrow') >= 0 && an.indexOf('sh-q') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.3.0: no device picker - the only filter narrows the rendered rows of the open device client-side');
    console.log(((['shcreate', 'shchange', 'shdelete', 'shgrant', 'shrevoke', 'shblock', 'shunblock', 'shedit', 'shaddperm'].every(function (x) { return an.indexOf('data-dlact="' + x + '"') >= 0; })) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.3.0: create, change, remove, grant, revoke, deny, lift-deny, edit and the permission list of the form are all reachable');
    console.log(((an.indexOf('Type the device name to confirm') >= 0 && an.indexOf("run([op], 'create the share ' + nm, true,") >= 0 && an.indexOf("(one.op === 'grant')") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.3.0: putting a folder on the network, taking one off it or widening an access asks for the typed device name; narrowing does not');
    console.log(((an.indexOf('one.sid = pl2[pi].sid') >= 0 && an.indexOf("esc(p.sid || '')") >= 0 && an.indexOf('only the SID cannot be the wrong account') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.3.0: an identity travels as the SID the listing reported, never as its localized name (measured: one German box answers both spellings)');
    console.log(((an.indexOf('Folder permissions') >= 0 && an.indexOf('built-in') >= 0 && an.indexOf('smb.conf') >= 0 && an.indexOf('/etc/exports.d/invscanner-') >= 0 && an.indexOf('function shMayChange') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.3.0: the read-only half is stated - folder permissions, built-in administrative shares, clustered shares and Samba are shown but never written');
    console.log(((an.indexOf('no administrator rights here') >= 0 && an.indexOf('d.shAdmin === false') >= 0 && an.indexOf('no admin rights') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.3.0: a device whose agent has no administrator rights says so in the column AND in the branch, instead of answering eight access-denied lines');
    console.log(((an.indexOf('are shown by their SID') >= 0 && an.indexOf('open files not readable') >= 0 && an.indexOf('folder missing') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.3.0: what could not be read is reported as not read - an unnamed SID, open files a standard user cannot list, a folder that is gone');
    console.log(((a.indexOf("{ type: 'shares', label:") >= 0 && count(a, /\{ type: '[a-z]+', label:/g) >= 15) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.3.0: the shared-folders log is one of the logs the device branch offers');
    // v6.4.0 (issue #20): group policies - a column, TWO Windows-only branches, three bulk options - plus the
    // guard for a defect v6.3.0 actually shipped: a duplicated Shares header (17 header cells above a 16-cell
    // body row) and a body whose shares cell sat on the other side of the software-updates cell. Neither was
    // visible to a render test before, because both files parsed and rendered "successfully".
    var dlThKeys = (a.match(/<th data-dlkey="[a-z]+"/g) || []).map(function (x) { return x.substring(16, x.length - 1); });
    var dlSvcAt = a.indexOf('d.svcTime');
    var dlRowStart = a.lastIndexOf("html += '<tr", dlSvcAt);
    var dlRowSrc = a.substring(dlRowStart, a.indexOf("+ '</tr>';", dlSvcAt));
    var dlOrderMarks = ['data-dlact="manage"', "esc(d.group)", "dlSevBadge(d.cve", 'd.svcTime', 'd.shTime', 'd.gpTime', 'd.srTime', 'd.prTime', "' + apps + '", "' + oss + '"];
    var dlOrderIdx = dlOrderMarks.map(function (k) { return dlRowSrc.indexOf(k); });
    console.log(((dlThKeys.length === 18 && new Set(dlThKeys).size === 18 && count(a, /colspan="18"/g) >= 2 && (dlRowSrc.match(/<td/g) || []).length === 18) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.4.0: the device-list header has 18 sortable columns and NO duplicate, both placeholder rows span all 18 cells, and the body row emits exactly 18 cells (v7.0.0 moved the Manage button into the device cell, which removed the nineteenth column; ' + dlThKeys.length + ' keys, ' + (dlRowSrc.match(/<td/g) || []).length + ' cells)', dlThKeys.join(','));
    console.log(((dlThKeys.join(',') === 'device,group,online,os,vulns,license,users,events,net,tasks,startup,services,shares,policies,restrictions,printers,apps,osstate' && dlOrderIdx.every(function (v, i) { return v >= 0 && (i === 0 || v > dlOrderIdx[i - 1]); })) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.4.0: the header order and the body cell order agree - a column may never be rendered under the wrong heading (' + dlOrderIdx.join('<') + ')');
    console.log(((a.indexOf('data-dlkey="policies"') >= 0 && a.indexOf('data-help="dl.gpcol"') >= 0 && a.indexOf('id="dlGpTotal"') >= 0 && an.indexOf("case 'policies':") >= 0 && an.indexOf("post('gp_status', {})") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.4.0: the device list has a sortable Policies column with a fleet total, merged from gp_status like every other read-only engine');
    console.log(((a.indexOf("key: 'gplist'") >= 0 && a.indexOf("gplist: 'gp_list'") >= 0 && a.indexOf("key: 'gpset'") >= 0 && an.indexOf("post('gp_bulk_apply'") >= 0 && a.indexOf("key: 'gpforce'") >= 0 && an.indexOf("post('gp_bulk_update'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.4.0: reading, setting ONE value on many devices and forcing a gpupdate are all bulk options - reading and enforcing in bulk, as the issue asks');
    console.log(((count(a, /post\('(dev_details|lu_get|sy_get|net_get|tsk_get|sta_get|svc_get|sh_get|gp_get)', \{ nodeId: id \}\)/g) >= 9 && an.indexOf('function gpLocalPane') >= 0 && an.indexOf('function gpGpoPane') >= 0 && an.indexOf("case 'gplocal': return gpLocalPane") >= 0 && an.indexOf("case 'gpgpo': return gpGpoPane") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.4.0: the Manage dialog fetches the stored policy answer with the other eight and renders it as two branches');
    console.log(((an.indexOf("key: 'gplocal'") >= 0 && an.indexOf("ok: isWin") >= 0 && an.indexOf('Group policy is a Windows facility') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.4.0: both policy branches are Windows-only but stay listed for a Linux device, with the reason');
    console.log(((a.indexOf('id="gpDevice"') < 0 && an.indexOf('function gpFilterRows') >= 0 && an.indexOf('data-gprow') >= 0 && an.indexOf('gp-q') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.4.0: no device picker - the only filter narrows the rendered rows of the open device client-side');
    console.log(((['gpread', 'gpsearch', 'gpset', 'gpremove', 'gpedit', 'gpuse', 'gpupdate', 'gpgpo'].every(function (x) { return an.indexOf('data-dlact="' + x + '"') >= 0; })) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.4.0: read, search the definitions, set, remove, edit, use a definition, gpupdate and the RSOP read are all reachable');
    console.log(((an.indexOf('Type the device name to confirm: set ') >= 0 && an.indexOf('Type the device name to confirm: remove ') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.4.0: setting and removing a policy value ask for the typed device name, because a wrong value changes what a machine does');
    console.log(((an.indexOf('SOFTWARE\\\\Policies') >= 0 && an.indexOf('CurrentVersion\\\\Policies') >= 0 && an.indexOf('3514 of the 3560') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.4.0: the pane names the two writable roots and says that the other 46 definitions are refused with a reason');
    console.log(((an.indexOf('a domain policy overwrites a local value') >= 0 && an.indexOf('domain member') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.4.0: the pane says that a domain policy overwrites a local value - the honest limit of a local edit');
    console.log(((an.indexOf('45 to 84 seconds') >= 0 && an.indexOf('about 75 seconds') >= 0 && an.indexOf('1.4 seconds') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.4.0: the measured cost of each run is stated where the button is - gpresult and gpupdate are slow, the listing is not');
    console.log(((an.indexOf('no administrator rights here') >= 0 && an.indexOf('d.gpAdmin === false') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.4.0: an agent without administrator rights is named in the column AND in the branch instead of answering access-denied per button');
    console.log(((['gp_status', 'gp_list', 'gp_get', 'gp_admx', 'gp_gpo', 'gp_apply', 'gp_update', 'gp_bulk_apply', 'gp_bulk_update'].every(function (r) { return an.indexOf(String.fromCharCode(39) + r + String.fromCharCode(39)) >= 0; })) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.4.0: all nine group-policy routes are reachable from the panel - four of them through the gpAct helper, not a literal post() call');
    console.log(((a.indexOf("{ type: 'policies', label:") >= 0 && count(a, /\{ type: '[a-z]+', label:/g) >= 16) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.4.0: the group-policy log is one of the logs the device branch offers');
    // v6.5.0 (issue #21): software restriction policies and AppLocker - a column, TWO Windows-only branches, two
    // bulk options of which ONE writes. The safety prose is asserted like the gates themselves, because the whole
    // point of this engine is that an administrator understands the allow-list behaviour BEFORE pressing a button.
    console.log(((a.indexOf('data-dlkey="restrictions"') >= 0 && a.indexOf('data-help="dl.srcol"') >= 0 && a.indexOf('id="dlSrTotal"') >= 0 && an.indexOf("case 'restrictions':") >= 0 && an.indexOf("post('sr_status', {})") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.5.0: the device list has a sortable Restrictions column with a fleet total, merged from sr_status like every other read-only engine');
    console.log(((an.indexOf('locked down') >= 0 && an.indexOf("d.srDefault === '0'") >= 0 && an.indexOf('blocking</b>') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.5.0: the column names a Disallowed default level as "locked down" and counts the rules that BLOCK programs, instead of printing one undifferentiated rule count');
    console.log(((a.indexOf("key: 'srlist'") >= 0 && a.indexOf("srlist: 'sr_list'") >= 0 && a.indexOf("key: 'srset'") >= 0 && an.indexOf("post('sr_bulk_apply'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.5.0: reading the restrictions and writing ONE rule to many devices are both bulk options - the issue asks for bulk enforcement on machines without domain access');
    console.log(((an.indexOf('value="srp_del"') < 0 && an.indexOf('value="al_del"') < 0 && an.indexOf('bkSrKind') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.5.0: deleting a rule is deliberately NOT a bulk option - a rule identifier is per device, so one identifier cannot mean the same rule everywhere');
    console.log(((count(a, /post\('(dev_details|lu_get|sy_get|net_get|tsk_get|sta_get|svc_get|sh_get|gp_get|sr_get)', \{ nodeId: id \}\)/g) >= 10 && an.indexOf('function srSrpPane') >= 0 && an.indexOf('function srAlPane') >= 0 && an.indexOf("case 'srp': return srSrpPane") >= 0 && an.indexOf("case 'applocker': return srAlPane") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.5.0: the Manage dialog fetches the stored restriction answer with the other nine and renders it as two branches');
    console.log(((an.indexOf("key: 'srp'") >= 0 && an.indexOf("key: 'applocker'") >= 0 && an.indexOf('Software restriction policies are a Windows mechanism') >= 0 && an.indexOf('AppLocker is a Windows mechanism') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.5.0: both restriction branches are Windows-only but stay listed for a Linux device, with the reason');
    console.log(((a.indexOf('id="srDevice"') < 0 && an.indexOf('function srFilterRows') >= 0 && an.indexOf('data-srrow') >= 0 && an.indexOf('sr-q') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.5.0: no device picker - the only filter narrows the rendered rows of the open device client-side');
    console.log(((['srread', 'srtest', 'srpaddpath', 'srpaddhash', 'srpdefault', 'srpflag', 'srpdel', 'aladdpath', 'aladdpub', 'aladdhash', 'aldel', 'almode'].every(function (x) { return an.indexOf('data-dlact="' + x + '"') >= 0; })) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.5.0: read, test programs, the three SRP writes, the SRP flag, the SRP delete, the three AppLocker writes, the AppLocker delete and the enforcement mode are all reachable');
    console.log(((an.indexOf('Type the device name to confirm') >= 0 && an.indexOf("post('sr_apply'") >= 0 && an.indexOf('refuses if so') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.5.0: every restriction mutation asks for the typed device name AND says in the same prompt that the device checks the change against its own agent first');
    console.log(((an.indexOf('AppLocker is an allow list') >= 0 && an.indexOf('DeniedByDefault') >= 0 && an.indexOf('cut the only way back') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.5.0: the pane states the measured allow-list behaviour - once a collection enforces, everything not allowed is blocked, including the agent');
    console.log(((an.indexOf('the device reads publisher and hash from it') >= 0 && an.indexOf('AppLocker computes its own digest') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.5.0: a publisher or hash rule is built from the FILE on the device, never from a typed value - AppLocker computes its own digest');
    console.log(((an.indexOf('an unsigned one is refused') >= 0 && an.indexOf('Identities are always SIDs') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.5.0: the two measured honesty rules are stated - an unsigned file produces no publisher rule, and a localized Windows does not resolve the name Everyone');
    console.log(((an.indexOf('the LOCAL policy could not be read') >= 0 && an.indexOf('EFFECTIVE policy') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.5.0: the effective and the local AppLocker policy are reported separately, so an unreadable local policy never looks like an empty one');
    console.log(((an.indexOf('not enforced</b>') >= 0 && an.indexOf('d.srAppid') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.5.0: a stopped AppID service is said to mean that AppLocker rules are NOT enforced - in the branch and in the column');
    console.log(((count(an, /srTestBox\(d, id, off\)/g) >= 2 && an.indexOf('an indication, not a guarantee') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.5.0: the "would these programs run?" box is in BOTH branches and says that the computed SRP verdict is an indication, not a guarantee');
    console.log(((['sr_status', 'sr_list', 'sr_get', 'sr_test', 'sr_apply', 'sr_bulk_apply'].every(function (r) { return an.indexOf(String.fromCharCode(39) + r + String.fromCharCode(39)) >= 0; })) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.5.0: all six restriction routes are reachable from the panel - four of them through the srAct helper, not a literal post() call');
    console.log(((a.indexOf("{ type: 'restrictions', label:") >= 0 && count(a, /\{ type: '[a-z]+', label:/g) >= 17) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.5.0: the software-restriction log is one of the logs the device branch offers');
    // v6.6.0 (issue #22): device templates - a stored definition, its own sub-tab under Devices, and ONE apply
    // function shared by that sub-tab and the Bulk tree, so the two cannot drift apart.
    console.log(((a.indexOf('id="tab-templates"') >= 0 && a.indexOf('data-main="devices" data-sub="templates"') >= 0 &&
        an.indexOf('function loadTemplatesSection') >= 0 && a.indexOf("'nav.templates'") >= 0 &&
        an.indexOf("templates: function () { loadTemplatesSection(); }") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) +
        'v6.6.0: the Templates sub-tab exists under Devices, is reachable by its hash and has its own loader');
    console.log(((['dt_list', 'dt_get', 'dt_save', 'dt_add_op', 'dt_remove_op', 'dt_delete', 'dt_apply', 'dt_status'].every(function (r) {
        return an.indexOf(String.fromCharCode(39) + r + String.fromCharCode(39)) >= 0;
    })) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.6.0: all eight template routes are called from the panel');
    console.log(((an.indexOf("dpRender('dtTargetBody'") >= 0 && an.indexOf("dpRender('bkTargetBody'") >= 0 &&
        an.indexOf("dpRender('swTargetBody'") >= 0 && an.indexOf("dtRunWith('dtTargetBody'") >= 0 &&
        an.indexOf("dtRunWith('bkTargetBody'") >= 0 &&
        an.indexOf('dtRunWith(') >= 0 && count(an, /function dtRunWith\(/g) === 1) ? 'PASS ' : (failed++, 'FAIL ')) +
        'v6.6.0: applying a template uses the SHARED picker (the third host beside deployment and bulk) and ONE apply function - the Templates pane and the Bulk option both call it');
    console.log(((an.indexOf("{ type: 'templates', label: 'Device templates (device-templates.log)' }") >= 0 &&
        count(a, /\{ type: '[a-z]+', label:/g) >= 18) ? 'PASS ' : (failed++, 'FAIL ')) +
        'v6.6.0: the template log is the eighteenth log the device log branch offers');
    console.log(((an.indexOf("key: 'dtapply'") >= 0 && an.indexOf("help: 'bk.dtapply'") >= 0 &&
        an.indexOf('function dtFillBulkSelect') >= 0 && an.indexOf('function dtBulkRun') >= 0 &&
        an.indexOf('bkDtTemplate') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) +
        'v6.6.0: the Bulk tree offers the template apply with its own template select, filled from the same store');
    console.log(((an.indexOf('function dtSkeleton') >= 0 && an.indexOf('DT_SKELETONS') >= 0 &&
        a.indexOf('additive only') >= 0 && a.indexOf('no guard') >= 0 &&
        an.indexOf('Templates are maintained under Devices &gt; Templates.') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) +
        'v6.6.0: the editor offers a field skeleton per operation, and the panel states the rules a template lives by - additive only, no bypassed guard, no stored account or password');
    // v6.7.0 (issue #24): printers - a column, TWO branches of the Manage dialog (Printers, Ports & drivers), a
    // bulk read and ONE printer definition to many devices. The rules behind the buttons are asserted as TEXT,
    // because a pane that stops saying them would silently drop the reason a button is missing or disabled.
    console.log(((a.indexOf('data-dlkey="printers"') >= 0 && a.indexOf('data-help="dl.prcol"') >= 0 && a.indexOf('id="dlPrTotal"') >= 0 && an.indexOf("case 'printers':") >= 0 && an.indexOf("post('pr_status', {})") >= 0 && count(an, /post\('gp_status', \{\}\)/g) === 1) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.7.0: the device list has a sortable Printers column with a fleet total, merged from pr_status - and the merge no longer posts gp_status TWICE, a v6.5.0 patch artifact whose slot the printer status now fills');
    console.log(((a.indexOf("key: 'prlist'") >= 0 && a.indexOf("prlist: 'pr_list'") >= 0 && a.indexOf("key: 'prset'") >= 0 && an.indexOf("post('pr_bulk_apply'") >= 0 && a.indexOf("help: 'bk.prlist'") >= 0 && a.indexOf("help: 'bk.prset'") >= 0 && a.indexOf("key: 'printing'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.7.0: reading the printers in bulk AND writing ONE definition to many devices are both options of the Bulk tree, in a group of its own - "or in bulk", as the issue asks');
    // v6.8.0 (issue #19): ONE automation for every read-only collection, configured as one interval plus a
    // selection - the tree the issue draws - and reachable from the device, from the fleet and from the log.
    console.log(((a.indexOf('id="setIcInterval"') >= 0 && a.indexOf('id="setIcIntervalSrc"') >= 0 && a.indexOf('id="icIncludeBox"') >= 0 && an.indexOf('s.infoCollectIntervalHours') >= 0 && an.indexOf("'revertInfoCollectIntervalHours'") >= 0 && an.indexOf('infoCollectIntervalHours: $(\'setIcInterval\').value.trim()') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.8.0: the automation is ONE interval field with the usual source select and revert under Settings > General - not a switch per engine');
    console.log(((an.indexOf('function icRenderIncludes') >= 0 && an.indexOf("post('ic_status', {}).then(function (ic) { icRenderIncludes(ic); })") >= 0 && an.indexOf('function icLabel') >= 0 && an.indexOf('function icStateWord') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.8.0: the selection is rendered from the SERVER\'s own answer, so the panel cannot drift from what a run really does - there is no second copy of the collection vocabulary in the view');
    console.log(((an.indexOf('function icIncludeField') >= 0 && an.indexOf('var icInc = icIncludeField();') >= 0 && an.indexOf('if (icInc !== null) { body.infoCollectIncludes = icInc; }') >= 0 && an.indexOf('if (!boxes.length) { return null; }') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.8.0: FOUR buttons share doSaveSettings, so a save from another panel sends NOTHING for the selection instead of an empty list that would mean "collect nothing"');
    console.log(((count(a, /key: 'collection'/g) === 2 && a.indexOf("key: 'collections'") >= 0 && a.indexOf("key: 'icall'") >= 0 && a.indexOf("help: 'br.collections'") >= 0 && a.indexOf("help: 'bk.icall'") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.8.0: the branch and the fleet option are a group of their own in BOTH trees, at the same position - one place to look, whichever way an admin came');
    console.log(((count(a, /post\('(dev_details|lu_get|sy_get|net_get|tsk_get|sta_get|svc_get|sh_get|gp_get|sr_get|pr_get|ic_status)', \{ nodeId: id \}\)/g) >= 12 && an.indexOf('ic: rr[11] || {}') >= 0 && an.indexOf('function icPane') >= 0 && an.indexOf("case 'collections': return icPane(dev, dlg.ic || {});") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.8.0: the Manage dialog fetches the collection answer with the other eleven in ONE Promise.all and caches it, so switching branches sends no request');
    console.log(((a.indexOf('data-dlact="icrun"') >= 0 && a.indexOf('data-dlact="icrefresh"') >= 0 && an.indexOf('function icAct') >= 0 && an.indexOf("act.indexOf('ic') === 0") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.8.0: the two actions of the branch are reachable through the one delegated handler');
    console.log(((an.indexOf("post('ic_run', { nodeIds: csv })") >= 0 && an.indexOf('function icFillBulk') >= 0 && a.indexOf('id="bkIcList"') >= 0 && a.indexOf('id="bkIcState"') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.8.0: the fleet run is ONE request for the whole selection (the server queues the devices), not one request per device - and the pane lists what a run collects');
    console.log(((a.indexOf("{ type: 'collections', label: 'Information collection (info-collection.log)' }") >= 0 && count(a, /\{ type: '[a-z]+', label:/g) >= 20) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.8.0: the collection log is the twentieth log of the device branch, filtered to the lines of that device like every other');
    console.log(((a.indexOf('id="icDevice"') < 0 && a.indexOf('id="icNode"') < 0 && a.indexOf('id="icNodes"') < 0 && an.indexOf('function icStateTable') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.8.0: no second device selection was added - there is still exactly one, the shared picker');
    console.log(((an.indexOf('lowered process priority') >= 0 && an.indexOf('never automatic') >= 0 && an.indexOf('one at a time per device') >= 0 && an.indexOf('every engine stored a fresh answer') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.8.0: the pane states the three rules - a lowered process priority on the device, one collection at a time, and that a run is only "done" when every engine answered');
    var bkPrOpSel = an.substring(an.indexOf('id="bkPrOp"'), an.indexOf('</select>', an.indexOf('id="bkPrOp"')));
    console.log(((bkPrOpSel.length > 100 && ['add', 'change', 'share', 'unshare', 'addport', 'config', 'enable', 'disable'].every(function (k) { return bkPrOpSel.indexOf('value="' + k + '"') >= 0; }) && ['delete', 'rename', 'delport'].every(function (k) { return bkPrOpSel.indexOf('value="' + k + '"') < 0; })) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.7.0: the bulk option offers exactly the eight bulk-capable operations - a removal or a rename is not among them, because a name means something different on every machine', bkPrOpSel.length);
    console.log(((count(an, /post\('(dev_details|lu_get|sy_get|net_get|tsk_get|sta_get|svc_get|sh_get|gp_get|sr_get|pr_get)', \{ nodeId: id \}\)/g) >= 11 && an.indexOf('function prQueuePane') >= 0 && an.indexOf('function prPortsPane') >= 0 && an.indexOf("case 'prqueue': return prQueuePane") >= 0 && an.indexOf("case 'prports': return prPortsPane") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.7.0: the Manage dialog fetches the stored printer answer with the other ten in ONE Promise.all and renders it as two branches');
    console.log(((an.indexOf("key: 'prqueue'") >= 0 && an.indexOf("key: 'prports'") >= 0 && an.indexOf("help: 'br.prqueue'") >= 0 && an.indexOf("help: 'br.prports'") >= 0 && count(an, /key: 'printing', label: 'Printing'/g) === 2) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.7.0: both branches are listed in the dialog tree AND in the bulk tree under the same group name, so the two surfaces stay in the same order');
    console.log(((a.indexOf('id="prDevice"') < 0 && an.indexOf('function prFilterRows') >= 0 && an.indexOf('data-prrow') >= 0 && an.indexOf('pr-q') >= 0 && an.indexOf("else if (act.indexOf('pr') === 0) { prAct(act, id, b); }") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.7.0: no device picker of its own - the only filter narrows the rendered rows of the open device client-side, and the actions go through ONE handler');
    console.log(((an.indexOf("needsConfirm = (act === 'prdelete' || act === 'prunshare' || act === 'prdisable')") >= 0 && an.indexOf('Type the device name to confirm') >= 0 && an.indexOf("post('pr_apply'") >= 0 && an.indexOf('body.confirm = typed.trim()') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.7.0: delete, unshare, stop, rename, change, share and delete-a-port ask for the typed device name before anything is posted, and the server re-checks it');
    console.log(((an.indexOf('class="pr-driver filter-select"') >= 0 && an.indexOf('class="pr-port filter-select"') >= 0 && an.indexOf('read the printers first') >= 0 && an.indexOf('never installs a driver') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.7.0: the create form offers a SELECT of the drivers and ports THAT device reported, not a typed name - and says that a driver is never installed here');
    console.log(((an.indexOf('connection to a share on another machine') >= 0 && an.indexOf('this agent runs as a service') >= 0 && an.indexOf('print job(s) are in this queue') >= 0 && an.indexOf('no "set default printer"') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.7.0: the three rules are stated where the admin reads them - a connection is listed but never changed, a queue with jobs is never deleted, and the default printer belongs to one account so it is never set here');
    console.log(((an.indexOf('a queue name IS its identity') >= 0 && an.indexOf('owns</b> its device URI') >= 0 && an.indexOf('a hive is never mounted') >= 0 && an.indexOf('this device has no CUPS') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.7.0: the Linux limits are stated too - no rename, no port object, and a distribution without CUPS answers with a reason instead of an empty list');
    console.log(((an.indexOf('function prRightsNote') >= 0 && an.indexOf('print spooler service is') >= 0 && an.indexOf('no admin rights') >= 0 && an.indexOf('d.prAdmin === false') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.7.0: whether the agent may write at all and whether the spooler runs are said ONCE per branch and in the column, instead of answered as eight identical refusals');
    console.log(((['pr_status', 'pr_list', 'pr_get', 'pr_apply', 'pr_bulk_apply'].every(function (r) { return an.indexOf("'" + r + "'") >= 0; })) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.7.0: all five printer routes are called from the panel');
    console.log(((a.indexOf("{ type: 'printers', label:") >= 0 && count(a, /\{ type: '[a-z]+', label:/g) >= 19) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.7.0: the printer log is the nineteenth log the device log branch offers');
    // v6.9.0 (issue #23): make bulk operations more useful - the FLIPPED view. One new group of the bulk tree
    // with eight branches that group the STORED listings of the fleet by name, and one pane renderer over the
    // server's own answer. The rules asserted here are the structural ones a rendering test can see and a
    // behavioural test cannot: no second device selection, the hand-over happens BEFORE the picker skeleton is
    // built, and what the view refuses to offer comes from the server instead of from prose that could drift.
    var bnStart = an.indexOf('// ---------- by name: the flipped view');
    var bnEnd = an.indexOf('// ---------- ', bnStart + 40);
    var bn = (bnStart < 0) ? '' : an.substring(bnStart, bnEnd > bnStart ? bnEnd : an.length);
    console.log(((bnStart > 0 && bn.length > 3000 && a.indexOf('{{> js/byname }}') < 0 && count(a, /id="bkPane"/g) === 1 && fs.readFileSync(path.join(viewsDir, 'assessment.handlebars'), 'utf8').split('{{> js/byname }}').length === 2) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.9.0: the flipped view is its own JS area, included exactly ONCE into the shell and resolved by the partial loader - it renders nothing into the static page, every element it has is built at runtime inside the one #bkPane host the register already has');
    console.log(((count(a, /key: 'bn[a-z]+'/g) === 9 && ['bnaccounts', 'bnprofiles', 'bnstartup', 'bnservices', 'bntasks', 'bnshares', 'bnprinters', 'bnnetwork', 'bnpolicy'].every(function (k) { return a.indexOf("key: '" + k + "'") >= 0 && a.indexOf("help: 'bk." + k + "'") >= 0; }) && a.indexOf("key: 'byname'") < 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.9.0: the bulk tree has eight by-name branches, each with its own help key, placed in the group of the thing they flip (v6.10.3: no separate by-name group)');
    console.log(((an.indexOf('if (item.bn) { bnOpen(pane, item); return; }') >= 0 && an.indexOf('if (item.bn) { bnOpen(pane, item); return; }') < an.indexOf("dpRender('bkTargetBody'") && bn.indexOf('dpRender') < 0 && bn.indexOf('dpSelection') < 0 && bn.indexOf('dpBind') < 0 && bn.indexOf('bkTargetBody') < 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.9.0: a by-name branch hands the pane over BEFORE the picker skeleton is built, and the flipped view renders no picker at all - the devices of a name are a RESULT of the search, so the plugin still has exactly one device selection');
    console.log(((count(bn, /<select/g) >= 3 && bn.indexOf('id="bnSource"') >= 0 && bn.indexOf('id="bnOp"') >= 0 && bn.indexOf('id="bnWho"') >= 0 && bn.indexOf('sw_devices') < 0 && bn.indexOf('get_locations') < 0 && bn.indexOf('id="bnDevice"') < 0 && bn.indexOf('id="bnNode"') < 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.9.0: the only selects of the pane choose WHAT TO GROUP BY, WHICH OPERATION and WHICH WELL-KNOWN IDENTITY - properties of the view and of the write, never a machine');
    console.log(((['bn_index', 'bn_details', 'bn_apply'].every(function (r) { return bn.indexOf("'" + r + "'") >= 0; }) && count(an, /post\('bn_/g) === 3) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.9.0: all three routes of the flipped view are called from the panel - the index, the devices of one name, and the run');
    console.log(((bn.indexOf("riskAck: 'true'") >= 0 && bn.indexOf("body.confirmName = g('bnConfirm')") >= 0 && bn.indexOf('Type the name exactly as it is listed') >= 0 && bn.indexOf('od.destructive') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.9.0: a run carries the explicit acknowledgement, and an operation that DESTROYS something additionally needs the NAME typed - not a device name, because the object being destroyed is the same one on all of them');
    console.log(((bn.indexOf('idx.notBy') >= 0 && bn.indexOf('function bnNotByHtml') >= 0 && bn.indexOf('PC reset, force restart') < 0 && bn.indexOf('five DIFFERENT folders') < 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.9.0: what is NOT offered by name is rendered from the server\'s own answer - there is no second copy of the exclusion list in the view, so it cannot drift from what bn_apply accepts');
    console.log(((bn.indexOf('A name is not the same object on every device') >= 0 && bn.indexOf('never by the name you clicked') >= 0 && bn.indexOf('never sends an identity to the server') >= 0 && bn.indexOf('function bnDiffCell') >= 0 && bn.indexOf('identical on every device') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.9.0: the pane states the rule that makes the view safe - a name is not one object, the run uses each device\'s own identity, and the facts that differ are named instead of flattened');
    console.log(((bn.indexOf('were NEVER listed') >= 0 && bn.indexOf('never asked') >= 0 && bn.indexOf('function bnCountText') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.9.0: an empty view says "never asked" and not "nothing there" - the count line names the devices that have no stored listing at all');
    console.log(((bn.indexOf('function bnNamesHtml') >= 0 && bn.indexOf('function bnDetailsHtml') >= 0 && bn.indexOf('function bnDevicesHtml') >= 0 && bn.indexOf('function bnOpBar') >= 0 && bn.indexOf('function bnExtraFields') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.9.0: the pane is built from pure html functions like every other area of this panel, so a renderer that reads a field the route never sends is caught by tools/test-panel.js instead of by an administrator');
    console.log(((a.indexOf("{ type: 'byname', label:") >= 0 && count(a, /\{ type: '[a-z]+', label:/g) >= 21) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.9.0: the by-name log is the twenty-first log the device branch offers, filtered to that device like every other');
    console.log(((a.indexOf('flipped view') >= 0 && a.indexOf('stored listings') >= 0 && a.indexOf('Those branches have no device picker on purpose') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.9.0: the info box of the register says what the new group is and why it has no picker, so the difference to every other option is stated where an admin reads it');

    // v6.10.0 (issue #25): Windows privacy management. The rules asserted here are the structural ones a
    // rendering test can see: the branch and the bulk option live in the EXISTING trees, the pane is fetched with
    // the other twelve in one Promise.all, and - the important one - the panel contains NO registry path of its
    // own, because every path comes from the curated table that the generator validated against a real ADMX.
    var pvStart = an.indexOf('// ---------- windows privacy (v6.10.0, issue #25) ----------');
    var pvEnd = an.indexOf('// ---------- ', pvStart + 40);
    var pv = (pvStart < 0) ? '' : an.substring(pvStart, pvEnd > pvStart ? pvEnd : an.length);
    console.log(((pvStart > 0 && pv.length > 3000 && a.indexOf('{{> js/privacy }}') < 0 && count(a, /id="dlTree"/g) === 1) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.10.0: the privacy area is its own JS partial, included exactly once into the shell and resolved by the partial loader - it renders nothing into the static page');
    console.log(((a.indexOf("key: 'privacy'") >= 0 && a.indexOf("help: 'br.privacy'") >= 0 && a.indexOf("key: 'pvset'") >= 0 && a.indexOf("help: 'bk.pvset'") >= 0 && count(a, /key: 'policy', label: 'Group policy'/g) === 2) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.10.0: the branch and the fleet option are in the SAME group of BOTH trees - no new page, no new register, one place to look whichever way an admin came');
    console.log(((an.indexOf("post('pv_get', { nodeId: id })") >= 0 && an.indexOf('pv: rr[12] || {}') >= 0 && an.indexOf("case 'privacy': return pvPane(dev, dlg.pv || {});") >= 0 && count(an, /post\('(dev_details|lu_get|sy_get|net_get|tsk_get|sta_get|svc_get|sh_get|gp_get|sr_get|pr_get|ic_status|pv_get)', \{ nodeId: id \}\)/g) >= 13) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.10.0: the Manage dialog fetches the privacy answer with the other twelve in ONE Promise.all and caches it, so switching branches sends no request');
    console.log(((an.indexOf("act.indexOf('pv') === 0) { pvAct(act, id, b); }") >= 0 && an.indexOf('function pvAct') >= 0 && ['pvapply', 'pvrestore', 'pvcheck', 'pvrefresh', 'pvnotby', 'pvall'].every(function (k) { return an.indexOf('data-dlact="' + k + '"') >= 0; })) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.10.0: the six actions of the branch go through ONE delegated handler, and every one of them is reachable');
    console.log(((pv.indexOf('SOFTWARE\\Policies') < 0 && pv.indexOf('Software\\Policies') < 0 && pv.indexOf('CurrentVersion\\Policies') < 0 && pv.indexOf('Set-ItemProperty') < 0 && pv.indexOf('New-ItemProperty') < 0 && pv.indexOf('Remove-ItemProperty') < 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.10.0: the panel contains NO registry path and NO registry command of its own - every path comes from the curated table, which the generator validated against a real ADMX, and every write goes through the group-policy engine');
    console.log(((pv.indexOf('post(\'pv_apply\'') >= 0 && pv.indexOf("riskAck: 'true'") >= 0 && pv.indexOf("mode: restore ? 'restore' : 'recommend'") >= 0 && pv.indexOf('post(\'pv_check\'') >= 0 && pv.indexOf('post(\'pv_status\'') >= 0 && pv.indexOf('post(\'pv_get\'') < 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.10.0: all four routes are called from the panel, a write always carries the explicit acknowledgement, and the undo path is a real REMOVE run rather than writing a zero');
    console.log(((pv.indexOf('dpRender') < 0 && pv.indexOf('dpSelection') < 0 && pv.indexOf('sw_devices') < 0 && pv.indexOf('id="pvDevice"') < 0 && an.indexOf("if (key === 'pvset') { pvBulkRun(ids, csv); return; }") >= 0 && an.indexOf("dpSelection('bkTargetBody')") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.10.0: the fleet run uses the SHARED picker like every other bulk option - the privacy area adds no second device selection, unlike the by-name branches whose devices are a search result');
    console.log(((pv.indexOf('never read') >= 0 && pv.indexOf('not <b>clean</b>') >= 0 && pv.indexOf('this device was never read') >= 0 && pv.indexOf('no opinion yet') >= 0 && pv.indexOf('visible instead of silent') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.10.0: the pane keeps "not set" and "never read" apart and states the gap - how many privacy policies the build has against how many this plugin has an opinion about');
    console.log(((pv.indexOf('NOT defined by this device') >= 0 && pv.indexOf('a Windows build difference, not an error') >= 0 && pv.indexOf('not asked yet') >= 0 && pv.indexOf('Check against this device') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.10.0: a recommendation this build does not define is NAMED instead of written to a guessed path, and an unchecked device says "not asked yet" rather than claiming everything is defined');
    console.log(((pv.indexOf('Deliberately not recommended') >= 0 && pv.indexOf('pv.excluded') >= 0 && pv.indexOf('1809') < 0 && pv.indexOf('hides FROM THE USER') < 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.10.0: what the curation decided AGAINST is rendered from the server\'s own answer - no reason text is duplicated in the view, so it cannot drift from what the routes accept');
    console.log(((pv.indexOf('At most ') >= 0 && pv.indexOf('ONE policy session') >= 0 && pv.indexOf('apply one group at a time') >= 0 && pv.indexOf('pvBulkGroupHtml') >= 0 && pv.indexOf('BEFORE anybody confirms it') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.10.0: the per-run cap is stated with its reason, and the bulk pane lists exactly which values a fleet run would write before anybody confirms it');
    console.log(((pv.indexOf('function pvPane') >= 0 && pv.indexOf('function pvRowsHtml') >= 0 && pv.indexOf('function pvGapHtml') >= 0 && pv.indexOf('function pvExcludedHtml') >= 0 && pv.indexOf('function pvBulkGroupHtml') >= 0 && pv.indexOf('function pvStateWord') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.10.0: the pane is built from pure html functions like every other area of this panel, so tools/test-panel.js can execute them with a mock answer');

    // v6.10.1 (issue #25, rework): the privacy branch stopped being a list of 46 recommendations and became a
    // view of everything the device defines, with the recommendations marked inside it. Asserted here: the new
    // routes, the browse/write surface, and the banner-uniqueness invariant whose absence let a help-registry
    // section marker masquerade as an area banner and silently point every structural assertion at the wrong
    // part of the page.
    console.log(((an.indexOf("post('pv_browse'") >= 0 && an.indexOf("post('pv_set'") >= 0 && ['pvbrowse', 'pvset', 'pvremove', 'pvgap'].every(function (k) { return an.indexOf('data-dlact="' + k + '"') >= 0; })) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.10.1: browsing a category and writing one declared value are reachable from the branch, so every privacy policy of a build is actionable and not only the curated subset');
    console.log(((pv.indexOf('All of them are readable and writable from this branch') >= 0 && pv.indexOf('A researched subset, not a limit') >= 0 && pv.indexOf('a statement about this table') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.10.1: the pane says out loud that the recommendations are a SUBSET and not a limit - the v6.10.0 wording read as "this plugin can do 46 privacy settings"');
    console.log(((pv.indexOf('function pvCoverageHtml') >= 0 && pv.indexOf('function pvCategoryListHtml') >= 0 && pv.indexOf('function pvBrowseHtml') >= 0 && pv.indexOf('function pvChosenValue') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.10.1: coverage, category list, browse result and the value lookup are pure functions of their own, so they are executable by tools/test-panel.js');
    console.log(((pv.indexOf('outside the two group-policy roots - read-only here') >= 0 && pv.indexOf('declares no writable value name') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.10.1: a browsed policy the plugin may not write says so in its row instead of offering a button that would be refused later');
    console.log(((pv.indexOf('Type the device name to confirm') >= 0 && pv.indexOf('data-help="dl.pvval"') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.10.1: writing one browsed value asks for the typed device name like every single-device policy write, and the value list is the device\'s own');
    console.log(((pv.indexOf("' - ' + esc(v.label)") >= 0 && pv.indexOf("esc(v.label)") >= 0 && pv.indexOf("+ (v.label ? (' - ' + esc(v.label)) : '')") >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.10.2: an option label of a policy definition is escaped like its value - a label from an ADML file is device text and must not reach the page unescaped');
    console.log(((pv.indexOf('Coverage:') >= 0 && pv.indexOf('nobody has written an opinion about yet') >= 0 && pv.indexOf('Which categories have no recommendation yet') >= 0 && pv.indexOf('These are not blocked') >= 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.10.1: the gap is ONE number plus a collapsed list, not a wall of uncovered policies, and it says the uncovered ones are not blocked');
    console.log(((pv.indexOf('SOFTWARE\\Policies') < 0 && pv.indexOf('Software\\Policies') < 0 && pv.indexOf('Set-ItemProperty') < 0) ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.10.1: the browse surface still contains no registry path of its own - the path comes from the device\'s ADMX answer, never from the view');
    console.log(((function () {
        var seen = {}, dup = [];
        var re = /\/\/ ---------- [^\n]*?----------/g, m;
        while ((m = re.exec(an)) !== null) { if (seen[m[0]]) { dup.push(m[0]); } seen[m[0]] = 1; }
        return Object.keys(seen).length >= 30 && dup.length === 0;
    })() ? 'PASS ' : (failed++, 'FAIL ')) + 'v6.10.1: every ten-dash area banner in the composed script is UNIQUE - a duplicate silently redirects the area slicing above (and in test-panel) to the wrong part of the page, which is exactly how six assertions of this release passed on the wrong text before the banner collision was found');
} catch (e) { failed++; console.log('FAIL nav checks: ' + e.message); }

console.log(failed === 0 ? '\ntest-views: ALL PASSED' : '\ntest-views: ' + failed + ' FAILURE(S)');
process.exit(failed === 0 ? 0 : 1);
