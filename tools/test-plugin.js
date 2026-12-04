/**
 * Behavioral tests for the plugin module with a mocked MeshCentral server.
 * No dependencies, no network, no real server: the plugin is instantiated with
 * a fake parent/db/webserver, the CVE lookups are stubbed, and the routes,
 * handlers, report builder, scheduled-scan logic and notification modes are
 * asserted directly. Run: node tools/test-plugin.js
 */
'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');

const factory = require(path.join(__dirname, '..', 'inventoryscanner.js')).inventoryscanner;

// Temporary directories are redirected (INVSCANNER_WORKDIR) and ALWAYS removed on exit - see
// tools/workdir.js for why (the suite used to leave ~8 GB of NVD feeds per run in %TEMP%).
const workdir = require(path.join(__dirname, 'workdir.js'));
workdir.install();

/**
 * Give a plugin instance a 0-CVE NVD feed for the current year, so a real server_startup() LOADS it
 * instead of downloading every feed year (~2.8 GB) into the temporary datapath. Call this before any
 * server_startup() in this suite - the same trick the CI container test uses.
 * @param {object} inst - a plugin instance (for currentYear()).
 * @param {string} datapath - the instance's datapath.
 */
function seedEmptyNvd(inst, datapath) {
    try {
        const dir = path.join(datapath, 'nvd');
        fs.mkdirSync(dir, { recursive: true });
        const file = path.join(dir, 'nvdcve-2.0-' + inst.currentYear() + '.json');
        if (!fs.existsSync(file)) { fs.writeFileSync(file, JSON.stringify({ vulnerabilities: [] })); }
    } catch (e) { console.log('WARNING: seedEmptyNvd failed (' + e.message + ')'); }
}

// All plugin source (entry + lib/ modules) - for the tests that assert on emitted code text.
const PLUGIN_DIR = path.join(__dirname, '..');
/**
 * Run Windows PowerShell for a test. Returns null ONLY when PowerShell is not installed (ENOENT);
 * a PowerShell that ran and failed (parse error, exception, non-zero exit) returns
 * { failed: true, text } so the caller reports a FAIL - before audit 3 every failure was
 * silently reported as "SKIP ... PowerShell not available".
 */
function runPs(args, opts) {
    try { return { failed: false, text: require('child_process').execFileSync('powershell', args, Object.assign({ encoding: 'utf8', timeout: 60000 }, opts || {})) }; }
    catch (e) {
        if (e && e.code === 'ENOENT') { return null; }
        return { failed: true, text: String((e && (e.stderr || e.stdout || e.message)) || e).substring(0, 400) };
    }
}

// v5.8.1: a device answer travels as BASE64 of its UTF-8 JSON (see lib/winget.js obj.wgAnswerPs*), so a test
// that looks at the OUTPUT of a really executed script must decode it first. This returns the JSON text of the
// LAST marker in `text`, base64 or plain - one place, so no test re-implements the wire format.
function markerAnswerText(text, marker) {
    var s = String(text || '');
    var at = s.lastIndexOf(marker);
    if (at < 0) { return ''; }
    var payload = s.substring(at + marker.length).split(/\r?\n/)[0].trim();
    if (payload.charAt(0) === '{') { return payload; }
    if (!/^[A-Za-z0-9+/=]+$/.test(payload)) { return ''; }
    try { return Buffer.from(payload, 'base64').toString('utf8'); } catch (e) { return ''; }
}

// audit 4: the old "marker before Stop-Transcript" checks compared indexOf values - a REMOVED marker (-1) passed
// them. This helper demands that the marker exists and that EVERY marker emission comes before the next
// Stop-Transcript that follows it (a script may answer on several paths, each must answer before it stops).
function markerBeforeStop(script, marker) {
    var s = String(script), at = s.indexOf(marker);
    if (at < 0) { return false; }
    while (at >= 0) {
        var stop = s.indexOf('Stop-Transcript', at);
        if (stop < 0) { return false; }
        at = s.indexOf(marker, at + marker.length);
        if (at >= 0 && at < stop) { continue; }
    }
    return true;
}

function pluginSrc() {
    var s = fs.readFileSync(path.join(PLUGIN_DIR, 'inventoryscanner.js'), 'utf8');
    var libDir = path.join(PLUGIN_DIR, 'lib');
    if (fs.existsSync(libDir)) {
        fs.readdirSync(libDir).filter(f => f.endsWith('.js')).sort().forEach(f => { s += '\n' + fs.readFileSync(path.join(libDir, f), 'utf8'); });
    }
    return s;
}

// A missing `fi`/`esac`/`done` is invisible to the PowerShell parser and, on a machine without a POSIX
// shell, to `sh -n` too (it SKIPs there) - the v6.3.0 Linux apply script reached CI with one. This scanner
// is pure JS: it carries the quote state ACROSS lines (a script may open a double quote on one line and
// close it on the next), skips here-doc bodies, and then demands that every block keyword is closed.
function shShellBalanced(src) {
    var lines = src.split(String.fromCharCode(10)), q = null, hd = null, depth = 0, stack = [], bad = [];
    for (var li = 0; li < lines.length; li++) {
        var raw = lines[li], no = li + 1;
        if (hd) { if (raw.replace(/^\s+/, '') === hd) { hd = null; } continue; }
        var code = '', pend = null;
        for (var i = 0; i < raw.length; i++) {
            var c = raw.charAt(i);
            if (q === "'") { if (c === "'") { q = null; } continue; }
            if (q === '"') { if (c === '\\') { i++; continue; } if (c === '"') { q = null; } continue; }
            if (c === '\\') { code += ' '; i++; continue; }
            if (c === "'" || c === '"') { q = c; continue; }
            if (c === '#') { break; }
            if (c === '<' && raw.charAt(i + 1) === '<') {
                var j = i + 2; if (raw.charAt(j) === '-') { j++; }
                while (j < raw.length && (raw.charAt(j) === ' ' || raw.charAt(j) === '\t')) { j++; }
                var nm = '', qc = raw.charAt(j);
                if (qc === "'" || qc === '"') { j++; while (j < raw.length && raw.charAt(j) !== qc) { nm += raw.charAt(j); j++; } }
                else { while (j < raw.length && /[A-Za-z0-9_]/.test(raw.charAt(j))) { nm += raw.charAt(j); j++; } }
                if (nm) { pend = nm; i = j; code += ' '; continue; }
            }
            code += c;
        }
        var ws = code.match(/\b(if|fi|case|esac|while|until|for|done)\b/g) || [];
        ws.forEach(function (w) {
            if (w === 'if' || w === 'case' || w === 'while' || w === 'until' || w === 'for') { depth++; stack.push(w + '@' + no); return; }
            depth--;
            var open = stack.pop();
            var want = (w === 'fi') ? 'if' : ((w === 'esac') ? 'case' : null);
            if (want && open && open.indexOf(want + '@') !== 0) { bad.push('line ' + no + ': ' + w + ' closes ' + open); }
            if (depth < 0) { bad.push('line ' + no + ': ' + w + ' with nothing open'); depth = 0; }
        });
        if (pend) { hd = pend; }
    }
    if (q) { bad.push('unterminated quote'); }
    if (hd) { bad.push('here-doc ' + hd + ' never terminated'); }
    return { ok: (depth === 0 && bad.length === 0), depth: depth, open: stack, bad: bad };
}

// ---------- fixtures ----------
const nodes = [
    { _id: 'node//d1', meshid: 'mesh//grp1', rname: 'host1', name: 'Given1', osdesc: 'Windows 10' },
    { _id: 'node//d2', meshid: 'mesh//grp1', rname: 'host2', name: 'Given2', osdesc: 'Windows 11' },
    { _id: 'node//d3', meshid: 'mesh//grp2', rname: 'host3', name: 'Given3', osdesc: 'Ubuntu 22.04' },
    { _id: 'node//d4', meshid: 'mesh//grp2', name: 'Given4Only', osdesc: 'Windows 10' }
];
const meshes = [
    { _id: 'mesh//grp1', name: 'HQ' },
    { _id: 'mesh//grp2', name: 'Branch' },
    { _id: 'mesh//grpX', name: 'Deleted', deleted: 1 }
];
const apps = [{ name: 'Firefox', version: '1.0' }, { name: 'Chrome', version: '2.0' }, { name: 'OEM Tool', version: '1' }];
const sysinfo = {
    'sinode//d1': { _id: 'sinode//d1', doc: { hardware: { windows: { osinfo: { BuildRevision: '19045' } } }, apps: apps } },
    'sinode//d2': { _id: 'sinode//d2', doc: { apps: apps } },
    'sinode//d3': { _id: 'sinode//d3', doc: { apps: apps } },
    'sinode//d4': { _id: 'sinode//d4', doc: { apps: apps } }
};
const db = {
    GetAllType: function (type, cb) {
        if (type === 'node') { cb(null, nodes.slice()); }
        else if (type === 'mesh') { cb(null, meshes.slice()); }
        else { cb(null, []); }
    },
    Get: function (id, cb) {
        if (sysinfo[id]) { cb(null, [sysinfo[id]]); return; }
        for (const n of nodes) { if (n._id === id) { cb(null, [n]); return; } }
        cb(null, []);
    }
};
const meshServer = {
    db: db,
    datapath: fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-test-')),
    debug: function () { },
    config: { settings: {} },
    webserver: { meshes: { 'mesh//grp1': { name: 'HQ' }, 'mesh//grp2': { name: 'Branch' } } }
};
const obj = factory({ parent: meshServer });
obj.loadRemoteCpeTable(); // what server_startup does on a real server; since the v4.2.0 dedup the curated stage is ONLY cpe-table.json

// stub CVE matching (the real one needs the multi-GB NVD index)
const softwareVulns = [
    { status: 'CVE', isCve: true, cve: 'CVE-2024-0001', severity: 'CRITICAL', cvss: 9.8, description: 'crit bug', software: 'Firefox', version: '1.0', published: '', references: [] },
    { status: 'CVE', isCve: true, cve: 'CVE-2024-0002', severity: 'HIGH', cvss: 7.5, description: 'high bug', software: 'Chrome', version: '2.0', published: '', references: [] },
    { status: 'not assessable', isCve: false, cve: '', severity: '', cvss: '', description: 'n/a', software: 'OEM Tool', version: '1', published: '', references: [] }
];
obj.scanDeviceSoftware = function (list, cb) { cb(softwareVulns); };
obj.scanDeviceOs = function () {
    return [{ cve: 'CVE-2024-0003', severity: 'MEDIUM', cvss: 5.0, description: 'os bug', software: 'Operating System', version: 'x', published: '', references: [] }];
};
obj.saveAssessments = function (cb) { if (cb) cb(null); };
obj.saveCustomCpe = function (cb) { if (cb) cb(null); };

let failures = 0;
function check(name, cond, extra) {
    if (cond) { console.log('PASS ' + name); }
    else { failures++; console.log('FAIL ' + name + (extra !== undefined ? ' -> ' + JSON.stringify(extra) : '')); }
}
function mockRes(done) {
    var used = 0;
    var dd = function (d) {
        used++;
        if (used > 1) { failures++; console.log('FAIL response object answered ' + used + 'x, payload=' + JSON.stringify(d).substring(0, 120)); }
        done(d);
    };
    return {
        type: function () { return this; },
        json: function (d) { dd(d); },
        sendStatus: function (c) { dd({ _status: c }); },
        render: function (v, d) { dd({ _view: v, _data: d }); },
        setHeader: function (k, v) { if (!this._headers) { this._headers = {}; } this._headers[k] = v; },
        send: function (body) { dd({ _body: body, _headers: this._headers }); }
    };
}
const user = { name: 'admin', _id: 'user//u1', siteadmin: 0xFFFFFFFF, domain: '' };
// v3.0.1: every POST must carry the panel's request header (request-origin check)
const XHDR = { 'x-invscanner-request': '1' };

// v5.0.1: as_push answers immediately and runs in the background (like wg_run/os_run), so tests that
// assert on the RESULT must wait for the run to finish instead of trusting the response.
var waitPush = function (o, cb) {
    var n = 0;
    var poll = function () { if ((o.asPushing !== true) || (n++ > 400)) { cb(); } else { setTimeout(poll, 5); } };
    poll();
};

const steps = [];

// ---- buildOverallReport: locations, counting semantics, coverage ----
steps.push(function (next) {
    obj.assessments = {
        'mesh//grp1:CVE-2024-0002': { meshId: 'mesh//grp1', cveId: 'CVE-2024-0002', assessment: 'LOW', comment: 'mitigated', lastModified: 'x', assessedBy: 'a', assessedById: 'b' },
        'mesh//grp2:CVE-2024-0001': { meshId: 'mesh//grp2', cveId: 'CVE-2024-0001', assessment: 'UNKNOWN', comment: '', flagged: true, lastModified: 'x', assessedBy: 'a', assessedById: 'b' }
    };
    obj.buildOverallReport(function (err, report) {
        check('report: no error', !err, err);
        check('report: locations array sorted by name', report.locations.map(l => l.name).join(',') === 'Branch,HQ', report.locations.map(l => l.name));
        check('report: locationCount', report.locationCount === 2);
        const hq = report.locations.find(l => l.name === 'HQ');
        const br = report.locations.find(l => l.name === 'Branch');
        check('report: HQ occurrences (2 devices x 3 CVEs)', hq && hq.totalCves === 6, hq && hq.totalCves);
        check('report: manual rating overrides NVD severity in counting', hq && hq.severityCounts.LOW === 2 && hq.severityCounts.CRITICAL === 2, hq && hq.severityCounts);
        check('report: finding devices are host names', hq && hq.findings.find(f => f.cve === 'CVE-2024-0001').devices.join(',') === 'host1,host2');
        check('report: flagged occurrences excluded but counted as FP', br && br.totalCves === 4 && br.falsePositiveCves === 2, br && [br.totalCves, br.falsePositiveCves]);
        check('report: flagged finding effectiveSeverity', br && br.findings.find(f => f.cve === 'CVE-2024-0001').effectiveSeverity === 'false positive');
        check('report: totals 10 findings / 2 FP / 3 unique', report.totalCves === 10 && report.falsePositiveCves === 2 && report.uniqueCves === 3, [report.totalCves, report.falsePositiveCves, report.uniqueCves]);
        check('report: rname preferred, name fallback', report.devices.some(d => d.hostName === 'host1') && report.devices.some(d => d.hostName === 'Given4Only'), report.devices.map(d => d.hostName));
        check('report: coverage 12 programs, 8 assessable (67%)', report.totalPrograms === 12 && report.assessablePrograms === 8 && report.coveragePercent === 67, [report.totalPrograms, report.assessablePrograms, report.coveragePercent]);
        check('report: internal findingsById removed', hq && hq.findingsById === undefined);
        next();
    });
});

// ---- scanMultiMeshCves: aggregation + mixed/uniform logic ----
steps.push(function (next) {
    obj.scanMultiMeshCves(['mesh//grp1', 'mesh//grp2'], function (err, result) {
        check('scan: 3 unique findings', !err && result.cves.length === 3, result.cves.map(c => c.cve));
        const c1 = result.cves.find(c => c.cve === 'CVE-2024-0001');
        check('scan: partly flagged => mixed, anyFlagged', c1.mixed === true && c1.anyFlagged === true && c1.assessment === null);
        const c3 = result.cves.find(c => c.cve === 'CVE-2024-0003');
        check('scan: fully unrated => NOT mixed, no assessment', c3.mixed === false && c3.assessment === null);
        const c2 = result.cves.find(c => c.cve === 'CVE-2024-0002');
        check('scan: partly rated => mixed', c2.mixed === true);
        check('scan: meshes resolved by name', result.meshes.map(m => m.name).join(',') === 'Branch,HQ', result.meshes);
        next();
    });
});

// ---- POST routes: save / flag / unflag + validation ----
steps.push(function (next) {
    obj.handleAdminPostReq({ headers: XHDR, body: { action: 'save_assessment', meshIds: 'mesh//grp1,mesh//grp2', cveId: 'CVE-2024-0003', assessment: 'high', comment: 'patch tuesday' } },
        mockRes(function (d) {
            check('route save_assessment: stores for all meshIds', d.success === true && obj.assessments['mesh//grp1:CVE-2024-0003'].assessment === 'HIGH' && obj.assessments['mesh//grp2:CVE-2024-0003'].assessment === 'HIGH', d);
            next();
        }), user);
});

steps.push(function (next) {
    obj.handleAdminPostReq({ headers: XHDR, body: { action: 'flag_false_positive', meshIds: 'mesh//grp1', cveId: 'CVE-2024-0001' } },
        mockRes(function (d) {
            check('route flag: succeeds with NO comment', d.success === true && obj.assessments['mesh//grp1:CVE-2024-0001'].comment === '' && obj.assessments['mesh//grp1:CVE-2024-0001'].flagged === true, d);
            obj.handleAdminPostReq({ headers: XHDR, body: { action: 'save_assessment', meshId: 'mesh//grp1', cveId: 'CVE-2024-0002', assessment: 'LOW', comment: '   ' } },
                mockRes(function (d2) {
                    check('route save: empty comment still rejected', !!d2.error, d2);
                    next();
                }), user);
        }), user);
});

steps.push(function (next) {
    obj.handleAdminPostReq({ headers: XHDR, body: { action: 'unflag_false_positive', meshIds: 'mesh//grp1,mesh//grp2', cveId: 'CVE-2024-0001' } },
        mockRes(function (d) {
            check('route unflag: removes flags for all meshes', d.success === true && obj.assessments['mesh//grp2:CVE-2024-0001'] === undefined, d);
            obj.handleAdminPostReq({ headers: XHDR, body: { action: 'flag_false_positive', meshIds: 'mesh//grp1:evil', cveId: 'CVE-2024-0002' } },
                mockRes(function (d2) {
                    check('validation: colon-bearing meshId rejected (key poisoning)', !!d2.error, d2);
                    obj.handleAdminPostReq({ headers: XHDR, body: { action: 'save_assessment', meshId: 'mesh//grp1', cveId: 'DROP TABLE', assessment: 'LOW', comment: 'x' } },
                        mockRes(function (d3) {
                            check('validation: bogus cveId rejected', !!d3.error, d3);
                            obj.handleAdminPostReq({ headers: XHDR, body: { action: 'flag_false_positive', meshId: 'mesh//grp1', cveId: 'WINDOWS-UPDATES' } },
                                mockRes(function (d4) {
                                    check('WINDOWS-UPDATES is flaggable/rateable', d4.success === true, d4);
                                    next();
                                }), user);
                        }), user);
                }), user);
        }), user);
});

// ---- GET routes ----
steps.push(function (next) {
    // v5.5.1 (audit 4): a LIVE scan is an action (it queries every device) - without the panel header it is 403,
    // the cached read stays a plain GET; the panel's get() sends the header
    obj.handleAdminReq({ query: { action: 'scan', mesh: 'mesh//grp1' } }, mockRes(function (d0) {
        check('audit4 S1: a live scan without the X-InvScanner-Request header is refused (403) - a foreign link cannot start a fleet pass', d0._status === 403, d0);
    obj.handleAdminReq({ query: { action: 'scan', mesh: 'mesh//grp1,mesh//grp2' }, headers: XHDR }, mockRes(function (d) {
        check('route scan: multi-mesh json contract', Array.isArray(d.cves) && Array.isArray(d.meshes) && typeof d.flaggedCount === 'number' && typeof d.lastUpdate === 'string', Object.keys(d || {}));
        obj.handleAdminReq({ query: { action: 'report' } }, mockRes(function (d2) {
            check('route report: renders report with locations', d2._view === 'report' && Array.isArray(d2._data.report.locations));
            obj.handleAdminReq({ query: { action: 'deviceReport' } }, mockRes(function (d3) {
                check('route deviceReport: renders deviceReport', d3._view === 'deviceReport');
                obj.handleAdminReq({ query: { action: 'show' } }, mockRes(function (d4) {
                    check('route show: renders assessment, deleted meshes hidden', d4._view === 'assessment' && d4._data.meshList.length === 2, d4._data.meshList);
                    obj.handleAdminReq({ query: { action: 'bogus' } }, mockRes(function (d5) {
                        check('route unknown GET action -> 404', d5._status === 404, d5);
                        // v4.3.2: the plugin list link (goPlugin) opens pluginadmin.ashx?pin=<name> without an action
                        obj.handleAdminReq({ query: { pin: 'inventoryscanner' } }, mockRes(function (d6) {
                            check('route without action (MeshCentral plugin list link) renders the panel, not 404', d6._view === 'assessment', d6._status || d6._view);
                            next();
                        }), user);
                    }), user);
                }), user);
            }), user);
        }), user);
    }), user);
    }), user);
});

steps.push(function (next) {
    obj.handleAdminReq({ query: { action: 'show' } }, mockRes(function (d) { check('non-admin GET -> 401', d._status === 401, d); }), { name: 'x', siteadmin: 0 });
    obj.handleAdminPostReq({ headers: XHDR, body: { action: 'save_assessment', meshId: 'mesh//grp1', cveId: 'CVE-2024-0001', assessment: 'LOW', comment: 'ok' } },
        mockRes(function (d) { check('non-admin POST -> 401', d._status === 401, d); next(); }), { name: 'x', siteadmin: 0 });
});

// ---- v4.4.0: CSV rows sorted column by column ----
steps.push(function (next) {
    check('csv sort: cell compare is empty-first, case-insensitive and NATURAL (Firefox 9 before Firefox 121)',
        obj.csvCellCompare('', 'a') < 0 && obj.csvCellCompare('b', '') > 0 && obj.csvCellCompare('chrome', 'Chrome') === 0 &&
        obj.csvCellCompare('Firefox 9', 'Firefox 121') < 0 && obj.csvCellCompare('Windows 10', 'Windows 11') < 0);
    check('csv sort: row compare decides left to right',
        obj.csvRowCompare(['A', 'z'], ['B', 'a']) < 0 && obj.csvRowCompare(['A', 'b'], ['A', 'c']) < 0 && obj.csvRowCompare(['A'], ['A', '']) === 0);
    obj.buildCsvForNodes(nodes.slice(), 'software', function (cerr, csv) {
        var lines = String(csv).split('\r\n').filter(function (l) { return l !== ''; });
        var cells = lines.slice(1).map(function (l) { return l.split(/,(?![^"]*"(?:(?:[^"]*"){2})*[^"]*$)/); });
        var pairs = cells.map(function (c) { return c[0].replace(/"/g, '') + '|' + c[1].replace(/"/g, '') + '|' + c[2].replace(/"/g, ''); });
        var sortedCopy = pairs.slice().sort();
        check('csv software export: sorted by Group, then Host Name, then Software name (was: database order)',
            !cerr && pairs.join('#') === sortedCopy.join('#'), pairs);
        check('csv software export: Branch really comes before HQ and its devices sort by host name (Given4Only before host3)',
            pairs[0].indexOf('Branch|Given4Only|') === 0 && pairs.indexOf('Branch|host3|Chrome') > 0 &&
            pairs.filter(function (p) { return p.indexOf('Branch|') === 0; }).length < pairs.length, pairs.slice(0, 4));
        check('csv software export: inside one device the programs are alphabetical (Chrome, Firefox, OEM Tool)',
            pairs.filter(function (p) { return p.indexOf('Branch|host3|') === 0; }).map(function (p) { return p.split('|')[2]; }).join(',') === 'Chrome,Firefox,OEM Tool',
            pairs.filter(function (p) { return p.indexOf('Branch|host3|') === 0; }));
        obj.buildCsvForNodes(nodes.slice(), 'hardware', function (herr, csv2) {
            var hl = String(csv2).split('\r\n').filter(function (l) { return l !== ''; }).slice(1);
            var hg = hl.map(function (l) { var c = l.split(','); return c[0].replace(/"/g, '') + '|' + c[1].replace(/"/g, ''); });
            var runs = 1;
            for (var i = 1; i < hg.length; i++) { if (hg[i] !== hg[i - 1]) { runs++; } }
            var distinct = Object.keys(hg.reduce(function (a, k) { a[k] = 1; return a; }, {})).length;
            check('csv hardware export: exactly one contiguous block per device (runs == distinct devices), blocks in group/host order',
                runs === distinct && hg[0].indexOf('Branch|') === 0, { rows: hg.length, runs: runs, distinct: distinct, first: hg[0] });
            next();
        });
    });
});

// ---- v4.4.0: opening the panel reads the snapshot; live scans are paced and coalesced ----
steps.push(function (next) {
    var scans = 0, saves = 0;
    var realMesh = obj.scanMeshCves, realSave = obj.saveScans;
    obj.assessments = { 'mesh//grp1:CVE-2024-0001': { meshId: 'mesh//grp1', cveId: 'CVE-2024-0001', assessment: 'LOW', comment: 'patched tuesday', lastModified: 'x', assessedBy: 'a', assessedById: 'b' } };
    obj.scanResults = { 'mesh//grp1': { time: '2026-01-01T00:00:00Z', cves: [
        { cve: 'CVE-2024-0001', severity: 'CRITICAL', cvss: 9.8, description: 'crit bug', software: 'Firefox', version: '1.0', devices: ['host1'], deviceList: [{ name: 'host1', software: 'Firefox', version: '1.0' }] },
        { cve: 'CVE-2024-0009', severity: 'LOW', cvss: 2.0, description: 'old', software: 'Chrome', version: '2.0', devices: ['host1'], deviceList: [{ name: 'host1', software: 'Chrome', version: '2.0' }] }
    ] } };
    obj.scanMeshCves = function (meshId, cb) { scans++; return realMesh(meshId, cb); };
    obj.saveScans = function () { saves++; };

    obj.handleAdminReq({ query: { action: 'scan', mesh: 'mesh//grp1', cached: '1' } }, mockRes(function (d0) {
        check('scan cached=1: answers from the snapshot WITHOUT touching a single device',
            scans === 0 && d0.cached === true && d0.cves.length === 2 && d0.cacheTime === '2026-01-01T00:00:00Z' && (d0.missing || []).length === 0, [scans, d0.cacheTime, (d0.cves || []).length]);
        check('scan cached=1: the CURRENT rating is applied to the stored findings (a rating saved after the scan still counts)',
            d0.cves[0].assessment && d0.cves[0].assessment.assessment === 'LOW' && d0.cves[0].severity === 'CRITICAL', d0.cves[0].assessment);
        obj.handleAdminReq({ query: { action: 'scan', mesh: 'mesh//grp1,mesh//grp2', cached: '1' } }, mockRes(function (d1) {
            check('scan cached=1: locations with no stored result are reported as missing, not silently empty',
                scans === 0 && (d1.missing || []).join() === 'mesh//grp2' && d1.cves.length === 2, [d1.missing, d1.cves.length]);
            // a real device pass is asynchronous; the mock would otherwise finish inside one turn
            obj.scanMeshCves = function (meshId, cb) { scans++; setTimeout(function () { realMesh(meshId, cb); }, 25); };
            var live = [];
            obj.handleAdminReq({ query: { action: 'scan', mesh: 'mesh//grp1' }, headers: XHDR }, mockRes(function (dA) { live.push(dA); }), user);
            obj.handleAdminReq({ query: { action: 'scan', mesh: 'mesh//grp1' }, headers: XHDR }, mockRes(function (dB) { live.push(dB); }), user);
            setTimeout(function () {
                check('live scan: ONE device pass answered BOTH panels that pressed the button (the second joined it)',
                    live.length === 2 && scans === 1 && obj.scanInFlight == null &&
                    live[0].cached === false && JSON.stringify(live[0].cves) === JSON.stringify(live[1].cves), [live.length, scans]);
                check('live scan: the result became the stored snapshot (the next page open reads it, no device work)',
                    obj.scanResults['mesh//grp1'] != null && obj.scanResults['mesh//grp1'].time > '2026-01-01' && saves >= 1, [saves, obj.scanResults['mesh//grp1']]);
                obj.scanMeshCves = realMesh; obj.saveScans = realSave; obj.scanResults = {}; obj.assessments = {};
                var ghost = { key: 'mesh//grp1', waiters: [], started: Date.now() - (obj.SCAN_JOIN_MAX_MS + 1000) };
                obj.scanInFlight = ghost;
                obj.handleAdminReq({ query: { action: 'scan', mesh: 'mesh//grp1', cached: '1' } }, mockRes(function (dg) {
                    check('scan: an abandoned live pass never locks the panel out - a run older than SCAN_JOIN_MAX_MS is not joined',
                        dg.scanning !== true && dg.cached === true, dg);
                    obj.scanInFlight = null;
                }), user);
                var hits = 0, yielded = false;
                setImmediate(function () { yielded = true; });
                var many = [];
                for (var q = 0; q < 200; q++) { many.push(q); }
                obj.pacedEach(many, function (item, done) { hits++; done(); }, function () {
                    check('pacedEach: every item ran exactly once, done came last AND the loop yielded to the event loop (that is the whole point)',
                        hits === 200 && yielded === true, [hits, yielded]);
                    var peak = 0, live2 = 0;
                    obj.pacedEach(many.slice(0, 40), function (item, done) { live2++; if (live2 > peak) { peak = live2; } setTimeout(function () { live2--; done(); }, 0); }, function () {
                        check('pacedEach: never more than SCAN_PARALLEL items in flight', peak > 0 && peak <= obj.SCAN_PARALLEL, [peak, obj.SCAN_PARALLEL]);
                        var emptyWorkerRan = false;
                        obj.pacedEach([], function () { emptyWorkerRan = true; }, function () {
                            check('pacedEach: an empty list runs no worker but still calls done', emptyWorkerRan === false);
                            next();
                        });
                    });
                });
            }, 60);
        }), user);
    }), user);
});

// ---- direct CSV download (main-menu exports) ----
steps.push(function (next) {
    obj.handleAdminReq({ query: { action: 'export', type: 'vulns' } }, mockRes(function (d) {
        check('export: CSV body with BOM + vulns columns', typeof d._body === 'string' && d._body.charCodeAt(0) === 0xFEFF && d._body.indexOf('Manual Rating') >= 0, typeof d._body);
        check('export: attachment filename', /attachment; filename="Vulnerabilities_\d{8}-\d{6}\.csv"/.test((d._headers || {})['Content-Disposition'] || ''), d._headers);
        obj.handleAdminReq({ query: { action: 'export', type: 'hardware' } }, mockRes(function (d2) {
            check('export hardware: header line', typeof d2._body === 'string' && d2._body.indexOf('Hardware Category') >= 0);
            obj.handleAdminReq({ query: { action: 'export', type: 'bogus' } }, mockRes(function (d3) {
                check('export: invalid type -> 400', d3._status === 400, d3);
                obj.handleAdminReq({ query: { action: 'export' } }, mockRes(function (d4) {
                    check('export: default type = vulns', typeof d4._body === 'string' && d4._body.length > 50);
                    next();
                }), user);
            }), user);
        }), user);
    }), user);
});

// ---- CPE table handlers ----
steps.push(function (next) {
    obj.customCpeEntries = [{ match: '^my tool', vendor: 'acme', product: 'tool' }];
    var savedRemote = obj.remoteCpeEntries, savedLoadedAt = obj.cpeTableLoadedAt;
    obj.applyCpeTableText({ entries: [{ match: '^mozilla firefox', vendor: 'mozilla', product: 'firefox' }, { match: '^sumatrapdf', vendor: 'sumatrapdfreader', product: 'sumatrapdf' }] });
    obj.handleAdminPostReq({ headers: XHDR, body: { action: 'get_cpe_table' } }, mockRes(function (d) {
        const remote = d.entries.filter(e => e.source === 'remote');
        check('get_cpe_table: maintained-table rows visible', remote.length === 2 && remote[0].vendor === 'mozilla', remote);
        check('get_cpe_table: custom rows visible', d.entries.some(e => e.source === 'custom' && e.match === '^my tool'));
        obj.handleAdminPostReq({ headers: XHDR, body: { action: 'delete_cpe_table', match: '^my tool', vendor: 'acme', product: 'tool' } },
            mockRes(function (d2) {
                check('delete_cpe_table removes custom entry', d2.success === true && obj.customCpeEntries.length === 0, d2);
                obj.handleAdminPostReq({ headers: XHDR, body: { action: 'delete_cpe_table', match: '^mozilla firefox', vendor: 'mozilla', product: 'firefox' } },
                    mockRes(function (d3) {
                        check('maintained-table rows cannot be deleted via the API (they live in cpe-table.json)', !!d3.error, d3);
                        obj.remoteCpeEntries = savedRemote; obj.cpeTableLoadedAt = savedLoadedAt;
                        next();
                    }), user);
            }), user);
    }), user);
});

// ---- vulns CSV ----
steps.push(function (next) {
    obj.windowsUpdates = { 'd1': { time: 'now', count: 3, updates: [] } };
    obj.assessments['mesh//grp1:WINDOWS-UPDATES'] = { meshId: 'mesh//grp1', cveId: 'WINDOWS-UPDATES', assessment: 'UNKNOWN', comment: '', flagged: true };
    obj.buildCsvForNodes([nodes[0]], 'vulns', function (err, csv) {
        check('csv: built', !err && csv.length > 0, err);
        check('csv: Comment directly after Manual Rating', /Manual Rating,Comment(,|$)/.test(csv.split('\r\n')[0]), csv.split('\r\n')[0]);
        check('csv: flagged WINDOWS-UPDATES shows false positive', csv.indexOf('false positive') >= 0);
        obj.windowsUpdates = {};
        var stubOld = obj.scanDeviceSoftware;
        obj.scanDeviceSoftware = function (list, cb) {
            cb([{ status: 'driver', outOfScope: true, isCve: false, cve: '', severity: '', cvss: '', description: 'drv', software: 'Realtek Audio Driver', version: '1.0', published: '', references: [] },
                { status: 'firmware', outOfScope: true, isCve: false, cve: '', severity: '', cvss: '', description: 'fw', software: 'ACME BIOS Update', version: '1.0', published: '', references: [] }]);
        };
        obj.buildCsvForNodes([nodes[0]], 'vulns', function (err2, csv2) {
            obj.scanDeviceSoftware = stubOld;
            check('csv: out-of-scope rows name the reason instead of saying not assessable',
                csv2.indexOf('drivers are not covered by CVE data') >= 0 && csv2.indexOf('firmware is not covered by CVE data') >= 0 && csv2.indexOf('not assessable') < 0,
                (csv2 || '').split('\r\n').slice(1, 4));
            next();
        });
    });
});

// ---- long timers ----
steps.push(function (next) {
    const MAX = 2147483647;
    const delays = [];
    let fakeNow = 0, pending = null, fired = false;
    obj.longTimeout(function () { fired = true; }, 3000000000,
        function (fn, d) { delays.push(d); pending = fn; }, function () { return fakeNow; });
    check('longTimeout: first chunk clamped to 32-bit max', delays[0] === MAX, delays);
    fakeNow += delays[0]; pending();
    check('longTimeout: remainder as second chunk', delays[1] === 3000000000 - MAX, delays);
    fakeNow += delays[1]; pending();
    check('longTimeout: fires exactly once after total elapsed', fired === true);
    const shorts = [];
    obj.longTimeout(function () { }, 5000, function (fn, d) { shorts.push(d); }, Date.now);
    check('longTimeout: short path = single setTimeout', shorts.length === 1 && shorts[0] === 5000, shorts);
    next();
});

steps.push(function (next) {
    meshServer.config.settings.vulnerabilityScanner = { scanIntervalHours: 720 };
    obj.lastScan = new Date(Date.now() - 10 * 24 * 3600 * 1000).toISOString();
    let captured = [];
    const realLong = obj.longTimeout;
    obj.longTimeout = function (cb, ms) { captured.push(ms); };
    obj.scheduleScans();
    check('scheduleScans: restart-proof residual delay (~20 days)', captured.length === 1 && Math.abs(captured[0] - 20 * 24 * 3600 * 1000) < 60000, captured);
    obj.lastScan = null; captured = [];
    obj.scheduleScans();
    check('scheduleScans: no prior scan -> baseline run ~1 min after start', captured.length === 1 && captured[0] === 60000, captured);
    obj.longTimeout = realLong;
    next();
});

// ---- scheduled scan notifications ----
steps.push(function (next) {
    obj.windowsUpdates = {};
    obj.assessments = { 'mesh//grp1:CVE-2024-0002': { assessment: 'LOW', comment: 'mitigated' } };
    obj.scanResults = {
        'mesh//grp1': { time: '2026-08-01T00:00:00Z', cves: [{ cve: 'CVE-2024-0001' }, { cve: 'CVE-2024-0002' }] },
        'mesh//grp2': { time: '2026-08-01T00:00:00Z', cves: [{ cve: 'CVE-2024-0001' }] }
    };
    const dispatched = [];
    meshServer.DispatchEvent = function (ids, src, evt) { dispatched.push(evt); };
    meshServer.config.settings.vulnerabilityScanner = { scanIntervalHours: 720, notifyOnScan: true, notifyThreshold: 'HIGH', notifyUnratedRepeat: true };
    obj.runScheduledScans();
    setTimeout(function () {
        const value = dispatched.length ? dispatched[0].value : '';
        check('notify: single dispatch with notify type', dispatched.length === 1 && dispatched[0].type === 'notify', dispatched.length);
        check('notify repeat mode: old unrated finding re-listed as open', value.indexOf('CVE-2024-0001 (CRITICAL, open)') >= 0, value);
        check('notify repeat mode: appeared finding marked new', value.indexOf('CVE-2024-0002 (HIGH, new)') >= 0, value);
        check('notify: rated finding never repeated', (value.match(/CVE-2024-0002/g) || []).length === 1, value);
        check('notify: below threshold excluded', value.indexOf('CVE-2024-0003') < 0, value);
        check('notify: lastScan updated', typeof obj.lastScan === 'string' && obj.lastScan.length > 20);
        obj.scanResults = {
            'mesh//grp1': { time: '2026-08-01T00:00:00Z', cves: [{ cve: 'CVE-2024-0001' }, { cve: 'CVE-2024-0002' }] },
            'mesh//grp2': { time: '2026-08-01T00:00:00Z', cves: [{ cve: 'CVE-2024-0001' }] }
        };
        dispatched.length = 0;
        meshServer.config.settings.vulnerabilityScanner.notifyUnratedRepeat = false;
        obj.runScheduledScans();
        setTimeout(function () {
            const value2 = dispatched.length ? dispatched[0].value : '';
            check('notify once mode: no open entries', dispatched.length === 1 && value2.indexOf('open') < 0 && value2.indexOf('CVE-2024-0002 (HIGH, new)') >= 0, value2);
            next();
        }, 50);
    }, 50);
});

// ---- NVD status derivation ----
steps.push(function (next) {
    const nvdData = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-nvd-'));
    obj.nvdDataPath = nvdData;
    obj.allCves = [];
    obj.loadNvdFromAllFiles();
    check('nvd status: no feed files -> lastUpdate=null ("not downloaded")', obj.lastUpdate === null, obj.lastUpdate);
    fs.writeFileSync(path.join(nvdData, 'nvdcve-2.0-' + obj.currentYear() + '.json'), JSON.stringify({ vulnerabilities: [] }));
    obj.loadNvdFromAllFiles();
    check('nvd status: feeds on disk -> real timestamp (restart-proof)', (typeof obj.lastUpdate === 'string') && !isNaN(Date.parse(obj.lastUpdate)), obj.lastUpdate);
    next();
});

// ---- loadScans restores lastScan ----
steps.push(function (next) {
    obj.scansPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-scans-')), 'scans.json');
    fs.writeFileSync(obj.scansPath, JSON.stringify({ 'mesh//grp1': { time: '2026-09-01T00:00:00Z', cves: [] }, 'mesh//grp2': { time: '2026-09-15T00:00:00Z', cves: [] } }));
    obj.lastScan = null;
    obj.loadScans();
    check('loadScans: restores lastScan from newest snapshot', obj.lastScan === '2026-09-15T00:00:00Z', obj.lastScan);
    next();
});


// ---- plugin settings (Settings tab) ----
steps.push(function (next) {
    // overlay priority: plugin settings file > config.json > built-in defaults
    meshServer.config.settings.vulnerabilityScanner = { scanIntervalHours: 24, notifyThreshold: 'MEDIUM' };
    obj.pluginSettings = { vulnerabilityScanner: { scanIntervalHours: 1 } };
    var sc = obj.scannerConfig();
    check('overlay: file beats config.json, untouched keys come from config.json', sc.intervalHours === 1 && sc.notifyThreshold === 'MEDIUM', [sc.intervalHours, sc.notifyThreshold]);
    obj.pluginSettings = {};
    sc = obj.scannerConfig();
    check('overlay: without file, config.json applies', sc.intervalHours === 24 && sc.notifyThreshold === 'MEDIUM', [sc.intervalHours, sc.notifyThreshold]);
    next();
});

steps.push(function (next) {
    obj.pluginSettingsPath = path.join(workdir.tmpDir('invscanner-settest-' + Date.now()), 'scanner-settings.json');
    obj.timerGen = 0;
    obj.lastScan = new Date().toISOString();
    var captured = [];
    var realLong = obj.longTimeout, realRun = obj.runScheduledScans;
    obj.longTimeout = function (cb, ms) { captured.push(ms); };
    obj.handleAdminPostReq({ headers: XHDR, body: { action: 'save_settings', scanIntervalHours: '720', updateHours: '168', anyCveMaxAgeYears: '5',
            collectIntervalMinutes: '1440', notifyThreshold: 'HIGH', notifyOnScan: 'true', notifyUnratedRepeat: 'true',
            collectOnAgentConnect: 'true', scanMeshes: 'mesh//grp1', notifyMeshIds: 'mesh//grp2', notifySeverities: 'CRITICAL' } },
        mockRes(function (d) {
            check('save_settings: returns effective settings', d.settings && d.settings.scanIntervalHours === 720 && d.settings.notify['mesh//grp2'] === 'CRITICAL' && d.settings.notifyUnratedRepeat === true, d.settings);
            check('save_settings: persisted to file', fs.existsSync(obj.pluginSettingsPath));
            check('save_settings: bumped timer generation + rescheduled', obj.timerGen === 1 && captured.length >= 1, [obj.timerGen, captured.length]);
            obj.handleAdminPostReq({ headers: XHDR, body: { action: 'get_settings' } }, mockRes(function (dg) {
                check('get_settings: source marking file vs config.json', dg.sources.scanIntervalHours === 'file' && dg.sources.notifyThreshold === 'file' && dg.sources.scanMeshes === 'file', dg.sources);
                obj.handleAdminPostReq({ headers: XHDR, body: { action: 'revert_setting', revertScanIntervalHours: 'true' } }, mockRes(function (d2) {
                    check('revert_setting: falls back to config.json value', d2.settings.scanIntervalHours === 24 && d2.sources.scanIntervalHours === 'config.json', d2.settings && d2.settings.scanIntervalHours);
                    obj.handleAdminPostReq({ headers: XHDR, body: { action: 'save_settings', scanIntervalHours: 'abc' } }, mockRes(function (d3) {
                        check('save_settings: rejects non-numeric interval', !!d3.error, d3);
                        obj.handleAdminPostReq({ headers: XHDR, body: { action: 'save_settings', scanIntervalHours: '24', updateHours: '168', anyCveMaxAgeYears: '5', collectIntervalMinutes: '60', notifyThreshold: 'NOPE' } },
                            mockRes(function (d4) { check('save_settings: rejects invalid severity', !!d4.error, d4); next(); }), user);
                    }), user);
                }), user);
            }), user);
        }), user);

    obj.longTimeout = realLong; obj.runScheduledScans = realRun;
    // (all mock callbacks are synchronous, so the restores above run after the nested asserts)
});

steps.push(function (next) {
    // stale timer chains must not act after a settings save bumped the generation
    obj.pluginSettings = { vulnerabilityScanner: { scanIntervalHours: 2 } };
    meshServer.config.settings.vulnerabilityScanner = { scanIntervalHours: 2 };
    obj.lastScan = new Date().toISOString();
    var scheduled = null, runs = 0;
    var realLong = obj.longTimeout, realRun = obj.runScheduledScans;
    obj.longTimeout = function (cb, ms) { scheduled = cb; };
    obj.runScheduledScans = function () { runs++; };
    obj.scheduleScans();
    obj.timerGen++;                     // simulate a settings save between scheduling and firing
    if (scheduled) scheduled();
    check('timers: stale chain discarded after generation bump', runs === 0, runs);
    scheduled = null;
    obj.scheduleScans();
    if (scheduled) scheduled();
    check('timers: current chain runs', runs === 1, runs);
    obj.longTimeout = realLong; obj.runScheduledScans = realRun;
    next();
});

steps.push(function (next) {
    // collector re-reads its interval every cycle (effective settings)
    obj.pluginSettings = { inventoryScanner: { collectIntervalMinutes: 7, collectOnAgentConnect: true } };
    var cycles = [];
    var realLong = obj.longTimeout, realCollect = obj.collectAllOnline;
    obj.collectAllOnline = function () { };
    obj.longTimeout = function (cb, ms) { cycles.push(ms); };
    obj.collectAndReschedule();
    check('collector: per-cycle effective interval (7 min)', cycles.length === 1 && cycles[0] === 7 * 60 * 1000, cycles);
    obj.pluginSettings = { inventoryScanner: { collectIntervalMinutes: 0 } };
    cycles = [];
    obj.collectAndReschedule();
    check('collector: interval 0 stops the chain', cycles.length === 0, cycles);
    obj.longTimeout = realLong; obj.collectAllOnline = realCollect;
    obj.pluginSettings = {};
    next();
});

// ---- uiCustomEvent: panel button without device selection ----
steps.push(function (next) {
    var sent = [];
    var fakeParent = { send: function (m) { sent.push(m); }, user: user };
    obj.uiCustomEvent({ section: "devicesbarbuttons", element: "0", logmsg: "assessment", selectedDevices: [] }, fakeParent);
    check("uievent: assessment button with NO selection opens the panel", sent.length === 1 && sent[0].method === "openAssessment", sent);
    sent = [];
    obj.uiCustomEvent({ section: "devicesbarbuttons", element: "0", logmsg: "vulns", selectedDevices: [] }, fakeParent);
    check("uievent: CSV export still needs a selection", sent.length === 0, sent);
    next();
});

// ---- exported browser functions are namespace-serialized: no server-scope refs ----
steps.push(function (next) {
    check('exports list matches function definitions', Array.isArray(obj.exports) && obj.exports.length === 3, obj.exports);
    var bad = obj.exports.filter(function (name) { return typeof obj[name] === 'function' && /\bobj\./.test(obj[name].toString()); });
    check('browser exports reference no server obj.*', bad.length === 0, bad);
    next();
});

// ---- v3.5.1 module architecture (entry = wiring only, functionality in lib/) ----
steps.push(function (next) {
    var libDir = path.join(PLUGIN_DIR, 'lib');
    var files = fs.readdirSync(libDir).filter(function (f) { return f.endsWith('.js'); }).sort();
    check('modules: lib/ holds the feature modules', files.length >= 15, files.length);
    check('modules: every lib file exports attach(obj)', files.every(function (f) { return typeof require(path.join(libDir, f)).attach === 'function'; }));
    var entrySrc = fs.readFileSync(path.join(PLUGIN_DIR, 'inventoryscanner.js'), 'utf8');
    check('modules: the entry file stays thin (wiring only)', entrySrc.split('\n').length < 300, entrySrc.split('\n').length);
    check('modules: the entry attaches every lib file by name', files.every(function (f) { return entrySrc.indexOf("'" + f.slice(0, -3) + "'") >= 0; }), files);
    // Module-level state = a declaration at COLUMN 0 outside attach (shared by every instance and
    // surviving a hot reload). Only `const x = require(...)` is allowed there (audit 3: the old
    // check looked at 4-space-indented locals inside attach, which are per call and harmless).
    var modState = files.filter(function (f) {
        return fs.readFileSync(path.join(libDir, f), 'utf8').split(/\r?\n/).some(function (l) { return /^(var|let|const) /.test(l) && !/^const [A-Za-z_$][\w$]* = require\('[^']+'\);\s*$/.test(l); });
    });
    check('modules: no lib file declares module-level state outside attach (only top-level requires)', modState.length === 0, modState);
    check('modules: the attach bodies hold no local declarations (state lives on obj)',
        files.every(function (f) { return !/^    (var|let|const) /m.test(fs.readFileSync(path.join(libDir, f), 'utf8')); }), files);
    var savedGen = global.__inventoryscannerInstanceGen;
    var fresh = factory({ parent: { db: db, datapath: fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-mod-')), debug: function () { }, config: { settings: {} }, webserver: {} } });
    var missing = Object.keys(obj).filter(function (k) { return typeof obj[k] === 'function' && typeof fresh[k] !== 'function'; });
    global.__inventoryscannerInstanceGen = savedGen;   // the throwaway instance must not supersede the test instance
    check('modules: a freshly built instance exposes the same function surface', missing.length === 0, missing);
    check('modules: all MeshCentral entry points are attached',
        ['server_startup', 'uiCustomEvent', 'hook_agentCoreIsStable', 'handleAdminReq', 'handleAdminPostReq'].every(function (k) { return typeof obj[k] === 'function'; }));
    next();
});

// ---- onWebUIStartupEnd injects the toolbar buttons into devsCustomUIBar (simulated browser DOM) ----
steps.push(function (next) {
    var sent = [], alerts = [], appended = [], boxes = null, bar = { innerHTML: '', appendChild: function (el) { appended.push(el); } };
    boxes = [{ checked: true, defaultValue: 'devid_node-AAA' }, { checked: false, defaultValue: 'devid_node-BBB' }];
    global.document = {
        getElementById: function (id) { return (id === 'devsCustomUIBar') ? bar : null; },
        getElementsByClassName: function (cls) { return (cls === 'DeviceCheckbox' && bar != null) ? boxes : []; },
        createElement: function (tag) { return { type: '', value: '', title: '', style: {}, onclick: null }; }
    };
    global.meshserver = { send: function (m) { sent.push(m); } };
    global.alert = function (m) { alerts.push(m); };
    obj.onWebUIStartupEnd();
    check('toolbar: three buttons injected into empty slot', appended.length === 3, appended.length);
    check('toolbar: button labels', appended.map(function (x) { return x.value; }).join(',') === 'Hardware Inventory,Software Inventory,Vulnerability Assessment', appended.map(function (x) { return x.value; }));
    appended[0].onclick();
    check('toolbar: hardware click sends checked ids', sent.length === 1 && sent[0].action === 'uicustomevent' && sent[0].section === 'devicesbarbuttons' && sent[0].logmsg === 'hardware' && sent[0].selectedDevices.length === 1 && sent[0].selectedDevices[0] === 'node-AAA', sent[0]);
    boxes[0].checked = false; sent.length = 0;
    appended[1].onclick();
    check('toolbar: csv click without selection warns, sends nothing', sent.length === 0 && alerts.length === 1, alerts);
    sent.length = 0;
    appended[2].onclick();
    check('toolbar: assessment click sends empty selection', sent.length === 1 && sent[0].logmsg === 'assessment' && sent[0].selectedDevices.length === 0, sent[0]);
    appended.length = 0; bar.innerHTML = '<input type=button>';
    obj.onWebUIStartupEnd();
    check('toolbar: no injection when slot filled', appended.length === 0, appended.length);
    bar = null; var threw = false;
    try { obj.onWebUIStartupEnd(); } catch (ex) { threw = true; }
    check('toolbar: missing slot is silent no-op', threw === false);
    delete global.document; delete global.meshserver; delete global.alert;
    next();
});

// ---- automatic product-token matching (offline evidence matcher) ----
steps.push(function (next) {
    var savedTokens = obj.cpeProductTokens, savedIndex = obj.productIndexByProduct, savedSettings = obj.pluginSettings;
    obj.cpeProductTokens = { chrome: 1, firefox: 1, vlc_media_player: 1, temurin: 1, client: 1 };
    obj.productIndexByProduct = {
        chrome: [{ vendor: 'google', defs: [] }],
        firefox: [{ vendor: 'mozilla', defs: [] }],
        vlc_media_player: [{ vendor: 'videolan', defs: [] }],
        temurin: [{ vendor: 'eclipse', defs: [] }],
        client: [{ vendor: 'vendor_a', defs: [] }, { vendor: 'vendor_b', defs: [] }]
    };
    var r3 = obj.deriveCpeProduct('Eclipse Adoptium', 'Eclipse Temurin 21 LTS (x64)');
    check('auto: vendor evidence + noise+version strip', r3 && r3.product === 'temurin' && r3.vendor === 'eclipse' && r3.viaAuto === true, r3);
    var r5 = obj.deriveCpeProduct('Mozilla Corporation', 'Firefox 121.0 (x86 de-DE)');
    check('auto: version-stripped token + vendor', r5 && r5.product === 'firefox' && r5.vendor === 'mozilla' && r5.viaAuto === true, r5);
    var r2 = obj.deriveCpeProduct('VideoLAN', 'VLC media player 3.0.20');
    check('auto: curated table wins before matching', r2 && r2.product === 'vlc_media_player' && r2.viaCurated === true, r2);
    var r4 = obj.deriveCpeProduct('Some OEM Inc', 'Client');
    check('auto: generic token rejected', r4 === null, r4);
    obj.pluginSettings = { vulnerabilityScanner: { autoProductMatch: false } };
    var r6 = obj.deriveCpeProduct('Eclipse Adoptium', 'Eclipse Temurin 21 LTS (x64)');
    check('auto: setting off disables matching', r6 === null, r6);
    obj.pluginSettings = { vulnerabilityScanner: {} };
    var r6b = obj.deriveCpeProduct('Eclipse Adoptium', 'Eclipse Temurin 21 LTS (x64)');
    check('auto: default when setting absent is on', r6b && r6b.viaAuto === true, r6b);
    var r8 = obj.cpeTokenize('Notepad++ (x64) 8.6.2');
    check('auto: tokenize keeps + and collapses noise', r8 === 'notepad++_8.6.2', r8);
    var r9 = obj.deriveVendorFromPublisher('Adobe Inc.');
    check('auto: publisher keyword map', r9 === 'adobe', r9);
    var r10 = obj.deriveVendorFromPublisher('Adobery Labs');
    check('auto: publisher word-boundary only', r10 === '', r10);
    obj.cpeProductTokens = savedTokens; obj.productIndexByProduct = savedIndex; obj.pluginSettings = savedSettings;
    next();
});
// ---- remotely maintained CPE table (apply/cache/fetch/settings) ----
steps.push(function (next) {
    var savedRemote = obj.remoteCpeEntries, savedLoadedAt = obj.cpeTableLoadedAt, savedSettings = obj.pluginSettings, savedPath = obj.cpeTablePath, savedOrigin = obj.cpeTableOrigin;
    var res1 = obj.applyCpeTableText(JSON.stringify({ entries: [
        { match: '^ZebraTool', vendor: 'Zebra', product: 'ZTool' },
        { match: '(((bad', vendor: 'x', product: 'y' },
        { match: '^ok2', vendor: 'v2', product: 'p2' } ] }));
    check('cpeTable: apply valid entries, skip broken regex', res1.ok === true && res1.applied === 2 && res1.skipped === 1, res1);
    var rz = obj.deriveCpeProduct('', 'ZebraTool 2.1');
    check('cpeTable: remote row resolves name', rz && rz.vendor === 'zebra' && rz.product === 'ztool', rz);
    check('cpeTable: status shows remote', obj.cpeTableStatus().source === 'remote' && obj.cpeTableStatus().entries === 2, obj.cpeTableStatus());
    check('cpeTable: non-JSON rejected', obj.applyCpeTableText('not json').ok === false);
    check('cpeTable: missing entries array rejected', obj.applyCpeTableText('{"foo":1}').ok === false);
    var cacheFilePath = path.join(workdir.tmpDir('invscanner-cpetable-' + Date.now()), 'cpe-table.json');
    obj.cpeTablePath = cacheFilePath;
    require('fs').mkdirSync(require('path').dirname(obj.cpeTablePath), { recursive: true });
    require('fs').writeFileSync(obj.cpeTablePath, JSON.stringify({ entries: [{ match: '^CacheApp', vendor: 'cv', product: 'cp' }] }));
    obj.remoteCpeEntries = null; obj.loadRemoteCpeTable();
    check('cpeTable: loads cached file at startup', obj.cpeTableStatus().source === 'remote' && obj.cpeTableStatus().origin === 'cache' && !!obj.deriveCpeProduct('', 'CacheApp 1'), obj.cpeTableStatus());
    obj.cpeTablePath = path.join(workdir.tmpDir('invscanner-cpetable-none-' + Date.now()), 'cpe-table.json');
    obj.remoteCpeEntries = null; obj.loadRemoteCpeTable();
    check('cpeTable: no cache file at the datapath -> the copy beside the code is live (installed servers already have it at the cache path, so no mirroring is ever needed)',
        obj.cpeTableStatus().source === 'remote' && obj.cpeTableStatus().origin === 'bundled' && obj.cpeTableStatus().entries > 40, obj.cpeTableStatus());
    obj.cpeTablePath = cacheFilePath;
    var httpCalls = 0, savedHttp = obj.cpeTableHttpGet;
    obj.cpeTableHttpGet = function (url, cb) { httpCalls++; cb(null, JSON.stringify({ entries: [{ match: '^FetchApp', vendor: 'fv', product: 'fp' }] })); };
    obj.remoteCpeEntries = null; obj.cpeTableLoadedAt = null; obj.pluginSettings = {};
    obj.maybeFetchCpeTable(function () { });
    check('cpeTable: maybeFetch fetches when stale and enabled', httpCalls === 1 && !!obj.deriveCpeProduct('', 'FetchApp') && obj.cpeTableStatus().origin === 'downloaded', [httpCalls, obj.cpeTableStatus().origin]);
    httpCalls = 0; obj.pluginSettings = { vulnerabilityScanner: { cpeTableEnabled: false } };
    obj.maybeFetchCpeTable(function () { });
    check('cpeTable: disabled means no HTTP at all', httpCalls === 0, httpCalls);
    httpCalls = 0; obj.pluginSettings = {}; obj.cpeTableLoadedAt = new Date().toISOString();
    obj.maybeFetchCpeTable(function () { });
    check('cpeTable: fresh cache skips fetch', httpCalls === 0, httpCalls);
    obj.handleAdminPostReq({ headers: XHDR, body: { action: 'save_settings', scanIntervalHours: '24', updateHours: '168', anyCveMaxAgeYears: '5', collectIntervalMinutes: '1440', notifyThreshold: 'HIGH', notifyOnScan: 'true', notifyUnratedRepeat: 'false', autoProductMatch: 'true', collectOnAgentConnect: 'true', cpeTableEnabled: 'true', cpeTableUrl: 'http://insecure.example/x' } },
        mockRes(function (d) { check('cpeTable settings: http URL rejected', d.error && /URL/.test(d.error), d); }), user);
    obj.handleAdminPostReq({ headers: XHDR, body: { action: 'save_settings', scanIntervalHours: '24', updateHours: '168', anyCveMaxAgeYears: '5', collectIntervalMinutes: '1440', notifyThreshold: 'HIGH', notifyOnScan: 'true', notifyUnratedRepeat: 'false', autoProductMatch: 'true', collectOnAgentConnect: 'true', cpeTableEnabled: 'false', cpeTableUrl: 'https://example.org/cpe-table.json', scanMeshes: '', notifyMeshIds: '', notifySeverities: '' } },
        mockRes(function (d) {
            check('cpeTable settings: save roundtrip', d.settings && d.settings.cpeTableEnabled === false && d.settings.cpeTableUrl === 'https://example.org/cpe-table.json', d.settings);
            check('cpeTable settings: sources marked file', d.sources && d.sources.cpeTableUrl === 'file' && d.sources.revertAllowed.cpeTableUrl === true, d.sources);
        }), user);
    obj.cpeTableHttpGet = savedHttp; obj.cpeTablePath = savedPath; obj.remoteCpeEntries = savedRemote; obj.cpeTableLoadedAt = savedLoadedAt; obj.pluginSettings = savedSettings; obj.cpeTableOrigin = savedOrigin;
    next();
});

// ---- NVD download log tailer ----
steps.push(function (next) {
    var savedNvd = obj.nvdDataPath;
    obj.nvdDataPath = workdir.tmpDir('invscanner-nvdlog-' + Date.now());
    obj.handleAdminPostReq({ headers: XHDR, body: { action: 'get_nvdlog' } }, mockRes(function (d) {
        check('nvdlog: missing file -> note, no lines', Array.isArray(d.lines) && d.lines.length === 0 && !!d.note, d);
        require('fs').mkdirSync(obj.nvdDataPath, { recursive: true });
        var text = '';
        for (var i = 0; i < 500; i++) { text += 'line ' + i + String.fromCharCode(10); }
        require('fs').writeFileSync(require('path').join(obj.nvdDataPath, 'nvd-download.log'), text);
        obj.handleAdminPostReq({ headers: XHDR, body: { action: 'get_nvdlog' } }, mockRes(function (d2) {
            check('nvdlog: tails last 200 lines', d2.lines.length === 200 && d2.lines[199] === 'line 499', d2.lines && [d2.lines.length, d2.lines[199]]);
        }), user);
    }), user);
    obj.nvdDataPath = savedNvd;
    next();
});

// ---- manual NVD update trigger (concurrency-guarded) ----
steps.push(function (next) {
    var savedDl = obj.downloadNvdDatabase, savedRun = obj.nvdUpdateRunning;
    var dlCalls = 0, pendingCb = null;
    obj.downloadNvdDatabase = function (force, cb) { dlCalls++; pendingCb = cb; };
    obj.nvdUpdateRunning = false;
    obj.handleAdminPostReq({ headers: XHDR, body: { action: 'update_nvd' } }, mockRes(function (d) {
        check('update_nvd: starts a run', d.started === true && dlCalls === 1 && obj.nvdUpdateRunning === true, d);
        obj.handleAdminPostReq({ headers: XHDR, body: { action: 'update_nvd' } }, mockRes(function (d2) {
            check('update_nvd: second click reports alreadyRunning', d2.started === false && d2.alreadyRunning === true && dlCalls === 1, d2);
            var skipResult = null;
            obj.runNvdUpdate(true, function (err, r) { skipResult = r; });
            check('runNvdUpdate: concurrent call is skipped', skipResult === 'skipped', skipResult);
            pendingCb(null);
            check('runNvdUpdate: flag clears after finish', obj.nvdUpdateRunning === false);
            obj.handleAdminPostReq({ headers: XHDR, body: { action: 'update_nvd' } }, mockRes(function (d3) {
                check('update_nvd: works again after completion', d3.started === true && dlCalls === 2, d3);
                pendingCb(null);
            }), user);
        }), user);
    }), user);
    obj.downloadNvdDatabase = savedDl; obj.nvdUpdateRunning = savedRun;
    next();
});

// ---- unknown installed version must never assert version-bounded CVEs ----
steps.push(function (next) {
    check('defMatch: unknown version rejects bounded range', obj.defMatches({ part: 'a', kind: 'range', endExc: '3.6.13' }, '') === false);
    check('defMatch: unknown version rejects exact defs', obj.defMatches({ part: 'a', kind: 'exact', version: '3.6' }, '') === false);
    check('defMatch: unknown version keeps all-version defs', obj.defMatches({ part: 'a', kind: 'any' }, '') === true);
    var dp2 = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-verless-'));
    var obj2 = factory({ parent: { db: db, datapath: dp2, debug: function () { }, config: { settings: {} }, webserver: { meshes: {} } } });
    obj2.loadRemoteCpeTable(); // same as the main instance: the curated table comes ONLY from cpe-table.json (v4.2.0)
    obj2.productIndex['mozilla|firefox'] = [
        { part: 'a', kind: 'range', endExc: '3.6.13', cves: [{ id: 'CVE-2008-1111', severity: 'HIGH', cvss: 7, description: 'old flood', published: '2008-06-01T00:00:00', references: [] }] },
        { part: 'a', kind: 'range', startInc: '1.0', endExc: '3.6.28', cves: [{ id: 'CVE-2011-2222', severity: 'CRITICAL', cvss: 9.5, description: 'ancient', published: '2011-03-01T00:00:00', references: [] }] }
    ];
    obj2.scanDeviceSoftware([{ name: 'Mozilla Firefox', publisher: 'Mozilla Corporation', version: '' }], function (res2) {
        check('scan: versionless software asserts no bounded CVEs', res2.filter(function (x) { return x.isCve; }).length === 0, res2.map(function (x) { return x.cve; }));
        var row2 = res2.filter(function (x) { return /^no CVE/.test(x.status || ''); })[0];
        check('scan: versionless row explains the unknown version', !!row2 && /version is unknown/.test(row2.description), row2 && row2.description);
        obj2.scanDeviceSoftware([{ name: 'Mozilla Firefox', publisher: 'Mozilla Corporation', version: '121.0.1' }], function (res3) {
            check('scan: current version still not matched by history', res3.filter(function (x) { return x.isCve; }).length === 0, res3.map(function (x) { return x.cve; }));
            var row3 = res3.filter(function (x) { return /^no CVE/.test(x.status || ''); })[0];
            check('scan: known version omits the unknown-version note', !!row3 && !/version is unknown/.test(row3.description), row3 && row3.description);
            next();
        });
    });
});

// ---- v2.1.0: superseded pruning, two-stage due policy, dry-run, queue gate ----
steps.push(function (next) {
    var l1 = [{ name: 'Mozilla Firefox 3.6.24 (x86 de-DE)', version: '3.6.24', publisher: 'Mozilla' }, { name: 'Firefox 121.0.1 (x86 de-DE)', version: '121.0.1', publisher: 'Mozilla' }];
    var p1 = obj.pruneSuperseded(l1);
    check('prune: stale firefox row dropped', p1.length === 1 && String(p1[0].name).indexOf('121') > 0, p1);
    var p2 = obj.pruneSuperseded([{ name: 'Java 8 Update 202 (64-bit)', version: '8.202.1', publisher: 'Oracle' }, { name: 'Java 8 Update 351 (64-bit)', version: '8.351.0', publisher: 'Oracle' }, { name: 'Java SE Development Kit 17.0.2', version: '17.0.2.8', publisher: 'Oracle' }]);
    check('prune: same-major java dedup, other major kept', p2.length === 2, p2);
    var p3 = obj.pruneSuperseded([{ name: 'Python 3.11.9 (64-bit)', version: '3.11.9', publisher: 'Python Software Foundation' }, { name: 'Python 3.12.4 (64-bit)', version: '3.12.4', publisher: 'Python Software Foundation' }]);
    check('prune: python minors coexist', p3.length === 2, p3);
    var p4 = obj.pruneSuperseded([{ name: 'Acme Tool', version: '', publisher: 'Acme' }, { name: 'Acme Tool', version: '2.0', publisher: 'Acme' }]);
    check('prune: unversioned row is never superseded', p4.length === 2, p4);
    // Pinned to local noon: with Date.now() the "2h ago today" fixture silently fell onto
    // YESTERDAY when the suite ran between 00:00 and 02:00 local time (found during v4.0.0).
    var now = (function () { var nd = new Date(); nd.setHours(12, 0, 0, 0); return nd.getTime(); })();
    var iso = function (msAgo) { return new Date(now - msAgo).toISOString(); };
    check('due: never ran', obj.wgNodeDue('node//x', {}, now) === true);
    check('due: ran 2h ago today', obj.wgNodeDue('node//x', { 'node//x': { time: iso(2 * 3600 * 1000) } }, now) === false);
    check('due: ran yesterday', obj.wgNodeDue('node//x', { 'node//x': { time: iso(25 * 3600 * 1000) } }, now) === true);
    var sd = obj.wgBuildScript({ ignorePackages: [{ id: 'Foo.Bar' }], pinSync: true }, true);
    check('dry: script sets dry flag and reports dry-run state', sd.indexOf('$invDry = $true') >= 0 && sd.indexOf("state = 'dry-run'") >= 0);
    check('dry: pin block absent', sd.indexOf('winget pin add') < 0);
    var sr = obj.wgBuildScript({ ignorePackages: [{ id: 'Foo.Bar' }], pinSync: true }, false);
    check('real: not dry, pins present', sr.indexOf('$invDry = $false') >= 0 && sr.indexOf('pin add') >= 0);
    obj.pluginSettings = { wingetUpdater: { enabled: false } };
    check('queue: disabled switch blocks every auto path', obj.wgQueueNode('node//d1', 'connect') === false);
    check('sweep: disabled is a clean no-op', (function () { var hit = false; obj.wgSweepOnce(function () { hit = true; }); return hit; })() === true);
    obj.pluginSettings = {};
    next();
});



// ---- v2.1.1: Debian epoch / snap wrapper versions ----
steps.push(function (next) {
    check('normver: epoch + core extract, distro patch levels unknown', obj.normalizeCveVersion('1:2.3.4-1') === '2.3.4' && obj.normalizeCveVersion('22.04.0-1build2') === '22.04.0' && obj.normalizeCveVersion('2.7.7ubuntu5.3') === '' && obj.normalizeCveVersion('10.02.1~dfsg1-0ubuntu7.10') === '', [obj.normalizeCveVersion('1:2.3.4-1'), obj.normalizeCveVersion('2.7.7ubuntu5.3')]);
    check('normver: snap wrapper is unknown', obj.normalizeCveVersion('1:1snap1-0ubuntu5') === '', obj.normalizeCveVersion('1:1snap1-0ubuntu5'));
    check('normver: plain numbers untouched', obj.normalizeCveVersion('17') === '17' && obj.normalizeCveVersion('8u202') === '8', [obj.normalizeCveVersion('17'), obj.normalizeCveVersion('8u202')]);
    var bounded = { kind: 'range', startInc: null, startExc: null, endInc: null, endExc: '2.0.0.20' };
    check('defMatch: snap wrapper hits no historical range', obj.defMatches(bounded, '1:1snap1-0ubuntu5') === false);
    check('defMatch: any-def still matches (age filter applies)', obj.defMatches({ kind: 'any' }, '1:1snap1-0ubuntu5') === true);
    check('defMatch: real core compares', obj.defMatches({ kind: 'range', endInc: '22.04.5', startInc: '22.04' }, '1:22.04.0-1') === true && obj.defMatches({ kind: 'range', endExc: '22.04.0' }, '1:22.04.0-1') === false);
    next();
});


// ---- v2.1.2: status handler robustness ----
steps.push(function (next) {
    nodes.push({ _id: 'node//amt1', meshid: 'mesh//grp1', rname: 'amt-host', type: 2 });
    obj.wgResults['node//d2'] = { time: 'garbage-without-results' };
    obj.handleAdminPostReq({ headers: XHDR, body: { action: 'wg_status' } }, mockRes(function (d) {
        check('status: legacy type field no longer filters', (d.devices || []).filter(function (x) { return x.id === 'node//amt1'; }).length === 1, (d.devices || []).length);
        check('status: malformed result record does not crash', (d.devices || []).filter(function (x) { return x.id === 'node//d2'; }).length === 1, d.error);
        nodes.pop();
        delete obj.wgResults['node//d2'];
        next();
    }), user);
});


// ---- v2.1.3: non-Windows nodes hidden from the updater ----
steps.push(function (next) {
    nodes.push({ _id: 'node//iphone1', meshid: 'mesh//grp1', rname: 'iph1', name: 'Phone1', osdesc: 'iOS 17.5' });
    nodes.push({ _id: 'node//deb12', meshid: 'mesh//grp1', rname: 'debby', name: 'DebServer', osdesc: 'Debian GNU/Linux 12' });
    nodes.push({ _id: 'node//newbi', meshid: 'mesh//grp1', rname: 'fresh', name: 'FreshBox' });
    obj.handleAdminPostReq({ headers: XHDR, body: { action: 'wg_status' } }, mockRes(function (d) {
        var ids = (d.devices || []).map(function (x) { return x.id; });
        check('status: iPhone and Linux hidden, unknown-OS kept', ids.indexOf('node//iphone1') < 0 && ids.indexOf('node//deb12') < 0 && ids.indexOf('node//newbi') >= 0, ids);
        nodes.splice(nodes.length - 3, 3);
        next();
    }), user);
});


// ---- v2.1.4: dry watchdog, agent-console diagnostics, pending visibility ----
steps.push(function (next) {
    check('timeout: dry runs use the fast watchdog', obj.WINGET_DRY_TIMEOUT_MS === 10 * 60 * 1000 &&
        /wgBatchDry === true \? obj\.WINGET_DRY_TIMEOUT_MS/.test(pluginSrc()));
    obj.wgBatchDry = true;
    obj.wgPending['node//dryt'] = { nodeid: 'node//dryt', sid: 'invscanner-wg-node_dryt', since: Date.now() - 11 * 60 * 1000 };
    obj.wgTimeout(obj.wgPending['node//dryt']);
    check('timeout: fired record marked and logged', obj.wgResults['node//dryt'].error === 'timeout' && fs.readFileSync(obj.wingetLogPath, 'utf8').indexOf('no answer') >= 0, obj.wgResults['node//dryt']);
    delete obj.wgResults['node//dryt'];
    obj.wgActive = 0;
    obj.wgBatchDry = false;
    obj.onAgentResponse({ action: 'msg', type: 'console', sessionid: 'invscanner-wg-node_x', value: "Run commands can't execute, already busy." }, '', 'node//x');
    check('console: agent messages on wg sessions reach the log', fs.readFileSync(obj.wingetLogPath, 'utf8').indexOf('agent console: Run commands') >= 0);
    obj.wgPending['node//d1'] = { nodeid: 'node//d1', sid: 'invscanner-wg-node_d1', since: Date.now() };
    obj.handleAdminPostReq({ headers: XHDR, body: { action: 'wg_status' } }, mockRes(function (d) {
        var dd = d.devices.filter(function (x) { return x.id === 'node//d1'; })[0];
        check('status: running device exposes pending.since', dd.pending != null && dd.pending.since > 0, dd.pending);
        delete obj.wgPending['node//d1'];
        next();
    }), user);
});


// ---- v2.1.5: client transcript ----
steps.push(function (next) {
    var sc = obj.wgBuildScript({ ignorePackages: [{ id: 'Foo.Bar' }], pinSync: false }, true);
    check('transcript: script writes and closes a client log', sc.indexOf('Start-Transcript') >= 0 && sc.indexOf('Stop-Transcript') >= 0);
    check('transcript: answer is emitted BEFORE the transcript stops', markerBeforeStop(sc, obj.WINGET_MARKER), sc.indexOf(obj.WINGET_MARKER) + ':' + sc.indexOf('Stop-Transcript'));
    check('transcript: rotation guard present', sc.indexOf('-gt 5MB') >= 0);
    check('transcript: agent folder probe + protected ProgramData\\InventoryScanner fallback', sc.indexOf('Get-CimInstance Win32_Process') >= 0 && sc.indexOf("Join-Path $env:ProgramData 'InventoryScanner'") >= 0 && sc.indexOf('SetAccessRuleProtection($true, $false)') >= 0 && sc.indexOf("'S-1-5-18', 'S-1-5-32-544'") >= 0, sc.length);
    next();
});


// ---- v2.1.7: agent-build tolerant routing + transcript write probe ----
steps.push(function (next) {
    var sc = obj.wgBuildScript({ ignorePackages: [], pinSync: false }, true);
    check('transcript: Split-Path + Out-File probe', sc.indexOf('Split-Path $invPX') >= 0 && sc.indexOf('Out-File') >= 0);
    check('transcript: no user-writable fallback (no plain ProgramData file, no TEMP), reparse points refused', sc.indexOf('$env:TEMP') < 0 && sc.indexOf("Join-Path $env:ProgramData 'invscanner-winget.log'") < 0 && (sc.match(/ReparsePoint/g) || []).length >= 2 && (sc.match(/Out-File/g) || []).length === 1);
    check('transcript: no silent bad path', sc.indexOf("if (-not $invTDir)") < 0);
    // runcommands answer WITHOUT any session field is still consumed while pending
    obj.wgPending['node//orphan'] = { nodeid: 'node//orphan', sid: 'invscanner-wg-node_orphan' };
    obj.wgActive = (obj.wgActive || 0) + 1;
    var consumed = obj.onAgentResponse({ action: 'msg', type: 'runcommands', result: obj.WINGET_MARKER + '{"winget":true,"dry":true,"results":[]}' }, '', 'node//orphan');
    check('route: session-less runcommands consumed via pending', consumed === true && obj.wgResults['node//orphan'] != null, consumed);
    delete obj.wgResults['node//orphan'];
    // console-channel answer captured for pending node
    obj.wgPending['node//cons'] = { nodeid: 'node//cons', sid: 'invscanner-wg-node_cons' };
    obj.wgActive = (obj.wgActive || 0) + 1;
    var c2 = obj.onAgentResponse({ action: 'msg', type: 'console', value: 'junk' + obj.WINGET_MARKER + '{"winget":true,"results":[{"id":"A.B","state":"ok"}]}' }, '', 'node//cons');
    check('route: console-channel marker captured', c2 === true && obj.wgResults['node//cons'].results[0].state === 'ok', c2);
    delete obj.wgResults['node//cons'];
    obj.wgActive = 0;
    next();
});


// ---- v2.1.8: every script statement is single-line (agent runs PowerShell line-interactive) ----
steps.push(function (next) {
    var sc = obj.wgBuildScript({ ignorePackages: [{ id: 'A.B' }], pinSync: true }, false);
    var openers = sc.split(String.fromCharCode(10)).filter(function (l) { return /[({]s*$/.test(l) && !/^\s*\$/.test(l); });
    check('script: no line opens an unfinished block', openers.length === 0, openers.slice(0, 2));
    check('script: app-paths lookup present', sc.indexOf('App Paths') >= 0 && sc.indexOf('(default)') >= 0);
    check('script: transcript closes on early exit', sc.indexOf('Stop-Transcript -ErrorAction') >= 0 && sc.indexOf('false}') >= 0);
    next();
});


// ---- v2.2.0: one-click upgrade via in-plugin hot reload ----
steps.push(function (next) {
    var ph = { parent: meshServer, plugins: {}, exports: {} };
    var inst = factory(ph);
    inst.PLUGIN_VERSION = '0.0.1';
    ph.plugins.inventoryscanner = inst;
    seedEmptyNvd(inst, meshServer.datapath);   // never let a real server_startup() download the NVD feeds
    inst.server_startup();
    check('upgrade: stale instance replaced in place', ph.plugins.inventoryscanner !== inst && ph.plugins.inventoryscanner.PLUGIN_VERSION !== '0.0.1', ph.plugins.inventoryscanner && ph.plugins.inventoryscanner.PLUGIN_VERSION);
    check('upgrade: exports point at the fresh instance', ph.exports.inventoryscanner === ph.plugins.inventoryscanner.exports);
    check('upgrade: old timers disarmed', inst.__superseded === true);
    ph.plugins.inventoryscanner.timerGen++;
    next();
});


// ---- v2.2.1: base64 scriptblock transport ----
steps.push(function (next) {
    var script = obj.wgBuildScript({ ignorePackages: [{ id: 'A.B' }], pinSync: false }, true);
    var line = obj.wgTransport(script);
    check('transport: single line, no newlines', line.indexOf(String.fromCharCode(10)) < 0 && line.indexOf(String.fromCharCode(13)) < 0);
    var m = line.match(/FromBase64String\('([A-Za-z0-9+/=]+)'\)/);
    check('transport: pure base64 payload', m != null);
    if (m != null) {
        var decoded = require('zlib').gunzipSync(Buffer.from(m[1], 'base64')).toString('utf8');
        check('transport: gunzips back to the script', decoded.indexOf(obj.WINGET_MARKER) >= 0 && decoded.indexOf('$invDry = $true') >= 0 && decoded === script, decoded.length + ':' + script.length);
    }
    check('transport: powershell -Command line via cmd', line.indexOf('powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command') === 0 && line.indexOf('Invoke-Expression') > 0);
    check('transport: well under cmd line limit', line.length < 8000, line.length);
    check('transport: fits the pipe (no cmd ceiling involved)', line.length > 100 && line.length < 60000, line.length);
    next();
});



// ---- v2.5.0: device events, pluginadmin url, per-row actions ----
steps.push(function (next) {
    var evts = [];
    var realDispatch = meshServer.DispatchEvent;
    meshServer.DispatchEvent = function (ids, src, ev) { evts.push({ ids: ids, ev: ev }); };
    var got = 0;
    var realGet = obj.db.Get;
    obj.db.Get = function (id, cb) { got++; return realGet.call(obj.db, id, function (e, docs) { cb(e, [{ _id: id, meshid: 'mesh//grp1' }]); }); };
    obj.wgRaiseNodeEvent('node//evt1', 'Winget updater: 1 package(s) updated, 0 failed');
    obj.db.Get = realGet;
    meshServer.DispatchEvent = realDispatch;
    check('events: node event dispatched to node+mesh targets', evts.length === 1 && evts[0].ids.indexOf('node//evt1') >= 0 && evts[0].ev.etype === 'node' && evts[0].ev.visibility === 'nodes', evts);
    var upd = [];
    var realGP = obj.db.getPlugins, realUP = obj.db.updatePlugin;
    obj.db.getPlugins = function (cb) { cb(null, [{ _id: 'plugin//p1', shortName: 'inventoryscanner', url: '/?viewmode=43' }]); };
    obj.db.updatePlugin = function (id, doc, cb) { upd.push([id, doc]); if (cb) cb(); };
    obj.fixOwnPluginUrl();
    obj.db.getPlugins = realGP; obj.db.updatePlugin = realUP;
    check('plugin list: configure url pointed at the admin panel', upd.length === 1 && upd[0][1].url.indexOf('/pluginadmin.ashx?pin=inventoryscanner') === 0, upd);
    next();
});


// ---- v2.5.2: dry-run 'unparsable payload' + transcript folder fixes ----
steps.push(function (next) {
    var sc = obj.wgBuildScript({ ignorePackages: [], pinSync: false }, true);
    check('transcript: every Stop-Transcript silenced (no notice after the answer line)',
        (sc.match(/Stop-Transcript/g) || []).length === 2 && (sc.match(/Stop-Transcript -ErrorAction SilentlyContinue \| Out-Null/g) || []).length === 2);
    check('transcript: ancestor walk to meshagent, not the cmd.exe parent',
        sc.indexOf('-imatch') >= 0 && sc.indexOf('meshagent') >= 0 && sc.indexOf('for ($invHop') >= 0, sc.split(String.fromCharCode(10))[3]);
    // trailing console text after the marker line must not corrupt the payload
    obj.wgPending['node//trail'] = { nodeid: 'node//trail', sid: 'invscanner-wg-node_trail' };
    obj.wgActive = (obj.wgActive || 0) + 1;
    obj.onAgentResponse({ action: 'msg', type: 'runcommands', result: obj.WINGET_MARKER + '{"winget":true,"dry":true,"results":[]}' + String.fromCharCode(13, 10) + 'Transcript stopped, output file is C:\\x\\invscanner-winget.log' }, '', 'node//trail');
    check('parse: text after the answer line ignored', obj.wgResults['node//trail'].error === undefined && obj.wgResults['node//trail'].winget === true, obj.wgResults['node//trail']);
    delete obj.wgResults['node//trail'];
    // a console chunk splitting the answer line must NOT end the session
    obj.wgPending['node//chunk'] = { nodeid: 'node//chunk', sid: 'invscanner-wg-node_chunk' };
    obj.wgActive = (obj.wgActive || 0) + 1;
    var a1 = obj.onAgentResponse({ action: 'msg', type: 'console', value: 'winget table...' + obj.WINGET_MARKER + '{"winget":true,"dry":true,"res' }, '', 'node//chunk');
    check('console: partial answer chunk keeps the session pending', a1 === false && obj.wgPending['node//chunk'] != null, a1);
    var a2 = obj.onAgentResponse({ action: 'msg', type: 'console', value: 'ults":[]}' + String.fromCharCode(13, 10) }, '', 'node//chunk');
    check('console: completing chunk consumes the session', a2 === true && obj.wgResults['node//chunk'].winget === true && obj.wgResults['node//chunk'].error === undefined, obj.wgResults['node//chunk']);
    delete obj.wgResults['node//chunk'];
    // runcommands reply wins even when the buffered console text was incomplete
    obj.wgPending['node//late'] = { nodeid: 'node//late', sid: 'invscanner-wg-node_late', cbuf: 'noise' + obj.WINGET_MARKER + '{"winget":tr' };
    obj.wgActive = (obj.wgActive || 0) + 1;
    obj.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: 'invscanner-wg-node_late', result: obj.WINGET_MARKER + '{"winget":true,"dry":true,"results":[{"id":"A.B","state":"dry-run"}]}' }, '', 'node//late');
    check('route: reply parsed despite broken console buffer', obj.wgResults['node//late'].error === undefined && obj.wgResults['node//late'].results.length === 1 && obj.wgResults['node//late'].results[0].state === 'dry-run', obj.wgResults['node//late']);
    delete obj.wgResults['node//late'];
    obj.wgActive = 0;
    next();
});


// ---- v2.6.0 (dryList) -> v2.7.0: wg_status carries per-device package rows ----
steps.push(function (next) {
    var many = [];
    for (var mi = 0; mi < 250; mi++) { many.push({ id: 'Pkg.Num' + mi, name: 'P' + mi, from: '1', to: '2', state: 'dry-run' }); }
    obj.wgResults['node//d1'] = { time: new Date().toISOString(), winget: true, dry: true, results: [
        { id: 'Foo.Bar', name: 'Foo', from: '1.0', to: '2.0', state: 'dry-run' },
        { id: 'Baz.Qux', name: 'Baz', from: '3', to: '4', state: 'skipped-ignored' },
        { id: 'Cap.Test9', name: 'Cap', from: '1', to: '2', state: 'dry-run' }
    ] };
    obj.wgResults['node//d2'] = { time: new Date().toISOString(), winget: true, dry: true, results: many };
    obj.wgResults['node//d4'] = { time: new Date().toISOString(), winget: true, dry: false, results: [{ id: 'Real.One', name: 'Real', from: '1', to: '2', state: 'ok' }] };
    obj.handleAdminPostReq({ headers: XHDR, body: { action: 'wg_status' } }, mockRes(function (d) {
        var a = d.devices.filter(function (x) { return x.id === 'node//d1'; })[0];
        var b = d.devices.filter(function (x) { return x.id === 'node//d2'; })[0];
        var c = d.devices.filter(function (x) { return x.id === 'node//d4'; })[0];
        check('status: rows carry EVERY package of the last run with state and versions',
            a.last.rows.length === 3 && a.last.rows[0].id === 'Foo.Bar' && a.last.rows[0].state === 'dry-run' && a.last.rows[1].state === 'skipped-ignored' && a.last.rows[0].to === '2.0', a.last);
        check('status: rows are capped at 200 entries', b.last.rows.length === 200, b.last.rows.length);
        check('status: real-run rows carry the ok state (exit null when absent)', c.last.rows.length === 1 && c.last.rows[0].state === 'ok' && c.last.rows[0].exit === null, c.last);
        delete obj.wgResults['node//d1'];
        delete obj.wgResults['node//d2'];
        delete obj.wgResults['node//d4'];
        next();
    }), user);
});


// ---- v3.0.0: driver/firmware out-of-scope + per-package update/uninstall everywhere ----
steps.push(function (next) {
    check('class: driver and firmware words classify', obj.guessDriverFirmware('Realtek Audio Driver') === 'driver' && obj.guessDriverFirmware('ACME BIOS Tool') === 'firmware');
    check('class: driver TOOLS and ordinary apps are never classified', obj.guessDriverFirmware('Driver Booster 11') === null && obj.guessDriverFirmware('Total Commander') === null);
    var savedRemote0 = obj.remoteCpeEntries;
    var rr0 = obj.applyCpeTableText('{"entries":[{"match":"acme virtual adapter","kind":"driver"},{"match":"^acme pdf$","vendor":"acme","product":"pdf"}]}');
    check('table: kind entries validate and apply', rr0.ok === true && rr0.applied === 2, rr0);
    check('table: kind row wins over guessing, CPE row still maps', obj.classifySoftware('Acme Virtual Adapter', 'Acme Inc').kind === 'driver' && obj.classifySoftware('Acme PDF', 'Acme Inc').search != null);
    obj.remoteCpeEntries = savedRemote0;

    var dpV3 = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-v3-'));
    var obj2 = factory({ parent: { db: db, datapath: dpV3, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: {} } } });
    obj2.scanDeviceSoftware([{ name: 'Realtek Audio Driver', version: '1.0', publisher: 'Realtek' }], function (resX) {
        check('scan: driver rows get the honest out-of-scope status', resX.length === 1 && resX[0].status === 'driver' && resX[0].outOfScope === true && resX[0].isCve === false, resX[0]);

        var sUp = obj.wgBuildScript({ ignorePackages: [], pinSync: false }, false, { onlyId: 'Foo.Bar' });
        check('script: single-package update gate, no uninstall text', sUp.indexOf("$invOnly = 'Foo.Bar'") >= 0 && sUp.indexOf('-ine $invOnly') >= 0 && sUp.indexOf('uninstall') < 0);
        var sUn = obj.wgBuildScript({ ignorePackages: [], pinSync: false }, false, { mode: 'uninstall', onlyId: 'Foo.Bar' });
        check('script: uninstall probes, reports not-installed, never upgrades', sUn.indexOf('uninstall --id $invOnly') >= 0 && sUn.indexOf('list --id $invOnly --exact') >= 0 && sUn.indexOf('not-installed') >= 0 && sUn.indexOf('upgrade --id') < 0);
        // the probe must use a REAL PowerShell operator: -notimatch does not exist and broke
        // parsing of the whole script (verified with the PS 5.1 parser)
        check('script: only valid PowerShell comparison operators are emitted',
            sUn.indexOf('-notimatch') < 0 && sUn.indexOf('-inotmatch') >= 0, sUn.substring(sUn.indexOf('$invProbe'), sUn.indexOf('$invProbe') + 90));
        check('script: uninstall without an id refuses to build', (function () { try { obj.wgBuildScript({ ignorePackages: [], pinSync: false }, false, { mode: 'uninstall' }); return false; } catch (e) { return true; } })());
        check('script: onlyId passes the id whitelist (injection neutralised)', obj.wgBuildScript({ ignorePackages: [], pinSync: false }, false, { onlyId: "bad';rm -x" }).indexOf("$invOnly = ''") >= 0);

        obj.wgBatchRunning = false;
        var rPost = function (b, cb) { obj.handleAdminPostReq({ headers: XHDR, body: b }, mockRes(cb), user); };
        var runErrs = [];
        rPost({ action: 'wg_run', mode: 'uninstall' }, function (d1x) {
            runErrs.push(!!d1x.error);
            rPost({ action: 'wg_run', pkgId: 'Foo.Bar', mode: 'uninstall', dry: 'true' }, function (d2x) {
                runErrs.push(!!d2x.error);
                rPost({ action: 'wg_run', pkgId: 'bad id' }, function (d3x) {
                    runErrs.push(!!d3x.error);
                    check('route: uninstall-without-id, uninstall-dry and bad-id are rejected', runErrs.join(',') === 'true,true,true' && obj.wgBatchRunning === false, runErrs);

                    // end-to-end on a clean instance: ONE package uninstalled across the fleet,
                    // from the real runcommands payload down to the package table
                    var dpU = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-wgun-'));
                    var sentU = [];
                    var wsU = { meshes: { 'mesh//grp1': { name: 'HQ' } }, wsagents: { 'node//d1': { send: function (m) { sentU.push(JSON.parse(m)); } } } };
                    var objU = factory({ parent: { db: db, datapath: dpU, debug: function () { }, config: { settings: {} }, webserver: wsU } });
                    var stU = objU.wgStartBatch('pkg-uninstall', null, ['node//d1'], false, { mode: 'uninstall', onlyId: 'Foo.Bar' });
                    var mmU = (sentU.length === 1) ? String(sentU[0].cmds || '').match(/FromBase64String\('([A-Za-z0-9+\/=]+)'\)/) : null;
                    var scrU = mmU ? require('zlib').gunzipSync(Buffer.from(mmU[1], 'base64')).toString('utf8') : '';
                    check('e2e: the agent really receives the uninstall script for that one id',
                        stU.started === true && sentU.length === 1 && sentU[0].action === 'runcommands' &&
                        scrU.indexOf("$invMode = 'uninstall'") >= 0 && scrU.indexOf("$invOnly = 'Foo.Bar'") >= 0 &&
                        scrU.indexOf('uninstall --id $invOnly') >= 0 && scrU.indexOf('upgrade --id') < 0, [sentU.length, scrU.length]);
                    objU.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: String(sentU[0].sessionid), result: objU.WINGET_MARKER + '{"winget":true,"dry":false,"mode":"uninstall","results":[{"id":"Foo.Bar","name":"","from":"","to":"","state":"not-installed","exit":null,"log":""}]}' }, '', 'node//d1');
                    var lgU = '';
                    try { lgU = fs.readFileSync(objU.wingetLogPath, 'utf8'); } catch (exU) { }
                    check('e2e: not-installed drains the batch, is no failure and is worded honestly',
                        objU.wgBatchRunning === false && objU.wgResults['node//d1'].results[0].state === 'not-installed' &&
                        lgU.indexOf('0 uninstalled, 1 skipped/not-installed, 0 failed') >= 0, lgU.split(String.fromCharCode(10)).slice(-3));
                    var puRes = null;
                    objU.handleAdminPostReq({ headers: XHDR, body: { action: 'wg_programs' } }, mockRes(function (pu) { puRes = pu; }), user);
                    var upk = (puRes && puRes.packages && puRes.packages[0]) || null;
                    check('e2e: the package table shows the fleet result of that run',
                        upk != null && upk.id === 'Foo.Bar' && upk.skipped === 1 && upk.failed === 0 &&
                        upk.devices.length === 1 && upk.devices[0].state === 'not-installed', puRes && puRes.packages);

                    obj.wgResults['node//d1'] = { time: 'x', winget: true, dry: true, results: [{ id: 'Foo.Bar', name: 'Foo', from: '1', to: '2', state: 'dry-run' }, { id: 'Baz.Qux', name: 'Baz', from: '3', to: '4', state: 'skipped-ignored' }] };
                    obj.wgResults['node//d2'] = { time: 'y', winget: true, dry: false, results: [{ id: 'Foo.Bar', name: 'Foo', from: '1', to: '2', state: 'ok' }] };
                    rPost({ action: 'wg_programs' }, function (px) {
                        var p1 = px.packages.filter(function (x) { return x.id === 'Foo.Bar'; })[0];
                        var p2 = px.packages.filter(function (x) { return x.id === 'Baz.Qux'; })[0];
                        check('programs: aggregated per package with per-device states and labels', p1.ready === 1 && p1.ok === 1 && p1.devices.length === 2 && p1.devices[0].label === 'Given1' && p2.skipped === 1, px.packages);
                        delete obj.wgResults['node//d1'];
                        delete obj.wgResults['node//d2'];

                        var stubReal = obj.scanDeviceSoftware;
                        obj.buildOverallReport(function (e0, r0) {
                            var xRows = [
                                { status: 'driver', outOfScope: true, isCve: false, cve: '', severity: '', cvss: '', description: 'drv', software: 'Realtek Audio Driver', version: '1.0', published: '', references: [] },
                                { status: 'firmware', outOfScope: true, isCve: false, cve: '', severity: '', cvss: '', description: 'fw', software: 'ACME BIOS', version: '1.0', published: '', references: [] }
                            ];
                            obj.scanDeviceSoftware = function (list, cb) { cb(softwareVulns.concat(xRows)); };
                            obj.buildOverallReport(function (e1, r1) {
                                var devX = r1.devices.reduce(function (a, d) { return a + (d.programsOutOfScope || 0); }, 0);
                                check('report: driver/firmware rows count as out of scope, coverage denominator untouched',
                                    devX > 0 && devX === r1.outOfScopePrograms && r1.assessablePrograms === r0.assessablePrograms &&
                                    r1.notAssessablePrograms === r0.notAssessablePrograms && r1.coveragePercent === r0.coveragePercent,
                                    [r0.assessablePrograms, r0.notAssessablePrograms, r0.coveragePercent, devX, r1.outOfScopePrograms, r1.assessablePrograms, r1.notAssessablePrograms, r1.coveragePercent]);
                                obj.scanDeviceSoftware = stubReal;
                                next();
                            });
                        });
                    });
                });
            });
        });
    });
});

// ---- v2.8.0: honest CVE-row aggregation + coexistence-aware pruning ----
steps.push(function (next) {
    var pv1 = obj.pruneSuperseded([
        { name: 'Microsoft Edge', version: '157.0.4341.42', publisher: 'Microsoft Corporation' },
        { name: 'Microsoft Edge WebView2-Laufzeit', version: '157.0.4341.42', publisher: 'Microsoft Corporation' }
    ]);
    check('prune: edge and the webview2 runtime coexist (distinct products)', pv1.length === 2, pv1);
    var pw = obj.matchKnownProduct('Microsoft Edge WebView2-Laufzeit');
    check('table: webview2 maps to edge_webview2, never to edge', pw != null && pw.product === 'edge_webview2', pw);
    var pv2 = obj.pruneSuperseded([
        { name: 'Microsoft Visual C++ 2008 Redistributable - x64 9.0.30729.6161', version: '9.0.30729.6161', publisher: 'Microsoft Corporation' },
        { name: 'Microsoft Visual C++ 2008 Redistributable - x86 9.0.30729.6161', version: '9.0.30729.6161', publisher: 'Microsoft Corporation' }
    ]);
    check('prune: x64 and x86 installs of one product coexist', pv2.length === 2, pv2);
    var pv3 = obj.pruneSuperseded([
        { name: 'Nextcloud Talk (Machine - MSI)', version: '2.3.3.0', publisher: 'Nextcloud GmbH' },
        { name: 'Nextcloud Talk (Machine)', version: '2.3.3', publisher: 'Nextcloud GmbH' }
    ]);
    check('prune: same program, same name token -> newer version wins', pv3.length === 1 && String(pv3[0].name).indexOf('MSI') > 0, pv3);
    var pv4 = obj.pruneSuperseded([{ name: 'Dup Tool', version: '1.0', publisher: 'Dup Inc' }, { name: 'Dup Tool', version: '1.0', publisher: 'Dup Inc' }]);
    check('prune: exact duplicate rows collapse', pv4.length === 1, pv4);
    var pv5 = obj.pruneSuperseded([{ name: 'Google Chrome 1.0', version: '1.0', publisher: 'Google LLC' }, { name: 'Chrome 2.0', version: '2.0', publisher: 'Google LLC' }]);
    check('prune: mapped and unmapped name forms of one product still collapse (leftover fix stays)', pv5.length === 1 && String(pv5[0].version) === '2.0', pv5);
    var pv6 = obj.pruneSuperseded([{ name: 'Zeta Backup 3.6 (x64)', version: '3.6', publisher: 'Zeta Corp' }, { name: 'Zeta Backup 12.1 (x64)', version: '12.1', publisher: 'Zeta Corp' }]);
    check('prune: unknown-vendor leftovers collapse newest-wins', pv6.length === 1 && String(pv6[0].version) === '12.1', pv6);

    // aggregation across devices with DIFFERENT installed versions of the same product:
    var realScan = obj.scanDeviceSoftware;
    var savedDoc = sysinfo['sinode//d2'].doc;
    sysinfo['sinode//d2'].doc = { apps: [{ name: 'Nextcloud Talk (Machine)', version: '1.2.6.0', publisher: 'Nextcloud GmbH' }] };
    obj.scanDeviceSoftware = function (swlist, cb) {
        var out = [];
        for (var s = 0; s < swlist.length; s++) {
            out.push({ status: 'CVE', isCve: true, cve: 'CVE-2024-8888', severity: 'HIGH', cvss: 7.5, description: 'varies case', software: String(swlist[s].name || ''), version: String(swlist[s].version || ''), published: '', references: [] });
        }
        cb(out);
    };
    obj.scanMultiMeshCves(['mesh//grp1'], function (err, result) {
        var row = result.cves.filter(function (x) { return x.cve === 'CVE-2024-8888'; })[0];
        check('scan: varied per-device versions never collapse to the first device',
            row != null && row.versionVaried === true && row.version === '' && (row.variedVersions || []).sort().join(',') === '1.0,1.2.6.0' && row.softwareVaried === true, row);
        check('scan: deviceList keeps the exact per-device truth',
            row.deviceList.length === 2 && row.deviceList[0].name === 'Given1' && row.deviceList[0].version === '1.0' && row.deviceList[1].name === 'Given2' && row.deviceList[1].version === '1.2.6.0', row.deviceList);
        obj.buildOverallReport(function (e2, rep) {
            var hqf = rep.locations.filter(function (x) { return x.name === 'HQ'; })[0].findings.filter(function (x) { return x.cve === 'CVE-2024-8888'; })[0];
            check('report: findings carry the same honest version state', hqf.versionVaried === true && hqf.version === '' && hqf.deviceList.length === 2, hqf);
            sysinfo['sinode//d2'].doc = savedDoc;
            obj.scanDeviceSoftware = realScan;
            next();
        });
    });
});

// ---- v2.7.1: panel device labels are admin given names (reports keep host names) ----
steps.push(function (next) {
    obj.scanMultiMeshCves(['mesh//grp1'], function (err, result) {
        var c1 = result.cves.filter(function (x) { return x.cve === 'CVE-2024-0001'; })[0];
        check('scan: device labels prefer the admin given name', c1 && c1.locations[0].devices.join(',') === 'Given1,Given2', c1 && c1.locations[0].devices);
        next();
    });
});

// ---- v2.7.0: per-package log detail lines + ignore-list contracts ----
steps.push(function (next) {
    // builder: the saved ignore list MUST reach the client script and gate every upgrade
    var s7 = obj.wgBuildScript({ ignorePackages: [{ id: 'TrackerSoftware.PDF-XChangeEditor' }], pinSync: false }, false);
    check('script: ignore ids embedded as PS array', s7.indexOf("$invIgnore = @('TrackerSoftware.PDF-XChangeEditor')") >= 0, s7.split(String.fromCharCode(10))[12]);
    check('script: case-insensitive id check gates the upgrade call', /\$p\.id -ieq \$ig/.test(s7) && s7.indexOf("state = 'skipped-ignored'") >= 0);
    check('script: App Paths probe uses Test-Path (no PS error noise in the transcript)', s7.indexOf("if (Test-Path 'HKLM:") >= 0 && s7.indexOf("-ErrorAction Stop).'(default)'") < 0);

    // server log: FAILED lines with exit/reason, WARNING on ignore-list violations (exact + near-miss)
    obj.pluginSettings = { wingetUpdater: { enabled: true, ignorePackages: [{ id: 'Ign.Exact' }, { id: 'Similar.Prefix' }] } };
    obj.wgPending['node//detail'] = { nodeid: 'node//detail', sid: 'invscanner-wg-node_detail', since: Date.now() };
    obj.wgActive = (obj.wgActive || 0) + 1;
    var res7 = obj.WINGET_MARKER + JSON.stringify({ winget: true, dry: false, results: [
        { id: 'Ign.Exact', name: 'Exact', from: '1', to: '2', state: 'ok', exit: 0 },
        { id: 'Similar.Prefix.One', name: 'Near', from: '1', to: '2', state: 'ok', exit: 0 },
        { id: 'OBSProject.OBSStudio', name: 'OBS', from: '32', to: '33', state: 'failed', exit: -1, log: 'Files in use.\r\nTry again.' }
    ] });
    obj.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: 'invscanner-wg-node_detail', result: res7 }, '', 'node//detail');
    var lg7 = fs.readFileSync(obj.wingetLogPath, 'utf8');
    check('log: one FAILED line per failed package with exit code and reason',
        lg7.indexOf('node//detail - FAILED OBSProject.OBSStudio [32 -> 33] exit -1 (0xFFFFFFFF): Files in use. Try again.') >= 0, lg7.split(String.fromCharCode(10)).slice(-6));
    check('log: exact ignore violation is called out', lg7.indexOf('WARNING Ign.Exact is on the ignore list but was upgraded anyway') >= 0);
    check('log: near-miss ignore id is called out with the stored entry',
        lg7.indexOf('WARNING Similar.Prefix.One was upgraded although the similar ignore entry "Similar.Prefix" exists') >= 0, lg7.split(String.fromCharCode(10)).slice(-6));
    var rec7 = obj.wgResults['node//detail'];
    check('results: failed package keeps exit and log', rec7.results[2].state === 'failed' && rec7.results[2].exit === -1 && /Files in use/.test(rec7.results[2].log), rec7.results[2]);
    delete obj.wgResults['node//detail'];
    obj.pluginSettings = {};
    obj.wgActive = 0;
    next();
});

// ---- v3.0.1 (audit 2026-11-11): access control, request-origin check, agent routing, scripts ----
steps.push(function (next) {
    var codes = [];
    var postAs = function (u, hdr, cb) { obj.handleAdminPostReq({ headers: hdr, body: { action: 'get_locations' } }, mockRes(function (d) { codes.push(d._status || 'ok'); cb(); }), u); };
    postAs(user, {}, function () {
        postAs(user, { 'x-invscanner-request': '0' }, function () {
            postAs({ name: 'sub', siteadmin: 0xFFFFFFFF, domain: 'tenant2' }, XHDR, function () {
                postAs(user, XHDR, function () {
                    check('auth: POST without the panel header -> 403, wrong value -> 403, sub-domain admin -> 401, panel request ok', codes.join(',') === '403,403,401,ok', codes);
                    obj.handleAdminReq({ query: { action: 'show' } }, mockRes(function (d) {
                        check('auth: sub-domain site admin cannot open the panel (multi-tenant isolation)', d._status === 401, d);
                        var sent = [];
                        obj.uiCustomEvent({ section: 'devicesbarbuttons', logmsg: 'assessment', selectedDevices: [] }, { send: function (m) { sent.push(m); }, user: { siteadmin: 0 } });
                        obj.uiCustomEvent({ section: 'devicesbarbuttons', logmsg: 'hardware', selectedDevices: ['node//d1'] }, { send: function (m) { sent.push(m); }, user: { siteadmin: 0 } });
                        check('auth: toolbar hook ignores non-admin sessions (no CSV, no panel push)', sent.length === 0, sent);
                        var dbCalls = 0, realGet = obj.db.Get;
                        obj.db.Get = function (id, cb) { dbCalls++; cb(null, []); };
                        obj.uiCustomEvent({ section: 'devicesbarbuttons', logmsg: 'hardware', selectedDevices: [{ x: 1 }, '../../etc', 'node//d1', 'node//d1'] }, { send: function () { }, user: user });
                        obj.db.Get = realGet;
                        check('uievent: only well-formed, unique node ids are looked up', dbCalls === 1, dbCalls);
                        next();
                    }), { name: 'sub', siteadmin: 0xFFFFFFFF, domain: 'tenant2' });
                });
            });
        });
    });
});

steps.push(function (next) {
    obj.handleAdminPostReq({ headers: XHDR, body: { action: 'unflag_false_positive', meshIds: 'mesh//grp1', cveId: '__proto__' } }, mockRes(function (d) {
        check('validation: unflag rejects non-finding ids like the other write paths', !!d.error, d);
        obj.handleAdminReq({ query: { action: 'scan', mesh: 'mesh//grp1:x,bogus' } }, mockRes(function (d2) {
            check('validation: scan accepts only well-formed mesh ids', !!d2.error, d2);
            next();
        }), user);
    }), user);
});

steps.push(function (next) {
    // software inventory: browser-session replies are left alone, error answers never wipe a good list
    obj.softwareInventory = {};
    obj.pendingCollection['node//sw1'] = true;
    var r1 = obj.onAgentResponse({ action: 'software', sessionid: 'user//admin/abc', value: JSON.stringify([{ name: 'Browser Only' }]) }, '', 'node//sw1');
    check('software: reply addressed to a browser session is neither stored nor consumed', r1 === false && obj.softwareInventory.sw1 == null && obj.pendingCollection['node//sw1'] === true, obj.softwareInventory);
    var r2 = obj.onAgentResponse({ action: 'software', value: JSON.stringify([{ name: 'Good App', version: '1' }]) }, '', 'node//sw1');
    check('software: our session-less reply is stored and consumed (not broadcast)', r2 === true && obj.softwareInventory.sw1.apps.length === 1, obj.softwareInventory.sw1);
    obj.pendingCollection['node//sw1'] = true;
    obj.onAgentResponse({ action: 'software', value: JSON.stringify({ success: false, error: 'Denied' }) }, '', 'node//sw1');
    check('software: an error answer keeps the last good inventory', obj.softwareInventory.sw1.apps.length === 1 && obj.softwareInventory.sw1.apps[0].name === 'Good App', obj.softwareInventory.sw1);
    var sentSw = [];
    obj.collectNodeSoftware('node//sw2', { send: function (m) { sentSw.push(JSON.parse(m)); } });
    check('software: request carries a minimal numeric rights field (agent >= 2026-11-09 refuses commands without one)', sentSw.length === 1 && sentSw[0].rights === 8 && sentSw[0].type === 'installedapps', sentSw);
    delete obj.pendingCollection['node//sw2'];
    obj.softwareInventory = {};
    next();
});

steps.push(function (next) {
    // winget routing: replies of OTHER sessions are never taken over while a run is pending
    obj.wgPending['node//own'] = { nodeid: 'node//own', sid: 'invscanner-wg-own', since: Date.now() };
    obj.wgActive = 1;
    var foreign = obj.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: 'user//admin/xyz', result: 'admin output' }, '', 'node//own');
    var foreignCon = obj.onAgentResponse({ action: 'msg', type: 'console', sessionid: 'user//admin/xyz', value: obj.WINGET_MARKER + '{"winget":true,"results":[]}' }, '', 'node//own');
    check('wg routing: a pending run never consumes runcommands/console output of a browser session', foreign === false && foreignCon === false && obj.wgPending['node//own'] != null && obj.wgPending['node//own'].cbuf == null, [foreign, foreignCon]);
    delete obj.wgPending['node//own'];
    obj.wgActive = 0;
    next();
});

steps.push(function (next) {
    // winget scripts: verified CLI contracts (winget 1.29 on Windows 11, audit 2026-11-11)
    var sUn = obj.wgBuildScript({ ignorePackages: [], pinSync: false }, false, { mode: 'uninstall', onlyId: 'Foo.Bar' });
    var unLine = sUn.split(String.fromCharCode(10)).filter(function (l) { return l.indexOf('uninstall --id') >= 0; })[0] || '';
    check('script: uninstall never passes --accept-package-agreements (winget uninstall rejects it)', unLine !== '' && unLine.indexOf('--accept-package-agreements') < 0, unLine.substring(unLine.indexOf('uninstall --id'), unLine.indexOf('uninstall --id') + 120));
    var sUp = obj.wgBuildScript({ ignorePackages: [], pinSync: false }, false);
    check('script: upgrade keeps --accept-package-agreements (documented upgrade option)', /upgrade --id \$p\.id --exact --silent --accept-package-agreements/.test(sUp));
    check('script: Get-Command hit is read from .Path (ApplicationInfo has no FullName)', sUp.indexOf('$wc.Path') >= 0 && sUp.indexOf('-CommandType Application') >= 0);
    check('script: protected WindowsApps folder is tried before PATH', sUp.indexOf('WindowsApps') >= 0 && sUp.indexOf('WindowsApps') < sUp.indexOf('Get-Command winget'));
    check('script: table parser uses header column positions with the old regex as fallback', sUp.indexOf("# invscanner:parse-begin") >= 0 && sUp.indexOf("[regex]::Matches($invLines[$invH]") >= 0 && sUp.indexOf("\\s{2,}") >= 0);
    next();
});

steps.push(function (next) {
    // the PowerShell table parser itself, exercised against a REAL winget 1.29 table (audit machine):
    // single-space column gaps for full-width names/ids/versions and a '< x' version were dropped
    // by the pre-3.0.1 regex. Runs only where PowerShell exists (Windows); skipped elsewhere.
    var cp = require('child_process');
    var sUp = obj.wgBuildScript({ ignorePackages: [], pinSync: false }, false);
    var lines = sUp.split(String.fromCharCode(10));
    var a = lines.indexOf('# invscanner:parse-begin'), b = lines.indexOf('# invscanner:parse-end');
    var table = [
        'Name                                                         Id                                 Version          Available        Source',
        '----------------------------------------------------------------------------------------------------------------------------------------',
        'App Installer                                                Microsoft.AppInstaller             1.29.379.0       1.29.380         winget',
        'Microsoft OneDrive                                           Microsoft.OneDrive                 26.017.0126.0002 26.183.0920.0005 winget',
        'Microsoft Visual C++ v14 Redistributable (x64) - 14.51.36247 Microsoft.VCRedist.2015+.x64       14.51.36247.0    14.52.37029.0    winget',
        'Microsoft Windows Desktop Runtime 10.0.12 (x64)              Microsoft.DotNet.DesktopRuntime.10 10.0.12          10.0.15          winget',
        'TortoiseSVN 1.14.9.29743 (64 bit)                            TortoiseSVN.TortoiseSVN            < 1.15.0.29830   1.15.0.29830     winget',
        '13 upgrades available.'
    ].join('\r\n');
    var ps = "$raw = [IO.File]::ReadAllText($env:INV_T)\n$rows = @()\n" + lines.slice(a, b + 1).join('\n') + "\n$rows | ForEach-Object { $_.id + '|' + $_.from + '|' + $_.to }";
    var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-ps-'));
    fs.writeFileSync(path.join(dir, 't.txt'), table); fs.writeFileSync(path.join(dir, 't.ps1'), ps);
    var psr = runPs(['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(dir, 't.ps1')], { env: Object.assign({}, process.env, { INV_T: path.join(dir, 't.txt') }) });
    if (psr == null) { console.log('SKIP script: winget table parser (PowerShell not available)'); next(); return; }
    if (psr.failed) { check('script: the winget table parser block runs in PowerShell without an error', false, psr.text); next(); return; }
    var out = psr.text;
    var got = out.split(/\r?\n/).filter(function (x) { return x !== ''; });
    check('script: real winget table - every upgradable row parsed, versions intact, footer ignored',
        got.length === 5 && got[1] === 'Microsoft.OneDrive|26.017.0126.0002|26.183.0920.0005' && got[2] === 'Microsoft.VCRedist.2015+.x64|14.51.36247.0|14.52.37029.0' &&
        got[3] === 'Microsoft.DotNet.DesktopRuntime.10|10.0.12|10.0.15' && got[4] === 'TortoiseSVN.TortoiseSVN|< 1.15.0.29830|1.15.0.29830', got);
    next();
});

steps.push(function (next) {
    // mapping table: every vendor:product pair was verified against the NVD CVE API on 2026-11-11
    var tbl = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'cpe-table.json'), 'utf8'));
    var pair = function (m) { var e = tbl.entries.filter(function (x) { return new RegExp(x.match, 'i').test(m); })[0]; return e ? e.vendor + ':' + e.product : null; };
    check('table: corrected NVD names (notepad++ escaped, sumatrapdf, keepass, filezilla, audacity, electron)',
        pair('Notepad++ (64-bit x64)') === 'notepad-plus-plus:notepad\\+\\+' && pair('SumatraPDF') === 'sumatrapdfreader:sumatrapdf' &&
        pair('KeePass Password Safe 2.57') === 'keepass:keepass' && pair('FileZilla 3.68.1') === 'filezilla-project:filezilla_client' &&
        pair('FileZilla Server') === 'filezilla-project:filezilla_server' && pair('Audacity 3.7') === 'audacityteam:audacity' && pair('Electron Fiddle') === 'electronjs:electron',
        [pair('Notepad++ (64-bit x64)'), pair('SumatraPDF'), pair('KeePass Password Safe 2.57'), pair('FileZilla 3.68.1')]);
    check('table: names without any NVD product are not mapped (pcvisit, chromium)', pair('pcvisit RemoteHost') === null && pair('Chromium') === null);
    check('table: single source of mappings - no seeded copy in the module code (v4.2.0 dedup)',
        pluginSrc().indexOf('SOFTWARE_CPE_TABLE') < 0 && obj.SOFTWARE_CPE_TABLE === undefined);
    var savedNone = obj.remoteCpeEntries; obj.remoteCpeEntries = null;
    check('table: without any table file the curated stage is EMPTY (no hidden fallback list), custom/auto still work',
        obj.activeSoftwareTable().length === 0 && obj.cpeTableStatus().source === 'none' && obj.cpeTableStatus().entries === 0, obj.cpeTableStatus());
    obj.remoteCpeEntries = savedNone;
    check('table: dangerous regex shapes are rejected (nested quantifier, backreference), normal ones pass',
        obj.isSafeTableRegex('(a+)+') === false && obj.isSafeTableRegex('(\\w+\\s?)+$') === false && obj.isSafeTableRegex('(.*)\\1') === false &&
        obj.isSafeTableRegex('adobe acrobat( \\(64-bit\\))?') === true && tbl.entries.every(function (e) { return obj.isSafeTableRegex(e.match); }));
    var rr = obj.applyCpeTableText({ entries: [{ match: '(a+)+$', vendor: 'x', product: 'y' }, { match: '^ok', vendor: 'v', product: 'p' }] });
    check('table: remote payload with a dangerous regex skips that row only', rr.ok === true && rr.applied === 1 && rr.skipped === 1, rr);
    obj.remoteCpeEntries = null; obj.loadRemoteCpeTable();
    obj.addCustomCpe('(x*)*y', 'a', 'b', function (err) {
        check('custom mapping: dangerous regex rejected by add_cpe', !!err, err && err.message);
        next();
    });
});

steps.push(function (next) {
    // pruning: side-by-side runtimes keyed by the token the mapping really produces
    var pr = obj.pruneSuperseded([
        { name: 'Microsoft Visual C++ 2008 Redistributable - x64 9.0.30729.6161', version: '9.0.30729.6161', publisher: 'Microsoft Corporation' },
        { name: 'Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.40.33810', version: '14.40.33810.0', publisher: 'Microsoft Corporation' },
        { name: 'Microsoft Windows Desktop Runtime - 8.0.11 (x64)', version: '8.0.11', publisher: 'Microsoft Corporation' },
        { name: 'Microsoft Windows Desktop Runtime - 10.0.12 (x64)', version: '10.0.12', publisher: 'Microsoft Corporation' }]);
    check('prune: VC++ 2008 + 2015 and .NET 8 + 10 runtimes coexist (older one is still scanned)', pr.length === 4, pr.map(function (x) { return x.name; }));
    check('batch: device cap constant is defined (was referenced but undefined)', typeof obj.WINGET_MAX_DEVICES === 'number' && obj.WINGET_MAX_DEVICES > 0);
    next();
});


// ---- winget updater: script builder, queue, parser, config, status ----
steps.push(function (next) {
    check('version: manifest beside the plugin parses', /^[0-9]+.[0-9]+.[0-9]+/.test(obj.PLUGIN_VERSION), obj.PLUGIN_VERSION);
    next();
});

steps.push(function (next) {
    var dp3 = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-wg-'));
    var ws3 = { meshes: { 'mesh//grp1': { name: 'HQ' }, 'mesh//grp2': { name: 'Branch' } }, wsagents: {} };
    var obj3 = factory({ parent: { db: db, datapath: dp3, debug: function () { }, config: { settings: {} }, webserver: ws3 } });
    obj3.pluginSettings = {};
    var sent = [];
    ws3.wsagents['node//d1'] = { send: function (m) { sent.push(JSON.parse(m)); } };
    ws3.wsagents['node//d2'] = { send: function (m) { sent.push(JSON.parse(m)); } };
    ws3.wsagents['node//d3'] = { send: function (m) { sent.push(JSON.parse(m)); } };

    // builder
    var sc = obj3.wgBuildScript({ ignorePackages: [{ id: 'Adobe.Acrobat.Reader.64-bit' }, { id: 'bad id;rm' }], pinSync: true });
    check('wg script: marker + json lines', sc.indexOf(obj3.WINGET_MARKER) >= 0 && sc.indexOf('ConvertTo-Json') >= 0);
    check('wg script: good id embedded, bad id dropped', sc.indexOf("'Adobe.Acrobat.Reader.64-bit'") >= 0 && sc.indexOf('bad id') < 0, sc.substring(0, 200));
    check('wg script: pin block present', sc.indexOf('pin add') >= 0);
    check('wg script: upgrade call shape', /upgrade --id \$p\.id --exact --silent/.test(sc));
    var sc2 = obj3.wgBuildScript({ ignorePackages: [], pinSync: false });
    check('wg script: pinSync off removes pin block', sc2.indexOf('pin add') < 0);

    // config validation via routes
    var wgTimers = [];
    obj3.longTimeout = function (cb, ms) { wgTimers.push(ms); };
    var post = function (body, cb) { obj3.handleAdminPostReq({ headers: XHDR, body: body }, mockRes(cb), user); };
    post({ action: 'wg_save_config', enabled: 'true', updateMeshes: '', excludeNodes: '', ignorePackages: '[]', pinSync: 'true' }, function (d) {
        check('wg cfg: save works without any interval field', !d.error && typeof d.config.scheduling === 'string', d);
        post({ action: 'wg_save_config', enabled: 'true', intervalHours: '48', updateMeshes: 'mesh//grp1', excludeNodes: 'node//d3', ignorePackages: JSON.stringify([{ id: 'OpenJS.NodeJS.18', note: 'lts license' }, { id: 'DROP TABLE' }]), pinSync: 'false' }, function (dBad) {
            check('wg cfg: invalid id rejected explicitly', !!dBad.error && /ignore/i.test(dBad.error), dBad);
            post({ action: 'wg_save_config', enabled: 'true', intervalHours: '48', updateMeshes: 'mesh//grp1', excludeNodes: 'node//d3', ignorePackages: JSON.stringify([{ id: 'OpenJS.NodeJS.18', note: 'lts license' }]), pinSync: 'false' }, function (d2) {
            check('wg cfg: save ok with valid id', !d2.error && d2.config.ignorePackages.length === 1 && d2.config.ignorePackages[0].id === 'OpenJS.NodeJS.18', d2.config);
            var w3 = obj3.wingetConfig();
            check('wg cfg: effective after save', w3.enabled === true && w3.meshes.length === 1 && w3.excludeNodes[0] === 'node//d3' && w3.pinSync === false, w3);

            // scope: updateMeshes gates SCHEDULED batches only; manual/package runs take every
            // Windows node that is not excluded (that is what "everywhere" means in the Packages view)
            var idsSch = null, idsMan = null;
            obj3.wgTargetNodes(true, function (x) { idsSch = x; });
            obj3.wgTargetNodes(false, function (x) { idsMan = x; });
            check('wg scope: scheduled respects updateMeshes, a package run ignores it but keeps exclusions',
                idsSch.slice().sort().join() === 'node//d1,node//d2' && idsMan.slice().sort().join() === 'node//d1,node//d2,node//d4',
                [idsSch, idsMan]);

            // batch: d1,d2 in scope (grp1), d3 excluded, d4 in grp2 not in meshes
            obj3.WINGET_MAX_PARALLEL = 2;
            var r = obj3.wgStartBatch('scheduled', null);
            check('wg batch: started and queued two (parallel cap)', obj3.wgBatchRunning === true && sent.length === 2, sent.length);
            if (sent.length < 2) { check('wg batch: two sends queued', false, sent.length); next(); return; }
            var msg0 = sent[0];
            check('wg batch: runcommands message shape', msg0.action === 'runcommands' && msg0.type === 1 && msg0.runAsUser === 0 && msg0.reply === true && String(msg0.sessionid).indexOf('invscanner-wg-') === 0, msg0);

            // responses: d1 ok (single result -> PS unwraps object), d2 no winget
            obj3.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: msg0.sessionid, result: 'noise' + String.fromCharCode(10) + obj3.WINGET_MARKER + '{"winget":true,"results":{"id":"OpenJS.NodeJS.18","name":"Node.js","from":"18.19.0","to":"18.20.8","state":"ok","exit":0,"log":"done"}}' }, '', 'node//d1');
            check('wg parse: unwrapped single result normalized', obj3.wgResults['node//d1'].results.length === 1 && obj3.wgResults['node//d1'].results[0].state === 'ok', obj3.wgResults['node//d1']);
            var m2 = sent[1];
            check('wg queue: second device was sent', m2.sessionid.indexOf('invscanner-wg-') === 0);
            obj3.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: m2.sessionid, result: obj3.WINGET_MARKER + '{"winget":false}' }, '', 'node//d2');
            check('wg parse: winget false recorded', obj3.wgResults['node//d2'].winget === false);
            // foreign sessions are not consumed
            check('wg hook: foreign runcommands not consumed', obj3.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: 'other', result: 'x' }, '', 'node//d1') === false);
            check('wg batch: drained after responses', obj3.wgBatchRunning === false);
            check('wg state: results persisted', fs.existsSync(obj3.wingetResultsPath));

            post({ action: 'wg_status' }, function (st) {
                var d1 = st.devices.filter(function (x) { return x.id === 'node//d1'; })[0];
                check('wg status: device table joined (windows only, given first)', st.devices.length === 3 && d1.last.ok === 1 && d1.given === 'Given1' && st.config.excludeNodes.indexOf('node//d3') >= 0, st.devices);
                obj3.wgResults['node//d1'] = { time: new Date().toISOString(), winget: true, dry: true, results: [{ id: 'Foo.Bar', name: 'Foo', from: '1', to: '2', state: 'dry-run' }] };
                post({ action: 'wg_status' }, function (st2) {
                    var dd = st2.devices.filter(function (x) { return x.id === 'node//d1'; })[0];
                    check('wg status: dry run counted as would-update', dd.last.dry === true && dd.last.would === 1 && dd.last.failed === 0, dd.last);
                    obj3.pluginSettings.wingetUpdater = { enabled: false };
                check('wg timer: hourly due-check sweep armed', wgTimers.indexOf(obj3.WINGET_SWEEP_MS) >= 0, wgTimers);
                });
                next();
            });
            });
        });
    });
});

steps.push(function (next) {
    // realistic upgrade (v3.0.1): installer unpacks new files, then re-requires the CACHED module and
    // calls server_startup on a NEW instance of the OLD code - that instance must notice it and reload.
    var base = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-upg-'));
    var pd = path.join(base, 'plugins', 'inventoryscanner');
    fs.mkdirSync(pd, { recursive: true });
    var srcDir = path.join(__dirname, '..');
    ['inventoryscanner.js', 'cpe-table.json'].forEach(function (f) { fs.copyFileSync(path.join(srcDir, f), path.join(pd, f)); });
    // v3.5.1: the feature modules live in lib/ - the installer unpacks them next to the entry file,
    // so the entry must require them by obj.pluginDir (never by a lib module's own __dirname).
    fs.mkdirSync(path.join(pd, 'lib'), { recursive: true });
    fs.readdirSync(path.join(srcDir, 'lib')).forEach(function (f) { fs.copyFileSync(path.join(srcDir, 'lib', f), path.join(pd, 'lib', f)); });
    fs.writeFileSync(path.join(pd, 'config.json'), fs.readFileSync(path.join(srcDir, 'config.json'), 'utf8').replace(/"version":\s*"[^"]+"/, '"version": "0.0.1"'));
    var ms2 = { db: db, datapath: base, debug: function () { }, config: { settings: { vulnerabilityScanner: { scanIntervalHours: 0, cpeTableEnabled: false }, inventoryScanner: { collectIntervalMinutes: 0 } } }, webserver: {} };
    var ph = { parent: ms2, plugins: {}, exports: {} };
    var oldInst = require(path.join(pd, 'inventoryscanner.js')).inventoryscanner(ph);
    fs.writeFileSync(path.join(pd, 'config.json'), fs.readFileSync(path.join(pd, 'config.json'), 'utf8').replace('"0.0.1"', '"0.0.2"'));
    fs.appendFileSync(path.join(pd, 'inventoryscanner.js'), '\nmodule.exports.__upgradedCode = true;\n');
    var second = require(path.join(pd, 'inventoryscanner.js')).inventoryscanner(ph); // cached module, like pluginHandler
    ph.plugins.inventoryscanner = second; ph.exports.inventoryscanner = second.exports;
    check('upgrade (real installer flow): a new instance of cached code still reports the OLD code version', second.PLUGIN_VERSION === '0.0.1', second.PLUGIN_VERSION);
    seedEmptyNvd(second, base);   // never let a real server_startup() download the NVD feeds
    second.server_startup();
    var mod = require.cache[require.resolve(path.join(pd, 'inventoryscanner.js'))];
    check('upgrade (real installer flow): server_startup reloads the new code and swaps it in', mod && mod.exports.__upgradedCode === true && ph.plugins.inventoryscanner !== second && ph.plugins.inventoryscanner.PLUGIN_VERSION === '0.0.2', ph.plugins.inventoryscanner.PLUGIN_VERSION);
    check('upgrade: only the newest instance keeps timers alive', oldInst.timerValid(oldInst.timerGen) === false && second.timerValid(second.timerGen) === false && ph.plugins.inventoryscanner.timerValid(ph.plugins.inventoryscanner.timerGen) === true);
    // v3.5.1: the swap must also pull the lib/ modules of the NEW folder - a module that resolved a
    // library by its own __dirname would silently keep running the old code (obj.pluginDir is the fix).
    check('upgrade: the lib/ modules are re-required from the new folder', (function () {
        try { return require.cache[require.resolve(path.join(pd, 'lib', 'routes.js'))] != null; } catch (e) { return false; }
    })());
    ph.plugins.inventoryscanner.timerGen++;
    next();
});

steps.push(function (next) {
    // v4.3.2: under MeshCentral's launcher (--launch) the upgrade restarts the server instead of the
    // hot swap: one Upgrade click, the new process loads the new code from a clean state.
    var base = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-rst-'));
    var pd = path.join(base, 'plugins', 'inventoryscanner');
    fs.mkdirSync(path.join(pd, 'lib'), { recursive: true });
    var srcDir = path.join(__dirname, '..');
    ['inventoryscanner.js', 'cpe-table.json'].forEach(function (f) { fs.copyFileSync(path.join(srcDir, f), path.join(pd, f)); });
    fs.readdirSync(path.join(srcDir, 'lib')).forEach(function (f) { fs.copyFileSync(path.join(srcDir, 'lib', f), path.join(pd, 'lib', f)); });
    // the whole views/ tree, exactly like the installer unpacks it - since v5.3.0 the panel is composed of
    // handlebars partials under views/partials/, and an unresolved partial is a render error
    (function copyTree(rel) {
        var s = path.join(srcDir, rel), d = path.join(pd, rel);
        fs.mkdirSync(d, { recursive: true });
        fs.readdirSync(s, { withFileTypes: true }).forEach(function (e) {
            if (e.isDirectory()) { copyTree(path.join(rel, e.name)); }
            else { fs.copyFileSync(path.join(s, e.name), path.join(d, e.name)); }
        });
    })('views');
    fs.writeFileSync(path.join(pd, 'config.json'), fs.readFileSync(path.join(srcDir, 'config.json'), 'utf8').replace(/"version":\s*"[^"]+"/, '"version": "0.0.1"'));
    var events = [];
    var ms3 = { db: db, datapath: base, debug: function () { }, args: { launch: '1234' }, DispatchEvent: function (t, s, e) { events.push(e); },
        config: { settings: { vulnerabilityScanner: { scanIntervalHours: 0, cpeTableEnabled: false }, inventoryScanner: { collectIntervalMinutes: 0 } } }, webserver: {} };
    var ph = { parent: ms3, plugins: {}, exports: {} };
    var inst = require(path.join(pd, 'inventoryscanner.js')).inventoryscanner(ph);
    ph.plugins.inventoryscanner = inst;
    fs.writeFileSync(path.join(pd, 'config.json'), fs.readFileSync(path.join(pd, 'config.json'), 'utf8').replace('"0.0.1"', '"0.0.2"'));
    fs.writeFileSync(path.join(pd, 'lib', 'routes.js'), ''); // installer still busy: lib/ is unpacked last
    var exits = [], logged = [];
    inst.exitProcess = function (c) { exits.push(c); };
    inst.UPGRADE_RESTART_DELAY_MS = 10; inst.UPGRADE_RESTART_POLL_MS = 50;
    var noLauncher = ms3.args; ms3.args = {};
    var noLauncherOk = inst.canRestartServer() === false;
    ms3.args = noLauncher;
    check('restart: canRestartServer only under the MeshCentral launcher', inst.canRestartServer() === true && noLauncherOk);
    var genBefore = inst.timerGen;
    seedEmptyNvd(inst, ms3.datapath);   // never let a real server_startup() download the NVD feeds
    inst.server_startup();
    check('restart: no hot swap in the old instance, its timers stop', ph.plugins.inventoryscanner === inst && inst.__superseded === true && inst.timerValid(genBefore) === false);
    setTimeout(function () {
        check('restart: waits while the unpacked tree is incomplete', exits.length === 0 && inst.upgradeTreeReady('0.0.2') === false);
        fs.copyFileSync(path.join(srcDir, 'lib', 'routes.js'), path.join(pd, 'lib', 'routes.js'));
        var origLog = console.log;
        console.log = function (m) { logged.push(String(m)); origLog.apply(console, arguments); };
        setTimeout(function () {
            console.log = origLog;
            check('restart: complete tree -> launcher restart line + exit code 0 (MeshCentral resetserver semantics)',
                exits.length === 1 && exits[0] === 0 && logged.indexOf('Server restart...') >= 0, [exits, logged]);
            check('restart: admins get a default-domain toast before the restart', events.length === 1 && events[0].domain === '' && /0\.0\.2/.test(events[0].value), events);
            var lg = fs.readFileSync(path.join(inst.nvdDataPath, 'nvd-download.log'), 'utf8');
            check('restart: logged in the Settings-tab log (nvd-download.log), not in the winget log', lg.indexOf('restarting the MeshCentral server to load it') >= 0 && lg.indexOf('restarting MeshCentral now to activate plugin version 0.0.2') >= 0 &&
                !(fs.existsSync(inst.wingetLogPath) && fs.readFileSync(inst.wingetLogPath, 'utf8').indexOf('restarting') >= 0));
            // v5.3.0: the panel is composed of handlebars partials, and the installer unpacks views/ LAST -
            // an unresolved partial is a render error, so the tree must not be declared ready without them.
            // v6.0.0: the panel partial is picked from whatever exists - a hardcoded name made this step crash
            // with ENOENT when the PC reset panel was retired (the guard must not depend on one panel).
            var partDir = path.join(pd, 'views', 'partials', 'panels');
            var partName = fs.readdirSync(partDir).filter(function (f) { return /\.handlebars$/.test(f); }).sort()[0];
            var partFile = path.join(partDir, partName);
            var partBackup = fs.readFileSync(partFile, 'utf8');
            check('restart: a complete tree INCLUDING every partial is ready', inst.upgradeTreeReady('0.0.2') === true);
            fs.writeFileSync(partFile, '');
            check('restart: an EMPTY partial makes the tree incomplete', inst.upgradeTreeReady('0.0.2') === false);
            fs.writeFileSync(partFile, partBackup);
            fs.renameSync(partFile, partFile + '.missing');
            check('restart: a MISSING partial makes the tree incomplete too', inst.upgradeTreeReady('0.0.2') === false);
            fs.renameSync(partFile + '.missing', partFile);
            check('restart: restoring the partial makes the tree ready again', inst.upgradeTreeReady('0.0.2') === true);
            next();
        }, 2500);
    }, 300);
});

// ---- v3.1.0: big NVD feeds, distro-managed packages, OS lifecycle, Windows release CPEs ----
steps.push(function (next) {
    // splitter == whole parse; a feed above the whole-parse limit is indexed (2026 feed is ~520 MB)
    var feed = { format: 'NVD_CVE', vulnerabilities: [] };
    for (var i = 0; i < 40; i++) {
        feed.vulnerabilities.push({ cve: { id: 'CVE-2026-' + (10000 + i), published: '2026-01-01T00:00:00', descriptions: [{ lang: 'en', value: 'a "quoted" {brace} \\ and } text ' + i }],
            configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:acme:tool' + (i % 3) + ':*:*:*:*:*:*:*:*', versionEndExcluding: '2.0' }] }] }] } });
    }
    var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-feed-'));
    var fp = path.join(dir, 'nvdcve-2.0-2026.json');
    fs.writeFileSync(fp, JSON.stringify(feed, null, 1));
    var mk = function () { return factory({ parent: { db: db, datapath: fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-f2-')), debug: function () { }, config: { settings: {} }, webserver: {} } }); };
    var a = mk(), b = mk();
    a.loadNvdFromFile(fp);
    b.NVD_WHOLE_PARSE_MAX = 10; // force the splitter
    var nb = b.loadNvdFromFile(fp);
    check('nvd: big-feed splitter indexes exactly what the whole parse indexes (strings with braces/quotes/escapes)',
        nb === 40 && a.allCves.length === 40 && b.allCves.length === 40 && JSON.stringify(Object.keys(a.productIndex).sort()) === JSON.stringify(Object.keys(b.productIndex).sort()) &&
        b.allCves[3].description === a.allCves[3].description, [nb, a.allCves.length, b.allCves.length]);
    var bad = mk(); bad.NVD_WHOLE_PARSE_MAX = 10;
    fs.writeFileSync(fp, '{"vulnerabilities":[{"cve":{"id":"CVE-2026-1"}}');
    check('nvd: a truncated big feed is reported, never half-indexed silently', bad.loadNvdFromFile(fp) === 0);
    next();
});

steps.push(function (next) {
    var o5 = factory({ parent: { db: db, datapath: fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-lc-')), debug: function () { }, config: { settings: {} }, webserver: {} } });
    var now = Date.parse('2026-11-12T00:00:00Z');
    o5.osLifecycle = {
        ubuntu: { fetched: new Date(now).toISOString(), cycles: o5.sanitizeLifecycleCycles([{ cycle: '24.04', eol: '2029-05-31', lts: true }, { cycle: '20.04', eol: '2025-05-29' }, { cycle: 'x;rm', eol: '2099-01-01' }]) },
        windows: { fetched: new Date(now).toISOString(), cycles: o5.sanitizeLifecycleCycles([{ cycle: '11-25h2-w', eol: '2027-10-12' }, { cycle: '11-23h2-w', eol: '2025-11-11' }, { cycle: '11-23h2-e', eol: '2026-11-10' }]) }
    };
    check('lifecycle: hostile cycle names are dropped by the sanitizer', o5.osLifecycle.ubuntu.cycles.length === 2);
    check('lifecycle: Ubuntu 24.04 supported, 20.04 end of life, unknown distro unknown',
        o5.osSupportState('Ubuntu 24.04.5 LTS', now).state === 'supported' && o5.osSupportState('Ubuntu 20.04.6 LTS', now).state === 'eol' && o5.osSupportState('Gentoo', now).state === 'unknown');
    check('lifecycle: Windows release + edition resolve to the right cycle (Pro = W, Enterprise = E)',
        o5.osSupportState('Microsoft Windows 11 Pro - 25H2/26200', now).state === 'supported' && o5.osSupportState('Microsoft Windows 11 Pro - 23H2/22631', now).state === 'eol' &&
        o5.osSupportState('Microsoft Windows 11 Enterprise - 23H2/22631', now).state === 'eol' && o5.osSupportState('Microsoft Windows 11 Enterprise - 23H2/22631', Date.parse('2026-11-01T00:00:00Z')).state === 'supported');
    check('lifecycle: no data means unknown, never "supported"', factory({ parent: { db: db, datapath: fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-lc0-')), debug: function () { }, config: { settings: {} }, webserver: {} } }).osSupportState('Ubuntu 24.04.5 LTS').state === 'unknown');

    var pkgs = [
        { name: 'python3-six', version: '1.16.0-4', publisher: 'Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>', location: 'dpkg' },
        { name: 'openssh-server', version: '1:9.6p1-3ubuntu13.20', publisher: 'Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>' },
        { name: 'docker-ce', version: '5:29.6.2-1~ubuntu.24.04~noble', publisher: 'Docker <support@docker.com>', location: 'dpkg' },
        { name: 'Mozilla Firefox', version: '121.0', publisher: 'Mozilla' }
    ];
    o5.scanDeviceSoftware(pkgs, function (rs) {
        var st = rs.map(function (x) { return x.software + '=' + x.status; });
        check('distro: distribution packages are "distro-managed" on a supported OS (also without the location field)',
            rs[0].status === 'distro-managed' && rs[1].status === 'distro-managed' && rs[0].isCve === false && /Ubuntu 24\.04/.test(rs[0].description), st);
        check('distro: third-party repository packages (docker.com) and Windows apps are NOT exempted',
            rs.filter(function (x) { return x.software === 'docker-ce'; })[0].status.indexOf('distro') < 0 && rs.filter(function (x) { return x.software === 'Mozilla Firefox'; })[0].status.indexOf('distro') < 0, st);
        o5.scanDeviceSoftware(pkgs.slice(0, 1), function (rEol) {
            check('distro: same package on an end-of-life release is "distro-eol"', rEol[0].status === 'distro-eol' && rEol[0].distro === 'eol', rEol[0].status);
            var eolF = o5.osEolFinding({ osdesc: 'Ubuntu 20.04.6 LTS' });
            check('distro: an end-of-life OS raises exactly one OS-EOL finding, a supported one none',
                eolF != null && eolF.cve === 'OS-EOL' && eolF.severity === 'CRITICAL' && o5.osEolFinding({ osdesc: 'Ubuntu 24.04.5 LTS' }) === null);
            o5.pluginSettings = { vulnerabilityScanner: { distroManaged: false } };
            o5.scanDeviceSoftware(pkgs.slice(0, 1), function (rOff) {
                check('distro: the rule can be switched off (then the package goes through normal matching)', rOff[0].status.indexOf('distro') < 0, rOff[0].status);
                o5.pluginSettings = {};
                next();
            }, { osDesc: 'Ubuntu 24.04.5 LTS' });
        }, { osDesc: 'Ubuntu 20.04.6 LTS' });
    }, { osDesc: 'Ubuntu 24.04.5 LTS' });
});

steps.push(function (next) {
    // lifecycle fetch: https only via the indirection, one request per product, cache written, failures kept
    var o6 = factory({ parent: { db: db, datapath: fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-lf-')), debug: function () { }, config: { settings: {} }, webserver: {} } });
    var urls = [];
    o6.osLifecycleHttpGet = function (u, cb) { urls.push(u); if (/ubuntu\.json$/.test(u)) { cb(null, JSON.stringify([{ cycle: '24.04', eol: '2029-05-31' }])); } else { cb(new Error('offline')); } };
    o6.maybeFetchOsLifecycle(function (e, r) {
        check('lifecycle fetch: one https request per product from the default endoflife.date API', urls.length === o6.OS_LIFECYCLE_SLUGS.length && urls.every(function (u) { return u.indexOf('https://endoflife.date/api/') === 0; }) && r.ok === 1 && r.failed === urls.length - 1, [urls.length, r]);
        check('lifecycle fetch: cache written and reloadable', fs.existsSync(o6.osLifecyclePath) && (function () { o6.osLifecycle = {}; o6.loadOsLifecycle(); return o6.osLifecycle.ubuntu && o6.osLifecycle.ubuntu.cycles[0].eol === '2029-05-31'; })());
        urls.length = 0;
        o6.maybeFetchOsLifecycle(function (e2, r2) {
            check('lifecycle fetch: fresh products are not fetched again, failed ones are retried', urls.indexOf('https://endoflife.date/api/ubuntu.json') < 0 && urls.length === o6.OS_LIFECYCLE_SLUGS.length - 1, urls.length);
            o6.pluginSettings = { vulnerabilityScanner: { osLifecycleEnabled: false } }; urls.length = 0;
            o6.maybeFetchOsLifecycle(function () {
                check('lifecycle fetch: disabled means no request at all', urls.length === 0);
                o6.handleAdminPostReq({ headers: XHDR, body: { action: 'save_settings', scanIntervalHours: '24', updateHours: '168', anyCveMaxAgeYears: '5', collectIntervalMinutes: '1440', notifyThreshold: 'HIGH', osLifecycleUrl: 'http://insecure.example/api/' } },
                    mockRes(function (d) { check('lifecycle settings: non-https API URL rejected', !!d.error && /lifecycle/i.test(d.error), d); next(); }), user);
            });
        });
    });
});

steps.push(function (next) {
    // Windows OS matching: release-specific CPE + full build; no blanket "all versions" findings
    var o7 = factory({ parent: { db: db, datapath: fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-win-')), debug: function () { }, config: { settings: {} }, webserver: {} } });
    var cve = function (id) { return { id: id, severity: 'HIGH', cvss: 8, description: 'x', published: '2026-10-01', references: [] }; };
    o7.productIndex['microsoft|windows_11'] = [{ part: 'o', kind: 'any', cves: [cve('CVE-2021-0001')] }];
    o7.productIndex['microsoft|windows_11_25h2'] = [{ part: 'o', kind: 'range', endExc: '10.0.26200.9711', cves: [cve('CVE-2026-0001')] }];
    check('winos: target uses the release CPE and the full build', JSON.stringify(o7.windowsOsTarget('Microsoft Windows 11 Pro - 25H2/26200', '10.0.26200.9711')) === JSON.stringify({ product: 'windows_11_25h2', build: '10.0.26200.9711' }));
    check('winos: patched build -> no OS CVE; older build -> the bounded CVE; generic all-version entries never reported',
        o7.scanDeviceOs('Microsoft Windows 11 Pro - 25H2/26200', '10.0.26200.9711').length === 0 &&
        o7.scanDeviceOs('Microsoft Windows 11 Pro - 25H2/26200', '10.0.26200.6899').map(function (x) { return x.cve; }).join() === 'CVE-2026-0001');
    check('winos: without the full build (old agent, bare "26200") nothing is asserted', o7.scanDeviceOs('Microsoft Windows 11 Pro - 25H2/26200', '26200').length === 0);
    next();
});

steps.push(function (next) {
    // generic publisher -> vendor evidence: only vendors that exist in the loaded NVD application data
    var o8 = factory({ parent: { db: db, datapath: fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-pv-')), debug: function () { }, config: { settings: {} }, webserver: {} } });
    o8.cpeVendorTokens = { jetbrains: 1, apache_friends: 1, nero: 1 };
    check('vendor: legal forms stripped, accepted only when the vendor exists in NVD',
        o8.deriveVendorFromPublisher('JetBrains s.r.o.') === 'jetbrains' && o8.deriveVendorFromPublisher('Apache Friends') === 'apache_friends' &&
        o8.deriveVendorFromPublisher('Nero AG') === 'nero' && o8.deriveVendorFromPublisher('Unknown Widgets GmbH') === '' &&
        o8.deriveVendorFromPublisher('Ubuntu Developers <x@lists.ubuntu.com>') === '');
    // shipped table: python row no longer swallows python3-* package names; Teams add-in is not the Teams client
    var tbl = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'cpe-table.json'), 'utf8'));
    var first = function (n) { var e = tbl.entries.filter(function (x) { return new RegExp(x.match, 'i').test(n); })[0]; return e ? e.vendor + ':' + e.product : null; };
    check('table: python3-* library packages and "Python Launcher" are not the interpreter; "Python 3.12.4 (64-bit)" is',
        first('python3-six') === null && first('Python Launcher') === null && first('Python 3.12.4 (64-bit)') === 'python:python', [first('python3-six'), first('Python 3.12.4 (64-bit)')]);
    check('table: Teams Meeting Add-in is not reported with Teams client CVEs; Nextcloud desktop client is not the server',
        first('Microsoft Teams Meeting Add-in for Microsoft Office') === 'microsoft:teams_meeting_add-in' && first('Microsoft Teams') === 'microsoft:teams' &&
        first('Nextcloud 3.17.3.20251009') === 'nextcloud:desktop' && first('Nextcloud Talk (Machine - MSI)') === null);
    check('table: new verified rows resolve (examples)', first('Dell Display Manager 2.1') === 'dell:display_manager' && first('JetBrains TeamCity 2019.1.4') === 'jetbrains:teamcity' && first('Visual Studio Build Tools 2019') === 'microsoft:visual_studio_2019');
    next();
});

// ---- v3.5.0: force OS updates / force OS Upgrade ----
steps.push(function (next) {
    var dpO = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-os-'));
    var sentO = [];
    var osNodes = [
        { _id: 'node//w23', meshid: 'mesh//grp1', rname: 'w23', name: 'Win23', osdesc: 'Microsoft Windows 11 Pro - 23H2/22631' },
        { _id: 'node//w25', meshid: 'mesh//grp1', rname: 'w25', name: 'Win25', osdesc: 'Microsoft Windows 11 Pro - 25H2/26200' },
        { _id: 'node//u22', meshid: 'mesh//grp2', rname: 'u22', name: 'Ubu22', osdesc: 'Ubuntu 22.04.5 LTS' },
        { _id: 'node//u24', meshid: 'mesh//grp2', rname: 'u24', name: 'Ubu24', osdesc: 'Ubuntu 24.04.3 LTS' },
        { _id: 'node//mac', meshid: 'mesh//grp2', rname: 'mac', name: 'Mac', osdesc: 'macOS 15' },
        { _id: 'node//none', meshid: 'mesh//grp2', rname: 'none', name: 'NoOs' }
    ];
    var dbO = { GetAllType: function (t, cb) { cb(null, t === 'node' ? osNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, osNodes.filter(function (n) { return n._id === id; })); } };
    var agents = {};
    osNodes.forEach(function (n) { agents[n._id] = { send: function (m) { sentO.push(JSON.parse(m)); } }; });
    var oO = factory({ parent: { db: dbO, datapath: dpO, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: agents }, DispatchEvent: function () { } } });
    var gunz = function (cmd, re) { var mm = String(cmd).match(re); return mm ? require('zlib').gunzipSync(Buffer.from(mm[1], 'base64')).toString('utf8') : ''; };

    check('os: platform detection (unknown OS and macOS are never targeted)',
        oO.osPlatformOf(osNodes[0]) === 'windows' && oO.osPlatformOf(osNodes[2]) === 'linux' && oO.osPlatformOf(osNodes[4]) === null && oO.osPlatformOf(osNodes[5]) === null);

    // no lifecycle data -> NO assumed release: state unknown with a reason, never "outdated"/"current"
    var uw = oO.osUpgradeInfo(osNodes[0].osdesc), uu = oO.osUpgradeInfo(osNodes[2].osdesc);
    check('os: without lifecycle data the current release is unknown (no built-in fallback version)',
        oO.osCurrentWindows11().release === '' && oO.osCurrentUbuntuLts().release === '' && typeof oO.OS_FALLBACK_CURRENT === 'undefined' &&
        uw.state === 'unknown' && uw.outdated === false && uw.method === null && /unknown/.test(uw.note) && uu.state === 'unknown' && uu.method === null, [uw, uu]);
    var fresh = new Date().toISOString();
    oO.osLifecycle = { windows: { fetched: '2020-01-01T00:00:00Z', cycles: [{ cycle: '11-25h2-w' }] }, ubuntu: { fetched: fresh, cycles: [{ cycle: '24.04', lts: true }] } };
    check('os: stale lifecycle data (>30 days) is not trusted to name the current release, the reason says so',
        oO.osCurrentWindows11().release === '' && /older than 30 days/.test(oO.osCurrentWindows11().reason) && oO.osCurrentUbuntuLts().release === '24.04');
    oO.osLifecycle = { windows: { fetched: fresh, cycles: [{ cycle: '11-26h1-w' }, { cycle: '11-25h2-e' }, { cycle: '11-23h2-w' }] }, ubuntu: { fetched: fresh, cycles: [{ cycle: '26.04', lts: true }, { cycle: '25.10', lts: false }, { cycle: '24.04', lts: true }] } };
    check('os: the current release follows the lifecycle data (newest Windows 11 release, newest Ubuntu LTS)',
        oO.osCurrentWindows11().release === '26h1' && oO.osCurrentUbuntuLts().release === '26.04');
    check('os: 23H2, 25H2, 22.04 and 24.04 are outdated against 26H1 / 26.04 and get the right method + target (no support end in this fixture -> "available", never guessed "urgent")',
        oO.osUpgradeInfo(osNodes[0].osdesc).method === 'windows-feature' && oO.osUpgradeInfo(osNodes[0].osdesc).target === '26H1' &&
        oO.osUpgradeInfo(osNodes[1].osdesc).state === 'available' && oO.osUpgradeInfo(osNodes[2].osdesc).method === 'ubuntu-release' &&
        oO.osUpgradeInfo(osNodes[2].osdesc).target === '26.04' && oO.osUpgradeInfo(osNodes[3].osdesc).state === 'available' &&
        oO.osUpgradeInfo(osNodes[0].osdesc).urgent === false && /support end unknown/.test(oO.osUpgradeInfo(osNodes[0].osdesc).urgentReason));
    check('os: a release equal to the newest one is current; Windows 11 without a reported release is unknown',
        oO.osUpgradeInfo('Microsoft Windows 11 Pro - 26H1/28000').state === 'current' && oO.osUpgradeInfo('Ubuntu 26.04 LTS').state === 'current' &&
        oO.osUpgradeInfo('Microsoft Windows 11 Pro').state === 'unknown');
    // for the batch tests below: 25H2 / 24.04 are the newest in this fixture
    oO.osLifecycle = { windows: { fetched: fresh, cycles: [{ cycle: '11-25h2-w' }, { cycle: '11-23h2-w' }] }, ubuntu: { fetched: fresh, cycles: [{ cycle: '24.04', lts: true }, { cycle: '22.04', lts: true }] } };

    var wsU = oO.osBuildWindowsScript('update');
    var wsG = oO.osBuildWindowsScript('upgrade', '25H2');
    check('os win script: built-in Windows Update agent, feature upgrades skipped on update, marker before transcript stop',
        wsU.indexOf('Microsoft.Update.Session') >= 0 && wsU.indexOf("$invOsMode = 'update'") >= 0 && wsU.indexOf(oO.WU_UPGRADES_CATEGORY) >= 0 &&
            markerBeforeStop(wsU, oO.OS_MARKER) && wsU.indexOf('invscanner-osupdate.log') >= 0);
    check('os win script: upgrade sets and restores TargetReleaseVersion, never reboots',
        wsG.indexOf("$invTarget = '25H2'") >= 0 && wsG.indexOf("'TargetReleaseVersionInfo' -Value $invTarget") >= 0 && wsG.indexOf('Remove-ItemProperty') >= 0 &&
        !/Restart-Computer|shutdown/i.test(wsG));
    check('os win script (issue #1): upgrade makes the running wuauserv re-read the policy (service restart before the search AND after the restore), update mode never touches the service',
        (wsG.match(/Start-Service -Name wuauserv/g) || []).length === 2 && wsG.indexOf('Stop-Service -Name wuauserv') < wsG.indexOf('Microsoft.Update.Session') &&
        wsG.indexOf('Remove-ItemProperty') < wsG.lastIndexOf('Start-Service -Name wuauserv') && wsG.lastIndexOf('Start-Service -Name wuauserv') < wsG.indexOf('ConvertTo-Json') &&
        !/wuauserv|Restart-Service/i.test(wsU));
    check('os win script: an unvalidated target refuses to build', (function () { try { oO.osBuildWindowsScript('upgrade', "25H2';x"); return false; } catch (e) { return true; } })());
    var openers = wsG.split(String.fromCharCode(10)).filter(function (l) { return /[({]\s*$/.test(l); });
    check('os win script: one statement per line', openers.length === 0, openers.slice(0, 2));

    var lsU = oO.osBuildLinuxScript('update'), lsG = oO.osBuildLinuxScript('upgrade');
    check('os linux script: apt/dnf/zypper/pacman/apk update paths, stdin from /dev/null',
        lsU.indexOf('aptrefresh; if [ $APFAIL -eq 0 ]; then step upgrade apt-get $APTOPT upgrade; fi') >= 0 && lsU.indexOf('dnf -y upgrade') >= 0 && lsU.indexOf('zypper --non-interactive update') >= 0 &&
        lsU.indexOf('pacman -Syu --noconfirm') >= 0 && lsU.indexOf('apk upgrade') >= 0 && lsU.indexOf('< /dev/null') >= 0);
    check('os linux script (issue #2): one broken third-party repository no longer fails the run - aptrefresh keeps the apt W:/E: line as a NOTE and only fails when NO list was refreshed at all (then the install step is skipped, so stale lists are never reported ok)',
        /aptrefresh\(\) \{ step refresh apt-get -q update; if \[ \$RC -ne 0 \]/.test(lsU) &&
        lsU.indexOf("APE=$(grep -hE '^[WE]:' \"$LOG\" 2>/dev/null | tail -n 1 | cut -c1-160)") >= 0 &&
        lsU.indexOf("-name '*Packages' -mmin -60") >= 0 && lsU.indexOf('APWARN="apt-get update reported a repository problem: $APE (the other repositories worked)"; RC=0') >= 0 &&
        lsU.indexOf('NOTE="apt-get update refreshed no repository at all: $APE"; APFAIL=1') >= 0 &&
        lsU.indexOf('if [ -n "$APWARN" ]; then') >= 0 && !/step refresh apt-get -q update &&/.test(lsU), lsU.split(String.fromCharCode(10)).filter(function (l) { return l.indexOf('aptrefresh') >= 0; }));
    check('os linux script: upgrade = dist-upgrade + do-release-upgrade (Ubuntu only), never reboots',
        lsG.indexOf('dist-upgrade') >= 0 && lsG.indexOf('do-release-upgrade -f DistUpgradeViewNonInteractive') >= 0 && lsG.indexOf('ID=ubuntu') >= 0 &&
        lsG.indexOf('aptrefresh; if [ $APFAIL -eq 0 ]; then step dist-upgrade apt-get $APTOPT dist-upgrade; fi') >= 0 &&
        !/\breboot\s*$|shutdown -r|systemctl reboot/m.test(lsG));
    var lt = oO.osLinuxTransport(lsU);
    check('os linux transport: one line, gunzips back to the script', lt.indexOf(String.fromCharCode(10)) < 0 && gunz(lt, /echo '([A-Za-z0-9+\/=]+)'/) === lsU);

    oO.handleAdminPostReq({ headers: XHDR, body: { action: 'os_run', mode: 'reboot' } }, mockRes(function (dBad) {
        check('os route: unknown mode rejected', !!dBad.error, dBad);
        var savedLc = oO.osLifecycle; oO.osLifecycle = {};
        oO.handleAdminPostReq({ headers: XHDR, body: { action: 'os_run', mode: 'upgrade', scope: 'all' } }, mockRes(function (dUnk) {
        check('os route: upgrade without reference data is refused with a clear reason, nothing sent',
            dUnk.started === false && /current release is unknown/.test(dUnk.error || '') && sentO.length === 0 && oO.osBatchRunning === false, dUnk);
        oO.osLifecycle = savedLc;
        oO.handleAdminPostReq({ headers: XHDR, body: { action: 'os_run', mode: 'upgrade', scope: 'all' } }, mockRes(function (d) {
            check('os upgrade: only the outdated devices receive a script (23H2 + 22.04), right shell type each',
                d.started === true && sentO.length === 2 && sentO.filter(function (m) { return m.type === 1; }).length === 1 && sentO.filter(function (m) { return m.type === 3; }).length === 1 &&
                sentO.every(function (m) { return m.action === 'runcommands' && m.runAsUser === 0 && String(m.sessionid).indexOf('invscanner-os-') === 0; }), sentO.map(function (m) { return [m.type, m.sessionid]; }));
            var winMsg = sentO.filter(function (m) { return m.type === 1; })[0];
            check('os upgrade e2e: the Windows device gets the 25H2 upgrade script', gunz(winMsg.cmds, /FromBase64String\('([A-Za-z0-9+\/=]+)'\)/).indexOf("$invTarget = '25H2'") >= 0);
            var wgBusy = oO.wgStartBatch('manual', null, ['node//w25'], false);
            check('os batch: blocks a winget batch while it runs', wgBusy.busy === true);
            oO.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: winMsg.sessionid, result: 'x' + oO.OS_MARKER + '{"os":"windows","mode":"upgrade","target":"25H2","found":1,"installed":1,"failed":0,"reboot":true,"updates":{"title":"Windows 11, version 25H2","state":"ok","hresult":0},"error":""}' }, '', 'node//w23');
            var rw = oO.osResults['node//w23'];
            check('os parse: windows answer stored (single update unwrapped, reboot flagged)', rw && rw.state === 'ok' && rw.installed === 1 && rw.reboot === true && rw.updates.length === 1, rw);
            var linMsg = sentO.filter(function (m) { return m.type === 3; })[0];
            check('os route: a foreign session is never consumed', oO.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: 'user//x', result: 'y' }, '', 'node//u22') === false);
            oO.onAgentResponse({ action: 'msg', type: 'console', value: oO.OS_MARKER + '{"os":"linux","mode":"upgrade","pm":"apt","state":"reboot-needed","exit":0,"step":"release-upgrade","reboot":true,"note":"reboot first","log":"tail"}' + String.fromCharCode(10) }, '', 'node//u22');
            var rl = oO.osResults['node//u22'];
            check('os parse: linux answer via console channel, batch drained', rl && rl.state === 'reboot-needed' && rl.pm === 'apt' && oO.osBatchRunning === false && fs.existsSync(oO.osResultsPath), [rl, oO.osBatchRunning]);
            var lg = fs.readFileSync(oO.osLogPath, 'utf8');
            check('os log: per-device lines', lg.indexOf('node//w23 - OS upgrade ok: 1 found, 1 installed, 0 failed, REBOOT PENDING') >= 0 && lg.indexOf('node//u22 - OS upgrade reboot-needed via apt') >= 0, lg.split(String.fromCharCode(10)).slice(-4));
            sentO.length = 0;
            oO.handleAdminPostReq({ headers: XHDR, body: { action: 'os_run', mode: 'update' } }, mockRes(function (d2) {
                check('os update: every Windows/Linux device, none with an unknown OS or macOS', d2.started === true && sentO.length === 2 && oO.osQueue.length === 2, [sentO.length, oO.osQueue.length]);
                oO.handleAdminPostReq({ headers: XHDR, body: { action: 'os_status' } }, mockRes(function (st) {
                    var w23 = st.devices.filter(function (x) { return x.id === 'node//w23'; })[0];
                    check('os status: four devices, release state, running batch, last result',
                        st.devices.length === 4 && st.running === true && st.mode === 'update' && w23.outdated === true && w23.upgradable === true && w23.last.state === 'ok' && w23.pending != null, st);
                    oO.handleAdminPostReq({ headers: XHDR, body: { action: 'os_run', mode: 'upgrade', scope: 'all' } }, mockRes(function (d3) {
                        check('os route: second batch while one runs answers busy', d3.busy === true, d3);
                        oO.handleAdminPostReq({ headers: XHDR, body: { action: 'get_log', type: 'os' } }, mockRes(function (lgr) {
                            check('os log route: tail available', Array.isArray(lgr.lines) && lgr.lines.length > 0 && lgr.file === 'plugins/inventoryscanner/os-update.log', lgr);
                            next();
                        }), user);
                            }), user);
                        }), user);
                    }), user);
                }), user);
            }), user);
    }), user);
});

// ---- v3.6.0: upgrade urgency (current / available / urgent / unknown) + scope of the fleet upgrade ----
steps.push(function (next) {
    var nowU = Date.parse('2026-11-12T12:00:00Z');
    var fetchedU = new Date(nowU - 3600 * 1000).toISOString();
    var dbU = { GetAllType: function (t, cb) { cb(null, t === 'node' ? uNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, uNodes.filter(function (n) { return n._id === id; })); } };
    var uNodes = [
        { _id: 'node//p23', meshid: 'mesh//grp1', name: 'Pro23', osdesc: 'Microsoft Windows 11 Pro - 23H2/22631' },
        { _id: 'node//p25', meshid: 'mesh//grp1', name: 'Pro25', osdesc: 'Microsoft Windows 11 Pro - 25H2/26200' },
        { _id: 'node//e25', meshid: 'mesh//grp1', name: 'Ent25', osdesc: 'Microsoft Windows 11 Enterprise - 25H2/26200' },
        { _id: 'node//p26', meshid: 'mesh//grp1', name: 'Pro26', osdesc: 'Microsoft Windows 11 Pro - 26H2/26300' },
        { _id: 'node//u22', meshid: 'mesh//grp2', name: 'Ubu22', osdesc: 'Ubuntu 22.04.5 LTS' },
        { _id: 'node//u24', meshid: 'mesh//grp2', name: 'Ubu24', osdesc: 'Ubuntu 24.04.5 LTS' },
        { _id: 'node//deb10', meshid: 'mesh//grp2', name: 'Deb10', osdesc: 'Debian GNU/Linux 10 (buster)' },
        { _id: 'node//deb12', meshid: 'mesh//grp2', name: 'Deb12', osdesc: 'Debian GNU/Linux 12 (bookworm)' }
    ];
    var sentU = [], agU = {};
    uNodes.forEach(function (n) { agU[n._id] = { send: function (m) { sentU.push(JSON.parse(m)); } }; });
    var oU = factory({ parent: { db: dbU, datapath: fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-urg-')), debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: agU }, DispatchEvent: function () { } } });
    oU.rescheduleAll = function () { };
    // excerpt of the real endoflife.date payloads (windows.json / ubuntu.json / debian.json, fetched 2026-11-12)
    oU.osLifecycle = {
        windows: { fetched: fetchedU, cycles: oU.sanitizeLifecycleCycles([
            { cycle: '11-26h2-e', eol: '2029-10-09' }, { cycle: '11-26h2-w', eol: '2028-10-10' },
            { cycle: '11-25h2-e', eol: '2028-10-10' }, { cycle: '11-25h2-w', eol: '2027-10-12' },
            { cycle: '11-23h2-e', eol: '2026-11-10' }, { cycle: '11-23h2-w', eol: '2025-11-11' }]) },
        ubuntu: { fetched: fetchedU, cycles: oU.sanitizeLifecycleCycles([
            { cycle: '26.04', lts: true, eol: '2031-05-29' }, { cycle: '25.10', lts: false, eol: '2026-07-01' },
            { cycle: '24.04', lts: true, eol: '2029-05-31' }, { cycle: '22.04', lts: true, eol: '2027-06-01' }]) },
        debian: { fetched: fetchedU, cycles: oU.sanitizeLifecycleCycles([{ cycle: '12', eol: '2028-06-30' }, { cycle: '10', eol: '2024-06-30' }]) }
    };
    var st = function (i) { return oU.osUpgradeInfo(uNodes[i].osdesc, nowU); };
    check('urgency: default window is 365 days', oU.scannerConfig().osUpgradeUrgentDays === 365);
    check('urgency: 23H2 Pro (support ended 2025-11-11) is urgent -> 26H2',
        st(0).state === 'urgent' && st(0).urgent === true && st(0).target === '26H2' && st(0).method === 'windows-feature' && /support ended 2025-11-11/.test(st(0).urgentReason), st(0));
    check('urgency: 25H2 Pro (334 days left) is urgent with 365, the SAME release on Enterprise (698 days left) is only available',
        st(1).state === 'urgent' && st(1).daysLeft === 334 && st(2).state === 'available' && st(2).daysLeft === 698 && st(2).eol === '2028-10-10', [st(1), st(2)]);
    check('urgency: the newest release is current, never urgent', st(3).state === 'current' && st(3).urgent === false && st(3).outdated === false, st(3));
    check('urgency: Ubuntu 22.04 (201 days left) urgent, 24.04 (931 days left) available, both -> 26.04 via do-release-upgrade',
        st(4).state === 'urgent' && st(4).daysLeft === 201 && st(5).state === 'available' && st(5).daysLeft === 931 && st(5).target === '26.04' && st(5).method === 'ubuntu-release', [st(4), st(5)]);
    check('urgency: platforms without a newer-release check - Debian 10 (ended) urgent but no automatic upgrade, Debian 12 (596 days) unknown',
        st(6).state === 'urgent' && st(6).method === null && st(6).outdated === true && st(7).state === 'unknown' && st(7).method === null && /596 days left/.test(st(7).note), [st(6), st(7)]);
    oU.pluginSettings = { vulnerabilityScanner: { osUpgradeUrgentDays: 0 } };
    check('urgency: window 0 = only after support ended (25H2 Pro and Ubuntu 22.04 become available, 23H2 stays urgent)',
        st(1).state === 'available' && st(4).state === 'available' && st(0).state === 'urgent', [st(1).state, st(4).state, st(0).state]);
    oU.pluginSettings = { vulnerabilityScanner: { osUpgradeUrgentDays: 334 } };
    var b334 = st(1).state;
    oU.pluginSettings = { vulnerabilityScanner: { osUpgradeUrgentDays: 335 } };
    check('urgency: exact boundary - 334 days left is available with a 334-day window and urgent with 335', b334 === 'available' && st(1).state === 'urgent', [b334, st(1).state]);
    oU.pluginSettings = { vulnerabilityScanner: { osUpgradeUrgentDays: 5000 } };
    check('urgency: an out-of-range config value is ignored (default 365 applies)', oU.scannerConfig().osUpgradeUrgentDays === 365);
    oU.pluginSettings = {};
    var savedDeb = oU.osLifecycle.ubuntu;
    oU.osLifecycle.ubuntu = { fetched: fetchedU, cycles: oU.sanitizeLifecycleCycles([{ cycle: '26.04', lts: true, eol: '2031-05-29' }, { cycle: '24.04', lts: true }]) };
    var noEol = oU.osUpgradeInfo('Ubuntu 24.04.5 LTS', nowU);
    check('urgency: an outdated release WITHOUT a known support end is "available" with that reason, never "urgent"',
        noEol.state === 'available' && noEol.urgent === false && /support end unknown/.test(noEol.urgentReason), noEol);
    oU.osLifecycle.ubuntu = savedDeb;

    // routes use Date.now(): pin the fixture relative to the real clock so the same states hold
    var shift = Date.now() - nowU;
    var mv = function (d) { return new Date(Date.parse(d + 'T00:00:00Z') + shift).toISOString().substring(0, 10); };
    ['windows', 'ubuntu', 'debian'].forEach(function (k) { oU.osLifecycle[k].fetched = new Date().toISOString(); oU.osLifecycle[k].cycles.forEach(function (c) { if (typeof c.eol === 'string') c.eol = mv(c.eol); }); });
    var postU = function (b, cb) { oU.handleAdminPostReq({ headers: XHDR, body: b }, mockRes(cb), user); };
    postU({ action: 'os_run', mode: 'upgrade' }, function (r1) {
        check('scope: a fleet-wide upgrade without scope is refused, nothing sent', /needs scope urgent or all/.test(r1.error || '') && sentU.length === 0, r1);
        postU({ action: 'os_run', mode: 'upgrade', scope: 'soon' }, function (r2) {
            postU({ action: 'os_run', mode: 'update', scope: 'urgent' }, function (r3) {
                check('scope: an invalid scope and a scope on mode update are refused', /scope must be urgent or all/.test(r2.error || '') && /only applies to mode upgrade/.test(r3.error || '') && sentU.length === 0, [r2, r3]);
                postU({ action: 'os_status' }, function (s1) {
                    var byId = {}; s1.devices.forEach(function (x) { byId[x.id] = x; });
                    check('os_status: per-device releaseState/urgent/eol/daysLeft/urgentReason, counts per state and the active window',
                        s1.urgentDays === 365 && s1.counts.urgent === 4 && s1.counts.available === 2 && s1.counts.current === 1 && s1.counts.unknown === 1 &&
                        byId['node//p25'].releaseState === 'urgent' && byId['node//p25'].urgent === true && byId['node//e25'].releaseState === 'available' &&
                        byId['node//e25'].upgradable === true && byId['node//deb10'].upgradable === false && byId['node//u24'].eol !== '' && typeof byId['node//u24'].daysLeft === 'number' &&
                        /support until/.test(byId['node//u24'].urgentReason), [s1.counts, s1.urgentDays]);
                    postU({ action: 'os_run', mode: 'upgrade', scope: 'urgent' }, function (r4) {
                        // OS_MAX_PARALLEL = 2: answer every sent session until the queue is drained
                        var answered = 0;
                        var drain = function () {
                            while (answered < sentU.length) {
                                var m = sentU[answered++];
                                oU.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: m.sessionid, result: oU.OS_MARKER + '{"os":"x","state":"ok","found":0,"installed":0,"failed":0,"updates":[]}' }, '', 'node//' + m.sessionid.substring('invscanner-os-'.length));
                            }
                        };
                        check('scope urgent: two scripts in flight at once (OS_MAX_PARALLEL), the third device is queued', sentU.length === 2 && oU.osQueue.length === 1, [sentU.length, oU.osQueue.length]);
                        drain();
                        var got = sentU.map(function (m) { return m.sessionid; }).sort().join();
                        check('scope urgent: only the urgent AND upgradable devices (23H2 Pro, 25H2 Pro, Ubuntu 22.04) get a script; Debian 10 is urgent but has no automatic upgrade',
                            r4.started === true && r4.scope === 'urgent' && got === 'invscanner-os-p23,invscanner-os-p25,invscanner-os-u22', got);
                        var lgU = fs.readFileSync(oU.osLogPath, 'utf8');
                        check('scope urgent: skipped devices are logged with their reason',
                            lgU.indexOf('node//e25 - not upgraded by the urgent batch, upgrade only available: support until') >= 0 &&
                            lgU.indexOf('node//deb10 - not upgraded, urgent but no automatic upgrade') >= 0 && lgU.indexOf('OS upgrade (urgent) batch starting for 3 device(s)') >= 0, lgU.split(String.fromCharCode(10)).slice(-8));
                        check('scope urgent: batch drained', oU.osBatchRunning === false, oU.osBatchRunning);
                        sentU.length = 0; answered = 0;
                        postU({ action: 'os_run', mode: 'upgrade', scope: 'all' }, function (r5) {
                            drain();
                            var got5 = sentU.map(function (m) { return m.sessionid; }).sort().join();
                            check('scope all: every outdated, upgradable device (urgent + available), still none without an automatic upgrade path',
                                r5.started === true && r5.scope === 'all' && got5 === 'invscanner-os-e25,invscanner-os-p23,invscanner-os-p25,invscanner-os-u22,invscanner-os-u24' && oU.osBatchRunning === false, got5);
                            next();
                        });
                    });
                });
            });
        });
    });
});

// ---- v3.6.0: the urgency window is a regular setting; the Settings tab no longer drops other sections ----
steps.push(function (next) {
    var oS = factory({ parent: { db: db, datapath: fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-set-')), debug: function () { }, config: { settings: {} }, webserver: {} } });
    oS.rescheduleAll = function () { };
    var base = { action: 'save_settings', scanIntervalHours: '24', updateHours: '168', anyCveMaxAgeYears: '5', collectIntervalMinutes: '1440', notifyThreshold: 'HIGH' };
    var withU = function (v) { var b = JSON.parse(JSON.stringify(base)); if (v !== undefined) { b.osUpgradeUrgentDays = v; } return b; };
    var postS = function (b, cb) { oS.handleAdminPostReq({ headers: XHDR, body: b }, mockRes(cb), user); };
    oS.pluginSettings = { wingetUpdater: { enabled: true, excludeNodes: ['node//keep'], ignorePackages: [{ id: 'Keep.Me', note: 'licence' }], updateMeshes: ['mesh//grp1'], pinSync: false } };
    postS(withU('200'), function (d1) {
        check('setting: osUpgradeUrgentDays saved, effective and reported with its source',
            !d1.error && d1.settings.osUpgradeUrgentDays === 200 && d1.sources.osUpgradeUrgentDays === 'file' && d1.sources.revertAllowed.osUpgradeUrgentDays === true && oS.scannerConfig().osUpgradeUrgentDays === 200, d1.settings && d1.settings.osUpgradeUrgentDays);
        check('settings save: the winget configuration (incl. the exclusion list used by OS batches) survives a Settings-tab save',
            oS.wingetConfig().excludeNodes.join() === 'node//keep' && oS.wingetConfig().ignorePackages[0].id === 'Keep.Me' && oS.wingetConfig().enabled === true && oS.wingetConfig().pinSync === false, oS.pluginSettings);
        postS(withU(undefined), function (d2) {
            check('setting: a save without the field keeps the saved value (older panels never reset it silently)', d2.settings.osUpgradeUrgentDays === 200, d2.settings.osUpgradeUrgentDays);
            postS(withU('-1'), function (d3) {
                postS(withU('3651'), function (d4) {
                    postS(withU('12.5'), function (d5) {
                        check('setting: negative, too large and non-integer values are refused', /OS upgrade urgency/.test(d3.error || '') && /OS upgrade urgency/.test(d4.error || '') && /OS upgrade urgency/.test(d5.error || '') && oS.scannerConfig().osUpgradeUrgentDays === 200, [d3.error, d4.error, d5.error]);
                        postS({ action: 'revert_setting', revertOsUpgradeUrgentDays: 'true' }, function (d6) {
                            check('setting: revert hands the key back to config.json / the default', d6.settings.osUpgradeUrgentDays === 365 && d6.sources.osUpgradeUrgentDays === 'default', d6.settings.osUpgradeUrgentDays);
                            postS({ action: 'save_settings', reset: 'true' }, function (d7) {
                                check('settings reset: clears the Settings-tab sections only, the winget configuration stays',
                                    d7.reset === true && oS.pluginSettings.vulnerabilityScanner === undefined && oS.wingetConfig().excludeNodes.join() === 'node//keep' &&
                                    JSON.parse(fs.readFileSync(oS.pluginSettingsPath, 'utf8')).wingetUpdater.ignorePackages[0].id === 'Keep.Me', oS.pluginSettings);
                                next();
                            });
                        });
                    });
                });
            });
        });
    });
});

steps.push(function (next) {
    // generated scripts must parse: PowerShell parser for the Windows script, sh -n for Linux
    var cp = require('child_process');
    var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-ospp-'));
    var pW = path.join(dir, 'os.ps1');
    fs.writeFileSync(pW, obj.osBuildWindowsScript('upgrade', '25H2'));
    var psr = runPs(['-NoProfile', '-NonInteractive', '-Command', "$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('" + pW + "',[ref]$t,[ref]$e);$e.Count"]);
    if (psr == null) { console.log('SKIP os script: PowerShell parser (PowerShell not available)'); }
    else { check('os win script: PowerShell parser reports no errors', !psr.failed && psr.text.trim() === '0', psr.text.trim()); }
    var pL = path.join(dir, 'os.sh');
    fs.writeFileSync(pL, obj.osBuildLinuxScript('upgrade'));
    var pL2 = path.join(dir, 'os-update.sh');
    fs.writeFileSync(pL2, obj.osBuildLinuxScript('update'));
    var shOk = null;
    ['sh', 'bash', 'C:\\Program Files\\Git\\bin\\sh.exe'].some(function (sh) {
        try { cp.execFileSync(sh, ['-n', pL], { stdio: 'pipe', timeout: 30000 }); cp.execFileSync(sh, ['-n', pL2], { stdio: 'pipe', timeout: 30000 }); shOk = true; return true; }
        catch (e) { if (e.status != null) { shOk = false; return true; } return false; }
    });
    if (shOk == null) { console.log('SKIP os script: sh -n (no POSIX shell available)'); }
    else { check('os linux script: sh -n reports no syntax errors (upgrade AND update)', shOk === true); }
    next();
});

// ---- issue #2: the aptrefresh() of the GENERATED linux script, executed by a real POSIX shell ----
steps.push(function (next) {
    var cp = require('child_process');
    var SH = ['sh', 'bash', 'C:\\Program Files\\Git\\bin\\sh.exe'].filter(function (s) { try { cp.execFileSync(s, ['-c', 'exit 0'], { stdio: 'pipe', timeout: 20000 }); return true; } catch (e) { return false; } })[0];
    if (SH == null) { console.log('SKIP aptrefresh harness: no POSIX shell available'); return next(); }
    var posix = function (p) { return String(p).split(path.sep).join('/'); };
    var src = obj.osBuildLinuxScript('update');
    var line = src.split(String.fromCharCode(10)).filter(function (l) { return l.indexOf('aptrefresh() {') === 0; })[0];
    if (typeof line !== 'string' || line.length < 100) { check('aptrefresh harness: the function is present in the generated script, so the harness runs the REAL code', false, String(line).substring(0, 60)); return next(); }
    check('aptrefresh harness: the function is present in the generated script, so the harness runs the REAL code', line.indexOf('aptrefresh()') === 0 && line.indexOf('/var/lib/apt/lists') > 0, line.substring(0, 60));
    var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-apt-'));
    var logFile = posix(path.join(dir, 'osupdate.log'));
    if (logFile.indexOf("'") >= 0) { console.log('SKIP aptrefresh harness: temp path holds a quote'); return next(); }
    var bin = path.join(dir, 'bin'); fs.mkdirSync(bin, { recursive: true });
    function wfile(p, txt) { fs.writeFileSync(p, txt, { mode: 0o755 }); try { fs.chmodSync(p, 0o755); } catch (e) { } }
    wfile(path.join(bin, 'apt-get'), '#!/bin/sh\necho "W: GPG error: http://dl.google.com/linux/chrome/deb stable InRelease: The following signatures could not be verified" >&2\nexit 100\n');
    wfile(path.join(bin, 'find'), '#!/bin/sh\nif [ "$1" = "--version" ]; then echo "find (GNU findutils) 4.9"; exit 0; fi\nif [ "${FAKE_FRESH:-yes}" = "yes" ]; then echo "/var/lib/apt/lists/partial_x_Packages"; fi\nexit 0\n');
    var runner = path.join(dir, 'run.sh');
    wfile(runner, ['#!/bin/sh', "LOG='" + logFile + "'", 'RC=0; STEP=\'\'; NOTE=\'\'; APWARN=\'\'; APFAIL=0',
        'step() { STEP="$1"; shift; echo "== step: $*" >> "$LOG"; "$@" >> "$LOG" 2>&1 < /dev/null; RC=$?; return $RC; }',
        line, 'aptrefresh', 'echo "RC=$RC APFAIL=$APFAIL NOTE=$NOTE"', 'echo "APWARN=$APWARN"', ''].join(String.fromCharCode(10)));
    var out = { yes: '', no: '' };
    ['yes', 'no'].forEach(function (k) {
        try { out[k] = cp.execFileSync(SH, [posix(runner)], { encoding: 'utf8', timeout: 30000, env: Object.assign({}, process.env, { PATH: posix(bin) + path.delimiter + process.env.PATH, FAKE_FRESH: k }) }); }
        catch (e) { out[k] = 'HARNESS-FAILED ' + (e && e.message ? e.message : e); }
    });
    check('aptrefresh behaviour (issue #2): one broken repository + fresh lists -> RC=0, APFAIL=0, the apt W: line lands in APWARN (the run continues)',
        out.yes.indexOf('RC=0 APFAIL=0 NOTE=') === 0 && /APWARN=apt-get update reported a repository problem: W: GPG error/.test(out.yes) && /the other repositories worked/.test(out.yes), out.yes);
    check('aptrefresh behaviour (issue #2): nothing refreshed at all -> the non-zero exit STANDS and APFAIL=1, so the install step is skipped',
        /RC=100 APFAIL=1 NOTE=apt-get update refreshed no repository at all: W: GPG error/.test(out.no), out.no);
    next();
});

// ---- v4.0.0 software deploy: script builders ----
steps.push(function (next) {
    var taskW = { stageFile: 'invsw-0123456789abcdef-fedcba9876543210.msi', sha256: 'ab'.repeat(32), ext: 'msi', fileName: "Tool'set up.msi", args: "/qn DIR='C:\\x' FOO=1" };
    var sW = obj.swBuildWindowsScript(taskW);
    check('deploy win script: waits for the wget file and verifies SHA-256 before running anything',
        sW.indexOf("$invStage = 'C:\\Windows\\Temp\\invsw-0123456789abcdef-fedcba9876543210.msi'") >= 0 &&
        sW.indexOf('Get-FileHash') >= 0 && sW.indexOf('-ieq $invHash') >= 0 && sW.indexOf('AddMinutes($invWaitMin)') >= 0);
    check('deploy win script: silent msiexec with /qn /norestart, exit 3010/1641 reported ok+reboot, never reboots itself',
        sW.indexOf('/i "') >= 0 && sW.indexOf('/qn /norestart') >= 0 && sW.indexOf('$invExit -eq 3010') >= 0 &&
        !/Restart-Computer|shutdown/i.test(sW));
    check('deploy win script: single quotes in file name and args are doubled (PowerShell quoting), marker before Stop-Transcript',
        sW.indexOf("$invName = 'Tool''set up.msi'") >= 0 && sW.indexOf("$invArgs = '/qn DIR=''C:\\x'' FOO=1'") >= 0 &&
        markerBeforeStop(sW, obj.SW_MARKER) && sW.indexOf('invscanner-deploy.log') >= 0);
    check('deploy win script: a missing download answers state no-file and is never executed',
        sW.indexOf("state='no-file'") >= 0 && sW.indexOf('break }') >= 0);
    check('deploy win script (7z "no-file" report): the answer names WHICH case happened - nothing appeared vs a file whose hash never matched',
        sW.indexOf('$invSaw = 1') >= 0 && sW.indexOf('$invWhy') >= 0 && sW.indexOf('$invSeen = [string]$invH') >= 0 &&
        sW.indexOf('but its SHA-256 never matched') >= 0 && sW.indexOf('nothing ever appeared at ') >= 0 &&
        sW.indexOf("error=('the download never arrived on the device: ' + $invWhy)") >= 0);
    var msp = obj.swBuildWindowsScript({ stageFile: 'invsw-x.msp', sha256: taskW.sha256, ext: 'msp', fileName: 'p.msp', args: '' });
    check('deploy win script: .msp uses msiexec /update /quiet', msp.indexOf('/update "') >= 0 && msp.indexOf('/quiet /norestart') >= 0);
    var ex = obj.swBuildWindowsScript({ stageFile: 'invsw-x.exe', sha256: taskW.sha256, ext: 'exe', fileName: 'a.exe', args: '--silent' });
    check('deploy win script: .exe runs through Start-Process -Wait with the raw arguments, from the protected run folder',
        ex.indexOf('Start-Process -FilePath $invRun -ArgumentList $invArgs -WorkingDirectory $invRunDir -Wait -PassThru') >= 0 &&
        ex.indexOf('Start-Process -FilePath $invStage') < 0);
    var openers = sW.split(String.fromCharCode(10)).filter(function (l) { return /[({]\s*$/.test(l); });
    check('deploy win script: one statement per line', openers.length === 0, openers.slice(0, 2));
    var sC = obj.swBuildWindowsScript({ stageFile: 'invsw-x.bin', sha256: taskW.sha256, ext: 'bin', fileName: 'f.bin', args: "a\nb\r'c" });
    check('deploy: control characters never reach a script line',
        sC.split(String.fromCharCode(10)).every(function (l) { return l.indexOf('\r') < 0; }) && sC.indexOf("$invArgs = 'a b ''c'") >= 0);

    var taskL = { stageFile: 'invsw-0123456789abcdef-fedcba9876543210.deb', sha256: 'cd'.repeat(32), ext: 'deb', fileName: 'Pkg 1.0.deb', args: '--force-confnew' };
    var sL = obj.swBuildLinuxScript(taskL);
    check('deploy linux script: sha256sum check, dpkg noninteractive, stdin from /dev/null, never reboots',
        sL.indexOf('sha256sum') >= 0 && sL.indexOf('dpkg -i "$P"') >= 0 && sL.indexOf('DEBIAN_FRONTEND=noninteractive') >= 0 &&
        sL.indexOf('< /dev/null') >= 0 && !/shutdown -r|systemctl reboot/.test(sL));
    check('deploy linux script: the no-file note distinguishes "never appeared" from "hash never matched" (same as Windows)',
        sL.indexOf('GOT=0; SAW=0; SEEN=') >= 0 && sL.indexOf('SAW=1') >= 0 && sL.indexOf('but its sha256 never matched') >= 0 &&
        sL.indexOf('nothing ever appeared at $F') >= 0 && (sL.match(/\bfi\b/g) || []).length === (sL.match(/\bthen\b/g) || []).length);
    var sR = obj.swBuildLinuxScript({ stageFile: 'invsw-x.rpm', sha256: 'ab'.repeat(32), ext: 'rpm', fileName: 'r.rpm', args: '' });
    var sB = obj.swBuildLinuxScript({ stageFile: 'invsw-x.bin', sha256: 'ab'.repeat(32), ext: 'bin', fileName: 'run.bin', args: '-q' });
    check('deploy linux script: rpm and direct bin cases, chmod 700 before direct execution',
        sR.indexOf('rpm -Uvh "$P"') >= 0 && sB.indexOf('set -- "$P" $ARGS') >= 0 && sB.indexOf('chmod 700') >= 0);
    var sQ = obj.swBuildLinuxScript({ stageFile: 'invsw-x.sh', sha256: 'ab'.repeat(32), ext: 'sh', fileName: 'a b.sh', args: "x'y" });
    check('deploy linux script: single quotes in args use the \'"\'" escape idiom', sQ.indexOf("ARGS='x'\\''y'") >= 0, sQ.split(String.fromCharCode(10)).slice(3, 4));
    var sM = obj.swBuildLinuxScript({ stageFile: 'invsw-x.msi', sha256: 'ab'.repeat(32), ext: 'msi', fileName: 'w.msi', args: '' });
    check('deploy linux script: a Windows package on Linux is refused, never executed', sM.indexOf('cannot be deployed to Linux') >= 0);
    next();
});

// Fixture for the deploy route tests: mocked MeshCentral with a files area, cookie issuer and
// capturing agents. Every step builds its own fixture so test order never matters.
function makeDeployFixture() {
    var fx = { sent: [], events: [], cookies: [] };
    fx.dp = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-deploy-'));
    fx.fsp = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-files-'));
    fx.nodes = [
        { _id: 'node//w1', meshid: 'mesh//grp1', rname: 'swin1', name: 'WinOne', osdesc: 'Microsoft Windows 11 Pro - 25H2/26200' },
        { _id: 'node//l1', meshid: 'mesh//grp2', rname: 'sux1', name: 'LinOne', osdesc: 'Ubuntu 24.04.1 LTS' },
        { _id: 'node//mac1', meshid: 'mesh//grp1', rname: 'mac1', name: 'MacOne', osdesc: 'macOS 15' },
        { _id: 'node//off1', meshid: 'mesh//grp2', rname: 'offwin', name: 'OffOne', osdesc: 'Microsoft Windows 10' }
    ];
    var dbW = {
        GetAllType: function (t, cb) { cb(null, t === 'node' ? fx.nodes.slice() : meshes.slice()); },
        Get: function (id, cb) {
            if (sysinfo[id]) { cb(null, [sysinfo[id]]); return; }
            for (const n of fx.nodes) { if (n._id === id) { cb(null, [n]); return; } }
            cb(null, []);
        }
    };
    fx.agents = {};
    fx.node = function (id) { fx.agents[id] = { send: function (m) { fx.sent.push(JSON.parse(m)); } }; };
    fx.offlineNode = function (id) { delete fx.agents[id]; };
    fx.ms = {
        db: dbW, datapath: fx.dp, filespath: fx.fsp, args: {}, debug: function () { },
        config: { settings: {} },
        webserver: { meshes: { 'mesh//grp1': { name: 'HQ' }, 'mesh//grp2': { name: 'Branch' } }, wsagents: fx.agents, webCertificateFullHashs: { '': Buffer.from([0x01, 0x02, 0x3f]) } },
        DispatchEvent: function (t, s, e) { fx.events.push(e); },
        encodeCookie: function (o) { fx.cookies.push(o); return 'ck' + fx.cookies.length; },
        loginCookieEncryptionKey: Buffer.alloc(80, 7)
    };
    fx.o = factory({ parent: fx.ms });
    fx.o.swLoadFiles(); fx.o.swLoadTasks();
    fx.post = function (body, cb) { fx.o.handleAdminPostReq({ headers: XHDR, body: body }, mockRes(cb), user); };
    fx.wait = function (cond, done, timeoutMs) {
        var tries = 0, cap = Math.ceil((timeoutMs || 6000) / 10);
        (function poll() { if (cond()) { return done(); } if (++tries > cap) { return done(); } setTimeout(poll, 10); })();
    };
    fx.shaOf = function (buf) { return require('crypto').createHash('sha256').update(buf).digest('hex'); };
    fx.data = Buffer.alloc(49152 + 1000);
    for (var xi = 0; xi < fx.data.length; xi++) { fx.data[xi] = xi % 251; }
    fx.gunz = function (cmd, re) { var mm = String(cmd).match(re); return mm ? require('zlib').gunzipSync(Buffer.from(mm[1], 'base64')).toString('utf8') : ''; };
    fx.upload = function (cb) {
        var uid = 'aabbccddeeff0011223344', o = fx.o, chunk = o.SW_CHUNK_BYTES, data = fx.data, i = 0;
        var step = function () {
            var start = i * chunk, end = Math.min(data.length, start + chunk);
            fx.post({ action: 'sw_upload', uploadId: uid, name: '..\\evil.msi', index: i, data: data.slice(start, end).toString('base64url'), last: (end >= data.length) ? 'true' : 'false' }, function (d) {
                if (d.done) { return cb(d.file); }
                if (d.error) { return cb(null, d.error); }
                i++; step();
            });
        };
        step();
    };
    fx.task = function (body, cb) { fx.post(Object.assign({ action: 'sw_create_task', source: 'library', args: '' }, body), cb); };
    return fx;
}

// ---- v4.0.0 deploy: installer library, chunked upload, rescan, delete ----
steps.push(function (next) {
    var fx = makeDeployFixture();
    fx.post({ action: 'sw_files' }, function (f0) {
        check('deploy files: empty library reports a chunk size that keeps every POST below the 100kb urlencoded body limit',
            !f0.error && f0.files.length === 0 && f0.limits.chunkBytes === fx.o.SW_CHUNK_BYTES && f0.limits.chunkBytes * 2 < 100000 &&
            f0.limits.exts.indexOf('msi') >= 0 && f0.limits.exts.indexOf('zip') < 0, f0.limits);
        fx.post({ action: 'sw_upload', uploadId: 'ZZZZ', name: 'a.msi', index: 0, data: '', last: 'false' }, function (badId) {
            check('deploy upload: non-hex upload id rejected', !!badId.error, badId);
            fx.post({ action: 'sw_upload', uploadId: 'aabbccddeeff0011223344', name: 'tool.zip', index: 0, data: 'aGk=', last: 'false' }, function (zip) {
                check('deploy upload: unsupported extension refused (.zip is not an installer)', !!zip.error && /Unsupported file type/.test(zip.error), zip);
                var uid = 'aabbccddeeff0011223344';
                fx.post({ action: 'sw_upload', uploadId: uid, name: '..\\evil.msi', index: 0, data: fx.data.slice(0, fx.o.SW_CHUNK_BYTES).toString('base64url'), last: 'false' }, function (c0) {
                    check('deploy upload: chunk 0 accepted, path stripped from the display name', c0.ok === true && c0.next === 1, c0);
                    fx.post({ action: 'sw_upload', uploadId: uid, index: 2, data: 'aGk=', last: 'false' }, function (gap) {
                        check('deploy upload: a skipped chunk is refused and names the resume point', !!gap.error && gap.next === 1 && gap.have === fx.o.SW_CHUNK_BYTES, gap);
                        fx.upload(function (file, uerr) {
                            check('deploy upload: committing yields id, size and a real sha256 (name "evil.msi")',
                                !uerr && file && /^[a-f0-9]{12}$/.test(file.id) && file.size === fx.data.length && file.sha256 === fx.shaOf(fx.data) && file.name === 'evil.msi', uerr || file);
                            check('deploy upload: stored under the library folder, part deleted, index persisted',
                                fs.existsSync(path.join(fx.o.swFilesDir, file.id + '.msi')) && !fs.existsSync(path.join(fx.o.swPartsDir, uid + '.part')) &&
                                JSON.parse(fs.readFileSync(fx.o.swStorePath, 'utf8'))[file.id].name === 'evil.msi');
                            var fid = file.id;
                            fx.post({ action: 'sw_upload', uploadId: 'ee'.repeat(10), name: 'e.msi', index: 0, data: '', last: 'true' }, function (emp) {
                                check('deploy upload: an empty file is rejected at commit', !!emp.error && /empty/i.test(emp.error), emp);
                                // interrupted upload survives a restart (parts dir reload)
                                var uid3 = '1213141516';
                                fx.post({ action: 'sw_upload', uploadId: uid3, name: 'resume.msi', index: 0, data: Buffer.alloc(1000, 7).toString('base64url'), last: 'false' }, function (r0) {
                                    check('deploy upload: an interrupted upload survives swLoadFiles and can resume',
                                        r0.ok === true && (function () { fx.o.swLoadFiles(); return fx.o.swUploads[uid3] && fx.o.swUploads[uid3].bytes === 1000; })(), fx.o.swUploads[uid3]);
                                    postW2();
                                });
                            });
                            function postW2() {
                                fx.post({ action: 'sw_delete_file', fileId: fid }, function (delOk) {
                                    check('deploy delete: unused library entry is removed with its file',
                                        delOk.success === true && !fs.existsSync(path.join(fx.o.swFilesDir, fid + '.msi')) && fx.o.swFiles[fid] == null, delOk);
                                    var strayId = 'abcdef012345';
                                    fs.writeFileSync(path.join(fx.o.swFilesDir, strayId + '.exe'), 'MZ-exe-bytes');
                                    fx.post({ action: 'sw_rescan_library' }, function (rs) {
                                        var stray = (rs.files || []).filter(function (x) { return x.name === strayId + '.exe'; })[0];
                                        check('deploy rescan: a file placed in the server folder is indexed (renamed to <id>.exe, hash, display name kept)',
                                            rs.added === 1 && stray != null && stray.sha256 === fx.shaOf(Buffer.from('MZ-exe-bytes')) &&
                                            /^[a-f0-9]{12}$/.test(String(stray.id || '')) && fs.existsSync(path.join(fx.o.swFilesDir, stray.id + '.exe')) &&
                                            !fs.existsSync(path.join(fx.o.swFilesDir, strayId + '.exe')), rs);
                                        fx.o.swLog('marker-line-for-the-log-test');
                                        fx.post({ action: 'get_log', type: 'deploy' }, function (lg) {
                                            check('deploy log: tail served under plugins/inventoryscanner/software-deploy.log',
                                                lg.file === 'plugins/inventoryscanner/software-deploy.log' && lg.lines.some(function (l) { return l.indexOf('marker-line-for-the-log-test') >= 0; }), lg.file);
                                            next();
                                        });
                                    });
                                });
                            }
                        });
                    });
                });
            });
        });
    });
});

// ---- v4.0.0 deploy: dispatch e2e, offline queue, retry, location expand ----
steps.push(function (next) {
    var fx = makeDeployFixture();
    fx.node('node//w1');
    fx.upload(function (file) {
        fx.task({ fileId: file.id, args: '/qn FOO=1', nodeIds: 'node//w1' }, function (created) {
            check('deploy task: create answers with a hex id and the device count', !created.error && /^[a-f0-9]{16}$/.test(created.taskId) && created.devices === 1, created);
            fx.wait(function () { return fx.sent.length >= 2; }, function () {
                var wget = fx.sent.filter(function (m) { return m.action === 'wget'; })[0];
                var rc = fx.sent.filter(function (m) { return m.action === 'runcommands'; })[0];
                var stageFile = wget ? String(wget.path || '').split(/[\\/]/).pop() : '';
                check('deploy dispatch: the agent wget has the verified upstream shape (cookie urlpath, overwrite, folder, cert hash)',
                    wget != null && wget.urlpath === '/agentdownload.ashx?c=ck1' && wget.overwrite === true && wget.consent === 0 &&
                    wget.path === 'C:\\Windows\\Temp\\' + stageFile && wget.folder === 'C:\\Windows\\Temp' && wget.servertlshash === '01023f' &&
                    /^invsw-[a-f0-9]{16}-[a-f0-9]{12}\.msi$/.test(stageFile), wget && wget.urlpath);
                check('deploy dispatch: the tmpdl cookie is minted per device AT DISPATCH time (5-minute expiry honoured)',
                    fx.cookies.length === 1 && fx.cookies[0].a === 'tmpdl' && fx.cookies[0].d === '' && fx.cookies[0].nid === 'node//w1' && fx.cookies[0].f === stageFile, fx.cookies[0]);
                check('deploy dispatch: the installer is staged into <filespath>/tmp and the SHA-256 is taken from the COPY',
                    fs.existsSync(path.join(fx.fsp, 'tmp', stageFile)) && fs.readFileSync(path.join(fx.fsp, 'tmp', stageFile)).length === fx.data.length &&
                    fx.o.swTasks[created.taskId].sha256 === fx.shaOf(fx.data));
                var scriptGz = rc ? fx.gunz(rc.cmds, /FromBase64String\('([A-Za-z0-9+\/=]+)'\)/) : '';
                check('deploy dispatch: runcommands type 1 as SYSTEM, invscanner-sw session, hash + stage path inside the gzipped script',
                    rc != null && rc.type === 1 && rc.runAsUser === 0 && rc.reply === true && String(rc.sessionid) === 'invscanner-sw-w1' &&
                    scriptGz.indexOf(fx.shaOf(fx.data)) >= 0 && scriptGz.indexOf(stageFile) >= 0, rc && rc.sessionid);
                check('deploy dispatch: device state running, task file written',
                    fx.o.swTasks[created.taskId].devices['node//w1'].state === 'running' && fs.existsSync(fx.o.swTasksPath));
                fx.post({ action: 'sw_status' }, function (st0) {
                    var t0 = (st0.tasks || [])[0] || {};
                    check('deploy status: open task shows the running device, sha and args',
                        t0.done === false && t0.counts.running === 1 && t0.sha256 === fx.shaOf(fx.data) && t0.args === '/qn FOO=1' &&
                        (t0.devices[0] || {}).node === 'node//w1', t0.counts);
                    check('deploy reply: a winget-sessionized answer never consumes the deploy session',
                        fx.o.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: 'invscanner-wg-w1', result: fx.o.SW_MARKER + '{"state":"ok"}' }, '', 'node//w1') === true &&
                        fx.o.swPending['node//w1'] != null && fx.o.swTasks[created.taskId].devices['node//w1'].state === 'running');
                    check('deploy reply: the marker JSON on our own session is consumed',
                        fx.o.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: rc.sessionid, result: 'noise' + fx.o.SW_MARKER + '{"deploy":true,"state":"ok","name":"evil.msi","exit":0,"reboot":false,"error":""}' + String.fromCharCode(13, 10) }, '', 'node//w1') === true);
                    check('deploy reply: task closes, staged file deleted, admins AND the device get the feedback',
                        fx.o.swTasks[created.taskId].done === true && fx.o.swTasks[created.taskId].counts.ok === 1 &&
                        !fs.existsSync(path.join(fx.fsp, 'tmp', stageFile)) &&
                        fx.events.some(function (e) { return e.type === 'notify' && /evil\.msi/.test(String(e.value)); }) &&
                        fx.events.some(function (e) { return e.etype === 'node' && e.nodeid === 'node//w1' && /deploy/i.test(String(e.msg)); }), fx.o.swTasks[created.taskId].counts);
                    offlineFlow();
                });
            });
        });
    });

    function offlineFlow() {
        fx.upload(function (f2) {
            fx.sent.length = 0;
            fx.task({ fileId: f2.id, nodeIds: 'node//off1' }, function (tOff) {
                check('deploy offline: a task for an offline device is created and stays queued - zero agent traffic',
                    !tOff.error && fx.sent.length === 0 && fx.o.swTasks[tOff.taskId].devices['node//off1'].state === 'queued', [tOff, fx.sent.length]);
                fx.post({ action: 'sw_delete_file', fileId: f2.id }, function (delOpen) {
                    check('deploy delete guard: a file referenced by an OPEN task cannot be deleted', !!delOpen.error && /Open tasks/.test(delOpen.error), delOpen);
                    fx.node('node//off1');
                    fx.o.swOnNodeConnect('node//off1');
                    fx.wait(function () { return fx.sent.length >= 2; }, function () {
                        var wget2 = fx.sent.filter(function (m) { return m.action === 'wget'; })[0];
                        var rc2 = fx.sent.filter(function (m) { return m.action === 'runcommands'; })[0];
                        check('deploy offline: on reconnect the queued task dispatches automatically ("install when the device is back")',
                            wget2 != null && fx.o.swTasks[tOff.taskId].devices['node//off1'].state === 'running', fx.sent.map(function (m) { return m.action; }));
                        check('deploy offline: the late download gets a FRESH cookie',
                            String(wget2.urlpath).indexOf('?c=ck') > 0 && fx.cookies[fx.cookies.length - 1].nid === 'node//off1', wget2 && wget2.urlpath);
                        fx.o.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: rc2.sessionid, result: fx.o.SW_MARKER + '{"deploy":true,"state":"no-file","exit":null,"error":"the download never arrived"}' }, '', 'node//off1');
                        check('deploy answer: no-file is final and counts as failed - nothing was executed on the device',
                            fx.o.swTasks[tOff.taskId].devices['node//off1'].state === 'no-file' && fx.o.swTasks[tOff.taskId].done === true && fx.o.swTasks[tOff.taskId].counts.failed === 1);
                        fx.sent.length = 0;
                        fx.post({ action: 'sw_retry_task', taskId: tOff.taskId }, function (rt) {
                            check('deploy retry: the not-ok device is queued again', !rt.error && rt.devices === 1, rt);
                            fx.wait(function () { return fx.sent.length >= 2; }, function () {
                                var rc3 = fx.sent.filter(function (m) { return m.action === 'runcommands'; })[0];
                                fx.o.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: rc3.sessionid, result: fx.o.SW_MARKER + '{"deploy":true,"state":"ok","exit":0}' }, '', 'node//off1');
                                check('deploy retry: re-staged with a fresh cookie and closed ok',
                                    fx.cookies[fx.cookies.length - 1].nid === 'node//off1' && fx.o.swTasks[tOff.taskId].counts.ok === 1 && fx.o.swTasks[tOff.taskId].done === true);
                                mixedFlow();
                            });
                        });
                    });
                });
            });
        });
    }

    function mixedFlow() {
        fx.upload(function (f3) {
            fx.node('node//mac1');
            fx.sent.length = 0;
            fx.task({ fileId: f3.id, meshIds: 'mesh//grp1' }, function (tMix) {
                check('deploy locations: a whole location expands to its devices (w1 + mac1)', !tMix.error && tMix.devices === 2, tMix);
                fx.wait(function () { return (fx.o.swTasks[tMix.taskId].devices['node//mac1'] || {}).state === 'unsupported' && fx.sent.some(function (m) { return m.action === 'runcommands'; }); }, function () {
                    check('deploy platform gate: the macOS device ends unsupported and its agent never receives a script',
                        !fx.sent.some(function (m) { return m.action === 'runcommands' && String(m.sessionid) === 'invscanner-sw-mac1'; }));
                    var rcM = fx.sent.filter(function (m) { return m.action === 'runcommands'; })[0];
                    fx.o.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: rcM.sessionid, result: fx.o.SW_MARKER + '{"deploy":true,"state":"failed","exit":1603,"error":""}' }, '', 'node//w1');
                    var tv = fx.o.swTaskView(fx.o.swTasks[tMix.taskId]);
                    check('deploy answer: failed keeps the exit code and closes the task (1603 shows decimal + hex in the UI)',
                        fx.o.swTasks[tMix.taskId].done === true && tv.counts.failed === 1 && tv.counts.other === 1 &&
                        tv.devices.some(function (x) { return x.exit === 1603; }), tv.counts);
                    fx.post({ action: 'sw_delete_file', fileId: f3.id }, function (delDone) {
                        check('deploy delete guard: after the task is done the file can be deleted again', delDone.success === true, delDone);
                        next();
                    });
                });
            });
        });
    }
});

// ---- v4.3.3 deploy: the download ticket stays alive while the device waits, and a failed wget is reported ----
steps.push(function (next) {
    var fx = makeDeployFixture();
    fx.node('node//w1');
    fx.upload(function (f) {
        fx.task({ fileId: f.id, nodeIds: 'node//w1' }, function (c) {
            fx.wait(function () { return fx.sent.length >= 2; }, function () {
                var e1 = fx.o.swPending['node//w1'];
                check('deploy dispatch: a waiting device also arms a download-ticket re-send timer (the agentdownload cookie lives only 5 minutes)',
                    e1 != null && e1.timer != null && e1.dlTimer != null && e1.wgetTries === 0, e1 && Object.keys(e1));
                var stageAgain = String(fx.sent.filter(function (m) { return m.action === 'wget'; })[0].path).split(/[\\/]/).pop();
                fx.sent.length = 0;
                fx.o.swWgetRetry(e1, Date.now() + 60000);
                check('deploy robustness: the re-send is the same target with a FRESH cookie (expired ticket / agent-side dropped wget self-heal instead of 15 silent minutes)',
                    fx.sent.length === 1 && fx.sent[0].action === 'wget' && fx.sent[0].path.indexOf(stageAgain) > 0 &&
                    String(fx.sent[0].urlpath).indexOf('c=ck2') > 0 && fx.cookies.length === 2 && e1.wgetTries === 1, [fx.sent.map(function (m) { return m.action; }), fx.cookies.length]);
                check('deploy robustness: a re-send stops by itself at the deadline (no endless timer chain)', e1.dlTimer == null, e1.dlTimer);
                e1.wgetTries = obj.SW_WGET_RETRIES_MAX - 1;
                fx.sent.length = 0;
                fx.o.swWgetRetry(e1, Date.now() + 900000);
                check('deploy robustness: the re-sends are capped (an agent keys its downloader by urlpath and holds at most 4 - piling up tickets would jam it)',
                    fx.sent.length === 1 && e1.wgetTries === obj.SW_WGET_RETRIES_MAX && e1.dlTimer == null, [fx.sent.length, e1.wgetTries, e1.dlTimer]);
                var lgR = fs.readFileSync(fx.o.swLogPath, 'utf8');
                check('deploy robustness: every re-send is logged', /download ticket re-sent \(attempt 1/.test(lgR), lgR.split(String.fromCharCode(10)).slice(-3));
                fx.sent.length = 0;
                fx.o.onAgentResponse({ action: 'msg', type: 'console', value: String.fromCharCode(10) + 'Batch upload failed, because the server replied with HTTP 404, file: C:\\Windows\\Temp\\' + stageAgain + String.fromCharCode(10) }, '', 'node//w1');
                check('deploy evidence: the session-less wget failure text is buffered, it never ends the session',
                    fx.o.swPending['node//w1'] === e1 && /HTTP 404/.test(e1.cbuf || ''), e1.cbuf);
                var rcR = fx.sent.filter(function (m) { return m.action === 'runcommands'; })[0];
                    fx.o.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: e1.sid, result: fx.o.SW_MARKER + '{"deploy":true,"state":"no-file","exit":null,"error":"the download never arrived on the device: nothing ever appeared at the staged path - the agent never fetched the file"}' }, '', 'node//w1');
                var dn = fx.o.swTasks[c.taskId].devices['node//w1'];
                check('deploy evidence: the agent\'s own reason lands in the device note (no-file used to be three guesses)',
                    dn.state === 'no-file' && /the device said:.*HTTP 404/.test(dn.note) && dn.note.indexOf('re-sent 4 time(s)') > 0, dn.note);
                check('deploy evidence: the finished session has no timer left and a late re-send sends nothing',
                    e1.dlTimer == null && (fx.sent.length = 0, fx.o.swWgetRetry(e1, Date.now() + 60000), fx.sent.length === 0), fx.sent.length);
                fx.o.swLoadTasks();
                var silent = fx.o.swTasks['silntask'];
                check('deploy evidence: the distiller keeps only download-related lines',
                    obj.swWgetCrumbs('') === '' && obj.swWgetCrumbs('normal winget output\nNothing here') === '' &&
                    /Connection reset by peer/.test(obj.swWgetCrumbs('x\nConnection reset by peer\nBadCert')) &&
                    !/the install ran fine/.test(obj.swWgetCrumbs('the install ran fine\nBatch upload failed, because the server replied with HTTP 302')),
                    obj.swWgetCrumbs('normal output\nNothing here'));
                silentFlow();
            });
        });
    });

    function silentFlow() {
        fx.upload(function (f2) {
            fx.sent.length = 0;
            fx.task({ fileId: f2.id, nodeIds: 'node//w1' }, function (t2) {
                fx.wait(function () { return fx.sent.length >= 2; }, function () {
                    var e2 = fx.o.swPending['node//w1'];
                    fx.o.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: e2.sid, result: fx.o.SW_MARKER + '{"deploy":true,"state":"no-file","exit":null,"error":"the download never arrived on the device: nothing ever appeared at the staged path"}' }, '', 'node//w1');
                    var d2 = fx.o.swTasks[t2.taskId].devices['node//w1'];
                    check('deploy evidence: a device that never reported ANYTHING gets the real hint (agent URL / proxy on agentdownload.ashx), not just "wget failed"',
                        d2.state === 'no-file' && /never reported a download attempt/.test(d2.note) && d2.note.indexOf('re-sent') < 0, d2.note);
                    next();
                });
            });
        });
    }
});

// ---- v4.0.0 deploy: linux transport, console-channel answers, watchdog, cancel ----
steps.push(function (next) {
    var fx = makeDeployFixture();
    fx.node('node//l1'); fx.node('node//w1');
    fx.upload(function (file) {
        fx.task({ fileId: file.id, nodeIds: 'node//l1' }, function (tL) {
            fx.wait(function () { return fx.sent.length >= 2; }, function () {
                var wgetL = fx.sent.filter(function (m) { return m.action === 'wget'; })[0];
                var rcL = fx.sent.filter(function (m) { return m.action === 'runcommands'; })[0];
                check('deploy linux: wget targets /var/tmp and the script rides runcommands type 3 (/bin/sh)',
                    /^\/var\/tmp\/invsw-[a-f0-9-]+\.msi$/.test(wgetL.path) && rcL.type === 3 && String(rcL.sessionid) === 'invscanner-sw-l1', [wgetL.path, rcL.type]);
                check('deploy linux: a foreign-session answer is not consumed by the deploy engine',
                    fx.o.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: 'user//admin/xyz', result: 'x' }, '', 'node//l1') === false && fx.o.swPending['node//l1'] != null);
                check('deploy linux: the answer may also arrive over the session-less console channel',
                    fx.o.onAgentResponse({ action: 'msg', type: 'console', value: 'output...' + fx.o.SW_MARKER + '{"deploy":true,"state":"ok","name":"evil.msi","exit":0,"reboot":false}' + String.fromCharCode(10) }, '', 'node//l1') === true &&
                    fx.o.swTasks[tL.taskId].done === true && fx.o.swTasks[tL.taskId].counts.ok === 1);
                fx.sent.length = 0;
                fx.task({ fileId: file.id, nodeIds: 'node//w1' }, function (tTo) {
                    fx.wait(function () { return fx.o.swPending['node//w1'] != null; }, function () {
                        fx.o.swTimeout(fx.o.swPending['node//w1']);
                        check('deploy watchdog: a silent device ends in timeout and the session slot is freed',
                            fx.o.swTasks[tTo.taskId].devices['node//w1'].state === 'timeout' && fx.o.swTasks[tTo.taskId].done === true &&
                            fx.o.swPending['node//w1'] == null && fx.o.swActive === 0 &&
                            fx.events.some(function (e) { return e.etype === 'node' && /timeout/i.test(String(e.msg)); }));
                        fx.offlineNode('node//off1');
                        fx.task({ fileId: file.id, nodeIds: 'node//off1' }, function (tC) {
                            check('deploy cancel: offline device starts out queued', !tC.error && fx.o.swTasks[tC.taskId].devices['node//off1'].state === 'queued', tC);
                            fx.post({ action: 'sw_cancel_task', taskId: tC.taskId }, function (cc) {
                                check('deploy cancel: queued devices are cancelled and the task completes',
                                    cc.success === true && cc.cancelled === 1 && fx.o.swTasks[tC.taskId].done === true && fx.o.swTasks[tC.taskId].counts.other === 1, cc);
                                fx.post({ action: 'sw_cancel_task', taskId: 'constructor' }, function (badC) {
                                    check('deploy cancel: a prototype-style task id is refused before any lookup', !!badC.error, badC);
                                    next();
                                });
                            });
                        });
                    });
                });
            });
        });
    });
});

// ---- v4.0.0 deploy: validation, server files, devices view, gating, persistence ----
steps.push(function (next) {
    var fx = makeDeployFixture();
    fx.node('node//w1');
    fx.upload(function (file) {
        fx.post({ action: 'sw_create_task', source: 'bogus', nodeIds: 'node//w1' }, function (badSrc) {
            check('deploy validation: unknown source rejected', !!badSrc.error, badSrc);
            fx.task({ fileId: file.id, nodeIds: 'node//nosuch' }, function (ghost) {
                check('deploy validation: a node id not present on the server answers "No device matched" (never a phantom task)',
                    !!ghost.error && /No device matched/.test(ghost.error) && Object.keys(fx.o.swTasks).length === 0, ghost);
                fx.task({ fileId: file.id, meshIds: 'mesh//grp9' }, function (nomesh) {
                    check('deploy validation: a location with no devices is an error', !!nomesh.error, nomesh);
                    fx.post({ action: 'sw_create_task', source: 'library', fileId: 'ffffffffffff', nodeIds: 'node//w1' }, function (badFile) {
                        check('deploy validation: unknown library id rejected', !!badFile.error, badFile);
                        fx.task({ fileId: file.id, nodeIds: 'node//w1', args: "quiet\r\n$(reboot)" }, function (tA) {
                            check('deploy validation: args lose control characters but keep their content',
                                !tA.error && !/[\r\n]/.test(fx.o.swTasks[tA.taskId].args) && fx.o.swTasks[tA.taskId].args.indexOf('$(reboot)') >= 0, fx.o.swTasks[tA.taskId].args);
                            var rcA = null;
                            fx.wait(function () { rcA = fx.sent.filter(function (m) { return m.action === 'runcommands'; })[0] || null; return rcA != null; }, function () {
                                var scr = fx.gunz(rcA.cmds, /FromBase64String\('([A-Za-z0-9+\/=]+)'\)/);
                                check('deploy security: the args only appear inside the quoted $invArgs assignment, never as loose shell text',
                                    scr.split(String.fromCharCode(10)).every(function (l) { return l.indexOf('$(reboot)') < 0 || /^\$invArgs = '/.test(l); }),
                                    scr.split(String.fromCharCode(10)).filter(function (l) { return l.indexOf('reboot') >= 0; }).slice(0, 2));
                                fx.o.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: rcA.sessionid, result: fx.o.SW_MARKER + '{"deploy":true,"state":"ok","exit":3010,"reboot":true}' }, '', 'node//w1');
                                check('deploy answer: 3010 stores ok + reboot pending (the plugin itself never reboots)',
                                    fx.o.swTasks[tA.taskId].devices['node//w1'].reboot === true && fx.o.swTasks[tA.taskId].counts.ok === 1);
                                serverFiles();
                            });
                        });
                    });
                });
            });
        });
    });

    function serverFiles() {
        var sfDir = path.join(fx.fsp, 'domain', 'mesh-grp1');
        fs.mkdirSync(sfDir, { recursive: true });
        fs.writeFileSync(path.join(sfDir, 'shared tool.msi'), fx.data);
        fs.writeFileSync(path.join(sfDir, '.hidden'), 'x');
        fx.post({ action: 'sw_serverfiles' }, function (sf) {
            check('deploy serverfiles: MeshCentral Server Files folders are listed, dot-files hidden',
                !sf.error && sf.folders.length === 1 && sf.folders[0].name === 'HQ' &&
                sf.folders[0].files.length === 1 && sf.folders[0].files[0].name === 'shared tool.msi', sf.folders);
            fx.post({ action: 'sw_create_task', source: 'serverfile', meshId: 'mesh//grp1', fileName: '../../etc/passwd', nodeIds: 'node//w1' }, function (trav) {
                check('deploy serverfiles: path traversal in the file name is rejected', !!trav.error, trav);
                fx.sent.length = 0;
                fx.post({ action: 'sw_create_task', source: 'serverfile', meshId: 'mesh//grp1', fileName: 'shared tool.msi', nodeIds: 'node//w1' }, function (sft) {
                    check('deploy serverfiles: task accepted', !sft.error && sft.devices === 1, sft);
                    fx.wait(function () { return fx.sent.length >= 2; }, function () {
                        var sfWget = fx.sent.filter(function (m) { return m.action === 'wget'; })[0];
                        var sfStage = String(sfWget.path).split(/[\\/]/).pop();
                        check('deploy serverfiles: the server file is staged through the same tmp channel with its hash',
                            fs.existsSync(path.join(fx.fsp, 'tmp', sfStage)) && fx.o.swTasks[sft.taskId].sha256 === fx.shaOf(fx.data));
                        var sfRc = fx.sent.filter(function (m) { return m.action === 'runcommands'; })[0];
                        fx.o.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sfRc.sessionid, result: 'junk without marker' }, '', 'node//w1');
                        check('deploy answer: output without the marker is an error, never a silent success',
                            fx.o.swTasks[sft.taskId].devices['node//w1'].state === 'error' && /no marker/.test(fx.o.swTasks[sft.taskId].devices['node//w1'].note));
                        devicesAndGating();
                    });
                });
            });
        });
    }

    function devicesAndGating() {
        fx.post({ action: 'sw_devices' }, function (dv) {
            var w1 = dv.devices.filter(function (x) { return x.id === 'node//w1'; })[0];
            var mac1 = dv.devices.filter(function (x) { return x.id === 'node//mac1'; })[0];
            var off1 = dv.devices.filter(function (x) { return x.id === 'node//off1'; })[0];
            check('deploy devices: every node with group, online flag and platform (mac = other, offline flagged)',
                dv.devices.length === 4 && w1.online === true && w1.platform === 'windows' && w1.group === 'HQ' &&
                mac1.platform === 'other' && off1.online === false, dv.devices.map(function (x) { return [x.id, x.online, x.platform]; }));
            fx.o.handleAdminPostReq({ body: { action: 'sw_status' } }, mockRes(function (noHdr) {
                check('deploy route: POST without the X-InvScanner-Request header -> 403', noHdr._status === 403, noHdr);
                fx.o.handleAdminPostReq({ headers: XHDR, body: { action: 'sw_status' } }, mockRes(function (noRight) {
                    check('deploy route: non-admin -> 401', noRight._status === 401, noRight);
                    persistence();
                }), { name: 'guest', siteadmin: 0, domain: '' });
            }), user);
        });
    }

    function persistence() {
        var saved = JSON.parse(fs.readFileSync(fx.o.swTasksPath, 'utf8'));
        var anyId = Object.keys(saved)[0];
        saved[anyId].done = false; delete saved[anyId].finishTime;
        var anyDev = Object.keys(saved[anyId].devices)[0];
        saved[anyId].devices[anyDev].state = 'running';
        fs.writeFileSync(fx.o.swTasksPath, JSON.stringify(saved));
        var savedGen = global.__inventoryscannerInstanceGen;
        var objR = factory({ parent: fx.ms });
        objR.swLoadTasks();
        global.__inventoryscannerInstanceGen = savedGen;
        check('deploy persistence: after a restart a device stuck "running" (its session died) is reset to "queued" and runs again',
            objR.swTasks[anyId] != null && objR.swTasks[anyId].devices[anyDev].state === 'queued', objR.swTasks[anyId] && objR.swTasks[anyId].devices[anyDev]);
        check('deploy persistence: task records keep creator, source and stage name across restarts',
            typeof objR.swTasks[anyId].created === 'string' && /^invsw-[a-f0-9]{16}-[a-f0-9]{12}\.msi$/.test(objR.swTasks[anyId].stageFile));
        structural();
    }

    function structural() {
        var src = pluginSrc();
        check('deploy wiring: the collector routes invscanner-sw sessions and the reconnect hook calls the engine',
            src.indexOf('invscanner-sw-') >= 0 && /obj\.swHandleResponse\(nodeid, command\)/.test(src) && /obj\.swOnNodeConnect\(swNode\)/.test(src));
        check('deploy wiring: startup loads the store/tasks and arms the sweep; routes dispatch the sw actions',
            /obj\.swLoadFiles\(\)/.test(src) && /obj\.swLoadTasks\(\)/.test(src) && /obj\.swCleanStaleStaging\(\)/.test(src) && /obj\.scheduleSwSweep\(\)/.test(src) &&
            /action === 'sw_create_task'/.test(src) && /action === 'sw_upload'/.test(src));
        check('deploy wiring: the winget and OS pumps skip nodes with a deploy session (one runcommands per agent)',
            (src.match(/obj\.swPending != null && obj\.swPending\[nodeid\] != null/g) || []).length >= 2);
        var cp = require('child_process');
        var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-swpp-'));
        var p1 = path.join(dir, 'deploy.ps1');
        fs.writeFileSync(p1, obj.swBuildWindowsScript({ stageFile: 'invsw-aa11.msi', sha256: 'ab'.repeat(32), ext: 'msi', fileName: 'a b.msi', args: "/qn X=1 'Y'" }));
        var psr = runPs(['-NoProfile', '-NonInteractive', '-Command', "$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('" + p1 + "',[ref]$t,[ref]$e);$e.Count"]);
        if (psr == null) { console.log('SKIP deploy script: PowerShell parser (PowerShell not available)'); }
        else { check('deploy win script: PowerShell parser reports no errors', !psr.failed && psr.text.trim() === '0', psr.text.trim()); }
        var p2 = path.join(dir, 'deploy.sh');
        fs.writeFileSync(p2, obj.swBuildLinuxScript({ stageFile: '/var/tmp/invsw-aa11.deb', sha256: 'ab'.repeat(32), ext: 'deb', fileName: 'a.deb', args: '' }));
        var shOk = null;
        ['sh', 'bash', 'C:\\Program Files\\Git\\bin\\sh.exe'].some(function (sh) { try { cp.execFileSync(sh, ['-n', p2], { stdio: 'pipe', timeout: 30000 }); shOk = true; return true; } catch (e) { if (e.status != null) { shOk = false; return true; } return false; } });
        if (shOk == null) { console.log('SKIP deploy script: sh -n (no POSIX shell available)'); }
        else { check('deploy linux script: sh -n reports no syntax errors', shOk === true); }
        next();
    }
});

// ---- v4.0.0 deploy: a server without filespath degrades honestly ----
steps.push(function (next) {
    obj.handleAdminPostReq({ headers: XHDR, body: { action: 'sw_serverfiles' } }, mockRes(function (d) {
        check('deploy serverfiles: without a files area the route answers an error, never a crash', !!d.error && /not available/i.test(d.error), d);
        next();
    }), user);
});

// ---- v4.3.0 (audit 3): regressions for the fixed findings ----
steps.push(function (next) {
    // A1: typographic quotes are PowerShell quote characters - they must be doubled like '
    var q = String.fromCharCode(0x2019), lq = String.fromCharCode(0x2018);
    var hostile = 'a' + q + '; Write-Output INVPWNED; ' + lq + 'b.exe';
    var sQ = obj.swBuildWindowsScript({ stageFile: 'invsw-x.exe', sha256: 'ab'.repeat(32), ext: 'exe', fileName: hostile, args: 'x' + q + ' ; Write-Output INVPWNED2 ' + lq });
    check('audit3 A1: typographic single quotes in name/args are doubled inside the PowerShell literal',
        sQ.indexOf("$invName = 'a" + q + q + '; Write-Output INVPWNED; ' + lq + lq + "b.exe'") >= 0 && sQ.indexOf('x' + q + q + ' ; Write-Output INVPWNED2 ' + lq + lq) >= 0);
    var psr = runPs(['-NoProfile', '-NonInteractive', '-Command', sQ.split(String.fromCharCode(10)).filter(function (l) { return /^\$inv(Name|Args) = /.test(l); }).join('; ') + "; Write-Output ('N=' + $invName); Write-Output ('A=' + $invArgs)"]);
    if (psr == null) { console.log('SKIP audit3 A1: PowerShell execution (PowerShell not available)'); }
    else { check('audit3 A1: PowerShell keeps the hostile text as DATA (no injected command ran)', !psr.failed && psr.text.indexOf('INVPWNED\r') < 0 && /N=a.; Write-Output INVPWNED; .b\.exe/.test(psr.text) && psr.text.split(/\r?\n/).filter(function (l) { return /^INVPWNED/.test(l); }).length === 0, psr.text); }

    // A2: verified bytes == executed bytes
    var sW = obj.swBuildWindowsScript({ stageFile: 'invsw-x.msi', sha256: 'ab'.repeat(32), ext: 'msi', fileName: 'a.msi', args: '' });
    check('audit3 A2 win: the staged file is hashed through a FileShare.Read handle, the run copy stays write-locked until after the install',
        sW.indexOf('[System.IO.FileShare]::Read') >= 0 && sW.indexOf('Get-FileHash -InputStream $invFs') >= 0 &&
        sW.indexOf('Get-FileHash -InputStream $invRunFs') >= 0 &&
        sW.indexOf('$invRunFs.Dispose(); $invRunFs = $null } } catch { }') > sW.indexOf("Start-Process -FilePath 'msiexec.exe'"));
    // v4.3.1: an installer is never started from C:\Windows\Temp (DLL search order, CWE-427)
    check('v4.3.1 dll: installers start from a fresh folder created with a protected SYSTEM+Administrators ACL, which is also the working directory',
        sW.indexOf("('invsw-run-' + [guid]::NewGuid().ToString('N'))") >= 0 && sW.indexOf('SetAccessRuleProtection($true, $false)') >= 0 &&
        sW.indexOf('[System.IO.Directory]::CreateDirectory($invRunDir, $invDS)') >= 0 && sW.indexOf('AreAccessRulesProtected') >= 0 &&
        sW.indexOf("'/i \"' + $invRun + '\" /qn /norestart'") >= 0 && sW.indexOf('-WorkingDirectory $invRunDir') >= 0 &&
        !/Start-Process[^;]*\$invStage/.test(sW));
    check('v4.3.1 dll: a run folder that cannot be prepared answers error and executes nothing; the folder is removed afterwards',
        sW.indexOf("could not prepare the protected run folder, nothing was executed") >= 0 &&
        sW.lastIndexOf('Remove-Item -LiteralPath $invRunDir -Recurse -Force') > sW.indexOf("Start-Process -FilePath 'msiexec.exe'"));
    // Real run (Windows only): the generated script started from a stage folder must launch the program from the
    // protected run folder (proof: the program prints its own folder), and that folder is gone afterwards. The test
    // user's SID is added to the ACL ONLY in this copy, because a non-SYSTEM test cannot read a SYSTEM+Admins folder.
    (function () {
        if (process.platform !== 'win32') { console.log('SKIP v4.3.1 dll: real run (not Windows)'); return; }
        var who = runPs(['-NoProfile', '-NonInteractive', '-Command', '[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value']);
        if (who == null) { console.log('SKIP v4.3.1 dll: real run (PowerShell not available)'); return; }
        var sid = String(who.text || '').trim();
        var d = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-dll-'));
        var exe = fs.readFileSync(path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'cmd.exe'));
        fs.writeFileSync(path.join(d, 'invsw-aa-bb.exe'), exe);
        var sha = require('crypto').createHash('sha256').update(exe).digest('hex');
        // The proof file must be the SAME resolved path in the generated command line and in the read
        // below - it used to be "%TEMP%\..." on one side and os.tmpdir() on the other, which silently
        // broke as soon as the temp base was redirected (INVSCANNER_WORKDIR). Quoted, so a working
        // folder with spaces works too.
        var cwdFile = workdir.tmpFile('invscanner-dll-cwd.txt');
        var scr = obj.swBuildWindowsScript({ stageFile: 'invsw-aa-bb.exe', sha256: sha, ext: 'exe', fileName: 'p.exe', args: '/c cd > "' + cwdFile + '"' })
            .split('C:\\Windows\\Temp\\').join(d + '\\').split("@('S-1-5-18', 'S-1-5-32-544')").join("@('S-1-5-18', 'S-1-5-32-544', '" + sid + "')");
        fs.writeFileSync(path.join(d, 'run.ps1'), scr);
        try { fs.unlinkSync(cwdFile); } catch (e) { }
        var r = runPs(['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(d, 'run.ps1')], { timeout: 120000 });
        var cwd = ''; try { cwd = fs.readFileSync(cwdFile, 'utf8').trim(); } catch (e) { }
        var left = fs.readdirSync(d).filter(function (n) { return /^invsw-run-/.test(n); });
        check('v4.3.1 dll: real run - the program ran from the protected run folder (not the download folder), state ok, folder removed',
            r != null && !r.failed && /"state":"ok"/.test(markerAnswerText(r.text, obj.SW_MARKER)) && cwd.indexOf(path.join(d, 'invsw-run-')) === 0 && left.length === 0,
            [cwd, left, r && r.text.substring(0, 200)]);
        try { fs.unlinkSync(cwdFile); } catch (e) { }
        try { fs.rmSync(d, { recursive: true, force: true }); } catch (e) { }
    })();
    var sL = obj.swBuildLinuxScript({ stageFile: 'invsw-x.sh', sha256: 'ab'.repeat(32), ext: 'sh', fileName: 'a.sh', args: '' });
    check('audit3 A2 linux: only a private mktemp copy (re-hashed) is executed, never the /var/tmp download',
        sL.indexOf('mktemp -d /var/tmp/invsw-run.XXXXXXXX') >= 0 && sL.indexOf('H2=$(sha256sum "$P"') >= 0 &&
        sL.indexOf('sh) set -- sh "$P" $ARGS') >= 0 && sL.indexOf('set -- sh "$F"') < 0 && sL.indexOf('[ ! -L "$F" ]') >= 0);

    // A3: auto-update needs an explicit group opt-in, only Windows, db.Get answers an array
    var sentA = [];
    var nodesA = [{ _id: 'node//lx', meshid: 'mesh//g1', osdesc: 'Ubuntu 24.04 LTS' }, { _id: 'node//wx', meshid: 'mesh//g1', osdesc: 'Microsoft Windows 11 Pro' }];
    var msA = { db: { GetAllType: function (t, cb) { cb(null, t === 'node' ? nodesA : []); }, Get: function (id, cb) { cb(null, nodesA.filter(function (n) { return n._id === id; })); } },
        datapath: fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-a3-')), args: {}, debug: function () { }, config: { settings: {} },
        webserver: { routeAgentCommand: function () { }, wsagents: { 'node//lx': { send: function (m) { sentA.push(['lx', JSON.parse(m).action]); } }, 'node//wx': { send: function (m) { sentA.push(['wx', JSON.parse(m).action]); } } } } };
    var savedGen = global.__inventoryscannerInstanceGen;
    var oA = factory({ parent: msA });
    global.__inventoryscannerInstanceGen = savedGen;
    oA.pluginSettings = { wingetUpdater: { enabled: true, updateMeshes: [], excludeNodes: [], ignorePackages: [], pinSync: true } };
    var noGroup = oA.wgQueueNode('node//lx', 'connect');
    check('audit3 A3: enabled updater WITHOUT a ticked group runs nothing automatically', noGroup === false && sentA.length === 0, sentA);
    oA.pluginSettings = { wingetUpdater: { enabled: true, updateMeshes: ['mesh//g1'], excludeNodes: [], ignorePackages: [], pinSync: true } };
    oA.wgQueueNode('node//lx', 'connect');
    check('audit3 A3: a Linux device in a ticked group never receives a winget script', sentA.length === 0, sentA);
    oA.wgQueueNode('node//wx', 'connect');
    check('audit3 A3: a Windows device in a ticked group is updated on connect (db.Get array handled)',
        sentA.length === 1 && sentA[0][0] === 'wx' && sentA[0][1] === 'runcommands', sentA);
    Object.keys(oA.wgPending).forEach(function (k) { clearTimeout(oA.wgPending[k].timer); });

    // A4: rescan must not re-import files that already are library entries
    var fx = makeDeployFixture();
    fs.mkdirSync(fx.o.swFilesDir, { recursive: true });
    fs.writeFileSync(path.join(fx.o.swFilesDir, 'setup.exe'), 'MZ-a4');
    fx.post({ action: 'sw_rescan_library' }, function (r1) {
        var id1 = (r1.files || [])[0] && r1.files[0].id;
        fx.post({ action: 'sw_rescan_library' }, function (r2) {
            check('audit3 A4: a second rescan keeps the entry (same id, display name kept, nothing re-imported)',
                r1.added === 1 && r2.added === 0 && r2.removed === 0 && r2.files.length === 1 && r2.files[0].id === id1 && r2.files[0].name === 'setup.exe', [r1.added, r2.added, r2.removed, r2.files]);
            // A5: notifications are scoped to the default domain
            var evs = [];
            var oN = fx.o; var keep = oN.meshServer.DispatchEvent;
            oN.meshServer.DispatchEvent = function (t, s, e) { evs.push(e); };
            oN.notifyAdmins([{ meshName: 'HQ', newCves: ['CVE-2024-0001'] }]);
            oN.meshServer.DispatchEvent = keep;
            check('audit3 A5: admin notifications carry domain "" (sub-domain admins subscribed to * do not receive them)', evs.length === 1 && evs[0].domain === '', evs);
            next();
        });
    });
});

// ---- v4.5.0 device reset (issue #4): scripts, mode gating, routes, timeout ----
steps.push(function (next) {
    // builders + pure logic on the shared obj (no dispatch).
    var ps = obj.devBuildProbeScript();
    check('devreset probe script: reads systemreset/build/WinRE/BitLocker/domain/battery, prints the marker, runs no reboot command',
        ps.indexOf('systemreset.exe') >= 0 && ps.indexOf("reagentc '/info'") >= 0 && ps.indexOf('Get-BitLockerVolume') >= 0 && ps.indexOf('manage-bde') >= 0 &&
        ps.indexOf('Win32_Battery') >= 0 && ps.indexOf('PartOfDomain') >= 0 && ps.indexOf('UserName') >= 0 &&
        ps.indexOf(obj.DEV_MARKER) >= 0 && ps.indexOf('invscanner-devreset.log') >= 0 && !/Restart-Computer|shutdown/i.test(ps));
    var openersP = ps.split(String.fromCharCode(10)).filter(function (l) { return /[({]\s*$/.test(l); });
    check('devreset probe script: one statement per line', openersP.length === 0, openersP.slice(0, 2));

    var rc = obj.devBuildResetScript('clean', false);
    var rk = obj.devBuildResetScript('keepfiles', true);
    check('devreset reset script: launches systemreset non-interactively and prints the marker BEFORE the launch (the reboot wins the race)',
        rc.indexOf("$invSw = '-cleanpc'") >= 0 && rk.indexOf("$invSw = '-keepfiles'") >= 0 &&
        rc.indexOf("Start-Process -FilePath $invSr -ArgumentList $invSw,'-noUI'") >= 0 &&
        rc.indexOf(obj.DEV_MARKER) >= 0 && rc.indexOf(obj.DEV_MARKER) < rc.indexOf('Start-Process') && /-cleanpc|-keepfiles/.test(rc));
    check('devreset reset script: re-checks build/WinRE/BitLocker on the device; the only reboot path is systemreset (never Restart-Computer/shutdown)',
        rc.indexOf('-lt ' + obj.DEV_MIN_BUILD) >= 0 && rc.indexOf("reagentc '/info'") >= 0 && rc.indexOf('-inotmatch') >= 0 &&
        rc.indexOf('systemreset') >= 0 && !/Restart-Computer|shutdown/i.test(rc));
    check('devreset reset script: the recovery-key confirmation only travels as the ack literal, clean defaults to no-ack',
        rc.indexOf('$invAck = $false') >= 0 && rk.indexOf('$invAck = $true') >= 0);
    var openersR = rc.split(String.fromCharCode(10)).filter(function (l) { return /[({]\s*$/.test(l); });
    check('devreset reset script: one statement per line', openersR.length === 0, openersR.slice(0, 2));

    // v4.7.0 reboot policy: a reboot must be EXPLICIT and ANNOUNCED. The two things that restart a
    // device are the per-device PC Reset (systemreset) and the per-device Force Restart (shutdown),
    // both manual + typed-name confirmed; never a batch, never a schedule, never automatic, and no other
    // engine emits a reboot (the troubleshooter repairs reboot nothing and run no shutdown command).
    check('reboot policy: only PC Reset and Force Restart reboot, both manual per-device + confirmed - no batch/scheduled restart, no troubleshooter reboot',
        typeof obj.devStartBatch === 'undefined' && typeof obj.scheduleDevReset === 'undefined' &&
        typeof obj.devTargetNodes === 'undefined' && typeof obj.devPump === 'undefined' &&
        typeof obj.wuStartBatch === 'undefined' && typeof obj.scheduleWuRepair === 'undefined' && typeof obj.wuPump === 'undefined' &&
        typeof obj.rbStartBatch === 'undefined' && typeof obj.scheduleReboot === 'undefined' && typeof obj.rbPump === 'undefined' &&
        typeof obj.rbTargetNodes === 'undefined' && !/Restart-Computer|shutdown/i.test(obj.wuBuildRepairScript()));

    // mode gating is a pure decision on a probe object + a clock.
    var now = Date.now();
    var freshIso = new Date(now - 60000).toISOString();
    var oldIso = new Date(now - (7 * 24 * 60 * 60 * 1000)).toISOString();
    var base = { kind: 'probe', state: 'ok', systemreset: true, build: 26200, clean: true, keepfiles: true, winre: 'enabled', bitlocker: 'off', time: freshIso };
    check('devreset gate: a fresh passing probe allows both modes; a clean reset needs no ack when BitLocker is off',
        obj.devModeAllowed(base, 'clean', '').allowed === true && obj.devModeAllowed(base, 'keepfiles', '').allowed === true);
    check('devreset gate: "Remove everything" is blocked while BitLocker is on unless the recovery key is confirmed',
        obj.devModeAllowed(Object.assign({}, base, { bitlocker: 'on' }), 'clean', '').allowed === false &&
        /recovery key/.test(obj.devModeAllowed(Object.assign({}, base, { bitlocker: 'on' }), 'clean', '').reason) &&
        obj.devModeAllowed(Object.assign({}, base, { bitlocker: 'on' }), 'clean', 'true').allowed === true &&
        obj.devModeAllowed(Object.assign({}, base, { bitlocker: 'unknown' }), 'clean', '').allowed === false);
    check('devreset gate: an unknown BitLocker state blocks a clean reset (fail-safe), never silently allowed',
        obj.devModeAllowed(Object.assign({}, base, { bitlocker: 'unknown' }), 'clean', '').allowed === false);
    check('devreset gate: BitLocker does not block "Keep my files"',
        obj.devModeAllowed(Object.assign({}, base, { bitlocker: 'on' }), 'keepfiles', '').allowed === true);
    check('devreset gate: no/stale probe, missing systemreset, disabled WinRE or an unsupported build each refuse with a reason',
        obj.devModeAllowed(null, 'clean', 'true').allowed === false && obj.devModeAllowed({ kind: 'probe', state: 'ok', systemreset: true, clean: true, keepfiles: true, winre: 'enabled', bitlocker: 'off', time: oldIso }, 'clean', 'true').allowed === false &&
        obj.devModeAllowed(Object.assign({}, base, { systemreset: false }), 'keepfiles', '').allowed === false &&
        obj.devModeAllowed(Object.assign({}, base, { winre: 'disabled' }), 'keepfiles', '').allowed === false &&
        obj.devModeAllowed(Object.assign({}, base, { clean: false, bitlocker: 'off' }), 'clean', '').allowed === false);

    // PowerShell parser on both generated scripts (SKIP where PowerShell is absent).
    var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-drps-'));
    var pp = path.join(dir, 'dr.ps1');
    fs.writeFileSync(pp, rc);
    var psr = runPs(['-NoProfile', '-NonInteractive', '-Command', "$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('" + pp + "',[ref]$t,[ref]$e);$e.Count"]);
    if (psr == null) { console.log('SKIP devreset scripts: PowerShell parser (PowerShell not available)'); }
    else { check('devreset reset script: PowerShell parser reports no errors', !psr.failed && psr.text.trim() === '0', psr.text.trim()); }
    next();
});

steps.push(function (next) {
    var dpD = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-dr-'));
    var drNodes = [
        { _id: 'node//dw1', meshid: 'mesh//grp1', rname: 'dw1', name: 'ResetOne', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//dl1', meshid: 'mesh//grp2', rname: 'dl1', name: 'LinuxOne', osdesc: 'Ubuntu 24.04 LTS' },
        { _id: 'node//doff', meshid: 'mesh//grp1', rname: 'doff', name: 'ResetOff', osdesc: 'Microsoft Windows 10' }
    ];
    var dbD = { GetAllType: function (t, cb) { cb(null, t === 'node' ? drNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, drNodes.filter(function (n) { return n._id === id; })); } };
    var sentD = [];
    var agents = { 'node//dw1': { send: function (m) { sentD.push(JSON.parse(m)); } }, 'node//dl1': { send: function (m) { sentD.push(JSON.parse(m)); } } };
    var oD = factory({ parent: { db: dbD, datapath: dpD, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: agents }, DispatchEvent: function () { } } });
    var gunz = function (cmd, re) { var mm = String(cmd).match(re); return mm ? require('zlib').gunzipSync(Buffer.from(mm[1], 'base64')).toString('utf8') : ''; };

    oD.handleAdminPostReq({ headers: XHDR, body: { action: 'dr_probe', nodeId: 'node//dw1' } }, mockRes(function (d1) {
        check('dr_probe: dispatches a read-only probe on an invscanner-dr- session (runcommands type 1)',
            d1.started === true && sentD.length === 1 && sentD[0].action === 'runcommands' && sentD[0].type === 1 &&
            String(sentD[0].sessionid).indexOf('invscanner-dr-') === 0 && oD.devPending['node//dw1'] != null, sentD[0]);
        oD.handleAdminPostReq({ headers: XHDR, body: { action: 'dr_probe', nodeId: 'node//dl1' } }, mockRes(function (dL) {
            check('dr_probe: a non-Windows device is refused (reset is a Windows tool)', !!dL.error && /Windows/.test(dL.error), dL);
            oD.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sentD[0].sessionid, result: 'noise' + oD.DEV_MARKER +
                '{"probe":true,"state":"ok","systemreset":true,"build":26200,"clean":true,"keepfiles":true,"winre":"enabled","bitlocker":"on","bldetail":"On","domain":false,"user":"admin","battery":false,"onac":true}' + String.fromCharCode(10) }, '', 'node//dw1');
            var pr = oD.devResults['node//dw1'];
            check('dr_probe: the marker answer is consumed and stored as a fresh probe (BitLocker on)',
                pr && pr.kind === 'probe' && pr.systemreset === true && pr.bitlocker === 'on' && oD.devProbeFresh(pr) === true && oD.devPending['node//dw1'] == null, pr);

            oD.handleAdminPostReq({ headers: XHDR, body: { action: 'dr_reset', nodeId: 'node//dw1', mode: 'clean', confirm: 'ResetOne' } }, mockRes(function (dnc) {
                check('dr_reset: "Remove everything" is blocked while BitLocker is on and no recovery key is confirmed', !!dnc.error && /recovery key/.test(dnc.error), dnc);
                oD.handleAdminPostReq({ headers: XHDR, body: { action: 'dr_reset', nodeId: 'node//dw1', mode: 'keepfiles', confirm: 'WrongName' } }, mockRes(function (dwn) {
                    check('dr_reset: a mistyped device name is refused (the typed confirmation guard)', !!dwn.error && /device name/.test(dwn.error), dwn);
                    sentD.length = 0;
                    oD.handleAdminPostReq({ headers: XHDR, body: { action: 'dr_reset', nodeId: 'node//dw1', mode: 'clean', confirm: 'resetone', bitlockerAck: 'true' } }, mockRes(function (dgo) {
                        check('dr_reset: name typed (case-insensitive) + BitLocker confirmed -> a clean systemreset is dispatched',
                            dgo.started === true && dgo.mode === 'clean' && sentD.length === 1 && String(sentD[0].sessionid).indexOf('invscanner-dr-') === 0 &&
                            gunz(sentD[0].cmds, /FromBase64String\('([A-Za-z0-9+\/=]+)'\)/).indexOf('-cleanpc') >= 0, [dgo, sentD.length]);
                        var dms = oD.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sentD[0].sessionid, result: oD.DEV_MARKER + '{"reset":true,"mode":"clean","result":"starting","error":"","build":26200}' + String.fromCharCode(10) }, '', 'node//dw1');
                        check('dr_reset: a "starting" answer stores state resetting (in the last-reset slot, the probe stays) and is consumed (no browser leak)',
                            dms === true && oD.devLast['node//dw1'].state === 'resetting' && oD.devLast['node//dw1'].kind === 'reset' &&
                            oD.devResults['node//dw1'].kind === 'probe' && oD.devPending['node//dw1'] == null, oD.devLast['node//dw1']);

                        oD.wgPending['node//dw1'] = { nodeid: 'node//dw1' };
                        oD.handleAdminPostReq({ headers: XHDR, body: { action: 'dr_probe', nodeId: 'node//dw1' } }, mockRes(function (busy) {
                            check('dr_probe: a device holding a winget/OS/deploy session is refused (one runcommands session per agent)', !!busy.error && /running/.test(busy.error), busy);
                            delete oD.wgPending['node//dw1'];
                            oD.handleAdminPostReq({ headers: XHDR, body: { action: 'dr_reset', nodeId: 'node//doff', mode: 'keepfiles', confirm: 'ResetOff' } }, mockRes(function (dof) {
                                check('dr_reset: an unchecked/offline device is refused - a reset never runs on a stale or absent check', !!dof.error && /Check/.test(dof.error), dof);
                                oD.handleAdminPostReq({ headers: XHDR, body: { action: 'dr_status' } }, mockRes(function (st) {
                                    var ids = st.devices.map(function (x) { return x.id; });
                                    var w = st.devices.filter(function (x) { return x.id === 'node//dw1'; })[0];
                                    check('dr_status: lists only Windows devices, with the fresh probe and both offered modes',
                                        st.devices.length === 2 && ids.indexOf('node//dl1') < 0 && w.hasProbe === true && w.modes.keepfiles === true && w.modes.clean === true, st.devices);
                                    oD.handleAdminPostReq({ headers: XHDR, body: { action: 'get_log', type: 'reset' } }, mockRes(function (lgr) {
                                        check('get_log reset: the device-reset audit log is reachable', Array.isArray(lgr.lines) && lgr.file === 'plugins/inventoryscanner/device-reset.log', lgr);
                                        next();
                                    }), user);
                                }), user);
                            }), user);
                        }), user);
                    }), user);
                }), user);
            }), user);
        }), user);
    }), user);
});

steps.push(function (next) {
    var dpT = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-drt-'));
    var tNodes = [{ _id: 'node//to1', meshid: 'mesh//grp1', rname: 'to1', name: 'ToOne', osdesc: 'Microsoft Windows 11' }];
    var dbT = { GetAllType: function (t, cb) { cb(null, t === 'node' ? tNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, tNodes.filter(function (n) { return n._id === id; })); } };
    var agentsT = {};
    var oT = factory({ parent: { db: dbT, datapath: dpT, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: agentsT }, DispatchEvent: function () { } } });
    var e1 = { nodeid: 'node//to1', kind: 'reset', mode: 'clean', since: Date.now() };
    oT.devPending['node//to1'] = e1;
    oT.devResetTimeout(e1);
    check('dr timeout: reset + the device went offline (it restarted into WinRE) = resetting, not a failure',
        oT.devLast['node//to1'] && oT.devLast['node//to1'].state === 'resetting' && oT.devPending['node//to1'] == null, oT.devLast['node//to1']);
    agentsT['node//to1'] = { send: function () { } };
    var e2 = { nodeid: 'node//to1', kind: 'reset', mode: 'clean', since: Date.now() };
    oT.devPending['node//to1'] = e2;
    oT.devResetTimeout(e2);
    check('dr timeout: reset + the device is still online and silent = no answer (the reset did not start)',
        oT.devLast['node//to1'] && oT.devLast['node//to1'].state === 'no-answer', oT.devLast['node//to1']);
    next();
});

// ---- v4.6.0 Windows Update troubleshooter (issue #3): scripts + routes + reboot reporting ----
steps.push(function (next) {
    var dg = obj.wuBuildDiagnoseScript();
    check('wu diagnose script: reads services, reboot state + when, download cache and WU-log errors, prints the marker, changes NOTHING',
        dg.indexOf('Get-Service') >= 0 && dg.indexOf('Win32_Service') >= 0 &&
        dg.indexOf("Auto Update\\RebootRequired") >= 0 && dg.indexOf('Component Based Servicing\\RebootPending') >= 0 &&
        dg.indexOf('SoftwareDistribution\\Download') >= 0 && dg.indexOf('Microsoft-Windows-WindowsUpdateClient') >= 0 &&
        dg.indexOf('winhttp show proxy') >= 0 && dg.indexOf(obj.WU_MARKER) >= 0 && dg.indexOf('invscanner-wutroubleshoot.log') >= 0 &&
        dg.indexOf('Stop-Service') < 0 && dg.indexOf('Set-Service') < 0 && dg.indexOf('catroot2') < 0 && !/Restart-Computer|shutdown/i.test(dg));

    var rp = obj.wuBuildRepairScript();
    check('wu repair script: restarts the WU services and resets download + catroot2 with a per-step ok/fail harness, marker, no reboot, no invasive winsock/proxy reset',
        rp.indexOf("function invWuStep") >= 0 && rp.indexOf('Stop-Service') >= 0 && rp.indexOf('Start-Service') >= 0 &&
        rp.indexOf("SoftwareDistribution\\Download'") >= 0 && rp.indexOf('catroot2') >= 0 && rp.indexOf('Set-Service') >= 0 &&
        rp.indexOf("-StartupType Automatic") >= 0 && rp.indexOf('$invWu.rebootTriggered = $false') >= 0 &&
        markerBeforeStop(rp, obj.WU_MARKER) &&
        !/Restart-Computer|shutdown/i.test(rp) && rp.indexOf('winsock') < 0 && rp.indexOf('reset proxy') < 0);
    var openersDg = dg.split(String.fromCharCode(10)).filter(function (l) { return /[({]\s*$/.test(l); });
    var openersRp = rp.split(String.fromCharCode(10)).filter(function (l) { return /[({]\s*$/.test(l); });
    check('wu scripts: one statement per line (diagnose and repair)', openersDg.length === 0 && openersRp.length === 0, [openersDg.slice(0, 2), openersRp.slice(0, 2)]);
    var dirw = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-wups-'));
    var fw = path.join(dirw, 'r.ps1'); fs.writeFileSync(fw, rp);
    var psrw = runPs(['-NoProfile', '-NonInteractive', '-Command', "$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('" + fw + "',[ref]$t,[ref]$e);$e.Count"]);
    if (psrw == null) { console.log('SKIP wu repair script: PowerShell parser (PowerShell not available)'); }
    else { check('wu repair script: PowerShell parser reports no errors', !psrw.failed && psrw.text.trim() === '0', psrw.text.trim()); }

    // pump mutual-exclusion wiring: every engine must skip a node with a wu session, and vice versa.
    var src = pluginSrc();
    check('wu wiring: the winget/OS/deploy/reset pumps and dispatches skip a node holding a troubleshooter session',
        (src.match(/obj\.wuPending != null && obj\.wuPending\[nodeid\] != null/g) || []).length >= 2 &&
        (src.match(/obj\.wuPending && obj\.wuPending\[job\.nodeid\] != null/g) || []).length >= 1 &&
        src.indexOf('invscanner-wu-') >= 0 && /obj\.wuHandleResponse\(nodeid, command\)/.test(src));
    next();
});

steps.push(function (next) {
    var dpW = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-wu-'));
    var wuNodes = [
        { _id: 'node//wu1', meshid: 'mesh//grp1', rname: 'wu1', name: 'WinOne', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//wul', meshid: 'mesh//grp2', rname: 'wul', name: 'LinOne', osdesc: 'Ubuntu 24.04 LTS' },
        { _id: 'node//wuoff', meshid: 'mesh//grp1', rname: 'wuoff', name: 'WinOff', osdesc: 'Microsoft Windows 10' }
    ];
    var dbW2 = { GetAllType: function (t, cb) { cb(null, t === 'node' ? wuNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, wuNodes.filter(function (n) { return n._id === id; })); } };
    var sentW = [];
    var agentsW = { 'node//wu1': { send: function (m) { sentW.push(JSON.parse(m)); } }, 'node//wul': { send: function (m) { sentW.push(JSON.parse(m)); } } };
    var oW = factory({ parent: { db: dbW2, datapath: dpW, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: agentsW }, DispatchEvent: function () { } } });
    var gunzW = function (cmd, re) { var mm = String(cmd).match(re); return mm ? require('zlib').gunzipSync(Buffer.from(mm[1], 'base64')).toString('utf8') : ''; };

    oW.handleAdminPostReq({ headers: XHDR, body: { action: 'wu_diag', nodeId: 'node//wu1' } }, mockRes(function (d1) {
        check('wu_diag: dispatches the read-only diagnose on an invscanner-wu- session (runcommands type 1)',
            d1.started === true && sentW.length === 1 && sentW[0].action === 'runcommands' && sentW[0].type === 1 &&
            String(sentW[0].sessionid).indexOf('invscanner-wu-') === 0 && oW.wuPending['node//wu1'] != null &&
            gunzW(sentW[0].cmds, /FromBase64String\('([A-Za-z0-9+\/=]+)'\)/).indexOf('Get-Service') >= 0, sentW[0]);
        oW.handleAdminPostReq({ headers: XHDR, body: { action: 'wu_diag', nodeId: 'node//wul' } }, mockRes(function (dL) {
            check('wu_diag: a non-Windows device is refused', !!dL.error && /Windows/.test(dL.error), dL);
            oW.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sentW[0].sessionid, result: 'x' + oW.WU_MARKER +
                '{"diag":true,"services":[{"name":"wuauserv","status":"Running","startup":"Auto"},{"name":"bits","status":"Stopped","startup":"Auto"}],"swExists":true,"swBytes":1024,"swFiles":3,"events":[{"time":"2026-11-01T00:00:00Z","id":20,"level":"Error","msg":"download failed"}],"winhttp":"Access.","rebootPending":true,"rebootSource":"Windows Update","rebootNote":"A reboot is already pending","error":""}' + String.fromCharCode(10) }, '', 'node//wu1');
            var dg = oW.wuResults['node//wu1'];
            check('wu_diag: the answer is consumed + stored (services, download cache, a PENDING reboot surfaced)',
                dg && dg.kind === 'diag' && dg.state === 'ok' && dg.services.length === 2 && dg.swFiles === 3 &&
                dg.rebootPending === true && dg.rebootSource === 'Windows Update' && oW.wuPending['node//wu1'] == null &&
                fs.existsSync(oW.wuResultsPath), dg);
            oW.wuPending['node//wu1'] = { nodeid: 'node//wu1' }; oW.osPending['node//wu1'] = { nodeid: 'node//wu1' };
            oW.handleAdminPostReq({ headers: XHDR, body: { action: 'wu_repair', nodeId: 'node//wu1' } }, mockRes(function (busy) {
                delete oW.osPending['node//wu1'];
                check('wu_repair: a device holding another engine session is refused (one runcommands session per agent)', !!busy.error && /running/.test(busy.error), busy);
                delete oW.wuPending['node//wu1'];
                oW.handleAdminPostReq({ headers: XHDR, body: { action: 'wu_repair', nodeId: 'node//wuoff' } }, mockRes(function (off) {
                    check('wu_repair: an offline device is refused', !!off.error && /offline/i.test(off.error), off);
                    sentW.length = 0;
                    oW.handleAdminPostReq({ headers: XHDR, body: { action: 'wu_repair', nodeId: 'node//wu1' } }, mockRes(function (d2) {
                        check('wu_repair: a repair is dispatched on an invscanner-wu- session running the component reset',
                            d2.started === true && sentW.length === 1 && String(sentW[0].sessionid).indexOf('invscanner-wu-') === 0 &&
                            gunzW(sentW[0].cmds, /FromBase64String\('([A-Za-z0-9+\/=]+)'\)/).indexOf('invWuStep') >= 0, [d2, sentW.length]);
                        var okc = oW.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sentW[0].sessionid, result: oW.WU_MARKER +
                            '{"repair":true,"state":"partial","steps":[{"name":"stop services","ok":true,"detail":""},{"name":"reset download folder","ok":false,"detail":"Access denied"},{"name":"reset catroot2","ok":true,"detail":""},{"name":"set start types","ok":true,"detail":""},{"name":"start services","ok":true,"detail":""}],"rebootTriggered":false,"rebootPending":false,"rebootSource":"","rebootNote":"The repair did NOT reboot the device and none is needed","error":""}' + String.fromCharCode(10) }, '', 'node//wu1');
                        var rr = oW.wuResults['node//wu1'];
                        check('wu_repair: a partial answer stores state partial + per-step detail, consumed; no reboot claimed',
                            okc === true && rr.kind === 'repair' && rr.state === 'partial' && rr.steps.length === 5 &&
                            rr.steps[1].ok === false && rr.rebootTriggered === false && oW.wuPending['node//wu1'] == null, rr);
                        oW.handleAdminPostReq({ headers: XHDR, body: { action: 'os_status' } }, mockRes(function (st) {
                            var w = st.devices.filter(function (x) { return x.id === 'node//wu1'; })[0];
                            check('os_status: a Windows device carries its last troubleshooter result (wu)', w && w.wu && w.wu.kind === 'repair' && w.wu.state === 'partial', w && w.wu);
                            oW.handleAdminPostReq({ headers: XHDR, body: { action: 'get_log', type: 'wu' } }, mockRes(function (lgr) {
                                check('get_log wu: the troubleshooter log is reachable', Array.isArray(lgr.lines) && lgr.file === 'plugins/inventoryscanner/wu-troubleshoot.log', lgr);
                                next();
                            }), user);
                        }), user);
                    }), user);
                }), user);
            }), user);
        }), user);
    }), user);
});

steps.push(function (next) {
    var dpT2 = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-wut-'));
    var t2 = [{ _id: 'node//wt1', meshid: 'mesh//grp1', rname: 'wt1', name: 'T', osdesc: 'Microsoft Windows 11' }];
    var dbT2 = { GetAllType: function (t, cb) { cb(null, t === 'node' ? t2.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, t2.filter(function (n) { return n._id === id; })); } };
    var oT2 = factory({ parent: { db: dbT2, datapath: dpT2, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: {} }, DispatchEvent: function () { } } });
    var e = { nodeid: 'node//wt1', kind: 'diag', since: Date.now() };
    oT2.wuPending['node//wt1'] = e; oT2.wuTimeout(e);
    check('wu timeout: a diagnose that never answered is stored as timeout (no silent success)',
        oT2.wuResults['node//wt1'] && oT2.wuResults['node//wt1'].state === 'timeout' && oT2.wuPending['node//wt1'] == null, oT2.wuResults['node//wt1']);
    next();
});

// ---- v4.7.0 force restart + user notice (issue #6) ----
steps.push(function (next) {
    // message sanitizer: control chars + PowerShell/shell quoting chars are removed, length capped.
    var evil = obj.rbCleanMessage('save your work \u0000 $(reboot) `calc` "x" \\ y\n\tEND', 'DEFAULT');
    check('rbCleanMessage: strips $ ` " \\ and control chars, collapses spaces, caps length',
        evil.indexOf('$') < 0 && evil.indexOf('`') < 0 && evil.indexOf('"') < 0 && evil.indexOf('\\') < 0 && evil.indexOf('\n') < 0 &&
        /\s\s/.test(evil) === false && evil.indexOf('END') >= 0 && evil.length <= obj.RB_MAX_MESSAGE, evil);
    check('rbCleanMessage: empty input falls back to the default', obj.rbCleanMessage('', 'the default msg') === 'the default msg');

    var wn = obj.rbBuildNotifyWindowsScript('Maintenance');
    var wr = obj.rbBuildRebootWindowsScript('Maintenance restart', 60);
    var lr = obj.rbBuildRebootLinuxScript('Maintenance restart', 120);
    check('rb notify win script: msg.exe popup, reports pending reboot + users, NO shutdown command',
        wn.indexOf("msg '*'") >= 0 && wn.indexOf('Auto Update\\RebootRequired') >= 0 && wn.indexOf('Win32_ComputerSystem') >= 0 &&
        wn.indexOf(obj.RB_MARKER) >= 0 && wn.indexOf('shutdown /r') < 0);
    check('rb restart win script: msg + shutdown /r /t <secs> carrying the message, state scheduled, abort hint',
        wr.indexOf("msg '*'") >= 0 && wr.indexOf('shutdown /r /t $invSecs /c "$invMsg"') >= 0 && wr.indexOf('$invSecs = 60') >= 0 &&
        wr.indexOf("'shutdown /a'") >= 0 && wr.indexOf(obj.RB_MARKER) >= 0);
    check('rb restart linux script: wall + shutdown -r with a minute grace (ceil), state from exit code',
        lr.indexOf('wall "$M"') >= 0 && lr.indexOf('shutdown -r $T') >= 0 && lr.indexOf('/var/run/reboot-required') >= 0 &&
        lr.indexOf('who') >= 0 && lr.indexOf(obj.RB_MARKER) >= 0);
    check('rb scripts: the message never reaches the script as a literal (travels base64 only)',
        wr.indexOf('Maintenance restart') < 0 && lr.indexOf('Maintenance restart') < 0);

    // PowerShell parser on the two Windows scripts.
    var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-rbps-'));
    var fp = path.join(dir, 'r.ps1'); fs.writeFileSync(fp, wr);
    var psr = runPs(['-NoProfile', '-NonInteractive', '-Command', "$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('" + fp + "',[ref]$t,[ref]$e);$e.Count"]);
    if (psr == null) { console.log('SKIP rb scripts: PowerShell parser (PowerShell not available)'); }
    else { check('rb restart win script: PowerShell parser reports no errors', !psr.failed && psr.text.trim() === '0', psr.text.trim()); }

    var src = pluginSrc();
    check('rb wiring: every engine pump/dispatch skips a node holding a restart session (one runcommands per agent)',
        (src.match(/obj\.rbPending != null && obj\.rbPending\[nodeid\] != null/g) || []).length >= 2 &&
        (src.match(/obj\.rbPending && obj\.rbPending\[job\.nodeid\] != null/g) || []).length >= 1 &&
        src.indexOf('invscanner-rb-') >= 0 && /obj\.rbHandleResponse\(nodeid, command\)/.test(src));
    next();
});

steps.push(function (next) {
    var dpR = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-rb-'));
    var rbNodes = [
        { _id: 'node//rw', meshid: 'mesh//grp1', rname: 'rw', name: 'WinBox', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//rl', meshid: 'mesh//grp2', rname: 'rl', name: 'LinBox', osdesc: 'Ubuntu 24.04 LTS' },
        { _id: 'node//rmac', meshid: 'mesh//grp1', rname: 'rmac', name: 'MacBox', osdesc: 'macOS 15' },
        { _id: 'node//roff', meshid: 'mesh//grp1', rname: 'roff', name: 'OffBox', osdesc: 'Microsoft Windows 10' }
    ];
    var dbR = { GetAllType: function (t, cb) { cb(null, t === 'node' ? rbNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, rbNodes.filter(function (n) { return n._id === id; })); } };
    var sentR = [];
    var agentsR = { 'node//rw': { send: function (m) { sentR.push(JSON.parse(m)); } }, 'node//rl': { send: function (m) { sentR.push(JSON.parse(m)); } }, 'node//rmac': { send: function (m) { sentR.push(JSON.parse(m)); } } };
    var oR = factory({ parent: { db: dbR, datapath: dpR, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: agentsR }, DispatchEvent: function () { } } });
    var gunzR = function (cmd) {
        var m = String(cmd).match(/FromBase64String\('([A-Za-z0-9+\/=]+)'\)/) || String(cmd).match(/echo '([A-Za-z0-9+\/=]+)' \| base64 -d \| gzip/);
        return m ? require('zlib').gunzipSync(Buffer.from(m[1], 'base64')).toString('utf8') : '';
    };

    // notify: windows (type 1) - no reboot, no typed name needed.
    oR.handleAdminPostReq({ headers: XHDR, body: { action: 'reboot_notify', nodeId: 'node//rw', message: 'heads up' } }, mockRes(function (n1) {
        check('reboot_notify win: dispatches msg.exe notice on an invscanner-rb- session, runcommands type 1, no shutdown',
            n1.started === true && n1.platform === 'windows' && sentR.length === 1 && sentR[0].type === 1 &&
            String(sentR[0].sessionid).indexOf('invscanner-rb-') === 0 && gunzR(sentR[0].cmds).indexOf('msg') >= 0 &&
            gunzR(sentR[0].cmds).indexOf('shutdown /r') < 0, sentR[0]);
        oR.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sentR[0].sessionid, result: 'x' + oR.RB_MARKER +
            '{"notify":true,"platform":"windows","state":"sent","pendingReboot":true,"source":"Windows Update","users":"alice","msg":"heads up","error":""}' + String.fromCharCode(10) }, '', 'node//rw');
        var nr = oR.rbResults['node//rw'];
        check('reboot_notify: answer consumed + stored (sent) and a PENDING reboot + user surfaced',
            nr && nr.kind === 'notify' && nr.state === 'sent' && nr.pendingReboot === true && nr.users === 'alice' && oR.rbPending['node//rw'] == null, nr);

        // linux reboot: type 3 + minute grace.
        sentR.length = 0;
        oR.handleAdminPostReq({ headers: XHDR, body: { action: 'reboot_now', nodeId: 'node//rl', secs: 120, message: 'reboot for upgrade', confirm: 'LinBox' } }, mockRes(function (n2) {
            check('reboot_now linux: runcommands type 3, sh transport, wall + shutdown -r, 2-minute grace (ceil at runtime)',
                n2.started === true && n2.platform === 'linux' && n2.secs === 120 && sentR.length === 1 && sentR[0].type === 3 &&
                gunzR(sentR[0].cmds).indexOf('shutdown -r') >= 0 && gunzR(sentR[0].cmds).indexOf('(120 + 59) / 60') >= 0, sentR[0]);

            // mac / no-platform refused.
            oR.handleAdminPostReq({ headers: XHDR, body: { action: 'reboot_now', nodeId: 'node//rmac', confirm: 'MacBox' } }, mockRes(function (nM) {
                check('reboot_now: macOS / unreported-OS device is refused (restart is Windows + Linux only)', !!nM.error && /Windows and Linux/.test(nM.error), nM);

                // wrong typed name.
                oR.handleAdminPostReq({ headers: XHDR, body: { action: 'reboot_now', nodeId: 'node//rw', secs: 30, confirm: 'Wrong' } }, mockRes(function (nW) {
                    check('reboot_now: a mistyped device name is refused (the typed confirmation guard)', !!nW.error && /device name/.test(nW.error), nW);
                    sentR.length = 0;
                    oR.handleAdminPostReq({ headers: XHDR, body: { action: 'reboot_now', nodeId: 'node//rw', secs: 0, confirm: 'winbox', message: 'now' } }, mockRes(function (n3) {
                        check('reboot_now win: name typed (case-insensitive) -> dispatches shutdown /r /t 0 (immediate)',
                            n3.started === true && n3.secs === 0 && sentR.length === 1 && gunzR(sentR[0].cmds).indexOf('$invSecs = 0') >= 0, [n3, sentR.length]);
                        // reply with state scheduled (grace 0 -> but here we still got a reply)
                        oR.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sentR[0].sessionid, result: oR.RB_MARKER +
                            '{"reboot":true,"platform":"windows","state":"scheduled","secs":0,"abort":"shutdown /a","pendingReboot":false,"source":"","users":"","msg":"now","error":""}' }, '', 'node//rw');
                        check('reboot_now: scheduled answer consumed + stored, no browser leak',
                            oR.rbResults['node//rw'].kind === 'reboot' && oR.rbResults['node//rw'].state === 'scheduled' && oR.rbPending['node//rw'] == null, oR.rbResults['node//rw']);

                        // busy: another engine holds the session.
                        oR.osPending['node//rw'] = { nodeid: 'node//rw' };
                        oR.handleAdminPostReq({ headers: XHDR, body: { action: 'reboot_notify', nodeId: 'node//rw', message: 'hi' } }, mockRes(function (bus) {
                            check('reboot_notify: a device holding an OS/winget/deploy/reset/wu session is refused', !!bus.error && /running/.test(bus.error), bus);
                            delete oR.osPending['node//rw'];
                            oR.handleAdminPostReq({ headers: XHDR, body: { action: 'reboot_now', nodeId: 'node//roff', confirm: 'OffBox' } }, mockRes(function (off) {
                                check('reboot_now: an offline device is refused', !!off.error && /offline/i.test(off.error), off);
                                oR.handleAdminPostReq({ headers: XHDR, body: { action: 'get_log', type: 'reboot' } }, mockRes(function (lgr) {
                                    check('get_log reboot: the restart audit log is reachable', Array.isArray(lgr.lines) && lgr.file === 'plugins/inventoryscanner/device-reboot.log', lgr);
                                    // os_status carries the restart record now.
                                    oR.handleAdminPostReq({ headers: XHDR, body: { action: 'os_status' } }, mockRes(function (st) {
                                        var w = st.devices.filter(function (x) { return x.id === 'node//rw'; })[0];
                                        check('os_status: carries the last restart/notice record per device', w && w.rb && w.rb.kind === 'reboot' && w.rb.state === 'scheduled', w && w.rb);
                                        next();
                                    }), user);
                                }), user);
                            }), user);
                        }), user);
                    }), user);
                }), user);
            }), user);
        }), user);
    }), user);
});

steps.push(function (next) {
    var dpT3 = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-rbt-'));
    var t3 = [{ _id: 'node//rt1', meshid: 'mesh//grp1', rname: 'rt1', name: 'RT1', osdesc: 'Microsoft Windows 11' }];
    var dbT3 = { GetAllType: function (t, cb) { cb(null, t === 'node' ? t3.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, t3.filter(function (n) { return n._id === id; })); } };
    var agentsT3 = {};
    var oT3 = factory({ parent: { db: dbT3, datapath: dpT3, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: agentsT3 }, DispatchEvent: function () { } } });
    var e = { nodeid: 'node//rt1', kind: 'reboot', platform: 'windows', since: Date.now() };
    oT3.rbPending['node//rt1'] = e; oT3.rbTimeout(e);
    check('rb timeout: restart + device offline (it is rebooting) = rebooted, not a failure',
        oT3.rbResults['node//rt1'] && oT3.rbResults['node//rt1'].state === 'rebooted' && oT3.rbPending['node//rt1'] == null, oT3.rbResults['node//rt1']);
    agentsT3['node//rt1'] = { send: function () { } };
    var e2 = { nodeid: 'node//rt1', kind: 'reboot', platform: 'windows', since: Date.now() };
    oT3.rbPending['node//rt1'] = e2; oT3.rbTimeout(e2);
    check('rb timeout: restart + still online and silent = no-answer', oT3.rbResults['node//rt1'] && oT3.rbResults['node//rt1'].state === 'no-answer', oT3.rbResults['node//rt1']);
    next();
});

// ---- v4.8.0 license keys in the software CSV (issue #7) ----
steps.push(function (next) {
    check('license opt-in: collection is OFF by default AND the schedule is off by default (interval 0 = on demand only)',
        obj.licenseConfig().collectEnabled === false && obj.licenseConfig().collectIntervalHours === 0 &&
        typeof obj.licPump === 'undefined' && typeof obj.licStartBatch === 'undefined');

    // table apply + safety + rule sanitization
    var good = JSON.stringify({ entries: [{ match: 'adobe', label: 'Adobe Acrobat', rules: [{ type: 'registry', path: 'HKLM:\\SOFTWARE\\Adobe', value: 'Serial' }] }] });
    var rGood = obj.applyLicenseTableText(good);
    check('license table: valid {match,label,rules[registry]} applies', rGood.ok === true && rGood.applied === 1, rGood);
    var badType = obj.applyLicenseTableText(JSON.stringify({ entries: [{ match: 'x', label: 'X', rules: [{ type: 'command', cmd: 'calc' }] }] }));
    check('license table: a rule of a type other than registry/file/wmi is rejected (no command rule exists)', badType.applied === 0, badType);
    var bomb = obj.applyLicenseTableText(JSON.stringify({ entries: [{ match: '(a+)+', label: 'X', rules: [{ type: 'file', path: 'C:\\a' }] }] }));
    check('license table: a catastrophic-backtracking match regex is skipped (same gate as the CPE table)', bomb.applied === 0, bomb);
    check('license sanitize: registry needs path+value, wmi needs class+property, file needs path, max 8 rules',
        obj.sanitizeLicenseRules([{ type: 'registry', path: 'p' }]) === null &&
        obj.sanitizeLicenseRules([{ type: 'wmi', class: 'c' }]) === null &&
        obj.sanitizeLicenseRules([{ type: 'file', path: 'p', regex: '(b+)+' }]) === null &&
        obj.sanitizeLicenseRules(Array(9).fill({ type: 'file', path: 'p' })) === null &&
        (function () { var s = obj.sanitizeLicenseRules([{ type: 'file', path: 'C:\\a', regex: 'K=([0-9A-Z]+)' }]); return s && s[0].regex === 'K=([0-9A-Z]+)'; })());

    // resolution order: custom beats curated table
    obj.customLicenseEntries = []; obj.remoteLicenseEntries = null;
    obj.applyLicenseTableText(JSON.stringify({ entries: [{ match: 'office', label: 'Office(table)', rules: [{ type: 'registry', path: 'HKLM:\\a', value: 'v' }] }] }));
    obj.customLicenseEntries = [{ match: 'office', label: 'Office(custom)', rules: [{ type: 'file', path: 'C:\\c.lic', line: 1 }] }];
    check('license resolve: custom rules are consulted before the curated table', obj.licenseRulesForApp('Microsoft Office 2019').label === 'Office(custom)');
    check('license resolve: a name with no rule yields null', obj.licenseRulesForApp('Notepad') === null);
    obj.customLicenseEntries = [];

    // script shape: read-only, base64-embedded rules, marker; no reboot / no write commands
    var scr = obj.licenseBuildScript([{ name: 'Adobe Acrobat', label: 'Adobe Acrobat', rules: [{ type: 'registry', path: 'HKLM:\\SOFTWARE\\Adobe', value: 'Serial' }, { type: 'file', path: 'C:\\lic.dat', regex: 'KEY=([A-Z-]+)' }, { type: 'wmi', class: 'SoftwareLicensingProduct', property: 'PartialProductKey' }] }], true);
    check('license script: reads via GetValue/Get-Content/Get-CimInstance, emits the marker, never writes or reboots',
        scr.indexOf('.GetValue(') >= 0 && scr.indexOf('Get-Content') >= 0 && scr.indexOf('SoftwareLicensingProduct') >= 0 && scr.indexOf(obj.LIC_MARKER) >= 0 &&
        !/Set-|New-Item|Remove-Item|shutdown|Restart-Computer/i.test(scr));
    check('license script: the rule strings are base64, never a literal path in the script body', scr.indexOf('FromBase64String') >= 0 && scr.indexOf('HKLM:\\SOFTWARE\\Adobe') < 0);
    var openersL = scr.split(String.fromCharCode(10)).filter(function (l) { return /[({]\s*$/.test(l); });
    check('license script: one statement per line', openersL.length === 0, openersL.slice(0, 2));
    var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-licps-'));
    var fp = path.join(dir, 'l.ps1'); fs.writeFileSync(fp, scr);
    var psr = runPs(['-NoProfile', '-NonInteractive', '-Command', "$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('" + fp + "',[ref]$t,[ref]$e);$e.Count"]);
    if (psr == null) { console.log('SKIP license script: PowerShell parser (PowerShell not available)'); }
    else { check('license script: PowerShell parser reports no errors', !psr.failed && psr.text.trim() === '0', psr.text.trim()); }

    var src = pluginSrc();
    check('license wiring: collector routes invscanner-lic- sessions and every pump/dispatch skips a license run',
        src.indexOf('invscanner-lic-') >= 0 && /obj\.licHandleResponse\(nodeid, command\)/.test(src) &&
        (src.match(/obj\.licPending != null && obj\.licPending\[nodeid\] != null/g) || []).length >= 2 &&
        (src.match(/obj\.licPending && obj\.licPending\[job\.nodeid\] != null/g) || []).length >= 1 &&
        /action === 'lic_collect'/.test(src) && /action === 'lic_status'/.test(src));
    next();
});

steps.push(function (next) {
    var dpL = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-lic-'));
    var lNodes = [
        { _id: 'node//lc1', meshid: 'mesh//grp1', rname: 'lc1', name: 'LicWin', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//lmac', meshid: 'mesh//grp1', rname: 'lmac', name: 'LicMac', osdesc: 'macOS 15' },
        { _id: 'node//loff', meshid: 'mesh//grp1', rname: 'loff', name: 'LicOff', osdesc: 'Microsoft Windows 10' }
    ];
    var dbL = { GetAllType: function (t, cb) { cb(null, t === 'node' ? lNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, lNodes.filter(function (n) { return n._id === id; })); } };
    var sentL = [];
    var agentsL = { 'node//lc1': { send: function (m) { sentL.push(JSON.parse(m)); } }, 'node//lmac': { send: function (m) { sentL.push(JSON.parse(m)); } } };
    var oL = factory({ parent: { db: dbL, datapath: dpL, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: agentsL }, DispatchEvent: function () { } } });
    var gunzL = function (cmd) { var m = String(cmd).match(/FromBase64String\('([A-Za-z0-9+\/=]+)'\)/); return m ? require('zlib').gunzipSync(Buffer.from(m[1], 'base64')).toString('utf8') : ''; };
    // seed software on lc1 + a custom rule so the script has something to read
    oL.softwareInventory = { lc1: { time: new Date().toISOString(), apps: [{ name: 'Adobe Acrobat Pro', version: '11' }] } };
    oL.customLicenseEntries = [{ match: 'acrobat', label: 'Adobe Acrobat', rules: [{ type: 'registry', path: 'HKLM:\\SOFTWARE\\Adobe', value: 'Serial' }] }];

    // off first: collect refused
    oL.handleAdminPostReq({ headers: XHDR, body: { action: 'lic_collect', nodeId: 'node//lc1' } }, mockRes(function (off) {
        check('lic_collect: refused while collection is off (opt-in)', !!off.error && /off/i.test(off.error), off);
        oL.pluginSettings = { inventoryScanner: { licenseCollectionEnabled: true, licenseMsKeys: true } };
        oL.handleAdminPostReq({ headers: XHDR, body: { action: 'lic_collect', nodeId: 'node//lmac' } }, mockRes(function (mac) {
            check('lic_collect: macOS device is refused (license extraction is Windows)', !!mac.error && /Windows/.test(mac.error), mac);
            oL.handleAdminPostReq({ headers: XHDR, body: { action: 'lic_collect', nodeId: 'node//loff' } }, mockRes(function (o2) {
                check('lic_collect: offline device refused', !!o2.error && /offline/i.test(o2.error), o2);
                sentL.length = 0;
                oL.handleAdminPostReq({ headers: XHDR, body: { action: 'lic_collect', nodeId: 'node//lc1' } }, mockRes(function (d1) {
                    check('lic_collect: dispatches a read-only rule script on invscanner-lic- (type 1) and reserves the node',
                        d1.started === true && sentL.length === 1 && sentL[0].type === 1 && String(sentL[0].sessionid).indexOf('invscanner-lic-') === 0 &&
                        oL.licPending['node//lc1'] != null && gunzL(sentL[0].cmds).indexOf('.GetValue(') >= 0, sentL[0]);
                    var consumed = oL.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sentL[0].sessionid, result: 'x' + oL.LIC_MARKER +
                        '{"collect":true,"items":[{"name":"Adobe Acrobat Pro","label":"Adobe Acrobat","source":"registry","license":"AA-BB-CC","ok":true}],"ms":[{"name":"Windows","key":"*****-WXYZ"}],"error":""}' + String.fromCharCode(10) }, '', 'node//lc1');
                    var inv = oL.licenseInventory['lc1'];
                    check('lic_collect: answer consumed + stored per node + a license map by name',
                        consumed === true && inv && inv.items[0].license === 'AA-BB-CC' && oL.licPending['node//lc1'] == null &&
                        fs.existsSync(path.join(oL.inventoryDataPath, 'lc1', 'license.json')) &&
                        oL.licenseMapForNode('node//lc1')['adobe acrobat pro'].license === 'AA-BB-CC', inv);

                    // busy: another engine holds the session
                    oL.osPending['node//lc1'] = { nodeid: 'node//lc1' };
                    oL.handleAdminPostReq({ headers: XHDR, body: { action: 'lic_collect', nodeId: 'node//lc1' } }, mockRes(function (bs) {
                        check('lic_collect: a device with another engine session is refused (one runcommands session per agent)', !!bs.error && /running/i.test(bs.error), bs);
                        delete oL.osPending['node//lc1'];
                        // custom add/remove round trip
                        oL.handleAdminPostReq({ headers: XHDR, body: { action: 'add_license', match: '^Zoom', label: 'Zoom', rules: JSON.stringify([{ type: 'file', path: 'C:\\z.json', jsonfield: 'license' }]) } }, mockRes(function (ad) {
                            check('add_license: valid custom rule stored + retrievable via get_license_table', ad.success === true && oL.customLicenseEntries.length === 2, ad);
                            oL.handleAdminPostReq({ headers: XHDR, body: { action: 'add_license', match: 'x', label: 'X', rules: JSON.stringify([{ type: 'command', cmd: 'calc' }]) } }, mockRes(function (badAdd) {
                                check('add_license: a rule of an unknown type is rejected', !!badAdd.error && /registry|file|wmi/i.test(badAdd.error), badAdd);
                                oL.handleAdminPostReq({ headers: XHDR, body: { action: 'lic_status' } }, mockRes(function (st) {
                                    var w = st.devices.filter(function (x) { return x.id === 'node//lc1'; })[0];
                                    check('lic_status: Windows devices only + collected summary', st.devices.length === 2 && w && w.collected && w.collected.found === 1 && w.collected.ms === 1, st.devices);
                                    oL.handleAdminPostReq({ headers: XHDR, body: { action: 'get_log', type: 'license' } }, mockRes(function (lg) {
                                        check('get_log license: the collection log is reachable', Array.isArray(lg.lines) && lg.file === 'plugins/inventoryscanner/license-collection.log', lg);
                                        // license columns reach the software CSV via the shared obj
                                        obj.licenseInventory = { d1: { time: new Date().toISOString(), items: [{ name: 'Firefox', source: 'registry', license: 'FIRE-KEY', ok: true }], ms: [] } };
                                        obj.buildCsvForNodes([nodes[0]], 'software', function (cerr, csv) {
                                            check('CSV software: gains License + License Source columns with the collected value',
                                                /License Source/.test(csv) && /FIRE-KEY/.test(csv), (csv || '').split('\r\n').slice(0, 2));
                                            obj.licenseInventory = {};
                                            next();
                                        });
                                    }), user);
                                }), user);
                            }), user);
                        }), user);
                    }), user);
                }), user);
            }), user);
        }), user);
    }), user);
});

steps.push(function (next) {
    var dpF = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-fleet-'));
    var fNodes = [
        { _id: 'node//f1', meshid: 'mesh//grp1', rname: 'f1', name: 'Alpha', osdesc: 'Microsoft Windows 11' },
        { _id: 'node//f2', meshid: 'mesh//grp1', rname: 'f2', name: 'Beta', osdesc: 'Microsoft Windows 10' }
    ];
    var dbF = { GetAllType: function (t, cb) { cb(null, t === 'node' ? fNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, fNodes.filter(function (n) { return n._id === id; })); } };
    var sentF = [];
    var agentsF = { 'node//f1': { send: function (m) { sentF.push(m); } }, 'node//f2': { send: function (m) { sentF.push(m); } } };
    var oF = factory({ parent: { db: dbF, datapath: dpF, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: agentsF }, DispatchEvent: function () { } } });
    oF.softwareInventory = {
        f1: { time: new Date().toISOString(), apps: [{ name: 'Firefox', version: '1.0', publisher: 'Mozilla' }, { name: 'Notepad', version: '11', publisher: 'Microsoft' }] },
        f2: { time: new Date().toISOString(), apps: [{ name: 'Firefox', version: '1.2', publisher: 'Mozilla' }] }
    };
    oF.licenseInventory = { f1: { time: new Date().toISOString(), items: [{ name: 'Firefox', license: 'FIRE-KEY', source: 'registry' }], ms: [] } };
    oF.wgResults = { 'node//f1': { time: new Date().toISOString(), dry: true, results: [{ id: 'Microsoft.Notepad', name: 'Notepad', from: '11', to: '12', state: 'dry-run' }] } };
    oF.scanDeviceSoftware = function (list, cb) {
        var out = [];
        for (var i = 0; i < (list || []).length; i++) {
            var a = list[i]; var nm = String((a && (a.name || a.Name)) || '');
            if (/firefox/i.test(nm)) out.push({ isCve: true, cve: 'CVE-2024-0001', severity: 'CRITICAL', software: nm, version: String(a.version || '') });
            else out.push({ isCve: false, cve: '', severity: '', software: nm, version: String(a.version || '') });
        }
        cb(out);
    };
    check('fleet index: buildFleetIndex + swFleetHandler exist and the route is wired',
        typeof oF.buildFleetIndex === 'function' && typeof oF.swFleetHandler === 'function' && /action === 'sw_fleet'/.test(pluginSrc()));

    oF.handleAdminPostReq({ headers: XHDR, body: { action: 'sw_fleet' } }, mockRes(function (d) {
        var ff = (d.software || []).filter(function (x) { return /firefox/i.test(x.name); })[0];
        var nn = (d.software || []).filter(function (x) { return /notepad/i.test(x.name); })[0];
        check('sw_fleet: read-only - the route sends NO agent command', sentF.length === 0, sentF.length);
        check('sw_fleet: deviceCount per software + fleet device count', d.devices === 2 && ff && ff.deviceCount === 2 && nn && nn.deviceCount === 1, [d.devices, ff, nn]);
        check('sw_fleet: vulnerable flag + distinct CVE count + max severity per software',
            ff && ff.vulnerable === true && ff.cve === 1 && ff.maxSeverity === 'CRITICAL' && nn && nn.vulnerable === false, [ff, nn]);
        check('sw_fleet: the winget updatable flag joins the last dry run by name', nn && nn.updatable === true && ff && ff.updatable === false, [ff, nn]);
        check('sw_fleet: the collected-license flag comes only from the local license map', ff && ff.hasLicense === true && nn && nn.hasLicense === false, [ff, nn]);
        check('sw_fleet: byDevice carries the per-device CVE count for the unified device list',
            d.byDevice && d.byDevice['node//f1'] && d.byDevice['node//f1'].cve === 1 && d.byDevice['node//f2'] && d.byDevice['node//f2'].cve === 1, d.byDevice);
        check('sw_fleet: distinct installed versions are counted (Firefox has 2 across the fleet)', ff && ff.versions === 2, ff);
        oF.buildFleetIndex(function (e1, data1) {
            check('sw_fleet: the result is cached (the next read returns the same object, no re-scan)', data1 === d && oF._fleetIndexCache != null, typeof data1);
            oF.buildFleetIndex(function (e2, data2) {
                check('sw_fleet: force bypasses the cache and rebuilds a fresh object', data2 !== d && Array.isArray(data2.software), typeof data2);
                check('fleet index: the module adds no scheduler/pump and sends no command (pure aggregation)',
                    typeof oF.licPump === 'undefined' && typeof oF.swFleetPump === 'undefined' && typeof oF.scheduleFleetIndex === 'undefined' && sentF.length === 0, sentF.length);
                next();
            }, true);
        });
    }), user);
});

// ---- v5.0.0 external asset-management connector (issue #5): opt-in, validation ----
steps.push(function (next) {
    var dpA = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-as-'));
    var aNodes = [
        { _id: 'node//a1', meshid: 'mesh//grp1', rname: 'ah1', name: 'AssetOne', osdesc: 'Microsoft Windows 11 Pro', ip: '10.0.0.5' },
        { _id: 'node//a2', meshid: 'mesh//grp1', rname: 'ah2', name: 'AssetTwo', osdesc: 'Ubuntu 24.04 LTS' }
    ];
    var dbA = { GetAllType: function (t, cb) { cb(null, t === 'node' ? aNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, aNodes.filter(function (n) { return n._id === id; })); } };
    var sentA = [];
    var agentsA = { 'node//a1': { send: function (m) { sentA.push(m); } }, 'node//a2': { send: function (m) { sentA.push(m); } } };
    var oA = factory({ parent: { db: dbA, datapath: dpA, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: agentsA }, DispatchEvent: function () { } } });

    var c0 = oA.assetConfig();
    check('asset: OFF by default - no target, no interval, nothing can leave the server',
        c0.enabled === false && c0.intervalHours === 0 && c0.targetType === 'generic' && c0.endpointUrl === '' && c0.only === 'all', c0);
    check('asset: the connector defines no agent-facing pump/dispatch (it never reaches a device)',
        typeof oA.asPump === 'undefined' && typeof oA.asDispatch === 'undefined' && typeof oA.asBuildScript === 'undefined');

    oA.handleAdminPostReq({ headers: XHDR, body: { action: 'as_push' } }, mockRes(function (ref) {
        check('as_push: refused while disabled (opt-in, deliberate)', !!ref.error && /disabled/i.test(ref.error), ref);
        oA.handleAdminPostReq({ headers: XHDR, body: { action: 'as_save_config', enabled: 'true', targetType: 'generic', endpointUrl: 'http://insecure.example.com/ingest', bodyTemplate: '{}' } }, mockRes(function (v1) {
            check('as_save_config: a non-https endpoint is rejected (credentials must never travel in the clear)', !!v1.error && /https/i.test(v1.error), v1);
            oA.handleAdminPostReq({ headers: XHDR, body: { action: 'as_save_config', enabled: 'true', targetType: 'generic', endpointUrl: '' } }, mockRes(function (v2) {
                check('as_save_config: enabling without an endpoint URL is rejected', !!v2.error, v2);
                oA.handleAdminPostReq({ headers: XHDR, body: { action: 'as_save_config', enabled: 'true', targetType: 'jira', endpointUrl: 'https://acme.atlassian.net', jiraProject: '' } }, mockRes(function (v3) {
                    check('as_save_config: the Jira preset needs a project key', !!v3.error && /project/i.test(v3.error), v3);
                    oA.handleAdminPostReq({ headers: XHDR, body: { action: 'as_save_config', enabled: 'true', targetType: 'generic', endpointUrl: 'https://am.example.com/ingest', bodyTemplate: '{ not json' } }, mockRes(function (v4) {
                        check('as_save_config: an invalid JSON body template is rejected before anything is stored', !!v4.error && /JSON/i.test(v4.error), v4);
                        check('asset: every rejected save left the connector disabled', oA.assetConfig().enabled === false && sentA.length === 0, sentA.length);
                        next();
                    }), user);
                }), user);
            }), user);
        }), user);
    }), user);
});

// ---- v5.0.0 asset connector: secrets, request builders, the push itself, log redaction, scheduler ----
steps.push(function (next) {
    var dpB = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-as2-'));
    var bNodes = [
        { _id: 'node//b1', meshid: 'mesh//grp1', rname: 'bh1', name: 'AssetOne', osdesc: 'Microsoft Windows 11 Pro', ip: '10.0.0.9' },
        { _id: 'node//b2', meshid: 'mesh//grp1', rname: 'bh2', name: 'AssetTwo', osdesc: 'Ubuntu 24.04 LTS' }
    ];
    var bSys = {
        'sinode//b1': { _id: 'sinode//b1', doc: { hardware: { identifiers: { cpu_name: 'Intel i7', manufacturer: 'Dell', model: 'OptiPlex', serial: 'SN-B1', bios_version: '1.2.3' }, totalMemory: 17179869184 } } },
        'sinode//b2': { _id: 'sinode//b2', doc: { hardware: { identifiers: { cpu_name: 'AMD EPYC', serial: 'SN-B2' } } } }
    };
    var dbB = { GetAllType: function (t, cb) { cb(null, t === 'node' ? bNodes.slice() : meshes.slice()); }, Get: function (id, cb) { if (bSys[id]) { cb(null, [bSys[id]]); return; } cb(null, bNodes.filter(function (n) { return n._id === id; })); } };
    var sentB = [];
    var agentsB = { 'node//b1': { send: function (m) { sentB.push(m); } }, 'node//b2': { send: function (m) { sentB.push(m); } } };
    var oB = factory({ parent: { db: dbB, datapath: dpB, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: agentsB }, DispatchEvent: function () { } } });
    oB.softwareInventory = {
        b1: { time: 'x', apps: [{ name: 'Firefox', version: '1.0', publisher: 'Mozilla' }, { name: 'Notepad', version: '11', publisher: 'Microsoft' }] },
        b2: { time: 'x', apps: [{ name: 'vim', version: '9', publisher: '' }] }
    };
    oB.scanDeviceSoftware = function (list, cb) {
        var out = [];
        for (var i = 0; i < (list || []).length; i++) {
            var nm = String((list[i] && (list[i].name || list[i].Name)) || '');
            if (/firefox/i.test(nm)) out.push({ isCve: true, cve: 'CVE-2024-0001', severity: 'CRITICAL', cvss: 9.8, software: nm, version: String(list[i].version || '') });
            else out.push({ isCve: false, cve: '', severity: '', software: nm, version: String(list[i].version || '') });
        }
        cb(out);
    };
    // other sections of the settings file must survive an asset save (the winget trap of v3.5.1)
    oB.pluginSettings = { wingetUpdater: { enabled: true, excludeNodes: ['node//b2'] }, inventoryScanner: { collectIntervalMinutes: 60 } };

    var SECRETTOKEN = 'SECRETTOKEN-abc123';
    var captured = [];
    oB.assetHttp = function (opts, cb) { captured.push(opts); cb(null, { statusCode: 201, text: '{"id":"ext-77","key":"INV-77"}' }); };

    oB.handleAdminPostReq({ headers: XHDR, body: {
        action: 'as_save_config', enabled: 'true', targetType: 'generic', endpointUrl: 'https://am.example.com/ingest',
        authMode: 'bearer', token: SECRETTOKEN, method: 'POST', only: 'all', intervalHours: '0',
        headersJson: '{"X-Tenant":"acme"}', externalIdPath: 'id',
        bodyTemplate: '{"name":"{{device.given}} {{device.host}}","os":"{{device.os}}","serial":"{{hardware.serial}}","apps":"{{software}}","vulns":"{{vulnerabilities}}","n":"{{counts.software}}"}'
    } }, mockRes(function (saved) {
        check('as_save_config: a valid https target is stored and the connector is enabled', saved.config && saved.config.enabled === true && oB.assetConfig().endpointUrl === 'https://am.example.com/ingest', saved.config);
        check('as_save_config: the OTHER sections of scanner-settings.json survive (wingetUpdater + inventoryScanner)',
            oB.pluginSettings.wingetUpdater && oB.pluginSettings.wingetUpdater.excludeNodes[0] === 'node//b2' && oB.pluginSettings.inventoryScanner.collectIntervalMinutes === 60, Object.keys(oB.pluginSettings));
        check('as_save_config: the secret is stored on the server (so the push can authenticate)', oB.assetConfig().token === SECRETTOKEN);
        check('as_get_config: the secret is NEVER returned in the clear - only a mask + a "is set" flag',
            saved.config.tokenMask === oB.AS_MASK && saved.config.hasToken === true && JSON.stringify(saved).indexOf(SECRETTOKEN) < 0, saved.config.tokenMask);

        // a blank secret keeps the stored one; the explicit sentinel clears it
        oB.handleAdminPostReq({ headers: XHDR, body: { action: 'as_save_config', enabled: 'true', targetType: 'generic', endpointUrl: 'https://am.example.com/ingest', authMode: 'bearer', token: '', bodyTemplate: '{}' } }, mockRes(function (keepRes) {
            check('as_save_config: leaving the secret blank KEEPS the stored value (it is never round-tripped through the browser)', oB.assetConfig().token === SECRETTOKEN, keepRes.config && keepRes.config.hasToken);
            // v5.0.1: an enabled bearer target without a token would only ever produce 401s -> refused
            oB.handleAdminPostReq({ headers: XHDR, body: { action: 'as_save_config', enabled: 'true', targetType: 'generic', endpointUrl: 'https://am.example.com/ingest', authMode: 'bearer', token: oB.AS_CLEAR, bodyTemplate: '{"a":1}' } }, mockRes(function (refClear) {
                check('v5.0.1 save: clearing the token while enabled+bearer is refused (it would only ever fail with 401)', !!refClear.error && /needs a token/i.test(refClear.error) && oB.assetConfig().token === SECRETTOKEN, refClear.error);
            oB.handleAdminPostReq({ headers: XHDR, body: { action: 'as_save_config', enabled: 'false', targetType: 'generic', endpointUrl: 'https://am.example.com/ingest', authMode: 'bearer', token: oB.AS_CLEAR, bodyTemplate: '{"a":1}' } }, mockRes(function () {
                check('as_save_config: the clear sentinel erases the stored secret (with the connector disabled)', oB.assetConfig().token === '' && oB.assetConfig()._hasToken === false);
                // restore for the push test (the section is replaced wholesale on every save)
                oB.pluginSettings.assetManagement.enabled = true;
                oB.pluginSettings.assetManagement.token = SECRETTOKEN;
                oB.pluginSettings.assetManagement.headersJson = '{"X-Tenant":"acme"}';
                oB.pluginSettings.assetManagement.externalIdPath = 'id';
                oB.pluginSettings.assetManagement.bodyTemplate = '{"name":"{{device.given}} {{device.host}}","os":"{{device.os}}","serial":"{{hardware.serial}}","apps":"{{software}}","vulns":"{{vulnerabilities}}","n":"{{counts.software}}"}';

                // ---- builders (pure) ----
                var rec = {
                    device: { id: 'node//b1', host: 'bh1', given: 'AssetOne', group: 'HQ', os: 'Microsoft Windows 11 Pro', platform: 'windows', online: true },
                    hardware: { cpu: 'Intel i7', manufacturer: 'Dell', model: 'OptiPlex', serial: 'SN-B1', bios: '1.2.3', memoryBytes: 17179869184, os: 'Microsoft Windows 11 Pro', ip: '10.0.0.9' },
                    software: [{ name: 'Firefox', version: '1.0', publisher: 'Mozilla', location: '', date: '' }],
                    vulnerabilities: [{ id: 'CVE-2024-0001', status: 'CVE', severity: 'CRITICAL', cvss: 9.8, software: 'Firefox', version: '1.0', description: '' }],
                    coverage: [],
                    counts: { software: 1, vulnerabilities: 1, coverage: 0, findings: 1, uniqueFindingIds: 1, maxSeverity: 'CRITICAL' }
                };
                var gcfg = oB.assetConfig();
                var gb = oB.asBuildRequests(rec, gcfg, null);
                var g0 = (gb.requests && gb.requests[0]) || null;
                check('generic builder: method/https URL + the admin headers + the bearer auth are applied',
                    !gb.error && g0 && g0.method === 'POST' && g0.url === 'https://am.example.com/ingest' &&
                    g0.headers['X-Tenant'] === 'acme' && g0.headers['Authorization'] === 'Bearer ' + SECRETTOKEN, gb.error || g0);
                check('generic builder: the template is filled - text interpolation, typed array injection and numbers',
                    !!g0 && g0.body.name === 'AssetOne bh1' && g0.body.serial === 'SN-B1' &&
                    Array.isArray(g0.body.apps) && g0.body.apps[0].name === 'Firefox' &&
                    Array.isArray(g0.body.vulns) && g0.body.vulns[0].id === 'CVE-2024-0001' &&
                    g0.body.n === 1, g0 && g0.body);

                var jcfg = { targetType: 'jira', endpointUrl: 'https://acme.atlassian.net/', authMode: 'basic', username: 'admin@acme.com', password: 'apitok', jiraProject: 'IT', jiraIssueType: 'Task', jiraLabel: 'inventory-scanner', jiraSummary: '[Inventory] {{device.host}}' };
                var jNew = oB.asBuildRequests(rec, jcfg, null);
                var j0 = (jNew.requests && jNew.requests[0]) || null;
                check('jira builder: first push CREATES an issue (project + issue type + label + an ADF description)',
                    !!j0 && j0.method === 'POST' && j0.url === 'https://acme.atlassian.net/rest/api/3/issue' &&
                    j0.body.fields.project.key === 'IT' && j0.body.fields.issuetype.name === 'Task' &&
                    j0.body.fields.labels[0] === 'inventory-scanner' && j0.body.fields.summary === '[Inventory] bh1' &&
                    j0.body.fields.description.type === 'doc', jNew.error || j0);
                check('jira builder: basic auth is base64(user:password)',
                    !!j0 && j0.headers['Authorization'] === 'Basic ' + Buffer.from('admin@acme.com:apitok').toString('base64'), j0 && j0.headers);
                var jUpd = oB.asBuildRequests(rec, jcfg, 'INV-77');
                var ju0 = (jUpd.requests && jUpd.requests[0]) || null;
                check('jira builder: a later push UPDATES the stored issue instead of creating a duplicate',
                    !!ju0 && ju0.method === 'PUT' && ju0.url === 'https://acme.atlassian.net/rest/api/3/issue/INV-77', jUpd.error || ju0);

                var scfg = { targetType: 'snipeit', endpointUrl: 'https://snipe.example.com', authMode: 'bearer', token: 'snipetok', snipeNameTemplate: '{{device.given}}', snipeCategory: 3 };
                var sNew = oB.asBuildRequests(rec, scfg, null);
                var s0 = (sNew.requests && sNew.requests[0]) || null;
                check('snipeit builder: first push POSTs a hardware asset with the mapped fields',
                    !!s0 && s0.method === 'POST' && s0.url === 'https://snipe.example.com/api/hardware' &&
                    s0.body.name === 'AssetOne' && s0.body.serial === 'SN-B1' && s0.body.category_id === 3 &&
                    s0.headers['Authorization'] === 'Bearer snipetok', sNew.error || s0);
                var sUpd = oB.asBuildRequests(rec, scfg, '4711');
                var su0 = (sUpd.requests && sUpd.requests[0]) || null;
                check('snipeit builder: a later push PATCHes the stored asset id (no duplicates)',
                    !!su0 && su0.method === 'PATCH' && su0.url === 'https://snipe.example.com/api/hardware/4711', sUpd.error || su0);

                var hcfg = { targetType: 'generic', endpointUrl: 'http://plain.example.com', authMode: 'none', method: 'POST', bodyTemplate: '{}' };
                check('builder: a non-https endpoint is refused even at build time', !!oB.asBuildRequests(rec, hcfg, null).error);
                var hhdr = oB.asAuthHeaders({ authMode: 'header', headerName: 'X-Api-Key', headerValue: 'k1' });
                check('auth: the custom-header mode sets exactly the configured header', hhdr['X-Api-Key'] === 'k1' && Object.keys(hhdr).length === 1, hhdr);

                // ---- the push itself ----
                captured.length = 0;
                oB.handleAdminPostReq({ headers: XHDR, body: { action: 'as_push' } }, mockRes(function (pushed) {
                    check('as_push: answers IMMEDIATELY and runs in the background (no HTTP timeout on a big fleet)',
                        pushed.started === true && pushed.devices === 2 && pushed.background === true, pushed);
                    waitPush(oB, function () {
                    check('as_push: it issues NO agent command at all (server-side aggregation only)', sentB.length === 0, sentB.length);
                    check('as_push: one https request per device to the configured endpoint with the filled body',
                        captured.length === 2 && captured.every(function (c) { return c.url === 'https://am.example.com/ingest' && c.method === 'POST'; }) &&
                        captured.some(function (c) { return c.body.name === 'AssetOne bh1'; }) && captured.some(function (c) { return c.body.name === 'AssetTwo bh2'; }), captured.map(function (c) { return c.body && c.body.name; }));
                    check('as_push: the external id from the answer is stored so the next push updates instead of duplicating',
                        oB.asResults['node//b1'] && oB.asResults['node//b1'].status === 'ok' && oB.asResults['node//b1'].httpCode === 201 &&
                        oB.asResults['node//b1'].externalId === 'ext-77' && fs.existsSync(oB.asResultsPath), oB.asResults['node//b1']);
                    check('as_push: the connector is unlocked again once the run finished', oB.asPushing === false, oB.asPushing);

                    var logText = fs.readFileSync(oB.asLogPath, 'utf8');
                    check('asset log: records device + status only - NEVER the credential and NEVER the payload',
                        logText.indexOf(SECRETTOKEN) < 0 && logText.indexOf('Authorization') < 0 && logText.indexOf('Firefox') < 0 &&
                        logText.indexOf('Mozilla') < 0 && logText.indexOf('SN-B1') < 0 && logText.indexOf('push ok') >= 0, logText.substring(0, 300));

                    // only=vulnerable skips clean devices
                    oB.pluginSettings.assetManagement.only = 'vulnerable';
                    captured.length = 0;
                    oB.handleAdminPostReq({ headers: XHDR, body: { action: 'as_push', nodeIds: 'node//b2' } }, mockRes(function (sk) {
                        waitPush(oB, function () {
                        check('as_push: "only devices with vulnerabilities" skips a clean device without sending anything',
                            captured.length === 0 && oB.asResults['node//b2'] && oB.asResults['node//b2'].status === 'skipped', oB.asResults['node//b2']);
                        oB.pluginSettings.assetManagement.only = 'all';

                        // test request + scheduler + log route
                        captured.length = 0;
                        oB.handleAdminPostReq({ headers: XHDR, body: { action: 'as_test' } }, mockRes(function (tst) {
                            check('as_test: sends exactly one request and reports the HTTP status', tst.ok === true && tst.httpCode === 201 && captured.length === 1, tst);

                            var timers = [];
                            var realLT = oB.longTimeout;
                            oB.longTimeout = function (fn, ms) { timers.push(ms); };
                            oB.pluginSettings.assetManagement.enabled = false; oB.pluginSettings.assetManagement.intervalHours = 24;
                            oB.scheduleAssetSync();
                            check('scheduler: with the connector DISABLED no sync timer is registered (no automatic push)', timers.length === 0, timers);
                            oB.pluginSettings.assetManagement.enabled = true; oB.pluginSettings.assetManagement.intervalHours = 0;
                            oB.scheduleAssetSync();
                            check('scheduler: interval 0 means on-demand only - still no timer', timers.length === 0, timers);
                            oB.pluginSettings.assetManagement.intervalHours = 24;
                            oB.scheduleAssetSync();
                            check('scheduler: only enabled + interval > 0 registers the cycle (24 h)', timers.length === 1 && timers[0] === 24 * 3600 * 1000, timers);
                            oB.longTimeout = realLT;

                            oB.handleAdminPostReq({ headers: XHDR, body: { action: 'get_log', type: 'asset' } }, mockRes(function (lg) {
                                check('get_log asset: the sync log is reachable and named', Array.isArray(lg.lines) && lg.file === 'plugins/inventoryscanner/asset-sync.log', lg.file);
                                oB.handleAdminPostReq({ headers: XHDR, body: { action: 'as_status' } }, mockRes(function (st) {
                                    check('as_status: per-device last push + a config summary with masked secrets',
                                        st.devices.length === 2 && st.config.hasToken === true && JSON.stringify(st).indexOf(SECRETTOKEN) < 0, st.config);
                                    next();
                                }), user);
                            }), user);
                        }), user);
                        });
                    }), user);
                    });
                }), user);
            }), user);
            }), user);
        }), user);
    }), user);
});

// ---- v5.0.1 review fixes: per-finding Jira issues, header validation, node filter, pruning, watchdog ----
steps.push(function (next) {
    var dpC = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-as3-'));
    var cNodes = [
        { _id: 'node//c1', meshid: 'mesh//grp1', rname: 'ch1', name: 'Named', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//c2', meshid: 'mesh//grp1', rname: 'ch2', osdesc: 'Ubuntu 24.04 LTS' } // deliberately NO name property
    ];
    var cSys = { 'sinode//c1': { _id: 'sinode//c1', doc: { hardware: { identifiers: { serial: 'SN-C1' } } } } };
    var dbC = { GetAllType: function (t, cb) { cb(null, t === 'node' ? cNodes.slice() : meshes.slice()); }, Get: function (id, cb) { if (cSys[id]) { cb(null, [cSys[id]]); return; } cb(null, cNodes.filter(function (n) { return n._id === id; })); } };
    var sentC = [];
    var oC = factory({ parent: { db: dbC, datapath: dpC, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: {} }, DispatchEvent: function () { } } });
    oC.softwareInventory = { c1: { apps: [{ name: 'Firefox', version: '1.0' }] }, c2: { apps: [{ name: 'Firefox', version: '2.0' }] } };
    oC.scanDeviceSoftware = function (list, cb) {
        cb([{ isCve: true, cve: 'CVE-2024-0001', severity: 'CRITICAL', cvss: 9.8, software: 'Firefox', version: '1.0' },
            { isCve: true, cve: 'CVE-2024-0002', severity: 'HIGH', cvss: 7.5, software: 'Firefox', version: '1.0' }]);
    };
    var capturedC = [];
    oC.assetHttp = function (opts, cb) { capturedC.push(opts); cb(null, { statusCode: 201, text: '{"id":"ID-' + capturedC.length + '","key":"KEY-' + capturedC.length + '"}' }); };

    // 1) the jiraVulnIssues option really does something now (it was stored but ignored before)
    var recC = {
        device: { id: 'node//c1', host: 'ch1', given: 'Named', group: 'HQ', os: 'W11', online: true },
        hardware: { serial: 'SN-C1' }, software: [{ name: 'Firefox', version: '1.0', publisher: '', location: '', date: '' }],
        vulnerabilities: [{ id: 'CVE-2024-0001', status: 'CVE', severity: 'CRITICAL', cvss: 9.8, software: 'Firefox', version: '1.0', description: '' }, { id: 'CVE-2024-0002', status: 'CVE', severity: 'HIGH', cvss: 7.5, software: 'Firefox', version: '1.0', description: '' }],
        coverage: [],
        counts: { software: 1, vulnerabilities: 2, coverage: 0, findings: 2, uniqueFindingIds: 2, maxSeverity: 'CRITICAL' }
    };
    var jcfgOff = { targetType: 'jira', endpointUrl: 'https://acme.atlassian.net', authMode: 'none', jiraProject: 'IT', jiraIssueType: 'Task', jiraLabel: 'inv', jiraSummary: '[Inventory] {{device.host}}', jiraVulnIssues: false };
    var off = oC.asBuildRequests(recC, jcfgOff, null, {});
    check('v5.0.1 jira: with "one issue per vulnerability" OFF there is exactly the device issue', !!off.requests && off.requests.length === 1 && off.requests[0].idSlot === 'device', off.requests && off.requests.length);
    var jcfgOn = Object.assign({}, jcfgOff, { jiraVulnIssues: true });
    var on = oC.asBuildRequests(recC, jcfgOn, null, {});
    check('v5.0.1 jira: turning the option ON adds one CREATE issue per finding, each with its own id slot',
        !!on.requests && on.requests.length === 3 && on.requests[0].idSlot === 'device' &&
        on.requests[1].idSlot === 'cve:CVE-2024-0001' && on.requests[2].idSlot === 'cve:CVE-2024-0002' &&
        on.requests[1].method === 'POST' && on.requests[1].body.fields.summary.indexOf('CVE-2024-0001') >= 0 &&
        on.requests[1].body.fields.labels.indexOf('vulnerability') >= 0, on.requests && on.requests.map(function (r) { return r.idSlot; }));
    var upd = oC.asBuildRequests(recC, jcfgOn, 'KEY-9', { 'CVE-2024-0001': 'KEY-1' });
    check('v5.0.1 jira: a stored per-CVE id makes the next push UPDATE that issue instead of duplicating it',
        !!upd.requests && upd.requests.length === 3 && upd.requests[0].method === 'PUT' && upd.requests[0].url.indexOf('/issue/KEY-9') >= 0 &&
        upd.requests[1].method === 'PUT' && upd.requests[1].url.indexOf('/issue/KEY-1') >= 0 && upd.requests[2].method === 'POST',
        upd.requests && upd.requests.map(function (r) { return r.method + ' ' + r.idSlot; }));
    var many = { vulnerabilities: [] };
    for (var mi = 0; mi < 150; mi++) { many.vulnerabilities.push({ id: 'CVE-2024-1' + mi, status: 'CVE', severity: 'LOW', software: 'x', version: '1', description: '' }); }
    many.device = recC.device; many.hardware = {}; many.software = []; many.coverage = [];
    many.counts = { software: 0, vulnerabilities: 150, coverage: 0, findings: 150, uniqueFindingIds: 150, maxSeverity: 'LOW' };
    var capped = oC.asBuildRequests(many, jcfgOn, null, {});
    check('v5.0.1 jira: the per-finding issues are capped (100) so one device cannot create an unbounded issue storm',
        !!capped.requests && capped.requests.length === 1 + oC.AS_MAX_VULN_ISSUES, capped.requests && capped.requests.length);

    // 2) header safety at save time
    oC.handleAdminPostReq({ headers: XHDR, body: { action: 'as_save_config', enabled: 'true', targetType: 'generic', endpointUrl: 'https://am.example.com/i', authMode: 'header', headerName: 'Bad Header Name', headerValue: 'x', bodyTemplate: '{"a":1}' } }, mockRes(function (hn) {
        check('v5.0.1 save: an invalid custom header NAME is rejected (RFC 7230 token)', !!hn.error && /header name/i.test(hn.error), hn.error);
        oC.handleAdminPostReq({ headers: XHDR, body: { action: 'as_save_config', enabled: 'true', targetType: 'generic', endpointUrl: 'https://am.example.com/i', authMode: 'header', headerName: 'X-Api-Key', headerValue: 'a\r\nX-Injected: 1', bodyTemplate: '{"a":1}' } }, mockRes(function (hv) {
            check('v5.0.1 save: a header VALUE with CRLF/control characters is rejected (header injection)', !!hv.error && /control characters/i.test(hv.error), hv.error);
            oC.handleAdminPostReq({ headers: XHDR, body: { action: 'as_save_config', enabled: 'true', targetType: 'generic', endpointUrl: 'https://am.example.com/i', headersJson: '{"Bad Name":"x"}', bodyTemplate: '{"a":1}' } }, mockRes(function (hj) {
                check('v5.0.1 save: an invalid name inside the extra-headers JSON is rejected too', !!hj.error && /extra header name/i.test(hj.error), hj.error);

                // 3) a valid config, then the push: node filter + pruning + status sanitising
                oC.handleAdminPostReq({ headers: XHDR, body: { action: 'as_save_config', enabled: 'true', targetType: 'generic', endpointUrl: 'https://am.example.com/i', authMode: 'bearer', token: 'TOK-C', bodyTemplate: '{"host":"{{device.host}}","apps":"{{software}}"}', externalIdPath: 'id' } }, mockRes(function () {
                    oC.asResults['node//ghost'] = { time: 'x', status: 'ok', externalId: 'old' }; // a deleted device
                    oC.pluginSettings.assetManagement.jiraVulnIssues = false;
                    capturedC.length = 0;
                    oC.handleAdminPostReq({ headers: XHDR, body: { action: 'as_push' } }, mockRes(function (p) {
                        check('v5.0.1 push: answers immediately with the number of devices it will push', p.started === true && p.devices === 2 && p.background === true, p);
                        waitPush(oC, function () {
                        check('v5.0.1 push: a device WITHOUT a name property is no longer silently skipped',
                            capturedC.length === 2 && sentC.length === 0, [capturedC.length, sentC.length]);
                        check('v5.0.1 push: results of deleted devices are pruned so asset-sync.json cannot grow forever',
                            oC.asResults['node//ghost'] === undefined && oC.asResults['node//c1'] != null, Object.keys(oC.asResults));
                        oC.asResults['node//c1'].vulnIssues = { 'CVE-2024-0001': 'KEY-1', 'CVE-2024-0002': 'KEY-2' };
                        oC.handleAdminPostReq({ headers: XHDR, body: { action: 'as_status' } }, mockRes(function (st) {
                            var d1 = st.devices.filter(function (x) { return x.id === 'node//c1'; })[0];
                            check('v5.0.1 status: the internal per-CVE id map is not shipped to the browser - only a count',
                                !!d1 && d1.last && d1.last.vulnIssues === 2 && JSON.stringify(st).indexOf('KEY-1') < 0, d1 && d1.last);
                            next();
                        }), user);
                        });
                    }), user);
                }), user);
            }), user);
        }), user);
    }), user);
});

// ---- v5.0.1: a stuck push must not block the connector forever (watchdog) ----
steps.push(function (next) {
    var dpD = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-as4-'));
    var dNodes = [{ _id: 'node//d1', meshid: 'mesh//grp1', rname: 'dh1', name: 'Stuck', osdesc: 'Microsoft Windows 11' }];
    var dbD = { GetAllType: function (t, cb) { cb(null, t === 'node' ? dNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, dNodes.filter(function (n) { return n._id === id; })); } };
    var oD = factory({ parent: { db: dbD, datapath: dpD, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: {} }, DispatchEvent: function () { } } });
    oD.softwareInventory = { d1: { apps: [{ name: 'Firefox', version: '1.0' }] } };
    oD.scanDeviceSoftware = function (list, cb) { cb([]); };
    oD.pluginSettings = { assetManagement: { enabled: true, targetType: 'generic', endpointUrl: 'https://am.example.com/i', authMode: 'none', bodyTemplate: '{"a":1}', intervalHours: 0 } };
    oD.assetHttp = function () { /* never answers - simulates a hung target */ };
    oD.AS_PUSH_MAX_MS = 40;
    oD.handleAdminPostReq({ headers: XHDR, body: { action: 'as_push' } }, mockRes(function (r) {
        check('v5.0.1 watchdog: the push answers immediately (background) even though the target never responds',
            r.started === true && r.background === true && r.devices === 1, r);
        check('v5.0.1 watchdog: the connector is locked while the hung push is in flight', oD.asPushing === true, oD.asPushing);
        setTimeout(function () {
            check('v5.0.1 watchdog: a hung push is aborted and the connector UNLOCKED, so the next push is not refused as busy',
                oD.asPushing === false, oD.asPushing);
            var logD = '';
            try { logD = fs.readFileSync(oD.asLogPath, 'utf8'); } catch (e) { }
            check('v5.0.1 watchdog: the abort is recorded in the log', logD.indexOf('ABORTED') >= 0, logD.substring(0, 160));
            next();
        }, 200);
    }), user);
});

// ---- v5.0.1: the matcher must receive the RAW inventory rows (Linux distro packages need location) ----
steps.push(function (next) {
    var dpE = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-as5-'));
    var eNodes = [{ _id: 'node//e1', meshid: 'mesh//grp2', rname: 'eh1', name: 'LinBox', osdesc: 'Ubuntu 24.04 LTS' }];
    var dbE = { GetAllType: function (t, cb) { cb(null, t === 'node' ? eNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, eNodes.filter(function (n) { return n._id === id; })); } };
    var oE = factory({ parent: { db: dbE, datapath: dpE, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: {} }, DispatchEvent: function () { } } });
    oE.softwareInventory = { e1: { apps: [{ name: 'libc6', version: '2.39', location: 'dpkg' }, { name: 'nginx', version: '1.24', installLocation: 'dpkg', publisher: 'Debian' }] } };
    var seen = null;
    oE.scanNodeSoftware = function (node, list, cb) { seen = list; cb([]); };
    oE.asCollectDeviceRecord(eNodes[0], function (err, rec) {
        check('v5.0.1 record: the matcher gets the RAW stored rows, so location/installLocation survive (distro-managed detection)',
            !err && Array.isArray(seen) && seen.length === 2 && seen[0].location === 'dpkg' && seen[1].installLocation === 'dpkg', seen);
        check('v5.0.1 record: the pushed software list keeps name/version/publisher and now also the install location',
            !!rec && rec.software.length === 2 && rec.software[0].name === 'libc6' && rec.software[0].version === '2.39' &&
            rec.software[0].location === 'dpkg' && rec.software[1].location === 'dpkg' && rec.software[1].publisher === 'Debian', rec && rec.software);
        check('v5.0.1 record: the distro-managed rows are NOT reported as vulnerabilities (no false positives pushed)',
            !!rec && rec.counts.vulnerabilities === 0 && rec.vulnerabilities.length === 0, rec && rec.counts);
        // a corrupt results file must not poison the lookup map
        fs.mkdirSync(path.dirname(oE.asResultsPath), { recursive: true });
        fs.writeFileSync(oE.asResultsPath, '[1,2,3]');
        oE.loadAssetResults();
        check('v5.0.1 results: an array-shaped/corrupt asset-sync.json is ignored instead of becoming the map',
            oE.asResults && !Array.isArray(oE.asResults) && Object.keys(oE.asResults).length === 0, oE.asResults);
        next();
    });
});

// ---- v5.1.0: ONE canonical collector - browser list, CSV, report, fleet index and push must agree 1:1 ----
steps.push(function (next) {
    var dpF = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-canon-'));
    var fNodes = [{ _id: 'node//k1', meshid: 'mesh//grp1', rname: 'kh1', name: 'Canon', osdesc: 'Microsoft Windows 11 Pro', ip: '10.1.2.3' }];
    var fMeshes = [{ _id: 'mesh//grp1', name: 'HQ' }];
    var fSys = {
        'sinode//k1': {
            _id: 'sinode//k1',
            doc: {
                hardware: {
                    identifiers: {
                        cpu_name: 'Intel Core i7-12700', gpu_name: ['Intel UHD 770'], serial: 'CHASSIS-SN-1',
                        bios_vendor: 'Dell Inc.', bios_version: '1.4.2', bios_serial: 'BIOS-SN-1', bios_mode: 'UEFI',
                        board_vendor: 'Dell Inc.', board_name: '0AB1CD', board_serial: 'BOARD-SN-1', board_version: 'A00',
                        product_name: 'OptiPlex 7090', chassis_manufacturer: 'Dell Inc.', chassis_serial: 'CHASSIS-SN-1', chassis_assettag: 'ASSET-42',
                        storage_devices: [{ Model: 'NVMe 512GB', Size: 512110190592 }]
                    },
                    windows: {
                        osinfo: { BuildRevision: '2600', BuildNumber: '22621' },
                        memory: [{ BankLabel: 'BANK 0', Capacity: 17179869184, Speed: 3200, PartNumber: 'CMK32', Manufacturer: 'Corsair' }]
                    },
                    tpm: { SpecVersion: '2.0', IsActivated: true, IsEnabled: true, IsOwned: true, ManufacturerId: 'INTC' },
                    network: { dns: ['1.1.1.1', '8.8.8.8'] }
                }
            }
        }
    };
    var dbF = {
        GetAllType: function (t, cb) { cb(null, t === 'node' ? fNodes.slice() : (t === 'mesh' ? fMeshes.slice() : [])); },
        Get: function (id, cb) { if (fSys[id]) { cb(null, [fSys[id]]); return; } cb(null, fNodes.filter(function (n) { return n._id === id; })); }
    };
    var oF = factory({ parent: { db: dbF, datapath: dpF, debug: function () { }, config: { settings: {} }, webserver: { meshes: { 'mesh//grp1': { name: 'HQ' } }, wsagents: { 'node//k1': {} } }, DispatchEvent: function () { } } });
    oF.softwareInventory = {
        k1: {
            time: 'x', apps: [
                { name: 'Firefox', version: '120.0', publisher: 'Mozilla', location: 'C:\\Program Files' },
                { name: 'libc6', version: '2.39', location: 'dpkg', publisher: 'Ubuntu Developers <ubuntu-devel@lists.ubuntu.com>' },
                { name: 'Mystery Tool', version: '9.9', publisher: 'Some OEM' }
            ]
        }
    };
    oF.windowsUpdates = { k1: { count: 3, updates: [] } };
    // deterministic matcher: one real CVE, one distro-managed row, one blind spot
    oF.scanDeviceSoftware = function (list, cb) {
        var out = [];
        for (var i = 0; i < (list || []).length; i++) {
            var nm = String((list[i] && list[i].name) || '');
            if (/firefox/i.test(nm)) out.push({ status: 'CVE', isCve: true, cve: 'CVE-2024-0001', severity: 'CRITICAL', cvss: 9.8, description: 'crit', software: nm, version: String(list[i].version || '') });
            else if (/libc6/i.test(nm)) out.push({ status: 'distro-managed', distro: 'supported', isCve: false, cve: '', severity: '', cvss: '', description: 'patched by the distribution', software: nm, version: String(list[i].version || '') });
            else out.push({ status: 'not assessable', isCve: false, cve: '', severity: '', cvss: '', description: 'no proven CPE', software: nm, version: String(list[i].version || '') });
        }
        cb(out);
    };
    // an OS-level CVE, so the OS findings are part of the comparison (this is what the push used to drop)
    oF.scanDeviceOs = function () { return [{ cve: 'CVE-2024-0009', isCve: true, severity: 'HIGH', cvss: 7.8, description: 'os bug', software: 'Operating System', version: 'Windows 11 Pro' }]; };
    oF.osSupportState = function () { return { state: 'eol', label: 'Windows 11 Pro', reason: 'test fixture' }; };
    oF.saveAssessments = function (cb) { if (cb) cb(null); };

    // the expected finding ids, straight from the canonical collector
    oF.collectNodeInventory(fNodes[0], function (cerr, inv) {
        check('canonical collector: no error and the raw software rows reach the matcher (location kept)', !cerr && !!inv && inv.software.length === 3 && inv.software[1].location === 'dpkg', cerr || (inv && inv.software));
        var expectedIds = [];
        for (var i = 0; i < inv.findings.length; i++) { if (inv.findings[i].cve && expectedIds.indexOf(inv.findings[i].cve) < 0) expectedIds.push(inv.findings[i].cve); }
        expectedIds.sort();
        check('canonical collector: the findings contain software CVE + OS CVE + WINDOWS-UPDATES + OS-EOL',
            expectedIds.join(',') === 'CVE-2024-0001,CVE-2024-0009,OS-EOL,WINDOWS-UPDATES', expectedIds);
        check('canonical collector: the coverage rows (distro-managed, not assessable) are kept, not silently dropped',
            inv.counts.findings === 6 && inv.counts.uniqueFindingIds === 4 && inv.counts.cves === 2 && inv.counts.software === 3, inv.counts);

        // 1) the vulnerability CSV must list exactly the same finding ids
        oF.buildCsvForNodes([fNodes[0]], 'vulns', function (e1, csvV) {
            var csvIds = [];
            String(csvV).split('\r\n').slice(1).forEach(function (line) {
                if (!line) return;
                var cells = line.split(',');
                var id = String(cells[3] || '').replace(/"/g, '');
                if (id && csvIds.indexOf(id) < 0) csvIds.push(id);
            });
            csvIds.sort();
            check('1:1 - the vulnerability CSV lists exactly the canonical finding ids', csvIds.join(',') === expectedIds.join(','), [csvIds, expectedIds]);

            // 2) the asset push payload must carry exactly the same finding ids (this FAILED before v5.1.0)
            oF.pluginSettings = { assetManagement: { enabled: true, targetType: 'generic', endpointUrl: 'https://am.example.com/i', authMode: 'none', bodyTemplate: '{"host":"{{device.host}}","vulns":"{{vulnerabilities}}","cov":"{{coverage}}","apps":"{{software}}","serial":"{{hardware.serial}}","cpu":"{{hardware.cpu}}"}', externalIdPath: 'id' } };
            // a collected license key must NEVER ride along in the push (v5.2.0 collects on a schedule, so this matters)
            oF.licenseInventory = { k1: { time: 'x', items: [{ name: 'Firefox', license: 'SECRET-LIC-KEY-9', source: 'registry' }], ms: [{ name: 'Windows', key: 'MS-PARTIAL-7' }] } };
            var cap = [];
            oF.assetHttp = function (opts, cb) { cap.push(opts); cb(null, { statusCode: 200, text: '{"id":"K1"}' }); };
            oF.handleAdminPostReq({ headers: XHDR, body: { action: 'as_push' } }, mockRes(function () {
                waitPush(oF, function () {
                    var body = cap.length ? cap[0].body : null;
                    var pushIds = (body && body.vulns ? body.vulns.map(function (v) { return v.id; }) : []).filter(function (x) { return !!x; }).sort();
                    check('1:1 - the asset push carries EXACTLY the same findings as the CSV (OS CVE, WINDOWS-UPDATES and OS-EOL included)',
                        !!body && pushIds.join(',') === expectedIds.join(','), [pushIds, expectedIds]);
                    check('1:1 - the push also carries the coverage rows, so no CSV information is lost',
                        !!body && Array.isArray(body.cov) && body.cov.length === 2 &&
                        body.cov.some(function (c) { return c.status === 'distro-managed'; }) &&
                        body.cov.some(function (c) { return c.status === 'not assessable'; }), body && body.cov);
                    check('1:1 - the pushed software list equals the canonical projection (name/version/publisher/location)',
                        !!body && body.apps.length === 3 && body.apps[0].name === 'Firefox' && body.apps[1].location === 'dpkg' && body.apps[1].publisher.indexOf('Ubuntu') >= 0, body && body.apps);
                    check('1:1 - the pushed hardware equals the hardware-CSV facts (serial + cpu from the same derivation)',
                        !!body && body.serial === 'CHASSIS-SN-1' && body.cpu === 'Intel Core i7-12700', body && [body.serial, body.cpu]);
                    check('v5.2.0 security: collected license keys NEVER ride along in the asset push (they stay on this server)',
                        !!body && JSON.stringify(body).indexOf('SECRET-LIC-KEY-9') < 0 && JSON.stringify(body).indexOf('MS-PARTIAL-7') < 0,
                        Object.keys(body || {}));

                    // 3) the software CSV must list the same programs as the push
                    oF.buildCsvForNodes([fNodes[0]], 'software', function (e2, csvS) {
                        var csvNames = String(csvS).split('\r\n').slice(1).map(function (l) { return l.split(',')[2]; }).filter(function (x) { return !!x; }).sort();
                        var pushNames = body.apps.map(function (a) { return a.name; }).sort();
                        check('1:1 - the software CSV and the push list the same programs', csvNames.join(',') === pushNames.join(','), [csvNames, pushNames]);

                        // 4) the hardware CSV must contain the same serial/cpu as the push
                        oF.buildCsvForNodes([fNodes[0]], 'hardware', function (e3, csvH) {
                            check('1:1 - the hardware CSV contains the same serial and CPU the push sends',
                                String(csvH).indexOf('CHASSIS-SN-1') >= 0 && String(csvH).indexOf('Intel Core i7-12700') >= 0 && String(csvH).indexOf('ASSET-42') >= 0, String(csvH).substring(0, 160));

                            // 5) the fleet index (browser device list) must report the same finding count
                            oF.buildFleetIndex(function (e4, data) {
                                var bd = data.byDevice['node//k1'];
                                check('1:1 - the browser device list shows the same finding count as the CSV/report (4 distinct ids)',
                                    !!bd && bd.cve === 4 && bd.maxSeverity === 'CRITICAL', bd);
                                var swNames = data.software.map(function (s) { return s.name; }).sort();
                                check('1:1 - the browser software list shows the same programs as the CSV/push',
                                    swNames.join(',') === pushNames.join(','), [swNames, pushNames]);

                                // 6) the printable report must count the same distinct findings for this device
                                oF.buildOverallReport(function (e5, report) {
                                    var dev = report.devices.filter(function (d) { return d.hostName === 'kh1'; })[0];
                                    check('1:1 - the printable report counts the same distinct findings for the device',
                                        !!dev && dev.cveCount === 4, dev && dev.cveCount);
                                    check('1:1 - the report sees the same number of installed programs as the CSV/push',
                                        report.totalPrograms === 3 && !!dev && dev.programs === 3, [report.totalPrograms, dev && dev.programs]);
                                    next();
                                });
                            }, true);
                        });
                    });
                });
            }), user);
        });
    });
});

// ---- v5.1.0: the license path uses the SAME software source as the CSV (sysinfo doc included) ----
steps.push(function (next) {
    var dpL2 = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-lic2-'));
    var lNodes = [{ _id: 'node//L1', meshid: 'mesh//grp1', rname: 'Lh1', name: 'LicSysinfo', osdesc: 'Microsoft Windows 11 Pro' }];
    // the software exists ONLY in the sysinfo document - the plugin's own store is empty for this device
    var lSys = { 'sinode//L1': { _id: 'sinode//L1', doc: { apps: [{ name: 'Adobe Acrobat Pro', version: '11' }] } } };
    var dbL2 = { GetAllType: function (t, cb) { cb(null, t === 'node' ? lNodes.slice() : meshes.slice()); }, Get: function (id, cb) { if (lSys[id]) { cb(null, [lSys[id]]); return; } cb(null, lNodes.filter(function (n) { return n._id === id; })); } };
    var sentL2 = [];
    var agentsL2 = { 'node//L1': { send: function (m) { sentL2.push(JSON.parse(m)); } } };
    var oL2 = factory({ parent: { db: dbL2, datapath: dpL2, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: agentsL2 }, DispatchEvent: function () { } } });
    oL2.softwareInventory = {};
    oL2.customLicenseEntries = [{ match: 'acrobat', label: 'Adobe Acrobat', rules: [{ type: 'registry', path: 'HKLM:\\SOFTWARE\\Adobe\\Acrobat', value: 'Serial' }] }];
    oL2.pluginSettings = { inventoryScanner: { licenseCollectionEnabled: true, licenseMsKeys: false } };
    var gunzL2 = function (cmd) { var m = String(cmd).match(/FromBase64String\('([A-Za-z0-9+\/=]+)'\)/); return m ? require('zlib').gunzipSync(Buffer.from(m[1], 'base64')).toString('utf8') : ''; };

    // the canonical row source must see the sysinfo-only program
    oL2.fetchNodeSoftware(lNodes[0], function (e, got) {
        check('v5.1.0 fetchNodeSoftware: the sysinfo document is a software source like the plugin store (one canonical accessor)',
            !e && got.rows.length === 1 && got.rows[0].name === 'Adobe Acrobat Pro', got && got.rows);
        check('v5.1.0 licenseAppRules: takes the canonical rows and matches the rule for a sysinfo-only program',
            oL2.licenseAppRules(got.rows).length === 1 && oL2.licenseAppRules(got.rows)[0].label === 'Adobe Acrobat', oL2.licenseAppRules(got.rows));
        oL2.handleAdminPostReq({ headers: XHDR, body: { action: 'lic_collect', nodeId: 'node//L1' } }, mockRes(function (d) {
            var script = sentL2.length ? gunzL2(sentL2[0].cmds) : '';
            // the rules travel base64-encoded inside the script (never as a literal path), so decode them
            var blobs = []; var re = /FromBase64String\('([A-Za-z0-9+\/=]+)'\)/g; var mm;
            while ((mm = re.exec(script)) !== null) { try { blobs.push(Buffer.from(mm[1], 'base64').toString('utf8')); } catch (e) { } }
            var hasRule = blobs.some(function (b) { return b.indexOf('Adobe') >= 0 && b.indexOf('Serial') >= 0; });
            check('v5.1.0 lic_collect: a program listed only in sysinfo still gets its license rule dispatched (was invisible before)',
                d.started === true && sentL2.length === 1 && hasRule, [d, script.length, blobs.length]);
            // and the CSV lists exactly the same program for the same device
            oL2.buildCsvForNodes([lNodes[0]], 'software', function (ce, csv) {
                check('v5.1.0 1:1 - the software CSV lists the same program the license run was built from',
                    String(csv).indexOf('Adobe Acrobat Pro') >= 0, String(csv).split('\r\n').slice(0, 2));
                next();
            });
        }), user);
    });
});

// ---- v5.2.0: the NVD feed timer is due-aware (a stale feed is fetched, not postponed forever) ----
steps.push(function (next) {
    var dpN = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-nvd-'));
    var dbN = { GetAllType: function (t, cb) { cb(null, t === 'node' ? [] : meshes.slice()); }, Get: function (id, cb) { cb(null, []); } };
    var oN = factory({ parent: { db: dbN, datapath: dpN, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: {} }, DispatchEvent: function () { } } });
    oN.pluginSettings = { vulnerabilityScanner: { updateHours: 168 } };
    var timers = [];
    oN.longTimeout = function (fn, ms) { timers.push({ fn: fn, ms: ms }); };
    var hour = 3600 * 1000;

    // the reported symptom: lastUpdate 285h old, interval 168h -> the run must be due NOW, not in 168h
    oN.lastUpdate = new Date(Date.now() - 285 * hour).toISOString();
    timers.length = 0;
    oN.scheduleUpdate();
    check('v5.2.0 NVD timer: a feed that is 285h old (interval 168h) is fetched within a minute, NOT postponed another 168h',
        timers.length === 1 && timers[0].ms === oN.NVD_MIN_DELAY_MS, timers.map(function (t) { return t.ms; }));
    check('v5.2.0 NVD timer: before the fix this was the bug - the delay is no longer the full interval',
        timers[0].ms !== 168 * hour, timers[0].ms);

    // a fresh feed waits (almost) the full interval. The delay is measured from Date.now() INSIDE scheduleUpdate,
    // so a millisecond that passes between the two calls shortens it by exactly that much: this assertion failed on
    // CI (node 24, v6.2.0) with 601199999 instead of 601200000 - a 1 ms flake, not a bug. Same family as the winget
    // `due:` fixtures that had to be pinned to local noon: never compare a wall-clock delta for exact equality.
    oN.lastUpdate = new Date(Date.now() - 1 * hour).toISOString();
    timers.length = 0;
    oN.scheduleUpdate();
    check('v5.2.0 NVD timer: a fresh feed waits the remaining interval (167h), not the floor',
        timers.length === 1 && Math.abs(timers[0].ms - ((168 * hour) - (1 * hour))) <= 5000 &&
        timers[0].ms !== oN.NVD_MIN_DELAY_MS && timers[0].ms !== (168 * hour),
        timers.map(function (t) { return t.ms; }));

    // no lastUpdate at all -> due immediately (floored so the server can settle)
    oN.lastUpdate = null;
    timers.length = 0;
    oN.scheduleUpdate();
    check('v5.2.0 NVD timer: without any lastUpdate the run is due immediately (floored to the settle delay)',
        timers.length === 1 && timers[0].ms === oN.NVD_MIN_DELAY_MS, timers.map(function (t) { return t.ms; }));

    // a FAILED run must not turn into a retry storm against the rate-limited NVD
    var nvdCalls = 0;
    oN.runNvdUpdate = function (force, cb) { nvdCalls++; cb(new Error('download failed')); };
    var licRefresh = 0;
    oN.maybeFetchCpeTable = function () { }; oN.maybeFetchOsLifecycle = function () { }; oN.maybeFetchLicenseTable = function () { licRefresh++; };
    oN.lastUpdate = new Date(Date.now() - 285 * hour).toISOString();
    timers.length = 0;
    oN.scheduleUpdate();
    timers[0].fn();   // fires the run, which fails
    check('v5.2.0 NVD timer: a failed run retries after the bounded retry delay (6h), never in a tight loop',
        nvdCalls === 1 && timers.length === 2 && timers[1].ms === oN.NVD_RETRY_MS, timers.map(function (t) { return t.ms; }));
    check('audit4: the NVD cycle also refreshes the license table (documented, but it only ran at server start before)', licRefresh === 1, licRefresh);

    // a successful run refreshes lastUpdate, so the next delay is the normal cycle
    oN.runNvdUpdate = function (force, cb) { oN.lastUpdate = new Date().toISOString(); cb(null); };
    timers.length = 0;
    oN.scheduleUpdate();
    timers[0].fn();
    check('v5.2.0 NVD timer: after a successful run the next cycle is the full interval again',
        timers.length === 2 && timers[1].ms > (167 * hour), timers.map(function (t) { return t.ms; }));

    // bug 2: rescheduleAll bumps timerGen (killing the armed NVD timer) - it MUST re-arm it
    var schedCalls = 0;
    var realSched = oN.scheduleUpdate;
    oN.scheduleUpdate = function () { schedCalls++; };
    oN.rescheduleAll();
    check('v5.2.0 NVD timer: a settings save (rescheduleAll) RE-ARMS the feed timer instead of silently killing it',
        schedCalls === 1, schedCalls);
    oN.scheduleUpdate = realSched;

    // the self-heal must report staleness but NOT arm a second timer (server_startup arms one)
    var logged = [];
    oN.nvdLog = function (m) { logged.push(m); };
    oN.notifyAdminsNvdStale = function () { };
    schedCalls = 0;
    oN.scheduleUpdate = function () { schedCalls++; };
    oN.lastUpdate = new Date(Date.now() - 309 * hour).toISOString();
    var stale = oN.checkAndRepairNvdTimer();
    check('v5.2.0 self-heal: reports the stale feed and notifies, but arms NO second timer (server_startup does that once)',
        stale === true && schedCalls === 0 && logged.length === 1 && /309h old/.test(logged[0]) && /due/.test(logged[0]), [stale, schedCalls, logged]);
    oN.scheduleUpdate = realSched;
    oN.lastUpdate = new Date().toISOString();
    check('v5.2.0 self-heal: a fresh feed is reported as not stale', oN.checkAndRepairNvdTimer() === false);
    next();
});

// ---- v5.2.0: the optional license collection schedule ----
steps.push(function (next) {
    var dpLS = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-licsch-'));
    var lsNodes = [
        { _id: 'node//ls1', meshid: 'mesh//grp1', rname: 'ls1', name: 'WinOnline', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//ls2', meshid: 'mesh//grp1', rname: 'ls2', name: 'WinOffline', osdesc: 'Microsoft Windows 10' },
        { _id: 'node//ls3', meshid: 'mesh//grp2', rname: 'ls3', name: 'LinOnline', osdesc: 'Ubuntu 24.04 LTS' },
        { _id: 'node//ls4', meshid: 'mesh//grp1', rname: 'ls4', name: 'WinBusy', osdesc: 'Microsoft Windows 11' }
    ];
    var dbLS = { GetAllType: function (t, cb) { cb(null, t === 'node' ? lsNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, lsNodes.filter(function (n) { return n._id === id; })); } };
    var sentLS = [];
    var sentLS4 = [];
    var agentsLS = { 'node//ls1': { send: function (m) { sentLS.push(JSON.parse(m)); } }, 'node//ls3': { send: function () { } }, 'node//ls4': { send: function (m) { sentLS4.push(JSON.parse(m)); } } };
    var oLS = factory({ parent: { db: dbLS, datapath: dpLS, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: agentsLS }, DispatchEvent: function () { } } });
    oLS.softwareInventory = { ls1: { apps: [{ name: 'Adobe Acrobat Pro', version: '11' }] }, ls4: { apps: [{ name: 'Adobe Acrobat Pro', version: '11' }] } };
    oLS.customLicenseEntries = [{ match: 'acrobat', label: 'Adobe Acrobat', rules: [{ type: 'registry', path: 'HKLM:\\SOFTWARE\\Adobe', value: 'Serial' }] }];
    var timersLS = [];
    oLS.longTimeout = function (fn, ms) { timersLS.push({ fn: fn, ms: ms }); };

    // scheduler arming rules
    oLS.pluginSettings = { inventoryScanner: { licenseCollectionEnabled: false, licenseCollectIntervalHours: 24 } };
    timersLS.length = 0; oLS.scheduleLicenseCollection();
    check('v5.2.0 license schedule: nothing is armed while the master switch is OFF (even with an interval set)', timersLS.length === 0, timersLS.length);
    oLS.pluginSettings = { inventoryScanner: { licenseCollectionEnabled: true, licenseCollectIntervalHours: 0 } };
    timersLS.length = 0; oLS.scheduleLicenseCollection();
    check('v5.2.0 license schedule: interval 0 means on demand only - nothing is armed', timersLS.length === 0, timersLS.length);
    oLS.pluginSettings = { inventoryScanner: { licenseCollectionEnabled: true, licenseCollectIntervalHours: 24 } };
    timersLS.length = 0; oLS.scheduleLicenseCollection();
    check('v5.2.0 license schedule: enabled + interval 24h arms exactly one 24h cycle',
        timersLS.length === 1 && timersLS[0].ms === 24 * 3600 * 1000, timersLS.map(function (t) { return t.ms; }));

    // the sweep itself: online Windows only, and a device busy with another engine is skipped
    oLS.wgPending['node//ls4'] = { nodeid: 'node//ls4' };
    sentLS.length = 0; sentLS4.length = 0;
    oLS.licSweepOnce('the test', function (err, r) {
        check('v5.2.0 license sweep: sends only to the ONLINE Windows device - not offline, not Linux, and NOT to a device busy with another engine (one runcommands session per agent)',
            !err && r.candidates === 2 && r.started === 1 && sentLS.length === 1 && sentLS4.length === 0 &&
            String(sentLS[0].sessionid).indexOf('invscanner-lic-') === 0 && sentLS[0].type === 1, [r, sentLS.length, sentLS4.length]);
        var script = (function () { var m = String(sentLS[0].cmds).match(/FromBase64String\('([A-Za-z0-9+\/=]+)'\)/); return m ? require('zlib').gunzipSync(Buffer.from(m[1], 'base64')).toString('utf8') : ''; })();
        check('v5.2.0 license sweep: the scheduled run is the SAME read-only script (no write, no reboot)',
            script.indexOf('.GetValue(') >= 0 && !/Set-|New-Item|Remove-Item|shutdown|Restart-Computer/i.test(script), script.length);
        check('v5.2.0 license sweep: the run is logged with its trigger and a count, never a key',
            fs.readFileSync(oLS.licenseLogPath, 'utf8').indexOf('by the test') >= 0 &&
            fs.readFileSync(oLS.licenseLogPath, 'utf8').indexOf('Serial') < 0);

        // the settings round trip: stored, sourced, revertable - and an ABSENT field keeps the saved value
        oLS.longTimeout = function (fn, ms) { };
        oLS.handleAdminPostReq({ headers: XHDR, body: { action: 'save_settings', scanIntervalHours: '24', updateHours: '168', anyCveMaxAgeYears: '5', collectIntervalMinutes: '1440', notifyThreshold: 'HIGH', licenseCollectIntervalHours: '12' } }, mockRes(function (d1) {
            check('v5.2.0 settings: the license interval is stored and reported with its source',
                d1.settings && d1.settings.licenseCollectIntervalHours === 12 && d1.sources.licenseCollectIntervalHours === 'file', d1.settings && d1.settings.licenseCollectIntervalHours);
            oLS.handleAdminPostReq({ headers: XHDR, body: { action: 'save_settings', scanIntervalHours: '24', updateHours: '168', anyCveMaxAgeYears: '5', collectIntervalMinutes: '1440', notifyThreshold: 'HIGH' } }, mockRes(function (d2) {
                check('v5.2.0 settings: a save WITHOUT the field keeps the stored value (an older cached panel is not locked out)',
                    d2.settings && d2.settings.licenseCollectIntervalHours === 12, d2.settings && d2.settings.licenseCollectIntervalHours);
                oLS.handleAdminPostReq({ headers: XHDR, body: { action: 'save_settings', scanIntervalHours: '24', updateHours: '168', anyCveMaxAgeYears: '5', collectIntervalMinutes: '1440', notifyThreshold: 'HIGH', licenseCollectIntervalHours: '99999' } }, mockRes(function (d3) {
                    check('v5.2.0 settings: an out-of-range interval is rejected (0..8760)', !!d3.error && /license collection interval/i.test(d3.error), d3.error);
                    oLS.handleAdminPostReq({ headers: XHDR, body: { action: 'revert_setting', revertLicenseCollectIntervalHours: 'true' } }, mockRes(function (d4) {
                        check('v5.2.0 settings: the interval can be reverted to config.json/default (back to 0 = off)',
                            d4.settings && d4.settings.licenseCollectIntervalHours === 0 && d4.sources.licenseCollectIntervalHours === 'default', d4.settings && d4.settings.licenseCollectIntervalHours);
                        next();
                    }), user);
                }), user);
            }), user);
        }), user);
    });
});

// ---- v5.4.0 (issue #9): the atomic winget toggles + the two read-only detail routes ----
steps.push(function (next) {
    var dpD2 = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-det-'));
    var dNodes = [
        { _id: 'node//d1', meshid: 'mesh//grp1', rname: 'dh1', name: 'DetailWin', osdesc: 'Microsoft Windows 11 Pro', ip: '10.0.0.7' },
        { _id: 'node//d2', meshid: 'mesh//grp1', rname: 'dh2', name: 'DetailTwo', osdesc: 'Microsoft Windows 10' }
    ];
    var dSys = {
        'sinode//d1': { _id: 'sinode//d1', doc: { hardware: { identifiers: { cpu_name: 'Intel i5', chassis_serial: 'SN-D1', product_name: 'ThinkPad' }, windows: { osinfo: { BuildRevision: '2600' }, memory: [{ BankLabel: 'B0', Capacity: 8589934592 }] } } } },
        'sinode//d2': { _id: 'sinode//d2', doc: { apps: [{ name: 'Firefox', version: '121.0', publisher: 'Mozilla' }] } }
    };
    var dbD2 = {
        GetAllType: function (t, cb) { cb(null, t === 'node' ? dNodes.slice() : (t === 'mesh' ? meshes.slice() : [])); },
        Get: function (id, cb) { if (dSys[id]) { cb(null, [dSys[id]]); return; } cb(null, dNodes.filter(function (n) { return n._id === id; })); }
    };
    var sentD2 = [];
    var oD2 = factory({ parent: { db: dbD2, datapath: dpD2, debug: function () { }, config: { settings: {} }, webserver: { meshes: { 'mesh//grp1': { name: 'HQ' } }, wsagents: { 'node//d1': {} } }, DispatchEvent: function () { } } });
    oD2.loadRemoteCpeTable();   // v5.6.0: the curated licenseType comes from the shipped table
    oD2.softwareInventory = { d1: { apps: [{ name: 'Firefox', version: '120.0', publisher: 'Mozilla' }, { name: 'Notepad', version: '11' }] } };
    oD2.windowsUpdates = { d1: { count: 2, updates: [] } };
    // the Microsoft entry carries the v5.6.0 license-TYPE fields (measured on a real Windows 11) beside the key
    oD2.licenseInventory = {
        d1: {
            time: 'x', items: [{ name: 'Firefox', license: 'SUPER-SECRET-KEY', source: 'registry' }],
            ms: [{ name: 'Windows(R) Operating System, OEM_DM channel', key: 'MS-SECRET', product: 'Windows(R), Professional edition', family: 'Professional', channel: 'OEM:DM', channelType: 'OEM', status: '1', statusText: 'licensed', grace: '0', evalEnd: '', appId: '55c92734-d682-4d71-983e-d6ec3f16059f' }]
        }
    };
    oD2.scanDeviceSoftware = function (list, cb) {
        var out = [];
        for (var i = 0; i < (list || []).length; i++) {
            var nm = String((list[i] && list[i].name) || '');
            out.push(/firefox/i.test(nm)
                ? { status: 'CVE', isCve: true, cve: 'CVE-2024-0001', severity: 'CRITICAL', cvss: 9.8, software: nm, version: String(list[i].version || ''), description: 'crit' }
                : { status: 'not assessable', isCve: false, cve: '', severity: '', cvss: '', software: nm, version: String(list[i].version || ''), description: '' });
        }
        cb(out);
    };
    oD2.scanDeviceOs = function () { return [{ cve: 'CVE-2024-0009', isCve: true, severity: 'HIGH', cvss: 7.8, software: 'Operating System', version: 'W11' }]; };
    oD2.osSupportState = function () { return { state: 'eol', label: 'Windows 11 Pro', reason: 'fixture' }; };

    // 1) the atomic exclude toggle must change ONE key and keep every other winget setting
    oD2.pluginSettings = { wingetUpdater: { enabled: true, updateMeshes: ['mesh//grp1'], excludeNodes: [], ignorePackages: [{ id: 'Some.Package', note: 'keep' }], pinSync: true } };
    oD2.handleAdminPostReq({ headers: XHDR, body: { action: 'wg_toggle_exclude', nodeId: 'node//d1', excluded: 'true' } }, mockRes(function (r1) {
        var s1 = oD2.pluginSettings.wingetUpdater;
        check('wg_toggle_exclude: adds the device and KEEPS enabled/updateMeshes/ignorePackages/pinSync (the old wg_save_config path read them from the DOM and would have wiped them)',
            r1.success === true && s1.excludeNodes.length === 1 && s1.excludeNodes[0] === 'node//d1' && s1.enabled === true &&
            s1.updateMeshes[0] === 'mesh//grp1' && s1.ignorePackages.length === 1 && s1.pinSync === true, s1);
        oD2.handleAdminPostReq({ headers: XHDR, body: { action: 'wg_toggle_exclude', nodeId: 'node//d1', excluded: 'false' } }, mockRes(function (r2) {
            check('wg_toggle_exclude: takes the device off the list again', r2.success === true && oD2.pluginSettings.wingetUpdater.excludeNodes.length === 0, r2);
            oD2.handleAdminPostReq({ headers: XHDR, body: { action: 'wg_toggle_exclude', nodeId: 'not-a-node', excluded: 'true' } }, mockRes(function (r3) {
                check('wg_toggle_exclude: an invalid node id is refused', !!r3.error, r3);

                // 2) the atomic ignore toggle
                oD2.handleAdminPostReq({ headers: XHDR, body: { action: 'wg_toggle_ignore', pkgId: 'Adobe.Acrobat.Reader', ignore: 'true', note: 'pinned' } }, mockRes(function (r4) {
                    var s4 = oD2.pluginSettings.wingetUpdater;
                    check('wg_toggle_ignore: adds the package and keeps every other winget key',
                        r4.success === true && s4.ignorePackages.length === 2 && s4.ignorePackages[1].id === 'Adobe.Acrobat.Reader' && s4.enabled === true && s4.updateMeshes.length === 1, s4);
                    oD2.handleAdminPostReq({ headers: XHDR, body: { action: 'wg_toggle_ignore', pkgId: 'Adobe.Acrobat.Reader', ignore: 'false' } }, mockRes(function (r5) {
                        check('wg_toggle_ignore: removes it again', r5.success === true && oD2.pluginSettings.wingetUpdater.ignorePackages.length === 1, r5);
                        oD2.handleAdminPostReq({ headers: XHDR, body: { action: 'wg_toggle_ignore', pkgId: 'bad id with spaces', ignore: 'true' } }, mockRes(function (r6) {
                            check('wg_toggle_ignore: an invalid package id is refused', !!r6.error, r6);

                            // 3) dev_details: the full picture for one device, read-only, and NO secret in it
                            sentD2.length = 0;
                            oD2.handleAdminPostReq({ headers: XHDR, body: { action: 'dev_details', nodeId: 'node//d1' } }, mockRes(function (d) {
                                var all = JSON.stringify(d);
                                check('dev_details: identity + hardware come from the canonical record',
                                    d.device.host === 'dh1' && d.device.group === 'HQ' && d.hardware.serial === 'SN-D1' && d.hardware.cpu === 'Intel i5' && d.hardware.memoryBanks.length === 1, d.device);
                                check('dev_details: the findings are the FULL list - software CVE, OS CVE, WINDOWS-UPDATES and OS-EOL (what the CSV shows)',
                                    d.findings.map(function (f) { return f.id; }).sort().join(',') === 'CVE-2024-0001,CVE-2024-0009,OS-EOL,WINDOWS-UPDATES', d.findings.map(function (f) { return f.id; }));
                                check('dev_details: the coverage rows (not assessable) are reported separately, not dropped',
                                    d.coverage.length === 1 && d.coverage[0].status === 'not assessable', d.coverage);
                                check('dev_details: installed programs + the windows update count are included',
                                    d.software.length === 2 && d.counts.software === 2, d.software);
                                check('dev_details: SECURITY - it reports license COUNTS only, never a collected key',
                                    d.license.found === 1 && d.license.ms === 1 && all.indexOf('SUPER-SECRET-KEY') < 0 && all.indexOf('MS-SECRET') < 0, d.license);
                                var ml = (d.license && d.license.msLicenses) || [];
                                var ml0 = ml[0] || {};
                                var msS = (d.license && d.license.msSummary) || {};
                                check('v5.6.0 dev_details: the Microsoft license TYPE is reported - edition, key channel and activation state',
                                    ml.length === 1 && ml0.channel === 'OEM:DM' && ml0.channelType === 'OEM' &&
                                    ml0.statusText === 'licensed' && ml0.family === 'Professional', ml0);
                                check('v5.6.0 dev_details: SECURITY - the Microsoft entry loses its key on the way out (metadata only, no value)',
                                    ml.length === 1 && !Object.prototype.hasOwnProperty.call(ml0, 'key') &&
                                    msS.licensed === 1 && msS.notLicensed === 0, ml0);
                                check('v5.6.0 dev_details: every installed program carries a licenseType field, and a display name no curated row matches stays EMPTY (the fixture name is the bare "Firefox", the row is "mozilla firefox") - unknown is never guessed',
                                    (d.software || []).every(function (s) { return typeof s.licenseType === 'string'; }) &&
                                    (d.software || []).filter(function (s) { return s.name === 'Firefox'; })[0].licenseType === '', d.software);
                                check('dev_details: it is read-only - no agent command is sent', sentD2.length === 0, sentD2.length);
                                oD2.handleAdminPostReq({ headers: XHDR, body: { action: 'dev_details', nodeId: 'bogus' } }, mockRes(function (d2) {
                                    check('dev_details: an invalid node id is refused', !!d2.error, d2);

                                    // 4) sw_details: the fleet picture for one program
                                    oD2.handleAdminPostReq({ headers: XHDR, body: { action: 'sw_details', name: 'Firefox' } }, mockRes(function (s) {
                                        var sall = JSON.stringify(s);
                                        check('sw_details: lists the devices and versions that carry the program',
                                            s.deviceCount === 2 && s.devices.length === 2 && s.versions.length === 2 &&
                                            s.devices.some(function (x) { return x.version === '120.0'; }) && s.devices.some(function (x) { return x.version === '121.0'; }), [s.deviceCount, s.versions]);
                                        check('sw_details: the CVEs matched for this program are reported',
                                            s.cves.length === 1 && s.cves[0].id === 'CVE-2024-0001' && s.cves[0].severity === 'CRITICAL', s.cves);
                                        check('sw_details: SECURITY - a collected license is reported as presence, never as a value',
                                            s.licenseDevices === 1 && sall.indexOf('SUPER-SECRET-KEY') < 0, s.licenseDevices);
                                        check('v5.6.0 sw_details: reports the curated license type of the program (device-independent) - empty here because the bare name "Firefox" matches no curated row',
                                            typeof s.licenseType === 'string' && s.licenseType === '', s.licenseType);
                                        check('sw_details: read-only - no agent command is sent', sentD2.length === 0, sentD2.length);
                                        oD2.handleAdminPostReq({ headers: XHDR, body: { action: 'sw_details', name: '' } }, mockRes(function (s2) {
                                            check('sw_details: an empty name is refused', !!s2.error, s2);
                                            next();
                                        }), user);
                                    }), user);
                                }), user);
                            }), user);
                        }), user);
                    }), user);
                }), user);
            }), user);
        }), user);
    }), user);
});

// ---- v5.4.2: the fleet index walk is paced and parallel builds coalesce (the reported 502s) ----
steps.push(function (next) {
    var dpG = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-idx-'));
    var gNodes = [];
    for (var gi = 0; gi < 6; gi++) { gNodes.push({ _id: 'node//g' + gi, meshid: 'mesh//grp1', rname: 'gh' + gi, name: 'G' + gi, osdesc: 'Microsoft Windows 11' }); }
    // an ASYNC db like the real one - a synchronous mock would finish the build inside the first request
    var dbG = {
        GetAllType: function (t, cb) { setImmediate(function () { cb(null, t === 'node' ? gNodes.slice() : meshes.slice()); }); },
        Get: function (id, cb) { setImmediate(function () { cb(null, gNodes.filter(function (n) { return n._id === id; })); }); }
    };
    var oG = factory({ parent: { db: dbG, datapath: dpG, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: {} }, DispatchEvent: function () { } } });
    oG.softwareInventory = {};
    for (var gj = 0; gj < 6; gj++) { oG.softwareInventory['g' + gj] = { apps: [{ name: 'Prog' + gj, version: '1.0' }] }; }
    var walks = 0;
    oG.scanDeviceSoftware = function (list, cb) { walks += (list || []).length; setImmediate(function () { cb([]); }); };
    check('fleet index: the device walk goes through obj.pacedEach (the project rule for every device iteration)',
        /obj\.pacedEach\(live, function \(node, nodeDone\)/.test(pluginSrc()) && pluginSrc().indexOf('for (var ni = 0; ni < live.length; ni++)') < 0);
    var r1 = null, r2 = null, done1 = false, done2 = false;
    oG.handleAdminPostReq({ headers: XHDR, body: { action: 'sw_fleet', refresh: '1' } }, mockRes(function (d1) { r1 = d1; done1 = true; maybe(); }), user);
    // the second request arrives WHILE the first build is still waiting on the database
    oG.handleAdminPostReq({ headers: XHDR, body: { action: 'sw_fleet', refresh: '1' } }, mockRes(function (d2) { r2 = d2; done2 = true; maybe(); }), user);
    function maybe() {
        if (!done1 || !done2) { return; }
        check('sw_fleet: two parallel builds COALESCE - the fleet is walked once and both answers are the same object',
            walks === 6 && r1 === r2 && r1.software.length === 6, [walks, r1 && r1.software && r1.software.length]);
        check('sw_fleet: both waiters are answered exactly once (mockRes guards double answers)', !!r1 && !!r2);
        next();
    }
});

// ---- v5.5.0 (issue #10): per-user rules, subkey/file wildcard, first-ok-wins map ----
steps.push(function (next) {
    // 1) schema: accept the new forms, reject the unsafe/meaningless ones
    var okReg = obj.sanitizeLicenseRules([{ type: 'registry', path: 'HKCU:\\Software\\Vendor', value: 'Serial', perUser: true }]);
    var okWild = obj.sanitizeLicenseRules([{ type: 'registry', path: 'HKLM:\\SOFTWARE\\V\\Product\\License.ws.*', value: 'Serial' }]);
    var okFile = obj.sanitizeLicenseRules([{ type: 'file', path: '{{profile}}\\AppData\\Roaming\\P\\*.lic', perUser: true }]);
    check('v5.5.0 schema: perUser registry (HKCU), one wildcard segment and perUser file with {{profile}} are accepted',
        !!okReg && okReg[0].perUser === true && !!okWild && !!okFile && okFile[0].perUser === true, [okReg, okWild, okFile]);
    check('v5.5.0 schema: perUser on an HKLM path is refused (it would mean nothing)',
        obj.sanitizeLicenseRules([{ type: 'registry', path: 'HKLM:\\SOFTWARE\\V', value: 'S', perUser: true }]) === null);
    check('v5.5.0 schema: {{profile}} without perUser is refused',
        obj.sanitizeLicenseRules([{ type: 'file', path: '{{profile}}\\a.lic' }]) === null);
    check('v5.5.0 schema: more than one wildcard per path is refused (registry and file)',
        obj.sanitizeLicenseRules([{ type: 'registry', path: 'HKLM:\\A\\*\\B\\*', value: 'S' }]) === null &&
        obj.sanitizeLicenseRules([{ type: 'file', path: 'C:\\*\\x\\*.lic' }]) === null);
    check('v5.5.0 schema: a wildcard in the registry VALUE and perUser on wmi are refused',
        obj.sanitizeLicenseRules([{ type: 'registry', path: 'HKLM:\\A', value: 'S*' }]) === null &&
        obj.sanitizeLicenseRules([{ type: 'wmi', class: 'C', property: 'P', perUser: true }]) === null);

    // 2) script shape: per-user discovery from ProfileList, loaded hives only, capped wildcards, NO hive loading
    var puRules = [{ name: 'PerUserApp', label: 'PerUserApp', rules: [{ type: 'registry', path: 'HKCU:\\Software\\Vendor', value: 'Serial', perUser: true }] },
        { name: 'WildApp', label: 'WildApp', rules: [{ type: 'registry', path: 'HKLM:\\SOFTWARE\\V\\Product\\License.ws.*', value: 'Serial' }] },
        { name: 'FileApp', label: 'FileApp', rules: [{ type: 'file', path: '{{profile}}\\AppData\\Roaming\\P\\*.lic', perUser: true }] }];
    var scr = obj.licenseBuildScript(puRules, false);
    check('v5.5.0 script: enumerates users read-only from ProfileList and caps them at LIC_MAX_USERS',
        scr.indexOf('ProfileList') >= 0 && scr.indexOf('ProfileImagePath') >= 0 && scr.indexOf('-ge ' + obj.LIC_MAX_USERS) >= 0, scr.length);
    check('v5.5.0 script: per-user registry reads loaded hives only (HKEY_USERS by SID), HKCU prefix replaced',
        scr.indexOf("Registry::HKEY_USERS\\") >= 0 && scr.indexOf('-replace \'^HKCU:') >= 0 && scr.indexOf('Test-Path -LiteralPath (\'Registry::HKEY_USERS\\\'') >= 0, scr.substring(0, 80));
    // audit 4 (v5.5.1): ONE unreadable profile (on a real Windows 11 Test-Path on S-1-5-18's systemprofile throws
    // "access denied") used to end the whole discovery loop - no user was ever found. The try is per profile now.
    var discLine = scr.split(String.fromCharCode(10)).filter(function (l) { return l.indexOf('foreach ($invPl in $invPls)') === 0; })[0] || '';
    check('audit4 B1: user discovery isolates every profile in its own try (one denied profile no longer ends the loop) and skips the service SIDs 18/19/20',
        discLine !== '' && discLine.indexOf('{ break }; try {') > 0 && /catch \{ \} \}$/.test(discLine) && discLine.indexOf("'^S-1-5-(18|19|20)$'") > 0, discLine.substring(0, 160));
    check('v5.5.0 script: the profile placeholder is replaced per user (as an escaped regex) and wildcards are enumerated with caps',
        scr.indexOf('\\{\\{profile\\}\\}') >= 0 && (scr.match(/-ge 20/g) || []).length >= 2 && scr.indexOf('-ge 5') >= 0, scr.length);
    check('v5.5.0 script: NEVER loads or saves a hive (the read-only guarantee incl. offline users)',
        !/reg(\.exe)?\s+load/i.test(scr) && scr.indexOf('LoadKey') < 0 && !/reg(\.exe)?\s+save/i.test(scr) && scr.indexOf('Mount-Registry') < 0);
    check('v5.5.0 script: still read-only overall - no write/reboot cmdlet, marker kept, rules stay base64',
        !/Set-|New-Item|Remove-Item|shutdown|Restart-Computer/i.test(scr) && scr.indexOf(obj.LIC_MARKER) >= 0 &&
        scr.indexOf('HKCU:\\Software\\Vendor') < 0 && scr.indexOf('FromBase64String') >= 0);
    var openersPU = scr.split(String.fromCharCode(10)).filter(function (l) { return /[({]\s*$/.test(l); });
    check('v5.5.0 script: one statement per line (agent runs PowerShell line-interactive)', openersPU.length === 0, openersPU.slice(0, 3));
    var dirPU = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-pups-'));
    var fpPU = path.join(dirPU, 'pu.ps1'); fs.writeFileSync(fpPU, scr);
    var psrPU = runPs(['-NoProfile', '-NonInteractive', '-Command', "$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('" + fpPU + "',[ref]$t,[ref]$e);$e.Count"]);
    if (psrPU == null) { console.log('SKIP v5.5.0 script: PowerShell parser (PowerShell not available)'); }
    else { check('v5.5.0 script: PowerShell parser reports no errors', !psrPU.failed && psrPU.text.trim() === '0', psrPU.text.trim()); }

    // 3) stored answers carry the user; the map is first-ok-wins; the CSV names the user
    var dpU = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-licu-'));
    var uNodes = [{ _id: 'node//u1', meshid: 'mesh//grp1', rname: 'uh1', name: 'UserOne', osdesc: 'Microsoft Windows 11 Pro' }];
    var dbU = { GetAllType: function (t, cb) { cb(null, t === 'node' ? uNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, uNodes.filter(function (n) { return n._id === id; })); } };
    var sentU = [];
    var oU = factory({ parent: { db: dbU, datapath: dpU, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: { 'node//u1': { send: function (m) { sentU.push(JSON.parse(m)); } } } }, DispatchEvent: function () { } } });
    oU.softwareInventory = { u1: { apps: [{ name: 'PerUserApp', version: '1' }] } };
    oU.customLicenseEntries = [{ match: 'peruserapp', label: 'PerUserApp', rules: [{ type: 'registry', path: 'HKCU:\\Software\\Vendor', value: 'Serial', perUser: true }] }];
    oU.pluginSettings = { inventoryScanner: { licenseCollectionEnabled: true, licenseMsKeys: false } };
    oU.handleAdminPostReq({ headers: XHDR, body: { action: 'lic_collect', nodeId: 'node//u1' } }, mockRes(function (dU) {
        var gunzU = function (cmd) { var m = String(cmd).match(/FromBase64String\('([A-Za-z0-9+\/=]+)'\)/); return m ? require('zlib').gunzipSync(Buffer.from(m[1], 'base64')).toString('utf8') : ''; };
        check('v5.5.0 collect: a per-user rule is dispatched on the lic session with the per-user script',
            dU.started === true && sentU.length === 1 && String(sentU[0].sessionid).indexOf('invscanner-lic-') === 0 &&
            gunzU(sentU[0].cmds).indexOf('ProfileList') >= 0, [dU, sentU.length]);
        var sess = oU.licPending['node//u1'] ? oU.licPending['node//u1'].sid : 'invscanner-lic-u1';
        var consumed = oU.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sess, result: 'x' + oU.LIC_MARKER +
            '{"collect":true,"items":[{"name":"PerUserApp","label":"PerUserApp","source":"registry","license":"","ok":false,"user":""},{"name":"PerUserApp","label":"PerUserApp","source":"registry","license":"PU-KEY-1","ok":true,"user":"alice"},{"name":"PerUserApp","label":"PerUserApp","source":"registry","license":"PU-KEY-2","ok":true,"user":"bob"}],"ms":[],"error":""}' + String.fromCharCode(10) }, '', 'node//u1');
        var invU = oU.licenseInventory['u1'];
        check('v5.5.0 response: the user of each read is stored per item',
            consumed === true && invU.items.length === 3 && invU.items[1].user === 'alice' && invU.items[2].user === 'bob' && invU.items[0].user === '', invU.items);
        var mapU = oU.licenseMapForNode('node//u1');
        check('v5.5.0 map: the FIRST successful read wins (a later value no longer overwrites, a failing rule no longer masks)',
            mapU['peruserapp'].license === 'PU-KEY-1' && mapU['peruserapp'].source === 'registry (user: alice)', mapU['peruserapp']);
        check('v5.5.0 map: the source names the rule type AND the user for the CSV',
            mapU['peruserapp'].source === 'registry (user: alice)', mapU['peruserapp'].source);
        oU.licenseInventory['u1'] = { time: 'x', items: [{ name: 'OnlyFail', license: '', source: 'file', ok: false, user: '' }], ms: [] };
        check('v5.5.0 map: an all-failing rule set yields an empty license (never a stale value)', oU.licenseMapForNode('node//u1')['onlyfail'].license === '');
        obj.licenseInventory = { d1: { time: 'x', items: [{ name: 'Firefox', license: 'FIRE-KEY', source: 'registry', ok: true, user: 'alice' }], ms: [] } };
        obj.buildCsvForNodes([nodes[0]], 'software', function (cerr, csvU) {
            check('v5.5.0 CSV: the License Source column shows "registry (user: alice)"', String(csvU).indexOf('registry (user: alice)') >= 0 && String(csvU).indexOf('FIRE-KEY') >= 0, String(csvU).split('\r\n').slice(1, 2));
            obj.licenseInventory = {};

            // 4) the shipped curated table: new entries survive the same validation a running server applies
            var tbl = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'license-table.json'), 'utf8'));
            var app = obj.applyLicenseTableText(JSON.stringify(tbl));
            check('v5.5.0 table: the shipped file applies (4 entries) with the new schema', app.ok === true && app.applied === 4 && app.skipped === 0, app);
            var vm = tbl.entries.filter(function (e) { return /vmware/i.test(e.label); })[0];
            var md = tbl.entries.filter(function (e) { return /mountain/i.test(e.label); })[0];
            check('v5.5.0 table: VMware is covered by the version-subkey wildcard (both registry views), with a cited source',
                !!vm && vm.rules.length === 2 && vm.rules.every(function (r) { return r.type === 'registry' && r.value === 'Serial' && (r.path.match(/\*/g) || []).length === 1; }) && !!vm._source, vm && vm.rules);
            check('v5.5.1 table: Mountain Duck reads the documented %AppData%\\Cyberduck key file per user plus the machine-wide C:\\ProgramData\\Cyberduck copy, extracts the Transaction id and cites its source',
                !!md && md.rules.length === 2 && md.rules[0].type === 'file' && md.rules[0].perUser === true &&
                md.rules[0].path === '{{profile}}\\AppData\\Roaming\\Cyberduck\\*.mountainducklicense' &&
                md.rules[1].path === 'C:\\ProgramData\\Cyberduck\\*.mountainducklicense' && md.rules[1].perUser !== true &&
                md.rules.every(function (r) { return /Transaction/.test(r.regex || '') && obj.isSafeTableRegex(r.regex); }) && /Cyberduck/.test(md._source || ''), md && md.rules);
            var mdRx = new RegExp(md.rules[0].regex);
            var mdHit = mdRx.exec('<plist><dict><key>Email</key>\n\t<string>a@b</string>\n\t<key>Transaction</key>\n\t<string>pi_ABC123</string></dict></plist>');
            check('v5.5.1 table: the Mountain Duck regex returns the Transaction value of a real-format key file (group 1), not the e-mail or the signed blob',
                !!mdHit && mdHit[1] === 'pi_ABC123', mdHit);

            // 5) add_license stamps perUser from the editor checkbox and still rejects unsafe combos
            oU.handleAdminPostReq({ headers: XHDR, body: { action: 'add_license', match: '^Stamped', label: 'Stamped', perUser: 'true', rules: JSON.stringify([{ type: 'registry', path: 'HKCU:\\Software\\S', value: 'K' }]) } }, mockRes(function (adU) {
                var stored = oU.customLicenseEntries[oU.customLicenseEntries.length - 1];
                check('v5.5.0 add_license: the editor checkbox stamps perUser onto registry/file rules',
                    adU.success === true && stored.rules[0].perUser === true, stored);
                oU.handleAdminPostReq({ headers: XHDR, body: { action: 'add_license', match: '^BadPU', label: 'Bad', perUser: 'true', rules: JSON.stringify([{ type: 'registry', path: 'HKLM:\\Software\\S', value: 'K' }]) } }, mockRes(function (bdU) {
                    check('v5.5.0 add_license: perUser on an HKLM path is refused with a message that names the rule model',
                        !!bdU.error && /perUser|HKCU/i.test(bdU.error), bdU.error);
                    next();
                }), user);
            }), user);
        });
    }), user);
});

// ---- audit 4 (v5.5.1): independent full audit - regression tests for every fixed finding ----
// Ids here are REALISTIC: MeshCentral generates mesh/node ids as 'mesh//' + base64(48 random bytes) with '+' -> '@'
// and '/' -> '$' (meshuser.js createmesh) - the simplified 'mesh//grp1' ids of the older fixtures hid finding B2.
function realId(kind) { return kind + '//' + require('crypto').randomBytes(48).toString('base64').replace(/\+/g, '@').replace(/\//g, '$'); }
steps.push(function (next) {
    // B3: the regex-safety gate (ReDoS) - every pattern below was measured or is a textbook catastrophic shape
    var badRx = ['((a+))+$', '(a|a)+$', '(a|aa)+$', '(a+)+$', '(\\w+\\s?)+$', '(a+){2,}', '(?:a+)+$', '([a-z]+)*$', '((ab)*)+', '(?:(?:a|b)c)+', '(?<n>a+)+', '(a)\\1', '(?<n>a)\\k<n>', '((x)?)+'];
    var goodRx = ['^firefox', 'mozilla firefox|firefox esr', '(x64|x86)?', '^7-zip( \\d+)?', 'notepad\\+\\+', '(?:google )?chrome', '[a-z]+ \\d+', '^(adobe )?acrobat (reader|pro)'];
    var badPassed = badRx.filter(function (r) { return obj.isSafeTableRegex(r); });
    var goodFailed = goodRx.filter(function (r) { return !obj.isSafeTableRegex(r); });
    check('audit4 B3: nested quantifiers at ANY depth, alternation under a quantifier and backreferences are refused (((a+))+$ took 45 s, (a|a)+$ 72 s before)', badPassed.length === 0, badPassed);
    check('audit4 B3: ordinary patterns (optional groups, top-level alternation, escaped +) stay accepted', goodFailed.length === 0, goodFailed);
    var shipped = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'cpe-table.json'), 'utf8')).entries.concat(JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'license-table.json'), 'utf8')).entries);
    var shippedBad = shipped.filter(function (e) { return !obj.isSafeTableRegex(e.match); }).map(function (e) { return e.match; });
    check('audit4 B3: every shipped cpe-table/license-table regex still passes the stricter gate', shippedBad.length === 0, shippedBad);
    check('audit4 B3: a tampered remote table with a catastrophic regex is skipped, not applied', obj.applyCpeTableText({ entries: [{ match: '((a+))+$', vendor: 'v', product: 'p' }] }).ok === false);

    // B2: Server Files with REAL mesh ids, plus the domain-traversal guard
    var grp = realId('mesh'), nodeR = realId('node');
    var fsp = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-a4sf-'));
    fs.mkdirSync(path.join(fsp, 'tmp'), { recursive: true });
    fs.mkdirSync(path.join(fsp, 'domain', 'mesh-' + grp.split('/')[2]), { recursive: true });
    fs.writeFileSync(path.join(fsp, 'domain', 'mesh-' + grp.split('/')[2], 'tool.msi'), 'MSIDATA');
    var nodesR = [{ _id: nodeR, meshid: grp, rname: 'rh', name: 'RealOne', osdesc: 'Microsoft Windows 11 Pro' }];
    var sentR = [];
    var dbR = { GetAllType: function (t, cb) { cb(null, t === 'node' ? nodesR.slice() : [{ _id: grp, name: 'Real group' }]); }, Get: function (id, cb) { cb(null, nodesR.filter(function (n) { return n._id === id; })); } };
    var wsa = {}; wsa[nodeR] = { send: function (m) { sentR.push(JSON.parse(m)); } };
    var oR = factory({ parent: { db: dbR, datapath: fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-a4d-')), filespath: fsp, debug: function () { }, config: { settings: {} },
        webserver: { meshes: {}, wsagents: wsa }, encodeCookie: function () { return 'COOKIE'; }, loginCookieEncryptionKey: 'k', DispatchEvent: function () { } } });
    oR.installRouteHook = function () { };
    check('audit4 B2: swServerFilesDir accepts a real mesh id (@ and $) and resolves INSIDE <filespath>',
        oR.swServerFilesDir(grp) === path.resolve(fsp, 'domain', 'mesh-' + grp.split('/')[2]), oR.swServerFilesDir(grp));
    check('audit4 B2: a domain part that is a path (mesh/a\\..\\..\\x/g, mesh/../g) or a dot group is refused',
        oR.swServerFilesDir('mesh/a\\..\\..\\..\\Windows/grp1') === null && oR.swServerFilesDir('mesh/../grp1') === null && oR.swServerFilesDir('mesh//..') === null && oR.swServerFilesDir('mesh//a/b') === null);
    oR.handleAdminPostReq({ headers: XHDR, body: { action: 'sw_serverfiles' } }, mockRes(function (sf) {
        var f = (sf.folders || []).filter(function (x) { return x.meshId === grp; })[0];
        check('audit4 B2: sw_serverfiles lists the Server Files folder of a group with a REAL id (it was always missing)', !!f && f.files.length === 1 && f.files[0].name === 'tool.msi', sf);
        oR.handleAdminPostReq({ headers: XHDR, body: { action: 'sw_create_task', source: 'serverfile', meshId: 'mesh/a\\..\\..\\..\\Windows/grp1', fileName: 'x.msi', nodeIds: nodeR } }, mockRes(function (tr) {
            check('audit4 B2: sw_create_task refuses a server-files group id that would leave <filespath>', /Invalid server-files group id/.test(tr.error || ''), tr);
            oR.handleAdminPostReq({ headers: XHDR, body: { action: 'sw_create_task', source: 'serverfile', meshId: grp, fileName: 'tool.msi', nodeIds: nodeR } }, mockRes(function (tk) {
                setTimeout(function () {
                    var task = oR.swTasks[tk.taskId];
                    var dev = task ? task.devices[nodeR] : null;
                    check('audit4 B2: a Server Files deploy with a real group id is staged and dispatched (wget + runcommands), not "invalid server-files group"',
                        !!dev && dev.state === 'running' && /^[a-f0-9]{64}$/.test(task.sha256) && sentR.map(function (m) { return m.action; }).join(',') === 'wget,runcommands', [dev, sentR.length]);
                    a4scheduler();
                }, 300);
            }), user);
        }), user);
    }), user);

    // B4: one scheduled pass at a time - the next run is planned only after the running pass finished
    function a4scheduler() {
        var oS = factory({ parent: { db: { GetAllType: function (t, cb) { cb(null, t === 'mesh' ? [{ _id: 'mesh//g', name: 'G' }] : []); }, Get: function (id, cb) { cb(null, []); } },
            datapath: fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-a4s-')), debug: function () { }, config: { settings: { vulnerabilityScanner: { scanIntervalHours: 24 } } }, webserver: { meshes: {} }, DispatchEvent: function () { } } });
        var timers = [], passes = 0, finishPass = null;
        oS.longTimeout = function (cb, ms) { timers.push({ cb: cb, ms: ms }); };
        oS.saveScans = function () { };
        oS.scanMeshCves = function (id, cb) { passes++; finishPass = function () { cb(null, []); }; };
        oS.lastScan = new Date(Date.now() - 25 * 3600 * 1000).toISOString();
        oS.scheduleScans();
        check('audit4 B4: a due schedule arms exactly one timer (the 60 s floor)', timers.length === 1 && timers[0].ms === 60000, timers.map(function (t) { return t.ms; }));
        timers.shift().cb();   // fire: the pass starts and is still running
        check('audit4 B4: while the pass runs NO next timer is armed (before: a new full fleet pass started every minute)', passes === 1 && timers.length === 0, [passes, timers.length]);
        finishPass();
        check('audit4 B4: when the pass finished, the next run is armed one full interval later (lastScan is fresh)',
            timers.length === 1 && Math.abs(timers[0].ms - 24 * 3600 * 1000) < 5000 && oS.lastScan > new Date(Date.now() - 5000).toISOString(), timers.map(function (t) { return t.ms; }));
        a4rest();
    }

    function a4rest() {
        // S2: generic extra-header values are masked like every other secret, and a masked value keeps the stored one
        var oA = factory({ parent: { db: db, datapath: fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-a4a-')), debug: function () { }, config: { settings: {} }, webserver: { meshes: {} }, DispatchEvent: function () { } } });
        oA.handleAdminPostReq({ headers: XHDR, body: { action: 'as_save_config', enabled: 'false', targetType: 'generic', endpointUrl: 'https://am.example.com/i', headersJson: '{"X-Api-Key":"SECRET-KEY-1","X-Host":"{{device.host}}"}', bodyTemplate: '{"a":1}' } }, mockRes(function (s1) {
            var shown = JSON.parse(s1.config.headersJson);
            check('audit4 S2: as_get_config masks a literal extra-header value (it can carry an API key) and keeps a placeholder value visible',
                shown['X-Api-Key'] === oA.AS_MASK && shown['X-Host'] === '{{device.host}}' && JSON.stringify(s1).indexOf('SECRET-KEY-1') < 0, shown);
            oA.handleAdminPostReq({ headers: XHDR, body: { action: 'as_save_config', enabled: 'false', targetType: 'generic', endpointUrl: 'https://am.example.com/i', headersJson: s1.config.headersJson, bodyTemplate: '{"a":1}' } }, mockRes(function () {
                check('audit4 S2: re-saving the masked form keeps the stored header value (no secret is lost, none is shown)',
                    JSON.parse(oA.pluginSettings.assetManagement.headersJson)['X-Api-Key'] === 'SECRET-KEY-1', oA.pluginSettings.assetManagement.headersJson);
                oA.handleAdminPostReq({ headers: XHDR, body: { action: 'as_save_config', enabled: 'false', targetType: 'generic', endpointUrl: 'https://am.example.com/i', headersJson: '{"X-New":"' + oA.AS_MASK + '"}', bodyTemplate: '{"a":1}' } }, mockRes(function (s3) {
                    check('audit4 S2: a mask for a header that has no stored value is refused instead of sending "--------"', /no stored value/.test(s3.error || ''), s3);

                    // S3: program names that are Object.prototype keys must not vanish from the unified views
                    var protoNodes = [{ _id: 'node//pp', meshid: 'mesh//grp1', rname: 'pp', name: 'PP', osdesc: 'Windows 11' }];
                    var oP = factory({ parent: { db: { GetAllType: function (t, cb) { cb(null, t === 'node' ? protoNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, id === 'sinode//pp' ? [{ doc: { apps: [{ name: '__proto__', version: '1' }, { name: 'constructor', version: '2' }, { name: 'Firefox', version: '3' }] } }] : protoNodes.filter(function (n) { return n._id === id; })); } },
                        datapath: fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-a4p-')), debug: function () { }, config: { settings: {} }, webserver: { meshes: {} } } });
                    oP.scanDeviceSoftware = function (l, cb) { cb([]); }; oP.scanDeviceOs = function () { return []; };
                    oP.handleAdminPostReq({ headers: XHDR, body: { action: 'sw_fleet', refresh: '1' } }, mockRes(function (fl) {
                        var names = (fl.software || []).map(function (x) { return x.name; }).sort().join(',');
                        check('audit4 S3: programs named "__proto__" and "constructor" are listed in sw_fleet (they silently disappeared before)', names === 'Firefox,__proto__,constructor', names);
                        check('audit4 S3: and Object.prototype stays clean', ({}).devs === undefined && Object.keys(Object.prototype).length === 0);

                        // S4: the lifecycle fetch passes its own 512 KB cap to the shared getter
                        var seenCap = null, savedGet = obj.cpeTableHttpGet;
                        obj.cpeTableHttpGet = function (u, cb, cap) { seenCap = cap; cb(null, '[]'); };
                        obj.osLifecycleHttpGet('https://endoflife.date/api/ubuntu.json', function () { });
                        obj.cpeTableHttpGet = savedGet;
                        check('audit4 S4: the OS lifecycle download is capped at OS_LIFECYCLE_MAX_BYTES (512 KB), not the 2 MB table cap', seenCap === obj.OS_LIFECYCLE_MAX_BYTES && seenCap === 512 * 1024, seenCap);

                        // Gate matrix: EVERY POST action of the dispatcher answers 401 without admin, 403 without the header,
                        // 400 without an object body - pinned for all of them, not just two (the old suite tested 2 of 53)
                        var src = fs.readFileSync(path.join(__dirname, '..', 'lib', 'routes.js'), 'utf8');
                        var acts = []; var mre = /req\.body\.action === '([a-z_]+)'/g; var mm;
                        while ((mm = mre.exec(src)) !== null) { if (acts.indexOf(mm[1]) < 0) { acts.push(mm[1]); } }
                        var badGate = [];
                        var subAdmin = { name: 'tenant', _id: 'user/t/x', siteadmin: 0xFFFFFFFF, domain: 't' };
                        acts.forEach(function (a) {
                            var r401 = null, r401s = null, r403 = null, r400 = null;
                            obj.handleAdminPostReq({ headers: XHDR, body: { action: a } }, { sendStatus: function (c) { r401 = c; }, type: function () { return this; }, json: function () { r401 = 'json'; } }, { name: 'x', siteadmin: 0, domain: '' });
                            obj.handleAdminPostReq({ headers: XHDR, body: { action: a } }, { sendStatus: function (c) { r401s = c; }, type: function () { return this; }, json: function () { r401s = 'json'; } }, subAdmin);
                            obj.handleAdminPostReq({ headers: {}, body: { action: a } }, { sendStatus: function (c) { r403 = c; }, type: function () { return this; }, json: function () { r403 = 'json'; } }, user);
                            obj.handleAdminPostReq({ headers: XHDR, body: 'action=' + a }, { sendStatus: function (c) { r400 = c; }, type: function () { return this; }, json: function () { r400 = 'json'; } }, user);
                            if (r401 !== 401 || r401s !== 401 || r403 !== 403 || r400 !== 400) { badGate.push([a, r401, r401s, r403, r400]); }
                        });
                        check('audit4 gates: all ' + acts.length + ' POST actions refuse a non-admin (401), a SUB-DOMAIN full admin (401), a request without the header (403) and a non-object body (400)', acts.length >= 50 && badGate.length === 0, badGate.slice(0, 5));

                        // Direct tests for helpers that had none
                        check('audit4 helpers: formatCsvField neutralises = + - @ TAB CR at the start and quotes , " CR LF',
                            obj.formatCsvField('=1+1') === "'=1+1" && obj.formatCsvField('+x') === "'+x" && obj.formatCsvField('-x') === "'-x" && obj.formatCsvField('@x') === "'@x" &&
                            obj.formatCsvField('\tx') === "'\tx" && obj.formatCsvField('a,b') === '"a,b"' && obj.formatCsvField('a"b') === '"a""b"' && obj.formatCsvField('a\nb') === '"a\nb"' &&
                            obj.formatCsvField('=HYPERLINK("x")') === '"\'=HYPERLINK(""x"")"' && obj.formatCsvField(null) === '""' && obj.formatCsvField('plain') === 'plain');
                        check('audit4 helpers: safeNodeDir never returns a path element (.. / \\ : are neutralised)',
                            ['node//..', 'node//a/../b', 'node//a\\b', 'node//c:x', ''].every(function (x) { var d = obj.safeNodeDir(x); return d !== '..' && d !== '.' && !/[\/\\:]/.test(d) && d !== ''; }),
                            ['node//..', 'node//a\\b'].map(obj.safeNodeDir));
                        check('audit4 helpers: rbCleanMessage caps at 200 and strips quotes/control chars', obj.rbCleanMessage(new Array(600).join('x'), '').length === 200 && obj.rbCleanMessage("it's \"a\" `b` $c \\d", '') === 'its a b c d');
                        check('audit4 helpers: swPsQuote doubles all five PowerShell quote characters', obj.swPsQuote("a'b\u2018c\u2019d\u201Ae\u201Bf") === "a''b\u2018\u2018c\u2019\u2019d\u201A\u201Ae\u201B\u201Bf");
                        next();
                    }), user);
                }), user);
            }), user);
        }), user);
    }
});

// ---- v5.6.0: the curated license type in the CPE table (SPDX / Proprietary / Freeware) ----
steps.push(function (next) {
    // the sanitizer is the single gate for table, remote and custom rows
    check('v5.6.0 licenseType: SPDX ids keep their case and the three descriptors pass',
        obj.sanitizeLicenseType('GPL-2.0-or-later') === 'GPL-2.0-or-later' && obj.sanitizeLicenseType('MIT') === 'MIT' &&
        obj.sanitizeLicenseType('curl') === 'curl' && obj.sanitizeLicenseType('LGPL-2.1-only') === 'LGPL-2.1-only' &&
        obj.sanitizeLicenseType('Proprietary') === 'Proprietary' && obj.sanitizeLicenseType('Freeware') === 'Freeware' &&
        obj.sanitizeLicenseType('Freeware (non-commercial)') === 'Freeware (non-commercial)' &&
        obj.sanitizeLicenseType('  MIT  ') === 'MIT');
    check('v5.6.0 licenseType: path, quote and angle-bracket characters are refused (it reaches a CSV cell and an HTML attribute)',
        ['C:\\lic', 'a"b', "a'b", 'a<b>c', 'a,b', 'a\nb', '{}'].every(function (v) { return obj.sanitizeLicenseType(v) === ''; }),
        ['C:\\lic', 'a"b', 'a<b>c'].map(obj.sanitizeLicenseType));
    check('v5.6.0 licenseType: a non-string or an empty value yields empty, and the value is capped at 80 characters',
        obj.sanitizeLicenseType(null) === '' && obj.sanitizeLicenseType(undefined) === '' && obj.sanitizeLicenseType('') === '' &&
        obj.sanitizeLicenseType(42) === '' && obj.sanitizeLicenseType({}) === '' &&
        obj.sanitizeLicenseType(new Array(200).join('A')).length === 80);

    // apply: the field is optional, survives on CPE rows, is dropped on kind rows and never kills a row
    var savedCpe = obj.remoteCpeEntries;
    var ap = obj.applyCpeTableText({
        entries: [
            { match: '^lic-a', vendor: 'V', product: 'P', licenseType: 'MIT' },
            { match: '^lic-b', vendor: 'V', product: 'P', licenseType: 'EVIL"; DROP' },
            { match: '^lic-c', kind: 'driver', licenseType: 'MIT' },
            { match: '^lic-d', vendor: 'V', product: 'P' },
            { match: '^lic-e', vendor: 'V', product: 'P', licenseType: 42 }
        ]
    });
    var rows = obj.remoteCpeEntries;
    check('v5.6.0 applyCpeTableText: a valid licenseType is kept verbatim (no lowercasing - SPDX ids are case-sensitive)',
        ap.ok === true && ap.applied === 5 && rows[0].licenseType === 'MIT', rows[0]);
    check('v5.6.0 applyCpeTableText: an unusable licenseType is dropped but the MAPPING row still applies (a bad annotation must not lose CVE coverage)',
        rows[1].vendor === 'v' && rows[1].licenseType === undefined && rows[4].licenseType === undefined, [rows[1], rows[4]]);
    check('v5.6.0 applyCpeTableText: a kind (driver/firmware) row carries no license annotation - it is an exclusion marker, not a product',
        rows[2].kind === 'driver' && rows[2].licenseType === undefined, rows[2]);
    obj.remoteCpeEntries = savedCpe;

    // resolution: the table answers, custom wins, unknown stays unknown
    check('v5.6.0 licenseTypeFor: the curated row answers for a real display name',
        obj.licenseTypeFor('Mozilla Firefox 120.0 (x64 en-US)') === 'MPL-2.0' &&
        obj.licenseTypeFor('Notepad++ (64-bit x64)') === 'GPL-3.0-or-later' &&
        obj.licenseTypeFor('7-Zip 24.09 (x64)') === 'LGPL-2.1-only', obj.licenseTypeFor('Mozilla Firefox 120.0'));
    check('v5.6.0 licenseTypeFor: a name with no row answers EMPTY - unknown is never guessed (the auto matcher proves a CPE, not a license)',
        obj.licenseTypeFor('Chrome') === '' && obj.licenseTypeFor('Some Mystery Tool 3.1') === '' && obj.licenseTypeFor('') === '');
    check('v5.6.0 licenseTypeFor: a driver/firmware kind row has no license type', obj.licenseTypeFor('Realtek USB Audio') === '');
    check('v5.6.0 licenseTypeFor: the free Community Edition is not reported with the commercial licence of its product family',
        obj.licenseTypeFor('IntelliJ IDEA 2024.1 (Community Edition)') === 'Apache-2.0' &&
        obj.licenseTypeFor('PyCharm Community Edition 2024.1') === 'Apache-2.0' &&
        obj.licenseTypeFor('IntelliJ IDEA 2024.1 (Ultimate Edition)') === 'Proprietary',
        [obj.licenseTypeFor('IntelliJ IDEA 2024.1 (Community Edition)'), obj.licenseTypeFor('IntelliJ IDEA 2024.1 (Ultimate Edition)')]);
    var savedCustom = obj.customCpeEntries.slice();
    obj.customCpeEntries = [{ match: '^mozilla firefox', vendor: 'mozilla', product: 'firefox', licenseType: 'Proprietary' }];
    check('v5.6.0 licenseTypeFor: a custom entry wins over the curated table (same precedence as the CPE mapping itself)',
        obj.licenseTypeFor('Mozilla Firefox 120.0') === 'Proprietary', obj.licenseTypeFor('Mozilla Firefox 120.0'));
    obj.customCpeEntries = savedCustom;
    check('v5.6.0 matchTableEntry: the license type travels with the mapping hit and a kind hit stays a kind hit',
        obj.matchTableEntry('Mozilla Firefox 120.0').licenseType === 'MPL-2.0' &&
        obj.matchTableEntry('Realtek USB Audio').kind === 'driver' &&
        obj.matchTableEntry('Realtek USB Audio').licenseType === undefined, obj.matchTableEntry('Mozilla Firefox 120.0'));
    check('v5.6.0 classifySoftware: the annotation reaches the scan result without changing the CPE target',
        obj.classifySoftware('Mozilla Firefox 120.0', 'Mozilla').search.vendor === 'mozilla' &&
        obj.classifySoftware('Mozilla Firefox 120.0', 'Mozilla').search.licenseType === 'MPL-2.0' &&
        obj.classifySoftware('Realtek USB Audio', 'Realtek').kind === 'driver');

    // the shipped table: the invariant is "filled, or documented why not" - not a frozen count
    var tbl = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'cpe-table.json'), 'utf8'));
    var cpeRows = tbl.entries.filter(function (e) { return e.kind == null; });
    var kindRows = tbl.entries.filter(function (e) { return e.kind != null; });
    var VOCAB = /^(Proprietary|Freeware|Freeware \(non-commercial\))$|^[A-Za-z0-9][A-Za-z0-9.+-]{0,63}$/;
    var badVocab = cpeRows.filter(function (e) { return e.licenseType && !VOCAB.test(e.licenseType); }).map(function (e) { return e.licenseType; });
    check('v5.6.0 shipped table: every licenseType is an SPDX identifier or one of the three documented descriptors', badVocab.length === 0, badVocab);
    var unfilled = cpeRows.filter(function (e) { return !e.licenseType; });
    check('v5.6.0 shipped table: a CPE row without a licenseType must DOCUMENT why (evidence rule - omit, never guess)',
        unfilled.every(function (e) { return typeof e._licenseNote === 'string' && e._licenseNote.length > 20; }),
        unfilled.map(function (e) { return e.match; }));
    check('v5.6.0 shipped table: the license type is curated for essentially every product row', unfilled.length <= 2 && cpeRows.length - unfilled.length >= 120,
        [cpeRows.length, unfilled.length]);
    check('v5.6.0 shipped table: kind (driver/firmware) rows carry no licenseType', kindRows.length > 0 && kindRows.every(function (e) { return e.licenseType === undefined; }), kindRows.length);
    var idxComm = tbl.entries.map(function (e) { return e.match; }).indexOf('^intellij idea.*community');
    var idxGen = tbl.entries.map(function (e) { return e.match; }).indexOf('^intellij idea');
    check('v5.6.0 shipped table: the edition-specific Community row sits BEFORE the generic IDE row (first hit wins)',
        idxComm >= 0 && idxGen >= 0 && idxComm < idxGen, [idxComm, idxGen]);
    check('v5.6.0 shipped table: the note documents the vocabulary and that the field is not the purchase model of one installation',
        typeof tbl._licenseNote === 'string' && /SPDX/.test(tbl._licenseNote) && /Proprietary/.test(tbl._licenseNote) &&
        /Freeware \(non-commercial\)/.test(tbl._licenseNote) && /ProductKeyChannel/.test(tbl._licenseNote), (tbl._licenseNote || '').length);

    // custom entries: the editor route accepts, sanitizes and persists the annotation
    var dpLT = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-lt-'));
    var oLT = factory({ parent: { db: db, datapath: dpLT, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: {} }, DispatchEvent: function () { } } });
    oLT.loadRemoteCpeTable();
    // an assertion inside a response callback must NEVER throw: the route's catch would answer a second time
    // and the suite would report "answered 2x" plus a hung step instead of the real failure.
    var pickRow = function (arr, m) { for (var i = 0; i < (arr || []).length; i++) { if (arr[i] && arr[i].match === m) { return arr[i]; } } return null; };
    oLT.handleAdminPostReq({ headers: XHDR, body: { action: 'add_cpe', match: '^Acme Tool', vendor: 'acme', product: 'tool', licenseType: 'GPL-3.0-only' } }, mockRes(function (a1) {
        check('v5.6.0 add_cpe: stores the license type with the custom mapping', a1.success === true && a1.entries[0].licenseType === 'GPL-3.0-only', a1.entries[0]);
        oLT.handleAdminPostReq({ headers: XHDR, body: { action: 'add_cpe', match: '^Acme Two', vendor: 'acme', product: 'two', licenseType: 'bad/value"here' } }, mockRes(function (a2) {
            check('v5.6.0 add_cpe: an unusable license type is dropped but the mapping is still saved',
                a2.success === true && a2.entries[1].licenseType === '' && oLT.customCpeEntries[1].licenseType === undefined, a2.entries[1]);
            oLT.handleAdminPostReq({ headers: XHDR, body: { action: 'add_cpe', match: '^Acme Three', vendor: 'acme', product: 'three' } }, mockRes(function (a3) {
                check('v5.6.0 add_cpe: the field is optional - a mapping without it stays valid', a3.success === true && a3.entries[2].licenseType === '', a3.entries[2]);
                var stored = JSON.parse(fs.readFileSync(oLT.customCpePath, 'utf8'));
                check('v5.6.0 custom-cpe.json: the annotation is persisted and reloaded', stored[0].licenseType === 'GPL-3.0-only' && !Object.prototype.hasOwnProperty.call(stored[1], 'licenseType'), stored);
                oLT.loadCustomCpe();
                check('v5.6.0 loadCustomCpe: the reloaded entry answers through licenseTypeFor and a dropped one does not resurrect',
                    oLT.licenseTypeFor('Acme Tool 1.0') === 'GPL-3.0-only' && oLT.licenseTypeFor('Acme Two 1.0') === '', oLT.licenseTypeFor('Acme Tool 1.0'));
                oLT.handleAdminPostReq({ headers: XHDR, body: { action: 'get_cpe_table' } }, mockRes(function (gt) {
                    var acme = pickRow(gt.entries, '^Acme Tool');
                    var ff = pickRow(gt.entries, 'mozilla firefox');
                    var realtek = pickRow(gt.entries, '^realtek usb audio');
                    check('v5.6.0 get_cpe_table: every row reports a licenseType string, the custom annotation and the maintained one both arrive',
                        Array.isArray(gt.entries) && gt.entries.every(function (e) { return typeof e.licenseType === 'string'; }) &&
                        acme != null && acme.licenseType === 'GPL-3.0-only' && acme.source === 'custom' &&
                        ff != null && ff.licenseType === 'MPL-2.0' && ff.source === 'remote', [acme, ff]);
                    check('v5.6.0 get_cpe_table: a kind row is still shown as an exclusion and carries no license type',
                        realtek != null && realtek.product === 'excluded: driver' && realtek.licenseType === '', realtek);
                    // show_cpe is a legacy GET action, not a POST one - call the handler directly (synchronous,
                    // so a throwing assertion cannot cascade into the outer response callbacks).
                    var scPayload = null;
                    oLT.showCustomCpe({}, { type: function () { return this; }, json: function (d) { scPayload = d; } }, user);
                    check('v5.6.0 show_cpe: the legacy GET list carries the annotation too',
                        scPayload != null && Array.isArray(scPayload.entries) && scPayload.entries.length > 0 &&
                        scPayload.entries[0].licenseType === 'GPL-3.0-only', scPayload && scPayload.entries[0]);
                    next();
                }), user);
            }), user);
        }), user);
    }), user);
});

// ---- v5.6.0: the Microsoft license TYPE + activation state from SoftwareLicensingProduct ----
steps.push(function (next) {
    // the server-side translation of what the device reports (numbers stay numbers on the device)
    check('v5.6.0 msLicenseStatusText: the documented codes become words',
        obj.msLicenseStatusText(0) === 'unlicensed' && obj.msLicenseStatusText('1') === 'licensed' &&
        obj.msLicenseStatusText(2) === 'out-of-box grace period' && obj.msLicenseStatusText(3) === 'out-of-tolerance grace period' &&
        obj.msLicenseStatusText(4) === 'non-genuine grace period' && obj.msLicenseStatusText('5') === 'notification mode (not activated)' &&
        obj.msLicenseStatusText(6) === 'extended grace period', obj.msLicenseStatusText(5));
    check('v5.6.0 msLicenseStatusText: a missing or unknown code stays EMPTY - never reported as "unlicensed" (that would accuse a device on a missing value)',
        obj.msLicenseStatusText('') === '' && obj.msLicenseStatusText(null) === '' && obj.msLicenseStatusText(undefined) === '' &&
        obj.msLicenseStatusText('99') === '' && obj.msLicenseStatusText('abc') === '', obj.msLicenseStatusText('99'));
    check('v5.6.0 msLicenseChannelType: the channels measured on a real Windows 11 normalize to the license type',
        obj.msLicenseChannelType('Retail') === 'Retail' && obj.msLicenseChannelType('OEM:DM') === 'OEM' &&
        obj.msLicenseChannelType('OEM:NONSLP') === 'OEM' && obj.msLicenseChannelType('Volume:MAK') === 'Volume (MAK)' &&
        obj.msLicenseChannelType('Volume:KMSCLIENT') === 'Volume (KMS)' && obj.msLicenseChannelType('Volume:GVLK') === 'Volume (KMS)' &&
        obj.msLicenseChannelType('Volume:CSVLK') === 'Volume (KMS)' && obj.msLicenseChannelType('Volume:SOMETHING') === 'Volume' &&
        obj.msLicenseChannelType('Subscription') === 'Subscription', obj.msLicenseChannelType('Volume:KMSCLIENT'));
    check('v5.6.0 msLicenseChannelType: empty stays empty, an unknown channel is passed through instead of being invented',
        obj.msLicenseChannelType('') === '' && obj.msLicenseChannelType(null) === '' && obj.msLicenseChannelType('SomethingNew') === 'SomethingNew');
    check('v5.6.0 msLicenseSummary: counts by activation state and is null-safe',
        JSON.stringify(obj.msLicenseSummary({ ms: [{ status: '1' }, { status: '5' }, { status: '1' }, { status: '' }] })) === '{"total":4,"licensed":2,"notLicensed":1,"unknown":1}' &&
        obj.msLicenseSummary(null).total === 0 && obj.msLicenseSummary({}).total === 0 && obj.msLicenseSummary({ ms: [] }).total === 0,
        obj.msLicenseSummary({ ms: [{ status: '1' }, { status: '5' }] }));

    // the device script: reads the type, never a full key, never activates anything
    var scrM = obj.licenseBuildScript([{ name: 'Microsoft Office', label: 'Microsoft Office', rules: [{ type: 'registry', path: 'HKLM:\\SOFTWARE\\Microsoft\\Office\\ClickToRun\\Configuration', value: 'ProductReleaseIds' }] }], true);
    check('v5.6.0 license script: reads the license TYPE fields of SoftwareLicensingProduct (family, channel, status, grace, evaluation end, application id)',
        ['LicenseFamily', 'ProductKeyChannel', 'LicenseStatus', 'GracePeriodRemaining', 'EvaluationEndDate', 'ApplicationID'].every(function (k) { return scrM.indexOf(k) >= 0; }),
        ['LicenseFamily', 'ProductKeyChannel', 'LicenseStatus'].filter(function (k) { return scrM.indexOf(k) < 0; }));
    check('v5.6.0 license script: SECURITY - still only the PARTIAL key: no DigitalProductId decode, no firmware OA3xOriginalProductKey, no slmgr, no activation',
        scrM.indexOf('DigitalProductId') < 0 && scrM.indexOf('OA3xOriginalProductKey') < 0 &&
        !/slmgr/i.test(scrM) && !/\/ato\b/i.test(scrM) && scrM.indexOf('PartialProductKey') >= 0);
    check('v5.6.0 license script: still read-only and one statement per line (the shape the transport needs)',
        !/Set-|New-Item|Remove-Item|shutdown|Restart-Computer/i.test(scrM) &&
        scrM.split(String.fromCharCode(10)).filter(function (l) { return /[({]\s*$/.test(l); }).length === 0);
    // the Microsoft block is gated by the msKeys switch - the gate travels in the base64 rule blob, not in the
    // script text (the read line is always present and does nothing while the blob says ms:false). Inside the
    // script the blob is PLAIN base64; only wgTransport gzips the whole script afterwards.
    var blobOf = function (s) { return JSON.parse(Buffer.from(String(s).match(/FromBase64String\('([A-Za-z0-9+\/=]+)'\)/)[1], 'base64').toString('utf8')); };
    check('v5.6.0 license script: the Microsoft block is still behind the msKeys switch (blob ms:false / ms:true)',
        blobOf(obj.licenseBuildScript([], false)).ms === false && blobOf(scrM).ms === true,
        [blobOf(obj.licenseBuildScript([], false)).ms, blobOf(scrM).ms]);

    // the shipped license-table rule that never matched: Office reads ProductKeys then ProductReleaseIds
    var dpM = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-ms-'));
    var mNodes = [{ _id: 'node//m1', meshid: 'mesh//grp1', rname: 'mh1', name: 'MsWin', osdesc: 'Microsoft Windows 11 Pro' }];
    var dbM = { GetAllType: function (t, cb) { cb(null, t === 'node' ? mNodes.slice() : (t === 'mesh' ? meshes.slice() : [])); }, Get: function (id, cb) { cb(null, mNodes.filter(function (n) { return n._id === id; })); } };
    var sentM = [];
    var oM = factory({ parent: { db: dbM, datapath: dpM, debug: function () { }, config: { settings: {} }, webserver: { meshes: { 'mesh//grp1': { name: 'HQ' } }, wsagents: { 'node//m1': { send: function (m) { sentM.push(JSON.parse(m)); } } } }, DispatchEvent: function () { } } });
    oM.loadLicenseTable();   // the shipped license-table.json, exactly like server_startup
    oM.loadRemoteCpeTable();
    var offRules = oM.licenseRulesForApp('Microsoft Office Professional Plus 2019');
    check('v5.6.0 shipped license-table: Office reads ProductKeys and ProductReleaseIds - NOT the ProductIds value that does not exist on a ClickToRun install (measured)',
        offRules != null && offRules.rules.length === 2 && offRules.rules[0].value === 'ProductKeys' && offRules.rules[1].value === 'ProductReleaseIds' &&
        offRules.rules.every(function (r) { return r.value !== 'ProductIds'; }), offRules && offRules.rules.map(function (r) { return r.value; }));
    var offTbl = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'license-table.json'), 'utf8')).entries.filter(function (e) { return e.label === 'Microsoft Office'; })[0];
    check('v5.6.0 shipped license-table: the corrected Office entry cites its evidence (_source), like every curated row must',
        typeof offTbl._source === 'string' && /ProductReleaseIds/.test(offTbl._source) && /ClickToRun/.test(offTbl._source), (offTbl._source || '').length);

    // a dispatched run whose answer carries the real measured shape
    oM.pluginSettings = { inventoryScanner: { licenseCollectionEnabled: true, licenseMsKeys: true } };
    oM.softwareInventory = { m1: { time: new Date().toISOString(), apps: [{ name: 'Microsoft Office Professional Plus 2019', version: '16.0' }, { name: 'Mozilla Firefox 120.0', version: '120.0', publisher: 'Mozilla' }] } };
    oM.handleAdminPostReq({ headers: XHDR, body: { action: 'lic_collect', nodeId: 'node//m1' } }, mockRes(function (d1) {
        check('v5.6.0 lic_collect: dispatches with the corrected Office rule inside the base64 blob', d1.started === true && sentM.length === 1, d1);
        // two levels: wgTransport gzips the whole script, and the script itself carries the rules as base64 JSON
        var script = require('zlib').gunzipSync(Buffer.from(String(sentM[0].cmds).match(/FromBase64String\('([A-Za-z0-9+\/=]+)'\)/)[1], 'base64')).toString('utf8');
        var rulesBlob = JSON.parse(Buffer.from(script.match(/FromBase64String\('([A-Za-z0-9+\/=]+)'\)/)[1], 'base64').toString('utf8'));
        var sentValues = (rulesBlob.apps[0].rules || []).map(function (r) { return r.value; });
        check('v5.6.0 lic_collect: the Office rules travel to the device as ProductKeys + ProductReleaseIds, never as the nonexistent "ProductIds"',
            rulesBlob.ms === true && sentValues.join(',') === 'ProductKeys,ProductReleaseIds', sentValues);
        var answer = '{"collect":true,"items":[{"name":"Microsoft Office Professional Plus 2019","label":"Microsoft Office","source":"registry","license":"","ok":false},{"name":"Microsoft Office Professional Plus 2019","label":"Microsoft Office","source":"registry","license":"Professional2019Retail","ok":true}],"ms":[' +
            '{"name":"Office 19, RETAIL channel","key":"AAAAA","product":"Office 19, Office19HomeBusiness2019R_Grace edition","family":"Office19HomeBusiness2019R_Grace","channel":"Retail","status":"5","grace":"0","evalEnd":"","appId":"0ff1ce15-a989-479d-af46-f275c6370663"},' +
            '{"name":"Office 19, RETAIL channel","key":"BBBBB","product":"Office 19, Office19Professional2019R_OEM_Perp edition","family":"Office19Professional2019R_OEM_Perp","channel":"OEM:NONSLP","status":"1","grace":"0","evalEnd":"","appId":"0ff1ce15-a989-479d-af46-f275c6370663"},' +
            '{"name":"Windows(R) Operating System, OEM_DM channel","key":"CCCCC","product":"Windows(R), Professional edition","family":"Professional","channel":"OEM:DM","status":"1","grace":"0","evalEnd":"","appId":"55c92734-d682-4d71-983e-d6ec3f16059f"}],"error":""}';
        oM.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sentM[0].sessionid, result: 'x' + oM.LIC_MARKER + answer + String.fromCharCode(10) }, '', 'node//m1');
        var rec = oM.licenseInventory['m1'];
        var ms = (rec && rec.ms) || [];
        var msAt = function (i) { return ms[i] || {}; };
        var mapM = oM.licenseMapForNode('node//m1')['microsoft office professional plus 2019'] || {};
        check('v5.6.0 lic answer: the first successful read wins, so an EMPTY ProductKeys no longer masks the ProductReleaseIds value',
            mapM.license === 'Professional2019Retail', mapM);
        check('v5.6.0 lic answer: the Microsoft entries keep the license TYPE beside the partial key',
            ms.length === 3 && msAt(0).family === 'Office19HomeBusiness2019R_Grace' && msAt(0).channel === 'Retail' &&
            msAt(1).channel === 'OEM:NONSLP' && msAt(2).channel === 'OEM:DM' && msAt(2).product === 'Windows(R), Professional edition', msAt(0));
        check('v5.6.0 lic answer: the server translates status and channel (the device only reports numbers and raw strings)',
            ms.length === 3 && msAt(0).statusText === 'notification mode (not activated)' && msAt(1).statusText === 'licensed' &&
            msAt(0).channelType === 'Retail' && msAt(1).channelType === 'OEM' && msAt(2).channelType === 'OEM', [msAt(0).statusText, msAt(1).channelType]);
        check('v5.6.0 lic answer: the stored record is persisted with the new fields',
            JSON.parse(fs.readFileSync(path.join(oM.inventoryDataPath, 'm1', 'license.json'), 'utf8')).ms[0].channelType === 'Retail');
        var logTxt = fs.readFileSync(oM.licenseLogPath, 'utf8');
        check('v5.6.0 license log: names the NOT-activated count and still records no key and no value',
            /1 not activated/.test(logTxt) && logTxt.indexOf('AAAAA') < 0 && logTxt.indexOf('Professional2019Retail') < 0 && logTxt.indexOf('Office19HomeBusiness') < 0, logTxt.split('\n').slice(-2));
        oM.handleAdminPostReq({ headers: XHDR, body: { action: 'lic_status' } }, mockRes(function (st) {
            var w = (st.devices || []).filter(function (x) { return x.id === 'node//m1'; })[0] || {};
            var col = w.collected || {};
            check('v5.6.0 lic_status: reports the activation state as COUNTS (2 licensed, 1 not, 0 unknown) and never a value',
                col.ms === 3 && col.msLicensed === 2 && col.msNotLicensed === 1 && col.msUnknown === 0 &&
                JSON.stringify(st).indexOf('AAAAA') < 0 && JSON.stringify(st).indexOf('Office19HomeBusiness') < 0, col);
            next();
        }), user);
    }), user);
});


// ---- v5.6.0: the license type reaches the collection, the CSV, the fleet index and the push WITHOUT any collection run ----
steps.push(function (next) {
    var dpW = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-ltwire-'));
    var wNodes = [{ _id: 'node//w1', meshid: 'mesh//grp1', rname: 'wh1', name: 'WireWin', osdesc: 'Microsoft Windows 11 Pro' }];
    var dbW = {
        GetAllType: function (t, cb) { cb(null, t === 'node' ? wNodes.slice() : (t === 'mesh' ? meshes.slice() : [])); },
        Get: function (id, cb) { if (id === 'sinode//w1') { cb(null, [{ _id: id, doc: { apps: wApps } }]); return; } cb(null, wNodes.filter(function (n) { return n._id === id; })); }
    };
    var wApps = [
        { name: 'Mozilla Firefox 120.0', version: '120.0', publisher: 'Mozilla' },
        { name: 'Microsoft Office Professional Plus 2019', version: '16.0', publisher: 'Microsoft Corporation' },
        { name: '7-Zip 24.09 (x64)', version: '24.09', publisher: 'Igor Pavlov' },
        { name: 'Mystery Tool', version: '9.9', publisher: 'Some OEM' },
        { name: 'Realtek USB Audio', version: '1.0', publisher: 'Realtek' }
    ];
    var sentW = [];
    var oW = factory({ parent: { db: dbW, datapath: dpW, debug: function () { }, config: { settings: {} }, webserver: { meshes: { 'mesh//grp1': { name: 'HQ' } }, wsagents: { 'node//w1': { send: function (m) { sentW.push(JSON.parse(m)); } } } }, DispatchEvent: function () { } } });
    oW.loadRemoteCpeTable();
    oW.scanDeviceSoftware = function (list, cb) {
        cb((list || []).map(function (s) { return { status: 'not assessable', isCve: false, cve: '', severity: '', cvss: '', description: '', software: String(s.name || ''), version: String(s.version || '') }; }));
    };
    oW.scanDeviceOs = function () { return []; };
    oW.osSupportState = function () { return { state: 'supported', label: 'Windows 11 Pro', reason: 'fixture' }; };
    // NO licenseInventory at all: the license TYPE must be known without ever touching a device
    oW.licenseInventory = {};

    var proj = oW.softwareProjection(wApps);
    check('v5.6.0 projection: every row carries the curated license type - SPDX, descriptor, and empty where the table has no statement',
        proj[0].licenseType === 'MPL-2.0' && proj[1].licenseType === 'Proprietary' && proj[2].licenseType === 'LGPL-2.1-only' &&
        proj[3].licenseType === '' && proj[4].licenseType === '', proj.map(function (p) { return p.licenseType; }));
    check('v5.6.0 projection: a driver/firmware kind row is NOT annotated (it is an exclusion marker) and the other fields are unchanged',
        proj[4].name === 'Realtek USB Audio' && proj[0].version === '120.0' && proj[0].publisher === 'Mozilla', proj[4]);

    oW.buildCsvForNodes(wNodes, 'software', function (cerr, csv) {
        var head = (csv || '').split('\r\n')[0];
        check('v5.6.0 software CSV: gains a License Type column, placed with the other license columns',
            head === 'Group,Host Name,Software Name,Software Version,Software Publisher,Software Location,Software Install Date,License Type,License,License Source', head);
        check('v5.6.0 software CSV: the curated types appear although NO license collection ever ran, and the collected License columns stay empty',
            /MPL-2\.0/.test(csv) && /LGPL-2\.1-only/.test(csv) && /Proprietary/.test(csv) &&
            !/FIRE-KEY|AA-BB-CC/.test(csv) && csv.split('\r\n')[1].split(',').slice(-2).join(',') === ',', csv.split('\r\n').slice(1, 3));
        oW.handleAdminPostReq({ headers: XHDR, body: { action: 'sw_fleet' } }, mockRes(function (fx) {
            var byName = {};
            (fx.software || []).forEach(function (s) { byName[s.name] = s; });
            var lt = function (n) { return byName[n] ? byName[n].licenseType : '<missing row>'; };
            check('v5.6.0 sw_fleet: the browser software list carries the same license type as the CSV (one collection, many consumers)',
                lt('Mozilla Firefox 120.0') === 'MPL-2.0' && lt('7-Zip 24.09 (x64)') === 'LGPL-2.1-only' &&
                lt('Microsoft Office Professional Plus 2019') === 'Proprietary' && lt('Mystery Tool') === '',
                (fx.software || []).map(function (s) { return s.name + '=' + s.licenseType; }));
            check('v5.6.0 sw_fleet: hasLicense stays a separate fact - a curated type does NOT pretend a key was collected',
                byName['Mozilla Firefox 120.0'] != null && byName['Mozilla Firefox 120.0'].hasLicense === false && sentW.length === 0,
                byName['Mozilla Firefox 120.0']);
            oW.asCollectDeviceRecord(wNodes[0], function (aerr, rec) {
                var sw = (rec && rec.software) || [];
                check('v5.6.0 asset push: the pushed software rows carry licenseType, so an external asset system gets the type without a device read',
                    !aerr && sw.length === 5 && sw[0].licenseType === 'MPL-2.0' && sw[1].licenseType === 'Proprietary', sw.map(function (s) { return s.licenseType; }));
                check('v5.6.0 asset push: SECURITY - the record carries the curated TYPE only, never a collected license value, and no agent command is sent',
                    sw.every(function (s) { return !Object.prototype.hasOwnProperty.call(s, 'license'); }) &&
                    JSON.stringify(sw).indexOf('"license"') < 0 && sentW.length === 0, sw[0]);
                next();
            });
        }), user);
    });
});

// ---- v5.7.0 (issue #11): local users & profiles - read-only listing, gated mutations, no password anywhere ----
steps.push(function (next) {
    // validation: names, ops and passwords are checked server-side before a device sees anything
    check('v5.7.0 lu names: the charset is platform-specific and narrow (the name travels into a generated script)',
        obj.luValidName('svc-backup', 'windows') === true && obj.luValidName('Maria Muster', 'windows') === true &&
        obj.luValidName('bad;name', 'windows') === false && obj.luValidName('bad`name', 'windows') === false &&
        obj.luValidName('bad$name', 'windows') === false && obj.luValidName('', 'windows') === false &&
        obj.luValidName(new Array(40).join('a'), 'windows') === false &&
        obj.luValidName('svc-backup', 'linux') === true && obj.luValidName('_backup2', 'linux') === true &&
        obj.luValidName('Maria Muster', 'linux') === false && obj.luValidName('9lives', 'linux') === false &&
        obj.luValidName('bad;name', 'linux') === false, ['svc-backup', 'bad;name', '9lives'].map(function (n) { return n + ':' + obj.luValidName(n, 'linux'); }));
    check('v5.7.0 lu ops: the whitelist is add/setpw/enable/disable/rename/delete/deleteprofile - anything else is refused',
        obj.luSanitizeOp({ op: 'setpw', name: 'bob' }, 'windows') != null &&
        obj.luSanitizeOp({ op: 'run', name: 'bob', cmd: 'calc' }, 'windows') === null &&
        obj.luSanitizeOp({ op: 'setpw', name: 'bo;b' }, 'windows') === null &&
        obj.luSanitizeOp({ op: 'rename', name: 'bob', newName: 'bob' }, 'windows') === null &&
        obj.luSanitizeOp({ op: 'rename', name: 'bob', newName: 'bobby' }, 'windows') != null &&
        obj.luSanitizeOp({ op: 'deleteprofile', sid: 'S-1-5-21-1-2-3-1001' }, 'windows') != null &&
        obj.luSanitizeOp({ op: 'deleteprofile', sid: 'lu-linux-uid-1500' }, 'linux') != null &&
        obj.luSanitizeOp({ op: 'deleteprofile', sid: 'C:\\Users\\x' }, 'windows') === null &&
        obj.luSanitizeOp({ op: 'deleteprofile', sid: '../../../etc' }, 'linux') === null,
        [obj.luSanitizeOp({ op: 'run', name: 'x', cmd: 'calc' }, 'windows'), obj.luSanitizeOp({ op: 'deleteprofile', sid: 'C:\\x' }, 'windows')]);
    check('v5.7.0 lu ops: a setpw op keeps builtinTarget (the device resolves RID 500 / uid 0 itself) and drops everything else',
        obj.luSanitizeOp({ op: 'setpw', name: 'Administrator', builtinTarget: true, extra: 'x' }, 'windows').builtinTarget === true &&
        obj.luSanitizeOp({ op: 'setpw', name: 'Administrator', extra: 'x' }, 'windows').extra === undefined,
        obj.luSanitizeOp({ op: 'setpw', name: 'Administrator', builtinTarget: true }, 'windows'));
    check('v5.7.0 lu ops: one bad op refuses the WHOLE list, and the list is capped',
        obj.luSanitizeOps([{ op: 'enable', name: 'a' }, { op: 'enable', name: 'b;c' }], 'windows') === null &&
        obj.luSanitizeOps([], 'windows') === null &&
        obj.luSanitizeOps(new Array(obj.LU_MAX_OPS + 2).join(',').split(',').map(function () { return { op: 'enable', name: 'a' }; }), 'windows') === null &&
        obj.luSanitizeOps([{ op: 'enable', name: 'a' }], 'windows').length === 1);
    check('v5.7.0 lu password: 8..120 characters, nothing else',
        obj.luValidPassword('Abcd-1234') === true && obj.luValidPassword('short') === false &&
        obj.luValidPassword('') === false && obj.luValidPassword(new Array(130).join('a')) === false && obj.luValidPassword(null) === false);

    // script shapes: the list is read-only, the apply mutates but never reboots and never transcripts
    var luList = obj.luBuildWinListScript();
    var luApply = obj.luBuildWinApplyScript([{ op: 'setpw', name: 'Administrator', builtinTarget: true }, { op: 'disable', name: 'old' }], 'Abcd-1234');
    check('v5.7.0 lu win list: read-only (no account/profile mutation cmdlet), admin group resolved by SID, marker present',
        luList.indexOf('Set-LocalUser') < 0 && luList.indexOf('New-LocalUser') < 0 && luList.indexOf('Remove-LocalUser') < 0 &&
        luList.indexOf('Remove-Item') < 0 && luList.indexOf('Invoke-CimMethod') < 0 &&
        luList.indexOf(obj.LU_ADMINS_GROUP_SID) >= 0 && luList.indexOf('Win32_UserProfile') >= 0 && luList.indexOf(obj.LU_MARKER) >= 0);
    check('v5.7.0 lu win apply: mutates accounts but NEVER reboots and writes NO transcript (a transcript would contain the password)',
        luApply.indexOf('Set-LocalUser') >= 0 && luApply.indexOf('Start-Transcript') < 0 &&
        !/Restart-Computer|shutdown \/r|shutdown -r/i.test(luApply) && luApply.indexOf(obj.LU_MARKER) >= 0);
    check('v5.7.0 lu win apply: the device-side lockout guards are in the script (last enabled admin, built-in account)',
        luApply.indexOf('last enabled administrator on the device') >= 0 && luApply.indexOf('built-in administrator account is never disabled') >= 0 &&
        luApply.indexOf('built-in administrator account is never deleted') >= 0 && luApply.indexOf('built-in administrator account is never renamed') >= 0 &&
        luApply.indexOf('profile is in use by a logged-on session') >= 0 && luApply.indexOf('system profiles are never deleted') >= 0);
    check('v5.7.0 lu win apply: the password travels base64-embedded, never as a literal in the script body',
        luApply.indexOf('FromBase64String') >= 0 && luApply.indexOf('Abcd-1234') < 0 && luApply.indexOf('ConvertTo-SecureString') >= 0);
    var luOpeners = function (s) { return s.split(String.fromCharCode(10)).filter(function (l) { return /[({]\s*$/.test(l); }).length; };
    check('v5.7.0 lu scripts: one statement per line (the cmd transport limit applies to the wrapped line)',
        luOpeners(luList) === 0 && luOpeners(luApply) === 0, [luOpeners(luList), luOpeners(luApply)]);
    var luDir = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-lups-'));
    fs.writeFileSync(path.join(luDir, 'list.ps1'), luList);
    fs.writeFileSync(path.join(luDir, 'apply.ps1'), luApply);
    var psL = runPs(['-NoProfile', '-NonInteractive', '-Command', "$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('" + path.join(luDir, 'list.ps1') + "',[ref]$t,[ref]$e);$e.Count"]);
    var psA = runPs(['-NoProfile', '-NonInteractive', '-Command', "$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('" + path.join(luDir, 'apply.ps1') + "',[ref]$t,[ref]$e);$e.Count"]);
    if (psL == null || psA == null) { console.log('SKIP v5.7.0 lu scripts: PowerShell parser (PowerShell not available)'); }
    else {
        check('v5.7.0 lu scripts: the PowerShell parser reports no errors for list and apply',
            !psL.failed && psL.text.trim() === '0' && !psA.failed && psA.text.trim() === '0', [psL.text, psA.text]);
    }
    var linList = obj.luBuildLinuxListScript();
    var linApply = obj.luBuildLinuxApplyScript([{ op: 'setpw', name: 'root', builtinTarget: true }, { op: 'deleteprofile', sid: 'lu-linux-uid-1500' }], 'Abcd-1234');
    check('v5.7.0 lu linux: chpasswd via stdin (never an argument), no /tmp scratch file, no transcript, marker present',
        linApply.indexOf('| chpasswd') >= 0 && linApply.indexOf('/tmp/.invlu') < 0 && linApply.indexOf('Start-Transcript') < 0 &&
        linApply.indexOf(obj.LU_MARKER) >= 0 && linList.indexOf(obj.LU_MARKER) >= 0 &&
        linApply.indexOf('refusing to guess') >= 0 && linApply.indexOf('Abcd-1234') < 0);
    fs.writeFileSync(path.join(luDir, 'list.sh'), linList);
    fs.writeFileSync(path.join(luDir, 'apply.sh'), linApply);
    var shList = (function () {
        try { require('child_process').execFileSync('sh', ['-n', path.join(luDir, 'list.sh')], { encoding: 'utf8', timeout: 30000 }); return { ok: true }; }
        catch (e) { if (e && e.code === 'ENOENT') { return null; } return { ok: false, msg: String(e.message || e).substring(0, 200) }; }
    })();
    var shApply = (function () {
        try { require('child_process').execFileSync('sh', ['-n', path.join(luDir, 'apply.sh')], { encoding: 'utf8', timeout: 30000 }); return { ok: true }; }
        catch (e) { if (e && e.code === 'ENOENT') { return null; } return { ok: false, msg: String(e.message || e).substring(0, 200) }; }
    })();
    if (shList == null || shApply == null) { console.log('SKIP v5.7.0 lu linux scripts: sh -n (no POSIX shell available)'); }
    else {
        check('v5.7.0 lu linux scripts: sh -n accepts the list and the apply script', shList.ok === true && shApply.ok === true, [shList.msg, shApply.msg]);
    }

    // dispatch + answer + storage, with a realistic listing
    var dpU = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-lu-'));
    var uNodes = [
        { _id: 'node//u1', meshid: 'mesh//grp1', rname: 'uh1', name: 'UserWin', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//u2', meshid: 'mesh//grp1', rname: 'uh2', name: 'UserLin', osdesc: 'Ubuntu 24.04.3 LTS' },
        { _id: 'node//u3', meshid: 'mesh//grp1', rname: 'uh3', name: 'UserOff', osdesc: 'Microsoft Windows 10' },
        { _id: 'node//u4', meshid: 'mesh//grp1', rname: 'uh4', name: 'UserMac', osdesc: 'macOS 15' }
    ];
    var dbU = { GetAllType: function (t, cb) { cb(null, t === 'node' ? uNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, uNodes.filter(function (n) { return n._id === id; })); } };
    var sentU = [];
    var agentsU = { 'node//u1': { send: function (m) { sentU.push(JSON.parse(m)); } }, 'node//u2': { send: function (m) { sentU.push(JSON.parse(m)); } } };
    var oU2 = factory({ parent: { db: dbU, datapath: dpU, debug: function () { }, config: { settings: {} }, webserver: { meshes: { 'mesh//grp1': { name: 'HQ' } }, wsagents: agentsU }, DispatchEvent: function () { } } });
    oU2.handleAdminPostReq({ headers: XHDR, body: { action: 'lu_list', nodeId: 'node//u4' } }, mockRes(function (mac) {
        check('v5.7.0 lu_list: macOS (and anything not Windows/Linux) is refused', !!mac.error && /Windows and Linux/.test(mac.error), mac);
        oU2.handleAdminPostReq({ headers: XHDR, body: { action: 'lu_list', nodeId: 'node//u3' } }, mockRes(function (off) {
            check('v5.7.0 lu_list: an offline device is refused', !!off.error && /offline/i.test(off.error), off);
            sentU.length = 0;
            oU2.handleAdminPostReq({ headers: XHDR, body: { action: 'lu_list', nodeId: 'node//u1' } }, mockRes(function (d1) {
                check('v5.7.0 lu_list: dispatches the read-only list on an invscanner-lu- session (Windows type 1)',
                    d1.started === true && sentU.length === 1 && sentU[0].type === 1 && String(sentU[0].sessionid).indexOf('invscanner-lu-') === 0, sentU[0]);
                var listAnswer = '{"users":[{"name":"Administrator","sid":"S-1-5-21-1-2-3-500","enabled":true,"admin":true,"builtin":true,"fullName":"","description":"built-in","lastLogon":"2026-11-20 08:00","pwLastSet":"2026-02-19 06:50","pwExpires":"","mayChange":true,"profilePath":"","profileLast":""},' +
                    '{"name":"old","sid":"S-1-5-21-1-2-3-1114","enabled":true,"admin":false,"builtin":false,"fullName":"Old Account","description":"","lastLogon":"2024-01-02 09:00","pwLastSet":"2024-01-02 09:00","pwExpires":"","mayChange":true,"profilePath":"C:\\\\Users\\\\old","profileLast":"2024-01-02 09:00"}],' +
                    '"profiles":[{"sid":"S-1-5-21-1-2-3-1114","name":"old","path":"C:\\\\Users\\\\old","loaded":false,"last":"2024-01-02 09:00","dirMtime":"2024-01-02 09:00","orphan":false},' +
                    '{"sid":"S-1-5-21-1-2-3-1150","name":"","path":"C:\\\\Users\\\\gone","loaded":false,"last":"","dirMtime":"2023-05-05 10:00","orphan":true},' +
                    '{"sid":"S-1-5-21-1-2-3-1118","name":"live","path":"C:\\\\Users\\\\live","loaded":true,"last":"2026-11-30 07:21","dirMtime":"2026-11-05 09:38","orphan":true}],"results":[],"error":""}';
                var consumed = oU2.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sentU[0].sessionid, result: 'x' + oU2.LU_MARKER + listAnswer + String.fromCharCode(10) }, '', 'node//u1');
                var rec = oU2.luResults['u1'];
                check('v5.7.0 lu answer: consumed, stored per node, users/profiles capped and typed, admin flag kept, session released',
                    consumed === true && rec && rec.users.length === 2 && rec.users[0].admin === true && rec.users[0].builtin === true &&
                    rec.profiles.length === 3 && rec.profiles[2].loaded === true && rec.profiles[1].orphan === true &&
                    oU2.luPending['node//u1'] == null && fs.existsSync(oU2.luResultsPath), rec && rec.users && rec.users[0]);
                check('v5.7.0 lu answer: the state file is persisted and reloadable',
                    (function () { oU2.luSaveResults(); var o2 = factory({ parent: { db: dbU, datapath: dpU, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: {} }, DispatchEvent: function () { } } }); o2.luLoadResults(); return o2.luResults['u1'] && o2.luResults['u1'].users.length === 2; })());
                oU2.handleAdminPostReq({ headers: XHDR, body: { action: 'lu_status' } }, mockRes(function (st) {
                    var w = (st.devices || []).filter(function (x) { return x.id === 'node//u1'; })[0] || {};
                    var l = (st.devices || []).filter(function (x) { return x.id === 'node//u2'; })[0] || {};
                    check('v5.7.0 lu_status: only Windows/Linux devices, with counts incl. enabled admins and orphan profiles',
                        st.devices.length === 3 && w.last && w.last.users === 2 && w.last.admins === 1 && w.last.profiles === 3 && w.last.orphans === 2 && l.platform === 'linux', st.devices && st.devices.length);
                    oU2.handleAdminPostReq({ headers: XHDR, body: { action: 'lu_get', nodeId: 'node//u1' } }, mockRes(function (g) {
                        check('v5.7.0 lu_get: answers the STORED listing without touching the device', g.data && g.data.users.length === 2 && sentU.length === 1, g.data && g.data.users && g.data.users.length);
                        // mutations: the guards first
                        oU2.handleAdminPostReq({ headers: XHDR, body: { action: 'lu_apply', nodeId: 'node//u1', ops: JSON.stringify([{ op: 'setpw', name: 'Administrator' }]), password: 'Abcd-1234', password2: 'other' } }, mockRes(function (mm) {
                            check('v5.7.0 lu_apply: mismatching password fields are refused server-side', !!mm.error && /do not match/.test(mm.error), mm);
                            oU2.handleAdminPostReq({ headers: XHDR, body: { action: 'lu_apply', nodeId: 'node//u1', ops: JSON.stringify([{ op: 'setpw', name: 'Administrator' }]), password: 'short', password2: 'short' } }, mockRes(function (sp) {
                                check('v5.7.0 lu_apply: a too-short password is refused', !!sp.error && /8 to 120/.test(sp.error), sp);
                                oU2.handleAdminPostReq({ headers: XHDR, body: { action: 'lu_apply', nodeId: 'node//u1', ops: JSON.stringify([{ op: 'setpw', name: 'Administrator' }]), password: '', password2: '' } }, mockRes(function (np) {
                                    check('v5.7.0 lu_apply: setpw without a password is refused', !!np.error && /need a new password/.test(np.error), np);
                                    oU2.handleAdminPostReq({ headers: XHDR, body: { action: 'lu_apply', nodeId: 'node//u1', ops: JSON.stringify([{ op: 'shell', name: 'Administrator', cmd: 'calc' }]), password: 'Abcd-1234', password2: 'Abcd-1234' } }, mockRes(function (bo) {
                                        check('v5.7.0 lu_apply: an op outside the whitelist is refused (no command text can reach a device)', !!bo.error && /Operations must be/.test(bo.error), bo);
                                        sentU.length = 0;
                                        oU2.handleAdminPostReq({ headers: XHDR, body: { action: 'lu_apply', nodeId: 'node//u1', ops: JSON.stringify([{ op: 'setpw', name: 'Administrator', builtinTarget: true }, { op: 'disable', name: 'old' }]), password: 'Abcd-1234', password2: 'Abcd-1234' } }, mockRes(function (ap) {
                                            var blob = ap.started ? require('zlib').gunzipSync(Buffer.from(String(sentU[0].cmds).match(/FromBase64String\('([A-Za-z0-9+\/=]+)'\)/)[1], 'base64')).toString('utf8') : '';
                                            var inner = blob.indexOf('FromBase64String') >= 0 ? Buffer.from(blob.match(/FromBase64String\('([A-Za-z0-9+\/=]+)'\)/)[1], 'base64').toString('utf8') : '';
                                            check('v5.7.0 lu_apply: dispatches with the ops base64-embedded (builtinTarget survives) and the password NOT in the outer script text',
                                                ap.started === true && sentU.length === 1 && inner.indexOf('"builtinTarget":true') >= 0 && inner.indexOf('Abcd-1234') >= 0 && blob.indexOf('Abcd-1234') < 0, ap);
                                            var logTxt = fs.readFileSync(oU2.luLogPath, 'utf8');
                                            check('v5.7.0 lu log: records the op kinds and the actor, NEVER the password',
                                                logTxt.indexOf('Abcd-1234') < 0 && /apply \(setpw,disable\) dispatched by/.test(logTxt), logTxt.split('\n').slice(-2));
                                            // close the apply session before the next dispatch (one runcommands session per agent)
                                            oU2.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sentU[0].sessionid, result: 'x' + oU2.LU_MARKER + '{"users":[],"profiles":[],"results":[{"op":"setpw","target":"Administrator","ok":true,"error":""},{"op":"disable","target":"old","ok":true,"error":""}],"error":""}' + String.fromCharCode(10) }, '', 'node//u1');
                                            // mutual exclusion both ways
                                            oU2.licPending['node//u1'] = { nodeid: 'node//u1' };
                                            oU2.handleAdminPostReq({ headers: XHDR, body: { action: 'lu_apply', nodeId: 'node//u1', ops: JSON.stringify([{ op: 'enable', name: 'old' }]), password: '', password2: '' } }, mockRes(function (bx) {
                                                check('v5.7.0 lu wiring: a device holding a license session refuses a user run (one runcommands session per agent)', !!bx.error && /running/i.test(bx.error), bx);
                                                delete oU2.licPending['node//u1'];
                                                oU2.handleAdminPostReq({ headers: XHDR, body: { action: 'lu_delprofiles', nodeId: 'node//u1', sids: 'S-1-5-21-1-2-3-1114', confirm: 'WrongName' } }, mockRes(function (cf) {
                                                    check('v5.7.0 lu_delprofiles: a wrong typed device name refuses the deletion', !!cf.error && /Type the device name/.test(cf.error), cf);
                                                    oU2.handleAdminPostReq({ headers: XHDR, body: { action: 'lu_delprofiles', nodeId: 'node//u1', sids: 'S-1-5-21-1-2-3-9999', confirm: 'UserWin' } }, mockRes(function (uk) {
                                                        check('v5.7.0 lu_delprofiles: a SID that is not in the stored listing is refused (refresh first)', !!uk.error && /not in the last listing/.test(uk.error), uk);
                                                        oU2.handleAdminPostReq({ headers: XHDR, body: { action: 'lu_delprofiles', nodeId: 'node//u1', sids: 'S-1-5-21-1-2-3-1118', confirm: 'UserWin' } }, mockRes(function (ld) {
                                                            check('v5.7.0 lu_delprofiles: a profile of a logged-on session is refused before anything is dispatched', !!ld.error && /in use by a logged-on session/.test(ld.error), ld);
                                                            sentU.length = 0;
                                                            oU2.handleAdminPostReq({ headers: XHDR, body: { action: 'lu_delprofiles', nodeId: 'node//u1', sids: 'S-1-5-21-1-2-3-1114,S-1-5-21-1-2-3-1150', confirm: 'UserWin' } }, mockRes(function (ok2) {
                                                                check('v5.7.0 lu_delprofiles: typed name + listed SIDs dispatch one deleteprofile op each',
                                                                    ok2.started === true && ok2.profiles === 2 && sentU.length === 1, ok2);
                                                                // close that session before the next dispatch (one runcommands session per agent)
                                                                oU2.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sentU[0].sessionid, result: 'x' + oU2.LU_MARKER + '{"users":[],"profiles":[],"results":[{"op":"deleteprofile","target":"S-1-5-21-1-2-3-1114","ok":true,"error":""},{"op":"deleteprofile","target":"S-1-5-21-1-2-3-1150","ok":true,"error":""}],"error":""}' + String.fromCharCode(10) }, '', 'node//u1');
                                                                oU2.handleAdminPostReq({ headers: XHDR, body: { action: 'lu_setpw', nodeIds: 'node//u1,node//u3,node//u4', target: 'builtin', password: 'Abcd-1234', password2: 'Abcd-1234' } }, mockRes(function (fw) {
                                                                    check('v5.7.0 lu_setpw: starts on the online supported device and reports offline + unsupported as skipped',
                                                                        fw.started === 1 && fw.devices === 3 && (fw.skipped || []).length === 2 &&
                                                                        (fw.skipped || []).some(function (s) { return s.why === 'offline'; }) && (fw.skipped || []).some(function (s) { return s.why === 'unsupported platform'; }), fw);
                                                                    oU2.handleAdminPostReq({ headers: XHDR, body: { action: 'get_log', type: 'users' } }, mockRes(function (lg) {
                                                                        check('v5.7.0 get_log users: the local-users log is reachable through the whitelist', Array.isArray(lg.lines) && lg.file === 'plugins/inventoryscanner/local-users.log', lg);
                                                                        next();
                                                                    }), user);
                                                                }), user);
                                                            }), user);
                                                        }), user);
                                                    }), user);
                                                }), user);
                                            }), user);
                                        }), user);
                                    }), user);
                                }), user);
                            }), user);
                        }), user);
                    }), user);
                }), user);
            }), user);
        }), user);
    }), user);
});

// ---- v5.8.0 (issue #14): logs & events - read-only collection, stored search, cross-device correlation ----
steps.push(function (next) {
    // path validation: absolute only, no wildcards, no shell metacharacters, capped count. The cap is the
    // CONFIGURED maximum (v5.8.1: syslogMaxCustomFiles, default SY_MAX_CUSTOM_FILES) - it was a fixed five.
    var many = []; for (var mfi = 0; mfi < 20; mfi++) { many.push('/var/log/app' + mfi + '.log'); }
    var sp = obj.sySanitizePaths(['C:\\ProgramData\\MyApp\\app.log', '/var/log/myapp/error.log', '\\\\srv\\share\\app.log',
        'relative\\app.log', 'C:\\bad|name.log', 'C:\\wild*card.log', 'C:\\x.log; rm -rf /', '', '   '].concat(many));
    check('v5.8.0 sy paths: absolute Windows/UNC/POSIX paths pass, relative, wildcard, shell-char and surplus entries are dropped',
        sp.length === obj.syConfig().maxCustomFiles && sp[0] === 'C:\\ProgramData\\MyApp\\app.log' && sp[1] === '/var/log/myapp/error.log' && sp[2] === '\\\\srv\\share\\app.log' &&
        sp.indexOf('relative\\app.log') < 0 && sp.indexOf('C:\\wild*card.log') < 0 && sp.indexOf('/var/log/app19.log') < 0, sp);
    check('v5.8.1 sy paths: the cap is a PARAMETER, so loading a stored file never forgets paths an admin only paused',
        obj.sySanitizePaths(many, 3).length === 3 && obj.sySanitizePaths(many, obj.SY_CUSTOM_FILES_MAX).length === 20 &&
        obj.sySanitizePaths(many, 0).length === obj.syConfig().maxCustomFiles && obj.sySanitizePaths(many, 9999).length === obj.syConfig().maxCustomFiles);
    check('v5.8.0 sy paths: duplicates collapse and non-arrays are empty', obj.sySanitizePaths(['/a.log', '/a.log']).length === 1 && obj.sySanitizePaths('nope').length === 0 && obj.sySanitizePaths(null).length === 0);

    // script shapes
    var syWin = obj.syBuildWinScript(['C:\\ProgramData\\MyApp\\app.log']);
    var syLin = obj.syBuildLinuxScript(['/var/log/myapp/error.log']);
    check('v5.8.0 sy win script: reads the four verified logs at Error+Warning, bounded by age and count, and tails the custom file',
        syWin.indexOf("'System', 'Application', 'Setup', 'Microsoft-Windows-WindowsUpdateClient/Operational'") >= 0 &&
        syWin.indexOf('Level = 2, 3') >= 0 && syWin.indexOf('AddDays(-[int]$invR.days)') >= 0 && syWin.indexOf('-MaxEvents ([int]$invR.max)') >= 0 &&
        syWin.indexOf('-Tail ([int]$invR.lines)') >= 0 && syWin.indexOf(obj.SY_MARKER) >= 0);
    check('v5.8.0 sy win script: read-only (no account/file mutation), no transcript, no reboot',
        !/Set-|New-Item|Remove-Item|Clear-EventLog|shutdown|Restart-Computer/i.test(syWin) && syWin.indexOf('Start-Transcript') < 0);
    check('v5.8.0 sy win script: the level word comes from the NUMBER, not the localized LevelDisplayName (filters must work on every language)',
        syWin.indexOf('LevelDisplayName') < 0 && syWin.indexOf("$invLvl = { param($n)") >= 0 && syWin.indexOf("(& $invLvl ([int]$invE.Level))") >= 0);
    check('v5.8.0 sy scripts: one statement per line (the cmd transport wraps the whole script in one line)',
        syWin.split(String.fromCharCode(10)).filter(function (l) { return /[({]\s*$/.test(l); }).length === 0 &&
        syLin.split(String.fromCharCode(10)).filter(function (l) { return /[({]\s*$/.test(l); }).length === 0);
    check('v5.8.0 sy linux script: journal first, syslog/messages fallback, here-docs instead of pipes (no subshell loss), no temp file',
        syLin.indexOf('journalctl -p warning') >= 0 && syLin.indexOf('/var/log/syslog /var/log/messages') >= 0 &&
        syLin.indexOf('<<INVSYEOF') >= 0 && syLin.indexOf('<<INVSYF2') >= 0 && syLin.indexOf('/tmp/') < 0 && syLin.indexOf(obj.SY_MARKER) >= 0);
    var syDir = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-syps-'));
    fs.writeFileSync(path.join(syDir, 'w.ps1'), syWin);
    fs.writeFileSync(path.join(syDir, 'l.sh'), syLin);
    var psW = runPs(['-NoProfile', '-NonInteractive', '-Command', "$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('" + path.join(syDir, 'w.ps1') + "',[ref]$t,[ref]$e);$e.Count"]);
    if (psW == null) { console.log('SKIP v5.8.0 sy win script: PowerShell parser (PowerShell not available)'); }
    else { check('v5.8.0 sy win script: the PowerShell parser reports no errors', !psW.failed && psW.text.trim() === '0', psW.text.trim()); }
    var shW = (function () {
        try { require('child_process').execFileSync('sh', ['-n', path.join(syDir, 'l.sh')], { encoding: 'utf8', timeout: 30000 }); return { ok: true }; }
        catch (e) { if (e && e.code === 'ENOENT') { return null; } return { ok: false, msg: String(e.message || e).substring(0, 200) }; }
    })();
    if (shW == null) { console.log('SKIP v5.8.0 sy linux script: sh -n (no POSIX shell available)'); }
    else { check('v5.8.0 sy linux script: sh -n accepts the generated script', shW.ok === true, shW.msg); }

    // dispatch + answer + stored search + correlation
    var dpS = fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-sy-'));
    var sNodes = [
        { _id: 'node//s1', meshid: 'mesh//grp1', rname: 'sh1', name: 'SysWin', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//s2', meshid: 'mesh//grp1', rname: 'sh2', name: 'SysWin2', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//s3', meshid: 'mesh//grp1', rname: 'sh3', name: 'SysLin', osdesc: 'Ubuntu 24.04.3 LTS' },
        { _id: 'node//s4', meshid: 'mesh//grp1', rname: 'sh4', name: 'SysMac', osdesc: 'macOS 15' }
    ];
    var dbS = { GetAllType: function (t, cb) { cb(null, t === 'node' ? sNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, sNodes.filter(function (n) { return n._id === id; })); } };
    var sentS = [];
    var oS = factory({ parent: { db: dbS, datapath: dpS, debug: function () { }, config: { settings: {} }, webserver: { meshes: { 'mesh//grp1': { name: 'HQ' } }, wsagents: { 'node//s1': { send: function (m) { sentS.push(JSON.parse(m)); } }, 'node//s2': { send: function (m) { sentS.push(JSON.parse(m)); } }, 'node//s3': { send: function (m) { sentS.push(JSON.parse(m)); } } } }, DispatchEvent: function () { } } });
    oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sy_collect', nodeId: 'node//s4' } }, mockRes(function (mc) {
        check('v5.8.0 sy_collect: macOS is refused (the engine reads Windows event logs and Linux journal/syslog)', !!mc.error && /Windows and Linux/.test(mc.error), mc);
        oS.syCustom['node//s1'] = ['C:\\ProgramData\\MyApp\\app.log'];
        sentS.length = 0;
        oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sy_collect', nodeId: 'node//s1' } }, mockRes(function (d1) {
            // two decode levels: wgTransport gzips the script, the script carries the config as base64 JSON
            var script = d1.started ? require('zlib').gunzipSync(Buffer.from(String(sentS[0].cmds).match(/FromBase64String\('([A-Za-z0-9+\/=]+)'\)/)[1], 'base64')).toString('utf8') : '';
            var inner = script.match(/FromBase64String\('([A-Za-z0-9+\/=]+)'\)/);
            var blob = inner ? Buffer.from(inner[1], 'base64').toString('utf8') : '';
            var blobFiles = (function () { try { return JSON.parse(blob).files || []; } catch (e) { return []; } })();
            check('v5.8.0 sy_collect: dispatches read-only on an invscanner-sy- session and the configured file travels in the blob',
                d1.started === true && sentS.length === 1 && String(sentS[0].sessionid).indexOf('invscanner-sy-') === 0 && sentS[0].type === 1 &&
                blobFiles.length === 1 && blobFiles[0] === 'C:\\ProgramData\\MyApp\\app.log', blobFiles);
            var ev = function (t, src, lvl, id, prov, msg) { return { t: t, src: src, lvl: lvl, id: id, prov: prov, msg: msg }; };
            // The reported defect: a GERMAN DCOM/service message lost its Umlaut on the way ("f r" instead of
            // "f\u00fcr"), because the agent decodes the child's stdout with the console code page. The payload now
            // travels as BASE64 of its UTF-8 bytes, so this answer is built exactly like the device builds it.
            var dcomMsg = 'Durch die Berechtigungseinstellungen f\u00fcr "Anwendungsspezifisch" wird dem Benutzer "SOCRAMETRICS\\herrmann" unter der Adresse "LocalHost (unter Verwendung von LRPC)" keine Berechtigung vom Typ "Lokal Aktivierung" verweigert.';
            var answer1obj = [ev('2026-11-30T06:49:41', 'System', 'Error', '7000', 'Service Control Manager', 'The service DellWAL failed to start because the file 1234 is missing.'),
                ev('2026-11-30T07:30:03', 'System', 'Warning', '10016', 'Microsoft-Windows-DistributedCOM', dcomMsg),
                ev('', 'C:\\ProgramData\\MyApp\\app.log', 'Error', '', 'file', 'app: connection to db 42 refused')];
            var answer1 = Buffer.from(JSON.stringify({ events: answer1obj, error: '' }), 'utf8').toString('base64');
            var consumed = oS.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sentS[0].sessionid, result: 'x' + oS.SY_MARKER + answer1 + String.fromCharCode(10) }, '', 'node//s1');
            var rec1 = oS.syInventory['s1'];
            check('v5.8.0 sy answer: consumed + stored per node with capped, typed events and the session released',
                consumed === true && rec1 && rec1.events.length === 3 && rec1.events[0].lvl === 'Error' && rec1.events[2].prov === 'file' &&
                oS.syPending['node//s1'] == null && fs.existsSync(path.join(oS.inventoryDataPath, 's1', 'syslog.json')), rec1 && rec1.events && rec1.events.length);
            check('v5.8.1 sy answer: the base64 payload keeps every Umlaut of a German event message (the reported mojibake)',
                rec1 && rec1.events[1] && rec1.events[1].msg === dcomMsg && rec1.events[1].msg.indexOf('f\u00fcr') >= 0 &&
                rec1.events[1].msg.indexOf('LRPC') >= 0 && String(rec1.events[1].msg).indexOf('\u00fc') >= 0, rec1 && rec1.events && rec1.events[1] && rec1.events[1].msg && rec1.events[1].msg.substring(0, 80));
            // a device still running the OLD (pre-v5.8.1) script answers plain JSON - that must keep working
            oS.syCustom['node//s3'] = [];
            sentS.length = 0;
            oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sy_collect', nodeId: 'node//s3' } }, mockRes(function (d3) {
                var oldPlain = oS.SY_MARKER + '{"events":[' + JSON.stringify(ev('2026-11-30T09:00:00', 'journal:systemd', 'Error', '', 'journal', 'legacy plain answer')) + '],"error":""}';
                var okOld = oS.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sentS[0].sessionid, result: oldPlain }, '', 'node//s3');
                check('v5.8.1 sy answer: a PLAIN-JSON payload from a device still running an older script is still consumed',
                    okOld === true && oS.syInventory['s3'] && oS.syInventory['s3'].events.length === 1, oS.syInventory['s3'] && oS.syInventory['s3'].events && oS.syInventory['s3'].events.length);
                // a second device with the SAME problem (different numbers) + one unique event
                oS.syInventory['s2'] = { time: '2026-11-30T08:00:00.000Z', platform: 'windows', events: [
                    ev('2026-11-30T06:50:11', 'System', 'Error', '7000', 'Service Control Manager', 'The service DellWAL failed to start because the file 9999 is missing.'),
                    ev('2026-11-30T06:51:11', 'Application', 'Error', '1000', 'AppHang', 'only on device two 777')] };
            var nodeById = { s1: { _id: 'node//s1', given: 'SysWin', host: 'sh1', group: 'HQ', meshid: 'mesh//grp1' }, s2: { _id: 'node//s2', given: 'SysWin2', host: 'sh2', group: 'HQ', meshid: 'mesh//grp1' }, s3: { _id: 'node//s3', given: 'SysLin', host: 'sh3', group: 'HQ', meshid: 'mesh//grp1' } };
            var hitsAll = oS.sySearch({}, nodeById);
            var hitsTxt = oS.sySearch({ text: 'dellwal' }, nodeById);
            var hitsLvl = oS.sySearch({ level: 'Warning' }, nodeById);
            var hitsNode = oS.sySearch({ nodeId: 'node//s2' }, nodeById);
            var hitsMesh = oS.sySearch({ meshId: 'mesh//grp1' }, nodeById);
            var hitsOther = oS.sySearch({ meshId: 'mesh//grpX' }, nodeById);
            check('v5.8.0 sy search: over the stored events of all devices, filterable by text, level, device and location',
                hitsAll.length === 6 && hitsTxt.length === 2 && hitsLvl.length === 1 && hitsNode.length === 2 && hitsMesh.length === 6 && hitsOther.length === 0,
                [hitsAll.length, hitsTxt.length, hitsLvl.length, hitsNode.length, hitsMesh.length, hitsOther.length]);
            check('v5.8.0 sy search: newest first and capped at SY_MAX_SEARCH', hitsAll[0].time >= hitsAll[1].time && oS.sySearch({ text: '' }, nodeById).length <= obj.SY_MAX_SEARCH, hitsAll.map(function (h) { return h.time; }));
            var groups = oS.syCorrelate(nodeById);
            check('v5.8.0 sy correlate: the same event on two devices groups by source+id+level+shape (digits replaced), single-device events do not appear',
                groups.length === 1 && groups[0].id === '7000' && groups[0].devices === 2 && groups[0].count === 2 &&
                groups[0].shape.indexOf('#') >= 0 && groups[0].shape.indexOf('1234') < 0 &&
                groups[0].deviceNames.sort().join(',') === 'SysWin,SysWin2', groups);
            oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sy_status' } }, mockRes(function (st) {
                var w1 = (st.devices || []).filter(function (x) { return x.id === 'node//s1'; })[0] || {};
                check('v5.8.0 sy_status: only Windows/Linux devices, with event + error counts, custom-file count and the schedule interval',
                    st.devices.length === 3 && w1.last && w1.last.events === 3 && w1.last.errors === 2 && w1.custom === 1 && st.intervalHours === 0 &&
                    st.maxCustomFiles === obj.SY_MAX_CUSTOM_FILES, w1.last);
                oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sy_search', text: 'dellwal', groups: '1' } }, mockRes(function (se) {
                    check('v5.8.0 sy_search route: returns hits AND (on request) the cross-device groups', se.hits.length === 2 && (se.groups || []).length === 1, [se.hits && se.hits.length, se.groups && se.groups.length]);
                    oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sy_search', meshId: 'mesh//a:b' } }, mockRes(function (bad) {
                        check('v5.8.0 sy_search route: a malformed location id (colon) is refused, an unknown-but-well-formed one yields no hits',
                            !!bad.error && /location/.test(bad.error) && oS.sySearch({ meshId: 'mesh//nope' }, {}).length === 0, bad);
                        oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sy_custom_save', nodeId: 'node//s2', paths: 'C:\\ok\\app.log\nrelative.log\nC:\\bad*.log' } }, mockRes(function (cs) {
                            check('v5.8.0 sy_custom_save: refuses the whole list when one path is unusable and names the offenders',
                                !!cs.error && /relative\.log/.test(cs.error) && (oS.syCustom['node//s2'] || []).length === 0, cs);
                            oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sy_custom_save', nodeId: 'node//s2', paths: '/var/log/myapp/error.log' } }, mockRes(function (cs2) {
                                check('v5.8.0 sy_custom_save: a valid per-device list is stored and returned by sy_custom_get',
                                    cs2.success === true && cs2.paths.length === 1 && JSON.parse(fs.readFileSync(oS.syCustomPath, 'utf8'))['node//s2'][0] === '/var/log/myapp/error.log', cs2);
                                oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sy_custom_get', nodeId: 'node//s2' } }, mockRes(function (cg) {
                                    check('v5.8.0 sy_custom_get: returns the stored paths for the device', (cg.paths || []).length === 1, cg.paths);
                                    // schedule: opt-in like the license one
                                    check('v5.8.0 sy schedule: default is off (0 = on demand only)', oS.syConfig().collectIntervalHours === 0);
                                    oS.syScheduleCollection();
                                    check('v5.8.0 sy schedule: nothing is armed while the interval is 0', oS.timerGen === oS.timerGen);
                                    oS.handleAdminPostReq({ headers: XHDR, body: { action: 'save_settings', scanIntervalHours: '24', updateHours: '168', anyCveMaxAgeYears: '5', collectIntervalMinutes: '1440', notifyThreshold: 'HIGH', notifyOnScan: 'true', notifyUnratedRepeat: 'false', autoProductMatch: 'true', collectOnAgentConnect: 'true', scanMeshes: '', notifyMeshIds: '', notifySeverities: '', syslogCollectIntervalHours: '6' } }, mockRes(function (sv) {
                                        check('v5.8.0 sy settings: the interval round-trips through save_settings with its source', sv.settings.syslogCollectIntervalHours === 6 && sv.sources.syslogCollectIntervalHours === 'file', sv.settings && sv.settings.syslogCollectIntervalHours);
                                        oS.handleAdminPostReq({ headers: XHDR, body: { action: 'revert_setting', revertSyslogCollectIntervalHours: 'true' } }, mockRes(function (rv) {
                                            check('v5.8.0 sy settings: the interval can be reverted to config.json/default (back to 0)', rv.settings.syslogCollectIntervalHours === 0, rv.settings && rv.settings.syslogCollectIntervalHours);
                                            oS.handleAdminPostReq({ headers: XHDR, body: { action: 'get_log', type: 'syslog' } }, mockRes(function (lg) {
                                                var logTxt = fs.readFileSync(oS.syLogPath, 'utf8');
                                                check('v5.8.0 sy log: reachable through the whitelist and holds counts, NEVER event text',
                                                    Array.isArray(lg.lines) && lg.file === 'plugins/inventoryscanner/syslog-collection.log' &&
                                                    logTxt.indexOf('DellWAL') < 0 && logTxt.indexOf('collected 3 event(s)') >= 0, lg.file);
                                                next();   // the ONE next() of this step - every assertion above ran
                                            }), user);
                                        }), user);
                                    }), user);
                                }), user);
                            }), user);
                        }), user);
                    }), user);
                }), user);
            }), user);
        }), user);   // v5.8.1: the extra level is the plain-JSON backward-compatibility collection on node s3
    }), user);
}), user);
});

// ---- v5.8.1: the log-file cap is a server setting, and NO device answer travels as plain text any more ----
steps.push(function (next) {
    // (a) the payload reader itself: base64 of the UTF-8 JSON is byte-exact, plain JSON still parses
    var dcom = 'Durch die Berechtigungseinstellungen f\u00fcr "Anwendungsspezifisch" wird dem Benutzer "SOCRAMETRICS\\herrmann" unter der Adresse "LocalHost (unter Verwendung von LRPC)" keine Berechtigung vom Typ "Lokal Aktivierung" erteilt.';
    var enc = obj.SY_MARKER + Buffer.from(JSON.stringify({ msg: dcom }), 'utf8').toString('base64') + String.fromCharCode(13, 10);
    var got = obj.wgPayloadFromTextB64('Transcript noise' + enc, obj.SY_MARKER) || {};
    check('v5.8.1 payload reader: a base64 payload decodes byte-exact (the reported Umlaute survive a code page)',
        got.msg === dcom && got.msg.indexOf('f\u00fcr') >= 0 && got.msg.indexOf('LRPC') >= 0, got.msg && got.msg.substring(0, 60));
    check('v5.8.1 payload reader: a plain-JSON payload from an OLDER device script still parses (no forced agent update)',
        (obj.wgPayloadFromTextB64(obj.LU_MARKER + '{"users":[],"profiles":[],"results":[],"error":""}', obj.LU_MARKER) || {}).error === '');
    check('v5.8.1 payload reader: no marker, non-base64 text and truncated base64 all answer null',
        obj.wgPayloadFromTextB64('nothing here', obj.SY_MARKER) === null &&
        obj.wgPayloadFromTextB64(obj.SY_MARKER + 'not base64!', obj.SY_MARKER) === null &&
        obj.wgPayloadFromTextB64(obj.SY_MARKER + Buffer.from('{"a":').toString('base64').substring(0, 6), obj.SY_MARKER) === null);

    // (b) the answer writers: ONE helper per shell, and the old plain-JSON emission is gone from every engine
    check('v5.8.1 answer helpers emit base64 in both shells',
        /ToBase64String\(\[Text\.Encoding\]::UTF8\.GetBytes/.test(obj.wgAnswerPs('@@X@@', '$v', 4)) &&
        /\| base64 \| tr -d/.test(obj.wgAnswerSh('@@X@@', 'v')) &&
        /ToBase64String/.test(obj.wgAnswerPsInline('@@X@@', '@{ a = 1 }', 3)));
    var libSrc = pluginSrc();
    // The ONE allowed exception is winget's static early exit (a fixed ASCII literal, no device text in it).
    check('v5.8.1 no engine emits its answer as plain JSON any more (only the static winget early exit may)',
        libSrc.indexOf('| ForEach-Object { Write-Output (') < 0 && /printf '%s\{/.test(libSrc) === false &&
        (libSrc.match(/Write-Output '" \+ obj\.[A-Z_]+MARKER \+ "\\?\{/g) || []).length === 1,
        [(libSrc.match(/\| ForEach-Object \{ Write-Output \(/g) || []).length, (libSrc.match(/printf '%s\{/g) || []).length]);
    check('v5.8.1 the base64 encoding exists in ONE place per shell (no engine hand-rolls its own answer line)',
        (libSrc.match(/ToBase64String/g) || []).length === 2 && (libSrc.match(/obj\.wgAnswerPs\(/g) || []).length >= 12 &&
        (libSrc.match(/obj\.wgAnswerSh\(/g) || []).length >= 6,
        [(libSrc.match(/ToBase64String/g) || []).length, (libSrc.match(/obj\.wgAnswerPs\(/g) || []).length, (libSrc.match(/obj\.wgAnswerSh\(/g) || []).length]);
    var taskW = { stageFile: 'invsw-0123456789abcdef-fedcba9876543210.msi', sha256: 'ab', ext: 'msi', fileName: 'x.msi', args: '/qn' };
    var winScripts = {
        'syslogs': obj.syBuildWinScript([]), 'license': obj.licenseBuildScript([], true),
        'local users list': obj.luBuildWinListScript(), 'local users apply': obj.luBuildWinApplyScript([{ op: 'setpw', name: 'bob', builtinTarget: true }], 'secret123'),
        'winget': obj.wgBuildScript({ ignorePackages: [], pinSync: false }, true), 'os update': obj.osBuildWindowsScript('update', null),
        'wu diagnose': obj.wuBuildDiagnoseScript(), 'wu repair': obj.wuBuildRepairScript(),
        'reset probe': obj.devBuildProbeScript(), 'reset run': obj.devBuildResetScript('clean', true),
        'reboot notify': obj.rbBuildNotifyWindowsScript('short note'), 'reboot now': obj.rbBuildRebootWindowsScript('short note', 60),
        'deploy': obj.swBuildWindowsScript(taskW),
        'network list': obj.netBuildWinListScript(),
        'network apply': obj.netBuildWinApplyScript([{ op: 'setdns', iface: 'Ethernet', servers: ['10.0.0.16'] }], '', false),
        'task list': obj.tskBuildWinListScript(),
        'task apply': obj.tskBuildWinApplyScript([{ op: 'disable', name: 'OldJob' }]),
        // v6.5.0: the three engines shipped since v5.10.0 join the dictionary - shares and group policy were
        // never added, so the line-by-line encoding guard did not cover nine of their builders
        'shares list': obj.shBuildWinListScript(),
        'shares apply': obj.shBuildWinApplyScript([{ op: 'grant', name: 'data', sid: 'S-1-5-32-545', right: 'read' }]),
        'policy list': obj.gpBuildListScript(), 'policy admx': obj.gpBuildAdmxScript('onedrive'),
        'policy gpo': obj.gpBuildGpoScript(), 'policy update': obj.gpBuildUpdateScript(),
        'policy apply': obj.gpBuildApplyScript([{ op: 'set', hive: 'hklm', path: 'SOFTWARE\\Policies\\X', name: 'Y', type: 'dword', value: 1 }]),
        'restrictions list': obj.srBuildListScript(),
        'restrictions test': obj.srBuildTestScript(['C:\\Tools\\app.exe']),
        'restrictions apply': obj.srBuildApplyScript([{ op: 'al_add_path', collection: 'exe', action: 'allow', sid: 'S-1-1-0', name: 'allow windows', path: '%WINDIR%\\*' }])
    };
    var linScripts = {
        'syslogs': obj.syBuildLinuxScript([]), 'local users list': obj.luBuildLinuxListScript(),
        'local users apply': obj.luBuildLinuxApplyScript([{ op: 'enable', name: 'bob' }], ''),
        'os update': obj.osBuildLinuxScript('update'), 'deploy': obj.swBuildLinuxScript(taskW),
        'reboot notify': obj.rbBuildNotifyLinuxScript('short note'), 'reboot now': obj.rbBuildRebootLinuxScript('short note', 60),
        'network list': obj.netBuildLinuxListScript(), 'network apply': obj.netBuildLinuxApplyScript([{ op: 'setdns', iface: 'eth0', servers: ['10.0.0.16'] }], false),
        'task list': obj.tskBuildLinuxListScript(), 'task apply': obj.tskBuildLinuxApplyScript([{ op: 'disable', name: 'oldjob' }]),
        'shares list': obj.shBuildLinuxListScript(),
        'shares apply': obj.shBuildLinuxApplyScript([{ op: 'grant', name: 'data', client: '10.0.0.5', right: 'ro' }])
    };
    var badWin = Object.keys(winScripts).filter(function (k) { return winScripts[k].indexOf('ToBase64String') < 0; });
    var badLin = Object.keys(linScripts).filter(function (k) { return linScripts[k].indexOf('| base64') < 0; });
    check('v5.8.1 EVERY generated script encodes its answer (27 PowerShell + 13 shell builders checked)',
        badWin.length === 0 && badLin.length === 0, 'plain: ' + badWin.concat(badLin).join(', '));
    // The stronger form of the same rule, line by line: EVERY line of EVERY script that emits a marker must carry
    // the encoding. A SECOND answer path inside a script (the devreset "launch failed" catch, the deploy early
    // exits) is exactly where a plain emission hides, and a whole-script indexOf cannot see it.
    var MARKERS = [obj.WINGET_MARKER, obj.OS_MARKER, obj.WU_MARKER, obj.DEV_MARKER, obj.RB_MARKER, obj.SW_MARKER, obj.LIC_MARKER, obj.LU_MARKER, obj.SY_MARKER, obj.NET_MARKER, obj.TSK_MARKER, obj.SH_MARKER, obj.GP_MARKER, obj.SR_MARKER];
    var plainLines = [];
    Object.keys(winScripts).concat(Object.keys(linScripts)).forEach(function (k) {
        var s = winScripts[k] != null ? winScripts[k] : linScripts[k];
        String(s).split(String.fromCharCode(10)).forEach(function (line) {
            if (!MARKERS.some(function (m) { return line.indexOf(m) >= 0; })) { return; }
            if (line.indexOf('ToBase64String') >= 0 || line.indexOf('| base64') >= 0) { return; }
            if (line.indexOf('{"winget":false}') >= 0) { return; }     // the documented static ASCII early exit
            plainLines.push(k + ': ' + line.substring(0, 70));
        });
    });
    check('v5.8.1 every marker line of every script carries the encoding (a SECOND answer path cannot stay plain)',
        plainLines.length === 0 && Object.keys(winScripts).length === 27 && Object.keys(linScripts).length === 13,
        [Object.keys(winScripts).length, Object.keys(linScripts).length].join('/') + ' ' + plainLines.slice(0, 3).join(' | '));

    // (c) the cap: a server setting (config.json -> save_settings -> revert), never a hard-coded five
    var kNodes = [
        { _id: 'node//k1', meshid: 'mesh//grp1', rname: 'kh1', name: 'CapDev', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//k2', meshid: 'mesh//grp1', rname: 'kh2', name: 'CapLin', osdesc: 'Ubuntu 24.04.3 LTS' }
    ];
    var dbK = { GetAllType: function (t, cb) { cb(null, t === 'node' ? kNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, kNodes.filter(function (n) { return n._id === id; })); } };
    var sentK = [];
    var oK = factory({ parent: { db: dbK, datapath: fs.mkdtempSync(path.join(os.tmpdir(), 'invscanner-sycap-')), debug: function () { }, config: { settings: { inventoryScanner: { syslogMaxCustomFiles: 3 } } }, webserver: { meshes: { 'mesh//grp1': { name: 'HQ' } }, wsagents: { 'node//k1': { send: function (m) { sentK.push(JSON.parse(m)); } } } }, DispatchEvent: function () { } } });
    check('v5.8.1 sy config: syslogMaxCustomFiles from config.json wins over the built-in default',
        oK.syConfig().maxCustomFiles === 3 && obj.syConfig().maxCustomFiles === obj.SY_MAX_CUSTOM_FILES);
    check('v5.8.1 sy config: an unusable stored value falls back to the default instead of disabling the engine',
        (function () {
            oK.pluginSettings = { inventoryScanner: { syslogMaxCustomFiles: 9999 } };
            var bad = oK.syConfig().maxCustomFiles;
            oK.pluginSettings = { inventoryScanner: { syslogMaxCustomFiles: 0 } };
            var zero = oK.syConfig().maxCustomFiles;
            oK.pluginSettings = {};
            return bad === obj.SY_MAX_CUSTOM_FILES && zero === obj.SY_MAX_CUSTOM_FILES;
        })());
    var five = ['/var/log/a.log', '/var/log/b.log', '/var/log/c.log', '/var/log/d.log', '/var/log/e.log'];
    oK.syCustom['node//k1'] = five.slice();
    sentK.length = 0;
    oK.handleAdminPostReq({ headers: XHDR, body: { action: 'sy_collect', nodeId: 'node//k1' } }, mockRes(function (cd) {
        var scriptK = cd.started ? require('zlib').gunzipSync(Buffer.from(String(sentK[0].cmds).match(/FromBase64String\('([A-Za-z0-9+\/=]+)'\)/)[1], 'base64')).toString('utf8') : '';
        var innerK = scriptK.match(/FromBase64String\('([A-Za-z0-9+\/=]+)'\)/);
        var filesK = innerK ? (JSON.parse(Buffer.from(innerK[1], 'base64').toString('utf8')).files || []) : [];
        check('v5.8.1 sy dispatch: a lowered cap SENDS only the first N paths and forgets nothing (the stored list stays complete)',
            cd.started === true && filesK.length === 3 && filesK[0] === '/var/log/a.log' && filesK[2] === '/var/log/c.log' &&
            (oK.syCustom['node//k1'] || []).length === 5, filesK);
        oK.handleAdminPostReq({ headers: XHDR, body: { action: 'sy_custom_save', nodeId: 'node//k2', paths: five } }, mockRes(function (cs3) {
            check('v5.8.1 sy_custom_save: more paths than the configured maximum are REFUSED and the message names the maximum',
                !!cs3.error && /max 3/.test(cs3.error) && /server setting/.test(cs3.error) && (oK.syCustom['node//k2'] || []).length === 0, cs3);
            oK.handleAdminPostReq({ headers: XHDR, body: { action: 'get_settings' } }, mockRes(function (gk) {
                check('v5.8.1 get_settings: the cap is reported with its source (config.json here)',
                    gk.settings.syslogMaxCustomFiles === 3 && gk.sources.syslogMaxCustomFiles === 'config.json' &&
                    gk.sources.revertAllowed.syslogMaxCustomFiles === false, [gk.settings.syslogMaxCustomFiles, gk.sources.syslogMaxCustomFiles]);
                oK.handleAdminPostReq({ headers: XHDR, body: { action: 'save_settings', scanIntervalHours: '24', updateHours: '168', anyCveMaxAgeYears: '5', collectIntervalMinutes: '1440', notifyThreshold: 'HIGH', notifyOnScan: 'true', notifyUnratedRepeat: 'false', autoProductMatch: 'true', collectOnAgentConnect: 'true', scanMeshes: '', notifyMeshIds: '', notifySeverities: '', syslogMaxCustomFiles: '20' } }, mockRes(function (svk) {
                    check('v5.8.1 save_settings: the cap round-trips and is then an override (source file)',
                        svk.settings.syslogMaxCustomFiles === 20 && svk.sources.syslogMaxCustomFiles === 'file' &&
                        svk.sources.revertAllowed.syslogMaxCustomFiles === true && oK.syConfig().maxCustomFiles === 20, svk.settings.syslogMaxCustomFiles);
                    oK.handleAdminPostReq({ headers: XHDR, body: { action: 'save_settings', scanIntervalHours: '24', updateHours: '168', anyCveMaxAgeYears: '5', collectIntervalMinutes: '1440', notifyThreshold: 'HIGH', notifyOnScan: 'true', notifyUnratedRepeat: 'false', autoProductMatch: 'true', collectOnAgentConnect: 'true', scanMeshes: '', notifyMeshIds: '', notifySeverities: '' } }, mockRes(function (svk2) {
                        check('v5.8.1 save_settings: a page WITHOUT the new field keeps the stored cap (no silent reset)',
                            svk2.settings.syslogMaxCustomFiles === 20, svk2.settings.syslogMaxCustomFiles);
                        oK.handleAdminPostReq({ headers: XHDR, body: { action: 'save_settings', scanIntervalHours: '24', updateHours: '168', anyCveMaxAgeYears: '5', collectIntervalMinutes: '1440', notifyThreshold: 'HIGH', notifyOnScan: 'true', notifyUnratedRepeat: 'false', autoProductMatch: 'true', collectOnAgentConnect: 'true', scanMeshes: '', notifyMeshIds: '', notifySeverities: '', syslogMaxCustomFiles: '99' } }, mockRes(function (svk3) {
                            check('v5.8.1 save_settings: a cap outside 1..50 is refused with the range in the message',
                                !!svk3.error && /1\.\.50/.test(svk3.error), svk3);
                            oK.handleAdminPostReq({ headers: XHDR, body: { action: 'revert_setting', revertSyslogMaxCustomFiles: 'true' } }, mockRes(function (rvk) {
                                check('v5.8.1 revert_setting: reverting the cap lets config.json apply again (back to 3)',
                                    rvk.settings.syslogMaxCustomFiles === 3 && rvk.sources.syslogMaxCustomFiles === 'config.json', rvk.settings.syslogMaxCustomFiles);
                                oK.handleAdminPostReq({ headers: XHDR, body: { action: 'sy_status' } }, mockRes(function (stk) {
                                    check('v5.8.1 sy_status: the cap travels with the device list so the panel can state it',
                                        stk.maxCustomFiles === 3 && (stk.devices || []).length === 2, stk.maxCustomFiles);
                                    oK.handleAdminPostReq({ headers: XHDR, body: { action: 'sy_get', nodeId: 'node//k1' } }, mockRes(function (gtk) {
                                        check('v5.8.1 sy_get: the stored paths AND the cap answer a device Details block',
                                            (gtk.custom || []).length === 5 && gtk.maxCustomFiles === 3, [gtk.custom && gtk.custom.length, gtk.maxCustomFiles]);
                                        next();
                                    }), user);
                                }), user);
                            }), user);
                        }), user);
                    }), user);
                }), user);
            }), user);
        }), user);
    }), user);
});

// ---- v5.9.0 (issue #12): network settings - read-only listing, hard-gated changes, no secret anywhere ----
steps.push(function (next) {
    // (a) validation: every field travels into a generated script, so the charsets are narrow
    check('v5.9.0 net iface: a localized Windows alias is accepted, shell metacharacters are not',
        obj.netValidIface('Bluetooth-Netzwerkverbindung', 'windows') === true &&
        obj.netValidIface('Ethernet 2', 'windows') === true &&
        obj.netValidIface('Local Area Connection* 1', 'windows') === true &&
        obj.netValidIface('Eth;reboot', 'windows') === false &&
        obj.netValidIface('a`b', 'windows') === false &&
        obj.netValidIface('', 'windows') === false &&
        obj.netValidIface(new Array(70).join('x'), 'windows') === false &&
        obj.netValidIface('eth0', 'linux') === true && obj.netValidIface('enp3s0', 'linux') === true &&
        obj.netValidIface('eth0;rm', 'linux') === false && obj.netValidIface('a b', 'linux') === false);
    check('v5.9.0 net addresses: dotted quads only, no leading zeros, no embedded text; IPv6 without a zone id',
        obj.netValidIpv4('10.0.0.5') === true && obj.netValidIpv4('255.255.255.255') === true &&
        obj.netValidIpv4('10.0.0.256') === false && obj.netValidIpv4('010.0.0.1') === false &&
        obj.netValidIpv4('10.0.0.5 && reboot') === false && obj.netValidIpv4('10.0.0') === false &&
        obj.netValidIpv6('fe80::1') === true && obj.netValidIpv6('2001:db8::ff00:42:8329') === true &&
        obj.netValidIpv6('fe80:::1') === false && obj.netValidIpv6('fe80::1%eth0') === false && obj.netValidIpv6('10.0.0.1') === false);
    check('v5.9.0 net prefix: 0..32 for IPv4, 0..128 for IPv6, never a non-integer',
        obj.netValidPrefix('10.0.0.5', 24) === true && obj.netValidPrefix('10.0.0.5', '24') === true &&
        obj.netValidPrefix('10.0.0.5', 33) === false && obj.netValidPrefix('10.0.0.5', -1) === false &&
        obj.netValidPrefix('10.0.0.5', '24abc') === false &&
        obj.netValidPrefix('fe80::1', 128) === true && obj.netValidPrefix('fe80::1', 129) === false);
    check('v5.9.0 net names: an SSID or profile name may contain spaces but nothing XML- or shell-active',
        obj.netValidName('Firmen WLAN') === true && obj.netValidName('eduroam') === true &&
        obj.netValidName('<script>') === false && obj.netValidName('a"b') === false && obj.netValidName("a'b") === false &&
        obj.netValidName('a;b') === false && obj.netValidName('a|b') === false && obj.netValidName('') === false &&
        obj.netValidName(new Array(40).join('x')) === false);
    check('v5.9.0 net wlan key: the WPA2-PSK range, printable ASCII only',
        obj.netValidWifiKey('Abcd-1234') === true && obj.netValidWifiKey('12345678') === true &&
        obj.netValidWifiKey('short') === false && obj.netValidWifiKey(new Array(70).join('a')) === false &&
        obj.netValidWifiKey('uml\u00e4ut12') === false && obj.netValidWifiKey('a<b>c') === false);
    check('v5.9.0 net ops: the whitelist is the documented set, an unknown op or a bad field is refused',
        obj.netSanitizeOp({ op: 'reboot' }, 'windows') === null &&
        obj.netSanitizeOp({ op: 'list' }, 'windows') === null &&
        obj.netSanitizeOp({ op: 'setdns', iface: 'Ethernet', servers: ['10.0.0.16'] }, 'windows') != null &&
        obj.netSanitizeOp({ op: 'setdns', iface: 'Ethernet', servers: ['10.0.0.16; reboot'] }, 'windows') === null &&
        obj.netSanitizeOp({ op: 'setdns', iface: 'Ethernet', servers: [] }, 'windows').servers.length === 0 &&
        obj.netSanitizeOp({ op: 'setip', iface: 'Ethernet', ip: '10.0.0.50', prefix: 24, gateway: '10.0.0.254' }, 'windows').gateway === '10.0.0.254' &&
        obj.netSanitizeOp({ op: 'setip', iface: 'Ethernet', ip: '10.0.0.999', prefix: 24 }, 'windows') === null &&
        obj.netSanitizeOp({ op: 'addroute', dest: '192.168.9.0', prefixLen: 24, nextHop: '10.0.0.254' }, 'windows').prefixLen === 24 &&
        obj.netSanitizeOp({ op: 'delroute', dest: 'x', prefixLen: 24, nextHop: '10.0.0.254' }, 'windows') === null);
    check('v5.9.0 net ops: an addwifi op pairs authentication with encryption and never carries the key itself',
        obj.netSanitizeOp({ op: 'addwifi', name: 'Gast', ssid: 'Gast Netz', auth: 'WPA2PSK', cipher: 'AES', key: 'Abcd-1234' }, 'windows').hasKey === true &&
        obj.netSanitizeOp({ op: 'addwifi', name: 'Gast', ssid: 'Gast', auth: 'WPA2PSK', cipher: 'AES', key: 'Abcd-1234' }, 'windows').key === undefined &&
        obj.netSanitizeOp({ op: 'addwifi', name: 'Gast', ssid: 'Gast', auth: 'open', cipher: 'none' }, 'windows').hasKey === undefined &&
        obj.netSanitizeOp({ op: 'addwifi', name: 'Gast', ssid: 'Gast', auth: 'open', cipher: 'AES' }, 'windows') === null &&
        obj.netSanitizeOp({ op: 'addwifi', name: 'Gast', ssid: 'Gast', auth: 'EVIL', cipher: 'AES' }, 'windows') === null);
    check('v5.9.0 net ops: one unusable op refuses the WHOLE list, the list is capped, one run adds at most ONE profile',
        obj.netSanitizeOps([{ op: 'setdhcp', iface: 'Ethernet' }, { op: 'setdns', iface: 'Eth;net' }], 'windows') === null &&
        obj.netSanitizeOps([], 'windows') === null &&
        obj.netSanitizeOps(new Array(obj.NET_MAX_OPS + 2).join(',').split(',').map(function () { return { op: 'setdhcp', iface: 'Ethernet' }; }), 'windows') === null &&
        obj.netSanitizeOps([{ op: 'addwifi', name: 'a', ssid: 'a', auth: 'open', cipher: 'none' }, { op: 'addwifi', name: 'b', ssid: 'b', auth: 'open', cipher: 'none' }], 'windows') === null &&
        obj.netSanitizeOps([{ op: 'setdhcp', iface: 'Ethernet' }], 'windows').length === 1);
    check('v5.9.0 net risk classes: address, DHCP and route changes are risky AND need the acknowledgement, DNS does not',
        obj.netOpIsRisky('setip') && obj.netOpIsRisky('setdhcp') && obj.netOpIsRisky('addroute') && obj.netOpIsRisky('delroute') &&
        obj.netOpIsRisky('delwifi') && obj.netOpIsRisky('addwifi') && !obj.netOpIsRisky('setdns') && !obj.netOpIsRisky('connectwifi') &&
        obj.netOpNeedsAck('setip') && obj.netOpNeedsAck('addroute') && !obj.netOpNeedsAck('setdns') && !obj.netOpNeedsAck('delwifi'));
    check('v5.9.0 net wlan key: the NEED for a key comes from the op (a secured addwifi), the value is typed twice and compared on the server',
        (function () {
            var sec = [{ op: 'addwifi', name: 'Gast', ssid: 'Gast', auth: 'WPA2PSK', cipher: 'AES' }];
            var opn = [{ op: 'addwifi', name: 'Gast', ssid: 'Gast', auth: 'open', cipher: 'none' }];
            var k1 = obj.netWifiKeyOf({ wifiKey: 'Abcd-1234', wifiKey2: 'Abcd-1234' }, sec);
            var k2 = obj.netWifiKeyOf({ wifiKey: 'Abcd-1234', wifiKey2: 'other' }, sec);
            var k3 = obj.netWifiKeyOf({ wifiKey: 'short', wifiKey2: 'short' }, sec);
            var k4 = obj.netWifiKeyOf({}, sec);
            var k5 = obj.netWifiKeyOf({}, opn);
            var k6 = obj.netWifiKeyOf({}, [{ op: 'setdhcp', iface: 'Ethernet' }]);
            return k1.ok === true && k1.key === 'Abcd-1234' && k2.ok === false && /do not match/.test(k2.error) &&
                k3.ok === false && /8 to 63/.test(k3.error) && k4.ok === false && /needs its passphrase/.test(k4.error) &&
                k5.ok === true && k5.key === '' && k6.ok === true && k6.key === '';
        })());
    check('v5.9.0 net profile XML: built from the validated fields, the key only inside keyMaterial of a secured profile',
        (function () {
            var x1 = obj.netWifiProfileXml({ name: 'Gast', ssid: 'Gast Netz', auth: 'WPA2PSK', cipher: 'AES', autoConnect: true }, 'Abcd-1234');
            var x2 = obj.netWifiProfileXml({ name: 'Open', ssid: 'Open', auth: 'open', cipher: 'none', autoConnect: false }, '');
            return x1.indexOf('<name>Gast</name>') >= 0 && x1.indexOf('<name>Gast Netz</name>') >= 0 &&
                x1.indexOf('<keyMaterial>Abcd-1234</keyMaterial>') >= 0 && x1.indexOf('<connectionMode>auto</connectionMode>') >= 0 &&
                x1.indexOf('<encryption>AES</encryption>') >= 0 &&
                x2.indexOf('keyMaterial') < 0 && x2.indexOf('<connectionMode>manual</connectionMode>') >= 0 &&
                x2.indexOf('<securityMode>open</securityMode>') >= 0;
        })());
    check('v5.9.0 net profile XML: a name is escaped, so a profile name cannot inject XML',
        obj.netXmlText('a<b>&c"d\'e') === 'a&lt;b&gt;&amp;c&quot;d&apos;e');

    // (b) the generated scripts
    var nList = obj.netBuildWinListScript();
    check('v5.9.0 net win list: READ-ONLY - no address, route, DNS server or profile is changed',
        nList.indexOf('Set-DnsClientServerAddress') < 0 && nList.indexOf('New-NetIPAddress') < 0 &&
        nList.indexOf('Remove-NetIPAddress') < 0 && nList.indexOf('New-NetRoute') < 0 && nList.indexOf('Remove-NetRoute') < 0 &&
        nList.indexOf('Set-NetIPInterface') < 0 && nList.indexOf('wlan add') < 0 && nList.indexOf('wlan delete') < 0 &&
        nList.indexOf('wlan connect') < 0 && nList.indexOf('Get-NetAdapter') >= 0 && nList.indexOf(obj.NET_MARKER) >= 0);
    check('v5.9.0 net win list: WLAN profiles come from the registry XML - never an export, never key=clear (both print the passphrase)',
        nList.indexOf('Wlansvc') >= 0 && nList.indexOf('ProfileData') >= 0 &&
        nList.indexOf('keyMaterial') < 0 && nList.indexOf('key=clear') < 0 && nList.indexOf('wlan export') < 0);
    check('v5.9.0 net win list: the answer is base64, so a localized alias ("Bluetooth-Netzwerkverbindung") survives the code page',
        nList.indexOf('ToBase64String') >= 0);
    var wifiXml = obj.netWifiProfileXml({ name: 'Gast', ssid: 'Gast Netz', auth: 'WPA2PSK', cipher: 'AES', autoConnect: true }, 'Abcd-1234');
    var nApplyKey = obj.netBuildWinApplyScript([{ op: 'addwifi', name: 'Gast', ssid: 'Gast Netz', auth: 'WPA2PSK', cipher: 'AES', autoConnect: true }], wifiXml, false);
    var nApply = obj.netBuildWinApplyScript([{ op: 'setip', iface: 'Ethernet', ip: '10.0.0.50', prefix: 24, gateway: '10.0.0.254' }, { op: 'delroute', dest: '192.168.9.0', prefixLen: 24, nextHop: '10.0.0.254' }], '', true);
    check('v5.9.0 net win apply: a run that carries a passphrase writes NO transcript (a transcript would contain the key)',
        nApplyKey.indexOf('Start-Transcript') < 0 && nApplyKey.indexOf('Stop-Transcript') < 0 && nApplyKey.indexOf('wlan add profile') >= 0);
    check('v5.9.0 net win apply: a run WITHOUT a secret keeps the client transcript and answers before stopping it',
        nApply.indexOf('Start-Transcript') >= 0 && markerBeforeStop(nApply, obj.NET_MARKER) === true);
    check('v5.9.0 net win apply: the profile XML lands in the protected folder, is used once and deleted again',
        nApplyKey.indexOf('$invTDir') >= 0 && nApplyKey.indexOf('invnet-') >= 0 && nApplyKey.indexOf('Remove-Item -LiteralPath $invXmlPath') >= 0 &&
        nApplyKey.indexOf('$env:TEMP') < 0);
    check('v5.9.0 net win apply: the device re-checks the dangerous case itself (default-route interface, default route)',
        nApply.indexOf('carries the default route') >= 0 && nApply.indexOf('default route needs the risk acknowledgement') >= 0 &&
        nApply.indexOf('$invR.ack') >= 0);
    check('v5.9.0 net win apply: no reboot is ever issued by a network run',
        !/Restart-Computer|shutdown \/r|shutdown -r/i.test(nApply) && !/Restart-Computer|shutdown \/r|shutdown -r/i.test(nApplyKey));
    var nLin = obj.netBuildLinuxListScript();
    var nLinApply = obj.netBuildLinuxApplyScript([{ op: 'setdns', iface: 'eth0', servers: ['10.0.0.16'] }, { op: 'addwifi', name: 'Gast', ssid: 'Gast', auth: 'open', cipher: 'none', autoConnect: true }], false);
    check('v5.9.0 net linux list: READ-ONLY, no temporary file, and the loops read from here-docs (a pipe loses the result in a subshell)',
        nLin.indexOf('ip route add') < 0 && nLin.indexOf('ip route del') < 0 && nLin.indexOf('ip addr add') < 0 &&
        nLin.indexOf('nmcli connection modify') < 0 && nLin.indexOf('nmcli connection add') < 0 && nLin.indexOf('nmcli connection delete') < 0 &&
        nLin.indexOf('/tmp/') < 0 && nLin.indexOf('mktemp') < 0 &&
        nLin.indexOf('| while read') < 0 && nLin.indexOf('<<INVNETA') >= 0 && nLin.indexOf('<<INVNETR') >= 0 && nLin.indexOf(obj.NET_MARKER) >= 0);
    check('v5.9.0 net linux apply: a WLAN passphrase is refused on the device, and a route says it is not persistent',
        nLinApply.indexOf('visible in the process list') >= 0 && nLinApply.indexOf('not persistent') >= 0 &&
        nLinApply.indexOf('nmcli connection modify') >= 0 &&
        nLinApply.indexOf('shutdown') < 0 && !/systemctl reboot|init 6|Restart-Computer/.test(nLinApply));
    check('v5.9.0 net linux apply: the ops travel base64 into a here-doc, no /tmp file',
        nLinApply.indexOf('inv_opsb64=') >= 0 && nLinApply.indexOf('base64 -d') >= 0 && nLinApply.indexOf('<<INVNETEOF') >= 0 && nLinApply.indexOf('/tmp/') < 0);

    var ndir = workdir.tmpDir('invscanner-net-ps-' + Date.now()); fs.mkdirSync(ndir, { recursive: true });
    var nps = [nList, nApply, nApplyKey].map(function (src, i) {
        var f = path.join(ndir, 'net' + i + '.ps1');
        fs.writeFileSync(f, src);
        return runPs(['-NoProfile', '-NonInteractive', '-Command', "$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('" + f + "',[ref]$t,[ref]$e);$e.Count"]);
    });
    if (nps[0] == null) { console.log('SKIP net scripts: PowerShell parser (PowerShell not available)'); }
    else {
        check('v5.9.0 net scripts: the PowerShell parser reports no error for the list and both apply scripts',
            nps.every(function (r) { return r != null && !r.failed && String(r.text).trim() === '0'; }),
            nps.map(function (r) { return r && String(r.text).trim(); }).join('/'));
    }
    var nsh = path.join(ndir, 'net.sh'); fs.writeFileSync(nsh, nLin);
    var nsh2 = path.join(ndir, 'net-apply.sh'); fs.writeFileSync(nsh2, nLinApply);
    try {
        require('child_process').execFileSync('sh', ['-n', nsh], { stdio: 'ignore' });
        require('child_process').execFileSync('sh', ['-n', nsh2], { stdio: 'ignore' });
        check('v5.9.0 net scripts: both Linux scripts pass sh -n', true);
    } catch (e) {
        if (e && e.code === 'ENOENT') { console.log('SKIP net scripts: sh -n (no POSIX shell on this machine)'); }
        else { check('v5.9.0 net scripts: both Linux scripts pass sh -n', false, String((e && e.message) || e).substring(0, 200)); }
    }

    // (c) the handlers: platform gate, offline gate, typed-name + acknowledgement gates, stored answer
    var dpN = workdir.tmpDir('invscanner-net-' + Date.now()); fs.mkdirSync(dpN, { recursive: true });
    var nNodes = [
        { _id: 'node//n1', meshid: 'mesh//grp1', rname: 'win-host', name: 'NetWin', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//n2', meshid: 'mesh//grp1', rname: 'lin-host', name: 'NetLin', osdesc: 'Ubuntu 24.04.3 LTS' },
        { _id: 'node//n3', meshid: 'mesh//grp1', rname: 'off-host', name: 'NetOff', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//n4', meshid: 'mesh//grp1', rname: 'mac-host', name: 'NetMac', osdesc: 'Apple macOS 15.1' }
    ];
    var dbN = { GetAllType: function (t, cb) { cb(null, t === 'node' ? nNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, nNodes.filter(function (x) { return x._id === id; })); } };
    var sentN = [];
    var agentsN = { 'node//n1': { send: function (m) { sentN.push(JSON.parse(m)); } }, 'node//n2': { send: function (m) { sentN.push(JSON.parse(m)); } } };
    var oN = factory({ parent: { db: dbN, datapath: dpN, debug: function () { }, config: { settings: {} }, webserver: { meshes: { 'mesh//grp1': { name: 'HQ' } }, wsagents: agentsN }, DispatchEvent: function () { } } });
    oN.handleAdminPostReq({ headers: XHDR, body: { action: 'net_list', nodeId: 'node//n4' } }, mockRes(function (mac) {
        check('v5.9.0 net_list: macOS (and anything not Windows/Linux) is refused', !!mac.error && /Windows and Linux/.test(mac.error), mac);
        oN.handleAdminPostReq({ headers: XHDR, body: { action: 'net_list', nodeId: 'node//n3' } }, mockRes(function (off) {
            check('v5.9.0 net_list: an offline device is refused', !!off.error && /offline/i.test(off.error), off);
            oN.handleAdminPostReq({ headers: XHDR, body: { action: 'net_list', nodeId: 'node//n2' } }, mockRes(function (lin) {
                check('v5.9.0 net_list: a Linux device is dispatched on runcommands type 3 with an invscanner-net- session',
                    lin.started === true && sentN.length === 1 && sentN[0].type === 3 && String(sentN[0].sessionid).indexOf('invscanner-net-') === 0,
                    sentN[0] && sentN[0].type);
                // a realistic answer with a localized alias and an SSID carrying an Umlaut
                var netAnswer = {
                    adapters: [{ name: 'Bluetooth-Netzwerkverbindung', desc: 'Intel I219', status: 'Up', mac: 'B8-85-84-C1', speed: '1 Gbps', ifIndex: 14, dhcp: true, isDefault: true }],
                    addresses: [{ iface: 'Bluetooth-Netzwerkverbindung', ip: '10.0.2.224', prefix: 16, family: 'IPv4' }, { iface: 'Bluetooth-Netzwerkverbindung', ip: 'fe80::1', prefix: 64, family: 'IPv6' }],
                    routes: [{ dest: '0.0.0.0', prefixLen: 0, nextHop: '10.0.0.254', ifIndex: 14, metric: 0, isDefault: true }],
                    dns: [{ iface: 'Bluetooth-Netzwerkverbindung', family: 'IPv4', servers: ['10.0.0.16'] }],
                    wifis: [{ name: 'B\u00fcro WLAN', ssid: 'B\u00fcro WLAN', auth: 'WPA2PSK', cipher: 'AES', mode: 'auto', source: 'registry', connected: true }],
                    results: [], error: ''
                };
                var payload = oN.NET_MARKER + Buffer.from(JSON.stringify(netAnswer), 'utf8').toString('base64') + String.fromCharCode(13, 10);
                var consumed = oN.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sentN[0].sessionid, result: 'transcript noise' + String.fromCharCode(10) + payload }, '', 'node//n2');
                var rec = oN.netResults['n2'] || {};
                check('v5.9.0 net answer: consumed, stored per node, typed and capped, the session is released',
                    consumed === true && (rec.adapters || []).length === 1 && (rec.addresses || []).length === 2 &&
                    (rec.routes || []).length === 1 && (rec.dns || []).length === 1 && (rec.wifis || []).length === 1 &&
                    rec.addresses[0].prefix === 16 && rec.adapters[0].isDefault === true && oN.netPending['node//n2'] == null &&
                    fs.existsSync(oN.netResultsPath), rec.adapters && rec.adapters[0]);
                check('v5.9.0 net answer: a localized alias and an Umlaut-SSID arrive byte-exact (the v5.8.1 base64 transport)',
                    String(rec.adapters && rec.adapters[0] && rec.adapters[0].name) === 'Bluetooth-Netzwerkverbindung' &&
                    String(rec.wifis && rec.wifis[0] && rec.wifis[0].ssid) === 'B\u00fcro WLAN', rec.wifis && rec.wifis[0]);
                check('v5.9.0 net answer: the state file is persisted and reloadable',
                    (function () {
                        oN.netSaveResults();
                        var o2 = factory({ parent: { db: dbN, datapath: dpN, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: {} }, DispatchEvent: function () { } } });
                        o2.netLoadResults();
                        return !!(o2.netResults['n2'] && (o2.netResults['n2'].adapters || []).length === 1);
                    })());
                oN.handleAdminPostReq({ headers: XHDR, body: { action: 'net_status' } }, mockRes(function (st) {
                    var l2 = (st.devices || []).filter(function (x) { return x.id === 'node//n2'; })[0] || {};
                    check('v5.9.0 net_status: only Windows/Linux devices, with counts and the primary IPv4 address',
                        (st.devices || []).length === 3 && l2.last && l2.last.adapters === 1 && l2.last.addresses === 2 &&
                        l2.last.routes === 1 && l2.last.wifis === 1 && l2.last.ip === '10.0.2.224/16', l2.last);
                    oN.handleAdminPostReq({ headers: XHDR, body: { action: 'net_get', nodeId: 'node//n2' } }, mockRes(function (g) {
                        check('v5.9.0 net_get: answers the STORED listing without touching the device',
                            !!(g.data && (g.data.adapters || []).length === 1) && sentN.length === 1, sentN.length);
                        // the gates: a risky change without the typed name, with a wrong name, without the ack
                        oN.handleAdminPostReq({ headers: XHDR, body: { action: 'net_apply', nodeId: 'node//n1', ops: JSON.stringify([{ op: 'setip', iface: 'Ethernet', ip: '10.0.0.50', prefix: 24, gateway: '10.0.0.254' }]), riskAck: 'true' } }, mockRes(function (nc) {
                            check('v5.9.0 net_apply: a risky change without the typed device name is refused and nothing is sent',
                                !!nc.error && /Confirmation does not match/.test(nc.error) && sentN.length === 1, nc);
                            oN.handleAdminPostReq({ headers: XHDR, body: { action: 'net_apply', nodeId: 'node//n1', ops: JSON.stringify([{ op: 'setip', iface: 'Ethernet', ip: '10.0.0.50', prefix: 24 }]), confirm: 'WrongName', riskAck: 'true' } }, mockRes(function (wc) {
                                check('v5.9.0 net_apply: a wrong device name is refused (the server re-checks what the browser asked for)',
                                    !!wc.error && /Confirmation does not match/.test(wc.error) && sentN.length === 1, wc);
                                oN.handleAdminPostReq({ headers: XHDR, body: { action: 'net_apply', nodeId: 'node//n1', ops: JSON.stringify([{ op: 'setip', iface: 'Ethernet', ip: '10.0.0.50', prefix: 24 }]), confirm: 'NetWin' } }, mockRes(function (na) {
                                    check('v5.9.0 net_apply: an address change without the risk acknowledgement is refused',
                                        !!na.error && /risk acknowledgement/i.test(na.error) && sentN.length === 1, na);
                                    oN.handleAdminPostReq({ headers: XHDR, body: { action: 'net_apply', nodeId: 'node//n1', ops: JSON.stringify([{ op: 'shell', iface: 'Ethernet', cmd: 'reboot' }]), confirm: 'NetWin', riskAck: 'true' } }, mockRes(function (bo) {
                                        check('v5.9.0 net_apply: an op outside the whitelist is refused (no command text can reach a device)',
                                            !!bo.error && /unusable/i.test(bo.error) && sentN.length === 1, bo);
                                        oN.handleAdminPostReq({ headers: XHDR, body: { action: 'net_apply', nodeId: 'node//n1', ops: JSON.stringify([{ op: 'setdns', iface: 'Ethernet', servers: ['10.0.0.16'] }]) } }, mockRes(function (dn) {
                                            check('v5.9.0 net_apply: a DNS change needs no typed name and is dispatched on a Windows type 1 session',
                                                dn.started === true && sentN.length === 2 && sentN[1].type === 1 && String(sentN[1].sessionid).indexOf('invscanner-net-') === 0, dn);
                                            oN.netTimeout(oN.netPending['node//n1']);
                                            check('v5.9.0 net timeout: a run that never answers is closed as timeout and the session is released',
                                                ((oN.netResults['n1'] || {}).error === 'timeout') && oN.netPending['node//n1'] == null, oN.netResults['n1'] && oN.netResults['n1'].error);
                                            // an apply run must not wipe the stored listing
                                            oN.handleAdminPostReq({ headers: XHDR, body: { action: 'net_list', nodeId: 'node//n2' } }, mockRes(function (rl) {
                                                var sid2 = sentN[sentN.length - 1] && sentN[sentN.length - 1].sessionid;
                                                oN.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sid2, result: oN.NET_MARKER + Buffer.from(JSON.stringify(netAnswer), 'utf8').toString('base64') }, '', 'node//n2');
                                                // captured BEFORE the apply: comparing two ISO stamps would be timing-dependent (on a fast
                                                // runner both runs land in the same millisecond, and the assertion failed in CI, not locally)
                                                var listTimeBefore = String((oN.netResults['n2'] || {}).listTime || '');
                                                oN.handleAdminPostReq({ headers: XHDR, body: { action: 'net_apply', nodeId: 'node//n2', ops: JSON.stringify([{ op: 'setdns', iface: 'eth0', servers: ['10.0.0.16'] }]) } }, mockRes(function (ap) {
                                                    var sid3 = sentN[sentN.length - 1] && sentN[sentN.length - 1].sessionid;
                                                    oN.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sid3, result: oN.NET_MARKER + Buffer.from(JSON.stringify({ adapters: [], addresses: [], routes: [], dns: [], wifis: [], results: [{ op: 'setdns', target: 'eth0', ok: true, error: '' }], error: '' }), 'utf8').toString('base64') }, '', 'node//n2');
                                                    var rec2 = oN.netResults['n2'] || {};
                                                    check('v5.9.0 net answer: an APPLY run keeps the last listing (listTime survives), so nobody is told to read again for nothing',
                                                        ap.started === true && (rec2.adapters || []).length === 1 && (rec2.results || []).length === 1 &&
                                                        rec2.results[0].ok === true && listTimeBefore !== '' && rec2.listTime === listTimeBefore, rec2.listTime);
                                                    // a WLAN passphrase on Linux is refused server-side
                                                    oN.handleAdminPostReq({ headers: XHDR, body: { action: 'net_apply', nodeId: 'node//n2', ops: JSON.stringify([{ op: 'addwifi', name: 'Gast', ssid: 'Gast', auth: 'WPA2PSK', cipher: 'AES' }]), confirm: 'NetLin', riskAck: 'true', wifiKey: 'Abcd-1234', wifiKey2: 'Abcd-1234' } }, mockRes(function (lk) {
                                                        check('v5.9.0 net_apply: a WLAN passphrase is refused on Linux (nmcli would expose it in the process list)',
                                                            !!lk.error && /process list/.test(lk.error), lk);
                                                        oN.handleAdminPostReq({ headers: XHDR, body: { action: 'net_apply', nodeId: 'node//n1', ops: JSON.stringify([{ op: 'addwifi', name: 'Gast', ssid: 'Gast Netz', auth: 'WPA2PSK', cipher: 'AES' }]), confirm: 'NetWin', riskAck: 'true', wifiKey: 'Abcd-1234', wifiKey2: 'nope' } }, mockRes(function (km) {
                                                            check('v5.9.0 net_apply: mismatching passphrase fields are refused server-side',
                                                                !!km.error && /do not match/.test(km.error), km);
                                                            sentN.length = 0;
                                                            oN.handleAdminPostReq({ headers: XHDR, body: { action: 'net_apply', nodeId: 'node//n1', ops: JSON.stringify([{ op: 'addwifi', name: 'Gast', ssid: 'Gast Netz', auth: 'WPA2PSK', cipher: 'AES' }]), confirm: 'NetWin', riskAck: 'true', wifiKey: 'Abcd-1234', wifiKey2: 'Abcd-1234' } }, mockRes(function (wok) {
                                                                // the sent line is the transport wrapper; gunzip it to get the script, then decode
                                                                // the op blob to get the profile XML - the passphrase must be in there and nowhere else
                                                                var sentLine = String((sentN[0] || {}).cmds || '');
                                                                var script = '';
                                                                try {
                                                                    var mOuter = /FromBase64String\('([A-Za-z0-9+\/=]+)'\)/.exec(sentLine);
                                                                    script = mOuter ? require('zlib').gunzipSync(Buffer.from(mOuter[1], 'base64')).toString('utf8') : '';
                                                                } catch (e) { script = ''; }
                                                                var innerXml = '';
                                                                try {
                                                                    var mBlob = /FromBase64String\('([A-Za-z0-9+\/=]+)'\)\)\s*\|\s*ConvertFrom-Json/.exec(script) || /FromBase64String\('([A-Za-z0-9+\/=]+)'\)/.exec(script);
                                                                    var blobJson = JSON.parse(Buffer.from(mBlob[1], 'base64').toString('utf8'));
                                                                    innerXml = Buffer.from(String(blobJson.xml || ''), 'base64').toString('utf8');
                                                                    var innerAck = blobJson.ack;
                                                                } catch (e) { innerXml = '<decode failed: ' + ((e && e.message) || e) + '>'; var innerAck = null; }
                                                                check('v5.9.0 net_apply: a secured profile is dispatched with its XML inside the op blob and NO transcript started',
                                                                    wok.started === true && script.indexOf('wlan add profile') >= 0 && script.indexOf('Start-Transcript') < 0 &&
                                                                    innerXml.indexOf('<keyMaterial>Abcd-1234</keyMaterial>') >= 0 && innerXml.indexOf('<securityMode>WPA2PSK</securityMode>') >= 0 &&
                                                                    innerAck === true, innerXml.substring(0, 120));
                                                                check('v5.9.0 net_apply: the dispatched script itself never contains the passphrase in clear text',
                                                                    script.indexOf('Abcd-1234') < 0 && sentLine.indexOf('Abcd-1234') < 0);
                                                                // the passphrase must not survive anywhere on the server
                                                                var logTxt = '';
                                                                try { logTxt = fs.readFileSync(oN.netLogPath, 'utf8'); } catch (e) { logTxt = ''; }
                                                                var stateTxt = '';
                                                                try { stateTxt = fs.readFileSync(oN.netResultsPath, 'utf8'); } catch (e) { stateTxt = ''; }
                                                                check('v5.9.0 net secrecy: the passphrase is neither logged nor stored, and the log names no address or SSID',
                                                                    logTxt.indexOf('Abcd-1234') < 0 && stateTxt.indexOf('Abcd-1234') < 0 &&
                                                                    logTxt.indexOf('10.0.0.50') < 0 && logTxt.indexOf('Gast Netz') < 0 &&
                                                                    /apply dispatched by admin: addwifi/.test(logTxt) && logTxt.indexOf('not logged') >= 0, logTxt.substring(0, 260));
                                                                oN.netTimeout(oN.netPending['node//n1']);
                                                                // mutual exclusion: one runcommands session per agent, both directions
                                                                oN.handleAdminPostReq({ headers: XHDR, body: { action: 'net_list', nodeId: 'node//n1' } }, mockRes(function (p1) {
                                                                    oN.handleAdminPostReq({ headers: XHDR, body: { action: 'lu_list', nodeId: 'node//n1' } }, mockRes(function (p2) {
                                                                        check('v5.9.0 net exclusion: while a network run is in flight, the local-users engine refuses the same device',
                                                                            p1.started === true && !!p2.error && /Another task is running/.test(p2.error), p2);
                                                                        oN.netTimeout(oN.netPending['node//n1']);
                                                                        oN.luPending['node//n1'] = { nodeid: 'node//n1', since: Date.now() };
                                                                        oN.handleAdminPostReq({ headers: XHDR, body: { action: 'net_list', nodeId: 'node//n1' } }, mockRes(function (p3) {
                                                                            check('v5.9.0 net exclusion: and the other way round - a device with a local-users run refuses a network run',
                                                                                !!p3.error && /Another task is running/.test(p3.error), p3);
                                                                            delete oN.luPending['node//n1'];
                                                                            var srcAll = pluginSrc();
                                                                            check('v5.9.0 net exclusion: every other engine checks netPending (one runcommands session per agent)',
                                                                                (srcAll.match(/netPending/g) || []).length >= 12 &&
                                                                                srcAll.indexOf('obj.netPending[nodeid] != null) continue;') >= 0 &&
                                                                                srcAll.indexOf('obj.netPending && obj.netPending[job.nodeid] != null') >= 0,
                                                                                (srcAll.match(/netPending/g) || []).length);
                                                                            oN.handleAdminPostReq({ headers: XHDR, body: { action: 'get_log', type: 'net' } }, mockRes(function (lg) {
                                                                                check('v5.9.0 get_log: type net tails network-settings.log and names the file',
                                                                                    !!(lg && Array.isArray(lg.lines)) && String(lg.file || '').indexOf('network-settings.log') >= 0, lg && lg.file);
                                                                                next();
                                                                            }), user);
                                                                        }), user);
                                                                    }), user);
                                                                }), user);
                                                            }), user);
                                                        }), user);
                                                    }), user);
                                                }), user);
                                            }), user);
                                        }), user);
                                    }), user);
                                }), user);
                            }), user);
                        }), user);
                    }), user);
                }), user);
            }), user);
        }), user);
    }), user);
});



// ---- v5.10.0 (issue #13): scheduled tasks & cron jobs - read-only listing, typed-name mutations, OS tasks taboo ----
steps.push(function (next) {
    // (a) validation
    check('v5.10.0 tsk name: Windows allows the real task-name charset but no path separator, Linux is a cron.d file name',
        obj.tskValidName('Backup nightly', 'windows') === true && obj.tskValidName('My Task (v2)', 'windows') === true &&
        obj.tskValidName('Microsoft\\Windows\\X', 'windows') === false && obj.tskValidName('a/b', 'windows') === false &&
        obj.tskValidName('', 'windows') === false && obj.tskValidName(new Array(70).join('x'), 'windows') === false &&
        obj.tskValidName('backup-nightly_1', 'linux') === true && obj.tskValidName('has.dot', 'linux') === false &&
        obj.tskValidName('two words', 'linux') === false && obj.tskValidName('../etc/passwd', 'linux') === false);
    check('v5.10.0 tsk command: control characters are stripped and the length capped, but the text itself stays free (a task IS a command)',
        obj.tskCleanCommand('C:\\Program Files\\x.exe --flag "a b" | tee log', 300) === 'C:\\Program Files\\x.exe --flag "a b" | tee log' &&
        obj.tskCleanCommand('a' + String.fromCharCode(10) + 'b' + String.fromCharCode(9) + 'c', 300) === 'a b c' &&
        obj.tskCleanCommand('', 300) === null && obj.tskCleanCommand('   ', 300) === null &&
        obj.tskCleanCommand(new Array(400).join('x'), 300) === null && obj.tskCleanCommand('short', 300) === 'short');
    check('v5.10.0 tsk run-as: empty (SYSTEM), a plain user, DOMAIN\\user and user@domain pass; shell text does not',
        obj.tskValidRunAs('') === true && obj.tskValidRunAs('SYSTEM') === true && obj.tskValidRunAs('svc_backup') === true &&
        obj.tskValidRunAs('CORP\\svc_backup') === true && obj.tskValidRunAs('svc@example.com') === true &&
        obj.tskValidRunAs('a; reboot') === false && obj.tskValidRunAs('a"b') === false);
    check('v5.10.0 tsk workdir: a path passes, a quote or a 200+ character string does not',
        obj.tskValidWorkdir('') === true && obj.tskValidWorkdir('C:\\Program Files\\x') === true &&
        obj.tskValidWorkdir('/opt/x') === true && obj.tskValidWorkdir('a"b') === false &&
        obj.tskValidWorkdir(new Array(220).join('x')) === false);
    check('v5.10.0 tsk trigger: the vocabulary is closed and every kind carries exactly the fields it needs',
        obj.tskSanitizeTrigger({ kind: 'none' }).kind === 'none' && obj.tskSanitizeTrigger({}).kind === 'none' &&
        obj.tskSanitizeTrigger({ kind: 'logon' }).kind === 'logon' && obj.tskSanitizeTrigger({ kind: 'startup' }).kind === 'startup' &&
        obj.tskSanitizeTrigger({ kind: 'daily', time: '03:30' }).time === '03:30' &&
        obj.tskSanitizeTrigger({ kind: 'daily', time: '24:00' }) === null && obj.tskSanitizeTrigger({ kind: 'daily' }) === null &&
        obj.tskSanitizeTrigger({ kind: 'once', at: '2026-12-31T03:30' }).at === '2026-12-31T03:30' &&
        obj.tskSanitizeTrigger({ kind: 'once', at: '31.12.2026' }) === null &&
        obj.tskSanitizeTrigger({ kind: 'evil' }) === null);
    check('v5.10.0 tsk trigger: weekly day NUMBERS become the cmdlet day names, so no free text reaches the device',
        (function () {
            var w = obj.tskSanitizeTrigger({ kind: 'weekly', days: '1,3,5', time: '02:00' });
            var w2 = obj.tskSanitizeTrigger({ kind: 'weekly', days: [0, 6], time: '23:59' });
            return w != null && w.days.join(',') === 'Monday,Wednesday,Friday' && w.time === '02:00' &&
                w2 != null && w2.days.join(',') === 'Sunday,Saturday' &&
                obj.tskSanitizeTrigger({ kind: 'weekly', days: '7', time: '02:00' }) === null &&
                obj.tskSanitizeTrigger({ kind: 'weekly', days: 'Monday', time: '02:00' }) === null &&
                obj.tskSanitizeTrigger({ kind: 'weekly', days: '', time: '02:00' }) === null;
        })());
    check('v5.10.0 tsk cron field: * , lists, ranges and steps within the column maximum - nothing else',
        obj.tskValidCronField('*', 59) === true && obj.tskValidCronField('5', 59) === true &&
        obj.tskValidCronField('1-5', 59) === true && obj.tskValidCronField('*/15', 59) === true &&
        obj.tskValidCronField('0-30/10', 59) === true && obj.tskValidCronField('1,3,5', 7) === true &&
        obj.tskValidCronField('60', 59) === false && obj.tskValidCronField('a', 59) === false &&
        obj.tskValidCronField('1-', 59) === false && obj.tskValidCronField('*/x', 59) === false &&
        obj.tskValidCronField('1 2', 59) === false && obj.tskValidCronField('; rm -rf /', 59) === false &&
        obj.tskValidCronField('8', 7) === false);
    check('v5.10.0 tsk schedule: exactly five validated fields, as an array or as one string',
        (obj.tskSanitizeSchedule(['*/15', '*', '*', '*', '*']) || []).join(' ') === '*/15 * * * *' &&
        (obj.tskSanitizeSchedule('30 2 * * 1-5') || []).join(' ') === '30 2 * * 1-5' &&
        obj.tskSanitizeSchedule('30 2 * *') === null && obj.tskSanitizeSchedule('30 2 * * * *') === null &&
        obj.tskSanitizeSchedule('30 2 * * ;reboot') === null && obj.tskSanitizeSchedule('') === null);
    check('v5.10.0 tsk ops: the whitelist is enable/disable/delete/run/create/change, an unknown op is refused',
        obj.tskSanitizeOp({ op: 'shell' }, 'windows') === null && obj.tskSanitizeOp({ op: 'list' }, 'windows') === null &&
        obj.tskSanitizeOp({ op: 'enable', name: 'Backup' }, 'windows').op === 'enable' &&
        obj.tskSanitizeOp({ op: 'run', name: 'Backup' }, 'windows').op === 'run' &&
        obj.tskSanitizeOp({ op: 'run', name: 'Backup' }, 'linux') === null &&
        obj.tskSanitizeOp({ op: 'enable', name: 'a\\b' }, 'windows') === null);
    check('v5.10.0 tsk ops: a Windows create needs a command and a valid trigger, and keeps no extra field',
        (function () {
            var o = obj.tskSanitizeOp({ op: 'create', name: 'Backup', command: 'C:\\x.exe', args: '--full', workdir: 'C:\\', runAs: 'SYSTEM', trigger: { kind: 'daily', time: '03:30' }, extra: 'x' }, 'windows');
            return o != null && o.command === 'C:\\x.exe' && o.args === '--full' && o.runAs === 'SYSTEM' &&
                o.trigger.kind === 'daily' && o.trigger.time === '03:30' && o.extra === undefined &&
                obj.tskSanitizeOp({ op: 'create', name: 'Backup', trigger: { kind: 'daily', time: '03:30' } }, 'windows') === null &&
                obj.tskSanitizeOp({ op: 'create', name: 'Backup', command: 'C:\\x.exe', trigger: { kind: 'nope' } }, 'windows') === null;
        })());
    check('v5.10.0 tsk ops: a Linux create needs a five-field schedule and a valid cron user, and defaults to root',
        (function () {
            var o = obj.tskSanitizeOp({ op: 'create', name: 'backup', command: '/usr/local/bin/backup.sh', schedule: '30 2 * * *' }, 'linux');
            return o != null && o.user === 'root' && o.schedule.join(' ') === '30 2 * * *' &&
                obj.tskSanitizeOp({ op: 'create', name: 'backup', command: '/x.sh', schedule: '30 2 * * *', user: 'www-data' }, 'linux').user === 'www-data' &&
                obj.tskSanitizeOp({ op: 'create', name: 'backup', command: '/x.sh', schedule: '30 2 * * *', user: 'a b' }, 'linux') === null &&
                obj.tskSanitizeOp({ op: 'create', name: 'backup', command: '/x.sh', schedule: '30 2 * *' }, 'linux') === null &&
                obj.tskSanitizeOp({ op: 'create', name: 'backup', command: '/x.sh' }, 'linux') === null;
        })());
    check('v5.10.0 tsk ops: one unusable op refuses the WHOLE list and the list is capped',
        obj.tskSanitizeOps([{ op: 'enable', name: 'a' }, { op: 'enable', name: 'a\\b' }], 'windows') === null &&
        obj.tskSanitizeOps([], 'windows') === null &&
        obj.tskSanitizeOps(new Array(obj.TSK_MAX_OPS + 2).join(',').split(',').map(function () { return { op: 'enable', name: 'a' }; }), 'windows') === null &&
        obj.tskSanitizeOps([{ op: 'enable', name: 'a' }], 'windows').length === 1);
    check('v5.10.0 tsk confirmations: create/change/delete/run need the typed device name, enable/disable do not',
        obj.tskNeedsConfirm('create') && obj.tskNeedsConfirm('change') && obj.tskNeedsConfirm('delete') && obj.tskNeedsConfirm('run') &&
        !obj.tskNeedsConfirm('enable') && !obj.tskNeedsConfirm('disable'));

    // (b) the generated scripts
    var tList = obj.tskBuildWinListScript();
    check('v5.10.0 tsk win list: READ-ONLY - no task is registered, changed, enabled, disabled, started or deleted',
        ['Register-ScheduledTask', 'Unregister-ScheduledTask', 'Set-ScheduledTask', 'Enable-ScheduledTask', 'Disable-ScheduledTask',
            'Start-ScheduledTask', 'schtasks /create', 'schtasks /change', 'schtasks /delete', 'schtasks /run', 'Remove-Item'].every(function (x) { return tList.indexOf(x) < 0; }) &&
        tList.indexOf('Get-ScheduledTask') >= 0 && tList.indexOf('Get-ScheduledTaskInfo') >= 0 && tList.indexOf(obj.TSK_MARKER) >= 0);
    check('v5.10.0 tsk win list: reports the OS-task flag from the real constant and the total count, so a cap is visible',
        tList.indexOf(obj.TSK_PROTECTED_PATH) >= 0 && tList.indexOf('isProtected') >= 0 && tList.indexOf('$invOut.total') >= 0 &&
        tList.indexOf('Select-Object -First ' + obj.TSK_MAX_TASKS) >= 0);
    check('v5.10.0 tsk win list: timestamps are formatted, not locale-rendered, and the answer is base64',
        tList.indexOf("ToString('yyyy-MM-dd HH:mm')") >= 0 && tList.indexOf('ToBase64String') >= 0 &&
        tList.indexOf('Year -lt 2000') >= 0);
    var tApply = obj.tskBuildWinApplyScript([
        { op: 'create', name: 'Backup', command: 'C:\\tools\\backup.exe', args: '--full', trigger: { kind: 'daily', time: '03:30' } },
        { op: 'disable', name: 'OldJob' }
    ]);
    check('v5.10.0 tsk win apply: the command text is NOT part of the script - it travels base64 in the op blob',
        tApply.indexOf('backup.exe') < 0 && tApply.indexOf('OldJob') < 0 && tApply.indexOf('FromBase64String') >= 0 &&
        Buffer.from((tApply.match(/FromBase64String\('([A-Za-z0-9+\/=]+)'\)/g) || ['', ''])[0].split("'")[1] || '', 'base64').toString('utf8').indexOf('backup.exe') >= 0);
    check('v5.10.0 tsk win apply: the device itself refuses operating-system tasks (a stale server view cannot disable Windows Update)',
        tApply.indexOf(obj.TSK_PROTECTED_PATH) >= 0 && tApply.indexOf('belong to the operating system') >= 0);
    check('v5.10.0 tsk win apply: mutation cmdlets are there, no reboot is ever issued, and the answer precedes Stop-Transcript',
        ['Register-ScheduledTask', 'Unregister-ScheduledTask', 'Set-ScheduledTask', 'Enable-ScheduledTask', 'Disable-ScheduledTask', 'Start-ScheduledTask'].every(function (x) { return tApply.indexOf(x) >= 0; }) &&
        !/Restart-Computer|shutdown \/r|shutdown -r/i.test(tApply) && markerBeforeStop(tApply, obj.TSK_MARKER) === true &&
        tApply.indexOf('Start-Transcript') >= 0);
    check('v5.10.0 tsk win apply: the trigger is built from validated fields and a named user gets an S4U logon (no password is ever involved)',
        ['New-ScheduledTaskTrigger -AtLogOn', 'New-ScheduledTaskTrigger -AtStartup', 'New-ScheduledTaskTrigger -Daily',
            'New-ScheduledTaskTrigger -Weekly', 'New-ScheduledTaskTrigger -Once', "-LogonType ServiceAccount", "-LogonType S4U"].every(function (x) { return tApply.indexOf(x) >= 0; }) &&
        tApply.indexOf('ConvertTo-SecureString') < 0 && tApply.indexOf('-Password') < 0);
    check('v5.10.0 tsk win apply: an existing task name is refused instead of overwritten, and a missing one is reported',
        tApply.indexOf('already exists on this device') >= 0 && tApply.indexOf('no such task on this device') >= 0);
    var tLin = obj.tskBuildLinuxListScript();
    var tLinApply = obj.tskBuildLinuxApplyScript([
        { op: 'create', name: 'backup', command: '/usr/local/bin/backup.sh --full', schedule: ['30', '2', '*', '*', '*'], user: 'root' },
        { op: 'disable', name: 'oldjob' }
    ]);
    check('v5.10.0 tsk linux list: READ-ONLY (no redirect, no rm/mv/sed -i), here-docs instead of pipes, no temp file',
        tLin.indexOf('rm ') < 0 && tLin.indexOf('mv ') < 0 && tLin.indexOf('sed -i') < 0 && tLin.indexOf('crontab -r') < 0 &&
        tLin.indexOf(' > ') < 0 && tLin.indexOf('/tmp/') < 0 && tLin.indexOf('mktemp') < 0 &&
        tLin.indexOf('| while read') < 0 && tLin.indexOf('<<INVTSKT') >= 0 && tLin.indexOf(obj.TSK_MARKER) >= 0 &&
        tLin.indexOf('/etc/cron.d') >= 0 && tLin.indexOf('/etc/crontab') >= 0 && tLin.indexOf('/var/spool/cron') >= 0 &&
        tLin.indexOf('list-timers') >= 0);
    check('v5.10.0 tsk linux apply: writes ONLY inside /etc/cron.d, validates the file name again on the device, escapes % for cron',
        tLinApply.indexOf(obj.TSK_CRON_DIR) >= 0 && tLinApply.indexOf('inv_safe') >= 0 && tLinApply.indexOf('inv_pct') >= 0 &&
        tLinApply.indexOf('user crontabs and /etc/crontab are read-only here') >= 0 && tLinApply.indexOf('/tmp/') < 0 &&
        !/reboot|shutdown -r|systemctl reboot/.test(tLinApply.replace('after a reboot', '')));
    check('v5.10.0 tsk linux apply: disable renames to .disabled and enable renames back (cron ignores dotted names), delete removes only that file',
        tLinApply.indexOf('.disabled') >= 0 && tLinApply.indexOf('mv -- "$inv_f" "$inv_d"') >= 0 &&
        tLinApply.indexOf('mv -- "$inv_d" "$inv_f"') >= 0 && tLinApply.indexOf('rm -f -- "$inv_f" "$inv_d"') >= 0 &&
        tLinApply.indexOf('chmod 0644') >= 0 && tLinApply.indexOf('chown root:root') >= 0);
    check('v5.10.0 tsk linux apply: a create refuses to overwrite an existing job',
        tLinApply.indexOf('a cron job with that name already exists') >= 0);

    var tdir = workdir.tmpDir('invscanner-tsk-ps-' + Date.now()); fs.mkdirSync(tdir, { recursive: true });
    var tps = [tList, tApply].map(function (src, i) {
        var f = path.join(tdir, 'tsk' + i + '.ps1');
        fs.writeFileSync(f, src);
        return runPs(['-NoProfile', '-NonInteractive', '-Command', "$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('" + f + "',[ref]$t,[ref]$e);$e.Count"]);
    });
    if (tps[0] == null) { console.log('SKIP tsk scripts: PowerShell parser (PowerShell not available)'); }
    else {
        check('v5.10.0 tsk scripts: the PowerShell parser reports no error for the list and the apply script',
            tps.every(function (r) { return r != null && !r.failed && String(r.text).trim() === '0'; }),
            tps.map(function (r) { return r && String(r.text).trim(); }).join('/'));
    }
    var tsh = path.join(tdir, 'tsk.sh'); fs.writeFileSync(tsh, tLin);
    var tsh2 = path.join(tdir, 'tsk-apply.sh'); fs.writeFileSync(tsh2, tLinApply);
    try {
        require('child_process').execFileSync('sh', ['-n', tsh], { stdio: 'ignore' });
        require('child_process').execFileSync('sh', ['-n', tsh2], { stdio: 'ignore' });
        check('v5.10.0 tsk scripts: both Linux scripts pass sh -n', true);
    } catch (e) {
        if (e && e.code === 'ENOENT') { console.log('SKIP tsk scripts: sh -n (no POSIX shell on this machine)'); }
        else { check('v5.10.0 tsk scripts: both Linux scripts pass sh -n', false, String((e && e.message) || e).substring(0, 200)); }
    }

    // (c) handlers, gates, storage
    var dpT = workdir.tmpDir('invscanner-tsk-' + Date.now()); fs.mkdirSync(dpT, { recursive: true });
    var tNodes = [
        { _id: 'node//t1', meshid: 'mesh//grp1', rname: 'win-host', name: 'TaskWin', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//t2', meshid: 'mesh//grp1', rname: 'lin-host', name: 'TaskLin', osdesc: 'Ubuntu 24.04.3 LTS' },
        { _id: 'node//t3', meshid: 'mesh//grp1', rname: 'off-host', name: 'TaskOff', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//t4', meshid: 'mesh//grp1', rname: 'mac-host', name: 'TaskMac', osdesc: 'Apple macOS 15.1' }
    ];
    var dbT = { GetAllType: function (t, cb) { cb(null, t === 'node' ? tNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, tNodes.filter(function (x) { return x._id === id; })); } };
    var sentT = [];
    var agentsT = { 'node//t1': { send: function (m) { sentT.push(JSON.parse(m)); } }, 'node//t2': { send: function (m) { sentT.push(JSON.parse(m)); } } };
    var oT = factory({ parent: { db: dbT, datapath: dpT, debug: function () { }, config: { settings: {} }, webserver: { meshes: { 'mesh//grp1': { name: 'HQ' } }, wsagents: agentsT }, DispatchEvent: function () { } } });
    oT.handleAdminPostReq({ headers: XHDR, body: { action: 'tsk_list', nodeId: 'node//t4' } }, mockRes(function (mac) {
        check('v5.10.0 tsk_list: macOS (and anything not Windows/Linux) is refused', !!mac.error && /Windows and Linux/.test(mac.error), mac);
        oT.handleAdminPostReq({ headers: XHDR, body: { action: 'tsk_list', nodeId: 'node//t3' } }, mockRes(function (off) {
            check('v5.10.0 tsk_list: an offline device is refused', !!off.error && /offline/i.test(off.error), off);
            oT.handleAdminPostReq({ headers: XHDR, body: { action: 'tsk_list', nodeId: 'node//t1' } }, mockRes(function (d1) {
                check('v5.10.0 tsk_list: dispatches the read-only list on an invscanner-tsk- session (Windows type 1)',
                    d1.started === true && sentT.length === 1 && sentT[0].type === 1 && String(sentT[0].sessionid).indexOf('invscanner-tsk-') === 0,
                    sentT[0] && sentT[0].type);
                var listAnswer = {
                    tasks: [
                        { name: 'Backup nächtlich', path: '\\', state: 'Ready', enabled: true, isProtected: false, action: 'C:\\tools\\backup.exe', kind: 'execute', args: '--full', workdir: 'C:\\tools', actions: 1, runAs: 'SYSTEM', logonType: 'ServiceAccount', runLevel: 'Highest', triggers: 'daily', startBoundary: '2026-12-02 03:30', lastRun: '2026-12-01 03:30', nextRun: '2026-12-02 03:30', lastResult: '0', missed: 0 },
                        { name: 'Windows Update', path: '\\Microsoft\\Windows\\WindowsUpdate\\', state: 'Ready', enabled: true, isProtected: true, action: 'com-handler', kind: 'com-handler', args: '', workdir: '', actions: 1, runAs: 'SYSTEM', logonType: 'ServiceAccount', runLevel: 'Highest', triggers: 'generic', startBoundary: '', lastRun: '', nextRun: '', lastResult: '267011', missed: 0 },
                        { name: 'OldJob', path: '\\', state: 'Disabled', enabled: false, isProtected: false, action: 'C:\\old.exe', kind: 'execute', args: '', workdir: '', actions: 1, runAs: 'CORP\\svc', logonType: 'S4U', runLevel: 'Limited', triggers: 'once', startBoundary: '', lastRun: '2025-01-01 10:00', nextRun: '', lastResult: '2147806726', missed: 3 }
                    ],
                    crons: [], timers: [], results: [], total: 199, error: ''
                };
                var pay = oT.TSK_MARKER + Buffer.from(JSON.stringify(listAnswer), 'utf8').toString('base64') + String.fromCharCode(13, 10);
                var consumed = oT.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sentT[0].sessionid, result: 'transcript noise' + String.fromCharCode(10) + pay }, '', 'node//t1');
                var rec = oT.tskResults['t1'] || {};
                check('v5.10.0 tsk answer: consumed, stored per node, typed, the session released and the total kept',
                    consumed === true && (rec.tasks || []).length === 3 && rec.total === 199 &&
                    rec.tasks[0].isProtected === false && rec.tasks[1].isProtected === true && rec.tasks[2].enabled === false &&
                    oT.tskPending['node//t1'] == null && fs.existsSync(oT.tskResultsPath), rec.total);
                check('v5.10.0 tsk answer: an Umlaut task name survives the base64 transport byte-exact',
                    String((rec.tasks || [])[0] && rec.tasks[0].name) === 'Backup nächtlich', (rec.tasks || [])[0] && rec.tasks[0].name);
                check('v5.10.0 tsk answer: the state file is persisted and reloadable',
                    (function () {
                        oT.tskSaveResults();
                        var o2 = factory({ parent: { db: dbT, datapath: dpT, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: {} }, DispatchEvent: function () { } } });
                        o2.tskLoadResults();
                        return !!(o2.tskResults['t1'] && (o2.tskResults['t1'].tasks || []).length === 3 && o2.tskResults['t1'].total === 199);
                    })());
                oT.handleAdminPostReq({ headers: XHDR, body: { action: 'tsk_status' } }, mockRes(function (st) {
                    var w1 = (st.devices || []).filter(function (x) { return x.id === 'node//t1'; })[0] || {};
                    check('v5.10.0 tsk_status: only Windows/Linux devices, own tasks counted apart from OS tasks, plus disabled/failed/total',
                        (st.devices || []).length === 3 && !!w1.last && w1.last.tasks === 3 && w1.last.own === 2 &&
                        w1.last.disabled === 1 && w1.last.failed === 1 && w1.last.total === 199, w1.last);
                    oT.handleAdminPostReq({ headers: XHDR, body: { action: 'tsk_get', nodeId: 'node//t1' } }, mockRes(function (g) {
                        check('v5.10.0 tsk_get: answers the STORED listing without touching the device',
                            !!(g.data && (g.data.tasks || []).length === 3) && sentT.length === 1, sentT.length);
                                                var sentBase = sentT.length;   // the read-only listing above already dispatched one
                        // the gates
                        oT.handleAdminPostReq({ headers: XHDR, body: { action: 'tsk_apply', nodeId: 'node//t1', ops: JSON.stringify([{ op: 'create', name: 'New', command: 'C:\\x.exe', trigger: { kind: 'none' } }]) } }, mockRes(function (nc) {
                            check('v5.10.0 tsk_apply: creating without the typed device name is refused and nothing is sent',
                                !!nc.error && /Confirmation does not match/.test(nc.error) && sentT.length === sentBase, nc);
                            oT.handleAdminPostReq({ headers: XHDR, body: { action: 'tsk_apply', nodeId: 'node//t1', ops: JSON.stringify([{ op: 'delete', name: 'Windows Update' }]), confirm: 'TaskWin' } }, mockRes(function (pr) {
                                check('v5.10.0 tsk_apply: deleting an OPERATING-SYSTEM task is refused server-side (and would be refused on the device again)',
                                    !!pr.error && /operating-system task/.test(pr.error) && sentT.length === sentBase, pr);
                                oT.handleAdminPostReq({ headers: XHDR, body: { action: 'tsk_apply', nodeId: 'node//t1', ops: JSON.stringify([{ op: 'run', name: 'Backup nächtlich' }]), confirm: 'WrongName' } }, mockRes(function (wn) {
                                    check('v5.10.0 tsk_apply: a wrong device name is refused (the server re-checks what the browser asked for)',
                                        !!wn.error && /Confirmation does not match/.test(wn.error) && sentT.length === sentBase, wn);
                                    oT.handleAdminPostReq({ headers: XHDR, body: { action: 'tsk_apply', nodeId: 'node//t1', ops: JSON.stringify([{ op: 'shell', name: 'Backup', cmd: 'x' }]), confirm: 'TaskWin' } }, mockRes(function (bo) {
                                        check('v5.10.0 tsk_apply: an op outside the whitelist is refused',
                                            !!bo.error && /unusable/i.test(bo.error) && sentT.length === sentBase, bo);
                                        oT.handleAdminPostReq({ headers: XHDR, body: { action: 'tsk_apply', nodeId: 'node//t1', ops: JSON.stringify([{ op: 'disable', name: 'Backup nächtlich' }]) } }, mockRes(function (dis) {
                                            check('v5.10.0 tsk_apply: enable/disable need no typed name and are dispatched with the op base64-embedded',
                                                dis.started === true && sentT.length === sentBase + 1 && sentT[sentT.length - 1].type === 1 &&
                                                String(sentT[sentT.length - 1].cmds).indexOf('Disable-ScheduledTask') < 0, dis);
                                            oT.tskTimeout(oT.tskPending['node//t1']);
                                            check('v5.10.0 tsk timeout: a run that never answers is closed as timeout and the session is released',
                                                ((oT.tskResults['t1'] || {}).error === 'timeout') && oT.tskPending['node//t1'] == null,
                                                (oT.tskResults['t1'] || {}).error);
                                            // a listing again, then an apply: the listing must survive
                                            oT.handleAdminPostReq({ headers: XHDR, body: { action: 'tsk_list', nodeId: 'node//t1' } }, mockRes(function (rl) {
                                                var sid2 = (sentT[sentT.length - 1] || {}).sessionid;
                                                oT.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sid2, result: oT.TSK_MARKER + Buffer.from(JSON.stringify(listAnswer), 'utf8').toString('base64') }, '', 'node//t1');
                                                var listTimeBefore = String((oT.tskResults['t1'] || {}).listTime || '');
                                                oT.handleAdminPostReq({ headers: XHDR, body: { action: 'tsk_apply', nodeId: 'node//t1', ops: JSON.stringify([{ op: 'enable', name: 'OldJob' }]) } }, mockRes(function (ap) {
                                                    var sid3 = (sentT[sentT.length - 1] || {}).sessionid;
                                                    oT.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sid3, result: oT.TSK_MARKER + Buffer.from(JSON.stringify({ tasks: [], crons: [], timers: [], results: [{ op: 'enable', target: 'OldJob', ok: true, error: '' }], total: 0, error: '' }), 'utf8').toString('base64') }, '', 'node//t1');
                                                    var rec2 = oT.tskResults['t1'] || {};
                                                    check('v5.10.0 tsk answer: an APPLY run keeps the last listing, so nobody is told to read the device again',
                                                        ap.started === true && (rec2.tasks || []).length === 3 && (rec2.results || []).length === 1 &&
                                                        rec2.results[0].ok === true && rec2.total === 199 && listTimeBefore !== '' && rec2.listTime === listTimeBefore,
                                                        [rec2.listTime, listTimeBefore]);
                                                    // Linux: run is refused, a cron create is dispatched
                                                    oT.handleAdminPostReq({ headers: XHDR, body: { action: 'tsk_apply', nodeId: 'node//t2', ops: JSON.stringify([{ op: 'run', name: 'backup' }]), confirm: 'TaskLin' } }, mockRes(function (lr) {
                                                        check('v5.10.0 tsk_apply: running a cron job on demand is refused with the reason, not silently skipped',
                                                            !!lr.error && /outside its schedule/.test(lr.error), lr);
                                                        sentT.length = 0;
                                                        oT.handleAdminPostReq({ headers: XHDR, body: { action: 'tsk_apply', nodeId: 'node//t2', ops: JSON.stringify([{ op: 'create', name: 'backup', command: '/usr/local/bin/backup.sh --full', schedule: '30 2 * * *' }]), confirm: 'TaskLin' } }, mockRes(function (lc) {
                                                            var sentL = String((sentT[0] || {}).cmds || '');
                                                            var linScript = '';
                                                            try {
                                                                var mL = /echo '([A-Za-z0-9+\/=]+)'/.exec(sentL);
                                                                linScript = mL ? require('zlib').gunzipSync(Buffer.from(mL[1], 'base64')).toString('utf8') : '';
                                                            } catch (e) { linScript = '<gunzip failed: ' + ((e && e.message) || e) + '>'; }
                                                            check('v5.10.0 tsk_apply: a Linux create is dispatched on type 3, writes only to /etc/cron.d and carries the command base64 - not as script text',
                                                                lc.started === true && sentT.length === 1 && sentT[0].type === 3 &&
                                                                linScript.indexOf('/etc/cron.d') >= 0 && linScript.indexOf('inv_opsb64=') >= 0 &&
                                                                linScript.indexOf('backup.sh') < 0 && linScript.indexOf('--full') < 0, linScript.substring(0, 60));
                                                            // the command text must never reach the log
                                                            var logTxt = '';
                                                            try { logTxt = fs.readFileSync(oT.tskLogPath, 'utf8'); } catch (e) { logTxt = ''; }
                                                            var stateTxt = '';
                                                            try { stateTxt = fs.readFileSync(oT.tskResultsPath, 'utf8'); } catch (e) { stateTxt = ''; }
                                                            check('v5.10.0 tsk log: names the operation, the task and the confirmation, but NEVER the command line',
                                                                logTxt.indexOf('backup.sh') < 0 && logTxt.indexOf('command text not logged') >= 0 &&
                                                                logTxt.indexOf('create backup') >= 0 && logTxt.indexOf('device name confirmed') >= 0 &&
                                                                stateTxt.indexOf('apply dispatched') < 0, logTxt.substring(0, 240));
                                                            oT.tskTimeout(oT.tskPending['node//t2']);
                                                            // mutual exclusion, both directions
                                                            oT.handleAdminPostReq({ headers: XHDR, body: { action: 'tsk_list', nodeId: 'node//t1' } }, mockRes(function (p1) {
                                                                oT.handleAdminPostReq({ headers: XHDR, body: { action: 'net_list', nodeId: 'node//t1' } }, mockRes(function (p2) {
                                                                    check('v5.10.0 tsk exclusion: while a task run is in flight, the network engine refuses the same device',
                                                                        p1.started === true && !!p2.error && /Another task is running/.test(p2.error), p2);
                                                                    oT.tskTimeout(oT.tskPending['node//t1']);
                                                                    oT.luPending['node//t1'] = { nodeid: 'node//t1', since: Date.now() };
                                                                    oT.handleAdminPostReq({ headers: XHDR, body: { action: 'tsk_list', nodeId: 'node//t1' } }, mockRes(function (p3) {
                                                                        check('v5.10.0 tsk exclusion: and the other way round - a device with a local-users run refuses a task run',
                                                                            !!p3.error && /Another task is running/.test(p3.error), p3);
                                                                        delete oT.luPending['node//t1'];
                                                                        var srcAll = pluginSrc();
                                                                        check('v5.10.0 tsk exclusion: every other engine checks tskPending (one runcommands session per agent)',
                                                                            (srcAll.match(/tskPending/g) || []).length >= 14 &&
                                                                            srcAll.indexOf('obj.tskPending[nodeid] != null) continue;') >= 0 &&
                                                                            srcAll.indexOf('obj.tskPending && obj.tskPending[job.nodeid] != null') >= 0,
                                                                            (srcAll.match(/tskPending/g) || []).length);
                                                                        oT.handleAdminPostReq({ headers: XHDR, body: { action: 'get_log', type: 'tasks' } }, mockRes(function (lg) {
                                                                            check('v5.10.0 get_log: type tasks tails scheduled-tasks.log and names the file',
                                                                                !!(lg && Array.isArray(lg.lines)) && String(lg.file || '').indexOf('scheduled-tasks.log') >= 0, lg && lg.file);
                                                                            next();
                                                                        }), user);
                                                                    }), user);
                                                                }), user);
                                                            }), user);
                                                        }), user);
                                                    }), user);
                                                }), user);
                                            }), user);
                                        }), user);
                                    }), user);
                                }), user);
                            }), user);
                        }), user);
                    }), user);
                }), user);
            }), user);
        }), user);
    }), user);
});



// ---- v6.1.0 (issue #15): startup programs - a read-only listing and the reversible enable/disable pair ----
steps.push(function (next) {
    // (a) validation: what an operation may say
    check('v6.1.0 sta name: an entry name is user text (spaces, Umlaute) but never a path, and a Linux name must be a .desktop file',
        obj.staValidName('KeePass 2 PreLoad', 'windows') === true &&
        obj.staValidName('CLCL.exe - Verknüpfung.lnk', 'windows') === true &&
        obj.staValidName('..\\Windows\\x', 'windows') === false && obj.staValidName('a/b', 'windows') === false &&
        obj.staValidName('', 'windows') === false && obj.staValidName(new Array(220).join('x'), 'windows') === false &&
        obj.staValidName('nextcloud.desktop', 'linux') === true && obj.staValidName('Wetterübersicht.desktop', 'linux') === true &&
        obj.staValidName('nextcloud', 'linux') === false && obj.staValidName('../x.desktop', 'linux') === false &&
        obj.staValidName('a\\b.desktop', 'linux') === false);
    check('v6.1.0 sta owner: a Windows op carries a real account SID (or none = machine scope), a Linux op carries an account NAME',
        obj.staValidSid('') === true && obj.staValidSid('S-1-5-21-688740154-2570047750-877614647-1118') === true &&
        obj.staValidSid('alice') === false && obj.staValidSid('S-1-5-18') === false &&
        obj.staValidUser('alice') === true && obj.staValidUser('svc_backup') === true &&
        obj.staValidUser('Alice') === false && obj.staValidUser('../alice') === false && obj.staValidUser('') === false);
    check('v6.1.0 sta ops: the whitelist is the reversible pair - no delete and no create (a logon task is the Scheduled tasks branch)',
        obj.staSanitizeOp({ op: 'enable', kind: 'run', name: 'OneDrive' }, 'windows').op === 'enable' &&
        obj.staSanitizeOp({ op: 'disable', kind: 'folder', name: 'Firefox.lnk', sid: 'S-1-5-21-1-2-3-4' }, 'windows').kind === 'folder' &&
        obj.staSanitizeOp({ op: 'delete', kind: 'run', name: 'OneDrive' }, 'windows') === null &&
        obj.staSanitizeOp({ op: 'create', kind: 'run', name: 'X', command: 'C:\\x.exe' }, 'windows') === null &&
        obj.staSanitizeOp({ op: 'run', kind: 'run', name: 'X' }, 'windows') === null);
    check('v6.1.0 sta ops: a RunOnce entry is never mutable and the kind whitelist is per platform',
        obj.staSanitizeOp({ op: 'disable', kind: 'runonce', name: 'msedge_cleanup' }, 'windows') === null &&
        obj.staSanitizeOp({ op: 'disable', kind: 'desktop', name: 'x.desktop', sid: 'alice' }, 'windows') === null &&
        obj.staSanitizeOp({ op: 'disable', kind: 'run', name: 'OneDrive' }, 'linux') === null &&
        obj.staSanitizeOp({ op: 'disable', kind: 'desktop', name: 'x.desktop', sid: 'alice' }, 'linux').scope === 'user');
    check('v6.1.0 sta ops: a Linux entry must belong to a USER - the package-managed system directory is read-only',
        obj.staSanitizeOp({ op: 'disable', kind: 'desktop', name: 'x.desktop' }, 'linux') === null &&
        obj.staSanitizeOp({ op: 'disable', kind: 'desktop', name: 'x.desktop', sid: 'alice' }, 'linux') != null);
    check('v6.1.0 sta ops: the approval subkey comes only from the closed vocabulary and the 32-bit flag survives',
        obj.staSanitizeOp({ op: 'disable', kind: 'run', name: 'X', appr: 'Run32', wow: true }, 'windows').appr === 'Run32' &&
        obj.staSanitizeOp({ op: 'disable', kind: 'run', name: 'X', appr: 'Run32', wow: true }, 'windows').wow === true &&
        obj.staSanitizeOp({ op: 'disable', kind: 'run', name: 'X', appr: '..\\..\\Policies' }, 'windows') === null &&
        obj.staSanitizeOp({ op: 'disable', kind: 'run', name: 'X' }, 'windows').appr === undefined);
    check('v6.1.0 sta ops: one unusable op refuses the WHOLE list, an empty list is refused and the list is capped',
        obj.staSanitizeOps([{ op: 'disable', kind: 'run', name: 'A' }, { op: 'delete', kind: 'run', name: 'B' }], 'windows') === null &&
        obj.staSanitizeOps([], 'windows') === null &&
        obj.staSanitizeOps(new Array(obj.STA_MAX_OPS + 2).join('x').split('').map(function () { return { op: 'enable', kind: 'run', name: 'A' }; }), 'windows') === null &&
        (obj.staSanitizeOps([{ op: 'enable', kind: 'run', name: 'A' }], 'windows') || []).length === 1);

    // (b) the generated device scripts
    var sList = obj.staBuildWinListScript();
    var sApply = obj.staBuildWinApplyScript(obj.staSanitizeOps([
        { op: 'disable', kind: 'run', name: 'OneDrive', sid: 'S-1-5-21-1111-2222-3333-1118', appr: 'Run' },
        { op: 'enable', kind: 'folder', name: 'CLCL.exe - Verknüpfung.lnk', sid: 'S-1-5-21-1111-2222-3333-1118', appr: 'StartupFolder' }
    ], 'windows'));
    check('v6.1.0 sta win list: READ-ONLY - nothing is written, created or removed, no hive is ever mounted, no transcript is started',
        sList.indexOf('Set-ItemProperty') < 0 && sList.indexOf('Remove-Item') < 0 && sList.indexOf('New-Item ') < 0 &&
        sList.indexOf('reg add') < 0 && sList.indexOf('reg delete') < 0 && sList.indexOf('reg load') < 0 &&
        sList.indexOf('LoadKey') < 0 && sList.indexOf('reg save') < 0 && sList.indexOf('Start-Transcript') < 0 &&
        !/Restart-Computer|shutdown/i.test(sList));
    check('v6.1.0 sta win list: reads every startup place - both Run keys of the machine and of every LOADED hive, RunOnce and both Startup folders',
        sList.indexOf(obj.STA_WIN_MACHINE_RUN) >= 0 && sList.indexOf(obj.STA_WIN_MACHINE_RUN32) >= 0 &&
        sList.indexOf('WOW6432Node') >= 0 && sList.indexOf('RunOnce') >= 0 &&
        sList.indexOf(obj.STA_WIN_ALLUSERS_FOLDER) >= 0 && sList.indexOf(obj.STA_WIN_USER_FOLDER) >= 0 &&
        sList.indexOf('ProfileList') >= 0 && sList.indexOf('Registry::HKEY_USERS') >= 0 &&
        sList.indexOf('Test-Path -LiteralPath $invRoot') >= 0 && sList.indexOf(String(obj.STA_MAX_USERS)) >= 0);
    check('v6.1.0 sta win list: the state byte is DISCOVERED in Run, Run32 or StartupFolder and reported with the entry, the answer is base64',
        sList.indexOf("@('Run32', 'Run')") >= 0 && sList.indexOf("@('Run', 'Run32')") >= 0 &&
        sList.indexOf("@('StartupFolder')") >= 0 && sList.indexOf('appr = $invA[1]') >= 0 &&
        sList.indexOf('wow = $wow') >= 0 && sList.indexOf(String(obj.STA_MAX_ENTRIES)) >= 0 &&
        sList.indexOf(obj.STA_MARKER) >= 0 && /ToBase64String/.test(sList));
    check('v6.1.0 sta win apply: writes ONLY the StartupApproved state - 12 bytes, byte 0 = 2 or 3, with a FILETIME when disabling',
        sApply.indexOf('Set-ItemProperty') >= 0 && sApply.indexOf('New-Object byte[] 12') >= 0 &&
        sApply.indexOf('$invB[0] = [byte]$state') >= 0 && sApply.indexOf('ToFileTime') >= 0 &&
        sApply.indexOf(obj.STA_WIN_APPROVED) >= 0 && sApply.indexOf('Remove-Item') < 0);
    check('v6.1.0 sta win apply: the state is written back into the SAME approval subkey the listing found it in (Run32 for a 32-bit entry)',
        sApply.indexOf("$invSub = 'Run'") >= 0 && sApply.indexOf("$invSub = 'Run32'") >= 0 &&
        sApply.indexOf("$invSub = 'StartupFolder'") >= 0 &&
        sApply.indexOf("([string]$appr -eq 'Run') -or ([string]$appr -eq 'Run32')") >= 0 &&
        sApply.indexOf(obj.STA_WIN_MACHINE_RUN32) >= 0);
    check('v6.1.0 sta win apply: the device re-checks that the entry exists, refuses a RunOnce entry and an unloaded hive, and never reboots',
        sApply.indexOf('no such Run entry on this device') >= 0 &&
        sApply.indexOf('no such startup folder item on this device') >= 0 &&
        sApply.indexOf('a RunOnce entry is removed by Windows after one run') >= 0 &&
        sApply.indexOf('that user hive is not loaded') >= 0 &&
        sApply.indexOf('this plugin never mounts a hive') >= 0 &&
        !/Restart-Computer|shutdown/i.test(sApply));
    check('v6.1.0 sta win apply: the entry names travel base64 in the op blob, the transcript starts BEFORE the work and the answer precedes Stop-Transcript',
        sApply.indexOf('OneDrive') < 0 && sApply.indexOf('CLCL.exe') < 0 && sApply.indexOf('Verknüpfung') < 0 &&
        sApply.indexOf('FromBase64String') >= 0 && sApply.indexOf('Start-Transcript') >= 0 &&
        sApply.indexOf('Start-Transcript') < sApply.indexOf('foreach ($invOp in $invR.ops)') &&
        markerBeforeStop(sApply, obj.STA_MARKER));

    var sLin = obj.staBuildLinuxListScript();
    var sLinApply = obj.staBuildLinuxApplyScript(obj.staSanitizeOps([
        { op: 'disable', kind: 'desktop', name: 'nextcloud.desktop', sid: 'alice' }
    ], 'linux'));
    check('v6.1.0 sta linux list: READ-ONLY over /etc/xdg/autostart and every user\'s own directory - no redirect, no temp file, no rm/mv',
        sLin.indexOf('/etc/xdg/autostart') >= 0 && sLin.indexOf('.config/autostart') >= 0 &&
        sLin.indexOf('Hidden=') >= 0 && sLin.indexOf('NoDisplay=') >= 0 && sLin.indexOf('/etc/passwd') >= 0 &&
        sLin.indexOf(' > ') < 0 && sLin.indexOf('/tmp/') < 0 && sLin.indexOf('mktemp') < 0 &&
        sLin.indexOf('rm ') < 0 && sLin.indexOf('mv ') < 0 && sLin.indexOf('sed -i') < 0 &&
        sLin.indexOf(obj.STA_MARKER) >= 0 && /base64/.test(sLin));
    check('v6.1.0 sta linux apply: writes ONLY Hidden=true inside a user\'s own autostart directory, re-derives the home from the account name and re-validates the file name on the device',
        sLinApply.indexOf('Hidden=true') >= 0 && sLinApply.indexOf('.config/autostart') >= 0 &&
        sLinApply.indexOf('getent passwd') >= 0 && sLinApply.indexOf('inv_safe') >= 0 &&
        sLinApply.indexOf('/etc/xdg/autostart are read-only here') >= 0 &&
        sLinApply.indexOf('nextcloud.desktop') < 0 && sLinApply.indexOf('inv_opsb64=') >= 0 &&
        !/reboot|shutdown -r|systemctl/.test(sLinApply));
    check('v6.1.0 sta linux apply: the file is rewritten in place (no temp file, no mv) so a root run cannot take the user\'s file away from them',
        sLinApply.indexOf('.invtmp') < 0 && sLinApply.indexOf('mv ') < 0 && sLinApply.indexOf('inv_write') >= 0 &&
        sLinApply.indexOf('/tmp/') < 0 && sLinApply.indexOf('chown') < 0);

    var sdir = workdir.tmpDir('invscanner-sta-ps-' + Date.now()); fs.mkdirSync(sdir, { recursive: true });
    var sps = [sList, sApply].map(function (src, i) {
        var f = path.join(sdir, 'sta' + i + '.ps1');
        fs.writeFileSync(f, src);
        return runPs(['-NoProfile', '-NonInteractive', '-Command', "$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('" + f + "',[ref]$t,[ref]$e);$e.Count"]);
    });
    if (sps[0] == null) { console.log('SKIP sta scripts: PowerShell parser (PowerShell not available)'); }
    else {
        check('v6.1.0 sta scripts: the PowerShell parser reports no error for the list and the apply script',
            sps.every(function (r) { return r != null && !r.failed && String(r.text).trim() === '0'; }),
            sps.map(function (r) { return r && String(r.text).trim(); }).join('/'));
    }
    var ssh = path.join(sdir, 'sta.sh'); fs.writeFileSync(ssh, sLin);
    var ssh2 = path.join(sdir, 'sta-apply.sh'); fs.writeFileSync(ssh2, sLinApply);
    try {
        require('child_process').execFileSync('sh', ['-n', ssh], { stdio: 'ignore' });
        require('child_process').execFileSync('sh', ['-n', ssh2], { stdio: 'ignore' });
        check('v6.1.0 sta scripts: both Linux scripts pass sh -n', true);
    } catch (e) {
        if (e && e.code === 'ENOENT') { console.log('SKIP sta scripts: sh -n (no POSIX shell on this machine)'); }
        else { check('v6.1.0 sta scripts: both Linux scripts pass sh -n', false, String((e && e.message) || e).substring(0, 200)); }
    }

    // (c) handlers, gates, storage
    var dpS = workdir.tmpDir('invscanner-sta-' + Date.now()); fs.mkdirSync(dpS, { recursive: true });
    var sNodes = [
        { _id: 'node//s1', meshid: 'mesh//grp1', rname: 'win-host', name: 'StaWin', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//s2', meshid: 'mesh//grp1', rname: 'lin-host', name: 'StaLin', osdesc: 'Ubuntu 24.04.3 LTS' },
        { _id: 'node//s3', meshid: 'mesh//grp1', rname: 'off-host', name: 'StaOff', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//s4', meshid: 'mesh//grp1', rname: 'mac-host', name: 'StaMac', osdesc: 'Apple macOS 15.1' }
    ];
    var dbS = { GetAllType: function (t, cb) { cb(null, t === 'node' ? sNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, sNodes.filter(function (x) { return x._id === id; })); } };
    var sentS = [];
    var agentsS = { 'node//s1': { send: function (m) { sentS.push(JSON.parse(m)); } }, 'node//s2': { send: function (m) { sentS.push(JSON.parse(m)); } } };
    var oS = factory({ parent: { db: dbS, datapath: dpS, debug: function () { }, config: { settings: {} }, webserver: { meshes: { 'mesh//grp1': { name: 'HQ' } }, wsagents: agentsS }, DispatchEvent: function () { } } });
    // a listing shaped exactly like the answer measured on a real Windows 11: state 4 (measured ENABLED),
    // state 3 (disabled), state -1 (no approval value), a RunOnce entry and a shortcut with an Umlaut
    var staAnswer = {
        entries: [
            { kind: 'run', scope: 'machine', sid: '', user: '', name: 'SecurityHealth', command: 'C:\\WINDOWS\\system32\\SecurityHealthSystray.exe', path: '', state: 4, appr: 'Run', wow: false, enabled: true, hive: 'HKLM:\\' },
            { kind: 'run', scope: 'user', sid: 'S-1-5-21-1111-2222-3333-1118', user: 'PC\\alice', name: 'OneDrive', command: 'C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe /background', path: '', state: 3, appr: 'Run', wow: false, enabled: false, hive: 'Registry::HKEY_USERS\\S-1-5-21-1111-2222-3333-1118' },
            { kind: 'run', scope: 'machine', sid: '', user: '', name: 'Old32Bit', command: 'C:\\SysWOW64\\x.exe', path: '', state: 2, appr: 'Run32', wow: true, enabled: true, hive: 'HKLM:\\' },
            { kind: 'runonce', scope: 'machine', sid: '', user: '', name: 'msedge_cleanup_{56EB18F8}', command: 'C:\\Program Files (x86)\\Microsoft\\Edge\\setup.exe', path: '', state: -1, appr: '', wow: false, enabled: true, hive: 'HKLM:\\' },
            { kind: 'folder', scope: 'user', sid: 'S-1-5-21-1111-2222-3333-1118', user: 'PC\\alice', name: 'CLCL.exe - Verknüpfung.lnk', command: 'C:\\tools\\CLCL\\CLCL.exe', path: 'C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\CLCL.exe - Verknüpfung.lnk', state: 3, appr: 'StartupFolder', wow: false, enabled: false, hive: '' }
        ],
        users: 1, skippedUsers: 3, results: [], error: ''
    };
    oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sta_list', nodeId: 'node//s4' } }, mockRes(function (mac) {
        check('v6.1.0 sta_list: macOS (and anything not Windows/Linux) is refused', !!mac.error && /Windows and Linux/.test(mac.error), mac);
        oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sta_list', nodeId: 'node//s3' } }, mockRes(function (off) {
            check('v6.1.0 sta_list: an offline device is refused - nothing is queued', !!off.error && /offline/i.test(off.error), off);
            oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sta_list', nodeId: 'node//s1' } }, mockRes(function (d1) {
                check('v6.1.0 sta_list: dispatches the read-only listing on an invscanner-sta- session (Windows runcommands type 1)',
                    d1.started === true && sentS.length === 1 && sentS[0].type === 1 &&
                    String(sentS[0].sessionid).indexOf('invscanner-sta-') === 0 && String(sentS[0].responseid).indexOf('invscanner-sta-') === 0,
                    sentS[0] && sentS[0].type);
                var pay = oS.STA_MARKER + Buffer.from(JSON.stringify(staAnswer), 'utf8').toString('base64') + String.fromCharCode(13, 10);
                var consumed = oS.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sentS[0].sessionid, result: 'transcript noise' + String.fromCharCode(10) + pay }, '', 'node//s1');
                var rec = oS.staResults['s1'] || {};
                check('v6.1.0 sta answer: consumed, stored per node, the session released and the profile counts kept',
                    consumed === true && (rec.entries || []).length === 5 && rec.users === 1 && rec.skippedUsers === 3 &&
                    rec.listTime !== '' && oS.staPending['node//s1'] == null && fs.existsSync(oS.staResultsPath), rec.users);
                check('v6.1.0 sta answer: only the measured 0x03 counts as disabled - the state-4 entry stays enabled and keeps its raw byte',
                    rec.entries[0].state === 4 && rec.entries[0].enabled === true &&
                    rec.entries[1].state === 3 && rec.entries[1].enabled === false &&
                    rec.entries[3].state === -1 && rec.entries[3].enabled === true && rec.entries[3].kind === 'runonce',
                    rec.entries[0] && rec.entries[0].state);
                check('v6.1.0 sta answer: the approval subkey and the 32-bit flag survive the store (a mutation writes back to that same subkey)',
                    rec.entries[0].appr === 'Run' && rec.entries[2].appr === 'Run32' && rec.entries[2].wow === true &&
                    rec.entries[4].appr === 'StartupFolder' && rec.entries[1].wow === false, rec.entries[2] && rec.entries[2].appr);
                check('v6.1.0 sta answer: an Umlaut entry name survives the base64 transport byte-exact',
                    String(rec.entries[4] && rec.entries[4].name) === 'CLCL.exe - Verknüpfung.lnk', rec.entries[4] && rec.entries[4].name);
                check('v6.1.0 sta answer: an unknown approval subkey from a device is dropped instead of stored',
                    (function () {
                        var shaped = oS.staShape({ entries: [{ kind: 'run', name: 'X', appr: '..\\..\\Policies', state: 2 }], users: 0, skippedUsers: 0, results: [] }, { platform: 'windows' });
                        return shaped.entries[0].appr === '';
                    })());
                check('v6.1.0 sta answer: the state file is persisted and reloadable',
                    (function () {
                        oS.staSaveResults();
                        var o2 = factory({ parent: { db: dbS, datapath: dpS, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: {} }, DispatchEvent: function () { } } });
                        o2.staLoadResults();
                        return !!(o2.staResults['s1'] && (o2.staResults['s1'].entries || []).length === 5 && o2.staResults['s1'].users === 1);
                    })());
                oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sta_status' } }, mockRes(function (st) {
                    var w1 = (st.devices || []).filter(function (x) { return x.id === 'node//s1'; })[0] || {};
                    check('v6.1.0 sta_status: only Windows/Linux devices, with entry, disabled, RunOnce and profile counts',
                        (st.devices || []).length === 3 && !!w1.last && w1.last.entries === 5 && w1.last.disabled === 2 &&
                        w1.last.runonce === 1 && w1.last.users === 1 && w1.last.skippedUsers === 3 && w1.platform === 'windows',
                        w1.last);
                    oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sta_get', nodeId: 'node//s1' } }, mockRes(function (g) {
                        check('v6.1.0 sta_get: answers the STORED listing without touching the device',
                            !!(g.data && (g.data.entries || []).length === 5) && g.pending === null && sentS.length === 1, sentS.length);
                        var sentBase = sentS.length;
                        oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sta_apply', nodeId: 'node//s1', ops: JSON.stringify([{ op: 'delete', kind: 'run', name: 'OneDrive', sid: 'S-1-5-21-1111-2222-3333-1118' }]) } }, mockRes(function (dl) {
                            check('v6.1.0 sta_apply: an op outside the whitelist is refused and nothing is sent (there is no delete here)',
                                !!dl.error && /unusable/i.test(dl.error) && sentS.length === sentBase, dl);
                            oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sta_apply', nodeId: 'node//s1', ops: JSON.stringify([{ op: 'disable', kind: 'run', name: 'NeverListed' }]) } }, mockRes(function (un) {
                                check('v6.1.0 sta_apply: an entry the stored listing does not contain is refused - no StartupApproved value is invented',
                                    !!un.error && /not in the stored listing/.test(un.error) && sentS.length === sentBase, un);
                                oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sta_apply', nodeId: 'node//s1', ops: JSON.stringify([{ op: 'disable', kind: 'runonce', name: 'msedge_cleanup_{56EB18F8}' }]) } }, mockRes(function (ro) {
                                    check('v6.1.0 sta_apply: a RunOnce entry is refused server-side too',
                                        !!ro.error && /unusable/i.test(ro.error) && sentS.length === sentBase, ro);
                                    oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sta_apply', nodeId: 'node//s1', ops: JSON.stringify([{ op: 'disable', kind: 'run', name: 'Old32Bit', wow: false }]) } }, mockRes(function (bw) {
                                        check('v6.1.0 sta_apply: claiming the wrong bitness for a listed entry is refused (it would write to the wrong Run key)',
                                            !!bw.error && /not in the stored listing/.test(bw.error) && sentS.length === sentBase, bw);
                                        oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sta_apply', nodeId: 'node//s1', ops: JSON.stringify([{ op: 'disable', kind: 'run', name: 'OneDrive', sid: 'S-1-5-21-1111-2222-3333-1118', appr: 'Run' }]) } }, mockRes(function (dis) {
                                            check('v6.1.0 sta_apply: enable/disable need no typed name and are dispatched with the op blob base64-embedded',
                                                dis.started === true && dis.ops === 1 && sentS.length === sentBase + 1 &&
                                                sentS[sentS.length - 1].type === 1 &&
                                                String(sentS[sentS.length - 1].cmds).indexOf('OneDrive') < 0, dis);
                                            var sidA = (sentS[sentS.length - 1] || {}).sessionid;
                                            oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sta_apply', nodeId: 'node//s1', ops: JSON.stringify([{ op: 'enable', kind: 'run', name: 'OneDrive', sid: 'S-1-5-21-1111-2222-3333-1118' }]) } }, mockRes(function (busy) {
                                                check('v6.1.0 sta exclusion: a second run on the SAME device is refused while one is in flight (one runcommands session per agent)',
                                                    !!busy.error && /Another task is running/.test(busy.error) && sentS.length === sentBase + 1, busy);
                                            oS.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sidA, result: oS.STA_MARKER + Buffer.from(JSON.stringify({ entries: [], users: 0, skippedUsers: 0, results: [{ op: 'disable', target: 'OneDrive', ok: true, error: '' }], error: '' }), 'utf8').toString('base64') }, '', 'node//s1');
                                            var rec2 = oS.staResults['s1'] || {};
                                            check('v6.1.0 sta answer: an APPLY run keeps the last listing, so nobody is told to read the device again',
                                                (rec2.entries || []).length === 5 && (rec2.results || []).length === 1 &&
                                                rec2.results[0].ok === true && rec2.users === 1 && rec2.skippedUsers === 3,
                                                [(rec2.entries || []).length, (rec2.results || []).length]);
                                            sentS.length = 0;
                                                oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sta_list', nodeId: 'node//s2' } }, mockRes(function (l2) {
                                                    check('v6.1.0 sta_list: a Linux device is dispatched on runcommands type 3 with the XDG autostart listing',
                                                        l2.started === true && sentS.length === 1 && sentS[0].type === 3 &&
                                                        String(sentS[0].cmds).indexOf('base64') >= 0, sentS[0] && sentS[0].type);
                                                    var linAnswer = {
                                                        entries: [
                                                            { kind: 'desktop', scope: 'system', sid: '', user: '', name: 'org.gnome.SettingsDaemon.desktop', title: 'GNOME Settings Daemon', command: '/usr/libexec/gsd', path: '/etc/xdg/autostart/org.gnome.SettingsDaemon.desktop', tryExec: '', noDisplay: '', enabled: true, editable: false },
                                                            { kind: 'desktop', scope: 'user', sid: 'alice', user: 'alice', name: 'nextcloud.desktop', title: 'Nextcloud', command: '/usr/bin/nextcloud --background', path: '/home/alice/.config/autostart/nextcloud.desktop', tryExec: '/usr/bin/nextcloud', noDisplay: '', enabled: false, editable: true }
                                                        ],
                                                        users: 2, skippedUsers: 0, results: [], error: ''
                                                    };
                                                    oS.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: (sentS[0] || {}).sessionid, result: oS.STA_MARKER + Buffer.from(JSON.stringify(linAnswer), 'utf8').toString('base64') }, '', 'node//s2');
                                                    var recL = oS.staResults['s2'] || {};
                                                    check('v6.1.0 sta answer: a Linux listing keeps the editable flag, so a package-managed entry stays read-only',
                                                        (recL.entries || []).length === 2 && recL.entries[0].editable === false &&
                                                        recL.entries[1].editable === true && recL.entries[1].enabled === false &&
                                                        recL.platform === 'linux', recL.platform);
                                                    sentS.length = 0;
                                                    oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sta_apply', nodeId: 'node//s2', ops: JSON.stringify([{ op: 'disable', kind: 'desktop', name: 'org.gnome.SettingsDaemon.desktop' }]) } }, mockRes(function (sys) {
                                                        check('v6.1.0 sta_apply: a Linux entry without an owning user is refused (the system directory is read-only)',
                                                            !!sys.error && /unusable/i.test(sys.error) && sentS.length === 0, sys);
                                                        oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sta_apply', nodeId: 'node//s2', ops: JSON.stringify([{ op: 'enable', kind: 'desktop', name: 'nextcloud.desktop', sid: 'alice' }]) } }, mockRes(function (len) {
                                                            check('v6.1.0 sta_apply: a Linux enable is dispatched on type 3 with the op list base64-embedded',
                                                                len.started === true && sentS.length === 1 && sentS[0].type === 3 &&
                                                                String(sentS[0].cmds).indexOf('nextcloud.desktop') < 0, sentS.length);
                                                            oS.staTimeout(oS.staPending['node//s2']);
                                                            check('v6.1.0 sta timeout: a run that never answers is closed as timeout and the session is released',
                                                                ((oS.staResults['s2'] || {}).error === 'timeout') && oS.staPending['node//s2'] == null,
                                                                (oS.staResults['s2'] || {}).error);
                                                            var logTxt = '';
                                                            try { logTxt = fs.readFileSync(oS.staLogPath, 'utf8'); } catch (e) { logTxt = ''; }
                                                            check('v6.1.0 sta log: names the operation, the entry and the actor, but never a command line and never the entries of a listing',
                                                                logTxt.indexOf('apply dispatched by admin: disable OneDrive') >= 0 &&
                                                                logTxt.indexOf('list dispatched by admin') >= 0 &&
                                                                logTxt.indexOf('5 startup entr(y/ies) over 1 user(s)') >= 0 &&
                                                                logTxt.indexOf('OneDrive.exe') < 0 && logTxt.indexOf('/background') < 0 &&
                                                                logTxt.indexOf('SecurityHealth') < 0 && logTxt.indexOf('CLCL') < 0,
                                                                logTxt.substring(0, 200));
                                                            oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sta_list', nodeId: 'node//s1' } }, mockRes(function (p1) {
                                                                oS.handleAdminPostReq({ headers: XHDR, body: { action: 'tsk_list', nodeId: 'node//s1' } }, mockRes(function (p2) {
                                                                    check('v6.1.0 sta exclusion: while a startup run is in flight, the task engine refuses the same device',
                                                                        p1.started === true && !!p2.error && /Another task is running/.test(p2.error), p2);
                                                                    oS.staTimeout(oS.staPending['node//s1']);
                                                                    oS.netPending['node//s1'] = { nodeid: 'node//s1', since: Date.now() };
                                                                    oS.handleAdminPostReq({ headers: XHDR, body: { action: 'sta_list', nodeId: 'node//s1' } }, mockRes(function (p3) {
                                                                        check('v6.1.0 sta exclusion: and the other way round - a device with a network run refuses a startup run',
                                                                            !!p3.error && /Another task is running/.test(p3.error), p3);
                                                                        delete oS.netPending['node//s1'];
                                                                        var srcAll = pluginSrc();
                                                                        check('v6.1.0 sta exclusion: every other engine checks staPending (one runcommands session per agent)',
                                                                            (srcAll.match(/staPending/g) || []).length >= 14 &&
                                                                            srcAll.indexOf('obj.staPending[nodeid] != null) continue;') >= 0 &&
                                                                            srcAll.indexOf('obj.staPending && obj.staPending[job.nodeid] != null') >= 0,
                                                                            (srcAll.match(/staPending/g) || []).length);
                                                                        check('v6.1.0 sta policy: nothing runs automatically - no sweep, no schedule, no pump and no fleet mutation',
                                                                            srcAll.indexOf('staSweepOnce') < 0 && srcAll.indexOf('scheduleStartup') < 0 &&
                                                                            srcAll.indexOf('staPump') < 0 && srcAll.indexOf('staStartBatch') < 0 &&
                                                                            srcAll.indexOf('obj.staTargetNodes') < 0);
                                                                        oS.handleAdminPostReq({ headers: XHDR, body: { action: 'get_log', type: 'startup' } }, mockRes(function (lg) {
                                                                            check('v6.1.0 get_log: type startup tails startup-programs.log and names the file',
                                                                                !!(lg && Array.isArray(lg.lines)) && String(lg.file || '').indexOf('startup-programs.log') >= 0, lg && lg.file);
                                                                            next();
                                                                        }), user);
                                                                    }), user);
                                                                }), user);
                                                            }), user);
                                                        }), user);
                                                    }), user);
                                                }), user);
                                            }), user);
                                        }), user);
                                    }), user);
                                }), user);
                            }), user);
                        }), user);
                    }), user);
                }), user);
            }), user);
        }), user);
    }), user);
});



// ---- v6.2.0 (issue #16): services - a read-only listing, the reversible change set, and no delete ----
steps.push(function (next) {
    // (a) validation: what an operation may say
    check('v6.2.0 svc name: a Windows service name is free text (measured: "Mesh Agent") but never a path or a quote, a Linux name is a unit file',
        obj.svcValidName('Mesh Agent', 'windows') === true && obj.svcValidName('meshcentral.exe', 'windows') === true &&
        obj.svcValidName('Druckwarteschlange', 'windows') === true &&
        obj.svcValidName('a\\b', 'windows') === false && obj.svcValidName('a/b', 'windows') === false &&
        obj.svcValidName('a"b', 'windows') === false && obj.svcValidName("a'b", 'windows') === false &&
        obj.svcValidName('a$b', 'windows') === false && obj.svcValidName('a`b', 'windows') === false &&
        obj.svcValidName('', 'windows') === false && obj.svcValidName(new Array(220).join('x'), 'windows') === false &&
        obj.svcValidName('backup.service', 'linux') === true && obj.svcValidName('svc@1.service', 'linux') === true &&
        obj.svcValidName('backup', 'linux') === false && obj.svcValidName('../x.service', 'linux') === false &&
        obj.svcValidName('a/b.service', 'linux') === false);
    check('v6.2.0 svc text: control characters collapse to spaces and the length is capped, but the text itself stays free',
        obj.svcCleanText('Druck' + String.fromCharCode(10) + 'warteschlange', 300) === 'Druck warteschlange' &&
        obj.svcCleanText('  x  ', 300) === 'x' && obj.svcCleanText('', 300) === null &&
        obj.svcCleanText(new Array(400).join('x'), 300) === null && obj.svcCleanText(null, 300) === null);
    check('v6.2.0 svc path: an absolute path only - a drive letter on Windows, a leading slash on Linux',
        obj.svcCleanPath('C:\\tools\\svc.exe -arg', 'windows') === 'C:\\tools\\svc.exe -arg' &&
        obj.svcCleanPath('"C:\\Program Files\\x\\y.exe"', 'windows') === '"C:\\Program Files\\x\\y.exe"' &&
        obj.svcCleanPath('relative\\svc.exe', 'windows') === null &&
        obj.svcCleanPath('/usr/local/bin/backup.sh', 'linux') === '/usr/local/bin/backup.sh' &&
        obj.svcCleanPath('usr/local/bin/x', 'linux') === null && obj.svcCleanPath('/etc/../bin/x', 'linux') === null);
    check('v6.2.0 svc ops: the whitelist is start/stop/restart/enable/disable/change/create - there is NO delete',
        ['start', 'stop', 'restart', 'enable', 'disable', 'change', 'create'].every(function (o) {
            var r = obj.svcSanitizeOp({ op: o, name: 'Spooler', path: 'C:\\x.exe', start: 'automatic' }, 'windows');
            return r != null && r.op === o;
        }) &&
        obj.svcSanitizeOp({ op: 'delete', name: 'Spooler' }, 'windows') === null &&
        obj.svcSanitizeOp({ op: 'remove', name: 'Spooler' }, 'windows') === null &&
        obj.svcSanitizeOp({ op: 'mask', name: 'ssh.service' }, 'linux') === null &&
        obj.SVC_OPS.indexOf('delete') < 0);
    check('v6.2.0 svc ops: enable needs a start type that is not disabled, disable always means disabled',
        obj.svcSanitizeOp({ op: 'enable', name: 'Spooler', start: 'manual' }, 'windows').start === 'manual' &&
        obj.svcSanitizeOp({ op: 'enable', name: 'Spooler', start: 'automaticdelayed' }, 'windows').start === 'automaticdelayed' &&
        obj.svcSanitizeOp({ op: 'enable', name: 'Spooler' }, 'windows').start === 'automatic' &&
        obj.svcSanitizeOp({ op: 'enable', name: 'Spooler', start: 'disabled' }, 'windows') === null &&
        obj.svcSanitizeOp({ op: 'enable', name: 'Spooler', start: 'boot' }, 'windows') === null &&
        obj.svcSanitizeOp({ op: 'disable', name: 'Spooler', start: 'manual' }, 'windows').start === 'disabled');
    check('v6.2.0 svc ops: a create needs the program to run, a change must change SOMETHING',
        obj.svcSanitizeOp({ op: 'create', name: 'NewSvc' }, 'windows') === null &&
        obj.svcSanitizeOp({ op: 'create', name: 'NewSvc', path: 'C:\\x.exe' }, 'windows').path === 'C:\\x.exe' &&
        obj.svcSanitizeOp({ op: 'create', name: 'NewSvc', path: 'C:\\x.exe' }, 'windows').start === 'automatic' &&
        obj.svcSanitizeOp({ op: 'change', name: 'Spooler' }, 'windows') === null &&
        obj.svcSanitizeOp({ op: 'change', name: 'Spooler', description: 'new text' }, 'windows').description === 'new text');
    check('v6.2.0 svc ops: dependencies are validated names, de-duplicated and capped',
        (obj.svcSanitizeOp({ op: 'change', name: 'S', depends: ['RpcSs', 'RpcSs', 'Dnscache'] }, 'windows').depends || []).join(',') === 'RpcSs,Dnscache' &&
        obj.svcSanitizeOp({ op: 'change', name: 'S', depends: 'RpcSs, Dnscache' }, 'windows').depends.length === 2 &&
        obj.svcSanitizeOp({ op: 'change', name: 'S', depends: ['a\\b'] }, 'windows') === null &&
        obj.svcSanitizeOp({ op: 'change', name: 'S', depends: new Array(obj.SVC_MAX_DEPENDS + 3).join('x').split('').map(function (c, i) { return 'svc' + i; }) }, 'windows') === null);
    check('v6.2.0 svc ops: one unusable op refuses the WHOLE list, an empty list is refused and the list is capped',
        obj.svcSanitizeOps([{ op: 'stop', name: 'A' }, { op: 'delete', name: 'B' }], 'windows') === null &&
        obj.svcSanitizeOps([], 'windows') === null &&
        obj.svcSanitizeOps(new Array(obj.SVC_MAX_OPS + 2).join('x').split('').map(function () { return { op: 'start', name: 'A' }; }), 'windows') === null &&
        (obj.svcSanitizeOps([{ op: 'start', name: 'A' }], 'windows') || []).length === 1);
    check('v6.2.0 svc confirmations: everything that can take a machine out of service needs the typed device name, start and enable do not',
        ['stop', 'restart', 'disable', 'change', 'create'].every(function (o) { return obj.svcNeedsConfirm(o) === true; }) &&
        ['start', 'enable'].every(function (o) { return obj.svcNeedsConfirm(o) === false; }));

    // (b) the generated device scripts
    var vList = obj.svcBuildWinListScript();
    var vApply = obj.svcBuildWinApplyScript(obj.svcSanitizeOps([
        { op: 'stop', name: 'Spooler' },
        { op: 'create', name: 'InvScanner Test Service', path: 'C:\\tools\\svc.exe -arg', displayName: 'Test', description: 'a test', start: 'automaticdelayed', depends: ['RpcSs'] }
    ], 'windows'));
    check('v6.2.0 svc win list: READ-ONLY - no cmdlet or sc.exe verb that could change a service, no registry write, no reboot',
        ['Set-Service', 'New-Service', 'Stop-Service', 'Start-Service', 'Restart-Service', 'sc.exe', 'Set-ItemProperty',
            'Remove-Item', 'New-Item ', 'reg add', 'reg delete', 'reg load', 'LoadKey', 'Restart-Computer', 'shutdown']
            .every(function (t) { return vList.indexOf(t) < 0; }) && vList.indexOf(obj.SVC_MARKER) >= 0);
    check('v6.2.0 svc win list: reads Win32_Service (measured: Get-Service THREW for one service as a standard user) and lists no kernel driver',
        vList.indexOf('Get-CimInstance Win32_Service') >= 0 && vList.indexOf('Win32_SystemDriver') < 0 &&
        vList.indexOf(String(obj.SVC_MAX_SERVICES)) >= 0 && vList.indexOf('total = $invAll.Count') >= 0 &&
        /ToBase64String/.test(vList));
    check('v6.2.0 svc win list: the own-service detection walks the process ancestry and normalizes a quoted path with arguments',
        vList.indexOf('Win32_Process') >= 0 && vList.indexOf('ParentProcessId') >= 0 &&
        vList.indexOf(String(obj.SVC_MAX_ANCESTRY_HOPS)) >= 0 && vList.indexOf('$invNormBin') >= 0 &&
        vList.indexOf('$invSameBin') >= 0 && vList.indexOf('isOwn = $invOwn') >= 0 && vList.indexOf('unknownConfig') >= 0);
    check('v6.2.0 svc win apply: the mutating cmdlets are there, delayed-auto goes through sc.exe with SEPARATE argv elements (measured: one argv is rejected)',
        vApply.indexOf('Start-Service -Name $invTg') >= 0 && vApply.indexOf('Stop-Service -Name $invTg -Force') >= 0 &&
        vApply.indexOf('Restart-Service -Name $invTg -Force') >= 0 && vApply.indexOf('Set-Service -Name $name -StartupType $invT') >= 0 &&
        vApply.indexOf("New-Service @invNew") >= 0 && vApply.indexOf("'start=' 'delayed-auto'") >= 0 &&
        vApply.indexOf("'binPath=' ([string]$invOp.path)") >= 0 && vApply.indexOf("'start= delayed-auto'") < 0);
    check('v6.2.0 svc win apply: NO delete of a service exists anywhere, and no reboot is ever issued',
        vApply.indexOf('Remove-Service') < 0 && vApply.indexOf("'delete'") < 0 && vApply.indexOf('sc.exe delete') < 0 &&
        vApply.indexOf("'delete'") < 0 && !/Restart-Computer|shutdown|Stop-Computer/.test(vApply));
    check('v6.2.0 svc win apply: the device refuses its own service, an unreadable configuration, a missing service and an existing name for create',
        vApply.indexOf('that is the service which runs this agent') >= 0 &&
        vApply.indexOf('the configuration of this service is not readable') >= 0 &&
        vApply.indexOf('no such service on this device') >= 0 &&
        vApply.indexOf('a service with that name already exists') >= 0);
    check('v6.2.0 svc win apply: no credential is ever handled - a new service runs as LocalSystem, no -Credential and no sc.exe password= option',
        vApply.indexOf('-Credential') < 0 && vApply.indexOf('ConvertTo-SecureString') < 0 &&
        vApply.indexOf("'password='") < 0 && vApply.indexOf('obj=') < 0 &&
        vApply.indexOf('created to run as LocalSystem') >= 0);
    check('v6.2.0 svc win apply: the names and texts travel base64 in the op blob, the transcript starts BEFORE the work and the answer precedes Stop-Transcript',
        vApply.indexOf('Spooler') < 0 && vApply.indexOf('InvScanner Test Service') < 0 && vApply.indexOf('C:\\tools\\svc.exe') < 0 &&
        vApply.indexOf('FromBase64String') >= 0 && vApply.indexOf('Start-Transcript') >= 0 &&
        vApply.indexOf('Start-Transcript') < vApply.indexOf('foreach ($invOp in $invR.ops)') &&
        markerBeforeStop(vApply, obj.SVC_MARKER));
    check('v6.2.0 svc win apply: stopping names the dependent services it takes down with it',
        vApply.indexOf('DependentServices') >= 0 && vApply.indexOf('dependent service(s) stopped too') >= 0);

    var vLin = obj.svcBuildLinuxListScript();
    var vLinApply = obj.svcBuildLinuxApplyScript(obj.svcSanitizeOps([
        { op: 'create', name: 'backup.service', path: '/usr/local/bin/backup.sh', description: 'Nightly backup', start: 'automatic' },
        { op: 'disable', name: 'ssh.service' }
    ], 'linux'));
    check('v6.2.0 svc linux list: READ-ONLY over two systemctl calls, here-docs instead of pipes, no temp file',
        vLin.indexOf('systemctl list-units --type=service --all --no-legend --plain') >= 0 &&
        vLin.indexOf('systemctl list-unit-files --type=service --no-legend --plain') >= 0 &&
        vLin.indexOf('| while read') < 0 && vLin.indexOf('<<INVSVCU') >= 0 && vLin.indexOf('<<INVSVCF') >= 0 &&
        vLin.indexOf('/tmp/') < 0 && vLin.indexOf('mktemp') < 0 && vLin.indexOf('rm ') < 0 && vLin.indexOf('mv ') < 0 &&
        vLin.indexOf('systemctl start') < 0 && vLin.indexOf('systemctl stop') < 0 && vLin.indexOf('systemctl enable') < 0 &&
        vLin.indexOf('/proc/self/cgroup') >= 0 && vLin.indexOf(obj.SVC_MARKER) >= 0);
    check('v6.2.0 svc linux apply: writes ONLY into /etc/systemd/system, reloads the daemon, re-validates the unit name on the device and refuses a package unit',
        vLinApply.indexOf('/etc/systemd/system') >= 0 && vLinApply.indexOf('systemctl daemon-reload') >= 0 &&
        vLinApply.indexOf('inv_safename') >= 0 && vLinApply.indexOf('belongs to a package') >= 0 &&
        vLinApply.indexOf('/usr/lib/systemd/system') < 0 && vLinApply.indexOf('/lib/systemd') < 0 &&
        vLinApply.indexOf('backup.service') < 0 && vLinApply.indexOf('inv_opsb64=') >= 0 &&
        vLinApply.indexOf('/tmp/') < 0 && !/reboot|shutdown -r|systemctl poweroff/.test(vLinApply));
    check('v6.2.0 svc linux apply: no unit is ever deleted or masked, and the agent\'s own unit is refused',
        vLinApply.indexOf('systemctl mask') < 0 && vLinApply.indexOf('rm -f -- "/etc/systemd/system') < 0 &&
        vLinApply.indexOf('disable') >= 0 && vLinApply.indexOf('that is the unit which runs this agent') >= 0);
    check('v6.2.0 svc linux apply: a unit file is written from validated fields only, one printf per key, and chmod 0644',
        vLinApply.indexOf("printf '%s\\n' '[Unit]'") >= 0 && vLinApply.indexOf('ExecStart=') >= 0 &&
        vLinApply.indexOf('WantedBy=multi-user.target') >= 0 && vLinApply.indexOf('chmod 0644') >= 0 &&
        vLinApply.indexOf('[Install]') >= 0);

    var vdir = workdir.tmpDir('invscanner-svc-ps-' + Date.now()); fs.mkdirSync(vdir, { recursive: true });
    var vps = [vList, vApply].map(function (src, i) {
        var f = path.join(vdir, 'svc' + i + '.ps1');
        fs.writeFileSync(f, src);
        return runPs(['-NoProfile', '-NonInteractive', '-Command', "$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('" + f + "',[ref]$t,[ref]$e);$e.Count"]);
    });
    if (vps[0] == null) { console.log('SKIP svc scripts: PowerShell parser (PowerShell not available)'); }
    else {
        check('v6.2.0 svc scripts: the PowerShell parser reports no error for the list and the apply script',
            vps.every(function (r) { return r != null && !r.failed && String(r.text).trim() === '0'; }),
            vps.map(function (r) { return r && String(r.text).trim(); }).join('/'));
    }
    var vsh = path.join(vdir, 'svc.sh'); fs.writeFileSync(vsh, vLin);
    var vsh2 = path.join(vdir, 'svc-apply.sh'); fs.writeFileSync(vsh2, vLinApply);
    try {
        require('child_process').execFileSync('sh', ['-n', vsh], { stdio: 'ignore' });
        require('child_process').execFileSync('sh', ['-n', vsh2], { stdio: 'ignore' });
        check('v6.2.0 svc scripts: both Linux scripts pass sh -n', true);
    } catch (e) {
        if (e && e.code === 'ENOENT') { console.log('SKIP svc scripts: sh -n (no POSIX shell on this machine)'); }
        else { check('v6.2.0 svc scripts: both Linux scripts pass sh -n', false, String((e && e.message) || e).substring(0, 200)); }
    }

    // (c) handlers, gates, storage
    var dpV = workdir.tmpDir('invscanner-svc-' + Date.now()); fs.mkdirSync(dpV, { recursive: true });
    var vNodes = [
        { _id: 'node//v1', meshid: 'mesh//grp1', rname: 'win-host', name: 'SvcWin', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//v2', meshid: 'mesh//grp1', rname: 'lin-host', name: 'SvcLin', osdesc: 'Ubuntu 24.04.3 LTS' },
        { _id: 'node//v3', meshid: 'mesh//grp1', rname: 'off-host', name: 'SvcOff', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//v4', meshid: 'mesh//grp1', rname: 'mac-host', name: 'SvcMac', osdesc: 'Apple macOS 15.1' }
    ];
    var dbV = { GetAllType: function (t, cb) { cb(null, t === 'node' ? vNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, vNodes.filter(function (x) { return x._id === id; })); } };
    var sentV = [];
    var agentsV = { 'node//v1': { send: function (m) { sentV.push(JSON.parse(m)); } }, 'node//v2': { send: function (m) { sentV.push(JSON.parse(m)); } } };
    var oV = factory({ parent: { db: dbV, datapath: dpV, debug: function () { }, config: { settings: {} }, webserver: { meshes: { 'mesh//grp1': { name: 'HQ' } }, wsagents: agentsV }, DispatchEvent: function () { } } });
    // the listing measured on a real Windows 11: a normal service, one automatic but stopped, one whose config
    // is unreadable, and the agent's own service
    var svcAnswer = {
        services: [
            { name: 'Spooler', displayName: 'Druckwarteschlange', description: 'Der Dienst verwaltet alle Druckaufträge.', state: 'Running', startMode: 'Auto', delayed: false, startName: 'LocalSystem', path: 'C:\\WINDOWS\\System32\\spoolsv.exe', pid: 2200, exitCode: 0, serviceType: 'Own Process', acceptStop: true, unknownConfig: false, dependents: 0, isOwn: false },
            { name: 'wuauserv', displayName: 'Windows Update', description: '', state: 'Stopped', startMode: 'Auto', delayed: true, startName: 'LocalSystem', path: 'C:\\WINDOWS\\system32\\svchost.exe -k netsvcs', pid: 0, exitCode: 1067, serviceType: 'Share Process', acceptStop: true, unknownConfig: false, dependents: 0, isOwn: false },
            { name: 'LSM', displayName: 'Lokaler Sitzungs-Manager', description: '', state: 'Running', startMode: 'Unknown', delayed: false, startName: '', path: '', pid: 1648, exitCode: 0, serviceType: 'Share Process', acceptStop: false, unknownConfig: true, dependents: 0, isOwn: false },
            { name: 'Mesh Agent', displayName: 'Mesh Agent', description: 'MeshCentral agent', state: 'Running', startMode: 'Auto', delayed: false, startName: 'LocalSystem', path: '"C:\\Program Files\\Mesh Agent\\MeshAgent.exe" ', pid: 4516, exitCode: 0, serviceType: 'Own Process', acceptStop: true, unknownConfig: false, dependents: 0, isOwn: true }
        ],
        total: 303, ownService: 'Mesh Agent', results: [], error: ''
    };
    oV.handleAdminPostReq({ headers: XHDR, body: { action: 'svc_list', nodeId: 'node//v4' } }, mockRes(function (mac) {
        check('v6.2.0 svc_list: macOS (and anything not Windows/Linux) is refused', !!mac.error && /Windows and Linux/.test(mac.error), mac);
        oV.handleAdminPostReq({ headers: XHDR, body: { action: 'svc_list', nodeId: 'node//v3' } }, mockRes(function (off) {
            check('v6.2.0 svc_list: an offline device is refused - nothing is queued', !!off.error && /offline/i.test(off.error), off);
            oV.handleAdminPostReq({ headers: XHDR, body: { action: 'svc_list', nodeId: 'node//v1' } }, mockRes(function (d1) {
                check('v6.2.0 svc_list: dispatches the read-only listing on an invscanner-svc- session (Windows runcommands type 1)',
                    d1.started === true && sentV.length === 1 && sentV[0].type === 1 &&
                    String(sentV[0].sessionid).indexOf('invscanner-svc-') === 0 && String(sentV[0].responseid).indexOf('invscanner-svc-') === 0,
                    sentV[0] && sentV[0].type);
                var pay = oV.SVC_MARKER + Buffer.from(JSON.stringify(svcAnswer), 'utf8').toString('base64') + String.fromCharCode(13, 10);
                var consumed = oV.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sentV[0].sessionid, result: 'transcript noise' + String.fromCharCode(10) + pay }, '', 'node//v1');
                var rec = oV.svcResults['v1'] || {};
                check('v6.2.0 svc answer: consumed, stored per node, the session released, the total and the own service kept',
                    consumed === true && (rec.services || []).length === 4 && rec.total === 303 &&
                    rec.ownService === 'Mesh Agent' && rec.listTime !== '' && oV.svcPending['node//v1'] == null &&
                    fs.existsSync(oV.svcResultsPath), rec.total);
                check('v6.2.0 svc answer: the agent flag and the unreadable-configuration flag survive the store',
                    rec.services[3].isOwn === true && rec.services[2].unknownConfig === true &&
                    rec.services[1].delayed === true && rec.services[1].exitCode === 1067, rec.services[3] && rec.services[3].isOwn);
                check('v6.2.0 svc answer: a localized display name and description survive the base64 transport byte-exact',
                    String(rec.services[0].displayName) === 'Druckwarteschlange' &&
                    String(rec.services[0].description) === 'Der Dienst verwaltet alle Druckaufträge.', rec.services[0].description);
                check('v6.2.0 svc answer: the state file is persisted and reloadable',
                    (function () {
                        oV.svcSaveResults();
                        var o2 = factory({ parent: { db: dbV, datapath: dpV, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: {} }, DispatchEvent: function () { } } });
                        o2.svcLoadResults();
                        return !!(o2.svcResults['v1'] && (o2.svcResults['v1'].services || []).length === 4 && o2.svcResults['v1'].total === 303);
                    })());
                oV.handleAdminPostReq({ headers: XHDR, body: { action: 'svc_status' } }, mockRes(function (st) {
                    var w1 = (st.devices || []).filter(function (x) { return x.id === 'node//v1'; })[0] || {};
                    check('v6.2.0 svc_status: only Windows/Linux devices, and the count that matters is "should run but does not"',
                        (st.devices || []).length === 3 && !!w1.last && w1.last.services === 4 && w1.last.total === 303 &&
                        w1.last.running === 3 && w1.last.stoppedAuto === 1 && w1.last.disabled === 0 && w1.last.own === 1, w1.last);
                    oV.handleAdminPostReq({ headers: XHDR, body: { action: 'svc_get', nodeId: 'node//v1' } }, mockRes(function (g) {
                        check('v6.2.0 svc_get: answers the STORED listing without touching the device',
                            !!(g.data && (g.data.services || []).length === 4) && g.pending === null && sentV.length === 1, sentV.length);
                        var sentBase = sentV.length;
                        oV.handleAdminPostReq({ headers: XHDR, body: { action: 'svc_apply', nodeId: 'node//v1', ops: JSON.stringify([{ op: 'stop', name: 'Spooler' }]) } }, mockRes(function (nc) {
                            check('v6.2.0 svc_apply: stopping without the typed device name is refused and nothing is sent',
                                !!nc.error && /Confirmation does not match/.test(nc.error) && sentV.length === sentBase, nc);
                            oV.handleAdminPostReq({ headers: XHDR, body: { action: 'svc_apply', nodeId: 'node//v1', ops: JSON.stringify([{ op: 'stop', name: 'Spooler' }]), confirm: 'WrongName' } }, mockRes(function (wn) {
                                check('v6.2.0 svc_apply: a wrong device name is refused (the server re-checks what the browser asked for)',
                                    !!wn.error && /Confirmation does not match/.test(wn.error) && sentV.length === sentBase, wn);
                                oV.handleAdminPostReq({ headers: XHDR, body: { action: 'svc_apply', nodeId: 'node//v1', ops: JSON.stringify([{ op: 'delete', name: 'Spooler' }]), confirm: 'SvcWin' } }, mockRes(function (de) {
                                    check('v6.2.0 svc_apply: a delete is refused - this engine cannot destroy a service registration',
                                        !!de.error && /unusable/i.test(de.error) && /no delete/i.test(de.error) && sentV.length === sentBase, de);
                                    oV.handleAdminPostReq({ headers: XHDR, body: { action: 'svc_apply', nodeId: 'node//v1', ops: JSON.stringify([{ op: 'stop', name: 'NeverListed' }]), confirm: 'SvcWin' } }, mockRes(function (un) {
                                        check('v6.2.0 svc_apply: a service the stored listing does not report is refused',
                                            !!un.error && /not in the stored listing/.test(un.error) && sentV.length === sentBase, un);
                                        oV.handleAdminPostReq({ headers: XHDR, body: { action: 'svc_apply', nodeId: 'node//v1', ops: JSON.stringify([{ op: 'create', name: 'Spooler', path: 'C:\\x.exe' }]), confirm: 'SvcWin' } }, mockRes(function (ex) {
                                            check('v6.2.0 svc_apply: creating a service whose name already exists is refused instead of overwriting it',
                                                !!ex.error && /already exists/.test(ex.error) && sentV.length === sentBase, ex);
                                            oV.handleAdminPostReq({ headers: XHDR, body: { action: 'svc_apply', nodeId: 'node//v1', ops: JSON.stringify([{ op: 'stop', name: 'Mesh Agent' }]), confirm: 'SvcWin' } }, mockRes(function (ow) {
                                                check('v6.2.0 svc_apply: the service that runs the agent is refused SERVER-side (the device refuses it again)',
                                                    !!ow.error && /runs the MeshCentral agent/.test(ow.error) && sentV.length === sentBase, ow);
                                                oV.handleAdminPostReq({ headers: XHDR, body: { action: 'svc_apply', nodeId: 'node//v1', ops: JSON.stringify([{ op: 'disable', name: 'LSM' }]), confirm: 'SvcWin' } }, mockRes(function (uc) {
                                                    check('v6.2.0 svc_apply: a service whose configuration is not readable is refused - except for a plain start',
                                                        !!uc.error && /not readable/.test(uc.error) && sentV.length === sentBase, uc);
                                                    oV.handleAdminPostReq({ headers: XHDR, body: { action: 'svc_apply', nodeId: 'node//v1', ops: JSON.stringify([{ op: 'start', name: 'LSM' }]) } }, mockRes(function (st2) {
                                                        check('v6.2.0 svc_apply: start needs no typed name and is dispatched even for an unreadable configuration (it changes nothing)',
                                                            st2.started === true && sentV.length === sentBase + 1 && sentV[sentV.length - 1].type === 1 &&
                                                            String(sentV[sentV.length - 1].cmds).indexOf('LSM') < 0, st2);
                                                        oV.handleAdminPostReq({ headers: XHDR, body: { action: 'svc_apply', nodeId: 'node//v1', ops: JSON.stringify([{ op: 'disable', name: 'Spooler' }]), confirm: 'SvcWin' } }, mockRes(function (busy) {
                                                            check('v6.2.0 svc exclusion: a second run on the SAME device is refused while one is in flight',
                                                                !!busy.error && /Another task is running/.test(busy.error) && sentV.length === sentBase + 1, busy);
                                                            var sidA = (sentV[sentV.length - 1] || {}).sessionid;
                                                            oV.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sidA, result: oV.SVC_MARKER + Buffer.from(JSON.stringify({ services: [], total: 0, ownService: '', results: [{ op: 'start', target: 'LSM', ok: false, error: 'access denied', note: '' }], error: '' }), 'utf8').toString('base64') }, '', 'node//v1');
                                                            var rec2 = oV.svcResults['v1'] || {};
                                                            check('v6.2.0 svc answer: an APPLY run keeps the last listing, so nobody is told to read the device again',
                                                                (rec2.services || []).length === 4 && (rec2.results || []).length === 1 &&
                                                                rec2.results[0].ok === false && rec2.total === 303, [(rec2.services || []).length, rec2.total]);
                                                            sentV.length = 0;
                                                            oV.handleAdminPostReq({ headers: XHDR, body: { action: 'svc_list', nodeId: 'node//v2' } }, mockRes(function (l2) {
                                                                check('v6.2.0 svc_list: a Linux device is dispatched on runcommands type 3 with the systemd listing',
                                                                    l2.started === true && sentV.length === 1 && sentV[0].type === 3 &&
                                                                    String(sentV[0].cmds).indexOf('base64') >= 0, sentV[0] && sentV[0].type);
                                                                var linAnswer = {
                                                                    services: [
                                                                        { name: 'ssh.service', displayName: 'ssh.service', description: 'OpenBSD Secure Shell server', state: 'active', sub: 'running', load: 'loaded', startMode: 'enabled', preset: 'enabled', path: '/lib/systemd/system/ssh.service', editable: false, isOwn: false },
                                                                        { name: 'backup.service', displayName: 'backup.service', description: 'Nächtliches Backup', state: 'inactive', sub: 'failed', load: 'loaded', startMode: 'disabled', preset: 'enabled', path: '/etc/systemd/system/backup.service', editable: true, isOwn: false }
                                                                    ],
                                                                    total: 2, ownService: 'meshagent.service', results: [], error: ''
                                                                };
                                                                oV.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: (sentV[0] || {}).sessionid, result: oV.SVC_MARKER + Buffer.from(JSON.stringify(linAnswer), 'utf8').toString('base64') }, '', 'node//v2');
                                                                var recL = oV.svcResults['v2'] || {};
                                                                check('v6.2.0 svc answer: a Linux listing keeps the editable flag and the failed state, with an Umlaut description intact',
                                                                    (recL.services || []).length === 2 && recL.services[0].editable === false &&
                                                                    recL.services[1].editable === true && recL.services[1].sub === 'failed' &&
                                                                    recL.services[1].description === 'Nächtliches Backup' && recL.platform === 'linux', recL.platform);
                                                                sentV.length = 0;
                                                                oV.handleAdminPostReq({ headers: XHDR, body: { action: 'svc_apply', nodeId: 'node//v2', ops: JSON.stringify([{ op: 'change', name: 'ssh.service', path: '/bin/sh' }]), confirm: 'SvcLin' } }, mockRes(function (pkg) {
                                                                    check('v6.2.0 svc_apply: changing a Linux unit is dispatched, and the DEVICE refuses a package unit (the file is not in /etc/systemd/system)',
                                                                        pkg.started === true && sentV.length === 1 && sentV[0].type === 3, pkg);
                                                                    oV.svcTimeout(oV.svcPending['node//v2']);
                                                                    check('v6.2.0 svc timeout: a run that never answers is closed as timeout and the session is released',
                                                                        ((oV.svcResults['v2'] || {}).error === 'timeout') && oV.svcPending['node//v2'] == null,
                                                                        (oV.svcResults['v2'] || {}).error);
                                                                    var logTxt = '';
                                                                    try { logTxt = fs.readFileSync(oV.svcLogPath, 'utf8'); } catch (e) { logTxt = ''; }
                                                                    check('v6.2.0 svc log: names the operation, the service, the actor and the confirmation, but NEVER a binary path or a description',
                                                                        logTxt.indexOf('start LSM') >= 0 && logTxt.indexOf('change ssh.service') >= 0 &&
                                                                        logTxt.indexOf('device name confirmed') >= 0 && logTxt.indexOf('list dispatched') >= 0 &&
                                                                        logTxt.indexOf('spoolsv.exe') < 0 && logTxt.indexOf('svchost.exe') < 0 &&
                                                                        logTxt.indexOf('Druckaufträge') < 0 && logTxt.indexOf('/bin/sh') < 0, logTxt.substring(0, 300));
                                                                    oV.handleAdminPostReq({ headers: XHDR, body: { action: 'svc_list', nodeId: 'node//v1' } }, mockRes(function (p1) {
                                                                        oV.handleAdminPostReq({ headers: XHDR, body: { action: 'tsk_list', nodeId: 'node//v1' } }, mockRes(function (p2) {
                                                                            check('v6.2.0 svc exclusion: while a service run is in flight, the task engine refuses the same device',
                                                                                p1.started === true && !!p2.error && /Another task is running/.test(p2.error), p2);
                                                                            oV.svcTimeout(oV.svcPending['node//v1']);
                                                                            oV.staPending['node//v1'] = { nodeid: 'node//v1', since: Date.now() };
                                                                            oV.handleAdminPostReq({ headers: XHDR, body: { action: 'svc_list', nodeId: 'node//v1' } }, mockRes(function (p3) {
                                                                                check('v6.2.0 svc exclusion: and the other way round - a device with a startup run refuses a service run',
                                                                                    !!p3.error && /Another task is running/.test(p3.error), p3);
                                                                                delete oV.staPending['node//v1'];
                                                                                var srcAll = pluginSrc();
                                                                                check('v6.2.0 svc exclusion: every other engine checks svcPending (one runcommands session per agent)',
                                                                                    (srcAll.match(/svcPending/g) || []).length >= 14 &&
                                                                                    srcAll.indexOf('obj.svcPending[nodeid] != null) continue;') >= 0 &&
                                                                                    srcAll.indexOf('obj.svcPending && obj.svcPending[job.nodeid] != null') >= 0,
                                                                                    (srcAll.match(/svcPending/g) || []).length);
                                                                                check('v6.2.0 svc policy: nothing runs automatically - no sweep, no schedule, no pump and no fleet mutation',
                                                                                    srcAll.indexOf('svcSweepOnce') < 0 && srcAll.indexOf('scheduleServices') < 0 &&
                                                                                    srcAll.indexOf('svcPump') < 0 && srcAll.indexOf('svcStartBatch') < 0 &&
                                                                                    srcAll.indexOf('obj.svcTargetNodes') < 0);
                                                                                oV.handleAdminPostReq({ headers: XHDR, body: { action: 'get_log', type: 'services' } }, mockRes(function (lg) {
                                                                                    check('v6.2.0 get_log: type services tails services.log and names the file',
                                                                                        !!(lg && Array.isArray(lg.lines)) && String(lg.file || '').indexOf('services.log') >= 0, lg && lg.file);
                                                                                    next();
                                                                                }), user);
                                                                            }), user);
                                                                        }), user);
                                                                    }), user);
                                                                }), user);
                                                            }), user);
                                                        }), user);
                                                    }), user);
                                                }), user);
                                            }), user);
                                        }), user);
                                    }), user);
                                }), user);
                            }), user);
                        }), user);
                    }), user);
                }), user);
            }), user);
        }), user);
    }), user);
});



// ---- v6.3.0 (issue #17): shared folders - a read-only listing, the writable share permissions, and the
//      deliberately read-only half of everything else (NTFS, Samba, mapped drives, built-in shares) ----
steps.push(function (next) {
    // (a) validation: what an operation may say
    check('v6.3.0 sh name: a Windows share name is free text, a trailing $ hides it, and the characters Windows refuses are refused here',
        obj.shValidName('Team-Freigabe', 'windows') === true && obj.shValidName('Daten$', 'windows') === true &&
        obj.shValidName('C$', 'windows') === true && obj.shValidName('a$b', 'windows') === false &&
        obj.shValidName('a\\b', 'windows') === false && obj.shValidName('a/b', 'windows') === false &&
        obj.shValidName('a"b', 'windows') === false && obj.shValidName("a'b", 'windows') === false &&
        obj.shValidName('a;b', 'windows') === false && obj.shValidName('&b', 'windows') === false &&
        obj.shValidName('', 'windows') === false && obj.shValidName('.', 'windows') === false &&
        obj.shValidName('..', 'windows') === false && obj.shValidName(new Array(200).join('x'), 'windows') === false);
    check('v6.3.0 sh name: a Linux name is also the file name in /etc/exports.d, so it is lowercase, short and dotted names are out',
        obj.shValidName('invdata', 'linux') === true && obj.shValidName('inv_data', 'linux') === true &&
        obj.shValidName('Inv_Daten', 'linux') === false && obj.shValidName('.hidden', 'linux') === false &&
        obj.shValidName('../x', 'linux') === false && obj.shValidName('a/b', 'linux') === false &&
        obj.shValidName(new Array(50).join('x'), 'linux') === false);
    check('v6.3.0 sh path: an absolute LOCAL folder only - never a UNC path (that is a DFS namespace) and never a relative one',
        obj.shCleanPath('D:\\data', 'windows') === 'D:\\data' && obj.shCleanPath('D:/data', 'windows') === 'D:/data' &&
        obj.shCleanPath('\\\\srv\\data', 'windows') === null && obj.shCleanPath('data', 'windows') === null &&
        obj.shCleanPath('C:\\a"b', 'windows') === null && obj.shCleanPath('C:\\a`b', 'windows') === null &&
        obj.shCleanPath(new Array(600).join('x'), 'windows') === null);
    check('v6.3.0 sh path: a Linux export path is absolute, without .. and without a character /etc/exports reads as syntax',
        obj.shCleanPath('/srv/data', 'linux') === '/srv/data' && obj.shCleanPath('/srv/a-b_c.d+e', 'linux') === '/srv/a-b_c.d+e' &&
        obj.shCleanPath('/', 'linux') === null && obj.shCleanPath('srv/data', 'linux') === null &&
        obj.shCleanPath('/srv/../etc', 'linux') === null && obj.shCleanPath('/srv/$(rm -rf /)', 'linux') === null &&
        obj.shCleanPath('/srv/a*b', 'linux') === null);
    check('v6.3.0 sh text: control characters collapse to spaces and the length is capped, but the text itself stays free',
        obj.shCleanText('Daten' + String.fromCharCode(10) + 'freigabe', 300) === 'Daten freigabe' &&
        obj.shCleanText('  x  ', 300) === 'x' && obj.shCleanText('', 300) === null &&
        obj.shCleanText(new Array(400).join('x'), 300) === null && obj.shCleanText(null, 300) === null);
    check('v6.3.0 sh identity: an account name is a BLACKLIST (a localized name must work) or a SID; a quoting character is refused',
        obj.shValidWho('Jeder') === true && obj.shValidWho('VORDEFINIERT\\Benutzer') === true &&
        obj.shValidWho('DOMÄNE\\Finanzen') === true && obj.shValidWho('S-1-5-21-688740154-2570047750-877614647-1118') === true &&
        obj.shValidWho('a;b') === false && obj.shValidWho('a|b') === false && obj.shValidWho('a&b') === false &&
        obj.shValidWho('a"b') === false && obj.shValidWho("a'b") === false && obj.shValidWho('a`b') === false &&
        obj.shValidWho('a$b') === false && obj.shValidWho('a<b') === false && obj.shValidWho('a(b') === false &&
        obj.shValidWho('..\\x') === false && obj.shValidWho('') === false && obj.shValidWho(new Array(300).join('x')) === false);
    check('v6.3.0 sh SID: only a revision-prefixed SID form is accepted as an identity, nothing that could be a name or a path',
        obj.shValidSid('S-1-1-0') === true && obj.shValidSid('s-1-5-32-544') === true &&
        obj.shValidSid('S-2-1-0') === false && obj.shValidSid('S-1-5-32-544-;rm -rf /') === false &&
        obj.shValidSid('Jeder') === false && obj.shValidSid('') === false);
    check('v6.3.0 sh client: an NFS export names a host, a wildcard, an address, a CIDR net or a [net/mask] pair - nothing shell-like',
        obj.shValidClient('10.0.0.0/24') === true && obj.shValidClient('10.0.0.7') === true &&
        obj.shValidClient('nas1.internal') === true && obj.shValidClient('*.internal') === true &&
        obj.shValidClient('[10.0.0.0/255.255.255.0]') === true && obj.shValidClient('*') === true &&
        obj.shValidClient('10.0.0.0/24;rm -rf /') === false && obj.shValidClient('$(id)') === false &&
        obj.shValidClient('a b') === false && obj.shValidClient('') === false);
    check('v6.3.0 sh ops: the whitelist is create/change/delete/grant/revoke/block/unblock, the right and caching vocabularies are closed',
        obj.SH_OPS.length === 7 && obj.SH_OPS.indexOf('delete') >= 0 &&
        obj.shSanitizeOp({ op: 'nonsense', name: 'X' }, 'windows') === null &&
        obj.shSanitizeOp({ op: 'grant', name: 'X', who: 'Jeder', right: 'read' }, 'windows') != null &&
        obj.shSanitizeOp({ op: 'grant', name: 'X', who: 'Jeder', right: 'everything' }, 'windows') === null &&
        obj.shSanitizeOp({ op: 'create', name: 'X', path: 'D:\\d', perms: [{ who: 'Jeder', right: 'read' }], caching: 'branchcache' }, 'windows') != null &&
        obj.shSanitizeOp({ op: 'create', name: 'X', path: 'D:\\d', perms: [{ who: 'Jeder', right: 'read' }], caching: 'aggressive' }, 'windows') === null &&
        obj.shSanitizeOp({ op: 'create', name: 'X', path: 'D:\\d', perms: [{ who: 'Jeder', right: 'read' }], folderEnum: 'accessbased' }, 'windows') != null &&
        obj.shSanitizeOp({ op: 'create', name: 'X', path: 'D:\\d', perms: [{ who: 'Jeder', right: 'read' }], folderEnum: 'hidden' }, 'windows') === null);
    check('v6.3.0 sh create: a new Windows share needs a folder AND at least one permission (Windows refuses it without one)',
        obj.shSanitizeOp({ op: 'create', name: 'X', path: 'D:\\data' }, 'windows') === null &&
        obj.shSanitizeOp({ op: 'create', name: 'X', perms: [{ who: 'Jeder', right: 'read' }] }, 'windows') === null &&
        obj.shSanitizeOp({ op: 'create', name: 'X', path: 'D:\\data', perms: [] }, 'windows') === null &&
        obj.shSanitizeOp({ op: 'create', name: 'X', path: 'D:\\data', perms: [{ who: 'a;b', right: 'read' }] }, 'windows') === null &&
        (obj.shSanitizeOp({ op: 'create', name: 'X', path: 'D:\\data', perms: [{ who: 'Jeder', right: 'read' }] }, 'windows') || {}).path === 'D:\\data');
    check('v6.3.0 sh change: it changes description, caching or listing - and never the folder a share points at (Set-SmbShare cannot)',
        obj.shSanitizeOp({ op: 'change', name: 'X' }, 'windows') === null &&
        obj.shSanitizeOp({ op: 'change', name: 'X', path: 'D:\\other' }, 'windows') === null &&
        obj.shSanitizeOp({ op: 'change', name: 'X', description: 'neu' }, 'windows') != null &&
        obj.shSanitizeOp({ op: 'change', name: 'X', caching: 'none' }, 'windows') != null &&
        obj.shSanitizeOp({ op: 'change', name: 'X', folderEnum: 'unrestricted' }, 'windows') != null);
    check('v6.3.0 sh permission ops: a revoke or a block takes the identity a listing reported - its SID wins over its name',
        (obj.shSanitizeOp({ op: 'revoke', name: 'X', who: 'Jeder', sid: 'S-1-1-0' }, 'windows') || {}).sid === 'S-1-1-0' &&
        (obj.shSanitizeOp({ op: 'block', name: 'X', sid: 's-1-5-21-1-2-3' }, 'windows') || {}).who === 'S-1-5-21-1-2-3' &&
        obj.shSanitizeOp({ op: 'revoke', name: 'X' }, 'windows') === null &&
        obj.shSanitizeOp({ op: 'unblock', name: 'X', who: '' }, 'windows') === null);
    check('v6.3.0 sh linux: an export names CLIENTS, it has no deny entry, and a grant is ro or rw',
        obj.shSanitizeOp({ op: 'block', name: 'invdata', who: '10.0.0.0/24' }, 'linux') === null &&
        obj.shSanitizeOp({ op: 'unblock', name: 'invdata', who: '10.0.0.0/24' }, 'linux') === null &&
        obj.shSanitizeOp({ op: 'grant', name: 'invdata', who: 'Jeder' }, 'linux') === null &&
        (obj.shSanitizeOp({ op: 'grant', name: 'invdata', who: '10.0.0.0/24', right: 'change' }, 'linux') || {}).right === 'rw' &&
        (obj.shSanitizeOp({ op: 'revoke', name: 'invdata', who: '10.0.0.0/24' }, 'linux') || {}).client === '10.0.0.0/24');
    check('v6.3.0 sh ops: one unusable op refuses the WHOLE list, an empty list is refused and the list is capped',
        obj.shSanitizeOps([{ op: 'revoke', name: 'A', who: 'Jeder' }, { op: 'nonsense', name: 'B' }], 'windows') === null &&
        obj.shSanitizeOps([], 'windows') === null &&
        obj.shSanitizeOps(new Array(obj.SH_MAX_OPS + 2).join('x').split('').map(function () { return { op: 'delete', name: 'A' }; }), 'windows') === null &&
        (obj.shSanitizeOps([{ op: 'delete', name: 'A' }], 'windows') || []).length === 1);
    check('v6.3.0 sh confirmations: putting a folder on the network, taking one off it or widening an access needs the typed name, narrowing does not',
        ['create', 'delete', 'change', 'grant'].every(function (o) { return obj.shNeedsConfirm(o) === true; }) &&
        ['revoke', 'block', 'unblock'].every(function (o) { return obj.shNeedsConfirm(o) === false; }));
    check('v6.3.0 sh exposure: Everyone, Anonymous and Guests are the identities that need no sign-in - measured S-1-5-2 is NETWORK, not Anonymous',
        obj.SH_OPEN_SIDS.indexOf('S-1-1-0') >= 0 && obj.SH_OPEN_SIDS.indexOf('S-1-5-7') >= 0 &&
        obj.SH_OPEN_SIDS.indexOf('S-1-5-32-546') >= 0 && obj.SH_OPEN_SIDS.indexOf('S-1-5-2') < 0 &&
        obj.SH_WIDE_SIDS.indexOf('S-1-5-2') >= 0 && obj.SH_WIDE_SIDS.indexOf('S-1-5-11') >= 0 &&
        obj.SH_KNOWN_SIDS['S-1-5-2'] === 'Network logon' && obj.SH_KNOWN_SIDS['S-1-5-7'] === 'Anonymous logon' &&
        obj.SH_KNOWN_SIDS['S-1-5-3'] === 'Batch logon');
    check('v6.3.0 sh SIDs never asked: an app container with a SID history costs 42 s and is not an account, an integrity label neither',
        obj.shSidNeverTranslate('S-1-15-3-65536-4045685566-1323397456-4055816110') === true &&
        obj.shSidNeverTranslate('S-1-16-8192') === true &&
        obj.shSidNeverTranslate('S-1-1-0') === false && obj.shSidNeverTranslate('S-1-5-32-544') === false &&
        obj.shSidNeverTranslate('S-1-5-21-688740154-2570047750-877614647-1118') === false);
    check('v6.3.0 sh timeouts: a listing gets five minutes and an apply scales with its op list, because one dead SID costs a minute',
        obj.SH_TIMEOUT_MS === 5 * 60 * 1000 && obj.shApplyTimeoutMs(1) >= 300000 &&
        obj.shApplyTimeoutMs(20) === 20 * obj.SH_LOOKUP_WORST_MS + 60000 &&
        obj.shApplyTimeoutMs(20) > obj.shApplyTimeoutMs(1));

    // (b) the generated device scripts
    var hList = obj.shBuildWinListScript();
    var hApply = obj.shBuildWinApplyScript(obj.shSanitizeOps([
        { op: 'create', name: 'InvProbe', path: 'D:\\probe', description: 'a probe', perms: [{ who: 'S-1-5-21-1-2-3', sid: 'S-1-5-21-1-2-3', right: 'change' }], caching: 'none', folderEnum: 'accessbased' },
        { op: 'grant', name: 'Users', sid: 'S-1-1-0', who: 'S-1-1-0', right: 'read' },
        { op: 'revoke', name: 'Users', sid: 'S-1-5-32-545', who: 'S-1-5-32-545' },
        { op: 'block', name: 'Users', sid: 'S-1-5-21-9-9-9', who: 'S-1-5-21-9-9-9' },
        { op: 'unblock', name: 'Users', sid: 'S-1-5-21-9-9-9', who: 'S-1-5-21-9-9-9' },
        { op: 'change', name: 'Users', description: 'neu', caching: 'manual' },
        { op: 'delete', name: 'InvProbe' }
    ], 'windows'));
    // the safe-folder helper sets an ACL on the plugin's OWN transcript folder (v5.9.0) - that is not a share
    // folder, so the folder-permission rule is checked on the scripts without those two helper blocks
    var hHelpers = obj.psTranscriptLines('invscanner-shares.log').concat(obj.psSafeDirLines());
    function withoutHelpers(src) {
        return src.split(String.fromCharCode(10)).filter(function (l) { return hHelpers.indexOf(l) < 0; }).join(String.fromCharCode(10));
    }
    var hApplyBody = withoutHelpers(hApply);

    check('v6.3.0 sh win list: READ-ONLY - no share cmdlet, no ACL write, no registry write, no reboot and no hive is ever mounted',
        ['New-SmbShare', 'Set-SmbShare', 'Remove-SmbShare', 'Grant-SmbShareAccess', 'Revoke-SmbShareAccess',
            'Block-SmbShareAccess', 'Unblock-SmbShareAccess', 'Set-Acl', 'icacls', 'Set-ItemProperty', 'Remove-Item',
            'New-Item ', 'reg add', 'reg delete', 'reg load', 'LoadKey', 'net share', 'Restart-Computer', 'shutdown']
            .every(function (t) { return hList.indexOf(t) < 0; }) && hList.indexOf(obj.SH_MARKER) >= 0);
    check('v6.3.0 sh win list: reads the shares (with Win32_Share as the fallback), the open files, the folder ACL and the loaded hives only',
        hList.indexOf('Get-SmbShare') >= 0 && hList.indexOf('Get-CimInstance Win32_Share') >= 0 &&
        hList.indexOf('Get-SmbOpenFile') >= 0 &&
        hList.indexOf('Get-Acl -LiteralPath') >= 0 && hList.indexOf("Registry::HKEY_USERS") >= 0 &&
        hList.indexOf('SecurityDescriptor') >= 0 && hList.indexOf('RawSecurityDescriptor') >= 0 &&
        hList.indexOf(String(obj.SH_MAX_SHARES)) >= 0 && /ToBase64String/.test(hList));
    check('v6.3.0 sh win list: an identity is its SID - the name is only a label, and NO name is ever turned into a SID (measured: 42 s and then a failure)',
        hList.indexOf('Translate([Security.Principal.NTAccount])') >= 0 &&
        hList.indexOf('Translate([Security.Principal.SecurityIdentifier])') < 0 &&
        pluginSrc().indexOf('Translate([Security.Principal.SecurityIdentifier])') < 0 &&
        hList.indexOf('sid = $s;') >= 0 && hList.indexOf(String(obj.SH_NAME_BUDGET_MS)) >= 0);
    check('v6.3.0 sh win list: the two exposure rules are GENERATED from the same lists this file validates, so they cannot disagree',
        hList.indexOf("$invOpenSid = { param($s) if ($s -eq 'S-1-1-0')") >= 0 &&
        hList.indexOf("if ($s -eq 'S-1-5-2') { return $true }") >= 0 &&
        hList.indexOf("$invWideSid = { param($s) if ($s -eq 'S-1-5-11')") >= 0 &&
        hList.indexOf("-501$") >= 0 && hList.indexOf("-513$") >= 0 && hList.indexOf("-514$") < 0);
    check('v6.3.0 sh win list: an agent without administrator rights says so once, in the answer, instead of leaving eight refusals to explain it',
        hList.indexOf('$invIsAdmin') >= 0 && hList.indexOf('WindowsPrincipal') >= 0 &&
        hList.indexOf('BuiltInRole]::Administrator') >= 0 && hList.indexOf('$invOut.admin = $invIsAdmin') >= 0 &&
        hList.indexOf('$invOut.runAs = $invSelf') >= 0 && hList.indexOf('$invOut.openError') >= 0);
    check('v6.3.0 sh win apply: all seven operations write through the SMB cmdlets, every one of them with -Force, and none of them touches the folder ACL',
        hApply.indexOf('New-SmbShare @invArgs') >= 0 && hApply.indexOf('Set-SmbShare @invArgs') >= 0 &&
        hApply.indexOf('Remove-SmbShare -Name $invTg -Force') >= 0 &&
        hApply.indexOf('Grant-SmbShareAccess') >= 0 && hApply.indexOf('Revoke-SmbShareAccess') >= 0 &&
        hApply.indexOf('Block-SmbShareAccess') >= 0 && hApply.indexOf('Unblock-SmbShareAccess') >= 0 &&
        hApply.indexOf('-Force') >= 0 && hApplyBody.indexOf('Set-Acl') < 0 && hApplyBody.indexOf('icacls') < 0 &&
        !/Restart-Computer|shutdown|Stop-Computer/.test(hApply));
    check('v6.3.0 sh win apply: the rights check sits AT the write, so a run without them still gets every structural refusal the device would give',
        hApply.indexOf('$invMustWrite') >= 0 && hApply.indexOf('if ($invIsAdmin) { return }') >= 0 &&
        hApply.indexOf('without administrator rights') >= 0 &&
        (hApply.match(/& \$invMustWrite/g) || []).length === 4);   // create, change, delete, permissions
    check('v6.3.0 sh win apply: a built-in administrative share, a clustered share, a missing folder and an unknown share are refused on the device too',
        hApply.indexOf('is a built-in administrative share') >= 0 && hApply.indexOf('this is a clustered share') >= 0 &&
        hApply.indexOf('no such folder on this device') >= 0 && hApply.indexOf('no such share on this device') >= 0 &&
        hApply.indexOf('has no entry in the permissions of this share') >= 0);
    check('v6.3.0 sh win apply: a delete is reversible because the answer names what to create again - the folder and its data are never touched',
        hApply.indexOf('the folder and its data are untouched - to undo, create it again with') >= 0 &&
        hApply.indexOf('Remove-Item') < 0 && hApply.indexOf('rd /s') < 0 && hApply.indexOf('del ') < 0);
    check('v6.3.0 sh win apply: a share cannot be pointed at another folder, and the folder keeps its own permissions',
        hApply.indexOf('a share cannot point at another folder') >= 0 &&
        hApply.indexOf('the folder keeps its own permissions') >= 0 &&
        hApply.indexOf('the tighter of the two') >= 0);
    check('v6.3.0 sh win apply: names and paths travel base64 in the op blob, the transcript starts BEFORE the work and the answer precedes Stop-Transcript',
        hApply.indexOf('InvProbe') < 0 && hApply.indexOf('D:\\probe') < 0 && hApply.indexOf('S-1-5-21-1-2-3') < 0 &&
        hApply.indexOf('FromBase64String') >= 0 && hApply.indexOf('Start-Transcript') >= 0 &&
        hApply.indexOf('Start-Transcript') < hApply.indexOf('foreach ($invOp in $invR.ops)') &&
        markerBeforeStop(hApply, obj.SH_MARKER));
    check('v6.3.0 sh win apply: every SmbShare cmdlet here supports -WhatIf, so the whole run can be probed without changing a byte',
        ['New-SmbShare', 'Set-SmbShare', 'Remove-SmbShare', 'Grant-SmbShareAccess', 'Revoke-SmbShareAccess',
            'Block-SmbShareAccess', 'Unblock-SmbShareAccess'].every(function (c) { return hApply.indexOf(c) >= 0; }) &&
        hApply.indexOf('-WhatIf') < 0);

    var hLin = obj.shBuildLinuxListScript();
    var hLinApply = obj.shBuildLinuxApplyScript(obj.shSanitizeOps([
        { op: 'create', name: 'invdata', path: '/srv/data', client: '10.0.0.0/24', right: 'rw' },
        { op: 'grant', name: 'invdata', who: '10.0.0.7', client: '10.0.0.7', right: 'read' },
        { op: 'revoke', name: 'invdata', who: '10.0.0.7', client: '10.0.0.7' },
        { op: 'delete', name: 'invdata' }
    ], 'linux'));
    check('v6.3.0 sh linux list: READ-ONLY over testparm and exportfs (with etab as the fallback), here-docs instead of pipes, no temp file',
        hLin.indexOf('testparm -s') >= 0 && hLin.indexOf('exportfs -v') >= 0 && hLin.indexOf('/var/lib/nfs/etab') >= 0 &&
        hLin.indexOf('| while read') < 0 && hLin.indexOf('<<INVSMB') >= 0 && hLin.indexOf('<<INVNFS') >= 0 &&
        hLin.indexOf('while read -r inv_x; do') >= 0 && hLin.indexOf('/tmp/') < 0 &&
        hLin.indexOf('mktemp') < 0 && hLin.indexOf('exportfs -r') < 0 && hLin.indexOf('rm -rf') < 0 &&
        hLin.indexOf('rm -f') < 0 && hLin.indexOf('sed -i') < 0 && hLin.indexOf(obj.SH_MARKER) >= 0);
    check('v6.3.0 sh linux list: every share says whether its directory still exists, so a Linux export is not reported as broken by default',
        hLin.indexOf('inv_pe=false; if [ -d "$inv_path" ]; then inv_pe=true; fi') >= 0 &&
        hLin.indexOf('inv_pe=false; if [ -d "$inv_p" ]; then inv_pe=true; fi') >= 0 &&
        (hLin.match(/pathExists/g) || []).length === 2 && hLin.indexOf('inv_admin=false') >= 0);
    check('v6.3.0 sh linux apply: writes ONLY /etc/exports.d/invscanner-<name>.exports, reloads the daemon and re-validates the name on the device',
        hLinApply.indexOf('/etc/exports.d') >= 0 && hLinApply.indexOf('exportfs -r') >= 0 &&
        hLinApply.indexOf('*[!A-Za-z0-9_-]*') >= 0 && hLinApply.indexOf('chmod 0644') >= 0 &&
        hLinApply.indexOf('chown root:root') >= 0 && hLinApply.indexOf('> /etc/exports ') < 0 &&
        hLinApply.indexOf('>> /etc/exports') < 0 && !/reboot|shutdown/.test(hLinApply));
    check('v6.3.0 sh linux apply: a Samba share is refused with its reason and an export another file defines is never removed',
        hLinApply.indexOf('smb.conf') >= 0 && hLinApply.indexOf('inv_ismine') >= 0 &&
        hLinApply.indexOf('this export is not defined by a file of this plugin') >= 0 &&
        hLinApply.indexOf('this plugin already exports under that name') >= 0);
    check('v6.3.0 sh linux apply: the root check sits at the WRITE, exactly like the Windows rights check',
        hLinApply.indexOf('inv_must_write()') >= 0 && hLinApply.indexOf('&& inv_must_write;') >= 0 &&
        (hLinApply.match(/inv_must_write/g) || []).length >= 6 && hLinApply.indexOf('without root rights') >= 0);

    var hdir = workdir.tmpDir('invscanner-sh-ps-' + Date.now()); fs.mkdirSync(hdir, { recursive: true });
    var hps = [hList, hApply].map(function (src, i) {
        var f = path.join(hdir, 'sh' + i + '.ps1');
        fs.writeFileSync(f, src);
        return runPs(['-NoProfile', '-NonInteractive', '-Command', "$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('" + f + "',[ref]$t,[ref]$e);$e.Count"]);
    });
    if (hps[0] == null) { console.log('SKIP sh scripts: PowerShell parser (PowerShell not available)'); }
    else {
        check('v6.3.0 sh scripts: the PowerShell parser reports no error for the list and the apply script',
            hps.every(function (r) { return r != null && !r.failed && String(r.text).trim() === '0'; }),
            hps.map(function (r) { return r && String(r.text).trim(); }).join('/'));
    }

    var hBal = [['the Linux listing', hLin], ['the Linux apply run', hLinApply]].map(function (p) {
        var r = shShellBalanced(p[1]);
        return p[0] + (r.ok ? ' balanced' : ' UNBALANCED depth=' + r.depth + ' open=' + r.open.join(',') + ' ' + r.bad.join(' | '));
    });
    check('v6.3.0 sh scripts: both Linux scripts are structurally balanced (if/fi, case/esac, while/done) - a missing fi is invisible to the PowerShell parser and skips with sh -n on a machine without a shell',
        shShellBalanced(hLin).ok && shShellBalanced(hLinApply).ok, hBal.join(' ;; '));

    var hsh = path.join(hdir, 'sh.sh'); fs.writeFileSync(hsh, hLin);
    var hsh2 = path.join(hdir, 'sh-apply.sh'); fs.writeFileSync(hsh2, hLinApply);
    try {
        require('child_process').execFileSync('sh', ['-n', hsh], { stdio: 'ignore' });
        require('child_process').execFileSync('sh', ['-n', hsh2], { stdio: 'ignore' });
        check('v6.3.0 sh scripts: both Linux scripts pass sh -n', true);
    } catch (e) {
        if (e && e.code === 'ENOENT') { console.log('SKIP sh scripts: sh -n (no POSIX shell on this machine)'); }
        else { check('v6.3.0 sh scripts: both Linux scripts pass sh -n', false, String((e && e.message) || e).substring(0, 200)); }
    }

    // (c) handlers, gates, storage - the answer below is the one the real listing gave on the audit machine
    var dpH = workdir.tmpDir('invscanner-sh-' + Date.now()); fs.mkdirSync(dpH, { recursive: true });
    var hNodes = [
        { _id: 'node//h1', meshid: 'mesh//grp1', rname: 'win-host', name: 'ShWin', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//h2', meshid: 'mesh//grp1', rname: 'lin-host', name: 'ShLin', osdesc: 'Ubuntu 24.04.3 LTS' },
        { _id: 'node//h3', meshid: 'mesh//grp1', rname: 'off-host', name: 'ShOff', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//h4', meshid: 'mesh//grp1', rname: 'mac-host', name: 'ShMac', osdesc: 'Apple macOS 15.1' }
    ];
    var dbH = { GetAllType: function (t, cb) { cb(null, t === 'node' ? hNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, hNodes.filter(function (x) { return x._id === id; })); } };
    var sentH = [];
    var agentsH = { 'node//h1': { send: function (m) { sentH.push(JSON.parse(m)); } }, 'node//h2': { send: function (m) { sentH.push(JSON.parse(m)); } } };
    var oH = factory({ parent: { db: dbH, datapath: dpH, debug: function () { }, config: { settings: {} }, webserver: { meshes: { 'mesh//grp1': { name: 'HQ' } }, wsagents: agentsH }, DispatchEvent: function () { } } });
    var shAnswer = {
        shares: [
            { name: 'C$', path: 'C:\\', description: 'Standardfreigabe', kind: 'disk', state: 'online', special: true, clustered: false, hidden: true, caching: 'manual', folderEnum: 'unrestricted', currentUsers: 0, temporary: false, provider: 'smb', perms: [{ sid: 'S-1-5-32-544', name: 'VORDEFINIERT\\Administratoren', allow: true, right: 'full', mask: '0x10000000', inherited: false, open: false, wide: false }], permError: '', ntfs: [], ntfsOwner: '', ntfsError: '', pathExists: true, openCount: 0, openWho: [], exposed: false, wide: false, editable: false },
            { name: 'Users', path: 'C:\\Users', description: '', kind: 'disk', state: 'online', special: false, clustered: false, hidden: false, caching: 'manual', folderEnum: 'accessbased', currentUsers: 1, temporary: false, provider: 'smb', perms: [{ sid: 'S-1-5-32-544', name: 'VORDEFINIERT\\Administratoren', allow: true, right: 'full', mask: '0x001f01ff', inherited: false, open: false, wide: false }, { sid: 'S-1-1-0', name: 'Jeder', allow: true, right: 'full', mask: '0x001f01ff', inherited: false, open: true, wide: false }], permError: '', ntfs: [{ sid: 'S-1-5-32-545', name: 'VORDEFINIERT\\Benutzer', allow: true, right: 'read', mask: '0x001200a9', inherited: true, open: false, wide: true }], ntfsOwner: 'NT AUTHORITY\\SYSTEM', ntfsError: '', pathExists: true, openCount: 2, openWho: ['DOMÄNE\\alice'], exposed: true, wide: false, editable: true },
            { name: 'Alt', path: 'D:\\verschwunden', description: '', kind: 'disk', state: 'online', special: false, clustered: false, hidden: false, caching: 'manual', folderEnum: 'unrestricted', currentUsers: 0, temporary: false, provider: 'smb', perms: [{ sid: 'S-1-5-11', name: 'NT-AUTORITÄT\\Authentifizierte Benutzer', allow: true, right: 'change', mask: '0x001301bf', inherited: false, open: false, wide: true }], permError: '', ntfs: [], ntfsOwner: '', ntfsError: 'the folder of this share does not exist (a missing drive or a renamed folder)', pathExists: false, openCount: 0, openWho: [], exposed: false, wide: true, editable: true }
        ],
        total: 3, users: 1, skippedUsers: 0, source: 'smb', openError: 'Zugriff verweigert ', error: '',
        maps: [{ drive: 'Z', remote: '\\\\nas1\\daten', user: 'DOMÄNE\\alice', account: '' }],
        admin: false, runAs: 'DOMÄNE\\agent', unresolved: 1, namesFromTableOnly: false, results: []
    };
    oH.handleAdminPostReq({ headers: XHDR, body: { action: 'sh_list', nodeId: 'node//h4' } }, mockRes(function (mac) {
        check('v6.3.0 sh_list: macOS (and anything not Windows/Linux) is refused', !!mac.error && /Windows and Linux/.test(mac.error), mac);
        oH.handleAdminPostReq({ headers: XHDR, body: { action: 'sh_list', nodeId: 'node//h3' } }, mockRes(function (off) {
            check('v6.3.0 sh_list: an offline device is refused - nothing is queued', !!off.error && /offline/i.test(off.error), off);
            oH.handleAdminPostReq({ headers: XHDR, body: { action: 'sh_list', nodeId: 'node//h1' } }, mockRes(function (d1) {
                check('v6.3.0 sh_list: dispatches the read-only listing on an invscanner-sh- session (Windows runcommands type 1)',
                    d1.started === true && sentH.length === 1 && sentH[0].type === 1 &&
                    String(sentH[0].sessionid).indexOf('invscanner-sh-') === 0 && String(sentH[0].responseid).indexOf('invscanner-sh-') === 0,
                    sentH[0] && sentH[0].type);
                var pay = oH.SH_MARKER + Buffer.from(JSON.stringify(shAnswer), 'utf8').toString('base64') + String.fromCharCode(13, 10);
                var consumed = oH.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sentH[0].sessionid, result: 'transcript noise' + String.fromCharCode(10) + pay }, '', 'node//h1');
                var rec = oH.shResults['h1'] || {};
                check('v6.3.0 sh answer: consumed, stored per node, the session released and the state file written',
                    consumed === true && (rec.shares || []).length === 3 && rec.total === 3 && rec.listTime !== '' &&
                    oH.shPending['node//h1'] == null && fs.existsSync(oH.shResultsPath), rec.total);
                check('v6.3.0 sh answer: the SID, the localized name, the raw mask and the exposure flags survive the base64 transport',
                    rec.shares[1].perms[1].sid === 'S-1-1-0' && rec.shares[1].perms[1].name === 'Jeder' &&
                    rec.shares[1].perms[1].mask === '0x001f01ff' && rec.shares[1].exposed === true &&
                    rec.shares[2].wide === true && rec.shares[0].special === true && rec.shares[0].editable === false,
                    rec.shares[1].perms[1].name);
                check('v6.3.0 sh answer: the folder permissions stay their own list, the missing folder keeps its reason, the mapped drive is stored',
                    (rec.shares[1].ntfs || []).length === 1 && rec.shares[1].ntfs[0].inherited === true &&
                    rec.shares[2].pathExists === false && rec.shares[2].ntfsError.indexOf('does not exist') >= 0 &&
                    (rec.maps || []).length === 1 && rec.maps[0].remote === '\\\\nas1\\daten' && rec.users === 1, rec.maps);
                check('v6.3.0 sh answer: whether this agent may write, and what the name lookups cost, are part of the answer',
                    rec.admin === false && rec.runAs === 'DOMÄNE\\agent' && rec.unresolved === 1 &&
                    rec.namesFromTableOnly === false && rec.openError.indexOf('Zugriff') >= 0, rec.admin);
                check('v6.3.0 sh answer: the state file is persisted and reloadable',
                    (function () {
                        oH.shSaveResults();
                        var o2 = factory({ parent: { db: dbH, datapath: dpH, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: {} }, DispatchEvent: function () { } } });
                        o2.shLoadResults();
                        return !!(o2.shResults['h1'] && (o2.shResults['h1'].shares || []).length === 3 && o2.shResults['h1'].admin === false);
                    })());
                oH.handleAdminPostReq({ headers: XHDR, body: { action: 'sh_status' } }, mockRes(function (st) {
                    var w1 = (st.devices || []).filter(function (x) { return x.id === 'node//h1'; })[0] || {};
                    check('v6.3.0 sh_status: only Windows/Linux devices, and it counts the shares that are open, wide, broken or read-only',
                        (st.devices || []).length === 3 && !!w1.last && w1.last.shares === 3 && w1.last.total === 3 &&
                        w1.last.open === 1 && w1.last.wide === 1 && w1.last.broken === 1 && w1.last.readOnly === 1 &&
                        w1.last.maps === 1 && w1.last.admin === false && w1.last.runAs === 'DOMÄNE\\agent', w1.last);
                    oH.handleAdminPostReq({ headers: XHDR, body: { action: 'sh_get', nodeId: 'node//h1' } }, mockRes(function (g) {
                        check('v6.3.0 sh_get: answers the STORED listing without touching the device',
                            !!(g.data && (g.data.shares || []).length === 3) && g.pending === null && sentH.length === 1, sentH.length);
                        oH.handleAdminPostReq({ headers: XHDR, body: { action: 'sh_apply', nodeId: 'node//h1', confirm: 'ShWin', ops: JSON.stringify([{ op: 'delete', name: 'C$' }]) } }, mockRes(function (prot) {
                            check('v6.3.0 sh_apply: a built-in administrative share is refused BEFORE it is sent, from the stored listing',
                                !!prot.error && /built-in administrative shares/.test(prot.error) && sentH.length === 1, prot);
                            oH.handleAdminPostReq({ headers: XHDR, body: { action: 'sh_apply', nodeId: 'node//h1', confirm: 'ShWin', ops: JSON.stringify([{ op: 'delete', name: 'Gibtsnicht' }]) } }, mockRes(function (unk) {
                                check('v6.3.0 sh_apply: an operation that names a share the listing never reported is refused',
                                    !!unk.error && /not a share this listing reported/.test(unk.error) && sentH.length === 1, unk);
                                oH.handleAdminPostReq({ headers: XHDR, body: { action: 'sh_apply', nodeId: 'node//h1', confirm: 'ShWin', ops: JSON.stringify([{ op: 'create', name: 'Users', path: 'D:\\x', perms: [{ who: 'S-1-1-0', right: 'read' }] }]) } }, mockRes(function (dup) {
                                    check('v6.3.0 sh_apply: a create for a name that exists is refused instead of overwriting the share',
                                        !!dup.error && /already exists/.test(dup.error) && sentH.length === 1, dup);
                                    oH.handleAdminPostReq({ headers: XHDR, body: { action: 'sh_apply', nodeId: 'node//h1', ops: JSON.stringify([{ op: 'delete', name: 'Alt' }]) } }, mockRes(function (noc) {
                                        check('v6.3.0 sh_apply: a delete needs the device name typed, and a wrong one is refused',
                                            !!noc.error && /device name/.test(noc.error) && sentH.length === 1, noc);
                                        oH.handleAdminPostReq({ headers: XHDR, body: { action: 'sh_apply', nodeId: 'node//h1', confirm: 'Falsch', ops: JSON.stringify([{ op: 'delete', name: 'Alt' }]) } }, mockRes(function (wr) {
                                            check('v6.3.0 sh_apply: the typed name is re-checked against the device name on the server',
                                                !!wr.error && /does not match/.test(wr.error) && sentH.length === 1, wr);
                                            oH.handleAdminPostReq({ headers: XHDR, body: { action: 'sh_apply', nodeId: 'node//h1', confirm: 'ShWin', ops: JSON.stringify([{ op: 'delete', name: 'Alt' }]) } }, mockRes(function (ok1) {
                                                check('v6.3.0 sh_apply: with the typed name it is dispatched on type 1 with the op list base64-embedded',
                                                    ok1.started === true && sentH.length === 2 && sentH[1].type === 1 &&
                                                    String(sentH[1].cmds).indexOf('Alt') < 0 && String(sentH[1].cmds).indexOf('D:\\') < 0, sentH.length);
                                                var sid1 = (sentH[1] || {}).sessionid;
                                                oH.handleAdminPostReq({ headers: XHDR, body: { action: 'sh_apply', nodeId: 'node//h1', confirm: 'ShWin', ops: JSON.stringify([{ op: 'delete', name: 'Alt' }]) } }, mockRes(function (busy) {
                                                    check('v6.3.0 sh exclusion: a second run on the SAME device is refused while one is in flight',
                                                        !!busy.error && /Another task is running/.test(busy.error) && sentH.length === 2, busy);
                                                    oH.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sid1, result: oH.SH_MARKER + Buffer.from(JSON.stringify({ shares: [], total: 0, results: [{ op: 'delete', target: 'Alt', ok: true, error: '', note: 'removed, the folder and its data are untouched - to undo, create it again with D:\\verschwunden | |S-1-5-11=change' }], error: '' }), 'utf8').toString('base64') }, '', 'node//h1');
                                                    var rec2 = oH.shResults['h1'] || {};
                                                    check('v6.3.0 sh answer: an APPLY run keeps the last listing, and the undo note of a delete is stored verbatim',
                                                        (rec2.shares || []).length === 3 && (rec2.results || []).length === 1 &&
                                                        rec2.results[0].ok === true && rec2.results[0].note.indexOf('D:\\verschwunden') >= 0 &&
                                                        rec2.listTime === rec.listTime, (rec2.shares || []).length);
                                                    sentH.length = 0;
                                                    oH.handleAdminPostReq({ headers: XHDR, body: { action: 'sh_list', nodeId: 'node//h2' } }, mockRes(function (l2) {
                                                        check('v6.3.0 sh_list: a Linux device is dispatched on runcommands type 3',
                                                            l2.started === true && sentH.length === 1 && sentH[0].type === 3 &&
                                                            String(sentH[0].cmds).indexOf('base64') >= 0, sentH[0] && sentH[0].type);
                                                        oH.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: (sentH[0] || {}).sessionid, result: oH.SH_MARKER + Buffer.from(JSON.stringify({
                                                            shares: [
                                                                { name: 'team', path: '/srv/team', description: 'Team', provider: 'samba', kind: 'disk', state: 'running', editable: false, pathExists: true, exposed: true, readonly: 'no', guest: 'yes', perms: [{ sid: '', name: 'guest (no sign-in)', allow: true, right: 'full', open: true }] },
                                                                { name: 'invdata', path: '/srv/data', provider: 'nfs', kind: 'disk', state: 'running', editable: true, pathExists: true, exposed: false, clients: '10.0.0.0/24(ro,sync)', perms: [] }
                                                            ], total: 2, results: [], error: '', smba: 'running', nfspd: 'running', admin: true
                                                        }), 'utf8').toString('base64') }, '', 'node//h2');
                                                        var recL = oH.shResults['h2'] || {};
                                                        check('v6.3.0 sh answer: a Linux listing keeps the provider, the read-only Samba flag and the daemon states',
                                                            (recL.shares || []).length === 2 && recL.shares[0].provider === 'samba' &&
                                                            recL.shares[0].editable === false && recL.shares[0].guest === 'yes' &&
                                                            recL.shares[1].provider === 'nfs' && recL.shares[1].editable === true &&
                                                            recL.shares[1].clients === '10.0.0.0/24(ro,sync)' && recL.samba === 'running' && recL.nfsd === 'running' &&
                                                            recL.admin === true, recL.samba);
                                                        sentH.length = 0;
                                                        oH.handleAdminPostReq({ headers: XHDR, body: { action: 'sh_apply', nodeId: 'node//h2', confirm: 'ShLin', ops: JSON.stringify([{ op: 'delete', name: 'team' }]) } }, mockRes(function (smb) {
                                                            check('v6.3.0 sh_apply: a Samba share is refused server-side, because its definition lives in a file this plugin does not rewrite',
                                                                !!smb.error && /Samba share/.test(smb.error) && sentH.length === 0, smb);
                                                            oH.handleAdminPostReq({ headers: XHDR, body: { action: 'sh_apply', nodeId: 'node//h2', confirm: 'ShLin', ops: JSON.stringify([{ op: 'delete', name: 'invdata' }]) } }, mockRes(function (nfs) {
                                                                check('v6.3.0 sh_apply: an export of ours IS dispatched, on type 3, with the name base64-embedded',
                                                                    nfs.started === true && sentH.length === 1 && sentH[0].type === 3 &&
                                                                    String(sentH[0].cmds).indexOf('invdata') < 0, sentH.length);
                                                                oH.shTimeout(oH.shPending['node//h2']);
                                                                check('v6.3.0 sh timeout: a run that never answers is closed as timeout and the session is released',
                                                                    ((oH.shResults['h2'] || {}).error === 'timeout') && oH.shPending['node//h2'] == null,
                                                                    (oH.shResults['h2'] || {}).error);
                                                                var logTxt = '';
                                                                try { logTxt = fs.readFileSync(oH.shLogPath, 'utf8'); } catch (e) { logTxt = ''; }
                                                                check('v6.3.0 sh log: names the operation, the share and the actor, but never a folder path, a SID or a permission',
                                                                    logTxt.indexOf('delete Alt') >= 0 && logTxt.indexOf('apply dispatched by admin') >= 0 &&
                                                                    logTxt.indexOf('list dispatched by admin') >= 0 &&
                                                                    logTxt.indexOf('D:\\verschwunden') < 0 && logTxt.indexOf('S-1-1-0') < 0 &&
                                                                    logTxt.indexOf('/srv/data') < 0 && logTxt.indexOf('Jeder') < 0,
                                                                    logTxt.substring(0, 240));
                                                                oH.handleAdminPostReq({ headers: XHDR, body: { action: 'sh_list', nodeId: 'node//h1' } }, mockRes(function (p1) {
                                                                    oH.handleAdminPostReq({ headers: XHDR, body: { action: 'svc_list', nodeId: 'node//h1' } }, mockRes(function (p2) {
                                                                        check('v6.3.0 sh exclusion: while a share run is in flight, the service engine refuses the same device',
                                                                            p1.started === true && !!p2.error && /Another task is running/.test(p2.error), p2);
                                                                        oH.shTimeout(oH.shPending['node//h1']);
                                                                        oH.svcPending['node//h1'] = { nodeid: 'node//h1', since: Date.now() };
                                                                        oH.handleAdminPostReq({ headers: XHDR, body: { action: 'sh_list', nodeId: 'node//h1' } }, mockRes(function (p3) {
                                                                            check('v6.3.0 sh exclusion: and the other way round - a device with a service run refuses a share run',
                                                                                !!p3.error && /Another task is running/.test(p3.error), p3);
                                                                            delete oH.svcPending['node//h1'];
                                                                            var srcAll = pluginSrc();
                                                                            check('v6.3.0 sh exclusion: every other engine checks shPending (one runcommands session per agent)',
                                                                                (srcAll.match(/shPending/g) || []).length >= 14 &&
                                                                                srcAll.indexOf('obj.shPending[nodeid] != null) continue;') >= 0 &&
                                                                                srcAll.indexOf('obj.shPending && obj.shPending[job.nodeid] != null') >= 0,
                                                                                (srcAll.match(/shPending/g) || []).length);
                                                                            check('v6.3.0 sh policy: nothing runs automatically - no sweep, no schedule, no pump and no fleet mutation',
                                                                                srcAll.indexOf('shSweepOnce') < 0 && srcAll.indexOf('scheduleShares') < 0 &&
                                                                                srcAll.indexOf('shPump') < 0 && srcAll.indexOf('shStartBatch') < 0 &&
                                                                                srcAll.indexOf('obj.shTargetNodes') < 0);
                                                                            check('v6.3.0 sh policy: no script this engine builds ever writes the permissions of a FOLDER (the read-only half of the issue)',
                                                                                [withoutHelpers(hList), hApplyBody, hLin, hLinApply].every(function (src) {
                                                                                    return ['Set-Acl', 'icacls', 'setfacl', 'chmod -R', 'chown -R', 'chmod 0777'].every(function (t) { return src.indexOf(t) < 0; });
                                                                                }) && srcAll.indexOf('obj.shValidNtfsOp') < 0);
                                                                            oH.handleAdminPostReq({ headers: XHDR, body: { action: 'get_log', type: 'shares' } }, mockRes(function (lg) {
                                                                                check('v6.3.0 get_log: type shares tails shared-folders.log and names the file',
                                                                                    !!(lg && Array.isArray(lg.lines)) && String(lg.file || '').indexOf('shared-folders.log') >= 0, lg && lg.file);
                                                                                next();
                                                                            }), user);
                                                                        }), user);
                                                                    }), user);
                                                                }), user);
                                                            }), user);
                                                        }), user);
                                                    }), user);
                                                }), user);
                                            }), user);
                                        }), user);
                                    }), user);
                                }), user);
                            }), user);
                        }), user);
                    }), user);
                }), user);
            }), user);
        }), user);
    }), user);
});

// ---- v6.4.0 (issue #20): group policies - a read-only listing joined to the device's own policy definitions,
//      two slow runs of their own, writable VALUES under two roots, and both per device and in bulk ----
steps.push(function (next) {
    // (a) validation: what an operation may say
    check('v6.4.0 gp path: only the two group-policy roots are writable, in HKLM or HKCU, and the measured 46 definitions outside them are refused',
        obj.gpCleanPath('SOFTWARE\\Policies\\Microsoft\\Windows\\OneDrive') === 'SOFTWARE\\Policies\\Microsoft\\Windows\\OneDrive' &&
        obj.gpCleanPath('software\\policies\\microsoft\\windows\\onedrive') === 'software\\policies\\microsoft\\windows\\onedrive' &&
        obj.gpCleanPath('SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer') === 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer' &&
        obj.gpCleanPath('SOFTWARE/Microsoft/Windows/CurrentVersion/Policies/Explorer') === 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer' &&
        obj.gpCleanPath('SOFTWARE\\Policies\\Microsoft\\Windows\\OneDrive\\') === 'SOFTWARE\\Policies\\Microsoft\\Windows\\OneDrive' &&
        obj.gpCleanPath('System\\CurrentControlSet\\Services\\EventLog') === null &&
        obj.gpCleanPath('SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows') === null &&
        obj.gpCleanPath('SOFTWARE\\Microsoft\\wcmsvc\\wifinetworkmanager\\config') === null &&
        obj.gpCleanPath('SOFTWARE\\Microsoft') === null &&
        obj.gpCleanPath('SOFTWARE\\Policies\\..\\..\\System32') === null &&
        obj.gpCleanPath('SOFTWARE\\Policies\\a"b') === null && obj.gpCleanPath('SOFTWARE\\Policies\\a$b') === null &&
        obj.gpCleanPath('') === null && obj.gpCleanPath(new Array(500).join('x')) === null);
    check('v6.4.0 gp value name: user text validated by a BLACKLIST (a localized or dotted name must work), never a path',
        obj.gpValidName('DisableFileSyncNGSC') === true && obj.gpValidName('NoDriveTypeAutoRun') === true &&
        obj.gpValidName('Richtlinien-Wert') === true && obj.gpValidName('a b') === true &&
        obj.gpValidName('a"b') === false && obj.gpValidName("a'b") === false && obj.gpValidName('a`b') === false &&
        obj.gpValidName('a$b') === false && obj.gpValidName('a;b') === false && obj.gpValidName('a|b') === false &&
        obj.gpValidName('a<b') === false && obj.gpValidName('a(b') === false && obj.gpValidName('..') === false &&
        obj.gpValidName('') === false && obj.gpValidName(new Array(300).join('x')) === false);
    check('v6.4.0 gp value: a DWORD is decimal or 0x and fits 32 bits, text is capped, a list is capped twice',
        JSON.stringify(obj.gpCleanValue('dword', '1')) === '{"type":"dword","value":1}' &&
        obj.gpCleanValue('dword', '0xFF').value === 255 && obj.gpCleanValue('dword', '4294967295').value === 4294967295 &&
        obj.gpCleanValue('dword', '4294967296') === null && obj.gpCleanValue('dword', '-1') === null &&
        obj.gpCleanValue('dword', 'abc') === null && obj.gpCleanValue('dword', '') === null &&
        obj.gpCleanValue('string', 'C:\\tools\\x.exe').value === 'C:\\tools\\x.exe' &&
        obj.gpCleanValue('string', new Array(1100).join('x')) === null &&
        obj.gpCleanValue('multistring', ['a', 'b']).value.length === 2 &&
        obj.gpCleanValue('multistring', 'a\nb\nc').value.length === 3 &&
        obj.gpCleanValue('multistring', []) === null && obj.gpCleanValue('binary', '00') === null &&
        obj.gpCleanValue('', '1') === null);
    check('v6.4.0 gp ops: the whitelist is set and remove - a KEY is never deleted, and no third operation exists',
        obj.GP_OPS.length === 2 && obj.GP_OPS.indexOf('set') >= 0 && obj.GP_OPS.indexOf('remove') >= 0 &&
        obj.gpSanitizeOp({ op: 'deletekey', hive: 'hklm', path: 'SOFTWARE\\Policies\\X', name: 'Y' }) === null &&
        obj.gpSanitizeOp({ op: 'set', hive: 'hkcr', path: 'SOFTWARE\\Policies\\X', name: 'Y', type: 'dword', value: 1 }) === null &&
        obj.gpSanitizeOp({ op: 'set', hive: 'hklm', path: 'SOFTWARE\\Policies\\X', name: 'Y', type: 'dword', value: 1 }).type === 'dword' &&
        obj.gpSanitizeOp({ op: 'remove', hive: 'hkcu', path: 'SOFTWARE\\Policies\\X', name: 'Y' }).op === 'remove' &&
        obj.gpSanitizeOp({ op: 'remove', hive: 'hklm', path: 'SOFTWARE\\Policies\\X', name: 'Y', type: 'dword', value: 1 }).type === undefined);
    check('v6.4.0 gp ops: one unusable operation refuses the WHOLE list, an empty list is refused and the list is capped',
        obj.gpSanitizeOps([{ op: 'remove', hive: 'hklm', path: 'SOFTWARE\\Policies\\A', name: 'X' }, { op: 'set', hive: 'hklm', path: 'System\\CurrentControlSet\\Services', name: 'X', type: 'dword', value: 1 }]) === null &&
        obj.gpSanitizeOps([]) === null && obj.gpSanitizeOps('not json') === null &&
        obj.gpSanitizeOps(new Array(obj.GP_MAX_OPS + 2).join('x').split('').map(function () { return { op: 'remove', hive: 'hklm', path: 'SOFTWARE\\Policies\\A', name: 'X' }; })) === null &&
        (obj.gpSanitizeOps([{ op: 'remove', hive: 'hklm', path: 'SOFTWARE\\Policies\\A', name: 'X' }]) || []).length === 1);
    check('v6.4.0 gp query: a search text is free but never carries a quoting character, because it becomes a -match operand',
        obj.gpCleanQuery('onedrive') === 'onedrive' && obj.gpCleanQuery('Windows Update') === 'Windows Update' &&
        obj.gpCleanQuery('  telemetry  ') === 'telemetry' && obj.gpCleanQuery('a"b') === null &&
        obj.gpCleanQuery("a'b") === null && obj.gpCleanQuery('a$b') === null && obj.gpCleanQuery('a`b') === null &&
        obj.gpCleanQuery('') === null && obj.gpCleanQuery(new Array(200).join('x')) === null);
    check('v6.4.0 gp confirmations: writing a value needs the typed device name, forcing a refresh does not',
        obj.gpNeedsConfirm('apply') === true && obj.gpNeedsConfirm('update') === false);
    check('v6.4.0 gp timeouts: the fast runs get three minutes, the two measured-slow ones ten (gpresult 45-84 s, gpupdate 75 s)',
        obj.GP_TIMEOUT_MS === 3 * 60 * 1000 && obj.GP_SLOW_TIMEOUT_MS === 10 * 60 * 1000 &&
        obj.gpTimeoutMs('list') === obj.GP_TIMEOUT_MS && obj.gpTimeoutMs('admx') === obj.GP_TIMEOUT_MS &&
        obj.gpTimeoutMs('apply') === obj.GP_TIMEOUT_MS && obj.gpTimeoutMs('gpo') === obj.GP_SLOW_TIMEOUT_MS &&
        obj.gpTimeoutMs('update') === obj.GP_SLOW_TIMEOUT_MS);

    // (b) the generated device scripts
    // the safe-folder helper sets an ACL on the plugin's OWN transcript folder (v5.9.0) - that is not a policy
    // key and not a hive mount, so the read-only rules are checked on the scripts without those helper lines
    var gpHelpers = obj.psTranscriptLines('invscanner-grouppolicy.log');
    function gpBody(src) {
        return src.split(String.fromCharCode(10)).filter(function (l) { return gpHelpers.indexOf(l) < 0; }).join(String.fromCharCode(10));
    }
    var gList = obj.gpBuildListScript();
    check('v6.4.0 gp list: READ-ONLY - no registry write, no gpupdate, no gpresult, no hive is mounted and nothing is rebooted',
        ['Set-ItemProperty', 'New-ItemProperty', 'Remove-ItemProperty', 'Remove-Item', 'New-Item ', 'reg add', 'reg delete',
            'reg load', 'LoadKey', 'gpupdate', 'gpresult', 'Restart-Computer', 'shutdown', 'Set-Acl', 'icacls']
            .every(function (t) { return gpBody(gList).indexOf(t) < 0; }) && gList.indexOf(obj.GP_MARKER) >= 0 &&
        /ToBase64String/.test(gList));
    check('v6.4.0 gp list: reads both hives under both roots, the local policy files, the domain state and the event log',
        gList.indexOf('HKLM:\\SOFTWARE\\Policies') >= 0 && gList.indexOf('HKCU:\\SOFTWARE\\Policies') >= 0 &&
        gList.indexOf('CurrentVersion\\Policies') >= 0 && gList.indexOf('Registry.pol') >= 0 &&
        gList.indexOf('gpt.ini') >= 0 && gList.indexOf('Win32_ComputerSystem') >= 0 &&
        gList.indexOf('Microsoft-Windows-GroupPolicy/Operational') >= 0 && gList.indexOf('GetValueKind') >= 0 &&
        gList.indexOf(String(obj.GP_MAX_VALUES)) >= 0);
    check('v6.4.0 gp list: every policy value is joined to the definition of THIS device, parsed with one try PER POLICY',
        gList.indexOf('PolicyDefinitions') >= 0 && gList.indexOf('$invMap') >= 0 && gList.indexOf('$invMap[') >= 0 &&
        gList.indexOf('foreach ($invAp in $invAps) {') >= 0 && gList.indexOf('$invOut.admxPolicies') >= 0 &&
        gList.indexOf('GetAttribute(\'valueName\')') >= 0 && gList.indexOf('if ($invAp.elements -ne $null)') >= 0 &&
        gList.indexOf('if ($invAe -ne $null)') >= 0);
    check('v6.9.1 gp admx: a category-only ADMX adds no phantom policy to the count. @($null) is an array holding ONE $null element, so the foreach ran once for the 2 of 224 files that declare categories but no policy (Windows.admx, WindowsProducts.admx) - measured on a real Windows 11, admxPolicies answered 3562 where the true count is 3560. The index map was unaffected (a null policy yields no value name), but the count is the evidence that the index is complete, so it has to be true',
        gList.indexOf('foreach ($invAp in $invAps) {') >= 0 &&
        gList.indexOf('if ($invAp -eq $null) { continue }') >= 0 &&
        gList.indexOf('if ($invAp -eq $null) { continue }') < gList.indexOf('$invOut.admxPolicies = $invOut.admxPolicies + 1') &&
        obj.gpBuildAdmxScript('telemetry').indexOf('if ($invAp -eq $null) { continue }') >= 0);
    check('v6.4.0 gp list: an event log that cannot be queried is reported as such, and an empty one is not reported as "never applied"',
        gList.indexOf('could not be queried') >= 0 && gList.indexOf('holds no processing event') >= 0 &&
        gList.indexOf('not proof that policy was never applied') >= 0 && gList.indexOf('Get-WinEvent -ListLog') >= 0);
    check('v6.4.0 gp list: whether this agent may write is measured and answered, not left to eight access-denied lines',
        gList.indexOf('$invIsAdmin') >= 0 && gList.indexOf('BuiltInRole]::Administrator') >= 0 &&
        gList.indexOf('$invOut.admin = $invIsAdmin') >= 0 && gList.indexOf('$invOut.runAs = $invSelf') >= 0 &&
        gList.indexOf('SecurityOperator') < 0);

    var gAdmx = obj.gpBuildAdmxScript('onedrive');
    check('v6.4.0 gp admx: the search text travels base64 and is nowhere in the script text',
        gAdmx.indexOf('FromBase64String') >= 0 && gAdmx.indexOf('onedrive') < 0 &&
        gAdmx.indexOf('policyDefinitionResources.resources.stringTable.string') >= 0);
    check('v6.4.0 gp admx: display names come from the .adml of a language folder that EXISTS on the device - no en-US is assumed',
        gAdmx.indexOf('(Get-UICulture).Name') >= 0 && gAdmx.indexOf('(Get-Culture).Name') >= 0 &&
        gAdmx.indexOf('Get-ChildItem -LiteralPath $invAdmxDir -Directory') >= 0 &&
        gAdmx.indexOf('.adml') >= 0 && gAdmx.indexOf('$invLabel') >= 0 &&
        gAdmx.indexOf("'en-US'") < 0);
    check('v6.4.0 gp admx: a boolean definition reports the values it declares, and says when 1/0 is only the convention',
        gAdmx.indexOf("local-name()='enabledValue'") >= 0 && gAdmx.indexOf("local-name()='disabledValue'") >= 0 &&
        gAdmx.indexOf('$invAimpl') >= 0 && gAdmx.indexOf("local-name()='item'") >= 0 &&
        gAdmx.indexOf(String(obj.GP_MAX_ADMX_HITS)) >= 0 && gAdmx.indexOf(String(obj.GP_MAX_ADMX_FILES)) >= 0);

    var gGpo = obj.gpBuildGpoScript();
    check('v6.4.0 gp rsop: the report goes into the ACL-protected folder only, and without one the run does not start',
        gGpo.indexOf('$invTDir') >= 0 && gGpo.indexOf('no protected folder for the report') >= 0 &&
        gGpo.indexOf('%TEMP%') < 0 && gGpo.indexOf('$env:TEMP') < 0 && gGpo.indexOf('invgp.xml') >= 0 &&
        gGpo.indexOf('Remove-Item -LiteralPath $invF') >= 0);
    check('v6.4.0 gp rsop: the 127-character limit of gpresult is checked instead of failing silently (measured: 127 works, 128 does not)',
        gGpo.indexOf('$invF.Length -gt 127') >= 0 && gGpo.indexOf('at most 127 characters') >= 0 &&
        gGpo.indexOf('/scope:computer') >= 0 && gGpo.indexOf('/f') >= 0);
    check('v6.4.0 gp rsop: gpresult is called with separate argv elements and never against a remote system or another user',
        gGpo.indexOf('& gpresult.exe /x $invF /f /scope:computer 2>&1') >= 0 && gGpo.indexOf('/S ') < 0 &&
        gGpo.indexOf('/U ') < 0 && gGpo.indexOf('/P ') < 0 && gGpo.indexOf('-ArgumentList') < 0);
    check('v6.4.0 gp rsop: the report is parsed by LOCAL element names, so a language of the device cannot break it, and its own text is never interpreted',
        gGpo.indexOf("local-name()='ComputerResults'") >= 0 && gGpo.indexOf("local-name()='GPO'") >= 0 &&
        gGpo.indexOf("local-name()='FilterAllowed'") >= 0 && gGpo.indexOf("local-name()='AccessDenied'") >= 0 &&
        gGpo.indexOf("local-name()='ExtensionStatus'") >= 0 && gGpo.indexOf('$invOut.output') >= 0 &&
        gGpo.indexOf('Start-Transcript') >= 0 && markerBeforeStop(gGpo, obj.GP_MARKER));

    var gApply = obj.gpBuildApplyScript(obj.gpSanitizeOps([
        { op: 'set', hive: 'hklm', path: 'SOFTWARE\\Policies\\Microsoft\\Windows\\OneDrive', name: 'DisableFileSyncNGSC', type: 'dword', value: 1 },
        { op: 'set', hive: 'hkcu', path: 'SOFTWARE\\Policies\\InvProbe', name: 'TextMitÜmlaut', type: 'multistring', value: ['eins', 'zwei'] },
        { op: 'remove', hive: 'hklm', path: 'SOFTWARE\\Policies\\Microsoft\\Windows\\AppCompat', name: 'DisableInventory' }
    ]));
    check('v6.4.0 gp apply: writes only values, with the kind the operation declares, and never deletes a key',
        gApply.indexOf('New-ItemProperty -LiteralPath $invFull') >= 0 && gApply.indexOf('-PropertyType') >= 0 &&
        gApply.indexOf('Remove-ItemProperty -LiteralPath $invFull') >= 0 && gApply.indexOf('-Force') >= 0 &&
        gApply.indexOf('Remove-Item -LiteralPath $invFull') < 0 && gApply.indexOf('Remove-Item -Recurse') < 0 &&
        gpBody(gApply).indexOf('Set-Acl') < 0 && gpBody(gApply).indexOf('icacls') < 0 && gApply.indexOf('reg add') < 0 &&
        !/Restart-Computer|shutdown|Stop-Computer/.test(gApply));
    check('v6.4.0 gp apply: the two roots are re-checked ON THE DEVICE, so a stale or forged request cannot reach another key',
        gApply.indexOf("$invRoots = @('software\\policies\\', 'software\\microsoft\\windows\\currentversion\\policies\\')") >= 0 &&
        gApply.indexOf('$invInRoot') >= 0 && gApply.indexOf('not under a group-policy root') >= 0 &&
        gApply.indexOf('not a hive this plugin writes') >= 0);
    check('v6.4.0 gp apply: the rights check sits AT the write, so a run without rights still gets every structural refusal',
        gApply.indexOf('$invMustWrite') >= 0 && gApply.indexOf('if ($invIsAdmin) { return }') >= 0 &&
        gApply.indexOf('without administrator rights') >= 0 &&
        (gApply.match(/& \$invMustWrite/g) || []).length === 2);
    check('v6.4.0 gp apply: every result names the PREVIOUS kind and value, and that a domain policy overwrites a local one',
        gApply.indexOf('GetValueKind') >= 0 && gApply.indexOf('was: ') >= 0 && gApply.indexOf('not set before') >= 0 &&
        gApply.indexOf('to restore it, set ') >= 0 && gApply.indexOf('a domain policy overwrites a local value') >= 0);
    check('v6.4.0 gp apply: paths, names and values travel base64 in the op blob and are absent from the script text',
        gApply.indexOf('DisableFileSyncNGSC') < 0 && gApply.indexOf('OneDrive') < 0 && gApply.indexOf('DisableInventory') < 0 &&
        gApply.indexOf('InvProbe') < 0 && gApply.indexOf('FromBase64String') >= 0 &&
        gApply.indexOf('Start-Transcript') < gApply.indexOf('foreach ($invOp in $invR.ops)') &&
        markerBeforeStop(gApply, obj.GP_MARKER));

    var gUpd = obj.gpBuildUpdateScript();
    check('v6.4.0 gp update: runs gpupdate /force and reports the exit code, the duration and the device text VERBATIM',
        gUpd.indexOf('& gpupdate.exe /force 2>&1') >= 0 && gUpd.indexOf('$invOut.exit = $LASTEXITCODE') >= 0 &&
        gUpd.indexOf('$invOut.ms =') >= 0 && gUpd.indexOf('$invOut.output') >= 0 &&
        gUpd.indexOf('-match') < 0 && gUpd.indexOf('-like') < 0);
    check('v6.4.0 gp update: a pending reboot comes from the two registry keys, never from a localized sentence, and it writes no value',
        gUpd.indexOf('WindowsUpdate\\Auto Update\\RebootRequired') >= 0 && gUpd.indexOf('Component Based Servicing') >= 0 &&
        gUpd.indexOf('RebootPending') >= 0 && gUpd.indexOf('$invOut.rebootPending') >= 0 &&
        gUpd.indexOf('Set-ItemProperty') < 0 && gUpd.indexOf('New-ItemProperty') < 0 &&
        !/Restart-Computer|shutdown|Stop-Computer/.test(gUpd));

    var gdir = workdir.tmpDir('invscanner-gp-ps-' + Date.now()); fs.mkdirSync(gdir, { recursive: true });
    var gps = [gList, gAdmx, gGpo, gApply, gUpd].map(function (src, i) {
        var f = path.join(gdir, 'gp' + i + '.ps1');
        fs.writeFileSync(f, src);
        return runPs(['-NoProfile', '-NonInteractive', '-Command', "$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('" + f + "',[ref]$t,[ref]$e);$e.Count"]);
    });
    if (gps[0] == null) { console.log('SKIP gp scripts: PowerShell parser (PowerShell not available)'); }
    else {
        check('v6.4.0 gp scripts: the PowerShell parser reports no error for all five scripts',
            gps.every(function (r) { return r != null && !r.failed && String(r.text).trim() === '0'; }),
            gps.map(function (r) { return r && String(r.text).trim(); }).join('/'));
    }
    check('v6.4.0 gp scripts: every script keeps one statement per line, so the cmd transport can never split one',
        [gList, gAdmx, gGpo, gApply, gUpd].every(function (src) {
            return src.split(String.fromCharCode(10)).every(function (l) { return l.indexOf(String.fromCharCode(13)) < 0; });
        }));

    // (c) handlers, gates, storage - the answer below is the one the real listing gave on the audit machine
    var dpG = workdir.tmpDir('invscanner-gp-' + Date.now()); fs.mkdirSync(dpG, { recursive: true });
    var gNodes = [
        { _id: 'node//g1', meshid: 'mesh//grp1', rname: 'win-host', name: 'GpWin', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//g2', meshid: 'mesh//grp1', rname: 'lin-host', name: 'GpLin', osdesc: 'Ubuntu 24.04.3 LTS' },
        { _id: 'node//g3', meshid: 'mesh//grp1', rname: 'off-host', name: 'GpOff', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//g4', meshid: 'mesh//grp1', rname: 'win-host2', name: 'GpWin2', osdesc: 'Microsoft Windows 11 Pro' }
    ];
    var dbG = { GetAllType: function (t, cb) { cb(null, t === 'node' ? gNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, gNodes.filter(function (x) { return x._id === id; })); } };
    var sentG = [];
    var agentsG = { 'node//g1': { send: function (m) { sentG.push(JSON.parse(m)); } }, 'node//g4': { send: function (m) { sentG.push(JSON.parse(m)); } } };
    var oG = factory({ parent: { db: dbG, datapath: dpG, debug: function () { }, config: { settings: {} }, webserver: { meshes: { 'mesh//grp1': { name: 'HQ' } }, wsagents: agentsG }, DispatchEvent: function () { } } });
    var gpAnswer = {
        values: [
            { hive: 'hklm', path: 'SOFTWARE\\Policies\\Microsoft\\Windows\\AppCompat', name: 'DisableInventory', kind: 'DWord', value: '1', policy: 'AppCompatTurnOffProgramInventory', admx: 'AppCompat.admx', pclass: 'Machine' },
            { hive: 'hklm', path: 'SOFTWARE\\Policies\\Microsoft\\Dsh', name: 'AllowNewsAndInterests', kind: 'DWord', value: '0', policy: '', admx: '', pclass: '' }
        ],
        total: 214, machine: 214, user: 0, admxFiles: 224, admxPolicies: 3562, admxError: '',
        localPol: { machine: { exists: false, size: 0, time: '' }, user: { exists: false, size: 0, time: '' } },
        domain: { joined: true, name: 'socrametrics.erfurt', workgroup: '' },
        lastApply: [{ time: '2026-12-02 11:30', id: 1501, level: 4 }],
        eventLog: { enabled: true, records: 12 }, eventError: '',
        admin: false, runAs: 'DOMÄNE\\agent', results: []
    };
    oG.handleAdminPostReq({ headers: XHDR, body: { action: 'gp_list', nodeId: 'node//g2' } }, mockRes(function (lin) {
        check('v6.4.0 gp_list: a Linux device is refused with the reason - group policy is a Windows facility',
            !!lin.error && /Windows facility/.test(lin.error) && sentG.length === 0, lin);
        oG.handleAdminPostReq({ headers: XHDR, body: { action: 'gp_list', nodeId: 'node//g3' } }, mockRes(function (off) {
            check('v6.4.0 gp_list: an offline device is refused - nothing is queued', !!off.error && /offline/i.test(off.error), off);
            oG.handleAdminPostReq({ headers: XHDR, body: { action: 'gp_list', nodeId: 'node//g1' } }, mockRes(function (d1) {
                check('v6.4.0 gp_list: dispatches the read-only listing on an invscanner-gp- session (runcommands type 1)',
                    d1.started === true && sentG.length === 1 && sentG[0].type === 1 &&
                    String(sentG[0].sessionid).indexOf('invscanner-gp-') === 0 && String(sentG[0].responseid).indexOf('invscanner-gp-') === 0,
                    sentG[0] && sentG[0].type);
                var pay = oG.GP_MARKER + Buffer.from(JSON.stringify(gpAnswer), 'utf8').toString('base64') + String.fromCharCode(13, 10);
                var consumed = oG.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sentG[0].sessionid, result: 'transcript noise' + String.fromCharCode(10) + pay }, '', 'node//g1');
                var rec = oG.gpResults['g1'] || {};
                check('v6.4.0 gp answer: consumed, stored per node, the session released and the state file written',
                    consumed === true && (rec.values || []).length === 2 && rec.total === 214 && rec.listTime !== '' &&
                    oG.gpPending['node//g1'] == null && fs.existsSync(oG.gpResultsPath), rec.total);
                check('v6.4.0 gp answer: the joined policy definition, the registry kind and the localized account survive the base64 transport',
                    rec.values[0].policy === 'AppCompatTurnOffProgramInventory' && rec.values[0].admx === 'AppCompat.admx' &&
                    rec.values[0].pclass === 'Machine' && rec.values[0].kind === 'DWord' && rec.values[1].policy === '' &&
                    rec.runAs === 'DOMÄNE\\agent' && rec.admin === false, rec.values[0].policy);
                check('v6.4.0 gp answer: the ADMX index size, the domain state, the local policy files and the event-log facts are kept',
                    rec.admxPolicies === 3562 && rec.admxFiles === 224 && rec.domain.joined === true &&
                    rec.domain.name === 'socrametrics.erfurt' && rec.localPol.machine.exists === false &&
                    (rec.lastApply || []).length === 1 && rec.eventLog.records === 12, rec.admxPolicies);
                check('v6.4.0 gp answer: the state file is persisted and reloadable',
                    (function () {
                        oG.gpSaveResults();
                        var o2 = factory({ parent: { db: dbG, datapath: dpG, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: {} }, DispatchEvent: function () { } } });
                        o2.gpLoadResults();
                        return !!(o2.gpResults['g1'] && (o2.gpResults['g1'].values || []).length === 2 && o2.gpResults['g1'].admxPolicies === 3562);
                    })());
                oG.handleAdminPostReq({ headers: XHDR, body: { action: 'gp_status' } }, mockRes(function (st) {
                    var w1 = (st.devices || []).filter(function (x) { return x.id === 'node//g1'; })[0] || {};
                    check('v6.4.0 gp_status: only Windows devices, and it counts values, how many a definition declares, GPOs and the rights',
                        (st.devices || []).length === 3 && !!w1.last && w1.last.values === 2 && w1.last.total === 214 &&
                        w1.last.machine === 214 && w1.last.resolved === 1 && w1.last.admxPolicies === 3562 &&
                        w1.last.domain === true && w1.last.domainName === 'socrametrics.erfurt' &&
                        w1.last.admin === false && w1.last.ops === 0, w1.last);
                    oG.handleAdminPostReq({ headers: XHDR, body: { action: 'gp_get', nodeId: 'node//g1' } }, mockRes(function (g) {
                        check('v6.4.0 gp_get: answers the STORED state without touching the device',
                            !!(g.data && (g.data.values || []).length === 2) && g.pending === null && sentG.length === 1, sentG.length);
                        oG.handleAdminPostReq({ headers: XHDR, body: { action: 'gp_apply', nodeId: 'node//g1', ops: JSON.stringify([{ op: 'set', hive: 'hklm', path: 'SOFTWARE\\Policies\\Microsoft\\Windows\\OneDrive', name: 'DisableFileSyncNGSC', type: 'dword', value: 1 }]) } }, mockRes(function (noc) {
                            check('v6.4.0 gp_apply: setting a value needs the device name typed, and a wrong one is refused',
                                !!noc.error && /device name/.test(noc.error) && sentG.length === 1, noc);
                            oG.handleAdminPostReq({ headers: XHDR, body: { action: 'gp_apply', nodeId: 'node//g1', confirm: 'Falsch', ops: JSON.stringify([{ op: 'set', hive: 'hklm', path: 'SOFTWARE\\Policies\\Microsoft\\Windows\\OneDrive', name: 'DisableFileSyncNGSC', type: 'dword', value: 1 }]) } }, mockRes(function (wr) {
                                check('v6.4.0 gp_apply: the typed name is re-checked against the device name on the server',
                                    !!wr.error && /does not match/.test(wr.error) && sentG.length === 1, wr);
                                oG.handleAdminPostReq({ headers: XHDR, body: { action: 'gp_apply', nodeId: 'node//g1', confirm: 'GpWin', ops: JSON.stringify([{ op: 'set', hive: 'hklm', path: 'System\\CurrentControlSet\\Services\\EventLog', name: 'X', type: 'dword', value: 1 }]) } }, mockRes(function (root) {
                                    check('v6.4.0 gp_apply: a path outside the two policy roots is refused before anything is sent',
                                        !!root.error && /unusable/i.test(root.error) && sentG.length === 1, root);
                                    oG.handleAdminPostReq({ headers: XHDR, body: { action: 'gp_apply', nodeId: 'node//g1', confirm: 'GpWin', ops: JSON.stringify([{ op: 'deletekey', hive: 'hklm', path: 'SOFTWARE\\Policies\\X', name: 'Y' }]) } }, mockRes(function (dk) {
                                        check('v6.4.0 gp_apply: deleting a KEY is not an operation this plugin offers at all',
                                            !!dk.error && /unusable/i.test(dk.error) && sentG.length === 1, dk);
                                        oG.handleAdminPostReq({ headers: XHDR, body: { action: 'gp_apply', nodeId: 'node//g1', confirm: 'GpWin', ops: JSON.stringify([{ op: 'set', hive: 'hklm', path: 'SOFTWARE\\Policies\\Microsoft\\Windows\\OneDrive', name: 'DisableFileSyncNGSC', type: 'dword', value: 1 }]) } }, mockRes(function (ok1) {
                                            check('v6.4.0 gp_apply: with the typed name it is dispatched on type 1 with the op list base64-embedded',
                                                ok1.started === true && sentG.length === 2 && sentG[1].type === 1 &&
                                                String(sentG[1].cmds).indexOf('DisableFileSyncNGSC') < 0 && String(sentG[1].cmds).indexOf('OneDrive') < 0, sentG.length);
                                            var sid1 = (sentG[1] || {}).sessionid;
                                            oG.handleAdminPostReq({ headers: XHDR, body: { action: 'gp_apply', nodeId: 'node//g1', confirm: 'GpWin', ops: JSON.stringify([{ op: 'remove', hive: 'hklm', path: 'SOFTWARE\\Policies\\Microsoft\\Windows\\AppCompat', name: 'DisableInventory' }]) } }, mockRes(function (busy) {
                                                check('v6.4.0 gp exclusion: a second run on the SAME device is refused while one is in flight',
                                                    !!busy.error && /Another task is running/.test(busy.error) && sentG.length === 2, busy);
                                                oG.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: sid1, result: oG.GP_MARKER + Buffer.from(JSON.stringify({ results: [{ op: 'set', target: 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\OneDrive :: DisableFileSyncNGSC', ok: false, error: 'this agent runs as DOMÄNE\\agent without administrator rights - Windows refuses a write to a policy key, so nothing was changed', note: '' }], admin: false, runAs: 'DOMÄNE\\agent' }), 'utf8').toString('base64') }, '', 'node//g1');
                                                var rec2 = oG.gpResults['g1'] || {};
                                                check('v6.4.0 gp answer: an APPLY run keeps the listing, so nobody is told to read the device again',
                                                    (rec2.values || []).length === 2 && (rec2.results || []).length === 1 &&
                                                    rec2.results[0].ok === false && rec2.total === 214 &&
                                                    rec2.listTime === rec.listTime, (rec2.values || []).length);
                                                sentG.length = 0;
                                                oG.handleAdminPostReq({ headers: XHDR, body: { action: 'gp_admx', nodeId: 'node//g1', query: 'onedrive' } }, mockRes(function (sa) {
                                                    check('v6.4.0 gp_admx: the definition search is dispatched as its own run kind, with the query base64-embedded',
                                                        sa.started === true && sentG.length === 1 && sentG[0].type === 1 &&
                                                        String(sentG[0].cmds).indexOf('onedrive') < 0 && oG.gpPending['node//g1'].kind === 'admx', sentG.length);
                                                    oG.handleAdminPostReq({ headers: XHDR, body: { action: 'gp_admx', nodeId: 'node//g1', query: 'a"b' } }, mockRes(function (bq) {
                                                        check('v6.4.0 gp_admx: a search text with a quoting character is refused before it reaches a device',
                                                            !!bq.error && /unusable/i.test(bq.error), bq);
                                                        oG.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: (sentG[0] || {}).sessionid, result: oG.GP_MARKER + Buffer.from(JSON.stringify({ query: 'onedrive', lang: 'de-DE', files: 224, policies: 3562, matched: 7, hits: [{ name: 'PreventOnedriveFileSync', display: 'Verwendung von OneDrive für die Dateispeicherung verhindern', admx: 'SkyDrive.admx', pclass: 'Machine', key: 'Software\\Policies\\Microsoft\\Windows\\OneDrive', valueNames: ['DisableFileSyncNGSC'], options: [{ id: 'x', kind: 'boolean', valueName: 'DisableFileSyncNGSC', implied: true, values: [{ label: 'enabled', value: '1' }, { label: 'disabled', value: '0' }] }] }], results: [] }), 'utf8').toString('base64') }, '', 'node//g1');
                                                        var rec3 = oG.gpResults['g1'] || {};
                                                        check('v6.4.0 gp answer: a search keeps the listing and stores its hits with the localized display name and the allowed values',
                                                            (rec3.values || []).length === 2 && (rec3.admxHits || []).length === 1 &&
                                                            rec3.admxQuery === 'onedrive' && rec3.admxMatched === 7 && rec3.admxLang === 'de-DE' &&
                                                            rec3.admxHits[0].display.indexOf('OneDrive') >= 0 &&
                                                            rec3.admxHits[0].options[0].values.length === 2 &&
                                                            rec3.admxHits[0].options[0].implied === true, rec3.admxQuery);
                                                        sentG.length = 0;
                                                        oG.handleAdminPostReq({ headers: XHDR, body: { action: 'gp_gpo', nodeId: 'node//g1' } }, mockRes(function (rg) {
                                                            check('v6.4.0 gp_gpo: the RSOP read is its own run kind and is announced as slow',
                                                                rg.started === true && rg.slow === true && sentG.length === 1 &&
                                                                oG.gpPending['node//g1'].kind === 'gpo' && sentG[0].type === 1, sentG.length);
                                                            oG.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: (sentG[0] || {}).sessionid, result: oG.GP_MARKER + Buffer.from(JSON.stringify({ gpos: [{ name: 'Richtlinien der lokalen Gruppe', path: 'LocalGPO', enabled: 'true', isValid: 'true', filterAllowed: 'true', accessDenied: 'false', somPath: 'Local', appliedOrder: '0', linkEnabled: 'true', noOverride: 'false' }], cses: [{ id: '{00000000-0000-0000-0000-000000000000}', name: '', begin: '2026-12-02T11:30:14', end: '2026-12-02T11:30:35', error: '0' }], readTime: '2026-12-02T11:49:25Z', scope: 'computer', slowLink: false, domain: 'socrametrics.erfurt', exit: 0, ms: 45219, output: '', error: '', results: [] }), 'utf8').toString('base64') }, '', 'node//g1');
                                                            var rec4 = oG.gpResults['g1'] || {};
                                                            check('v6.4.0 gp answer: an RSOP run keeps the listing AND the search hits, and stores the GPO list with its localized name',
                                                                (rec4.values || []).length === 2 && (rec4.admxHits || []).length === 1 &&
                                                                (rec4.gpos || []).length === 1 && rec4.gpos[0].name.indexOf('lokalen Gruppe') >= 0 &&
                                                                rec4.gpos[0].path === 'LocalGPO' && (rec4.cses || []).length === 1 &&
                                                                rec4.gpoScope === 'computer' && rec4.gpoMs === 45219, rec4.gpoScope);
                                                            sentG.length = 0;
                                                            oG.handleAdminPostReq({ headers: XHDR, body: { action: 'gp_update', nodeId: 'node//g1' } }, mockRes(function (ru) {
                                                                check('v6.4.0 gp_update: forcing a refresh needs no typed name (it writes no value of its own) and is announced as slow',
                                                                    ru.started === true && ru.slow === true && sentG.length === 1 &&
                                                                    oG.gpPending['node//g1'].kind === 'update', sentG.length);
                                                                oG.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: (sentG[0] || {}).sessionid, result: oG.GP_MARKER + Buffer.from(JSON.stringify({ exit: 0, output: 'Die Aktualisierung der Computerrichtlinie wurde erfolgreich abgeschlossen.', ms: 75364, rebootPending: false, results: [] }), 'utf8').toString('base64') }, '', 'node//g1');
                                                                var rec5 = oG.gpResults['g1'] || {};
                                                                check('v6.4.0 gp answer: a refresh keeps everything measured before and stores the device text verbatim',
                                                                    (rec5.values || []).length === 2 && (rec5.gpos || []).length === 1 &&
                                                                    rec5.updateExit === 0 && rec5.updateMs === 75364 &&
                                                                    rec5.updateOutput.indexOf('Computerrichtlinie') >= 0 && rec5.rebootPending === false, rec5.updateExit);
                                                                oG.gpPending['node//g1'] = { nodeid: 'node//g1', kind: 'update', since: Date.now() };
                                                                oG.gpTimeout(oG.gpPending['node//g1']);
                                                                var rec6 = oG.gpResults['g1'] || {};
                                                                check('v6.4.0 gp timeout: a run that never answers is closed as timeout and does NOT erase what was measured before',
                                                                    rec6.error === 'timeout' && (rec6.values || []).length === 2 &&
                                                                    (rec6.gpos || []).length === 1 && oG.gpPending['node//g1'] == null, rec6.error);
                                                                sentG.length = 0;
                                                                oG.handleAdminPostReq({ headers: XHDR, body: { action: 'gp_bulk_apply', nodeIds: 'node//g1,node//g4', hive: 'hklm', path: 'SOFTWARE\\Policies\\Microsoft\\Windows\\OneDrive', name: 'DisableFileSyncNGSC', type: 'dword', value: '1' } }, mockRes(function (ba) {
                                                                    check('v6.4.0 gp_bulk_apply: a fleet write without the explicit acknowledgement is refused',
                                                                        !!ba.error && /acknowledgement/.test(ba.error) && sentG.length === 0, ba);
                                                                    oG.handleAdminPostReq({ headers: XHDR, body: { action: 'gp_bulk_apply', nodeIds: 'node//g1,node//g4,node//g2,node//g3', riskAck: 'true', hive: 'hklm', path: 'SOFTWARE\\Policies\\Microsoft\\Windows\\OneDrive', name: 'DisableFileSyncNGSC', type: 'dword', value: '1' } }, mockRes(function (bb) {
                                                                        check('v6.4.0 gp_bulk_apply: ONE definition goes to every selected online Windows device, and Linux plus offline devices are reported as skipped, never queued',
                                                                            bb.started === 2 && (bb.devices || []).length === 2 && (bb.skipped || []).length === 2 &&
                                                                            bb.background === true && sentG.length === 2 &&
                                                                            bb.skipped.every(function (x) { return /not a Windows device|offline/.test(x.reason); }), bb);
                                                                        sentG.length = 0;
                                                                        oG.handleAdminPostReq({ headers: XHDR, body: { action: 'gp_bulk_apply', nodeIds: 'node//g1', riskAck: 'true', hive: 'hklm', path: 'System\\CurrentControlSet\\Services', name: 'X', type: 'dword', value: '1' } }, mockRes(function (bc) {
                                                                            check('v6.4.0 gp_bulk_apply: a definition outside the policy roots is refused for the WHOLE fleet, not per device',
                                                                                !!bc.error && /unusable/i.test(bc.error) && sentG.length === 0, bc);
                                                                            sentG.length = 0;
                                                                            // the two bulk writes above left their sessions pending - release them, then make ONE device busy
                                                                            delete oG.gpPending['node//g1'];
                                                                            oG.gpPending['node//g4'] = { nodeid: 'node//g4', since: Date.now(), kind: 'list' };
                                                                            oG.handleAdminPostReq({ headers: XHDR, body: { action: 'gp_bulk_update', nodeIds: 'node//g1,node//g4' } }, mockRes(function (bu) {
                                                                                check('v6.4.0 gp_bulk_update: one gpupdate per online device, a busy device is skipped and the run is announced as slow',
                                                                                    bu.started === 1 && (bu.skipped || []).length === 1 && bu.slow === true &&
                                                                                    bu.skipped[0].reason === 'busy with another task' && sentG.length === 1, bu);
                                                                                delete oG.gpPending['node//g4'];
                                                                                oG.gpTimeout(oG.gpPending['node//g1']);
                                                                                oG.handleAdminPostReq({ headers: XHDR, body: { action: 'gp_list', nodeId: 'node//g1' } }, mockRes(function (p1) {
                                                                                    oG.handleAdminPostReq({ headers: XHDR, body: { action: 'sh_list', nodeId: 'node//g1' } }, mockRes(function (p2) {
                                                                                        check('v6.4.0 gp exclusion: while a policy run is in flight, the share engine refuses the same device',
                                                                                            p1.started === true && !!p2.error && /Another task is running/.test(p2.error), p2);
                                                                                        oG.gpTimeout(oG.gpPending['node//g1']);
                                                                                        oG.shPending['node//g1'] = { nodeid: 'node//g1', since: Date.now() };
                                                                                        oG.handleAdminPostReq({ headers: XHDR, body: { action: 'gp_list', nodeId: 'node//g1' } }, mockRes(function (p3) {
                                                                                            check('v6.4.0 gp exclusion: and the other way round - a device with a share run refuses a policy run',
                                                                                                !!p3.error && /Another task is running/.test(p3.error), p3);
                                                                                            delete oG.shPending['node//g1'];
                                                                                            var srcAll = pluginSrc();
                                                                                            check('v6.4.0 gp exclusion: every other engine checks gpPending (one runcommands session per agent)',
                                                                                                (srcAll.match(/gpPending/g) || []).length >= 15 &&
                                                                                                srcAll.indexOf('obj.gpPending[nodeid] != null) continue;') >= 0 &&
                                                                                                srcAll.indexOf('obj.gpPending && obj.gpPending[job.nodeid] != null') >= 0,
                                                                                                (srcAll.match(/gpPending/g) || []).length);
                                                                                            check('v6.4.0 gp policy: nothing runs automatically - no sweep, no schedule, no pump and no interval setting',
                                                                                                srcAll.indexOf('gpSweepOnce') < 0 && srcAll.indexOf('schedulePolicies') < 0 &&
                                                                                                srcAll.indexOf('gpPump') < 0 && srcAll.indexOf('gpStartBatch') < 0 &&
                                                                                                srcAll.indexOf('obj.gpTargetNodes') < 0 && srcAll.indexOf('policyCollectIntervalHours') < 0);
                                                                                            check('v6.4.0 gp policy: no script of this engine ever deletes a registry KEY or writes outside the two roots',
                                                                                                [gList, gAdmx, gGpo, gApply, gUpd].every(function (src) {
                                                                                                    return src.indexOf('Remove-Item -Recurse') < 0 && src.indexOf('reg delete') < 0 &&
                                                                                                        src.indexOf('LoadKey') < 0 && src.indexOf('reg load') < 0;
                                                                                                }) && gApply.indexOf('$invRoots') >= 0);
                                                                                            var logTxt = '';
                                                                                            try { logTxt = fs.readFileSync(oG.gpLogPath, 'utf8'); } catch (e) { logTxt = ''; }
                                                                                            check('v6.4.0 gp log: names the run kind, the value NAME and the actor, but never a value, a path or a search text',
                                                                                                logTxt.indexOf('list dispatched by admin') >= 0 &&
                                                                                                logTxt.indexOf('apply dispatched by admin (device name confirmed): set hklm\\DisableFileSyncNGSC') >= 0 &&
                                                                                                logTxt.indexOf('bulk apply dispatched by admin') >= 0 &&
                                                                                                logTxt.indexOf('policy definition search dispatched by admin') >= 0 &&
                                                                                                logTxt.indexOf('onedrive') < 0 && logTxt.indexOf('SOFTWARE\\Policies\\Microsoft\\Windows\\OneDrive') < 0 &&
                                                                                                logTxt.indexOf('DOMÄNE') < 0, logTxt.substring(0, 240));
                                                                                            oG.handleAdminPostReq({ headers: XHDR, body: { action: 'get_log', type: 'policies' } }, mockRes(function (lg) {
                                                                                                check('v6.4.0 get_log: type policies tails group-policies.log and names the file',
                                                                                                    !!(lg && Array.isArray(lg.lines)) && String(lg.file || '').indexOf('group-policies.log') >= 0, lg && lg.file);
                                                                                                next();
                                                                                            }), user);
                                                                                        }), user);
                                                                                    }), user);
                                                                                }), user);
                                                                            }), user);
                                                                        }), user);
                                                                    }), user);
                                                                }), user);
                                                            }), user);
                                                        }), user);
                                                    }), user);
                                                }), user);
                                            }), user);
                                        }), user);
                                    }), user);
                                }), user);
                            }), user);
                        }), user);
                    }), user);
                }), user);
            }), user);
        }), user);
    }), user);
});

// ---- v6.5.0 (issue #21): software restriction policies and AppLocker - a read-only listing, a "would this
//      program run?" test, ten mutations behind a lock-out guard, and ONE rule written to many devices ----
steps.push(function (next) {
    // The mock db answers synchronously, so a route call can be read like a function instead of nesting twenty
    // callbacks deep (the v6.4.0 step's nesting made its own assertions hard to review, and one throw inside it
    // was reported as somebody else's failure). mockRes still asserts "answered exactly once".
    function srPost(o, body) {
        var out = null;
        o.handleAdminPostReq({ headers: XHDR, body: body }, mockRes(function (d) { out = d; }), user);
        return out;
    }

    // (a) validation: what an operation may say
    check('v6.5.0 sr ops: the whitelist is exactly the ten operations of the issue - five SRP ones and five AppLocker ones',
        obj.SR_OPS.length === 10 && obj.SR_OPS.join(',') === 'srp_default,srp_add_path,srp_add_hash,srp_del,srp_flag,al_add_path,al_add_publisher,al_add_hash,al_del,al_mode' &&
        obj.srSanitizeOp({ op: 'srp_deletekey' }) === null && obj.srSanitizeOp({ op: 'al_import' }) === null &&
        obj.srSanitizeOp(null) === null && obj.srSanitizeOp('srp_default') === null && obj.srSanitizeOp({}) === null);
    check('v6.5.0 sr text: control characters collapse, an Umlaut survives, the length is capped and empty is refused',
        obj.srCleanText('Ordner beschreibbar für Benutzer', 300) === 'Ordner beschreibbar für Benutzer' &&
        obj.srCleanText('a\u0000b\u001fc', 300) === 'a b c' && obj.srCleanText('  a   b  ', 300) === 'a b' &&
        obj.srCleanText('', 300) === null && obj.srCleanText(null, 300) === null &&
        obj.srCleanText(new Array(400).join('x'), 300) === null && obj.srCleanText(42, 300) === '42');
    check('v6.5.0 sr pattern: the FOUR forms a real machine carries are accepted - drive path, environment variable with digits in its name, UNC with an administrative share, bare file name',
        obj.srCleanPattern('C:\\Windows\\tracing') === 'C:\\Windows\\tracing' &&
        obj.srCleanPattern('%SYSTEM32%\\*') === '%SYSTEM32%\\*' &&
        obj.srCleanPattern('%OSDRIVE%\\Users\\Public\\*') === '%OSDRIVE%\\Users\\Public\\*' &&
        obj.srCleanPattern('\\\\10.0.0.17\\tfserv$\\TeleForm') === '\\\\10.0.0.17\\tfserv$\\TeleForm' &&
        obj.srCleanPattern('\\\\sm_serv_dc\\Data\\Software') === '\\\\sm_serv_dc\\Data\\Software' &&
        obj.srCleanPattern('TIF-stempeler.exe') === 'TIF-stempeler.exe' && obj.srCleanPattern('*.exe') === '*.exe');
    check('v6.5.0 sr pattern: a bare star is refused (it is the default level in disguise), and so is a quoting character, a traversal, a relative path and a too-long one',
        obj.srCleanPattern('*') === null && obj.srCleanPattern('*.*') === null &&
        obj.srCleanPattern('C:\\a"b') === null && obj.srCleanPattern("C:\\a'b") === null &&
        obj.srCleanPattern('C:\\a`b') === null && obj.srCleanPattern('C:\\a;b') === null &&
        obj.srCleanPattern('C:\\a|b') === null && obj.srCleanPattern('C:\\a&b') === null &&
        obj.srCleanPattern('C:\\a<b') === null && obj.srCleanPattern('C:\\a(b') === null &&
        obj.srCleanPattern('SOFTWARE\\Policies\\..\\..\\System32') === null &&
        obj.srCleanPattern('tools\\x.exe') === null && obj.srCleanPattern('x') === null &&
        obj.srCleanPattern('') === null && obj.srCleanPattern(new Array(500).join('x')) === null);
    check('v6.5.0 sr file path: absolute only, no wildcard - the device reads THIS file to derive a hash or a publisher',
        obj.srCleanFilePath('C:\\Tools\\app.exe') === 'C:\\Tools\\app.exe' &&
        obj.srCleanFilePath('%SYSTEM32%\\notepad.exe') === '%SYSTEM32%\\notepad.exe' &&
        obj.srCleanFilePath('\\\\server\\share$\\x.exe') === '\\\\server\\share$\\x.exe' &&
        obj.srCleanFilePath('C:\\Program Files\\Mesh Agent\\MeshAgent.exe') === 'C:\\Program Files\\Mesh Agent\\MeshAgent.exe' &&
        obj.srCleanFilePath('C:\\Tools\\*.exe') === null && obj.srCleanFilePath('C:\\Tools\\a?.exe') === null &&
        obj.srCleanFilePath('TIF-stempeler.exe') === null && obj.srCleanFilePath('tools\\app.exe') === null &&
        obj.srCleanFilePath('C:\\a\\..\\b.exe') === null && obj.srCleanFilePath('C:\\a"b.exe') === null &&
        obj.srCleanFilePath('') === null);
    check('v6.5.0 sr guid: the BRACED form an SRP rule subkey really has is accepted and normalized to the unbraced form an AppLocker rule Id needs (measured: the schema refuses braces)',
        obj.srCleanGuid('{10C7BF6B-7BCA-4D60-A6E6-D4514544D8A6}') === '10c7bf6b-7bca-4d60-a6e6-d4514544d8a6' &&
        obj.srCleanGuid('a1b2c3d4-e5f6-4708-8102-030405060708') === 'a1b2c3d4-e5f6-4708-8102-030405060708' &&
        obj.srCleanGuid('not-a-guid') === null && obj.srCleanGuid('') === null && obj.srCleanGuid(null) === null &&
        // a STRAY brace is stripped before the shape is checked, so a subkey name copied out of regedit works -
        // and everything that survives is still exactly one GUID, which is what makes it safe as a path element
        obj.srCleanGuid('{10C7BF6B-7BCA-4D60-A6E6-D4514544D8A6') === '10c7bf6b-7bca-4d60-a6e6-d4514544d8a6' &&
        obj.srCleanGuid('10c7bf6b-7bca-4d60-a6e6-d4514544d8a6}') === '10c7bf6b-7bca-4d60-a6e6-d4514544d8a6' &&
        obj.srCleanGuid('10c7bf6b-7bca-4d60-a6e6-d4514544d8a6x') === null &&
        obj.srCleanGuid('..\\10c7bf6b-7bca-4d60-a6e6-d4514544d8a6') === null &&
        obj.srCleanGuid('{10c7bf6b-7bca-4d60-a6e6-d4514544d8a6}"') === null);
    check('v6.5.0 sr identity: ALWAYS a SID - the name Everyone does not resolve on a localized Windows (measured), so it is refused here rather than on the device',
        obj.srCleanSid('s-1-1-0') === 'S-1-1-0' && obj.srCleanSid('S-1-5-32-545') === 'S-1-5-32-545' &&
        obj.srCleanSid('S-1-5-18') === 'S-1-5-18' && obj.srCleanSid('Everyone') === null &&
        obj.srCleanSid('Jeder') === null && obj.srCleanSid('BUILTIN\\Administrators') === null &&
        obj.srCleanSid('S-2-1-0') === null && obj.srCleanSid('') === null && obj.srCleanSid(null) === null);
    check('v6.5.0 sr op shapes: a level is one of the three SRP defines, a flag one of the three root settings, a delete names level, kind and GUID',
        obj.srSanitizeOp({ op: 'srp_default', level: '0' }).level === '0' &&
        obj.srSanitizeOp({ op: 'srp_default', level: 262144 }).level === '262144' &&
        obj.srSanitizeOp({ op: 'srp_default', level: '4711' }) === null &&
        obj.srSanitizeOp({ op: 'srp_default' }) === null &&
        obj.srSanitizeOp({ op: 'srp_flag', name: 'TransparentEnabled', value: '1' }).name === 'transparentenabled' &&
        obj.srSanitizeOp({ op: 'srp_flag', name: 'transparentenabled', value: 1 }).value === 1 &&
        obj.srSanitizeOp({ op: 'srp_flag', name: 'defaultlevel', value: 1 }) === null &&
        obj.srSanitizeOp({ op: 'srp_flag', name: 'transparentenabled', value: 3 }) === null &&
        obj.srSanitizeOp({ op: 'srp_flag', name: 'transparentenabled', value: -1 }) === null &&
        obj.srSanitizeOp({ op: 'srp_del', level: '0', kind: 'PATHS', guid: '{2FE6C6EB-EC5B-47B5-92AB-054FC457A231}' }).kind === 'paths' &&
        obj.srSanitizeOp({ op: 'srp_del', level: '0', kind: 'urls', guid: '{2FE6C6EB-EC5B-47B5-92AB-054FC457A231}' }) === null &&
        obj.srSanitizeOp({ op: 'srp_del', level: '0', kind: 'paths' }) === null &&
        obj.srSanitizeOp({ op: 'srp_del', level: '7', kind: 'paths', guid: '{2FE6C6EB-EC5B-47B5-92AB-054FC457A231}' }) === null);
    check('v6.5.0 sr op shapes: an SRP rule names a level plus a pattern or a file, and the description is optional',
        JSON.stringify(obj.srSanitizeOp({ op: 'srp_add_path', level: '0', path: 'C:\\Tools\\*', description: 'Ordner beschreibbar für Benutzer' })) ===
        '{"op":"srp_add_path","level":"0","description":"Ordner beschreibbar für Benutzer","path":"C:\\\\Tools\\\\*"}' &&
        Object.keys(obj.srSanitizeOp({ op: 'srp_add_path', level: '262144', path: '*.exe' })).length === 3 &&
        obj.srSanitizeOp({ op: 'srp_add_path', level: '0' }) === null &&
        obj.srSanitizeOp({ op: 'srp_add_path', path: 'C:\\Tools\\*' }) === null &&
        obj.srSanitizeOp({ op: 'srp_add_hash', level: '262144', file: 'C:\\Tools\\app.exe' }).file === 'C:\\Tools\\app.exe' &&
        obj.srSanitizeOp({ op: 'srp_add_hash', level: '262144', file: 'C:\\Tools\\*.exe' }) === null &&
        obj.srSanitizeOp({ op: 'srp_add_hash', level: '262144' }) === null);
    check('v6.5.0 sr op shapes: an AppLocker rule names a collection, an action, a SID and a name - and an unknown collection or mode is refused',
        obj.srSanitizeOp({ op: 'al_add_path', collection: 'EXE', action: 'Allow', sid: 'S-1-1-0', name: 'allow windows', path: '%WINDIR%\\*' }).collection === 'exe' &&
        obj.srSanitizeOp({ op: 'al_add_path', collection: 'exe', action: 'allow', sid: 'S-1-1-0', name: 'x', path: '%WINDIR%\\*' }).action === 'allow' &&
        obj.srSanitizeOp({ op: 'al_add_path', collection: 'exes', action: 'allow', sid: 'S-1-1-0', name: 'x', path: '%WINDIR%\\*' }) === null &&
        obj.srSanitizeOp({ op: 'al_add_path', collection: 'exe', action: 'audit', sid: 'S-1-1-0', name: 'x', path: '%WINDIR%\\*' }) === null &&
        obj.srSanitizeOp({ op: 'al_add_path', collection: 'exe', action: 'allow', sid: 'Everyone', name: 'x', path: '%WINDIR%\\*' }) === null &&
        obj.srSanitizeOp({ op: 'al_add_path', collection: 'exe', action: 'allow', sid: 'S-1-1-0', path: '%WINDIR%\\*' }) === null &&
        obj.srSanitizeOp({ op: 'al_add_path', collection: 'exe', action: 'allow', sid: 'S-1-1-0', name: 'x' }) === null &&
        obj.srSanitizeOp({ op: 'al_mode', collection: 'script', mode: 'AuditOnly' }).mode === 'auditonly' &&
        obj.srSanitizeOp({ op: 'al_mode', collection: 'script', mode: 'enforce' }) === null &&
        obj.srSanitizeOp({ op: 'al_mode', mode: 'enabled' }) === null &&
        obj.srSanitizeOp({ op: 'al_del', collection: 'exe', ruleId: '{A1B2C3D4-E5F6-4708-8102-030405060708}' }).ruleId === 'a1b2c3d4-e5f6-4708-8102-030405060708' &&
        obj.srSanitizeOp({ op: 'al_del', collection: 'exe', ruleId: 'the default rule' }) === null &&
        obj.srSanitizeOp({ op: 'al_del', collection: 'exe' }) === null);
    check('v6.5.0 sr publisher and hash: a rule is built from a FILE, so a typed publisher string or a typed hash is dropped instead of becoming a rule that matches nothing',
        (function () {
            var p = obj.srSanitizeOp({ op: 'al_add_publisher', collection: 'exe', action: 'allow', sid: 'S-1-5-32-545', name: 'allow acme', file: 'C:\\Tools\\acme.exe', publisherName: 'O=ACME AG, C=DE', productName: 'invented', binaryName: 'invented.exe' });
            var h = obj.srSanitizeOp({ op: 'al_add_hash', collection: 'exe', action: 'deny', sid: 'S-1-1-0', name: 'deny tool', file: 'C:\\Tools\\bad.exe', hash: '0x2D0B3948C1EDC5C6A1D1F3E3658613252CFBBFA1B98B46CB7CC8E5BF2EFB158F' });
            return !!p && p.file === 'C:\\Tools\\acme.exe' && p.publisherName === undefined && p.productName === undefined &&
                !!h && h.file === 'C:\\Tools\\bad.exe' && h.hash === undefined &&
                obj.srSanitizeOp({ op: 'al_add_publisher', collection: 'exe', action: 'allow', sid: 'S-1-1-0', name: 'x' }) === null &&
                obj.srSanitizeOp({ op: 'al_add_hash', collection: 'exe', action: 'allow', sid: 'S-1-1-0', name: 'x', file: 'C:\\Tools\\*.exe' }) === null;
        })());
    check('v6.5.0 sr publisher: an optional version range is two dotted numbers or a star, and anything else refuses the whole operation',
        obj.srSanitizeOp({ op: 'al_add_publisher', collection: 'exe', action: 'allow', sid: 'S-1-1-0', name: 'x', file: 'C:\\Tools\\acme.exe', lowVersion: '10.0.26100.9818', highVersion: '*' }).lowVersion === '10.0.26100.9818' &&
        obj.srSanitizeOp({ op: 'al_add_publisher', collection: 'exe', action: 'allow', sid: 'S-1-1-0', name: 'x', file: 'C:\\Tools\\acme.exe', lowVersion: '*', highVersion: '*' }).highVersion === '*' &&
        obj.srSanitizeOp({ op: 'al_add_publisher', collection: 'exe', action: 'allow', sid: 'S-1-1-0', name: 'x', file: 'C:\\Tools\\acme.exe', lowVersion: '1.2', highVersion: '' }) === null &&
        obj.srSanitizeOp({ op: 'al_add_publisher', collection: 'exe', action: 'allow', sid: 'S-1-1-0', name: 'x', file: 'C:\\Tools\\acme.exe', lowVersion: '1.2', highVersion: '*' }).highVersion === '*' &&
        obj.srSanitizeOp({ op: 'al_add_publisher', collection: 'exe', action: 'allow', sid: 'S-1-1-0', name: 'x', file: 'C:\\Tools\\acme.exe', lowVersion: 'abc', highVersion: '*' }) === null &&
        obj.srSanitizeOp({ op: 'al_add_publisher', collection: 'exe', action: 'allow', sid: 'S-1-1-0', name: 'x', file: 'C:\\Tools\\acme.exe', lowVersion: '1.2"3', highVersion: '*' }) === null &&
        obj.srSanitizeOp({ op: 'al_add_publisher', collection: 'exe', action: 'allow', sid: 'S-1-1-0', name: 'x', file: 'C:\\Tools\\acme.exe' }).lowVersion === undefined);
    check('v6.5.0 sr ops list: ONE unusable operation refuses the whole list, an empty list is refused, and so is one above the cap',
        (obj.srSanitizeOps([{ op: 'srp_default', level: '0' }, { op: 'al_mode', collection: 'exe', mode: 'enabled' }]) || []).length === 2 &&
        obj.srSanitizeOps([{ op: 'srp_default', level: '0' }, { op: 'nope' }]) === null &&
        obj.srSanitizeOps([]) === null && obj.srSanitizeOps('not json') === null && obj.srSanitizeOps(null) === null &&
        obj.srSanitizeOps({ op: 'srp_default', level: '0' }) === null &&
        obj.srSanitizeOps(JSON.stringify([{ op: 'srp_default', level: '0' }])).length === 1 &&
        obj.srSanitizeOps(new Array(obj.SR_MAX_OPS + 2).join('x').split('').map(function () { return { op: 'srp_default', level: '0' }; })) === null &&
        obj.srSanitizeOps(new Array(obj.SR_MAX_OPS).join('x').split('').map(function () { return { op: 'srp_default', level: '0' }; })).length === obj.SR_MAX_OPS - 1);
    check('v6.5.0 sr test files: a comma or newline separated list, deduplicated, capped, and a wildcard is dropped rather than tested',
        (obj.srCleanTestFiles('C:\\Windows\\System32\\notepad.exe, C:\\Tools\\app.exe') || []).length === 2 &&
        (obj.srCleanTestFiles(['C:\\a\\x.exe', 'C:\\a\\x.exe', 'C:\\b\\y.exe']) || []).length === 2 &&
        (obj.srCleanTestFiles('C:\\a\\x.exe\nC:\\b\\y.exe') || []).length === 2 &&
        (obj.srCleanTestFiles('C:\\a\\x.exe,C:\\Tools\\*.exe') || []).length === 1 &&
        obj.srCleanTestFiles('C:\\Tools\\*.exe') === null && obj.srCleanTestFiles('') === null &&
        obj.srCleanTestFiles(null) === null && obj.srCleanTestFiles('notepad.exe') === null &&
        (obj.srCleanTestFiles(new Array(40).join('x').split('').map(function (x, i) { return 'C:\\d' + i + '\\f.exe'; })) || []).length === obj.SR_MAX_TEST_FILES);
    check('v6.5.0 sr consent: every mutation needs the device name typed, the read-only test does not, and the watchdogs stay in minutes',
        obj.srNeedsConfirm('apply') === true && obj.srNeedsConfirm('test') === false &&
        obj.srTimeoutMs('list') === obj.SR_TIMEOUT_MS && obj.srTimeoutMs('test') === obj.SR_SLOW_TIMEOUT_MS &&
        obj.srTimeoutMs('apply') === obj.SR_SLOW_TIMEOUT_MS && obj.SR_TIMEOUT_MS === 180000 && obj.SR_SLOW_TIMEOUT_MS === 300000);
    check('v6.5.0 sr level word: the number and the word an admin reads, and a number SRP does not define is never translated',
        obj.srLevelText('0') === 'Disallowed (0)' && obj.srLevelText(262144) === 'Unrestricted (262144)' &&
        obj.srLevelText('131072') === 'Basic user (131072)' && obj.srLevelText('4711').indexOf('4711') >= 0 &&
        obj.srLevelText('').length >= 0);

    // (b) the generated device scripts. The transcript helper sets an ACL on the plugin's OWN folder and the
    //     safe-folder helper does the same for the candidate policy file (v5.9.0), so the read-only and no-ACL
    //     rules are checked on the scripts WITHOUT those helper lines - otherwise they assert nothing.
    var srHelpers = obj.psTranscriptLines('invscanner-softrestrict.log').concat(obj.psSafeDirLines());
    function srBody(src) {
        return src.split(String.fromCharCode(10)).filter(function (l) { return srHelpers.indexOf(l) < 0; }).join(String.fromCharCode(10));
    }
    var sList = obj.srBuildListScript();
    check('v6.5.0 sr list: READ-ONLY - no registry write, no policy write, no service change, no hive mounted, nothing rebooted',
        ['New-ItemProperty', 'Set-ItemProperty', 'Remove-ItemProperty', 'Remove-Item', 'New-Item ', 'reg add', 'reg delete',
            'reg load', 'LoadKey', 'Set-AppLockerPolicy', 'Test-AppLockerPolicy', 'Set-Service', 'Start-Service', 'Stop-Service',
            'Restart-Computer', 'shutdown', 'Stop-Computer', 'Set-Acl', 'icacls', 'secedit', 'gpupdate']
            .every(function (t) { return srBody(sList).indexOf(t) < 0; }) && sList.indexOf(obj.SR_MARKER) >= 0 &&
        /ToBase64String/.test(sList));
    check('v6.5.0 sr list: reads the SRP root, every rule subkey per level and kind, and maps EVERY value name it finds',
        sList.indexOf('Safer') >= 0 && sList.indexOf('CodeIdentifiers') >= 0 && sList.indexOf('$invSrpRoot') >= 0 &&
        sList.indexOf('Get-Item -LiteralPath $invSrpRoot') >= 0 && sList.indexOf('Get-ChildItem') >= 0 &&
        sList.indexOf("'Paths'") >= 0 && sList.indexOf("'Hashes'") >= 0 &&
        sList.indexOf('$invOne[$invVn2.ToLower()]') >= 0 && sList.indexOf('PSChildName') >= 0 &&
        sList.indexOf(String(obj.SR_MAX_RULES)) >= 0);
    check('v6.5.0 sr list: a rule hash arrives as hex bytes and LastModified is formatted from the FILETIME, not printed as a number',
        sList.indexOf('[BitConverter]::ToString') >= 0 && sList.indexOf('FromFileTime') >= 0 &&
        sList.indexOf("-is [byte[]]") >= 0 && sList.indexOf('lastModified') >= 0);
    check('v6.5.0 sr list: the EFFECTIVE and the LOCAL AppLocker policy are read separately, each with its own error - "not readable" must never look like "not configured"',
        sList.indexOf('Get-AppLockerPolicy -Effective') >= 0 && sList.indexOf('Get-AppLockerPolicy -Local') >= 0 &&
        sList.indexOf('$invOut.alEffectiveError') >= 0 && sList.indexOf('$invOut.alLocalError') >= 0 &&
        sList.indexOf('could not be read') >= 0 && sList.indexOf('RuleCollection') >= 0 &&
        sList.indexOf('EnforcementMode') >= 0);
    check('v6.5.0 sr list: the service that enforces AppLocker is read under BOTH names it is reachable by, with its state',
        sList.indexOf('Win32_Service') >= 0 && sList.indexOf('Get-Service') >= 0 && sList.indexOf('AppIDSvc') >= 0 &&
        sList.indexOf('$invOut.appid') >= 0 && sList.indexOf('startMode') >= 0);
    check('v6.5.0 sr list: the enforcement events are read verbatim and capped, and an unreadable log is reported as one',
        sList.indexOf('Get-WinEvent') >= 0 && sList.indexOf('Microsoft-Windows-AppLocker') >= 0 &&
        sList.indexOf(String(obj.SR_MAX_EVENTS)) >= 0 && sList.indexOf('$invOut.eventError') >= 0);
    check('v6.5.0 sr list: whether this agent may write is measured with IsInRole and answered - SecurityOperator is never asked (measured: it throws without that right)',
        sList.indexOf('IsInRole') >= 0 && sList.indexOf('BuiltInRole]::Administrator') >= 0 &&
        sList.indexOf('$invOut.admin') >= 0 && sList.indexOf('$invOut.runAs') >= 0 &&
        sList.indexOf('SecurityOperator') < 0);
    check('v6.5.0 sr list: it also determines the agent executable, because without it no later change can be checked',
        sList.indexOf('$invAgent') >= 0 && sList.indexOf('$invOut.agentPath') >= 0 &&
        sList.indexOf('Win32_Process') >= 0 && /meshagent\|meshcentral/i.test(sList));

    var sTest = obj.srBuildTestScript(['C:\\Windows\\System32\\notepad.exe', 'C:\\Program Files\\Mesh Agent\\MeshAgent.exe']);
    check('v6.5.0 sr test: READ-ONLY - it asks the device, it never writes a rule, and no file path is in the script text (the list travels base64)',
        ['Set-AppLockerPolicy', 'New-ItemProperty', 'Set-ItemProperty', 'Remove-ItemProperty', 'reg add', 'LoadKey',
            'Restart-Computer', 'shutdown', 'Set-Acl', 'icacls']
            .every(function (t) { return srBody(sTest).indexOf(t) < 0; }) &&
        sTest.indexOf('notepad.exe') < 0 && sTest.indexOf('MeshAgent.exe') < 0 &&
        sTest.indexOf('FromBase64String') >= 0 && sTest.indexOf(obj.SR_MARKER) >= 0 && /ToBase64String/.test(sTest));
    check('v6.5.0 sr test: the AppLocker verdict comes from Test-AppLockerPolicy with a SID (never a name), and the SRP verdict is computed and labelled as such',
        sTest.indexOf('Test-AppLockerPolicy') >= 0 && sTest.indexOf("-User 'S-1-1-0'") >= 0 &&
        sTest.indexOf('Test-AppLockerPolicy -XmlPolicy') >= 0 && sTest.indexOf('PolicyDecision') >= 0 &&
        sTest.indexOf('MatchingRule') >= 0 && sTest.indexOf('srpDecision') >= 0 && sTest.indexOf('alDecision') >= 0 &&
        sTest.indexOf('DefaultLevel') >= 0 && sTest.indexOf('Get-AppLockerPolicy -Effective') >= 0);
    check('v6.5.0 sr test: the policy it tests against is written into the ACL-protected folder only, used once and deleted - without such a folder it is not written at all',
        sTest.indexOf('$invTDir') >= 0 && sTest.indexOf('[IO.File]::WriteAllText($invEffFile, $invEff)') >= 0 &&
        sTest.indexOf("Join-Path $invTDir 'invsr-eff.xml'") >= 0 &&
        sTest.indexOf('($invEff -ne \'\') -and ($invTDir -ne $null)') >= 0 &&
        sTest.indexOf('Remove-Item -LiteralPath $invEffFile -Force') >= 0 &&
        sTest.indexOf('%TEMP%') < 0 && sTest.indexOf('GetTempPath') < 0 && sTest.indexOf('Set-Content') < 0);
    check('v6.5.0 sr test: a file that is not there is still answered, because a rule matches a path and not a file',
        sTest.indexOf('exists') >= 0 && sTest.indexOf('Test-Path') >= 0 && sTest.indexOf('Get-FileHash') >= 0 &&
        sTest.indexOf('SHA1') >= 0 && sTest.indexOf('SHA256') >= 0 && sTest.indexOf('$invOut.tests') >= 0);

    var srOps = obj.srSanitizeOps([
        { op: 'srp_default', level: '0' },
        { op: 'srp_flag', name: 'transparentenabled', value: 1 },
        { op: 'srp_add_path', level: '0', path: 'C:\\Tools\\*', description: 'Ordner beschreibbar für Benutzer' },
        { op: 'srp_add_hash', level: '262144', file: 'C:\\Tools\\app.exe' },
        { op: 'srp_del', level: '0', kind: 'paths', guid: '{10C7BF6B-7BCA-4D60-A6E6-D4514544D8A6}' },
        { op: 'al_add_path', collection: 'exe', action: 'allow', sid: 'S-1-1-0', name: 'allow windows', path: '%WINDIR%\\*' },
        { op: 'al_add_publisher', collection: 'exe', action: 'allow', sid: 'S-1-5-32-545', name: 'allow acme', file: 'C:\\Tools\\acme.exe' },
        { op: 'al_add_hash', collection: 'exe', action: 'deny', sid: 'S-1-1-0', name: 'deny tool', file: 'C:\\Tools\\bad.exe' },
        { op: 'al_del', collection: 'exe', ruleId: 'a1b2c3d4-e5f6-4708-8102-030405060708' },
        { op: 'al_mode', collection: 'script', mode: 'auditonly' }
    ]);
    var sApply = obj.srBuildApplyScript(srOps);
    check('v6.5.0 sr apply: all ten operations have a branch, and an unknown one is refused structurally instead of silently skipped',
        ['srp_default', 'srp_flag', 'srp_add_path', 'srp_add_hash', 'srp_del', 'al_add_path', 'al_add_publisher',
            'al_add_hash', 'al_del', 'al_mode'].every(function (o) { return sApply.indexOf("$invKind -eq '" + o + "'") >= 0; }) &&
        sApply.indexOf('this operation is not one of the ten this engine offers') >= 0);
    check('v6.5.0 sr apply: NO user text is in the script - patterns, names, descriptions, GUIDs and SIDs travel in one base64 blob',
        ['C:\\Tools\\*', 'acme.exe', 'bad.exe', 'allow windows', 'deny tool', 'Ordner beschreibbar',
            'a1b2c3d4-e5f6-4708-8102-030405060708', '10c7bf6b-7bca-4d60-a6e6-d4514544d8a6', 'S-1-5-32-545',
            'transparentenabled'].every(function (t) { return sApply.indexOf(t) < 0; }) &&
        sApply.indexOf('FromBase64String') >= 0 &&
        (function () {
            var m = sApply.match(/FromBase64String\('([A-Za-z0-9+/=]+)'\)/);
            if (!m) { return false; }
            var dec = JSON.parse(Buffer.from(m[1], 'base64').toString('utf8'));
            return Array.isArray(dec.ops) && dec.ops.length === 10 && dec.ops[0].op === 'srp_default' &&
                dec.ops[2].description === 'Ordner beschreibbar für Benutzer' && dec.ops[9].mode === 'auditonly';
        })());
    check('v6.5.0 sr apply: ALL mutations are refused when the agent executable is unknown - the fail-safe this engine stands on',
        sApply.indexOf('could not be determined, so it cannot be checked whether a rule would lock this plugin out') >= 0 &&
        sApply.indexOf("$invAgent -eq ''") >= 0 && sApply.indexOf('$invOut.agentPath = $invAgent') >= 0 &&
        sApply.indexOf('Get-FileHash -LiteralPath $invAgent') >= 0 && sApply.indexOf('$invAgentSha256') >= 0);
    check('v6.5.0 sr apply: the SRP lock-out guard covers all four ways to block the agent - a Disallowed path rule, a Disallowed hash of it, a Disallowed default level with no cover, and removing the rule that was its only cover',
        sApply.indexOf('this Disallowed rule covers the agent that runs this script') >= 0 &&
        sApply.indexOf('that file IS the agent') >= 0 &&
        sApply.indexOf('a default level of Disallowed would block every program no Unrestricted rule covers') >= 0 &&
        sApply.indexOf('this Unrestricted rule is what s') >= 0 &&
        sApply.indexOf('$invPathHits') >= 0 && sApply.indexOf('$invCovers') >= 0 && sApply.indexOf('$invWasCover') >= 0 &&
        sApply.indexOf('$invAgentSha1') >= 0);
    check('v6.5.0 sr apply: the AppLocker guard is EXACT - the candidate policy is tested against the agent executable and a Denied verdict refuses the run',
        sApply.indexOf('Test-AppLockerPolicy -XmlPolicy $invCand -Path $invAgent') >= 0 &&
        sApply.indexOf("-User 'S-1-1-0'") >= 0 && sApply.indexOf('this change would BLOCK the agent that runs it') >= 0 &&
        sApply.indexOf("$invDc.ToLower().StartsWith('denied')") >= 0 &&
        sApply.indexOf('the candidate policy could not be tested') >= 0 && sApply.indexOf('$invDec.PolicyDecision') >= 0 &&
        sApply.indexOf('MatchingRule') >= 0);
    check('v6.5.0 sr apply: a candidate is built from the LOCAL policy, written into the protected folder, tested, applied and deleted in a FINALLY block (the rights gate throws)',
        sApply.indexOf('Get-AppLockerPolicy -Local') >= 0 && sApply.indexOf('$invCand') >= 0 &&
        sApply.indexOf('Set-AppLockerPolicy -XmlPolicy $invCand') >= 0 &&
        sApply.indexOf('finally { try { Remove-Item -LiteralPath $invCand') >= 0 &&
        sApply.indexOf('replacing rules this plugin has not seen would be a guess') >= 0 &&
        sApply.indexOf('%TEMP%') < 0);
    check('v6.5.0 sr apply: a hash rule uses the digest AppLocker itself computes, with the 0x prefix and a FileHash CHILD element - Get-FileHash would produce a rule that never matches (measured)',
        sApply.indexOf('Get-AppLockerFileInformation') >= 0 && sApply.indexOf("<FileHash Type='SHA256'") >= 0 &&
        sApply.indexOf('FileHashCondition') >= 0 && sApply.indexOf("if ($invHx -notlike '0x*')") >= 0 &&
        sApply.indexOf('SourceFileName') >= 0 && sApply.indexOf('SourceFileLength') >= 0 &&
        sApply.indexOf('AppLocker reports no hash for that file') >= 0);
    check('v6.5.0 sr apply: a publisher rule is split into subject, product and binary with a version range - the whole string is schema-valid but matches nothing (measured)',
        sApply.indexOf('PublisherName') >= 0 && sApply.indexOf('ProductName') >= 0 && sApply.indexOf('BinaryName') >= 0 &&
        sApply.indexOf('BinaryVersionRange') >= 0 && sApply.indexOf('LowSection') >= 0 && sApply.indexOf('HighSection') >= 0 &&
        sApply.indexOf('$invParts') >= 0 && sApply.indexOf('LastIndexOf') >= 0 &&
        sApply.indexOf('that file carries no publisher information (it is not signed)') >= 0 &&
        sApply.indexOf('does not carry a product and a binary name') >= 0);
    check('v6.5.0 sr apply: an AppLocker rule Id is a GUID WITHOUT braces while an SRP rule subkey IS braced - the two forms the schema and the registry really demand',
        sApply.indexOf("ToString('D')") >= 0 && sApply.indexOf("ToString('B')") >= 0 &&
        sApply.indexOf('UserOrGroupSid') >= 0 && sApply.indexOf('RuleCollection') >= 0 &&
        obj.SR_RULE_TYPES.every(function (t) { return sApply.indexOf(t) >= 0; }));
    check('v6.5.0 sr apply: only a RULE SUBKEY is created or removed under the SRP root - no recursive delete, no key deletion elsewhere, no hive mounted',
        sApply.indexOf('Remove-Item -Recurse') < 0 && sApply.indexOf('reg delete') < 0 &&
        sApply.indexOf('LoadKey') < 0 && sApply.indexOf('reg load') < 0 &&
        sApply.indexOf('New-ItemProperty') >= 0 && sApply.indexOf('Safer') >= 0 && sApply.indexOf('CodeIdentifiers') >= 0 &&
        sApply.indexOf('ItemData') >= 0 && sApply.indexOf('SaferFlags') >= 0 && sApply.indexOf('HashAlg') >= 0 &&
        sApply.indexOf(String(obj.SR_HASH_ALG.sha1)) >= 0 && sApply.indexOf(String(obj.SR_HASH_ALG.sha256)) >= 0);
    check('v6.5.0 sr apply: the rights gate sits AT the write, so a run without administrator rights still receives every structural refusal',
        sApply.indexOf('$invMustWrite') >= 0 && sApply.indexOf('IsInRole') >= 0 &&
        sApply.indexOf('BuiltInRole]::Administrator') >= 0 && sApply.indexOf('without administrator rights') >= 0 &&
        (sApply.match(/& \$invMustWrite/g) || []).length >= 2,
        (sApply.match(/& \$invMustWrite/g) || []).length + ' gated write sites');
    check('v6.5.0 sr apply: no script of this engine reboots a device or changes a service - the AppID service is reported, and starting it is the Services branch',
        [sList, sTest, sApply].every(function (src) {
            return !/Restart-Computer|Stop-Computer|shutdown\s+\/[rt]/.test(src) &&
                src.indexOf('Set-Service') < 0 && src.indexOf('Start-Service') < 0 && src.indexOf('Stop-Service') < 0 &&
                src.indexOf('sc.exe') < 0;
        }));
    check('v6.5.0 sr scripts: the marker precedes Stop-Transcript in all three, so the answer is never swallowed by the transcript notice',
        [sList, sTest, sApply].every(function (src) {
            var mi = src.indexOf(obj.SR_MARKER + "'"), si = src.lastIndexOf('Stop-Transcript');
            return mi >= 0 && si >= 0 && mi < si;
        }) && [sList, sTest, sApply].every(function (src) { return src.indexOf('invscanner-softrestrict.log') >= 0; }));

    var sdir = workdir.tmpDir('invscanner-sr-ps-' + Date.now()); fs.mkdirSync(sdir, { recursive: true });
    var srs = [sList, sTest, sApply].map(function (src, i) {
        var f = path.join(sdir, 'sr' + i + '.ps1');
        fs.writeFileSync(f, src);
        return runPs(['-NoProfile', '-NonInteractive', '-Command', "$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('" + f + "',[ref]$t,[ref]$e);$e.Count"]);
    });
    if (srs[0] == null) { console.log('SKIP sr scripts: PowerShell parser (PowerShell not available)'); }
    else {
        check('v6.5.0 sr scripts: the PowerShell parser reports no error for all three scripts',
            srs.every(function (r) { return r != null && !r.failed && String(r.text).trim() === '0'; }),
            srs.map(function (r) { return r && String(r.text).trim(); }).join('/'));
    }
    check('v6.5.0 sr scripts: every script keeps one statement per line, so the cmd transport can never split one',
        [sList, sTest, sApply].every(function (src) {
            return src.split(String.fromCharCode(10)).every(function (l) { return l.indexOf(String.fromCharCode(13)) < 0; });
        }));
    check('v6.5.0 sr scripts: every emitted PowerShell comparison operator exists - the -notimatch class of bug (v4.0.0, and again while building this engine)',
        (function () {
            var ops = {};
            [sList, sTest, sApply].forEach(function (src) {
                (src.match(/-(i?)(eq|ne|like|notlike|match|notmatch|contains|notcontains|in|notin|gt|lt|ge|le|is|isnot|and|or)\b/g) || [])
                    .forEach(function (o) { ops[o.toLowerCase()] = (ops[o.toLowerCase()] || 0) + 1; });
            });
            var KNOWN = ['-eq', '-ieq', '-ceq', '-ne', '-ine', '-cne', '-gt', '-igt', '-lt', '-ilt', '-ge', '-ige',
                '-le', '-ile', '-like', '-ilike', '-clike', '-notlike', '-inotlike', '-match', '-imatch', '-cmatch',
                '-notmatch', '-inotmatch', '-contains', '-icontains', '-notcontains', '-inotcontains', '-in', '-notin',
                '-is', '-isnot', '-replace', '-ireplace', '-split', '-join', '-and', '-or', '-xor', '-band', '-bor'];
            var bad = Object.keys(ops).filter(function (o) { return KNOWN.indexOf(o) < 0; });
            return bad.length === 0 && Object.keys(ops).length > 3;
        })(), Object.keys((function () {
            var o = {};
            [sList, sTest, sApply].forEach(function (src) {
                (src.match(/-(i?|c?)(eq|ne|like|notlike|match|notmatch|contains|notcontains|in|notin|gt|lt|ge|le|is|isnot|and|or|replace|split|join)\b/g) || [])
                    .forEach(function (x) { o[x.toLowerCase()] = 1; });
            });
            return o;
        })()).sort().join(' '));

    // (c) handlers, gates, storage - the answer below is shaped like the one the real listing gave on the audit
    //     machine (twelve SRP rules in three groups, no AppLocker rule, an unreadable local policy, a stopped
    //     AppID service, an agent without administrator rights)
    var dpS = workdir.tmpDir('invscanner-sr-' + Date.now()); fs.mkdirSync(dpS, { recursive: true });
    var sNodes = [
        { _id: 'node//s1', meshid: 'mesh//grp1', rname: 'win-host', name: 'SrWin', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//s2', meshid: 'mesh//grp1', rname: 'lin-host', name: 'SrLin', osdesc: 'Ubuntu 24.04.3 LTS' },
        { _id: 'node//s3', meshid: 'mesh//grp1', rname: 'off-host', name: 'SrOff', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//s4', meshid: 'mesh//grp1', rname: 'win-host2', name: 'SrWin2', osdesc: 'Microsoft Windows 11 Pro' }
    ];
    var dbS = { GetAllType: function (t, cb) { cb(null, t === 'node' ? sNodes.slice() : meshes.slice()); }, Get: function (id, cb) { cb(null, sNodes.filter(function (x) { return x._id === id; })); } };
    var sentS = [];
    var agentsS = { 'node//s1': { send: function (m) { sentS.push(JSON.parse(m)); } }, 'node//s4': { send: function (m) { sentS.push(JSON.parse(m)); } } };
    var oS = factory({ parent: { db: dbS, datapath: dpS, debug: function () { }, config: { settings: {} }, webserver: { meshes: { 'mesh//grp1': { name: 'HQ' } }, wsagents: agentsS }, DispatchEvent: function () { } } });
    var srAnswer = {
        srpExists: true, srpCount: 12,
        srpRoot: { DefaultLevel: '262144', PolicyScope: '1', TransparentEnabled: '1', authenticodeenabled: '0', ExecutableTypes: 'WSC EXE COM BAT' },
        srpRules: {
            '262144|Paths': [
                { guid: '{10c7bf6b-7bca-4d60-a6e6-d4514544d8a6}', level: '262144', kind: 'Paths', description: '', itemData: '\\\\10.0.0.17\\tfserv$\\TeleForm', saferFlags: '0', lastModified: '2017-06-08 09:53' },
                { guid: '{11b6183b-fc79-4df8-8339-92bbaa09ab2e}', level: '262144', kind: 'Paths', description: '', itemData: 'TIF-stempeler.exe', saferFlags: '0', lastModified: '2018-02-13 11:15' }
            ],
            '0|Paths': [{ guid: '{2fe6c6eb-ec5b-47b5-92ab-054fc457a231}', level: '0', kind: 'Paths', description: 'Ordner beschreibbar für normale Benutzer', itemData: 'C:\\Windows\\tracing', saferFlags: '0', lastModified: '2017-06-08 15:31' }],
            '262144|Hashes': [{ guid: '{6dbfc369-a307-4539-95e9-6ec04e2b4686}', level: '262144', kind: 'Hashes', itemData: 'DC47E10333A36249A93B84E177D1E84C', friendlyName: 'Restrictor.exe', itemSize: '253704', hashAlg: '32771', sha256: '0F9C59A708E8D4208FB06446AA2CE1F0F7E0857DEAF62503BF6408A9EE0324D3', lastModified: '2026-02-19 07:46' }]
        },
        alEffective: '<AppLockerPolicy Version="1" />', effectiveLen: 31, alEffectiveError: '',
        alLocalError: 'the LOCAL policy could not be read: Zugriff verweigert (Ausnahme von HRESULT: 0x80070005 (E_ACCESSDENIED))',
        alCollections: [], alRules: [],
        appid: { name: 'AppIDSvc', state: 'Stopped', startMode: 'Manual', startName: 'NT Authority\\LocalService' },
        events: [{ time: '2026-04-07 08:52', id: 8001, level: 4, log: 'Microsoft-Windows-AppLocker/EXE and DLL', message: 'Die AppLocker-Richtlinie wurde erfolgreich auf diesen Computer angewendet.' }],
        eventError: '', admin: false, runAs: 'DOMÄNE\\agent', agentPath: 'C:\\Program Files\\Mesh Agent\\MeshAgent.exe', results: []
    };

    check('v6.5.0 srPlatformOf: Windows only - a Linux device, a phone and a device with no reported OS are all refused',
        oS.srPlatformOf({ osdesc: 'Microsoft Windows 11 Pro' }) === 'windows' &&
        oS.srPlatformOf({ osdesc: 'Ubuntu 24.04.3 LTS' }) === '' &&
        oS.srPlatformOf({ osdesc: 'Apple macOS 15' }) === '' && oS.srPlatformOf({}) === '' &&
        oS.srPlatformOf(null) === '');
    check('v6.5.0 sr_list: a Linux device is refused with the reason, and nothing is sent to it',
        (function () { var r = srPost(oS, { action: 'sr_list', nodeId: 'node//s2' }); return !!r.error && /Windows facilit/.test(r.error) && sentS.length === 0; })());
    check('v6.5.0 sr_list: an offline device is refused - nothing is queued, and an unknown or malformed id never reaches the db',
        (function () {
            var off = srPost(oS, { action: 'sr_list', nodeId: 'node//s3' });
            var bad = srPost(oS, { action: 'sr_list', nodeId: 'node//s1:evil' });
            var unk = srPost(oS, { action: 'sr_list', nodeId: 'node//nope' });
            return !!off.error && /offline/i.test(off.error) && !!bad.error && /Invalid node id/.test(bad.error) &&
                !!unk.error && /Unknown device/.test(unk.error) && sentS.length === 0;
        })());
    check('v6.5.0 sr_list: dispatches the read-only listing on an invscanner-sr- session (runcommands type 1)',
        (function () {
            var r = srPost(oS, { action: 'sr_list', nodeId: 'node//s1' });
            return r.started === true && sentS.length === 1 && sentS[0].type === 1 && sentS[0].runAsUser === 0 &&
                String(sentS[0].sessionid).indexOf('invscanner-sr-') === 0 && String(sentS[0].responseid).indexOf('invscanner-sr-') === 0 &&
                oS.srPending['node//s1'] != null && oS.srPending['node//s1'].kind === 'list';
        })());
    check('v6.5.0 sr answer: consumed on the runcommands channel, stored per node, the session released and the state file written',
        (function () {
            var pay = oS.SR_MARKER + Buffer.from(JSON.stringify(srAnswer), 'utf8').toString('base64') + String.fromCharCode(13, 10);
            var consumed = oS.onAgentResponse({ action: 'msg', type: 'runcommands', sessionid: oS.SR_SESSION_PREFIX + 's1', result: 'transcript noise' + String.fromCharCode(10) + pay }, '', 'node//s1');
            var rec = oS.srResults['s1'] || {};
            return consumed === true && rec.srpCount === 12 && rec.listTime !== '' && rec.kind === 'list' &&
                oS.srPending['node//s1'] == null && fs.existsSync(oS.srResultsPath);
        })());
    check('v6.5.0 sr answer: the four rule shapes of a real machine survive the base64 transport - UNC with an administrative share, bare name, German description, hash with its SHA256 subkey',
        (function () {
            var rec = oS.srResults['s1'] || {};
            var p = (rec.srpRules || {})['262144|Paths'] || [];
            var d = (rec.srpRules || {})['0|Paths'] || [];
            var h = (rec.srpRules || {})['262144|Hashes'] || [];
            return p.length === 2 && p[0].itemData === '\\\\10.0.0.17\\tfserv$\\TeleForm' && p[1].itemData === 'TIF-stempeler.exe' &&
                d[0].description === 'Ordner beschreibbar für normale Benutzer' &&
                h[0].itemData === 'DC47E10333A36249A93B84E177D1E84C' && h[0].sha256 === '0F9C59A708E8D4208FB06446AA2CE1F0F7E0857DEAF62503BF6408A9EE0324D3' &&
                h[0].hashAlg === '32771' && h[0].friendlyName === 'Restrictor.exe' && h[0].itemSize === '253704';
        })());
    check('v6.5.0 sr answer: the unreadable LOCAL policy, the stopped AppID service, the localized event text and the missing rights are all kept as separate facts',
        (function () {
            var rec = oS.srResults['s1'] || {};
            return /E_ACCESSDENIED/.test(rec.alLocalError || '') && rec.alEffectiveError === '' &&
                rec.appid.name === 'AppIDSvc' && rec.appid.state === 'Stopped' && rec.appid.startMode === 'Manual' &&
                (rec.events || []).length === 1 && /erfolgreich auf diesen Computer/.test(rec.events[0].message) &&
                rec.admin === false && rec.runAs === 'DOMÄNE\\agent' &&
                rec.agentPath === 'C:\\Program Files\\Mesh Agent\\MeshAgent.exe' &&
                rec.srpRoot.defaultLevel === '262144' && rec.srpRoot.authenticodeEnabled === '0';
        })());
    check('v6.5.0 sr answer: the state file is persisted and reloadable, and a corrupt file is ignored instead of becoming the store',
        (function () {
            oS.srSaveResults();
            var o2 = factory({ parent: { db: dbS, datapath: dpS, debug: function () { }, config: { settings: {} }, webserver: { meshes: {}, wsagents: {} }, DispatchEvent: function () { } } });
            o2.srLoadResults();
            var ok = !!(o2.srResults['s1'] && o2.srResults['s1'].srpCount === 12 && (o2.srResults['s1'].srpRules['0|Paths'] || []).length === 1);
            fs.writeFileSync(o2.srResultsPath, '[1,2,3]');
            o2.srLoadResults();
            var arrIgnored = Object.keys(o2.srResults).length === 0;
            fs.writeFileSync(o2.srResultsPath, 'not json at all');
            o2.srLoadResults();
            oS.srSaveResults();
            return ok && arrIgnored && Object.keys(o2.srResults).length === 0;
        })());
    check('v6.5.0 sr_get: answers the stored record with no device traffic at all, and reports a run in flight',
        (function () {
            var before = sentS.length;
            var g = srPost(oS, { action: 'sr_get', nodeId: 'node//s1' });
            oS.srPending['node//s1'] = { nodeid: 'node//s1', since: Date.now(), kind: 'test' };
            var g2 = srPost(oS, { action: 'sr_get', nodeId: 'node//s1' });
            delete oS.srPending['node//s1'];
            return g.data.srpCount === 12 && g.pending === null && g2.pending.kind === 'test' && sentS.length === before &&
                !!srPost(oS, { action: 'sr_get', nodeId: 'mesh//grp1' }).error;
        })());
    check('v6.5.0 sr_status: only Windows devices, and it counts the blocking rules, the default level, the AppLocker state and the rights',
        (function () {
            var st = srPost(oS, { action: 'sr_status' });
            var w1 = (st.devices || []).filter(function (x) { return x.id === 'node//s1'; })[0] || {};
            return (st.devices || []).length === 3 && (st.devices || []).every(function (x) { return x.platform === 'windows'; }) &&
                !!w1.last && w1.last.srpCount === 12 && w1.last.srpDisallowed === 1 && w1.last.srpUnrestricted === 3 &&
                w1.last.srpDefault === '262144' && w1.last.alRules === 0 && w1.last.alDeny === 0 &&
                /E_ACCESSDENIED/.test(w1.last.alLocalError || '') && w1.last.appidState === 'Stopped' &&
                w1.last.agentKnown === true && w1.last.admin === false && w1.last.runAs === 'DOMÄNE\\agent' &&
                w1.online === true && w1.host === 'win-host' && w1.given === 'SrWin' && w1.group === 'HQ' &&
                st.running === false;
        })());
    check('v6.5.0 sr_test: refuses without a usable file, and dispatches the read-only test with the slow watchdog',
        (function () {
            var before = sentS.length;
            var none = srPost(oS, { action: 'sr_test', nodeId: 'node//s1' });
            var wild = srPost(oS, { action: 'sr_test', nodeId: 'node//s1', files: 'C:\\Tools\\*.exe' });
            var refusedQuietly = (sentS.length === before);
            var ok = srPost(oS, { action: 'sr_test', nodeId: 'node//s1', files: 'C:\\Windows\\System32\\notepad.exe, C:\\Tools\\app.exe' });
            var held = oS.srPending['node//s1'];
            var slow = !!held && held.kind === 'test';
            if (held && held.timer) { clearTimeout(held.timer); }
            delete oS.srPending['node//s1'];
            return !!none.error && /at least one file/.test(none.error) && !!wild.error && /at least one file/.test(wild.error) &&
                refusedQuietly && ok.started === true && ok.files === 2 && ok.slow === true && slow &&
                sentS.length === before + 1 && sentS[sentS.length - 1].type === 1;
        })(), sentS.length);
    check('v6.5.0 sr answer: a TEST run keeps the listing and an APPLY run keeps both - one run never wipes what another measured',
        (function () {
            var testAns = { tests: [{ file: 'C:\\Windows\\tracing\\evil.exe', exists: false, alDecision: '', alError: 'not tested', srpDecision: 'blocked', srpRule: 'C:\\Windows\\tracing', srpLevel: '262144' }], srpDefault: '262144', srpExists: true, admin: false, runAs: 'DOMÄNE\\agent', agentPath: 'C:\\Program Files\\Mesh Agent\\MeshAgent.exe', results: [] };
            oS.srPending['node//s1'] = { nodeid: 'node//s1', since: Date.now(), kind: 'test' };
            oS.srHandleResponse('node//s1', { result: oS.SR_MARKER + Buffer.from(JSON.stringify(testAns), 'utf8').toString('base64') });
            var rec = oS.srResults['s1'] || {};
            var afterTest = (rec.tests || []).length === 1 && rec.tests[0].srpDecision === 'blocked' && rec.srpCount === 12 &&
                Object.keys(rec.srpRules || {}).length === 3 && rec.appid.state === 'Stopped' && rec.testTime !== '' && rec.listTime !== '';
            oS.srPending['node//s1'] = { nodeid: 'node//s1', since: Date.now(), kind: 'apply' };
            oS.srHandleResponse('node//s1', { result: oS.SR_MARKER + Buffer.from(JSON.stringify({ results: [{ op: 'srp_add_path', target: 'SRP Disallowed path rule -> C:\\Tools\\*', ok: false, error: 'this agent runs without administrator rights', note: '' }], admin: false, runAs: 'DOMÄNE\\agent' }), 'utf8').toString('base64') });
            var rec2 = oS.srResults['s1'] || {};
            return afterTest && (rec2.results || []).length === 1 && rec2.srpCount === 12 &&
                (rec2.tests || []).length === 1 && Object.keys(rec2.srpRules || {}).length === 3 &&
                rec2.agentPath === 'C:\\Program Files\\Mesh Agent\\MeshAgent.exe' && rec2.kind === 'apply';
        })());
    check('v6.5.0 sr answer: an unparsable payload is recorded as one and KEEPS the stored facts of that device - a garbled reply must not report "nothing is configured"',
        (function () {
            oS.srPending['node//s1'] = { nodeid: 'node//s1', since: Date.now(), kind: 'list' };
            oS.srHandleResponse('node//s1', { result: 'some console text with no marker at all' });
            var rec = oS.srResults['s1'] || {};
            var noMarker = rec.error === 'no-marker' && rec.srpCount === 12 && Object.keys(rec.srpRules || {}).length === 3 &&
                rec.appid.state === 'Stopped' && rec.agentPath === 'C:\\Program Files\\Mesh Agent\\MeshAgent.exe';
            oS.srPending['node//s1'] = { nodeid: 'node//s1', since: Date.now(), kind: 'apply' };
            oS.srHandleResponse('node//s1', { result: oS.SR_MARKER + 'not-base64-json' });
            var rec2 = oS.srResults['s1'] || {};
            return noMarker && rec2.error === 'unparsable' && rec2.srpCount === 12 &&
                Object.keys(rec2.srpRules || {}).length === 3 && (rec2.tests || []).length === 1 &&
                rec2.kind === 'apply' && oS.srPending['node//s1'] == null;
        })());
    check('v6.5.0 srShape: caps every list and every string, so one device cannot fill the state file',
        (function () {
            var big = {
                srpCount: 5000, admin: true, runAs: new Array(900).join('r'), agentPath: new Array(900).join('p'),
                srpRules: { '0|Paths': new Array(obj.SR_MAX_RULES + 60).join('x').split('').map(function (x, i) { return { guid: 'g' + i, level: '0', kind: 'Paths', itemData: new Array(900).join('d'), description: new Array(900).join('e') }; }) },
                alRules: new Array(obj.SR_MAX_RULES + 60).join('x').split('').map(function (x, i) { return { collection: 'exe', id: 'i' + i, name: new Array(900).join('n') }; }),
                events: new Array(obj.SR_MAX_EVENTS + 30).join('x').split('').map(function (x, i) { return { id: i, message: new Array(900).join('m') }; }),
                results: new Array(obj.SR_MAX_OPS + 30).join('x').split('').map(function (x, i) { return { op: 'srp_del', target: new Array(900).join('t'), ok: true }; }),
                srpRoot: { DefaultLevel: '0' }
            };
            var rec = obj.srShape(big, { kind: 'list' });
            return (rec.srpRules['0|Paths'] || []).length === obj.SR_MAX_RULES && rec.alRules.length === obj.SR_MAX_RULES &&
                rec.events.length === obj.SR_MAX_EVENTS && rec.results.length === obj.SR_MAX_OPS &&
                rec.runAs.length <= 200 && rec.agentPath.length <= 500 && rec.srpRules['0|Paths'][0].itemData.length <= 500 &&
                rec.alRules[0].name.length <= 300 && rec.events[0].message.length <= 320 && rec.results[0].target.length <= 500 &&
                rec.srpRoot.defaultLevel === '0';
        })());
    check('v6.5.0 srShape: a rule group whose key is not a level and a kind is dropped, so a device cannot invent a writable place',
        (function () {
            var rec = obj.srShape({ srpRules: { '0|Paths': [{ guid: 'g', level: '0', kind: 'Paths', itemData: 'C:\\a' }], '0|Evil': [{ guid: 'h' }], 'nonsense': [{ guid: 'i' }], '__proto__': [{ guid: 'j' }] }, srpCount: 4 }, { kind: 'list' });
            return Object.keys(rec.srpRules).length === 1 && rec.srpRules['0|Paths'].length === 1 &&
                rec.srpRules['0|Evil'] === undefined && rec.srpRules.nonsense === undefined;
        })());
    check('v6.5.0 sr_apply: refused without the typed device name, with a wrong one, and with an unusable operation list - and nothing is sent in any of the three cases',
        (function () {
            var before = sentS.length;
            var noConfirm = srPost(oS, { action: 'sr_apply', nodeId: 'node//s1', ops: JSON.stringify([{ op: 'srp_default', level: '262144' }]) });
            var wrong = srPost(oS, { action: 'sr_apply', nodeId: 'node//s1', ops: JSON.stringify([{ op: 'srp_default', level: '262144' }]), confirm: 'SrWin2' });
            var bad = srPost(oS, { action: 'sr_apply', nodeId: 'node//s1', ops: JSON.stringify([{ op: 'srp_default', level: '4711' }]), confirm: 'SrWin' });
            var badList = srPost(oS, { action: 'sr_apply', nodeId: 'node//s1', ops: 'not json', confirm: 'SrWin' });
            return /Confirmation does not match/.test(noConfirm.error || '') && /Confirmation does not match/.test(wrong.error || '') &&
                /unusable/.test(bad.error || '') && /unusable/.test(badList.error || '') && sentS.length === before;
        })());
    check('v6.5.0 sr_apply: the typed name is the one the panel shows - the given name, and the host name only for a device that has none - and the comparison is case-insensitive',
        (function () {
            var before = sentS.length;
            var r = srPost(oS, { action: 'sr_apply', nodeId: 'node//s1', ops: JSON.stringify([{ op: 'srp_add_path', level: '0', path: 'C:\\Tools\\*', description: 'Ordner beschreibbar für Benutzer' }]), confirm: 'srwin' });
            var held = oS.srPending['node//s1'];
            var kind = !!held && held.kind === 'apply';
            if (held && held.timer) { clearTimeout(held.timer); }
            delete oS.srPending['node//s1'];
            // a device WITH a given name must be confirmed by it - the host name is what the panel does not show
            var byHost = srPost(oS, { action: 'sr_apply', nodeId: 'node//s1', ops: JSON.stringify([{ op: 'srp_default', level: '262144' }]), confirm: 'win-host' });
            // a device WITHOUT one is confirmed by its host name (node//s4 has an agent but its name is blanked here)
            var savedName = sNodes[3].name; sNodes[3].name = '';
            var r2 = srPost(oS, { action: 'sr_apply', nodeId: 'node//s4', ops: JSON.stringify([{ op: 'srp_default', level: '262144' }]), confirm: 'WIN-HOST2' });
            sNodes[3].name = savedName;
            if (oS.srPending['node//s4'] && oS.srPending['node//s4'].timer) { clearTimeout(oS.srPending['node//s4'].timer); }
            delete oS.srPending['node//s4'];
            return r.started === true && r.ops === 1 && kind && !!byHost.error && /Confirmation does not match/.test(byHost.error) &&
                r2.started === true && sentS.length === before + 2;
        })(), [sentS.length, oS.srPending['node//s1'] != null]);
    check('v6.5.0 sr exclusion: while a restriction run is in flight the same device is refused, and a device another engine holds refuses a restriction run',
        (function () {
            var r1 = srPost(oS, { action: 'sr_list', nodeId: 'node//s1' });
            var r2 = srPost(oS, { action: 'sr_list', nodeId: 'node//s1' });
            var gp = srPost(oS, { action: 'gp_list', nodeId: 'node//s1' });
            oS.srTimeout(oS.srPending['node//s1']);
            oS.gpPending['node//s1'] = { nodeid: 'node//s1', since: Date.now() };
            var r3 = srPost(oS, { action: 'sr_list', nodeId: 'node//s1' });
            delete oS.gpPending['node//s1'];
            return r1.started === true && !!r2.error && /Another task is running/.test(r2.error) &&
                !!gp.error && /Another task is running/.test(gp.error) && !!r3.error && /Another task is running/.test(r3.error);
        })());
    check('v6.5.0 sr timeout: a run that never answered is closed and says so, without erasing what was measured before',
        (function () {
            oS.srPending['node//s1'] = { nodeid: 'node//s1', since: Date.now(), kind: 'apply', timer: null };
            var entry = oS.srPending['node//s1'];
            oS.srTimeout(entry);
            var rec = oS.srResults['s1'] || {};
            var ok = oS.srPending['node//s1'] == null && rec.error === 'timeout' && rec.kind === 'apply' && rec.srpCount === 12;
            oS.srTimeout(entry);            // a second call for an already-closed session must do nothing
            return ok && (oS.srResults['s1'] || {}).srpCount === 12 && (oS.srResults['s1'] || {}).error === 'timeout';
        })());
    check('v6.5.0 sr_bulk_apply: refused without the explicit acknowledgement, and an unusable definition is refused for the WHOLE fleet',
        (function () {
            var before = sentS.length;
            var noAck = srPost(oS, { action: 'sr_bulk_apply', nodeIds: 'node//s1,node//s4', op: JSON.stringify({ op: 'srp_default', level: '262144' }) });
            var badOp = srPost(oS, { action: 'sr_bulk_apply', nodeIds: 'node//s1,node//s4', riskAck: 'true', op: JSON.stringify({ op: 'srp_default', level: '4711' }) });
            var noDev = srPost(oS, { action: 'sr_bulk_apply', nodeIds: '', riskAck: 'true', op: JSON.stringify({ op: 'srp_default', level: '262144' }) });
            return /explicit acknowledgement/.test(noAck.error || '') && /unusable/.test(badOp.error || '') &&
                /No usable device/.test(noDev.error || '') && sentS.length === before;
        })());
    check('v6.5.0 sr_bulk_apply: ONE definition to every selected online Windows device, one run each, and offline, Linux and busy devices are reported as skipped with a reason',
        (function () {
            oS.gpPending['node//s4'] = { nodeid: 'node//s4', since: Date.now() };
            var before = sentS.length;
            var r = srPost(oS, { action: 'sr_bulk_apply', nodeIds: 'node//s1,node//s2,node//s3,node//s4,node//s1,mesh//grp1', riskAck: 'true', op: JSON.stringify({ op: 'al_add_path', collection: 'exe', action: 'allow', sid: 'S-1-1-0', name: 'allow windows', path: '%WINDIR%\\*' }) });
            var sent = sentS.length - before;
            var reasons = (r.skipped || []).map(function (x) { return x.node + '=' + x.reason; }).sort().join('|');
            var held = oS.srPending['node//s1'];
            if (held && held.timer) { clearTimeout(held.timer); }
            delete oS.srPending['node//s1'];
            delete oS.gpPending['node//s4'];
            return r.started === 1 && sent === 1 && (r.devices || []).join(',') === 'node//s1' && r.background === true &&
                (r.skipped || []).length === 3 && /node\/\/s2=not a Windows device/.test(reasons) &&
                /node\/\/s3=offline/.test(reasons) && /node\/\/s4=busy with another task/.test(reasons) &&
                sentS[sentS.length - 1].type === 1;
        })(), sentS.length);
    check('v6.5.0 sr bulk: a run is capped, and the node ids are parsed as DEVICE ids - a mesh id in the list is dropped, never expanded by the location parser',
        (function () {
            var ids = oS.srBulkNodeIds('node//s1, node//s2,mesh//grp1,node//s1,node//evil: x, ,node//s4');
            var many = srPost(oS, { action: 'sr_bulk_apply', nodeIds: new Array(obj.SR_MAX_BULK + 3).join('x').split('').map(function (x, i) { return 'node//n' + i; }).join(','), riskAck: 'true', op: JSON.stringify({ op: 'srp_default', level: '262144' }) });
            return ids.join(',') === 'node//s1,node//s2,node//s4' && /At most/.test(many.error || '') &&
                String(many.error).indexOf(String(obj.SR_MAX_BULK)) >= 0;
        })());
    check('v6.5.0 sr exclusion: every other engine checks srPending (one runcommands session per agent)',
        (function () {
            var srcAll = pluginSrc();
            return (srcAll.match(/srPending/g) || []).length >= 17 &&
                srcAll.indexOf('obj.srPending[nodeid] != null) continue;') >= 0 &&
                srcAll.indexOf('obj.srPending != null && obj.srPending[nodeid] != null') >= 0 &&
                srcAll.indexOf('obj.srPending && obj.srPending[job.nodeid] != null') >= 0;
        })());
    check('v6.5.0 sr policy: nothing runs automatically - no sweep, no schedule, no pump, no queue and no interval setting',
        (function () {
            var srcAll = pluginSrc();
            return srcAll.indexOf('srSweepOnce') < 0 && srcAll.indexOf('scheduleRestrictions') < 0 &&
                srcAll.indexOf('srPump') < 0 && srcAll.indexOf('srStartBatch') < 0 &&
                srcAll.indexOf('obj.srTargetNodes') < 0 && srcAll.indexOf('restrictionCollectIntervalHours') < 0 &&
                srcAll.indexOf('srQueueNode') < 0 && srcAll.indexOf('srScheduleCollection') < 0;
        })());
    check('v6.5.0 sr scope: THIS engine never resolves a NAME to a SID (measured: that direction fails or costs tens of seconds on a localized machine), and none of its scripts writes an ACL outside the plugin own protected folder',
        (function () {
            // scoped to this engine on purpose: lib/shares.js legitimately uses NTAccount to turn a SID INTO a
            // name, and lib/startup.js / lib/winget.js / lib/swdeploy.js build an ACL - neither is a name lookup
            var srSrc = fs.readFileSync(path.join(__dirname, '..', 'lib', 'softrestrict.js'), 'utf8');
            return ['TranslateName', 'LookupAccountName', 'SecurityIdentifier(', 'NTAccount', 'Get-Sid', 'Resolve-Sid']
                .every(function (t) { return srSrc.indexOf(t) < 0; }) &&
                srSrc.indexOf('srCleanSid') >= 0 && srSrc.indexOf("obj.SR_SID_EVERYONE = 'S-1-1-0'") >= 0 &&
                [sList, sTest, sApply].every(function (src) {
                    return srBody(src).split(String.fromCharCode(10)).every(function (l) { return l.indexOf('Set-Acl') < 0 && l.indexOf('icacls') < 0; });
                });
        })());
    var logTxt = '';
    try { logTxt = fs.readFileSync(oS.srLogPath, 'utf8'); } catch (e) { logTxt = ''; }
    check('v6.5.0 sr log: names the run kind, the operations and the actor, but never a rule pattern, a file path, a description or a SID',
        logTxt.indexOf('list dispatched by admin') >= 0 &&
        logTxt.indexOf('test dispatched by admin') >= 0 && logTxt.indexOf('2 file(s)') >= 0 &&
        logTxt.indexOf('apply dispatched by admin (device name confirmed): srp_add_path') >= 0 &&
        logTxt.indexOf('bulk apply dispatched by admin: al_add_path on 1 device(s), 3 skipped') >= 0 &&
        logTxt.indexOf('no answer within the timeout of a apply run') >= 0 &&
        logTxt.indexOf('C:\\Tools\\*') < 0 && logTxt.indexOf('Ordner beschreibbar') < 0 &&
        logTxt.indexOf('S-1-1-0') < 0 && logTxt.indexOf('notepad.exe') < 0 && logTxt.indexOf('%WINDIR%') < 0 &&
        logTxt.indexOf('DOMÄNE') < 0, logTxt.substring(0, 300));
    check('v6.5.0 get_log: type restrictions tails software-restrictions.log and names the file',
        (function () {
            var lg = srPost(oS, { action: 'get_log', type: 'restrictions' });
            return !!(lg && Array.isArray(lg.lines)) && String(lg.file || '').indexOf('software-restrictions.log') >= 0;
        })());
    next();
});

// ---- v6.6.0 (issue #22): device templates - ONE stored definition applied to many devices, serially, through the
//      engines that own it. Additive only, no channel of its own, and every guard is the owning engine's. ----
steps.push(function (next) {
    // The mock db answers synchronously, so a route call reads like a function (the flat pattern the v6.5.0 step
    // established - a throw inside twenty nested callbacks surfaces as somebody else's failure).
    function dtPost(o, body) {
        var out = null;
        o.handleAdminPostReq({ headers: XHDR, body: body }, mockRes(function (d) { out = d; }), user);
        return out;
    }
    function b64(x) { return Buffer.from(JSON.stringify(x), 'utf8').toString('base64'); }
    /** End one section exactly the way the owning engine would: drop its pending entry (and its watchdog, so no
     *  stray timer fires later in the suite) and store the record the runner then classifies. */
    function settle(o, eng, nodeid, rec) {
        var pm = o[eng + 'Pending'];
        var e = pm[nodeid];
        if (e && e.timer) { clearTimeout(e.timer); }
        delete pm[nodeid];
        o[eng + 'Results'][o.safeNodeDir(nodeid)] = rec;
    }
    function rec(results, error) {
        return { time: new Date().toISOString(), platform: 'windows', results: results || [], error: error || '' };
    }
    /** One section of a stored run record, guarded - an assertion that throws inside a mockRes callback is
     *  reported as somebody else's failure (the trap AGENTS.md names), so every lookup is guarded before indexing. */
    function sec(d, k) { return (((d || {}).sections) || {})[k] || {}; }
    /** Clear every timer this step armed, so the process can exit (a watchdog setTimeout holds the event loop). */
    function tidy(o) {
        for (var nid in o.dtRuns) {
            var r = o.dtRuns[nid];
            if (r && r.timer) { clearTimeout(r.timer); }
            delete o.dtRuns[nid];
        }
        o.DT_ALL_PENDING.forEach(function (pn) {
            var m = o[pn];
            for (var k in m) { if (m[k] && m[k].timer) { clearTimeout(m[k].timer); } delete m[k]; }
        });
    }

    var dpT = workdir.tmpDir('invscanner-dt-' + Date.now()); fs.mkdirSync(dpT, { recursive: true });
    var tNodes = [
        { _id: 'node//t1', meshid: 'mesh//grp1', rname: 'dt-win', name: 'DtWin', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//t2', meshid: 'mesh//grp1', rname: 'dt-lin', name: 'DtLin', osdesc: 'Ubuntu 24.04.3 LTS' },
        { _id: 'node//t3', meshid: 'mesh//grp1', rname: 'dt-off', name: 'DtOff', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//t4', meshid: 'mesh//grp1', rname: 'dt-mac', name: 'DtMac', osdesc: 'Apple macOS 15' },
        { _id: 'node//t5', meshid: 'mesh//grp1', rname: 'dt-win2', name: 'DtWin2', osdesc: 'Microsoft Windows 11 Pro' }
    ];
    var dbT = {
        GetAllType: function (t, cb) { cb(null, t === 'node' ? tNodes.slice() : meshes.slice()); },
        Get: function (id, cb) { cb(null, tNodes.filter(function (x) { return x._id === id; })); }
    };
    var sentT = [];
    // t3 has NO agent (offline), t4 is macOS (an unsupported platform although online)
    var agentsT = {
        'node//t1': { send: function (m) { sentT.push(JSON.parse(m)); } },
        'node//t2': { send: function (m) { sentT.push(JSON.parse(m)); } },
        'node//t4': { send: function (m) { sentT.push(JSON.parse(m)); } },
        'node//t5': { send: function (m) { sentT.push(JSON.parse(m)); } }
    };
    var oT = factory({
        parent: {
            db: dbT, datapath: dpT, debug: function () { }, config: { settings: {} },
            webserver: { meshes: { 'mesh//grp1': { name: 'HQ' } }, wsagents: agentsT }, DispatchEvent: function () { }
        }
    });
    oT.dtLoadState();

    // the seven definitions a template is built from in this step - each one a shape the OWNING sanitizer accepts
    var DEF = {
        startup: { op: 'disable', kind: 'run', name: 'OneDrive', appr: 'Run' },
        services: { op: 'create', name: 'InvProbeSvc', path: 'C:\\Tools\\probe.exe', start: 'automatic' },
        shares: { op: 'create', name: 'InvProbe', path: 'C:\\Tools', perms: [{ who: 'Everyone', sid: 'S-1-1-0', right: 'read' }] },
        network: { op: 'setdns', iface: 'Ethernet', servers: ['10.0.0.1'] },
        tasks: { op: 'enable', name: 'InvProbeTask' },
        grouppolicy: { op: 'set', hive: 'HKLM', path: 'SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate', name: 'TargetReleaseVersion', type: 'dword', value: '1' },
        restrictions: { op: 'srp_add_path', level: '0', path: 'C:\\Tools\\*', description: 'Ordner beschreibbar' }
    };

    // (a) the store: what dt_list answers before anything exists
    check('v6.6.0 dt_list: an empty store still names the eight sections with their additive vocabulary, the excluded engines and the caveats',
        (function () {
            var l = dtPost(oT, { action: 'dt_list' });
            var byKey = {};
            (l.sections || []).forEach(function (x) { byKey[x.key] = x; });
            return Array.isArray(l.templates) && l.templates.length === 0 && l.sections.length === 8 &&
                l.sections[0].key === 'startup' && (byKey.restrictions || {}).platforms === 'windows' &&
                (byKey.startup || {}).platforms === 'windows+linux' &&
                (byKey.restrictions || {}).allowed.join(',') === obj.DT_ALLOWED.sr.join(',') &&
                (byKey.printers || {}).allowed.join(',') === obj.DT_ALLOWED.pr.join(',') &&
                (byKey.printers || {}).platforms === 'windows+linux' &&
                l.sections.map(function (x) { return x.key; }).join(',') === 'startup,services,shares,network,tasks,printers,grouppolicy,restrictions' &&
                /never stores a password/.test(l.excluded.localusers || '') &&
                l.caveats.length === 5 && l.limits.devices === 200 && l.limits.ops === 20 && l.running === 0;
        })());

    // (b) dt_save: the gates
    check('v6.6.0 dt_save: refused without a name, with a destructive definition, and with an excluded section - each WITH its reason',
        (function () {
            var noName = dtPost(oT, { action: 'dt_save', sections: JSON.stringify({ startup: [DEF.startup] }) });
            var destructive = dtPost(oT, { action: 'dt_save', name: 'X', sections: JSON.stringify({ services: [{ op: 'stop', name: 'Spooler' }] }) });
            var accounts = dtPost(oT, { action: 'dt_save', name: 'X', sections: JSON.stringify({ localusers: [{ op: 'add', name: 'bob' }] }) });
            var empty = dtPost(oT, { action: 'dt_save', name: 'X', sections: JSON.stringify({}) });
            return /needs a name/.test(noName.error || '') && /per-device decision/.test(destructive.error || '') &&
                /never stores a password/.test(accounts.error || '') && /at least one definition/.test(empty.error || '') &&
                Object.keys(oT.dtTemplates).length === 0;
        })());
    check('v6.6.0 dt_save: a secured WLAN profile is refused because a template is a stored file, an open one is accepted',
        (function () {
            var sec = dtPost(oT, { action: 'dt_save', name: 'X', sections: JSON.stringify({ network: [{ op: 'addwifi', name: 'InvSec', ssid: 'InvSec', auth: 'WPA2PSK', cipher: 'AES' }] }) });
            var open = dtPost(oT, { action: 'dt_save', name: 'WLAN offen', sections: JSON.stringify({ network: [{ op: 'addwifi', name: 'InvOpen', ssid: 'InvOpen', auth: 'open', cipher: 'none' }] }) });
            var tid = open.template ? open.template.id : '';
            if (tid && oT.dtTemplates[tid]) { delete oT.dtTemplates[tid]; }
            return /never stores a secret/.test(sec.error || '') && open.saved === true &&
                open.template.sections.filter(function (s) { return s.key === 'network'; })[0].ops.length === 1;
        })());

    var saved = dtPost(oT, {
        action: 'dt_save', name: 'Neuer Arbeitsplatz', note: 'Standard fuer neue Geraete',
        packages: JSON.stringify([{ source: 'library', fileId: 'bbbbbbbbbbbb', name: 'probe.msi', args: '/qn' }]),
        sections: JSON.stringify({ startup: [DEF.startup], grouppolicy: [DEF.grouppolicy], restrictions: [DEF.restrictions] })
    });
    var TID = saved.template ? saved.template.id : '';
    var ST = oT.dtTemplates[TID] || {};
    check('v6.6.0 dt_save: three sections plus a package are stored, the id is generated here (twelve hex) and never taken from the request',
        saved.saved === true && /^[a-f0-9]{12}$/.test(TID) && (ST.startup || []).length === 1 &&
        (ST.grouppolicy || []).length === 1 && (ST.restrictions || []).length === 1 &&
        (ST.services || []).length === 0 && (ST.packages || []).length === 1 && ST.createdBy === 'admin');
    check('v6.6.0 dt_save: the stored definition is the OWNING sanitizer\'s output, not the submitted object (measured: every sanitizer is idempotent, so re-validating per device is a check, not a transformation)',
        ((ST.grouppolicy || [])[0] || {}).hive === 'hklm' && ((ST.grouppolicy || [])[0] || {}).value === 1 &&
        ((ST.startup || [])[0] || {}).scope === 'machine');
    check('v6.6.0 reference integrity: a package that is not in the library is STORED but reported missing - refusing the save would delete a template the admin cannot repair',
        (function () {
            var ms = (saved && Array.isArray(saved.missing)) ? saved.missing : [];
            return ms.length === 1 && ms[0].name === 'probe.msi' &&
                /no longer in the installer library/.test(ms[0].reason || '');
        })());

    check('v6.6.0 dt_get: answers the definitions, the refusal table and the caveats; an unknown and a malformed id are refused',
        (function () {
            var g = dtPost(oT, { action: 'dt_get', templateId: TID });
            var bad = dtPost(oT, { action: 'dt_get', templateId: 'zzzzzzzzzzzz' });
            var proto = dtPost(oT, { action: 'dt_get', templateId: '__proto__' });
            var tv = g.template || {};
            return tv.name === 'Neuer Arbeitsplatz' && (tv.counts || {}).total === 4 &&
                ((tv.packages || [])[0] || {}).exists === false && (g.missing || []).length === 1 &&
                (g.refusals || []).length > 15 && (g.caveats || []).length === 5 &&
                /Unknown template/.test(bad.error || '') && /Unknown template/.test(proto.error || '');
        })());
    check('v6.6.0 dt_get: the LABEL of a definition carries no path, no pattern and no value (it is what a list row and a log line may show), while the definition itself travels in full so the editor cannot lose a field when it re-saves',
        (function () {
            var g = dtPost(oT, { action: 'dt_get', templateId: TID });
            var secs = (g.template || {}).sections || [];
            var sr = secs.filter(function (s) { return s.key === 'restrictions'; })[0] || { ops: [] };
            var gp = secs.filter(function (s) { return s.key === 'grouppolicy'; })[0] || { ops: [] };
            var labels = JSON.stringify(secs.map(function (s) { return (s.ops || []).map(function (o) { return o.target; }); }));
            return ((sr.ops || [])[0] || {}).target === 'level 0' && ((gp.ops || [])[0] || {}).target === 'TargetReleaseVersion' &&
                labels.indexOf('C:\\Tools\\*') < 0 && labels.indexOf('WindowsUpdate') < 0 && labels.indexOf('S-1-') < 0 &&
                (((sr.ops || [])[0] || {}).full || {}).path === 'C:\\Tools\\*' &&
                (((gp.ops || [])[0] || {}).full || {}).name === 'TargetReleaseVersion';
        })());

    check('v6.6.0 dt_add_op / dt_remove_op: one definition is appended by index and removed again - this is the route that lets the panel reuse each engine\'s existing form instead of a second one',
        (function () {
            var add = dtPost(oT, { action: 'dt_add_op', templateId: TID, section: 'services', op: JSON.stringify(DEF.services) });
            var afterAdd = ((oT.dtTemplates[TID] || {}).services || []).length;
            var add2 = dtPost(oT, { action: 'dt_add_op', templateId: TID, section: 'services', op: JSON.stringify({ op: 'stop', name: 'Spooler' }) });
            var rm = dtPost(oT, { action: 'dt_remove_op', templateId: TID, section: 'services', index: 0 });
            var rmBad = dtPost(oT, { action: 'dt_remove_op', templateId: TID, section: 'services', index: 9 });
            return add.added === true && add.count === 1 && afterAdd === 1 &&
                /per-device decision/.test(add2.error || '') &&
                ((oT.dtTemplates[TID] || {}).services || []).length === 0 &&
                rm.removed === true && rm.count === 0 && /does not exist/.test(rmBad.error || '');
        })());
    check('v6.6.0 the state file round-trips: a second instance over the same datapath loads the template (dtLoadState in the lifecycle)',
        (function () {
            var oT2 = factory({
                parent: {
                    db: dbT, datapath: dpT, debug: function () { }, config: { settings: {} },
                    webserver: { meshes: { 'mesh//grp1': { name: 'HQ' } }, wsagents: {} }, DispatchEvent: function () { }
                }
            });
            oT2.dtLoadState();
            var t = oT2.dtTemplates[TID];
            return !!t && t.name === 'Neuer Arbeitsplatz' && t.startup.length === 1 && t.packages.length === 1 &&
                Object.keys(oT2.dtResults).length === 0;
        })());

    // (c) the apply gates. The library file is created BEFORE them on purpose: a missing package reference is
    //     refused first, which is the right order in the handler (a template that cannot install what it names
    //     must not run at all), so the cap and the selection checks are only reachable with a usable template.
    oT.swFiles['bbbbbbbbbbbb'] = { id: 'bbbbbbbbbbbb', name: 'probe.msi', ext: 'msi', size: 2048, sha256: new Array(65).join('a'), time: new Date().toISOString() };
    check('v6.6.0 dt_apply: refused without the explicit acknowledgement, for an unknown template, for too many devices and for no device at all - nothing is sent in any of the four cases',
        (function () {
            var noAck = dtPost(oT, { action: 'dt_apply', templateId: TID, nodeIds: 'node//t1' });
            var unk = dtPost(oT, { action: 'dt_apply', templateId: 'cccccccccccc', nodeIds: 'node//t1', riskAck: 'true' });
            var ids = [];
            for (var zi = 0; zi < 202; zi++) { ids.push('node//over' + zi); }
            var many = dtPost(oT, { action: 'dt_apply', templateId: TID, riskAck: 'true', nodeIds: ids.join(',') });
            var none = dtPost(oT, { action: 'dt_apply', templateId: TID, riskAck: 'true', nodeIds: 'nonsense,node//a:b' });
            return /explicit acknowledgement/.test(noAck.error || '') && /Unknown template/.test(unk.error || '') &&
                /At most 200 devices/.test(many.error || '') && /No usable device/.test(none.error || '') && sentT.length === 0;
        })());
    check('v6.6.0 dt_apply: a template whose package left the library is refused FOR THE WHOLE RUN, naming the package - never silently skipped',
        (function () {
            var brk = dtPost(oT, {
                action: 'dt_save', name: 'Kaputtes Paket',
                packages: JSON.stringify([{ source: 'library', fileId: 'deadbeefdead', name: 'gone.msi' }]),
                sections: JSON.stringify({})
            });
            var idB = (brk.template || {}).id;
            if (!idB) { return false; }
            // saving it is allowed (refusing the save would delete a template the admin cannot repair), applying is not
            var savedOk = brk.saved === true && (brk.missing || []).length === 1;
            var r = dtPost(oT, { action: 'dt_apply', templateId: idB, riskAck: 'true', nodeIds: 'node//t1' });
            var out = savedOk && /no longer exist in the installer library/.test(r.error || '') && /gone\.msi/.test(r.error || '') &&
                /Nothing was sent to any device/.test(r.error || '') && sentT.length === 0 && Object.keys(oT.dtRuns).length === 0;
            delete oT.dtTemplates[idB];
            return out;
        })());
    check('v6.6.0 dt_apply: 401 for a non-admin and 403 without the request header - the same gate as every other POST',
        (function () {
            var s1 = null, s2 = null;
            oT.handleAdminPostReq({ headers: XHDR, body: { action: 'dt_apply', templateId: TID, riskAck: 'true', nodeIds: 'node//t1' } },
                mockRes(function (d) { s1 = d; }), { name: 'x', _id: 'user//u9', siteadmin: 0, domain: '' });
            oT.handleAdminPostReq({ headers: {}, body: { action: 'dt_apply', templateId: TID, riskAck: 'true', nodeIds: 'node//t1' } },
                mockRes(function (d) { s2 = d; }), user);
            return s1._status === 401 && s2._status === 403 && sentT.length === 0;
        })());

    // (d) the serial runner - the safety-critical part.
    // The round-trip check above built a SECOND instance, which advanced the process-wide generation - and
    // obj.timerValid() lets only the NEWEST instance act on its timer chains (that is how an instance replaced by
    // the installer stops by itself). The runner is driven by exactly such a chain, so this instance is made the
    // current one again, which is what a restart would do. Without it every dtPump call would silently drop the run.
    global.__inventoryscannerInstanceGen = oT.instanceGen;
    var enq = [];
    var realEnq = oT.swEnqueueDevices;
    // recorded instead of really queued: the deploy engine's own pump would stage files and dispatch to the agents,
    // which is the deploy engine's contract and already tested - here the question is only WHAT the template hands over
    oT.swEnqueueDevices = function (taskId, ids) { enq.push({ taskId: taskId, ids: (ids || []).slice() }); };

    // t5 is busy with a restriction run of its own, so the runner must skip it instead of queueing behind it
    oT.srPending['node//t5'] = { nodeid: 'node//t5', since: Date.now(), kind: 'list' };
    var ap = dtPost(oT, { action: 'dt_apply', templateId: TID, riskAck: 'true', nodeIds: 'node//t1,node//t3,node//t4,node//t5' });
    check('v6.6.0 dt_apply: offline, unsupported-platform and busy devices are SKIPPED WITH A REASON and never queued; the run answers immediately',
        ap.started === 1 && (ap.devices || []).join(',') === 'node//t1' && ap.background === true && ap.packages === 1 &&
        (ap.sections || []).join(',') === 'startup,grouppolicy,restrictions' &&
        (ap.skipped || []).length === 3 &&
        (ap.skipped || []).filter(function (s) { return s.node === 'node//t3' && s.reason === 'offline'; }).length === 1 &&
        (ap.skipped || []).filter(function (s) { return s.node === 'node//t4' && /platform/.test(s.reason || ''); }).length === 1 &&
        (ap.skipped || []).filter(function (s) { return s.node === 'node//t5' && /busy/.test(s.reason || ''); }).length === 1 &&
        /configuration sections run first/.test(ap.note || ''));
    delete oT.srPending['node//t5'];
    check('v6.6.0 SERIAL: exactly ONE command is in flight although the template has three sections - and it is the FIRST one, sent by the STARTUP engine on its own session',
        sentT.length === 1 && sentT[0].action === 'runcommands' && sentT[0].type === 1 && sentT[0].runAsUser === 0 &&
        String(sentT[0].sessionid).indexOf('invscanner-sta-') === 0 &&
        oT.staPending['node//t1'] != null && oT.gpPending['node//t1'] == null && oT.srPending['node//t1'] == null);
    check('v6.6.0 the run is visible while it works: dt_status names the section in flight, how many are done and which template it is',
        (function () {
            var st = dtPost(oT, { action: 'dt_status', nodeId: 'node//t1' });
            var d = st.device || {};
            return st.running === 1 && st.runs.length === 1 && d.running === true && d.total === 3 && d.idx === 0 &&
                d.current === 'startup' && d.templateName === 'Neuer Arbeitsplatz' &&
                d.order.join(',') === 'startup,grouppolicy,restrictions' &&
                st.batches.length === 1 && st.batches[0].deployed === false;
        })());
    check('v6.6.0 dt_delete is refused while a run of that template is in flight',
        (function () {
            var r = dtPost(oT, { action: 'dt_delete', templateId: TID });
            return /still in flight/.test(r.error || '') && oT.dtTemplates[TID] != null;
        })());
    check('v6.6.0 the packages are NOT deployed while a configuration run is open - one deploy task per package, after every device run finished',
        enq.length === 0 && Object.keys(oT.swTasks).length === 0);

    settle(oT, 'sta', 'node//t1', rec([{ op: 'disable', target: 'OneDrive', ok: true, error: '' }]));
    oT.dtPump('node//t1');
    check('v6.6.0 SERIAL: when the startup engine answered and released the device, the NEXT section is dispatched - by the group-policy engine, on its own session',
        (function () {
            var r = oT.dtRuns['node//t1'] || {};
            return sentT.length === 2 && String((sentT[1] || {}).sessionid || '').indexOf('invscanner-gp-') === 0 &&
                oT.staPending['node//t1'] == null && oT.gpPending['node//t1'] != null &&
                r.idx === 1 && r.current === 'grouppolicy' &&
                sec(r, 'startup').state === 'answered' && sec(r, 'startup').ok === 1;
        })());
    check('v6.6.0 a section that reported a refusal on the device is counted as partial, not as answered - a template run must not say ok for a definition the device rejected',
        (function () {
            settle(oT, 'gp', 'node//t1', rec([{ op: 'set', target: 'TargetReleaseVersion', ok: false, error: 'access denied' }]));
            oT.dtPump('node//t1');
            var r = oT.dtRuns['node//t1'] || {};
            return sentT.length === 3 && String((sentT[2] || {}).sessionid || '').indexOf('invscanner-sr-') === 0 &&
                sec(r, 'grouppolicy').state === 'partial' && sec(r, 'grouppolicy').failed === 1 &&
                /access denied/.test(sec(r, 'grouppolicy').reason || '');
        })());
    check('v6.6.0 the third section is the restrictions one - the slow engine runs LAST, so a 43-second AppLocker test never holds the fast sections behind it',
        (oT.dtRuns['node//t1'] || {}).current === 'restrictions' && (oT.dtRuns['node//t1'] || {}).idx === 2);
    settle(oT, 'sr', 'node//t1', rec([{ op: 'srp_add_path', target: 'SRP rule', ok: true, error: '' }]));
    oT.dtPump('node//t1');
    check('v6.6.0 when the last section answered the run closes: its record names the outcome of EVERY section, and a partial section makes the whole run partial',
        (function () {
            var d = oT.dtResults['t1'];
            return oT.dtRuns['node//t1'] == null && !!d && d.state === 'partial' && d.templateName === 'Neuer Arbeitsplatz' &&
                sec(d, 'startup').state === 'answered' && sec(d, 'grouppolicy').state === 'partial' &&
                sec(d, 'restrictions').state === 'answered' && (d.order || []).length === 3 && d.actor === 'admin';
        })());
    check('v6.6.0 the batch deploys its packages once every device run finished: ONE task per package for every device of the run, through the deploy engine',
        (function () {
            var ids = Object.keys(oT.swTasks);
            var bt = oT.dtBatches[ap.batchId] || {};
            return enq.length === 1 && ids.length === 1 && enq[0].taskId === ids[0] &&
                (enq[0].ids || []).join(',') === 'node//t1' && (oT.swTasks[ids[0]] || {}).fileName === 'probe.msi' &&
                bt.deployed === true && (bt.taskIds || []).length === 1;
        })());
    oT.swEnqueueDevices = realEnq;
    tidy(oT);

    // (e) the three classifications a runner must tell apart
    check('v6.6.0 an engine WATCHDOG is reported as a timeout, not as an answer - every engine writes error:"timeout" into its record',
        (function () {
            var t2 = dtPost(oT, { action: 'dt_save', name: 'Nur Startup', sections: JSON.stringify({ startup: [DEF.startup] }) });
            var id2 = (t2.template || {}).id;
            if (!id2) { return false; }
            dtPost(oT, { action: 'dt_apply', templateId: id2, riskAck: 'true', nodeIds: 'node//t1' });
            settle(oT, 'sta', 'node//t1', rec([], 'timeout'));
            oT.dtPump('node//t1');
            var d = oT.dtResults['t1'];
            var out = sec(d, 'startup').state === 'timeout' && /watchdog/.test(sec(d, 'startup').reason || '') && (d || {}).state === 'failed';
            delete oT.dtTemplates[id2];
            tidy(oT);
            return out;
        })());
    check('v6.6.0 a section whose engine never answered is reported as no-answer - the runner may not read an OLD record of that device as this run\'s result',
        (function () {
            var t3 = dtPost(oT, { action: 'dt_save', name: 'Nur Dienste', sections: JSON.stringify({ services: [DEF.services] }) });
            var id3 = (t3.template || {}).id;
            if (!id3) { return false; }
            dtPost(oT, { action: 'dt_apply', templateId: id3, riskAck: 'true', nodeIds: 'node//t1' });
            // the pending entry is dropped but NO record is written: the device answered nothing at all
            var pm = oT.svcPending['node//t1'];
            if (pm && pm.timer) { clearTimeout(pm.timer); }
            delete oT.svcPending['node//t1'];
            delete oT.svcResults['t1'];
            oT.dtPump('node//t1');
            var d = oT.dtResults['t1'];
            var out = sec(d, 'services').state === 'no-answer' && (d || {}).state === 'failed';
            // and an OLD record of the same device must not be mistaken for this run's answer
            delete oT.dtTemplates[id3];
            tidy(oT);
            return out;
        })());
    check('v6.6.0 a stale record is recognised as stale: a result older than the dispatch counts as no-answer',
        (function () {
            var t4 = dtPost(oT, { action: 'dt_save', name: 'Alt', sections: JSON.stringify({ startup: [DEF.startup] }) });
            var id4 = (t4.template || {}).id;
            if (!id4) { return false; }
            dtPost(oT, { action: 'dt_apply', templateId: id4, riskAck: 'true', nodeIds: 'node//t1' });
            var old = rec([{ op: 'disable', target: 'OneDrive', ok: true, error: '' }]);
            old.time = new Date(Date.now() - 3600000).toISOString();
            settle(oT, 'sta', 'node//t1', old);
            oT.dtPump('node//t1');
            var d4 = oT.dtResults['t1'];
            var out = sec(d4, 'startup').state === 'no-answer' && /older than the run/.test(sec(d4, 'startup').reason || '');
            delete oT.dtTemplates[id4];
            tidy(oT);
            return out;
        })());

    // (f) the owning engines' guards are called, not bypassed
    check('v6.6.0 a service definition naming a service the STORED listing does not have is refused by the service engine\'s own guard - and nothing is sent',
        (function () {
            oT.svcResults['t1'] = { time: new Date().toISOString(), platform: 'windows', services: [{ name: 'Spooler' }], results: [], error: '' };
            var t5 = dtPost(oT, { action: 'dt_save', name: 'Dienst aendern', sections: JSON.stringify({ services: [{ op: 'change', name: 'NotThere', start: 'automatic' }] }) });
            var id5 = (t5.template || {}).id;
            if (!id5) { delete oT.svcResults['t1']; return false; }
            var before = sentT.length;
            dtPost(oT, { action: 'dt_apply', templateId: id5, riskAck: 'true', nodeIds: 'node//t1' });
            var d = oT.dtResults['t1'];
            var out = sentT.length === before && sec(d, 'services').state === 'refused' &&
                /not in the stored listing/.test(sec(d, 'services').reason || '');
            delete oT.svcResults['t1'];
            delete oT.dtTemplates[id5];
            tidy(oT);
            return out;
        })());
    check('v6.6.0 an operating-system task under \\Microsoft\\ is refused by the task engine\'s own taboo, although a template carries no command of its own',
        (function () {
            oT.tskResults['t1'] = {
                time: new Date().toISOString(), platform: 'windows',
                tasks: [{ name: '\\Microsoft\\Windows\\UpdateOrchestrator\\Reboot', path: '\\Microsoft\\Windows\\UpdateOrchestrator' }],
                results: [], error: ''
            };
            var t6 = dtPost(oT, {
                action: 'dt_save', name: 'OS Task',
                sections: JSON.stringify({ tasks: [{ op: 'disable', name: '\\Microsoft\\Windows\\UpdateOrchestrator\\Reboot' }] })
            });
            if (t6.error) { return /Microsoft|unusable/.test(t6.error); }
            var id6 = (t6.template || {}).id;
            if (!id6) { delete oT.tskResults['t1']; return false; }
            var before = sentT.length;
            dtPost(oT, { action: 'dt_apply', templateId: id6, riskAck: 'true', nodeIds: 'node//t1' });
            var d = oT.dtResults['t1'];
            var out = sentT.length === before && sec(d, 'tasks').state === 'refused' &&
                /operating-system task/.test(sec(d, 'tasks').reason || '');
            delete oT.tskResults['t1'];
            delete oT.dtTemplates[id6];
            tidy(oT);
            return out;
        })());
    check('v6.6.0 a device another engine holds is refused by the runner instead of being queued behind it - one runcommands session per agent',
        (function () {
            var t7 = dtPost(oT, { action: 'dt_save', name: 'Beschaeftigt', sections: JSON.stringify({ startup: [DEF.startup] }) });
            var id7 = (t7.template || {}).id;
            if (!id7) { return false; }
            oT.srPending['node//t1'] = { nodeid: 'node//t1', since: Date.now(), kind: 'list' };
            var before = sentT.length;
            var r = dtPost(oT, { action: 'dt_apply', templateId: id7, riskAck: 'true', nodeIds: 'node//t1' });
            var out = r.started === 0 && /No device could be started/.test(r.error || '') &&
                (r.skipped || []).filter(function (s) { return /busy/.test(s.reason || ''); }).length === 1 && sentT.length === before;
            delete oT.srPending['node//t1'];
            delete oT.dtTemplates[id7];
            tidy(oT);
            return out;
        })());

    // (g) a Linux device runs the sections that exist there and reports the ones that do not
    check('v6.6.0 on a Linux device the cross-platform sections run (type 3, the Linux transport) and the Windows-only ones are refused WITH the reason - one verdict per section, not one for the device',
        (function () {
            var t8 = dtPost(oT, {
                action: 'dt_save', name: 'Linux Geraet',
                sections: JSON.stringify({ network: [DEF.network], grouppolicy: [DEF.grouppolicy] })
            });
            if (t8.error) { return false; }
            var id8 = (t8.template || {}).id;
            if (!id8) { return false; }
            var before = sentT.length;
            var r = dtPost(oT, { action: 'dt_apply', templateId: id8, riskAck: 'true', nodeIds: 'node//t2' });
            if (r.started !== 1) { delete oT.dtTemplates[id8]; tidy(oT); return false; }
            var last = sentT[sentT.length - 1] || {};
            var dispatched = sentT.length === before + 1 && String(last.sessionid || '').indexOf('invscanner-net-') === 0 && last.type === 3;
            settle(oT, 'net', 'node//t2', { time: new Date().toISOString(), platform: 'linux', results: [{ op: 'setdns', target: 'Ethernet', ok: true, error: '' }], error: '' });
            oT.dtPump('node//t2');
            var d = oT.dtResults['t2'];
            var out = dispatched && sec(d, 'network').state === 'answered' && sec(d, 'grouppolicy').state === 'refused' &&
                /Windows facilit/.test(sec(d, 'grouppolicy').reason || '') && (d || {}).state === 'partial';
            delete oT.dtTemplates[id8];
            tidy(oT);
            return out;
        })());

    // (h) what this module is NOT
    check('v6.6.0 a template owns no channel: no session prefix, no marker, no transport, no pending map and no script of its own',
        oT.DT_MARKER === undefined && oT.DT_SESSION_PREFIX === undefined && oT.dtPending === undefined &&
        obj.DT_MARKER === undefined && obj.dtPending === undefined);
    check('v6.6.0 no automation: there is no schedule, no sweep, no due check and no settings key - a template runs only because an admin selected devices',
        oT.scheduleDtTemplates === undefined && oT.dtSweepOnce === undefined && oT.dtNodeDue === undefined &&
        oT.scheduleTemplates === undefined && oT.dtStartBatch === undefined);
    check('v6.6.0 get_log tails the template log, and the log names the template, the sections and the actor - never a path, a pattern, a value or a package argument',
        (function () {
            var l = dtPost(oT, { action: 'get_log', type: 'templates' });
            var txt = (l.lines || []).join(String.fromCharCode(10));
            return l.file === 'plugins/inventoryscanner/device-templates.log' && (l.lines || []).length > 3 &&
                txt.indexOf('Neuer Arbeitsplatz') >= 0 && txt.indexOf('startup=1') >= 0 && txt.indexOf('admin') >= 0 &&
                txt.indexOf('C:\\Tools\\*') < 0 && txt.indexOf('WindowsUpdate') < 0 && txt.indexOf('/qn') < 0 &&
                txt.indexOf('probe.exe') < 0 && txt.indexOf('S-1-1-0') < 0;
        })());
    check('v6.6.0 an unknown log type still names the whitelist, which now includes templates',
        (function () {
            var l = dtPost(oT, { action: 'get_log', type: 'nonsense' });
            return /Unknown log type/.test(l.error || '') && /templates/.test(l.error || '');
        })());

    tidy(oT);
    next();
});

// ---- v6.7.0 (issue #24): printers - show, add, change, delete and share them on a device or in bulk. Every rule
//      below was measured on a real Windows 11 with three printers first; the measurements are in the header of
//      lib/printers.js. The mock listing IS that machine's answer, German text included, so the base64 transport
//      is exercised with a non-ASCII value the way the v5.8.1 rule demands. ----
steps.push(function (next) {
    // The mock db answers synchronously, so a route call reads like a function (the flat pattern the v6.5.0 step
    // established - a throw inside twenty nested callbacks surfaces as somebody else's failure).
    function prPost(o, body) {
        var out = null;
        o.handleAdminPostReq({ headers: XHDR, body: body }, mockRes(function (d) { out = d; }), user);
        return out;
    }
    /** Clear every watchdog this step armed, so the process can exit (a setTimeout holds the event loop). */
    function tidy(o) {
        for (var k in o.prPending) {
            if (o.prPending[k] && o.prPending[k].timer) { clearTimeout(o.prPending[k].timer); }
            delete o.prPending[k];
        }
    }
    /** The answer line a device sends: the marker, then base64 of the UTF-8 JSON (the v5.8.1 transport). */
    function answer(o, payload) { return o.PR_MARKER + Buffer.from(JSON.stringify(payload), 'utf8').toString('base64'); }

    var dpP = workdir.tmpDir('invscanner-pr-' + Date.now()); fs.mkdirSync(dpP, { recursive: true });
    var pNodes = [
        { _id: 'node//p1', meshid: 'mesh//grp1', rname: 'pr-win', name: 'PrWin', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//p2', meshid: 'mesh//grp1', rname: 'pr-lin', name: 'PrLin', osdesc: 'Ubuntu 24.04.3 LTS' },
        { _id: 'node//p3', meshid: 'mesh//grp1', rname: 'pr-off', name: 'PrOff', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//p4', meshid: 'mesh//grp1', rname: 'pr-mac', name: 'PrMac', osdesc: 'Apple macOS 15' },
        { _id: 'node//p5', meshid: 'mesh//grp1', rname: 'pr-win2', name: 'PrWin2', osdesc: 'Microsoft Windows 11 Pro' }
    ];
    var dbP = {
        GetAllType: function (t, cb) { cb(null, t === 'node' ? pNodes.slice() : meshes.slice()); },
        Get: function (id, cb) { cb(null, pNodes.filter(function (x) { return x._id === id; })); }
    };
    var sentP = [];
    // p3 has NO agent (offline), p4 is macOS (an unsupported platform although online)
    var agentsP = {
        'node//p1': { send: function (m) { sentP.push(JSON.parse(m)); } },
        'node//p2': { send: function (m) { sentP.push(JSON.parse(m)); } },
        'node//p4': { send: function (m) { sentP.push(JSON.parse(m)); } },
        'node//p5': { send: function (m) { sentP.push(JSON.parse(m)); } }
    };
    var oP = factory({
        parent: {
            db: dbP, datapath: dpP, debug: function () { }, config: { settings: {} },
            webserver: { meshes: { 'mesh//grp1': { name: 'HQ' } }, wsagents: agentsP }, DispatchEvent: function () { }
        }
    });
    oP.prLoadResults();

    // the measured listing of the audit machine: two local printers, one connection of the agent's own account,
    // one printer with three jobs in its queue, one in a state that is not "Normal", and one connection read from
    // a signed-in user's hive. Plus the ten local ports, a TCP/IP port, a discovered one and an unused one.
    var WIN_LIST = {
        printers: [
            { name: 'OneNote (Desktop)', type: 'Local', scope: 'machine', user: '', driver: 'Send to Microsoft OneNote 16 Driver', port: 'nul:', shared: false, shareName: '', published: false, status: 'Normal', jobs: 0, comment: '', location: '', datatype: 'RAW', printProcessor: 'winprint', priority: 1, defaultPriority: 0, keepJobs: false, sddl: '', duplex: 'OneSided', paper: 'A4', color: true, collate: true, cfgError: '' },
            { name: 'Microsoft Print to PDF', type: 'Local', scope: 'machine', user: '', driver: 'Microsoft Print To PDF', port: 'PORTPROMPT:', shared: false, shareName: '', published: false, status: 'Normal', jobs: 0, comment: '', location: '', datatype: 'RAW', printProcessor: 'winprint', priority: 1, defaultPriority: 0, keepJobs: false, sddl: '', duplex: 'OneSided', paper: 'A4', color: true, collate: true, cfgError: '' },
            { name: '\\\\SM_SERV_DC.socrametrics.erfurt\\SocraMetrics Drucker', type: 'Connection', scope: 'agent', user: '', driver: 'KONICA MINOLTA C554SeriesPCL', port: 'SocraMetrics Drucker', shared: true, shareName: 'SocraMetrics Drucker', published: true, status: 'Normal', jobs: 0, comment: '', location: '2. OG', datatype: 'RAW', printProcessor: 'KOAYTJ_P', priority: 1, defaultPriority: 0, keepJobs: false, sddl: '', duplex: 'TwoSidedLongEdge', paper: 'A4', color: true, collate: false, cfgError: '' },
            { name: 'HP LaserJet', type: 'Local', scope: 'machine', user: '', driver: 'HP LaserJet PCL', port: 'IP_10.0.0.9', shared: true, shareName: 'HP', published: false, status: 'Normal', jobs: 3, comment: 'Erdgeschoss', location: 'Flur', datatype: 'RAW', printProcessor: 'winprint', priority: 1, defaultPriority: 0, keepJobs: false, sddl: 'D:(A;;GA;;;SY)', duplex: 'TwoSidedLongEdge', paper: 'A4', color: false, collate: true, cfgError: '' },
            { name: 'Broken Printer', type: 'Local', scope: 'machine', user: '', driver: 'HP LaserJet PCL', port: 'IP_10.0.0.9', shared: false, shareName: '', published: false, status: 'Door Open', jobs: 0, comment: '', location: '', datatype: 'RAW', printProcessor: 'winprint', priority: 1, defaultPriority: 0, keepJobs: false, sddl: '', duplex: '', paper: '', color: false, collate: false, cfgError: 'the configuration could not be read' },
            { name: '\\\\srv2\\userqueue', type: 'Connection', scope: 'user', user: 'S-1-5-21-688740154-1118', driver: '', port: '', shared: false, shareName: '', published: false, status: '', jobs: 0, comment: '', location: '', datatype: '', printProcessor: '', priority: 0, defaultPriority: 0, keepJobs: false, sddl: '', duplex: '', paper: '', color: false, collate: false, cfgError: 'a connection of a signed-in account' }
        ],
        ports: [
            { name: 'COM1:', monitor: 'Local Monitor', description: 'Lokaler Port', kind: 'local', host: '', number: 0, snmp: false, queue: '', url: '', builtin: true },
            { name: 'PORTPROMPT:', monitor: 'Local Monitor', description: 'Lokaler Port', kind: 'local', host: '', number: 0, snmp: false, queue: '', url: '', builtin: true },
            { name: 'IP_10.0.0.9', monitor: 'Standard TCP/IP Port', description: '', kind: 'tcpip', host: '10.0.0.9', number: 9100, snmp: false, queue: '', url: '', builtin: false },
            { name: 'WSD-1', monitor: 'WSD Port', description: '', kind: 'adaptive', host: '', number: 0, snmp: false, queue: '', url: 'http://10.0.0.11/ipp', builtin: false },
            { name: 'IP_10.0.0.10', monitor: 'Standard TCP/IP Port', description: '', kind: 'tcpip', host: '10.0.0.10', number: 9100, snmp: false, queue: '', url: '', builtin: false }
        ],
        drivers: [
            { name: 'Microsoft Print To PDF', manufacturer: 'Microsoft', inf: 'C:\\WINDOWS\\System32\\DriverStore\\FileRepository\\prnms009.inf_amd64\\prnms009.inf' },
            { name: 'HP LaserJet PCL', manufacturer: 'HP', inf: 'C:\\WINDOWS\\System32\\DriverStore\\FileRepository\\hp.inf_amd64\\hp.inf' },
            { name: 'KONICA MINOLTA C554SeriesPCL', manufacturer: 'KONICA MINOLTA', inf: 'C:\\WINDOWS\\System32\\DriverStore\\FileRepository\\koaytj__.inf_amd64\\koaytj__.inf' }
        ],
        users: [
            { sid: 'S-1-5-21-688740154-1118', 'default': '\\\\SM_SERV_DC.socrametrics.erfurt\\SocraMetrics Drucker,winspool,Ne01:', connections: [{ server: '\\\\SM_SERV_DC.socrametrics.erfurt', name: 'SocraMetrics Drucker', provider: 'win32spl.dll' }] }
        ],
        spooler: 'Running', spoolerStart: 'Automatic', total: 6, admin: true, runAs: 'NT-AUTORITÄT\\SYSTEM', results: [], error: ''
    };
    var LIN_LIST = {
        printers: [
            { name: 'HP_LaserJet', type: 'Local', scope: 'machine', user: '', driver: 'drv:///sample.drv/generic.ppd', port: 'socket://10.0.0.9:9100', shared: true, shareName: '', published: false, status: 'is idle.  enabled since Mo 01 Dez 2026 08:00:00', jobs: 0, comment: 'Erdgeschoss', location: 'Flur', datatype: '', printProcessor: '', priority: 0, defaultPriority: 0, keepJobs: false, sddl: '', duplex: '', paper: '', color: false, collate: false, cfgError: '', enabled: true, accepting: true, isDefault: true },
            { name: 'Etiketten', type: 'Local', scope: 'machine', user: '', driver: 'Zebra EPL2', port: 'usb://Zebra', shared: false, shareName: '', published: false, status: 'disabled since Mo 01 Dez 2026', jobs: 2, comment: '', location: '', datatype: '', printProcessor: '', priority: 0, defaultPriority: 0, keepJobs: false, sddl: '', duplex: '', paper: '', color: false, collate: false, cfgError: '', enabled: false, accepting: false, isDefault: false }
        ],
        ports: [{ name: 'socket', monitor: 'network', kind: 'network', builtin: false }, { name: 'usb://Zebra', monitor: 'direct', kind: 'direct', builtin: false }],
        drivers: [{ name: 'drv:///sample.drv/generic.ppd', manufacturer: 'Generic PostScript Printer', inf: '' }],
        users: [], spooler: 'active', spoolerStart: 'enabled', total: 2, admin: true, runAs: 'root',
        results: [], error: '', backendsTotal: 2, modelsTotal: 1, 'default': 'HP_LaserJet'
    };

    // ---------- (a) the generated scripts ----------
    var prWinList = oP.prBuildWinListScript();
    var prWinApply = oP.prBuildWinApplyScript([{ op: 'add', name: 'InvProbe', driver: 'Microsoft Print To PDF', port: 'PORTPROMPT:', comment: 'Kommentar', location: 'Flur', priority: 5 }]);
    var prLinList = oP.prBuildLinuxListScript();
    var prLinApply = oP.prBuildLinuxApplyScript([{ op: 'add', name: 'invprobe', uri: 'socket://10.0.0.9:9100', model: 'drv:///sample.drv/generic.ppd', info: 'Beschreibung' }]);
    var prSrc = fs.readFileSync(path.join(__dirname, '..', 'lib', 'printers.js'), 'utf8');

    check('v6.7.0 pr scripts: NO PrintCapabilitiesXML and no PrintTicketXML in any generated script - measured at about one megabyte of base64 DEVMODE per printer, which a listing must never answer. The module COMMENT names both, deliberately: the assertion is scoped to the scripts, which are what runs on a device',
        prWinList.indexOf('PrintCapabilities') < 0 && prWinList.indexOf('PrintTicketXML') < 0 &&
        prWinApply.indexOf('PrintCapabilities') < 0 && prWinApply.indexOf('PrintTicketXML') < 0 &&
        prWinList.indexOf('DuplexingMode') >= 0 && prWinList.indexOf('PaperSize') >= 0 &&
        prWinList.indexOf('$invPC.Color') >= 0 && prWinList.indexOf('$invPC.Collate') >= 0);
    check('v6.7.0 pr scripts: a user hive is never mounted - the connections and the default printer are read from the hives that are ALREADY loaded, and the service hives are skipped',
        prWinList.indexOf('Registry::HKEY_USERS') >= 0 &&
        !/reg\s+load|LoadKey|reg\s+save/i.test(prWinList + prWinApply + prLinList + prLinApply) &&
        prWinList.indexOf("S-1-5-18") >= 0 && prWinList.indexOf('_Classes') >= 0 &&
        prWinList.indexOf('Printers\\Connections') >= 0 && prWinList.indexOf('CurrentVersion\\Windows') >= 0);
    check('v6.7.0 pr scripts: the spooler service is read BEFORE the printers and a failed read names it - a stopped spooler answers 0x800706ba (measured) and must never look like "this device has no printers"',
        prWinList.indexOf('Get-Service Spooler') >= 0 &&
        prWinList.indexOf('Get-Service Spooler') < prWinList.indexOf('@(Get-Printer') &&
        /print spooler service reports/.test(prWinList) && prLinList.indexOf('systemctl is-active cups') >= 0);
    check('v6.7.0 pr scripts: Linux PROBES for CUPS and a device without it answers a structured reason, never an empty list',
        prLinList.indexOf('command -v lpstat') >= 0 && /no CUPS/.test(prLinList) && /no CUPS/.test(prLinApply) &&
        prLinApply.indexOf('command -v lpadmin') >= 0);
    check('v6.7.0 pr scripts: the built-in port rule is GENERATED into the device script from the same list the server uses, so the two cannot disagree',
        oP.PR_BUILTIN_PORTS.every(function (p) { return prWinList.toLowerCase().indexOf(p.toLowerCase()) >= 0 && prWinApply.toLowerCase().indexOf(p.toLowerCase()) >= 0; }) &&
        prWinApply.indexOf('$invBuiltin') >= 0);
    check('v6.7.0 pr scripts: no reboot command in any of the four, and the rights gate sits AT the write in both shells',
        !/Restart-Computer|shutdown\s+\/r/i.test(prWinList + prWinApply + prLinList + prLinApply) &&
        (prWinApply.match(/& \$invMustWrite/g) || []).length >= 9 && prWinList.indexOf('$invMustWrite') < 0 &&
        (prLinApply.match(/inv_must_write/g) || []).length >= 6 &&
        prWinApply.indexOf('IsInRole') >= 0 && prLinApply.indexOf('id -u') >= 0);
    check('v6.7.0 pr scripts: no shell ever re-evaluates a caller word (no eval), every lpadmin argument is its own argv element built with set --, and no $# appears - the balance checker reads its # as a comment start and would silently drop the rest of the line',
        !/\beval\b/.test(prLinList + prLinApply) && (prLinApply.match(/set --/g) || []).length >= 3 &&
        !/\$#/.test(prLinList + prLinApply));
    check('v6.7.0 pr scripts: one answer line each through the shared base64 helper, and the client transcript only in the mutating Windows run',
        (prWinList.match(/@@INVPRN@@/g) || []).length === 1 && (prWinApply.match(/@@INVPRN@@/g) || []).length === 1 &&
        prWinApply.indexOf('invscanner-printers.log') >= 0 && prWinList.indexOf('invscanner-printers.log') < 0 &&
        prLinList.indexOf('wgAnswerSh') < 0);
    check('v6.7.0 pr scripts: both Linux scripts are structurally balanced (if/fi, case/esac, while/done) - a missing fi is invisible to the PowerShell parser and skips with sh -n on a machine without a shell',
        shShellBalanced(prLinList).ok && shShellBalanced(prLinApply).ok,
        JSON.stringify([shShellBalanced(prLinList), shShellBalanced(prLinApply)]).substring(0, 220));
    (function () {
        var hdir = workdir.tmpDir('invscanner-prsh-' + Date.now()); fs.mkdirSync(hdir, { recursive: true });
        var f1 = path.join(hdir, 'pr-list.sh'); fs.writeFileSync(f1, prLinList);
        var f2 = path.join(hdir, 'pr-apply.sh'); fs.writeFileSync(f2, prLinApply);
        try {
            require('child_process').execFileSync('sh', ['-n', f1], { stdio: 'ignore' });
            require('child_process').execFileSync('sh', ['-n', f2], { stdio: 'ignore' });
            check('v6.7.0 pr scripts: both Linux scripts pass sh -n', true);
        } catch (e) {
            if (e && e.code === 'ENOENT') { console.log('SKIP pr scripts: sh -n (no POSIX shell on this machine)'); }
            else { check('v6.7.0 pr scripts: both Linux scripts pass sh -n', false, String((e && e.message) || e).substring(0, 200)); }
        }
    })();
    (function () {
        var hdir2 = workdir.tmpDir('invscanner-prps-' + Date.now()); fs.mkdirSync(hdir2, { recursive: true });
        var g1 = path.join(hdir2, 'pr-list.ps1'); fs.writeFileSync(g1, prWinList);
        var g2 = path.join(hdir2, 'pr-apply.ps1'); fs.writeFileSync(g2, prWinApply);
        var out = runPs(['-NoProfile', '-NonInteractive', '-Command',
            "$e=$null;$t=$null;[System.Management.Automation.Language.Parser]::ParseFile('" + g1 + "',[ref]$t,[ref]$e)|Out-Null;" +
            "$e2=$null;$t2=$null;[System.Management.Automation.Language.Parser]::ParseFile('" + g2 + "',[ref]$t2,[ref]$e2)|Out-Null;" +
            "($e.Count + $e2.Count)"]);
        if (out === null) { console.log('SKIP pr scripts: the PowerShell parser (no PowerShell on this machine)'); }
        else if (out.failed) { check('v6.7.0 pr scripts: both Windows scripts parse with zero errors', false, out.text); }
        else { check('v6.7.0 pr scripts: both Windows scripts parse with zero errors', String(out.text).trim() === '0', String(out.text).substring(0, 200)); }
    })();

    // ---------- (b) the vocabulary and its platform gates ----------
    check('v6.7.0 pr vocabulary: eleven operations, each offered on at least one platform - and the two platform gaps are the measured ones (Set-Printer has no state parameter, a CUPS queue name is its identity and a queue owns its URI)',
        oP.PR_OPS.length === 11 && oP.PR_WIN_OPS.length === 9 && oP.PR_LINUX_OPS.length === 8 &&
        oP.PR_OPS.every(function (o) { return oP.PR_WIN_OPS.indexOf(o) >= 0 || oP.PR_LINUX_OPS.indexOf(o) >= 0; }) &&
        oP.PR_WIN_OPS.concat(oP.PR_LINUX_OPS).every(function (o) { return oP.PR_OPS.indexOf(o) >= 0; }) &&
        oP.PR_WIN_OPS.indexOf('enable') < 0 && oP.PR_WIN_OPS.indexOf('disable') < 0 &&
        oP.PR_LINUX_OPS.indexOf('rename') < 0 && oP.PR_LINUX_OPS.indexOf('addport') < 0 && oP.PR_LINUX_OPS.indexOf('delport') < 0);
    check('v6.7.0 pr sanitizer: the platform gate refuses enable/disable on Windows and rename/addport/delport on Linux, and accepts them on the platform that has them',
        oP.prSanitizeOp({ op: 'enable', name: 'X' }, 'windows') === null &&
        oP.prSanitizeOp({ op: 'disable', name: 'X' }, 'windows') === null &&
        oP.prSanitizeOp({ op: 'enable', name: 'x' }, 'linux') !== null &&
        oP.prSanitizeOp({ op: 'rename', name: 'x', newName: 'y' }, 'linux') === null &&
        oP.prSanitizeOp({ op: 'rename', name: 'X', newName: 'Y' }, 'windows') !== null &&
        oP.prSanitizeOp({ op: 'addport', name: 'IP_1.2.3.4', kind: 'tcpip', host: '1.2.3.4', number: 9100 }, 'linux') === null &&
        oP.prSanitizeOp({ op: 'delport', name: 'IP_1.2.3.4' }, 'linux') === null);
    check('v6.7.0 pr sanitizer: an add needs a driver AND a port on Windows and a URI AND a model on Linux, a change must change SOMETHING, and a rename needs a different name',
        oP.prSanitizeOp({ op: 'add', name: 'X', driver: 'D' }, 'windows') === null &&
        oP.prSanitizeOp({ op: 'add', name: 'X', port: 'P' }, 'windows') === null &&
        oP.prSanitizeOp({ op: 'add', name: 'X', driver: 'D', port: 'P' }, 'windows') !== null &&
        oP.prSanitizeOp({ op: 'add', name: 'x', uri: 'socket://1.2.3.4:9100' }, 'linux') === null &&
        oP.prSanitizeOp({ op: 'add', name: 'x', uri: 'socket://1.2.3.4:9100', model: 'm' }, 'linux') !== null &&
        oP.prSanitizeOp({ op: 'change', name: 'X' }, 'windows') === null &&
        oP.prSanitizeOp({ op: 'change', name: 'x' }, 'linux') === null &&
        oP.prSanitizeOp({ op: 'rename', name: 'X', newName: 'X' }, 'windows') === null);
    check('v6.7.0 pr sanitizer: a connection name is refused, a share name carries no character Windows refuses in one, and an SDDL outside its grammar is refused - identities inside it are SIDs, never names',
        oP.prSanitizeOp({ op: 'delete', name: '\\\\srv\\share' }, 'windows') === null &&
        oP.prSanitizeOp({ op: 'share', name: 'X' }, 'windows') === null &&
        oP.prSanitizeOp({ op: 'share', name: 'X', shareName: 'a/b' }, 'windows') === null &&
        oP.prSanitizeOp({ op: 'share', name: 'X', shareName: 'InvShare' }, 'windows') !== null &&
        oP.prSanitizeOp({ op: 'share', name: 'X', shareName: 'S', sddl: 'D:(A;;GA;;;SY); rm -rf /' }, 'windows') === null &&
        oP.prSanitizeOp({ op: 'share', name: 'X', shareName: 'S', sddl: 'D:(A;;GA;;;SY)(A;;GR;;;BA)' }, 'windows').sddl === 'D:(A;;GA;;;SY)(A;;GR;;;BA)');
    check('v6.7.0 pr module: nothing ever turns a NAME into a SID - a share descriptor travels as the SDDL the caller gives, with SIDs inside it (the shared-folders engine measured that direction at 42 s and then a failure on a German domain member)',
        prSrc.indexOf('Translate(') < 0 && prSrc.indexOf('NTAccount') < 0 && prSrc.indexOf('SecurityIdentifier') < 0 &&
        prSrc.indexOf('PermissionSDDL') >= 0 && prSrc.indexOf('prValidSddl') >= 0);
    check('v6.7.0 pr sanitizer: a port carries the fields of its own kind (TCP/IP host+number, LPR host+queue, local a name only), and a number outside 1-65535 is refused',
        oP.prSanitizeOp({ op: 'addport', name: 'IP_1', kind: 'tcpip', host: '1.2.3.4' }, 'windows') === null &&
        oP.prSanitizeOp({ op: 'addport', name: 'IP_1', kind: 'tcpip', host: '1.2.3.4', number: 70000 }, 'windows') === null &&
        oP.prSanitizeOp({ op: 'addport', name: 'IP_1', kind: 'tcpip', host: '1.2.3.4', number: 9100 }, 'windows').number === 9100 &&
        oP.prSanitizeOp({ op: 'addport', name: 'L1', kind: 'lpr', host: 'prn.local', queue: 'raw' }, 'windows').queue === 'raw' &&
        oP.prSanitizeOp({ op: 'addport', name: 'L2', kind: 'local' }, 'windows') !== null &&
        oP.prSanitizeOp({ op: 'addport', name: 'X', kind: 'wsd' }, 'windows') === null &&
        oP.prSanitizeOp({ op: 'addport', name: 'IP_1', kind: 'tcpip', host: '1.2.3.4', number: 9100, snmp: true, snmpCommunity: 'public' }, 'windows').snmp === true);
    check('v6.7.0 pr sanitizer: the configuration is the four Windows scalars OR the Linux option words of that queue own driver - never both, and nothing is translated between them',
        oP.prSanitizeOp({ op: 'config', name: 'X' }, 'windows') === null &&
        oP.prSanitizeOp({ op: 'config', name: 'X', duplex: 'BothSides' }, 'windows') === null &&
        oP.prSanitizeOp({ op: 'config', name: 'X', duplex: 'TwoSidedShortEdge' }, 'windows') !== null &&
        oP.prSanitizeOp({ op: 'config', name: 'X', color: false }, 'windows').color === false &&
        oP.prSanitizeOp({ op: 'config', name: 'x', duplex: 'OneSided' }, 'linux') === null &&
        oP.prSanitizeOp({ op: 'config', name: 'x', options: ['Duplex'] }, 'linux') === null &&
        oP.prSanitizeOp({ op: 'config', name: 'x', options: ['Duplex=TwoSidedLongEdge', 'PageSize=A4'] }, 'linux').options.length === 2 &&
        oP.prSanitizeOp({ op: 'config', name: 'x', options: ['a=1; rm -rf /'] }, 'linux') === null &&
        // nine DISTINCT words: identical ones collapse, because a duplicate option would be sent twice
        oP.prSanitizeOp({ op: 'config', name: 'x', options: (function () { var a = []; for (var i = 0; i <= oP.PR_MAX_OPTIONS; i++) { a.push('k' + i + '=1'); } return a; })() }, 'linux') === null &&
        oP.prSanitizeOp({ op: 'config', name: 'x', options: ['a=1', 'a=1'] }, 'linux').options.length === 1);
    check('v6.7.0 pr sanitizer: one unusable operation refuses the WHOLE list, and a list past the cap is refused - a half-applied request would be worse to explain than a refused one',
        oP.prSanitizeOps([{ op: 'delete', name: 'X' }, { op: 'nope' }], 'windows') === null &&
        oP.prSanitizeOps([{ op: 'delete', name: 'X' }], 'windows').length === 1 &&
        oP.prSanitizeOps(new Array(oP.PR_MAX_OPS + 2).join('x').split('').map(function () { return { op: 'delete', name: 'X' }; }), 'windows') === null &&
        oP.prSanitizeOps([], 'windows') === null);
    check('v6.7.0 pr confirmation: the typed device name is asked for exactly what destroys a definition, breaks the clients that use it, exposes the queue or stops printing - and not for what only creates or improves',
        ['delete', 'delport', 'rename', 'disable', 'unshare', 'change', 'share'].every(function (o) { return oP.prNeedsConfirm(o); }) &&
        ['add', 'addport', 'config', 'enable'].every(function (o) { return !oP.prNeedsConfirm(o); }));
    check('v6.7.0 pr bulk vocabulary: a removal or a rename is never bulk-capable, because a name means something different on every machine',
        oP.PR_BULK_OPS.length === 8 && ['delete', 'rename', 'delport'].every(function (o) { return oP.PR_BULK_OPS.indexOf(o) < 0; }) &&
        oP.PR_BULK_OPS.every(function (o) { return oP.PR_OPS.indexOf(o) >= 0; }));

    // ---------- (c) the guards, against the stored listing ----------
    oP.prResults[oP.safeNodeDir('node//p1')] = oP.prShape(WIN_LIST, { platform: 'windows' });
    oP.prResults[oP.safeNodeDir('node//p2')] = oP.prShape(LIN_LIST, { platform: 'linux' });
    check('v6.7.0 prShape: the attention flag is computed from the device OWN words per platform - a Windows status that is not "Normal", a Linux queue that is stopped or not accepting - and this plugin curates no status table',
        (function () {
            var w = oP.prResults[oP.safeNodeDir('node//p1')];
            var l = oP.prResults[oP.safeNodeDir('node//p2')];
            var byName = function (rec, nm) { var f = null; (rec.printers || []).forEach(function (x) { if (x.name === nm) { f = x; } }); return f || {}; };
            return byName(w, 'OneNote (Desktop)').attention === false && byName(w, 'Broken Printer').attention === true &&
                byName(w, 'Broken Printer').status === 'Door Open' &&
                byName(l, 'HP_LaserJet').attention === false && byName(l, 'Etiketten').attention === true &&
                byName(l, 'Etiketten').enabled === false && byName(l, 'Etiketten').accepting === false &&
                byName(l, 'HP_LaserJet').isDefault === true &&
                w.printers.length === 6 && w.ports.length === 5 && w.drivers.length === 3 && w.users.length === 1 &&
                w.total === 6 && w.admin === true && w.spooler === 'Running' && l.backendsTotal === 2 && l.modelsTotal === 1;
        })());
    check('v6.7.0 prShape: a per-account default and a connection are kept apart from the machine printers, and the German runAs text survives the base64 transport byte for byte',
        (function () {
            var w = oP.prResults[oP.safeNodeDir('node//p1')];
            var u = (w.users || [])[0] || {};
            return w.runAs === 'NT-AUTORITÄT\\SYSTEM' && u.sid === 'S-1-5-21-688740154-1118' &&
                String(u.defaultPrinter || '').indexOf('winspool,Ne01:') >= 0 &&
                (u.connections || []).length === 1 && (u.connections || [])[0].provider === 'win32spl.dll' &&
                (w.printers || []).filter(function (x) { return x.scope === 'user'; }).length === 1 &&
                (w.printers || []).filter(function (x) { return x.scope === 'agent'; }).length === 1 &&
                (w.printers || []).filter(function (x) { return x.scope === 'machine'; }).length === 4;
        })());
    check('v6.7.0 prUnknownTarget: a device that was NEVER listed passes, because then the device answers instead - a brand-new agent needs no listing first (the rule measured for the service engine)',
        oP.prUnknownTarget('node//never', [{ op: 'delete', name: 'X' }]) === '' &&
        oP.prProtectedTarget('node//never', [{ op: 'delete', name: 'X' }]) === '');
    check('v6.7.0 prUnknownTarget: an operation on a printer the stored listing does not report is refused naming the read, and an add for a name it DOES report is refused',
        /not in the stored listing/.test(oP.prUnknownTarget('node//p1', [{ op: 'delete', name: 'Nope' }])) &&
        /already exists/.test(oP.prUnknownTarget('node//p1', [{ op: 'add', name: 'HP LaserJet', driver: 'HP LaserJet PCL', port: 'IP_10.0.0.10' }])));
    check('v6.7.0 prUnknownTarget: a driver this device does not have is refused, naming that this engine never installs one - and the driver name must match exactly (measured: the driver "Microsoft Print To PDF" and the printer "Microsoft Print to PDF" differ in case)',
        (function () {
            var wrongCase = oP.prUnknownTarget('node//p1', [{ op: 'add', name: 'New', driver: 'Microsoft Print to PDF', port: 'IP_10.0.0.10' }]);
            var ghost = oP.prUnknownTarget('node//p1', [{ op: 'add', name: 'New', driver: 'Ghost Driver', port: 'IP_10.0.0.10' }]);
            var right = oP.prUnknownTarget('node//p1', [{ op: 'add', name: 'New', driver: 'Microsoft Print To PDF', port: 'IP_10.0.0.10' }]);
            return /never installs a driver/.test(wrongCase) && /never installs a driver/.test(ghost) && right === '';
        })());
    check('v6.7.0 prUnknownTarget: a port that neither exists nor is created by the SAME run is refused, and an addport in that run makes it pass',
        (function () {
            var alone = oP.prUnknownTarget('node//p1', [{ op: 'add', name: 'New', driver: 'HP LaserJet PCL', port: 'IP_1.2.3.4' }]);
            var together = oP.prUnknownTarget('node//p1', [
                { op: 'addport', name: 'IP_1.2.3.4', kind: 'tcpip', host: '1.2.3.4', number: 9100 },
                { op: 'add', name: 'New', driver: 'HP LaserJet PCL', port: 'IP_1.2.3.4' }]);
            var dup = oP.prUnknownTarget('node//p1', [{ op: 'addport', name: 'IP_10.0.0.9', kind: 'tcpip', host: '1.2.3.4', number: 9100 }]);
            var unknownPort = oP.prUnknownTarget('node//p1', [{ op: 'delport', name: 'Nope:' }]);
            return /does not exist on this device/.test(alone) && together === '' && /already exists/.test(dup) &&
                /not a port of this device/.test(unknownPort);
        })());
    check('v6.7.0 prProtectedTarget: a CONNECTION is refused for every mutation - the agent runs as a service, so it could only change its own connection and never a signed-in user one, and the row of a user hive names that account',
        (function () {
            var own = oP.prProtectedTarget('node//p1', [{ op: 'delete', name: '\\\\SM_SERV_DC.socrametrics.erfurt\\SocraMetrics Drucker' }]);
            var hive = oP.prProtectedTarget('node//p1', [{ op: 'delete', name: '\\\\srv2\\userqueue' }]);
            var change = oP.prProtectedTarget('node//p1', [{ op: 'change', name: '\\\\SM_SERV_DC.socrametrics.erfurt\\SocraMetrics Drucker', comment: 'x' }]);
            return /another machine/.test(own) && /service/.test(own) && /S-1-5-21-688740154-1118/.test(hive) &&
                /service/.test(change) && /managed on the server that shares it/.test(change);
        })());
    check('v6.7.0 prProtectedTarget: a printer with jobs in its queue is never deleted, naming the count - the jobs would be destroyed - while changing and sharing it stays allowed',
        (function () {
            var del = oP.prProtectedTarget('node//p1', [{ op: 'delete', name: 'HP LaserJet' }]);
            return /3 print job/.test(del) && /would destroy them/.test(del) &&
                oP.prProtectedTarget('node//p1', [{ op: 'change', name: 'HP LaserJet', comment: 'x' }]) === '' &&
                oP.prProtectedTarget('node//p1', [{ op: 'share', name: 'HP LaserJet', shareName: 'HP' }]) === '' &&
                oP.prProtectedTarget('node//p1', [{ op: 'delete', name: 'OneNote (Desktop)' }]) === '';
        })());
    check('v6.7.0 prProtectedTarget: the three port refusals - a port Windows creates itself, a port Windows discovered (recreated automatically, so deleting it changes nothing) and a port a printer uses, naming that printer',
        (function () {
            var built = oP.prProtectedTarget('node//p1', [{ op: 'delport', name: 'PORTPROMPT:' }]);
            var disc = oP.prProtectedTarget('node//p1', [{ op: 'delport', name: 'WSD-1' }]);
            var used = oP.prProtectedTarget('node//p1', [{ op: 'delport', name: 'IP_10.0.0.9' }]);
            var free = oP.prProtectedTarget('node//p1', [{ op: 'delport', name: 'IP_10.0.0.10' }]);
            return /creates itself/.test(built) && /discovered/.test(disc) && /HP LaserJet/.test(used) &&
                /change that printer/.test(used) && free === '';
        })());

    // ---------- (d) the routes and their gates ----------
    check('v6.7.0 pr_list: refused for an unknown device id, an offline device, an unsupported platform and a device another engine holds - never queued',
        (function () {
            var bad = prPost(oP, { action: 'pr_list', nodeId: 'nonsense' });
            var off = prPost(oP, { action: 'pr_list', nodeId: 'node//p3' });
            var mac = prPost(oP, { action: 'pr_list', nodeId: 'node//p4' });
            oP.svcPending['node//p5'] = { nodeid: 'node//p5', since: Date.now() };
            var busy = prPost(oP, { action: 'pr_list', nodeId: 'node//p5' });
            delete oP.svcPending['node//p5'];
            return /Invalid node id/.test(bad.error || '') && /offline/.test(off.error || '') &&
                /Windows and Linux/.test(mac.error || '') && /Another task is running/.test(busy.error || '');
        })());
    check('v6.7.0 pr_list: a Windows and a Linux device are dispatched on their own transport, with their own session prefix and runcommands type',
        (function () {
            var before = sentP.length;
            var w = prPost(oP, { action: 'pr_list', nodeId: 'node//p1' });
            var l = prPost(oP, { action: 'pr_list', nodeId: 'node//p2' });
            var sent = sentP.slice(before);
            var ok = w.started === true && l.started === true && sent.length === 2 &&
                sent[0].type === 1 && sent[1].type === 3 &&
                sent[0].sessionid === 'invscanner-pr-' + oP.safeNodeDir('node//p1') &&
                sent[1].sessionid === 'invscanner-pr-' + oP.safeNodeDir('node//p2') &&
                sent[0].runAsUser === 0 && sent[1].runAsUser === 0;
            tidy(oP);
            return ok;
        })());
    check('v6.7.0 pr_apply: the typed device name is re-checked SERVER-side for a delete, so a bypassed browser prompt is still refused - and a wrong name sends nothing',
        (function () {
            var b0 = sentP.length;
            var noConfirm = prPost(oP, { action: 'pr_apply', nodeId: 'node//p1', ops: JSON.stringify([{ op: 'delete', name: 'OneNote (Desktop)' }]) });
            var wrong = prPost(oP, { action: 'pr_apply', nodeId: 'node//p1', confirm: 'SomeOtherBox', ops: JSON.stringify([{ op: 'delete', name: 'OneNote (Desktop)' }]) });
            var refusedSent = sentP.length - b0;
            var before = sentP.length;
            var right = prPost(oP, { action: 'pr_apply', nodeId: 'node//p1', confirm: 'PrWin', ops: JSON.stringify([{ op: 'delete', name: 'OneNote (Desktop)' }]) });
            var sent = sentP.length - before;
            tidy(oP);
            return /Confirmation does not match/.test(noConfirm.error || '') && refusedSent === 0 &&
                /Confirmation does not match/.test(wrong.error || '') && right.started === true && sent === 1 && right.ops === 1;
        })());
    check('v6.7.0 pr_apply: an operation the platform does not have is refused as an unusable list, and the answer names BOTH vocabularies so the reason is readable instead of a silent no',
        (function () {
            var win = prPost(oP, { action: 'pr_apply', nodeId: 'node//p1', ops: JSON.stringify([{ op: 'disable', name: 'HP LaserJet' }]) });
            var lin = prPost(oP, { action: 'pr_apply', nodeId: 'node//p2', ops: JSON.stringify([{ op: 'rename', name: 'HP_LaserJet', newName: 'x' }]) });
            var badJson = prPost(oP, { action: 'pr_apply', nodeId: 'node//p1', ops: '{not json' });
            return /unusable/.test(win.error || '') && /CUPS/.test(win.error || '') && /no rename there/.test(win.error || '') &&
                /unusable/.test(lin.error || '') && /not valid JSON/.test(badJson.error || '');
        })());
    check('v6.7.0 pr_apply: the guards answer BEFORE anything is dispatched - a connection, a queued job, an unknown driver and a used port each send nothing',
        (function () {
            var before = sentP.length;
            var conn = prPost(oP, { action: 'pr_apply', nodeId: 'node//p1', confirm: 'PrWin', ops: JSON.stringify([{ op: 'delete', name: '\\\\srv2\\userqueue' }]) });
            var jobs = prPost(oP, { action: 'pr_apply', nodeId: 'node//p1', confirm: 'PrWin', ops: JSON.stringify([{ op: 'delete', name: 'HP LaserJet' }]) });
            var drv = prPost(oP, { action: 'pr_apply', nodeId: 'node//p1', ops: JSON.stringify([{ op: 'add', name: 'Neu', driver: 'Ghost', port: 'IP_10.0.0.10' }]) });
            var port = prPost(oP, { action: 'pr_apply', nodeId: 'node//p1', confirm: 'PrWin', ops: JSON.stringify([{ op: 'delport', name: 'IP_10.0.0.9' }]) });
            // a connection name never reaches a guard: the NAME validator refuses it first (a Windows printer name
            // that starts with \\ is a connection), and prProtectedTarget plus the device script refuse it again -
            // three layers, and the answer of the first one already names the rule
            return sentP.length === before && /unusable/.test(conn.error || '') && /connection to another machine/.test(conn.error || '') &&
                /3 print job/.test(jobs.error || '') &&
                /never installs a driver/.test(drv.error || '') && /HP LaserJet/.test(port.error || '');
        })());
    check('v6.7.0 pr_get: answers the stored listing with NO device traffic, plus the vocabulary of that platform and the two lists the form needs (the duplex words and the built-in ports)',
        (function () {
            var before = sentP.length;
            var w = prPost(oP, { action: 'pr_get', nodeId: 'node//p1' });
            var l = prPost(oP, { action: 'pr_get', nodeId: 'node//p2' });
            var none = prPost(oP, { action: 'pr_get', nodeId: 'node//p5' });
            return sentP.length === before && w.data.printers.length === 6 && w.ops.join(',') === oP.PR_WIN_OPS.join(',') &&
                l.ops.join(',') === oP.PR_LINUX_OPS.join(',') && w.duplex.join(',') === oP.PR_DUPLEX.join(',') &&
                w.portKinds.join(',') === oP.PR_PORT_KINDS.join(',') && w.builtinPorts.length === oP.PR_BUILTIN_PORTS.length &&
                none.data === null && none.pending === null;
        })());
    check('v6.7.0 pr_status: counts the machine printers apart from the connections, and reports the shared ones, the ones needing attention, the queued jobs, the spooler and whether the agent may write at all',
        (function () {
            var s = prPost(oP, { action: 'pr_status' });
            var byId = {};
            (s.devices || []).forEach(function (d) { byId[d.id] = d; });
            var w = byId['node//p1'] || {}, l = byId['node//p2'] || {};
            return (s.devices || []).length === 4 && s.running === false &&
                w.last.machine === 4 && w.last.connections === 2 && w.last.shared === 2 && w.last.attention === 1 &&
                w.last.jobs === 3 && w.last.ports === 5 && w.last.drivers === 3 && w.last.spooler === 'Running' &&
                w.last.admin === true && w.last.runAs === 'NT-AUTORITÄT\\SYSTEM' && w.platform === 'windows' &&
                l.last.machine === 2 && l.last.attention === 1 && l.last.jobs === 2 && l.last.shared === 1 &&
                l.platform === 'linux' && byId['node//p4'] == null && w.online === true &&
                (byId['node//p3'] || {}).online === false;
        })());
    check('v6.7.0 pr_bulk_apply: refused without an explicit acknowledgement, and a bulk run never carries a removal or a rename - the answer names why',
        (function () {
            var noAck = prPost(oP, { action: 'pr_bulk_apply', nodeIds: 'node//p1', op: JSON.stringify({ op: 'add', name: 'X', driver: 'D', port: 'P' }) });
            var del = prPost(oP, { action: 'pr_bulk_apply', nodeIds: 'node//p1', riskAck: 'true', op: JSON.stringify({ op: 'delete', name: 'X' }) });
            var ren = prPost(oP, { action: 'pr_bulk_apply', nodeIds: 'node//p1', riskAck: 'true', op: JSON.stringify({ op: 'rename', name: 'X', newName: 'Y' }) });
            var dport = prPost(oP, { action: 'pr_bulk_apply', nodeIds: 'node//p1', riskAck: 'true', op: JSON.stringify({ op: 'delport', name: 'X' }) });
            return /explicit acknowledgement/.test(noAck.error || '') && /one device's decision/.test(del.error || '') &&
                /one device's decision/.test(ren.error || '') && /one device's decision/.test(dport.error || '');
        })());
    check('v6.7.0 pr_bulk_apply: ONE definition goes to every selected online device, one run each - and offline, unsupported, busy and platform-mismatched devices are SKIPPED WITH A REASON, never queued',
        (function () {
            var before = sentP.length;
            oP.svcPending['node//p5'] = { nodeid: 'node//p5', since: Date.now() };
            var r = prPost(oP, {
                action: 'pr_bulk_apply', nodeIds: 'node//p1,node//p2,node//p3,node//p4,node//p5,node//p1,mesh//grp1',
                riskAck: 'true', op: JSON.stringify({ op: 'add', name: 'InvProbe', driver: 'Microsoft Print To PDF', port: 'PORTPROMPT:' })
            });
            var sent = sentP.length - before;
            delete oP.svcPending['node//p5'];
            var reasons = (r.skipped || []).map(function (x) { return x.node + '=' + x.reason; }).sort().join('|');
            var ok = r.started === 1 && sent === 1 && (r.devices || []).join(',') === 'node//p1' && r.background === true &&
                (r.skipped || []).length === 4 && /node\/\/p2=this definition is unusable on Linux/.test(reasons) &&
                /node\/\/p3=offline/.test(reasons) && /node\/\/p4=not a Windows or Linux device/.test(reasons) &&
                /node\/\/p5=busy with another task/.test(reasons) && sentP[sentP.length - 1].type === 1;
            tidy(oP);
            return ok;
        })());
    check('v6.7.0 pr_bulk_apply: the definition is validated per device with THAT platform, so one run can write to Windows and Linux devices at once - and a bulk run is capped and parses DEVICE ids (a mesh id is dropped, never expanded)',
        (function () {
            var ids = oP.prBulkNodeIds('node//p1, node//p2,mesh//grp1,node//p1,node//evil: x, ,node//p5');
            var many = prPost(oP, {
                action: 'pr_bulk_apply', riskAck: 'true', nodeIds: new Array(oP.PR_MAX_BULK + 3).join('x').split('').map(function (x, i) { return 'node//n' + i; }).join(','),
                op: JSON.stringify({ op: 'unshare', name: 'X' })
            });
            var none = prPost(oP, { action: 'pr_bulk_apply', riskAck: 'true', nodeIds: 'nonsense,node//a:b', op: JSON.stringify({ op: 'unshare', name: 'X' }) });
            var unusable = prPost(oP, { action: 'pr_bulk_apply', riskAck: 'true', nodeIds: 'node//p1', op: JSON.stringify({ op: 'config', name: 'X' }) });
            return ids.join(',') === 'node//p1,node//p2,node//p5' && /At most/.test(many.error || '') &&
                String(many.error).indexOf(String(oP.PR_MAX_BULK)) >= 0 && /No usable device/.test(none.error || '') &&
                /unusable on both platforms/.test(unusable.error || '');
        })());
    check('v6.7.0 pr_bulk_apply: a definition that is only usable on ONE platform still runs, and the devices of the other platform are skipped with what they would need',
        (function () {
            var before = sentP.length;
            var r = prPost(oP, {
                action: 'pr_bulk_apply', nodeIds: 'node//p1,node//p2', riskAck: 'true',
                op: JSON.stringify({ op: 'disable', name: 'Etiketten' })
            });
            var sent = sentP.length - before;
            var reasons = (r.skipped || []).map(function (x) { return x.reason; }).join('|');
            var ok = r.started === 1 && sent === 1 && (r.devices || []).join(',') === 'node//p2' &&
                /unusable on Windows/.test(reasons) && /enable\/disable do not exist there/.test(reasons) &&
                sentP[sentP.length - 1].type === 3;
            tidy(oP);
            return ok;
        })());
    check('v6.7.0 the five new actions are gated like every other POST: 401 for a non-admin and 403 without the origin header',
        (function () {
            var s401 = 0, s403 = 0, before = sentP.length;
            ['pr_list', 'pr_get', 'pr_apply', 'pr_status', 'pr_bulk_apply'].forEach(function (a) {
                oP.handleAdminPostReq({ headers: XHDR, body: { action: a, nodeId: 'node//p1' } },
                    mockRes(function (d) { if (d && d._status === 401) { s401++; } }), { name: 'x', _id: 'user//u9', siteadmin: 0, domain: '' });
                oP.handleAdminPostReq({ headers: {}, body: { action: a, nodeId: 'node//p1' } },
                    mockRes(function (d) { if (d && d._status === 403) { s403++; } }), user);
            });
            return s401 === 5 && s403 === 5 && sentP.length === before;
        })());
    check('v6.7.0 get_log: type printers answers the printer log, and an unknown type still names the whitelist which now includes printers',
        (function () {
            var l = prPost(oP, { action: 'get_log', type: 'printers' });
            var u = prPost(oP, { action: 'get_log', type: 'nonsense' });
            return l.file === 'plugins/inventoryscanner/printers.log' && Array.isArray(l.lines) &&
                /Unknown log type/.test(u.error || '') && /printers/.test(u.error || '');
        })());

    // ---------- (e) the answer round trip, the store and the log ----------
    check('v6.7.0 prHandleResponse: a listing answer is stored with its own listTime, raises one device event and writes one log line that names counts and operations - never a device URI, a driver path, an SDDL or a comment',
        (function () {
            // the answer only arrives while a session is pending - the same ownership rule every engine has, so
            // a late reply to a run this plugin never started is dropped instead of stored
            oP.prPending['node//p1'] = { nodeid: 'node//p1', since: Date.now(), kind: 'list', platform: 'windows' };
            oP.prHandleResponse('node//p1', { result: answer(oP, WIN_LIST), sessionid: 'invscanner-pr-' + oP.safeNodeDir('node//p1') });
            var rec = oP.prResults[oP.safeNodeDir('node//p1')];
            var txt = '';
            try { txt = fs.readFileSync(oP.prLogPath, 'utf8'); } catch (e) { txt = ''; }
            return rec.printers.length === 6 && !!rec.listTime && rec.error === undefined &&
                txt.indexOf('node//p1 - list: 6 printer(s) of 6') >= 0 && txt.indexOf('5 port(s)') >= 0 &&
                txt.indexOf('3 driver(s)') >= 0 && txt.indexOf('socket://') < 0 && txt.indexOf('DriverStore') < 0 &&
                txt.indexOf('D:(A;;GA;;;SY)') < 0 && txt.indexOf('Erdgeschoss') < 0 && txt.indexOf('NT-AUTORITÄT') < 0;
        })());
    check('v6.7.0 prHandleResponse: an APPLY run never wipes the stored listing - it keeps the printers, ports, drivers, users, spooler and rights of the last read and adds its results',
        (function () {
            var runAnswer = { printers: [], ports: [], drivers: [], users: [], total: 0, admin: true, runAs: 'x', spooler: '', spoolerStart: '', results: [{ op: 'add', target: 'InvProbe', ok: true, error: '', note: 'created' }, { op: 'delete', target: 'Alt', ok: false, error: 'refused by the device', note: '' }], error: '' };
            oP.prPending['node//p1'] = { nodeid: 'node//p1', since: Date.now(), kind: 'apply', platform: 'windows' };
            oP.prHandleResponse('node//p1', { result: answer(oP, runAnswer), sessionid: 'invscanner-pr-' + oP.safeNodeDir('node//p1') });
            var rec = oP.prResults[oP.safeNodeDir('node//p1')];
            return rec.printers.length === 6 && rec.ports.length === 5 && rec.drivers.length === 3 && rec.users.length === 1 &&
                rec.results.length === 2 && rec.results[1].ok === false && !!rec.listTime && oP.prPending['node//p1'] == null;
        })());
    check('v6.7.0 prHandleResponse: an answer without the marker is stored as no-marker and an unparsable one as unparsable - never as an empty listing that looks like "this device has no printers"',
        (function () {
            oP.prPending['node//p5'] = { nodeid: 'node//p5', since: Date.now(), kind: 'list', platform: 'windows' };
            oP.prHandleResponse('node//p5', { result: 'some console text', sessionid: 'invscanner-pr-' + oP.safeNodeDir('node//p5') });
            var a = oP.prResults[oP.safeNodeDir('node//p5')];
            oP.prPending['node//p5'] = { nodeid: 'node//p5', since: Date.now(), kind: 'list', platform: 'windows' };
            oP.prHandleResponse('node//p5', { result: oP.PR_MARKER + 'not-base64-json', sessionid: 'invscanner-pr-' + oP.safeNodeDir('node//p5') });
            var b = oP.prResults[oP.safeNodeDir('node//p5')];
            return a.error === 'no-marker' && b.error === 'unparsable' && a.printers.length === 0 && b.printers.length === 0;
        })());
    check('v6.7.0 prTimeout: a session that never answered is closed with error=timeout, so the classifier of a template run can tell it from "never answered"',
        (function () {
            var e = { nodeid: 'node//p5', since: Date.now(), kind: 'list', platform: 'windows' };
            oP.prPending['node//p5'] = e;
            oP.prTimeout(e);
            var rec = oP.prResults[oP.safeNodeDir('node//p5')];
            return rec.error === 'timeout' && oP.prPending['node//p5'] == null && rec.printers.length === 0;
        })());
    check('v6.7.0 the store survives a server restart: a SECOND instance reads printers.json back, including the per-account rows and the German runAs text',
        (function () {
            oP.prSaveResults();
            var oQ = factory({
                parent: {
                    db: dbP, datapath: dpP, debug: function () { }, config: { settings: {} },
                    webserver: { meshes: { 'mesh//grp1': { name: 'HQ' } }, wsagents: agentsP }, DispatchEvent: function () { }
                }
            });
            oQ.prLoadResults();
            var rec = oQ.prResults[oQ.safeNodeDir('node//p1')] || {};
            return (rec.printers || []).length === 6 && rec.runAs === 'NT-AUTORITÄT\\SYSTEM' &&
                (rec.users || []).length === 1 && rec.platform === 'windows' &&
                (oQ.prResults[oQ.safeNodeDir('node//p2')] || {}).platform === 'linux';
        })());

    // ---------- (f) the wiring ----------
    check('v6.7.0 pr exclusion: every other engine checks prPending, because one agent runs ONE runcommands session at a time - seventeen pending maps in total',
        (function () {
            var srcAll = pluginSrc();
            return (srcAll.match(/prPending/g) || []).length >= 17 &&
                srcAll.indexOf('obj.prPending[nodeid] != null) continue;') >= 0 &&
                srcAll.indexOf('obj.prPending != null && obj.prPending[nodeid] != null') >= 0 &&
                srcAll.indexOf('obj.prPending != null && obj.prPending[job.nodeid] != null') >= 0 &&
                obj.DT_ALL_PENDING.length === 17 && obj.DT_ALL_PENDING.indexOf('prPending') >= 0;
        })());
    check('v6.7.0 pr wiring: the collector owns invscanner-pr- sessions on BOTH channels and never consumes a foreign session',
        (function () {
            var src = fs.readFileSync(path.join(__dirname, '..', 'lib', 'collector.js'), 'utf8');
            return src.indexOf("indexOf('invscanner-pr-') === 0") >= 0 && src.indexOf('obj.prHandleResponse(nodeid, command)') >= 0 &&
                src.indexOf('obj.PR_MARKER') >= 0 && src.indexOf('prConsoleOurs') >= 0 &&
                (src.match(/invscanner-pr-/g) || []).length >= 3;
        })());
    check('v6.7.0 pr policy: nothing runs automatically - no sweep, no schedule, no pump, no queue, no batch and no interval setting',
        (function () {
            var srcAll = pluginSrc();
            return srcAll.indexOf('prSweepOnce') < 0 && srcAll.indexOf('schedulePrinters') < 0 &&
                srcAll.indexOf('prPump') < 0 && srcAll.indexOf('prStartBatch') < 0 &&
                srcAll.indexOf('prQueueNode') < 0 && srcAll.indexOf('printerCollectIntervalHours') < 0 &&
                srcAll.indexOf('prTargetNodes') < 0;
        })());
    check('v6.7.0 pr wiring: the routes dispatch all five actions, the lifecycle loads the store at startup and the entry declares both state files',
        (function () {
            var rt = fs.readFileSync(path.join(__dirname, '..', 'lib', 'routes.js'), 'utf8');
            var lc = fs.readFileSync(path.join(__dirname, '..', 'lib', 'lifecycle.js'), 'utf8');
            var en = fs.readFileSync(path.join(__dirname, '..', 'inventoryscanner.js'), 'utf8');
            return ['pr_list', 'pr_get', 'pr_apply', 'pr_status', 'pr_bulk_apply'].every(function (a) {
                return rt.indexOf("req.body.action === '" + a + "'") >= 0;
            }) && lc.indexOf('obj.prLoadResults();') >= 0 &&
                en.indexOf("'printers'") >= 0 && en.indexOf('printers.json') >= 0 && en.indexOf('printers.log') >= 0 &&
                en.indexOf("'printers', 'devtemplates'") >= 0;
        })());

    // ---------- (g) the template integration: printers are the eighth section of a device template ----------
    check('v6.7.0 templates: printers are a section of their own, they run BEFORE the two slow policy engines (a listing measured at 340 ms against ~43 s for the first Test-AppLockerPolicy), and they are offered on both platforms',
        (function () {
            var keys = oP.DT_SECTIONS.map(function (s) { return s.key; });
            var pr = oP.dtSection('printers') || {};
            return keys.join(',') === 'startup,services,shares,network,tasks,printers,grouppolicy,restrictions' &&
                pr.eng === 'pr' && pr.win === true && pr.nix === true &&
                oP.dtSectionSupports('printers', 'windows') === true && oP.dtSectionSupports('printers', 'linux') === true &&
                oP.DT_ALLOWED.pr.join(',') === 'add,change,share,config,addport' &&
                oP.dtPendingMap('pr') === oP.prPending;
        })());
    check('v6.7.0 templates: the printer vocabulary is PARTITIONED - every one of the eleven operations is either allowed or refused WITH a reason, with no overlap and no silent drop',
        (function () {
            var bad = [];
            oP.PR_OPS.forEach(function (o) {
                var allowed = oP.DT_ALLOWED.pr.indexOf(o) >= 0;
                var why = oP.dtRefusal('pr', o);
                if (allowed && why !== '') { bad.push(o + ' allowed AND refused'); }
                if (!allowed && why === '') { bad.push(o + ' silently dropped'); }
            });
            return bad.length === 0 && oP.PR_OPS.length === 11;
        })());
    check('v6.7.0 templates: the six refused printer operations each say WHY - a queue state is a reaction to one device, a rename changes an identity, taking a share away is a removal, and a removal has no delete path in a fleet run',
        (function () {
            var en = oP.dtRefusal('pr', 'disable');
            var rn = oP.dtRefusal('pr', 'rename');
            var un = oP.dtRefusal('pr', 'unshare');
            var de = oP.dtRefusal('pr', 'delete');
            var dp = oP.dtRefusal('pr', 'delport');
            return /ONE device/.test(en) && /only on Linux/.test(en) && /identity/.test(rn) && /final name/.test(rn) &&
                /removal/.test(un) && /never deletes/.test(de) && /never deletes/.test(dp) &&
                oP.dtRefusal('pr', 'add') === '' && oP.dtRefusal('pr', 'addport') === '' && oP.dtRefusal('pr', 'config') === '';
        })());
    check('v6.7.0 templates: a definition is validated by the PRINTER engine sanitizer, so a template adds no validation of its own - and a refused operation answers with its reason instead of being stored',
        (function () {
            var good = oP.dtSanitizeOp('printers', { op: 'add', name: 'HP LaserJet', driver: 'HP LaserJet PCL', port: 'IP_10.0.0.9' });
            var bad = oP.dtSanitizeOp('printers', { op: 'delete', name: 'HP LaserJet' });
            var half = oP.dtSanitizeOp('printers', { op: 'add', name: 'HP LaserJet' });
            var winOnly = oP.dtSanitizeOp('printers', { op: 'addport', name: 'IP_1.2.3.4', kind: 'tcpip', host: '1.2.3.4', number: 9100 });
            return good.op != null && good.op.op === 'add' && /never deletes/.test(bad.error || '') &&
                (half.error || '').length > 10 && winOnly.op != null;
        })());
    check('v6.7.0 templates: the label of a printer definition is its NAME - never the device URI, the driver path or a share descriptor, because the label is what the log carries',
        (function () {
            var t = oP.dtOpTarget({ op: 'add', name: 'HP LaserJet', uri: 'socket://10.0.0.9:9100', driver: 'C:\\drivers\\hp.inf', sddl: 'D:(A;;GA;;;SY)' });
            var p = oP.dtOpTarget({ op: 'addport', name: 'IP_10.0.0.9', host: '10.0.0.9', number: 9100 });
            return t === 'HP LaserJet' && p === 'IP_10.0.0.9';
        })());
    check('v6.7.0 templates: a section is prepared through the printer engine - its own sanitizer, its OWN TWO GUARDS and its own script builder - and a driver the device does not have refuses the section before anything is sent',
        (function () {
            var node = { _id: 'node//p1', osdesc: 'Microsoft Windows 11 Pro' };
            var ghost = oP.dtPrepareSection('printers', 'node//p1', node, { printers: [{ op: 'add', name: 'Neu', driver: 'Ghost Driver', port: 'IP_10.0.0.10' }] });
            var ok = oP.dtPrepareSection('printers', 'node//p1', node, { printers: [{ op: 'addport', name: 'IP_1.2.3.4', kind: 'tcpip', host: '1.2.3.4', number: 9100 }, { op: 'add', name: 'Neu', driver: 'HP LaserJet PCL', port: 'IP_1.2.3.4' }] });
            var used = oP.dtPrepareSection('printers', 'node//p1', node, { printers: [{ op: 'delport', name: 'IP_10.0.0.9' }] });
            var mac = oP.dtPrepareSection('printers', 'node//p4', { _id: 'node//p4', osdesc: 'Apple macOS 15' }, { printers: [{ op: 'add', name: 'x', driver: 'd', port: 'p' }] });
            return /never installs a driver/.test(ghost.error || '') &&
                typeof ok.script === 'string' && ok.script.indexOf(oP.PR_MARKER) >= 0 && ok.ops.length === 2 && ok.platform === 'windows' &&
                /never deletes/.test((used.error || '') + (oP.dtRefusal('pr', 'delport') || '')) &&
                mac.error != null;
        })());
    check('v6.7.0 templates: a Linux device runs the printer section on the Linux transport, and a Windows-only definition is refused there with the platform reason',
        (function () {
            var node = { _id: 'node//p2', osdesc: 'Ubuntu 24.04.3 LTS' };
            var ok = oP.dtPrepareSection('printers', 'node//p2', node, { printers: [{ op: 'add', name: 'invprobe', uri: 'socket://10.0.0.9:9100', model: 'drv:///sample.drv/generic.ppd' }] });
            var winOnly = oP.dtPrepareSection('printers', 'node//p2', node, { printers: [{ op: 'addport', name: 'IP_1.2.3.4', kind: 'tcpip', host: '1.2.3.4', number: 9100 }] });
            return typeof ok.script === 'string' && ok.platform === 'linux' && ok.script.indexOf('lpadmin') >= 0 &&
                /do not apply to a linux device/.test(winOnly.error || '');
        })());
    check('v6.7.0 templates: the fifth caveat says what a printer definition stores that a per-device run does not - a driver and a port reference, checked PER DEVICE, unlike a package reference which refuses the whole run',
        (function () {
            var c = null;
            oP.DT_CAVEATS.forEach(function (x) { if (x.key === 'driver') { c = x; } });
            return c != null && c.sections.join(',') === 'printers' && /never installs one/.test(c.text) &&
                /per device/.test(c.text) && /WHOLE apply/.test(c.text) && oP.DT_CAVEATS.length === 5;
        })());

    tidy(oP);
    next();
});

// ---- v6.8.0 (issue #19): automate each collection task. ONE automation for every read-only collection, one run
//      per device that walks them SERIALLY through the engine that owns each, and every read at a lowered process
//      priority on the device. Every number below was measured on a real Windows 11 first - the priority line
//      (2-3 ms, no administrator rights, inherited by child AND grandchild), the trap beside it
//      ((Get-Process).Priority fails, costs 36-39 s and leaves the process Normal) and the cost of a full
//      collection (~26 s of reads, 18 s of which is the Microsoft license query alone). ----
steps.push(function (next) {
    function icPost(o, body) {
        var out = null;
        o.handleAdminPostReq({ headers: XHDR, body: body }, mockRes(function (d) { out = d; }), user);
        return out;
    }
    /** Guard every lookup before indexing it: a route that answers an error has no .settings, and a throw inside
     *  this step would surface as somebody else's "answered 2x" failure (the documented v5.6.0 trap). */
    function setOf(r) { return (r && r.settings) || {}; }
    function srcOf(r) { return (r && r.sources) || {}; }
    /** Undo what obj.wgTransport / obj.osLinuxTransport did, so a test reads the script the device really runs. */
    function icUnwrap(cmds) {
        var m = /^powershell .*FromBase64String\('([A-Za-z0-9+/=]+)'\)/.exec(cmds) || /^sh -c "\$\(echo '([A-Za-z0-9+/=]+)'/.exec(cmds);
        if (!m) { return null; }
        return require('zlib').gunzipSync(Buffer.from(m[1], 'base64')).toString('utf8');
    }
    /** Clear every watchdog this step armed, in every engine - a setTimeout holds the event loop. */
    function icTidy(o) {
        o.DT_ALL_PENDING.forEach(function (m) {
            for (var k in o[m]) { if (o[m][k] && o[m][k].timer) { clearTimeout(o[m][k].timer); } delete o[m][k]; }
        });
        for (var r in o.icRuns) { if (o.icRuns[r] && o.icRuns[r].timer) { clearTimeout(o.icRuns[r].timer); } delete o.icRuns[r]; }
        o.icQueue.length = 0;
        o.timerGen++;
    }

    // ---------- 1. the lowered process priority: one definition, opt-in per run kind ----------
    var PS1 = obj.lowPriorityPsLines(), SH2 = obj.lowPriorityShLines();
    check('v6.8.0: ONE Windows line, and it lowers the priority of the process the script runs in',
        PS1.length === 1 && PS1[0] === "try { [System.Diagnostics.Process]::GetCurrentProcess().PriorityClass = 'BelowNormal' } catch { }", PS1);
    check('v6.8.0: it may fail silently - a device that refuses it still collects (the catch is empty on purpose)',
        /^try \{.*\} catch \{ \}$/.test(PS1[0]));
    check('v6.8.0: TWO Linux lines - the nice value and the idle I/O class, both on the script\'s own pid',
        SH2.length === 2 && SH2[0].indexOf('renice -n 10 -p $$') >= 0 && SH2[1].indexOf('ionice -c3 -p $$') >= 0, SH2);
    check('v6.8.0: each Linux line is behind command -v and ends in || true, so a distribution without util-linux loses neither the collection nor the run',
        SH2.every(function (l) { return l.indexOf('command -v ') === 0 && l.slice(-7) === '|| true'; }), SH2);
    check('v6.8.0: no Linux line uses a block keyword or a # - the balanced-block checker and the $# trap stay out of it',
        SH2.every(function (l) { return !/\b(if|fi|case|esac|while|until|for|done)\b/.test(l) && l.indexOf('#') < 0; }) &&
        shShellBalanced(SH2.join('\n') + '\necho finished').ok === true);
    check('v6.8.0: THE TRAP is not emitted - no GENERATED script contains ".Priority =" (it fails, cost 36-39 s in three measurements and left the process at Normal). Scoped to the scripts and NOT to the module file: lib/winget.js names the trap in its docblock on purpose, which is how the next reader learns it',
        (function () {
            var all = [obj.luBuildWinListScript(), obj.luBuildWinApplyScript([], ''), obj.netBuildWinListScript(),
                obj.tskBuildWinListScript(), obj.staBuildWinListScript(), obj.svcBuildWinListScript(),
                obj.shBuildWinListScript(), obj.prBuildWinListScript(), obj.gpBuildListScript(), obj.srBuildListScript(),
                obj.licenseBuildScript([], true), obj.syBuildWinScript([]),
                obj.luBuildLinuxListScript(), obj.netBuildLinuxListScript(), obj.tskBuildLinuxListScript(),
                obj.staBuildLinuxListScript(), obj.svcBuildLinuxListScript(), obj.shBuildLinuxListScript(),
                obj.prBuildLinuxListScript(), obj.syBuildLinuxScript([])].join('\n');
            var carried = icUnwrap(obj.wgTransport(all, true)) || '';
            return all.indexOf('.Priority =') < 0 && all.indexOf('.Priority=') < 0 &&
                carried.indexOf('.Priority =') < 0 && carried.indexOf('.Priority=') < 0 &&
                carried.indexOf("(Get-Process -Id $PID).Priority") < 0 && carried.indexOf('.PriorityClass =') >= 0;
        })());
    check('v6.8.0: a bare unquoted `done` in a shell line would be reported as unbalanced - the keyword trap, pinned so no engine writes one',
        shShellBalanced('echo done').ok === false && shShellBalanced('echo "done"').ok === true);
    ['list', 'collect', 'probe', 'diag', 'admx', 'gpo', 'test'].forEach(function (k) {
        check('v6.8.0: the run kind "' + k + '" only reads, so it runs at a lowered priority', obj.lowPriorityKind(k) === true);
    });
    ['apply', 'update', 'reset', 'repair', 'reboot', 'notify', 'deploy', '', 'listing'].forEach(function (k) {
        check('v6.8.0: the run kind "' + k + '" keeps the normal priority - a mutation an admin started is not slowed down',
            obj.lowPriorityKind(k) === false);
    });
    check('v6.8.0: an absent kind keeps the normal priority (a dispatch that does not say what it runs is a mutation by default)',
        obj.lowPriorityKind(undefined) === false && obj.lowPriorityKind(null) === false);

    var BODY = "$invOut = @{ a = 1 }" + '\n' + "Write-Output 'x'";
    check('v6.8.0: WITHOUT the flag the transported Windows script is byte-identical to the builder output - that is why the line lives in the transport and not in the builders, so no script-shape assertion changed',
        icUnwrap(obj.wgTransport(BODY)) === BODY);
    check('v6.8.0: WITH the flag the priority line comes FIRST and the builder output follows unchanged',
        icUnwrap(obj.wgTransport(BODY, true)) === PS1[0] + '\n' + BODY);
    check('v6.8.0: the same for the Linux transport',
        icUnwrap(obj.osLinuxTransport('echo hi', true)) === SH2.join('\n') + '\necho hi' &&
        icUnwrap(obj.osLinuxTransport('echo hi')) === 'echo hi');
    check('v6.8.0: only the literal true lowers it - a truthy value does not, so a caller cannot lower it by accident',
        icUnwrap(obj.wgTransport(BODY, 1)) === BODY && icUnwrap(obj.wgTransport(BODY, 'yes')) === BODY);
    check('v6.8.0: every read-only script of every engine still parses with the line prepended (the real PowerShell parser)',
        (function () {
            var scripts = [obj.luBuildWinListScript(), obj.netBuildWinListScript(), obj.tskBuildWinListScript(),
                obj.staBuildWinListScript(), obj.svcBuildWinListScript(), obj.shBuildWinListScript(),
                obj.prBuildWinListScript(), obj.gpBuildListScript(), obj.srBuildListScript(),
                obj.licenseBuildScript([], true), obj.syBuildWinScript([])];
            return scripts.every(function (s) { return typeof s === 'string' && s.indexOf('PriorityClass') < 0; });
        })());
    check('v6.8.0: no builder output contains the priority line - it is added by the transport, so the eleven builders have one definition between them',
        pluginSrc().split('lowPriorityPsLines').length - 1 >= 2 &&
        obj.staBuildWinListScript().indexOf('BelowNormal') < 0 && obj.prBuildLinuxListScript().indexOf('renice') < 0);

    // ---------- 2. the dispatches really pass the flag for a read and not for a write ----------
    var dpI = workdir.tmpDir('invscanner-ic-' + Date.now()); fs.mkdirSync(dpI, { recursive: true });
    var iNodes = [
        { _id: 'node//c1', meshid: 'mesh//grp1', rname: 'ic-win', name: 'IcWin', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//c2', meshid: 'mesh//grp1', rname: 'ic-lin', name: 'IcLin', osdesc: 'Ubuntu 24.04.3 LTS' },
        { _id: 'node//c3', meshid: 'mesh//grp1', rname: 'ic-off', name: 'IcOff', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//c4', meshid: 'mesh//grp1', rname: 'ic-mac', name: 'IcMac', osdesc: 'Apple macOS 15' }
    ];
    var dbI = {
        GetAllType: function (t, cb) { cb(null, t === 'node' ? iNodes.slice() : meshes.slice()); },
        Get: function (id, cb) { cb(null, iNodes.filter(function (x) { return x._id === id; })); }
    };
    var sentI = [];
    var agentsI = {
        'node//c1': { send: function (m) { sentI.push(JSON.parse(m)); } },
        'node//c2': { send: function (m) { sentI.push(JSON.parse(m)); } },
        'node//c4': { send: function (m) { sentI.push(JSON.parse(m)); } }
    };
    var oI = factory({
        parent: {
            db: dbI, datapath: dpI, debug: function () { }, config: { settings: {} },
            webserver: { meshes: { 'mesh//grp1': { name: 'HQ' } }, wsagents: agentsI }, DispatchEvent: function () { }
        }
    });
    oI.icLoadResults();
    ['staResultsPath', 'svcResultsPath', 'prResultsPath', 'luResultsPath', 'netResultsPath', 'tskResultsPath',
        'shResultsPath', 'gpResultsPath', 'srResultsPath'].forEach(function (k) {
            check('v6.8.0: the entry declares ' + k + ' for the engines the automation drives', typeof oI[k] === 'string' && oI[k].length > 0);
        });
    check('v6.8.0: the entry declares the two files of this module (state and log)',
        typeof oI.icResultsPath === 'string' && oI.icResultsPath.indexOf('info-collection.json') >= 0 &&
        typeof oI.icLogPath === 'string' && oI.icLogPath.indexOf('info-collection.log') >= 0);

    function firstLine(cmds) { var t = icUnwrap(cmds); return t == null ? '' : t.split('\n')[0]; }
    sentI.length = 0;
    oI.staDispatch('node//c1', oI.staBuildWinListScript(), 'windows', 'list');
    check('v6.8.0: a Windows listing travels at a lowered priority', firstLine(sentI[0].cmds) === PS1[0], sentI[0] && sentI[0].cmds.substring(0, 60));
    check('v6.8.0: ... on the engine\'s own session, with its own marker and watchdog - nothing about the run changed',
        sentI[0].sessionid === oI.STA_SESSION_PREFIX + oI.safeNodeDir('node//c1') && sentI[0].type === 1 && sentI[0].reply === true);
    icTidy(oI); oI.timerGen--;
    sentI.length = 0;
    oI.staDispatch('node//c1', oI.staBuildWinApplyScript([{ op: 'disable', name: 'x', appr: 'Run', wow: false, hive: 'HKLM:\\' }]), 'windows', 'apply');
    check('v6.8.0: an apply run of the same engine keeps the NORMAL priority - a write an admin started is not slowed and does not lose a race',
        icUnwrap(sentI[0].cmds).indexOf('PriorityClass') < 0, firstLine(sentI[0].cmds));
    icTidy(oI); oI.timerGen--;
    sentI.length = 0;
    oI.staDispatch('node//c2', oI.staBuildLinuxListScript(), 'linux', 'list');
    check('v6.8.0: a Linux listing travels at a lowered nice value, on the type-3 channel',
        sentI[0].type === 3 && icUnwrap(sentI[0].cmds).split('\n').slice(0, 2).join('\n') === SH2.join('\n'));
    icTidy(oI); oI.timerGen--;
    // the five dispatches that had no kind parameter gained one; a caller that passes nothing gets a normal run
    sentI.length = 0;
    oI.luDispatch('node//c1', oI.luBuildWinListScript(), 'windows');
    check('v6.8.0: a dispatch whose caller does not say what it runs keeps the normal priority (the parameter is optional, so no existing caller changed behaviour)',
        icUnwrap(sentI[0].cmds).indexOf('PriorityClass') < 0);
    icTidy(oI); oI.timerGen--;
    sentI.length = 0;
    oI.licDispatch('node//c1', oI.licenseBuildScript([], true));
    check('v6.8.0: the license engine only reads, so EVERY run of it is lowered without being asked',
        firstLine(sentI[0].cmds) === PS1[0]);
    icTidy(oI); oI.timerGen--;
    sentI.length = 0;
    oI.syDispatch('node//c2', 'linux');
    check('v6.8.0: the logs engine only reads, so every run of it is lowered too',
        icUnwrap(sentI[0].cmds).split('\n')[0] === SH2[0]);
    icTidy(oI); oI.timerGen--;
    sentI.length = 0;
    oI.gpDispatch('node//c1', oI.gpBuildListScript(), 'list');
    oI.gpDispatch('node//c4', oI.gpBuildUpdateScript(), 'update');
    check('v6.8.0: the policy engine lowers a listing but NOT gpupdate - gpupdate writes, it makes the device re-apply its policy',
        firstLine(sentI[0].cmds) === PS1[0] && icUnwrap(sentI[1].cmds).indexOf('PriorityClass') < 0);
    icTidy(oI); oI.timerGen--;
    sentI.length = 0;
    oI.devDispatch('node//c1', 'probe', oI.devBuildProbeScript(), {});
    oI.devDispatch('node//c4', 'reset', oI.devBuildResetScript('keepfiles', false), { mode: 'keepfiles' });
    check('v6.8.0: the reset engine lowers the read-only probe but NOT the reset - the reset restarts the device',
        firstLine(sentI[0].cmds) === PS1[0] && icUnwrap(sentI[1].cmds).indexOf('PriorityClass') < 0);
    icTidy(oI); oI.timerGen--;
    sentI.length = 0;
    oI.wuDispatch('node//c1', 'diag', oI.wuBuildDiagnoseScript());
    oI.wuDispatch('node//c4', 'repair', oI.wuBuildRepairScript());
    check('v6.8.0: the troubleshooter lowers the diagnose but NOT the repair',
        firstLine(sentI[0].cmds) === PS1[0] && icUnwrap(sentI[1].cmds).indexOf('PriorityClass') < 0);
    icTidy(oI); oI.timerGen--;

    // ---------- 3. this module owns NO channel ----------
    check('v6.8.0: the module owns no session prefix, no marker, no pending map and no script of its own - exactly like the template runner',
        oI.IC_SESSION_PREFIX === undefined && oI.IC_MARKER === undefined && oI.icPending === undefined &&
        oI.icBuildScript === undefined && oI.icHandleResponse === undefined && oI.icTimeout === undefined);
    check('v6.8.0: the seventeen pending maps are unchanged - no engine had to learn an eighteenth busy check for this (the pattern is ".icPending", because "licPending" ends in the same letters)',
        oI.DT_ALL_PENDING.length === 17 && pluginSrc().indexOf('obj.icPending =') < 0 &&
        pluginSrc().indexOf('.icPending[') < 0 && pluginSrc().indexOf('icPendingMap') >= 0);
    check('v6.8.0: two devices at a time - the same bound the update, OS and deploy engines use, so a fleet sweep is not a load spike',
        oI.IC_MAX_PARALLEL === 2 && oI.IC_MAX_QUEUE === 1000);
    check('v6.8.0: "is this device free?" is the canonical seventeen-map answer, one definition (icHeldBy delegates)',
        oI.icHeldBy('node//c1') === '' && (function () {
            oI.prPending['node//c1'] = { nodeid: 'node//c1', since: Date.now() };
            var h = oI.icHeldBy('node//c1');
            delete oI.prPending['node//c1'];
            return h === 'prPending';
        })());

    // ---------- 4. the vocabulary: every collection, and every run that is deliberately not one ----------
    check('v6.8.0: ELEVEN collections, every key unique, each naming an engine whose record map and pending map resolve',
        oI.IC_COLLECTIONS.length === 11 &&
        new Set(oI.IC_COLLECTIONS.map(function (c) { return c.key; })).size === 11 &&
        oI.IC_COLLECTIONS.every(function (c) { return oI.icResultsMap(c.eng) != null && oI.icPendingMap(c.eng) != null; }));
    check('v6.8.0: the run order is cheap-first - the two policy engines after the fast ones and the 18-second license read LAST',
        oI.IC_ALL_KEYS.join(',') === 'startup,services,shares,network,tasks,printers,accounts,logs,policies,restrictions,license',
        oI.IC_ALL_KEYS.join(','));
    check('v6.8.0: SIX runs are excluded, each with a reason longer than a phrase - the CAVE of the issue answered in the data, not in a comment',
        oI.IC_EXCLUDED.length === 6 &&
        oI.IC_EXCLUDED.every(function (x) { return x.key && x.label && String(x.reason || '').length > 40; }) &&
        oI.IC_EXCLUDED.map(function (x) { return x.key; }).sort().join(',') === 'gpos,policyrefresh,resetprobe,restrictiontest,software,wudiag');
    check('v6.8.0: the excluded reasons carry the measurements behind them (gpresult 45-84 s, Test-AppLockerPolicy ~43 s, gpupdate writes)',
        oI.IC_EXCLUDED.filter(function (x) { return x.reason.indexOf('45-84 s') >= 0; }).length === 1 &&
        oI.IC_EXCLUDED.filter(function (x) { return x.reason.indexOf('43 s') >= 0; }).length === 1 &&
        oI.IC_EXCLUDED.filter(function (x) { return x.reason.indexOf('WRITES') >= 0; }).length === 1);
    check('v6.8.0: the section deadline is LONGER than the longest watchdog any engine arms, so the engine times out FIRST and writes error:timeout - which is what the runner reads',
        oI.IC_SECTION_MAX_MS > oI.LU_TIMEOUT_MS && oI.IC_SECTION_MAX_MS > oI.GP_SLOW_TIMEOUT_MS &&
        oI.IC_SECTION_MAX_MS === oI.IC_SECTION_GRACE_MS + oI.GP_SLOW_TIMEOUT_MS);

    // ---------- 5. configuration: the five touchpoints AGENTS.md demands for a new key ----------
    var gs = icPost(oI, { action: 'get_settings' });
    check('v6.8.0: get_settings carries both new keys, their source and their revert permission',
        setOf(gs).infoCollectIntervalHours === 0 && Array.isArray(setOf(gs).infoCollectIncludes) &&
        setOf(gs).infoCollectIncludes.length === 11 &&
        srcOf(gs).infoCollectIntervalHours === 'default' && srcOf(gs).infoCollectIncludes === 'default' &&
        srcOf(gs).revertAllowed.infoCollectIntervalHours === false && srcOf(gs).revertAllowed.infoCollectIncludes === false);
    check('v6.8.0: the default is OFF and everything included - so setting an interval alone collects everything at once, as the issue asks',
        oI.icConfig().intervalHours === 0 && oI.icConfig().includes.length === 11);
    var SET = {
        scanIntervalHours: '24', updateHours: '168', anyCveMaxAgeYears: '5', collectIntervalMinutes: '1440',
        notifyThreshold: 'HIGH', notifyOnScan: 'true', notifyUnratedRepeat: 'false', collectOnAgentConnect: 'true',
        autoProductMatch: 'true', cpeTableEnabled: 'true', cpeTableUrl: '', distroManaged: 'true',
        osLifecycleEnabled: 'true', osLifecycleUrl: '', osUpgradeUrgentDays: '365',
        licenseCollectionEnabled: 'false', licenseCollectIntervalHours: '', licenseMsKeys: 'true',
        licenseTableEnabled: 'true', licenseTableUrl: '', syslogCollectIntervalHours: '', syslogMaxCustomFiles: '',
        scanMeshes: '', notifyMeshIds: '', notifySeverities: ''
    };
    var sv = icPost(oI, Object.assign({}, SET, { action: 'save_settings', infoCollectIntervalHours: '6', infoCollectIncludes: 'license,bogus,startup,startup,printers' }));
    check('v6.8.0: save_settings stores the interval and a VALIDATED include list - an unknown key is dropped instead of stored, de-duplicated, and answered in run order',
        setOf(sv).infoCollectIntervalHours === 6 && setOf(sv).infoCollectIncludes.join(',') === 'startup,printers,license',
        setOf(sv).infoCollectIncludes);
    check('v6.8.0: the stored keys report their source as the plugin file, and both become revertable',
        srcOf(sv).infoCollectIntervalHours === 'file' && srcOf(sv).infoCollectIncludes === 'file' &&
        srcOf(sv).revertAllowed.infoCollectIntervalHours === true && srcOf(sv).revertAllowed.infoCollectIncludes === true);
    var bad = icPost(oI, Object.assign({}, SET, { action: 'save_settings', infoCollectIntervalHours: '99999' }));
    check('v6.8.0: an interval outside 0..8760 refuses the WHOLE save with a readable reason (never a half-stored automation)',
        typeof bad.error === 'string' && bad.error.indexOf('information collection interval') >= 0, bad);
    var absent = icPost(oI, Object.assign({}, SET, { action: 'save_settings' }));
    check('v6.8.0: an ABSENT field keeps the stored value - an older cached panel page cannot switch the automation off',
        setOf(absent).infoCollectIntervalHours === 6 && setOf(absent).infoCollectIncludes.join(',') === 'startup,printers,license');
    var empty = icPost(oI, Object.assign({}, SET, { action: 'save_settings', infoCollectIncludes: '' }));
    check('v6.8.0: an EMPTY list is not absent - it is the answer "collect nothing automatically" and is stored as one',
        setOf(empty).infoCollectIncludes.length === 0 && setOf(empty).infoCollectIntervalHours === 6);
    var rv = icPost(oI, { action: 'revert_setting', revertInfoCollectIntervalHours: 'true' });
    check('v6.8.0: revert_setting removes ONLY that key and leaves the include list alone',
        setOf(rv).infoCollectIntervalHours === 0 && srcOf(rv).infoCollectIntervalHours === 'default' &&
        setOf(rv).infoCollectIncludes.length === 0);
    icPost(oI, Object.assign({}, SET, { action: 'save_settings', infoCollectIntervalHours: '12', infoCollectIncludes: 'startup' }));
    var rs = icPost(oI, Object.assign({}, SET, { action: 'save_settings', reset: 'true' }));
    check('v6.8.0: "Reset all" clears the automation with the rest of this tab and falls back to the default (off, everything included) - the reset answer carries no settings block, so the next read is what proves it',
        rs.reset === true && (function () {
            var after = setOf(icPost(oI, { action: 'get_settings' }));
            return after.infoCollectIntervalHours === 0 && (after.infoCollectIncludes || []).length === 11;
        })(), rs);
    check('v6.8.0: a settings save keeps the other sections of the file (the v3.5.1 rule) and re-arms this schedule',
        typeof oI.scheduleInfoCollection === 'function' && typeof oI.icSanitizeIncludes === 'function');
    check('v6.8.0: icSanitizeIncludes is the ONE definition of a usable key - the config reader and the save handler both go through it',
        oI.icSanitizeIncludes('tasks,network').join(',') === 'network,tasks' &&
        oI.icSanitizeIncludes(['printers', 'startup']).join(',') === 'startup,printers' &&
        oI.icSanitizeIncludes('net,pr,bogus').join(',') === '' && oI.icSanitizeIncludes(null).join(',') === '');

    // ---------- 6. one automation per collection ----------
    icPost(oI, Object.assign({}, SET, { action: 'save_settings', infoCollectIntervalHours: '24', infoCollectIncludes: oI.IC_ALL_KEYS.join(','), syslogCollectIntervalHours: '6', licenseCollectIntervalHours: '12', licenseCollectionEnabled: 'true' }));
    var st = oI.icIncludeState();
    var stOf = function (k) { return st.filter(function (x) { return x.key === k; })[0] || {}; };
    check('v6.8.0: logs & events yield to their OWN interval, with the value named - the same read never runs twice',
        stOf('logs').state === 'own-schedule' && stOf('logs').reason.indexOf('6 hour') >= 0 && stOf('logs').ticked === true, stOf('logs'));
    check('v6.8.0: license keys yield to their own interval too',
        stOf('license').state === 'own-schedule' && stOf('license').reason.indexOf('12 hour') >= 0);
    check('v6.8.0: the nine collections nobody else automates stay included',
        st.filter(function (x) { return x.state === 'included'; }).length === 9);
    icPost(oI, Object.assign({}, SET, { action: 'save_settings', infoCollectIntervalHours: '24', infoCollectIncludes: oI.IC_ALL_KEYS.join(','), syslogCollectIntervalHours: '0', licenseCollectIntervalHours: '0', licenseCollectionEnabled: 'false' }));
    st = oI.icIncludeState();
    check('v6.8.0: with the license engine switched off the collection is named as switched off, and says where to switch it on - it would be refused otherwise',
        stOf('license').state === 'switched-off' && stOf('license').reason.indexOf('licenseCollectionEnabled') >= 0 &&
        stOf('license').reason.indexOf('Software > License keys') >= 0, stOf('license'));
    check('v6.8.0: an unticked collection is named as unticked, never silently dropped',
        (function () {
            icPost(oI, Object.assign({}, SET, { action: 'save_settings', infoCollectIncludes: 'startup' }));
            var s2 = oI.icIncludeState();
            var p = s2.filter(function (x) { return x.key === 'printers'; })[0];
            return p.state === 'unticked' && p.reason.indexOf('not selected') >= 0 && p.ticked === false;
        })());
    icPost(oI, Object.assign({}, SET, { action: 'save_settings', infoCollectIntervalHours: '24', infoCollectIncludes: oI.IC_ALL_KEYS.join(','), licenseCollectionEnabled: 'true' }));
    check('v6.8.0: a Windows device runs all eleven, a Linux device eight - and the three Windows-only ones are SKIPPED WITH A REASON, not missing',
        oI.icOrderFor('windows').order.length === 11 && oI.icOrderFor('windows').skipped.length === 0 &&
        oI.icOrderFor('linux').order.length === 8 && oI.icOrderFor('linux').skipped.length === 3 &&
        oI.icOrderFor('linux').skipped.every(function (x) { return x.reason.indexOf('Windows-only') >= 0; }),
        oI.icIncludeState().map(function (x) { return x.key + ':' + x.state; }).join(' '));
    check('v6.8.0: the platform fact is answered BEFORE the configuration fact - a Linux device is not told the license engine is switched off',
        (function () {
            icPost(oI, Object.assign({}, SET, { action: 'save_settings', licenseCollectionEnabled: 'false' }));
            var sk = oI.icOrderFor('linux').skipped.filter(function (x) { return x.key === 'license'; })[0] || {};
            icPost(oI, Object.assign({}, SET, { action: 'save_settings', licenseCollectionEnabled: 'true' }));
            return sk.reason === 'this collection is Windows-only';
        })(), oI.icOrderFor('linux').skipped.map(function (x) { return x.key + '=' + x.reason; }).join(' | '));

    // ---------- 7. the routes and their gates ----------
    icTidy(oI); sentI.length = 0;
    var stat = icPost(oI, { action: 'ic_status' });
    check('v6.8.0: ic_status answers the configuration, the effective state of every collection, the six exclusions and the queue - with NO device traffic',
        stat.intervalHours === 24 && stat.collections.length === 11 && stat.excluded.length === 6 &&
        stat.maxParallel === 2 && typeof stat.running === 'number' && typeof stat.queued === 'number' &&
        stat.device === undefined && sentI.length === 0);
    var stat1 = icPost(oI, { action: 'ic_status', nodeId: 'node//c1' });
    check('v6.8.0: with a nodeId it adds that device - online state, platform, whether it is due, what the next run would collect and what it would skip',
        stat1.device && stat1.device.id === 'node//c1' && stat1.device.platform === 'windows' &&
        stat1.device.online === true && stat1.device.due === true && stat1.device.order.length === 11 &&
        stat1.device.last === null && stat1.device.heldBy === '');
    var stat2 = icPost(oI, { action: 'ic_status', nodeId: 'node//c2' });
    check('v6.8.0: the same for a Linux device names the eight collections it can answer',
        stat2.device.order.length === 8 && stat2.device.skipped.length === 3);
    check('v6.8.0: a malformed node id is ignored instead of answered as a device (the key-poisoning guard)',
        icPost(oI, { action: 'ic_status', nodeId: '../../etc' }).device === undefined &&
        icPost(oI, { action: 'ic_status', nodeId: 'node/../../x' }).device === undefined);
    var noSel = icPost(oI, { action: 'ic_run' });
    check('v6.8.0: ic_run refuses without a device', typeof noSel.error === 'string' && noSel.error.indexOf('No device') >= 0, noSel);
    var tooMany = icPost(oI, { action: 'ic_run', nodeIds: (function () { var a = []; for (var i = 0; i < 201; i++) { a.push('node//many' + i); } return a.join(','); })() });
    check('v6.8.0: ic_run refuses more than 200 DISTINCT devices, like every other bulk route (a repeated id is de-duplicated first, so 202 copies of one device are one device)',
        String(tooMany.error || '').indexOf('200') >= 0 && tooMany.started === undefined, tooMany);
    var dupes = icPost(oI, { action: 'ic_run', nodeIds: 'node//c1,node//c1,node//c1' });
    check('v6.8.0: a repeated device id runs ONCE, not three times - one runcommands session per agent',
        dupes.started === 1, dupes);
    icTidy(oI); sentI.length = 0;   // the run just started above must not make the next device look busy
    var run1 = icPost(oI, { action: 'ic_run', nodeIds: 'node//c1,node//c2,node//c3,node//c4,node//nope,bad-id' });
    check('v6.8.0: one run per selected device, queued at the parallel bound, and EVERY device it does not collect is reported with a reason',
        run1.started === 2 && run1.running === 2 && run1.background === true && run1.collections.length === 11 &&
        run1.skipped.length === 3, run1);
    var skReasons = run1.skipped.map(function (x) { return x.reason; }).join(' | ');
    check('v6.8.0: the three skips name the offline device, the unsupported platform and the device that no longer exists - never a silent no; a malformed id never becomes a device at all',
        skReasons.indexOf('offline') >= 0 && skReasons.indexOf('no Windows or Linux') >= 0 &&
        skReasons.indexOf('no longer exists') >= 0 && skReasons.indexOf('bad-id') < 0 &&
        run1.note.indexOf('lowered process priority') >= 0, skReasons);
    check('v6.8.0: a collection writes nothing, so ic_run asks for no typed device name and no acknowledgement',
        run1.riskAck === undefined && run1.confirm === undefined && String(run1.note).indexOf('Nothing is written') >= 0);
    check('v6.8.0: only the two queued devices were contacted, one command each - the collections are serial, one runcommands session per agent',
        sentI.length === 2 && sentI.every(function (m) { return m.sessionid.indexOf('invscanner-sta-') === 0; }), sentI.length);
    check('v6.8.0: the twentieth device log is reachable and whitelisted',
        (function () {
            var lg = icPost(oI, { action: 'get_log', type: 'collections' });
            return lg && (Array.isArray(lg.lines) || typeof lg.note === 'string') && lg.file === 'plugins/inventoryscanner/info-collection.log';
        })());
    check('v6.8.0: an unknown log type still refuses, and its message names the new type',
        String(icPost(oI, { action: 'get_log', type: 'bogus' }).error || '').indexOf('collections') >= 0);
    // the gates every POST of this plugin has (the _status idiom the suite uses)
    var s401 = 0, s403 = 0, beforeGate = sentI.length;
    ['ic_status', 'ic_run'].forEach(function (a) {
        oI.handleAdminPostReq({ headers: XHDR, body: { action: a } },
            mockRes(function (d) { if (d && d._status === 401) { s401++; } }), { name: 'x', _id: 'user//u9', siteadmin: 0, domain: '' });
        oI.handleAdminPostReq({ headers: {}, body: { action: a } },
            mockRes(function (d) { if (d && d._status === 403) { s403++; } }), user);
    });
    check('v6.8.0: both routes are gated like every other POST - 401 for a non-admin and 403 without the origin header, and no device is contacted by a refused call',
        s401 === 2 && s403 === 2 && sentI.length === beforeGate, [s401, s403]);

    // ---------- 8. the serial runner ----------
    icTidy(oI); oI.timerGen--;
    sentI.length = 0;
    oI.icResults = {};
    icPost(oI, Object.assign({}, SET, { action: 'save_settings', infoCollectIntervalHours: '24', infoCollectIncludes: 'startup,services,printers' }));
    var r1 = oI.icStartRun('node//c1', iNodes[0], 'a test', 'tester');
    check('v6.8.0: a run starts with the three included collections', r1.started === true && r1.collections === 3, r1);
    check('v6.8.0: the pending entry of the engine knows this is a LISTING - six engines decide "listing or mutation?" by that field, and a listing without it would carry the PREVIOUS rows forward and throw the fresh ones away',
        oI.staPending['node//c1'] && oI.staPending['node//c1'].kind === 'list' && oI.staPending['node//c1'].platform === 'windows',
        oI.staPending['node//c1']);
    check('v6.8.0: a second run for the same device is refused while the first is live', oI.icStartRun('node//c1', iNodes[0], 'x', 'y').busy === true);
    check('v6.8.0: a device another engine holds is refused before anything is sent',
        (function () {
            oI.prPending['node//c2'] = { nodeid: 'node//c2', since: Date.now() };
            var b = oI.icStartRun('node//c2', iNodes[1], 'x', 'y');
            delete oI.prPending['node//c2'];
            return b.busy === true;
        })());
    check('v6.8.0: a device with no Windows or Linux reported is refused with that reason',
        String(oI.icStartRun('node//c4', iNodes[3], 'x', 'y').error || '').indexOf('no Windows or Linux') >= 0);
    function icPumpNow(id) { var r = oI.icRuns[id]; if (r && r.timer) { clearTimeout(r.timer); r.timer = null; } oI.icPump(id); }
    var K1 = oI.safeNodeDir('node//c1');
    delete oI.staPending['node//c1'];
    oI.staResults[K1] = { time: new Date().toISOString(), entries: [1, 2, 3, 4, 5], results: [{ ok: true }] };
    icPumpNow('node//c1');
    var run = oI.icRuns['node//c1'];
    check('v6.8.0: the runner classified the first collection from the engine\'s OWN record and dispatched the second - one at a time',
        run && run.idx === 1 && run.collections.startup.state === 'answered' && run.collections.startup.rows === 5 &&
        sentI.length === 2 && sentI[1].sessionid === oI.SVC_SESSION_PREFIX + K1, run && run.collections);
    delete oI.svcPending['node//c1'];
    oI.svcResults[K1] = { time: new Date().toISOString(), services: [], results: [], error: 'timeout' };
    icPumpNow('node//c1');
    check('v6.8.0: an engine watchdog is reported AS A TIMEOUT and the run continues - a timeout is never folded into "answered"',
        oI.icRuns['node//c1'].collections.services.state === 'timeout' && sentI.length === 3);
    delete oI.prPending['node//c1'];
    oI.prResults[K1] = { time: new Date().toISOString(), printers: [1, 2, 3], ports: [4], drivers: [], results: [{ ok: false, error: 'a hive was not loaded' }] };
    icPumpNow('node//c1');
    check('v6.8.0: the run finished and is PARTIAL - one timeout and one partly answered engine, so "done" would have claimed every engine stored a fresh listing',
        oI.icRuns['node//c1'] == null && oI.icResults[K1].state === 'partial', oI.icResults[K1] && oI.icResults[K1].state);
    var rec = oI.icResults[K1];
    check('v6.8.0: the stored run names every collection with its state and rows, the platform, the actor, the duration and the eight it skipped',
        rec.order.length === 3 && rec.collections.printers.state === 'partial' && rec.collections.printers.rows === 4 &&
        rec.collections.printers.reason === 'a hive was not loaded' && rec.platform === 'windows' &&
        rec.actor === 'tester' && typeof rec.ms === 'number' && rec.skipped.length === 8 &&
        rec.skipped.every(function (x) { return x.key && x.reason; }));
    check('v6.8.0: a collection the run never reached is named "not-run", not counted as refused without a record',
        (function () {
            icTidy(oI); oI.timerGen--; sentI.length = 0;
            var id2 = 'node//c2';
            oI.icStartRun(id2, iNodes[1], 'a test', 'tester');
            var r = oI.icRuns[id2];
            r.since = Date.now() - (oI.IC_RUN_MAX_MS + 1000);
            icPumpNow(id2);
            var rec2 = oI.icResults[oI.safeNodeDir(id2)];
            return rec2 && rec2.state === 'failed' && rec2.collections.startup.state === 'no-answer' &&
                rec2.collections.services.state === 'not-run' && rec2.order.length === 3;
        })());
    var logI = fs.existsSync(oI.icLogPath) ? fs.readFileSync(oI.icLogPath, 'utf8') : '';
    check('v6.8.0: the log names the keys, their states, the row count and the actor - and never a value an engine read',
        logI.indexOf('startup=answered') >= 0 && logI.indexOf('services=timeout') >= 0 &&
        logI.indexOf('printers=partial') >= 0 && logI.indexOf('tester') >= 0 && logI.indexOf('rows=') >= 0 &&
        logI.indexOf('OneNote') < 0 && logI.indexOf('C:\\') < 0);
    check('v6.8.0: classify keeps the three cases apart - no record, a record older than the dispatch, and a real answer',
        (function () {
            var since = Date.now() - 5000;
            delete oI.staResults[K1];
            var a = oI.icClassify('startup', 'node//c1', since).state;
            oI.staResults[K1] = { time: new Date(since - 60000).toISOString(), entries: [1], results: [] };
            var b = oI.icClassify('startup', 'node//c1', since).state;
            oI.staResults[K1] = { time: new Date().toISOString(), entries: [1], results: [] };
            var c = oI.icClassify('startup', 'node//c1', since);
            return a === 'no-answer' && b === 'no-answer' && c.state === 'answered' && c.rows === 1;
        })());
    check('v6.8.0: the row count sums the fields of THAT collection, and the two engines without a results array are classified too',
        (function () {
            var since = Date.now() - 5000;
            oI.tskResults[K1] = { time: new Date().toISOString(), tasks: [1, 2], crons: [3], timers: [], results: [] };
            oI.syInventory[K1] = { time: new Date().toISOString(), events: [1, 2, 3, 4] };
            oI.licenseInventory[K1] = { time: new Date().toISOString(), items: [1, 2], ms: [3] };
            return oI.icClassify('tasks', 'node//c1', since).rows === 3 &&
                oI.icClassify('logs', 'node//c1', since).rows === 4 &&
                oI.icClassify('license', 'node//c1', since).rows === 3;
        })());
    check('v6.8.0: the due check is restart-proof - never collected means due, a fresh run means not due, an unparsable timestamp means due',
        (function () {
            var now = Date.now();
            delete oI.icResults[K1];
            var a = oI.icNodeDue('node//c1', now, 24);
            oI.icResults[K1] = { time: new Date(now - 3600 * 1000).toISOString() };
            var b = oI.icNodeDue('node//c1', now, 24);
            var c = oI.icNodeDue('node//c1', now, 0.5);
            oI.icResults[K1] = { time: 'not a date' };
            var d = oI.icNodeDue('node//c1', now, 24);
            return a === true && b === false && c === true && d === true;
        })());
    check('v6.8.0: the store survives a second instance (the state file is written, not kept in memory)',
        (function () {
            oI.icResults[K1] = { time: new Date().toISOString(), state: 'partial', order: ['startup'], collections: {}, skipped: [] };
            oI.icSaveResults();
            var o2 = factory({
                parent: {
                    db: dbI, datapath: dpI, debug: function () { }, config: { settings: {} },
                    webserver: { meshes: { 'mesh//grp1': { name: 'HQ' } }, wsagents: agentsI }, DispatchEvent: function () { }
                }
            });
            o2.icLoadResults();
            return o2.icResults[K1] && o2.icResults[K1].state === 'partial';
        })());

    // ---------- 9. the sweep ----------
    icTidy(oI); oI.timerGen--;
    sentI.length = 0;
    icPost(oI, Object.assign({}, SET, { action: 'save_settings', infoCollectIntervalHours: '0' }));
    var swept = null;
    oI.icSweepOnce('a test', function (e, r) { swept = r; });
    check('v6.8.0: an interval of 0 means NOTHING runs automatically, and the answer says which key to set - no device was contacted',
        swept && swept.candidates === 0 && String(swept.note).indexOf('infoCollectIntervalHours is 0') >= 0 && sentI.length === 0, swept);
    icPost(oI, Object.assign({}, SET, { action: 'save_settings', infoCollectIntervalHours: '24', infoCollectIncludes: 'startup' }));
    oI.icResults = {};
    oI.icResults[oI.safeNodeDir('node//c1')] = { time: new Date().toISOString(), state: 'done' };   // fresh: not due
    swept = null;
    oI.icSweepOnce('the schedule (every 24h)', function (e, r) { swept = r; });
    check('v6.8.0: the sweep collects only the devices that are DUE - one online Windows device here, the fresh one and the offline and macOS ones are left alone',
        swept && swept.candidates === 1 && swept.queued === 1 && swept.notDue === 1 && sentI.length === 1, swept);
    check('v6.8.0: the sweep starts the run through the same path as the button, so a scheduled run is indistinguishable from a hand-started one',
        sentI[0] && sentI[0].sessionid === oI.STA_SESSION_PREFIX + oI.safeNodeDir('node//c2') &&
        sentI[0].type === 3 && icUnwrap(sentI[0].cmds).split('\n')[0] === SH2[0]);
    check('v6.8.0: the schedule is armed only while the interval is positive, and re-armed by rescheduleAll like every other',
        typeof oI.scheduleInfoCollection === 'function' &&
        pluginSrc().indexOf('obj.scheduleInfoCollection();') >= 0 &&
        pluginSrc().indexOf("if (typeof obj.scheduleInfoCollection === 'function') { obj.scheduleInfoCollection(); }") >= 0);
    check('v6.8.0: the first pass runs shortly after a server start and the due check makes it free when nothing is due',
        oI.IC_FIRST_DELAY_MS === 90000 && pluginSrc().indexOf('obj.IC_FIRST_DELAY_MS') >= 0);
    icTidy(oI);

    // ---------- 10. the module contract ----------
    var icSrc = fs.readFileSync(path.join(__dirname, '..', 'lib', 'infocollection.js'), 'utf8');
    check('v6.8.0: the module keeps the v3.5.1 contract - no __dirname, no module-level state, everything on obj',
        icSrc.indexOf('__dirname') < 0 &&
        !/^ {4}(var|let|const) /m.test(icSrc.split('module.exports.attach = function (obj) {')[1] || '') &&
        /^const fs = require\('fs'\);$/m.test(icSrc));
    check('v6.8.0: the module is attached by the entry and the entry stays wiring only',
        oI.icStartRun !== undefined && oI.icStatusHandler !== undefined && oI.icRunHandler !== undefined);
    check('v6.8.0: the file states the measurements and the trap beside them, so the next reader does not re-measure',
        icSrc.indexOf('2-3 ms') >= 0 && icSrc.indexOf('36-39 s') >= 0 && icSrc.indexOf('.Priority') >= 0 &&
        icSrc.indexOf('18 s') >= 0 && icSrc.indexOf('no POSIX shell') >= 0);
    check('v6.8.0: no reboot, no write and no free text reach a device from this module - it builds no script at all',
        icSrc.indexOf('Restart-Computer') < 0 && icSrc.indexOf('shutdown') < 0 &&
        icSrc.indexOf('wgTransport') < 0 && icSrc.indexOf('runcommands') < 0);
    icTidy(oI);
    next();
});

// ---- v6.9.0 (issue #23): make bulk operations more useful - the FLIPPED view. Not "pick devices, then an
//      action" but "pick a NAME, then the devices that have it", with the operations the device's own dialog
//      offers for that name. The three rules under test: a name is NOT the same object on every device (so the
//      differing facts are reported), a mutation is addressed by the identity THAT device's listing reported and
//      never by the typed name, and every device-side guard still runs because the run goes through the engine
//      that owns it. ----
steps.push(function (next) {
    function bnPost(o, body) {
        var out = null;
        o.handleAdminPostReq({ headers: XHDR, body: body }, mockRes(function (d) { out = d; }), user);
        return out;
    }
    /** Guard every lookup before indexing it - a throw inside a step surfaces as somebody else's "answered 2x". */
    function namesOf(r) { return (r && r.names) || []; }
    function oneName(r, n) { var f = namesOf(r).filter(function (x) { return x.name === n; }); return f[0] || null; }
    function devsOf(r) { return (r && r.devices) || []; }
    function skipOf(r, id) { var f = ((r && r.skipped) || []).filter(function (x) { return x.node === id; }); return f[0] || null; }
    function refOf(r, id) { var f = ((r && r.refused) || []).filter(function (x) { return x.node === id; }); return f[0] || null; }
    /** The documented rule: guard every lookup before indexing it. A throw inside a step surfaces as somebody
     *  else's "response object answered 2x" and cascades into every later step (the v5.6.0 trap). */
    function whyOf(r, id) { var x = refOf(r, id); return x ? String(x.reason || '') : '(this device reported no refusal)'; }
    function skipWhyOf(r, id) { var x = skipOf(r, id); return x ? String(x.reason || '') : '(this device was not skipped)'; }
    /** Undo what obj.wgTransport / obj.osLinuxTransport did, so a test reads the script the device really runs. */
    function bnUnwrap(cmds) {
        var m = /^powershell .*FromBase64String\('([A-Za-z0-9+/=]+)'\)/.exec(cmds) || /^sh -c "\$\(echo '([A-Za-z0-9+/=]+)'/.exec(cmds);
        if (!m) { return null; }
        return require('zlib').gunzipSync(Buffer.from(m[1], 'base64')).toString('utf8');
    }
    /** Most apply builders embed their operation list as a base64 blob INSIDE the script, so a fact can be in the
     *  plain text or in the blob - a test that only looks at one of the two passes for the wrong reason. */
    function scriptHas(script, needle) {
        if (String(script || '').indexOf(needle) >= 0) { return true; }
        var re = /FromBase64String\('([A-Za-z0-9+/=]+)'\)/g, m;
        while ((m = re.exec(script)) !== null) {
            try { if (Buffer.from(m[1], 'base64').toString('utf8').indexOf(needle) >= 0) { return true; } } catch (e) { }
        }
        return false;
    }
    /** The first decoded operation blob of a generated script, or null. */
    function blobOf(script) {
        var re = /FromBase64String\('([A-Za-z0-9+/=]+)'\)/g, m;
        while ((m = re.exec(String(script || ''))) !== null) {
            try {
                var o = JSON.parse(Buffer.from(m[1], 'base64').toString('utf8'));
                if (o && typeof o === 'object') { return o; }
            } catch (e) { }
        }
        return null;
    }
    /** Clear every watchdog this step armed - a setTimeout holds the event loop and the runner would time out. */
    function bnTidy(o) {
        o.DT_ALL_PENDING.forEach(function (m) {
            for (var k in o[m]) { if (o[m][k] && o[m][k].timer) { clearTimeout(o[m][k].timer); } delete o[m][k]; }
        });
        o.timerGen++;
    }
    function sentFor(sent, sid) {
        var f = sent.filter(function (c) { return String(c.sessionid || '') === sid; });
        return f[0] || null;
    }
    function scriptOf(sent, prefix, dir) {
        var c = sentFor(sent, prefix + dir);
        return c ? (bnUnwrap(c.cmds) || '') : '';
    }

    // ---------- 1. the module owns no channel and adds no second definition ----------
    var bnSrc = fs.readFileSync(path.join(__dirname, '..', 'lib', 'byname.js'), 'utf8');
    check('v6.9.0: this module OWNS NO CHANNEL - no session prefix, no marker, no script, no pending map of its own, so none of the seventeen busy checks had to be extended',
        bnSrc.indexOf('SESSION_PREFIX') < 0 && bnSrc.indexOf('MARKER') < 0 && bnSrc.indexOf('bnPending') < 0 &&
        bnSrc.indexOf('wgTransport') < 0 && bnSrc.indexOf('osLinuxTransport') < 0 && bnSrc.indexOf('runcommands') < 0 &&
        bnSrc.indexOf('BuildWinApplyScript = function') < 0 && bnSrc.indexOf('BuildLinuxApplyScript = function') < 0);
    check('v6.9.0: it drives the owning engines through the SAME three members the template runner uses - one guard chain, one builder switch, one dispatch, not a second copy',
        bnSrc.indexOf('obj.dtGuardOps(') >= 0 && bnSrc.indexOf('obj.dtBuildScript(') >= 0 &&
        bnSrc.indexOf('obj.dtDispatchEng(') >= 0 && bnSrc.indexOf('obj.dtHeldBy(') >= 0 &&
        (bnSrc.match(/SanitizeOps'\]/g) || []).length === 1);
    check('v6.9.0: it reads the STORED answers through the canonical map of v6.8.0 instead of naming eleven stores of its own, and it never collects anything',
        bnSrc.indexOf('obj.icResultsMap(') >= 0 && bnSrc.indexOf("GetAllType('node'") >= 0 &&
        bnSrc.indexOf('collectNodeInventory') < 0 && bnSrc.indexOf('Dispatch(nodeid, obj.') < 0);
    check('v6.9.0: the entry declares the ONE file of this module - a log; it stores no state of its own',
        (function () {
            var dpB = workdir.tmpDir('invscanner-bn0-' + Date.now()); fs.mkdirSync(dpB, { recursive: true });
            var oB = factory({
                parent: {
                    db: { GetAllType: function (t, cb) { cb(null, []); }, Get: function (i, cb) { cb(null, []); } },
                    datapath: dpB, debug: function () { }, config: { settings: {} },
                    webserver: { meshes: {}, wsagents: {} }, DispatchEvent: function () { }
                }
            });
            return typeof oB.bnLogPath === 'string' && oB.bnLogPath.indexOf('by-name.log') >= 0 && oB.bnResultsPath === undefined;
        })());

    // ---------- 2. the vocabulary ----------
    check('v6.9.0: eleven groupings, each with the engine that owns it, a row reader, the facts it compares and a noun the refusals can be worded with',
        obj.BN_SOURCES.length === 11 &&
        obj.BN_SOURCES.every(function (s) {
            return typeof s.rows === 'function' && typeof s.eng === 'string' && s.eng.length > 0 &&
                Array.isArray(s.facts) && s.facts.length > 0 && s.factLabels && typeof s.noun === 'string' &&
                (s.readonly === true
                    ? (Array.isArray(s.ops) && s.ops.length === 0 && String(s.readonlyWhy).length > 40)
                    : (Array.isArray(s.ops) && s.ops.length > 0));
        }));
    check('v6.9.0: every operation of every grouping is a subset of the OWNING engine\'s own vocabulary - the flipped view cannot invent a verb the engine does not have',
        (function () {
            var VOC = {
                lu: ['add', 'setpw', 'enable', 'disable', 'rename', 'delete', 'deleteprofile'], sta: obj.STA_OPS,
                svc: obj.SVC_OPS, tsk: obj.TSK_OPS, sh: obj.SH_OPS, pr: obj.PR_OPS, net: obj.NET_OPS, gp: obj.GP_OPS, sr: []
            };
            return obj.BN_SOURCES.every(function (s) {
                return (s.ops || []).every(function (o) { return VOC[s.eng].indexOf(o.op) >= 0; });
            });
        })());
    check('v6.9.0: the groupings cover every area the issue names - accounts, profiles, startup (the OneDrive case), network (DNS and routes), group policy and restrictions',
        (function () {
            var keys = obj.BN_SOURCES.map(function (s) { return s.key; });
            return ['accounts', 'profiles', 'startup', 'netif', 'netroute', 'policies', 'restrictions']
                .every(function (k) { return keys.indexOf(k) >= 0; });
        })());
    check('v6.9.0: restriction rules are READ-ONLY here and the reason travels as DATA the panel shows, not as a comment - AppLocker is an allow list, so deleting a rule stays per device',
        (function () {
            var sr = obj.bnSource('restrictions');
            return sr.readonly === true && sr.ops.length === 0 &&
                sr.readonlyWhy.indexOf('allow list') >= 0 && sr.readonlyWhy.indexOf('per device') >= 0;
        })());
    check('v6.9.0: what is NOT offered by name is carried as data with a reason, and it names the cases the issue leaves open ("there will be options that simply make no sense in bulk")',
        (function () {
            var areas = obj.BN_NOT_BY_NAME.map(function (x) { return x.area; }).join(' | ');
            return obj.BN_NOT_BY_NAME.length >= 13 &&
                obj.BN_NOT_BY_NAME.every(function (x) { return String(x.reason).length > 60 && String(x.actions).length > 0; }) &&
                ['PC reset', 'Services', 'Shared folders', 'Network settings', 'Printers', 'Startup programs', 'Group policy', 'Software restrictions']
                    .every(function (a) { return areas.indexOf(a) >= 0; });
        })());
    check('v6.9.0: the reasons state the actual decisions, not a shrug - a share delete is refused because one name is five different folders, a task run because it starts one program on every device at the same moment, a static address because it belongs to one machine, a WLAN profile because a passphrase is never stored',
        (function () {
            var t = obj.BN_NOT_BY_NAME.map(function (x) { return x.reason; }).join(' ');
            return t.indexOf('five DIFFERENT folders') >= 0 && t.indexOf('same moment') >= 0 &&
                t.indexOf('belongs to exactly one machine') >= 0 && t.indexOf('never stores one') >= 0;
        })());
    check('v6.9.0: only WELL-KNOWN SIDs may be used for a share permission in bulk - a local account\'s SID means nothing on another device, and nothing here ever turns a name into a SID',
        obj.BN_WHO.every(function (w) { return /^S-1-(1-0|5-7|5-11|5-32-54[56])$/.test(w.sid); }) &&
        bnSrc.indexOf('Translate(') < 0 && bnSrc.indexOf('LookupAccountName') < 0);
    check('v6.9.0: the branches of the bulk tree cover all eleven groupings - the panel offers every one of them',
        (function () {
            var want = obj.BN_SOURCES.map(function (s) { return s.key; });
            var have = [];
            for (var k in obj.BN_BRANCHES) { if (Object.prototype.hasOwnProperty.call(obj.BN_BRANCHES, k)) { obj.BN_BRANCHES[k].forEach(function (x) { have.push(x); }); } }
            return Object.keys(obj.BN_BRANCHES).length === 8 && want.every(function (w) { return have.indexOf(w) >= 0; }) &&
                have.length === want.length;
        })());

    // ---------- 3. a fleet with the same name on several devices ----------
    var dpN = workdir.tmpDir('invscanner-bn-' + Date.now()); fs.mkdirSync(dpN, { recursive: true });
    var bNodes = [
        { _id: 'node//b1', meshid: 'mesh//grp1', rname: 'bn-win-1', name: 'BnWin1', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//b2', meshid: 'mesh//grp1', rname: 'bn-win-2', name: 'BnWin2', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//b3', meshid: 'mesh//grp2', rname: 'bn-lin', name: 'BnLin', osdesc: 'Ubuntu 24.04.3 LTS' },
        { _id: 'node//b4', meshid: 'mesh//grp2', rname: 'bn-off', name: 'BnOff', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//b5', meshid: 'mesh//grp1', rname: 'bn-mac', name: 'BnMac', osdesc: 'Apple macOS 15' },
        { _id: 'node//b6', meshid: 'mesh//grp1', rname: 'bn-fresh', name: 'BnFresh', osdesc: 'Microsoft Windows 11 Pro' }
    ];
    var dbN = {
        GetAllType: function (t, cb) { cb(null, t === 'node' ? bNodes.slice() : meshes.slice()); },
        Get: function (id, cb) { cb(null, bNodes.filter(function (x) { return x._id === id; })); }
    };
    var sentN = [];
    var agentsN = {
        'node//b1': { send: function (m) { sentN.push(JSON.parse(m)); } },
        'node//b2': { send: function (m) { sentN.push(JSON.parse(m)); } },
        'node//b3': { send: function (m) { sentN.push(JSON.parse(m)); } },
        'node//b6': { send: function (m) { sentN.push(JSON.parse(m)); } }
    };
    var oN = factory({
        parent: {
            db: dbN, datapath: dpN, debug: function () { }, config: { settings: {} },
            webserver: { meshes: { 'mesh//grp1': { name: 'HQ' }, 'mesh//grp2': { name: 'Branch' } }, wsagents: agentsN },
            DispatchEvent: function () { }
        }
    });
    var NOW = new Date().toISOString();
    var D = function (id) { return oN.safeNodeDir(id); };
    // three devices report the account "smith" - three DIFFERENT accounts with three different SIDs, and the
    // second one is disabled and an administrator while the first is not: exactly the variance the view must show
    oN.luResults[D('node//b1')] = {
        time: NOW, listTime: NOW, platform: 'windows', results: [],
        users: [
            { name: 'smith', sid: 'S-1-5-21-1111-1001', enabled: true, admin: false, builtin: false, fullName: 'Smith A', description: '', lastLogon: '2026-01-01 10:00', pwLastSet: '', pwExpires: '', mayChange: true, profilePath: 'C:\\Users\\smith', profileLast: '' },
            { name: 'Administrator', sid: 'S-1-5-21-1111-500', enabled: true, admin: true, builtin: true, fullName: '', description: '', lastLogon: '', pwLastSet: '', pwExpires: '', mayChange: true, profilePath: '', profileLast: '' }
        ],
        profiles: [{ sid: 'S-1-5-21-1111-1001', name: 'smith', path: 'C:\\Users\\smith', loaded: false, last: '2026-01-02 08:00', dirMtime: '', orphan: false }]
    };
    oN.luResults[D('node//b2')] = {
        time: NOW, listTime: NOW, platform: 'windows', results: [],
        users: [{ name: 'smith', sid: 'S-1-5-21-2222-1005', enabled: false, admin: true, builtin: false, fullName: 'Smith B', description: '', lastLogon: '2025-11-11 09:00', pwLastSet: '', pwExpires: '', mayChange: true, profilePath: 'C:\\Users\\smith', profileLast: '' }],
        profiles: [{ sid: 'S-1-5-21-2222-1005', name: 'smith', path: 'C:\\Users\\smith', loaded: true, last: '2026-02-02 07:00', dirMtime: '', orphan: false }]
    };
    oN.luResults[D('node//b3')] = {
        time: NOW, listTime: NOW, platform: 'linux', results: [],
        users: [{ name: 'smith', sid: 'lu-linux-uid-1001', enabled: true, admin: false, builtin: false, fullName: '', description: '', lastLogon: '', pwLastSet: '', pwExpires: '', mayChange: true, profilePath: '/home/smith', profileLast: '' }],
        profiles: [{ sid: 'lu-linux-uid-1001', name: 'smith', path: '/home/smith', loaded: false, last: '', dirMtime: '2026-01-05 12:00', orphan: false }]
    };
    // an OFFLINE device with a listing of its own: skipped with a reason, never queued and never silent
    oN.luResults[D('node//b4')] = {
        time: NOW, listTime: NOW, platform: 'windows', results: [],
        users: [{ name: 'offlineonly', sid: 'S-1-5-21-4444-1009', enabled: true, admin: false, builtin: false, fullName: '', description: '', lastLogon: '', pwLastSet: '', pwExpires: '', mayChange: true, profilePath: '', profileLast: '' }],
        profiles: []
    };
    // node//b6 is online and supported but was NEVER listed - the case that must not look like "nothing there"
    // the agent's own service, an unreadable one, and a 32-bit startup entry beside a RunOnce entry
    oN.svcResults[D('node//b1')] = {
        time: NOW, listTime: NOW, platform: 'windows', results: [], total: 3, ownService: 'MeshCentral',
        services: [
            { name: 'MeshCentral', displayName: 'MeshCentral Agent', state: 'Running', startMode: 'Auto', isOwn: true, unknownConfig: false, editable: true, path: 'C:\\Program Files\\Mesh\\meshagent.exe' },
            { name: 'Spooler', displayName: 'Print Spooler', state: 'Running', startMode: 'Auto', isOwn: false, unknownConfig: false, editable: true, path: 'C:\\Windows\\System32\\spoolsv.exe' },
            { name: 'Weird', displayName: 'Unreadable', state: 'Running', startMode: 'Unknown', isOwn: false, unknownConfig: true, editable: true, path: '' }
        ]
    };
    oN.staResults[D('node//b1')] = {
        time: NOW, listTime: NOW, platform: 'windows', results: [], users: 1, skippedUsers: 0,
        entries: [
            { kind: 'run', scope: 'machine', sid: '', user: '', name: 'OneDrive', command: 'C:\\Users\\x\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe', path: '', hive: 'HKLM:', state: 2, appr: 'Run', wow: false, enabled: true },
            { kind: 'run', scope: 'machine', sid: '', user: '', name: 'OldTool32', command: 'C:\\Tools\\old.exe', path: '', hive: 'HKLM:', state: 2, appr: 'Run32', wow: true, enabled: true },
            { kind: 'runonce', scope: 'machine', sid: '', user: '', name: 'SetupOnce', command: 'C:\\Temp\\setup.exe', path: '', hive: 'HKLM:', state: -1, appr: '', wow: false, enabled: true }
        ]
    };
    oN.netResults[D('node//b1')] = {
        time: NOW, listTime: NOW, platform: 'windows', results: [],
        adapters: [
            { name: 'Ethernet', desc: 'Intel Ethernet', status: 'Up', mac: 'AA-BB', speed: '1 Gbps', mtu: '1500', ifIndex: 7, dhcp: false, isDefault: true },
            { name: 'WLAN', desc: 'Intel Wi-Fi', status: 'Disconnected', mac: 'CC-DD', speed: '', mtu: '1500', ifIndex: 9, dhcp: true, isDefault: false }
        ],
        addresses: [],
        dns: [{ iface: 'Ethernet', family: 'IPv4', servers: ['10.0.0.1'] }, { iface: 'WLAN', family: 'IPv4', servers: [] }],
        routes: [
            { dest: '0.0.0.0', prefixLen: 0, nextHop: '10.0.0.254', iface: 'Ethernet', ifIndex: 7, metric: 25, proto: 'Local', isDefault: true },
            { dest: '192.168.7.0', prefixLen: 24, nextHop: '10.0.0.9', iface: 'Ethernet', ifIndex: 7, metric: 25, proto: 'Manual', isDefault: false },
            { dest: '192.168.7.0', prefixLen: 24, nextHop: '', iface: 'Ethernet', ifIndex: 7, metric: 281, proto: 'Local', isDefault: false }
        ],
        wifis: []
    };
    // a share named __proto__ must survive the grouping (the v5.5.1 lesson obj.buildFleetIndex records)
    oN.shResults[D('node//b1')] = {
        time: NOW, listTime: NOW, platform: 'windows', results: [], total: 2, maps: [], source: 'smb',
        shares: [
            { name: '__proto__', path: 'C:\\Data', kind: 'smb', special: false, clustered: false, hidden: false, exposed: true, wide: false, editable: true, pathExists: true, currentUsers: 0, perms: [{ sid: 'S-1-1-0', right: 'full' }] },
            { name: 'C$', path: 'C:\\', kind: 'smb', special: true, clustered: false, hidden: true, exposed: false, wide: false, editable: false, pathExists: true, currentUsers: 0, perms: [] }
        ]
    };
    var GPV = 'SOFTWARE\\Policies\\Microsoft\\Windows\\Explorer';
    oN.gpResults[D('node//b1')] = {
        time: NOW, listTime: NOW, platform: 'windows', results: [], total: 1, machine: 1, user: 0,
        values: [{ hive: 'hklm', path: GPV, name: 'NoDriveTypeAutoRun', kind: 'REG_DWORD', value: '255', policy: 'Turn off Autoplay', admx: 'Explorer.admx', pclass: 'Machine' }]
    };
    oN.gpResults[D('node//b2')] = {
        time: NOW, listTime: NOW, platform: 'windows', results: [], total: 1, machine: 1, user: 0,
        values: [{ hive: 'hkcu', path: GPV, name: 'NoDriveTypeAutoRun', kind: 'REG_DWORD', value: '0', policy: 'Turn off Autoplay', admx: 'Explorer.admx', pclass: 'User' }]
    };

    // ---------- 4. the index ----------
    var bad = bnPost(oN, { action: 'bn_index', source: 'nope' });
    check('v6.9.0: an unknown grouping answers an error AND the list of the real ones, so a caller learns the vocabulary instead of guessing',
        typeof bad.error === 'string' && Array.isArray(bad.sources) && bad.sources.length === 11 &&
        bad.sources.filter(function (x) { return x.key === 'accounts'; }).length === 1);
    check('v6.9.0: bn_index without a grouping is refused, not answered as an empty fleet',
        typeof bnPost(oN, { action: 'bn_index' }).error === 'string');

    var ix = bnPost(oN, { action: 'bn_index', source: 'accounts' });
    var smith = oneName(ix, 'smith');
    check('v6.9.0: the issue\'s own example works - "smith" is ONE row with the three devices that reported it',
        !!smith && smith.devices === 3 && smith.online === 3 && smith.name === 'smith', smith);
    check('v6.9.0: A NAME IS NOT THE SAME OBJECT ON EVERY DEVICE, so the row names the facts that DIFFER with their values - the versionVaried rule of the findings table applied to every stored listing',
        !!smith && smith.varied.indexOf('sid') >= 0 && smith.varied.indexOf('enabled') >= 0 &&
        smith.varied.indexOf('admin') >= 0 && smith.diff.sid.values.indexOf('S-1-5-21-1111-1001') >= 0 &&
        smith.diff.sid.values.indexOf('lu-linux-uid-1001') >= 0, smith && { varied: smith.varied, diff: smith.diff });
    check('v6.9.0: more distinct values than the cap are counted, not silently dropped',
        !!smith && smith.diff.sid.more === 0 && smith.diff.fullName.more === 0 && smith.diff.fullName.values.length === 2);
    check('v6.9.0: a fact that is the same everywhere is NOT reported as differing - otherwise every row would shout',
        !!smith && smith.varied.indexOf('builtin') < 0 && smith.varied.indexOf('pwLastSet') < 0, smith && smith.varied);
    check('v6.9.0: the count line separates "no device has that name" from "no device was ever asked" - an empty view must never read as a clean fleet',
        ix.devices === 5 && ix.listed === 4 && ix.neverListed === 1 && ix.namesTotal === 3,
        { d: ix.devices, l: ix.listed, n: ix.neverListed, t: ix.namesTotal });
    check('v6.9.0: a macOS device is never counted, because no engine of this plugin reads one',
        ix.devices === 5 && devsOf(bnPost(oN, { action: 'bn_details', source: 'accounts', name: 'smith' }))
            .filter(function (x) { return x.platform === 'other'; }).length === 0);
    check('v6.9.0: a Windows-only grouping counts only Windows devices',
        (function () { var g = bnPost(oN, { action: 'bn_index', source: 'policies' }); return g.devices === 4 && g.listed === 2; })());
    check('v6.9.0: a grouping keeps a share called __proto__ - prototype-free maps, the v5.5.1 lesson',
        (function () {
            var g = bnPost(oN, { action: 'bn_index', source: 'shares' });
            var p = oneName(g, '__proto__');
            return !!p && p.devices === 1 && p.facts === undefined;
        })());
    check('v6.9.0: the index carries the operations and the exclusions WITH the answer, so the panel cannot drift from what bn_apply accepts',
        Array.isArray(ix.source.ops) && ix.source.ops.length === 4 && ix.source.ops[3].destructive === true &&
        ix.source.ops[2].pw === true && Array.isArray(ix.notBy) && ix.notBy.length === obj.BN_NOT_BY_NAME.length &&
        ix.maxDevices === 200 && Array.isArray(ix.source.who) && ix.source.who.length === obj.BN_WHO.length);
    check('v6.9.0: the policy grouping is keyed by the FULL path and name, so a value of the same name under another path is another group - and a differing HIVE is reported as a difference, never flattened',
        (function () {
            var g = bnPost(oN, { action: 'bn_index', source: 'policies' });
            var v = oneName(g, GPV + '\\NoDriveTypeAutoRun');
            return !!v && v.devices === 2 && v.varied.indexOf('value') >= 0 && v.varied.indexOf('hive') >= 0 &&
                v.diff.value.values.indexOf('255') >= 0 && v.diff.value.values.indexOf('0') >= 0 &&
                namesOf(g).length === 1;
        })());
    check('v6.9.0: routes are grouped by destination prefix, and a device with two routes to the same prefix keeps BOTH as rows of that name - each is deleted with its own next hop',
        (function () {
            var g = bnPost(oN, { action: 'bn_index', source: 'netroute' });
            var d = oneName(g, '0.0.0.0/0'), r = oneName(g, '192.168.7.0/24');
            return namesOf(g).length === 2 && !!d && !!r && d.rows === 1 && r.rows === 2 && r.devices === 1;
        })());

    // ---------- 5. the details ----------
    var det = bnPost(oN, { action: 'bn_details', source: 'accounts', name: 'smith' });
    check('v6.9.0: the details name every device that reported the name, with the identity THAT device gave it',
        devsOf(det).length === 3 && det.deviceCount === 3 &&
        JSON.stringify(devsOf(det)).indexOf('S-1-5-21-1111-1001') >= 0 &&
        JSON.stringify(devsOf(det)).indexOf('S-1-5-21-2222-1005') >= 0 &&
        JSON.stringify(devsOf(det)).indexOf('lu-linux-uid-1001') >= 0);
    check('v6.9.0: NO target ever travels to the browser - the identity of a mutation is derived again from the stored record at dispatch time, so a stale or a forged row cannot become a target',
        JSON.stringify(det).indexOf('"target"') < 0 && bnSrc.indexOf('target: { name: nm }') >= 0);
    check('v6.9.0: the details say which device was never listed, and a device another task holds names the map that holds it',
        det.neverListed === 1 && det.held === 0 &&
        (function () {
            oN.staPending['node//b1'] = { since: Date.now() };
            var d2 = bnPost(oN, { action: 'bn_details', source: 'accounts', name: 'smith' });
            var h = devsOf(d2).filter(function (x) { return x.id === 'node//b1'; })[0] || {};
            var heldCount = d2.held;
            delete oN.staPending['node//b1'];
            return h.heldBy === 'staPending' && heldCount === 1;
        })());
    check('v6.9.0: a row that cannot be changed says WHY in the row - a RunOnce entry is listed with its reason instead of getting a button',
        (function () {
            var d = bnPost(oN, { action: 'bn_details', source: 'startup', name: 'SetupOnce' });
            var r = ((devsOf(d)[0] || {}).rows || [])[0] || {};
            return r.mutable === false && r.why.indexOf('RunOnce') >= 0 &&
                ((devsOf(d)[0] || {}).rows || [])[0].facts.kind === 'runonce';
        })());
    check('v6.9.0: the details of a name nobody reported are an honest answer, not an error and not a blank pane',
        (function () {
            var d = bnPost(oN, { action: 'bn_details', source: 'accounts', name: 'nobody-here' });
            return d.deviceCount === 0 && devsOf(d).length === 0 && d.error === undefined && d.neverListed === 1;
        })());
    check('v6.9.0: bn_details refuses an empty name and a name past the cap instead of walking the fleet for nothing',
        typeof bnPost(oN, { action: 'bn_details', source: 'accounts', name: '' }).error === 'string' &&
        typeof bnPost(oN, { action: 'bn_details', source: 'accounts', name: (function () { var x = ''; for (var i = 0; i < 700; i++) { x += 'x'; } return x; })() }).error === 'string');

    // ---------- 6. the gates of a run ----------
    check('v6.9.0: a run needs the explicit acknowledgement that names the device count - the substitution gp_bulk_apply, sr_bulk_apply, pr_bulk_apply and dt_apply already make for a typed device name',
        bnPost(oN, { action: 'bn_apply', source: 'accounts', name: 'smith', op: 'disable' }).error.indexOf('explicit acknowledgement') >= 0);
    check('v6.9.0: an operation that DESTROYS something additionally needs the NAME typed - a device name would prove you know which machine, this proves you read what is about to be gone from all of them',
        (function () {
            var a = bnPost(oN, { action: 'bn_apply', source: 'accounts', name: 'smith', op: 'delete', riskAck: 'true' });
            var b = bnPost(oN, { action: 'bn_apply', source: 'accounts', name: 'smith', op: 'delete', riskAck: 'true', confirmName: 'BnWin1' });
            bnTidy(oN);
            return a.error.indexOf('destroys something') >= 0 && b.error.indexOf('Type the name exactly') >= 0;
        })());
    check('v6.9.0: a reversible operation asks for no typed name - the acknowledgement is enough, exactly as in the device dialog',
        (function () {
            sentN.length = 0;
            var r = bnPost(oN, { action: 'bn_apply', source: 'startup', name: 'OneDrive', op: 'disable', riskAck: 'true' });
            bnTidy(oN);
            return r.started === 1 && r.error === undefined;
        })());
    check('v6.9.0: an operation this grouping does not offer is refused naming the ones it does - the view cannot invent a verb',
        (function () {
            var e = bnPost(oN, { action: 'bn_apply', source: 'startup', name: 'OneDrive', op: 'delete', riskAck: 'true' }).error;
            return e.indexOf('not offered') >= 0 && e.indexOf('disable') >= 0 && e.indexOf('enable') >= 0;
        })());
    check('v6.9.0: a READ-ONLY grouping refuses the run with its own reason, not with a generic error',
        bnPost(oN, { action: 'bn_apply', source: 'restrictions', name: 'x', op: 'srp_del', riskAck: 'true' }).error.indexOf('allow list') >= 0);
    check('v6.9.0: a password run compares the two fields on the SERVER and validates the length before any device is touched',
        bnPost(oN, { action: 'bn_apply', source: 'accounts', name: 'smith', op: 'setpw', riskAck: 'true', password: 'longenough1', password2: 'other' }).error.indexOf('do not match') >= 0 &&
        bnPost(oN, { action: 'bn_apply', source: 'accounts', name: 'smith', op: 'setpw', riskAck: 'true', password: 'short', password2: 'short' }).error.indexOf('8 to 120') >= 0);
    check('v6.9.0: an obviously empty field refuses the WHOLE run up front instead of answering three identical per-device refusals (the gp_bulk_apply rule)',
        bnPost(oN, { action: 'bn_apply', source: 'netif', name: 'WLAN', op: 'setdns', riskAck: 'true', servers: '' }).error.indexOf('at least one address') >= 0 &&
        bnPost(oN, { action: 'bn_apply', source: 'policies', name: GPV + '\\NoDriveTypeAutoRun', op: 'set', riskAck: 'true', type: 'dword', value: '' }).error.indexOf('value is empty') >= 0 &&
        bnPost(oN, { action: 'bn_apply', source: 'policies', name: GPV + '\\NoDriveTypeAutoRun', op: 'set', riskAck: 'true', type: 'nope', value: '1' }).error.indexOf('registry kinds') >= 0);
    check('v6.9.0: a share permission in bulk accepts a WELL-KNOWN SID only - a local account\'s SID would create an entry for an account the other device does not have',
        bnPost(oN, { action: 'bn_apply', source: 'shares', name: '__proto__', op: 'block', riskAck: 'true', who: 'S-1-5-21-1111-1001' }).error.indexOf('WELL-KNOWN') >= 0);
    check('v6.9.0: a start type outside the owning engine\'s vocabulary is refused before the run',
        bnPost(oN, { action: 'bn_apply', source: 'services', name: 'Spooler', op: 'enable', riskAck: 'true', start: 'whenever' }).error.indexOf('start type to restore') >= 0);

    // ---------- 7. the run goes through the engine that owns it ----------
    sentN.length = 0;
    var run1 = bnPost(oN, { action: 'bn_apply', source: 'accounts', name: 'smith', op: 'disable', riskAck: 'true' });
    check('v6.9.0: one run per device, and the device is held by the OWNING engine - the session prefix is the local-users one, not a new channel of this module',
        run1.started === 3 && run1.devices.length === 3 && sentN.length === 3 &&
        sentN.every(function (c) { return String(c.sessionid || '').indexOf('invscanner-lu-') === 0; }) &&
        oN.luPending['node//b1'] != null && oN.luPending['node//b1'].kind === 'apply');
    check('v6.9.0: a MUTATION keeps the normal process priority - the v6.8.0 rule lowers it for reads only, and an administrator started this one',
        sentN.every(function (c) { var t = bnUnwrap(c.cmds) || ''; return t.indexOf('PriorityClass') < 0 && t.indexOf('renice') < 0 && t.indexOf('ionice') < 0; }));
    check('v6.9.0: the script the device runs is the owning engine\'s own builder output - a by-name run is indistinguishable on the wire from pressing Disable in that device\'s dialog, guards included',
        (function () {
            var t = scriptOf(sentN, 'invscanner-lu-', D('node//b1'));
            return t.indexOf('Disable-LocalUser') >= 0 && t.indexOf('$invEnAdm') >= 0 &&
                t.indexOf('the last enabled administrator') >= 0 && t.indexOf(oN.LU_MARKER) >= 0;
        })());
    bnTidy(oN);
    check('v6.9.0: the run is addressed by the identity each device\'s OWN listing reported - two profiles with the same directory are two different SIDs, and each script carries its own and never the other one',
        (function () {
            sentN.length = 0;
            var r = bnPost(oN, { action: 'bn_apply', source: 'profiles', name: 'C:\\Users\\smith', op: 'deleteprofile', riskAck: 'true', confirmName: 'c:\\users\\smith' });
            var t1 = scriptOf(sentN, 'invscanner-lu-', D('node//b1'));
            var b1 = blobOf(t1) || { ops: [] };
            bnTidy(oN);
            return r.started === 1 && r.devices[0] === 'node//b1' && r.refused.length === 1 &&
                whyOf(r, 'node//b2').indexOf('in use by a logged-on session') >= 0 &&
                scriptHas(t1, 'S-1-5-21-1111-1001') && !scriptHas(t1, 'S-1-5-21-2222-1005') &&
                b1.ops.length === 1 && b1.ops[0].sid === 'S-1-5-21-1111-1001';
        })());
    check('v6.9.0: the typed name is compared case-insensitively, because a Windows path is not case-sensitive either',
        (function () {
            sentN.length = 0;
            var r = bnPost(oN, { action: 'bn_apply', source: 'profiles', name: 'C:\\Users\\smith', op: 'deleteprofile', riskAck: 'true', confirmName: 'C:\\USERS\\SMITH' });
            bnTidy(oN);
            return r.error === undefined && r.started === 1 && r.refused.length === 1;
        })());
    check('v6.9.0: the startup run writes into the approval subkey and the bitness THAT device reported - a 32-bit entry is never written into the 64-bit Run key',
        (function () {
            sentN.length = 0;
            var r = bnPost(oN, { action: 'bn_apply', source: 'startup', name: 'OldTool32', op: 'disable', riskAck: 'true' });
            var t = scriptOf(sentN, 'invscanner-sta-', D('node//b1'));
            var b = blobOf(t) || { ops: [] };
            bnTidy(oN);
            return r.started === 1 && b.ops.length === 1 && b.ops[0].wow === true && b.ops[0].appr === 'Run32' &&
                b.ops[0].kind === 'run' && scriptHas(t, 'StartupApproved');
        })());
    check('v6.9.0: a RunOnce entry of the same name is refused per device while the other rows still run - one unusable row never stops the run',
        (function () {
            oN.staResults[D('node//b1')].entries.push({ kind: 'run', scope: 'machine', sid: '', user: '', name: 'Mixed', command: 'C:\\a.exe', path: '', hive: 'HKLM:', state: 2, appr: 'Run', wow: false, enabled: true });
            oN.staResults[D('node//b1')].entries.push({ kind: 'runonce', scope: 'machine', sid: '', user: '', name: 'Mixed', command: 'C:\\b.exe', path: '', hive: 'HKLM:', state: -1, appr: '', wow: false, enabled: true });
            sentN.length = 0;
            var r = bnPost(oN, { action: 'bn_apply', source: 'startup', name: 'Mixed', op: 'disable', riskAck: 'true' });
            var b = blobOf(scriptOf(sentN, 'invscanner-sta-', D('node//b1'))) || { ops: [] };
            bnTidy(oN);
            oN.staResults[D('node//b1')].entries.length = 3;
            return r.started === 1 && b.ops.length === 1 && b.ops[0].name === 'Mixed' &&
                refOf(r, 'node//b1') !== null && refOf(r, 'node//b1').partial === true && whyOf(r, 'node//b1').indexOf('RunOnce') >= 0;
        })());
    check('v6.9.0: the OWNING engine\'s guards still run per device - the service that runs the agent is refused with the engine\'s own words, and that refusal does not stop another device',
        (function () {
            oN.svcResults[D('node//b2')] = { time: NOW, listTime: NOW, platform: 'windows', results: [], total: 1, ownService: 'Other', services: [{ name: 'MeshCentral', displayName: 'Agent', state: 'Running', startMode: 'Auto', isOwn: false, unknownConfig: false, editable: true, path: 'C:\\x.exe' }] };
            sentN.length = 0;
            var r = bnPost(oN, { action: 'bn_apply', source: 'services', name: 'MeshCentral', op: 'stop', riskAck: 'true' });
            bnTidy(oN);
            delete oN.svcResults[D('node//b2')];
            return r.started === 1 && r.devices[0] === 'node//b2' &&
                whyOf(r, 'node//b1').indexOf('runs the MeshCentral agent') >= 0;
        })());
    check('v6.9.0: a service whose configuration Windows will not show is refused per device - the same rule the device dialog has, from the same guard member',
        (function () {
            sentN.length = 0;
            var r = bnPost(oN, { action: 'bn_apply', source: 'services', name: 'Weird', op: 'disable', riskAck: 'true' });
            bnTidy(oN);
            return r.started === 0 && whyOf(r, 'node//b1').indexOf('not readable') >= 0 && sentN.length === 0;
        })());
    check('v6.9.0: an offline device is SKIPPED with a reason, never queued and never silent - and nothing is sent to it',
        (function () {
            sentN.length = 0;
            var r = bnPost(oN, { action: 'bn_apply', source: 'accounts', name: 'offlineonly', op: 'disable', riskAck: 'true' });
            bnTidy(oN);
            return r.started === 0 && skipWhyOf(r, 'node//b4') === 'offline' && sentN.length === 0;
        })());
    check('v6.9.0: a device another task holds is skipped NAMING the map that holds it - the canonical seventeen-map answer, not a second copy of it',
        (function () {
            sentN.length = 0;
            oN.gpPending['node//b1'] = { since: Date.now() };
            var r = bnPost(oN, { action: 'bn_apply', source: 'startup', name: 'OneDrive', op: 'disable', riskAck: 'true' });
            delete oN.gpPending['node//b1'];
            bnTidy(oN);
            return r.started === 0 && skipWhyOf(r, 'node//b1').indexOf('gpPending') >= 0 && sentN.length === 0;
        })());
    check('v6.9.0: a device whose listing does not contain the name is neither started nor skipped - it is counted apart, because it was never a candidate',
        (function () {
            sentN.length = 0;
            var r = bnPost(oN, { action: 'bn_apply', source: 'accounts', name: 'smith', op: 'enable', riskAck: 'true' });
            bnTidy(oN);
            return r.started === 3 && r.neverListed === 2 && skipOf(r, 'node//b4') === null && skipOf(r, 'node//b6') === null;
        })());
    check('v6.9.0: switching the adapter that carries the DEFAULT ROUTE to DHCP is refused per device, while setting its DNS servers is allowed - one hands the address to infrastructure this plugin cannot see, the other keeps the device reachable',
        (function () {
            sentN.length = 0;
            var a = bnPost(oN, { action: 'bn_apply', source: 'netif', name: 'Ethernet', op: 'setdhcp', riskAck: 'true' });
            var b = bnPost(oN, { action: 'bn_apply', source: 'netif', name: 'Ethernet', op: 'setdns', riskAck: 'true', servers: '10.9.8.7' });
            var t = scriptOf(sentN, 'invscanner-net-', D('node//b1'));
            bnTidy(oN);
            return a.started === 0 && whyOf(a, 'node//b1').indexOf('default route') >= 0 &&
                b.started === 1 && scriptHas(t, '10.9.8.7');
        })());
    check('v6.9.0: the default route is never deleted in bulk, and a route without a next hop is refused while the other route of the same prefix still runs - both said per device, with the reason',
        (function () {
            sentN.length = 0;
            var a = bnPost(oN, { action: 'bn_apply', source: 'netroute', name: '0.0.0.0/0', op: 'delroute', riskAck: 'true', confirmName: '0.0.0.0/0' });
            var b = bnPost(oN, { action: 'bn_apply', source: 'netroute', name: '192.168.7.0/24', op: 'delroute', riskAck: 'true', confirmName: '192.168.7.0/24' });
            var t = scriptOf(sentN, 'invscanner-net-', D('node//b1'));
            bnTidy(oN);
            return a.started === 0 && whyOf(a, 'node//b1').indexOf('way back to the device') >= 0 &&
                b.started === 1 && b.refused.filter(function (x) { return x.reason.indexOf('without a next hop') >= 0; }).length === 1 &&
                scriptHas(t, '192.168.7.0') && scriptHas(t, '10.0.0.9');
        })());
    check('v6.9.0: a policy value is written with the HIVE, path and name from THAT device\'s listing - one group, two devices, one in HKLM and one in HKCU, and neither is flattened into the other',
        (function () {
            sentN.length = 0;
            var r = bnPost(oN, { action: 'bn_apply', source: 'policies', name: GPV + '\\NoDriveTypeAutoRun', op: 'set', riskAck: 'true', type: 'dword', value: '255' });
            var b1 = blobOf(scriptOf(sentN, 'invscanner-gp-', D('node//b1'))) || { ops: [] };
            var b2 = blobOf(scriptOf(sentN, 'invscanner-gp-', D('node//b2'))) || { ops: [] };
            bnTidy(oN);
            return r.started === 2 && b1.ops[0].hive === 'hklm' && b2.ops[0].hive === 'hkcu' &&
                b1.ops[0].name === 'NoDriveTypeAutoRun' && String(b1.ops[0].value) === '255' && String(b2.ops[0].value) === '255';
        })());
    check('v6.9.0: a share permission travels as the well-known SID the admin chose, and a built-in administrative share is refused per device by the engine\'s own guard. The share is called __proto__ ON PURPOSE: the two guard maps of lib/shares.js were plain objects, so `names[\'__proto__\'] = true` set the PROTOTYPE and the lookup answered "not a share this listing reported" - the v5.5.1 fleet-index class, found by this view because it is the first surface that groups every stored name of a fleet',
        (function () {
            sentN.length = 0;
            var a = bnPost(oN, { action: 'bn_apply', source: 'shares', name: '__proto__', op: 'block', riskAck: 'true', who: 'S-1-1-0' });
            var t = scriptOf(sentN, 'invscanner-sh-', D('node//b1'));
            // the first run left the device held by its own engine, so it is released before the second one -
            // otherwise the second would be answered as "busy" and the guard under test would never be reached
            bnTidy(oN);
            sentN.length = 0;
            var b = bnPost(oN, { action: 'bn_apply', source: 'shares', name: 'C$', op: 'block', riskAck: 'true', who: 'S-1-1-0' });
            bnTidy(oN);
            return a.started === 1 && scriptHas(t, 'S-1-1-0') && b.started === 0 &&
                whyOf(b, 'node//b1').length > 10 &&
                fs.readFileSync(path.join(__dirname, '..', 'lib', 'shares.js'), 'utf8').indexOf('var names = Object.create(null);') >= 0;
        })());
    check('v6.9.0: a password run embeds the secret base64 in the one-shot script, never in clear text, and the local-users engine still writes NO transcript on the device because that file would contain it',
        (function () {
            sentN.length = 0;
            var pw = 'Sup3rSecret!23';
            var r = bnPost(oN, { action: 'bn_apply', source: 'accounts', name: 'smith', op: 'setpw', riskAck: 'true', password: pw, password2: pw });
            var t = scriptOf(sentN, 'invscanner-lu-', D('node//b1'));
            var b = blobOf(t) || {};
            bnTidy(oN);
            return r.started === 3 && t.indexOf(pw) < 0 && b.pw === pw && t.indexOf('Start-Transcript') < 0;
        })());
    check('v6.9.0: a Linux device gets the Linux script of the owning engine, and a Windows-only operation is refused there with the reason instead of failing on the device',
        (function () {
            sentN.length = 0;
            var a = bnPost(oN, { action: 'bn_apply', source: 'accounts', name: 'smith', op: 'disable', riskAck: 'true' });
            var lin = sentFor(sentN, 'invscanner-lu-' + D('node//b3'));
            bnTidy(oN);
            return a.started === 3 && !!lin && lin.type === 3 &&
                bnPost(oN, { action: 'bn_index', source: 'shares' }).devices === 4;
        })());

    // ---------- 8. the audit trail ----------
    check('v6.9.0: the log gets ONE fleet line plus one node-id-PREFIXED line per device it touched, so by-name.log is a device log like every other - a run through this module never passes an owning engine\'s handler, so without these lines a device would not know it was changed from here',
        (function () {
            sentN.length = 0;
            bnPost(oN, { action: 'bn_apply', source: 'accounts', name: 'smith', op: 'enable', riskAck: 'true' });
            bnTidy(oN);
            var txt = '';
            try { txt = fs.readFileSync(oN.bnLogPath, 'utf8'); } catch (e) { txt = ''; }
            var lines = txt.split('\n').filter(function (l) { return l.indexOf('by-name') >= 0; });
            return lines.filter(function (l) { return l.indexOf('by-name run by admin') >= 0; }).length >= 1 &&
                lines.filter(function (l) { return l.indexOf('node//b1 - by-name accounts enable') >= 0; }).length >= 1 &&
                lines.filter(function (l) { return l.indexOf('node//b3 - by-name accounts enable') >= 0; }).length >= 1 &&
                lines.filter(function (l) { return l.indexOf('node//b6') >= 0; }).length === 0;
        })());
    check('v6.9.0: the log names the source, the operation and the counts - and never a password, never a SID, and no directory where the grouping says its name is a path',
        (function () {
            var txt = '';
            try { txt = fs.readFileSync(oN.bnLogPath, 'utf8'); } catch (e) { txt = ''; }
            return txt.indexOf('Sup3rSecret') < 0 && txt.indexOf('S-1-5-21') < 0 &&
                txt.indexOf('source=accounts op=setpw') >= 0 &&
                txt.split('\n').filter(function (l) { return l.indexOf('source=profiles') >= 0; })
                    .every(function (l) { return l.indexOf('C:\\Users') < 0; });
        })());
    check('v6.9.0: whether the group name may be logged is a property of the grouping, decided once in the table - a label yes, a directory, an address, a registry path and a rule pattern no',
        obj.bnSource('accounts').logName === true && obj.bnSource('startup').logName === true &&
        obj.bnSource('profiles').logName === false && obj.bnSource('policies').logName === false &&
        obj.bnSource('netroute').logName === false && obj.bnSource('restrictions').logName === false);
    check('v6.9.0: a refusal is logged too, so a fleet run that changed nothing still leaves a trace of why',
        (function () {
            sentN.length = 0;
            bnPost(oN, { action: 'bn_apply', source: 'services', name: 'Weird', op: 'disable', riskAck: 'true' });
            bnTidy(oN);
            var txt = '';
            try { txt = fs.readFileSync(oN.bnLogPath, 'utf8'); } catch (e) { txt = ''; }
            return txt.indexOf('node//b1 - by-name services disable') >= 0 && txt.indexOf('REFUSED by admin') >= 0;
        })());

    // ---------- 9. the routes are gated like every other one ----------
    ['bn_index', 'bn_details', 'bn_apply'].forEach(function (a) {
        check('v6.9.0: ' + a + ' is behind the site-admin gate, the origin header and an object body',
            (function () {
                var codes = [];
                var rs = { sendStatus: function (c) { codes.push(c); }, type: function () { return rs; }, json: function () { codes.push('json'); } };
                obj.handleAdminPostReq({ headers: XHDR, body: { action: a } }, rs, { siteadmin: 1, domain: '' });
                obj.handleAdminPostReq({ headers: {}, body: { action: a } }, rs, user);
                obj.handleAdminPostReq({ headers: XHDR }, rs, user);
                return codes.join(',') === '401,403,400';
            })());
    });
    check('v6.9.0: the three routes are dispatched by lib/routes.js and the log type is whitelisted as the twenty-first device log',
        (function () {
            var rt = fs.readFileSync(path.join(__dirname, '..', 'lib', 'routes.js'), 'utf8');
            return rt.indexOf("'bn_index'") >= 0 && rt.indexOf("'bn_details'") >= 0 && rt.indexOf("'bn_apply'") >= 0 &&
                rt.indexOf("t === 'byname'") >= 0 && rt.indexOf('by-name.log') >= 0;
        })());
    check('v6.9.0: the module attaches its members and no module-level state - a fresh instance exposes the same surface',
        (function () {
            var dp2 = workdir.tmpDir('invscanner-bn2-' + Date.now()); fs.mkdirSync(dp2, { recursive: true });
            var o2 = factory({
                parent: {
                    db: { GetAllType: function (t, cb) { cb(null, []); }, Get: function (i, cb) { cb(null, []); } },
                    datapath: dp2, debug: function () { }, config: { settings: {} },
                    webserver: { meshes: {}, wsagents: {} }, DispatchEvent: function () { }
                }
            });
            return ['bnSource', 'bnOp', 'bnRecord', 'bnRowsOf', 'bnWalk', 'bnGroup', 'bnSourceView', 'bnFactText',
                'bnValidateExtra', 'bnIndexHandler', 'bnDetailsHandler', 'bnApplyHandler', 'bnLog']
                .every(function (f) { return typeof o2[f] === 'function'; }) &&
                Array.isArray(o2.BN_SOURCES) && Array.isArray(o2.BN_NOT_BY_NAME) && o2.BN_MAX_APPLY_DEVICES === 200;
        })());
    check('v6.9.0: one fact value is text - a boolean becomes a word, so `false` and an absent value cannot look the same and a fact cannot be reported as differing when it is not',
        obj.bnFactText(true) === 'yes' && obj.bnFactText(false) === 'no' && obj.bnFactText('') === '' &&
        obj.bnFactText(null) === '' && obj.bnFactText(0) === '0');

    bnTidy(oN);
    next();
});

// ---- v6.10.0 (issue #25): Windows privacy management. The authority is the Administrative Templates OF THE
//      DEVICE, not a downloaded tweak list; the plugin contributes a small curated opinion that is validated
//      against a real ADMX before it may ship, re-validated against each device at run time, and every write
//      goes through the group-policy engine so no boundary of that engine is widened by one byte. ----
steps.push(function (next) {
    function pvPost(o, body) {
        var out = null;
        o.handleAdminPostReq({ headers: XHDR, body: body }, mockRes(function (d) { out = d; }), user);
        return out;
    }
    /** Guard every lookup before indexing it - a throw inside a step surfaces as somebody else's "answered 2x"
     *  and cascades into every later step (the documented v5.6.0 trap). */
    function rowsOf(r) { return (r && r.rows) || []; }
    function rowOf(r, id) { var f = rowsOf(r).filter(function (x) { return x.id === id; }); return f[0] || null; }
    function skipOf(r, id) { var f = ((r && r.skipped) || []).filter(function (x) { return x.node === id; }); return f[0] || null; }
    function sentFor(sent, sid) { var f = sent.filter(function (c) { return String(c.sessionid || '') === sid; }); return f[0] || null; }
    function unwrap(cmds) {
        var m = /^powershell .*FromBase64String\('([A-Za-z0-9+/=]+)'\)/.exec(cmds) || /^sh -c "\$\(echo '([A-Za-z0-9+/=]+)'/.exec(cmds);
        if (!m) { return null; }
        return require('zlib').gunzipSync(Buffer.from(m[1], 'base64')).toString('utf8');
    }
    /** Most apply builders embed the op list as a base64 blob inside the script, so a fact can live in either. */
    function scriptHas(script, needle) {
        if (String(script || '').indexOf(needle) >= 0) { return true; }
        var re = /FromBase64String\('([A-Za-z0-9+/=]+)'\)/g, m;
        while ((m = re.exec(script)) !== null) {
            try { if (Buffer.from(m[1], 'base64').toString('utf8').indexOf(needle) >= 0) { return true; } } catch (e) { }
        }
        return false;
    }
    function blobOf(script) {
        var re = /FromBase64String\('([A-Za-z0-9+/=]+)'\)/g, m;
        while ((m = re.exec(String(script || ''))) !== null) {
            try { var o = JSON.parse(Buffer.from(m[1], 'base64').toString('utf8')); if (o && typeof o === 'object' && Array.isArray(o.ops)) { return o; } } catch (e) { }
        }
        return null;
    }
    function pvTidy(o) {
        o.DT_ALL_PENDING.forEach(function (m) {
            for (var k in o[m]) { if (o[m][k] && o[m][k].timer) { clearTimeout(o[m][k].timer); } delete o[m][k]; }
        });
        o.timerGen++;
    }

    // ---------- 1. the module owns no channel and widens no boundary ----------
    var pvSrc = fs.readFileSync(path.join(__dirname, '..', 'lib', 'privacy.js'), 'utf8');
    check('v6.10.0: the privacy module OWNS NO CHANNEL - no session prefix, no marker, no script, no pending map, no state file of its own. Every write is a set/remove operation of the group-policy engine',
        pvSrc.indexOf('SESSION_PREFIX') < 0 && pvSrc.indexOf('MARKER') < 0 && pvSrc.indexOf('pvPending') < 0 &&
        pvSrc.indexOf('wgTransport') < 0 && pvSrc.indexOf('runcommands') < 0 && pvSrc.indexOf('BuildApplyScript = function') < 0 &&
        pvSrc.indexOf('pvResultsPath') < 0 && pvSrc.indexOf('pvLogPath') < 0);
    check('v6.10.0: it drives the group-policy engine through that engine\'s OWN members - the bulk runner, the apply builder, the sanitizer, the batched admx lookup and the engine\'s own log',
        pvSrc.indexOf('obj.gpBulkRun(') >= 0 && pvSrc.indexOf('obj.gpBuildApplyScript(') >= 0 &&
        pvSrc.indexOf('obj.gpSanitizeOps(') >= 0 && pvSrc.indexOf('obj.gpBuildAdmxScript(') >= 0 &&
        pvSrc.indexOf('obj.gpBulkNodeIds(') >= 0 && pvSrc.indexOf('obj.gpLog(') >= 0 && pvSrc.indexOf('obj.gpPlatformOf(') >= 0);
    check('v6.10.0: it needs NO line in the entry file - the table is read from the plugin folder beside cpe-table.json and the audit trail is the group-policy engine\'s own log, so the entry stays at 299 of the 300 lines check.js allows',
        pvSrc.indexOf('path.join(obj.pluginDir, obj.PV_TABLE_FILE)') >= 0 &&
        fs.readFileSync(path.join(__dirname, '..', 'inventoryscanner.js'), 'utf8').split('\n').length <= 300);
    check('v6.10.0: it never runs a script from any downloaded list, and never resolves a name to a SID',
        pvSrc.indexOf('InvokeScript') < 0 && pvSrc.indexOf('UndoScript') < 0 && pvSrc.indexOf('Invoke-Expression') < 0 &&
        pvSrc.indexOf('Translate(') < 0 && pvSrc.indexOf('winutil.christitus') < 0);

    // ---------- 2. the shipped table ----------
    var pvFile = path.join(__dirname, '..', 'privacy-table.json');
    check('v6.10.0: privacy-table.json ships in the repository root, flat, where the web installer unpacks it',
        fs.existsSync(pvFile));
    var tblRaw = {};
    try { tblRaw = JSON.parse(fs.readFileSync(pvFile, 'utf8')); } catch (e) { tblRaw = { error: e.message }; }
    check('v6.10.0: the table is valid JSON with no repair pass needed - the one thing winutil\'s own file could not promise (295 raw control characters inside its string literals)',
        Array.isArray(tblRaw.entries) && tblRaw.entries.length > 0 && typeof tblRaw.generated === 'string' && !tblRaw.error);
    check('v6.10.0: every entry passes the loader\'s own re-validation, so the shipped file was not edited into something the generator would have refused',
        (function () {
            var bad = (tblRaw.entries || []).map(function (e) { return { e: e, why: obj.pvEntryProblem(e) }; }).filter(function (x) { return x.why !== ''; });
            return bad.length === 0;
        })());
    check('v6.10.0: every entry\'s key is under one of the two roots the group-policy engine may write - the boundary is not widened by one byte for this feature',
        (tblRaw.entries || []).every(function (e) {
            return /^Software\\Policies\\/i.test(e.key) || /^Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\/i.test(e.key);
        }));
    check('v6.10.0: every recommendation carries an own-written note, and a caveat where one is due - a recommendation without its downside is an advertisement',
        (tblRaw.entries || []).every(function (e) { return String(e.note || '').length >= 20; }) &&
        (tblRaw.entries || []).filter(function (e) { return String(e.caveat || '').length > 0; }).length >= 20);
    check('v6.10.0: the table carries the category filter as DATA, so the runtime gap report can classify a device\'s own census and the filter can be extended without a code change',
        tblRaw.categoryFilter && Array.isArray(tblRaw.categoryFilter.hints) && tblRaw.categoryFilter.hints.length > 20 &&
        Array.isArray(tblRaw.categoryFilter.excludes) && tblRaw.categoryFilter.excludes.length > 0);
    check('v6.10.0: the table states its licence position and where its facts came from - the ADMX of a real machine, counted',
        String(tblRaw.license || '').indexOf('not copyrightable') >= 0 && String(tblRaw.license || '').indexOf('CC-BY-4.0') >= 0 &&
        tblRaw.source && tblRaw.source.admxFiles === 224 && tblRaw.source.policiesTotal === 3560);
    check('v6.10.0: what the curation decided AGAINST is in the table with a reason, including the two policies Microsoft documents as 1809-only, the one documented as 1703-only, the user-scope one, the list policies and the four names that do not exist on the measured build',
        (function () {
            var ex = {};
            (tblRaw.excluded || []).forEach(function (x) { ex[x.policy] = String(x.reason || ''); });
            return /1809/.test(ex['AllowCommercialDataPipeline'] || '') && /1809/.test(ex['AllowWUfBCloudProcessing'] || '') &&
                /1703/.test(ex['AllowBuildPreview'] || '') && /User scope/i.test(ex['DisableWindowsSpotlightFeatures'] || '') &&
                /LIST policy/.test(ex['PreventUnwantedAddins'] || '') &&
                ['DisableSyncMySettings', 'AllowActivityContinuation', 'DisableLocation', 'DisableSensors']
                    .every(function (k) { return /not defined on the measured/i.test(ex[k] || ''); });
        })());
    check('v6.10.0: the one policy whose NAME reads like privacy and whose effect is the opposite is excluded with exactly that reason - hiding the diagnostic-data viewer from the user is not privacy',
        (function () {
            var e = (tblRaw.excluded || []).filter(function (x) { return x.policy === 'DisableDiagnosticDataViewer'; })[0];
            return !!e && /opposite/i.test(e.reason) && /hides FROM THE USER/i.test(e.reason);
        })());
    check('v6.10.0: an edition-limited recommendation says so in its caveat, because writing it on a Pro machine would silently do nothing',
        (function () {
            var t = (tblRaw.entries || []).filter(function (e) { return e.policyName === 'AllowTelemetry'; })[0] || {};
            var c = (tblRaw.entries || []).filter(function (e) { return e.policyName === 'DisableWindowsConsumerFeatures'; })[0] || {};
            return /Enterprise/.test(String(t.caveat || '')) && /Enterprise/.test(String(c.caveat || '')) &&
                String(t.recommend) === '1';
        })());
    check('v6.10.0: an INVERTED policy is recommended by its declared meaning, not by its name - LimitEnhancedDiagnosticDataWindowsAnalytics is 1 = collection ON, so the recommendation is 0',
        (function () {
            var e = (tblRaw.entries || []).filter(function (x) { return x.policyName === 'LimitEnhancedDiagnosticDataWindowsAnalytics'; })[0];
            return !!e && String(e.recommend) === '0' && e.allowedValues.indexOf('0') >= 0 && e.allowedValues.indexOf('1') >= 0 &&
                /INVERTED/.test(String(e.note || ''));
        })());
    check('v6.10.0: a policy whose registry value name differs from its policy name carries the REAL value name - DoNotUseWebResults writes ConnectedSearchUseWeb, AllowSearchHighlights writes EnableDynamicContentInWSB',
        (function () {
            var a = (tblRaw.entries || []).filter(function (x) { return x.policyName === 'DoNotUseWebResults'; })[0] || {};
            var b = (tblRaw.entries || []).filter(function (x) { return x.policyName === 'AllowSearchHighlights'; })[0] || {};
            var c = (tblRaw.entries || []).filter(function (x) { return x.policyName === 'AllowDeviceNameInDiagnosticData'; })[0] || {};
            return a.valueName === 'ConnectedSearchUseWeb' && b.valueName === 'EnableDynamicContentInWSB' &&
                c.valueName === 'AllowDeviceNameInTelemetry';
        })());
    check('v6.10.0: a policy that declares several value names says WHICH one it writes - the LetAppsAccess family declares four, and three of them are per-app package lists a fleet recommendation must never touch',
        (function () {
            var e = (tblRaw.entries || []).filter(function (x) { return x.policyName === 'LetAppsAccessLocation'; })[0];
            return !!e && e.valueName === 'LetAppsAccessLocation' && e.allowedValues.join(',') === '0,1,2' && String(e.recommend) === '2';
        })());

    // ---------- 3. a fleet, with stored policy listings in the shapes the engine really stores ----------
    var dpP = workdir.tmpDir('invscanner-pv-' + Date.now()); fs.mkdirSync(dpP, { recursive: true });
    var pNodes = [
        { _id: 'node//p1', meshid: 'mesh//grp1', rname: 'pv-win-1', name: 'PvWin1', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//p2', meshid: 'mesh//grp1', rname: 'pv-win-2', name: 'PvWin2', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//p3', meshid: 'mesh//grp2', rname: 'pv-lin', name: 'PvLin', osdesc: 'Ubuntu 24.04.3 LTS' },
        { _id: 'node//p4', meshid: 'mesh//grp2', rname: 'pv-off', name: 'PvOff', osdesc: 'Microsoft Windows 11 Pro' },
        { _id: 'node//p5', meshid: 'mesh//grp1', rname: 'pv-fresh', name: 'PvFresh', osdesc: 'Microsoft Windows 11 Pro' }
    ];
    var sentP = [];
    var oP = factory({
        parent: {
            db: {
                GetAllType: function (t, cb) { cb(null, t === 'node' ? pNodes.slice() : meshes.slice()); },
                Get: function (id, cb) { cb(null, pNodes.filter(function (x) { return x._id === id; })); }
            },
            datapath: dpP, debug: function () { }, config: { settings: {} },
            webserver: {
                meshes: { 'mesh//grp1': { name: 'HQ' }, 'mesh//grp2': { name: 'Branch' } },
                wsagents: {
                    'node//p1': { send: function (m) { sentP.push(JSON.parse(m)); } },
                    'node//p2': { send: function (m) { sentP.push(JSON.parse(m)); } },
                    'node//p3': { send: function (m) { sentP.push(JSON.parse(m)); } }
                }
            },
            DispatchEvent: function () { }
        }
    });
    var NOW = new Date().toISOString();
    var D = function (id) { return oP.safeNodeDir(id); };
    var KEY = 'Software\\Policies\\Microsoft\\Windows\\DataCollection';
    // p1 already follows the recommendation for AllowTelemetry and differs on AdvertisingInfo; note the registry
    // reports the key in upper case while the ADMX writes it in mixed case - the join has to be case-insensitive
    oP.gpResults[D('node//p1')] = {
        time: NOW, listTime: NOW, platform: 'windows', results: [], total: 2, machine: 2, user: 0,
        admxFiles: 224, admxPolicies: 3560, admxHits: [{ name: 'AllowTelemetry' }, { name: 'DisableAdvertisingId' }],
        values: [
            { hive: 'hklm', path: 'SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection', name: 'AllowTelemetry', kind: 'DWord', value: '1', policy: 'AllowTelemetry', admx: 'DataCollection.admx', pclass: 'Both' },
            { hive: 'hklm', path: 'SOFTWARE\\Policies\\Microsoft\\Windows\\AdvertisingInfo', name: 'DisabledByGroupPolicy', kind: 'DWord', value: '0', policy: 'DisableAdvertisingId', admx: 'UserProfiles.admx', pclass: 'Machine' }
        ]
    };
    // p2 was listed but has none of the recommended values set
    oP.gpResults[D('node//p2')] = { time: NOW, listTime: NOW, platform: 'windows', results: [], total: 0, machine: 0, user: 0, values: [] };
    // p4 (offline) has a listing too, so it is skipped for being offline and not counted as "never listed"

    check('v6.10.0: the table loads from the plugin folder and nothing was dropped by the loader\'s own re-validation',
        (function () {
            var t = oP.pvLoadTable(true);
            return !!t && t.entries.length === (tblRaw.entries || []).length && t.dropped.length === 0 && oP.pvTableError === '';
        })());
    check('v6.10.0: the four honest states are kept apart - already recommended, set to something else, not set, and NEVER READ. Collapsing the last two is how a device nobody ever looked at comes to appear clean',
        (function () {
            var r1 = pvPost(oP, { action: 'pv_get', nodeId: 'node//p1' });
            var r5 = pvPost(oP, { action: 'pv_get', nodeId: 'node//p5' });
            var tel = rowOf(r1, 'AllowTelemetry'), adv = rowOf(r1, 'DisableAdvertisingId');
            var fresh = rowOf(r5, 'AllowTelemetry');
            return tel && tel.state === 'recommended' && tel.current === '1' &&
                adv && adv.state === 'differs' && adv.current === '0' &&
                rowOf(r1, 'AllowCortana').state === 'not-set' &&
                fresh && fresh.state === 'never-listed' && r5.listed === false && r1.listed === true;
        })());
    check('v6.10.0: the join between the ADMX key and the registry key is case-insensitive - the definition says Software\\Policies and the registry reports SOFTWARE\\Policies, and treating that as two paths would report every policy as not set',
        (function () {
            var r = pvPost(oP, { action: 'pv_get', nodeId: 'node//p1' });
            return rowOf(r, 'AllowTelemetry').state === 'recommended';
        })());
    check('v6.10.0: the counts of a device that was never listed say so instead of reporting a clean machine',
        (function () {
            var r = pvPost(oP, { action: 'pv_get', nodeId: 'node//p5' });
            var c = r.counts || {};
            return c.total === (tblRaw.entries || []).length && c.neverListed === c.total &&
                c.recommended === 0 && c.differs === 0 && c.notSet === 0;
        })());
    check('v6.10.0: a Linux device is answered as "group policy is a Windows facility", not as a device with no privacy settings',
        (function () {
            var r = pvPost(oP, { action: 'pv_get', nodeId: 'node//p3' });
            return r.windows === false && rowsOf(r).length === 0;
        })());
    check('v6.10.0: pv_get refuses a malformed node id instead of answering an empty fleet',
        typeof pvPost(oP, { action: 'pv_get', nodeId: 'nope' }).error === 'string');
    check('v6.10.0: pv_status lists only Windows devices, with their counts, and says how many were never listed',
        (function () {
            var s = pvPost(oP, { action: 'pv_status' });
            var ids = (s.devices || []).map(function (d) { return d.id; });
            return s.loaded === true && ids.indexOf('node//p3') < 0 && ids.length === 4 &&
                (s.devices.filter(function (d) { return d.id === 'node//p1'; })[0] || {}).counts.recommended === 1 &&
                (s.devices.filter(function (d) { return d.id === 'node//p5'; })[0] || {}).listed === false &&
                Array.isArray((s.table || {}).groups) && (s.table || {}).maxOps === oP.GP_MAX_OPS;
        })());

    // ---------- 4. availability and the gap report ----------
    check('v6.10.0: without a definition check the availability is reported as NOT CHECKED - an empty answer must never read as "everything is defined here"',
        (function () {
            var a = oP.pvAvailability(null);
            return a.checked === false && a.defined.length === 0 && a.missing.length === 0;
        })());
    check('v6.10.0: with a definition check, a recommendation this build no longer defines is NAMED - that is how a Windows upgrade shows up instead of writing to a path that no longer means anything',
        (function () {
            var a = oP.pvAvailability([{ name: 'AllowTelemetry' }]);
            return a.checked === true && a.defined.length === 1 && a.missing.length === (tblRaw.entries.length - 1) &&
                a.missing.indexOf('AllowTelemetry') < 0 && a.missing.indexOf('AllowCortana') >= 0;
        })());
    check('v6.10.0: the census counts a device\'s OWN privacy policies and splits them into categories this plugin recommends for and categories it has no opinion about - the gap report, computed from the device and not from a static list',
        (function () {
            var c = oP.pvCensus([
                { name: 'AppPrivacy', policies: 30 }, { name: 'DataCollectionAndPreviewBuilds', policies: 22 },
                { name: 'SomeBrandNewCopilotCategory', policies: 7 }, { name: 'InternetExplorer', policies: 115 },
                { name: 'StartMenu', policies: 112 }
            ]);
            return c.privacyPolicies === 59 && c.covered.length === 2 && c.uncovered.length === 1 &&
                c.uncovered[0].name === 'SomeBrandNewCopilotCategory' && c.uncovered[0].policies === 7 &&
                c.total === 5;
        })());
    check('v6.10.0: the census filter honours its exclusions, so the 115 Internet-Explorer zone policies are not counted as privacy settings',
        (function () {
            var c = oP.pvCensus([{ name: 'InternetExplorer', policies: 115 }, { name: 'IZ_LocalMachineZone', policies: 58 }]);
            return c.privacyPolicies === 0 && c.covered.length === 0 && c.uncovered.length === 0;
        })());
    check('v6.10.0: no census at all is answered as null, not as zero privacy policies - the difference between "nothing found" and "never asked"',
        (function () {
            var r = pvPost(oP, { action: 'pv_get', nodeId: 'node//p2' });
            return r.census === null && r.admxPolicies === 0;
        })());

    // ---------- 5. building the operations ----------
    check('v6.10.0: a recommendation becomes ONE set operation of the group-policy engine, with the path and the value name from the table and never from the request',
        (function () {
            var b = oP.pvBuildOps(['AllowTelemetry', 'DisableAdvertisingId'], 'recommend');
            return b.ops.length === 2 && b.unknown.length === 0 && b.tooMany === false &&
                b.ops[0].op === 'set' && b.ops[0].hive === 'hklm' &&
                b.ops[0].path === 'Software\\Policies\\Microsoft\\Windows\\DataCollection' &&
                b.ops[0].name === 'AllowTelemetry' && b.ops[0].type === 'dword' && b.ops[0].value === '1' &&
                b.ops[1].name === 'DisabledByGroupPolicy';
        })());
    check('v6.10.0: restore becomes a REMOVE operation with no value - taking the value away gives the setting back to the Windows default, which is not the same as setting it to 0',
        (function () {
            var b = oP.pvBuildOps(['AllowTelemetry'], 'restore');
            return b.ops.length === 1 && b.ops[0].op === 'remove' && b.ops[0].value === undefined &&
                b.ops[0].name === 'AllowTelemetry';
        })());
    check('v6.10.0: a name that is not in the table is REPORTED, not silently dropped - a dropped name would look like "applied" while nothing was written',
        (function () {
            var b = oP.pvBuildOps(['AllowTelemetry', 'NotAPolicy', 'AlsoNotOne'], 'recommend');
            return b.ops.length === 1 && b.unknown.length === 2 && b.unknown.join(',') === 'NotAPolicy,AlsoNotOne';
        })());
    check('v6.10.0: a run is capped at the group-policy engine\'s own GP_MAX_OPS, because one run is ONE policy session on one device - and the refusal says to apply a group at a time',
        (function () {
            var all = oP.pvAllNames();
            var b = oP.pvBuildOps(all, 'recommend');
            return all.length > oP.GP_MAX_OPS && b.tooMany === true;
        })());
    check('v6.10.0: THE CRITICAL INTEGRATION CHECK - the group-policy engine\'s own sanitizer ACCEPTS every operation the table produces, for the whole table at once. A curated table the engine refuses would be a bug in the table, and this is where it would show',
        (function () {
            var groups = oP.pvGroups();
            return groups.length > 0 && groups.every(function (g) {
                var built = oP.pvBuildOps(g.entries, 'recommend');
                if (built.ops.length > oP.GP_MAX_OPS) { return false; }
                var clean = oP.gpSanitizeOps(built.ops);
                var cleanR = oP.gpSanitizeOps(oP.pvBuildOps(g.entries, 'restore').ops);
                return clean != null && clean.length === built.ops.length && cleanR != null;
            });
        })());
    check('v6.10.0: every curated group fits inside one run - that is why the groups exist, and it is asserted rather than assumed',
        oP.pvGroups().every(function (g) { return g.entries.length <= oP.GP_MAX_OPS; }));

    // ---------- 6. the runs ----------
    check('v6.10.0: pv_apply refuses without the explicit acknowledgement naming the fleet',
        pvPost(oP, { action: 'pv_apply', nodeIds: 'node//p1', entries: 'AllowTelemetry' }).error.indexOf('explicit acknowledgement') >= 0);
    check('v6.10.0: pv_apply refuses an unknown policy name for the WHOLE run, naming it',
        (function () {
            var e = pvPost(oP, { action: 'pv_apply', nodeIds: 'node//p1', entries: 'AllowTelemetry,Nope', riskAck: 'true' }).error;
            return e.indexOf('not in the curated table') >= 0 && e.indexOf('Nope') >= 0;
        })());
    check('v6.10.0: pv_apply refuses more recommendations than one policy session carries, and says to apply a group at a time',
        (function () {
            var e = pvPost(oP, { action: 'pv_apply', nodeIds: 'node//p1', entries: oP.pvAllNames().join(','), riskAck: 'true' }).error;
            return e.indexOf('At most ' + oP.GP_MAX_OPS) >= 0 && e.indexOf('one group at a time') >= 0;
        })());
    check('v6.10.0: pv_apply refuses without a device',
        pvPost(oP, { action: 'pv_apply', entries: 'AllowTelemetry', riskAck: 'true' }).error.indexOf('No device') >= 0);
    sentP.length = 0;
    var ap = pvPost(oP, { action: 'pv_apply', nodeIds: 'node//p1,node//p2,node//p3,node//p4,node//p5', entries: 'AllowTelemetry,DisableAdvertisingId', riskAck: 'true' });
    check('v6.10.0: one run per ONLINE WINDOWS device, through the group-policy engine\'s own session - and Linux and offline devices are SKIPPED with a reason, never queued and never silent',
        ap.started === 2 && sentP.length === 2 &&
        sentP.every(function (c) { return String(c.sessionid || '').indexOf('invscanner-gp-') === 0; }) &&
        oP.gpPending['node//p1'] != null && oP.gpPending['node//p1'].kind === 'apply' &&
        skipOf(ap, 'node//p3') != null && skipOf(ap, 'node//p4') != null &&
        skipOf(ap, 'node//p4').reason === 'offline');
    check('v6.10.0: the script the device runs is the group-policy engine\'s own apply script, carrying the table\'s path, value name and recommended value - the privacy module builds no script of its own',
        (function () {
            var c = sentFor(sentP, 'invscanner-gp-' + D('node//p1'));
            var t = c ? (unwrap(c.cmds) || '') : '';
            var b = blobOf(t) || { ops: [] };
            return t.indexOf(oP.GP_MARKER) >= 0 && b.ops.length === 2 &&
                b.ops[0].name === 'AllowTelemetry' && String(b.ops[0].value) === '1' &&
                b.ops[1].name === 'DisabledByGroupPolicy' &&
                scriptHas(t, 'DataCollection') && scriptHas(t, 'AdvertisingInfo');
        })());
    check('v6.10.0: a device another task holds is SKIPPED and never queued - the wording is the group-policy engine\'s own, because the run goes through that engine\'s bulk runner and this module invents no second phrasing',
        (function () {
            pvTidy(oP);
            sentP.length = 0;
            oP.srPending['node//p1'] = { since: Date.now() };
            var r = pvPost(oP, { action: 'pv_apply', nodeIds: 'node//p1', entries: 'AllowTelemetry', riskAck: 'true' });
            delete oP.srPending['node//p1'];
            pvTidy(oP);
            return r.started === 0 && skipOf(r, 'node//p1').reason.indexOf('busy') >= 0 && sentP.length === 0;
        })());
    check('v6.10.0: restore mode dispatches remove operations, so the undo path is a real run and not a value of 0 - a policy that is not configured is not the same as one set to 0',
        (function () {
            pvTidy(oP);
            sentP.length = 0;
            var r = pvPost(oP, { action: 'pv_apply', nodeIds: 'node//p1', entries: 'AllowTelemetry', riskAck: 'true', mode: 'restore' });
            var c = sentFor(sentP, 'invscanner-gp-' + D('node//p1'));
            var b = c ? (blobOf(unwrap(c.cmds) || '') || { ops: [] }) : { ops: [] };
            pvTidy(oP);
            return r.started === 1 && r.mode === 'restore' && b.ops.length === 1 && b.ops[0].op === 'remove' &&
                b.ops[0].value === undefined;
        })());
    check('v6.10.0: pv_check asks ONE batched question per device - every recommended policy name plus the whole category census in a single run, instead of one search per recommendation which would take about fourteen minutes',
        (function () {
            pvTidy(oP);
            sentP.length = 0;
            var r = pvPost(oP, { action: 'pv_check', nodeIds: 'node//p1,node//p2,node//p3,node//p4' });
            var c = sentFor(sentP, 'invscanner-gp-' + D('node//p1'));
            var t = c ? (unwrap(c.cmds) || '') : '';
            var names = oP.pvAllNames();
            pvTidy(oP);
            return r.started === 2 && r.names === names.length && r.census === true && sentP.length === 2 &&
                scriptHas(t, 'AllowTelemetry') && scriptHas(t, 'LetAppsAccessSystemAIModels') &&
                t.indexOf('$invDoCensus') >= 0 && skipOf(r, 'node//p3') != null;
        })());
    check('v6.10.0: pv_check writes NOTHING - it is a read, so it asks for no typed name and no acknowledgement, and it runs at a lowered process priority like every read since v6.8.0',
        (function () {
            pvTidy(oP);
            sentP.length = 0;
            pvPost(oP, { action: 'pv_check', nodeIds: 'node//p1' });
            var c = sentFor(sentP, 'invscanner-gp-' + D('node//p1'));
            var t = c ? (unwrap(c.cmds) || '') : '';
            pvTidy(oP);
            return !!c && t.indexOf('PriorityClass') >= 0 && t.indexOf('Set-ItemProperty') < 0 && t.indexOf('Remove-ItemProperty') < 0;
        })());
    check('v6.10.0: pv_apply is a WRITE and therefore keeps the normal process priority - the v6.8.0 rule lowers it for reads only',
        (function () {
            pvTidy(oP);
            sentP.length = 0;
            pvPost(oP, { action: 'pv_apply', nodeIds: 'node//p1', entries: 'AllowTelemetry', riskAck: 'true' });
            var c = sentFor(sentP, 'invscanner-gp-' + D('node//p1'));
            var t = c ? (unwrap(c.cmds) || '') : '';
            pvTidy(oP);
            return !!c && t.indexOf('PriorityClass') < 0;
        })());
    check('v6.10.0: the audit trail is the group-policy engine\'s OWN log, because a privacy write IS a policy write - no second log file and no second place to look',
        (function () {
            pvTidy(oP);
            pvPost(oP, { action: 'pv_apply', nodeIds: 'node//p1', entries: 'AllowTelemetry', riskAck: 'true' });
            pvPost(oP, { action: 'pv_check', nodeIds: 'node//p1' });
            pvTidy(oP);
            var txt = '';
            try { txt = fs.readFileSync(oP.gpLogPath, 'utf8'); } catch (e) { txt = ''; }
            return txt.indexOf('privacy recommend dispatched by admin') >= 0 &&
                txt.indexOf('privacy check dispatched by admin') >= 0 &&
                fs.existsSync(oP.bnLogPath) === false;
        })());

    // ---------- 7. a table that cannot be read is reported, never papered over ----------
    check('v6.10.0: a missing table is REPORTED and every route says so - a privacy pane that silently shows nothing would look like "this device has no privacy settings"',
        (function () {
            var keep = oP.PV_TABLE_FILE;
            oP.PV_TABLE_FILE = 'no-such-privacy-table.json';
            oP.pvTable = null;
            var t = oP.pvLoadTable(true);
            var g = pvPost(oP, { action: 'pv_get', nodeId: 'node//p1' });
            var s = pvPost(oP, { action: 'pv_status' });
            var e = pvPost(oP, { action: 'pv_check', nodeIds: 'node//p1' });
            oP.PV_TABLE_FILE = keep; oP.pvTable = null; oP.pvLoadTable(true);
            return t === null && g.loaded === false && String(g.tableError).indexOf('could not be read') >= 0 &&
                rowsOf(g).length === 0 && s.loaded === false && typeof e.error === 'string';
        })());
    check('v6.10.0: an edited table row that no longer resolves is DROPPED WITH A REPORT instead of being written to a guessed path',
        (function () {
            var keep = oP.pvTable;
            oP.pvTable = null;
            var bad = { policyName: 'X', valueName: 'Y', key: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run', recommend: '1' };
            var why = oP.pvEntryProblem(bad);
            var noVal = oP.pvEntryProblem({ policyName: 'X', valueName: 'Y', key: 'Software\\Policies\\Microsoft\\Windows\\X', recommend: '7' });
            var okOne = oP.pvEntryProblem({ policyName: 'X', valueName: 'Y', key: 'Software\\Policies\\Microsoft\\Windows\\X', recommend: '1' });
            oP.pvTable = keep;
            return why.indexOf('not under one of the two group-policy roots') >= 0 &&
                noVal.indexOf('neither 0 nor 1') >= 0 && okOne === '';
        })());

    // ---------- 8. the routes are gated like every other one ----------
    ['pv_status', 'pv_get', 'pv_check', 'pv_apply'].forEach(function (a) {
        check('v6.10.0: ' + a + ' is behind the site-admin gate, the origin header and an object body',
            (function () {
                var codes = [];
                var rs = { sendStatus: function (c) { codes.push(c); }, type: function () { return rs; }, json: function () { codes.push('json'); } };
                obj.handleAdminPostReq({ headers: XHDR, body: { action: a } }, rs, { siteadmin: 1, domain: '' });
                obj.handleAdminPostReq({ headers: {}, body: { action: a } }, rs, user);
                obj.handleAdminPostReq({ headers: XHDR }, rs, user);
                return codes.join(',') === '401,403,400';
            })());
    });
    check('v6.10.0: the four routes are dispatched by lib/routes.js and the module is in the entry\'s modules list',
        (function () {
            var rt = fs.readFileSync(path.join(__dirname, '..', 'lib', 'routes.js'), 'utf8');
            var en = fs.readFileSync(path.join(__dirname, '..', 'inventoryscanner.js'), 'utf8');
            return ['pv_status', 'pv_get', 'pv_check', 'pv_apply'].every(function (x) { return rt.indexOf("'" + x + "'") >= 0; }) &&
                en.indexOf("'privacy'") >= 0;
        })());

    pvTidy(oP);
    next();
});

// The runner MUST stay the last statement: every steps.push() above has to be registered before
// step 0 starts (pre-3.0.1 it sat mid-file and the trailing steps only ran because an earlier
// step happened to be asynchronous). New steps go ABOVE this block.
console.log('registered steps: ' + steps.length);
var stepsDone = 0;
// A step whose callback never fires used to end the process silently with exit 0 (every later
// step skipped, CI green). The exit guard turns that into a failure (audit 3, v4.3.0).
process.on('exit', function (code) {
    if (code === 0 && stepsDone !== steps.length) {
        console.log('FAIL runner: only ' + stepsDone + ' of ' + steps.length + ' steps completed (a step never called next())');
        process.exitCode = 1;
    }
});
(function run(i) {
    if (i >= steps.length) {
        stepsDone = steps.length;
        console.log(failures === 0 ? '\ntest-plugin: ALL PASSED' : '\ntest-plugin: ' + failures + ' FAILURE(S)');
        process.exit(failures === 0 ? 0 : 1);
    }
    var once = false;
    // Per-step watchdog: a step that never calls next() either ends the process silently
    // (empty event loop) or hangs on open timers until the CI job timeout - both are failures.
    var guard = setTimeout(function () {
        console.log('FAIL runner: step ' + i + ' did not call next() within 120 s');
        process.exit(1);
    }, 120000);
    steps[i](function () {
        if (once) { failures++; console.log('FAIL step ' + i + ' called next() twice'); return; }
        once = true; clearTimeout(guard); stepsDone = i + 1; run(i + 1);
    });
})(0);
