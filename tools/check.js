/**
 * Static consistency checks - no dependencies, run anywhere with Node >= 16.
 * 1. node --check on inventoryscanner.js AND on every lib/<module>.js, plus the v3.5.1 module
 *    contract: the entry attaches exactly the files that exist (no orphan, no missing), the
 *    entry stays wiring-only (thin), and no lib file resolves paths by its own __dirname.
 * 2. assessment.handlebars inline <script>: extracts, node --check, and verifies it
 *    contains no accidental '{{' (Handlebars would eat it; only the '{{shortName}}'
 *    server token is allowed).
 * 2c. every static data-help key of any view/partial exists in the HELP registry of js/help.handlebars.
 * 3. JSON validity of config files.
 * 4. res.render('<name>') calls (entry + lib/) match views/<name>.handlebars files EXACTLY
 *    (case-sensitive; a mismatch is a 500 on Linux but passes on Windows).
 */
'use strict';

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

// Scratch files land in INVSCANNER_WORKDIR when it is set (never in the system temp folder then) and are
// removed on exit even if a check throws - see tools/workdir.js. No npm dependency, still runs anywhere.
const workdir = require(path.join(__dirname, 'workdir.js'));
workdir.install();

const root = path.join(__dirname, '..');
const pluginDir = root; // flat layout: plugin files live at repository root (web installer requirement)
const viewsDir = path.join(pluginDir, 'views');
const partialsDir = path.join(viewsDir, 'partials');
let failed = 0;

/**
 * @brief Replace every {{> name }} tag with the partial's file content (recursively), so a script that is
 * composed of partials can still be syntax-checked here WITHOUT a handlebars dependency - check.js must
 * run anywhere. An unresolvable reference is left as-is; the partial inventory guard below reports it.
 */
/**
 * @brief Replace every comment and string literal with a placeholder of the same shape, so that words
 * inside texts cannot be mistaken for code. Escapes are honoured; regex literals are left alone (they
 * never contain a comment opener or an unbalanced quote in this codebase, and a false positive there
 * would show up as a reported name, not as a missed one).
 * @param {string} src - JavaScript source.
 * @returns {string} the source with literals and comments removed.
 */
function stripLiterals(src) {
    var out = [], i = 0, n = src.length;
    // the last significant character decides whether a "/" starts a regex or is a division
    var last = '';
    var regexAllowed = function (prev) {
        if (prev === '') { return true; }
        return '([{,;:=!&|?+-*%~^<>'.indexOf(prev) >= 0;
    };
    while (i < n) {
        var c = src.charAt(i), d = src.charAt(i + 1);
        // comments
        if (c === '/' && d === '/') { while (i < n && src.charAt(i) !== String.fromCharCode(10)) { i++; } continue; }
        if (c === '/' && d === '*') { i += 2; while (i < n && !(src.charAt(i) === '*' && src.charAt(i + 1) === '/')) { i++; } i += 2; continue; }
        // string and template literals
        if (c === '\x22' || c === "'" || c === '`') {
            var q = c; i++;
            while (i < n) { if (src.charAt(i) === '\\') { i += 2; continue; } if (src.charAt(i) === q) { i++; break; } i++; }
            out.push('S'); last = 'S';
            continue;
        }
        // regex literal: only where an expression can start (otherwise it is a division)
        if (c === '/' && regexAllowed(last === 'S' ? ')' : last)) {
            i++;
            var inClass = false;
            while (i < n) {
                var rc = src.charAt(i);
                if (rc === '\\') { i += 2; continue; }
                if (rc === '[') { inClass = true; }
                else if (rc === ']') { inClass = false; }
                else if (rc === '/' && !inClass) { i++; break; }
                else if (rc === String.fromCharCode(10)) { break; }   // not a regex after all
                i++;
            }
            while (i < n && /[gimsuy]/.test(src.charAt(i))) { i++; }
            out.push('R'); last = 'R';
            continue;
        }
        out.push(c);
        if (!/\s/.test(c)) { last = c; }
        i++;
    }
    return out.join('');
}

// The identifiers a browser provides (plus the few the panel script legitimately expects to exist).
const PANEL_GLOBALS = ('window document location navigator console localStorage sessionStorage history ' +
    'JSON Math String Number Boolean Array Object Date RegExp Error Promise Symbol Map Set WeakMap ' +
    'parseInt parseFloat isNaN encodeURIComponent decodeURIComponent escape unescape ' +
    'setTimeout clearTimeout setInterval clearInterval requestAnimationFrame cancelAnimationFrame ' +
    'alert confirm prompt fetch XMLHttpRequest FileReader Uint8Array Uint16Array ArrayBuffer Blob ' +
    'atob btoa CSS Intl Function Handlebars require module exports process Buffer').split(/\s+/);

function inlinePartials(text, depth) {
    if (depth > 6) { return text; }
    return text.replace(/\{\{\s*>\s*([A-Za-z0-9_.\-/]+)[^}]*\}\}/g, function (_m, name) {
        const f = path.join(partialsDir, name + '.handlebars');
        if (!fs.existsSync(f)) { return _m; }
        return inlinePartials(fs.readFileSync(f, 'utf8'), depth + 1);
    });
}

function report(name, ok, extra) {
    console.log((ok ? 'PASS ' : 'FAIL ') + name + (ok || extra === undefined ? '' : ' -> ' + extra));
    if (!ok) failed++;
}

function jsCheck(file, label) {
    try {
        execFileSync(process.execPath, ['--check', file], { stdio: 'pipe' });
        report(label, true);
    } catch (e) {
        report(label, false, String(e.stderr || e.message).trim());
    }
}

// 1. plugin main file + every lib module
const mainJs = path.join(pluginDir, 'inventoryscanner.js');
report('inventoryscanner.js exists', fs.existsSync(mainJs));
if (fs.existsSync(mainJs)) jsCheck(mainJs, 'inventoryscanner.js syntax');
const libDir = path.join(pluginDir, 'lib');
const libFiles = fs.existsSync(libDir) ? fs.readdirSync(libDir).filter(f => f.endsWith('.js')).sort() : [];
report('lib/ exists and holds the feature modules', libFiles.length > 0, 'found ' + libFiles.length);
for (const f of libFiles) jsCheck(path.join(libDir, f), 'lib/' + f + ' syntax');

// 1b. wiring: the entry must attach every module file, and no module file may be orphaned
const entrySrc = fs.existsSync(mainJs) ? fs.readFileSync(mainJs, 'utf8') : '';
const modBlock = (entrySrc.match(/const modules = \[([\s\S]*?)\];/) || [])[1] || '';
const attached = (modBlock.match(/'([^']+)'/g) || []).map(s => s.slice(1, -1));
report('inventoryscanner.js declares a non-empty module list', attached.length > 0, modBlock.trim().split('\n').length + ' lines');
for (const f of libFiles) {
    report('lib/' + f + ' is attached by inventoryscanner.js', attached.indexOf(f.slice(0, -3)) >= 0);
}
for (const m of attached) {
    report('attached module ' + m + ' exists as lib/' + m + '.js', libFiles.indexOf(m + '.js') >= 0);
}
report('entry point keeps the flat-layout contract (inventoryscanner.js at plugin root)',
    /module\.exports\.inventoryscanner = function \(parent\)/.test(entrySrc));
report('inventoryscanner.js stays wiring only (< 300 lines)', entrySrc.split('\n').length < 300,
    entrySrc.split('\n').length + ' lines');
report('the entry does not implement features (no obj.x = function beyond its own identity)',
    (entrySrc.match(/^ {4}obj\.[\w$]+ = function/gm) || []).length <= 3,
    (entrySrc.match(/^ {4}obj\.([\w$]+) = function/gm) || []).join(' | '));
// lib modules run from lib/, so their own __dirname would point at the wrong folder
for (const f of libFiles) {
    const src = fs.readFileSync(path.join(libDir, f), 'utf8');
    report('lib/' + f + ' uses obj.pluginDir, not its own __dirname', src.indexOf('__dirname') < 0,
        src.split('\n').filter(l => l.indexOf('__dirname') >= 0)[0]);
}
// No regular expression over HTML in the tools or the plugin: a tag pattern such as `<script[^>]*>...</script>`
// is what CodeQL reports (js/bad-html-filtering, js/bad-tag-filter), and a block it does not match goes unchecked.
// tools/html-blocks.js is the one place that reads HTML, by position, with a count of the opening tags.
const toolsDir = path.join(pluginDir, 'tools');
const toolFiles = fs.readdirSync(toolsDir).filter(f => f.endsWith('.js'));
for (const f of [].concat(libFiles.map(x => path.join('lib', x)), toolFiles.map(x => path.join('tools', x)))) {
    if (f === path.join('tools', 'html-blocks.js')) { continue; }
    const src = fs.readFileSync(path.join(pluginDir, f), 'utf8');
    const bad = src.split('\n').filter(l => /\/[^\/\n]*<[a-zA-Z][^\/\n]*\[\^>\][^\/\n]*\/[^\n]*/.test(l) && /\/[gimsuy]*\s*[;,)]/.test(l));
    report(f + ' reads no HTML with a regular expression (use tools/html-blocks.js)', bad.length === 0, bad[0]);
}

// 2. inline scripts of ALL views (audit 3: before, only the FIRST <script> of the panel was checked;
//    every block is checked now, and the report views must not contain any script at all)
for (const vf of fs.readdirSync(viewsDir).filter(function (f) { return f.endsWith('.handlebars'); })) {
    const vsrc = fs.readFileSync(path.join(viewsDir, vf), 'utf8');
    const scriptFound = require(path.join(toolsDir, 'html-blocks.js')).extractElements(vsrc, 'script');
    const blocks = scriptFound.blocks;
    // Every opening tag must belong to a block that was extracted and checked - an unusual end tag
    // (e.g. `</script >`, CodeQL js/bad-tag-filter) or an unclosed block must never hide code.
    const openers = scriptFound.openers;
    report(vf + ': every <script> block is extracted for the checks', scriptFound.complete, openers + ' opening tag(s), ' + blocks.length + ' block(s)');
    if (vf === 'assessment.handlebars') {
        report('assessment.handlebars has an inline <script>', blocks.length > 0);
    } else {
        report(vf + ' contains no <script> (static print view)', blocks.length === 0);
    }
    blocks.forEach(function (js, bi) {
        const label = vf + ' script #' + (bi + 1);
        // Since the view modularisation the panel script is composed of partials included INSIDE the IIFE,
        // so the raw block is not valid JS on its own - inline the partials first (no handlebars needed).
        const composed = inlinePartials(js, 0);
        report(label + ': every {{> partial }} inside the script resolved to a file', composed.indexOf('{{>') < 0);
        // Allowed inside a <script>: the server token {{shortName}} and a partial tag {{> name }}
        // (since the view modularisation the panel JS is composed of partials included INSIDE the IIFE).
        const stray = composed.replace(/\{\{shortName\}\}/g, '').replace(/\{\{\s*>\s*[A-Za-z0-9_.\-/]+[^}]*\}\}/g, '').indexOf('{{');
        report(label + ': no stray {{ (only {{shortName}} and {{> partial }})', stray < 0,
            stray >= 0 ? composed.substring(Math.max(0, stray - 40), stray + 40) : undefined);
        const tmp = workdir.tmpFile('invscanner-inline-check-' + Date.now() + '-' + bi + '.js');
        fs.writeFileSync(tmp, composed, 'utf8');
        jsCheck(tmp, label + ' syntax (partials inlined)');
        // v6.0.0 (issue #18): every function the composed script CALLS must be defined in it (or be a
        // browser global). A rename that moves a function into another partial leaves the old caller
        // behind, and that only fails when an admin clicks the button - a syntax check cannot see it.
        if (blocks.length && vf === 'assessment.handlebars') {
            const code = stripLiterals(composed);
            const defined = new Set(PANEL_GLOBALS);
            const pats = [
                /function\s+([A-Za-z_$][\w$]*)\s*\(/g,
                /(?:var|let|const)\s+([A-Za-z_$][\w$]*)/g,
                /([A-Za-z_$][\w$]*)\s*=\s*function/g,
                /catch\s*\(\s*([A-Za-z_$][\w$]*)/g
            ];
            pats.forEach(function (re) { var m2; while ((m2 = re.exec(code)) !== null) { defined.add(m2[1]); } });
            // formal parameters shadow nothing we can track cheaply, but they are never called bare either;
            // collecting them keeps a callback parameter that is invoked (fn(x)) from being reported
            var reP = /function\s*[\w$]*\s*\(([^)]*)\)/g, mP;
            while ((mP = reP.exec(code)) !== null) {
                mP[1].split(',').forEach(function (pn) {
                    var t = pn.trim();
                    if (/^[A-Za-z_$][\w$]*$/.test(t)) { defined.add(t); }
                });
            }
            const called = new Map();
            var reC = /(^|[^.\w$])([A-Za-z_$][\w$]*)\s*\(/g, mC;
            while ((mC = reC.exec(code)) !== null) {
                const nm = mC[2];
                if (/^(if|for|while|switch|catch|function|return|typeof|instanceof|new|delete|void|do|else|try|finally|in|of|case)$/.test(nm)) { continue; }
                called.set(nm, (called.get(nm) || 0) + 1);
            }
            const unknown = [...called.keys()].filter(function (k) { return !defined.has(k); }).sort();
            report(label + ': every called function is defined in the panel script or is a browser global (' + called.size + ' call sites)',
                unknown.length === 0, unknown.slice(0, 12).join(', '));
        }
        try { fs.unlinkSync(tmp); } catch (e) { }
    });
}
if (!fs.existsSync(path.join(viewsDir, 'assessment.handlebars'))) { report('assessment.handlebars exists', false); }

// 2b. Handlebars partials (view modularisation). MeshCentral's pluginHandler does
//     `serv.app.set('views', <pluginPath>/<pin>/views)` per request and webserver.js creates the engine
//     with `exphbs.engine({ defaultLayout: false })` - no partialsDir - so express-handlebars@8 derives
//     it PER RENDER as `<plugin>/views/partials/` (glob `**/*.handlebars`, posix, so sub-folders become
//     namespaces: partials/panels/x.handlebars => `{{> panels/x }}`). Same symmetry guard as lib/ <-> the
//     entry's modules list: every reference resolves to a file, and no file is an unreferenced orphan.
function allViewFiles(dir, prefix) {
    let out = [];
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const rel = prefix + e.name;
        if (e.isDirectory()) { out = out.concat(allViewFiles(path.join(dir, e.name), rel + '/')); }
        else if (e.name.endsWith('.handlebars')) { out.push({ rel: rel, abs: path.join(dir, e.name) }); }
    }
    return out;
}
const viewFilesAll = allViewFiles(viewsDir, '');
const partialNames = viewFilesAll.filter(function (f) { return f.rel.indexOf('partials/') === 0; })
    .map(function (f) { return f.rel.slice('partials/'.length, -'.handlebars'.length); }).sort();
const partialRefs = new Set();
for (const f of viewFilesAll) {
    // Handlebars comments may legitimately DOCUMENT the partial syntax - they are not references.
    const src = fs.readFileSync(f.abs, 'utf8')
        .replace(/\{\{!--[\s\S]*?--\}\}/g, '')
        .replace(/\{\{![^}]*\}\}/g, '');
    const re = /\{\{\s*>\s*([A-Za-z0-9_.\-/]+)/g;
    let m;
    while ((m = re.exec(src)) !== null) { partialRefs.add(m[1]); }
}
report('views/partials/ exists (express-handlebars derives partialsDir from the views path)', fs.existsSync(partialsDir));
for (const r of [...partialRefs].sort()) {
    report('partial reference "' + r + '" resolves to views/partials/' + r + '.handlebars', partialNames.indexOf(r) >= 0);
}
for (const p of partialNames) {
    report('partial views/partials/' + p + '.handlebars is referenced (no orphan)', partialRefs.has(p));
}
// Every JS fragment must be syntactically valid ON ITS OWN - that is the point of the split: an error is
// reported for the fragment that has it, not for one 2,400-line blob. Fragments hold complete declarations
// and are included inside the shell's IIFE, so wrapping them in a function is the faithful check.
for (const p of partialNames.filter(function (x) { return x.indexOf('js/') === 0; })) {
    const frag = fs.readFileSync(path.join(partialsDir, p + '.handlebars'), 'utf8');
    const tmp = workdir.tmpFile('invscanner-frag-' + Date.now() + '-' + p.replace(/[\/.]/g, '_') + '.js');
    fs.writeFileSync(tmp, "(function () {\n'use strict';\n" + frag + '\n})();\n', 'utf8');
    jsCheck(tmp, 'partial ' + p + ' is valid JS on its own');
    try { fs.unlinkSync(tmp); } catch (e) { }
    const stray = frag.replace(/\{\{shortName\}\}/g, '').indexOf('{{');
    report('partial ' + p + ' has no stray {{ (Handlebars would eat it)', stray < 0,
        stray >= 0 ? frag.substring(Math.max(0, stray - 40), stray + 40) : undefined);
}

// 2c. hover-help registry (issue #9): EVERY static help key must exist in HELP. A missing key is not an
//     error at runtime - helpShow() simply hides the box - so the button silently loses its explanation, which
//     is exactly the "quiet loss" class this repo has been bitten by (v4.9.6, and dl.setpw until v5.8.1).
//     Two spellings are collected: the markup's data-help="k" and the navigation tree's help: 'k' (renderSubnav
//     turns the latter into data-help at runtime, so a typo there was invisible). Keys built dynamically
//     (data-help="' + x + '") cannot be checked here and are skipped.
const helpFile = path.join(partialsDir, 'js', 'help.handlebars');
if (fs.existsSync(helpFile)) {
    const hsrc = fs.readFileSync(helpFile, 'utf8');
    const helpKeys = new Set();
    const hre = /^\s{12}'([A-Za-z0-9_.\-]+)': \[/gm;
    let hm;
    while ((hm = hre.exec(hsrc)) !== null) { helpKeys.add(hm[1]); }
    report('the HELP registry was found in views/partials/js/help.handlebars', helpKeys.size > 50, helpKeys.size + ' key(s)');
    const used = new Set();
    for (const f of viewFilesAll) {
        if (f.rel === 'js/help.handlebars') { continue; }
        const src = fs.readFileSync(f.abs, 'utf8');
        const ure = /data-help="([A-Za-z0-9_.\-]+)"|help: '([A-Za-z0-9_.\-]+)'/g;
        let um;
        while ((um = ure.exec(src)) !== null) { used.add(um[1] || um[2]); }
    }
    let missing = [];
    for (const k of [...used].sort()) { if (!helpKeys.has(k)) { missing.push(k); } }
    report('every static data-help key exists in HELP (' + used.size + ' key(s) used)', missing.length === 0, missing.join(', '));
}

// 3. JSON files
for (const f of [path.join(pluginDir, 'config.json'), path.join(root, 'package.json')]) {
    let ok = false, err = '';
    try { JSON.parse(fs.readFileSync(f, 'utf8')); ok = true; } catch (e) { err = e.message; }
    report('valid JSON: ' + path.relative(root, f), ok, err);
}

// 3b. plugin manifest: fields MeshCentral's web installer validates (isValidConfig + downloadUrl)
const man = JSON.parse(fs.readFileSync(path.join(root, 'config.json'), 'utf8'));
report('config.json meets installer requirements (name/shortName/manifest fields)',
    typeof man.name === 'string' && man.shortName === 'inventoryscanner' && typeof man.version === 'string' &&
    typeof man.description === 'string' && typeof man.hasAdminPanel === 'boolean' && typeof man.homepage === 'string' &&
    typeof man.changelogUrl === 'string' && typeof man.configUrl === 'string' && typeof man.downloadUrl === 'string' &&
    man.repository && typeof man.repository.type === 'string' && typeof man.repository.url === 'string' &&
    typeof man.meshCentralCompat === 'string');

// 4. render names vs view file names (the render calls live in the lib/ modules, not in the entry)
let allSrc = fs.existsSync(mainJs) ? fs.readFileSync(mainJs, 'utf8') : '';
for (const f of libFiles) { allSrc += '\n' + fs.readFileSync(path.join(libDir, f), 'utf8'); }
const renderNames = [];
let mm;
const re = /res\.render\(\s*'([^']+)'/g;
while ((mm = re.exec(allSrc)) !== null) { renderNames.push(mm[1]); }
const viewFiles = fs.existsSync(viewsDir) ? fs.readdirSync(viewsDir).filter(f => f.endsWith('.handlebars')).map(f => f.slice(0, -11)) : [];
for (const name of renderNames) {
    report("render('" + name + "') has exactly views/" + name + ".handlebars", viewFiles.indexOf(name) >= 0, viewFiles.join(', '));
}
for (const v of viewFiles) {
    report('view ' + v + '.handlebars is used by a render call', renderNames.indexOf(v) >= 0);
}

console.log(failed === 0 ? '\ncheck: OK' : '\ncheck: ' + failed + ' FAILURE(S)');
// ---- v7.3.12: every function declared in the composed panel script is declared once ----
// A function declared twice silently replaces the first one; the second definition of gpWinAct made the bulk
// Apply forget the chosen setting, and no test noticed (issue #27).
(function () {
    var partsDir = path.join(__dirname, '..', 'views', 'partials', 'js');
    var seen = Object.create(null), dups = [];
    fs.readdirSync(partsDir).filter(function (f) { return /\.handlebars$/.test(f); }).forEach(function (f) {
        var src = fs.readFileSync(path.join(partsDir, f), 'utf8');
        var re = /^\s*function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/gm, m;
        while ((m = re.exec(src)) !== null) {
            var name = m[1];
            if (seen[name]) { dups.push(name + ' (in ' + seen[name] + ' and ' + f + ')'); } else { seen[name] = f; }
        }
    });
    if (dups.length === 0) { console.log('PASS every function of the panel script is declared once (' + Object.keys(seen).length + ' names)'); }
    else { console.log('FAIL every function of the panel script is declared once -> ' + dups.join(', ')); failed++; }
})();

// ---- v7.3.11: every obj.name(...) call in lib/ has a definition obj.name = ... (in lib/ or in the entry file) ----
// A function removed in a cleanup stayed called from its caller, and the server died on the click (issue #27).
// Comments and string literals are blanked first, so a word inside a comment or a message is not a call.
(function () {
    var libDir = path.join(__dirname, '..', 'lib');
    var entryFile = path.join(__dirname, '..', 'inventoryscanner.js');
    var defined = Object.create(null), called = Object.create(null);
    var blank = function (src) {
        return src
            .replace(/\/\*[\s\S]*?\*\//g, '')
            .replace(/\/\/[^\n]*/g, '')
            .replace(/'(?:\\.|[^'\\\n])*'/g, "''")
            .replace(/"(?:\\.|[^"\\\n])*"/g, '""');
    };
    var scan = function (src) {
        var dre = /obj\.([A-Za-z_][A-Za-z0-9_]*)\s*=\s*function/g, m;
        while ((m = dre.exec(src)) !== null) { defined[m[1]] = true; }
    };
    fs.readdirSync(libDir).filter(function (f) { return /\.js$/.test(f); }).forEach(function (f) {
        var raw = fs.readFileSync(path.join(libDir, f), 'utf8');
        scan(raw);
        var clean = blank(raw), m, cre = /obj\.([A-Za-z_][A-Za-z0-9_]*)\s*\(/g;
        while ((m = cre.exec(clean)) !== null) { if (!called[m[1]]) { called[m[1]] = f; } }
    });
    scan(fs.readFileSync(entryFile, 'utf8'));
    // provided by the MeshCentral host, not by this plugin: its debug log function\n    var hostProvided = { debug: true };\n    var missing = Object.keys(called).filter(function (n) { return !defined[n] && !hostProvided[n]; });
    var hostProvided = { debug: true };
    var missing = Object.keys(called).filter(function (n) { return !defined[n] && !hostProvided[n]; });
    if (missing.length === 0) { console.log('PASS every obj.name( call in lib/ has a definition (' + Object.keys(called).length + ' names)'); }
    else { console.log('FAIL every obj.name( call in lib/ has a definition -> ' + missing.map(function (n) { return n + ' (called in ' + called[n] + ')'; }).join(', ')); failed++; }
})();

process.exit(failed === 0 ? 0 : 1);
