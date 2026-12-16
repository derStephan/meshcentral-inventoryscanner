/**
 * @file tools/gen-privacy-table.js
 * @brief Evidence tool for the Windows privacy layer (v6.10.0, issue #25): reads the Administrative Templates
 * (ADMX/ADML) of a REAL Windows machine and produces the machine-checked inventory of privacy-relevant group
 * policies - the only source that is automatically correct for the Windows build it runs on.
 *
 * WHY THIS TOOL EXISTS INSTEAD OF A DOWNLOADED LIST (all measured 2026-12-03, see HISTORY.md):
 *  - On a real Windows 11 (224 ADMX files) there are 3508 policies, and **3621 of 3672 registry keys (98.6 %)**
 *    sit under the two roots this plugin is allowed to write (`SOFTWARE\Policies` and
 *    `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies`). Only 51 keys are elsewhere, and none of them is a
 *    privacy setting (CurrentControlSet\Policies, EventLog, SecureBoot, GraphicsDrivers, Tcpip).
 *  - The privacy-relevant subset is 408 policies, 321 of them machine-scope, **315 writable** through the
 *    existing group-policy engine.
 *  - The device's own ADMX is the ONLY source that cannot go stale: it ships with the build it runs on. Static
 *    lists demonstrably do go stale - this machine's `AppPrivacy` category contains
 *    `LetAppsAccessSystemAIModels`, `LetAppsAccessHumanPresence` and `LetAppsAccessGraphicsCaptureProgrammatic`,
 *    which no 2024/2025-era list contains.
 *  - Every external candidate failed on exactly one axis: winutil (MIT) is not valid JSON and only 36.4 % of its
 *    writes are under the two roots; privacy.sexy is AGPL-3.0 and 100 % scripts; the Microsoft Security
 *    Compliance Toolkit is structurally perfect (95.8 %) but "All rights reserved"; the GPO reference spreadsheet
 *    is "internal, reference purposes" only; DISA STIGs are the cleanest licence (US Government work) but a
 *    security list at 67.7 %; the Policy CSP docs are the richest content but their GitHub repo has been DELETED
 *    (so nothing is pinnable) and 92 of 99 privacy rows carry no value name.
 *
 * WHAT IT DOES NOT DO: it never writes into a device, never invents a "recommended" value, and never guesses.
 * Anything it cannot resolve from the ADMX/ADML is REPORTED, not filled in - the same rule
 * tools/gen-license-meta.js follows for its curated `licenseType` column.
 *
 * Usage:
 *   node tools/gen-privacy-table.js                  print the inventory report (changes nothing)
 *   node tools/gen-privacy-table.js --json           machine-readable inventory on stdout
 *   node tools/gen-privacy-table.js --dir <path>     read another PolicyDefinitions folder (e.g. a central store)
 *   node tools/gen-privacy-table.js --lang de-DE     resolve display names from another ADML folder
 *   node tools/gen-privacy-table.js --winutil <file> cross-reference a pinned winutil config/tweaks.json
 *   node tools/gen-privacy-table.js --seed <file>    another editorial half (default tools/privacy-recommendations.json)
 *   node tools/gen-privacy-table.js --validate       check the seed against the measured ADMX and change nothing
 *   node tools/gen-privacy-table.js --write          refresh privacy-table.json from the measured evidence
 *
 * On a machine without a PolicyDefinitions folder it prints SKIP and changes nothing, so `npm test` and CI on
 * Linux are unaffected. It has NO dependencies (Node's own fs/path only), like every other tool in this folder.
 *
 * Part of the MeshCentral Inventory & Vulnerability Scanner plugin (MIT); see ../inventoryscanner.js.
 */
'use strict';

const fs = require('fs');
const path = require('path');

// ---------- the two roots this plugin may ever write, and the privacy category filter ----------

/** The ONLY registry roots lib/grouppolicy.js writes to. Everything else is reported as out of reach. */
const WRITABLE_ROOTS = [
    /^software\\policies(\\|$)/i,
    /^software\\microsoft\\windows\\currentversion\\policies(\\|$)/i
];

/**
 * Category-name / display-name / policy-name fragments that mark a policy as privacy-relevant. Deliberately a
 * filter over the device's OWN category tree rather than a hand-picked policy list: a category survives Windows
 * releases and picks up new policies by itself, while a hand-picked list silently stops growing.
 * Measured against a real Windows 11: 367 of 3560 policies match, 274 of them machine-scope and writable.
 *
 * These two lists are ALSO written into privacy-table.json, so the runtime gap report can classify a device's
 * own census without a code change - and a new Windows category the filter does not match shows up there as an
 * unclassified category instead of disappearing.
 */
const PRIVACY_HINT_WORDS = ['privacy', 'datacollection', 'data collection', 'appcompat', 'application compatibility',
    'cloudcontent', 'cloud content', 'advertising', 'location', 'camera', 'microphone', 'speech', 'inking', 'typing',
    'personalization', 'search', 'errorreporting', 'error reporting', 'deliveryoptimization', 'delivery optimization',
    'biometrics', 'feedback', 'diagnostic', 'apphost', 'edgeui', 'livetile', 'live tile', 'pushnotification',
    'appmanagement', 'app management', 'onedrive', 'appx', 'store', 'gamebar', 'game bar', 'contentdelivery',
    'smartglass', 'wifisense', 'telemetry', 'inputpersonalization', 'settingsync', 'copilot', 'spotlight',
    'userprofiles', 'advertisinginfo'];

/** Categories that match a hint but are NOT about privacy - the measured false positives of the filter above. */
const PRIVACY_EXCLUDE_WORDS = ['internetexplorer', 'iz_securitypage', 'iz_localmachinezone', 'iz_intranetzone',
    'iz_internetzone', 'iz_trustedsiteszone', 'iz_restrictedsiteszone', 'lockdown'];

const PRIVACY_HINTS = new RegExp(PRIVACY_HINT_WORDS.join('|'), 'i');
const PRIVACY_EXCLUDES = new RegExp(PRIVACY_EXCLUDE_WORDS.join('|'), 'i');

// ---------- minimal zero-dependency XML readers for the flat ADMX/ADML schema ----------

/**
 * Every opening of `name`, with its attribute text and (for a container tag) its inner text. ADMX is
 * well-formed namespaced XML that uses no entities beyond the standard five, so a tag scanner is sufficient -
 * and a dependency-free one is required, because this plugin has NO runtime dependencies at all.
 * Self-closing tags are returned with an empty body. Nesting of the same tag name is honoured.
 */
function tags(xml, name) {
    const out = [];
    const re = new RegExp('<' + name + '((?:\\s+[\\w:.\\-]+\\s*=\\s*"[^"]*")*\\s*)(/?)>', 'g');
    let m;
    while ((m = re.exec(xml)) !== null) {
        const start = m.index;
        if (m[2] === '/') { out.push({ attrs: m[1], body: '', start: start, fullEnd: re.lastIndex }); continue; }
        let depth = 1;
        const inner = new RegExp('<' + name + '(?:\\s[^>]*)?(/?)>|</' + name + '\\s*>', 'g');
        inner.lastIndex = re.lastIndex;
        const bodyStart = re.lastIndex;
        let end = -1, endLen = 0, n;
        while ((n = inner.exec(xml)) !== null) {
            if (n[0].charAt(1) === '/') { depth--; if (depth === 0) { end = n.index; endLen = n[0].length; break; } }
            else if (n[1] !== '/') { depth++; }
        }
        if (end < 0) { out.push({ attrs: m[1], body: '', start: start, fullEnd: re.lastIndex }); continue; }
        out.push({ attrs: m[1], body: xml.substring(bodyStart, end), start: start, fullEnd: end + endLen });
        re.lastIndex = end;
    }
    return out;
}

/**
 * The DIRECT children of a body, out of the given tag names. A plain tag scan is not enough here - measured on
 * AppPrivacy.admx: an `<enum>` carries its allowed values as `<item><value><decimal value="0"/></value></item>`,
 * so scanning `<elements>` for `decimal` as well as `enum` invented three extra value rows out of the enum's own
 * items (empty value name, no options). Nesting is real in ADMX, so any tag whose span lies inside another
 * returned tag's span is dropped.
 * @returns {Array<object>} tags in document order, each with `.tag` set to the name it was found under.
 */
function directChildren(body, names) {
    const all = [];
    names.forEach(function (nm) {
        tags(body, nm).forEach(function (t) { t.tag = nm; all.push(t); });
    });
    all.sort(function (a, b) { return a.start - b.start; });
    return all.filter(function (t, i) {
        for (let j = 0; j < all.length; j++) {
            if (j === i) { continue; }
            const o = all[j];
            if ((o.start <= t.start) && (t.fullEnd <= o.fullEnd) && ((o.start !== t.start) || (o.fullEnd !== t.fullEnd))) { return false; }
        }
        return true;
    });
}

/** One attribute of an attribute text, or ''. */
function attr(attrs, name) {
    const m = new RegExp('(?:^|\\s)' + name + '\\s*=\\s*"([^"]*)"').exec(attrs || '');
    return m ? m[1] : '';
}

/** The attributes of the FIRST (usually self-closing) `name` tag inside a body. */
function firstTagAttrs(body, name) {
    const m = new RegExp('<' + name + '((?:\\s+[\\w:.\\-]+\\s*=\\s*"[^"]*")*)\\s*/?>').exec(body || '');
    return m ? m[1] : '';
}

/** Strip a namespace prefix: `windows:DataCollectionAndPreviewBuilds` -> `DataCollectionAndPreviewBuilds`. */
function strip(x) { return String(x || '').replace(/^[^:]*:/, ''); }

/**
 * Read an XML file honouring its BOM. THIS IS NOT PEDANTRY - measured on a real Windows 11:
 * 222 of the 224 ADMX files are UTF-8 (most with an `EF BB BF` BOM), but `Search.admx` (66,032 bytes) and
 * `Camera.admx` are **UTF-16LE** (`FF FE`). Read as UTF-8 they decode to garbage with NUL bytes between every
 * character, and a tag scanner then finds ZERO policies in them without any error - which silently dropped all
 * 50 Search policies (AllowCortana, AllowSearchToUseLocation, DisableWebSearch, ...) and both Camera policies
 * from the inventory. A privacy list missing exactly the search and camera policies would look complete and be
 * the opposite. PowerShell's own `[xml]` load detects the BOM, which is why `gp_admx` on the device was never
 * affected; anything reading ADMX in Node must do the same.
 * @param {string} file
 * @returns {string} the decoded text, BOM removed.
 */
function readXmlFile(file) {
    const b = fs.readFileSync(file);
    if (b.length >= 2 && b[0] === 0xFF && b[1] === 0xFE) { return b.toString('utf16le', 2); }
    if (b.length >= 2 && b[0] === 0xFE && b[1] === 0xFF) {
        // UTF-16BE: swap the byte pairs, Node has no native decoder for it
        const sw = Buffer.alloc(b.length - 2);
        for (let i = 2; i + 1 < b.length; i += 2) { sw[i - 2] = b[i + 1]; sw[i - 1] = b[i]; }
        return sw.toString('utf16le');
    }
    if (b.length >= 3 && b[0] === 0xEF && b[1] === 0xBB && b[2] === 0xBF) { return b.toString('utf8', 3); }
    return b.toString('utf8');
}

/** Resolve `$(string.Foo)` / `$(presentation.Foo)` against an ADML string table; returns '' when unresolved. */
function resolveRef(strings, admlBase, ref) {
    const m = /^\$\((?:string|presentation)\.(.+)\)$/.exec(String(ref || '').trim());
    if (!m) { return String(ref || '').trim(); }
    const v = strings[admlBase + '#' + m[1]];
    return (v == null) ? '' : v;
}

/** Map an ADMX value type to the group-policy engine's own vocabulary (lib/grouppolicy.js GP_TYPES). */
function toGpType(admxKind, valueType) {
    const t = String(valueType || admxKind || '').toLowerCase();
    if (t === 'reg_dword' || t === 'decimal' || t === 'boolean') { return 'dword'; }
    if (t === 'reg_sz' || t === 'text') { return 'string'; }
    if (t === 'reg_expand_sz') { return 'expandstring'; }
    if (t === 'reg_multi_sz' || t === 'multitext' || t === 'list') { return 'multistring'; }
    return '';
}

// ---------- reading one PolicyDefinitions folder ----------

/**
 * Read every ADMX (and the ADML of one language folder) and return the full policy inventory plus the
 * diagnostics of what could NOT be resolved - unresolved is reported, never guessed.
 * @param {string} dir - a PolicyDefinitions folder.
 * @param {string} lang - the ADML sub-folder to resolve display names from ('' = the first that exists).
 * @returns {object} { policies, categories, files, admlDir, unresolved }
 */
function readPolicyDefinitions(dir, lang) {
    const files = fs.readdirSync(dir).filter(function (f) { return f.toLowerCase().endsWith('.admx'); });
    // ---- ADML display names ----
    // Which languages are available is a fact about the machine, not a convention: measured on a real Windows 11,
    // `en-US` EXISTED but was EMPTY (0 files) while `de-DE` held all 224 .adml. So "the folder exists" is the
    // wrong test - the product's own gp_admx checks the concrete `<base>.adml` per language and falls through,
    // and this tool layers every language it finds so a string missing in one falls back to another.
    const wanted = [];
    if (lang) { wanted.push(lang); }
    wanted.push('en-US');
    let langDirs = [];
    try {
        langDirs = fs.readdirSync(dir, { withFileTypes: true }).filter(function (e) { return e.isDirectory(); }).map(function (e) { return e.name; });
    } catch (e) { langDirs = []; }
    // preference order: the requested language, then en-US, then the OS language, then anything else
    const osLang = String(process.env.LANG || process.env.LANGUAGE || '').split('.')[0].replace('_', '-');
    if (osLang) { wanted.push(osLang); }
    langDirs.forEach(function (d) { if (wanted.indexOf(d) < 0) { wanted.push(d); } });
    const strings = Object.create(null);
    const langUsed = [];
    let admlFiles = 0;
    let admlDir = '';
    wanted.forEach(function (lg) {
        const p = path.join(dir, lg);
        if (!fs.existsSync(p)) { return; }
        let list = [];
        try { list = fs.readdirSync(p).filter(function (f) { return f.toLowerCase().endsWith('.adml'); }); } catch (e) { list = []; }
        if (list.length === 0) { return; }          // an EMPTY language folder is not a language folder
        if (!admlDir) { admlDir = p; }
        langUsed.push(lg + ':' + list.length);
        admlFiles += list.length;
        list.forEach(function (f) {
            const xml = readXmlFile(path.join(p, f));
            const base = f.slice(0, -'.adml'.length).toLowerCase();
            tags(xml, 'string').forEach(function (s) {
                const id = attr(s.attrs, 'id');
                if (!id) { return; }
                const key = base + '#' + id;
                // first language in preference order wins, so an explicit --lang beats the fallbacks
                if (strings[key] == null || strings[key] === '') {
                    strings[key] = s.body.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
                }
            });
        });
    });
    // ---- pass 1: the category tree (a category may be defined in one ADMX and used from another) ----
    const catParent = Object.create(null);
    const catLabel = Object.create(null);
    files.forEach(function (f) {
        const xml = readXmlFile(path.join(dir, f));
        const base = f.slice(0, -'.admx'.length).toLowerCase();
        tags(xml, 'category').forEach(function (c) {
            const n = attr(c.attrs, 'name');
            if (!n) { return; }
            catParent[n] = strip(attr(firstTagAttrs(c.body, 'parentCategory'), 'ref'));
            const dn = resolveRef(strings, base, attr(c.attrs, 'displayName'));
            if (dn) { catLabel[n] = dn; }
        });
    });
    function catPath(name, depth) {
        if (!name || depth > 12) { return name || ''; }
        const p = catParent[name];
        return p ? (catPath(p, depth + 1) + ' > ' + name) : name;
    }
    function catText(name, depth) {
        if (!name || depth > 12) { return ''; }
        const p = catParent[name];
        const own = catLabel[name] || name;
        return p ? (catText(p, depth + 1) + ' > ' + own) : own;
    }

    // ---- pass 2: every policy ----
    const policies = [];
    const parseMismatch = [];
    const unresolved = { noAdml: (admlFiles === 0), noDisplayName: 0, noValueName: 0, noWritableRoot: 0, userScope: 0 };
    files.forEach(function (f) {
        const xml = readXmlFile(path.join(dir, f));
        const base = f.slice(0, -'.admx'.length).toLowerCase();
        // SELF-CHECK: a tag scanner that silently skips a malformed or oddly-encoded tag would produce an
        // inventory that LOOKS complete - the exact failure this tool exists to prevent. So every file is
        // cross-checked against a raw count of `<policy` occurrences and any difference is reported by name.
        const rawCount = (xml.match(/<policy[\s>]/g) || []).length;
        const polTags = tags(xml, 'policy');
        if (polTags.length !== rawCount) { parseMismatch.push(f + ' (parsed ' + polTags.length + ' of ' + rawCount + ')'); }
        polTags.forEach(function (p) {
            const name = attr(p.attrs, 'name');
            const cls = attr(p.attrs, 'class');
            const catRef = strip(attr(firstTagAttrs(p.body, 'parentCategory'), 'ref'));
            const display = resolveRef(strings, base, attr(p.attrs, 'displayName'));
            if (!display) { unresolved.noDisplayName++; }
            const explain = resolveRef(strings, base, attr(p.attrs, 'explainText'));

            // The registry shape comes in TWO forms and a parser that knows only one silently loses half the
            // value names (measured): (a) a simple boolean policy carries `valueName` as an ATTRIBUTE of
            // <policy> plus <enabledValue>/<disabledValue> as its direct children; (b) anything richer carries
            // an <elements> block whose children each name their own valueName and optionally their own key.
            const keys = [];
            const pk = attr(p.attrs, 'key');
            if (pk) { keys.push(pk); }
            const values = [];
            const enabled = firstTagAttrs(p.body, 'enabledValue');
            const disabled = firstTagAttrs(p.body, 'disabledValue');
            if (enabled || disabled) {
                const ev = attr(firstTagAttrs(tags(p.body, 'enabledValue').length ? tags(p.body, 'enabledValue')[0].body : '', 'decimal'), 'value');
                const dv = attr(firstTagAttrs(tags(p.body, 'disabledValue').length ? tags(p.body, 'disabledValue')[0].body : '', 'decimal'), 'value');
                values.push({
                    id: attr(p.attrs, 'valueName') || name, valueName: attr(p.attrs, 'valueName') || name,
                    kind: 'boolean', gpType: 'dword', required: true,
                    options: (ev !== '' || dv !== '') ? [{ value: ev, display: 'Enabled' }, { value: dv, display: 'Disabled' }] : []
                });
            }
            const el = tags(p.body, 'elements')[0];
            let anyValueName = false;
            if (el) {
                // DIRECT children only, in document order - see directChildren() for why a plain scan is wrong
                directChildren(el.body, ['boolean', 'decimal', 'text', 'enum', 'multiText', 'list']).forEach(function (e) {
                    const t = e.tag;
                    const k = attr(e.attrs, 'key');
                    if (k && keys.indexOf(k) < 0) { keys.push(k); }
                    const vn = attr(e.attrs, 'valueName');
                    if (vn) { anyValueName = true; }
                    const opts = [];
                    let gpType = toGpType(t, '');
                    if (t === 'enum') {
                        let itemKind = '';
                        tags(e.body, 'item').forEach(function (it) {
                            const d = tags(it.body, 'decimal')[0] || tags(it.body, 'longDecimal')[0] || tags(it.body, 'text')[0];
                            if (!itemKind && d) { itemKind = (d.tag === 'text') ? 'text' : 'decimal'; }
                            const v = d ? (attr(d.attrs, 'value') !== '' ? attr(d.attrs, 'value') : (d.body || '').trim()) : '';
                            opts.push({ value: v, display: resolveRef(strings, base, attr(it.attrs, 'displayName')) });
                        });
                        // an enum writes whatever its items carry: a decimal list is a REG_DWORD, a text list a REG_SZ
                        gpType = toGpType(itemKind || 'decimal', '');
                    }
                    values.push({
                        id: attr(e.attrs, 'id'), valueName: vn || '', kind: t, gpType: gpType,
                        required: (attr(e.attrs, 'required') === 'true'), options: opts,
                        min: attr(e.attrs, 'minValue'), max: attr(e.attrs, 'maxValue')
                    });
                });
            }
            if (attr(p.attrs, 'valueName')) {
                anyValueName = true;
                if (!values.some(function (v) { return v.valueName === attr(p.attrs, 'valueName'); })) {
                    values.push({
                        id: attr(p.attrs, 'valueName'), valueName: attr(p.attrs, 'valueName'), kind: 'boolean',
                        gpType: 'dword', required: true, options: []
                    });
                }
            }
            if (enabled || disabled) { anyValueName = true; }
            if (!anyValueName) { unresolved.noValueName++; }
            let writableRoot = false, rootName = '';
            keys.forEach(function (k) {
                if (WRITABLE_ROOTS[0].test(k)) { writableRoot = true; rootName = 'SOFTWARE\\Policies'; }
                else if (WRITABLE_ROOTS[1].test(k)) { writableRoot = true; rootName = 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies'; }
            });
            if (!writableRoot) { unresolved.noWritableRoot++; }
            if (cls === 'User') { unresolved.userScope++; }

            policies.push({
                name: name, admxFile: f, cls: cls, categoryRef: catRef,
                category: catPath(catRef, 0), categoryText: catText(catRef, 0),
                display: display, explain: explain, supportedOn: attr(firstTagAttrs(p.body, 'supportedOn'), 'ref').replace(/^.*:/, ''),
                keys: keys, writableRoot: writableRoot, root: rootName, values: values
            });
        });
    });
    return {
        policies: policies, catParent: catParent, catLabel: catLabel, files: files.length,
        admlDir: admlDir, admlFiles: admlFiles, langUsed: langUsed, strings: strings,
        unresolved: unresolved, parseMismatch: parseMismatch
    };
}

/** Is this policy privacy-relevant? A category filter first, because a category survives Windows releases and
 *  picks up NEW policies by itself - a hand-picked policy list silently stops growing. */
function isPrivacy(p) {
    const hay = (p.category + ' ' + p.categoryText + ' ' + p.display + ' ' + p.name).toLowerCase();
    if (!PRIVACY_HINTS.test(hay)) { return false; }
    if (PRIVACY_EXCLUDES.test(p.category.toLowerCase())) { return false; }
    return true;
}

/** The registry key path WITHOUT the hive, the form lib/grouppolicy.js expects in an op. */
function gpPath(key) { return String(key || ''); }

/** One inventory row -> the shape the shipped table uses (facts only, no opinion). */
function toEntry(p, winutilHits) {
    const key = p.keys[0] || '';
    return {
        id: p.name,
        policyName: p.name,
        admxFile: p.admxFile,
        category: p.categoryText || p.category,
        categoryRef: p.categoryRef,
        scope: p.cls,
        key: key,
        root: p.root,
        supportedOn: p.supportedOn,
        values: p.values.map(function (v) {
            return {
                valueName: v.valueName, kind: v.kind, gpType: v.gpType, required: v.required,
                options: v.options.filter(function (o) { return String(o.value) !== ''; })
            };
        }),
        // an editorial recommendation is deliberately ABSENT here: this tool reports evidence, it does not
        // invent an opinion. --write keeps whatever `recommend`/`note` a human already put into the table.
        upstream: (winutilHits && winutilHits.length) ? winutilHits : undefined
    };
}

// ---------- optional cross-reference against a pinned winutil table ----------

/**
 * winutil's config/tweaks.json is NOT valid JSON: its InvokeScript/UndoScript strings contain raw control
 * characters (measured on tag 26.11.13: 295 raw LF/CR/TAB inside string literals, the first at byte offset
 * 2204), which JSON forbids and JSON.parse refuses. Repairing that is acceptable ONCE, here, at generation
 * time under review - and NOT acceptable at runtime on a server, which is why the plugin never fetches it.
 * @returns {object} { entries, repaired, error }
 */
function readWinutilLenient(file) {
    let raw;
    try { raw = fs.readFileSync(file, 'utf8'); } catch (e) { return { entries: null, repaired: 0, error: e.message }; }
    let out = '', inStr = false, esc = false, repaired = 0;
    for (let i = 0; i < raw.length; i++) {
        const c = raw[i], code = raw.charCodeAt(i);
        if (inStr) {
            if (esc) { out += c; esc = false; continue; }
            if (c === '\\') { out += c; esc = true; continue; }
            if (c === '"') { inStr = false; out += c; continue; }
            if (code < 0x20) {
                repaired++;
                out += (code === 0x0A) ? '\\n' : (code === 0x0D) ? '\\r' : (code === 0x09) ? '\\t' : '';
                continue;
            }
            out += c; continue;
        }
        if (c === '"') { inStr = true; }
        out += c;
    }
    let t;
    try { t = JSON.parse(out); } catch (e) { return { entries: null, repaired: repaired, error: e.message }; }
    return { entries: t, repaired: repaired, error: '' };
}

/**
 * Match a winutil registry write to an ADMX policy by KEY + VALUE NAME - never by the tweak's name, because
 * winutil renames its keys constantly (measured: 22 keys gone and 30 new in ~18 months). Returns the matching
 * policy names, or [] when nothing matches (which is the common case: only 44 of its 121 writes are under the
 * two policy roots at all).
 */
function matchWinutil(tweaks, policies) {
    const byTarget = Object.create(null);
    policies.forEach(function (p) {
        p.values.forEach(function (v) {
            p.keys.forEach(function (k) {
                if (!v.valueName) { return; }
                const key = k.toLowerCase().replace(/^hklm:\\?/, '').replace(/\/$/, '');
                byTarget[key + '!' + String(v.valueName).toLowerCase()] = p.name;
            });
        });
    });
    const hits = Object.create(null);
    const stats = { writes: 0, matched: 0, underRoot: 0, tweaks: 0, matchedTweaks: 0, scriptOnly: 0, hkcuOnly: 0 };
    Object.keys(tweaks || {}).forEach(function (tk) {
        const e = tweaks[tk] || {};
        const regs = Array.isArray(e.registry) ? e.registry : [];
        stats.tweaks++;
        if (regs.length === 0) { if (e.InvokeScript || e.UndoScript) { stats.scriptOnly++; } return; }
        let allHkcu = true, anyMatch = false;
        regs.forEach(function (w) {
            stats.writes++;
            const p = String((w && w.Path) || '');
            const isPol = WRITABLE_ROOTS[0].test(p) || WRITABLE_ROOTS[1].test(p);
            if (isPol) { stats.underRoot++; }
            if (!/^hkcu:/i.test(p) && !/^hku:/i.test(p)) { allHkcu = false; }
            const key = p.toLowerCase().replace(/^hklm:\\?/, '').replace(/\/$/, '');
            const found = byTarget[key + '!' + String((w && w.Name) || '').toLowerCase()];
            if (found) {
                anyMatch = true; stats.matched++;
                if (!hits[found]) { hits[found] = []; }
                if (hits[found].indexOf(tk) < 0) { hits[found].push(tk); }
            }
        });
        if (anyMatch) { stats.matchedTweaks++; }
        if (allHkcu) { stats.hkcuOnly++; }
    });
    return { hits: hits, stats: stats };
}

// ---------- the editorial half and its gate ----------

/** Read the curated recommendations. They are opinion; every fact beside them comes from the ADMX. */
function loadSeed(file) {
    try {
        const t = JSON.parse(fs.readFileSync(file, 'utf8'));
        if (!t || typeof t !== 'object') { return { recommend: [], excluded: [] }; }
        return { recommend: Array.isArray(t.recommend) ? t.recommend : [], excluded: Array.isArray(t.excluded) ? t.excluded : [] };
    } catch (e) {
        console.log('FAIL the seed file could not be read: ' + e.message);
        return { recommend: [], excluded: [], broken: true };
    }
}

/**
 * The gate. A recommendation may enter the shipped table only when the ADMX of THIS machine proves all of it:
 * the policy exists, it is machine-scope (the agent runs as a service and can never write the signed-in
 * user's HKCU), its key is under one of the two roots the group-policy engine may write, it names exactly one
 * value (or the recommendation says which of several it means), and the recommended value is one the
 * definition itself declares. Anything else is REPORTED, never guessed - the gen-license-meta.js rule.
 * @returns {object} { ok, problems, excludedProblems }
 */
function validateSeed(seed, byPolicyName) {
    const ok = [], problems = [], excludedProblems = [];
    (seed.recommend || []).forEach(function (r) {
        const p = byPolicyName[r.policy];
        if (!p) { return problems.push({ policy: r.policy, msg: 'NOT DEFINED on this build - the recommendation would resolve to nothing' }); }
        if ((p.cls !== 'Machine') && (p.cls !== 'Both')) { return problems.push({ policy: r.policy, msg: 'class is ' + p.cls + ', not machine scope - a service agent cannot write it for the signed-in user' }); }
        const key = p.keys[0] || '';
        if (!WRITABLE_ROOTS[0].test(key) && !WRITABLE_ROOTS[1].test(key)) {
            return problems.push({ policy: r.policy, msg: 'key "' + key + '" is outside the two writable policy roots' });
        }
        const vals = (p.values || []).filter(function (v) { return v.valueName; });
        if (vals.length === 0) { return problems.push({ policy: r.policy, msg: 'no value name - a LIST policy or an unreadable definition; it cannot be written as one registry value' }); }
        let val = null;
        if (vals.length > 1) {
            if (!r.valueName) { return problems.push({ policy: r.policy, msg: 'declares ' + vals.length + ' value names (' + vals.map(function (v) { return v.valueName; }).join(', ') + ') - the recommendation must name one explicitly' }); }
            val = vals.filter(function (x) { return x.valueName === r.valueName; })[0];
            if (!val) { return problems.push({ policy: r.policy, msg: 'names valueName "' + r.valueName + '" which the definition does not declare' }); }
        } else { val = vals[0]; }
        if (String(r.value == null ? '' : r.value) === '') { return problems.push({ policy: r.policy, msg: 'no recommended value' }); }
        if (val.options && val.options.length) {
            const allowed = val.options.map(function (o) { return String(o.value); });
            if (allowed.indexOf(String(r.value)) < 0) {
                return problems.push({ policy: r.policy, msg: 'recommended value ' + r.value + ' is NOT among the declared options (' + val.options.map(function (o) { return o.value + '=' + o.display; }).join(' | ') + ')' });
            }
        } else if ((val.kind === 'boolean') || (val.kind === 'decimal')) {
            if (['0', '1'].indexOf(String(r.value)) < 0) {
                return problems.push({ policy: r.policy, msg: 'recommended value ' + r.value + ' for a ' + val.kind + ' element that declares no options of its own - only 0/1 is defensible' });
            }
        }
        if (!r.note || String(r.note).length < 20) {
            problems.push({ policy: r.policy, msg: 'carries no own-written note - a recommendation without a reason cannot be reviewed' });
        }
        ok.push({ rec: r, policy: p, value: val });
    });
    (seed.excluded || []).forEach(function (e) {
        const p = byPolicyName[e.policy];
        const claimsAbsent = /not defined on the measured/i.test(String(e.reason || ''));
        if (claimsAbsent && p) { excludedProblems.push(e.policy + ': claimed NOT defined, but it IS (class ' + p.cls + ', key ' + (p.keys[0] || '') + ')'); }
        if (!claimsAbsent && !p) { excludedProblems.push(e.policy + ': excluded for another reason, but it is also not defined on this build'); }
        if (!e.reason || String(e.reason).length < 20) { excludedProblems.push(e.policy + ': the exclusion carries no usable reason'); }
    });
    return { ok: ok, problems: problems, excludedProblems: excludedProblems };
}

// ---------- main ----------

function main() {
    const argv = process.argv.slice(2);
    const opt = function (name) { const i = argv.indexOf('--' + name); return (i >= 0) ? argv[i + 1] : ''; };
    const has = function (name) { return argv.indexOf('--' + name) >= 0; };
    const asJson = has('json');
    const dir = opt('dir') || path.join(process.env.SystemRoot || 'C:\\Windows', 'PolicyDefinitions');
    const lang = opt('lang');
    const winutilFile = opt('winutil');
    const outFile = path.join(__dirname, '..', 'privacy-table.json');

    if (!fs.existsSync(dir)) {
        console.log('SKIP gen-privacy-table: no PolicyDefinitions folder at ' + dir + ' (not a Windows machine?) - nothing was written.');
        return 0;
    }
    const inv = readPolicyDefinitions(dir, lang);
    const privacy = inv.policies.filter(isPrivacy);
    // v8.4.0 (issue #34): --all widens the JSON inventory to EVERY machine-writable policy - the firewall
    // generator reuses this reader and needs the WindowsFirewall policies, which the privacy filter excludes
    const machineWritable = (has('all')
        ? inv.policies.filter(function (p) { return (p.cls === 'Machine' || p.cls === 'Both') && p.writableRoot; })
        : privacy.filter(function (p) { return (p.cls === 'Machine' || p.cls === 'Both') && p.writableRoot; }));

    let win = null;
    if (winutilFile) {
        const r = readWinutilLenient(winutilFile);
        if (r.error) { console.log('FAIL --winutil: ' + r.error + ' (repaired ' + r.repaired + ' control characters before giving up)'); return 1; }
        win = matchWinutil(r.entries, inv.policies);
        win.repaired = r.repaired;
    }

    // group the writable privacy set by category - that is the shape the panel will show
    const byCat = Object.create(null);
    machineWritable.forEach(function (p) {
        const k = p.categoryText || p.category || '(uncategorised)';
        if (!byCat[k]) { byCat[k] = []; }
        byCat[k].push(p.name);
    });

    if (asJson) {
        console.log(JSON.stringify({
            source: { dir: dir, admxFiles: inv.files, admlDir: inv.admlDir, admlFiles: inv.admlFiles },
            totals: {
                policies: inv.policies.length,
                privacy: privacy.length,
                machineWritable: machineWritable.length,
                unresolved: inv.unresolved,
                all: has('all')
            },
            winutil: win ? { stats: win.stats, repairedControlChars: win.repaired } : null,
            categories: Object.keys(byCat).sort().map(function (k) { return { category: k, policies: byCat[k] }; }),
            entries: machineWritable.map(function (p) { return toEntry(p, win ? win.hits[p.name] : null); })
        }, null, 2));
        return 0;
    }

    console.log('gen-privacy-table: ' + inv.files + ' ADMX files in ' + dir);
    console.log('  ADML languages used: ' + (inv.langUsed && inv.langUsed.length ? inv.langUsed.join(', ') : '(none - an existing but EMPTY language folder is not one)'));
    console.log('  policies: ' + inv.policies.length);
    console.log('  privacy-relevant (category filter): ' + privacy.length);
    console.log('  of those machine-scope AND under a writable root: ' + machineWritable.length);
    console.log('  unresolved (reported, never guessed): ' + JSON.stringify(inv.unresolved));
    if (inv.parseMismatch && inv.parseMismatch.length) {
        console.log('  FAIL the tag scanner did not see every <policy> tag in ' + inv.parseMismatch.length + ' file(s) - the inventory would be silently incomplete:');
        inv.parseMismatch.forEach(function (x) { console.log('    ' + x); });
        return 1;
    }
    console.log('  self-check: every <policy> tag in all ' + inv.files + ' files was parsed (' + inv.policies.length + ')');
    console.log('  distinct privacy categories: ' + Object.keys(byCat).length);
    Object.keys(byCat).sort(function (a, b) { return byCat[b].length - byCat[a].length; }).forEach(function (k) {
        console.log('    ' + String(byCat[k].length).padStart(4) + '  ' + k);
    });
    if (win) {
        console.log('  winutil cross-reference (' + winutilFile + '):');
        console.log('    repaired ' + win.repaired + ' raw control characters so the file parses at all');
        console.log('    ' + JSON.stringify(win.stats));
        console.log('    matched to an ADMX policy by key+valueName: ' + Object.keys(win.hits).length + ' policies');
    }
    const noVal = machineWritable.filter(function (p) { return p.values.filter(function (v) { return v.valueName; }).length === 0; });
    if (noVal.length) {
        console.log('  WARNING ' + noVal.length + ' writable privacy polic(y/ies) yielded no value name - listed, not guessed:');
        noVal.slice(0, 20).forEach(function (p) { console.log('    ' + p.name + '  [' + p.keys[0] + ']'); });
    }
    // ---------- the editorial half: recommendations validated against the ADMX that was just read ----------
    const seedFile = opt('seed') || path.join(__dirname, 'privacy-recommendations.json');
    const seed = loadSeed(seedFile);
    const byPolicyName = Object.create(null);
    inv.policies.forEach(function (p) { byPolicyName[p.name] = p; });
    const validated = validateSeed(seed, byPolicyName);

    console.log('');
    console.log('recommendations in ' + path.basename(seedFile) + ': ' + (seed.recommend || []).length +
        '   validated against this ADMX: ' + validated.ok.length + '   problems: ' + validated.problems.length);
    validated.problems.forEach(function (x) { console.log('  ! ' + x.policy + ': ' + x.msg); });
    const exProblems = validated.excludedProblems;
    if (exProblems.length) { exProblems.forEach(function (x) { console.log('  ! excluded ' + x); }); }

    if (validated.problems.length || exProblems.length) {
        console.log('FAIL the curated recommendations do not match the Administrative Templates of this machine -');
        console.log('     nothing was written. A recommendation that resolves to nothing would answer "this device');
        console.log('     does not define that policy" for a policy it DOES define, or write a value the definition');
        console.log('     never declared. Fix the seed (tools/privacy-recommendations.json) or re-pin the ADMX.');
        return 1;
    }

    if (has('validate')) {
        console.log('ok --validate: every recommendation resolves, is machine-scope, sits under a writable root,');
        console.log('   names exactly one value and recommends a value the definition itself declares.');
        return 0;
    }

    if (has('write')) {
        const entries = validated.ok.map(function (v) {
            const p = v.policy;
            const val = v.value;
            return {
                id: p.name,
                policyName: p.name,
                valueName: val.valueName,
                admxFile: p.admxFile,
                categoryRef: p.categoryRef,
                key: (p.keys[0] || ''),
                root: p.root,
                scope: p.cls,
                gpType: val.gpType || 'dword',
                // the option VALUES are facts and are shipped; their LABELS are not, because they belong to the
                // language of each device and are resolved there at run time
                allowedValues: (val.options || []).map(function (o) { return String(o.value); }),
                recommend: String(v.rec.value),
                group: String(v.rec.group || ''),
                note: String(v.rec.note || ''),
                caveat: String(v.rec.caveat || ''),
                upstream: (win && win.hits[p.name]) ? win.hits[p.name] : undefined
            };
        });
        const out = {
            generated: new Date().toISOString(),
            source: {
                kind: 'the Administrative Templates (ADMX/ADML) of a real Windows machine, read by tools/gen-privacy-table.js',
                dir: dir, admxFiles: inv.files, admlLanguages: inv.langUsed,
                policiesTotal: inv.policies.length, privacyRelevant: privacy.length, machineWritablePrivacy: machineWritable.length,
                seed: path.basename(seedFile)
            },
            license: 'FACTS in this file (policy names, ADMX file names, registry keys, value names, value types and the enumerated values a definition declares) are not copyrightable expression. The note, caveat, group and reason texts are written by this project. The privacy category structure and the display names were observed in Microsoft Administrative Templates, (c) Microsoft Corporation, referenced under CC-BY-4.0 terms with attribution; no Microsoft prose is copied into this file.',
            coverage: {
                recommended: entries.length,
                machineWritablePrivacy: machineWritable.length,
                note: 'The device itself is the authority: at run time every entry is re-checked against that device\'s own ADMX, and a policy this build does not define is reported per device instead of being written to a guessed path. The gap between these two numbers is what the privacy pane reports as "no opinion yet".',
                unresolved: inv.unresolved
            },
            excluded: (seed.excluded || []).map(function (e) { return { policy: e.policy, reason: e.reason }; }),
            // the privacy filter itself, as DATA: the runtime applies it to each device's own category census, so
            // extending it needs no code change, and a category nobody anticipated is reported as uncovered
            // instead of silently missing from the list.
            categoryFilter: { hints: PRIVACY_HINT_WORDS.slice(), excludes: PRIVACY_EXCLUDE_WORDS.slice() },
            entries: entries
        };
        fs.writeFileSync(outFile, JSON.stringify(out, null, 2) + String.fromCharCode(10));
        console.log('written ' + path.relative(process.cwd(), outFile) + ': ' + entries.length + ' recommendations over ' +
            machineWritable.length + ' machine-writable privacy policies of this build');
    }
        return 0;
}

if (require.main === module) { process.exit(main()); }
module.exports = { readPolicyDefinitions: readPolicyDefinitions, isPrivacy: isPrivacy, readWinutilLenient: readWinutilLenient, matchWinutil: matchWinutil, PRIVACY_HINTS: PRIVACY_HINTS };
