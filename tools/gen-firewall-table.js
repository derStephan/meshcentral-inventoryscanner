'use strict';
/**
 * @file tools/gen-firewall-table.js
 * @brief The Windows Firewall baseline (issue #30 task 4, issue #34): the FACTS come from the Windows Firewall
 * ADMX of a real machine, the OPINION from tools/firewall-recommendations.json, and the generator REFUSES to
 * write a table whose recommendations do not resolve against a real ADMX - the gen-privacy-table.js rule,
 * unchanged. The shipped firewall-table.json is read-only at runtime; it is regenerated on a Windows machine,
 * never edited by the plugin.
 *
 * The ADMX reading is delegated to tools/gen-privacy-table.js in its --json mode (the same battle-tested reader
 * with its self-checks: the tag scanner that proves it saw every <policy> tag, the language fallback that only
 * counts a language folder with files in it). This script then filters the inventory to the Windows Firewall
 * ADMX (admxFile === 'WindowsFirewall.admx'), validates the seed against THOSE policies and writes
 * firewall-table.json in the same schema the privacy table uses - so the runtime loader can treat both tables
 * identically.
 *
 * Usage: node tools/gen-firewall-table.js [--dir <PolicyDefinitions>] [--lang <adml folder>] [--validate]
 *        (--write is implicit when the validation passes and --validate is not given)
 * Prints SKIP and changes nothing on a machine without a PolicyDefinitions folder (CI on Linux unaffected).
 */

const fs = require('fs');
const path = require('path');
const os = require('os');
const { execFileSync } = require('child_process');

const PRIVACY_GEN = path.join(__dirname, 'gen-privacy-table.js');
const SEED_FILE = path.join(__dirname, 'firewall-recommendations.json');
const OUT_FILE = path.join(__dirname, '..', 'firewall-table.json');
const FW_ADMX = 'windowsfirewall.admx';

function main() {
    const argv = process.argv.slice(2);
    const opt = function (name) { const i = argv.indexOf('--' + name); return (i >= 0) ? argv[i + 1] : ''; };
    const has = function (name) { return argv.indexOf('--' + name) >= 0; };

    // the ADMX folder: the machine's own, or --dir
    let dir = opt('dir') || path.join(process.env.SystemRoot || 'C:\\Windows', 'PolicyDefinitions');
    if (!fs.existsSync(dir)) {
        console.log('SKIP gen-firewall-table: no PolicyDefinitions folder at ' + dir + ' (and no --dir given) - a Windows machine is needed');
        return 0;
    }
    const lang = opt('lang');

    // ---------- the facts: the shared reader of gen-privacy-table.js in its --json mode ----------
    const args = [PRIVACY_GEN, '--json', '--all', '--dir', dir];
    if (lang) { args.push('--lang', lang); }
    let inv;
    try {
        const raw = execFileSync(process.execPath, args, { encoding: 'utf8', timeout: 120000, maxBuffer: 64 * 1024 * 1024 });
        inv = JSON.parse(raw.substring(raw.indexOf('{')));
    } catch (e) {
        console.log('FAIL the ADMX inventory could not be read through gen-privacy-table.js --json: ' + (e.stdout || e.message));
        return 1;
    }
    if (inv.parseMismatch && inv.parseMismatch.length) {
        console.log('FAIL the tag scanner of the privacy generator did not see every <policy> tag - refusing on its diagnostics');
        return 1;
    }

    // ---------- the firewall policies of that inventory ----------
    const fw = inv.entries.filter(function (p) { return String(p.admxFile || '').toLowerCase() === FW_ADMX; });
    console.log('gen-firewall-table: ' + inv.totals.policies + ' policies in ' + (inv.source.admxFiles || '?') + ' ADMX file(s), ' + fw.length + ' of them in ' + FW_ADMX);
    if (fw.length === 0) {
        console.log('FAIL the Windows Firewall ADMX answered no policy - the folder is wrong or the file changed shape');
        return 1;
    }
    const byPolicyName = Object.create(null);
    fw.forEach(function (p) { byPolicyName[p.id] = p; });

    // ---------- the editorial half, validated against the firewall ADMX ----------
    let seed;
    try { seed = JSON.parse(fs.readFileSync(SEED_FILE, 'utf8').replace(/^\uFEFF/, '')); } catch (e) {
        console.log('FAIL the seed file could not be read: ' + e.message);
        return 1;
    }
    const ok = [], problems = [], excludedProblems = [];
    (seed.recommend || []).forEach(function (r) {
        const p = byPolicyName[r.policy];
        if (!p) { return problems.push(r.policy + ': NOT DEFINED in the WindowsFirewall ADMX of this machine'); }
        if (p.scope !== 'Machine') { return problems.push(r.policy + ': class is ' + p.scope + ', not machine scope'); }
        const key = p.key || '';
        if (!/^software\\policies(\\|$)/i.test(key) && !/^software\\microsoft\\windows\\currentversion\\policies(\\|$)/i.test(key)) {
            return problems.push(r.policy + ': key "' + key + '" is outside the two writable policy roots');
        }
        const vals = (p.values || []).filter(function (v) { return v.valueName; });
        if (vals.length === 0) { return problems.push(r.policy + ': no value name in the inventory'); }
        // a plain on/off switch carries ONE value name and no element options - the 1/0 convention is the
        // definition's own (enabledValue/disabledValue are facts of the ADMX and the runtime reads them)
        let val = (vals.length > 1) ? vals.filter(function (x) { return x.valueName === r.valueName; })[0] : vals[0];
        if (val == null) { return problems.push(r.policy + ': names valueName "' + r.valueName + '" which the definition does not declare (has: ' + vals.map(function (x) { return x.valueName; }).join(', ') + ')'); }
        if (r.valueName && (vals.length === 1) && (vals[0].valueName !== r.valueName)) {
            return problems.push(r.policy + ': names valueName "' + r.valueName + '" but the definition declares "' + vals[0].valueName + '"');
        }
        if (String(r.value == null ? '' : r.value) === '') { return problems.push(r.policy + ': no recommended value'); }
        const declared = ['0', '1'];
        if (declared.indexOf(String(r.value)) < 0) {
            return problems.push(r.policy + ': recommended value ' + r.value + ' - a firewall switch answers 0/1');
        }
        if (!r.note || String(r.note).length < 20) { problems.push(r.policy + ': carries no own-written note - a recommendation without a reason cannot be reviewed'); }
        ok.push({ rec: r, policy: p });
    });
    (seed.excluded || []).forEach(function (e) {
        const p = byPolicyName[e.policy];
        if (!p) { excludedProblems.push(e.policy + ': excluded, but it is NOT defined in this WindowsFirewall ADMX - the exclusion is stale'); }
        if (!e.reason || String(e.reason).length < 20) { excludedProblems.push(e.policy + ': the exclusion carries no usable reason'); }
    });
    problems.forEach(function (x) { console.log('  ! ' + x); });
    excludedProblems.forEach(function (x) { console.log('  ! ' + x); });
    console.log('recommendations in ' + path.basename(SEED_FILE) + ': ' + (seed.recommend || []).length +
        '   validated: ' + ok.length + '   problems: ' + problems.length + '   exclusions: ' + (seed.excluded || []).length);
    if (problems.length || excludedProblems.length) {
        console.log('FAIL the curated recommendations do not match the Windows Firewall ADMX of this machine - nothing was written.');
        return 1;
    }
    if (has('validate')) {
        console.log('ok --validate: every recommendation resolves, is machine-scope, sits under a writable root and names a value the definition declares.');
        return 0;
    }

    const entries = ok.map(function (v) {
        const p = v.policy, r = v.rec;
        return {
            id: r.policy, policyName: r.policy, valueName: r.valueName || (p.values[0] ? p.values[0].valueName : ''),
            admxFile: p.admxFile, categoryRef: 'WindowsFirewall', key: p.key, root: p.root, scope: p.scope,
            gpType: (p.values[0] && p.values[0].gpType) || 'dword',
            allowedValues: ['0', '1'],
            recommend: String(r.value), group: String(r.group || ''),
            note: String(r.note || ''), caveat: String(r.caveat || '')
        };
    });
    const table = {
        generated: new Date().toISOString().substring(0, 10),
        source: { type: 'gen-firewall-table', admxDir: dir, admlLanguages: (inv.langUsed || []), seed: path.basename(SEED_FILE) },
        coverage: { policies: inv.totals.policies, firewall: fw.length, recommended: entries.length },
        license: String(seed.license || ''),
        entries: entries,
        excluded: (seed.excluded || []).map(function (e) { return { policy: e.policy, reason: e.reason }; })
    };
    fs.writeFileSync(OUT_FILE, JSON.stringify(table, null, 2));
    console.log('written ' + OUT_FILE + ': ' + entries.length + ' recommendation(s), ' + table.excluded.length + ' exclusion(s)');
    return 0;
}

process.exit(main());
