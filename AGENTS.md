# AGENTS.md — MeshCentral Inventory & Vulnerability Scanner Plugin

Guide for AI agents working on this repository. Everything stated here was verified against the running code and
the test suite in `tools/`; trust the code and these notes over assumptions.

Repository: https://github.com/derStephan/meshcentral-inventoryscanner

## Repository layout

```
FLAT layout - required by the MeshCentral web installer: it unpacks the repository ZIP into
<datapath>/plugins/inventoryscanner/ after removing exactly ONE top path element, so the plugin files
MUST stay at repository root (never re-nest them in a folder - that silently breaks the installer).
Sub-folders INSIDE the repository (views/, tools/, lib/) are unpacked as-is and are fine.

  inventoryscanner.js          ENTRY POINT only: identity, file layout, module wiring (299 lines at v6.9.0, and
                               check.js fails above 300 - ONE line left, so the next engine MUST either reuse an
                               existing path member, derive its paths from obj.inventoryDataPath like license.js and
                               syslogs.js do, or shed a line elsewhere first. A new state file costs four lines here
                               (two comment lines plus the two path members) and does not fit any more. v6.9.0 got
                               away with two because lib/byname.js stores no state of its own - it reads the stores
                               of the engines it drives, and a module name in the `modules` list costs no line at all
                               when the line it joins is not yet full.)
  lib/<module>.js              the actual functionality, one module per feature area, see "Architecture" below
  config.json                  plugin manifest: installer metadata (and MeshCentral-side config file)
  cpe-table.json               THE maintained mapping table: downloaded by running servers, edit = no release needed
  views/assessment.handlebars  admin panel SHELL (v5.3.0): head/CSS, two-layer nav, container, the toast
                               (#invFloat), the hover help box (#helpBox) and the IIFE brackets of the inline <script>; every panel and every
                               JS area is a partial included from views/partials/
  views/partials/panels/*.handlebars  one file per panel (assessment, asset, bulk, cpe, deploy, devicelist,
                               license, nvd, settings, swlist, syslog, updates) - included as {{> panels/<name> }}
  views/partials/js/*.handlebars      one file per JS area (asset, bulk, byname, core, cpe, deploy, devicelist, devpicker,
                               devtemplates, filters, findings, grouppolicy, help, infocollection, init, license, locations,
                               nav, netsettings, os, prelude, printers, reset, scan, services, settings, shares,
                               softrestrict, startup, state, swlist, syslog, tasksched, winget) - included
                               INSIDE the shell's IIFE, so the closure and all
                               its helpers stay exactly as they were; each fragment holds complete declarations
                               only and is syntax-checked on its own by tools/check.js
  views/partials/probe.handlebars     the canary that proves partials resolve on a real server (CI asserts its
                               marker in the panel response); renders as an HTML comment only
  views/report.handlebars      printable vulnerability report (overview + one page per location)
  views/deviceReport.handlebars printable device inventory report (host names, one page per location)
tools/                         self-contained verification for agents (no MeshCentral server needed)
  check.js                     node --check on entry+lib/*, wiring (every module attached, no orphan), thin entry,
                               no __dirname in lib/ (obj.pluginDir), inline-script extraction check,
                               JSON validity, render-name match over the WHOLE JS tree,
                               every static help key in the HELP registry - both the markup's data-help="k" and the navigation tree's help: 'k', which renderSubnav turns into data-help at runtime (v5.8.1, widened v5.8.2)
  test-plugin.js               behavioral tests against the real plugin module with mocked MeshCentral
  test-views.js                compiles+renders all three views with Handlebars (needs `npm ci`)
  test-panel.js                EXECUTES the composed panel script in Node's vm against a minimal DOM stub
                               (v6.0.0): proves the panel survives loading, renders every branch of the Manage
                               dialog for a Windows AND a Linux device, explains the branches that do not apply,
                               and drives the shared picker in both modes. No dependencies, no network, no files
  coverage-benchmark.js        read-only mapping audit against the top NVD products by CVE count (run server-side with --nvd <datapath>/nvd)
  gen-license-meta.js          evidence tool for the curated `licenseType` field of cpe-table.json (v5.6.0): reads the
                               winget community manifests (microsoft/winget-pkgs, MIT) through the LOCAL winget client
                               (`winget show --id <id> --exact --locale en-US`) and reports drift between the evidence
                               and the curated value; `--write` refreshes the table, `--json` is machine-readable, and
                               on a machine without winget it prints SKIP and changes nothing. Normalization is an
                               explicit map (NORMALIZE) - an unmapped upstream string is reported, never written.
  gen-privacy-table.js         evidence tool for the Windows privacy layer (v6.9.1, extended v6.10.0, issue #25): reads the
                               Administrative Templates (ADMX/ADML) of a REAL Windows machine and reports which
                               privacy-relevant group policies exist there, with their registry key, value names,
                               value types and the enumerated values that mean enabled/disabled - resolved from the
                               ADML of a language that machine actually has. Same contract as gen-license-meta.js:
                               evidence in, nothing invented, and whatever cannot be resolved is REPORTED rather
                               than guessed. `--json` machine-readable, `--dir` another PolicyDefinitions folder,
                               `--lang` another ADML language, `--winutil <file>` cross-references a pinned
                               winutil config/tweaks.json (whose invalid JSON is repaired HERE, at generation time
                               under review, never at runtime on a server), `--seed <file>` the EDITORIAL half
                               (tools/privacy-recommendations.json) and `--validate` to check it without writing.
                               `--write` joins that seed to the facts just measured and REFUSES TO WRITE if a single
                               recommendation does not resolve, is not machine-scope, sits outside the two writable
                               roots, names no value, or recommends a value the definition does not declare - so a
                               half-right table cannot exist. Prints SKIP and changes nothing without a PolicyDefinitions folder, so
                               CI on Linux is unaffected. Carries a SELF-CHECK: it compares its parsed `<policy>`
                               count against a raw count per file and fails by name instead of reporting a quietly
                               short inventory - the check that found the UTF-16 trap below. Since v6.10.0 it is the
                               generator of the shipped privacy-table.json.
  privacy-recommendations.json the EDITORIAL half of the privacy layer (v6.10.0): 46 recommendations (policy name,
                               the value to write, a group, an own-written note and a caveat where one is due) plus
                               14 policies deliberately NOT recommended, each with its reason. Facts are not in this
                               file - they come from the ADMX at generation time.
  winget-ids.json              the evidence linkage for that tool: `ids` maps a cpe-table row (keyed by its `match`
                               regex, so edition-specific rows get their own package) to a winget package id, and
                               `overrides` lists the rows whose curated value DELIBERATELY differs from the upstream
                               wording, each with its reason (winget's License field names the copyright TERMS, this
                               table answers "does a license have to be bought?"). Not part of `npm test`.
  workdir.js                   shared working-directory policy for every tool here (v5.6.0): `install()` redirects all
                               scratch paths to `INVSCANNER_WORKDIR` when that variable is set (unset = `os.tmpdir()`,
                               which is what CI uses), registers every directory/file the suite creates and removes
                               them on exit. Required by test-plugin.js, test-views.js, check.js and
                               coverage-benchmark.js - without it the suite left its scratch behind (see Testing).
privacy-table.json             the SHIPPED privacy table (v6.10.0): the recommendations joined to the facts that
                               tools/gen-privacy-table.js measured in a real machine's Administrative Templates -
                               key, value name, value type and the enumerated values a definition declares. Read-only
                               at runtime and regenerated on a Windows machine, never edited by the plugin. Carries NO
                               display names: those belong to each device's own language and are resolved there.
README.md                      user-facing documentation
CONTRIBUTING.md                the maintenance process of the three curated tables, each with its own release
                               rule: cpe-table.json and license-table.json are re-downloaded by running servers
                               (a PR on the file alone, no version bump), privacy-table.json ships inside the
                               plugin and is NEVER re-downloaded (a release is needed) - since v6.10.1 it also
                               documents how the privacy recommendations are maintained, what
                               tools/gen-privacy-table.js refuses, what no tool can check (the MEANING of a
                               value), and that the same rules bind a maintainer who is an AI agent
SECURITY.md                    the security model per engine, including what each one deliberately refuses
HISTORY.md                     the per-release internal detail log (one entry per version, oldest first; carved
                               out of AGENTS.md in v6.5.0 so this guide stays readable in one pass). NOT the
                               user-facing changelog - that is the commit messages (see changelogUrl)
package.json                   repo metadata; `npm test` runs tools/check.js + tools/test-plugin.js + tools/test-views.js
package-lock.json              committed on purpose: pins the dev dependency tree (handlebars) so `npm ci` gives every
                               contributor the same, audited versions; the plugin itself has NO runtime dependencies
.gitignore                     node_modules/ (would otherwise be shipped to every server by the ZIP installer),
                               npm debug logs, root /*.txt and /*.csv support dumps
```

## Architecture: the lib/ modules (v3.5.1)

Until v3.5.0 everything lived in one 6,000-line `inventoryscanner.js`. It is now split by
**functionality** into `lib/`, one concern per file (roughly 100-650 lines each), with the entry file reduced
to wiring. No behaviour, no route, no data shape changed - the split is purely structural.

**The pattern (attach/mixin, deliberately not `module.exports = {fn}`):** every module exports
`attach(obj)` and assigns its functions, constants and mutable state onto the shared per-instance
`obj`. The entry calls them in order:

```js
module.exports.inventoryscanner = function (parent) {
    var obj = {};                     // identity, paths, generations  (entry file)
    modules.forEach(function (name) { // ['lifecycle','settings',...]  (entry file, in load order)
        require(path.join(obj.pluginDir, 'lib', name + '.js')).attach(obj);
    });
    return obj;
};
```

Consequences an agent must respect:

- **Cross-module calls are always `obj.name(...)`.** Never cache another module's member in a local
  (`var f = obj.searchCves`): the test suite replaces members such as `obj.scanDeviceSoftware`,
  `obj.scanDeviceOs`, `obj.saveAssessments`, `obj.saveCustomCpe` at runtime and that only works while
  every call site reads the member off `obj` at call time.
- **State lives on `obj`, read at call time.** A module must not keep module-level `var`s - module
  files are cached per process and shared by ALL instances, so module-level state would leak across
  plugin instances (and survive a hot reload). `tools/test-plugin.js` asserts that no lib file declares
  a local at the top of its `attach` body (4-space indented `var`/`let`/`const`); top-level `require`s at
  column 0 are allowed (they hold no state). `tools/check.js` does NOT check this.
- **`obj.pluginDir` - not `__dirname`.** Inside `lib/`, `__dirname` is the `lib` folder. The entry sets
  `obj.pluginDir = __dirname` (the plugin root) and everything file-related (`config.json` version read,
  `cpe-table.json` fallback, the hot-swap `require()`) resolves against it. `node tools/check.js` fails
  on any `__dirname` inside `lib/`.
- **The only `__dirname` user allowed is `inventoryscanner.js` itself**, and `MODULE_CODE_VERSION` is
  read there once at module load (the hot-swap check depends on it - see "Plugin upgrade path").
- **Attach order is wiring, not logic.** Nothing is called at attach time (the factory body of every
  module contains only assignments), so the order in `modules` only documents layering: lifecycle →
  settings/assessments → data (nvd, nvdindex, cpetable, matching, oslifecycle, osscan, inventory) →
  collectors/engines (collector, scheduling, winget, winget-handlers, osupdate, swstore, swdeploy,
  swdeploy-handlers) → output (reports, csv, nodes) → routes → browser.
- **ONE collection, many consumers (v5.1.0 - a hard rule).** A device's inventory is collected in exactly
  one place: `obj.fetchNodeSoftware(node, cb)` returns the raw software rows (plugin store AND sysinfo doc)
  and `obj.collectNodeInventory(node, cb)` returns the whole canonical record - identity, `hardwareSummary`,
  the raw rows, the output projection (`softwareProjection`), the per-software scan rows, the FULL findings
  list (software CVEs + OS CVEs + `WINDOWS-UPDATES` + `OS-EOL`) and the counts. **Never** re-implement that
  chain (`fetchSysinfo` → `getStoredSoftware` → `scanNodeSoftware` → OS findings) in a consumer, and
  **never** hand the matcher a reduced projection of the rows: `isDistroPackage`/`isDistroMaintained` read
  `location`/`installLocation`, so projecting before scanning silently turns distribution packages into
  false-positive CVEs. Consumers are `csv.js` (all three exports), `reports.js` (both scan paths),
  `fleetindex.js` (browser lists) and `assetmgmt.js` (the push); `license.js` uses `fetchNodeSoftware` for
  its rule matching. This is what makes the browser, the CSV and the push show the SAME device facts -
  `tools/test-plugin.js` pins it with the "1:1" assertions (same finding ids in CSV, report, fleet index and
  push payload; same program list; same hardware serial/CPU).
- **Functions that were local helpers are now members too** (`obj.formatCsvField`, `obj.csvCellCompare`, `obj.csvRowCompare`, `obj.pacedEach`, `obj.timestamp`,
  `obj.parseMeshIds`, `obj.isFindingId`, `obj.boolSetting`, `obj.safeNodeDir`, `obj.fetchSysinfo`,
  `obj.httpGetToFile`, `obj.winRelNum`, `obj.ubuRelNum`, `obj.MAX_TIMEOUT_MS`) - same reason: they are
  used from several modules. Keep new shared helpers on `obj` as well.
- **`lib/browser.js` is special:** its three `obj.exports` members (`inventoryCsv`, `openAssessment`,
  `onWebUIStartupEnd`) are serialized into the browser and must not contain a single `obj.` reference;
  `uiCustomEvent` in the same file is server-side and may. The existing test asserts the invariant.

**Module ownership** (`grep` the entry's `modules` list for the current order):

| File | Owns (functions/state of that area) |
|---|---|
| `lib/lifecycle.js` | `server_startup` (incl. the code hot-swap), `fixOwnPluginUrl`, `upgradeTreeReady` (since v5.3.0 also requires every REFERENCED handlebars partial to exist and be non-empty - the installer unpacks alphabetically with `views/` last, and an unresolved partial is a render error), `checkAndRepairNvdTimer` (v5.2.0: REPORTS a stale feed + notifies admins, arms no timer itself - the due-aware `scheduleUpdate()` from `server_startup` does that once) |
| `lib/settings.js` | `effectiveSectionConfig`, the `scanner-settings.json` overlay, `rescheduleAll` (v5.2.0: also re-arms the NVD feed timer and the license schedule - the generation bump invalidates them), `get/save/revert_setting` handlers |
| `lib/assessments.js` | `assessments` store, `getMeshAssessment`, `save_assessment` / `flag_false_positive` / `unflag_false_positive` handlers, `isFindingId` |
| `lib/nvd.js` | feed download + `.meta` check, `runNvdUpdate` (`nvdUpdateRunning` guard), `ensureNvdData`, `scheduleUpdate` (**due-aware since v5.2.0**: the delay is measured from `lastUpdate`, a stale/missing feed runs after `NVD_MIN_DELAY_MS` (60 s) and a FAILED run retries after `NVD_RETRY_MS` (6 h) - never a tight loop against the rate-limited NVD), feed loading, `nvdLog`, NVD log tailing |
| `lib/nvdindex.js` | `processNvdData`, `productIndex`/`cpeProductTokens`/`cpeVendorTokens`/`allCves`, `compareCpeVersions`, `normalizeCveVersion`, `defMatches`, `searchCves*`, the `anyCveMaxAgeYears` age rule |
| `lib/cpetable.js` | maintained table apply/fetch/cache (`cpe-table.json` - the ONLY curated copy since v4.2.0, the old in-code seed is gone), custom UI entries, `isSafeTableRegex`, `sanitizeLicenseType` (v5.6.0: the optional `licenseType` annotation of a row - SPDX id or Proprietary/Freeware/Freeware (non-commercial), capped at 80, charset-restricted, NEVER lowercased, dropped when unusable so a bad annotation cannot cost CVE coverage), the CPE handlers |
| `lib/matching.js` | `classifySoftware`, `matchTableEntry`, `licenseTypeFor` (v5.6.0: the curated license annotation of a display name - custom row first, then the table, `''` when nothing matches; deliberately NOT derived from the auto token matcher, which proves a CPE product and says nothing about licensing), `guessDriverFirmware`, `cpeTokenize`, `autoMatchProductTokens`, publisher→vendor evidence, `scanDeviceSoftware` |
| `lib/oslifecycle.js` | endoflife.date cache + sanitizer, `osReleaseOf`, `osSupportState`, `isDistroPackage`/`isDistroMaintained`, `osEolFinding` |
| `lib/osscan.js` | `OS_CPE_TABLE`, `mapOsToCpe`, `windowsOsTarget`, `searchOsCves`, `scanDeviceOs` |
| `lib/inventory.js` | stored software/patch maps, `pruneSuperseded` (+ `pruneNameKey`/`pruneArchSig`/`pruneNameToken`), `getStoredSoftware`, `getWindowsUpdates` |
| `lib/collector.js` | agent software/`winupdates` requests, `installRouteHook`, `onAgentResponse` reply ownership, per-node JSON cache, collection schedule, `hook_agentCoreIsStable` |
| `lib/scheduling.js` | `scannerConfig`, `runScheduledScans`, `notifyAdmins`, `scheduleScans`, `load/saveScans`, `SEVERITY_RANK`, `longTimeout` |
| `lib/winget.js` | `wgBuildScript`/`wgTransport`/queue/pump/watchdogs, results+log persistence, `wgNodeDue`/`wgSweepOnce`/`scheduleWingetUpdates`, `psSafeDirLines` (the ACL-protected device folder, extracted in v5.9.0 so an engine can write a file there WITHOUT starting a transcript) + `psTranscriptLines`, `wingetConfig`, and the SHARED answer codec every engine uses: `wgPayloadFromText` (plain JSON), `wgPayloadFromTextB64` (base64 of the UTF-8 JSON, plain JSON still accepted), `wgAnswerPs`/`wgAnswerPsInline`/`wgAnswerSh` (v5.8.1 - one definition of an answer line per shell, see "Answer transport"), and since v8.0.0 (issue #28) the ANSWER GATE: one schema per marker of the top-level fields an engine reads (obj.WG_ANSWER_SCHEMA), enforced inside obj.wgPayloadFromTextB64 - a field not on the list is DROPPED and counted, prototype-trap keys (__proto__/constructor/prototype) are removed anywhere inside an answer, strings/arrays/depth are bounded (obj.WG_GATE_BOUNDS), and five refusals within 24 h put a device on hold for 24 h (obj.wgHold, answer-gate.json/log under the data folder, obj.wgHoldRelease for the admin button) - the hold is consulted ONLY by the automatic sweeps (information collection, logs, licenses, the winget connect queue, the collector hooks, the gpupdate timer), never by a route an admin pressed |
| `lib/winget-handlers.js` | `wg_get_config`, `wg_save_config`, `wg_toggle_exclude` + `wg_toggle_ignore` (v5.4.0: the atomic single-key routes - see the "never save a whole config form from another view" rule), `wg_run`, `wg_status`, `wg_programs` handlers |
| `lib/osupdate.js` | OS batch engine: `osBuildWindowsScript`, `osBuildLinuxScript`, `osLinuxTransport`, targeting/`osUpgradeInfo`/`osUrgency`, `os_run` + `os_status` handlers |
| `lib/devreset.js` | per-device Windows PC reset (v4.5.0, one of the TWO rebooting features - the other is `lib/devreboot.js`): `devBuildProbeScript`/`devBuildResetScript`, `devDispatch`, `devModeAllowed`/`devProbeFresh`/`devBitlockerState` gates, `devHandleResponse`/`devResetTimeout`, `dr_status`/`dr_probe`/`dr_reset` handlers, `device-reset.json` + `device-reset.log` |
| `lib/wutroubleshoot.js` | per-device Windows Update troubleshooter (v4.6.0): `wuBuildDiagnoseScript`/`wuBuildRepairScript`/`wuHead`, `wuDispatch`, `wuHandleResponse`/`wuTimeout`, reboot-state reporting, `wu_diag`/`wu_repair` handlers, `wu-troubleshoot.json` + `wu-troubleshoot.log` |
| `lib/devreboot.js` | per-device force restart + user notice (v4.7.0): `rbBuild*Script`/`rbBuildScript`/`rbProbeLines`/`rbCleanMessage`/`rbB64`, `rbDispatch`, `rbHandleResponse`/`rbTimeout`, `reboot_now`/`reboot_notify` handlers, `device-reboot.json` + `device-reboot.log` |
| `lib/license.js` | license keys/info in the software CSV (v4.8.0): curated `license-table.json` + remote fetch + custom rules (`applyLicenseTableText`/`sanitizeLicenseRules`/`licenseRulesForApp`), read-only `licenseBuildScript`, `licenseAppRules(rows)` (since v5.1.0 fed by `obj.fetchNodeSoftware`, so a program that only exists in the sysinfo doc is matched too - it used to see fewer programs than the CSV listed), `licDispatch`/`licHandleResponse`/`licTimeout`, `licSweepOnce` (one pass over all online Windows devices - used by BOTH the `all=true` route and the scheduler, v5.2.0), `scheduleLicenseCollection` (only when the master switch is on AND `licenseCollectIntervalHours` > 0; default 0 = on demand only), per-node `data/<node>/license.json`, `lic_status`/`lic_collect`/`get_license_table`/`add_license`/`remove_license`, `license-collection.log`. Since v5.5.0 (issue #10) rules may carry `perUser:true` (registry path written `HKCU:\...` read from every ALREADY-LOADED hive `Registry::HKEY_USERS\<SID>`; file path with a `{{profile}}` placeholder per profile dir) and ONE `*` wildcard (registry subkey segment enumerated, <=20 matches; file leaf pattern, <=5 files); users come read-only from ProfileList, capped at `LIC_MAX_USERS` (20); offline hives are NEVER loaded (`reg load`/`LoadKey` are rejected by the script-shape test); answer items carry `user`; `licenseMapForNode` is FIRST-OK-WINS (the old last-wins let a failing rule mask a found value) and puts the user into the source string (`registry (user: alice)`) for the CSV. Since v5.6.0 the `SoftwareLicensingProduct` read also returns the license TYPE and activation state of every Microsoft license (`Name`/`LicenseFamily` edition, `ProductKeyChannel`, `LicenseStatus`, `GracePeriodRemaining`, `EvaluationEndDate`, `ApplicationID`), translated server-side by `MS_LICENSE_STATUS`/`msLicenseStatusText`/`msLicenseChannelType` and counted by `msLicenseSummary` (a MISSING status counts as `unknown`, never as a violation); still only the last five characters of a key - no `DigitalProductId` decode, no `OA3xOriginalProductKey`, no `slmgr` (pinned by a test) |
| `lib/localusers.js` | local users & profiles on Windows/Linux devices (issue #11, v5.7.0): read-only listing (`lu_list`/`lu_get`) of local accounts with the admin flag (Administrators group resolved through SID `S-1-5-32-544`, so a localized group name cannot break it; one level of local-group nesting expanded) and of every non-special user profile (`Win32_UserProfile` on Windows, `/home/*` + `/root` by owner uid on Linux, `orphan` = no LOCAL account for that SID - on a domain member that is often a domain profile, say so in the UI); mutations (`lu_apply`) as a DATA-ONLY op list validated by `luSanitizeOp`/`luSanitizeOps` (add/setpw/enable/disable/rename/delete/deleteprofile - no command text can reach a device); fleet password set (`lu_setpw`, one run per online device, builtin resolved ON the device via RID 500 / uid 0 so a renamed built-in admin is still hit); profile deletion (`lu_delprofiles`) only with the device name typed and only for SIDs a previous listing reported. Device-side lockout guards (never the last enabled administrator, never disable/delete/rename of the built-in admin, never a loaded or special profile) are IN THE SCRIPTS, not only server-side. Since v8.1.0 (issue #31) the engine also owns GROUP MEMBERSHIP: the routes `lg_list` (a groups read: every local group with its members as SIDs, every local account as an add candidate, the SID the agent runs as - Windows only, run kind `groups`, lowered priority) and `lg_apply` (add/remove a member SID in a group SID, the typed device name required) live in the same session family (`invscanner-lu-`), the same marker and the same store file; the sanitizer validates against the stored listing (the listing is the contract: the group must be one it reported, a remove must name a member it saw, an add a member that exists somewhere it reported), and the device re-checks the three guards itself - the agent's own account is never touched, the built-in administrator's membership is never changed, and removing the last enabled administrator from the Administrators group (no other enabled user, domain account or nested group remains) is refused. The answer gate's schema for the local-users marker carries the new fields (`groups`, `agentSid`). Sessions `invscanner-lu-` on the shared hook; `luPending` in every pump and dispatch; **no transcript on the device** (it would contain the password) and the password is never stored/logged/returned; state `local-users.json`, log `local-users.log` (op kinds + outcomes only). No switch, no interval, no sweep - nothing runs automatically. **UI since v5.8.2: this engine has no page of its own** (the old `Devices > Local users` panel was prose plus a log) - `lu_status` joins the device-list merge (*Users* column), the Details dialog does everything for one device (`lu_get` to render, `lu_list` to re-read, `lu_apply` for the ops, `lu_delprofiles` for the ticked profiles), the batch row uses `lu_list` and the password form uses `lu_setpw`, and the log is a button at the bottom of the device list (`get_log type users`). The routes and their gates are unchanged. |
| `lib/syslogs.js` | logs & events for troubleshooting (issue #14, v5.8.0): READ-ONLY collection of Error+Warning events (`Get-WinEvent -FilterHashtable` over System/Application/Setup/`Microsoft-Windows-WindowsUpdateClient/Operational`, last `SY_MAX_AGE_DAYS`=14 days, capped `SY_MAX_EVENTS`=400; Linux journalctl `-p warning` else the error/warning lines of /var/log/syslog|messages) plus up to `syslogMaxCustomFiles` admin-configured log files PER DEVICE (default `SY_MAX_CUSTOM_FILES`=12, allowed 1..50 - a SERVER setting since v5.8.1, read through `syConfig().maxCustomFiles`; `sySanitizePaths(list, cap)`: absolute, no wildcard/shell chars, capped - per device on purpose so one machine's paths never ship to every server; loading the stored file passes the HARD maximum so a lowered setting only pauses the surplus paths, `syDispatch` sends the first N). The answer line is base64 of its UTF-8 JSON (`obj.wgAnswerPs`/`obj.wgAnswerSh`, v5.8.1) because event messages carry non-ASCII text, and the file-derived lines are additionally capped by `SY_MAX_FILE_EVENTS`. Stored per node in `data/<node>/syslog.json` (`syInventory`), searched server-side by `sySearch` (text/level/source/scope all|mesh|node, capped `SY_MAX_SEARCH`) and correlated by `syCorrelate` (source+id+level+`syShape` message shape, digits→#, groups with >1 device - a hint, not a diagnosis). Level words are derived from the event NUMBER, never `LevelDisplayName` (localized). Sessions `invscanner-sy-`, marker `@@INVSYL@@`, `syPending` in every pump/dispatch; optional schedule `syslogCollectIntervalHours` (default 0) via `sySweepOnce`/`syScheduleCollection`; routes `sy_status`/`sy_collect`/`sy_get`/`sy_search`/`sy_correlate`/`sy_custom_get`/`sy_custom_save`; log `syslog-collection.log` (counts only - event text can carry names/paths and is never logged). NO transcript on the device is not needed here (nothing secret is embedded), but the engine is read-only so it also never mutates. |
| `lib/netsettings.js` | local network configuration of a device (issue #12, v5.9.0): READ-ONLY listing (`net_list`/`net_get`) of adapters (state, MAC, DHCP flag, which one carries the default route), addresses with prefix, DNS servers, the routing table and the stored WLAN profiles (Windows `Get-NetAdapter`/`Get-NetIPAddress`/`Get-DnsClientServerAddress`/`Get-NetRoute` plus the Wlansvc registry XML; Linux `/sys/class/net`, `ip -o`, resolv.conf/resolvectl, `nmcli`), and mutations (`net_apply`) as a DATA-ONLY op list validated by `netSanitizeOp`/`netSanitizeOps` (setdns/setip/setdhcp/addroute/delroute/addwifi/delwifi/connectwifi/disconnectwifi - no command text can reach a device). Connectivity-losing ops need the typed device name AND a risk acknowledgement (both re-checked server-side), and the DEVICE refuses again when the target interface carries the default route or the default route itself is touched. The WLAN profile XML is built server-side (`netWifiProfileXml`), written into the ACL-protected folder (`obj.psSafeDirLines`), used once and deleted; a run carrying a passphrase writes NO transcript. Profiles are never exported (`netsh wlan export` and `show profile ... key=clear` both disclose the key - neither string exists in the module, asserted). Sessions `invscanner-net-`, marker `@@INVNET@@`, `netPending` in every pump and dispatch, state `network-settings.json`, log `network-settings.log` (operation kinds, confirmations and counts - never an address, route, SSID or key). Linux: changes need NetworkManager, `ip route` changes are reported as non-persistent, and a WLAN passphrase is REFUSED because nmcli would expose it in the process list. No switch, no interval, no sweep - reading can be batched, changing never. |
| `lib/tasksched.js` | scheduled tasks & cron jobs on a device (issue #13, v5.10.0): READ-ONLY listing (`tsk_list`/`tsk_get`) of the Windows Task Scheduler (`Get-ScheduledTask` + `Get-ScheduledTaskInfo`; state, first action, trigger kinds from the locale-independent CIM class name, principal, last/next run, last result, missed runs, `\Microsoft\` flagged as protected, own tasks sorted first, `total` reported so the 200-task cap is visible) and of Linux cron (`/etc/cron.d`, `/etc/crontab`, both user-crontab spool layouts) plus the systemd timers; mutations (`tsk_apply`) as a DATA-ONLY op list validated by `tskSanitizeOp`/`tskSanitizeOps` (enable/disable/delete/run/create/change - the ONE engine where a caller-supplied command is deliberately accepted, capped at 300/500 characters, stripped of control characters, and used as a cmdlet parameter or cron-file value, never as script text). Windows: `Register/Set/Unregister/Enable/Disable/Start-ScheduledTask`, triggers built from a closed vocabulary (`New-ScheduledTaskTrigger`), run-as SYSTEM or a named account with an **S4U logon - no password is ever asked for, stored or sent** (asserted). Linux: writes ONLY `/etc/cron.d/<name>` (root:root 0644, existing name refused, `%` escaped, name re-validated on the device), disable/enable by renaming to `.disabled` (cron ignores dotted names), delete by removing that file; `/etc/crontab`, user crontabs and systemd timers stay read-only and `run` is refused with a reason. **Operating-system tasks under `\Microsoft\` are refused for every mutation - server-side from the stored listing (`tskProtectedTarget`) AND again in the device script.** Create/change/delete/run need the typed device name (re-checked server-side). Sessions `invscanner-tsk-`, marker `@@INVTSK@@`, `tskPending` in every pump and dispatch, state `scheduled-tasks.json`, log `scheduled-tasks.log` (operation, task name, actor, confirmation - NEVER the command line, which can carry a token). Client transcript `invscanner-tasksched.log` via `psTranscriptLines`. No switch, no interval, no sweep. |
| `lib/startup.js` | startup programs of a device (issue #15, v6.1.0): READ-ONLY listing (`sta_list`/`sta_get`) of everything that starts on its own - Windows machine Run key, its 32-bit `WOW6432Node` twin, both RunOnce keys, the all-users Startup folder and the same four places of every LOADED user hive (`Registry::HKEY_USERS\<SID>`, a hive is NEVER mounted), each with the enabled/disabled state Windows keeps in `Explorer\StartupApproved\{Run,Run32,StartupFolder}`; Linux the XDG autostart `.desktop` files (a user's own `~/.config/autostart` editable, `/etc/xdg/autostart` read-only because it belongs to a package). Mutations (`sta_apply`) are the REVERSIBLE PAIR ONLY - enable and disable, as a DATA-ONLY op list validated by `staSanitizeOp`/`staSanitizeOps`: Windows writes the same 12-byte StartupApproved value Task Manager writes (byte 0 = 2 enabled / 3 disabled + a FILETIME), into the SAME subkey the listing found it in (`appr`, so a 32-bit entry is never written into `Run`); Linux sets or removes `Hidden=true`, rewriting the file through a redirect so a root run cannot take the file's ownership from the user. NO delete (a vendor entry could not be restored) and NO create (that is a scheduled task with an at-logon trigger). The device re-checks that the entry exists, refuses a RunOnce entry and an unloaded hive; the server refuses an entry the stored listing does not contain, and a wrong bitness claim too. **Measured state bytes on a real Windows 11 build 26300: `0x02` enabled, `0x03` disabled, `0x04` ALSO enabled** (the HKLM `SecurityHealth` entry carries it while its process runs) - so only `0x03` counts as disabled and any other byte is reported together with its raw value. No typed device name (nothing is destroyed), no switch, no interval, no sweep. Sessions `invscanner-sta-`, marker `@@INVSTA@@`, `staPending` in every pump and dispatch, state `startup-programs.json`, log `startup-programs.log` (operation, entry name, actor and counts - never a command line), client transcript `invscanner-startup.log` via `psTranscriptLines`. |
| `lib/services.js` | services of a device (issue #16, v6.2.0): READ-ONLY listing (`svc_list`/`svc_get`) of every service - Windows `Win32_Service` (name, display name, state, start mode incl. the delayed-automatic flag, account, binary path, description, pid, exit code, dependent count) and Linux the systemd service units (`systemctl list-units` joined with `list-unit-files`: runtime state, enablement, description, and whether the unit file is the administrator's own). Mutations (`svc_apply`) as a DATA-ONLY op list validated by `svcSanitizeOp`/`svcSanitizeOps`: start, stop, restart, enable, disable, change, create - **no delete**, because a service registration this plugin removed could not be restored (account, dependencies and recovery actions are not all recoverable from a listing). Windows writes through `Set-Service`/`Start-Service`/`Stop-Service`/`Restart-Service`/`New-Service` and `sc.exe` for the delayed-automatic flag and the binary path (measured: `sc.exe` REJECTS option and value in one argv, so every argument is its own argv element - which also makes injection impossible); Linux writes a unit file ONLY into `/etc/systemd/system` (a package unit is refused, a distribution update would undo the edit) plus `systemctl daemon-reload`. **THREE refusals, each checked server-side AND again on the device:** the service that runs the agent (stopping it would cut the only way back - detected by walking the script's own process ancestry and comparing process ids and normalized binary paths), a service whose configuration Windows will not show (`StartMode = Unknown`, measured on four services), and a `create` for a name that already exists. Kernel drivers (`Win32_SystemDriver`, the Boot/System start types) are deliberately NOT listed. No credential is ever handled: a new service runs as LocalSystem, and changing the logon account is not offered because it needs a password. Stop/restart/disable/change/create need the typed device name (re-checked server-side); start and enable need a plain confirmation. Sessions `invscanner-svc-`, marker `@@INVSVC@@`, `svcPending` in every pump and dispatch, state `services.json`, log `services.log` (operation, service name, actor, confirmation - never a binary path or a description), client transcript `invscanner-services.log`. No switch, no interval, no sweep. |
| `lib/shares.js` | shared folders of a device (issue #17, v6.3.0): READ-ONLY listing (`sh_list`/`sh_get`) of what a device shares - Windows `Get-SmbShare` (with `Win32_Share` as the fallback) and its `SecurityDescriptor` parsed by `RawSecurityDescriptor`, the folder's own NTFS ACL via `Get-Acl`, whether the folder still exists, `Get-SmbOpenFile` for who has files open, and the persisted network drives of every LOADED hive (`Registry::HKEY_USERS\<sid>\Network`, a hive is never mounted); Linux the Samba sections from `testparm -s` (the RUNNING configuration, so a registry backend is read correctly too) and the NFS exports from `exportfs -v` with `/var/lib/nfs/etab` as the fallback, each marked with the file that defines it. Mutations (`sh_apply`) as a DATA-ONLY op list validated by `shSanitizeOp`/`shSanitizeOps`: create, change, delete, grant, revoke, block, unblock - **share permissions only**: no script this engine builds contains `Set-Acl`, `icacls`, `setfacl` or a recursive `chmod`/`chown` (asserted), so the folder's own permissions stay read-only. **Identity is ALWAYS the SID** the listing reported; nothing in the module ever turns a name into a SID (measured: 42 s and then a failure on a German domain member, while SID→name answers in 0-8 ms), and the name lookup is bounded by a well-known SID table (every entry measured), a 10 s budget (`SH_NAME_BUDGET_MS`) and two never-asked SID families (`shSidNeverTranslate`: app containers with a SID history - measured at 42 s - and integrity labels). Windows writes through the seven `*-SmbShare*` cmdlets with hashtable splatting and mandatory `-Force`; Linux writes ONLY `/etc/exports.d/invscanner-<name>.exports` (root:root 0644, name re-validated on the device) plus `exportfs -r`, never `/etc/exports`. **Refusals, each checked server-side AND again on the device:** the built-in administrative shares (`C$`, `ADMIN$`, `IPC$`), a clustered share, a Samba share (its `smb.conf` is never rewritten), an NFS export another file defines, a `create` for an existing name, a missing folder, and an identity with no entry in that share. Delete IS offered (a share is name+path+description+permissions, all captured by one read, so the result names what to create again; folder and data are never touched). Create/change/delete/grant need the typed device name (re-checked server-side); revoke/block/unblock need a plain confirmation. Whether the agent may write at all is MEASURED (`IsInRole(Administrator)`, 110 ms; `id -u` on Linux) and reported as `admin`/`runAs`, and the gate sits AT the write (`$invMustWrite` / `inv_must_write`) so a run without rights still gets every structural refusal. Sessions `invscanner-sh-`, marker `@@INVSHR@@`, `shPending` in every pump and dispatch, state `shared-folders.json`, log `shared-folders.log` (operation, share name, actor, confirmation - never a folder path, an account name or a SID), client transcript `invscanner-shares.log`, watchdog `SH_TIMEOUT_MS` for a listing and `shApplyTimeoutMs(ops)` for a run. No switch, no interval, no sweep. |
| `lib/grouppolicy.js` | group policies of a WINDOWS device (issue #20, v6.4.0): READ-ONLY listing (`gp_list`/`gp_get`) of every value under the two group-policy roots of HKLM and HKCU with its registry kind, joined to the policy definition of that device which declares it (`C:\Windows\PolicyDefinitions`: 224 ADMX files, 3560 definitions, 351 ms to index - measured), plus the local `Registry.pol`/`gpt.ini`, the domain membership and the last policy processing from the event log (reported as unreadable when it is, never as "never applied"). Two SLOW runs of their own: `gp_gpo` (`gpresult /x /scope:computer` into the ACL-protected folder, parsed by local element names and deleted again - 45-84 s measured) and `gp_update` (`gpupdate /force`, 75 s measured, its localized text reported verbatim and never parsed, the pending reboot read from the two standard registry keys). `gp_admx` searches the device's own definitions (name, display name resolved from the ADML of a language folder that EXISTS there, key, value names, and for booleans/enums the values that mean enabled or disabled) - that is where the form's suggestions come from, so nothing is curated on the server. **v6.10.1** added a third mode beside the free-text search and the v6.10.0 batched names: `gpCleanAdmxCategories` + a `categories` argument filter by CATEGORY REFERENCE (match order names -> categories -> query, so an existing search or batch behaves exactly as before), a category run uses the WIDE `GP_MAX_ADMX_NAMES` hit cap instead of `GP_MAX_ADMX_HITS` because one category holds more policies than a search should return, the answer says what was asked (`askedCategories`, stored as `admxAskedCategories`) so a browse cannot be mistaken for an availability check, and it fixed a defect that dated from v6.4.0 - a SEARCH hit read the element-level `valueName` for its options but never appended it to `valueNames`, so every policy whose value name lives in `<elements>` instead of on `<policy>` answered an empty list (measured live: `AllowTelemetry` and the whole `LetAppsAccess*` family, i.e. exactly the privacy policies; `gp_list` was unaffected because the listing join always did both). Mutations (`gp_apply`) are a DATA-ONLY op list validated by `gpSanitizeOp`/`gpSanitizeOps`: **set and remove only** - a value is written or deleted, a key is created when needed and never removed. The writable roots are `SOFTWARE\Policies` and `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies` (3514 of the 3560 definitions; the other 46 - services, drivers, EventLog, shell - are refused with the reason) and are re-checked ON the device. Every result names the previous kind and value so a change can be undone, and repeats that a domain policy overwrites a local value. `gpupdate /force` is the one action that needs no typed name (it writes no value of its own). **Both writes exist per device AND in bulk**: `gp_bulk_apply` pushes ONE definition to every selected online Windows device (explicit `riskAck`, the `lu_setpw` pattern) and `gp_bulk_update` runs gpupdate on each; offline, non-Windows and busy devices are reported as skipped, never queued. Sessions `invscanner-gp-`, marker `@@INVGP@@`, `gpPending` in every pump and dispatch, state `group-policies.json`, log `group-policies.log` (run kind, value NAME, actor - never a value, a path or a search text), client transcript `invscanner-grouppolicy.log`, watchdogs `GP_TIMEOUT_MS` (3 min) and `GP_SLOW_TIMEOUT_MS` (10 min) by run kind. Linux is refused with the reason - there is no group policy outside Windows. No switch, no interval, no sweep. **v7.3.31-v7.3.33 (current state of the policy editor):** the category read stores every policy under ITS OWN ADMX category (`parentCategory`), never under the category that was asked for (v7.3.31). A `User Configuration` value is written into the user part of the local group policy, `%SystemRoot%\System32\GroupPolicy\User\Registry.pol`, the file the Windows Group Policy Editor writes; it applies to every user at the next logon or refresh, and NO account is chosen (v7.3.33). The writer (`gpRegPolUserScript` / `gpRegPolWriteLines`) backs the file up, reads back what it wrote, checks the length and the `PReg` signature, restores the backup on failure, and never overwrites a file without that signature. The old per-account writer (`gpBuildUserApplyScript`, `hiveMountLines`, route `gp_user_apply`) is REMOVED - no user hive is ever mounted. Measured against copies of a real Windows 11 file only; the write on a device is not yet measured. Every read answer of this engine travels through the file answer transport since v7.3.50 (manifest + chunk pull), because the values listing of a managed device is several hundred KB and one message that size never arrived intact (measured in the field); a failed pull keeps the values of the last good listing and names the reason. Since v8.0.0 (issue #28) the engine carries the FLEET-WRITE BOUNDARY: a server-side blocklist (obj.GP_BLOCKLIST, gpBlockHit/gpBlockReason) refuses every SET of a setting that hands the machine to an attacker (AlwaysInstallElevated, UAC off, Defender off) - device-sourced or admin-typed, per device or fleet - while REMOVE is always allowed; and gpBuildApplyScript refuses a blocked op as its last line (it answers a refusal result and never touches the registry). Since v8.2.0 (issue #32) the engine also reads the ADVANCED AUDIT POLICY (`gp_audit`, run kind `audit`, lowered priority): `auditpol /get /category:*` answers the nine audit categories with their subcategories, parsed by STRUCTURE (first line = header, column-0 line = category, indented line = subcategory, the setting follows the padding) so a localized Windows cannot break it; stored as `audit` in the record, read-only - the write direction is not built. The machine apply (v7.3.51) also syncs the MACHINE local policy file: a value that gpedit.msc once wrote into Machine\Registry.pol is re-written from it at every policy refresh, so removing only the registry value did not stick (measured in the field: "Not configured" on NoDesktop was undone by the next refresh, and the device's 172-byte file holds exactly one entry whose byte arithmetic matches that value). The sync (gpRegPolSyncPsLines, shared with the test suite) drops the file entry on a remove and replaces it on a set - ONLY when the file really holds the value, so a plugin-authored value behaves exactly as before; it never touches a file without the PReg header, backs the file up and restores the backup when the read-back check fails. |
| `lib/softrestrict.js` | software restriction policies and AppLocker of a WINDOWS device (issue #21, v6.5.0): READ-ONLY listing (`sr_list`/`sr_get`) of the SRP root (`DefaultLevel`, `PolicyScope`, `TransparentEnabled`, `authenticodeEnabled`, `ExecutableTypes`) and every rule under `<level>\Paths` and `<level>\Hashes` (ItemData, Description, SaferFlags, the FILETIME `LastModified`, and for a hash rule FriendlyName/ItemSize/HashAlg plus its `SHA256` SUBKEY), the AppLocker policy read TWICE - `-Effective` (works without rights, 113 ms) and `-Local` (throws `E_ACCESSDENIED` for a standard account) - with its rules, per-collection enforcement modes, the AppID service under both its names (`AppID`/`AppIDSvc`) and the enforcement event logs verbatim. `sr_test` asks the device whether given programs would run: the AppLocker verdict from `Test-AppLockerPolicy` (authoritative - the same code path Windows uses) and the SRP verdict COMPUTED from its rules (an indication, and labelled as one). Mutations (`sr_apply`) are a DATA-ONLY op list validated by `srSanitizeOp`/`srSanitizeOps` with TEN operations: `srp_default`, `srp_add_path`, `srp_add_hash`, `srp_del`, `srp_flag`, `al_add_path`, `al_add_publisher`, `al_add_hash`, `al_del`, `al_mode`. **THE AGENT MUST NOT BE LOCKED OUT** - the engine's taboo: AppLocker exactly (the candidate policy is tested against the agent's own executable and any `Denied*` verdict refuses, naming the matching rule), SRP computed on the device (a Disallowed path rule covering the agent, a Disallowed hash of it, a Disallowed default level with no Unrestricted cover, and removing the rule that was its only cover), and **ALL mutations refused when the agent path is unknown**. A publisher or hash rule is derived from the FILE via `Get-AppLockerFileInformation` (AppLocker's own digest differs from `Get-FileHash` for the same file - measured; and `PublisherName` must hold only the certificate subject, the whole string matches nothing), identities are always SIDs (`-User 'Everyone'` fails on a localized Windows), and the candidate XML lives only in the ACL-protected folder, deleted in a `finally`. `sr_bulk_apply` pushes ONE definition to every selected online Windows device (explicit `riskAck`), every device still running its own guard; deleting is per device only. Sessions `invscanner-sr-`, marker `@@INVSRP@@`, `srPending` in every pump and dispatch, state `software-restrictions.json`, log `software-restrictions.log` (run kind, op names, actor, counts - never a pattern, a path or a SID), client transcript `invscanner-softrestrict.log`, watchdogs `SR_TIMEOUT_MS` (3 min list) and `SR_SLOW_TIMEOUT_MS` (5 min test/apply - the first `Test-AppLockerPolicy` of a session costs ~43 s). Linux refused with the reason. No switch, no interval, no sweep. |
| `lib/devtemplates.js` | device templates (issue #22, v6.6.0): a STORED definition of what a device should have - deploy packages plus configuration in seven areas - applied to one or many devices in one run. **This module owns NO channel**: no session prefix, no marker, no script, no agent command and no `dtPending`. Every section is executed by the engine that owns it through that engine's own sanitizer (`staSanitizeOps`, `svcSanitizeOps`, `shSanitizeOps`, `netSanitizeOps`, `tskSanitizeOps`, `gpSanitizeOps`, `srSanitizeOps`), its own guard members (`svcUnknownTarget`/`svcProtectedTarget`, `staUnknownTarget`, `shUnknownTarget`/`shProtectedTarget`, `tskProtectedTarget`), its own `*BuildApplyScript` and its own `*Dispatch` - so a template run is indistinguishable on the wire from pressing the same button in that engine's dialog. ADDITIVE ONLY (`DT_ALLOWED`): every delete/remove/stop/restart/run/revoke/block, `net setip` and localusers entirely are refused WITH a reason by `dtRefusal`, never dropped silently; no secret is stored, so `net addwifi` is accepted only with auth `open`. Sections run SERIALLY per device (`dtRunSection`/`dtPump`, one runcommands session per agent), fast engines first and the two Windows-only policy engines last (`DT_SECTIONS` order; `Test-AppLockerPolicy` costs ~43 s cold), and `dtClassify` tells "answered" from "timeout" (every engine writes `error:'timeout'` into its record) and from "never answered" by reading the owning engine's stored record - a run never reports ok for a section that never answered. `dtHeldBy` checks all SEVENTEEN `*Pending` maps. Packages are ONE deploy task per package for the whole batch, created by `dtDeployBatch` AFTER every device run finished (`swCreateTask`+`swEnqueueDevices` reused verbatim - one task per device would overflow `SW_MAX_TASKS`), so an installer that restarts the machine cannot lose configuration. The typed device name is replaced by one explicit `riskAck` for the run, exactly as `gp_bulk_apply`/`sr_bulk_apply` do. A stale package reference refuses the WHOLE apply naming the package. Since v6.9.0 the three members that drive another engine are SHARED with `lib/byname.js` instead of being copied: `dtGuardOps(eng, nodeid, ops)` (the per-device guard chain), `dtBuildScript(eng, pf, ops, opts)` (the one switch that knows each engine's builder signature - and now also the local-users one, which a template never uses) and `dtDispatchEng(eng, nodeid, script, platform, kind)` (the dispatch plus the run-kind stamp), so there is ONE definition of "what does this engine refuse before it ever reaches a device". Routes `dt_list`/`dt_get`/`dt_save`/`dt_add_op`/`dt_remove_op`/`dt_delete`/`dt_apply`/`dt_status`, state `device-templates.json` + `device-template-runs.json`, log `device-templates.log` (template name, section keys, operation NAMES, counts, actor - never a path, a pattern, a value, a SID or an argument). No switch, no interval, no sweep. |
| `lib/printers.js` | printers of a device (issue #24, v6.7.0): READ-ONLY listing (`pr_list`/`pr_get`) of what a device prints through - Windows `Get-Printer` (MSFT_Printer, measured 11-22 ms against 105 ms for `Win32_Printer`, and it answers the state as a WORD which is reported verbatim instead of being mapped) with driver, port, share, state, queue depth and the FOUR configuration scalars of `Get-PrintConfiguration` (`PrintCapabilitiesXML` is never read - measured at about one megabyte of base64 DEVMODE per printer), every port with the kind its own CIM class reports (MSFT_LocalPrinterPort / MSFT_TcpIpPrinterPort / MSFT_LprPrinterPort / MSFT_AdaptivePrinterPort), every installed driver with its inf path, the spooler service state (read FIRST, because a stopped spooler answers 0x800706ba and must never look like "no printers"), and - because the agent runs as a SERVICE - the connections and the default printer of every LOADED user hive (`Registry::HKEY_USERS\<sid>\Printers\Connections`, a hive is never mounted); Linux the CUPS queues from `/etc/cups/printers.conf` joined with `lpstat -p/-o/-d`, plus `lpinfo -v` backends and `lpinfo -m` models, and a device without CUPS answers a structured reason instead of an empty list. Mutations (`pr_apply`) as a DATA-ONLY op list validated by `prSanitizeOp`/`prSanitizeOps` with ELEVEN operations: add, change, rename, delete, share, unshare, addport, delport, config, enable, disable - the last two are CUPS-only (`cupsenable`/`cupsdisable`; the measured `Set-Printer` parameter list has no state), and rename/addport/delport are Windows-only (a CUPS queue name IS its identity and a queue owns its device URI). **DELETE IS OFFERED** because a printer is name+driver+port+share+comment+location+priorities+configuration and every field is captured by one read, so the result names what to create again (the shared-folders argument, not the service one). **Refusals, each server-side from the stored listing AND again on the device:** a CONNECTION is never mutated (it belongs to the server that shares it, and a user's connection belongs to that user while this agent is a service - measured: Windows itself answers 0x80070005 for `Set-Printer` on one), a printer with `JobCount > 0` is never deleted, the built-in local ports (`PR_BUILTIN_PORTS`, GENERATED into the device script so the two cannot disagree), a port a printer uses, a port Windows discovered (recreated automatically), a driver that is not installed (a driver is NEVER installed - `Add-PrinterDriver` would need an inf on the device plus its Point-and-Print restrictions), and a port that does not exist unless the same run creates it. There is no `setdefault` and no `connect`/`disconnect`: both are per-account facts (measured in the user's own hive), and `Add-Printer -ConnectionName` was measured to need RPC to the remote server even under `-WhatIf`. Identities in a share descriptor are SIDs (nothing in the module ever resolves a name to a SID). **v6.9.0 fix:** the two name-keyed maps of `shUnknownTarget`/`shProtectedTarget` were plain objects, so for a share literally named `__proto__` the assignment `names[name] = true` set the PROTOTYPE instead of a key and the lookup answered "not a share this listing reported" - the same class as the v5.5.1 fleet-index fix, found by the by-name view because it is the first surface that groups every stored name of a fleet in one place; both are `Object.create(null)` now. Whether the agent may write is MEASURED (`IsInRole(Administrator)`, `id -u`) and reported as `admin`/`runAs`, with the gate AT the write (`$invMustWrite`/`inv_must_write`). `pr_bulk_apply` pushes ONE definition to every selected online device with an explicit `riskAck`, validated PER DEVICE with that device's platform; delete, rename and delport are not bulk-capable. Create/change/rename/delete/share/unshare/delport/disable need the typed device name (re-checked server-side). Sessions `invscanner-pr-`, marker `@@INVPRN@@`, `prPending` in every pump and dispatch (seventeen maps), state `printers.json`, log `printers.log` (operation, printer name, actor, counts - never a device URI, a driver path, an SDDL or a comment), client transcript `invscanner-printers.log`, watchdog `PR_TIMEOUT_MS` (5 min). Linux is verified by `sh -n` in CI and by the balanced-block checker, never by execution - this machine has no POSIX shell and no WSL distribution. No switch, no interval, no sweep. |
| `lib/infocollection.js` | information collection (issue #19, v6.8.0): ONE automation for every read-only collection this plugin has, instead of one switch per engine. `infoCollectIntervalHours` (default **0** = off) plus `infoCollectIncludes` (default: all eleven) drive `icSweepOnce`, which queues every online Windows/Linux device whose last run is older than the interval (`icNodeDue`) and walks `IC_COLLECTIONS` SERIALLY per device - cheap engines first, the two Windows policy engines after them and the license read last, because one full collection costs about 26 s of reads measured and **18 s of that is the `SoftwareLicensingProduct` query alone**. **This module owns NO channel**, exactly like `lib/devtemplates.js`: no session prefix, no marker, no script, no agent command and no pending map - every collection is executed by the engine that owns it through that engine's own builder, dispatch, session, marker, store and watchdog (`icDispatchCollection`), so a scheduled run is indistinguishable on the wire from pressing that engine's own Read button. Two consequences: the device is held by whichever engine is currently reading it, so all seventeen existing busy checks already see it and **none of them had to be extended**; and "is this device free?" is `obj.dtHeldBy`, the canonical seventeen-map answer, not a second copy. `icStampKind` stamps `kind = 'list'` onto the pending entry after every dispatch - six engines decide "listing or mutation?" by that field, and a listing that arrives without it takes the mutation branch and carries the PREVIOUS rows forward (the v6.7.0 printer defect class). `icClassify` keeps three verdicts apart: the engine answered, its watchdog ended it (`error:'timeout'`), or it never wrote anything. A run is `done` only when every engine stored a fresh answer - one timeout makes it `partial`, because a green "done" is how a device that never answered comes to look like a device with no printers. `IC_MAX_PARALLEL = 2` (the winget/OS/deploy bound), `IC_PUMP_MS = 1200`, `IC_SECTION_MAX_MS` = the grace plus the longest engine watchdog so the ENGINE times out first, `IC_RUN_MAX_MS = 1 h`, `IC_MAX_QUEUE = 1000`. **ONE automation per collection**: a collection whose own interval key is already positive (`syslogCollectIntervalHours`, `licenseCollectIntervalHours`) is left to it and the row says so, and the license collection is refused while `licenseCollectionEnabled` is off - no stored value is migrated and no existing schedule is switched off. `IC_EXCLUDED` lists the six read-only runs that are deliberately NOT collections, each with its measured reason (the core inventory has its own interval; gpresult 45-84 s; `Test-AppLockerPolicy` ~43 s; gpupdate WRITES; the WU diagnose is a repair context; the reset probe is the gate of a resetting action). There is deliberately NO `collectOnAgentConnect` twin: a freshly connected device is exactly when the impact must be smallest. Routes `ic_status` (optional `nodeId`) and `ic_run` (`nodeIds` csv 1-200 or one `nodeId`, no typed name and no acknowledgement because nothing is written), state `info-collection.json`, log `info-collection.log` (collection keys, states, counts, actor - never a value an engine read), and `get_log type collections` as the twentieth device log. |
| `lib/byname.js` | the FLIPPED view (issue #23, v6.9.0): not "pick devices, then an action" but "pick a NAME, then the devices that have it". `BN_SOURCES` (eleven groupings - local accounts, profiles, startup entries, services, tasks/cron jobs, shares, printers, network adapters, routes, policy values, restriction rules) describes for each stored listing how a row is read out of it (`rows`), which facts may DIFFER between devices, which operations make sense by name, how an operation becomes the owning engine's own op object (`build`) and what one row refuses before the device is asked (`refuse`, only where the engine has no server-side guard of its own). `bn_index` groups the whole fleet by name - READ-ONLY, no agent command, it reads the owning engines' stores through `obj.icResultsMap` - and reports per group how many devices carry it, how many are online, and WHICH FACTS DIFFER with up to five of their values (`bnGroup`), which is the `versionVaried` honesty rule of the findings table applied to every listing: **a name is never the same object on every device**. It also reports `listed` against `devices`, because "no device has that account" and "no device was ever asked" must not look the same. `bn_details` answers every device that reported one name with the identity THAT device gave it, and deliberately never answers the `target` - `bn_apply` derives it again from the stored record at dispatch time, so a stale or a forged row cannot become a target and no identity has to travel to a browser and back. `bn_apply` runs ONE operation of ONE name over every device that reported it: platform, online, `dtHeldBy`, the device's own rows, its own per-row refusals, then the OWNING engine's sanitizer with that platform, its guards (`obj.dtGuardOps`), its builder (`obj.dtBuildScript`) and its dispatch (`obj.dtDispatchEng`) - so a by-name run is indistinguishable on the wire from pressing the same button in each device's dialog and every device-side refusal still runs. **This module owns NO channel** (like `devtemplates.js`/`infocollection.js`): no session, no marker, no script, no pending map, and none of the seventeen busy checks had to be extended. The typed DEVICE name a single-device mutation asks for is replaced by an explicit `riskAck` naming the device count (the `gp_bulk_apply` substitution); an operation that DESTROYS something (delete an account, delete a profile, delete a route, remove a policy value) additionally needs the NAME typed, because that is the object being destroyed. A share permission may only be changed for a WELL-KNOWN SID (`BN_WHO`) - a local account's SID means nothing on another machine - and nothing here ever resolves a name to a SID. `BN_NOT_BY_NAME` carries, as DATA the panel renders, every area of the Manage dialog that is deliberately NOT flipped with its reason (a share delete because one name is five different folders, a task `run` because it starts one program on every device at the same moment, a static address because it belongs to one machine, a service `restart`, a printer `rename`/`delete`, ...), answering the issue's "there will be options that simply make no sense in bulk". Routes `bn_index`/`bn_details`/`bn_apply`; NO state file; log `by-name.log` (one fleet line plus one node-id-prefixed line per device touched - source, operation, counts, actor; never a password or a SID, and the group name only where `logName` says it is a label and not a path, an address, a registry key or a rule pattern), surfaced as `get_log type byname`, the twenty-first device log. No switch, no interval, no sweep. |
| `lib/privacy.js` | Windows privacy management (issue #25, v6.10.0): the privacy-relevant group policies of a device, resolved from the Administrative Templates OF THAT DEVICE, plus a small curated opinion on top. **The authority is the device, not a downloaded list** - every external candidate was examined and each fails on exactly one axis (winutil is MIT but its `config/tweaks.json` is NOT valid JSON, 295 raw control characters inside string literals, and only 36.4 % of its writes are under the two writable roots; privacy.sexy is AGPL-3.0 and 100 % scripts; the Microsoft Security Compliance Toolkit is structurally ideal at 95.8 % but "All rights reserved"; the GPO reference spreadsheet is "internal, reference purposes" only; the DISA STIGs have the cleanest licence of all but are a security list at 67.7 %; the Policy CSP docs are the richest content but their GitHub repo has been DELETED, so nothing is pinnable - and Microsoft also deleted `Microsoft/WindowsAutopatchIntune`, so any design that loads from a Microsoft repo at runtime stands on sand). Measured instead: 224 ADMX files define 3560 policies, **3621 of their 3672 registry keys (98.6 %) are under the two roots this plugin may already write**, 367 are privacy-relevant and **309 of those are machine-scope and writable** - and that source cannot go stale, because it ships with the build it runs on (this machine's `AppPrivacy` category contains `LetAppsAccessSystemAIModels`, `LetAppsAccessHumanPresence` and `LetAppsAccessGazeInput`, which no 2024/2025-era list contains). Three layers: (1) the DEVICE answers what it defines - `gp_admx`, extended in this release with a batched exact-name lookup and a category census, one run of ~3.3 s measured instead of 274 searches of ~3 s; (2) `privacy-table.json` is the curated opinion (46 recommendations in five groups, each with an own-written note and a caveat where one is due), generated by `tools/gen-privacy-table.js` which REFUSES to write unless every recommendation resolves against a real ADMX; (3) the GAP is reported - the census says how many privacy policies the build has against how many the table has an opinion about, and names the categories nobody curated yet, so a new Windows category shows up by itself. **This module owns no channel and writes nothing itself**: every write is a `set`/`remove` operation of the group-policy engine through `gpBulkRun`, so the two writable roots are re-checked ON the device, every result names the previous value, and the audit trail is that engine's own log. It therefore needs NO line in the entry file (the table is read from `obj.pluginDir` beside `cpe-table.json`) and NO state file. A recommendation this build does not define is reported per device, never written to a guessed path; "not set" and "never read" are separate states; a run carries at most `GP_MAX_OPS` (20) recommendations because one run is one policy session, and the largest curated group has 18. Routes `pv_status` (fleet, no device traffic), `pv_get` (one device, stored data only), `pv_check` (one batched admx run per device, writes nothing), `pv_apply` (`nodeIds`, `entries`, `riskAck`, `mode` recommend\|restore). **v6.10.1 reworked the framing:** as shipped in v6.10.0 the branch showed the 46 recommendations and listed the rest as a gap, which read as "this plugin can do 46 privacy settings" and turned the gap report into a 263-item to-do list - both wrong, because every privacy policy a build defines was already reachable through the *Policy values* branch. The branch now leads with what the DEVICE defines: `pv_browse` fetches one category of one device through the new `gp_admx` category filter (one run, ~3.4 s measured, bounded because a category is bounded - the largest privacy category measured 50 policies / 23 KB), `pvBrowseView` joins every policy of that answer to the value this device currently has and to the recommendation as a BADGE, and `pv_set` writes or removes ONE declared value of ONE browsed policy (`pvValidateWrite` is the single gate: the policy must be in that device's stored `admxHits`, its key under the two roots, the value name one the device declared, and the value one its own definition lists - a request-invented path, hive or value name is refused, not honoured; the typed device name is required as for `gp_apply`, and `gpSanitizeOps` runs afterwards). The gap shrank to one number plus a collapsed category list that says the uncovered ones are not blocked. Still no channel, still no state file, still zero entry lines. Routes now `pv_status`, `pv_get` (plus `browse`), `pv_check`, `pv_apply`, `pv_browse` (`nodeId`, `category`), `pv_set` (`nodeId`, `policy`, `valueName?`, `value` - empty = remove, `confirm`). Since v8.4.0 (issue #34) the module also owns the FIREWALL BASELINE (`firewall-table.json`, the same schema, loaded by the same loader with its own cache slot): routes `fw_status` (fleet, no device traffic), `fw_get` (per-device rows through `pvDeviceRowsFor`, table-agnostic), and `fw_apply` (fleet apply through `pvBuildOpsFor` - the SAME op builder, the SAME gpBulkRun, the blocklist of issue #28 enforced). The generator is `tools/gen-firewall-table.js`, which delegates the ADMX reading to gen-privacy-table.js in its `--all` JSON mode and validates the seed (`tools/firewall-recommendations.json`) against the WindowsFirewall.admx policies of a real machine. |
| `lib/gpoeditor.js` | Group policy enforcement on connect (v7.1.0, RE-HOMED in v8.6.1): the ONE feature that writes to devices WITHOUT a button press, therefore held to strict rules. Since v8.6.1 the rule is a field of the BASELINE STORE (`policy-baselines.json`, field `connect`: `{ baselineId, meshes, desiredOnConnect }`) - exactly ONE baseline can be enforced at a time, only for the device groups it names (empty = nothing), and `gpoOnConnect(nodeid)` (called by `hook_agentCoreIsStable` after the usual stagger delay) plans its write PER DEVICE through `peWriteFor` - the same validated chain as a baseline apply, so an entry the device does not define or declare is skipped with a log line (a device that was never read gets NOTHING, never a guessed path), the blocklist of issue #28 is enforced by the engine itself, and `gpupdate /force` follows ONLY a write whose result says `ok:true` (`gpoAfterAnswer`); at most one run per device at a time (`dtHeldBy`) and at least `PE_MIN_GAP_MS` (one hour) between two runs. A device group that gains a new machine is covered from its first connect - the scope is the GROUP, not the devices of today. A legacy `policyEnforce` settings section is migrated ONCE (`peBaselineMigrateConnect`): its definitions travel over as baseline entries where the catalogue can validate them (the rest counted in the note), the groups and the desired-state switch carry over, the legacy section is switched off and the migrated rule PERSISTED - an upgrade never silently loses a standing rule. The old settings card and its routes `pe_get`/`pe_save` are GONE; the rule is configured in Bulk operations > Policy baseline. Routes `pe_tree`/`pe_bulk_write` (the policy editor, which writes only on an admin button press, through `pvValidateWrite`) (the whole section in one save, validated first, storing only `policyEnforce`). Since v8.0.0 (issue #28) the policy copy is planned PER TARGET (pvTargetResolver + pvValidateValue, built from the target's own tree file + the policy catalogue): a value is written only to a device that defines it, and only with a value the definition allows - a value the target does not declare is SKIPPED with the reason, never written; the source listing must be younger than 24 h (PE_COPY_SOURCE_MAX_AGE_MS), and the answer reports blocked/notDefined/notDeclared/kindDiffers counts. Since v8.3.0 (issue #33) the module also owns the POLICY BASELINE - the plugin's GPO: a stored, named set of up to `PB_MAX_ENTRIES` (100, v8.6.1) expected values (`policy-baselines.json` beside the catalogue, path derived) with routes `pb_list`/`pb_save`/`pb_delete` (every entry validated against the policy CATALOGUE - one unusable entry refuses the whole save naming it) / `pb_check` (the register: expected vs current per device and entry, verdicts complies/differs/not-set/not-defined/never-listed, with the location, NO device traffic) / `pb_apply` (planned PER DEVICE through pvValidateWrite, the desired state recorded, the blocklist enforced; since v8.6.1 an entry may be SCOPED to device groups (`locations`, empty = everywhere - honoured by pb_check as the `out-of-scope` verdict, by pb_apply and by the connect run), a baseline over `PB_RUN_OPS` (20 = GP_MAX_OPS, ONE policy session) is written in SEQUENTIAL runs per device (`pbChunkStart`/`pbDispatchChunk`, drained in `gpoAfterApply`, dropped by `gpTimeout`), and the blocklist is enforced at SAVE time too). Since v8.5.0 (issue #35) the module also owns the POLICY EXPORT/IMPORT: `pe_export` (a device's configured values under the two roots, shaped like baseline entries with the catalogue-joined policy name, plus a baseline when asked; the answer carries the marker `invscannerPolicyExport: 1`, never a secret or inventory data) and `pe_import` (validates an export and stores the usable entries as a NEW baseline - the import writes NOTHING to any device, applying is the admin's separate acknowledged step through pb_apply). No channel, no state file and no timer of its own (asserted). Log: the group-policy log (`group-policies.log`), which names the run kind and the counts, never a value. (v7.2.1 - v7.3.4, issue #27) The policy editor: a shared catalogue (`policycatalog.json`, each definition once) and a per-device tree of references (`policytrees/<node>.json`); "read all categories" (`peReadAllStart`, census then one category after another, two devices at a time, reads only); the domain-style tree (`peDomainTree`, `pe_domain`: Computer and User Configuration, Administrative Templates, categories as folders); the bulk read of one policy across the selection from the stored listings (`peBulkState`, `pe_state`, no device traffic); and several policies in one run (`peMultiWriteHandler`, `pe_multi_write`, at most `GP_MAX_OPS`, each device gets only the entries it reports). Every write goes through `pvValidateWrite`.
| `lib/fleetindex.js` | READ-ONLY fleet index for the two unified views (v4.9.5, issue #8): `buildFleetIndex` walks `obj.collectNodeInventory` **via `obj.pacedEach`** (v5.4.2 - a bare loop hogged the event loop and unrelated requests died at the proxy with 502) and **coalesces parallel builds** (`_fleetIndexWaiters`, v5.4.2) so two views opening at once walk the fleet once; joins `wgResults` (updatable) + `licenseMapForNode`; `swFleetHandler` (POST `sw_fleet`, 60 s in-memory cache, `?refresh=1`). Since v5.4.0 it also owns the two on-demand detail routes `devDetailsHandler` (`dev_details`) and `swDetailsHandler` (`sw_details`, own 60 s cache per name) - both read-only, both built on `collectNodeInventory`, both reporting license COUNTS/presence and never a value. Per-software CVE attribution uses the software findings only (OS-level findings belong to the device, not to a program); the device badge counts `uniqueFindingIds` = the same distinct ids the CSV/report show. No agent command, no outbound request. |
| `lib/assetmgmt.js` | OPTIONAL outbound asset-management connector (v5.0.0, issue #5): `assetConfig`, `asBuildRequests` (generic JSON body template with `{{placeholders}}` + Jira and Snipe-IT presets, create-or-update via a stored external id), `asExternalId`, `assetHttp` (https-only, injectable), `asCollectDeviceRecord` (since v5.1.0 a thin shaping of `obj.collectNodeInventory` - the push therefore carries the SAME findings/hardware/software as the CSV: `vulnerabilities` = every finding with an id, `coverage` = the blind-spot rows), `asSendDevice`/`asPushHandler`/`asTestHandler`, `asStatusHandler`, `asGetConfigHandler`/`asSaveConfigHandler` (own `assetManagement` settings section, secrets masked + blank-keeps + `__AS_CLEAR__`), `asLog` (status only, never a payload/secret), `scheduleAssetSync` (off unless enabled AND interval > 0), `asset-sync.json` + `asset-sync.log` |
| `lib/swstore.js` | deploy foundation: installer library index/folders, resumable upload parts, task store load/save/prune, staging into `<filespath>/tmp`, `swDownloadCookie` (agentdownload), name/args/extension sanitizers, `swEnsureStaged` |
| `lib/swdeploy.js` | deploy engine: `swBuildWindowsScript`/`swBuildLinuxScript`, `swWgetCommand`, queue/pump/`swDispatchNode`/`swHandleResponse`/watchdogs, `swOnNodeConnect`/`swSweepOnce`/`scheduleSwSweep`, `swTaskDoneCheck`, `swCreateTask`/`swTaskView` |
| `lib/swdeploy-handlers.js` | `sw_files`, `sw_upload`, `sw_delete_file`, `sw_rescan_library`, `sw_serverfiles`, `sw_devices`, `sw_create_task`, `sw_status`, `sw_retry_task`, `sw_cancel_task` handlers |
| `lib/reports.js` | `scanMeshCves`, `scanMultiMeshCves`, `assessmentScan` (the `action=scan` route), `summarizeDeviceSwVer`, `buildOverallReport`, `vulnerabilityReport`, `deviceReport` - both scan paths read `obj.collectNodeInventory` (v5.1.0), no own collection |
| `lib/csv.js` | CSV formatting helpers (`formatCsvField`, `csvCellCompare`, `csvRowCompare`), `buildCsvForNodes` (all three types generated from `obj.collectNodeInventory`, v5.1.0; the software export's columns are `... Software Install Date, License Type, License, License Source` since v5.6.0 - License Type is curated and needs no collection run), `formatBytes`, the `action=export` route |
| `lib/nodes.js` | **THE canonical per-device collection (v5.1.0)**: `fetchNodeSoftware` (the one way to get a device's raw software rows - plugin store AND sysinfo doc) and `collectNodeInventory` (identity + `hardwareSummary` + raw rows + projection + `softwareFindings` + the FULL `findings` list + counts). Plus `fetchSysinfo`, `scanNodeSoftware`, `getGroupName`, `getHostName`, `windowsUpdatesFinding`, `hardwareSummary`, `softwareProjection` (since v5.6.0 it also resolves `licenseType` per row via `obj.licenseTypeFor`, so the CSV, the fleet index, both detail views and the asset push report the SAME curated type without re-deriving it). Every consumer (CSV, both reports, fleet index, asset push, license rules) reads this one record - see the "One collection, many consumers" rule below. |
| `lib/routes.js` | `handleAdminReq`/`handleAdminPostReq` dispatch, `isAuthorizedAdmin`, `isSameOriginRequest`, panel render, `get_locations`, `get_log`, `parseMeshIds` |
| `lib/browser.js` | `uiCustomEvent` (server-side) + the three browser-exported functions |

**Adding or moving functionality:** put the code in the module that owns the area (create a new
`lib/<name>.js` with the same `attach(obj)` shape only if nothing fits), add its name to the entry's
`modules` list, and keep `check.js` green - it fails if a file and the list disagree. A new route
handler belongs to its domain module and is only *dispatched* by `lib/routes.js`.

## What the plugin does

Pure admin tool for MeshCentral (all endpoints and the toolbar hook gated by `obj.isAuthorizedAdmin`: full site
admin `user.siteadmin === 0xFFFFFFFF` of the DEFAULT domain `user.domain === ''` - the plugin is server-wide, so
sub-domain admins of a multi-tenant server are refused since v3.0.1):

1. **Device-list toolbar CSV exports** (hardware / software) and a **panel-open button** (`assessment`),
   all on the device-list toolbar auto-injected by the exported `onWebUIStartupEnd` browser hook (no server
   config) → `uiCustomEvent(command, myparent)` → CSV pushed over the websocket →
   browser `saveAs()` via the exported `inventoryCsv` function. Whole-inventory CSV downloads additionally exist as
   plain URLs (`action=export&type=...`), linked in the panel top nav and suitable for bookmarks (MeshCentral has no config-driven main-menu links).
2. **Offline CVE scan** against locally cached NVD 2.0 feeds (`<datapath>/nvd/`): curated CPE table + automatic
   evidence matcher (name tokens validated against the NVD product index, publisher -> vendor).
3. **Assessment panel** (`pluginadmin.ashx?pin=inventoryscanner&action=show`): multi-location CVE review, group-wide
   ratings (mandatory comment), false-positive flags (optional comment), filter/sort, and a **Settings tab** for
   all scanner/collection options (overrides config.json, applies without restart); the CPE mapping table has its own
   page under Vulnerabilities > CPE table since v4.9.0.
4. **Printable reports** (`action=report`, `action=deviceReport`): overview page + one page per location, with a
   stated **CPE coverage percentage** so findings-only views can't be misread as "all clean".
5. **Scheduled scans + notifications** (server-side Node timers, restart-proof, monthly-capable) with per-group
   severity thresholds and an optional repeat-until-rated mode.
6. **Software deployment** (Deploy tab, v4.0.0): install an MSI/EXE/MSP/DEB/RPM/SH package on explicitly chosen
   devices or whole locations - package from the browser-uploaded library, from MeshCentral's Server Files or from
   the plugin's server folder; optional command-line arguments; offline devices are QUEUED and install on reconnect;
    every delivery is SHA-256 verified on the device before it runs; results per device (state + exit code) plus
    toast/event-log feedback. Nothing ever installs on its own - a task exists only because an admin created it.
 7. **Windows PC reset** (v4.5.0, issue #4; a branch of the device's Manage dialog since v6.0.0, before that a
    register of its own): reset ONE chosen Windows device with the built-in
    `systemreset` tool, "Keep my files" or "Remove everything". One of the two features that reboot a device (a reset
    runs in Windows RE, not inside the booted OS), so it is strictly manual and per-device: a read-only Check must
    pass, the exact device name has to be typed to confirm, and "Remove everything" is blocked while BitLocker
    protection is on until the recovery key is confirmed. Never scheduled, never a fleet action.
 8. **Windows Update troubleshooter** (v4.6.0, issue #3; a Manage-dialog branch since v6.0.0, its fleet run under
    Devices > Bulk operations, an "OS Updates tab" until v5.4.0): per-Windows-device *Diagnose*
    (read-only: WU services, whether a reboot is pending and when Windows will restart, download-cache size,
    last `WindowsUpdateClient` errors) and *Troubleshoot* (the repairs the built-in troubleshooter applies -
    restart the update services, reset `SoftwareDistribution\Download` + `catroot2`, re-assert start types).
    Runs as SYSTEM through the agent; **it never reboots** and reports any pending reboot instead.
9. **Force restart + user notice** (v4.7.0, issue #6; a Manage-dialog branch since v6.0.0, an "OS Updates tab"
    until v5.4.0): per-Windows/Linux *Notify user*
   (send a message to the logged-on user via `msg`/`wall`, no reboot) and *Restart* (reboot after a grace,
   messaging the user through the OS shutdown banner) - for before/after an upgrade. The second explicit
   reboot path: per-device, manual, device name typed, never automatic, never a batch or schedule.
 10. **License keys in the software CSV** (Software > License keys, v4.8.0, panel regrouped in v4.9.0, issue #7): a curated + remote +
   custom rule table maps a program name to where its license lives (registry value / file regex/JSON/line /
   WMI property); an OPT-IN, on-demand read-only collection per Windows device adds License + License Source
   columns to the software-inventory CSV for asset management. Microsoft keys via the SoftwareLicensingProduct
    WMI class. Nothing is sent off-server. On demand by default; since v5.2.0 an automatic schedule can be
    enabled (`licenseCollectIntervalHours`, default 0 = off) - same read-only script, online Windows devices only.
11. **Two-layer navigation** (v4.9.0, issue #8): the panel is reorganised under four main sections -
    Devices, Software, Vulnerabilities, Settings - each with its own row of sub-tabs, replacing the old flat
    tab strip so related functionality is grouped instead of grown side by side. This is presentation only:
    the same panels, routes, ids and handlers, no behaviour or data changed (see Panel behavior below).
12. **Optional push to an external asset-management system** (v5.0.0, issue #5): the three lists this plugin
    already aggregates (hardware, software, vulnerabilities) can be transferred to a REST asset system -
    **generic** (an admin-authored JSON body template with `{{placeholders}}`, which reaches any REST API) plus
    first-class presets for **Jira** (one issue per device, created then updated) and **Snipe-IT** (one hardware
    asset per device, created then patched). OFF by default, https only, no automatic push unless an interval is
    set, credentials managed in Settings and never displayed or logged again. It is the plugin's ONE deliberate
    off-server exit and is documented as such in SECURITY.md.
13. **Local network configuration per device** (three branches of the Manage dialog since v6.0.0, its read-only
     fleet run under Bulk operations; v5.9.0, issue #12): read a device's
    interfaces, addresses, DNS servers, routes and stored WLAN profiles - and change them: the DNS servers of one
    interface, a static address or back to DHCP, a static route added or deleted, a WLAN profile added, connected
    or deleted. Reading can be batched over the ticked devices; changing is ALWAYS one device per run, needs the
    device name typed plus a risk acknowledgement for anything that can drop the connection, and is refused a
    second time by the device itself when the interface in question carries the default route. No schedule, no
    fleet mutation, no reboot.
14. **Scheduled tasks and cron jobs per device** (three branches of the Manage dialog since v6.0.0, its read-only
     fleet run under Bulk operations; v5.10.0, issue #13): list what a device
    runs on a schedule - Windows Task Scheduler with state, trigger, run-as, last/next run and result code, Linux
    `/etc/cron.d`, `/etc/crontab`, the user crontabs and the systemd timers - and create, change, enable, disable,
    run or delete an entry. The one feature that stores a caller-supplied COMMAND, so: operating-system tasks under
    `\Microsoft\` are never mutated (refused server-side and on the device), create/change/delete/run need the
    device name typed, no password is ever handled (SYSTEM or an S4U logon), the command is never logged, and on
    Linux only `/etc/cron.d` is written. No schedule, no sweep, no automation of its own.
 15. **One workplace per device, one for the fleet** (v6.0.0, issue #18): the device list is information with a
    single *Manage* button per row; the button opens a near page-filling dialog whose tree (8 groups, 21
    branches, one open at a time) holds every setting, action and log of that device - including the ones that
    used to have a register of their own. Everything that acts on several devices lives in
    Devices > Bulk operations, as a tree in the same order, with the location/device picker shared with
    Software > Deployment. Options that do not apply to a device stay visible with their reason; devices an
    option cannot use are left out of its bulk selection.
 16. **Startup programs per device** (a branch of the Manage dialog, its read-only fleet run under Bulk
    operations; v6.1.0, issue #15): list what starts on its own - the Windows Run keys (machine, 32-bit and per
    logged-on user), the RunOnce keys and both Startup folders, each with the state Windows itself keeps, or the
    XDG autostart files on Linux - and ENABLE or DISABLE one entry, the OneDrive case the issue names. The change
    is written exactly the way Windows' own Task Manager writes it, so both views agree and it is reversible;
    that is also why there is no delete (a vendor entry could not be restored) and no create (a program that
    should start at logon is a scheduled task with an at-logon trigger). A user hive is never mounted, so a
    profile that is not loaded is reported as not read; on Linux only a user's own autostart directory is
    writable. No schedule, no sweep, nothing runs automatically.
 17. **Services per device** (two branches of the Manage dialog, its read-only fleet run under Bulk
    operations; v6.2.0, issue #16): list the services of a device - Windows with state, start type (including
    delayed automatic), account, program and description, Linux as systemd units - and start, stop, restart,
    enable, disable, change or create one. There is deliberately NO delete (a removed service registration
    could not be restored), the service that runs the agent is taboo, a service whose configuration Windows
    will not show is never changed, kernel drivers are not listed at all, and no logon password is ever
    handled. Everything that can take a machine out of service needs the device name typed. No schedule, no
    sweep, nothing runs automatically.
 18. **Shared folders per device** (two branches of the Manage dialog, its read-only fleet run under Bulk
    operations; v6.3.0, issue #17): list what a device shares - Windows SMB shares with their share permissions,
    the folder's own NTFS permissions beside them, whether the folder still exists, who has files open and which
    network drives the logged-on users persisted; Linux the Samba sections and the NFS exports - and create,
    change, remove, grant, revoke, deny or lift a deny entry. The scope is exactly the issue's answer: **share
    permissions are writable, NTFS permissions are read-only**. An identity is always the SID the device reported
    (never a name resolved on the server, which measured 42 s and then failed on a localized domain member), the
    built-in administrative shares, clustered shares and Samba's `smb.conf` are listed but never written, a
    removal never touches the folder or its files and reports what to create again, and whether the agent has
    administrator rights at all is measured and said once instead of answered as eight access-denied lines. No
    schedule, no sweep, nothing runs automatically.
 19. **Group policies per device and in bulk** (two branches of the Manage dialog, three options under Bulk
    operations; v6.4.0, issue #20): list the policy values of a Windows device - each one joined to the policy
    definition of that device which declares it - read which group policy objects it applies, and set or remove a
    local value or force a refresh with `gpupdate`. This is the one engine that writes to the registry, so it is
    bounded hard: only a VALUE under the two group-policy roots, never a key, never anything else, re-checked on
    the device; every result names the previous value; and the panel says that a domain policy overwrites a local
    value. The form's suggestions are the device's own ADMX/ADML definitions, never a list curated here. It is
    also the first engine whose MUTATION can be batched (one definition to many devices, explicit
    acknowledgement), because the issue asks for enforcement in bulk for machines without a domain controller.
    Windows only. The two slow runs (gpresult 45-84 s, gpupdate 75 s) are hand-started buttons with their own
    watchdog, never part of a listing, a column or a sweep. No schedule, no sweep, nothing runs automatically.
 20. **Software restrictions per device and in bulk** (two branches of the Manage dialog, two options under Bulk
    operations; v6.5.0, issue #21): list what a Windows device may execute at all - the legacy Software Restriction
    Policies with every rule (level, pattern or hash, description, when it changed) and AppLocker with its rules,
    the enforcement mode of each collection, the AppID service that enforces them and what the enforcement logged -
    ask the device **whether given programs would run**, and create, change or delete a rule, per device AND in bulk
    (ONE definition to many devices, explicit acknowledgement). This is the engine that can make a machine
    unreachable for good, so its taboo is the agent itself: every candidate is checked against the agent's own
    executable before it is written - AppLocker exactly (`Test-AppLockerPolicy`, which names the matching rule),
    SRP computed on the device - and **all mutations are refused when that executable cannot be determined**.
    Publisher and hash rules are derived from the file (`Get-AppLockerFileInformation`), never typed, because
    AppLocker's own digest is not what a file-hash tool reports and a whole publisher string matches nothing;
    identities are always SIDs. The effective and the local AppLocker policy are separate facts, so an unreadable
    local policy never looks like an empty one, and a stopped AppID service is named as "rules are not enforced".
    Windows only. The test run is slow by nature (the first `Test-AppLockerPolicy` of a session costs ~43 s) and is
    a button with its own watchdog, never part of a listing, a column or a sweep. No schedule, no sweep, nothing
    runs automatically.

 21. **Device templates** (their own sub-tab under Devices plus one option under Bulk operations; v6.6.0,
    issue #22): a stored definition of what a device should have - packages to install plus configuration in
    seven areas - applied to the selected devices in one run, which is what a newly installed agent otherwise
    needs by hand. A template is **additive only** (it never deletes, stops, restarts or removes anything, and
    local accounts are out entirely because creating one needs a password and a password is never stored), it
    **bypasses no guard** (every section runs through the engine that owns it, with that engine's own validation
    and its own device-side refusals), and its sections run **one at a time per device**, the slow policy engines
    last, with the packages handed to the deployment engine once every device run has finished. Every refused
    operation is named with its reason in the editor, so nothing disappears silently. No schedule, no sweep,
    nothing runs automatically.
 22. **Printers per device and in bulk** (two branches of the Manage dialog, two options under Bulk
    operations; v6.7.0, issue #24): list what a device prints through - on Windows every printer with its
    driver, port, share, state, queue depth and default configuration, every port with the kind its own CIM
    class reports, every installed driver, and the connections and default printers of the signed-in
    accounts; on Linux the CUPS queues with their device URI, state and options, plus the backends and
    driver models an add may name - and add, change, rename, delete, share or unshare a printer, add or
    delete a port, write the default configuration and (on Linux) stop or resume a queue, per device AND in
    bulk (ONE definition to many devices, explicit acknowledgement). Delete IS offered, because a printer is
    name+driver+port+share+comment+location+priorities+configuration and every one of those fields is
    captured by one read, so the result names exactly what to create again - the shared-folders argument,
    not the service one. Three rules shape it: a CONNECTION to another machine's share is listed but never
    changed (this agent runs as a service, so it could only ever change its own account's connection, and a
    user's default printer belongs to that user - which is also why there is no "set default"); a printer
    with jobs in its queue is never deleted, because the jobs would be destroyed; and a driver is never
    installed - the create form offers a select of the drivers THAT device reports, because a driver name
    must match exactly (measured: the driver "Microsoft Print To PDF" and the printer "Microsoft Print to
    PDF" differ in case). A device without CUPS answers with the reason instead of an empty list. No
    schedule, no sweep, nothing runs automatically.

 23. **One automation for every collection** (Settings > General, one branch of the Manage dialog and one option
    under Bulk operations; v6.8.0, issue #19): eleven read-only collections - startup programs, services,
    shared folders, network configuration, scheduled tasks, printers, local accounts, logs & events, group
    policy values, software restrictions and license keys - can be collected on a schedule instead of by
    hand, one interval plus a selection of what that run performs. A device is collected **once per pass and
    serially**, because an agent runs one command session at a time and because the issue asks for the
    smallest possible impact: the cheap engines first, the two Windows policy engines after them, the
    18-second license read last, two devices at a time, and **every read at a lowered process priority on
    the device**. Each collection is executed by the engine that owns it, so a scheduled run is
    indistinguishable from pressing that engine's Read button and no engine learned a second way of being
    read. One automation per collection: a collection that already has its own interval keeps it and the
    panel says so. The six read-only runs that are deliberately NOT collections are listed with their
    measured reasons, because an exclusion nobody wrote down is indistinguishable from an oversight.
    Off by default, nothing is ever written on a device, and no agent-connect twin exists - a freshly
    connected device is exactly when the impact must be smallest.

 24. **Everything the device dialog does, flipped** (one new group of Bulk operations with eight branches;
    v6.9.0, issue #23): the stored listings of the whole fleet grouped BY NAME instead of by device - one row
    per distinct account, profile directory, startup entry, service, task, share, printer, adapter, route,
    policy value or restriction rule, with the devices that reported it and the facts that DIFFER between
    them - and the operations the device's own Manage dialog offers for that name, offered for all of them
    at once. Three rules hold it together: a name is never the same object on every device (so the variance
    is shown, not flattened), a run is addressed by the identity each device's own listing reported and never
    by the name that was clicked (and the server re-derives it at dispatch time), and every run goes through
    the engine that owns it, so no device-side guard is bypassed and a device that trips one reports a
    refusal instead of stopping the others. Building the view sends NO agent command - it reads what the
    engines already stored - and what is deliberately not offered by name is listed in the pane with its
    reason. No new page, no new register and no second device selection: the devices of a name are a result
    of the search, which is why these are the only branches of the register with no picker.

 25. **Windows privacy management** (a branch of the Manage dialog and one option under Bulk operations;
    v6.10.0, reworked v6.10.1, issue #25): the privacy-relevant group policies of a Windows device, shown as
    **everything that device's own Administrative Templates define** - browse one of its categories (the names
    `gpedit.msc` uses) and every policy in it appears with the values its own definition declares, what this
    machine has right now, and a write/remove pair. Beside the ones this plugin has an opinion about, that
    opinion is marked: 46 curated recommendations saying what the policy does, which value is advised and what
    to watch out for. The recommendations are a researched **subset, not a limit** - the v6.10.0 pane presented
    them as the feature and listed the other 263 policies as a gap, which read as "this plugin can do 46
    privacy settings" and turned the gap report into a to-do list. The authority is the device, not a
    downloaded tweak list, so the inventory cannot go stale with a Windows update: a policy a build no longer
    defines is reported instead of being written to a guessed path, and a value the definition does not declare
    cannot be written at all. Writing goes through the group-policy engine, which re-checks the two writable
    roots on the device and reports the previous value of every policy it changes; removing a value again gives
    the setting back to the Windows default, which is not the same as setting it to zero. What the curation
    decided AGAINST is listed with its reason, including the policy whose name reads like privacy and whose
    effect is the opposite. And the coverage line states the gap as ONE number - how many privacy policies this
    build has against how many this plugin has an opinion about - with the categories nobody curated yet behind
    a button and the statement that they are not blocked. Windows only, no schedule, no sweep, nothing runs
    automatically.

## Verified API facts (do not guess)

Based on official MeshCentral source (`pluginHandler.js`, `webserver.js`, `db.js`, `meshcentral.js`).

- **Plugin entry:** `module.exports.inventoryscanner = function (parent)`; `parent.parent` = meshcentral server
  object; `obj.db = obj.meshServer.db`. Since v3.5.1 that function lives in `inventoryscanner.js` and only
  creates `obj`, declares the file layout and calls `require('./lib/<module>.js').attach(obj)` for every
  feature module - see "Architecture". The entry point MeshCentral sees does not change.
- **Folder/shortName must be alphanumeric only** (`/^[A-Za-z0-9]+$/`, no `_`/`-`), else `pluginadmin.ashx?pin=`
  returns 401. Here: `inventoryscanner`.
- **Web installer (supported install path):** `settings.plugins.enabled=true` is the only required manual
  config. pluginHandler loads plugins from the DB UNLESS `settings.plugins.list` is set - that dev branch
  bypasses the DB loader and UI enable/disable, so the README explicitly forbids `list` for installs.
  The installer validates the root config.json via `isValidConfig` (name, shortName, version, description,
  hasAdminPanel:boolean, homepage, changelogUrl, configUrl, repository.type/.url, meshCentralCompat - all
  required; plus downloadUrl for the ZIP), stores it in the DB (status 0 = disabled), then downloads
  downloadUrl and unpacks into plugins/<shortName>/ with exactly one path element removed (=> flat layout,
  sub-folders such as lib/, views/ and tools/ are unpacked with their contents).
  Loading newly enabled plugins needs a server restart. Update detection = refetch configUrl and compare
  the version field (NO tags needed). versionHistoryUrl is intentionally absent: no downgrade picker.
- **`pluginadmin.ashx` GET** → `handleAdminReq(req,res,user)`, `POST` (urlencoded body → `req.body`) →
  `handleAdminPostReq`. Session auth only (cookie `xid`, SameSite from `sessionsamesite`, default `lax`; no CSRF
  token, verified in webserver.js) — the plugin does its own admin gate AND requires the header
  `X-InvScanner-Request: 1` on every POST (`obj.isSameOriginRequest`, 403 otherwise; a cross-site page cannot set
  a custom header without a CORS preflight, which MeshCentral never answers). Host/Origin are not compared on
  purpose (reverse proxies rewrite Host).
- **Views:** `res.render('<name>', data)` ↔ `views/<name>.handlebars` — **case-sensitive** on Linux.
  Only core Handlebars helpers exist (`each if unless with @index @last @key`); no `Object.keys`, no custom helpers.
- **Handlebars PARTIALS work for plugin views (verified v5.3.0, proven live in CI).** `pluginHandler.handleAdminReq`
  does `serv.app.set('views', <pluginPath>/<pin>/views)` before calling the plugin, and `webserver.js` creates the
  engine with `exphbs.engine({ defaultLayout: false })` - i.e. WITHOUT a `partialsDir`. `express-handlebars@8.0.5`
  derives it **per render** from the views path Express resolved:
  `this.partialsDir = this.config.partialsDir || path.join(viewsPath, "partials/")`, and `_getDir` globs
  `**/*.handlebars` (posix) with `_getTemplateName` stripping only the extension - so sub-folders become
  namespaces: `views/partials/panels/x.handlebars` is `{{> panels/x }}`. Two consequences an agent must respect:
  (1) `_getDir` RETHROWS glob errors, so `views/partials/` must exist - `upgradeTreeReady` therefore checks every
  REFERENCED partial (not just the files on disk) before an upgrade restart is triggered; (2) partials are cached
  in `_fsCache`/the Express view cache, so a partial change needs the same restart as a view change (unchanged
  behaviour). The CI container test asserts the `inv-partial-probe` marker in the real panel response.
- **Device-list buttons:** MeshCentral has no plugin API for buttons and no `mainmenuicons` key (verified
  against upstream `views/default.handlebars`; the only consumed `customui` keys are devicesbarbuttons,
  desktopbuttons, terminalbuttons, filesbuttons). This plugin therefore does NOT rely on customui config:
  the exported browser hook `onWebUIStartupEnd` (client fires `pluginHandler.callHook('onWebUIStartupEnd')`
  once after UI startup) appends its three buttons to the static `<span id="devsCustomUIBar">` slot IF that
  slot is still empty (filled = admin-configured buttons; then no injection, no duplicates). The click
  handler replicates `customUIAction`: `defaultValue.substring(6)` of each checked `.DeviceCheckbox`, sent as
  `{action:'uicustomevent', section:'devicesbarbuttons', element:'0', selectedDevices:[...], logmsg:<type>}`
  on the TOP level (NOT `command.src`). MeshCentral rights-checks only `command.src.selectedDevices`, NOT the
  top-level list (verified in meshuser.js `case 'uicustomevent'`), and calls `uiCustomEvent` on every plugin for
  every event from ANY logged-in user - so `uiCustomEvent` itself checks `isAuthorizedAdmin(myparent.user)` and
  accepts only well-formed, de-duplicated `node/<domain>/<id>` strings. `tools/test-plugin.js` simulates the
  whole injection.
- **Browser functions:** listed in `obj.exports`; pluginHandler stringifies them via `Function.toString()` into
  a standalone browser namespace (`obj.<plugin>.<method>`) whose root has NO server properties - exported
  function bodies must therefore never reference `obj.*` (embed literals like the shortName in URLs!).
  Server pushes `{action:'plugin', plugin:'inventoryscanner', method:'inventoryCsv'|'openAssessment', ...}`
  and the front-end calls the exported function. `tools/test-plugin.js` guards this invariant.
- **DB ids:** node `_id` = `node/<domain>/<id>`; sysinfo = `'si' + node._id` (doc under `rec.doc`);
  mesh `_id` = `mesh/<domain>/<name>`.
- **OS fields:** there is **no** `node.os`/`node.platform`. Use `node.osdesc` (display string) and
  `doc.hardware.windows.osinfo.BuildRevision` = `Version + '.' + UBR`, e.g. `10.0.26200.9711` (verified in
  agents/modules_meshcore/computer-identifiers.js; `BuildNumber` = bare `26200` as fallback). Only the full form
  can be compared with the NVD Windows ranges (see the OS matching paragraph below).
- **Sysinfo structure** (verified against meshagent.js): hardware lives under `doc.hardware` —
  `identifiers.{cpu_name,gpu_name[],bios_*,board_*,product_name,chassis_*,storage_devices[]}`,
  `windows.memory[]`, `tpm`, `network.dns[]`.
- **Software & Windows updates are NOT in any MeshCentral DB** (meshagent.js has an open TODO for it). The plugin
  runs its own collector: it sends `{action:'software',type:'installedapps',rights:8}` (no sessionid; since
  MeshCentral commit cdc9582ada, 2026-11-09, the agent refuses software commands without a numeric `rights`
  field - 8 = Remote Control is the least value that permits the read, uninstall types stay refused) and the
  console command `winupdates` (unique `invscanner-*` sessionid) to online agents via `webserver.wsagents[nodeid]`,
  capturing the replies server-side by wrapping `webserver.routeAgentCommand`. A software reply is taken only
  while a request is pending AND it carries no sessionid (a reply with sessionid belongs to a browser's Software
  tab); it is then consumed (not broadcast). Error answers (`{error:...}`) never overwrite the last good list.
  Stored per node under `<datapath>/plugins/inventoryscanner/data/<nodeid>/{software,windowsupdates}.json`.
  Only Critical/Important pending updates count towards the `WINDOWS-UPDATES` finding.
- **Notifications:** `obj.meshServer.DispatchEvent(['*'], obj, {type:'notify', domain:'', ...})` — ephemeral browser toast for
   logged-in admins + entry in the server event log. No built-in email. `domain:''` is REQUIRED (v4.3.0):
   webserver.js `obj.subscribe` puts every `siteadmin == 0xFFFFFFFF` user - sub-domain admins too - on `'*'`, and
   meshuser.js `HandleEvent` filters only by `event.domain`; without it tenant admins received our scan toasts.
   Device events (`wgRaiseNodeEvent`) carry the node's own domain.
- **Server → device file delivery (v4.0.0, verified in webserver.js `handleUploadFileBatch` +
  `handleAgentDownloadFile` and agents/meshcore.js `case 'wget'`/`serverFetchFile`):** a message
  `{action:'wget', overwrite:true, createFolder, urlpath:'/<domainurl>agentdownload.ashx?c='+cookie, path, folder,
  servertlshash}` sent over the agent's websocket makes the agent HTTPS-GET that URL **from its own server target**
  (`getServerTargetUrlEx('*/')` → `mesh.ServerUrl`) and stream the body to `path`. The URL is served WITHOUT a
  session: `agentdownload.ashx` requires `?c=` = `parent.encodeCookie({a:'tmpdl', d:domainId, nid:nodeid, f:file},
  parent.loginCookieEncryptionKey)` and then serves `<filespath>/tmp/<f>` (`f` through `common.IsFilenameValid`);
  the cookie is decoded with a **5-minute** timeout → mint it at dispatch time, never earlier. TLS is trusted by
  comparing the server certificate to the control-channel hash (`servertlshash` = hex of
  `webserver.webCertificateFullHashs[domain]`, unless `args.ignoreagenthashcheck`) — no certificate import on
  devices. **wget answers NOTHING to the server** (failures surface only as session-less console text), and a
  non-`overwrite` wget silently skips an existing file → the deploy engine always uses `overwrite:true` + a unique
  random file name and lets the install script verify the SHA-256 before executing. Upstream batch upload sends
  wget only to agents connected to THIS server (its own `TODO: peer servers`) — same limitation here.
- **MeshCentral's file layout (verified `getServerFilePath`/`handleUploadFileBatch`):** server files live under
  `parent.filespath` (= `<install>/meshcentral-files` or `settings.filespath`) as
  `domain[-<x>]/mesh-<group>` (Server Files of a device group) and `domain[-<x>]/user-<id>` (My Files);
  the agent-download staging area is the fixed `<filespath>/tmp` folder.

## Plugin routes & data contracts (current state)

GET `pluginadmin.ashx?pin=inventoryscanner`:

| `action` | Handler | Result |
|---|---|---|
| `show` (or no `action`, v4.3.2 - the plugin list link) | `showAssessmentPanel` | renders `assessment` with `{shortName, meshList, lastUpdate, lastScan, scanIntervalHours, totalCves, version}` (version from the manifest beside the plugin file) |
| `scan` | `assessmentScan` | JSON via `scanMultiMeshCves(meshIds, cb, opts)`; `?mesh=<id>,<id>,...` (comma-separated). `?cached=1` answers **only** from the stored snapshot `obj.scanResults` (no device is touched; payload carries `cached:true`, `cacheTime`, `missing:[meshIds]`, and `scanning:true` when a live pass is running) - that is what opening the page does since v4.4.0. Without it the devices are really scanned (`opts.store` writes the new snapshot); a second live request with the same sorted mesh set **joins** the running one (`obj.scanInFlight`) instead of doubling the work. |
| `report` | `vulnerabilityReport` | renders `report` with `{shortName, report: buildOverallReport(), totalCves, lastUpdate}` |
| `deviceReport` | `deviceReport` | renders `deviceReport`, same data |
| `export` | `exportCsv` | streams a CSV **attachment** for ALL non-deleted nodes (`type=hardware|software|vulns`, default vulns; invalid → 400). UTF-8 BOM, `Content-Disposition: attachment; filename=<Base>_<timestamp>.csv`; built with the same `buildCsvForNodes` as the toolbar exports - **sorted column by column, left to right** (Group, Host Name, then the rest) since v4.4.0. Intended for bookmarks and the panel top nav. |

POST body `action=`:

| action | Keys | Notes |
|---|---|---|
| `save_assessment` | `meshId` or `meshIds` (comma list), `cveId`, `assessment`, `comment` | comment **mandatory**; id must match `CVE-\d{4}-\d{4,}` or be `WINDOWS-UPDATES` / `OS-EOL`; mesh ids validated `^mesh/[^:]+$`; comment trimmed, ≤1000 chars, stored **raw** |
| `flag_false_positive` | `meshId(s)`, `cveId`, `comment?` | comment **optional** (empty stays empty); sets `assessment:'UNKNOWN', flagged:true` |
| `unflag_false_positive` | `meshId(s)`, `cveId` | deletes flagged entries for all given meshes |
| `get_cpe_table` | — | `{entries:[{match,vendor,product,licenseType,source:'remote'|'custom'}], cpeTable:{source:'remote'|'none',updated,url,enabled,entries}}`; a `kind`
    (driver/firmware) table row is shown as `vendor:'-', product:'excluded: <kind>'` instead of a CPE pair; `licenseType` is always a
    string and is `''` when the row carries no curated annotation (v5.6.0); `source:'none'`
    means NO table file could be loaded - the curated stage is then empty (there is no in-code fallback list since v4.2.0) |
| `delete_cpe_table` | `match`,`vendor`,`product` | custom entries only (table rows live in cpe-table.json and can be shadowed, not deleted) |
| `add_cpe` | `match`,`vendor`,`product`, optional `licenseType` | regex validated via `new RegExp`; custom wins over the maintained table; `licenseType` goes through `sanitizeLicenseType` and an unusable value is dropped while the mapping is still saved (v5.6.0) |
| `wg_get_config` | — | effective wingetUpdater config + per-key sources + queue state |
| `wg_save_config` | enabled, updateMeshes(csv), excludeNodes(csv), ignorePackages(JSON), pinSync (intervalHours accepted but ignored) | validates EVERYTHING, writes overlay, `rescheduleAll()`; the panel calls it automatically on EVERY Updates-tab change (switches, groups, ignore add/remove, exclusions, "+ ignore" buttons) - no manual-save footgun since v2.7.0 |
| `wg_run` | optional `nodeIds`(csv; overrides scope+exclusions), `dry`('true'), `pkgId` + `mode`('update'\|'uninstall') | manual batch; per-device or dry test runs; {busy} while one runs. With `pkgId` the whole batch runs restricted to that ONE package (`$invOnly` guard in the script) - `mode:'uninstall'` needs a valid `pkgId`, is never a dry run and never without one (rejected). Scope without `nodeIds` = `wgTargetNodes`: `updateMeshes` gates
    scheduled/sweep runs ONLY, every manual and package run covers ALL non-excluded Windows nodes |
| `wg_status` | — | every non-deleted WINDOWS node (`wgIsWindowsNode`: reported `osdesc` must contain 'windows'; no osdesc yet = kept; phones/Linux hidden). Each row: `host` (rname-first) + `given` (admin name, used for labels/sort); malformed records tolerated. `last.rows:[{id,name,from,to,state,exit,log}]` = EVERY package of the last run
    (dry or real, ≤200) - the panel's row expander shows them with the outcome (failed rows carry exit code
    incl. hex + winget's own message), "+ ignore" pushes one onto `ignorePackages` and saves immediately;
    failed packages additionally get one `FAILED` line per package in `winget-update.log`, and upgraded
     packages that match (exactly or as substring) an ignore entry raise a `WARNING` line there |
| `wg_programs` | — | the PACKAGES view (v3.0.0): aggregates `wgResults` per package id -> `{packages:[{id,name,ready,ok,failed,skipped,devices:[{node,label,state,from,to,time,dry}]}],note}` (≤400 packages, ≤200 devices each, sorted by ready+failed). `label` = admin given name first, then host name, then id; results of deleted devices are dropped; `not-installed` counts into `skipped` |
| `get_log` | `type` = nvd\|winget\|os\|deploy\|reset\|wu\|reboot\|license\|asset\|users\|syslog\|net\|tasks\|startup\|services\|shares\|policies\|restrictions\|templates\|printers\|collections\|byname | whitelisted log tail (last 300 lines) |
| `sw_files` | — | installer library `{files:[{id,name,ext,size,sha256,time,by}], parts:[{uploadId,bytes}], limits:{chunkBytes,maxBytes,exts}, note}` |
| `sw_upload` | `uploadId` (hex 8..40), `name`, `index`, `data` (base64url ≤ `chunkBytes` raw), `last` | chunked upload into `software/parts/<id>.part`; `{ok,next}`, order-error `{error,next,have}` or `{done,file}` (hash computed, committed as immutable `<newid>.<ext>`) |
| `sw_delete_file` | `fileId` | removes an unused library entry + its file; refused (error) while a NOT-done task references it |
| `sw_rescan_library` | — | indexes NEW files placed in `software/files/` on the server (renamed to `<id>.<ext>`, display name kept; files that already are `<id>.<ext>` of an index entry are left alone - before v4.3.0 every rescan re-imported and renamed them), drops vanished entries; `{added,removed,failed,files}` |
| `sw_serverfiles` | — | MeshCentral Server Files listing `{folders:[{meshId,name,files:[{name,size,time}]}], note}` from `<filespath>/domain[-x]/mesh-<grp>`, dot-files/invalid names hidden |
| `sw_devices` | — | every non-deleted node `{devices:[{id,host,given,group,meshid,online,platform:'windows'\|'linux'\|'other',os}]}` (platform via `osPlatformOf`) |
| `sw_create_task` | `source` ('library'\|'serverfile'), `fileId` or (`meshId`+`fileName`), `args?`, `nodeIds`(csv) and/or `meshIds`(csv) | validates everything (ids, name, ext ∈ SW_EXTS, args via `swSafeArgs`), expands locations, caps at `SW_MAX_DEVICES` (500), creates the task and queues all devices → `{taskId, devices, note}`; offline devices stay 'queued' until connect/sweep |
| `sw_status` | — | `{tasks:[{id,created,fileName,ext,args,size,sha256,done,sourceType,createdBy,counts:{ok,failed,queued,running,other},devices:[≤150 {node,state,time,exit,note,platform,reboot}],total}], active, queued, running}` (open tasks first, ≤60) |
| `sw_retry_task` | `taskId` (hex-validated, hasOwnProperty), optional `nodeIds` | re-queues not-ok devices (default: everything but ok/running) → `{success, devices}` |
| `sw_cancel_task` | `taskId` | queued devices → 'cancelled' (running sessions finish normally), queue entries dropped → `{success, cancelled, note}` |
| `os_run` | `mode` = update\|upgrade, optional `nodeIds` (csv) | v3.5.0 manual OS batch (`osStartBatch`); `update` = every non-excluded node with `osPlatformOf` windows\|linux, `upgrade` = only nodes where `osUpgradeInfo` says outdated AND has a method; explicit ids are filtered by the same rule; {busy} while a winget or OS batch runs |
| `os_status` | — | every Windows/Linux node: `platform, os, online, excluded, outdated, upgradable, target, note, last, pending` + `running, mode, active, queued, current:{windows11, ubuntuLts}` |
| `dr_status` | — | (v4.5.0) every Windows node `{devices:[{id,host,given,group,os,online,excluded,probe,hasProbe,modes:{clean,keepfiles},last,pending}], minBuild, pending:[nodeids]}` - cached probe + last reset, no agent command sent |
| `dr_probe` | `nodeId` | (v4.5.0) dispatches the read-only probe on `invscanner-dr-<node>` (runcommands type 1); {started} or {error} (offline / non-Windows / a busy session). The answer arrives on the route hook |
| `dr_reset` | `nodeId`, `mode` (`clean`\|`keepfiles`), `confirm` (typed device name), `bitlockerAck` (`true` for a clean reset past BitLocker) | (v4.5.0) one of the TWO rebooting actions (the other is `reboot_now`): gated on a fresh passing probe + a correctly typed name + (clean) BitLocker ack, then dispatches `systemreset -cleanpc/-keepfiles -noUI`; {started,mode} or {error}. The device restarts into WinRE, so the reply is often replaced by the offline transition |
| `wu_diag` | `nodeId` | (v4.6.0, issue #3) dispatches the read-only Windows Update diagnose on `invscanner-wu-<node>` (runcommands type 1): WU services + start types, whether a reboot is pending + when Windows will restart automatically, the download-cache size and the last `WindowsUpdateClient` errors. {started} or {error} (offline / non-Windows / busy). Changes nothing on the device |
| `wu_repair` | `nodeId` | (v4.6.0) applies the troubleshooter's "fix" steps DIRECTLY (the `Get/Invoke-TroubleshootingPack` cmdlets are gone since Win10 1709): restart BITS/wuauserv/appidsvc/cryptsvc/msiserver, reset `SoftwareDistribution\Download` + `System32\catroot2`, re-assert Automatic start types. {started} or {error}. **Never reboots** - the answer reports `rebootTriggered=false` and any pending reboot with when Windows handles it; a locked file shows as a `partial` step |
| `reboot_notify` | `nodeId`, `message` | (v4.7.0, issue #6) sends a message to the logged-on user of a Windows/Linux device WITHOUT rebooting (Windows `msg *`, Linux `wall`); also reports whether a reboot is already pending and who is logged on. {started} or {error} (offline / macOS or no reported OS / busy). Message is sanitized (control chars + quoting chars stripped, ≤200) and travels base64 |
| `reboot_now` | `nodeId`, `secs` (0..3600, default 60 grace), `message`, `confirm` (typed device name) | (v4.7.0) the SECOND explicit reboot path: after a typed-name confirm, restarts one Windows/Linux device with a grace period, messaging the user through the OS shutdown banner (`shutdown /r /t` / `shutdown -r +m`, plus a `msg`/`wall` heads-up). {started,platform,secs} or {error}. Never batched/scheduled; abort within the grace with `shutdown /a` (Win) / `shutdown -c` (Linux) is noted in the result |
| `lic_status` | — | (v4.8.0, issue #7) Windows devices `{devices:[{id,host,given,group,os,online,collected:{time,found,ms,apps,error,msLicensed,msNotLicensed,msUnknown}|null,pending}], enabled, running}` - collected license summary per device, no command sent. The three `ms*` counters (v5.6.0) come from `msLicenseSummary` and report the ACTIVATION state of the Microsoft licenses; a missing status code counts as `msUnknown`, never as a violation. No value, no key, no edition string. |
| `lic_collect` | `nodeId` OR `all:'true'` | (v4.8.0) runs the READ-ONLY license extraction (registry value / file regex-jsonfield-line / WMI property) built from the curated+custom rule table on one (or all online) Windows device(s). Refused while `licenseCollectionEnabled` is off (default). {started} / {started,devices} or {error}; the marker answer is stored in `data/<node>/license.json` |
| `get_license_table` | — | (v4.8.0) the full license rule table `{entries:[{match,label,rules,source:'table'|'custom'}], licenseTable:{source,origin,updated,url,tableEnabled,entries,custom}}` |
| `add_license` / `remove_license` | match, label, rules (JSON array) / index | (v4.8.0) custom rule editor; every field validated (`isSafeTableRegex`, type ∈ registry/file/wmi, lengths, ≤8 rules) before storing to `license-custom.json`; custom wins over the table |
| `lu_list` | `nodeId` | (v5.7.0, issue #11) dispatches the READ-ONLY account+profile listing on one Windows/Linux device (`invscanner-lu-` session, type 1 Windows / type 3 Linux); refused offline, on other platforms and while any engine holds the device. The answer is stored in `local-users.json` and keeps its own `listTime` - an apply run never wipes the listing |
| `lu_get` | `nodeId` | (v5.7.0) the STORED last listing of one device (`{data:{time,listTime,users,profiles,results,error}, pending}`); no device traffic - the device list's Details DIALOG renders this and only re-reads the device via its Read button |
| `lu_status` | — | (v5.7.0) every Windows/Linux device `{devices:[{id,host,given,group,os,platform,online,last:{time,listTime,users,admins,profiles,orphans,ops,error}|null,pending}], running}`; counts only, never a password |
| `lu_apply` | `nodeId`, `ops` (JSON array), `password`, `password2` | (v5.7.0) runs a validated DATA-ONLY op list on one device: add/setpw/enable/disable/rename/delete/deleteprofile (`luSanitizeOps`; one bad op refuses the whole list). The two password fields are compared SERVER-side and the password must be 8-120 chars when an op needs one; it is embedded base64 in the one-shot script and nowhere else |
| `lu_setpw` | `nodeIds` (csv, 1-200), `target` ('builtin'\|'named'), `accountName`, `password`, `password2` | (v5.7.0) sets ONE password for the chosen administrator account on every ticked ONLINE device, one run each; 'builtin' is resolved ON the device (RID 500 / uid 0). Offline/unsupported/busy devices are reported in `skipped` with a reason, never queued. Answers immediately `{started, devices, skipped}` |
| `lg_list` | `nodeId` | (v8.1.0, issue #31) reads the local groups of ONE Windows device on the local-users session (run kind `groups`): every group with its members as SIDs, every local account as an add candidate, and the SID the agent runs as; stored in the same `local-users.json` record (fields `groups`, `groupUsers`, `agentSid`, `groupsTime`) without touching the account listing. Linux is refused with the reason. |
| `lg_apply` | `nodeId`, `ops` (JSON array: add/remove of member SID in group SID), `confirm` (typed device name) | (v8.1.0, issue #31) changes group membership on ONE device, validated against the stored listing (the group must be one it reported, a remove must name a member it saw, an add a member that exists somewhere it reported) and against the three guards (the agent's own SID, the built-in administrator, the only-enabled-administrator estimate server-side; the device re-checks all of them authoritatively). One unusable op refuses the whole list. |
| `lu_delprofiles` | `nodeId`, `sids` (csv, 1-60), `confirm` (typed device name) | (v5.7.0) permanently removes the ticked profiles on ONE device. Refuses unless `confirm` equals the device name, unless every SID is in the stored listing, and unless no ticked profile is loaded; the device refuses again (loaded/special profiles, and on Linux a uid with != 1 home directory). Irreversible by design - there is no batch and no schedule for it |
| `lu_status` / `lu_get` | — / `nodeId` | see the module row above |
| `sy_status` | — | (v5.8.0, issue #14) every Windows/Linux device `{devices:[{id,host,given,group,meshid,os,platform,online,custom,last:{time,listTime?,events,errors,error}|null,pending}], intervalHours, maxCustomFiles, running}` - counts only, never event text |
| `sy_collect` | `nodeId` OR `all:'true'` | (v5.8.0) dispatches the READ-ONLY event/log collection on one device or every online Windows/Linux device (paced, `sySweepOnce`); refused offline, on other platforms and while any engine holds the device |
| `sy_get` | `nodeId` | (v5.8.0) the STORED events + the configured custom paths of one device (`{data, custom, maxCustomFiles, pending}`); no device traffic - since v5.8.1 this is what the device list's Details dialog renders, which is why no engine page needs a device picker |
| `sy_search` | `text`, `level`, `source`, `meshId`, `nodeId`, `from`, `to`, optional `groups:'1'` | (v5.8.0) searches the stored events server-side (`{hits:[{nodeId,device,group,time,src,lvl,id,prov,msg}] (<=500, newest first), total, groups?}`); ids are format-validated (a well-formed but unknown mesh id yields no hits, not an error) |
| `sy_correlate` | — | (v5.8.0) `{groups:[{key,src,id,lvl,prov,shape,devices,deviceNames,count,newest}]}` - stored events grouped by source+id+level+message shape, only groups seen on >1 device, biggest first, capped 50 |
| `sy_custom_get` / `sy_custom_save` | `nodeId` / `nodeId`, `paths` (array or newline text) | (v5.8.0) the per-device log file list (`sy_custom_get` also answers `maxCustomFiles`, v5.8.1); save validates with `sySanitizePaths(list)` against the CONFIGURED maximum and REFUSES the whole list naming the offenders when one path is unusable (configuring logs must not silently half-apply); stored in `syslog-custom.json` |
| `net_status` | — | (v5.9.0, issue #12) every Windows/Linux device `{devices:[{id,host,given,group,os,platform,online,last:{time,listTime,adapters,addresses,routes,wifis,ip,ops,error}|null,pending}], running}` - counts plus the primary IPv4 address, never a passphrase |
| `net_list` | `nodeId` | (v5.9.0) dispatches the READ-ONLY network listing on one Windows/Linux device (`invscanner-net-` session, type 1 / type 3); refused offline, on other platforms and while any engine holds the device. The answer is stored in `network-settings.json` with its own `listTime`, so an apply run never wipes the listing |
| `net_get` | `nodeId` | (v5.9.0) the STORED listing of one device (`{data:{time,listTime,adapters,addresses,routes,dns,wifis,results,error,networkManager}, pending}`); no device traffic - this is what the device list's Details dialog renders |
| `net_apply` | `nodeId`, `ops` (JSON array), `confirm` (typed device name - required for risky ops), `riskAck` ('true' - required for address/DHCP/route/profile-add), `wifiKey` + `wifiKey2` | (v5.9.0) runs a validated DATA-ONLY op list on ONE device: setdns/setip/setdhcp/addroute/delroute/addwifi/delwifi/connectwifi/disconnectwifi (≤ 20 ops, at most ONE addwifi per run). `confirm` is re-checked against the device name server-side; a passphrase is compared twice, embedded base64 in the one-shot script, never stored/logged/returned, and REFUSED on Linux. Offline/unsupported/busy devices answer an error, they are never queued |
| `tsk_status` | — | (v5.10.0, issue #13) every Windows/Linux device `{devices:[{id,host,given,group,os,platform,online,last:{time,listTime,tasks,total,own,disabled,failed,crons,timers,ops,error}|null,pending}], running}` - `own` excludes the operating-system tasks, `failed` counts tasks whose last result code is neither 0 nor the informational 267009/267011 |
| `tsk_list` | `nodeId` | (v5.10.0) dispatches the READ-ONLY listing on one Windows/Linux device (`invscanner-tsk-` session, type 1 / type 3); refused offline, on other platforms and while any engine holds the device. Stored in `scheduled-tasks.json` with its own `listTime`, so an apply run never wipes it |
| `tsk_get` | `nodeId` | (v5.10.0) the STORED listing of one device (`{data:{time,listTime,tasks,crons,timers,total,results,error}, pending}`); no device traffic - this is what the device list's Details dialog renders |
| `tsk_apply` | `nodeId`, `ops` (JSON array), `confirm` (typed device name - required for create/change/delete/run) | (v5.10.0) runs a validated DATA-ONLY op list on ONE device: enable/disable/delete/run/create/change (≤ 20 ops). `confirm` is re-checked against the device name; a task under `\Microsoft\` is refused before dispatch (and again on the device); `run` on Linux is refused with a reason; the command text is capped, stripped of control characters and never logged. Offline/unsupported/busy devices answer an error, they are never queued |
| `sta_status` | — | (v6.1.0, issue #15) every Windows/Linux device `{devices:[{id,host,given,group,os,platform,online,last:{time,listTime,entries,disabled,runonce,users,skippedUsers,ops,error}|null,pending}], running}` - counts only, never a command line |
| `sta_list` | `nodeId` | (v6.1.0) dispatches the READ-ONLY listing on one Windows/Linux device (`invscanner-sta-` session, type 1 / type 3); refused offline, on other platforms and while any engine holds the device. Stored in `startup-programs.json` with its own `listTime`, so an apply run never wipes it. A user hive is never mounted - a profile that is not loaded is counted in `skippedUsers` |
| `sta_get` | `nodeId` | (v6.1.0) the STORED listing of one device (`{data:{time,listTime,platform,entries,users,skippedUsers,results,error}, pending}`); no device traffic - this is what the Manage dialog branch renders |
| `sta_apply` | `nodeId`, `ops` (JSON array) | (v6.1.0) runs a validated DATA-ONLY op list on ONE device: **enable / disable only** (<= 20 ops, one unusable op refuses the whole list). No typed device name is asked for, because nothing is destroyed and the change is reversible. An op must name an entry the stored listing reported - including its bitness (`wow`) - and carries the approval subkey (`appr`) the listing found the state in; RunOnce entries, unloaded hives and (on Linux) entries outside a user's own autostart directory are refused. Offline/unsupported/busy devices answer an error, they are never queued |
| `svc_status` | — | (v6.2.0, issue #16) every Windows/Linux device `{devices:[{id,host,given,group,os,platform,online,last:{time,listTime,services,total,running,stoppedAuto,disabled,failed,own,ops,error}|null,pending}], running}` - `stoppedAuto` counts the Windows services whose start type is automatic but that are NOT running, `failed` the Linux units in state failed; `own` is the number of services this plugin will never change because they run the agent |
| `svc_list` | `nodeId` | (v6.2.0) dispatches the READ-ONLY listing on one Windows/Linux device (`invscanner-svc-` session, type 1 / type 3); refused offline, on other platforms and while any engine holds the device. Stored in `services.json` with its own `listTime`, so an apply run never wipes it |
| `svc_get` | `nodeId` | (v6.2.0) the STORED listing of one device (`{data:{time,listTime,platform,services,total,ownService,results,error}, pending}`); no device traffic - this is what the two Manage-dialog branches render |
| `svc_apply` | `nodeId`, `ops` (JSON array), `confirm` (typed device name - required for stop/restart/disable/change/create) | (v6.2.0) runs a validated DATA-ONLY op list on ONE device: start/stop/restart/enable/disable/change/create (≤ 20 ops, one unusable op refuses the whole list). `confirm` is re-checked against the device name; an op must name a service the stored listing reported (a `create` must NOT); the agent's own service and a service whose configuration is unreadable are refused before dispatch and again on the device; a service name never becomes script text (it travels base64 and is passed as one argv element). There is no delete. Offline/unsupported/busy devices answer an error, they are never queued |
| `sh_status` | — | (v6.3.0, issue #17) every Windows/Linux device `{devices:[{id,host,given,group,os,platform,online,last:{time,listTime,shares,total,open,wide,broken,hidden,readOnly,admin,runAs,maps,ops,error}|null,pending}], running}` - `open` counts the shares that grant modify or full access to Everyone/Anonymous/Guests (the identities that need no sign-in), `wide` the shares open to every authenticated account, `broken` the shares whose folder is gone, `readOnly` the ones this plugin will never change, and `admin:false` means this agent cannot change anything on that device |
| `sh_list` | `nodeId` | (v6.3.0) dispatches the READ-ONLY listing on one Windows/Linux device (`invscanner-sh-` session, type 1 / type 3); refused offline, on other platforms and while any engine holds the device. Stored in `shared-folders.json` with its own `listTime`, so an apply run never wipes it |
| `sh_get` | `nodeId` | (v6.3.0) the STORED listing of one device (`{data:{time,listTime,platform,source,shares,total,maps,users,skippedUsers,openError,admin,runAs,unresolved,namesFromTableOnly,samba?,nfsd?,results,error}, pending}`); no device traffic - this is what the two Manage-dialog branches render |
| `sh_apply` | `nodeId`, `ops` (JSON array), `confirm` (typed device name - required for create/change/delete/grant) | (v6.3.0) runs a validated DATA-ONLY op list on ONE device: create/change/delete/grant/revoke/block/unblock (≤ 20 ops, ≤ 20 permission entries on a create, one unusable op refuses the whole list). `confirm` is re-checked against the device name; an op must name a share the stored listing reported (a `create` must NOT) and a built-in administrative, clustered, Samba or foreign-defined share is refused before dispatch and again on the device; identities travel as the SID the listing reported, never as a name resolved on the server; no folder (NTFS) permission is ever written. Offline/unsupported/busy devices answer an error, they are never queued |
| `gp_status` | — | (v6.4.0, issue #20) every WINDOWS device `{devices:[{id,host,given,group,os,platform,online,last:{time,listTime,values,total,machine,user,resolved,unknownKind,admxPolicies,admxFiles,localPol,domain,domainName,admin,runAs,gpoTime,gpos,gpoError,updateTime,updateExit,ops,error}|null,pending}], running}` - `resolved` counts the values a policy definition of that device declares, `unknownKind` the values whose kind Windows would not name, `localPol` whether gpedit.msc ever wrote a local policy file |
| `gp_list` | `nodeId` | (v6.4.0) dispatches the READ-ONLY listing on one Windows device (`invscanner-gp-` session, type 1); refused offline, on Linux and while any engine holds the device. Stored in `group-policies.json` with its own `listTime`. Measured: 1.4 s for 214 values plus the ADMX index. **v6.10.0:** `gp_admx` grew two modes beside the free-text search - a BATCHED exact-name lookup (`names`, up to `GP_MAX_ADMX_NAMES` 200, one unusable name refuses the whole list because a silently dropped name would answer "this device does not define that policy") and a CATEGORY CENSUS (`census:'true'`, one row per category with its policy count, `GP_MAX_ADMX_CATEGORIES` 600). Both measured at ~3.3 s per run regardless of mode, which is what makes a per-device privacy inventory possible at all: 274 single searches would take about fourteen minutes. The census sum equals the policy count exactly (3560 over 384 categories, 0 policies without a category), so it accounts for every policy. New stored fields `admxNames`, `admxCensus`, `admxCategories`, carried over like the other admx fields. **v6.9.1:** both ADMX loops skip a null element - `@($null)` is an array holding ONE `$null`, so the 2 of 224 files that declare categories but no policy (`Windows.admx`, `WindowsProducts.admx`) used to inflate `admxPolicies` to 3562 where the true count is 3560; the index map was unaffected, only the count that evidences completeness |
| `gp_get` | `nodeId` | (v6.4.0) the STORED state of one device (`{data:{...,values,admxHits,gpos,cses,results,...}, pending}`); no device traffic - this is what both Manage-dialog branches render |
| `gp_audit` | `nodeId` | (v8.2.0, issue #32) reads the Advanced Audit Policy of ONE Windows device (`auditpol /get /category:*`, run kind `audit`): one entry per category with its subcategories and what each records; stored as `audit`/`auditTime` in the group-policy record, shown in the Security-settings branch. Read-only - the write direction is deliberately not built yet. Linux refused with the reason. |
| `gp_admx` | `nodeId`, `query`, or `names` (csv/array, <=200 exact policy names), or `census` ('true'), or `categories` (csv/array, <=600 category references - v6.10.1) | (v6.4.0) searches the policy definitions OF THAT DEVICE (≤ 120 characters, no quoting character, travels base64) and answers `{admxQuery,admxLang,admxMatched,admxFiles,admxPolicies,admxHits:[{name,display,admx,pclass,key,valueNames,listOn,listOff,options:[{id,kind,valueName,implied,values:[{label,value}]}]}]}`. Its own run kind, measured at ~3 s. **v6.10.1:** a `categories` run answers every policy of those categories (match order names -> categories -> query, wide hit cap) plus `askedCategories`, stored as `admxAskedCategories`, so a category browse and an availability check - which write the same `admxHits` - stay distinguishable. A search hit now also carries the ELEMENT value names, not only the policy-level one (before, `AllowTelemetry` and the whole `LetAppsAccess*` family answered an empty `valueNames`) |
| `gp_gpo` | `nodeId` | (v6.4.0) the SLOW read of which GPOs the device applies (`gpresult /x /f /scope:computer` into the ACL-protected folder, parsed, deleted): `{gpos:[{name,path,enabled,isValid,filterAllowed,accessDenied,somPath,appliedOrder,linkEnabled,noOverride}],cses:[{id,name,begin,end,error}],gpoReadTime,gpoScope,gpoSlowLink,gpoDomain,gpoExit,gpoMs,gpoOutput,gpoError}`. Answers `{started,slow:true}`; 45-84 s measured, ten-minute watchdog. A device without a protected folder refuses the run with the reason |
| `gp_apply` | `nodeId`, `ops` (JSON array), `confirm` (typed device name) | (v6.4.0) runs a validated DATA-ONLY op list on ONE device: `set`/`remove` (≤ 20 ops, one unusable op refuses the whole list). `confirm` is re-checked against the device name; a path outside the two policy roots is refused before dispatch and again on the device; only a value is ever written or removed, never a key. Each result reports the previous kind and value |
| `gp_update` | `nodeId` | (v6.4.0) forces ONE device to re-read its policy (`gpupdate /force`, 75 s measured). Needs no typed name because it writes no value of its own. Answers `{started,slow:true}`; the stored result carries the exit code, the duration, the device text verbatim and `rebootPending` from the two standard registry keys |
| `gp_bulk_apply` | `nodeIds` (csv, 1-200), `riskAck` (`true`), `hive`, `path`, `name`, `type`, `value` | (v6.4.0) writes ONE policy definition to every selected online Windows device, one run each (the `lu_setpw` pattern). Refused without `riskAck` and with an unusable definition - for the WHOLE fleet, not per device. Answers immediately `{started,devices,skipped:[{node,reason}],background:true}`; offline, non-Windows and busy devices are skipped with a reason, never queued |
| `gp_bulk_update` | `nodeIds` (csv, 1-200) | (v6.4.0) runs `gpupdate /force` on every selected online Windows device, one run each, in parallel. Answers immediately `{started,devices,skipped,background:true,slow:true}` |
| `sr_status` | — | (v6.5.0, issue #21) every WINDOWS device `{devices:[{id,host,given,group,os,platform,online,last:{time,listTime,srpExists,srpCount,srpDisallowed,srpUnrestricted,srpDefault,alRules,alDeny,alMode,alLocalError,appidState,agentKnown,admin,runAs,testTime,ops,error}|null,pending}], running}` - `srpDisallowed`/`alDeny` count the rules that BLOCK programs, `alMode` lists the enforcing collections, `agentKnown:false` means no change can be checked and every mutation will be refused |
| `sr_list` | `nodeId` | (v6.5.0) dispatches the READ-ONLY listing on one Windows device (`invscanner-sr-` session, type 1); refused offline, on Linux and while any engine holds the device. Stored in `software-restrictions.json` with its own `listTime`. Measured: 2.0 s for twelve SRP rules plus the AppLocker policy, the service and the events |
| `sr_get` | `nodeId` | (v6.5.0) the STORED state of one device (`{data:{...,srpRoot,srpRules,alRules,alCollections,alLocalError,appid,events,tests,results,...}, pending}`); no device traffic - this is what both Manage-dialog branches render |
| `sr_test` | `nodeId`, `files` (array or comma/newline text, 1-12 absolute paths, no wildcards) | (v6.5.0) asks the device whether those programs would be allowed to run: `{tests:[{file,exists,alDecision,alRule,alError,srpDecision,srpRule,srpLevel,sha1,sha256}]}`. READ-ONLY, needs no typed name, answers `{started,files,slow:true}` - the first `Test-AppLockerPolicy` of a session costs ~43 s |
| `sr_apply` | `nodeId`, `ops` (JSON array), `confirm` (typed device name) | (v6.5.0) runs a validated DATA-ONLY op list on ONE device: the ten operations (≤ 20 per run, one unusable op refuses the whole list). `confirm` is re-checked against the device name; the device determines its own agent executable and REFUSES every mutation when it cannot, tests every AppLocker candidate against it before applying, and computes the SRP lock-out cases itself. Only a rule subkey is ever created or removed |
| `sr_bulk_apply` | `nodeIds` (csv, 1-200), `riskAck` (`true`), `op` (JSON object) | (v6.5.0) writes ONE rule definition to every selected online Windows device, one run each (the `gp_bulk_apply` pattern). Refused without `riskAck` and with an unusable definition - for the WHOLE fleet, not per device. Every device still runs its own lock-out guard. Answers immediately `{started,devices,skipped:[{node,reason}],background:true}`; deleting a rule is deliberately not bulk-capable |
| `dt_list` | — | (v6.6.0, issue #22) every template with its counts `{templates:[{id,name,note,modified,modifiedBy,counts,missing}], sections:[{key,label,platforms,allowed}], excluded, caveats, limits, running}` - the additive vocabulary and the four caveats travel with the list so the panel states the rules without a second request. No device traffic |
| `dt_get` | `templateId` | (v6.6.0) ONE template `{template:{...,packages:[{source,fileId,name,ext,size,args,exists,missing}],sections:[{key,label,platforms,ops:[{op,target,full}]}],counts}, missing, caveats, refusals}`. `target` is the short label (no path, pattern, value or SID - it is what a list row may show), `full` is the stored definition itself, so the editor re-saves without losing a field. `refusals` is every operation a template never carries, each with its reason |
| `dt_save` | `templateId?`, `name`, `note?`, `packages` (JSON array), `sections` (JSON object) | (v6.6.0) create (no id) or update (id). Every definition is validated by the OWNING engine's sanitizer and then by the additive vocabulary; ONE unusable definition refuses the whole save with the reason, so a half-stored template cannot exist. Refused without a name, with an empty template, with an excluded section key (naming why), with a secured WLAN profile, and past `DT_MAX_TEMPLATES` (50) |
| `dt_add_op` | `templateId`, `section`, `op` (JSON object) | (v6.6.0) append ONE definition to one section (≤ `DT_MAX_OPS` 20). This is what lets the editor offer every engine's operations without a second copy of any form: the definition is the same object that engine's own dialog builds, and the server validates it with that engine's sanitizer |
| `dt_remove_op` | `templateId`, `section`, `index` | (v6.6.0) drop one definition by its index. Changes nothing on any device |
| `dt_delete` | `templateId` | (v6.6.0) remove a template; refused while a run of it is in flight. Deletes no device state - a template is only a definition |
| `dt_apply` | `templateId`, `nodeIds` (csv, 1-200), `riskAck` (`true`) | (v6.6.0) run ONE template on every selected device. Refused without `riskAck`, for an unknown template, for a template that is no longer usable, and FOR THE WHOLE RUN when a package reference no longer resolves (naming the package - never silently skipped). Offline, unsupported-platform and busy devices are reported in `skipped` with a reason, never queued. Answers immediately `{started,devices,skipped,background:true,batchId,sections,packages,note}`; the sections then run one at a time per device and the packages are handed to the deployment engine when every device run finished |
| `dt_status` | optional `nodeId` | (v6.6.0) `{running,runs:[{running,templateId,templateName,since,idx,total,current,sections,order}],batches:[{id,templateName,actor,open,devices,deployed,taskIds}],device,results}` - the live runs, the batches with the deploy task each package became, and the last run of one device. No device traffic |
| `pr_status` | — | (v6.7.0, issue #24) every Windows/Linux device `{devices:[{id,host,given,group,os,platform,online,last:{time,listTime,printers,machine,connections,total,shared,attention,jobs,ports,drivers,spooler,admin,runAs,ops,error}|null,pending}], running}` - `machine` counts the printers that belong to the device (connections are counted apart), `attention` the ones whose state is not the normal one IN THE DEVICE'S OWN WORDS, `jobs` the queued print jobs, and `admin:false` means this agent cannot change anything on that device |
| `pr_list` | `nodeId` | (v6.7.0) dispatches the READ-ONLY listing on one Windows/Linux device (`invscanner-pr-` session, type 1 / type 3); refused offline, on other platforms and while any engine holds the device. Stored in `printers.json` with its own `listTime`, so an apply run never wipes it. Measured: 340 ms for three printers including one configuration read each |
| `pr_get` | `nodeId` | (v6.7.0) the STORED listing of one device (`{data:{time,listTime,platform,printers,ports,drivers,users,spooler,spoolerStart,total,admin,runAs,backendsTotal,modelsTotal,defaultPrinter,results,error}, pending, ops, duplex, portKinds, builtinPorts}`); no device traffic - this is what the two Manage-dialog branches render. `ops` is the vocabulary of THAT platform, so the panel never offers an operation the device does not have |
| `pr_apply` | `nodeId`, `ops` (JSON array), `confirm` (typed device name - required for change/rename/delete/share/unshare/delport/disable) | (v6.7.0) runs a validated DATA-ONLY op list on ONE device: the eleven operations (≤ 20 ops, one unusable op refuses the whole list). `confirm` is re-checked against the device name; a connection, a printer with queued jobs, a built-in/in-use/discovered port, an uninstalled driver and a missing port are refused before dispatch and again on the device; a driver is never installed and no default printer is ever set. Offline/unsupported/busy devices answer an error, they are never queued |
| `pr_bulk_apply` | `nodeIds` (csv, 1-200), `riskAck` (`true`), `op` (JSON object) | (v6.7.0) writes ONE printer definition to every selected online device, one run each (the `gp_bulk_apply`/`sr_bulk_apply` pattern). Refused without `riskAck`, for a definition usable on NEITHER platform, and for delete/rename/delport (a name means something different on every machine). The definition is validated PER DEVICE with that device's platform and that device's guards, so a Windows-only field is skipped on Linux with the reason. Answers immediately `{started,devices,skipped:[{node,reason}],background:true,op}` |
| `ic_status` | optional `nodeId` | (v6.8.0, issue #19) `{intervalHours, includes, collections:[{key,label,win,nix,ticked,state,reason}], excluded:[{key,label,reason}], maxParallel, running, queued}` - the configuration, the EFFECTIVE state of every collection with its reason (`included`, `unticked`, `own-schedule`, `switched-off`) and the six runs that are never automatic, so the panel cannot drift from what a run does. With a valid `nodeId` it adds `{device:{id,host,given,platform,online,last,running,heldBy,due,order,skipped}}`; a malformed id is ignored, not answered as a device. No device traffic |
| `bn_index` | `source` (one of the eleven `BN_SOURCES` keys) | (v6.9.0, issue #23) READ-ONLY, NO agent command: `{source, names:[{name,label,sub,devices,online,rows,blocked,varied,diff:{<fact>:{values,more}},sample}], namesTotal, truncated, devices, listed, neverListed, notBy, maxDevices, maxNames, generated}` - the whole fleet grouped by name for one stored listing, with WHICH FACTS DIFFER between the devices (the `versionVaried` rule) and how many devices were never listed at all. An unknown `source` answers the error AND the list of the real ones. `source` is the full view descriptor (label, noun, identity sentence, facts and their labels, the operations with what each one needs, `readonlyWhy`), so the panel cannot drift from what `bn_apply` accepts. Caps: `BN_MAX_NODES` 5000 devices walked, `BN_MAX_NAMES` 600 rows |
| `bn_details` | `source`, `name` | (v6.9.0) READ-ONLY, NO agent command: `{source, name, devices:[{id,host,given,group,platform,online,listTime,heldBy,rows:[{label,sub,note,facts,mutable,why}],moreRows}], deviceCount, neverListed, held, notBy, generated}` - every device that reported this name with the identity THAT device gave it. Deliberately answers NO `target`: the identity of a mutation is derived again from the stored record at dispatch time, so no identity has to travel to a browser and back and a forged row cannot become a target. Caps: `BN_MAX_DEVICES` 300 devices, `BN_MAX_ROWS_PER_DEVICE` 8 rows per device |
| `bn_apply` | `source`, `name`, `op`, `riskAck` (`true`), `confirmName` (required for a destructive op), plus the fields that op needs (`password`+`password2`, `servers`, `who`, `shareName`, `type`+`value`, `start`) | (v6.9.0) runs ONE operation of ONE name on every device whose stored listing reported it - one run per device, through the OWNING engine (its sanitizer with that device's platform, `dtGuardOps`, `dtBuildScript`, `dtDispatchEng`), so it is indistinguishable on the wire from pressing the same button in each device's dialog and every device-side refusal still runs. The typed DEVICE name is replaced by the explicit `riskAck` (the `gp_bulk_apply` substitution); an operation that DESTROYS something additionally needs the NAME typed. An unusable field refuses the WHOLE run up front; a read-only grouping refuses with its own reason. Answers immediately `{started, devices, background:true, source, name, op, noun, skipped:[{node,reason}], refused:[{node,reason,partial?,rows?}], neverListed, note}` - offline and busy devices are SKIPPED with a reason (a busy one names the pending map that holds it), a device that trips a guard is REFUSED with that engine's own words, and neither stops the others. Caps: `BN_MAX_APPLY_DEVICES` 200 |
| `ic_run` | `nodeIds` (csv, 1-200, de-duplicated) or `nodeId` | (v6.8.0) collects NOW: queues one serial run per selected online device (`IC_MAX_PARALLEL = 2`) and answers immediately `{started, queued, running, background:true, collections, intervalHours, skipped:[{node,reason}], note}`. Offline, unsupported, busy, unknown and already-queued devices are reported as skipped with a reason, never queued silently. Refused without a device, past 200 distinct ids, and when no collection would run at all (naming every state). Nothing is written on any device, so no typed name and no acknowledgement are asked for |
| `pv_status` | optional `refresh` ('1') | (v6.10.0, issue #25) READ-ONLY, NO device traffic: `{loaded, tableError, table:{generated, source, coverage, license, dropped, excluded, categoryFilter, groups, maxOps}, devices:[{id,host,given,group,online,listed,listTime,admxTime,census,counts,pending}]}` - the curated table plus, for every WINDOWS device, how many recommendations it already follows. A device that was never listed says so instead of looking clean. A table that could not be read answers `loaded:false` with the reason rather than an empty fleet |
| `pb_enforce` | `baselineId` ('' = stop), `meshes` (csv of mesh ids - required while a baseline or the desired state is set), `desiredOnConnect` ('true'/'false') | (v8.6.1) the connect rule of the policy baselines: WHICH baseline is enforced on connect, for WHICH device groups, and whether the editor's desired state re-applies too. One baseline at a time; an empty group selection is refused; the answer carries the stored `connect` object. Nothing is written here - the writes happen at each connect through `gpoOnConnect`. The routes `pe_get`/`pe_save` of the old settings card are removed. |
| `pe_tree` / `pe_bulk_write` | `nodeId` / `nodeIds`, `policy`, `valueName`, `value` (empty = remove), `riskAck` (`true`) | (v7.1.x) the policy editor. `pe_tree` returns the policy tree of ONE device as stored (no device traffic): every policy the device reported, grouped by its categories, with the current value, the declared values and whether it is writable. `pe_bulk_write` writes ONE value of ONE policy to the selected devices, planned per device by `pvValidateWrite` - the same rule as the single-device editor: a device that did not report the policy, a user-scope policy, or a key outside the two writable roots is SKIPPED with its reason and never written. It needs the explicit acknowledgement and is sent only on an admin button press - it is not a connect trigger. |

| `pe_copy_start` | `nodeId` (the source device), `nodeIds` (the targets), `riskAck` (`true`) | (v7.3.47) copies the MACHINE policy values of ONE device (its stored listing under the two roots) onto the selected devices: the ops are planned from the source's listing, kinds the engine cannot write (binary) are skipped and counted, and each target receives them in sequential runs of at most `GP_MAX_OPS` (one run at a time per device, chained through `peCopyNext`; a timed-out run fails that target's copy). A fresh values read follows the last run, so the register and the editor show the copied values. Per-user values of the source are not part of a copy (they belong to its own users). No gpupdate is run automatically. |
| `pv_get` | `nodeId` | (v6.10.0) READ-ONLY, NO device traffic: one row per recommendation for one device - `{windows, loaded, tableError, listed, listTime, admxTime, admxPolicies, admxFiles, availability:{checked,defined,missing}, census, counts, rows:[{id,group,note,caveat,recommend,valueName,key,gpType,allowedValues,current,currentKind,state,categoryRef}], groups, excluded, maxOps, pending}`. `state` keeps four verdicts apart: `recommended`, `differs` (naming the current value), `not-set` and `never-listed`. `availability.checked` is false when the device was never asked, because an empty answer must not read as "everything is defined here". A Linux device answers `windows:false` with no rows. **v6.10.1** adds `browse` - `null` until a category was browsed, else `{categories, time, policies:[{name,display,admx,pclass,key,valueNames,elements:[{valueName,kind,gpType,implied,values:[{value,label}]}],current:{<valueName>:value|null},recommended:{value,valueName,note,caveat,group}|null,writable}]}`: every policy of the browsed category, each joined to the value THIS device has and marked with the recommendation if the table has one. `writable:false` means the key is outside the two policy roots or the policy declares no value name, and the pane says so in the row instead of offering a button the server would refuse |
| `pv_check` | `nodeIds` (csv, 1-200) | (v6.10.0) asks the devices what they actually define: ONE batched `gp_admx` run per device carrying every recommended policy name plus the category census (~3.3 s measured, against ~14 minutes for one search per recommendation). Writes nothing, needs no typed name and no acknowledgement, stores into the group-policy engine's own record, and runs at a lowered process priority like every read since v6.8.0 |
| `pv_apply` | `nodeIds` (csv, 1-200), `entries` (csv of policy names from the table, <= GP_MAX_OPS 20), `riskAck` (`true`), `mode` (`recommend` default, or `restore`) | (v6.10.0) writes the recommended value of each named policy - or removes it again - on every selected online Windows device, ONE policy run per device through `gp_bulk_apply`'s own runner. The path, the value name and the value come from the curated table (validated against a real ADMX at generation time), NEVER from the request. A name that is not in the table refuses the whole run naming it; more than GP_MAX_OPS refuses with the reason and says to apply one group at a time; a table the group-policy engine's own sanitizer will not accept refuses the whole fleet, because that is a bug in the table and not something to work around per device. Answers `{started, devices, skipped:[{node,reason}], background:true, mode, ops, groups, note}` |
| `pv_browse` | `nodeId`, `category` (exactly ONE reference) | (v6.10.1) asks ONE device for every policy of ONE category of its own Administrative Templates: a single category-filtered `gp_admx` run (~3.4 s measured), READ-ONLY at a lowered process priority, storing into the group-policy engine's own record. Refused for a malformed node id, a non-Windows device, an unusable category reference (identifier of 1-120 characters) and for anything but exactly one category; an offline or busy device answers the reason instead of being queued. Answers `{started:true, category}` - the pane re-reads `pv_get` afterwards. This is what makes the branch a view of everything a build defines instead of a view of the curated subset |
| `pv_set` | `nodeId`, `policy`, `valueName` (optional - required when the policy declares several), `value` (empty = remove), `confirm` (typed device name) | (v6.10.1) writes ONE declared value of ONE browsed policy on ONE device, or removes it again, through `gpBulkRun` - so the group-policy engine re-checks the two roots ON the device and reports the previous value. `pvValidateWrite` resolves everything against that device's stored `admxHits`: an unknown policy is refused naming the browse, a key outside the two roots is refused as read-only, a value name the device did not declare is refused rather than written, and a value the definition does not declare is refused listing the ones it does. `confirm` is re-checked against the device name before anything is dispatched, and `gpSanitizeOps` runs afterwards, so a value that slipped past this gate is still refused by the engine that owns the write. Answers `{started, skipped, background:true, policy, op, value, note}` |
| `ic_release_hold` | `nodeId` | (v8.0.0, issue #28) releases ONE device from the answer-gate hold (obj.wgHoldRelease, logged with the admin's name); never in bulk - releasing is a judgement call about one device. Answers `{released, nodeId}`. |
| `client_log_all` | `nodeId`, optional `poll:'1'` | (v7.5.0) the "Show all areas" read of the device-log branch. WITHOUT the poll flag it starts `clCollectAll` - every area of the fixed `CLIENT_LOG_NAMES` list one after another on the device, one session at a time, exactly the runs the information-collection automation performs; offline/busy answer the standard reasons, never a queue. WITH `poll:'1'` it answers `{nodeId, running, current, areas:{area:storedRec}, order:[...]}` - the stored answer of EVERY area (no device traffic) plus which area is in flight, so the browser polls until `running:false` and renders the merged chronological view. The stored answers are this run's once the poll says done. |
| `pb_list` / `pb_save` / `pb_delete` | `pb_save`: `name`, `note?`, `entries` (JSON array of {policy, valueName, value, locations? (mesh ids, empty = everywhere)}, at most 100), `id?` (update) | (v8.3.0, issue #33) the baseline definitions: list (small), save (EVERY entry validated against the policy catalogue - policy name known, machine-scope, under the two roots, value name declared, value allowed; one unusable entry refuses the whole save naming it; at most 50 baselines), delete (a definition only - no device state touched). No device traffic. |
| `pe_export` / `pe_import` | `pe_export`: `nodeId?` and/or `baselineId?`; `pe_import`: `payload` (the JSON), `name?` | (v8.5.0, issue #35) the policy configuration backup and restore. `pe_export` answers the device's configured values under the two roots (with the catalogue-joined policy name) and/or the baseline's entries, with the marker `invscannerPolicyExport: 1` - never a secret, never inventory. `pe_import` validates the payload and stores the usable entries as a NEW baseline (at most PB_MAX_ENTRIES); a file without the version marker is refused, and the import writes NOTHING to any device. |
| `pb_check` / `pb_apply` | `baselineId`, `nodeIds` (csv), `pb_apply` additionally `riskAck` (`true`) | (v8.3.0, issue #33) `pb_check`: the baseline register across the selection - expected vs current per device and entry with the location and the counts (complies/differs/not-set/not-defined/never-listed), NO device traffic. `pb_apply`: planned PER DEVICE through pvValidateWrite (the device's own definitions decide; an entry the device does not define or declare is skipped with the reason; the blocklist is enforced), the desired state recorded so a connect can heal a later drift, one run per device. |
| `pe_register` | `path`, `name` (the registry key and value name of ONE policy) | (v7.3.46) ONE policy across the fleet: `{rows:[{node,name,location,listed,current:{value,kind,hive},desired:{op,value,time}}], locs:{...}}` - the desired state (set by this server, re-applied on connect when its switch is on) beside the current value per device, each with its location; a device the server never listed and never wrote is not in the register. The bulk policy tree pane renders both registers with a location filter. Field-verified 2026-12-16. |
| `fw_status` / `fw_get` / `fw_apply` | `fw_status`: `refresh?`; `fw_get`: `nodeId`; `fw_apply`: `entries` (csv of policy names from the firewall table), `nodeIds` (csv), `riskAck` (`true`) | (v8.4.0, issue #34) the Windows Firewall baseline: the curated recommendations (the firewall stays on and loud, the inbound exceptions a workstation does not need stay closed) beside what each device has now, and the fleet apply through the same validated chain as every policy write. The table file is `firewall-table.json`, generated by `tools/gen-firewall-table.js` from the device's own ADMX. |
| `sw_fleet` | `refresh` (optional '1') | (v4.9.5, issue #8) READ-ONLY fleet index that powers the two unified views: `{devices, software:[{name, version, versions, publisher, deviceCount, vulnerable, cve, maxSeverity, updatable, hasLicense, licenseType}], byDevice:{<nodeId>:{cve, maxSeverity}}, generated}`. Built only from data already on the server (stored software + the report/CSV matcher + winget results + local license maps); sends nothing to any agent and makes no new outbound request. Cached ~60 s so switching between the two views does not re-scan. `licenseType` (v5.6.0) is the curated annotation and is independent of `hasLicense` (a collected VALUE) - a known type never pretends a key was read. |
| `dev_details` | `nodeId` | (v5.4.0, issue #9) READ-ONLY everything stored about ONE device, fetched on demand by the Device list's *Details* button: identity + `hardwareSummary` + the installed programs (each with its curated `licenseType`, v5.6.0) + the FULL `findings` (shaped like the CSV rows) + the `coverage` rows + counts, plus the last run of every engine (`winget.rows`, `os`, `wu`, `rb`, `reset` probe/modes/last) and the license block `{enabled, found, ms, msSummary:{total,licensed,notLicensed,unknown}, msLicenses:[{product,family,channel,channelType,status,statusText,grace,evalEnd}], time, pending}`. Built from `obj.collectNodeInventory` - never a second collection. Contains NO license value and sends NO agent command: `msLicenses` is the Microsoft license METADATA with the partial key deliberately removed on the way out (v5.6.0, pinned by a test). |
| `sw_details` | `name`, optional `pkgId` | (v5.4.0, issue #9) READ-ONLY everything stored about ONE installed program across the fleet: `devices` (with version, capped 300), `versions`, `cves` (capped 200), `coverage` statuses, `licenseDevices` (a COUNT - never a value), `licenseType` (the curated annotation for that name, v5.6.0) and the `winget` aggregate for that package (ready/ok/failed/skipped + per-device rows + whether it is ignored). Paced walk over `collectNodeInventory`, cached ~60 s per name. |
| `wg_toggle_exclude` | `nodeId`, `excluded` ('true'/'false') | (v5.4.0, issue #9) puts ONE device on the winget exclusion list or takes it off, changing ONLY that key server-side. Exists because `wg_save_config` reads the whole form from the Updates-tab DOM - calling it from another view would have saved `enabled:false` with empty `updateMeshes`/`ignorePackages`. Keys that came from config.json are not copied into the plugin file. |
| `wg_toggle_ignore` | `pkgId`, `ignore` ('true'/'false'), optional `note` | (v5.4.0, issue #9) the same for ONE package id on the ignore list (validated against `WINGET_ID_RE`, list capped at 500). Used by the Software list's *Ignore* button. |
| `as_get_config` / `as_save_config` | full asset-management form | (v5.0.0, issue #5) the connector configuration in its OWN `assetManagement` section of scanner-settings.json (so the Settings-tab save/reset cannot wipe it and vice versa). Since v5.5.1 the literal values of the generic `headersJson` are masked on the way out like every other secret (`asMaskHeadersJson`; placeholder values stay visible) and a masked value on save keeps the stored one. Validated: https-only endpoint, method whitelist, JSON headers + JSON body template, Jira needs a project key, enabling needs a URL. Secrets (token/password/header value) are NEVER returned in the clear - the GET answers with a mask + `has*` flags; on save a blank secret KEEPS the stored value and `__AS_CLEAR__` erases it. |
| `as_status` | - | (v5.0.0) `{devices:[{id,host,given,group,last:{time,status,httpCode,externalId,error}|null}], running, config}` - the masked config summary plus the last push per device. |
| `as_test` | - | (v5.0.0) sends ONE synthetic sample record to the configured target and reports `{ok, httpCode}` - verifies URL/auth/mapping without pushing the fleet. |
| `as_push` | `nodeIds` (csv, optional; absent = all devices) | (v5.0.0) pushes the aggregated hardware/software/vulnerability record of each device to the target (Jira issue, Snipe-IT hardware asset, or the generic template). Refused while disabled. Server-side only: **no agent command is sent**. Create on the first push, update on later ones via the stored external id. Result per device goes to `asset-sync.json`; the log records status only. |
| `update_nvd` | — | starts `runNvdUpdate(true)` (background) and answers {started:true} / {alreadyRunning:true}; concurrent runs skip via the `nvdUpdateRunning` flag |
| `get_nvdlog` | — | `{lines:[...last 200 of nvd-download.log], size, file}`; `note` if file missing |
| `get_locations` | — | all non-deleted meshes `{locations:[{id,name}]}` (also feeds the Settings tab group table) |
| `remove_cpe` | `index` | legacy index-based removal |
| `get_settings` | — | `{settings:{...effective...}, sources:{key:'file'|'config.json'|'default', notifyPerGroup:{meshId:src}, revertAllowed:{key:bool}}}` |
| `save_settings` | full form field set (see `saveSettingsHandler`); `osUpgradeUrgentDays` optional (0..3650, absent/empty keeps a saved value) | validates everything, writes `scanner-settings.json`, runs `rescheduleAll()`, answers with the `get_settings` payload; `reset=true` clears the overrides of THIS tab (`vulnerabilityScanner` + `inventoryScanner`). Save and reset keep every other section of the file, notably `wingetUpdater` (up to v3.5.1 both replaced the whole file and dropped it) |
| `revert_setting` | one key of `revertScanIntervalHours`/`revertScanMeshes`/`revertNotifyOnScan`/`revertNotifyThreshold`/`revertNotifyUnratedRepeat`/`revertNotify`/`revertUpdateHours`/`revertAnyCveMaxAgeYears`/`revertAutoProductMatch`/`revertCpeTableEnabled`/`revertCpeTableUrl`/`revertDistroManaged`/`revertOsLifecycleEnabled`/`revertOsLifecycleUrl`/`revertOsUpgradeUrgentDays`/`revertCollectIntervalMinutes`/`revertCollectOnAgentConnect`/`revertSyslogCollectIntervalHours`/`revertSyslogMaxCustomFiles`/`revertInfoCollectIntervalHours`/`revertInfoCollectIncludes` = 'true' | removes that single override so config.json/default applies again |

Every POST: 401 unless `isAuthorizedAdmin`, 403 without header `X-InvScanner-Request: 1`, 400 without an object body
(pinned for ALL POST actions by the audit-4 gate matrix in tools/test-plugin.js, incl. a sub-domain full admin).
**A LIVE scan (`GET action=scan` without `cached=1`) needs the same header since v5.5.1** (403 otherwise): it queries
every device of the selected locations, so a foreign link or `<img src>` must not be able to start it. The panel's
`get()` helper sends the header; the cached read and the report/CSV GETs stay plain GETs.
GET also knows `show_cpe` (legacy JSON list of custom entries with index, used by nothing in the panel).
`save_assessment`/`flag_false_positive`/`unflag_false_positive` all validate the finding id (`CVE-...`,
`WINDOWS-UPDATES`, `OS-EOL`; unflag since v3.0.1);
`scan` validates every mesh id with the same `^mesh/[^:]+$` rule (since v3.0.1, ≤1000 ids).
`add_cpe` rejects regexes failing `isSafeTableRegex` and vendor/product longer than 200 characters.

Assessments persist in `<datapath>/nvd/assessments.json`, key `"<meshId>:<cveId>"` →
`{meshId, cveId, assessment, comment, lastModified, assessedBy, assessedById, flagged?}`.
Scheduled results in `<datapath>/nvd/scans.json` → `meshId -> {time, cves:[{cve, severity, ...}]}`.
Maintained CPE table: repo `cpe-table.json` → the installer unpacks it into `<datapath>/plugins/inventoryscanner/`, which is
**exactly `obj.cpeTablePath`** - so on an installed server the maintained table is live from the first second without
any download, and a refresh (`fetchCpeTable`, at startup when stale and after every NVD cycle, https only) rewrites
that SAME file in place; a plugin upgrade re-unpacks the shipped copy (the newer shipped table then wins until the
next refresh). `loadRemoteCpeTable()` therefore tries the cache path first and `path.join(obj.pluginDir, 'cpe-table.json')`
second (the second entry only matters in dev `plugins.list` layouts/tests where code and datapath differ).
**Since v4.2.0 this file is the ONLY curated table** - the duplicated seed array (`SOFTWARE_CPE_TABLE`) that used to sit
in `lib/cpetable.js` was removed; adding a mapping is a PR on the JSON file only (process + validation: CONTRIBUTING.md),
never a code change. If neither file loads, `activeSoftwareTable()` is EMPTY (custom entries + the auto matcher still
work, the panel says so loudly) - deliberately no hidden fallback list. `cpeTableStatus().origin`
reports where the live file came from ('downloaded' | 'cache' | 'bundled'); custom (UI) entries always come first.
Entry regexes compile with the `i` flag ONLY;
bad JSON/regex → payload rejected, current table keeps running. Keys: `cpeTableEnabled`/`cpeTableUrl` (Vulnerabilities > Reports, NVD & CPE table).
A table row may replace `vendor`/`product` with **`kind:'driver'|'firmware'`** (out-of-NVD-scope marker, see below);
`applyCpeTableText` validates that shape and `matchTableEntry` returns it, kind rows win over the name heuristics.
Since v5.6.0 a CPE row may ALSO carry **`licenseType`** (optional, additive, no effect on matching): an SPDX identifier
(`MIT`, `Apache-2.0`, `GPL-2.0-only`, `curl`, ...) or one of exactly three descriptors - `Proprietary` (closed source, a
license must be bought), `Freeware` (closed source, free of charge, incl. hardware/OS-bundled vendor tools),
`Freeware (non-commercial)`. `obj.sanitizeLicenseType` caps it at 80 characters, restricts the charset to
`[A-Za-z0-9.+()\- ]` (it lands in a CSV cell and an HTML attribute) and keeps the CASE (SPDX ids are case-sensitive);
an unusable value is dropped and the mapping row still applies. `kind` rows never carry it. `obj.licenseTypeFor(name)`
is the single resolver (custom row first, then the table, `''` when nothing matches) and `obj.softwareProjection` calls
it once per program, so the software CSV column `License Type`, the Software list, `dev_details`/`sw_details`,
`sw_fleet` and the asset push all report the same value without re-deriving it. **It describes the SOFTWARE license,
never the purchase model of one installation** - Retail/OEM/Volume and the activation state are per-device facts from
`SoftwareLicensingProduct` (see the license engine), and seats/expiry belong to the asset system. Evidence, the
closed vocabulary, the `overrides` mechanism and the regeneration tool are documented in CONTRIBUTING.md
(`tools/gen-license-meta.js` + `tools/winget-ids.json`).

UI-managed scanner settings in `<datapath>/plugins/inventoryscanner/scanner-settings.json` →
`{vulnerabilityScanner:{...}, inventoryScanner:{...}}`, merged over `config.settings` by
`obj.effectiveSectionConfig(section)` (file wins per key). **The plugin never writes config.json.**

**`scan` response shape** (drives the panel JS):
`{ meshes:[{id,name}], cves:[{cve, severity, cvss, description, software, version, deviceList:[{name,software,version}],
locations:[{meshId,name,devices:[device labels - admin given name first, rname/_id fallback], deviceList:[...]}], assessments:{meshId:rec|null}, assessment:rec|null,
mixed:bool, anyFlagged:bool}], flaggedCount, totalCves, lastUpdate }`.
**Honest aggregation (v2.8.0):** software/version are PER-DEVICE attributes - `obj.summarizeDeviceSwVer` runs
over the merged `deviceList` (also inside `buildOverallReport` findings): uniform → single value shown;
differing → `versionVaried`/`softwareVaried` + `variedVersions`/`variedSoftware` and `version` becomes '' -
a row must NEVER show one arbitrary device's version as truth for all (the v2.7.1 "1.2.6.0 vs 2.3.3.0" bug).
**Unknown installed version:** version strings first pass `normalizeCveVersion`: Debian epochs stripped
  (`1:2.3.4-1` -> `2.3.4`), numeric cores without distro decoration (`22.04.0-1build1` -> `22.04.0`),
  any distro decoration (ubuntu/dfsg/+exp/bzr/~/debN/repack) and snap/DEB wrapper strings that contain no
  program version (`1:1snap1-0ubuntu5`) -> `''`. An empty version asserts ONLY `kind:'any'` definitions
  (age-filtered by `anyCveMaxAgeYears`).
**Aggregated rating:** `assessment` is set only when it is uniform across ALL affected locations; a fully
unrated finding is `mixed:false, assessment:null`.

**`buildOverallReport()` shape** (drives both report views):
`{ generated, totalSystems, totalPrograms, assessablePrograms, notAssessablePrograms, outOfScopePrograms,
distroManagedPrograms, distroEolPrograms, distroUnknownPrograms, coverageBase, coveragePercent, totalCves, falsePositiveCves, severityCounts{CRITICAL..UNKNOWN}, uniqueCves, locationCount,
locations:[{ id, name, totalSystems, totalPrograms, assessablePrograms, notAssessablePrograms, outOfScopePrograms,
distroManagedPrograms, distroEolPrograms, distroUnknownPrograms, coverageBase, coveragePercent, totalCves, falsePositiveCves, severityCounts, uniqueCves, findings:[{cve, severity, cvss, software, version,
description, assessment, comment, flagged, effectiveSeverity, devices:[hostnames]}], devices:[deviceRec] }],
devices:[deviceRec] }` with `deviceRec = {hostName, name, group, os, programs, programsAssessable,
programsNotAssessable, programsOutOfScope, programsDistroManaged, osSupport, cveCount, critical..unknown}`
(`osSupport` = 'supported'|'eol'|'unknown'; distro counts are NEVER part of `coverageBase`). `locations` is an **array** (views iterate it with
`{{@index}}` anchors); `findingsById`/`uniqueCveIds` internals: `findingsById` is deleted before returning.
**`coverageBase` exists because Handlebars cannot add** - the reports must print `assessable/coverageBase`, never
`assessable/totalPrograms` (drivers would silently deflate the percentage).

Counting semantics: `totalCves`/`severityCounts` = device×CVE **occurrences**; a false-positive-flagged occurrence
moves to `falsePositiveCves` and is excluded from severity counting; a group rating **overrides** the NVD severity
for counting (`effectiveSeverity`); `WINDOWS-UPDATES` occurrences count like normal findings.

## Panel behavior (views/assessment.handlebars inline JS)

**Structure since v6.0.0 (issue #18) - read this before changing any panel.** Three surfaces, one rule each:

1. **Devices > Device list is INFORMATION.** One row per device with the stored facts (findings, licenses,
   accounts, events, network, tasks, startup entries, services, update state, OS state) and exactly ONE button:
   *Manage*. No checkboxes, no per-row action buttons, no bulk bar, no logs at the bottom of the page. The columns
   are sortable, the filter is client-side, and nine column headers carry a fleet total (`dlUsersTotal`,
   `dlEventsTotal`, `dlNetTotal`, `dlTskTotal`, `dlStaTotal`, `dlSvcTotal`, `dlShTotal`, `dlGpTotal`, `dlSrTotal`) summed over
   ALL devices - never over the filtered view.
2. **The Manage dialog is the per-device workplace.** `dlOpenManage(id)` opens `#invModal` and renders a TREE
   (`dlTree()`: 13 groups, 31 branches) on the left and ONE branch pane on the right - "one branch open at a
   time" is the requirement, both for groups (`dlApp.group`) and for the pane (`dlApp.branch`). The twelve stored
   answers behind it (`dev_details`, `lu_get`, `sy_get`, `net_get`, `tsk_get`, `sta_get`, `svc_get`, `sh_get`,
   `gp_get`, `sr_get`, `pr_get`, `ic_status`, `pv_get`) are fetched in ONE `Promise.all` and cached in `dlApp.details[id]`, so switching branches is instant and a status
   poll cannot refetch.
   A branch that does not apply to the device is STILL LISTED (marked `n/a`) and its pane explains why -
   hiding it would read like a bug. Branch renderers live with their engine: `netIfPane`/`netRoutesPane`/
   `netWlanPane` (js/netsettings), `tskWinPane`/`tskCronPane`/`tskTimersPane` (js/tasksched), `staPane`
   (js/startup), `svcWinPane`/`svcSysdPane` (js/services), `shWinPane`/`shNixPane` (js/shares),
   `gpLocalPane`/`gpGpoPane` (js/grouppolicy), `pvPane`/`pvRowsHtml`/`pvGapHtml`/`pvExcludedHtml` plus the v6.10.1 browse surface `pvCoverageHtml`/`pvCategoryListHtml`/`pvBrowseHtml`/`pvChosenValue` (js/privacy), `srSrpPane`/`srAlPane` (js/softrestrict), `prQueuePane`/`prPortsPane` (js/printers), `icPane` (js/infocollection), the rest in
   js/devicelist (`dlBrOverview`, `dlBrFindings`, `dlBrSoftware`, `dlBrWinget`, `dlBrOs`, `dlBrWu`,
   `dlBrRestart`, `dlBrReset`, `dlBrUsers`, `dlBrLicense`, `dlBrEvents`, `dlBrDevLogs`).
   The *Logs of this device* branch tails the twenty-one server logs (`DL_DEVLOGS`) and filters them to the lines
   of this device client-side - every log line starts with the node id. The server logs are NOT under Diagnostics since v7.3.30: the nine server-log buttons are under Settings > General, Server logs. Diagnostics > Device log reads what the AGENT printed on the device (`CLIENT_LOG_NAMES`, one fixed file per area, one run on the device).
3. **Devices > Bulk operations is the fleet workplace.** `bkTree()` lists every option that can run on several
   devices (15 groups, 32 options at v6.10.1), in the SAME group order as the dialog tree, one option open at a
   time. Each pane shows the explanation, the option-specific controls and the shared location/device picker,
   then one Run button. A device the option cannot use is OMITTED from its picker (`omit: true`), which is the
   difference to the Deployment tab (`omit: false`: shown, disabled, with the reason). The fleet-wide OS runs
   (`osFleetUpdates`, `osUpgradeFleet`) live in the OS branches of this register.
   **The eight `bn*` branches of the `byname` group are the ONE exception (v6.9.0, issue #23):** `bkSelect` hands
   the pane to `bnOpen` (js/byname) BEFORE the picker skeleton is built, so they render no picker at all. That is
   not a second device selection but the absence of one - the devices of a name are the RESULT of a search over
   the stored listings, which is the whole point of the flipped view. Their pane is one generic renderer over the
   `bn_index`/`bn_details` answers, built from pure functions (`bnNamesHtml`, `bnDiffCell`, `bnCountText`,
   `bnNotByHtml`, `bnDevicesHtml`, `bnDetailsHtml`, `bnOpBar`, `bnExtraFields`) like every other panel area, and
   its only `select`s choose WHAT TO GROUP BY, WHICH OPERATION and WHICH WELL-KNOWN IDENTITY - properties of the
   view and of the write, never a machine.

**The picker exists once:** `js/devpicker.handlebars` (`dpLoad`/`dpRender`/`dpSelection`/`dpUpdateInfo`/
`dpBind`/`dpInvalidate`, plus the select-all row) is used by Software > Deployment AND by Bulk operations.
It reads `sw_devices` + `get_locations` once (coalesced) and returns `{nodeIds, onlineIds, meshIds, extra,
offline, summary}` - ticked locations are EXPANDED into device ids, because most routes take node ids only.
Do not write a second device selection anywhere.

**Actions were not re-implemented by the restructure.** The dialog branches call the same functions that own
them: `wgRunOne`, `osDeviceUpdate`/`osDeviceUpgrade`, `wuDiag`/`wuDeviceRepair`, `rbNotify`/`rbRestart`,
`drProbe`/`drReset`, `licCollectOne`, plus the engine handlers `netAct`/`tskAct`/`staAct`/`svcAct` and the local-users
operations inside `dlActClick`. `dlActClick` is bound to BOTH `#dlDeviceBody` and `#invModalBody`, and a
button that needs sibling inputs finds them inside its own card via `dlScopeOf` (`.msec`, fallback `td`).
Messages: `dlSay()` writes into the dialog when one is open and always toasts; `showMsg()` repeats into the
toast while a dialog is open, because a page-level strip would be behind the overlay. `#dlMsg`/`#osMsg` live
in the shell (`#globalMsgs`) so an action started in one register can report into an element that exists.

**Two guards in `tools/check.js` / `tools/test-views.js` protect this structure** (both were added because the
restructure needed them): check.js fails when the composed panel script CALLS a function that is not defined
anywhere in it (a rename across partials leaves a caller behind, and nothing else notices), and test-views
fails when an element the script binds a listener to does not exist in the rendered page (one missing id and
the whole panel dies at load). test-views additionally names all 85 per-device actions and the 15 bulk
operations that existed at v6.0.0, and demands every one of them is still reachable (the list is a floor, not a
ceiling: the tree had 31 options in 15 groups at v6.9.0).

- **View composition (v5.3.0, counts and shell content updated in v6.0.0):** the panel is no longer one
  3,240-line file. `views/assessment.handlebars` is a ~200-line SHELL: head/CSS (including the tree layout
  `.mtwrap`/`.mtree`/`.mpane` and the dialog `.modal*` rules), the two-layer nav, the container, the global
  message strip `#globalMsgs` (`#dlMsg`, `#osMsg`), the Manage dialog shell `#invModal`, the toast `#invFloat`,
  the hover help box `#helpBox`, and the `(function () { … })();` brackets. It includes 13 panel partials
  and 35 JS partials. The JS fragments are included **inside** the IIFE, so there is still exactly ONE closure
  and every helper (`$`, `esc`, `post`, `showMsg`, `selectSub`, …) resolves exactly as before - no
  namespace object, no global leak, no reordering.
  Rules for editing: a JS fragment must contain **complete declarations only** (never an unbalanced brace - the
  brackets belong to the shell), each fragment keeps its `// ---------- area ----------` banner, and no fragment
  may contain a literal `{{` (Handlebars would eat it) except `{{shortName}}`; `tools/check.js` syntax-checks
  every fragment on its own AND the composed script (it inlines the partials itself, so it still needs no
  dependency). **That ten-dash banner must be UNIQUE across the whole composed script** (asserted by
  `tools/test-views.js` since v6.10.1): both it and `tools/test-panel.js` slice one JS area out by exactly that
  line, so a second occurrence silently redirects every structural assertion of the area to whatever text
  follows the duplicate - which is how six v6.10.1 assertions passed on the help registry instead of on the
  privacy area before the collision was found. A section marker INSIDE another fragment (the help registry
  groups its keys by area) therefore uses three dashes, and an area banner's text is frozen once tests anchor
  on it: reworking the area must not reword the banner. The rendered output is unchanged: the split was proven by rendering the old and the new shell with
  the same data and comparing the static id set (205), the composed script text, all 47 info/hint help blocks and
  all report/export links.
- **Frozen panel inventory (`tools/fixtures/panel-inventory.json`):** every static element id, every info/hint
  help text, every report/export link and every `data-main`/`data-sub` panel of the rendered page is listed there,
  and `tools/test-views.js` asserts all of them are still present. This is the guard against the v4.9.6 class of
  bug (a restructure silently dropped id-less help prose). Removing something **on purpose** (e.g. issue #9 drops
  a column) means regenerating the fixture in the same commit - `node tools/gen-panel-inventory.js` - so the loss
  is a visible, reviewed diff instead of a silent one.

- **No scan on load (v4.4.0)**: opening the page (and *Apply* in the location panel) calls
  `scan&cached=1`, which reads the stored snapshot - instant, no device traffic - and says whose result it
  is ("Cached result of <time>"). **Scan & Review** is the only button that touches the devices; while it
  runs the rest of the server still answers (paced), and a second panel joins the running pass.
  Location selection = floating DIV (checkbox per mesh + "All locations"), persisted in
  `localStorage` key `invscanner_locations`; since v5.4.0 an inline row above the table (the floating panel and its
  toggle button are gone).
- Sortable columns (`data-key`, click toggles asc/desc, default EFFECTIVE severity desc since v5.4.0 with CVSS as the tiebreaker) + filters (text, effective severity,
  status: CVE/false positive/rated/unrated). Since v2.7.1 seven columns: CVE, Severity, CVSS, **Software & Version**
  (merged), Status, Affected Locations/Devices (device labels = given name first), **Manual Rating & Comment**
  (select + comment input + Save/False-positive buttons in one cell; sorted by the rating). The save/flag handlers
  find their controls via `tr.querySelector('.rating-sel'/'.comment-inp')` - never by cell index.
- Save/flag/unflag post the **meshIds of all affected selected locations** in one request; after success the row
  state is patched client-side (no rescan).
- All dynamic values rendered via `esc()` (comments stored raw → escape at output; never double-escape).
- The page heading (`h1#pageTitle`) follows the active tab (titles map in the tab click handler).
- The status line under the heading is tab-aware (v4.2.0): the NVD-feed/scan-schedule part (`span#statusMeta`) is
  shown only on the Assessment and Settings tabs (the tab click handler toggles it); every tab still ends with
  `plugin v{{version}}` (stale-deploy detection).
- The findings table's CVE column shows a ~85-character headline of the CVE description under the id
  (`cveNote()`, full text in the `title` tooltip, v4.2.0) - ratings should be possible without opening nvd.nist.gov.
- All buttons share one height (v4.2.0): `button` and `button.small` both compute to 32px (line-height 18px +
  6px vertical padding; `.small` only reduces font-size and horizontal padding), and text inputs/selects match it.
  A new control must NOT introduce different vertical padding.
- The inline script must not contain `{{` (Handlebars would consume it) except the intended `'{{shortName}}'` token;
  `tools/check.js` enforces both this and `node --check` on the extracted script.
- Every POST sends the header `X-InvScanner-Request: 1` (see Security below); a new fetch path must keep it.

- Settings tab (LAST nav button since v4.2.0): fetches `get_settings` + `get_locations` on load; each numeric
  field carries a source select
  ("set in plugin settings" / "from config.json" / "built-in default") offering `revert_setting` when overridden;
  Save posts the full field set, "Reset all" posts `reset=true`. **Since v8.6.1 the General page is THREE cards** (scanning & collection, device groups, server logs) with **ONE Save** - the FOURTH card of v7.5.0-v8.5.1 ("Group policy on connect") lives in Bulk operations > Policy baseline now
  (scanning & collection, device groups, group policy on connect, server logs) with **ONE Save**: the page's Save
  button also writes the enforcement section (`pe_save`) - but only when `peDirty()` says it changed (the
  checkboxes, the group selection, or the definition list, which is edited in the page and compared against a
  snapshot from the last load/save), so the ON-confirmation never fires on an unrelated settings save; the
  enforcement card has no Save button of its own any more. The group table is filled client-side from
   `get_locations`; all-checked or none-checked is sent as an empty list = "all groups". Since v4.9.0 the CPE
   table, the NVD update + download log and the license-key config that used to live at the bottom of this tab
   are now sub-panels under Vulnerabilities and Software; they are the SAME fields (ids unchanged), and this
   tab's Save still writes them (the relocated panels reuse one shared `doSaveSettings` path).
   The group table's **Source column is never blank** (v5.4.1): `set here` / `from config.json` when a per-group
   notify threshold override exists, otherwise the pale `global threshold` - an empty cell was reported as
   confusing. The panel explains in one hint block what the per-group threshold does (it overrides the global
   severity floor for notifications from that group only).

- Navigation is TWO LAYERS with DEEP LINKS (v4.9.0, reworked by issue #9 in v5.4.0): FIVE main sections in the top
  bar (Devices | Software | Vulnerabilities | Exports | Settings) and a second row of sub-tabs that changes with the
  selected section. Each panel is tagged `data-main`/`data-sub` and `selectSub(main, sub)` shows exactly one, builds
  the sub-tab row, moves `#pageTitle`/`#statusMeta` and runs only that panel's loader. The URL hash carries
  `#<main>/<sub>`: the anchors hold the real hash and are NOT prevented, so the `hashchange` event is the single
  driver (`applyHash`) - a copied link restores the view and the browser back button walks through the visited
  views. An unknown or missing hash lands on `vulns/assessment` (the default since v4.9.0).
    Devices -> Device list (`loadDeviceList`: the information table + one *Manage* button per device, which opens
      the tree dialog; its merge reads `os_status`, `wg_status`, `dr_status`, `lic_status`, `sw_fleet`,
      `lu_status`, `sy_status`, `net_status`, `tsk_status` and `sta_status`), Bulk operations (`loadBulkSection`, v6.0.0 issue
      #18: every option that can run on several devices, as a tree with the shared picker),
      Templates (`loadTemplatesSection`, v6.6.0 issue #22: the stored definitions, their editor and their apply sheet),
      Logs & events (`loadSyslogSection`, v5.8.0 issue #14: fleet search over the STORED events with an
      all-devices/one-location scope, correlation and log - NO device picker, and since v5.8.2 no fields of its
      own either), Device report (ONE-CLICK link);
    (v5.8.2 removed the `Local users` sub-tab, v6.0.0 removed the `PC reset` sub-tab - a reset is per device by
      design, so it became a branch of the Manage dialog; `loadDrStatus` still exists and is called by
      `drProbe`/`drReset` to refresh `drApp.status`, but it no longer renders a table.)
    Software -> Software list (`loadSwFleet`), Software updates (`loadWgTab`, the winget CONFIGURATION),
      Deployment (`loadSwTab`), License keys (`loadLicenseSection`, configuration + rules);
    Vulnerabilities -> Assessment (the findings table + the inline location row, the default landing),
      Vulnerability report (ONE-CLICK link), CPE table (`loadCpeTable`), NVD database (`loadNvdLog`);
    Exports -> NO panel at all (v5.4.1): the section is the row of the three bookmarkable CSV links;
    Settings -> General (scan/collection/lifecycle/notify options + device groups), Asset management
      (the optional external connector: target, credentials, mapping, test/push, last push per device, log).
  Entries that are really a DOCUMENT (the two printable reports, the three CSV files) are external links in the
  sub-nav row (one click, new tab, `class="subtab ext"` with a corner marker) instead of panels that only held a
  link button - the second click was pure friction, and their explanation moved into the hover help of the nav
  button (`nav.devreport`, `nav.vulnreport`, `nav.exphw/expsw/expvulns`). A link-only main section is resolved by
  `selectLinksMain(main)`, which paints the link row and KEEPS the active panel; the hash for it is `#exports`.
  Hover help (v5.4.1) is on the nav buttons as well, not only on action buttons.
  The issue-#9 rework removed the per-device/per-package TABLES that duplicated the unified views: the winget
  device table and the "Packages across all devices" table are gone (their content lives in the Device list and the
  Software list), the whole `OS updates & reboot` register is gone (its per-device actions, its fleet buttons, its
  reference line and its log all live in the Device list), and the license device table is gone (the Device list
  shows the collected count, collects for the ticked devices, and its Details view collects for one device). The
  old `Reports, NVD & CPE table` panel was split into three sub-tabs plus the new Exports section, and the Device
  report moved under Devices.
- **One action, one definition (issue #9).** The Device list does NOT re-implement the engine actions: its buttons
  call the functions that own them - `wgRunOne` (winget, dry or real), `osDeviceUpdate`/`osDeviceUpgrade`/
  `osFleetUpdates`/`osUpgradeFleet`, `wuDiag`/`wuDeviceRepair`, `rbNotify`/`rbRestart` (the typed-name confirm),
  `licCollectOne`, all defined in `js/winget`, `js/os` and `js/license`. `osRefresh()` is the single "the OS state
  changed, re-read it" hook and points at `loadDeviceList`, because the device list is the OS view now. The old
  `renderOsDevices`/`loadOsStatus`/`loadOsLog`/`renderWgDevices`/`renderWgPackages`/`renderLicDevices` and
  `wgToggleExclude` are gone with their tables.
- **Never save a whole config form from another view.** `wg_save_config` builds its body from the Software-updates
  DOM (`$('wgEnabled')`, the group checkboxes, `wgApp.cfg`), so calling it from a view that never loaded that panel
  would have saved `enabled:false` with EMPTY `updateMeshes`/`ignorePackages` - silently switching the automatic
  updater off. The single-key routes `wg_toggle_exclude` and `wg_toggle_ignore` exist for exactly that reason: they
  change ONE key server-side and copy the rest of the existing `wingetUpdater` section untouched (so keys that came
  from config.json are not pinned into the plugin file). Use them for per-device/per-package toggles.
- **Hover help (issue #9):** every action button carries `data-help="<key>"`; one delegated `mouseover` listener
  (`bindHelpBox`) shows `HELP[key]` in the fixed box at the lower right (`#helpBox`). The texts are the per-action
  breakdown of the info boxes, so the explanation is where the hand is. A new action button must add its key.
- **A help key that does not exist is a silent loss (v5.8.2):** `tools/check.js` compares the keys the markup and
  the navigation tree reference with the HELP registry and fails on a difference in either spelling - a nav entry
  pointing at a removed page used to be invisible, exactly like `dl.setpw` was from v5.7.0 to v5.8.1.
- **No double documentation (v5.4.1):** an info box at the top of a panel carries only what NO button hover can
  say (what the page is for, safety disclosures, cross-references); everything a specific button does lives in
  `HELP` only. When a control moves or is removed, its prose moves with it into the hover help - the inventory
  fixture makes the moved text visible in review.
- **Details of one device is a DIALOG, not an expanded row (v5.8.2):** the Device list's *Details* button calls **Since v6.0.0 the dialog is a TREE** (`dlTree`, `dlRenderTree`, `dlSelectBranch`, `dlOpenManage`/`dlCloseManage`): the row button is *Manage*, the 18 branches are grouped in 7 collapsible groups, exactly one branch pane is rendered at a time, and a branch that does not apply to the device is shown anyway with its reason.
  `dlOpenDetails(id)`, which fills `#invModalBody` (shell: `.modal-mask#invModal` in `views/assessment.handlebars`)
  from `dlApp.details[id]` or by fetching `dev_details` + `lu_get` + `sy_get` in one `Promise.all`; `dlDetailsHtml`
  renders it as `.mgrid` cards (`.msec`, wide ones for the lists). Because it is no longer inside the table, a
  re-render cannot touch it - the v5.4.1 inject-the-cache rule still applies, and every async write
  is guarded by `dlApp.modalId === id` so a late answer cannot paint into a dialog that was closed or switched. The
  delegated action handler is bound to BOTH `#dlDeviceBody` and `#invModalBody` (`dlActClick`), and an action that
  needs its sibling inputs looks inside its own card with `dlScopeOf(el)` (`.msec`, falling back to the `td` of the
  software list) - `closest('td')` would find nothing in the dialog. Closing: `#invModalClose`, a click on the mask
  or Escape, and `selectSub` closes it when the view changes.
- **On-demand details are cached (v5.4.1):** `dev_details` / `sw_details` answers are stored in Since v6.0.0 the cached value is the whole dialog context (`dlApp.details[id] = { id, row, d, lu, sy, net, tsk }`, re-read only by `dlLoadDlg(id, true)`), so switching branches never sends a request.
  `dlApp.details[id]` / `swfApp.details[name]` for the lifetime of the open page. Re-renders (sorting, filtering,
  the status poll) inject the cache and do NOT refetch; only the *Refresh details* button inside the block
  re-reads the server (`dlLoadDetails(id, true)` / `swfLoadDetails(..., true)`). Without that cache every poll
  looked like a stuck request loop (reported by the user). The SOFTWARE list still expands a row - its detail cells are keyed by program name.
- **Detail rows are keyed by NAME, and rows are found by walking up to the `<tr>` (v5.4.2):** a row index breaks
  as soon as a filter or a re-render shifts rows, and a `parentNode.parentNode` chain breaks the moment a button
  gets a wrapper (`.cellacts`) - both happened and made "Details" silently do nothing (no request at all). Use
  `rowOf(el)` (climb until `tagName === 'TR'`) and `swfKey(name)` for the software list's detail cell; the DEVICE
  list needs neither any more, because its Details has no row position at all (v5.8.2 dialog). Never address a
  detail cell by row index.
- **Background polls belong to the open view only (v5.4.2):** every poller checks `currentSub` before scheduling
  (`dlPollIfBusy` -> 'devicelist', `wgPollState` -> 'updates', the license poll -> 'license', `drPollTimer` ->
  'reset', `swPollTasks` -> 'deploy', `asPollStatus` -> its generation token `asPollGen` plus 'asset'), and
  `selectSub` calls `stopViewPolls()` first. Polls for a hidden panel were pure traffic - and while a heavy
  fleet-index build occupied the server they were exactly the requests that came back as proxy 502s.
- **One calm button language in table rows (v5.4.1):** `button.rowbtn` (neutral grey-blue, same box height as Since v6.0.0 the device list itself carries no action buttons at all (one *Manage* button per row) - the language lives on inside the dialog branches, the bulk panes and the software list.
  `button.small`) for looking/configuring, `rowbtn act` (the single accent blue) for buttons that START something
  on a device, `rowbtn warn` (white with red outline) only for the reboot path; disabled states stay pale grey.
  Row action cells wrap in `<div class="cellacts">` (flex-wrap, max-width) instead of `white-space:nowrap` - a
  nowrap action column forced horizontal table scrolling (reported by the user). Fleet/toolbar buttons outside
  rows keep the classic green/red/purple semantics.

- Deploy tab (v4.0.0): library table + `<input type=file>` upload (FileReader chunks → `sw_upload`, sequential The location/device picker is the SHARED component `js/devpicker.handlebars` since v6.0.0 (`dpLoad`/`dpRender`/ `dpSelection`/`dpBind`), which Devices > Bulk operations uses too - deploy keeps `omit: false` (a device it cannot use stays visible and disabled), the bulk register uses `omit: true`.
  POSTs with resume-on-gap, progress text), source switch plugin-library ⇄ MeshCentral Server Files (two selects,
  filled by `sw_files` / `sw_serverfiles`), arguments input, location+device picker from `get_locations` +
  `sw_devices` (offline flagged, non-Windows/Linux disabled), and the task list from `sw_status` with per-row
  expander (device state, decimal+hex exit code, note) plus Retry-open / Cancel buttons. Uploads and tasks poll
   every 10 s while anything is open. The tab MUST keep sending the `X-InvScanner-Request` header on every POST
   (the shared `post()` helper does - a new fetch path must use it).

- PC Reset tab (v4.5.0): one row per **Windows** device from `dr_status` (Check result column = the cached probe **Since v6.0.0 there is no PC reset tab**: the same data and the same three actions (`dr_probe`, `dr_reset` keepfiles/clean) are a branch of the Manage dialog, fed by the `reset` block of `dev_details` (which already carries the probe facts, the allowed modes and the last reset) - so opening the branch costs no request.
  facts, Last reset column = `devLast`). *Check* posts `dr_probe`; the reset buttons post `dr_reset` only after
  `window.confirm` and then a `window.prompt` that must match the device name (the server re-checks it, so a
  bypassed prompt is still refused). *Remove everything* first asks for the BitLocker recovery key when the probe
  says protection is on/unknown and sends `bitlockerAck=true`. The info box states explicitly that this is the
  one feature that restarts the device. It polls `dr_status` every 5 s only while a check/reset is in flight.

## Upgrade path (verified; user decision: NO polling)

- The swap/restart lives INSIDE server_startup (event-driven, called by MeshCentral after installPlugin);
  there is deliberately no timer/watchdog checking the disk. If a MeshCentral build never calls
  server_startup again, the upgrade lands on the next restart - accepted trade-off, documented.
  (The short `upgradeTreeReady` poll of v4.3.2 only runs AFTER server_startup detected an upgrade.)
- Node events: DispatchEvent(ids, source, event) persists via db.StoreEvent (meshcentral.js);
  wg runs raise per-device events (etype 'node', visibility 'nodes', targets [nodeid, meshid])
  so results show on the device's events page (viewmode 16).
- fixOwnPluginUrl() rewrites the stored plugin doc url to /pluginadmin.ashx?pin=...&action=show.
  The plugin list's name link does NOT use that url (it calls goPlugin -> `?pin=` only), which is why
  handleAdminReq treats a missing action as `show` since v4.3.2.
- normalizeCveVersion: ANY distro decoration (ubuntu/dfsg/+exp/bzr/~ /debN/snap wrapper) -> ''
  (unknown) - Debian/Ubuntu patch fixes into identical upstream versions; plain '-1' suffixes
  and epochs-without-decoration still extract their numeric core.

## Install, first start and file layout (support facts moved out of the README)

- **ZIP extraction is slow and alphabetical**: files land root-files-first, `lib/`+`tools/`+`views/` LAST, so
  `inventoryscanner.js` briefly exists as a 0-byte file and the Plugins page keeps showing **Disabled** until the
  archive is fully unpacked (slower on small VMs / with antivirus scanning). Never restart or re-install in that
  phase; the Plugins page shows no progress at all (MeshCentral UI limitation) and can print the OLD version until
  the page is refreshed. The plugin's own log lines on an upgrade (v4.3.2: in `nvd/nvd-download.log`, the
  "Plugin & NVD feed log" of the Settings tab - before they went to winget-update.log) are
  `upgrade detected ... restarting the MeshCentral server to load it` / `restarting MeshCentral now ...` (launcher
  present) or `... reloading without server restart` / `hot reload complete` (hot-swap fallback).
  Since v3.5.1 this is even more important: the entry `require`s its `lib/` modules, so a tree that is only
  partially unpacked makes plugin loading fail with a visible `Cannot find module ...lib/<name>.js` - which
  means "wait for the extraction, then enable/upgrade again", never "the plugin is broken".
- First start downloads ALL NVD years (10-60 min typical) and then runs a baseline scan of every location; until
  the feeds are indexed the panel says "not downloaded" and no CVE can be reported.
- An **empty software list means "not collected yet"**, never "clean"; offline devices keep their last cached
  inventory (check inventory age before trusting a device row).
- Files written by the plugin (all under the MeshCentral datapath):

```
<nvd>/nvdcve-2.0-<year>.json       feed cache (matching is offline against these)
<nvd>/assessments.json             group ratings + false-positive flags
<nvd>/scans.json                   scheduled scan snapshots
<nvd>/nvd-download.log             feed download log (tailed by the Settings tab)
<plugins/inventoryscanner>/custom-cpe.json       UI-added mappings
<plugins/inventoryscanner>/cpe-table.json        the maintained table itself: the installer unpacks the repo copy
                                  here and every refresh rewrites it in place (see the CPE table paragraph)
<plugins/inventoryscanner>/scanner-settings.json Settings-tab overrides (never config.json)
<plugins/inventoryscanner>/os-lifecycle.json     cached endoflife.date support dates (v3.1.0)
<plugins/inventoryscanner>/winget-results.json   last run per device (drives wg_status/wg_programs)
<plugins/inventoryscanner>/winget-update.log     batch log, rotated at ~5 MB
<plugins/inventoryscanner>/os-results.json       last OS update/upgrade run per device (drives os_status)
<plugins/inventoryscanner>/os-update.log         OS batch log, rotated at ~5 MB
<plugins/inventoryscanner>/software.json         deploy: installer library index (v4.0.0)
<plugins/inventoryscanner>/software/files/       stored installers <id>.<ext> (immutable ids)
<plugins/inventoryscanner>/software/parts/       in-progress chunked uploads <uploadId>.part
<plugins/inventoryscanner>/deploy-tasks.json     deploy tasks + per-device states (drives sw_status)
<plugins/inventoryscanner>/software-deploy.log   deploy log, rotated at ~5 MB
<plugins/inventoryscanner>/network-settings.json last network listing/run per device (v5.9.0)
<plugins/inventoryscanner>/network-settings.log  network audit log, rotated at ~5 MB (no addresses, no keys)
<plugins/inventoryscanner>/scheduled-tasks.json last task listing/run per device (v5.10.0)
<plugins/inventoryscanner>/scheduled-tasks.log  task audit log, rotated at ~5 MB (never a command line)
<plugins/inventoryscanner>/startup-programs.json last startup listing/run per device (v6.1.0)
<plugins/inventoryscanner>/startup-programs.log  startup audit log, rotated at ~5 MB (never a command line)
<plugins/inventoryscanner>/services.json         last service listing/run per device (v6.2.0)
<plugins/inventoryscanner>/services.log          service audit log, rotated at ~5 MB (never a binary path)
<plugins/inventoryscanner>/shared-folders.json   last share listing/run per device (v6.3.0)
<plugins/inventoryscanner>/shared-folders.log    share audit log, rotated at ~5 MB (never a folder path or a SID)
<plugins/inventoryscanner>/group-policies.json     last policy state per device (v6.4.0)
<plugins/inventoryscanner>/group-policies.log      policy audit log, rotated at ~5 MB (never a value or a path)
<plugins/inventoryscanner>/software-restrictions.json  last restriction state per device (v6.5.0)
<plugins/inventoryscanner>/software-restrictions.log   restriction audit log, rotated at ~5 MB (never a pattern, a path or a SID)
<plugins/inventoryscanner>/device-templates.json       the device templates themselves (v6.6.0) - server-wide, one object per template
<plugins/inventoryscanner>/device-template-runs.json    the last template run per device (v6.6.0)
<plugins/inventoryscanner>/device-templates.log         template audit log, rotated at ~5 MB (template name, sections, operation names,
                                  device counts and actor - never a path, a pattern, a value, a SID or an argument)
<plugins/inventoryscanner>/printers.json               last printer listing/run per device (v6.7.0)
<plugins/inventoryscanner>/policycatalog.json       the policy catalogue (v7.2.1, issue #27): ONE definition per policy for the whole fleet (key, display name, category, value names, accepted values), keyed by admx|name|key. Written only when a definition is new or changed.
<plugins/inventoryscanner>/policytrees/<node>.json     the policy tree of ONE device (v7.2.0, storage changed in v7.2.1): the categories it was read for, each with the time of its read and REFERENCES into policycatalog.json (catalogKey) - the definition itself is stored once in the catalogue, not once per device. One file per device.
<plugins/inventoryscanner>/info-collection.json        the last information-collection run per device (v6.8.0)
<plugins/inventoryscanner>/by-name.log                  by-name bulk audit log (v6.9.0), rotated at ~5 MB: one fleet line plus
                                  one node-id-prefixed line per device touched - source, operation, counts, actor; never a
                                  password or a SID, and the group name only where it is a label and not a path
<plugins/inventoryscanner>/info-collection.log         collection audit log, rotated at ~5 MB (collection keys, states,
<plugins/inventoryscanner>/printers.log                printer audit log, rotated at ~5 MB (operation, printer name,
                                  actor and counts - never a device URI, a driver path, a share descriptor or a comment)
<datapath>/../meshcentral-files/tmp/invsw-*.ext   staging for the agent wget (MeshCentral's own temp area;
                                  swept after task close and >24 h; NOT under the plugin folder, because
                                  agentdownload.ashx serves exclusively from <filespath>/tmp)
<plugins/inventoryscanner>/data/<nodeid>/        collected software + windowsupdates JSON per device
```
- On the client the updater writes `invscanner-winget.log` next to `meshagent.exe` (fallback: the protected
  `C:\ProgramData\InventoryScanner` folder; no transcript when neither is safe). While a device
  is busy with another command session the agent answers 'already busy' on its **console only** (no runcommands
  reply), which the plugin mirrors into `winget-update.log`; the watchdog (10 min dry / 2 h real) closes it.
- Group ids are mesh `_id`s `mesh/<domain>/<name>` (default domain: `mesh//Server1`); easiest lookup is the
  checkbox values in the panel or the `meshes` collection.

## Software-list pruning (verified)

- `obj.getStoredSoftware` returns `pruneSuperseded(list)`: rows are grouped by resolved vendor|product
  (curated table -> auto matcher, else version/arch/locale-stripped name token + publisher-vendor map,
  needs no NVD index) and by version group: default the WHOLE product is one group; `jre/jdk/java/
  net_framework/dotnet/vc++` key on major, `python` on major.minor (real side-by-side installs).
  **Within a group, a row only supersedes another with the SAME arch-aware name key**
  (`pruneNameKey` = token with the vendor's own name word stripped + `pruneArchSig`): registry leftovers
  ("Mozilla Firefox 3.6" vs "Firefox 121", "Java 8 Update NNN" chain, "(Machine)" vs "(Machine - MSI)")
  collapse newest-wins, while DISTINCT installs that merely share a CPE mapping (Edge + Edge WebView2,
  VC++ x86 + x64) always coexist - v2.7 and earlier silently dropped them (fleet case: the plugin list
  was shorter than MeshCentral's own software tab). Unversioned rows never supersede.

## Plugin upgrade path (verified against MeshCentral 1.3.1 pluginHandler/meshagent)

- pluginHandler.installPlugin unzips then ends with a bare require(): after an UPGRADE Node
  returns the CACHED old module and builds a NEW instance from the OLD code (verified in pluginHandler.js).
  Routes/hooks dispatch dynamically via obj.plugins[name][fn], therefore the plugin self-heals:
  server_startup compares config.json on disk with `MODULE_CODE_VERSION` - read ONCE at module load, so it is
  the version of the code actually running (pre-3.0.1 the version was read per instance, the cached code then
  reported the new version and the swap never happened; verified with a simulated installer flow, now a test).
  On mismatch it busts the require cache for `obj.pluginDir + path.sep` - which since v3.5.1 also covers every
  `lib/*.js` module (the entry requires them by `obj.pluginDir`, never by a module's own `__dirname`, so the new
  folder's code is what gets loaded; a test asserts the re-required lib files come from the new directory).
  `MODULE_CODE_VERSION` is read in the ENTRY file only, so it always describes the code that is really running -
  lib modules read `obj.PLUGIN_VERSION`. A fresh instance swaps it into
  parent.plugins/exports. Every instance gets a process-wide generation (`global.__inventoryscannerInstanceGen`);
  `obj.timerValid(gen)` lets only the NEWEST instance act on its timer chains, so instances replaced by the
  installer stop by themselves. The routeAgentCommand monkey-patch resolves the current instance per call.
  An already-open browser page keeps running old inline JS until reloaded - HTML/exports are
  re-rendered fresh on every request, there is no server push channel to plugin pages.
- **v4.3.2: restart instead of hot swap when possible.** Under MeshCentral's launcher (`meshServer.args.launch`
  set - the normal `node meshcentral` start forks the real server as a `--launch` child; verified in
  meshcentral.js `launchChildServer`) the detected mismatch calls `obj.scheduleUpgradeRestart(diskVer)`
  instead: timers of the old instance stop (`timerGen++`, `__superseded`), it waits `UPGRADE_RESTART_DELAY_MS`
  (5 s - installPlugin's `db.updatePlugin` with the new manifest runs right after server_startup) and polls
  `upgradeTreeReady` (new version in config.json, entry + every lib/*.js + assessment view non-empty, max
  2 min), raises a default-domain admin toast, prints `Server restart...` and exits 0 via `obj.exitProcess`.
  That stdout line sets `childProcess.xrestart = 1` in the launcher, which relaunches the server - exactly
  MeshCentral's own `resetserver` console command. Reason: the hot swap kept running on a process whose UI
  showed the old version and users clicked Upgrade twice. Without a launcher (`--launch` absent, e.g. some
  service wrappers/dev runs) an exit would STOP the server, so the hot swap remains the fallback.
- **Plugin list link:** MeshCentral's `goPlugin()` (views/default.handlebars) opens
  `/pluginadmin.ashx?pin=<shortName>` WITHOUT `action`; up to v4.3.1 `handleAdminReq` answered 404 there
  ("Not Found" when clicking the plugin name). A missing/empty action now means `show`.

## Answer transport and device selection (v5.8.1, verified contracts)

**Every device answer travels as BASE64 of its UTF-8 JSON.** A runcommands answer is one marker line, and what
the agent reports as `command.result` is the child process' stdout decoded with a CONSOLE CODE PAGE - so any
non-ASCII character in that text was replaced on the way. Measured on a German Windows 11: the reported DCOM
10016 message arrived with the u-umlaut of "f" + U+00FC + "r" turned into a plain space, i.e. every event
message, winget error, apt line, account full name and license value that contains a non-ASCII character was
silently corrupted before the plugin ever parsed it. Base64 is pure ASCII and is decoded from UTF-8 bytes
server-side, so the text is byte-exact on any code page.

- The writers are THREE members, one per shape - never hand-roll an answer line in a new engine:
  `obj.wgAnswerPs(marker, expr, depth)` (statement line, `$invAnsJson = (expr) | ConvertTo-Json ...`),
  `obj.wgAnswerPsInline(marker, expr, depth)` (for an emission in the middle of a one-line `if (...) { ...; exit }`),
  `obj.wgAnswerSh(marker, varName)` (POSIX: the caller assembles the JSON into ONE variable, quoted, and this
  base64s it). The only remaining plain emission is winget's static early exit `{"winget":false}` - a fixed ASCII
  literal with no device text in it, deliberately unchanged.
- **A run that only READS lowers its own process priority on the device (v6.8.0, issue #19).** The lines live
  ONCE in `lib/winget.js` (`obj.lowPriorityPsLines` / `obj.lowPriorityShLines`) and are prepended by the two
  transports when the caller says so (`obj.wgTransport(script, lowPriority)`,
  `obj.osLinuxTransport(script, lowPriority)`); which run kinds read is ONE list, `obj.LOW_PRIORITY_KINDS`
  (`list`, `collect`, `probe`, `diag`, `admx`, `gpo`, `test`), tested by `obj.lowPriorityKind(kind)`. Prepending in
  the TRANSPORT and not in the builders is the point: every generated script stays byte-identical, so no
  script-shape assertion changed and there is one definition instead of twenty-one. Measured on a real Windows 11
  WITHOUT administrator rights: `PriorityClass = 'Idle'` (the lowest class, since v7.3.30) costs 2-3 ms, needs no rights, is inherited by
  child AND grandchild processes, and dies with the process (nothing is restored). `cmd /c start /belownormal`
  would also work and cost nothing (210 ms against 196 ms for a cold child) but was rejected: it would change the
  ONE transport line every engine shares, including deploy and winget, and `start` needs a title argument. On
  Linux the nice value is raised and the idle I/O class requested, both behind `command -v` and `|| true`.
  **THE TRAP, pinned by an assertion:** `(Get-Process -Id $PID).Priority = 'Idle'` looks equivalent and is
  not - the property is `PriorityClass`, the assignment FAILS, it cost 36-39 s in three measurements, and it left
  the process at Normal. No generated script may contain `.Priority =`.
- The reader is `obj.wgPayloadFromTextB64(text, marker)` (every engine's `*HandleResponse` and every console-channel
  buffer probe in `lib/collector.js`). It accepts a plain-JSON payload as well, so **an answer from a device that
  still runs an older script keeps working** - switching the transport needs no agent update and cannot orphan a
  fleet. `obj.wgPayloadFromText` stays for the static literal case only.
- Pinned by tests: no `| ForEach-Object { Write-Output (` and no shell `printf '%s{` marker form anywhere in
  `lib/`, exactly one `ToBase64String` occurrence per shell helper, and a real German message round-tripped
  through `markerAnswerText()`/`wgPayloadFromTextB64` byte for byte. A test that EXECUTES a generated script must
  decode its answer (`markerAnswerText(text, marker)` in `tools/test-plugin.js`) - asserting on the raw stdout
  string of a base64 answer is how the v4.3.1 deploy test failed once the transport changed.

**There is exactly one device selection: the Device list.** v5.4.0 removed the long device drop-downs, so a new
engine must not add a `select` with one option per machine. The pattern instead: the engine's state joins the
device list merge (`loadDeviceList` posts its `*_status`), the row shows counts, the row's *Details* block does the
per-device work (it may fetch the engine's stored `*_get` answer in the same `Promise.all`), and a batch runs over
the ticked rows through the existing routes. An engine page keeps what is genuinely fleet-wide - search,
correlation and its log - and says where the per-device part lives. Its scope select is either nothing or LOCATIONS
(a short list, e.g. `syScope`), never devices.

**The by-name branches (v6.9.0) have NO device selection at all, and that is the rule, not a breach of it.** The
flipped view answers "which devices have this name?" - the device set is the RESULT of a search over the stored
listings, so there is nothing to tick and nothing to drop down. They are read-only tables plus one run button, they
never call `dpLoad`/`dpRender`/`dpSelection`, and they contain no `<select>` of machines (asserted). An admin who
wants to choose the devices still can: every operation of the flipped view also exists per device in the Manage
dialog, and the read of every engine is still a bulk option WITH the picker.

Two consequences, both applied in v5.8.2: (1) **if the page would hold nothing but prose and a log, it gets no page**
- the `Devices > Local users` panel was removed and its safety documentation moved into the hover help of exactly the
buttons it described (`lu.list`, `lu.onepw`, `lu.delete`, `dl.userscol`, `dl.setpw`, ...); its log became a button at
the bottom of the device list. (2) **a server setting never belongs to an engine page** - the logs/events interval and
the per-device file maximum moved to `Settings > General` (same field ids, so the ONE shared `doSaveSettings` path and
`applyConfigSourceUi` revert wiring still work, and the revert message finally lands in a visible `#settingsMsg`).

The network engine (v5.9.0) is the proof that the rule carries a configuration-heavy feature: it has NO page at
all - a *Network* column in the device list, three cards inside the Details dialog (interfaces/DNS, routes, WLAN
profiles), one batch button for the read-only listing, and its log at the bottom of the page. The only `select` it
owns chooses an INTERFACE of the device whose dialog is open: a property of that device, not a second device
selection.
The scheduled-task engine (v5.10.0) follows the same shape with three cards of its own (Windows tasks, Linux cron,
systemd timers) plus a client-side filter box, because a device can have two hundred tasks of which almost all
belong to the operating system.
The startup engine (v6.1.0, issue #15) is the same shape with ONE branch and no configuration at all: a *Startup*
column in the device list, the entry table inside the Manage dialog with a client-side filter, the read-only
listing as a bulk option, and its log in the device's log branch. The only choice it offers per entry is the
reversible enable/disable pair, so it owns no `select` and no settings key.
The service engine (v6.2.0, issue #16) follows it with TWO branches (Windows services, systemd units), because the
two platforms have nothing in common but the idea: a *Services* column whose red number counts the services that
should run but do not, one create-or-change form per branch, and the read-only listing as a bulk option. Its one
`select` chooses a START TYPE of the service in the open dialog - again a property of that device, not a device
selection.
The group-policy engine (v6.4.0, issue #20) is the same shape with TWO Windows-only branches (policy values,
applied GPOs) and THREE bulk options, and it adds one thing no engine before it had: a bulk MUTATION. Setting one
policy value on many devices is the `lu_setpw` pattern - ONE definition, an explicit acknowledgement naming the
device count, one run per device, and offline/unsupported/busy devices reported as skipped rather than queued. A
bulk run never carries a LIST of definitions, so one wrong line cannot reach a whole fleet at once. Its `select`s
choose a hive and a registry kind of the value being set - properties of that value, not a device selection.
The software-restriction engine (v6.5.0, issue #21) is the same shape with TWO Windows-only branches (restriction
policies, AppLocker) and TWO bulk options, and it is the second engine whose MUTATION can be batched: a *Restrictions*
column whose red number counts the rules that BLOCK programs and which names a Disallowed default level as "locked
down", one "would these programs run?" box shared by both branches (one run answers for both mechanisms), and a
create-or-change form per mechanism. Its `select`s choose an SRP level, a rule kind, an AppLocker collection, an
action, a SID and an enforcement mode - properties of the rule being written, not a device selection. It is the only
engine whose column reports a fact that gates EVERY mutation (`agent unknown`): without the path of the agent
executable no rule can be checked for whether it would lock the plugin out, so the device refuses all of them.
Deleting a rule is per device only, because a rule identifier means nothing on another machine.
The device-template engine (v6.6.0, issue #22) is the one feature that is NOT per device: a template is a
server-wide definition, so it has its own sub-tab (Devices > Templates) with a list, an editor and an apply
sheet, plus one option in the Bulk tree. Both apply surfaces call ONE function (`dtRunWith`) and use the shared
picker with `omit: true` - there is still exactly one device selection in this plugin, and the Templates pane
contains no `select` of devices at all (asserted). Its editor offers, per section, a `select` of the operations
that section may carry and a JSON field for the definition, prefilled by a field skeleton (`DT_SKELETONS`) - a
deliberate choice: duplicating the seven engines' dialog forms would have created a second definition of every
operation shape, and the server validates a definition with the owning engine's sanitizer anyway, so an unusable
one is refused with that engine's reason instead of being stored half-right. The JSON field is an established
surface here (Settings > Asset management has had a JSON header and a JSON body template since v5.0.0). The
editor also lists every operation a template never carries WITH its reason, and the four things a template
stores that a single-device run does not (`DT_CAVEATS`): a share permission travels as a SID (and a LOCAL
account's SID means nothing on another machine), a scheduled-task definition carries its command text into the
state file, a stale listing is what blocks a definition that names an existing entry (a device never read is
the easy case - then the device decides), and the packages become one deploy task per package after the
configuration runs.
The printer engine (v6.7.0, issue #24) is the same shape with TWO branches that are split by CONTENT, not by
platform (Printers, Ports & drivers), because the two platforms do share the idea here - a queue with a name, a
driver and a device - even though the words differ; each pane renders what the stored answer's platform says.
A *Printers* column counts the printers that belong to the MACHINE apart from the connections, with the ones in
a state that is not the normal one in red - in the device's own word, since this plugin curates no status table.
Its four `select`s choose a driver and a port OF THAT DEVICE (the create form offers what can succeed instead of
a typed name that must match exactly), a port kind and two configuration values - all properties of the printer
or port being written, not a device selection. It is the first engine whose branches state a fact about the
SIGNED-IN USERS of a device: connections and default printers are read from every loaded hive and shown as
read-only rows, because the agent runs as a service and its own view of them would be misleading.
The by-name view (v6.9.0, issue #23) is the one feature that needs NO page, NO column and NO picker: it is one
group of the bulk tree whose eight branches all render the same pane over what the server answers. It adds 24
help keys and one device log, and it is the only area of the panel whose device list is a RESULT rather than a
selection - which is why `bkSelect` returns before the picker skeleton and why the register's info box says so.
The information-collection automation (v6.8.0, issue #19) is the one feature that is configured in Settings and
read in two places: **Settings > General** owns the interval and the selection (rendered from the server's own
`ic_status` answer, so the view holds no second copy of the collection vocabulary), the Manage dialog's
*Information collection* branch shows what the last run did on THIS device - one row per collection with itsverdict and how many rows that engine stored, every collection it skipped with the reason, and the six runs that
are never automatic with theirs - and Devices > Bulk operations offers the same run for the ticked devices at the
SAME position in the tree. Its two `select`s are the interval's source select and the log picker of the device
branch; it adds no device selection and **no device-list column**, because the question it answers ("why is this
list empty?") is asked from the device, not from the fleet table.
The shared-folders engine (v6.3.0, issue #17) follows the same shape with TWO branches (Windows file shares,
Samba & NFS): a *Shares* column whose red number counts the shares that are open to Everyone/Anonymous/Guests and
those whose folder is gone, one create-or-change form per branch with a permission list you fill before creating,
and the read-only listing as a bulk option. Its three `select`s choose a permission RIGHT, a caching mode and a
directory-listing mode of the share in the open dialog - properties of that device, not a device selection. It is
the only engine whose column also reports a fact about the agent itself (`no admin rights`), because a device whose
agent runs as an ordinary user can be read but never changed, and saying so beats eight identical refusals.

## Winget auto-update engine (verified contracts)

- runcommands mechanics (verified in MeshCentral `agents/meshcore.js`): type 1 = cmd.exe line reader,
  type 2 = PowerShell via stdin; runAsUser 0 = the agent's SYSTEM context; reply:true makes the agent
  answer
  `{action:'msg', type:'runcommands', result, sessionid, responseid}`, captured by the same
  `routeAgentCommand` hook as the inventory collector. Sessions are identified by the
  `invscanner-wg-<node>` sessionid prefix; foreign sessions are never consumed.
- Transport (verified end-to-end on PS 5.1): runcommands TYPE 1 (cmd.exe) with ONE line:
  `powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$d=FromBase64String(
  b64(gzip(script)));…GZipStream…;Invoke-Expression $s"` - cmd's stdin reader has no PSReadLine
  trouble, PS gets the whole script atomically (exit/transcript reliable), gzip keeps the line at
  ~2KB vs cmd's 8191 limit. PowerShell is NEVER fed line-interactive anymore.
  The builder still keeps one statement per line anyway (defense in depth, guarded by a test).
  winget is located via HKLM App Paths, then the admin-only `%ProgramFiles%\WindowsApps\Microsoft.DesktopAppInstaller_*`
  folder (newest first; enumerable for SYSTEM via the wildcard), then PATH - a `Get-Command` hit is an
  ApplicationInfo whose location is `.Path` (`.FullName` is EMPTY there; pre-3.0.1 code read FullName and never
  used the PATH hit - verified on Windows 11 / winget 1.29).
  The client transcript goes ONLY to folders standard users cannot write to: the agent folder, else
  `%ProgramData%\InventoryScanner` (created with a protected ACL for SYSTEM + Administrators, refused if it already
  exists with another owner or as a reparse point; the log file itself is refused when it is a reparse point).
  Plain `%ProgramData%` and `%TEMP%` are no longer used (v3.0.1): both let standard users pre-create files that a
  SYSTEM process would then write through. No safe folder -> run continues without a transcript.
  Existence probe:
  `winget list --upgrade-available --accept-source-agreements --disable-interactivity`; the table is parsed by the
  column START positions of the header line above the dash line (language independent; winget separates a
  full-width cell by ONE space, which the old `\s{2,}` regex missed - OneDrive, VC++ redistributables, .NET
  runtimes and `< x.y` versions were silently never updated before v3.0.1), each row validated (dotted id,
  non-empty versions/source) with the old regex as fallback, parsing stops at the footer. Then skip-if-ignored
  (case-insensitive id match), `(& $wg) upgrade --id <id> --exact --silent --accept-package-agreements
  --accept-source-agreements --disable-interactivity` per remaining package, best-effort
  `winget pin add --id <id> --installed --exact` for ignore entries (pinSync), and ONE answer line
  `@@INVWUP@@{json}`. `winget uninstall` has NO `--accept-package-agreements` option - passing it makes winget
  abort with "Argument name was not recognized" (exit 0x8A150002); the uninstall line omits it since v3.0.1
  (verified on winget 1.29, the v3.0.0 "Uninstall everywhere" therefore never removed anything).
  `ConvertTo-Json` unwraps single-element arrays - the parser rewraps them. Anything unparsable is recorded as an
  error, never as a silent success.
- Automatic scheduling is two-stage, no interval: `wgNodeDue` = never ran OR last run on an earlier
  calendar day OR >=24 h old; the agent-connect hook queues a due single device (after `staggerDelay`),
  `wgSweepOnce` (hourly, gen-guarded) catches devices whose connection outlived the day boundary.
  Per-device manual/dry runs pass explicit ids to `wgStartBatch(reason, done, nodeids, dry, opts)`; `opts`
  (`{mode:'update'|'uninstall', onlyId:<winget id>}`) is kept for the whole batch in `obj.wgBatchOpts` and reaches
  `wgBuildScript` per device: the script then carries `$invMode`/`$invOnly` and either handles only that one id in the
  upgrade loop (`onlyGuard`: `if ($p.id -ine $invOnly) { continue }`) or skips the loop entirely and runs
  `winget list --id <only> --exact` + `winget uninstall --id <only> --exact --silent` (an uninstall of a package that
  is not installed answers `not-installed`, never `failed`; `onlyId` always goes through `WINGET_ID_RE`, so a bad id
  degrades to `$invOnly = ''` instead of injecting shell text).
  `wgTargetNodes` applies the same Windows rule (no agent traffic to phones/Linux ever).
  Package states: `ok`/`failed`/`skipped-ignored`/`skipped-noversion`/`dry-run`/`not-installed` (dry JSON carries
  `dry:true`, single-package runs carry `mode`). `wg_status`/`wg_programs` count `not-installed` as skipped.
  Watchdogs: 2h real batches, 10min dry runs (`WINGET_DRY_TIMEOUT_MS`, chosen via `wgBatchDry`).
  `msg/console` packets carrying an `invscanner-wg-` sessionid (e.g. the agent's 'already busy' note,
  meshcore.js breaks WITHOUT a runcommands reply in that case) are mirrored into winget-update.log.
  Answers that carry NEITHER sessionid NOR responseid (some agent builds) are still consumed when a
  wgPending entry exists for that node - but a reply WITH a foreign sessionid (a browser session) never is;
  console-channel text is buffered only when it is session-less (meshcore.js echoes runcommands output via
  `sendConsoleText` without a sessionid) or on our own wg session, accumulates on the pending entry (`.cbuf`,
  capped) and is consumed ONLY once the marker payload actually parses — partial chunks must never end
  a session (the runcommands reply or the watchdog finishes it). The payload is read up to the first
  line break after the marker (ConvertTo-Json -Compress is one line), so trailing console text cannot
  corrupt it; both Stop-Transcript calls pipe to `| Out-Null` because the cmd transport makes
  Stop-Transcript print its notice AFTER the answer line (the v2.5.1 'unparsable payload' bug).
  installRouteHook self-retries every 2s until routeAgentCommand exists, wgPump calls it defensively.
  `wg_status` devices[] carry `pending:{since}` while a script awaits its answer.
  Every script self-logs on the client: Start/Stop-Transcript (both silenced via `| Out-Null`) around
  the run. The agent folder is found by walking up to FOUR process ancestors (Get-CimInstance
  Win32_Process - with the cmd transport the DIRECT parent is cmd.exe/System32, the agent is the
  grandparent; matched by leaf name `meshagent|meshcentral...exe`), else the protected
  `%ProgramData%\InventoryScanner` folder (see above); the log rotates once at 5MB.
  `hook_agentCoreIsStable` additionally queues the device through `wgQueueNode` (stagger-delayed, so the
  collector settles first; disabled/excluded/not-due devices short-circuit without any agent traffic). Since v4.3.0
  `wgQueueNode` follows the same opt-in as the scheduled batches: no `updateMeshes` -> nothing; the node document is
  `docs[0]` of the `db.Get` ARRAY (pre-4.3.0 it read `meshid` off the array and never matched, and an empty group
  list queued EVERY connecting device incl. Linux); non-Windows nodes (`wgIsWindowsNode`) are skipped.
- **cmd.exe line limit**: `wgTransport` produces ONE line; cmd refuses lines > 8191 characters ("command line too
  long", verified). Deploy (~2.5 KB) and OS (~3 KB) scripts are far below it; the winget script grows with the
  ignore list (measured 8.6 KB at 200 ids, 15.8 KB at 500) - such a run ends as "no marker in output".
- Batching: queue with 2 devices in parallel (`WINGET_MAX_PARALLEL`), 2 h watchdog per device, results in
  `winget-results.json`, log `winget-update.log` (rotates ~5 MB). Scheduled batches require explicit
  `updateMeshes`; manual "Run Now" covers every non-excluded Windows node (unknown-OS nodes included). No reboots are ever triggered
  (`--allow-reboot` is never used).

## OS update / upgrade engine (v3.5.0, urgency since v3.6.0, verified contracts)

- runcommands type 1 = cmd.exe (Windows), **type 3 = /bin/sh (Linux)**; on non-Windows agents type 1/2 do nothing
  (verified in MeshCentral `agents/meshcore.js`). One agent runs ONE runcommands session at a time, so
  `wgStartBatch`/`wgRunHandler`/`wgQueueNode` refuse while `osBatchRunning` and vice versa.
- Sessions use the `invscanner-os-<node>` prefix and the marker `@@INVOSU@@`; `onAgentResponse` checks the OS session
  BEFORE the winget one, with the same ownership rules (foreign session ids never consumed, session-less answers only
  while `osPending[node]` exists, console chunks buffered on `.cbuf`). Watchdog `OS_RUN_TIMEOUT_MS` = 4 h,
  `OS_MAX_PARALLEL` = 2, results `os-results.json`, log `os-update.log`.
- Targeting: `osPlatformOf` needs a reported osdesc (unknown OS / macOS / mobile = never touched); the winget
  `excludeNodes` list applies. "Current" = newest `11-<rel>` cycle / newest Ubuntu LTS in the endoflife.date cache -
  and NOTHING else: there is deliberately no hard-coded fallback release (it would go stale). Data that is missing,
  switched off or older than `OS_REFERENCE_MAX_AGE_MS` (30 days) gives `osUpgradeInfo(...).state = 'unknown'` with the
  reason in `note`; such devices are never upgraded (logged per device), and `os_run mode=upgrade` is refused with an
  explicit error when neither reference is known. Windows 10 counts as outdated only when the Windows 11 reference is
  known. Windows Server and
  non-Ubuntu distributions are never upgraded (method null).
- Release state (v3.6.0, `osUpgradeInfo(osdesc, now)` -> `state`): `current` | `available` | `urgent` | `unknown`
  (`outdated` = available or urgent, `urgent` boolean, plus `eol`, `daysLeft`, `urgentReason`). The urgency comes from
  `osUrgency`, i.e. `osSupportState` of the INSTALLED release (endoflife.date cycle incl. edition: Home/Pro `-w`,
  Enterprise/Education `-e`): support ended, or fewer than `scannerConfig().osUpgradeUrgentDays` days left (default
  365, 0..3650, Settings tab) = `urgent`; an outdated release without a known end date stays `available` with
  "support end unknown" - never guessed as urgent. Platforms without a newer-release check (Windows Server, every
  distribution except Ubuntu) are `urgent` when their own support ended / ends inside the window, else `unknown`;
  they never get a method. The fleet upgrade takes `scope`: `urgent` = state `urgent` + method, `all` = `available`
  or `urgent` + method; the panel has one button per scope, the per-device button always uses `all`.
- Windows script (`osBuildWindowsScript`, transported by `wgTransport`): COM `Microsoft.Update.Session` search
  `IsInstalled=0 and IsHidden=0 and Type='Software'` -> download -> install. Mode update skips the "Upgrades"
  classification (`WU_UPGRADES_CATEGORY`, language independent); mode upgrade sets `TargetReleaseVersion=1`,
  `ProductVersion='Windows 11'`, `TargetReleaseVersionInfo=<rel>` under `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate`
   and restores/removes them afterwards. The target is validated `^\d{2}H[12]$` (throws otherwise). The running
   `wuauserv` caches the policy, so the upgrade mode restarts the service (`Stop-Service`/`Start-Service`, errors
   swallowed) right before the search and again after the restore - without that the search answers
   "ok: 0 found" until the next scheduled scan (issue #1, fixed in v4.2.2). Shared transcript
   helper `psTranscriptLines` (same protected folders as winget, file `invscanner-osupdate.log`).
- Linux script (`osBuildLinuxScript`, transported by `osLinuxTransport` = `sh -c "$(echo b64 | base64 -d | gzip -dc)"
  < /dev/null`): every package manager call reads /dev/null and logs to `/var/log/invscanner-osupdate.log` (symlink
  refused). States `ok | failed | unsupported | reboot-needed`. Upgrade = Ubuntu only: dist-upgrade, then
  `do-release-upgrade -f DistUpgradeViewNonInteractive`; with `/var/run/reboot-required` present it stops with
   `reboot-needed` (the tool refuses to run then). `Prompt=never` is reported, never changed.
- **apt repository errors (issue #2, v4.3.4):** one broken third-party repository (the reported case: an unsigned
  `dl.google.com/linux/chrome` InRelease) makes `apt-get update` exit non-zero even though every distribution
  repository downloaded fine. The old `step refresh apt-get -q update && step upgrade ...` chain therefore failed the
  WHOLE device for both modes. `aptrefresh()` now runs the refresh, and on a non-zero exit looks whether
  `/var/lib/apt/lists` got fresh `*Packages` files (GNU `find -mmin -60`; when `find` cannot answer, the run
  continues): yes -> `RC=0` and the last `W:`/`E:` line of the log goes to the device note as
  "apt-get update reported a repository problem: ... (the other repositories worked)"; no -> the install step is
  skipped (`APFAIL=1`), the non-zero exit stands and the note says "refreshed no repository at all". Used by BOTH
  modes (update before `apt-get upgrade`, upgrade before `dist-upgrade`/`do-release-upgrade`). A repository warning
  is never a failed device, and a device that only has stale lists is never reported ok.
- **Reboot policy (since v4.6.0, replaces the old absolute "never reboot" rule).** A reboot is no longer
  forbidden outright - it must be EXPLICIT and ANNOUNCED. Concretely: the winget / OS update / OS upgrade /
  deploy / Windows-Update-troubleshooter engines NEVER issue a reboot command themselves; when something
  needs a restart they report it (per device, and in the result) together with when Windows will perform it
  automatically (the automatic-restart deadline / outside active hours / next update install). TWO features
  restart a device on purpose, both per-device, manual and typed-name confirmed: the **PC Reset** (v4.5.0,
  via `systemreset`) and the **Force Restart** (v4.7.0, via the OS `shutdown`, which also messages the
  logged-on user first). The per-script `!/Restart-Computer|shutdown/i` assertions stay on the winget / OS /
  deploy / troubleshooter scripts (they prove those emit no reboot command); the only reboots are those two
  announced paths, never a batch, never a schedule, never automatic. See "PC Reset engine", "Windows Update
  troubleshooter" and "Force restart engine" below.

## Software deploy engine (v4.0.0, verified contracts)

- Three modules: `swstore` (library + task store + staging + cookie), `swdeploy` (scripts, dispatch,
  reconnect queue), `swdeploy-handlers` (routes). State: `obj.swFiles/swTasks/swUploads/swQueue/swPending/swActive`.
- **Delivery is MeshCentral's own batch-upload mechanism** (see the verified API fact): stage to
  `<filespath>/tmp/invsw-<16hex>-<12hex>.<ext>` (one copy per TASK, hashed ASYNC from the copy), then per device
  and per attempt: send `{action:'wget', overwrite:true, urlpath:'/<domainurl>agentdownload.ashx?c='+cookie(nid,f),
  path, folder, servertlshash}` followed by a runcommands script on the SAME agent socket (wget starts instantly,
  the script polls). Cookies are minted PER DISPATCH (5-minute decode timeout) - also for retries.
- **Scripts** (`swBuildWindowsScript`/`swBuildLinuxScript`, one statement per line, PS parser + `sh -n` asserted):
  wait up to `SW_FILE_WAIT_MIN` (15 min) for the file, verify SHA-256, NOTHING runs before the check passes, and
  (v4.3.0) **the verified bytes are the executed bytes**: Windows opens the staged file with `FileShare.Read`,
  hashes THROUGH that handle (`Get-FileHash -InputStream`) and keeps it open until the installer returned (write,
  rename and delete are refused meanwhile - verified on Windows 11, `Start-Process` and `msiexec` still read it);
  Linux copies a matching, non-symlinked download into `mktemp -d /var/tmp/invsw-run.XXXXXXXX` (mode 700,
  `umask 077`), re-hashes the copy and executes ONLY that private copy `"$P"`. Reason: `C:\Windows\Temp` lets
  standard users create files and `/var/tmp` is world-writable, so path-based check-then-run was a TOCTOU.
  v4.3.1: the Windows installer is NOT started from `C:\Windows\Temp` (DLL search order, CWE-427): the verified
  bytes are copied into `invsw-run-<guid>` (created atomically via `[IO.Directory]::CreateDirectory(path, acl)`
  with a protected SYSTEM + Administrators ACL, refused when it existed or the ACL differs), re-hashed through a
  write-locked handle, started from there with `-WorkingDirectory` = that folder, and the folder is removed after
  the run. If it cannot be prepared the device answers `error` and nothing runs.
  PowerShell literals go through `obj.swPsQuote`, which doubles `'` AND `U+2018 U+2019 U+201A U+201B` -
  PowerShell treats all five as single quotes (verified; doubling only `'` allowed injection by file name).
  Then `msiexec /i "..." /qn /norestart <args>` (`/update ... /quiet` for .msp),
  `Start-Process -FilePath <file> -ArgumentList <args> -Wait` (exe/bin), or `dpkg -i` / `rpm -Uvh` / `sh` (Linux,
  `DEBIAN_FRONTEND=noninteractive`, stdin `< /dev/null`, output to `/var/log/invscanner-deploy.log`), delete the
  staged file, answer `@@INVSWD@@{json}` with `state ok|failed|error|no-file`, `exit`, `reboot`, `name`. Windows
  transcript via `psTranscriptLines('invscanner-deploy.log')` (protected folders, same as winget). Exit 3010/1641 =
  ok + reboot pending; **a reboot is never triggered**. A .msi/.msp on Linux answers failed ('Windows installer')
  without executing.
- **Sessions**: `invscanner-sw-<node>` on the shared routeAgentCommand hook (`onAgentResponse` checks sw → os → wg;
  session-less answers are only taken while `swPending[node]` exists; console text accumulates on `.cbuf` and is
  consumed only when the marker parses; console lines of an sw session are mirrored into software-deploy.log).
  Watchdog 2 h (`SW_RUN_TIMEOUT_MS`), parallel `SW_MAX_PARALLEL = 2`. The winget/OS pumps skip nodes with an sw
  session and vice versa (one runcommands session per agent, verified in meshcore.js).
- **Download ticket lifetime (v4.3.3)**: wget answers NOTHING, so a device that only waits used to be blind for
  `SW_FILE_WAIT_MIN` (15 min) and then said "no-file" with three guesses. Two changes:
  1. `swWgetRetry(entry, deadline)` re-sends the SAME wget with a FRESH cookie every `SW_WGET_RETRY_MS` (90 s) while
     the session is pending and the device is 'running' - the `tmpdl` ticket lives only 5 minutes
     (`decodeCookie(.., 5)`), and an agent-side wget can be dropped by its own 4-request cap or a proxy hop.
     Capped at `SW_WGET_RETRIES_MAX` = 4 re-sends (an agent keys its downloader by urlpath - piling up tickets
     forever could jam it); it calls `swEnsureStaged` first, because a swept stage file would answer 404 for the
     whole remaining lifetime of the task. The timer is `entry.dlTimer` and is cleared with the session
     (`swHandleResponse` / `swTimeout` / `swAbortDispatch`).
  2. `swWgetCrumbs(cbuf)` distils the agent's session-less console text (meshcore prints
     "Batch upload failed, because the server replied with HTTP nnn", a 'BadCert' or a socket error there) and a
     `no-file`/download-`error` answer carries it - or, when the device printed nothing at all, the hint that the
     agent never reached `/agentdownload.ashx` (its MeshServer URL / a proxy in front of the server).
     The scripts themselves distinguish the two physical cases: "nothing ever appeared at <stage>" vs
     "a file appeared but its SHA-256 never matched (last seen <16 hex>*)" (Windows `$invSaw`/`$invSeen`/`$invWhy`,
     Linux `SAW`/`SEEN`/`NOTE`). A re-send never renews `SW_FILE_WAIT_MIN`.
- **Reconnect queue**: every queued device of a task is re-tried by `hook_agentCoreIsStable` →
  `obj.swOnNodeConnect(nodeid)` (staggered like collection) and by `swSweepOnce` every `SW_SWEEP_MS` (10 min,
  gen-guarded chain via `scheduleSwSweep`, also invoked from `rescheduleAll`). A device still 'running' but with NO
  pending session (socket died mid-script) is reset to 'queued' on load, connect and sweep - nothing is ever lost
  to a restart (`swLoadTasks` does the same after a server crash).
- **Task states**: `queued → running → ok | failed | error | no-file | timeout | unsupported | cancelled`
  (final set `swIsFinal`); when no device is open, `swTaskDoneCheck` closes the task, deletes the staged copy,
  logs a summary and raises the admin toast; every device also gets the node event (`wgRaiseNodeEvent`, reused
  intentionally - the message text is 'Software deploy: ...').
- **Library**: `software.json` index + immutable `software/files/<id>.<ext>` + resumable `software/parts/<uid>.part`
  (parts reload into `obj.swUploads` so an interrupted upload can resume; its display name is re-adopted from the
  next chunk's `name` field). `sw_rescan_library` indexes manually placed files under THEIR name and renames them
  to `<id>.<ext>`. Server-side deletions are visible via the rescan button.
- **Validation**: file ids `^[a-f0-9]{12}$`, task ids `^[a-f0-9]{8,32}$` (+ hasOwnProperty lookup), upload ids
  `^[a-f0-9]{8,40}$`, extensions must be in `SW_EXTS`, node/mesh ids as everywhere, args through `swSafeArgs`
  (control chars → spaces, ≤500), names through `swSanitizeName` (basename, ≤200); the server-file path is derived
  ONLY from DB mesh ids + listed names and re-validated against `<filespath>/domain.../mesh-...` at dispatch
  (traversal impossible) - since v5.5.1 by ONE function, `obj.swServerFilesDir(meshId)`, used by the listing, by
  `sw_create_task` and by the dispatch: the group part matches `SW_GROUP_ID_RE` (`[A-Za-z0-9@$._-]` - real MeshCentral
  mesh ids are base64 with `@` and `$`; v5.5.0 refused every real group), the DOMAIN part `SW_DOMAIN_ID_RE` (it was
  not validated at all - `mesh/a\..\..\x/g` resolved outside `<filespath>`), and the folder is prefix-checked
  against `<filespath>`; every staged name is server-generated. Agent scripts contain zero caller-typed text
  beyond the quoted args/name fields.
- **Limits**: `SW_CHUNK_BYTES 49152` raw per POST (base64url stays below body-parser's 100kb urlencoded default -
  the pluginadmin route does NOT raise it, verified in webserver.js), `SW_MAX_FILE_BYTES` 2 GB, `SW_MAX_DEVICES`
  500/task, `SW_MAX_TASKS` 100 (pruned finished-first by creation date), staged files older than a day are swept
  (`swCleanStaleStaging` at startup and per sweep) unless an open task names them.
- **No configuration section, no automation**: a deploy NEVER runs by itself - tasks exist only because an admin
  created them. The winget `excludeNodes` list is intentionally NOT consulted (the admin selects targets
  explicitly; the device picker shows the flag). Multi-server peering: like upstream batch upload, only agents
  connected to THIS server get wget (`wsagents`), peers stay queued.

## PC Reset engine (v4.5.0, issue #4, verified contracts)

- One module `devreset.js`, one tab "PC Reset". Resets a **single Windows** device with the built-in
  `systemreset` tool. State: `obj.devPending` (live `probe`/`reset` sessions), `obj.devResults`
  (cached **probe** per node, the gate), `obj.devLast` (last **reset** record per node), persisted to
  `device-reset.json` (`devLoadResults`/`devSaveResults`); audit `device-reset.log` (`devLog`, ~5 MB
  rotate). No config section, **no automation**: a reset only happens because an admin typed the
  device name of a specific online device.
- **The announced reboot**: under the reboot policy a PC Reset is one of the two explicit restart paths
  (the other is the Force Restart, v4.7.0) - it restarts because a Windows reset cannot run inside the
  booted OS. Its reboot command is `systemreset
  -cleanpc|-keepfiles -noUI` (PowerShell `Start-Process`); the generated scripts never contain
  `Restart-Computer`/`shutdown`, so the per-engine "emits no reboot command" assertions of the
  winget/OS/deploy/troubleshooter scripts stay valid, and a test pins that `devStartBatch`/
  `scheduleDevReset`/`devPump` do not exist (no fleet reset, no scheduled reset).
- **Two scripts**: `devBuildProbeScript()` (read-only: `systemreset.exe` present, `BuildNumber`
  (fallback registry `CurrentBuildNumber`), the `-cleanpc`/`-keepfiles` switches by parsing
  `systemreset /?` AND the documented build gate `DEV_MIN_BUILD = 17763`, `reagentc /info` -> WinRE,
  `Get-BitLockerVolume` (fallback `manage-bde -status`) ProtectionStatus of `$env:SystemDrive`,
  `Win32_ComputerSystem.PartOfDomain`/`.UserName`, `Win32_Battery` (BatteryStatus 2 = on AC)); and
  `devBuildResetScript(mode, ack)` which **re-checks the facts on the device** (a probe can be
  stale), prints the marker line BEFORE `Start-Process` (the reboot wins the race), and refuses if a
  re-check fails (missing tool, old build, WinRE disabled, or "clean" while BitLocker protection is
  not `Off` and `ack` is false). Both go through `wgTransport` (base64+gzip, runcommands type 1) and
  answer one `@@INVDR@@{json}` line; both wrap `psTranscriptLines('invscanner-devreset.log')`.
- **Server-side gates** (`devModeAllowed` + `devResetHandler`): a fresh probe (`devProbeFresh`,
  `DEV_PROBE_MAX_AGE_MS` 6 h) whose `state` is `ok`, `systemreset` true, the mode supported, WinRE not
  `disabled`; for `clean`, BitLocker `off` **or** `bitlockerAck='true'` (an `unknown` state blocks -
  fail-safe); the typed `confirm` must equal the device name (given name, else host) case-insensitive;
  the device must be online and idle. Every rejection answers a specific `error`, never a silent no.
- **Session + mutual exclusion**: `invscanner-dr-<node>` on the shared `routeAgentCommand` hook,
  consumed first in the runcommands branch (`drOurs`) and buffered on `.cbuf` in the console branch
  (same ownership rules as sw/os/wg). `devDispatch` reserves the node synchronously and refuses when
  `devPending`/`wgPending`/`osPending`/`swPending` already holds it; the three pumps were extended to
  skip nodes with a `devPending` entry (one runcommands session per agent).
- **Answering and the watchdog** (`DEV_RESET_TIMEOUT_MS` 15 min, `DEV_PROBE_TIMEOUT_MS` 2 min): a
  reset usually has NO runcommands reply (the machine is already restarting), so `devResetTimeout`
  decides by presence - offline means `resetting` (as expected), still-online means `no-answer` (it
  did not start). A marker with `result:starting` is confirmed `resetting`; `result:refused` stores
  the device's own reason. Every outcome writes `devLast`, `device-reset.log` and a device event.
- Routes: `dr_status` / `dr_probe` / `dr_reset` (all `isAuthorizedAdmin` + the origin header); the
  `get_log` whitelist gained `reset`.

## Windows Update troubleshooter (v4.6.0, issue #3, verified contracts)

- One module `wutroubleshoot.js`, surfaced as two per-Windows-device buttons (originally **in the OS Updates tab**, since v5.4.0 in the device list)
  (no new tab, it belongs to the Windows Update story). State: `obj.wuPending` (live `diag`/`repair`
  sessions), `obj.wuResults` (last result per node, persisted to `wu-troubleshoot.json` via
  `wuLoadResults`/`wuSaveResults`); audit `wu-troubleshoot.log` (`wuLog`, ~5 MB rotate). `os_status`
  carries the cached `wu` record per device (no extra route).
- **Repairs, not msdt**: the `Get/Invoke-TroubleshootingPack` cmdlets were REMOVED in Windows 10 1709 and
  `msdt.exe /id WindowsUpdateDiagnostic` is an interactive wizard (invisible as SYSTEM, headless behaviour
  version-dependent), so the deterministic, auditable choice is to run the repairs the troubleshooter's
  "apply fixes" step performs. `wuBuildDiagnoseScript()` is read-only (services + start types, reboot
  state, download-cache size, last `Microsoft-Windows-WindowsUpdateClient` errors, `winhttp show proxy`);
  `wuBuildRepairScript()` restarts BITS/wuauserv/appidsvc/cryptsvc/msiserver, renames
  `SoftwareDistribution\Download` and `System32\catroot2` (timestamped, recreated empty), re-asserts the
  Automatic start types and starts the services - through an `invWuStep` harness so a partial run is honest.
- **Deliberately NOT done**: no `netsh winsock reset` (invasive, LSP-wide, needs a reboot), no
  `winhttp reset proxy` (would break managed devices - proxy is only reported), no SFC/DISM, and **no
  reboot** (`$invWu.rebootTriggered = $false`). Every script wraps `psTranscriptLines('invscanner-wutroubleshoot.log')`,
  answers one `@@INVWU@@{json}` line and emits no `Restart-Computer`/`shutdown`.
- **Reboot is reported, not triggered** (the v4.6.0 policy): both scripts read
  `WindowsUpdate\Auto Update\RebootRequired` + `Component Based Servicing\RebootPending` and write a plain
  `rebootNote` saying whether a reboot is pending and when Windows will restart the device automatically
  (automatic-restart deadline / outside active hours / next install); the repair additionally flags a locked
  folder as `rebootNote` "reboot and run again".
- Sessions/exclusion: `invscanner-wu-<node>` on the shared hook (consumed first in the runcommands branch,
  `.cbuf` buffering in the console branch); `wuDispatch` reserves the node and refuses if
  `wu/dev/wg/os/sw Pending` already holds it, and the four pumps skip a node with a `wuPending` entry.
  Watchdog `WU_TIMEOUT_MS` 8 min (`wuTimeout` -> state `timeout`). Routes `wu_diag` / `wu_repair`
  (`isAuthorizedAdmin` + origin header); the `get_log` whitelist gained `wu`.

## Force restart engine (v4.7.0, issue #6, verified contracts)

- One module `devreboot.js`, surfaced as **Notify user** + **Restart** buttons on every Windows AND Linux row
  of the OS Updates tab. State: `obj.rbPending` (live `reboot`/`notify` sessions), `obj.rbResults` (last
  restart/notice per node, `device-reboot.json` via `rbLoadResults`/`rbSaveResults`); audit
  `device-reboot.log` (`rbLog`). The SECOND explicit reboot path (after PC Reset) and the feature that can
  warn a user before a reboot.
- **User messaging** (the issue's "inform if possible"): the admin message is sanitized (`rbCleanMessage` -
  control chars and the `` ` $ " \ `` quoting chars removed, collapsed, ≤200) and travels base64 (`rbB64`) so
  it can never inject - decoded on the device and used ONLY as a single quoted argument. Windows: `msg '*' $m`
  pops a box for the interactive user (Pro/Enterprise; on Home it fails and is reported `not-delivered`).
  Linux: `wall "$m"` (reaches terminal users; GUI desktops may not see it - stated honestly). Both also
  surface `pendingReboot`/`source` and the logged-on `users` (Windows `Win32_ComputerSystem.UserName`,
  Linux `who` + `/var/run/reboot-required`).
- **Restart** = `shutdown` with a grace (`secs`, default 60, 0..3600) and the message in the OS banner:
  Windows `shutdown /r /t <secs> /c "$m"` (abort `shutdown /a`), Linux `shutdown -r +<ceil(secs/60)> "$m"`
  or `now` (abort `shutdown -c`). It runs `msg`/`wall` first, then `shutdown`. The reply arrives during the
  grace; with `secs:0` the machine may go down before it, so `rbTimeout` reads presence - offline =
  `rebooted` (coming back), still-online = `no-answer`.
- **Guard**: per-device, manual, `reboot_now` needs the device name typed (same confirm rule as PC Reset);
  `reboot_notify` does not (it changes nothing). Platform via `osPlatformOf` (windows/linux only - macOS and
  unknown OS refused). Online + idle only - `rbDispatch` reserves the node and refuses on any
  `rb/wu/dev/wg/os/sw` pending session, and all five pumps skip a node with an `rbPending` entry. No batch,
  no schedule (a test pins `rbStartBatch`/`scheduleReboot`/`rbPump`/`rbTargetNodes` absent).
- Routes `reboot_now` / `reboot_notify` (`isAuthorizedAdmin` + origin header); `os_status` carries each
  device's `rb` record + `rbPending`; the `get_log` whitelist gained `reboot`.

## License collection engine (v4.8.0, issue #7, verified contracts)

- One module `license.js`, a sub-panel under Software (a Settings section until the v4.9.0 nav regroup). The
  asset-management counterpart of the CPE table:
  a rule maps an installed-software NAME to WHERE its license is stored. Three rule types only, each with data
  fields and NO command: `{type:'registry', path, value}` (read with `Get-Item .GetValue`), `{type:'file', path,
  regex|jsonfield|line}` (read the file and extract), `{type:'wmi', class, property, filter}` (read one CIM
  property). Microsoft keys come separately from the `SoftwareLicensingProduct` WMI class (`PartialProductKey`).
- **Sources, custom wins** (mirrors cpe-table): curated `license-table.json` shipped in the repo + re-downloaded
  from `licenseTableUrl` (`fetchLicenseTable`/`licenseHttpGet`, https-only, size-capped), cached under the
  datapath, plus admin `license-custom.json` edited in the UI (`add_license`/`remove_license`). Every `match`
  and every file `regex` passes `obj.isSafeTableRegex`; fields length-capped; ≤8 rules/app, ≤60 apps/run
  (`sanitizeLicenseRules`, `licenseAppRules`).
- **Opt-in, on-demand, read-only, never sent anywhere**: `licenseCollectionEnabled` defaults OFF and there is
  no scheduler by default (an OPTIONAL schedule exists since v5.2.0, `licenseCollectIntervalHours`, default 0) - `lic_collect` refuses while it is off. The script only reads (GetValue /
  Get-Content / Get-CimInstance) and emits no write or reboot command (a test asserts this). The collected
  values are secrets: they are stored ONLY on this server under `data/<node>/license.json` (never in a log,
  never exported anywhere but the admin's own software CSV). `licenseLog` records counts, not the keys.
- **Per-user reads + wildcards (v5.5.0, issue #10):** rules may carry `perUser:true`. A per-user REGISTRY rule is
  written `HKCU:\...` and applied as `Registry::HKEY_USERS\<SID>\...` for every **already-loaded** hive (logged-on
  users; `Test-Path` on the hive decides) - offline hives are NEVER mounted: `reg load`/`reg save`/`LoadKey` are
  rejected by the script-shape test, because mounting a hive is a system modification and the issue rules it out.
  A per-user FILE rule replaces the `{{profile}}` placeholder with each existing profile directory (`{{profile}}`
  without `perUser` is refused). Exactly ONE `*` per path: in a registry path it must be one whole subkey segment
  (enumerated via `Get-ChildItem`, ≤20 matches, first non-empty value wins - the VMware `License.ws.*` case), in a
  file path a leaf pattern (≤5 candidate files, e.g. `*.mountainducklicense`); `*` in a registry VALUE is refused,
  as is `perUser` on wmi. Users are discovered read-only from
  `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList` (SID + `ProfileImagePath`, machine env expanded),
  capped at `LIC_MAX_USERS` (20); only profiles with a loaded hive (registry) or an existing directory (files) take
  part. **Every profile is probed inside its own `try` (v5.5.1)**: on a real Windows 11 `Test-Path` on the profile
  of `S-1-5-18` (systemprofile) throws "access denied", and in v5.5.0 one `try` around the whole loop ended the
  discovery there - NO user was ever found and every per-user rule failed silently (measured in audit 4). The
  service SIDs `S-1-5-18/19/20` are skipped (no users, they must not use up the cap). Every answer item carries the `user` (the profile leaf name) it came from.
- **First-ok-wins mapping (v5.5.0):** `licenseMapForNode` used to let the LAST item per name win, so a later failing
  rule masked a value an earlier rule had found; now the first `ok:true` item with a non-empty license wins (a test
  pins both directions), and the CSV's `License Source` shows `registry (user: alice)` style attribution. `add_license`
  accepts a `perUser` flag from the editor checkbox and stamps it onto every registry/file rule of the payload;
  `sanitizeLicenseRules` remains the single gate for table, remote and custom rules.
- **Transport + exclusion**: `invscanner-lic-<node>` runcommands type 1 on the shared hook (`.cbuf` console
  buffering); `licDispatch` reserves the node and refuses if any `lic/rb/wu/dev/wg/os/sw` session holds it,
  and all pumps skip a node with a `licPending` entry. Watchdog `LIC_TIMEOUT_MS` 6 min.
- **Microsoft license TYPE + activation state (v5.6.0, verified by running the real script on a real Windows 11):**
  the `SoftwareLicensingProduct` read used to take only `Description` + `PartialProductKey` and threw the rest away,
  although that class carries exactly the asset-management answer. It now also reads `Name` (product/edition),
  `LicenseFamily` (e.g. `Office19Professional2019R_OEM_Perp`), `ProductKeyChannel` (`Retail`, `OEM:DM`, `OEM:NONSLP`,
  `Volume:MAK`, `Volume:KMSCLIENT`, ...), `LicenseStatus`, `GracePeriodRemaining`, `EvaluationEndDate` and
  `ApplicationID`. The device reports NUMBERS and raw strings only; the server translates them
  (`MS_LICENSE_STATUS` + `msLicenseStatusText`, `msLicenseChannelType`) so the wording can be corrected without ever
  touching a device again, and `msLicenseSummary` counts `licensed` / `notLicensed` / `unknown` - a MISSING status code
  is `unknown`, never a violation. Measured effect on the audit machine: an Office edition in status 5
  ("notification mode (not activated)") became visible; before it was hidden behind `Description`.
  **Deliberately still NOT done:** no full product key. `PartialProductKey` (the last five characters) stays the only
  key material - no `DigitalProductId` decode, no `SoftwareLicensingService.OA3xOriginalProductKey`, no `slmgr` call,
  no activation change (all pinned by a script-shape test). Rationale: a full key is a usable secret, decoding one is
  what the AV-flagged key-finder tools do, and osquery (Apache-2.0) has no product-key table for the same reason.
- **CSV**: the `software` export gains two columns, `License` and `License Source` (`obj.licenseMapForNode`
  joins the collected value to each app by lower-cased name); the toolbar export and `action=export&type=software`
  both use the same builder. Since v5.6.0 it also carries `License Type` (curated, from the mapping table, therefore
  present WITHOUT any collection run) - column order is
  `... Software Install Date, License Type, License, License Source`. Routes
  `lic_status`/`lic_collect`/`get_license_table`/`add_license`/`remove_license`; `get_log` accepts `license`.

## Design decisions (with reasons)

1. **Two-stage matching (Dependency-Check style, fully offline):** custom entries + the curated `cpe-table.json`
   first (exact vendor+product; the table is ONLY that file since v4.2.0 - no code copy to drift); then `obj.autoMatchProductTokens` derives candidate product tokens from the display
   name (arch/language/edition/version/year noise stripped) and accepts one ONLY if the token exists in
   `obj.cpeProductTokens` (product tokens actually present in the loaded CVE feeds). Publisher keywords map to
   vendors via `obj.PUBLISHER_VENDOR_MAP` (word-boundary); candidate vendor evidence must not contradict the
   index. Ambiguous multi-vendor tokens without vendor evidence need `isTrustworthyProductToken` (multi-word or
   long, not in `GENERIC_PRODUCT_TOKENS`). CVE version ranges are always re-checked, so a token hit on a patched
   version degrades to "no CVE for <product>", never to a false finding. Setting `autoProductMatch` (default true)
   disables only the auto stage. No CPE dictionary API exists anywhere.
 2. **Coverage honesty:** `buildOverallReport` classifies every installed program by its scan row status,
    deduped by name+version, into THREE categories: `assessable` (a proven CPE was checked), `not assessable`
    (a real application with no proven CPE - the blind spot) and `out of scope` (`driver`/`firmware` rows -
    the NVD application data never covered them, hardware vendor + Windows Update do). The machine status stays
    `driver`/`firmware` (row.status + outOfScope:true), the vulns CSV prints the self-explanatory text
    `drivers are not covered by CVE data` / `firmware is not covered by CVE data` instead.
    `coveragePercent = assessable / (assessable + notAssessable)`, drivers/firmware are NOT in the denominator:
    a driver-heavy fleet must neither look clean nor look broken. Both reports publish all three numbers.
3. **Reports split by document, grouped by location:** vulnerability report has NO device list; the device
   report shows **host names** (`node.rname` preferred via `getHostName`). One print page per location.
4. **Group-wide ratings:** mitigations are decided per location; one UI action writes all affected selected
   locations. Multi-location keys make the panel/rating flow click-light (original user requirement).
5. **False positives:** `flagged:true` + rating UNKNOWN, comment optional; excluded from every count/notification;
   CSV status `false positive`. Undo removes the whole assessment entry.
6. **Comments stored raw**, escaped at render; validation (trim/length) still server-side.
7. **NVD status derives from feed file mtimes** (`loadNvdFromAllFiles`), so it's truthful after restarts; the
   views only say "not downloaded" when `totalCves === 0`. Never reintroduce a download-only timestamp.
8. **Scheduling beyond 24.8 days:** Node clamps `setTimeout` ms > 2³¹−1 to **1 ms** (hot loop!). Use
   `obj.longTimeout(fn, ms)` (chunked, wall-clock based) for every long timer. The scan schedule is
   **restart-proof**: next delay = `interval − (now − lastScan)` from the persisted timestamp; no prior scan →
   ~1 min after startup (baseline run). **The next run is armed only when the running pass has FINISHED**
   (`runScheduledScans(done)`, v5.5.1): before, `scheduleScans()` ran right after the asynchronous pass STARTED, while
   `lastScan` was still old, so the 60 s floor applied and a new full fleet pass started every minute until the first
   one ended (audit 4 measured 6 overlapping passes for a 5-minute scan). A watchdog plans the next run after one
   interval if a pass never finishes.
9. **Notification modes:** default = once per CVE (marked `(SEVERITY, new)`); `notifyUnratedRepeat:true` adds
   everything still unrated as `(SEVERITY, open)` on every run — the monthly to-do list. Rated/flagged → never again.
10. **Security:** CSV formula-injection neutralized in `formatCsvField`; strict id validation on writes AND on the
    scan query (key-poisoning guard); `isAuthorizedAdmin` on every route and the toolbar hook; the
    `X-InvScanner-Request` header on every POST (cross-site request guard); table/custom regexes pass
    `isSafeTableRegex` (since v5.5.1 a small scanner: a group repeated by `+ * {..}` must not contain a quantifier or an
    alternation at ANY depth, and numbered/named backreferences are refused - the v3.0.1 one-line regex missed
    `((a+))+$` (45 s on 29 characters) and `(a|a)+$` (72 s); one bad regex would stall the event loop for every
    scan); https-only table download with RFC 3986 redirect resolution; client transcript only in admin-only folders.
11. **Settings precedence & live application:** writing MeshCentral's config.json from a plugin is dangerous
    (comments lost, server may not boot, core reads it only at startup). The Settings tab therefore persists to
    `scanner-settings.json`; `scannerConfig()`/`collectorConfig()`/`scheduleUpdate()`/`anyCveMaxAgeYears()` read
    through `effectiveSectionConfig()`. `obj.timerGen` + `rescheduleAll()` invalidate chained scan/collection
    timers on save, and `collectAndReschedule()` (no arguments!) re-reads its interval every cycle.
12. **Distribution packages are judged by the OS lifecycle, not by NVD ranges (v3.1.0):** distributions backport
    fixes into the same upstream version (`2.4.4-2ubuntu17.6` is a patched 2.4.4), so a range check only produces
    false positives (measured: 3,696 CVE rows from `python3-*` libraries alone, all wrong) and misses distro-only
    fixes. `isDistroPackage` (agent row `location` dpkg|rpm|pacman|apk, verified in linux-info.js, or a maintainer
    `Name <mail@host>` publisher) + `isDistroMaintained` (maintainer domain of the distribution itself,
    `DISTRO_MAINTAINER_DOMAINS`; third-party repos such as docker.com/nvidia.com are still CVE-checked) -> status
    `distro-managed` | `distro-eol` | `distro-unknown` from `osSupportState(osdesc)`. Support dates come from
    endoflife.date (`maybeFetchOsLifecycle`, one https GET per slug in `OS_LIFECYCLE_SLUGS`, cached in
    `os-lifecycle.json`, refreshed with the NVD cycle, sanitized by `sanitizeLifecycleCycles`); nothing is
    hard-coded. No data = `unknown`, never `supported`. An end-of-life release raises one synthetic finding
    `OS-EOL` per device (`osEolFinding`, CRITICAL; ratable/flaggable like `WINDOWS-UPDATES`). Windows cycles are
    `<10|11>-<release>-<w|e>` (Pro/Home = w, Enterprise/Education = e). Distro packages never enter `coverageBase`.
13. **Windows OS matching (v3.1.0):** `windowsOsTarget` maps Windows 10/11 to the release CPE
    (`windows_11_25h2`, from the `25H2` in osdesc) and Server 2016+ to `windows_server_<year>`, and only
    `kind:'range'` definitions are evaluated against `BuildRevision` (`10.0.<build>.<UBR>`). The generic
    `windows_11`/`windows_10` CPEs hold almost only early all-version entries and matched EVERY machine identically
    (568 findings per Windows 11 PC before v3.1.0). No full build -> no OS assertion. Older Windows keeps the
    previous path (`mapOsToCpe`).
14. **Big NVD feeds (v3.1.0):** a feed above `NVD_WHOLE_PARSE_MAX` (256 MB) is split by
    `splitNvdVulnerabilities` (byte-level scanner over the `vulnerabilities` array, one JSON.parse per CVE). The
    2026 feed is ~520 MB, above V8's 512 MB string limit: `readFileSync(..,'utf8')` threw and the whole year was
    silently missing. Load errors are now written to nvd-download.log.
15. **Publisher evidence (v3.1.0):** `deriveVendorFromPublisher` falls back to `vendorFromPublisherIndex`: the
    publisher without legal forms is accepted as vendor ONLY when that exact token is an application vendor in the
    loaded feeds (`cpeVendorTokens`); the product still has to be proven by the token matcher.
16. **Deploy delivery through the agent's own wget (v4.0.0):** alternatives were considered and rejected - chunking
    a binary through runcommands lines (8 KiB/cmd, seconds per MB, no integrity) and an HTTPS URL the script fetches
    (would need the OS to trust the MeshCentral certificate). `wget` + the `agentdownload.ashx` cookie is the exact
    mechanism MeshCentral's own batch upload uses (verified end-to-end in upstream source), it works on every agent
    platform and every port/mTLS setup without touching devices' certificate stores. Because wget answers nothing,
    the SHA-256 check inside the install script is the ack: no file, no match -> `no-file`, nothing executed.
    Files stage in MeshCentral's `<filespath>/tmp` (the ONLY folder agentdownload serves) and are deleted with the
    task; the library itself lives in the plugin folder so an uninstall removes it (documented).
17. **Deploy is never automatic (v4.0.0):** unlike the winget updater there is no enable-switch and no schedule -
    a task exists only because an admin created it with explicit packages and explicit targets. Offline devices
    queue (that is the user requirement "install when the device is back"); the winget exclusion list is
    deliberately not consulted (selection IS the opt-in, and silent de-selection would be dishonest feedback -
    the picker shows the flag instead).
18. **License information is split into three layers, each with its own source and its own honesty rule (v5.6.0).**
    (a) **What a product IS licensed under** - curated once in `cpe-table.json` as `licenseType` (SPDX id or
    Proprietary / Freeware / Freeware (non-commercial)), evidence = the winget community manifest (MIT) or the
    project's own LICENSE, re-verifiable with `tools/gen-license-meta.js`. It is device-independent, needs no
    collection run, and an empty value means "no verified statement" - omitting is allowed, guessing is not (a row
    without a value must carry `_licenseNote`, asserted by the suite). (b) **What one installation holds** - measured
    on the device from `SoftwareLicensingProduct` (key channel Retail/OEM/Volume, edition family, activation status);
    this is the only layer that can say "not activated", and it exists only for Microsoft products because only they
    expose it. (c) **What was purchased** - seats, expiry, price: NOT on any device, so the plugin does not invent it;
    it belongs to the asset system the connector pushes to. Mixing the layers was the trap: a static field cannot say
    "Subscription" for Office (the same product is sold both ways), and a per-device channel cannot say "MIT" for
    Firefox. Rejected alternatives: a generic registry value-name sweep (measured on a real Windows 11: 16 candidates
    at depth <= 3 under SOFTWARE, almost all noise - Windows `ProductId`, IE registration, `Schema Library` - so
    auto-detection would fill the License column with garbage) and per-device `winget show` calls (2.5 s per package,
    NO JSON output in winget 1.29, and localized labels - the server-side manifest route is both cheaper and stable).
    Also rejected: decoding full product keys (`DigitalProductId`, `OA3xOriginalProductKey`) - see the license engine.

## Configuration keys & precedence

**Primary place to change them: the Settings tab of the panel** (`scanner-settings.json`, effective immediately,
never touches config.json). The config.json keys below remain the fallback/seed:

- `plugins.enabled: true` - REQUIRED (the only mandatory manual config edit). Do NOT set `plugins.list`:
  it switches pluginHandler to the development loader and ignores DB-installed plugins (web installer).
- `vulnerabilityScanner`: `autoProductMatch` (default true; automatic evidence matcher, see design decisions),
  `cpeTableEnabled`/`cpeTableUrl` (remote curated table; default = this repo's cpe-table.json on main),
  `scanIntervalHours` (720 = monthly OK), `scanMeshes`, `notifyOnScan`, `notifyThreshold`,
  `notifyUnratedRepeat`, `notify` (per-group), `updateHours`, `anyCveMaxAgeYears` (suppresses ancient version-less
  `kind:"any"` CVE matches), `distroManaged` (default true), `osLifecycleEnabled` (default true),
  `osLifecycleUrl` (default `https://endoflife.date/api/`, https, must end with `/`), `osUpgradeUrgentDays`
  (default 365, integer 0..3650; outside that range the default applies).
- `inventoryScanner` (note: one letter less than the section above): `collectIntervalMinutes`, `collectOnAgentConnect`,
  `syslogCollectIntervalHours`, `syslogMaxCustomFiles`, the five license keys, and since v6.8.0
  `infoCollectIntervalHours` (default 0 = off) plus `infoCollectIncludes` (default: every collection).
- **Software deploy has NO settings keys (v4.0.0) by design**: no switch, no schedule, no mesh list - a task
  exists only because an admin created it on the Deploy tab. Its limits are constants in `lib/swstore.js` /
  `lib/swdeploy.js` (SW_*). Do not "helpfully" add a `softwareDeploy` section without updating this paragraph.
- `wingetUpdater` (sibling section, own Updates-tab form): `enabled` (default **false**), `intervalHours` (deprecated, ignored),
  `updateMeshes` (array; scheduled batches ONLY run on these - empty means NOTHING runs on purpose),
  `excludeNodes` (node ids), `ignorePackages` ([{id,note}] - never upgraded, additionally `winget pin add
  --installed` on the clients when `pinSync` true), `pinSync` (true). All ids validated against
  `WINGET_ID_RE` before anything reaches the agent shell.

**Key -> default -> Settings-tab control** (the user-facing table; kept here because the README deliberately no
longer duplicates it - drift between the two files was the reason for the move):

| Key (under `settings.<section>`) | Default | Settings/Updates/OS tab control |
|---|---|---|
| `vulnerabilityScanner.scanIntervalHours` | `24` | Scan interval in hours (`0` = off); timed from the END of the last scan, restart-proof |
| `vulnerabilityScanner.scanMeshes` | all | Group table "Scan" checkboxes (empty selection = all groups) |
| `vulnerabilityScanner.notifyOnScan` | `true` | "Notify admins after scans" |
| `vulnerabilityScanner.notifyThreshold` | `"HIGH"` | Global notify threshold (CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN) |
| `vulnerabilityScanner.notify` (`meshId` -> severity) | - | Group table per-group threshold (empty = global) |
| `vulnerabilityScanner.notifyUnratedRepeat` | `false` | "Repeat unrated findings every scan" (`open` instead of only `new`) |
| `vulnerabilityScanner.updateHours` | `168` | NVD feed refresh in hours (also paces the CPE table re-download) |
| `vulnerabilityScanner.autoProductMatch` | `true` | "Auto-map" - automatic evidence matching for names without a table entry |
| `vulnerabilityScanner.cpeTableEnabled` | `true` | Re-download the maintained table with every NVD refresh |
| `vulnerabilityScanner.cpeTableUrl` | (this repo's `cpe-table.json`) | https URL of the maintained table (own fork allowed) |
| `vulnerabilityScanner.anyCveMaxAgeYears` | `5` | "Suppress version-less CVEs older than N years" (`0` = never) |
| `vulnerabilityScanner.distroManaged` | `true` | "Linux distribution packages: trust the distribution while the OS is supported" |
| `vulnerabilityScanner.osLifecycleEnabled` | `true` | "Fetch OS support dates" (endoflife.date; off = support state unknown, no OS-EOL) |
| `vulnerabilityScanner.osLifecycleUrl` | `https://endoflife.date/api/` | "Lifecycle API URL" (mirror only) |
| `vulnerabilityScanner.osUpgradeUrgentDays` | `365` | "OS upgrade is urgent this many days before support ends" (0 = only after support ended; drives `urgent` vs `available` in the OS Updates tab) |
| `inventoryScanner.collectIntervalMinutes` | `1440` | Collect inventory every N minutes (`0` = off) |
| `inventoryScanner.collectOnAgentConnect` | `true` | "Collect when an agent connects" |
| `inventoryScanner.syslogMaxCustomFiles` | `12` | Maximum number of admin-configured log FILES per device (1..50, v5.8.1 - it was a hard-coded five); a field of **Settings > General** since v5.8.2, with the usual source select + revert. The paths themselves stay per device (device list Details). Lowering it does not delete a device's stored list, it only stops sending the surplus paths |
| `inventoryScanner.syslogCollectIntervalHours` | `0` | Automatic logs & events collection every N hours (`0` = off, on demand only - v5.8.0); a field of **Settings > General** since v5.8.2, with the usual source select + revert. Devices > Logs & events shows a loud notice instead when the schedule is off |
| `inventoryScanner.infoCollectIntervalHours` | `0` | Collect information automatically every N hours (`0` = off, the default - v6.8.0, issue #19). One run per DUE device walks the collections ticked below, serially, at a lowered process priority; the first pass runs 90 s after a server start and the per-device due check makes that free when nothing is due |
| `inventoryScanner.infoCollectIncludes` | all eleven | Which collections that run performs (`startup`, `services`, `shares`, `network`, `tasks`, `printers`, `accounts`, `logs`, `policies`, `restrictions`, `license`). A collection whose own interval key is already positive keeps its own schedule and the row says so; `license` additionally needs `licenseCollectionEnabled`. An ABSENT field keeps the stored list, an EMPTY one means "collect nothing" - four buttons share the settings save, so the panel sends the field only when it really rendered the list |
| `wingetUpdater.enabled` | `false` | Automatic winget updates on/off (Updates tab) |
| `wingetUpdater.updateMeshes` | none | Device groups that receive AUTOMATIC updates (a package/manual run ignores this list, exclusions still apply) |
| `wingetUpdater.excludeNodes` | none | Node ids permanently excluded from every batch |
| `wingetUpdater.ignorePackages` | none | `[{id, note}]` package ids never upgraded (also client-pinned) |
| `wingetUpdater.pinSync` | `true` | Keep the client-side pins in sync with the ignore list |
| `wingetUpdater.intervalHours` | - | DEPRECATED, read and ignored (two-stage day-based scheduling replaced it) |

`vulnerabilityScanner` and `inventoryScanner` are **siblings of `plugins`** directly under `settings`; the two
names differ by one letter and a typo silently keeps defaults. Settings-tab changes need no restart, config.json
changes need a server restart (+ Ctrl+F5, the browser caches the UI scripts).

**When adding a setting key, update all of:** `scannerConfig`/`collectorConfig`, `getSettingsHandler` (value +
sources + revertAllowed), `saveSettingsHandler` (+ `SETTING_MAP` for revert), the Settings tab form, the table
above, and a test assertion. Partial updates are a contract break the tests catch.

## Testing before committing changes

```bash
npm ci             # once (dev dependency: handlebars, pinned by package-lock.json)
npm test           # = check.js && test-plugin.js && test-views.js && test-panel.js
```

**The suite must not fill the disk (v5.6.0, was a real 47.9 GB incident).** Two rules a new step has to follow:
1. **Never let a step call the real `server_startup()` without seeding a 0-CVE feed first** - call
   `seedEmptyNvd(inst, datapath)` before it. Otherwise `ensureNvdData()` downloads the COMPLETE NVD feed set
   (~2.8 GB) into the step's temporary datapath, and `scheduleUpdate()` can arm a second download 60 s later.
   This is the same trick the CI container test uses; with it a full run takes ~13 s instead of minutes.
2. **Create scratch space through `tools/workdir.js`**, never by hand: `fs.mkdtempSync` is wrapped and cleaned up
   automatically, and a self-built timestamped path must go through `workdir.tmpDir(name)` / `workdir.tmpFile(name)`
   so it is registered too. Before v5.6.0 every directory survived the run - 12,821 of them had piled up
   (47.9 GB, ~8-9 GB per run). `INVSCANNER_WORKDIR` redirects all of it out of the system temp folder onto a
   dedicated working directory; unset (the default, and CI) keeps `os.tmpdir()`, so CI behaviour is unchanged.
   A generated agent script in a test must never hard-code `%TEMP%` and then read the file back via `os.tmpdir()` -
   those two diverge as soon as the base is redirected (the v4.3.1 dll step did exactly that); use one resolved
   path on both sides, quoted, so a working folder with spaces works too.


CI (`.github/workflows/meshcentral-integration.yml`, pure administration - it never touches plugin code
or releases): `npm test` on every push/PR (node 18 + 24), plus a live-container run: the current
`meshcentral/meshcentral` Docker image with the plugin installed flat under `<datapath>/plugins/inventoryscanner`
(`plugins.list` loader, a 0-CVE NVD feed file so startup never downloads gigabytes) driven by
`.github/integration/meshcentral-server-test.sh`, which calls the core pluginadmin.ashx routes (auth gates, scan, reports, CSV, settings, CPE, winget/OS status, deploy, logs - NOT the device-changing engine routes wg_run/os_run/dr_*/wu_*/reboot_*/lic_collect/as_*, which the mocked suite covers) AND a **live
linux agent**: a Debian-variant container downloads the agent binary (`/meshagents?id=6`) and its install
material (`/meshsettings?id=`, both without login, exactly like the real installers) from the server, so the
collector round trip, the CSV/report views over a genuinely collected software list and one end-to-end .sh
deploy (sw_upload -> task -> agent wget + SHA-256 check + runcommands -> state ok, exit code 0, marker file
verified inside the agent container) are proven, not mocked. Auth model of the CI server: `ciadmin` created by
MeshCentral's own `--createaccount`/`--adminaccount` one-shot CLIs, session auto-established via `--user ciadmin`
(a dotted cert name + `agentaliasdns` are required, otherwise MeshCentral silently drops to LAN mode and agents
get MeshServer=local). The daily schedule re-runs the container test only when Ylianst/MeshCentral published a
release that is not yet marked verified for THIS commit (cache key = release tag + `github.sha`, v4.3.0 - before,
a tag verified once skipped every later plugin change on the schedule); `workflow_dispatch` runs it on demand,
optionally against the `master` image. Workflow hardening (v4.3.0): `permissions: contents: read` only (the cache
actions use the runner token, `actions: write` was unnecessary), every action pinned by commit SHA (tag in a
comment), step outputs reach shell scripts as `env:` never as `${{ }}` inside `run:`. Known gaps: the live run
uses the `plugins.list` dev loader (the web-installer ZIP/DB/hot-swap path is not exercised live), no Windows
runner (PowerShell checks skip on Linux), Docker images are not digest-pinned (deliberate: the point is testing
the CURRENT release).

Data dumps from support sessions (CSV exports, browser output TXTs) live OUTSIDE the repo (they sit in the
MeshCentral install folder) and root `/*.txt` + `/*.csv` are gitignored as a guard - never copy them in.
- **No regular expression over HTML (v7.0.0, GitHub CodeQL js/bad-html-filtering on tools/test-panel.js).** A tag pattern such as <script[^>]*>...</script> is not a parser: an attribute, a quote or an unusual end tag makes it skip a block silently. Every reader of the views and of the fixture goes through `tools/html-blocks.js (extractElements and extractByClass), which finds each tag by position and compares the number of opening tags with the blocks it extracted. `tools/check.js fails when a lib or tools file contains a regex over an HTML tag, so the warning cannot come back unnoticed.
- `tools/check.js`: `node --check` on the entry AND on every `lib/*.js`, the module wiring (each lib file is in the
  entry's `modules` list and vice versa, no orphan), the module rules (no `__dirname` in `lib/`, entry stays thin),
  inline-script syntax/`{{`-hazard check over EVERY `<script>` block of every view (v4.3.0; the report views must
  contain none), JSON validity of config files, and view-name↔render-name consistency over
  the WHOLE JS tree (the `res.render()` calls live in `lib/routes.js`/`lib/reports.js` since v3.5.1).
  Must run anywhere (no dependencies).
  Since v5.3.0 it also owns the view-modularisation guards, still without any dependency: every `{{> partial }}`
  reference resolves to a file in `views/partials/` and no partial file is an unreferenced orphan (the same
  symmetry rule as `lib/` ↔ the modules list; handlebars comments are stripped first, because documentation
  legitimately quotes the partial syntax), each `js/*` fragment is `node --check`ed **on its own** (wrapped in a
  function) and screened for a stray `{{`, and the composed panel script is checked by INLINING the partials
  itself - so the combined-syntax guard survived the split without needing handlebars.
- `tools/test-plugin.js`: 1626 behavioral assertions at v6.10.1 (121 steps; 1626 PASS + 11 SKIP on Windows without a POSIX shell) against the real module (mocked MeshCentral DB/webserver):
  the module wiring itself (every lib file attaches, a fresh instance exposes the same function surface, no
  module-level locals in `lib/`), locations grouping & counting, manual-rating severity override, FP exclusion, host-name preference, coverage
  numbers, multi-mesh scan/`mixed` logic, all POST handlers incl. validation/rejections, routes, admin gating
  (401), CPE table add/delete, vulns CSV header/content, toolbar button injection (simulated browser DOM), remote CPE table apply/cache/fetch/settings, NVD download-log tailing, manual NVD update trigger + concurrency guard, unknown-version matching rules, winget updater (builder/parser/queue/routes, incl. single-package update/uninstall runs + `wg_programs`), driver/firmware classification & coverage denominator, honest CVE aggregation (`deviceList`/`versionVaried`), coexistence-aware pruning, `longTimeout` chunking, restart-proof schedule delays,
  scheduled-scan notification content in repeat and once mode, NVD-status derivation, settings overlay priority,
  save/revert/reset roundtrips incl. validation rejections (and that a Settings-tab save/reset keeps the
  `wingetUpdater` section), timer-generation invalidation, per-cycle collector config, OS update/upgrade engine
  (scripts, targeting, release state `current|available|urgent|unknown` incl. the urgency window boundary, fleet
  upgrade `scope`, `os_status`), and the v4.0.0 software deploy engine (script builders incl. PS/sh syntax parsers,
  chunked/resumable upload, staging + per-dispatch cookie, wget/runcommands shapes, ok/failed/no-file/console
  answers, watchdog, reconnect queue, retry/cancel, server-files listing + traversal rejection, delete guard,
  platform gate, args-quote invariant, 401/403 on the new actions, restart reset of orphaned 'running').
  The winget `due:` fixtures pin `now` to local noon - with bare Date.now() they failed when the suite ran
  between 00:00 and 02:00 (found while extending the suite for v4.0.0).
  Two structural guards run with them: a `mockRes` object must be answered **exactly once** and every step must call
  `next()` **exactly once** - a handler that answers twice (e.g. an exception escaping a synchronous nested test chain
  into the route's `try/catch`) would otherwise silently replay the rest of the suite. The package run is verified
  end to end (the real runcommands payload is gunzipped back and the whole queue drained), and every emitted
  PowerShell comparison operator is asserted to exist - a nonexistent `-notimatch` once made the uninstall script
  fail parsing on the client while every server-side test stayed green. Verify generated scripts with the PS
  parser when you touch `wgBuildScript`:
  `[System.Management.Automation.Language.Parser]::ParseFile(<script.ps1>, [ref]$t, [ref]$e)`.
  The winget table parser is additionally EXECUTED by PowerShell against a real winget 1.29 table (block between
  the `# invscanner:parse-begin/-end` markers; skipped where PowerShell is missing). The runner is the LAST
  statement of the file and prints `registered steps: N` - new steps must be pushed above it.
  Runner guards (v4.3.0, audit 3): every step has a 120 s watchdog and an exit guard compares completed with
  registered steps - before, a step that never called `next()` ended the process with exit 0 and silently
  skipped everything after it. PowerShell-based checks go through `runPs()`, which returns null (SKIP) ONLY when
  PowerShell is not installed (ENOENT); a parse error or exception is a FAIL (before, every failure was printed
  as "SKIP ... PowerShell not available"). On the Linux CI runner the PowerShell checks are skipped, on a machine
  without a POSIX shell the two `sh -n` checks are: the assertion count therefore depends on the platform
  (852 on Windows with both shells present at v5.8.0; the v4.3.1 real-run deploy check and the Linux sh -n checks run where the shells exist).
  The module-state guard checks COLUMN-0 declarations in `lib/` (only `const x = require(...)` allowed) and
  additionally that the `attach` bodies hold no 4-space-indented locals.
  Requests in tests carry `headers: XHDR` (the panel header); the test admin has `domain: ''`.
  Tests that assert on emitted CODE TEXT use `pluginSrc()` (entry + all `lib/*.js` concatenated) - never read
  `inventoryscanner.js` alone, that file has no implementation any more. The upgrade test copies the whole
  plugin tree including `lib/`, exactly like the installer unpacks it.
  **An assertion inside a `mockRes` callback must NEVER throw (v5.6.0, learned the hard way).** The route's own
  `try/catch` answers a second time, so instead of one readable FAIL the suite prints
  `FAIL response object answered 2x, payload={"error":"Cannot read properties of undefined ..."}` - and because the
  callbacks are nested on ONE synchronous stack, a throw three levels deep produces three of those lines and the step
  never calls `next()` (the 120 s watchdog then fails the run). Guard every lookup before indexing it
  (`var row = pick(entries, m) || {}`, `(rec && rec.ms) || []`) and assert on the guard. Two more traps of the same
  family: `show_cpe` is a **GET** action (posting it answers an error, not a list - call `obj.showCustomCpe` directly),
  and the license rules travel in a **plain base64** blob INSIDE the script while `wgTransport` gzips the whole script,
  so reading the rule values back needs two decode steps, not one.
- `tools/test-panel.js`: 286 assertions at v6.10.1 - the panel script RUNS (in `vm`, with a DOM stub that only knows the ids the markup really has), which is the check neither a syntax check nor a render test can do: a load-time TypeError from one removed element would leave the admin with a dead page, and a branch renderer that reads a field the engine never sends only fails when that branch is opened. It renders all 30 branches for a Windows AND a Linux device from mock answers shaped like the real ones (the share and restriction mocks are the measured answers of the audit machine, German names included; the AppLocker RULE rows are constructed and the file says so, because that machine has no AppLocker rule and its local policy is unreadable without rights), asserts that a branch which does not apply still renders and carries its reason, that only ONE branch pane is in the DOM at a time, that the PC reset branch shows the stored probe and both reset buttons, that the log branch offers all twenty logs, that an operating-system task is marked protected instead of getting buttons, that the startup branch offers exactly the reversible pair (a RunOnce entry gets none, a package-managed autostart file is read-only, the measured state byte 4 is shown as enabled WITH its raw value, and an operation carries the `appr`/`wow` the listing reported), that the service branch marks the agent's own service and an unreadable configuration instead of offering buttons for them, that a service which is automatic but not running is flagged, that the benign 1077 exit code is not shown as noise, that the share branch gives buttons ONLY to the one editable share while the built-in ones carry their reason, that Everyone with full control is the red number, that every permission row shows its SID, that an agent without administrator rights is named in the branch header, that a Samba section is read-only while an export of ours is not, that the restriction branches render all four rule shapes of a real machine (a UNC path with an administrative share, a bare file name, a hash with its SHA256 subkey and a German description), name a stopped AppID service as "not enforced", keep an unreadable LOCAL policy apart from the effective one, state the allow-list behaviour where the enforcement button is, show every identity by its well-known name with the SID in the tooltip, and name an agent whose executable is unknown because then every change is refused, and that the shared picker omits unusable devices in bulk mode while showing them disabled in deploy mode and expands a ticked location into node ids.
- `tools/test-views.js`: compiles all three views and renders them with mock data **and empty data**;
 without
  handlebars it SKIPs locally but FAILS when the `CI` environment variable is set (v4.3.0). Since v5.3.0 it
  registers `views/partials/**` with the express-handlebars naming rule before rendering, asserts the panel
  resolves a partial at all, and checks the rendered page against the frozen inventory
  `tools/fixtures/panel-inventory.json` (every static id, every info/hint help text, every report/export link,
  every `data-main`/`data-sub` panel). Regenerate that fixture with `node tools/gen-panel-inventory.js` whenever
  something is removed ON PURPOSE, and commit both together.

If you change data shapes, UPDATE these tests — they are the contract.

## Commit messages (= the changelog)

EVERY version gets a commit message, written in this established style (since v2.5.2) - commit messages ARE
the changelog (changelogUrl points at the commits page), so a user must understand each release from the
message alone, without the diff:

- Subject: `v<MAJOR.MINOR.PATCH>: <short imperative summary>` - the version the commit sets; after the
  colon lowercase, one line, says what the release does.
- Blank line, then one `-` bullet per logical change (fix / hardening / behavior / tests / docs): WHAT
  changed and WHY, self-contained English prose of 2-4 lines, naming the involved functions/markers.
- Always include a `Tests:` bullet (assertion count + covered areas) and a closing `Version bumped`
  bullet (config.json + file header).
- **File answer transport (v7.3.43, generic in lib/winget.js - the ONE documented exception to the base64 rule):** an engine
  whose answer can be LARGE writes it to a file in the device's protected folder and answers with a TINY manifest
  `marker{"wgAnswerFile":path,"size":n,"sha256":"..."}` - the lines are the transport's (obj.wgAnswerFilePs). The transport
  pulls the file in sequential CHUNK runs of wgFileChunkBytes (obj.wgChunkReadPs, obj.wgFilePullBegin/Data/Retry/Next),
  verifies the SHA-256 of the assembled bytes, deletes the device file and hands the COMPLETE parsed answer to the engine's
  onDone - a damaged pull never reaches it. Why: a ~2 MB answer in ONE reply message pinned meshagent.exe at 100% CPU and
  never arrived (measured in the field); each 64 KB chunk reply is a size the transport carries. What the transport CANNOT
  do is run the chunk pulls inside the engine's own run - they are their own runs after the engine's run answered, so an
  engine opts in by emitting the manifest (one call) and passing its dispatch to wgFilePullBegin; its response handler
  routes the transport's 'chunk' runs to wgFilePullData. The policy engine is the engine that opts in today, and since v7.3.50 EVERY one of its reads does: the values listing (gpBuildListScript), the ADMX search (gpBuildAdmxScript), the RSOP read (gpBuildGpoScript) and the secedit read (gpBuildSecurityScript) all answer with the manifest; the small write answers (apply, update, secwrite) stay inline on purpose. gpHandleResponse routes ANY read manifest through wgFilePullBegin and stores the pulled answer through obj.gpStoreAnswer - the same path the inline answer used.
- Repo-maintenance-only edits (docs/AGENTS.md/tooling without plugin behavior change) do NOT get a
  version bump, but still follow the bullet style with the actual version in the subject.
- **Testing on the device needs a release (user rule, v7.3.34).** The user can test a change only after it is released
  (committed, pushed, version bumped). Never ask the user to test an unreleased change. For the current line of work
  only the THIRD number is incremented (v7.3.33 -> v7.3.34, not v7.4.0).
- The SAME text also goes into `HISTORY.md` as one appended entry (its subject line prefixed with
  `(this release)`), so the internal record and the commit message cannot drift apart. Since v6.5.0 that
  file - not the end of this one - is where the release history lives.

## Maintenance pitfalls

- `scanDeviceSoftware` is **async** (per-item loop; the CPE-API candidate path was removed — pure local now);
  always use its callback, never a returned value.
- `getMeshAssessment(meshId, cveId)` — single point where the stored rating/flag is applied; keep counting logic
  (panel aggregation, `buildOverallReport`, scheduled notifications) consistent with it.
- Handlebars views are plain HTML+core helpers; no layout engine, no `{{{ }}}`, no helpers; anchors via `{{@index}}`.
- `res.render('deviceReport')` ↔ file `deviceReport.handlebars`: the capital **R** must match exactly (Linux FS).
- After editing the inline panel script, re-run `npm test` (the extraction check is strict on purpose).
- **Version bumps must hit both places**: `version` in config.json (what the installer/DB and the update check
  compare) and the `@version` line in the inventoryscanner.js file header. No CHANGELOG.md file - changelogUrl
  points at the GitHub commits page on purpose (commit messages ARE the changelog); the field itself is
  REQUIRED by isValidConfig even when it links to commits. versionHistoryUrl/downgrades are not offered.
- The panel does NOT scan on load since v4.4.0 (it reads the snapshot, `scan&cached=1`); the device work
  happens only on "Scan & Review" and on the scheduled runs. Keep it that way - a page open that scans a
  few hundred devices made the whole server unresponsive. Every path that iterates devices (scanMeshCves,
  buildOverallReport, buildCsvForNodes) must therefore go through `obj.pacedEach`, never a bare forEach.
- NVD feed download: go through `obj.runNvdUpdate(force, cb)` (the only sanctioned entry - it holds the nvdUpdateRunning guard); A stale-looking `.meta` mismatch is
  a warning, not an error (verified NVD behavior). Never treat `.json.gz` presence alone as "feed exists" — the
  decompressed `.json` is what `loadNvdFromAllFiles` reads.
- **Modules (v3.5.1):** a new function is a member of the shared `obj` (`obj.x = function ...` inside the module
  that owns the area) - a bare `function x()` in a `lib/` file is invisible to every other module and to the
  tests. Same for shared helpers: expose them on `obj` instead of exporting them from the module.
- **Never introduce module-level state** in `lib/` (`var cache = {}` next to `attach`): the file is cached per
  process, so it is shared by all instances AND survives a hot reload. Put it on `obj` (or on `global` with an
  explicit generation check, like `global.__inventoryscannerInstanceGen`).
- Keep a file near the 600-line mark in mind: if a module grows past it, split that area further rather than
  moving code back into the entry - the entry must stay wiring only (`check.js` fails above 300 lines).

## Current verified state (last known-good)

All of the above implemented and green: `node --check` OK; panel inline JS parses; 3 views render with and without
data; full logic suite passes (see `tools/test-plugin.js`), including the monthly-scheduling and notification-mode
tests. UI flow: floating location picker → one aggregated sortable/filterable table → one-click multi-location
rating/FP → Settings tab (scanner/collection options, per-key override of
config.json, incl. the maintained CPE table with overrides) → two printable reports with navigation and
per-location pages → scheduled monthly scans with toast/event-log notifications that re-list open findings.
Since v3.0.0 also: drivers/firmware as their own out-of-scope category (kind rows in the table + name heuristics,
excluded from the coverage denominator) and the Updates tab's Packages view with per-package update/uninstall
across the whole fleet (`$invOnly` restricted script runs).

**The per-release history moved to `HISTORY.md`** (v6.5.0, repo maintenance only - no plugin behaviour
changed, so no version bump). It had grown to ~1665 lines at the end of this file, and this file is loaded
into an agent's context on every turn. The division is: **this guide states the RULE, `HISTORY.md` states how
it was found** - the measurements behind a guard, the defect a test was added for, the alternative that was
rejected after measuring it. Every release appends one entry there, in the commit-message style below;
nothing in this file needs to be updated for a release except the module row, the route contracts, the file
list, the feature list, the panel-structure counts and the testing counts.

## Open work (as of v8.6.1) - read this first in a new session

- VERSIONING: the line of work moves in THIRD digits again, from the SHIPPED version forward - never
  renumber a version that is already installed (v8.5.2 was pushed after v8.6.0 was live; that broke the
  update path and had to be superseded by v8.6.1. Do not repeat this.)
- v8.6.1: the baseline limit is 100 entries (PB_MAX_ENTRIES); a baseline over 20 entries is written in
  sequential runs of 20 per device (pbChunkStart/pbDispatchChunk, drained in gpoAfterApply, dropped by
  gpTimeout); an entry may be SCOPED to device groups (entry.locations, empty = everywhere) - the panel
  resolves group NAMES to ids, pb_check reports out-of-scope, pb_apply and the connect run honour it.
- v8.6.0: the connect enforcement was re-homed from the settings card to the baseline store (field
  `connect`: one enforced baseline, its groups, the desired-state switch; route pb_enforce; pe_get/pe_save
  removed; a legacy policyEnforce section is migrated once and persisted).
- The AD-replacement roadmap (#30, sub-issues #31-#35) is DONE (v8.1.0-v8.5.0) but NOT yet field-verified
  on real devices - the next field round covers the whole roadmap plus v8.6.x.
- The group-policy editor (issues #20, #25, #27) is COMPLETE and field-verified end to end (2026-12-16).
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1794 PASS + 11 SKIP, tools/test-views.js 257 PASS, tools/test-panel.js 331 PASS.
- Working habit: write changes as small node scripts with a counted fixed anchor, never as shell text replacement.
