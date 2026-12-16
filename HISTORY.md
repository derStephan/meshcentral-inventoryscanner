# Release history (internal detail log)

The per-release detail of this plugin, one entry per version, oldest first. This file was carved out of
`AGENTS.md` (where it had grown to ~1665 lines at the end of the file) so that the working guide stays small
enough to be read in one pass - `AGENTS.md` is loaded into an AI agent's context on EVERY turn, and the
history was the largest single block in it without being needed for the work itself.

**This is NOT the user-facing changelog.** That remains the commit messages, as `config.json`'s
`changelogUrl` states (it points at the GitHub commits page) - a user must be able to understand each release
from its commit message alone, without the diff. There is deliberately no `CHANGELOG.md`: the name would
suggest a second source of truth beside the commits. This file is the internal record an agent or a
contributor reads when it needs to know *why* something is the way it is - the measurements behind a rule,
the defect a guard was added for, the alternative that was rejected after measuring it.

## How to maintain it

- Every release appends ONE entry at the END of this file, in the commit-message style documented in
  `AGENTS.md` > "Commit messages": a subject line `v<X.Y.Z> (this release): <what it does>`, then one `-`
  bullet per logical change saying WHAT changed and WHY, self-contained, naming the functions and markers
  involved, always including a `Tests:` bullet and a closing `Version bumped` bullet.
- Repo-maintenance-only edits (docs, AGENTS.md, tooling, no plugin behaviour change) do NOT get a version
  bump, but still get an entry here with the version they were made on.
- The measurements and pitfalls of a release belong here, not in `AGENTS.md`: the guide states the RULE,
  the history states how it was found. When a rule in `AGENTS.md` changes, its reason stays findable here.
- Nothing is ever rewritten or removed: an entry describes what was true at that release.

---
v3.0.1 (second audit, see AUDIT.md): request-header guard on POST, default-domain admin gate incl. toolbar hook,
working winget uninstall/PATH lookup/table parsing, protected client transcript folder, NVD-verified mapping
table, safe-regex check, agent-reply ownership checks, rights field for agents >= 2026-11-09.
v3.1.0 (matching rework, measured on a 39-device fleet, see AUDIT.md): NVD feeds > 256 MB are split instead of
parsed whole (the 2026 feed was never loaded), distro-managed packages + OS lifecycle from endoflife.date + OS-EOL
finding, Windows OS matching by release CPE + full build, NVD-verified publisher->vendor evidence, 35 new verified
table rows, python/Teams/Nextcloud mis-mappings fixed.
v3.5.0: on-demand OS updates (Windows Update agent / distribution package manager) and OS release upgrades for
outdated releases (Windows 10/11 via TargetReleaseVersion, Ubuntu via do-release-upgrade), see the OS engine section.
v3.5.1: STRUCTURE only - the 6,010-line `inventoryscanner.js` became a ~175-line entry plus 20
`lib/` modules by feature area (see "Architecture"); behaviour, routes, data shapes and generated agent scripts
are unchanged, which is exactly what the (unchanged, then extended) test suite proves. check.js and the upgrade
test now understand the module tree.
v3.6.0: OS upgrade urgency - release state `current|available|urgent|unknown` from the support end
of the installed release (endoflife.date, per edition) and the new setting `osUpgradeUrgentDays` (default 365); two
fleet buttons "force OS Upgrade (urgent)" / "(all)" (`os_run scope`, required for a fleet upgrade). Fix: the
Settings tab's save/reset no longer wipes the `wingetUpdater` section of `scanner-settings.json`.
v4.0.0: software deployment (Deploy tab) - install MSI/MSP/EXE/DEB/RPM/SH on chosen devices or whole
locations, packages from chunked browser upload, from MeshCentral Server Files or from the plugin's server folder;
optional command-line arguments; delivery via the agent's own wget + agentdownload cookie (MeshCentral's own
batch-upload transport, verified in upstream source), SHA-256 verified on the device BEFORE execution; offline
devices queue and install on reconnect (agent-connect hook + 10 min sweep); results per device (state, decimal+hex
exit code, note), device event + admin toast + software-deploy.log. Never automatic, never a reboot. New modules
swstore/swdeploy/swdeploy-handlers; the winget and OS pumps now also honour `swPending` (one runcommands session
per agent). Test suite: 417 assertions in 71 steps (the winget `due:` fixtures got the midnight fix described in
the Testing section).
v4.1.0: UI structure only - the overloaded Updates tab is split into three one-feature tabs with
their own nav buttons: **Updates** (winget updater), **OS Updates** (the v3.5.0/v3.6.0 OS engine, previously an
`<h2>` section inside Updates) and **Deploy** (already separate since v4.0.0). No route, no handler, no data
shape and no element id changed; only the HTML moved and the tab-open handlers were separated.
v4.2.0: panel review + maintenance. The CVE column shows the description headline under the id
(`cveNote()`, tooltip = full text); the NVD/scan part of the status line is tab-aware (Assessment + Settings only,
`plugin v` everywhere); the CPE Mapping tab became a section of the Settings tab, which is now the LAST nav button;
all buttons share one height. Maintenance: the duplicated mapping table (`SOFTWARE_CPE_TABLE` in
`lib/cpetable.js`) is GONE - `cpe-table.json` is the only curated copy; with no table file the curated stage is
empty (custom + auto matcher still work, the UI says so). No POST action, route or agent script changed; the
`get_cpe_table` `source` values are now 'remote'/'custom' (plus `cpeTable.source` 'remote'|'none'). Test suite:
418 assertions in 71 steps - the CPE steps now pin the single-source invariant and the matching tests
load the bundled table exactly like a real `server_startup` does.
v4.2.1: table layout fixes, no behaviour change. winget Packages view: Package+Id merged (id under
the name), the four count columns merged into one `N ready, N ok, N failed, N skipped` cell, Actions stacked
vertically - the table finally fits the screen. winget Devices view: Device/Group/Online/Excluded/Actions get
fixed compact widths so `Last run` takes the remaining width (that is where the interesting text is). Deploy:
the location/device picker wraps (flex) instead of scrolling sideways, and the selection summary (and the create
confirm) count devices inside an already-ticked location as part of that location ("1 whole location(s) + 2
additional device(s)") - the old "1 device(s) + 1 whole location(s)" double count is gone; the POST body still
 sends every ticked id (the server task store keys by node id, so duplicates were and are harmless).
v4.2.2: fix for issue #1 - the OS release upgrade ended in "ok: 0 found" because the running
wuauserv cached the TargetReleaseVersion policy and only re-reads it on a service restart; the upgrade script
now restarts wuauserv right before the search and again after the policy restore (update mode never touches it).
Security: the CodeQL `js/bad-tag-filter` alert on tools/check.js is fixed - the inline-<script> extraction regex
is now case-insensitive and tolerates tag attributes (`/<script\b[^>]*>([\s\S]*?)<\/script>/i`).
v4.3.0 (audit 3 - details in AUDIT.md): deploy scripts quote all five PowerShell quote characters
(`swPsQuote`) and execute exactly the verified bytes (Windows: hash through a held `FileShare.Read` handle; Linux:
re-hashed private `mktemp -d` copy); `wgQueueNode` honours the group opt-in, reads `docs[0]` and skips non-Windows
nodes; `sw_rescan_library` no longer re-imports indexed files; server notifications carry `domain:''`. Tests: per-step
watchdog + exit guard, `runPs()` (failures no longer SKIP), column-0 module-state check, check.js over all script
blocks, test-views FAILS in CI without handlebars, 431 assertions / 72 steps. CI: least-privilege permissions,
SHA-pinned actions, env-passed step outputs, cache key with the commit sha. Panel texts corrected (see AUDIT.md T1-T8).
v4.3.1: follow-up fixes. The Windows deploy script no longer starts the installer from
`C:\Windows\Temp` (a standard user could plant a DLL next to it, CWE-427): it runs from a fresh
`invsw-run-<guid>` folder with a protected SYSTEM + Administrators ACL. CodeQL `js/bad-tag-filter` #3 in
tools/check.js fixed (end tags like `</script >`, plus an opener/block count check). Shorter plugin description.
Test suite: 434 assertions / 72 steps on Windows.
v4.3.2: plugin list + upgrade fixes. Clicking the plugin name on My Server -> Plugins opened
`pluginadmin.ashx?pin=inventoryscanner` without `action` and got 404 - a missing action now renders the panel.
An Upgrade now restarts MeshCentral by itself (launcher restart signal, see "Plugin upgrade path") instead of the
hot swap that left users clicking Upgrade twice; the hot swap stays as fallback without a launcher. The
"never rebooted" note was removed from the plugin description (config.json/package.json). Upgrade/restart/hot-reload
lines moved from winget-update.log to nvd-download.log (Settings tab, heading now "Plugin & NVD feed log"). CI: the
container test opens the panel without action and asserts the `--launch` child. Tests: +7 assertions,
+1 step: 441 / 73 on Windows with PowerShell + POSIX shell (verified run without sh: 439 PASS + 2 SKIP).
v4.3.3: deploy is no longer blind while a device waits for its installer (field report: a 7-Zip .exe
ended in "no-file - the download never arrived (wget failed, wrong hash, or the file is still in transit after
15 minutes)" with no way to tell which). A waiting device now gets its agentdownload wget RE-SENT with a fresh cookie
every 90 s, max 4 times (`swWgetRetry`; the tmpdl ticket lives only 5 minutes and an agent can drop the request), and
the staged copy is re-checked before every re-send (a swept file would answer 404 forever). The answer now carries the
agent's own console words when there are any (`swWgetCrumbs`: "the server replied with HTTP 404", 'BadCert', socket
errors) or the explicit hint that the agent never reached /agentdownload.ashx; the scripts separate "nothing ever
appeared at ..." from "a file appeared but its SHA-256 never matched (last seen ...)". Tests: +10 assertions, +1 step:
451 / 74 on Windows with PowerShell (the two sh -n checks skip here, CI runs them).
v4.3.4: issue #2 - one broken third-party apt repository no longer fails a whole OS update/upgrade.
`apt-get update` exits non-zero when ANY source is unusable (reported: `W: GPG error` from dl.google.com/linux/chrome)
even though all distribution repositories downloaded, and the `step refresh apt-get -q update && step upgrade ...`
chain aborted the device on that - in BOTH modes. New `aptrefresh()` checks `/var/lib/apt/lists` for fresh
`*Packages` (GNU `find -mmin -60`, continues when `find` cannot answer): refreshed -> `RC=0` and the last `W:`/`E:`
line becomes the device note ("reported a repository problem ... the other repositories worked"); not refreshed ->
`APFAIL=1`, the install/dist-upgrade step is SKIPPED and the failure stands with the note "refreshed no repository at
all". A warning is never a failed device, and a device with only stale lists is never reported ok. Tests: new step 75
runs the generated `aptrefresh()` in a REAL POSIX shell with `apt-get`/`find` shims (3 assertions there, SKIP without
sh), the script checks pin both call sites, and sh -n now parses the update AND the upgrade script:
452 PASS + 3 SKIP / 75 steps locally.
v4.4.0: the panel stops scanning on every page open, and nothing blocks the server any more.
- Panel: opening the page and Apply in the location panel now read the stored snapshot (action=scan&cached=1 - no device
  is touched, answer carries cached:true/cacheTime/missing, scanning:true while a live pass runs); Scan & Review is
  the only button that queries devices, and a second one joins the running pass (obj.scanInFlight) instead of
  doubling the work. A live scan also updates the snapshot.
- Server stays usable: obj.pacedEach (scheduling.js, SCAN_PARALLEL 4, at most one batch per event-loop turn) now
  drives scanMeshCves, buildOverallReport and buildCsvForNodes - the old firehose forEach over hundreds of devices
  was one long synchronous turn that starved every other request (the reported 15 s of unreachable tabs).
- CSV: hardware/software/vulns exports are sorted column by column left to right (csvCellCompare = empty first,
  case-insensitive NATURAL order so Firefox 9 < Firefox 121; escaping happens after the sort, so the formula
  guard is untouched). The toolbar exports share the builder, so they are sorted too.
- Tests: +15 assertions, +2 steps (467 / 77): cached read never calls scanMeshCves, current ratings applied to a
  stored snapshot, missing locations reported, one pass answering two panels, snapshot stored, pacedEach yields
  to the event loop and never exceeds SCAN_PARALLEL, both CSV orderings.
v4.5.0: issue #4 - reset a Windows PC. New module `lib/devreset.js`, new "PC Reset"
tab, new routes `dr_status` / `dr_probe` / `dr_reset`, new state `device-reset.json` + audit log
`device-reset.log`. It resets ONE online Windows device with the built-in `systemreset` tool, "Keep my
files" or "Remove everything". **This is the documented exception to the "never reboot" invariant** - a
reset restarts the machine into Windows RE on purpose - so it is strictly per-device, manual and never
scheduled/batched, the exact device name has to be typed, and a read-only **Check** (systemreset, build
>= 17763, WinRE, BitLocker, domain, battery, logged-on user) is required first and re-checked on the
device. "Remove everything" is hard-blocked while BitLocker protection is on/unknown until the recovery
key is confirmed. Same transport as the OS engine (invscanner-dr- sessions, @@INVDR@@ marker,
wgTransport); the winget/OS/deploy pumps now also skip a node with a reset in flight; the timeout tells
"resetting" (device went offline into WinRE, the normal path) from "no answer" (still online).
Tests: +26 assertions, +3 steps (496 / 80, i.e. 493 PASS + 3 sh -n SKIP on Windows): probe/reset script shape and
the never-reboot token scan with the systemreset-only exception, every mode gate (BitLocker on/unknown,
stale/missing probe, WinRE off, unsupported build), the typed-name + ack + busy + offline route paths,
the console-channel probe answer, and both timeout verdicts.
v4.6.0: issue #3 - Windows Update troubleshooter, and the "never reboot" rule becomes a
"reboot is explicit + announced" policy.
- New module `lib/wutroubleshoot.js`, surfaced as **Diagnose** / **Troubleshoot** buttons on every Windows
  row of the OS Updates tab (no new tab). Because the `Get/Invoke-TroubleshootingPack` cmdlets were removed
  in Win10 1709 and `msdt.exe /id WindowsUpdateDiagnostic` is an interactive wizard, the troubleshooter is
  implemented as the REPAIRS IT APPLIES: Diagnose reads the WU services + start types, whether a reboot is
  pending (and when Windows restarts automatically), the download-cache size and the last
  `WindowsUpdateClient` errors (read-only); Troubleshoot restarts BITS/wuauserv/appidsvc/cryptsvc/msiserver,
  resets `SoftwareDistribution\Download` + `System32\catroot2` and re-asserts Automatic - through a per-step
  ok/fail harness so a partial run stays honest. No winsock/proxy reset, no SFC/DISM, and **no reboot**.
- Policy change: a reboot is no longer forbidden outright, it must be explicit and announced. The update /
  deploy / troubleshoot engines emit no reboot command (the `!/Restart-Computer|shutdown/i` assertions stay
  and now also cover the troubleshooter) and always report a pending reboot with when Windows handles it;
  the only feature that restarts a device is still the manual per-device PC Reset. The reworded test now
  pins "only PC Reset reboots, the troubleshooter adds no reboot path, no batch/scheduled repair".
- Wiring: `invscanner-wu-` sessions on the shared hook (runcommands + console buffering); `wuPending` added
  to the mutual-exclusion of the winget/OS/deploy/reset pumps and dispatches; `os_status` carries each
  device's last `wu` record; `get_log` accepts `wu`; state in `wu-troubleshoot.json`, log `wu-troubleshoot.log`.
- Tests: +15 assertions, +3 steps (511 / 83, 508 PASS + 3 sh -n SKIP on Windows): diagnose read-only shape,
  repair step-harness shape + no reboot/winsock/proxy, PS parser, the busy/offline/non-Windows route gates,
  diagnose + partial-repair answers consumed and stored with the reboot note surfaced, os_status carries it,
  the get_log route, the pump-exclusion wiring and the timeout. Version 4.5.0 -> 4.6.0.
v4.7.0: issue #6 - force restart a device + inform its user, and the reboot policy now names
its two explicit paths.
- New module `lib/devreboot.js`, surfaced as **Notify user** + **Restart** on every Windows AND Linux row of
  the OS Updates tab. Useful before/after an upgrade.
- **Notify user** sends the admin's message to the logged-on user WITHOUT rebooting (Windows `msg`, Linux
  `wall`) and reports whether a reboot is already pending and who is logged on. **Restart** reboots after a
  grace (default 60s, 0..3600) carrying the same message in the OS shutdown banner (`shutdown /r /t` on
  Windows with a `shutdown /a` abort hint, `shutdown -r +m` on Linux). The message is sanitized and base64
  -wrapped so it can never inject; it is only ever used as a quoted argument.
- Reboot policy wording: PC Reset (v4.5.0) and Force Restart (v4.7.0) are the ONLY two things that restart a
  device; both are manual, per-device and typed-name confirmed, never a batch, never scheduled, never
  automatic. The troubleshooter and the update/deploy engines still emit no reboot command.
- Wiring: `invscanner-rb-` sessions (runcommands type 1 Windows / type 3 Linux) on the shared hook; `rbPending`
  added to the mutual exclusion of all five pumps and the dispatches; `os_status` carries each device's `rb`
  record; `get_log` accepts `reboot`; state in `device-reboot.json`, audit in `device-reboot.log`. macOS /
  unknown-OS and offline/busy devices are refused. Routes `reboot_now` (typed-name confirm) / `reboot_notify`.
- Tests: +21 assertions, +3 steps (532 / 86, 529 PASS + 3 sh -n SKIP on Windows): the sanitizer strips shell /
  PowerShell metachars + caps, the four scripts' shapes (msg/wall/shutdown/grace, marker, no literal message),
  PS parser, windows(type 1)+linux(type 3) dispatch, the typed-name/offline/busy/unsupported-OS gates, a
  scheduled answer with a pending reboot + user surfaced, os_status carrying `rb`, the get_log route, both
  timeout verdicts and the "only PC Reset + Force Restart reboot, no batch/schedule" policy test.
  Version 4.6.0 -> 4.7.0 (config.json + package.json + @version); plugin description unchanged.
v4.8.0: issue #7 - software license keys / info in the inventory CSV (asset management).
- New module `lib/license.js` + a "License keys" section in the Settings tab. Like the CPE table, a curated
  `license-table.json` (shipped, re-downloaded from its URL, cached) + admin custom rules map an installed
  program name to WHERE its license is stored, via three data-only rule types: a registry value, a file
  (regex group 1 / JSON field / line number / raw), or a WMI class property - no command rule, so the table
  can never run code. Microsoft keys come from the SoftwareLicensingProduct class behind a switch.
- OPT-IN and on-demand: `licenseCollectionEnabled` defaults OFF, there is no scheduler, and the script is
  READ-ONLY (GetValue / Get-Content / Get-CimInstance; a test asserts no write and no reboot). The collected
  keys are secrets kept ONLY on this server (`data/<node>/license.json`), logged as counts not values, and
  added to the software CSV as the `License` + `License Source` columns (toolbar and export use the same
  builder). `lic_status` / `lic_collect` (one device or all online Windows) + the custom-rule editor routes.
- Wiring: `invscanner-lic-` sessions on the shared hook; `licPending` added to the mutual exclusion of all
  five pumps and every dispatch busy check; `get_log` accepts `license`. Rules/regexes pass isSafeTableRegex.
- Tests: +23 assertions, +2 steps (555 / 88, 552 PASS + 3 sh -n SKIP on Windows): opt-in default-off + no
  scheduler, table apply + regex-safety + rule-type/field sanitization, custom-wins resolution, the read-only
  script shape (base64 rules, no literal path, no write/reboot) + PS parser, collect refused off/non-Windows/
  offline/busy, dispatch consumed + stored + `licenseMapForNode` + `data/<node>/license.json`, add_license /
  remove_license / a rejected unknown type, lic_status summary, get_log, the pump-exclusion wiring, and the
  two new License columns actually appearing in the software CSV. Version 4.7.0 -> 4.8.0.
v4.9.0: issue #8 - two-layer navigation, panels regrouped by topic.
- The old flat tab strip (Assessment | Updates | OS Updates | Deploy | PC Reset | Settings, plus a line of
  report/export links) became two layers: four MAIN sections Devices | Software | Vulnerabilities | Settings,
  each with its own row of SUB-tabs built on demand (`navTree` + `renderSubnav` + `selectSub(main, sub)`).
  Devices -> Software updates / OS updates & reboot / PC reset. Software -> Deployment / License keys.
  Vulnerabilities -> Assessment (default landing, with the location panel) / Reports, NVD & CPE table.
  Settings -> General. The report + CSV-export links and the NVD update + download log + CPE table moved out of
  the Settings tab and the top bar into the Vulnerabilities sub-panel; the License keys section out of Settings
  into Software. Their config inputs (setUpdateHours, setCpeTable*, setLic*) keep the SAME ids so loadSettings
  and the save form still work; the relocated panels reuse one shared `doSaveSettings` save path.
- PRESENTATION ONLY: no route, no handler, no engine, no data file changed; every existing element id and all
  one-runcommands-session-per-agent / reboot-policy invariants are untouched. Each `.tab-content` is now tagged
  `data-main`/`data-sub` and the controller shows panels by those attributes (not by id) so it never guesses.
- Deferred out of this release (then shipped in v4.9.5): the two NEW views asked for in issue #8 - one unified
  per-device action list with option checkboxes, and one fleet-wide software list. v4.9.0 only regroups what exists.
- Tests: +8 render assertions in tools/test-views.js (four main sections, sub-nav container, old navtab markup
  gone, the two new panels exist once, the extracted blocks carry main+sub tags, the moved config ids appear
  exactly once - no collision, and the shared save path). check.js still node --check's the inline script.
  test-plugin unchanged (552 PASS + 3 SKIP / 88 steps, no server-logic change). Version 4.8.0 -> 4.9.0.
v4.9.5: issue #8 (second half) - the two unified views.
- `lib/fleetindex.js` (new): a READ-ONLY `sw_fleet` route + `buildFleetIndex`. It walks every node and joins
  data that is already on the server (the collector's stored software, the same `scanNodeSoftware` matcher the
  CSV export and the printable reports use, the last `wgResults` for "update available", and the locally
  collected `licenseMapForNode`) into a distinct-software table (name, versions, publisher, deviceCount,
  vulnerable, cve, maxSeverity, updatable, hasLicense) and a per-device CVE count. It sends NO agent command,
  makes no new outbound request, defines no scheduler/pump and reboots nothing - a test pins all of that.
  The result is cached ~60 s in memory (never persisted) so the two views do not re-scan the fleet on toggling.
- Devices > Device list (`loadDeviceList`): one row per device merged live from `os_status` + `wg_status` +
  `dr_status` + `lic_status` + `sw_fleet` (app updates / OS state / reboot pending / reset readiness /
  vulnerability count / collected licenses). Check devices and run ONE non-destructive operation over them
  via the existing routes (`wg_run`/`os_run` update|upgrade / `lic_collect` / `wu_repair`). Restart and Reset
  are NOT batched - each row's button opens the sub-panel that does the per-device typed-name confirmation, so
  the reboot policy is unchanged (the views add a way in, not a new way to reboot).
- Software > Software list (`loadSwFleet`): the fleet-wide distinct-software table with per-row flags and an
  "Update everywhere" that calls `wg_run {pkgId}` (needs the winget id; rows without one are inert), reusing
  `wg_programs` for the name-to-id map. Vulnerability/license cells link to their existing panels.
- This is the only server-side addition in the v4.9.x UI work; v4.9.0 was presentation-only, v4.9.5 adds just
  the read-only aggregate. Every v4.9.0 invariant (ids, routes, session-per-agent, opt-in gates, reboot policy)
  still holds.
- Tests: +11 `sw_fleet` assertions + 1 step (read-only sends nothing, device/version/CVE counts, updatable +
  license flags, byDevice per-device CVE, the 60 s cache and the force rebuild, and the no-scheduler/
  no-command policy guard). +5 render assertions in tools/test-views.js (the two new sub-tabs + panels and the
  two loaders). Suite: 563 PASS + 3 SKIP / 89 steps. check.js still node --check's the inline script.
  Version 4.9.0 -> 4.9.5.
v4.9.6: completeness audit of the v4.9.x issue-#8 UI work - restore help text the move dropped.
- Checked the v4.9.0 regroup and the v4.9.5 unified views against the last pre-refactor state (v4.8.0, commit
  343df129). Every control survived: 0 element ids removed, 0 JS id-references broken, 0 ids that used to be
  wired now unwired, 0 duplicate static ids, the five engine panels (assessment/updates/os/deploy/reset) are
  byte-identical in content, and the report + CSV-export links all still resolve. Nothing functional was lost.
- The audit did find that moving the CPE table and the License keys section OUT of the Settings tab had also
  dropped their long explanatory `<div class="info">` help blocks (id-less prose an id-diff cannot see): the
  "what is a CPE / Regex / Vendor / Remote vs Custom / Fix a wrong row" text and the "asset management CSV
  columns / extraction-rule types / read-only + nothing sent / Rules JSON examples" text. Both are restored
  into their new panels (CPE under Vulnerabilities > Reports, NVD & CPE table; License under Software > License
  keys), with their cross-references corrected for the new layout (the Auto-map switch now reads "under
  Settings", the license switches "above" - which is true inside the moved panel).
- Tests: +2 render assertions in tools/test-views.js pin the restored CPE + License help text so a future
  regroup cannot silently drop them. Suite unchanged otherwise. Version 4.9.5 -> 4.9.6.
v5.0.0: issue #5 - optional connector to an external asset-management system.
- New module `lib/assetmgmt.js` + a new **Settings > Asset management** sub-tab. It transfers the three lists
  the plugin already aggregates (hardware inventory, software inventory, vulnerabilities) to an external REST
  system. Designed GENERIC first, with two first-class presets:
    generic  - the admin writes a JSON body template whose values may contain {{placeholders}} resolved against
               the aggregated record (device.*, hardware.*, software[], vulnerabilities[], counts.*). A
               placeholder alone in a value injects the whole typed value (array/number); inside text it is
               inserted as text. Extra headers are a JSON object. This reaches any REST API (GLPI, NetBox,
               ServiceNow, Device42, Freshservice, ManageEngine, Lansweeper, ...).
    jira     - one issue per device: POST /rest/api/3/issue on the first push (project key + issue type + label +
               an Atlassian-Document-Format description carrying all three lists), PUT /rest/api/3/issue/<id>
               afterwards, so nothing is duplicated.
    snipeit  - one hardware asset per device: POST /api/hardware, then PATCH /api/hardware/<id>.
  The external id is read back from the answer (Jira id/key, Snipe-IT payload.id/id, or for a generic target the
  admin-configured `externalIdPath`, e.g. "id" or "data.asset.id") and stored per device in `asset-sync.json`.
- Data protection: this is the plugin's ONE deliberate off-server exit, so it is **disabled by default**, there
  is **no automatic push** unless `intervalHours` > 0 (default 0), and only a full site admin can configure it.
  The endpoint must be **https** (rejected when saving AND when building a request). Credentials live in the
  `assetManagement` section of scanner-settings.json, are **never returned to the browser in the clear** (masked
  + `has*` flags; a blank field KEEPS the stored secret, `__AS_CLEAR__` erases it) and are **never logged**. The
  log records device + HTTP status + external id only - never a request/response body. The push reads stored
  inventory and sends **no agent command**, so it never touches a device and does not interact with the
  one-runcommands-session-per-agent rule. The body template is JSON data only: placeholders are substituted as
  values, the template is never evaluated as code. SECURITY.md documents all of this.
- Own settings section on purpose: `assetManagement` sits beside `vulnerabilityScanner`/`inventoryScanner`/
  `wingetUpdater`, so the Settings-tab save/reset (which owns only the first two) and the winget save cannot wipe
  the connector config - and vice versa (a test pins that the other sections survive an asset save).
- UI: Settings > Asset management with the target/auth/mapping form, a prominent disclosure that this is the only
  place data leaves the server, "Send a test request" (one synthetic sample), "Push all devices now" and a
  per-device "Push" in the last-push table - each push asks for explicit confirmation. Devices > Device list also
  gained a "Push to asset system" batch action for the selected devices (same confirmation).
- Routes: `as_get_config`, `as_save_config`, `as_status`, `as_test`, `as_push`; `get_log` accepts `asset`.
  `rescheduleAll` + server_startup now also call `scheduleAssetSync` (which does nothing while disabled).
- Tests: +2 steps / +33 assertions (598 PASS + 3 SKIP / 91 steps): OFF by default and no agent-facing pump,
  push refused while disabled, https-only endpoint, enable-needs-URL, Jira-needs-project, invalid JSON template
  rejected BEFORE storing, other settings sections survive, the secret is stored but never returned in the clear,
  blank keeps / sentinel clears, all three request builders (create + update, auth headers, template filling with
  typed array injection), no-agent-command during a real push, one https request per device with the filled body,
  the external id stored for create-or-update, the log contains neither credential nor payload, "only vulnerable"
  skips a clean device and RECORDS the skip, as_test, the scheduler registers nothing while disabled/interval 0
  and only then, and get_log/as_status. Plus 7 render assertions for the panel, its disclosure text, the as_*
  routes, password fields with an explicit clear, and the per-push consent. Version 4.9.6 -> 5.0.0.
v5.0.1: full source review of the #5 connector - six real defects found and fixed.
- **Linux distribution packages were mis-scanned before being pushed** (the most serious one): the record
  collector handed the matcher a reduced projection ({name,version,publisher}) instead of the RAW stored rows,
  so `location`/`installLocation` (dpkg, rpm, apk, pacman) was lost. `isDistroPackage`/`isDistroMaintained`
  need exactly that field, so distro packages would have been judged by NVD version ranges and pushed as
  FALSE-POSITIVE vulnerabilities. Fixed: the matcher now receives the raw rows (like the CSV path does), and the
  pushed software list keeps name/version/publisher and additionally `location`. Pinned by a test that asserts
  the raw rows (with location) reach `scanNodeSoftware`.
- **`jiraVulnIssues` was a dead option**: stored, returned by the API and described in the UI, but never used by
  the builder. Now implemented: one additional Jira issue per finding, each tracked by its OWN stored id
  (`asResults[node].vulnIssues[cve]`) so a later push UPDATES it instead of duplicating every run, capped at
  `AS_MAX_VULN_ISSUES` (100) per device. Requests now carry an `idSlot` ('device' or 'cve:<CVE>') that tells
  `asSendDevice` where a returned id belongs.
- **`as_push` blocked the HTTP request until every device was done** - on a large fleet that runs into a proxy/
  browser timeout. Now it answers IMMEDIATELY (`{started, devices, background:true}`) and runs in the background
  exactly like `wg_run`/`os_run`; the panel polls `as_status` every 3 s until `running` is false and then reports
  ok/error/skipped counts.
- **No watchdog and no pacing**: a callback that never fired left `asPushing = true` forever (every later push
  refused as "busy" until a server restart), and all devices were fired in parallel. Now the loop uses the shared
  `pacedEach` with `AS_PUSH_PARALLEL` (4), and `AS_PUSH_MAX_MS` (10 min) unlocks the connector and logs an
  ABORTED line. `assetHttp` also wraps `https.request` in try/catch and answers through a once-guard, so an
  invalid header can neither throw into the push loop nor double-call the callback.
- **Header hardening**: a custom header name must be an RFC 7230 token and a value must not contain control
  characters (checked for the auth header AND for every entry of the generic `headersJson`) - a CRLF would allow
  header injection, and an invalid name would have failed obscurely at request time.
- **Smaller correctness/robustness fixes**: enabling a target now validates the EFFECTIVE credential (bearer
  needs a token, basic needs user and/or password, header mode needs name+value) so a config that could only ever
  answer 401 cannot be saved; clearing a secret while enabled+bearer is refused with a clear message (disable or
  change the auth mode first). The push/status node filter no longer requires `n.name != null` (a device without
  a name was silently skipped - other engines never required it). Results of deleted devices are pruned during a
  full push so `asset-sync.json` cannot grow forever; a corrupt/array-shaped file is ignored instead of becoming
  the result map; `as_status` no longer ships the internal per-CVE id map to the browser (a count instead).
- Tests: +3 steps / +21 assertions (619 PASS + 3 SKIP / 94 steps) pinning every fix above, including the
  background-answer + watchdog-unlock behaviour and the raw-rows contract. Version 5.0.0 -> 5.0.1.
v5.1.0: refactor - ONE canonical inventory collection, so browser, CSV, reports and push agree 1:1.
- User-visible problem: the same device could show different information depending on where you looked. The
  reason was that "collect a device" had been implemented FIVE times: `reports.js` twice, `csv.js` once,
  `fleetindex.js` once and `assetmgmt.js` once. The copies had drifted:
    * `assetmgmt.js` dropped the OS findings entirely - a push contained only software CVE rows, never the OS
      CVEs, never `WINDOWS-UPDATES`, never `OS-EOL`, and it reduced the hardware to a handful of fields. The
      CSV and the report showed all of them for the same device.
    * `fleetindex.js` called `getStoredSoftware(node, {})` - without the sysinfo document - and counted only
      software CVEs, so the browser's device badge could disagree with the CSV.
    * `license.js` also read `getStoredSoftware(node, {})`, so a program that only exists in the sysinfo doc
      was listed by the CSV but never got a license rule matched.
    * `assetmgmt.js` handed the matcher a reduced projection, dropping `location`/`installLocation` (fixed in
      5.0.1, but the same class of drift).
- The fix is structural, not per-symptom: `lib/nodes.js` now owns the collection - `fetchNodeSoftware(node, cb)`
  (the one way to get the raw rows: plugin store AND sysinfo doc) and `collectNodeInventory(node, cb)` (identity,
  `hardwareSummary`, raw rows, `softwareProjection`, `softwareFindings`, the FULL `findings` list and the counts,
  incl. `uniqueFindingIds` and `maxSeverity`). `hardwareSummary` is the single derivation of the hardware facts
  (CPU, GPUs, memory banks + total, storage, BIOS, board, chassis/system, TPM, network/DNS, best-effort serial),
  pre-formatted with `formatBytes` so no consumer formats it a second, slightly different way.
- All five consumers were migrated onto it: `csv.js` (hardware rows are now generated FROM the canonical
  summary - byte-identical output, verified by the existing CSV tests), `reports.js` (both scan paths; the
  coverage categories now come from `inv.softwareFindings`, the findings from `inv.findings`), `fleetindex.js`
  (device badge = `uniqueFindingIds`, software rows from the canonical projection), `assetmgmt.js` (the record
  is a shaping of the canonical one: `vulnerabilities` = every finding with an id, `coverage` = the blind-spot
  rows, `hardware` = flat convenience fields kept for existing templates PLUS the full canonical detail) and
  `license.js` (`licenseAppRules(rows)`, fed by `fetchNodeSoftware`; the "all online Windows" path became a
  paced async loop like the other bulk paths).
- AGENTS.md gained a hard rule: never re-implement the collection chain in a consumer and never hand the
  matcher a projection (the distro-package detection needs `location`).
- Behaviour changes an admin can see: the asset push now contains the OS findings and the full hardware detail
  (and a `coverage` array), and the browser's per-device vulnerability badge counts the same distinct findings
  the CSV lists (it used to count software CVEs only). The CSV and the printable reports are unchanged.
- Tests: +2 steps / +18 assertions (637 PASS + 3 SKIP / 96 steps). The new "1:1" step builds one device with a
  software CVE, an OS CVE, `WINDOWS-UPDATES`, `OS-EOL`, a distro-managed row and a not-assessable row, then
  asserts the SAME finding-id set appears in the vulnerability CSV, the push payload, the fleet index and the
  report count; that CSV/push/fleet-index list the same programs; that the hardware serial + CPU are identical
  in the hardware CSV and the push; and that a sysinfo-only program reaches both the software CSV and the
  license run. These assertions fail on any future drift between the views. Version 5.0.1 -> 5.1.0.
v5.2.0: optional license collection schedule + the NVD feed timer actually runs.
- **License collection can now run automatically** (requested): a new `licenseCollectIntervalHours` setting
  (0..8760, **default 0 = off**, on demand only as before) in the `inventoryScanner` section, editable in
  Software > License keys with the usual source select + revert. It needs the existing master switch
  (`licenseCollectionEnabled`) as well, so nothing changes for anyone who does not turn it on. The run is the
  IDENTICAL read-only script (registry GetValue / file read / CIM property - no write, no reboot), on **online
  Windows** devices only, skipping devices that hold another agent session (the one-session-per-agent rule is
  untouched); the keys stay on this server and are never logged. `licSweepOnce(by, cb)` is the ONE
  implementation of that pass - the `all=true` route and the scheduler both call it (no copy, per the v5.1.0
  lesson). `scheduleLicenseCollection` follows the standard timerGen + longTimeout pattern and is armed from
  `server_startup` and `rescheduleAll`. The field is OPTIONAL in `save_settings`: an absent/empty value keeps
  the stored one instead of failing the whole save, so an older cached panel page cannot be locked out.
  SECURITY.md/README/the panel text no longer claim "no background scheduler" - they state the default and the
  opt-in schedule honestly.
- **NVD feed updates never ran on a restarting server (a real outage, found from the user's log).** Two bugs:
  (1) `scheduleUpdate()` always waited a FULL interval regardless of how old the feeds were, so the self-heal -
  which correctly detected "lastUpdate is 285h old (max 168h)" - merely postponed the run by another 168h. A
  server that restarts more often than the interval therefore reset the clock every time and NEVER updated
  (exactly the reported 285h -> 309h with no update). (2) `rescheduleAll()` bumps `timerGen`, which invalidates
  the armed NVD timer, but it never re-armed it - so any settings save (Settings, winget or asset config)
  silently stopped the feed updates until the next server start.
  Fixed: `scheduleUpdate(opts)` is now DUE-AWARE - the delay is `interval - age(lastUpdate)`, a missing or
  unparseable `lastUpdate` (never downloaded) is due immediately, and everything is floored at
  `NVD_MIN_DELAY_MS` (60 s) so a multi-GB download does not start in the middle of the boot. A FAILED run is
  retried after `NVD_RETRY_MS` (6 h) instead of immediately, because nvd.nist.gov is rate-limited - no retry
  storm. `rescheduleAll()` re-arms the feed timer. `checkAndRepairNvdTimer()` now only REPORTS staleness (log +
  admin notification) and returns the flag; it no longer arms a second timer next to the one from
  `server_startup`, and its log line says the run is due instead of the misleading "scheduling update".
- Tests: +2 steps / +19 assertions (656 PASS + 3 SKIP / 98 steps): the 285h-stale case is fetched within a
  minute and NOT postponed 168h, a fresh feed waits the remaining interval, a missing lastUpdate is due
  immediately, a failed run retries after 6h (no tight loop), a successful run returns to the normal cycle,
  rescheduleAll re-arms the feed timer, the self-heal reports but arms nothing; the license scheduler arms
  nothing while the master switch is off or the interval is 0 and exactly one cycle when both are set, the
  sweep sends only to the online Windows device (not offline, not Linux, not a device busy with another
  engine) with the same read-only script and a redacted log line, and the settings round trip stores/keeps/
  validates/reverts the new interval. Plus 2 render assertions for the new field and its honest description.
  The old "license is never scheduled" assertion was deliberately replaced (the invariant changed by request).
  Version 5.1.0 -> 5.2.0.
v5.3.0: the panel view is modularised - STRUCTURE ONLY, no behaviour change. Preparation for
issue #9, which restructures the navigation and would otherwise mean editing one 3,240-line file.
- Verified first (upstream sources, then proven live): MeshCentral's `pluginHandler.handleAdminReq` does
  `serv.app.set('views', <pluginPath>/<pin>/views)` per request and `webserver.js` builds the engine with
  `exphbs.engine({ defaultLayout: false })` - no `partialsDir`; `express-handlebars@8.0.5` derives it PER RENDER
  as `path.join(viewsPath, "partials/")` and globs `**/*.handlebars` with posix paths, so sub-folders become
  namespaces. A spike commit (probe partial + a CI container assertion on its marker) proved it against a real
  server BEFORE this split relied on it: `PASS the panel resolves a handlebars partial from views/partials/`.
- `views/assessment.handlebars` went from 3,240 lines to a ~165-line SHELL (head/CSS, two-layer nav, container,
  `#invFloat`, the floating location panel, the `<script>` + IIFE brackets). It now includes 11 panel partials
  (`views/partials/panels/*`) and 19 JS partials (`views/partials/js/*`). The split was done MECHANICALLY by a
  script that copies verbatim line ranges (panels delimited by their 8-space `<div class="tab-content">` block,
  JS by the existing `// ---------- area ----------` banners) - no line was rewritten by hand.
- The JS fragments are included INSIDE the one IIFE, so there is still exactly ONE closure: every helper (`$`,
  `esc`, `post`, `showMsg`, `selectSub`, ...) resolves as before, there is no namespace object and no global
  leak, and no declaration order changed. Each fragment holds complete declarations only (the brackets stay in
  the shell), so it is independently parseable.
- Proven equivalent, not assumed: the pre-split file and the new shell were rendered with the same data and
  compared - identical static id set (205, none missing, none added), the composed inline script text identical
  after whitespace normalisation, no leftover partial tag in the output, all 47 info/hint help blocks present,
  all report/export links present, and the WHOLE document equal after whitespace normalisation.
- `upgradeTreeReady` hardened: it now requires every REFERENCED partial to exist and be non-empty before an
  upgrade restart is triggered. Walking the disk cannot detect that (it only sees what already exists) and the
  installer unpacks alphabetically with `views/` LAST, so the shell could be complete while a partial it
  references is still missing - an unresolved partial is a render error, i.e. a dead panel. Handlebars comments
  are stripped before collecting references, because the probe partial documents the syntax in a comment.
- Tooling (still dependency-free where it must be): `check.js` gained the partial symmetry guard (every
  reference resolves, no orphan file), a per-fragment `node --check` (wrapped in a function) plus a per-fragment
  stray-`{{` screen, and it composes the panel script by INLINING the partials itself so the combined-syntax
  guard survived without needing handlebars. New `tools/gen-panel-inventory.js` writes the frozen inventory
  `tools/fixtures/panel-inventory.json` (ids, help texts, links, nav panels) that `test-views.js` now asserts -
  the permanent guard against the v4.9.6 class of silent loss. Removing something on purpose means
  regenerating the fixture in the same commit.
- Tests: check.js 242 PASS (30 partials x 3 checks + the symmetry guards), test-plugin 661 PASS + 3 SKIP / 98
  steps (+4 for the partial-aware upgrade gate: complete tree ready, empty partial not ready, MISSING partial
  not ready, restored ready - the "missing" case is what caught the disk-walk flaw), test-views 40 PASS
  (+6: partials registered, the probe resolves, and the four inventory guards). No route, handler, engine,
  data shape or agent script changed. Version 5.2.0 -> 5.3.0.
v5.4.0: issue #9 - the UI rework on the modular base.
- **Deep links:** the URL hash carries `#<main>/<sub>`; the nav anchors hold the real hash and are not prevented, so
  `hashchange` (`applyHash`) is the single driver. Copying the address of any view and pasting it restores that view,
  and the browser back button walks through the visited views. An unknown/missing hash lands on `vulns/assessment`.
- **Sorting bug fixed:** the findings table defaulted to `sortKey:'cvss'`, and `sortValue('cvss')` returns the RAW
  NVD score - so a finding rated LOW (or flagged false positive) with CVSS 9.8 stayed at the top and the manual
  rating appeared to do nothing. The default is now `severity`, which sorts by `effSeverity()` (rating wins, false
  positives sink via `SEV_RANK`), with the higher CVSS as the tiebreaker inside one severity and then the CVE id for
  a stable order. The CVSS column stays freely sortable.
- **The floating location selector is gone** (its look & feel was never repeated anywhere else and it covered the
  table): the selection is now an inline row of checkboxes above the findings table, with the same ids
  (`locationPanel`/`locList`/`locAll`/`locApply`/`locCountTxt`), the same localStorage persistence and the same
  "Apply only re-reads the stored snapshot" behaviour.
- **Hover help:** a fixed box at the lower right (`#helpBox`) shows the explanation of whichever action button the
  pointer is on (`data-help` key -> `HELP` registry, one delegated listener). The texts are the per-action breakdown
  of the info boxes, so the explanation is where the hand is.
- **New navigation:** five main sections. Devices -> Device list, PC reset, Device report. Software -> Software
  list, Software updates (the winget configuration), Deployment, License keys. Vulnerabilities -> Assessment,
  Vulnerability report, CPE table, NVD database. Exports (NEW) -> choose hardware/software/vulnerabilities.
  Settings -> General, Asset management. The old `Reports, NVD & CPE table` panel was split accordingly.
- **Device list** is now the device hub: sortable columns, a filter, and per-row Software (Dry run / Update /
  Exclude|Include), OS (OS updates / OS Upgrade) and Troubleshoot (Diagnose / Troubleshoot / Reboot - renamed from
  "Restart" - / Notify user) buttons, plus **Details**, which fetches `dev_details` on demand (hardware, programs,
  findings + coverage, the last run of every engine, the license counts) so the table itself stays compact. The
  fleet OS buttons, the upgrade-reference line and the OS update log moved here with the OS register. The Reboot and
  Reset columns and the row Reset button were removed as requested - a reset stays on its own PC reset page.
- **Software list** gained the winget package aggregate (ready/ok/failed/skipped from the stored last runs) in place
  of the old "Update" column, and every row carries Ignore / Update everywhere / Uninstall everywhere / Details
  (`sw_details`: devices, versions, findings, license presence, the per-device winget rows). Rows without a winget
  package id show those three buttons DISABLED with the reason - winget manages ids, not display names.
- **Removed as duplicates** (their content lives in the unified views now): the winget device table and the
  "Packages across all devices" table, the whole `OS updates & reboot` register, the license device table, and the
  CSV links on the device list. Nothing was dropped without a new home - see the audit below.
- **Two atomic winget routes** (`wg_toggle_exclude`, `wg_toggle_ignore`) instead of reusing `wg_save_config`: that
  handler builds its body from the Updates-tab DOM, so calling it from the device list before the tab was ever
  loaded would have saved `enabled:false` with EMPTY `updateMeshes`/`ignorePackages` - silently switching the
  automatic updater off and wiping its scope. The new routes change one key and copy the rest of the section
  untouched (keys that came from config.json are not pinned into the plugin file).
- **One action, one definition:** the device list calls `wgRunOne`, `osDeviceUpdate`/`osDeviceUpgrade`/
  `osFleetUpdates`/`osUpgradeFleet`, `wuDiag`/`wuDeviceRepair`, `rbNotify`/`rbRestart` and `licCollectOne` - the
  functions that own those actions, with their existing confirmations (including the typed-name restart confirm, so
  the reboot policy is unchanged). `osRefresh()` is the single re-read hook and points at `loadDeviceList`. The
  table renderers that belonged to the removed panels (`renderOsDevices`, `renderWgDevices`, `renderWgPackages`,
  `renderLicDevices`, `loadOsStatus`, `loadOsLog`, `loadWgPackages`, `wgToggleExclude`, `dlGo`) are gone.
- **Completeness audit against v5.3.0** (the same method as v4.9.6, now automated by the inventory fixture): 20 ids
  disappeared and every one has a replacement (`osUpdBtn`->`dlOsUpdAllBtn`, `osLog`->`dlOsLog`,
  `osCurrentInfo`+`osUrgentDaysInfo`->`dlOsRefInfo`, `wgDevBody`->the device rows, `wgPkgBody`->the software rows,
  `licDeviceBody`->the License column + Details, `locationToggle`/`locClose`->the inline row, `tab-os`/
  `tab-vulndata`->the new sub-tabs); all 13 removed `data-*act` actions map to a new one; no link was lost. The audit
  also caught TWO real losses that were fixed before shipping: the OS batch-running indicator had no home (now
  `dlOsRunState`) and two sentences of the winget explanation ("devices without winget are reported per run; offline
  devices are skipped", "a full log with one line per package") had been dropped while rewriting (restored). The
  per-device license collect would have been lost with the license table, so it moved into the device Details view.
- **README + plugin description rewritten for administrators** (as the issue asked): the README is now task-oriented
  around the five sections, with reference tables for the finding statuses, the OS release states and the supported
  distributions, and the implementation internals (policy mechanics, transport details, command-line limits) are
  referred to AGENTS.md instead of being duplicated. The manifest description is one human sentence pair.
- Tests: +18 assertions in test-plugin (679 PASS + 3 SKIP / 99 steps) - the atomic toggles keep every other winget
  key, `dev_details` returns the FULL finding list (software CVE + OS CVE + WINDOWS-UPDATES + OS-EOL) and the
  coverage rows, both detail routes are read-only (no agent command) and never contain a license VALUE, invalid ids
  are refused; +9 render assertions in test-views (49 PASS) for the five sections, the deep-link machinery, the
  severity-default sort and its tiebreaker, the inline location row, the help box and registry, and the Exports
  selector. The inventory fixture was regenerated in the same commit (206 ids, 65 help texts, 6 links, 14 panels) -
  the diff shows exactly which controls were removed on purpose. Version 5.3.0 -> 5.4.0.
v5.4.1: UI polish round on the #9 rework - seven reported defects, no server logic touched.
- **Double documentation removed:** the per-action explanations sat both in the info box at the top of a panel AND
  in the hover help, wasting space. Info boxes now carry only what no button hover can say (page purpose, safety
  disclosures, cross-references); everything button-specific lives in `HELP` alone. The reference semantics that
  left the device-list info box (OS upgrade targeting rules, unknown-state behaviour, apt repository warnings,
  per-package outcome columns) were absorbed into the hover texts of exactly those buttons/columns.
- **Documents are one click now:** Device report, Vulnerability report and the three CSV downloads were panels
  that held nothing but a link button (two clicks). They are external links in the sub-nav row
  (`class="subtab ext"`, new tab), explained by the hover help of the nav button; the Exports main section has NO
  panel at all (`selectLinksMain` paints its link row and keeps the active panel, hash `#exports`).
- **Calm row buttons:** one language in table rows - `rowbtn` (neutral, same box height as `button.small`),
  `rowbtn act` (the single accent blue for actions that start something on a device), `rowbtn warn` (red outline
  only for the reboot path), pale grey when disabled. The previous green/red/purple/grey mix per cell was
  reported as restless and hard to tell apart.
- **No horizontal scroll in the software list:** the action cell wrapped its four buttons in nowrap, forcing
  sideways scrolling; actions now wrap inside `.cellacts` (flex-wrap, max-width) in both unified tables.
- **The details request loop is gone:** every re-render (sorting, filtering, the 10 s status poll) refetched the
  open `dev_details`/`sw_details` blocks, which looked like a stuck loop. Answers are now cached per device /
  program for the lifetime of the open page; re-renders inject the cache, and a *Refresh details* button inside
  the block is the only way to re-read the server.
- **Settings group table:** the per-group notify threshold is explained in a hint block (it overrides the global
  severity floor for notifications from that group only), and the Source column is never blank any more -
  `set here` / `from config.json` / pale `global threshold` when no per-group override exists (the empty cell was
  the reported confusion).
- Tests: +4 render assertions in test-views (55 PASS) pinning the one-click document links + their hover help, the
  details cache, the rowbtn/.cellacts styling and the group-table explanation; the inventory fixture was
  regenerated in the same commit (201 ids, 63 help texts, 5 links, 11 panels - the removed link panels and the
  export chooser are the visible diff). test-plugin unchanged (679 PASS + 3 SKIP / 99 steps): no route, handler,
  engine or data shape moved. Version 5.4.0 -> 5.4.1.
v5.4.2: two reported defects fixed - details did nothing, and four requests died with 502.
- **Software list > Details did nothing and sent no request.** Two compounding causes, both structural: the
  detail cell id was the ROW INDEX (`swfd-<i>`), which no longer matches after any filter or re-render, and the
  row lookup used `b.parentNode.parentNode` - a chain that silently landed on the `<td>` instead of the `<tr>`
  once the v5.4.1 `.cellacts` wrapper went around the buttons, so `detail` became a table cell, the id lookup
  returned null and the load aborted before posting. Fixed: detail cells are keyed by the program NAME
  (`swfKey`), and rows are resolved by climbing to the `<tr>` via the new shared `rowOf(el)` (used by both
  unified lists). Pinned by render assertions (name-keyed cells, no index-keyed cell left, rowOf used twice).
- **Four 502s on page load** (`get_license_table`, `lic_status`, `get_locations`, `os_status`). The fleet index
  walked ALL devices in a bare `for` loop whose worker callbacks run synchronously (the matcher is sync per
  program) - one long event-loop turn that starved every other socket, so the requests in flight while a list
  opened died at the proxy; leftover background pollers of the PREVIOUS view kept adding traffic into exactly
  that window. Two fixes: (1) `buildFleetIndex` now iterates via `obj.pacedEach` (parallelism 2, yields between
  devices - the project rule for every device walk, which this path had violated since v4.9.5) and COALESCES
  parallel builds (`_fleetIndexWaiters`), so opening two views at once walks the fleet once; (2) every poller
  only schedules while its own page is open (`currentSub` guards on the device-list, winget, license, reset,
  deploy and asset polls) and `selectSub` stops the polls of the view being left (`stopViewPolls`, `asPollGen`
  for the asset poll). Pinned by a coalescing test (async db, two parallel `sw_fleet` POSTs -> the matcher sees
  every program exactly once and both answers are the same object) and a source-level pin that the walk uses
  `pacedEach` (the bare loop is gone).
- No route response shape, engine, agent script or data file changed. What users see: Details works with one
  click, and switching pages no longer produces background requests (or 502s) for the page that was left.
- Tests: +1 step / +3 assertions in test-plugin (682 PASS + 3 SKIP / 100 steps), +4 render assertions in
  test-views (59 PASS). check.js unchanged green (246). Version 5.4.1 -> 5.4.2.
v5.5.0: issue #10 - per-user license rules (HKU hives / profile files) + one subkey/leaf wildcard,
plus the curated table and the CONTRIBUTING process for it.
- **Rule schema (backward compatible, all optional, still data-only):** `perUser:true` on a registry rule means the
  path is written `HKCU:\...` and read from every ALREADY-LOADED user hive (`Registry::HKEY_USERS\<SID>\...`, gated
  by `Test-Path` on the hive); `perUser:true` on a file rule allows the `{{profile}}` placeholder, replaced per
  existing profile directory; exactly ONE `*` per path - a whole registry subkey segment enumerated with
  `Get-ChildItem` (<=20 matches, first non-empty value wins; the VMware `License.ws.*` case incl. a WOW6432Node
  twin rule) or a file leaf pattern (<=5 candidate files, e.g. `*.mountainducklicense`). `sanitizeLicenseRules`
  refuses: `perUser` on an HKLM registry path or on wmi, `{{profile}}` without `perUser`, more than one `*`, and a
  `*` inside a registry value. Users are discovered read-only from ProfileList (SID + ProfileImagePath, machine env
  expanded), capped at `LIC_MAX_USERS` = 20. **Offline hives are never mounted** - `reg load`/`reg save`/`LoadKey`
  are rejected by the script-shape test, so the read-only guarantee of v4.8.0 stands (the issue demanded exactly
  this). Every answer item carries the `user` (profile leaf name); `licHandleResponse` stores it capped at 100.
- **`licenseMapForNode` first-ok-wins (the masking bug the issue named):** the last item per name used to overwrite,
  so a later failing rule hid a value an earlier rule had found; now the first `ok:true` item with a non-empty
  license wins, and the source string gains the attribution - the software CSV's License Source shows e.g.
  `registry (user: alice)`. Pinned by tests in both directions (fail-then-ok, ok-then-ok, all-fail).
- **Script:** two single-line read helpers (`invRegVal`, `invFileVal`) and one per-rule target loop replacing the
  old fixed single-path read; the marker line, the base64 rule blob and the item caps are unchanged. The generated
  script passes the PowerShell parser and the one-statement-per-line check (a missing closing brace in the two
  perUser branches was caught by the parser test during development and fixed).
- **UI:** the custom-rule editor gained an "apply these rules per user" checkbox (`add_license` stamps `perUser`
  onto every registry/file rule of the payload), the info block documents per-user reads, the placeholder, the
  wildcard caps and the never-loaded offline hives, the custom-rule table shows `(per user)` per rule, and the
  hover help covers the checkbox.
- **Curated `license-table.json`:** `_comment` now documents the whole schema incl. the v5.5.0 extensions, the caps,
  first-ok-wins and the CSV attribution; two entries added, BOTH with a `_source` citation in the file: VMware
  Workstation (serial in the version-dependent `License.ws.*` subkey, Broadcom KB 342831 + fleet measurement; the
  WOW6432Node twin covers older installs) and Mountain Duck (per-user `*.mountainducklicense` in the application
  support folder, docs.mountainduck.io + fleet measurement). gpg4o and PL/SQL Developer are NOT in the table: the
  issue documents only "a per-user license file in the gpg4o user directory" and "registration under
  HKCU\Software\Allround Automations\..." without the file/value names - adding guessed segments would violate the
  table's honesty rule; both are now expressible by an admin custom rule (documented in CONTRIBUTING.md and the
  panel help). The vendor-encrypted non-goals (Adobe/Foxit/PDF-XChange, Total Commander) are named in the comment.
- **CONTRIBUTING.md:** a full "License-mapping contributions" section parallel to the CPE one - evidence rule
  (documented path + citation, never guess; encrypted blobs are non-goals), the data-only rule types, the per-user
  and wildcard syntax with its caps, order/first-hit-wins, the safety gate, validation commands, and what the file
  is not (no key dumps, no MS keys, no single-machine paths).
- **Docs:** README license paragraphs (per-user + wildcard + never-loaded hives + CSV attribution), SECURITY.md
  (the per-user read scope stays inside the read-only guarantee; the only per-user datum that leaves the device is
  the profile NAME in the CSV source), AGENTS.md (module row + engine section).
- Tests: +1 step / +26 assertions in test-plugin (705 PASS + 3 SKIP / 101 steps): schema accept/refuse matrix,
  script shape (ProfileList discovery + cap, loaded-hives-only, placeholder replacement, wildcard caps, NEVER a
  hive mount, still no write/reboot, base64 blob, one statement per line, PS parser), a dispatched per-user collect
  whose answer stores `user` per item, first-ok-wins + source attribution + all-fail-empty, the CSV carrying
  `registry (user: alice)`, the shipped table applying with 4 entries and both new entries well-formed with cited
  sources, and `add_license` stamping/refusing perUser. +3 render assertions in test-views (62 PASS) for the editor
  checkbox, the panel explanation and the hover help. The inventory fixture was regenerated (202 ids). check.js
  green. (Correction by audit 4: the live CI integration does NOT call lic_collect - the per-user read path was only
  covered by the mocked suite, which is why its real-Windows failure went unnoticed.) Version 5.4.2 -> 5.5.0.
v5.5.1: audit 4 - independent full audit of v5.5.0 by Claude Opus 5.5 (details: AUDIT.md, "Audit 4").
- **Per-user license reads never worked on a real Windows 11 (B1, high).** `licenseBuildScript` discovered the users
  inside ONE `try` around the whole ProfileList loop; `Test-Path` on the profile of `S-1-5-18` throws "access denied",
  so the loop ended at its first entry and no user was found - every per-user rule (and the shipped Mountain Duck rule)
  failed silently. Each profile now has its own `try`, service SIDs 18/19/20 are skipped. Verified by running the real
  script through the real cmd.exe transport: registry wildcard + per-user file rules now return values with the user.
- **Mountain Duck rule pointed at a folder that does not exist (B5).** The vendor documents `%AppData%\Cyberduck` (per
  user) and `C:\ProgramData\Cyberduck` (machine-wide); the key file is an XML plist, the rule now extracts the
  `Transaction` id instead of returning the whole signed file. Verified against a real installation.
- **Server Files deploy refused every real device group (B2) + domain traversal.** Mesh ids are base64 with `@`/`$`;
  the group regex allowed neither. The domain part was never validated (`mesh/a\..\..\x/g` resolved outside
  `<filespath>`). One function `swServerFilesDir` now validates both parts and prefix-checks the folder.
- **ReDoS gate bypass (B3).** `isSafeTableRegex` is a small scanner now (nested quantifiers at any depth, alternation
  under a quantifier, numbered and named backreferences); every shipped regex still passes.
- **Scheduled scans overlapped (B4).** The next run is armed after the pass finished, not after it started.
- **Live scan by GET without the header (S1)**, **unmasked generic extra headers (S2)**, **programs named
  `__proto__`/`constructor` vanished from the fleet views (S3)**, **the 512 KB lifecycle cap was never applied (S4)**,
  `safeNodeDir('node//..')` returned `..`, the license table was only refreshed at server start (now with the NVD
  cycle as documented), the per-device asset push asked no confirmation, double-answer guards in the HTTP getters.
- Texts: duplicate help keys, a duplicated device-list info box, stale "Settings tab"/"OS Updates tab"/"floating
  panel" references in UI messages, panels and comments, "the one feature that restarts" on the PC reset page,
  101 mojibake sequences in this file.
- Tests: realistic 64-character mesh/node ids for the new paths, a gate matrix over ALL 53 POST actions (401 non-admin,
  401 sub-domain admin, 403 no header, 400 non-object body), direct tests for formatCsvField/safeNodeDir/rbCleanMessage/
  swPsQuote, the removed-marker blind spot of five "marker before Stop-Transcript" checks fixed (`markerBeforeStop`),
  two tautologies removed, the prose inventory now also checks the block length. 732 PASS + 3 SKIP / 102 steps on
  Windows without a POSIX shell. The new suite was also run against the UNFIXED v5.5.0 code: every regression test of
  a fixed finding (B1-B5, S1-S4, safeNodeDir, domain traversal) FAILS there; the tests that pin behaviour that was
  already correct (gate matrix, CSV/quote helpers) pass on both, as they should.
- CI: `persist-credentials: false`, live scans send the header, a 403 check for a header-less live scan, a Server
  Files listing with the REAL CI group id, `grep -F` for the version check. Version 5.5.0 -> 5.5.1.

v5.6.0: license information as three honest layers - the curated license TYPE of a product, the
measured license type + activation state of a Microsoft installation, and the fix of a rule that never matched.
- **`licenseType` in `cpe-table.json` (requested: "so it does not have to be re-derived every time").** A CPE row may
  now carry an optional `licenseType`: an SPDX identifier (`MIT`, `Apache-2.0`, `MPL-2.0`, `GPL-2.0-only`,
  `LGPL-2.1-only`, `AGPL-3.0-only`, `PSF-2.0`, `MS-PL`, `MS-RL`, `PHP-3.01`, `curl`, ...) or one of exactly three
  descriptors - `Proprietary` (closed source, a license must be bought), `Freeware` (closed source, free of charge,
  including hardware/OS-bundled vendor tools), `Freeware (non-commercial)`. All 124 product rows are filled; the 16
  `kind` (driver/firmware) rows carry none on purpose (exclusion markers have no product identity), and the single
  omission (`winpcap`) documents why in a `_licenseNote` - the suite asserts "filled, or documented", not a count.
  `obj.sanitizeLicenseType` caps it at 80 characters, restricts the charset (it lands in a CSV cell and an HTML
  attribute) and keeps the case (SPDX ids are case-sensitive); an unusable value is dropped and the MAPPING row still
  applies, so a bad annotation can never cost CVE coverage. `obj.licenseTypeFor(name)` is the one resolver (custom row
  first, then the table, `''` when nothing matches) and is deliberately NOT fed by the automatic token matcher: that
  stage proves a CPE product for CVE lookup, which is no evidence about licensing.
- **One resolver, many consumers (the v5.1.0 rule applied to the new field):** `obj.softwareProjection` resolves the
  type once per program, so the software CSV's new `License Type` column, the Software list column, `dev_details`,
  `sw_details`, `sw_fleet` and the asset push all report the same value - and it is available WITHOUT any collection
  run, unlike `License`/`License Source`. `licenseType` and `hasLicense` stay separate facts: a curated type never
  pretends a key was read.
- **Edition splits use the table's own ordering rule:** `^intellij idea.*community` and `^pycharm.*community`
  (Apache-2.0) now sit BEFORE the generic IDE rows (Proprietary), so the free Community Edition is no longer reported
  with the commercial licence of its product family.
- **Evidence is reproducible, not remembered: `tools/gen-license-meta.js` + `tools/winget-ids.json` (new).** The values
  were read from the winget community manifests (`microsoft/winget-pkgs`, **MIT** - compatible with this project's MIT,
  unlike the GPL/AGPL inventory projects whose DATA MODEL was studied but whose code was not) via
  `winget show --id <id> --exact --locale en-US`; `--locale` matters because the field can come back translated
  (measured: TeamViewer reported `ProprietÃ¤re`). The tool re-reads that evidence and reports drift, `--write` refreshes
  the table, and on a machine without winget it prints SKIP and changes nothing. Normalization is an explicit map - an
  unmapped upstream string is reported `UNMAPPED` and never written. Rows whose curated value deliberately differs from
  the upstream wording are listed in `overrides` WITH their reason (winget names the copyright TERMS, this table answers
  "does a license have to be bought?"), and are reported as `override` instead of drift. Current state: 69 confirmed,
  7 documented overrides, 0 drift, 1 documented omission. The tool found a real mistake during its first run (the two
  Community Edition rows had been filled with the family's commercial value).
- **Microsoft licenses: type and activation state instead of a description (verified by running the real script on a
  real Windows 11).** `licenseBuildScript` read only `Description` + `PartialProductKey` from
  `SoftwareLicensingProduct` and threw away the fields that actually answer the question. It now also reads `Name`,
  `LicenseFamily` (edition, e.g. `Office19Professional2019R_OEM_Perp`), `ProductKeyChannel` (`Retail`, `OEM:DM`,
  `OEM:NONSLP`, `Volume:MAK`, `Volume:KMSCLIENT`), `LicenseStatus`, `GracePeriodRemaining`, `EvaluationEndDate` and
  `ApplicationID`. The device reports numbers and raw strings; the SERVER translates them (`MS_LICENSE_STATUS`,
  `msLicenseStatusText`, `msLicenseChannelType`) so wording can be fixed without touching a device again, and
  `msLicenseSummary` counts licensed / notLicensed / unknown - a MISSING status counts as unknown, never as a
  violation. Measured effect: an Office edition in status 5 ("notification mode (not activated)") became visible on the
  audit machine; before it hid behind `Description`. The Device list now counts not-activated licenses per device and
  its Details view lists edition, channel and state.
- **Still no full product key, on purpose.** `PartialProductKey` (last five characters) remains the only key material:
  no `DigitalProductId` decode, no firmware `OA3xOriginalProductKey`, no `slmgr`, no activation change - all pinned by
  a script-shape test. A full key is a usable secret, and decoding one is what the AV-flagged key-finder tools do
  (osquery, Apache-2.0, has no product-key table for the same reason). The partial key is additionally stripped
  server-side before `dev_details` answers, so the metadata reaches the browser without it.
- **Fixed a curated rule that never matched (same class as audit 4 / B5).** The Office row read
  `...\ClickToRun\Configuration\ProductIds`; a recursive read of every value name under `ClickToRun` on a real Office
  2019 ClickToRun installation found NO `ProductIds` anywhere - the values are `ProductReleaseIds` (measured
  `Professional2019Retail`, i.e. product + Retail/Volume channel) and `ProductKeys`. The entry now tries `ProductKeys`
  first and falls back to `ProductReleaseIds`, with the measurement in `_source`. Verified end to end by running the
  real script on that machine: the first rule returns empty, first-ok-wins falls through, the second returns the value.
- **Rejected after measurement (documented so nobody re-does it):** a generic registry value-name sweep to raise the
  detection rate automatically - on a real Windows 11 it yielded 16 candidates at depth <= 3 under SOFTWARE and almost
  all were noise (Windows `ProductId`, IE registration, `Schema Library\ActionsPane3`), so it would have filled the
  License column with garbage; and per-device `winget show` calls - 2.5 s per package, NO JSON output in winget 1.29
  (`--output` is rejected) and localized labels, where the server-side manifest route is cheaper and stable.
- Docs: CONTRIBUTING.md gained a full `licenseType` section (closed vocabulary, evidence rule, the tool, overrides,
  "omit rather than guess", edition splits) and the license section now names the Microsoft fields plus the
  measure-don't-guess lesson; README explains the three layers and where each comes from; SECURITY.md states the
  partial-key-only rule and that the new browser-visible Microsoft data is metadata; AGENTS.md module rows, route
  contracts, the CPE-table paragraph, design decision 18 and the testing traps.
- Tests: +3 steps / +58 assertions (790 PASS + 3 SKIP / 105 steps on Windows without a POSIX shell): the sanitizer
  accept/refuse matrix incl. cap and case, apply keeps a valid annotation and drops a bad one WITHOUT losing the row,
  kind rows carry none, `licenseTypeFor` precedence (custom wins) + empty-is-never-guessed + the Community/Ultimate
  split, the shipped-table invariants (vocabulary, documented omission, row order, the `_licenseNote` vocabulary text),
  `add_cpe`/`get_cpe_table`/`show_cpe` round trips, the status/channel/summary helpers incl. the missing-status case,
  the script shape (reads the type fields, never a full key, still read-only, one statement per line, PS parser, the
  msKeys gate travels in the blob), the corrected Office rule shipped AND dispatched (decoded through both base64
  layers), a realistic answer whose first-ok-wins fall-through and translated fields are stored and persisted, the
  redacted log line naming the not-activated count, `lic_status` counters, the CSV header order + types present with NO
  collection run, `sw_fleet`/`sw_details`/`dev_details` carrying the type, `dev_details` dropping the partial key, and
  the push carrying the type but no value. +9 render assertions in test-views (71 PASS): the CPE column + editor field +
  vocabulary prose, the software list column + hover help + widened colspans (which caught a stale `colspan="9"` in the
  panel's Loading row), the license panel's Microsoft disclosure, the device-list not-activated rendering, and the
  asset placeholder doc. The panel inventory fixture was regenerated in the same commit (203 ids).
- Version bumped in config.json and the inventoryscanner.js `@version` header. Version 5.5.1 -> 5.6.0.

v5.6.1: the software list stops clipping its own action buttons (reported with a screenshot).
- **The defect:** the software list table used the browser's AUTOMATIC table layout, in which a column is as
  wide as its greediest content. A version can be a full timestamp (`2026-02-16 01:43:44.000+01:00`) and a
  program name plus its winget id can be long, so Software and Version widened and the Actions column -
  requested at 290 px - collapsed to roughly one button width. The four row buttons then stacked into four
  lines and "Update everywhere" was cut off mid-word at the cell edge.
- **The fix is deterministic instead of negotiated:** the table is now `table-layout: fixed` with percentage
  columns (`table.swftable`, min-width 1200 px so the percentages resolve against a readable floor and the
  `.table-container` scrolls horizontally on narrow screens instead of crushing anything), long values wrap
  INSIDE their cell (`overflow-wrap: anywhere`) instead of widening it, and the four buttons sit in a 2x2
  grid (`.swfacts`, `repeat(2, minmax(0, 1fr))`, buttons at 100 % of their track) - at most two lines, never
  clipped, which is what the report asked for. Actions keeps 24 % of the table.
- **One trap fixed on the way:** the "Last winget run" cell carried `white-space:nowrap`, which under a fixed
  layout overflows its cell instead of wrapping - it is gone, the run summary wraps like every other cell.
  The device list keeps the old flex `.cellacts` wrapper; only the software list uses the grid, so the
  v5.4.1 "calm row buttons" language and the shared button height are untouched.
- Tests: +3 render assertions in test-views (74 PASS) pin the fixed layout + minimum width, the 2x2 grid and
  the removal of the old pixel widths / the nowrap cell; test-plugin unchanged (790 PASS + 3 SKIP / 105 steps,
  no route, handler, engine or data shape moved). The panel inventory fixture is unchanged (203 ids, 63 help
  texts) - no control was added or removed, only widths. Version bumped in config.json, package.json and the
  inventoryscanner.js @version header. Version 5.6.0 -> 5.6.1.
v5.7.0: issue #11 - manage local users and profiles on Windows and Linux devices.
- **New module `lib/localusers.js` + a new panel Devices > Local users.** Four things the issue asked for:
  list the local accounts of a device with the **administrators highlighted** (the Administrators group is
  resolved through its SID `S-1-5-32-544`, so a localized group name like "Administratoren" cannot break it,
  and one level of local-group nesting is expanded); add / change / enable-disable / rename / delete accounts;
  set **one administrator password on many devices at once**; and **permanently delete old user profiles**
  from the disk. Routes `lu_list` / `lu_get` / `lu_status` / `lu_apply` / `lu_setpw` / `lu_delprofiles`, sessions
  `invscanner-lu-` on the shared hook, state `local-users.json`, log `local-users.log`, `get_log` type `users`.
- **Listing is read-only and separate from changing.** `lu_list` runs one read-only script (Get-LocalUser +
  Win32_UserProfile on Windows; /etc/passwd + shadow + sudo/wheel/admin + lastlog + home directories on Linux);
  the panel renders the STORED answer (`lu_get`) and only re-reads the device on the Refresh button. An apply run
  never wipes the stored listing - it keeps `users`/`profiles` and their own `listTime`, so "list, change a
  password, then clean profiles" does not tell the admin to refresh for no reason.
- **This is the first engine that deletes data, so it is gated like PC reset, not like winget.** No switch, no
  interval, no sweep - nothing runs automatically. Profile deletion is per device only, needs the device name
  typed, accepts only SIDs a previous listing reported, and refuses loaded profiles on the server AND again on
  the device; on Linux the home directory is re-derived from the uid and the run refuses when more than one
  directory belongs to that uid (no path ever comes from the browser). The device additionally refuses, IN THE
  SCRIPT, to disable/delete/rename its last enabled administrator and to touch the built-in administrator
  (RID 500 / uid 0) in any way except setting its password - a stale server-side view cannot lock a fleet out.
  The fleet password run resolves the built-in account ON each device, so a renamed built-in admin is still hit
  and a wrong same-named account is not.
- **Passwords are secrets of a new kind here.** Typed twice into masked fields and compared SERVER-side, 8-120
  characters, embedded base64 in the one-shot script, and never stored, never logged (the log records op kinds,
  counts and the actor), never returned in any answer, cleared from the panel inputs afterwards. The engine
  writes **no transcript on the device** - every other engine does - because the transcript would contain the
  script and therefore the password. On Linux the password reaches `chpasswd` through stdin, never an argument.
- **Data-only operations, like the license rules:** the browser sends operation objects, never command text;
  `luSanitizeOp` enforces a platform-specific account-name charset (Windows `A-Za-z0-9._ -`, Linux the useradd
  charset), a SID format for profiles (nothing path-like), capped lengths, and an op whitelist; one unusable op
  refuses the whole list rather than applying half of it.
- **Honest limits, stated in the panel:** a profile whose SID has no LOCAL account is reported as "no local
  account", which on a domain-joined machine is usually a DOMAIN profile and not garbage; on Linux enable/disable
  is the password lock (`usermod -L/-U`), a nologin shell is reported as-is and not treated as disabled, and a
  rename does not move the home directory.
- Wiring: `luPending` joins the one-runcommands-session-per-agent rule in every pump (winget, OS, deploy) and
  every dispatch (license, reset, troubleshoot, restart, and the new one); the collector routes `invscanner-lu-`
  runcommands and console-channel answers; the poller stops when the view is left (v5.4.2 rule).
- Tests: +1 step / +34 assertions (822 PASS + 4 SKIP / 106 steps on Windows without a POSIX shell): the name/op/
  password validation matrix incl. the SID formats and the whole-list refusal, the Windows list script is
  read-only and resolves the admin group by SID, the apply script mutates but never reboots and writes no
  transcript and carries the password only base64, the lockout-guard strings are present, both scripts pass the
  PowerShell parser and one-statement-per-line, the Linux scripts pass `sh -n` (SKIP without a POSIX shell, run
  in CI), a dispatched list is consumed + stored + reloadable with admin/orphan/loaded flags intact, lu_status
  counts users/admins/profiles/orphans and lists only Windows+Linux devices, lu_get answers without device
  traffic, the four mutation guards (password mismatch, short password, setpw without password, op outside the
  whitelist), the log contains no password, mutual exclusion both ways, the three profile-deletion gates and a
  successful two-profile dispatch, and the fleet run reporting offline + unsupported as skipped. +3 render
  assertions in test-views (77 PASS) for the new panel, its nav entry and the help registry; the panel inventory
  fixture was regenerated in the same commit (234 ids, 65 help texts, 12 panels).
- Docs: README gains the Local users paragraph and the password/profile bullets under Privacy & security;
  SECURITY.md documents the whole threat model (injection, password handling, lockout, data loss, scope);
  AGENTS.md the module row, the six route contracts, the nav entry and this history.
- Version bumped in config.json, package.json and the inventoryscanner.js @version header. Version 5.6.1 -> 5.7.0.

v5.8.0: issue #14 - logs & events for troubleshooting, stored and searchable on this server.
- **New module `lib/syslogs.js` + panel Devices > Logs & events.** Reads, strictly read-only, the Error+Warning
  events of a device: Windows `Get-WinEvent -FilterHashtable` over System, Application, Setup and
  `Microsoft-Windows-WindowsUpdateClient/Operational` (last 14 days, max 400 events - all four verified to exist
  and to be queryable on a real Windows 11), Linux `journalctl -p warning` or, without journalctl, the
  error/warning lines of /var/log/syslog / /var/log/messages. Plus up to five admin-configured log FILES per
  device (last 200 lines each) - configured PER DEVICE in `syslog-custom.json`, not in a shared curated table,
  so one machine's paths never ship to every server (the maintainer's explicit choice: maximum freedom without
  a shared validation surface). `sySanitizePaths` still validates absolutely (absolute path, no wildcard, no
  shell metacharacters, cap 5) and a list with one bad path is refused naming the offenders.
- **Stored, then searched - no device is contacted for a search.** Events live in `data/<node>/syslog.json`;
  `sy_search` filters text/level/source over all devices, one location or one device (newest first, capped 500);
  `sy_get` serves the stored listing; `sy_status` reports counts per device. The optional schedule
  (`syslogCollectIntervalHours`, default 0 = off, edited in the panel with source select + revert, wired through
  the full settings contract incl. `revertSyslogCollectIntervalHours`) runs the identical read-only sweep.
- **Cross-device correlation** (`sy_correlate`): stored events grouped by log + event id + level + message SHAPE
  (`syShape`: digits and GUID runs replaced by #), only groups seen on more than one device, biggest first. The
  panel labels it a hint, not a diagnosis - identical shapes can have different causes.
- **Locale independence:** the level word is derived from the event NUMBER (2/3/1), never from
  `LevelDisplayName` - measured on a German Windows the display names are "Fehler"/"Warnung", which would have
  broken every level filter and the correlation. Verified by executing the generated Windows script on that
  machine: 401 events, levels canonical, the unreadable custom file reported as one error event instead of a
  failed run.
- **Linux script structure:** journal first with syslog/messages fallback, all loops read from here-docs (a pipe
  into `while` would lose the collected events in a subshell - the trap already hit in v5.7.0), no temporary file
  anywhere, custom files iterated line-wise so paths with spaces survive. `sh -n` verified in CI (SKIP locally).
- **Secrecy:** event text can carry machine names, paths and user names, so it stays in the per-node file like
  license keys; the plugin log records counts only (`collected N event(s)`), and the console channel of this
  engine is buffered for the marker but NOT mirrored into the log (unlike the other engines) for the same reason.
- Wiring: sessions `invscanner-sy-` on the shared hook with the usual ownership rules and console buffering;
  `syPending` joins the one-session-per-agent rule in every pump (winget, OS, deploy) and every dispatch
  (license, local users, reset, troubleshoot, restart); `get_log` type `syslog`; nav entry, loader, hover help
  for every new button, and the poller stops when the view is left.
- Tests: +1 step / +25 assertions (847 PASS + 5 SKIP / 107 steps): path validation matrix, the Windows script is
  read-only/bounded/locale-independent/one-line and passes the PS parser, the Linux script's journal+fallback+
  here-doc+no-tmp shape and `sh -n`, a dispatched collection consumed + stored + reloadable, search over stored
  events by text/level/device/location with the cap and ordering, correlation grouping the same problem on two
  devices (different numbers) and ignoring single-device events, the custom-path refuse-and-name behaviour plus
  persistence, the schedule round trip incl. revert, the log's redaction, and the gate matrix now covering 66
  POST actions. +3 render assertions (77 PASS); panel inventory regenerated (256 ids, 68 help texts, 13 panels).
- Docs: README (feature bullet, Devices paragraph, privacy bullet), SECURITY.md (event-text storage and the
  per-device path validation), AGENTS.md (module row, seven route contracts, nav, config table, this history).
- Version bumped in config.json, package.json and the inventoryscanner.js @version header. Version 5.7.0 -> 5.8.0.

v5.8.1 (this release): three reported defects on v5.7.0/v5.8.0 - the event messages arrived without their Umlaute,
the five-file limit was asked about, and the two new engines brought back the device drop-downs that v5.4.0 removed.
- **Every device answer is now BASE64 of its UTF-8 JSON.** Measured cause: the agent reports the runcommands
  child stdout decoded with a CONSOLE CODE PAGE, so the reported German DCOM 10016 message arrived as "f r"
  where the event viewer has "f" + U+00FC + "r" - every non-ASCII character of every event message, winget
  error, apt line, account full name and license value was silently corrupted before parsing. Base64 is pure
  ASCII and is decoded from UTF-8 bytes server-side, so the text is byte-exact on any code page. THREE members
  own the form (obj.wgAnswerPs / obj.wgAnswerPsInline / obj.wgAnswerSh in lib/winget.js) and ONE reader takes
  both forms (obj.wgPayloadFromTextB64), so all 23 answer lines of the nine engines go through them - and an
  answer from a device that still runs an older script keeps working, so no agent update is forced and no fleet
  is orphaned. The single allowed plain emission is winget's static {"winget":false} early exit (a fixed ASCII
  literal, no device text in it). Pinned: a real German message round-trips byte for byte, no
  "| ForEach-Object { Write-Output (" and no shell "printf '%s{" marker form is left in lib/, and every
  generated script of all nine engines carries the encoding (a test that EXECUTES a script decodes it through
  markerAnswerText - the v4.3.1 deploy real-run test is how that was caught).
- **The number of own log files per device is a setting** (`inventoryScanner.syslogMaxCustomFiles`, default 12,
  1..50, full contract: value + source + revert + the optional-field rule). The five was never technical - it bounded
  the device ANSWER, which is now bounded on its own by SY_MAX_FILE_EVENTS (600 file-derived lines) next to the 400
  events. `sySanitizePaths(list, cap)` takes the cap: loading a stored file passes the HARD maximum so a lowered
  setting PAUSES the surplus paths instead of forgetting them, dispatch sends the first N, and a save with more paths
  than the maximum is refused naming it. `sy_status`/`sy_get`/`sy_custom_get` answer it so every page states the
  real number instead of a text that could drift.
- **Issue #11 and #14 live in the Device list - the device drop-downs are gone again.** v5.4.0 removed the long
  device selections, and the two new pages had silently grown one each (plus a per-device device table). Now
  `lu_status`/`sy_status` join the row merge: two sortable columns (Users with its administrator and orphan
  counts, Events with its error count, both showing "reading..." while a run is in flight and the stored timestamp in
  the tooltip), batch buttons for the ticked devices, and a Details block that fetches `dev_details` + `lu_get` +
  `sy_get` in ONE Promise.all - the accounts with their per-account buttons and profile checkboxes, and the stored
  events with a filter over the cached set (no request per keystroke) plus the device's own file list. Local users
  keeps its full safety documentation, the fleet summary of stored listings and its log; Logs & events keeps search
  (scope: all devices or ONE location), correlation, the schedule and its log. Neither page has a picker, and the
  rule is written down in "Answer transport and device selection" so the next engine cannot reintroduce one.
  `dlPollIfBusy` counts the two new engines, `stopViewPolls` stops the syslog poll too (the v5.4.2 rule was never
  applied to it), and `tools/check.js` now fails when a static `data-help` key is missing from HELP - five keys
  (`dl.users`, `dl.syslogs`, `dl.setpw`, `dl.userscol`, `dl.eventscol`) were silently dead, of which
  `dl.setpw` since v5.7.0.
- Tests: +1 step / +22 assertions (869 PASS + 5 SKIP / 108 steps): the payload reader (umlaut round trip, plain-JSON
  fallback, three rejection cases), the three writers, the two source-level transport invariants over 20 generated
  scripts, the cap as a parameter (pause-vs-forget), the config.json/override/revert chain with the range refusal and
  the no-field-keeps-value rule, the dispatch slice to the configured maximum, the refuse message naming it, and the
  cap in sy_status/sy_get. +7 render assertions in test-views (84 PASS) for the two columns and their hover help, the
  merged pending states, the three-way Details fetch, the batch buttons, the new setting field and the absence of
  every device picker; panel inventory regenerated (235 ids, 70 help texts, 13 panels - the diff shows exactly the
  21 controls that lost their dropdown and gained a row button).
- Docs: README (the three sections, the transport note, the privacy bullet), SECURITY.md (why the answer transport is
  integrity-relevant, the configurable cap, the range in the validation list), AGENTS.md (the new
  "Answer transport and device selection" section, module rows, three route contracts, nav, config table, this history).
- Version bumped in config.json, package.json and the inventoryscanner.js @version header. Version 5.8.0 -> 5.8.1.

v5.8.2 (this release): four panel changes the maintainer asked for - column order, the Local users page is gone, the two
logs settings belong to Settings, and Device Details is a dialog instead of an expanded row.
- **Column order of the device list:** the four read-only summaries (Findings, License, Users, Events) now sit left of
  the action columns (Software updates, OS, Troubleshoot/restart) in both the `<thead>` and `renderDeviceList`, so a row
  reads "what is this machine" before "what can I do to it". Sorting keys, widths and colspan are unchanged.
- **The `Devices > Local users` page is gone** (`views/partials/{panels,js}/users.handlebars` deleted, nav entry, loader
  and `luPollTimer` removed with it). All of its functionality was already in the device list; what remained was prose
  and a log. Following the v5.4.1 "no double documentation" rule, every sentence of its info box moved to the hover
  help of the button it describes (`lu.list` - nothing runs automatically; `lu.onepw` - the password handling and the
  deliberate no-transcript; `lu.disable`/`lu.delete`/`lu.rename` - the device-side lockout guards; `lu.delprofiles` -
  irreversible, in-use refused twice, domain profiles; `dl.userscol` - orphan/domain honesty and "this column plus
  Details is the whole engine"; `lu.log` - counts only), and the local-users log became a button at the bottom of the
  device list (`dlLuLogBtn`/`dlLuLog`, still `get_log type users`). No route changed, so `lu_list`/`lu_get`/`lu_apply`/
  `lu_status`/`lu_setpw`/`lu_delprofiles` are all still reachable - from the row, the batch row and the dialog.
- **The two logs & events fields moved to Settings > General** (`setSyInterval`, `setSyMaxFiles` + their source selects;
  ids unchanged, so `loadSettings`/`doSaveSettings`/`applyConfigSourceUi` needed nothing). The engine page lost its own
  Save button - saving a single field from a panel that does not own the form was the bug class behind the v5.4.0
  atomic-route rule - and a revert now reports into the visible `#settingsMsg` instead of a hidden box on another page.
  In its place the page shows `syNotice`: a red banner when the schedule is off AND nothing is stored ("this search has
  no data - not a clean fleet"), an amber one when the store only came from on-demand reads (`syShowNotice`, driven by
  the `intervalHours` + per-device counts `sy_status` already answers). The info box shrank to page purpose + cross-reference.
- **Device Details is a near page-filling modal now** (`#invModal` shell in `views/assessment.handlebars`, CSS
  `.modal-mask`/`.modal`/`.mgrid`/`.msec`, `dlOpenDetails`/`dlShowDetails`/`dlCloseDetails`). The same data in cards:
  identity + hardware facts, findings, blind spots, programs (two columns), one Engine-history card, licenses, accounts +
  profiles, and the stored events with their file list; it closes on the button, on Escape, on a click beside it and on
  leaving the view. The expanded `<tr class="dldetail">` row and its Show/Hide toggle are gone, `dlApp.open` became
  `dlApp.modalId`, and the v5.4.1 cache rule survived deliberately - the dialog is outside the table, so a re-render
  cannot refetch it, and every async write is guarded by `dlApp.modalId === id`. The action handler is now ONE function
  (`dlActClick`) bound to `#dlDeviceBody` AND `#invModalBody`, and controls that belong to a button look for their
  siblings inside their card (`dlScopeOf` = `.msec`, fallback `td`) instead of `closest('td')`.
- **Nothing was dropped:** an audit against v5.8.1 compared the sets the panel actually uses - 64 distinct POST routes,
  every `data-op` batch operation and every row/cell action are identical (only `lu.refresh` disappeared, because its
  button did), every `$(id)`/`getElementById` reference in the JS resolves to a static or self-created element, and the
  fixture diff shows 238 ids (7 removed, 10 new) over 12 panels. The one thing the audit initially found LOST was
  the fleet aggregate the page used to print (total accounts / administrators / profiles / profiles without an
  account, summed over the whole store) - it now sits in the Users and Events column headers (dlUsersTotal /
  dlEventsTotal, summed over ALL devices and never the filtered view), because a summary that quietly disappears
  is worse than a moved button.
- tools/check.js: the HELP-key guard now also collects the navigation tree's help: 'key' strings (112 keys
  checked instead of 95), because renderSubnav turns those into data-help at runtime and a dead one - the removed
  nav.users - was invisible before. Proven by breaking one key: check fails, restoring it makes it green.
- Tests: +10 render assertions in tools/test-views.js (95 PASS) for the column order, the gone page (no nav entry, no
  loader, no poll timer), the still-reachable lu routes, the log under the table, the dialog handlers + Escape, the
  surviving cache and the `modalId` guard, the card markup without the detail row, the Settings fields without a second
  Save button, the empty-store notice and the moved safety disclosures; the two rowOf/picker assertions were reworded for
  the new structure. test-plugin unchanged (869 PASS + 5 SKIP / 108 steps) - no route, handler, engine, agent script or
  data file was touched. Panel inventory regenerated in the same commit (238 ids, 72 help texts, 5 links, 12 panels).
- Docs: README (the Devices section now describes one page for the accounts engine, the dialog, the new column order and
  the Settings fields), SECURITY.md (the local-users scope paragraph names the device list), AGENTS.md (module row, two
  route rows, the nav list, the Details-dialog rule, the rowOf rule, two config-table rows, the device-selection rule
  and this history).
- Version bumped in config.json, package.json and the inventoryscanner.js @version header. Version 5.8.1 -> 5.8.2.


v5.9.0 (this release): issue #12 - manage the local network configuration of a device, in the device list.
- **New module `lib/netsettings.js`, no new page.** Reading is one read-only script per device (Windows
  `Get-NetAdapter`/`Get-NetIPInterface`/`Get-NetIPAddress`/`Get-DnsClientServerAddress`/`Get-NetRoute` plus the
  stored WLAN profiles; Linux `/sys/class/net`, `ip -o addr|route`, resolv.conf/resolvectl and `nmcli`). Changing
  is a DATA-ONLY op list like the local-users engine: setdns, setip, setdhcp, addroute, delroute, addwifi,
  delwifi, connectwifi, disconnectwifi - validated field by field, one unusable op refuses the whole list, â‰¤ 20 ops
  and ONE profile addition per run. Routes `net_status`/`net_list`/`net_get`/`net_apply`, sessions
  `invscanner-net-`, marker `@@INVNET@@`, state `network-settings.json`, log `network-settings.log`, `get_log`
  type `net`, and `netPending` joined the one-runcommands-session-per-agent rule in all nine other engines.
- **This engine can cut its own connection, so it is gated in three layers.** The browser must send the device
  name typed for every connectivity-relevant op AND an explicit risk acknowledgement for address/DHCP/route/
  profile-add changes; the server re-checks both; and the DEVICE re-checks the dangerous case itself - it refuses
  an address change on the interface that carries the default route, and adding or deleting the default route,
  unless the acknowledgement travelled with the run. A stale server-side view therefore cannot orphan a machine.
  Reading can be batched over ticked devices; changing is always one device per run and is never scheduled.
- **No secret is ever read, stored or logged.** Stored WLAN profiles come from the Wlansvc registry XML through a
  four-tag extraction; `netsh wlan export` and `show profile ... key=clear` (both disclose the passphrase) appear
  nowhere in the module and a test asserts that. A new profile's passphrase is typed twice, compared on the
  server, embedded base64 in the one-shot script, and the profile XML is built SERVER-side (`netWifiProfileXml`),
  written into the ACL-protected folder, handed to netsh once and deleted; such a run writes NO device transcript.
  On Linux a passphrase is refused outright - nmcli would carry it as a visible command argument. The log records
  operation kinds, confirmations and counts: never an address, a route, an SSID or a key.
- **`obj.psSafeDirLines` extracted from `obj.psTranscriptLines`** (output byte-identical): the three lines that
  resolve the agent folder or the ACL-protected `%ProgramData%\InventoryScanner` folder, so an engine can write a
  file on the device WITHOUT starting a transcript. `%TEMP%` is never used - a standard user could pre-create a
  file there that a SYSTEM process would then write through.
- **Measured on a real Windows 11 (read-only), which found three defects no test could see:** `Get-NetRoute`
  reports `DestinationPrefix` as ONE string, so `prefixLen` was always null; `Get-DnsClientServerAddress` reports
  `AddressFamily` as a NUMBER (2/23) while `Get-NetIPAddress` reports a string; and `-IncludeHidden` plus the
  loopback/pseudo interfaces returned 14 "adapters" where only 2 are configurable. All three fixed - the listing
  now reports 2 adapters, 4 addresses, 2 DNS entries and 21 routes on that machine, with localized names
  ("Bluetooth-Netzwerkverbindung") byte-exact through the v5.8.1 base64 transport. The cmdlet parameter names of
  all six mutating cmdlets and the four `netsh wlan` syntaxes were verified read-only against the same machine.
  NOT measurable there: the WLAN registry path and the profile add (that device has no wireless adapter) - both
  are implemented from the documented schema and covered by the script-shape tests, and this is stated rather
  than claimed as verified.
- **Three real defects found by the new tests before shipping:** the passphrase was only compared when the
  request's own `key` field was set (the panel deliberately keeps the secret out of the op list, so a mismatching
  pair would have been ignored - `netWifiKeyOf` now derives the NEED from the ops and always validates a key that
  was sent); `addwifi` was missing from the acknowledgement list (a profile that auto-connects can move a device
  to another network); and the interface validator refused REAL Windows aliases because they are localized and can
  contain a star, while the IPv6 validator accepted `fe80:::1`.
- Tests: +1 step / +48 assertions (917 PASS + 6 SKIP / 109 steps): the validation matrix (interfaces, IPv4
  without leading zeros, IPv6 by a real group parser, prefix ranges, SSID/profile charset, PSK range), the op
  whitelist and the whole-list refusal, the risk/ack classes, the passphrase rules, the profile XML (incl.
  escaping and the open-network case), the read-only Windows list script (no mutating cmdlet, no keyMaterial, no
  export, no key=clear), the apply script (no transcript with a key, transcript + marker-before-stop without one,
  the protected folder, the delete-after-use, the device-side ack guards, no reboot), the Linux scripts
  (read-only listing, here-docs, no /tmp file, the passphrase refusal, the non-persistent route note, `sh -n` in
  CI), the PowerShell parser over all three generated scripts, the two new builders inside the v5.8.1 transport
  dictionaries (now 15 PowerShell + 9 shell), the dispatch gates (macOS, offline, busy), a consumed answer stored
  with a localized alias and an Umlaut SSID intact, the state file round trip, an apply run that keeps the last
  listing, the four handler gates (no confirm, wrong confirm, no ack, unknown op), the dispatched profile XML
  decoded back out of the transport, the secrecy of log and state file, the timeout, and the mutual exclusion in
  both directions. +9 render assertions in tools/test-views.js (104 PASS): the sortable Network column with its
  fleet total, the batch read, the log button, the four stored answers behind one Details dialog, the three
  cards, the interface-only picker, the typed-name plus ack flow, the masked and cleared passphrase fields, and
  the honest limits. Panel inventory regenerated (241 ids, 81 help texts, 5 links, 12 panels).
- Docs: README (feature bullet + the Devices paragraph with the two risk classes and the honest limits),
  SECURITY.md (the three-layer threat model, the input-validation list, the defaults table), AGENTS.md (module
  row, four route contracts, the log whitelist incl. the two missing types, the file list, feature 13, the
  safe-folder helper, the device-selection rule, testing counts and this history).
- Version bumped in config.json, package.json and the inventoryscanner.js @version header. Version 5.8.2 -> 5.9.0.

v5.10.0 (this release): issue #13 - manage the scheduled tasks and cron jobs of a device, in the device list.
- **New module `lib/tasksched.js`, no new page.** Reading is one read-only script per device: Windows
  `Get-ScheduledTask` + `Get-ScheduledTaskInfo` (state, first action and its kind, trigger kinds, principal,
  last/next run, last result code, missed runs), Linux `/etc/cron.d`, `/etc/crontab`, both user-crontab spool
  layouts and `systemctl list-timers`. Changing is a DATA-ONLY op list like the other engines: enable, disable,
  delete, run, create, change - validated field by field (`tskSanitizeOp`), one unusable op refuses the whole
  list, at most 20 per run. Routes `tsk_status`/`tsk_list`/`tsk_get`/`tsk_apply`, sessions `invscanner-tsk-`,
  marker `@@INVTSK@@`, state `scheduled-tasks.json`, log `scheduled-tasks.log`, `get_log` type `tasks`, and
  `tskPending` joined the one-runcommands-session-per-agent rule in the ten other engines.
- **This is the one feature that stores a caller-supplied COMMAND, so the containment is explicit.** The command
  never becomes script text: it travels base64 inside the operation blob and is handed to the cmdlets as a
  parameter (`New-ScheduledTaskAction -Execute $invOp.command`) or written into the cron file as a value. It is
  stripped of control characters and capped (300 command / 500 arguments) server-side, and on Linux a bare `%` is
  escaped because cron reads it as a newline. It is NOT written to the plugin log - a command can carry a token -
  so the log names the operation, the task, the actor and the confirmation instead. Triggers come from a closed
  vocabulary (none/logon/startup/daily/weekly/once) with validated times and weekday NUMBERS that the server turns
  into the cmdlet day names, so no schedule expression is ever typed. Linux schedules are five separately
  validated cron columns.
- **Operating-system tasks are taboo.** Anything under `\Microsoft\` is listed and flagged but refused for every
  mutation - once server-side against the stored listing (`tskProtectedTarget`) and again inside the device
  script, because a stale list must not be able to switch off Windows Update. Create/change/delete/run need the
  device name typed, re-checked server-side; enable/disable ask for a plain confirmation. On Linux only
  `/etc/cron.d` is ever written (one file per job, root:root 0644, an existing name refused instead of
  overwritten, the name re-validated on the device so no traversal and no dotted name is possible); disable and
  enable rename to and from `.disabled`, which cron ignores; `/etc/crontab`, the user crontabs and the systemd
  timers stay read-only, and running a cron job on demand is refused with the reason rather than silently
  skipped.
- **No credential is ever handled.** A task runs as SYSTEM, or as a named account registered with an S4U logon -
  the plugin neither asks for nor stores a password, and `ConvertTo-SecureString` / `-Password` do not appear in
  the generated script (asserted). The honest consequence is documented in the panel: such a task cannot access
  network shares. The client transcript is written through `psTranscriptLines` like in every other engine, and
  the answer line still precedes `Stop-Transcript`.
- **Measured on a real Windows 11** by executing the read-only listing (199 tasks in about 2 s), which found four
  defects no server-side test could see: `[string]` on a DateTime renders in the DEVICE LOCALE ("12/01/2026
  07:52:34" - ambiguous for any parser), so timestamps are formatted `yyyy-MM-dd HH:mm` and the pre-2000
  sentinels become empty; 102 triggers landed in a useless `other` bucket because the mapper missed the generic
  `MSFT_TaskTrigger` and the monthly one (measured: those 102 carry no StartBoundary, interval or days at all, so
  they are now reported as `generic` plus whatever the trigger does carry); tasks with a COM-handler or e-mail
  action have no `Execute` property, so the action column was empty - the action KIND is reported instead; and
  the answer did not say how many tasks exist, making the 200-task cap invisible (`total` is now reported). The
  cmdlet names of all six mutating cmdlets were verified read-only on the same machine.
- **Four defects the new tests caught before shipping**, one of them serious: `tskProtectedTarget` compared
  `t.protected` while the stored record field is `isProtected`, so the SERVER-SIDE guard against touching
  operating-system tasks would never have fired (only the device-side re-check would have caught it); the
  Windows task-name validator used an ASCII whitelist and refused real localized names ("Backup nÃ¤chtlich") -
  it is a blacklist now, because the name is data and never script text; an apply run preserved the listing but
  not its `total`; and `run` on Linux was refused as "operation list unusable" instead of with the honest reason.
- UI, in the device list only: a sortable *Tasks* column counting the OWN tasks (with disabled and failed-run
  counts, and the OS tasks only as a total), a fleet total in its header, a "Read scheduled tasks" batch button,
  the log at the bottom of the page, and three cards in the Details dialog - Windows tasks with a client-side
  filter box (a device can have 200 of them), Linux cron jobs marking which are editable, and the read-only
  systemd timers. Row buttons are Run / Disable-Enable / Edit / Delete, where Edit copies the stored values into
  the create-or-update form below (the same pattern as the local-users password form). OS tasks show `protected`
  instead of buttons.
- Tests: +1 step / +48 assertions (965 PASS + 7 SKIP / 110 steps): the validation matrix (names per platform,
  command cleaning and caps, run-as, working directory, the closed trigger vocabulary incl. the weekday-number to
  day-name mapping, cron fields and five-field schedules), the op whitelist and whole-list refusal, the
  confirmation classes, the read-only list script (no mutating cmdlet or schtasks verb, the protected-path
  constant, the total, formatted timestamps, base64), the apply script (command and task name are NOT in the
  script text - they are inside the decoded blob, the OS-task guard, all six cmdlets, no reboot, no password
  handling, transcript with the marker before Stop-Transcript, overwrite refused), the Linux scripts (read-only
  listing, writes only inside /etc/cron.d, the on-device name check, the % escape, the rename-based disable,
  here-docs, no /tmp file, `sh -n` in CI), the PowerShell parser over both Windows scripts, both builders inside
  the v5.8.1 transport dictionaries (now 17 PowerShell + 11 shell), the dispatch gates, an answer stored with an
  Umlaut task name intact plus the total, the state round trip, the status counts (own apart from OS tasks,
  disabled, failed), the four handler gates (no confirm, protected task, wrong name, unknown op), an apply that
  keeps the listing, the Linux run refusal, a Linux create decoded back out of the gzip transport, the log
  secrecy (the command line is absent), the timeout, the mutual exclusion in both directions and the
  tskPending wiring in every other engine. +9 render assertions in tools/test-views.js (113 PASS). Panel
  inventory regenerated (244 ids, 91 help texts, 5 links, 12 panels). A completeness audit against v5.9.0 shows
  nothing lost: 68 -> 72 POST routes, no help key, batch operation or row action removed, all 210 $(id)
  references resolve.
- Docs: README (feature bullet, the Devices paragraph with the two unbendable rules and the Linux scope, the
  privacy bullet on commands not being logged), SECURITY.md (the five-rule threat model, input validation,
  defaults table), AGENTS.md (module row, four route contracts, the log whitelist, the file list, feature 14, the
  device-selection note, testing counts and this history).
- Version bumped in config.json, package.json and the inventoryscanner.js @version header. Version 5.9.0 -> 5.10.0.

v6.0.0 (this release): issue #18 - the device list becomes information, the work moves into a tree dialog per
device and a bulk register for the fleet. The README was cut back to what a human needs and the technical
detail moved into this file, SECURITY.md and CONTRIBUTING.md.
- **Devices > Device list is information now.** The bulk button bar, the tick column, the per-row action cells
  (Software updates / OS / Troubleshoot-restart buttons), the inline admin-password form, the fleet OS buttons
  and the four log blocks at the bottom of the page are gone. What is left: the sortable columns (Device, Group,
  Online, OS, Findings, License, Users, Events, Network, Tasks, Software updates, OS state) with fleet totals in
  four headers, the client-side filter, the upgrade-reference line, and ONE `Manage` button per row.
- **The Manage dialog is a tree** (`#invModal`, `.mtwrap` = tree + one pane): 7 groups / 18 branches - This
  device (Overview, Findings, Installed programs, Logs of this device), Updates & restart (Software updates, OS
  updates & upgrade, Windows Update repair, Restart & user notice, PC reset), Accounts (Local users & profiles),
  Network (Interfaces/addresses/DNS, Routes, WLAN profiles), Scheduled work (Scheduled tasks, Cron jobs, systemd
  timers), Licenses, Diagnostics (Logs & events). Exactly one group and one branch are open at a time, as the
  issue asked, so the branch being worked on gets the width. The five stored answers behind it are fetched in one
  `Promise.all` and cached (`dlApp.details[id]`), so switching branches costs nothing. A branch that does not
  apply to the device is LISTED anyway, marked `n/a`, and explains why when opened - a missing entry reads like a
  bug, an explained one reads like a fact.
- **The PC reset register is gone** (`views/partials/panels/reset.handlebars` deleted, its nav entry, title and
  loader with it) without losing anything: `drCheckText`/`drLastText`/`drProbe`/`drReset` stay the single
  definition in `js/reset.handlebars`, the branch renders from the `reset` block `dev_details` already carries
  (probe facts, allowed modes, last reset - so opening it costs no request), and the BitLocker state for the
  clean-reset confirmation is read from the dialog data when `dr_status` was never loaded (`drBitlockerOf`).
  `loadDrStatus` no longer renders a table and its poll is guarded by `currentSub === 'devicelist'`.
- **New register Devices > Bulk operations** (`panels/bulk.handlebars`, `js/bulk.handlebars`): every option that
  can run on several devices, as a tree in the SAME group order as the dialog - Updates & restart (winget with a
  dry-run switch, OS updates, OS upgrade with its scope plus the three fleet-wide runs, Windows Update repair),
  Accounts (read accounts, set one administrator password), Network, Scheduled work, Licenses, Diagnostics (read
  logs & events), Asset management. Opening an option shows its explanation, its own controls, the picker and one
  Run button. All eleven former batch operations are reachable, and the routes they call are unchanged.
- **The location/device picker exists ONCE now** (`js/devpicker.handlebars`: `dpLoad`, `dpRender`, `dpSelection`,
  `dpUpdateInfo`, `dpBind`, `dpInvalidate`), used by Software > Deployment and by Bulk operations, as the issue
  asked. It caches and coalesces `sw_devices` + `get_locations`, expands a ticked location into its device ids
  (most routes take node ids only), reports online/offline separately, and gained the "select every device listed
  here" box that the old device list had - scoped to what the open option can use. Deployment keeps
  `omit: false` (an unusable device stays visible and disabled, with the reason); the bulk register uses
  `omit: true`, which is exactly the issue's "if an option does not apply to a device, omit that device".
- **Messaging had to move with the actions.** `#dlMsg`/`#osMsg` now live in the shell (`#globalMsgs`), because an
  OS action can be started from the bulk register while the device list is not the visible panel; `showMsg`
  tolerates a missing element and repeats into the toast while a dialog is open (a page strip is behind the
  overlay), and `dlSay` writes into the dialog's own strip. The Logs & events register keeps its fleet search,
  correlation and notice - it is a query tool, not a bulk operation.
- **Two new guards, both born from a defect this restructure actually had.** (1) `tools/check.js` now fails when
  the composed panel script CALLS a function that is not defined in it or a browser global - it caught
  `nav.handlebars` still closing the dialog through the v5.8.2 name `dlCloseDetails` after the rename to
  `dlCloseManage`, which would have left a dialog open when switching registers. The scanner strips comments,
  string and regex literals before it scans - the naive first version desynchronised on a quote inside a regex
  literal and reported 150 phantom names). (2) `tools/test-views.js` fails when an element the script
  binds a listener to does not exist in the rendered page - the bindings run at load time, so one removed id
  kills the whole panel before any button works (64 bindings checked). test-views also names all 45 per-device
  actions and all 11 bulk operations and demands every one is still reachable.
- **Completeness audit against v5.10.0** (the issue's CAVE): 72 -> 72 POST routes called by the panel, every
  former `data-op` reappears as a bulk tree key, the three `data-dract` actions of the reset table reappear as
  `drprobe`/`drkeep`/`drclean`, and every removed help key has a named replacement (20 removed, 43 added: the
  `dl.*` bulk keys became `bk.*`, the page-bottom log buttons became the `br.devlogs` branch which reaches all
  twelve log types, `dl.details` became `dl.manage`, `nav.reset` became `nav.bulk` + `br.reset`). The one
  capability that had no replacement - "select all" - was added to the shared picker. Also fixed on the way: a
  hardcoded panel file name in the upgrade test (`panels/reset.handlebars`) crashed the step with ENOENT once
  that panel was retired; it now picks whichever panel partial exists.
- Tests: check 287 PASS (the new undefined-call guard included), test-plugin unchanged at 965 PASS + 7 SKIP /
  110 steps (no route, handler, engine, agent script or data shape moved - this release is panel structure),
  test-views 126 PASS (+13 for the tree, the n/a branches, the bulk register, the shared picker and its two
  modes, the eleven bulk operations, the 45 dialog actions, the reset routes behind the deleted register, the
  twelve logs, the global message strip, the binding-target guard and select-all). Panel inventory regenerated
  (232 ids, 110 help texts, 5 links, 12 panels - the id diff is exactly the removed bulk bar, tick column,
  password form and log blocks, plus the new tree and bulk elements).
- Docs: the README was rewritten for a human reader - what the plugin is for, what each of the five sections
  does, installation, the three reference tables, the reboot promise, the privacy promises in short, and
  pointers into AGENTS.md / SECURITY.md / CONTRIBUTING.md for everything technical (it had grown to 525 lines of
  mechanism). AGENTS.md gained the "Structure since v6.0.0" section above, the corrected nav list and bullets,
  feature 15 and this history. SECURITY.md is unchanged in substance: no engine, gate or data flow moved - the
  typed-name confirmations, the risk acknowledgements, the OS-task and `\Microsoft\` rules, the secret handling
  and the read-only guarantees are the same code, only reached from a tree instead of a row.
- **New tool `tools/test-panel.js`, wired into `npm test` (69 assertions).** It executes the composed panel script in
  Node's `vm` against a DOM stub that only knows the element ids the markup really provides, then calls the tree
  and branch renderers with mock answers shaped like the engines' real ones. It is the only check that can see a
  load-time TypeError (one removed id kills the whole panel before any button works) or a branch that reads a
  field the engine never sends (which only fails when an admin opens exactly that branch). It renders all 18
  branches for a Windows AND a Linux device, verifies that a non-applicable branch still renders and explains
  itself, that only one branch pane is in the DOM at a time, that the PC reset branch shows the stored probe plus
  both reset buttons, that the log branch offers all twelve logs, that an operating-system task is marked
  protected instead of getting buttons, and that the shared picker omits unusable devices in bulk mode while
  showing them disabled in deploy mode and expands a ticked location into node ids. No dependencies, no network,
  no files written.
- Also repaired in this release: `SECURITY.md` had been published QUADRUPLED in v5.10.0 (1196 lines, four copies of
  every section, byte-identical on main). The cause was a patch script using `String.replace` with a string
  replacement whose text contained `$` + backtick (inside a `^[A-Za-z0-9_-]+$` regex) - JavaScript reads that as
  "insert everything before the match", so each edit doubled the file. The file was rebuilt from the clean v5.9.0
  copy with the three v5.10.0 additions re-applied (368 lines), and every doc patch script now uses a function
  replacer. No plugin code was affected.
- Version bumped in config.json, package.json and the inventoryscanner.js @version header. Version 5.10.0 -> 6.0.0.
v6.1.0 (this release): issue #15 - manage the startup programs of a device, in the Manage dialog.
- **New module `lib/startup.js`, no new page.** Reading is one read-only script per device: Windows the machine
  Run key, its 32-bit `WOW6432Node` twin, both RunOnce keys, the all-users Startup folder and the same four places
  of every LOADED user hive (`Registry::HKEY_USERS\<SID>`, resolved through ProfileList, a hive is NEVER mounted),
  each entry with the enabled/disabled state Windows keeps in `Explorer\StartupApproved`; Linux the XDG autostart
  `.desktop` files - a user's own `~/.config/autostart` as editable, `/etc/xdg/autostart` as read-only because
  those files belong to a package and a distribution update would silently undo a change. Changing is a DATA-ONLY
  op list with the REVERSIBLE PAIR ONLY: enable and disable. Routes `sta_status`/`sta_list`/`sta_get`/
  `sta_apply`, sessions `invscanner-sta-`, marker `@@INVSTA@@`, state `startup-programs.json`, log
  `startup-programs.log`, `get_log` type `startup`, and `staPending` joined the one-runcommands-session-per-agent
  rule in the twelve other engines.
- **The change is written the way Windows writes it, so two views cannot disagree.** Disabling sets the 12-byte
  `StartupApproved` value (byte 0 = 3 plus the FILETIME of the change), enabling sets byte 0 = 2 with a zeroed
  FILETIME - exactly what Task Manager does, which is also why the change is reversible and why there is NO
  delete (a vendor entry this plugin removed could not be restored) and NO create (a program that should start at
  logon is a scheduled task with an at-logon trigger, and the Scheduled tasks branch already does that). On Linux
  the same pair sets or removes `Hidden=true` in the `.desktop` file, the standard mechanism.
- **Measured on a real Windows 11 (build 26300) by executing the generated scripts, which found four defects no
  server-side test could see.** (1) A THIRD state byte exists: the HKLM `SecurityHealth` entry carries `0x04`, and
  its process (`SecurityHealthSystray.exe`) really ran at logon - so `0x04` is enabled, the rule stays "only `0x03`
  is disabled", and any other byte is reported together with its raw value instead of being guessed away. (2) A
  32-bit Run entry keeps its state in `StartupApproved\Run32`, not in `Run`: the old script read `Run` for
  everything, so a disabled 32-bit entry would have been reported as enabled and disabling one would have written
  a value Windows ignores - a silent no-op that looks like success. The listing now DISCOVERS which subkey holds
  the value, reports it (`appr`) and the mutation writes back to exactly that one. (3) The per-user 32-bit Run key
  was not read at all. (4) The apply script started its transcript AFTER doing the work. The full round trip was
  proven with a throw-away HKCU entry created for the test and removed again: list -> state -1 (no approval value,
  reported enabled) -> disable -> byte 0 = 3 with a FILETIME -> listing reports disabled -> enable -> byte 0 = 2
  with the FILETIME zeroed. The device-side refusals were proven the same way: an unknown Run entry, an unknown
  Startup-folder item, a RunOnce entry, an unloaded hive, and a machine-scope write without admin rights (which
  answered with the localized Windows error and changed nothing - the value kept its measured byte 4).
- **Three defects the new tests and the review caught before shipping.** (1) A Linux operation was IMPOSSIBLE: the
  validator demanded a Windows SID in the owner field while the Linux scripts address an entry by the account NAME
  that owns the autostart directory - `staValidOwner`/`staValidUser` now validate per platform (the `useradd`
  charset, the same rule `lib/localusers.js` uses), and the home directory is still re-derived from that name ON
  the device, so no path comes from the browser. (2) The Linux entry kind is `desktop`, which the old whitelist
  (`run`/`runonce`/`folder`) refused - the kind whitelist is per platform now. (3) The Linux rewrite used a
  temporary file plus `mv`: the agent runs as root, so the user's own autostart file would have ended up owned by
  root and the user could no longer edit it. It is rewritten through a redirect now, which truncates in place and
  keeps owner, group and mode. The file-name gate is a BLACKLIST (path separators, leading dot, the three
  shell-dangerous characters) and deliberately not an ASCII whitelist - a real desktop file can be named
  `Wetterübersicht.desktop`, the same lesson the task-name validator learned in v5.10.0.
- **Nothing is written to a place a previous read did not report.** `staUnknownTarget` refuses an operation whose
  entry is not in the stored listing - comparing name, kind, owner AND bitness, because the same name can exist in
  the 64-bit and the 32-bit Run key and those are two different entries with two different approval subkeys. The
  device then re-checks that the Run value or the shortcut file really exists, so a stale server view cannot
  invent a `StartupApproved` value for nothing. No typed device name is asked for: nothing is destroyed and every
  change is one click back.
- **Secrecy and honesty:** a startup command line can carry a path or an account name, so the plugin log records
  the operation, the entry name, the actor and counts - never a command line, and a listing logs counts only (no
  entry names at all). Console-channel answers of this engine are buffered for the marker but NOT mirrored into
  the log, like the syslog, network and task engines. An unloaded profile is counted and reported
  (`skippedUsers`), so "this user has no startup entries" can never be confused with "this user was not logged
  on". No switch, no interval, no sweep - nothing runs automatically, and there is no fleet mutation: reading can
  be batched, changing is always one device.
- UI, in the device list only: a sortable *Startup* column (entries, how many are disabled, profiles read and not
  read) with a fleet total in its header, one *Startup programs* branch in the Manage dialog (group renamed to
  "Startup & scheduled work", 7 groups / 19 branches now) with a client-side filter box, the entry table (what it
  starts, where it lives, its state, one Enable or Disable button), the outcome of the last change, a
  "Read startup programs" option in Bulk operations, and the log in the device's log branch (thirteen logs now).
- Tests: +1 step / +47 assertions (1012 PASS + 8 SKIP / 111 steps): the validation matrix (names per platform
  including the Umlaut case, Windows SID vs Linux account name, the op whitelist with no delete and no create, the
  per-platform kind whitelist, the RunOnce refusal, the Linux "must belong to a user" rule, the approval-subkey
  vocabulary, the whole-list refusal and the cap), the read-only Windows list script (no write, no hive mount, no
  transcript, every startup place, the discovered approval subkey, the entry and profile caps, base64), the apply
  script (only the StartupApproved byte, 12 bytes with the FILETIME, the same subkey the listing found, the
  existence re-checks, the RunOnce and unloaded-hive refusals, no reboot, the names base64-embedded, the
  transcript before the work, the marker before Stop-Transcript), both Linux scripts (read-only listing, writes
  only `Hidden=true` inside a user's own directory, the on-device name re-validation, no temp file and no `mv`,
  `sh -n` in CI), the PowerShell parser over both Windows scripts, the dispatch gates (macOS, offline, busy, the
  same device twice), an answer stored with the measured state bytes, the approval subkey and the Umlaut intact,
  an unknown approval subkey dropped, the state file round trip, `sta_status` counts, `sta_get` without device
  traffic, the four apply refusals (unknown op, unlisted entry, RunOnce, wrong bitness), an apply that keeps the
  listing, the Linux dispatch on type 3, the log's secrecy, the timeout, the mutual exclusion in both directions
  and the `staPending` wiring in every other engine. +10 render assertions in tools/test-views.js (136 PASS) and
  +12 in tools/test-panel.js (81 PASS). Panel inventory regenerated (233 ids, 116 help texts, 5 links, 12 panels).
- Docs: README (feature bullet + the Devices paragraph), SECURITY.md (the threat model of the reversible pair, the
  never-mounted hive, the input validation and the defaults table), AGENTS.md (module row, four route contracts,
  the log whitelist, the file list, feature 16, the panel-structure counts, the device-selection note and this
  history).
- Version bumped in config.json, package.json and the inventoryscanner.js @version header. Version 6.0.0 -> 6.1.0.
v6.2.0 (this release): issue #16 - manage the services of a device, in the Manage dialog.
- **New module `lib/services.js`, no new page.** Reading is one read-only script per device: Windows
  `Win32_Service` (name, display name, state, start mode plus the delayed-automatic flag, account, binary path,
  description, pid, exit code, dependent count), Linux the systemd service units from `systemctl list-units`
  joined with `list-unit-files` (runtime state, enablement, description, and whether the unit file is the
  administrator's own). Changing is a DATA-ONLY op list: start, stop, restart, enable, disable, change, create -
  **no delete**. Routes `svc_status`/`svc_list`/`svc_get`/`svc_apply`, sessions `invscanner-svc-`, marker
  `@@INVSVC@@`, state `services.json`, log `services.log`, `get_log` type `services`, and `svcPending`
  joined the one-runcommands-session-per-agent rule in the thirteen other engines.
- **This is the first engine that can stop a machine from doing its job, so the agent's own service is taboo.**
  The device script walks its OWN process ancestry (up to eight hops) and refuses stop/restart/disable/change for
  any service whose process id is in that chain OR whose binary matches an ancestor's executable path; the server
  refuses the same operation from the stored listing before it is sent. Both detection rules were measured against
  the real `Mesh Agent` service on the audit machine, which found a defect in the first implementation: a service
  `PathName` is quoted AND carries a trailing space (`"C:\Program Files\Mesh Agent\MeshAgent.exe" `, measured),
  so comparing it by splitting on the first space truncated an unquoted path to `C:\Program` and the guard would
  never have fired. The comparison now normalizes quotes, arguments and case, and both rules were proven to flag
  the real service (by process id and by executable path) while flagging nothing on a shell that is not running
  under the agent.
- **Measured on a real Windows 11 (build 26300), which settled four design questions with facts.** (1) 303 services
  in 1.8 s through `Win32_Service`; `Get-Service` was rejected as the source because reading its `StartType`
  THREW for one service (`McmSvc`) as a standard user, which would have dropped that row. (2) Four services
  report `StartMode = Unknown` with an empty path (LSM, McmSvc, NetSetupSvc, PlutonQcService) - their
  configuration is not readable, so they are listed, flagged and never changed (except a plain start, which changes
  no configuration). (3) Delayed automatic start is a separate flag (25 services) that `Set-Service -StartupType`
  CANNOT express, so that value goes through `sc.exe config <name> start= delayed-auto` - and `sc.exe` was
  measured to REJECT option and value in one argv (`'start= disabled'` -> "invalid field start=", exit 1639) while
  accepting them as separate argv elements (exit 1060 for a nonexistent service, i.e. the syntax parsed). Every
  sc.exe argument is therefore its own argv element, which is also what makes injection impossible. (4) Kernel
  drivers live in a different class (`Win32_SystemDriver`, 416 rows, Boot/System start types) and are NOT listed:
  switching one off can make the machine unbootable and the issue asks for services. 228 localized German
  descriptions round-tripped byte-exact through the base64 transport.
- **The whole refusal chain was then executed on that machine**, which is safe by construction because this account
  is not an administrator - every real change is impossible, so only the guards and the honest error reporting could
  be observed: an unknown service ("no such service on this device"), a create for an existing name ("a service with
  that name already exists"), the unreadable-configuration rule ("the configuration of this service is not
  readable"), the agent's own service with the real MeshAgent path injected as an ancestor ("that is the service
  which runs this agent - stopping or changing it would cut the only way back"), and a real stop of the print
  spooler, which answered with the localized Windows access-denied error, `ok: false` and left the service
  Running. A sixth case pinned that `start` is NOT blocked by the unreadable-configuration rule.
- **Two defects the new tests caught before shipping.** (1) A quoted Windows binary path - the normal form, and the
  form the Edit button copies out of the stored listing - was refused by the path validator, so *Edit then Update*
  would have failed for almost every service; the drive-letter check now looks inside one pair of quotes. (2) The
  exit code 1077 (ERROR_SERVICE_NEVER_STARTED, "no attempts to start the service have been made since the last
  boot") was rendered on every stopped row, which is pure noise on a machine where 176 of 303 services are stopped;
  it is now suppressed, and a real failure code is shown in decimal and hex.
- **No delete, and no credential.** A service registration carries a binary path, an account, dependencies and
  recovery actions that a listing does not fully capture, so a deleted service could not be restored from here -
  `disable` is the reversible answer, and `delete` is not in the whitelist (asserted). A new service is created
  to run as LocalSystem; `-Credential`, `ConvertTo-SecureString` and `sc.exe password=`/`obj=` do not appear
  in the generated script (asserted), and changing the logon account is not offered - the pane says so instead of
  leaving a gap to guess about. Stop/restart/disable/change/create need the device name typed (re-checked
  server-side); start and enable need a plain confirmation. On Linux a unit file is written ONLY into
  `/etc/systemd/system` (a package unit is refused for `change` with the reason), the name is re-validated on
  the device, `mask` is not offered, and the agent's own unit comes from `/proc/self/cgroup`.
- UI, in the device list only: a sortable *Services* column whose red number counts the services that SHOULD run
  but do not (Windows automatic-and-stopped, Linux failed) with a fleet total in its header, a new *Services* group
  in the Manage dialog with two branches (Windows services, systemd units - 8 groups / 21 branches now, seven stored
  answers in one `Promise.all`), a client-side filter box because a device has 300 services, one create-or-change
  form per branch (Edit copies the stored values into it, the local-users pattern), a "Read services" option in Bulk
  operations, and the log in the device's log branch (fourteen logs now).
- Tests: +1 step / +52 assertions (1064 PASS + 9 SKIP / 112 steps): the validation matrix (names per platform
  including the measured "Mesh Agent" and the unit-file charset, text cleaning and caps, absolute-path rules for
  both platforms including the quoted Windows form, the op whitelist with no delete, enable/disable start-type
  rules, create-needs-a-path, change-must-change-something, dependency validation and cap, the whole-list refusal
  and the cap, the confirmation classes), the read-only Windows list script (no mutating cmdlet or sc.exe verb, no
  registry write, no reboot, Win32_Service and no kernel driver, the ancestry walk and its normalization, the
  caps, base64), the apply script (every cmdlet, delayed-auto through sc.exe with separate argv elements and the
  one-argv form absent, no delete anywhere, no reboot, all four device-side refusals, no credential, the names
  base64-embedded and absent from the script text, the transcript before the work, the marker before
  Stop-Transcript, the dependent-services note), both Linux scripts (read-only listing over two systemctl calls
  with here-docs and no temp file, writes only inside /etc/systemd/system, daemon-reload, the on-device name
  re-validation, the package-unit refusal, no mask, no delete, the unit file written field by field with chmod
  0644, sh -n in CI), the PowerShell parser over both Windows scripts, the dispatch gates, an answer stored with
  the agent flag, the unreadable-config flag, the delayed flag and the Umlaut description intact, the state-file
  round trip, the status counts including "should run but does not", the seven handler gates (no confirm, wrong
  confirm, delete, unlisted service, existing name for create, the agent's own service, an unreadable
  configuration), start without a typed name, the busy refusal, an apply that keeps the listing, the Linux
  dispatches on type 3, the log's secrecy, the timeout, the mutual exclusion in both directions, the svcPending
  wiring in every other engine and the no-automation policy guard. +10 render assertions in tools/test-views.js
  (146 PASS) and +20 in tools/test-panel.js (101 PASS). Panel inventory regenerated (234 ids, 123 help texts,
  5 links, 12 panels). A completeness audit against v6.1.0 shows nothing lost: 75 -> 79 POST routes, 181 -> 199
  help keys, 47 -> 56 dialog actions, 221 -> 222 static ids.
- Docs: README (feature bullet, the two panel rows, the privacy bullet and the "nothing runs by itself" promise),
  SECURITY.md (the eight-rule threat model, the input-validation list, the defaults table), AGENTS.md (module row,
  four route contracts, the log whitelist, the file list, feature 17, the panel-structure counts, the
  device-selection note and this history). No settings key was added: the engine has nothing to configure.
- Version bumped in config.json, package.json and the inventoryscanner.js @version header. Version 6.1.0 -> 6.2.0.
v6.3.0 (this release): issue #17 - manage the shared folders of a device, in the Manage dialog.
- **New module `lib/shares.js`, no new page.** Reading is one read-only script per device: Windows `Get-SmbShare`
  (with `Win32_Share` as the fallback) plus its `SecurityDescriptor` parsed by `RawSecurityDescriptor`, the folder's
  own NTFS ACL via `Get-Acl`, whether the folder still exists, `Get-SmbOpenFile` for who has files open, and the
  persisted network drives of every LOADED hive (`Registry::HKEY_USERS\<sid>\Network` - a hive is never mounted);
  Linux the Samba sections from `testparm -s` (the RUNNING configuration, so a registry backend is read correctly
  too) and the NFS exports from `exportfs -v` with `/var/lib/nfs/etab` as the fallback. Changing is a DATA-ONLY op
  list: create, change, delete, grant, revoke, block, unblock. Routes `sh_status`/`sh_list`/`sh_get`/`sh_apply`,
  sessions `invscanner-sh-`, marker `@@INVSHR@@`, state `shared-folders.json`, log `shared-folders.log`, `get_log`
  type `shares`, and `shPending` joined the one-runcommands-session-per-agent rule in the fourteen other engines.
- **The scope is exactly the answer the issue got: share permissions are writable, NTFS permissions are
  read-only.** The folder ACL is read and shown beside the share ACL - what an account can really reach is the
  tighter of the two, so showing only one of them would be misleading - but no script this engine builds contains
  `Set-Acl`, `icacls`, `setfacl` or a recursive `chmod`/`chown` (asserted). Delete IS offered here, unlike
  services: a share is its name, folder, description and permission entries, all captured by one read, so the run
  reports exactly what to create again to undo it, and neither the folder nor a file in it is touched.
- **Identity is always the SID, and that rule was measured, not assumed.** On one German domain member the
  name->SID direction took 42 s for `Everyone` and then FAILED, and 21 s for `BUILTIN\Administrators`, while
  SID->name answers in 0-8 ms; `Get-SmbShareAccess` answers `BUILTIN\Administrators` for one share and the
  localized `Jeder` for another on the SAME machine, so a name-keyed button could act on the wrong account.
  Nothing in the module ever resolves a name to a SID (asserted over the whole `lib/` tree): a mutation carries
  the SID the listing reported, and a name an admin types goes to the cmdlet as one value.
- **Executing the generated listing on a real Windows 11 (build 26300) found four defects no server-side test
  could see.** (1) EVERY share reported zero permissions: the loop variable `$invState` (the share state) silently
  overwrote the name-lookup cache of the same name, so the lookup threw on a string and the inner `catch`
  swallowed it - the v6.1.0 variable-collision pitfall, in this engine's own code. The cache is `$invCache` now,
  and the listing answers 5 shares with their ACEs, masks and localized names in 1.2 s. (2) With the lookups
  actually running, the same listing took 44 s: one `S-1-15-3-65536-...` app-container SID cost 42 s and then
  threw, so `shSidNeverTranslate` now skips the two SID families that are never accounts (app containers with a
  SID history, integrity labels) and the well-known table is consulted for the rest - back to 1.2 s. (3) Five
  entries of that table were wrong (`S-1-5-2` is NETWORK, not Anonymous; `S-1-5-3` is BATCH, not Creator server;
  `S-1-5-9` are the Enterprise Domain Controllers; `S-1-5-10` is SELF; creator SIDs live under `S-1-3`), found by
  translating 46 SIDs one by one and timing each. (4) `S-1-5-2` was in the "open to everyone" list, which would
  have flagged every ordinary file server as exposed: an authenticated network logon is a WIDE grant, not an open
  one, and the two lists now generate the PowerShell rules so script and server cannot disagree.
- **The whole refusal chain was then executed on that machine**, which is safe by construction because this
  account is not an administrator: nine operations across six `*-SmbShare*` cmdlets, all bound with `-WhatIf`,
  answered `wroteNothing=true` and `changedShares=[]`. The structural refusals (built-in share, clustered share,
  existing name, missing folder, unknown share, identity with no entry) all fired, and only the operations that
  really would have written answered with the honest rights message - because the rights check sits AT the write
  (`$invMustWrite` on Windows, `inv_must_write` on Linux) instead of in front of the guards. The listing reports
  `admin`/`runAs` (measured: `IsInRole(Administrator)` costs 110 ms, and `SecurityOperator` THROWS on a machine
  without that right, so it is never asked), and the panel says it in the column and in the branch header instead
  of letting eight buttons answer "access denied".
- **Three Linux defects fixed before shipping.** (1) The NFS loop piped into `while read`, i.e. into a subshell,
  so every export it collected was thrown away when the loop ended - the v5.8.0 syslog lesson, repeated here; it
  reads a here-doc now (`done <<INVNFS`). (2) Neither Linux provider reported whether its directory still exists,
  so the panel's "folder missing" rule marked EVERY Samba share and export as broken; both now report
  `pathExists`. (3) `shValidClient` refused `[10.0.0.0/255.255.255.0]`, the dotted-mask form `/etc/exports`
  documents; it accepts a prefix length or a dotted mask now. Samba stays read-only on purpose - both `net conf`
  and a text edit rewrite the administrator's `smb.conf` and drop its comments - and an NFS export is written only
  as `/etc/exports.d/invscanner-<name>.exports` (root:root 0644, name re-validated on the device, `exportfs -r`
  after a change), never into `/etc/exports` itself.
- **Consent and secrets:** create, change, delete and grant need the device name typed (re-checked server-side),
  because they put a folder on the network, take one off it or widen an access; revoke, block and unblock narrow
  access and ask for a plain confirmation. An NFS export has no deny entry, so `block`/`unblock` are refused on
  Linux instead of being silently dropped. No credential is ever handled - a mapped drive is READ from the loaded
  hives and its saved account name is shown, but no password is asked for, stored or sent. The log names the
  operation, the share, the actor and the confirmation: never a folder path, an account name, a SID or a
  description, because a share name can be a person's home folder.
- UI, in the device list only: a sortable *Shares* column whose red number counts the shares open to
  Everyone/Anonymous/Guests and those whose folder is gone, with a fleet total and a `no admin rights` hint; a new
  *Shared folders* group in the Manage dialog with two branches (Windows file shares, Samba & NFS - 9 groups / 23
  branches now, eight stored answers in one `Promise.all`); a client-side filter; the create-or-change form with
  its permission list (Edit copies the stored values into it, the local-users pattern); a "Read shared folders"
  option in Bulk operations; and the log in the device's log branch (fifteen logs now). 22 new help keys.
- Tests: +1 step / +66 assertions (1130 PASS + 10 SKIP / 113 steps): the validation matrix (share names per
  platform incl. the trailing-`$` rule, absolute local paths and the UNC refusal, identity blacklist vs SID form,
  NFS client forms incl. the dotted mask, the closed right/caching/enumeration vocabularies, create-needs-a-
  permission, change-cannot-move-a-share, the Linux client rules, the whole-list refusal and the cap, the
  confirmation classes), the measured SID facts (`S-1-5-2` is not an open identity, the corrected table entries,
  the never-translated families, the derived timeout), the read-only Windows list script (no mutating cmdlet, no
  ACL write, no registry write, no reboot, no hive mount, SID->name only, the budget, the derived exposure rules,
  the admin/runAs report), the apply script (all seven cmdlets with `-Force`, the four gated write sites, every
  device-side refusal, the delete undo note, no folder removal, base64 blob with names and SIDs absent from the
  script text, transcript before the work, marker before Stop-Transcript, no ACL write outside the plugin's own
  transcript folder), both Linux scripts (read-only listing over testparm/exportfs with here-docs and no temp
  file, `pathExists` for both providers, writes only inside /etc/exports.d, the Samba and foreign-export
  refusals, the root gate at the write, no reboot), the PowerShell parser over both Windows scripts, the dispatch
  gates (macOS, offline, busy), an answer stored with the localized names, the masks, the exposure flags, the
  missing folder, the mapped drive and the admin flag intact, the state-file round trip, `sh_status` counts
  (open/wide/broken/readOnly/maps/admin), `sh_get` without device traffic, the six apply refusals (built-in,
  unlisted, existing name, no confirm, wrong confirm, Samba), an apply that keeps the listing, the Linux
  dispatch on type 3, the timeout, the log's secrecy, the mutual exclusion in both directions, the `shPending`
  wiring in every other engine and the no-automation policy guard. +11 render assertions in tools/test-views.js
  (157 PASS) and +22 in tools/test-panel.js (123 PASS). Panel inventory regenerated (235 ids, 137 help texts,
  5 links, 12 panels). A completeness audit against v6.2.0 shows nothing lost and everything added: 79 -> 83
  POST routes, 198 -> 220 help keys, 56 -> 68 dialog actions (test-views checks 69, counting the exclude/include
  ternary as two), 13 -> 14 bulk options, 14 -> 15 device logs, 234 -> 235 static ids.
- **A testing trap worth remembering:** the new step declared a helper variable AFTER its first use, so `var`
  hoisting made it `undefined` and `.indexOf` threw - inside the callback chain of the PREVIOUS step, which was
  still open. The exception unwound into that step's route `try/catch`, which answered a second time and replayed
  its own assertions with mutated state: seven services failures, a "responded 2x" and a runner watchdog, none of
  them pointing at the real cause. A step's synchronous part runs inside the previous step's last callback, so a
  throw there is reported as somebody else's failure - the temporary stack print in the catching handler is what
  found it.
- Docs: README (feature bullet, the two panel rows, the SID/NTFS privacy bullet), SECURITY.md (the ten-rule
  threat model with every measurement, the input-validation list, the defaults table), AGENTS.md (module row,
  four route contracts, the log whitelist, the file list, feature 18, the panel-structure counts, the
  device-selection note and this history). No settings key was added: the engine has nothing to configure.
- Version bumped in config.json, package.json and the inventoryscanner.js @version header. Version 6.2.0 -> 6.3.0.
v6.3.1 (this release): two defects in the v6.3.0 Linux share script, found by CI's `sh -n` - and the guard that
makes them visible on a machine without a POSIX shell.
- **The Linux apply script did not parse at all.** The per-operation guard `if [ -z "$inv_err" ]; then` had no
  closing `fi`, so every Linux mutation (create, change, delete, grant, revoke of an NFS export) failed with a
  shell syntax error before it reached a single `if`. Nothing was ever written - the failure was total, not
  partial - and it was invisible locally: the PowerShell parser cannot see shell syntax, and `sh -n` SKIPs on a
  Windows dev machine, so only the CI runner reported it. The `fi` is there now.
- **The early root gate defeated the design it was supposed to implement.** The loop began with "if this agent is
  not root, set the error", which meant a non-root run answered the rights message for EVERY operation and never
  reached the structural refusals - the opposite of the Windows script, where the gate sits at the write
  (`$invMustWrite`) so a run without rights still learns that a name is not a share, that a Samba section is not
  writable, or that an export belongs to another file. The early gate is removed; `inv_must_write` at the five
  write statements is the only root check left, which is what SECURITY.md and the v6.3.0 notes describe.
- **New guard, and it was proven to fail when it should:** `shShellBalanced(src)` in tools/test-plugin.js scans a
  generated shell script with the quote state carried ACROSS lines (the syslog script opens a double quote on one
  line and closes it on the next, which a per-line scanner misreads as an unterminated quote), skips here-doc
  bodies as data, and then demands that every `if`/`case`/`while`/`for` is closed by the right keyword in the
  right order. It runs over both shares scripts on every platform, so a missing `fi` is caught on a Windows dev
  machine instead of in CI. Verified by removing the `fi` again: the assertion fails naming the script, the
  unclosed block and its line. `sh -n` in CI stays the authority for every engine's scripts; this is the local
  stand-in for the two new ones.
- Tests: +1 assertion (1131 PASS + 10 SKIP / 113 steps). Nothing else changed - no route, handler, data shape or
  Windows script was touched.
- Version bumped in config.json, package.json and the inventoryscanner.js @version header. Version 6.3.0 -> 6.3.1
  (a server that already installed 6.3.0 must see a NEW version, or the update check would keep serving it the
  script that does not parse).
v6.4.0 (this release): issue #20 - manage the group policies of a Windows device, per device AND in bulk.
- **New module `lib/grouppolicy.js`, no new page.** Windows only, like the PC reset and the Windows Update
  troubleshooter - Linux has no group policy, and both branches are listed for a Linux device with that reason.
  Reading is one read-only script per device: every value under the two group-policy roots of HKLM and HKCU with
  its registry kind, joined to the policy definition of THAT device which declares it, plus the local
  `Registry.pol`/`gpt.ini`, the domain membership and the last policy processing from the event log. Two slow
  runs are separate kinds with their own ten-minute watchdog: the RSOP read (`gpresult /x /scope:computer`) and
  `gpupdate /force`. Changing is a DATA-ONLY op list with **set and remove only**. Routes `gp_status`/`gp_list`/
  `gp_get`/`gp_admx`/`gp_gpo`/`gp_apply`/`gp_update`/`gp_bulk_apply`/`gp_bulk_update`, sessions `invscanner-gp-`,
  marker `@@INVGP@@`, state `group-policies.json`, log `group-policies.log`, `get_log` type `policies`, and
  `gpPending` joined the one-runcommands-session-per-agent rule in the fifteen other engines.
- **The scope came from a question, and the answer widened it.** The maintainer manages home-office machines
  without domain access, so setting a local policy value had to work per device AND in bulk. This is therefore
  the first engine whose MUTATION can be batched - as ONE definition pushed to every selected online device with
  an explicit acknowledgement naming the device count (the `lu_setpw` pattern), never as a list of definitions,
  so one wrong line cannot reach a whole fleet at once.
- **The suggestions are the device's own definitions, not a curated list.** Parsing all 224 ADMX files of a real
  Windows 11 (3560 definitions) costs 351 ms, and each definition carries the exact `key`, `valueName`, `class`
  and - for booleans and enums - the values that mean enabled or disabled. The `gp_admx` search resolves them on
  the device, including the localized display name from the matching `.adml`, so a suggestion can never be a
  guess by whoever wrote the plugin. This is the same honesty rule as `license-table.json`: evidence, or nothing.
- **Measured on a real Windows 11 26H2 domain member, which set the whole design.** The registry listing costs
  25 ms (124 keys / 165 values, with their kinds) and the full listing 1.4 s, so it is what the column and the
  branch render. `gpresult` costs 2.7 s with `/scope:user` but 45 s warm and 67-84 s cold when it fetches both
  scopes, and `/scope:computer` answers "access denied" in 140 ms for a standard account - as SYSTEM on a real
  device it is expected to work, which is stated as NOT measured here rather than claimed. `gpupdate /force`
  takes 75 s and works without administrator rights. `lgpo.exe`, the RSAT GroupPolicy module and the WMI
  namespaces `root\policy\v2` and `root\Microsoft\Windows\GroupPolicy` do not exist on a default Windows 11,
  so gpresult plus the registry plus the ADMX files are the only sources. Both slow runs are therefore buttons
  of their own and never part of a listing, a column or a sweep.
- **Four defects found by executing the generated scripts, none of them visible to a server-side test.**
  (1) The ADMX index returned 458 definitions instead of 3560: a policy without an `<elements>` node made
  `GetAttribute()` throw on `$null`, and because one `try` wrapped the WHOLE FILE, every policy after it was
  silently dropped - the v5.5.1 per-profile lesson again. There is now one `try` per policy plus a null guard.
  (2) Display names stayed as `$(string.X)`: the strings live under `resources/stringTable/string`, not under
  `displayName.strings`, and the machine has `de-DE` but NO `en-US`, so the hardcoded English fallback found
  nothing. The language folders are discovered now. (3) The boolean values of a policy are declared by its
  `boolean` element (`enabledValue`/`disabledValue`), not by the policy-level `enabledList`, which was empty for
  every policy on this machine; both are reported and a definition that states none is flagged as the 1/0
  CONVENTION instead of pretending it is a fact. (4) `gpresult /x` refuses a report path of 128 characters or
  more - measured by binary search: 127 works, 128 exits 1 in ~25 ms WITHOUT ANY MESSAGE. The file name is short
  now and the length is checked, with the reason in the answer.
- **The writable roots were derived, not chosen.** 3514 of the 3560 definitions live under `SOFTWARE\Policies`
  or `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies`; the other 46 live under
  `System\CurrentControlSet\...` (services, EventLog, graphics drivers), `Windows NT\CurrentVersion\Windows`,
  `wcmsvc`, Internet Explorer and OneDrive. Those are refused with the reason, server-side and again on the
  device, because a policy engine must not become a way to write service or driver configuration. Only a VALUE
  is ever written or removed - a key is created when a policy needs one and never deleted - and every result
  names the previous kind and value so a change can be undone from the answer alone. The rights gate sits AT the
  write (`$invMustWrite`, two sites), so a run without administrator rights still receives every structural
  refusal; measured with four operations: a set, a remove of a value that is not there (structural refusal wins),
  a remove of a real value and an HKCU set - all refused, `DisableInventory` still 1 afterwards, no key created.
- **Two defects of v6.3.0 were found while adding this column and are fixed here.** The device list had the
  Shares `<th>` TWICE (the v6.3.0 wiring script was run more than once and had no idempotency guard), so 17
  header cells sat above a 16-cell body row and every column right of Shares was rendered under the wrong
  heading; and the body emitted its shares cell on the other side of the software-updates cell, so even without
  the duplicate the two orders disagreed. Both are repaired, and test-views now pins the header keys, both
  colspans, the body cell count AND the order of the two against each other - proven by reintroducing the
  duplicate: two assertions fail. The bulk register also moved the shared-folders read out of the "Services"
  group into a group of its own, so it follows the dialog tree again.
- UI, in the device list only: a sortable *Policies* column whose amber number counts the values that no
  definition of that device declares, with a fleet total and a `no admin rights` hint; a new *Group policy* group
  in the Manage dialog with two branches (Policy values, Applied GPOs - 10 groups / 25 branches now, nine stored
  answers in one `Promise.all`); a client-side filter; the definition search whose hits fill the set form; the
  set/remove form with hive, path, name, kind and value; three bulk options (read, set one value on many
  devices, gpupdate on many devices); and the log in the device's log branch (sixteen logs now). 26 new help keys.
- Tests: +1 step / +65 assertions (1195 PASS + 10 SKIP / 114 steps): the validation matrix (the two roots and
  the measured 46 outside them, hive whitelist, `..`/wildcard/quoting refusals, value-name blacklist, the four
  registry kinds with their bounds, the set/remove-only whitelist with no key deletion, the whole-list refusal
  and the cap, the search-text rules, the confirmation classes, the per-kind watchdogs), the read-only list
  script (no registry write, no gpupdate, no gpresult, no hive mount, no reboot, no ACL write outside the
  plugin's own transcript folder, both hives under both roots, the local policy files, the domain state, the
  event log with its two honest outcomes, the per-policy try and the null guard, the admin/runAs report), the
  ADMX search (query base64 and absent from the script text, the correct stringTable path, discovered language
  folders and no assumed en-US, boolean values with the convention flag, the caps), the RSOP script (protected
  folder or no run, the 127-character guard, separate argv elements, no /S /U /P, local-name XPath, the report
  deleted, marker before Stop-Transcript), the apply script (New-ItemProperty/Remove-ItemProperty with the
  declared kind, no key deletion, the roots re-checked on the device, the two gated write sites, the previous
  value in every result, the domain-overwrite note, base64 blob with paths and names absent), the update script
  (gpupdate /force, the localized text never parsed, rebootPending from the two keys, no write cmdlet), the
  PowerShell parser over all five scripts, the dispatch gates (Linux, offline, busy), an answer stored with the
  joined definition, the localized account and the ADMX counts intact, the state-file round trip, `gp_status`
  counts, `gp_get` without device traffic, the five apply refusals (no confirm, wrong confirm, a path outside
  the roots, a key deletion, busy), that each slow run keeps everything measured before, the timeout that does
  not erase the listing, both bulk runs (acknowledgement required, one definition to N devices, Linux and
  offline skipped with a reason, a fleet-wide refusal for a bad definition, a busy device skipped), the log's
  secrecy (no value, no path, no search text), the mutual exclusion in both directions, the `gpPending` wiring in
  every other engine and the no-automation policy guard. +15 render assertions in tools/test-views.js (171 PASS,
  including the new column-consistency guard) and +24 in tools/test-panel.js (147 PASS). Panel inventory
  regenerated (241 ids, 156 help texts, 5 links, 12 panels). A completeness audit against v6.3.1 shows nothing
  lost and everything added: 83 -> 88 literal `post()` routes (nine gp routes in total, four of them called
  through the `gpAct` helper), 220 -> 246 help keys, 68 -> 76 dialog actions, 14 -> 17 bulk options, 15 -> 16
  device logs, 235 -> 241 static ids.
- Docs: README (feature bullet, the two panel rows, the two safety bullets), SECURITY.md (the ten-rule threat
  model with every measurement, the input-validation list, the defaults table), AGENTS.md (module row, nine
  route contracts, the log whitelist, the file list, feature 19, the panel-structure counts, the
  device-selection note and this history). No settings key was added: the engine has nothing to configure.
- Version bumped in config.json, package.json and the inventoryscanner.js @version header. Version 6.3.1 -> 6.4.0.
v6.5.0 (this release): issue #21 - manage the software restriction policies and AppLocker settings of a Windows
device, per device AND in bulk.
- **New module `lib/softrestrict.js`, no new page.** Windows only - neither mechanism exists elsewhere, and both
  branches are listed for a Linux device with that reason. Reading is one read-only script per device (2.0 s
  measured on a machine with a REAL configured SRP): the SRP root with its default level, policy scope,
  enforcement and Authenticode flags and the executable types it covers, every rule under `<level>\Paths` and
  `<level>\Hashes` (pattern or hash, description, SaferFlags, the FILETIME `LastModified`, and for a hash rule the
  file name and size Windows stored plus its `SHA256` subkey), the AppLocker policy read TWICE (`-Effective` works
  without rights in 113 ms, `-Local` throws `E_ACCESSDENIED` for a standard account) with its rules and the
  enforcement mode of each of the five collections, the AppID service under both names it is reachable by, and the
  enforcement event logs verbatim. `sr_test` asks the device whether given programs would run - the AppLocker
  verdict from `Test-AppLockerPolicy` (authoritative, it names the matching rule) and the SRP verdict COMPUTED from
  its rules (an indication, and labelled as one in the pane). Changing is a DATA-ONLY op list with TEN operations
  (`srp_default`, `srp_add_path`, `srp_add_hash`, `srp_del`, `srp_flag`, `al_add_path`, `al_add_publisher`,
  `al_add_hash`, `al_del`, `al_mode`). Routes `sr_status`/`sr_list`/`sr_get`/`sr_test`/`sr_apply`/`sr_bulk_apply`,
  sessions `invscanner-sr-`, marker `@@INVSRP@@`, state `software-restrictions.json`, log
  `software-restrictions.log`, `get_log` type `restrictions`, and `srPending` joined the
  one-runcommands-session-per-agent rule in the sixteen other engines.
- **The taboo of this engine is the agent itself.** A rule that blocks `MeshAgent.exe` cuts the only way back to a
  device and no remote action could undo it, so every candidate is checked BEFORE it is written: AppLocker exactly
  (the device builds the candidate policy, runs `Test-AppLockerPolicy -XmlPolicy <candidate> -Path <agent> -User
  S-1-1-0` and refuses on any `Denied*` verdict, naming the rule that matched; a candidate that cannot be tested is
  refused too), SRP computed on the device (a Disallowed path rule covering the agent, a Disallowed hash equal to
  the agent's SHA1 or SHA256, a Disallowed default level that no Unrestricted rule covers, and removing the rule
  that was the agent's only cover). **When the agent executable cannot be determined, ALL mutations are refused** -
  fail-safe rather than hopeful. Both halves were proven by EXECUTING the generated script: on the real machine
  (this account is not an administrator, so nothing could be written) the SRP guards refused a Disallowed rule for
  `C:\Program Files\*` and a Disallowed hash of `MeshAgent.exe` while harmless operations reached the rights gate,
  and in a sandbox that substituted only the unreadable local policy and the protected folder all four
  agent-blocking AppLocker candidates were refused - including a Deny hash rule on the agent and an EMPTY enforcing
  collection, which answers `DeniedByDefault` because AppLocker is an allow list. No candidate file was left
  behind, which needed the cleanup moved into a `finally` block: the rights gate throws, and the throw skipped it.
- **Four defects found by executing the scripts and by measuring the schema, two of them security-critical.**
  (1) AppLocker's hash is NOT `Get-FileHash`: for the same file `Get-AppLockerFileInformation` answers
  `0x2C486E04...` where `Get-FileHash` answers `0x2D0B3948...` (AppLocker forms its own digest). A rule built from
  a file-hash tool would have been schema-valid and matched NOTHING forever - and the lock-out guard would not have
  seen it either. (2) `PublisherName` must hold only the certificate SUBJECT: the publisher string has the form
  `<subject>\<product>\<binary>,<version>`, and the variant carrying the whole string is accepted by the validator
  and decides `DeniedByDefault`, i.e. silently matches nothing - only the split form answers `Allowed` with the
  rule as the hit. Both were settled by `New-AppLockerPolicy`/`Test-AppLockerPolicy` on a real signed file rather
  than from documentation memory, together with the schema facts that `FileHashCondition` needs a `<FileHash>`
  CHILD with a `0x`-prefixed full-length digest and that `FilePublisherCondition` needs `ProductName` and a
  `BinaryVersionRange`. (3) Three validators refused REAL data: `%SYSTEM32%` (a letters-only environment-variable
  pattern), the `$` of a UNC administrative share (`\\10.0.0.17\tfserv$\TeleForm`) and a bare-name pattern
  (`TIF-stempeler.exe`, `*.exe`) - all three occur in the machine's own twelve rules. (4) `-notimatch` does not
  exist in PowerShell: the v4.0.0 bug a second time, in this engine's own builder, caught by the operator inventory
  that is now asserted over all three scripts.
- **Two defects the new tests caught before shipping.** (1) `sr_bulk_apply` refused EVERY definition: the panel
  posts the rule as JSON TEXT (like every other engine's `ops` field) while the handler only accepted an object, so
  it fell back to the request body and found no operation - the whole bulk half of the issue would have been dead.
  (2) An answer that could not be parsed WIPED the stored listing (twelve measured rules reported as "nothing is
  configured"), because the carry-over rule only applied to a run of a different kind; a garbled reply now keeps
  the last good read and says why, exactly like the watchdog does.
- **A gap the two previous engines left is closed here:** `lib/shares.js` (v6.3.0) and `lib/grouppolicy.js`
  (v6.4.0) were never added to the v5.8.1 transport dictionaries, so the line-by-line guard "every marker line of
  every script carries the base64 encoding" did not cover nine of their builders. All three engines join it now
  (27 PowerShell + 13 shell builders, and `SH_MARKER`/`GP_MARKER`/`SR_MARKER` join the marker list) - checked, and
  none of the twelve scripts of these engines emits a plain answer line.
- UI, in the device list only: a sortable *Restrictions* column whose red number counts the rules that BLOCK
  programs, which names a Disallowed default level as "locked down", warns when the AppID service is not running
  (rules are not enforced) and reports `agent unknown` / `no admin rights`; a new *Software restrictions* group in
  the Manage dialog with two branches (Restriction policies, AppLocker - 11 groups / 27 branches now, ten stored
  answers in one `Promise.all`); one "would these programs run?" box in BOTH branches, because one run answers for
  both mechanisms; a client-side filter; two bulk options (read the restrictions, write ONE rule to many devices -
  deleting is deliberately not bulk-capable, because a rule identifier means nothing on another machine); and the
  log in the device's log branch (seventeen logs now). 40 new help keys, each stating the measured fact behind the
  rule it describes.
- Tests: +1 step / +71 assertions (1266 PASS + 10 SKIP / 115 steps): the validation matrix (the ten operations, the
  three levels, the four measured pattern forms and what is refused, absolute file paths without wildcards, the
  braced/unbraced GUID normalization, SIDs and never a name, the flag and mode vocabularies, the optional version
  range, a TYPED publisher or hash being dropped rather than accepted, the whole-list refusal and the caps), the
  read-only list script (no registry write, no policy write, no service change, no hive mounted, no reboot, no ACL
  write outside the plugin's own folder, the SRP root and every rule subkey, generic value-name mapping so a field
  Windows adds is not lost, the FILETIME formatting, the two AppLocker policies with separate errors, the service
  under both names, the events verbatim and capped, the measured rights without `SecurityOperator`, the agent path
  with its three fallbacks), the test script (read-only, `Test-AppLockerPolicy` with a SID, the computed SRP
  verdict, the policy written only into the protected folder and deleted, a file that is not there still answered,
  the file list base64 and absent from the script text), the apply script (all ten branches plus the structural
  fallback, no user text outside the blob which decodes back to the ten sanitized operations, the unknown-agent
  fail-safe, all four SRP lock-out cases, the exact AppLocker guard, the candidate built from the LOCAL policy and
  deleted in a `finally`, the AppLocker digest with its `0x` prefix and `FileHash` child, the publisher split with
  its version range, `ToString('D')` for a rule Id and `ToString('B')` for an SRP subkey, only rule subkeys written,
  the rights gate at two write sites, no reboot and no service change), the PowerShell parser over all three
  scripts, the operator inventory, one statement per line, the dispatch gates (Linux, offline, malformed and
  unknown id), an answer stored with the UNC rule, the bare name, the German description, the hash with its SHA256
  subkey, the unreadable local policy, the stopped service and the missing rights intact, the state-file round trip
  plus a corrupt file being ignored, `sr_get` without device traffic, `sr_status` counts, the test-run refusals, a
  TEST keeping the listing and an APPLY keeping both, an unparsable reply keeping the last read, `srShape` caps and
  the rule-group key whitelist, the apply confirmations (given name, host name only for a device without one, wrong
  name, unusable list), mutual exclusion in both directions, the timeout that does not erase, both bulk refusals
  (acknowledgement, definition) and the fleet-wide skip report with reasons, the bulk cap and the node-id parsing
  (a mesh id is dropped, never expanded by the location parser), the `srPending` wiring in every other engine, the
  no-automation policy guard, the no-name-to-SID scope, the log's secrecy (never a pattern, a path, a description or
  a SID) and the `get_log` route. +18 render assertions in tools/test-views.js (189 PASS, including the widened
  column-consistency guard: 17 header keys, both colspans 18, 18 body cells, and `d.srTime` in the order marks) and
  +31 in tools/test-panel.js (178 PASS). Panel inventory regenerated (251 ids, 183 help texts, 5 links, 12 panels).
  A completeness audit against v6.4.0 shows nothing lost and everything added: 88 -> 92 literal `post()` routes,
  247 -> 287 help keys, 76 -> 88 dialog actions, 17 -> 19 bulk options, 16 -> 17 device logs, 16 -> 17 columns,
  25 -> 27 branches, 895 -> 950 lib members, 241 -> 251 static ids, 156 -> 183 prose blocks, no file removed.
- Docs: README (feature bullet, the two panel rows, four safety bullets with the measurements), SECURITY.md (the
  eleven-rule threat model, the input-validation list, the defaults table), AGENTS.md (module row, six route
  contracts, the log whitelist, the file list, feature 20, the panel-structure counts, the device-selection note
  and this history). No settings key was added: the engine has nothing to configure.
- Version bumped in config.json, package.json and the inventoryscanner.js @version header. Version 6.4.0 -> 6.5.0.
v6.5.0 (repo maintenance, NO version bump): the release history moves out of AGENTS.md into this file.
- `AGENTS.md` had grown to 3454 lines, of which the last 1666 were the per-release history (48 entries). That
  file is the working guide and is loaded into an AI agent's context on EVERY turn, so the history was the
  largest single block in it without being needed for the work itself - it cost context budget on every task and
  pushed the point where details of the current session get compressed noticeably earlier. The guide is 1802
  lines now and the history lives here, oldest first, byte-identical: the move was done by a script that split
  the file at the first entry (`v3.0.1 (second audit, see AUDIT.md):`) and VERIFIED before writing that the
  moved block appears unchanged in the new file and that both hold the same 48 entry lines.
- The division of labour is written into both files: **AGENTS.md states the RULE, HISTORY.md states how it was
  found** - the measurements behind a guard, the defect a test was added for, the alternative that was rejected
  after measuring it. For a release, AGENTS.md now only needs the module row, the route contracts, the file
  list, the feature list, the panel-structure counts and the testing counts; the narrative goes here.
- This is deliberately NOT named `CHANGELOG.md`: `config.json`'s `changelogUrl` points at the GitHub commits
  page on purpose, and the commit messages ARE the user-facing changelog (a user must understand a release from
  its message alone). A file with that name would suggest a second source of truth beside the commits, so
  HISTORY.md says at the top what it is and what it is not, and the "Commit messages" section of AGENTS.md now
  requires the same text to be appended here - which is what keeps the two from drifting apart.
- No plugin file changed: no route, handler, engine, view, script or data shape was touched, and the test suite
  is unchanged and green (check 327 PASS, test-plugin 1266 PASS + 10 SKIP / 115 steps, test-views 189 PASS,
  test-panel 178 PASS). `tools/check.js` reads no Markdown file, and the three apparent references to AGENTS.md
  in the tools turned out to be case-insensitive matches on the word "history" - nothing in the suite depends
  on this file, which is why the move needed no test change.

v6.6.0 (this release): device templates - one stored definition of packages plus configuration, applied to many devices (issue #22)
- `lib/devtemplates.js` (new, prefix `dt`) stores a definition of what a device should have - packages from the
  installer library plus configuration in seven areas: startup programs, services, shared folders, network
  settings, scheduled tasks, group policies and software restrictions - and applies it to the selected devices in
  one run. That is the workflow the issue asks for: install the agent on a new machine, then push its programs
  and its configuration instead of clicking through seven dialogs. State `device-templates.json` (server-wide,
  one object per template, <= 50) and `device-template-runs.json` (the last run per device), log
  `device-templates.log`, routes `dt_list`/`dt_get`/`dt_save`/`dt_add_op`/`dt_remove_op`/`dt_delete`/`dt_apply`/
  `dt_status`, and `get_log type templates` as the eighteenth device log.
- THE MODULE OWNS NO CHANNEL, and that is the whole safety argument: no session prefix, no marker, no script, no
  agent command and no `dtPending` of its own (asserted by reading the module source). Every section is executed
  by the engine that owns it, through that engine's own sanitizer, its own guard members, its own
  `*BuildApplyScript` and its own `*Dispatch`, so a template run is indistinguishable on the wire from pressing
  the same button in that engine's Manage branch. A template therefore bypasses no guard: the restriction
  lock-out check against the agent's own executable, the agent-service taboo, the `\Microsoft\` taboo, the
  default-route refusal and the administrative-share refusal all run per device, unchanged. The runner calls
  `svcUnknownTarget`/`svcProtectedTarget`, `staUnknownTarget`, `shUnknownTarget`/`shProtectedTarget` and
  `tskProtectedTarget` itself, because those guards live in the handlers, not in the dispatches - calling a
  dispatch directly would have skipped them, which is the one way this feature could have become dangerous.
- A TEMPLATE IS ADDITIVE ONLY (`DT_ALLOWED`), and every operation outside it is refused WITH A REASON by
  `dtRefusal` instead of being dropped: no delete, remove, revoke, stop, restart, run, block or unblock, no
  `net setip` (a static address belongs to one machine and can drop it off the network) and no localusers at all.
  The reason is stated where the admin reads it - the editor lists all 19 refused operations with their reason -
  because a definition that vanished silently would make a template look complete. Local accounts are out because
  a template is a STORED file and this plugin has never stored a password (v5.7.0); an account without one is
  useless. For the same reason `net addwifi` is accepted only with auth `open`: a secured profile's passphrase
  would end up in the state file. A test pins that the whole vocabulary of all seven engines is partitioned into
  allowed and refused-with-reason, with no overlap and no silent drop.
- The sections run SERIALLY per device (`dtRunSection` + one `dtPump` timer per run), because an agent runs one
  runcommands session at a time. The runner holds nothing itself: `dtHeldBy` checks all SIXTEEN `*Pending` maps
  of the plugin, and as soon as no engine holds the device, `dtClassify` reads the OWNING engine's stored record
  to tell "answered" from "timeout" (every engine writes `error:'timeout'` when its watchdog fires) and from
  "never answered" (no record, or one older than the dispatch). A template run must never report ok for a section
  whose engine never answered, so a section the device partly rejected makes the whole run `partial`, not `done`.
  The order is fast engines first and the two Windows-only policy engines last (`DT_SECTIONS`), because the first
  `Test-AppLockerPolicy` of a session costs ~43 s and would otherwise hold every later section behind it. A run
  has a hard deadline (`DT_RUN_MAX_MS`, 30 min) so a device that stays busy with an unrelated task cannot keep
  its batch open forever - the batch is what deploys the packages.
- CONFIGURATION FIRST, PACKAGES LAST, and the packages are ONE deploy task per package for the whole batch
  (`dtDeployBatch`, created when every device run has finished) rather than one task per device: `SW_MAX_TASKS`
  is 100, so a 50-device run with three packages would have overflowed the task store. The deploy engine is
  reused verbatim (`swCreateTask` + `swSaveTasks` + `swEnqueueDevices`) - its own queue, staging, per-dispatch
  download cookie, SHA-256 verification, two-hour watchdog and reconnect handling - so a template invents no
  delivery path. An installer that restarts the machine therefore cannot lose configuration already written.
- A stale package reference refuses the WHOLE apply, naming the package ("nothing was sent to any device"), and
  the editor marks it as broken. Saving it is allowed on purpose: refusing the save would delete the rest of a
  template the admin cannot repair, and the honest place to refuse is the apply. A reference is resolved against
  `swFiles` both when the editor opens and when the run starts, so a package deleted DURING a run is reported too.
- Applying needs one explicit `riskAck` for the run instead of a typed device name per device - exactly the
  substitution `gp_bulk_apply` and `sr_bulk_apply` already make, and the only workable one for 50 devices
  (typing 50 names is friction, not a safeguard). Offline, unsupported-platform and busy devices are reported as
  skipped WITH a reason and never queued; a device is checked for an agent connection before its run starts, so
  an offline machine is reported as skipped rather than started into a run whose every section then fails.
- UI: a new sub-tab **Devices > Templates** (`panels/devtemplates.handlebars` + `js/devtemplates.handlebars`,
  `loadTemplatesSection`) with the list, the editor and the apply sheet, plus ONE option in the Bulk tree
  ("Apply a device template", the twelfth group). Both apply surfaces call ONE function (`dtRunWith`) and use the
  shared picker with `omit: true`, so there is still exactly one device selection in this plugin and the
  Templates pane contains no device `select` at all (asserted). The editor offers, per section, a select of the
  operations that section may carry and a JSON field prefilled by a field skeleton (`DT_SKELETONS`, 28 of them,
  one per allowed operation, each asserted to parse and to name its own operation). Duplicating the seven
  engines' dialog forms was rejected: it would have created a second definition of every operation shape, while
  the server validates a definition with the owning engine's sanitizer anyway - and a JSON field is an
  established surface here (Settings > Asset management has had one since v5.0.0).
- `dt_get` returns each definition TWICE: `target`, the short label a list row and a log line may show (a
  restriction rule as its level, a policy value as its name - never a path, a pattern, a value or a SID), and
  `full`, the stored definition itself. The second one is not a leak but a necessity: an editor that re-saved
  from its own labels would have dropped every field of every definition. Privacy belongs to the log and the
  label, not to the admin's own editor - and the log is asserted to carry neither a path, a pattern, a policy
  value, a SID nor a package argument.
- `DT_CAVEATS` states in the panel what a template stores that a single-device run does not, instead of leaving
  it in a comment: a share permission travels as a SID, and a LOCAL account's SID means nothing on another
  machine (a well-known or domain SID does); a scheduled-task definition carries its command text into the state
  file (never into the log); a STALE listing is what blocks a definition that names an existing entry, while a
  device that was never read is the easy case; and the packages become one deploy task per package after the
  configuration runs.
- Measured before writing a line, because four design decisions depended on it: (1) every one of the seven
  sanitizers is IDEMPOTENT on its own output, which is what makes storing the sanitized form safe and the
  per-device re-validation a check rather than a transformation; (2) their platform argument only GATES, it never
  RESHAPES - `tsk` and `net` produce byte-identical output for Windows and Linux, while `svc create` is simply
  refused on Linux; (3) `svcUnknownTarget`/`svcProtectedTarget` return '' when the device was NEVER listed ("the
  device answers instead"), so a brand-new device is the easy case and only a stale listing blocks a run - the
  first draft of the caveat text said the opposite and was corrected; (4) `addwifi` needs name, ssid, auth,
  cipher and autoConnect (an ssid alone is refused) and `sh create` needs at least one permission entry on
  Windows and a `client` on Linux, so a template must not store a half definition.
- Two defects found by writing the tests, both fixed before the release: a batch whose device runs all finished
  synchronously (every section refused) deployed its packages with an EMPTY device list, because the batch was
  sealed after the walk instead of counting open runs before each start - there is now one counter, incremented
  before `dtStartRun` and decremented again when the device did not start; and an excluded section answered
  "unknown section" instead of its own reason, because the section lookup ran before the exclusion list.
- Tests: 50 new assertions - 34 in `tools/test-plugin.js` (now 1300 PASS + 10 SKIP, 116 steps) covering the
  vocabulary partition, the refusal reasons, the open-WLAN rule, the store and its file round-trip through a
  second instance, the eight routes and their gates (401/403, riskAck, the 200-device cap, the broken package),
  the serial runner end to end (one command in flight at a time, the correct engine session per section, the
  startup -> grouppolicy -> restrictions order, the three classifications answered/timeout/no-answer, a stale
  record recognised as stale, the two engine guards called, a busy device refused, a Linux device running the
  cross-platform sections on type 3 while the Windows-only ones are refused with their reason), the deploy batch
  (one task per package, created only after the runs finished) and the log content; 6 in `tools/test-views.js`
  (now 195) for the sub-tab, the eight routes, the shared picker and the one shared apply function; 10 in
  `tools/test-panel.js` (now 188) which EXECUTES the new renderers - all 28 skeletons, the editor with its seven
  sections and no refused operation selectable anywhere, the broken-reference notice, and an apply sheet with no
  device select. `tools/check.js` now 337 PASS (304 help keys, 21 of them new). The frozen panel inventory was
  regenerated in the same commit: 271 ids, 192 help texts, 13 panels.
- Docs: README (the feature and its two rules), SECURITY.md (a template adds no validator of its own and stores
  no secret - with the measurements behind it), AGENTS.md (module row, the eight route contracts, the three state
  files, feature 21, the nav list, the panel-structure and testing counts, and a device-selection paragraph that
  records why the editor is a JSON field). The panel inventory fixture and this history entry are part of the
  same commit.
- Version bumped in config.json, package.json and the inventoryscanner.js file header (6.5.0 -> 6.6.0).

v6.7.0 (this release): manage the printers of a device - show, add, change, delete and share them, per device and in bulk (issue #24)
- `lib/printers.js` (new, prefix `pr`, marker `@@INVPRN@@`) lists what a device prints through and changes it:
  eleven operations - add, change, rename, delete, share, unshare, add a port, delete a port, write the default
  configuration, and (on Linux) stop or resume a queue. State `printers.json`, log `printers.log`, routes
  `pr_status`/`pr_list`/`pr_get`/`pr_apply`/`pr_bulk_apply`, and `get_log type printers` as the nineteenth device
  log. Sessions `invscanner-pr-` on the shared hook, `prPending` in every pump and dispatch of the plugin - which
  means SEVENTEEN pending maps now, and every one of the sixteen other engines was extended in this commit, plus
  `DT_ALL_PENDING`, because one agent still runs one runcommands session at a time.
- Measured on a real Windows 11 (build 26300, German, domain member, three printers) before the first line, and
  every measurement changed something: `Get-Printer` costs 11-22 ms against 105 ms for `Win32_Printer` and answers
  the state as a WORD ("Normal") where Win32 answered the number 3 for the same idle printer, so the cmdlet is used
  and the word is reported verbatim - this plugin curates no status table. `Get-PrintConfiguration` answers four
  usable scalars and a `PrintCapabilitiesXML` of about ONE MEGABYTE of base64 DEVMODE per printer, so only the four
  are read and neither that property nor `PrintTicketXML` appears in any generated script (asserted). A full
  listing of three printers with one configuration read each costs 340 ms.
- THE AGENT RUNS AS A SERVICE, and that is this engine's central fact. A printer CONNECTION (`Type = Connection`,
  measured on a domain print server) and a DEFAULT printer belong to ONE signed-in account: the connection lives in
  that account's own hive (`HKCU\Printers\Connections\,,<server>,<share>` with Server/Provider/GuidPrinter/
  DevMode - measured, one subkey) and the default in `HKCU\...\CurrentVersion\Windows\Device` (measured:
  `\\server\share,winspool,Ne01:`). So the listing reads the connections and the default printer of every LOADED
  hive - a hive is never mounted, the service hives are skipped - and shows them as read-only rows that say whose
  they are. EVERY mutation of a connection is refused with that reason (measured: Windows itself answers 0x80070005
  for `Set-Printer` on a connection), there is no `setdefault` operation at all, and no `connect`/`disconnect`:
  `Add-Printer -ConnectionName` was measured to fail with "the spooler service is not reachable" (0x800706ba) even
  under `-WhatIf`, because a connection is resolved over RPC against the remote server, so it is not a local
  definition this engine could validate.
- DELETE IS OFFERED, with the reason stated where an admin reads it: a printer is name + driver + port + share name
  + comment + location + priorities + configuration, and EVERY one of those fields is captured by one read, so the
  result names exactly what to create again. That is the shared-folders argument, and it is why the service engine
  has no delete (a service registration carries an account, dependencies and recovery settings that no listing
  captures). Two guards keep it honest, each server-side from the stored listing AND again on the device: a printer
  with `JobCount > 0` is refused because deleting it would destroy those jobs (the button stays disabled with the
  count in its tooltip), and a connection is refused because it belongs to the server that shares it.
- A DRIVER IS NEVER INSTALLED. `Add-Printer` needs a driver that is already on the device (measured parameter sets:
  Name+DriverName+PortName, or ConnectionName) and `Add-PrinterDriver` needs Name+InfPath - an inf that must already
  exist there, under whatever Point-and-Print restriction the machine has. Installing a driver is a different risk
  class from defining a printer, so the listing reports the installed drivers (ten on the audit machine, with their
  manufacturer and inf path) and the create form offers a SELECT OF THAT DEVICE'S OWN DRIVERS - nothing is curated
  on the server, and a name that cannot succeed is refused before it is sent. Driver names are matched EXACTLY:
  measured that the driver "Microsoft Print To PDF" and the printer "Microsoft Print to PDF" differ in case.
- PORTS ARE OBJECTS OF THEIR OWN on Windows, and the kind of one is what its CIM class reports, not a guess (four
  classes measured: MSFT_LocalPrinterPort, MSFT_TcpIpPrinterPort with PrinterHostAddress/PortNumber/SNMPEnabled/
  SNMPCommunity, MSFT_LprPrinterPort with HostName/PrinterName, MSFT_AdaptivePrinterPort with DeviceURL/DeviceUUID/
  IppUrl). So `addport`/`delport` exist - adding a network printer needs a port, and a fleet of identical machines
  needs the same one. Three port refusals: the built-in local ports (`PR_BUILTIN_PORTS`; COM1:-COM4:, LPT1:-LPT3:,
  FILE:, nul: and PORTPROMPT: were measured, all with PortMonitor "Local Monitor"), a port that a printer of that
  device uses (the refusal names the printer), and a port Windows discovered, because it is recreated automatically.
  The list is GENERATED into the device script from the same constant the server checks, so the two cannot disagree.
  On Linux a port does not exist as an object - a CUPS queue owns its device URI - so both are refused with that reason.
- The two platform gaps are the measured ones, and each is refused with a reason instead of being silently mapped:
  `enable`/`disable` exist for CUPS only (`cupsenable`/`cupsaccept`/`cupsdisable`) because the measured `Set-Printer`
  parameter list carries no state, no pause and no accept flag; `rename` exists on Windows only (`Rename-Printer`,
  measured - `Set-Printer` has no new-name parameter) because a CUPS queue name IS its identity, so a rename there
  would be a delete plus an add and would drop the queued jobs and the stored options.
- The print CONFIGURATION is changed through `Set-PrintConfiguration` on Windows (duplex mode, paper size, colour,
  collation - all four measured under `-WhatIf`) and through `lpadmin -o` on Linux, where the option words come
  VERBATIM from the caller and nothing is translated: a queue's option vocabulary belongs to its own driver, and a
  translated guess would be written and silently ignored. Two of the three duplex words were measured here
  (OneSided on a local printer, TwoSidedLongEdge on the connection), the paper size is a word of the driver's own
  vocabulary (measured: "A4") and travels as one argv element, so a word the driver does not know is refused BY THE
  DRIVER and its message is reported. `PermissionSDDL` came back EMPTY for every printer in a run without
  administrator rights (measured), so a share permission list is never claimed from it - the descriptor is reported
  verbatim, an optional SDDL is accepted only inside its grammar, and the identities in it are SIDs (nothing in the
  module ever resolves a name to a SID; that direction measured 42 s and then a failure on a German domain member).
- THE SPOOLER SERVICE IS READ FIRST, because every printer cmdlet needs it and a stopped one answers 0x800706ba
  (measured) - which must never look like "this device has no printers". Its state and start type are reported, a
  failed read names it in the error, and both the column and the branch say it. Whether the agent may write at all
  is measured too (`IsInRole(Administrator)`, 110 ms; `id -u` on Linux), reported once as `admin`/`runAs`, and the
  gate sits AT the write (`$invMustWrite` / `inv_must_write`) so a run without rights still gets every structural
  refusal - the shared-folders rule.
- BULK: `pr_bulk_apply` writes ONE definition to every selected online device, one run each, with an explicit
  `riskAck` naming the device count - the `gp_bulk_apply`/`sr_bulk_apply` shape. The definition is validated PER
  DEVICE with that device's own platform, so one run can serve Windows and Linux machines at once and a device that
  cannot use the definition is reported as SKIPPED with what it would need, never half-configured. Delete, rename
  and delport are deliberately not bulk-capable: a printer name or a port means something different on every
  machine. Offline, unsupported and busy devices are skipped with a reason, never queued.
- TEMPLATES: printers are the EIGHTH section of a device template (`DT_SECTIONS`, before the two slow policy
  engines - a listing costs 340 ms against ~43 s for the first `Test-AppLockerPolicy`), additive only: add, change,
  share, config and addport are allowed, while delete, rename, unshare, delport, enable and disable are refused
  WITH a reason of their own (a queue state is a reaction to one device, a rename changes an identity, taking a
  share away is a removal). A fifth caveat says what a printer definition stores that a per-device run does not: a
  driver and a port reference, checked PER DEVICE - unlike a package reference, which is the same on the server for
  every device and therefore refuses the whole apply, one machine without that driver does not stop the others.
- LINUX: CUPS is not installed on every distribution (a server usually has none), so the script PROBES
  (`command -v lpstat`) and a device without CUPS answers a structured reason instead of an empty list. The
  definition is read from `/etc/cups/printers.conf` (the file cupsd writes: `<Printer name>` blocks with DeviceURI,
  Location, Info, MakeModel, State, Accepting and `Option printer-is-shared`) - a block start RESETS every field, so
  a `<Class>` block cannot leak into the next printer - and joined with the runtime state from `lpstat -p`, the
  queue depth from `lpstat -o`, the system default from `lpstat -d` and what an add may name from `lpinfo -v` and
  `lpinfo -m` (capped, with the total: a full driver database lists thousands). Writes go through
  `lpadmin`/`lpoptions`/`cupsenable`/`cupsdisable` only - no configuration file is edited by hand, because cupsd
  rewrites printers.conf and would drop the edit. This machine has no POSIX shell and no WSL distribution
  (measured), so the Linux scripts are verified by `sh -n` in CI and by the balanced-block checker, never by
  execution - the same situation every Linux script of this plugin has been in since v5.8.0, and the file says so.
- Four defects found by writing the tests, all fixed before the release. (1) `dtPendingMap`/`dtResultsMap` did not
  know the printer engine, so a template run of the printer section would have kept `kind = 'list'` on the pending
  entry - and `prHandleResponse` would have treated the APPLY answer as a listing and WIPED the stored printers,
  exactly what the "an apply never wipes the listing" rule forbids - while `dtClassify` would have found no record
  and reported "never answered". (2) The driver check in `prUnknownTarget` also ran on Linux, where a queue names a
  MODEL out of that device's own CUPS database and the answer is capped, so a model outside the cap would have been
  refused although it is installed - the check is Windows-only now and the device decides on Linux. (3) A generated
  shell line used `$#`, which is valid shell but makes the repo's own balance checker cut the line at the `#` and
  report two unclosed `if` blocks - a trap now pinned by an assertion so no future engine hits it. (4) The
  backslash refusal in `inv_safearg` was written as a TWO-backslash case pattern, which would not have refused a
  single one.
- UI: TWO branches of the Manage dialog under a new *Printing* group - Printers, and Ports & drivers - split by
  CONTENT rather than by platform, because the two platforms do share the idea here (a queue with a name, a driver
  and a device) even though the words differ; each pane renders what the stored answer's platform says. A sortable
  *Printers* column counts the printers that belong to the MACHINE apart from the connections, with the ones in a
  state that is not the normal one in red - in the device's own word. TWO options under Devices > Bulk operations
  (read printers, write one definition), the shared picker as everywhere, and no device `select` anywhere: the only
  four `select`s a printer pane owns choose a driver and a port OF THAT DEVICE, a port kind and a configuration
  value. 50 new help keys carry the measurements and the reasons to the hand that hovers.
- Tests: 102 new assertions - 59 in `tools/test-plugin.js` (now 1359 PASS + 11 SKIP, 117 steps) for the four
  generated scripts (both Windows scripts through the REAL PowerShell parser, both Linux scripts through the
  balanced-block checker, no capability XML, no mounted hive, no reboot, no `eval`, no `$#`, the rights gate at the
  write, the built-in port list generated into the script), the eleven-operation vocabulary and its two platform
  gaps, the sanitizer (a connection name, a share name, an SDDL, the three port kinds, the two configuration
  shapes, one unusable op refusing the whole list), the shaper (attention computed from the device's own words per
  platform, the German `runAs` text byte-exact through the base64 transport, the per-account rows kept apart), the
  two guards, the five routes and their gates (401/403, the typed name re-checked, offline/unsupported/busy, the
  bulk cap and its device-id parsing, a definition usable on only one platform), the answer round trip (a listing
  keeps its `listTime`, an apply never wipes it, no-marker and unparsable are named as such, the log carries no URI,
  no driver path, no descriptor and no comment), the store through a second instance, the seventeen-map exclusion
  and the template section; 13 in `tools/test-views.js` (now 208) for the column, the two bulk options, the eleven
  fetched answers, the fourteen actions, the typed-name rule and the stated limits; 22 in `tools/test-panel.js`
  (now 210) which EXECUTES both branches on both platforms from the measured answer of the audit machine - a
  connection gets no buttons and its badge says why, a printer with three jobs has a disabled Delete naming the
  count, the create form offers the device's own drivers, the three kinds of not-deletable port each carry their
  own reason, the Linux pane offers Resume and no Rename, an agent without rights and a stopped spooler are named
  once, and the template editor offers exactly the five additive printer operations. `shShellBalanced` was hoisted
  out of the v6.3.0 step to suite level so every engine's step can use it - one definition, no copy to drift.
  `tools/check.js` now 345 PASS (354 help keys, 50 of them new). The frozen panel inventory was regenerated in the
  same commit: 289 ids, 208 help texts, 5 links, 13 panels.
- Docs: README (the feature and its three rules, and the template areas which grew from seven to eight),
  SECURITY.md (no free text reaches a shell, nothing is written that cannot be proven, nothing huge is read - with
  the measurements behind each), AGENTS.md (module row, the five route contracts, the two state files, feature 22,
  the get_log whitelist which also gained the `templates` type v6.6.0 left out, the panel-structure and testing
  counts, and a device-selection paragraph that records why the branches are split by content and what the pane
  says about signed-in users). The device-list merge additionally stopped posting `gp_status` TWICE - a v6.5.0
  patch artifact whose slot the printer status now fills, so the page sends one request fewer than it did.
- Version bumped in config.json, package.json and the inventoryscanner.js file header (6.6.0 -> 6.7.0).

v6.8.0 (this release): automate every read-only collection - one interval, one selection, one serial run per device at a lowered process priority (issue #19)
- `lib/infocollection.js` (new) turns the eleven read-only collections this plugin has into ONE automation:
  `infoCollectIntervalHours` (default 0 = off) plus `infoCollectIncludes` (default: all eleven) drive a sweep that
  queues every online Windows/Linux device whose last run is older than the interval and walks the collections
  SERIALLY per device. Routes `ic_status` (with an optional `nodeId`) and `ic_run`, state `info-collection.json`,
  log `info-collection.log`, and `get_log type collections` as the twentieth device log. The collections are
  startup programs, services, shared folders, network configuration, scheduled tasks, printers, local accounts,
  logs & events, group policy values, software restrictions and license keys - the issue names three of them and
  asks for the rest to be covered too.
- THIS MODULE OWNS NO CHANNEL, exactly like the template runner of v6.6.0: no session prefix, no marker, no
  script, no agent command and no pending map. Every collection is executed by the engine that owns it through
  that engine's own builder, dispatch, session, marker, store and watchdog, so a scheduled run is
  indistinguishable on the wire from pressing that engine's Read button, and no engine had to learn a second way
  of being read. Two consequences worth the extra indirection: the device is held by whichever engine is
  currently reading it, so all SEVENTEEN existing busy checks already see it and not one of them was extended
  (asserted - the pattern is `.icPending`, because `licPending` ends in the same letters); and "is this device
  free?" is `obj.dtHeldBy`, the canonical seventeen-map answer, instead of a second copy of it.
- "Collection should always be done with low process priority" is implemented as ONE definition, not twenty-one.
  The lines live in `lib/winget.js` (`lowPriorityPsLines`/`lowPriorityShLines`) and are prepended by the two
  TRANSPORTS when the caller says so (`wgTransport(script, lowPriority)`, `osLinuxTransport(script, lowPriority)`);
  which run kinds only read is one list, `LOW_PRIORITY_KINDS` (list, collect, probe, diag, admx, gpo, test),
  tested by `lowPriorityKind(kind)`. Prepending in the transport and not in the builders is the point: every
  generated script stays byte-identical, so not one script-shape assertion changed and there is one definition
  instead of a copy per engine. A MUTATION keeps the normal priority on purpose - an administrator started it, it
  is usually one write, and slowing it down lengthens the window in which a device is half-configured; gpupdate
  writes, so it is not a collection either.
- Measured on a real Windows 11 build 26300 WITHOUT administrator rights before the first line, and every
  measurement changed something. `PriorityClass = 'BelowNormal'` costs 2-3 ms, needs no rights at all, and is
  inherited by child AND grandchild processes (measured: a powershell child of a powershell child of the shell
  reported BelowNormal), so every cmdlet and every helper a script starts is covered without being named; it is
  per process and dies with the process, so nothing is restored. BelowNormal does not starve the reads:
  `Win32_Service` answered 303 rows in 196-307 ms at BelowNormal against 196-198 ms at Normal over three
  interleaved rounds. `cmd /c start /belownormal /b /wait` would also work and cost nothing (210 ms against
  196 ms for a cold child) but was REJECTED: it would change the one transport line every engine shares,
  including deploy and winget, and `start` needs a title argument - one more quoting trap for no gain.
- THE TRAP BESIDE IT, pinned by an assertion: `(Get-Process -Id $PID).Priority = 'BelowNormal'` looks equivalent
  and is not - the property is called `PriorityClass`, the assignment FAILS, it cost 36-39 seconds in three
  separate measurements, and it left the process at Normal afterwards. Three reasons never to emit it, and no
  generated script contains `.Priority =` (the check is scoped to the SCRIPTS, not to the module file:
  `lib/winget.js` names the trap in its docblock on purpose, which is how the next reader learns it).
- What one full collection costs was measured read by read, and it decided the run order: about 26 seconds of
  reads on the audit machine, of which **18.004 s is the `SoftwareLicensingProduct` query alone** (74 licenses),
  then the administrators group by SID 1.951 s, local accounts 1.194 s, scheduled tasks 1.047 s (199 tasks),
  DNS servers 772 ms, events 700 ms (396), printers 701 ms, services 216 ms (303), share ACLs 112 ms. So the
  order is cheap-first with the two Windows policy engines after the fast ones and the license read LAST, the
  license collection stays behind its own master switch, `IC_MAX_PARALLEL` is 2 (the bound the winget, OS-update
  and deploy engines already use), and the panel says out loud that a full run costs about 30 seconds per device
  including the ~200 ms a cold PowerShell needs. A 200-device pass is therefore about 50 minutes of background
  work at a lowered priority - which is what an interval in hours is for.
- ONE AUTOMATION PER COLLECTION, and no migration of a stored value. `logs` and `license` already had their own
  interval keys (`syslogCollectIntervalHours`, `licenseCollectIntervalHours`, both default 0); both stay exactly
  as they were, and when one of them is positive the sweep does NOT run that collection - the row says which key
  owns it and every N hours it runs. A server that set `syslogCollectIntervalHours = 6` two years ago therefore
  neither falls silent nor collects twice. The license collection is additionally refused while
  `licenseCollectionEnabled` is off, because that engine refuses every collection while it is, and the row names
  the switch instead of letting the sweep answer eleven refusals.
- THE CAVE OF THE ISSUE is answered in the data, not in a comment: `IC_EXCLUDED` lists the six read-only runs
  that are deliberately NOT collections, each with its measured reason, and they travel with `ic_status` so both
  the device branch and the bulk pane show them. The installed-program inventory (it has had its own interval and
  its own agent-connect hook for many versions - automating the same read from two places would be a defect, not
  a feature), `gpresult` (45-84 s measured, every round, every device), `Test-AppLockerPolicy` (~43 s cold, and
  the answer depends on the program paths an admin names), `gpupdate /force` (it WRITES), the Windows Update
  diagnose (the read-only half of a repair - its result means nothing unless somebody is looking at that device)
  and the PC reset check (the gate of a resetting action, valid six hours - an automatically collected probe
  would look like a permission to reset a device nobody asked about).
- There is deliberately NO `collectOnAgentConnect` twin for the sweep. The core inventory has one because a
  freshly connected device should appear in the list quickly; answering a reconnect with eleven listings is
  precisely the performance impact the issue asks to minimise. The per-device due check catches a device that was
  offline for a week at the next pass, and the bulk option collects it now if an admin cannot wait. The first
  pass runs 90 seconds after a server start (agents need a moment to reconnect) and the due check makes that
  pass free when nothing is due, so a restart neither doubles a collection nor skips one that is overdue.
- A run is `done` ONLY when every engine stored a fresh answer. `icClassify` keeps three verdicts apart - the
  engine answered, the engine's own watchdog ended it (`error:'timeout'`), and the engine never wrote anything
  at all - and one timeout or one partly answered listing makes the whole run `partial`, because a green "done"
  is how a device that never answered comes to look like a device with no printers, no services and no accounts.
  The section deadline is the grace plus the LONGEST watchdog any engine arms (10 min), so the engine always
  times out first and writes its own verdict; a collection the run never reached is named `not-run`, never
  counted as refused without a record. The whole run has a one-hour deadline, the queue is bounded at 1000
  devices, and everything beyond it is reported as skipped and stays due for the next pass.
- `icStampKind` stamps `kind = 'list'` onto the pending entry after every dispatch, and this is not cosmetic:
  six of the eleven engines decide "is this answer a listing or a mutation?" by that field, and a listing that
  arrives without it takes the mutation branch - which carries the PREVIOUS rows forward and throws the freshly
  read ones away. That is the defect class the printer engine shipped with in v6.6.0 and fixed in v6.7.0, and it
  is pinned by an assertion on the pending entry rather than left to the reader.
- Three corrections the tests forced before the release. (1) The platform fact is now answered BEFORE the
  configuration fact: a Linux device was told "the license engine is switched off", which answers a question
  that device does not have - it now reads "this collection is Windows-only". (2) The include list is sent by the
  settings save ONLY when the Settings view really rendered it: four buttons share `doSaveSettings`, and an empty
  field from another panel would have meant "collect nothing" and silently switched the automation off - an
  ABSENT field keeps the stored list, which is also why the server distinguishes absent from empty. (3) A
  repeated device id in `ic_run` runs once, not three times: ids are de-duplicated before the 200-device cap is
  checked, so 202 copies of one device are one device and not a refusal.
- A second trap found by measuring instead of by reading: the repository's own balanced-block checker matches
  block keywords as WHOLE WORDS in the unquoted text, so a bare unquoted `done` anywhere in a generated shell
  line reads as a loop closing nothing - `echo done` alone fails it, while `echo "done"` and `inv_state="done"`
  do not (quotes are stripped first). Pinned by an assertion so no future engine writes one; the two Linux
  priority lines avoid `if`/`fi` and any `#` for the same reason (`$#` was the v6.7.0 version of this trap).
- UI: a new *Information collection* group in BOTH trees at the SAME position - one branch of the Manage dialog
  and one option under Devices > Bulk operations - which is the twelfth stored answer of the dialog (`ic_status`
  joins the one `Promise.all`), the thirteenth group and thirtieth branch, the twenty-third bulk option in
  fourteen groups, and the twentieth device log. The branch shows the last run with one row per collection, its
  verdict and how many rows that engine stored, every collection it skipped with the reason, the six runs that
  are never automatic with theirs, whether this device is due and what holds it; the bulk pane shows the same
  vocabulary for the fleet plus one Run button that sends ONE request for the whole selection. The Settings >
  General card gained the interval field with the usual source select and revert, and the selection is rendered
  from the server's own answer, so the view holds no second copy of the collection vocabulary. NO device-list
  column was added: the question this answers ("why is this list empty?") is asked from the device, and a
  nineteenth column would have widened the header, the body cells, both placeholder rows and four assertions for
  a number nobody sorts by. No device `select` was added anywhere.
- Tests: 115 new assertions - `tools/test-plugin.js` now 1474 PASS + 11 SKIP over 118 steps (the priority
  vocabulary and its nine non-read kinds, both transports with and without the flag including that the unflagged
  output is byte-identical, the forbidden `.Priority =` across twenty generated scripts, eleven dispatches
  proving a list is lowered and an apply is not, the module contract and the no-channel invariant, the eleven
  collections and the six exclusions with their measurements, the five settings touchpoints incl. absent-versus-
  empty and revert and reset, one-automation-per-collection, the platform-before-configuration rule, both routes
  with their gates and refusals, the serial runner end to end incl. a timeout that does not stop the run, a
  deadline that names what it never reached, the store through a second instance, and the sweep), 10 in
  `tools/test-views.js` (now 218) and 25 in `tools/test-panel.js` (now 235), which EXECUTES the branch on both
  platforms from an answer shaped like the real one: a partial run names the timed-out printer engine instead of
  showing an empty list, a device that was never collected says so, a Linux device is told Windows-only rather
  than switched-off, an agent held by another task is named, and an unknown state is shown verbatim instead of
  as a blank cell. `tools/check.js` now 353 PASS (359 help keys, 5 of them new). The frozen panel inventory was
  regenerated in the same commit: 294 ids, 217 help texts, 5 links, 13 panels.
- Docs: README (the feature, its order, its priority rule and the six exclusions), SECURITY.md (a section of its
  own: no new way to reach a device, the priority measurements, the rejected `start /belownormal` alternative,
  the trap, and the honest note that the Linux lines are verified by `sh -n` and the balance checker but never
  executed here), AGENTS.md (module row, the two route contracts, the shared low-priority rule next to the
  answer-transport contract, feature 23, the two state files, both settings keys, the revert keys, the
  panel-structure and testing counts, an automation paragraph in the device-selection section - and a warning at
  the entry file, which is at 297 of the 300 lines check.js allows).
- Version bumped in config.json, package.json and the inventoryscanner.js file header (6.7.0 -> 6.8.0).

---

v6.9.0: bulk operations the other way round - group the fleet's stored listings by NAME and offer the device dialog's actions for that name on every device that has it (issue #23) (this release)

- The issue asks for a flipped view: "if we have smith on 3 devices, show user smith with its 3 devices. And
  then all the options of the devices tab for user smith on all devices." New module lib/byname.js, one new
  group of the Bulk operations tree with eight branches, and no new page, no new register and no device
  drop-down. Eleven stored listings are grouped by name: local accounts, profile directories, startup entries,
  services, scheduled tasks and cron jobs, shares, printers, network adapters, routes, group-policy values and
  restriction rules. Routes bn_index (the fleet grouped by name), bn_details (every device that reported one
  name) and bn_apply (one operation of one name over all of them).

- A NAME IS NOT THE SAME OBJECT ON EVERY DEVICE, so the view says so instead of pretending. Every group row
  reports WHICH FACTS DIFFER between the devices, with up to five of the differing values - "smith" is three
  accounts with three SIDs and one of them is an administrator while another is disabled, one startup entry
  "OneDrive" has another path and another bitness per machine, one policy value sits in HKLM on one device and
  in HKCU on another. This is the versionVaried honesty rule of the findings table applied to every listing.
  The per-device detail then names the identity each device reported (SID, profile path, appr subkey and
  bitness, hive and registry path, next hop, driver and port) beside the name.

- A MUTATION IS ADDRESSED BY THE IDENTITY THE DEVICE'S OWN LISTING REPORTED, never by the text an admin
  clicked. bn_details deliberately does not answer those identities at all, so nothing has to travel to a
  browser and back and a stale or forged row cannot become a target: bn_apply re-reads the stored listing of
  every device at dispatch time and builds the operation from it. Pinned by a test that runs two devices with
  the same profile directory and asserts each script carries its own SID and never the other one.

- THIS MODULE OWNS NO CHANNEL, exactly like lib/devtemplates.js and lib/infocollection.js: no session prefix,
  no marker, no script, no agent command and no pending map. Every operation is sanitized by the OWNING
  engine's sanitizer with THAT device's platform, checked by that engine's per-device guards, built by its
  builder and sent by its dispatch - so a by-name run is indistinguishable on the wire from pressing the same
  button in each device's dialog, every device-side refusal still runs (never the last enabled administrator,
  never the built-in one, never a loaded profile, never the service that runs the agent, never a clustered or
  built-in share, never an operating-system task), and none of the seventeen busy checks had to be extended.
  To keep that at ONE definition, the three members that drive another engine were extracted from
  dtPrepareSection/dtDispatchSection into obj.dtGuardOps, obj.dtBuildScript and obj.dtDispatchEng; the
  template runner now calls them, and so does the by-name runner. dtBuildScript additionally learned the
  local-users signature (a template never carries an account), which is the only widening.

- Confirmation follows the established bulk shape and adds one gate. The typed DEVICE name a single-device
  mutation asks for is replaced by an explicit riskAck naming the device count - the substitution
  gp_bulk_apply, sr_bulk_apply, pr_bulk_apply and dt_apply already make. An operation that DESTROYS something
  (delete an account, delete a profile, delete a route, remove a policy value) ADDITIONALLY needs the NAME
  typed and compares it case-insensitively on the server: a device name would prove you know which machine,
  the name proves you read what is about to be gone from all of them. One operation per run, never a list, so
  one wrong line cannot reach a whole fleet; at most 200 devices and at most 8 rows of one name per device,
  the rest reported rather than touched; an unusable field refuses the whole run before any device is
  contacted. Offline and busy devices are SKIPPED with a reason (a busy one names the pending map holding it)
  and are never queued, and a device that trips a guard is REFUSED with that engine's own words without
  stopping the others - every refusal is reported per device.

- The network branch draws one deliberate line: setting the DNS servers of the adapter that carries the
  default route is allowed (the run carries the acknowledgement the device re-checks, and the device stays
  reachable as long as the servers answer), while switching THAT adapter to DHCP is refused per device with
  the reason - it hands the address to infrastructure this plugin cannot see. The default route is never
  deleted in bulk, and a route without a next hop is not one this engine deletes. A share permission may only
  be changed for one of five WELL-KNOWN SIDs, because a well-known SID means the same account on every device
  while a local account's SID exists only on the machine it was read from; nothing in the module resolves a
  name to a SID (that direction measured 42 s and then failed on a German domain member in v6.3.0).

- Restriction rules are READ-ONLY in this view and say why, as data the panel renders: writing a rule already
  exists as ONE definition to many devices, which is the right shape for a rule an administrator authors, and
  DELETING one stays per device because AppLocker is an allow list - a rule that was the only cover for the
  agent's own executable locks that machine out for good, and the guard that proves otherwise runs against
  that one device's policy. What the flipped view adds for restrictions is the question a write cannot
  answer: which devices already have the rule, and do the definitions differ?

- The issue says "there will be options that simply make no sense in bulk", so BN_NOT_BY_NAME carries every
  area of the Manage dialog that is deliberately NOT flipped, each with its reason, and the pane renders that
  list from the server's answer - there is no second copy in the view, so it cannot drift from what bn_apply
  accepts. Among them: a share DELETE (one name is five different folders, so removing all five is one click
  too many), a task RUN (one program started on every device at the same moment, outside its schedule), a
  service RESTART (an outage, not a maintenance run - stop and start are separate here on purpose), a static
  ADDRESS (it belongs to exactly one machine and can drop it off the network), an account RENAME (it changes
  the identity the view groups by, so the row would point at nothing afterwards), WLAN connect/disconnect
  (200 devices joined to or cut from one network at once), and both rebooting features (never a fleet action,
  by design and since v4.5.0/v4.7.0).

- The issue also claims v6.8.0 makes the bulk READS obsolete, and they were kept: "read this now" and "read
  this every N hours" are two different questions, and a run button an administrator presses while looking at
  one group of machines is not a schedule. The pane says so in the exclusion list rather than leaving the
  question open.

- Building the view sends NO agent command at all - bn_index and bn_details read what the engines already
  stored, through the canonical store map of v6.8.0 (obj.icResultsMap). Because of that the count line always
  states how many devices have a stored listing against how many exist: "no device has that account" and "no
  device was ever asked" must not look the same, and an empty view says "never asked" and names where to read
  the devices.

- The eight branches are the ONE part of the register with no device picker, and that is the rule rather than
  a breach of it: the devices of a name are the RESULT of a search, so there is nothing to tick and nothing to
  drop down. bkSelect hands the pane over before the picker skeleton is built; the area never calls
  dpLoad/dpRender/dpSelection and contains no select of machines (asserted). Its only selects choose what to
  group by, which operation to run and which well-known identity to use - properties of the view and of the
  write. The plugin still has exactly one device selection.

- No state file: the module stores nothing of its own, which is also why the entry file only grew by two lines
  (it is at 299 of the 300 check.js allows - a module name in the modules list costs no line at all when the
  line it joins is not yet full). The audit log by-name.log gets one fleet line plus one node-id-PREFIXED line
  per device touched, so it works as a device log and is the twenty-first one the Manage dialog offers; a run
  through this module never passes an owning engine's handler, so without those lines a device's own log would
  not know it was changed from here. It never contains a password or a SID, and it contains the group name
  only where that name is a label - a profile directory, an IP prefix, a registry path and a rule pattern are
  left out, exactly as the owning engines' logs leave them out.

- Fixed on the way, found by this view because it is the first surface that groups every stored name of a
  fleet in one place: the two name-keyed maps of shUnknownTarget/shProtectedTarget in lib/shares.js were plain
  objects, so for a share literally named __proto__ the assignment names[name] = true set the PROTOTYPE
  instead of a key and the lookup answered "not a share this listing reported" - the share could be listed but
  never changed. Both maps are Object.create(null) now. Same class as the v5.5.1 fleet-index fix, and pinned by
  a test that blocks Everyone on a share called __proto__.

- Tests: 104 new assertions - tools/test-plugin.js now 1542 PASS + 11 SKIP over 119 steps, tools/test-views.js
  230, tools/test-panel.js 259, tools/check.js 361 (383 help keys, 24 of them new). The plugin step drives the
  real module against a mocked fleet of six devices (two Windows with listings, one Linux, one offline, one
  macOS, one never listed) and asserts the variance reporting, that no target leaves the server, that each
  script carries its own device's identity, that the agent's own service and an unreadable configuration are
  refused per device without stopping the others, that the default route and a DHCP switch on the default
  adapter are refused while a DNS write is allowed, that a policy value keeps its own hive per device, that a
  mutation keeps the normal process priority (the v6.8.0 rule lowers it for reads only), and that a password
  travels base64 with no transcript on the device. The panel tests EXECUTE the pure builders with answers
  shaped like the real ones, so a renderer that reads a field the route never sends is caught here rather than
  by an administrator. The frozen panel inventory was regenerated in the same commit: 315 ids, 226 help texts.

- Docs: README (the feature, the eleven groupings, the variance rule and the typed-name gate), SECURITY.md (a
  section of its own: no new channel, the identity rule, the confirmation model, the blast-radius bounds, and
  the shares.js fix), AGENTS.md (module row, the three route contracts, the extracted template members, the
  shares row, feature 24, the log file, the bulk-tree and device-log counts, a paragraph in the
  device-selection section, the entry-file budget and the testing counts).

- Version bumped in config.json, package.json and the inventoryscanner.js file header (6.8.0 -> 6.9.0).

---

v6.9.1: read the Administrative Templates correctly - a category-only ADMX no longer inflates the policy count, and a measurement tool documents what the device's own definitions really contain (this release)

- Fixed a phantom count in the ADMX index that BOTH gp_list and gp_admx build on the device. `@($null)` in
  PowerShell is an array holding ONE $null element, so `foreach ($invAp in @($xml.policyDefinitions.policies.policy))`
  iterated once for an ADMX that declares no policy at all. Measured on a real Windows 11: 2 of the 224 files
  (Windows.admx and WindowsProducts.admx declare categories and products only) made the loop report
  `admxPolicies` = 3562 where the true count is 3560. The index MAP was unaffected - a null policy yields no
  value name and adds no entry, so no registry value was ever joined to a wrong definition - but that count is
  the evidence that the index is complete, and a number that is wrong by two on this machine is wrong by
  however many category-only files the next Windows build ships. One `if ($invAp -eq $null) { continue }` guard
  in each of the two scripts, the same family as the per-policy `try` that v6.4.0 added after a definition
  without <elements> silently dropped 458 of 3560 policies.

- The correction was found by an INDEPENDENT cross-check, not by reading the code: a dependency-free Node scan
  of the same 224 files counted 3560 `<policy>` elements while PowerShell counted 3562, and the difference was
  traced to exactly the two category-only files. That is why the new tool carries a self-check - it compares
  its parsed tag count against a raw count per file and FAILS by name instead of reporting a quietly short
  inventory. A green run is not evidence; a number counted twice by different means is.

- Added tools/gen-privacy-table.js, the evidence tool for the Windows privacy layer that issue #25 asks for. It
  reads the Administrative Templates of a real Windows machine and reports which privacy-relevant group
  policies exist there, with their registry key, value names, value types and the enumerated values that mean
  enabled or disabled - resolved from the ADML in the language that device actually has. It follows the
  gen-license-meta.js pattern: evidence in, nothing invented, and whatever cannot be resolved is REPORTED
  rather than guessed. It has no dependencies, prints SKIP and changes nothing on a machine without a
  PolicyDefinitions folder (so CI on Linux is unaffected), and it is not wired into the plugin yet - this
  release ships the measurement, the feature comes next.

- Three traps it had to learn, all measured, all of them silent:
  (1) TWO of the 224 ADMX files are UTF-16LE (`Search.admx` 66,032 bytes and `Camera.admx`), not UTF-8 like the
  other 222. Read as UTF-8 they decode to garbage with NUL bytes between every character and a tag scanner
  finds ZERO policies in them, without any error - which dropped all 50 Search policies (AllowCortana,
  AllowSearchToUseLocation, DisableWebSearch, AllowIndexingEncryptedStoresOrItems, ...) and both Camera
  policies from the first inventory. A privacy list missing exactly the search and camera settings would have
  looked complete. The tool now sniffs the BOM. The plugin itself was never affected: PowerShell's `[xml]`
  load detects the BOM even when `-Encoding UTF8` is passed, verified on both files.
  (2) An EXISTING language folder is not a USABLE one: `en-US` exists on this machine and is EMPTY (0 files)
  while `de-DE` holds all 224 .adml. Testing for the folder resolved no display name at all. The tool now
  layers every language that actually contains .adml files, first match wins. `gp_admx` already did this
  correctly by testing the concrete `<base>.adml` per language and falling through.
  (3) ADMX NESTS: an `<enum>` carries its allowed values as `<item><value><decimal value="0"/></value></item>`,
  so scanning `<elements>` for `decimal` as well as `enum` invented three phantom value rows per
  `LetAppsAccess*` policy. Only direct children are read now. Related: a simple boolean policy carries
  `valueName` as an attribute of `<policy>` itself with `<enabledValue>`/`<disabledValue>` as its direct
  children, not inside `<elements>` - both shapes have to be read, which is why `DisableAdvertisingId` first
  reported no value name and now correctly reports `DisabledByGroupPolicy`.

- Measured inventory of a real Windows 11 (224 ADMX files, 3560 policies: 1723 Machine / 1085 Both / 753 User,
  382 categories): 3621 of 3672 registry keys (98.6 %) lie under the two roots this plugin is allowed to write,
  only 51 elsewhere and none of them a privacy setting. A category filter finds 367 privacy-relevant policies,
  321 of them machine-scope, and **274 machine-scope policies under a writable root** - the surface a privacy
  feature can actually reach without widening the group-policy engine's boundary by one byte. The biggest
  privacy categories are Search (44), AppPrivacy (30), DeliveryOptimization (29), DataCollection (22).

- The reason this is measured rather than downloaded: no external list is both permissively licensed and
  machine-readable in a form this plugin may consume. winutil (MIT) is not valid JSON at all - 295 raw control
  characters inside its string literals, the first at byte offset 2204 - and only 36.4 % of its registry writes
  are under the two roots; privacy.sexy is AGPL-3.0 and 100 % scripts; the Microsoft Security Compliance
  Toolkit is structurally ideal (95.8 %) but "All rights reserved"; the GPO reference spreadsheet is licensed
  for "internal, reference purposes" only; DISA STIGs are the cleanest licence of all (US Government work) but
  a security list at 67.7 %; the Policy CSP documentation is the richest content but its GitHub repository has
  been DELETED, so nothing is pinnable. And the device's own ADMX needs no download, has no licence question,
  and cannot go stale - it ships with the build it runs on, which the data proves: this machine's AppPrivacy
  category contains LetAppsAccessSystemAIModels, LetAppsAccessHumanPresence and
  LetAppsAccessGraphicsCaptureProgrammatic, which no 2024/2025-era list contains.

- Tests: one new assertion (1543 PASS + 11 SKIP over 119 steps; views 230, panel 259, check 361), pinning the
  null guard in BOTH the list script and the admx search script and its position before the counter it guards.

- Version bumped in config.json, package.json and the inventoryscanner.js file header (6.9.0 -> 6.9.1).

---

v6.10.0: Windows privacy management - the device's own Administrative Templates are the authority, a small curated table is the opinion, and the gap between them is reported instead of hidden (issue #25) (this release)

- The issue asks for the privacy settings that tools like O&O ShutUp10 or the Chris Titus Tech winutil change,
  manageable per device, in bulk and as a template, and asks for a "regularly curated list with a matching
  license" to be downloaded - warning itself that otherwise the feature "will deprecate rather quickly because
  MS is constantly changing and adding bad stuff". Every downloadable candidate was examined and each one fails
  on exactly one axis: winutil is MIT but its config/tweaks.json is NOT VALID JSON (295 raw control characters
  inside string literals, the first at byte offset 2204, so JSON.parse refuses it) and only 36.4 % of its 121
  registry writes are under the two roots this plugin may write; privacy.sexy is AGPL-3.0 and 100 % scripts; the
  Microsoft Security Compliance Toolkit is structurally ideal (95.8 % under the two roots, flat regex-safe XML,
  per Windows release) but "All rights reserved"; the GPO reference spreadsheet is licensed for "internal,
  reference purposes" only; the DISA STIGs have the cleanest licence of all (US Government work, 17 U.S.C. 105)
  but are a security list at 67.7 %; the Policy CSP documentation is the richest content but its GitHub
  repository has been DELETED so nothing is pinnable; and dooblpls/json-gpo has the ideal shape (3580 policies,
  98.9 % under the two roots) but an unverifiable licence - the README claims MIT while there is no LICENSE
  file, no copyright holder and a broken link. Microsoft also deleted Microsoft/WindowsAutopatchIntune, so any
  design that loads from a Microsoft repository at runtime stands on sand.

- So the authority is the device, and that is measured rather than assumed. On a real Windows 11 the 224 ADMX
  files define 3560 policies (1723 Machine / 1085 Both / 753 User) in 382 categories, and 3621 of their 3672
  registry keys (98.6 %) lie under the two roots the group-policy engine already writes - only 51 are elsewhere
  and none of them is a privacy setting. A category filter finds 367 privacy-relevant policies, 321 of them
  machine-scope, and 309 machine-scope and writable. That source needs no download, carries no licence question,
  and CANNOT GO STALE because it ships with the build it runs on - which the data proves: this machine's
  AppPrivacy category contains LetAppsAccessSystemAIModels, LetAppsAccessHumanPresence,
  LetAppsAccessGraphicsCaptureProgrammatic and LetAppsAccessGazeInput, which no 2024/2025-era list contains.
  winutil is thereby demoted from SOURCE to a one-time inspiration for the curated layer, and its invalid JSON
  stops mattering because the repair runs once, in a tool, under review - never at runtime on a server.

- THREE LAYERS, because "no maintenance" and "no false security" pull in opposite directions. (1) THE DEVICE is
  the inventory: gp_admx, extended in this release, answers what a build defines with its key, value names,
  value type and the values that mean enabled or disabled, resolved from the ADML of a language that machine
  actually has. (2) privacy-table.json is a small curated OPINION: 46 recommendations in five groups (diagnostic
  data, consumer features, search and Cortana, activity, app access), each with an own-written note and a caveat
  where one is due. (3) THE GAP IS REPORTED: the census says how many privacy policies this build has, the table
  says how many this plugin has an opinion about, and the categories nobody curated yet are named - so a Windows
  upgrade that adds a category becomes visible instead of silently missing. An omission nobody wrote down is
  indistinguishable from an oversight, which is the rule IC_EXCLUDED and BN_NOT_BY_NAME already follow.

- gp_admx grew two modes beside the free-text search, because one run has to answer a whole inventory: a BATCHED
  exact-name lookup (`names`, up to GP_MAX_ADMX_NAMES 200; one unusable name refuses the whole list, since a
  silently dropped name would answer "this device does not define that policy") and a CATEGORY CENSUS
  (`census:'true'`, one row per category with its policy count). Both measured at ~3.3 s per run regardless of
  mode, against ~14 minutes for 274 single searches - which is what makes a per-device privacy inventory
  possible at all. The census is internally consistent: its category counts sum to exactly the policy count,
  with 0 policies unaccounted for. New stored fields admxNames/admxCensus/admxCategories, carried over like the
  other admx fields so a later listing cannot wipe them.

- lib/privacy.js owns NO CHANNEL and writes nothing itself: no session, no marker, no script, no pending map and
  no state file. Every write is a set/remove operation handed to the group-policy engine through its own bulk
  runner, so the two writable roots are re-checked ON the device, every result names the previous kind and value
  of what it changed, and the audit trail is that engine's own log - a privacy write IS a policy write, so there
  is no second place to look. Consequence: the module needs NO line in the entry file (the table is read from
  obj.pluginDir beside cpe-table.json), which matters because the entry is at 299 of the 300 lines check.js
  allows. The browser sends policy NAMES from the table and never a registry path: the panel contains no path
  and no registry command of its own, asserted.

- Confirmation and blast radius follow the established bulk shape. A run needs the explicit riskAck naming the
  device count; at most GP_MAX_OPS (20) recommendations per run, because one run is ONE policy session on one
  device - and the largest curated group has 18, which is why the groups exist and why a whole group always
  fits (asserted, not assumed). A name that is not in the table refuses the whole run naming it. And if the
  group-policy engine's own sanitizer will not accept the operations the table produces, the WHOLE FLEET run is
  refused, because that is a bug in the table and not something to work around per device - pinned by a test
  that runs every curated group through gpSanitizeOps in both directions.

- RESTORE is a real operation, not a zero: removing the value gives the setting back to the Windows default and
  to whatever a domain policy defines, and a policy that is not configured is not the same as one set to 0. The
  ADMX says so itself - 63 of winutil's registry writes carry OriginalValue "<RemoveEntry>", which is exactly
  the engine's existing remove operation, so no new undo semantics were invented.

- The curation was done from Microsoft's own explainText for each policy, never from its name, because the names
  lie in both directions and the validator caught every case: LimitEnhancedDiagnosticDataWindowsAnalytics is
  INVERTED (1 = collection ON, so the recommendation is 0); AllowTelemetry = 0 is documented as supported only
  on Enterprise, Education and Server editions, so 1 is recommended and the caveat says why;
  DisableWindowsConsumerFeatures is likewise Enterprise/Education only; AllowCommercialDataPipeline and
  AllowWUfBCloudProcessing are documented as 1809-only and AllowBuildPreview as supported only up to 1703, so
  all three are excluded rather than written to a value that does nothing; four plausible-sounding names
  (DisableSyncMySettings, AllowActivityContinuation, DisableLocation, DisableSensors) DO NOT EXIST on this build
  at all; DisableDiagnosticDataViewer is excluded because its name reads like privacy and its effect is the
  opposite - it hides from the user what Microsoft collected; and 18 policies declare several value names, so a
  recommendation that did not name one could have written to a per-app package list instead of the setting. All
  fourteen exclusions are carried in the table with their reason and rendered in the pane.

- tools/gen-privacy-table.js generates the shipped table and is the gate: it REFUSES TO WRITE unless every
  recommendation resolves against a real ADMX, is machine-scope (a service agent can never write the signed-in
  user's HKCU), sits under one of the two writable roots, names exactly one value, and recommends a value the
  definition itself declares. The loader re-runs the same validation because the file on disk is data and may
  have been edited. It follows gen-license-meta.js: evidence in, nothing invented, whatever cannot be resolved
  is reported rather than guessed, and SKIP with no change on a machine without PolicyDefinitions so CI on Linux
  is unaffected. tools/privacy-recommendations.json holds the editorial half, so opinion and fact are separable
  and a regeneration cannot lose a human decision.

- The table ships NO display names. They belong to each device and its language and are resolved there at run
  time - measured on this machine, where en-US EXISTS but is EMPTY while de-DE holds all 224 .adml, so a
  language folder that exists is not yet a language folder that is usable. AllowTelemetry therefore answers
  "0 = Diagnosedaten deaktiviert (nicht empfohlen) / 1 = Erforderliche Diagnosedaten senden / 3 = Optionale
  Diagnosedaten senden" on a German device and the English equivalents on an English one, from the same table.

- Two real defects were found by measuring instead of reading, and both are fixed here. (1) Search.admx (66,032
  bytes) and Camera.admx are UTF-16LE while the other 222 ADMX files are UTF-8; read as UTF-8 they decode to
  garbage with NUL bytes between every character and a tag scanner finds ZERO policies in them, without any
  error - which silently dropped all 50 Search policies (AllowCortana, AllowSearchToUseLocation,
  DisableWebSearch, AllowIndexingEncryptedStoresOrItems, PreventIndexOnBattery) and both Camera policies from
  the first inventory. A privacy list missing exactly the search and camera settings would have looked
  complete. Only an INDEPENDENT cross-check exposed it (PowerShell counted 3560 policies, Node 3508 - the
  difference was in the reading, not the parsing), so the generator now compares its parsed tag count against a
  raw count per file and FAILS BY NAME instead of reporting a quietly short inventory. The plugin itself was
  never affected: PowerShell's [xml] load detects the BOM even when -Encoding UTF8 is forced, verified on both
  files and across all 224 (difference 0). (2) An ADMX <enum> carries its allowed values as
  <item><value><decimal value="0"/></value></item>, so scanning <elements> for decimal as well as enum invented
  three phantom value rows per LetAppsAccess policy; only direct children are read now. Related: a simple
  boolean policy carries valueName as an attribute of <policy> itself with enabledValue/disabledValue as its
  direct children, not inside <elements> - both shapes have to be read, which is why DisableAdvertisingId first
  reported no value name and now correctly reports DisabledByGroupPolicy.

- UI: one branch of the Manage dialog (Devices > a device > Manage > Group policy > Privacy) and one option of
  the bulk tree in the SAME group, so an option is found in the same place whether it is done for one machine or
  for many; a device template already carries group-policy definitions, so the third surface the issue asks for
  needed no new mechanism. No new page, no new register, no device drop-down and no device-list column. The
  fleet option uses the SHARED picker like every other bulk option - unlike the v6.9.0 by-name branches, whose
  devices are a search result. The pane is built from pure html functions like every other area of this panel,
  so tools/test-panel.js executes them with a mock answer instead of an administrator finding the bug.

- "Not set" and "never read" are separate states with separate wording, and an availability check that never
  ran answers checked:false rather than "everything is defined here" - collapsing either pair is how a device
  nobody ever looked at comes to appear clean. A device whose policy values were never listed shows the reason
  and names the branch that reads them.

- Tests: 85 new assertions - tools/test-plugin.js now 1597 PASS + 11 SKIP over 120 steps, tools/test-views.js
  242, tools/test-panel.js 281, tools/check.js 369 (394 help keys, 11 of them new). The plugin step validates
  the SHIPPED table (every entry passes the loader's own re-validation, every key is under a writable root,
  every recommendation has an own-written note, the edition caveats and the inverted policy are present, the
  four nonexistent names and the deprecated ones are in the excluded list with their reasons), then drives a
  mocked fleet of five devices and asserts the four honest states, the case-insensitive join between the ADMX
  key and the registry key, that a Linux device is told group policy is a Windows facility, that a missing table
  is REPORTED rather than papered over, that the census splits covered from uncovered categories, that a
  recommendation becomes exactly one set operation of the gp engine and a restore becomes a remove with no
  value, that the group-policy sanitizer accepts every curated group, that one run per online Windows device
  goes out on the gp session while Linux and offline devices are skipped with a reason, that the check run is a
  READ and therefore lowers its process priority while the apply run does not, and that the audit trail lands in
  the group-policy engine's own log with no second log file. The frozen panel inventory was regenerated in the
  same commit: 320 ids, 237 help texts.

- Docs: README (the feature, the measured numbers, the three layers and the honest limits), SECURITY.md (a
  section of its own: why no external list is fetched or shipped, why the device is the authority, how the
  curated layer is machine-checked, that no boundary is widened, why honesty is a security property here, and
  both measured defects), AGENTS.md (module row, the four route contracts, the extended gp_admx, feature 25, the
  two shipped artefacts, the tool's new modes, the panel-structure and testing counts).

- Version bumped in config.json, package.json and the inventoryscanner.js file header (6.9.1 -> 6.10.0).

---
v6.10.1: the privacy branch becomes a view of everything the device defines - the 46 recommendations are marked inside it instead of being the feature, and any browsed policy can be written (issue #25) (this release)


- Reworked the framing of the v6.10.0 privacy branch after review. As shipped, the pane presented the 46
  curated recommendations as the feature and listed the remaining 263 privacy policies of a build as a gap,
  which read as "this plugin can do 46 privacy settings" and turned the gap report into a to-do list. Both
  readings were wrong: every privacy policy a device defines was already reachable through the Policy values
  branch, and the recommendations are a researched subset rather than a limit. The branch now leads with what
  the DEVICE defines, marks the recommendations inside it as a badge, and states the gap as one number. The
  table itself is unchanged - no recommendation was added, removed or reworded.

- lib/grouppolicy.js: gp_admx gained a CATEGORY filter beside the free-text search and the v6.10.0 batched
  name lookup (gpCleanAdmxCategories, gpBuildAdmxScript(query, names, census, categories), blob field k,
  $invKSet). The match order is names, then categories, then query, so an existing search or batch behaves
  exactly as before, and a category run uses the wide GP_MAX_ADMX_NAMES cap instead of GP_MAX_ADMX_HITS
  because one category holds more policies than a search should return. The answer says what was asked
  (askedCategories, stored as rec.admxAskedCategories), so a category browse and an availability check - which
  write the same admxHits field - cannot be confused. Measured live on a real Windows 11: AppPrivacy answers 30
  policies in 39 KB, Search 50 in 23 KB, an unknown category 0 without pretending to be an error, each run
  about 3.4 s.

- Fixed a defect that dated from v6.4.0 and that only the browse exposed: a gp_admx SEARCH hit read the
  element-level valueName for its option list but never appended it to valueNames, so every policy whose value
  name lives in an <elements> block instead of on the <policy> element answered an empty list. Measured on this
  machine, that hit AllowTelemetry and the whole LetAppsAccess* family - exactly the policies a privacy feature
  writes to. gp_list was never affected because gpAdmxIndexLines always did both, which is why the omission
  survived unnoticed.

- lib/privacy.js: two routes and the gate between them. pv_browse (nodeId, category) asks ONE device for every
  policy of ONE category through that filter - a read, so it runs at the lowered process priority every read
  uses since v6.8.0, and it refuses a malformed id, a non-Windows device, an unusable reference and anything but
  exactly one category. pv_set (nodeId, policy, valueName, value, confirm) writes ONE declared value of ONE
  browsed policy or removes it again through gpBulkRun. pvValidateWrite is the single gate and resolves
  everything against the device's own stored admxHits: an unknown policy is refused naming the browse, a key
  outside the two group-policy roots is refused as read-only, a value name the device did not declare is
  refused rather than written, and a value the definition does not declare is refused listing the ones it does.
  The typed device name is required exactly as for gp_apply, and gpSanitizeOps runs afterwards, so a value that
  slipped past this gate is still refused by the engine that owns the write. pvBrowseView joins every browsed
  policy to the value this device currently has and to its recommendation, pvDeclaredValues falls back to the
  documented 1/0 for a boolean that declares none of its own and marks it IMPLIED rather than presenting an
  inference as a fact, and pvTypeOf maps ADMX element kinds onto the group-policy engine's own vocabulary
  instead of adding a second list of registry kinds. The module still owns no channel, no state file and no
  line in the entry file.

- views/partials/js/privacy.handlebars: the pane now renders the census as the real inventory - pvCoverageHtml
  counts what this build defines and says out loud that all of it is readable and writable here, that the
  recommendations are a subset and that the small number is the number of opinions rather than of settings.
  pvCategoryListHtml lists every privacy category of that build with its policy count, how many
  recommendations it has and a browse button. pvBrowseHtml shows one row per WRITABLE VALUE with the values the
  device's own definition declares, the recommendation preselected, what the machine has now, and a write or
  remove pair; a policy the plugin may not write says so in its row instead of offering a button the server
  would refuse, and the pane prints no registry path of its own. pvGapHtml shrank to one number plus a
  collapsed category list that states the uncovered ones are not blocked. Five new help keys, and the bulk pane
  now says it writes recommendations rather than implying it is the whole privacy surface.

- tools/test-views.js: every ten-dash area banner in the composed script must now be UNIQUE. This release ran
  into exactly that trap - the v6.10.0 help keys had been grouped under section markers that copied the area
  banners verbatim, so the slicing found the marker inside the help registry and six structural assertions
  passed while reading the wrong 7 KB of a 935 KB page. Three markers in js/help.handlebars were reduced to
  three dashes (including a pre-existing collision with the device-templates banner that had been sitting there
  since v6.6.0), the privacy area banner is documented as frozen because tests anchor on its exact text, and
  all 36 banners are now asserted distinct.

- CONTRIBUTING.md: a maintenance section for privacy-table.json, which the two other curated tables do not
  need because they are re-downloaded by running servers while this one ships inside the plugin. It documents
  the split between the editorial seed (tools/privacy-recommendations.json) and the generated facts, the
  six-step process, what the generator refuses and why, that a re-pin which changes an entry's facts requires a
  human re-read of its explainText because no tool can check MEANING, that dropping counts are the shape of the
  UTF-16 incident and must be explained before committing, that the uncovered policies are not a to-do list,
  and that every one of these rules binds a maintainer who is an AI agent just as it binds a human one.

- Tests: 42 new assertions - tools/test-plugin.js now 1626 PASS + 11 SKIP over 121 steps, tools/test-views.js
  250, tools/test-panel.js 286, tools/check.js 369 (399 help keys, 5 of them new). The plugin step drives the
  category filter (match order, wide cap, validator, the valueNames fix, askedCategories), pv_browse (refusals,
  one dispatch on the gp session, read priority, offline reported not queued), the browse view (browse:null
  before anything was browsed, the join to the current value, the recommendation as a badge, the two
  not-writable cases), pv_set (unknown policy, undeclared value listing the declared ones, outside-roots,
  no value name, typed name required before anything is dispatched, a smuggled path or hive ignored, an
  invented value name refused, a policy with several value names needing the request to choose one, empty value
  becomes a remove, a busy device skipped with a reason) and the route gates. The panel step executes the four
  new pure functions with a mock browse answer. The frozen panel inventory was regenerated in the same commit:
  321 ids, 242 help texts.

- Docs: README (the branch shows everything a device defines, the recommendations are a marked subset, the gap
  is one number), SECURITY.md (v6.10.1 widened what is VISIBLE and not what is writable, why pv_set stays
  inside the old boundary by construction, and the valueNames defect with what it hit), AGENTS.md (both module
  rows, the gp_admx and pv_get contracts, two new route rows, feature 25, the banner-uniqueness rule, the
  panel-structure and testing counts, and CONTRIBUTING.md plus SECURITY.md in the file layout),
  tools/gen-privacy-table.js (--seed and --validate in the usage block).

- Version bumped in config.json, package.json and the inventoryscanner.js file header (6.10.0 -> 6.10.1).

(this release) v6.10.2: fix linux deleteprofile, privacy availability and policy scope, watchdog keeps listings

- Linux local users: deleteprofile was refused on every device with "unusable profile id". luSanitizeOp returns
  only op and sid for it, and the apply script read its tab-separated fields with POSIX read, which collapses the
  empty name and third field, so the sid landed in the name slot. All six Linux apply scripts (tasks, services,
  shares, local users, printers, network settings) now separate their fields with the ASCII unit separator
  U+001F read with IFS set to that character, and an empty field stays in place instead of shifting the rest.
- Privacy: the availability check (pvAvailability) only runs for a batched name lookup. A category browse or a
  search no longer marks every recommendation as "never asked" or "not defined" on the device.
- Privacy: a policy whose definition is USER scope is refused by pvValidateWrite. pv_set writes HKLM only, so a
  per-user policy would have been recorded as a machine value under the wrong hive.
- Privacy: an option label of a policy definition is escaped like its value in the browse pane. The label comes
  from an ADML file, which is device text.
- Group policy: a run whose answer cannot be read (gpShape with null) keeps the stored values instead of replacing
  them with empty lists. The carry-over of the last listing already existed; only the empty-list path was wrong.
- Watchdogs of startup, local users, network, tasks, services, shares, printers and group policy keep the previous
  stored listing and set only error=timeout and a fresh time, the same rule the apply branches follow. Before, a
  timed-out listing wiped the rows the admin had just looked at.
- Services: a create is excluded from the existing-service, owner and Unknown-StartMode checks. A free name now
  reaches New-Service; an existing name is still refused by the first branch.
- Scheduled tasks: a Windows task name may no longer contain a wildcard or a bracket. Get-ScheduledTask -TaskName
  treats * and ? as patterns, so a name of * could pick and change or delete an arbitrary task.
- Shared folders: the delete and revoke notes ("only the export was withdrawn") are written only when the file
  change and the exportfs reload both succeeded, so a failed write is never reported as a removal.
- CSV: a formula character after leading spaces is neutralized too. The protection for a leading tab or CR stays.
- Bulk operations: a run that started no device says so instead of reporting success.

- Documentation: the security reporting hint no longer asks for a public issue. The template area count is eight
  (startup, services, shares, network, tasks, printers, group policies, restrictions) everywhere, the pending map
  count is seventeen, and the partial counts in AGENTS.md are 13 panels and 35 JS partials.
- Tests: tools/test-plugin.js 1633 PASS + 11 SKIP over 121 steps (new assertions cover the watchdog of every other
  engine keeping its listing, the group-policy null answer, the USER-scope refusal, the services create branches,
  the U+001F separator in the six Linux scripts and the task name wildcards); tools/test-views.js 251 (the option
  label escape); tools/test-panel.js 286; tools/check.js green.

Version bumped in config.json, package.json and the inventoryscanner.js file header (6.10.1 -> 6.10.2).

(this release) v7.0.0: by-name options in their own groups, restriction test in bulk, device name stays visible

- Bulk operations: the by-name group is gone. Each by-name option now sits in the group of the thing it flips
  (accounts, network, startup, services, shares, printers, policy and restrictions), so an option is found where
  its topic is and not in a separate tree. Nothing was lost: the test that checks every former batch operation still
  passes with the same operations, now 33 options in 14 groups.
- Restrictions: "would these programs run?" has its own branch, Test restrictions, in the Manage dialog of a device.
  The Software restriction and AppLocker branches point to it instead of repeating the question, because one test
  answers for both mechanisms. In bulk, Test restrictions asks every selected online Windows device the same
  question (new route sr_bulk_test, read-only, so no acknowledgement). The SRP panel explains the default level and
  the three flags in plain words under the controls, not only in the hover text. A stopped AppID service now links to
  the Services branch of the same device.
- Device list: the Manage button sits in the device cell, and the device name stays visible when the table scrolls
  sideways (the first column is pinned). The separate action column is gone, so the table has eighteen columns.
- Manage dialog: a Refresh button sits in the dialog header next to Close. The texts that said "press Refresh when
  the device answered" now name it, because the button they meant was not visible.
- Documentation: the description in the plugin manifest and the README introduction name the whole scope of the
  plugin, not only inventory and vulnerabilities. Two broken arrows in the README (a double space instead of the
  path separator) are fixed, and the restriction paragraph names the new test.
- Security reporting: SECURITY.md asks for vulnerabilities to be reported as issues again, as the maintainer decided.
- Maintenance: no tool reads HTML with a regular expression any more. tools/html-blocks.js finds each tag by position
  and compares the count of opening tags with the blocks it extracted; check.js fails when a lib or tools file
  contains such a regex. This answers the GitHub code scanning finding on tools/test-panel.js.
- Tests: tools/check.js 421 PASS (including the new no-regex rule), tools/test-plugin.js 1633 PASS + 11 SKIP over
  121 steps, tools/test-views.js 251, tools/test-panel.js 289. The frozen panel inventory was regenerated because the
  dialog header gained the Refresh button and the device table lost its action column.

Version bumped in config.json, package.json and the inventoryscanner.js file header (6.10.2 -> 7.0.0).

(this release) v7.0.1: scroll bar above the device table, plain-language SRP levels, protected Windows folders, profiles and printer shares in by-name

- Device list: a scroll bar sits above the table and moves it sideways, so it is in reach without finding the thin bar at the bottom of a wide table. It shows the full width and disables itself when nothing needs scrolling.
- Restrictions: "Basic user" is explained in plain words - it applies to standard accounts only, a local administrator is not limited by it. The default level shows in red when it is Unrestricted ("the security risk") and in green when it is not.
- Restrictions: a BLOCKING rule (SRP level 0, AppLocker deny) on Windows own folders is refused before anything reaches a device - %SystemRoot%, %ProgramFiles%, %ProgramFilesDir%, %ProgramFilesDir (x86)%, %ProgramW6432Dir%, C:\Windows, C:\Program Files, C:\ProgramData. Such a rule would stop Windows itself. An allow rule there is still accepted. Hash and publisher rules are not covered by this check yet (their file path is not checked against these folders).
- By name: Windows account names are compared case-insensitively, so "smith" and "Smith" are one account. The name shown stays the spelling the device reported.
- By name: user profiles are their own tree entry, separate from local accounts, with their own help text.
- By name: printer shares no longer appear under shared folders.
- Privacy is its own group in the Manage dialog and in Bulk operations, no longer a branch of group policy.
- Privacy: the bulk preview of one group lists its recommendations. Before, the preview was built from a table that did not carry the entries, so every group read "No recommendation in that group".
- Tests: tools/check.js 421 PASS, tools/test-plugin.js 1634 PASS + 11 SKIP over 121 steps (new: the protected-folder refusal, SRP and AppLocker), tools/test-views.js 251, tools/test-panel.js 289. The frozen panel inventory was regenerated for the new scroll bar and its help text.

Not in this release, on purpose:
- A policy enforcement on connect and a managed group-policy editor are planned for 7.1.0 and are not part of this release. Nothing in this release writes to a device without a button press.
- The browser layout of the scroll bar and the sticky device name is not checked in a browser; the tests check markup and structure only.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.0.0 -> 7.0.1).

(this release) v7.1.0: group policy enforcement on connect - the one feature that writes to devices without a button press, off by default

- New feature, deliberately the one exception to "nothing runs on its own": when an agent of a device group the admin selected connects, the Windows policy values the admin saved are written to that device, and gpupdate /force runs there only after a write that succeeded. Off by default. While off nothing happens at all.
- Limits, all enforced on the server and again before every run: only the device groups the admin selects (an empty selection runs nothing); at most 20 saved definitions, validated as ONE list by the group-policy sanitizer (one unusable definition refuses the whole list); the same write a bulk policy write sends, so the device re-checks the two writable roots itself; at most one run per device per hour; no run while the device holds another task; no timer, no sweep, no fleet loop.
- gpupdate is forced only after a result that says ok for that device. A refused definition is never followed by a refresh, and a timed-out apply drops its pending verdict instead of keeping it.
- Settings: a new section "Group policy on connect" with the switch, the device groups, the force option and the list of definitions. Switching it ON asks for confirmation in the page and is refused by the server without a group or without a definition. A save stores only this section; every other section of the settings file is kept.
- Routes pe_get (read, no device traffic) and pe_save (validate the whole section, then store). Module lib/gpoeditor.js; the connect hook in lib/collector.js calls it after the usual stagger delay; lib/grouppolicy.js hands an apply answer to it.
- Documentation: SECURITY.md describes the exception to the trust model, AGENTS.md has the module and route rows, README names the feature and what it does not do.
- Tests: tools/check.js 432 PASS, tools/test-plugin.js 1649 PASS + 11 SKIP over 121 steps (new: 15 assertions for the connect rules and the settings save), tools/test-views.js 251, tools/test-panel.js 294 (new: 5 assertions that run the settings area in the page sandbox). The frozen panel inventory was regenerated for the new area and its help texts.

Not verified:
- The connect enforcement has NOT been run against a real Windows device. The tests check the script that is sent, the decisions and the refusals, not what Windows does with it. Run it first on a test device in a test group.
- The settings area has not been checked in a browser.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.0.1 -> 7.1.0).

(this release) v7.1.1: device list keeps its header and scroll bar in view, camera and microphone stay out of the recommended blocks

- Device list: the table now scrolls inside its own box, so the header row and the sideways scroll bar above it stay in view while the page or the table moves. Before, the header was pinned only against a box that never scrolled vertically, so it moved away with the page.
- Privacy: camera and microphone are never recommended as a block. Both stay at 0 (the user decides), because a fleet-wide deny breaks every video and voice call. The data already said this; a new test now keeps it that way across future table updates, so a recommended deny cannot creep in unnoticed.
- Tests: tools/check.js 432 PASS, tools/test-plugin.js 1650 PASS + 11 SKIP over 121 steps (new: the camera and microphone recommendation), tools/test-views.js 251, tools/test-panel.js 294.

Not verified in a browser: the pinned header and scroll bar, and the layout of the device list. The tests check markup and structure only.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.1.0 -> 7.1.1).

(this release) v7.1.2: applied GPOs lists only real objects, sideways scroll bar works on its own line

- Group policy: "Applied GPOs" showed about 25 empty rows marked "applied" under the real objects. The gpresult reader took every GPO element of the report, including elements without a name. The reader now skips a GPO without a name, and the stored answer keeps only named objects, so older results are cleaned too.
- Device list: the sideways scroll bar sat inside the scrolling table box, so it moved with the table and the table did not move when it was dragged. The bar now sits on its own line above the table box, and the box holds only the table.
- Tests: tools/check.js 432 PASS, tools/test-plugin.js 1651 PASS + 11 SKIP over 121 steps (new: applied GPOs keep only named objects), tools/test-views.js 252 (new: the scroll bar sits outside the scrolling box), tools/test-panel.js 294. The frozen panel inventory was regenerated.

Not verified in a browser: the scroll bar and the applied GPOs view. The tests check the report reader and the markup only.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.1.1 -> 7.1.2).

(this release) v7.1.3: policy editor - the whole policy tree of a device, written to the selected devices where they report the policy

- New: a Policy editor in Bulk operations, group Group policy. "Read the tree of the first selected device" shows every policy that device reports, grouped by its categories, with its current value, the values it accepts and whether it is writable. A policy is writable only where the device reports it; a user-scope policy or a key outside the two writable roots is listed with its reason.
- New: writing one value of one policy to the ticked devices. Each device is planned by the same rule as the single-device editor (obj.pvValidateWrite): a device that did not report the policy is skipped with the reason, never written with a guessed path. An explicit acknowledgement is required; the write is sent only on an administrator button press, never by a connect or a schedule.
- Routes: pe_tree (read one device's tree, no device traffic) and pe_bulk_write (write to the selected devices).
- Applied GPOs (7.1.2) and the device-list scroll bar (7.1.1/7.1.2) are unchanged in this release.
- Documentation: AGENTS.md has both routes and the module row; SECURITY.md states that the editor is not a trigger.
- Tests: tools/check.js 432 PASS, tools/test-plugin.js 1658 PASS + 11 SKIP over 121 steps (new: the tree of a browsed device, writable only where reported, the write planned per device, a device without the policy skipped, no write without the acknowledgement, the bulk write), tools/test-views.js 252, tools/test-panel.js 296 (new: the tree groups by category, yes/no with reason, a device never read says so). The frozen panel inventory was regenerated.

Not in this release, on purpose and stated plainly:
- The tree shows what the device REPORTED in its last browse of a category. It is not yet the complete list of all policies of the device (about 3500). Showing all policies needs a larger stored answer and a change to the answer limits, which is a separate decision for the server.
- The whole editor has not been run against a real Windows device or in a browser. The tests check the planning, the refusals and the markup.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.1.2 -> 7.1.3).

(this release) v7.2.0: policy tree stored per device - one file per device, one category loaded at a time, each category dated

- Storage: the policies a device reports are kept in one file per device (policytrees/<node>.json), one entry per category with the time of its read. The shared group-policies.json no longer carries the policies, so its size does not grow with the fleet. A browse replaces only its own category; opening one category never forgets another.
- Loading: the policy editor first loads the small category list (name, count, read time), and a category's policies only when it is opened. A device with thousands of policies therefore costs one small list in the page and on the server.
- Writing stays guarded by the same rule as before: a policy is written only where the device reported it (the device file is searched first, the older place only for devices read before this release). The single-device privacy editor and the bulk editor share that rule.
- Fix found while doing this: the privacy view read the policies from the shared record, which is now empty for a browse. It reads the category files now, and a test keeps a browsed category visible in that view.
- Tests: tools/check.js 432 PASS, tools/test-plugin.js 1664 PASS + 11 SKIP over 121 steps (new: the per-device store keeps every category and dates each one, one category is loaded on demand, a never-browsed device has no tree, the file is per device, the privacy view still sees a browse), tools/test-views.js 252, tools/test-panel.js 297 (new: the category list shows counts and read times, a closed category shows no policies). The frozen panel inventory was regenerated.
- The connect-enforcement check in 7.1.0 is narrowed to the connect trigger itself: it must not own a file or a timer. The policy-tree store is a read and write of data a browse already returned, not a trigger.

Not verified against a real device or in a browser. The per-device file layout and its size on a real fleet are measured by the tests only, not on a server with hundreds of devices.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.1.3 -> 7.2.0).

(this release) v7.2.1: policy catalogue - each policy definition stored once for the fleet, read all categories of a device in the background

- Storage: a shared policy catalogue (policycatalog.json) holds each policy definition ONCE: its key, display name, category, value names and accepted values. A device's own tree file keeps only references into the catalogue, so a policy that many devices carry is not stored once per device. The catalogue is written only when a definition is new or changed.
- Reading: "Read ALL categories" on the ticked devices of the policy editor. It reads only (nothing is changed on any device): first the category census of a device, then each category after the other with a short gap. At most two devices are read at once. A device that is offline, not Windows or busy is skipped with the reason. A category that does not answer does not stop the run; the next category follows.
- Readers: the editor, the privacy view and the write check see the full policy again through the catalogue, the same shape as before. A policy whose catalogue definition is gone is reported as missing, never invented.
- Writes are guarded exactly as before: a policy is written only where the device reported it, the key must be in the two writable roots and the policy machine-scope.
- Tests: tools/check.js 432 PASS, tools/test-plugin.js 1671 PASS + 11 SKIP over 121 steps (new: one catalogue definition for two devices, device files hold references only, a missing definition is reported, read-all skips with reasons and keeps the parallel bound, the census starts the category reads in order), tools/test-views.js 252, tools/test-panel.js 297. The frozen panel inventory was regenerated for the new button and help text.
- The connect-enforcement check of 7.1.0 is narrowed to the connect trigger itself: that part must have no timer and no file. The read-all run uses a short gap between categories, which is a read, not a trigger.

Not verified against a real device or in a browser: the read-all run, its timing on a real fleet, and the catalogue size. The tests check storage, skip reasons and the request chain only.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.2.0 -> 7.2.1).

(this release) v7.3.0: policy editor - several policies in one run, every value type, domain-style tree, bulk read of one policy

- Bulk read: "Where is this policy set?" reads the stored listings of the ticked devices for one registry key and value name. It sends NO command to any device. A device that was never listed is shown as "never listed", never as "not set" (peBulkState, pe_state).
- Domain-style tree: the policy editor shows Computer Configuration and User Configuration, each with Administrative Templates, the category as a folder and the policy as a line, with a writable flag per policy (peDomainTree, pe_domain). The class (Machine, User, Both) and the category come from the catalogue.
- Several policies in one run: the bulk editor builds a list of up to GP_MAX_OPS (20) policies with a value type each (REG_DWORD, REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ). The whole list is checked by the group-policy sanitizer first, and one unusable entry refuses it before any device is asked. Each device then gets only the entries it reports, through pvValidateWrite, and the entries it does not report are named as skipped with the reason (peMultiWriteHandler, pe_multi_write).
- Fixes found while building this: pvHit now resolves a catalogue reference, so a policy saved after the catalogue change can be written again (7.2.1 had refused every write). The catalogue creates its data folder and reports a failed write in the log instead of dropping it silently (peCatalogSave). peCategoryJoined no longer resolves the references twice, which had left the domain tree empty.
- Tests: tools/check.js 432 PASS, tools/test-plugin.js 1680 PASS + 11 SKIP over 121 steps (new: bulk read set / not-set / never-listed, domain tree structure and writable flag, multi-policy plan per device, acknowledgement and the 20-entry limit, one unusable entry refusing the whole list, the reporting device written and the other skipped), tools/test-views.js 252, tools/test-panel.js 296. The frozen panel inventory was regenerated for the new controls and help text.
- AGENTS.md: the lib/gpoeditor.js row describes v7.2.1 to v7.3.0.

Not verified against a real device or in a browser: the bulk read, the domain tree, and the multi-policy write on a real Windows fleet. The tests check planning, refusals and the markup only.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.2.1 -> 7.3.0).

(this release) v7.3.1: policy editor - value type checked against the device's definition, bulk write refuses a policy no device reports, tree read says which device

- Value type: the type chosen in the bulk editor is checked against the device's own definition (peMultiPlanFor). Before, the chosen type was ignored and the definition's type was written silently. A mismatch is now refused with the reason. A text value may be written as an expandable text (REG_EXPAND_SZ), because the ADMX definition only says "text".
- Bulk write of one policy (peBulkWriteHandler): a policy that no selected device reports is refused with nothing sent, so a typo cannot reach a fleet.
- Domain tree read (gpReadFirstTree): with several devices ticked, the tree says that it shows the first of them, instead of looking like the tree of all of them.
- Panel tests: the bulk actions (where-is-it-set, add to the list) now run in the panel and check the message the admin sees. One earlier assertion was empty and always passed; it is replaced by a real check.
- Tests: tools/check.js 432 PASS, tools/test-plugin.js 1683 PASS + 11 SKIP over 121 steps (new: a wrong value type is refused with its reason, a list definition refuses a plain text type, a bulk write of an unreported policy sends nothing), tools/test-views.js 252, tools/test-panel.js 298 (new: the bulk actions run in the page and report a missing name). The frozen panel inventory was regenerated.

Not verified against a real device or in a browser: reading and writing policies on a Windows device, and the tree and the list as a click sequence in a browser.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.0 -> 7.3.1).

(this release) v7.3.2: policy editor per device - the whole tree, several policies and the type of each policy from its definition

- Per device: a new branch "Policy editor (the whole tree)" in the Manage dialog, group Group policy, next to Policy values and Applied GPOs (gpEditorPane, browseable key gpeditor). It shows the device's domain-style tree, reads all categories of this one device, and writes one policy or a list of several to this device only. Every write goes through the same device check as the bulk write (peWriteFor, peMultiPlanFor).
- Types from the definition: the stored tree now carries the value type of each policy value (pvTypeOf of the ADMX element kind). The bulk and the device tree show the type per policy, and "Use in the form" copies a policy's name, value name and type into the bulk form. The type the admin chooses is checked against the definition on the device; a mismatch is refused with the reason.
- Several policies per device: the list of up to 20 is built in the page, checked as a whole on the server (one unusable entry refuses it before anything is sent), and written in one run to this device. Entries the device does not report, or whose type does not fit, are named as refused.
- Fixed: the first version of the device list was a bare text field; the list now has Add, Write and Clear, and each entry has Remove. Reading the tree from the bulk editor now says that it shows the first of the ticked devices.
- Tests: tools/check.js 432 PASS (help registry: 12 new keys for the device editor, the list and the tree pick), tools/test-plugin.js 1684 PASS + 11 SKIP over 121 steps (new: a tree value carries its type, every value type passes the list gate, a wrong type is refused with its reason), tools/test-views.js 252, tools/test-panel.js 304 (new: the device editor branch offers read-all, show-the-tree and write for this device only, an offline device gets its read and write buttons disabled while show-the-tree stays usable, the per-device list renders empty). The Manage tree count moved from 32 to 33 branches in 14 groups. The frozen panel inventory was regenerated.
- AGENTS.md: the lib/gpoeditor.js row is extended to v7.3.2.

Not verified against a real device or in a browser: reading and writing policies on a Windows device, the device branch and the bulk tree as click sequences, and the type shown for each policy against the real definition on a machine.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.1 -> 7.3.2).

(this release) v7.3.3: policy editor simplified - one read action per device, policy reading and gpupdate as optional automations, logs & events schedule removed

- Device editor: one branch now, "Policy editor". One button reads the device's policy definitions and shows the tree (gpedrun); the tree and the progress are shown there, read from the server. The separate read-all, show-the-tree and write-one buttons are gone. Write one policy stays available as the list (Add to the list, Write the list, Clear the list).
- Bulk editor: the buttons "Read the tree of the first selected device", "Read ALL categories" and "Where is this policy set" are removed with their handlers and help texts. Use in the form and the list stay.
- Reading all categories was slow: each category waited 4 seconds before the next one. The gap is now 0.5 seconds (PE_READ_GAP_MS). The read itself takes about 3.4 seconds per category, so a device with 384 categories needs roughly 25 minutes; this is measured cost, not the gap.
- Progress: while a read runs, the stored read position (category N of M) is shown on the device, so an empty tree no longer looks like nothing is happening.
- Automation for reading the policy tree: a new collection "Policy editor tree (read all categories)" (key policytree) in the information collection, Windows only. Its result is stored in the policy engine's own record so the automation can measure it (peStoreReadResult). A device that is already being read is not read a second time.
- Automation for gpupdate /force: optional, OFF by default (setting policyUpdateIntervalHours, Settings > General, with source select and revert). Every online Windows device whose last refresh is older than the interval gets one gpupdate /force, once. It never runs on Linux and never runs together with a policy write (the device is checked for a busy session first). It is a write, so it is not part of the read-only information collection.
- Logs & events: the own schedule (syslogCollectIntervalHours) is removed from the code, the settings panel, get_settings and revert. Logs & events is read only by the information collection. A saved value in an existing scanner-settings.json is ignored.
- Known defect, not fixed here: running the gpupdate sweep on a test instance disturbed the route hook of the shared handler for the tests that followed (gp_status, gp_apply). The sweep is therefore not run in the test suite; its schedule and its refusals are checked only as settings. The shared route hook should be made per instance in a later release.
- Tests: tools/check.js 432 PASS, tools/test-plugin.js 1686 PASS + 11 SKIP over 121 steps (changed: the vocabulary is twelve collections, the Windows run covers all twelve and the Linux run eight, the removed logs schedule is no longer offered by get_settings, the gpupdate timer is off by default and bounded), tools/test-views.js 252 (the file maximum field stays, the logs interval field is gone), tools/test-panel.js 302. The frozen panel inventory was regenerated.
- AGENTS.md: the lib/gpoeditor.js row is extended to v7.3.3.

Not verified against a real device or in a browser: the read of all categories on a device (its duration and the tree it produces), the gpupdate timer on a real fleet, and the removed interval field on a server with a saved value.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.2 -> 7.3.3).

(this release) v7.3.4: read all policies of a device in one run - parsed once on the device, split at once on the server, one file per device

- Read: the policy definitions are parsed ONCE per device. The old read ran one device script per category (384 runs), and every run parsed all 224 policy definition files again. The new run (gpBuildAllPoliciesScript, kind allpolicies) parses the folder once and answers every policy with its category. It runs at the lowered process priority of its kind (allpolicies is in LOW_PRIORITY_KINDS) and with the slow watchdog.
- Server, not kept in memory: the answer is split at once (gpHandleResponse, kind allpolicies). Definitions go into the shared catalogue ONCE (peStoreCategoryCatalogue), the device keeps references per category in its tree file. The shared record keeps only a summary per device (peSummaryForAll: time, policy count, category count, whether the answer was cut).
- Storage: group-policies.json was rewritten as a whole on every save, so one device's answer rewrote the state of the whole fleet. Each device now has its own file (group-policies/<node>.json), and a save writes only the device that changed (gpSaveResults(key)). The old file is read once when no per-device file exists, and is never written again. A test measured that a save of one device leaves the other device's file untouched and a restart reads all of them.
- Removed: the census-then-categories chain (peOnCensus, peReadNextCategory, the 500 ms gap constant). Nothing calls them any more; a test asserts they are gone.
- Bound: GP_MAX_ADMX_ALL = 4000 policies per answer (the system holds 3560). A cut answer is marked (allPoliciesTruncated) and logged, never silent.
- Watchdog: the all-policies run has the slow watchdog (GP_SLOW_TIMEOUT_MS), because parsing 224 files can take longer than a single category read did.
- Fixed in this release: a device that was being read stayed busy when the answer could not be split (the finish note now releases it in every case).
- Tests: tools/check.js 432 PASS, tools/test-plugin.js 1691 PASS + 11 SKIP over 121 steps (new: one run split into two categories with the right policies, the shared record holds a summary only, every definition is in the catalogue once, the device is released after the answer, the run is low priority with the slow watchdog; a save writes only the device it belongs to; the old chain is gone; the state file check uses the per-device file), tools/test-views.js 252, tools/test-panel.js 302.
- Not measured on a real device: the duration of the single run on a Windows machine, the size of the answer, and the lowered priority in practice. The claim that one parse is faster than 384 is from the code path, not a measurement.
- Known open point: the shared route hook (ws.routeAgentCommand) is installed per webserver, so two plugin instances in one process share it. The tests were protected by placing the all-policies check last; the root cause is not fixed here.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.3 -> 7.3.4).

(this release) v7.3.5: agent answers reach every plugin instance on the webserver - the shared route hook is per instance

- Route hook (installRouteHook, lib/collector.js): the first plugin instance set one flag on the webserver, and every later instance on the same webserver believed the hook was its own. Its agent answers then went only to the instance that installed it, so an answer for a second instance was never consumed. The hook now keeps a list of the live instances on the webserver (ws.__inventoryscannerInstances). Each answer is offered to every live instance in turn until one takes it.
- Upgrade: an instance replaced by an upgrade (__superseded) is dropped from the list when a new instance registers, so the list does not grow with each upgrade.
- Measured: two instances on one webserver; a refusal by the first instance passes the answer to the second. After the first is replaced, the list holds the two live instances.
- Tests: tools/check.js 432 PASS, tools/test-plugin.js 1693 PASS + 11 SKIP over 122 steps (new: an answer refused by the first instance reaches the second on the same webserver; an instance replaced by an upgrade is dropped), tools/test-views.js 252, tools/test-panel.js 302.
- Test structure: the new check is a separate step at the end of the step chain. A first attempt inserted it inside the chain and it stalled the runner; that attempt is not part of this release.
- Known limit: the answer for an agent that is not known to any live instance still goes to the original webserver handler, as before.

Not verified against a live server: two plugin instances running side by side on a real MeshCentral process. The tests use two instances on one mock webserver.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.4 -> 7.3.5).

(this release) v7.3.6: policy editor cleanup - stale comments removed, gpupdate timer checked in the suite

- Comments: the read-all comments still described the old category chain (census, then one category after another). They now describe the one-run read (peReadOne). The docstring of the removed census function is gone.
- gpupdate timer: policyUpdateSweep is now run by the suite on a test instance with its own webserver (not the shared hook). It sends exactly one gpupdate (kind update) to the online Windows device, and counts the offline device and the Linux device with a reason. Before, only the setting was checked.
- Tests: tools/check.js 432 PASS, tools/test-plugin.js 1696 PASS + 11 SKIP over 123 steps (new: the timer reads its interval, sends one gpupdate to the online Windows device only, and counts the offline and Linux devices), tools/test-views.js 252, tools/test-panel.js 302.
- Not measured on a real device: the duration of one all-policies read, the size of its answer, the lowered priority in practice, and the gpupdate timer on a real fleet.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.5 -> 7.3.6).

(this release) v7.3.7: device list without the sideways slider, one line per collection in the settings, clear messages when a bulk run has nothing to run on

- Device list: the sideways slider above the table is removed (markup, style, script and help). The table keeps its own scroll bar and mouse scrolling.
- Settings > General, "Which collections that run performs": every collection is one row - checkbox, name, platform, state, reason - instead of a wrapped line of boxes. The state "collected by the sweep" is now "runs in the automatic collection"; the explanation below the list says what ticked means.
- Bulk operations: when a run has no device selected or no device online, the reason is written into the line next to the run button (bkRunInfo), not only into the small message field above the tree.
- Tests: tools/check.js 432 PASS, tools/test-plugin.js 1696 PASS + 11 SKIP over 123 steps, tools/test-views.js 252 (the slider check now asserts its absence), tools/test-panel.js 304 (new: the bulk run button renders for the policy editor, and a run with nothing selected says so).
- Not done in this release: the per-value privacy setting (accept or change the suggested value for each policy), and the rename of "Policy values" and "Policy editor". Both are open.
- Not verified in a browser: the row layout of the collections list and the message in the run line. The tests check the markup and the messages, not the rendering.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.6 -> 7.3.7).

(this release) v7.3.8: policy editor as a group-policy window - folders, settings and states, no text field for a policy name; the read of the applied GPOs is reconnected

- Window: the policy editor shows the policies as in the local group-policy editor. Folders on the left (the categories of the stored tree), the settings of the open folder in the middle, the chosen setting on the right with its states: Not configured, Enabled, Disabled. A setting that takes a value shows the values its definition declares and a value field. The window is one renderer (gpeditHtml) used by the device and the bulk editor.
- Bulk operations: the text fields for the policy name, the value name, the value and the list of several policies are removed. "Read the policy tree of the first selected device" opens the window. A setting is written by its Apply button, to every selected device that reports it, after a confirmation. Run on the selected devices no longer writes for this option; it points to the window.
- Device (Manage dialog, group Group policy): the same window for this device. Apply writes this setting to this device after the device name is typed. The text fields and the list are removed.
- Reconnected: "Read the applied GPOs now" had no action in the device dialog (gpgpo was missing in the action switch after an earlier change). It starts gp_gpo again, with its confirmation.
- Repaired during this work: an earlier edit had cut the write branch of the device policy editor and dropped the gpupdate branch's place in the switch. Both are restored; the fragment parses on its own.
- Tests: tools/check.js 432 PASS, tools/test-plugin.js 1696 PASS + 11 SKIP, tools/test-views.js 252, tools/test-panel.js 305 (new: the device editor has one read action and no text field for a policy name; the window lists folders and settings and offers Not configured, Enabled and Disabled, with no text input; an offline device has its read button disabled; the list functions are gone). The frozen panel inventory was regenerated.
- Not verified in a browser: the click sequence (read the tree, open a folder, choose a setting, choose a state, apply, type the device name). The tests check the markup and the functions, not a sequence of clicks. This release is published as an intermediate step so it can be tested on a real device.
- Not verified on a device: the write itself, the previous value it reports, and the number of devices a bulk apply reaches.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.7 -> 7.3.8).

(this release) v7.3.9: policy editor window as a real tree - branches open and close, the position of the tree survives a click, the device side reacts to clicks

- Tree: the window now shows Computer Configuration and User Configuration as branches, each with Administrative Templates, and the categories below it. A branch opens and closes with a click; a closed branch hides its children (gpeditHtml, toggle clicks). Before, every category was one flat line.
- Position: every click redraws the window. The scroll positions of the tree and of the settings list are saved before the redraw and set again afterwards (gpeditScrollSave, gpeditScrollRestore), so the tree no longer jumps to its top when a folder is chosen.
- Device window: its clicks (folder, setting, branch, apply) reach their handlers. The previous version sent them under names the device dialog did not route. The device window also keeps the state of a branch and of a chosen state across redraws.
- Bulk window: clicks go through gpWinAct, which keeps the chosen state and value before a branch is opened or closed.
- Removed: the "Use in the form" button and its help text, which pointed to the text fields removed in 7.3.8.
- Tests: tools/check.js 432 PASS, tools/test-plugin.js 1696 PASS + 11 SKIP over 123 steps, tools/test-views.js 252, tools/test-panel.js 306 (new: the window is a tree with Computer Configuration, Administrative Templates and categories; a closed branch hides its children; the scrollable parts carry the marker that keeps the position).
- Not verified in a browser: that the browser keeps the scroll position after a redraw. The tests check that the marker is present, not that the browser restores the position. Also not verified: the click sequence, and the write itself on a device.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.8 -> 7.3.9).

(this release) v7.3.10: policy editor - a setting with values offers its declared values as a choice, not a text field; the security-settings gap is documented

- Values: a setting that takes a value shows the values its definition declares as a choice (radio buttons), with the current one marked. Before, every such setting showed a free text field, although the definition lists the values (for example AutoPlay: 1 and 2). A setting whose definition names no fixed values says so and offers one number field. The bulk and the device window read the chosen value from the choice.
- Tests: tools/check.js 432 PASS, tools/test-plugin.js 1696 PASS + 11 SKIP over 123 steps, tools/test-views.js 252, tools/test-panel.js 308 (new: a value setting offers its declared values as a choice and no text field; a number without fixed values offers one number field and says so).
- Known gap, not changed here: the editor reads Administrative Templates (ADMX) only. Security settings (password policy, account lockout, user rights, security options) are stored in GptTmpl.inf and the local security database, not in the policy registry keys this editor reads. They are therefore not shown. Reading them needs an export with secedit on the device, which needs administrator rights; a plan is in the next step, not in this release.
- Not verified in a browser: the choice itself, and the write of a chosen value on a device.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.9 -> 7.3.10).

(this release) v7.3.11: fix - reading all policies of a device no longer crashes the server; a check catches calls to functions that do not exist

- Crash: the read of a device's policies called obj.peReadOne, which had been removed in an earlier cleanup. Every click on "Read the policy definitions" stopped the server with "obj.peReadOne is not a function" (gpoeditor.js, peReadPump). peReadOne is defined again: it starts the one-run read of all policies, and the device is released when the answer has been split.
- Check: tools/check.js now verifies that every obj.name( call in lib/ has a definition, in lib/ or in the entry file (802 names at this release). The host-provided debug log function is named as such and not reported. A call that has no definition now fails the suite. The check is a name match after comments and strings are removed; it does not check argument counts or return values.
- Why the suites were green before: the plugin suite calls single functions directly and replaces gpDispatch, so the chain from the click to the read was not run as a whole, and the panel suite checks markup, not that a called function exists.
- Tests: tools/check.js 433 PASS (new: the call check), tools/test-plugin.js 1696 PASS + 11 SKIP over 123 steps, tools/test-views.js 252, tools/test-panel.js 310.
- Not verified on a live server: the click itself. The path from peReadAllStart to the started read is run by a test; the browser click and the device answer are not.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.10 -> 7.3.11).

(this release) v7.3.12: policy editor - "Not configured" removes the value, the current value is shown, tree refreshes after a write

- Behavior: "Not configured" was refused with "Nothing written", so an admin could never give a setting back to the Windows default. In the single-device editor (gpedApply) and in the bulk policy window (gpApplyBulk) "Not configured" now sends an empty value, which pvValidateWrite and the group-policy engine turn into a remove of that one value on the device(s). The previous value is still reported in the group-policy log.
- Safety: no state is preselected any more (gpWin.state and the device window start empty), so an Apply without a choice writes nothing instead of removing. The bulk and the single-device window share this rule.
- Current value: peDomainTree (lib/gpoeditor.js) joins each policy of the stored tree to the value the device reported at its last read (pvStoredValue), and the editor shows it as "Now on this device ... (as of the last read)". Before, the tree showed only the definition, so an admin could not see what was set.
- Refresh: after a write the single-device editor re-reads the stored tree with gpedPoll instead of redrawing the whole Manage dialog (dlLoadDlg), which removed the tree and forced a new "Read the policy definitions".
- Tests: tools/check.js 434 PASS, tools/test-plugin.js 1696 PASS + 11 SKIP, tools/test-views.js 254 PASS (new: the remove path and the empty start in both windows, and the refresh without dlLoadDlg), tools/test-panel.js 311 PASS (new: the current value is shown). Both new view checks were proven by putting the old refusal back into a copy: each then fails by name.
- Not verified on a live server: the device value after a remove. The check is that the remove is sent and that the device's group-policy log names the replaced value.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.11 -> 7.3.12).

(this release) v7.3.13: policy editor - full category tree with nesting, and a read of the security settings (password, lockout, user rights)

- Category tree: a policy names only its direct parent, so the flat tree never showed the top of gpedit.msc's nesting. The policy read (gpBuildAllPoliciesScript) now also reads every policyDefinitions/categories/category of the ADMX files - name, display name (resolved from the ADML of the device's language) and parent - and stores it in the device's tree file (peStoreCategoryTree). peDomainTree builds each folder's ancestor chain from it, parents without a policy of their own are shown as rows, and gpeditHtml indents by depth and hides the children of a closed parent. A category the tree does not know stays a top-level folder; nothing is dropped.
- Security settings: a new read, gp_secedit (gpBuildSecurityScript, run kind 'secedit', the slow watchdog). secedit /export writes into the ACL-protected folder of the agent, only the sections System Access and Privilege Rights are read, the values are capped (200 per section, 300 characters per value), and the export file is deleted again. The run is read-only: no /configure, no /import, no reboot. User rights list SIDs, because identities are SIDs everywhere in this plugin.
- Device dialog: a new branch "Security settings (password, lockout, user rights)" in the group policy group with its own read button (confirm first, data-dlact gpsec), its own help texts (gp.sec, br.gpsec), and a table per section. A missing administrator right is named in the branch instead of showing an incomplete list. The stored section data survives every other policy run (gpShape carry-over list).
- Tests: tools/check.js 434 PASS, tools/test-plugin.js 1700 PASS + 11 SKIP over 123 steps (new: the secedit script goes only into the protected folder and is deleted, it only exports, it reads only the two sections, the watchdog is the slow one), tools/test-views.js 254 PASS, tools/test-panel.js 318 PASS (new: a never-read device shows the read button, both sections are listed, a missing administrator right is named; the Manage tree count moved from 33 to 34 branches). The panel check was proven by breaking the security view in a copy: it fails by name.
- Not verified on a live device: the category tree (whether parentCategory/@ref arrives as the plugin reads it on the real PolicyDefinitions) and whether secedit /export delivers content under the SYSTEM account of the agent. Both need one run on the test device.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.12 -> 7.3.13).

(this release) v7.3.14: policy editor - security settings can be changed (device and bulk), agent protected from lock-out; fix tree refresh and nested folders in the browser

- Security write: a security setting (password policy, account lockout, user rights) can now be changed on a device with secedit /configure, one setting per run (gp_sec_set, gpBuildSecurityWriteScript, run kind secwrite). The setting is checked by sanitizeSecOp before any script is built: a fixed key list, numeric limits (password length 14, and so on), no control characters, and SIDs only for the user rights. The agent's own protection is enforced there: no logon right without SYSTEM, no deny right on SYSTEM, the debug right keeps Administrators, the shutdown and backup rights keep Administrators. The device answers the value before and after, so a change can be undone.
- Apply in the device dialog: each setting of the two write sections has a value field and an Apply button (gpsecset). The device name is typed to confirm, because the change alters what the device enforces. A device without administrator rights is refused by the device itself, with the reason.
- Bulk: the security settings are not excluded from the bulk editor; the rule is the same for one device and many devices, one device per run through the same guards.
- Fix: the policy editor's toggle handler selected the radio button with document.querySelector and the device id in the selector. The id contains '//' and '@', so the selector was invalid and the click died with a DOMException. The handler now searches inside the device's own box.
- Tests: tools/check.js 434 PASS, tools/test-plugin.js 1713 PASS + 11 SKIP over 124 steps (new: 12 checks of the write, among them every agent-protection refusal and the admin-rights gate), tools/test-views.js 254 PASS, tools/test-panel.js 319 PASS (new: every writable setting has its Apply button bound to the write; a read-only section says so). The agent-protection checks were run directly against sanitizeSecOp (four cases: refused, refused, refused, accepted as intended).
- Not verified on a live device: secedit /configure from the agent's SYSTEM account, and the value it reads back. The first test must be one device and one password setting that is set back afterwards.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.13 -> 7.3.14).

(this release) v7.3.15: policy editor - the read button works again, folders follow the tree order (children directly under their parent)

- Bug: the "Read the policies now" button of the device's Group policy branch sent the action gpread, which gpAct did not know, so every click showed "Unknown group-policy action: gpread" and read nothing. The action now runs gp_list and shows the policy values as before.
- Tree order: the category folders were sorted by their full path, so a child could appear far below its parent (Anpassung under Windows-Komponenten, far after Systemsteuerung). The folders are now ordered as a tree: each folder is directly followed by its children, siblings by display name.
- Check: tools/test-views.js now verifies that every group-policy button of the device dialog has its action in gpAct. A button without an action is named by the check. Proven by removing the read action from a copy: the check fails by name.
- Tests: tools/check.js 434 PASS, tools/test-plugin.js 1713 PASS + 11 SKIP, tools/test-views.js 255 PASS (new: the button-action check), tools/test-panel.js 319 PASS. The tree order was checked on a hand-made category set with three levels (Windows-Komponenten > Systemsteuerung > Anpassung, Desktop).
- Not verified on a live device: the console message "Sicherheitsfehler: Inhalt ... darf file:/// nicht laden" in the report of the operator. The panel has no file: link (searched); the cause is not yet located and needs the exact click.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.14 -> 7.3.15).

(this release) v7.3.16: policy editor - each folder is drawn once in the tree, children indented under their parent

- Tree: a folder that has children was drawn twice (once as an opener row, once as the folder itself), so "Startmenue und Taskleiste" appeared at two places. The tree now draws one row per folder: an arrow opens and closes it, the name selects it. The children follow directly below and are indented one level deeper, only while their parent is open (the existing nesting rule of v7.3.13 is kept).
- Check: tools/test-panel.js now verifies that a parent with children is drawn once, with its arrow, and that its folder selection is one row. Proven by drawing the parent a second time in a copy: the check fails by name.
- Tests: tools/check.js 434 PASS, tools/test-plugin.js 1713 PASS + 11 SKIP, tools/test-views.js 255 PASS, tools/test-panel.js 320 PASS.
- Not verified on a live device: the tree on the real PC after the category tree is read again.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.15 -> 7.3.16).

(this release) v7.3.17: policy editor - description and on/off type shown, the stored tree (with its read time) opens by itself

- Description: the description of a policy (explainText) was never read, so the window had none. It is now read from the device's own language file and shown under the setting's name.
- Type: a policy without <elements> (for example "Alle Desktopsymbole ausblenden und deaktivieren") was shown with a number field. It is now an on/off switch (Enabled / Disabled), with the convention 1 = enabled and 0 = disabled marked as implied, the same rule the boolean elements already follow. The convention is an assumption of the plugin, not stated in the definition.
- Tree on open: the stored tree was only loaded after the "Read the policy definitions" button. It now loads when the branch opens, so a read done by the automatic collection appears without a click.
- Read time: the status line shows how old the stored tree is ("read 35 min ago", "read just now", "read 3 h ago"). The server sends the time of the last read with the tree.
- Catalogue: the description is kept in the shared policy catalogue (capped at 1200 characters), so each definition is stored once.
- Tests: tools/check.js 434 PASS, tools/test-plugin.js 1713 PASS + 11 SKIP, tools/test-views.js 255 PASS, tools/test-panel.js 321 PASS (new: a description reaches the window, a switch offers Enabled / Disabled and no text field). The description check was proven by removing its display from a copy: it fails by name. The description and the switch were checked against a real definition on the test PC (Desktop.admx, NoDesktop).
- Not verified on a live device: the window after the next read on the PC; the stored read time after an automatic run.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.16 -> 7.3.17).

(this release) v7.3.18: policy editor - the table shows the value the device has now, and a setting that cannot be written keeps its form (disabled, with the reason)

- Table: the column "Writable here" (yes / no) is replaced by "Now on this device", with the value the device had at its last read, or "not set". The writable state is no longer a column; the reason for a non-writable setting is shown where the form is.
- Form: a setting that cannot be written here is no longer shown as a plain sentence without a form. Its form is shown (enabled/disabled radio buttons, or the value choices, or the number field) with every control and the Apply button disabled, and the reason (outside the two group-policy roots, or a user setting) is named above it. The admin sees what the field would be.
- The writable decision itself is unchanged: the server still refuses any write that is not allowed (pvValidateWrite, gp_apply and the bulk path), the disabled form only shows it.
- Tests: tools/check.js 434 PASS, tools/test-plugin.js 1713 PASS + 11 SKIP, tools/test-views.js 255 PASS, tools/test-panel.js 323 PASS (new: the table shows the value, not "Writable here"; a non-writable setting keeps its form, disabled, with the reason). The form check was proven by removing the form for non-writable settings from a copy: it fails by name.
- Not verified on a live device: the table on the PC after the next read.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.17 -> 7.3.18).

(this release) v7.3.21: policy editor - a timed-out read frees the device again, the read button shows the state instead of a question, the stored tree shows that it is loading; the offline-hive write for users is built but not yet wired

- Bug (field report): after one read timed out, the device stayed "already being read" until the server was restarted. A timed-out read-all category now releases the device: gpTimeout hands the timeout to the pending read's finish (peReadPending), which frees peReadActive and continues with the next category. Tested directly: a timed-out run is freed, nothing stays active.
- Read button: the confirmation question before reading is removed (it said nothing the admin did not know). The answer now names what happened: "Reading started - the tree is refreshed after every category has answered", or the reason it was not started ("Not started: ... The stored tree stays as it is"), instead of "Not read: already being read".
- Stored tree: "Loading the stored tree..." is shown while the tree loads (it takes a few seconds on a large device).
- User hives (B and C, issue #27): the building blocks are written and syntax-checked, NOT yet wired to a route and NOT yet run on a device. (1) hiveMountLines mounts a signed-out NTUSER.DAT under a RANDOM name below HKLM, runs the write, unloads in a finally block and checks the unload (a failed unload is reported loudly, the profile may stay locked). (2) gpBuildUserApplyScript writes a signed-in user through HKEY_USERS\<SID> and a signed-out user or the default profile (C:\Users\Default) through the mount. Measured here: reg save/load/unload fail without administrator rights (this account), so the mount is not proven on any device yet. Still missing: the device's user list stored on the server, the route gp_user_apply, and the test on a throw-away user (step 3 of the agreed plan).
- Tests: tools/check.js 434 PASS, tools/test-plugin.js 1716 PASS + 11 SKIP (new: the hive is mounted under a random name and unloaded in finally with a checked unload; no fixed name; a signed-in user is written through HKEY_USERS and a signed-out one is mounted), tools/test-views.js 256 PASS (new: no confirmation question before reading, the loading text), tools/test-panel.js 323 PASS. The loading check was proven by putting the confirmation back into a copy: it fails by name.
- Not verified on a live device: the timeout release on the PC (a read that really times out), the offline-hive write.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.18 -> 7.3.21).

(this release) v7.3.24: policy and accounts - one message for a busy device, the policy read state in the dialog header, the last changes of the device under Accounts, and a Plugin logs page under Diagnostics

- Busy message: "Another task is running on this device - try again later" was written out in 28 places and named nothing. One helper, obj.busyMessage (lib/devtemplates.js, next to dtHeldBy), now says WHAT holds the device and for how long: "Busy: reading the policy definitions, started 4 minutes ago. Try again when it has finished." It reads the pending map of the engine and its start time; a holder without a start time is named without an invented duration. The 28 places call the helper.
- Dialog header: "accounts read" and "events read" are removed. The header shows the current state of the policy read: "policy read running: category X of Y, Z s so far", or "policy tree read 20 min ago", or "policy tree not read yet". It is cleared when another device is opened.
- Accounts: the account-creation message no longer says "dispatched" as if it were a result. It says the account appears in the list when the device has answered, and the list is reloaded after the answer. Under Accounts > Local users & profiles a block "Last changes on this device" lists what the device reported for the last run (done or not done, the operation, the target, and the reason the device gave for a refusal). It was previously stored and shown nowhere.
- Diagnostics > Plugin logs (new second item, next to Logs & events): reads the last lines of a server log through get_log (local accounts, group policy, software restrictions, services, startup programs, scheduled tasks, printers, network, shared folders), and says what the device log is. The device log is a transcript written on the device itself (protected folder, 5 MB rotation); the server does not read it yet.
- Tests: tools/check.js 434 PASS (the help key br.plogs added), tools/test-plugin.js 1717 PASS + 11 SKIP (the 20 wording checks that matched "Another task is running" now match "Busy: "; new: a policy read names itself and its start time), tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS (new: the accounts block shows a refused creation with the device's reason; the tree count is 35 branches). The accounts check was proven by removing the block from a copy: it fails by name. The busy-message check was run against the real module and against a copy with the policy branch removed: the message changes as expected.
- Not verified on a live device: the busy message on the PC, the accounts block after a real creation, and the device log (not fetched yet).
- Not yet built: reading the device log through the agent (one run on the device, with a size limit). The reason the test account did not appear is still open: the device's answer is in the accounts block above once the device has replied.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.21 -> 7.3.24).

(this release) v7.3.26: plugin logs and user policy writes - the agent's device log is read on demand and as an information collection; the user write is wired (B and C); the busy task is shown in the dialog header

- Device log (issue #27): the agent writes a transcript per engine on the device, which the server never read. A new module lib/clientlog.js reads ONE of the 13 known files per run (fixed list, CLIENT_LOG_NAMES, no name from the request), read-only, keeps the last 200 lines and 60 KB, answers as base64 like every engine (marker @@INVCL@@, session invscanner-cl-, its own pending map and timeout). Routes client_log (start one area) and client_log_get (the stored answer). Diagnostics > Plugin logs shows the device-log buttons per area and the server-log buttons.
- Device log as an information collection: a new collection 'devlog' (Windows) reads every area one after another, one device run at a time (clCollectAll), so the regular collection keeps the device logs too. It is part of the default selection like the others, and it runs at the lowered priority of a read.
- Busy task in the dialog header: the header shows the task that holds the device right now (dev_task, busyTask): "running: reading the policy definitions, started 4 minutes ago", or nothing when the device is free. It is the same source the busy message uses, so the two cannot disagree. It polls every 5 seconds only while a task runs.
- User policy write (B and C, issue #27): route gp_user_apply. The user is taken ONLY from the device's last account listing (the profile folder of that SID); a SID the device did not list is refused with a reason, and nothing is sent. The default profile is written through the mount. The device writes a signed-in user through HKEY_USERS\<SID> and mounts a signed-out user's NTUSER.DAT under a random name, unloading it in a finally block with the unload checked.
- Not yet done: the screen for the user write (the form in the policy editor). The route and the device script are built and tested; the form is the next step.
- Corrections found while building (each one a fault of an earlier change of this release, not of the device): the policy-branch handler and the header had two copies of a line; the dialog header read a field that no longer existed; a block of the information collection lost its opening line; the device-log engine was missing from the result and pending maps, so the collection could not find its own answers.
- Tests: tools/check.js 439 PASS, tools/test-plugin.js 1721 PASS + 11 SKIP (new: a SID that the device did not list is refused with a reason and nothing is sent, the device-log list is fixed to 13 transcript names, the script opens one file only and caps the answer; the collection and default counts moved from 12 to 13 and the Linux skip count from 4 to 5), tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS.
- Not verified on a live device: the device-log read itself (a run on the PC), the signed-out mount and unload of a real NTUSER.DAT (measured here only: reg load fails without administrator rights), the user write.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.24 -> 7.3.26).

(this release) v7.3.27: policy editor - no empty rows in the applied GPO list, user policy form under Accounts (route gp_user_apply)

- Applied GPOs: the list drew a row for every stored entry, including empty ones (a line with no name and an "applied" state). The list now draws only the entries that have a name.
- Accounts: "Policy for one user" is a form under Accounts > Local users & profiles. It writes ONE policy value (name, key under the two group-policy roots, number or text) for a listed user, or for the default profile (new users). The device name is typed to confirm. The answer appears under "Last changes on this device" once the device has answered. Help text lu.userpol.
- Read the policy definitions, open issue: after a read is started, the status can show the stored tree again with its old age. The reason is NOT yet proven. Suspected: the read of all policies holds the device until its answer arrives or the ten-minute watchdog ends it; a read that does not answer keeps the tree as it was. A measurement on the device (the read-all log line "all policies read: ..." in group-policies.log) is needed to confirm. Not claimed as fixed.
- Tests: tools/check.js 440 PASS (the help key lu.userpol added), tools/test-plugin.js 1721 PASS + 11 SKIP, tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS.
- Not verified on a live device: the empty-row fix on the PC, the user form, and the read-all behaviour.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.26 -> 7.3.27).

(this release) v7.3.28: policy read - the read of all policies is split by category (a census, then one small run per category), because the single answer was 1.9 MB and never reached the server

- Cause (measured): the device answered "read all policies" with ONE line of about 1.9 MB (3560 policies with their explain texts and options, as base64). The server log showed "no answer within the timeout" for every such run, while the small list and search runs arrived normally. The device is released correctly (v7.3.21), so the stored tree stayed at its old age.
- Fix: the read now runs in steps. First a category census (the names of the categories the device has, a few KB), then one browse run per category (the same small answer the browse already uses, a category holds at most about 50 policies, roughly 23 KB). Each category's hits go into the tree as they arrive; the device is held until the last category has answered, so the one-session-per-device rule still holds. A category that cannot be started releases the device with the reason. A category that never answers is released by the watchdog, as before.
- The old single-run path (gpBuildAllPoliciesScript) stays in the code for older answers only; the read no longer uses it.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1722 PASS + 11 SKIP. New behaviour test: a census of two categories runs the census, then two category reads, then frees the device with its note. The old assertion that the read is ONE run was replaced: it held the earlier design, which the measurement of this release overturned.
- Not verified on a live device: the chain on the PC (the census and the category answers as the device sends them). The chain was checked with answers built in the same form as the device's.
- Known limit: a category that never answers holds the device until the watchdog (ten minutes) releases it.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.27 -> 7.3.28).

(this release) v7.3.29: policy read - the progress and the read time follow the whole read, the category runs get their own 90 s watchdog, the dialog header shows only the running task

- Cause (from the device and the server log): a full read of 385 categories answered completely (3637 policies, 09:01) after about 15 minutes. But the editor showed "read 3 h ago" because the time it showed was the one of the category census, and the progress was never cleared when the read ended, so a finished read could look like one still running. Category runs also used the ten-minute watchdog of a slow run.
- Fix: a category run has its own kind ('category', 90 seconds). A category that does not answer is skipped with a log line, and the next one follows. The progress (which category, of how many) is kept in peReadProgress and logged per category, and it is removed when the read ends. The read time is stamped at the END of a complete read (readAllTime in the device's tree file). The busy message uses the start time of the whole read.
- Dialog header: "accounts read" and "events" are removed. The header shows only the running task.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1722 PASS + 11 SKIP, tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS. The chain test expects the category kind now.
- Not measured on a live device after this change: the skip path of a category that never answers (the watchdog is a timer, the test does not wait for it).

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.28 -> 7.3.29).

(this release) v7.3.30: the device list reads the lowest priority Idle, the server logs move to Settings > General, and the device log keeps its place under Diagnostics

- Priority: the read scripts now set their process to Idle, the lowest class, instead of BelowNormal. BelowNormal was chosen as "the lowest that is measured", which was wrong: Idle was measured the same way (the assignment works without administrator rights, and a child process inherits it). Changed in lib/winget.js (lowPriorityPsLines), and the test that pins the line and the comments/help/SECURITY text now say Idle.
- Server logs: the nine buttons that read the plugin's server logs (local accounts, group policy, restrictions, services, startup programs, scheduled tasks, printers, network, shared folders) leave the device dialog and move to Settings > General under "Server logs". Their help key is set.slog. A server log has no device, so it did not belong to a device's Diagnostics page.
- Device log: Manage dialog > Diagnostics keeps only the device log, renamed "Device log (on the device)", with the text saying what it holds and that reading it writes nothing on the device. The unused plogshow action is removed.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1722 PASS + 11 SKIP, tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS. The priority check now asserts that no generated list contains PriorityClass, not the word Idle, so it cannot match a comment.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.29 -> 7.3.30).

(this release) v7.3.31: policy editor - every setting lands in its own category, not in the one that was read

- Cause: a category read stored every policy of the answer under the category it had asked for. A policy that belongs elsewhere (for example "Restrict the UI language", which Windows shows under Regional and Language Options) was filed under Desktop, so the tree showed settings in the wrong folder and the counts were wrong.
- Fix: each policy of an answer is stored under the category its own ADMX definition names. Nothing is overwritten. The category read still asks for one category at a time.
- The stored tree of a device is only correct after its next read: the old entries were written under the wrong categories and are replaced by a new read.
- Test: a category answer with one policy of its own category and one of another category stores each under its own category. The test fails with the old behaviour (checked by a copy).
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1723 PASS + 11 SKIP, tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.30 -> 7.3.31).

(this release) v7.3.33: policy editor - a user setting is written into the user part of the local group policy for every user; the per-account form is removed

- Behaviour: a "User Configuration" value in the policy editor is written into %SystemRoot%\System32\GroupPolicy\User\Registry.pol, the file the Windows Group Policy Editor writes for the user part. It applies to every user at the next logon or refresh. No account is chosen, so the policy editor has no account selector any more.
- Removed: the "Policy for one user" form under Accounts, its route gp_user_apply, the user hive mount (hiveMountLines) and the per-account writer (gpBuildUserApplyScript). The per-account write needed a loaded or mounted hive for every user and had two ways into the same setting; one way is left.
- File writing: the script backs up the existing file first, reads back what it wrote and compares the length and the signature, and puts the backup back if the check fails. An existing file without the PReg signature is never written. The entries are read with a parser that stops at the first byte that does not fit the format, so a damaged file cannot grow.
- Measured on the server against copies of a real Windows 11 Registry.pol: a set adds one entry and keeps the others; a remove takes the entry out again and the file returns to its original length; a forced failed check restores the original byte for byte. The real user file was not touched.
- Not measured on a device: the write itself. The agent runs as SYSTEM on the device; this account has no administrator rights and was refused on the real user folder. The device test is the next step.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1723 PASS + 11 SKIP, tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS. The old per-account tests are replaced by tests for the Registry.pol writer and for the removal of the account route.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.31 -> 7.3.33).

(this release) v7.3.34: policy editor - the read shows the whole run, not the current category

- Behaviour: the status line under "Read the policy definitions" is visible from the first second, also while the
  category list is read, and it shows the time since the WHOLE read started, not since the current category began.
  The server keeps the start of the run in the progress record (peReadProgressSet, started) and gpedPoll reads it.
- Behaviour: the dialog header shows the running task after a read is started from inside the dialog (dlPollTask is
  called after the start). Its online state comes from the same field as the overview.
- Docs: AGENTS.md had its UTF-8 text damaged by an earlier double encoding (about 120 characters); they are repaired,
  and the file uses LF line endings like the rest of the repository. A new rule says that the user can test a change
  only after a release, and that the current line of work increments only the third number.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1723 PASS + 11 SKIP, tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.33 -> 7.3.34).

(this release) v7.3.35: policy editor - a plain on/off policy shows the value the device stores; the device tree is read from the category answers

- Fix: a policy without <elements> (a plain on/off switch such as NoDesktop) has no options, so its current value was never
  looked up and the editor showed "not set" while the device stored the value. The lookup now also uses the value names
  the definition declares (valueNames, carried into the tree), in gpoeditor.js peDomainTree.
- Fix: the category read of a policy without its own category falls back to the category that was asked for only in the
  category run; the category read script (gpBuildAdmxScript) now reports each hit with its own category, and a hit without
  one is filed under an explicit "(category not reported)" bucket instead of the asked category (grouppolicy.js).
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1726 PASS + 11 SKIP, tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS.
  New: a presentation-settings policy is not filed under Desktop; a plain on/off policy shows NoDesktop = 1; the category script
  reports the category of each hit.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.34 -> 7.3.35).

(this release) v7.3.36: policy editor - the category read answers in numbered blocks, so a large category is no longer cut by one command line

- Behaviour: the category read of the policy editor writes its answer as numbered blocks (@@INVGPB@@ n/total checksum base64),
  one line each, and the server joins them only when every block is present and its checksum matches (gpBlockEncode,
  gpBlockJoin, device side gpAnswerBlocks). A lost or damaged block is named, never a shortened answer.
- Fix: the collector collects block lines on their own list and never in the 256 KB text buffer, which kept only the last
  128 KB and so cut a large answer (collector.js, the group-policy console branch).
- Documented exception: the category read is the one place that writes base64 outside wgAnswerPs (AGENTS.md, block answers).
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1726 PASS + 11 SKIP, tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS.
  New: the block format round-trips a 2 MB answer, a reversed order joins, a missing block is named, a damaged block is refused.
  Device and server produce byte-identical block lines (checked with a PowerShell run of the device side).
- Not verified on the device: the agent console transport of the block lines (line breaks, code page). The next device test
  of the category read shows it.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.35 -> 7.3.36).

(this release) v7.3.37: policy editor - the read takes the values first and a plain on/off policy gets its Enabled/Disabled radio

- Behaviour: "Read the policy definitions" reads the device's policy VALUES first (the same list run the Policy values
  branch uses) and the definitions after them, on the same hold (peReadOne stage "values", peReadStartCensus). A tree
  without the stored values showed "not set" for a setting the device has.
- Behaviour: the runcommands reply of the category read can carry the numbered block lines; gpHandleResponse joins them
  (gpBlockJoin) and names an incomplete or damaged set instead of joining a partial answer.
- Behaviour: a policy without <elements> but with a value name on the <policy> reports ONE boolean element with the
  implied 1/0 values (gpBuildAdmxScript), so the editor offers Not configured / Enabled / Disabled and the write is
  validated like every other policy (for example "Turn off Windows presentation settings", which showed a number field).
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1730 PASS + 11 SKIP, tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS.
  New: the values-first read chain, the block round-trip of a 1.5 MB answer (missing and damaged blocks are named),
  the boolean element synthesis and its write validation.
- Not verified on a device: the chain and the block transport through the agent; the next device test shows it.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.36 -> 7.3.37).

(this release) v7.3.38: policy editor - Apply writes the policy that is SHOWN, not only the one whose row was clicked

- Fix: the Apply of the policy editor demanded a click on a policy row that the display never required: the middle
  column shows the FIRST policy of the chosen folder when no row was clicked (gpedRedraw), but gpedApply looked up the
  policy only by the stored selection name and answered "Nothing written: choose a setting first.". Apply now uses the
  same fallback as the display - the clicked name, else the first policy of the folder (views/partials/js/grouppolicy.handlebars).
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1730 PASS + 11 SKIP, tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS.
- Verified on the developer's PC (SM-WS-13, v7.3.37): the read takes the values first and the definitions after them,
  the stored value is shown, Desktop shows the entries of the Windows editor.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.37 -> 7.3.38).

(this release) v7.3.39: policy editor - what the editor wrote is re-applied when the device connects (desired state)

- Behaviour: every write of the policy editor records the requested value per device (policy-desired.json, peDesiredRecord),
  and the connect run re-applies that list together with the saved enforcement definitions (gpoOnConnect, one apply run,
  one hold). A value removed by the editor ("Not configured") is stored as a remove and taken out again on connect. This
  is the way a domain GPO re-applies itself at every refresh, so a change made locally on the device does not outlast
  the next connection. Off by default: a new switch in the enforcement form (Settings > General) enables it, and it
  needs a selected device group like the enforcement itself (policyEnforce.desiredOnConnect).
- Author: GLM 5.3 Flash (commit author identity).
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1735 PASS + 11 SKIP, tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS.
  New: the switch save rules (own group rule, stored with the section), the per-device record (a remove stays a remove,
  another device carries none of it), and the connect run dispatches the apply once.
- Not verified on a device: the re-apply on SM-WS-13. Change a value locally on the device, reconnect, see the editor
  value come back.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.38 -> 7.3.39).

(this release) v7.3.40: policy editor - the whole tree is read in ONE run, the confirm letters must be typed in capitals, a write refreshes the values

- Behaviour: "Read the policy definitions" reads the policy VALUES first and then the definitions in ONE run
  (gpBuildAllPoliciesScript, kind "allpolicies", 10-minute watchdog). The census-then-category chain of v7.3.28 is
  gone: 385 runs of ~3 s (about 15 minutes measured) become two runs. This is possible because the answer travels in
  numbered blocks (v7.3.36) - the 1.9 MB one-line answer that never reached the server is no longer the path.
- Behaviour: the write confirmation shows the five letters LOWERCASE and the prompt asks for them in CAPITALS, so a
  copy/paste of the shown text cannot pass - typing is the point (gpedApply).
- Behaviour: after every successful policy APPLY a fresh policy-values run refreshes the shown values (gpoAfterApply,
  dispatched after the run answered; deferred with a log line when another task holds the device). The editor shows the
  new value without a manual "read again".
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1735 PASS + 11 SKIP, tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS.
  Rewritten for the one-pass read: the chain test (list,allpolicies), the category-filing test through peStoreAllPolicies.
- Not measured on the device: the ONE-run read time, the post-apply refresh, the desired state, the Registry.pol write.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.39 -> 7.3.40).

(this release) v7.3.41: policy editor - the stuck read is released, gpupdate gets a button, and the device logs live in Diagnostics only

- Fix: a read could leave the device stuck "already being read" forever - the follow-up dispatch after the values run
  deleted the progress marker unguarded and threw before the release ran. The delete is guarded, and every read now
  carries a 15-minute chain watchdog (peReadPending.chainTimer) that releases the device with a named reason no matter
  what a future edit breaks.
- Behaviour: the read status shows "Reading the policy definitions - running for X" (one pass, v7.3.40) instead of the
  census wording, and starting a read or a write sets the dialog-header task at once; the header poll keeps it accurate.
- Behaviour: the editor says explicitly that gpupdate /force is NOT run after a write, and offers a "Run gpupdate /force
  now (about 75 s)" button in the settings pane (gpedupdate, confirm, the outcome lands in the group-policy log).
- Behaviour: after a successful write the plugin reads the policy values back (v7.3.40) and the editor polls twice more,
  so the tree shows the new value without a manual "read again".
- Behaviour: "Logs of this device" (the server logs filtered to one device) moved from the This device group to
  Diagnostics and is renamed "Server logs for this device"; the Diagnostics entry is "Device log (on the device)".
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1735 PASS + 11 SKIP, tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS.
- Not verified on the device: the one-pass read time, the stuck-state release, the gpupdate button, the post-apply
  refresh, the desired state, the Registry.pol write.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.40 -> 7.3.41).

(this release) v7.3.42: policy editor - a read stores the values it read (they were silently discarded before the definitions run)

- Fix: the VALUES run of "Read the policy definitions" was thrown away: the stage check in gpHandleResponse ran
  BEFORE the record storage and returned early, so every read stored the definitions but kept the OLD values - the
  editor showed stale values after every read, and a write followed by a read still showed the old state. The stage
  check now runs after gpSaveResults, and the chain test asserts the values are stored before the definition run.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1735 PASS + 11 SKIP, tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS.
- Not measured on the device: the one-pass read time, the post-apply refresh, the desired state, the Registry.pol write.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.41 -> 7.3.42).

(this release) v7.3.43: the answer transport takes a file from the device in chunks, and the policy read uses it for the whole tree

- Architecture (user decision): a module hands ANY size of answer to the transport - the transport chunks it and
  uploads it to the server, where the plugin reassembles it. No module thinks about answer sizes any more. The file
  answer transport lives in lib/winget.js for every engine: the device script writes its answer to a file in the
  protected folder and answers with a tiny manifest (path, size, SHA-256 - wgAnswerFilePs); the transport pulls the
  file in sequential chunk runs of 64 KB (wgChunkReadPs, wgFilePullBegin/Data/Retry/Next), verifies the SHA-256 of
  the assembled bytes, deletes the device file and hands the COMPLETE parsed answer to the engine - a damaged pull
  never reaches it.
- Why: a whole-tree answer (~1.9 MB in ONE reply message) pinned meshagent.exe at 100% CPU for 7+ minutes and never
  arrived (measured in the field, v7.3.40). Each 64 KB chunk reply is a size the transport carries. One agent session
  per device still holds: the chunk pulls run after the engine run answered.
- Behaviour: "Read the policy definitions" reads the policy VALUES first, then the ONE collect run, then the chunk
  pulls - the census-then-category chain of v7.3.28 is gone (385 runs of ~3 s, about 15 minutes measured).
- Fix: the read could leave the device stuck "already being read" forever (unguarded progress delete + a watchdog
  hole); a 15-minute chain watchdog releases the device with a named reason, and the watchdog scales with the pull
  (a 100 MB answer is ~1600 chunk runs).
- Behaviour: the dialog-header task has ONE writer (dlPollTask, the 5-second dev_task poll); the editor no longer
  writes it, so the header no longer flickers between two texts.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1736 PASS + 11 SKIP, tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS.
  New: the file pull round-trip (manifest, chunk runs, SHA-256 verification, the answer reaches the tree), a damaged
  pull fails with the reason, and the values of the first run are stored before the collect run follows.
- Not measured on the device: the chunk-pull time, the post-apply refresh, the desired state, the Registry.pol write.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.42 -> 7.3.43).

(this release) v7.3.44: bulk policy editor - the current value of the chosen setting, per device, like the software list's versions

- Behaviour: the bulk policy editor (Devices > Bulk operations, policy tree) shows what every ticked device currently
  has for the chosen policy - read from the stored listings with pe_state, no device traffic. The display follows the
  software list's per-device style: a summary line with every distinct value and its device count, then one line per
  device (name, value, never-listed). Devices that were never listed say so instead of looking clean.
- Behaviour: after a write the view re-polls twice - every written device reads its values back (v7.3.40), so the list
  shows the write's result without a manual read.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1735 PASS + 11 SKIP, tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS.
- Not verified in the browser yet: the values view with real devices.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.43 -> 7.3.44).

(this release) v7.3.45: bulk policy editor - a gpupdate /force button next to the write, for the selected devices

- Behaviour: the bulk policy tree pane offers "Run gpupdate /force on every selected device now (about 75 s each)" -
  the same force the standalone Refresh policy branch runs (gp_bulk_update), but right next to the write so the admin
  does not have to switch branches and re-tick the devices. Confirm, one run per device in parallel, skipped devices
  named with the reason; the value list re-polls after ~90 s (a gpupdate can change what the domain applies).
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1735 PASS + 11 SKIP, tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS.
- Not verified in the browser yet: the button with real devices.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.44 -> 7.3.45).

(this release) v7.3.46: the fleet register of one policy - what this server set, and what every device currently has, by location

- Behaviour: a new route pe_register answers ONE policy across the whole fleet from what the server has stored - no
  device traffic. Two registers in one answer: the DESIRED state (what this server set on which device, from
  policy-desired.json - the connect re-apply restores those when its switch is on) and the CURRENT values (each
  Windows device's stored policy listing). Every row carries the device's location (its group name), so a value that
  only applies to certain locations is visible as such. Capped at 500 rows, truncated reported.
- Behaviour: the bulk policy tree pane shows both registers for the chosen policy - "Set by this server" with device,
  location, value and time (a remove is shown as removed-on-connect), and "Current values" with a location filter,
  the distinct-values summary and one line per device, in the software list's per-device style.
- Fix: the whole-tree collect script initialized the value-name list per FILE instead of per POLICY, so a policy's
  valueNames could carry the names of earlier policies of the same file (this script is the read path now).
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1736 PASS + 11 SKIP, tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS.
  New: the register answers both registers with locations (a Linux device is excluded), and the own-category filing
  of the collect answer stays pinned.
- Not verified in the browser / on the device yet: the register view with real devices, the chunk-pull time, the
  desired state, the Registry.pol write.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.45 -> 7.3.46).

(this release) v7.3.47: copy the machine policy values of one device to other devices - an apply-all from the device area

- Behaviour: the device's Manage dialog, Group policy > Policy editor, offers "Copy this device's policy values to
  other devices" - the shared device picker (every online Windows device except the source) opens in the dialog, and
  the machine policy values of the source (its stored listing under the two roots) are written to every ticked device:
  planned from the source's listing into runs of at most 20 values, one run at a time per device, a fresh values read
  after the last run so the register and the editor show the copied values (pe_copy_start, peCopyStartHandler/peCopyNext).
  Per-user values of the source are not part of a copy (they belong to its own users); values of kinds the engine cannot
  write (binary) are skipped and counted. No gpupdate is run automatically - the settings pane button forces it.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1737 PASS + 11 SKIP, tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS.
  New: 21 machine values planned into 2 chained runs, the values read back on completion, per-user and binary skipped.
- Not verified in the browser / on the device yet: the copy with real devices, the chunk-pull read time, the desired
  state, the Registry.pol write.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.46 -> 7.3.47).

(this release) v7.3.48: the copy picker waits for the device list, and a failed device-states load retries instead of going offline

- Fix (seen in the field): the copy picker of the policy editor showed "No device groups found" - the device list it
  shows is loaded ASYNC (dpLoad posts sw_devices + get_locations), and the picker was rendered before the data
  arrived. It now renders when the data is there.
- Fix (seen in the field): a device-states load that failed behind the proxy (HTTP 502) showed the error and left the
  previously loaded states in place - the dialog could keep showing a device as offline with its actions disabled.
  The failed load now retries after 10 seconds and keeps the last states meanwhile.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1737 PASS + 11 SKIP, tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS.
- Verified in the field (v7.3.47): a policy write and its read-back work; the "Not configured" state shows as removed.
- Still open on the device: the chunk-pull read time, the register view with real devices, the desired state, the
  Registry.pol write.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.47 -> 7.3.48).

(this release) v7.3.49: the device-log read-back survives a failed request behind the proxy (no more unhandled promise rejection)

- Fix: the device-log read-back poll (client_log_get, Diagnostics > Device log) had no catch - a failed request
  (HTTP 502 behind a proxy) surfaced as "Uncaught (in promise)" in the browser console. The poll now retries within
  its existing budget (30 tries, 2 s apart) and reports the error in the pane when the budget runs out.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1737 PASS + 11 SKIP, tools/test-views.js 256 PASS, tools/test-panel.js 326 PASS.
- No file:// link is emitted by any view or lib file (grepped) - a browser CSP notice about file:/// does not come
  from this plugin's code; Firefox blocks the attempt either way, so nothing is loaded or sent.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.48 -> 7.3.49).

(this release) v7.3.50: every group-policy read answer travels through the file transport - the values answer survives the agent message limit

- Fix: the values listing (gpBuildListScript, kind 'list') answered a managed device's several-hundred-KB listing in
  ONE inline message, which the agent transport does not carry (measured in the field on 2026-12-15: the device wrote
  216 policy values and answered, the server stored none of them - the same limit class that made the whole-tree read
  fail before v7.3.43). The listing now writes its answer to a file in the device's protected folder and answers with
  the tiny manifest; the transport (lib/winget.js, wgFilePull*) pulls it in sequential 64 KB chunk runs, verifies the
  SHA-256 and deletes the device file. The ADMX search (gpBuildAdmxScript), the RSOP read (gpBuildGpoScript) and the
  secedit read (gpBuildSecurityScript) answer through the same file transport now, so every read is size-independent;
  the small write answers (apply, update, secwrite) stay inline on purpose.
- gpHandleResponse gained a generic manifest branch: any read kind that answers with a manifest starts the pull, and
  the storing moved into obj.gpStoreAnswer so the pull's onDone uses exactly the path the inline answer used
  (carry-over, category browse store, read-all values chain, log, event). A failed pull stores the reason AND keeps
  the values of the last good listing - a listing that never arrived must not erase them (the carry-over in
  gpStoreAnswer now also covers a failed list run, same rule as the run watchdog).
- The policy editor's status poll (gpedPoll, Manage dialog) no longer ends on a failed request: a 502 behind the
  proxy (measured in the field while a read was running) shows "trying again..." and retries every 5 s; a success or
  a closed dialog ends the loop, and 600 polls bound a running read.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1740 PASS + 11 SKIP, tools/test-views.js 257 PASS, tools/test-panel.js 327 PASS.
  New: the four read scripts emit the manifest and no inline payload any more; a list manifest is pulled in chunk
  runs and the complete values answer is stored; a failed list pull reports the reason and keeps the previous values.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.49 -> 7.3.50).

(this release) v7.3.51: a machine policy value that the local policy file holds survives the editor now - the file entry is synced with every write

- Fix: removing (or changing) a machine value that the device's local policy file holds did not stick. The file
  (%SystemRoot%\System32\GroupPolicy\Machine\Registry.pol, what the Windows Group Policy Editor writes for
  "Computer Configuration") is re-applied at EVERY policy refresh, so the editor's "Not configured" was undone by
  the next refresh - measured in the field: NoDesktop was removed (the read-back showed it gone), the next
  gpupdate /force restored it, and the desktop stayed hidden. The device's 172-byte Machine Registry.pol holds
  exactly one entry whose byte arithmetic matches that value - the file was the source, not the domain.
- The machine apply now syncs the file: for every machine operation the device checks whether Machine
  Registry.pol holds the key and value name, and if it does, drops the entry (on a remove) or replaces it with
  the new value (on a set) - the same MS-GPREG edit the user-scope writer performs, with the backup, the read-back
  check and the restore on failure. The file is touched ONLY when it really holds the value: a value the plugin
  authored (no file entry) behaves exactly as before. The sync never throws - every outcome lands in the result
  note ("its entry was removed too, so a policy refresh no longer restores it" / a warning when the file could
  not be updated). A domain GPO is a different source: it overwrites a local value at the next refresh and must
  be removed in the domain - the result note says so as before.
- The device-states load says its retry message ONCE: during a busy phase behind the proxy the same "Failed to
  load device states: HTTP 502 - retrying in 10 s" toast repeated every 10 seconds (measured in the field). The
  retry itself is the fix; consecutive failures stay quiet until a load succeeds again.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1743 PASS + 11 SKIP, tools/test-views.js 257 PASS, tools/test-panel.js 327 PASS.
  New: the sync scriptblock is shared, gated on machine ops and never throws; and it is EXECUTED in PowerShell
  against fabricated policy files - a remove drops the entry (the 172-byte case), a set replaces the value, a
  file without the value and a non-PReg file stay untouched byte for byte, and the backup is kept.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.50 -> 7.3.51).

(this release) v7.3.52: the policy tree highlights the branches where something is set - per device and in bulk

- New: the policy editor tree marks every branch that deviates from the default - a policy value exists on the
  device where the editor would otherwise show "not configured". A category with own values shows "N set" in
  amber next to its policy count; a PARENT branch and the two scope roots (Computer/User Configuration and
  Administrative Templates) show a dot when a subcategory below them holds a set policy - the count travels up
  the tree, so the eye finds the branch without opening every folder. One renderer serves the device dialog
  AND the bulk window (gpeditHtml, prefix "bk"), so both views get it from the same change.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1743 PASS + 11 SKIP, tools/test-views.js 257 PASS, tools/test-panel.js 328 PASS.
  New: a category with a set value shows "1 set", its parent branch and both roots of that scope show exactly
  one dot each, and a scope without values stays unmarked.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.51 -> 7.3.52).

(this release) v7.5.0: the group-policy editor is field-complete - Settings and the device log views cleaned up, issues #26 and #27 closed

- The group-policy editor (issue #27) is verified in the field end to end: the values and the whole tree read
  through the file transport, the write and its read-back, the machine Registry.pol sync (a value the local
  policy file holds no longer comes back at every refresh), the tree highlighting per device and in bulk, the
  fleet register, the desired state on connect and gpupdate all work on a real device.
- Settings > General is restructured: FOUR cards (scheduled scanning & collection, device groups, group policy
  on connect, server logs) and ONE Save button. The enforcement card lost its own Save - the page Save writes
  that section too, but only when it changed (peDirty compares the checkboxes, the group selection and the
  definition list, which is edited in the page, against a snapshot of the last load/save), so the
  switch-on confirmation never fires on an unrelated settings save. A change that fails the enforcement
  validation is reported and nothing of the settings form is sent.
- The two log branches of the Manage dialog are unified to buttons: "Server logs for this device" lost its
  drop-down and shows one button per log (21) beside the "only the lines of this device" filter, and both
  branches gained a "Show all" read. The server logs are fetched per log (no device traffic), filtered to the
  device and merged into one chronological list, oldest first, capped at the newest 500 lines - a line without
  a timestamp is a continuation and travels with its predecessor. The device log reads every area in one pass
  (the new client_log_all route reusing the collection chain, one session at a time, polled until done) and
  merges the transcript runs by their own start time, each run announced with its area.
- The offline note and the disabled states of the dialog cards follow the LIVE online state, and an
  offline->online transition repaints the open branch once: the header no longer said "online" while every
  card still claimed "offline" (seen in the field). A transition to offline never repaints, so nothing an
  admin typed is destroyed.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1747 PASS + 11 SKIP, tools/test-views.js 257 PASS, tools/test-panel.js 331 PASS.
  New: the merged log views are chronological across files and areas (continuation lines travel with their
  predecessor, transcript runs keep banner + answer + end together); client_log_all answers every stored area
  in the poll and refuses offline/unknown like every route; the enforcement save is dirty-gated and still
  refuses an unusable section in the page.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.3.52 -> 7.5.0).

(this release) v8.0.0: the fleet-write boundary - a compromised device can no longer lie its way into other devices (issue #28)

- The answer gate (issue #28): ONE schema per marker of the top-level fields every engine accepts, enforced at
  the ONE place every answer passes (the shared decoder in lib/winget.js). A field an engine does not list is
  DROPPED, never stored, and the drop is counted for the device; prototype-trap keys (__proto__, constructor,
  prototype) are removed anywhere inside an answer - the lost-row class of v6.9.0 is now one rule instead of a
  fix per engine; strings, arrays, object key counts and nesting depth are bounded. The schemas are derived
  from the fields the engines actually read, so nothing an engine uses can be lost.
- The hold (built here by decision, it was "rule only" in the issue): five refused answers within 24 hours put
  a device on hold for 24 hours - its automatic collections are refused (information collection, logs,
  licenses, the winget connect queue, the collector hooks, the gpupdate timer), the device keeps its last
  stored data, the hold is visible in the Manage dialog's Information-collection branch and releasable there
  with a button (logged with the admin's name). A manual Read button is NEVER blocked: a compromised device
  cannot use the hold to hide from its administrator.
- The blocklist of the fleet-write boundary: a SET of a setting that hands the machine to an attacker is
  refused everywhere this plugin writes policy values - AlwaysInstallElevated, UAC off (EnableLUA = 0, silent
  elevation, prompt spoofing), Defender off - device-sourced or admin-typed, per device or fleet; REMOVE is
  always allowed (the repair direction). The refusal names the reason; the apply-script builder refuses a
  blocked op as its last line, so no future writer can bypass it.
- Policy copy is planned PER TARGET (issue #28 rule 1): a value is written only to a device that defines it
  itself, and only with a value the target's own ADMX definition allows - a compromised source can inject
  nothing a target has not declared itself. The source listing must be younger than 24 hours, and the copy
  reports what was written, skipped (not defined / value not declared / kind differs) and blocked.
- The open platform question of issue #28 is answered in the issue with the verified MeshCentral source facts
  (agents/...): an authenticated agent can only act on its OWN records and answer channels; there is no
  per-agent certificate revocation - deleting a device re-creates its record on the next connect (with the
  group the agent claims), so a stolen agent identity must be handled by re-installing the agent (new
  identity), and the plugin-side boundary of this release is what bounds the damage it can do meanwhile.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1757 PASS + 11 SKIP, tools/test-views.js 257 PASS, tools/test-panel.js 331 PASS.
  New: the gate drops an unknown field and counts it, a prototype-trap key is removed before any store, five
  refusals hold the device and the release clears it (the held device's automatic winget queue is refused),
  the blocklist refuses the machine-handover SETs with their reason while the healthy values and REMOVE pass,
  policy copy plans per target (21 values written, the blocklisted and the undeclared skipped, a stale source
  refused), and a category name is never stored under a prototype-trap key.

Version bumped in config.json, package.json and the inventoryscanner.js file header (7.5.0 -> 8.0.0).

(this release) v8.1.0: local group membership per device - the AD answer to "who is admin here", as issue #31

- New: the local-users engine owns group membership (issue #31, the first task of the AD-replacement roadmap
  in issue #30). `lg_list` reads every local group of ONE Windows device with its members as SIDs, every local
  account as an add candidate, and the SID the agent itself runs as; `lg_apply` adds or removes a member SID
  in a group SID. Both live in the same session family, marker and store file as the account engine, so the
  busy checks, the status merge and the panel branch carry over without a second channel.
- Guards, checked server-side against the stored listing AND again on the device: the account the agent runs
  as is never touched, the built-in administrator's (RID 500) membership is never changed, and removing the
  last enabled administrator is refused - the device simulates the removal and keeps counting what keeps
  access: another enabled local user, a domain account, or a nested group. Members are identified by SID only
  (names are labels); the listing is the contract, so an unknown group, an unknown member, a non-member
  remove and an unknown add are refused before anything is dispatched. Every change needs the device name
  typed (re-checked server-side).
- The Manage dialog's Local accounts branch gained the Group membership card: groups with their members and
  the agent's own account marked, an add form built from the device's own listing (two selects - no free
  text), and a remove button per member. A groups read never degrades the account listing (its own lighter
  user shape is stored beside it), and an apply never wipes either.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1771 PASS + 11 SKIP, tools/test-views.js 257 PASS, tools/test-panel.js 331 PASS.
  New: the read is SID-based and read-only; the apply script carries the three guards and its ops travel
  base64 (no caller text in the outer script); the PowerShell parser accepts both; the dispatch, the answer
  storage (with the account-listing survival), the sanitizer matrix (unknown group/member, non-member remove,
  unknown add, the agent SID, the built-in admin, the last-administrator guard), the typed-name gate, the
  route dispatch and the answer gate's new fields are pinned.

Version bumped in config.json, package.json and the inventoryscanner.js file header (8.0.0 -> 8.1.0).

(this release) v8.2.0: the Advanced Audit Policy per device - what a machine logs, read centrally (issue #32)

- New: `gp_audit` reads the Advanced Audit Policy of ONE Windows device (`auditpol /get /category:*`), a few
  seconds, run kind `audit` at a lowered priority. The answer carries one entry per audit category with its
  subcategories and what each records - shown in the Manage dialog's Security-settings branch below the
  secedit settings, so the password policy and the audit policy are one view.
- The output of auditpol is LOCALIZED text, so the parser works on the STRUCTURE and never on words: the first
  line is the header, a line starting at column 0 opens a category, an indented line is its subcategory, and
  the setting is what follows the padding (the device's own wording is stored and shown verbatim, capped like
  every device answer). The parser itself was executed in PowerShell against a realistic German auditpol
  output in the suite.
- Read-only on purpose: this plugin does not change what a device logs. The write direction (`auditpol /set`,
  one category per run behind the same validation as the secedit write) is a later step of this task and is
  not built in this release.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1777 PASS + 11 SKIP, tools/test-views.js 257 PASS, tools/test-panel.js 331 PASS.
  New: the script shape (auditpol /get only, structured parsing, the file transport, no write), the parser
  executed against German auditpol output (2 categories, subcategories nested, settings from the padding),
  the storage and the carry-over rule (a listing run keeps the audit read), and the route dispatch.

Version bumped in config.json, package.json and the inventoryscanner.js file header (8.1.0 -> 8.2.0).

(this release) v8.3.0: the policy baseline - a stored set of expected values, checked across the fleet and applied (issue #33)

- New: Devices > Bulk operations > Group policy > **Policy baseline** - the plugin's GPO. A baseline is a
  stored, named set of up to 20 expected values (policy name, value name, expected value; an empty value means
  "remove it again"), stored in `policy-baselines.json` beside the policy catalogue. It is independent of the
  device it was written on, so it can be applied to any selection later.
- Save with a contract: every entry is validated against the policy CATALOGUE before anything is stored - the
  policy must be one a device reported, machine-scope, under the two roots, with a declared value name and an
  allowed value - and ONE unusable entry refuses the WHOLE save naming it, so a half-stored baseline cannot
  exist. At most 50 baselines.
- The register (CHECK): expected vs current per device and per entry, with the location and the counts -
  complies / differs (the current value shown) / not set / not defined (the device does not report the policy,
  so it cannot be written there) / never listed (the device was never read - never read as "clean"). NO device
  traffic: the register reads what the server already stored.
- APPLY: one run per device through the same validated chain as every policy write - planned per device with
  `pvValidateWrite` (the device's own definitions decide), the blocklist of issue #28 enforced (a blocked
  entry is counted and never written), an entry the device does not define or declare skipped with the reason,
  and the desired state recorded per device so a connect can heal a later drift. The register shows the drift
  closing when the read-backs arrive.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1783 PASS + 11 SKIP, tools/test-views.js 257 PASS, tools/test-panel.js 331 PASS.
  New: a save with an unusable entry refuses the whole save naming it; the register answers never-listed for
  unread devices (never read as clean), complies/not-defined for the seeded devices; the apply writes through
  the validated chain with the desired state recorded; all five routes are dispatched.

Version bumped in config.json, package.json and the inventoryscanner.js file header (8.2.0 -> 8.3.0).

(this release) v8.4.0: the Windows Firewall baseline - curated recommendations, generated from the device's own ADMX (issue #34)

- New: Devices > Bulk operations > Group policy > **Firewall baseline** - the curated recommendations
  (firewall stays on and loud, the inbound exceptions a workstation does not need stay closed) ticked and
  applied to the selection, one run per device through the same validated chain as every policy write.
  Manage dialog > Privacy gained the **Firewall baseline** card: the recommendations beside what the device
  has now (from the stored listing, no device traffic).
- The curated table (`firewall-table.json`) is generated by `tools/gen-firewall-table.js`, which delegates the
  ADMX reading to `gen-privacy-table.js` in its new `--all` JSON mode (the same battle-tested reader with its
  self-checks) and validates the seed (`tools/firewall-recommendations.json`) against the WindowsFirewall.admx
  policies of a real machine - 10 recommendations (firewall on, notifications on, dropped-packet logging, the
  inbound exceptions a workstation does not need closed), 8 exclusions with their per-fleet reasons. The
  generator REFUSES to write when a recommendation does not resolve - the privacy tool's rule.
- The recommendations carry the caveats a fleet needs to decide: remote desktop and remote administration
  need their exceptions ON where a fleet reaches devices over foreign networks, and the notification and
  multicast policies are INVERTED (their policy value names say Disable...) - the table says so in the entry.
- The runtime (lib/privacy.js) loads the firewall table through the SAME loader and validation as the privacy
  table (one code path, two cache slots), and the fleet apply runs through `pvBuildOpsFor` - the SAME op
  builder with the firewall table - so the blocklist of issue #28 and the per-device validation are
  automatically enforced.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1783 PASS + 11 SKIP, tools/test-views.js 257 PASS, tools/test-panel.js 331 PASS.

Version bumped in config.json, package.json and the inventoryscanner.js file header (8.3.0 -> 8.4.0).

(this release) v8.5.0: policy export and import - backup and disaster recovery of the "GPO" (issue #35)

- New: Devices > Bulk operations > Group policy > **Policy export** and **Policy import** - the backup and
  disaster-recovery pair for the central policy configuration. The export answers the policy values a device
  has configured under the two roots (with the policy name from the catalogue where one declares the value)
  and/or a stored baseline's entries, as one JSON object with the version marker `invscannerPolicyExport: 1`.
  NEVER exported: secrets, inventory, event data - the export is the "GPO", not the machine.
- The import validates the payload and stores the usable entries as a NEW baseline (at most 20, the same cap
  as every run) - one unusable entry does not refuse the whole import, the usable ones are stored and the
  skipped count is reported. The import writes NOTHING to any device: applying the baseline is the admin's
  separate, acknowledged step through the Policy baseline register (which carries every gate of issue #28).
  A file without the version marker is refused, so a wrong file cannot look like a valid import.
- The bulk pane has the two new options (Policy export, Policy import) as read-only operations that need no
  device to be online: the export reads what the server already stored, and the import stores a definition.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1787 PASS + 11 SKIP, tools/test-views.js 257 PASS, tools/test-panel.js 331 PASS.
  New: the export round-trips as a new baseline, the version marker refuses a wrong file, and the import adds
  no device traffic (the sent count stays where it was).

Version bumped in config.json, package.json and the inventoryscanner.js file header (8.4.0 -> 8.5.0).

(this release) v8.5.1: two defects the v8.5.0 Settings restructure introduced - the page bleed and the save gate

- Fix (HTML): the setcard restructure of v8.5.0 left ONE extra closing </div> in settings.handlebars, which
  closed the tab-content div too early. Everything after it (the device-groups table, the enforcement card,
  the server logs, the Save button) was OUTSIDE the Settings tab and appeared on every other page - the
  device list and the software list both carried the Settings content above them (measured in the field).
  The nesting is fixed: one open and one close per setcard, the tab-content wraps all of them.
- Fix (logic): the ONE Save button on the Settings page saves the enforcement section first when it changed,
  and an enforcement REFUSAL (e.g. "enable on connect" ticked but no definition saved) blocked the regular
  settings save - the other fields were not stored. The save now ALWAYS stores the regular settings; an
  enforcement refusal is reported separately ("The enforcement section was NOT saved (see its message above)
  - the other settings are saved below."), so the admin can fix the enforcement problem without losing the
  other fields.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1787 PASS + 11 SKIP, tools/test-views.js 257 PASS, tools/test-panel.js 331 PASS.

Version bumped in config.json, package.json and the inventoryscanner.js file header (8.5.0 -> 8.5.1).

(this release) v8.5.2: the connect enforcement lives with the policy baselines - the settings card is gone

- Moved: the "Group policy on connect" settings card (the v7.1.0 standing rule that wrote a saved list of
  policy definitions to a device whenever its agent connected) is REMOVED from Settings > General. Its rule
  now lives where the same kind of expectation already lives: Bulk operations > Policy baseline. One baseline
  can be ENFORCED ON CONNECT (new route `pb_enforce`, the register shows the enforced baseline, its device
  groups and a Stop button) - the plugin's GPO is now also the plugin's standing GPO rule, in one place.
- The connect run (`gpoOnConnect`) writes the enforced baseline PER DEVICE through `peWriteFor` - the same
  validated chain as a baseline apply: an entry the device does not define or declare is skipped with a log
  line (a device that was never read gets NOTHING until its first policy listing, never a guessed path), the
  blocklist of issue #28 is enforced by the engine itself, gpupdate follows only a successful write, at most
  one run per device per hour, and the scope is the device GROUP (a newly installed device of the group is
  covered from its first connect).
- The old definition list migrates ONCE (`peBaselineMigrateConnect`): its definitions become a baseline named
  "Migrated connect enforcement" where the policy catalogue can validate them (the rest is counted in the
  note, never guessed), the groups and the desired-state switch carry over, the legacy section is switched
  off and the migrated rule is persisted - an upgrade never silently loses a standing rule.
- Cleanup: routes `pe_get`/`pe_save` and the `policyEnforce` handlers removed; the Settings page is THREE
  cards with ONE plain Save again (the v8.5.1 save-gate fix is obsolete with the card gone); the two
  gpoenforce partials deleted; the panel fixture regenerated (341 ids, 300 help texts).
- Baseline hardening: `peBaselineCheckEntry` also runs the blocklist of issue #28 at SAVE time, so a baseline
  that stores a refused SET cannot exist.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1789 PASS + 11 SKIP (new: the connect rule off/on/
  groups/platform/gap/gpupdate, per-device honesty, pb_enforce, the delete-stops-the-rule rule, the migration
  round trip), tools/test-views.js 257 PASS, tools/test-panel.js 331 PASS.

Version bumped in config.json, package.json and the inventoryscanner.js file header (8.5.1 -> 8.5.2).

(this release) v8.6.1: practical baseline size (100 entries, written in runs of 20) and per-entry device groups

- Limit raised: a baseline may carry up to 100 entries (PB_MAX_ENTRIES, was 20). ONE RUN still carries at
  most 20 operations - one run is ONE policy session on one device (GP_MAX_OPS, unchanged) - so a baseline
  over 20 entries is written in SEQUENTIAL runs per device: the ops are split (pbChunkStart/pbDispatchChunk),
  the next run is dispatched only when the previous one ANSWERED (gpoAfterApply drains the chain), a timed-out
  run drops the remaining chain (gpTimeout), and the gpupdate verdict of a connect run fires after the LAST run.
- Per-entry device groups: every baseline entry may name the LOCATIONS it applies to (entry.locations, empty =
  everywhere the baseline is applied). The bulk editor has a groups field per row (group NAMES, resolved to ids
  in the page - an unknown name refuses the save), pb_check reports the new "out-of-scope" verdict per device
  and entry, and both pb_apply and the connect run skip entries scoped to other groups (counted and logged).
- pb_list answers the group-id -> name map so the editor and the register render scopes by name.
- Tests: tools/check.js 440 PASS, tools/test-plugin.js 1794 PASS + 11 SKIP (new: the 100 limit, the scope
  cleanup, peEntryInScope, the connect scope honoured per group, the 45-value chain as 20/20/5 runs with the
  verdict waiting for the last), tools/test-views.js 257 PASS, tools/test-panel.js 331 PASS.

Version bumped in config.json, package.json and the inventoryscanner.js file header (8.5.2 -> 8.6.1).
