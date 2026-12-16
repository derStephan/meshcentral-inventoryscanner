# Security Policy

## Supported Versions

Only the latest release on `main` receives fixes (the MeshCentral plugin installer always offers the newest
version; there are no maintained branches).

## Reporting a Vulnerability

Please report security vulnerabilities by opening an issue.

---

## Security Architecture

### Trust model
- The plugin runs inside the MeshCentral server process with the server's file-system rights and can send
  commands to every connected agent. Only **full site administrators of the default domain** can use it.
- The winget updater runs PowerShell **as SYSTEM** on Windows devices (MeshCentral `runcommands`,
  `runAsUser: 0`). It is **off by default**; automatic runs need the switch AND explicitly selected device groups.
  Manual runs (Run now, per device, per package incl. *Uninstall everywhere*) are confirmed in the browser.
- The group-policy connect enforcement (v7.1.0) is the one feature that **writes to devices without a button press**:
  when an agent of a selected device group connects, the policy values the admin saved are written to that device
  (as SYSTEM), and gpupdate is forced only after a successful write. It is **off by default**, runs only for the device
  groups the admin selects, is limited to a saved list of at most 20 definitions that the group-policy engine's own
  rules check before every run (a path outside the two writable roots is refused), and runs at most once an hour per
  device. Every write is logged with the value it replaced.
- The policy editor (v7.1.x) is NOT a trigger: it writes only when an administrator presses a button and ticks the devices. A device is written only if it reports the policy itself (its key and value name come from the device's own answer), and the write is refused for user-scope policies and for keys outside the two writable roots. Every change names the value it replaced in the group-policy log.
- The deploy engine runs admin-chosen installers **as SYSTEM (Windows) / root (Linux)** - that is the feature
  (machine-wide installation). There is **no automation at all**: code only ever runs because a site admin created
  a task for explicitly selected devices, and what runs is always a library/server-files file the admin picked,
  never a path or command typed into the form. The package bytes are SHA-256 verified **on the device** before
  execution; a mismatch or missing download answers `no-file` and executes nothing. Since v4.3.0 the verified bytes
  are exactly the executed bytes: Windows keeps a read-only, write-locked handle on the file from the hash check
  until the installer ended, Linux executes only a re-hashed private copy in a fresh `mktemp -d` (mode 700) folder.
  Since v4.3.1 a Windows installer is never started from `C:\Windows\Temp`: it runs from a new folder with a
  SYSTEM + Administrators ACL, so no DLL planted by a standard user next to it can be loaded (CWE-427).
- **Server Files as a deploy source** are a trust decision: MeshCentral lets every user with the *server files*
  right of a device group (`MESHRIGHT_SERVERFILES`) put files into that group's folder. Deploying such a file runs
  that user's file as SYSTEM/root - check the content before you deploy it. File names from there are always
  treated as data (all PowerShell quote characters, incl. the typographic ones, are escaped since v4.3.0).

### Access control (OWASP A01)
- Every GET/POST route and the device-list toolbar hook require `user.siteadmin === 0xFFFFFFFF` **and**
  `user.domain === ''` (`obj.isAuthorizedAdmin`). The plugin reads all devices of all domains, so sub-domain
  administrators of a multi-tenant server are refused (since v3.0.1).
- **Cross-site request guard:** MeshCentral authenticates `pluginadmin.ashx` by session cookie only (no CSRF
  token). Every POST must therefore carry the header `X-InvScanner-Request: 1`, which only the plugin's own page
  sends (a foreign site cannot add a custom header without a CORS preflight, which MeshCentral never permits);
  otherwise the answer is 403 (since v3.0.1). Since v5.5.1 the same applies to the one GET that is an ACTION - a live
  scan (`action=scan` without `cached=1`) queries every device of the selected locations, so a foreign link or
  `<img src>` could otherwise start a fleet pass in the admin's name. The remaining GETs (panel, cached scan, reports,
  CSV) only read. The gate (401 non-admin, 401 sub-domain admin, 403 no header, 400 non-object body) is pinned by a
  test for ALL POST actions.
- Toolbar exports accept only well-formed node ids (`node/<domain>/<id>`), because MeshCentral does not
  rights-check the top-level `selectedDevices` list it passes to plugins.
- Server notifications (scan results, NVD stale, deploy summary) carry `domain: ''`: MeshCentral subscribes every
  site admin - also those of sub-domains - to `'*'` and filters only by the event's domain (since v4.3.0).
- Automatic winget runs need the switch **and** at least one ticked device group, and only reach Windows devices
  (the agent-connect path ignored both rules before v4.3.0).

### Injection (OWASP A03)
- **Agent scripts:** every package id that reaches PowerShell matches `^[A-Za-z0-9._+-]{1,128}$` and is embedded
  in single quotes with quote doubling; invalid ids are dropped (ignore list) or reduce the run to a no-op
  (`$invOnly = ''`). The script travels as one base64(gzip) line, so no shell metacharacters are interpreted.
- **Deploy scripts (v4.0.0):** file names go through `swSanitizeName` (basename, hostile chars removed), only
  `SW_EXTS` types run, extensions/hashes/ids in the scripts are server-generated regex-cleaned values, and command
  arguments lose all control characters (`swSafeArgs`, ≤500 chars) before being embedded **single-quoted with
  complete shell quoting** (PowerShell: `'` and the typographic quotes `‘ ’ ‚ ‛` doubled - PowerShell treats all
  five as quote characters; POSIX `'\''`). Tests assert the quoting, run the hostile case through PowerShell and
  check that a hostile args/name string can never produce a second command on a script line (plus the real
  PowerShell/sh parsers run over the
  generated scripts). The staged file names are `invsw-<16hex>-<12hex>.<ext>` from a CSPRNG, so no name can be
  pre-created in advance; the name is not secret on the device once the task runs (it is part of the agent's
  command), which is why the integrity rests on the hash-and-lock step described above, not on the name. The
  download ticket (`tmpdl` cookie) is bound to one node, one file and 5 minutes, and it is minted per dispatch.
- **CSV formula injection** (CWE-1236): values starting with `= + - @ tab CR` are prefixed with `'`.
- **HTML:** the views use only escaped Handlebars output (`{{...}}`, never `{{{...}}}`); the panel script
  escapes every dynamic value with `esc()` before inserting HTML. The panel's own inline `<script>` is a static
  file (no interpolation), and the verification tool that extracts it (`tools/check.js`) matches the tag
  case-insensitively and with attributes (also on the end tag, e.g. `</script >`, since v4.3.1) and checks EVERY
  script block of every view, failing when an opening tag has no extracted block (since v4.3.0/4.3.1), so no
  variant of the tag can hide a block from the syntax check.
- **Ids:** CVE ids `CVE-\d{4}-\d{4,}`, `WINDOWS-UPDATES` or `OS-EOL`; mesh ids `^mesh/[^:]+$` (prevents key poisoning in
  `assessments.json`) on every write and on the scan query; node ids `^node/[^:]{1,100}$` for the updater. Where a
  mesh id becomes a PATH (Server Files deploy) both parts are validated separately since v5.5.1 - the group part as
  MeshCentral generates it (base64 with `@`/`$`), the domain part as a plain name - and the resulting folder is
  prefix-checked against `<filespath>` (before, `mesh/a\..\..\x/g` passed the generic id check and resolved
  outside it). Node ids become a folder name only through `safeNodeDir`, which can no longer return `.`/`..`.

### Integrity of downloaded data (OWASP A08)
- NVD feeds and the mapping table are fetched over HTTPS only; table redirects must stay on HTTPS and are capped
  at 2 MB.
- Every mapping regex (remote table, license table and custom entries) passes `isSafeTableRegex`: a repeated group
  must not contain a quantifier or an alternation at ANY depth, and backreferences (numbered and named) are rejected,
  because one catastrophic-backtracking pattern would stall the server for every scan (CWE-1333). Hardened in v5.5.1:
  the earlier check missed `((a+))+$` (measured 45 s on 29 characters) and `(a|a)+$` (72 s).
- NVD `.meta` SHA-256 mismatches are logged as warnings (NVD serves stale `.meta` files); the feed content itself
  is only trusted as public data.
- OS lifecycle data (endoflife.date) is size-capped (512 KB per product - actually applied since v5.5.1; before, the
  2 MB table cap was used), every field is type-checked and cycle
  names are whitelisted before use. A wrong date could only change the support state shown for distribution
  packages; it can never cause commands on devices. Without data the state is *unknown*, never *supported*.

### Agent-side safety
- The client transcript (`invscanner-winget.log`) is written only next to `meshagent.exe` or into
  `%ProgramData%\InventoryScanner`, which the script creates with a protected ACL (SYSTEM + Administrators).
  An existing folder with another owner, or a reparse point, is refused; then the run continues without a
  transcript. User-writable locations (plain `%ProgramData%`, `%TEMP%`) are not used (since v3.0.1).
- winget is resolved from HKLM App Paths, then the admin-only WindowsApps package folder, then PATH.
- **Reboot policy (since v4.6.0, two paths since v4.7.0).** A reboot is no longer forbidden outright - it must
  be EXPLICIT and ANNOUNCED. The winget / OS update / OS upgrade / deploy / Windows-Update-troubleshooter
  engines emit no reboot command at all (`--allow-reboot` is never used; the per-script
  `!/Restart-Computer|shutdown/i` assertions stay and also cover the troubleshooter scripts), and a pending
  reboot is always *reported* (exit 3010/1641 "ok, reboot pending"; WU troubleshooter Diagnose/Repair report
  whether a reboot is pending and when Windows performs it automatically). Only TWO features restart a device,
  both per-device, manual and typed-name confirmed, never a batch, never scheduled, never automatic: the
  **PC Reset** (via the built-in `systemreset`; "Remove everything" hard-blocked while BitLocker protection is
  on/unknown until the recovery key is confirmed) and the **Force Restart** (via the OS `shutdown`, with a
  grace period).
- The **Force restart / user notice** message is sanitized (control chars and the shell/PowerShell quoting
  chars `` ` $ " \ `` removed, length-capped) and travels base64, decoded on the device and used ONLY as a
  single quoted argument to `msg`/`wall`/`shutdown` - a crafted message can never inject a command. It is
  gated on a full site admin + the request-origin header; `reboot_now` also needs the device name typed.
- The **Windows Update troubleshooter repairs** (v4.6.0) are the deterministic, auditable form of the built-in
  troubleshooter's "apply fixes" step (the `TroubleshootingPack` cmdlets were removed in Windows 10 1709): they
  restart the WU services and reset `SoftwareDistribution\Download` + `catroot2`. They deliberately do NOT run
  `netsh winsock reset` or `winhttp reset proxy` (invasive / would break managed devices - the proxy is only
  reported) and trigger no reboot.
- Deploy transcripts (Windows `invscanner-deploy.log`, Linux `/var/log/invscanner-deploy.log`) land only in the
  same protected/checked locations as the updater transcripts; the staged copy under `<filespath>/tmp` is deleted
  when the task closes, and stale copies are swept after 24 h. Server Files sources resolve strictly inside
  `<filespath>/domain[-x]/mesh-<group>` (mesh ids from the DB, names re-validated, traversal rejected - tested).
- The inventory collector asks agents with the minimum rights value (8) needed for the read; uninstall
  requests are never sent through the inventory channel.

### Data protection
- **By default no inventory data leaves the server.** Outbound requests: `nvd.nist.gov` (feeds),
  `raw.githubusercontent.com` (mapping table; configurable, https only) and `endoflife.date` (OS support dates,
  since 3.1.0; a fixed list of ~15 product names, configurable, https only). No NVD API and no CPE dictionary API is
  queried at runtime.
- **The one deliberate exception (v5.0.0, issue #5): the optional asset-management connector.** It can push the
  lists this plugin already aggregates (hardware, software, vulnerabilities) to an external REST system. It is
  **disabled by default**, there is **no automatic push** unless an interval is set (also 0 by default), and it
  only runs for full site admins who configure a target and switch it on - the panel states plainly that this is
  the only place where data leaves the server, and every push asks for confirmation. Controls: the endpoint must
  be **https** (rejected otherwise, also at request-build time); credentials are stored in
  `scanner-settings.json` on this server, are **never returned to the browser in the clear** (masked, with an
  explicit "clear" action; since v5.5.1 this includes the literal values of the generic target's extra headers, which
  often carry an API key - they were returned in the clear before) and are **never written to a log**; the log records only device, HTTP status and an
  external id - **never a request/response body**. The push is entirely server-side from stored inventory: it
  sends **no agent command**, so it cannot reach a device and does not touch the one-session-per-agent rule.
  What is sent is the same data the admin could already export as CSV. Because the destination is
  admin-configured, it inherits the same trust model as the other admin-configurable URLs (SSRF is bounded by
  "a full site admin chose this https host"); the generic body template is JSON **data** only - placeholders are
  substituted as values and the template is never evaluated as code.
  Hardened in v5.0.1: a custom header name must be an RFC 7230 token and a header value must not contain control
  characters (checked for the auth header and for every generic extra header), so no header injection/request
  smuggling is possible; enabling a target requires the matching credential to actually exist (bearer token,
  basic user/password, header name+value), so a configuration that could only ever answer 401 cannot be saved;
  a push answers immediately and runs in the background with bounded parallelism (4) and a 10-minute watchdog
  that unlocks the connector, so a hung target can neither time out the admin's request nor block the feature;
  redirects are deliberately NOT followed (an answered 3xx is a failure), which keeps the Authorization header
  from ever being replayed to another host.
- Ratings, comments and mappings are stored locally under `<datapath>/nvd/` and
  `<datapath>/plugins/inventoryscanner/`; comments are stored raw and escaped on output.
- **License keys (v4.8.0)** are treated as sensitive: collection is **opt-in (default off)** and the extraction
  script is **read-only** (registry GetValue / file read /
  CIM property - the rule table has no "run command" type, so a tampered table cannot execute). The values are
  written **only** to `<datapath>/plugins/inventoryscanner/data/<node>/license.json` on this server, never sent
  off-server and never written to a log (the log records counts, not keys); they appear only in the admin's own
  software-CSV export. Remote/custom rules pass the same regex-safety and field-validation gate as the CPE table.
  **Per-user reads (v5.5.0)** stay inside the same guarantee: user discovery enumerates SIDs and profile dirs from
  `ProfileList` read-only; a per-user registry rule reads only **already-loaded** hives (`HKEY_USERS\<SID>` of
  logged-on users) - offline hives are **never** mounted (`reg load`/`LoadKey` are rejected by the script-shape
  test), because mounting a hive is a system modification. A per-user file rule reads only existing profile
  directories. The well-known service accounts (LocalSystem, LocalService, NetworkService) are never treated as users. Wildcards are capped (20 registry subkeys, 5 file candidates, 20 user profiles per run). The only
  per-user datum that leaves the device is the profile leaf NAME in the answer's `user` field (and thereby in the
  CSV's License Source, e.g. `registry (user: alice)`) - a name, not a secret; the key itself is stored server-side
  as before.
  **Trigger (v5.2.0):** by default the collection runs **only on demand** (an admin presses *Collect*). An
  automatic schedule can be enabled in the Settings (`licenseCollectIntervalHours`, default **0 = off**) and needs
  the master switch as well; it runs the identical read-only script on every **online Windows** device, skips
  devices that hold another agent session (the one-session-per-agent rule is unchanged), never writes to a device
  and never reboots one. The schedule does not widen what leaves the server: the keys still stay local - the only
  off-server path remains the separately opt-in asset-management connector.
  **Microsoft license metadata (v5.6.0)** widens what is READ on the device but not what is secret: the same single
  `Get-CimInstance SoftwareLicensingProduct` call now also returns the edition (`Name`/`LicenseFamily`), the key
  channel (`ProductKeyChannel`: Retail / OEM:DM / OEM:NONSLP / Volume:MAK / Volume:KMSCLIENT), the activation state
  (`LicenseStatus`), the remaining grace minutes, an evaluation end date and the application id. These are
  configuration facts about the installation, not credentials, and they are what makes an unlicensed machine visible.
  **The key material is unchanged: only `PartialProductKey` (the last five characters) is ever read.** The plugin
  deliberately does NOT decode `DigitalProductId`, does NOT read the firmware-embedded
  `SoftwareLicensingService.OA3xOriginalProductKey` and does NOT call `slmgr` or any activation path - a full product
  key is a usable secret, reconstructing one is what the AV-flagged key-finder tools do, and the read-only guarantee
  above would no longer be the whole story. A script-shape test pins all four absences. On the way to the browser the
  partial key is dropped as well: `dev_details` reports the Microsoft entries as metadata plus counts
  (`msSummary.licensed` / `notLicensed` / `unknown`) and `lic_status` reports counts only, so no key fragment reaches
  a page, a log or the asset push. A missing `LicenseStatus` counts as `unknown`, never as a violation - the plugin
  does not accuse a device on the basis of an unreadable value.
  **The curated `licenseType`** (v5.6.0, in `cpe-table.json`) is public product information - an SPDX identifier or
  Proprietary / Freeware / Freeware (non-commercial). It is derived from no device data at all, contains nothing about
  your fleet, and is sanitized (`obj.sanitizeLicenseType`: 80 characters, `[A-Za-z0-9.+()\- ]` only) before it reaches
  a CSV cell or an HTML attribute, because it is rendered into both.

  **Local users and profiles (v5.7.0, issue #11)** is the first engine that mutates accounts and deletes data, so
  its threat model is spelled out. (a) *No command injection:* the browser sends only operation objects
  (`add/setpw/enable/disable/rename/delete/deleteprofile`) whose fields are validated server-side
  (`luSanitizeOp`: platform-specific name charset, SID format for profiles, capped lengths); the generated scripts
  contain no caller-typed text beyond those quoted fields, and an unknown op or a name with shell metacharacters is
  refused before a device is contacted. (b) *Passwords:* typed twice into masked fields and compared on the server;
  embedded base64 in the one-shot script; never written to `local-users.json`, never logged (the log records op
  kinds, counts and the actor), never returned in any answer, and cleared from the panel inputs after the request.
  This engine writes **no device transcript** - unlike every other engine - because the transcript file would
  contain the script and therefore the password; diagnostics come from the per-op result objects instead.
  (c) *Lockout:* the device refuses, in the script itself, to disable/delete/rename its last enabled administrator
  and to disable/delete/rename the built-in administrator (RID 500 / uid 0; only its password can be set), so a
  mis-click cannot lock a fleet out even if the server-side view of the device were stale. The fleet password run
  resolves the built-in account ON each device, so it cannot hit a wrong same-named account. (d) *Data loss:*
  profile deletion is per device only (no batch, no schedule), needs the device name typed, accepts only SIDs a
  previous listing reported, and refuses loaded/special profiles on the server AND again on the device; on Linux it
  additionally refuses when more than one home directory belongs to the uid. The listing marks profiles without a
  LOCAL account as such, because on a domain member that is usually a domain profile, not garbage. (e) *Scope:*
  Windows and Linux only, online devices only, one runcommands session per agent (every other engine's pump and
  dispatch skips a node with an `luPending` entry and vice versa), and the usual admin gate plus request header on
   all six routes. Since v5.8.2 every one of those actions is reached from the Device list (its *Users* column, its
   Details dialog and the ticked-row batch); there is no separate page, which changes nothing about a single gate -
   the routes, their validation and their confirmations are the same ones.

  **Logs & events (v5.8.0, issue #14)** is read-only by construction (`Get-WinEvent`, `journalctl`/`tail` of the
  configured files - no write, no clear, no service call), but its payload is the first one that is *text from
  foreign sources*: event messages and log lines can contain machine names, paths, user names and application
  detail. They are therefore treated like the license keys - stored only in
  `<datapath>/plugins/inventoryscanner/data/<node>/syslog.json`, served only to full site admins through
  `sy_get`/`sy_search`/`sy_correlate`, never written to the plugin log (which records `collected N event(s)` and
  nothing else; this engine's console channel is buffered for the marker but deliberately NOT mirrored into the
  log), and never part of the asset push. The per-device custom log file list is admin input that reaches a
   device, so it is validated like the license rules: absolute path only, no wildcard, no shell metacharacters
   (`"`, backtick, `$`, `&`, `;`, `|`, `<`, `>`, quotes), at most `syslogMaxCustomFiles` entries per device (12 by
   default, an admin setting from 1 to 50 - the number bounds the ANSWER, and the answer is additionally capped at
   600 file-derived lines), and a list containing one bad path is refused in full, naming the offenders - the
   generated script then only ever uses it as a `LiteralPath`
   (Windows) or a quoted `tail --` argument (Linux). Bounded by design: 400 events / 14 days, 200 lines per file,
   400 characters per message, 500 search hits, 50 correlation groups.
  **The answer transport is integrity-relevant (v5.8.1).** A device answers with one marker line whose payload is
  now BASE64 of the UTF-8 JSON (one helper per shell: `obj.wgAnswerPs`, `obj.wgAnswerPsInline`, `obj.wgAnswerSh`;
  `obj.wgPayloadFromTextB64` reads it and still accepts a plain-JSON payload from a device that has not run the
  new script yet). The reason is not cosmetic: the agent captures the child process' stdout with the console code
  page, so every non-ASCII character of a German event message, winget error, apt line, account full name or
  license value arrived mangled on the server when the JSON travelled as text. An admin reading a device is also
  reading untrusted text, and a payload that cannot be re-decoded by any code page is the honest form of it.

  **Network settings (v5.9.0, issue #12)** is the first engine that can remove the plugin's own way to reach a
  device, so it is gated in three independent layers. (a) *Injection:* the browser sends DATA only - operation
  objects naming an interface, addresses, prefix lengths, a route or WLAN profile fields - validated server-side
  by `netSanitizeOp`: an interface name without control characters or `" ' ` \ | ; $ & < >` (a real Windows alias
  is localized and may contain a space and a star), IPv4 as a dotted quad without leading zeros, IPv6 through a
  real group parser (no zone id, at most one `::`), prefix lengths 0..32 / 0..128, SSID and profile names up to
  32 characters without anything XML- or shell-active, and a WPA2-PSK-range passphrase. The values travel base64
  inside the operation blob and are used as quoted variables and cmdlet parameters, never interpolated into
  script text; one unusable operation refuses the whole list, and at most 20 operations and ONE profile addition
  are accepted per run. (b) *Connectivity loss:* every operation that can drop the device (static address, back
  to DHCP, add/delete a route, delete/add a WLAN profile) needs the device name typed AND an explicit risk
  acknowledgement, both re-checked server-side, and the device refuses a second time when the target interface
  carries the default route or the default route itself is touched - a stale server-side view cannot orphan a
  machine. (c) *Secrets:* stored WLAN profiles are read from the Wlansvc registry XML by extracting four
  configuration tags; `netsh wlan export` and `show profile ... key=clear` are never used because both disclose
  the passphrase, and neither string appears in the module (asserted). A new profile's passphrase is typed twice,
  compared on the server, embedded base64 in the one-shot script, written as a profile XML into the ACL-protected
  folder (`obj.psSafeDirLines` - the same folder the transcripts use, never `%TEMP%`), handed to `netsh` once and
  deleted; a run that carries a passphrase writes NO device transcript, and the passphrase is never stored,
  logged or returned. On Linux a passphrase is refused outright: `nmcli` would expose it in the process list.
  The log records operation kinds, which confirmations were given and the outcome counts - never an address, a
  route, an SSID or a key. There is no schedule and no fleet mutation: reading can be batched over the ticked
  devices, changing is always one device per run.

  **Scheduled tasks and cron jobs (v5.10.0, issue #13)** stores a command that a device will execute later, on a
  schedule and without anybody watching - the highest-consequence feature in this plugin, and the one place where
  caller-supplied text deliberately reaches a device. It is contained by five rules. (a) *The command never
  becomes script text:* it travels base64 inside the operation blob and is used as a cmdlet parameter
  (`New-ScheduledTaskAction -Execute $invOp.command`) or written into a cron file as a value; control characters
  are stripped and the length is capped (300 for the command, 500 for arguments) server-side, and on Linux a bare
  `%` is escaped because cron reads it as a newline. (b) *Operating-system tasks are taboo:* every mutation of a
  task under `\Microsoft\` is refused against the stored listing AND again on the device, so neither a stale list
  nor a forged request can switch off Windows Update or a servicing task. (c) *Consent:* create, change, delete and
  run require the device name typed, re-checked server-side; enable/disable ask for a plain confirmation.
  (d) *No credential is ever handled:* a task runs as SYSTEM, or as a named account registered with an S4U logon -
  the plugin neither asks for nor stores a password (`ConvertTo-SecureString` and `-Password` do not appear in the
  generated script, asserted), which is also why such a task cannot access network shares. (e) *On Linux only
  `/etc/cron.d` is written:* one file per job, root:root 0644, the name re-validated on the device against
  `^[A-Za-z0-9_-]+$` before any path is built (so no traversal and no dotted name), disabled by renaming to
  `.disabled`, deleted by removing that file; an existing name is refused instead of overwritten. `/etc/crontab`,
  user crontabs and systemd timers are read-only, and running a job on demand is refused with the reason. The
  plugin log records the operation, the task name, the actor and the confirmation - never the command line, since
  a command can carry a secret. Nothing is scheduled by the plugin itself and no sweep exists.
  Since v6.0.0 (issue #18) these actions are reached from the device's Manage dialog (branches *Scheduled tasks*,
  *Cron jobs*, *systemd timers*) and the read-only listing can be batched under Devices > Bulk operations. The
  restructure moved buttons, not gates: every confirmation, every refusal and every script is unchanged.

  **Startup programs (v6.1.0, issue #15)** changes what a machine does at every boot or logon, so the design goal
  was that nothing irreversible can happen and that the plugin cannot disagree with Windows. Five rules.
  (a) *Only the reversible pair:* enable and disable. There is deliberately NO delete (a vendor's startup entry
  this plugin removed could not be restored) and NO create (a program that should start at logon is a scheduled
  task with an at-logon trigger, which the Scheduled tasks branch does). Because nothing is destroyed, no typed
  device name is asked for - a plain confirmation is enough, and one click reverses it.
  (b) *The change is written the way the operating system writes it:* on Windows the 12-byte `StartupApproved`
  value (byte 0 = 2 enabled / 3 disabled, plus the FILETIME of the change), on Linux `Hidden=true` in the
  `.desktop` file. Both are the mechanisms Windows' Task Manager and the desktop environment use, so the two views
  agree instead of fighting, and a disable never touches the entry itself.
  (c) *Nothing is written to a place a previous read did not report:* an operation must name an entry of the stored
  listing - compared by name, kind, owner AND bitness - and the device re-checks that the Run value or the shortcut
  file really exists. A forged or stale request therefore cannot invent a `StartupApproved` value for an entry that
  was never there. The state is written back into exactly the approval subkey the listing found it in (`Run`,
  `Run32` for a 32-bit entry, `StartupFolder`), because guessing that location would silently write somewhere
  Windows ignores. Only the measured byte `0x03` counts as disabled; any other byte (`0x02` and `0x04` were both
  measured enabled) is reported as enabled together with its raw value, so the panel never claims a state it
  cannot prove.
  (d) *No hive is ever mounted:* per-user entries are read from `Registry::HKEY_USERS\<SID>` for already-loaded
  hives only, and a profile that is not loaded is counted and reported as *not read* - never loaded from disk,
  which would be a system change. An operation that names an unloaded hive is refused with that reason.
  (e) *On Linux only a user's own `~/.config/autostart` is writable:* the package-managed `/etc/xdg/autostart`
  files are listed read-only (a distribution update would silently undo the change), the home directory is
  re-derived from the account name ON the device via `getent passwd` (no path ever comes from the browser), the
  file name passes a blacklist gate again on the device, and the file is rewritten through a redirect rather than
  a temporary file plus `mv` - the agent runs as root, and a `mv` would have left the user's own file owned by
  root. Entry names and commands are user text (they carry spaces and Umlaute), so they travel base64 inside the
  operation blob and are never used as script text. The plugin log records the operation, the entry name, the
  actor and counts - never a command line, and a listing logs counts only. No switch, no interval, no sweep: the
  read-only listing can be batched, changing is always one device.

  **Services (v6.2.0, issue #16)** is the first engine that can stop a machine from doing its job, so its
  containment is the strictest in the plugin. (a) *There is no delete.* A service registration carries a binary
  path, a logon account, dependencies and recovery actions that a listing does not fully capture, so removing one
  could not be undone from here - `disable` is the reversible answer, and `delete` is not in the operation
  whitelist (asserted). (b) *The agent's own service is taboo*: stopping or changing the service that runs the
  agent would cut the only way back to that device, with no remote action able to undo it. The device script
  therefore walks its OWN process ancestry (up to eight hops) and refuses stop/restart/disable/change for any
  service whose process id is in that chain or whose binary matches an ancestor's executable path - normalized
  for quotes, arguments, case and the trailing space a real `PathName` carries (measured against the real
  `Mesh Agent` service). The server refuses the same operation from the stored listing before it is ever sent.
  (c) *What cannot be read is never changed:* four services on the audit machine report `StartMode = Unknown`
  with an empty path because their configuration is not readable - they are listed, flagged, and refused for every
  mutation except a plain start (which changes no configuration). (d) *Consent:* stop, restart, disable, change
  and create need the device name typed, re-checked server-side; start and enable ask for a plain confirmation.
  (e) *No injection surface:* the service name, display name, description, binary path and dependencies travel
  base64 inside the operation blob and are handed to the cmdlets and to `sc.exe` as single argv elements - never
  as script text and never inside a quoted command line. Measured: `sc.exe` rejects `start= delayed-auto` as ONE
  argv (exit 1639) and accepts `start=` and `delayed-auto` as two, so the array form is both the working and the
  safe one. (f) *No credential is ever handled:* a service is created to run as LocalSystem, `-Credential`,
  `ConvertTo-SecureString` and `sc.exe password=`/`obj=` do not appear in the generated script (asserted), and
  changing the logon account is therefore not offered - stated in the panel instead of silently missing.
  (g) *Kernel drivers are not listed at all* (`Win32_SystemDriver`, the Boot/System start types): switching one
  off can make a machine unbootable, and the issue asks for services. (h) *On Linux a unit FILE is only written
  into `/etc/systemd/system`* - a unit whose file belongs to a package is refused for `change` because a
  distribution update would silently undo the edit; start/stop/enable/disable work on every unit, `mask` is not
  offered because it hides a unit from every other management tool too, and the unit name is re-validated on the
  device before any path is built. The agent's own unit is read from `/proc/self/cgroup` and refused like on
  Windows. The log records the operation, the service name, the actor and the confirmation - never a binary path
  or a description, which can carry a share name or a token. No schedule, no sweep: reading can be batched,
  changing is always one device.

  **Shared folders (v6.3.0, issue #17)** is the engine whose scope was fixed by measurement, because a share
  permission is the one place where a wrong identity silently exposes data to a whole network. (a) *Share
  permissions are writable, folder permissions are not:* the NTFS ACL of the folder behind a share is read and
  shown beside the share ACL - the two only make sense together, since what an account can really reach is the
  tighter of the two - but no script this engine builds contains `Set-Acl`, `icacls`, `setfacl` or a recursive
  `chmod`/`chown` (asserted). A wrong entry in a folder ACL locks users out of their own data and survives the
  share, so it stays read-only. (b) *An identity is always the SID.* The listing parses
  `MSFT_SmbShare.SecurityDescriptor` with `RawSecurityDescriptor` and reports the SID plus a label; a mutation
  carries the SID the listing reported. Nothing in this module ever asks Windows for the SID *of a name* -
  measured on a German domain member, that direction took 42 s for `Everyone` and then FAILED, while the SID→name
  direction answers in 0-8 ms. Measured on the same machine: `Get-SmbShareAccess` answers `BUILTIN\Administrators`
  for one share and the localized `Jeder` for another, so a name-keyed button could act on the wrong account.
  (c) *Name lookups are bounded.* A well-known SID table (every entry measured by translating the SID itself -
  the first draft had five of them wrong) answers first for the SIDs that are not accounts; the device is asked
  only for the rest and only inside a 10 s budget, and two SID families are never asked at all: an app container
  with a SID history (`S-1-15-3-65536-…`, measured at **42 s** and then an exception) and the integrity labels
  (`S-1-16-…`). Whatever stays unnamed is shown as its SID and counted, so a listing never hangs and never
  invents a name. (d) *Built-in and clustered shares are refused twice* - server-side from the stored listing and
  again on the device: `C$`, `ADMIN$` and `IPC$` are recreated by Windows on every boot and removing them would
  cut remote administration, and a clustered share belongs to the failover cluster, not to this node.
  (e) *Delete is offered here, unlike services,* because a share IS its name, folder, description and permission
  entries - all captured by one read - so the run reports exactly what to create again to undo it, and neither the
  folder nor a single file in it is touched (no `Remove-Item`, `rd` or `del` in any script). (f) *Consent:*
  create, change, delete and grant need the device name typed and re-checked server-side, because they put a
  folder on the network, take one off it or widen an access; revoke, block and unblock narrow access and ask for a
  plain confirmation. (g) *No injection surface:* share names, folder paths, descriptions, SIDs and NFS client
  specifications travel base64 inside the operation blob and reach the cmdlets as hashtable-splat parameters
  (`New-SmbShare @invArgs`), never as script text; a name validator rejects the characters Windows itself rejects
  and a `$` only as the last character. (h) *Whose rights the agent has is stated, not guessed.* The listing
  measures `WindowsPrincipal.IsInRole(Administrator)` (110 ms) and reports `admin`/`runAs`; the panel says it in
  the column and in the branch header, and the apply script checks it **at the write** (`$invMustWrite`) rather
  than up front, so a run without rights still receives every structural refusal the device would give it and only
  the statement that really would have written answers with the honest reason. Measured on a machine whose agent
  runs as a plain domain account: the listing is complete, and every one of nine operations across six cmdlets is
  refused with `wroteNothing` true. (i) *Linux:* an NFS export is written ONLY as
  `/etc/exports.d/invscanner-<name>.exports` (one file per export this plugin created, root:root 0644, the name
  re-validated on the device), `/etc/exports` itself is never touched, an export another file defines is listed
  read-only and refused, and `exportfs -r` follows a change. A **Samba share is read-only by design**: its
  definition lives in the administrator's own `smb.conf`, and both `net conf` and a text edit rewrite that file,
  dropping its comments. An NFS export has no deny entry, so `block`/`unblock` are refused on Linux instead of
  being silently dropped, and the root check sits at the write like on Windows. (j) *What cannot be read is
  reported as not read:* `Get-SmbOpenFile`/`Get-SmbSession` answer *access denied* for a non-admin agent (they
  work as SYSTEM), so the pane says "open files not readable" instead of showing an empty table that looks like
  "nobody is using this share"; a mapped network drive is read from the LOADED hives only
  (`Registry::HKEY_USERS\<sid>\Network`) and a hive is never mounted. The log records the operation, the share
  name, the actor and the confirmation - never a folder path, an account name, a SID or a description, because a
  share name can be a person's home folder. No schedule, no sweep: reading can be batched, changing is always one
  device.

  **Group policies (v6.4.0, issue #20)** is the first engine that writes to the registry of a device, so its
  containment is stated as ten rules, each measured on a real Windows 11 26H2 domain member. (a) *Only two roots
  are writable:* `SOFTWARE\Policies` and `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies`, in HKLM or HKCU.
  That is not a guess - parsing all 224 ADMX files of the machine (3560 policy definitions, 351 ms) showed 3514 of
  them live under those two, and the other 46 live under `System\CurrentControlSet\...` (services, EventLog,
  graphics drivers), `Windows NT\CurrentVersion\Windows`, `wcmsvc`, Internet Explorer and OneDrive. Those are
  refused **with the reason**, server-side and again inside the device script, because a policy engine must not
  become a way to write service or driver configuration. (b) *Only a VALUE is ever written or removed.* A key is
  created when a policy needs one that does not exist yet, and never deleted; no script of this engine contains
  `Remove-Item -Recurse`, `reg delete`, `reg load`, `LoadKey`, `Set-Acl` or `icacls` outside the three lines that
  protect the plugin's own transcript folder (asserted). (c) *Undo information is part of the answer:* every `set`
  and `remove` reports the previous registry kind and value, so a change can be reverted from the result alone.
  (d) *Consent:* setting or removing a value needs the device name typed and re-checked server-side;
  `gpupdate /force` writes no value of its own and asks for a plain confirmation. The bulk write needs an explicit
  acknowledgement that names the number of devices, and pushes ONE definition to every selected online device -
  never a list, so one wrong line cannot reach a whole fleet at once. (e) *No injection surface:* hive, path, value
  name, kind and value travel base64 inside the operation blob and are handed to `New-ItemProperty` /
  `Remove-ItemProperty` as single parameters; `gpresult` is called with separate argv elements and never with
  `/S`, `/U` or `/P`, so it can only ever read the local device. The search text is a `-match` operand, validated
  to carry no quoting character. (f) *Slow runs are their own kind.* Measured: the registry listing 1.4 s, the ADMX
  search 3.1 s, `gpresult /x` 45 s warm and 67-84 s cold, `gpupdate /force` 75 s. Only the first two are cheap
  enough to be a column; the two slow ones are buttons with their own ten-minute watchdog and are never part of a
  listing, a poll or a sweep. (g) *`gpresult` has a path-length limit that fails silently:* a 127-character report
  path works and a 128-character one exits 1 in ~25 ms **without any message** (measured by binary search). The
  report file name is therefore short, and a folder so deep that the limit would be hit is reported with the
  reason instead of leaving an admin with an empty answer. The report is written only into the ACL-protected
  agent folder - without one the run does not start - and is deleted after parsing. (h) *Rights are measured, not
  assumed:* `IsInRole(Administrator)` (110 ms) is answered as `admin`/`runAs`, the gate sits AT the write
  (`$invMustWrite`), and a run without rights still receives every structural refusal. `SecurityOperator` is never
  queried - it THROWS on a machine without that right. (i) *Suggestions are the device's own definitions, not a
  curated list:* the ADMX/ADML files of that machine supply the key, the value names, the allowed enum values with
  their localized labels and the boolean enabled/disabled values; when a boolean definition states no values of its
  own, 1/0 is reported as the documented *convention* and flagged as such. Language folders are discovered, never
  assumed - the audit machine has `de-DE` and **no** `en-US`. (j) *What cannot be read is reported as unreadable:*
  the `Microsoft-Windows-GroupPolicy/Operational` log answers "an unauthorized operation was attempted" for a
  standard account, and that text is passed through instead of being rendered as "policy was never applied". The
  same honesty applies to the domain-overwrite limit, which is stated in the pane, in the result note and in the
  bulk confirmation: on a domain member a local value is overwritten at the next refresh. The log records the run
  kind, the value NAME, the actor and counts - never a value, a path or a search text, because a policy value can
  be a server address, a path or an account name. No switch, no interval, no sweep: nothing runs automatically.

  **Software restrictions and AppLocker (v6.5.0, issue #21)** decide which programs a device may execute at all,
  so a wrong write can make a machine unreachable - permanently, and with no remote way back. Its containment is
  stated as eleven rules, each measured on a real Windows 11 26H2 machine that carries a REAL configured SRP
  (twelve rules, including a UNC rule with an administrative share, a bare-name rule and a hash rule with its
  SHA256 subkey). (a) *The agent must never be locked out - this is the engine's taboo*, the counterpart of the
  agent's own service in v6.2.0. AppLocker is checked **exactly**, not heuristically: the device builds the
  candidate policy, runs `Test-AppLockerPolicy -XmlPolicy <candidate> -Path <agent executable> -User S-1-1-0` and
  refuses on any verdict starting with `Denied`, naming the rule that matched; a candidate that cannot be tested
  is refused too. SRP has no such cmdlet, so the device computes it: a Disallowed path rule that covers the agent,
  a Disallowed hash equal to the agent's SHA1 or SHA256, a Disallowed default level that no Unrestricted rule
  covers, and removing the Unrestricted rule that was the agent's only cover are all refused. (b) *When the agent
  executable cannot be determined, EVERY mutation is refused* - the path comes from three fallbacks (process
  ancestry, the script's own process, the service binary path), and if all three fail the run is fail-safe rather
  than hopeful. Both halves were proven by executing the generated script: on the real machine (no administrator
  rights) the SRP guards refused a Disallowed rule for `C:\Program Files\*` and a Disallowed hash of
  `MeshAgent.exe`, and in a sandbox that substituted only the unreadable local policy all four agent-blocking
  AppLocker candidates were refused - including a Deny hash rule on the agent itself and an *empty* enforcing
  collection, which answers `DeniedByDefault` because AppLocker is an allow list. (c) *A publisher or hash rule is
  derived from the FILE, never typed.* Measured on the same file: `Get-AppLockerFileInformation` answers
  `0x2C486E04...` where `Get-FileHash` answers `0x2D0B3948...` - AppLocker forms its own digest, so a rule built
  from a file-hash tool would be schema-valid and match nothing **forever**, and the lock-out guard would not see
  it either. The publisher string has the form `<subject>\<product>\<binary>,<version>` and must be split: the
  whole string in `PublisherName` is accepted by the validator and decides `DeniedByDefault` (matches nothing),
  only the certificate subject alone matches - so a typed publisher is dropped by the validator and an unsigned
  file is refused with that reason. (d) *Only rule subkeys are written.* An SRP change creates or removes a GUID
  subkey under `<level>\Paths` or `<level>\Hashes` of `SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers`
  and nothing else; no script of this engine contains `Remove-Item -Recurse`, `reg delete`, `reg load`, `LoadKey`,
  `Set-Acl` or `icacls` outside the lines that protect the plugin's own folder (asserted). An AppLocker candidate
  XML is written only into that ACL-protected folder - without one the run does not start - and is deleted in a
  `finally` block, because the rights gate throws and a throw must not leave a policy file behind (measured: it
  did). (e) *No injection surface:* every operation travels base64 inside one blob; patterns, file paths, names,
  descriptions, GUIDs and SIDs appear nowhere in the script text (asserted). A rule identifier is normalized to
  exactly one GUID, and the two forms the platforms really demand are kept apart - an AppLocker `Id` needs
  `ToString('D')` while an SRP rule subkey IS braced (`ToString('B')`), both measured. (f) *Identities are always
  SIDs:* `-User 'Everyone'` FAILS on a German machine (the name does not resolve) while `S-1-1-0` works, so no
  name is ever accepted, and the module contains no name-to-SID API at all (asserted over its own source).
  (g) *Consent:* every mutation needs the device name typed and re-checked server-side - the given name, or the
  host name for a device that has none; the read-only "would this program run?" test needs none. The bulk write
  needs an explicit acknowledgement naming the device count and pushes ONE definition to every selected online
  Windows device, never a list, and **every device still runs its own lock-out guard** - a bulk run is not a way
  around it. Deleting a rule is deliberately not bulk-capable: a rule identifier is per device. Offline,
  non-Windows and busy devices are reported as skipped with a reason, never queued. (h) *Rights are measured and
  the two AppLocker policies are different facts:* `Get-AppLockerPolicy -Effective -Xml` works without rights
  (113 ms) while `-Local -Xml` throws `E_ACCESSDENIED` for a standard account, so both are read and reported
  separately - "not readable" must never look like "not configured". A change needs the LOCAL policy, because
  replacing rules this plugin has not seen would be a guess; when it cannot be read the run is refused with that
  text. `IsInRole(Administrator)` is answered as `admin`/`runAs`, the gate sits AT the write (`$invMustWrite`, two
  sites) so a run without rights still receives every structural refusal, and `SecurityOperator` is never queried
  (it throws without that right). (i) *Run costs are stated where the button is:* the listing 2.0 s on a machine
  with twelve SRP rules, and the test is SLOW by nature because the first `Test-AppLockerPolicy` call of a session
  costs ~43 s while later ones cost ~30 ms - so a test and an apply get the five-minute watchdog, are never part of
  a listing, a column or a poll, and the panel says the verdict of a test is an indication for SRP (computed) and
  authoritative for AppLocker (the same code path Windows uses). (j) *What cannot be read or parsed is reported as
  such:* a stopped AppID service is named as "AppLocker rules are not enforced" (the service is reachable under
  two names, `AppID` and `AppIDSvc`, and both are read), an event log that answers with an error is passed through
  verbatim, and a reply that could not be parsed KEEPS the last good read instead of reporting "nothing is
  configured" - erasing twelve measured rules because one answer was garbled would be the same lie. (k) *The log
  records the run kind, the operation names, the actor and counts* - never a rule pattern, a file path, a
  description or a SID, because a restriction rule names exactly the programs an organisation does not want
  running; the console channel of this engine is buffered for the marker but not mirrored into the log. No switch,
  no interval, no sweep: nothing runs automatically, and Windows only - a Linux device is refused with the reason
  while both branches stay listed for it.

### Automatic collection (v6.8.0, issue #19)

  Eleven read-only collections can be run on a schedule (`infoCollectIntervalHours`, default **0 = off**).
  The automation changes nothing on any device and adds no new way to reach one: every collection is
  executed by the engine that owns it, through that engine's own builder, dispatch, session, marker, store
  and watchdog, so a scheduled run is indistinguishable on the wire from an administrator pressing that
  engine's Read button - and the module owns no channel of its own (no session prefix, no marker, no
  script, no pending map), which is why no busy check had to be extended. A device is collected by at most
  one run at a time, two devices at a time fleet-wide, and a run that is refused, times out or never
  answers is recorded as such: a run is only `done` when every engine stored a fresh answer, because a
  green "done" is how a device that never answered comes to look like a device with no printers.

  **Every read runs at a lowered process priority on the device.** Windows: the script sets its own process
  to `Idle`, the lowest class, measured to need no administrator rights, to cost 2-3 ms and to be inherited by child
  and grandchild processes, so the cmdlets and any helper a script starts are covered without being named.
  Linux: the nice value is raised and the idle I/O class requested, each behind `command -v` and `|| true`,
  because util-linux is not installed on every distribution and a device without `renice` must lose neither
  the collection nor the run. The lines exist ONCE, in the two transports, and are prepended only for run
  kinds that read - a mutation an administrator started is deliberately not slowed down, and `gpupdate`
  writes, so it is not a collection. The near-miss is recorded because it is easy to reach for:
  `(Get-Process -Id $PID).Priority = ...` fails (the property is `PriorityClass`), cost 36-39 seconds in
  three measurements, and left the process at Normal - no generated script may contain it, and an assertion
  says so. The Linux lines are verified by `sh -n` in CI and by the balanced-block checker, never by
  execution: the machine this was written on has no POSIX shell and no WSL distribution.

  The audit log names collection keys, their states, row counts and the actor - never a value an engine
  read, because those values belong to the engines' own stores and logs and are bounded there. The six
  read-only runs that are NOT collections are excluded with a measured reason each, and the reasons travel
  with the status answer so the panel shows them instead of leaving an admin to guess what was forgotten.

### The by-name view (v6.9.0, issue #23)

  Grouping the stored listings of the fleet by name adds a bulk MUTATION surface over eleven engines at
  once, so it adds no mechanism of its own - it reuses the ones that were already proven. `lib/byname.js`
  **owns no channel**: no session prefix, no marker, no generated script and no pending map. Every
  operation is sanitized by the OWNING engine's sanitizer with THAT device's platform, checked by the
  owning engine's per-device guards (`dtGuardOps`), built by its builder (`dtBuildScript`) and sent by its
  dispatch (`dtDispatchEng`) - the same three members a device-template run uses, extracted in this release
  so there is one definition rather than two. A by-name run is therefore indistinguishable on the wire from
  an administrator pressing the same button in each device's dialog, and every device-side refusal (never
  the last enabled administrator, never the built-in one, never a loaded profile, never the service that
  runs the agent, never a share with jobs, never a rule that would lock the agent out) still runs.

  **A name is never turned into a target.** The browser sends only `{source, name, op}` plus the fields that
  operation needs; `bn_apply` re-reads the stored listing of every device at dispatch time and builds the
  operation from the identity THAT device reported - a SID, a profile path, an approval subkey and bitness, a
  hive and registry path, a next hop. `bn_details` deliberately does not answer those identities, so there is
  nothing for a caller to tamper with and nothing that has to travel back. No code path in the module
  resolves a name to a SID (the direction that measured 42 s and then failed on a localized domain member),
  and a share permission may only be changed for one of five WELL-KNOWN SIDs, because a local account's SID
  means nothing on another machine.

  **Confirmation.** The typed DEVICE name a single-device mutation asks for is replaced by an explicit
  `riskAck` re-checked on the server - the substitution `gp_bulk_apply`, `sr_bulk_apply`, `pr_bulk_apply` and
  `dt_apply` already make, because a run over many devices has no single device to name. An operation that
  DESTROYS something (delete an account, delete a profile, delete a route, remove a policy value) additionally
  requires the NAME to be typed and compares it case-insensitively on the server: a device name would prove
  you know which machine, the name proves you read what is about to be gone from all of them. A password is
  compared twice on the server, embedded base64 in the one-shot script, never stored, logged or answered, and
  the local-users engine still writes no transcript on the device because that file would contain it.

  **Blast radius.** At most `BN_MAX_APPLY_DEVICES` (200) devices per run; at most `BN_MAX_ROWS_PER_DEVICE` (8)
  rows of one name per device, the rest reported rather than touched; one operation per run, never a list, so
  one wrong line cannot reach a whole fleet; an unusable field refuses the WHOLE run before any device is
  contacted. Offline and busy devices are SKIPPED with a reason (a busy one names the pending map that holds
  it) and are never queued, and a device that trips a guard is REFUSED with that engine's own words without
  stopping the others. Restriction rules are READ-ONLY here: writing one already exists as a single
  definition, and deleting one stays per device because AppLocker is an allow list and the guard that proves a
  rule was not the agent's only cover runs against that one device's policy.

  **Reading the fleet is not new exposure.** `bn_index` and `bn_details` send no agent command and read only
  what the engines already stored on this server, behind the same site-admin gate as every other route. The
  audit log gets one fleet line plus one node-id-prefixed line per device touched, so `by-name.log` works as a
  device log; it never contains a password or a SID, and it contains the group name only where that name is a
  label - a profile directory, an IP prefix, a registry path and a rule pattern are left out, exactly as the
  owning engines' logs leave them out.

  One pre-existing defect was found and fixed while building this: the two name-keyed maps of
  `shUnknownTarget`/`shProtectedTarget` were plain objects, so a share literally named `__proto__` could never
  be changed (the assignment set the prototype, and the lookup answered "not a share this listing reported").
  Both are prototype-free now - the same class as the v5.5.1 fleet-index fix.

### Windows privacy management (v6.10.0, reworked v6.10.1, issue #25)

  A feature that changes privacy settings across a fleet is a feature that can break a fleet, so the design
  question was not "how do we apply tweaks" but "what is allowed to decide what a tweak is". The answer: the
  DEVICE decides what exists, a curated table decides what is advised, and the group-policy engine decides what
  may be written. No downloaded list ever reaches a device.

  **No external list is fetched at runtime, and none is shipped.** Every candidate was examined and each fails
  on exactly one axis: winutil (MIT) is not valid JSON at all - 295 raw control characters inside its string
  literals, the first at byte offset 2204 - and only 36.4 % of its registry writes are under the two roots this
  plugin may write; repairing internet-supplied JSON at runtime on every server is exactly what this project
  refuses to do. privacy.sexy is AGPL-3.0 and 100 % scripts. The Microsoft Security Compliance Toolkit is
  structurally ideal (95.8 % under the two roots) but "All rights reserved". The GPO reference spreadsheet is
  licensed for "internal, reference purposes" only. The DISA STIGs have the cleanest licence of all (US
  Government work, 17 U.S.C. 105) but are a security list at 67.7 %. The Policy CSP documentation is the
  richest content but its GitHub repository has been DELETED, and Microsoft also deleted
  `Microsoft/WindowsAutopatchIntune` - a design that loads from a Microsoft repository at runtime stands on
  sand. `dooblpls/json-gpo` has the ideal shape (3580 policies, 98.9 % under the two roots) but its licence is
  unverifiable: the README claims MIT, there is no LICENSE file, no copyright holder and a broken link.

  **So the authority is the device.** `gp_admx` reads the Administrative Templates of the machine it runs on -
  224 files, 3560 policies, 351 ms to index - and answers each policy's key, value names, value type and the
  values that mean enabled or disabled, resolved from the ADML of a language that machine actually has. This
  needs no download, has no licence question, and cannot go stale: it ships with the build it runs on. The
  measured proof is in the data - this machine's `AppPrivacy` category contains `LetAppsAccessSystemAIModels`,
  `LetAppsAccessHumanPresence` and `LetAppsAccessGazeInput`, which no 2024/2025-era list contains.

  **The curated layer is small, factual and machine-checked.** `privacy-table.json` holds 46 recommendations.
  The facts in it (policy name, ADMX file, registry key, value name, value type, the enumerated values a
  definition declares) are not copyrightable expression; the notes, caveats and exclusion reasons are written by
  this project, so no Microsoft prose is copied and the attribution to the CC-BY-4.0 documentation is carried
  anyway. `tools/gen-privacy-table.js` REFUSES TO WRITE unless every recommendation resolves against a real
  ADMX: the policy must exist, be machine-scope (a service agent can never write the signed-in user's HKCU),
  sit under one of the two writable roots, name exactly one value, and recommend a value the definition itself
  declares. The loader re-runs the same validation, because the file on disk is data and may have been edited.
  That gate is what caught the real errors: four plausible-sounding policy names do not exist on this build at
  all, `AllowTelemetry = 0` works only on Enterprise/Education/Server editions, two policies are documented as
  1809-only and one as 1703-only, `LimitEnhancedDiagnosticDataWindowsAnalytics` is inverted (1 = collection ON),
  and 18 policies declare several value names so a recommendation that does not name one could write to a
  per-app package list instead of the setting.

  **No boundary is widened.** The module owns no channel - no session prefix, no marker, no script, no pending
  map, no state file - and writes nothing itself. Every write is a `set` or `remove` operation handed to the
  group-policy engine, which validates it with its own sanitizer, re-checks ON THE DEVICE that the path is under
  one of the two policy roots, and reports the previous kind and value of everything it changed. The registry
  paths and value names never come from the request: the browser sends policy NAMES from the table, and the
  server resolves them. A name that is not in the table refuses the whole run; more than `GP_MAX_OPS` (20)
  recommendations refuses it too, because one run is one policy session on one device.

  **v6.10.1 widened what is VISIBLE, not what is writable.** The rework lets an administrator browse any
  category of a device's own Administrative Templates (`pv_browse`, one `gp_admx` run with a category filter)
  and write one declared value of one browsed policy (`pv_set`). Both stay inside the old boundary by
  construction: a browse is a READ (it runs at the lowered process priority every read uses since v6.8.0 and
  its generated script contains no write cmdlet at all), and `pv_set` resolves the policy against the
  `admxHits` the DEVICE stored - the hive, the path and the value name come from that answer, never from the
  request, and the value must be one that policy's own definition declares. `pvValidateWrite` is the single
  gate: an unknown policy name is refused with the instruction to browse first, a key outside the two
  group-policy roots is refused as read-only (and its row says so instead of offering a button that would be
  refused later), a request-invented value name is refused rather than written, and an empty value becomes a
  `remove` - the honest undo, because a policy that is not configured is decided by Windows again, which is
  not the same as writing a zero. The typed device name is required exactly as for `gp_apply`, and the
  group-policy engine's own sanitizer runs afterwards, so a value that slips past this gate is still refused
  by the engine that owns the write. The category reference itself is validated as an identifier (letters,
  digits, underscore, dot, hyphen, at most 120 characters) and exactly one is accepted per run, because a
  category is what bounds the answer - the largest privacy category measured 50 policies.

  **The rework also fixed a real defect the browse exposed.** A `gp_admx` SEARCH hit answered an empty
  `valueNames` list for every policy whose value name lives in an `<elements>` block instead of on the
  `<policy>` element: the element loop read the name for the option list but never appended it to the answer.
  Measured live on a real Windows 11, that hit `AllowTelemetry` and the whole `LetAppsAccess*` family - i.e.
  exactly the policies a privacy feature writes to. `gp_list` was never affected (the listing join always did
  both), which is why the omission survived from v6.4.0 until something needed the value name to write to.

  **Honesty is a security property here.** "Not set" and "never read" are different states and are shown
  differently, because collapsing them is how a device nobody ever looked at comes to appear clean. A
  recommendation the build does not define is reported per device instead of being written to a guessed path.
  An availability check that never ran reports `checked: false`, never "everything is defined", and the pane
  keeps a category BROWSE apart from an availability check through the stored `admxAskedCategories` field -
  both write the same `admxHits`, so without it an empty browse would look like an empty category. Since
  v6.10.1 the coverage line says out loud that all of a build's privacy policies are reachable and that the 46
  recommendations are a researched subset rather than a limit; the v6.10.0 wording read as "this plugin can do
  46 privacy settings" and turned the gap report into a 263-item to-do list. The gap is now ONE number - how
  many privacy policies this build has (309 machine-scope on the measured machine) against how many the table
  has an opinion about (46) - with the uncovered categories behind a button and the statement that they are
  not blocked, so a Windows upgrade that adds a category still becomes visible instead of silently missing.

  **Two real defects were found by measuring instead of reading.** `Search.admx` (66,032 bytes) and
  `Camera.admx` are UTF-16LE while the other 222 ADMX files are UTF-8; read as UTF-8 they decode to garbage with
  NUL bytes and a tag scanner finds ZERO policies in them, without any error - which silently dropped all 50
  Search policies (`AllowCortana`, `AllowSearchToUseLocation`, `DisableWebSearch`,
  `AllowIndexingEncryptedStoresOrItems`) and both Camera policies from the first inventory. Only an independent
  cross-check of two counting methods exposed it, so the generator now compares its parsed tag count against a
  raw count per file and fails by name instead of reporting a quietly short inventory. The plugin itself was
  never affected: PowerShell's `[xml]` load detects the BOM even when `-Encoding UTF8` is forced (verified on
  both files). Separately, `@($null)` is an array holding one `$null` element, so the two ADMX loops counted a
  phantom policy for each of the two category-only files and reported `admxPolicies` = 3562 instead of the true
  3560 (fixed in v6.9.1); the index map was unaffected, but the count is the evidence that the index is
  complete, so it has to be right.

### Input validation

- **A device template stores no validation of its own (v6.6.0).** A template is a stored definition, so it
  is the one place where an operation list outlives the request that carried it. It therefore adds no
  validator: every definition is passed to the sanitizer of the engine that owns its section
  (`svcSanitizeOps`, `gpSanitizeOps`, `srSanitizeOps`, ...), the sanitized OUTPUT is what gets stored, and
  that output is sanitized AGAIN per device with that device's platform before a script is built. Measured:
  every one of these sanitizers is idempotent on its own output, and its platform argument only gates (it
  refuses an operation that does not exist there), it never reshapes - so storing the sanitized form cannot
  widen an injection surface the engine already closed. The engine's per-device guards
  (`svcProtectedTarget`, `tskProtectedTarget`, ...) and every device-side refusal run unchanged.
- **No secret is ever stored in a template.** Local accounts are excluded entirely (creating one needs a
  password, and a password travels base64 in a one-shot script and appears in no state file), and a WLAN
  profile is accepted only as an OPEN one - a secured profile's passphrase would end up in
  `device-templates.json`. What a template does store that a single-device run does not is stated in the
  panel (`DT_CAVEATS`), not hidden: a share permission as a SID, and a scheduled-task definition's command
  text. The template log names operation names and counts only - never a path, a pattern, a policy value, a
  SID or a package argument.
- **A printer definition carries no free text into a shell (v6.7.0).** Every field travels base64 and reaches
  the cmdlets as ONE argv element through hashtable splatting; on Linux every `lpadmin` argument is built with
  `set --`, so no shell ever re-evaluates a caller word and no generated script contains `eval` (asserted). A
  printer name is a blacklist charset on Windows (measured: real names carry spaces and parentheses) and
  `^[A-Za-z0-9._-]+$` on Linux, where the name becomes a CUPS queue identity; a name starting with `\\` is
  refused outright, because that is a connection to another machine. A share name is refused with any
  character Windows itself refuses in one, and a share descriptor is accepted only inside the SDDL grammar
  (`^[A-Za-z]:` then `[A-Za-z0-9:();,\-.*S ]`, <= 300) - the identities in it are SIDs, and nothing in the
  module ever resolves a NAME to a SID (measured in the shared-folders engine at 42 s and then a failure on a
  localized domain member). A CUPS device URI must start with a scheme and carry no quoting or control
  character; an option word must be `key=value` inside `[A-Za-z0-9.-_]=[A-Za-z0-9.-_/ ]`.
- **The printer engine writes nothing it cannot prove, and reads nothing that is huge (v6.7.0).** A driver is
  NEVER installed (`Add-PrinterDriver` would need an inf on the device plus its Point-and-Print restrictions),
  so an `add`/`change` naming a driver the device does not have is refused server-side from that device's own
  stored driver list and again on the device; the same holds for a port, unless the SAME run creates it. The
  driver check is Windows-only by design: on Linux a queue names a MODEL out of that device's own CUPS
  database, and `lpinfo -m` is capped in the answer, so checking a model against a capped list would refuse a
  model that is really there - the device decides instead. `Get-PrintConfiguration` is read for its four
  scalars only: its `PrintCapabilitiesXML` measured at about one megabyte of base64 DEVMODE per printer, and
  neither that property nor `PrintTicketXML` appears in any generated script (asserted). A user hive is never
  mounted - the connections and default printers of signed-in accounts are read from the hives that are
  ALREADY loaded, and the service hives are skipped - and they are read-only rows: this agent runs as a
  service, so it could only ever change its OWN account's connection, which is why every mutation of a
  connection is refused (measured: Windows answers 0x80070005 for `Set-Printer` on one) and why there is no
  "set default printer" at all. A printer with jobs in its queue is never deleted (the jobs would be
  destroyed), the built-in local ports and a port a printer uses are never deleted, and the built-in list is
  GENERATED into the device script from the same constant the server checks, so the two cannot disagree. The
  printer log names operations, printer names, counts and the actor - never a device URI, a driver path, a
  share descriptor or a comment.
- Severity values whitelisted (CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN); numeric settings range-checked
  (scan interval 0-87600 h, feed refresh 1-87600 h, collection 0-525600 min, license, asset and log schedules
  0-8760 h, urgency window 0-3650 days, own log files per device 1-50); comments = 1000 characters;
  urgency window 0-3650 days); comments ≤ 1000 characters; ignore list ≤ 500 entries.
- Scheduled tasks: task names (Windows free text without path separators, Linux `^[A-Za-z0-9_-]+$` because the
  name becomes a file in `/etc/cron.d`), commands and arguments (control characters stripped, 300/500 characters),
  run-as account, working directory, a closed trigger vocabulary with validated times and weekday numbers, and
  five-field cron schedules validated column by column; at most 20 operations per run.
- Services: service names (Windows free text without path separators or quote characters, Linux a unit file name
  `^[A-Za-z0-9@:_.-]+\.service$` re-validated on the device), display names (300), descriptions (1000), binary
  paths (500, must be absolute - a quoted Windows path is accepted because that is how services are registered),
  dependencies (validated service names, ≤ 8) and a closed start-type vocabulary; at most 20 operations per run.
- Shared folders: share names (Windows free text without path separators, quoting or shell characters and a `$`
  only as the last character; Linux `^[a-z0-9][a-z0-9_-]{0,39}$` because the name becomes a file in
  `/etc/exports.d`), folder paths (500, absolute and local - a UNC path is refused because that is a DFS
  namespace), descriptions (500), identities (a SID form `^S-1-[0-5](-\d{1,10}){1,16}$` or an account/group name
  validated by a BLACKLIST of control and quoting characters, so a localized name works), NFS client
  specifications (host, wildcard, address, CIDR or `[net/mask]`) and the closed vocabularies for right
  (full/change/read), caching mode and folder enumeration; at most 20 operations and 20 permission entries per run.
- Group policies: hive (HKLM or HKCU), registry paths (4-400 characters, must start with `SOFTWARE\Policies\` or
  `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\`, no `..`, no wildcard and no quoting or shell character -
  re-checked on the device), value names (blacklist of control and quoting characters, ≤ 200), a closed kind
  vocabulary (`dword`, `string`, `expandstring`, `multistring`) with a value that must fit it (DWORD 0-4294967295
  decimal or 0x hex, text ≤ 1000, list ≤ 20 entries of ≤ 500), a search text ≤ 120 without quoting characters,
  and at most 20 operations per run. Only `set` and `remove` exist - there is no operation that deletes a key.
- Software restrictions: a closed vocabulary of ten operations (five SRP, five AppLocker), SRP levels (`0`,
  `131072`, `262144` only), rule kinds (`paths`, `hashes`, `zones`), AppLocker collections (`exe`, `dll`, `msi`,
  `script`, `appx`), actions (`allow`, `deny`), enforcement modes (`notconfigured`, `auditonly`, `enabled`) and the
  three SRP root flags; rule patterns (2-400 characters: a drive path, an environment variable whose name may
  contain digits, a UNC path or a bare file name - no `..`, no quoting or shell character, and a bare `*` or `*.*`
  is refused because it is the default level in disguise); file paths (absolute, no wildcard, no quoting character -
  the device reads THAT file); rule identifiers (exactly one GUID, braces stripped); identities (a `S-1-[0-5]` SID,
  never a name); an optional publisher version range (dotted numbers or `*`); at most 12 files per test and 20
  operations per run, and at most 200 devices per bulk run. A typed publisher string or a typed hash is **dropped**
  by the validator, not accepted - both must come from the file itself.
- Startup programs: entry names (user text without path separators; a Linux name must be a `.desktop` file name and
  is re-validated on the device by a blacklist, not an ASCII whitelist, so a localized name works), the owner
  (a Windows account SID `S-1-5-21-...` or empty for the machine scope; a Linux account name in the `useradd`
  charset), the operation whitelist (enable/disable), the per-platform entry kind, and the approval subkey from a
  closed vocabulary (`Run`/`Run32`/`StartupFolder`); at most 20 operations per run, and one unusable operation
  refuses the whole list.
- Network settings: interface names, IPv4/IPv6 addresses, prefix lengths, route targets and next hops, SSIDs,
  profile names and WLAN passphrases are validated before anything reaches a device; at most 20 operations per
  run, one profile addition per run, at most 4 DNS servers per interface.
- Deploy: extensions whitelisted (msi/msp/exe/deb/rpm/sh/bin), upload chunks 48 KiB below the server's 100 kb
  body limit, files ≤ 2 GiB, ≤ 500 devices per task, ≤ 100 stored tasks, ids regexed before any object lookup
  or path join.

### Defaults
| Setting | Default |
|---|---|
| Scheduled scans | every 24 h |
| Notifications | on, threshold HIGH |
| Inventory collection | daily and on agent connect |
| NVD feed refresh | every 168 h |
| Version-less CVE suppression | older than 5 years |
| winget updater | **off** |
| Software deploy | manual-only, no automation exists |
| License collection | **off**; when switched on: on demand, schedule 0 (= off) |
| Asset-management connector | **off**, automatic push interval 0 (= off) |
| OS updates / upgrades, PC reset, restart, Windows Update repair | manual only, no automation exists |
| Local accounts, profiles, network settings, scheduled tasks | manual only, per device, no automation exists |
| Startup programs | manual only, per device, no automation exists; enable/disable only - no delete, no create |
| Services | manual only, per device, no automation exists; no delete, and the agent's own service is never changed |
| Shared folders | manual only, per device, no automation exists; share permissions writable, folder (NTFS) permissions, built-in administrative shares, clustered shares and Samba's `smb.conf` read-only |
| Group policies | manual only, no automation exists; per device AND in bulk (one definition to many devices, explicit acknowledgement). Only values under the two policy roots are written, never a key; `gpresult` and `gpupdate` are hand-started because they are slow |
| Software restrictions | manual only, no automation exists; per device AND in bulk (one rule definition to many devices, explicit acknowledgement; deleting is per device only). Every change is tested against the agent's own executable first and refused when it would block it, and ALL changes are refused when that executable is unknown. Windows only |

### Known limitations (accepted)
- The read-only GET endpoints (reports, CSV export, the cached scan) can be opened by any page the admin visits, like
  every MeshCentral page; the browser's same-origin policy prevents a foreign page from reading the answer. Building a
  report or an export still walks the fleet on the server (paced) - a foreign page can cause that load, not read it.
- Response headers (CSP, `X-Frame-Options: sameorigin`, `nosniff`, `Referrer-Policy`) come from MeshCentral's
  global middleware, which also covers `pluginadmin.ashx` (verified in webserver.js). Its CSP allows
  `'unsafe-inline'` scripts, which the panel needs; XSS protection therefore relies on output escaping.
- The winget script travels as ONE cmd.exe line; an ignore list of more than roughly 150-200 entries exceeds
  cmd's 8191-character limit and the run then ends visibly as "no marker in output". Keep the list short.
- Generated scripts are executed by tests only partially: the deploy flow was run end to end on Windows 11 and
  with a POSIX shell during audit 3; audit 4 ran the winget dry run, the winget uninstall of a non-existent package
  and the license extraction (machine, per-user registry wildcard, per-user file) through the real cmd.exe transport
  on Windows 11; the CI runs one live Linux `.sh` deploy. For v5.6.0 the license script was again built by the real
  module and **executed on a real Windows 11** (read-only): the PowerShell parser reported 0 errors, the corrected
  Office rule fell through from the empty `ProductKeys` to `ProductReleaseIds`, and the three
  `SoftwareLicensingProduct` entries came back with family, channel, status, grace, evaluation date and application id
  - which is how the audit machine's Office edition in notification mode became visible. Windows Update installs,
  real winget upgrades and `dpkg`/`rpm`/`apt` are verified against their documentation and by syntax parsers, not
  executed by CI.

---

## The fleet-write boundary (v8.0.0, issue #28)

The plugin steers a whole fleet, so one question is a security question: **what may a device - possibly a
compromised one - send to the server, and what can its data do to other devices?** Three mechanisms answer it.

**1. The answer gate.** Every device answer passes ONE gate (in the shared decoder): a per-engine schema of the
top-level fields the server accepts - a field that is not on the list is **dropped, never stored, and counted**;
prototype-trap keys (`__proto__`, `constructor`, `prototype`) are removed anywhere inside an answer; strings,
arrays, object key counts and nesting depth are bounded. What was refused is logged per device (field names
only, never values) and counted. The gate limits the FORM of what is stored - it cannot prove that the CONTENT
is true, and it does not try to: wrong data stays visible as that device's data.

**2. The hold.** Five refused answers within 24 hours put a device **on hold for 24 hours**: its automatic
collections are refused (information collection, logs, licenses, the winget connect queue, the collector hooks,
the gpupdate timer), the device keeps its last stored data, and the hold is visible and releasable in the Manage
dialog. **A manual action is never blocked** - a compromised device cannot use the hold to hide from its
administrator.

**3. The fleet-write boundary.** Data a device REPORTED must never become a write to ANOTHER device unchecked:
* A short **blocklist** refuses every SET of a setting that hands the machine to an attacker -
  `AlwaysInstallElevated`, UAC off (`EnableLUA = 0`, silent elevation, prompt spoofing), Defender off - whether
  the value came from a device answer or was typed by an admin, per device or fleet-wide. REMOVE is always
  allowed: the repair direction stays open. The apply-script builder refuses a blocked op as its last line, so
  no writer can bypass the list.
* **Policy copy is planned per target**: a value is written only to a device that defines it in its own ADMX
  files, and only with a value that definition declares; everything else is skipped with the reason, never
  written. A compromised source can therefore inject nothing a target has not declared itself. The source's
  listing must be younger than 24 hours.

**Platform facts (verified against the MeshCentral source, the open question of issue #28):** an authenticated
agent can send only a fixed set of actions to the server (`msg`/`software` - routed to the plugin and browser
channels - `coreinfo`, `smbios`, `netinfo`, `sysinfo`, `iplocation`, `log`, `diagnostic`, `ping`/`pong`), and
every one of them touches only that agent's OWN records or answer channels; an agent cannot call the plugin's
admin routes, cannot change its group on an existing device record, and cannot redirect the server. There is
**no per-agent certificate revocation**: deleting a device re-creates its record on the next connect (the node
identity IS the agent's key pair), so a stolen agent identity is handled by re-installing the agent (new
identity) - and until then, the mechanisms above bound what its lies can do to the rest of the fleet.

---

## Audit History

| Date | Auditor | Scope | Result |
|------|---------|-------|--------|
| 2026-11-06 | AI (opencode) | Formal & functional verification (v2.x) | 1 bug fixed, dead code removed |
| 2026-11-11 | AI (opencode) | Independent full audit of v3.0.0: server, agent scripts, update/uninstall, OWASP Top 10, texts, docs, tests | 17 findings, all fixed in v3.0.1 |
| 2026-11-13 | GitHub Code Scanning (CodeQL, javascript-typescript) | Whole JS tree of v4.2.1 | 1 alert (`js/bad-tag-filter`, tools/check.js) - fixed in v4.2.2 |
| 2026-11-14 | AI (opencode) | Independent full audit of v4.2.2: server, agents, winget/OS/deploy scripts (Windows + Linux), OWASP Top 10, tests, GitHub Actions, texts, docs | 10 findings + 7 test/CI + 10 text, all fixed in v4.3.0 |
| 2026-11-14 | Follow-up (AI, opencode) + GitHub Code Scanning | DLL planting next to the deploy installer; CodeQL `js/bad-tag-filter` #3 in tools/check.js | both fixed in v4.3.1 |
| 2026-11-25 | AI (opencode) | Independent full audit of v5.5.0: server, agent scripts (executed on Windows 11), update/uninstall/delete paths, OWASP Top 10, texts, docs, the test suite itself | 5 functional + 4 security + 2 hardening findings, all fixed in v5.5.1 |

See [AUDIT.md](AUDIT.md) for the detailed reports in chronological order.

---

## Transparency Note

This plugin is developed with the assistance of AI coding agents (the opencode agent harness). Which model
produced which release is recorded where the work is verifiable: every commit is authored under the model's
name, so the commit history shows who wrote what. The audits listed above are dated; their full reports are
in [AUDIT.md](AUDIT.md), and the same note is machine-readable in `package.json`.
