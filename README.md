# MeshCentral Inventory & Vulnerability Scanner

One admin panel for [MeshCentral](https://github.com/Ylianst/MeshCentral) that answers three questions about your fleet: **what is installed**, **what is
vulnerable**, and **what needs updating**. It collects the hardware and software inventory of every device, matches
the installed programs against the public NVD vulnerability feeds **offline on your server**, lets you rate findings
per location, prints audit-ready reports, exports CSV lists - and can, if you want it to, install updates and
software for you.

Everything is opt-in and admin-only. Nothing runs on a device unless you start it.

---

## What you get

* **Inventory** - hardware (CPU, memory, disks, BIOS, TPM, network) and installed software per device, collected
  through the agent you already have. No extra software on the devices.
* **Vulnerability scan** - matches installed programs and operating systems against the NVD feeds stored on your
  server. Ratings and false-positive flags per location, one click for all affected locations.
* **Honest coverage numbers** - every report says how much of the inventory could actually be checked, and names
  the two reasons it could not: no verified mapping (*not assessable*) or out of scope by nature (drivers/firmware).
  A low finding count can never be misread as "everything is clean".
* **Reports and exports** - a printable vulnerability report and a printable device inventory report (one page per
  location), plus hardware / software / vulnerability CSV for all devices or for the ones you ticked.
* **Scheduled scans with notifications** - a toast and a server event for the full site administrators of the default
  domain; optionally repeated
  until a finding is rated, so the notification works as a to-do list.
* **Updates** - Windows software updates via the official **winget** package manager, and operating-system updates
  and release upgrades for Windows and Linux. Dry runs first, per device or fleet-wide.
* **Software deployment** - install an MSI/MSP/EXE/DEB/RPM/shell/BIN package on chosen devices or whole locations.
  Offline devices are queued and install as soon as they reconnect.
* **Windows Update troubleshooter** - a read-only diagnose and the repairs the built-in troubleshooter applies,
  for machines whose update service is stuck.
* **Restart and PC reset** - restart a device with a message to its user, or reset a Windows PC to factory state.
  Both are per device, both need the device name typed to confirm, and neither ever happens automatically.
* **Local accounts and profiles** - list the local accounts of a device (administrators highlighted), add/change/
  disable/delete them, set one administrator password across many devices, and delete old user profiles permanently.
  All of it from the device list (its *Users* column and the Details dialog), manual only, never scheduled, and the
  device refuses to lock itself out.
* **Logs & events** - read the error/warning events of a device (Windows event logs, Linux journal/syslog) plus
  its own log files (how many per device is a setting, 12 by default), search the stored events across all devices
  or one location, and see which events appear on several devices at once. Read-only, stored on your server, and the
  opt-in schedule (off by default) is set under Settings - the page says so when nothing is being collected.
* **Network settings** - read a device's interfaces, addresses, DNS servers, routes and stored WLAN profiles,
  and change them: the DNS servers, a static address or back to DHCP, a static route added or deleted, a WLAN
  profile added, connected or deleted. Every change is one device at a time; anything that can drop it off the
  network needs the device name typed plus an explicit risk acknowledgement, and the device refuses the
  dangerous case a second time itself.
* **Scheduled tasks and cron jobs** - list what a device runs on a schedule (Windows Task Scheduler, Linux cron
  and systemd timers) and create, change, enable, disable, run or delete an entry. Operating-system tasks under
  `\Microsoft\` are never touched, everything that changes something asks for the device name to be typed, and
  the command text never reaches the plugin log.
* **License keys and license types** - optionally read the license of a program from the registry, a file or WMI, so
  the software export carries a `License` column for asset management. Every program also gets a curated
  `License Type` (SPDX identifier, or Proprietary / Freeware / Freeware (non-commercial)) without any device read, and
  for Microsoft products the collection reports the **license type and activation state** of the installation itself
  (Retail / OEM / Volume, licensed or not).
* **Asset-management connector** - optionally push the three lists to an external REST system (generic mapping, or
  presets for **Jira** and **Snipe-IT**). Off by default; the only feature that ever sends data off the server.

---

## Requirements

* MeshCentral 1.x (Docker or bare metal).
* You must be a **full site administrator** of the default domain. Every screen and endpoint is admin-only; on a
  multi-domain server, sub-domain administrators are refused because the plugin covers all devices.
* Outbound HTTPS to `nvd.nist.gov` (the feeds), `raw.githubusercontent.com` (the maintained mapping table) and
  `endoflife.date` (public OS support dates). All matching itself runs locally. Optionally - only if you configure
  and enable it - outbound HTTPS to **your own** asset-management system.
* Several GB of free disk under `<datapath>/nvd/` for the feed data.
* Agents that have been online at least once, so their inventory could be collected.
* For deploying software: nothing to open or install on the devices. The package travels over the agent's existing
  connection to the server, so the agent only needs to reach the server's own web port - which it already does.

## Installation

1. **Enable plugins (one time)** - in `<datapath>/config.json`, under `"settings"`:

   ```json
   "settings": { "plugins": { "enabled": true } }
   ```

   Do **not** add a `"list"` there - that is MeshCentral's development mode and it ignores installed plugins.
   Restart the server once.
2. **Add the plugin** - **My Server → Plugins → Download plugin** and paste:

   ```
   https://raw.githubusercontent.com/derStephan/meshcentral-inventoryscanner/main/config.json
   ```
3. **Enable it** in the plugin list, then follow the restart notice and restart once more.
4. **Hard-reload the browser** (Ctrl+F5). The toolbar buttons above the device list appear by themselves, and the
   first NVD download starts in the background (several GB - watch its progress under
   **Vulnerabilities → NVD database**, no shell needed).

**Updates** need no ceremony: when a new version is published, the Plugins page offers **Upgrade**. One click is
enough - the plugin notices the new files and restarts MeshCentral by itself (an admin toast announces it). This
needs MeshCentral's normal launcher (`node meshcentral` starts the server as a `--launch` child, which is also how the
official Docker image runs); without it the new code is hot-swapped in instead and a later restart completes the upgrade.

**Uninstall**: remove the plugin on that page. MeshCentral deletes `<datapath>/plugins/inventoryscanner/` including
the collected inventory, the settings, the update results and the deploy library. The NVD feeds, your ratings and
the scan history stay in `<datapath>/nvd/` - delete that folder too if you want them gone. On the devices, an
updater transcript may remain next to `meshagent.exe` or in `C:\ProgramData\InventoryScanner`.

---

## The panel

Open it with **My Server → Plugins → Inventory & Vulnerability Scanner**, or with the *Vulnerability Assessment*
button above the device list.

There are five sections, each with its own sub-pages. **The address bar shows which page you are on** (`#devices/devicelist`
and so on), so you can copy a link to a view and paste it later - and the browser's back button walks back through
the pages you visited. Hovering a button - including the navigation itself - shows what it does in a box at the
lower right corner. Documents (the two printable reports, the three CSV files) open **directly from the navigation**
in a new tab, with one click.

### Devices

**Device list** - one row per device with everything the server already knows: online state, operating system, then
the four read-only summaries (**findings, licenses, users, events**) and then the columns you act in (pending
software updates, OS state, troubleshoot/restart). Click a column header to sort, filter by name/group/OS, and tick
several devices to run one operation on all of them. **This table is how a device is selected for every engine** -
there are no device drop-downs anywhere, and since v5.8.2 no engine page for a single device either.

Per device you can: run a **dry run** or the real **software update**, **exclude**/**include** it from the automatic
batches, run **OS updates** or an **OS upgrade**, **diagnose** or **repair** Windows Update, send a **message to the
user**, and **reboot** it. With devices ticked you can also **read their users** and **read their logs & events**, and
set **one administrator password on all of them**. **Details** opens a near page-filling **dialog** with everything
stored about that machine: identity and hardware, its findings and blind spots, the installed programs, the last run
of every engine, the licenses, the **local accounts and profiles** (with the add/change/enable/disable/rename/delete
and profile-cleanup buttons for that device) and the **stored events** with a filter box and the list of that device's
own log files. It is built from what this server has stored (fetched once, kept while the page is open; the button
inside re-reads it) and closes with *Close*, *Escape* or a click beside it. At the bottom of the page are the logs of
the engines that work from here: the OS update log and the local-users log.

Fleet-wide buttons (*force OS updates*, *force OS Upgrade (urgent/all)*) act on every non-excluded device with a
reported Windows or Linux OS - the upgrade buttons only on devices that are provably outdated and have an upgrade path
(the urgent one only on the urgent ones). The OS update log is at the bottom of the page.

**PC reset** - reset one chosen Windows machine with the built-in `systemreset` tool, keeping or removing the user
files. A read-only **Check** must pass first (tool present, build new enough, recovery environment enabled,
BitLocker state; it also reports whether the device runs on battery), you must type the device name, and "Remove
everything" is blocked while BitLocker is on until you confirm that the recovery key is available.

**Local accounts and profiles** (Windows and Linux, issue #11) - list the local accounts of a device with the
**administrators highlighted**, then add, change, enable/disable, rename or delete them, set **one administrator
password on many devices at once**, and remove old user profiles from the disk permanently. All of it happens in the
**Device list**: the *Users* column shows what the last listing stored (its header carries the fleet total - accounts
in the store, and in red the profiles whose account is gone), **Details** has the buttons for one device and the
ticked rows are the batch. There is no separate page (v5.8.2 - it had become nothing but prose and a log) and no
device picker; the explanations sit in the hover help of the buttons they belong to. Listing is read-only and separate
from changing anything.
 This is the one engine that deletes data, so it is gated like the reset: nothing runs
automatically (no switch, no schedule), profile deletion needs the device name typed and only accepts profiles a
previous listing reported, profiles of logged-on sessions are refused here and again on the device, and a device
refuses to disable, delete or rename its **last enabled administrator** - the built-in administrator (RID 500 /
uid 0) can only ever get a new password, never be disabled, renamed or deleted. Passwords are typed twice,
compared on the server, travel base64 in the one-shot script and are never stored, logged or shown again; this
engine writes no transcript file on the device for exactly that reason. Two honest limits: a profile whose SID has
no *local* account may belong to a **domain** user (look twice before deleting), and on Linux enable/disable is the
password lock while a rename does not move the home directory.

**Logs & events** (Windows and Linux) - reads the **error and warning events** of a device: on Windows the
System, Application, Setup and Windows-Update-Client logs of the last 14 days (at most 400 events), on Linux the
journal at warning priority or, without journalctl, the error/warning lines of `/var/log/syslog` /
`/var/log/messages`. Plus, per device, **your own log files** (their last 200 lines each, up to
`syslogMaxCustomFiles` - 12 by default, 1..50) - the paths are listed per device in the device list's Details, the
maximum is a Settings field, so one machine's paths never ship to every server. Reading is strictly read-only, and
the events are stored on this server. Then:
- **One device** is collected, read, filtered and given its file list from the **Device list** (its *Events* column
  and its Details dialog). The *Logs & events* page carries the fleet part only: search, correlation and the log.
- **Search** runs over the stored events of all devices or of one location - free text, level and
  source/provider filter. No device is contacted for a search.
- **Correlation** groups stored events by log, event id, level and message *shape* (digits replaced by `#`)
  and shows the groups seen on **more than one device** - the hint that a problem is fleet-wide. It groups, it
  does not diagnose: identical shapes can have different causes.
- **Nothing collected is said out loud**: the automatic interval (and the file maximum) live under
  **Settings > General**. When the interval is 0 the page shows a banner - either "nothing is collected" (empty
  store) or "automatic collection is off, this came from on-demand reads only" - so an empty search can never be
  misread as a clean fleet.

Event text can contain machine names, paths and user names; it stays on this server like the collected license
keys, and the plugin log records counts only. Every device answer - event messages, winget and apt output, account
names, license values - travels as BASE64 of its UTF-8 bytes, so nothing is mangled by the device's console code
page: the German DCOM message 10016 reads `für` on the server exactly as it reads in the Windows event viewer
(v5.8.1; before, non-ASCII characters were replaced on the way).

**Network settings** (Windows and Linux, issue #12) - read what a device's network actually looks like and
change it: the interfaces with their state, MAC address and DHCP flag, every address with its prefix, the DNS
servers, the routing table and the stored WLAN profiles. Changes are **one device at a time** and come in two
classes. Low risk: the DNS servers of one interface (an empty list means "back to automatic"). Can cut the
connection: a static address, the switch back to DHCP, adding or deleting a route, deleting a WLAN profile and
adding one that connects automatically - each of those asks for the **device name typed** and for an explicit
**"I know this can drop the device off the network"** tick, and the device itself refuses a second time when
the interface in question carries the default route. Stored WLAN profiles are read from the Windows WLAN
registry XML and **never exported** - an export contains the passphrase in clear text. A new profile's
passphrase is typed twice, compared on the server, never stored, logged or shown again, and a run that carries
one writes no transcript on the device. Two honest limits: on Linux the changes need NetworkManager (a route
added with `ip route` is gone after a reboot and the answer says so), and a WLAN profile *with* a passphrase
cannot be created on Linux because `nmcli` would carry it as a visible command argument. The network-settings
log is at the bottom of the device list.

**Scheduled tasks and cron jobs** (Windows and Linux, issue #13) - see what a device does on its own, and change
it. On Windows the listing shows every scheduled task with its state, trigger, run-as account, last run and
result code (as hex, so `2147806726` reads as `0x80070506`), next run and missed runs, with the tasks that are
not the operating system's own listed first and a filter box for the rest. On Linux it lists `/etc/cron.d`,
`/etc/crontab`, the user crontabs and the systemd timers. You can **run** a task now, **disable** or **enable**
it, **edit** its command into the form and **update** it, **create** a new one with a schedule (no trigger, at
logon, at startup, daily, weekly or once - built from validated fields, not from a typed expression), and
**delete** it. Creating, changing, deleting and running ask for the **device name typed**; the server
re-checks that, and so does the device.

Two rules this engine does not bend. **Operating-system tasks are taboo**: anything under `\Microsoft\` is
listed and marked, but every mutation is refused on the server and again on the device - a stale list must not
be able to switch off Windows Update. **A task runs as SYSTEM unless you name a user, and no password is ever
asked for or stored**: a named account is registered with an S4U logon, which needs no secret and therefore
cannot access network shares - if a task needs credentials, create it on the device.

On Linux the plugin writes **only inside `/etc/cron.d`** - one file per job (root:root, 0644), disabled by
renaming it to `.disabled` (cron ignores names with a dot) and deleted by removing that file. `/etc/crontab`,
the user crontabs and the systemd timers are listed read-only: rewriting a user's own crontab is not this
plugin's business, and a timer is a unit file. Running a cron job on demand is not offered either - that would
execute its command outside its schedule, which is what a shell is for. A `%` in a command is escaped, because
cron reads a bare `%` as a newline.

**Device report** - the printable device inventory: host names, operating system and its support state, program and
finding counts, one page per location.

### Software

**Software list** - every distinct program across the fleet: how many devices have it, which versions, which
findings matched it, its **license type**, whether a license value was collected, and what the last winget run
reported. Per row: **Ignore**
(never upgrade it automatically), **Update everywhere**, **Uninstall everywhere** and **Details** (devices,
versions, findings, license type and presence, the per-device winget results). The three package actions need a winget package id -
rows without one show them disabled, because winget manages ids and not display names.

**Software updates** - the winget configuration: the master switch, the device groups that are updated
automatically, the ignore list and the run log. Nothing runs automatically until you enable it **and** tick at least
one group. Keep the ignore list reasonably short (a few dozen entries).

**Deployment** - upload an installer into the plugin's library, pick one from MeshCentral's Server Files, or place a
file in the plugin's `software/files/` folder and rescan. Then tick devices or **whole locations**, add command-line
parameters if the installer needs them, and confirm. The package is verified by SHA-256 **on the device** before
anything runs. Offline devices queue and install when they reconnect. Each device shows its state and the
installer's exit code in decimal and hex (3010 = "ok, but a reboot is pending" - the plugin never reboots for you).
A file from Server Files can have been placed there by any user with that group's *server files* right - check it
before you deploy it to other machines. Server Files work with every device group (real group ids contain `@` and `$`;
versions before 5.5.1 refused them).

**License keys** - the rule table that maps a program name to where its license lives (a registry value, a file, or
a WMI property), your own rules, the collection log and the schedule. Rules can also reach **per-user** storage
(a registry path written as `HKCU:` is read from every loaded user hive; a file path may use the profile-directory
placeholder - per-user reads work since 5.5.1, in 5.5.0 they found no user on a real Windows 11) and **version-dependent subkeys** (one `*` wildcard per path) - but hives of logged-off users are never
loaded, so the extraction stays strictly read-only. Reading is **read-only**, the keys stay on
this server and are **never displayed in the panel** - they appear only in the software CSV export, whose License
Source column names the rule type and the user a value came from. Off by default;
you can collect on demand, on a schedule, per device from the device list, or for all online Windows devices here.

Two things this page does **not** give you, on purpose:

* The **license type of a product** (is it open source, proprietary, free?) is curated in the mapping table under
  Vulnerabilities › CPE table and appears as `License Type` in the software list and the software CSV - no collection
  needed. An empty value means "no verified statement", never "no license".
* The **license type of one installation** (Retail, OEM or Volume, and whether it is activated) is measured on the
  device: the *Include Microsoft product keys* switch reads `SoftwareLicensingProduct` and stores the edition
  (`LicenseFamily`), the key channel (`ProductKeyChannel`), the activation state (`LicenseStatus`: licensed, grace,
  notification mode, unlicensed) and an evaluation end date. The **Device list** counts the licenses that are *not*
  activated per device, and its **Details** button lists edition, channel and state. Only the last five characters of a
  key are ever read - a full product key is a usable secret, so the plugin does not decode `DigitalProductId` and does
  not read the firmware `OA3xOriginalProductKey` (that is what the AV-flagged key-finder tools do).

Seats, expiry dates and purchase records are not on a device at all; they belong to your asset-management system
(Settings › Asset management).

### Vulnerabilities

**Assessment** - the findings table. Tick the locations to assess in the row above the table (remembered per
browser), then sort, filter and rate. Opening the page reads the **stored** result, so it is instant and touches no
device; **Scan & Review** is the only button that queries the machines. A rating needs a comment and applies to
every selected location that has the finding; a false positive needs no comment and disappears from the counts
(and can be undone). The table is sorted by **effective severity**, so your own ratings decide the order - inside
one severity the higher CVSS comes first.

**Vulnerability report** - the printable findings report: an overview page plus one page per location, with the
coverage percentage stated.

**CPE table** - the dictionary that maps an installed program name to the technical product code the NVD uses.
The maintained table is downloaded with every feed refresh, so a corrected mapping reaches you without a plugin
update; your own entries always win. Programs with no mapping are still matched automatically against the product
names that really exist in the feeds - and only if that proves nothing are they listed as *not assessable*.

**NVD database** - the feed refresh interval, an "update now" button and the download log. A feed older than the
interval is fetched shortly after the next server start; a failed download is retried after six hours rather than
hammering the rate-limited source.

### Exports

Three links - **hardware**, **software** and **vulnerabilities** - download the CSV for all devices with one click. Every export is
sorted column by column, so a device block stays together and versions read in natural order (Firefox 9 before
Firefox 121). For a **selection** of devices use the hardware/software buttons on MeshCentral's own device list
toolbar - same columns, only the ticked machines. The software export carries `License Type` (curated, always
available) plus `License` and `License Source` (only filled when a collection ran).

### Settings

**General** - scan interval, which locations are scanned, notification threshold and mode, inventory collection
interval, the logs & events schedule and the maximum number of own log files per device, the OS-support data source,
the urgency window for OS upgrades, and the device-group table with per-group thresholds. Every value shows where it
comes from (your setting, `config.json`, or the built-in default) and can be reverted individually; *Reset all* hands
control back to `config.json`. Changes apply immediately, no restart, and the plugin never writes MeshCentral's
`config.json`.

**Asset management** - the optional connector that pushes your aggregated lists to an external system. Choose
**Generic** and describe the request yourself (method, headers and a JSON body template with placeholders such as
the device name, the serial, the software list and the findings) - that reaches GLPI, NetBox, ServiceNow, Device42,
Freshservice, ManageEngine, Lansweeper or anything else with a REST API - or use the presets for **Jira** (one issue
per device) and **Snipe-IT** (one hardware asset per device). Both create on the first push and **update** on later
pushes, so nothing is duplicated. A *test request* verifies the target without pushing the fleet.

---

## Reference

### What a finding's status means

The panel and the vulnerability CSV use the same vocabulary:

| Status | Meaning |
|---|---|
| `CVE` | a real vulnerability matched by a verified product code and version range |
| `WINDOWS-UPDATES` | this Windows device is missing Critical/Important updates |
| `OS-EOL` | the operating-system release is out of support and gets no security fixes any more |
| `no CVE for <product>` | the product is known, but no vulnerability matches this version |
| `not assessable` | a real program with no proven mapping - the honest blind spot, **not** "clean" |
| `drivers are not covered by CVE data` | out of scope by nature: the vendor and Windows Update patch these |
| `firmware is not covered by CVE data` | same, for firmware |
| `patched by the distribution (OS supported)` | a Linux distribution package - your distribution backports the fix into the same version, so a version check would only produce false alarms |
| `distribution package - OS end of life` | the same package, but the release no longer gets fixes |
| `false positive` | you flagged it; it is excluded from every count and notification |

A finding never claims a version that is not on every affected device: if the machines differ, the row shows
*varies* and the per-device truth is in the CSV. Programs without a version number are handled conservatively -
only vulnerabilities that apply to *all* versions are asserted.

### Operating-system release states

| State | Meaning | Upgrade (urgent) | Upgrade (all) / per device |
|---|---|---|---|
| **current** | the newest release | - | - |
| **Upgrade available** | a newer release exists; yours is still supported longer than the urgency window | no | yes |
| **Upgrade urgent** | a newer release exists and yours is out of support, or its support ends within the window | yes | yes |
| **unknown** | no clean answer (release not reported, or no fresh support data) - the reason is shown | no | no |

"Current" comes exclusively from the endoflife.date data (newest Windows 11 release, newest Ubuntu LTS); there is no
built-in fallback version, and without fresh data nothing is upgraded. The urgency window is set in Settings
(default **365 days** before support ends, 0 = only after it ended). Windows Home/Pro and Enterprise/Education have
different support ends - with the default window, a Pro release becomes *urgent* about a year after release while
the same Enterprise release is only *available*. A release whose support end is unknown is never called urgent on a
guess. Windows Server and distributions other than Ubuntu are shown but never upgraded automatically.

### Which Linux distributions are handled

The script uses the package manager it finds on the device, not the distribution name:

| Distribution (examples) | OS updates | OS upgrade |
|---|---|---|
| Ubuntu and its official flavors | `apt-get update` + `apt-get upgrade` | yes: `dist-upgrade`, then `do-release-upgrade` (one release per run) |
| Debian, Linux Mint, Raspberry Pi OS, Pop!_OS and other apt systems | `apt-get update` + `apt-get upgrade` | no |
| Fedora, RHEL 8+, Rocky, AlmaLinux, CentOS Stream | `dnf upgrade --refresh` | no |
| CentOS 7 / RHEL 7 | `yum update` | no |
| openSUSE Leap, SLES | `zypper refresh` + `zypper update` | no |
| Arch, Manjaro | `pacman -Syu` | no |
| Alpine | `apk update` + `apk upgrade` | no |

A device without any of these reports *unsupported*. Rolling distributions have no release to upgrade to -
*OS updates* is the regular way to keep them current (on openSUSE Tumbleweed run `zypper dup` yourself from time to
time). One **broken third-party repository does not fail the run**: the device continues with the refreshed lists and
the repository warning appears in its note; it is only reported as failed when no package list could be refreshed at
all. Requirements: the agent runs as root (the default), the device reaches its repositories, and `base64` and
`gzip` are installed (they are on all of the above).

### Reboots

Update, upgrade, deployment and troubleshooter runs **never reboot** a device. If a restart is needed, it is
reported per device and Windows performs it at its own automatic-restart deadline. Exactly two things restart a
machine on purpose - the **Reboot** button on a device row and the **PC reset** - and both are per device, manual
and need the device name typed to confirm. A reboot also messages the logged-on user (message box / `wall` plus the
shutdown banner); a PC reset does not - it restarts into Windows RE right away, so warn the user yourself. Never a batch, never a schedule.

---

## Improving the software mapping

The name-to-product table is maintained in this repository as [cpe-table.json](cpe-table.json) and re-downloaded
with every feed refresh, so a new or corrected mapping reaches you **without a plugin update**. Contributions are
pull requests that touch only that file; the rules (including how to verify a mapping against the NVD, because
guessing is not allowed) are in [CONTRIBUTING.md](CONTRIBUTING.md). Your own entries in **Vulnerabilities → CPE
table** always win over it.

The same file carries the curated **`licenseType`** per product (an SPDX identifier such as `MIT` or
`GPL-2.0-only`, or `Proprietary` / `Freeware` / `Freeware (non-commercial)`), which is what fills the *License Type*
column of the software list and CSV. Its evidence is the winget community manifest of the product
(`microsoft/winget-pkgs`, MIT) or the project's own license statement, and
[tools/gen-license-meta.js](tools/gen-license-meta.js) re-reads that evidence and reports drift - so the values can be
re-verified instead of being trusted forever. A product without a verifiable statement keeps an empty value and shows
as `unknown`: omitting is allowed, guessing is not.

## Privacy & security

* **By default no inventory data leaves your server.** The outbound requests go to `nvd.nist.gov` (feeds),
  `raw.githubusercontent.com` (the mapping table, https only, size-capped, every pattern checked before use) and
  `endoflife.date` (public OS support dates - a fixed list of product names, nothing about your devices).
* **The one deliberate exception:** the optional asset-management connector. It is off by default, https only, has
  no schedule unless you set one, sends no command to any agent, and every push you start asks for confirmation. Credentials
  (including the values of extra headers, since 5.5.1) are stored on this server, never shown again in the clear and
  never written to a log; the log records the device,
  the HTTP status and an external id - never a request or response body. Collected **license keys never ride along**
  in a push.
* License keys are treated as secrets: read-only collection, stored only in
  `<datapath>/plugins/inventoryscanner/data/<node>/license.json`, never logged, never displayed - they appear only
  in your own software CSV export. For Microsoft products only the **last five characters** of a key are read
  (`PartialProductKey`); the full key is never reconstructed - no `DigitalProductId` decode, no firmware
  `OA3xOriginalProductKey`, no `slmgr` call. What the panel and the *Details* views show about a Microsoft license is
  metadata (edition, key channel, activation state), and the partial key is dropped server-side before that answer is
  built. The curated `License Type` is public product information and contains nothing from your devices.
* **Local-user passwords are never stored.** They are typed twice into masked fields, compared on the server,
  embedded base64 in the one-shot device script and forgotten when the request ends: not in
  `local-users.json`, not in the log (it records operation kinds and outcomes only), not in any answer. The
  local-users engine is the one engine that writes **no transcript** on the device, because a transcript would
  contain the script and therefore the password. Account and profile mutations are data-only operations
  validated server-side - the browser cannot send command text - and the device re-checks its own lockout
  guards before applying anything.
* **Scheduled commands are not logged.** The task engine is the one feature that stores a command a device will
run later, so its log records the operation, the task name, who started it and whether the device name was
confirmed - never the command line, because a command can carry a token (`curl -H "Authorization: ..."`). The
task itself on the device is the durable record. The command travels base64 inside the operation blob and is
handed to `Register-ScheduledTask`/`Set-ScheduledTask` or written into the cron file as a value; it never
becomes part of the generated script, and it is stripped of control characters and capped in length before it
is accepted. No password is ever involved: a task runs as SYSTEM or as a named account with an S4U logon.
* **Log and event text stays on your server.** The collected entries live in
  `<datapath>/plugins/inventoryscanner/data/<node>/syslog.json`, are only ever read back by this plugin's own
  search/correlation, and the plugin log records counts only. Custom log-file paths are stored per device and
  validated (absolute path, no wildcards, no shell characters, at most `syslogMaxCustomFiles` per device) before a
  device ever sees them.
* Admin-only everywhere: every endpoint re-checks your site-administrator rights server-side, and every changing
  request - including a live *Scan & Review* - must come from the plugin's own page (a cross-site request is refused).
* Deployed packages are verified by SHA-256 on the device before they run, and the verified bytes are the executed
  bytes. Installers run as SYSTEM/root because machine-wide installation is the use case - and a task only exists
  because an admin created it.
* Output is hardened: HTML escaping on render, CSV formula-injection neutralisation, strict validation of every id.

## Troubleshooting

* **"NVD database: not downloaded"** - the feed download failed (rate limit or proxy). Look at the download log
  under **Vulnerabilities → NVD database**; a stale feed is fetched automatically shortly after the next server
  start, or press *Update NVD database now*.
* **401 on the panel** - you need full site-admin rights, and the plugin folder/shortName must stay
  `inventoryscanner` (letters and digits only).
* **No toolbar buttons** - plugins are not enabled, the server was not restarted, or your browser cached the UI:
  hard-reload with Ctrl+F5.
* **Empty software lists** - the device has not been online since installation, or collection is switched off in
  Settings. An empty list means *not collected*, never *clean*.
* **A device stays "waiting for answer"** - another command session on that machine (a MeshCentral terminal, another
  script) has the agent busy; the run ends with an explicit timeout instead of hanging forever. The device also keeps
  a transcript of every updater run next to `meshagent.exe` (or in `C:\ProgramData\InventoryScanner`) - that is where
  to look when the server side stays silent.
* **Reports look wrong** - check the inventory age first: offline devices show their last collected state.
* **A deploy task stays "queued (waiting for connect)"** - the device has not been online since the task was
  created. The queue is server-side and survives restarts. The device's `invscanner-deploy.log` (Windows: next to
  `meshagent.exe` or `C:\ProgramData\InventoryScanner`; Linux: `/var/log/`) has the client-side view.
* **A deploy says *no-file*** - the script ran but the installer never reached the device, and the message names the
  actual cause: *nothing ever appeared* (the agent never fetched it - usually the agent's server URL or a proxy in
  front of `/agentdownload.ashx`) versus *a file appeared but its SHA-256 never matched* (a partial or replaced
  download - retry the device). While a device waits, its download ticket is re-sent a few times, because that ticket
  is only valid for five minutes.
* **The panel looks stale after an upgrade** - hard-reload (Ctrl+F5). An already-open page keeps running the old
  script until you reload it.

## Known limitations

* **Windows OS vulnerabilities need the full build number** (`10.0.26200.9711`, reported by current agents). Without
  it no OS finding is asserted; the count of missing Critical/Important updates remains the indicator.
* **Coverage is never 100%** by design: a program is only checked when a verified mapping exists. Unknown names stay
  *not assessable* instead of being guessed, which keeps false positives rare - the percentage in every report tells
  you how much was actually looked at.
* **Linux distribution packages are trusted while the release is supported.** That assumes the machine really
  installs its updates - check with the distribution's own tools (e.g. `apt list --upgradable`). Without support
  data their state is *unknown*, never "safe". Software installed outside the package manager is matched like on
  Windows.
* **Duplicate leftovers** from upgraders ("Firefox 3.6" next to "Firefox 121") are collapsed to the newest row, so
  years-old findings are not reported against patched software. Programs that genuinely coexist (Edge and its WebView2
  runtime, VC++ x86 and x64, side-by-side Java/Python) stay separate.
* **Notifications** are a toast plus a server event; there is no built-in e-mail. If no admin is logged in during a
  scan, read it under **My Server → Events**.

---

## Where the technical detail lives

This README is deliberately for administrators. The internals - every route and its contract, the module layout, the
generated device scripts, the verified MeshCentral API facts, the scheduling and upgrade mechanics - are documented
in **[AGENTS.md](AGENTS.md)**. Security policy and threat model: **[SECURITY.md](SECURITY.md)**. Audit reports:
**[AUDIT.md](AUDIT.md)**. The mapping-table process: **[CONTRIBUTING.md](CONTRIBUTING.md)**. The changelog is the
[commit history](https://github.com/derStephan/meshcentral-inventoryscanner/commits/main) - every version is
described there in full.

```bash
npm ci         # dev dependency only (handlebars, for the view tests)
npm test       # consistency checks + behavioural tests + view render tests
```

## Transparency Note

This plugin was originally created with the assistance of **Qwen 3.6 27B**, **Qwen 3.8 Flash Next**, and **Qwen 3.8 Max** (AI coding
assistants). The 2026-11-06 audit was performed by **NVIDIA Nemotron 3 550B A55B**, the 2026-11-11, 2026-11-14 and
2026-11-25 audits by **Claude Opus 5.5**, all via the opencode agent. Every release is committed under the name of the
model that produced it, so the [commit history](https://github.com/derStephan/meshcentral-inventoryscanner/commits/main)
shows who wrote what. The audit reports are published in full in **[AUDIT.md](AUDIT.md)**; the same note is in
[SECURITY.md](SECURITY.md) and machine-readable in `package.json`.

## License

MIT - see [LICENSE](LICENSE).
