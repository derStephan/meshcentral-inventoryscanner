# MeshCentral Inventory & Vulnerability Scanner

One admin panel for [MeshCentral](https://github.com/Ylianst/MeshCentral) that turns the devices you already manage into
a **managed fleet**. It answers the questions every administrator asks: **what is installed**, **what is vulnerable**,
**what needs updating** - and then does the work: updates, software, local accounts, network, services, shares,
printers, scheduled tasks, startup programs, group policy, privacy settings and software restrictions.

It collects everything through the agent you already have, matches the installed programs against the public NVD
vulnerability feeds **offline on your own server**, and reports what it could not check. Every change is made by
pressing a button: one device at a time, or in bulk for the devices you tick. Nothing runs on its own.

Everything is opt-in and admin-only. This README explains **what you can do and what to expect**. How it works
internally is in [AGENTS.md](AGENTS.md), the security guarantees in [SECURITY.md](SECURITY.md).

---

## What you get

* **Inventory** - hardware (CPU, memory, disks, BIOS, TPM, network) and installed software per device. No extra
  software on the devices.
* **Vulnerability scan** - installed programs and operating systems matched against the NVD feeds stored on your
  server. Rate findings and mark false positives per location, in one click for all affected locations.
* **Honest coverage** - every report states how much of the inventory could actually be checked, and names what
  could not. A low finding count can never be misread as "everything is clean".
* **Reports and exports** - a printable vulnerability report and a printable device inventory report (one page per
  location), plus hardware / software / vulnerability CSV for all devices or a selection.
* **Scheduled scans with notifications** - a toast and a server event for the site administrators; optionally
  repeated until a finding is rated, so the notification works as a to-do list.
* **Updates** - Windows software updates via **winget**, plus operating-system updates and release upgrades for
  Windows and Linux. Dry runs first, per device or fleet-wide.
* **Software deployment** - install an MSI/MSP/EXE/DEB/RPM/shell/BIN package on chosen devices or whole locations;
  offline devices are queued and install when they reconnect.
* **Maintenance and repair** - the Windows Update troubleshooter, a restart with a message to the user, and a
  Windows PC reset back to factory state.
* **Local accounts and profiles** - list accounts (administrators highlighted), add, change, disable, rename or
  delete them, set one administrator password across many devices, and delete old user profiles from disk.
* **Logs and events** - read the error/warning events of a device plus your own log files, then search what was
  collected across the whole fleet and see which events appear on several devices at once.
* **Network settings** - read and change interfaces, addresses, DNS servers, routes and stored WLAN profiles.
* **Scheduled tasks and cron jobs** - list, create, change, enable, disable, run and delete what a device does on
  its own schedule.
* **Startup programs** - see what starts on its own (the Run keys, the Startup folders, the Linux autostart
  entries) and switch one entry off or on again - the OneDrive case. Written the same way Windows' own Task
  Manager writes it, so it is reversible and both views agree; nothing is ever deleted.
* **Services** - list the services of a device (Windows service control manager, Linux systemd units) with state,
  start type, account and program, and start, stop, restart, enable, disable, change or create one. The services
  that *should* run but do not are counted in the device list. No delete, and the service that runs the agent can
  never be touched.
* **Shared folders** - list what a device shares (Windows SMB shares, Linux Samba sections and NFS exports) with
  the share permissions, the folder's own permissions beside them, who is connected and which files are open, and
  create, change, remove, grant, revoke, deny or lift a deny entry. Identities are keyed by **SID**, so a localized
  Windows cannot make you act on the wrong account. Share permissions are writable; the folder's NTFS permissions,
  the built-in administrative shares and Samba's own `smb.conf` are shown but never written.
* **Group policies** - list the policy values of a Windows device (each one joined to the policy definition of
  that device which declares it), read which group policy objects it applies, set or remove a local policy value
  and force a refresh with `gpupdate`. Per device **and** in bulk - one definition to many devices - for the
  home-office machines you have no domain controller for. The suggestions come from the device's own ADMX files,
  not from a list maintained here.
  A *User Configuration* value in the policy editor is written into the user part of the local group policy
  (`Registry.pol`), the file the Windows Group Policy Editor writes: it applies to every user at the next logon
  or refresh, with no account chosen. Setting a value is checked on the device; removing it gives the setting back
  to the Windows default.
* **Software restrictions** - list what a Windows device is allowed to execute at all: the legacy Software
  Restriction Policies (every rule with its level, pattern or hash) and AppLocker (every rule, the enforcement
  mode of each collection, the service that enforces them and what the enforcement logged). Ask a device or the
  whole selection **would this program run?** under *Test restrictions* - one question answered by both mechanisms
  - and create, change or delete a rule - per device **and** in bulk. A publisher or
  hash rule is derived from the file itself, never typed. Before any change is applied the device tests the
  result against **its own agent executable** and refuses a rule that would lock it out, because that would cut
  the only way back to the machine.
* **License information** - a curated *license type* for every known product, plus an optional read of the license
  keys and the Microsoft activation state for your software CSV.
* **Group policy on connect** (v7.1.0) - the one feature that changes devices **without a button press**, and
  therefore the one that is off by default. When an agent of a device group you selected connects, the Windows
  policy values you saved are written to that device, and `gpupdate /force` runs there only after a write that
  succeeded. You choose the groups and the values; at most 20 values; a list with one unusable value is refused
  as a whole; a device is handled at most once an hour. Every write names the value it replaced in the
  group-policy log. Switching it on asks for confirmation. Settings > General shows the switch and the list.
* **Asset-management connector** - optionally push your inventory to an external REST system (generic mapping, or
  presets for Jira and Snipe-IT). Off by default; the only feature that ever sends data off the server.

---

* **Printers** - see what a device prints through and change it: on Windows every printer with its driver,
port, share, state, queue depth and default configuration, every port, every installed driver, and the
connections and default printers of the signed-in accounts; on Linux the CUPS queues with their device URI,
state and options. Add, change, rename, delete, share or unshare a printer, add or delete a port, write the
default configuration and (on Linux) stop or resume a queue - in the device's **Manage** dialog under
*Printing*, and as **two** options under **Devices > Bulk operations** (read the printers of many devices,
write **one** definition to many devices). Deleting is offered because every field of a printer is captured
by one read, so the result names what to create again; a printer with jobs in its queue is never deleted, a
connection to another machine's share is never changed (the agent runs as a service, so a user's connection
and a user's default printer are not its to change), and **no driver is ever installed** - the form offers
the drivers that device reports. A device without CUPS says so instead of showing an empty list.
* **Device templates** - store what a new device should have and push it in one run: packages from the
installer library plus configuration in eight areas (startup programs, services, shared folders, network
settings, scheduled tasks, printers, group policies, software restrictions). Under **Devices > Templates**, and as one
option under **Devices > Bulk operations**. A template is **additive only**: it never deletes, stops,
restarts or removes anything, and it carries no local account and no password - every operation it does not
allow is listed in the editor **with the reason**, so nothing disappears silently. It bypasses no guard
either: each section is run by the engine that owns it, with that engine's own checks on the device, and the
sections run one at a time per device (an agent runs one command session at a time), the slow policy engines
last. The packages are handed to the deployment engine once every device run has finished, so an installer
that restarts the machine cannot lose the configuration. A package that has left the library makes the whole
apply refuse, naming it - a template never silently installs less than it says.

- **One automation for every collection** (v6.8.0): eleven read-only collections - startup programs, services,
  shared folders, network configuration, scheduled tasks, printers, local accounts, logs & events, group policy
  values, software restrictions and license keys - can be collected on a schedule instead of by hand. One
  interval plus a selection of what that run performs, both under **Settings > General**, off by default.
  A device is collected once per pass and the collections run **one at a time**, because an agent runs one
  command session at a time and because a collection is background work on somebody else's machine: the
  cheap engines first, the two Windows policy engines after them, the license read last (18 of the ~26
  seconds a full collection costs, measured), two devices at a time, and **every read at a lowered process
  priority on the device**. Each collection is executed by the engine that owns it, so a scheduled run is
  indistinguishable from pressing that engine's own Read button. A collection that already has its own
  schedule keeps it - one automation per collection, and the panel says which one is running it. Nothing is
  ever written on a device, and the six read-only runs that are deliberately not part of a collection
  (gpresult, the AppLocker test, gpupdate, the Windows Update diagnose, the PC reset check and the core
  software inventory, which has its own interval) are listed with their reasons in the panel.

- **Everything the device dialog does, flipped** (v6.9.0): under **Devices > Bulk operations** the by-name views
  turn the fleet around - instead of picking devices and then an action, you pick a NAME and get the devices that
  have it. Each by-name option sits in the group of the thing it flips (accounts, network, startup, services,
  shares, printers, policy and restrictions), so there is no separate by-name group to search. "If we have smith on 3 devices, show user smith with its 3
  devices, and then all the options of the devices tab for user smith on all devices." Eleven listings
  are grouped this way: local accounts, profile directories, startup entries (the OneDrive case),
  services, scheduled tasks and cron jobs, shares, printers, network adapters, routes, group-policy
  values and restriction rules. Each row says how many devices reported that name, how many are online,
  and **which facts differ between them** - because a name is never the same object twice: `smith` on
  three machines are three accounts with three SIDs, one startup entry has another path and another
  bitness on each, one share points at another folder. A run addresses every device by the identity ITS
  OWN listing reported, never by the name you clicked, and it goes through the engine that owns the
  operation - so every device-side guard still runs, and a device that trips one reports a refusal
  instead of stopping the others. Building the view sends nothing to any agent: it reads what the
  engines already stored, and it says how many devices were never listed at all. An operation that
  destroys something (deleting an account or a profile, removing a route or a policy value) needs the
  NAME typed in addition to the acknowledgement. What is deliberately NOT offered by name is listed in
  the pane with its reason - a share delete, because one name is five different folders; a task `run`,
  because it starts one program on every device at the same moment; a static address, because it belongs
  to exactly one machine.

- **Windows privacy management** (v6.10.0, reworked v6.10.1): the privacy-relevant group policies of a Windows
  device, shown as **everything that device's own Administrative Templates define** - browse one of its
  categories (the same names `gpedit.msc` uses) and the pane lists every policy in it with the values its own
  definition declares, what this machine has right now, and a write/remove pair. Beside each policy the plugin
  has an opinion about, that opinion is marked: **46 curated recommendations** in five groups, each with what it
  does, which value is advised, and what to watch out for (a value that only works on Enterprise editions, a
  force-deny that breaks every video call). The recommendations are a researched **subset, not a limit** - the
  other policies are settable too, and always were through the *Policy values* branch. The authority is
  **the device, not a downloaded tweak list**, so the inventory cannot go stale
  with a Windows update: on a real Windows 11 the 224 definition files hold 3560 policies, 98.6 % of their
  registry keys are under the two roots this plugin may write, and 309 of them are privacy-relevant and
  machine-scope - including `LetAppsAccessSystemAIModels` and `LetAppsAccessHumanPresence`, which no static list
  from 2024 contains. A policy a build no longer defines is **reported, never written to a guessed path**, and
  a value that the definition does not declare cannot be written at all. The coverage line states the gap as ONE
  number - how many privacy policies this build has against how many this plugin has an opinion about - with the
  categories nobody curated yet behind a button instead of as a wall of text; they are not blocked, they just
  have no recommendation attached. Writing goes through the group-policy engine, which re-checks the two
  roots on the device and reports the previous value of every policy it changes, so each change can be undone -
  and *remove* gives a setting back to the Windows default, which is not the same as setting it to zero. Per
  device, in bulk, and through a device template. What the curation decided AGAINST is listed with its reason,
  including three policies Microsoft documents as deprecated, the list policies that cannot be expressed as one
  value, four names that do not exist on current builds at all, and one whose name reads like privacy and whose
  effect is the opposite: hiding the diagnostic-data viewer from the user.

## How the panel is organised

Open it with **My Server → Plugins → Inventory & Vulnerability Scanner**, or with the *Vulnerability Assessment*
button above MeshCentral's device list. Five sections, and inside **Devices** three places with a clear division of
labour:

| Where | What it is for |
|---|---|
| **Devices → Device list** | One row per device with everything the server knows: online state, OS and its support state, findings, licenses, local accounts, stored events, network, scheduled tasks, startup entries, services, shared folders, policy values, restriction rules, update state. Sorting, filtering, and **one `Manage` button per row**. Nothing is changed by looking at this page. |
| **The `Manage` dialog** | The workplace for ONE device: a tree (like Windows Computer Management) with everything stored about it and everything you can do to it - overview, findings, installed programs, its logs, software updates, OS updates and upgrade, Windows Update repair, restart, PC reset, local accounts and profiles, network interfaces/DNS/routes/WLAN, startup programs, services, shared folders, group policies, software restriction policies and AppLocker, scheduled tasks or cron jobs, licenses, and its stored events. One branch is open at a time so it gets the full width. An option that does not apply to the device is **listed anyway with the reason** - nothing is silently hidden. |
| **Devices > Bulk operations** | The workplace for MANY devices: the same tree order, one option at a time, each with its own settings and the location/device picker you know from deployment. Devices an option cannot use are left out of its selection. **By name** (its eight branches) is the exception: it has no picker, because the devices there are what a search for a NAME found. |
| **Devices → Logs & events** | The fleet-wide search over the stored events and the cross-device correlation. |
| **Software** | Software list (every program across the fleet, per-program actions), Software updates (the winget configuration), Deployment, License keys. |
| **Vulnerabilities** | Assessment (the findings table with ratings), the printable report, the CPE mapping table, the NVD database. |
| **Exports** | The three CSV downloads as direct links. |
| **Settings** | General (scan, collection, notifications, the logs schedule, and **Server logs**: the plugin's own server logs, one button per log) and the asset-management connector. The **device log** (what the agent printed on one device) is under that device's Manage dialog, Diagnostics. |

Hover any button - including the navigation - and its explanation appears in the box at the lower right. Reports and
CSV files open with one click in a new tab.

Two promises that shape the whole panel:

* **Reboot and reset are the only actions that restart a machine.** They are never batched, never scheduled, always
  one device at a time, and always ask you to type the device name. Everything else only *reports* a pending restart.
* **Nothing runs by itself** unless you switch it on: the winget updater needs its master switch *and* a device
  group, the license collection and the logs collection are off by default, and deployment, account changes, network
  changes, task changes, startup changes, service changes and the PC reset have no automation at all.

### Good to know

* Opening the assessment reads the **stored** scan result, so it is instant and touches no device. *Scan & Review*
  is the only button that queries the machines.
* Offline devices keep their last collected state. An empty software list means *not collected*, never *clean* -
  check the inventory age before you trust a row.
* A rating applies to **every selected location** that has the finding and needs a comment; a false-positive flag
  needs no comment, disappears from all counts and can be undone.
* The CSV links in **Exports** cover all devices. For a *selection*, use the hardware/software buttons on
  MeshCentral's own device-list toolbar - same columns, only the ticked machines.
* A deployment task is stored on the server and survives a restart; queued devices install as soon as they reconnect.
* The mapping table that decides which program a name refers to is re-downloaded with every feed refresh, so a
  corrected mapping reaches you **without a plugin update**. Your own entries in **Vulnerabilities → CPE table**
  always win over it.

---

## Requirements

* MeshCentral 1.x (Docker or bare metal).
* You must be a **full site administrator** of the default domain. On a multi-domain server, sub-domain
  administrators are refused, because the plugin covers all devices.
* Outbound HTTPS to `nvd.nist.gov` (feeds), `raw.githubusercontent.com` (the maintained mapping table) and
  `endoflife.date` (public OS support dates). All matching runs locally. Optionally - only if you enable it -
  HTTPS to **your own** asset-management system.
* Several GB of free disk under `<datapath>/nvd/` for the feed data.
* Agents that have been online at least once, so their inventory could be collected.
* Nothing to install or open on the devices: everything travels over the agent's existing connection.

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
   first NVD download starts in the background (several GB - watch it under **Vulnerabilities → NVD database**).

**Updates**: when a new version is published, the Plugins page offers **Upgrade**. One click is enough - the plugin
notices the new files and restarts MeshCentral by itself (an admin toast announces it).

**Uninstall**: remove the plugin on that page. MeshCentral deletes `<datapath>/plugins/inventoryscanner/` with the
collected inventory, settings, results and the deploy library. The NVD feeds, your ratings and the scan history stay
in `<datapath>/nvd/` - delete that folder too if you want them gone.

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
*varies* and the per-device truth is in the CSV. Programs without a version number are handled conservatively - only
vulnerabilities that apply to *all* versions are asserted.

### Operating-system release states

| State | Meaning | Upgrade (urgent) | Upgrade (all) / per device |
|---|---|---|---|
| **current** | the newest release | - | - |
| **Upgrade available** | a newer release exists; yours is still supported longer than the urgency window | no | yes |
| **Upgrade urgent** | a newer release exists and yours is out of support, or its support ends within the window | yes | yes |
| **unknown** | no clean answer (release not reported, or no fresh support data) - the reason is shown | no | no |

"Current" comes exclusively from the endoflife.date data (newest Windows 11 release, newest Ubuntu LTS); there is no
built-in fallback version, and without fresh data nothing is upgraded. The urgency window is set in Settings
(default **365 days** before support ends). Windows Server and distributions other than Ubuntu are shown but never
upgraded automatically.

### Which Linux distributions are handled

The plugin uses the package manager it finds on the device, not the distribution name:

| Distribution (examples) | OS updates | OS upgrade |
|---|---|---|
| Ubuntu and its official flavors | `apt-get update` + `apt-get upgrade` | yes: `dist-upgrade`, then `do-release-upgrade` (one release per run) |
| Debian, Linux Mint, Raspberry Pi OS, Pop!_OS and other apt systems | `apt-get update` + `apt-get upgrade` | no |
| Fedora, RHEL 8+, Rocky, AlmaLinux, CentOS Stream | `dnf upgrade --refresh` | no |
| CentOS 7 / RHEL 7 | `yum update` | no |
| openSUSE Leap, SLES | `zypper refresh` + `zypper update` | no |
| Arch, Manjaro | `pacman -Syu` | no |
| Alpine | `apk update` + `apk upgrade` | no |

A device without any of these reports *unsupported*. One **broken third-party repository does not fail the run** -
the device continues with the refreshed lists and the warning appears in its note.

---

## Privacy & security

The details and the threat models are in [SECURITY.md](SECURITY.md). In short:

* **By default no inventory data leaves your server.** Outbound requests go only to the NVD, the mapping table and
  the public OS support dates - never to a vendor, never with device data.
* **The one deliberate exception** is the asset-management connector: off by default, https only, no schedule unless
  you set one, confirmation on every push, credentials stored masked and never logged. Collected license keys never
  ride along.
* **Secrets stay secrets.** License keys are read-only, stored only on your server, never displayed in the panel and
  never logged; for Microsoft products only the last five characters of a key are read - a full product key is never
  reconstructed. Local-user passwords and WLAN passphrases are typed twice, compared on the server, sent base64 in a
  one-shot script and then forgotten: never stored, never logged, never shown again.
* **Scheduled commands are not logged.** The task log names the operation, the task, who started it and whether the
  device name was confirmed - never the command line, because a command can carry a token. The startup log follows
  the same rule: operation, entry name, actor and counts, never a command line.
* **Services are never deleted, and the agent's own service is taboo.** There is no Delete button at all - a
  service registration this plugin removed could not be restored. Stopping, disabling, changing and creating ask
  for the device name; the service that runs the MeshCentral agent and any service whose configuration Windows
  will not show are refused on the server *and again on the device*, and no logon password is ever handled.
* **A share permission is written by SID, and a folder's own permissions are never touched.** Every identity in a
  generated script is the SID the device itself reported - never a name looked up on the server, because a localized
  Windows answers different spellings for the same account (measured) and a wrong spelling is a wrong account.
  The built-in administrative shares (`C$`, `ADMIN$`, `IPC$`), clustered shares and Samba's `smb.conf` are listed
  but never written; removing a share never touches its folder or a single file, and the result line names exactly
  what to create again to undo it. If the agent on a device has no administrator rights, the panel says so once
  instead of letting every button answer *access denied*.
* **A policy value is written only under the two group-policy roots, and never as a key.** 3514 of the 3560
  policy definitions of a real Windows 11 live under `SOFTWARE\Policies` or
  `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies`; the other 46 (services, drivers, EventLog, shell) are
  refused **with the reason**, on the server and again on the device, because a policy engine must not become a
  way to write service configuration. Only a value is ever set or removed - a key is created when a policy needs
  one, never deleted. Every result names the value that was there before, so a change can be undone, and the
  panel says plainly that a domain policy overwrites a local value at the next refresh. The suggestions in the
  form are read from the device's own ADMX definitions, never from a list maintained in this plugin.
* **A restriction rule is checked against the agent before it is written - the agent must never be locked out.**
  A rule that blocks `MeshAgent.exe` cuts the only way back to a device and no remote action could undo it, so
  this is the engine's taboo. AppLocker is checked **exactly**: the device builds the candidate policy, runs
  `Test-AppLockerPolicy` against its own executable and refuses on any `Denied*` verdict, naming the rule that
  matched. SRP is checked the same way on the device: a Disallowed path rule that covers the agent, a Disallowed
  hash of it, a Disallowed default level that no Unrestricted rule covers, and removing the rule that was its
  only cover are all refused. **When the agent's executable cannot be determined, every change is refused** -
  fail-safe rather than hopeful. Note that AppLocker is an *allow list*: once a collection enforces, every
  program no rule allows is blocked, so allow rules for Windows and for the agent come first.
* **A publisher or hash rule is derived from the file, never typed.** The device reads publisher and digest with
  `Get-AppLockerFileInformation`, because AppLocker's own digest is **not** what a file-hash tool reports for the
  same file (measured), and because a publisher string must be split into certificate subject, product and binary
  name - the whole string is accepted by the schema and matches nothing. An unsigned file is refused with that
  reason instead of producing a rule that silently never applies. Identities are always **SIDs**: the name
  `Everyone` does not resolve on a localized Windows.
* **What could not be read is reported as unreadable.** The *effective* AppLocker policy is readable without
  administrator rights, the *local* one is not - both are shown separately, so an unreadable policy never looks
  like an empty one, and a change is refused rather than guessed. A stopped AppID service is named as what it
  means: AppLocker rules are not enforced while it is not running. A run whose answer could not be parsed keeps
  the last good read instead of reporting "nothing is configured".
* **Slow device runs are buttons, never background work.** `gpresult` took 45-84 seconds and `gpupdate /force`
  75 seconds on a measured domain member, so both are started by hand, have their own watchdog and are excluded
  from the fast listing; the policy listing itself is about 1.4 seconds.
* **Startup entries are never deleted and no user hive is ever mounted.** The only change offered is the reversible
  enable/disable pair that Windows' own Task Manager uses, an entry that was not in the last listing is refused, and
  the startup entries of a user who is not logged on are reported as *not read* instead of being loaded from disk.
* **Dangerous changes are gated twice**: the server asks for the device name (and, for network changes that can cut
  the connection, an explicit risk acknowledgement), and the device re-checks the dangerous case itself - it will not
  disable its last administrator, not touch an operating-system task, and not change the interface that carries its
  default route without that acknowledgement.
* **Admin-only everywhere**, and every changing request must come from the plugin's own page.
* Deployed packages are verified by SHA-256 **on the device** before they run.

---

## Troubleshooting

* **"NVD database: not downloaded"** - the feed download failed (rate limit or proxy). Look at the download log under
  **Vulnerabilities → NVD database**; a stale feed is fetched automatically after the next server start.
* **401 on the panel** - you need full site-admin rights, and the plugin folder must stay `inventoryscanner`.
* **No toolbar buttons** - plugins are not enabled, the server was not restarted, or the browser cached the UI
  (Ctrl+F5).
* **Empty software lists** - the device has not been online since installation, or collection is switched off. An
  empty list means *not collected*, never *clean*.
* **A device stays "waiting for answer"** - another command session (a MeshCentral terminal, another script) has the
  agent busy. Only one such session per agent is possible, so every engine waits its turn; the run ends with an
  explicit timeout instead of hanging. The device also keeps a transcript of every run next to `meshagent.exe` (or in
  `C:\ProgramData\InventoryScanner`, on Linux in `/var/log/`).
* **A deploy says *no-file*** - the installer never reached the device, and the message names the cause: nothing ever
  appeared (agent server URL or a proxy in front of `/agentdownload.ashx`) versus a file appeared whose SHA-256 never
  matched (retry the device).
* **The panel looks stale after an upgrade** - hard-reload; an already-open page keeps running the old script.

## Known limitations

* **Windows OS vulnerabilities need the full build number** (`10.0.26200.9711`, reported by current agents). Without
  it no OS finding is asserted; the count of missing updates remains the indicator.
* **Coverage is never 100%** by design: a program is only checked when a verified mapping exists. Unknown names stay
  *not assessable* instead of being guessed - the percentage in every report tells you how much was looked at.
* **Linux distribution packages are trusted while the release is supported.** That assumes the machine really
  installs its updates. Software installed outside the package manager is matched like on Windows.
* **Notifications** are a toast plus a server event; there is no built-in e-mail. If no admin is logged in during a
  scan, read it under **My Server → Events**.
* Some things are deliberately not offered: a PC reset for a whole fleet, a schedule for account or network changes,
  running a cron job on demand, creating a WLAN profile *with* a passphrase on Linux, and storing a password for a
  scheduled task. Each of those is explained where you would expect to find it.

---

## Where the technical detail lives

* **[AGENTS.md](AGENTS.md)** - the internals: module layout, every route and its contract, the generated device
  scripts, the panel structure and its rules, verified MeshCentral API facts, scheduling and upgrade mechanics, and
  the full version history.
* **[SECURITY.md](SECURITY.md)** - the security policy, the threat model of every engine, input validation and the
  defaults table.
* **[CONTRIBUTING.md](CONTRIBUTING.md)** - how the mapping tables (`cpe-table.json`, `license-table.json`) are
  curated and verified. Mapping and license-type fixes are pull requests against those files and reach running
  servers **without a plugin update**.
* **[AUDIT.md](AUDIT.md)** - the published audit reports.
* The changelog is the [commit history](https://github.com/derStephan/meshcentral-inventoryscanner/commits/main) -
  every version is described there in full.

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
