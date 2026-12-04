/**
 * @file lib/printers.js
 * @brief Printers of a device (issue #24, v6.7.0): list what a device prints through, and add, change, rename,
 * delete, share or unshare a printer, add or delete a port, change the print configuration and (on Linux) stop
 * or resume a queue - the issue's "show/add/change/delete/share printers on devices or in bulk".
 *
 * Scope decisions, all of them measured on a real Windows 11 (build 26300, German, domain member, three
 * printers - two local and one connection to a domain print server) before the first line was written:
 *  - Printers are read through `Get-Printer` (the PrintManagement module, v1.1 present on the audit machine),
 *    NOT through `Win32_Printer`: 11-22 ms against 105 ms for the same three printers, and MSFT_Printer answers
 *    the state as a WORD ("Normal") instead of a number that would have to be mapped (Win32_Printer said
 *    PrinterStatus=3, ExtendedPrinterStatus=2, PrinterState=0, DetectedErrorState=0 for the very same idle
 *    printer). The word is reported verbatim - this file curates no status table, exactly like the group-policy
 *    engine reports gpupdate's own text and the restriction engine reports the AppLocker events.
 *  - `Get-PrintConfiguration` answers FOUR usable fields (DuplexingMode, PaperSize, Collate, Color) and a
 *    `PrintCapabilitiesXML` that carries the driver's whole capability tree plus a base64 DEVMODE - measured at
 *    roughly one megabyte of text for ONE printer. A listing that read it would have answered megabytes per
 *    device, so the four scalars are read explicitly and the XML property is never touched (asserted).
 *  - `PermissionSDDL` came back EMPTY for all three printers in a run without administrator rights, so a share
 *    permission list cannot be claimed from it. It is reported verbatim (an empty one stays empty) and the panel
 *    says that reading and writing share permissions needs administrator rights on that device.
 *  - THE AGENT RUNS AS A SERVICE, and that is this engine's central caveat. A printer CONNECTION
 *    (`Type = Connection`, measured on `\\SM_SERV_DC...\SocraMetrics Drucker`) and a DEFAULT printer both belong
 *    to ONE signed-in account, not to the machine: the connection is stored in that account's own hive
 *    (`HKCU\Printers\Connections\,,<server>,<share>` with Server/Provider/GuidPrinter/DevMode - measured, one
 *    subkey on the audit machine) and the default in `HKCU\...\Windows NT\CurrentVersion\Windows\Device`
 *    (measured: `\\server\share,winspool,Ne01:`). `Get-Printer` therefore answers the connections of the ACCOUNT
 *    THE AGENT RUNS AS, and a "set default" would set that account's default - invisible to every user. So:
 *    connections are LISTED (both the agent's own and those of every LOADED user hive, a hive is never mounted -
 *    the startup and license engines' rule), each row says whose it is, and EVERY mutation of a connection is
 *    refused with that reason. There is no `setdefault` operation and no `connect`/`disconnect` pair.
 *    `Add-Printer -ConnectionName '\\server\share'` was additionally measured to fail with "the spooler service
 *    is not reachable" (HRESULT 0x800706ba) even under `-WhatIf`, because a connection is resolved over RPC
 *    against the remote server - it is not a local definition this engine could validate.
 *  - DELETE IS OFFERED, and the reason is the same one that made the shared-folders engine offer it and the
 *    service engine refuse it: a printer is name + driver + port + share name + comment + location + priorities
 *    + configuration, and EVERY one of those fields is captured by one read, so the result can name exactly what
 *    to create again. A service registration carries an account, dependencies, recovery actions and ACLs that a
 *    listing does not fully capture - a printer does not. Two guards keep it honest: a printer with queued jobs
 *    is refused (`JobCount > 0`, server-side from the stored listing AND again on the device, because deleting
 *    it would destroy those jobs), and a connection is refused (see above).
 *  - A DRIVER IS NEVER INSTALLED. `Add-Printer` needs a driver that is already on the device (measured
 *    parameter sets: `Name`+`DriverName`+`PortName`, or `ConnectionName`), and `Add-PrinterDriver` needs
 *    `Name`+`InfPath` - an inf that must already exist there, under whatever Point-and-Print restriction the
 *    machine has. Installing a driver is a different risk class from defining a printer, so the listing reports
 *    the ten installed drivers of the audit machine (name, manufacturer, inf path) and the form offers a select
 *    OF THAT DEVICE'S OWN DRIVERS: a definition that cannot succeed is refused before it is sent, and nothing is
 *    curated on the server (the group-policy engine's ADMX rule). Driver names are matched EXACTLY - measured
 *    that the driver `Microsoft Print To PDF` and the printer `Microsoft Print to PDF` differ in case.
 *  - PORTS ARE OBJECTS OF THEIR OWN on Windows (measured: `Get-PrinterPort` answers one of four CIM classes -
 *    MSFT_LocalPrinterPort, MSFT_TcpIpPrinterPort with PrinterHostAddress/PortNumber/SNMPEnabled/SNMPCommunity,
 *    MSFT_LprPrinterPort with HostName/PrinterName, MSFT_AdaptivePrinterPort with DeviceURL/DeviceUUID/IppUrl -
 *    and the class name is what tells the kind). So `addport`/`delport` exist, because adding a network printer
 *    needs a port and a fleet of identical machines needs the same port. Three refusals: the built-in local
 *    ports (COM1:-COM9:, LPT1:-LPT3:, FILE:, nul:, PORTPROMPT:, XPSPort:, TSPort:, SHRFAX: - the first ten were
 *    measured on the audit machine, all with PortMonitor "Local Monitor") are never deleted, a port that a
 *    printer uses is never deleted, and a DISCOVERED port (MSFT_AdaptivePrinterPort, WSD/IPP) is never deleted
 *    because Windows recreates it on its own. On Linux a port does not exist as an object - a CUPS queue owns
 *    its device URI - so both operations are refused there with that reason.
 *  - `enable`/`disable` exist for CUPS ONLY (`cupsenable`/`cupsdisable`). Windows has no equivalent: the
 *    measured `Set-Printer` parameter list carries no state, no pause and no accept flag, and inventing one
 *    through `Win32_Printer` would mean a CIM method this plugin has never used. The operation is refused on
 *    Windows with that reason instead of being silently mapped onto something else.
 *  - `rename` exists on Windows (`Rename-Printer -Name -NewName`, measured; `Set-Printer` has no such
 *    parameter) and is refused on Linux: a CUPS queue name IS its identity (its URI in printers.conf, its
 *    options in lpoptions, every client's reference), so a rename there is a delete plus an add, which would
 *    drop the queued jobs and the stored options - and the engine says so instead of doing it.
 *  - The print CONFIGURATION is changed through `Set-PrintConfiguration` (DuplexingMode/PaperSize/Color/
 *    Collate, all four measured under `-WhatIf`) on Windows and through `lpoptions -p <name> -o <key>=<value>`
 *    on Linux. The Linux side takes the option names VERBATIM from the caller and translates nothing: a queue's
 *    option vocabulary comes from its own PPD/driver, and a translated guess would write an option the driver
 *    ignores. Two of the three duplex words were measured on this machine (OneSided on a local printer,
 *    TwoSidedLongEdge on the connection), the third is the PrintSchema keyword; the paper size is a word of the
 *    driver's own vocabulary (measured: "A4") and is sent as one argv element, so a word the driver does not
 *    know is refused BY THE DRIVER and reported verbatim.
 *  - THE SPOOLER SERVICE IS READ FIRST. Every printer cmdlet needs it, and a stopped spooler answers "the
 *    spooler service is not reachable" (0x800706ba, measured) - which must never look like "this device has no
 *    printers". Its state and start type are reported, and a failed read names it in the error.
 *  - Whether the agent may write at all is MEASURED (`IsInRole(Administrator)`, `id -u` on Linux) and reported
 *    once as `admin`/`runAs`, and the gate sits AT the write (`$invMustWrite` / `inv_must_write`) so a run
 *    without rights still gets every structural refusal - the shared-folders engine's rule. Measured on this
 *    machine as a standard domain account: `Set-Printer` answers "access denied" (0x80070005) even under
 *    `-WhatIf`, for a machine printer as well as for a connection.
 *  - LINUX: CUPS is not installed on every distribution (a server usually has none), so the script PROBES
 *    (`command -v lpstat`) and a device without CUPS answers a structured "no CUPS on this device" instead of
 *    an empty list. The definition is read from `/etc/cups/printers.conf` (the file cupsd writes: `<Printer
 *    name>` blocks with DeviceURI, Location, Info, MakeModel, State, Accepting and `Option printer-is-shared`),
 *    the runtime state from `lpstat -p`, the queue depth from `lpstat -o`, the system default from `lpstat -d`
 *    and what an add could use from `lpinfo -v` (backends) and `lpinfo -m` (models, capped - a full driver
 *    database lists thousands). Writes go through `lpadmin`/`lpoptions`/`cupsenable`/`cupsdisable` only; no
 *    configuration file is edited by hand, because cupsd rewrites printers.conf and would drop an edit.
 *    This machine has no POSIX shell and no WSL distribution (measured: `wsl.exe` answers "not installed"), so
 *    the Linux scripts are verified by `sh -n` in CI and by the balanced-block checker in test-plugin.js, never
 *    by execution - the same situation every Linux script of this plugin has been in since v5.8.0.
 *
 * Listing is read-only and separate from applying; an apply run never wipes the stored listing. Nothing is
 * scheduled by this plugin and no sweep exists - reading can be batched, changing is one device per run (or ONE
 * definition to many devices in bulk, with an explicit acknowledgement). Transport is the shared one: Windows
 * runcommands type 1 via obj.wgTransport, Linux type 3 via obj.osLinuxTransport, sessions `invscanner-pr-<node>`
 * on the routeAgentCommand hook, marker @@INVPRN@@.
 *
 * Part of the MeshCentral Inventory & Vulnerability Scanner plugin; see ../inventoryscanner.js
 * for the module list and the attach order. Every member is attached to the shared plugin
 * object, so cross-module calls go through obj.name(...) and stay replaceable at runtime.
 */

"use strict";

const fs = require('fs');
const path = require('path');

/**
 * @brief Attach this module's members to one plugin instance.
 * @param {object} obj - The plugin object created by the entry point.
 */
module.exports.attach = function (obj) {
    /** @brief marker of the one-line JSON answer of a printer script. */
    obj.PR_MARKER = '@@INVPRN@@';

    /** @brief session/responseid prefix of a printer command. */
    obj.PR_SESSION_PREFIX = 'invscanner-pr-';

    /** @type {number} a listing costs ~340 ms for three printers (measured, including one configuration read
     * each); a run of twenty operations is far below this. There is no slow probe in this engine. */
    obj.PR_TIMEOUT_MS = 5 * 60 * 1000;

    /** @type {number} caps so one answer can neither be giant nor built from a giant request. */
    obj.PR_MAX_PRINTERS = 200;
    obj.PR_MAX_PORTS = 200;
    obj.PR_MAX_DRIVERS = 200;
    obj.PR_MAX_USERS = 20;
    obj.PR_MAX_CONNS = 60;
    obj.PR_MAX_BACKENDS = 60;
    obj.PR_MAX_MODELS = 300;
    obj.PR_MAX_OPS = 20;
    obj.PR_MAX_RESULTS = 20;
    obj.PR_MAX_BULK = 200;
    obj.PR_MAX_OPTIONS = 8;

    /** @brief the operations this engine offers - the issue's verbs plus what they need to work. */
    obj.PR_OPS = ['add', 'change', 'rename', 'delete', 'share', 'unshare', 'addport', 'delport', 'config', 'enable', 'disable'];

    /** @brief Windows: no enable/disable (Set-Printer has no state parameter - measured parameter list). */
    obj.PR_WIN_OPS = ['add', 'change', 'rename', 'delete', 'share', 'unshare', 'addport', 'delport', 'config'];

    /** @brief Linux: no rename (the queue name is its identity) and no port object (the queue owns its URI). */
    obj.PR_LINUX_OPS = ['add', 'change', 'delete', 'share', 'unshare', 'config', 'enable', 'disable'];

    /** @brief the operations a bulk run may carry - never one that removes an identity or a definition. */
    obj.PR_BULK_OPS = ['add', 'change', 'share', 'unshare', 'addport', 'config', 'enable', 'disable'];

    /**
     * @brief The port names Windows creates itself and that are therefore never deleted here. COM1:-COM4:,
     * LPT1:-LPT3:, FILE:, nul: and PORTPROMPT: were measured on the audit machine (all with PortMonitor
     * "Local Monitor"); XPSPort:, TSPort: and SHRFAX: are the same class of built-in virtual port (the Remote
     * Desktop Easy Print driver that uses TSPort: is installed on the audit machine - measured).
     */
    obj.PR_BUILTIN_PORTS = (function () {
        var out = ['FILE:', 'nul:', 'PORTPROMPT:', 'XPSPort:', 'TSPort:', 'SHRFAX:'];
        for (var i = 1; i <= 9; i++) { out.push('COM' + i + ':'); }
        for (var j = 1; j <= 3; j++) { out.push('LPT' + j + ':'); }
        return out;
    })();

    /** @brief the port kinds a caller may ask for (the fourth kind, `adaptive`, is discovered by Windows). */
    obj.PR_PORT_KINDS = ['tcpip', 'lpr', 'local'];

    /** @brief the duplex words of the PrintSchema vocabulary (two measured on this machine, see the header). */
    obj.PR_DUPLEX = ['OneSided', 'TwoSidedLongEdge', 'TwoSidedShortEdge'];

    /** @type {Object<string, object>} nodeid -> live { sid, since, timer, kind, platform }. */
    obj.prPending = {};
    /** @type {Object<string, object>} safeNodeDir -> last stored answer (printers.json). */
    obj.prResults = {};

    // ---- validation ----

    /**
     * @brief Validate a printer name. On Windows a printer name is free text (measured: `OneNote (Desktop)`,
     * `Microsoft Print to PDF`), so the charset is a blacklist - the name travels base64 inside the operation
     * blob and is handed to the cmdlets as ONE argv element, never as script text. A name that starts with `\\`
     * is a CONNECTION to another machine's share and is refused here, because every mutation of a connection is
     * refused anyway and saying so before the run is cheaper. On Linux a CUPS queue name is what appears in
     * printers.conf and in every client's reference, so it is restricted to the characters a queue name is
     * built from.
     * @param {string} v - The name.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {boolean}
     */
    obj.prValidName = function (v, platform) {
        var s = String(v == null ? '' : v);
        if (s.length < 1 || s.length > 200) { return false; }
        if (/[\u0000-\u001f\u007f]/.test(s)) { return false; }
        if (platform === 'linux') { return /^[A-Za-z0-9._\-]+$/.test(s) && s.indexOf('..') < 0; }
        if (s.indexOf('\\') === 0) { return false; }
        return s.indexOf('\\') < 0 && s.indexOf('/') < 0 && s.indexOf('"') < 0 && s.indexOf("'") < 0 &&
            s.indexOf('$') < 0 && s.indexOf('`') < 0;
    };

    /**
     * @brief Validate a Windows port name. A TCP/IP port is normally `IP_<address>` (measured under -WhatIf), a
     * local port can be a device name or a path, so the charset stays wide but the quoting characters go.
     * @param {*} v - The raw name.
     * @returns {string|null}
     */
    obj.prValidPortName = function (v) {
        var s = String(v == null ? '' : v);
        if (s.length < 1 || s.length > 100) { return null; }
        if (/[\u0000-\u001f\u007f"'`$]/.test(s)) { return null; }
        return s;
    };

    /**
     * @brief Clean a free-text field (comment, location, info): control characters become spaces, the length is
     * capped. The text is never script text - it travels base64 and is used as one quoted argv element.
     * @param {*} v - The raw value.
     * @param {number} max - The maximum length.
     * @returns {string|null} null when nothing usable is left.
     */
    obj.prCleanText = function (v, max) {
        if (v == null) { return null; }
        var s = String(v).replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
        if (s === '') { return null; }
        if (s.length > max) { return null; }
        return s;
    };

    /**
     * @brief Clean an argument that reaches a Linux command line as ONE quoted argv element (a CUPS model name
     * such as `drv:///sample.drv/generic.ppd` or `HP LaserJet 4050 Series PXL` carries slashes and spaces, so
     * neither is refused - but every character that could close the quote or start an expansion is).
     * @param {*} v - The raw value.
     * @param {number} max - The maximum length.
     * @returns {string|null}
     */
    obj.prCleanArg = function (v, max) {
        var s = obj.prCleanText(v, max);
        if (s == null) { return null; }
        if (/["'`$\\;|&<>]/.test(s)) { return null; }
        return s;
    };

    /**
     * @brief Validate a share name. Windows refuses these characters in a share name itself, so refusing them
     * here names the reason instead of letting the device answer a localized error.
     * @param {*} v - The raw share name.
     * @returns {string|null}
     */
    obj.prValidShareName = function (v) {
        var s = obj.prCleanText(v, 80);
        if (s == null) { return null; }
        if (/["/\\[\]:|<>+=;,?*]/.test(s)) { return null; }
        return s;
    };

    /**
     * @brief Validate an SDDL string for a printer's share permissions. The identities inside it are SIDs - the
     * shared-folders engine's rule, measured there: turning a NAME into a SID took 42 s and then failed on a
     * German domain member. The charset is the SDDL grammar's own, so nothing else can reach the cmdlet.
     * @param {*} v - The raw SDDL.
     * @returns {string|null}
     */
    obj.prValidSddl = function (v) {
        var s = String(v == null ? '' : v).trim();
        if (s.length < 4 || s.length > 300) { return null; }
        if (!/^[A-Za-z]:/.test(s)) { return null; }
        if (!/^[A-Za-z0-9:();,\-.*S ]+$/.test(s)) { return null; }
        return s;
    };

    /** @brief Validate a host address or host name of a TCP/IP or LPR port. */
    obj.prValidHost = function (v) {
        var s = String(v == null ? '' : v).trim();
        if (s.length < 1 || s.length > 253) { return null; }
        return /^[A-Za-z0-9.\-]+$/.test(s) ? s : null;
    };

    /** @brief Validate a device URI on Linux: a scheme, then anything but a quoting or control character. */
    obj.prValidUri = function (v) {
        var s = String(v == null ? '' : v).trim();
        if (s.length < 5 || s.length > 300) { return null; }
        if (!/^[a-z][a-z0-9+.\-]*:/.test(s)) { return null; }
        if (/[\u0000-\u0020\u007f"'`\\$;|&<>]/.test(s)) { return null; }
        return s;
    };

    /** @brief Validate one CUPS option (`key=value`, the device's own PPD vocabulary). */
    obj.prValidOption = function (v) {
        var s = String(v == null ? '' : v).trim();
        if (s.length < 3 || s.length > 200) { return null; }
        if (!/^[A-Za-z0-9.\-_]+=[A-Za-z0-9.\-_/ ]+$/.test(s)) { return null; }
        return s;
    };

    /**
     * @brief Validate and normalize one operation object. An op names a printer (or, for `addport`/`delport`, a
     * port) by name; what else it carries depends on the operation and on the platform. The handler additionally
     * refuses a target the stored listing does not contain (and an `add`/`addport` for a name it DOES contain),
     * so nothing is changed that a previous read did not report.
     * @param {object} r - The raw operation.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {object|null}
     */
    obj.prSanitizeOp = function (r, platform) {
        if (!r || typeof r !== 'object') { return null; }
        var op = String(r.op || '');
        if (obj.PR_OPS.indexOf(op) < 0) { return null; }
        if (platform === 'linux' && obj.PR_LINUX_OPS.indexOf(op) < 0) { return null; }
        if (platform !== 'linux' && obj.PR_WIN_OPS.indexOf(op) < 0) { return null; }

        // a port operation names a port, every other operation names a printer
        var isPort = (op === 'addport' || op === 'delport');
        var name = isPort ? obj.prValidPortName(r.name) : String(r.name || '');
        if (isPort) { if (name == null) { return null; } } else if (!obj.prValidName(name, platform)) { return null; }
        var out = { op: op, name: name };

        if (op === 'rename') {
            var nn = String(r.newName || '');
            if (!obj.prValidName(nn, platform) || nn === name) { return null; }
            out.newName = nn;
            return out;
        }
        if (op === 'delete' || op === 'unshare' || op === 'enable' || op === 'disable' || op === 'delport') {
            return out;   // the name is the whole definition
        }

        if (op === 'share') {
            var sn = obj.prValidShareName(r.shareName);
            if (sn == null) { return null; }
            out.shareName = sn;
            if (r.sddl != null && String(r.sddl) !== '') {
                var sd = obj.prValidSddl(r.sddl);
                if (sd == null) { return null; }
                out.sddl = sd;
            }
            if (r.published === true || String(r.published) === 'true') { out.published = true; }
            return out;
        }

        if (op === 'addport') {
            var kind = String(r.kind || 'tcpip');
            if (obj.PR_PORT_KINDS.indexOf(kind) < 0) { return null; }
            out.kind = kind;
            if (kind === 'tcpip') {
                var h = obj.prValidHost(r.host);
                var num = parseInt(r.number, 10);
                if (h == null || isNaN(num) || num < 1 || num > 65535) { return null; }
                out.host = h; out.number = num;
                if (r.snmp === true || String(r.snmp) === 'true') {
                    out.snmp = true;
                    var com = obj.prCleanText(r.snmpCommunity, 64);
                    if (com == null || /["'`$\\;]/.test(com)) { return null; }
                    out.snmpCommunity = com;
                }
            } else if (kind === 'lpr') {
                var lh = obj.prValidHost(r.host);
                var lq = obj.prCleanArg(r.queue, 128);
                if (lh == null || lq == null) { return null; }
                out.host = lh; out.queue = lq;
            }
            return out;
        }

        if (op === 'config') {
            if (platform === 'linux') {
                // the option names come from that queue's own driver - nothing is translated here
                var rawO = Array.isArray(r.options) ? r.options : String(r.options == null ? '' : r.options).split(/[\n,]/);
                var opts = [];
                for (var q = 0; q < rawO.length; q++) {
                    var ov = String(rawO[q] == null ? '' : rawO[q]).trim();
                    if (ov === '') { continue; }
                    var so = obj.prValidOption(ov);
                    if (so == null) { return null; }
                    if (opts.indexOf(so) < 0) { opts.push(so); }
                    if (opts.length > obj.PR_MAX_OPTIONS) { return null; }
                }
                if (!opts.length) { return null; }
                out.options = opts;
                return out;
            }
            if (r.duplex != null && String(r.duplex) !== '') {
                var dx = String(r.duplex);
                if (obj.PR_DUPLEX.indexOf(dx) < 0) { return null; }
                out.duplex = dx;
            }
            if (r.paper != null && String(r.paper) !== '') {
                var pp = obj.prCleanArg(r.paper, 40);
                if (pp == null || !/^[A-Za-z0-9.\-_]+$/.test(pp)) { return null; }
                out.paper = pp;
            }
            if (r.color != null && String(r.color) !== '') { out.color = (r.color === true || String(r.color) === 'true'); }
            if (r.collate != null && String(r.collate) !== '') { out.collate = (r.collate === true || String(r.collate) === 'true'); }
            if (out.duplex == null && out.paper == null && out.color == null && out.collate == null) { return null; }
            return out;
        }

        // add + change: the definition fields
        if (platform === 'linux') {
            if (r.uri != null && String(r.uri) !== '') {
                var ur = obj.prValidUri(r.uri);
                if (ur == null) { return null; }
                out.uri = ur;
            }
            if (r.model != null && String(r.model) !== '') {
                var md = obj.prCleanArg(r.model, 200);
                if (md == null) { return null; }
                out.model = md;
            }
            var inf = obj.prCleanText(r.info, 200);
            if (inf != null) { out.info = inf; }
            var loc = obj.prCleanText(r.location, 200);
            if (loc != null) { out.location = loc; }
            // a new queue needs a device and a driver; a change must change SOMETHING
            if (op === 'add' && (out.uri == null || out.model == null)) { return null; }
            if (op === 'change' && (out.uri == null && out.model == null && out.info == null && out.location == null)) { return null; }
            return out;
        }
        if (r.driver != null && String(r.driver) !== '') {
            var dr = obj.prCleanText(r.driver, 200);
            if (dr == null) { return null; }
            out.driver = dr;
        }
        if (r.port != null && String(r.port) !== '') {
            var po = obj.prValidPortName(r.port);
            if (po == null) { return null; }
            out.port = po;
        }
        var cm = obj.prCleanText(r.comment, 300);
        if (cm != null) { out.comment = cm; }
        var lo = obj.prCleanText(r.location, 200);
        if (lo != null) { out.location = lo; }
        if (r.priority != null && String(r.priority) !== '') {
            var pi = parseInt(r.priority, 10);
            if (isNaN(pi) || pi < 1 || pi > 99) { return null; }
            out.priority = pi;
        }
        if (r.defaultPriority != null && String(r.defaultPriority) !== '') {
            var dp = parseInt(r.defaultPriority, 10);
            if (isNaN(dp) || dp < 1 || dp > 99) { return null; }
            out.defaultPriority = dp;
        }
        if (r.keepJobs != null && String(r.keepJobs) !== '') { out.keepJobs = (r.keepJobs === true || String(r.keepJobs) === 'true'); }
        // a new printer needs a driver that is installed and a port that exists (or that the same run creates);
        // the datatype and the print processor are deliberately NOT offered - both are matched to the driver and
        // a wrong value breaks every job of that printer
        if (op === 'add' && (out.driver == null || out.port == null)) { return null; }
        if (op === 'change' && (out.driver == null && out.port == null && out.comment == null && out.location == null &&
            out.priority == null && out.defaultPriority == null && out.keepJobs == null)) { return null; }
        return out;
    };

    /**
     * @brief Validate a whole operation list. Refuses the ENTIRE list when one op is unusable - a half-applied
     * request would be worse to explain than a refused one.
     * @param {Array<object>} ops - Raw operations.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {Array<object>|null}
     */
    obj.prSanitizeOps = function (ops, platform) {
        if (!Array.isArray(ops) || ops.length === 0 || ops.length > obj.PR_MAX_OPS) { return null; }
        var out = [];
        for (var i = 0; i < ops.length; i++) {
            var c = obj.prSanitizeOp(ops[i], platform);
            if (c == null) { return null; }
            out.push(c);
        }
        return out;
    };

    /**
     * @brief The operations that need the device name typed: everything that destroys a definition, breaks the
     * clients that use it, exposes the queue on the network or stops printing. `add`, `addport`, `config` and
     * `enable` create or improve something nothing depends on yet, so they ask for a plain confirmation in the
     * panel and nothing on the server.
     * @param {string} op - The operation.
     * @returns {boolean}
     */
    obj.prNeedsConfirm = function (op) {
        return ['delete', 'delport', 'rename', 'disable', 'unshare', 'change', 'share'].indexOf(String(op || '')) >= 0;
    };

    /** @brief True when a port name is one Windows creates itself (see PR_BUILTIN_PORTS). */
    obj.prBuiltinPort = function (name) {
        var s = String(name == null ? '' : name);
        for (var i = 0; i < obj.PR_BUILTIN_PORTS.length; i++) {
            if (obj.PR_BUILTIN_PORTS[i].toLowerCase() === s.toLowerCase()) { return true; }
        }
        return false;
    };

    /**
     * @brief Refuse an operation on a printer or port the stored listing does not report - and an `add`/`addport`
     * for a name it DOES report. The listing is the proof of what exists on this device; without it a request
     * could change a printer nobody ever saw, or overwrite an existing definition. An `add` may name a port that
     * the SAME run creates with an `addport`, so a port created in this list counts as known. Returns '' when the
     * device was never listed - then the device answers instead (the service engine's measured rule).
     * @param {string} nodeid - The node id.
     * @param {Array<object>} ops - Sanitized operations.
     * @returns {string} an error message, or '' when every operation is consistent with the listing.
     */
    obj.prUnknownTarget = function (nodeid, ops) {
        var rec = obj.prResults[obj.safeNodeDir(nodeid)];
        if (!rec || !Array.isArray(rec.printers)) { return ''; }   // never listed: the device answers instead
        var made = [];
        for (var m = 0; m < ops.length; m++) {
            if (ops[m].op === 'addport') { made.push(String(ops[m].name || '')); }
        }
        for (var i = 0; i < ops.length; i++) {
            var op = ops[i], want = String(op.name || '');
            if (op.op === 'addport' || op.op === 'delport') {
                var pf = false;
                for (var p = 0; p < (rec.ports || []).length; p++) {
                    if (String((rec.ports || [])[p].name || '') === want) { pf = true; break; }
                }
                if (op.op === 'addport') {
                    if (pf) { return 'a port named "' + want + '" already exists on this device - use it in the printer definition instead of creating it'; }
                    continue;
                }
                if (!pf) { return '"' + want + '" is not a port of this device in the stored listing - read the printers again first'; }
                continue;
            }
            var found = null;
            for (var j = 0; j < rec.printers.length; j++) {
                if (String(rec.printers[j].name || '') === want) { found = rec.printers[j]; break; }
            }
            if (op.op === 'add') {
                if (found) { return 'a printer named "' + want + '" already exists on this device - change it instead of adding it'; }
                // the driver must be one this device has, and the port must exist or be created by this run. Both
                // checks are WINDOWS checks: on Linux a queue names a MODEL, whose vocabulary is that device's own
                // CUPS database (lpinfo -m lists thousands, the answer is capped at PR_MAX_MODELS) - checking a
                // model against a capped list would refuse a model that is there, so the device decides instead
                if (String(rec.platform || '') !== 'linux' && Array.isArray(rec.drivers) && rec.drivers.length) {
                    var df = false;
                    for (var d = 0; d < rec.drivers.length; d++) {
                        if (String(rec.drivers[d].name || '') === String(op.driver || '')) { df = true; break; }
                    }
                    if (!df) { return 'the driver "' + op.driver + '" is not installed on this device - this engine never installs a driver, so pick one of the ' + rec.drivers.length + ' it reports'; }
                }
                if (String(op.port || '') !== '' && made.indexOf(String(op.port)) < 0 && Array.isArray(rec.ports) && rec.ports.length) {
                    var pf2 = false;
                    for (var q = 0; q < rec.ports.length; q++) { if (String(rec.ports[q].name || '') === String(op.port)) { pf2 = true; break; } }
                    if (!pf2) { return 'the port "' + op.port + '" does not exist on this device - create it in the same run (add a port) or pick one of the ' + rec.ports.length + ' it reports'; }
                }
                continue;
            }
            if (found == null) { return '"' + want + '" is not in the stored listing of this device - read the printers again first'; }
            if (op.op === 'change' && String(op.driver || '') !== '' && Array.isArray(rec.drivers) && rec.drivers.length) {
                var df2 = false;
                for (var e = 0; e < rec.drivers.length; e++) {
                    if (String(rec.drivers[e].name || '') === String(op.driver)) { df2 = true; break; }
                }
                if (!df2) { return 'the driver "' + op.driver + '" is not installed on this device - this engine never installs a driver'; }
            }
        }
        return '';
    };

    /**
     * @brief Refuse an operation the DEVICE would refuse anyway, so the admin gets an answer immediately instead
     * of a failed run five minutes later. Four rules, each re-checked inside the device script because a stale
     * listing must not be the only gate:
     *  - a CONNECTION (Type = Connection, or a row read from a user's hive) is never mutated: it is a link to
     *    another machine's share, and the connections of signed-in users belong to their own accounts while this
     *    agent runs as a service (measured: Windows itself answers "access denied" for Set-Printer on one);
     *  - a printer with queued jobs is never deleted - the jobs would be destroyed;
     *  - a built-in local port is never deleted (Windows creates it, see PR_BUILTIN_PORTS);
     *  - a port that a printer of this device uses, and a port Windows discovered (WSD/IPP), are never deleted.
     * @param {string} nodeid - The node id.
     * @param {Array<object>} ops - Sanitized operations.
     * @returns {string} an error message, or '' when nothing is protected.
     */
    obj.prProtectedTarget = function (nodeid, ops) {
        var rec = obj.prResults[obj.safeNodeDir(nodeid)];
        if (!rec || !Array.isArray(rec.printers)) { return ''; }   // never listed: the device answers instead
        for (var i = 0; i < ops.length; i++) {
            var op = ops[i], want = String(op.name || '');
            if (op.op === 'add' || op.op === 'addport') { continue; }
            if (op.op === 'delport') {
                if (obj.prBuiltinPort(want)) {
                    return '"' + want + '" is a port Windows creates itself - it is never deleted here';
                }
                for (var u = 0; u < (rec.ports || []).length; u++) {
                    var pu = (rec.ports || [])[u];
                    if (String(pu.name || '') !== want) { continue; }
                    if (String(pu.kind || '') === 'adaptive') {
                        return '"' + want + '" is a port Windows discovered (WSD/IPP) - it is recreated automatically, so deleting it changes nothing';
                    }
                }
                for (var v = 0; v < rec.printers.length; v++) {
                    if (String(rec.printers[v].port || '') === want) {
                        return 'the port "' + want + '" is used by the printer "' + rec.printers[v].name + '" - change that printer to another port first';
                    }
                }
                continue;
            }
            for (var j = 0; j < rec.printers.length; j++) {
                var s = rec.printers[j];
                if (String(s.name || '') !== want) { continue; }
                if (String(s.scope || '') !== 'machine') {
                    return '"' + want + '" is a connection to a share on another machine' +
                        (String(s.scope || '') === 'user' ? (' of the account ' + String(s.user || '')) : ' of the account this agent runs as') +
                        ' - it is managed on the server that shares it, and this agent runs as a service, so it never changes a signed-in user\'s connection';
                }
                if (op.op === 'delete' && parseInt(s.jobs, 10) > 0) {
                    return '"' + want + '" still has ' + parseInt(s.jobs, 10) + ' print job(s) in its queue - deleting the printer would destroy them';
                }
            }
        }
        return '';
    };

    // ---- generated device scripts ----

    /**
     * @brief The lines every Windows printer script starts with: who runs it (which decides whether anything can
     * be written at all) and the built-in port rule, GENERATED from the list above so the script and this file
     * cannot disagree about what counts as built in.
     * @returns {Array<string>} PowerShell lines.
     */
    obj.prWinHelperLines = function () {
        return [
            // WHO runs this script decides whether a printer can be changed at all, and saying it once is better
            // than letting every operation answer the localized "Zugriff verweigert" (measured: Set-Printer
            // answers 0x80070005 for a standard account, even under -WhatIf). Costs 110 ms, no network.
            "$invSelf = ''; $invIsAdmin = $false; try { $invSelfId = [Security.Principal.WindowsIdentity]::GetCurrent(); $invSelf = [string]$invSelfId.Name; $invIsAdmin = (New-Object Security.Principal.WindowsPrincipal $invSelfId).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { }",
            "$invBuiltin = { param($n) $s = [string]$n; " +
            obj.PR_BUILTIN_PORTS.map(function (x) { return "if ($s.ToLower() -eq '" + x.toLowerCase() + "') { return $true };"; }).join(' ') +
            " return $false }"
        ];
    };

    /** @brief The one answer line of a Windows script (shared so the marker and depth stay identical). */
    obj.prAnswer = function () { return obj.wgAnswerPs(obj.PR_MARKER, '$invOut', 6); };

    /**
     * @brief Read-only Windows listing: every printer of the machine with its driver, port, share, state, queue
     * depth and the four configuration scalars, every port with the kind its CIM class reports, every installed
     * driver (what an `add` may name), the spooler service state, and - because the agent runs as a service - the
     * connections and the default printer of every LOADED user hive. A hive is never mounted.
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.prBuildWinListScript = function () {
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ printers = @(); ports = @(); drivers = @(); users = @(); spooler = ''; spoolerStart = ''; total = 0; admin = $false; runAs = ''; results = @(); error = '' }"
        ].concat(obj.prWinHelperLines(), [
            // the spooler first: without it every cmdlet answers 0x800706ba (measured), which must never look
            // like "this device has no printers"
            "$invSp = $null; try { $invSp = Get-Service Spooler -ErrorAction Stop } catch { }",
            "if ($invSp -ne $null) { $invOut.spooler = [string]$invSp.Status; $invOut.spoolerStart = [string]$invSp.StartType }",
            "$invAll = @(); try { $invAll = @(Get-Printer -ErrorAction Stop) } catch { $invOut.error = 'the printer list could not be read: ' + [string]$_.Exception.Message + ' (the print spooler service reports \"' + $invOut.spooler + '\")' }",
            "$invOut.total = $invAll.Count",
            "foreach ($invP in $invAll) { if ($invOut.printers.Count -ge " + obj.PR_MAX_PRINTERS + ") { break }; $invPType = [string]$invP.Type; $invPScope = 'machine'; if ($invPType -eq 'Connection') { $invPScope = 'agent' }",
            // the four configuration scalars ONLY - PrintCapabilitiesXML carries a base64 DEVMODE of about one
            // megabyte per printer (measured) and is never read
            "$invPDup = ''; $invPPap = ''; $invPCol = $false; $invPCol2 = $false; $invPCfgErr = ''",
            "if ($invPScope -eq 'machine') { try { $invPC = Get-PrintConfiguration -PrinterName ([string]$invP.Name) -ErrorAction Stop; $invPDup = [string]$invPC.DuplexingMode; $invPPap = [string]$invPC.PaperSize; $invPCol = ($invPC.Color -eq $true); $invPCol2 = ($invPC.Collate -eq $true) } catch { $invPCfgErr = [string]$_.Exception.Message } }",
            "$invOut.printers += @{ name = [string]$invP.Name; type = $invPType; scope = $invPScope; user = ''; driver = [string]$invP.DriverName; port = [string]$invP.PortName; shared = ($invP.Shared -eq $true); shareName = [string]$invP.ShareName; published = ($invP.Published -eq $true); status = [string]$invP.PrinterStatus; jobs = [int]$invP.JobCount; comment = [string]$invP.Comment; location = [string]$invP.Location; datatype = [string]$invP.Datatype; printProcessor = [string]$invP.PrintProcessor; priority = [int]$invP.Priority; defaultPriority = [int]$invP.DefaultJobPriority; keepJobs = ($invP.KeepPrintedJobs -eq $true); startTime = [int]$invP.StartTime; untilTime = [int]$invP.UntilTime; sddl = [string]$invP.PermissionSDDL; duplex = $invPDup; paper = $invPPap; color = $invPCol; collate = $invPCol2; cfgError = $invPCfgErr; attention = (([string]$invP.PrinterStatus -ne '') -and ([string]$invP.PrinterStatus -ne 'Normal')) } }",
            // ports: the CIM class name is what tells the kind (four classes measured)
            "$invPorts = @(); try { $invPorts = @(Get-PrinterPort -ErrorAction Stop) } catch { }",
            "foreach ($invPt in $invPorts) { if ($invOut.ports.Count -ge " + obj.PR_MAX_PORTS + ") { break }; $invPtCls = ''; try { $invPtCls = [string]$invPt.CimClass.CimClassName } catch { }",
            "$invPtKind = 'local'; if ($invPtCls -eq 'MSFT_TcpIpPrinterPort') { $invPtKind = 'tcpip' }; if ($invPtCls -eq 'MSFT_LprPrinterPort') { $invPtKind = 'lpr' }; if ($invPtCls -eq 'MSFT_AdaptivePrinterPort') { $invPtKind = 'adaptive' }",
            "$invPtHost = ''; $invPtNum = 0; $invPtSnmp = $false; $invPtQueue = ''; $invPtUrl = ''",
            "if ($invPtKind -eq 'tcpip') { $invPtHost = [string]$invPt.PrinterHostAddress; $invPtNum = [int]$invPt.PortNumber; $invPtSnmp = ($invPt.SNMPEnabled -eq $true) }",
            "if ($invPtKind -eq 'lpr') { $invPtHost = [string]$invPt.HostName; $invPtQueue = [string]$invPt.PrinterName }",
            "if ($invPtKind -eq 'adaptive') { $invPtUrl = [string]$invPt.IppUrl; if ($invPtUrl -eq '') { $invPtUrl = [string]$invPt.DeviceURL } }",
            "$invOut.ports += @{ name = [string]$invPt.Name; monitor = [string]$invPt.PortMonitor; description = [string]$invPt.Description; kind = $invPtKind; host = $invPtHost; number = $invPtNum; snmp = $invPtSnmp; queue = $invPtQueue; url = $invPtUrl; builtin = (& $invBuiltin ([string]$invPt.Name)) } }",
            // the installed drivers: what an `add` may name (a driver is never installed by this engine)
            "$invDrvs = @(); try { $invDrvs = @(Get-PrinterDriver -ErrorAction Stop) } catch { }",
            "foreach ($invD in $invDrvs) { if ($invOut.drivers.Count -ge " + obj.PR_MAX_DRIVERS + ") { break }; $invOut.drivers += @{ name = [string]$invD.Name; manufacturer = [string]$invD.Manufacturer; inf = [string]$invD.InfPath } }",
            // the connections and the default printer of every LOADED hive - both are per-account facts, and the
            // agent's own view of them would be misleading. A hive is never mounted (no reg load / LoadKey).
            "$invHives = @(); try { $invHives = @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction Stop) } catch { }",
            "foreach ($invH in $invHives) { if ($invOut.users.Count -ge " + obj.PR_MAX_USERS + ") { break }; $invSid = [string]$invH.PSChildName",
            "if (($invSid -eq '.DEFAULT') -or ($invSid -like '*_Classes') -or ($invSid -eq 'S-1-5-18') -or ($invSid -eq 'S-1-5-19') -or ($invSid -eq 'S-1-5-20')) { continue }",
            "$invBase = 'Registry::HKEY_USERS\\' + $invSid; $invCKeys = @()",
            "try { if (Test-Path ($invBase + '\\Printers\\Connections')) { $invCKeys = @(Get-ChildItem ($invBase + '\\Printers\\Connections') -ErrorAction Stop) } } catch { }",
            "$invCList = @(); foreach ($invK in $invCKeys) { if ($invCList.Count -ge " + obj.PR_MAX_CONNS + ") { break }; $invKSrv = ''; $invKPrv = ''; try { $invKP = Get-ItemProperty $invK.PSPath -ErrorAction Stop; $invKSrv = [string]$invKP.Server; $invKPrv = [string]$invKP.Provider } catch { }",
            // the subkey name is ',,<server>,<share>' (measured) - the share part is the printer name
            "$invKLeaf = [string]$invK.PSChildName; $invKName = ''; $invKParts = $invKLeaf.Split(','); if ($invKParts.Length -ge 4) { $invKName = [string]$invKParts[3] }",
            "$invCList += @{ server = $invKSrv; name = $invKName; leaf = $invKLeaf; provider = $invKPrv } }",
            "$invDef = ''; try { $invDef = [string](Get-ItemProperty ($invBase + '\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows') -Name Device -ErrorAction Stop).Device } catch { }",
            "if (($invCList.Count -gt 0) -or ($invDef -ne '')) { $invOut.users += @{ sid = $invSid; connections = $invCList; default = $invDef } } }",
            // the same two facts for the accounts' printers, as rows of their own, so the panel can show them
            // beside the machine printers and refuse a mutation with the reason
            "foreach ($invU in $invOut.users) { foreach ($invUC in $invU.connections) { if ($invOut.printers.Count -ge " + obj.PR_MAX_PRINTERS + ") { break }; $invUN = [string]$invUC.server + '\\' + [string]$invUC.name; $invOut.printers += @{ name = $invUN; type = 'Connection'; scope = 'user'; user = [string]$invU.sid; driver = ''; port = ''; shared = $false; shareName = ''; published = $false; status = ''; jobs = 0; comment = ''; location = ''; datatype = ''; printProcessor = ''; priority = 0; defaultPriority = 0; keepJobs = $false; startTime = 0; untilTime = 0; sddl = ''; duplex = ''; paper = ''; color = $false; collate = $false; cfgError = 'a connection of a signed-in account - read from its loaded hive'; attention = $false } } }",
            "$invOut.admin = $invIsAdmin; $invOut.runAs = $invSelf",
            // v5.8.1 transport: base64 of the UTF-8 JSON - comments, locations and driver names are user text
            obj.prAnswer()
        ]).join(String.fromCharCode(10));
    };

    /**
     * @brief Mutating Windows run. Every operation is one entry of the validated op list; the printer name, the
     * port name and every text field travel base64 inside the blob and are handed to the cmdlets as single argv
     * elements (hashtable splatting), so no caller text ever becomes script text.
     * The device refuses again: a connection, a printer with queued jobs, a built-in or an in-use or a discovered
     * port, a driver that is not installed, a port that does not exist, an `add` for an existing name and any
     * operation on a printer that does not exist.
     * @param {Array<object>} ops - obj.prSanitizeOps output.
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.prBuildWinApplyScript = function (ops) {
        var blob = Buffer.from(JSON.stringify({ ops: ops }), 'utf8').toString('base64');
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ printers = @(); ports = @(); drivers = @(); users = @(); spooler = ''; spoolerStart = ''; total = 0; admin = $false; runAs = ''; results = @(); error = '' }"
        ].concat(obj.psTranscriptLines('invscanner-printers.log'), obj.prWinHelperLines(), [
            "$invR = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + blob + "')) | ConvertFrom-Json",
            // the rights gate sits AT the write, so a run without rights still gets every structural refusal
            "$invMustWrite = { if ($invIsAdmin) { return }; throw ('this agent runs as ' + $invSelf + ' without administrator rights - Windows refuses every change to a printer (measured 0x80070005), so nothing was attempted') }",
            "$invHaveP = @(); try { $invHaveP = @(Get-Printer -ErrorAction Stop) } catch { $invOut.error = 'the printer list could not be read: ' + [string]$_.Exception.Message }",
            "$invHaveT = @(); try { $invHaveT = @(Get-PrinterPort -ErrorAction Stop) } catch { }",
            "$invHaveD = @(); try { $invHaveD = @(Get-PrinterDriver -ErrorAction Stop) } catch { }",
            "$invFindP = { param($n) foreach ($x in $invHaveP) { if ([string]$x.Name -eq [string]$n) { return $x } }; return $null }",
            "$invFindT = { param($n) foreach ($x in $invHaveT) { if ([string]$x.Name -eq [string]$n) { return $x } }; return $null }",
            "$invFindD = { param($n) foreach ($x in $invHaveD) { if ([string]$x.Name -eq [string]$n) { return $true } }; return $false }",
            "foreach ($invOp in $invR.ops) { $invOk = $false; $invErr = ''; $invNote = ''; $invOpKind = [string]$invOp.op; $invTg = [string]$invOp.name; try {",
            "$invCur = $null; if (($invOpKind -ne 'add') -and ($invOpKind -ne 'addport')) { $invCur = & $invFindP $invTg }",
            "$invCurT = $null; if (($invOpKind -eq 'addport') -or ($invOpKind -eq 'delport')) { $invCurT = & $invFindT $invTg }",
            "if (($invOpKind -eq 'enable') -or ($invOpKind -eq 'disable')) { $invErr = 'stopping or resuming a print queue is a CUPS operation - Windows has no equivalent (Set-Printer carries no state parameter)' }",
            "elseif (($invOpKind -eq 'add') -or ($invOpKind -eq 'addport')) { if ((& $invFindP $invTg) -ne $null) { $invErr = 'a printer with that name already exists on this device' } elseif (($invOpKind -eq 'addport') -and ($invCurT -ne $null)) { $invErr = 'a port with that name already exists on this device' } }",
            "elseif (($invOpKind -ne 'delport') -and ($invCur -eq $null)) { $invErr = 'no such printer on this device - read the printers again' }",
            "elseif (($invOpKind -eq 'delport') -and ($invCurT -eq $null)) { $invErr = 'no such port on this device - read the printers again' }",
            // a connection is another machine's share, and this agent is a service: never mutated
            "elseif (($invOpKind -ne 'delport') -and ([string]$invCur.Type -eq 'Connection')) { $invErr = 'that is a connection to a share on another machine, not a printer of this device - it is managed on the server that shares it' }",
            "else {",
            "if ($invOpKind -eq 'delete') { $invJ = [int]$invCur.JobCount; if ($invJ -gt 0) { $invErr = 'this printer still has ' + $invJ + ' print job(s) in its queue - deleting it would destroy them' } }",
            "if (($invErr -eq '') -and ($invOpKind -eq 'delport')) { if (& $invBuiltin $invTg) { $invErr = 'that is a port Windows creates itself - it is never deleted here' } elseif ([string]$invCurT.CimClass.CimClassName -eq 'MSFT_AdaptivePrinterPort') { $invErr = 'that is a port Windows discovered (WSD/IPP) - it is recreated automatically, so deleting it changes nothing' } else { foreach ($x in $invHaveP) { if ([string]$x.PortName -eq $invTg) { $invErr = 'the printer \"' + [string]$x.Name + '\" uses this port - change that printer to another port first'; break } } } }",
            "if (($invErr -eq '') -and (($invOpKind -eq 'add') -or ($invOpKind -eq 'change')) -and ([string]$invOp.driver -ne '')) { if (-not (& $invFindD ([string]$invOp.driver))) { $invErr = 'the driver \"' + [string]$invOp.driver + '\" is not installed on this device - this engine never installs a driver' } }",
            "if (($invErr -eq '') -and (($invOpKind -eq 'add') -or ($invOpKind -eq 'change')) -and ([string]$invOp.port -ne '')) { if ((& $invFindT ([string]$invOp.port)) -eq $null) { $invErr = 'the port \"' + [string]$invOp.port + '\" does not exist on this device' } }",
            "if (($invErr -eq '') -and ($invOpKind -eq 'rename')) { if ((& $invFindP ([string]$invOp.newName)) -ne $null) { $invErr = 'a printer with the new name already exists on this device' } }",
            "if ($invErr -eq '') {",
            "if ($invOpKind -eq 'add') { & $invMustWrite; $invA = @('-Name', $invTg, '-DriverName', [string]$invOp.driver, '-PortName', [string]$invOp.port); if ([string]$invOp.comment -ne '') { $invA += @('-Comment', [string]$invOp.comment) }; if ([string]$invOp.location -ne '') { $invA += @('-Location', [string]$invOp.location) }; if ([string]$invOp.priority -ne '') { $invA += @('-Priority', [int]$invOp.priority) }; if ([string]$invOp.defaultPriority -ne '') { $invA += @('-DefaultJobPriority', [int]$invOp.defaultPriority) }; if ($invOp.keepJobs -ne $null) { $invA += @('-KeepPrintedJobs', ($invOp.keepJobs -eq $true)) }; Add-Printer @invA -ErrorAction Stop | Out-Null; $invNote = 'created with the driver \"' + [string]$invOp.driver + '\" on the port \"' + [string]$invOp.port + '\" - it is not shared' }",
            "elseif ($invOpKind -eq 'change') { & $invMustWrite; $invA = @('-Name', $invTg); if ([string]$invOp.driver -ne '') { $invA += @('-DriverName', [string]$invOp.driver) }; if ([string]$invOp.port -ne '') { $invA += @('-PortName', [string]$invOp.port) }; if ([string]$invOp.comment -ne '') { $invA += @('-Comment', [string]$invOp.comment) }; if ([string]$invOp.location -ne '') { $invA += @('-Location', [string]$invOp.location) }; if ([string]$invOp.priority -ne '') { $invA += @('-Priority', [int]$invOp.priority) }; if ([string]$invOp.defaultPriority -ne '') { $invA += @('-DefaultJobPriority', [int]$invOp.defaultPriority) }; if ($invOp.keepJobs -ne $null) { $invA += @('-KeepPrintedJobs', ($invOp.keepJobs -eq $true)) }; if ($invA.Count -gt 2) { Set-Printer @invA -ErrorAction Stop | Out-Null } else { $invErr = 'this change carries no field to write' }; $invNote = 'the previous definition was: driver \"' + [string]$invCur.DriverName + '\", port \"' + [string]$invCur.PortName + '\", comment \"' + [string]$invCur.Comment + '\", location \"' + [string]$invCur.Location + '\"' }",
            "elseif ($invOpKind -eq 'rename') { & $invMustWrite; Rename-Printer -Name $invTg -NewName ([string]$invOp.newName) -ErrorAction Stop; $invNote = 'clients that reference the old name must be pointed at the new one' }",
            "elseif ($invOpKind -eq 'delete') { & $invMustWrite; $invNote = 'removed - to create it again: driver \"' + [string]$invCur.DriverName + '\", port \"' + [string]$invCur.PortName + '\"' + $(if ($invCur.Shared -eq $true) { ', shared as \"' + [string]$invCur.ShareName + '\"' } else { '' }); Remove-Printer -Name $invTg -ErrorAction Stop }",
            "elseif ($invOpKind -eq 'share') { & $invMustWrite; $invA = @('-Name', $invTg, '-Shared', $true, '-ShareName', [string]$invOp.shareName); if ([string]$invOp.sddl -ne '') { $invA += @('-PermissionSDDL', [string]$invOp.sddl) }; if ($invOp.published -eq $true) { $invA += @('-Published', $true) }; Set-Printer @invA -ErrorAction Stop | Out-Null; $invNote = 'shared as \"' + [string]$invOp.shareName + '\"' + $(if ([string]$invOp.sddl -eq '') { ' with its permissions unchanged' } else { ' with the permissions of the given descriptor' }) }",
            "elseif ($invOpKind -eq 'unshare') { & $invMustWrite; $invNote = 'it was shared as \"' + [string]$invCur.ShareName + '\"'; Set-Printer -Name $invTg -Shared $false -ErrorAction Stop | Out-Null }",
            "elseif ($invOpKind -eq 'addport') { & $invMustWrite; $invPtKind = [string]$invOp.kind; if ($invPtKind -eq 'tcpip') { $invA = @('-Name', $invTg, '-PrinterHostAddress', [string]$invOp.host, '-PortNumber', [int]$invOp.number); if ($invOp.snmp -eq $true) { $invA += @('-SNMP', $true); if ([string]$invOp.snmpCommunity -ne '') { $invA += @('-SNMPCommunity', [string]$invOp.snmpCommunity) } }; Add-PrinterPort @invA -ErrorAction Stop | Out-Null; $invNote = 'TCP/IP port to ' + [string]$invOp.host + ':' + [string]$invOp.number } elseif ($invPtKind -eq 'lpr') { Add-PrinterPort -Name $invTg -LprHostAddress ([string]$invOp.host) -LprQueueName ([string]$invOp.queue) -ErrorAction Stop | Out-Null; $invNote = 'LPR port to ' + [string]$invOp.host + ' queue ' + [string]$invOp.queue } else { Add-PrinterPort -Name $invTg -ErrorAction Stop | Out-Null; $invNote = 'local port' }; $invHaveT = @(); try { $invHaveT = @(Get-PrinterPort -ErrorAction Stop) } catch { } }",
            "elseif ($invOpKind -eq 'delport') { & $invMustWrite; $invNote = 'the port was \"' + [string]$invCurT.Description + '\" (' + [string]$invCurT.CimClass.CimClassName + ')'; Remove-PrinterPort -Name $invTg -ErrorAction Stop; $invHaveT = @(); try { $invHaveT = @(Get-PrinterPort -ErrorAction Stop) } catch { } }",
            "elseif ($invOpKind -eq 'config') { & $invMustWrite; $invA = @('-PrinterName', $invTg); if ([string]$invOp.duplex -ne '') { $invA += @('-DuplexingMode', [string]$invOp.duplex) }; if ([string]$invOp.paper -ne '') { $invA += @('-PaperSize', [string]$invOp.paper) }; if ($invOp.color -ne $null) { $invA += @('-Color', ($invOp.color -eq $true)) }; if ($invOp.collate -ne $null) { $invA += @('-Collate', ($invOp.collate -eq $true)) }; if ($invA.Count -gt 2) { Set-PrintConfiguration @invA -ErrorAction Stop | Out-Null } else { $invErr = 'this configuration carries no field to write' }; $invNote = 'this is the DEFAULT of the printer for every account; a signed-in user can still override it in their own print dialog' }",
            "$invOk = ($invErr -eq '') }",
            "}",
            "} catch { if ($invErr -eq '') { $invErr = [string]$_.Exception.Message } }",
            "$invOut.results += @{ op = $invOpKind; target = $invTg; ok = $invOk; error = $invErr; note = $invNote } }",
            "$invOut.admin = $invIsAdmin; $invOut.runAs = $invSelf",
            obj.prAnswer(),
            'Stop-Transcript | Out-Null'
        ]).join(String.fromCharCode(10));
    };

    /**
     * @brief Read-only Linux listing: the CUPS queues from the file cupsd writes (`/etc/cups/printers.conf`)
     * joined with their runtime state (`lpstat -p`), their queue depth (`lpstat -o`) and the system default
     * (`lpstat -d`), plus what an `add` may use - the device backends (`lpinfo -v`) and the driver models
     * (`lpinfo -m`, capped, because a full driver database lists thousands). A device without CUPS answers a
     * structured reason instead of an empty list.
     * @returns {string} POSIX shell source.
     */
    obj.prBuildLinuxListScript = function () {
        return [
            'inv_q() { printf "%s" "$1" | tr -d \'\\\\"`\' | tr \'\\n\\r\\t\' \'   \' | cut -c1-300; }',
            'inv_admin=false; if [ "$(id -u)" = "0" ]; then inv_admin=true; fi',
            'inv_runas=$(id -un 2>/dev/null)',
            'if ! command -v lpstat >/dev/null 2>&1; then',
            '  inv_ansJson=$(printf \'{"printers":[],"ports":[],"drivers":[],"users":[],"spooler":"","spoolerStart":"","total":0,"admin":%s,"runAs":"%s","results":[],"error":"this device has no CUPS (lpstat not found) - there is no print queue to manage"}\' "$inv_admin" "$(inv_q "$inv_runas")")',
            '  ' + obj.wgAnswerSh(obj.PR_MARKER, 'inv_ansJson'),
            '  exit 0',
            'fi',
            // the spooler state: a stopped cupsd answers every lpstat call with nothing, which must not look
            // like "this device has no printers"
            'inv_spooler="unknown"; inv_spoolstart=""',
            'if command -v systemctl >/dev/null 2>&1; then inv_spooler=$(systemctl is-active cups 2>/dev/null | head -n 1); inv_spoolstart=$(systemctl is-enabled cups 2>/dev/null | head -n 1); fi',
            'if [ -z "$inv_spooler" ]; then inv_spooler="unknown"; fi',
            'inv_lps=$(lpstat -p 2>/dev/null)',
            'inv_lpo=$(lpstat -o 2>/dev/null)',
            'inv_def=$(lpstat -d 2>/dev/null | sed -n \'s/^system default destination: //p\' | head -n 1)',
            // the state text of ONE queue out of the lpstat -p answer
            'inv_state_of() { printf "%s" "$inv_lps" | awk -v p="$1" \'$1=="printer" && $2==p { sub(/^printer [^ ]+ /,""); print; exit }\'; }',
            // the queue depth of ONE queue: lpstat -o lines start with <queue>-<number>
            'inv_jobs_of() { printf "%s" "$inv_lpo" | awk -v p="$1" \'BEGIN{n=0} { split($1,a,"-"); if (a[1]==p) n++ } END{print n+0}\'; }',
            'inv_json=""; inv_total=0; inv_err=""',
            'if [ ! -r /etc/cups/printers.conf ]; then inv_err="/etc/cups/printers.conf is not readable by this agent - the queue definitions could not be read"; fi',
            'inv_nm=""; inv_uri=""; inv_loc=""; inv_info=""; inv_model=""; inv_st=""; inv_acc=""; inv_sh=false',
            'inv_emit() {',
            '  [ -n "$inv_nm" ] || return 0',
            '  inv_total=$((inv_total+1))',
            '  [ $inv_total -gt ' + obj.PR_MAX_PRINTERS + ' ] && return 0',
            '  inv_rt=$(inv_state_of "$inv_nm"); inv_jb=$(inv_jobs_of "$inv_nm")',
            '  inv_en=true; case "$inv_st" in Stopped|stopped) inv_en=false;; esac',
            '  case "$inv_rt" in *disabled*) inv_en=false;; esac',
            '  inv_ac=true; case "$inv_acc" in No|no) inv_ac=false;; esac',
            '  inv_at=false; if [ "$inv_en" = "false" ] || [ "$inv_ac" = "false" ]; then inv_at=true; fi',
            '  inv_isdef=false; if [ -n "$inv_def" ] && [ "$inv_def" = "$inv_nm" ]; then inv_isdef=true; fi',
            '  inv_json="$inv_json,{\\"name\\":\\""$(inv_q "$inv_nm")"\\",\\"type\\":\\"Local\\",\\"scope\\":\\"machine\\",\\"user\\":\\"\\",\\"driver\\":\\""$(inv_q "$inv_model")"\\",\\"port\\":\\""$(inv_q "$inv_uri")"\\",\\"shared\\":$inv_sh,\\"shareName\\":\\"\\",\\"published\\":false,\\"status\\":\\""$(inv_q "$inv_rt")"\\",\\"jobs\\":$inv_jb,\\"comment\\":\\""$(inv_q "$inv_info")"\\",\\"location\\":\\""$(inv_q "$inv_loc")"\\",\\"datatype\\":\\"\\",\\"printProcessor\\":\\"\\",\\"priority\\":0,\\"defaultPriority\\":0,\\"keepJobs\\":false,\\"startTime\\":0,\\"untilTime\\":0,\\"sddl\\":\\"\\",\\"duplex\\":\\"\\",\\"paper\\":\\"\\",\\"color\\":false,\\"collate\\":false,\\"cfgError\\":\\"\\",\\"enabled\\":$inv_en,\\"accepting\\":$inv_ac,\\"isDefault\\":$inv_isdef,\\"attention\\":$inv_at}"',
            '  inv_nm=""; inv_uri=""; inv_loc=""; inv_info=""; inv_model=""; inv_st=""; inv_acc=""; inv_sh=false',
            '}',
            // here-doc, never a pipe: a pipeline would run the loop in a subshell and lose inv_json (the v5.8.0
            // lesson, and it cost the shared-folders engine every NFS export once)
            'while read -r inv_k inv_v; do',
            '  case "$inv_k" in',
            // a block starts by RESETTING every field: printers.conf can also hold <Class> blocks whose keys
            // would otherwise leak into the next printer's row
            '    "<Printer") inv_nm=$(printf "%s" "$inv_v" | tr -d ">"); inv_uri=""; inv_loc=""; inv_info=""; inv_model=""; inv_st=""; inv_acc=""; inv_sh=false;;',
            '    "</Printer") inv_emit;;',
            '    "DeviceURI") inv_uri="$inv_v";;',
            '    "Location") inv_loc="$inv_v";;',
            '    "Info") inv_info="$inv_v";;',
            '    "MakeModel") inv_model="$inv_v";;',
            '    "State") inv_st="$inv_v";;',
            '    "Accepting") inv_acc="$inv_v";;',
            '    "Option") case "$inv_v" in "printer-is-shared true"|"printer-is-shared yes") inv_sh=true;; esac;;',
            '  esac',
            'done <<INVPRCONF',
            '$(cat /etc/cups/printers.conf 2>/dev/null)',
            'INVPRCONF',
            'inv_emit',
            // what an `add` may use: the backends (device URIs) and the models of THIS device, both root-only
            'inv_be=""; inv_beTotal=0',
            'if command -v lpinfo >/dev/null 2>&1; then',
            '  while read -r inv_bc inv_bu; do',
            '    [ -n "$inv_bu" ] || continue',
            '    inv_beTotal=$((inv_beTotal+1))',
            '    [ $inv_beTotal -gt ' + obj.PR_MAX_BACKENDS + ' ] && continue',
            '    inv_be="$inv_be,{\\"name\\":\\""$(inv_q "$inv_bu")"\\",\\"monitor\\":\\""$(inv_q "$inv_bc")"\\",\\"description\\":\\"\\",\\"kind\\":\\""$(inv_q "$inv_bc")"\\",\\"host\\":\\"\\",\\"number\\":0,\\"snmp\\":false,\\"queue\\":\\"\\",\\"url\\":\\"\\",\\"builtin\\":false}"',
            '  done <<INVPRBE',
            '$(lpinfo -v 2>/dev/null)',
            'INVPRBE',
            'fi',
            'inv_md=""; inv_mdTotal=0',
            'if command -v lpinfo >/dev/null 2>&1; then',
            '  while read -r inv_mk inv_rest; do',
            '    [ -n "$inv_mk" ] || continue',
            '    inv_mdTotal=$((inv_mdTotal+1))',
            '    [ $inv_mdTotal -gt ' + obj.PR_MAX_MODELS + ' ] && continue',
            '    inv_md="$inv_md,{\\"name\\":\\""$(inv_q "$inv_mk")"\\",\\"manufacturer\\":\\""$(inv_q "$inv_rest")"\\",\\"inf\\":\\"\\"}"',
            '  done <<INVPRMD',
            '$(lpinfo -m 2>/dev/null)',
            'INVPRMD',
            'fi',
            'inv_ansJson=$(printf \'{"printers":[%s],"ports":[%s],"drivers":[%s],"users":[],"spooler":"%s","spoolerStart":"%s","total":%s,"admin":%s,"runAs":"%s","results":[],"error":"%s","backendsTotal":%s,"modelsTotal":%s,"default":"%s"}\' "${inv_json#,}" "$inv_be" "$inv_md" "$(inv_q "$inv_spooler")" "$(inv_q "$inv_spoolstart")" "$inv_total" "$inv_admin" "$(inv_q "$inv_runas")" "$(inv_q "$inv_err")" "$inv_beTotal" "$inv_mdTotal" "$(inv_q "$inv_def")")',
            obj.wgAnswerSh(obj.PR_MARKER, 'inv_ansJson')
        ].join(String.fromCharCode(10));
    };

    /**
     * @brief Mutating Linux run: lpadmin (add, change, delete, share, unshare), lpoptions (the queue's own
     * option words), cupsenable/cupsdisable (the queue state). No configuration file is edited by hand, because
     * cupsd rewrites printers.conf and would drop an edit. Every target name and every argument is re-validated
     * HERE, and the write gate is `inv_must_write`, so a run without root still gets every structural refusal.
     * @param {Array<object>} ops - obj.prSanitizeOps output.
     * @returns {string} POSIX shell source.
     */
    obj.prBuildLinuxApplyScript = function (ops) {
        // one line per operation, tab separated: op, name, uri, model, info, location, options(|)
        var lines = (ops || []).map(function (o) {
            return [o.op, o.name || '', o.uri || '', o.model || '', o.info || '', o.location || '',
            (o.options == null ? '' : o.options.join('|'))].join(String.fromCharCode(31));
        }).join(String.fromCharCode(10));
        var opsB64 = Buffer.from(lines, 'utf8').toString('base64');
        return [
            'inv_opsb64="' + opsB64 + '"',
            'inv_res=""',
            'inv_q() { printf "%s" "$1" | tr -d \'\\\\"`\' | tr \'\\n\\r\\t\' \'   \' | cut -c1-300; }',
            'inv_admin=false; if [ "$(id -u)" = "0" ]; then inv_admin=true; fi',
            'inv_must_write() { if [ "$inv_admin" = "true" ]; then return 0; fi; inv_err="this agent runs without root rights - CUPS refuses every change of a queue, so nothing was attempted"; return 1; }',
            // the queue name is re-validated HERE: the server validated it, but a device must not trust a
            // server-side view of what is safe to hand to a command line
            'inv_safename() { case "$1" in */*|.*|\'\') return 1;; esac; printf "%s" "$1" | grep -Eq \'^[A-Za-z0-9._-]+$\' || return 1; return 0; }',
            'inv_safearg() { case "$1" in *\'"\'*|*"\'"*|*\'`\'*|*\'$\'*|*\'\\\'*|*\';\'*|*\'|\'*|*\'&\'*|*\'<\'*|*\'>\'*) return 1;; esac; [ -n "$1" ] || return 1; return 0; }',
            'inv_exists() { lpstat -p "$1" >/dev/null 2>&1; }',
            'inv_jobs() { lpstat -o "$1" 2>/dev/null | grep -c . ; }',
            'if ! command -v lpstat >/dev/null 2>&1 || ! command -v lpadmin >/dev/null 2>&1; then',
            '  inv_ansJson=$(printf \'{"printers":[],"ports":[],"drivers":[],"users":[],"spooler":"","spoolerStart":"","total":0,"admin":%s,"runAs":"","results":[],"error":"this device has no CUPS (lpstat/lpadmin not found) - nothing was changed"}\' "$inv_admin")',
            '  ' + obj.wgAnswerSh(obj.PR_MARKER, 'inv_ansJson'),
            '  exit 0',
            'fi',
            'inv_one() {',
            '  inv_op="$1"; inv_nm="$2"; inv_uri="$3"; inv_model="$4"; inv_info="$5"; inv_loc="$6"; inv_opts="$7"',
            '  inv_ok=false; inv_err=""; inv_note=""',
            '  if ! inv_safename "$inv_nm"; then inv_err="unusable queue name"',
            '  elif [ "$inv_op" = "add" ]; then',
            '    if inv_exists "$inv_nm"; then inv_err="a queue with that name already exists on this device"',
            '    elif ! inv_safearg "$inv_uri"; then inv_err="unusable device URI"',
            '    elif ! inv_safearg "$inv_model"; then inv_err="unusable driver/model name"',
            // every argument is its own argv element (the sc.exe lesson of the service engine): `set --` builds
            // the command, so no caller text is ever re-evaluated by a shell
            '    elif inv_must_write; then set -- -p "$inv_nm" -E -v "$inv_uri" -m "$inv_model"; if [ -n "$inv_info" ]; then set -- "$@" -i "$inv_info"; fi; if [ -n "$inv_loc" ]; then set -- "$@" -L "$inv_loc"; fi; if lpadmin "$@" >/dev/null 2>&1; then inv_ok=true; inv_note="created and enabled - it is not shared"; else inv_err="lpadmin refused the definition (an unknown driver name or an unreachable device URI)"; fi; fi',
            '  elif ! inv_exists "$inv_nm"; then inv_err="no such printer queue on this device - read the printers again"',
            '  elif [ "$inv_op" = "change" ]; then',
            '    if [ -n "$inv_uri" ] && ! inv_safearg "$inv_uri"; then inv_err="unusable device URI"',
            '    elif [ -n "$inv_model" ] && ! inv_safearg "$inv_model"; then inv_err="unusable driver/model name"',
            '    elif inv_must_write; then inv_cc=0; set -- -p "$inv_nm"; if [ -n "$inv_uri" ]; then set -- "$@" -v "$inv_uri"; inv_cc=$((inv_cc+1)); fi; if [ -n "$inv_model" ]; then set -- "$@" -m "$inv_model"; inv_cc=$((inv_cc+1)); fi; if [ -n "$inv_info" ]; then set -- "$@" -i "$inv_info"; inv_cc=$((inv_cc+1)); fi; if [ -n "$inv_loc" ]; then set -- "$@" -L "$inv_loc"; inv_cc=$((inv_cc+1)); fi; if [ "$inv_cc" -eq 0 ]; then inv_err="this change carries no field to write"; elif lpadmin "$@" >/dev/null 2>&1; then inv_ok=true; else inv_err="lpadmin refused the change"; fi; fi',
            '  elif [ "$inv_op" = "delete" ]; then',
            '    inv_jb=$(inv_jobs "$inv_nm")',
            '    if [ "${inv_jb:-0}" -gt 0 ]; then inv_err="this queue still has $inv_jb print job(s) - deleting it would destroy them"',
            '    elif inv_must_write; then inv_note="removed - to create it again, use the device URI and the driver this listing reported"; if lpadmin -x "$inv_nm" >/dev/null 2>&1; then inv_ok=true; else inv_err="lpadmin -x refused or failed"; fi; fi',
            '  elif [ "$inv_op" = "share" ] || [ "$inv_op" = "unshare" ]; then',
            '    inv_want=false; if [ "$inv_op" = "share" ]; then inv_want=true; fi',
            '    if inv_must_write; then if lpadmin -p "$inv_nm" -o printer-is-shared="$inv_want" >/dev/null 2>&1; then inv_ok=true; if [ "$inv_op" = "share" ]; then inv_note="shared - whether another machine may reach it also depends on the cupsd Listen/BrowseAddress settings and on the firewall"; else inv_note="no longer shared"; fi; else inv_err="lpadmin refused the change of the shared flag"; fi; fi',
            '  elif [ "$inv_op" = "config" ]; then',
            '    inv_bad=""; inv_ocount=0',
            '    set -- -p "$inv_nm"',
            '    inv_olist=$(printf "%s" "$inv_opts" | tr \'|\' \'\\n\')',
            '    while read -r inv_oo; do',
            '      [ -n "$inv_oo" ] || continue',
            '      case "$inv_oo" in *=*) ;; *) inv_bad="$inv_oo"; continue;; esac',
            '      if inv_safearg "$inv_oo"; then set -- "$@" -o "$inv_oo"; inv_ocount=$((inv_ocount+1)); else inv_bad="$inv_oo"; fi',
            '    done <<INVPROPT',
            '$inv_olist',
            'INVPROPT',
            '    if [ -n "$inv_bad" ]; then inv_err="unusable option word: $inv_bad"',
            '    elif [ "$inv_ocount" -eq 0 ]; then inv_err="this configuration carries no option to write"',
            '    elif inv_must_write; then if lpadmin "$@" >/dev/null 2>&1; then inv_ok=true; inv_note="written as the system default of this queue (/etc/cups/lpoptions) - the option words come from the queue\'s own driver"; else inv_err="lpadmin refused the option (a word this queue\'s driver does not know)"; fi; fi',
            '  elif [ "$inv_op" = "enable" ] || [ "$inv_op" = "disable" ]; then',
            '    if inv_must_write; then if [ "$inv_op" = "enable" ]; then if cupsenable "$inv_nm" >/dev/null 2>&1 && cupsaccept "$inv_nm" >/dev/null 2>&1; then inv_ok=true; else inv_err="cupsenable/cupsaccept refused or failed"; fi; else if cupsdisable "$inv_nm" >/dev/null 2>&1; then inv_ok=true; inv_note="the queue keeps the jobs it already has - they print again after an enable"; else inv_err="cupsdisable refused or failed"; fi; fi; fi',
            '  else inv_err="that operation exists only on Windows (a CUPS queue owns its device URI and its name is its identity)"',
            '  fi',
            '  inv_res="$inv_res,{\\"op\\":\\""$(inv_q "$inv_op")"\\",\\"target\\":\\""$(inv_q "$inv_nm")"\\",\\"ok\\":$inv_ok,\\"error\\":\\""$(inv_q "$inv_err")"\\",\\"note\\":\\""$(inv_q "$inv_note")"\\"}"',
            '}',
            'inv_dec=$(printf "%s" "$inv_opsb64" | base64 -d 2>/dev/null)',
            'inv_us=$(printf \'\\037\')',
            'while IFS="$inv_us" read -r inv_o1 inv_o2 inv_o3 inv_o4 inv_o5 inv_o6 inv_o7; do',
            '  [ -n "$inv_o1" ] || continue',
            '  inv_one "$inv_o1" "$inv_o2" "$inv_o3" "$inv_o4" "$inv_o5" "$inv_o6" "$inv_o7"',
            'done <<INVPRNEOF',
            '$inv_dec',
            'INVPRNEOF',
            'inv_ansJson=$(printf \'{"printers":[],"ports":[],"drivers":[],"users":[],"spooler":"","spoolerStart":"","total":0,"admin":%s,"runAs":"","results":[%s],"error":""}\' "$inv_admin" "${inv_res#,}")',
            obj.wgAnswerSh(obj.PR_MARKER, 'inv_ansJson')
        ].join(String.fromCharCode(10));
    };

    // ---- transport, storage, handlers ----

    /** @brief Append a line to the printer log (rotated ~5 MB). Records operations and outcomes - never a
     * device URI, a driver path, an SDDL or a comment, which can carry an address or an account name. */
    obj.prLog = function (line) {
        try {
            var dir = path.dirname(obj.prLogPath);
            if (!fs.existsSync(dir)) { fs.mkdirSync(dir, { recursive: true }); }
            try { if (fs.existsSync(obj.prLogPath) && (fs.statSync(obj.prLogPath).size > 5 * 1024 * 1024)) { fs.renameSync(obj.prLogPath, obj.prLogPath + '.old'); } } catch (e) { }
            fs.appendFileSync(obj.prLogPath, new Date().toISOString() + ' ' + String(line).replace(/\r?\n/g, ' ') + String.fromCharCode(10));
        } catch (e) { }
    };

    obj.prLoadResults = function () {
        obj.prResults = {};
        try {
            if (fs.existsSync(obj.prResultsPath)) {
                var d = JSON.parse(fs.readFileSync(obj.prResultsPath, 'utf8'));
                if (d && typeof d === 'object' && !Array.isArray(d)) { obj.prResults = d; }
            }
        } catch (e) { obj.prResults = {}; }
    };
    obj.prSaveResults = function () {
        try { fs.writeFileSync(obj.prResultsPath, JSON.stringify(obj.prResults, null, 2)); } catch (e) { }
    };

    /**
     * @brief Send a printer script to one online, idle node of a supported platform. One agent runs ONE
     * runcommands session at a time, so every pending map of this plugin is checked - including this one.
     * @param {string} nodeid - The node id.
     * @param {string} script - The generated script.
     * @param {string} platform - 'windows' | 'linux'.
     * @param {string} kind - 'list' | 'apply'.
     * @returns {object} { started } | { busy: true } | { error }.
     */
    obj.prDispatch = function (nodeid, script, platform, kind) {
        try {
            var ws = obj.meshServer.webserver;
            if (!obj.routeHookInstalled) { try { obj.installRouteHook(); } catch (e) { } }
            var agent = (ws != null && ws.wsagents != null) ? ws.wsagents[nodeid] : null;
            if ((agent == null) || (typeof agent.send !== 'function')) { return { error: 'offline' }; }
            if ((obj.prPending[nodeid] != null) || (obj.svcPending != null && obj.svcPending[nodeid] != null) ||
                (obj.staPending != null && obj.staPending[nodeid] != null) || (obj.tskPending != null && obj.tskPending[nodeid] != null) ||
                (obj.netPending != null && obj.netPending[nodeid] != null) || (obj.luPending != null && obj.luPending[nodeid] != null) ||
                (obj.syPending != null && obj.syPending[nodeid] != null) || (obj.licPending != null && obj.licPending[nodeid] != null) ||
                (obj.rbPending != null && obj.rbPending[nodeid] != null) || (obj.wuPending != null && obj.wuPending[nodeid] != null) ||
                (obj.devPending != null && obj.devPending[nodeid] != null) || (obj.wgPending != null && obj.wgPending[nodeid] != null) ||
                (obj.osPending != null && obj.osPending[nodeid] != null) || (obj.swPending != null && obj.swPending[nodeid] != null) ||
                (obj.shPending != null && obj.shPending[nodeid] != null) || (obj.gpPending != null && obj.gpPending[nodeid] != null) ||
                (obj.srPending != null && obj.srPending[nodeid] != null)) { return { busy: true }; }
            var sid = obj.PR_SESSION_PREFIX + obj.safeNodeDir(nodeid);
            var entry = { nodeid: nodeid, sid: sid, since: Date.now(), kind: kind || 'list', platform: platform };
            entry.timer = setTimeout(function () { obj.prTimeout(entry); }, obj.PR_TIMEOUT_MS);
            obj.prPending[nodeid] = entry;
            // v6.8.0 (issue #19): a run that only READS lowers its own process priority on the device.
            var low = obj.lowPriorityKind(entry.kind);
            var cmd = (platform === 'linux')
                ? { action: 'runcommands', type: 3, cmds: obj.osLinuxTransport(script, low), runAsUser: 0, reply: true, sessionid: sid, responseid: sid }
                : { action: 'runcommands', type: 1, cmds: obj.wgTransport(script, low), runAsUser: 0, reply: true, sessionid: sid, responseid: sid };
            try { agent.send(JSON.stringify(cmd)); }
            catch (ex) { clearTimeout(entry.timer); delete obj.prPending[nodeid]; return { error: 'send-failed: ' + ex.message }; }
            return { started: true, sid: sid };
        } catch (e) { return { error: e.message }; }
    };

    /** @brief True when a node currently has a printer run in flight. */
    obj.prIsBusy = function (nodeid) { return (nodeid != null) && (obj.prPending != null) && (obj.prPending[nodeid] != null); };

    /**
     * @brief Shape one stored answer into the bounded record this plugin keeps. `attention` is computed per
     * platform from the device's OWN words (Windows: a status that is not "Normal"; Linux: a queue that is
     * stopped or not accepting) - this file curates no status table.
     */
    obj.prShape = function (data, entry) {
        var s = function (v, n) { return String(v == null ? '' : v).substring(0, n); };
        var b = function (v) { return v === true; };
        var i = function (v) { var n = parseInt(v, 10); return isNaN(n) ? 0 : n; };
        var rec = { time: new Date().toISOString(), platform: s(entry.platform, 10) };
        if (data == null) {
            rec.error = 'unparsable';
            rec.printers = []; rec.ports = []; rec.drivers = []; rec.users = []; rec.results = [];
            rec.total = 0; rec.admin = false; rec.runAs = ''; rec.spooler = ''; rec.spoolerStart = '';
            return rec;
        }
        var nix = (rec.platform === 'linux');
        rec.printers = Array.isArray(data.printers) ? data.printers.slice(0, obj.PR_MAX_PRINTERS).map(function (x) {
            var st = s(x && x.status, 120);
            var att = nix ? (!(x && x.enabled !== false) || !(x && x.accepting !== false))
                : ((st !== '') && (st !== 'Normal'));
            return {
                name: s(x && x.name, 200), type: s(x && x.type, 20), scope: s(x && x.scope, 10), user: s(x && x.user, 60),
                driver: s(x && x.driver, 200), port: s(x && x.port, 300), shared: b(x && x.shared),
                shareName: s(x && x.shareName, 80), published: b(x && x.published), status: st,
                jobs: i(x && x.jobs), comment: s(x && x.comment, 300), location: s(x && x.location, 200),
                datatype: s(x && x.datatype, 40), printProcessor: s(x && x.printProcessor, 60),
                priority: i(x && x.priority), defaultPriority: i(x && x.defaultPriority),
                keepJobs: b(x && x.keepJobs), startTime: i(x && x.startTime), untilTime: i(x && x.untilTime),
                sddl: s(x && x.sddl, 300), duplex: s(x && x.duplex, 40), paper: s(x && x.paper, 40),
                color: b(x && x.color), collate: b(x && x.collate), cfgError: s(x && x.cfgError, 300),
                enabled: nix ? (x && x.enabled !== false) : undefined,
                accepting: nix ? (x && x.accepting !== false) : undefined,
                isDefault: nix ? b(x && x.isDefault) : undefined,
                attention: att
            };
        }) : [];
        rec.ports = Array.isArray(data.ports) ? data.ports.slice(0, obj.PR_MAX_PORTS).map(function (x) {
            return {
                name: s(x && x.name, 100), monitor: s(x && x.monitor, 60), description: s(x && x.description, 200),
                kind: s(x && x.kind, 20), host: s(x && x.host, 253), number: i(x && x.number),
                snmp: b(x && x.snmp), queue: s(x && x.queue, 128), url: s(x && x.url, 300),
                builtin: b(x && x.builtin)
            };
        }) : [];
        rec.drivers = Array.isArray(data.drivers) ? data.drivers.slice(0, obj.PR_MAX_DRIVERS).map(function (x) {
            return { name: s(x && x.name, 200), manufacturer: s(x && x.manufacturer, 120), inf: s(x && x.inf, 300) };
        }) : [];
        rec.users = Array.isArray(data.users) ? data.users.slice(0, obj.PR_MAX_USERS).map(function (x) {
            return {
                sid: s(x && x.sid, 60), defaultPrinter: s(x && (x.defaultPrinter != null ? x.defaultPrinter : x['default']), 300),
                connections: Array.isArray(x && x.connections) ? x.connections.slice(0, obj.PR_MAX_CONNS).map(function (c) {
                    return { server: s(c && c.server, 200), name: s(c && c.name, 120), provider: s(c && c.provider, 60) };
                }) : []
            };
        }) : [];
        rec.total = i(data.total);
        rec.spooler = s(data.spooler, 40);
        rec.spoolerStart = s(data.spoolerStart, 40);
        rec.admin = (data.admin === true);
        rec.runAs = s(data.runAs, 200);
        rec.backendsTotal = i(data.backendsTotal);
        rec.modelsTotal = i(data.modelsTotal);
        rec.defaultPrinter = s(data['default'], 300);
        rec.results = Array.isArray(data.results) ? data.results.slice(0, obj.PR_MAX_RESULTS).map(function (r) {
            return { op: s(r && r.op, 20), target: s(r && r.target, 200), ok: b(r && r.ok), error: s(r && r.error, 300), note: s(r && r.note, 400) };
        }) : [];
        if (data.error) { rec.error = s(data.error, 300); }
        return rec;
    };

    /** @brief Answer of a printer session (consumed by lib/collector.js). */
    obj.prHandleResponse = function (nodeid, command) {
        var entry = obj.prPending[nodeid];
        if (entry == null) { return; }
        if (entry.timer) { clearTimeout(entry.timer); }
        delete obj.prPending[nodeid];
        var text = (typeof command.result === 'string') ? command.result : JSON.stringify(command.result || '');
        var data = obj.wgPayloadFromTextB64(text, obj.PR_MARKER);
        if ((data == null) && (typeof entry.cbuf === 'string')) { data = obj.wgPayloadFromTextB64(entry.cbuf, obj.PR_MARKER); }
        var rec = obj.prShape((data == null) ? null : data, entry);
        if (data == null) { rec.error = (text.indexOf(obj.PR_MARKER) >= 0) ? 'unparsable' : 'no-marker'; }
        var okCount = rec.results.filter(function (x) { return x.ok; }).length;
        // an APPLY run answers no listing - it must not wipe the last one (same rule as every other engine)
        var prev = obj.prResults[obj.safeNodeDir(nodeid)];
        if (entry.kind === 'list') {
            rec.listTime = rec.time;
        } else if (prev) {
            rec.printers = prev.printers || []; rec.ports = prev.ports || []; rec.drivers = prev.drivers || [];
            rec.users = prev.users || []; rec.total = prev.total || 0; rec.spooler = prev.spooler || '';
            rec.spoolerStart = prev.spoolerStart || ''; rec.admin = (prev.admin === true); rec.runAs = prev.runAs || '';
            rec.backendsTotal = prev.backendsTotal || 0; rec.modelsTotal = prev.modelsTotal || 0;
            rec.defaultPrinter = prev.defaultPrinter || '';
            rec.listTime = prev.listTime || prev.time;
        } else {
            rec.listTime = '';
        }
        obj.prResults[obj.safeNodeDir(nodeid)] = rec;
        obj.prSaveResults();
        obj.prLog(nodeid + ' - ' + (entry.kind || 'list') + ': ' + rec.printers.length + ' printer(s) of ' + rec.total +
            ', ' + rec.ports.length + ' port(s), ' + rec.drivers.length + ' driver(s), ' +
            okCount + '/' + rec.results.length + ' operation(s) ok' + (rec.error ? (' error=' + rec.error) : ''));
        obj.wgRaiseNodeEvent(nodeid, 'Printers: ' + (entry.kind === 'list'
            ? (rec.printers.length + ' printer(s) listed.')
            : (okCount + ' of ' + rec.results.length + ' operation(s) succeeded.')));
    };

    /** @brief Watchdog for a printer session that never answered. */
    obj.prTimeout = function (entry) {
        if ((entry == null) || (obj.prPending[entry.nodeid] !== entry)) { return; }
        delete obj.prPending[entry.nodeid];
        var rec = { time: new Date().toISOString(), platform: String(entry.platform || ''), printers: [], ports: [],
            drivers: [], users: [], results: [], total: 0, spooler: '', spoolerStart: '', admin: false,
            runAs: '', error: 'timeout' };
        // a watchdog answers no listing - it keeps the last one (the same rule as an apply run) and says it timed out
        var prev = obj.prResults[obj.safeNodeDir(entry.nodeid)];
        if (prev) {
            rec.printers = prev.printers || []; rec.ports = prev.ports || []; rec.drivers = prev.drivers || [];
            rec.users = prev.users || []; rec.total = prev.total || 0; rec.spooler = prev.spooler || '';
            rec.spoolerStart = prev.spoolerStart || ''; rec.admin = (prev.admin === true); rec.runAs = prev.runAs || '';
            rec.backendsTotal = prev.backendsTotal || 0; rec.modelsTotal = prev.modelsTotal || 0;
            rec.defaultPrinter = prev.defaultPrinter || ''; rec.listTime = prev.listTime || prev.time || '';
        }
        obj.prResults[obj.safeNodeDir(entry.nodeid)] = rec;
        obj.prSaveResults();
        obj.prLog(entry.nodeid + ' - no answer within the timeout');
    };

    /** @brief The platform a printer run may target: windows or linux, nothing else. */
    obj.prPlatformOf = function (node) {
        var p = '';
        try { p = obj.osPlatformOf(node); } catch (e) { p = ''; }
        return (p === 'windows' || p === 'linux') ? p : '';
    };

    /** @brief POST pr_list: dispatch the read-only listing on one device. */
    obj.prListHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            var pf = obj.prPlatformOf(docs[0]);
            if (!pf) { return send({ error: 'Printers are managed on Windows and Linux devices.' }); }
            var script = (pf === 'linux') ? obj.prBuildLinuxListScript() : obj.prBuildWinListScript();
            var r = obj.prDispatch(nodeid, script, pf, 'list');
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: 'Another task is running on this device - try again later.' }); }
            obj.prLog(nodeid + ' - list dispatched by ' + ((user && user.name) || '?'));
            send({ started: true });
        });
    };

    /**
     * @brief POST pr_apply: run a validated DATA-ONLY operation list on ONE device. The typed device name is
     * required for every operation that destroys a definition, breaks the clients that use it, exposes the queue
     * or stops printing, and is re-checked here, so a bypassed browser prompt is still refused.
     */
    obj.prApplyHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var rawOps = body.ops;
        if (typeof rawOps === 'string') { try { rawOps = JSON.parse(rawOps); } catch (e) { return send({ error: 'The operation list is not valid JSON.' }); } }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            var node = docs[0];
            var pf = obj.prPlatformOf(node);
            if (!pf) { return send({ error: 'Printers are managed on Windows and Linux devices.' }); }
            var ops = obj.prSanitizeOps(rawOps, pf);
            if (ops == null) {
                return send({ error: 'The operation list is unusable - nothing was sent to the device. On Windows: add, change, rename, delete, share, unshare, add a port, delete a port and change the print configuration. On Linux (CUPS): add, change, delete, share, unshare, set queue options and enable or disable a queue - no rename there (a queue name is its identity) and no port object (a queue owns its device URI). A driver is never installed, and a connection to another machine\'s share is never changed.' });
            }
            // the typed device name for everything that destroys or exposes something
            var needsConfirm = ops.some(function (o) { return obj.prNeedsConfirm(o.op); });
            if (needsConfirm) {
                var want = String((typeof node.name === 'string' && node.name.trim() !== '') ? node.name.trim() : (node.rname || node.name || ''));
                var got = String(body.confirm || '').trim();
                if (got.toLowerCase() !== String(want).toLowerCase()) {
                    return send({ error: 'Confirmation does not match the device name - nothing was sent to the device.' });
                }
            }
            var unknown = obj.prUnknownTarget(nodeid, ops);
            if (unknown !== '') { return send({ error: unknown.charAt(0).toUpperCase() + unknown.substring(1) + '.' }); }
            var prot = obj.prProtectedTarget(nodeid, ops);
            if (prot !== '') { return send({ error: prot.charAt(0).toUpperCase() + prot.substring(1) + '.' }); }
            var script = (pf === 'linux') ? obj.prBuildLinuxApplyScript(ops) : obj.prBuildWinApplyScript(ops);
            var r = obj.prDispatch(nodeid, script, pf, 'apply');
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: 'Another task is running on this device - try again later.' }); }
            // the log names the operation and the printer - never a device URI, a driver path, an SDDL or a
            // comment, which can carry an address or an account name
            obj.prLog(nodeid + ' - apply dispatched by ' + ((user && user.name) || '?') +
                (needsConfirm ? ' (device name confirmed)' : '') + ': ' +
                ops.map(function (o) { return o.op + ' ' + o.name; }).join(','));
            send({ started: true, ops: ops.length });
        });
    };

    /** @brief POST pr_get: the STORED listing of one device - no device traffic. */
    obj.prGetHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var nodeid = String((req.body || {}).nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var e = obj.prResults[obj.safeNodeDir(nodeid)] || null;
        var p = obj.prPending[nodeid];
        send({
            nodeId: nodeid, data: e, pending: p ? { since: p.since, kind: p.kind || '' } : null,
            ops: (e && e.platform === 'linux') ? obj.PR_LINUX_OPS : obj.PR_WIN_OPS,
            duplex: obj.PR_DUPLEX, portKinds: obj.PR_PORT_KINDS, builtinPorts: obj.PR_BUILTIN_PORTS
        });
    };

    /** @brief POST pr_status: every supported device with the counts of its stored listing. */
    obj.prStatusHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        try {
            obj.db.GetAllType('mesh', function (merr, meshes) {
                var meshNames = {};
                if (!merr && meshes) { for (var mi = 0; mi < meshes.length; mi++) { var mm = meshes[mi]; if (mm && mm._id && mm.deleted == null) { meshNames[mm._id] = mm.name || mm._id; } } }
                obj.db.GetAllType('node', function (nerr, nodes) {
                    var ws = obj.meshServer.webserver, devices = [];
                    if (!nerr && nodes) {
                        for (var i = 0; i < nodes.length && devices.length < 2000; i++) {
                            var nd = nodes[i];
                            if ((nd == null) || (nd._id == null) || (nd.deleted != null)) { continue; }
                            var pf = obj.prPlatformOf(nd);
                            if (!pf) { continue; }
                            var e = obj.prResults[obj.safeNodeDir(nd._id)];
                            var machine = 0, shared = 0, att = 0, jobs = 0, conns = 0;
                            if (e && Array.isArray(e.printers)) {
                                for (var k = 0; k < e.printers.length; k++) {
                                    var pr = e.printers[k];
                                    if (String(pr.scope || '') === 'machine') { machine++; } else { conns++; }
                                    if (pr.shared === true) { shared++; }
                                    if (pr.attention === true) { att++; }
                                    jobs += (parseInt(pr.jobs, 10) || 0);
                                }
                            }
                            devices.push({
                                id: nd._id, host: obj.getHostName(nd), given: (typeof nd.name === 'string') ? nd.name.trim() : '',
                                group: meshNames[nd.meshid] || nd.meshid || '', os: String(nd.osdesc || '').substring(0, 120), platform: pf,
                                online: (ws != null && ws.wsagents != null && ws.wsagents[nd._id] != null),
                                last: e ? {
                                    time: e.time, listTime: e.listTime || e.time, printers: (e.printers || []).length,
                                    machine: machine, connections: conns, total: e.total || 0, shared: shared,
                                    attention: att, jobs: jobs, ports: (e.ports || []).length,
                                    drivers: (e.drivers || []).length, spooler: e.spooler || '',
                                    admin: (e.admin === true), runAs: e.runAs || '',
                                    ops: (e.results || []).length, error: e.error || ''
                                } : null,
                                pending: obj.prPending[nd._id] ? { since: obj.prPending[nd._id].since, kind: obj.prPending[nd._id].kind || '' } : null
                            });
                        }
                    }
                    send({ devices: devices, running: Object.keys(obj.prPending || {}).length > 0 });
                });
            });
        } catch (e) { send({ error: e.message }); }
    };

    /**
     * @brief The node ids of a bulk request, validated one by one (a comma separated list of DEVICE ids - not
     * obj.parseMeshIds, which parses locations).
     * @param {*} v - The raw nodeIds field.
     * @returns {Array<string>}
     */
    obj.prBulkNodeIds = function (v) {
        var out = [];
        String(v == null ? '' : v).split(',').forEach(function (x) {
            var id = String(x || '').trim();
            if (!/^node\/[^:]{1,100}$/.test(id)) { return; }
            if (out.indexOf(id) < 0) { out.push(id); }
        });
        return out;
    };

    /**
     * @brief The shared body of a bulk run: ONE definition to every selected online device of a supported
     * platform, one run each. Offline, unsupported and busy devices are reported in `skipped` with a reason and
     * are never queued. The platform is per device, so the definition is validated again for each one - a
     * Linux-only operation on a Windows device is refused THERE, with that device's reason.
     */
    obj.prBulkRun = function (nodeIds, rawOp, kind, done) {
        var ids = (nodeIds || []).slice(0, obj.PR_MAX_BULK + 1);
        if (ids.length < 1) { return done({ error: 'No usable device was selected.' }); }
        if (ids.length > obj.PR_MAX_BULK) { return done({ error: 'At most ' + obj.PR_MAX_BULK + ' devices per bulk run.' }); }
        obj.db.GetAllType('node', function (err, nodes) {
            var byId = {};
            if (!err && nodes) { for (var k = 0; k < nodes.length; k++) { if (nodes[k] && nodes[k]._id) { byId[nodes[k]._id] = nodes[k]; } } }
            var started = [], skipped = [];
            for (var j = 0; j < ids.length; j++) {
                var nd = byId[ids[j]];
                if ((nd == null) || (nd.deleted != null)) { skipped.push({ node: ids[j], reason: 'unknown device' }); continue; }
                var pf = obj.prPlatformOf(nd);
                if (!pf) { skipped.push({ node: ids[j], reason: 'not a Windows or Linux device' }); continue; }
                var op = obj.prSanitizeOp(rawOp, pf);
                if (op == null) {
                    skipped.push({
                        node: ids[j], reason: (pf === 'linux'
                            ? 'this definition is unusable on Linux - a queue needs a device URI and a driver/model, and rename, addport and delport do not exist there'
                            : 'this definition is unusable on Windows - a printer needs an installed driver and a port, and enable/disable do not exist there')
                    });
                    continue;
                }
                var prot = obj.prProtectedTarget(ids[j], [op]);
                if (prot !== '') { skipped.push({ node: ids[j], reason: prot }); continue; }
                var script = (pf === 'linux') ? obj.prBuildLinuxApplyScript([op]) : obj.prBuildWinApplyScript([op]);
                var r = obj.prDispatch(ids[j], script, pf, kind);
                if (r.error) { skipped.push({ node: ids[j], reason: (r.error === 'offline') ? 'offline' : r.error }); continue; }
                if (r.busy) { skipped.push({ node: ids[j], reason: 'busy with another task' }); continue; }
                started.push(ids[j]);
            }
            done({ started: started.length, devices: started, skipped: skipped });
        });
    };

    /**
     * @brief POST pr_bulk_apply: write ONE printer definition to every selected device, one run per device - the
     * issue's "or in bulk", in the shape the group-policy and restriction engines established: a single
     * definition, an explicit acknowledgement naming the device count, one result per device, and every device
     * still running its own guards. A bulk run never carries a LIST of definitions, so one wrong line cannot
     * reach a whole fleet at once. Deleting, renaming and deleting a port are deliberately NOT bulk-capable: a
     * printer name or a port means something different on every machine, and a removal is one device's decision.
     */
    obj.prBulkApplyHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        if (String(body.riskAck || '') !== 'true') {
            return send({ error: 'A bulk change to what devices print through needs an explicit acknowledgement - it is applied to every selected device.' });
        }
        // the definition travels as JSON TEXT, exactly like the `ops` list of a per-device run does (the panel
        // posts urlencoded form fields)
        var rawOp = body.op;
        if (typeof rawOp === 'string') { try { rawOp = JSON.parse(rawOp); } catch (e) { rawOp = null; } }
        if ((rawOp == null) || (typeof rawOp !== 'object')) { return send({ error: 'This printer definition is not valid JSON - nothing was sent to any device.' }); }
        var opName = String(rawOp.op || '');
        if (obj.PR_BULK_OPS.indexOf(opName) < 0) {
            return send({ error: 'Only ' + obj.PR_BULK_OPS.join(', ') + ' can be run on many devices - a removal or a rename is one device\'s decision, because a name means something different on every machine.' });
        }
        // validated once against BOTH platforms so the acknowledgement names a definition that is usable
        // somewhere; per device it is validated again, with that device's platform
        var win = obj.prSanitizeOp(rawOp, 'windows');
        var nix = obj.prSanitizeOp(rawOp, 'linux');
        if ((win == null) && (nix == null)) {
            return send({ error: 'This printer definition is unusable on both platforms - nothing was sent to any device. An add needs a name plus, on Windows, an installed driver and a port, and on Linux, a device URI and a driver.' });
        }
        obj.prBulkRun(obj.prBulkNodeIds(body.nodeIds), rawOp, 'apply', function (r) {
            if (r.error) { return send({ error: r.error }); }
            obj.prLog('bulk apply dispatched by ' + ((user && user.name) || '?') + ': ' + opName + ' on ' + r.started +
                ' device(s), ' + (r.skipped || []).length + ' skipped');
            send({ started: r.started, devices: r.devices, skipped: r.skipped, background: true, op: opName });
        });
    };
};
