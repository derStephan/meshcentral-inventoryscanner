/**
 * @file lib/netsettings.js
 * @brief Local network configuration of managed devices (issue #12, v5.9.0): read the adapters, their
 * IP addresses, gateways, DNS servers and static routes plus the stored WLAN profiles of a device, and
 * change them - DNS servers, static IP or back to DHCP, add/remove a static route, add/connect/delete a
 * stored WLAN profile.
 *
 * This engine can cut the very connection the agent is reachable over, so it is the hardest gated one:
 *  - Listing is read-only and separate from applying; the panel always lists before it can change.
 *  - Every run is per device and explicit. There is no switch, no interval and no sweep: a run exists only
 *    because an administrator pressed a button for a device that was selected in the device list.
 *  - Anything that can break connectivity (static IP, back to DHCP, deleting a route, deleting a WLAN
 *    profile, adding one that auto-connects) needs the DEVICE NAME TYPED (same rule as PC reset / force
 *    restart / profile deletion) and, for the address and route operations, an explicit risk acknowledgement.
 *  - The device re-checks the dangerous case itself: it refuses to change the addresses of the interface
 *    that carries the default route, or to delete the default route, unless the acknowledgement travelled
 *    with the run - a stale server-side view must not be able to orphan a machine.
 *  - A WLAN passphrase is a secret: it is compared twice server-side, embedded base64 in the one-shot
 *    script, never stored, never logged and never returned. A run that carries one writes NO transcript on
 *    the device (the transcript would contain the script and therefore the key), and the profile XML is
 *    written into a folder only SYSTEM and Administrators can read, used once and deleted.
 *  - Stored WLAN profiles are read from the Wlansvc registry XML, never from an export: `netsh wlan
 *    export` writes the passphrase in clear text, and `show profile ... key=clear` prints it. Neither
 *    appears anywhere in this module (asserted by the test suite).
 *
 * Transport is the shared one: Windows runcommands type 1 via obj.wgTransport, Linux type 3 via
 * obj.osLinuxTransport, sessions `invscanner-net-<node>` on the routeAgentCommand hook, marker @@INVNET@@.
 * A node with a network run in flight is skipped by every other pump and refuses every other dispatch.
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
    /** @brief marker of the one-line JSON answer of a network script. */
    obj.NET_MARKER = '@@INVNET@@';

    /** @brief session/responseid prefix of a network command. */
    obj.NET_SESSION_PREFIX = 'invscanner-net-';

    /** @type {number} an address change can make the device re-handshake; give it room. */
    obj.NET_TIMEOUT_MS = 6 * 60 * 1000;

    /** @type {number} caps so one request can neither build a giant script nor return a giant answer. */
    obj.NET_MAX_OPS = 20;
    obj.NET_MAX_ADAPTERS = 50;
    obj.NET_MAX_ADDRESSES = 200;
    obj.NET_MAX_ROUTES = 200;
    obj.NET_MAX_DNS = 50;
    obj.NET_MAX_WIFI = 100;
    obj.NET_MAX_DNS_SERVERS = 4;

    /** @brief the operations this engine knows, and which of them can break connectivity. */
    obj.NET_OPS = ['list', 'setdns', 'setip', 'setdhcp', 'addroute', 'delroute', 'addwifi', 'delwifi', 'connectwifi', 'disconnectwifi'];
    obj.NET_RISKY_OPS = ['setip', 'setdhcp', 'addroute', 'delroute', 'delwifi', 'addwifi'];
    obj.NET_ACK_OPS = ['setip', 'setdhcp', 'addroute', 'delroute', 'addwifi'];

    /** @brief WLAN authentication / encryption vocabularies (the values the profile XML accepts). */
    obj.NET_WIFI_AUTH = ['open', 'WPA2PSK', 'WPA3SAE', 'WPA2PSKWPA3SAE'];
    obj.NET_WIFI_CIPHER = ['none', 'AES', 'TKIP'];

    /** @type {Object<string, object>} nodeid -> live { sid, since, timer, kind }. */
    obj.netPending = {};
    /** @type {Object<string, object>} safeNodeDir -> last stored answer (network-settings.json). */
    obj.netResults = {};

    // ---- validation (the browser can only ever send DATA, never command text) ----

    /**
     * @brief Validate an interface name. Windows reports localized aliases ("Bluetooth-Netzwerkverbindung"),
     * Linux names like eth0/wlan0/enp3s0 - both charsets are deliberately narrow because the value travels
     * into a generated script and into cmdlet parameters.
     * @param {string} v - Interface alias (Windows) or interface/connection name (Linux).
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {boolean}
     */
    obj.netValidIface = function (v, platform) {
        var s = String(v || '');
        if (s.length < 1 || s.length > 64) { return false; }
        // A name is DATA, never script text: it travels inside the base64 operation blob and is used as a
        // quoted variable on the device. What must be impossible is breaking out of that quoting or out of
        // the tab-separated Linux encoding - so control characters and the shell/PowerShell metacharacters
        // are refused, while a REAL alias stays usable: Windows localizes them ("Bluetooth-Netzwerkverbindung")
        // and hands out names with a star ("Local Area Connection* 1").
        if (/[\u0000-\u001f\u007f"'`\\|;$&<>]/.test(s)) { return false; }
        if (platform === "linux") { return /^[A-Za-z0-9._@:+*-]{1,64}$/.test(s); }
        return /[A-Za-z0-9]/.test(s);
    };

    /** @brief A dotted-quad IPv4 address, no leading zeros, no embedded text. */
    obj.netValidIpv4 = function (v) {
        var s = String(v || '');
        if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) { return false; }
        var p = s.split('.');
        for (var i = 0; i < 4; i++) {
            if (p[i].length > 1 && p[i].charAt(0) === '0') { return false; }
            if (parseInt(p[i], 10) > 255) { return false; }
        }
        return true;
    };

    /** @brief A colon-hex IPv6 address, compressed form allowed (no zone id, no embedded IPv4). */
    obj.netValidIpv6 = function (v) {
        var s = String(v || '');
        if (s.indexOf(':') < 0 || s.length > 45) { return false; }
        var groups = function (part, max) {
            if (part === '') { return 0; }
            var g = part.split(':');
            if (g.length > max) { return -1; }
            for (var i = 0; i < g.length; i++) { if (!/^[0-9A-Fa-f]{1,4}$/.test(g[i])) { return -1; } }
            return g.length;
        };
        var halves = s.split('::');
        if (halves.length > 2) { return false; }
        if (halves.length === 2) {
            var a = groups(halves[0], 7), b = groups(halves[1], 7);
            return (a >= 0) && (b >= 0) && ((a + b) <= 7);
        }
        return groups(s, 8) === 8;
    };

    /** @brief True for any address this engine accepts. */
    obj.netValidIp = function (v) { return obj.netValidIpv4(v) || obj.netValidIpv6(v); };

    /** @brief A prefix length that fits the address family of ip. */
    obj.netValidPrefix = function (ip, prefix) {
        var p = parseInt(prefix, 10);
        if (isNaN(p) || String(p) !== String(prefix)) { return false; }
        return obj.netValidIpv4(ip) ? (p >= 0 && p <= 32) : (p >= 0 && p <= 128);
    };

    /** @brief An SSID or profile name: 1..32 characters, no control characters, nothing XML- or shell-active. */
    obj.netValidName = function (v) {
        var s = String(v || '');
        if (s.length < 1 || s.length > 32) { return false; }
        return !/[\x00-\x1f"'<>&`\\|;$]/.test(s);
    };

    /** @brief A WLAN passphrase: the WPA2-PSK range, printable ASCII only (it lands in a profile XML). */
    obj.netValidWifiKey = function (v) {
        var s = String(v == null ? '' : v);
        return (s.length >= 8) && (s.length <= 63) && !/[^\x20-\x7e]/.test(s) && !/[<>&"']/.test(s);
    };

    /** @brief True when this operation can break the device's own connectivity. */
    obj.netOpIsRisky = function (op) { return obj.NET_RISKY_OPS.indexOf(op) >= 0; };

    /** @brief True when this operation additionally needs the explicit risk acknowledgement. */
    obj.netOpNeedsAck = function (op) { return obj.NET_ACK_OPS.indexOf(op) >= 0; };

    /**
     * @brief Validate and normalize one operation object from a request. Returns a clean op or null.
     * @param {object} r - The raw operation.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {object|null}
     */
    obj.netSanitizeOp = function (r, platform) {
        if (!r || typeof r !== 'object') { return null; }
        var op = String(r.op || '');
        if (obj.NET_OPS.indexOf(op) < 0 || op === 'list') { return null; }
        var iface = String(r.iface || '').substring(0, 64);

        if (op === 'setdns') {
            if (!obj.netValidIface(iface, platform)) { return null; }
            var raw = Array.isArray(r.servers) ? r.servers : String(r.servers || '').split(/[\s,;]+/);
            var out = [];
            for (var i = 0; i < raw.length && out.length < obj.NET_MAX_DNS_SERVERS; i++) {
                var one = String(raw[i] || '').trim();
                if (!one) { continue; }
                if (!obj.netValidIp(one)) { return null; }
                if (out.indexOf(one) < 0) { out.push(one); }
            }
            // an empty list is allowed and means "back to automatic / reset"
            return { op: 'setdns', iface: iface, servers: out };
        }
        if (op === 'setip') {
            if (!obj.netValidIface(iface, platform)) { return null; }
            var ip = String(r.ip || '').substring(0, 45);
            var gw = String(r.gateway || '').substring(0, 45);
            if (!obj.netValidIp(ip)) { return null; }
            if (!obj.netValidPrefix(ip, r.prefix)) { return null; }
            if (gw && !obj.netValidIp(gw)) { return null; }
            return { op: 'setip', iface: iface, ip: ip, prefix: parseInt(r.prefix, 10), gateway: gw };
        }
        if (op === 'setdhcp') {
            if (!obj.netValidIface(iface, platform)) { return null; }
            return { op: 'setdhcp', iface: iface };
        }
        if (op === 'addroute' || op === 'delroute') {
            var dest = String(r.dest || '').substring(0, 45);
            var nh = String(r.nextHop || '').substring(0, 45);
            if (!obj.netValidIp(dest)) { return null; }
            if (!obj.netValidPrefix(dest, r.prefixLen)) { return null; }
            if (!obj.netValidIp(nh)) { return null; }
            if (iface && !obj.netValidIface(iface, platform)) { return null; }
            var o = { op: op, dest: dest, prefixLen: parseInt(r.prefixLen, 10), nextHop: nh };
            if (iface) { o.iface = iface; }
            if (op === 'addroute') {
                var m = parseInt(r.metric, 10);
                if (!isNaN(m) && m >= 0 && m <= 9999) { o.metric = m; }
            }
            return o;
        }
        if (op === 'addwifi') {
            var nm = String(r.name || '').substring(0, 32);
            var ssid = String(r.ssid || nm).substring(0, 32);
            if (!obj.netValidName(nm) || !obj.netValidName(ssid)) { return null; }
            var auth = String(r.auth || 'WPA2PSK');
            var cipher = String(r.cipher || 'AES');
            if (obj.NET_WIFI_AUTH.indexOf(auth) < 0 || obj.NET_WIFI_CIPHER.indexOf(cipher) < 0) { return null; }
            if ((auth === 'open') !== (cipher === 'none')) { return null; }
            var w = { op: 'addwifi', name: nm, ssid: ssid, auth: auth, cipher: cipher, autoConnect: (r.autoConnect !== false) };
            var key = String(r.key == null ? '' : r.key);
            if (key !== '') {
                if (!obj.netValidWifiKey(key)) { return null; }
                w.hasKey = true;   // the key itself never leaves this function - see netWifiKeyOf
            }
            return w;
        }
        if (op === 'delwifi' || op === 'connectwifi' || op === 'disconnectwifi') {
            var wn = String(r.name || '').substring(0, 32);
            if (!obj.netValidName(wn)) { return null; }
            return { op: op, name: wn };
        }
        return null;
    };

    /**
     * @brief Validate a whole operation list. Refuses the ENTIRE list when one op is unusable - a half
     * applied network change is worse to explain than a refused one.
     * @param {Array<object>} ops - Raw operations.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {Array<object>|null}
     */
    obj.netSanitizeOps = function (ops, platform) {
        if (!Array.isArray(ops) || ops.length === 0 || ops.length > obj.NET_MAX_OPS) { return null; }
        var out = [], wifiAdds = 0;
        for (var i = 0; i < ops.length; i++) {
            var c = obj.netSanitizeOp(ops[i], platform);
            if (c == null) { return null; }
            if (c.op === 'addwifi') { wifiAdds++; }
            out.push(c);
        }
        // ONE profile per run: the XML is written to a single file on the device, and two profiles in one
        // run would make a partial failure hard to explain. The panel sends one at a time anyway.
        if (wifiAdds > 1) { return null; }
        return out;
    };

    /**
     * @brief The WLAN passphrase of an apply run, validated once. It is returned to the caller ONLY to be
     * embedded base64 in the one-shot script; it is never stored, logged or answered. Whether a key is
     * NEEDED is derived from the operations (a secured addwifi), never from a `key` field of the request:
     * the panel deliberately keeps the secret out of the operation list.
     * @param {object} body - The request body.
     * @param {Array<object>} ops - The sanitized operations.
     * @returns {object} { ok: true, key: string } or { ok: false, error: string }.
     */
    obj.netWifiKeyOf = function (body, ops) {
        var k1 = String((body || {}).wifiKey == null ? '' : (body || {}).wifiKey);
        var k2 = String((body || {}).wifiKey2 == null ? '' : (body || {}).wifiKey2);
        // A secret that was SENT is always validated - even when no operation asked for one. Trusting the
        // request's own field to decide that would let a mismatching pair through unnoticed.
        if (k1 !== '' || k2 !== '') {
            if (k1 !== k2) { return { ok: false, error: 'The two WLAN passphrase fields do not match.' }; }
            if (!obj.netValidWifiKey(k1)) { return { ok: false, error: 'A WLAN passphrase must be 8 to 63 printable ASCII characters.' }; }
        }
        var needsKey = (ops || []).some(function (o) { return o.op === 'addwifi' && o.auth !== 'open'; });
        if (needsKey && k1 === '') { return { ok: false, error: 'A secured WLAN profile needs its passphrase (typed twice).' }; }
        if (!needsKey && k1 !== '') { return { ok: false, error: 'This run adds no secured profile - send no passphrase.' }; }
        return { ok: true, key: k1 };
    };

    /** @brief Escape the few characters that are special inside a WLAN profile XML text node. */
    obj.netXmlText = function (v) {
        return String(v == null ? '' : v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&apos;');
    };

    /**
     * @brief Build a WLAN profile XML (the schema `netsh wlan add profile` accepts). Built server-side from
     * validated fields only, and it deliberately carries NO keyMaterial when no passphrase was given - an
     * open profile stays open instead of silently becoming an empty-key one.
     * @param {object} op - A sanitized addwifi operation.
     * @param {string} key - The passphrase ('' for an open profile).
     * @returns {string} XML text.
     */
    obj.netWifiProfileXml = function (op, key) {
        var sec = '';
        if (op.auth !== 'open') {
            sec = '<MSMPSK>' + (String(key || '') === '' ? '<protected>false</protected>' : '<protected>true</protected><keyMaterial>' + obj.netXmlText(key) + '</keyMaterial>') + '</MSMPSK>';
        }
        return '<?xml version="1.0"?>' +
            '<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">' +
            '<name>' + obj.netXmlText(op.name) + '</name>' +
            '<SSIDConfig><SSID><name>' + obj.netXmlText(op.ssid) + '</name></SSID><nonBroadcast>false</nonBroadcast></SSIDConfig>' +
            '<connectionType>ESS</connectionType>' +
            '<connectionMode>' + (op.autoConnect === false ? 'manual' : 'auto') + '</connectionMode>' +
            '<autoSwitch>false</autoSwitch>' +
            '<MSMPSK>' +
            '<securityMode>' + (op.auth === 'open' ? 'open' : 'WPA2PSK') + '</securityMode>' +
            (op.auth === 'open' ? '' : '<encryption>' + (op.cipher === 'TKIP' ? 'TKIP' : 'AES') + '</encryption>') +
            sec +
            '</MSMPSK>' +
            '</WLANProfile>';
    };

    // ---- generated device scripts ----

    /**
     * @brief Read-only Windows listing: adapters with their DHCP state and which one carries the default
     * route, every IP address with its prefix, the DNS servers per interface, the routing table and the
     * stored WLAN profiles. Profiles are read from the Wlansvc registry XML with a regex that extracts the
     * four configuration tags only - the passphrase element is never touched, and no profile is exported.
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.netBuildWinListScript = function () {
        return [
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ adapters = @(); addresses = @(); routes = @(); dns = @(); wifis = @(); results = @(); error = '' }",
            "$invDefIf = -1",
            "try { $invDr = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Sort-Object RouteMetric | Select-Object -First 1; if ($invDr) { $invDefIf = [int]$invDr.ifIndex } } catch { }",
            "try { foreach ($invA in (Get-NetAdapter)) { if ([string]$invA.Status -eq 'Not Present') { continue }; if ([string]$invA.Name -like 'Loopback Pseudo-Interface*') { continue }; $invOut.adapters += @{ name = [string]$invA.Name; desc = [string]$invA.InterfaceDescription; status = [string]$invA.Status; mac = [string]$invA.MacAddress; speed = [string]$invA.LinkSpeed; ifIndex = [int]$invA.ifIndex; dhcp = $false; isDefault = ([int]$invA.ifIndex -eq $invDefIf) } } } catch { $invOut.error = 'adapter list failed' }",
            "try { foreach ($invC in (Get-NetIPInterface)) { for ($invK = 0; $invK -lt $invOut.adapters.Count; $invK++) { if ([int]$invOut.adapters[$invK].ifIndex -eq [int]$invC.ifIndex) { $invOut.adapters[$invK].dhcp = ([string]$invC.Dhcp -eq 'Enabled') } } } } catch { }",
            "try { foreach ($invP in (Get-NetIPAddress)) { if ($invOut.addresses.Count -ge 200) { break }; if ([string]$invP.InterfaceAlias -like 'Loopback Pseudo-Interface*') { continue }; $invOut.addresses += @{ iface = [string]$invP.InterfaceAlias; ip = [string]$invP.IPAddress; prefix = [int]$invP.PrefixLength; family = [string]$invP.AddressFamily; ifIndex = [int]$invP.ifIndex } } } catch { }",
            "try { foreach ($invD in (Get-DnsClientServerAddress)) { if (([string[]]$invD.ServerAddresses).Count -eq 0) { continue }; if ([string]$invD.InterfaceAlias -like 'Loopback Pseudo-Interface*') { continue }; $invSrv = @(); foreach ($invOne in ([string[]]$invD.ServerAddresses)) { $invSrv += [string]$invOne }; $invFam = [string]$invD.AddressFamily; if ($invFam -eq '2') { $invFam = 'IPv4' } elseif ($invFam -eq '23') { $invFam = 'IPv6' }; $invOut.dns += @{ iface = [string]$invD.InterfaceAlias; family = $invFam; servers = $invSrv } } } catch { }",
            "try { foreach ($invR in (Get-NetRoute)) { if ($invOut.routes.Count -ge 200) { break }; $invDp = [string]$invR.DestinationPrefix; $invSl = $invDp.IndexOf('/'); $invD2 = $(if ($invSl -gt 0) { $invDp.Substring(0, $invSl) } else { $invDp }); $invPl2 = $(if ($invSl -gt 0) { [int]$invDp.Substring($invSl + 1) } else { 32 }); $invOut.routes += @{ dest = $invD2; prefixLen = $invPl2; nextHop = [string]$invR.NextHop; metric = [int]$invR.RouteMetric; ifIndex = [int]$invR.ifIndex; proto = [string]$invR.Protocol; isDefault = (($invDp -eq '0.0.0.0/0') -or ($invDp -eq '::/0')) } } } catch { }",
            // WLAN profiles: the registry XML is locale independent and is read with a four-tag regex.
            // `netsh wlan export` and `show profile ... key=clear` would print the passphrase and are never used.
            "$invX = { param($x, $t) $m = [regex]::Match([string]$x, ('<' + $t + '>([^<]*)</' + $t + '>')); if ($m.Success) { return $m.Groups[1].Value }; return '' }",
            "$invXS = { param($x) $m = [regex]::Match([string]$x, '<SSID>[\\s\\S]*?<name>([^<]*)</name>'); if ($m.Success) { return $m.Groups[1].Value }; return '' }",
            "$invConn = @{}",
            "try { foreach ($invN in (Get-NetConnectionProfile)) { $invConn[[string]$invN.Name] = 1 } } catch { }",
            "try { $invRoot = 'HKLM:\\SOFTWARE\\Microsoft\\Wlansvc\\Profiles\\Interfaces'; if (Test-Path $invRoot) { foreach ($invIf in (Get-ChildItem $invRoot)) { foreach ($invPf in (Get-ChildItem $invIf.PSPath)) { if ($invOut.wifis.Count -ge 100) { break }; $invXml = [string](Get-ItemProperty $invPf.PSPath -Name ProfileData).ProfileData; if ($invXml -eq '') { continue }; $invNm = & $invX $invXml 'name'; if ($invNm -eq '') { continue }; $invSs = & $invXS $invXml; $invOut.wifis += @{ name = $invNm; ssid = $invSs; auth = (& $invX $invXml 'securityMode'); cipher = (& $invX $invXml 'encryption'); mode = (& $invX $invXml 'connectionMode'); source = 'registry'; connected = ($invConn.ContainsKey($invNm) -or $invConn.ContainsKey($invSs)) } } } } } catch { }",
            // fallback for a device whose profiles are not in the registry (older builds, third-party stacks):
            // the profile NAME list of netsh, which is separated by a colon and therefore locale tolerant.
            "try { foreach ($invL in (& netsh wlan show profiles 2>$null)) { if ($invOut.wifis.Count -ge 100) { break }; $invT = [string]$invL; $invI = $invT.LastIndexOf(':'); if ($invI -lt 0) { continue }; $invNm2 = $invT.Substring($invI + 1).Trim(); if ($invNm2 -eq '') { continue }; $invDup = $false; foreach ($invW in $invOut.wifis) { if ([string]$invW.name -eq $invNm2) { $invDup = $true } }; if ($invDup) { continue }; $invOut.wifis += @{ name = $invNm2; ssid = $invNm2; auth = ''; cipher = ''; mode = ''; source = 'netsh'; connected = $invConn.ContainsKey($invNm2) } } } catch { }",
            // v5.8.1 transport: base64 of the UTF-8 JSON - interface aliases are localized ("Ethernet 2",
            // "Bluetooth-Netzwerkverbindung") and SSIDs are arbitrary Unicode.
            obj.wgAnswerPs(obj.NET_MARKER, '$invOut', 6)
        ].join(String.fromCharCode(10));
    };

    /**
     * @brief Mutating Windows run for a validated op list. The ops travel as a base64 JSON blob; the WLAN
     * passphrase travels in its own base64 variable and is written into a profile XML inside a folder only
     * SYSTEM and Administrators can read, used by netsh once and deleted again. The device re-checks the
     * dangerous case: an address or default-route change on the interface that carries the default route is
     * refused unless the acknowledgement came with the run.
     * @param {Array<object>} ops - obj.netSanitizeOps output.
     * @param {string} wifiKey - The passphrase ('' when this run carries none).
     * @param {boolean} ack - The risk acknowledgement travelled with this run.
     * @returns {string} PowerShell source, one statement per line.
     */
    /**
     * @brief Mutating Windows run for a validated op list. The ops travel as a base64 JSON blob; when the
     * list adds a WLAN profile the PROFILE XML is built here on the server (one definition, validated fields
     * only) and travels base64 in that blob - the device writes it into a folder only SYSTEM and
     * Administrators can read, hands it to netsh once and deletes it again. A run that carries a passphrase
     * writes NO transcript (the transcript would contain the script and therefore the key), exactly like the
     * local-users engine. The device re-checks the dangerous case itself: an address change or a route change
     * on the interface that carries the default route is refused unless the acknowledgement came with the run,
     * so a stale server-side view cannot orphan a machine.
     * @param {Array<object>} ops - obj.netSanitizeOps output.
     * @param {string} wifiXml - The WLAN profile XML ('' when this run adds no profile).
     * @param {boolean} ack - The risk acknowledgement travelled with this run.
     * @returns {string} PowerShell source, one statement per line.
     */
    obj.netBuildWinApplyScript = function (ops, wifiXml, ack) {
        var xml = String(wifiXml || '');
        var payload = { ops: ops, ack: (ack === true), xml: (xml === '' ? '' : Buffer.from(xml, 'utf8').toString('base64')) };
        var blob = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64');
        // no transcript when a passphrase is inside the script; the safe folder is needed either way
        var head = (xml === '') ? obj.psTranscriptLines('invscanner-network.log') : obj.psSafeDirLines();
        var lines = head.concat([
            "$ProgressPreference = 'SilentlyContinue'",
            "$ErrorActionPreference = 'SilentlyContinue'",
            "$invOut = @{ adapters = @(); addresses = @(); routes = @(); dns = @(); wifis = @(); results = @(); error = '' }",
            "$invR = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + blob + "')) | ConvertFrom-Json",
            "$invDefIf = -1",
            "try { $invDr = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Sort-Object RouteMetric | Select-Object -First 1; if ($invDr) { $invDefIf = [int]$invDr.ifIndex } } catch { }",
            "$invXmlPath = $null",
            "if ([string]$invR.xml -ne '') { if ($null -eq $invTDir) { $invOut.error = 'no folder on this device is safe to write a WLAN profile to' } else { $invXmlPath = Join-Path $invTDir ('invnet-' + [Guid]::NewGuid().ToString('N') + '.xml'); try { [IO.File]::WriteAllText($invXmlPath, [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$invR.xml))) } catch { $invXmlPath = $null; $invOut.error = 'the WLAN profile could not be written' } } }",
            "$invIfIndex = { param($nm) try { $invAx = Get-NetAdapter | Where-Object { [string]$_.Name -eq ([string]$nm) } | Select-Object -First 1; if ($invAx) { return [int]$invAx.ifIndex } } catch { }; return -1 }",
            // netsh needs interface= as soon as a device has more than one wireless interface; with exactly
            // one radio it is resolved here, with several the admin gets netsh's own complaint in the result
            "$invWIf = ''",
            "try { $invWs = @(Get-NetAdapter | Where-Object { (([string]$_.PhysicalMediaType) -match '802\.11|Wireless') -and ([string]$_.Status -ne 'Not Present') }); if ($invWs.Count -eq 1) { $invWIf = [string]$invWs[0].Name } } catch { }",
            "$invWArgs = @(); if ($invWIf -ne '') { $invWArgs += ('interface=' + $invWIf) }",
            // one guarded attempt per operation; every refusal names its reason
            "foreach ($invOp in $invR.ops) { $invOk = $false; $invErr = ''; $invKind = [string]$invOp.op; $invTg = [string]$invOp.iface; if ($invTg -eq '') { $invTg = [string]$invOp.name }; if ($invTg -eq '') { $invTg = (([string]$invOp.dest) + '/' + ([string]$invOp.prefixLen)) }; try {",
            "if ($invKind -eq 'setdns') { if ((& $invIfIndex $invOp.iface) -lt 0) { $invErr = 'no such adapter on this device' } elseif (([string[]]$invOp.servers).Count -eq 0) { Set-DnsClientServerAddress -InterfaceAlias ([string]$invOp.iface) -ResetServerAddresses -ErrorAction Stop; $invOk = $true } else { Set-DnsClientServerAddress -InterfaceAlias ([string]$invOp.iface) -ServerAddresses ([string[]]$invOp.servers) -ErrorAction Stop; $invOk = $true } }",
            "elseif ($invKind -eq 'setip') { if ((& $invIfIndex $invOp.iface) -lt 0) { $invErr = 'no such adapter on this device' } elseif (((& $invIfIndex $invOp.iface) -eq $invDefIf) -and ($invR.ack -ne $true)) { $invErr = 'refused by the device: this adapter carries the default route and the run carried no risk acknowledgement' } else { Remove-NetIPAddress -InterfaceAlias ([string]$invOp.iface) -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue; $invArgs = @{ InterfaceAlias = [string]$invOp.iface; IPAddress = [string]$invOp.ip; PrefixLength = [int]$invOp.prefix }; if ([string]$invOp.gateway -ne '') { $invArgs.DefaultGateway = [string]$invOp.gateway }; New-NetIPAddress @invArgs -ErrorAction Stop | Out-Null; $invOk = $true } }",
            "elseif ($invKind -eq 'setdhcp') { if ((& $invIfIndex $invOp.iface) -lt 0) { $invErr = 'no such adapter on this device' } elseif (((& $invIfIndex $invOp.iface) -eq $invDefIf) -and ($invR.ack -ne $true)) { $invErr = 'refused by the device: this adapter carries the default route and the run carried no risk acknowledgement' } else { Remove-NetIPAddress -InterfaceAlias ([string]$invOp.iface) -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue; Set-NetIPInterface -InterfaceAlias ([string]$invOp.iface) -Dhcp Enabled -ErrorAction Stop; $invOk = $true } }",
            "elseif ($invKind -eq 'addroute') { if (([string]$invOp.dest -eq '0.0.0.0') -and ([int]$invOp.prefixLen -eq 0) -and ($invR.ack -ne $true)) { $invErr = 'refused by the device: replacing the default route needs the risk acknowledgement' } else { $invRt = @{ DestinationPrefix = (([string]$invOp.dest) + '/' + ([string]$invOp.prefixLen)); NextHop = [string]$invOp.nextHop }; if ([string]$invOp.iface -ne '') { $invRt.InterfaceAlias = [string]$invOp.iface }; if ($null -ne $invOp.metric) { $invRt.RouteMetric = [int]$invOp.metric }; New-NetRoute @invRt -ErrorAction Stop | Out-Null; $invOk = $true } }",
            "elseif ($invKind -eq 'delroute') { if (([string]$invOp.dest -eq '0.0.0.0') -and ([int]$invOp.prefixLen -eq 0) -and ($invR.ack -ne $true)) { $invErr = 'refused by the device: deleting the default route needs the risk acknowledgement' } else { $invRm = @{ DestinationPrefix = (([string]$invOp.dest) + '/' + ([string]$invOp.prefixLen)); NextHop = [string]$invOp.nextHop; Confirm = $false }; Remove-NetRoute @invRm -ErrorAction Stop; $invOk = $true } }",
            "elseif ($invKind -eq 'delwifi') { $invNo = (& netsh wlan delete profile ('name=' + [string]$invOp.name) @invWArgs 2>&1 | Out-String); if ($LASTEXITCODE -eq 0) { $invOk = $true } else { $invErr = 'netsh: ' + (([string]$invNo) -replace '\s+', ' ').Trim() } }",
            "elseif ($invKind -eq 'connectwifi') { $invNo = (& netsh wlan connect ('name=' + [string]$invOp.name) @invWArgs 2>&1 | Out-String); if ($LASTEXITCODE -eq 0) { $invOk = $true } else { $invErr = 'netsh: ' + (([string]$invNo) -replace '\s+', ' ').Trim() } }",
            "elseif ($invKind -eq 'disconnectwifi') { $invNo = (& netsh wlan disconnect @invWArgs 2>&1 | Out-String); if ($LASTEXITCODE -eq 0) { $invOk = $true } else { $invErr = 'netsh: ' + (([string]$invNo) -replace '\s+', ' ').Trim() } }",
            "elseif ($invKind -eq 'addwifi') { if ($null -eq $invXmlPath) { $invErr = 'the profile XML could not be prepared on this device' } else { $invNo = (& netsh wlan add profile ('filename=' + $invXmlPath) 'user=all' @invWArgs 2>&1 | Out-String); if ($LASTEXITCODE -eq 0) { $invOk = $true } else { $invErr = 'netsh: ' + (([string]$invNo) -replace '\s+', ' ').Trim() } } }",
            "else { $invErr = 'unknown operation' }",
            "} catch { if ($invErr -eq '') { $invErr = [string]$_.Exception.Message } }",
            "$invOut.results += @{ op = $invKind; target = $invTg; ok = $invOk; error = $invErr } }",
            // the profile XML held the passphrase - it is deleted before the answer is emitted
            "if ($invXmlPath) { try { Remove-Item -LiteralPath $invXmlPath -Force -ErrorAction SilentlyContinue } catch { } }"
        ]);
        lines.push(obj.wgAnswerPs(obj.NET_MARKER, '$invOut', 6));
        if (xml === '') { lines.push('Stop-Transcript | Out-Null'); }
        return lines.join(String.fromCharCode(10));
    };

    /**
     * @brief Read-only Linux listing: interfaces from /sys/class/net with their state and MAC, addresses and
     * routes from `ip -o` (stable output, no locale), DNS servers from resolv.conf/resolvectl and the stored
     * WLAN connections from nmcli when NetworkManager runs. Nothing is changed and no secret is read.
     * @returns {string} POSIX shell source.
     */
    obj.netBuildLinuxListScript = function () {
        return [
            'inv_clean() { printf "%s" "$1" | tr -d \'\\\\"`\' | tr \'\\n\\r\\t\' \'   \' | cut -c1-200; }',
            'inv_has_nm=false; if command -v nmcli >/dev/null 2>&1; then inv_has_nm=true; fi',
            'inv_adapters=""; inv_addresses=""; inv_routes=""; inv_dns=""; inv_wifis=""',
            'for inv_p in /sys/class/net/*; do',
            '  [ -e "$inv_p" ] || continue',
            '  inv_n=$(basename "$inv_p")',
            '  inv_st=$(cat "$inv_p/operstate" 2>/dev/null)',
            '  inv_mac=$(cat "$inv_p/address" 2>/dev/null)',
            '  inv_mtu=$(cat "$inv_p/mtu" 2>/dev/null)',
            '  inv_def=false; if ip route show default 2>/dev/null | grep -q "dev $inv_n\\b"; then inv_def=true; fi',
            '  inv_dhcp=unknown; if [ "$inv_has_nm" = "true" ]; then inv_c=$(nmcli -g GENERAL.CONNECTION device show "$inv_n" 2>/dev/null); if [ -n "$inv_c" ]; then inv_m=$(nmcli -g ipv4.method connection show "$inv_c" 2>/dev/null); case "$inv_m" in auto) inv_dhcp=true;; manual) inv_dhcp=false;; *) inv_dhcp=unknown;; esac; fi; fi',
            '  inv_adapters="$inv_adapters,{\\"name\\":\\""$(inv_clean "$inv_n")"\\",\\"desc\\":\\"\\",\\"status\\":\\""$(inv_clean "$inv_st")"\\",\\"mac\\":\\""$(inv_clean "$inv_mac")"\\",\\"mtu\\":\\""$(inv_clean "$inv_mtu")"\\",\\"dhcp\\":\\"$inv_dhcp\\",\\"isDefault\\":$inv_def}"',
            'done',
            'while read -r inv_idx inv_dev inv_fam inv_rest; do',
            '  [ -n "$inv_dev" ] || continue',
            '  inv_ip=$(printf "%s" "$inv_fam" | cut -d/ -f1); inv_pfx=$(printf "%s" "$inv_fam" | cut -d/ -f2)',
            '  case "$inv_ip" in *:*) inv_af=IPv6;; *) inv_af=IPv4;; esac',
            '  inv_addresses="$inv_addresses,{\\"iface\\":\\""$(inv_clean "$inv_dev")"\\",\\"ip\\":\\""$(inv_clean "$inv_ip")"\\",\\"prefix\\":\\""$(inv_clean "$inv_pfx")"\\",\\"family\\":\\"$inv_af\\"}"',
            'done <<INVNETA',
            '$(ip -o addr show 2>/dev/null | awk \'{print $1, $2, $3}\')',
            'INVNETA',
            'while read -r inv_line; do',
            '  [ -n "$inv_line" ] || continue',
            '  inv_dst=$(printf "%s" "$inv_line" | awk \'{print $1}\')',
            '  inv_nh=$(printf "%s" "$inv_line" | sed -n \'s/.* via \\([^ ]*\\).*/\\1/p\')',
            '  inv_dv=$(printf "%s" "$inv_line" | sed -n \'s/.* dev \\([^ ]*\\).*/\\1/p\')',
            '  inv_met=$(printf "%s" "$inv_line" | sed -n \'s/.* metric \\([0-9]*\\).*/\\1/p\')',
            '  inv_isdef=false; case "$inv_dst" in default) inv_isdef=true; inv_dst="0.0.0.0";; esac',
            '  inv_pl=0; case "$inv_dst" in */*) inv_pl=$(printf "%s" "$inv_dst" | cut -d/ -f2); inv_dst=$(printf "%s" "$inv_dst" | cut -d/ -f1);; *) inv_pl=32;; esac',
            '  inv_routes="$inv_routes,{\\"dest\\":\\""$(inv_clean "$inv_dst")"\\",\\"prefixLen\\":\\""$(inv_clean "$inv_pl")"\\",\\"nextHop\\":\\""$(inv_clean "${inv_nh:-}")"\\",\\"iface\\":\\""$(inv_clean "${inv_dv:-}")"\\",\\"metric\\":\\""$(inv_clean "${inv_met:-0}")"\\",\\"isDefault\\":$inv_isdef}"',
            'done <<INVNETR',
            '$(ip -o route show 2>/dev/null)',
            'INVNETR',
            'inv_srv=""',
            'if command -v resolvectl >/dev/null 2>&1; then inv_srv=$(resolvectl dns 2>/dev/null | tr \' \' \'\\n\' | grep -E \'^[0-9]+\\.\' | cut -d: -f2); fi',
            'if [ -z "$inv_srv" ] && [ -r /etc/resolv.conf ]; then inv_srv=$(grep \'^nameserver\' /etc/resolv.conf 2>/dev/null | awk \'{print $2}\'); fi',
            'for inv_s in $inv_srv; do inv_dns="$inv_dns,{\\"iface\\":\\"system\\",\\"family\\":\\"IPv4\\",\\"servers\\":[\\"\\"$(inv_clean "$inv_s")\\"\\"]}"; done',
            'if [ "$inv_has_nm" = "true" ]; then',
            '  while IFS=: read -r inv_cn inv_ct inv_cd; do',
            '    [ "$inv_ct" = "802-11-wireless" ] || continue',
            '    inv_ssid=$(nmcli -g 802-11-wireless.ssid connection show "$inv_cn" 2>/dev/null)',
            '    inv_sec=$(nmcli -g 802-11-wireless-security.key-mgmt connection show "$inv_cn" 2>/dev/null)',
            '    inv_ac=$(nmcli -g connection.autoconnect connection show "$inv_cn" 2>/dev/null)',
            '    inv_wifis="$inv_wifis,{\\"name\\":\\""$(inv_clean "$inv_cn")"\\",\\"ssid\\":\\""$(inv_clean "${inv_ssid:-$inv_cn}")"\\",\\"auth\\":\\""$(inv_clean "${inv_sec:-}")"\\",\\"mode\\":\\"\\",\\"autoConnect\\":$([ "$inv_ac" = "yes" ] && printf true || printf false),\\"source\\":\\"nmcli\\",\\"device\\":\\""$(inv_clean "${inv_cd:-}")"\\"}"',
            '  done <<INVNETW',
            '$(nmcli -t -f NAME,TYPE,DEVICE connection show 2>/dev/null)',
            'INVNETW',
            'fi',
            'inv_err=""',
            // v5.8.1 transport: base64 of the UTF-8 JSON - an SSID and a connection name are arbitrary text.
            'inv_ansJson=$(printf \'{"adapters":[%s],"addresses":[%s],"routes":[%s],"dns":[%s],"wifis":[%s],"results":[],"error":"%s","networkManager":%s}\' "${inv_adapters#,}" "${inv_addresses#,}" "${inv_routes#,}" "${inv_dns#,}" "${inv_wifis#,}" "$(inv_clean "$inv_err")" "$inv_has_nm")',
            obj.wgAnswerSh(obj.NET_MARKER, 'inv_ansJson')
        ].join(String.fromCharCode(10));
    };

    /**
     * @brief Mutating Linux run. The ops travel as a base64 tab-separated line list (parsing JSON in POSIX
     * shell is fragile); the WLAN passphrase is REFUSED on Linux: nmcli would take it as a command argument
     * and expose it in the process list, which this plugin does not do. Routes are applied with `ip route`
     * and are therefore not persistent across a reboot - the answer says so per operation.
     * @param {Array<object>} ops - obj.netSanitizeOps output.
     * @param {boolean} ack - The risk acknowledgement travelled with this run.
     * @returns {string} POSIX shell source.
     */
    obj.netBuildLinuxApplyScript = function (ops, ack) {
        var lines = (ops || []).map(function (o) {
            var f = [o.op, o.iface || '', o.name || '', o.dest || '', String(o.prefixLen == null ? '' : o.prefixLen), o.nextHop || '', String(o.metric == null ? '' : o.metric),
                (Array.isArray(o.servers) ? o.servers.join(' ') : ''), o.ip || '', String(o.prefix == null ? '' : o.prefix), o.gateway || '', o.ssid || '', o.auth || '', o.cipher || '',
                (o.autoConnect === false ? 'manual' : 'auto')];
            return f.join(String.fromCharCode(31));
        }).join(String.fromCharCode(10));
        var opsB64 = Buffer.from(lines, 'utf8').toString('base64');
        return [
            'inv_opsb64="' + opsB64 + '"',
            'inv_ack=' + (ack === true ? 'true' : 'false'),
            'inv_res=""',
            'inv_has_nm=false; if command -v nmcli >/dev/null 2>&1; then inv_has_nm=true; fi',
            'inv_q() { printf "%s" "$1" | tr -d \'\\\\"`\' | tr \'\\n\\r\\t\' \'   \' | cut -c1-200; }',
            'inv_defdev() { ip route show default 2>/dev/null | sed -n \'s/.* dev \\([^ ]*\\).*/\\1/p\' | head -n 1; }',
            'inv_conn_of() { if [ "$inv_has_nm" = "true" ]; then nmcli -g GENERAL.CONNECTION device show "$1" 2>/dev/null; fi; }',
            'inv_one() {',
            '  inv_op="$1"; inv_if="$2"; inv_nm="$3"; inv_dst="$4"; inv_pl="$5"; inv_nh="$6"; inv_met="$7"; inv_srv="$8"; inv_ip="$9"; shift 9; inv_pfx="$1"; inv_gw="$2"; inv_ssid="$3"; inv_auth="$4"; inv_ciph="$5"; inv_ac="${6:-auto}"',
            '  inv_ok=false; inv_err=""; inv_note=""',
            '  inv_def=$(inv_defdev); inv_cn=$(inv_conn_of "$inv_if")',
            '  if [ "$inv_if" = "$inv_def" ] && [ "$inv_ack" != "true" ]; then case "$inv_op" in setip|setdhcp|setdns) inv_err="refused: $inv_if carries the default route and this run carried no risk acknowledgement";; esac; fi',
            '  if [ -n "$inv_err" ]; then :',
            '  elif [ "$inv_op" = "setdns" ]; then if [ "$inv_has_nm" != "true" ] || [ -z "$inv_cn" ]; then inv_err="no NetworkManager connection for that interface - the DNS servers are managed by the distribution here"; elif [ -z "$inv_srv" ]; then if nmcli connection modify "$inv_cn" ipv4.dns "" ipv4.ignore-auto-dns no >/dev/null 2>&1; then inv_ok=true; else inv_err="nmcli refused to reset the DNS servers"; fi; else if nmcli connection modify "$inv_cn" ipv4.dns "$inv_srv" ipv4.ignore-auto-dns yes >/dev/null 2>&1; then inv_ok=true; else inv_err="nmcli refused those DNS servers"; fi; fi',
            '  elif [ "$inv_op" = "setip" ]; then if [ "$inv_has_nm" != "true" ] || [ -z "$inv_cn" ]; then inv_err="no NetworkManager connection for that interface - a static address cannot be stored persistently here"; elif nmcli connection modify "$inv_cn" ipv4.method manual ipv4.addresses "$inv_ip/$inv_pfx" ipv4.gateway "$inv_gw" >/dev/null 2>&1 && nmcli connection up "$inv_cn" >/dev/null 2>&1; then inv_ok=true; else inv_err="nmcli refused the static address"; fi',
            '  elif [ "$inv_op" = "setdhcp" ]; then if [ "$inv_has_nm" != "true" ] || [ -z "$inv_cn" ]; then inv_err="no NetworkManager connection for that interface"; elif nmcli connection modify "$inv_cn" ipv4.method auto ipv4.addresses "" ipv4.gateway "" >/dev/null 2>&1 && nmcli connection up "$inv_cn" >/dev/null 2>&1; then inv_ok=true; else inv_err="nmcli refused to switch back to DHCP"; fi',
            '  elif [ "$inv_op" = "addroute" ]; then if [ "$inv_dst" = "0.0.0.0" ] && [ "$inv_pl" = "0" ] && [ "$inv_ack" != "true" ]; then inv_err="refused: replacing the default route needs the risk acknowledgement"; elif ip route add "$inv_dst/$inv_pl" via "$inv_nh" >/dev/null 2>&1; then inv_ok=true; inv_note="not persistent - it is gone after a reboot (no NetworkManager route stored)"; else inv_err="ip route add failed"; fi',
            '  elif [ "$inv_op" = "delroute" ]; then if [ "$inv_dst" = "0.0.0.0" ] && [ "$inv_pl" = "0" ] && [ "$inv_ack" != "true" ]; then inv_err="refused: deleting the default route needs the risk acknowledgement"; elif ip route del "$inv_dst/$inv_pl" via "$inv_nh" >/dev/null 2>&1; then inv_ok=true; else inv_err="ip route del failed (no such route?)"; fi',
            '  elif [ "$inv_op" = "addwifi" ]; then if [ "$inv_has_nm" != "true" ]; then inv_err="this device has no NetworkManager - a WLAN profile cannot be stored here"; elif [ "$inv_auth" != "open" ]; then inv_err="a WLAN profile that needs a passphrase is refused on Linux: nmcli would carry the key as a command argument, visible in the process list - add it on the device itself"; elif nmcli -g connection.id connection show "$inv_nm" >/dev/null 2>&1; then inv_err="a connection with that name already exists"; elif nmcli connection add type wifi con-name "$inv_nm" ifname \x27*\x27 ssid "$inv_ssid" connection.autoconnect "$([ "$inv_ac" = "auto" ] && printf yes || printf no)" >/dev/null 2>&1; then inv_ok=true; else inv_err="nmcli refused to create that profile"; fi',
            '  elif [ "$inv_op" = "delwifi" ]; then if [ "$inv_has_nm" != "true" ]; then inv_err="this device has no NetworkManager"; elif [ "$(nmcli -g connection.type connection show "$inv_nm" 2>/dev/null)" != "802-11-wireless" ]; then inv_err="that connection is not a WLAN profile - refusing to delete it"; elif nmcli connection delete "$inv_nm" >/dev/null 2>&1; then inv_ok=true; else inv_err="nmcli refused to delete that profile"; fi',
            '  elif [ "$inv_op" = "connectwifi" ]; then if [ "$inv_has_nm" != "true" ]; then inv_err="this device has no NetworkManager"; elif nmcli connection up "$inv_nm" >/dev/null 2>&1; then inv_ok=true; else inv_err="the device could not connect to that profile"; fi',
            '  elif [ "$inv_op" = "disconnectwifi" ]; then if [ "$inv_has_nm" != "true" ]; then inv_err="this device has no NetworkManager"; elif nmcli connection down "$inv_nm" >/dev/null 2>&1; then inv_ok=true; else inv_err="nmcli refused to disconnect that profile"; fi',
            '  else inv_err="unknown operation"; fi',
            '  inv_res="$inv_res,{\\"op\\":\\""$(inv_q "$inv_op")"\\",\\"target\\":\\""$(inv_q "${inv_if:-$inv_nm}")"\\",\\"ok\\":$inv_ok,\\"error\\":\\""$(inv_q "$inv_err")"\\",\\"note\\":\\""$(inv_q "$inv_note")"\\"}"',
            '}',
            // A pipeline (base64 | while read) would run the loop in a SUBSHELL and lose inv_res; a here-doc
            // keeps it in the current shell (the same trap the local-users engine hit in v5.7.0). No /tmp
            // file: a world-writable path next to a root script is a symlink attack surface.
            'inv_dec=$(printf "%s" "$inv_opsb64" | base64 -d 2>/dev/null)',
            'inv_us=$(printf \'\\037\')',
            'while IFS="$inv_us" read -r inv_f1 inv_f2 inv_f3 inv_f4 inv_f5 inv_f6 inv_f7 inv_f8 inv_f9 inv_f10 inv_f11 inv_f12 inv_f13 inv_f14 inv_f15; do',
            '  [ -n "$inv_f1" ] || continue',
            '  inv_one "$inv_f1" "$inv_f2" "$inv_f3" "$inv_f4" "$inv_f5" "$inv_f6" "$inv_f7" "$inv_f8" "$inv_f9" "$inv_f10" "$inv_f11" "$inv_f12" "$inv_f13" "$inv_f14" "$inv_f15"',
            'done <<INVNETEOF',
            '$inv_dec',
            'INVNETEOF',
            'inv_ansJson=$(printf \'{"adapters":[],"addresses":[],"routes":[],"dns":[],"wifis":[],"results":[%s],"error":"","networkManager":%s}\' "${inv_res#,}" "$inv_has_nm")',
            obj.wgAnswerSh(obj.NET_MARKER, 'inv_ansJson')
        ].join(String.fromCharCode(10));
    };

    // ---- transport, storage, handlers ----

    /** @brief Append a line to the network log (rotated ~5 MB). Records outcomes, NEVER a passphrase. */
    obj.netLog = function (line) {
        try {
            var dir = path.dirname(obj.netLogPath);
            if (!fs.existsSync(dir)) { fs.mkdirSync(dir, { recursive: true }); }
            try { if (fs.existsSync(obj.netLogPath) && (fs.statSync(obj.netLogPath).size > 5 * 1024 * 1024)) { fs.renameSync(obj.netLogPath, obj.netLogPath + '.old'); } } catch (e) { }
            fs.appendFileSync(obj.netLogPath, new Date().toISOString() + ' ' + String(line).replace(/\r?\n/g, ' ') + String.fromCharCode(10));
        } catch (e) { }
    };

    obj.netLoadResults = function () {
        obj.netResults = {};
        try {
            if (fs.existsSync(obj.netResultsPath)) {
                var d = JSON.parse(fs.readFileSync(obj.netResultsPath, 'utf8'));
                if (d && typeof d === 'object' && !Array.isArray(d)) { obj.netResults = d; }
            }
        } catch (e) { obj.netResults = {}; }
    };
    obj.netSaveResults = function () {
        try { fs.writeFileSync(obj.netResultsPath, JSON.stringify(obj.netResults, null, 2)); } catch (e) { }
    };

    /**
     * @brief Send a network script to one online, idle node of a supported platform.
     * @param {string} nodeid - The node id.
     * @param {string} script - The generated script.
     * @param {string} platform - 'windows' | 'linux'.
     * @returns {object} { started } | { busy: true } | { error }.
     */
    obj.netDispatch = function (nodeid, script, platform, kind) {
        try {
            var ws = obj.meshServer.webserver;
            if (!obj.routeHookInstalled) { try { obj.installRouteHook(); } catch (e) { } }
            var agent = (ws != null && ws.wsagents != null) ? ws.wsagents[nodeid] : null;
            if ((agent == null) || (typeof agent.send !== 'function')) { return { error: 'offline' }; }
            if ((obj.netPending[nodeid] != null) || (obj.tskPending != null && obj.tskPending[nodeid] != null) || (obj.staPending != null && obj.staPending[nodeid] != null) || (obj.svcPending != null && obj.svcPending[nodeid] != null) || (obj.shPending != null && obj.shPending[nodeid] != null) || (obj.gpPending != null && obj.gpPending[nodeid] != null) || (obj.srPending != null && obj.srPending[nodeid] != null || (obj.prPending != null && obj.prPending[nodeid] != null)) || (obj.luPending != null && obj.luPending[nodeid] != null) ||
                (obj.syPending != null && obj.syPending[nodeid] != null) || (obj.licPending != null && obj.licPending[nodeid] != null) ||
                (obj.rbPending != null && obj.rbPending[nodeid] != null) || (obj.wuPending != null && obj.wuPending[nodeid] != null) ||
                (obj.devPending != null && obj.devPending[nodeid] != null) || (obj.wgPending != null && obj.wgPending[nodeid] != null) ||
                (obj.osPending != null && obj.osPending[nodeid] != null) || (obj.swPending != null && obj.swPending[nodeid] != null)) { return { busy: true }; }
            var sid = obj.NET_SESSION_PREFIX + obj.safeNodeDir(nodeid);
            var entry = { nodeid: nodeid, sid: sid, since: Date.now() };
            entry.timer = setTimeout(function () { obj.netTimeout(entry); }, obj.NET_TIMEOUT_MS);
            obj.netPending[nodeid] = entry;
            // v6.8.0 (issue #19): a run that only READS lowers its own process priority on the device.
            var low = obj.lowPriorityKind(kind);
            var cmd = (platform === 'linux')
                ? { action: 'runcommands', type: 3, cmds: obj.osLinuxTransport(script, low), runAsUser: 0, reply: true, sessionid: sid, responseid: sid }
                : { action: 'runcommands', type: 1, cmds: obj.wgTransport(script, low), runAsUser: 0, reply: true, sessionid: sid, responseid: sid };
            try { agent.send(JSON.stringify(cmd)); }
            catch (ex) { clearTimeout(entry.timer); delete obj.netPending[nodeid]; return { error: 'send-failed: ' + ex.message }; }
            return { started: true, sid: sid };
        } catch (e) { return { error: e.message }; }
    };

    /** @brief True when a node currently has a network run in flight. */
    obj.netIsBusy = function (nodeid) { return (nodeid != null) && (obj.netPending != null) && (obj.netPending[nodeid] != null); };

    /** @brief Shape one stored answer into the bounded record this plugin keeps (never a secret). */
    obj.netShape = function (data, entry) {
        var s = function (v, n) { return String(v == null ? '' : v).substring(0, n); };
        var b = function (v) { return v === true; };
        var rec = { time: new Date().toISOString(), platform: s(entry.platform, 10) };
        if (data == null) {
            rec.error = 'unparsable';
            rec.adapters = []; rec.addresses = []; rec.routes = []; rec.dns = []; rec.wifis = []; rec.results = [];
            return rec;
        }
        rec.adapters = Array.isArray(data.adapters) ? data.adapters.slice(0, obj.NET_MAX_ADAPTERS).map(function (a) {
            return { name: s(a && a.name, 64), desc: s(a && a.desc, 120), status: s(a && a.status, 30), mac: s(a && a.mac, 40), speed: s(a && a.speed, 30), mtu: s(a && a.mtu, 10), ifIndex: (a && a.ifIndex != null) ? parseInt(a.ifIndex, 10) : null, dhcp: (a && a.dhcp === true) ? true : ((a && a.dhcp === false) ? false : s(a && a.dhcp, 10)), isDefault: b(a && a.isDefault) };
        }) : [];
        rec.addresses = Array.isArray(data.addresses) ? data.addresses.slice(0, obj.NET_MAX_ADDRESSES).map(function (a) {
            return { iface: s(a && a.iface, 64), ip: s(a && a.ip, 45), prefix: (a && a.prefix != null) ? parseInt(a.prefix, 10) : null, family: s(a && a.family, 6) };
        }) : [];
        rec.routes = Array.isArray(data.routes) ? data.routes.slice(0, obj.NET_MAX_ROUTES).map(function (r) {
            return { dest: s(r && r.dest, 45), prefixLen: (r && r.prefixLen != null) ? parseInt(r.prefixLen, 10) : null, nextHop: s(r && r.nextHop, 45), iface: s(r && r.iface, 64), ifIndex: (r && r.ifIndex != null) ? parseInt(r.ifIndex, 10) : null, metric: (r && r.metric != null) ? parseInt(r.metric, 10) : null, proto: s(r && r.proto, 30), isDefault: b(r && r.isDefault) };
        }) : [];
        rec.dns = Array.isArray(data.dns) ? data.dns.slice(0, obj.NET_MAX_DNS).map(function (d) {
            return { iface: s(d && d.iface, 64), family: s(d && d.family, 6), servers: (Array.isArray(d && d.servers) ? d.servers : []).slice(0, obj.NET_MAX_DNS_SERVERS).map(function (x) { return s(x, 45); }) };
        }) : [];
        rec.wifis = Array.isArray(data.wifis) ? data.wifis.slice(0, obj.NET_MAX_WIFI).map(function (w) {
            return { name: s(w && w.name, 64), ssid: s(w && w.ssid, 64), auth: s(w && w.auth, 30), cipher: s(w && w.cipher, 20), mode: s(w && w.mode, 20), autoConnect: (w && w.autoConnect === false) ? false : true, source: s(w && w.source, 20), connected: b(w && w.connected), device: s(w && w.device, 64) };
        }) : [];
        rec.results = Array.isArray(data.results) ? data.results.slice(0, obj.NET_MAX_OPS).map(function (r) {
            return { op: s(r && r.op, 20), target: s(r && r.target, 64), ok: b(r && r.ok), error: s(r && r.error, 240), note: s(r && r.note, 200) };
        }) : [];
        rec.networkManager = b(data.networkManager);
        if (data.error) { rec.error = s(data.error, 200); }
        return rec;
    };

    /** @brief Answer of a network session (consumed by lib/collector.js). */
    obj.netHandleResponse = function (nodeid, command) {
        var entry = obj.netPending[nodeid];
        if (entry == null) { return; }
        if (entry.timer) { clearTimeout(entry.timer); }
        delete obj.netPending[nodeid];
        var text = (typeof command.result === 'string') ? command.result : JSON.stringify(command.result || '');
        var data = obj.wgPayloadFromTextB64(text, obj.NET_MARKER);
        if ((data == null) && (typeof entry.cbuf === 'string')) { data = obj.wgPayloadFromTextB64(entry.cbuf, obj.NET_MARKER); }
        var rec = obj.netShape((data == null) ? null : data, entry);
        if (data == null) { rec.error = (text.indexOf(obj.NET_MARKER) >= 0) ? 'unparsable' : 'no-marker'; }
        var okCount = rec.results.filter(function (x) { return x.ok; }).length;
        // An APPLY run answers no inventory - it must not wipe the last LISTING (same rule as local users):
        // an admin who listed, changed DNS and then wanted to add a route would be told to read again.
        var prev = obj.netResults[obj.safeNodeDir(nodeid)];
        if (entry.kind === 'list') {
            rec.listTime = rec.time;
        } else if (prev) {
            rec.adapters = prev.adapters || []; rec.addresses = prev.addresses || []; rec.routes = prev.routes || [];
            rec.dns = prev.dns || []; rec.wifis = prev.wifis || []; rec.listTime = prev.listTime || prev.time;
            if (prev.networkManager != null) { rec.networkManager = prev.networkManager; }
        } else {
            rec.listTime = '';
        }
        obj.netResults[obj.safeNodeDir(nodeid)] = rec;
        obj.netSaveResults();
        obj.netLog(nodeid + ' - ' + (entry.kind || 'list') + ': ' + rec.adapters.length + ' adapter(s), ' + rec.addresses.length + ' address(es), ' +
            rec.routes.length + ' route(s), ' + rec.wifis.length + ' wlan profile(s), ' + okCount + '/' + rec.results.length + ' operation(s) ok' +
            (rec.error ? (' error=' + rec.error) : ''));
        obj.wgRaiseNodeEvent(nodeid, 'Network settings: ' + (entry.kind === 'list'
            ? (rec.adapters.length + ' adapter(s), ' + rec.addresses.length + ' address(es) and ' + rec.wifis.length + ' WLAN profile(s) read.')
            : (okCount + ' of ' + rec.results.length + ' operation(s) succeeded.')));
    };

    /** @brief Watchdog for a network session that never answered. */
    obj.netTimeout = function (entry) {
        if ((entry == null) || (obj.netPending[entry.nodeid] !== entry)) { return; }
        delete obj.netPending[entry.nodeid];
        var rec = { time: new Date().toISOString(), platform: String(entry.platform || ''), adapters: [], addresses: [], routes: [], dns: [], wifis: [], results: [], error: 'timeout' };
        var prev = obj.netResults[obj.safeNodeDir(entry.nodeid)];
        if (prev) {
            rec.adapters = prev.adapters || []; rec.addresses = prev.addresses || []; rec.routes = prev.routes || [];
            rec.dns = prev.dns || []; rec.wifis = prev.wifis || []; rec.listTime = prev.listTime || prev.time || '';
        }
        obj.netResults[obj.safeNodeDir(entry.nodeid)] = rec;
        obj.netSaveResults();
        obj.netLog(entry.nodeid + ' - no answer within the timeout');
    };

    /** @brief The platform a network run may target: windows or linux, nothing else. */
    obj.netPlatformOf = function (node) {
        var p = '';
        try { p = obj.osPlatformOf(node); } catch (e) { p = ''; }
        return (p === 'windows' || p === 'linux') ? p : '';
    };

    /** @brief POST net_list: dispatch the read-only listing on one device. */
    obj.netListHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            var pf = obj.netPlatformOf(docs[0]);
            if (!pf) { return send({ error: 'Network settings are managed on Windows and Linux devices.' }); }
            var script = (pf === 'linux') ? obj.netBuildLinuxListScript() : obj.netBuildWinListScript();
            var r = obj.netDispatch(nodeid, script, pf, 'list');
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: 'Another task is running on this device - try again later.' }); }
            if (obj.netPending[nodeid]) { obj.netPending[nodeid].kind = 'list'; obj.netPending[nodeid].platform = pf; }
            obj.netLog(nodeid + ' - list dispatched by ' + ((user && user.name) || '?'));
            send({ started: true });
        });
    };

    /**
     * @brief POST net_apply: run a validated data-only op list on ONE device. Risky operations need the
     * device name typed (re-checked here, not only in the browser) and the address/route operations
     * additionally the risk acknowledgement; a WLAN passphrase is compared twice and never stored.
     */
    obj.netApplyHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var body = req.body || {};
        var nodeid = String(body.nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var rawOps = body.ops;
        if (typeof rawOps === 'string') { try { rawOps = JSON.parse(rawOps); } catch (e) { return send({ error: 'The operation list is not valid JSON.' }); } }
        var confirmName = String(body.confirm == null ? '' : body.confirm).trim();
        var ack = (String(body.riskAck || '') === 'true');
        obj.db.Get(nodeid, function (err, docs) {
            if (err || !docs || !docs.length || docs[0] == null || docs[0].deleted != null) { return send({ error: 'Unknown device.' }); }
            var node = docs[0];
            var pf = obj.netPlatformOf(node);
            if (!pf) { return send({ error: 'Network settings are managed on Windows and Linux devices.' }); }
            var ops = obj.netSanitizeOps(rawOps, pf);
            if (ops == null) { return send({ error: 'The operation list is unusable - nothing was sent to the device.' }); }
            var risky = ops.some(function (o) { return obj.netOpIsRisky(o.op); });
            var needsAck = ops.some(function (o) { return obj.netOpNeedsAck(o.op); });
            var devName = String((typeof node.name === 'string' && node.name.trim()) ? node.name.trim() : (obj.getHostName(node) || ''));
            if (risky && confirmName.toLowerCase() !== devName.toLowerCase()) {
                return send({ error: 'Confirmation does not match the device name - nothing was sent. Type "' + devName + '" to change its network settings.' });
            }
            if (needsAck && !ack) {
                return send({ error: 'This change can drop the device off the network. Tick the risk acknowledgement to continue.' });
            }
            var kw = obj.netWifiKeyOf(body, ops);
            if (!kw.ok) { return send({ error: kw.error }); }
            var key = kw.key;
            if (key !== '' && pf === 'linux') { return send({ error: 'A WLAN passphrase is refused on Linux: nmcli would expose it in the process list.' }); }
            // The WLAN profile XML is built HERE, from validated fields only: one definition of the schema,
            // unit-testable, and the device never assembles XML out of request data. The key ends up base64
            // inside the script blob - which is why this run writes no transcript (see the builder).
            var wifiXml = '';
            for (var xi = 0; xi < ops.length; xi++) {
                if (ops[xi].op !== 'addwifi') { continue; }
                if (pf === 'linux' && ops[xi].auth !== 'open') {
                    return send({ error: 'On Linux this plugin only creates OPEN WLAN profiles: a passphrase would travel as an nmcli argument and be visible in the process list. Add a secured profile on the device itself.' });
                }
                wifiXml = obj.netWifiProfileXml(ops[xi], key);
                delete ops[xi].hasKey;   // the marker must not travel - the XML is the only carrier
            }
            var script = (pf === 'linux') ? obj.netBuildLinuxApplyScript(ops, ack) : obj.netBuildWinApplyScript(ops, wifiXml, ack);
            var r = obj.netDispatch(nodeid, script, pf);
            if (r.error) { return send({ error: r.error === 'offline' ? 'The device is offline.' : r.error }); }
            if (r.busy) { return send({ error: 'Another task is running on this device - try again later.' }); }
            if (obj.netPending[nodeid]) { obj.netPending[nodeid].kind = 'apply'; obj.netPending[nodeid].platform = pf; }
            // the log names the operations and the actor, never an address, a key or a route target
            obj.netLog(nodeid + ' - apply dispatched by ' + ((user && user.name) || '?') + ': ' + ops.map(function (o) { return o.op; }).join(',') +
                (risky ? ' (device name confirmed)' : '') + (needsAck ? (ack ? ' (risk acknowledged)' : '') : '') + (key !== '' ? ' (wlan key: not logged)' : ''));
            send({ started: true, ops: ops.length, risky: risky });
        });
    };

    /** @brief POST net_get: the STORED listing of one device - no device traffic. */
    obj.netGetHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        var nodeid = String((req.body || {}).nodeId || '');
        if (!/^node\/[^:]{1,100}$/.test(nodeid)) { return send({ error: 'Invalid node id.' }); }
        var e = obj.netResults[obj.safeNodeDir(nodeid)] || null;
        var p = obj.netPending[nodeid];
        send({ nodeId: nodeid, data: e, pending: p ? { since: p.since, kind: p.kind || '' } : null });
    };

    /** @brief POST net_status: every supported device with counts of its stored listing and pending state. */
    obj.netStatusHandler = function (req, res, user) {
        var send = function (o) { res.type('json'); res.json(o); };
        try {
            obj.db.GetAllType('mesh', function (merr, meshes) {
                var meshNames = {};
                if (!merr && meshes) { for (var mi = 0; mi < meshes.length; mi++) { var mm = meshes[mi]; if (mm && mm._id && mm.deleted == null) { meshNames[mm._id] = mm.name || mm._id; } } }
                obj.db.GetAllType('node', function (nerr, nodes) {
                    var ws = obj.meshServer.webserver, devices = [];
                    if (!nerr && nodes) {
                        for (var i = 0; i < nodes.length && devices.length < 2000; i++) {
                            var n = nodes[i];
                            if ((n == null) || (n._id == null) || (n.deleted != null)) { continue; }
                            var pf = obj.netPlatformOf(n);
                            if (!pf) { continue; }
                            var e = obj.netResults[obj.safeNodeDir(n._id)];
                            var def = '';
                            if (e && Array.isArray(e.addresses)) {
                                var defIf = '';
                                if (Array.isArray(e.adapters)) { for (var ai = 0; ai < e.adapters.length; ai++) { if (e.adapters[ai].isDefault) { defIf = e.adapters[ai].name; } } }
                                for (var ad = 0; ad < e.addresses.length; ad++) {
                                    var one = e.addresses[ad];
                                    if (one.family === 'IPv4' && (!defIf || one.iface === defIf)) { def = one.ip + '/' + one.prefix; break; }
                                }
                                if (!def) { for (var ad2 = 0; ad2 < e.addresses.length; ad2++) { if (e.addresses[ad2].family === 'IPv4') { def = e.addresses[ad2].ip + '/' + e.addresses[ad2].prefix; break; } } }
                            }
                            devices.push({
                                id: n._id, host: obj.getHostName(n), given: (typeof n.name === 'string') ? n.name.trim() : '',
                                group: meshNames[n.meshid] || n.meshid || '', os: String(n.osdesc || '').substring(0, 120), platform: pf,
                                online: (ws != null && ws.wsagents != null && ws.wsagents[n._id] != null),
                                last: e ? {
                                    time: e.time, listTime: e.listTime || e.time, adapters: (e.adapters || []).length,
                                    addresses: (e.addresses || []).length, routes: (e.routes || []).length, wifis: (e.wifis || []).length,
                                    ip: def, ops: (e.results || []).length, error: e.error || ''
                                } : null,
                                pending: obj.netPending[n._id] ? { since: obj.netPending[n._id].since, kind: obj.netPending[n._id].kind || '' } : null
                            });
                        }
                    }
                    send({ devices: devices, running: Object.keys(obj.netPending || {}).length > 0 });
                });
            });
        } catch (e) { send({ error: e.message }); }
    };
};
