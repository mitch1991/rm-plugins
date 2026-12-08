// Live validation of the Settings → VPN profile fields. Mirrors the daemon's rules (apps/vpn/daemon/src/profile.rs,
// keys.rs) so mistakes show while typing; the daemon still validates everything on save. Each check returns "" when
// the text is valid, else a message that never repeats the value (it may be a key typed into the wrong field).
.pragma library

const maxEntries = 8;

function splitList(text) {
    return text.split(/[\s,]+/).filter(s => s !== "");
}

function ipv4(text) {
    const parts = text.split(".");
    // No leading zeros, as in Rust's Ipv4Addr: "010" is ambiguous (octal in some tools).
    return parts.length === 4 && parts.every(p => /^(0|[1-9][0-9]{0,2})$/.test(p) && Number(p) <= 255);
}

function ipv6(text) {
    const halves = text.split("::");
    if (halves.length > 2)
        return false;
    let groups = 0;
    for (let h = 0; h < halves.length; h++) {
        if (halves[h] === "")
            continue;
        const parts = halves[h].split(":");
        for (let i = 0; i < parts.length; i++) {
            // An embedded IPv4 address (::ffff:192.0.2.1) is only allowed at the very end and counts as two groups.
            if (h === halves.length - 1 && i === parts.length - 1 && ipv4(parts[i])) {
                groups += 2;
            } else if (/^[0-9a-fA-F]{1,4}$/.test(parts[i])) {
                groups += 1;
            } else {
                return false;
            }
        }
    }
    return halves.length === 2 ? groups < 8 : groups === 8;
}

// Not 0.0.0.0 / ::, multicast or the IPv4 broadcast address.
function unicast(ip) {
    if (ipv4(ip)) {
        const first = Number(ip.split(".")[0]);
        return ip !== "0.0.0.0" && ip !== "255.255.255.255" && (first < 224 || first > 239);
    }
    return /[1-9a-fA-F]/.test(ip) && !/^ff/i.test(ip);
}

function hostName(name) {
    const labels = name.split(".");
    return name.length <= 253
        && labels.every(l => /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(l))
        && !/^[0-9]+$/.test(labels[labels.length - 1]);
}

function endpoint(text) {
    const t = text.trim();
    if (t === "")
        return qsTr("Required");
    let host, port;
    if (t.startsWith("[")) {
        const end = t.indexOf("]:");
        if (end < 0)
            return qsTr("Use [IPv6 address]:port");
        host = t.slice(1, end);
        port = t.slice(end + 2);
        if (!ipv6(host))
            return qsTr("Invalid IPv6 address");
    } else {
        const colon = t.lastIndexOf(":");
        if (colon < 0)
            return qsTr("Use host:port, for example vpn.example.com:51820");
        host = t.slice(0, colon);
        port = t.slice(colon + 1);
        if (host.includes(":"))
            return qsTr("Put an IPv6 address in brackets: [2001:db8::1]:51820");
        // A fully qualified name may end in '.'.
        if (!ipv4(host) && !hostName(host.endsWith(".") ? host.slice(0, -1) : host))
            return qsTr("Invalid host name or IPv4 address");
    }
    if ((ipv4(host) || ipv6(host)) && !unicast(host))
        return qsTr("Must be a unicast address");
    if (!/^[0-9]+$/.test(port) || Number(port) < 1 || Number(port) > 65535)
        return qsTr("Port must be 1-65535");
    return "";
}

// A WireGuard key: 32 bytes in padded base64, 43 characters and one '='.
function key(text, optional) {
    const t = text.trim();
    if (t === "")
        return optional ? "" : qsTr("Required");
    return /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/.test(t) ? "" : qsTr("Must be 44 base64 characters ending in '='");
}

// `same` gives the form compared for duplicates; the daemon compares parsed values.
function list(text, check, same = s => s.toLowerCase()) {
    const items = splitList(text);
    if (items.length === 0)
        return qsTr("At least one entry is required");
    if (items.length > maxEntries)
        return qsTr("At most %1 entries").arg(maxEntries);
    for (let i = 0; i < items.length; i++) {
        const error = check(items[i]);
        if (error !== "")
            return qsTr("Entry %1: %2").arg(i + 1).arg(error);
        if (items.slice(0, i).some(other => same(other) === same(items[i])))
            return qsTr("Entry %1: duplicate").arg(i + 1);
    }
    return "";
}

// Tunnel addresses: address/prefix, or a bare address for a single host. Prefix 0 is refused like in the daemon.
function addresses(text) {
    return list(text, item => {
        const [addr, prefix, extra] = item.split("/");
        if (extra !== undefined)
            return qsTr("invalid IP address");
        const max = ipv4(addr) ? 32 : ipv6(addr) ? 128 : 0;
        if (max === 0)
            return qsTr("invalid IP address");
        if (prefix !== undefined && (!/^[0-9]+$/.test(prefix) || Number(prefix) < 1 || Number(prefix) > max))
            return qsTr("prefix length must be 1-%1").arg(max);
        return "";
    }, item => (item.includes("/") ? item : item + (ipv4(item) ? "/32" : "/128")).toLowerCase());
}

function dns(text) {
    return list(text, ip => (ipv4(ip) || ipv6(ip)) && unicast(ip) ? "" : qsTr("must be a unicast IP address"));
}

// Empty means the daemon's default (1420).
function mtu(text) {
    const t = text.trim();
    if (t === "")
        return "";
    return /^[0-9]+$/.test(t) && Number(t) >= 1280 && Number(t) <= 1420 ? "" : qsTr("Must be 1280-1420");
}
