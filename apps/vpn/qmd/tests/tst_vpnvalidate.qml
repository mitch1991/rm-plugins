// VpnValidate.js against the daemon's profile rules (apps/vpn/daemon/src/profile.rs).
import QtQuick
import QtTest
import "../3.29.1.0/VpnValidate.js" as Validate

TestCase {
    name: "VpnValidate"

    readonly property string key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE="

    function test_fields_data() {
        return [
            { tag: "endpoint name", check: "endpoint", text: "vpn.example.com:51820", ok: true },
            { tag: "endpoint fqdn dot", check: "endpoint", text: "vpn.example.com.:51820", ok: true },
            { tag: "endpoint ipv4", check: "endpoint", text: "203.0.113.10:51820", ok: true },
            { tag: "endpoint ipv6", check: "endpoint", text: "[2001:db8::1]:51820", ok: true },
            { tag: "endpoint no port", check: "endpoint", text: "vpn.example.com", ok: false },
            { tag: "endpoint port 0", check: "endpoint", text: "vpn.example.com:0", ok: false },
            { tag: "endpoint port +1", check: "endpoint", text: "vpn.example.com:+1", ok: false },
            { tag: "endpoint bare ipv6", check: "endpoint", text: "2001:db8::1:51820", ok: false },
            { tag: "endpoint bad ipv4", check: "endpoint", text: "203.0.113.256:51820", ok: false },
            { tag: "endpoint leading zero", check: "endpoint", text: "203.0.113.010:51820", ok: false },
            { tag: "endpoint broadcast", check: "endpoint", text: "255.255.255.255:51820", ok: false },
            { tag: "endpoint multicast", check: "endpoint", text: "[ff02::1]:51820", ok: false },
            { tag: "endpoint digit tld", check: "endpoint", text: "host.123:51820", ok: false },
            { tag: "key", check: "key", text: key, ok: true },
            { tag: "key trailing bits", check: "key", text: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=", ok: false },
            { tag: "key short", check: "key", text: "AAAA=", ok: false },
            { tag: "key empty", check: "key", text: "", ok: false },
            { tag: "psk empty", check: "psk", text: "", ok: true },
            { tag: "addresses", check: "addresses", text: "10.99.0.2/32, fd00:99::2/128", ok: true },
            { tag: "addresses bare", check: "addresses", text: "10.99.0.2", ok: true },
            { tag: "addresses prefix 0", check: "addresses", text: "10.99.0.2/0", ok: false },
            { tag: "addresses prefix 33", check: "addresses", text: "10.99.0.2/33", ok: false },
            { tag: "addresses duplicate", check: "addresses", text: "10.99.0.2/32 10.99.0.2/32", ok: false },
            { tag: "addresses duplicate bare", check: "addresses", text: "10.99.0.2 10.99.0.2/32", ok: false },
            { tag: "addresses duplicate case", check: "addresses", text: "FD00::2 fd00::2/128", ok: false },
            { tag: "addresses two slashes", check: "addresses", text: "10.99.0.2/32/1", ok: false },
            { tag: "addresses empty", check: "addresses", text: " , ", ok: false },
            { tag: "addresses nine", check: "addresses", text: "1.1.1.1 1.1.1.2 1.1.1.3 1.1.1.4 1.1.1.5 1.1.1.6 1.1.1.7 1.1.1.8 1.1.1.9", ok: false },
            { tag: "dns", check: "dns", text: "10.99.0.1,fd00:99::1", ok: true },
            { tag: "dns embedded ipv4", check: "dns", text: "::ffff:192.0.2.1", ok: true },
            { tag: "dns unspecified", check: "dns", text: "0.0.0.0", ok: false },
            { tag: "dns name", check: "dns", text: "dns.example.com", ok: false },
            { tag: "dns too many groups", check: "dns", text: "1:2:3:4:5:6:7:8:9", ok: false },
            { tag: "mtu empty", check: "mtu", text: "", ok: true },
            { tag: "mtu 1420", check: "mtu", text: "1420", ok: true },
            { tag: "mtu 1500", check: "mtu", text: "1500", ok: false },
            { tag: "mtu text", check: "mtu", text: "12a0", ok: false },
        ];
    }

    function test_fields(data) {
        const error = data.check === "key" ? Validate.key(data.text, false)
            : data.check === "psk" ? Validate.key(data.text, true)
            : Validate[data.check](data.text);
        compare(error === "", data.ok, error);
    }

    function test_errors_do_not_repeat_the_value() {
        const typo = "secret+value/that=is+no=key";
        verify(!Validate.key(typo, false).includes(typo));
        verify(!Validate.endpoint(typo).includes(typo));
    }

    function test_split_list() {
        compare(Validate.splitList(" 10.0.0.1,10.0.0.2  10.0.0.3 ,"), ["10.0.0.1", "10.0.0.2", "10.0.0.3"]);
    }
}
