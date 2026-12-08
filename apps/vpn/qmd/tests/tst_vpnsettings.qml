// VpnSettings against test doubles of RmVpn and ark.controls (tests/stubs).
import QtQuick
import QtTest
import "../3.29.1.0"

TestCase {
    id: testCase
    name: "VpnSettings"
    width: 800
    height: 1200
    visible: true
    when: windowShown

    readonly property string key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE="

    Component {
        id: pageComponent
        VpnSettings {
            width: testCase.width
            height: testCase.height
        }
    }

    function makePage(props) {
        const page = createTemporaryObject(pageComponent, testCase);
        verify(page);
        for (const name in props)
            page.vpn[name] = props[name];
        page.vpn.calls = [];
        return page;
    }

    function textOf(page, name) { return findChild(page, name).text; }

    function test_refreshes_and_polls_while_shown() {
        const page = createTemporaryObject(pageComponent, testCase);
        compare(page.vpn.calls, ["refresh"]);
        compare(page.vpn.pollIntervalMs, 5000);
        page.visible = false;
        compare(page.vpn.pollIntervalMs, 0);
        page.visible = true;
        compare(page.vpn.calls, ["refresh", "refresh"]);
    }

    function test_status() {
        const page = makePage({ state: "on", lastHandshakeSecs: 12, rxBytes: 2048, txBytes: 10, homeNetwork: true,
                                profile: { endpoint: "vpn.example.com:51820" } });
        compare(textOf(page, "rmVpnState"), "On");
        compare(textOf(page, "rmVpnServer"), "Server: vpn.example.com:51820");
        compare(textOf(page, "rmVpnHandshake"), "Last handshake: 12 s ago");
        compare(textOf(page, "rmVpnTraffic"), "Received 2.0 KiB · sent 10 B");
        compare(textOf(page, "rmVpnNetwork"), "Current network: home");
        page.vpn.state = "off";
        verify(!findChild(page, "rmVpnHandshake").visible);
        verify(!findChild(page, "rmVpnTraffic").visible);
    }

    function test_error_state_shows_reason() {
        const page = makePage({ state: "error", reason: "no handshake for 400 s", lastHandshakeSecs: -1 });
        compare(textOf(page, "rmVpnState"), "Error: no handshake for 400 s");
        compare(textOf(page, "rmVpnHandshake"), "No handshake yet");
    }

    function test_generate_keys_and_show_public_key() {
        const page = makePage({ publicKey: "" });
        verify(!findChild(page, "rmVpnPublicKey").visible);
        mouseClick(findChild(page, "rmVpnGenerateKeys"));
        compare(page.vpn.calls, ["generateKeys"]);
        page.vpn.publicKey = key;
        verify(findChild(page, "rmVpnPublicKey").visible);
        compare(textOf(page, "rmVpnPublicKey"), key);
    }

    function test_replacing_keys_needs_a_second_tap() {
        const page = makePage({ publicKey: key });
        const button = findChild(page, "rmVpnGenerateKeys");
        mouseClick(button);
        compare(page.vpn.calls, []);
        verify(findChild(page, "rmVpnReplaceWarning").visible);
        mouseClick(button);
        compare(page.vpn.calls, ["generateKeys"]);
        verify(!findChild(page, "rmVpnReplaceWarning").visible);
    }

    function test_failure_shown_until_next_action() {
        const page = makePage({ publicKey: "" });
        page.vpn.commandFailed("store_failed", "cannot write the key file");
        compare(textOf(page, "rmVpnFailure"), "cannot write the key file");
        page.vpn.commandFailed("client:unreachable", "");
        compare(textOf(page, "rmVpnFailure"), "client:unreachable");
        mouseClick(findChild(page, "rmVpnGenerateKeys"));
        compare(textOf(page, "rmVpnFailure"), "");
    }

    function test_commands_disabled_without_daemon() {
        const page = makePage({ state: "unavailable", hasProfile: false });
        compare(textOf(page, "rmVpnState"), "VPN service not running");
        verify(!findChild(page, "rmVpnNetwork").visible);
        mouseClick(findChild(page, "rmVpnGenerateKeys"));
        compare(page.vpn.calls, []);
    }
}
