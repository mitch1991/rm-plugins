// VpnTile against test doubles of RmVpn, QuickSettingsToggle and ark.controls (tests/stubs).
// Run: qmltestrunner -platform offscreen -import tests/stubs -input tests (from apps/vpn/qmd).
import QtQuick
import QtTest
import "../3.29.1.0"

TestCase {
    id: testCase
    name: "VpnTile"
    width: 400
    height: 200
    visible: true
    when: windowShown

    QtObject {
        id: navigator
        property var opened: []
        property var closed: []
        function open(path) { opened.push(path); }
        function close(path) { closed.push(path); }
    }

    Component {
        id: tileComponent
        VpnTile {}
    }

    function makeTile(props) {
        const tile = createTemporaryObject(tileComponent, testCase);
        verify(tile);
        tile.windowNavigator = navigator;
        for (const key in props)
            tile.vpn[key] = props[key];
        tile.vpn.calls = [];
        navigator.opened = [];
        navigator.closed = [];
        return tile;
    }

    function toggleOf(tile) { return findChild(tile, "rmVpnToggle"); }
    function statusOf(tile) { return findChild(tile, "rmVpnStatus").text; }

    function test_refreshes_and_polls_while_shown() {
        const tile = createTemporaryObject(tileComponent, testCase);
        compare(tile.vpn.calls, ["refresh"]);
        compare(tile.vpn.pollIntervalMs, 5000);
        tile.visible = false;
        compare(tile.vpn.pollIntervalMs, 0);
    }

    function test_states_data() {
        return [
            { tag: "off", state: "off", secs: -1, reason: "", text: "VPN off", selected: false, command: "up" },
            { tag: "connecting", state: "connecting", secs: -1, reason: "", text: "VPN connecting…", selected: true,
              command: "down" },
            { tag: "on", state: "on", secs: 75, reason: "", text: "VPN on · handshake 1 min ago", selected: true,
              command: "down" },
            { tag: "on, no handshake", state: "on", secs: -1, reason: "", text: "VPN on", selected: true,
              command: "down" },
            { tag: "error", state: "error", secs: 400, reason: "no handshake for 400 s",
              text: "VPN error: no handshake for 400 s", selected: true, command: "down" },
        ];
    }

    function test_states(data) {
        const tile = makeTile({ state: data.state, lastHandshakeSecs: data.secs, reason: data.reason });
        compare(statusOf(tile), data.text);
        compare(toggleOf(tile).selected, data.selected);
        verify(toggleOf(tile).enabled);
        toggleOf(tile).clicked();
        compare(tile.vpn.calls, [data.command]);
    }

    function test_disabled_without_profile_or_daemon_data() {
        return [
            { tag: "no profile", state: "off", hasProfile: false, text: "Set up VPN in Settings" },
            { tag: "unavailable", state: "unavailable", hasProfile: false, text: "VPN service not running" },
        ];
    }

    function test_disabled_without_profile_or_daemon(data) {
        const tile = makeTile({ state: data.state, hasProfile: data.hasProfile });
        compare(statusOf(tile), data.text);
        verify(!toggleOf(tile).enabled);
        tile.toggle();
        compare(tile.vpn.calls, []);
        // A tap on the text leads to Settings instead.
        mouseClick(findChild(tile, "rmVpnStatus"));
        compare(navigator.opened, ["settings/window/main"]);
    }

    function test_long_press_opens_settings() {
        const tile = makeTile({ state: "on" });
        toggleOf(tile).pressAndHold();
        compare(navigator.opened, ["settings/window/main"]);
        compare(navigator.closed, ["settings/window/quicksettings"]);
        compare(tile.vpn.calls, []);
    }

    function test_home_hint_is_information_only() {
        const tile = makeTile({ state: "off", homeNetwork: true });
        verify(findChild(tile, "rmVpnHome").visible);
        compare(statusOf(tile), "VPN off");
        compare(tile.vpn.calls, []);
        tile.vpn.homeNetwork = false;
        verify(!findChild(tile, "rmVpnHome").visible);
    }

    function test_failure_shown_until_state_changes() {
        const tile = makeTile({ state: "off" });
        tile.vpn.commandFailed("kernel_not_supported", "Software version 9.9 is not supported yet");
        compare(statusOf(tile), "Software version 9.9 is not supported yet");
        tile.vpn.changed();
        compare(statusOf(tile), "Software version 9.9 is not supported yet");
        tile.vpn.state = "connecting";
        tile.vpn.changed();
        compare(statusOf(tile), "VPN connecting…");
        tile.vpn.commandFailed("client:unreachable", "");
        compare(statusOf(tile), "client:unreachable");
        toggleOf(tile).clicked();
        compare(statusOf(tile), "VPN connecting…");
    }
}
