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
        property var lastArgs: null
        function open(path, args) { opened.push(path); lastArgs = args; }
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

    function longPress(item) {
        mousePress(item);
        wait(1000);
        mouseRelease(item);
    }

    function toggleOf(tile) { return findChild(tile, "rmVpnToggle"); }
    function statusOf(tile) { return findChild(tile, "rmVpnStatus").text; }

    function test_refreshes_and_polls_while_shown() {
        const tile = createTemporaryObject(tileComponent, testCase);
        compare(tile.vpn.calls, ["refresh"]);
        compare(tile.vpn.pollIntervalMs, 5000);
        tile.visible = false;
        compare(tile.vpn.pollIntervalMs, 0);
        tile.visible = true;
        compare(tile.vpn.calls, ["refresh", "refresh"]);
        // A hidden window stops the polling although the tile itself stays visible.
        testCase.Window.window.visible = false;
        verify(tile.visible);
        compare(tile.vpn.pollIntervalMs, 0);
        testCase.Window.window.visible = true;
        compare(tile.vpn.pollIntervalMs, 5000);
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
        mouseClick(toggleOf(tile));
        compare(tile.vpn.calls, [data.command]);
    }

    function test_disabled_without_profile_or_daemon_data() {
        return [
            { tag: "no profile", state: "off", hasProfile: false, text: "Set up VPN in Settings" },
            { tag: "unavailable", state: "unavailable", hasProfile: true, text: "VPN service not running" },
        ];
    }

    function test_disabled_without_profile_or_daemon(data) {
        const tile = makeTile({ state: data.state, hasProfile: data.hasProfile });
        compare(statusOf(tile), data.text);
        verify(!toggleOf(tile).enabled);
        mouseClick(toggleOf(tile));
        compare(tile.vpn.calls, []);
        compare(navigator.opened, []);
        // A tap on the text leads to Settings instead.
        mouseClick(findChild(tile, "rmVpnStatus"));
        compare(navigator.opened, ["settings/window/main"]);
    }

    function test_long_press_opens_vpn_tab() {
        const tile = makeTile({ state: "on" });
        longPress(toggleOf(tile));
        compare(navigator.opened, ["settings/window/main"]);
        // The page number of the VPN tab in rm-vpn.qmd.
        compare(navigator.lastArgs.index, 1000);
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
        tile.vpn.commandFailed("kernel_not_supported", "Software version 9.9 is not supported yet", "up");
        compare(statusOf(tile), "Software version 9.9 is not supported yet", "up");
        tile.vpn.changed();
        compare(statusOf(tile), "Software version 9.9 is not supported yet", "up");
        tile.vpn.state = "connecting";
        tile.vpn.changed();
        compare(statusOf(tile), "VPN connecting…");
        tile.vpn.commandFailed("client:unreachable", "", "status");
        compare(statusOf(tile), "client:unreachable");
        mouseClick(toggleOf(tile));
        compare(statusOf(tile), "VPN connecting…");
    }

    function test_failure_cleared_when_text_opens_settings() {
        const tile = makeTile({ state: "unavailable" });
        tile.vpn.commandFailed("client:unreachable", "", "status");
        compare(statusOf(tile), "client:unreachable");
        mouseClick(findChild(tile, "rmVpnStatus"));
        compare(statusOf(tile), "VPN service not running");
        compare(navigator.opened, ["settings/window/main"]);
    }

    function test_missing_navigator_warns() {
        const tile = makeTile({ state: "off", hasProfile: false });
        tile.windowNavigator = null;
        ignoreWarning(/rm-vpn: no window navigator/);
        mouseClick(findChild(tile, "rmVpnStatus"));
        compare(navigator.opened, []);
    }
}
