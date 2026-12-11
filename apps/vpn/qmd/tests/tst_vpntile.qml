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
            { tag: "off", state: "off", selected: false, command: "up" },
            { tag: "connecting", state: "connecting", selected: false, command: "down" },
            { tag: "on", state: "on", selected: true, command: "down" },
            { tag: "error", state: "error", selected: false, command: "down" },
        ];
    }

    function test_states(data) {
        const tile = makeTile({ state: data.state });
        compare(toggleOf(tile).selected, data.selected);
        verify(toggleOf(tile).enabled);
        mouseClick(toggleOf(tile));
        compare(tile.vpn.calls, [data.command]);
    }

    function test_without_profile_or_daemon_opens_settings_data() {
        return [
            { tag: "no profile", state: "off", hasProfile: false },
            { tag: "unavailable", state: "unavailable", hasProfile: true },
        ];
    }

    function test_without_profile_or_daemon_opens_settings(data) {
        const tile = makeTile({ state: data.state, hasProfile: data.hasProfile });
        mouseClick(toggleOf(tile));
        compare(tile.vpn.calls, []);
        compare(navigator.opened, ["settings/window/main"]);
        navigator.opened = [];
        longPress(toggleOf(tile));
        compare(tile.vpn.calls, []);
        compare(navigator.opened, ["settings/window/main"]);
    }

    function test_icon_marks_error_and_failed_command() {
        const tile = makeTile({ state: "off" });
        verify(toggleOf(tile).iconSource.toString().endsWith("/vpn-network.svg"));
        // xochitl's icon loader needs a plain absolute path, not a file:// URL.
        verify(toggleOf(tile).iconSource.toString().startsWith("/"));
        tile.vpn.commandFailed("client:unreachable", "", "up");
        verify(toggleOf(tile).iconSource.toString().endsWith("/vpn-network-error.svg"));
        verify(toggleOf(tile).iconSource.toString().startsWith("/"));
        tile.vpn.changed();
        verify(toggleOf(tile).iconSource.toString().endsWith("/vpn-network.svg"));
        tile.vpn.state = "error";
        verify(toggleOf(tile).iconSource.toString().endsWith("/vpn-network-error.svg"));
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

    function test_missing_navigator_warns() {
        const tile = makeTile({ state: "on" });
        tile.windowNavigator = null;
        ignoreWarning(/rm-vpn: no window navigator/);
        longPress(toggleOf(tile));
        compare(navigator.opened, []);
    }
}
