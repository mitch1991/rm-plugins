// Quick settings VPN tile (DESIGN §5.1), loaded by rm-vpn.qmd into xochitl's QuickSettingsWindow. A single button without text.
// A remote control only: the state comes from rm-vpnd through RmVpn, and the tile never changes it by itself.
import QtQuick
import QtQuick.Layouts
import QtQuick.Window
import xofm.libs.settings // QuickSettingsToggle
import com.rmvpn 1.0

RowLayout {
    id: tile

    // Bound by rm-vpn.qmd to the quick settings window's navigator.
    property var windowNavigator: null
    // Item.visible does not follow the window, so a hidden window that is kept alive must stop the polling too.
    readonly property bool shown: visible && Window.window !== null && Window.window.visible
    property RmVpn vpn: RmVpn {
        // Handshake age and state stay fresh while the panel is shown; no polling while it is hidden.
        pollIntervalMs: tile.shown ? 5000 : 0
    }
    readonly property bool available: vpn.state !== "unavailable"
    readonly property bool canToggle: available && vpn.hasProfile

    // A failed up()/down() shows the alert icon until the next state change or tap; this instance is not the
    // Settings tab's, so that tab never sees the failure.
    property bool failed: false

    function toggle() {
        failed = false;
        // The button stays enabled so that a long press or tap reaches Settings without a profile or daemon.
        if (!canToggle) {
            openSettings();
            return;
        }
        // Error and Connecting are still "on" for the daemon (DESIGN §7a), so a tap turns them off.
        if (vpn.state === "off")
            vpn.up();
        else
            vpn.down();
    }

    function openSettings() {
        if (!windowNavigator) {
            console.warn("rm-vpn: no window navigator, cannot open Settings");
            return;
        }
        // Settings.onOpened selects the page `index`; rm-vpn.qmd gives the VPN tab page 1000.
        windowNavigator.open("settings/window/main", { index: 1000 });
        windowNavigator.close("settings/window/quicksettings");
    }

    // Refresh whenever the panel opens; the guard keeps the window being set during creation from adding a second
    // request to the one in onCompleted.
    property bool completed: false
    onShownChanged: if (shown && completed) vpn.refresh()
    // A plain absolute path, not a file:// URL: xochitl's C++ icon loader logs "Could not find" for the URL form.
    // resolvedUrl percent-encodes, so decode; any other scheme (e.g. qrc:) is passed through unchanged.
    readonly property string iconDir: {
        const u = Qt.resolvedUrl(".").toString();
        return u.startsWith("file://") ? decodeURIComponent(u.substring(7)) : u;
    }

    Component.onCompleted: {
        completed = true;
        vpn.refresh();
    }

    Connections {
        target: tile.vpn
        function onCommandFailed(code, message) {
            tile.failed = true;
        }
        function onChanged() {
            tile.failed = false;
        }
    }

    QuickSettingsToggle {
        id: toggleButton
        objectName: "rmVpnToggle"
        // Not stock icons: installed next to this file (a globe, so it does not read as a lock). The alert variant
        // marks a failed command or the error state, so a broken tunnel never looks connected.
        iconSource: tile.iconDir + (tile.failed || tile.vpn.state === "error" ? "vpn-network-error.svg" : "vpn-network.svg")
        // Only a working tunnel is selected: Connecting is not connected yet.
        selected: tile.vpn.state === "on"
        onClicked: tile.toggle()
        onPressAndHold: tile.openSettings()
    }
}
