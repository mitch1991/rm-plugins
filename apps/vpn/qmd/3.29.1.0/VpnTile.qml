// Quick settings VPN tile (DESIGN §5.1), loaded by rm-vpn.qmd into xochitl's QuickSettingsWindow. Only the button, no text: a remote
// control only: the state comes from rm-vpnd through RmVpn, and the tile never changes it by itself.
import QtQuick
import QtQuick.Layouts
import QtQuick.Window
import xofm.libs.settings // QuickSettingsToggle
import ark.controls as ArkControls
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

    function toggle() {
        if (!canToggle)
            return;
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

    spacing: ArkControls.Values.spacing.small * 2
    // Refresh whenever the panel opens; the guard keeps the window being set during creation from adding a second
    // request to the one in onCompleted.
    property bool completed: false
    onShownChanged: if (shown && completed) vpn.refresh()
    Component.onCompleted: {
        completed = true;
        vpn.refresh();
    }

    QuickSettingsToggle {
        id: toggleButton
        objectName: "rmVpnToggle"
        // Not a stock icon: installed next to this file (a globe, so it does not read as a lock).
        iconSource: "file:///home/root/xovi/exthome/rm-vpn/3.29.1.0/vpn-network.svg"
        selected: tile.vpn.state === "on" || tile.vpn.state === "connecting" || tile.vpn.state === "error"
        enabled: tile.canToggle
        onClicked: tile.toggle()
        onPressAndHold: tile.openSettings()
    }
}
