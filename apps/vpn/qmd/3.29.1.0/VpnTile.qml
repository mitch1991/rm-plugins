// Quick settings VPN tile (DESIGN §5.1), loaded by rm-vpn.qmd into xochitl's QuickSettingsWindow. A remote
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
    // Message of the last failed command, shown until the next tap or state change.
    property string failure: ""
    // Not a binding: onChanged compares it with the new state.
    property string shownState: ""

    readonly property bool available: vpn.state !== "unavailable"
    readonly property bool canToggle: available && vpn.hasProfile

    function ageText(secs) {
        if (secs < 60)
            return qsTr("%1 s").arg(secs);
        if (secs < 3600)
            return qsTr("%1 min").arg(Math.floor(secs / 60));
        return qsTr("%1 h").arg(Math.floor(secs / 3600));
    }

    function statusText() {
        if (failure !== "")
            return failure;
        if (!available)
            return qsTr("VPN service not running");
        if (!vpn.hasProfile)
            return qsTr("Set up VPN in Settings");
        switch (vpn.state) {
        case "connecting":
            return qsTr("VPN connecting…");
        case "on":
            return vpn.lastHandshakeSecs >= 0
                ? qsTr("VPN on · handshake %1 ago").arg(ageText(vpn.lastHandshakeSecs))
                : qsTr("VPN on");
        case "error":
            return vpn.reason !== "" ? qsTr("VPN error: %1").arg(vpn.reason) : qsTr("VPN error");
        default:
            return qsTr("VPN off");
        }
    }

    function toggle() {
        failure = "";
        if (!canToggle)
            return;
        // Error and Connecting are still "on" for the daemon (DESIGN §7a), so a tap turns them off.
        if (vpn.state === "off")
            vpn.up();
        else
            vpn.down();
    }

    function openSettings() {
        failure = "";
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
        shownState = vpn.state;
        completed = true;
        vpn.refresh();
    }

    Connections {
        target: tile.vpn
        function onCommandFailed(code, message) {
            tile.failure = message !== "" ? message : code;
        }
        function onChanged() {
            if (tile.vpn.state !== tile.shownState) {
                tile.shownState = tile.vpn.state;
                tile.failure = "";
            }
        }
    }

    QuickSettingsToggle {
        id: toggleButton
        objectName: "rmVpnToggle"
        iconSource: "qrc:/ark/icons/padlock"
        selected: tile.vpn.state === "on" || tile.vpn.state === "connecting" || tile.vpn.state === "error"
        enabled: tile.canToggle
        onClicked: tile.toggle()
        onPressAndHold: tile.openSettings()
    }

    ColumnLayout {
        Layout.fillWidth: true
        Layout.alignment: Qt.AlignVCenter
        spacing: 0

        ArkControls.Label {
            objectName: "rmVpnStatus"
            accessibility: false
            Layout.fillWidth: true
            text: tile.statusText()
            elide: Text.ElideRight
        }

        // Information only: being at home never changes the VPN state (DESIGN §7).
        ArkControls.Label {
            objectName: "rmVpnHome"
            accessibility: false
            Layout.fillWidth: true
            visible: tile.available && tile.vpn.homeNetwork
            text: qsTr("Home network")
            elide: Text.ElideRight
        }

        // The toggle is disabled without a profile, so the text also takes the long press, and a tap when there is
        // nothing to toggle, to reach Settings.
        TapHandler {
            onTapped: if (!tile.canToggle) tile.openSettings()
            onLongPressed: tile.openSettings()
        }
    }
}
