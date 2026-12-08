// Settings → VPN page (DESIGN §5.2), loaded by rm-vpn.qmd into xochitl's Settings view: status and key pair. The
// page never shows the private key; the daemon only sends the public one.
import QtQuick
import QtQuick.Layouts
import QtQuick.Window
import ark.controls as ArkControls
import com.rmvpn 1.0
import "VpnFormat.js" as Format

Flickable {
    id: page
    objectName: "rmVpnSettings"

    readonly property bool shown: visible && Window.window !== null && Window.window.visible
    property RmVpn vpn: RmVpn {
        pollIntervalMs: page.shown ? 5000 : 0
    }
    // Message of the last failed command, shown until the next action.
    property string failure: ""
    // Replacing a key pair locks the tablet out until the server's peer entry is updated, so it takes a second tap.
    // The first tap only arms it for a few seconds, and only for the key and page that were shown then.
    property bool confirmReplaceKeys: false

    readonly property bool available: vpn.state !== "unavailable"
    // A page property, so the key changing (RmVpn only has one `changed` signal) can disarm the confirmation.
    readonly property string shownKey: vpn.publicKey
    onShownKeyChanged: confirmReplaceKeys = false
    onAvailableChanged: if (!available) confirmReplaceKeys = false

    function stateText() {
        switch (vpn.state) {
        case "unavailable":
            return qsTr("VPN service not running");
        case "connecting":
            return qsTr("Connecting…");
        case "on":
            return qsTr("On");
        case "error":
            return vpn.reason !== "" ? qsTr("Error: %1").arg(vpn.reason) : qsTr("Error");
        default:
            return qsTr("Off");
        }
    }

    function generateKeys() {
        failure = "";
        if (vpn.publicKey !== "" && !confirmReplaceKeys) {
            confirmReplaceKeys = true;
            disarmTimer.restart();
            return;
        }
        confirmReplaceKeys = false;
        vpn.generateKeys();
    }

    contentWidth: width
    contentHeight: column.implicitHeight + 2 * column.y
    clip: true

    property bool completed: false
    onShownChanged: {
        if (!shown)
            confirmReplaceKeys = false;
        else if (completed)
            vpn.refresh();
    }
    Component.onCompleted: {
        completed = true;
        vpn.refresh();
    }

    Timer {
        id: disarmTimer
        interval: 5000
        onTriggered: page.confirmReplaceKeys = false
    }

    Connections {
        target: page.vpn
        function onCommandFailed(code, message) {
            page.failure = message !== "" ? message : code;
        }
    }

    component Section: ArkControls.Title {
        Layout.topMargin: ArkControls.Values.spacing.small * 3
        Layout.fillWidth: true
    }

    ColumnLayout {
        id: column
        x: ArkControls.Values.spacing.small * 4
        y: x
        width: page.width - 2 * x
        spacing: ArkControls.Values.spacing.small

        ArkControls.Title {
            type: ArkControls.Title.Large
            text: qsTr("VPN")
        }

        ArkControls.Label {
            objectName: "rmVpnFailure"
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            text: page.failure
            visible: text !== ""
        }

        Section { text: qsTr("Status") }
        ArkControls.Label {
            objectName: "rmVpnState"
            text: page.stateText()
        }
        ArkControls.Label {
            objectName: "rmVpnServer"
            visible: page.vpn.hasProfile
            text: qsTr("Server: %1").arg(page.vpn.profile?.endpoint ?? "")
        }
        ArkControls.Label {
            objectName: "rmVpnHandshake"
            visible: page.vpn.state === "on" || page.vpn.state === "error"
            text: page.vpn.lastHandshakeSecs >= 0
                ? qsTr("Last handshake: %1 ago").arg(Format.ageText(page.vpn.lastHandshakeSecs))
                : qsTr("No handshake yet")
        }
        ArkControls.Label {
            objectName: "rmVpnTraffic"
            visible: page.vpn.state === "on" || page.vpn.state === "error"
            text: qsTr("Received %1 · sent %2").arg(Format.bytesText(page.vpn.rxBytes))
                .arg(Format.bytesText(page.vpn.txBytes))
        }
        // Information only: being at home never changes the VPN state (DESIGN §7).
        ArkControls.Label {
            objectName: "rmVpnNetwork"
            visible: page.available
            text: page.vpn.homeNetwork ? qsTr("Current network: home") : qsTr("Current network: not home")
        }

        Section { text: qsTr("Key pair") }
        ArkControls.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            text: page.vpn.publicKey !== ""
                ? qsTr("Add this public key as a peer on your VPN server. The private key never leaves the tablet.")
                : qsTr("Generate a key pair on the tablet. The private key never leaves it.")
        }
        ArkControls.Label {
            objectName: "rmVpnPublicKey"
            Layout.fillWidth: true
            visible: page.vpn.publicKey !== ""
            wrapMode: Text.WrapAnywhere
            font.family: "monospace"
            text: page.vpn.publicKey
        }
        ArkControls.Button {
            objectName: "rmVpnGenerateKeys"
            enabled: page.available
            text: page.confirmReplaceKeys ? qsTr("Tap again to replace the key pair")
                : page.vpn.publicKey !== "" ? qsTr("Replace key pair") : qsTr("Generate key pair")
            onClicked: page.generateKeys()
        }
        ArkControls.Label {
            objectName: "rmVpnReplaceWarning"
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            visible: page.confirmReplaceKeys
            text: qsTr("The server will reject the tablet until its peer entry gets the new public key.")
        }
    }
}
