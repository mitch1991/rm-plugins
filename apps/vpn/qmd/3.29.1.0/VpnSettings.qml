// Settings → VPN page (DESIGN §5.2), loaded by rm-vpn.qmd into xochitl's Settings view: status, key pair, the
// server/tunnel profile, test connection, home networks and advanced settings. Secrets typed here only pass through RmVpn.setProfile to
// rm-vpnd; the page never shows the private or pre-shared key (the daemon does not send them).
import QtQuick
import QtQuick.Layouts
import QtQuick.Window
import ark.controls as ArkControls
import com.rmvpn 1.0
import "VpnFormat.js" as Format
import "VpnValidate.js" as Validate

Flickable {
    id: page
    objectName: "rmVpnSettings"

    readonly property bool shown: visible && Window.window !== null && Window.window.visible
    property RmVpn vpn: RmVpn {
        // A running test polls faster, also when the page was left meanwhile, so it ends (and takes its tunnel down).
        pollIntervalMs: page.testing ? 1000 : page.shown ? 5000 : 0
    }
    // Test connection (DESIGN §5.2): `testStarted` means the test sent `up` and owes a `down`; it stays set past the
    // end of a test until that `down` is sent. `testUp` means the daemon accepted that `up`, before which a status poll
    // may still show the old state; `testSeenUp` that a poll since showed it connecting or on.
    property bool testing: false
    property bool testStarted: false
    property bool testUp: false
    property bool testSeenUp: false
    property string testResult: ""
    // How long a test waits for the handshake; changed by the tests only.
    property int testTimeoutMs: 20000
    // Message of the last failed command, shown until the next action.
    property string failure: ""
    property string notice: ""
    property bool savePending: false
    // A keepalive change in flight; kept apart from `savePending` so its reply does not clear the form's key field.
    // Save and the keepalive toggle are off while either is pending, so at most one set_profile is in flight and
    // its reply belongs to whichever flag is set.
    property bool keepalivePending: false
    // DESIGN §5.2: off by default, 25 s when on.
    readonly property int keepaliveSecs: 25
    // The keepalive last sent (0 = off), shown and used by Save until a status reply brings a changed profile
    // (`keepaliveFor` is the profile it was sent from), so Save run before that does not undo it.
    property var keepaliveSent: null
    property string keepaliveFor: ""
    readonly property int keepaliveValue: keepaliveSent ?? vpn.profile?.persistent_keepalive ?? 0
    // Kill switch value just requested, shown until the status reports it (the daemon refreshes after the command).
    property var killSwitchSent: null
    readonly property bool killSwitchShown: killSwitchSent ?? vpn.killSwitch
    // Where the release installs the CLI (DESIGN §9, next to rm-vpnd).
    readonly property string cliPath: "/home/root/rm-plugins/vpn/bin/rm-vpn"
    readonly property bool keepaliveOn: keepaliveValue > 0
    // The next save removes the saved pre-shared key; an empty field keeps it (the daemon never sends it back).
    property bool removePsk: false
    // The saved profile the removal was chosen for: another client saving meanwhile disarms it, so a later save does
    // not remove a key the user has not seen.
    property string removePskFor: ""
    readonly property bool hasSavedPsk: vpn.profile?.has_preshared_key === true
    onHasSavedPskChanged: removePsk = false
    // The daemon keeps a saved key only for the same server; for another one it asks for a key or the removal.
    readonly property bool serverKeyChanged: hasSavedPsk
        && serverKeyField.text.trim() !== (vpn.profile?.server_public_key ?? "")
    // The form is filled from the saved profile once; later status updates must not overwrite what is being typed.
    property bool formLoaded: false
    // Replacing a key pair locks the tablet out until the server's peer entry is updated, so it takes a second tap.
    // The first tap only arms it for a few seconds, and only for the key and page that were shown then.
    property bool confirmReplaceKeys: false

    readonly property bool available: vpn.state !== "unavailable"
    // A page property, so the key changing (RmVpn only has one `changed` signal) can disarm the confirmation.
    readonly property string shownKey: vpn.publicKey
    onShownKeyChanged: confirmReplaceKeys = false
    // A save the daemon never answered (it went away) must not leave the button on "Saving…".
    onAvailableChanged: {
        if (available)
            return;
        confirmReplaceKeys = savePending = keepalivePending = false;
        keepaliveSent = killSwitchSent = null;
    }
    readonly property bool formValid: endpointField.error === "" && serverKeyField.error === ""
        && pskField.error === "" && addressesField.error === "" && dnsField.error === "" && mtuField.error === ""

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

    function loadForm() {
        if (formLoaded || !vpn.hasProfile || !vpn.profile)
            return;
        // The first status reply may come after the user started typing; their text wins.
        formLoaded = true;
        if ([endpointField, serverKeyField, pskField, addressesField, dnsField, mtuField].some(f => f.text !== ""))
            return;
        const p = vpn.profile;
        endpointField.text = p.endpoint ?? "";
        serverKeyField.text = p.server_public_key ?? "";
        addressesField.text = (p.addresses ?? []).join(", ");
        dnsField.text = (p.dns ?? []).join(", ");
        mtuField.text = p.mtu != null ? String(p.mtu) : "";
    }

    function generateKeys() {
        failure = "";
        notice = "";
        if (vpn.publicKey !== "" && !confirmReplaceKeys) {
            confirmReplaceKeys = true;
            disarmTimer.restart();
            return;
        }
        confirmReplaceKeys = false;
        vpn.generateKeys();
    }

    // The daemon reports no DNS lookups, so the result names the DNS servers the tunnel sets.
    function connectedText() {
        const dns = (vpn.profile?.dns ?? []).join(", ");
        const handshake = qsTr("Connected: last handshake %1 ago.").arg(Format.ageText(vpn.lastHandshakeSecs));
        return dns !== "" ? handshake + " " + qsTr("DNS: %1.").arg(dns) : handshake;
    }

    function testConnection() {
        failure = "";
        notice = "";
        testResult = "";
        if (vpn.state === "on" && vpn.lastHandshakeSecs >= 0) {
            testResult = connectedText();
            return;
        }
        testing = true;
        testTimer.restart();
        // Only an off tunnel is brought up. One the user turned on (on, connecting, or error: a stale handshake with
        // the kill switch still in place) is only watched, so the test never turns it off.
        testStarted = vpn.state === "off";
        testUp = !testStarted;
        testSeenUp = false;
        if (testStarted)
            vpn.up();
    }

    function checkTest() {
        if (!testing || !testUp)
            return;
        if (vpn.state === "on" || vpn.state === "connecting")
            testSeenUp = true;
        if (vpn.state === "on" && vpn.lastHandshakeSecs >= 0)
            finishTest(connectedText());
        else if (vpn.state === "error")
            finishTest(vpn.reason !== "" ? qsTr("Failed: %1").arg(vpn.reason) : qsTr("Failed"));
        // `changed` also fires without a new status, so `off` only counts once the tunnel was seen coming up; the
        // `down` still goes out (harmless on an off tunnel) in case the daemon is in fact bringing it up.
        else if (vpn.state === "off" && testSeenUp)
            finishTest(qsTr("Test stopped: the VPN went off."));
    }

    function finishTest(text) {
        testTimer.stop();
        testing = false;
        testResult = text;
        // An `up` not yet accepted could reach the daemon after this `down`; its acknowledgement sends the `down`.
        if (testStarted && testUp) {
            vpn.down();
            testStarted = false;
        }
        testUp = false;
    }

    // The profile a pending PSK removal was chosen for. The keepalive is left out: changing it on this page keeps
    // the same server and key, so it must not cancel the removal.
    function pskContext() {
        return JSON.stringify(Object.assign({}, vpn.profile, { persistent_keepalive: null }));
    }

    function toggleRemovePsk() {
        removePsk = !removePsk;
        removePskFor = pskContext();
    }

    function setKillSwitch(on) {
        failure = "";
        notice = "";
        killSwitchSent = on;
        vpn.setKillSwitch(on);
    }

    function save() {
        failure = "";
        notice = "";
        if (!formValid)
            return;
        savePending = true;
        vpn.setProfile({
            endpoint: endpointField.text.trim(),
            server_public_key: serverKeyField.text.trim(),
            preshared_key: pskField.text.trim(),
            remove_preshared_key: removePsk,
            addresses: Validate.splitList(addressesField.text),
            dns: Validate.splitList(dnsField.text),
            mtu: mtuField.text.trim(),
            // The form has no keepalive field; leaving it out would turn it off.
            persistent_keepalive: keepaliveOn ? String(keepaliveValue) : ""
        });
    }

    // Saves the saved profile with only the keepalive changed, so unsaved edits in the form are not sent with it. No
    // pre-shared key is sent, which keeps the saved one (the server key is the saved one too).
    function setKeepalive(on) {
        failure = "";
        notice = "";
        const p = vpn.profile;
        if (!vpn.hasProfile || !p)
            return;
        keepalivePending = true;
        keepaliveSent = on ? keepaliveSecs : 0;
        keepaliveFor = JSON.stringify(p);
        // Text like the form's fields, so both saves send the same types.
        vpn.setProfile({
            endpoint: p.endpoint,
            server_public_key: p.server_public_key,
            addresses: p.addresses ?? [],
            dns: p.dns ?? [],
            mtu: p.mtu != null ? String(p.mtu) : "",
            persistent_keepalive: on ? String(keepaliveSecs) : ""
        });
    }

    contentWidth: width
    contentHeight: column.implicitHeight + 2 * column.y
    clip: true

    property bool completed: false
    onShownChanged: {
        if (!shown)
            confirmReplaceKeys = false;
        else if (completed) {
            vpn.refresh();
            vpn.listHomes();
        }
    }
    Component.onCompleted: {
        completed = true;
        vpn.refresh();
        vpn.listHomes();
    }

    Timer {
        id: disarmTimer
        interval: 5000
        onTriggered: page.confirmReplaceKeys = false
    }

    Timer {
        id: testTimer
        interval: page.testTimeoutMs
        onTriggered: page.finishTest((page.vpn.state === "on"
            ? qsTr("Failed: no handshake with the server within %1 s.")
            : qsTr("Failed: the tunnel did not come up within %1 s.")).arg(Math.round(page.testTimeoutMs / 1000)))
    }

    Connections {
        target: page.vpn
        // `type` names the failed request: a failed status poll must not end a save whose reply is still due.
        function onCommandFailed(code, message, type) {
            if (type === "set_profile") {
                if (page.keepalivePending)
                    page.keepaliveSent = null;
                page.savePending = page.keepalivePending = false;
            } else if (type === "set_kill_switch") {
                page.killSwitchSent = null;
            }
            page.failure = message !== "" ? message : code;
            // Before `up` is acknowledged any failure ends the test (a failed status poll means the daemon cannot be
            // reached either); `testStarted` stays set, so an `up` that still succeeds is taken down when acknowledged.
            if (page.testing && !page.testUp)
                page.finishTest(qsTr("Failed: %1").arg(page.failure));
        }
        function onChanged() {
            page.checkTest();
            page.loadForm();
            if (page.removePsk && page.pskContext() !== page.removePskFor)
                page.removePsk = false;
            // A poll answered before the change still shows the old profile, so only a changed one ends it.
            if (page.keepaliveSent !== null && !page.keepalivePending
                    && JSON.stringify(page.vpn.profile) !== page.keepaliveFor)
                page.keepaliveSent = null;
            if (page.killSwitchSent === page.vpn.killSwitch)
                page.killSwitchSent = null;
        }
        // Only the reply to set_profile ends a save: a status poll in flight may answer first.
        function onCommandSucceeded(type) {
            if (type === "up" && page.testStarted) {
                page.testUp = true;
                // The test already ended (a failure arrived first): take down what it brought up.
                if (!page.testing)
                    page.finishTest(page.testResult);
            }
            if (type === "set_kill_switch")
                page.notice = page.killSwitchShown ? qsTr("Kill switch turned on") : qsTr("Kill switch turned off");
            if (type === "set_profile" && page.keepalivePending) {
                page.keepalivePending = false;
                page.notice = qsTr("Keepalive saved");
                return;
            }
            if (type !== "set_profile" || !page.savePending)
                return;
            page.savePending = false;
            page.notice = qsTr("Profile saved");
            // Kept until now so a rejected save does not need the key typed again.
            pskField.text = "";
            page.removePsk = false;
        }
    }

    component Section: ArkControls.Title {
        Layout.topMargin: ArkControls.Values.spacing.small * 3
        Layout.fillWidth: true
    }

    // Caption, input and the live validation message under it, as in xochitl's Wi-Fi editor.
    component Field: ColumnLayout {
        property alias label: caption.text
        property alias text: input.text
        property alias echoMode: input.echoMode
        property alias hint: hintLabel.text
        // Empty fields are not flagged while typing; `formValid` still needs every required one.
        property var check: t => ""
        readonly property string error: check(input.text)
        Layout.fillWidth: true
        spacing: 0
        ArkControls.Label {
            id: caption
            Layout.fillWidth: true
        }
        ArkControls.InputField {
            id: input
            objectName: parent.objectName + "Input"
            Layout.fillWidth: true
            // Secrets must not reach the input method's dictionary or suggestions.
            inputMethodHints: Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText
                | (echoMode === TextInput.Password ? Qt.ImhSensitiveData | Qt.ImhHiddenText : 0)
        }
        ArkControls.Label {
            objectName: parent.objectName + "Error"
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            text: input.text !== "" && parent.error !== "" ? parent.error : ""
            visible: text !== ""
        }
        ArkControls.Label {
            id: hintLabel
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            visible: text !== ""
        }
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
            text: page.failure !== "" ? page.failure : page.notice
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
        // The QR code of the same key for a phone camera, black on white with the standard 4-module quiet zone.
        // About 330 px (8 px modules, ~36 mm on the 229 ppi screen): big enough to scan at arm's length on e-ink.
        // One Canvas painted once per key: `changed` fires on every status poll, and the matrix is a string, so it
        // only notifies (and repaints) when the rows really differ. rm-vpn.so caps the side at 177 modules.
        Canvas {
            id: qr
            objectName: "rmVpnPublicKeyQr"
            readonly property string matrix: page.vpn.publicKeyQr.join("\n")
            // Rows are square, so the side is the length of the first one.
            readonly property int count: matrix.indexOf("\n") < 0 ? matrix.length : matrix.indexOf("\n")
            readonly property int module: count > 0 ? Math.max(2, Math.floor(Math.min(column.width, 360) / (count + 8))) : 0
            visible: page.vpn.publicKey !== "" && count > 0
            Layout.preferredWidth: (count + 8) * module
            Layout.preferredHeight: Layout.preferredWidth
            onMatrixChanged: requestPaint()
            onModuleChanged: requestPaint()
            onCanvasSizeChanged: requestPaint()
            // One rectangle [x, y, width] in modules (height 1) per run of dark modules in a row, quiet zone included.
            function darkRuns() {
                const rows = matrix === "" ? [] : matrix.split("\n");
                const runs = [];
                for (let r = 0; r < rows.length; ++r) {
                    for (let c = 0; c < rows[r].length; ++c) {
                        if (rows[r][c] !== "1")
                            continue;
                        const start = c;
                        while (c + 1 < rows[r].length && rows[r][c + 1] === "1")
                            ++c;
                        runs.push([start + 4, r + 4, c - start + 1]);
                    }
                }
                return runs;
            }
            onPaint: {
                const ctx = getContext("2d");
                ctx.fillStyle = "white";
                ctx.fillRect(0, 0, width, height);
                ctx.fillStyle = "black";
                for (const [x, y, w] of darkRuns())
                    ctx.fillRect(x * module, y * module, w * module, module);
            }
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

        Section { text: qsTr("Server") }
        Field {
            id: endpointField
            objectName: "rmVpnEndpoint"
            label: qsTr("Endpoint (host:port)")
            check: Validate.endpoint
        }
        Field {
            id: serverKeyField
            objectName: "rmVpnServerKey"
            label: qsTr("Server public key")
            check: t => Validate.key(t, false)
        }
        Field {
            id: pskField
            objectName: "rmVpnPsk"
            label: qsTr("Pre-shared key (optional)")
            echoMode: TextInput.Password
            check: t => Validate.key(t, true)
            // A typed key replaces the saved one, so a pending removal no longer applies.
            onTextChanged: if (text !== "") page.removePsk = false
            hint: !page.hasSavedPsk || text !== "" ? ""
                : page.removePsk ? qsTr("The saved pre-shared key is removed when you save.")
                : page.serverKeyChanged
                ? qsTr("The saved pre-shared key belongs to the old server. Type the new server's key, or remove it.")
                : qsTr("A pre-shared key is saved and kept. Type a new one to replace it.")
        }
        ArkControls.Button {
            objectName: "rmVpnRemovePsk"
            visible: page.hasSavedPsk && pskField.text === ""
            enabled: page.available && !page.savePending && !page.keepalivePending
            text: page.removePsk ? qsTr("Keep pre-shared key") : qsTr("Remove pre-shared key")
            onClicked: page.toggleRemovePsk()
        }

        Section { text: qsTr("Tunnel") }
        Field {
            id: addressesField
            objectName: "rmVpnAddresses"
            label: qsTr("Tablet address(es) in the tunnel, for example 10.99.0.2/32")
            check: Validate.addresses
        }
        Field {
            id: dnsField
            objectName: "rmVpnDns"
            label: qsTr("DNS server(s)")
            check: Validate.dns
        }
        Field {
            id: mtuField
            objectName: "rmVpnMtu"
            label: qsTr("MTU (empty for 1420)")
            check: Validate.mtu
        }

        ArkControls.Button {
            objectName: "rmVpnSave"
            enabled: page.available && page.formValid && !page.savePending && !page.keepalivePending
            text: page.savePending ? qsTr("Saving…") : qsTr("Save")
            onClicked: page.save()
        }
        // Errors are hidden on empty fields, so say why Save is off on a fresh page.
        ArkControls.Label {
            objectName: "rmVpnSaveHint"
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            visible: [endpointField, serverKeyField, addressesField, dnsField].some(f => f.text.trim() === "")
            text: qsTr("Fill in the endpoint, server public key, tablet address and DNS server to save.")
        }

        // Tests the saved profile, not unsaved edits in the fields above.
        ArkControls.Button {
            objectName: "rmVpnTest"
            enabled: page.available && page.vpn.hasProfile && !page.testing && !page.savePending
            text: page.testing ? qsTr("Testing…") : qsTr("Test connection")
            onClicked: page.testConnection()
        }
        ArkControls.Label {
            objectName: "rmVpnTestResult"
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            text: page.testResult
            visible: text !== ""
        }

        Section { text: qsTr("Home networks") }
        ArkControls.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            text: qsTr("A home network is only shown in the status. The VPN is never turned on or off by itself.")
        }
        ArkControls.Button {
            objectName: "rmVpnMarkHome"
            enabled: page.available && !page.vpn.homeNetwork
            text: page.vpn.homeNetwork ? qsTr("Current network is home") : qsTr("Mark current network as home")
            onClicked: {
                page.failure = "";
                page.notice = "";
                page.vpn.markHome();
            }
        }
        ArkControls.Label {
            objectName: "rmVpnNoHomes"
            visible: page.available && page.vpn.homes.length === 0
            text: qsTr("No home networks")
        }
        Repeater {
            model: page.vpn.homes
            delegate: RowLayout {
                required property var modelData
                required property int index
                Layout.fillWidth: true
                spacing: ArkControls.Values.spacing.small
                ArkControls.Label {
                    objectName: "rmVpnHome" + index
                    Layout.fillWidth: true
                    wrapMode: Text.Wrap
                    text: modelData.ssid
                        ? qsTr("%1 (gateway %2, %3)").arg(modelData.ssid).arg(modelData.gateway_ipv4)
                            .arg(modelData.gateway_mac)
                        : qsTr("Gateway %1, %2").arg(modelData.gateway_ipv4).arg(modelData.gateway_mac)
                }
                ArkControls.Button {
                    objectName: "rmVpnRemoveHome" + index
                    enabled: page.available
                    text: qsTr("Remove")
                    onClicked: {
                        page.failure = "";
                        page.notice = "";
                        page.vpn.removeHome(modelData.gateway_ipv4, modelData.gateway_mac, modelData.ssid ?? "");
                    }
                }
            }
        }

        Section { text: qsTr("Advanced") }
        ArkControls.Label {
            objectName: "rmVpnVersion"
            visible: page.vpn.version !== ""
            text: qsTr("VPN service version: %1").arg(page.vpn.version)
        }
        ArkControls.Label {
            objectName: "rmVpnKillSwitch"
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            text: (page.killSwitchShown ? qsTr("Kill switch: on.") : qsTr("Kill switch: off.")) + " "
                + qsTr("When on, traffic is blocked instead of leaving outside the tunnel if the tunnel fails. Only active "
                + "while the VPN is on; USB is never blocked.")
        }
        ArkControls.Button {
            objectName: "rmVpnToggleKillSwitch"
            // Off until the status shows the requested value, so a second tap toggles instead of resending it.
            enabled: page.available && page.killSwitchSent === null
            text: page.killSwitchShown ? qsTr("Turn kill switch off") : qsTr("Turn kill switch on")
            onClicked: page.setKillSwitch(!page.killSwitchShown)
        }
        ArkControls.Label {
            objectName: "rmVpnKeepalive"
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            text: page.keepaliveOn
                ? qsTr("Keepalive: every %1 s. Keeps the tunnel open behind NAT; uses more battery.")
                    .arg(page.keepaliveValue)
                : qsTr("Keepalive: off. Turn it on if the tunnel stops working after the tablet has been idle.")
        }
        ArkControls.Button {
            objectName: "rmVpnToggleKeepalive"
            enabled: page.available && page.vpn.hasProfile && !page.savePending && !page.keepalivePending
                && page.keepaliveSent === null
            text: page.keepaliveOn ? qsTr("Turn keepalive off") : qsTr("Turn keepalive on (%1 s)").arg(page.keepaliveSecs)
            onClicked: page.setKeepalive(!page.keepaliveOn)
        }
        // Repair and uninstall stay on the command line: they are needed when the daemon or, after a software update,
        // xovi and this page are gone, and running them from xochitl would let a UI plugin start root commands.
        ArkControls.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            text: qsTr("Diagnostics, repair and uninstall: connect the tablet by USB, run ssh root@10.11.99.1, then:")
        }
        Repeater {
            model: [
                { command: "journalctl -u rm-vpnd.service", what: qsTr("Show the VPN service log.") },
                { command: page.cliPath + " status", what: qsTr("Show the VPN status.") },
                { command: page.cliPath + " repair", what: qsTr("Reinstall the VPN service after a software update.") },
                { command: page.cliPath + " uninstall", what: qsTr("Remove the VPN service. Keys and profile are kept.") }
            ]
            delegate: ColumnLayout {
                required property var modelData
                required property int index
                Layout.fillWidth: true
                spacing: 0
                ArkControls.Label {
                    objectName: "rmVpnCommand" + index
                    Layout.fillWidth: true
                    wrapMode: Text.WrapAnywhere
                    font.family: "monospace"
                    text: modelData.command
                }
                ArkControls.Label {
                    Layout.fillWidth: true
                    wrapMode: Text.Wrap
                    text: modelData.what
                }
            }
        }
    }
}
