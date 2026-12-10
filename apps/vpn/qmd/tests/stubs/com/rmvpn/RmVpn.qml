// Test double of rm-vpn.so's RmVpn (apps/vpn/xovi-ext/RmVpn.h): the properties and methods the QML uses, same names;
// records the commands.
import QtQuick

QtObject {
    property string state: "off"
    property string reason: ""
    property bool hasProfile: true
    property int lastHandshakeSecs: -1
    property bool homeNetwork: false
    property bool killSwitch: false
    property var profile: ({})
    property string publicKey: ""
    property var publicKeyQr: []
    property string version: ""
    property int rxBytes: 0
    property int txBytes: 0
    property var homes: []
    property int pollIntervalMs: 0
    property var calls: []
    property var sentProfile: null

    signal changed()
    signal commandFailed(string code, string message, string type)
    signal commandSucceeded(string type)

    function refresh() { calls.push("refresh"); }
    function up() { calls.push("up"); }
    function down() { calls.push("down"); }
    function generateKeys() { calls.push("generateKeys"); }
    function setProfile(p) { calls.push("setProfile"); sentProfile = p; }
    function setKillSwitch(enabled) { calls.push("setKillSwitch " + enabled); }
    function markHome() { calls.push("markHome"); }
    function listHomes() { calls.push("listHomes"); }
    function removeHome(gatewayIpv4, gatewayMac, ssid) {
        calls.push("removeHome " + [gatewayIpv4, gatewayMac, ssid].join(" "));
    }
}
