// Stand-in for xochitl's QuickSettingsToggle with the API the stock toggles use (docs/vpn/XOVI-DEVICE.md).
import QtQuick

Item {
    property string iconSource
    property bool selected: false
    signal clicked()
    signal pressAndHold()
    implicitWidth: 80
    implicitHeight: 80
}
