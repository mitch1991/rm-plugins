// Stand-in for xochitl's QuickSettingsToggle with the API the stock toggles use (docs/vpn/XOVI-DEVICE.md). Input goes
// through a MouseArea, so a disabled toggle ignores taps and long presses as a real control does.
import QtQuick

Item {
    property string iconSource
    property bool selected: false
    signal clicked()
    signal pressAndHold()
    implicitWidth: 80
    implicitHeight: 80

    MouseArea {
        anchors.fill: parent
        onClicked: parent.clicked()
        onPressAndHold: parent.pressAndHold()
    }
}
