// Input through a MouseArea, so a disabled button ignores taps like the real control.
import QtQuick

Item {
    property string text
    signal clicked()
    implicitWidth: 200
    implicitHeight: 40
    MouseArea {
        anchors.fill: parent
        onClicked: parent.clicked()
    }
}
