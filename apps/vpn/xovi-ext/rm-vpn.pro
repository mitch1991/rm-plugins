# xovi extension, installed as /home/root/xovi/extensions.d/rm-vpn.so. Build it with cross-build.sh, which adds
# the plugin naming and -z text.
lessThan(QT_MAJOR_VERSION, 6): error("Qt 6 is required: run qmake6")

TEMPLATE = lib
TARGET = rm-vpn
CONFIG += c++17
QT += quick qml network

SOURCES += main.cpp RmVpn.cpp Protocol.cpp
HEADERS += Gate.h RmVpn.h Protocol.h
