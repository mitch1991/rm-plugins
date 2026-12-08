lessThan(QT_MAJOR_VERSION, 6): error("Qt 6 is required: run qmake6")

TEMPLATE = app
TARGET = rmvpn-test
CONFIG += console testcase c++17
CONFIG -= app_bundle
QT += testlib network
QT -= gui

INCLUDEPATH += ..
SOURCES += tst_rmvpn.cpp ../Protocol.cpp ../RmVpn.cpp
HEADERS += ../Protocol.h ../RmVpn.h
