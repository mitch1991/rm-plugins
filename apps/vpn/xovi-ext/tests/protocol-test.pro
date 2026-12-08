TEMPLATE = app
TARGET = protocol-test
CONFIG += console testcase c++17
CONFIG -= app_bundle
QT += testlib
QT -= gui

INCLUDEPATH += ..
SOURCES += tst_protocol.cpp ../Protocol.cpp
HEADERS += ../Protocol.h
