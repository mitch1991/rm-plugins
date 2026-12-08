#pragma once

// Wire format of rm-vpnd (crates/rm-common/src/ipc.rs): one JSON message per line, `{"v":1,"cmd":{...}}` to the
// daemon and `{"v":1,"result":{"ok":{...}}}` or `{"v":1,"result":{"error":{...}}}` back. Only QtCore, so it is unit
// tested without a GUI.

#include <QByteArray>
#include <QJsonObject>
#include <QString>

namespace RmVpnProtocol {

constexpr int Version = 1;
// Same limit as the daemon. A longer line is an error, never read into memory without bound.
constexpr qsizetype MaxMessageSize = 64 * 1024;

// `args` is omitted when empty, as the daemon expects for unit commands such as `up`.
QByteArray request(const QString &type, const QJsonObject &args = QJsonObject());

struct Result {
    bool ok = false;
    QString type;       // reply type when ok, for example "status"
    QJsonObject args;   // reply arguments when ok
    QString errorCode;  // daemon error code, or "client" for a malformed or unsupported response
    QString errorMessage;
};

// `line` is one response without the trailing newline.
Result parseResponse(const QByteArray &line);

}  // namespace RmVpnProtocol
