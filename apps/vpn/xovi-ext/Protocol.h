#pragma once

// Wire format of rm-vpnd (crates/rm-common/src/ipc.rs): one JSON message per line, `{"v":1,"cmd":{...}}` to the
// daemon and `{"v":1,"result":{"ok":{...}}}` or `{"v":1,"result":{"error":{...}}}` back. Only QtCore, so it is unit
// tested without a GUI.

#include <QByteArray>
#include <QJsonObject>
#include <QString>

namespace RmVpnProtocol {

constexpr int Version = 1;
// Same limit as the daemon (ipc.rs MAX_MESSAGE_SIZE): a message including its trailing newline is at most this many
// bytes, so a line without the newline is at most MaxMessageSize - 1. This layer only checks lines it is handed; the
// socket reader (RmVpn) must stop reading and drop the connection once MaxMessageSize bytes arrive without a newline.
constexpr qsizetype MaxMessageSize = 64 * 1024;

// Error codes set by this client, not by the daemon. The daemon's codes are plain snake_case (ipc.rs ErrorCode), so
// the "client:" prefix can never collide with one, and a UI can react to each kind.
namespace ClientError {
inline const QString Malformed = QStringLiteral("client:malformed");
inline const QString Version = QStringLiteral("client:version");  // suggest repair or update
inline const QString TooLong = QStringLiteral("client:too_long");
inline const QString Unreachable = QStringLiteral("client:unreachable");
}  // namespace ClientError

// One request line including the newline, or an empty array when `type` is empty or the line would exceed
// MaxMessageSize (the caller reports ClientError::TooLong). `args` is omitted when empty, as the daemon expects for
// unit commands such as `up`.
QByteArray request(const QString &type, const QJsonObject &args = QJsonObject());

struct Result {
    bool ok = false;
    QString type;       // reply type when ok, for example "status"
    QJsonObject args;   // reply arguments when ok
    QString errorCode;  // daemon error code, or a ClientError value
    QString errorMessage;

    bool isClientError() const { return errorCode.startsWith(QLatin1String("client:")); }
};

// `line` is one response without the trailing newline. Strict like the daemon's serde types: unknown keys, a result
// that is not exactly one of `ok` / `error`, and wrongly typed fields are all ClientError::Malformed.
Result parseResponse(const QByteArray &line);

}  // namespace RmVpnProtocol
