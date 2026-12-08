#include "Protocol.h"

#include <QJsonDocument>

namespace RmVpnProtocol {

namespace {

Result failure(const QString &message, const QString &code = QStringLiteral("client"))
{
    Result r;
    r.errorCode = code;
    r.errorMessage = message;
    return r;
}

}  // namespace

QByteArray request(const QString &type, const QJsonObject &args)
{
    QJsonObject cmd{{QStringLiteral("type"), type}};
    if (!args.isEmpty()) {
        cmd.insert(QStringLiteral("args"), args);
    }
    const QJsonObject root{{QStringLiteral("v"), Version}, {QStringLiteral("cmd"), cmd}};
    return QJsonDocument(root).toJson(QJsonDocument::Compact) + '\n';
}

Result parseResponse(const QByteArray &line)
{
    if (line.size() > MaxMessageSize) {
        return failure(QStringLiteral("response from the VPN service is too long"));
    }
    QJsonParseError parseError;
    const QJsonDocument doc = QJsonDocument::fromJson(line, &parseError);
    // The parse error text names an offset only, never the content.
    if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
        return failure(QStringLiteral("response from the VPN service is not valid JSON"));
    }
    const QJsonObject root = doc.object();
    if (root.value(QStringLiteral("v")).toInt(-1) != Version) {
        return failure(QStringLiteral("the VPN service speaks a different protocol version, run repair or update"));
    }
    const QJsonObject result = root.value(QStringLiteral("result")).toObject();
    if (result.contains(QStringLiteral("error"))) {
        const QJsonObject error = result.value(QStringLiteral("error")).toObject();
        const QString code = error.value(QStringLiteral("code")).toString();
        const QString message = error.value(QStringLiteral("message")).toString();
        if (code.isEmpty()) {
            return failure(QStringLiteral("malformed error from the VPN service"));
        }
        return failure(message, code);
    }
    const QJsonObject ok = result.value(QStringLiteral("ok")).toObject();
    const QString type = ok.value(QStringLiteral("type")).toString();
    if (type.isEmpty()) {
        return failure(QStringLiteral("malformed response from the VPN service"));
    }
    Result r;
    r.ok = true;
    r.type = type;
    r.args = ok.value(QStringLiteral("args")).toObject();
    return r;
}

}  // namespace RmVpnProtocol
