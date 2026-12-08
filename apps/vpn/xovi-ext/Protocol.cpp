#include "Protocol.h"

#include <QJsonDocument>
#include <cmath>

namespace RmVpnProtocol {

namespace {

Result failure(const QString &code, const QString &message)
{
    Result r;
    r.errorCode = code;
    r.errorMessage = message;
    return r;
}

Result malformed(const QString &what)
{
    return failure(ClientError::Malformed, QStringLiteral("malformed response from the VPN service: ") + what);
}

// True when `o` has no key outside `allowed` (serde deny_unknown_fields).
bool onlyKeys(const QJsonObject &o, std::initializer_list<const char *> allowed)
{
    for (auto it = o.begin(); it != o.end(); ++it) {
        bool known = false;
        for (const char *k : allowed) {
            known = known || it.key() == QLatin1String(k);
        }
        if (!known) {
            return false;
        }
    }
    return true;
}

}  // namespace

QByteArray request(const QString &type, const QJsonObject &args)
{
    if (type.isEmpty()) {
        return QByteArray();
    }
    QJsonObject cmd{{QStringLiteral("type"), type}};
    if (!args.isEmpty()) {
        cmd.insert(QStringLiteral("args"), args);
    }
    const QJsonObject root{{QStringLiteral("v"), Version}, {QStringLiteral("cmd"), cmd}};
    const QByteArray line = QJsonDocument(root).toJson(QJsonDocument::Compact) + '\n';
    return line.size() > MaxMessageSize ? QByteArray() : line;
}

Result parseResponse(const QByteArray &line)
{
    // The daemon's limit counts the newline.
    if (line.size() + 1 > MaxMessageSize) {
        return failure(ClientError::TooLong, QStringLiteral("response from the VPN service is too long"));
    }
    QJsonParseError parseError;
    const QJsonDocument doc = QJsonDocument::fromJson(line, &parseError);
    // Never echo the input: no parse detail beyond "not valid JSON".
    if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
        return malformed(QStringLiteral("not valid JSON"));
    }
    const QJsonObject root = doc.object();
    const QJsonValue v = root.value(QStringLiteral("v"));
    // The daemon's `v` is a u32: a string or a fractional number is malformed, not just another version.
    if (!onlyKeys(root, {"v", "result"}) || !v.isDouble() || v.toDouble() != std::floor(v.toDouble())) {
        return malformed(QStringLiteral("unexpected structure"));
    }
    if (v.toDouble() != Version) {
        return failure(ClientError::Version,
                       QStringLiteral("the VPN service speaks a different protocol version, run repair or update"));
    }
    const QJsonValue resultValue = root.value(QStringLiteral("result"));
    if (!resultValue.isObject()) {
        return malformed(QStringLiteral("no result"));
    }
    const QJsonObject result = resultValue.toObject();
    // Exactly one of `ok` and `error`, each an object.
    if (result.size() != 1) {
        return malformed(QStringLiteral("result is not exactly one of ok and error"));
    }
    if (result.contains(QStringLiteral("error"))) {
        const QJsonValue errorValue = result.value(QStringLiteral("error"));
        if (!errorValue.isObject()) {
            return malformed(QStringLiteral("error is not an object"));
        }
        const QJsonObject error = errorValue.toObject();
        const QJsonValue code = error.value(QStringLiteral("code"));
        const QJsonValue message = error.value(QStringLiteral("message"));
        if (!onlyKeys(error, {"code", "message"}) || !code.isString() || code.toString().isEmpty()
            || !message.isString() || message.toString().isEmpty()) {
            return malformed(QStringLiteral("incomplete error"));
        }
        return failure(code.toString(), message.toString());
    }
    if (!result.contains(QStringLiteral("ok")) || !result.value(QStringLiteral("ok")).isObject()) {
        return malformed(QStringLiteral("no ok reply"));
    }
    const QJsonObject ok = result.value(QStringLiteral("ok")).toObject();
    const QJsonValue type = ok.value(QStringLiteral("type"));
    const QJsonValue args = ok.value(QStringLiteral("args"));
    if (!onlyKeys(ok, {"type", "args"}) || !type.isString() || type.toString().isEmpty()
        || (ok.contains(QStringLiteral("args")) && !args.isObject())) {
        return malformed(QStringLiteral("bad reply"));
    }
    Result r;
    r.ok = true;
    r.type = type.toString();
    r.args = args.toObject();
    return r;
}

}  // namespace RmVpnProtocol
