#include "RmVpn.h"

#include <QJsonArray>
#include <QLocalSocket>
#include <memory>

namespace {

// DESIGN §9: rm_common::paths::SOCKET_PATH.
const QString SocketPath = QStringLiteral("/run/rm-vpn.sock");

}  // namespace

RmVpn::RmVpn(QObject *parent) : QObject(parent)
{
    m_socketPath = SocketPath;
    connect(&m_timer, &QTimer::timeout, this, &RmVpn::refresh);
}

RmVpn::~RmVpn()
{
    // Pending sockets are children; ~QObject would delete them after this object is gone, and their abort() would
    // run the request callbacks on it. Cut them off first.
    for (QLocalSocket *socket : findChildren<QLocalSocket *>(Qt::FindDirectChildrenOnly)) {
        socket->disconnect();
        delete socket;
    }
}

void RmVpn::setPollIntervalMs(int ms)
{
    if (qMax(ms, 0) == pollIntervalMs()) {
        return;
    }
    if (ms <= 0) {
        m_timer.stop();
    } else {
        m_timer.start(ms);
    }
    emit pollIntervalMsChanged();
}

void RmVpn::refresh()
{
    // A slow daemon must not pile up requests. The pending reply may predate a command that just succeeded, so one
    // more status request follows it.
    if (m_statusPending) {
        m_refreshAgain = true;
        return;
    }
    m_statusPending = true;
    m_refreshAgain = false;
    auto settled = [this] {
        m_statusPending = false;
        if (m_refreshAgain) {
            refresh();
        }
    };
    send(
        QStringLiteral("status"), QJsonObject(),
        [this, settled](const RmVpnProtocol::Result &r) {
            if (r.type != QLatin1String("status")) {
                setUnavailable(QStringLiteral("unexpected reply to status"));
            } else {
                applyStatus(r.args.value(QStringLiteral("status")).toObject());
            }
            settled();
        },
        settled);
}

void RmVpn::command(const QString &type, const QJsonObject &args)
{
    send(type, args, [this, type](const RmVpnProtocol::Result &) {
        emit commandSucceeded(type);
        refresh();
    });
}

void RmVpn::setKillSwitch(bool enabled)
{
    command(QStringLiteral("set_kill_switch"), {{QStringLiteral("enabled"), enabled}});
}

void RmVpn::setProfile(const QVariantMap &profile)
{
    // Keys the caller did not give are left out, and values go as given (no toString()/toStringList() coercion), so
    // the daemon names the exact field and problem instead of seeing an empty string.
    QJsonObject args;
    for (const char *key : {"endpoint", "server_public_key", "addresses", "dns"}) {
        const QVariant v = profile.value(QLatin1String(key));
        if (v.isValid() && !v.isNull()) {
            args.insert(QLatin1String(key), QJsonValue::fromVariant(v));
        }
    }
    // An empty pre-shared key field is left out, which keeps the saved key; only remove_preshared_key removes it.
    const QVariant psk = profile.value(QStringLiteral("preshared_key"));
    if (psk.isValid() && !psk.isNull() && !(psk.typeId() == QMetaType::QString && psk.toString().isEmpty())) {
        args.insert(QStringLiteral("preshared_key"), QJsonValue::fromVariant(psk));
    }
    // Sent only when true, like the Rust client, so a plain save carries no new field. Anything not a bool goes as
    // given, so the daemon rejects it instead of it being read as false.
    const QVariant remove = profile.value(QStringLiteral("remove_preshared_key"));
    const bool isBool = remove.typeId() == QMetaType::Bool;
    if (remove.isValid() && !remove.isNull() && (!isBool || remove.toBool())) {
        args.insert(QStringLiteral("remove_preshared_key"), QJsonValue::fromVariant(remove));
    }
    for (const char *key : {"mtu", "persistent_keepalive"}) {
        const QVariant v = profile.value(QLatin1String(key));
        // Unset or an empty text field: leave it out (daemon default). Anything else that is no whole number goes as
        // given, so the daemon rejects it instead of it silently becoming 0 (keepalive 0 means "off").
        const bool isString = v.typeId() == QMetaType::QString;
        if (!v.isValid() || v.isNull() || (isString && v.toString().trimmed().isEmpty())) {
            continue;
        }
        // Through the (trimmed) text so 1380.5 is not truncated; 64-bit so an out-of-range number still goes as a
        // number and the daemon reports the range, not the type.
        bool ok = false;
        const qlonglong n = v.toString().trimmed().toLongLong(&ok);
        args.insert(QLatin1String(key), ok ? QJsonValue(n) : QJsonValue::fromVariant(v));
    }
    command(QStringLiteral("set_profile"), args);
}

void RmVpn::importConf(const QString &path)
{
    command(QStringLiteral("import_conf"), {{QStringLiteral("path"), path}});
}

void RmVpn::markHome()
{
    send(QStringLiteral("mark_home"), QJsonObject(), [this](const RmVpnProtocol::Result &) {
        refresh();
        listHomes();
    });
}

void RmVpn::listHomes()
{
    // Requests overlap (each has its own connection), so only the reply to the latest one may set the list;
    // an older one arriving last would bring back a home that was just removed.
    const quint64 seq = ++m_homesSeq;
    send(QStringLiteral("list_homes"), QJsonObject(), [this, seq](const RmVpnProtocol::Result &r) {
        if (seq != m_homesSeq) {
            return;
        }
        const QJsonValue homes = r.args.value(QStringLiteral("homes"));
        if (r.type != QLatin1String("homes") || !homes.isArray()) {
            fail(QStringLiteral("list_homes"), RmVpnProtocol::ClientError::Malformed,
                 QStringLiteral("unexpected reply to list_homes"));
            return;
        }
        m_homes = homes.toArray().toVariantList();
        emit homesChanged();
    });
}

void RmVpn::removeHome(const QString &gatewayIpv4, const QString &gatewayMac, const QString &ssid)
{
    // The daemon matches on gateway and MAC, so a list changed meanwhile cannot make this remove another network.
    const QJsonObject args{
        {QStringLiteral("gateway_ipv4"), gatewayIpv4},
        {QStringLiteral("gateway_mac"), gatewayMac},
        {QStringLiteral("ssid"), ssid.isEmpty() ? QJsonValue(QJsonValue::Null) : QJsonValue(ssid)},
    };
    // homeNetwork in the status can change with the list.
    send(QStringLiteral("remove_home"), args, [this](const RmVpnProtocol::Result &) {
        refresh();
        listHomes();
    });
}

void RmVpn::send(const QString &type, const QJsonObject &args, Handler onOk, std::function<void()> onFail)
{
    const QByteArray payload = RmVpnProtocol::request(type, args);
    // Too long for the daemon to accept (for example a huge profile field). The daemon is not at fault, so the
    // state stays as it is; only the command fails.
    if (payload.isEmpty()) {
        fail(type, RmVpnProtocol::ClientError::TooLong, QStringLiteral("the request is too long for the VPN service"));
        if (onFail) {
            onFail();
        }
        return;
    }
    auto *socket = new QLocalSocket(this);
    auto *timer = new QTimer(socket);
    auto buffer = std::make_shared<QByteArray>();
    auto done = std::make_shared<bool>(false);

    // Runs once: the first of reply, error, timeout or disconnect wins.
    auto finish = [this, type, socket, done, onOk, onFail](const RmVpnProtocol::Result &r) {
        if (*done) {
            return;
        }
        *done = true;
        socket->abort();
        socket->deleteLater();
        if (!r.ok) {
            if (r.isClientError()) {
                setUnavailable(r.errorMessage);
            }
            fail(type, r.errorCode, r.errorMessage);
            if (onFail) {
                onFail();
            }
            return;
        }
        onOk(r);
    };
    auto failClient = [finish](const QString &code, const QString &message) {
        RmVpnProtocol::Result r;
        r.errorCode = code;
        r.errorMessage = message;
        finish(r);
    };

    timer->setSingleShot(true);
    connect(timer, &QTimer::timeout, socket, [failClient] {
        failClient(RmVpnProtocol::ClientError::Unreachable, QStringLiteral("the VPN service did not answer"));
    });
    connect(socket, &QLocalSocket::connected, socket, [socket, payload] { socket->write(payload); });
    connect(socket, &QLocalSocket::readyRead, socket, [socket, buffer, finish, failClient] {
        buffer->append(socket->readAll());
        const qsizetype nl = buffer->indexOf('\n');
        if (nl >= 0) {
            finish(RmVpnProtocol::parseResponse(buffer->left(nl)));
        } else if (buffer->size() >= RmVpnProtocol::MaxMessageSize) {
            failClient(RmVpnProtocol::ClientError::TooLong, QStringLiteral("response from the VPN service is too long"));
        }
    });
    connect(socket, &QLocalSocket::errorOccurred, socket, [failClient](QLocalSocket::LocalSocketError) {
        failClient(RmVpnProtocol::ClientError::Unreachable, QStringLiteral("cannot reach the VPN service"));
    });
    connect(socket, &QLocalSocket::disconnected, socket, [failClient] {
        failClient(RmVpnProtocol::ClientError::Unreachable, QStringLiteral("the VPN service closed the connection"));
    });
    // The timeout covers connecting too: a daemon that never accepts must not keep the request alive.
    timer->start(m_requestTimeoutMs);
    socket->connectToServer(m_socketPath);
}

void RmVpn::fail(const QString &type, const QString &code, const QString &message)
{
    emit commandFailed(code, message, type);
}

void RmVpn::setUnavailable(const QString &message)
{
    m_state = QStringLiteral("unavailable");
    m_reason = message;
    emit changed();
}

// The QR matrix, or an empty list unless it has a QR code's shape: a side of 21 + 4k modules (21..177), every row
// that long, only '0' / '1'. Also bounds what the page draws.
static QStringList qrRows(const QJsonArray &rows)
{
    const qsizetype side = rows.size();
    if (side < 21 || side > 177 || (side - 21) % 4 != 0)
        return {};
    QStringList out;
    for (const QJsonValue &row : rows) {
        const QString text = row.toString();
        if (text.size() != side)
            return {};
        for (const QChar c : text) {
            if (c != u'0' && c != u'1')
                return {};
        }
        out.append(text);
    }
    return out;
}

void RmVpn::applyStatus(const QJsonObject &status)
{
    m_state = status.value(QStringLiteral("state")).toString(QStringLiteral("unknown"));
    m_reason = status.value(QStringLiteral("reason")).toString();
    m_profile = status.value(QStringLiteral("profile")).toObject().toVariantMap();
    m_publicKey = status.value(QStringLiteral("public_key")).toString();
    m_lastHandshakeSecs = status.value(QStringLiteral("last_handshake_secs")).isNull()
        ? -1
        : static_cast<qlonglong>(status.value(QStringLiteral("last_handshake_secs")).toDouble(-1));
    m_rxBytes = static_cast<qlonglong>(status.value(QStringLiteral("rx_bytes")).toDouble());
    m_txBytes = static_cast<qlonglong>(status.value(QStringLiteral("tx_bytes")).toDouble());
    m_homeNetwork = status.value(QStringLiteral("home_network")).toBool();
    m_killSwitch = status.value(QStringLiteral("kill_switch")).toBool();
    m_publicKeyQr = qrRows(status.value(QStringLiteral("public_key_qr")).toArray());
    m_version = status.value(QStringLiteral("version")).toString();
    emit changed();
}
