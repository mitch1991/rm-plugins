#pragma once

// QML type `RmVpn 1.0` (import com.rmvpn 1.0): state and commands of rm-vpnd for the quick settings tile and the
// Settings → VPN tab (profile and home commands: T15d). A pure socket client with no network logic; secrets only
// pass through requests to the daemon, never into a property, log or signal.

#include <QJsonObject>
#include <QObject>
#include <QString>
#include <QTimer>
#include <QVariantList>
#include <QVariantMap>
#include <functional>

#include "Protocol.h"

class RmVpn : public QObject
{
    Q_OBJECT
    // "off", "connecting", "on", "error", or "unavailable" when the daemon cannot be reached.
    Q_PROPERTY(QString state READ state NOTIFY changed)
    Q_PROPERTY(QString reason READ reason NOTIFY changed)
    Q_PROPERTY(bool hasProfile READ hasProfile NOTIFY changed)
    // Profile without secrets (endpoint, server_public_key, has_preshared_key, addresses, dns, mtu, ...).
    Q_PROPERTY(QVariantMap profile READ profile NOTIFY changed)
    Q_PROPERTY(QString publicKey READ publicKey NOTIFY changed)
    // Seconds since the last handshake, -1 when there was none.
    Q_PROPERTY(qlonglong lastHandshakeSecs READ lastHandshakeSecs NOTIFY changed)
    Q_PROPERTY(qlonglong rxBytes READ rxBytes NOTIFY changed)
    Q_PROPERTY(qlonglong txBytes READ txBytes NOTIFY changed)
    Q_PROPERTY(bool homeNetwork READ homeNetwork NOTIFY changed)
    Q_PROPERTY(bool killSwitch READ killSwitch NOTIFY changed)
    // Status refresh interval in milliseconds, 0 (default) means only on `refresh()`.
    Q_PROPERTY(int pollIntervalMs READ pollIntervalMs WRITE setPollIntervalMs NOTIFY pollIntervalMsChanged)

public:
    explicit RmVpn(QObject *parent = nullptr);
    ~RmVpn() override;

    QString state() const { return m_state; }
    QString reason() const { return m_reason; }
    bool hasProfile() const { return !m_profile.isEmpty(); }
    QVariantMap profile() const { return m_profile; }
    QString publicKey() const { return m_publicKey; }
    qlonglong lastHandshakeSecs() const { return m_lastHandshakeSecs; }
    qlonglong rxBytes() const { return m_rxBytes; }
    qlonglong txBytes() const { return m_txBytes; }
    bool homeNetwork() const { return m_homeNetwork; }
    bool killSwitch() const { return m_killSwitch; }
    int pollIntervalMs() const { return m_timer.interval() > 0 && m_timer.isActive() ? m_timer.interval() : 0; }
    void setPollIntervalMs(int ms);
    // For tests; production always uses the daemon's fixed socket path.
    void setSocketPath(const QString &path) { m_socketPath = path; }
    void setRequestTimeoutMs(int ms) { m_requestTimeoutMs = ms; }

    Q_INVOKABLE void refresh();
    Q_INVOKABLE void up() { command(QStringLiteral("up")); }
    Q_INVOKABLE void down() { command(QStringLiteral("down")); }
    // Path of a WireGuard .conf the user copied to the tablet; the daemon imports and deletes it.
    Q_INVOKABLE void importConf(const QString &path);

signals:
    void changed();
    void pollIntervalMsChanged();
    // A command failed. `code` is the daemon's error code ("no_profile", "kernel_not_supported", ...) or one of
    // RmVpnProtocol::ClientError ("client:unreachable", "client:too_long", ...).
    void commandFailed(const QString &code, const QString &message);

private:
    using Handler = std::function<void(const RmVpnProtocol::Result &)>;

    // Sends one request on its own connection and calls `onOk` for a successful reply, or `onFail` after
    // commandFailed.
    void send(const QString &type, const QJsonObject &args, Handler onOk, std::function<void()> onFail = {});
    void command(const QString &type, const QJsonObject &args = QJsonObject());
    void fail(const QString &code, const QString &message);
    void applyStatus(const QJsonObject &status);
    void setUnavailable(const QString &message);

    QString m_state = QStringLiteral("unavailable");
    QString m_reason;
    QVariantMap m_profile;
    QString m_publicKey;
    qlonglong m_lastHandshakeSecs = -1;
    qlonglong m_rxBytes = 0;
    qlonglong m_txBytes = 0;
    bool m_homeNetwork = false;
    bool m_killSwitch = false;
    QTimer m_timer;
    QString m_socketPath;
    int m_requestTimeoutMs = 10000;
    bool m_statusPending = false;
    bool m_refreshAgain = false;
};
