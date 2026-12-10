#pragma once

// QML type `RmVpn 1.0` (import com.rmvpn 1.0): state and commands of rm-vpnd for the quick settings tile and the
// Settings → VPN tab. A pure socket client: no network logic and no keys. Secrets only pass through `setProfile`
// on their way to the daemon; they are never stored in a property, logged or put in a signal.

#include <QJsonObject>
#include <QObject>
#include <QString>
#include <QStringList>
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
    // QR code of publicKey: square rows of '1' (dark) and '0' (light) modules without the quiet zone. Empty without a
    // key, and when the daemon sent anything else (no QR is better than an unscannable one).
    Q_PROPERTY(QStringList publicKeyQr READ publicKeyQr NOTIFY changed)
    // Seconds since the last handshake, -1 when there was none.
    Q_PROPERTY(qlonglong lastHandshakeSecs READ lastHandshakeSecs NOTIFY changed)
    Q_PROPERTY(qlonglong rxBytes READ rxBytes NOTIFY changed)
    Q_PROPERTY(qlonglong txBytes READ txBytes NOTIFY changed)
    Q_PROPERTY(bool homeNetwork READ homeNetwork NOTIFY changed)
    Q_PROPERTY(bool killSwitch READ killSwitch NOTIFY changed)
    Q_PROPERTY(QVariantList homes READ homes NOTIFY homesChanged)
    // Version of rm-vpnd, empty until a status arrives.
    Q_PROPERTY(QString version READ version NOTIFY changed)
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
    QStringList publicKeyQr() const { return m_publicKeyQr; }
    qlonglong lastHandshakeSecs() const { return m_lastHandshakeSecs; }
    qlonglong rxBytes() const { return m_rxBytes; }
    qlonglong txBytes() const { return m_txBytes; }
    bool homeNetwork() const { return m_homeNetwork; }
    bool killSwitch() const { return m_killSwitch; }
    QVariantList homes() const { return m_homes; }
    QString version() const { return m_version; }
    int pollIntervalMs() const { return m_timer.interval() > 0 && m_timer.isActive() ? m_timer.interval() : 0; }
    void setPollIntervalMs(int ms);
    // For tests; production always uses the daemon's fixed socket path.
    void setSocketPath(const QString &path) { m_socketPath = path; }
    void setRequestTimeoutMs(int ms) { m_requestTimeoutMs = ms; }

    Q_INVOKABLE void refresh();
    Q_INVOKABLE void up() { command(QStringLiteral("up")); }
    Q_INVOKABLE void down() { command(QStringLiteral("down")); }
    Q_INVOKABLE void generateKeys() { command(QStringLiteral("generate_keys")); }
    // Marks the current network as home, then reloads status and `homes`.
    Q_INVOKABLE void markHome();
    Q_INVOKABLE void setKillSwitch(bool enabled);
    // Keys: endpoint, server_public_key, preshared_key (optional; empty keeps the saved one), remove_preshared_key
    // (bool), addresses, dns (string lists), mtu and persistent_keepalive (optional). Other keys are dropped, missing
    // ones left out. The daemon validates everything.
    Q_INVOKABLE void setProfile(const QVariantMap &profile);
    // Path of a WireGuard .conf the user copied to the tablet; the daemon imports and deletes it.
    Q_INVOKABLE void importConf(const QString &path);
    Q_INVOKABLE void listHomes();
    Q_INVOKABLE void removeHome(const QString &gatewayIpv4, const QString &gatewayMac, const QString &ssid);

signals:
    void changed();
    void homesChanged();
    void pollIntervalMsChanged();
    // A command failed. `code` is the daemon's error code ("no_profile", "kernel_not_supported", ...) or one of
    // RmVpnProtocol::ClientError ("client:unreachable", "client:too_long", ...). `type` is the request that failed
    // ("status", "set_profile", ...), so a page can tell a failed poll from a failed command.
    void commandFailed(const QString &code, const QString &message, const QString &type);
    // The daemon accepted a command ("set_profile", "generate_keys", ...); `changed` also fires for every status poll.
    void commandSucceeded(const QString &type);

private:
    using Handler = std::function<void(const RmVpnProtocol::Result &)>;

    // Sends one request on its own connection and calls `onOk` for a successful reply, or `onFail` after
    // commandFailed.
    void send(const QString &type, const QJsonObject &args, Handler onOk, std::function<void()> onFail = {});
    void command(const QString &type, const QJsonObject &args = QJsonObject());
    void fail(const QString &type, const QString &code, const QString &message);
    void applyStatus(const QJsonObject &status);
    void setUnavailable(const QString &message);

    QString m_state = QStringLiteral("unavailable");
    QString m_reason;
    QVariantMap m_profile;
    QString m_publicKey;
    QStringList m_publicKeyQr;
    qlonglong m_lastHandshakeSecs = -1;
    qlonglong m_rxBytes = 0;
    qlonglong m_txBytes = 0;
    bool m_homeNetwork = false;
    bool m_killSwitch = false;
    QVariantList m_homes;
    QString m_version;
    QTimer m_timer;
    QString m_socketPath;
    int m_requestTimeoutMs = 10000;
    bool m_statusPending = false;
    bool m_refreshAgain = false;
    quint64 m_homesSeq = 0;
};
