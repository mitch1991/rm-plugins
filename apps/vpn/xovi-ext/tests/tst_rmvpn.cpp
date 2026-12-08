#include <QLocalServer>
#include <QLocalSocket>
#include <QSignalSpy>
#include <QtTest>

#include "RmVpn.h"

// RmVpn against a fake daemon on a temporary socket.
class RmVpnTest : public QObject
{
    Q_OBJECT
    QTemporaryDir dir;
    QLocalServer server;
    QByteArray reply;  // empty: the fake daemon never answers
    // Every request, in order: a command is followed by a status refresh.
    QList<QByteArray> requests;

    void serve()
    {
        connect(&server, &QLocalServer::newConnection, this, [this] {
            QLocalSocket *c = server.nextPendingConnection();
            connect(c, &QLocalSocket::disconnected, c, &QObject::deleteLater);
            connect(c, &QLocalSocket::readyRead, c, [this, c] {
                requests.append(c->readAll());
                if (!reply.isEmpty()) {
                    c->write(reply);
                    c->flush();
                }
            });
        });
    }

private slots:
    void initTestCase()
    {
        QVERIFY(dir.isValid());
        QVERIFY(server.listen(dir.filePath("s.sock")));
        serve();
    }

    void init() { requests.clear(); }

    void statusFillsProperties()
    {
        reply = R"({"v":1,"result":{"ok":{"type":"status","args":{"status":{"state":"on","reason":null,)"
                R"("profile":{"endpoint":"vpn.example.com:51820"},"public_key":"PUB","last_handshake_secs":12,)"
                R"("rx_bytes":100,"tx_bytes":200,"home_network":true,"kill_switch":false}}}}})"
                "\n";
        RmVpn vpn;
        vpn.setSocketPath(server.fullServerName());
        QCOMPARE(vpn.state(), QStringLiteral("unavailable"));
        QSignalSpy spy(&vpn, &RmVpn::changed);
        vpn.refresh();
        QVERIFY(spy.wait(2000));
        QCOMPARE(vpn.state(), QStringLiteral("on"));
        QVERIFY(vpn.hasProfile());
        QCOMPARE(vpn.publicKey(), QStringLiteral("PUB"));
        QCOMPARE(vpn.lastHandshakeSecs(), 12);
        QCOMPARE(vpn.rxBytes(), 100);
        QVERIFY(vpn.homeNetwork());
        QCOMPARE(requests.last(), QByteArray("{\"cmd\":{\"type\":\"status\"},\"v\":1}\n"));
    }

    void daemonErrorEmitsCommandFailed()
    {
        reply = R"({"v":1,"result":{"error":{"code":"no_profile","message":"set up first"}}})" "\n";
        RmVpn vpn;
        vpn.setSocketPath(server.fullServerName());
        QSignalSpy spy(&vpn, &RmVpn::commandFailed);
        vpn.up();
        QVERIFY(spy.wait(2000));
        QCOMPARE(spy.first().at(0).toString(), QStringLiteral("no_profile"));
    }

    void setProfileSendsOnlyKnownFields()
    {
        reply = "{\"v\":1,\"result\":{\"ok\":{\"type\":\"done\"}}}\n";
        RmVpn vpn;
        vpn.setSocketPath(server.fullServerName());
        vpn.setProfile({{"endpoint", "vpn.example.com:51820"}, {"server_public_key", "K"},
                        {"addresses", QStringList{"10.99.0.2/32"}}, {"dns", QStringList{"10.99.0.1"}},
                        {"mtu", 1380}, {"junk", "x"}});
        QTRY_VERIFY(!requests.isEmpty());
        const QByteArray request = requests.first();
        QVERIFY(request.contains("set_profile"));
        QVERIFY(!request.contains("junk"));
        QVERIFY(!request.contains("preshared_key"));
        QVERIFY(request.contains("\"mtu\":1380"));
    }

    // An empty field means "daemon default"; text that is no whole number must reach the daemon as given so it is
    // rejected there, not turned into 0 (keepalive 0 means "off").
    void setProfileOptionalNumbers()
    {
        reply = "{\"v\":1,\"result\":{\"ok\":{\"type\":\"done\"}}}\n";
        RmVpn vpn;
        vpn.setSocketPath(server.fullServerName());
        vpn.setProfile({{"endpoint", "e:1"}, {"mtu", ""}, {"persistent_keepalive", "25"}});
        QTRY_VERIFY(!requests.isEmpty());
        QVERIFY(!requests.first().contains("mtu"));
        QVERIFY(requests.first().contains("\"persistent_keepalive\":25"));

        requests.clear();
        vpn.setProfile({{"endpoint", "e:1"}, {"mtu", "abc"}, {"persistent_keepalive", 1380.5}});
        QTRY_VERIFY(!requests.isEmpty());
        QVERIFY(requests.first().contains("\"mtu\":\"abc\""));
        QVERIFY(requests.first().contains("\"persistent_keepalive\":1380.5"));
    }

    void unreachableDaemonIsUnavailable()
    {
        RmVpn vpn;
        vpn.setSocketPath(dir.filePath("missing.sock"));
        QSignalSpy spy(&vpn, &RmVpn::commandFailed);
        vpn.refresh();
        // Qt reports a missing socket from inside connectToServer, before any event loop runs.
        QVERIFY(spy.count() == 1 || spy.wait(2000));
        QCOMPARE(spy.first().at(0).toString(), QStringLiteral("client:unreachable"));
        QCOMPARE(vpn.state(), QStringLiteral("unavailable"));
    }

    void tooLongRequestFailsWithoutConnecting()
    {
        RmVpn vpn;
        vpn.setSocketPath(server.fullServerName());
        QSignalSpy failed(&vpn, &RmVpn::commandFailed);
        QSignalSpy changed(&vpn, &RmVpn::changed);
        vpn.importConf(QString(RmVpnProtocol::MaxMessageSize, QLatin1Char('a')));
        QCOMPARE(failed.count(), 1);
        QCOMPARE(failed.first().at(0).toString(), QStringLiteral("client:too_long"));
        QCOMPARE(changed.count(), 0);
        // Give a connection that should not exist the chance to arrive.
        QTest::qWait(100);
        QVERIFY(requests.isEmpty());
    }

    void tooLongResponseFails()
    {
        reply = QByteArray(RmVpnProtocol::MaxMessageSize, 'x');
        RmVpn vpn;
        vpn.setSocketPath(server.fullServerName());
        QSignalSpy spy(&vpn, &RmVpn::commandFailed);
        vpn.refresh();
        QVERIFY(spy.wait(2000));
        QCOMPARE(spy.first().at(0).toString(), QStringLiteral("client:too_long"));
        QCOMPARE(vpn.state(), QStringLiteral("unavailable"));
    }

    void refreshWhilePendingSendsOneFollowUp()
    {
        reply = R"({"v":1,"result":{"ok":{"type":"status","args":{"status":{"state":"off"}}}}})" "\n";
        RmVpn vpn;
        vpn.setSocketPath(server.fullServerName());
        vpn.refresh();
        vpn.refresh();
        vpn.refresh();
        QTRY_COMPARE(requests.size(), 2);
        QTest::qWait(100);
        QCOMPARE(requests.size(), 2);
        QCOMPARE(vpn.state(), QStringLiteral("off"));
    }

    void silentDaemonTimesOut()
    {
        reply.clear();
        RmVpn vpn;
        vpn.setSocketPath(server.fullServerName());
        vpn.setRequestTimeoutMs(100);
        QSignalSpy spy(&vpn, &RmVpn::commandFailed);
        vpn.refresh();
        QVERIFY(spy.wait(2000));
        QCOMPARE(spy.first().at(0).toString(), QStringLiteral("client:unreachable"));
        // The guard is released, so the next refresh is sent.
        vpn.refresh();
        QTRY_COMPARE(requests.size(), 2);
    }

    void destroyedWhileRequestPending()
    {
        reply.clear();
        auto *vpn = new RmVpn;
        vpn->setSocketPath(server.fullServerName());
        vpn->refresh();
        QTRY_COMPARE(requests.size(), 1);
        delete vpn;
        QTest::qWait(50);
    }

    void listHomesRejectsWrongReplyType()
    {
        reply = R"({"v":1,"result":{"ok":{"type":"homes","args":{"homes":[{"gateway_ipv4":"192.168.1.1"}]}}}})" "\n";
        RmVpn vpn;
        vpn.setSocketPath(server.fullServerName());
        QSignalSpy failed(&vpn, &RmVpn::commandFailed);
        QSignalSpy homes(&vpn, &RmVpn::homesChanged);
        vpn.listHomes();
        QVERIFY(homes.wait(2000));
        QCOMPARE(vpn.homes().size(), 1);

        reply = "{\"v\":1,\"result\":{\"ok\":{\"type\":\"done\"}}}\n";
        vpn.listHomes();
        QVERIFY(failed.wait(2000));
        QCOMPARE(failed.first().at(0).toString(), QStringLiteral("client:malformed"));
        QCOMPARE(homes.count(), 1);
        QCOMPARE(vpn.homes().size(), 1);
    }

    void malformedReplyIsUnavailable()
    {
        reply = "garbage\n";
        RmVpn vpn;
        vpn.setSocketPath(server.fullServerName());
        QSignalSpy spy(&vpn, &RmVpn::commandFailed);
        vpn.refresh();
        QVERIFY(spy.wait(2000));
        QCOMPARE(vpn.state(), QStringLiteral("unavailable"));
    }
};

QTEST_GUILESS_MAIN(RmVpnTest)
#include "tst_rmvpn.moc"
