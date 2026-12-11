#include <QLocalServer>
#include <QLocalSocket>
#include <QSignalSpy>
#include <QtTest>

#include "Gate.h"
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

    // A JSON list of `side` rows of `side` dark modules.
    static QByteArray qrJson(int side)
    {
        QByteArrayList rows(side, '"' + QByteArray(side, '1') + '"');
        return '[' + rows.join(',') + ']';
    }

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

    void gateAttachesOnlyToXochitl()
    {
        QVERIFY(rmvpnShouldAttach("xochitl"));
        QVERIFY(!rmvpnShouldAttach("xochitl-cli"));
        QVERIFY(!rmvpnShouldAttach("rm-userauth"));
        QVERIFY(!rmvpnShouldAttach(""));
        QVERIFY(!rmvpnShouldAttach(nullptr));
    }

    void statusFillsProperties()
    {
        reply = R"({"v":1,"result":{"ok":{"type":"status","args":{"status":{"state":"on","reason":null,)"
                R"("profile":{"endpoint":"vpn.example.com:51820"},"public_key":"PUB","last_handshake_secs":12,)"
                R"("rx_bytes":100,"tx_bytes":200,"home_network":true,"kill_switch":false,)"
                R"("public_key_qr":)" + qrJson(21) + R"(,"version":"0.1.0"}}}}})"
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
        QCOMPARE(vpn.publicKeyQr().size(), 21);
        QCOMPARE(vpn.publicKeyQr().first(), QString(21, u'1'));
        QCOMPARE(vpn.version(), QStringLiteral("0.1.0"));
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
        QCOMPARE(spy.first().at(2).toString(), QStringLiteral("up"));
    }

    // The request of one type. Each request has its own connection, so a command and its follow-up refresh can
    // arrive in either order.
    QByteArray sent(const QByteArray &type)
    {
        for (const QByteArray &r : std::as_const(requests)) {
            if (r.contains("\"type\":\"" + type + "\"")) {
                return r;
            }
        }
        return {};
    }

    void setProfileSendsOnlyKnownFields()
    {
        reply = "{\"v\":1,\"result\":{\"ok\":{\"type\":\"done\"}}}\n";
        RmVpn vpn;
        vpn.setSocketPath(server.fullServerName());
        vpn.setProfile({{"endpoint", "vpn.example.com:51820"}, {"server_public_key", "K"},
                        {"addresses", QStringList{"10.99.0.2/32"}}, {"dns", QStringList{"10.99.0.1"}},
                        {"preshared_key", ""}, {"mtu", 1380}, {"junk", "x"}});
        QTRY_VERIFY(!sent("set_profile").isEmpty());
        const QByteArray request = sent("set_profile");
        QVERIFY(!request.contains("junk"));
        QVERIFY(!request.contains("preshared_key"));
        QVERIFY(request.contains("\"addresses\":[\"10.99.0.2/32\"]"));
        QVERIFY(request.contains("\"mtu\":1380"));
        // Left out, so the daemon keeps a saved key.
        QVERIFY(!request.contains("remove_preshared_key"));
    }

    // Only `true` is sent; `false` is left out like in the Rust client, and a non-bool goes as given to be rejected.
    void setProfilePassesThePresharedKeyRemoval_data()
    {
        QTest::addColumn<QVariant>("remove");
        QTest::addColumn<QByteArray>("expected");
        QTest::newRow("true") << QVariant(true) << QByteArray("\"remove_preshared_key\":true");
        QTest::newRow("false") << QVariant(false) << QByteArray();
        QTest::newRow("text") << QVariant(QStringLiteral("yes")) << QByteArray("\"remove_preshared_key\":\"yes\"");
    }

    void setProfilePassesThePresharedKeyRemoval()
    {
        QFETCH(QVariant, remove);
        QFETCH(QByteArray, expected);
        reply = "{\"v\":1,\"result\":{\"ok\":{\"type\":\"done\"}}}\n";
        RmVpn vpn;
        vpn.setSocketPath(server.fullServerName());
        vpn.setProfile({{"endpoint", "e:1"}, {"preshared_key", ""}, {"remove_preshared_key", remove}});
        QTRY_VERIFY(!sent("set_profile").isEmpty());
        const QByteArray request = sent("set_profile");
        QCOMPARE(request.contains("remove_preshared_key"), !expected.isEmpty());
        QVERIFY(expected.isEmpty() || request.contains(expected));
        QVERIFY(!request.contains("\"preshared_key\""));
    }

    // An empty field means "daemon default"; anything that is no whole number must reach the daemon as given so it
    // is rejected there, not turned into 0 (keepalive 0 means "off"). Missing keys are left out, not sent as "".
    void setProfileOptionalNumbers_data()
    {
        QTest::addColumn<QVariant>("mtu");
        QTest::addColumn<QByteArray>("expected");
        QTest::newRow("empty") << QVariant(QStringLiteral(" ")) << QByteArray();
        QTest::newRow("numeric text") << QVariant(QStringLiteral(" 1380 ")) << QByteArray("\"mtu\":1380");
        QTest::newRow("beyond int") << QVariant(QStringLiteral("99999999999")) << QByteArray("\"mtu\":99999999999");
        QTest::newRow("not a number") << QVariant(QStringLiteral("abc")) << QByteArray("\"mtu\":\"abc\"");
        QTest::newRow("fraction") << QVariant(1380.5) << QByteArray("\"mtu\":1380.5");
        QTest::newRow("list") << QVariant(QVariantList{1}) << QByteArray("\"mtu\":[1]");
    }

    void setProfileOptionalNumbers()
    {
        QFETCH(QVariant, mtu);
        QFETCH(QByteArray, expected);
        reply = "{\"v\":1,\"result\":{\"ok\":{\"type\":\"done\"}}}\n";
        RmVpn vpn;
        vpn.setSocketPath(server.fullServerName());
        vpn.setProfile({{"endpoint", "e:1"}, {"mtu", mtu}});
        QTRY_VERIFY(!sent("set_profile").isEmpty());
        const QByteArray request = sent("set_profile");
        QCOMPARE(request.contains("mtu"), !expected.isEmpty());
        QVERIFY(expected.isEmpty() || request.contains(expected));
        QVERIFY(!request.contains("server_public_key"));
        QVERIFY(!request.contains("persistent_keepalive"));
    }

    void commandRequestShapes()
    {
        reply = "{\"v\":1,\"result\":{\"ok\":{\"type\":\"done\"}}}\n";
        RmVpn vpn;
        vpn.setSocketPath(server.fullServerName());
        QSignalSpy succeeded(&vpn, &RmVpn::commandSucceeded);
        vpn.setKillSwitch(true);
        QTRY_VERIFY(sent("set_kill_switch").contains("\"args\":{\"enabled\":true}"));
        vpn.generateKeys();
        QTRY_VERIFY(!sent("generate_keys").isEmpty());
        QTRY_COMPARE(succeeded.size(), 2);
        QCOMPARE(QSet<QString>({succeeded.at(0).at(0).toString(), succeeded.at(1).at(0).toString()}),
                 QSet<QString>({"set_kill_switch", "generate_keys"}));
    }

    // Both change the home list and possibly homeNetwork, so both reload the list and the status.
    void homeCommandsReloadListAndStatus()
    {
        reply = "{\"v\":1,\"result\":{\"ok\":{\"type\":\"done\"}}}\n";
        RmVpn vpn;
        vpn.setSocketPath(server.fullServerName());
        vpn.markHome();
        QTRY_COMPARE(requests.size(), 3);
        QVERIFY(!sent("mark_home").isEmpty() && !sent("status").isEmpty() && !sent("list_homes").isEmpty());

        requests.clear();
        vpn.removeHome(QStringLiteral("192.168.1.1"), QStringLiteral("02:00:00:00:00:01"), QString());
        QTRY_COMPARE(requests.size(), 3);
        QVERIFY(sent("remove_home").contains("\"ssid\":null"));
        QVERIFY(!sent("status").isEmpty() && !sent("list_homes").isEmpty());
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
        QCOMPARE(failed.first().at(2).toString(), QStringLiteral("import_conf"));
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
        QCOMPARE(spy.first().at(2).toString(), QStringLiteral("status"));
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

    void listHomesRejectsWrongReplyType_data()
    {
        QTest::addColumn<QByteArray>("bad");
        QTest::newRow("wrong type") << QByteArray(R"({"v":1,"result":{"ok":{"type":"done"}}})" "\n");
        QTest::newRow("no homes") << QByteArray(R"({"v":1,"result":{"ok":{"type":"homes","args":{}}}})" "\n");
        QTest::newRow("homes not a list")
            << QByteArray(R"({"v":1,"result":{"ok":{"type":"homes","args":{"homes":{}}}}})" "\n");
    }

    void listHomesRejectsWrongReplyType()
    {
        QFETCH(QByteArray, bad);
        reply = R"({"v":1,"result":{"ok":{"type":"homes","args":{"homes":[{"gateway_ipv4":"192.168.1.1"}]}}}})" "\n";
        RmVpn vpn;
        vpn.setSocketPath(server.fullServerName());
        QSignalSpy failed(&vpn, &RmVpn::commandFailed);
        QSignalSpy homes(&vpn, &RmVpn::homesChanged);
        vpn.listHomes();
        QVERIFY(homes.wait(2000));
        QCOMPARE(vpn.homes().size(), 1);

        reply = bad;
        vpn.listHomes();
        QVERIFY(failed.wait(2000));
        QCOMPARE(failed.first().at(0).toString(), QStringLiteral("client:malformed"));
        QCOMPARE(failed.first().at(2).toString(), QStringLiteral("list_homes"));
        QCOMPARE(homes.count(), 1);
        QCOMPARE(vpn.homes().size(), 1);
    }

    void badQrMatrixIsDropped_data()
    {
        QTest::addColumn<QByteArray>("qr");
        QTest::newRow("too small") << QByteArray(R"(["10","01"])");
        QTest::newRow("not a QR size") << qrJson(23);
        QTest::newRow("too large") << qrJson(181);
        QByteArray ragged = qrJson(21);
        ragged.replace("\"111111111111111111111\"]", "\"11111111111111111111\"]");
        QTest::newRow("ragged") << ragged;
        QTest::newRow("other characters") << QByteArray(qrJson(21)).replace("\"1", "\"x");
        QTest::newRow("not strings") << QByteArray(R"([1,0])");
        QTest::newRow("not a list") << QByteArray(R"("10")");
    }

    void badQrMatrixIsDropped()
    {
        QFETCH(QByteArray, qr);
        reply = R"({"v":1,"result":{"ok":{"type":"status","args":{"status":{"state":"off","public_key":"PUB",)"
                R"("public_key_qr":)" + qr + "}}}}}\n";
        RmVpn vpn;
        vpn.setSocketPath(server.fullServerName());
        QSignalSpy spy(&vpn, &RmVpn::changed);
        vpn.refresh();
        QVERIFY(spy.wait(2000));
        QCOMPARE(vpn.publicKey(), QStringLiteral("PUB"));
        QVERIFY(vpn.publicKeyQr().isEmpty());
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
