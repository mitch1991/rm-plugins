#include <QJsonDocument>
#include <QtTest>

#include "Protocol.h"

using namespace RmVpnProtocol;

class ProtocolTest : public QObject
{
    Q_OBJECT
private slots:
    void unitRequestHasNoArgs()
    {
        QCOMPARE(request(QStringLiteral("up")), QByteArray("{\"cmd\":{\"type\":\"up\"},\"v\":1}\n"));
    }

    void requestWithArgs()
    {
        const QByteArray line = request(QStringLiteral("set_kill_switch"), {{QStringLiteral("enabled"), true}});
        QCOMPARE(line, QByteArray("{\"cmd\":{\"args\":{\"enabled\":true},\"type\":\"set_kill_switch\"},\"v\":1}\n"));
        QVERIFY(line.size() <= MaxMessageSize);
    }

    void okReply()
    {
        const Result r = parseResponse(
            R"({"v":1,"result":{"ok":{"type":"status","args":{"status":{"state":"on"}}}}})");
        QVERIFY(r.ok);
        QCOMPARE(r.type, QStringLiteral("status"));
        QCOMPARE(r.args.value(QStringLiteral("status")).toObject().value(QStringLiteral("state")).toString(),
                 QStringLiteral("on"));
    }

    void unitReplyHasNoArgs()
    {
        const Result r = parseResponse(R"({"v":1,"result":{"ok":{"type":"done"}}})");
        QVERIFY(r.ok);
        QVERIFY(r.args.isEmpty());
    }

    void daemonError()
    {
        const Result r = parseResponse(R"({"v":1,"result":{"error":{"code":"no_profile","message":"no profile"}}})");
        QVERIFY(!r.ok);
        QCOMPARE(r.errorCode, QStringLiteral("no_profile"));
        QCOMPARE(r.errorMessage, QStringLiteral("no profile"));
    }

    void rejectsBadResponses_data()
    {
        QTest::addColumn<QByteArray>("line");
        QTest::newRow("not json") << QByteArray("hello");
        QTest::newRow("not an object") << QByteArray("[1]");
        QTest::newRow("other version") << QByteArray(R"({"v":2,"result":{"ok":{"type":"done"}}})");
        QTest::newRow("no version") << QByteArray(R"({"result":{"ok":{"type":"done"}}})");
        QTest::newRow("no result") << QByteArray(R"({"v":1})");
        QTest::newRow("no reply type") << QByteArray(R"({"v":1,"result":{"ok":{}}})");
        QTest::newRow("error without code") << QByteArray(R"({"v":1,"result":{"error":{"message":"x"}}})");
    }

    void rejectsBadResponses()
    {
        QFETCH(QByteArray, line);
        const Result r = parseResponse(line);
        QVERIFY(!r.ok);
        QCOMPARE(r.errorCode, QStringLiteral("client"));
    }

    void rejectsTooLongResponseWithoutEchoingIt()
    {
        const Result r = parseResponse(QByteArray(MaxMessageSize + 1, 'x'));
        QVERIFY(!r.ok);
        QVERIFY(!r.errorMessage.contains(QLatin1String("xxx")));
    }

    void invalidJsonErrorDoesNotEchoInput()
    {
        const Result r = parseResponse("{\"secret\": SECRETVALUE");
        QVERIFY(!r.ok);
        QVERIFY(!r.errorMessage.contains(QLatin1String("SECRETVALUE")));
    }
};

QTEST_APPLESS_MAIN(ProtocolTest)
#include "tst_protocol.moc"
