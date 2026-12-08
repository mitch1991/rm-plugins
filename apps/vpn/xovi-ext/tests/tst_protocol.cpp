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

    void requestRejectsEmptyTypeAndOversizedLine()
    {
        QVERIFY(request(QString()).isEmpty());
        const qsizetype framing = request(QStringLiteral("x"), {{QStringLiteral("p"), QString()}}).size();
        const QByteArray fits = request(QStringLiteral("x"), {{QStringLiteral("p"), QString(MaxMessageSize - framing, 'a')}});
        QCOMPARE(fits.size(), MaxMessageSize);
        QVERIFY(request(QStringLiteral("x"), {{QStringLiteral("p"), QString(MaxMessageSize - framing + 1, 'a')}}).isEmpty());
    }

    void responseLimitCountsTheNewline()
    {
        const QByteArray head = R"({"v":1,"result":{"ok":{"type":"done"}}})";
        // Pad with trailing whitespace: valid JSON of exactly MaxMessageSize - 1 bytes (+ newline = the limit).
        const QByteArray atLimit = head + QByteArray(MaxMessageSize - 1 - head.size(), ' ');
        QVERIFY(parseResponse(atLimit).ok);
        const Result over = parseResponse(atLimit + ' ');
        QVERIFY(!over.ok);
        QCOMPARE(over.errorCode, ClientError::TooLong);
        QVERIFY(over.isClientError());
    }

    void daemonErrorIsNotAClientError()
    {
        const Result r = parseResponse(R"({"v":1,"result":{"error":{"code":"busy","message":"m"}}})");
        QVERIFY(!r.isClientError());
    }

    void otherVersionIsDistinct()
    {
        const Result r = parseResponse(R"({"v":2,"result":{"ok":{"type":"done"}}})");
        QCOMPARE(r.errorCode, ClientError::Version);
    }

    void rejectsBadResponses_data()
    {
        QTest::addColumn<QByteArray>("line");
        QTest::newRow("not json") << QByteArray("hello");
        QTest::newRow("not an object") << QByteArray("[1]");
        QTest::newRow("no version") << QByteArray(R"({"result":{"ok":{"type":"done"}}})");
        QTest::newRow("version as string") << QByteArray(R"({"v":"1","result":{"ok":{"type":"done"}}})");
        QTest::newRow("fractional version") << QByteArray(R"({"v":1.5,"result":{"ok":{"type":"done"}}})");
        QTest::newRow("unknown root key") << QByteArray(R"({"v":1,"x":1,"result":{"ok":{"type":"done"}}})");
        QTest::newRow("no result") << QByteArray(R"({"v":1})");
        QTest::newRow("empty result") << QByteArray(R"({"v":1,"result":{}})");
        QTest::newRow("ok and error") << QByteArray(
            R"({"v":1,"result":{"ok":{"type":"done"},"error":{"code":"busy","message":"m"}}})");
        QTest::newRow("ok not an object") << QByteArray(R"({"v":1,"result":{"ok":"done"}})");
        QTest::newRow("no reply type") << QByteArray(R"({"v":1,"result":{"ok":{}}})");
        QTest::newRow("args not an object") << QByteArray(R"({"v":1,"result":{"ok":{"type":"done","args":5}}})");
        QTest::newRow("unknown ok key") << QByteArray(R"({"v":1,"result":{"ok":{"type":"done","x":1}}})");
        QTest::newRow("error not an object") << QByteArray(R"({"v":1,"result":{"error":"busy"}})");
        QTest::newRow("error without code") << QByteArray(R"({"v":1,"result":{"error":{"message":"x"}}})");
        QTest::newRow("error without message") << QByteArray(R"({"v":1,"result":{"error":{"code":"busy"}}})");
        QTest::newRow("error with empty message") << QByteArray(
            R"({"v":1,"result":{"error":{"code":"busy","message":""}}})");
        QTest::newRow("error code not a string") << QByteArray(R"({"v":1,"result":{"error":{"code":3,"message":"m"}}})");
    }

    void rejectsBadResponses()
    {
        QFETCH(QByteArray, line);
        const Result r = parseResponse(line);
        QVERIFY(!r.ok);
        QCOMPARE(r.errorCode, ClientError::Malformed);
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
