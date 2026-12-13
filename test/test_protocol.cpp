#include "../src/protocol.hpp"

#include <QtTest>
#include <QtEndian>
#include <cstring>
#include <vector>

class TestProtocol : public QObject {
    Q_OBJECT

private slots:
    void testPortsAndBpf() {
        QVERIFY(isMw2Port(28960));
        QVERIFY(!isMw2Port(3074));
        QVERIFY(isMw3Port(3074));
        QVERIFY(isMw3Port(27020));
        QVERIFY(isTargetPort(30050, GameKind::MW2));
        QVERIFY(isTargetPort(30050, GameKind::MW3));
        QVERIFY(QString::fromLatin1(bpfForGame(GameKind::MW3)).contains(QStringLiteral("27014-27036")));
    }

    void testNickValidation() {
        QCOMPARE(stripColorCodes(QStringLiteral("^1Roni^7_BR")), QStringLiteral("Roni_BR"));
        QVERIFY(isPlausibleNick(QStringLiteral("Roni_BR")));
        QVERIFY(!isPlausibleNick(QStringLiteral("partystate")));
        QVERIFY(!isPlausibleNick(QStringLiteral("DEADBEEF")));
        QVERIFY(!isPlausibleNick(QStringLiteral("12345")));
    }

    void testPatternParsingAndMatching() {
        const auto pat = parsePattern(QStringLiteral("45 33 C0 ?? 8D 0D"));
        QCOMPARE(static_cast<int>(pat.size()), 6);
        QCOMPARE(pat[3], -1);

        const std::vector<quint8> buf = {0x90, 0x45, 0x33, 0xC0, 0x48, 0x8D, 0x0D};
        QVERIFY(!matchPatternAt(buf.data(), buf.size(), pat));
        QVERIFY(matchPatternAt(buf.data() + 1, buf.size() - 1, pat));
    }

    void testBigEndianPortInPartystateFallback() {
        std::vector<quint8> pkt(160, 0);
        const char tag[] = "partystate";
        std::memcpy(pkt.data() + 10, tag, sizeof(tag) - 1);

        int off = 32;
        pkt[off++] = 1;
        off += 3;
        const char nick[] = "GhostPlayer";
        std::memcpy(pkt.data() + off, nick, sizeof(nick));
        off += static_cast<int>(sizeof(nick));

        const quint32 unk4 = 0;
        std::memcpy(pkt.data() + off, &unk4, 4);
        off += 4;

        const quint64 steamId = 76561198000000001ULL;
        std::memcpy(pkt.data() + off, &steamId, 8);
        off += 8;

        pkt[off++] = 192; pkt[off++] = 168; pkt[off++] = 1; pkt[off++] = 10;
        pkt[off++] = 203; pkt[off++] = 0; pkt[off++] = 113; pkt[off++] = 5;

        const quint16 intPortBe = qToBigEndian<quint16>(28960);
        const quint16 extPortBe = qToBigEndian<quint16>(28961);
        std::memcpy(pkt.data() + off, &intPortBe, 2);
        off += 2;
        std::memcpy(pkt.data() + off, &extPortBe, 2);

        PartySnapshot snap;
        QVERIFY(parsePartystatePayload(pkt.data(), static_cast<int>(pkt.size()), &snap));
        QCOMPARE(snap.players.size(), 1);
        QCOMPARE(snap.players.first().name, QStringLiteral("GhostPlayer"));
        QCOMPARE(snap.players.first().externalIp, QStringLiteral("203.0.113.5"));
        QCOMPARE(snap.players.first().externalPort, static_cast<quint16>(28961));
    }
};

QTEST_APPLESS_MAIN(TestProtocol)
#include "test_protocol.moc"
