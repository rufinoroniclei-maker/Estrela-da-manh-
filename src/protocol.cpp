#include "protocol.hpp"

#include <QDateTime>
#include <QRegularExpression>
#include <QtEndian>

#include <algorithm>
#include <cstring>

bool isMw2Port(quint16 p) {
    return (p >= 28960 && p <= 29050) || (p >= 27014 && p <= 27016);
}

bool isMw3Port(quint16 p) {
    return (p >= 3074 && p <= 3200) || (p >= 27014 && p <= 27036) ||
           (p >= 30000 && p <= 30150);
}

bool isTargetPort(quint16 p, GameKind game) {
    if (game == GameKind::MW2)
        return isMw2Port(p) || (p >= 30000 && p <= 30150);
    if (game == GameKind::MW3)
        return isMw3Port(p);
    return isMw2Port(p) || isMw3Port(p);
}

const char* bpfForGame(GameKind game) {
    if (game == GameKind::MW2)
        return "udp and (portrange 28960-29050 or portrange 27014-27016 or portrange 30000-30150)";
    if (game == GameKind::MW3)
        return "udp and (portrange 3074-3200 or portrange 27014-27036 or portrange 30000-30150)";
    return "udp and (portrange 28960-29050 or portrange 3074-3200 or "
           "portrange 27014-27036 or portrange 30000-30150)";
}

QString stripColorCodes(const QString& name) {
    QString out = name;
    static const QRegularExpression re(QStringLiteral("\\^[0-9:;]"));
    out.replace(re, QString());
    return out.trimmed();
}

bool isPlausibleNick(const QString& s) {
    if (s.size() < 2 || s.size() > 20)
        return false;

    static const char* blocked[] = {
        "disconnect", "connect", "partystate", "memberjoin", "endlobby",
        "notpresent", "server", "client", "host", "steam", "error",
        "true", "false", "lobby", "party", "timeout", "update", "statusresponse",
        "inforesponse", nullptr
    };
    const QString low = s.toLower();
    for (int i = 0; blocked[i]; ++i) {
        if (low.contains(QLatin1String(blocked[i])))
            return false;
    }

    int letters = 0, digits = 0, other = 0;
    for (const QChar& c : s) {
        const ushort u = c.unicode();
        if (u < 0x20 || u > 0x7E)
            return false;
        if ((u >= 'A' && u <= 'Z') || (u >= 'a' && u <= 'z'))
            ++letters;
        else if (u >= '0' && u <= '9')
            ++digits;
        else if (u == '_' || u == '-' || u == '.' || u == ' ' || u == '[' || u == ']')
            ;
        else
            ++other;
    }
    if (letters < 2 || other > 2)
        return false;
    if (digits > letters + 2 && digits >= 4)
        return false;

    int hexLetters = 0;
    for (const QChar& c : s) {
        const QChar l = c.toLower();
        if ((l >= QLatin1Char('a') && l <= QLatin1Char('f')) || c.isDigit())
            ++hexLetters;
    }
    if (hexLetters == s.size() && s.size() >= 6)
        return false;
    return true;
}

std::optional<QString> readCStringAscii(const quint8* data, int len, int offset, int maxLen) {
    if (!data || offset < 0 || offset >= len)
        return std::nullopt;
    int end = offset;
    while (end < len && end - offset < maxLen && data[end] >= 0x20 && data[end] <= 0x7E)
        ++end;
    if (end < len && data[end] != 0)
        return std::nullopt;
    const int n = end - offset;
    if (n < 2)
        return std::nullopt;
    const QString s = stripColorCodes(QString::fromLatin1(reinterpret_cast<const char*>(data + offset), n));
    if (!isPlausibleNick(s))
        return std::nullopt;
    return s;
}

namespace {

QString readNullUtf8Loose(const quint8* p, int len, int& offset, int maxLen = 32) {
    if (offset < 0 || offset >= len)
        return {};
    const int start = offset;
    while (offset < len && offset - start < maxLen && p[offset] != 0)
        ++offset;
    if (offset >= len && start == offset)
        return {};
    const int n = offset - start;
    if (offset < len && p[offset] == 0)
        ++offset;
    if (n < 1 || n > maxLen)
        return {};
    QString s = QString::fromUtf8(reinterpret_cast<const char*>(p + start), n);
    if (s.contains(QChar::ReplacementCharacter))
        s = QString::fromLatin1(reinterpret_cast<const char*>(p + start), n);
    return stripColorCodes(s);
}

template <typename T>
bool readPod(const quint8* p, int len, int& off, T* out) {
    if (!out || off < 0 || static_cast<size_t>(off) + sizeof(T) > static_cast<size_t>(len))
        return false;
    std::memcpy(out, p + off, sizeof(T));
    off += static_cast<int>(sizeof(T));
    return true;
}

QString ipFromBytes(const quint8* b) {
    return QStringLiteral("%1.%2.%3.%4").arg(b[0]).arg(b[1]).arg(b[2]).arg(b[3]);
}

bool mw2saNickOk(const QString& s) {
    if (s.size() < 2 || s.size() > 20)
        return false;
    int letters = 0;
    for (const QChar& c : s) {
        const ushort u = c.unicode();
        if (u < 0x20 || u > 0x7E)
            return false;
        if ((u >= 'A' && u <= 'Z') || (u >= 'a' && u <= 'z'))
            ++letters;
        else if ((u >= '0' && u <= '9') || u == '_' || u == '-' || u == '.' || u == ' ' ||
                 u == '[' || u == ']')
            ;
        else
            return false;
    }
    if (letters < 2)
        return false;
    const QString low = s.toLower();
    if (low.contains(QLatin1String("partystate")) || low == QLatin1String("disconnect") ||
        low == QLatin1String("server") || low == QLatin1String("host"))
        return false;
    return true;
}

bool looksLikeMemberAt(const quint8* p, int len, int pos) {
    if (pos + 8 > len || p[pos] > 20)
        return false;
    int o = pos + 4;
    const int start = o;
    while (o < len && o - start < 24 && p[o] >= 0x20 && p[o] <= 0x7E)
        ++o;
    if (o >= len || p[o] != 0 || o == start)
        return false;
    const QString name = QString::fromLatin1(reinterpret_cast<const char*>(p + start), o - start);
    return mw2saNickOk(name);
}

bool parseOnePartyPlayer(const quint8* p, int len, int& off, PartyPlayerInfo* out) {
    if (!out || off + 8 > len)
        return false;
    const int save = off;
    quint8 id = 0;
    if (!readPod(p, len, off, &id) || id > 18) {
        off = save;
        return false;
    }
    off += 3;
    if (off >= len) {
        off = save;
        return false;
    }
    const QString name = readNullUtf8Loose(p, len, off, 24);
    if (!mw2saNickOk(name)) {
        off = save;
        return false;
    }
    quint32 unk4 = 0;
    quint64 steam = 0;
    if (!readPod(p, len, off, &unk4) || !readPod(p, len, off, &steam) || off + 12 > len) {
        off = save;
        return false;
    }
    const QString intIp = ipFromBytes(p + off);
    off += 4;
    const QString extIp = ipFromBytes(p + off);
    off += 4;
    quint16 intPortRaw = 0, extPortRaw = 0;
    if (!readPod(p, len, off, &intPortRaw) || !readPod(p, len, off, &extPortRaw)) {
        off = save;
        return false;
    }

    int trailing = 45;
    if (looksLikeMemberAt(p, len, off + 46) && !looksLikeMemberAt(p, len, off + 45))
        trailing = 46;
    if (off + trailing <= len)
        off += trailing;

    out->name = name;
    out->steamId = steam;
    out->internalIp = intIp;
    out->externalIp = extIp;
    out->internalPort = qFromBigEndian<quint16>(intPortRaw);
    out->externalPort = qFromBigEndian<quint16>(extPortRaw);
    return true;
}

}  // namespace

bool parsePartystatePayload(const quint8* payload, int payloadLen, PartySnapshot* snap) {
    if (!payload || payloadLen < 24 || !snap)
        return false;

    int typeAt = -1;
    for (int i = 0; i + 10 < payloadLen; ++i) {
        if (std::memcmp(payload + i, "partystate", 10) == 0) {
            typeAt = i;
            break;
        }
    }
    const bool oob = payloadLen >= 4 && payload[0] == 0xFF && payload[1] == 0xFF &&
                     payload[2] == 0xFF && payload[3] == 0xFF;
    if (typeAt < 0 && !oob)
        return false;

    QList<PartyPlayerInfo> players;

    if (typeAt >= 4 && payload[typeAt - 1] == 0x30 && typeAt + 22 <= payloadLen) {
        const int base = typeAt - 4;
        const quint8 packetType = payload[base + 20] & 0x0F;
        const int playerCount = payload[base + 21];
        int body = -1;
        if (packetType == 9)
            body = base + 22;
        else if (packetType == 4 || packetType == 8)
            body = base + 130;

        if (body >= 0 && playerCount >= 1 && playerCount <= 18 && body < payloadLen) {
            int pos = body;
            int attempts = 0;
            int parsed = 0;
            while (parsed < playerCount && pos + 36 < payloadLen && attempts < 256) {
                ++attempts;
                PartyPlayerInfo pl;
                const int before = pos;
                if (!parseOnePartyPlayer(payload, payloadLen, pos, &pl)) {
                    pos = before + 1;
                    continue;
                }
                ++parsed;
                if (pl.steamId != 0 &&
                    std::any_of(players.constBegin(), players.constEnd(),
                                [&](const PartyPlayerInfo& x) { return x.steamId == pl.steamId; })) {
                    continue;
                }
                players.append(pl);
            }
        }
    }

    if (players.isEmpty()) {
        for (int pos = 0; pos + 36 < payloadLen; ++pos) {
            int p = pos;
            PartyPlayerInfo pl;
            if (parseOnePartyPlayer(payload, payloadLen, p, &pl)) {
                if (pl.steamId != 0 &&
                    std::any_of(players.constBegin(), players.constEnd(),
                                [&](const PartyPlayerInfo& x) { return x.steamId == pl.steamId; })) {
                    pos = p - 1;
                    continue;
                }
                players.append(pl);
                pos = p - 1;
                if (players.size() >= 18)
                    break;
            }
        }
    }

    if (players.isEmpty())
        return false;

    snap->players = players;
    snap->playerCount = players.size();
    snap->hostIp = players.first().externalIp;
    snap->hostPort = players.first().externalPort;
    snap->updatedMs = QDateTime::currentMSecsSinceEpoch();
    return true;
}

QMap<QString, QString> extractPlayersByIp(const quint8* payload, int payloadLen) {
    QMap<QString, QString> byIp;
    PartySnapshot snap;
    if (!parsePartystatePayload(payload, payloadLen, &snap))
        return byIp;
    for (const PartyPlayerInfo& pl : snap.players) {
        if (!pl.externalIp.isEmpty() && pl.externalIp != QLatin1String("0.0.0.0"))
            byIp[pl.externalIp] = pl.name;
        if (!pl.internalIp.isEmpty() && pl.internalIp != QLatin1String("0.0.0.0"))
            byIp[pl.internalIp] = pl.name;
    }
    return byIp;
}

QStringList scanGamertagsInPayload(const quint8* payload, int payloadLen, int maxTags) {
    QStringList tags;
    if (!payload || payloadLen < 6)
        return tags;
    for (int i = 0; i + 2 < payloadLen && tags.size() < maxTags; ++i) {
        if (auto s = readCStringAscii(payload, payloadLen, i, 20)) {
            if (!tags.contains(*s))
                tags.append(*s);
            i += s->size();
        }
    }
    return tags;
}

std::vector<int> parsePattern(const QString& patternText) {
    std::vector<int> out;
    QString cleaned = patternText;
    cleaned.replace(',', ' ');
    cleaned.replace(':', ' ');
    for (const QString& t0 : cleaned.simplified().split(' ', Qt::SkipEmptyParts)) {
        QString t = t0.trimmed();
        if (t.startsWith(QLatin1String("0x"), Qt::CaseInsensitive))
            t = t.mid(2);
        if (t == QLatin1String("??") || t == QLatin1String("?") || t == QLatin1String("**")) {
            out.push_back(-1);
            continue;
        }
        if (t.size() > 2)
            continue;
        bool ok = false;
        const int v = t.toInt(&ok, 16);
        if (!ok || v < 0 || v > 255)
            continue;
        out.push_back(v);
    }
    return out;
}

bool matchPatternAt(const quint8* data, size_t len, const std::vector<int>& pattern) {
    if (!data || len < pattern.size())
        return false;
    for (size_t j = 0; j < pattern.size(); ++j) {
        if (pattern[j] >= 0 && data[j] != static_cast<quint8>(pattern[j]))
            return false;
    }
    return true;
}
