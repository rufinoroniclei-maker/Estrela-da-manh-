
#pragma once

#include <QList>
#include <QMap>
#include <QString>
#include <QStringList>
#include <QtGlobal>

#include <cstddef>
#include <optional>
#include <vector>

enum class GameKind : int { Unknown = 0, MW2 = 1, MW3 = 2 };

struct PartyPlayerInfo {
    QString name;
    quint64 steamId = 0;
    QString externalIp;
    quint16 externalPort = 0;
    QString internalIp;
    quint16 internalPort = 0;
};

struct PartySnapshot {
    QString hostIp;
    quint16 hostPort = 0;
    int playerCount = 0;
    QList<PartyPlayerInfo> players;
    qint64 updatedMs = 0;
};

bool isMw2Port(quint16 port);
bool isMw3Port(quint16 port);
bool isTargetPort(quint16 port, GameKind game);
const char* bpfForGame(GameKind game);

QString stripColorCodes(const QString& name);
bool isPlausibleNick(const QString& s);
std::optional<QString> readCStringAscii(const quint8* data, int len, int offset, int maxLen = 18);

bool parsePartystatePayload(const quint8* payload, int payloadLen, PartySnapshot* snap);
QMap<QString, QString> extractPlayersByIp(const quint8* payload, int payloadLen);
QStringList scanGamertagsInPayload(const quint8* payload, int payloadLen, int maxTags = 18);

std::vector<int> parsePattern(const QString& patternText);
bool matchPatternAt(const quint8* data, size_t len, const std::vector<int>& pattern);
