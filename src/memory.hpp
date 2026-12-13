#pragma once

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>

#include <QString>
#include <QStringList>
#include <QtGlobal>

#include <cstdint>
#include <vector>

struct ResolvedGlobal {
    uintptr_t instructionVa = 0;
    uintptr_t globalVa = 0;
};

bool isRunningElevated();
DWORD findProcessIdByName(const QString& processName);
bool isProcess64Bit(DWORD pid);
bool isValidUserAddress64(uintptr_t addr);
bool isRegionWritable(HANDLE hProcess, uintptr_t addr, size_t span);

bool readProcessPointer(DWORD pid, uintptr_t address, uintptr_t* out, bool is64);
bool writeProcessUInt32(DWORD pid, uintptr_t address, quint32 value);
bool applyDvarForceHost64(HANDLE hProcess, uintptr_t dvarPtr, quint32 value, quint32* confirmedValueOut = nullptr);

QStringList scanProcessForNicks(DWORD pid);
uintptr_t scanProcessReadable(DWORD pid, const std::vector<int>& pattern, uintptr_t* moduleBaseOut);
std::vector<ResolvedGlobal> resolveRipGlobalsNear(DWORD pid, uintptr_t hitVa, bool is64);
