#include "memory.hpp"

#include "protocol.hpp"

#include <psapi.h>
#include <shlobj.h>
#include <tlhelp32.h>

#include <QSet>
#include <algorithm>
#include <cstring>

#ifdef _MSC_VER
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "shell32.lib")
#endif

namespace {

template <typename T>
bool writeValue(HANDLE hProcess, uintptr_t address, const T& value) {
    SIZE_T written = 0;
    const BOOL ok = WriteProcessMemory(hProcess, reinterpret_cast<LPVOID>(address),
                                       &value, sizeof(value), &written);
    return ok && written == sizeof(value);
}

template <typename T>
bool readValue(DWORD pid, uintptr_t address, T* out) {
    HANDLE h = OpenProcess(PROCESS_VM_READ, FALSE, pid);
    if (!h)
        return false;
    SIZE_T n = 0;
    const BOOL ok = ReadProcessMemory(h, reinterpret_cast<LPCVOID>(address), out, sizeof(*out), &n);
    CloseHandle(h);
    return ok && n == sizeof(*out);
}

uintptr_t scanRegion(HANDLE hProcess, uintptr_t base, size_t size, const std::vector<int>& pattern) {
    if (pattern.empty() || size < pattern.size())
        return 0;
    constexpr size_t kChunk = 256 * 1024;
    std::vector<quint8> buffer(kChunk + pattern.size());
    size_t offset = 0;
    while (offset < size) {
        const size_t toRead = (std::min)(kChunk + pattern.size(), size - offset);
        SIZE_T bytesRead = 0;
        if (!ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(base + offset),
                               buffer.data(), toRead, &bytesRead) ||
            bytesRead < pattern.size()) {
            offset += kChunk;
            continue;
        }
        for (size_t i = 0; i + pattern.size() <= bytesRead; ++i) {
            if (matchPatternAt(buffer.data() + i, bytesRead - i, pattern))
                return base + offset + i;
        }
        offset += (bytesRead > pattern.size()) ? (bytesRead - pattern.size() + 1) : kChunk;
    }
    return 0;
}

}  // namespace

bool isRunningElevated() {
    return IsUserAnAdmin() != FALSE;
}

DWORD findProcessIdByName(const QString& processName) {
    const QString name = processName.trimmed().toLower();
    if (name.isEmpty())
        return 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (QString::fromWCharArray(pe.szExeFile).toLower() == name) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

bool isProcess64Bit(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h)
        return false;
    BOOL wow64 = FALSE;
    if (IsWow64Process(h, &wow64)) {
        CloseHandle(h);
        return !wow64;
    }
    CloseHandle(h);
    return false;
}

bool isValidUserAddress64(uintptr_t addr) {
    return addr > 0x10000ULL && addr < 0x00007FFFFFFFFFFFULL;
}

bool isRegionWritable(HANDLE hProcess, uintptr_t addr, size_t span) {
    if (!hProcess || !isValidUserAddress64(addr) || span == 0)
        return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQueryEx(hProcess, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) != sizeof(mbi))
        return false;
    if (mbi.State != MEM_COMMIT || (mbi.Protect & PAGE_GUARD))
        return false;
    const DWORD rwMask = PAGE_READWRITE | PAGE_EXECUTE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY;
    if ((mbi.Protect & rwMask) == 0)
        return false;
    const uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
    const uintptr_t end = base + mbi.RegionSize;
    return end >= addr && (end - addr) >= span;
}

bool readProcessPointer(DWORD pid, uintptr_t address, uintptr_t* out, bool is64) {
    if (!out)
        return false;
    if (is64) {
        quint64 v = 0;
        if (!readValue(pid, address, &v))
            return false;
        *out = static_cast<uintptr_t>(v);
        return true;
    }
    quint32 v32 = 0;
    if (!readValue(pid, address, &v32))
        return false;
    *out = static_cast<uintptr_t>(v32);
    return true;
}

bool writeProcessUInt32(DWORD pid, uintptr_t address, quint32 value) {
    HANDLE h = OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, pid);
    if (!h)
        return false;
    const bool ok = isRegionWritable(h, address, sizeof(value)) && writeValue(h, address, value);
    CloseHandle(h);
    return ok;
}

bool applyDvarForceHost64(HANDLE hProcess, uintptr_t dvarPtr, quint32 value, quint32* confirmedValueOut) {
    if (!hProcess || !isRegionWritable(hProcess, dvarPtr, 0x34))
        return false;

    const quint8 zeroFlags = 0;
    bool ok = writeValue(hProcess, dvarPtr + 0x5, zeroFlags);
    ok = writeValue(hProcess, dvarPtr + 0x10, value) && ok;
    writeValue(hProcess, dvarPtr + 0x18, value);
    writeValue(hProcess, dvarPtr + 0x20, value);
    writeValue(hProcess, dvarPtr + 0x28, value);
    writeValue(hProcess, dvarPtr + 0x30, value);

    quint32 verifyVal = 0;
    SIZE_T got = 0;
    if (ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(dvarPtr + 0x10),
                        &verifyVal, sizeof(verifyVal), &got) &&
        got == sizeof(verifyVal)) {
        if (confirmedValueOut)
            *confirmedValueOut = verifyVal;
        return ok && (verifyVal == value);
    }
    return ok;
}

QStringList scanProcessForNicks(DWORD pid) {
    QStringList found;
    if (!pid)
        return found;

    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!h)
        h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h)
        return found;

    QSet<QString> unique;
    MEMORY_BASIC_INFORMATION mbi{};
    uintptr_t addr = 0;
    std::vector<quint8> buf;

    while (VirtualQueryEx(h, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi))) {
        const bool okRegion =
            mbi.State == MEM_COMMIT &&
            (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ |
                            PAGE_EXECUTE_READWRITE | PAGE_WRITECOPY)) &&
            !(mbi.Protect & PAGE_GUARD);

        if (okRegion && mbi.RegionSize >= 64 && mbi.RegionSize <= 8 * 1024 * 1024) {
            buf.resize(static_cast<size_t>(mbi.RegionSize));
            SIZE_T got = 0;
            if (ReadProcessMemory(h, mbi.BaseAddress, buf.data(), buf.size(), &got) && got > 32) {
                for (size_t i = 0; i + 4 < got; ++i) {
                    if (buf[i] < 0x41 || buf[i] > 0x7A)
                        continue;
                    if (auto nick = readCStringAscii(buf.data(), static_cast<int>(got), static_cast<int>(i), 20)) {
                        if (!unique.contains(*nick)) {
                            unique.insert(*nick);
                            found.append(*nick);
                        }
                        i += static_cast<size_t>(nick->size());
                        if (found.size() >= 24)
                            break;
                    }
                }
            }
        }
        if (found.size() >= 24)
            break;
        const uintptr_t next = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (next <= addr)
            break;
        addr = next;
    }
    CloseHandle(h);
    return found;
}

uintptr_t scanProcessReadable(DWORD pid, const std::vector<int>& pattern, uintptr_t* moduleBaseOut) {
    if (!pid || pattern.empty())
        return 0;
    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!h)
        h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h)
        return 0;

    uintptr_t moduleBase = 0;
    size_t moduleSize = 0;
    HMODULE mods[1]{};
    DWORD needed = 0;
    if (EnumProcessModules(h, mods, sizeof(mods), &needed) && needed >= sizeof(HMODULE)) {
        MODULEINFO mi{};
        if (GetModuleInformation(h, mods[0], &mi, sizeof(mi))) {
            moduleBase = reinterpret_cast<uintptr_t>(mi.lpBaseOfDll);
            moduleSize = mi.SizeOfImage;
        }
    }
    if (moduleBaseOut)
        *moduleBaseOut = moduleBase;

    if (moduleBase && moduleSize) {
        if (const uintptr_t hit = scanRegion(h, moduleBase, moduleSize, pattern)) {
            CloseHandle(h);
            return hit;
        }
    }

    MEMORY_BASIC_INFORMATION mbi{};
    uintptr_t addr = 0;
    while (VirtualQueryEx(h, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi))) {
        const bool readable =
            mbi.State == MEM_COMMIT &&
            (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ |
                            PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY | PAGE_WRITECOPY)) &&
            !(mbi.Protect & PAGE_GUARD);
        if (readable && mbi.RegionSize >= pattern.size()) {
            if (const uintptr_t hit = scanRegion(h, reinterpret_cast<uintptr_t>(mbi.BaseAddress),
                                                 mbi.RegionSize, pattern)) {
                CloseHandle(h);
                return hit;
            }
        }
        const uintptr_t next = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (next <= addr)
            break;
        addr = next;
    }
    CloseHandle(h);
    return 0;
}

std::vector<ResolvedGlobal> resolveRipGlobalsNear(DWORD pid, uintptr_t hitVa, bool is64) {
    std::vector<ResolvedGlobal> out;
    if (!pid || !hitVa || !is64)
        return out;
    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!h)
        return out;
    const size_t before = 64, after = 128;
    const uintptr_t start = hitVa > before ? hitVa - before : hitVa;
    std::vector<quint8> buf(before + after);
    SIZE_T got = 0;
    if (!ReadProcessMemory(h, reinterpret_cast<LPCVOID>(start), buf.data(), buf.size(), &got) ||
        got < 7) {
        CloseHandle(h);
        return out;
    }
    CloseHandle(h);
    for (size_t i = 0; i + 7 <= got; ++i) {
        if (buf[i] == 0x48 && buf[i + 1] == 0x89 &&
            (buf[i + 2] == 0x05 || buf[i + 2] == 0x15 || buf[i + 2] == 0x1D)) {
            qint32 disp = 0;
            std::memcpy(&disp, &buf[i + 3], sizeof(disp));
            const uintptr_t instrVa = start + i;
            out.push_back({
                instrVa,
                static_cast<uintptr_t>(static_cast<qint64>(instrVa) + 7 + static_cast<qint64>(disp))
            });
        }
    }
    return out;
}
