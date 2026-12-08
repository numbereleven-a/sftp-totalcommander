#pragma once

// Modern C++ SFTP Plugin for Total Commander
// Compatible with Visual Studio 2026 (v145 toolset)

#define WIN32_LEAN_AND_MEAN

// Force static linking for libssh2 (removes __imp__ prefix)
#ifndef LIBSSH2_STATIC
    #define LIBSSH2_STATIC
#endif

/* Disable legacy WinSock.h and wsock32.lib */
#define _WINSOCKAPI_

// Modern Windows SDK headers
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <BaseTsd.h>
#include <stdlib.h>
#include <stdio.h>
#include <shlwapi.h>
#include <strsafe.h>

// C++ Standard Library headers
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <cstdarg>

// Verify SDK requirements
#ifndef RESOURCE_ENUM_VALIDATE
#error "Please, update Microsoft SDKs to 6.1 or later"
#endif

// Type definitions for compatibility
#ifndef _LPCBYTE_DEFINED
#define _LPCBYTE_DEFINED
typedef const BYTE *LPCBYTE;
#endif

#ifndef _LPCVOID_DEFINED
#define _LPCVOID_DEFINED
typedef const VOID *LPCVOID;
#endif

// Modern replacement for countof macro
#ifndef countof
#define countof(array) (sizeof(array) / sizeof(array[0]))
#endif

// Safe string copy for legacy code compatibility
#ifndef _itoa_s
#define _itoa_s(nr,buf,sz,rdx)  _itoa((nr),(buf),(rdx))
#endif

// Modern C++ namespace for plugin internals
#ifdef __cplusplus

#include "fsplugin.h"

// Modern type aliases
using PluginId = int;
using ServerId = void*;
using ServerHandle = void*;

// Constant for directory path buffers
constexpr size_t wdirtypemax = 1024;

// ============================================================================
// Debug log
// ============================================================================
// Compiled into every build and off by default until sftpplug.ini sets
// [Configuration] DebugLog=1 (read in FsSetDefaultParams). When enabled,
// lines go to OutputDebugString and %TEMP%\sftpplug.log (Double Commander:
// sftpplug-dc.log; other hosts: sftpplug-<exe>.log) with 20 MB rotation.

#include <atomic>

#define LOG_FILE_NAME L"sftpplug.log"               // File name inside %TEMP% under Total Commander

inline std::atomic<bool> g_sftpDebugLogOn{false};

inline bool sftp_debug_enabled() noexcept
{
    return g_sftpDebugLogOn.load(std::memory_order_relaxed);
}

inline const wchar_t* sftp_debug_log_file_name() noexcept
{
    static const auto name = []() noexcept {
        static wchar_t buf[96] = {};
        wchar_t exe[MAX_PATH] = {};
        const DWORD len = GetModuleFileNameW(nullptr, exe, MAX_PATH);
        const wchar_t* base = exe;
        for (DWORD i = 0; i < len; ++i)
            if (exe[i] == L'\\' || exe[i] == L'/')
                base = exe + i + 1;
        wchar_t stem[64] = {};
        wcsncpy_s(stem, base, _TRUNCATE);
        if (wchar_t* dot = wcsrchr(stem, L'.'))
            *dot = 0;
        if (len == 0 || stem[0] == 0 || _wcsnicmp(stem, L"totalcmd", 8) == 0)
            wcsncpy_s(buf, LOG_FILE_NAME, _TRUNCATE);
        else if (_wcsnicmp(stem, L"doublecmd", 9) == 0)
            wcsncpy_s(buf, L"sftpplug-dc.log", _TRUNCATE);
        else
            swprintf_s(buf, L"sftpplug-%s.log", stem);
        return static_cast<const wchar_t*>(buf);
    }();
    return name;
}

inline void sftp_debug_emit_line(const char* line) noexcept
{
    if (!line) return;
    OutputDebugStringA(line);
    OutputDebugStringA("\n");
    wchar_t logPath[MAX_PATH + 96] = {};
    const DWORD n = GetTempPathW(MAX_PATH + 1, logPath);
    if (n == 0 || n > MAX_PATH)
        return;
    wcsncat_s(logPath, sftp_debug_log_file_name(), _TRUNCATE);

    const DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    HANDLE hf = CreateFileW(logPath, FILE_APPEND_DATA, share, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER size{};
        if (GetFileSizeEx(hf, &size) && size.QuadPart > 20LL * 1024 * 1024) {
            CloseHandle(hf);
            wchar_t oldPath[MAX_PATH + 104] = {};
            wcsncpy_s(oldPath, logPath, _TRUNCATE);
            wcsncat_s(oldPath, L".old", _TRUNCATE);
            MoveFileExW(logPath, oldPath, MOVEFILE_REPLACE_EXISTING);
            hf = CreateFileW(logPath, FILE_APPEND_DATA, share, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hf == INVALID_HANDLE_VALUE)
                return;
        }
        char buf[1240];
        const size_t len = strlen(line);
        DWORD written = 0;
        if (len + 2 <= sizeof(buf)) {
            memcpy(buf, line, len);
            buf[len] = '\r';
            buf[len + 1] = '\n';
            WriteFile(hf, buf, static_cast<DWORD>(len + 2), &written, nullptr);
        } else {
            WriteFile(hf, line, static_cast<DWORD>(len), &written, nullptr);
            WriteFile(hf, "\r\n", 2, &written, nullptr);
        }
        CloseHandle(hf);
    }
}

inline void sftp_debug_logf(const char* tag, const char* fmt, ...) noexcept
{
    char msg[1024];
    msg[0] = 0;
    va_list args;
    va_start(args, fmt);
    _vsnprintf_s(msg, sizeof(msg), _TRUNCATE, fmt ? fmt : "", args);
    va_end(args);

    char line[1200];
    if (tag && tag[0]) {
        _snprintf_s(line, sizeof(line), _TRUNCATE, "[%s] %s", tag, msg);
    } else {
        _snprintf_s(line, sizeof(line), _TRUNCATE, "%s", msg);
    }
    sftp_debug_emit_line(line);
}

#define SFTP_LOG(tag, fmt, ...) do { \
    if (sftp_debug_enabled()) \
        sftp_debug_logf(tag, fmt, ##__VA_ARGS__); \
} while(0)
#define DEBUG_LOG(fmt, ...) SFTP_LOG("DBG", fmt, ##__VA_ARGS__)

// Inline helper for safe string operations
namespace detail {
    template<typename T, size_t N>
    constexpr size_t array_size(T (&)[N]) noexcept { return N; }
}

#endif // __cplusplus

