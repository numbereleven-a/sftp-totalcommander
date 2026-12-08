#include "global.h"
#include "CoreUtils.h"
#include "DriveMount.h"
#include "PluginEntryPoints.h"
#include "ProfileSettings.h"
#include "SftpClient.h"
#include "SftpInternal.h"
#include "UnicodeHelpers.h"
#include "WinFspApi.h"
#include "res/resource.h"

#include <sddl.h>
#include <shellapi.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <format>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace {

using Handle = handle_util::AutoHandle<HANDLE, nullptr>;

constexpr uint64_t kAllocationUnit = 4096ULL;
constexpr uint64_t kUnixEpochFileTime = 116444736000000000ULL;
constexpr uint64_t kFileTimeTicksPerSec = 10000000ULL;
constexpr DWORD kSftpOpTimeoutMs = 30000;

#ifdef _WIN64
constexpr wchar_t kWinFspDllName[] = L"winfsp-x64.dll";
#else
constexpr wchar_t kWinFspDllName[] = L"winfsp-x86.dll";
#endif

// Quiet feedback sink installed after initial connect so background WinFsp
// worker threads never open modal dialogs during transparent reconnects.
class SilentDriveFeedback final : public IUserFeedback {
public:
    void ShowError(const std::string&, const std::string&) override {}
    void ShowMessage(const std::string&, const std::string&) override {}
    bool AskYesNo(const std::string&, const std::string&) override { return false; }
    bool RequestText(const std::string&, const std::string&, std::string&, bool) override { return false; }
};

std::wstring FindWinFspDll()
{
    auto tryDir = [](const std::wstring& baseDir) -> std::wstring {
        if (baseDir.empty())
            return {};
        std::wstring path = baseDir;
        if (path.back() != L'\\' && path.back() != L'/')
            path.push_back(L'\\');
        path += L"bin\\";
        path += kWinFspDllName;
        const DWORD attrs = GetFileAttributesW(path.c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY))
            return path;
        return {};
    };

    for (REGSAM view : {KEY_WOW64_32KEY, KEY_WOW64_64KEY}) {
        HKEY key = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WinFsp", 0, KEY_READ | view, &key) == ERROR_SUCCESS) {
            std::array<wchar_t, MAX_PATH> dir{};
            DWORD type = 0;
            DWORD bytes = static_cast<DWORD>((dir.size() - 1) * sizeof(wchar_t));
            if (RegQueryValueExW(key, L"InstallDir", nullptr, &type,
                                 reinterpret_cast<LPBYTE>(dir.data()), &bytes) == ERROR_SUCCESS &&
                (type == REG_SZ || type == REG_EXPAND_SZ)) {
                RegCloseKey(key);
                if (auto found = tryDir(dir.data()); !found.empty())
                    return found;
                continue;
            }
            RegCloseKey(key);
        }
    }

    for (const wchar_t* env : {L"ProgramFiles(x86)", L"ProgramFiles", L"ProgramW6432"}) {
        std::array<wchar_t, MAX_PATH> dir{};
        const DWORD len = GetEnvironmentVariableW(env, dir.data(), static_cast<DWORD>(dir.size()));
        if (len && len < dir.size()) {
            if (auto found = tryDir(std::wstring(dir.data()) + L"\\WinFsp"); !found.empty())
                return found;
        }
    }
    return {};
}

std::mutex g_winfspLoadMutex;
winfsp::Api g_winfspApi;

const winfsp::Api* LoadWinFspApi()
{
    std::lock_guard<std::mutex> lock(g_winfspLoadMutex);
    if (g_winfspApi.IsLoaded())
        return &g_winfspApi;

    const std::wstring dllPath = FindWinFspDll();
    if (dllPath.empty())
        return nullptr;

    HMODULE mod = LoadLibraryW(dllPath.c_str());
    if (!mod)
        return nullptr;

    auto resolve = [mod](auto& fn, const char* name) -> bool {
        fn = reinterpret_cast<std::remove_reference_t<decltype(fn)>>(GetProcAddress(mod, name));
        return fn != nullptr;
    };

    winfsp::Api api{};
    api.module = mod;
    const bool ok =
        resolve(api.FileSystemCreate, "FspFileSystemCreate") &&
        resolve(api.FileSystemDelete, "FspFileSystemDelete") &&
        resolve(api.FileSystemSetMountPoint, "FspFileSystemSetMountPoint") &&
        resolve(api.FileSystemRemoveMountPoint, "FspFileSystemRemoveMountPoint") &&
        resolve(api.FileSystemStartDispatcher, "FspFileSystemStartDispatcher") &&
        resolve(api.FileSystemStopDispatcher, "FspFileSystemStopDispatcher") &&
        resolve(api.FileSystemSetOperationGuardStrategy, "FspFileSystemSetOperationGuardStrategyF") &&
        resolve(api.FileSystemAcquireDirectoryBuffer, "FspFileSystemAcquireDirectoryBuffer") &&
        resolve(api.FileSystemFillDirectoryBuffer, "FspFileSystemFillDirectoryBuffer") &&
        resolve(api.FileSystemReadDirectoryBuffer, "FspFileSystemReadDirectoryBuffer") &&
        resolve(api.FileSystemReleaseDirectoryBuffer, "FspFileSystemReleaseDirectoryBuffer") &&
        resolve(api.FileSystemDeleteDirectoryBuffer, "FspFileSystemDeleteDirectoryBuffer") &&
        resolve(api.NtStatusFromWin32, "FspNtStatusFromWin32");

    if (!ok) {
        FreeLibrary(mod);
        return nullptr;
    }
    g_winfspApi = api;
    return &g_winfspApi;
}

std::wstring AnsiToWide(std::string_view text)
{
    if (text.empty())
        return {};
    const int size = MultiByteToWideChar(CP_ACP, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (size <= 0)
        return {};
    std::wstring result(static_cast<size_t>(size), L'\0');
    MultiByteToWideChar(CP_ACP, 0, text.data(), static_cast<int>(text.size()), result.data(), size);
    return result;
}

std::wstring MountError(HWND owner, UINT message, wchar_t driveLetter = 0, const std::wstring& detail = {})
{
    std::wstring text = unicode_util::utf8_to_utf16(
        LngStrU8(message, "Could not mount the SFTP drive.").c_str()).c_str();
    if (driveLetter)
        text = std::format(L"{}: {}", driveLetter, text);
    if (!detail.empty()) {
        text += L"\n\n";
        text += detail;
    }
    MessageBoxW(owner, text.c_str(), L"SFTP", MB_OK | MB_ICONERROR);
    return {};
}

bool BuildOwnerFullAccessSd(std::vector<BYTE>& outSd)
{
    outSd.clear();
    HANDLE tokenRaw = nullptr;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tokenRaw)) {
        if (GetLastError() != ERROR_NO_TOKEN ||
            !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tokenRaw))
            return false;
    }
    Handle token(tokenRaw);

    auto getSidStr = [&](TOKEN_INFORMATION_CLASS cls) -> std::wstring {
        DWORD needed = 0;
        GetTokenInformation(token.get(), cls, nullptr, 0, &needed);
        if (!needed)
            return {};
        std::vector<BYTE> buf(needed);
        if (!GetTokenInformation(token.get(), cls, buf.data(), needed, &needed))
            return {};
        PSID sid = nullptr;
        if (cls == TokenUser)
            sid = reinterpret_cast<const TOKEN_USER*>(buf.data())->User.Sid;
        else if (cls == TokenPrimaryGroup)
            sid = reinterpret_cast<const TOKEN_PRIMARY_GROUP*>(buf.data())->PrimaryGroup;
        LPWSTR s = nullptr;
        if (!sid || !ConvertSidToStringSidW(sid, &s))
            return {};
        std::wstring res(s);
        LocalFree(s);
        return res;
    };

    const std::wstring userSid = getSidStr(TokenUser);
    if (userSid.empty())
        return false;
    std::wstring groupSid = getSidStr(TokenPrimaryGroup);
    if (groupSid.empty())
        groupSid = userSid;

    const std::wstring sddl = L"O:" + userSid + L"G:" + groupSid + L"D:P(A;;FA;;;" + userSid + L")";
    PSECURITY_DESCRIPTOR sd = nullptr;
    ULONG sdLen = 0;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, &sd, &sdLen) || !sd || !sdLen)
        return false;

    outSd.assign(static_cast<const BYTE*>(sd), static_cast<const BYTE*>(sd) + sdLen);
    LocalFree(sd);
    return true;
}

uint64_t NowFileTime()
{
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

uint64_t UnixToFileTime(uint64_t unixSec, uint64_t fallbackFt)
{
    if (unixSec == 0)
        return fallbackFt;
    return unixSec * kFileTimeTicksPerSec + kUnixEpochFileTime;
}

bool FileTimeToUnix(uint64_t ft, unsigned long& outUnix)
{
    if (ft == 0 || ft >= 0x8000000000000000ULL || ft < kUnixEpochFileTime)
        return false;
    outUnix = static_cast<unsigned long>((ft - kUnixEpochFileTime) / kFileTimeTicksPerSec);
    return true;
}

uint64_t HashPath64(std::string_view s)
{
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : s) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return h ? h : 1ULL;
}

uint64_t AlignAllocSize(uint64_t sz)
{
    return ((sz + kAllocationUnit - 1ULL) / kAllocationUnit) * kAllocationUnit;
}

bool IsTransportError(int rc, ISftpSession* sftp)
{
    if (rc == LIBSSH2_ERROR_NONE)
        return false;
    switch (rc) {
    case LIBSSH2_ERROR_SOCKET_NONE:
    case LIBSSH2_ERROR_SOCKET_SEND:
    case LIBSSH2_ERROR_SOCKET_RECV:
    case LIBSSH2_ERROR_SOCKET_TIMEOUT:
    case LIBSSH2_ERROR_SOCKET_DISCONNECT:
    case LIBSSH2_ERROR_CHANNEL_CLOSED:
    case LIBSSH2_ERROR_CHANNEL_EOF_SENT:
    case LIBSSH2_ERROR_CHANNEL_FAILURE:
    case LIBSSH2_ERROR_TIMEOUT:
    case LIBSSH2_ERROR_EAGAIN:
        return true;
    case LIBSSH2_ERROR_SFTP_PROTOCOL:
        if (sftp) {
            const unsigned long fx = sftp->lastError();
            return fx == LIBSSH2_FX_NO_CONNECTION || fx == LIBSSH2_FX_CONNECTION_LOST;
        }
        return true;
    default:
        return false;
    }
}

winfsp::NTSTATUS SftpFxToNtStatus(unsigned long fx)
{
    switch (fx) {
    case LIBSSH2_FX_OK:                      return winfsp::kStatusSuccess;
    case LIBSSH2_FX_EOF:                     return winfsp::kStatusEndOfFile;
    case LIBSSH2_FX_NO_SUCH_FILE:            return winfsp::kStatusObjectNameNotFound;
    case LIBSSH2_FX_PERMISSION_DENIED:       return winfsp::kStatusAccessDenied;
    case LIBSSH2_FX_OP_UNSUPPORTED:          return winfsp::kStatusNotSupported;
    case LIBSSH2_FX_FILE_ALREADY_EXISTS:     return winfsp::kStatusObjectNameCollision;
    case LIBSSH2_FX_WRITE_PROTECT:           return winfsp::kStatusMediaWriteProtected;
    case LIBSSH2_FX_NO_SPACE_ON_FILESYSTEM:  return winfsp::kStatusDiskFull;
    case LIBSSH2_FX_DIR_NOT_EMPTY:           return winfsp::kStatusDirectoryNotEmpty;
    case LIBSSH2_FX_NOT_A_DIRECTORY:         return winfsp::kStatusNotADirectory;
    default:                                 return winfsp::kStatusIoDeviceError;
    }
}

winfsp::NTSTATUS SftpErrorToNtStatus(int rc, ISftpSession* sftp)
{
    if (rc == 0)
        return winfsp::kStatusSuccess;
    if (rc == LIBSSH2_ERROR_SFTP_PROTOCOL && sftp)
        return SftpFxToNtStatus(sftp->lastError());
    return winfsp::kStatusIoDeviceError;
}

// ---------------------------------------------------------------------------
// Native WinFsp + libssh2 volume state
// ---------------------------------------------------------------------------
struct SftpFileContext {
    std::wstring winPath;
    std::string remotePath;
    bool isDirectory = false;
    std::unique_ptr<ISftpHandle> handle;
    bool handleWritable = false;
    uint64_t handlePos = 0;
    bool fileModified = false;
    PVOID dirBuffer = nullptr;
    winfsp::FileInfo cachedInfo{};
    bool hasCachedInfo = false;
};

struct SftpWinFspVolume {
    const winfsp::Api* api = nullptr;
    winfsp::FileSystem* fs = nullptr;
    std::unique_ptr<tConnectSettings> cs;
    std::string profile;
    std::wstring volumeLabel;
    std::wstring root;         // e.g. L"X:\\"
    std::string remoteBase;    // e.g. "/" or "/C:/data"
    std::vector<BYTE> sd;
    uint64_t mountFileTime = 0;
    long fileMode = 0644;
    long dirMode = 0755;

    std::recursive_mutex ioMutex;
    std::vector<SftpFileContext*> openContexts;
    std::atomic<bool> stopping{false};
    std::atomic<bool> dispatcherStopped{false};

    ~SftpWinFspVolume()
    {
        StopAndCleanup(true);
    }

    void StopAndCleanup(bool allowStopDispatcher)
    {
        stopping.store(true, std::memory_order_release);
        if (allowStopDispatcher && fs && api) {
            api->FileSystemStopDispatcher(fs);
            api->FileSystemDelete(fs);
            fs = nullptr;
        }
        if (cs) {
            if (allowStopDispatcher) {
                std::lock_guard<std::recursive_mutex> lock(ioMutex);
                for (auto* ctx : openContexts) {
                    if (ctx) {
                        ctx->handle.reset();
                        if (ctx->dirBuffer && api)
                            api->FileSystemDeleteDirectoryBuffer(&ctx->dirBuffer);
                    }
                }
                openContexts.clear();
                SftpCloseConnection(cs.get());
                cs.reset();
            } else {
                // Loader-lock-safe teardown: close socket only without thread joins.
                if (cs->sock != INVALID_SOCKET) {
                    closesocket(cs->sock);
                    cs->sock = INVALID_SOCKET;
                }
            }
        }
    }

    std::string WinToRemotePath(std::wstring_view winPath) const
    {
        while (!winPath.empty() && (winPath.front() == L'\\' || winPath.front() == L'/'))
            winPath.remove_prefix(1);
        while (!winPath.empty() && (winPath.back() == L'\\' || winPath.back() == L'/'))
            winPath.remove_suffix(1);
        if (winPath.empty())
            return remoteBase;

        std::wstring norm(winPath);
        std::replace(norm.begin(), norm.end(), L'\\', L'/');
        std::array<char, wdirtypemax * 2> encoded{};
        CopyStringW2A(cs.get(), norm.c_str(), encoded.data(), encoded.size() - 1);
        std::string rel(encoded.data());
        if (remoteBase == "/")
            return "/" + rel;
        return remoteBase + "/" + rel;
    }

    static std::string ParentRemotePath(const std::string& remotePath, const std::string& base)
    {
        if (remotePath.size() <= base.size())
            return base;
        const size_t slash = remotePath.find_last_of('/');
        if (slash == std::string::npos || slash < base.size())
            return base;
        if (slash == 0)
            return "/";
        return remotePath.substr(0, slash);
    }

    void FillFileInfoFromAttrs(const std::string& remotePath,
                               const LIBSSH2_SFTP_ATTRIBUTES& attrs,
                               winfsp::FileInfo& out) const
    {
        std::memset(&out, 0, sizeof(out));
        const bool isDir = (attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) &&
                           LIBSSH2_SFTP_S_ISDIR(attrs.permissions);
        out.FileAttributes = isDir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_ARCHIVE;
        out.FileSize = isDir ? 0ULL : ((attrs.flags & LIBSSH2_SFTP_ATTR_SIZE) ? attrs.filesize : 0ULL);
        out.AllocationSize = isDir ? 0ULL : AlignAllocSize(out.FileSize);
        const uint64_t mtime = (attrs.flags & LIBSSH2_SFTP_ATTR_ACMODTIME)
            ? UnixToFileTime(attrs.mtime, mountFileTime) : mountFileTime;
        const uint64_t atime = (attrs.flags & LIBSSH2_SFTP_ATTR_ACMODTIME)
            ? UnixToFileTime(attrs.atime ? attrs.atime : attrs.mtime, mtime) : mtime;
        out.CreationTime = mtime;
        out.LastWriteTime = mtime;
        out.ChangeTime = mtime;
        out.LastAccessTime = atime;
        out.IndexNumber = HashPath64(remotePath);
    }

    template <typename Fn>
    int RunIntLocked(Fn&& fn, DWORD timeoutMs = kSftpOpTimeoutMs)
    {
        const ULONGLONG start = GetTickCount64();
        for (;;) {
            if (stopping.load(std::memory_order_acquire) || !cs || !cs->sftpsession)
                return LIBSSH2_ERROR_SOCKET_DISCONNECT;
            const int rc = fn();
            if (rc != LIBSSH2_ERROR_EAGAIN)
                return rc;
            if (GetTickCount64() - start >= timeoutMs)
                return LIBSSH2_ERROR_TIMEOUT;
            WaitForSshIo(cs.get(), 25);
        }
    }

    void CloseHandleLocked(SftpFileContext* ctx)
    {
        if (!ctx || !ctx->handle)
            return;
        if (cs && cs->sftpsession && !stopping.load(std::memory_order_acquire)) {
            RunIntLocked([&]() { return ctx->handle->close(); }, 3000);
        }
        ctx->handle.reset();
        ctx->handleWritable = false;
        ctx->handlePos = 0;
    }

    static bool WinPathsMatchI(std::wstring_view a, std::wstring_view b, bool includeChildren) noexcept
    {
        while (!a.empty() && (a.front() == L'\\' || a.front() == L'/')) a.remove_prefix(1);
        while (!a.empty() && (a.back() == L'\\' || a.back() == L'/')) a.remove_suffix(1);
        while (!b.empty() && (b.front() == L'\\' || b.front() == L'/')) b.remove_prefix(1);
        while (!b.empty() && (b.back() == L'\\' || b.back() == L'/')) b.remove_suffix(1);
        if (a.size() == b.size()) {
            return CompareStringOrdinal(a.data(), static_cast<int>(a.size()),
                                        b.data(), static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
        }
        if (!includeChildren || a.size() <= b.size())
            return false;
        if (b.empty())
            return true;
        if (a[b.size()] != L'\\' && a[b.size()] != L'/')
            return false;
        return CompareStringOrdinal(a.data(), static_cast<int>(b.size()),
                                    b.data(), static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
    }

    void CloseHandlesForPathLocked(const std::string& path, bool includeChildren, std::wstring_view winPath = {})
    {
        const std::string prefix = (path == "/") ? "/" : (path + "/");
        for (auto* ctx : openContexts) {
            if (!ctx || !ctx->handle)
                continue;
            const bool exact = (ctx->remotePath == path) ||
                (!winPath.empty() && WinPathsMatchI(ctx->winPath, winPath, false));
            const bool child = includeChildren && (
                (ctx->remotePath.size() > prefix.size() &&
                 ctx->remotePath.compare(0, prefix.size(), prefix) == 0) ||
                (!winPath.empty() && WinPathsMatchI(ctx->winPath, winPath, true)));
            if (exact || child)
                CloseHandleLocked(ctx);
        }
    }

    bool TryReconnectLocked()
    {
        if (stopping.load(std::memory_order_acquire) || !cs)
            return false;
        for (auto* ctx : openContexts) {
            if (ctx) {
                ctx->handle.reset();
                ctx->handleWritable = false;
                ctx->handlePos = 0;
            }
        }
        cs->neednewchannel = true;
        const bool ok = ReconnectSFTPChannelIfNeeded(cs.get());
        StopSshKeepAlive(cs.get());
        cs->ssh_keepalive_runtime = false;
        if (!cs->feedback)
            cs->feedback = std::make_unique<SilentDriveFeedback>();
        return ok && cs->sftpsession != nullptr;
    }

    int StatLocked(const std::string& remotePath, LIBSSH2_SFTP_ATTRIBUTES& attrs)
    {
        std::memset(&attrs, 0, sizeof(attrs));
        int rc = RunIntLocked([&]() { return cs->sftpsession->stat(remotePath.c_str(), &attrs); });
        if (rc != 0 && IsTransportError(rc, cs->sftpsession.get()) && TryReconnectLocked()) {
            std::memset(&attrs, 0, sizeof(attrs));
            rc = RunIntLocked([&]() { return cs->sftpsession->stat(remotePath.c_str(), &attrs); });
        }
        if (rc != 0 && rc == LIBSSH2_ERROR_SFTP_PROTOCOL &&
            cs->sftpsession && cs->sftpsession->lastError() == LIBSSH2_FX_NO_SUCH_FILE) {
            // Broken symlink fallback: try lstat so dangling symlinks remain visible/deletable.
            LIBSSH2_SFTP_ATTRIBUTES lattrs{};
            if (RunIntLocked([&]() { return cs->sftpsession->lstat(remotePath.c_str(), &lattrs); }) == 0) {
                attrs = lattrs;
                return 0;
            }
        }
        return rc;
    }

    std::unique_ptr<ISftpHandle> OpenHandleLocked(const std::string& remotePath,
                                                  unsigned long flags,
                                                  long mode,
                                                  winfsp::NTSTATUS& outStatus)
    {
        outStatus = winfsp::kStatusSuccess;
        auto attempt = [&]() -> std::unique_ptr<ISftpHandle> {
            const ULONGLONG start = GetTickCount64();
            for (;;) {
                if (stopping.load(std::memory_order_acquire) || !cs || !cs->sftpsession) {
                    outStatus = winfsp::kStatusIoDeviceError;
                    return nullptr;
                }
                auto h = cs->sftpsession->open(remotePath.c_str(), flags, mode);
                if (h)
                    return h;
                const int err = cs->session ? cs->session->lastErrno() : LIBSSH2_ERROR_SOCKET_DISCONNECT;
                if (err != LIBSSH2_ERROR_EAGAIN) {
                    outStatus = SftpErrorToNtStatus(err, cs->sftpsession.get());
                    return nullptr;
                }
                if (GetTickCount64() - start >= kSftpOpTimeoutMs) {
                    outStatus = winfsp::kStatusIoDeviceError;
                    return nullptr;
                }
                WaitForSshIo(cs.get(), 25);
            }
        };

        auto h = attempt();
        if (!h && cs && cs->session &&
            IsTransportError(cs->session->lastErrno(), cs->sftpsession.get()) &&
            TryReconnectLocked()) {
            h = attempt();
        }
        return h;
    }

    std::unique_ptr<ISftpHandle> OpenDirLocked(const std::string& remotePath, winfsp::NTSTATUS& outStatus)
    {
        outStatus = winfsp::kStatusSuccess;
        auto attempt = [&]() -> std::unique_ptr<ISftpHandle> {
            const ULONGLONG start = GetTickCount64();
            for (;;) {
                if (stopping.load(std::memory_order_acquire) || !cs || !cs->sftpsession) {
                    outStatus = winfsp::kStatusIoDeviceError;
                    return nullptr;
                }
                auto h = cs->sftpsession->openDir(remotePath.c_str());
                if (h)
                    return h;
                const int err = cs->session ? cs->session->lastErrno() : LIBSSH2_ERROR_SOCKET_DISCONNECT;
                if (err != LIBSSH2_ERROR_EAGAIN) {
                    outStatus = SftpErrorToNtStatus(err, cs->sftpsession.get());
                    return nullptr;
                }
                if (GetTickCount64() - start >= kSftpOpTimeoutMs) {
                    outStatus = winfsp::kStatusIoDeviceError;
                    return nullptr;
                }
                WaitForSshIo(cs.get(), 25);
            }
        };

        auto h = attempt();
        if (!h && cs && cs->session &&
            IsTransportError(cs->session->lastErrno(), cs->sftpsession.get()) &&
            TryReconnectLocked()) {
            h = attempt();
        }
        return h;
    }
};

// Forward declare tray sync
void SyncDriveTrayIcon(HWND ownerHint = nullptr);

// ---------------------------------------------------------------------------
// WinFsp C callbacks (__cdecl)
// ---------------------------------------------------------------------------
SftpWinFspVolume* VolFromFs(winfsp::FileSystem* fs)
{
    return fs ? static_cast<SftpWinFspVolume*>(fs->UserContext) : nullptr;
}

winfsp::NTSTATUS __cdecl FsGetVolumeInfo(winfsp::FileSystem* fs, winfsp::VolumeInfo* volInfo)
{
    auto* vol = VolFromFs(fs);
    if (!vol || !volInfo)
        return winfsp::kStatusInvalidParameter;
    std::memset(volInfo, 0, sizeof(*volInfo));
    volInfo->TotalSize = 1ULL << 40;   // 1 TiB virtual capacity
    volInfo->FreeSize  = 512ULL << 30; // 512 GiB free
    const size_t maxChars = sizeof(volInfo->VolumeLabel) / sizeof(WCHAR);
    const size_t len = (std::min)(vol->volumeLabel.size(), maxChars);
    volInfo->VolumeLabelLength = static_cast<UINT16>(len * sizeof(WCHAR));
    if (len > 0)
        std::memcpy(volInfo->VolumeLabel, vol->volumeLabel.data(), volInfo->VolumeLabelLength);
    return winfsp::kStatusSuccess;
}

winfsp::NTSTATUS __cdecl FsSetVolumeLabel(winfsp::FileSystem*, PWSTR, winfsp::VolumeInfo*)
{
    return winfsp::kStatusInvalidDevRequest;
}

winfsp::NTSTATUS CopyVolumeSd(const SftpWinFspVolume* vol,
                              PSECURITY_DESCRIPTOR outSd,
                              SIZE_T* outLen)
{
    if (!outLen)
        return winfsp::kStatusSuccess;
    const SIZE_T needed = vol->sd.size();
    if (!outSd || *outLen < needed) {
        *outLen = needed;
        return winfsp::kStatusBufferOverflow;
    }
    std::memcpy(outSd, vol->sd.data(), needed);
    *outLen = needed;
    return winfsp::kStatusSuccess;
}

winfsp::NTSTATUS __cdecl FsGetSecurityByName(winfsp::FileSystem* fs,
                                             PWSTR fileName,
                                             PUINT32 pFileAttributes,
                                             PSECURITY_DESCRIPTOR sd,
                                             SIZE_T* pSdSize)
{
    auto* vol = VolFromFs(fs);
    if (!vol || !fileName)
        return winfsp::kStatusInvalidParameter;

    std::lock_guard<std::recursive_mutex> lock(vol->ioMutex);
    const std::string remotePath = vol->WinToRemotePath(fileName);
    LIBSSH2_SFTP_ATTRIBUTES attrs{};
    const int rc = vol->StatLocked(remotePath, attrs);
    if (rc != 0) {
        const winfsp::NTSTATUS st = SftpErrorToNtStatus(rc, vol->cs ? vol->cs->sftpsession.get() : nullptr);
        if (st == winfsp::kStatusObjectNameNotFound && remotePath != vol->remoteBase) {
            const std::string parent = SftpWinFspVolume::ParentRemotePath(remotePath, vol->remoteBase);
            if (parent != vol->remoteBase) {
                LIBSSH2_SFTP_ATTRIBUTES pattrs{};
                if (vol->StatLocked(parent, pattrs) != 0 ||
                    !((pattrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) && LIBSSH2_SFTP_S_ISDIR(pattrs.permissions))) {
                    return winfsp::kStatusObjectPathNotFound;
                }
            }
        }
        return st;
    }

    if (pFileAttributes) {
        const bool isDir = (attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) &&
                           LIBSSH2_SFTP_S_ISDIR(attrs.permissions);
        *pFileAttributes = isDir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_ARCHIVE;
    }
    return CopyVolumeSd(vol, sd, pSdSize);
}

winfsp::NTSTATUS __cdecl FsCreate(winfsp::FileSystem* fs,
                                  PWSTR fileName,
                                  UINT32 createOptions,
                                  UINT32 /*grantedAccess*/,
                                  UINT32 /*fileAttributes*/,
                                  PSECURITY_DESCRIPTOR /*sd*/,
                                  UINT64 allocationSize,
                                  PVOID* pFileContext,
                                  winfsp::FileInfo* fileInfo)
{
    auto* vol = VolFromFs(fs);
    if (!vol || !fileName || !pFileContext || !fileInfo)
        return winfsp::kStatusInvalidParameter;

    std::lock_guard<std::recursive_mutex> lock(vol->ioMutex);
    const std::string remotePath = vol->WinToRemotePath(fileName);
    const bool isDir = (createOptions & winfsp::kFileDirectoryFile) != 0;

    auto ctx = std::make_unique<SftpFileContext>();
    ctx->winPath = fileName;
    ctx->remotePath = remotePath;
    ctx->isDirectory = isDir;

    if (isDir) {
        int rc = vol->RunIntLocked([&]() {
            return vol->cs->sftpsession->mkdir(remotePath.c_str(), vol->dirMode);
        });
        if (rc != 0 && IsTransportError(rc, vol->cs->sftpsession.get()) && vol->TryReconnectLocked()) {
            rc = vol->RunIntLocked([&]() {
                return vol->cs->sftpsession->mkdir(remotePath.c_str(), vol->dirMode);
            });
        }
        if (rc != 0) {
            LIBSSH2_SFTP_ATTRIBUTES existing{};
            if (vol->StatLocked(remotePath, existing) == 0)
                return winfsp::kStatusObjectNameCollision;
            return SftpErrorToNtStatus(rc, vol->cs->sftpsession.get());
        }
        LIBSSH2_SFTP_ATTRIBUTES attrs{};
        if (vol->StatLocked(remotePath, attrs) == 0) {
            vol->FillFileInfoFromAttrs(remotePath, attrs, ctx->cachedInfo);
        } else {
            std::memset(&ctx->cachedInfo, 0, sizeof(ctx->cachedInfo));
            ctx->cachedInfo.FileAttributes = FILE_ATTRIBUTE_DIRECTORY;
            const uint64_t now = NowFileTime();
            ctx->cachedInfo.CreationTime = ctx->cachedInfo.LastAccessTime =
                ctx->cachedInfo.LastWriteTime = ctx->cachedInfo.ChangeTime = now;
            ctx->cachedInfo.IndexNumber = HashPath64(remotePath);
        }
        ctx->hasCachedInfo = true;
    } else {
        winfsp::NTSTATUS openStatus = winfsp::kStatusSuccess;
        auto h = vol->OpenHandleLocked(
            remotePath,
            LIBSSH2_FXF_READ | LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | LIBSSH2_FXF_EXCL,
            vol->fileMode, openStatus);
        if (!h && openStatus == winfsp::kStatusNotSupported) {
            h = vol->OpenHandleLocked(
                remotePath,
                LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | LIBSSH2_FXF_EXCL,
                vol->fileMode, openStatus);
        }
        if (!h)
            return openStatus;

        ctx->handle = std::move(h);
        ctx->handleWritable = true;
        ctx->handlePos = 0;
        ctx->fileModified = true;
        std::memset(&ctx->cachedInfo, 0, sizeof(ctx->cachedInfo));
        ctx->cachedInfo.FileAttributes = FILE_ATTRIBUTE_ARCHIVE;
        ctx->cachedInfo.FileSize = 0;
        ctx->cachedInfo.AllocationSize = AlignAllocSize(allocationSize);
        const uint64_t now = NowFileTime();
        ctx->cachedInfo.CreationTime = ctx->cachedInfo.LastAccessTime =
            ctx->cachedInfo.LastWriteTime = ctx->cachedInfo.ChangeTime = now;
        ctx->cachedInfo.IndexNumber = HashPath64(remotePath);
        ctx->hasCachedInfo = true;
    }

    *fileInfo = ctx->cachedInfo;
    vol->openContexts.push_back(ctx.get());
    *pFileContext = ctx.release();
    return winfsp::kStatusSuccess;
}

winfsp::NTSTATUS __cdecl FsOpen(winfsp::FileSystem* fs,
                                PWSTR fileName,
                                UINT32 createOptions,
                                UINT32 /*grantedAccess*/,
                                PVOID* pFileContext,
                                winfsp::FileInfo* fileInfo)
{
    auto* vol = VolFromFs(fs);
    if (!vol || !fileName || !pFileContext || !fileInfo)
        return winfsp::kStatusInvalidParameter;

    std::lock_guard<std::recursive_mutex> lock(vol->ioMutex);
    const std::string remotePath = vol->WinToRemotePath(fileName);
    LIBSSH2_SFTP_ATTRIBUTES attrs{};
    const int rc = vol->StatLocked(remotePath, attrs);
    if (rc != 0)
        return SftpErrorToNtStatus(rc, vol->cs ? vol->cs->sftpsession.get() : nullptr);

    const bool isDir = (attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) &&
                       LIBSSH2_SFTP_S_ISDIR(attrs.permissions);
    if ((createOptions & winfsp::kFileDirectoryFile) && !isDir)
        return winfsp::kStatusNotADirectory;
    if ((createOptions & winfsp::kFileNonDirectoryFile) && isDir)
        return winfsp::kStatusFileIsADirectory;

    // Do NOT open a remote SFTP handle here; lazy-open on first Read/Write so
    // DeleteFile / MoveFileEx never collide with open handles on Windows SFTP servers.
    auto ctx = std::make_unique<SftpFileContext>();
    ctx->winPath = fileName;
    ctx->remotePath = remotePath;
    ctx->isDirectory = isDir;
    vol->FillFileInfoFromAttrs(remotePath, attrs, ctx->cachedInfo);
    ctx->hasCachedInfo = true;

    *fileInfo = ctx->cachedInfo;
    vol->openContexts.push_back(ctx.get());
    *pFileContext = ctx.release();
    return winfsp::kStatusSuccess;
}

winfsp::NTSTATUS __cdecl FsOverwrite(winfsp::FileSystem* fs,
                                     PVOID fileContext,
                                     UINT32 /*fileAttributes*/,
                                     BOOLEAN /*replaceFileAttributes*/,
                                     UINT64 allocationSize,
                                     winfsp::FileInfo* fileInfo)
{
    auto* vol = VolFromFs(fs);
    auto* ctx = static_cast<SftpFileContext*>(fileContext);
    if (!vol || !ctx || !fileInfo)
        return winfsp::kStatusInvalidParameter;
    if (ctx->isDirectory)
        return winfsp::kStatusFileIsADirectory;

    std::lock_guard<std::recursive_mutex> lock(vol->ioMutex);
    vol->CloseHandlesForPathLocked(ctx->remotePath, false, ctx->winPath);

    winfsp::NTSTATUS openStatus = winfsp::kStatusSuccess;
    auto h = vol->OpenHandleLocked(
        ctx->remotePath,
        LIBSSH2_FXF_READ | LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | LIBSSH2_FXF_TRUNC,
        vol->fileMode, openStatus);
    if (!h && openStatus == winfsp::kStatusNotSupported) {
        h = vol->OpenHandleLocked(
            ctx->remotePath,
            LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | LIBSSH2_FXF_TRUNC,
            vol->fileMode, openStatus);
    }
    if (!h)
        return openStatus;

    ctx->handle = std::move(h);
    ctx->handleWritable = true;
    ctx->handlePos = 0;
    ctx->fileModified = true;
    ctx->cachedInfo.FileAttributes = FILE_ATTRIBUTE_ARCHIVE;
    ctx->cachedInfo.FileSize = 0;
    ctx->cachedInfo.AllocationSize = AlignAllocSize(allocationSize);
    const uint64_t now = NowFileTime();
    ctx->cachedInfo.LastWriteTime = now;
    ctx->cachedInfo.ChangeTime = now;
    ctx->hasCachedInfo = true;
    *fileInfo = ctx->cachedInfo;
    return winfsp::kStatusSuccess;
}

VOID __cdecl FsCleanup(winfsp::FileSystem* fs,
                       PVOID fileContext,
                       PWSTR /*fileName*/,
                       ULONG flags)
{
    auto* vol = VolFromFs(fs);
    auto* ctx = static_cast<SftpFileContext*>(fileContext);
    if (!vol || !ctx)
        return;

    std::lock_guard<std::recursive_mutex> lock(vol->ioMutex);
    // Always release remote SFTP handle on Cleanup before any delete or subsequent rename.
    vol->CloseHandleLocked(ctx);

    if (flags & winfsp::kCleanupDelete) {
        vol->CloseHandlesForPathLocked(ctx->remotePath, ctx->isDirectory, ctx->winPath);
        if (ctx->isDirectory) {
            int rc = vol->RunIntLocked([&]() {
                return vol->cs->sftpsession->rmdir(ctx->remotePath.c_str());
            });
            if (rc != 0 && IsTransportError(rc, vol->cs->sftpsession.get()) && vol->TryReconnectLocked()) {
                vol->RunIntLocked([&]() {
                    return vol->cs->sftpsession->rmdir(ctx->remotePath.c_str());
                });
            }
        } else {
            int rc = vol->RunIntLocked([&]() {
                return vol->cs->sftpsession->unlink(ctx->remotePath.c_str());
            });
            if (rc != 0 && IsTransportError(rc, vol->cs->sftpsession.get()) && vol->TryReconnectLocked()) {
                vol->RunIntLocked([&]() {
                    return vol->cs->sftpsession->unlink(ctx->remotePath.c_str());
                });
            }
        }
    }
}

VOID __cdecl FsClose(winfsp::FileSystem* fs, PVOID fileContext)
{
    auto* vol = VolFromFs(fs);
    auto* ctx = static_cast<SftpFileContext*>(fileContext);
    if (!vol || !ctx)
        return;

    std::lock_guard<std::recursive_mutex> lock(vol->ioMutex);
    vol->CloseHandleLocked(ctx);
    if (ctx->dirBuffer && vol->api)
        vol->api->FileSystemDeleteDirectoryBuffer(&ctx->dirBuffer);
    std::erase(vol->openContexts, ctx);
    delete ctx;
}

winfsp::NTSTATUS __cdecl FsRead(winfsp::FileSystem* fs,
                                PVOID fileContext,
                                PVOID buffer,
                                UINT64 offset,
                                ULONG length,
                                PULONG pBytesTransferred)
{
    auto* vol = VolFromFs(fs);
    auto* ctx = static_cast<SftpFileContext*>(fileContext);
    if (!vol || !ctx || !pBytesTransferred)
        return winfsp::kStatusInvalidParameter;
    *pBytesTransferred = 0;
    if (ctx->isDirectory)
        return winfsp::kStatusFileIsADirectory;
    if (length == 0)
        return winfsp::kStatusSuccess;

    std::lock_guard<std::recursive_mutex> lock(vol->ioMutex);
    auto ensureOpen = [&]() -> winfsp::NTSTATUS {
        if (ctx->handle)
            return winfsp::kStatusSuccess;
        winfsp::NTSTATUS st = winfsp::kStatusSuccess;
        ctx->handle = vol->OpenHandleLocked(ctx->remotePath, LIBSSH2_FXF_READ, 0, st);
        if (!ctx->handle)
            return st;
        ctx->handleWritable = false;
        ctx->handlePos = 0;
        return winfsp::kStatusSuccess;
    };

    winfsp::NTSTATUS st = ensureOpen();
    if (!NT_SUCCESS(st))
        return st;

    if (ctx->handlePos != offset) {
        ctx->handle->seek(offset);
        ctx->handlePos = offset;
    }

    auto* out = static_cast<char*>(buffer);
    ULONG total = 0;
    const ULONGLONG start = GetTickCount64();
    while (total < length) {
        if (vol->stopping.load(std::memory_order_acquire) || !ctx->handle)
            return winfsp::kStatusIoDeviceError;
        const ssize_t got = ctx->handle->read(out + total, length - total);
        if (got > 0) {
            total += static_cast<ULONG>(got);
            ctx->handlePos += static_cast<uint64_t>(got);
            continue;
        }
        if (got == 0)
            break;
        if (got == LIBSSH2_ERROR_EAGAIN) {
            if (GetTickCount64() - start >= kSftpOpTimeoutMs)
                return winfsp::kStatusIoDeviceError;
            WaitForSshIo(vol->cs.get(), 25);
            continue;
        }
        if (total == 0 && IsTransportError(static_cast<int>(got), vol->cs->sftpsession.get()) &&
            vol->TryReconnectLocked()) {
            st = ensureOpen();
            if (!NT_SUCCESS(st))
                return st;
            if (ctx->handlePos != offset) {
                ctx->handle->seek(offset);
                ctx->handlePos = offset;
            }
            continue;
        }
        return SftpErrorToNtStatus(static_cast<int>(got), vol->cs->sftpsession.get());
    }

    if (total == 0)
        return winfsp::kStatusEndOfFile;
    *pBytesTransferred = total;
    return winfsp::kStatusSuccess;
}

winfsp::NTSTATUS __cdecl FsWrite(winfsp::FileSystem* fs,
                                 PVOID fileContext,
                                 PVOID buffer,
                                 UINT64 offset,
                                 ULONG length,
                                 BOOLEAN writeToEndOfFile,
                                 BOOLEAN constrainedIo,
                                 PULONG pBytesTransferred,
                                 winfsp::FileInfo* fileInfo)
{
    auto* vol = VolFromFs(fs);
    auto* ctx = static_cast<SftpFileContext*>(fileContext);
    if (!vol || !ctx || !pBytesTransferred || !fileInfo)
        return winfsp::kStatusInvalidParameter;
    *pBytesTransferred = 0;
    if (ctx->isDirectory)
        return winfsp::kStatusFileIsADirectory;

    std::lock_guard<std::recursive_mutex> lock(vol->ioMutex);
    auto ensureWritable = [&]() -> winfsp::NTSTATUS {
        if (ctx->handle && ctx->handleWritable)
            return winfsp::kStatusSuccess;
        vol->CloseHandleLocked(ctx);
        winfsp::NTSTATUS st = winfsp::kStatusSuccess;
        // Never pass O_TRUNC here so resume/append and random-access edits preserve existing bytes.
        auto h = vol->OpenHandleLocked(
            ctx->remotePath, LIBSSH2_FXF_READ | LIBSSH2_FXF_WRITE, vol->fileMode, st);
        if (!h && st == winfsp::kStatusNotSupported) {
            h = vol->OpenHandleLocked(
                ctx->remotePath, LIBSSH2_FXF_WRITE, vol->fileMode, st);
        }
        if (!h)
            return st;
        ctx->handle = std::move(h);
        ctx->handleWritable = true;
        ctx->handlePos = 0;
        return winfsp::kStatusSuccess;
    };

    if (!ctx->hasCachedInfo) {
        LIBSSH2_SFTP_ATTRIBUTES attrs{};
        if (vol->StatLocked(ctx->remotePath, attrs) == 0) {
            vol->FillFileInfoFromAttrs(ctx->remotePath, attrs, ctx->cachedInfo);
            ctx->hasCachedInfo = true;
        }
    }

    const uint64_t currentSize = ctx->cachedInfo.FileSize;
    if (writeToEndOfFile)
        offset = currentSize;
    if (constrainedIo) {
        if (offset >= currentSize) {
            *fileInfo = ctx->cachedInfo;
            return winfsp::kStatusSuccess;
        }
        if (offset + length > currentSize)
            length = static_cast<ULONG>(currentSize - offset);
    }

    if (length == 0) {
        *fileInfo = ctx->cachedInfo;
        return winfsp::kStatusSuccess;
    }

    winfsp::NTSTATUS st = ensureWritable();
    if (!NT_SUCCESS(st))
        return st;

    if (ctx->handlePos != offset) {
        ctx->handle->seek(offset);
        ctx->handlePos = offset;
    }

    const auto* src = static_cast<const char*>(buffer);
    ULONG total = 0;
    const ULONGLONG start = GetTickCount64();
    while (total < length) {
        if (vol->stopping.load(std::memory_order_acquire) || !ctx->handle)
            return winfsp::kStatusIoDeviceError;
        const ssize_t put = ctx->handle->write(src + total, length - total);
        if (put > 0) {
            total += static_cast<ULONG>(put);
            ctx->handlePos += static_cast<uint64_t>(put);
            continue;
        }
        if (put == LIBSSH2_ERROR_EAGAIN) {
            if (GetTickCount64() - start >= kSftpOpTimeoutMs)
                return winfsp::kStatusIoDeviceError;
            WaitForSshIo(vol->cs.get(), 25);
            continue;
        }
        if (total == 0 && IsTransportError(static_cast<int>(put), vol->cs->sftpsession.get()) &&
            vol->TryReconnectLocked()) {
            st = ensureWritable();
            if (!NT_SUCCESS(st))
                return st;
            ctx->handle->seek(offset);
            ctx->handlePos = offset;
            continue;
        }
        return SftpErrorToNtStatus(static_cast<int>(put), vol->cs->sftpsession.get());
    }

    ctx->fileModified = true;
    const uint64_t endPos = offset + total;
    if (endPos > ctx->cachedInfo.FileSize)
        ctx->cachedInfo.FileSize = endPos;
    const uint64_t minAlloc = AlignAllocSize(ctx->cachedInfo.FileSize);
    if (minAlloc > ctx->cachedInfo.AllocationSize)
        ctx->cachedInfo.AllocationSize = minAlloc;
    const uint64_t now = NowFileTime();
    ctx->cachedInfo.LastWriteTime = now;
    ctx->cachedInfo.ChangeTime = now;
    ctx->hasCachedInfo = true;
    *pBytesTransferred = total;
    *fileInfo = ctx->cachedInfo;
    return winfsp::kStatusSuccess;
}

winfsp::NTSTATUS __cdecl FsFlush(winfsp::FileSystem* fs,
                                 PVOID fileContext,
                                 winfsp::FileInfo* fileInfo)
{
    auto* vol = VolFromFs(fs);
    if (!vol)
        return winfsp::kStatusInvalidParameter;
    if (!fileContext)
        return winfsp::kStatusSuccess;

    auto* ctx = static_cast<SftpFileContext*>(fileContext);
    std::lock_guard<std::recursive_mutex> lock(vol->ioMutex);
    if (ctx->handle && ctx->fileModified)
        vol->CloseHandleLocked(ctx);
    if (fileInfo) {
        if (ctx->hasCachedInfo) {
            *fileInfo = ctx->cachedInfo;
        } else {
            LIBSSH2_SFTP_ATTRIBUTES attrs{};
            if (vol->StatLocked(ctx->remotePath, attrs) == 0) {
                vol->FillFileInfoFromAttrs(ctx->remotePath, attrs, ctx->cachedInfo);
                ctx->hasCachedInfo = true;
                *fileInfo = ctx->cachedInfo;
            }
        }
    }
    return winfsp::kStatusSuccess;
}

winfsp::NTSTATUS __cdecl FsGetFileInfo(winfsp::FileSystem* fs,
                                       PVOID fileContext,
                                       winfsp::FileInfo* fileInfo)
{
    auto* vol = VolFromFs(fs);
    auto* ctx = static_cast<SftpFileContext*>(fileContext);
    if (!vol || !ctx || !fileInfo)
        return winfsp::kStatusInvalidParameter;

    std::lock_guard<std::recursive_mutex> lock(vol->ioMutex);
    if (ctx->fileModified && ctx->hasCachedInfo) {
        *fileInfo = ctx->cachedInfo;
        return winfsp::kStatusSuccess;
    }
    LIBSSH2_SFTP_ATTRIBUTES attrs{};
    const int rc = vol->StatLocked(ctx->remotePath, attrs);
    if (rc != 0)
        return SftpErrorToNtStatus(rc, vol->cs ? vol->cs->sftpsession.get() : nullptr);
    vol->FillFileInfoFromAttrs(ctx->remotePath, attrs, ctx->cachedInfo);
    ctx->hasCachedInfo = true;
    *fileInfo = ctx->cachedInfo;
    return winfsp::kStatusSuccess;
}

winfsp::NTSTATUS __cdecl FsSetBasicInfo(winfsp::FileSystem* fs,
                                        PVOID fileContext,
                                        UINT32 /*fileAttributes*/,
                                        UINT64 /*creationTime*/,
                                        UINT64 lastAccessTime,
                                        UINT64 lastWriteTime,
                                        UINT64 /*changeTime*/,
                                        winfsp::FileInfo* fileInfo)
{
    auto* vol = VolFromFs(fs);
    auto* ctx = static_cast<SftpFileContext*>(fileContext);
    if (!vol || !ctx || !fileInfo)
        return winfsp::kStatusInvalidParameter;

    std::lock_guard<std::recursive_mutex> lock(vol->ioMutex);
    unsigned long unixMtime = 0;
    unsigned long unixAtime = 0;
    const bool hasMtime = FileTimeToUnix(lastWriteTime, unixMtime);
    const bool hasAtime = FileTimeToUnix(lastAccessTime, unixAtime);
    if (hasMtime || hasAtime) {
        LIBSSH2_SFTP_ATTRIBUTES attr{};
        attr.flags = LIBSSH2_SFTP_ATTR_ACMODTIME;
        unsigned long curMtime = 0;
        FileTimeToUnix(ctx->cachedInfo.LastWriteTime, curMtime);
        unsigned long curAtime = 0;
        FileTimeToUnix(ctx->cachedInfo.LastAccessTime, curAtime);
        attr.mtime = hasMtime ? unixMtime : (curMtime ? curMtime : unixAtime);
        attr.atime = hasAtime ? unixAtime : (curAtime ? curAtime : attr.mtime);
        if (ctx->handle) {
            int rc = vol->RunIntLocked([&]() { return ctx->handle->fstat(&attr, 1); }, 5000);
            if (rc != 0) {
                vol->CloseHandleLocked(ctx);
                vol->RunIntLocked([&]() { return vol->cs->sftpsession->setstat(ctx->remotePath.c_str(), &attr); }, 5000);
            }
        } else {
            vol->RunIntLocked([&]() { return vol->cs->sftpsession->setstat(ctx->remotePath.c_str(), &attr); }, 5000);
        }
        if (hasMtime) {
            ctx->cachedInfo.LastWriteTime = lastWriteTime;
            ctx->cachedInfo.ChangeTime = lastWriteTime;
        }
        if (hasAtime)
            ctx->cachedInfo.LastAccessTime = lastAccessTime;
    }

    *fileInfo = ctx->cachedInfo;
    return winfsp::kStatusSuccess;
}

winfsp::NTSTATUS __cdecl FsSetFileSize(winfsp::FileSystem* fs,
                                       PVOID fileContext,
                                       UINT64 newSize,
                                       BOOLEAN setAllocationSize,
                                       winfsp::FileInfo* fileInfo)
{
    auto* vol = VolFromFs(fs);
    auto* ctx = static_cast<SftpFileContext*>(fileContext);
    if (!vol || !ctx || !fileInfo)
        return winfsp::kStatusInvalidParameter;
    if (ctx->isDirectory)
        return winfsp::kStatusFileIsADirectory;

    std::lock_guard<std::recursive_mutex> lock(vol->ioMutex);
    if (!ctx->hasCachedInfo) {
        LIBSSH2_SFTP_ATTRIBUTES attrs{};
        if (vol->StatLocked(ctx->remotePath, attrs) == 0) {
            vol->FillFileInfoFromAttrs(ctx->remotePath, attrs, ctx->cachedInfo);
            ctx->hasCachedInfo = true;
        }
    }

    if (setAllocationSize) {
        ctx->cachedInfo.AllocationSize = AlignAllocSize(newSize);
        if (newSize >= ctx->cachedInfo.FileSize) {
            *fileInfo = ctx->cachedInfo;
            return winfsp::kStatusSuccess;
        }
        // Allocation size shrunk below EOF -> truncate file size too.
    }

    LIBSSH2_SFTP_ATTRIBUTES attr{};
    attr.flags = LIBSSH2_SFTP_ATTR_SIZE;
    attr.filesize = newSize;

    int rc = -1;
    if (ctx->handle && ctx->handleWritable) {
        rc = vol->RunIntLocked([&]() { return ctx->handle->fstat(&attr, 1); });
    }
    if (rc != 0) {
        vol->CloseHandlesForPathLocked(ctx->remotePath, false, ctx->winPath);
        rc = vol->RunIntLocked([&]() {
            return vol->cs->sftpsession->setstat(ctx->remotePath.c_str(), &attr);
        });
        if (rc != 0 && IsTransportError(rc, vol->cs->sftpsession.get()) && vol->TryReconnectLocked()) {
            rc = vol->RunIntLocked([&]() {
                return vol->cs->sftpsession->setstat(ctx->remotePath.c_str(), &attr);
            });
        }
    }
    if (rc != 0)
        return SftpErrorToNtStatus(rc, vol->cs->sftpsession.get());

    ctx->fileModified = true;
    ctx->cachedInfo.FileSize = newSize;
    ctx->cachedInfo.AllocationSize = (std::max)(ctx->cachedInfo.AllocationSize, AlignAllocSize(newSize));
    if (setAllocationSize)
        ctx->cachedInfo.AllocationSize = AlignAllocSize(newSize);
    const uint64_t now = NowFileTime();
    ctx->cachedInfo.LastWriteTime = now;
    ctx->cachedInfo.ChangeTime = now;
    *fileInfo = ctx->cachedInfo;
    return winfsp::kStatusSuccess;
}

winfsp::NTSTATUS __cdecl FsCanDelete(winfsp::FileSystem* fs,
                                     PVOID fileContext,
                                     PWSTR /*fileName*/)
{
    auto* vol = VolFromFs(fs);
    auto* ctx = static_cast<SftpFileContext*>(fileContext);
    if (!vol || !ctx)
        return winfsp::kStatusInvalidParameter;
    if (!ctx->isDirectory)
        return winfsp::kStatusSuccess;

    std::lock_guard<std::recursive_mutex> lock(vol->ioMutex);
    winfsp::NTSTATUS openSt = winfsp::kStatusSuccess;
    auto dirHandle = vol->OpenDirLocked(ctx->remotePath, openSt);
    if (!dirHandle)
        return openSt;

    std::array<char, 1024> nameBuf{};
    LIBSSH2_SFTP_ATTRIBUTES attrs{};
    bool hasEntries = false;
    const ULONGLONG start = GetTickCount64();
    for (;;) {
        if (vol->stopping.load(std::memory_order_acquire))
            break;
        const int rc = dirHandle->readdir(nameBuf.data(), nameBuf.size() - 1, nullptr, 0, &attrs);
        if (rc > 0) {
            nameBuf[rc] = '\0';
            if (std::strcmp(nameBuf.data(), ".") != 0 && std::strcmp(nameBuf.data(), "..") != 0) {
                hasEntries = true;
                break;
            }
            continue;
        }
        if (rc == 0)
            break;
        if (rc == LIBSSH2_ERROR_EAGAIN) {
            if (GetTickCount64() - start >= kSftpOpTimeoutMs)
                break;
            WaitForSshIo(vol->cs.get(), 25);
            continue;
        }
        break;
    }
    vol->RunIntLocked([&]() { return dirHandle->close(); }, 3000);
    return hasEntries ? winfsp::kStatusDirectoryNotEmpty : winfsp::kStatusSuccess;
}

winfsp::NTSTATUS __cdecl FsRename(winfsp::FileSystem* fs,
                                  PVOID fileContext,
                                  PWSTR fileName,
                                  PWSTR newFileName,
                                  BOOLEAN replaceIfExists)
{
    auto* vol = VolFromFs(fs);
    auto* ctx = static_cast<SftpFileContext*>(fileContext);
    if (!vol || !ctx || !fileName || !newFileName)
        return winfsp::kStatusInvalidParameter;

    std::lock_guard<std::recursive_mutex> lock(vol->ioMutex);
    const std::wstring srcWin = !ctx->winPath.empty() ? ctx->winPath : std::wstring(fileName);
    const std::string srcRemote = !ctx->remotePath.empty() ? ctx->remotePath : vol->WinToRemotePath(fileName);
    const std::string dstRemote = vol->WinToRemotePath(newFileName);
    if (srcRemote == dstRemote)
        return winfsp::kStatusSuccess;

    // Close all open SFTP handles for source and destination first so Windows SFTP servers allow rename.
    vol->CloseHandlesForPathLocked(srcRemote, true, srcWin);
    vol->CloseHandlesForPathLocked(dstRemote, true, newFileName);

    const bool caseOnly = (CompareStringOrdinal(srcWin.c_str(), -1, newFileName, -1, TRUE) == CSTR_EQUAL);
    if (!replaceIfExists && !caseOnly) {
        LIBSSH2_SFTP_ATTRIBUTES dstAttrs{};
        if (vol->StatLocked(dstRemote, dstAttrs) == 0)
            return winfsp::kStatusObjectNameCollision;
    }

    auto doRename = [&]() -> int {
        if (replaceIfExists) {
            int rc = vol->RunIntLocked([&]() {
                return vol->cs->sftpsession->posixRename(srcRemote.c_str(), dstRemote.c_str());
            });
            if (rc == 0)
                return 0;
            rc = vol->RunIntLocked([&]() {
                return vol->cs->sftpsession->rename(srcRemote.c_str(), dstRemote.c_str());
            });
            if (rc == 0)
                return 0;
            // SFTP v3 (including older Windows OpenSSH) fails rename onto an existing target -> unlink & retry.
            if (!caseOnly && !IsTransportError(rc, vol->cs->sftpsession.get())) {
                if (vol->RunIntLocked([&]() {
                        return vol->cs->sftpsession->unlink(dstRemote.c_str());
                    }) == 0) {
                    rc = vol->RunIntLocked([&]() {
                        return vol->cs->sftpsession->rename(srcRemote.c_str(), dstRemote.c_str());
                    });
                }
            }
            return rc;
        }
        int rc = vol->RunIntLocked([&]() {
            return vol->cs->sftpsession->rename(srcRemote.c_str(), dstRemote.c_str());
        });
        if (rc != 0 && caseOnly && !IsTransportError(rc, vol->cs->sftpsession.get())) {
            rc = vol->RunIntLocked([&]() {
                return vol->cs->sftpsession->posixRename(srcRemote.c_str(), dstRemote.c_str());
            });
        }
        return rc;
    };

    int rc = doRename();
    if (rc != 0 && IsTransportError(rc, vol->cs->sftpsession.get()) && vol->TryReconnectLocked())
        rc = doRename();
    if (rc != 0)
        return SftpErrorToNtStatus(rc, vol->cs->sftpsession.get());

    // Update paths on the renamed context and any open child contexts.
    const std::string srcPrefix = (srcRemote == "/") ? "/" : (srcRemote + "/");
    const std::string dstPrefix = (dstRemote == "/") ? "/" : (dstRemote + "/");
    const std::wstring srcWinPrefix = (srcWin == L"\\") ? L"\\" : (srcWin + L"\\");
    const std::wstring dstWinPrefix = (std::wstring_view(newFileName) == L"\\")
        ? L"\\" : (std::wstring(newFileName) + L"\\");
    for (auto* openCtx : vol->openContexts) {
        if (!openCtx)
            continue;
        if (openCtx == ctx || openCtx->remotePath == srcRemote) {
            openCtx->winPath = newFileName;
            openCtx->remotePath = dstRemote;
        } else if (openCtx->remotePath.size() > srcPrefix.size() &&
                   openCtx->remotePath.compare(0, srcPrefix.size(), srcPrefix) == 0) {
            openCtx->remotePath = dstPrefix + openCtx->remotePath.substr(srcPrefix.size());
            if (openCtx->winPath.size() > srcWinPrefix.size() &&
                CompareStringOrdinal(openCtx->winPath.data(), static_cast<int>(srcWinPrefix.size()),
                                     srcWinPrefix.data(), static_cast<int>(srcWinPrefix.size()), TRUE) == CSTR_EQUAL) {
                openCtx->winPath = dstWinPrefix + openCtx->winPath.substr(srcWinPrefix.size());
            }
        }
    }
    return winfsp::kStatusSuccess;
}

winfsp::NTSTATUS __cdecl FsGetSecurity(winfsp::FileSystem* fs,
                                       PVOID /*fileContext*/,
                                       PSECURITY_DESCRIPTOR sd,
                                       SIZE_T* pSdSize)
{
    auto* vol = VolFromFs(fs);
    if (!vol)
        return winfsp::kStatusInvalidParameter;
    return CopyVolumeSd(vol, sd, pSdSize);
}

winfsp::NTSTATUS __cdecl FsSetSecurity(winfsp::FileSystem*, PVOID, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR)
{
    return winfsp::kStatusSuccess;
}

winfsp::NTSTATUS __cdecl FsReadDirectory(winfsp::FileSystem* fs,
                                         PVOID fileContext,
                                         PWSTR /*pattern*/,
                                         PWSTR marker,
                                         PVOID buffer,
                                         ULONG length,
                                         PULONG pBytesTransferred)
{
    auto* vol = VolFromFs(fs);
    auto* ctx = static_cast<SftpFileContext*>(fileContext);
    if (!vol || !ctx || !pBytesTransferred)
        return winfsp::kStatusInvalidParameter;

    std::lock_guard<std::recursive_mutex> lock(vol->ioMutex);
    winfsp::NTSTATUS dirResult = winfsp::kStatusSuccess;
    if (vol->api->FileSystemAcquireDirectoryBuffer(&ctx->dirBuffer, marker == nullptr ? TRUE : FALSE, &dirResult)) {
        const bool isRoot = (ctx->remotePath == vol->remoteBase);
        auto dirHandle = vol->OpenDirLocked(ctx->remotePath, dirResult);
        if (dirHandle) {
            std::vector<BYTE> entryStorage(sizeof(winfsp::DirInfo) + 4096 * sizeof(WCHAR));
            auto* dirInfo = reinterpret_cast<winfsp::DirInfo*>(entryStorage.data());
            std::array<char, 4096> nameBuf{};
            std::array<WCHAR, 4096> wideBuf{};
            LIBSSH2_SFTP_ATTRIBUTES attrs{};

            auto pushEntry = [&](const wchar_t* wideName, const std::string& childRemote,
                                 const LIBSSH2_SFTP_ATTRIBUTES& a) -> bool {
                const size_t wlen = wcslen(wideName);
                if (wlen == 0 || wlen >= 4095)
                    return true;
                std::memset(dirInfo, 0, sizeof(winfsp::DirInfo));
                dirInfo->Size = static_cast<UINT16>(sizeof(winfsp::DirInfo) + wlen * sizeof(WCHAR));
                vol->FillFileInfoFromAttrs(childRemote, a, dirInfo->Info);
                std::memcpy(dirInfo->FileNameBuf, wideName, wlen * sizeof(WCHAR));
                return vol->api->FileSystemFillDirectoryBuffer(&ctx->dirBuffer, dirInfo, &dirResult) != FALSE;
            };

            bool sawDot = false;
            bool sawDotDot = false;
            const ULONGLONG start = GetTickCount64();
            for (;;) {
                if (vol->stopping.load(std::memory_order_acquire)) {
                    dirResult = winfsp::kStatusIoDeviceError;
                    break;
                }
                std::memset(&attrs, 0, sizeof(attrs));
                const int rc = dirHandle->readdir(nameBuf.data(), nameBuf.size() - 1, nullptr, 0, &attrs);
                if (rc > 0) {
                    nameBuf[rc] = '\0';
                    const bool isDot = (std::strcmp(nameBuf.data(), ".") == 0);
                    const bool isDotDot = (std::strcmp(nameBuf.data(), "..") == 0);
                    if (isDot || isDotDot) {
                        if (isRoot)
                            continue;
                        if (isDot) sawDot = true;
                        if (isDotDot) sawDotDot = true;
                    }
                    CopyStringA2W(vol->cs.get(), nameBuf.data(), wideBuf.data(), wideBuf.size() - 1, false);
                    if (!isDot && !isDotDot && !RemoteEntryNameIsSafeW(wideBuf.data()))
                        continue;

                    const std::string childRemote = (ctx->remotePath == "/")
                        ? ("/" + std::string(nameBuf.data()))
                        : (ctx->remotePath + "/" + std::string(nameBuf.data()));

                    if ((attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) &&
                        LIBSSH2_SFTP_S_ISLNK(attrs.permissions)) {
                        LIBSSH2_SFTP_ATTRIBUTES targetAttrs{};
                        if (vol->StatLocked(childRemote, targetAttrs) == 0)
                            attrs = targetAttrs;
                    }

                    if (!pushEntry(wideBuf.data(), childRemote, attrs))
                        break;
                    continue;
                }
                if (rc == 0)
                    break;
                if (rc == LIBSSH2_ERROR_EAGAIN) {
                    if (GetTickCount64() - start >= kSftpOpTimeoutMs) {
                        dirResult = winfsp::kStatusIoDeviceError;
                        break;
                    }
                    WaitForSshIo(vol->cs.get(), 25);
                    continue;
                }
                dirResult = SftpErrorToNtStatus(rc, vol->cs->sftpsession.get());
                break;
            }
            vol->RunIntLocked([&]() { return dirHandle->close(); }, 3000);

            if (NT_SUCCESS(dirResult) && !isRoot) {
                LIBSSH2_SFTP_ATTRIBUTES dirAttrs{};
                dirAttrs.flags = LIBSSH2_SFTP_ATTR_PERMISSIONS;
                dirAttrs.permissions = LIBSSH2_SFTP_S_IFDIR | 0755;
                if (!sawDot)
                    pushEntry(L".", ctx->remotePath, dirAttrs);
                if (!sawDotDot)
                    pushEntry(L"..", SftpWinFspVolume::ParentRemotePath(ctx->remotePath, vol->remoteBase), dirAttrs);
            }
        }
        vol->api->FileSystemReleaseDirectoryBuffer(&ctx->dirBuffer);
    }

    if (!NT_SUCCESS(dirResult))
        return dirResult;

    vol->api->FileSystemReadDirectoryBuffer(&ctx->dirBuffer, marker, buffer, length, pBytesTransferred);
    return winfsp::kStatusSuccess;
}

VOID __cdecl FsDispatcherStopped(winfsp::FileSystem* fs, BOOLEAN normally)
{
    if (auto* vol = VolFromFs(fs)) {
        vol->dispatcherStopped.store(true, std::memory_order_release);
        if (!normally)
            SyncDriveTrayIcon();
    }
}

const winfsp::FileSystemInterface kSftpFsInterface = []() {
    winfsp::FileSystemInterface iface{};
    iface.GetVolumeInfo     = FsGetVolumeInfo;
    iface.SetVolumeLabel    = FsSetVolumeLabel;
    iface.GetSecurityByName = FsGetSecurityByName;
    iface.Create            = FsCreate;
    iface.Open              = FsOpen;
    iface.Overwrite         = FsOverwrite;
    iface.Cleanup           = FsCleanup;
    iface.Close             = FsClose;
    iface.Read              = FsRead;
    iface.Write             = FsWrite;
    iface.Flush             = FsFlush;
    iface.GetFileInfo       = FsGetFileInfo;
    iface.SetBasicInfo      = FsSetBasicInfo;
    iface.SetFileSize       = FsSetFileSize;
    iface.CanDelete         = FsCanDelete;
    iface.Rename            = FsRename;
    iface.GetSecurity       = FsGetSecurity;
    iface.SetSecurity       = FsSetSecurity;
    iface.ReadDirectory     = FsReadDirectory;
    iface.DispatcherStopped = FsDispatcherStopped;
    return iface;
}();

// ---------------------------------------------------------------------------
// Mounted drive registry & system tray icon
// ---------------------------------------------------------------------------
struct MountedDrive {
    std::string profile;
    std::wstring root;
    std::unique_ptr<SftpWinFspVolume> volume;
};

std::atomic_flag mountInProgress;
std::mutex mountedDrivesMutex;
std::vector<MountedDrive> mountedDrives;

void PruneDeadDrivesLocked()
{
    std::erase_if(mountedDrives, [](const MountedDrive& drive) {
        return !drive.volume ||
               drive.volume->dispatcherStopped.load(std::memory_order_acquire) ||
               GetDriveTypeW(drive.root.c_str()) == DRIVE_NO_ROOT_DIR;
    });
}

constexpr wchar_t kTrayClassName[] = L"SftpPlugDriveTrayWnd";
constexpr UINT kTrayIconId = 1;
constexpr UINT WM_TRAY_ICON = WM_APP + 0x41;
constexpr UINT WM_TRAY_SYNC = WM_APP + 0x42;
constexpr UINT_PTR kTrayPollTimerId = 0x5346;
constexpr UINT IDM_TRAY_DISCONNECT_BASE = 51000;
constexpr UINT IDM_TRAY_DISCONNECT_ALL = 51999;

struct MountedDriveSummary {
    std::string profile;
    std::wstring root;
};

std::mutex trayStateMutex;
HWND g_trayHwnd = nullptr;
DWORD g_trayThreadId = 0;
HICON g_trayIcon = nullptr;
UINT g_taskbarCreatedMsg = 0;
bool g_trayClassRegistered = false;
bool g_trayIconVisible = false;
bool g_inTrayMenu = false;

std::vector<MountedDriveSummary> SnapshotMountedDrives()
{
    std::vector<MountedDriveSummary> out;
    std::lock_guard<std::mutex> lock(mountedDrivesMutex);
    PruneDeadDrivesLocked();
    out.reserve(mountedDrives.size());
    for (const auto& d : mountedDrives)
        out.push_back({d.profile, d.root});
    return out;
}

void StopDrives(std::vector<MountedDrive>& toStop)
{
    for (auto& drive : toStop) {
        if (drive.volume)
            drive.volume->StopAndCleanup(true);
        drive.volume.reset();
    }
}

bool DisconnectSftpDriveByRoot(const std::wstring& root)
{
    if (root.empty())
        return false;
    std::vector<MountedDrive> toStop;
    {
        std::lock_guard<std::mutex> lock(mountedDrivesMutex);
        PruneDeadDrivesLocked();
        for (auto it = mountedDrives.begin(); it != mountedDrives.end();) {
            if (_wcsicmp(it->root.c_str(), root.c_str()) == 0) {
                toStop.push_back(std::move(*it));
                it = mountedDrives.erase(it);
            } else {
                ++it;
            }
        }
    }
    StopDrives(toStop);
    for (const auto& drive : toStop) {
        if (LogProc && !drive.profile.empty()) {
            const std::string logLine = "DISCONNECT \\" + drive.profile;
            LogProc(PluginNumber, MSGTYPE_DISCONNECT, logLine.c_str());
        }
    }
    SyncDriveTrayIcon();
    return !toStop.empty();
}

HICON LoadTrayDriveIcon()
{
    SHSTOCKICONINFO sii{};
    sii.cbSize = sizeof(sii);
    if (SUCCEEDED(SHGetStockIconInfo(SIID_DRIVENET, SHGSI_ICON | SHGSI_SMALLICON, &sii)) && sii.hIcon)
        return sii.hIcon;
    if (hinst) {
        HICON h = static_cast<HICON>(LoadImageW(
            hinst, MAKEINTRESOURCEW(IDI_ICON1SMALL), IMAGE_ICON,
            GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR));
        if (h)
            return h;
    }
    return CopyIcon(LoadIconW(nullptr, MAKEINTRESOURCEW(32512)));
}

void RemoveTrayIconLocked(HWND hWnd)
{
    if (g_trayIconVisible && hWnd) {
        NOTIFYICONDATAW nid{};
        nid.cbSize = sizeof(nid);
        nid.hWnd = hWnd;
        nid.uID = kTrayIconId;
        Shell_NotifyIconW(NIM_DELETE, &nid);
        g_trayIconVisible = false;
    }
}

void UpdateTrayIconOnOwnerThread();

void ShowTrayMenu(HWND hWnd)
{
    const auto drives = SnapshotMountedDrives();
    if (drives.empty()) {
        UpdateTrayIconOnOwnerThread();
        return;
    }
    HMENU menu = CreatePopupMenu();
    if (!menu)
        return;

    const std::wstring discWord = unicode_util::utf8_to_utf16(
        LngStrU8(IDS_DLG_DRIVE_DISCONNECT, "Disconnect").c_str()).c_str();
    const std::wstring discAllWord = unicode_util::utf8_to_utf16(
        LngStrU8(IDS_DRIVE_TRAY_DISCONNECT_ALL, "Disconnect all").c_str()).c_str();

    const size_t maxItems = (std::min)(drives.size(), static_cast<size_t>(64));
    for (size_t i = 0; i < maxItems; ++i) {
        std::wstring label = discWord + L" ";
        if (!drives[i].root.empty()) {
            label.push_back(drives[i].root[0]);
            label.push_back(L':');
        }
        if (!drives[i].profile.empty())
            label += L" (" + AnsiToWide(drives[i].profile) + L")";
        AppendMenuW(menu, MF_STRING, IDM_TRAY_DISCONNECT_BASE + static_cast<UINT>(i), label.c_str());
    }
    if (maxItems > 1) {
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(menu, MF_STRING, IDM_TRAY_DISCONNECT_ALL, discAllWord.c_str());
    }

    POINT pt{};
    GetCursorPos(&pt);
    SetForegroundWindow(hWnd);
    g_inTrayMenu = true;
    const UINT cmd = TrackPopupMenuEx(
        menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY, pt.x, pt.y, hWnd, nullptr);
    g_inTrayMenu = false;
    PostMessageW(hWnd, WM_NULL, 0, 0);
    DestroyMenu(menu);

    if (cmd == IDM_TRAY_DISCONNECT_ALL) {
        DisconnectAllSftpDrives();
    } else if (cmd >= IDM_TRAY_DISCONNECT_BASE && cmd < IDM_TRAY_DISCONNECT_BASE + maxItems) {
        DisconnectSftpDriveByRoot(drives[cmd - IDM_TRAY_DISCONNECT_BASE].root);
    }
}

LRESULT CALLBACK DriveTrayWndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    if (g_taskbarCreatedMsg != 0 && msg == g_taskbarCreatedMsg) {
        g_trayIconVisible = false;
        UpdateTrayIconOnOwnerThread();
        return 0;
    }
    switch (msg) {
    case WM_TRAY_SYNC:
    case WM_TIMER:
        if (msg == WM_TRAY_SYNC || wParam == kTrayPollTimerId)
            UpdateTrayIconOnOwnerThread();
        return 0;
    case WM_TRAY_ICON: {
        const UINT ev = LOWORD(lParam);
        if (ev == WM_LBUTTONUP || ev == WM_RBUTTONUP || ev == WM_CONTEXTMENU)
            ShowTrayMenu(hWnd);
        return 0;
    }
    case WM_CLOSE:
        if (SnapshotMountedDrives().empty())
            DestroyWindow(hWnd);
        return 0;
    case WM_NCDESTROY: {
        std::lock_guard<std::mutex> lock(trayStateMutex);
        if (g_trayHwnd == hWnd) {
            g_trayHwnd = nullptr;
            g_trayThreadId = 0;
            g_trayIconVisible = false;
        }
        if (g_trayIcon) {
            DestroyIcon(g_trayIcon);
            g_trayIcon = nullptr;
        }
        return 0;
    }
    default:
        return DefWindowProcW(hWnd, msg, wParam, lParam);
    }
}

bool EnsureTrayWindowOnCurrentThread()
{
    std::lock_guard<std::mutex> lock(trayStateMutex);
    if (g_trayHwnd && IsWindow(g_trayHwnd))
        return true;
    if (!g_trayClassRegistered) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = DriveTrayWndProc;
        wc.hInstance = hinst;
        wc.lpszClassName = kTrayClassName;
        if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS)
            return false;
        g_trayClassRegistered = true;
    }
    if (g_taskbarCreatedMsg == 0)
        g_taskbarCreatedMsg = RegisterWindowMessageW(L"TaskbarCreated");
    if (!g_trayIcon)
        g_trayIcon = LoadTrayDriveIcon();

    HWND wnd = CreateWindowExW(
        0, kTrayClassName, L"SFTP Drive Tray", WS_POPUP,
        0, 0, 0, 0, nullptr, nullptr, hinst, nullptr);
    if (!wnd)
        return false;
    g_trayHwnd = wnd;
    g_trayThreadId = GetCurrentThreadId();
    g_trayIconVisible = false;
    return true;
}

void UpdateTrayIconOnOwnerThread()
{
    const auto drives = SnapshotMountedDrives();
    HWND hWnd = nullptr;
    HICON hIcon = nullptr;
    {
        std::lock_guard<std::mutex> lock(trayStateMutex);
        hWnd = g_trayHwnd;
        hIcon = g_trayIcon;
    }

    if (drives.empty()) {
        if (hWnd && IsWindow(hWnd)) {
            RemoveTrayIconLocked(hWnd);
            KillTimer(hWnd, kTrayPollTimerId);
            if (g_inTrayMenu)
                PostMessageW(hWnd, WM_CLOSE, 0, 0);
            else
                DestroyWindow(hWnd);
        }
        return;
    }

    if (!hWnd || !IsWindow(hWnd)) {
        if (!EnsureTrayWindowOnCurrentThread())
            return;
        std::lock_guard<std::mutex> lock(trayStateMutex);
        hWnd = g_trayHwnd;
        hIcon = g_trayIcon;
    }

    std::wstring tip = unicode_util::utf8_to_utf16(
        LngStrU8(IDS_DRIVE_TRAY_TIP, "SFTP drive").c_str()).c_str();
    tip += L": ";
    if (drives.size() == 1) {
        if (!drives[0].root.empty()) {
            tip.push_back(drives[0].root[0]);
            tip.push_back(L':');
        }
        if (!drives[0].profile.empty())
            tip += L" (" + AnsiToWide(drives[0].profile) + L")";
    } else {
        for (size_t i = 0; i < drives.size(); ++i) {
            if (i > 0)
                tip += L", ";
            if (!drives[i].root.empty()) {
                tip.push_back(drives[i].root[0]);
                tip.push_back(L':');
            }
        }
    }

    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = hWnd;
    nid.uID = kTrayIconId;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY_ICON;
    nid.hIcon = hIcon;
    wcsncpy_s(nid.szTip, tip.c_str(), _TRUNCATE);

    if (g_trayIconVisible) {
        if (!Shell_NotifyIconW(NIM_MODIFY, &nid))
            g_trayIconVisible = Shell_NotifyIconW(NIM_ADD, &nid) != FALSE;
    } else {
        g_trayIconVisible = Shell_NotifyIconW(NIM_ADD, &nid) != FALSE;
    }
    SetTimer(hWnd, kTrayPollTimerId, 3000, nullptr);
}

void SyncDriveTrayIcon(HWND ownerHint)
{
    HWND existing = nullptr;
    DWORD trayTid = 0;
    {
        std::lock_guard<std::mutex> lock(trayStateMutex);
        existing = g_trayHwnd;
        trayTid = g_trayThreadId;
    }
    if (existing && IsWindow(existing)) {
        if (GetCurrentThreadId() == trayTid)
            UpdateTrayIconOnOwnerThread();
        else
            PostMessageW(existing, WM_TRAY_SYNC, 0, 0);
        return;
    }
    if (SnapshotMountedDrives().empty())
        return;
    if (ownerHint && IsWindow(ownerHint) &&
        GetWindowThreadProcessId(ownerHint, nullptr) == GetCurrentThreadId()) {
        UpdateTrayIconOnOwnerThread();
    }
}

} // namespace

DriveDependencyStatus GetSftpDriveDependencyStatus()
{
    DriveDependencyStatus status{};
    status.winfspInstalled = !FindWinFspDll().empty();
    return status;
}

std::wstring MountSftpDrive(HWND owner, LPCSTR profile, LPCSTR iniFile)
{
    if (!profile || !profile[0] || !iniFile || !iniFile[0])
        return MountError(owner, IDS_DRIVE_INVALID_PROFILE);

    const auto flag = [&](LPCSTR name) { return GetPrivateProfileIntA(profile, name, 0, iniFile) != 0; };
    if (flag("transfermode") || flag("scponly") || flag("shelltransferforce"))
        return MountError(owner, IDS_DRIVE_UNSUPPORTED);

    // Progress callbacks can process messages while a mount is starting.
    if (mountInProgress.test_and_set())
        return {};
    struct MountGuard {
        ~MountGuard() { mountInProgress.clear(); }
    } guard;

    const wchar_t requestedLetter = ReadProfileDriveLetter(profile, iniFile);
    {
        std::wstring existingRoot;
        {
            std::lock_guard<std::mutex> lock(mountedDrivesMutex);
            PruneDeadDrivesLocked();
            for (const auto& drive : mountedDrives) {
                if (_stricmp(drive.profile.c_str(), profile) == 0 &&
                    (!requestedLetter || drive.root[0] == requestedLetter)) {
                    existingRoot = drive.root;
                    break;
                }
            }
        }
        if (!existingRoot.empty()) {
            SyncDriveTrayIcon(owner);
            return existingRoot;
        }
    }

    const winfsp::Api* api = LoadWinFspApi();
    if (!api)
        return MountError(owner, IDS_DRIVE_DEPENDENCIES);

    const DWORD occupied = GetLogicalDrives();
    wchar_t letter = requestedLetter;
    if (requestedLetter) {
        if (occupied & (1u << (requestedLetter - L'A')))
            return MountError(owner, IDS_DRIVE_LETTER_IN_USE, requestedLetter);
    } else {
        letter = LastSftpDriveLetter;
        while (letter >= FirstSftpDriveLetter && (occupied & (1u << (letter - L'A'))))
            --letter;
        if (letter < FirstSftpDriveLetter)
            return MountError(owner, IDS_DRIVE_NO_LETTER);
    }

    // Connect using the plugin's full libssh2 stack (OpenSSH/PPK keys, Pageant,
    // TC Password Manager, Proxy, Jump Host, custom SFTP command, codepages).
    pConnectSettings rawCs = SftpConnectToServer(profile, iniFile, nullptr);
    if (!rawCs)
        return {};
    StopSshKeepAlive(rawCs);
    rawCs->ssh_keepalive_runtime = false;
    std::unique_ptr<tConnectSettings> cs(rawCs);
    if (!cs->sftpsession) {
        SftpCloseConnection(cs.get());
        return MountError(owner, IDS_DRIVE_UNSUPPORTED);
    }

    // Switch to quiet feedback for background WinFsp worker threads.
    cs->feedback = std::make_unique<SilentDriveFeedback>();

    auto vol = std::make_unique<SftpWinFspVolume>();
    vol->api = api;
    vol->cs = std::move(cs);
    vol->profile = profile;
    vol->volumeLabel = AnsiToWide(profile);
    if (vol->volumeLabel.empty())
        vol->volumeLabel = L"SFTP";
    vol->mountFileTime = NowFileTime();
    vol->fileMode = vol->cs->filemod ? vol->cs->filemod : 0644;
    vol->dirMode = vol->cs->dirmod ? vol->cs->dirmod : 0755;
    if (!BuildOwnerFullAccessSd(vol->sd))
        return MountError(owner, IDS_DRIVE_START_FAILED);

    // Resolve remote root path (configured subpath or SFTP home via realpath(".")).
    if (vol->cs->lastactivepath[0] != 0) {
        std::array<char, wdirtypemax * 2> baseBuf{};
        CopyStringW2A(vol->cs.get(), vol->cs->lastactivepath, baseBuf.data(), baseBuf.size() - 1);
        vol->remoteBase = baseBuf.data();
        std::replace(vol->remoteBase.begin(), vol->remoteBase.end(), '\\', '/');
        if (vol->remoteBase.empty() || vol->remoteBase.front() != '/')
            vol->remoteBase.insert(vol->remoteBase.begin(), '/');
    } else {
        std::array<char, 4096> rp{};
        const int rpRc = vol->RunIntLocked([&]() {
            return vol->cs->sftpsession->realpath(".", rp.data(), static_cast<unsigned>(rp.size() - 1));
        }, 10000);
        if (rpRc > 0 && rp[0] != '\0') {
            vol->remoteBase.assign(rp.data(), static_cast<size_t>(rpRc));
            std::replace(vol->remoteBase.begin(), vol->remoteBase.end(), '\\', '/');
        } else {
            vol->remoteBase = "/";
        }
    }
    while (vol->remoteBase.size() > 1 && vol->remoteBase.back() == '/')
        vol->remoteBase.pop_back();

    // Verify remoteBase exists (or fall back to "/" if realpath returned a non-statable string).
    {
        LIBSSH2_SFTP_ATTRIBUTES rootAttrs{};
        if (vol->StatLocked(vol->remoteBase, rootAttrs) != 0 && vol->remoteBase != "/") {
            LIBSSH2_SFTP_ATTRIBUTES slashAttrs{};
            if (vol->StatLocked("/", slashAttrs) == 0)
                vol->remoteBase = "/";
        }
    }

    const std::wstring drive = std::wstring(1, letter) + L":";
    const std::wstring root = drive + L"\\";
    vol->root = root;

    winfsp::VolumeParams params{};
    params.Version = 0; // Compatible with WinFsp 1.x and 2.x
    params.SectorSize = static_cast<UINT16>(kAllocationUnit);
    params.SectorsPerAllocationUnit = 1;
    params.MaxComponentLength = 255;
    params.VolumeCreationTime = vol->mountFileTime;
    params.VolumeSerialNumber = static_cast<UINT32>(HashPath64(profile) & 0xFFFFFFFFULL);
    params.FileInfoTimeout = 1000;
    params.CaseSensitiveSearch = 1;
    params.CasePreservedNames = 1;
    params.UnicodeOnDisk = 1;
    params.PersistentAcls = 1;
    params.PostCleanupWhenModifiedOnly = 0;
    params.PassQueryDirectoryPattern = 0;
    params.FlushAndPurgeOnCleanup = 1;
    params.UmFileContextIsUserContext2 = 1;
    wcsncpy_s(params.FileSystemName, L"SFTP", _TRUNCATE);

    std::wstring devName(winfsp::kDiskDeviceName);
    winfsp::NTSTATUS st = api->FileSystemCreate(devName.data(), &params, &kSftpFsInterface, &vol->fs);
    if (!NT_SUCCESS(st) || !vol->fs) {
        return MountError(owner, IDS_DRIVE_START_FAILED, 0,
                          std::format(L"WinFsp FileSystemCreate failed (0x{:08X}).", static_cast<unsigned>(st)));
    }
    vol->fs->UserContext = vol.get();
    api->FileSystemSetOperationGuardStrategy(vol->fs, winfsp::kGuardCoarse);

    std::wstring mountPoint = drive;
    st = api->FileSystemSetMountPoint(vol->fs, mountPoint.data());
    if (!NT_SUCCESS(st)) {
        return MountError(owner, IDS_DRIVE_START_FAILED, letter,
                          std::format(L"WinFsp SetMountPoint failed (0x{:08X}).", static_cast<unsigned>(st)));
    }

    st = api->FileSystemStartDispatcher(vol->fs, 0);
    if (!NT_SUCCESS(st)) {
        return MountError(owner, IDS_DRIVE_START_FAILED, letter,
                          std::format(L"WinFsp StartDispatcher failed (0x{:08X}).", static_cast<unsigned>(st)));
    }

    {
        std::lock_guard<std::mutex> lock(mountedDrivesMutex);
        mountedDrives.push_back({profile, root, std::move(vol)});
    }
    SyncDriveTrayIcon(owner);
    return root;
}

std::wstring GetMountedSftpDrive(LPCSTR profile)
{
    if (!profile || !profile[0])
        return {};
    std::lock_guard<std::mutex> lock(mountedDrivesMutex);
    PruneDeadDrivesLocked();
    for (const auto& drive : mountedDrives) {
        if (_stricmp(drive.profile.c_str(), profile) == 0)
            return drive.root;
    }
    return {};
}

bool DisconnectSftpDrive(LPCSTR profile)
{
    if (!profile || !profile[0])
        return false;
    std::vector<MountedDrive> toStop;
    {
        std::lock_guard<std::mutex> lock(mountedDrivesMutex);
        PruneDeadDrivesLocked();
        for (auto it = mountedDrives.begin(); it != mountedDrives.end();) {
            if (_stricmp(it->profile.c_str(), profile) == 0) {
                toStop.push_back(std::move(*it));
                it = mountedDrives.erase(it);
            } else {
                ++it;
            }
        }
    }
    StopDrives(toStop);
    SyncDriveTrayIcon();
    return !toStop.empty();
}

bool DisconnectAllSftpDrives()
{
    std::vector<MountedDrive> toStop;
    {
        std::lock_guard<std::mutex> lock(mountedDrivesMutex);
        PruneDeadDrivesLocked();
        toStop.swap(mountedDrives);
    }
    StopDrives(toStop);
    for (const auto& drive : toStop) {
        if (LogProc && !drive.profile.empty()) {
            const std::string logLine = "DISCONNECT \\" + drive.profile;
            LogProc(PluginNumber, MSGTYPE_DISCONNECT, logLine.c_str());
        }
    }
    SyncDriveTrayIcon();
    return !toStop.empty();
}

void ShutdownSftpDrivesForUnload() noexcept
{
    // Safe under DllMain(DLL_PROCESS_DETACH, lpReserved == nullptr): avoid thread joins & Shell RPC.
    try {
        std::vector<MountedDrive> toStop;
        {
            std::lock_guard<std::mutex> lock(mountedDrivesMutex);
            toStop.swap(mountedDrives);
        }
        for (auto& drive : toStop) {
            if (drive.volume) {
                drive.volume->StopAndCleanup(false);
                // Intentionally release without calling FspFileSystemStopDispatcher under loader lock.
                (void)drive.volume.release();
            }
        }
        HWND hWnd = nullptr;
        DWORD tid = 0;
        bool registered = false;
        {
            std::lock_guard<std::mutex> lock(trayStateMutex);
            hWnd = g_trayHwnd;
            tid = g_trayThreadId;
            registered = g_trayClassRegistered;
        }
        if (hWnd && IsWindow(hWnd) && tid == GetCurrentThreadId())
            DestroyWindow(hWnd);
        if (registered && hinst) {
            UnregisterClassW(kTrayClassName, hinst);
            std::lock_guard<std::mutex> lock(trayStateMutex);
            g_trayClassRegistered = false;
        }
    } catch (...) {
    }
}
