#include <winsock2.h>
#include <windows.h>
#include <stdlib.h>
#include <array>
#include <memory>
#include <string>
#include <string_view>
#include <algorithm>
#include <cstdint>
#include "fsplugin.h"
#include "CoreUtils.h"
#include "res/resource.h"
#include "SftpClient.h"
#include "SftpInternal.h"
#include "ServerRegistry.h"
#include "UnicodeHelpers.h"
#include "PluginEntryPoints.h"
#include "DllExceptionBarrier.h"
#include "LanPairSession.h"
#include "PluginEntryPointsInternal.h"
#include "PhpAgentClient.h"
#include "DriveMount.h"


int WINAPI FsExecuteFileW(HWND MainWin, LPWSTR RemoteName, LPCWSTR Verb)
{
    sftp::DllExceptionBarrier _barrier;
    return sftp::dll_invoke(_barrier, FS_EXEC_ERROR, [&]() -> int {
        std::array<char, wdirtypemax> remoteserver{};
        std::array<WCHAR, wdirtypemax> remotedir{};
        if (_wcsicmp(Verb, L"open") == 0) {   // follow symlink
            if (is_full_name(RemoteName)) {
                pConnectSettings serverid = GetServerIdAndRelativePathFromPathW(RemoteName, remotedir.data(), remotedir.size() - 1);
                if (!serverid)
                    return FS_EXEC_YOURSELF;
            
                if (!SftpLinkFolderTargetW(serverid, remotedir.data(), wdirtypemax - 1)) {
                    // Check if this is a tilde home shortcut — never let TC download it.
                    std::wstring_view rv(remotedir.data());
                    while (!rv.empty() && (rv.front() == L'\\' || rv.front() == L'/'))
                        rv.remove_prefix(1);
                    if (rv == L"~") {
                        // Shell was stale (e.g. after PHP→SCP session switch). Reconnect once and retry.
                        auto savedFeedback = std::move(serverid->feedback);
                        SftpCloseConnection(serverid);
                        serverid->feedback = std::move(savedFeedback);
                        Sleep(500);
                        if (SftpConnect(serverid) == SFTP_OK &&
                            SftpLinkFolderTargetW(serverid, remotedir.data(), wdirtypemax - 1)) {
                            // fall through to success path below
                        } else {
                            return FS_EXEC_ERROR;  // fail hard — never download "~" as a file
                        }
                    } else {
                        return FS_EXEC_YOURSELF;
                    }
                }
            
                // now build the target name: server name followed by new path
                LPWSTR p = cut_srv_name(RemoteName);
                if (!p)
                    return FS_EXEC_ERROR;
                // Ensure the target path is reachable.
                if (wcslen(RemoteName) + wcslen(remotedir.data()) >= wdirtypemax)
                    return FS_EXEC_ERROR;
                wcslcat(RemoteName, remotedir.data(), wdirtypemax);
                ReplaceSlashByBackslashW(RemoteName);
                return FS_EXEC_SYMLINK;
            }
            if (_wcsicmp(RemoteName + 1, s_f7newconnectionW.data()) != 0) {
                LPWSTR p = RemoteName + wcslen(RemoteName);
                if (p - RemoteName >= wdirtypemax - 1) return FS_EXEC_ERROR;
                const int pmaxlen = wdirtypemax - static_cast<int>(p - RemoteName);
                walcopy(remoteserver.data(), RemoteName + 1, remoteserver.size() - 1);
                if (_stricmp(remoteserver.data(), s_quickconnect) != 0 &&
                    GetPrivateProfileIntA(remoteserver.data(), "mountasdrive", 0, inifilename)) {
                    const std::wstring root = MountSftpDrive(MainWin, remoteserver.data(), inifilename);
                    if (root.empty())
                        return FS_EXEC_OK;
                    (void)wcslcpy(RemoteName, root.c_str(), wdirtypemax);
                    return FS_EXEC_SYMLINK;
                }
                pConnectSettings serverid = static_cast<pConnectSettings>(GetServerIdFromName(remoteserver.data(), GetCurrentThreadId()));
                if (serverid) {
                    SftpGetLastActivePathW(serverid, p, pmaxlen);
                } else {
                    // Quick connect: connect here, otherwise the selected subpath cannot be applied.
                    walcopy(remoteserver.data(), RemoteName + 1, remoteserver.size() - 1);
                    if (_stricmp(remoteserver.data(), s_quickconnect) == 0) {
                        serverid = SftpConnectToServer(remoteserver.data(), inifilename, nullptr);
                        if (!serverid)
                            return FS_EXEC_OK; // cancelled or save-only from quick dialog
                        SetServerIdForName(remoteserver.data(), static_cast<SERVERID>(serverid));
                        SftpGetLastActivePathW(serverid, p, pmaxlen);
                    } else {
                        SftpGetServerBasePathW(RemoteName + 1, p, pmaxlen, inifilename);
                    }
                }
                if (p[0] == 0)
                    wcslcat(RemoteName, L"/", wdirtypemax-1);
                ReplaceSlashByBackslashW(RemoteName);
                return FS_EXEC_SYMLINK;
            }
            // Open quick/new-connection dialog directly from the helper entry.
            pConnectSettings serveridQuick = SftpConnectToServer(s_quickconnect, inifilename, nullptr);
            LoadServersFromIniW(inifilenameW, s_quickconnect);
            if (!serveridQuick)
                return FS_EXEC_YOURSELF;
            SetServerIdForName(s_quickconnect, static_cast<SERVERID>(serveridQuick));
            const std::wstring target = L"\\" + std::wstring(s_quickconnectW.data());
            const size_t used = target.size();
            if (used + 2 < wdirtypemax) {
                wcslcpy(RemoteName, target.c_str(), wdirtypemax - 1);
                SftpGetLastActivePathW(serveridQuick, RemoteName + used,
                                       static_cast<int>(wdirtypemax - used - 1));
                if (RemoteName[used] == 0)
                    wcslcat(RemoteName, L"/", wdirtypemax - 1);
                ReplaceSlashByBackslashW(RemoteName);
                return FS_EXEC_SYMLINK;
            }
            return FS_EXEC_OK;
        }
        if (_wcsicmp(Verb, L"properties") == 0) {
            if (RemoteName[1] && wcschr(RemoteName+1, L'\\') == 0) {
                walcopy(remoteserver.data(), RemoteName+1, remoteserver.size() - 1);
                if (_stricmp(remoteserver.data(), s_f7newconnection) != 0 && _stricmp(remoteserver.data(), s_quickconnect) != 0) {
                    if (SftpConfigureServer(remoteserver.data(), inifilename)) {
                        LoadServersFromIniW(inifilenameW, s_quickconnect);
                        if (MainWin) PostMessage(MainWin, WM_USER + 51, 540, 0);

                        // ZERWANIE "ZATRUTEJ SESJI":                        // Total Commander nie rozłącza aktywnej sesji przy edycji jej właściwości (Alt+Enter).
                        // Wymuszamy rozłączenie, aby wtyczka natychmiast zbudowała nowe połączenie
                        // z nowymi ustawieniami (np. przełączając między SFTP a PHP Agentem).
                        std::array<char, wdirtypemax> disconnPath{};
                        strlcpy(disconnPath.data(), "\\", disconnPath.size() - 1);
                        strlcat(disconnPath.data(), remoteserver.data(), disconnPath.size() - 1);
                        FsDisconnect(disconnPath.data());
                    }
                }
            } else {
                std::array<WCHAR, wdirtypemax> remotenameW{};
                pConnectSettings serverid = GetServerIdAndRelativePathFromPathW(RemoteName, remotenameW.data(), remotenameW.size() - 1);
                if (serverid)
                    SftpShowPropertiesW(serverid, remotenameW.data());
                else
                    return FS_EXEC_ERROR;
            }
            return FS_EXEC_OK;
        }
        if (_wcsnicmp(Verb, L"chmod ", 6) == 0) {
            if (RemoteName[1] && wcschr(RemoteName+1, '\\') != 0) {
                pConnectSettings serverid = GetServerIdAndRelativePathFromPathW(RemoteName, remotedir.data(), remotedir.size() - 1);
                if (serverid && SftpChmodW(serverid, remotedir.data(), Verb+6))
                    return FS_EXEC_OK;
            }
            return FS_EXEC_ERROR;
        }
        if (_wcsnicmp(Verb, L"quote ", 6) == 0) {
            if (wcsncmp(Verb+6, L"cd ", 3) == 0) {
                // first get the start path within the plugin
                pConnectSettings serverid = GetServerIdAndRelativePathFromPathW(RemoteName, remotedir.data(), remotedir.size() - 1);
                if (!serverid)
                    return FS_EXEC_ERROR;
                if (Verb[9] != '\\' && Verb[9] != '/') {     // relative path?
                    wcslcatbackslash(remotedir.data(), remotedir.size() - 1);
                    if (wcslen(remotedir.data()) + wcslen(Verb + 9) >= remotedir.size())
                        return FS_EXEC_ERROR;
                    wcslcat(remotedir.data(), Verb+9, remotedir.size());
                } else
                    wcslcpy(remotedir.data(), Verb+9, remotedir.size() - 1);
                ReplaceSlashByBackslashW(remotedir.data());

                LPWSTR p = cut_srv_name(RemoteName);
                if (!p)
                    return FS_EXEC_ERROR;
                // Ensure the target path is reachable.
                if (wcslen(RemoteName) + wcslen(remotedir.data()) >= wdirtypemax)
                    return FS_EXEC_ERROR;
                wcslcat(RemoteName, remotedir.data(), wdirtypemax);
                ReplaceSlashByBackslashW(RemoteName);
                return FS_EXEC_SYMLINK;
            } else {
                if (is_full_name(RemoteName)) {
                    std::array<WCHAR, wdirtypemax> quoteRemotedir{};
                    pConnectSettings serverid = GetServerIdAndRelativePathFromPathW(RemoteName, quoteRemotedir.data(), quoteRemotedir.size() - 1);
                    if (serverid && !IsLanPairTransport(serverid) && !IsPhpAgentTransport(serverid) &&
                        !IsSessionAlive(serverid)) {
                        ShowStatusId(IDS_LOG_RECONNECT, nullptr, true);
                        auto savedFeedback = std::move(serverid->feedback);
                        SftpCloseConnection(serverid);
                        serverid->feedback = std::move(savedFeedback);
                        Sleep(RECONNECT_SLEEP_MS);
                        if (SftpConnect(serverid) != SFTP_OK)
                            return FS_EXEC_ERROR;
                    }
                    if (serverid && SftpQuoteCommand2W(serverid, quoteRemotedir.data(), Verb+6, nullptr, 0) == 0)
                        return FS_EXEC_OK;
                }
            }
            return FS_EXEC_ERROR;
        }
        if (_wcsnicmp(Verb, L"mode ", 5) == 0) {   // Binary/Text/Auto
            SftpSetTransferModeW(Verb+5);
            return FS_EXEC_OK;
        }
        return FS_EXEC_ERROR;
    });
}

int WINAPI FsExecuteFile(HWND MainWin, LPSTR RemoteName, LPCSTR Verb)
{
    sftp::DllExceptionBarrier _barrier;
    return sftp::dll_invoke(_barrier, FS_EXEC_ERROR, [&]() -> int {
        std::array<WCHAR, wdirtypemax> remoteNameW{};
        std::array<WCHAR, wdirtypemax> verbW{};
        int ret = FsExecuteFileW(MainWin, awlcopy(remoteNameW.data(), RemoteName, remoteNameW.size() - 1), awlcopy(verbW.data(), Verb, verbW.size() - 1));
        if (ret == FS_EXEC_SYMLINK)
            walcopy(RemoteName, remoteNameW.data(), MAX_PATH-1);
        return ret;
    });
}

static bool CopyMoveEncryptedPassword(LPCSTR OldName, LPSTR NewName, bool Move)
{
    if (!CryptProc)
        return false;
    int mode = Move ? FS_CRYPT_MOVE_PASSWORD : FS_CRYPT_COPY_PASSWORD;
    int rc = CryptProc(PluginNumber, CryptoNumber, mode, OldName, NewName, 0);
    return (rc == FS_FILE_OK) ? true : false;
}

int WINAPI FsRenMovFileW(LPCWSTR OldName, LPCWSTR NewName, BOOL Move, BOOL OverWrite, RemoteInfoStruct * ri)
{
    sftp::DllExceptionBarrier _barrier;
    return sftp::dll_invoke(_barrier, FS_FILE_WRITEERROR, [&]() -> int {
        // Use std::wstring instead of std::array<WCHAR, wdirtypemax>
        std::wstring olddir(wdirtypemax, L'\0');
        std::wstring newdir(wdirtypemax, L'\0');

        // Rename or copy a server?
        LPCWSTR p1 = wcschr(OldName + 1, L'\\');
        LPCWSTR p2 = wcschr(NewName + 1, L'\\');
        if (p1 == nullptr && p2 == nullptr) {
            // Use std::string instead of std::array<char, MAX_PATH>
            std::string oldNameA(MAX_PATH, '\0');
            std::string newNameA(MAX_PATH, '\0');
            walcopy(oldNameA.data(), OldName + 1, oldNameA.size() - 1);
            walcopy(newNameA.data(), NewName + 1, newNameA.size() - 1);
            oldNameA.resize(strlen(oldNameA.data()));
            newNameA.resize(strlen(newNameA.data()));
            int rc = CopyMoveServerInIniW(oldNameA.data(), newNameA.data(), !!Move, !!OverWrite, inifilenameW);
            if (rc == FS_FILE_OK) {
                CopyMoveEncryptedPassword(oldNameA.data(), newNameA.data(), !!Move);
                LoadServersFromIniW(inifilenameW, s_quickconnect);
                HWND hTcMain = FindWindowA("TTOTAL_CMD", nullptr);
                if (hTcMain) PostMessage(hTcMain, WM_USER + 51, 540, 0);
                return FS_FILE_OK;
            }
            if (rc == FS_FILE_EXISTS)
                return FS_FILE_EXISTS;
            return FS_FILE_NOTFOUND;
        }

        pConnectSettings serverid1 = GetServerIdAndRelativePathFromPathW(OldName, olddir.data(), olddir.size() - 1);
        pConnectSettings serverid2 = GetServerIdAndRelativePathFromPathW(NewName, newdir.data(), newdir.size() - 1);
        olddir.resize(wcslen(olddir.data()));
        newdir.resize(wcslen(newdir.data()));

        if (!serverid1 || !serverid2)
            return FS_FILE_NOTFOUND;

        ResetLastPercent(serverid1);

        bool isdir = (ri->Attr & FILE_ATTRIBUTE_DIRECTORY) ? true : false;

        // SFTP has rename but no portable copy operation. Relay file copies
        // through a temporary local file, including copies between sessions.
        if (serverid1 != serverid2 || (!Move && !serverid1->scponly)) {
            if (isdir || IsLanPairTransport(serverid1) || IsLanPairTransport(serverid2))
                return FS_FILE_NOTSUPPORTED;
            std::wstring oldPath(olddir), newPath(newdir);
            std::replace(oldPath.begin(), oldPath.end(), L'\\', L'/');
            std::replace(newPath.begin(), newPath.end(), L'\\', L'/');
            if (oldPath == newPath && (serverid1 == serverid2 ||
                (serverid1->server == serverid2->server && serverid1->customport == serverid2->customport &&
                 serverid1->user == serverid2->user && serverid1->transfermode == serverid2->transfermode)))
                return FS_FILE_WRITEERROR;
            if (!OverWrite) {
                const int exists = SftpFileExistsW(serverid2, newdir.c_str());
                if (exists != 0) return exists > 0 ? FS_FILE_EXISTS : FS_FILE_WRITEERROR;
            }
            std::array<wchar_t, MAX_PATH> tempDir{}, tempFile{};
            const DWORD tempLen = GetTempPathW(static_cast<DWORD>(tempDir.size()), tempDir.data());
            if (!tempLen || tempLen >= tempDir.size() || !GetTempFileNameW(tempDir.data(), L"sft", 0, tempFile.data()))
                return FS_FILE_WRITEERROR;
            struct TempFile { LPCWSTR path; ~TempFile() { DeleteFileW(path); } } cleanup{tempFile.data()};
            const int getRc = SftpDownloadFileW(serverid1, olddir.c_str(), tempFile.data(), true, ri->Size64, &ri->LastWriteTime, false, true);
            if (getRc != SFTP_OK) return getRc == SFTP_ABORT ? FS_FILE_USERABORT : FS_FILE_READERROR;
            const int putRc = SftpUploadFileW(serverid2, tempFile.data(), newdir.c_str(), false, true, true);
            if (putRc != SFTP_OK) return putRc == SFTP_ABORT ? FS_FILE_USERABORT : FS_FILE_WRITEERROR;
            if (Move && SftpDeleteFileW(serverid1, olddir.c_str(), false) != SFTP_OK)
                return FS_FILE_WRITEERROR;
            return FS_FILE_OK;
        }

        // LAN Pair rename.
        if (IsLanPairTransport(serverid1)) {
            if (!Move) return FS_FILE_NOTSUPPORTED;
            if (!serverid1->lanSession || !serverid1->lanSession->isConnected()) return FS_FILE_WRITEERROR;
            const std::string oldUtf8 = LanRemotePathToUtf8(olddir.data());
            const std::string newUtf8 = LanRemotePathToUtf8(newdir.data());
            int result = FS_FILE_WRITEERROR;
            serverid1->lanSession->rename(oldUtf8, newUtf8, !!OverWrite, &result);
            return result;
        }

        int rc = SftpRenameMoveFileW(serverid1, olddir.data(), newdir.data(), !!Move, !!OverWrite, isdir);
        switch (rc) {
        case SFTP_OK:
            return FS_FILE_OK;
        case SFTP_EXISTS:
            return FS_FILE_EXISTS;
        default:
            return FS_FILE_WRITEERROR;
        }
    });
}

int WINAPI FsRenMovFile(LPCSTR OldName, LPCSTR NewName, BOOL Move, BOOL OverWrite, RemoteInfoStruct * ri)
{
    sftp::DllExceptionBarrier _barrier;
    return sftp::dll_invoke(_barrier, FS_FILE_WRITEERROR, [&]() -> int {
        std::array<WCHAR, wdirtypemax> oldNameW{};
        std::array<WCHAR, wdirtypemax> newNameW{};
        return FsRenMovFileW(awlcopy(oldNameW.data(), OldName, oldNameW.size() - 1), awlcopy(newNameW.data(), NewName, newNameW.size() - 1), Move, OverWrite, ri);
    });
}

static bool FileExistsT(LPCWSTR LocalName)
{
    WIN32_FIND_DATAW s;
    HANDLE findhandle = FindFirstFileT(LocalName, &s);
    if (!findhandle || findhandle == INVALID_HANDLE_VALUE)
        return false;
    FindClose(findhandle);
    return true;
}

// Sanitize the filename component of TC's local destination path in place
// (preserving string length): invalid Windows characters, trailing dot/space,
// and Windows reserved device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9).
void SanitizeLocalFileNameW(LPWSTR localPath) noexcept
{
    if (!localPath || !localPath[0])
        return;
    const std::wstring_view pathView(localPath);
    const size_t slashPos = pathView.find_last_of(L"\\/");
    if (slashPos == std::wstring_view::npos || slashPos + 1 >= pathView.size())
        return;
    wchar_t* const name = localPath + slashPos + 1;
    for (wchar_t* p = name; *p; ++p) {
        if (static_cast<unsigned>(*p) < 32u || wcschr(L"<>:\"|?*\\/", *p))
            *p = L'_';
    }
    const size_t len = wcslen(name);
    if (len > 0 && (name[len - 1] == L'.' || name[len - 1] == L' '))
        name[len - 1] = L'_';

    size_t baseLen = wcscspn(name, L".");
    while (baseLen > 0 && name[baseLen - 1] == L' ')
        --baseLen;
    const std::wstring_view base(name, baseLen);
    auto isDev = [&](const wchar_t* dev) {
        return base.size() == wcslen(dev) && _wcsnicmp(base.data(), dev, base.size()) == 0;
    };
    bool device = isDev(L"CON") || isDev(L"PRN") || isDev(L"AUX") || isDev(L"NUL") ||
                  isDev(L"CONIN$") || isDev(L"CONOUT$");
    if (!device && base.size() == 4 && base[3] >= L'1' && base[3] <= L'9')
        device = _wcsnicmp(base.data(), L"COM", 3) == 0 || _wcsnicmp(base.data(), L"LPT", 3) == 0;
    if (device && baseLen > 0)
        name[baseLen - 1] = L'_';
}

static int CreateHelpFileLocalW(LPCWSTR localName, bool overwrite)
{
    const DWORD disposition = overwrite ? CREATE_ALWAYS : CREATE_NEW;
    handle_util::FileHandle outFile(CreateFileT(
        localName,
        GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        disposition,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr));

    if (!outFile) {
        const DWORD gle = GetLastError();
        if (gle == ERROR_ALREADY_EXISTS || gle == ERROR_FILE_EXISTS)
            return FS_FILE_EXISTS;
        return FS_FILE_WRITEERROR;
    }

    std::array<char, 256> helpText{};
    LoadString(hinst, IDS_HELPTEXT, helpText.data(), static_cast<int>(helpText.size()));
    DWORD written = 0;
    const BOOL ok = WriteFile(outFile.get(), helpText.data(),
                              static_cast<DWORD>(strlen(helpText.data())), &written, nullptr);
    return ok ? FS_FILE_OK : FS_FILE_WRITEERROR;
}

int WINAPI FsGetFileW(LPCWSTR RemoteName, LPWSTR LocalName, int CopyFlags, RemoteInfoStruct * ri)
{
    sftp::DllExceptionBarrier _barrier;
    return sftp::dll_invoke(_barrier, FS_FILE_READERROR, [&]() -> int {
        const bool OverWrite = !!(CopyFlags & FS_COPYFLAGS_OVERWRITE);
        bool Resume = !!(CopyFlags & FS_COPYFLAGS_RESUME);
        const bool RequestedResume = Resume;
        const bool Move = !!(CopyFlags & FS_COPYFLAGS_MOVE);
        SFTP_LOG("ENTRY", "FsGetFileW start flags=0x%x overwrite=%d resume=%d move=%d shift=%d",
                 CopyFlags, OverWrite ? 1 : 0, Resume ? 1 : 0, Move ? 1 : 0,
                 (GetAsyncKeyState(VK_SHIFT) & 0x8000) ? 1 : 0);

        const std::wstring_view remoteView = RemoteName ? std::wstring_view(RemoteName) : std::wstring_view{};
        if (remoteView.size() < 3 || !LocalName || !ri)
            return FS_FILE_NOTFOUND;

        if (remoteView.substr(1) == std::wstring_view(s_f7newconnectionW.data())) {
            return CreateHelpFileLocalW(LocalName, OverWrite);
        }

        SanitizeLocalFileNameW(LocalName);

        std::wstring remotedir(wdirtypemax, L'\0');
        pConnectSettings serverid = GetServerIdAndRelativePathFromPathW(RemoteName, remotedir.data(), remotedir.size() - 1);
        if (serverid == nullptr)
            return HandleBatchDownloadError(RemoteName, LocalName, Move, RequestedResume,
                                            FS_FILE_READERROR, false);

        int startPct = 0;
        if (Resume && ri && ri->Size64 > 0) {
            HANDLE h = CreateFileT(LocalName, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   nullptr, OPEN_EXISTING, 0, nullptr);
            if (h != INVALID_HANDLE_VALUE) {
                LARGE_INTEGER li{};
                if (GetFileSizeEx(h, &li) && li.QuadPart > 0)
                    startPct = (int)std::clamp((li.QuadPart * 100LL) / ri->Size64, 0LL, 100LL);
                CloseHandle(h);
            }
        }

        serverid->lastpercent = startPct;

        int err = ProgressProcT(PluginNumber, RemoteName, LocalName, startPct);
        if (err)
            return FS_FILE_USERABORT;
        if (!OverWrite && !Resume && FileExistsT(LocalName)) {
            bool TextMode = (serverid->unixlinebreaks == 1) && SftpDetermineTransferModeW(RemoteName);
            if (TextMode)
                return FS_FILE_NOTSUPPORTED;
            return FS_FILE_EXISTSRESUMEALLOWED;
        }
        if (OverWrite && !serverid->scponly && !IsPhpAgentTransport(serverid) && !IsLanPairTransport(serverid)) {
            // SFTP mode opens LocalName via CREATE_NEW/OPEN_ALWAYS after remote open succeeds;
            // keep pre-existing file intact for SCP/Shell/PHP/LAN staged overwrites.
        }
        WIN32_FILE_ATTRIBUTE_DATA beforeData{};
        const bool existedBefore = GetFileAttributesExT(LocalName, &beforeData) != 0;
        auto wasTouched = [&]() -> bool {
            WIN32_FILE_ATTRIBUTE_DATA nowData{};
            if (!GetFileAttributesExT(LocalName, &nowData))
                return false;
            return !existedBefore ||
                   nowData.nFileSizeHigh != beforeData.nFileSizeHigh ||
                   nowData.nFileSizeLow != beforeData.nFileSizeLow ||
                   nowData.ftLastWriteTime.dwHighDateTime != beforeData.ftLastWriteTime.dwHighDateTime ||
                   nowData.ftLastWriteTime.dwLowDateTime != beforeData.ftLastWriteTime.dwLowDateTime;
        };
        if (OverWrite && !existedBefore) {
            // Nothing to remove.
        }

        // PHP Agent TAR batch download: queue single file instead of downloading individually.
        if (ri && !(ri->Attr & FILE_ATTRIBUTE_DIRECTORY) &&
            !Move && IsPhpAgentTransport(serverid) && serverid->php_tar &&
            TarDownloadSessionIsActive())
        {
            if (!TarDownloadSessionIsActive(serverid))
                TarDownloadSessionBegin(serverid);
            if (TarDownloadSessionQueue(serverid, LocalName, remotedir.data()))
                return FS_FILE_OK;
        }

        // PHP Agent TAR directory download.
        if (ri && (ri->Attr & FILE_ATTRIBUTE_DIRECTORY) &&
            !Move && IsPhpAgentTransport(serverid) && serverid->php_tar)
        {
            CreateDirectoryT(LocalName, nullptr);
            const int rc = PhpAgentDownloadDirAsTar(serverid, remotedir.data(), LocalName, OverWrite);
            if (rc == SFTP_OK)    return FS_FILE_OK;
            if (rc == SFTP_ABORT) return FS_FILE_USERABORT;
            // On any error fall through to TC-managed recursion.
            return FS_FILE_NOTSUPPORTED;
        }

        // LAN Pair download.
        if (IsLanPairTransport(serverid)) {
            if (!serverid->lanSession || !serverid->lanSession->isConnected())
                return HandleBatchDownloadError(RemoteName, LocalName, Move, RequestedResume,
                                                FS_FILE_READERROR, !existedBefore && wasTouched());
            const std::string remoteUtf8 = LanRemotePathToUtf8(remotedir.data());
            int fsResult = FS_FILE_READERROR;
            serverid->lanSession->getFile(remoteUtf8, LocalName,
                                          ri ? ri->Size64 : 0,
                                          ri ? &ri->LastWriteTime : nullptr,
                                          OverWrite, Resume, &fsResult);
            if (fsResult == FS_FILE_READERROR || fsResult == FS_FILE_WRITEERROR || fsResult == FS_FILE_NOTFOUND)
                return HandleBatchDownloadError(RemoteName, LocalName, Move, RequestedResume,
                                                fsResult, wasTouched());
            if (fsResult == FS_FILE_OK && Move && !RequestedResume &&
                !serverid->lanSession->remove(remoteUtf8)) return FS_FILE_WRITEERROR;
            return fsResult;
        }

        int64_t previousPartialSize = -1;
        while (true) {  // auto-resume loop
            int rc = SftpDownloadFileW(serverid, remotedir.data(), LocalName, OverWrite, ri->Size64, &ri->LastWriteTime, Resume);
            SFTP_LOG("ENTRY", "FsGetFileW SftpDownloadFileW rc=%d", rc);
            switch (rc) {
                case SFTP_OK:
                    if (Move && !Resume && SftpDeleteFileW(serverid, remotedir.data(), false) != SFTP_OK)
                        return FS_FILE_WRITEERROR;
                    if (Move && Resume) ShowStatus("Resumed move kept its source.");
                    return FS_FILE_OK;
                case SFTP_EXISTS:      return FS_FILE_EXISTS;
                case SFTP_READFAILED:  return HandleBatchDownloadError(RemoteName, LocalName, Move, RequestedResume,
                                                                       FS_FILE_READERROR, wasTouched());
                case SFTP_WRITEFAILED: return HandleBatchDownloadError(RemoteName, LocalName, Move, RequestedResume,
                                                                       FS_FILE_WRITEERROR, wasTouched());
                case SFTP_ABORT:       return FS_FILE_USERABORT;
                case SFTP_PARTIAL: {
                    WIN32_FILE_ATTRIBUTE_DATA data{};
                    if (!GetFileAttributesExT(LocalName, &data)) return FS_FILE_READERROR;
                    const int64_t size = (static_cast<int64_t>(data.nFileSizeHigh) << 32) | data.nFileSizeLow;
                    if (size <= previousPartialSize) return FS_FILE_READERROR;
                    previousPartialSize = size;
                    Resume = true;
                    break;
                }
                default:               return HandleBatchDownloadError(RemoteName, LocalName, Move, RequestedResume,
                                                                       FS_FILE_READERROR, wasTouched());
            }
        }
        return FS_FILE_OK;
    });
}

int WINAPI FsGetFile(LPCSTR RemoteName, LPSTR LocalName, int CopyFlags, RemoteInfoStruct* ri)
{
    sftp::DllExceptionBarrier _barrier;
    return sftp::dll_invoke(_barrier, FS_FILE_READERROR, [&]() -> int {
        if (!RemoteName || !LocalName || !ri)
            return FS_FILE_NOTFOUND;
        std::array<WCHAR, wdirtypemax> remoteNameW{};
        std::array<WCHAR, wdirtypemax> localNameW{};
        return FsGetFileW(awlcopy(remoteNameW.data(), RemoteName, remoteNameW.size() - 1), awlcopy(localNameW.data(), LocalName, localNameW.size() - 1), CopyFlags, ri);
    });
}

int WINAPI FsPutFileW(LPCWSTR LocalName, LPCWSTR RemoteName, int CopyFlags)
{
    sftp::DllExceptionBarrier _barrier;
    return sftp::dll_invoke(_barrier, FS_FILE_WRITEERROR, [&]() -> int {
        const bool OverWrite = !!(CopyFlags & FS_COPYFLAGS_OVERWRITE);
        const bool Resume = !!(CopyFlags & FS_COPYFLAGS_RESUME);
        const bool Move = !!(CopyFlags & FS_COPYFLAGS_MOVE);
        SFTP_LOG("ENTRY", "FsPutFileW start flags=0x%x overwrite=%d resume=%d move=%d shift=%d",
                 CopyFlags, OverWrite ? 1 : 0, Resume ? 1 : 0, Move ? 1 : 0,
                 (GetAsyncKeyState(VK_SHIFT) & 0x8000) ? 1 : 0);

        const std::wstring_view localView = LocalName ? std::wstring_view(LocalName) : std::wstring_view{};
        const std::wstring_view remoteView = RemoteName ? std::wstring_view(RemoteName) : std::wstring_view{};

        // Auto-overwrites files -> return error if file exists
        if ((CopyFlags & (FS_COPYFLAGS_EXISTS_SAMECASE | FS_COPYFLAGS_EXISTS_DIFFERENTCASE)) != 0) {
            if (!OverWrite && !Resume) {
                return FS_FILE_EXISTSRESUMEALLOWED;
            }
        }

        if (remoteView.size() < 3 || localView.empty())
            return FS_FILE_WRITEERROR;

        int err = ProgressProcT(PluginNumber, LocalName, RemoteName, 0);
        if (err)
            return FS_FILE_USERABORT;

        std::array<WCHAR, wdirtypemax> remotedir{};
    
        pConnectSettings serverid = GetServerIdAndRelativePathFromPathW(RemoteName, remotedir.data(), remotedir.size() - 1);
        if (serverid == nullptr)
            return FS_FILE_READERROR;
        ResetLastPercent(serverid);

        // LAN Pair upload.
        if (IsLanPairTransport(serverid)) {
            if (!serverid->lanSession || !serverid->lanSession->isConnected())
                return FS_FILE_WRITEERROR;
            const std::string remoteUtf8 = LanRemotePathToUtf8(remotedir.data());
            int fsResult = FS_FILE_WRITEERROR;
            serverid->lanSession->putFile(LocalName, remoteUtf8, OverWrite, Resume, &fsResult);
            if (fsResult == FS_FILE_OK && Move && !Resume && !DeleteFileT(LocalName)) return FS_FILE_WRITEERROR;
            return fsResult;
        }

        // PHP Agent TAR batch upload: queue file into session, send all as one TAR at FsStatusInfo END.
        if (!Move && IsPhpAgentTransport(serverid) && serverid->php_tar && TarUploadSessionIsActive()) {
            // Fill in cs on first file if session was started without one (PUT_MULTI_THREAD).
            if (!TarUploadSessionIsActive(serverid))
                TarUploadSessionBegin(serverid);
            const std::string remoteRelA = unicode_util::wide_to_narrow(remotedir.data());
            SFTP_LOG("TAR", "FsPutFileW queued '%S' -> '%s'", LocalName, remoteRelA.c_str());
            TarUploadSessionQueue(serverid, LocalName, remoteRelA.c_str());
            return FS_FILE_OK;
        }
        SFTP_LOG("TAR", "FsPutFileW TAR skip: isPhpAgent=%d php_tar=%d tarActive=%d",
                 IsPhpAgentTransport(serverid) ? 1 : 0,
                 serverid->php_tar ? 1 : 0,
                 TarUploadSessionIsActive() ? 1 : 0);

        const bool setattr = !!(CopyFlags & FS_COPYFLAGS_EXISTS_SAMECASE);
        int rc = SftpUploadFileW(serverid, LocalName, remotedir.data(), Resume, setattr);
        SFTP_LOG("ENTRY", "FsPutFileW SftpUploadFileW rc=%d", rc);
        switch (rc) {
            case SFTP_OK:
                if (Move && !Resume && !DeleteFileT(LocalName)) return FS_FILE_WRITEERROR;
                if (Move && Resume) ShowStatus("Resumed move kept its source.");
                return FS_FILE_OK;
            case SFTP_EXISTS:      return SftpSupportsResume(serverid) ? FS_FILE_EXISTSRESUMEALLOWED : FS_FILE_EXISTS;
            case SFTP_READFAILED:  return FS_FILE_READERROR;
            case SFTP_WRITEFAILED: return FS_FILE_WRITEERROR;
            case SFTP_ABORT:       return FS_FILE_USERABORT;
            default:               return FS_FILE_WRITEERROR;
        }
        return FS_FILE_WRITEERROR;
    });
}

int WINAPI FsPutFile(LPCSTR LocalName, LPCSTR RemoteName, int CopyFlags)
{
    sftp::DllExceptionBarrier _barrier;
    return sftp::dll_invoke(_barrier, FS_FILE_WRITEERROR, [&]() -> int {
        if (!LocalName || !RemoteName)
            return FS_FILE_WRITEERROR;
        std::array<WCHAR, wdirtypemax> localNameW{};
        std::array<WCHAR, wdirtypemax> remoteNameW{};
        return FsPutFileW(awlcopy(localNameW.data(), LocalName, localNameW.size() - 1), awlcopy(remoteNameW.data(), RemoteName, remoteNameW.size() - 1), CopyFlags);
    });
}

BOOL WINAPI FsDeleteFileW(LPCWSTR RemoteName)
{
    sftp::DllExceptionBarrier _barrier;
    return sftp::dll_invoke(_barrier, FALSE, [&]() -> BOOL {
        const std::wstring_view remoteView = RemoteName ? std::wstring_view(RemoteName) : std::wstring_view{};
        if (remoteView.size() < 2)
            return false;

        const bool hasRemoteSubPath = remoteView.find(L'\\', 1) != std::wstring_view::npos;
        if (hasRemoteSubPath) {
            // Use std::wstring instead of std::array<WCHAR, wdirtypemax>
            std::wstring remotedir(wdirtypemax, L'\0');
            pConnectSettings serverid = GetServerIdAndRelativePathFromPathW(RemoteName, remotedir.data(), remotedir.size() - 1);
            remotedir.resize(wcslen(remotedir.data()));
            if (serverid == nullptr)
                return false;
            ResetLastPercent(serverid);
            if (IsLanPairTransport(serverid)) {
                if (!serverid->lanSession || !serverid->lanSession->isConnected()) return false;
                return serverid->lanSession->remove(LanRemotePathToUtf8(remotedir.data()));
            }
            int rc = SftpDeleteFileW(serverid, remotedir.data(), false);
            return (rc == SFTP_OK) ? true : false;
        }
        // delete server
        const std::wstring_view serverNameW = remoteView.substr(1);
        const std::wstring serverName(serverNameW);
        if (_wcsicmp(serverName.c_str(), s_f7newconnectionW.data()) != 0 &&
            _wcsicmp(serverName.c_str(), s_quickconnectW.data()) != 0) {
            // Use std::string instead of std::array<char, wdirtypemax>
            std::string remotedirA(wdirtypemax, '\0');
            walcopy(remotedirA.data(), serverName.c_str(), remotedirA.size() - 1);
            remotedirA.resize(strlen(remotedirA.data()));
            if (DeleteServerFromIniW(remotedirA.data(), inifilenameW)) {
                if (CryptProc)
                    CryptProc(PluginNumber, CryptoNumber, FS_CRYPT_DELETE_PASSWORD, remotedirA.data(), nullptr, 0);
                LoadServersFromIniW(inifilenameW, s_quickconnect);
                HWND hTcMain = FindWindowA("TTOTAL_CMD", nullptr);
                if (hTcMain) PostMessage(hTcMain, WM_USER + 51, 540, 0);
                return true;
            }
        }
        return false;
    });
}

BOOL WINAPI FsDeleteFile(LPCSTR RemoteName)
{
    sftp::DllExceptionBarrier _barrier;
    return sftp::dll_invoke(_barrier, FALSE, [&]() -> BOOL {
        if (!RemoteName || !RemoteName[0])
            return false;
        std::array<WCHAR, wdirtypemax> remoteNameW{};
        return FsDeleteFileW(awlcopy(remoteNameW.data(), RemoteName, remoteNameW.size() - 1));
    });
}

BOOL WINAPI FsRemoveDirW(LPCWSTR RemoteName)
{
    sftp::DllExceptionBarrier _barrier;
    return sftp::dll_invoke(_barrier, FALSE, [&]() -> BOOL {
        if (is_full_name(RemoteName)) {
            // Use std::wstring instead of std::array<WCHAR, wdirtypemax>
            std::wstring remotedir(wdirtypemax, L'\0');
            pConnectSettings serverid = GetServerIdAndRelativePathFromPathW(RemoteName, remotedir.data(), remotedir.size() - 1);
            remotedir.resize(wcslen(remotedir.data()));
            if (serverid == nullptr)
                return false;
            ResetLastPercent(serverid);
            if (IsLanPairTransport(serverid)) {
                if (!serverid->lanSession || !serverid->lanSession->isConnected()) return false;
                return serverid->lanSession->remove(LanRemotePathToUtf8(remotedir.data()));
            }
            int rc = SftpDeleteFileW(serverid, remotedir.data(), true);
            return (rc == SFTP_OK) ? true : false;
        }
        return false;
    });
}

BOOL WINAPI FsRemoveDir(LPCSTR RemoteName)
{
    sftp::DllExceptionBarrier _barrier;
    return sftp::dll_invoke(_barrier, FALSE, [&]() -> BOOL {
        if (!RemoteName || !RemoteName[0])
            return false;
        std::array<WCHAR, wdirtypemax> remoteNameW{};
        return FsRemoveDirW(awlcopy(remoteNameW.data(), RemoteName, remoteNameW.size() - 1));
    });
}

// ANSI attribute API used by TC in this plugin ABI.

BOOL WINAPI FsSetAttrW(LPCWSTR RemoteName, int NewAttr)
{
    sftp::DllExceptionBarrier _barrier;
    return sftp::dll_invoke(_barrier, FALSE, [&]() -> BOOL {
        if (!RemoteName || !RemoteName[0])
            return false;
        // Use std::wstring instead of std::array<WCHAR, wdirtypemax>
        std::wstring remotedirW(wdirtypemax, L'\0');
        pConnectSettings serverid = GetServerIdAndRelativePathFromPathW(RemoteName, remotedirW.data(), remotedirW.size() - 1);
        remotedirW.resize(wcslen(remotedirW.data()));
        if (serverid == nullptr)
            return false;
        ResetLastPercent(serverid);
        // Use std::string instead of std::array<char, wdirtypemax>
        std::string remotedirA(wdirtypemax, '\0');
        walcopy(remotedirA.data(), remotedirW.data(), remotedirA.size() - 1);
        remotedirA.resize(strlen(remotedirA.data()));
        int rc = SftpSetAttr(serverid, remotedirA.data(), NewAttr);
        return (rc == SFTP_OK) ? true : false;
    });
}

BOOL WINAPI FsSetAttr(LPCSTR RemoteName, int NewAttr)
{
    sftp::DllExceptionBarrier _barrier;
    return sftp::dll_invoke(_barrier, FALSE, [&]() -> BOOL {
        if (!RemoteName || !RemoteName[0])
            return false;
        std::array<char, wdirtypemax> remotedir{};
        pConnectSettings serverid = GetServerIdAndRelativePathFromPath(RemoteName, remotedir.data(), remotedir.size() - 1);
        if (serverid == nullptr)
            return false;
        ResetLastPercent(serverid);
        int rc = SftpSetAttr(serverid, remotedir.data(), NewAttr);
        return (rc == SFTP_OK) ? true : false;
    });
}

BOOL WINAPI FsSetTimeW(LPCWSTR RemoteName, LPFILETIME CreationTime, LPFILETIME LastAccessTime, LPFILETIME LastWriteTime)
{
    sftp::DllExceptionBarrier _barrier;
    return sftp::dll_invoke(_barrier, FALSE, [&]() -> BOOL {
        const std::wstring_view remoteView = RemoteName ? std::wstring_view(RemoteName) : std::wstring_view{};
        // SFTP v3 has access/modification timestamps but no creation timestamp.
        if (remoteView.size() < 3 || CreationTime || (!LastWriteTime && !LastAccessTime))
            return false;

        // Use std::wstring instead of std::array<WCHAR, wdirtypemax>
        std::wstring remotedir(wdirtypemax, L'\0');
        pConnectSettings serverid = GetServerIdAndRelativePathFromPathW(RemoteName, remotedir.data(), remotedir.size() - 1);
        remotedir.resize(wcslen(remotedir.data()));
        if (serverid == nullptr)
            return false;
        ResetLastPercent(serverid);
        int rc = SftpSetDateTimeW(serverid, remotedir.data(), LastWriteTime, LastAccessTime);
        return (rc == SFTP_OK) ? true : false;
    });
}

BOOL WINAPI FsSetTime(LPCSTR RemoteName, LPFILETIME CreationTime, LPFILETIME LastAccessTime, LPFILETIME LastWriteTime)
{
    sftp::DllExceptionBarrier _barrier;
    return sftp::dll_invoke(_barrier, FALSE, [&]() -> BOOL {
        if (!RemoteName || !RemoteName[0])
            return false;
        std::array<WCHAR, wdirtypemax> remoteNameW{};
        return FsSetTimeW(awlcopy(remoteNameW.data(), RemoteName, remoteNameW.size() - 1), CreationTime, LastAccessTime, LastWriteTime);
    });
}
