#include "global.h"
#include <windows.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <string>
#include <vector>
#include <array>
#include <algorithm>
#include <cctype>
#include <memory>
#include <chrono>
#include "SftpClient.h"
#include "PluginEntryPoints.h"
#include "fsplugin.h"
#include "ServerRegistry.h"
#include "res/resource.h"
#include "CoreUtils.h"
#include "UtfConversion.h"
#include "UnicodeHelpers.h"
#include "FtpDirectoryParser.h"
#include "SftpInternal.h"
#include "TransferUtils.h"
#include "ScpTransfer.h"
#include "PhpAgentClient.h"

namespace {

constexpr const char* kScpListBeginMarker = "__WFX_LIST_BEGIN__";
constexpr const char* kScpListEndMarker = "__WFX_LIST_END__";
constexpr uint32_t kScpDataMagic = 0x53435044u; // 'SCPD'
constexpr int kScpWriteTimeoutMs = 15000;
constexpr int kScpReadTimeoutMs = 120000;
constexpr int kScpDeleteReadTimeoutMs = 120000;
constexpr int kSftpProgressStartMs = 2000;
constexpr int kSftpAbortGraceMs = 2000;
constexpr int kSftpProgressDivMs = 200;

struct ScpListState {
    std::vector<WIN32_FIND_DATAW> entries;
    size_t nextIndex = 0;
};

struct ScpData {
    uint32_t magic;
    std::unique_ptr<ISshChannel> channel;
    std::array<char, 2048> msgbuf;
    std::array<char, 2048> errbuf;
    std::unique_ptr<ScpListState> listingState;
};

ScpData* AsScpData(LPVOID data) noexcept
{
    if (!data) return nullptr;
    ScpData* scpd = static_cast<ScpData*>(data);
    return (scpd->magic == kScpDataMagic) ? scpd : nullptr;
}

// Parse SCP listing line into WIN32_FIND_DATAW
bool ParseScpListingLine(pConnectSettings cs, const char* line, WIN32_FIND_DATAW& outData)
{
    if (!cs || !line || !line[0])
        return false;

    // Work on a copy
    std::string lineStr(line);
    // Trim leading spaces
    size_t start = lineStr.find_first_not_of(" \t");
    if (start == std::string::npos)
        return false;
    lineStr = lineStr.substr(start);
    if (lineStr.empty())
        return false;

    const char c0 = lineStr[0];
    if (!(c0 == '-' || c0 == 'd' || c0 == 'l' || c0 == 'b' || c0 == 'c' || c0 == 'p' || c0 == 's'))
        return false;

    // Tokenize by spaces
    std::vector<std::string> tokens;
    size_t pos = 0;
    while (pos < lineStr.size()) {
        while (pos < lineStr.size() && (lineStr[pos] == ' ' || lineStr[pos] == '\t'))
            ++pos;
        if (pos >= lineStr.size())
            break;
        size_t tokStart = pos;
        while (pos < lineStr.size() && lineStr[pos] != ' ' && lineStr[pos] != '\t')
            ++pos;
        tokens.push_back(lineStr.substr(tokStart, pos - tokStart));
    }

    const bool isDevice = (c0 == 'b' || c0 == 'c');
    const size_t minTokens = isDevice ? 10 : 9;
    const int skipTokens = isDevice ? 9 : 8;
    if (tokens.size() < minTokens)
        return false;

    // Find name start after permission/owner/group/size/date tokens
    int tokCount = 0;
    pos = 0;
    while (tokCount < skipTokens && pos < lineStr.size()) {
        while (pos < lineStr.size() && (lineStr[pos] == ' ' || lineStr[pos] == '\t'))
            ++pos;
        if (pos >= lineStr.size())
            break;
        while (pos < lineStr.size() && lineStr[pos] != ' ' && lineStr[pos] != '\t')
            ++pos;
        ++tokCount;
    }
    if (pos < lineStr.size() && (lineStr[pos] == ' ' || lineStr[pos] == '\t'))
        ++pos;
    if (pos >= lineStr.size())
        return false;
    std::string name = lineStr.substr(pos);
    // Strip only line terminators; preserve significant trailing spaces in filenames.
    while (!name.empty() && (name.back() == '\r' || name.back() == '\n'))
        name.pop_back();
    // Strip symlink arrow only for real symlinks.
    if (c0 == 'l') {
        size_t arrow = name.find(" -> ");
        if (arrow != std::string::npos)
            name.resize(arrow);
    }
    if (name.empty())
        return false;

    WIN32_FIND_DATAW fd{};
    CopyStringA2W(cs, name.c_str(), fd.cFileName, _countof(fd.cFileName));
    if (!RemoteEntryNameIsSafeW(fd.cFileName))
        return false;

    fd.dwFileAttributes = (c0 == 'd') ? FILE_ATTRIBUTE_DIRECTORY : 0;
    if (c0 == 'l') {
        fd.dwFileAttributes |= FS_ATTR_UNIXMODE;
        fd.dwReserved0 = LIBSSH2_SFTP_S_IFLNK | 0555;
    }

    if (fd.dwFileAttributes == 0 && tokens.size() > 4) {
        unsigned long long sz = _strtoui64(tokens[4].c_str(), nullptr, 10);
        fd.nFileSizeHigh = static_cast<DWORD>(sz >> 32);
        fd.nFileSizeLow = static_cast<DWORD>(sz & 0xFFFFFFFFULL);
    }

    outData = fd;
    return true;
}

} // anonymous namespace

int SftpFindFirstFileW(pConnectSettings cs, LPCWSTR remotedir, LPVOID* davdataptr)
{
    {
        std::array<char, wdirtypemax> statusBuf{};
        LoadStr(statusBuf, IDS_GET_DIR);
        size_t len = strlen(statusBuf.data());
        if (len < statusBuf.size() - 1)
            walcopy(statusBuf.data() + len, remotedir, static_cast<int>(statusBuf.size() - len - 1));
        ShowStatus(statusBuf.data());
    }

    for (int i = 0; i < 10; ++i) {
        if (EscapePressed())
            Sleep(100);
    }

    std::string dirStr(wdirtypemax, '\0');
    CopyStringW2A(cs, remotedir, dirStr.data(), dirStr.size());
    dirStr.resize(strlen(dirStr.c_str()));
    std::replace(dirStr.begin(), dirStr.end(), '\\', '/');
    if (dirStr.size() > 1 && dirStr.back() != '/')
        dirStr += '/';

    if (IsPhpAgentTransport(cs)) {
        std::vector<WIN32_FIND_DATAW> entries;
        int rc = PhpAgentListDirectoryW(cs, remotedir, entries);
        if (rc != SFTP_OK)
            return rc;

        auto scpd = std::make_unique<ScpData>();
        scpd->magic = kScpDataMagic;
        auto state = std::make_unique<ScpListState>();
        state->entries.reserve(entries.size());
        for (auto& e : entries) {
            if (!RemoteEntryNameIsSafeW(e.cFileName)) {
                ShowStatus("Skipped remote entry with unsafe path separator or control character.");
                continue;
            }
            state->entries.push_back(e);
        }
        scpd->listingState = std::move(state);
        *davdataptr = scpd.release();
        wcslcpy(cs->lastactivepath, remotedir, _countof(cs->lastactivepath) - 1);
        return SFTP_OK;
    }

    if (cs->scponly) {
        // Retry loop in case of silent TCP disconnections (e.g., home.pl)
        for (int attempt = 0; attempt < 2; ++attempt) {
            if (!EnsureScpShell(cs)) {
                bool sockLost = (cs->sock == INVALID_SOCKET) || IsSocketError(cs->sock);
                int sessErr = cs->session ? cs->session->lastErrno() : -1;
                if (sockLost || sessErr == LIBSSH2_ERROR_SOCKET_DISCONNECT ||
                    sessErr == LIBSSH2_ERROR_SOCKET_SEND || sessErr == LIBSSH2_ERROR_SOCKET_RECV) {
                    ShowStatusId(IDS_LOG_SCP_SESSION_LOST, nullptr, true);
                    auto savedFeedback = std::move(cs->feedback);
                    SftpCloseConnection(cs);
                    cs->feedback = std::move(savedFeedback);
                    Sleep(RECONNECT_SLEEP_MS);
                    if (SftpConnect(cs) != SFTP_OK || !EnsureScpShell(cs)) {
                        if (attempt == 1) { // If this is your second attempt, give up
                            ShowStatusId(IDS_LOG_SCP_NO_SHELL, nullptr, true);
                            return SFTP_FAILED;
                        }
                        continue; // Try again
                    }
                } else {
                    ShowStatusId(IDS_LOG_SCP_NO_SHELL, nullptr, true);
                    return SFTP_FAILED;
                }
            }

            ISshChannel* channel = cs->scpShellChannel.get();
            if (!channel) {
                ShowStatusId(IDS_LOG_SCP_NO_SHELL, nullptr, true);
                return SFTP_FAILED;
            }

            cs->scpShellMsgBuf.clear();
            cs->scpShellErrBuf.clear();

            std::string listTarget = dirStr;
            if (!ShellCommandIsSafe(listTarget)) {
                ShowStatus("Listing aborted: directory path contains a control character.");
                return SFTP_FAILED;
            }

            const std::string beginMarker = ShellMarker(kScpListBeginMarker);
            const std::string endMarker   = ShellMarker(kScpListEndMarker);
            const std::string quotedTarget = "'" + string_util::ShellQuoteSingle(listTarget) + "'";

            std::string command = "echo \"" + beginMarker +
                "\"; env TZ=UTC0 LC_ALL=C TIME_STYLE=locale BLOCK_SIZE=1 LS_BLOCK_SIZE=1 QUOTING_STYLE=literal ls -la " +
                quotedTarget + "; " + ShellEchoMarker(endMarker) + ":$?\n";

            // Write command
            bool writeFailed = false;
            {
                const auto writeStart = std::chrono::steady_clock::now();
                size_t written = 0;
                while (written < command.size()) {
                    int rc = static_cast<int>(channel->write(command.data() + written, command.size() - written));
                    if (rc > 0) {
                        written += rc;
                        continue;
                    }
                    if (rc != LIBSSH2_ERROR_EAGAIN) {
                        writeFailed = true;
                        break;
                    }
                    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - writeStart).count();
                    if (elapsed > kScpWriteTimeoutMs) {
                        writeFailed = true;
                        break;
                    }
                    WaitForSshIo(cs);
                }
            }

            // Instead of immediately throwing an error, we force a restart on the next iteration.
            if (writeFailed) {
                // Close the dead channel; on the next iteration EnsureScpShell will
                // re-open it (or detect a broken socket via IsSocketError and reconnect).
                // Do NOT touch cs->sock here — it is shared by the whole session.
                CloseScpShell(cs);
                if (attempt == 0)
                    continue;
                return SFTP_FAILED;
            }

            std::vector<std::string> lines;
            std::string endLine;
            bool gotEnd = ScpReadCommandOutput(cs, endMarker.c_str(), lines, kScpReadTimeoutMs, beginMarker.c_str(), &endLine);
            if (endLine != endMarker + ":0") gotEnd = false;

            std::vector<WIN32_FIND_DATAW> entries;
            for (const auto& line : lines) {
                if (line.empty() || _strnicmp(line.c_str(), "total ", 6) == 0)
                    continue;
                WIN32_FIND_DATAW fd{};
                if (ParseScpListingLine(cs, line.c_str(), fd)) {
                    if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
                        continue;
                    entries.push_back(fd);
                }
            }

            if (!gotEnd) {
                if (!cs->scpShellErrBuf.empty()) {
                    std::string err = cs->scpShellErrBuf;
                    StripEscapeSequences(err.data());
                    ShowStatus(err.c_str());
                } else {
                    ShowStatusId(IDS_LOG_SCP_LIST_FAIL, nullptr, true);
                }
                CloseScpShell(cs);

                // CloseScpShell closes only the shell channel while preserving the TCP socket;
                // retrying opens a fresh shell channel on the next EnsureScpShell attempt.
                if (attempt == 0) {
                    continue;
                }
                return SFTP_FAILED;
            }

            auto scpd = std::make_unique<ScpData>();
            scpd->magic = kScpDataMagic;
            auto state = std::make_unique<ScpListState>();
            state->entries = std::move(entries);
            scpd->listingState = std::move(state);
            *davdataptr = scpd.release();
            wcslcpy(cs->lastactivepath, remotedir, _countof(cs->lastactivepath) - 1);
            
            return SFTP_OK;
        }
    }

    if (!ReconnectSFTPChannelIfNeeded(cs))
        return SFTP_FAILED;

    cs->findstarttime = get_sys_ticks();
    SYSTICKS aborttime = -1;
    int retrycount = 3;
    std::unique_ptr<ISftpHandle> dirhandle;

    do {
        dirhandle = cs->sftpsession->openDir(dirStr.c_str());
        if (dirhandle)
            break;

        int err = cs->session->lastErrno();
        if (err != LIBSSH2_ERROR_EAGAIN) {
            if (err == LIBSSH2_FX_EOF || err == LIBSSH2_FX_FAILURE ||
                err == LIBSSH2_FX_BAD_MESSAGE || err == LIBSSH2_FX_NO_CONNECTION ||
                err == LIBSSH2_FX_CONNECTION_LOST || err < 0) {
                --retrycount;
                if (retrycount <= 0)
                    break;
                cs->neednewchannel = true;
                if (!ReconnectSFTPChannelIfNeeded(cs))
                    return SFTP_FAILED;
            }
        } else {
            WaitForSshIo(cs);
        }

        int delta = get_ticks_between(cs->findstarttime);
        if (delta > kSftpProgressStartMs && aborttime == -1) {
            if (ProgressProc(PluginNumber, dirStr.c_str(), "temp", (delta / kSftpProgressDivMs) % 100))
                aborttime = get_sys_ticks() + kSftpAbortGraceMs;
        }
        delta = get_ticks_between(aborttime);
        if (aborttime != -1 && delta > 0) {
            cs->neednewchannel = true;
            break;
        }
    } while (!dirhandle);

    if (!dirhandle) {
        char* errmsg = nullptr;
        int errmsg_len = 0;
        cs->session->lastError(&errmsg, &errmsg_len, false);
        std::string msg = "Directory not opened: ";
        if (errmsg) msg += errmsg;
        ShowStatus(msg.c_str());
        return SFTP_FAILED;
    }

    *davdataptr = dirhandle.release();
    wcslcpy(cs->lastactivepath, remotedir, _countof(cs->lastactivepath) - 1);
    return SFTP_OK;
}

int SftpFindNextFileW(pConnectSettings cs, LPVOID davdataptr, LPWIN32_FIND_DATAW FindData) noexcept
{
    ScpData* scpd = AsScpData(davdataptr);
    if (scpd && scpd->listingState) {
        if (scpd->listingState->nextIndex >= scpd->listingState->entries.size())
            return SFTP_FAILED;
        *FindData = scpd->listingState->entries[scpd->listingState->nextIndex++];
        return SFTP_OK;
    }

    ISftpHandle* dirhandle = static_cast<ISftpHandle*>(davdataptr);
    if (!dirhandle)
        return SFTP_FAILED;

    // Room for long non-Latin filenames (NTFS 255 UTF-16 units = up to 765 UTF-8 bytes)
    // and their corresponding ls -l longentry line.
    std::vector<char> name(4096);
    std::vector<char> longentry(8192);
    LIBSSH2_SFTP_ATTRIBUTES file{};
    SYSTICKS aborttime = -1;

    for (;;) {
        int rc;
        while ((rc = dirhandle->readdir(name.data(), name.size(),
                                         longentry.data(), longentry.size(), &file)) == LIBSSH2_ERROR_EAGAIN) {
            int delta = get_ticks_between(cs->findstarttime);
            if (delta > kSftpProgressStartMs && aborttime == -1) {
                if (ProgressProc(PluginNumber, "dir", "temp", (delta / kSftpProgressDivMs) % 100))
                    aborttime = get_sys_ticks() + kSftpAbortGraceMs;
            }
            delta = get_ticks_between(aborttime);
            if (aborttime != -1 && delta > 0) {
                cs->neednewchannel = true;
                break;
            }
            WaitForSshIo(cs);
        }

        if (rc == LIBSSH2_ERROR_BUFFER_TOO_SMALL) {
            SFTP_LOG("SFTP", "readdir: entry longer than buffer, listing terminated");
            if (LogProc)
                LogProc(PluginNumber, MSGTYPE_IMPORTANTERROR, "SFTP: directory entry name too long; listing truncated");
            return SFTP_FAILED;
        }
        if (rc <= 0)
            return SFTP_FAILED;

        if (cs->detailedlog && longentry[0]) {
            std::vector<wchar_t> wline(longentry.size());
            CopyStringA2W(cs, longentry.data(), wline.data(), wline.size());
            ShowStatusW(wline.data());
        }

        FindData->dwFileAttributes = 0;
        CopyStringA2W(cs, name.data(), FindData->cFileName, _countof(FindData->cFileName));
        if (!RemoteEntryNameIsSafeW(FindData->cFileName)) {
            ShowStatus("SFTP: skipped directory entry containing unsafe path separator or control character.");
            continue;
        }
        if (file.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) {
            if ((file.permissions & S_IFMT) == S_IFDIR)
                FindData->dwFileAttributes = FILE_ATTRIBUTE_DIRECTORY;
        } else if (longentry[0] == 'd') {
            FindData->dwFileAttributes = FILE_ATTRIBUTE_DIRECTORY;
        }

        FindData->cAlternateFileName[0] = 0;
        FindData->ftCreationTime.dwHighDateTime = 0;
        FindData->ftCreationTime.dwLowDateTime = 0;
        FindData->ftLastAccessTime.dwHighDateTime = 0;
        FindData->ftLastAccessTime.dwLowDateTime = 0;

        if (file.flags & LIBSSH2_SFTP_ATTR_SIZE && FindData->dwFileAttributes == 0) {
            FindData->nFileSizeHigh = static_cast<DWORD>(file.filesize >> 32);
            FindData->nFileSizeLow = static_cast<DWORD>(file.filesize);
        } else {
            FindData->nFileSizeHigh = 0;
            FindData->nFileSizeLow = 0;
        }

        if (file.flags & LIBSSH2_SFTP_ATTR_ACMODTIME) {
            ConvUnixTimeToFileTime(&FindData->ftLastWriteTime, file.mtime);
        }

        if (file.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) {
            FindData->dwFileAttributes |= 0x80000000;
            FindData->dwReserved0 = file.permissions & 0xFFFF;
        }
        return SFTP_OK;
    }
}

int SftpFindClose(pConnectSettings cs, LPVOID davdataptr)
{
    ScpData* scpd = AsScpData(davdataptr);
    if (scpd) {
        delete scpd;
        return SFTP_OK;
    }

    ISftpHandle* dirhandle = static_cast<ISftpHandle*>(davdataptr);
    if (!dirhandle)
        return SFTP_FAILED;

    if (!cs) {
        delete dirhandle;
        return SFTP_OK;
    }

    SYSTICKS aborttime = -1;
    while (dirhandle->close() == LIBSSH2_ERROR_EAGAIN) {
        int delta = get_ticks_between(cs->findstarttime);
        if (delta > kSftpProgressStartMs && aborttime == -1) {
            if (ProgressProc(PluginNumber, "close dir", "temp", (delta / kSftpProgressDivMs) % 100))
                aborttime = get_sys_ticks() + kSftpAbortGraceMs;
        }
        delta = get_ticks_between(aborttime);
        if (aborttime != -1 && delta > 0) {
            cs->neednewchannel = true;
            break;
        }
        WaitForSshIo(cs);
    }
    delete dirhandle;
    return SFTP_OK;
}

int SftpCreateDirectoryW(pConnectSettings cs, LPCWSTR Path)
{
    std::array<char, MAX_PATH> msgBuf{};
    LoadStr(msgBuf, IDS_MK_DIR);
    std::wstring display(wdirtypemax, L'\0');
    awlcopy(display.data(), msgBuf.data(), wdirtypemax - 1);
    display.resize(wcslen(display.c_str()));
    display += Path;
    ShowStatusW(display.c_str());

    std::string dirStr(wdirtypemax, '\0');
    CopyStringW2A(cs, Path, dirStr.data(), dirStr.size());
    dirStr.resize(strlen(dirStr.c_str()));
    std::replace(dirStr.begin(), dirStr.end(), '\\', '/');

    if (IsPhpAgentTransport(cs))
        return PhpAgentCreateDirectoryW(cs, Path);

    if (cs->scponly) {
        auto channel = ConnectChannel(cs->session.get(), cs->sock);
        if (!channel) {
            ShowStatusId(IDS_LOG_SCP_MKDIR_FAIL, nullptr, true);
            return SFTP_FAILED;
        }

        std::string target = dirStr;
        const std::string cmd = std::format("mkdir -m {:o} '", (cs->dirmod ? cs->dirmod : 0755) & 07777) +
                                string_util::ShellQuoteSingle(target) + "'";
        bool ok = GetChannelCommandReply(cs, channel, cmd.c_str());
        return ok ? SFTP_OK : SFTP_FAILED;
    }

    const SYSTICKS start = get_sys_ticks();
    SYSTICKS aborttime = -1;
    int rc;
    do {
        rc = cs->sftpsession->mkdir(dirStr.c_str(), cs->dirmod);
        if (rc == 0)
            break;
        int delta = get_ticks_between(start);
        if (delta > kSftpProgressStartMs && aborttime == -1) {
            if (EscapePressed())
                aborttime = get_sys_ticks() + kSftpAbortGraceMs;
        }
        delta = get_ticks_between(aborttime);
        if (aborttime != -1 && delta > 0) {
            cs->neednewchannel = true;
            break;
        }
        if (rc == LIBSSH2_ERROR_EAGAIN)
            WaitForSshIo(cs);
    } while (rc == LIBSSH2_ERROR_EAGAIN);

    if (rc == 0) {
        if (cs->dirmod != 0755) {
            LIBSSH2_SFTP_ATTRIBUTES attr{};
            attr.flags = LIBSSH2_SFTP_ATTR_PERMISSIONS;
            attr.permissions = cs->dirmod;
            do {
                rc = cs->sftpsession->setstat(dirStr.c_str(), &attr);
                if (EscapePressed()) {
                    cs->neednewchannel = true;
                    break;
                }
                if (rc == LIBSSH2_ERROR_EAGAIN)
                    WaitForSshIo(cs);
            } while (rc == LIBSSH2_ERROR_EAGAIN);
        }
        return SFTP_OK;
    } else {
        char* errmsg = nullptr;
        int errmsg_len = 0;
        cs->session->lastError(&errmsg, &errmsg_len, false);
        std::string msg = "Directory not created: ";
        if (errmsg) msg += errmsg;
        ShowStatus(msg.c_str());
        return SFTP_FAILED;
    }
}

int SftpDeleteFileW(pConnectSettings cs, LPCWSTR RemoteName, bool isdir)
{
    std::array<char, MAX_PATH> msgBuf{};
    LoadStr(msgBuf, IDS_DELETE);
    std::wstring display(wdirtypemax, L'\0');
    awlcopy(display.data(), msgBuf.data(), wdirtypemax - 1);
    display.resize(wcslen(display.c_str()));
    display += RemoteName;
    ShowStatusW(display.c_str());

    std::string nameStr(wdirtypemax, '\0');
    CopyStringW2A(cs, RemoteName, nameStr.data(), nameStr.size());
    nameStr.resize(strlen(nameStr.c_str()));
    std::replace(nameStr.begin(), nameStr.end(), '\\', '/');

    if (IsPhpAgentTransport(cs))
        return PhpAgentDeleteFileW(cs, RemoteName, isdir);

    // Reject root and dot components before constructing a destructive command.
    std::string_view leaf(nameStr);
    while (!leaf.empty() && leaf.back() == '/') leaf.remove_suffix(1);
    leaf = leaf.substr(leaf.find_last_of('/') == std::string_view::npos ? 0 : leaf.find_last_of('/') + 1);
    if (leaf.empty() || leaf == "." || leaf == ".." || nameStr == "/~" || nameStr == "~")
        return SFTP_FAILED;

    if (cs->scponly) {
        std::string target = nameStr;
        if (!ShellCommandIsSafe(target)) {
            ShowStatus("Delete refused: filename contains a control character.");
            return SFTP_FAILED;
        }
        std::string cmd = isdir ? "rmdir -- '" : "rm -f -- '";
        cmd += string_util::ShellQuoteSingle(target) + "'";
        if (!isdir)
            cmd += " < /dev/null";

        if (!EnsureScpShell(cs))
            return SFTP_FAILED;

        const std::string beginMarker = ShellMarker(kScpListBeginMarker);
        const std::string endMarker   = ShellMarker(kScpListEndMarker);
        std::string fullCmd = "echo \"" + beginMarker + "\"; " + cmd + "; " + ShellEchoMarker(endMarker) + ":$?\n";
        ISshChannel* channel = cs->scpShellChannel.get();
        const auto writeStart = std::chrono::steady_clock::now();
        size_t written = 0;
        while (written < fullCmd.size()) {
            int rc = static_cast<int>(channel->write(fullCmd.data() + written, fullCmd.size() - written));
            if (rc > 0) {
                written += rc;
                continue;
            }
            if (rc != LIBSSH2_ERROR_EAGAIN)
                return SFTP_FAILED;
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - writeStart).count();
            if (elapsed > kScpWriteTimeoutMs)
                return SFTP_FAILED;
            WaitForSshIo(cs);
        }

        std::vector<std::string> lines;
        std::string endLine;
        bool gotEnd = ScpReadCommandOutput(cs, endMarker.c_str(), lines, kScpDeleteReadTimeoutMs, beginMarker.c_str(), &endLine);
        return (gotEnd && endLine == endMarker + ":0") ? SFTP_OK : SFTP_FAILED;
    }

    const SYSTICKS start = get_sys_ticks();
    SYSTICKS aborttime = -1;
    int rc;
    do {
        rc = isdir ? cs->sftpsession->rmdir(nameStr.c_str())
                   : cs->sftpsession->unlink(nameStr.c_str());
        int delta = get_ticks_between(start);
        if (delta > kSftpProgressStartMs && aborttime == -1) {
            if (ProgressProcT(PluginNumber, display.data(), L"delete", (delta / kSftpProgressDivMs) % 100))
                aborttime = get_sys_ticks() + kSftpAbortGraceMs;
        }
        delta = get_ticks_between(aborttime);
        if (aborttime != -1 && delta > 0) {
            cs->neednewchannel = true;
            break;
        }
        if (rc == LIBSSH2_ERROR_EAGAIN)
            WaitForSshIo(cs);
    } while (rc == LIBSSH2_ERROR_EAGAIN);

    if (rc == 0)
        return SFTP_OK;

    char* errmsg = nullptr;
    int errmsg_len = 0;
    cs->session->lastError(&errmsg, &errmsg_len, false);
    std::string err = "Delete FAILED: ";
    if (errmsg) err += errmsg;
    ShowStatus(err.c_str());
    return SFTP_FAILED;
}

int SftpFileExistsW(pConnectSettings cs, LPCWSTR path)
{
    if (!cs) return -1;
    if (IsPhpAgentTransport(cs)) return PhpAgentFileExistsW(cs, path);
    if (cs->scponly) {
        std::wstring unixPath(path);
        std::replace(unixPath.begin(), unixPath.end(), L'\\', L'/');
        const std::wstring quoted = L"'" + string_util::ShellQuoteSingleW(unixPath) + L"'";
        const size_t slash = unixPath.find_last_of('/');
        const std::wstring parent = slash == std::wstring::npos ? L"." : slash == 0 ? L"/" : unixPath.substr(0, slash);
        const std::wstring parentArg = L"'" + string_util::ShellQuoteSingleW(parent) + L"'";
        const std::wstring cmd = L"if test -e " + quoted + L" || test -L " + quoted +
            L"; then exit 0; else test -d " + parentArg + L" && test -r " + parentArg +
            L" && test -x " + parentArg + L" && exit 1; exit 2; fi";
        const int rc = SftpQuoteCommand2W(cs, nullptr, cmd.c_str(), nullptr, 0);
        return rc == 0 ? 1 : rc == 1 ? 0 : -1;
    }
    if (!cs->sftpsession) return -1;
    const std::string remote = ToRemotePathA(cs, path);
    LIBSSH2_SFTP_ATTRIBUTES attrs{};
    const int rc = WaitForOperation([&] { return cs->sftpsession->lstat(remote.c_str(), &attrs); }, 15000, cs);
    if (rc == 0) return 1;
    return rc == LIBSSH2_ERROR_SFTP_PROTOCOL && cs->sftpsession->lastError() == LIBSSH2_FX_NO_SUCH_FILE ? 0 : -1;
}

int SftpRenameMoveFileW(pConnectSettings cs, LPCWSTR OldName, LPCWSTR NewName, bool Move, bool Overwrite, [[maybe_unused]] bool isdir)
{
    if (!cs)
        return SFTP_FAILED;

    if (IsPhpAgentTransport(cs))
        return PhpAgentRenameMoveFileW(cs, OldName, NewName, Overwrite);

    std::string oldNameA(wdirtypemax, '\0');
    std::string newNameA(wdirtypemax, '\0');
    CopyStringW2A(cs, OldName, oldNameA.data(), oldNameA.size());
    CopyStringW2A(cs, NewName, newNameA.data(), newNameA.size());
    ReplaceBackslashBySlash(oldNameA.data());
    ReplaceBackslashBySlash(newNameA.data());

    if (cs->scponly) {
        if (!Overwrite) {
            const int exists = SftpFileExistsW(cs, NewName);
            if (exists != 0) return exists > 0 ? SFTP_EXISTS : SFTP_FAILED;
        }
        std::wstring oldW(OldName), newW(NewName);
        std::replace(oldW.begin(), oldW.end(), L'\\', L'/');
        std::replace(newW.begin(), newW.end(), L'\\', L'/');
        std::wstring cmdW = Move ? L"mv '" : L"cp '";
        cmdW += string_util::ShellQuoteSingleW(oldW) + L"' '";
        cmdW += string_util::ShellQuoteSingleW(newW) + L"'";
        const int rc = SftpQuoteCommand2W(cs, nullptr, cmdW.c_str(), nullptr, 0);
        return (rc == 0) ? SFTP_OK : SFTP_FAILED;
    }

    if (!Overwrite) {
        LIBSSH2_SFTP_ATTRIBUTES attr{};
        int lrc = 0;
        do {
            lrc = cs->sftpsession->lstat(newNameA.data(), &attr);
            if (lrc == LIBSSH2_ERROR_EAGAIN)
                WaitForSshIo(cs);
        } while (lrc == LIBSSH2_ERROR_EAGAIN);
        if (lrc >= 0) return SFTP_EXISTS;
        if (cs->sftpsession->lastError() != LIBSSH2_FX_NO_SUCH_FILE)
            return SFTP_FAILED;
    }

    // Overwrite flags in plain SFTP rename are SFTP v5+ only; OpenSSH (v3) rejects
    // an existing target. With Overwrite confirmed, try posix-rename@openssh.com first,
    // falling back to removing a non-directory target when the extension is unsupported.
    int rc = 0;
    if (Overwrite) {
        do {
            rc = cs->sftpsession->posixRename(oldNameA.data(), newNameA.data());
            if (rc == LIBSSH2_ERROR_EAGAIN)
                WaitForSshIo(cs);
        } while (rc == LIBSSH2_ERROR_EAGAIN);
        if (rc == 0)
            return SFTP_OK;
        const bool unsupported = (rc == LIBSSH2_FX_OP_UNSUPPORTED) ||
            (rc == LIBSSH2_ERROR_SFTP_PROTOCOL && cs->sftpsession->lastError() == LIBSSH2_FX_OP_UNSUPPORTED);
        if (!unsupported) {
            SFTP_LOG("SFTP", "posix-rename failed rc=%d fx=%lu", rc, cs->sftpsession->lastError());
            return SFTP_FAILED;
        }
        LIBSSH2_SFTP_ATTRIBUTES attr{};
        int lrc = 0;
        do {
            lrc = cs->sftpsession->lstat(newNameA.data(), &attr);
            if (lrc == LIBSSH2_ERROR_EAGAIN)
                WaitForSshIo(cs);
        } while (lrc == LIBSSH2_ERROR_EAGAIN);
        if (lrc >= 0 && (attr.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) &&
            !LIBSSH2_SFTP_S_ISDIR(attr.permissions)) {
            do {
                rc = cs->sftpsession->unlink(newNameA.data());
                if (rc == LIBSSH2_ERROR_EAGAIN)
                    WaitForSshIo(cs);
            } while (rc == LIBSSH2_ERROR_EAGAIN);
            if (rc != 0)
                return SFTP_FAILED;
        }
    }

    do {
        rc = cs->sftpsession->rename(oldNameA.data(), newNameA.data());
        if (rc == LIBSSH2_ERROR_EAGAIN)
            WaitForSshIo(cs);
    } while (rc == LIBSSH2_ERROR_EAGAIN);
    return (rc == 0) ? SFTP_OK : SFTP_FAILED;
}

int SftpSetAttr(pConnectSettings cs, LPCSTR RemoteName, int NewAttr)
{
    if (!cs || !RemoteName || !RemoteName[0])
        return SFTP_FAILED;
    if (IsPhpAgentTransport(cs))
        return SFTP_OK;  // PHP agent has no POSIX file mode API
    if (cs->scponly) {
        std::string nameStr(RemoteName);
        std::replace(nameStr.begin(), nameStr.end(), '\\', '/');
        if (!ShellCommandIsSafe(nameStr))
            return SFTP_FAILED;
        std::string cmd = (NewAttr & 0x01) ? "chmod a-w '" : "chmod u+w '";
        cmd += string_util::ShellQuoteSingle(nameStr) + "'";
        return SftpQuoteCommand2(cs, nullptr, cmd.c_str(), nullptr, 0) == 0 ? SFTP_OK : SFTP_FAILED;
    }
    if (!cs->sftpsession)
        return SFTP_FAILED;

    std::string nameStr(RemoteName);
    std::replace(nameStr.begin(), nameStr.end(), '\\', '/');

    // Fetch current permissions via lstat so we can do a RMW on the mode bits.
    LIBSSH2_SFTP_ATTRIBUTES attrs{};
    int rc = 0;
    do {
        rc = cs->sftpsession->lstat(nameStr.c_str(), &attrs);
        if (rc == LIBSSH2_ERROR_EAGAIN)
            WaitForSshIo(cs);
    } while (rc == LIBSSH2_ERROR_EAGAIN);

    if (rc != 0 || !(attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS))
        return SFTP_FAILED;

    // Map Windows FILE_ATTRIBUTE_READONLY (0x01) onto Unix write-bit mask.
    // Preserve all other bits; only toggle write bits (0222).
    const bool makeReadOnly = (NewAttr & 0x01) != 0;
    if (makeReadOnly)
        attrs.permissions &= ~(unsigned long)0222;   // remove all write bits
    else
        attrs.permissions |=  (unsigned long)0200;   // restore at least owner write

    attrs.flags = LIBSSH2_SFTP_ATTR_PERMISSIONS;
    do {
        rc = cs->sftpsession->setstat(nameStr.c_str(), &attrs);
        if (rc == LIBSSH2_ERROR_EAGAIN)
            WaitForSshIo(cs);
    } while (rc == LIBSSH2_ERROR_EAGAIN);

    return (rc == 0) ? SFTP_OK : SFTP_FAILED;
}

int SftpSetDateTimeW(pConnectSettings cs, LPCWSTR RemoteName, LPFILETIME LastWriteTime, LPFILETIME LastAccessTime)
{
    if (!cs || !RemoteName || (!LastWriteTime && !LastAccessTime) || IsPhpAgentTransport(cs))
        return SFTP_FAILED;

    std::string nameA(wdirtypemax, '\0');
    CopyStringW2A(cs, RemoteName, nameA.data(), nameA.size());
    ReplaceBackslashBySlash(nameA.data());

    if (cs->scponly) {
        if (!LastWriteTime)
            return SFTP_FAILED;
        return ShellSetRemoteMtime(cs, nameA.c_str(), GetUnixTime(LastWriteTime)) ? SFTP_OK : SFTP_FAILED;
    }

    LIBSSH2_SFTP_ATTRIBUTES attr{};
    attr.flags = LIBSSH2_SFTP_ATTR_ACMODTIME;
    LIBSSH2_SFTP_ATTRIBUTES existing{};
    int statRc;
    do {
        statRc = cs->sftpsession->stat(nameA.data(), &existing);
        if (statRc == LIBSSH2_ERROR_EAGAIN) WaitForSshIo(cs);
    } while (statRc == LIBSSH2_ERROR_EAGAIN);
    if (statRc != 0) return SFTP_FAILED;
    attr.mtime = LastWriteTime ? GetUnixTime(LastWriteTime) : existing.mtime;
    attr.atime = LastAccessTime ? GetUnixTime(LastAccessTime) : existing.atime;
    int rc = 0;
    do {
        rc = cs->sftpsession->setstat(nameA.data(), &attr);
        if (rc == LIBSSH2_ERROR_EAGAIN)
            WaitForSshIo(cs);
    } while (rc == LIBSSH2_ERROR_EAGAIN);
    return (rc == 0) ? SFTP_OK : SFTP_FAILED;
}

void SftpGetLastActivePathW(pConnectSettings cs, LPWSTR RelativePath, size_t maxlen)
{
    if (!RelativePath || maxlen == 0)
        return;
    RelativePath[0] = 0;
    if (!cs)
        return;
    wcslcpy(RelativePath, cs->lastactivepath, maxlen - 1);
}

bool SftpChmodW(pConnectSettings cs, LPCWSTR RemoteName, LPCWSTR chmod)
{
    if (!cs || !RemoteName || !chmod || !chmod[0])
        return false;

    unsigned long mode = 0;
    for (const wchar_t* p = chmod; *p; ++p) {
        if (*p < L'0' || *p > L'7') return false;
        mode = mode * 8 + (*p - L'0');
        if (mode > 07777) return false;
    }
    if (IsPhpAgentTransport(cs)) return false;
    const std::string pathA = ToRemotePathA(cs, RemoteName);
    if (!cs->scponly) {
        if (!cs->sftpsession) return false;
        LIBSSH2_SFTP_ATTRIBUTES attrs{};
        attrs.flags = LIBSSH2_SFTP_ATTR_PERMISSIONS;
        attrs.permissions = mode;
        return WaitForOperation([&] { return cs->sftpsession->setstat(pathA.c_str(), &attrs); }, 15000, cs) == 0;
    }
    std::wstring pathW(RemoteName);
    std::replace(pathW.begin(), pathW.end(), L'\\', L'/');
    std::wstring cmd = L"chmod ";
    cmd += chmod;
    cmd += L" '";
    cmd += string_util::ShellQuoteSingleW(pathW);
    cmd += L"'";
    return SftpQuoteCommand2W(cs, nullptr, cmd.c_str(), nullptr, 0) == 0;
}

bool SftpLinkFolderTargetW(pConnectSettings cs, LPWSTR RemoteName, size_t maxlen)
{
    if (!cs || !RemoteName || maxlen < 2)
        return false;

    const std::wstring_view remoteView(RemoteName);
    // Match only the synthetic "~" home shortcut added at root or /home, not arbitrary files named "~".
    const bool isTildeHome = (remoteView == L"\\~" || remoteView == L"/~" || remoteView == L"~" ||
                              remoteView == L"\\home\\~" || remoteView == L"/home/~");

    // Real SFTP symlink: resolve via readlink + realpath.
    if (!isTildeHome && cs->sftpsession) {
        std::array<char, wdirtypemax> pathA{};
        CopyStringW2A(cs, RemoteName, pathA.data(), pathA.size() - 1);
        // Normalize separators to forward slashes.
        for (char* p = pathA.data(); *p; ++p)
            if (*p == '\\') *p = '/';

        std::string targetBuf(wdirtypemax, '\0');
        int rc = 0;
        const SYSTICKS start = get_sys_ticks();
        do {
            rc = cs->sftpsession->symlink(pathA.data(), targetBuf.data(),
                                          static_cast<unsigned>(targetBuf.size()) - 1,
                                          LIBSSH2_SFTP_READLINK);
            if (rc == LIBSSH2_ERROR_EAGAIN)
                WaitForSshIo(cs);
        } while (rc == LIBSSH2_ERROR_EAGAIN && get_ticks_between(start) < 5000);

        if (rc <= 0)
            return false;
        targetBuf.resize(static_cast<size_t>(rc));

        // Resolve relative symlink against parent directory.
        if (targetBuf[0] != '/') {
            std::string parent(pathA.data());
            const size_t slash = parent.rfind('/');
            parent = (slash != std::string::npos) ? parent.substr(0, slash + 1) : "/";
            targetBuf = parent + targetBuf;
        }

        // Canonicalize via realpath.
        std::string realBuf(wdirtypemax, '\0');
        const SYSTICKS start2 = get_sys_ticks();
        do {
            rc = cs->sftpsession->realpath(targetBuf.c_str(), realBuf.data(),
                                           static_cast<int>(realBuf.size()) - 1);
            if (rc == LIBSSH2_ERROR_EAGAIN)
                WaitForSshIo(cs);
        } while (rc == LIBSSH2_ERROR_EAGAIN && get_ticks_between(start2) < 5000);

        if (rc > 0) {
            realBuf[static_cast<size_t>(rc)] = '\0';
            CopyStringA2W(cs, realBuf.data(), RemoteName, maxlen);
        } else {
            CopyStringA2W(cs, targetBuf.c_str(), RemoteName, maxlen);
        }
        ReplaceSlashByBackslashW(RemoteName);
        return true;
    }

    if (!isTildeHome)
        return false;

    // --- PHP agent transport: no realpath API available, fall back to server root ---
    if (IsPhpAgentTransport(cs)) {
        wcslcpy(RemoteName, L"/", maxlen - 1);
        return true;
    }

    // --- SCP-only mode: resolve home dir via persistent shell using `echo ~` ---
    if (cs->scponly) {
        if (!EnsureScpShell(cs))
            return false;
        ISshChannel* channel = cs->scpShellChannel.get();
        if (!channel)
            return false;

        const std::string beginMarker = ShellMarker(kScpListBeginMarker);
        const std::string endMarker   = ShellMarker(kScpListEndMarker);
        std::string cmd = "echo \"" + beginMarker + "\"; echo ~; " + ShellEchoMarker(endMarker) + "\n";

        size_t written = 0;
        const auto t0 = std::chrono::steady_clock::now();
        while (written < cmd.size()) {
            int n = static_cast<int>(channel->write(cmd.data() + written, cmd.size() - written));
            if (n > 0) {
                written += n;
                continue;
            }
            if (n != LIBSSH2_ERROR_EAGAIN)
                return false;
            if (std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - t0).count() > kScpWriteTimeoutMs)
                return false;
            WaitForSshIo(cs);
        }

        std::vector<std::string> lines;
        ScpReadCommandOutput(cs, endMarker.c_str(), lines, kScpReadTimeoutMs, beginMarker.c_str());

        for (const auto& line : lines) {
            if (line.find(kScpListEndMarker) != std::string::npos)
                continue;
            std::string home = line;
            // Strip trailing whitespace / CR / LF
            while (!home.empty() && (home.back() == '\r' || home.back() == '\n' || home.back() == ' '))
                home.pop_back();
            if (home.empty() || home[0] != '/')
                continue;
            CopyStringA2W(cs, home.c_str(), RemoteName, maxlen);
            ReplaceSlashByBackslashW(RemoteName);
            return true;
        }
        return false;
    }

    // --- Standard SFTP: use realpath(".") to resolve the server-side home directory ---
    if (!cs->sftpsession)
        return false;

    std::string realBuf(wdirtypemax, '\0');
    int rc = 0;
    const SYSTICKS start = get_sys_ticks();
    do {
        rc = cs->sftpsession->realpath(".", realBuf.data(),
                                         static_cast<int>(realBuf.size()) - 1);
        if (rc == LIBSSH2_ERROR_EAGAIN)
            WaitForSshIo(cs);
    } while (rc == LIBSSH2_ERROR_EAGAIN && get_ticks_between(start) < 5000);

    if (rc > 0 && static_cast<size_t>(rc) < realBuf.size() && static_cast<size_t>(rc) < maxlen) {
        realBuf[static_cast<size_t>(rc)] = '\0';
        CopyStringA2W(cs, realBuf.data(), RemoteName, maxlen);
        ReplaceSlashByBackslashW(RemoteName);
        return true;
    }

    return false;
}

void SftpShowPropertiesW(pConnectSettings cs, LPCWSTR remotename)
{
    (void)cs;
    (void)remotename;
}

void SftpSetTransferModeW(LPCWSTR mode)
{
    if (!mode || !mode[0])
        return;
    WCHAR ch = mode[0];
    if (ch >= L'a' && ch <= L'z')
        ch = static_cast<WCHAR>(ch - (L'a' - L'A'));
    Global_TransferMode = static_cast<char>(ch & 0xFF);
    if (Global_TransferMode == 'X') {
        wcslcpy(Global_TextTypes.data(), mode + 1, Global_TextTypes.size() - 1);
    }
}

bool SftpSupportsResume(pConnectSettings ConnectSettings)
{
    return ConnectSettings && !ConnectSettings->scponly &&
        ConnectSettings->transfermode != static_cast<int>(sftp::TransferMode::smb_lan);
}

namespace {

enum ChecksumTool { kChecksumNotAsked = 0, kChecksumNone, kChecksumSha256sum, kChecksumOpenssl };

constexpr size_t kMaxChecksumJobs = 6;
constexpr DWORD kChecksumProbeTimeoutMs = 10000;
constexpr size_t kChecksumOutputMax = 4096;

bool ChecksumsPossible(pConnectSettings cs)
{
    return cs && cs->session && !cs->shell_transfer_force &&
           !IsPhpAgentTransport(cs) && !IsLanPairTransport(cs);
}

std::vector<std::string> RunQuietCommand(pConnectSettings cs, const char* command, DWORD timeoutMs)
{
    std::vector<std::string> lines;
    auto channel = ConnectChannel(cs->session.get(), cs->sock);
    if (!channel || !SendChannelCommand(cs->session.get(), channel.get(), command, cs->sock))
        return lines;

    std::string out;
    std::array<char, 1024> buf{};
    const SYSTICKS start = get_sys_ticks();
    while (true) {
        const ssize_t rc = channel->read(buf.data(), buf.size());
        if (rc > 0) {
            if (out.size() < kChecksumOutputMax)
                out.append(buf.data(), static_cast<size_t>(rc));
            continue;
        }
        if (rc != LIBSSH2_ERROR_EAGAIN || channel->eof())
            break;
        if (get_ticks_between(start) > static_cast<int>(timeoutMs))
            return lines;
        WaitForSshIo(cs);
    }

    size_t pos = 0;
    while (pos < out.size()) {
        size_t end = out.find('\n', pos);
        if (end == std::string::npos)
            end = out.size();
        std::string line = out.substr(pos, end - pos);
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        lines.push_back(std::move(line));
        pos = end + 1;
    }
    return lines;
}

int ChecksumToolFor(pConnectSettings cs)
{
    if (cs->checksumTool != kChecksumNotAsked)
        return cs->checksumTool;
    const auto lines = RunQuietCommand(cs,
        "command -v sha256sum >/dev/null 2>&1 && echo sha256sum; "
        "command -v openssl >/dev/null 2>&1 && echo openssl",
        kChecksumProbeTimeoutMs);
    int tool = kChecksumNone;
    for (const std::string& line : lines) {
        if (line == "sha256sum") {
            tool = kChecksumSha256sum;
            break;
        }
        if (line == "openssl")
            tool = kChecksumOpenssl;
    }
    cs->checksumTool = tool;
    SFTP_LOG("CHECKSUM", "server tool: %s",
             tool == kChecksumSha256sum ? "sha256sum" : tool == kChecksumOpenssl ? "openssl" : "none");
    return tool;
}

bool ParseSha256Output(const std::string& out, std::string& hex)
{
    size_t pos = 0;
    while (pos < out.size()) {
        size_t end = out.find('\n', pos);
        if (end == std::string::npos)
            end = out.size();
        std::string_view line(out.data() + pos, end - pos);
        if (!line.empty() && line.front() == '\\')
            line.remove_prefix(1);
        const std::string_view word = line.substr(0, line.find_first_of(" \t\r"));
        if (word.size() == 64 &&
            std::all_of(word.begin(), word.end(), [](char c) { return isxdigit(static_cast<unsigned char>(c)) != 0; })) {
            hex.assign(word);
            std::transform(hex.begin(), hex.end(), hex.begin(),
                           [](char c) { return static_cast<char>(tolower(static_cast<unsigned char>(c))); });
            return true;
        }
        pos = end + 1;
    }
    return false;
}

} // namespace

int SftpServerSupportsChecksumsW(pConnectSettings ConnectSettings, LPCWSTR RemoteName)
{
    (void)RemoteName;
    const bool possible = ChecksumsPossible(ConnectSettings);
    SFTP_LOG("CHECKSUM", "supported types asked: possible=%d", possible ? 1 : 0);
    if (!possible)
        return 0;
    const int tool = ChecksumToolFor(ConnectSettings);
    return (tool == kChecksumSha256sum || tool == kChecksumOpenssl) ? FS_CHK_SHA256 : 0;
}

HANDLE SftpStartFileChecksumW(int ChecksumType, pConnectSettings ConnectSettings, LPCWSTR RemoteName)
{
    pConnectSettings cs = ConnectSettings;
    if (ChecksumType != FS_CHK_SHA256 || !RemoteName || !ChecksumsPossible(cs))
        return nullptr;
    const int tool = ChecksumToolFor(cs);
    if (tool != kChecksumSha256sum && tool != kChecksumOpenssl)
        return nullptr;
    if (cs->checksumJobs.size() >= kMaxChecksumJobs) {
        SFTP_LOG("CHECKSUM", "refused: %zu checksums already running", cs->checksumJobs.size());
        return nullptr;
    }

    const std::string path = ToRemotePathA(cs, RemoteName);
    if (path.empty() || !ShellCommandIsSafe(path))
        return nullptr;
    std::string command = (tool == kChecksumSha256sum) ? "sha256sum '" : "openssl dgst -sha256 -r '";
    command += string_util::ShellQuoteSingle(path);
    command += "' 2>/dev/null";

    auto job = std::make_unique<ChecksumJob>();
    job->channel = ConnectChannel(cs->session.get(), cs->sock);
    if (!job->channel || !SendChannelCommand(cs->session.get(), job->channel.get(), command.c_str(), cs->sock)) {
        SFTP_LOG("CHECKSUM", "start failed");
        return nullptr;
    }
    HANDLE handle = job.get();
    cs->checksumJobs.push_back(std::move(job));
    SFTP_LOG("CHECKSUM", "started (%zu running)", cs->checksumJobs.size());
    return handle;
}

int SftpGetFileChecksumResultW(bool WantResult, HANDLE ChecksumHandle, pConnectSettings ConnectSettings, LPSTR checksum, size_t maxlen)
{
    if (checksum && maxlen > 0)
        checksum[0] = 0;
    pConnectSettings cs = ConnectSettings;
    if (!cs || !ChecksumHandle)
        return FS_CHK_ERR_FAIL;

    const auto it = std::find_if(cs->checksumJobs.begin(), cs->checksumJobs.end(),
        [&](const std::unique_ptr<ChecksumJob>& j) { return j.get() == ChecksumHandle; });
    if (it == cs->checksumJobs.end()) {
        SFTP_LOG("CHECKSUM", "result asked for unknown handle");
        return FS_CHK_ERR_FAIL;
    }
    const auto finish = [&](int rc) {
        cs->checksumJobs.erase(it);
        return rc;
    };
    if (!WantResult)
        return finish(FS_CHK_ERR_FAIL);

    ChecksumJob& job = **it;
    std::array<char, 512> buf{};
    while (true) {
        const ssize_t rc = job.channel->read(buf.data(), buf.size());
        if (rc > 0) {
            if (job.output.size() < kChecksumOutputMax)
                job.output.append(buf.data(), static_cast<size_t>(rc));
            continue;
        }
        if (rc == LIBSSH2_ERROR_EAGAIN && !job.channel->eof())
            return FS_CHK_ERR_BUSY;
        break;
    }

    std::string hex;
    if (!ParseSha256Output(job.output, hex) || !checksum || maxlen <= hex.size()) {
        SFTP_LOG("CHECKSUM", "no hash in reply (%zu bytes)", job.output.size());
        return finish(FS_CHK_ERR_FAIL);
    }
    strlcpy(checksum, hex.c_str(), maxlen);
    SFTP_LOG("CHECKSUM", "done");
    return finish(0);
}
