#include "global.h"
#include <windows.h>
#include <vector>
#include <array>
#include <memory>
#include <string>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include "SftpClient.h"
#include "PluginEntryPoints.h"
#include "SftpInternal.h"
#include "TransferUtils.h"
#include "IUserFeedback.h"
#include "ScpTransfer.h"
#include "ScpTransferInternal.h"
#include "res/resource.h"
#include "LngLoader.h"

extern HINSTANCE hinst;

namespace {

static std::string LngStrA(UINT id, const char* fallback)
{
    const char* s = LngGetString(id);
    if (s) return s;
    std::array<char, 512> buf{};
    const int n = LoadStringA(hinst, id, buf.data(), static_cast<int>(buf.size()) - 1);
    return n > 0 ? std::string(buf.data(), static_cast<size_t>(n)) : (fallback ? fallback : "");
}

// SFTP_MAX_READ_SIZE, SFTP_MAX_WRITE_SIZE, SFTP_SCP_BLOCK_SIZE,
// SFTP_SCP_READ_IDLE_TIMEOUT_MS, SFTP_SCP_WRITE_IDLE_TIMEOUT_MS
// are defined in ScpTransferInternal.h
constexpr int SFTP_SCP_CHANNEL_OPEN_TIMEOUT_MS = 20000;
constexpr int64_t SFTP_SPEED_STATS_MIN_BYTES = 300LL * 1000LL * 1000LL;
constexpr int RECV_BLOCK_SIZE = 32768;

// Helper: wait for SCP I/O with timeout
template<typename F>
bool ScpWaitFor(pConnectSettings cs, bool forWrite, DWORD timeoutMs, F&& op)
{
    (void)forWrite;
    const auto start = std::chrono::steady_clock::now();
    int rc;
    do {
        rc = op();
        if (rc >= 0)
            return true;
        if (rc != LIBSSH2_ERROR_EAGAIN)
            return false;
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count();
        if (elapsed > timeoutMs)
            return false;
        WaitForSshIo(cs);
    } while (true);
}

// RAII for SCP channel with automatic cleanup
class ScpChannel {
public:
    ScpChannel(std::unique_ptr<ISshChannel> ch, pConnectSettings cs)
        : channel_(std::move(ch)), cs_(cs) {}

    ~ScpChannel() {
        if (channel_) {
            // Attempt graceful shutdown
            ScpWaitFor(cs_, true, SFTP_SCP_WRITE_IDLE_TIMEOUT_MS,
                       [this] { return channel_->sendEof(); });
            ScpWaitFor(cs_, false, SFTP_SCP_READ_IDLE_TIMEOUT_MS,
                       [this] { return channel_->waitEof(); });
            channel_->channelClose();
            channel_->channelFree();
        }
    }

    ScpChannel(const ScpChannel&) = delete;
    ScpChannel& operator=(const ScpChannel&) = delete;

    ISshChannel* get() const { return channel_.get(); }
    ISshChannel* release() { return channel_.release(); }

    bool WriteAll(const char* data, size_t len, DWORD timeoutMs) {
        size_t sent = 0;
        while (sent < len) {
            if (!ScpWaitFor(cs_, true, timeoutMs, [&] {
                    int w = static_cast<int>(channel_->write(data + sent, len - sent));
                    if (w > 0) sent += w;
                    return w;
                })) {
                return false;
            }
        }
        return true;
    }

    bool ReadByte(char& out, DWORD timeoutMs) {
        return ScpWaitFor(cs_, false, timeoutMs, [&] {
            int r = static_cast<int>(channel_->read(&out, 1));
            // EOF (r == 0) must NEVER be treated as success / 0x00 ACK.
            return r == 1 ? 1 : (r == 0 ? -1 : r);
        });
    }

    bool ReadLine(std::string& out, DWORD timeoutMs) {
        out.clear();
        const auto start = std::chrono::steady_clock::now();
        while (true) {
            char ch = 0;
            if (!ScpWaitFor(cs_, false, timeoutMs, [&] {
                    int r = static_cast<int>(channel_->read(&ch, 1));
                    return r == 1 ? 1 : (r == 0 ? -1 : r);
                })) {
                return false;
            }
            if (ch == '\n')
                return true;
            if (ch != '\r')
                out.push_back(ch);
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start).count();
            if (elapsed > timeoutMs)
                return false;
        }
    }

    bool SendAck(DWORD timeoutMs) {
        static const char ack = 0;
        return WriteAll(&ack, 1, timeoutMs);
    }

    bool ReadAck(std::string& err, DWORD timeoutMs) {
        char code = 0;
        if (!ReadByte(code, timeoutMs))
            return false;
        if (code == 0)
            return true;
        if (code == 1 || code == 2) {
            std::string line;
            if (ReadLine(line, timeoutMs))
                err = line;
            else
                err = LngStrA(IDS_SCP_PROTOCOL_ERROR, "SCP protocol error.");
            return false;
        }
        err = LngStrA(IDS_SCP_PROTOCOL_ERROR, "SCP protocol error.");
        return false;
    }

private:
    std::unique_ptr<ISshChannel> channel_;
    pConnectSettings cs_;
};

bool ParseScpCLine(const std::string& line, int64_t& outSize, std::string& outName)
{
    if (line.size() < 3 || line[0] != 'C')
        return false;
    const char* p = line.c_str() + 1;
    while (*p == ' ') ++p;
    while (*p >= '0' && *p <= '7') ++p;
    if (*p != ' ') return false;
    ++p;
    char* end = nullptr;
    long long sz = std::strtoll(p, &end, 10);
    if (!end || *end != ' ' || sz < 0) return false;
    ++end;
    outName.assign(end);
    outSize = static_cast<int64_t>(sz);
    return true;
}

bool IsScpTimeLine(const std::string& rest)
{
    int numbers = 0;
    size_t i = 0;
    while (i < rest.size()) {
        if (rest[i] < '0' || rest[i] > '9')
            return false;
        while (i < rest.size() && rest[i] >= '0' && rest[i] <= '9')
            ++i;
        ++numbers;
        if (i < rest.size()) {
            if (rest[i] != ' ')
                return false;
            ++i;
        }
    }
    return numbers == 4;
}

} // anonymous namespace



void ShowTransferSpeedIfLarge(LPCSTR prefix, int64_t bytesTransferred, SYSTICKS starttime)
{
    if (bytesTransferred < SFTP_SPEED_STATS_MIN_BYTES)
        return;

    const int elapsedMs = get_ticks_between(starttime);
    if (elapsedMs <= 0)
        return;

    const double seconds = static_cast<double>(elapsedMs) / 1000.0;
    const double mibPerSec = (static_cast<double>(bytesTransferred) / (1024.0 * 1024.0)) / seconds;

    ShowStatus(std::format("{} speed: {:.2f} MiB/s", prefix ? prefix : "Transfer", mibPerSec).c_str());
}

bool ScpWaitIo(pConnectSettings cs, bool forWrite)
{
    (void)forWrite;
    return WaitForSshIo(cs);
}

bool ScpWriteAll(ISshChannel* channel, pConnectSettings cs, const char* data, size_t len, DWORD timeoutMs)
{
    if (!channel || !data || !cs)
        return false;

    size_t sent = 0;
    const auto start = std::chrono::steady_clock::now();
    while (sent < len) {
        const int rc = static_cast<int>(channel->write(data + sent, len - sent));
        if (rc > 0) {
            sent += static_cast<size_t>(rc);
            continue;
        }
        if (rc != LIBSSH2_ERROR_EAGAIN)
            return false;
        if (EscapePressed())
            return false;
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count();
        if (elapsed > static_cast<long long>(timeoutMs))
            return false;
        ScpWaitIo(cs, true);
    }
    return true;
}

bool ScpReadByte(ISshChannel* channel, pConnectSettings cs, char* outByte, DWORD timeoutMs)
{
    if (!channel || !cs || !outByte)
        return false;

    const auto start = std::chrono::steady_clock::now();
    while (true) {
        const int rc = static_cast<int>(channel->read(outByte, 1));
        if (rc == 1)
            return true;
        if (rc != LIBSSH2_ERROR_EAGAIN)
            return false;
        if (EscapePressed())
            return false;
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count();
        if (elapsed > static_cast<long long>(timeoutMs))
            return false;
        ScpWaitIo(cs, false);
    }
}

bool ScpReadLine(ISshChannel* channel, pConnectSettings cs, std::string& outLine, DWORD timeoutMs)
{
    outLine.clear();
    char ch = 0;
    while (ScpReadByte(channel, cs, &ch, timeoutMs)) {
        if (ch == '\n')
            return true;
        if (ch != '\r')
            outLine.push_back(ch);
    }
    return false;
}

bool ScpSendAck(ISshChannel* channel, pConnectSettings cs)
{
    static const char ack = 0;
    return ScpWriteAll(channel, cs, &ack, 1, SFTP_SCP_WRITE_IDLE_TIMEOUT_MS);
}

bool ScpReadAck(ISshChannel* channel, pConnectSettings cs, std::string& err)
{
    err.clear();
    char code = 0;
    if (!ScpReadByte(channel, cs, &code, SFTP_SCP_READ_IDLE_TIMEOUT_MS))
        return false;
    if (code == 0)
        return true;

    if (code == 1 || code == 2) {
        if (!ScpReadLine(channel, cs, err, SFTP_SCP_READ_IDLE_TIMEOUT_MS))
            err = LngStrA(IDS_SCP_PROTOCOL_ERROR, "SCP protocol error.");
        return false;
    }

    err = LngStrA(IDS_SCP_PROTOCOL_ERROR, "SCP protocol error.");
    return false;
}

bool ScpReadFirstAck(ISshChannel* channel, pConnectSettings cs, std::string& err)
{
    err.clear();
    for (int lines = 0; lines <= kScpNoiseLinesMax; ++lines) {
        char code = 0;
        if (!ScpReadByte(channel, cs, &code, SFTP_SCP_READ_IDLE_TIMEOUT_MS))
            return false;
        if (code == 0)
            return true;
        if (code == 1 || code == 2) {
            if (!ScpReadLine(channel, cs, err, SFTP_SCP_READ_IDLE_TIMEOUT_MS))
                err = LngStrA(IDS_SCP_PROTOCOL_ERROR, "SCP protocol error.");
            return false;
        }
        std::string rest;
        if (code != '\n' && !ScpReadLine(channel, cs, rest, SFTP_SCP_READ_IDLE_TIMEOUT_MS))
            break;
        SFTP_LOG("SCP", "upload: skipped pre-ACK login-script line (%zu bytes)", rest.size() + 1);
    }
    err = LngStrA(IDS_SCP_PROTOCOL_ERROR, "SCP protocol error.");
    return false;
}

bool ContainsNonAscii(LPCWSTR text) noexcept
{
    if (!text) return false;
    for (const WCHAR* p = text; *p; ++p) {
        if (*p > 127)
            return true;
    }
    return false;
}

bool PrepareScpTransferSession(pConnectSettings cs)
{
    if (!cs) return false;
    if (cs->sock == INVALID_SOCKET || IsSocketError(cs->sock) || !cs->session) {
        Sleep(RECONNECT_SLEEP_MS);
        return ReconnectSFTPChannelIfNeeded(cs);
    }
    return true;
}

std::string BuildScpPathArgument(const std::string& path)
{
    if (path.empty()) return {};
    std::string scpTarget = path;
    if (SSH_ScpNeedQuote && scpTarget.find(' ') != std::string::npos)
        return "\"" + scpTarget + "\"";
    return scpTarget;
}

bool OpenScpDownloadChannel(pConnectSettings cs, const char* filename,
                            std::unique_ptr<ISshChannel>& outChannel,
                            libssh2_struct_stat* outInfo)
{
    const auto start = std::chrono::steady_clock::now();
    bool didReconnect = false;
    std::unique_ptr<ISshChannel> scpCh;

    do {
        scpCh = cs->session->scpRecv2(filename, outInfo);
        if (EscapePressed()) {
            cs->neednewchannel = true;
            break;
        }
        if (!scpCh) {
            const int err = cs->session->lastErrno();
            if (err == LIBSSH2_ERROR_EAGAIN) {
                const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start).count();
                if (elapsed > SFTP_SCP_CHANNEL_OPEN_TIMEOUT_MS) {
                    ShowStatusId(IDS_LOG_SCP_OPEN_TIMEOUT, nullptr, true);
                    break;
                }
                WaitForSshIo(cs);
            } else if (!didReconnect &&
                       (err == LIBSSH2_ERROR_SOCKET_DISCONNECT ||
                        err == LIBSSH2_ERROR_SOCKET_RECV ||
                        err == LIBSSH2_ERROR_SOCKET_SEND ||
                        err == LIBSSH2_ERROR_CHANNEL_OUTOFORDER)) {
                ShowStatusId(IDS_LOG_SCP_DROPPED, nullptr, true);
                auto savedFeedback = std::move(cs->feedback);
                SftpCloseConnection(cs);
                cs->feedback = std::move(savedFeedback);
                Sleep(RECONNECT_SLEEP_MS);
                if (SftpConnect(cs) == SFTP_OK) {
                    didReconnect = true;
                    continue;
                }
                break;
            } else if (err == LIBSSH2_ERROR_SCP_PROTOCOL) {
                if (cs->feedback) {
                    cs->feedback->ShowError(
                        LngStrA(IDS_SCP_EXEC_FAILED, "Cannot execute SCP to start transfer. Please make sure that SCP is installed on the server and path to it is included in PATH.\n\nYou may also try SFTP instead of SCP (uncheck 'Use SCP for all' in connection settings).").c_str(),
                        LngStrA(IDS_SCP_PROTOCOL_ERROR, "SCP Protocol Error").c_str());
                }
                break;
            } else {
                break;
            }
        }
    } while (!scpCh);

    if (!scpCh)
        return false;
    outChannel = std::move(scpCh);
    return true;
}

int ShellScpDownloadFile(pConnectSettings cs,
                         const std::string& remotePathArg,
                         LPCWSTR remoteNameW,
                         HANDLE localfile,
                         LPCWSTR localNameW,
                         bool textMode,
                         int64_t hintedFileSize,
                         int64_t* outSizeLoaded)
{
    if (!cs || !cs->session || !IsValidFileHandle(localfile) || !outSizeLoaded)
        return SFTP_FAILED;
    *outSizeLoaded = 0;

    auto channel = ConnectChannel(cs->session.get(), cs->sock);
    if (!channel)
        return SFTP_FAILED;

    std::string cmd = "scp -f '" + string_util::ShellQuoteSingle(remotePathArg) + "'";
    if (!SendExecCommand(cs, channel, cmd.c_str(), false)) {
        return SFTP_READFAILED;
    }

    ScpChannel scp(std::move(channel), cs);
    std::string err;
    if (!scp.SendAck(SFTP_SCP_WRITE_IDLE_TIMEOUT_MS)) {
        if (!err.empty()) ShowStatus(err.c_str());
        return SFTP_READFAILED;
    }

    int64_t remoteSize = hintedFileSize;
    bool gotDataHeader = false;
    DownloadTextFilter textFilter(textMode);
    std::vector<char> dataBuf(SFTP_MAX_READ_SIZE * 2);
    std::vector<char> converted;
    auto lastProgress = std::chrono::steady_clock::now();
    bool scpSpoke = false;
    int noiseLines = 0;
    const auto passOver = [&](const std::string& line) {
        if (scpSpoke || ++noiseLines > kScpNoiseLinesMax)
            return false;
        SFTP_LOG("SCP", "download: skipped pre-header login-script line (%zu bytes)", line.size());
        return true;
    };

    while (true) {
        char type = 0;
        if (!scp.ReadByte(type, SFTP_SCP_READ_IDLE_TIMEOUT_MS)) {
            return SFTP_READFAILED;
        }
        lastProgress = std::chrono::steady_clock::now();
        if (type == 'T') {
            std::string tline;
            if (!scp.ReadLine(tline, SFTP_SCP_READ_IDLE_TIMEOUT_MS))
                return SFTP_READFAILED;
            if (!IsScpTimeLine(tline)) {
                if (passOver("T" + tline))
                    continue;
                return SFTP_READFAILED;
            }
            scpSpoke = true;
            if (!scp.SendAck(SFTP_SCP_WRITE_IDLE_TIMEOUT_MS))
                return SFTP_READFAILED;
            continue;
        }
        if (type == 'E') {
            std::string eline;
            scp.ReadLine(eline, SFTP_SCP_READ_IDLE_TIMEOUT_MS);
            if (!eline.empty() && passOver("E" + eline))
                continue;
            scp.SendAck(SFTP_SCP_WRITE_IDLE_TIMEOUT_MS);
            break;
        }
        if (type == 1 || type == 2) {
            std::string errLine;
            scp.ReadLine(errLine, SFTP_SCP_READ_IDLE_TIMEOUT_MS);
            if (!errLine.empty()) ShowStatus(errLine.c_str());
            return SFTP_READFAILED;
        }
        if (type != 'C') {
            if (type == '\n' || type == '\r') {
                if (passOver(std::string()))
                    continue;
                return SFTP_READFAILED;
            }
            std::string rest;
            if (scp.ReadLine(rest, SFTP_SCP_READ_IDLE_TIMEOUT_MS) && passOver(std::string(1, type) + rest))
                continue;
            return SFTP_READFAILED;
        }

        std::string cline;
        if (!scp.ReadLine(cline, SFTP_SCP_READ_IDLE_TIMEOUT_MS)) {
            return SFTP_READFAILED;
        }
        cline.insert(cline.begin(), 'C');
        std::string remoteName;
        if (!ParseScpCLine(cline, remoteSize, remoteName)) {
            if (passOver(cline))
                continue;
            return SFTP_READFAILED;
        }
        scpSpoke = true;
        if (!scp.SendAck(SFTP_SCP_WRITE_IDLE_TIMEOUT_MS)) {
            return SFTP_READFAILED;
        }
        gotDataHeader = true;
        lastProgress = std::chrono::steady_clock::now();

        int64_t remaining = remoteSize;
        while (remaining > 0) {
            const size_t want = std::min<size_t>(static_cast<size_t>(remaining), dataBuf.size());
            int rc = static_cast<int>(scp.get()->read(dataBuf.data(), want));
            if (rc > 0) {
                lastProgress = std::chrono::steady_clock::now();
                remaining -= rc;
                converted.clear();
                textFilter.Feed(dataBuf.data(), static_cast<size_t>(rc), converted);
                if (remaining <= 0)
                    textFilter.Finish(converted);
                DWORD written = 0;
                if (!converted.empty() &&
                    (!WriteFile(localfile, converted.data(), static_cast<DWORD>(converted.size()), &written, nullptr) ||
                     written != static_cast<DWORD>(converted.size()))) {
                    return SFTP_WRITEFAILED;
                }
                *outSizeLoaded += rc;
                if (UpdatePercentBar(cs, GetPercent(*outSizeLoaded, remoteSize > 0 ? remoteSize : hintedFileSize),
                                     remoteNameW, localNameW)) {
                    return SFTP_ABORT;
                }
            } else if (rc == LIBSSH2_ERROR_EAGAIN) {
                if (EscapePressed()) return SFTP_ABORT;
                const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - lastProgress).count();
                if (elapsed > SFTP_SCP_READ_IDLE_TIMEOUT_MS) {
                    ShowStatus("SCP download stalled.");
                    return SFTP_READFAILED;
                }
                WaitForSshIo(cs);
            } else {
                return SFTP_READFAILED;
            }
        }

        char endCode = 0;
        if (!scp.ReadByte(endCode, SFTP_SCP_READ_IDLE_TIMEOUT_MS) ||
            endCode != 0 ||
            !scp.SendAck(SFTP_SCP_WRITE_IDLE_TIMEOUT_MS)) {
            return SFTP_READFAILED;
        }
        break;
    }

    return gotDataHeader ? SFTP_OK : SFTP_READFAILED;
}
