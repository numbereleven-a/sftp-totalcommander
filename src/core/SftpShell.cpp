#include "global.h"
#include <windows.h>
#include <bcrypt.h>
#include <ws2tcpip.h>
#include <array>
#include <atomic>
#include <string>
#include <vector>
#include <algorithm>
#include <chrono>
#include "SftpClient.h"
#include "PluginEntryPoints.h"
#include "fsplugin.h"
#include "ServerRegistry.h"
#include "res/resource.h"
#include "CoreUtils.h"
#include "UtfConversion.h"
#include "SftpInternal.h"
#include "ScpTransfer.h"
#include "TerminalText.h"
#include "UnicodeHelpers.h"

namespace {

// Timeout constants (in milliseconds)
constexpr DWORD kShellFlushTimeoutMs      = 1000;
constexpr DWORD kShellEofTimeoutMs        = 3000;
constexpr DWORD kShellCloseTimeoutMs      = 3000;
constexpr DWORD kShellFreeTimeoutMs       = 5000;
constexpr DWORD kScpPtyOpenTimeoutMs      = 10000;
constexpr DWORD kScpShellOpenTimeoutMs    = 15000;
constexpr DWORD kChannelReplyTimeoutMs    = 15000;
constexpr DWORD kShellEagainGraceIdleMs   = 1000;
constexpr DWORD kShellEagainGraceTotalMs  = 5000;
constexpr DWORD kQuoteProgressStartMs     = 2000;

// RAII wrapper for ISshChannel with automatic disconnect
class ScopedChannel {
public:
    explicit ScopedChannel(ISshChannel* ch, pConnectSettings cs) : channel_(ch), cs_(cs) {}
    ~ScopedChannel() { if (channel_) Disconnect(); }

    ScopedChannel(const ScopedChannel&) = delete;
    ScopedChannel& operator=(const ScopedChannel&) = delete;

    ScopedChannel(ScopedChannel&& other) noexcept
        : channel_(std::exchange(other.channel_, nullptr)), cs_(other.cs_) {}

    ISshChannel* get() const noexcept { return channel_; }
    ISshChannel* release() noexcept { return std::exchange(channel_, nullptr); }

private:
    void Disconnect() noexcept
    {
        if (!cs_ || !channel_)
            return;

        WaitForOperation([this] { return channel_->flush(); }, kShellFlushTimeoutMs / 2, cs_);
        WaitForOperation([this] { return channel_->sendEof(); }, kShellEofTimeoutMs / 3, cs_);
        WaitForOperation([this] { return channel_->waitEof(); }, kShellEofTimeoutMs / 3, cs_);
        WaitForOperation([this] { return channel_->channelClose(); }, kShellCloseTimeoutMs / 3, cs_);
        WaitForOperation([this] { return channel_->channelFree(); }, kShellFreeTimeoutMs / 5, cs_);
        delete channel_;
    }

    ISshChannel* channel_;
    pConnectSettings cs_;
};

// Trim leading whitespace and control characters
std::string_view TrimLeft(std::string_view sv) noexcept
{
    const auto pos = sv.find_first_not_of(" \t\r\n");
    return (pos == std::string_view::npos) ? std::string_view{} : sv.substr(pos);
}

// Check if line looks like an echoed command or prompt
bool IsEchoOrPromptLine(std::string_view line) noexcept
{
    line = TrimLeft(line);
    if (line.empty())
        return false;
    if (line.substr(0, 5) == "echo " || line.find("$ echo ") != std::string_view::npos)
        return true;
    return false;
}

void StripEscapeSequencesLocalA(LPSTR msgbuf)
{
    if (!msgbuf || !msgbuf[0])
        return;
    std::string tmp(msgbuf);
    StripEscapeSequences(tmp);
    strlcpy(msgbuf, tmp.c_str(), tmp.size() + 1);
}

} // anonymous namespace

void StripEscapeSequences(std::string& str)
{
    str = terminal_text::DecodeOctalEscapes(terminal_text::StripControls(str));
}

void StripEscapeSequences(LPSTR msgbuf)
{
    if (!msgbuf)
        return;
    StripEscapeSequencesLocalA(msgbuf);
}

void DisconnectShell(ISshChannel* channel)
{
    if (!channel)
        return;
    WaitForOperation([channel] { return channel->flush(); }, kShellFlushTimeoutMs, nullptr);
    WaitForOperation([channel] { return channel->sendEof(); }, kShellEofTimeoutMs, nullptr);
    WaitForOperation([channel] { return channel->waitEof(); }, kShellEofTimeoutMs, nullptr);
    WaitForOperation([channel] { return channel->channelClose(); }, kShellCloseTimeoutMs, nullptr);
    WaitForOperation([channel] { return channel->channelFree(); }, kShellFreeTimeoutMs, nullptr);
}

std::unique_ptr<ISshChannel> ConnectChannel(ISshSession* session, SOCKET sock)
{
    if (!session)
        return nullptr;

    session->setBlocking(0);
    if (sock != INVALID_SOCKET)
        SetBlockingSocket(sock, false);

    const auto start = std::chrono::steady_clock::now();
    std::unique_ptr<ISshChannel> channel;

    do {
        channel = session->openChannel();
        if (channel)
            break;

        const int err = session->lastErrno();
        if (err != LIBSSH2_ERROR_EAGAIN)
            break;

        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count();
        if (elapsed > 12000) // kOpenChannelTimeoutMs
            break;

        if (sock != INVALID_SOCKET)
            IsSocketReadable(sock);
        else
            Sleep(50);
    } while (!channel);

    if (!channel) {
        std::string errmsg = "Unable to open a session";
        const int err = session->lastErrno();
        switch (err) {
            case LIBSSH2_ERROR_ALLOC:          errmsg += ": internal memory allocation call failed"; break;
            case LIBSSH2_ERROR_SOCKET_SEND:    errmsg += ": Unable to send data on socket"; break;
            case LIBSSH2_ERROR_SOCKET_RECV:    errmsg += ": Unable to receive data on socket"; break;
            case LIBSSH2_ERROR_CHANNEL_FAILURE: errmsg += ": Channel failure"; break;
            default:                            errmsg += ": Error code " + std::to_string(err); break;
        }
        ShowStatus(errmsg.c_str());
        return nullptr;
    }

    channel->setBlocking(0);
    return channel;
}

bool SendChannelCommandNoEof([[maybe_unused]] ISshSession* session, ISshChannel* channel, const char* command, SOCKET sock)
{
    pConnectSettings waitCtx = nullptr;
    tConnectSettings tempCtx{};
    if (sock != INVALID_SOCKET) {
        tempCtx.sock = sock;
        waitCtx = &tempCtx;
    }
    int rc = WaitForOperation([&] { return channel->exec(command); }, SSH_AUTH_STAGE_TIMEOUT_MS, waitCtx);
    if (rc < 0)
        return false;

    rc = WaitForOperation([&] { return channel->flush(); }, SSH_AUTH_STAGE_TIMEOUT_MS, waitCtx);
    return rc >= 0;
}

bool SendChannelCommand(ISshSession* session, ISshChannel* channel, const char* command, SOCKET sock)
{
    if (!SendChannelCommandNoEof(session, channel, command, sock))
        return false;
    pConnectSettings waitCtx = nullptr;
    tConnectSettings tempCtx{};
    if (sock != INVALID_SOCKET) {
        tempCtx.sock = sock;
        waitCtx = &tempCtx;
    }
    WaitForOperation([&] { return channel->sendEof(); }, SSH_AUTH_STAGE_TIMEOUT_MS, waitCtx);
    return true;
}

namespace {

constexpr char kLoginNoiseMarker[] = "__SFTPPLUG_LOGIN_NOISE__";
constexpr DWORD kLoginNoiseTimeoutMs = 10000;
constexpr size_t kLoginNoiseMax = 16384;

// Wraps an ISshChannel when initial bytes were read ahead while checking for
// login-script noise and turned out to be real command output.
class PendingOutputChannel final : public ISshChannel {
public:
    PendingOutputChannel(std::unique_ptr<ISshChannel> inner, std::string pending)
        : inner_(std::move(inner)), pending_(std::move(pending)) {}

    ssize_t read(char* buf, size_t len) override
    {
        if (pos_ < pending_.size()) {
            const size_t n = (std::min)(len, pending_.size() - pos_);
            memcpy(buf, pending_.data() + pos_, n);
            pos_ += n;
            return static_cast<ssize_t>(n);
        }
        return inner_->read(buf, len);
    }
    ssize_t readStderr(char* buf, size_t len) override { return inner_->readStderr(buf, len); }
    ssize_t write(const char* buf, size_t len) override { return inner_->write(buf, len); }
    ssize_t writeEx(int streamId, const char* buf, size_t len) override { return inner_->writeEx(streamId, buf, len); }
    int exec(const char* cmd) override { return inner_->exec(cmd); }
    int shell() override { return inner_->shell(); }
    int sendEof() override { return inner_->sendEof(); }
    int eof() override { return pos_ < pending_.size() ? 0 : inner_->eof(); }
    int waitEof() override { return inner_->waitEof(); }
    int channelClose() override { return inner_->channelClose(); }
    int channelFree() override { return inner_->channelFree(); }
    int flush() override { return inner_->flush(); }
    int getExitStatus() override { return inner_->getExitStatus(); }
    void setBlocking(int blocking) override { inner_->setBlocking(blocking); }
    int requestPty(const char* term, unsigned termLen, const char* modes, unsigned modesLen,
                   int width, int height, int widthPx, int heightPx) override
    {
        return inner_->requestPty(term, termLen, modes, modesLen, width, height, widthPx, heightPx);
    }

private:
    std::unique_ptr<ISshChannel> inner_;
    std::string pending_;
    size_t pos_ = 0;
};

} // anonymous namespace

void LearnLoginNoise(pConnectSettings cs)
{
    if (!cs || !cs->session || !cs->loginNoiseHandling || cs->loginNoiseState != 0)
        return;
    cs->loginNoiseState = 1;

    auto channel = ConnectChannel(cs->session.get(), cs->sock);
    if (!channel)
        return;
    const std::string command = std::string("echo ") + kLoginNoiseMarker;
    if (!SendChannelCommand(cs->session.get(), channel.get(), command.c_str(), cs->sock))
        return;

    std::string out;
    std::array<char, 1024> buf{};
    const SYSTICKS start = get_sys_ticks();
    while (out.size() < kLoginNoiseMax) {
        const ssize_t rc = channel->read(buf.data(), buf.size());
        if (rc > 0) {
            out.append(buf.data(), static_cast<size_t>(rc));
            continue;
        }
        if (rc != LIBSSH2_ERROR_EAGAIN || channel->eof())
            break;
        if (get_ticks_between(start) > static_cast<int>(kLoginNoiseTimeoutMs))
            break;
        WaitForSshIo(cs);
    }

    const size_t at = out.find(kLoginNoiseMarker);
    if (at == std::string::npos || (at > 0 && out[at - 1] != '\n')) {
        SFTP_LOG("SHELL", "login script check: no answer to echo, taken as quiet");
        return;
    }
    if (at == 0) {
        SFTP_LOG("SHELL", "login script check: quiet");
        return;
    }
    cs->loginNoise = out.substr(0, at);
    cs->loginNoiseState = 2;
    SFTP_LOG("SHELL", "login script prints %zu bytes before every command; stripping", at);
}

bool SendExecCommand(pConnectSettings cs, std::unique_ptr<ISshChannel>& channel, const char* command, bool sendEof)
{
    if (!cs || !channel)
        return false;
    LearnLoginNoise(cs);
    const bool sent = sendEof
        ? SendChannelCommand(cs->session.get(), channel.get(), command, cs->sock)
        : SendChannelCommandNoEof(cs->session.get(), channel.get(), command, cs->sock);
    if (!sent || cs->loginNoiseState != 2)
        return sent;

    const std::string& noise = cs->loginNoise;
    std::string got;
    std::array<char, 1024> buf{};
    const SYSTICKS start = get_sys_ticks();
    while (got.size() < noise.size()) {
        const ssize_t rc = channel->read(buf.data(), (std::min)(buf.size(), noise.size() - got.size()));
        if (rc > 0) {
            got.append(buf.data(), static_cast<size_t>(rc));
            if (noise.compare(0, got.size(), got) != 0)
                break;
            continue;
        }
        if (rc != LIBSSH2_ERROR_EAGAIN || channel->eof())
            break;
        if (get_ticks_between(start) > static_cast<int>(kLoginNoiseTimeoutMs))
            break;
        WaitForSshIo(cs);
    }
    if (got == noise)
        return true;
    SFTP_LOG("SHELL", "output did not start with login-script prefix (%zu of %zu bytes read); keeping",
             got.size(), noise.size());
    if (!got.empty())
        channel = std::make_unique<PendingOutputChannel>(std::move(channel), std::move(got));
    return true;
}

bool GetChannelCommandReply(pConnectSettings cs, std::unique_ptr<ISshChannel>& channelOwner, const char* command)
{
    bool hasStderr = false;
    if (!SendExecCommand(cs, channelOwner, command, true))
        return false;
    ISshChannel* channel = channelOwner.get();
    const SOCKET sock = cs->sock;

    const auto start = std::chrono::steady_clock::now();
    std::array<char, 1024> buf{};
    std::array<char, 1024> errbuf{};

    while (!channel->eof()) {
        const int errRc = channel->readStderr(errbuf.data(), errbuf.size() - 1);
        if (errRc > 0)
            hasStderr = true;

        const int rc = channel->read(buf.data(), buf.size() - 1);
        if (rc == LIBSSH2_ERROR_EAGAIN || errRc == LIBSSH2_ERROR_EAGAIN) {
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start).count();
            if (elapsed > kChannelReplyTimeoutMs)
                break;
            WaitForSshIo(cs);
        } else if (rc < 0 && errRc < 0 && rc != LIBSSH2_ERROR_EAGAIN && errRc != LIBSSH2_ERROR_EAGAIN) {
            break; // hard error
        }
    }

    if (!channel->eof()) return false;
    if (WaitForOperation([&] { return channel->channelClose(); }, kShellCloseTimeoutMs, cs) != 0)
        return false;
    return channel->getExitStatus() == 0 && !hasStderr;
}

bool EnsureScpShell(pConnectSettings cs)
{
    if (!cs || !cs->session)
        return false;

    cs->session->setBlocking(0);
    if (cs->sock != INVALID_SOCKET)
        SetBlockingSocket(cs->sock, false);

    if (cs->scpShellChannel) {
        if (cs->sock == INVALID_SOCKET || IsSocketError(cs->sock) || cs->scpShellChannel->eof()) {
            CloseScpShell(cs);
        } else {
            return true;
        }
    }

    auto channel = ConnectChannel(cs->session.get(), cs->sock);
    if (!channel)
        return false;

    // RFC 4254: disable terminal echo before sending long base64 commands.
    const char modes[] = {53, 0, 0, 0, 0, 0}; // ECHO=0, TTY_OP_END
    int ptyRc = WaitForOperation([&] {
        return channel->requestPty("vt102", 5, modes, sizeof(modes), 32768, 40, 0, 0);
    }, kScpPtyOpenTimeoutMs, cs);

    if (ptyRc < 0 && ptyRc != LIBSSH2_ERROR_EAGAIN) {
        return false;
    }

	// Start shell
    int shellRc = WaitForOperation([&] { return channel->shell(); }, kScpShellOpenTimeoutMs, cs);
    if (shellRc < 0) {
        return false;
    }

    // Servers (e.g., home.pl) lose the first login if we send it immediately.
    // We give the shell time to load /etc/profile and the MOTD.
    Sleep(500);

    cs->scpShellChannel = std::move(channel);
    cs->scpShellMsgBuf.clear();
    cs->scpShellErrBuf.clear();

    // Switch csh/tcsh/fish login shells to POSIX /bin/sh and disable terminal echo
    // (fallback for servers that ignore PTY ECHO=0).
    {
        const std::string initCmd = "exec /bin/sh\nstty -echo 2>/dev/null\n";
        size_t written = 0;
        const auto start = std::chrono::steady_clock::now();
        while (written < initCmd.size()) {
            const int rc = static_cast<int>(
                cs->scpShellChannel->write(initCmd.data() + written, initCmd.size() - written));
            if (rc > 0) {
                written += static_cast<size_t>(rc);
                continue;
            }
            if (rc != LIBSSH2_ERROR_EAGAIN)
                break;
            if (std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start).count() > kScpShellOpenTimeoutMs)
                break;
            WaitForSshIo(cs);
        }
        Sleep(200);
        std::array<char, 1024> drain{};
        while (cs->scpShellChannel->read(drain.data(), drain.size()) > 0) {}
        while (cs->scpShellChannel->readStderr(drain.data(), drain.size()) > 0) {}
    }
    return true;
}

bool ShellCommandIsSafe(std::string_view text) noexcept
{
    for (const char ch : text) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (c < 0x20u || c == 0x7Fu)
            return false;
    }
    return true;
}

std::string ShellMarker(const char* base)
{
    uint8_t rnd[8] = {};
    if (BCryptGenRandom(nullptr, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        static std::atomic<uint64_t> fallbackSeq{1};
        const uint64_t v = fallbackSeq.fetch_add(1) ^ GetTickCount64();
        memcpy(rnd, &v, sizeof(rnd));
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out = base ? base : "__WFX__";
    out.push_back('_');
    for (uint8_t b : rnd) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}

std::string ShellEchoMarker(const std::string& marker)
{
    const size_t cut = (std::min)(marker.size(), size_t{4});
    return "echo \"" + marker.substr(0, cut) + "\"\"" + marker.substr(cut) + "\"";
}

bool RemoteEntryNameIsSafeW(LPCWSTR name) noexcept
{
    if (!name || !name[0])
        return false;
    for (const wchar_t* p = name; *p; ++p) {
        if (*p == L'\\' || *p == L'/' || static_cast<unsigned>(*p) < 0x20u || *p == 0x7Fu)
            return false;
    }
    return true;
}

void CloseScpShell(pConnectSettings cs)
{
    if (!cs || !cs->scpShellChannel)
        return;

    if (cs->session && cs->sock != INVALID_SOCKET) {
        cs->session->setBlocking(0);
        cs->scpShellChannel->setBlocking(0);

        if (cs->scp_fast_close_required) {
            cs->scpShellChannel->channelClose();
            cs->scpShellChannel->channelFree();
        } else {
            DisconnectShell(cs->scpShellChannel.get());
        }
    }
    cs->scpShellChannel.reset();
    cs->scpShellMsgBuf.clear();
    cs->scpShellErrBuf.clear();
}

bool ScpReadCommandOutput(pConnectSettings cs, const char* endMarker,
                           std::vector<std::string>& outLines,
                           DWORD timeoutMs, const char* beginMarker, std::string* endLine)
{
    if (!cs || !cs->scpShellChannel || !endMarker)
        return false;

    const std::string endMarkerStr(endMarker);
    const std::string beginMarkerStr(beginMarker ? beginMarker : "");
    const bool hasBegin = !beginMarkerStr.empty();

    std::string lineStr;
    auto lastLine = std::chrono::steady_clock::now();
    bool gotBegin = !hasBegin;
    bool gotEnd = false;

    for (;;) {
        bool broken = false;
        if (!ReadChannelLine(cs->scpShellChannel.get(),
                             lineStr,
                             cs->scpShellMsgBuf, cs->scpShellErrBuf,
                             cs->sock, 1000, 1000, &broken)) {
            if (broken || cs->scpShellChannel->eof() || EscapePressed() ||
                (cs->sock != INVALID_SOCKET && IsSocketError(cs->sock)))
                break;
            const auto quiet = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - lastLine).count();
            if (quiet > static_cast<long long>(timeoutMs))
                break;
            continue;
        }
        lastLine = std::chrono::steady_clock::now();
        StripEscapeSequences(lineStr);
        std::string_view trimmed = TrimLeft(lineStr);

        if (trimmed.empty())
            continue;

        if (!gotBegin) {
            if (trimmed == beginMarkerStr) {
                gotBegin = true;
            }
            continue;
        }

        if (!IsEchoOrPromptLine(trimmed) && trimmed.substr(0, endMarkerStr.size()) == endMarkerStr) {
            if (endLine) *endLine = trimmed;
            gotEnd = true;
            break;
        }

        outLines.push_back(std::move(lineStr));

        if (EscapePressed())
            break;
    }

    return gotEnd && gotBegin;
}

bool ReadChannelLine(ISshChannel* channel, std::string& outLine,
                     std::string& msgbuf, std::string& errbuf, SOCKET sock,
                     DWORD idleTimeoutMs, DWORD totalTimeoutMs, bool* broken)
{
    if (broken)
        *broken = false;
    outLine.clear();
    const auto start = std::chrono::steady_clock::now();
    auto lastData = start;
    bool endReceived = false;
    bool detectingCrLf = true;
    int consecutiveEagain = 0;

    // Stack buffers for raw channel reads — sized to match the old per-call chunk.
    char tmpbuf[4096];
    char tmperr[2048];

    while (true) {
        const auto now = std::chrono::steady_clock::now();
        const auto idle = std::chrono::duration_cast<std::chrono::milliseconds>(now - lastData).count();
        const auto total = std::chrono::duration_cast<std::chrono::milliseconds>(now - start).count();
        if (idle > static_cast<long long>(idleTimeoutMs) || total > static_cast<long long>(totalTimeoutMs))
            return false;

        if (channel->eof())
            endReceived = true;

        const int rcerr = static_cast<int>(channel->readStderr(tmperr, sizeof(tmperr) - 1));
        const int rc    = static_cast<int>(channel->read(tmpbuf, sizeof(tmpbuf) - 1));

        if (rcerr > 0) {
            errbuf.append(tmperr, rcerr);
            lastData = now;
            consecutiveEagain = 0;
        }
        if (rc > 0) {
            msgbuf.append(tmpbuf, rc);
            lastData = now;
            consecutiveEagain = 0;
        }

        // Extract the first complete line from the accumulation buffer.
        const size_t pos = msgbuf.find('\n');
        if (pos != std::string::npos) {
            size_t lineEnd = pos;
            if (pos > 0 && msgbuf[pos - 1] == '\r') {
                if (detectingCrLf && global_detectcrlf == -1)
                    global_detectcrlf = 1;
                lineEnd = pos - 1;
            } else if (detectingCrLf && global_detectcrlf == -1) {
                global_detectcrlf = 0;
            }
            outLine.assign(msgbuf.data(), lineEnd);
            StripEscapeSequences(outLine);
            msgbuf.erase(0, pos + 1);
            return true;
        }

        // A hard read failure (not EAGAIN) means the connection is gone:
        // flush any buffered partial line and tell waiting callers to stop.
        if (rc < 0 && rc != LIBSSH2_ERROR_EAGAIN) {
            if (broken)
                *broken = true;
            endReceived = true;
        }

        // EOF was seen before these reads, so all output is already in libssh2's
        // buffers: reads returning <= 0 (including EAGAIN) mean it is drained.
        if (endReceived && rc <= 0 && rcerr <= 0) {
            if (!msgbuf.empty() && msgbuf[0] != '\r' && msgbuf[0] != '\n') {
                outLine = msgbuf;
                StripEscapeSequences(outLine);
                msgbuf.clear();
                return true;
            }
            return false;
        }

        // EOF arrived during these reads: do one more immediate pass to drain
        // buffered data without sleeping on the socket.
        if (!endReceived && channel->eof())
            continue;

        if (rc == LIBSSH2_ERROR_EAGAIN || rc == 0) {
            ++consecutiveEagain;
            if (sock != INVALID_SOCKET)
                IsSocketReadable(sock);
            else
                Sleep(consecutiveEagain > 20 ? 200 : 50);
        }
    }
}

bool ReadChannelLine(ISshChannel* channel, char* line, size_t lineLen,
                     std::string& msgbuf, std::string& errbuf, SOCKET sock,
                     DWORD idleTimeoutMs, DWORD totalTimeoutMs, bool* broken)
{
    if (!line || lineLen == 0)
        return false;
    std::string fullLine;
    if (!ReadChannelLine(channel, fullLine, msgbuf, errbuf, sock, idleTimeoutMs, totalTimeoutMs, broken))
        return false;
    const size_t copyLen = (std::min)(fullLine.size(), lineLen - 1);
    if (copyLen > 0)
        memcpy(line, fullLine.data(), copyLen);
    line[copyLen] = '\0';
    return true;
}

int SftpQuoteCommand2(pConnectSettings cs, const char* remotedir, const char* cmd,
                      char* reply, size_t replylen,
                      DWORD idleTimeoutMs, DWORD totalTimeoutMs)
{
    if (reply && replylen > 0)
        reply[0] = '\0';

    if (!cs)
        return -1;

    std::string dirname, cmdname;
    if (cs->utf8names) {
        if (remotedir) {
            std::wstring wtmp(wdirtypemax, L'\0');
            std::string tmp(wdirtypemax, '\0');
            MultiByteToWideChar(CP_ACP, 0, remotedir, -1, wtmp.data(), static_cast<int>(wtmp.size()));
            wcslcpytoutf8(tmp.data(), wtmp.data(), tmp.size() - 1);
            dirname = tmp.c_str();
        }
        std::wstring wtmp2(wdirtypemax, L'\0');
        std::string tmp2(wdirtypemax, '\0');
        MultiByteToWideChar(CP_ACP, 0, cmd, -1, wtmp2.data(), static_cast<int>(wtmp2.size()));
        wcslcpytoutf8(tmp2.data(), wtmp2.data(), tmp2.size() - 1);
        cmdname = tmp2.c_str();
    } else {
        if (remotedir)
            dirname = remotedir;
        cmdname = cmd;
    }

    // Replace backslashes with slashes
    std::replace(dirname.begin(), dirname.end(), '\\', '/');
    if ((remotedir && !ShellCommandIsSafe(dirname)) || !ShellCommandIsSafe(cmdname))
        return -1;

    std::string display = "Quote: ";
    display += cmd;
    std::replace(display.begin(), display.end(), '\\', '/');
    ShowStatus(display.c_str());

    // Build command: cd <dir> && <cmd> (if dir given)
    std::string fullCmd;
    if (remotedir) {
        fullCmd = "cd '";
        fullCmd += string_util::ShellQuoteSingle(dirname) + "' && ";
    }
    fullCmd += cmdname;

    if (cs->shell_transfer_force) {
        std::vector<std::string> lines;
        int exitCode = -1;
        if (!ShellRunPersistentCommand(cs, fullCmd, lines, &exitCode))
            return -1;
        for (const auto& l : lines) {
            if (!reply) {
                ShowStatus(l.c_str());
            } else {
                if (reply[0])
                    strlcat(reply, "\r\n", replylen);
                strlcat(reply, l.c_str(), replylen);
            }
        }
        return exitCode >= 0 ? exitCode : 1;
    }

    auto channel = ConnectChannel(cs->session.get(), cs->sock);
    if (!channel)
        return -1;

    if (!SendExecCommand(cs, channel, fullCmd.c_str(), true)) {
        return -1;
    }

    std::string errbuf;
    std::string msgbuf;
    std::array<char, 4096> linebuf{};

    while (ReadChannelLine(channel.get(), linebuf.data(), linebuf.size() - 1,
                           msgbuf, errbuf, cs->sock,
                           idleTimeoutMs, totalTimeoutMs))
    {
        StripEscapeSequences(linebuf.data());
        if (!reply) {
            ShowStatus(linebuf.data());
        } else {
            if (reply[0])
                strlcat(reply, "\r\n", replylen);
            strlcat(reply, linebuf.data(), replylen);
        }
    }

    if (!channel->eof()) return -1;
    const int closeRc = WaitForOperation([&] { return channel->channelClose(); }, kShellCloseTimeoutMs, cs);
    if (closeRc != 0) return -1;
    const int rc = channel->getExitStatus();
    if (rc != 0) {
        char tmp[128];
        snprintf(tmp, sizeof(tmp), "Function return code: %d", rc);
        ShowStatus(tmp);
        if (!errbuf.empty()) {
            std::string err = errbuf;
            StripEscapeSequences(err.data());
            if (err.substr(0, 19) == "stdin: is not a tty")
                err = err.substr(19);
            ShowStatus(err.c_str());
            if (reply) {
                if (reply[0])
                    strlcat(reply, "\r\n", replylen);
                strlcat(reply, err.c_str(), replylen);
            }
        }
    }

    return rc >= 0 ? rc : 1;
}

int SftpQuoteCommand2W(pConnectSettings cs, LPCWSTR remotedir, LPCWSTR cmd,
                       char* reply, size_t replylen)
{
    if (reply && replylen > 0)
        reply[0] = '\0';

    if (!cs)
        return -1;

    std::string dirname, cmdname;
    if (cs->utf8names) {
        std::string tmp(wdirtypemax, '\0');
        if (remotedir) {
            wcslcpytoutf8(tmp.data(), remotedir, tmp.size() - 1);
            dirname = tmp.c_str();
        }
        std::string tmp2(wdirtypemax, '\0');
        wcslcpytoutf8(tmp2.data(), cmd, tmp2.size() - 1);
        cmdname = tmp2.c_str();
    } else {
        std::string tmp(wdirtypemax, '\0');
        if (remotedir) {
            walcopyCP(cs->codepage, tmp.data(), remotedir, tmp.size() - 1);
            dirname = tmp.c_str();
        }
        std::string tmp2(wdirtypemax, '\0');
        walcopyCP(cs->codepage, tmp2.data(), cmd, tmp2.size() - 1);
        cmdname = tmp2.c_str();
    }

    std::replace(dirname.begin(), dirname.end(), '\\', '/');
    if ((remotedir && !ShellCommandIsSafe(dirname)) || !ShellCommandIsSafe(cmdname))
        return -1;

    std::wstring display = L"Quote: ";
    display += cmd;
    std::replace(display.begin(), display.end(), L'\\', L'/');
    ShowStatusW(display.c_str());

    std::string fullCmd;
    if (remotedir) {
        fullCmd = "cd '";
        fullCmd += string_util::ShellQuoteSingle(dirname) + "' && ";
    }
    fullCmd += cmdname;

    if (cs->shell_transfer_force) {
        std::vector<std::string> lines;
        int exitCode = -1;
        if (!ShellRunPersistentCommand(cs, fullCmd, lines, &exitCode))
            return -1;
        for (const auto& l : lines) {
            if (!reply) {
                std::array<wchar_t, 4096> wline{};
                CopyStringA2W(cs, l.c_str(), wline.data(), wline.size() - 1, false);
                ShowStatusW(wline.data());
            } else {
                if (reply[0])
                    strlcat(reply, "\r\n", replylen);
                strlcat(reply, l.c_str(), replylen);
            }
        }
        return exitCode >= 0 ? exitCode : 1;
    }

    auto channel = ConnectChannel(cs->session.get(), cs->sock);
    if (!channel)
        return -1;

    if (!SendExecCommand(cs, channel, fullCmd.c_str(), true)) {
        return -1;
    }

    std::string errbuf;
    std::string msgbuf;
    std::array<char, 4096> linebuf{};
    const auto start = std::chrono::steady_clock::now();
    int loop = 0;
    auto lasttime = get_sys_ticks();
    bool lost = false;

    while (true) {
        bool broken = false;
        if (ReadChannelLine(channel.get(), linebuf.data(), linebuf.size() - 1,
                            msgbuf, errbuf, cs->sock, 2000, 2000, &broken)) {
            StripEscapeSequences(linebuf.data());
            if (!reply) {
                std::array<wchar_t, 4096> wline{};
                CopyStringA2W(cs, linebuf.data(), wline.data(), wline.size() - 1, false);
                ShowStatusW(wline.data());
            } else {
                if (reply[0])
                    strlcat(reply, "\r\n", replylen);
                strlcat(reply, linebuf.data(), replylen);
            }
        } else if (broken || channel->eof() || IsSocketError(cs->sock)) {
            lost = broken;
            break;
        }
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count();
        if (elapsed > kQuoteProgressStartMs && ProgressLoop("QUOTE", 0, 100, &loop, &lasttime))
            break;
    }

    if (!channel->eof()) {
        SFTP_LOG("SHELL", lost ? "Quote command: connection lost"
                               : "Quote command cancelled before it finished");
        return -1;
    }
    const int closeRc = WaitForOperation([&] { return channel->channelClose(); }, kShellCloseTimeoutMs, cs);
    if (closeRc != 0) return -1;
    const int rc = channel->getExitStatus();
    if (rc != 0) {
        char tmp[128];
        snprintf(tmp, sizeof(tmp), "Function return code: %d", rc);
        ShowStatus(tmp);
        if (!errbuf.empty()) {
            std::string err = errbuf;
            StripEscapeSequences(err.data());
            if (err.substr(0, 19) == "stdin: is not a tty")
                err = err.substr(19);
            ShowStatus(err.c_str());
            if (reply) {
                if (reply[0])
                    strlcat(reply, "\r\n", replylen);
                strlcat(reply, err.c_str(), replylen);
            }
        }
    }

    return rc >= 0 ? rc : 1;
}

bool SftpQuoteCommand(pConnectSettings cs, const char* remotedir, const char* cmd)
{
    return SftpQuoteCommand2(cs, remotedir, cmd, nullptr, 0) >= 0;
}
