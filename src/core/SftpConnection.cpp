// SFTP transport/session implementation.
// Maintainer: Marek Wesolowski (wesmar)
#include "global.h"
#include <windows.h>
#include <ws2tcpip.h>
#include <shellapi.h>
#include <commdlg.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <stdio.h>
#include <fcntl.h>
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
#include "SshBackendFactory.h"
#include "WindowsUserFeedback.h"
#include <array>
#include <condition_variable>
#include <new>
#include <fstream>
#include <iterator>
#include <vector>
#include <unordered_map>
#include <mutex>
#include "SessionImport.h"
#include "PhpAgentClient.h"
#include "PhpShellConsole.h"
#include "ConnectionDialog.h"
#include "SessionPostAuth.h"
#include "ConnectionLifecycle.h"
#include "ConnectionNetwork.h"
#include "SshSessionInit.h"
#include "ConnectionAuth.h"
#include "SshLibraryLoader.h"
#include "LanPairSession.h"
#include "TrustedInstallerToken.h"
#include "JumpHostConnection.h"

#pragma comment(lib, "Crypt32.lib")
#pragma comment(lib, "bcrypt.lib")

// SFTP_ALLINONE: Linker resolves libssh2 functions directly.
// No dynamic LoadLibrary calls needed.

#define CONN_LOG(fmt, ...) SFTP_LOG("CONN", fmt, ##__VA_ARGS__)

// Global SSH backend instance (created once, never changes)
static std::unique_ptr<ISshBackend> g_sshBackend;

// Global LAN Pair file server: started at plugin init, serves all authenticated peers.
// Also the discovery service that announces this machine's presence.
static LanFileServer* g_lanFileServer = nullptr;
static lanpair::DiscoveryService* g_lanDiscovery = nullptr;
static std::string g_lanServerPassword;
static std::vector<std::string> g_lanServerRoots;
static bool g_lanServerTi = false;

namespace {

struct KeepAliveSlot {
    std::mutex callMutex;
    pConnectSettings cs = nullptr;
    bool cancelled = false;
};

std::mutex g_keepAliveTimerMutex;
std::unordered_map<UINT_PTR, std::shared_ptr<KeepAliveSlot>> g_keepAliveTimers;
UINT_PTR g_nextKeepAliveTimerId = 0x53465000u;

static HWND KeepAliveTimerWindow() noexcept
{
    // Total Commander owns the message loop that dispatches WM_TIMER.
    // Match a TTOTAL_CMD window owned by this process; avoid foreign windows.
    const DWORD pid = GetCurrentProcessId();
    for (HWND h = FindWindowExA(nullptr, nullptr, "TTOTAL_CMD", nullptr);
         h != nullptr;
         h = FindWindowExA(nullptr, h, "TTOTAL_CMD", nullptr)) {
        DWORD wpid = 0;
        GetWindowThreadProcessId(h, &wpid);
        if (wpid == pid)
            return h;
    }
    HWND hActive = GetActiveWindow();
    if (hActive) {
        DWORD wpid = 0;
        GetWindowThreadProcessId(hActive, &wpid);
        if (wpid == pid)
            return hActive;
    }
    return nullptr;
}

void CALLBACK SshKeepAliveTimerProc(HWND hWnd, UINT, UINT_PTR timerId, DWORD)
{
    std::shared_ptr<KeepAliveSlot> slot;
    {
        std::lock_guard<std::mutex> lock(g_keepAliveTimerMutex);
        const auto it = g_keepAliveTimers.find(timerId);
        if (it != g_keepAliveTimers.end())
            slot = it->second;
    }

    if (!slot) {
        KillTimer(hWnd, timerId);
        return;
    }

    bool shouldCancel = false;
    pConnectSettings staleCs = nullptr;
    {
        std::lock_guard<std::mutex> callLock(slot->callMutex);
        if (slot->cancelled || !slot->cs || !slot->cs->session || !slot->cs->ssh_keepalive_runtime) {
            shouldCancel = !slot->cancelled;
            staleCs = slot->cs;
            slot->cancelled = true;
            slot->cs = nullptr;
        } else {
            int secondsToNext = 0;
            const int rc = slot->cs->session->keepaliveSend(&secondsToNext);
            if (rc != 0 && rc != LIBSSH2_ERROR_EAGAIN)
                CONN_LOG("SSH keepalive failed rc=%d", rc);
        }
    }

    if (shouldCancel) {
        KillTimer(hWnd, timerId);
        std::lock_guard<std::mutex> lock(g_keepAliveTimerMutex);
        const auto it = g_keepAliveTimers.find(timerId);
        if (it != g_keepAliveTimers.end() && it->second == slot)
            g_keepAliveTimers.erase(it);
        if (staleCs && staleCs->ssh_keepalive_timer == timerId)
            staleCs->ssh_keepalive_timer = 0;
    }
}

} // anonymous namespace

bool StartSshKeepAlive(pConnectSettings cs)
{
    if (!cs || !cs->ssh_keepalive_runtime || !cs->ssh_keepalive_enabled ||
        !cs->session || IsPhpAgentTransport(cs) || IsLanPairTransport(cs)) {
        return false;
    }

    StopSshKeepAlive(cs);
    const HWND timerWindow = KeepAliveTimerWindow();
    if (!timerWindow) {
        CONN_LOG("SSH keepalive skipped: no process UI timer window");
        return false;
    }

    const unsigned int interval = cs->ssh_keepalive_interval < 5
        ? 5 : (cs->ssh_keepalive_interval > 3600 ? 3600 : cs->ssh_keepalive_interval);
    cs->session->keepaliveConfig(1, interval);

    UINT_PTR timerId = 0;
    {
        std::lock_guard<std::mutex> lock(g_keepAliveTimerMutex);
        ++g_nextKeepAliveTimerId;
        if (g_nextKeepAliveTimerId == 0)
            ++g_nextKeepAliveTimerId;
        timerId = g_nextKeepAliveTimerId;
    }

    auto slot = std::make_shared<KeepAliveSlot>();
    slot->cs = cs;
    {
        std::lock_guard<std::mutex> lock(g_keepAliveTimerMutex);
        g_keepAliveTimers[timerId] = slot;
    }

    const UINT_PTR actualId = SetTimer(timerWindow, timerId, interval * 1000u, SshKeepAliveTimerProc);
    if (actualId == 0) {
        std::lock_guard<std::mutex> lock(g_keepAliveTimerMutex);
        g_keepAliveTimers.erase(timerId);
        CONN_LOG("SSH keepalive timer creation failed error=%lu", GetLastError());
        return false;
    }

    if (actualId != timerId) {
        std::lock_guard<std::mutex> lock(g_keepAliveTimerMutex);
        g_keepAliveTimers.erase(timerId);
        g_keepAliveTimers[actualId] = slot;
    }

    cs->ssh_keepalive_timer = actualId;
    cs->ssh_keepalive_timer_thread = GetCurrentThreadId();
    cs->ssh_keepalive_timer_window = timerWindow;
    CONN_LOG("SSH keepalive enabled interval=%u sec timer=%llu",
             interval, static_cast<unsigned long long>(actualId));
    return true;
}

void StopSshKeepAlive(pConnectSettings cs)
{
    if (!cs || cs->ssh_keepalive_timer == 0)
        return;
    const UINT_PTR timerId = cs->ssh_keepalive_timer;
    const HWND timerWindow = cs->ssh_keepalive_timer_window;
    cs->ssh_keepalive_timer = 0;
    cs->ssh_keepalive_timer_thread = 0;
    cs->ssh_keepalive_timer_window = nullptr;

    KillTimer(timerWindow, timerId);
    std::shared_ptr<KeepAliveSlot> slot;
    {
        std::lock_guard<std::mutex> lock(g_keepAliveTimerMutex);
        const auto it = g_keepAliveTimers.find(timerId);
        if (it != g_keepAliveTimers.end()) {
            slot = it->second;
            g_keepAliveTimers.erase(it);
        }
    }
    if (slot) {
        std::lock_guard<std::mutex> callLock(slot->callMutex);
        slot->cancelled = true;
        slot->cs = nullptr;
    }
}

// ---------------------------------------------------------------------------
// Connection progress step percentages
// ---------------------------------------------------------------------------
static constexpr int PROG_SOCKET_CONNECT  = 20;
static constexpr int PROG_SESSION_INIT    = 30;
static constexpr int PROG_SESSION_STARTUP = 40;
static constexpr int PROG_AUTH_START      = 60;
static constexpr int PROG_AUTH_DONE       = 70;
static constexpr int PROG_SFTP_INIT       = 80;
static constexpr int PROG_DONE            = 90;

bool serverfieldchangedbyuser = false;
char Global_TransferMode = 'I';  //I=Binary,  A=Ansi,  X=Auto
std::array<WCHAR, 1024> Global_TextTypes{};

char global_detectcrlf = 0;

const bool SSH_ScpNo2GBLimit = true;
const bool SSH_ScpNeedBlockingMode = false;   // Need to use blocking mode for SCP?
const bool SSH_ScpNeedQuote = false;          // Need to use double quotes "" around names with spaces for SCP?
const bool SSH_ScpCanSendKeepAlive = false;   // Declared in SftpInternal.h; keepalive not needed for SCP

void EncryptString(LPCTSTR pszPlain, LPTSTR pszEncrypted, UINT cchEncrypted);


bool EscapePressed() noexcept
{
    // Honor Escape only for the current process.
    if (GetAsyncKeyState(VK_ESCAPE) < 0) {
        DWORD procid1 = 0;
        HWND hwnd = GetActiveWindow();
        if (hwnd) {
            GetWindowThreadProcessId(hwnd, &procid1);
            if (procid1 == GetCurrentProcessId())
                return true;
        }
    }
    return false;
}

void strlcpyansitoutf8(LPSTR utf8str, LPCSTR ansistr, size_t maxlen) noexcept
{
    std::array<WCHAR, 1024> utf16buf{};
    MultiByteToWideChar(CP_ACP, 0, ansistr, -1, utf16buf.data(), static_cast<int>(utf16buf.size()));
    ConvUTF16toUTF8(utf16buf.data(), 0, utf8str, maxlen);
}

void wcslcpytoutf8(LPSTR utf8str, LPCWSTR utf16str, size_t maxlen)
{
    ConvUTF16toUTF8(utf16str, 0, utf8str, maxlen);
}

void CopyStringW2A(pConnectSettings ConnectSettings, LPCWSTR instr, LPSTR outstr, size_t outmax) noexcept
{
    if (ConnectSettings->utf8names > 0) {
        ConvUTF16toUTF8(instr, 0, outstr, outmax);
    } else {
        walcopyCP(ConnectSettings->codepage, outstr, instr, outmax - 1);
    }
}

void CopyStringA2W(pConnectSettings ConnectSettings, LPCSTR instr, LPWSTR outstr, size_t outmax, bool useCVT) noexcept
{
    if (ConnectSettings->utf8names > 0) {
        if (useCVT)
            ConvUTF8toUTF16(instr, 0, outstr, outmax);
        else
            awlcopyCP(CP_UTF8, outstr, instr, outmax - 1);
    } else {
        awlcopyCP(ConnectSettings->codepage, outstr, instr, outmax - 1);
    }
}

extern "C"
LPVOID myalloc(size_t count, LPVOID * abstract)
{
    return malloc(count);
}

extern "C"
LPVOID myrealloc(LPVOID ptr, size_t count, LPVOID * abstract)
{
    return realloc(ptr, count);
}

extern "C"
void myfree(LPVOID ptr, LPVOID * abstract)
{
    free(ptr);
}
bool ProgressLoop(LPCSTR progresstext, int start, int end, int * loopval, SYSTICKS * lasttime)
{
    SYSTICKS time = get_sys_ticks();
    if (time - *lasttime > PROGRESS_UPDATE_MS || *loopval < start) {
        *lasttime = time;
        (*loopval)++;
        if (*loopval < start || *loopval > end)
            *loopval = start;
        return ProgressProc(PluginNumber, progresstext, "-", *loopval) != 0;    // "-" = no target file (TC plugin API convention)
    }
    return false;
}

void SftpLogLastError(LPCSTR errtext, int errnr)
{
    std::array<char, 128> errbuf{};
    if (errnr == 0 || errnr == LIBSSH2_ERROR_EAGAIN)   //no error -> do not log
        return;
    
    // Formatting: "text: error_number"
    snprintf(errbuf.data(), errbuf.size(), "%s %d", errtext ? errtext : "libssh2", errnr);
    LogProc(PluginNumber, MSGTYPE_IMPORTANTERROR, errbuf.data());
}

void ShowMessageIdEx(int errorid, LPCSTR p1, int p2, bool silent)
{
    if (errorid < 0)
        return;
    std::array<char, 256> loadedStr{};
    LoadStr(loadedStr, errorid);
    std::string msg = loadedStr.data();
    if (p1) {
        auto pos = msg.find("%s");
        if (pos != std::string::npos)
            msg.replace(pos, 2, p1);
        else if ((pos = msg.find("%d")) != std::string::npos)
            msg.replace(pos, 2, std::to_string(p2));
        else
            msg += p1;
    }
    ShowStatus(msg.c_str());  // log it
    if (!silent)
        RequestProc(PluginNumber, RT_MsgOK, "SFTP Error", msg.c_str(), nullptr, 0);
}

void ShowStatusId(int errorid, bool silent, int value)
{
    ShowMessageIdEx(errorid, "", value, silent);
}

void ShowStatusId(int errorid, LPCSTR suffix, bool silent)
{
    ShowMessageIdEx(errorid, suffix, 0, silent);
}

void ShowErrorId(int errorid, LPCSTR suffix)
{
    ShowMessageIdEx(errorid, suffix, 0, false);
}

void ShowError(LPCSTR error)
{
    ShowStatus(error);  // log it
    RequestProc(PluginNumber, RT_MsgOK, "SFTP Error", error, nullptr, 0);
}


void SetBlockingSocket(SOCKET s, bool blocking)
{
    u_long arg = blocking ? 0 : 1;
    ioctlsocket(s, FIONBIO, &arg);
}

bool IsSocketError(SOCKET s)
{
    fd_set fds;
    timeval timeout = gettimeval(SOCKET_POLL_MS);
    FD_ZERO(&fds);
    FD_SET(s, &fds);
    return 1 == select(0, nullptr, nullptr, &fds, &timeout);
}

bool IsSocketWritable(SOCKET s)
{
    fd_set fds;
    timeval timeout = gettimeval(SOCKET_POLL_MS);
    FD_ZERO(&fds);
    FD_SET(s, &fds);
    return 1 == select(0, nullptr, &fds, nullptr, &timeout);
}

bool IsSocketReadable(SOCKET s)
{
    fd_set fds;
    // Wingate local requires a non-zero timeout in select().
    timeval timeout = gettimeval(SOCKET_READ_POLL_MS);
    FD_ZERO(&fds);
    FD_SET(s, &fds);
    int err = select(0, &fds, nullptr, nullptr, &timeout);
    return (err == 1);
}

bool WaitForTransportReadable(pConnectSettings cs)
{
    if (!cs)
        return false;
    if (cs->transport_stream)
        return cs->transport_stream->waitReadable(SOCKET_READ_POLL_MS);
    return IsSocketReadable(cs->sock);
}

bool WaitForSshIo(pConnectSettings cs, DWORD timeoutMs)
{
    if (!cs)
        return false;
    if (cs->transport_stream)
        return cs->transport_stream->waitForSshIo(cs->session.get(), timeoutMs);
    if (cs->sock == INVALID_SOCKET)
        return false;

    const int dirs = cs->session ? cs->session->blockDirections() : 0;
    fd_set rfds, wfds;
    FD_ZERO(&rfds);
    FD_ZERO(&wfds);
    if (dirs & LIBSSH2_SESSION_BLOCK_INBOUND)
        FD_SET(cs->sock, &rfds);
    if (dirs & LIBSSH2_SESSION_BLOCK_OUTBOUND)
        FD_SET(cs->sock, &wfds);
    if (!dirs)
        FD_SET(cs->sock, &rfds);

    timeval tv = { static_cast<long>(timeoutMs / 1000),
                   static_cast<long>((timeoutMs % 1000) * 1000) };
    return select(0, &rfds, &wfds, nullptr, &tv) > 0;
}

bool IsSessionAlive(pConnectSettings cs)
{
    if (!cs || !cs->session || cs->sock == INVALID_SOCKET)
        return false;
    if (IsSocketError(cs->sock))
        return false;
    char peek = 0;
    const int rc = recv(cs->sock, &peek, 1, MSG_PEEK);
    if (rc == 0)
        return false;
    if (rc == SOCKET_ERROR && WSAGetLastError() != WSAEWOULDBLOCK)
        return false;
    return true;
}

extern "C"
int mysend(SOCKET s, LPCSTR buf, int len, int flags, LPCSTR progressmessage, int progressstart, int * ploop, SYSTICKS * plasttime)
{
    int sent = 0;
    ULONGLONG idleDeadline = GetTickCount64() + PROXY_IO_IDLE_TIMEOUT_MS;
    while (sent < len) {
        int ret = send(s, buf + sent, len - sent, flags);
        if (ret > 0) {
            sent += ret;
            idleDeadline = GetTickCount64() + PROXY_IO_IDLE_TIMEOUT_MS;
            continue;
        }
        if (ret == 0)
            return sent > 0 ? sent : SOCKET_ERROR;
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK) {
            if (GetTickCount64() >= idleDeadline) {
                SFTP_LOG("PROXY", "send: no progress for %d s", PROXY_IO_IDLE_TIMEOUT_MS / 1000);
                return SOCKET_ERROR;
            }
            if (ProgressLoop(progressmessage, progressstart, progressstart + 10, ploop, plasttime))
                return SOCKET_IO_CANCELLED;
            IsSocketWritable(s);
        } else {
            return SOCKET_ERROR;
        }
    }
    return sent;
}

extern "C"
int myrecv(SOCKET s, LPSTR buf, int len, int flags, LPCSTR progressmessage, int progressstart, int * ploop, SYSTICKS * plasttime)
{
    int totallen = len;
    int received = 0;
    ULONGLONG idleDeadline = GetTickCount64() + PROXY_IO_IDLE_TIMEOUT_MS;
    while (len > 0) {
        if (IsSocketReadable(s)) {
            int ret = recv(s, buf, len, flags);
            if (ret == len)
                return totallen;
            if (ret > 0) {
                buf += ret;
                len -= ret;
                received += ret;
                idleDeadline = GetTickCount64() + PROXY_IO_IDLE_TIMEOUT_MS;
                continue;
            }
            if (ret == 0)
                return received; // peer closed cleanly — do not inspect stale WSAEWOULDBLOCK
            if (WSAGetLastError() != WSAEWOULDBLOCK)
                return SOCKET_ERROR;
        }
        if (GetTickCount64() >= idleDeadline) {
            SFTP_LOG("PROXY", "recv: no answer for %d s", PROXY_IO_IDLE_TIMEOUT_MS / 1000);
            return SOCKET_ERROR;
        }
        if (ProgressLoop(progressmessage, progressstart, progressstart + 10, ploop, plasttime))
            return SOCKET_IO_CANCELLED;   /* User aborted. */
    }
    return received;
}

// ---------------------------------------------------------------------------
// LAN Pair global server management
// ---------------------------------------------------------------------------

// Generate a stable peer ID for this machine/process combination.
static std::string MakeLanPeerId()
{
    char host[256] = {};
    gethostname(host, static_cast<int>(sizeof(host) - 1));
    return std::string(host); // hostname only — stable across TC restarts
}

void StartGlobalLanServices(bool startServer)
{
    HMODULE module{};
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
        reinterpret_cast<LPCWSTR>(&StartGlobalLanServices), &module);
    if (startServer && (!g_lanFileServer || !g_lanFileServer->isRunning())) {
        if (g_lanServerPassword.empty() || g_lanServerRoots.empty()) return;
        // A module with active workers must remain mapped until process exit.
        HMODULE pinned{};
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
            reinterpret_cast<LPCWSTR>(&StartGlobalLanServices), &pinned);
        delete g_lanFileServer;
        g_lanFileServer = new LanFileServer();
        g_lanFileServer->setPassword(g_lanServerPassword);
        g_lanFileServer->setAllowedRoots(g_lanServerRoots);
        g_lanFileServer->setTrustedInstaller(g_lanServerTi);
        lanpair::PairError err;
        if (!g_lanFileServer->start(45846, &err)) {
            SFTP_LOG("LAN", "LanFileServer start failed: %s", err.message.c_str());
            delete g_lanFileServer; g_lanFileServer = nullptr;
        }
    }

    if (!g_lanDiscovery) {
        g_lanDiscovery = new lanpair::DiscoveryService();
        lanpair::DiscoveryConfig cfg;
        const std::string peerId = MakeLanPeerId();
        char host[256] = {};
        gethostname(host, static_cast<int>(sizeof(host) - 1));
        lanpair::PairError derr;
        if (!g_lanDiscovery->start(cfg, peerId, host, lanpair::PairRole::Dual,
                                   nullptr, &derr)) {
            SFTP_LOG("LAN", "LanDiscovery start failed: %s", derr.message.c_str());
            delete g_lanDiscovery; g_lanDiscovery = nullptr;
        }
    }
}

void LanFileServerSetPassword(const std::string& pw)
{
    g_lanServerPassword = pw;
    if (g_lanFileServer)
        g_lanFileServer->setPassword(pw);
}

void LanFileServerSetTrustedInstaller(bool enabled)
{
    g_lanServerTi = enabled;
    if (g_lanFileServer)
        g_lanFileServer->setTrustedInstaller(enabled);
}

void LanFileServerSetRoot(const std::string& root)
{
    g_lanServerRoots = root.empty() ? std::vector<std::string>{} : std::vector<std::string>{root};
    if (g_lanFileServer) {
        g_lanFileServer->stop();
        g_lanFileServer->setAllowedRoots(g_lanServerRoots);
    }
}

void StopGlobalLanServices()
{
    if (g_lanDiscovery) { g_lanDiscovery->stop(); delete g_lanDiscovery; g_lanDiscovery = nullptr; }
    if (g_lanFileServer) { g_lanFileServer->stop(); delete g_lanFileServer; g_lanFileServer = nullptr; }
}

// Connect a LAN Pair session: run discovery to find the peer's current IP,
// then connect + authenticate with DPAPI trust key.
static int LanPairConnect(pConnectSettings cs)
{
    // Configure the donor before opening the listening socket.
    if (cs->lan_pair_role != 1) {
        if (cs->password.empty() || cs->lan_pair_root.empty()) {
            if (cs->feedback) cs->feedback->ShowError("LAN Pair: set a password and select a shared folder using Pair.");
            return SFTP_FAILED;
        }
        LanFileServerSetPassword(cs->password);
        LanFileServerSetRoot(cs->lan_pair_root);
        LanFileServerSetTrustedInstaller(cs->lan_pair_trusted_installer);
    }
    // lan_pair_role: 0=mutual, 1=receiver (biorca), 2=donor (dawca)
    if (cs->lan_pair_role == 2) {
        StartGlobalLanServices(true);
        if (!g_lanFileServer || !g_lanFileServer->isRunning()) {
            if (cs->feedback) cs->feedback->ShowError("LAN Pair donor could not start. Check the selected folder and listening port.");
            return SFTP_FAILED;
        }
        ShowStatus("LAN Pair donor is running and waiting for a receiver.");
        return SFTP_OK;
    }
    // Receiver (role==1) does not start a local file server; mutual (role==0) starts both.
    StartGlobalLanServices(cs->lan_pair_role == 0);

    // If we already have an active session, nothing to do.
    if (cs->lanSession && cs->lanSession->isConnected())
        return SFTP_OK;
    cs->lanSession.reset();

    ShowStatusId(IDS_LOG_LAN_DISCOVER, nullptr, true);

    // Wait up to 4 seconds for discovery to find the peer.
    const std::string targetPeerId = cs->lan_pair_peer;
    if (targetPeerId.empty()) {
        if (cs->feedback)
            cs->feedback->ShowError(LngStrU8(IDS_LAN_ERR_NO_PEER, "LAN Pair: no peer configured. Open connection settings and pair first.").c_str());
        return SFTP_FAILED;
    }

    lanpair::PeerAnnouncement foundPeer;
    bool found = false;
    if (g_lanDiscovery) {
        found = g_lanDiscovery->waitForPeer(targetPeerId, std::chrono::seconds(4), &foundPeer);
    } else {
        lanpair::DiscoveryService disco;
        lanpair::DiscoveryConfig dcfg;
        const std::string localId = MakeLanPeerId();
        char host[256] = {};
        gethostname(host, static_cast<int>(sizeof(host) - 1));
        if (disco.start(dcfg, localId, host, lanpair::PairRole::Dual, nullptr)) {
            found = disco.waitForPeer(targetPeerId, std::chrono::seconds(4), &foundPeer);
            disco.stop();
        }
    }

    if (!found) {
        if (cs->feedback)
            cs->feedback->ShowError(LngStrU8(IDS_LAN_ERR_PEER_NOT_FOUND, "LAN Pair: peer not found on the network. Make sure the other computer is running.").c_str());
        return SFTP_FAILED;
    }

    cs->lan_pair_ip   = foundPeer.ip;
    cs->lan_pair_port = foundPeer.tcpPort ? foundPeer.tcpPort : 45846;

    // Register password with our own server BEFORE connecting —
    // the remote peer may simultaneously try to connect to us using the same password.
    if (!cs->password.empty()) {
        lanpair::DpapiSecretStore::saveSecret("lanpair-server-pw", cs->password, nullptr);
        if (g_lanFileServer)
            g_lanFileServer->setPassword(cs->password);
    }
    LanFileServerSetTrustedInstaller(cs->lan_pair_trusted_installer);

    {
        std::string s = LngStrU8(IDS_LAN_CONNECTING, "LAN Pair: connecting to {}...");
        const auto p = s.find("{}");
        if (p != std::string::npos) s.replace(p, 2, foundPeer.ip);
        ShowStatus(s.c_str());
    }

    lanpair::PairError err;
    const std::string localId = MakeLanPeerId();
    const lanpair::PairRole localRole =
        (cs->lan_pair_role == 1) ? lanpair::PairRole::Receiver :
        (cs->lan_pair_role == 2) ? lanpair::PairRole::Donor    : lanpair::PairRole::Dual;
    auto session = LanPairSession::connect(
        foundPeer.ip, cs->lan_pair_port, localId, targetPeerId,
        cs->password,   // empty = use stored trust key
        &err, localRole);

    if (!session) {
        std::string msg = LngStrU8(IDS_LAN_ERR_CONN_FAILED, "LAN Pair: connection failed");
        if (!err.message.empty()) msg += " \xe2\x80\x94 " + err.message;
        if (cs->feedback) cs->feedback->ShowError(msg.c_str());
        return SFTP_FAILED;
    }

    session->setTimeoutMin(cs->lan_pair_timeout_min);
    session->setTrustedInstaller(cs->lan_pair_trusted_installer);
    cs->lanSession = std::move(session);

    ShowStatusId(IDS_LOG_LAN_CONNECTED, nullptr, true);
    return SFTP_OK;
}

int SftpConnect(pConnectSettings ConnectSettings)
{
    // A reconnect replaces the libssh2 session.  Stop the old timer before
    // touching session state; a fresh timer is started after a successful
    // reconnect below.
    StopSshKeepAlive(ConnectSettings);
    int hr = 0;
    if (IsLanPairTransport(ConnectSettings)) {
        return LanPairConnect(ConnectSettings);
    }
    if (IsPhpAgentTransport(ConnectSettings)) {
        ShowStatusId(IDS_LOG_PHP_AGENT_MODE, nullptr, true);
        std::string probeError;
        if (PhpAgentProbe(ConnectSettings, &probeError) != SFTP_OK) {
            if (ConnectSettings->feedback) {
                if (probeError.empty()) {
                    std::array<char, 256> msgbuf{};
                    const int n = LoadStr(msgbuf, IDS_PHP_PROBE_FAILED);
                    probeError = n > 0 ? msgbuf.data() : "PHP Agent probe failed. Check URL and key.";
                }
                ConnectSettings->feedback->ShowError(probeError);
            }
            return SFTP_FAILED;
        }
        return SFTP_OK;
    }

    if (!LoadSSHLib())
        return SFTP_FAILED;
    if (!loadAgent && ConnectSettings->useagent) {
        std::array<char, 128> msgTemplate{};
        LoadStr(msgTemplate, IDS_SSH2_TOO_OLD);
        std::string msg = msgTemplate.data();
        auto pos = msg.find("%s");
        if (pos != std::string::npos)
            msg.replace(pos, 2, LIBSSH2_VERSION);
        if (ConnectSettings->feedback) {
            ConnectSettings->feedback->ShowError(msg.c_str());
        }
        return SFTP_FAILED;
    }
    std::array<char, 1024> buf{};
    std::array<char, 250> connecttoserver{};
    std::array<char, 250> progressbuf{};

    int progress = 0;
    unsigned short connecttoport;
    int loop;
    SYSTICKS lasttime = get_sys_ticks();
    auto fail = [&](int code) -> int {
        return CleanupFailedConnect(ConnectSettings, code, &progress, &loop, &lasttime);
    };

    {
        int precheckCode = SFTP_OK;
        if (!ValidateConnectState(ConnectSettings, &precheckCode))
            return precheckCode;
    }

    if (ProgressProc && ProgressProc(PluginNumber, "Connecting...", "-", progress))
        return fail(-9);

    if (!ResolveConnectEndpoint(ConnectSettings, connecttoserver.data(), connecttoserver.size(), &connecttoport)) {
        if (ConnectSettings->proxytype == sftp::Proxy::http ||
            ConnectSettings->proxytype == sftp::Proxy::socks4 ||
            ConnectSettings->proxytype == sftp::Proxy::socks5) {
            if (ConnectSettings->feedback)
                ConnectSettings->feedback->ShowError(LngStrU8(IDS_ERR_INVALID_PROXY, "Invalid proxy server address.").c_str());
            return fail(ConnectSettings->proxytype == sftp::Proxy::http ? -11 : -12);
        }
        if (ConnectSettings->feedback) {
            ConnectSettings->feedback->ShowError(LngStrU8(IDS_ERR_NOT_SUPPORTED, "Function not supported yet!").c_str());
        }
        return fail(-13);
    }
    ShowStatus("========================================");
    ShowStatusId(IDS_CONNECT_TO, ConnectSettings->server, true);

    progress = PROG_SOCKET_CONNECT;

    if (ConnectSettings->use_jump_host && !ConnectSettings->jump_host.empty()) {
        if (ConnectSettings->proxytype != sftp::Proxy::notused) {
            const char* msg =
                "This session is configured with both a proxy and a jump host. "
                "The plugin connects to the jump host directly, which would bypass the proxy. "
                "Disable either the proxy or the jump host.";
            ShowStatus(msg);
            if (ConnectSettings->feedback)
                ConnectSettings->feedback->ShowError(msg);
            return fail(-26);
        }
        // -----------------------------------------------------------------
        // ProxyJump path:
        // 1. TCP + SSH to jump host
        // 2. direct-tcpip channel to target
        // 3. Target SSH session runs over channel (via SEND/RECV callbacks)
        // -----------------------------------------------------------------
        JumpHostSettings jump;
        jump.host        = ConnectSettings->jump_host;
        jump.port        = ConnectSettings->jump_port;
        jump.user        = ConnectSettings->jump_user;
        jump.password    = ConnectSettings->jump_password;
        jump.pubkeyfile  = ConnectSettings->jump_pubkeyfile;
        jump.privkeyfile = ConnectSettings->jump_privkeyfile;
        jump.useagent    = ConnectSettings->jump_useagent;
        jump.fingerprint = ConnectSettings->jump_fingerprint;

        // ProxyJump creates its jump session before the normal target-session
        // initialization path has a chance to lazily create the backend.
        if (!g_sshBackend)
            g_sshBackend = CreateSshBackend();
        if (!g_sshBackend)
            return fail(-60);

        // Target is the server configured in the profile (resolved already
        // in connecttoserver/connecttoport above).
        auto stream = ConnectViaJumpHost(
            ConnectSettings, jump, g_sshBackend.get(),
            ConnectSettings->server, ConnectSettings->customport,
            progress, loop, lasttime);

        if (!stream)
            return fail(-25);

        // Update the in-memory fingerprint copy (may have been set on first connect).
        ConnectSettings->jump_fingerprint = jump.fingerprint;
        ConnectSettings->transport_stream = std::move(stream);
        // cs->sock has been set to the jump socket by ConnectViaJumpHost.

    } else {
        // -----------------------------------------------------------------
        // Direct / proxy path (existing behaviour, unchanged)
        // -----------------------------------------------------------------
        int socketErr = EstablishSocketConnection(ConnectSettings, connecttoserver.data(), connecttoport, progress, loop, lasttime);
        if (socketErr != 0) {
            return fail(socketErr);
        }

        // **********************************************************
        //  Proxy?
        hr = NegotiateProxy(ConnectSettings, connecttoport, progress, loop, lasttime);
        if (hr != 0) return fail(hr);
    }

    hr = InitializeSshSession(ConnectSettings, progress, loop, lasttime, g_sshBackend);
    if (hr != 0) return fail(hr);

    progress = PROG_AUTH_START;
    LoadStr(buf, IDS_SSH_LOGIN);
    if (ProgressProc(PluginNumber, buf.data(), "-", progress))
        return fail(-80);

    hr = VerifyServerFingerprint(ConnectSettings);
    if (hr != 0) return fail(hr);

    // Ask for user name if none was entered
    if (!EnsureUserNameIfMissing(ConnectSettings))
        return fail(-110);

    hr = PerformAuthentication(ConnectSettings, progress, loop, lasttime, progressbuf.data(), loadAgent);
    if (hr != 0) return fail(hr);

    ShowStatusId(IDS_LOG_POST_AUTH_INIT, nullptr, true);
    ShowStatus(ConnectSettings->scponly ? "SCP only mode" : "SFTP mode");
    RunPostAuthAutoDetect(ConnectSettings);

    progress = PROG_SFTP_INIT;

    RunPostAuthUserCommand(ConnectSettings, progressbuf.data(), progress, &loop, &lasttime);

    ResolveScpLargeFileProbe(ConnectSettings);

    progress = PROG_SFTP_INIT;

    if (!InitializeSftpSubsystemIfNeeded(ConnectSettings, progress, &loop, &lasttime))
        return fail(SFTP_FAILED);

    progress = PROG_DONE;

    LoadStr(buf, IDS_GET_DIRECTORY);
    if (ProgressProc(PluginNumber, buf.data(), "-", progress))
        return fail(SFTP_FAILED);

    if (ConnectSettings->ssh_keepalive_runtime)
        StartSshKeepAlive(ConnectSettings);
    CONN_LOG("SftpConnect success");
    return SFTP_OK;
}

void SftpGetServerBasePathW(LPCWSTR DisplayName, LPWSTR RelativePath, size_t maxlen, LPCSTR inifilename)
{
    std::array<char, MAX_PATH> displayNameA{};
    std::array<char, MAX_PATH> server{};
    walcopy(displayNameA.data(), DisplayName, displayNameA.size() - 1);
    GetPrivateProfileString(displayNameA.data(), "server", "", server.data(), server.size() - 1, inifilename);
    // LAN Pair: base path is always root.
    if (_strnicmp(server.data(), "lanpair://", 10) == 0) {
        wcslcpy(RelativePath, L"/", maxlen);
        return;
    }
    ReplaceBackslashBySlash(server.data());
    // Remove trailing sftp://
    if (_strnicmp(server.data(), "sftp://", 7) == 0)
        memmove(server.data(), server.data() + 7, strlen(server.data()) - 6);
    ReplaceBackslashBySlash(server.data());
    char* p = strchr(server.data(), '/');
    if (p)
        awlcopy(RelativePath, p, maxlen);
    else
        wcslcpy(RelativePath, L"/", maxlen);
}

int codepagelist[kCodepageListCount] = {-1, -2, 0, 1, 2, 1250, 1251, 1252, 1253, 1254, 1255, 1256, 1257, 1258,
                                        936, 950, 932, 949, 874, 437, 850, 20866, -3, -4};

bool SftpConfigureServer(LPCSTR DisplayName, LPCSTR inifilename)
{
    tConnectSettings ConnectSettings{};
    ConnectSettings.dialogforconnection = false;
    return ShowConnectDialog(&ConnectSettings, DisplayName, inifilename);
}

int SftpCloseConnection(pConnectSettings ConnectSettings)
{
    int rc;
    if (ConnectSettings) {
        StopSshKeepAlive(ConnectSettings);
        // LAN Pair: disconnect file session immediately.
        if (ConnectSettings->lanSession) {
            ConnectSettings->lanSession->disconnect();
            ConnectSettings->lanSession.reset();
        }
        // Fast teardown path: during full disconnect do not perform graceful shell
        // shutdown (can block UI on restrictive SCP servers). Session disconnect
        // below will close remote channels anyway.
        if (ConnectSettings->scpShellChannel) {
            ConnectSettings->scpShellChannel.reset();
            ConnectSettings->scpShellMsgBuf.clear();
            ConnectSettings->scpShellErrBuf.clear();
        }
        ConnectSettings->checksumJobs.clear();
        ConnectSettings->checksumTool = 0;
        ConnectSettings->loginNoiseState = 0;
        ConnectSettings->loginNoise.clear();
        if (ConnectSettings->scponly) {
            // Fast close for SCP-only sessions: skip graceful shutdown loops that can block UI.
            ConnectSettings->sftpsession.reset();
            if (ConnectSettings->session) {
                ConnectSettings->session->free();
                ConnectSettings->session.reset();
            }
            if (ConnectSettings->sock != INVALID_SOCKET) {
                closesocket(ConnectSettings->sock);
                ConnectSettings->sock = INVALID_SOCKET;
            }
            ConnectSettings->transport_stream.reset();
            ConnectSettings->feedback.reset();
            return SFTP_FAILED;
        }
        SYSTICKS starttime = get_sys_ticks();
        bool doabort = false;
        if (ConnectSettings->sftpsession) {
            do {
                rc = ConnectSettings->sftpsession->shutdown();
                if (EscapePressed())
                    doabort = true;
                if (doabort && get_ticks_between(starttime) > DISCONNECT_ABORT_MS)
                    break;
                if (get_ticks_between(starttime) > DISCONNECT_TIMEOUT_MS)
                    break;
                if (rc == LIBSSH2_ERROR_EAGAIN)
                    WaitForSshIo(ConnectSettings);
            } while (rc == LIBSSH2_ERROR_EAGAIN);
            ConnectSettings->sftpsession.reset();
        }
        if (ConnectSettings->session) {
            do {
                rc = ConnectSettings->session->disconnect("Disconnect");
                if (EscapePressed())
                    doabort = true;
                if (doabort && get_ticks_between(starttime) > DISCONNECT_ABORT_MS)
                    break;
                if (get_ticks_between(starttime) > DISCONNECT_TIMEOUT_MS)
                    break;
                if (rc == LIBSSH2_ERROR_EAGAIN)
                    WaitForSshIo(ConnectSettings);
            } while (rc == LIBSSH2_ERROR_EAGAIN);
            ConnectSettings->session->free();
            ConnectSettings->session.reset();
        }
        // Release the transport stream (jump channel + jump SSH session) AFTER
        // the target session is freed above and BEFORE the jump socket closes.
        ConnectSettings->transport_stream.reset();
        if (ConnectSettings->sock != INVALID_SOCKET) {
            closesocket(ConnectSettings->sock);
            ConnectSettings->sock = INVALID_SOCKET;
        }
        ConnectSettings->feedback.reset();
    }
    return SFTP_FAILED;
}

bool ReconnectSFTPChannelIfNeeded(pConnectSettings ConnectSettings)
{
    if (IsLanPairTransport(ConnectSettings))
        return ConnectSettings->lanSession && ConnectSettings->lanSession->isConnected();
    if (IsPhpAgentTransport(ConnectSettings))
        return true;

    if (ConnectSettings->scponly) {
        // No SFTP subsystem to reconnect, but verify the SSH session and socket are alive.
        // If the socket dropped or the session is gone, do a full reconnect so subsequent
        // ConnectChannel() calls have a live session to work with.
        bool sessionGone = !ConnectSettings->session;
        bool sockLost    = (ConnectSettings->sock == INVALID_SOCKET)
                        || IsSocketError(ConnectSettings->sock);
        if (sessionGone || sockLost) {
            CONN_LOG("ReconnectSFTP(SCP): session/sock lost (gone=%d sockLost=%d), reconnecting",
                     sessionGone ? 1 : 0, sockLost ? 1 : 0);
            ShowStatusId(IDS_LOG_SCP_RECONNECT, nullptr, true);
            auto savedFeedback = std::move(ConnectSettings->feedback);
            SftpCloseConnection(ConnectSettings);
            ConnectSettings->feedback = std::move(savedFeedback);
            Sleep(RECONNECT_SLEEP_MS);
            SftpConnect(ConnectSettings);
            CONN_LOG("ReconnectSFTP(SCP): after reconnect session=%s",
                     ConnectSettings->session ? "OK" : "FAILED");
        }
        return ConnectSettings->session != nullptr;
    }
    if (ConnectSettings->neednewchannel || ConnectSettings->sftpsession == nullptr) {
        ConnectSettings->neednewchannel = false;
        SYSTICKS starttime = get_sys_ticks();
        int rc;
        int loop = 0;
        if (ConnectSettings->sftpsession) {
            do {
                rc=ConnectSettings->sftpsession->shutdown();
                if (rc == LIBSSH2_ERROR_EAGAIN)
                    WaitForSshIo(ConnectSettings);
            } while (rc == LIBSSH2_ERROR_EAGAIN && get_ticks_between(starttime) < RECONNECT_SFTP_TIMEOUT_MS);
            ConnectSettings->sftpsession.reset();
        }

        if (ConnectSettings->session) {
            const SYSTICKS initStart = get_sys_ticks();
            do {
                ConnectSettings->sftpsession = nullptr;
                if (ProgressLoop("Reconnect SFTP channel", 0, 100, &loop, &starttime))
                    break;
                {
                    auto sftpPtr = ConnectSettings->sftpservercommand.empty()
                        ? ConnectSettings->session->sftpInit()
                        : ConnectSettings->session->sftpInitCommand(ConnectSettings->sftpservercommand.c_str());
                    if (sftpPtr) {
                        ConnectSettings->sftpsession = std::move(sftpPtr);
                    } else if (ConnectSettings->session->lastErrno() != LIBSSH2_ERROR_EAGAIN) {
                        break;
                    }
                }
                if (get_ticks_between(initStart) >= RECONNECT_SFTP_TIMEOUT_MS)
                    break;
                WaitForSshIo(ConnectSettings);
            } while (!ConnectSettings->sftpsession);
        }

        // Reconnect the full connection when subsystem recovery fails.
        if (!ConnectSettings->sftpsession) {
            ShowStatusId(IDS_LOG_RECONNECT, nullptr, true);
            auto savedFeedback = std::move(ConnectSettings->feedback);
            SftpCloseConnection(ConnectSettings);
            ConnectSettings->feedback = std::move(savedFeedback);
            Sleep(RECONNECT_SLEEP_MS);
            SftpConnect(ConnectSettings);
        }
        ConnectSettings->neednewchannel = ConnectSettings->sftpsession == nullptr;
    }
    return !ConnectSettings->neednewchannel;
}
