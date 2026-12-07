# SFTP Plugin for Total Commander

A maintained C++20 SFTP/SCP/PHP/LAN plugin for Total Commander, available for both x64 and x86.

The plugin supports several transfer paths and automatically uses the one selected in the connection profile: native SFTP, native SCP, shell transfer, PHP Agent over HTTP, or direct LAN Pair. It is designed for ordinary OpenSSH installations as well as restricted systems such as OpenWrt/Dropbear.

For servers that reject the standard SFTP subsystem request but can run an SFTP server binary manually, configure a custom command in the connection profile:

  ```ini
  sftpservercommand=/usr/lib/sftp-server
  ```

The optional keepalive setting sends SSH protocol traffic only. It is intended for idle-connection handling by firewalls, NAT devices, and servers; it does not emulate file activity or change a server's own idle-timeout policy.

### Connect as a Windows drive

Install [WinFsp](https://github.com/winfsp/winfsp) (WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos). `SSHFS-Win` is not required: the plugin mounts the drive directly over its built-in `libssh2` SFTP client. In a saved **SSH (SFTP/SCP)** session, enable **Connect as a Windows drive (WinFsp)** and choose a **Drive letter** from `D:` through `Z:`, or leave it on **Auto**. Open the saved session from the plugin root. Total Commander opens the configured remote directory as a drive, where you can use the regular **New** context menu, rename/delete files on both Linux and Windows SFTP servers, and edit files with Windows applications. If the selected letter is occupied, the plugin shows an error.

Drive mode runs completely in the background with no console window and supports the plugin's full SSH/SFTP stack (OpenSSH/PEM and `.ppk` keys, Pageant, saved/master passwords, Proxy, Jump Host, custom SFTP server command, and UTF-8/ANSI codepages). The drive stays mounted while Total Commander is open. To disconnect, click the SFTP drive icon in the Windows system tray, click **Disconnect** in the session properties (`Alt+Enter`), or save updated session settings.

![SFTP connection dialog with SSH keepalive](images/custom-sftp-server-command-dialog.png)

> [!IMPORTANT]
> **Modern OpenSSH key authentication**
>
> Public-key authentication works with modern OpenSSH servers (8.8+, including stock Ubuntu 24.04/26.04 with OpenSSH 10.x) using valid `ed25519` and `RSA` keys.
>
> Root cause: the bundled libssh2 was built against the Windows WinCNG crypto backend, which does not implement `ed25519`, `curve25519-sha256`, `AES-GCM`, or RFC 4251 mpint encoding for RSA public keys (`gen_publickey_from_rsa` missed the leading-zero rule, so the SHA-256 fingerprint of the client-presented pubkey never matched `authorized_keys` when the modulus had its MSB set — roughly half of real keys).
>
> Fixed by switching libssh2 to a statically linked **mbedTLS 3.6.6** backend and patching three upstream libssh2 1.11.1 defects (uninitialized `int ret`, missing mpint leading-zero, RSA-SHA2 default when `server-sig-algs` is absent). Plugin grew ~1 MB; still single-file, no DLLs, no VC++ Redistributable. ed25519, ECDSA, AES-GCM, curve25519-sha256, mlkem768x25519 all now work end-to-end.

> [!IMPORTANT]
> **2026-03-21 — PHP Agent TAR batch download + sftp.php update required**
>
> Users running recent builds with the **TAR stream** option enabled may have experienced:
> - Silent batch download failures (0 files received) when downloading multiple files
> - HTTP 504 Gateway Timeout on OVH / home.pl when downloading large file sets
> - TAR upload failures for directory archives exceeding 4 GB
>
> All three are now fixed. **Upload the updated `sftp.php`** from the plugin directory to your server
> before using TAR batch download. See [PHP Agent Deployment](#php-agent-deployment) for instructions.

![SFTP Plugin](images/sftp01.jpg)

Modern C++20 SFTP/SCP/PHP/LAN plugin for Total Commander x64 and x86.

Complete C-to-C++ rewrite of the original SFTP plugin by Christian Ghisler. Core transport, authentication, and session modules were re-engineered from scratch with a compatibility-first execution model, interface-driven backend abstraction, and hardened security primitives. The plugin selects the optimal transfer path at runtime — native SFTP, native SCP, shell chunk transfer via `cat`/`dd`/`base64`, PHP Agent over HTTP, or direct LAN Pair — depending on server constraints and deployment topology.

---

## Table of Contents

- [Feature Overview](#feature-overview)
- [Architecture](#architecture)
- [Transfer Protocols](#transfer-protocols)
- [Authentication System](#authentication-system)
- [Security and Password Storage](#security-and-password-storage)
- [Connection Management](#connection-management)
- [LAN Pair Transport](#lan-pair-transport)
- [PHP Agent and PHP Shell](#php-agent-and-php-shell)
  - [Command History](#command-history)
- [Remote File Operations](#remote-file-operations)
- [Shell Engineering Details](#shell-engineering-details)
- [Module Map](#module-map)
- [Source Tree](#source-tree)
- [Build System](#build-system)
- [System Requirements](#system-requirements)
- [Packaging and Installation](#packaging-and-installation)
- [PHP Agent Deployment](#php-agent-deployment)
- [Localization](#localization)
- [Roadmap](#roadmap)
- [Download](#download)

---

## Feature Overview

### Transfer Protocols

| Protocol | Description |
|----------|-------------|
| **SFTP** | Primary transport. Full subsystem support, streaming transfers, resume on interrupted downloads and uploads. |
| **SCP (native)** | Faster than SFTP on many servers. Includes >2 GB file detection via 64-bit server check. |
| **Shell Fallback** | `cat` / `dd` / `base64` chunk pipeline for servers blocking SFTP subsystem and `scp`. Operates over a hidden interactive SSH channel. |
| **Jump Host (ProxyJump)** | Bastion-routed SSH via `direct-tcpip` tunneling. No external `ssh.exe` required. |
| **PHP Agent (HTTP)** | Standalone HTTP transfer mode backed by a single `sftp.php` file. Supports hosts with no SSH account or blocked subsystem. Directory uploads and batch file downloads transferred as a single TAR stream (opt-in via `php_tar` checkbox). TAR transfers replace thousands of individual HTTP requests with one POST/GET. |
| **PHP Shell (HTTP)** | Pseudo-terminal over HTTP via `SHELL_EXEC` in `sftp.php`. Persistent command history (Up/Down arrows, 128-entry ring buffer) stored in `%APPDATA%\GHISLER\shell_history.txt`. Maintains working-directory context across requests. |
| **LAN Pair** | Direct Windows-to-Windows pairing mode. SPAKE2 (P-256) authentication and AES-256-GCM encrypted file-transfer frames, UDP broadcast peer discovery. |

### Authentication Methods

| Method | Notes |
|--------|-------|
| **Password** | Standard password auth. |
| **Keyboard-Interactive** | Includes automated password-change-request handling. |
| **PEM / OpenSSH** | Traditional private key formats, passed directly to libssh2. |
| **PPK v2 / v3 (native)** | Built-in PuTTY key file parser. No external tools. BCrypt + Argon2d/i/id + AES-256-CBC. |
| **Pageant** | SSH Agent integration. Auto-launch from `pageant.lnk` in the plugin directory. |
| **Fallback chain** | Automatic progression: Pageant → key file → keyboard-interactive → password. |

### Security Primitives

- Windows DPAPI (`CryptProtectData`) for password storage at the Windows account level.
- TC Master Password integration via `CryptProc` API with `!` sentinel.
- `SecureZeroMemory` on all sensitive buffers after use.
- PBKDF2-HMAC-SHA256 (120,000 iterations), SPAKE2 (RFC 9382, P-256), and AES-256-GCM encrypted frames in LAN Pair.
- DPAPI-protected LAN Pair trust keys stored persistently per peer pair.
- `DllExceptionBarrier` — C++ exception firewall at every exported entry point; prevents any exception from crossing the ABI boundary into Total Commander (which would cause an immediate host crash).
- Legacy XOR passwords: read-only backward compatibility, never written for new profiles.

### Additional Capabilities

- Session import from PuTTY and WinSCP Windows Registry.
- Session import from PuTTY Portable: select the PuTTY Portable folder — the plugin finds `putty.reg` automatically (recursive search up to 4 levels deep).
- Session import from KiTTY Portable: select the KiTTYPortable root — the plugin finds the `Sessions` folder automatically (recursive search up to 4 levels deep); individual session files, only SSH sessions imported; stored passwords are automatically decrypted and saved to the plugin profile (DPAPI-protected).
- Proxy support: HTTP CONNECT, SOCKS4, SOCKS4a, SOCKS5 (with or without credentials).
- Optional SSH keepalive for idle SSH sessions (off by default; configurable from the connection dialog or `[Configuration]` in `sftpplug.ini`).
- Dual-stack IPv4/IPv6 (`getaddrinfo`, `AF_INET6`).
- Host key fingerprint verification with first-connection warning and change alert.
- Automatic UTF-8 filename detection via remote `locale` command.
- Automatic CRLF/LF conversion on text-mode transfers.
- Symlink tracking including `~` home directory shortcut protection.
- External `.lng` file localization — **15 languages** (EN/PL/RU/DE/FR/ES/IT/CS/HU/NL/PT-BR/RO/SK/UK/JA/ZH-CN) — dynamic dialog translation at runtime, auto-detected from TC `wincmd.ini`, language-aware control layout (`ArrangeInlineRow`)
- Dual-architecture distribution: x64 (`SFTPplug.wfx64`) and x86 (`SFTPplug.wfx`) in a single ZIP.
- Built-in CHM help (`sftpplug.chm`) opened from the plugin dialog Help button.
- Background transfer support (TC `BG_DOWNLOAD` / `BG_UPLOAD` flags).

---

## Architecture

### Layered Structure

```mermaid
flowchart TD
    A[TC WFX API] --> B[Entry Points]
    B --> C[SSH Layer]
    B --> D[Transfer Layer]
    B --> L[LAN Pair]
    C --> C1[Network/Proxy/Jump]
    C --> C2[Auth/Session]
    C --> C3[Dialog/Settings]
    D --> D1[SFTP/SCP/Shell]
    D --> D2[RemoteOps/Utils]
    D --> D3[PHP Agent/Shell]
    L --> L1[LanPair Session]
    C1 --> E[ISshBackend]
    C2 --> E
    D1 --> E
    D2 --> E
    E --> F[Libssh2]
    B --> G[IUserFeedback]
    G --> H[Win32 UI]
```

```
WFX API Layer
  ↓
DllExceptionBarrier (every exported Fs* function)
  ↓
Plugin Entry Points (FsFindFirst / FsGetFile / FsPutFile / FsExecuteFile / ...)
  ↓
┌───────────────────────────────────────────┐
│  Business Logic Layer                     │
│  ├─ ConnectionNetwork / ProxyNegotiator   │
│  ├─ ConnectionAuth / SessionPostAuth      │
│  ├─ SFTP / SCP / Shell fallback           │
│  ├─ PHP Agent (HTTP) / PHP Shell          │
│  └─ UI separation (IUserFeedback)         │
└───────────────────────────────────────────┘
  ↓
ISshBackend Interface (ISshSession / ISshChannel / ISftpHandle)
  ↓
Libssh2Backend Implementation (libssh2 statically linked)
```

### ABI Exception Barrier

Total Commander is not built with the same compiler or exception-handling model as the plugin. Any C++ exception escaping an exported `Fs*` function crosses the ABI boundary and crashes the host process immediately.

`DllExceptionBarrier` (`DllExceptionBarrier.cpp`) is an RAII firewall applied at **every** exported entry point:

```cpp
int WINAPI FsGetFileW(LPCWSTR RemoteName, LPWSTR LocalName, ...) {
    sftp::DllExceptionBarrier barrier;
    return sftp::dll_invoke(barrier, FS_FILE_READERROR, [&]() -> int {
        // implementation — may throw freely
    });
}
```

When an exception is caught, the barrier:

1. Captures the call stack immediately via `CaptureStackBackTrace` + `SymFromAddr` / `SymGetLineFromAddr64` (Windows DbgHelp; SRWLOCK-serialised; lazy-initialized — zero overhead when no exception occurs).
2. Stores the live exception as `std::exception_ptr` (type preserved without RTTI; project builds with `/GR-`).
3. Re-throws locally to classify and extract `what()` text across `std::system_error` / `std::bad_alloc` / `std::exception` hierarchy.
4. Logs diagnostic + stack trace via `SFTP_LOG`.
5. Shows a `MessageBoxW` to the user (once per incident) with the full exception message and call stack.

Symbol names and file:line numbers resolve when the PDB sits next to `sftpplug.wfx`. Both Debug and Release configurations emit PDBs. Without a PDB, hex addresses are printed — still sufficient to identify the failing `Fs*` call chain.

`ShutdownSymbols()` is called from `DllMain DLL_PROCESS_DETACH` to release DbgHelp resources correctly, allowing re-initialization if TC reloads the DLL within the same process.

### ISshBackend Interface

All libssh2 calls are routed through pure-virtual interfaces: `ISshSession`, `ISshChannel`, `ISftpHandle`, `ISftpSession`, `ISshAgent`. This fully decouples business logic from the underlying SSH library.

```cpp
// ISftpHandle — wraps LIBSSH2_SFTP_HANDLE*
struct ISftpHandle {
    virtual ssize_t read(char* buf, size_t len) = 0;
    virtual ssize_t write(const char* buf, size_t len) = 0;
    virtual int readdir(char* buf, size_t blen,
                        char* longentry, size_t llen,
                        LIBSSH2_SFTP_ATTRIBUTES* attrs) = 0;
    virtual int fstat(LIBSSH2_SFTP_ATTRIBUTES* attrs, int setstat) = 0;
    virtual void seek(size_t offset) = 0;
    // ...
};
```

Consequences:
- Future backend migration (e.g., libssh) requires no changes to transfer or auth logic.
- Mock implementations allow unit-testing transfer paths without a real server.

### RAII and Memory Safety

- `std::unique_ptr<ISshSession>`, `std::unique_ptr<ISftpHandle>` throughout.
- `handle_util::AutoHandle<HANDLE>` for Windows file handles.
- `DataBlob` RAII wrapper for `CryptProtectData` / `CryptUnprotectData` output, calling `SecureZeroMemory` then `LocalFree` in destructor.
- `ConnectionGuard` RAII in `PluginEntryPoints.cpp` — ensures new connections are always closed and removed from the registry on any error path in `FsFindFirstW`, preventing resource leaks even when exceptions or early returns occur.
- No manual `new` / `delete` in any module written after the rewrite.

### IUserFeedback Pattern

`WindowsUserFeedback` implements a `IUserFeedback` interface that separates all `MessageBox` / progress-window calls from connection and transfer logic. This prevents UI calls on non-UI threads and makes background transfer mode stable.

### C++20 Feature Usage

| Feature | Used in |
|---------|---------|
| `std::span<const uint8_t>` | LanPair HMAC/PBKDF2, ShellFallbackTransfer |
| `std::string_view` | CoreUtils, LanPair, ProxyNegotiator, UnicodeHelpers |
| `std::optional<T>` | PasswordCrypto, LanPair, PpkConverter |
| `std::format` | PhpAgentClient |
| `constexpr` throughout | All modules |
| `noexcept` | LanPairSession public API, DllExceptionBarrier |
| `std::filesystem` | LanPair, build utilities |
| `std::thread`, `std::mutex`, `std::atomic` | LanPair discovery service |
| Designated initializers | Config structs |
| `int8_t` for tri-state flags | SftpTransfer autodetect |

---

## Connection Lifecycle

```mermaid
flowchart LR
    Start[Read TC Lang] --> UI[UI Language]
    Profile[Resolve Profile] --> T{Transport}
    T -->|LAN Pair| LP[Discovery]
    LP --> LS[Connect]
    LS --> Ops[Operations]
    T -->|PHP| PH[HTTP Auth]
    PH --> Ops
    T -->|SSH| S[Socket]
    S --> P{Proxy?}
    P -->|Yes| PN[Negotiate]
    P -->|No| J{Jump?}
    PN --> J
    J -->|Yes| JH[Auth]
    JH --> JT[Tunnel]
    JT --> I[Init SSH]
    J -->|No| I
    I --> F[Fingerprint]
    F --> A[Auth]
    A --> M{Submode}
    M -->|SFTP| SI[SFTP Init]
    M -->|SCP| SC[SCP Path]
    M -->|Shell| SH[Shell Path]
    SI --> Ops
    SC --> Ops
    SH --> Ops
```

Operational constraints enforced in every network loop:
- No unbounded EAGAIN spin.
- Per-phase timeout for connect, auth, and read.
- Deterministic cleanup on every failure path.

---

## Transfer Protocols

### SFTP (Primary)

Full SFTP subsystem support via libssh2. Streaming reads and writes with configurable chunk sizes. Transfer resume implemented correctly: uses `LIBSSH2_SFTP_ATTR_SIZE` flag in `fstat` to determine the actual remote file size before seeking — fixing a regression where resumes always restarted from offset 0.

Some SSH servers allow interactive SSH login and can run an SFTP server binary
manually, but do not expose the standard `sftp` subsystem. One real-world
example is OpenWrt 25.x with Dropbear, where an SFTP server binary may be
available but the subsystem request fails.

For these servers, a saved session can set:

```ini
sftpservercommand=/usr/lib/sftp-server
```

This starts SFTP with an SSH `exec` request, equivalent to OpenSSH's
`sftp -s /path/to/sftp-server host`.

The value can be set in the connection dialog or manually in `sftpplug.ini`.

### SCP (Native)

Dedicated `ScpTransfer.cpp` engine. Handles the SCP wire protocol without the SFTP subsystem. Faster than SFTP on many servers due to lower protocol overhead.

**>2 GB file support:**

| Step | Implementation |
|------|---------------|
| Server architecture check | Remote `file $(which scp)` to detect 64-bit binary |
| Transfer mode | Automatic adjustment for large files |
| Fallback | Shell transfer if SCP limit is detected at runtime |

Requires libssh2 ≥ 1.7.0 for 64-bit size field support.

### Shell Fallback (DD / Base64)

For servers where the SFTP subsystem is blocked and `scp` is unavailable. Uses a hidden interactive SSH shell channel.

```mermaid
sequenceDiagram
    participant L as Local
    participant P as Plugin
    participant C as SSH Channel
    participant S as Server
    L->>P: Read chunk
    P->>P: Base64 encode
    P->>C: Send payload
    C->>S: printf '%s' | base64 -d
    S-->>C: Output
    C-->>P: Parse
```

**Upload:** Split data into 1024-byte chunks → base64-encode → send via `printf '%s' | base64 -d` → server appends decoded bytes.

**Download:** Fast path via `cat`. Fallback to `base64 -w 0` when binary pipe is unreliable. Incremental decode (streaming, no full-file buffering).

Chunk size kept below 1024 bytes (1368 base64 characters) to stay within shell line-length limits on restricted hosts.

Base64 encoder is self-contained (`ShellB64Encode` / `ShellB64Decode` in `ShellFallbackTransfer.cpp`), with no external dependency.

### Jump Host (ProxyJump)

Handled in `JumpHostConnection.cpp`. Connects and authenticates to the bastion host, then opens a `direct-tcpip` channel to the final target. The full auth sequence (including PPK, Pageant, keyboard-interactive) runs on the jump host before the tunnel is established. No external `ssh.exe` binary involved.


## Authentication System

### Method Selection and Fallback

```mermaid
flowchart TD
    Start[Start Auth] --> P1{Pageant?}
    P1 -->|Yes| P2[Pageant]
    P1 -->|No| K1[Key File]
    P2 -->|OK| Done[Auth OK]
    P2 -->|Fail| K1
    K1 -->|OK| Done
    K1 -->|Fail| K2{Kbd-Int?}
    K2 -->|Yes| K3[Kbd-Int]
    K2 -->|No| PW[Password]
    K3 -->|OK| Done
    K3 -->|Fail| PW
    PW -->|OK| Done
    PW -->|Fail| Err[Auth Failed]
```

Fail-fast local validation before any network auth attempt:

| Condition | Behavior |
|-----------|----------|
| `privkeyfile` not set | Immediate local error — no fallback stall |
| Explicit `pubkeyfile` missing from disk | Immediate local error |
| Invalid PPK format | Precise error with MAC/KDF diagnostics |

This eliminates the minute-long UI freeze caused by impossible auth attempts in the original plugin.

### Native PPK v2 / v3 Decoder

Implemented in `PpkConverter.cpp`. Converts PuTTY Private Key files to traditional PEM format for libssh2 — no external tools, no `puttygen.exe`.

**PPK v3 specification coverage:**

| Component | Implementation |
|-----------|---------------|
| KDF | Argon2d / Argon2i / Argon2id — statically linked (argon2, /MT) |
| Encryption | AES-256-CBC |
| MAC | HMAC-SHA-256 over `(algorithm ‖ encryption ‖ comment ‖ public_blob ‖ private_blob_plain)` |
| MAC key source | Argon2 output bytes 48–79 (encrypted keys); empty string (unencrypted keys) |
| Key derivation | Windows BCrypt `BCRYPT_SHA256_ALGORITHM` with HMAC flag |
| Output | Traditional PEM, passed to `libssh2_userauth_publickey_frommemory` |

**PPK v2** uses SHA-1-based key derivation, also fully handled natively.

SSH wire format helpers (`AppendU32`, `AppendSshStr`, `ReadSshStr`) are implemented inline without any external parser library.

### Pageant Integration

Connects via named pipe to the running Pageant agent. If Pageant is not running and `pageant.lnk` exists in the plugin directory, the plugin launches it automatically before retrying agent auth.

---

## Security and Password Storage

### Storage Modes

```mermaid
graph LR
    A[Password] --> B{TC Master?}
    B -->|Yes| C[CryptProc]
    B -->|No| D[DPAPI]
    D --> E[CryptProtectData]
    C --> F[Encrypted INI]
    E --> F
```

| Mode | INI format | Description |
|------|-----------|-------------|
| TC Master Password | `password=!` | Delegated to TC `CryptProc` API |
| DPAPI | `password=dpapi:<base64>` | `CryptProtectData`, user-account scope |
| Explicit plaintext | `password=plain:<text>` | Opt-in only |
| Legacy XOR | `<decimal triplets>` | Read-only; written in 2000s versions |

### DPAPI Implementation

`DataBlob` RAII class in `PasswordCrypto.cpp`:

```cpp
class DataBlob {
    ~DataBlob() {
        if (blob_.pbData) {
            SecureZeroMemory(blob_.pbData, blob_.cbData);
            LocalFree(blob_.pbData);
        }
    }
    bool encrypt(const std::string& plain);       // CryptProtectData
    std::optional<std::string> decrypt() const;   // CryptUnprotectData
};
```

After decryption, the plaintext buffer is `SecureZeroMemory`-zeroed before `LocalFree`. Base64 encoding/decoding uses Windows `CryptBinaryToStringA` / `CryptStringToBinaryA`.

### ABI Boundary Protection

`DllExceptionBarrier` guards all exported `Fs*` functions. Any C++ exception — including `std::bad_alloc`, `std::system_error`, or third-party exceptions — is caught before it reaches Total Commander's call frame. The diagnostic (exception type, `what()` text, and resolved call stack) is logged and shown to the user in a `MessageBoxW`. TC continues running. See [ABI Exception Barrier](#abi-exception-barrier) in the Architecture section.

### Legacy XOR

The XOR key is hardcoded because:
1. XOR is obfuscation, not encryption — moving it would not improve security.
2. It is never used for writing new passwords.
3. Backward compatibility requires the same key to remain stable indefinitely.

Documented explicitly in source to prevent well-meaning refactors that would break existing user profiles.

---

## Connection Management

### Proxy Support

| Type | Auth |
|------|------|
| HTTP CONNECT | Basic (username:password) |
| SOCKS4 | None |
| SOCKS4a | None |
| SOCKS5 | None / username-password |

Implemented in `ProxyNegotiator.cpp`, isolated from the main connection path.

### Session Import

`SessionImport.cpp` reads from Windows Registry and portable installations:

| Source | Location |
|--------|---------|
| PuTTY (registry) | `HKCU\Software\SimonTatham\PuTTY\Sessions` |
| WinSCP (registry) | `HKCU\Software\Martin Prikryl\WinSCP 2\Sessions` |
| PuTTY Portable | Browse to portable folder — finds `putty.reg` recursively (up to 4 levels) |
| WinSCP Portable | Browse to `WinSCP.ini` directly |
| KiTTY Portable | Browse to KiTTYPortable root — finds `Sessions` folder recursively (up to 4 levels); individual session files per session; only SSH sessions imported; stored passwords decrypted and saved as DPAPI |

**Import Features:**
- Non-conflicting conversion to plugin INI format
- Preserves connectivity fields (host, port, user, keys)
- **KiTTY passwords**: session import uses the in-process KiTTY password decoder.
- **Checkbox picker dialog** — select any combination of sessions and import in one step
- **4-path memory** — the last 4 used folder/file paths are remembered and pre-selected on next open
- **No auto-connect** side effects during import

### Host Key Verification

SHA256 fingerprints are stored with the host and port. First connections require acceptance.
Changed keys are rejected until the saved fingerprint is deliberately updated after verification.
Matching legacy MD5 entries are migrated to SHA256. Different SSH host-key algorithms have different fingerprints.

---

## LAN Pair Transport

Direct Windows-to-Windows file transfer without SSH. Uses a custom application-layer protocol stack over TCP/UDP on the local network.

### Discovery (UDP Broadcast)

`DiscoveryService` (in `LanPair.cpp`) runs a background thread broadcasting peer announcements and collecting incoming ones.

| Parameter | Default |
|-----------|---------|
| UDP broadcast port | 45845 |
| TCP pairing port | 45846 |
| Broadcast interval | 2000 ms |
| App tag | `KVCPAIR/1` |

`PeerAnnouncement` fields: `peerId`, `hostName`, `displayName`, `ip`, `tcpPort`, `role` (`Donor` / `Receiver` / `Dual`), `lastSeen`.

### LAN3 Authentication

Both peers must run v10.3.1.0 or newer. Initial pairing requires the same non-empty password.
Both peers derive a shared pair key with PBKDF2-HMAC-SHA256 (120,000 iterations, deterministic per-pair salt),
exchange ephemeral SPAKE2 (RFC 9382, P-256) shares and mutual HMAC confirmations,
and persist the trust key locally via DPAPI. Neither the password nor a reusable verifier crosses the wire. Existing older pairings must be recreated.

### LAN Pair Roles

| Role | INI value | Behavior |
|------|-----------|----------|
| **Donor** | `lanpairrole=2` | Starts the local LAN Pair file server; waits for incoming Receiver connections; refuses to initiate outgoing connections. Use on the machine whose files will be accessed remotely. |
| **Receiver** | `lanpairrole=1` | Does not start a local file server; connects as client to the Donor. Use on the machine that will browse and transfer files. |
| **Auto** | `lanpairrole=0` | Starts a configured donor and permits connecting to another peer. |


### TrustedInstaller Access

When the **Trusted Installer** checkbox (`lanparti=1`) is enabled:

- **As Donor (server):** incoming connections are served under TrustedInstaller impersonation — the remote Receiver can read, write, delete, and rename files owned by TrustedInstaller on this machine (within the explicitly shared folder).
- **As Receiver (client):** file transfers on this machine run under TI impersonation — allows downloading to TI-protected local directories and uploading from TI-protected local paths.

Impersonation is per-connection (server) or per-transfer (client) and is always reverted after use. Requires `SeDebugPrivilege` (elevated TC). The TrustedInstaller service is started automatically if not already running.

### DPAPI Trust Key Storage

Trust keys are stored separately for each peer pair and protocol version in DPAPI.
Re-enter the shared password to recreate trust after updating older peers.

### LAN3 File Transfer

Commands, responses, directory entries, and file data travel inside AES-256-GCM encrypted frames.
Each direction uses its own 256-bit key, 4-byte salt, and strictly increasing 64-bit sequence number;
altered, replayed, or reordered frames terminate the session immediately.

The donor shares only the folder selected with **Pair**. Paths outside that folder,
parent traversal, device paths, alternate streams, and reparse points are rejected.
A donor password and selected folder are required before listening starts.

## PHP Agent and PHP Shell

Update the plugin and agent together. Requests require signature version 2 covering
the exact HTTP request target, body digest, timestamp, and nonce. Bearer-only agents
and older signatures are rejected. Deploy the configured `src/agent/sftp.php`.
The public PROBE response exposes negotiation fields only. Shell execution is disabled
by default; enable `AGENT_ALLOW_SHELL` explicitly when required. Shell working directories
are constrained to the exported root, but enabled shell commands retain the agent process permissions.


### PHP Agent (HTTP)

Single-file `sftp.php` deployed on the web server. The plugin communicates via WinHTTP (`winhttp.lib`), sending chunked `multipart/form-data` for uploads and receiving raw bytes for downloads.

Operations supported: `PROBE`, `LIST`, `GET`, `PUT`, `MKDIR`, `REMOVE`, `RENAME`, `CHMOD`, `STAT`, `TAR_STREAM`, `TAR_EXTRACT`, `TAR_PACK`, `SHELL_EXEC`.

#### TAR Streaming — Upload (TAR_EXTRACT) and Batch Download (TAR_PACK)

When the `php_tar` checkbox is enabled in the connection profile, all directory copies and batch file transfers use a single TAR HTTP round-trip instead of individual `PUT`/`GET` requests. This eliminates per-request overhead — critical on shared hosting (OVH, home.pl) where even small files cost full HTTP round-trip latency.

**Upload (TAR_EXTRACT)**

TC's `FsStatusInfo` `PUT_MULTI` / `PUT_MULTI_THREAD` session is used to collect all files. The plugin runs a first pass to compute the exact total size, then streams the complete POSIX ustar TAR in a single WinHTTP POST to `?op=TAR_EXTRACT`. The server script extracts files on-the-fly via a streaming parser (`tar_extract_stream`) — no temporary files created on the server. `Content-Length` is sent as a 64-bit header value (no 4 GB overflow). Regular `.tar` file uploads without `php_tar` enabled are unaffected.

**Batch Download (TAR_PACK)**

When TC signals a multi-file download (`FsStatusInfo GET_MULTI` / `GET_MULTI_THREAD`), each `FsGetFileW` call is intercepted and the remote path queued into `TarDownloadSession`. When the batch ends, a single POST to `?op=TAR_PACK` is sent with all remote paths (newline-separated). The server streams the ustar TAR directly to `php://output` with no buffering — no 504 Gateway Timeout even for large archives. The plugin parses the TAR stream on the fly, writing files as each entry arrives.

Both directions support **GNU LongLink** (`././@LongLink`, typeflag `L`) for paths longer than 99 characters. Files exceeding 8 589 934 591 bytes (POSIX ustar limit) are skipped cleanly without corrupting the rest of the archive.

```mermaid
sequenceDiagram
    participant TC as Total Commander
    participant P as Plugin
    participant S as sftp.php
    Note over TC,P: Batch download (GET_MULTI)
    TC->>P: FsStatusInfo GET_MULTI START
    P->>P: TarDownloadSessionBegin
    TC->>P: FsGetFileW (file 1)
    P->>P: TarDownloadSessionQueue
    TC->>P: FsGetFileW (file N)
    P->>P: TarDownloadSessionQueue
    TC->>P: FsStatusInfo GET_MULTI END
    P->>S: POST ?op=TAR_PACK
    S-->>P: ustar TAR stream
    P->>P: Parse TAR → write local files
```

```mermaid
sequenceDiagram
    participant TC as Total Commander
    participant P as Plugin
    participant S as sftp.php
    Note over TC,P: Batch upload (PUT_MULTI)
    TC->>P: FsStatusInfo PUT_MULTI START
    P->>P: TarUploadSessionBegin
    TC->>P: FsPutFileW (file 1..N)
    P->>P: TarUploadSessionQueue
    TC->>P: FsStatusInfo PUT_MULTI END
    P->>S: POST ?op=TAR_EXTRACT (TAR stream)
    S-->>P: { "extracted": N }
```

`AgentUrl` struct parsed from connection profile: `secure` (HTTPS), `host`, `port`, `object` path.

### PHP Shell (HTTP)

Uses the same `sftp.php` endpoint but routes commands through `SHELL_EXEC`. Maintains working-directory awareness across requests. Provides a pseudo-terminal experience for operational tasks on hosts with no SSH access.

#### Command History

The shell console maintains a **persistent** command history that survives session restarts and plugin reloads.

**Navigation**

| Key | Action |
|-----|--------|
| `↑` Up arrow | Recall previous command |
| `↓` Down arrow | Move forward through history (↓ after reaching the end clears the input line) |

**Storage location**

```
%APPDATA%\GHISLER\shell_history.txt
```

This is the same directory Total Commander uses for its own configuration, keeping all related data in one place. The file is a plain UTF-8 text file, one command per line, and can be opened or inspected in any text editor.

**Capacity — ring buffer**

The file holds a maximum of **128 entries**. When the 129th command is added, the oldest entry is dropped from the top. The file is always rewritten in full on every addition — at 128 short lines this is a negligible I/O cost and eliminates any possibility of stale data from a partial write.

**Duplicate suppression**

Consecutive identical commands are not added to history (equivalent to bash `HISTCONTROL=ignoredups`). Running the same command twice in a row records it only once.

**Clearing history**

History can be cleared from inside the shell console without leaving it:

```bash
history -c
```

or equivalently:

```bash
clear history
```

Both commands erase all entries from memory **and** delete `shell_history.txt` from disk immediately. The cursor resets to an empty state. This is equivalent to `history -c` in bash and is the recommended way to clear sensitive command traces (e.g. after typing a password inline).

> **Note:** `exit` and `logout` close the console window but do **not** clear history — existing entries are preserved for the next session.

**Power-loss and crash safety**

Each write uses an atomic two-step pattern:

1. The new content is written to a temporary file (`shell_history.txt.tmp`) in the same directory.
2. `MoveFileExA` with `MOVEFILE_REPLACE_EXISTING` renames the temp file over the real file.

On NTFS, a rename within the same volume is a single metadata operation. If power is lost or the process is killed between steps 1 and 2, the previous `shell_history.txt` remains intact — it is never truncated or partially overwritten. The worst-case outcome is a leftover `.tmp` file containing the most recent history, which can be renamed manually if needed.

### PHP Agent Deployment

> **Critical:** The `sftp.php` in the release package ships with **no password configured**. Uploading it before saving a session in the plugin will result in HTTP 503 on every connection attempt. Always follow the order below.

**Step 1 — Configure and save the session in Total Commander**

Open the plugin connection dialog (Net → Connect). Fill in:

| Field | Value |
|-------|-------|
| **Connect to** | Full URL to `sftp.php` on your server, e.g. `https://example.com/sftp.php` |
| **Transfer mode** | `PHP Agent (HTTP)` (or `PHP Shell (HTTP)`) |
| **Password** | Your chosen shared secret |
| **Session name** | Any label, e.g. `My Hosting` |

Click **Save**. The plugin writes a salted SHA-256 hash (`AGENT_PSK_SALT` + `AGENT_PSK_SHA256`) into its local copy of `sftp.php`. The password itself is never stored in the file.

**Step 2 — Upload the modified `sftp.php`**

Copy the local file (containing your hash) to the server:

```
...\Total Commander\plugins\wfx\SFTPplug\sftp.php  →  https://example.com/sftp.php
```

Use FTP, cPanel File Manager, or any other method. Do **not** upload the original from the download package — it has empty PSK fields.

**Step 3 — Verify the endpoint**

Open `https://example.com/sftp.php?op=PROBE` in a browser:

| Response | Meaning |
|----------|---------|
| HTTP 200 `{"status":"ok"}` | Ready — proceed to connect |
| HTTP 401 Unauthorized | Script running, awaiting auth — also OK |
| HTTP 503 Service Unavailable | PSK not configured — wrong file uploaded; repeat from Step 1 |
| HTTP 404 Not Found | Wrong URL or file not yet uploaded |

**Step 4 — Connect**

Select the saved session in Total Commander and connect.

**Security model**

| Location | Stored | Password exposed? |
|----------|--------|-------------------|
| `sftpplug.ini` (your PC) | Password encrypted with Windows DPAPI | No |
| `sftp.php` (server) | `AGENT_PSK_SALT` + SHA-256(salt + password) | No — one-way hash |
| Network (HTTPS) | HMAC-SHA256 signature + timestamp + nonce per request | No — signature only |

Even if someone reads `sftp.php` on the server, the original password cannot be recovered.

---

## Remote File Operations

All operations are available over SFTP, SCP, and PHP Agent modes (where applicable).

| Operation | SFTP | SCP/Shell | PHP Agent |
|-----------|------|-----------|-----------|
| Directory listing | Native SFTP readdir | `ls -la` + `__WFX_LIST_BEGIN__` / `__WFX_LIST_END__` markers | Agent `LIST` command |
| Download | Native, with resume | Shell / `cat` | Agent `GET` |
| Upload | Native, with resume | Shell / `dd` / base64 | Agent `PUT` |
| Rename / Move | SFTP `rename` | Remote `mv` | Agent `RENAME` |
| Delete file/tree | SFTP `unlink` / recursive | Remote `rm -rf` | Agent `REMOVE` |
| Create directory | SFTP `mkdir` | Remote `mkdir` | Agent `MKDIR` |
| Chmod | SFTP `setstat` | Remote `chmod` | Agent `CHMOD` |
| Set attributes (`FsSetAttrW`) | SFTP lstat → RMW write bits → setstat | — | — |
| Timestamps | SFTP `setstat` | Remote `touch` | — |
| Symlink resolution | SFTP `realpath` | Parsed from `ls -la` output | — |
| File properties | SFTP `stat` | Shell `stat` | Agent `STAT` |

### Symlink and Tilde Handling

Symlinks are parsed from `ls -la` long-entry format and followed recursively. Special protection against downloading the literal string `~` as a file: the plugin detects this case, reconnects, and retries with the resolved home path.

---

## Shell Engineering Details

### Marker-Aware Directory Listing (SCP Mode)

Real SSH servers vary in shell behavior (prompts, echo, MOTD). The plugin injects unique markers to delimit directory output reliably:

| Marker | Purpose |
|--------|---------|
| `__WFX_LIST_BEGIN__` | Start of `ls -la` output |
| `__WFX_LIST_END__` | End of `ls -la` output |
| `echo $?` | Exit code detection after command |

Defensive buffer filtering discards echoed commands, prompts, and MOTD lines before parsing.

### Restricted Server Handling

| Scenario | Mitigation |
|----------|-----------|
| SFTP subsystem blocked | Fall through to SCP, then shell fallback |
| `scp` not available | Shell chunk transfer via `cat` / `dd` / base64 |
| Noisy shell prompts | Buffer filtering with marker anchoring |
| Delayed output (slow server) | Staggered read timeouts per stage |
| No 64-bit `scp` (>2 GB) | Automatic detection, fallback to shell transfer |

### UTF-8 Detection

Remote `locale` command output is parsed to determine the server's character encoding. If UTF-8 is detected, filename conversion uses the Unicode helpers in `UnicodeHelpers.cpp` / `UtfConversion.cpp`. Otherwise, system code page conversion is applied.

---

## Module Map

| Module | Responsibility | Notes |
|--------|---------------|-------|
| `PluginEntryPoints.cpp` | TC WFX API entry points (`FsFindFirst`, `FsGetFile`, `FsPutFile`, `FsExecuteFile`, ...) | Legacy C ABI surface; `ConnectionGuard` RAII |
| `DllExceptionBarrier.cpp` | C++ exception firewall at ABI boundary; DbgHelp stack trace | Every `Fs*` wrapped via `dll_invoke` |
| `ConnectionNetwork.cpp` | Socket creation, IPv4/IPv6 resolution, raw connect | Isolated network stage |
| `ProxyNegotiator.cpp` | HTTP CONNECT, SOCKS4/4a/5 negotiation | Dedicated proxy module |
| `JumpHostConnection.cpp` | Bastion host auth + `direct-tcpip` tunnel | No external `ssh.exe` |
| `SshSessionInit.cpp` | SSH session bootstrap (handshake, banner) | Modular session init |
| `ConnectionAuth.cpp` | Auth method dispatch | Triggers fallback chain |
| `SessionPostAuth.cpp` | Post-auth session steps (shell, SFTP init) | Separated from auth |
| `ConnectionDialog.cpp` | Connection dialog and UI handlers | `UpdateCertSectionState` consolidates cert section enable/disable for all transport modes |
| `SftpAuth.cpp` | Auth helpers, key-mode selection | Native PPK-aware |
| `SftpConnection.cpp` | High-level connection orchestration | Split from legacy monolith |
| `SftpTransfer.cpp` | Native SFTP transfer path, resume | Streaming buffers; ATTR_SIZE fix |
| `ScpTransfer.cpp` | Native SCP transfer path | Dedicated SCP engine |
| `ShellFallbackTransfer.cpp` | `cat`/`dd`/base64 chunk pipeline | Compatibility-first fallback |
| `SftpRemoteOps.cpp` | Listing, remote file operations | Marker-aware parsing; `SftpSetAttr` |
| `SftpShell.cpp` | Shell channel execution, EAGAIN guards | |
| `TransferUtils.cpp` | Progress, rate, shared transfer helpers | |
| `PhpAgentClient.cpp` | PHP Agent HTTP operations (WinHTTP); TAR batch upload session (`TarUploadSession`, `PhpAgentUploadDirAsTar`); TAR batch download session (`TarDownloadSession`, `PhpAgentDownloadFilesAsTar`, `TAR_PACK`) | |
| `PhpShellConsole.cpp` | PHP Shell pseudo-terminal; keyboard input, Tab completion, Up/Down history navigation | |
| `ShellHistory.cpp` | Persistent command history — ring buffer (128 entries), atomic NTFS write, `%APPDATA%\GHISLER\shell_history.txt` | `ShellHistory.h` |
| `PpkConverter.cpp` | PPK v2/v3 → PEM conversion | BCrypt + Argon2; no tools |
| `PasswordCrypto.cpp` | DPAPI encrypt/decrypt, legacy XOR read | `DataBlob` RAII |
| `SessionImport.cpp` | PuTTY / WinSCP registry + Portable + KiTTY Portable → INI | Non-destructive merge |
| `ServerRegistry.cpp` | In-memory server profile registry | |
| `ProfileSettings.cpp` | INI read/write for connection profiles | |
| `LanPair.cpp` | LAN3 authentication, UDP discovery, PBKDF2 | `LanPairProtocol.cpp` |
| `LanPairProtocol.cpp` | SPAKE2 (RFC 9382, P-256) and AES-256-GCM framing | `LanPairProtocol.h` |
| `LanPairSession.cpp` | LAN3 encrypted file protocol, file transfer session | `noexcept` public API; session timeout enforcement |
| `Libssh2Backend.cpp` | `ISshBackend` implementation over libssh2 | |
| `AuthMethodParser.cpp` | Parses server-advertised auth method list | |
| `CoreUtils.cpp` | Base64, time conversion, string utilities | Self-contained |
| `UnicodeHelpers.cpp` / `UtfConversion.cpp` | UTF-8 ↔ wide string conversion | |
| `WindowsUserFeedback.cpp` | `IUserFeedback` implementation | Decouples UI from logic |
| `PluginHelp.cpp` | Opens `sftpplug.chm` from plugin directory | |

---

## Source Tree

```
build.ps1                      # PowerShell build script (multi-language or single-language; x64 + x86)
bin/
  SFTPplug.zip                 # Release archive (TC auto-install) — only file produced here
build/
  SFTPplug.vcxproj             # MSVC project (C++20 / C17, x64 Release + x86 Release)
  SFTPplug.sln
  SFTPplug.vsprops
src/
  agent/
    sftp.php                   # PHP Agent (maintained source)
    sftp_php74.php             # PHP 7.4 compatibility variant
  core/
    *.cpp                      # All plugin modules (see Module Map)
    ShellHistory.cpp           # Persistent command history manager
  help/
    index.html
    authentication.html
    jump-host.html
    lan-pair.html
    php-agent.html
    php-agent-operations.html
    php-shell.html
    proxy-configuration.html
    sessions.html
    shell-commands.html
    shell-fallback.html
    transfer-modes.html
    security.html
    troubleshooting.html
    troubleshooting-advanced.html
    settings-reference.html
    encoding.html
    quickstart.html
    import-migration.html
    sftpplug.hhp               # HTML Help Workshop project
    sftpplug.hhc               # Table of contents
    sftpplug.hhk               # Index
    readme.txt                 # readme.txt distributed inside SFTPplug.zip
  include/
    global.h                   # Master header, debug config, C++20 guards
    ISshBackend.h              # Pure-virtual SSH backend interface
    SftpInternal.h             # Connection state structs
    DllExceptionBarrier.h      # ABI exception firewall
    ShellHistory.h             # Persistent command history interface
    CoreUtils.h
    LanPair.h                  # smb:: namespace, LAN3 types
    LanPairSession.h
    *.h
    libssh2/
      libssh2.h
      libssh2_sftp.h
      libssh2_publickey.h
  lib/
    argon2_a_x64.lib           # Argon2 static lib — x64, /MT (rebuilt from source)
    argon2_a_x86.lib           # Argon2 static lib — x86, /MT (rebuilt from source)
    libssh2_x64.lib            # libssh2 1.11.1 static lib — x64, mbedTLS backend, /MT
    libssh2_x86.lib            # libssh2 1.11.1 static lib — x86, mbedTLS backend, /MT
    mbedcrypto_x64.lib         # mbedTLS 3.6.6 static lib — x64, /MT
    mbedcrypto_x86.lib         # mbedTLS 3.6.6 static lib — x86, /MT
  res/
    sftpplug.rc                # String tables: EN / PL / DE / FR / ES
    resource.h
    icon*.ico
thirdparty/
  mbedtls/                     # mbedTLS 3.6.6 source tree (excluded from git)
    build-x64/                 # (build artifact)
    build-x86/                 # (build artifact)
  libssh2/                     # libssh2 1.11.1 source tree (excluded from git)
                               #   local patches in src/mbedtls.c (mpint leading-zero,
                               #   uninitialized ret) and src/userauth.c (RSA-SHA2 default)
    build-x64/                 # (build artifact)
    build-x86/                 # (build artifact)
```

---

## Build System

`build.ps1` (project root) compiles the plugin using MSBuild with the MSVC v145 toolset. Both x64 and x86 targets are built by default and packaged together in a single ZIP.

**Default (all languages in one binary, x64 + x86):**

```powershell
.\build.ps1
```

**Build options:**

`-chm`, `-nochm`, `-nodeploy`, `-nozip`, and `-x64only` are supported.
Use `.\\build.ps1 -nochm -nodeploy` to build without installing.
All external language files are packaged together.
The versioned ZIP is written to `build/out/`; intermediate outputs are retained for verification.

**Release configuration:**
- Standard: `stdcpp20` (C++20), `stdc17` (C17)
- Optimization: `MaxSpeed`
- Runtime library: `MultiThreaded` (`/MT`, static CRT — no VC++ Redistributable required)
- Whole program optimization: enabled
- `NDEBUG` defined → `SFTP_DEBUG_ENABLED=0`, `SFTP_DEBUG_TO_FILE=0`

**Debug configuration:**
- `SFTP_DEBUG_ENABLED=1` → `OutputDebugString` output
- `SFTP_DEBUG_TO_FILE=0` by default; set to 1 manually for file logging to `C:\temp\sftpplug_debug.log`


Static dependency libraries are provided in `src/lib/`.
See `THIRD-PARTY-NOTICES.md` for their licenses.

---

## System Requirements

| Component | Requirement |
|-----------|-------------|
| Windows | Windows 7 or later (Windows 10/11 recommended) |
| Total Commander | Version 9.0 or later (x64 or x86) |
| Architecture | x64 (`SFTPplug.wfx64`) and x86 (`SFTPplug.wfx`) |
| Compiler (build) | Visual Studio 2026, MSVC v145 toolset, C++20 |
| libssh2 | Statically linked (1.11.1), **mbedTLS 3.6.6** crypto backend, three local patches (see top banner) — supports ed25519 / ECDSA / curve25519-sha256 / AES-GCM |
| **Dependencies** | None — libssh2 and argon2 statically linked with `/MT` (no VC++ Redistributable required) |
| Windows APIs | BCrypt, DPAPI (CryptProtectData), WinHTTP, DbgHelp, Winsock2 |

---

## Packaging and Installation

Distribution archive: `SFTPplug.zip`

| File | Purpose |
|------|---------|
| `SFTPplug.wfx64` | x64 plugin binary (statically links libssh2 and Argon2, `/MT`) |
| `SFTPplug.wfx` | x86 plugin binary (statically links libssh2 and Argon2, `/MT`) |
| `pluginst.inf` | Total Commander auto-install descriptor (`file=` x86, `file64=` x64) |
| `sftp.php` | PHP Agent script for HTTP transfer and shell modes |
| `SFTPplug.chm` | Full offline documentation |
| `readme.txt` | Package notes |
| `language\pol.lng` | Polish |
| `language\rus.lng` | Russian |
| `language\deu.lng` | German |
| `language\fra.lng` | French |
| `language\esp.lng` | Spanish |
| `language\ita.lng` | Italian |
| `language\cs.lng` | Czech |
| `language\hu.lng` | Hungarian |
| `language\nl.lng` | Dutch |
| `language\pt-br.lng` | Brazilian Portuguese |
| `language\ro.lng` | Romanian |
| `language\sk.lng` | Slovak |
| `language\uk.lng` | Ukrainian |
| `language\ja.lng` | Japanese |
| `language\zh-cn.lng` | Simplified Chinese |

No external DLLs required. libssh2 and Argon2 are both rebuilt from source with `/MT` (static CRT) and statically linked into the binary — no VC++ Redistributable needed on the target system.

Open `SFTPplug.zip` in Total Commander and press Enter to trigger the plugin install prompt.

---

## Localization

On startup the plugin reads `HKCU\Software\Ghisler\Total Commander\IniFileName` to locate `wincmd.ini`, then reads `LanguageIni` from the `[Configuration]` section (e.g. `WCMD_POL.LNG` → Polish, `WCMD_CZ.LNG` → Czech, `WCMD_JP.LNG` → Japanese). The matched language ID selects the correct `.lng` file. Language loading is triggered from both `FsSetDefaultParams` and `FsInit` to cover all TC load orders.

The binary ships with an English-only compiled resource (`sftpplug.rc`). All non-English translations are provided as external UTF-8 files in the `language\` subdirectory and loaded at runtime via `LngLoader`. Dialog labels, checkboxes, buttons and window captions are all translated dynamically in `WM_INITDIALOG` using `SetDlgItemTextW`. Layout of variable-length rows (e.g. the Jump host line) is adjusted dynamically based on measured text width so all languages fit without overlap or excessive gaps.

| File | Language |
|------|----------|
| *(binary)* | English (US) — built-in fallback |
| `language\pol.lng` | Polish |
| `language\rus.lng` | Russian |
| `language\deu.lng` | German |
| `language\fra.lng` | French |
| `language\esp.lng` | Spanish |
| `language\ita.lng` | Italian |
| `language\cs.lng` | Czech |
| `language\hu.lng` | Hungarian |
| `language\nl.lng` | Dutch |
| `language\pt-br.lng` | Brazilian Portuguese |
| `language\ro.lng` | Romanian |
| `language\sk.lng` | Slovak |
| `language\uk.lng` | Ukrainian |
| `language\ja.lng` | Japanese |
| `language\zh-cn.lng` | Simplified Chinese |

### Language override

If TC uses a language the plugin cannot auto-detect (custom/community language file, or a language not in the supported 15), the UI falls back to English. This can be overridden via `[Configuration]` in `sftpplug.ini`:

```ini
[Configuration]
Language=English
```

Accepted values: `English`, `Polish`/`pol`/`pl`, `German`/`deu`/`de`, `French`/`fra`/`fr`, `Spanish`/`esp`/`es`, `Italian`/`ita`/`it`, `Russian`/`rus`/`ru`, `Czech`/`cs`, `Hungarian`/`hu`, `Japanese`/`ja`, `Dutch`/`nl`, `Portuguese`/`pt-br`, `Romanian`/`ro`, `Slovak`/`sk`, `Ukrainian`/`uk`, `Chinese`/`zh-cn`.

Custom `.lng` files are also supported: place `language\fin.lng` in the plugin directory and set `Language=fin`. Any string not found in the file falls back to English automatically.

The file `sftpplug.tpl` (shipped with the plugin) is copied to `sftpplug.ini` on first run as a template with documentation comments.

To add a new language: create `language\XYZ.lng` (UTF-8) following the existing format (`ID=text`, `#` comments, RC-style `\n \t \\` escapes) and deploy it alongside the plugin. If you want full LANGID mapping (Windows locale for date/number formatting), also add the code to `LangIdToTcCode` in `LngLoader.cpp`.

---

## Roadmap

### Completed

- ISshBackend abstraction layer
- Native PPK v2/v3 conversion (BCrypt + Argon2, no tools)
- Shell DD/base64 fallback transfer
- LAN Pair transport (LAN3 authentication and frames, UDP discovery, DPAPI trust)
- LAN Pair session timeout (configurable, enforced at session level)
- Session import from PuTTY and WinSCP registry
- SCP >2 GB detection
- DPAPI + TC Master Password integration
- SFTP resume fix (`LIBSSH2_SFTP_ATTR_SIZE`)
- `FsSetAttrW` implementation (lstat → RMW → setstat)
- Setstat null guard (SCP mode)
- Tilde symlink protection
- December month parse fix (`FtpDirectoryParser`)
- Debug logging disabled in Release
- `DllExceptionBarrier` — ABI exception firewall with DbgHelp stack trace
- `ConnectionGuard` RAII — leak-free connection lifecycle in `FsFindFirstW`
- `UpdateCertSectionState` — unified cert section control for all transport modes
- x64 and x86 packaging — single ZIP with both architectures, TC auto-install via `pluginst.inf`
- PHP Shell persistent command history — ring buffer (128 entries), atomic NTFS write, `%APPDATA%\GHISLER\shell_history.txt`, `history -c` / `clear history` commands
- **PuTTY Portable folder import** — auto-finds `putty.reg` recursively; WinSCP.ini portable import
- **KiTTY Portable import** — SSH session files and supported stored passwords are imported with in-process decoding and DPAPI storage.
- **Checkbox session picker** — replaces flat submenus; SysListView32 with LVS_EX_CHECKBOXES; Select All / Deselect All; imports any combination in one step
- **4-path import memory** — last 4 folder/file paths persisted in `[ImportPaths]` of sftpplug.ini; browse dialog pre-selects last used location
- **15-language localization** — added CS/HU/NL/PT-BR/RO/SK/UK/JA/ZH-CN; all auto-detected from TC `wincmd.ini` `LanguageIni` setting
- **Language override** — `Language=` key in `[Configuration]` of `sftpplug.ini`; supports all 15 built-in languages by name/ISO code, plus custom `.lng` stems for unsupported languages; `sftpplug.tpl` template shipped with the plugin
- **LAN Pair strict roles** — Donor/Receiver/Auto with unidirectional enforcement; Donor starts file server and refuses outgoing connections; Receiver connects as client without starting a local server
- **LAN Pair TrustedInstaller** — per-connection TI impersonation on the Donor server; per-transfer TI impersonation on the Receiver client; `CRYPTPROTECT_LOCAL_MACHINE` for DPAPI trust keys; auto-delete stale keys + auto-retry on first connect failure
- **Session delete fix** — single-character session names (e.g. `1`, `2`) can now be deleted via F8/Del
- **KiTTY password import** — supported stored passwords are decoded in process and saved with DPAPI.
- **PHP Agent TAR upload** — opt-in `php_tar` checkbox; directory F5 copy streams a single POSIX ustar TAR POST to `op=TAR_EXTRACT`; PHP extracts on-the-fly; GNU LongLink for long paths; two-pass Content-Length; works in foreground (`PUT_MULTI`) and background thread (`PUT_MULTI_THREAD`) modes; plain `.tar` file uploads unaffected
- **PHP Agent TAR batch download** — opt-in `php_tar` checkbox; multi-file F5 copy sends a single POST to `op=TAR_PACK` with all remote paths; server streams ustar TAR directly without buffering (`php://output`); plugin parses TAR on-the-fly and writes local files; works in foreground (`GET_MULTI`) and background thread (`GET_MULTI_THREAD`) modes; GNU LongLink supported; files >8 GiB skipped cleanly
- **PHP Agent TAR fixes** — DWORD overflow (TAR upload >4 GB now uses 64-bit `Content-Length` header); TAR pack no longer buffers in `php://temp` on server (eliminates HTTP 504 on OVH); per-file zero-pad allocation removed from upload loop; >8.5 GiB file guard in both C++ and PHP prevents TAR header corruption
- **TAR_PACK source-change handling** — batch downloads use a stable source-size snapshot, ignore bytes appended after the snapshot, and keep the archive structurally valid when a source file becomes shorter during packaging
- **LAN Pair worker cleanup** — completed client thread handles are reclaimed promptly instead of accumulating until plugin unload
- **Language filename detection** — UI language is taken from the `.LNG` filename, not from directory-name substrings
- **SSH keepalive** — optional SSH-level keepalive with a configurable 5–3600 second interval; disabled by default and available for direct SSH/ProxyJump sessions
- **Bounded non-blocking SSH I/O** — readiness waits now honor libssh2 block directions and ProxyJump streams; libssh2 handles and sessions are closed with bounded EAGAIN cleanup

### In Progress

- Splitting remaining oversized legacy functions
- C-style buffer replacement with `std::vector` / `std::string`
- Further UI/business-logic decoupling under WFX constraints
- Expanding CHM coverage for all modes and edge cases

### Planned / Deferred

- mDNS/SSDP cross-subnet discovery for LAN Pair
- UPnP automatic port forwarding
- Higher-level LAN Pair workflow refinements
- Alternative SSH backend (libssh)
- Multi-platform support (Linux / macOS)
- Full parser module rewrite

---

**Highlights:** Optional SSH keepalive, event-driven SSH/ProxyJump I/O, bounded libssh2 cleanup, DllExceptionBarrier (ABI protection), ConnectionGuard RAII, LAN Pair password pairing and timeout, PHP Shell persistent history, 15-language localization, checkbox session picker with 4-path memory, PuTTY Portable + WinSCP.ini + KiTTY Portable import, **KiTTY password import**, no VC++ Redistributable required

*Secure FTP Plugin — Modern C++20 implementation.*
*Based on the original SFTP plugin by Christian Ghisler; core modules re-engineered from scratch.*
[kvc.pl](https://kvc.pl) | [marek@kvc.pl](mailto:marek@kvc.pl)

## Download

Repository: <https://github.com/numbereleven-a/sftp-totalcommander>

[![GitHub Latest](https://img.shields.io/github/v/release/numbereleven-a/sftp-totalcommander)](https://github.com/numbereleven-a/sftp-totalcommander/releases/latest)
[![GitHub Downloads](https://img.shields.io/github/downloads/numbereleven-a/sftp-totalcommander/total)](https://github.com/numbereleven-a/sftp-totalcommander/releases)
