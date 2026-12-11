# SFTPplug for Total Commander

Browse, copy, and manage files on SSH servers from Total Commander on Windows.
Mount a saved SFTP connection as a Windows drive, use SCP or shell transfer
on restricted SSH hosts, or connect through PHP Agent or LAN Pair when SSH
is unavailable.

**[Download the latest ZIP](https://github.com/numbereleven-a/sftp-totalcommander/releases/latest)** · [Release notes](https://github.com/numbereleven-a/sftp-totalcommander/releases)

## Install and connect

1. Download the `SFTPplug_v*.zip` asset and open it **in Total Commander**.
   Accept the plugin installation prompt. The ZIP contains both x64 and x86
   builds.
2. Open **Network Neighborhood** in Total Commander and select **Secure FTP**.
   Press **F7** in the plugin root and enter a name for the connection.
3. Enter the server address, username, and authentication details. Keep
   **SSH (SFTP/SCP)** selected for a standard SFTP server and click **OK**.
4. Open the saved connection and verify the host key fingerprint on first
   connect. Press **Alt+Enter** on a saved connection to edit it.

<img src="images/sftp-connection-v10.4.2.0.png" width="472" alt="SFTPplug connection settings showing SSH keepalive, Windows drive mode, and jump host options">

## Choose a transfer mode

| Use case | Mode |
| --- | --- |
| Browse and transfer files on a standard SSH server | **SFTP** |
| Open remote files directly from Windows applications | **SFTP drive** via WinFsp |
| The server provides SCP but has limited or unavailable SFTP | **SCP** for file data, or **SCP only** if the SFTP subsystem is unavailable |
| A restricted SSH server offers shell access | **Shell transfer** on compatible hosts, including OpenWrt/Dropbear setups |
| Web hosting with PHP and no SSH account | **PHP Agent** with signed requests and optional TAR batch transfers |
| Transfer files directly between two Windows PCs on the same LAN | **LAN Pair** with password pairing and encrypted transfers |

SSH sessions support OpenSSH/PEM and PuTTY PPK v2/v3 keys, Pageant,
passwords, and keyboard-interactive authentication. Connection settings
include a jump host or proxy, SSH keepalive, and a custom SFTP server
command. The **Import…** button imports supported sessions from PuTTY,
WinSCP, and KiTTY. Saved SSH passwords can use Windows DPAPI or Total
Commander's password manager.

SFTP supports resuming interrupted transfers. Downloads that overwrite an
existing file are staged so a failed transfer leaves the previous file intact.

## Mount an SFTP drive

1. Install [WinFsp](https://github.com/winfsp/winfsp).
2. In a saved **SSH (SFTP/SCP)** session, enable **Connect as a Windows
   drive (WinFsp)**. Leave the letter on **Auto** or choose `D:` to `Z:`.
3. Open the saved session. To unmount the drive, use the tray icon or
   **Disconnect** in the session settings.

The drive reuses the saved SSH settings, including keys, proxy or jump host,
and the remote starting directory. WinFsp is required only for drive mode.
The plugin mounts the drive directly over SFTP without SSHFS-Win.

## Compatibility when upgrading

- **PHP Agent / PHP Shell:** Update the plugin and server-side `sftp.php`
  together. Save the PHP session with its password in the plugin, then deploy
  the configured copy of `sftp.php` from the plugin directory to your HTTPS
  endpoint. PHP Shell must be enabled explicitly on the agent.
- **LAN Pair:** Run the same current release on both PCs. If you are
  upgrading from a version earlier than 10.3.1.0, recreate the pairing with
  the shared password. LAN Pair upload resume is unavailable.

## Help and development

Click **Help** in the connection dialog for the bundled user guide. It
covers session import, proxies, jump hosts, PHP Agent deployment, LAN Pair,
and troubleshooting.

To build both architectures from source, use Visual Studio 2026 with the
MSVC v145 C++ toolset and Windows SDK. The repository includes the static
dependency libraries.

```powershell
.\build.ps1 -nochm -nodeploy
```

The versioned ZIP is written to `build/out/`. See the
[transfer test guide](tests/TRANSFER-TESTS.md) for validation.

## Credits and license

This fork builds on [WESMAR's SFTP plugin](https://github.com/wesmar/sftp),
which in turn builds on Christian Ghisler's original SFTP plugin for Total
Commander. See the [MIT license](LICENSE.md) and
[third-party notices](THIRD-PARTY-NOTICES.md).

## ☕ Support development

If you find this project useful, you can support its continued development.

- **Boosty** — [boosty.to/numbereleven](https://boosty.to/numbereleven)
- **Telegram Wallet** — USDT on the TON network

![TON wallet QR code](.github/assets/TON.png)

~~~
UQCPR4mSZ_FgQ54Ng-0pHg8ZuBA3OtPQFccw9CKCyFGWBPFU
~~~

Thank you for your support!
