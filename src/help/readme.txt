SFTP Plugin for Total Commander v10.4.3.1
Copyright (C) 2026 Marek Wesolowski - WESMAR
Repository: https://github.com/numbereleven-a/sftp-totalcommander

Help:
- Open sftpplug.chm for full documentation when it is included in the package.
- You can also open help from the plugin connection dialog via the Help button.

Installation:
- Open this ZIP in Total Commander and press Enter on the archive.
- Confirm plugin installation when prompted.
- Total Commander selects the correct architecture (x64 or x86) automatically.

Package contents:
- sftpplug.wfx64 (64-bit plugin binary)
- sftpplug.wfx   (32-bit plugin binary)
- sftpplug.chm   (offline help)
- sftp.php        (PHP Agent for HTTP transfer mode)
- pluginst.inf    (TC auto-install descriptor)
- readme.txt

Important:
- No external libssh2.dll or VC++ Redistributable required.
- Optional Windows drive mode requires WinFsp (WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos, https://github.com/winfsp/winfsp). SSHFS-Win is not required.
- Enable "Connect as a Windows drive (WinFsp)" in a saved SSH (SFTP/SCP) profile and open it from the plugin root.
- Choose a drive letter from D: to Z: or leave the session on Auto. An occupied selection shows an error.
- Drive mode runs in the background with no console window. Disconnect via the SFTP drive icon in the Windows system tray, the Disconnect button in session settings (Alt+Enter), or by closing Total Commander.

Highlights:
- SFTP + SCP support
- Optional SSH keepalive for idle SSH sessions (off by default; configurable interval)
- Shell transfer fallback for restricted hosts
- Jump Host / ProxyJump for bastion-routed SSH sessions
- PHP Agent (HTTP) transfer mode for hosts without SSH account access
- PHP Shell (HTTP) pseudo-terminal for remote command execution
- LAN Pair for direct Windows-to-Windows local network pairing
- Session import from PuTTY, WinSCP, and KiTTY Portable
- PPK/PEM key support
- Password manager integration (TC master password)
- 15-language localization (auto-detected from Total Commander settings)
- TAR batch transfer fixes for files that change size during packaging
- LAN Pair worker cleanup and improved ProxyJump/non-blocking SSH waits
