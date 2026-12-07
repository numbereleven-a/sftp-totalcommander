#pragma once

#include <windows.h>
#include <string>

struct DriveDependencyStatus {
    bool winfspInstalled = false;
};

// Returns whether WinFsp is found in standard install locations.
DriveDependencyStatus GetSftpDriveDependencyStatus();

// Returns the drive root (e.g. L"X:\\"), or an empty string after cancellation or an error.
std::wstring MountSftpDrive(HWND owner, LPCSTR profile, LPCSTR iniFile);

// Returns the currently mounted drive root (e.g. L"X:\\") for profile, or empty if not mounted.
std::wstring GetMountedSftpDrive(LPCSTR profile);

// Unmounts and stops any mounted SFTP drive(s) for profile. Returns true if disconnected.
bool DisconnectSftpDrive(LPCSTR profile);

// Unmounts and stops all mounted SFTP drives. Returns true if any drive was disconnected.
bool DisconnectAllSftpDrives();

// Loader-lock-safe teardown for explicit FreeLibrary (DLL_PROCESS_DETACH with lpReserved == nullptr).
void ShutdownSftpDrivesForUnload() noexcept;
