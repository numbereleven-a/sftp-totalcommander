#pragma once
// Dynamic C ABI bindings for WinFsp (winfsp-x64.dll / winfsp-x86.dll).
// WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos
// https://github.com/winfsp/winfsp

#include <windows.h>
#include <cstdint>
#include <string>

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((LONG)(Status)) >= 0)
#endif

namespace winfsp {

using NTSTATUS = LONG;
using PNTSTATUS = NTSTATUS*;

constexpr NTSTATUS kStatusSuccess             = static_cast<NTSTATUS>(0x00000000L);
constexpr NTSTATUS kStatusBufferOverflow      = static_cast<NTSTATUS>(0x80000005L);
constexpr NTSTATUS kStatusUnsuccessful        = static_cast<NTSTATUS>(0xC0000001L);
constexpr NTSTATUS kStatusInvalidHandle       = static_cast<NTSTATUS>(0xC0000008L);
constexpr NTSTATUS kStatusInvalidParameter    = static_cast<NTSTATUS>(0xC000000DL);
constexpr NTSTATUS kStatusInvalidDevRequest   = static_cast<NTSTATUS>(0xC0000010L);
constexpr NTSTATUS kStatusEndOfFile           = static_cast<NTSTATUS>(0xC0000011L);
constexpr NTSTATUS kStatusAccessDenied        = static_cast<NTSTATUS>(0xC0000022L);
constexpr NTSTATUS kStatusObjectNameInvalid   = static_cast<NTSTATUS>(0xC0000033L);
constexpr NTSTATUS kStatusObjectNameNotFound  = static_cast<NTSTATUS>(0xC0000034L);
constexpr NTSTATUS kStatusObjectNameCollision = static_cast<NTSTATUS>(0xC0000035L);
constexpr NTSTATUS kStatusObjectPathNotFound  = static_cast<NTSTATUS>(0xC000003AL);
constexpr NTSTATUS kStatusDiskFull            = static_cast<NTSTATUS>(0xC000007FL);
constexpr NTSTATUS kStatusMediaWriteProtected = static_cast<NTSTATUS>(0xC00000A2L);
constexpr NTSTATUS kStatusFileIsADirectory    = static_cast<NTSTATUS>(0xC00000BAL);
constexpr NTSTATUS kStatusNotSupported        = static_cast<NTSTATUS>(0xC00000BBL);
constexpr NTSTATUS kStatusDirectoryNotEmpty   = static_cast<NTSTATUS>(0xC0000101L);
constexpr NTSTATUS kStatusNotADirectory       = static_cast<NTSTATUS>(0xC0000103L);
constexpr NTSTATUS kStatusIoDeviceError       = static_cast<NTSTATUS>(0xC0000185L);

constexpr UINT32 kFileDirectoryFile    = 0x00000001u;
constexpr UINT32 kFileNonDirectoryFile = 0x00000040u;
constexpr UINT32 kFileDeleteOnClose    = 0x00001000u;

constexpr ULONG kCleanupDelete             = 0x01;
constexpr ULONG kCleanupSetAllocationSize  = 0x02;
constexpr ULONG kCleanupSetArchiveBit      = 0x10;
constexpr ULONG kCleanupSetLastAccessTime  = 0x20;
constexpr ULONG kCleanupSetLastWriteTime   = 0x40;
constexpr ULONG kCleanupSetChangeTime      = 0x80;

constexpr size_t kVolumeNameChars   = 64;
constexpr size_t kVolumePrefixChars = 192;
constexpr size_t kVolumeFsNameChars = 16;
constexpr size_t kVolumeNameMaxChars = kVolumeNameChars + kVolumePrefixChars;
constexpr size_t kTransactKindCount = 22;

constexpr wchar_t kDiskDeviceName[] = L"WinFsp.Disk";

enum OperationGuardStrategy : int {
    kGuardFine   = 0,
    kGuardCoarse = 1,
};

#pragma warning(push)
#pragma warning(disable: 4200 4201)

struct VolumeParams {
    UINT16 Version;
    UINT16 SectorSize;
    UINT16 SectorsPerAllocationUnit;
    UINT16 MaxComponentLength;
    UINT64 VolumeCreationTime;
    UINT32 VolumeSerialNumber;
    UINT32 TransactTimeout;
    UINT32 IrpTimeout;
    UINT32 IrpCapacity;
    UINT32 FileInfoTimeout;
    UINT32 CaseSensitiveSearch : 1;
    UINT32 CasePreservedNames : 1;
    UINT32 UnicodeOnDisk : 1;
    UINT32 PersistentAcls : 1;
    UINT32 ReparsePoints : 1;
    UINT32 ReparsePointsAccessCheck : 1;
    UINT32 NamedStreams : 1;
    UINT32 HardLinks : 1;
    UINT32 ExtendedAttributes : 1;
    UINT32 ReadOnlyVolume : 1;
    UINT32 PostCleanupWhenModifiedOnly : 1;
    UINT32 PassQueryDirectoryPattern : 1;
    UINT32 AlwaysUseDoubleBuffering : 1;
    UINT32 PassQueryDirectoryFileName : 1;
    UINT32 FlushAndPurgeOnCleanup : 1;
    UINT32 DeviceControl : 1;
    UINT32 UmFileContextIsUserContext2 : 1;
    UINT32 UmFileContextIsFullContext : 1;
    UINT32 UmNoReparsePointsDirCheck : 1;
    UINT32 UmReservedFlags : 5;
    UINT32 AllowOpenInKernelMode : 1;
    UINT32 CasePreservedExtendedAttributes : 1;
    UINT32 WslFeatures : 1;
    UINT32 DirectoryMarkerAsNextOffset : 1;
    UINT32 RejectIrpPriorToTransact0 : 1;
    UINT32 SupportsPosixUnlinkRename : 1;
    UINT32 PostDispositionWhenNecessaryOnly : 1;
    UINT32 KmReservedFlags : 1;
    WCHAR Prefix[kVolumePrefixChars];
    WCHAR FileSystemName[kVolumeFsNameChars];
    UINT32 VolumeInfoTimeoutValid : 1;
    UINT32 DirInfoTimeoutValid : 1;
    UINT32 SecurityTimeoutValid : 1;
    UINT32 StreamInfoTimeoutValid : 1;
    UINT32 EaTimeoutValid : 1;
    UINT32 KmAdditionalReservedFlags : 27;
    UINT32 VolumeInfoTimeout;
    UINT32 DirInfoTimeout;
    UINT32 SecurityTimeout;
    UINT32 StreamInfoTimeout;
    UINT32 EaTimeout;
    UINT32 FsextControlCode;
    UINT32 Reserved32[1];
    UINT64 Reserved64[2];
};
static_assert(sizeof(VolumeParams) == 504, "WinFsp VolumeParams ABI mismatch");

struct VolumeInfo {
    UINT64 TotalSize;
    UINT64 FreeSize;
    UINT16 VolumeLabelLength;
    WCHAR VolumeLabel[32];
};
static_assert(sizeof(VolumeInfo) == 88, "WinFsp VolumeInfo ABI mismatch");

struct FileInfo {
    UINT32 FileAttributes;
    UINT32 ReparseTag;
    UINT64 AllocationSize;
    UINT64 FileSize;
    UINT64 CreationTime;
    UINT64 LastAccessTime;
    UINT64 LastWriteTime;
    UINT64 ChangeTime;
    UINT64 IndexNumber;
    UINT32 HardLinks;
    UINT32 EaSize;
};
static_assert(sizeof(FileInfo) == 72, "WinFsp FileInfo ABI mismatch");

struct DirInfo {
    UINT16 Size;
    FileInfo Info;
    union {
        UINT64 NextOffset;
        UINT8 Padding[24];
    };
    WCHAR FileNameBuf[];
};
static_assert(sizeof(DirInfo) == 104, "WinFsp DirInfo ABI mismatch");

#pragma warning(pop)

struct FileSystem;

struct FileSystemInterface {
    NTSTATUS (__cdecl* GetVolumeInfo)(FileSystem*, VolumeInfo*);
    NTSTATUS (__cdecl* SetVolumeLabel)(FileSystem*, PWSTR, VolumeInfo*);
    NTSTATUS (__cdecl* GetSecurityByName)(FileSystem*, PWSTR, PUINT32, PSECURITY_DESCRIPTOR, SIZE_T*);
    NTSTATUS (__cdecl* Create)(FileSystem*, PWSTR, UINT32, UINT32, UINT32, PSECURITY_DESCRIPTOR, UINT64, PVOID*, FileInfo*);
    NTSTATUS (__cdecl* Open)(FileSystem*, PWSTR, UINT32, UINT32, PVOID*, FileInfo*);
    NTSTATUS (__cdecl* Overwrite)(FileSystem*, PVOID, UINT32, BOOLEAN, UINT64, FileInfo*);
    VOID     (__cdecl* Cleanup)(FileSystem*, PVOID, PWSTR, ULONG);
    VOID     (__cdecl* Close)(FileSystem*, PVOID);
    NTSTATUS (__cdecl* Read)(FileSystem*, PVOID, PVOID, UINT64, ULONG, PULONG);
    NTSTATUS (__cdecl* Write)(FileSystem*, PVOID, PVOID, UINT64, ULONG, BOOLEAN, BOOLEAN, PULONG, FileInfo*);
    NTSTATUS (__cdecl* Flush)(FileSystem*, PVOID, FileInfo*);
    NTSTATUS (__cdecl* GetFileInfo)(FileSystem*, PVOID, FileInfo*);
    NTSTATUS (__cdecl* SetBasicInfo)(FileSystem*, PVOID, UINT32, UINT64, UINT64, UINT64, UINT64, FileInfo*);
    NTSTATUS (__cdecl* SetFileSize)(FileSystem*, PVOID, UINT64, BOOLEAN, FileInfo*);
    NTSTATUS (__cdecl* CanDelete)(FileSystem*, PVOID, PWSTR);
    NTSTATUS (__cdecl* Rename)(FileSystem*, PVOID, PWSTR, PWSTR, BOOLEAN);
    NTSTATUS (__cdecl* GetSecurity)(FileSystem*, PVOID, PSECURITY_DESCRIPTOR, SIZE_T*);
    NTSTATUS (__cdecl* SetSecurity)(FileSystem*, PVOID, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);
    NTSTATUS (__cdecl* ReadDirectory)(FileSystem*, PVOID, PWSTR, PWSTR, PVOID, ULONG, PULONG);
    PVOID ResolveReparsePoints;
    PVOID GetReparsePoint;
    PVOID SetReparsePoint;
    PVOID DeleteReparsePoint;
    PVOID GetStreamInfo;
    PVOID GetDirInfoByName;
    PVOID Control;
    PVOID SetDelete;
    PVOID CreateEx;
    PVOID OverwriteEx;
    PVOID GetEa;
    PVOID SetEa;
    PVOID Obsolete0;
    VOID (__cdecl* DispatcherStopped)(FileSystem*, BOOLEAN);
    PVOID Reserved[31];
};
static_assert(sizeof(FileSystemInterface) == 64 * sizeof(PVOID), "WinFsp FileSystemInterface ABI mismatch");

struct FileSystem {
    UINT16 Version;
    PVOID UserContext;
    WCHAR VolumeName[kVolumeNameMaxChars];
    HANDLE VolumeHandle;
    PVOID EnterOperation;
    PVOID LeaveOperation;
    PVOID Operations[kTransactKindCount];
    const FileSystemInterface* Interface;
    HANDLE DispatcherThread;
    ULONG DispatcherThreadCount;
    NTSTATUS DispatcherResult;
    PWSTR MountPoint;
    HANDLE MountHandle;
    UINT32 DebugLog;
    OperationGuardStrategy OpGuardStrategy;
    SRWLOCK OpGuardLock;
    BOOLEAN UmFileContextIsUserContext2;
    BOOLEAN UmFileContextIsFullContext;
    UINT16 UmNoReparsePointsDirCheck : 1;
    UINT16 UmReservedFlags : 14;
    UINT16 DispatcherStopping : 1;
};
static_assert(
    (sizeof(PVOID) == 4 && sizeof(FileSystem) == 660) ||
    (sizeof(PVOID) == 8 && sizeof(FileSystem) == 792),
    "WinFsp FileSystem ABI mismatch");

struct Api {
    HMODULE module = nullptr;
    NTSTATUS (__cdecl* FileSystemCreate)(PWSTR, const VolumeParams*, const FileSystemInterface*, FileSystem**) = nullptr;
    VOID     (__cdecl* FileSystemDelete)(FileSystem*) = nullptr;
    NTSTATUS (__cdecl* FileSystemSetMountPoint)(FileSystem*, PWSTR) = nullptr;
    VOID     (__cdecl* FileSystemRemoveMountPoint)(FileSystem*) = nullptr;
    NTSTATUS (__cdecl* FileSystemStartDispatcher)(FileSystem*, ULONG) = nullptr;
    VOID     (__cdecl* FileSystemStopDispatcher)(FileSystem*) = nullptr;
    VOID     (__cdecl* FileSystemSetOperationGuardStrategy)(FileSystem*, OperationGuardStrategy) = nullptr;
    BOOLEAN  (__cdecl* FileSystemAcquireDirectoryBuffer)(PVOID*, BOOLEAN, PNTSTATUS) = nullptr;
    BOOLEAN  (__cdecl* FileSystemFillDirectoryBuffer)(PVOID*, DirInfo*, PNTSTATUS) = nullptr;
    VOID     (__cdecl* FileSystemReadDirectoryBuffer)(PVOID*, PWSTR, PVOID, ULONG, PULONG) = nullptr;
    VOID     (__cdecl* FileSystemReleaseDirectoryBuffer)(PVOID*) = nullptr;
    VOID     (__cdecl* FileSystemDeleteDirectoryBuffer)(PVOID*) = nullptr;
    NTSTATUS (__cdecl* NtStatusFromWin32)(DWORD) = nullptr;

    bool IsLoaded() const noexcept { return module != nullptr && FileSystemCreate != nullptr; }
};

} // namespace winfsp
