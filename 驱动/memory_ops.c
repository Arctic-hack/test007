// memory_ops.c : 内存操作实现
#include "memory_ops.h"

// PTE 结构
typedef struct _MMPTE_HARDWARE {
    ULONG64 Valid : 1;
    ULONG64 Writable : 1;
    ULONG64 Owner : 1;
    ULONG64 WriteThrough : 1;
    ULONG64 CacheDisable : 1;
    ULONG64 Accessed : 1;
    ULONG64 Dirty : 1;
    ULONG64 LargePage : 1;
    ULONG64 Global : 1;
    ULONG64 CopyOnWrite : 1;
    ULONG64 Prototype : 1;
    ULONG64 Reserved0 : 1;
    ULONG64 PageFrameNumber : 40;
    ULONG64 Reserved1 : 11;
    ULONG64 NoExecute : 1;
} MMPTE_HARDWARE, *PMMPTE_HARDWARE;

// PTE 自映射全局变量
static ULONGLONG g_PteBase = 0;
static ULONGLONG g_PdeBase = 0;
static ULONGLONG g_PpeBase = 0;
static ULONGLONG g_PxeBase = 0;
static BOOLEAN g_PteSelfMapEnabled = FALSE;
static PVOID g_MappingPage = NULL;
static PMMPTE_HARDWARE g_MappingPte = NULL;
static MMPTE_HARDWARE g_OriginalPte = {0};
static KSPIN_LOCK g_PteLock;

// VA -> PTE 地址
FORCEINLINE PMMPTE_HARDWARE MiGetPteAddress(PVOID va) {
    ULONGLONG pteIndex = ((ULONGLONG)va >> 12) & 0x0000000FFFFFFFFFULL;
    return (PMMPTE_HARDWARE)(g_PteBase + (pteIndex << 3));
}
#define MI_PTE_FROM_VA(va) MiGetPteAddress((PVOID)(va))

// 初始化 PTE 自映射
static NTSTATUS InitPteSelfMap(VOID)
{
    ULONGLONG cr3, pml4PhysAddr;
    ULONGLONG pml4Buffer[512];
    int selfRefIndex = -1;
    NTSTATUS status;
    MM_COPY_ADDRESS srcAddr;
    SIZE_T bytesRead;
    PHYSICAL_ADDRESS high = {.QuadPart = -1};
    
    KeInitializeSpinLock(&g_PteLock);
    
    // 获取 CR3
    cr3 = __readcr3();
    pml4PhysAddr = cr3 & 0xFFFFFFFFF000ULL;
    
    // 读取 PML4 表
    srcAddr.PhysicalAddress.QuadPart = pml4PhysAddr;
    status = MmCopyMemory(pml4Buffer, srcAddr, sizeof(pml4Buffer), MM_COPY_MEMORY_PHYSICAL, &bytesRead);
    if (!NT_SUCCESS(status)) return status;
    
    // 查找自引用项
    for (int i = 0; i < 512; i++) {
        if ((pml4Buffer[i] & 0xFFFFFFFFF000ULL) == pml4PhysAddr) {
            selfRefIndex = i;
            break;
        }
    }
    if (selfRefIndex < 0) return STATUS_NOT_FOUND;
    
    // 计算 PTE/PDE/PPE/PXE 基址 (规范地址)
    {
        LONGLONG base = (LONGLONG)selfRefIndex << 39;
        base = (base << 16) >> 16;
        g_PteBase = (ULONGLONG)base;
    }
    {
        LONGLONG base = ((LONGLONG)selfRefIndex << 39) | ((LONGLONG)selfRefIndex << 30);
        base = (base << 16) >> 16;
        g_PdeBase = (ULONGLONG)base;
    }
    {
        LONGLONG base = ((LONGLONG)selfRefIndex << 39) | ((LONGLONG)selfRefIndex << 30) | ((LONGLONG)selfRefIndex << 21);
        base = (base << 16) >> 16;
        g_PpeBase = (ULONGLONG)base;
    }
    {
        LONGLONG base = ((LONGLONG)selfRefIndex << 39) | ((LONGLONG)selfRefIndex << 30) | ((LONGLONG)selfRefIndex << 21) | ((LONGLONG)selfRefIndex << 12);
        base = (base << 16) >> 16;
        g_PxeBase = (ULONGLONG)base;
    }
    
    // 分配映射页
    g_MappingPage = MmAllocateContiguousMemory(PAGE_SIZE, high);
    if (!g_MappingPage) return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(g_MappingPage, PAGE_SIZE);
    
    // 获取映射页 PTE
    g_MappingPte = MI_PTE_FROM_VA(g_MappingPage);
    
    // 验证 PTE 地址
    if (((ULONGLONG)g_MappingPte & 0xFFFF000000000000ULL) != 0xFFFF000000000000ULL) {
        MmFreeContiguousMemory(g_MappingPage);
        g_MappingPage = NULL;
        return STATUS_INVALID_ADDRESS;
    }
    
    // 读取原始 PTE
    __try {
        if (!MmIsAddressValid(g_MappingPte) || (g_OriginalPte = *g_MappingPte, !g_OriginalPte.Valid)) {
            MmFreeContiguousMemory(g_MappingPage);
            g_MappingPage = NULL;
            g_MappingPte = NULL;
            return STATUS_INVALID_ADDRESS;
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        MmFreeContiguousMemory(g_MappingPage);
        g_MappingPage = NULL;
        g_MappingPte = NULL;
        return GetExceptionCode();
    }
    
    g_PteSelfMapEnabled = TRUE;
    return STATUS_SUCCESS;
}

// 清理 PTE 自映射
static VOID CleanupPteSelfMap(VOID)
{
    if (g_MappingPage) {
        if (g_MappingPte) {
            *g_MappingPte = g_OriginalPte;
            __invlpg(g_MappingPage);
        }
        MmFreeContiguousMemory(g_MappingPage);
        g_MappingPage = NULL;
        g_MappingPte = NULL;
    }
    g_PteSelfMapEnabled = FALSE;
}

// PTE 物理内存读取
static NTSTATUS ReadPhysicalPte(ULONGLONG pa, PVOID buffer, ULONG size, PULONG bytesRead)
{
    KIRQL oldIrql;
    ULONG bytesToRead, totalRead = 0;
    PUCHAR dst = (PUCHAR)buffer;
    
    if (!g_PteSelfMapEnabled || !g_MappingPte) return STATUS_NOT_SUPPORTED;
    
    while (size > 0) {
        ULONGLONG pageOffset = pa & 0xFFF;
        bytesToRead = min(size, (ULONG)(PAGE_SIZE - pageOffset));
        
        KeAcquireSpinLock(&g_PteLock, &oldIrql);
        __try {
            MMPTE_HARDWARE newPte = {0};
            newPte.Valid = 1;
            newPte.Writable = 1;
            newPte.Accessed = 1;
            newPte.Dirty = 1;
            newPte.PageFrameNumber = pa >> 12;
            
            *g_MappingPte = newPte;
            __invlpg(g_MappingPage);
            RtlCopyMemory(dst, (PUCHAR)g_MappingPage + pageOffset, bytesToRead);
            *g_MappingPte = g_OriginalPte;
            __invlpg(g_MappingPage);
            totalRead += bytesToRead;
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            *g_MappingPte = g_OriginalPte;
            __invlpg(g_MappingPage);
            KeReleaseSpinLock(&g_PteLock, oldIrql);
            if (bytesRead) *bytesRead = totalRead;
            return GetExceptionCode();
        }
        KeReleaseSpinLock(&g_PteLock, oldIrql);
        
        pa += bytesToRead;
        dst += bytesToRead;
        size -= bytesToRead;
    }
    
    if (bytesRead) *bytesRead = totalRead;
    return STATUS_SUCCESS;
}

// PTE 物理内存写入
static NTSTATUS WritePhysicalPte(ULONGLONG pa, PVOID buffer, ULONG size, PULONG bytesWritten)
{
    KIRQL oldIrql;
    ULONG bytesToWrite, totalWritten = 0;
    PUCHAR src = (PUCHAR)buffer;
    
    if (!g_PteSelfMapEnabled || !g_MappingPte) return STATUS_NOT_SUPPORTED;
    
    while (size > 0) {
        ULONGLONG pageOffset = pa & 0xFFF;
        bytesToWrite = min(size, (ULONG)(PAGE_SIZE - pageOffset));
        
        KeAcquireSpinLock(&g_PteLock, &oldIrql);
        __try {
            MMPTE_HARDWARE newPte = {0};
            newPte.Valid = 1;
            newPte.Writable = 1;
            newPte.Accessed = 1;
            newPte.Dirty = 1;
            newPte.PageFrameNumber = pa >> 12;
            
            *g_MappingPte = newPte;
            __invlpg(g_MappingPage);
            RtlCopyMemory((PUCHAR)g_MappingPage + pageOffset, src, bytesToWrite);
            *g_MappingPte = g_OriginalPte;
            __invlpg(g_MappingPage);
            totalWritten += bytesToWrite;
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            *g_MappingPte = g_OriginalPte;
            __invlpg(g_MappingPage);
            KeReleaseSpinLock(&g_PteLock, oldIrql);
            if (bytesWritten) *bytesWritten = totalWritten;
            return GetExceptionCode();
        }
        KeReleaseSpinLock(&g_PteLock, oldIrql);
        
        pa += bytesToWrite;
        src += bytesToWrite;
        size -= bytesToWrite;
    }
    
    if (bytesWritten) *bytesWritten = totalWritten;
    return STATUS_SUCCESS;
}

// 系统模块信息结构
typedef struct _RTL_PROCESS_MODULE_INFORMATION {
    HANDLE Section;
    PVOID MappedBase;
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullPathName[256];
} RTL_PROCESS_MODULE_INFORMATION, *PRTL_PROCESS_MODULE_INFORMATION;

typedef struct _RTL_PROCESS_MODULES {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFORMATION Modules[1];
} RTL_PROCESS_MODULES, *PRTL_PROCESS_MODULES;

// 内核函数声明
NTKERNELAPI PPEB PsGetProcessPeb(PEPROCESS Process);
NTKERNELAPI NTSTATUS NTAPI ZwQuerySystemInformation(ULONG, PVOID, ULONG, PULONG);
#define SystemModuleInformation 11

// 全局变量
static PVOID g_KernelBase = NULL;
static ULONG g_KernelSize = 0;

// EPROCESS 偏移
static ULONG g_OffsetDirTableBase = 0x28;
static ULONG g_OffsetImageFileName = 0x5A8;
static ULONG g_OffsetActiveProcessLinks = 0x448;
static ULONG g_OffsetInheritedFromPid = 0x540;
static ULONG g_OffsetPeb = 0x550;

static BOOLEAN IsRangeWithinSingleProcessAddressSpace(ULONGLONG va, ULONG size)
{
    ULONGLONG end;

    if (size == 0) return FALSE;

    end = va + size - 1;
    if (end < va) {
        return FALSE;
    }

#if defined(_WIN64)
    if (va > (ULONGLONG)MM_HIGHEST_USER_ADDRESS || end > (ULONGLONG)MM_HIGHEST_USER_ADDRESS) {
        return FALSE;
    }
#endif

    return TRUE;
}

static NTSTATUS ValidateVirtualRangeReadable(ULONGLONG va, ULONG size)
{
    ULONGLONG current = va;
    ULONGLONG end = va + size;

    if (!IsRangeWithinSingleProcessAddressSpace(va, size)) {
        return STATUS_INVALID_ADDRESS;
    }

    while (current < end) {
        if (!MmIsAddressValid((PVOID)current)) {
            return STATUS_INVALID_ADDRESS;
        }

        current = (current + PAGE_SIZE) & ~((ULONGLONG)PAGE_SIZE - 1);
        if (current == 0) {
            return STATUS_INTEGER_OVERFLOW;
        }
    }

    return STATUS_SUCCESS;
}

static NTSTATUS CopyVirtualMemoryPageByPage(PVOID destination, ULONGLONG sourceVa, ULONG size, PULONG bytesCopied)
{
    NTSTATUS status = STATUS_SUCCESS;
    ULONG copied = 0;

    if (bytesCopied) *bytesCopied = 0;

    while (copied < size) {
        ULONG pageOffset = (ULONG)((sourceVa + copied) & (PAGE_SIZE - 1));
        ULONG chunkSize = min(size - copied, PAGE_SIZE - pageOffset);
        ULONGLONG currentVa = sourceVa + copied;

        status = ValidateVirtualRangeReadable(currentVa, chunkSize);
        if (!NT_SUCCESS(status)) {
            break;
        }

        __try {
            RtlCopyMemory((PUCHAR)destination + copied, (PVOID)currentVa, chunkSize);
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            status = GetExceptionCode();
            break;
        }

        copied += chunkSize;
    }

    if (bytesCopied) *bytesCopied = copied;
    return (copied == size) ? STATUS_SUCCESS : status;
}

static NTSTATUS WriteVirtualMemoryPageByPage(ULONGLONG destinationVa, PVOID source, ULONG size, PULONG bytesCopied)
{
    NTSTATUS status = STATUS_SUCCESS;
    ULONG copied = 0;

    if (bytesCopied) *bytesCopied = 0;

    while (copied < size) {
        ULONG pageOffset = (ULONG)((destinationVa + copied) & (PAGE_SIZE - 1));
        ULONG chunkSize = min(size - copied, PAGE_SIZE - pageOffset);
        ULONGLONG currentVa = destinationVa + copied;

        status = ValidateVirtualRangeReadable(currentVa, chunkSize);
        if (!NT_SUCCESS(status)) {
            break;
        }

        __try {
            RtlCopyMemory((PVOID)currentVa, (PUCHAR)source + copied, chunkSize);
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            status = GetExceptionCode();
            break;
        }

        copied += chunkSize;
    }

    if (bytesCopied) *bytesCopied = copied;
    return (copied == size) ? STATUS_SUCCESS : status;
}

// 初始化
NTSTATUS MemOps_Initialize(VOID)
{
    NTSTATUS status;
    RTL_OSVERSIONINFOW versionInfo = { sizeof(RTL_OSVERSIONINFOW) };
    
    RtlGetVersion(&versionInfo);
    
    // 根据版本调整偏移
    if (versionInfo.dwBuildNumber >= 22000) {
        g_OffsetDirTableBase = 0x28;
        g_OffsetImageFileName = 0x5A8;
        g_OffsetActiveProcessLinks = 0x448;
        g_OffsetInheritedFromPid = 0x540;
        g_OffsetPeb = 0x550;
    } else if (versionInfo.dwBuildNumber >= 19041) {
        g_OffsetDirTableBase = 0x28;
        g_OffsetImageFileName = 0x5A8;
        g_OffsetActiveProcessLinks = 0x448;
        g_OffsetInheritedFromPid = 0x540;
        g_OffsetPeb = 0x550;
    }
    
    status = MemOps_GetKernelBase((PULONGLONG)&g_KernelBase, &g_KernelSize);
    if (!NT_SUCCESS(status) || !g_KernelBase) {
        LOG("Init: kernel base lookup failed 0x%X", status);
        return !NT_SUCCESS(status) ? status : STATUS_NOT_FOUND;
    }

    status = InitPteSelfMap();
    if (NT_SUCCESS(status)) {
        LOG("PTE self-map: ENABLED");
    } else {
        LOG("PTE self-map: DISABLED (fallback)");
    }
    
    LOG("Init: Build=%d, KernelBase=%p", versionInfo.dwBuildNumber, g_KernelBase);
    return STATUS_SUCCESS;
}

// 清理
VOID MemOps_Cleanup(VOID)
{
    CleanupPteSelfMap();
    LOG("Cleanup");
}

// 物理内存读取
NTSTATUS MemOps_ReadPhysical(ULONGLONG pa, PVOID buffer, ULONG size, PULONG bytesRead)
{
    NTSTATUS status;
    
    if (bytesRead) *bytesRead = 0;
    if (!buffer || size == 0) return STATUS_INVALID_PARAMETER;
    
    // 优先 PTE 自映射
    if (g_PteSelfMapEnabled) {
        status = ReadPhysicalPte(pa, buffer, size, bytesRead);
        if (NT_SUCCESS(status)) return status;
        LOG("PTE read failed 0x%X, fallback", status);
    }
    
    // 回退 MmCopyMemory
    {
        MM_COPY_ADDRESS srcAddr;
        SIZE_T transferred = 0;
        srcAddr.PhysicalAddress.QuadPart = pa;
        status = MmCopyMemory(buffer, srcAddr, size, MM_COPY_MEMORY_PHYSICAL, &transferred);
        if (NT_SUCCESS(status) && bytesRead) *bytesRead = (ULONG)transferred;
    }
    return status;
}

// 物理内存写入
NTSTATUS MemOps_WritePhysical(ULONGLONG pa, PVOID buffer, ULONG size, PULONG bytesWritten)
{
    NTSTATUS status;
    
    if (bytesWritten) *bytesWritten = 0;
    if (!buffer || size == 0) return STATUS_INVALID_PARAMETER;
    
    // 优先 PTE 自映射
    if (g_PteSelfMapEnabled) {
        status = WritePhysicalPte(pa, buffer, size, bytesWritten);
        if (NT_SUCCESS(status)) return status;
        LOG("PTE write failed 0x%X, fallback", status);
    }
    
    // 回退 MmMapIoSpace
    {
        PHYSICAL_ADDRESS physAddr;
        PVOID mapped;
        physAddr.QuadPart = pa;
        mapped = MmMapIoSpace(physAddr, size, MmNonCached);
        if (mapped) {
            __try {
                RtlCopyMemory(mapped, buffer, size);
                if (bytesWritten) *bytesWritten = size;
                status = STATUS_SUCCESS;
            } __except(EXCEPTION_EXECUTE_HANDLER) {
                status = GetExceptionCode();
            }
            MmUnmapIoSpace(mapped, size);
        } else {
            status = STATUS_UNSUCCESSFUL;
        }
    }
    return status;
}

// 虚拟内存读取
NTSTATUS MemOps_ReadVirtual(ULONG processId, ULONGLONG va, PVOID buffer, ULONG size, PULONG bytesRead)
{
    NTSTATUS status;
    PEPROCESS process = NULL;
    KAPC_STATE apcState;
    SIZE_T transferred = 0;
    
    if (bytesRead) *bytesRead = 0;
    if (!buffer || size == 0) return STATUS_INVALID_PARAMETER;
    
    status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)processId, &process);
    if (!NT_SUCCESS(status)) return status;
    
    KeStackAttachProcess(process, &apcState);
    status = CopyVirtualMemoryPageByPage(buffer, va, size, (PULONG)&transferred);
    KeUnstackDetachProcess(&apcState);
    ObDereferenceObject(process);
    
    if (bytesRead) *bytesRead = (ULONG)transferred;
    return status;
}

// 虚拟内存写入
NTSTATUS MemOps_WriteVirtual(ULONG processId, ULONGLONG va, PVOID buffer, ULONG size, PULONG bytesWritten)
{
    NTSTATUS status;
    PEPROCESS process = NULL;
    KAPC_STATE apcState;
    
    if (bytesWritten) *bytesWritten = 0;
    if (!buffer || size == 0) return STATUS_INVALID_PARAMETER;
    
    status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)processId, &process);
    if (!NT_SUCCESS(status)) return status;
    
    KeStackAttachProcess(process, &apcState);
    status = WriteVirtualMemoryPageByPage(va, buffer, size, bytesWritten);
    KeUnstackDetachProcess(&apcState);
    ObDereferenceObject(process);
    
    return status;
}

// 虚拟地址转物理地址
NTSTATUS MemOps_VirtualToPhysical(ULONG processId, ULONGLONG va, PULONGLONG pa)
{
    NTSTATUS status;
    PEPROCESS process = NULL;
    KAPC_STATE apcState;
    
    *pa = 0;
    
    status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)processId, &process);
    if (!NT_SUCCESS(status)) return status;
    
    KeStackAttachProcess(process, &apcState);
    status = ValidateVirtualRangeReadable(va, sizeof(UCHAR));
    if (NT_SUCCESS(status)) {
        __try {
            PHYSICAL_ADDRESS physAddr = MmGetPhysicalAddress((PVOID)va);
            *pa = physAddr.QuadPart;
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            status = GetExceptionCode();
        }
    }
    KeUnstackDetachProcess(&apcState);
    ObDereferenceObject(process);
    
    return status;
}

// 枚举进程
NTSTATUS MemOps_EnumProcesses(PSTEALTH_PROCESS_INFO buffer, ULONG maxCount, PULONG actualCount)
{
    PEPROCESS systemProcess, currentProcess;
    PLIST_ENTRY listHead, currentEntry;
    ULONG count = 0;
    
    *actualCount = 0;
    systemProcess = PsInitialSystemProcess;
    if (!systemProcess) return STATUS_UNSUCCESSFUL;
    
    listHead = (PLIST_ENTRY)((PUCHAR)systemProcess + g_OffsetActiveProcessLinks);
    currentEntry = listHead->Flink;
    
    while (currentEntry != listHead && count < maxCount) {
        currentProcess = (PEPROCESS)((PUCHAR)currentEntry - g_OffsetActiveProcessLinks);
        __try {
            RtlZeroMemory(&buffer[count], sizeof(STEALTH_PROCESS_INFO));
            buffer[count].ProcessId = (ULONG)(ULONG_PTR)PsGetProcessId(currentProcess);
            buffer[count].ParentProcessId = *(PULONG)((PUCHAR)currentProcess + g_OffsetInheritedFromPid);
            buffer[count].EProcess = (ULONGLONG)currentProcess;
            buffer[count].DirectoryTableBase = *(PULONGLONG)((PUCHAR)currentProcess + g_OffsetDirTableBase);
            buffer[count].Peb = (ULONGLONG)PsGetProcessPeb(currentProcess);
            RtlCopyMemory(buffer[count].ImageName, (PUCHAR)currentProcess + g_OffsetImageFileName, 15);
            buffer[count].ImageName[15] = 0;
            count++;
        } __except(EXCEPTION_EXECUTE_HANDLER) { }
        currentEntry = currentEntry->Flink;
    }
    
    *actualCount = count;
    return STATUS_SUCCESS;
}

// 获取进程信息
NTSTATUS MemOps_GetProcessInfo(ULONG processId, PSTEALTH_PROCESS_INFO info)
{
    NTSTATUS status;
    PEPROCESS process = NULL;
    
    RtlZeroMemory(info, sizeof(STEALTH_PROCESS_INFO));
    
    status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)processId, &process);
    if (!NT_SUCCESS(status)) return status;
    
    __try {
        info->ProcessId = processId;
        info->ParentProcessId = *(PULONG)((PUCHAR)process + g_OffsetInheritedFromPid);
        info->EProcess = (ULONGLONG)process;
        info->DirectoryTableBase = *(PULONGLONG)((PUCHAR)process + g_OffsetDirTableBase);
        info->Peb = (ULONGLONG)PsGetProcessPeb(process);
        RtlCopyMemory(info->ImageName, (PUCHAR)process + g_OffsetImageFileName, 15);
        info->ImageName[15] = 0;
        status = STATUS_SUCCESS;
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }
    
    ObDereferenceObject(process);
    return status;
}

// 枚举内核模块
NTSTATUS MemOps_EnumKernelModules(PSTEALTH_MODULE_INFO buffer, ULONG maxCount, PULONG actualCount)
{
    NTSTATUS status;
    ULONG bufferSize = 0;
    PRTL_PROCESS_MODULES modules = NULL;
    ULONG count = 0;
    
    *actualCount = 0;
    
    status = ZwQuerySystemInformation(SystemModuleInformation, NULL, 0, &bufferSize);
    if (status != STATUS_INFO_LENGTH_MISMATCH || bufferSize == 0) return STATUS_UNSUCCESSFUL;
    
    modules = ExAllocatePoolWithTag(NonPagedPool, bufferSize, 'dMmM');
    if (!modules) return STATUS_INSUFFICIENT_RESOURCES;
    
    status = ZwQuerySystemInformation(SystemModuleInformation, modules, bufferSize, NULL);
    if (NT_SUCCESS(status)) {
        for (ULONG i = 0; i < modules->NumberOfModules && count < maxCount; i++) {
            RtlZeroMemory(&buffer[count], sizeof(STEALTH_MODULE_INFO));
            buffer[count].ImageBase = (ULONGLONG)modules->Modules[i].ImageBase;
            buffer[count].ImageSize = modules->Modules[i].ImageSize;
            PCHAR fileName = (PCHAR)modules->Modules[i].FullPathName + modules->Modules[i].OffsetToFileName;
            RtlStringCbCopyA(buffer[count].ModuleName, sizeof(buffer[count].ModuleName), fileName);
            count++;
        }
        *actualCount = count;
    }
    
    ExFreePoolWithTag(modules, 'dMmM');
    return status;
}

// MmGetPhysicalMemoryRanges 返回结构
typedef struct _PHYSICAL_MEMORY_RANGE_INTERNAL {
    PHYSICAL_ADDRESS BaseAddress;
    LARGE_INTEGER NumberOfBytes;
} PHYSICAL_MEMORY_RANGE_INTERNAL, *PPHYSICAL_MEMORY_RANGE_INTERNAL;
typedef PPHYSICAL_MEMORY_RANGE_INTERNAL (NTAPI *PFN_MmGetPhysicalMemoryRanges)(VOID);

// 获取系统信息
NTSTATUS MemOps_GetSystemInfo(PSTEALTH_SYSTEM_INFO info)
{
    RTL_OSVERSIONINFOW versionInfo = { sizeof(RTL_OSVERSIONINFOW) };
    UNICODE_STRING funcName;
    PVOID pFunc;
    
    RtlZeroMemory(info, sizeof(STEALTH_SYSTEM_INFO));
    RtlGetVersion(&versionInfo);
    
    // DTB
    if (PsInitialSystemProcess) {
        info->DirectoryTableBase = *(PULONGLONG)((PUCHAR)PsInitialSystemProcess + g_OffsetDirTableBase);
        info->PsActiveProcessHead = (ULONGLONG)((PUCHAR)PsInitialSystemProcess + g_OffsetActiveProcessLinks);
    } else {
        info->DirectoryTableBase = __readcr3();
    }
    
    // NtBuildNumber
    info->NtBuildNumber = ((ULONGLONG)versionInfo.dwMinorVersion << 32) | versionInfo.dwBuildNumber;
    
    // KernelBase
    info->KernelBase = (ULONGLONG)g_KernelBase;
    
    // PsLoadedModuleList
    RtlInitUnicodeString(&funcName, L"PsLoadedModuleList");
    info->PsLoadedModuleList = (ULONGLONG)MmGetSystemRoutineAddress(&funcName);
    
    // PfnDataBase
    RtlInitUnicodeString(&funcName, L"MmPfnDatabase");
    pFunc = MmGetSystemRoutineAddress(&funcName);
    if (pFunc) info->PfnDataBase = *(PULONGLONG)pFunc;
    
    // NtBuildNumberAddr
    RtlInitUnicodeString(&funcName, L"NtBuildNumber");
    info->NtBuildNumberAddr = (ULONGLONG)MmGetSystemRoutineAddress(&funcName);
    
    // KdDebuggerDataBlock
    RtlInitUnicodeString(&funcName, L"KdDebuggerDataBlock");
    info->KdDebuggerDataBlock = (ULONGLONG)MmGetSystemRoutineAddress(&funcName);
    
    // 物理内存范围
    RtlInitUnicodeString(&funcName, L"MmGetPhysicalMemoryRanges");
    PFN_MmGetPhysicalMemoryRanges pfnGetRanges = (PFN_MmGetPhysicalMemoryRanges)MmGetSystemRoutineAddress(&funcName);
    if (pfnGetRanges) {
        PPHYSICAL_MEMORY_RANGE_INTERNAL ranges = pfnGetRanges();
        if (ranges) {
            ULONG i = 0;
            while (ranges[i].BaseAddress.QuadPart || ranges[i].NumberOfBytes.QuadPart) {
                if (i >= MAX_MEMORY_RUNS) break;
                info->Run[i].Start = ranges[i].BaseAddress.QuadPart;
                info->Run[i].Length = ranges[i].NumberOfBytes.QuadPart;
                i++;
            }
            info->NumberOfRuns = i;
            ExFreePool(ranges);
        }
    }
    
    // 默认范围
    if (info->NumberOfRuns == 0) {
        info->Run[0].Start = 0;
        info->Run[0].Length = 0x100000000;
        info->NumberOfRuns = 1;
    }
    
    LOG("SysInfo: DTB=0x%llX, Kernel=0x%llX, Runs=%d", info->DirectoryTableBase, info->KernelBase, info->NumberOfRuns);
    return STATUS_SUCCESS;
}

// 获取内核基址
NTSTATUS MemOps_GetKernelBase(PULONGLONG kernelBase, PULONG kernelSize)
{
    NTSTATUS status;
    ULONG bufferSize = 0;
    PRTL_PROCESS_MODULES modules = NULL;
    
    *kernelBase = 0;
    if (kernelSize) *kernelSize = 0;
    
    if (g_KernelBase) {
        *kernelBase = (ULONGLONG)g_KernelBase;
        if (kernelSize) *kernelSize = g_KernelSize;
        return STATUS_SUCCESS;
    }
    
    status = ZwQuerySystemInformation(SystemModuleInformation, NULL, 0, &bufferSize);
    if (status != STATUS_INFO_LENGTH_MISMATCH) return STATUS_UNSUCCESSFUL;
    
    modules = ExAllocatePoolWithTag(NonPagedPool, bufferSize, 'dMmM');
    if (!modules) return STATUS_INSUFFICIENT_RESOURCES;
    
    status = ZwQuerySystemInformation(SystemModuleInformation, modules, bufferSize, NULL);
    if (NT_SUCCESS(status) && modules->NumberOfModules > 0) {
        *kernelBase = (ULONGLONG)modules->Modules[0].ImageBase;
        if (kernelSize) *kernelSize = modules->Modules[0].ImageSize;
        g_KernelBase = (PVOID)*kernelBase;
        g_KernelSize = modules->Modules[0].ImageSize;
    }
    
    ExFreePoolWithTag(modules, 'dMmM');
    return status;
}
