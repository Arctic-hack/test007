// memory_ops.h : 内存操作接口

#pragma once

#include "common.h"
#include "stealth_protocol.h"

// 初始化/清理
NTSTATUS MemOps_Initialize(VOID);
VOID MemOps_Cleanup(VOID);

// 物理内存操作
NTSTATUS MemOps_ReadPhysical(ULONGLONG pa, PVOID buffer, ULONG size, PULONG bytesRead);
NTSTATUS MemOps_WritePhysical(ULONGLONG pa, PVOID buffer, ULONG size, PULONG bytesWritten);

// 虚拟内存操作
NTSTATUS MemOps_ReadVirtual(ULONG processId, ULONGLONG va, PVOID buffer, ULONG size, PULONG bytesRead);
NTSTATUS MemOps_WriteVirtual(ULONG processId, ULONGLONG va, PVOID buffer, ULONG size, PULONG bytesWritten);
NTSTATUS MemOps_VirtualToPhysical(ULONG processId, ULONGLONG va, PULONGLONG pa);

// 进程/模块操作
NTSTATUS MemOps_EnumProcesses(PSTEALTH_PROCESS_INFO buffer, ULONG maxCount, PULONG actualCount);
NTSTATUS MemOps_GetProcessInfo(ULONG processId, PSTEALTH_PROCESS_INFO info);
NTSTATUS MemOps_EnumKernelModules(PSTEALTH_MODULE_INFO buffer, ULONG maxCount, PULONG actualCount);

// 系统信息
NTSTATUS MemOps_GetSystemInfo(PSTEALTH_SYSTEM_INFO info);
NTSTATUS MemOps_GetKernelBase(PULONGLONG kernelBase, PULONG kernelSize);
