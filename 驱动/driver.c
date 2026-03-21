// driver.c : 远程内存访问驱动入口

#include "common.h"
#include "wsk_utils.h"
#include "rma_server.h"

COMM_MANAGER g_CommManager = { 0 };

// 卸载
static VOID DriverUnload(PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    LOG("卸载中...");
    RmaServerStop();
    WskCleanup(&g_CommManager);
    LOG("已卸载");
}

// 入口
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS Status;
    UNREFERENCED_PARAMETER(RegistryPath);
    
    LOG("=== 远程内存访问驱动启动 ===");
    DriverObject->DriverUnload = DriverUnload;
    
    Status = WskInitialize(&g_CommManager);
    if (!NT_SUCCESS(Status)) {
        LOG("WSK 初始化失败: 0x%X", Status);
        return Status;
    }
    
    Status = RmaServerStart();
    if (!NT_SUCCESS(Status)) {
        LOG("服务器启动失败: 0x%X", Status);
        WskCleanup(&g_CommManager);
        return Status;
    }
    
    LOG("=== 驱动就绪 ===");
    return STATUS_SUCCESS;
}
