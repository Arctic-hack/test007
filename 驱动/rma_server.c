// rma_server.c : 远程内存访问服务

#include "rma_server.h"

// 端口发现常量
#define DISCOVERY_PORT      53
#define DISCOVERY_MAGIC     0x444E5331
#define PORT_RANGE_MIN      10000
#define PORT_RANGE_MAX      60000

#pragma pack(push, 1)
typedef struct {
    ULONG  Magic;
    ULONG  Nonce;
} DISCOVERY_REQUEST, *PDISCOVERY_REQUEST;

typedef struct {
    ULONG  Magic;
    ULONG  Nonce;
    USHORT TcpPort;
    USHORT Reserved;
} DISCOVERY_RESPONSE, *PDISCOVERY_RESPONSE;
#pragma pack(pop)

// 全局变量
static PWSK_SOCKET g_RmaListenSocket = NULL;
static PWSK_SOCKET g_DiscoverySocket = NULL;
static KEVENT g_RmaShutdownEvent;
static PETHREAD g_RmaThread = NULL;
static PETHREAD g_DiscoveryThread = NULL;
static BOOLEAN g_RmaRunning = FALSE;
static USHORT g_ActualTcpPort = 0;

#define RMA_BUFFER_SIZE (STEALTH_MAX_PAYLOAD + STEALTH_RESPONSE_SIZE + 256)

// 生成随机端口
static USHORT GenerateRandomPort(VOID)
{
    LARGE_INTEGER time;
    ULONG seed;
    KeQuerySystemTime(&time);
    seed = (ULONG)(time.LowPart ^ time.HighPart);
    seed = seed * 1103515245 + 12345;
    return (USHORT)(PORT_RANGE_MIN + (seed % (PORT_RANGE_MAX - PORT_RANGE_MIN)));
}

// 处理命令
static ULONG ProcessCommand(
    PSTEALTH_REQUEST Request, 
    PUCHAR RequestData, 
    ULONG RequestDataLen,
    PSTEALTH_RESPONSE Response,
    PUCHAR ResponseData)
{
    NTSTATUS status;
    ULONG dataLen = 0;
    
    Response->Magic = STEALTH_MAGIC;
    Response->Version = STEALTH_VERSION;
    Response->Sequence = Request->Sequence;
    Response->Flags = 0;
    Response->Reserved = 0;
    Response->Status = STEALTH_SUCCESS;
    
    switch (Request->Command) {
        
    case CMD_PING:
        {
            LARGE_INTEGER time;
            KeQuerySystemTime(&time);
            RtlCopyMemory(ResponseData, "PONG", 4);
            RtlCopyMemory(ResponseData + 4, &time.QuadPart, 8);
            dataLen = 12;
        }
        break;
        
    case CMD_GET_INFO:
        status = MemOps_GetSystemInfo((PSTEALTH_SYSTEM_INFO)ResponseData);
        if (NT_SUCCESS(status)) {
            dataLen = sizeof(STEALTH_SYSTEM_INFO);
        } else {
            Response->Status = STEALTH_ERROR_INTERNAL;
        }
        break;
        
    case CMD_READ_PHYS:
        {
            ULONG size = Request->Size;
            ULONG bytesRead = 0;
            if (size > STEALTH_MAX_PAYLOAD) size = STEALTH_MAX_PAYLOAD;
            status = MemOps_ReadPhysical(Request->Address, ResponseData, size, &bytesRead);
            if (NT_SUCCESS(status)) {
                dataLen = bytesRead;
            } else {
                Response->Status = STEALTH_ERROR_ACCESS_DENIED;
            }
        }
        break;
        
    case CMD_WRITE_PHYS:
        {
            ULONG bytesWritten = 0;
            if (RequestData && RequestDataLen > 0) {
                status = MemOps_WritePhysical(Request->Address, RequestData, RequestDataLen, &bytesWritten);
                *(PULONG)ResponseData = bytesWritten;
                dataLen = sizeof(ULONG);
                if (!NT_SUCCESS(status)) {
                    Response->Status = STEALTH_ERROR_ACCESS_DENIED;
                }
            } else {
                Response->Status = STEALTH_ERROR_INVALID_PARAM;
            }
        }
        break;
    
    case CMD_READ_PHYS_SCATTER:
        {
            PSTEALTH_SCATTER_REQ entries = (PSTEALTH_SCATTER_REQ)RequestData;
            ULONG count = Request->Size;
            PUCHAR outPtr = ResponseData;
            ULONG i;
            
            if (count > SCATTER_MAX_ENTRIES) count = SCATTER_MAX_ENTRIES;
            if (!RequestData || RequestDataLen < count * sizeof(STEALTH_SCATTER_REQ)) {
                Response->Status = STEALTH_ERROR_INVALID_PARAM;
                break;
            }
            
            for (i = 0; i < count; i++) {
                PSTEALTH_SCATTER_RSP rsp = (PSTEALTH_SCATTER_RSP)outPtr;
                PUCHAR dataPtr = outPtr + sizeof(STEALTH_SCATTER_RSP);
                ULONG bytesRead = 0;
                ULONG reqSize = entries[i].Size;
                
                if (reqSize > SCATTER_PAGE_SIZE) reqSize = SCATTER_PAGE_SIZE;
                status = MemOps_ReadPhysical(entries[i].Address, dataPtr, reqSize, &bytesRead);
                
                if (NT_SUCCESS(status)) {
                    rsp->Status = 0;
                    rsp->Size = bytesRead;
                } else {
                    rsp->Status = 1;
                    rsp->Size = 0;
                    bytesRead = 0;
                }
                outPtr += sizeof(STEALTH_SCATTER_RSP) + bytesRead;
            }
            dataLen = (ULONG)(outPtr - ResponseData);
        }
        break;
        
    case CMD_READ_VIRT:
        {
            ULONG size = Request->Size;
            ULONG bytesRead = 0;
            if (size > STEALTH_MAX_PAYLOAD) size = STEALTH_MAX_PAYLOAD;
            status = MemOps_ReadVirtual(Request->ProcessId, Request->Address, ResponseData, size, &bytesRead);
            if (NT_SUCCESS(status)) {
                dataLen = bytesRead;
            } else {
                Response->Status = STEALTH_ERROR_ACCESS_DENIED;
            }
        }
        break;
        
    case CMD_WRITE_VIRT:
        {
            ULONG bytesWritten = 0;
            if (RequestData && RequestDataLen > 0) {
                status = MemOps_WriteVirtual(Request->ProcessId, Request->Address, RequestData, RequestDataLen, &bytesWritten);
                *(PULONG)ResponseData = bytesWritten;
                dataLen = sizeof(ULONG);
                if (!NT_SUCCESS(status)) {
                    Response->Status = STEALTH_ERROR_ACCESS_DENIED;
                }
            } else {
                Response->Status = STEALTH_ERROR_INVALID_PARAM;
            }
        }
        break;
        
    case CMD_VIRT_TO_PHYS:
        {
            ULONGLONG pa = 0;
            status = MemOps_VirtualToPhysical(Request->ProcessId, Request->Address, &pa);
            *(PULONGLONG)ResponseData = pa;
            dataLen = sizeof(ULONGLONG);
            if (!NT_SUCCESS(status)) {
                Response->Status = STEALTH_ERROR_NOT_FOUND;
            }
        }
        break;
        
    case CMD_ENUM_PROCESS:
        {
            ULONG maxCount = STEALTH_MAX_PAYLOAD / sizeof(STEALTH_PROCESS_INFO);
            ULONG actualCount = 0;
            status = MemOps_EnumProcesses((PSTEALTH_PROCESS_INFO)ResponseData, maxCount, &actualCount);
            if (NT_SUCCESS(status)) {
                dataLen = actualCount * sizeof(STEALTH_PROCESS_INFO);
            } else {
                Response->Status = STEALTH_ERROR_INTERNAL;
            }
        }
        break;
        
    case CMD_ENUM_MODULES:
        {
            ULONG maxCount = STEALTH_MAX_PAYLOAD / sizeof(STEALTH_MODULE_INFO);
            ULONG actualCount = 0;
            status = MemOps_EnumKernelModules((PSTEALTH_MODULE_INFO)ResponseData, maxCount, &actualCount);
            if (NT_SUCCESS(status)) {
                dataLen = actualCount * sizeof(STEALTH_MODULE_INFO);
            } else {
                Response->Status = STEALTH_ERROR_INTERNAL;
            }
        }
        break;
        
    case CMD_GET_PROCESS_INFO:
        status = MemOps_GetProcessInfo(Request->ProcessId, (PSTEALTH_PROCESS_INFO)ResponseData);
        if (NT_SUCCESS(status)) {
            dataLen = sizeof(STEALTH_PROCESS_INFO);
        } else {
            Response->Status = STEALTH_ERROR_NOT_FOUND;
        }
        break;
        
    case CMD_GET_KERNEL_BASE:
        {
            ULONGLONG base = 0;
            ULONG size = 0;
            status = MemOps_GetKernelBase(&base, &size);
            RtlCopyMemory(ResponseData, &base, sizeof(ULONGLONG));
            RtlCopyMemory(ResponseData + sizeof(ULONGLONG), &size, sizeof(ULONG));
            dataLen = sizeof(ULONGLONG) + sizeof(ULONG);
            if (!NT_SUCCESS(status)) {
                Response->Status = STEALTH_ERROR_INTERNAL;
            }
        }
        break;
        
    default:
        Response->Status = STEALTH_ERROR_INVALID_CMD;
        break;
    }
    
    Response->DataLength = dataLen;
    return STEALTH_RESPONSE_SIZE + dataLen;
}

// 客户端处理线程
static VOID RmaClientThread(PVOID Context)
{
    PWSK_SOCKET ClientSocket = (PWSK_SOCKET)Context;
    NTSTATUS Status;
    PUCHAR RecvBuffer = NULL;
    PUCHAR SendBuffer = NULL;
    ULONG BytesReceived, BytesSent;
    
    RecvBuffer = ExAllocatePoolWithTag(NonPagedPool, RMA_BUFFER_SIZE, 'amrR');
    SendBuffer = ExAllocatePoolWithTag(NonPagedPool, RMA_BUFFER_SIZE, 'amrS');
    
    if (!RecvBuffer || !SendBuffer) goto cleanup;
    
    while (TRUE) {
        LARGE_INTEGER ZeroTimeout = { .QuadPart = 0 };
        Status = KeWaitForSingleObject(&g_RmaShutdownEvent, Executive, KernelMode, FALSE, &ZeroTimeout);
        if (Status == STATUS_SUCCESS) break;
        
        RtlZeroMemory(RecvBuffer, RMA_BUFFER_SIZE);
        Status = WskReceive(ClientSocket, RecvBuffer, STEALTH_REQUEST_SIZE, 0, &BytesReceived);
        
        if (!NT_SUCCESS(Status) || BytesReceived == 0) break;
        
        PSTEALTH_REQUEST Request = (PSTEALTH_REQUEST)RecvBuffer;
        if (!IS_VALID_STEALTH_REQUEST(Request, BytesReceived)) continue;
        
        PUCHAR RequestData = NULL;
        ULONG RequestDataLen = 0;
        
        if (Request->DataLength > 0 && Request->DataLength < RMA_BUFFER_SIZE - STEALTH_REQUEST_SIZE) {
            Status = WskReceive(ClientSocket, RecvBuffer + STEALTH_REQUEST_SIZE, Request->DataLength, 0, &BytesReceived);
            if (NT_SUCCESS(Status) && BytesReceived > 0) {
                RequestData = RecvBuffer + STEALTH_REQUEST_SIZE;
                RequestDataLen = BytesReceived;
            }
        }
        
        PSTEALTH_RESPONSE Response = (PSTEALTH_RESPONSE)SendBuffer;
        PUCHAR ResponseData = SendBuffer + STEALTH_RESPONSE_SIZE;
        ULONG ResponseLen = ProcessCommand(Request, RequestData, RequestDataLen, Response, ResponseData);
        
        Status = WskSend(ClientSocket, SendBuffer, ResponseLen, 0, &BytesSent);
        if (!NT_SUCCESS(Status)) break;
    }
    
cleanup:
    if (RecvBuffer) ExFreePoolWithTag(RecvBuffer, 'amrR');
    if (SendBuffer) ExFreePoolWithTag(SendBuffer, 'amrS');
    WskCloseSocket(ClientSocket);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

// 服务器主线程
static VOID RmaServerThread(PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    NTSTATUS Status;
    LARGE_INTEGER Timeout = { .QuadPart = -10000000LL };
    
    while (g_RmaRunning) {
        Status = KeWaitForSingleObject(&g_RmaShutdownEvent, Executive, KernelMode, FALSE, &Timeout);
        if (Status == STATUS_SUCCESS) break;
        
        PWSK_SOCKET ClientSocket = NULL;
        SOCKADDR_IN LocalAddr, RemoteAddr;
        
        Status = WskAccept(g_RmaListenSocket, &ClientSocket, (PSOCKADDR)&LocalAddr, (PSOCKADDR)&RemoteAddr);
        if (!NT_SUCCESS(Status)) continue;
        
        HANDLE ThreadHandle;
        OBJECT_ATTRIBUTES ObjAttr;
        InitializeObjectAttributes(&ObjAttr, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
        
        Status = PsCreateSystemThread(&ThreadHandle, THREAD_ALL_ACCESS, &ObjAttr, NULL, NULL, RmaClientThread, ClientSocket);
        if (NT_SUCCESS(Status)) {
            ZwClose(ThreadHandle);
        } else {
            WskCloseSocket(ClientSocket);
        }
    }
    
    PsTerminateSystemThread(STATUS_SUCCESS);
}

// UDP 发现服务线程
static VOID DiscoveryThread(PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    NTSTATUS Status;
    UCHAR RecvBuffer[64];
    ULONG BytesReceived;
    SOCKADDR_IN RemoteAddr;
    DISCOVERY_RESPONSE Response;
    ULONG BytesSent;
    
    while (g_RmaRunning) {
        LARGE_INTEGER Timeout = { .QuadPart = -10000000LL };
        Status = KeWaitForSingleObject(&g_RmaShutdownEvent, Executive, KernelMode, FALSE, &Timeout);
        if (Status == STATUS_SUCCESS) break;
        
        RtlZeroMemory(RecvBuffer, sizeof(RecvBuffer));
        RtlZeroMemory(&RemoteAddr, sizeof(RemoteAddr));
        
        Status = WskReceiveFrom(g_DiscoverySocket, RecvBuffer, sizeof(RecvBuffer), 0, (PSOCKADDR)&RemoteAddr, &BytesReceived);
        if (!NT_SUCCESS(Status) || BytesReceived < sizeof(DISCOVERY_REQUEST)) continue;
        
        PDISCOVERY_REQUEST Request = (PDISCOVERY_REQUEST)RecvBuffer;
        if (Request->Magic != DISCOVERY_MAGIC) continue;
        
        Response.Magic = DISCOVERY_MAGIC;
        Response.Nonce = Request->Nonce;
        Response.TcpPort = g_ActualTcpPort;
        Response.Reserved = 0;
        
        WskSendTo(g_DiscoverySocket, &Response, sizeof(Response), 0, (PSOCKADDR)&RemoteAddr, &BytesSent);
    }
    
    PsTerminateSystemThread(STATUS_SUCCESS);
}

// 启动服务器
NTSTATUS RmaServerStart(VOID)
{
    NTSTATUS Status;
    SOCKADDR_IN LocalAddr;
    HANDLE ThreadHandle;
    OBJECT_ATTRIBUTES ObjAttr;
    
    if (g_RmaRunning) return STATUS_ALREADY_INITIALIZED;
    
    Status = MemOps_Initialize();
    if (!NT_SUCCESS(Status)) return Status;
    
    KeInitializeEvent(&g_RmaShutdownEvent, NotificationEvent, FALSE);
    g_ActualTcpPort = GenerateRandomPort();
    
    // UDP 发现服务
    Status = WskCreateSocket(&g_CommManager, AF_INET, SOCK_DGRAM, IPPROTO_UDP, WSK_FLAG_DATAGRAM_SOCKET, &g_DiscoverySocket);
    if (NT_SUCCESS(Status)) {
        WskBuildSockAddr(&LocalAddr, INADDR_ANY, DISCOVERY_PORT);
        Status = WskBind(g_DiscoverySocket, (PSOCKADDR)&LocalAddr);
        if (!NT_SUCCESS(Status)) {
            WskCloseSocket(g_DiscoverySocket);
            g_DiscoverySocket = NULL;
        }
    }
    
    // TCP 主服务
    Status = WskCreateSocket(&g_CommManager, AF_INET, SOCK_STREAM, IPPROTO_TCP, WSK_FLAG_LISTEN_SOCKET, &g_RmaListenSocket);
    if (!NT_SUCCESS(Status)) {
        if (g_DiscoverySocket) { WskCloseSocket(g_DiscoverySocket); g_DiscoverySocket = NULL; }
        return Status;
    }
    
    WskBuildSockAddr(&LocalAddr, INADDR_ANY, g_ActualTcpPort);
    Status = WskBind(g_RmaListenSocket, (PSOCKADDR)&LocalAddr);
    if (!NT_SUCCESS(Status)) {
        WskCloseSocket(g_RmaListenSocket); g_RmaListenSocket = NULL;
        if (g_DiscoverySocket) { WskCloseSocket(g_DiscoverySocket); g_DiscoverySocket = NULL; }
        return Status;
    }
    
    g_RmaRunning = TRUE;
    InitializeObjectAttributes(&ObjAttr, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    
    // 启动发现线程
    if (g_DiscoverySocket) {
        Status = PsCreateSystemThread(&ThreadHandle, THREAD_ALL_ACCESS, &ObjAttr, NULL, NULL, DiscoveryThread, NULL);
        if (NT_SUCCESS(Status)) {
            ObReferenceObjectByHandle(ThreadHandle, THREAD_ALL_ACCESS, *PsThreadType, KernelMode, (PVOID*)&g_DiscoveryThread, NULL);
            ZwClose(ThreadHandle);
        }
    }
    
    // 启动主服务线程
    Status = PsCreateSystemThread(&ThreadHandle, THREAD_ALL_ACCESS, &ObjAttr, NULL, NULL, RmaServerThread, NULL);
    if (!NT_SUCCESS(Status)) {
        g_RmaRunning = FALSE;
        WskCloseSocket(g_RmaListenSocket); g_RmaListenSocket = NULL;
        if (g_DiscoverySocket) { WskCloseSocket(g_DiscoverySocket); g_DiscoverySocket = NULL; }
        return Status;
    }
    
    ObReferenceObjectByHandle(ThreadHandle, THREAD_ALL_ACCESS, *PsThreadType, KernelMode, (PVOID*)&g_RmaThread, NULL);
    ZwClose(ThreadHandle);
    
    LOG("[RMA] Started on port %d (discovery: UDP %d)", g_ActualTcpPort, DISCOVERY_PORT);
    return STATUS_SUCCESS;
}

// 停止服务器
VOID RmaServerStop(VOID)
{
    if (!g_RmaRunning) return;
    
    g_RmaRunning = FALSE;
    KeSetEvent(&g_RmaShutdownEvent, IO_NO_INCREMENT, FALSE);
    
    if (g_DiscoveryThread) {
        KeWaitForSingleObject(g_DiscoveryThread, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(g_DiscoveryThread);
        g_DiscoveryThread = NULL;
    }
    
    if (g_RmaThread) {
        KeWaitForSingleObject(g_RmaThread, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(g_RmaThread);
        g_RmaThread = NULL;
    }
    
    if (g_DiscoverySocket) { WskCloseSocket(g_DiscoverySocket); g_DiscoverySocket = NULL; }
    if (g_RmaListenSocket) { WskCloseSocket(g_RmaListenSocket); g_RmaListenSocket = NULL; }
    
    MemOps_Cleanup();
    LOG("[RMA] Stopped");
}

// 获取当前端口
USHORT RmaGetCurrentPort(VOID)
{
    return g_ActualTcpPort;
}
