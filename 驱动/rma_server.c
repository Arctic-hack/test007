// rma_server.c : 远程内存访问服务

#include "rma_server.h"
#include "../secure_channel.h"

// 端口发现常量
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
static LONG g_ActiveClientThreads = 0;
static KEVENT g_ClientThreadsDrainedEvent;
static BOOLEAN g_RmaRunning = FALSE;
static USHORT g_ActualTcpPort = 0;

#define RMA_PLAINTEXT_BUFFER_SIZE (STEALTH_REQUEST_SIZE + STEALTH_MAX_PAYLOAD + 256)
#define RMA_CIPHERTEXT_BUFFER_SIZE (RMA_PLAINTEXT_BUFFER_SIZE + sizeof(SECURE_CHANNEL_HEADER))
#define RMA_INITIAL_BUFFER_SIZE MAX_PACKET_SIZE

// 统一清理启动阶段资源
static VOID CleanupServerResources(BOOLEAN cleanupMemOps)
{
    if (g_DiscoverySocket) {
        WskCloseSocket(g_DiscoverySocket);
        g_DiscoverySocket = NULL;
    }

    if (g_RmaListenSocket) {
        WskCloseSocket(g_RmaListenSocket);
        g_RmaListenSocket = NULL;
    }

    g_ActualTcpPort = 0;

    if (cleanupMemOps) {
        MemOps_Cleanup();
    }
}

static VOID CleanupServerThreads(VOID)
{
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
}

static NTSTATUS ReceiveExact(PWSK_SOCKET Socket, PUCHAR Buffer, ULONG Length)
{
    NTSTATUS Status = STATUS_SUCCESS;
    ULONG totalReceived = 0;

    while (totalReceived < Length) {
        ULONG bytesReceived = 0;

        Status = WskReceive(Socket, Buffer + totalReceived, Length - totalReceived, 0, &bytesReceived);
        if (!NT_SUCCESS(Status)) {
            return Status;
        }

        if (bytesReceived == 0) {
            return STATUS_CONNECTION_DISCONNECTED;
        }

        totalReceived += bytesReceived;
    }

    return STATUS_SUCCESS;
}

static NTSTATUS SendExact(PWSK_SOCKET Socket, PUCHAR Buffer, ULONG Length)
{
    NTSTATUS Status = STATUS_SUCCESS;
    ULONG totalSent = 0;

    while (totalSent < Length) {
        ULONG bytesSent = 0;

        Status = WskSend(Socket, Buffer + totalSent, Length - totalSent, 0, &bytesSent);
        if (!NT_SUCCESS(Status)) {
            return Status;
        }

        if (bytesSent == 0) {
            return STATUS_CONNECTION_DISCONNECTED;
        }

        totalSent += bytesSent;
    }

    return STATUS_SUCCESS;
}

static NTSTATUS CreateReferencedSystemThread(
    PKSTART_ROUTINE StartRoutine,
    PVOID Context,
    PETHREAD* ThreadObject)
{
    NTSTATUS status;
    HANDLE threadHandle = NULL;
    OBJECT_ATTRIBUTES objAttr;

    if (!ThreadObject) return STATUS_INVALID_PARAMETER;

    *ThreadObject = NULL;
    InitializeObjectAttributes(&objAttr, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);

    status = PsCreateSystemThread(&threadHandle, THREAD_ALL_ACCESS, &objAttr, NULL, NULL, StartRoutine, Context);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = ObReferenceObjectByHandle(threadHandle, THREAD_ALL_ACCESS, *PsThreadType, KernelMode, (PVOID*)ThreadObject, NULL);
    ZwClose(threadHandle);
    return status;
}

static NTSTATUS CreateDetachedSystemThread(PKSTART_ROUTINE StartRoutine, PVOID Context)
{
    NTSTATUS status;
    HANDLE threadHandle = NULL;
    OBJECT_ATTRIBUTES objAttr;

    InitializeObjectAttributes(&objAttr, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    status = PsCreateSystemThread(&threadHandle, THREAD_ALL_ACCESS, &objAttr, NULL, NULL, StartRoutine, Context);
    if (NT_SUCCESS(status)) {
        ZwClose(threadHandle);
    }

    return status;
}

static VOID TrackClientThreadStart(VOID)
{
    if (InterlockedIncrement(&g_ActiveClientThreads) == 1) {
        KeClearEvent(&g_ClientThreadsDrainedEvent);
    }
}

static VOID TrackClientThreadStop(VOID)
{
    LONG remaining = InterlockedDecrement(&g_ActiveClientThreads);
    if (remaining <= 0) {
        InterlockedExchange(&g_ActiveClientThreads, 0);
        KeSetEvent(&g_ClientThreadsDrainedEvent, IO_NO_INCREMENT, FALSE);
    }
}

static ULONG BuildErrorResponse(PSTEALTH_REQUEST Request, PSTEALTH_RESPONSE Response, UCHAR Status)
{
    Response->Magic = STEALTH_MAGIC;
    Response->Version = STEALTH_VERSION;
    Response->Status = Status;
    Response->Flags = 0;
    Response->Sequence = Request ? Request->Sequence : 0;
    Response->Reserved = 0;
    Response->DataLength = 0;
    return STEALTH_RESPONSE_SIZE;
}

static ULONG BuildSecureErrorResponse(
    ULONG sequence,
    UCHAR status,
    PSECURE_CHANNEL_HEADER SecureHeader,
    PUCHAR CiphertextBuffer)
{
    STEALTH_RESPONSE response;

    RtlZeroMemory(&response, sizeof(response));
    response.Magic = STEALTH_MAGIC;
    response.Version = STEALTH_VERSION;
    response.Status = status;
    response.Sequence = sequence;
    response.DataLength = 0;

    RtlCopyMemory(CiphertextBuffer, &response, sizeof(response));
    ScEncryptMessage(SECURE_CHANNEL_TYPE_RESPONSE, sequence, CiphertextBuffer, sizeof(response), SecureHeader);
    return sizeof(SECURE_CHANNEL_HEADER) + sizeof(response);
}

static NTSTATUS EnsureBufferCapacity(PUCHAR* Buffer, PULONG Capacity, ULONG Required, ULONG Tag)
{
    PUCHAR newBuffer;

    if (!Buffer || !Capacity || Required == 0 || Required > RMA_CIPHERTEXT_BUFFER_SIZE) {
        return STATUS_INVALID_PARAMETER;
    }

    if (*Buffer && *Capacity >= Required) {
        return STATUS_SUCCESS;
    }

    newBuffer = ExAllocatePoolWithTag(NonPagedPool, Required, Tag);
    if (!newBuffer) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    if (*Buffer) {
        if (*Capacity > 0) {
            ULONG bytesToCopy = min(*Capacity, Required);
            RtlCopyMemory(newBuffer, *Buffer, bytesToCopy);
        }
        ExFreePoolWithTag(*Buffer, Tag);
    }

    *Buffer = newBuffer;
    *Capacity = Required;
    return STATUS_SUCCESS;
}

static ULONG GetExpectedResponseCapacity(PSTEALTH_REQUEST Request)
{
    ULONG responseDataLength = 0;

    switch (Request->Command) {
    case CMD_PING:
        responseDataLength = 12;
        break;
    case CMD_GET_INFO:
        responseDataLength = sizeof(STEALTH_SYSTEM_INFO);
        break;
    case CMD_READ_PHYS:
    case CMD_READ_VIRT:
        responseDataLength = min(Request->Size, (ULONG)STEALTH_MAX_PAYLOAD);
        break;
    case CMD_WRITE_PHYS:
    case CMD_WRITE_VIRT:
        responseDataLength = sizeof(ULONG);
        break;
    case CMD_READ_PHYS_SCATTER:
    case CMD_ENUM_PROCESS:
    case CMD_ENUM_MODULES:
        responseDataLength = STEALTH_MAX_PAYLOAD;
        break;
    case CMD_VIRT_TO_PHYS:
        responseDataLength = sizeof(ULONGLONG);
        break;
    case CMD_GET_PROCESS_INFO:
        responseDataLength = sizeof(STEALTH_PROCESS_INFO);
        break;
    case CMD_GET_KERNEL_BASE:
        responseDataLength = sizeof(ULONGLONG) + sizeof(ULONG);
        break;
    default:
        responseDataLength = 0;
        break;
    }

    return STEALTH_RESPONSE_SIZE + responseDataLength;
}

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
            PUCHAR outEnd = ResponseData + STEALTH_MAX_PAYLOAD;
            ULONG i;

            if (count > SCATTER_MAX_ENTRIES) count = SCATTER_MAX_ENTRIES;
            if (!RequestData || RequestDataLen < count * sizeof(STEALTH_SCATTER_REQ)) {
                Response->Status = STEALTH_ERROR_INVALID_PARAM;
                break;
            }

            for (i = 0; i < count; i++) {
                ULONG bytesRead = 0;
                ULONG reqSize = entries[i].Size;
                SIZE_T requiredSpace;
                PSTEALTH_SCATTER_RSP rsp;
                PUCHAR dataPtr;

                if (reqSize > SCATTER_PAGE_SIZE) reqSize = SCATTER_PAGE_SIZE;
                requiredSpace = sizeof(STEALTH_SCATTER_RSP) + reqSize;
                if ((SIZE_T)(outEnd - outPtr) < requiredSpace) {
                    Response->Status = STEALTH_ERROR_INVALID_PARAM;
                    break;
                }

                rsp = (PSTEALTH_SCATTER_RSP)outPtr;
                dataPtr = outPtr + sizeof(STEALTH_SCATTER_RSP);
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
    ULONG RecvBufferCapacity = 0;
    ULONG SendBufferCapacity = 0;
    SECURE_CHANNEL_HEADER SecureRequestHeader;

    Status = EnsureBufferCapacity(&RecvBuffer, &RecvBufferCapacity, RMA_INITIAL_BUFFER_SIZE, 'amrR');
    if (!NT_SUCCESS(Status)) goto cleanup;

    Status = EnsureBufferCapacity(&SendBuffer, &SendBufferCapacity, RMA_INITIAL_BUFFER_SIZE + sizeof(SECURE_CHANNEL_HEADER), 'amrS');
    if (!NT_SUCCESS(Status)) goto cleanup;

    while (TRUE) {
        PSTEALTH_REQUEST Request;
        PSTEALTH_RESPONSE Response;
        PUCHAR RequestData = NULL;
        ULONG RequestDataLen = 0;
        PUCHAR ResponseData;
        ULONG ResponseLen;
        ULONG PlaintextLength;
        PSECURE_CHANNEL_HEADER SecureResponseHeader;
        ULONG SecureResponseLen;
        LARGE_INTEGER ZeroTimeout = { .QuadPart = 0 };

        Status = KeWaitForSingleObject(&g_RmaShutdownEvent, Executive, KernelMode, FALSE, &ZeroTimeout);
        if (Status == STATUS_SUCCESS) break;

        Status = ReceiveExact(ClientSocket, (PUCHAR)&SecureRequestHeader, sizeof(SecureRequestHeader));
        if (!NT_SUCCESS(Status)) break;

        if (SecureRequestHeader.PlaintextLength == 0 ||
            SecureRequestHeader.PlaintextLength > RMA_PLAINTEXT_BUFFER_SIZE) {
            SecureResponseHeader = (PSECURE_CHANNEL_HEADER)SendBuffer;
            SecureResponseLen = BuildSecureErrorResponse(
                SecureRequestHeader.Sequence,
                STEALTH_ERROR_INVALID_PARAM,
                SecureResponseHeader,
                SendBuffer + sizeof(SECURE_CHANNEL_HEADER));
            Status = SendExact(ClientSocket, SendBuffer, SecureResponseLen);
            break;
        }

        Status = EnsureBufferCapacity(&RecvBuffer, &RecvBufferCapacity, SecureRequestHeader.PlaintextLength, 'amrR');
        if (!NT_SUCCESS(Status)) break;

        Status = ReceiveExact(ClientSocket, RecvBuffer, SecureRequestHeader.PlaintextLength);
        if (!NT_SUCCESS(Status)) break;

        if (!ScDecryptMessage(&SecureRequestHeader, SECURE_CHANNEL_TYPE_REQUEST, RecvBuffer, SecureRequestHeader.PlaintextLength)) {
            SecureResponseHeader = (PSECURE_CHANNEL_HEADER)SendBuffer;
            SecureResponseLen = BuildSecureErrorResponse(
                SecureRequestHeader.Sequence,
                STEALTH_ERROR_ACCESS_DENIED,
                SecureResponseHeader,
                SendBuffer + sizeof(SECURE_CHANNEL_HEADER));
            Status = SendExact(ClientSocket, SendBuffer, SecureResponseLen);
            break;
        }

        PlaintextLength = SecureRequestHeader.PlaintextLength;
        Request = (PSTEALTH_REQUEST)RecvBuffer;
        if (PlaintextLength < STEALTH_REQUEST_SIZE ||
            !IS_VALID_STEALTH_REQUEST(Request, PlaintextLength) ||
            Request->Sequence != SecureRequestHeader.Sequence) {
            SecureResponseHeader = (PSECURE_CHANNEL_HEADER)SendBuffer;
            SecureResponseLen = BuildSecureErrorResponse(
                SecureRequestHeader.Sequence,
                STEALTH_ERROR_INVALID_PARAM,
                SecureResponseHeader,
                SendBuffer + sizeof(SECURE_CHANNEL_HEADER));
            Status = SendExact(ClientSocket, SendBuffer, SecureResponseLen);
            break;
        }

        if (Request->DataLength > 0) {
            if (Request->DataLength > STEALTH_MAX_PAYLOAD ||
                PlaintextLength != (STEALTH_REQUEST_SIZE + Request->DataLength)) {
                SecureResponseHeader = (PSECURE_CHANNEL_HEADER)SendBuffer;
                SecureResponseLen = BuildSecureErrorResponse(
                    Request->Sequence,
                    STEALTH_ERROR_INVALID_PARAM,
                    SecureResponseHeader,
                    SendBuffer + sizeof(SECURE_CHANNEL_HEADER));
                Status = SendExact(ClientSocket, SendBuffer, SecureResponseLen);
                break;
            }

            RequestData = RecvBuffer + STEALTH_REQUEST_SIZE;
            RequestDataLen = Request->DataLength;
        } else if (PlaintextLength != STEALTH_REQUEST_SIZE) {
            SecureResponseHeader = (PSECURE_CHANNEL_HEADER)SendBuffer;
            SecureResponseLen = BuildSecureErrorResponse(
                Request->Sequence,
                STEALTH_ERROR_INVALID_PARAM,
                SecureResponseHeader,
                SendBuffer + sizeof(SECURE_CHANNEL_HEADER));
            Status = SendExact(ClientSocket, SendBuffer, SecureResponseLen);
            break;
        }

        Status = EnsureBufferCapacity(
            &SendBuffer,
            &SendBufferCapacity,
            sizeof(SECURE_CHANNEL_HEADER) + GetExpectedResponseCapacity(Request),
            'amrS');
        if (!NT_SUCCESS(Status)) break;

        SecureResponseHeader = (PSECURE_CHANNEL_HEADER)SendBuffer;
        Response = (PSTEALTH_RESPONSE)(SendBuffer + sizeof(SECURE_CHANNEL_HEADER));
        ResponseData = (PUCHAR)Response + STEALTH_RESPONSE_SIZE;
        ResponseLen = ProcessCommand(Request, RequestData, RequestDataLen, Response, ResponseData);
        ScEncryptMessage(SECURE_CHANNEL_TYPE_RESPONSE, Request->Sequence, (PUCHAR)Response, ResponseLen, SecureResponseHeader);

        Status = SendExact(ClientSocket, SendBuffer, sizeof(SECURE_CHANNEL_HEADER) + ResponseLen);
        if (!NT_SUCCESS(Status)) break;
    }

cleanup:
    if (RecvBuffer) ExFreePoolWithTag(RecvBuffer, 'amrR');
    if (SendBuffer) ExFreePoolWithTag(SendBuffer, 'amrS');
    WskCloseSocket(ClientSocket);
    TrackClientThreadStop();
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
        
        if (InterlockedCompareExchange(&g_ActiveClientThreads, 0, 0) >= MAX_CONNECTIONS) {
            WskCloseSocket(ClientSocket);
            continue;
        }

        TrackClientThreadStart();
        Status = CreateDetachedSystemThread(RmaClientThread, ClientSocket);
        if (!NT_SUCCESS(Status)) {
            TrackClientThreadStop();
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
    
    if (g_RmaRunning) return STATUS_ALREADY_INITIALIZED;
    
    Status = MemOps_Initialize();
    if (!NT_SUCCESS(Status)) return Status;
    
    KeInitializeEvent(&g_RmaShutdownEvent, NotificationEvent, FALSE);
    KeInitializeEvent(&g_ClientThreadsDrainedEvent, NotificationEvent, TRUE);
    InterlockedExchange(&g_ActiveClientThreads, 0);
    g_ActualTcpPort = GenerateRandomPort();
    
    // UDP 发现服务
    Status = WskCreateSocket(&g_CommManager, AF_INET, SOCK_DGRAM, IPPROTO_UDP, WSK_FLAG_DATAGRAM_SOCKET, &g_DiscoverySocket);
    if (NT_SUCCESS(Status)) {
        WskBuildSockAddr(&LocalAddr, INADDR_ANY, DISCOVERY_PORT);
        Status = WskBindDatagramSocket(g_DiscoverySocket, (PSOCKADDR)&LocalAddr);
        if (!NT_SUCCESS(Status)) {
            WskCloseSocket(g_DiscoverySocket);
            g_DiscoverySocket = NULL;
        }
    }
    
    // TCP 主服务
    Status = WskCreateSocket(&g_CommManager, AF_INET, SOCK_STREAM, IPPROTO_TCP, WSK_FLAG_LISTEN_SOCKET, &g_RmaListenSocket);
    if (!NT_SUCCESS(Status)) {
        CleanupServerResources(TRUE);
        return Status;
    }
    
    WskBuildSockAddr(&LocalAddr, INADDR_ANY, g_ActualTcpPort);
    Status = WskBindListenSocket(g_RmaListenSocket, (PSOCKADDR)&LocalAddr);
    if (!NT_SUCCESS(Status)) {
        CleanupServerResources(TRUE);
        return Status;
    }

    Status = WskListen(g_RmaListenSocket, SOMAXCONN);
    if (!NT_SUCCESS(Status)) {
        CleanupServerResources(TRUE);
        return Status;
    }
    
    g_RmaRunning = TRUE;
    // 启动发现线程
    if (g_DiscoverySocket) {
        Status = CreateReferencedSystemThread(DiscoveryThread, NULL, &g_DiscoveryThread);
        if (!NT_SUCCESS(Status)) {
            g_RmaRunning = FALSE;
            CleanupServerResources(FALSE);
            CleanupServerThreads();
            MemOps_Cleanup();
            return Status;
        }
    }

    // 启动主服务线程
    Status = CreateReferencedSystemThread(RmaServerThread, NULL, &g_RmaThread);
    if (!NT_SUCCESS(Status)) {
        g_RmaRunning = FALSE;
        CleanupServerResources(FALSE);
        CleanupServerThreads();
        MemOps_Cleanup();
        return Status;
    }
    
    LOG("[RMA] Started on port %d (discovery: UDP %d)", g_ActualTcpPort, DISCOVERY_PORT);
    return STATUS_SUCCESS;
}

// 停止服务器
VOID RmaServerStop(VOID)
{
    if (!g_RmaRunning) return;

    g_RmaRunning = FALSE;
    KeSetEvent(&g_RmaShutdownEvent, IO_NO_INCREMENT, FALSE);

    /* 先关闭 socket，确保阻塞中的 Accept/RecvFrom 能及时返回，避免卸载卡死。 */
    CleanupServerResources(FALSE);

    CleanupServerThreads();

    {
        LARGE_INTEGER clientDrainTimeout = { .QuadPart = -((LONGLONG)(RECV_TIMEOUT + 5000) * 10000LL) };
        NTSTATUS waitStatus = KeWaitForSingleObject(&g_ClientThreadsDrainedEvent, Executive, KernelMode, FALSE, &clientDrainTimeout);
        if (waitStatus == STATUS_TIMEOUT) {
            LOG("[RMA] Timed out waiting for client threads to drain");
        }
    }

    MemOps_Cleanup();
    LOG("[RMA] Stopped");
}

// 获取当前端口
USHORT RmaGetCurrentPort(VOID)
{
    return g_ActualTcpPort;
}
