// wsk_utils.c : WSK 网络接口实现
#include "wsk_utils.h"

// 完成例程
static IO_COMPLETION_ROUTINE WskSimpleCompletionRoutine;
static NTSTATUS WskSimpleCompletionRoutine(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Irp);
    KeSetEvent((PKEVENT)Context, IO_NO_INCREMENT, FALSE);
    return STATUS_MORE_PROCESSING_REQUIRED;
}

// WSK 客户端调度表
static WSK_CLIENT_DISPATCH g_WskClientDispatch = { MAKE_WSK_VERSION(1, 0), 0, NULL };

// 初始化 WSK
NTSTATUS WskInitialize(PCOMM_MANAGER Manager)
{
    NTSTATUS Status;
    WSK_CLIENT_NPI WskClientNpi;
    
    Manager->WskClientDispatch = g_WskClientDispatch;
    WskClientNpi.ClientContext = NULL;
    WskClientNpi.Dispatch = &Manager->WskClientDispatch;
    
    Status = WskRegister(&WskClientNpi, &Manager->WskRegistration);
    if (!NT_SUCCESS(Status)) {
        LOG("WskRegister failed: 0x%X", Status);
        return Status;
    }
    
    Status = WskCaptureProviderNPI(&Manager->WskRegistration, WSK_INFINITE_WAIT, &Manager->WskProviderNpi);
    if (!NT_SUCCESS(Status)) {
        LOG("WskCaptureProviderNPI failed: 0x%X", Status);
        WskDeregister(&Manager->WskRegistration);
        return Status;
    }
    
    Manager->WskReady = TRUE;
    LOG("WSK initialized successfully");
    return STATUS_SUCCESS;
}

// 清理 WSK
VOID WskCleanup(PCOMM_MANAGER Manager)
{
    if (Manager->WskReady) {
        WskReleaseProviderNPI(&Manager->WskRegistration);
        WskDeregister(&Manager->WskRegistration);
        Manager->WskReady = FALSE;
        LOG("WSK cleaned up");
    }
}

// 创建 Socket
NTSTATUS WskCreateSocket(PCOMM_MANAGER Manager, ADDRESS_FAMILY AddressFamily,
    USHORT SocketType, ULONG Protocol, ULONG Flags, PWSK_SOCKET* Socket)
{
    NTSTATUS Status;
    KEVENT Event;
    PIRP Irp;
    
    if (!Manager->WskReady) return STATUS_DEVICE_NOT_READY;
    
    KeInitializeEvent(&Event, NotificationEvent, FALSE);
    Irp = IoAllocateIrp(1, FALSE);
    if (!Irp) return STATUS_INSUFFICIENT_RESOURCES;
    
    IoSetCompletionRoutine(Irp, WskSimpleCompletionRoutine, &Event, TRUE, TRUE, TRUE);
    
    Status = Manager->WskProviderNpi.Dispatch->WskSocket(
        Manager->WskProviderNpi.Client, AddressFamily, SocketType, Protocol,
        Flags, NULL, NULL, NULL, NULL, NULL, Irp);
    
    if (Status == STATUS_PENDING) {
        KeWaitForSingleObject(&Event, Executive, KernelMode, FALSE, NULL);
        Status = Irp->IoStatus.Status;
    }
    
    if (NT_SUCCESS(Status)) {
        *Socket = (PWSK_SOCKET)Irp->IoStatus.Information;
        LOG("Socket created: %p", *Socket);
    }
    
    IoFreeIrp(Irp);
    return Status;
}

// 关闭 Socket
NTSTATUS WskCloseSocket(PWSK_SOCKET Socket)
{
    NTSTATUS Status;
    KEVENT Event;
    PIRP Irp;
    
    if (!Socket) return STATUS_INVALID_PARAMETER;
    
    KeInitializeEvent(&Event, NotificationEvent, FALSE);
    Irp = IoAllocateIrp(1, FALSE);
    if (!Irp) return STATUS_INSUFFICIENT_RESOURCES;
    
    IoSetCompletionRoutine(Irp, WskSimpleCompletionRoutine, &Event, TRUE, TRUE, TRUE);
    
    PWSK_PROVIDER_BASIC_DISPATCH Dispatch = (PWSK_PROVIDER_BASIC_DISPATCH)Socket->Dispatch;
    Status = Dispatch->WskCloseSocket(Socket, Irp);
    
    if (Status == STATUS_PENDING) {
        KeWaitForSingleObject(&Event, Executive, KernelMode, FALSE, NULL);
        Status = Irp->IoStatus.Status;
    }
    
    IoFreeIrp(Irp);
    LOG("Socket closed");
    return Status;
}

// 绑定 Socket
typedef enum _WSK_BIND_KIND {
    WskBindKindListen = 0,
    WskBindKindDatagram
} WSK_BIND_KIND;

static NTSTATUS WskBindSocketInternal(PWSK_SOCKET Socket, PSOCKADDR LocalAddress, WSK_BIND_KIND BindKind)
{
    NTSTATUS Status;
    KEVENT Event;
    PIRP Irp;

    if (!Socket || !LocalAddress) return STATUS_INVALID_PARAMETER;

    KeInitializeEvent(&Event, NotificationEvent, FALSE);
    Irp = IoAllocateIrp(1, FALSE);
    if (!Irp) return STATUS_INSUFFICIENT_RESOURCES;

    IoSetCompletionRoutine(Irp, WskSimpleCompletionRoutine, &Event, TRUE, TRUE, TRUE);

    if (BindKind == WskBindKindDatagram) {
        PWSK_PROVIDER_DATAGRAM_DISPATCH Dispatch = (PWSK_PROVIDER_DATAGRAM_DISPATCH)Socket->Dispatch;
        Status = Dispatch->WskBind(Socket, LocalAddress, 0, Irp);
    } else {
        PWSK_PROVIDER_LISTEN_DISPATCH Dispatch = (PWSK_PROVIDER_LISTEN_DISPATCH)Socket->Dispatch;
        Status = Dispatch->WskBind(Socket, LocalAddress, 0, Irp);
    }

    if (Status == STATUS_PENDING) {
        KeWaitForSingleObject(&Event, Executive, KernelMode, FALSE, NULL);
        Status = Irp->IoStatus.Status;
    }

    if (NT_SUCCESS(Status)) {
        PSOCKADDR_IN Addr = (PSOCKADDR_IN)LocalAddress;
        LOG("Socket bound to port %d", RtlUshortByteSwap(Addr->sin_port));
    }

    IoFreeIrp(Irp);
    return Status;
}

NTSTATUS WskBindListenSocket(PWSK_SOCKET Socket, PSOCKADDR LocalAddress)
{
    return WskBindSocketInternal(Socket, LocalAddress, WskBindKindListen);
}

NTSTATUS WskBindDatagramSocket(PWSK_SOCKET Socket, PSOCKADDR LocalAddress)
{
    return WskBindSocketInternal(Socket, LocalAddress, WskBindKindDatagram);
}

// 监听
NTSTATUS WskListen(PWSK_SOCKET Socket, ULONG Backlog)
{
    NTSTATUS Status;
    KEVENT Event;
    PIRP Irp;

    if (!Socket) return STATUS_INVALID_PARAMETER;

    KeInitializeEvent(&Event, NotificationEvent, FALSE);
    Irp = IoAllocateIrp(1, FALSE);
    if (!Irp) return STATUS_INSUFFICIENT_RESOURCES;

    IoSetCompletionRoutine(Irp, WskSimpleCompletionRoutine, &Event, TRUE, TRUE, TRUE);

    {
        PWSK_PROVIDER_LISTEN_DISPATCH Dispatch = (PWSK_PROVIDER_LISTEN_DISPATCH)Socket->Dispatch;
        Status = Dispatch->WskListen(Socket, Backlog, Irp);
    }

    if (Status == STATUS_PENDING) {
        KeWaitForSingleObject(&Event, Executive, KernelMode, FALSE, NULL);
        Status = Irp->IoStatus.Status;
    }

    IoFreeIrp(Irp);
    return Status;
}

// 接受连接
NTSTATUS WskAccept(PWSK_SOCKET ListenSocket, PWSK_SOCKET* AcceptSocket,
    PSOCKADDR LocalAddress, PSOCKADDR RemoteAddress)
{
    NTSTATUS Status;
    KEVENT Event;
    PIRP Irp;
    
    KeInitializeEvent(&Event, NotificationEvent, FALSE);
    Irp = IoAllocateIrp(1, FALSE);
    if (!Irp) return STATUS_INSUFFICIENT_RESOURCES;
    
    IoSetCompletionRoutine(Irp, WskSimpleCompletionRoutine, &Event, TRUE, TRUE, TRUE);
    
    PWSK_PROVIDER_LISTEN_DISPATCH Dispatch = (PWSK_PROVIDER_LISTEN_DISPATCH)ListenSocket->Dispatch;
    Status = Dispatch->WskAccept(ListenSocket, 0, NULL, NULL, LocalAddress, RemoteAddress, Irp);
    
    if (Status == STATUS_PENDING) {
        KeWaitForSingleObject(&Event, Executive, KernelMode, FALSE, NULL);
        Status = Irp->IoStatus.Status;
    }
    
    if (NT_SUCCESS(Status)) {
        *AcceptSocket = (PWSK_SOCKET)Irp->IoStatus.Information;
        LOG("Connection accepted: %p", *AcceptSocket);
    }
    
    IoFreeIrp(Irp);
    return Status;
}

// 连接
NTSTATUS WskConnect(PWSK_SOCKET Socket, PSOCKADDR RemoteAddress)
{
    NTSTATUS Status;
    KEVENT Event;
    PIRP Irp;
    
    KeInitializeEvent(&Event, NotificationEvent, FALSE);
    Irp = IoAllocateIrp(1, FALSE);
    if (!Irp) return STATUS_INSUFFICIENT_RESOURCES;
    
    IoSetCompletionRoutine(Irp, WskSimpleCompletionRoutine, &Event, TRUE, TRUE, TRUE);
    
    PWSK_PROVIDER_CONNECTION_DISPATCH Dispatch = (PWSK_PROVIDER_CONNECTION_DISPATCH)Socket->Dispatch;
    Status = Dispatch->WskConnect(Socket, RemoteAddress, 0, Irp);
    
    if (Status == STATUS_PENDING) {
        LARGE_INTEGER Timeout = { .QuadPart = -10LL * 10000000LL };  // 10秒
        Status = KeWaitForSingleObject(&Event, Executive, KernelMode, FALSE, &Timeout);
        
        if (Status == STATUS_TIMEOUT) {
            IoCancelIrp(Irp);
            KeWaitForSingleObject(&Event, Executive, KernelMode, FALSE, NULL);
            IoFreeIrp(Irp);
            return STATUS_TIMEOUT;
        }
        Status = Irp->IoStatus.Status;
    }
    
    if (NT_SUCCESS(Status)) {
        PSOCKADDR_IN Addr = (PSOCKADDR_IN)RemoteAddress;
        LOG("Connected to %d.%d.%d.%d:%d",
            Addr->sin_addr.S_un.S_un_b.s_b1, Addr->sin_addr.S_un.S_un_b.s_b2,
            Addr->sin_addr.S_un.S_un_b.s_b3, Addr->sin_addr.S_un.S_un_b.s_b4,
            RtlUshortByteSwap(Addr->sin_port));
    }
    
    IoFreeIrp(Irp);
    return Status;
}

// TCP 发送
NTSTATUS WskSend(PWSK_SOCKET Socket, PVOID Buffer, ULONG Length, ULONG Flags, PULONG BytesSent)
{
    NTSTATUS Status;
    KEVENT Event;
    PIRP Irp;
    WSK_BUF WskBuf;
    PMDL Mdl;
    
    if (!Socket || !Buffer || Length == 0) return STATUS_INVALID_PARAMETER;
    
    Mdl = IoAllocateMdl(Buffer, Length, FALSE, FALSE, NULL);
    if (!Mdl) return STATUS_INSUFFICIENT_RESOURCES;
    
    __try {
        MmProbeAndLockPages(Mdl, KernelMode, IoReadAccess);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        IoFreeMdl(Mdl);
        return STATUS_ACCESS_VIOLATION;
    }
    
    WskBuf.Mdl = Mdl;
    WskBuf.Offset = 0;
    WskBuf.Length = Length;
    
    KeInitializeEvent(&Event, NotificationEvent, FALSE);
    Irp = IoAllocateIrp(1, FALSE);
    if (!Irp) {
        MmUnlockPages(Mdl);
        IoFreeMdl(Mdl);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    
    IoSetCompletionRoutine(Irp, WskSimpleCompletionRoutine, &Event, TRUE, TRUE, TRUE);
    
    PWSK_PROVIDER_CONNECTION_DISPATCH Dispatch = (PWSK_PROVIDER_CONNECTION_DISPATCH)Socket->Dispatch;
    Status = Dispatch->WskSend(Socket, &WskBuf, Flags, Irp);
    
    if (Status == STATUS_PENDING) {
        KeWaitForSingleObject(&Event, Executive, KernelMode, FALSE, NULL);
        Status = Irp->IoStatus.Status;
    }
    
    if (NT_SUCCESS(Status) && BytesSent) *BytesSent = (ULONG)Irp->IoStatus.Information;
    
    IoFreeIrp(Irp);
    MmUnlockPages(Mdl);
    IoFreeMdl(Mdl);
    return Status;
}

// TCP 接收
NTSTATUS WskReceive(PWSK_SOCKET Socket, PVOID Buffer, ULONG Length, ULONG Flags, PULONG BytesReceived)
{
    NTSTATUS Status;
    KEVENT Event;
    PIRP Irp;
    WSK_BUF WskBuf;
    PMDL Mdl;
    
    if (!Socket || !Buffer || Length == 0) return STATUS_INVALID_PARAMETER;
    
    Mdl = IoAllocateMdl(Buffer, Length, FALSE, FALSE, NULL);
    if (!Mdl) return STATUS_INSUFFICIENT_RESOURCES;
    
    __try {
        MmProbeAndLockPages(Mdl, KernelMode, IoWriteAccess);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        IoFreeMdl(Mdl);
        return STATUS_ACCESS_VIOLATION;
    }
    
    WskBuf.Mdl = Mdl;
    WskBuf.Offset = 0;
    WskBuf.Length = Length;
    
    KeInitializeEvent(&Event, NotificationEvent, FALSE);
    Irp = IoAllocateIrp(1, FALSE);
    if (!Irp) {
        MmUnlockPages(Mdl);
        IoFreeMdl(Mdl);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    
    IoSetCompletionRoutine(Irp, WskSimpleCompletionRoutine, &Event, TRUE, TRUE, TRUE);
    
    PWSK_PROVIDER_CONNECTION_DISPATCH Dispatch = (PWSK_PROVIDER_CONNECTION_DISPATCH)Socket->Dispatch;
    Status = Dispatch->WskReceive(Socket, &WskBuf, Flags, Irp);
    
    if (Status == STATUS_PENDING) {
        LARGE_INTEGER Timeout = { .QuadPart = -((LONGLONG)RECV_TIMEOUT * 10000LL) };
        Status = KeWaitForSingleObject(&Event, Executive, KernelMode, FALSE, &Timeout);
        
        if (Status == STATUS_TIMEOUT) {
            IoCancelIrp(Irp);
            KeWaitForSingleObject(&Event, Executive, KernelMode, FALSE, NULL);
            IoFreeIrp(Irp);
            MmUnlockPages(Mdl);
            IoFreeMdl(Mdl);
            if (BytesReceived) *BytesReceived = 0;
            return STATUS_TIMEOUT;
        }
        Status = Irp->IoStatus.Status;
    }
    
    if (NT_SUCCESS(Status) && BytesReceived) *BytesReceived = (ULONG)Irp->IoStatus.Information;
    
    IoFreeIrp(Irp);
    MmUnlockPages(Mdl);
    IoFreeMdl(Mdl);
    return Status;
}

// 设置 Socket 选项
NTSTATUS WskSetSocketOption(PWSK_SOCKET Socket, ULONG Level, ULONG OptionName,
    PVOID OptionValue, ULONG OptionLength)
{
    NTSTATUS Status;
    KEVENT Event;
    PIRP Irp;
    
    KeInitializeEvent(&Event, NotificationEvent, FALSE);
    Irp = IoAllocateIrp(1, FALSE);
    if (!Irp) return STATUS_INSUFFICIENT_RESOURCES;
    
    IoSetCompletionRoutine(Irp, WskSimpleCompletionRoutine, &Event, TRUE, TRUE, TRUE);
    
    PWSK_PROVIDER_BASIC_DISPATCH Dispatch = (PWSK_PROVIDER_BASIC_DISPATCH)Socket->Dispatch;
    Status = Dispatch->WskControlSocket(Socket, WskSetOption, OptionName, Level,
        OptionLength, OptionValue, 0, NULL, NULL, Irp);
    
    if (Status == STATUS_PENDING) {
        KeWaitForSingleObject(&Event, Executive, KernelMode, FALSE, NULL);
        Status = Irp->IoStatus.Status;
    }
    
    IoFreeIrp(Irp);
    return Status;
}

// 构建 Socket 地址
VOID WskBuildSockAddr(PSOCKADDR_IN SockAddr, UINT32 IpAddress, USHORT Port)
{
    RtlZeroMemory(SockAddr, sizeof(SOCKADDR_IN));
    SockAddr->sin_family = AF_INET;
    SockAddr->sin_port = RtlUshortByteSwap(Port);
    SockAddr->sin_addr.S_un.S_addr = IpAddress;
}

// IP 字符串转地址
UINT32 WskIpStringToAddress(PCSTR IpString)
{
    UINT32 Result = 0, Octet = 0, Shift = 0;
    
    while (*IpString) {
        if (*IpString >= '0' && *IpString <= '9') {
            Octet = Octet * 10 + (*IpString - '0');
        } else if (*IpString == '.') {
            Result |= (Octet << Shift);
            Shift += 8;
            Octet = 0;
        }
        IpString++;
    }
    
    Result |= (Octet << Shift);
    return Result;
}

// UDP 发送
NTSTATUS WskSendTo(PWSK_SOCKET Socket, PVOID Buffer, ULONG Length, ULONG Flags,
    PSOCKADDR RemoteAddress, PULONG BytesSent)
{
    NTSTATUS Status;
    KEVENT Event;
    PIRP Irp;
    WSK_BUF WskBuf;
    PMDL Mdl;
    
    if (!Socket || !Buffer || Length == 0) return STATUS_INVALID_PARAMETER;
    
    Mdl = IoAllocateMdl(Buffer, Length, FALSE, FALSE, NULL);
    if (!Mdl) return STATUS_INSUFFICIENT_RESOURCES;
    
    __try {
        MmProbeAndLockPages(Mdl, KernelMode, IoReadAccess);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        IoFreeMdl(Mdl);
        return STATUS_ACCESS_VIOLATION;
    }
    
    WskBuf.Mdl = Mdl;
    WskBuf.Offset = 0;
    WskBuf.Length = Length;
    
    KeInitializeEvent(&Event, NotificationEvent, FALSE);
    Irp = IoAllocateIrp(1, FALSE);
    if (!Irp) {
        MmUnlockPages(Mdl);
        IoFreeMdl(Mdl);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    
    IoSetCompletionRoutine(Irp, WskSimpleCompletionRoutine, &Event, TRUE, TRUE, TRUE);
    
    PWSK_PROVIDER_DATAGRAM_DISPATCH Dispatch = (PWSK_PROVIDER_DATAGRAM_DISPATCH)Socket->Dispatch;
    Status = Dispatch->WskSendTo(Socket, &WskBuf, Flags, RemoteAddress, 0, NULL, Irp);
    
    if (Status == STATUS_PENDING) {
        KeWaitForSingleObject(&Event, Executive, KernelMode, FALSE, NULL);
        Status = Irp->IoStatus.Status;
    }
    
    if (NT_SUCCESS(Status) && BytesSent) *BytesSent = (ULONG)Irp->IoStatus.Information;
    
    IoFreeIrp(Irp);
    MmUnlockPages(Mdl);
    IoFreeMdl(Mdl);
    return Status;
}

// UDP 接收
NTSTATUS WskReceiveFrom(PWSK_SOCKET Socket, PVOID Buffer, ULONG Length, ULONG Flags,
    PSOCKADDR RemoteAddress, PULONG BytesReceived)
{
    NTSTATUS Status;
    KEVENT Event;
    PIRP Irp;
    WSK_BUF WskBuf;
    PMDL Mdl;
    ULONG ControlLength = 0, ControlFlags = 0;
    
    if (!Socket || !Buffer || Length == 0) return STATUS_INVALID_PARAMETER;
    
    Mdl = IoAllocateMdl(Buffer, Length, FALSE, FALSE, NULL);
    if (!Mdl) return STATUS_INSUFFICIENT_RESOURCES;
    
    __try {
        MmProbeAndLockPages(Mdl, KernelMode, IoWriteAccess);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        IoFreeMdl(Mdl);
        return STATUS_ACCESS_VIOLATION;
    }
    
    WskBuf.Mdl = Mdl;
    WskBuf.Offset = 0;
    WskBuf.Length = Length;
    
    KeInitializeEvent(&Event, NotificationEvent, FALSE);
    Irp = IoAllocateIrp(1, FALSE);
    if (!Irp) {
        MmUnlockPages(Mdl);
        IoFreeMdl(Mdl);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    
    IoSetCompletionRoutine(Irp, WskSimpleCompletionRoutine, &Event, TRUE, TRUE, TRUE);
    
    PWSK_PROVIDER_DATAGRAM_DISPATCH Dispatch = (PWSK_PROVIDER_DATAGRAM_DISPATCH)Socket->Dispatch;
    Status = Dispatch->WskReceiveFrom(Socket, &WskBuf, Flags, RemoteAddress,
        &ControlLength, NULL, &ControlFlags, Irp);
    
    if (Status == STATUS_PENDING) {
        LARGE_INTEGER Timeout = { .QuadPart = -10000000LL };  // 1秒超时
        Status = KeWaitForSingleObject(&Event, Executive, KernelMode, FALSE, &Timeout);
        
        if (Status == STATUS_TIMEOUT) {
            IoCancelIrp(Irp);
            KeWaitForSingleObject(&Event, Executive, KernelMode, FALSE, NULL);
            IoFreeIrp(Irp);
            MmUnlockPages(Mdl);
            IoFreeMdl(Mdl);
            if (BytesReceived) *BytesReceived = 0;
            return STATUS_TIMEOUT;
        }
        Status = Irp->IoStatus.Status;
    }
    
    if (NT_SUCCESS(Status) && BytesReceived) *BytesReceived = (ULONG)Irp->IoStatus.Information;
    
    IoFreeIrp(Irp);
    MmUnlockPages(Mdl);
    IoFreeMdl(Mdl);
    return Status;
}
