// wsk_utils.h : WSK 网络接口封装
#pragma once

#include "common.h"

// 初始化/清理
NTSTATUS WskInitialize(PCOMM_MANAGER Manager);
VOID WskCleanup(PCOMM_MANAGER Manager);

// Socket 基础操作
NTSTATUS WskCreateSocket(PCOMM_MANAGER Manager, ADDRESS_FAMILY AddressFamily,
    USHORT SocketType, ULONG Protocol, ULONG Flags, PWSK_SOCKET* Socket);
NTSTATUS WskCloseSocket(PWSK_SOCKET Socket);

// Socket 绑定/监听
NTSTATUS WskBindListenSocket(PWSK_SOCKET Socket, PSOCKADDR LocalAddress);
NTSTATUS WskBindDatagramSocket(PWSK_SOCKET Socket, PSOCKADDR LocalAddress);
NTSTATUS WskListen(PWSK_SOCKET Socket, ULONG Backlog);
NTSTATUS WskAccept(PWSK_SOCKET ListenSocket, PWSK_SOCKET* AcceptSocket,
    PSOCKADDR LocalAddress, PSOCKADDR RemoteAddress);

// TCP 客户端
NTSTATUS WskConnect(PWSK_SOCKET Socket, PSOCKADDR RemoteAddress);

// TCP 数据传输
NTSTATUS WskSend(PWSK_SOCKET Socket, PVOID Buffer, ULONG Length,
    ULONG Flags, PULONG BytesSent);
NTSTATUS WskReceive(PWSK_SOCKET Socket, PVOID Buffer, ULONG Length,
    ULONG Flags, PULONG BytesReceived);

// UDP 数据传输
NTSTATUS WskSendTo(PWSK_SOCKET Socket, PVOID Buffer, ULONG Length,
    ULONG Flags, PSOCKADDR RemoteAddress, PULONG BytesSent);
NTSTATUS WskReceiveFrom(PWSK_SOCKET Socket, PVOID Buffer, ULONG Length,
    ULONG Flags, PSOCKADDR RemoteAddress, PULONG BytesReceived);

// 工具函数
NTSTATUS WskSetSocketOption(PWSK_SOCKET Socket, ULONG Level,
    ULONG OptionName, PVOID OptionValue, ULONG OptionLength);
VOID WskBuildSockAddr(PSOCKADDR_IN SockAddr, UINT32 IpAddress, USHORT Port);
UINT32 WskIpStringToAddress(PCSTR IpString);
