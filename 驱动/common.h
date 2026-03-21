// common.h : 公共定义

#pragma once

#include <ntifs.h>
#include <wsk.h>
#include <ntstrsafe.h>

// 内核 API
NTSYSAPI NTSTATUS NTAPI ZwClose(HANDLE Handle);
extern POBJECT_TYPE *PsThreadType;

// 配置常量
#define DRIVER_TAG          'kCom'
#define MAX_PACKET_SIZE     0x10000
#define MAX_CONNECTIONS     16
#define HEARTBEAT_INTERVAL  30000
#define RECV_TIMEOUT        60000
#define DEFAULT_PORT        443
#define ENCRYPTION_KEY      0xDEADBEEF
#define MAGIC_HEADER        0x89504E47

// 日志
#ifdef DBG
#define LOG(fmt, ...) DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "[WSKRMA] " fmt "\n", ##__VA_ARGS__)
#else
#define LOG(fmt, ...)
#endif

// 内存分配
#pragma warning(disable: 4996)
#define ALLOC_MEM(size) ExAllocatePoolWithTag(NonPagedPool, size, DRIVER_TAG)
#define FREE_MEM(ptr)   if(ptr) { ExFreePoolWithTag(ptr, DRIVER_TAG); ptr = NULL; }

// 消息类型
typedef enum _MSG_TYPE {
    MSG_HEARTBEAT       = 0x01,
    MSG_HANDSHAKE       = 0x02,
    MSG_HANDSHAKE_ACK   = 0x03,
    MSG_DATA            = 0x10,
    MSG_DATA_ACK        = 0x11,
    MSG_COMMAND         = 0x20,
    MSG_COMMAND_RESULT  = 0x21,
    MSG_DISCONNECT      = 0xFF
} MSG_TYPE;

// 包头
#pragma pack(push, 1)
typedef struct _PACKET_HEADER {
    UINT32 Magic;
    UINT16 Version;
    UINT8  Type;
    UINT8  Flags;
    UINT32 Sequence;
    UINT32 DataLength;
    UINT32 Checksum;
} PACKET_HEADER, *PPACKET_HEADER;
#pragma pack(pop)

#define PACKET_HEADER_SIZE sizeof(PACKET_HEADER)

// 连接状态
typedef enum _CONN_STATE {
    CONN_STATE_DISCONNECTED = 0,
    CONN_STATE_CONNECTING,
    CONN_STATE_HANDSHAKING,
    CONN_STATE_ESTABLISHED,
    CONN_STATE_CLOSING
} CONN_STATE;

// 连接上下文
typedef struct _CONNECTION_CONTEXT {
    PWSK_SOCKET     Socket;
    CONN_STATE      State;
    UINT32          RemoteIP;
    UINT16          RemotePort;
    UINT32          LocalSequence;
    UINT32          RemoteSequence;
    UINT32          EncryptionKey;
    KEVENT          SendEvent;
    KEVENT          RecvEvent;
    KSPIN_LOCK      Lock;
    PVOID           UserContext;
    LARGE_INTEGER   LastActivity;
} CONNECTION_CONTEXT, *PCONNECTION_CONTEXT;

// 回调函数
typedef NTSTATUS (*PFN_ON_CONNECT)(PCONNECTION_CONTEXT Context);
typedef NTSTATUS (*PFN_ON_DISCONNECT)(PCONNECTION_CONTEXT Context);
typedef NTSTATUS (*PFN_ON_DATA)(PCONNECTION_CONTEXT Context, PVOID Data, ULONG Length, MSG_TYPE Type);

// 通讯管理器
typedef struct _COMM_MANAGER {
    BOOLEAN             Initialized;
    BOOLEAN             IsServer;
    PWSK_SOCKET         ListenSocket;
    CONNECTION_CONTEXT  Connections[MAX_CONNECTIONS];
    LONG                ConnectionCount;
    KSPIN_LOCK          Lock;
    KEVENT              ShutdownEvent;
    PETHREAD            WorkerThread;
    PETHREAD            HeartbeatThread;
    PFN_ON_CONNECT      OnConnect;
    PFN_ON_DISCONNECT   OnDisconnect;
    PFN_ON_DATA         OnData;
    WSK_REGISTRATION    WskRegistration;
    WSK_PROVIDER_NPI    WskProviderNpi;
    WSK_CLIENT_DISPATCH WskClientDispatch;
    BOOLEAN             WskReady;
} COMM_MANAGER, *PCOMM_MANAGER;

extern COMM_MANAGER g_CommManager;
