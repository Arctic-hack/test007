// stealth_protocol.h : 通信协议定义

#pragma once

// 协议常量
#define STEALTH_MAGIC               0x5354454C
#define STEALTH_VERSION             0x01
#define STEALTH_MAX_PAYLOAD         (1024 * 1024 * 2)
#define STEALTH_MAX_CHUNK           4096

// UDP 发现
#define DISCOVERY_MAGIC             0x44495343
#define DISCOVERY_PORT              53

// 命令
#define CMD_PING                    0x00
#define CMD_GET_INFO                0x01
#define CMD_READ_PHYS               0x10
#define CMD_WRITE_PHYS              0x11
#define CMD_READ_PHYS_SCATTER       0x12
#define CMD_READ_VIRT               0x20
#define CMD_WRITE_VIRT              0x21
#define CMD_VIRT_TO_PHYS            0x22
#define CMD_ENUM_PROCESS            0x30
#define CMD_ENUM_MODULES            0x31
#define CMD_GET_PROCESS_INFO        0x32
#define CMD_GET_KERNEL_BASE         0x33

// 状态码
#define STEALTH_SUCCESS             0x00
#define STEALTH_ERROR_INVALID_CMD   0x01
#define STEALTH_ERROR_INVALID_PARAM 0x02
#define STEALTH_ERROR_ACCESS_DENIED 0x03
#define STEALTH_ERROR_NOT_FOUND     0x04
#define STEALTH_ERROR_INTERNAL      0x06

// 批量读取
#define MAX_MEMORY_RUNS             64
#define SCATTER_MAX_ENTRIES         256
#define SCATTER_PAGE_SIZE           0x1000

#pragma pack(push, 1)

// 发现包
typedef struct _DISCOVERY_PACKET {
    ULONG   Magic;
    ULONG   RandomValue;
    USHORT  TcpPort;
    UCHAR   Reserved[6];
} DISCOVERY_PACKET, *PDISCOVERY_PACKET;

// 请求头
typedef struct _STEALTH_REQUEST {
    ULONG     Magic;
    UCHAR     Version;
    UCHAR     Command;
    USHORT    Flags;
    ULONG     Sequence;
    ULONG     ProcessId;
    ULONGLONG Address;
    ULONG     Size;
    ULONG     DataLength;
} STEALTH_REQUEST, *PSTEALTH_REQUEST;

// 响应头
typedef struct _STEALTH_RESPONSE {
    ULONG   Magic;
    UCHAR   Version;
    UCHAR   Status;
    USHORT  Flags;
    ULONG   Sequence;
    ULONG   Reserved;
    ULONG   DataLength;
} STEALTH_RESPONSE, *PSTEALTH_RESPONSE;

// 内存范围
typedef struct _STEALTH_MEMORY_RUN {
    ULONGLONG Start;
    ULONGLONG Length;
} STEALTH_MEMORY_RUN, *PSTEALTH_MEMORY_RUN;

// 系统信息
typedef struct _STEALTH_SYSTEM_INFO {
    ULONGLONG DirectoryTableBase;
    ULONGLONG NtBuildNumber;
    ULONGLONG KernelBase;
    ULONGLONG KdDebuggerDataBlock;
    ULONGLONG PfnDataBase;
    ULONGLONG PsLoadedModuleList;
    ULONGLONG PsActiveProcessHead;
    ULONGLONG NtBuildNumberAddr;
    ULONG     NumberOfRuns;
    ULONG     Reserved;
    STEALTH_MEMORY_RUN Run[MAX_MEMORY_RUNS];
} STEALTH_SYSTEM_INFO, *PSTEALTH_SYSTEM_INFO;

// 进程信息
typedef struct _STEALTH_PROCESS_INFO {
    ULONG     ProcessId;
    ULONG     ParentProcessId;
    ULONGLONG EProcess;
    ULONGLONG DirectoryTableBase;
    ULONGLONG Peb;
    ULONGLONG ImageBase;
    ULONGLONG Reserved;
    CHAR      ImageName[16];
} STEALTH_PROCESS_INFO, *PSTEALTH_PROCESS_INFO;

// 模块信息
typedef struct _STEALTH_MODULE_INFO {
    ULONGLONG ImageBase;
    ULONG     ImageSize;
    ULONG     Reserved;
    CHAR      ModuleName[64];
} STEALTH_MODULE_INFO, *PSTEALTH_MODULE_INFO;

// 分散读取请求
typedef struct _STEALTH_SCATTER_REQ {
    ULONGLONG Address;
    ULONG     Size;
    ULONG     Reserved;
} STEALTH_SCATTER_REQ, *PSTEALTH_SCATTER_REQ;

// 分散读取响应
typedef struct _STEALTH_SCATTER_RSP {
    ULONG Status;
    ULONG Size;
} STEALTH_SCATTER_RSP, *PSTEALTH_SCATTER_RSP;

#pragma pack(pop)

#define STEALTH_REQUEST_SIZE        sizeof(STEALTH_REQUEST)
#define STEALTH_RESPONSE_SIZE       sizeof(STEALTH_RESPONSE)
#define STEALTH_REQUEST_DATA(req)   ((PUCHAR)(req) + STEALTH_REQUEST_SIZE)
#define STEALTH_RESPONSE_DATA(rsp)  ((PUCHAR)(rsp) + STEALTH_RESPONSE_SIZE)

#define IS_VALID_STEALTH_REQUEST(req, len) \
    ((len) >= STEALTH_REQUEST_SIZE && \
     (req)->Magic == STEALTH_MAGIC && \
     (req)->Version == STEALTH_VERSION)
