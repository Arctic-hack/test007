// device_rma.c : 远程内存访问设备

#ifdef _WIN32

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")

#include "leechcore_device.h"

// 协议常量
#define RMA_DISCOVERY_PORT      53
#define RMA_DISCOVERY_MAGIC     0x444E5331
#define RMA_STEALTH_MAGIC       0x5354454C

// 命令
#define CMD_PING                0x00
#define CMD_GET_INFO            0x01
#define CMD_READ_PHYS           0x10
#define CMD_WRITE_PHYS          0x11
#define CMD_READ_PHYS_SCATTER   0x12

// 缓冲区大小
#define SCATTER_MAX_ENTRIES     256
#define SCATTER_PAGE_SIZE       0x1000
#define RMA_SEND_BUF_SIZE       (2 * 1024 * 1024)
#define RMA_RECV_BUF_SIZE       (2 * 1024 * 1024)
#define MAX_MEMORY_RUNS         64

#pragma pack(push, 1)

typedef struct {
    DWORD Magic;
    DWORD Nonce;
} RMA_DISCOVERY_REQ;

typedef struct {
    DWORD Magic;
    DWORD Nonce;
    WORD  TcpPort;
    WORD  Reserved;
} RMA_DISCOVERY_RSP;

typedef struct {
    DWORD Magic;
    BYTE  Version;
    BYTE  Command;
    WORD  Flags;
    DWORD Sequence;
    DWORD ProcessId;
    QWORD Address;
    DWORD Size;
    DWORD DataLength;
} RMA_REQUEST;

typedef struct {
    DWORD Magic;
    BYTE  Version;
    BYTE  Status;
    WORD  Flags;
    DWORD Sequence;
    DWORD Reserved;
    DWORD DataLength;
} RMA_RESPONSE;

typedef struct {
    QWORD Address;
    DWORD Size;
    DWORD Reserved;
} RMA_SCATTER_REQ;

typedef struct {
    DWORD Status;
    DWORD Size;
} RMA_SCATTER_RSP;

typedef struct {
    QWORD Start;
    QWORD Length;
} RMA_MEMORY_RUN;

typedef struct {
    QWORD DirectoryTableBase;
    QWORD NtBuildNumber;
    QWORD KernelBase;
    QWORD KdDebuggerDataBlock;
    QWORD PfnDataBase;
    QWORD PsLoadedModuleList;
    QWORD PsActiveProcessHead;
    QWORD NtBuildNumberAddr;
    DWORD NumberOfRuns;
    DWORD Reserved;
    RMA_MEMORY_RUN Run[MAX_MEMORY_RUNS];
} RMA_SYSINFO;

#pragma pack(pop)

typedef struct {
    SOCKET      sock;
    CHAR        szIP[MAX_PATH];
    WORD        wPort;
    DWORD       dwSeq;
    QWORD       paMax;
    RMA_SYSINFO sysInfo;
    BOOL        fSysInfoValid;
} RMA_CTX, *PRMA_CTX;

// 静态缓冲区
static BYTE g_SendBuf[sizeof(RMA_REQUEST) + SCATTER_MAX_ENTRIES * sizeof(RMA_SCATTER_REQ)];
static BYTE g_RecvBuf[RMA_RECV_BUF_SIZE];

// 从 rma.ini 读取 IP
static BOOL RmaLoadIni(PRMA_CTX ctx) {
    CHAR szPath[MAX_PATH], szDir[MAX_PATH];
    GetModuleFileNameA(NULL, szDir, MAX_PATH);
    CHAR *p = strrchr(szDir, '\\');
    if (p) *p = 0;
    sprintf_s(szPath, MAX_PATH, "%s\\rma.ini", szDir);
    GetPrivateProfileStringA("target", "ip", "", ctx->szIP, MAX_PATH, szPath);
    return ctx->szIP[0] != 0;
}

// UDP 端口发现
static WORD RmaDiscover(PRMA_CTX ctx) {
    SOCKET s;
    struct sockaddr_in addr;
    RMA_DISCOVERY_REQ req = {0};
    RMA_DISCOVERY_RSP rsp = {0};
    int len, ret;
    
    s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return 0;
    
    DWORD timeout = 3000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));
    
    addr.sin_family = AF_INET;
    addr.sin_port = htons(RMA_DISCOVERY_PORT);
    if (inet_pton(AF_INET, ctx->szIP, &addr.sin_addr) != 1) {
        closesocket(s);
        return 0;
    }
    
    req.Magic = RMA_DISCOVERY_MAGIC;
    req.Nonce = GetTickCount();
    
    ret = sendto(s, (char*)&req, sizeof(req), 0, (struct sockaddr*)&addr, sizeof(addr));
    if (ret != sizeof(req)) { closesocket(s); return 0; }
    
    len = sizeof(addr);
    ret = recvfrom(s, (char*)&rsp, sizeof(rsp), 0, (struct sockaddr*)&addr, &len);
    closesocket(s);
    
    if (ret >= 12 && rsp.Magic == RMA_DISCOVERY_MAGIC && rsp.Nonce == req.Nonce) {
        return rsp.TcpPort;
    }
    return 0;
}

// TCP 连接
static BOOL RmaConnect(PRMA_CTX ctx) {
    struct sockaddr_in addr;
    
    ctx->wPort = RmaDiscover(ctx);
    if (!ctx->wPort) return FALSE;
    
    ctx->sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ctx->sock == INVALID_SOCKET) return FALSE;
    
    addr.sin_family = AF_INET;
    addr.sin_port = htons(ctx->wPort);
    inet_pton(AF_INET, ctx->szIP, &addr.sin_addr);
    
    if (connect(ctx->sock, (struct sockaddr*)&addr, sizeof(addr))) {
        closesocket(ctx->sock);
        ctx->sock = INVALID_SOCKET;
        return FALSE;
    }
    
    // Socket 优化
    DWORD timeout = 30000;
    setsockopt(ctx->sock, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));
    setsockopt(ctx->sock, SOL_SOCKET, SO_SNDTIMEO, (char*)&timeout, sizeof(timeout));
    
    BOOL noDelay = TRUE;
    setsockopt(ctx->sock, IPPROTO_TCP, TCP_NODELAY, (char*)&noDelay, sizeof(noDelay));
    
    int bufSize = RMA_SEND_BUF_SIZE;
    setsockopt(ctx->sock, SOL_SOCKET, SO_SNDBUF, (char*)&bufSize, sizeof(bufSize));
    setsockopt(ctx->sock, SOL_SOCKET, SO_RCVBUF, (char*)&bufSize, sizeof(bufSize));
    
    return TRUE;
}

// 通用请求发送
static BOOL RmaSend(PRMA_CTX ctx, BYTE cmd, PBYTE in, DWORD cbIn, PBYTE out, DWORD cbOut, PDWORD pcbOut, PBYTE pStatus) {
    RMA_REQUEST req = {0};
    RMA_RESPONSE rsp = {0};
    
    req.Magic = RMA_STEALTH_MAGIC;
    req.Version = 1;
    req.Command = cmd;
    req.Sequence = ++ctx->dwSeq;
    req.DataLength = cbIn;
    
    if (send(ctx->sock, (char*)&req, sizeof(req), 0) != sizeof(req)) return FALSE;
    if (cbIn && in && send(ctx->sock, (char*)in, cbIn, 0) != (int)cbIn) return FALSE;
    if (recv(ctx->sock, (char*)&rsp, sizeof(rsp), MSG_WAITALL) != sizeof(rsp)) return FALSE;
    if (rsp.Magic != RMA_STEALTH_MAGIC) return FALSE;
    
    if (pStatus) *pStatus = rsp.Status;
    if (pcbOut) *pcbOut = rsp.DataLength;
    
    if (rsp.DataLength && out && cbOut) {
        DWORD n = min(rsp.DataLength, cbOut);
        if (recv(ctx->sock, (char*)out, n, MSG_WAITALL) != (int)n) return FALSE;
        if (rsp.DataLength > cbOut) {
            BYTE drain[1024];
            DWORD left = rsp.DataLength - cbOut;
            while (left) {
                int chunk = min(left, sizeof(drain));
                recv(ctx->sock, (char*)drain, chunk, MSG_WAITALL);
                left -= chunk;
            }
        }
    }
    return TRUE;
}

// 批量读取物理内存
static BOOL RmaReadScatter(PRMA_CTX ctx, PPMEM_SCATTER ppMEMs, DWORD cMEMs, PDWORD pcSuccess) {
    RMA_REQUEST *pReq = (RMA_REQUEST*)g_SendBuf;
    RMA_SCATTER_REQ *pReqs = (RMA_SCATTER_REQ*)(g_SendBuf + sizeof(RMA_REQUEST));
    RMA_RESPONSE rsp = {0};
    DWORD i, cbSend, cbRsp, cSuccess = 0;
    
    if (!cMEMs || cMEMs > SCATTER_MAX_ENTRIES) return FALSE;
    
    memset(pReq, 0, sizeof(RMA_REQUEST));
    pReq->Magic = RMA_STEALTH_MAGIC;
    pReq->Version = 1;
    pReq->Command = CMD_READ_PHYS_SCATTER;
    pReq->Sequence = ++ctx->dwSeq;
    pReq->Size = cMEMs;
    pReq->DataLength = cMEMs * sizeof(RMA_SCATTER_REQ);
    
    for (i = 0; i < cMEMs; i++) {
        pReqs[i].Address = ppMEMs[i]->qwA;
        pReqs[i].Size = ppMEMs[i]->cb;
        pReqs[i].Reserved = 0;
    }
    
    cbSend = sizeof(RMA_REQUEST) + pReq->DataLength;
    if (send(ctx->sock, (char*)g_SendBuf, cbSend, 0) != (int)cbSend) return FALSE;
    if (recv(ctx->sock, (char*)&rsp, sizeof(rsp), MSG_WAITALL) != sizeof(rsp)) return FALSE;
    if (rsp.Magic != RMA_STEALTH_MAGIC) return FALSE;
    
    cbRsp = rsp.DataLength;
    if (cbRsp == 0) { if (pcSuccess) *pcSuccess = 0; return TRUE; }
    if (cbRsp > sizeof(g_RecvBuf)) return FALSE;
    if (recv(ctx->sock, (char*)g_RecvBuf, cbRsp, MSG_WAITALL) != (int)cbRsp) return FALSE;
    
    PBYTE ptr = g_RecvBuf;
    PBYTE end = g_RecvBuf + cbRsp;
    for (i = 0; i < cMEMs && ptr + sizeof(RMA_SCATTER_RSP) <= end; i++) {
        RMA_SCATTER_RSP *pRsp = (RMA_SCATTER_RSP*)ptr;
        ptr += sizeof(RMA_SCATTER_RSP);
        if (pRsp->Status == 0 && pRsp->Size > 0 && ptr + pRsp->Size <= end) {
            if (pRsp->Size == ppMEMs[i]->cb) {
                memcpy(ppMEMs[i]->pb, ptr, pRsp->Size);
                ppMEMs[i]->f = TRUE;
                cSuccess++;
            }
            ptr += pRsp->Size;
        }
    }
    
    if (pcSuccess) *pcSuccess = cSuccess;
    return TRUE;
}

// 写物理内存
static BOOL RmaWrite(PRMA_CTX ctx, QWORD pa, PBYTE pb, DWORD cb) {
    PBYTE buf;
    BYTE status;
    BOOL ok;
    buf = LocalAlloc(0, 12 + cb);
    if (!buf) return FALSE;
    *(QWORD*)buf = pa;
    *(DWORD*)(buf + 8) = cb;
    memcpy(buf + 12, pb, cb);
    ok = RmaSend(ctx, CMD_WRITE_PHYS, buf, 12 + cb, NULL, 0, NULL, &status);
    LocalFree(buf);
    return ok && status == 0;
}

// ReadScatter 回调
VOID DeviceRMA_ReadScatter(_In_ PLC_CONTEXT ctxLC, _In_ DWORD cpMEMs, _Inout_ PPMEM_SCATTER ppMEMs) {
    PRMA_CTX ctx = (PRMA_CTX)ctxLC->hDevice;
    DWORD i, cValid, cSuccess;
    PMEM_SCATTER *ppValid;
    
    ppValid = LocalAlloc(0, cpMEMs * sizeof(PMEM_SCATTER));
    if (!ppValid) return;
    
    cValid = 0;
    for (i = 0; i < cpMEMs; i++) {
        if (!ppMEMs[i]->f && !MEM_SCATTER_ADDR_ISINVALID(ppMEMs[i])) {
            ppValid[cValid++] = ppMEMs[i];
        }
    }
    
    if (cValid) {
        cSuccess = 0;
        for (i = 0; i < cValid; i += SCATTER_MAX_ENTRIES) {
            DWORD batch = min(SCATTER_MAX_ENTRIES, cValid - i);
            DWORD batchSuccess = 0;
            RmaReadScatter(ctx, ppValid + i, batch, &batchSuccess);
            cSuccess += batchSuccess;
        }
    }
    
    LocalFree(ppValid);
}

// WriteScatter 回调
VOID DeviceRMA_WriteScatter(_In_ PLC_CONTEXT ctxLC, _In_ DWORD cpMEMs, _Inout_ PPMEM_SCATTER ppMEMs) {
    PRMA_CTX ctx = (PRMA_CTX)ctxLC->hDevice;
    DWORD i;
    for (i = 0; i < cpMEMs; i++) {
        PMEM_SCATTER pMEM = ppMEMs[i];
        if (pMEM->f || MEM_SCATTER_ADDR_ISINVALID(pMEM)) continue;
        if (RmaWrite(ctx, pMEM->qwA, pMEM->pb, pMEM->cb)) {
            pMEM->f = TRUE;
        }
    }
}

// GetOption 回调
BOOL DeviceRMA_GetOption(_In_ PLC_CONTEXT ctxLC, _In_ QWORD fOption, _Out_ PQWORD pqwValue) {
    PRMA_CTX ctx = (PRMA_CTX)ctxLC->hDevice;
    *pqwValue = 0;
    
    switch (fOption) {
        case LC_OPT_CORE_PRINTF_ENABLE: *pqwValue = 1; return TRUE;
        case LC_OPT_CORE_ADDR_MAX: *pqwValue = ctx->paMax; return TRUE;
        case LC_OPT_CORE_VOLATILE: *pqwValue = 1; return TRUE;
    }
    
    if (!ctx->fSysInfoValid) return FALSE;
    
    switch (fOption) {
        case LC_OPT_MEMORYINFO_VALID: *pqwValue = 1; return TRUE;
        case LC_OPT_MEMORYINFO_FLAG_32BIT: *pqwValue = 0; return TRUE;
        case LC_OPT_MEMORYINFO_FLAG_PAE: *pqwValue = 0; return TRUE;
        case LC_OPT_MEMORYINFO_OS_VERSION_MAJOR: *pqwValue = (ctx->sysInfo.NtBuildNumber >> 32) & 0xFFFF; return TRUE;
        case LC_OPT_MEMORYINFO_OS_VERSION_MINOR: *pqwValue = ctx->sysInfo.NtBuildNumber & 0xFFFFFFFF; return TRUE;
        case LC_OPT_MEMORYINFO_OS_DTB: *pqwValue = ctx->sysInfo.DirectoryTableBase; return TRUE;
        case LC_OPT_MEMORYINFO_OS_PFN: *pqwValue = ctx->sysInfo.PfnDataBase; return TRUE;
        case LC_OPT_MEMORYINFO_OS_PsLoadedModuleList: *pqwValue = ctx->sysInfo.PsLoadedModuleList; return TRUE;
        case LC_OPT_MEMORYINFO_OS_PsActiveProcessHead: *pqwValue = ctx->sysInfo.PsActiveProcessHead; return TRUE;
        case LC_OPT_MEMORYINFO_OS_MACHINE_IMAGE_TP: *pqwValue = 0x8664; return TRUE;
        case LC_OPT_MEMORYINFO_OS_KERNELBASE: *pqwValue = ctx->sysInfo.KernelBase; return TRUE;
        case LC_OPT_MEMORYINFO_OS_KdDebuggerDataBlock: *pqwValue = ctx->sysInfo.KdDebuggerDataBlock; return TRUE;
    }
    return FALSE;
}

// Close 回调
VOID DeviceRMA_Close(_Inout_ PLC_CONTEXT ctxLC) {
    PRMA_CTX ctx = (PRMA_CTX)ctxLC->hDevice;
    if (ctx) {
        if (ctx->sock != INVALID_SOCKET) closesocket(ctx->sock);
        LocalFree(ctx);
    }
    ctxLC->hDevice = NULL;
}

// 打开设备
_Success_(return)
BOOL DeviceRMA_Open(_Inout_ PLC_CONTEXT ctxLC, _Out_opt_ PPLC_CONFIG_ERRORINFO ppLcCreateErrorInfo) {
    PRMA_CTX ctx = NULL;
    WSADATA wsa;
    BYTE status;
    DWORD cbOut;
    
    if (ppLcCreateErrorInfo) *ppLcCreateErrorInfo = NULL;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    
    ctx = LocalAlloc(LMEM_ZEROINIT, sizeof(RMA_CTX));
    if (!ctx) goto fail;
    ctx->sock = INVALID_SOCKET;
    
    // 解析 IP
    if (strlen(ctxLC->Config.szDevice) > 6 && !strncmp(ctxLC->Config.szDevice + 3, "://", 3)) {
        strcpy_s(ctx->szIP, MAX_PATH, ctxLC->Config.szDevice + 6);
    } else if (!RmaLoadIni(ctx)) {
        lcprintf(ctxLC, "RMA: 未配置IP\n");
        goto fail;
    }
    
    lcprintf(ctxLC, "RMA: 连接 %s ...\n", ctx->szIP);
    
    if (!RmaConnect(ctx)) {
        lcprintf(ctxLC, "RMA: 连接失败\n");
        goto fail;
    }
    
    lcprintf(ctxLC, "RMA: 已连接端口 %d\n", ctx->wPort);
    
    // 获取系统信息
    if (RmaSend(ctx, CMD_GET_INFO, NULL, 0, (PBYTE)&ctx->sysInfo, sizeof(ctx->sysInfo), &cbOut, &status) && !status) {
        ctx->fSysInfoValid = TRUE;
    } else {
        ctx->fSysInfoValid = FALSE;
    }
    
    // 设置回调
    ctxLC->hDevice = (HANDLE)ctx;
    ctxLC->fMultiThread = FALSE;
    ctxLC->Config.fVolatile = TRUE;
    ctxLC->Config.fWritable = TRUE;
    strcpy_s(ctxLC->Config.szDeviceName, MAX_PATH, "rma");
    
    ctxLC->pfnClose = DeviceRMA_Close;
    ctxLC->pfnReadScatter = DeviceRMA_ReadScatter;
    ctxLC->pfnWriteScatter = DeviceRMA_WriteScatter;
    ctxLC->pfnGetOption = DeviceRMA_GetOption;
    
    // 构建内存映射
    ctx->paMax = 0;
    if (ctx->fSysInfoValid && ctx->sysInfo.NumberOfRuns > 0) {
        for (DWORD i = 0; i < ctx->sysInfo.NumberOfRuns && i < MAX_MEMORY_RUNS; i++) {
            QWORD start = ctx->sysInfo.Run[i].Start;
            QWORD length = ctx->sysInfo.Run[i].Length;
            if (length > 0) {
                LcMemMap_AddRange(ctxLC, start, length, start);
                if (start + length > ctx->paMax) ctx->paMax = start + length;
            }
        }
    }
    
    if (ctx->paMax == 0) {
        ctx->paMax = 0x100000000;
        LcMemMap_AddRange(ctxLC, 0, ctx->paMax, 0);
    }
    
    lcprintf(ctxLC, "RMA: 就绪 (max=0x%llx)\n", ctx->paMax);
    return TRUE;

fail:
    if (ctx) {
        if (ctx->sock != INVALID_SOCKET) closesocket(ctx->sock);
        LocalFree(ctx);
    }
    return FALSE;
}

#endif
