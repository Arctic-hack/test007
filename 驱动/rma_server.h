// rma_server.h : 远程内存访问服务接口

#pragma once

#include "common.h"
#include "wsk_utils.h"
#include "stealth_protocol.h"
#include "memory_ops.h"

NTSTATUS RmaServerStart(VOID);
VOID RmaServerStop(VOID);
USHORT RmaGetCurrentPort(VOID);
