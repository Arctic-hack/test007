# WSK_RMA - Kernel Remote Memory Access Driver

[English](#english) | [中文](#中文)

---

## English

### Overview

WSK_RMA is a Windows kernel driver that provides remote memory access capabilities via TCP/IP using Windows Sockets Kernel (WSK). It is designed to work with [LeechCore](https://github.com/ufrisk/LeechCore) for remote DMA-style memory acquisition.

### Features

- **Physical Memory Read/Write**: Direct access to physical memory
- **Virtual Memory Read/Write**: Process virtual memory operations
- **Scatter Read**: Efficient batch memory reading
- **Process Enumeration**: List running processes with details
- **Module Enumeration**: List loaded modules per process
- **Kernel Information**: Get kernel base, DTB, and other critical addresses
- **UDP Discovery**: Auto-discovery on port 53
- **Authenticated Transport**: HMAC-verified encrypted TCP command channel
- **LeechCore Compatible**: Works with LeechCore's RMA device

### Architecture

```
┌─────────────────────────────────────────┐
│            LeechCore Client             │
│              (User Mode)                │
└───────────────────┬─────────────────────┘
                    │ TCP/IP
┌───────────────────┴─────────────────────┐
│            WSK_RMA Driver               │
│             (Kernel Mode)               │
├─────────────────────────────────────────┤
│  ├── wsk_utils.c    - WSK networking    │
│  ├── rma_server.c   - RMA protocol      │
│  ├── memory_ops.c   - Memory operations │
│  └── stealth_protocol.h - Protocol def  │
└─────────────────────────────────────────┘
```

### Protocol Commands

| Command | Code | Description |
|---------|------|-------------|
| PING | 0x00 | Connection test |
| GET_INFO | 0x01 | Get system information |
| READ_PHYS | 0x10 | Read physical memory |
| WRITE_PHYS | 0x11 | Write physical memory |
| READ_PHYS_SCATTER | 0x12 | Batch read physical memory |
| READ_VIRT | 0x20 | Read virtual memory |
| WRITE_VIRT | 0x21 | Write virtual memory |
| VIRT_TO_PHYS | 0x22 | Translate virtual to physical |
| ENUM_PROCESS | 0x30 | Enumerate processes |
| ENUM_MODULES | 0x31 | Enumerate modules |
| GET_PROCESS_INFO | 0x32 | Get process details |
| GET_KERNEL_BASE | 0x33 | Get kernel base address |

### Building

Requirements:
- Visual Studio 2019/2022
- Windows Driver Kit (WDK)

```bash
# Open WSKRMA.sln and build Release|x64
```

### Usage with LeechCore

```bash
# Connect using LeechCore
leechcore -device rma://192.168.1.100:5555
```

### Directory Structure

```
WSK_RMA/
├── 驱动/                    # Driver source code
│   ├── driver.c             # Entry point
│   ├── wsk_utils.c/h        # WSK utilities
│   ├── rma_server.c/h       # RMA server
│   ├── memory_ops.c/h       # Memory operations
│   └── stealth_protocol.h   # Protocol definitions
└── LeechCore部分/           # LeechCore integration
    ├── leechcore/           # LeechCore source
    └── includes/            # Headers
```

### Disclaimer

This project is for **educational and research purposes only**. Use responsibly and only on systems you own or have explicit permission to test.

---

## 中文

### 概述

WSK_RMA 是一个 Windows 内核驱动，通过 WSK (Windows Sockets Kernel) 提供基于 TCP/IP 的远程内存访问功能。专为配合 [LeechCore](https://github.com/ufrisk/LeechCore) 实现远程 DMA 风格的内存获取而设计。

### 功能特性

- **物理内存读写**：直接访问物理内存
- **虚拟内存读写**：进程虚拟内存操作
- **批量读取**：高效的批量内存读取
- **进程枚举**：列出运行中的进程及详细信息
- **模块枚举**：列出进程加载的模块
- **内核信息**：获取内核基址、DTB 等关键地址
- **UDP 发现**：端口 53 自动发现
- **链路保护**：TCP 命令通道使用 HMAC 校验和加密封装
- **LeechCore 兼容**：支持 LeechCore 的 RMA 设备

### 架构

```
┌─────────────────────────────────────────┐
│           LeechCore 客户端               │
│             (用户态)                     │
└───────────────────┬─────────────────────┘
                    │ TCP/IP
┌───────────────────┴─────────────────────┐
│           WSK_RMA 驱动                   │
│            (内核态)                      │
├─────────────────────────────────────────┤
│  ├── wsk_utils.c    - WSK 网络          │
│  ├── rma_server.c   - RMA 协议          │
│  ├── memory_ops.c   - 内存操作          │
│  └── stealth_protocol.h - 协议定义      │
└─────────────────────────────────────────┘
```

### 协议命令

| 命令 | 代码 | 描述 |
|-----|------|-----|
| PING | 0x00 | 连接测试 |
| GET_INFO | 0x01 | 获取系统信息 |
| READ_PHYS | 0x10 | 读物理内存 |
| WRITE_PHYS | 0x11 | 写物理内存 |
| READ_PHYS_SCATTER | 0x12 | 批量读物理内存 |
| READ_VIRT | 0x20 | 读虚拟内存 |
| WRITE_VIRT | 0x21 | 写虚拟内存 |
| VIRT_TO_PHYS | 0x22 | 虚拟地址转物理地址 |
| ENUM_PROCESS | 0x30 | 枚举进程 |
| ENUM_MODULES | 0x31 | 枚举模块 |
| GET_PROCESS_INFO | 0x32 | 获取进程信息 |
| GET_KERNEL_BASE | 0x33 | 获取内核基址 |

### 编译

环境要求：
- Visual Studio 2019/2022
- Windows Driver Kit (WDK)

```bash
# 打开 WSKRMA.sln 编译 Release|x64
```

### 配合 LeechCore 使用

```bash
# 使用 LeechCore 连接
leechcore -device rma://192.168.1.100:5555
```

### 安全说明

- TCP 命令通道现在会对完整协议消息进行加密，并对每个消息做 HMAC-SHA256 完整性校验。
- 当前实现使用仓库内的预共享密钥常量；部署前应在 `secure_channel.h` 中替换为每个环境唯一的密钥。

### 目录结构

```
WSK_RMA/
├── 驱动/                    # 驱动源码
│   ├── driver.c             # 入口点
│   ├── wsk_utils.c/h        # WSK 工具
│   ├── rma_server.c/h       # RMA 服务器
│   ├── memory_ops.c/h       # 内存操作
│   └── stealth_protocol.h   # 协议定义
└── LeechCore部分/           # LeechCore 集成
    ├── leechcore/           # LeechCore 源码
    └── includes/            # 头文件
```

### 免责声明

本项目**仅供教育和研究目的**。请负责任地使用，仅在您拥有或获得明确授权的系统上进行测试。

---

## License

MIT License - See individual components for their respective licenses.

## Related Projects

- [LeechCore](https://github.com/ufrisk/LeechCore) - Physical Memory Acquisition Library
- [MemProcFS](https://github.com/ufrisk/MemProcFS) - Memory Process File System

