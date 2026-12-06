/**
 * @file uapi_const.h
 * @brief 集中定义 vmlinux.h 未提供的 UAPI 宏常量
 * @details
 *
 * vmlinux.h 只提供类型定义，不提供宏常量。BPF CO-RE 程序中不能包含宿主机的
 * 系统头文件（如 linux/fcntl.h、linux/sched.h），它们会与 vmlinux.h 的 typedef
 * 冲突，因此此处集中定义各探针程序需要的常量，数值与内核 include/uapi 一致。
 *
 * @author red_shinku
 * @date 2026.08.12
 */

#ifndef __UAPI_CONST_H
#define __UAPI_CONST_H

// 目录基准 fd（include/uapi/linux/fcntl.h）
#ifndef AT_FDCWD
#define AT_FDCWD (-100)
#endif

// 文件打开标志（include/uapi/asm-generic/fcntl.h）
#ifndef O_WRONLY
#define O_WRONLY 00000001
#endif
#ifndef O_CREAT
#define O_CREAT 00000100
#endif
#ifndef O_TRUNC
#define O_TRUNC 00001000
#endif

// 内存保护位（include/uapi/asm-generic/mman-common.h）
#ifndef PROT_WRITE
#define PROT_WRITE 0x2
#endif
#ifndef PROT_EXEC
#define PROT_EXEC 0x4
#endif

// 内存映射标志（include/uapi/asm-generic/mman-common.h）
#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS 0x20
#endif

// 套接字地址族（include/uapi/linux/socket.h）
#ifndef AF_UNIX
#define AF_UNIX 1
#endif
#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif
#ifndef AF_NETLINK
#define AF_NETLINK 16
#endif

// bpf 命令（include/uapi/linux/bpf.h）
#ifndef BPF_MAP_CREATE
#define BPF_MAP_CREATE 0
#endif
#ifndef BPF_PROG_LOAD
#define BPF_PROG_LOAD 5
#endif
#ifndef BPF_PROG_ATTACH
#define BPF_PROG_ATTACH 8
#endif
#ifndef BPF_PROG_DETACH
#define BPF_PROG_DETACH 9
#endif

// 进程诞生事件的派生标志（wake_up_new_task 的字段比较结果）
#ifndef HNG_PROCESS_DERIVED_SHARED_MM
#define HNG_PROCESS_DERIVED_SHARED_MM (1U << 0)
#endif
#ifndef HNG_PROCESS_DERIVED_PARENT
#define HNG_PROCESS_DERIVED_PARENT (1U << 1)
#endif
#ifndef HNG_PROCESS_DERIVED_NEW_NS
#define HNG_PROCESS_DERIVED_NEW_NS (1U << 2)
#endif
#ifndef HNG_PROCESS_DERIVED_NEW_USER_NS
#define HNG_PROCESS_DERIVED_NEW_USER_NS (1U << 3)
#endif

// prctl 与安全相关的 option（include/uapi/linux/prctl.h）
#ifndef PR_SET_DUMPABLE
#define PR_SET_DUMPABLE 4
#endif
#ifndef PR_SET_KEEPCAPS
#define PR_SET_KEEPCAPS 8
#endif
#ifndef PR_CAPBSET_DROP
#define PR_CAPBSET_DROP 24
#endif
#ifndef PR_SET_SECUREBITS
#define PR_SET_SECUREBITS 28
#endif
#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS 38
#endif

// 命名空间克隆标志（include/uapi/linux/sched.h）
#ifndef CLONE_NEWNS
#define CLONE_NEWNS 0x00020000
#endif
#ifndef CLONE_NEWCGROUP
#define CLONE_NEWCGROUP 0x02000000
#endif
#ifndef CLONE_NEWUTS
#define CLONE_NEWUTS 0x04000000
#endif
#ifndef CLONE_NEWIPC
#define CLONE_NEWIPC 0x08000000
#endif
#ifndef CLONE_NEWUSER
#define CLONE_NEWUSER 0x10000000
#endif
#ifndef CLONE_NEWPID
#define CLONE_NEWPID 0x20000000
#endif
#ifndef CLONE_NEWNET
#define CLONE_NEWNET 0x40000000
#endif

// io_uring 操作码与注册 opcode（include/uapi/linux/io_uring.h）
#ifndef IORING_OP_NOP
#define IORING_OP_NOP 0
#endif
#ifndef IORING_OP_POLL_ADD
#define IORING_OP_POLL_ADD 6
#endif
#ifndef IORING_OP_POLL_REMOVE
#define IORING_OP_POLL_REMOVE 7
#endif
#ifndef IORING_OP_TIMEOUT
#define IORING_OP_TIMEOUT 11
#endif
#ifndef IORING_OP_TIMEOUT_REMOVE
#define IORING_OP_TIMEOUT_REMOVE 12
#endif
#ifndef IORING_OP_LINK_TIMEOUT
#define IORING_OP_LINK_TIMEOUT 15
#endif

// io_uring 环 setup flags（include/uapi/linux/io_uring.h）
#ifndef IORING_SETUP_SQPOLL
#define IORING_SETUP_SQPOLL (1U << 1)
#endif

// io_uring 注册 opcode（include/uapi/linux/io_uring.h）
#ifndef IORING_REGISTER_BUFFERS
#define IORING_REGISTER_BUFFERS 0
#endif
#ifndef IORING_REGISTER_FILES
#define IORING_REGISTER_FILES 2
#endif
#ifndef IORING_UNREGISTER_FILES
#define IORING_UNREGISTER_FILES 3
#endif
#ifndef IORING_REGISTER_FILES_UPDATE
#define IORING_REGISTER_FILES_UPDATE 6
#endif
#ifndef IORING_REGISTER_PERSONALITY
#define IORING_REGISTER_PERSONALITY 9
#endif
#ifndef IORING_UNREGISTER_PERSONALITY
#define IORING_UNREGISTER_PERSONALITY 10
#endif
#ifndef IORING_REGISTER_FILES2
#define IORING_REGISTER_FILES2 13
#endif
#ifndef IORING_REGISTER_FILES_UPDATE2
#define IORING_REGISTER_FILES_UPDATE2 14
#endif
#ifndef IORING_REGISTER_BUFFERS2
#define IORING_REGISTER_BUFFERS2 15
#endif
#ifndef IORING_REGISTER_BUFFERS_UPDATE
#define IORING_REGISTER_BUFFERS_UPDATE 16
#endif

// 文件类型位（include/uapi/linux/stat.h）
#ifndef S_IFSOCK
#define S_IFSOCK 0140000
#endif
#ifndef S_IFMT
#define S_IFMT 0170000
#endif

// netlink 协议号（include/uapi/linux/netlink.h）
#ifndef NETLINK_NETFILTER
#define NETLINK_NETFILTER 12
#endif

// nfnetlink 子系统号（include/uapi/linux/netfilter/nfnetlink.h）
#ifndef NFNL_SUBSYS_NFTABLES
#define NFNL_SUBSYS_NFTABLES 10
#endif

// nf_tables 消息类型低字节（include/uapi/linux/netfilter/nf_tables.h）
#ifndef NFT_MSG_NEWTABLE
#define NFT_MSG_NEWTABLE 0
#endif
#ifndef NFT_MSG_NEWCHAIN
#define NFT_MSG_NEWCHAIN 3
#endif
#ifndef NFT_MSG_NEWRULE
#define NFT_MSG_NEWRULE 6
#endif
#ifndef NFT_MSG_DELRULE
#define NFT_MSG_DELRULE 7
#endif
#ifndef NFT_MSG_NEWSET
#define NFT_MSG_NEWSET 9
#endif
#ifndef NFT_MSG_DELSET
#define NFT_MSG_DELSET 10
#endif
#ifndef NFT_MSG_NEWSETELEM
#define NFT_MSG_NEWSETELEM 12
#endif
#ifndef NFT_MSG_DELSETELEM
#define NFT_MSG_DELSETELEM 13
#endif

// setsockopt 级别与 legacy iptables 的 replace 命令
#ifndef SOL_IP
#define SOL_IP 0
#endif
#ifndef SOL_IPV6
#define SOL_IPV6 41
#endif
#ifndef IPT_SO_SET_REPLACE
#define IPT_SO_SET_REPLACE 64
#endif
#ifndef IP6T_SO_SET_REPLACE
#define IP6T_SO_SET_REPLACE 64
#endif

// netlink 消息对齐（include/uapi/linux/netlink.h）
#ifndef NLMSG_ALIGNTO
#define NLMSG_ALIGNTO 4U
#endif
#ifndef NLMSG_ALIGN
#define NLMSG_ALIGN(len) (((len) + NLMSG_ALIGNTO - 1) & ~(NLMSG_ALIGNTO - 1))
#endif

#endif  // __UAPI_CONST_H
