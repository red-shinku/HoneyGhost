/**
 * @file event_head.h
 * @brief 定义通用事件头与事件来源。
 * @details
 * 该头文件同时被内核态（BPF 程序）与用户态 C++ 引用：
 *  - 类型统一使用 Linux UAPI 类型（__u32 / __u64）：
 *      * BPF 程序由 vmlinux.h 提供；
 *      * 用户态从 <linux/types.h> 获取类型。
 *
 * @author red_shinku
 * @date 2026.08.05
 */

#ifndef _BPF_EVENT_HEAD_H_
#define _BPF_EVENT_HEAD_H_

// 用户态由系统头提供 __u32 等类型；BPF 程序由 vmlinux.h 提供
#ifndef __bpf__
#include <linux/types.h>
#endif

#include "kernel/uapi/abi_assert.h"
#include "kernel/uapi/events/task_kind_types.h"

/**
 * @brief 启动时间由内核纳秒值换算为 tick 的除数：NSEC_PER_SEC / USER_HZ
 * @details
 * /proc/<pid>/stat 字段 22 取自 start_boottime （分辨率
 * 10ms），eBPF 侧须换算到同一精度。
 *
 * USER_HZ 是 ABI 固定值 100（include/asm-generic/param.h），不是运行时可变量。
 */
#define NSEC_PER_USER_HZ 10000000ULL

/**
 * @brief 初始挂载命名空间的 inode
 * @details 宿主根命名空间的 inode 恒为 4026531840（0xF0000000），各内核版本稳定；
 * 其余命名空间的 inode 或大于或小于该值，故用精确比较。内核与用户态共用该判据。
 */
#define HNG_INIT_MNT_NS_INUM 4026531840ULL

/**
 * @brief 事件的采集域。
 * @details 取值与 proto/用户态枚举同值，只增不改；1..3 未分配。
 * @see struct event_head
 */
enum hng_event_type {
    HNG_EVENT_SYSCALL   = 0,  ///< syscall 与语义 tracepoint
    HNG_EVENT_KTHREAD   = 4,  ///< 内核线程生命周期
    HNG_EVENT_IO_URING  = 5,  ///< io_uring 请求生命周期
    HNG_EVENT_WORKQUEUE = 6,  ///< workqueue 工作项生命周期
    HNG_EVENT_NET       = 7,  ///< 网络套接字生命周期
    HNG_EVENT_UMH       = 8,  ///< 用户态辅助程序请求
};

/**
 * @brief 所有事件共用的 80 B 事件头。
 * @details 字段偏移是跨内核/用户态 ABI，任何改动须同步两侧断言。
 * @note pad 为显式填充，恒 0；task_kind 取传入任务自身的类别。
 * @see enum hng_event_type, enum hng_task_kind
 */
struct event_head {
    __u64 ts_ns;            ///< bpf_ktime_get_ns() 单调时钟，只用于做差与排序
    __u32 type;             ///< 采集域，取值见 enum hng_event_type
    __u32 pid;              ///< 主体 TGID
    __u64 pid_start_time;   ///< 组长启动时间（USER_HZ）
    __u32 tid;              ///< 执行线程
    __u32 ppid;             ///< 父进程 TGID
    __u64 ppid_start_time;  ///< 父进程组长启动时间（USER_HZ）
    __u32 uid;              ///< 真实 UID
    __u32 euid;             ///< 有效 UID
    __u32 mnt_ns;           ///< 挂载命名空间 inode
    __u8 task_kind;         ///< @see enum hng_task_kind，取传入任务自身
    __u8 pad[3];            ///< 显式填充，恒 0
    __s64 ret;              ///< 系统调用返回值；非系统调用来源恒 0
    char comm[16];          ///< 事件主体进程名
};

HNG_STATIC_ASSERT(sizeof(struct event_head) == 80,
                  "event_head must stay 80 bytes");
HNG_STATIC_ASSERT(__builtin_offsetof(struct event_head, ts_ns) == 0,
                  "event_head.ts_ns must stay at offset 0");
HNG_STATIC_ASSERT(__builtin_offsetof(struct event_head, type) == 8,
                  "event_head.type must stay at offset 8");
HNG_STATIC_ASSERT(__builtin_offsetof(struct event_head, tid) == 24,
                  "event_head.tid must stay at offset 24");
HNG_STATIC_ASSERT(__builtin_offsetof(struct event_head, task_kind) == 52,
                  "event_head.task_kind must stay at offset 52");
HNG_STATIC_ASSERT(__builtin_offsetof(struct event_head, ret) == 56,
                  "event_head.ret must stay at offset 56");
HNG_STATIC_ASSERT(__builtin_offsetof(struct event_head, comm) == 64,
                  "event_head.comm must stay at offset 64");

#endif  // _BPF_EVENT_HEAD_H_
