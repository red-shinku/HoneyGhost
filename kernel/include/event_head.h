/**
 * @file event_head.h
 * @brief 定义通用事件头与事件来源。
 * @details
 * 该头文件同时被内核态（BPF 程序）与用户态 C++ 引用：
 *  - 类型统一使用 Linux UAPI 类型（__u32 / __u64）：
 *      * BPF 程序由 vmlinux.h 提供；
 *      * 用户态 C++ 在 #ifdef __cplusplus 下自动包含 <linux/types.h>；
 *  - 依赖 BPF helper 的初始化函数仅在内核态（__bpf__）编译，用户态不可见。
 *
 * @author red_shinku
 * @date 2026.08.05
 */

#ifndef _BPF_EVENT_HEAD_H_
#define _BPF_EVENT_HEAD_H_

// 用户态 C++ 提供 __u32 等类型；BPF 程序由 vmlinux.h 提供
#ifdef __cplusplus
#include <linux/types.h>
#endif

#include "kernel/include/abi_assert.h"
#include "kernel/include/task_kind_types.h"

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

// 初始化函数依赖 BPF helper，仅内核态探针程序使用
#ifdef __bpf__
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

#include "kernel/include/task_kind.bpf.h"

/**
 * @brief 填写事件头的主体字段：身份、凭据、进程名与挂载命名空间。
 * @param[out] head 待填写的事件头。
 * @param[in] task 事件主体所属的任务；为空时字段保持原值。
 * @note 进程身份由 TGID 与组长启动时间构成：工作线程自身的启动时间不是进程身份。
 * @note 凭据与挂载命名空间由同一进程的线程共享，进程名则取事件主体自身。
 * @note task_kind 与 tid 取传入任务自身，不能取 group_leader：io-wq worker
 *       与 ring 属主共享 tgid。
 * @note 任一环节读取失败时对应字段保持 0。
 */
static __always_inline void init_event_head_self(struct event_head *head,
                                                 struct task_struct *task)
{
    if (!head || !task) {
        return;
    }

    head->type      = 0;
    head->tid       = 0;
    head->task_kind = 0;
    head->ts_ns     = 0;
    __builtin_memset(head->pad, 0, sizeof(head->pad));
    head->uid    = 0;
    head->euid   = 0;
    head->mnt_ns = 0;
    head->ret    = 0;
    __builtin_memset(head->comm, 0, sizeof(head->comm));

    head->ts_ns                = bpf_ktime_get_ns();
    head->tid                  = BPF_CORE_READ(task, pid);
    head->task_kind            = hng_task_kind(task);

    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    if (!leader) {
        return;
    }
    head->pid = BPF_CORE_READ(leader, tgid);
    head->pid_start_time =
        BPF_CORE_READ(leader, start_boottime) / NSEC_PER_USER_HZ;

    const struct cred *cred = BPF_CORE_READ(task, cred);
    if (cred) {
        head->uid  = BPF_CORE_READ(cred, uid.val);
        head->euid = BPF_CORE_READ(cred, euid.val);
    }

    BPF_CORE_READ_STR_INTO(&head->comm, task, comm);

    struct nsproxy *nsproxy = BPF_CORE_READ(task, nsproxy);
    if (!nsproxy) {
        return;
    }
    struct mnt_namespace *mnt_ns = BPF_CORE_READ(nsproxy, mnt_ns);
    if (mnt_ns) {
        head->mnt_ns = BPF_CORE_READ(mnt_ns, ns.inum);
    }
}

/**
 * @brief 填写事件头的父进程字段：父进程的 TGID 与组长启动时间。
 * @param[out] head 待填写的事件头。
 * @param[in] parent 事件主体所属进程的 real_parent；为空时字段保持原值。
 * @note 父进程身份由父进程的 TGID 与组长启动时间构成。real_parent 指向父进程
 *       中发起 fork 的那个任务，可能是普通线程，其自身启动时间不是进程身份。
 */
static __always_inline void init_event_head_parent(struct event_head *head,
                                                   struct task_struct *parent)
{
    if (!head || !parent) {
        return;
    }
    struct task_struct *leader = BPF_CORE_READ(parent, group_leader);
    if (!leader) {
        return;
    }
    head->ppid = BPF_CORE_READ(leader, tgid);
    head->ppid_start_time =
        BPF_CORE_READ(leader, start_boottime) / NSEC_PER_USER_HZ;
}

/**
 * @brief 按当前任务填写事件头：主体取其所属进程，父进程取其线程组的父进程。
 * @param[out] head 待填写的事件头。
 * @note 同组线程共享这两个身份，故同一进程的任一线程给出相同的事件头身份。
 * @see init_event_head_self, init_event_head_parent
 */
static __always_inline void init_event_head(struct event_head *head)
{
    if (!head) {
        return;
    }
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    init_event_head_self(head, task);
    init_event_head_parent(head, BPF_CORE_READ(task, real_parent));
}
#endif  // __bpf__

#endif  // _BPF_EVENT_HEAD_H_
