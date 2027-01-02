/**
 * @file task_kind.bpf.h
 * @brief eBPF 侧的事件主体类别判定。
 * @details 调用方须先包含 vmlinux.h，本头不重复包含。
 */
#ifndef HNG_TASK_KIND_BPF_H_
#define HNG_TASK_KIND_BPF_H_

#include "kernel/uapi/events/task_kind_types.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

/**
 * @brief 内核线程标志，取自 Linux 6.12 include/linux/sched.h。
 * @details 非 UAPI，vmlinux.h 不导出，数值为 ABI 固定值 0x00200000。
 */
#define HNG_PF_KTHREAD 0x00200000

/**
 * @brief io-wq worker 标志，取自 Linux 6.12 include/linux/sched.h。
 * @details 非 UAPI，vmlinux.h 不导出，数值为 ABI 固定值 0x00000010。
 *          io-wq worker 与 ring 属主共享同一个 tgid，必须按任务自身判断。
 */
#define HNG_PF_IO_WORKER 0x00000010

/**
 * @brief 判定任务自身的事件主体类别。
 * @param[in] task 待判定的任务；为空时返回 TASK_USER。
 * @return 带 io-wq worker 标志时返回 TASK_IO_WORKER，带内核线程标志时返回
 *         TASK_KTHREAD，否则返回 TASK_USER。
 * @note PF_IO_WORKER 与 PF_KTHREAD 互斥；先判 io-wq，避免把带额外内核位的
 *       worker 误归为普通内核线程。
 * @see enum hng_task_kind
 */
static __always_inline __u8 hng_task_kind(const struct task_struct *task)
{
    if (!task) {
        return TASK_USER;
    }
    __u32 flags = BPF_CORE_READ(task, flags);
    if (flags & HNG_PF_IO_WORKER) {
        return TASK_IO_WORKER;
    }
    if (flags & HNG_PF_KTHREAD) {
        return TASK_KTHREAD;
    }
    return TASK_USER;
}

#endif  // HNG_TASK_KIND_BPF_H_
