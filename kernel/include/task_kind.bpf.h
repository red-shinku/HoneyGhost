/**
 * @file task_kind.bpf.h
 * @brief eBPF 侧的事件主体类别判定。
 * @details 调用方须先包含 vmlinux.h，本头不重复包含。
 */
#ifndef HNG_TASK_KIND_BPF_H_
#define HNG_TASK_KIND_BPF_H_

#include "kernel/include/task_kind_types.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

/**
 * @brief 内核线程标志，取自 include/linux/sched.h。
 * @details 非 UAPI，vmlinux.h 不导出，数值为 ABI 固定值 0x00200000。
 */
#define HNG_PF_KTHREAD 0x00200000

/**
 * @brief 判定任务自身的事件主体类别。
 * @param[in] task 待判定的任务；为空时返回 TASK_USER。
 * @return task 带内核线程标志时为 TASK_KTHREAD，否则为 TASK_USER。
 * @note 当前判定范围只区分内核线程与用户任务：io-wq worker 与普通用户任务
 *       都归 TASK_USER。TASK_IO_WORKER 需要 PF_IO_WORKER 标志，本头不引入
 *       该常量，此函数暂不产生该值。
 * @see enum hng_task_kind
 */
static __always_inline __u8 hng_task_kind(const struct task_struct *task)
{
    if (!task) {
        return TASK_USER;
    }
    if (BPF_CORE_READ(task, flags) & HNG_PF_KTHREAD) {
        return TASK_KTHREAD;
    }
    return TASK_USER;
}

#endif  // HNG_TASK_KIND_BPF_H_
