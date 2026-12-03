/**
 * @file task_kind_types.h
 * @brief 用户态与 eBPF 共享的事件主体类别 ABI，取值与 proto 同值，只增不改。
 * @note io-wq worker 与普通用户任务当前都归 TASK_USER。
 */
#ifndef HNG_TASK_KIND_TYPES_H_
#define HNG_TASK_KIND_TYPES_H_

#ifndef __bpf__
#include <linux/types.h>
#endif

/**
 * @brief 事件主体的类别。
 * @details 取值与 proto/用户态枚举同值，只增不改。
 * @see task_kind.bpf.h
 */
enum hng_task_kind {
    TASK_USER      = 0,  ///< 用户态任务
    TASK_KTHREAD   = 1,  ///< 内核线程
    TASK_IO_WORKER = 2,  ///< io-wq worker（本枚举暂无产生方）
};

#endif  // HNG_TASK_KIND_TYPES_H_
