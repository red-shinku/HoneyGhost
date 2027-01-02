/**
 * @file corr_task_stack_types.h
 * @brief 任务本地令牌栈的私有值布局。
 */
#ifndef HNG_CORR_TASK_STACK_TYPES_H_
#define HNG_CORR_TASK_STACK_TYPES_H_

#include "kernel/uapi/events/event_corr.h"
#include "kernel/uapi/maps/workqueue_map_sizes.h"

/// @brief 任务本地令牌栈深度
#define HNG_CORR_STACK_DEPTH 4

/**
 * @brief 任务本地令牌栈。
 * @details 用于异步交接后的嵌套执行；帧直接复用 event_corr 的 32 B 布局。
 */
struct hng_corr_task_stack {
    __u32 depth;  ///< 当前帧数，0..HNG_CORR_STACK_DEPTH
    __u32 pad;    ///< 显式填充，恒 0
    struct event_corr frames[HNG_CORR_STACK_DEPTH];  ///< 由内到外的帧
};

HNG_STATIC_ASSERT(sizeof(struct hng_corr_task_stack) ==
                      HNG_WQ_TASK_STACK_VALUE_SIZE,
                  "hng_corr_task_stack must stay 136 bytes");

#endif  // HNG_CORR_TASK_STACK_TYPES_H_
