/**
 * @file workqueue_event.h
 * @brief workqueue（TYPE=HNG_EVENT_WORKQUEUE）的事件词汇表与事件头。
 * @details SUBTYPE 全局唯一，本 TYPE 独占 32 槽（96..127），区间由
 *          HNG_STATIC_ASSERT 守住。取值同时出现在 proto 的 Subtype 字段。
 */

#ifndef WORKQUEUE_EVENT_H_
#define WORKQUEUE_EVENT_H_

#include "kernel/include/event_head.h"
#include "kernel/include/event_corr.h"

/**
 * @brief workqueue 事件的 SUBTYPE。
 * @details 取值与 proto/用户态枚举同值，只增不改；全局唯一。
 */
enum workqueue_event_type {
    WORKQUEUE_ENQUEUE       = 96,  ///< 工作项入队
    WORKQUEUE_EXECUTE_START = 97,  ///< 工作项开始执行
    WORKQUEUE_EXECUTE_END   = 98,  ///< 工作项执行结束
};

/**
 * @brief workqueue 事件头：公共事件头 + 关联块 + SUBTYPE。
 * @note 仅随 workqueue 事件下发；pad 为显式填充，恒 0。
 * @see struct event_head, struct event_corr
 */
struct workqueue_event_head {
    struct event_head head;             ///< 公共 80 B 事件头
    struct event_corr corr;             ///< 关联块
    enum workqueue_event_type subtype;  ///< @see enum workqueue_event_type
    __u32 pad;                          ///< 显式填充，恒 0
};

HNG_STATIC_ASSERT(sizeof(struct workqueue_event_head) == 112,
                  "workqueue_event_head must stay 112 bytes");
HNG_STATIC_ASSERT(__builtin_offsetof(struct workqueue_event_head, corr) == 80,
                  "workqueue_event_head.corr must stay at offset 80");
HNG_STATIC_ASSERT(
    __builtin_offsetof(struct workqueue_event_head, subtype) == 104,
    "workqueue_event_head.subtype must stay at offset 104");
HNG_STATIC_ASSERT(WORKQUEUE_ENQUEUE >= 96 && WORKQUEUE_EXECUTE_END <= 127,
                  "workqueue subtypes must stay in 96..127");

#endif  // WORKQUEUE_EVENT_H_
