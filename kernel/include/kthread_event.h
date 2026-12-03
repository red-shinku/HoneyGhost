/**
 * @file kthread_event.h
 * @brief 内核线程（TYPE=HNG_EVENT_KTHREAD）的事件词汇表与事件头。
 * @details SUBTYPE 全局唯一，本 TYPE 独占 32 槽（32..63），区间由
 *          HNG_STATIC_ASSERT 守住。取值同时出现在 proto 的 Subtype 字段。
 */

#ifndef KTHREAD_EVENT_H_
#define KTHREAD_EVENT_H_

#include "kernel/include/event_head.h"
#include "kernel/include/event_corr.h"

/**
 * @brief 内核线程事件的 SUBTYPE。
 * @details 取值与 proto/用户态枚举同值，只增不改；全局唯一。
 */
enum kthread_event_type {
    KTHREAD_BIRTH  = 32,  ///< 内核线程诞生
    KTHREAD_EXIT   = 33,  ///< 内核线程退出
    KTHREAD_RENAME = 34,  ///< 内核线程改名
};

/**
 * @brief 内核线程事件头：公共事件头 + 关联块 + SUBTYPE。
 * @note 仅随内核线程事件下发；pad 为显式填充，恒 0。
 * @see struct event_head, struct event_corr
 */
struct kthread_event_head {
    struct event_head head;  ///< 公共 80 B 事件头
    struct event_corr corr;  ///< 关联块
    __u32 subtype;           ///< @see enum kthread_event_type
    __u32 pad;               ///< 显式填充，恒 0
};

HNG_STATIC_ASSERT(sizeof(struct kthread_event_head) == 112,
                  "kthread_event_head must stay 112 bytes");
HNG_STATIC_ASSERT(__builtin_offsetof(struct kthread_event_head, corr) == 80,
                  "kthread_event_head.corr must stay at offset 80");
HNG_STATIC_ASSERT(__builtin_offsetof(struct kthread_event_head, subtype) == 104,
                  "kthread_event_head.subtype must stay at offset 104");
HNG_STATIC_ASSERT(KTHREAD_BIRTH >= 32 && KTHREAD_RENAME <= 63,
                  "kthread subtypes must stay in 32..63");

#endif  // KTHREAD_EVENT_H_
