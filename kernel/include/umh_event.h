/**
 * @file umh_event.h
 * @brief 用户态辅助程序（TYPE=HNG_EVENT_UMH）的事件词汇表与事件头。
 * @details SUBTYPE 全局唯一，本 TYPE 独占 32 槽（192..223），区间由
 *          HNG_STATIC_ASSERT 守住。取值同时出现在 proto 的 Subtype 字段。
 */

#ifndef UMH_EVENT_H_
#define UMH_EVENT_H_

#include "kernel/include/event_head.h"
#include "kernel/include/event_corr.h"

/**
 * @brief UMH 事件的 SUBTYPE。
 * @details 取值与 proto/用户态枚举同值，只增不改；全局唯一。
 */
enum umh_event_type {
    UMH_REQUEST = 192,  ///< 请求用户态辅助程序
    UMH_EXEC    = 193,  ///< 辅助程序执行
};

/**
 * @brief UMH 事件头：公共事件头 + 关联块 + SUBTYPE。
 * @note 仅随 UMH 事件下发；pad 为显式填充，恒 0。
 * @see struct event_head, struct event_corr
 */
struct umh_event_head {
    struct event_head head;  ///< 公共 80 B 事件头
    struct event_corr corr;  ///< 关联块
    __u32 subtype;           ///< @see enum umh_event_type
    __u32 pad;               ///< 显式填充，恒 0
};

HNG_STATIC_ASSERT(sizeof(struct umh_event_head) == 112,
                  "umh_event_head must stay 112 bytes");
HNG_STATIC_ASSERT(__builtin_offsetof(struct umh_event_head, corr) == 80,
                  "umh_event_head.corr must stay at offset 80");
HNG_STATIC_ASSERT(__builtin_offsetof(struct umh_event_head, subtype) == 104,
                  "umh_event_head.subtype must stay at offset 104");
HNG_STATIC_ASSERT(UMH_REQUEST >= 192 && UMH_EXEC <= 223,
                  "umh subtypes must stay in 192..223");

#endif  // UMH_EVENT_H_
