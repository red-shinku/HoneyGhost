/**
 * @file net_event.h
 * @brief 网络（TYPE=HNG_EVENT_NET）的事件词汇表与事件头。
 * @details SUBTYPE 全局唯一，本 TYPE 独占 32 槽（128..159），区间由
 *          HNG_STATIC_ASSERT 守住。取值同时出现在 proto 的 Subtype 字段。
 */

#ifndef NET_EVENT_H_
#define NET_EVENT_H_

#include "kernel/include/event_head.h"
#include "kernel/include/event_corr.h"

/**
 * @brief 网络事件的 SUBTYPE。
 * @details 取值与 proto/用户态枚举同值，只增不改；全局唯一。
 */
enum net_event_type {
    NET_SOCKET_CREATE = 128,  ///< 套接字创建
    NET_KERNEL_SEND   = 129,  ///< 内核侧发送
    NET_CTRL_CHANGE   = 130,  ///< 网络控制参数变更
};

/**
 * @brief 网络事件头：公共事件头 + 关联块 + SUBTYPE。
 * @note 仅随网络事件下发；pad 为显式填充，恒 0。
 * @see struct event_head, struct event_corr
 */
struct net_event_head {
    struct event_head head;  ///< 公共 80 B 事件头
    struct event_corr corr;  ///< 关联块
    __u32 subtype;           ///< @see enum net_event_type
    __u32 pad;               ///< 显式填充，恒 0
};

HNG_STATIC_ASSERT(sizeof(struct net_event_head) == 112,
                  "net_event_head must stay 112 bytes");
HNG_STATIC_ASSERT(__builtin_offsetof(struct net_event_head, corr) == 80,
                  "net_event_head.corr must stay at offset 80");
HNG_STATIC_ASSERT(__builtin_offsetof(struct net_event_head, subtype) == 104,
                  "net_event_head.subtype must stay at offset 104");
HNG_STATIC_ASSERT(NET_SOCKET_CREATE >= 128 && NET_CTRL_CHANGE <= 159,
                  "net subtypes must stay in 128..159");

#endif  // NET_EVENT_H_
