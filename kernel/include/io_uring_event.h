/**
 * @file io_uring_event.h
 * @brief io_uring（TYPE=HNG_EVENT_IO_URING）的事件词汇表与事件头。
 * @details SUBTYPE 全局唯一，本 TYPE 独占 32 槽（64..95），区间由
 *          HNG_STATIC_ASSERT 守住。取值同时出现在 proto 的 Subtype 字段。
 */

#ifndef IO_URING_EVENT_H_
#define IO_URING_EVENT_H_

#include "kernel/include/event_head.h"
#include "kernel/include/event_corr.h"

/**
 * @brief io_uring 事件的 SUBTYPE。
 * @details 取值与 proto/用户态枚举同值，只增不改；全局唯一。
 */
enum io_uring_event_type {
    IO_URING_RING_CREATE = 64,  ///< io_uring 环创建
    IO_URING_REGISTER    = 65,  ///< 资源注册
    IO_URING_SUBMIT      = 66,  ///< 请求提交
    IO_URING_ASYNC_START = 67,  ///< 异步执行开始
    IO_URING_COMPLETE    = 68,  ///< 请求完成
};

/**
 * @brief io_uring 事件头：公共事件头 + 关联块 + SUBTYPE + 环标识。
 * @note ring_token 是辅助标识，由 ctx 哈希得到，不承担令牌唯一性。
 * @see struct event_head, struct event_corr
 */
struct io_uring_event_head {
    struct event_head head;  ///< 公共 80 B 事件头
    struct event_corr corr;  ///< 关联块
    __u32 subtype;           ///< @see enum io_uring_event_type
    __u32 ring_token;        ///< 辅助环标识，由 ctx 哈希得到，不承担唯一性
};

HNG_STATIC_ASSERT(sizeof(struct io_uring_event_head) == 112,
                  "io_uring_event_head must stay 112 bytes");
HNG_STATIC_ASSERT(__builtin_offsetof(struct io_uring_event_head, corr) == 80,
                  "io_uring_event_head.corr must stay at offset 80");
HNG_STATIC_ASSERT(__builtin_offsetof(struct io_uring_event_head, subtype) == 104,
                  "io_uring_event_head.subtype must stay at offset 104");
HNG_STATIC_ASSERT(IO_URING_RING_CREATE >= 64 && IO_URING_COMPLETE <= 95,
                  "io_uring subtypes must stay in 64..95");

#endif  // IO_URING_EVENT_H_
