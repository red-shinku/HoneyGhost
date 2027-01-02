/**
 * @file workqueue_event.h
 * @brief workqueue（TYPE=HNG_EVENT_WORKQUEUE）的事件词汇表与事件头。
 * @details SUBTYPE 全局唯一，本 TYPE 独占 32 槽（96..127），区间由
 *          HNG_STATIC_ASSERT 守住。取值同时出现在 proto 的 Subtype 字段。
 */

#ifndef WORKQUEUE_EVENT_H_
#define WORKQUEUE_EVENT_H_

#include "kernel/uapi/events/event_head.h"
#include "kernel/uapi/events/event_corr.h"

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

HNG_STATIC_ASSERT(sizeof(struct workqueue_event_head) == 120,
                  "workqueue_event_head must stay 120 bytes");
HNG_STATIC_ASSERT(__builtin_offsetof(struct workqueue_event_head, corr) == 80,
                  "workqueue_event_head.corr must stay at offset 80");
HNG_STATIC_ASSERT(__builtin_offsetof(struct workqueue_event_head, subtype) == 112,
                  "workqueue_event_head.subtype must stay at offset 112");
HNG_STATIC_ASSERT(__builtin_offsetof(struct workqueue_event_head, pad) == 116,
                  "workqueue_event_head.pad must stay at offset 116");
HNG_STATIC_ASSERT(WORKQUEUE_ENQUEUE >= 96 && WORKQUEUE_EXECUTE_END <= 127,
                  "workqueue subtypes must stay in 96..127");

/**
 * @brief 队列名 LPM 白名单 key。
 * @details prefixlen 以 bit 计；data 固定 32 字节，使 key 大小稳定。
 */
struct hng_wq_name_key {
    __u32 prefixlen;  ///< 前缀位数
    char data[32];    ///< 队列名
};

HNG_STATIC_ASSERT(sizeof(struct hng_wq_name_key) == 36,
                  "hng_wq_name_key must stay 36 bytes");

/**
 * @brief 入队与执行开始共用的载荷。
 * @details wq_name 由入口 tracepoint 的 __data_loc 读取；func_id 是函数指针的
 *          乘法混合值，用户态按 kallsyms 反查符号。req_cpu 只在入队事件有效。
 * @see hng_corr_mix64
 */
struct workqueue_lifecycle_event {
    char wq_name[32];  ///< 工作队列名
    __u64 func_id;     ///< 工作函数指针的混合值
    __u32 req_cpu;     ///< 入队请求 CPU；执行事件为 0
    __u32 cpu;         ///< 实际 CPU
    __u32 flags;       ///< @see enum hng_wq_flags
    __u32 pad;         ///< 显式填充，恒 0
};

HNG_STATIC_ASSERT(sizeof(struct workqueue_lifecycle_event) == 56,
                  "workqueue_lifecycle_event must stay 56 bytes");

/**
 * @brief 执行结束事件的载荷。
 * @note duration_ns 是 execute_start 到 execute_end 的差值；无效时为 0。
 */
struct workqueue_execute_end_event {
    __u64 func_id;      ///< 工作函数指针的混合值
    __u64 duration_ns;  ///< 执行时长
    __u32 flags;        ///< @see enum hng_wq_flags
    __u32 pad;          ///< 显式填充，恒 0
};

HNG_STATIC_ASSERT(sizeof(struct workqueue_execute_end_event) == 24,
                  "workqueue_execute_end_event must stay 24 bytes");

/**
 * @brief workqueue 事件的完整记录：定长头 + 三种载荷的联合体。
 * @details 记录长度 = sizeof(workqueue_event_head) + 对应载荷，内核 reserve
 *          与采集侧长度表同源；载荷恒在偏移 120。
 */
struct workqueue_event {
    struct workqueue_event_head hdr;  ///< 定长 120 B 事件头
    union {
        struct workqueue_lifecycle_event enqueue_event;  ///< WORKQUEUE_ENQUEUE
        struct workqueue_lifecycle_event
            execute_start_event;  ///< WORKQUEUE_EXECUTE_START
        struct workqueue_execute_end_event
            execute_end_event;  ///< WORKQUEUE_EXECUTE_END
    };
};

HNG_STATIC_ASSERT(sizeof(struct workqueue_event) == 176,
                  "workqueue_event must stay 176 bytes");
HNG_STATIC_ASSERT(__builtin_offsetof(struct workqueue_event, enqueue_event) ==
                      120,
                  "workqueue_event.enqueue_event must stay at offset 120");
HNG_STATIC_ASSERT(__builtin_offsetof(struct workqueue_event,
                                     execute_start_event) == 120,
                  "workqueue_event.execute_start_event must stay at offset 120");
HNG_STATIC_ASSERT(__builtin_offsetof(struct workqueue_event, execute_end_event) ==
                      120,
                  "workqueue_event.execute_end_event must stay at offset 120");

/**
 * @brief workqueue 入队与执行事件的来源标志。
 * @note 位值与 proto payload 的 flags 字段一致，只增不改。
 */
enum hng_wq_flags {
    HNG_WQ_F_USER_CTX     = 1,   ///< 入队发生在用户任务上下文
    HNG_WQ_F_WQ_WATCHED   = 2,   ///< 队列名命中白名单
    HNG_WQ_F_FUNC_WATCHED = 4,   ///< 函数命中关注表或模块页
    HNG_WQ_F_FUNC_MODULE  = 8,   ///< 函数位于模块 text 页
    HNG_WQ_F_FROM_TIMER   = 16,  ///< 由延迟定时器认领
    HNG_WQ_F_CHAIN_TASK   = 32,  ///< 从任务本地令牌栈继承
};

#endif  // WORKQUEUE_EVENT_H_
