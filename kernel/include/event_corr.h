/**
 * @file event_corr.h
 * @brief 随事件下发的关联块，给出事件与发起者之间的 join 键。
 * @details 只进需要的 per-TYPE 事件头，不进 syscall 事件头；令牌不透明，
 *          用户态只当 join 键使用，不解析其内部结构。
 */
#ifndef HNG_EVENT_CORR_H_
#define HNG_EVENT_CORR_H_

#include "kernel/include/abi_assert.h"

#ifndef __bpf__
#include <linux/types.h>
#endif

/**
 * @brief 关联令牌的种类。
 * @details 取值与 proto/用户态枚举同值，只增不改。
 * @see struct event_corr
 */
enum corr_kind {
    CORR_KIND_NONE          = 0,  ///< 无关联
    CORR_KIND_WORK_ITEM     = 1,  ///< workqueue 工作项
    CORR_KIND_IO_URING_REQ  = 2,  ///< io_uring 请求
    CORR_KIND_IO_URING_RING = 3,  ///< io_uring 环
    CORR_KIND_KTASK         = 4,  ///< 内核线程任务
    CORR_KIND_SOCKET        = 5,  ///< 套接字
    CORR_KIND_UMH           = 6,  ///< 用户态辅助程序请求
};

/**
 * @brief 关联块的匹配方式。
 * @details 取值与 proto/用户态枚举同值，只增不改。
 * @see struct event_corr
 */
enum corr_match_type {
    CORR_MATCH_NONE       = 0,  ///< 无令牌
    CORR_MATCH_OBJECT     = 1,  ///< 内核稳定身份命中并复核通过
    CORR_MATCH_PTR        = 2,  ///< 指针键命中且多字段交叉校验通过
    CORR_MATCH_GENERATION = 3,  ///< 指针键命中且状态、代际、时刻校验通过
    CORR_MATCH_TASK       = 4,  ///< 任务本地存储的令牌栈命中
    CORR_MATCH_SOFT_TIME  = 5,  ///< 只有时间窗与内容哈希的软匹配
    CORR_MATCH_ORPHAN     = 6,  ///< 未命中，仅提交发起者快照或什么都没有
};

/**
 * @brief 随事件下发的关联块，给出事件与发起者之间的 join 键。
 * @details 只进需要的 per-TYPE 事件头，不进 syscall 事件头。
 *          kind 用 __u16 是为了把块锁在 32 B；令牌不透明，用户态只当 join
 *          键使用，不解析其内部结构。
 * @note id 为 0 表示无关联；parent_id 是直接父项的 corr.id，不是进程 ppid，
 *       0 表示无父项。父项与本事件同 TYPE（workqueue 嵌套），跨 TYPE 的父
 *       种类以后由 flags 扩展。
 * @note initiator_pid 为 0 表示发起者与主体相同或未知；flags 为预留位，恒 0。
 */
struct event_corr {
    __u64 id;                    ///< 关联令牌；0 表示无关联
    __u64 parent_id;             ///< 直接父项的 corr.id；0 表示无父项
    __u32 initiator_pid;         ///< 发起者 TGID；0 表示同主体或未知
    __u16 kind;                  ///< @see enum corr_kind
    __u8 match_type;             ///< @see enum corr_match_type
    __u8 flags;                  ///< 预留，恒 0
    __u64 initiator_start_time;  ///< 发起者组长启动时间（USER_HZ）
};

HNG_STATIC_ASSERT(sizeof(struct event_corr) == 32,
                  "event_corr must stay 32 bytes");
HNG_STATIC_ASSERT(__builtin_offsetof(struct event_corr, id) == 0,
                  "event_corr.id must stay at offset 0");
HNG_STATIC_ASSERT(__builtin_offsetof(struct event_corr, parent_id) == 8,
                  "event_corr.parent_id must stay at offset 8");
HNG_STATIC_ASSERT(__builtin_offsetof(struct event_corr, initiator_pid) == 16,
                  "event_corr.initiator_pid must stay at offset 16");
HNG_STATIC_ASSERT(__builtin_offsetof(struct event_corr, kind) == 20,
                  "event_corr.kind must stay at offset 20");
HNG_STATIC_ASSERT(__builtin_offsetof(struct event_corr, initiator_start_time) ==
                      24,
                  "event_corr.initiator_start_time must stay at offset 24");

#endif  // HNG_EVENT_CORR_H_
