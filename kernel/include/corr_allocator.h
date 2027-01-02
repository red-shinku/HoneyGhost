/**
 * @file corr_allocator.h
 * @brief 关联令牌分配器、局部表项与任务栈的 BPF 私有布局。
 * @details 分配器布局为 epoch(8) | cpu(8) | seq(48)，令牌 0 保留表示无关联。
 *          用户态只把令牌视为不透明的关联键。
 * @author red_shinku
 * @date 2026.12.05
 */
#ifndef HNG_CORR_ALLOCATOR_H_
#define HNG_CORR_ALLOCATOR_H_

#include "kernel/uapi/abi_assert.h"
#include "kernel/uapi/events/event_corr.h"
#include "kernel/uapi/maps/workqueue_map_sizes.h"

#ifndef __bpf__
#include <linux/types.h>
#endif

/// @brief 令牌 epoch 的位宽
#define HNG_CORR_EPOCH_BITS 8
/// @brief 令牌 CPU 的位宽
#define HNG_CORR_CPU_BITS 8
/// @brief 令牌 seq 的位宽
#define HNG_CORR_SEQ_BITS 48
/// @brief epoch 在令牌中的移位
#define HNG_CORR_EPOCH_SHIFT (HNG_CORR_CPU_BITS + HNG_CORR_SEQ_BITS)
/// @brief CPU 在令牌中的移位
#define HNG_CORR_CPU_SHIFT HNG_CORR_SEQ_BITS
/// @brief seq 掩码
#define HNG_CORR_SEQ_MASK ((1ULL << HNG_CORR_SEQ_BITS) - 1ULL)
/// @brief 任务本地令牌栈深度
#define HNG_CORR_STACK_DEPTH 4

/**
 * @brief 局部关联表项的状态。
 * @details 只由探针点驱动；终态不落表，到达终态即删除表项。
 */
enum corr_state {
    CORR_S_NONE    = 0,  ///< 无状态
    CORR_S_CREATED = 1,  ///< 已创建
    CORR_S_ARMED   = 2,  ///< 延迟工作已装载
    CORR_S_QUEUED  = 3,  ///< 已入队等待执行
    CORR_S_RUNNING = 4,  ///< 正在执行
};

/**
 * @brief 子系统局部关联表项。
 * @details 不出内核；workqueue 每个工作项分配自己的 id，其余链在起点分配一次，
 *          后续各跳只读。
 * @note parent_id 是直接父项的 corr.id，0 表示无父项；不是进程 ppid。
 * @note submit_ts 是 ktime 纳秒；expire_ts 对普通队列是 ktime 截止时刻，
 *       0 表示不按时间淘汰。
 */
struct corr_entry {
    __u64 id;                    ///< 关联令牌
    __u64 parent_id;             ///< 直接父项的 corr.id；0 表示无父项
    __u64 submit_ts;             ///< 写入表项时的 ktime
    __u64 expire_ts;             ///< 普通队列的 ktime 截止时刻；0 表示无
    __u64 initiator_start_time;  ///< 发起者组长启动时间（USER_HZ）
    __u32 initiator_pid;         ///< 发起者 TGID
    __u32 generation;            ///< 同键复用代次
    __u32 op_tag;                ///< 子系统自定义标签
    __u8 state;                  ///< @see enum corr_state
    __u8 match_type;             ///< @see enum corr_match_type
    __u16 pad;                   ///< 显式填充，恒 0
};

HNG_STATIC_ASSERT(sizeof(struct corr_entry) == 56,
                  "corr_entry must stay 56 bytes");
HNG_STATIC_ASSERT(__builtin_offsetof(struct corr_entry, parent_id) == 8,
                  "corr_entry.parent_id must stay at offset 8");
HNG_STATIC_ASSERT(__builtin_offsetof(struct corr_entry, initiator_start_time) ==
                      32,
                  "corr_entry.initiator_start_time must stay at offset 32");
HNG_STATIC_ASSERT(__builtin_offsetof(struct corr_entry, state) == 52,
                  "corr_entry.state must stay at offset 52");

/**
 * @brief 按 epoch/cpu/seq 组合令牌。
 * @param epoch 令牌 epoch。
 * @param cpu CPU 编号。
 * @param seq 每 CPU 自增序号。
 * @return 64 位不透明令牌。
 * @note 同 (epoch, kind) 内 seq 递增且 CPU 分高位，故不会重复。
 */
static inline __u64 hng_corr_make_token(__u8 epoch, __u8 cpu, __u64 seq)
{
    return ((__u64)epoch << HNG_CORR_EPOCH_SHIFT) |
           ((__u64)cpu << HNG_CORR_CPU_SHIFT) | (seq & HNG_CORR_SEQ_MASK);
}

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

#endif  // HNG_CORR_ALLOCATOR_H_
