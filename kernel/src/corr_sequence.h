/**
 * @file corr_sequence.h
 * @brief 关联分配器的私有配置编码与序号验证。
 */
#ifndef HNG_CORR_SEQUENCE_H_
#define HNG_CORR_SEQUENCE_H_

#include "kernel/include/corr_allocator.h"

/**
 * @brief 编码配置：低 8 位为 epoch，随后 48 位为序号轮转偏移。
 * @param epoch 令牌 epoch，只使用低 8 位。
 * @param random 用于选择轮转起点的随机值，不用于判定令牌是否唯一。
 * @return 可在挂载前写入配置的值。
 */
static inline __u64 hng_corr_seeded_config(__u64 epoch, __u64 random)
{
    __u64 offset = random & HNG_CORR_SEQ_MASK;
    if (offset == HNG_CORR_SEQ_MASK) {
        offset = 0;
    }
    return (offset << HNG_CORR_EPOCH_BITS) |
           (epoch & ((1ULL << HNG_CORR_EPOCH_BITS) - 1));
}

/**
 * @brief 判断 CPU 编号和分配前的计数能否用于生成不重复的序号。
 * @note 计数耗尽后不再分配；只允许编码不会截断 CPU 编号的令牌。
 */
static inline int hng_corr_seq_available(__u32 cpu, __u64 before)
{
    return cpu < (1U << HNG_CORR_CPU_BITS) && before < HNG_CORR_SEQ_MASK;
}

/**
 * @brief 验证完整计数器只增加了一次，并将序号轮转到配置指定的范围。
 * @param config @see hng_corr_seeded_config
 * @param cpu 未截断的 CPU 编号。
 * @param before 原子加一之前读到的计数。
 * @param after 原子加一之后读到的计数。
 * @return 非 0 令牌；竞争、计数耗尽或 CPU 无法编码时返回 0。
 * @note 仅用于从零开始、只允许原子加一的计数器；轮转跳过序号 0，不重置计数器。
 */
static inline __attribute__((always_inline)) __u64
hng_corr_seq_token(__u64 config, __u32 cpu, __u64 before, __u64 after)
{
    if (!hng_corr_seq_available(cpu, before) || after != before + 1) {
        return 0;
    }

    __u64 seq = after + ((config >> HNG_CORR_EPOCH_BITS) & HNG_CORR_SEQ_MASK);
    if (seq > HNG_CORR_SEQ_MASK) {
        seq -= HNG_CORR_SEQ_MASK;
    }
    return hng_corr_make_token((__u8)config, (__u8)cpu, seq);
}

#endif  // HNG_CORR_SEQUENCE_H_
