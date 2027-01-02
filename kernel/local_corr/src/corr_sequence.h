/**
 * @file corr_sequence.h
 * @brief 关联分配器的私有序号验证与轮转。
 */
#ifndef HNG_CORR_SEQUENCE_H_
#define HNG_CORR_SEQUENCE_H_

#include "kernel/uapi/maps/corr_config.h"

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

HNG_STATIC_ASSERT(HNG_CORR_CONFIG_EPOCH_BITS == HNG_CORR_EPOCH_BITS,
                  "correlation config and token epoch widths must match");
HNG_STATIC_ASSERT(HNG_CORR_CONFIG_OFFSET_BITS == HNG_CORR_SEQ_BITS,
                  "correlation config offset must span the token sequence");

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

    __u64 seq =
        after + ((config >> HNG_CORR_CONFIG_EPOCH_BITS) & HNG_CORR_SEQ_MASK);
    if (seq > HNG_CORR_SEQ_MASK) {
        seq -= HNG_CORR_SEQ_MASK;
    }
    return hng_corr_make_token((__u8)config, (__u8)cpu, seq);
}

#endif  // HNG_CORR_SEQUENCE_H_
