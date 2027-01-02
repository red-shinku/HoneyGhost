/**
 * @file corr_config.h
 * @brief BPF 关联配置 map 的值布局与加载器编码。
 */
#ifndef HNG_CORR_CONFIG_H_
#define HNG_CORR_CONFIG_H_

#ifndef __bpf__
#include <linux/types.h>
#endif

#include "kernel/uapi/abi_assert.h"

/// @brief 配置中 epoch 的位宽。
#define HNG_CORR_CONFIG_EPOCH_BITS 8
/// @brief 配置中序号轮转偏移的位宽。
#define HNG_CORR_CONFIG_OFFSET_BITS 48

/**
 * @brief 用户态在探针挂载前写入各 BPF 对象的 8 字节分配器配置。
 * @details 各对象共享本次 agent 启动的 epoch，序号轮转偏移独立生成。
 * @see hng_corr_seeded_config
 */
struct hng_corr_config {
    __u64 epoch;  ///< 位 0–7 为 epoch，位 8–55 为序号轮转偏移，位 56–63 为 0
};

HNG_STATIC_ASSERT(sizeof(struct hng_corr_config) == 8,
                  "hng_corr_config must stay 8 bytes");

/**
 * @brief 编码配置：低 8 位为 epoch，随后 48 位为序号轮转偏移。
 * @param epoch 令牌 epoch，只使用低 8 位。
 * @param random 用于选择轮转起点的随机值，不用于判定令牌是否唯一。
 * @return 可在挂载前写入配置的值。
 */
static inline __u64 hng_corr_seeded_config(__u64 epoch, __u64 random)
{
    const __u64 offset_mask = (1ULL << HNG_CORR_CONFIG_OFFSET_BITS) - 1ULL;
    __u64 offset = random & offset_mask;
    if (offset == offset_mask) {
        offset = 0;
    }
    return (offset << HNG_CORR_CONFIG_EPOCH_BITS) |
           (epoch & ((1ULL << HNG_CORR_CONFIG_EPOCH_BITS) - 1ULL));
}

#endif  // HNG_CORR_CONFIG_H_
