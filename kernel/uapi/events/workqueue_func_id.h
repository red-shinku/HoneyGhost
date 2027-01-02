/**
 * @file workqueue_func_id.h
 * @brief workqueue 事件的 func_id 编码，供 BPF 和用户态符号化共用。
 */
#ifndef HNG_WORKQUEUE_FUNC_ID_H_
#define HNG_WORKQUEUE_FUNC_ID_H_

#ifndef __bpf__
#include <linux/types.h>
#endif

/**
 * @brief 乘法混合，将工作函数地址编码成 func_id。
 * @param x 输入值。
 * @return 混合后的 64 位值。
 * @note 也用于内核侧其他辅助标识。
 */
static inline __u64 hng_corr_mix64(__u64 x)
{
    x *= 0x9E3779B97F4A7C15ULL;
    return x ^ (x >> 32);
}

#endif  // HNG_WORKQUEUE_FUNC_ID_H_
