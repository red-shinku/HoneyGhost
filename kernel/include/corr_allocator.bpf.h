/**
 * @file corr_allocator.bpf.h
 * @brief eBPF 侧的令牌分配器与当前任务身份快照 helper。
 * @details 每个 BPF 对象各有一份 hng_corr_config 与 hng_corr_seq；用户态在
 *          attach 前写入 epoch。调用方须先包含 vmlinux.h。
 * @author red_shinku
 * @date 2026.12.05
 */
#ifndef HNG_CORR_ALLOCATOR_BPF_H_
#define HNG_CORR_ALLOCATOR_BPF_H_

#include "kernel/include/corr_allocator.h"
#include "kernel/include/event_head.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

/**
 * @brief 分配器配置；每个对象一份，key 恒 0。
 * @note 用户态在挂探针前写 epoch；缺失时分配器返回 0（无令牌）。
 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct hng_corr_config);
} hng_corr_config SEC(".maps");

/**
 * @brief 每 CPU 的 seq 自增槽；首次使用时随机播种。
 */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} hng_corr_seq SEC(".maps");

/**
 * @brief 乘法混合，生成辅助标识。
 * @param x 输入值。
 * @return 混合后的 64 位值。
 * @note 只服务 ring_token/path_hash/func_id；令牌唯一性不依赖它。
 */
static __always_inline __u64 hng_mix64(__u64 x) { return hng_corr_mix64(x); }

/**
 * @brief 从本对象分配器取一个令牌。
 * @param kind 关联种类，用以生成令牌语义（当前不参与位布局，保留给调试）。
 * @return 非 0 令牌；配置或 seq map 缺失时返回 0。
 * @note seq 每 CPU 严格递增；首次使用随机播种，避免跨重启低位完全重合。
 */
static __always_inline __u64 hng_corr_alloc(__u16 kind)
{
    (void)kind;
    __u32 key                      = 0;
    struct hng_corr_config *config = bpf_map_lookup_elem(&hng_corr_config, &key);
    __u64 *seq                     = bpf_map_lookup_elem(&hng_corr_seq, &key);
    if (!config || !seq) {
        return 0;
    }

    __u64 current = *seq;
    if (current == 0) {
        __u64 seed =
            ((__u64)bpf_get_prandom_u32() << 32) | (__u64)bpf_get_prandom_u32();
        seed &= HNG_CORR_SEQ_MASK;
        if (seed == 0) {
            seed = 1;
        }
        *seq    = seed + 1;
        current = seed;
    }
    else {
        current = __sync_fetch_and_add(seq, 1) & HNG_CORR_SEQ_MASK;
        if (current == 0) {
            current = __sync_fetch_and_add(seq, 1) & HNG_CORR_SEQ_MASK;
        }
    }

    __u8 epoch = (__u8)(config->epoch & 0xff);
    __u8 cpu   = (__u8)(bpf_get_smp_processor_id() & 0xff);
    return hng_corr_make_token(epoch, cpu, current);
}

/**
 * @brief 用当前任务填写关联表项的发起者身份快照。
 * @param[out] entry 待填写的表项。
 * @param[in] id 已分配的令牌；0 表示无令牌。
 * @param[in] now 当前 ktime。
 * @param[in] state 初始状态。
 * @param[in] match_type 本次关联依据。
 * @note 发起者取当前任务的线程组身份；无法读取时保持 0。
 */
static __always_inline void hng_corr_entry_init(struct corr_entry *entry,
                                                __u64 id, __u64 now, __u8 state,
                                                __u8 match_type)
{
    if (!entry) {
        return;
    }
    __builtin_memset(entry, 0, sizeof(*entry));
    entry->id                = id;
    entry->submit_ts         = now;
    entry->state             = state;
    entry->match_type        = match_type;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (!task) {
        return;
    }
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    if (!leader) {
        return;
    }
    entry->initiator_pid = BPF_CORE_READ(leader, tgid);
    entry->initiator_start_time =
        BPF_CORE_READ(leader, start_boottime) / NSEC_PER_USER_HZ;
}

#endif  // HNG_CORR_ALLOCATOR_BPF_H_
