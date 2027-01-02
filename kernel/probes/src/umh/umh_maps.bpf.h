/**
 * @file umh_maps.bpf.h
 * @brief umh TYPE 的 ringbuf、请求/出生关联表、路径哈希与计数。
 * @details 仅供 kernel/probes/umh.bpf.c 使用；一个 TYPE 一个对象、一个
 *          ringbuf，不与其它采集线共享表。请求表以 subprocess_info 指针为键，
 *          出生表以子进程 pid 为键，两表都只服务本子系统内的三段链。
 */
#ifndef HNG_UMH_MAPS_BPF_H_
#define HNG_UMH_MAPS_BPF_H_

#include "kernel/local_corr/include/corr_allocator.bpf.h"
#include "kernel/probes/src/common/role_filter.bpf.h"
#include "kernel/event_model/include/task_kind.bpf.h"
#include "kernel/uapi/events/umh_event.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

/// @brief UMH 事件的 ringbuf，容量 128 KiB。
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 128 * 1024);
} umh_events SEC(".maps");

/// @brief ringbuf 预留失败计数；每 CPU 一个 u64。
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} reserve_failures SEC(".maps");

/**
 * @brief UMH 关联计数槽位。
 * @note 所有计数都是 PERCPU_ARRAY 的 u64，用户态按 key 求和。
 */
enum hng_umh_counter_index {
    HNG_UMH_CNT_REQUEST_SUBMITTED = 0,
    HNG_UMH_CNT_EXEC_MATCHED      = 1,
    HNG_UMH_CNT_SOFT_MATCH        = 2,
    HNG_UMH_CNT_CORR_ORPHAN       = 3,
    HNG_UMH_CNT_CORR_COLLISION    = 4,
    HNG_UMH_CNT_CORR_STALE        = 5,
    HNG_UMH_CNT_ARGV_TRUNCATED    = 6,
    HNG_UMH_CNT_GATE_SKIPPED      = 7,
    HNG_UMH_CNT_ALLOC_FAILED      = 8,
    HNG_UMH_CNT_HASH_MISMATCH     = 9,
    HNG_UMH_CNT_CHILD_MISS        = 10,
    HNG_UMH_CNT_MAX               = 16,
};

/// @brief 计数 map；固定 16 个槽位，未用槽位恒 0。
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, HNG_UMH_CNT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} hng_umh_counters SEC(".maps");

/// @brief 计一次 UMH 关联计数。
static __always_inline void hng_umh_count(__u32 index)
{
    if (index >= HNG_UMH_CNT_MAX) {
        return;
    }
    __u64 *counter = bpf_map_lookup_elem(&hng_umh_counters, &index);
    if (counter) {
        __sync_fetch_and_add(counter, 1);
    }
}

/// @brief 记录一次 ringbuf 预留失败；只在失败分支调用。
static __always_inline void count_umh_reserve_failure(void)
{
    __u32 key       = 0;
    __u64 *failures = bpf_map_lookup_elem(&reserve_failures, &key);
    if (failures) {
        __sync_fetch_and_add(failures, 1);
    }
}

/**
 * @brief 请求表项：subprocess_info 指针 → 已发出的请求。
 * @details corr.submit_ts 即请求时刻；argv0/argv1 是已截断的定长缓冲。
 *          state 恒为 CORR_S_CREATED，直到出生钩子删除表项。
 */
struct hng_umh_req_value {
    struct corr_entry corr;        ///< 令牌与发起者快照
    __u64 path_hash;               ///< 路径串的混合值
    __u32 wait_mode;               ///< 请求的 wait 原值
    __u32 flags;                   ///< @see enum hng_umh_flags
    char argv0[HNG_UMH_ARGV_LEN];  ///< argv[0]
    char argv1[HNG_UMH_ARGV_LEN];  ///< argv[1]
};

HNG_STATIC_ASSERT(sizeof(struct hng_umh_req_value) == HNG_UMH_REQ_VALUE_SIZE,
                  "hng_umh_req_value must stay HNG_UMH_REQ_VALUE_SIZE bytes");

/**
 * @brief 出生表项：child_pid → 已确认令牌。
 * @details request_ts 是请求时刻的 ktime，供落地阶段算 latency_ns；
 *          该表项由出生钩子写入、由落地钩子或 LRU/TTL 回收。
 */
struct hng_umh_child_value {
    struct corr_entry corr;  ///< 令牌与发起者快照
    __u64 path_hash;         ///< 请求阶段的路径混合值
    __u64 request_ts;        ///< 请求时刻的 ktime
    __u32 wait_mode;         ///< 请求的 wait 原值
    __u32 flags;             ///< @see enum hng_umh_flags
};

HNG_STATIC_ASSERT(sizeof(struct hng_umh_child_value) == HNG_UMH_CHILD_VALUE_SIZE,
                  "hng_umh_child_value must stay HNG_UMH_CHILD_VALUE_SIZE "
                  "bytes");

/**
 * @brief subprocess_info 指针 → 请求表项；LRU 兜底漏采的出生钩子。
 * @note 容量 256；插入使用 BPF_NOEXIST，冲突时按陈旧判定处理。
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 256);
    __type(key, __u64);
    __type(value, struct hng_umh_req_value);
} hng_umh_req SEC(".maps");

/**
 * @brief 子进程 pid → 出生表项；LRU 兜底漏采的落地钩子。
 * @note 容量 256；插入使用 BPF_ANY，当前请求覆盖同 pid 的残留表项（pid 在
 *        LRU 有效期内可能被复用）。同一请求的重复出生写入由请求表删除挡住。
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, struct hng_umh_child_value);
} hng_umh_child SEC(".maps");

/**
 * @brief path_hash → 软匹配表项；只在出生钩子缺失时兜底。
 * @details 与出生表共用值布局：path_hash 既作键也作复核字段。请求阶段以
 *          BPF_ANY 写入，出生钩子确认收到子进程后删除；落地钩子命中时标
 *          match_type=SOFT_TIME 并删除。容量与 TTL 都有界，故一次普通 exec
 *          未命中即直接返回，不为无证据的 exec 产出事件。
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 256);
    __type(key, __u64);
    __type(value, struct hng_umh_child_value);
} hng_umh_soft SEC(".maps");

/**
 * @brief 把有界缓冲收敛成路径哈希。
 * @param[in] buf 已按 NUL 结尾读取的缓冲。
 * @param[in] size 缓冲容量；只读前 HNG_UMH_PATH_HASH_LEN 字节。
 * @return 乘法混合后的路径哈希；空串为 hng_mix64(0)。
 * @note 请求与落地两侧都必须用本函数，且缓冲都按 NUL 结尾读取；
 *       长度上限不同会得到不同哈希。
 */
static __always_inline __u64 hng_umh_hash_path(const char *buf, __u32 size)
{
    __u64 hash = 0;
    if (!buf) {
        return hng_mix64(0);
    }
    for (__u32 i = 0; i < HNG_UMH_PATH_HASH_LEN; ++i) {
        if (i >= size) {
            break;
        }
        unsigned char ch = (unsigned char)buf[i];
        if (ch == '\0') {
            break;
        }
        hash = hash * 31ULL + (__u64)ch;
    }
    return hng_mix64(hash);
}

/**
 * @brief 读取路径串到定长缓冲。
 * @param[out] dst 目标缓冲，写入前整块清零。
 * @param[in] size 目标容量。
 * @param[in] src 源地址；为空时只清零。
 * @return 1 表示因容量不足被截断，否则 0。
 * @note 逐字节读取，避免依赖 bpf_probe_read_kernel_str 的返回语义；读取
 *       失败按已读到 NUL 处理。字符上限与路径哈希一致。
 */
static __always_inline int hng_umh_read_path(char *dst, __u32 size,
                                             const char *src)
{
    if (!dst || size == 0) {
        return 0;
    }
    __builtin_memset(dst, 0, size);
    if (!src) {
        return 0;
    }
    int truncated = 0;

    for (__u32 i = 0; i < HNG_UMH_PATH_HASH_LEN; ++i) {
        char ch = 0;
        if (bpf_probe_read_kernel(&ch, sizeof(ch), src + i) != 0) {
            break;
        }
        if (ch == '\0') {
            break;
        }
        if (i + 1 >= size) {
            truncated = 1;
            break;
        }
        dst[i] = ch;
    }
    return truncated;
}

/**
 * @brief 读取单个 argv 元素到定长缓冲。
 * @param[out] dst 目标缓冲，写入前整块清零。
 * @param[in] size 目标容量。
 * @param[in] src 源地址；为空时只清零。
 * @return 1 表示因容量不足被截断，否则 0。
 * @note 字符上限为 HNG_UMH_ARGV_LEN；读取失败按已读到 NUL 处理。
 */
static __always_inline int hng_umh_read_argv(char *dst, __u32 size,
                                             const char *src)
{
    if (!dst || size == 0) {
        return 0;
    }
    __builtin_memset(dst, 0, size);
    if (!src) {
        return 0;
    }
    int truncated = 0;

    for (__u32 i = 0; i < HNG_UMH_ARGV_LEN; ++i) {
        char ch = 0;
        if (bpf_probe_read_kernel(&ch, sizeof(ch), src + i) != 0) {
            break;
        }
        if (ch == '\0') {
            break;
        }
        if (i + 1 >= size) {
            truncated = 1;
            break;
        }
        dst[i] = ch;
    }
    return truncated;
}

#endif  // HNG_UMH_MAPS_BPF_H_
