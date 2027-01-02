/**
 * @file workqueue_maps.bpf.h
 * @brief workqueue TYPE 的 ringbuf、关联表、关注表与计数。
 * @details 仅供 kernel/probes/workqueue.bpf.c 使用；一个 TYPE 一个对象、
 *          一个 ringbuf，不与其它采集线共享表。
 */
#ifndef HNG_WORKQUEUE_MAPS_BPF_H_
#define HNG_WORKQUEUE_MAPS_BPF_H_

#include "kernel/local_corr/include/corr_allocator.bpf.h"
#include "kernel/local_corr/include/corr_task_stack.bpf.h"
#include "kernel/probes/src/common/role_filter.bpf.h"
#include "kernel/event_model/include/task_kind.bpf.h"
#include "kernel/uapi/events/workqueue_event.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

/// @brief workqueue 事件的 ringbuf，容量 256 KiB。
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} workqueue_events SEC(".maps");

/// @brief ringbuf 预留失败计数；每 CPU 一个 u64。
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} reserve_failures SEC(".maps");

/**
 * @brief workqueue 关联计数槽位。
 * @note 所有计数都是 PERCPU_ARRAY 的 u64，用户态按 key 求和。
 */
enum hng_wq_counter_index {
    HNG_WQ_CNT_GATE_SUPPRESSED = 0,
    HNG_WQ_CNT_ADMITTED        = 1,
    HNG_WQ_CNT_EXECUTE_HIT     = 2,
    HNG_WQ_CNT_CORR_STALE      = 3,
    HNG_WQ_CNT_CORR_ORPHAN     = 4,
    HNG_WQ_CNT_CORR_COLLISION  = 5,
    HNG_WQ_CNT_CORR_ABORT      = 6,
    HNG_WQ_CNT_STATE_REJECT    = 7,
    HNG_WQ_CNT_CHAIN_REJECT    = 8,
    HNG_WQ_CNT_FUNC_MISMATCH   = 9,
    HNG_WQ_CNT_STACK_MISMATCH  = 10,
    HNG_WQ_CNT_DEPTH_OVERFLOW  = 11,
    HNG_WQ_CNT_ALLOC_FAILED    = 12,
    HNG_WQ_CNT_MAX             = 16,
};

/// @brief 计数 map；固定 16 个槽位，未用槽位恒 0。
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, HNG_WQ_CNT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} hng_wq_counters SEC(".maps");

/// @brief 计一次 workqueue 关联计数。
static __always_inline void hng_wq_count(__u32 index)
{
    if (index >= HNG_WQ_CNT_MAX) {
        return;
    }
    __u64 *counter = bpf_map_lookup_elem(&hng_wq_counters, &index);
    if (counter) {
        __sync_fetch_and_add(counter, 1);
    }
}

/// @brief 记录一次 ringbuf 预留失败；只在失败分支调用。
static __always_inline void count_workqueue_reserve_failure(void)
{
    __u32 key       = 0;
    __u64 *failures = bpf_map_lookup_elem(&reserve_failures, &key);
    if (failures) {
        __sync_fetch_and_add(failures, 1);
    }
}

/**
 * @brief 延迟工作的 timer 表项。
 * @details 只保存装载时的令牌；到期由 delayed_work_timer_fn 交接。
 */
struct hng_wq_timer_value {
    struct corr_entry corr;  ///< 令牌与发起者快照
};

HNG_STATIC_ASSERT(sizeof(struct hng_wq_timer_value) == 56,
                  "hng_wq_timer_value must stay 56 bytes");

/**
 * @brief 定时器回调向入队侧交接的表项。
 * @details 只在定时器回调与入队之间做一次性交接，入队命中即删。
 */
struct hng_wq_claimed_value {
    struct corr_entry corr;  ///< 定时器装载时分配的令牌
    __u64 function;          ///< 交接时读取的 work->func
};

HNG_STATIC_ASSERT(sizeof(struct hng_wq_claimed_value) == 64,
                  "hng_wq_claimed_value must stay 64 bytes");

/**
 * @brief 已入队工作项表项。
 * @details 关联表兼作采集闸门：只有该表命中的 execute_start 才提交。
 */
struct hng_wq_pending_value {
    struct corr_entry corr;  ///< 令牌与发起者快照
    __u64 function;          ///< work->func
    __u64 queued_ts;         ///< 入队时刻 ktime
    __u32 req_cpu;           ///< 请求 CPU
    __u32 flags;             ///< @see enum hng_wq_flags
    char wq_name[32];        ///< 队列名
};

HNG_STATIC_ASSERT(sizeof(struct hng_wq_pending_value) == 112,
                  "hng_wq_pending_value must stay 112 bytes");

/**
 * @brief 正在执行的工作项表项。
 * @details 执行事件没有队列名字段，因此从入队项把载荷所需字段带过来。
 */
struct hng_wq_running_value {
    struct corr_entry corr;  ///< 令牌与发起者快照
    char wq_name[32];        ///< 队列名
    __u64 func_id;           ///< function 的混合值
    __u64 start_ts;          ///< execute_start 的 ktime
    __u32 flags;             ///< @see enum hng_wq_flags
    __u32 pushed;            ///< 该执行项已成功压入任务栈
};

HNG_STATIC_ASSERT(sizeof(struct hng_wq_running_value) == 112,
                  "hng_wq_running_value must stay 112 bytes");
HNG_STATIC_ASSERT(__builtin_offsetof(struct hng_wq_running_value, pushed) == 108,
                  "hng_wq_running_value.pushed must stay at offset 108");

/**
 * @brief work 指针 → 已入队表项；普通 HASH 跨 CPU。
 * @note 容量 8192，插入使用 BPF_NOEXIST，冲突时按 §4.2 判旧或拒绝。
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);
    __type(value, struct hng_wq_pending_value);
} hng_wq_pending SEC(".maps");

/**
 * @brief delayed_work 的 timer 指针 → ARM 表项。
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, struct hng_wq_timer_value);
} hng_wq_timer SEC(".maps");

/**
 * @brief work 指针 → 定时器交接表项；LRU，跨 CPU。
 * @note 只在定时器回调与入队之间做一次性交接，命中即删。
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, struct hng_wq_claimed_value);
} hng_wq_claimed SEC(".maps");

/**
 * @brief 执行线程 tid → 正在执行表项。
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, struct hng_wq_running_value);
} hng_wq_running SEC(".maps");

/// @brief 函数地址 → 关注标记；key 是 work->func。
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);
    __type(value, __u32);
} hng_wq_func_watch SEC(".maps");

/// @brief 模块 text 页 → 关注标记；key 是 func >> 12。
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u32);
    __type(value, __u32);
} hng_wq_page_watch SEC(".maps");

/// @brief 队列名前缀 → 关注标记；LPM trie。
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 256);
    __type(key, struct hng_wq_name_key);
    __type(value, __u32);
} hng_wq_name_watch SEC(".maps");

/**
 * @brief 判定函数是否命中关注表或模块 text 页。
 * @param function work->func。
 * @return 命中为 true。
 */
static __always_inline int hng_wq_function_watched(__u64 function)
{
    if (!function) {
        return 0;
    }
    if (bpf_map_lookup_elem(&hng_wq_func_watch, &function)) {
        return 1;
    }
    __u32 page = (__u32)(function >> 12);
    return bpf_map_lookup_elem(&hng_wq_page_watch, &page) != NULL;
}

/**
 * @brief 判定队列名是否命中前缀白名单。
 * @param name 队列名；可为空。
 * @return 命中为 true。
 * @note 名称按有界长度计算前缀，不要求调用方以 NUL 结尾。
 */
static __always_inline int hng_wq_name_watched(const char *name)
{
    if (!name) {
        return 0;
    }
    struct hng_wq_name_key key = {};
    __u32 len                  = 0;
#pragma unroll
    for (__u32 i = 0; i < 31; ++i) {
        char ch = name[i];
        if (ch == '\0') {
            break;
        }
        key.data[i] = ch;
        ++len;
    }
    if (len == 0) {
        return 0;
    }
    key.prefixlen = len * 8;
    return bpf_map_lookup_elem(&hng_wq_name_watch, &key) != NULL;
}

/**
 * @brief 判定普通入队是否应放行。
 * @param name 队列名。
 * @param function work->func。
 * @param[out] flags 输出命中的来源标志。
 * @return 放行为 true。
 * @note 先按忽略名单排除；用户上下文只记来源位，其余需命中队列名或函数
 *       关注表。
 */
static __always_inline int hng_wq_admit(const char *name, __u64 function,
                                        __u32 *flags)
{
    __u32 result = 0;
    if (!hng_should_collect()) {
        if (flags) {
            *flags = 0;
        }
        return 0;
    }
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (task && hng_task_kind(task) == TASK_USER) {
        result |= HNG_WQ_F_USER_CTX;
    }
    if (hng_wq_name_watched(name)) {
        result |= HNG_WQ_F_WQ_WATCHED;
    }
    if (hng_wq_function_watched(function)) {
        result |= HNG_WQ_F_FUNC_WATCHED;
    }
    if (flags) {
        *flags = result;
    }
    return result != 0;
}

#endif  // HNG_WORKQUEUE_MAPS_BPF_H_
