/**
 * @file net_maps.bpf.h
 * @brief net TYPE 的 ringbuf、套接字关联表、创建暂存表与计数。
 * @details 仅供 kernel/probes/net.bpf.c 使用；一个 TYPE 一个对象、一个
 *          ringbuf，不与其它采集线共享表。
 */
#ifndef HNG_NET_MAPS_BPF_H_
#define HNG_NET_MAPS_BPF_H_

#include "kernel/include/corr_allocator.bpf.h"
#include "kernel/include/net_event.h"
#include "kernel/include/role_filter.bpf.h"
#include "kernel/include/task_kind.bpf.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

/// @brief 网络事件的 ringbuf，容量 256 KiB。
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} net_events SEC(".maps");

/// @brief ringbuf 预留失败计数；每 CPU 一个 u64。
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} reserve_failures SEC(".maps");

/**
 * @brief 网络关联计数槽位。
 * @note 所有计数都是 PERCPU_ARRAY 的 u64，用户态按 key 求和。
 */
enum hng_net_counter_index {
    HNG_NET_CNT_GATE_SKIPPED          = 0,
    HNG_NET_CNT_SOCK_CREATED          = 1,
    HNG_NET_CNT_SEND_OBSERVED         = 2,
    HNG_NET_CNT_CTRL_OBSERVED         = 3,
    HNG_NET_CNT_CORR_ORPHAN           = 4,
    HNG_NET_CNT_CORR_LOST             = 5,
    HNG_NET_CNT_CORR_MISMATCH         = 6,
    HNG_NET_CNT_CORR_STALE            = 7,
    HNG_NET_CNT_CORR_COLLISION        = 8,
    HNG_NET_CNT_ADDR_UNKNOWN          = 9,
    HNG_NET_CNT_ALLOC_FAILED          = 10,
    HNG_NET_CNT_CTRL_FD_WALK_FAILED   = 11,
    HNG_NET_CNT_CTRL_USER_READ_FAILED = 12,
    HNG_NET_CNT_STATE_REJECT          = 13,
    HNG_NET_CNT_RESERVE_FAILURE       = 14,
    HNG_NET_CNT_MAX                   = 16,
};

/// @brief 计数 map；固定 16 个槽位，未用槽位恒 0。
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, HNG_NET_CNT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} hng_net_counters SEC(".maps");

/// @brief 计一次网络关联计数。
static __always_inline void hng_net_count(__u32 index)
{
    if (index >= HNG_NET_CNT_MAX) {
        return;
    }
    __u64 *counter = bpf_map_lookup_elem(&hng_net_counters, &index);
    if (counter) {
        __sync_fetch_and_add(counter, 1);
    }
}

/// @brief 记录一次 ringbuf 预留失败；只在失败分支调用。
static __always_inline void count_net_reserve_failure(void)
{
    __u32 key       = 0;
    __u64 *failures = bpf_map_lookup_elem(&reserve_failures, &key);
    if (failures) {
        __sync_fetch_and_add(failures, 1);
    }
    hng_net_count(HNG_NET_CNT_RESERVE_FAILURE);
}

/**
 * @brief 套接字关联表项。
 * @details key 是 skc_cookie（非 0 时）或 sk 指针（仅本机查找用）；sk 与
 *          cookie 同时保存，用于复核键是否仍指向同一对象。
 */
struct hng_net_sock_value {
    struct corr_entry corr;  ///< 套接字令牌与创建者快照
    __u64 sk;                ///< struct sock 指针，仅用于本机复核
    __u64 born_ns;           ///< 创建时刻 ktime
    __u64 cookie;            ///< 创建时读到的 skc_cookie
    __u32 sk_uid;            ///< 创建时的 sk_uid
    __u32 family;            ///< 地址族
    __u32 protocol;          ///< sk_protocol
    __u32 flags;             ///< @see enum hng_net_flags
    __u32 generation;        ///< 同一键复用代次
    __u32 pad;               ///< 显式填充，恒 0
};

HNG_STATIC_ASSERT(sizeof(struct hng_net_sock_value) == HNG_NET_SOCK_VALUE_SIZE,
                  "hng_net_sock_value must stay HNG_NET_SOCK_VALUE_SIZE bytes");

/**
 * @brief sock_create_kern 的 enter/return 暂存项。
 * @details key 是发起线程 tid；return 侧据此取回 struct socket **res。
 */
struct hng_net_create_value {
    __u64 res;       ///< struct socket **res 的内核地址
    __u64 start_ts;  ///< enter 时刻 ktime
    __u32 family;    ///< 入参 family
    __u32 type;      ///< 入参 type
    __u32 protocol;  ///< 入参 protocol
    __u32 pad;       ///< 显式填充，恒 0
};

HNG_STATIC_ASSERT(sizeof(struct hng_net_create_value) ==
                      HNG_NET_CREATE_VALUE_SIZE,
                  "hng_net_create_value must stay HNG_NET_CREATE_VALUE_SIZE "
                  "bytes");

/**
 * @brief skc_cookie 或 sk 指针 → 套接字令牌；LRU 兜底 socket 无销毁探针。
 * @note 容量 4096；插入使用 BPF_NOEXIST，同键复用按代次重写。
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, struct hng_net_sock_value);
} hng_net_sock SEC(".maps");

/**
 * @brief tid → sock_create_kern 暂存项；容量 1024。
 * @note enter 写入，return 读取并删除；未配对时靠 LRU 回收。
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, struct hng_net_create_value);
} hng_net_create SEC(".maps");

/**
 * @brief 把套接字表项转换成事件关联块。
 * @param[out] corr 事件关联块。
 * @param[in] entry 套接字表项；为空时输出 ORPHAN 空令牌。
 * @param[in] match_type 本次提交的关联依据。
 */
static __always_inline void hng_net_corr_from_sock(
    struct event_corr *corr, const struct hng_net_sock_value *entry,
    __u8 match_type)
{
    if (!corr) {
        return;
    }
    __builtin_memset(corr, 0, sizeof(*corr));
    corr->kind = CORR_KIND_SOCKET;
    if (!entry) {
        corr->match_type = CORR_MATCH_ORPHAN;
        return;
    }
    corr->id                   = entry->corr.id;
    corr->initiator_pid        = entry->corr.initiator_pid;
    corr->initiator_start_time = entry->corr.initiator_start_time;
    corr->match_type           = match_type;
}

/**
 * @brief 用当前任务填写一个没有表项的 ORPHAN 关联块。
 * @param[out] corr 事件关联块；只保留发起者快照，id 恒 0。
 */
static __always_inline void hng_net_corr_orphan(struct event_corr *corr)
{
    hng_net_corr_from_sock(corr, NULL, CORR_MATCH_ORPHAN);
    if (!corr) {
        return;
    }
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task) {
        return;
    }
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    if (!leader) {
        return;
    }
    corr->initiator_pid = BPF_CORE_READ(leader, tgid);
    corr->initiator_start_time =
        BPF_CORE_READ(leader, start_boottime) / NSEC_PER_USER_HZ;
}

#endif  // HNG_NET_MAPS_BPF_H_
