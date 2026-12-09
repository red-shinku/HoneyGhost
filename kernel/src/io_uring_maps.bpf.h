/**
 * @file io_uring_maps.bpf.h
 * @brief io_uring TYPE 的 ringbuf、局部关联表、关注表与计数。
 * @details 仅供 kernel/probes/io_uring.bpf.c 使用；一个 TYPE 一个对象、
 *          一个 ringbuf，不与其它采集线共享表。
 * @author red_shinku
 * @date 2026.12.07
 */
#ifndef HNG_IO_URING_MAPS_BPF_H_
#define HNG_IO_URING_MAPS_BPF_H_

#include "kernel/include/corr_allocator.bpf.h"
#include "kernel/include/corr_task_stack.bpf.h"
#include "kernel/include/io_uring_event.h"
#include "kernel/include/role_filter.bpf.h"
#include "kernel/include/task_kind.bpf.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

/// @brief io_uring 事件的 ringbuf，容量 256 KiB。
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} io_uring_events SEC(".maps");

/// @brief ringbuf 预留失败计数；每 CPU 一个 u64。
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} reserve_failures SEC(".maps");

/**
 * @brief io_uring 关联计数槽位。
 * @note 所有计数都是 PERCPU_ARRAY 的 u64，用户态按 key 求和。
 */
enum hng_iou_counter_index {
    HNG_IOU_CNT_GATE_SUPPRESSED     = 0,
    HNG_IOU_CNT_RING_WATCHED        = 1,
    HNG_IOU_CNT_SUBMIT_SUBMITTED    = 2,
    HNG_IOU_CNT_SUBMIT_SUPPRESSED   = 3,
    HNG_IOU_CNT_CORR_ORPHAN         = 4,
    HNG_IOU_CNT_CORR_LOST           = 5,
    HNG_IOU_CNT_CORR_COLLISION      = 6,
    HNG_IOU_CNT_STATE_REJECT        = 7,
    HNG_IOU_CNT_STACK_MISMATCH      = 8,
    HNG_IOU_CNT_REQ_FAILED          = 9,
    HNG_IOU_CNT_RESERVE_FAILURE     = 10,
    /// 被抑制 opcode 的后续跳：async_start / complete / req_failed；
    /// 不属于关联丢失，不计入 corr_orphan。
    HNG_IOU_CNT_SUPPRESSED_TERMINAL = 11,
    HNG_IOU_CNT_MAX                 = 16,
};

/// @brief 计数 map；固定 16 个槽位，未用槽位恒 0。
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, HNG_IOU_CNT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} hng_iou_counters SEC(".maps");

/// @brief 计一次 io_uring 关联计数。
static __always_inline void hng_iou_count(__u32 index)
{
    if (index >= HNG_IOU_CNT_MAX) {
        return;
    }
    __u64 *counter = bpf_map_lookup_elem(&hng_iou_counters, &index);
    if (counter) {
        __sync_fetch_and_add(counter, 1);
    }
}

/// @brief 记录一次 ringbuf 预留失败；只在失败分支调用。
static __always_inline void count_io_uring_reserve_failure(void)
{
    __u32 key       = 0;
    __u64 *failures = bpf_map_lookup_elem(&reserve_failures, &key);
    if (failures) {
        __sync_fetch_and_add(failures, 1);
    }
    hng_iou_count(HNG_IOU_CNT_RESERVE_FAILURE);
}

/**
 * @brief ring 关注来源位。
 * @details 位值随 ring 关注表与 register 事件载荷下发，只增不改。
 */
enum hng_iou_watch_flags {
    HNG_IOU_WATCH_SQPOLL      = 1,  ///< 建环使用 IORING_SETUP_SQPOLL
    HNG_IOU_WATCH_PERSONALITY = 2,  ///< 注册过 personality
    HNG_IOU_WATCH_FIXED_FILES = 4,  ///< 注册/更新过固定文件
    HNG_IOU_WATCH_BUFFERS     = 8,  ///< 注册/更新过缓冲区
};

/**
 * @brief ring 创建时记录的关注标记。
 * @details generation 与 hng_iou_rings 表项对应，防止 ctx 指针复用后旧表项
 *          仍被当成当前生命周期。
 */
struct hng_iou_watch_value {
    __u32 generation;  ///< 对应 ring 表项的代次
    __u32 flags;       ///< @see enum hng_iou_watch_flags
    __u32 owner_pid;   ///< ring 属主 TGID
    __u32 pad;         ///< 显式填充，恒 0
};

HNG_STATIC_ASSERT(sizeof(struct hng_iou_watch_value) == 16,
                  "hng_iou_watch_value must stay 16 bytes");

/**
 * @brief ring 表项。
 * @details corr.id 是 ring 令牌；generation 在同一 ctx 指针复用时自增。
 */
struct hng_iou_ring_value {
    struct corr_entry corr;  ///< ring 令牌与属主快照
    __u64 created_ts;        ///< 建环时刻 ktime
    __u32 generation;        ///< 同一 ctx 指针的复用代次
    __u32 flags;             ///< io_ring_ctx::flags
    __u32 sq_entries;        ///< SQ 深度
    __u32 cq_entries;        ///< CQ 深度
    __u32 sq_thread_idle;    ///< SQPOLL 空闲毫秒数
    __u32 sq_thread_pid;     ///< SQPOLL 线程 tid；未知为 0
    __u32 submitter_pid;     ///< 建环任务 TGID
    __u32 pad;               ///< 显式填充，恒 0
};

HNG_STATIC_ASSERT(sizeof(struct hng_iou_ring_value) == 96,
                  "hng_iou_ring_value must stay 96 bytes");

/**
 * @brief 请求表项。
 * @details 键是 io_kiocb 指针；状态只由提交、异步开始与终态路径驱动。
 */
struct hng_iou_req_value {
    struct corr_entry corr;  ///< 请求令牌与发起者快照
    __u64 ctx;               ///< 提交时读取的 req->ctx
    __u64 user_data;         ///< 提交时读取的 user_data
    __u64 async_start_ts;    ///< 异步开始时刻；0 表示未进入异步
    __u32 opcode;            ///< 提交时读取的 req->opcode
    __u32 flags;             ///< 提交 tracepoint 的 flags
    __u32 ring_generation;   ///< 所属 ring 表项代次
    __u32 pad;               ///< 显式填充，恒 0
};

HNG_STATIC_ASSERT(sizeof(struct hng_iou_req_value) == 96,
                  "hng_iou_req_value must stay 96 bytes");

/**
 * @brief 关注 ring 表；key 是 io_ring_ctx 指针。
 * @note 只有该表命中且代次与 ring 表项一致的 ctx 才放行后续事件。
 * @note 普通 ring 在建环时自动加入关注表，作为后续 submit/complete 的统一
 *       闸门；ring 关闭没有稳定探针，故采用 LRU 淘汰，避免长期进程反复建环
 *       填满表后让新 ring 静默失去可见性。
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, struct hng_iou_watch_value);
} hng_iou_watch SEC(".maps");

/**
 * @brief ctx 指针 → ring 令牌与属主快照；LRU 兜底 ring 关闭无探针的缺失。
 * @note 容量 1024；插入使用 BPF_NOEXIST，同键复用按代次重写。
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, struct hng_iou_ring_value);
} hng_iou_rings SEC(".maps");

/**
 * @brief req 指针 → 请求令牌与状态；容量 4096。
 * @note 插入使用 BPF_NOEXIST，终态路径立即删除，30 s 兜底判旧。
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, struct hng_iou_req_value);
} hng_iou_reqs SEC(".maps");

/**
 * @brief 把 hng_iou_rings 表项转换成事件关联块。
 * @see hng_iou_rings
 * @param[out] corr 事件关联块。
 * @param[in] ring ring 表项；为空时输出全 0。
 * @param[in] match_type 本次提交的关联依据。
 */
static __always_inline void hng_iou_corr_from_ring(
    struct event_corr *corr, const struct hng_iou_ring_value *ring,
    __u8 match_type)
{
    if (!corr) {
        return;
    }
    __builtin_memset(corr, 0, sizeof(*corr));
    if (!ring) {
        return;
    }
    corr->id                   = ring->corr.id;
    corr->parent_id            = ring->corr.parent_id;
    corr->initiator_pid        = ring->corr.initiator_pid;
    corr->kind                 = CORR_KIND_IO_URING_RING;
    corr->match_type           = match_type;
    corr->flags                = 0;
    corr->initiator_start_time = ring->corr.initiator_start_time;
}

/**
 * @brief 把 ring 属主快照填进请求表项。
 * @param[out] entry 待填写的请求表项。
 * @param[in] id 已分配的请求令牌。
 * @param[in] now 当前 ktime。
 * @param[in] ring ring 表项；为空时退回当前任务身份。
 * @note 请求的发起者是 ring 属主，不是执行 io-wq/SQPOLL 的线程。
 */
static __always_inline void hng_iou_req_entry_init(
    struct corr_entry *entry, __u64 id, __u64 now,
    const struct hng_iou_ring_value *ring)
{
    if (!entry) {
        return;
    }
    hng_corr_entry_init(entry, id, now, CORR_S_QUEUED, CORR_MATCH_PTR);
    if (ring && ring->corr.initiator_pid != 0) {
        entry->initiator_pid        = ring->corr.initiator_pid;
        entry->initiator_start_time = ring->corr.initiator_start_time;
    }
}

#endif  // HNG_IO_URING_MAPS_BPF_H_
