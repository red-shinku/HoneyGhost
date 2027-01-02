/**
 * @file kthread_maps.bpf.h
 * @brief kthread TYPE 专用的 ringbuf、失败计数与创建者登记表。
 * @details 仅供 kernel/probes/kthread.bpf.c 使用；一个 TYPE 一个对象、一个
 *          ringbuf，不与 syscall 线共享。
 */
#ifndef HNG_KTHREAD_MAPS_BPF_H_
#define HNG_KTHREAD_MAPS_BPF_H_

#include "kernel/local_corr/include/corr_allocator.bpf.h"
#include "kernel/uapi/events/kthread_event.h"

#include <bpf/bpf_helpers.h>

/// @brief kthreadd 的全局 pid；kthread_create 的请求由它代办。
#define HNG_KTHREADD_PID 2

/**
 * @brief 内核线程事件的 ringbuf。
 * @details 承载 KTHREAD_BIRTH/EXIT/RENAME 三种定长记录，容量 128 KiB。
 */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 128 * 1024);
} kthread_events SEC(".maps");

/**
 * @brief kthread ringbuf 预留失败计数；每 CPU 一个 u64，用户态按 CPU 求和。
 * @note 失败包括 ringbuf 满与 NMI 上下文拿不到锁。
 */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} reserve_failures SEC(".maps");

/**
 * @brief kthread_create_on_node 的请求者键。
 * @details 请求者按 (threadfn, data) 登记；kthreadd 在 kernel_thread 入口用
 *          同一对值取回，再按线程名转交给诞生探针。
 * @note 两个字段取 struct kthread_create_info 的同名字段。
 */
struct hng_kthread_requester_key {
    __u64 threadfn;  ///< 线程函数
    __u64 data;      ///< 线程函数入参
};

HNG_STATIC_ASSERT(sizeof(struct hng_kthread_requester_key) == 16,
                  "hng_kthread_requester_key must stay 16 bytes");

/**
 * @brief 内核线程创建者的身份快照。
 * @note pid/start_time 取请求者组长身份，tid 取发起请求的线程。
 * @note pad 为显式填充，恒 0。
 */
struct hng_kthread_requester_info {
    __u32 pid;         ///< 请求者组长 TGID
    __u32 tid;         ///< 请求者线程 tid
    __u32 task_kind;   ///< 请求者的 @see enum hng_task_kind
    __u32 pad;         ///< 显式填充，恒 0
    __u64 start_time;  ///< 请求者组长启动时间（USER_HZ）
    char comm[16];     ///< 请求者进程名
};

HNG_STATIC_ASSERT(sizeof(struct hng_kthread_requester_info) == 40,
                  "hng_kthread_requester_info must stay 40 bytes");

/**
 * @brief (threadfn, data) → 请求者身份；LRU 兜底未消费的登记。
 * @note 由 kprobe/kthread_create_on_node 入口写入，kernel_thread 入口命中后
 *       删除；未命中时诞生事件按无请求者处理。容量 1024。
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1024);
    __type(key, struct hng_kthread_requester_key);
    __type(value, struct hng_kthread_requester_info);
} hng_kthread_requester SEC(".maps");

/**
 * @brief 线程名 → 请求者身份；诞生探针按子线程 comm 命中。
 * @note 由 kernel_thread 入口写入，wake_up_new_task 命中后删除。容量 256；
 *       同名线程后写者覆盖先写者，未命中的诞生事件退回 ORPHAN。
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 256);
    __type(key, char[16]);
    __type(value, struct hng_kthread_requester_info);
} hng_kthread_pending SEC(".maps");

/**
 * @brief 记录一次 kthread ringbuf 预留失败；只在失败分支调用。
 * @note 与 syscall 线的 count_reserve_failure 分开命名，避免同一对象内重名。
 */
static __always_inline void count_kthread_reserve_failure(void)
{
    __u32 key       = 0;
    __u64 *failures = bpf_map_lookup_elem(&reserve_failures, &key);
    if (failures) {
        __sync_fetch_and_add(failures, 1);
    }
}

#endif  // HNG_KTHREAD_MAPS_BPF_H_
