/**
 * @file kthread_maps.bpf.h
 * @brief kthread TYPE 专用的 ringbuf、失败计数与请求者表。
 * @details 仅供 kernel/probes/kthread.bpf.c 使用；一个 TYPE 一个对象、一个
 *          ringbuf，不与 syscall 线共享。
 */
#ifndef HNG_KTHREAD_MAPS_BPF_H_
#define HNG_KTHREAD_MAPS_BPF_H_

#include "kernel/include/corr_allocator.bpf.h"
#include "kernel/include/kthread_event.h"

#include <bpf/bpf_helpers.h>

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
 * @brief kthread_create_on_node 的请求者信息。
 * @details 在 kretprobe 侧按子线程 tid 登记，wake_up_new_task 侧取走并删除。
 * @note requester_start_time 是请求者组长的启动时间（USER_HZ）；表项缺失时
 *       表示请求者未知。
 */
struct hng_kthread_spawn_info {
    __u32 requester_pid;         ///< 请求者 TGID
    __u32 requester_tid;         ///< 请求者线程 tid
    __u32 requester_task_kind;   ///< @see enum hng_task_kind
    __u64 requester_start_time;  ///< 请求者组长启动时间（USER_HZ）
    char requester_comm[16];     ///< 请求者进程名
};

/**
 * @brief 子线程 tid → 请求者身份的补正表。
 * @details key 为 kthread_create_on_node 返回的新任务 tid，value 为请求者身份。
 * @note 普通 HASH 跨 CPU；表项由诞生探针消费删除。未消费的残留条目受
 *       1024 容量上限约束，超出后写入失败但不会覆盖已登记项。
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, struct hng_kthread_spawn_info);
} hng_kthread_spawn SEC(".maps");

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
