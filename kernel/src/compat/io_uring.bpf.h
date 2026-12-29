/**
 * @file io_uring.bpf.h
 * @brief 通过 CO-RE 读取 io_uring 异步工作事件的 rw 字段，字段缺失时返回 0。
 */

#ifndef HNG_COMPAT_IO_URING_BPF_H_
#define HNG_COMPAT_IO_URING_BPF_H_

#include "kernel/src/compat/vmlinux_x86_64.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

/** @brief io_uring_queue_async_work 的可选字段视图，仅供 CO-RE 访问。 */
struct trace_event_raw_io_uring_queue_async_work___hng {
    int rw;
} __attribute__((preserve_access_index));

/**
 * @brief 读取异步工作的 rw 标志。
 * @return 目标内核未提供该字段时，沿用事件载荷默认值 0。
 */
static __always_inline int hng_compat_iou_async_rw(
    const struct trace_event_raw_io_uring_queue_async_work *ctx)
{
    const struct trace_event_raw_io_uring_queue_async_work___hng *view =
        (const struct trace_event_raw_io_uring_queue_async_work___hng *)ctx;
    return bpf_core_field_exists(view->rw) ? BPF_CORE_READ(view, rw) : 0;
}

#endif  // HNG_COMPAT_IO_URING_BPF_H_
