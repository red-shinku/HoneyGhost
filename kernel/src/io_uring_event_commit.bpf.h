/**
 * @file io_uring_event_commit.bpf.h
 * @brief io_uring TYPE 的事件提交。
 * @author red_shinku
 * @date 2026.12.07
 */
#ifndef HNG_IO_URING_EVENT_COMMIT_BPF_H_
#define HNG_IO_URING_EVENT_COMMIT_BPF_H_

#include "kernel/uapi/events/io_uring_event.h"

#include <bpf/bpf_helpers.h>

/// @brief 提交一条 io_uring 事件记录；空指针不做任何事。
static __always_inline void hng_iou_submit(struct io_uring_event *event)
{
    if (event) {
        bpf_ringbuf_submit(event, 0);
    }
}

#endif  // HNG_IO_URING_EVENT_COMMIT_BPF_H_
