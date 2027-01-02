/**
 * @file workqueue_event_commit.bpf.h
 * @brief workqueue TYPE 的事件提交。
 */
#ifndef HNG_WORKQUEUE_EVENT_COMMIT_BPF_H_
#define HNG_WORKQUEUE_EVENT_COMMIT_BPF_H_

#include "kernel/uapi/events/workqueue_event.h"

#include <bpf/bpf_helpers.h>

/// @brief 提交一条 workqueue 事件记录；空指针不做任何事。
static __always_inline void hng_wq_submit(struct workqueue_event *event)
{
    if (event) {
        bpf_ringbuf_submit(event, 0);
    }
}

#endif  // HNG_WORKQUEUE_EVENT_COMMIT_BPF_H_
