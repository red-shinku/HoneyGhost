/**
 * @file umh_event_commit.bpf.h
 * @brief umh TYPE 的事件提交。
 */
#ifndef HNG_UMH_EVENT_COMMIT_BPF_H_
#define HNG_UMH_EVENT_COMMIT_BPF_H_

#include "kernel/uapi/events/umh_event.h"

#include <bpf/bpf_helpers.h>

/// @brief 提交一条 UMH 事件记录；空指针不做任何事。
static __always_inline void hng_umh_submit(struct umh_event *event)
{
    if (event) {
        bpf_ringbuf_submit(event, 0);
    }
}

#endif  // HNG_UMH_EVENT_COMMIT_BPF_H_
