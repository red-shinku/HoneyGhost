/**
 * @file net_event_commit.bpf.h
 * @brief net TYPE 的事件提交。
 */
#ifndef HNG_NET_EVENT_COMMIT_BPF_H_
#define HNG_NET_EVENT_COMMIT_BPF_H_

#include "kernel/uapi/events/net_event.h"

#include <bpf/bpf_helpers.h>

/// @brief 提交一条网络事件记录；空指针不做任何事。
static __always_inline void hng_net_submit(struct net_event *event)
{
    if (event) {
        bpf_ringbuf_submit(event, 0);
    }
}

#endif  // HNG_NET_EVENT_COMMIT_BPF_H_
