/**
 * @file kthread_event_commit.bpf.h
 * @brief kthread TYPE 的事件提交。
 * @details 探针通过 hng_kthread_reserve_* 取得定长记录并填写后，调用本头的
 *          helper 提交到 kthread_events。
 */
#ifndef HNG_KTHREAD_EVENT_COMMIT_BPF_H_
#define HNG_KTHREAD_EVENT_COMMIT_BPF_H_

#include "kernel/uapi/events/kthread_event.h"

#include <bpf/bpf_helpers.h>

/**
 * @brief 提交一条 kthread 事件记录。
 * @param[in] event 已填写的记录；为 NULL 时不做任何事。
 * @note 记录长度由预留时的 SUBTYPE 决定，提交后所有权交给 ringbuf。
 */
static __always_inline void hng_kthread_submit(struct kthread_event *event)
{
    if (event) {
        bpf_ringbuf_submit(event, 0);
    }
}

#endif  // HNG_KTHREAD_EVENT_COMMIT_BPF_H_
