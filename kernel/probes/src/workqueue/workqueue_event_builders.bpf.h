/**
 * @file workqueue_event_builders.bpf.h
 * @brief workqueue TYPE 的定长事件预留、头填写与关联块填写。
 */
#ifndef HNG_WORKQUEUE_EVENT_BUILDERS_BPF_H_
#define HNG_WORKQUEUE_EVENT_BUILDERS_BPF_H_

#include "kernel/event_model/include/event_head.bpf.h"
#include "kernel/uapi/events/workqueue_event.h"
#include "kernel/probes/src/workqueue/workqueue_maps.bpf.h"

#include <bpf/bpf_helpers.h>

/// @brief 预留一条 WORKQUEUE_ENQUEUE 记录并清零载荷。
static __always_inline struct workqueue_event *hng_wq_reserve_enqueue(void)
{
    struct workqueue_event *event =
        bpf_ringbuf_reserve(&workqueue_events,
                            sizeof(struct workqueue_event_head) +
                                sizeof(struct workqueue_lifecycle_event),
                            0);
    if (!event) {
        count_workqueue_reserve_failure();
        return NULL;
    }
    __builtin_memset(&event->enqueue_event, 0, sizeof(event->enqueue_event));
    return event;
}

/// @brief 预留一条 WORKQUEUE_EXECUTE_START 记录并清零载荷。
static __always_inline struct workqueue_event *hng_wq_reserve_execute_start(void)
{
    struct workqueue_event *event =
        bpf_ringbuf_reserve(&workqueue_events,
                            sizeof(struct workqueue_event_head) +
                                sizeof(struct workqueue_lifecycle_event),
                            0);
    if (!event) {
        count_workqueue_reserve_failure();
        return NULL;
    }
    __builtin_memset(&event->execute_start_event, 0,
                     sizeof(event->execute_start_event));
    return event;
}

/// @brief 预留一条 WORKQUEUE_EXECUTE_END 记录并清零载荷。
static __always_inline struct workqueue_event *hng_wq_reserve_execute_end(void)
{
    struct workqueue_event *event =
        bpf_ringbuf_reserve(&workqueue_events,
                            sizeof(struct workqueue_event_head) +
                                sizeof(struct workqueue_execute_end_event),
                            0);
    if (!event) {
        count_workqueue_reserve_failure();
        return NULL;
    }
    __builtin_memset(&event->execute_end_event, 0,
                     sizeof(event->execute_end_event));
    return event;
}

/**
 * @brief 按主体任务填写 workqueue 事件头并清空关联块。
 * @param[out] hdr 待填写的事件头。
 * @param[in] subject 事件主体任务。
 * @param[in] subtype 事件 SUBTYPE。
 */
static __always_inline void hng_wq_init_head(struct workqueue_event_head *hdr,
                                             struct task_struct *subject,
                                             enum workqueue_event_type subtype)
{
    if (!hdr || !subject) {
        return;
    }
    init_event_head_self(&hdr->head, subject);
    struct task_struct *parent = BPF_CORE_READ(subject, real_parent);
    init_event_head_parent(&hdr->head, parent);
    hdr->head.type = HNG_EVENT_WORKQUEUE;
    hdr->head.ret  = 0;
    hdr->subtype   = (__u32)subtype;
    hdr->pad       = 0;
    __builtin_memset(&hdr->corr, 0, sizeof(hdr->corr));
}

/**
 * @brief 把局部表项转换为事件关联块。
 * @param[out] corr 事件关联块。
 * @param[in] entry 局部表项；为空时输出全 0。
 * @param[in] match_type 本次提交的关联依据。
 */
static __always_inline void hng_wq_corr_from_entry(struct event_corr *corr,
                                                   const struct corr_entry *entry,
                                                   __u8 match_type)
{
    if (!corr) {
        return;
    }
    __builtin_memset(corr, 0, sizeof(*corr));
    if (!entry) {
        return;
    }
    corr->id                   = entry->id;
    corr->parent_id            = entry->parent_id;
    corr->initiator_pid        = entry->initiator_pid;
    corr->kind                 = CORR_KIND_WORK_ITEM;
    corr->match_type           = match_type;
    corr->flags                = 0;
    corr->initiator_start_time = entry->initiator_start_time;
}

/**
 * @brief 用任务本地栈帧填写关联块。
 * @param[out] corr 事件关联块。
 * @param[in] frame 栈帧；为空时输出全 0。
 * @param[in] match_type 本次提交的关联依据。
 */
static __always_inline void hng_wq_corr_from_frame(struct event_corr *corr,
                                                   const struct event_corr *frame,
                                                   __u8 match_type)
{
    if (!corr) {
        return;
    }
    if (!frame) {
        __builtin_memset(corr, 0, sizeof(*corr));
        return;
    }
    *corr            = *frame;
    corr->kind       = CORR_KIND_WORK_ITEM;
    corr->match_type = match_type;
    corr->flags      = 0;
}

#endif  // HNG_WORKQUEUE_EVENT_BUILDERS_BPF_H_
