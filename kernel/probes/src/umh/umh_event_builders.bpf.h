/**
 * @file umh_event_builders.bpf.h
 * @brief umh TYPE 的定长事件预留、头填写与关联块填写。
 */
#ifndef HNG_UMH_EVENT_BUILDERS_BPF_H_
#define HNG_UMH_EVENT_BUILDERS_BPF_H_

#include "kernel/event_model/include/event_head.bpf.h"
#include "kernel/uapi/events/umh_event.h"
#include "kernel/probes/src/umh/umh_maps.bpf.h"

#include <bpf/bpf_helpers.h>

/// @brief 预留一条 UMH_REQUEST 记录并清零载荷。
static __always_inline struct umh_event *hng_umh_reserve_request(void)
{
    struct umh_event *event = bpf_ringbuf_reserve(
        &umh_events,
        sizeof(struct umh_event_head) + sizeof(struct umh_request_event), 0);
    if (!event) {
        count_umh_reserve_failure();
        return NULL;
    }
    __builtin_memset(&event->request_event, 0, sizeof(event->request_event));
    return event;
}

/// @brief 预留一条 UMH_EXEC 记录并清零载荷。
static __always_inline struct umh_event *hng_umh_reserve_exec(void)
{
    struct umh_event *event = bpf_ringbuf_reserve(
        &umh_events,
        sizeof(struct umh_event_head) + sizeof(struct umh_exec_event), 0);
    if (!event) {
        count_umh_reserve_failure();
        return NULL;
    }
    __builtin_memset(&event->exec_event, 0, sizeof(event->exec_event));
    return event;
}

/**
 * @brief 按主体任务填写 UMH 事件头并清空关联块。
 * @param[out] hdr 待填写的事件头。
 * @param[in] subject 事件主体任务。
 * @param[in] subtype 事件 SUBTYPE。
 */
static __always_inline void hng_umh_init_head(struct umh_event_head *hdr,
                                              struct task_struct *subject,
                                              enum umh_event_type subtype)
{
    if (!hdr || !subject) {
        return;
    }
    init_event_head_self(&hdr->head, subject);
    struct task_struct *parent = BPF_CORE_READ(subject, real_parent);
    init_event_head_parent(&hdr->head, parent);
    hdr->head.type = HNG_EVENT_UMH;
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
static __always_inline void hng_umh_corr_from_entry(
    struct event_corr *corr, const struct corr_entry *entry, __u8 match_type)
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
    corr->kind                 = CORR_KIND_UMH;
    corr->match_type           = match_type;
    corr->flags                = 0;
    corr->initiator_start_time = entry->initiator_start_time;
}

#endif  // HNG_UMH_EVENT_BUILDERS_BPF_H_
