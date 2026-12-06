/**
 * @file io_uring_event_builders.bpf.h
 * @brief io_uring TYPE 的定长事件预留、事件头填写与关联块填写。
 * @author red_shinku
 * @date 2026.12.07
 */
#ifndef HNG_IO_URING_EVENT_BUILDERS_BPF_H_
#define HNG_IO_URING_EVENT_BUILDERS_BPF_H_

#include "kernel/include/io_uring_event.h"
#include "kernel/src/io_uring_maps.bpf.h"

#include <bpf/bpf_helpers.h>

/// @brief 预留一条 IO_URING_RING_CREATE 记录并清零载荷。
static __always_inline struct io_uring_event *hng_iou_reserve_ring_create(void)
{
    struct io_uring_event *event =
        bpf_ringbuf_reserve(&io_uring_events,
                            sizeof(struct io_uring_event_head) +
                                sizeof(struct io_uring_ring_create_event),
                            0);
    if (!event) {
        count_io_uring_reserve_failure();
        return NULL;
    }
    __builtin_memset(&event->ring_create_event, 0,
                     sizeof(event->ring_create_event));
    return event;
}

/// @brief 预留一条 IO_URING_REGISTER 记录并清零载荷。
static __always_inline struct io_uring_event *hng_iou_reserve_register(void)
{
    struct io_uring_event *event =
        bpf_ringbuf_reserve(&io_uring_events,
                            sizeof(struct io_uring_event_head) +
                                sizeof(struct io_uring_register_event),
                            0);
    if (!event) {
        count_io_uring_reserve_failure();
        return NULL;
    }
    __builtin_memset(&event->register_event, 0, sizeof(event->register_event));
    return event;
}

/// @brief 预留一条 IO_URING_SUBMIT 记录并清零载荷。
static __always_inline struct io_uring_event *hng_iou_reserve_submit(void)
{
    struct io_uring_event *event = bpf_ringbuf_reserve(
        &io_uring_events,
        sizeof(struct io_uring_event_head) + sizeof(struct io_uring_submit_event),
        0);
    if (!event) {
        count_io_uring_reserve_failure();
        return NULL;
    }
    __builtin_memset(&event->submit_event, 0, sizeof(event->submit_event));
    return event;
}

/// @brief 预留一条 IO_URING_ASYNC_START 记录并清零载荷。
static __always_inline struct io_uring_event *hng_iou_reserve_async_start(void)
{
    struct io_uring_event *event =
        bpf_ringbuf_reserve(&io_uring_events,
                            sizeof(struct io_uring_event_head) +
                                sizeof(struct io_uring_async_start_event),
                            0);
    if (!event) {
        count_io_uring_reserve_failure();
        return NULL;
    }
    __builtin_memset(&event->async_start_event, 0,
                     sizeof(event->async_start_event));
    return event;
}

/// @brief 预留一条 IO_URING_COMPLETE 记录并清零载荷。
static __always_inline struct io_uring_event *hng_iou_reserve_complete(void)
{
    struct io_uring_event *event =
        bpf_ringbuf_reserve(&io_uring_events,
                            sizeof(struct io_uring_event_head) +
                                sizeof(struct io_uring_complete_event),
                            0);
    if (!event) {
        count_io_uring_reserve_failure();
        return NULL;
    }
    __builtin_memset(&event->complete_event, 0, sizeof(event->complete_event));
    return event;
}

/**
 * @brief 按主体任务填写 io_uring 事件头并清空关联块。
 * @param[out] hdr 待填写的事件头。
 * @param[in] subject 事件主体任务。
 * @param[in] subtype 事件 SUBTYPE。
 * @param[in] ring_token 辅助环标识。
 */
static __always_inline void hng_iou_init_head(struct io_uring_event_head *hdr,
                                              struct task_struct *subject,
                                              enum io_uring_event_type subtype,
                                              __u32 ring_token)
{
    if (!hdr || !subject) {
        return;
    }
    init_event_head_self(&hdr->head, subject);
    struct task_struct *parent = BPF_CORE_READ(subject, real_parent);
    init_event_head_parent(&hdr->head, parent);
    hdr->head.type  = HNG_EVENT_IO_URING;
    hdr->head.ret   = 0;
    hdr->subtype    = (__u32)subtype;
    hdr->ring_token = ring_token;
    __builtin_memset(&hdr->corr, 0, sizeof(hdr->corr));
}

/**
 * @brief 把 ring 表项转换成事件关联块。
 * @param[out] corr 事件关联块。
 * @param[in] ring ring 表项；为空时输出全 0。
 * @param[in] match_type 本次提交的关联依据。
 */
static __always_inline void hng_iou_corr_from_ring_entry(
    struct event_corr *corr, const struct hng_iou_ring_value *ring,
    __u8 match_type)
{
    hng_iou_corr_from_ring(corr, ring, match_type);
}

/**
 * @brief 把请求表项转换成事件关联块。
 * @param[out] corr 事件关联块。
 * @param[in] entry 请求表项；为空时输出全 0。
 * @param[in] match_type 本次提交的关联依据。
 */
static __always_inline void hng_iou_corr_from_req(
    struct event_corr *corr, const struct hng_iou_req_value *entry,
    __u8 match_type)
{
    if (!corr) {
        return;
    }
    __builtin_memset(corr, 0, sizeof(*corr));
    if (!entry) {
        return;
    }
    corr->id                   = entry->corr.id;
    corr->initiator_pid        = entry->corr.initiator_pid;
    corr->kind                 = CORR_KIND_IO_URING_REQ;
    corr->match_type           = match_type;
    corr->flags                = 0;
    corr->initiator_start_time = entry->corr.initiator_start_time;
}

/**
 * @brief 用当前任务填写一个没有请求表项的 ORPHAN 关联块。
 * @param[out] corr 事件关联块。
 * @note 只保留发起者快照，id 恒 0。
 */
static __always_inline void hng_iou_corr_orphan(struct event_corr *corr)
{
    if (!corr) {
        return;
    }
    __builtin_memset(corr, 0, sizeof(*corr));
    corr->kind               = CORR_KIND_IO_URING_REQ;
    corr->match_type         = CORR_MATCH_ORPHAN;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task) {
        return;
    }
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    if (!leader) {
        return;
    }
    corr->initiator_pid = BPF_CORE_READ(leader, tgid);
    corr->initiator_start_time =
        BPF_CORE_READ(leader, start_boottime) / NSEC_PER_USER_HZ;
}

#endif  // HNG_IO_URING_EVENT_BUILDERS_BPF_H_
