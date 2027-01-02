/**
 * @file kthread_event_builders.bpf.h
 * @brief kthread TYPE 的事件预留与事件头填写。
 * @details 记录长度在编译期确定，按 SUBTYPE 各自 reserve；调用方填完载荷后
 *          交给 kthread_event_commit.bpf.h 提交。
 */
#ifndef HNG_KTHREAD_EVENT_BUILDERS_BPF_H_
#define HNG_KTHREAD_EVENT_BUILDERS_BPF_H_

#include "kernel/event_model/include/event_head.bpf.h"
#include "kernel/uapi/events/kthread_event.h"
#include "kernel/probes/src/kthread/kthread_maps.bpf.h"

#include <bpf/bpf_helpers.h>

/**
 * @brief 预留一条 KTHREAD_BIRTH 记录并清零载荷。
 * @return 成功时返回可填写的记录；ringbuf 空间不足时返回 NULL。
 * @note 预留长度固定为 head + birth_event；失败计入 reserve_failures。
 */
static __always_inline struct kthread_event *hng_kthread_reserve_birth(void)
{
    struct kthread_event *event = bpf_ringbuf_reserve(
        &kthread_events,
        sizeof(struct kthread_event_head) + sizeof(struct kthread_birth_event),
        0);
    if (!event) {
        count_kthread_reserve_failure();
        return NULL;
    }
    __builtin_memset(&event->birth_event, 0, sizeof(event->birth_event));
    return event;
}

/**
 * @brief 预留一条 KTHREAD_EXIT 记录并清零载荷。
 * @return 成功时返回可填写的记录；ringbuf 空间不足时返回 NULL。
 * @note 预留长度固定为 head + exit_event；失败计入 reserve_failures。
 */
static __always_inline struct kthread_event *hng_kthread_reserve_exit(void)
{
    struct kthread_event *event = bpf_ringbuf_reserve(
        &kthread_events,
        sizeof(struct kthread_event_head) + sizeof(struct kthread_exit_event), 0);
    if (!event) {
        count_kthread_reserve_failure();
        return NULL;
    }
    __builtin_memset(&event->exit_event, 0, sizeof(event->exit_event));
    return event;
}

/**
 * @brief 预留一条 KTHREAD_RENAME 记录并清零载荷。
 * @return 成功时返回可填写的记录；ringbuf 空间不足时返回 NULL。
 * @note 预留长度固定为 head + rename_event；失败计入 reserve_failures。
 */
static __always_inline struct kthread_event *hng_kthread_reserve_rename(void)
{
    struct kthread_event *event = bpf_ringbuf_reserve(
        &kthread_events,
        sizeof(struct kthread_event_head) + sizeof(struct kthread_rename_event),
        0);
    if (!event) {
        count_kthread_reserve_failure();
        return NULL;
    }
    __builtin_memset(&event->rename_event, 0, sizeof(event->rename_event));
    return event;
}

/**
 * @brief 按主体任务填写 kthread 事件头，并清空关联块。
 * @param[out] hdr 待填写的事件头。
 * @param[in] subject 事件主体任务；为空时返回。
 * @param[in] subtype 事件 SUBTYPE。
 * @note type 固定为 HNG_EVENT_KTHREAD，ret 固定为 0。
 * @note 关联块清零；只有诞生事件随后由 hng_kthread_init_birth_corr 填写。
 */
static __always_inline void hng_kthread_init_head(struct kthread_event_head *hdr,
                                                  struct task_struct *subject,
                                                  enum kthread_event_type subtype)
{
    if (!hdr || !subject) {
        return;
    }
    init_event_head_self(&hdr->head, subject);
    hdr->head.type = HNG_EVENT_KTHREAD;
    hdr->head.ret  = 0;
    hdr->subtype   = (__u32)subtype;
    hdr->pad       = 0;
    __builtin_memset(&hdr->corr, 0, sizeof(hdr->corr));
}

/**
 * @brief 填写诞生事件的关联块。
 * @param[out] hdr 已由 hng_kthread_init_head 填写的事件头。
 * @param[in] creator_pid 创建者组长 TGID；0 表示未知。
 * @param[in] creator_start_time 创建者组长启动时间（USER_HZ）；0 表示未知。
 * @param[in] id 分配器给出的 KTASK 令牌；0 表示分配失败。
 * @note 令牌由 C2 分配器在链起点分配；创建者证据不足时仍标 ORPHAN。
 */
static __always_inline void hng_kthread_init_birth_corr(
    struct kthread_event_head *hdr, __u32 creator_pid, __u64 creator_start_time,
    __u64 id)
{
    if (!hdr) {
        return;
    }
    hdr->corr.id                   = id;
    hdr->corr.initiator_pid        = creator_pid;
    hdr->corr.kind                 = CORR_KIND_KTASK;
    hdr->corr.match_type           = CORR_MATCH_ORPHAN;
    hdr->corr.flags                = 0;
    hdr->corr.initiator_start_time = creator_start_time;
}

#endif  // HNG_KTHREAD_EVENT_BUILDERS_BPF_H_
