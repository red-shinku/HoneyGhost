/**
 * @file workqueue.bpf.c
 * @brief workqueue 工作项生命周期探针（TYPE=HNG_EVENT_WORKQUEUE）
 * @details 入队侧建立关联表并分配令牌，执行侧只有命中关联表的工作项才提交；
 *          延迟工作由定时器回调经交接表带入令牌，执行中再入队从 task
 *          storage 令牌栈继承。
 * @author red_shinku
 * @date 2026.12.05
 */

#include "kernel/compat/include/vmlinux.bpf.h"
#include "kernel/local_corr/include/corr_allocator.bpf.h"
#include "kernel/local_corr/include/corr_task_stack.bpf.h"
#include "kernel/event_model/include/task_kind.bpf.h"
#include "kernel/uapi/events/workqueue_event.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "kernel/compat/include/workqueue.bpf.h"
#include "kernel/probes/src/common/kernel_helpers.bpf.h"
#include "kernel/probes/src/workqueue/workqueue_maps.bpf.h"
#include "kernel/probes/src/workqueue/workqueue_event_builders.bpf.h"
#include "kernel/probes/src/workqueue/workqueue_event_commit.bpf.h"

/// @brief 已入队项的最长保留时间
#define HNG_WQ_STALE_NS (60ULL * 1000000000ULL)
/// @brief 内核 EEXIST；BPF 程序不引入 host errno.h
#define HNG_EEXIST 17

/// @brief 由加载器在 load 前设置，决定是否启用任务栈传播。
const volatile __u32 hng_wq_stack_enabled = 1;
/// @brief 由加载器在 load 前设置，决定是否读取和使用队列名称。
const volatile __u32 hng_wq_name_enabled  = 1;

/**
 * @brief 由 work 指针反推 delayed_work 的 timer 指针。
 * @param work 嵌入的 work_struct 地址。
 * @return timer 地址；work 为空时返回 0。
 */
static __always_inline __u64 hng_wq_timer_key(const struct work_struct *work)
{
    if (!work) {
        return 0;
    }
    return (__u64)work + bpf_core_field_offset(struct delayed_work, timer);
}

/**
 * @brief 读取 work 的 func 指针。
 */
static __always_inline __u64 hng_wq_function(const struct work_struct *work)
{
    return work ? (__u64)BPF_CORE_READ(work, func) : 0;
}

/**
 * @brief 用已分配的令牌与父帧初始化一个 QUEUED 表项。
 * @param[out] entry 待填写表项。
 * @param[in] id 已分配的令牌；分配失败时为 0。
 * @param[in] now 当前 ktime。
 * @param[in] frame 有独立令牌时继承此帧的发起者身份及父令牌；否则取当前任务。
 * @param[in] match_type 关联依据。
 */
static __always_inline void hng_wq_init_queued_entry(
    struct corr_entry *entry, __u64 id, __u64 now, const struct event_corr *frame,
    __u8 match_type)
{
    hng_corr_entry_init(entry, id, now, CORR_S_QUEUED,
                        id ? match_type : CORR_MATCH_ORPHAN);
    if (!id || !frame || !frame->id) {
        return;
    }
    entry->initiator_pid        = frame->initiator_pid;
    entry->initiator_start_time = frame->initiator_start_time;
    if (entry->id != frame->id) {
        entry->parent_id = frame->id;
    }
}

/** @brief 初始化独立关联或从启用的任务栈继承父令牌。 */
static __always_inline int hng_wq_prepare_entry(struct corr_entry *entry,
                                                __u64 now, const char *name,
                                                __u64 function, __u32 *flags)
{
    struct event_corr frame = {};
    int chained             = 0;
    if (hng_wq_stack_enabled) {
        struct task_struct *task =
            (struct task_struct *)bpf_get_current_task_btf();
        chained = hng_corr_stack_peek(task, &frame) && frame.id != 0;
    }
    if (!chained && !hng_wq_admit(name, function, flags)) {
        hng_wq_count(HNG_WQ_CNT_GATE_SUPPRESSED);
        return 0;
    }
    __u64 id = hng_corr_alloc(CORR_KIND_WORK_ITEM);
    if (id == 0) {
        hng_wq_count(HNG_WQ_CNT_ALLOC_FAILED);
    }
    if (chained && id) {
        *flags |= HNG_WQ_F_CHAIN_TASK;
    }
    hng_wq_init_queued_entry(entry, id, now, chained ? &frame : NULL,
                             chained ? CORR_MATCH_TASK : CORR_MATCH_PTR);
    return 1;
}

/**
 * @brief 写入已入队表项；同键冲突按陈旧或拒绝处理。
 * @return 0 成功；-HNG_EEXIST 冲突；其它负数写入失败。
 */
static __always_inline int hng_wq_insert_pending(
    __u64 work, const struct hng_wq_pending_value *value, __u64 now)
{
    long result = bpf_map_update_elem(&hng_wq_pending, &work, value, BPF_NOEXIST);
    if (result == 0) {
        return 0;
    }
    if (result != -HNG_EEXIST) {
        hng_wq_count(HNG_WQ_CNT_CORR_ORPHAN);
        return (int)result;
    }

    struct hng_wq_pending_value *old =
        bpf_map_lookup_elem(&hng_wq_pending, &work);
    if (old && (old->function != value->function ||
                now > old->corr.submit_ts + HNG_WQ_STALE_NS)) {
        hng_wq_count(old->function != value->function ? HNG_WQ_CNT_FUNC_MISMATCH
                                                      : HNG_WQ_CNT_CORR_STALE);
        bpf_map_delete_elem(&hng_wq_pending, &work);
        result = bpf_map_update_elem(&hng_wq_pending, &work, value, BPF_NOEXIST);
        if (result == 0) {
            return 0;
        }
    }
    hng_wq_count(HNG_WQ_CNT_CORR_COLLISION);
    return -HNG_EEXIST;
}

/**
 * @brief 提交一条入队事件。
 */
static __always_inline void hng_wq_emit_enqueue(
    struct work_struct *work, __u64 function, const char *wq_name, __u32 req_cpu,
    __u32 cpu, __u32 flags, const struct corr_entry *entry)
{
    if (!work || !entry) {
        return;
    }
    struct task_struct *task      = (struct task_struct *)bpf_get_current_task();
    struct workqueue_event *event = hng_wq_reserve_enqueue();
    if (!event) {
        return;
    }
    hng_wq_init_head(&event->hdr, task, WORKQUEUE_ENQUEUE);
    hng_wq_corr_from_entry(&event->hdr.corr, entry,
                           entry->id == 0 ? CORR_MATCH_ORPHAN
                                          : entry->match_type);

    __builtin_memcpy(event->enqueue_event.wq_name, wq_name,
                     sizeof(event->enqueue_event.wq_name));
    event->enqueue_event.func_id = hng_mix64(function);
    event->enqueue_event.req_cpu = req_cpu;
    event->enqueue_event.cpu     = cpu;
    event->enqueue_event.flags   = flags;
    hng_wq_submit(event);
}

/**
 * @brief 入队主路径：建立 pending 项、分配/继承令牌并提交事件。
 * @param[in] ctx workqueue_queue_work tracepoint entry。
 * @return 始终返回 0。
 */
SEC("tracepoint/workqueue/workqueue_queue_work")
int trace_workqueue_enqueue(struct trace_event_raw_workqueue_queue_work *ctx)
{
    if (!ctx) {
        return 0;
    }
    //! @note 忽略名单先于所有路径生效，含链继承与定时器交接
    if (!hng_should_collect()) {
        hng_wq_count(HNG_WQ_CNT_GATE_SUPPRESSED);
        return 0;
    }
    struct work_struct *work = (struct work_struct *)BPF_CORE_READ(ctx, work);
    if (!work) {
        return 0;
    }
    __u64 function = (__u64)BPF_CORE_READ(ctx, function);
    __u32 req_cpu  = (__u32)BPF_CORE_READ(ctx, req_cpu);
    __u32 cpu      = (__u32)BPF_CORE_READ(ctx, cpu);
    char wq_name[HNG_WQ_NAME_LEN] = {};
    if (hng_wq_name_enabled) {
        hng_compat_wq_queue_name(ctx, wq_name);
    }

    __u64 now      = bpf_ktime_get_ns();
    __u64 work_key = (__u64)work;
    __u32 flags    = 0;
    struct corr_entry entry;
    __builtin_memset(&entry, 0, sizeof(entry));

    int from_timer = 0;
    struct hng_wq_claimed_value *claimed =
        bpf_map_lookup_elem(&hng_wq_claimed, &work_key);
    if (claimed) {
        if (function && claimed->function == function) {
            entry             = claimed->corr;
            entry.submit_ts   = now;
            entry.expire_ts   = 0;
            entry.state       = CORR_S_QUEUED;
            entry.match_type  = CORR_MATCH_PTR;
            flags            |= HNG_WQ_F_FROM_TIMER;
            from_timer        = 1;
        }
        else {
            hng_wq_count(HNG_WQ_CNT_FUNC_MISMATCH);
        }
        bpf_map_delete_elem(&hng_wq_claimed, &work_key);
    }
    else {
        // 入队未经过定时器：残留的装载项作废
        __u64 timer_key = hng_wq_timer_key(work);
        if (timer_key && bpf_map_lookup_elem(&hng_wq_timer, &timer_key)) {
            bpf_map_delete_elem(&hng_wq_timer, &timer_key);
            hng_wq_count(HNG_WQ_CNT_CORR_ABORT);
        }
    }

    if (!from_timer &&
        !hng_wq_prepare_entry(&entry, now, wq_name, function, &flags)) {
        return 0;
    }

    struct hng_wq_pending_value pending;
    __builtin_memset(&pending, 0, sizeof(pending));
    pending.corr      = entry;
    pending.function  = function;
    pending.queued_ts = now;
    pending.req_cpu   = req_cpu;
    pending.flags     = flags;
    __builtin_memcpy(pending.wq_name, wq_name, sizeof(pending.wq_name));

    if (hng_wq_insert_pending(work_key, &pending, now) != 0) {
        return 0;
    }
    hng_wq_count(HNG_WQ_CNT_ADMITTED);
    hng_wq_emit_enqueue(work, function, wq_name, req_cpu, cpu, flags, &entry);
    return 0;
}

/**
 * @brief 延迟工作装载：分配令牌并写 timer 表。
 * @param[in] wq 工作队列。
 * @param[in] work 嵌入的 work_struct。
 * @param[in] delay 延迟 jiffies。
 * @return 始终返回 0。
 * @note delay 为 0 时内核直接入队，不写 timer 表；被忽略进程不建表。
 */
static __always_inline int hng_wq_arm_delayed(struct workqueue_struct *wq,
                                              struct work_struct *work,
                                              unsigned long delay)
{
    if (!wq || !work) {
        return 0;
    }
    if (!hng_should_collect()) {
        return 0;
    }
    if (delay == 0) {
        return 0;
    }
    __u64 function = hng_wq_function(work);
    char wq_name[HNG_WQ_NAME_LEN] = {};
    if (hng_wq_name_enabled) {
        hng_compat_wq_object_name(wq, wq_name);
    }

    __u32 flags = 0;
    struct corr_entry entry;
    if (!hng_wq_prepare_entry(&entry, bpf_ktime_get_ns(), wq_name, function,
                              &flags)) {
        return 0;
    }
    entry.state     = CORR_S_ARMED;
    entry.expire_ts = 0;

    __u64 timer_key = hng_wq_timer_key(work);
    if (timer_key == 0) {
        return 0;
    }
    if (bpf_map_lookup_elem(&hng_wq_timer, &timer_key)) {
        hng_wq_count(HNG_WQ_CNT_CORR_ABORT);
    }
    struct hng_wq_timer_value value;
    __builtin_memset(&value, 0, sizeof(value));
    value.corr = entry;
    if (bpf_map_update_elem(&hng_wq_timer, &timer_key, &value, BPF_ANY) != 0) {
        hng_wq_count(HNG_WQ_CNT_CORR_ORPHAN);
    }
    return 0;
}

/// @brief queue_delayed_work_on 的装载探针。
SEC("kprobe/queue_delayed_work_on")
int trace_workqueue_queue_delayed(struct pt_regs *ctx)
{
    struct workqueue_struct *wq = (struct workqueue_struct *)PT_REGS_PARM2(ctx);
    struct delayed_work *dwork  = (struct delayed_work *)PT_REGS_PARM3(ctx);
    unsigned long delay         = (unsigned long)PT_REGS_PARM4(ctx);
    if (!wq || !dwork) {
        return 0;
    }
    return hng_wq_arm_delayed(wq, &dwork->work, delay);
}

/// @brief mod_delayed_work_on 的装载探针；改期按新生命周期处理。
SEC("kprobe/mod_delayed_work_on")
int trace_workqueue_mod_delayed(struct pt_regs *ctx)
{
    struct workqueue_struct *wq = (struct workqueue_struct *)PT_REGS_PARM2(ctx);
    struct delayed_work *dwork  = (struct delayed_work *)PT_REGS_PARM3(ctx);
    unsigned long delay         = (unsigned long)PT_REGS_PARM4(ctx);
    if (!wq || !dwork) {
        return 0;
    }
    return hng_wq_arm_delayed(wq, &dwork->work, delay);
}

/**
 * @brief 延迟工作定时器到期：把 timer 项交接给 claimed 表。
 * @param[in] ctx kprobe 入口；PARM1 为 timer_list*。
 * @return 始终返回 0。
 * @note 只在 timer 表命中时交接；写入 claimed 后删除 timer 项。
 */
SEC("kprobe/delayed_work_timer_fn")
int trace_workqueue_delayed_timer(struct pt_regs *ctx)
{
    __u64 timer_key = (__u64)PT_REGS_PARM1(ctx);
    if (!timer_key) {
        return 0;
    }
    struct hng_wq_timer_value *timer =
        bpf_map_lookup_elem(&hng_wq_timer, &timer_key);
    if (!timer) {
        return 0;
    }

    __u64 work_key =
        timer_key - bpf_core_field_offset(struct delayed_work, timer);
    struct hng_wq_claimed_value claimed;
    __builtin_memset(&claimed, 0, sizeof(claimed));
    claimed.corr     = timer->corr;
    claimed.function = hng_wq_function((struct work_struct *)work_key);
    if (bpf_map_update_elem(&hng_wq_claimed, &work_key, &claimed, BPF_ANY)) {
        hng_wq_count(HNG_WQ_CNT_CORR_ORPHAN);
    }
    bpf_map_delete_elem(&hng_wq_timer, &timer_key);
    return 0;
}

/**
 * @brief 执行开始：命中 pending 才提交，并把令牌压入任务栈。
 */
SEC("tracepoint/workqueue/workqueue_execute_start")
int trace_workqueue_execute_start(
    struct trace_event_raw_workqueue_execute_start *ctx)
{
    if (!ctx) {
        return 0;
    }
    struct work_struct *work = (struct work_struct *)BPF_CORE_READ(ctx, work);
    if (!work) {
        return 0;
    }
    __u64 function = (__u64)BPF_CORE_READ(ctx, function);
    __u64 work_key = (__u64)work;
    struct hng_wq_pending_value *pending =
        bpf_map_lookup_elem(&hng_wq_pending, &work_key);
    if (!pending) {
        hng_wq_count(HNG_WQ_CNT_GATE_SUPPRESSED);
        return 0;
    }

    __u64 now              = bpf_ktime_get_ns();
    struct corr_entry corr = pending->corr;
    corr.state             = CORR_S_RUNNING;
    corr.submit_ts         = now;
    int mismatch           = !function || pending->function != function;
    if (mismatch) {
        hng_wq_count(HNG_WQ_CNT_FUNC_MISMATCH);
        __builtin_memset(&corr, 0, sizeof(corr));
        corr.state = CORR_S_RUNNING;
    }

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u32 tid                = BPF_CORE_READ(task, pid);
    struct hng_wq_running_value running;
    __builtin_memset(&running, 0, sizeof(running));
    running.corr     = corr;
    running.func_id  = hng_mix64(function);
    running.start_ts = now;
    if (!mismatch) {
        running.flags = pending->flags;
        __builtin_memcpy(running.wq_name, pending->wq_name,
                         sizeof(running.wq_name));
    }

    struct workqueue_event *event = hng_wq_reserve_execute_start();
    if (event) {
        hng_wq_init_head(&event->hdr, task, WORKQUEUE_EXECUTE_START);
        hng_wq_corr_from_entry(&event->hdr.corr, &corr,
                               corr.id == 0 ? CORR_MATCH_ORPHAN : CORR_MATCH_PTR);
        __builtin_memcpy(event->execute_start_event.wq_name, running.wq_name,
                         sizeof(event->execute_start_event.wq_name));
        event->execute_start_event.func_id = running.func_id;
        event->execute_start_event.req_cpu = mismatch ? 0 : pending->req_cpu;
        event->execute_start_event.cpu     = (__u32)bpf_get_smp_processor_id();
        event->execute_start_event.flags   = running.flags;
        hng_wq_submit(event);
    }

    if (bpf_map_update_elem(&hng_wq_running, &tid, &running, BPF_ANY) != 0) {
        hng_wq_count(HNG_WQ_CNT_STATE_REJECT);
    }
    else if (hng_wq_stack_enabled && corr.id != 0) {
        struct hng_wq_running_value *active =
            bpf_map_lookup_elem(&hng_wq_running, &tid);
        if (active) {
            struct task_struct *stack_task =
                (struct task_struct *)bpf_get_current_task_btf();
            struct event_corr frame;
            hng_wq_corr_from_entry(&frame, &corr, CORR_MATCH_TASK);
            int pushed = hng_corr_stack_push(stack_task, &frame);
            if (pushed < 0) {
                hng_wq_count(HNG_WQ_CNT_DEPTH_OVERFLOW);
            }
            else if (pushed == 0) {
                hng_wq_count(HNG_WQ_CNT_CHAIN_REJECT);
            }
            else {
                active->pushed = 1;
            }
        }
    }
    bpf_map_delete_elem(&hng_wq_pending, &work_key);
    hng_wq_count(HNG_WQ_CNT_EXECUTE_HIT);
    return 0;
}

/**
 * @brief 执行结束：命中 running 才提交，并弹出任务栈顶帧。
 */
SEC("tracepoint/workqueue/workqueue_execute_end")
int trace_workqueue_execute_end(struct trace_event_raw_workqueue_execute_end *ctx)
{
    if (!ctx) {
        return 0;
    }
    struct work_struct *work = (struct work_struct *)BPF_CORE_READ(ctx, work);
    __u64 function           = (__u64)BPF_CORE_READ(ctx, function);
    if (!work) {
        return 0;
    }
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u32 tid                = BPF_CORE_READ(task, pid);
    struct hng_wq_running_value *running =
        bpf_map_lookup_elem(&hng_wq_running, &tid);
    if (!running) {
        hng_wq_count(HNG_WQ_CNT_GATE_SUPPRESSED);
        return 0;
    }

    __u64 now      = bpf_ktime_get_ns();
    __u64 duration = 0;
    if (now > running->start_ts) {
        duration = now - running->start_ts;
    }
    const __u64 func_id = hng_mix64(function);
    const int mismatch  = !function || running->func_id != func_id;
    if (mismatch) {
        hng_wq_count(HNG_WQ_CNT_FUNC_MISMATCH);
    }

    struct workqueue_event *event = hng_wq_reserve_execute_end();
    if (event) {
        hng_wq_init_head(&event->hdr, task, WORKQUEUE_EXECUTE_END);
        const struct corr_entry orphan = {};
        const __u8 match =
            mismatch || !running->corr.id
                ? CORR_MATCH_ORPHAN
                : (running->pushed ? CORR_MATCH_TASK : CORR_MATCH_PTR);
        hng_wq_corr_from_entry(&event->hdr.corr,
                               mismatch ? &orphan : &running->corr, match);
        event->execute_end_event.func_id     = func_id;
        event->execute_end_event.duration_ns = mismatch ? 0 : duration;
        event->execute_end_event.flags       = mismatch ? 0 : running->flags;
        hng_wq_submit(event);
    }

    if (hng_wq_stack_enabled && running->pushed && running->corr.id) {
        struct task_struct *stack_task =
            (struct task_struct *)bpf_get_current_task_btf();
        struct event_corr top = {};
        if (!hng_corr_stack_peek(stack_task, &top) ||
            top.id != running->corr.id || !hng_corr_stack_pop(stack_task, NULL)) {
            hng_wq_count(HNG_WQ_CNT_STACK_MISMATCH);
        }
    }
    bpf_map_delete_elem(&hng_wq_running, &tid);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
