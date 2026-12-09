/**
 * @file io_uring.bpf.c
 * @brief io_uring 请求生命周期探针（TYPE=HNG_EVENT_IO_URING）
 * @details 建环时建立 ring 关注表与 ring 令牌；提交时建立请求表并分配请求
 *          令牌；异步开始把令牌压入当前任务栈；完成/失败命中请求表后提交
 *          终态事件并删除表项。只采关注 ring，NOP/TIMEOUT/POLL 只计数。
 * @author red_shinku
 * @date 2026.12.07
 */

#include "kernel/include/vmlinux.h"
#include "kernel/src/vmlinux_field.h"

#include "kernel/include/corr_allocator.bpf.h"
#include "kernel/include/corr_task_stack.bpf.h"
#include "kernel/include/io_uring_event.h"
#include "kernel/include/task_kind.bpf.h"
#include "kernel/include/uapi_const.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "kernel/src/kernel_helpers.bpf.h"
#include "kernel/src/io_uring_event_builders.bpf.h"
#include "kernel/src/io_uring_event_commit.bpf.h"
#include "kernel/src/io_uring_maps.bpf.h"

/// @brief 请求表项的最长保留时间
#define HNG_IOU_REQ_TTL_NS (30ULL * 1000000000ULL)
/// @brief 内核 EEXIST；BPF 程序不引入 host errno.h
#define HNG_IOU_EEXIST 17

/**
 * @brief 读取任务自身 TGID；失败返回 0。
 */
static __always_inline __u32 hng_iou_task_tgid(struct task_struct *task)
{
    if (!task) {
        return 0;
    }
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    return leader ? BPF_CORE_READ(leader, tgid) : 0;
}

/**
 * @brief 判定 opcode 是否应被 submit 闸门抑制。
 * @param opcode IORING_OP_*。
 * @return 抑制为 true。
 */
static __always_inline int hng_iou_opcode_suppressed(__u8 opcode)
{
    switch (opcode) {
        case IORING_OP_NOP:
        case IORING_OP_POLL_ADD:
        case IORING_OP_POLL_REMOVE:
        case IORING_OP_TIMEOUT:
        case IORING_OP_TIMEOUT_REMOVE:
        case IORING_OP_LINK_TIMEOUT:
            return 1;
        default:
            return 0;
    }
}

/**
 * @brief 把 register opcode 映射成 ring 关注来源位。
 */
static __always_inline __u32 hng_iou_register_watch_flags(__u32 opcode)
{
    switch (opcode) {
        case IORING_REGISTER_PERSONALITY:
        case IORING_UNREGISTER_PERSONALITY:
            return HNG_IOU_WATCH_PERSONALITY;
        case IORING_REGISTER_FILES:
        case IORING_UNREGISTER_FILES:
        case IORING_REGISTER_FILES_UPDATE:
        case IORING_REGISTER_FILES2:
        case IORING_REGISTER_FILES_UPDATE2:
            return HNG_IOU_WATCH_FIXED_FILES;
        case IORING_REGISTER_BUFFERS:
        case IORING_REGISTER_BUFFERS2:
        case IORING_REGISTER_BUFFERS_UPDATE:
            return HNG_IOU_WATCH_BUFFERS;
        default:
            return 0;
    }
}

/**
 * @brief 判定 ctx 是否属于当前关注且代次一致的 ring。
 * @param ctx io_ring_ctx 指针。
 * @param[out] ring_out ring 表项副本；非空时写入。
 * @param[out] watch_out 关注表项副本；非空时写入。
 * @return 放行为 true；未关注、未建表或代次不符为 false。
 */
static __always_inline int hng_iou_ring_watched(
    __u64 ctx, struct hng_iou_ring_value *ring_out,
    struct hng_iou_watch_value *watch_out)
{
    if (ctx == 0) {
        return 0;
    }
    struct hng_iou_watch_value *watch = bpf_map_lookup_elem(&hng_iou_watch, &ctx);
    struct hng_iou_ring_value *ring   = bpf_map_lookup_elem(&hng_iou_rings, &ctx);
    if (!watch || !ring || watch->generation != ring->generation) {
        return 0;
    }
    if (ring_out) {
        *ring_out = *ring;
    }
    if (watch_out) {
        *watch_out = *watch;
    }
    return 1;
}

/**
 * @brief 在请求表里插入一个新请求；同键陈旧时才替换。
 * @return 0 成功；-HNG_IOU_EEXIST 冲突；其它负数写入失败。
 */
static __always_inline int hng_iou_insert_req(
    __u64 req, const struct hng_iou_req_value *value, __u64 now)
{
    long result = bpf_map_update_elem(&hng_iou_reqs, &req, value, BPF_NOEXIST);
    if (result == 0) {
        return 0;
    }
    if (result != -HNG_IOU_EEXIST) {
        hng_iou_count(HNG_IOU_CNT_CORR_ORPHAN);
        return (int)result;
    }

    struct hng_iou_req_value *old = bpf_map_lookup_elem(&hng_iou_reqs, &req);
    if (old && (old->ctx != value->ctx ||
                now > old->corr.submit_ts + HNG_IOU_REQ_TTL_NS)) {
        bpf_map_delete_elem(&hng_iou_reqs, &req);
        hng_iou_count(HNG_IOU_CNT_CORR_LOST);
        result = bpf_map_update_elem(&hng_iou_reqs, &req, value, BPF_NOEXIST);
        if (result == 0) {
            return 0;
        }
    }
    hng_iou_count(HNG_IOU_CNT_CORR_COLLISION);
    return -HNG_IOU_EEXIST;
}

/**
 * @brief 校验请求表项与 tracepoint 的 ctx/opcode 是否一致。
 */
static __always_inline int hng_iou_req_matches(
    const struct hng_iou_req_value *req, __u64 ctx, __u8 opcode,
    const struct hng_iou_ring_value *ring)
{
    if (!req || !ring || req->ctx != ctx || req->opcode != (__u32)opcode) {
        return 0;
    }
    return req->ring_generation == ring->generation;
}

/**
 * @brief 终态缺少关联证据时按 opcode 归类计数。
 * @param opcode io_kiocb 的 IORING_OP_*。
 * @note 被抑制 opcode 的终态属于预期内跳数，不计入 corr_orphan。
 */
static __always_inline void hng_iou_count_terminal_miss(__u8 opcode)
{
    if (hng_iou_opcode_suppressed(opcode)) {
        hng_iou_count(HNG_IOU_CNT_SUPPRESSED_TERMINAL);
        return;
    }
    hng_iou_count(HNG_IOU_CNT_CORR_ORPHAN);
}

/**
 * @brief 弹出当前任务栈顶的请求令牌；只在与终态表项一致时弹出。
 */
static __always_inline void hng_iou_pop_req_frame(struct task_struct *task,
                                                  __u64 req_id)
{
    struct event_corr frame;
    if (!hng_corr_stack_peek(task, &frame)) {
        return;
    }
    if (frame.id != req_id) {
        hng_iou_count(HNG_IOU_CNT_STACK_MISMATCH);
        return;
    }
    hng_corr_stack_pop(task, NULL);
}

/**
 * @brief 建环：建立 ring 表与关注表并提交 RING_CREATE。
 */
SEC("tracepoint/io_uring/io_uring_create")
int trace_io_uring_create(struct trace_event_raw_io_uring_create *ctx)
{
    if (!ctx) {
        return 0;
    }
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task || !hng_should_collect()) {
        hng_iou_count(HNG_IOU_CNT_GATE_SUPPRESSED);
        return 0;
    }

    struct io_ring_ctx *ring_ctx = (struct io_ring_ctx *)BPF_CORE_READ(ctx, ctx);
    __u64 ring_key               = (__u64)ring_ctx;
    if (ring_key == 0) {
        return 0;
    }

    __s32 fd                   = BPF_CORE_READ(ctx, fd);
    __u32 sq_entries           = BPF_CORE_READ(ctx, sq_entries);
    __u32 cq_entries           = BPF_CORE_READ(ctx, cq_entries);
    __u32 flags                = BPF_CORE_READ(ctx, flags);
    __u32 sq_thread_idle       = BPF_CORE_READ(ring_ctx, sq_thread_idle);
    __u32 sq_thread_pid        = 0;
    struct io_sq_data *sq_data = BPF_CORE_READ(ring_ctx, sq_data);
    if (sq_data) {
        struct task_struct *sq_thread = BPF_CORE_READ(sq_data, thread);
        if (sq_thread) {
            sq_thread_pid = BPF_CORE_READ(sq_thread, pid);
        }
    }

    __u64 now     = bpf_ktime_get_ns();
    __u64 ring_id = hng_corr_alloc(CORR_KIND_IO_URING_RING);
    if (ring_id == 0) {
        hng_iou_count(HNG_IOU_CNT_CORR_ORPHAN);
    }

    struct hng_iou_ring_value ring;
    __builtin_memset(&ring, 0, sizeof(ring));
    hng_corr_entry_init(&ring.corr, ring_id, now, CORR_S_CREATED, CORR_MATCH_PTR);
    ring.created_ts     = now;
    ring.flags          = flags;
    ring.sq_entries     = sq_entries;
    ring.cq_entries     = cq_entries;
    ring.sq_thread_idle = sq_thread_idle;
    ring.sq_thread_pid  = sq_thread_pid;
    ring.submitter_pid  = hng_iou_task_tgid(task);

    struct hng_iou_ring_value *old =
        bpf_map_lookup_elem(&hng_iou_rings, &ring_key);
    ring.generation = 1;
    if (old) {
        ring.generation = old->generation + 1;
        bpf_map_delete_elem(&hng_iou_rings, &ring_key);
        hng_iou_count(HNG_IOU_CNT_CORR_COLLISION);
    }
    if (bpf_map_update_elem(&hng_iou_rings, &ring_key, &ring, BPF_NOEXIST) != 0) {
        hng_iou_count(HNG_IOU_CNT_CORR_COLLISION);
        return 0;
    }

    struct hng_iou_watch_value watch;
    __builtin_memset(&watch, 0, sizeof(watch));
    watch.generation = ring.generation;
    watch.owner_pid  = ring.corr.initiator_pid;
    if (flags & IORING_SETUP_SQPOLL) {
        watch.flags |= HNG_IOU_WATCH_SQPOLL;
    }
    if (bpf_map_update_elem(&hng_iou_watch, &ring_key, &watch, BPF_ANY) != 0) {
        hng_iou_count(HNG_IOU_CNT_CORR_LOST);
        return 0;
    }
    hng_iou_count(HNG_IOU_CNT_RING_WATCHED);

    struct io_uring_event *event = hng_iou_reserve_ring_create();
    if (!event) {
        return 0;
    }
    hng_iou_init_head(&event->hdr, task, IO_URING_RING_CREATE);
    hng_iou_corr_from_ring_entry(&event->hdr.corr, &ring, CORR_MATCH_PTR);
    event->ring_create_event.ring_fd        = fd;
    event->ring_create_event.sq_entries     = sq_entries;
    event->ring_create_event.cq_entries     = cq_entries;
    event->ring_create_event.flags          = flags;
    event->ring_create_event.sq_thread_idle = sq_thread_idle;
    event->ring_create_event.sq_thread_pid  = sq_thread_pid;
    hng_iou_submit(event);
    return 0;
}

/**
 * @brief 资源注册：命中关注 ring 时更新关注标记并提交 REGISTER。
 */
SEC("tracepoint/io_uring/io_uring_register")
int trace_io_uring_register(struct trace_event_raw_io_uring_register *ctx)
{
    if (!ctx) {
        return 0;
    }
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    __u64 ring_key           = (__u64)BPF_CORE_READ(ctx, ctx);
    struct hng_iou_ring_value ring;
    struct hng_iou_watch_value watch;
    if (!task || !hng_iou_ring_watched(ring_key, &ring, &watch)) {
        hng_iou_count(HNG_IOU_CNT_GATE_SUPPRESSED);
        return 0;
    }

    __u32 opcode     = BPF_CORE_READ(ctx, opcode);
    __u32 nr_files   = BPF_CORE_READ(ctx, nr_files);
    __u32 nr_bufs    = BPF_CORE_READ(ctx, nr_bufs);
    __s64 ret        = BPF_CORE_READ(ctx, ret);
    watch.flags     |= hng_iou_register_watch_flags(opcode);
    watch.owner_pid  = ring.corr.initiator_pid;
    if (bpf_map_update_elem(&hng_iou_watch, &ring_key, &watch, BPF_ANY) != 0) {
        hng_iou_count(HNG_IOU_CNT_CORR_LOST);
    }

    struct io_uring_event *event = hng_iou_reserve_register();
    if (!event) {
        return 0;
    }
    hng_iou_init_head(&event->hdr, task, IO_URING_REGISTER);
    hng_iou_corr_from_ring_entry(&event->hdr.corr, &ring, CORR_MATCH_PTR);
    event->register_event.opcode      = opcode;
    event->register_event.nr_files    = nr_files;
    event->register_event.nr_bufs     = nr_bufs;
    event->register_event.watch_flags = watch.flags;
    event->register_event.ret         = ret;
    hng_iou_submit(event);
    return 0;
}

/**
 * @brief 请求提交：闸门过滤、分配请求令牌并写请求表。
 */
SEC("tracepoint/io_uring/io_uring_submit_req")
int trace_io_uring_submit(struct trace_event_raw_io_uring_submit_req *ctx)
{
    if (!ctx) {
        return 0;
    }
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task || !hng_should_collect()) {
        hng_iou_count(HNG_IOU_CNT_GATE_SUPPRESSED);
        return 0;
    }

    __u64 ring_key       = (__u64)BPF_CORE_READ(ctx, ctx);
    struct io_kiocb *req = (struct io_kiocb *)BPF_CORE_READ(ctx, req);
    if (!req) {
        return 0;
    }
    __u8 opcode = BPF_CORE_READ(ctx, opcode);
    if (hng_iou_opcode_suppressed(opcode)) {
        hng_iou_count(HNG_IOU_CNT_SUBMIT_SUPPRESSED);
        return 0;
    }

    struct hng_iou_ring_value ring;
    struct hng_iou_watch_value watch;
    if (!hng_iou_ring_watched(ring_key, &ring, &watch)) {
        hng_iou_count(HNG_IOU_CNT_GATE_SUPPRESSED);
        return 0;
    }
    struct io_ring_ctx *req_ctx = (struct io_ring_ctx *)BPF_CORE_READ(req, ctx);
    __u8 req_opcode             = BPF_CORE_READ(req, opcode);
    if ((__u64)req_ctx != ring_key || req_opcode != opcode) {
        hng_iou_count(HNG_IOU_CNT_STATE_REJECT);
        return 0;
    }

    __u64 now       = bpf_ktime_get_ns();
    __u64 req_key   = (__u64)req;
    __u64 user_data = BPF_CORE_READ(ctx, user_data);
    __u64 req_flags = BPF_CORE_READ(ctx, flags);
    __u32 sq_thread = BPF_CORE_READ(ctx, sq_thread) ? 1U : 0U;
    __u64 id        = hng_corr_alloc(CORR_KIND_IO_URING_REQ);
    if (id == 0) {
        hng_iou_count(HNG_IOU_CNT_CORR_ORPHAN);
    }

    struct hng_iou_req_value value;
    __builtin_memset(&value, 0, sizeof(value));
    hng_iou_req_entry_init(&value.corr, id, now, &ring);
    value.ctx             = ring_key;
    value.user_data       = user_data;
    value.opcode          = opcode;
    value.flags           = (__u32)req_flags;
    value.ring_generation = ring.generation;

    struct event_corr corr;
    int inserted = hng_iou_insert_req(req_key, &value, now);
    if (inserted == 0) {
        hng_iou_corr_from_req(&corr, &value, CORR_MATCH_PTR);
    }
    else {
        hng_iou_corr_orphan(&corr);
    }

    struct io_uring_event *event = hng_iou_reserve_submit();
    if (!event) {
        return 0;
    }
    hng_iou_init_head(&event->hdr, task, IO_URING_SUBMIT);
    event->hdr.corr                   = corr;
    event->submit_event.user_data     = user_data;
    event->submit_event.req_flags     = req_flags;
    event->submit_event.opcode        = opcode;
    event->submit_event.ring_flags    = ring.flags;
    event->submit_event.submitter_pid = ring.corr.initiator_pid;
    event->submit_event.sq_thread     = sq_thread;
    hng_iou_submit(event);
    hng_iou_count(HNG_IOU_CNT_SUBMIT_SUBMITTED);
    return 0;
}

/**
 * @brief 异步开始：命中请求表时提交 ASYNC_START 并把令牌压入当前任务栈。
 */
SEC("tracepoint/io_uring/io_uring_queue_async_work")
int trace_io_uring_async_start(
    struct trace_event_raw_io_uring_queue_async_work *ctx)
{
    if (!ctx) {
        return 0;
    }
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task) {
        return 0;
    }

    __u64 ring_key = (__u64)BPF_CORE_READ(ctx, ctx);
    __u64 req_key  = (__u64)BPF_CORE_READ(ctx, req);
    __u8 opcode    = BPF_CORE_READ(ctx, opcode);
    if (ring_key == 0 || req_key == 0) {
        return 0;
    }

    struct hng_iou_ring_value ring;
    struct hng_iou_watch_value watch;
    if (!hng_iou_ring_watched(ring_key, &ring, &watch)) {
        hng_iou_count(HNG_IOU_CNT_GATE_SUPPRESSED);
        return 0;
    }

    struct io_kiocb *req_obj      = (struct io_kiocb *)req_key;
    struct hng_iou_req_value *req = bpf_map_lookup_elem(&hng_iou_reqs, &req_key);
    if (!req) {
        __u8 miss_opcode = BPF_CORE_READ(req_obj, opcode);
        hng_iou_count_terminal_miss(miss_opcode);
        return 0;
    }
    __u64 now = bpf_ktime_get_ns();
    if (now > req->corr.submit_ts + HNG_IOU_REQ_TTL_NS) {
        bpf_map_delete_elem(&hng_iou_reqs, &req_key);
        hng_iou_count(HNG_IOU_CNT_CORR_LOST);
        return 0;
    }
    struct io_ring_ctx *req_ctx =
        (struct io_ring_ctx *)BPF_CORE_READ(req_obj, ctx);
    if ((__u64)req_ctx != ring_key ||
        !hng_iou_req_matches(req, ring_key, opcode, &ring)) {
        hng_iou_count_terminal_miss(opcode);
        return 0;
    }

    struct hng_iou_req_value value = *req;
    value.corr.state               = CORR_S_RUNNING;
    value.corr.match_type          = CORR_MATCH_TASK;
    value.async_start_ts           = now;
    if (bpf_map_update_elem(&hng_iou_reqs, &req_key, &value, BPF_ANY) != 0) {
        hng_iou_count(HNG_IOU_CNT_CORR_LOST);
    }

    struct event_corr frame;
    hng_iou_corr_from_req(&frame, &value, CORR_MATCH_TASK);
    if (frame.id != 0) {
        int pushed = hng_corr_stack_push(task, &frame);
        if (pushed < 0) {
            hng_iou_count(HNG_IOU_CNT_STACK_MISMATCH);
        }
    }

    struct io_uring_event *event = hng_iou_reserve_async_start();
    if (!event) {
        return 0;
    }
    hng_iou_init_head(&event->hdr, task, IO_URING_ASYNC_START);
    event->hdr.corr = frame;
    struct trace_event_raw_io_uring_queue_async_work___hng *async_ctx =
        (struct trace_event_raw_io_uring_queue_async_work___hng *)ctx;
    event->async_start_event.user_data  = BPF_CORE_READ(ctx, user_data);
    event->async_start_event.opcode     = opcode;
    event->async_start_event.work_flags = (__u32)BPF_CORE_READ(ctx, flags);
    //! @note rw 自 Linux 6.9 起才有；旧目标内核跳过读取，载荷保持 0。
    if (bpf_core_field_exists(async_ctx->rw)) {
        event->async_start_event.rw = BPF_CORE_READ(async_ctx, rw);
    }
    hng_iou_submit(event);
    return 0;
}

/**
 * @brief 请求完成：只有命中请求表才提交 COMPLETE 并删除表项。
 */
SEC("tracepoint/io_uring/io_uring_complete")
int trace_io_uring_complete(struct trace_event_raw_io_uring_complete *ctx)
{
    if (!ctx) {
        return 0;
    }
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task) {
        return 0;
    }

    __u64 ring_key = (__u64)BPF_CORE_READ(ctx, ctx);
    __u64 req_key  = (__u64)BPF_CORE_READ(ctx, req);
    if (ring_key == 0 || req_key == 0) {
        return 0;
    }

    struct hng_iou_ring_value ring;
    struct hng_iou_watch_value watch;
    if (!hng_iou_ring_watched(ring_key, &ring, &watch)) {
        hng_iou_count(HNG_IOU_CNT_GATE_SUPPRESSED);
        return 0;
    }

    struct io_kiocb *req_obj      = (struct io_kiocb *)req_key;
    struct hng_iou_req_value *req = bpf_map_lookup_elem(&hng_iou_reqs, &req_key);
    if (!req) {
        __u8 miss_opcode = BPF_CORE_READ(req_obj, opcode);
        hng_iou_count_terminal_miss(miss_opcode);
        return 0;
    }
    __u64 now = bpf_ktime_get_ns();
    if (now > req->corr.submit_ts + HNG_IOU_REQ_TTL_NS) {
        bpf_map_delete_elem(&hng_iou_reqs, &req_key);
        hng_iou_count(HNG_IOU_CNT_CORR_LOST);
        return 0;
    }
    struct io_ring_ctx *req_ctx =
        (struct io_ring_ctx *)BPF_CORE_READ(req_obj, ctx);
    __u8 req_opcode = BPF_CORE_READ(req_obj, opcode);
    if ((__u64)req_ctx != ring_key ||
        !hng_iou_req_matches(req, ring_key, req_opcode, &ring)) {
        hng_iou_count_terminal_miss(req_opcode);
        return 0;
    }

    struct hng_iou_req_value value = *req;
    __u64 latency = now > value.corr.submit_ts ? now - value.corr.submit_ts : 0;
    struct event_corr corr;
    hng_iou_corr_from_req(&corr, &value, CORR_MATCH_PTR);

    struct io_uring_event *event = hng_iou_reserve_complete();
    if (!event) {
        bpf_map_delete_elem(&hng_iou_reqs, &req_key);
        hng_iou_pop_req_frame(task, value.corr.id);
        return 0;
    }
    hng_iou_init_head(&event->hdr, task, IO_URING_COMPLETE);
    event->hdr.corr                  = corr;
    event->complete_event.latency_ns = latency;
    event->complete_event.result     = BPF_CORE_READ(ctx, res);
    event->complete_event.cflags     = BPF_CORE_READ(ctx, cflags);
    event->complete_event.opcode     = value.opcode;
    hng_iou_submit(event);

    bpf_map_delete_elem(&hng_iou_reqs, &req_key);
    hng_iou_pop_req_frame(task, value.corr.id);
    return 0;
}

/**
 * @brief 请求失败：使用 COMPLETE 载荷作为终态，result 为 error。
 */
SEC("tracepoint/io_uring/io_uring_req_failed")
int trace_io_uring_req_failed(struct trace_event_raw_io_uring_req_failed *ctx)
{
    if (!ctx) {
        return 0;
    }
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task) {
        return 0;
    }

    hng_iou_count(HNG_IOU_CNT_REQ_FAILED);
    __u64 ring_key = (__u64)BPF_CORE_READ(ctx, ctx);
    __u64 req_key  = (__u64)BPF_CORE_READ(ctx, req);
    __u8 opcode    = BPF_CORE_READ(ctx, opcode);
    if (ring_key == 0 || req_key == 0) {
        return 0;
    }

    struct hng_iou_ring_value ring;
    struct hng_iou_watch_value watch;
    if (!hng_iou_ring_watched(ring_key, &ring, &watch)) {
        hng_iou_count(HNG_IOU_CNT_GATE_SUPPRESSED);
        return 0;
    }

    struct io_kiocb *req_obj      = (struct io_kiocb *)req_key;
    struct hng_iou_req_value *req = bpf_map_lookup_elem(&hng_iou_reqs, &req_key);
    if (!req) {
        __u8 miss_opcode = BPF_CORE_READ(req_obj, opcode);
        hng_iou_count_terminal_miss(miss_opcode);
        return 0;
    }
    __u64 now = bpf_ktime_get_ns();
    if (now > req->corr.submit_ts + HNG_IOU_REQ_TTL_NS) {
        bpf_map_delete_elem(&hng_iou_reqs, &req_key);
        hng_iou_count(HNG_IOU_CNT_CORR_LOST);
        return 0;
    }
    struct io_ring_ctx *req_ctx =
        (struct io_ring_ctx *)BPF_CORE_READ(req_obj, ctx);
    if ((__u64)req_ctx != ring_key ||
        !hng_iou_req_matches(req, ring_key, opcode, &ring)) {
        hng_iou_count_terminal_miss(opcode);
        return 0;
    }

    struct hng_iou_req_value value = *req;
    __u64 latency = now > value.corr.submit_ts ? now - value.corr.submit_ts : 0;
    struct event_corr corr;
    hng_iou_corr_from_req(&corr, &value, CORR_MATCH_PTR);

    struct io_uring_event *event = hng_iou_reserve_complete();
    if (!event) {
        bpf_map_delete_elem(&hng_iou_reqs, &req_key);
        hng_iou_pop_req_frame(task, value.corr.id);
        return 0;
    }
    hng_iou_init_head(&event->hdr, task, IO_URING_COMPLETE);
    event->hdr.corr                  = corr;
    event->complete_event.latency_ns = latency;
    event->complete_event.result     = BPF_CORE_READ(ctx, error);
    event->complete_event.cflags     = 0;
    event->complete_event.opcode     = value.opcode;
    hng_iou_submit(event);

    bpf_map_delete_elem(&hng_iou_reqs, &req_key);
    hng_iou_pop_req_frame(task, value.corr.id);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
