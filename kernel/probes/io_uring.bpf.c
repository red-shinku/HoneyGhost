/**
 * @file io_uring.bpf.c
 * @brief io_uring 请求生命周期探针（TYPE=HNG_EVENT_IO_URING）
 * @details 建环时建立 ring 关注表与 ring 令牌；提交时建立请求表并分配请求
 *          令牌；io-wq 入队和 CQE 按请求指针关联，最后一个 CQE 消费表项。
 *          SQE 初始化失败单独报送。只采关注 ring，NOP/TIMEOUT/POLL 只计数。
 * @author red_shinku
 * @date 2026.12.07
 */

#include "kernel/compat/include/vmlinux.bpf.h"
#include "kernel/compat/include/io_uring.bpf.h"

#include "kernel/local_corr/include/corr_allocator.bpf.h"
#include "kernel/uapi/events/io_uring_event.h"
#include "kernel/event_model/include/task_kind.bpf.h"
#include "kernel/compat/include/uapi_const.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

#include "kernel/probes/src/io_uring/io_uring_event_builders.bpf.h"
#include "kernel/probes/src/io_uring/io_uring_event_commit.bpf.h"
#include "kernel/probes/src/io_uring/io_uring_maps.bpf.h"
#include "kernel/probes/src/io_uring/io_uring_lifecycle.bpf.h"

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
    if (!watch || !ring ||
        (watch->generation != ring->generation ||
         watch->created_ts != ring->created_ts)) {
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
 * @brief 建环：建立 ring 表与关注表并提交 RING_CREATE。
 */
SEC("tracepoint/io_uring/io_uring_create")
int trace_io_uring_create(struct trace_event_raw_io_uring_create *ctx)
{
    if (!ctx) {
        return 0;
    }
    __u64 ring_key = (__u64)BPF_CORE_READ(ctx, ctx);
    if (!ring_key) {
        return 0;
    }
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (!task || !hng_should_collect()) {
        bpf_map_delete_elem(&hng_iou_watch, &ring_key);
        bpf_map_delete_elem(&hng_iou_rings, &ring_key);
        hng_iou_count(HNG_IOU_CNT_GATE_SUPPRESSED);
        return 0;
    }
    struct io_ring_ctx *ring_ctx = (struct io_ring_ctx *)ring_key;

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
        hng_iou_count(HNG_IOU_CNT_CORR_COLLISION);
    }
    if (bpf_map_update_elem(&hng_iou_rings, &ring_key, &ring, BPF_ANY) != 0) {
        bpf_map_delete_elem(&hng_iou_watch, &ring_key);
        bpf_map_delete_elem(&hng_iou_rings, &ring_key);
        hng_iou_count(HNG_IOU_CNT_CORR_COLLISION);
        return 0;
    }

    struct hng_iou_watch_value watch;
    __builtin_memset(&watch, 0, sizeof(watch));
    watch.generation = ring.generation;
    watch.created_ts = ring.created_ts;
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
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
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

/** @brief 处理已初始化的请求；每次成功提交是该地址的新请求实例。 */
static __always_inline int hng_iou_submit_request(
    const struct hng_iou_trace_submit *data,
    enum hng_iou_submit_read_result status)
{
    if (status == HNG_IOU_SUBMIT_NO_KEY) {
        return 0;
    }
    const struct hng_iou_trace_req *request = &data->request;
    __u64 ring_key                          = (__u64)request->ctx;
    __u64 req_key                           = (__u64)request->req;
    __u8 opcode;
    if (status != HNG_IOU_SUBMIT_VALID ||
        !hng_iou_read_req_opcode(request, &opcode) || opcode != request->opcode) {
        bpf_map_delete_elem(&hng_iou_reqs, &req_key);
        hng_iou_count(HNG_IOU_CNT_STATE_REJECT);
        return 0;
    }

    struct task_struct *task       = (struct task_struct *)bpf_get_current_task();
    struct hng_iou_ring_value ring = {};
    if (!task || !hng_should_collect() ||
        !hng_iou_ring_watched(ring_key, &ring, NULL)) {
        bpf_map_delete_elem(&hng_iou_reqs, &req_key);
        hng_iou_count(HNG_IOU_CNT_GATE_SUPPRESSED);
        return 0;
    }
    if (hng_iou_opcode_suppressed(opcode)) {
        bpf_map_delete_elem(&hng_iou_reqs, &req_key);
        hng_iou_count(HNG_IOU_CNT_SUBMIT_SUPPRESSED);
        return 0;
    }

    __u64 now                      = bpf_ktime_get_ns();
    __u64 id                       = hng_corr_alloc(CORR_KIND_IO_URING_REQ);
    struct hng_iou_req_value value = {};
    hng_iou_req_entry_init(&value.corr, id, now, &ring);
    value.ctx             = ring_key;
    value.user_data       = request->user_data;
    value.opcode          = opcode;
    value.flags           = (__u32)data->flags;
    value.ring_generation = ring.generation;
    value.ring_created_ts = ring.created_ts;

    if (bpf_map_lookup_elem(&hng_iou_reqs, &req_key)) {
        hng_iou_count(HNG_IOU_CNT_CORR_COLLISION);
        hng_iou_count(HNG_IOU_CNT_CORR_LOST);
    }
    int inserted =
        id && bpf_map_update_elem(&hng_iou_reqs, &req_key, &value, BPF_ANY) == 0;
    if (!inserted) {
        bpf_map_delete_elem(&hng_iou_reqs, &req_key);
        hng_iou_count(HNG_IOU_CNT_CORR_ORPHAN);
    }

    struct io_uring_event *event = hng_iou_reserve_submit();
    if (!event) {
        return 0;
    }
    hng_iou_init_head(&event->hdr, task, IO_URING_SUBMIT);
    if (inserted) {
        hng_iou_corr_from_req(&event->hdr.corr, &value, CORR_MATCH_PTR);
    }
    else {
        hng_iou_corr_orphan(&event->hdr.corr, &ring);
    }
    event->submit_event.user_data     = request->user_data;
    event->submit_event.req_flags     = data->flags;
    event->submit_event.opcode        = opcode;
    event->submit_event.ring_flags    = ring.flags;
    event->submit_event.submitter_pid = ring.corr.initiator_pid;
    event->submit_event.sq_thread     = data->sq_thread;
    hng_iou_submit(event);
    hng_iou_count(HNG_IOU_CNT_SUBMIT_SUBMITTED);
    return 0;
}

SEC("tracepoint/io_uring/io_uring_submit_req")
int trace_io_uring_submit(struct trace_event_raw_io_uring_submit_req___hng *ctx)
{
    struct hng_iou_trace_submit data       = {};
    enum hng_iou_submit_read_result status = hng_iou_read_submit_req(ctx, &data);
    return hng_iou_submit_request(&data, status);
}

SEC("tracepoint/io_uring/io_uring_submit_sqe")
int trace_io_uring_submit_sqe(
    struct trace_event_raw_io_uring_submit_sqe___hng *ctx)
{
    struct hng_iou_trace_submit data       = {};
    enum hng_iou_submit_read_result status = hng_iou_read_submit_sqe(ctx, &data);
    return hng_iou_submit_request(&data, status);
}

/** @brief 核验关联并在终态消费请求；调用者在预留事件前处理结果。 */
static __always_inline int hng_iou_lookup_req(
    const struct hng_iou_trace_req *request, __u64 now, int completion,
    __u32 cflags, struct hng_iou_req_value *out)
{
    __u64 ring_key                 = (__u64)request->ctx;
    __u64 req_key                  = (__u64)request->req;
    struct hng_iou_ring_value ring = {};
    if (!hng_iou_ring_watched(ring_key, &ring, NULL)) {
        hng_iou_count(HNG_IOU_CNT_GATE_SUPPRESSED);
        return 0;
    }
    const struct hng_iou_req_value *req =
        bpf_map_lookup_elem(&hng_iou_reqs, &req_key);
    if (!req) {
        hng_iou_count_terminal_miss(request->opcode);
        return 0;
    }
    *out = *req;
    switch (hng_iou_req_action(out->ctx, ring_key, out->ring_created_ts,
                               ring.created_ts, out->ring_generation,
                               ring.generation, out->user_data,
                               request->user_data, out->opcode, request->opcode,
                               out->corr.submit_ts, now, completion, cflags)) {
        case HNG_IOU_REQ_IGNORE:
            hng_iou_count_terminal_miss(request->opcode);
            return 0;
        case HNG_IOU_REQ_EXPIRE:
            bpf_map_delete_elem(&hng_iou_reqs, &req_key);
            hng_iou_count(HNG_IOU_CNT_CORR_LOST);
            return 0;
        case HNG_IOU_REQ_DELETE:
            // req 在同步 tracepoint 返回前不会复用；只报成功消费的终态。
            return bpf_map_delete_elem(&hng_iou_reqs, &req_key) == 0;
        case HNG_IOU_REQ_KEEP:
            return 1;
    }
    return 0;
}

/** @brief io-wq 入队通知；沿用 ASYNC_START ABI，不代表 worker 开始执行。 */
SEC("tracepoint/io_uring/io_uring_queue_async_work")
int trace_io_uring_async_start(
    struct trace_event_raw_io_uring_queue_async_work___hng *ctx)
{
    struct hng_iou_trace_async data = {};
    __u8 opcode;
    if (!hng_iou_read_async(ctx, &data) ||
        !hng_iou_read_req_opcode(&data.request, &opcode) ||
        opcode != data.request.opcode) {
        return 0;
    }
    struct task_struct *task       = (struct task_struct *)bpf_get_current_task();
    struct hng_iou_req_value value = {};
    if (!task ||
        !hng_iou_lookup_req(&data.request, bpf_ktime_get_ns(), 0, 0, &value)) {
        return 0;
    }

    struct io_uring_event *event = hng_iou_reserve_async_start();
    if (!event) {
        return 0;
    }
    hng_iou_init_head(&event->hdr, task, IO_URING_ASYNC_START);
    hng_iou_corr_from_req(&event->hdr.corr, &value, CORR_MATCH_PTR);
    event->async_start_event.user_data  = data.request.user_data;
    event->async_start_event.opcode     = opcode;
    event->async_start_event.work_flags = (__u32)data.flags;
    event->async_start_event.rw         = data.rw;
    hng_iou_submit(event);
    return 0;
}

/** @brief 报送有请求关联的 CQE；MORE 保留关联，最后一条在预留前消费。 */
SEC("tracepoint/io_uring/io_uring_complete")
int trace_io_uring_complete(struct trace_event_raw_io_uring_complete___hng *ctx)
{
    struct hng_iou_trace_complete data = {};
    if (!hng_iou_read_complete(ctx, &data) ||
        !hng_iou_read_req_opcode(&data.request, &data.request.opcode)) {
        return 0;
    }
    __u64 now = bpf_ktime_get_ns();
    struct hng_iou_req_value value = {};
    if (!hng_iou_lookup_req(&data.request, now, 1, data.cflags, &value)) {
        return 0;
    }
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (!task) {
        return 0;
    }
    struct io_uring_event *event = hng_iou_reserve_complete();
    if (!event) {
        return 0;
    }
    hng_iou_init_head(&event->hdr, task, IO_URING_COMPLETE);
    hng_iou_corr_from_req(&event->hdr.corr, &value, CORR_MATCH_PTR);
    event->complete_event.latency_ns = now - value.corr.submit_ts;
    event->complete_event.result     = data.result;
    event->complete_event.cflags     = data.cflags;
    event->complete_event.opcode     = value.opcode;
    hng_iou_submit(event);
    return 0;
}

/** @brief SQE 初始化失败，发生在成功提交前；不消费旧实例的令牌。 */
SEC("tracepoint/io_uring/io_uring_req_failed")
int trace_io_uring_req_failed(
    struct trace_event_raw_io_uring_req_failed___hng *ctx)
{
    struct hng_iou_trace_complete data = {};
    hng_iou_count(HNG_IOU_CNT_REQ_FAILED);
    if (!hng_iou_read_failed(ctx, &data)) {
        return 0;
    }
    // 该地址对应一次未通过初始化的新请求，旧实例的快照已过时。
    __u64 req_key = (__u64)data.request.req;
    if (bpf_map_delete_elem(&hng_iou_reqs, &req_key) == 0) {
        hng_iou_count(HNG_IOU_CNT_CORR_LOST);
    }
    struct task_struct *task       = (struct task_struct *)bpf_get_current_task();
    struct hng_iou_ring_value ring = {};
    if (!task || !hng_should_collect() ||
        !hng_iou_ring_watched((__u64)data.request.ctx, &ring, NULL)) {
        hng_iou_count(HNG_IOU_CNT_GATE_SUPPRESSED);
        return 0;
    }
    if (hng_iou_opcode_suppressed(data.request.opcode)) {
        hng_iou_count(HNG_IOU_CNT_SUPPRESSED_TERMINAL);
        return 0;
    }
    struct io_uring_event *event = hng_iou_reserve_complete();
    if (!event) {
        return 0;
    }
    hng_iou_init_head(&event->hdr, task, IO_URING_COMPLETE);
    hng_iou_corr_orphan(&event->hdr.corr, &ring);
    event->complete_event.result = data.result;
    event->complete_event.opcode = data.request.opcode;
    hng_iou_submit(event);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
