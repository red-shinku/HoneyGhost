/**
 * @file semantic_io_uring.cc
 * @brief io_uring 事件语义化工具与语义线实现。
 * @details 按 hdr.subtype 把五种 io_uring 载荷转换为 proto 语义载荷；
 *          除 comm 的 UTF-8 收敛外均为原始字段搬运。
 */
#include "agent/semantic/src/semantic.hpp"
#include "agent/util/include/log.hpp"
#include "agent/util/include/utf8_sanitize.hpp"

#include <utility>

namespace {

/// @brief 环创建载荷 → io_uring_ring_create_data。
void ring_create_to_semantic(const struct io_uring_event& raw,
                             hng::io_uring_semantic_data& out)
{
    auto& d = out.data.emplace<hng::io_uring_ring_create_semantic_data>();
    d.set_ring_fd(raw.ring_create_event.ring_fd);
    d.set_sq_entries(raw.ring_create_event.sq_entries);
    d.set_cq_entries(raw.ring_create_event.cq_entries);
    d.set_flags(raw.ring_create_event.flags);
    d.set_sq_thread_idle(raw.ring_create_event.sq_thread_idle);
    d.set_sq_thread_pid(raw.ring_create_event.sq_thread_pid);
    d.set_submitter_pid(raw.ring_create_event.submitter_pid);
}

/// @brief 注册载荷 → io_uring_register_data。
void register_to_semantic(const struct io_uring_event& raw,
                          hng::io_uring_semantic_data& out)
{
    auto& d = out.data.emplace<hng::io_uring_register_semantic_data>();
    d.set_opcode(raw.register_event.opcode);
    d.set_nr_files(raw.register_event.nr_files);
    d.set_nr_bufs(raw.register_event.nr_bufs);
    d.set_watch_flags(raw.register_event.watch_flags);
    d.set_ret(raw.register_event.ret);
}

/// @brief 提交载荷 → io_uring_submit_data。
void submit_to_semantic(const struct io_uring_event& raw,
                        hng::io_uring_semantic_data& out)
{
    auto& d = out.data.emplace<hng::io_uring_submit_semantic_data>();
    d.set_user_data(raw.submit_event.user_data);
    d.set_req_flags(raw.submit_event.req_flags);
    d.set_req_token(raw.submit_event.req_token);
    d.set_opcode(raw.submit_event.opcode);
    d.set_ring_flags(raw.submit_event.ring_flags);
    d.set_submitter_pid(raw.submit_event.submitter_pid);
    d.set_sq_thread(raw.submit_event.sq_thread);
}

/// @brief 异步开始载荷 → io_uring_async_start_data。
void async_start_to_semantic(const struct io_uring_event& raw,
                             hng::io_uring_semantic_data& out)
{
    auto& d = out.data.emplace<hng::io_uring_async_start_semantic_data>();
    d.set_req_token(raw.async_start_event.req_token);
    d.set_issue_ts_ns(raw.async_start_event.issue_ts_ns);
    d.set_user_data(raw.async_start_event.user_data);
    d.set_opcode(raw.async_start_event.opcode);
    d.set_work_flags(raw.async_start_event.work_flags);
    d.set_worker_tid(raw.async_start_event.worker_tid);
    d.set_rw(raw.async_start_event.rw);
}

/// @brief 完成载荷 → io_uring_complete_data。
void complete_to_semantic(const struct io_uring_event& raw,
                          hng::io_uring_semantic_data& out)
{
    auto& d = out.data.emplace<hng::io_uring_complete_semantic_data>();
    d.set_req_token(raw.complete_event.req_token);
    d.set_latency_ns(raw.complete_event.latency_ns);
    d.set_result(raw.complete_event.result);
    d.set_cflags(raw.complete_event.cflags);
    d.set_opcode(raw.complete_event.opcode);
}

}  // namespace

/**
 * @brief 原始 io_uring 事件 → 语义事件纯转换。
 * @details 输入事件头原样拷贝，comm 收敛为合法 UTF-8，关联块逐字段透传；
 *          载荷按 hdr.subtype 分派。
 */
void Semantic_io_uring::transform_one(const struct io_uring_event& raw,
                                      hng::io_uring_semantic_data& out) const
{
    out.head.pid             = raw.hdr.head.pid;
    out.head.pid_start_time  = raw.hdr.head.pid_start_time;
    out.head.ppid            = raw.hdr.head.ppid;
    out.head.ppid_start_time = raw.hdr.head.ppid_start_time;

    out.head.uid             = raw.hdr.head.uid;
    out.head.euid            = raw.hdr.head.euid;
    out.head.mnt_ns          = raw.hdr.head.mnt_ns;
    out.head.ret             = raw.hdr.head.ret;
    out.head.comm =
        hng::sanitize_utf8(raw.hdr.head.comm, sizeof(raw.hdr.head.comm));

    out.head.ts_ns     = raw.hdr.head.ts_ns;
    out.head.tid       = raw.hdr.head.tid;
    out.head.task_kind = hng::ToTaskKind(raw.hdr.head.task_kind);
    out.head.type      = hng::ToEventType(raw.hdr.head.type)
                        .value_or(hng::EventType::IO_URING_EVENT);
    out.head.subtype =
        hng::ToSubtype(raw.hdr.subtype).value_or(hng::Subtype::UNKNOWN);

    out.head.corr.id            = raw.hdr.corr.id;
    out.head.corr.kind          = hng::ToCorrKind(raw.hdr.corr.kind);
    out.head.corr.matchType     = hng::ToCorrMatchType(raw.hdr.corr.match_type);
    out.head.corr.initiator.pid = raw.hdr.corr.initiator_pid;
    out.head.corr.initiator.pid_start_time = raw.hdr.corr.initiator_start_time;

    switch (raw.hdr.subtype) {
        case IO_URING_RING_CREATE:
            ring_create_to_semantic(raw, out);
            break;
        case IO_URING_REGISTER:
            register_to_semantic(raw, out);
            break;
        case IO_URING_SUBMIT:
            submit_to_semantic(raw, out);
            break;
        case IO_URING_ASYNC_START:
            async_start_to_semantic(raw, out);
            break;
        case IO_URING_COMPLETE:
            complete_to_semantic(raw, out);
            break;
        default:
            break;
    }
}

IoUringSemanticLine::IoUringSemanticLine(
    hng::EventChannelReader<struct io_uring_event>* raw_io_uring,
    hng::EventChannelWriter<hng::io_uring_semantic_data>* out_io_uring)
    : raw_io_uring_(raw_io_uring), out_io_uring_(out_io_uring)
{
    if ((raw_io_uring_ == nullptr) != (out_io_uring_ == nullptr)) {
        HNG_LOG_ERROR(
            "semantic io_uring line misconfigured: raw and output channels "
            "must both be set");
    }
}

const char* IoUringSemanticLine::name() const noexcept { return "io_uring"; }

int IoUringSemanticLine::epoll_fd() const noexcept
{
    if (raw_io_uring_ == nullptr || out_io_uring_ == nullptr) {
        return -1;
    }
    return raw_io_uring_->fd();
}

std::size_t IoUringSemanticLine::drain(std::size_t budget)
{
    if (raw_io_uring_ == nullptr || out_io_uring_ == nullptr) {
        return 0;
    }
    std::size_t processed = 0;
    while (processed < budget) {
        struct io_uring_event raw;
        if (!raw_io_uring_->try_pop(raw)) {
            break;
        }
        hng::io_uring_semantic_data out;
        io_uring_tool_.transform_one(raw, out);
        out_io_uring_->push(std::move(out));
        ++processed;
    }
    processed_.fetch_add(processed, std::memory_order_relaxed);
    return processed;
}

void IoUringSemanticLine::close_sink() noexcept
{
    if (out_io_uring_ != nullptr) {
        out_io_uring_->close();
    }
}

hng::SemanticLineStats IoUringSemanticLine::stats() const
{
    hng::SemanticLineStats snapshot;
    snapshot.line      = name();
    snapshot.processed = processed_.load(std::memory_order_relaxed);
    if (raw_io_uring_ != nullptr) {
        snapshot.raw_dropped  = raw_io_uring_->dropped();
        snapshot.raw_rejected = raw_io_uring_->rejected();
    }
    if (out_io_uring_ != nullptr) {
        snapshot.out_dropped  = out_io_uring_->dropped();
        snapshot.out_rejected = out_io_uring_->rejected();
    }
    return snapshot;
}

namespace hng {

std::unique_ptr<hng::SemanticLine> make_io_uring_semantic_line(
    hng::EventChannelReader<::io_uring_event>* raw_io_uring,
    hng::EventChannelWriter<hng::io_uring_semantic_data>* out_io_uring)
{
    return std::make_unique<IoUringSemanticLine>(raw_io_uring, out_io_uring);
}

}  // namespace hng
