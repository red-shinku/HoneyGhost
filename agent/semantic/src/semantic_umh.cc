/**
 * @file semantic_umh.cc
 * @brief 用户态辅助程序事件语义化工具与语义线实现。
 * @details 按 hdr.subtype 把两种 UMH 载荷转换为 proto 语义载荷；argv 与 comm
 *          收敛为合法 UTF-8，其余字段为原始字段搬运。
 */
#include "agent/semantic/src/semantic.hpp"
#include "agent/util/include/log.hpp"
#include "agent/util/include/utf8_sanitize.hpp"

#include <utility>

namespace {

/// @brief 请求载荷 → umh_request_data。
void request_to_semantic(const struct umh_event& raw, hng::umh_semantic_data& out)
{
    auto& d = out.data.emplace<hng::umh_request_semantic_data>();
    d.set_wait_mode(raw.request_event.wait_mode);
    d.set_flags(raw.request_event.flags);
    d.set_path_hash(raw.request_event.path_hash);
    d.set_argv0(hng::sanitize_utf8(raw.request_event.argv0,
                                   sizeof(raw.request_event.argv0)));
    d.set_argv1(hng::sanitize_utf8(raw.request_event.argv1,
                                   sizeof(raw.request_event.argv1)));
}

/// @brief 落地载荷 → umh_exec_data。
void exec_to_semantic(const struct umh_event& raw, hng::umh_semantic_data& out)
{
    auto& d = out.data.emplace<hng::umh_exec_semantic_data>();
    d.set_exec_pid(raw.exec_event.exec_pid);
    d.set_old_pid(raw.exec_event.old_pid);
    d.set_path_hash(raw.exec_event.path_hash);
    d.set_latency_ns(raw.exec_event.latency_ns);
}

}  // namespace

/**
 * @brief 原始 UMH 事件 → 语义事件纯转换。
 * @details 输入事件头原样拷贝，comm 收敛为合法 UTF-8，关联块逐字段透传；
 *          载荷按 hdr.subtype 分派。
 */
void Semantic_umh::transform_one(const struct umh_event& raw,
                                 hng::umh_semantic_data& out) const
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
    out.head.type =
        hng::ToEventType(raw.hdr.head.type).value_or(hng::EventType::UMH_EVENT);
    out.head.subtype =
        hng::ToSubtype(raw.hdr.subtype).value_or(hng::Subtype::UNKNOWN);

    out.head.corr.id            = raw.hdr.corr.id;
    out.head.corr.kind          = hng::ToCorrKind(raw.hdr.corr.kind);
    out.head.corr.matchType     = hng::ToCorrMatchType(raw.hdr.corr.match_type);
    out.head.corr.initiator.pid = raw.hdr.corr.initiator_pid;
    out.head.corr.initiator.pid_start_time = raw.hdr.corr.initiator_start_time;

    switch (raw.hdr.subtype) {
        case UMH_REQUEST:
            request_to_semantic(raw, out);
            break;
        case UMH_EXEC:
            exec_to_semantic(raw, out);
            break;
        default:
            break;
    }
}

UmhSemanticLine::UmhSemanticLine(
    hng::EventChannelReader<struct umh_event>* raw_umh,
    hng::EventChannelWriter<hng::umh_semantic_data>* out_umh)
    : raw_umh_(raw_umh), out_umh_(out_umh)
{
    if ((raw_umh_ == nullptr) != (out_umh_ == nullptr)) {
        HNG_LOG_ERROR(
            "semantic umh line misconfigured: raw and output channels must "
            "both be set");
    }
}

const char* UmhSemanticLine::name() const noexcept { return "umh"; }

int UmhSemanticLine::epoll_fd() const noexcept
{
    if (raw_umh_ == nullptr || out_umh_ == nullptr) {
        return -1;
    }
    return raw_umh_->fd();
}

std::size_t UmhSemanticLine::drain(std::size_t budget)
{
    if (raw_umh_ == nullptr || out_umh_ == nullptr) {
        return 0;
    }
    std::size_t processed = 0;
    while (processed < budget) {
        struct umh_event raw;
        if (!raw_umh_->try_pop(raw)) {
            break;
        }
        hng::umh_semantic_data out;
        umh_tool_.transform_one(raw, out);
        out_umh_->push(std::move(out));
        ++processed;
    }
    processed_.fetch_add(processed, std::memory_order_relaxed);
    return processed;
}

void UmhSemanticLine::close_sink() noexcept
{
    if (out_umh_ != nullptr) {
        out_umh_->close();
    }
}

hng::SemanticLineStats UmhSemanticLine::stats() const
{
    hng::SemanticLineStats snapshot;
    snapshot.line      = name();
    snapshot.processed = processed_.load(std::memory_order_relaxed);
    if (raw_umh_ != nullptr) {
        snapshot.raw_dropped  = raw_umh_->dropped();
        snapshot.raw_rejected = raw_umh_->rejected();
    }
    if (out_umh_ != nullptr) {
        snapshot.out_dropped  = out_umh_->dropped();
        snapshot.out_rejected = out_umh_->rejected();
    }
    return snapshot;
}

namespace hng {

std::unique_ptr<hng::SemanticLine> make_umh_semantic_line(
    hng::EventChannelReader<::umh_event>* raw_umh,
    hng::EventChannelWriter<hng::umh_semantic_data>* out_umh)
{
    return std::make_unique<UmhSemanticLine>(raw_umh, out_umh);
}

}  // namespace hng
