/**
 * @file semantic_workqueue.cc
 * @brief workqueue 事件语义化工具与语义线实现。
 * @details 按 hdr.subtype 把三种 workqueue 载荷转换为 proto 语义载荷；
 *          字符串字段收敛为合法 UTF-8，其余字段纯搬运。
 */
#include "agent/semantic/src/semantic.hpp"
#include "agent/util/include/log.hpp"
#include "agent/util/include/utf8_sanitize.hpp"

#include <memory>
#include <utility>

namespace {

/// @brief 把 func_id 转成符号名；字典未命中时输出 unknown。
std::string function_name(const hng::FunctionSymbolizer& symbolizer,
                          std::uint64_t func_id)
{
    std::string symbol = symbolizer.resolve(func_id);
    if (!symbol.empty()) {
        return symbol;
    }
    return "unknown";
}

/// @brief 入队载荷 → workqueue_enqueue_data。
void enqueue_to_semantic(const struct workqueue_event& raw,
                         hng::workqueue_semantic_data& out,
                         const hng::FunctionSymbolizer& symbolizer)
{
    auto& d = out.data.emplace<hng::workqueue_enqueue_semantic_data>();
    d.set_wq_name(hng::sanitize_utf8(raw.enqueue_event.wq_name,
                                     sizeof(raw.enqueue_event.wq_name)));
    d.set_req_cpu(raw.enqueue_event.req_cpu);
    d.set_cpu(raw.enqueue_event.cpu);
    d.set_flags(raw.enqueue_event.flags);
    d.set_func(function_name(symbolizer, raw.enqueue_event.func_id));
}

/// @brief 执行开始载荷 → workqueue_exec_start_data。
void exec_start_to_semantic(const struct workqueue_event& raw,
                            hng::workqueue_semantic_data& out,
                            const hng::FunctionSymbolizer& symbolizer)
{
    auto& d = out.data.emplace<hng::workqueue_exec_start_semantic_data>();
    d.set_wq_name(hng::sanitize_utf8(raw.execute_start_event.wq_name,
                                     sizeof(raw.execute_start_event.wq_name)));
    d.set_req_cpu(raw.execute_start_event.req_cpu);
    d.set_cpu(raw.execute_start_event.cpu);
    d.set_flags(raw.execute_start_event.flags);
    d.set_func(function_name(symbolizer, raw.execute_start_event.func_id));
}

/// @brief 执行结束载荷 → workqueue_exec_end_data。
void exec_end_to_semantic(const struct workqueue_event& raw,
                          hng::workqueue_semantic_data& out,
                          const hng::FunctionSymbolizer& symbolizer)
{
    auto& d = out.data.emplace<hng::workqueue_exec_end_semantic_data>();
    d.set_duration_ns(raw.execute_end_event.duration_ns);
    d.set_flags(raw.execute_end_event.flags);
    d.set_func(function_name(symbolizer, raw.execute_end_event.func_id));
}

}  // namespace

Semantic_workqueue::Semantic_workqueue(hng::FunctionSymbolizer* symbolizer)
    : owned_symbolizer_(symbolizer == nullptr
                            ? std::make_unique<hng::FunctionSymbolizer>()
                            : nullptr),
      symbolizer_(symbolizer == nullptr ? owned_symbolizer_.get() : symbolizer)
{
}

/**
 * @brief 原始 workqueue 事件 → 语义事件纯转换。
 * @details 输入事件头原样拷贝，comm 收敛为合法 UTF-8，关联块逐字段透传；
 *          载荷按 hdr.subtype 分派。
 */
void Semantic_workqueue::transform_one(const struct workqueue_event& raw,
                                       hng::workqueue_semantic_data& out) const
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
                        .value_or(hng::EventType::WORKQUEUE_EVENT);
    out.head.subtype =
        hng::ToSubtype(raw.hdr.subtype).value_or(hng::Subtype::UNKNOWN);

    out.head.corr.id            = raw.hdr.corr.id;
    out.head.corr.parentId      = raw.hdr.corr.parent_id;
    out.head.corr.kind          = hng::ToCorrKind(raw.hdr.corr.kind);
    out.head.corr.matchType     = hng::ToCorrMatchType(raw.hdr.corr.match_type);
    out.head.corr.initiator.pid = raw.hdr.corr.initiator_pid;
    out.head.corr.initiator.pid_start_time = raw.hdr.corr.initiator_start_time;

    switch (raw.hdr.subtype) {
        case WORKQUEUE_ENQUEUE:
            enqueue_to_semantic(raw, out, *symbolizer_);
            break;
        case WORKQUEUE_EXECUTE_START:
            exec_start_to_semantic(raw, out, *symbolizer_);
            break;
        case WORKQUEUE_EXECUTE_END:
            exec_end_to_semantic(raw, out, *symbolizer_);
            break;
        default:
            break;
    }
}

WorkqueueSemanticLine::WorkqueueSemanticLine(
    hng::EventChannelReader<struct workqueue_event>* raw_workqueue,
    hng::EventChannelWriter<hng::workqueue_semantic_data>* out_workqueue,
    hng::FunctionSymbolizer* symbolizer)
    : workqueue_tool_(symbolizer),
      raw_workqueue_(raw_workqueue),
      out_workqueue_(out_workqueue)
{
    if ((raw_workqueue_ == nullptr) != (out_workqueue_ == nullptr)) {
        HNG_LOG_ERROR(
            "semantic workqueue line misconfigured: raw and output channels "
            "must both be set");
    }
}

const char* WorkqueueSemanticLine::name() const noexcept { return "workqueue"; }

int WorkqueueSemanticLine::epoll_fd() const noexcept
{
    if (raw_workqueue_ == nullptr || out_workqueue_ == nullptr) {
        return -1;
    }
    return raw_workqueue_->fd();
}

std::size_t WorkqueueSemanticLine::drain(std::size_t budget)
{
    if (raw_workqueue_ == nullptr || out_workqueue_ == nullptr) {
        return 0;
    }
    std::size_t processed = 0;
    while (processed < budget) {
        struct workqueue_event raw;
        if (!raw_workqueue_->try_pop(raw)) {
            break;
        }
        hng::workqueue_semantic_data out;
        workqueue_tool_.transform_one(raw, out);
        out_workqueue_->push(std::move(out));
        ++processed;
    }
    processed_.fetch_add(processed, std::memory_order_relaxed);
    return processed;
}

void WorkqueueSemanticLine::close_sink() noexcept
{
    if (out_workqueue_ != nullptr) {
        out_workqueue_->close();
    }
}

hng::SemanticLineStats WorkqueueSemanticLine::stats() const
{
    hng::SemanticLineStats snapshot;
    snapshot.line      = name();
    snapshot.processed = processed_.load(std::memory_order_relaxed);
    if (raw_workqueue_ != nullptr) {
        snapshot.raw_dropped  = raw_workqueue_->dropped();
        snapshot.raw_rejected = raw_workqueue_->rejected();
    }
    if (out_workqueue_ != nullptr) {
        snapshot.out_dropped  = out_workqueue_->dropped();
        snapshot.out_rejected = out_workqueue_->rejected();
    }
    return snapshot;
}

namespace hng {

std::unique_ptr<hng::SemanticLine> make_workqueue_semantic_line(
    hng::EventChannelReader<::workqueue_event>* raw_workqueue,
    hng::EventChannelWriter<hng::workqueue_semantic_data>* out_workqueue,
    hng::FunctionSymbolizer* symbolizer)
{
    return std::make_unique<WorkqueueSemanticLine>(raw_workqueue, out_workqueue,
                                                   symbolizer);
}

}  // namespace hng
