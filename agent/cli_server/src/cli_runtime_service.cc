/**
 * @file cli_runtime_service.cc
 * @brief CLIRuntimeService 的实现
 * @author red-shinku
 * @date 2026.10.16
 */

#include "agent/cli_server/src/cli_runtime_service.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>

#include <userver/components/component_context.hpp>
#include <userver/logging/log.hpp>
#include <userver/ugrpc/server/exceptions.hpp>

#include "agent/cli_server/src/cli_server.hpp"
#include "agent/cli_server/src/cli_stream.hpp"
#include "agent/cli_server/src/event_converter.hpp"
#include "agent/cli_server/src/filter_conversion.hpp"
#include "agent/cli_server/src/query_handlers.hpp"
#include "agent/util/include/pipeline_stats.hpp"

namespace {

/// 请求未指定 batch_size 时每批携带的事件数
constexpr std::uint32_t kDefaultBatchSize = 64;

/// 单批事件数的上界，防止请求方指定过大的批
constexpr std::uint32_t kMaxBatchSize     = 256;

/// @brief 作用域退出即拆除流：任何退出路径都不会漏掉注销与摘表
class StreamGuard final {
   public:
    explicit StreamGuard(CLIStream& stream) : stream_(stream) {}
    ~StreamGuard() { stream_.teardown(); }

    StreamGuard(const StreamGuard&)            = delete;
    StreamGuard& operator=(const StreamGuard&) = delete;

   private:
    CLIStream& stream_;
};

/// @brief 把一条消息写进订阅流
/// @return 客户端已断开为 false；其余异常照抛，由调用方翻译成状态
bool Write(CLIRuntimeService::ReceiveEventWriter& writer,
           hng::clisv::ReceiveEventResponse&& msg)
{
    try {
        writer.Write(std::move(msg));
    }
    catch (const userver::ugrpc::server::RpcInterruptedError&) {
        // 客户端断开由下一次写发现
        return false;
    }
    return true;
}

/// @brief 把一批事件写进订阅流；各事件载荷被移出
bool WriteBatch(CLIRuntimeService::ReceiveEventWriter& writer,
                hng::clisv::ReceiveEventBatch&& batch)
{
    hng::clisv::ReceiveEventResponse msg;
    *msg.mutable_batch() = std::move(batch);
    return Write(writer, std::move(msg));
}

/// @brief 写一条丢弃统计；不带 head，不与具体事件对应
bool WriteStats(CLIRuntimeService::ReceiveEventWriter& writer, uint64_t dropped)
{
    hng::clisv::ReceiveEventResponse msg;
    msg.mutable_stats()->set_dropped_events(dropped);
    return Write(writer, std::move(msg));
}

/// @brief 把流水线统计快照填进响应
void FillPipelineStats(const hng::PipelineStats& stats,
                       hng::clisv::pipeline_stats& out)
{
    for (const hng::CollectorLineStats& line : stats.collector) {
        hng::clisv::collector_line_stats* item = out.add_collector();
        item->set_line(line.line);
        item->set_consumed(line.consumed);
        item->set_consume_errors(line.consume_errors);
        item->set_channel_dropped(line.channel_dropped);
        item->set_channel_rejected(line.channel_rejected);
        item->set_reserve_failures(line.reserve_failures);
        item->set_skipped_probes(line.skipped_probes);
        item->set_attach_failed(line.attach_failed);
        item->set_pending_lost(line.pending_lost);
        item->set_malformed(line.malformed);
        item->set_attached(line.attached);
        item->set_polling(line.polling);
    }
    // 按接缝去重：collector 列取 Collector→Semantic 的输出通道，semantic 列取
    // Semantic→Engine 的输出通道。semantic.raw_* 与 collector 是同一个计数器，
    // engine 的逐源 dropped 与 semantic.out_* 也是同一个计数器，均不重复计。
    const auto drop_for = [&out](const std::string& line) {
        for (hng::clisv::line_drop_stats& item : *out.mutable_drops()) {
            if (item.line() == line) {
                return &item;
            }
        }
        hng::clisv::line_drop_stats* item = out.add_drops();
        item->set_line(line);
        return item;
    };
    for (const hng::CollectorLineStats& line : stats.collector) {
        hng::clisv::line_drop_stats* item = drop_for(line.line);
        item->set_collector_dropped(line.channel_dropped);
        item->set_collector_rejected(line.channel_rejected);
    }
    if (stats.semantic) {
        for (const hng::SemanticLineStats& line : stats.semantic->lines) {
            hng::clisv::line_drop_stats* item = drop_for(line.line);
            item->set_semantic_dropped(line.out_dropped);
            item->set_semantic_rejected(line.out_rejected);
        }
    }
    if (stats.semantic) {
        const hng::SemanticStats& source   = *stats.semantic;
        hng::clisv::semantic_stats* target = out.mutable_semantic();
        target->set_processed_syscall(source.processed_syscall);
        target->set_raw_syscall_dropped(source.raw_syscall_dropped);
        target->set_raw_syscall_rejected(source.raw_syscall_rejected);
        target->set_out_syscall_dropped(source.out_syscall_dropped);
        target->set_out_syscall_rejected(source.out_syscall_rejected);
        target->set_path_unresolved(source.path_unresolved);
    }
    if (stats.engine) {
        const hng::PipelineEngineStats& source = *stats.engine;
        hng::clisv::engine_stats* target       = out.mutable_engine();
        target->set_unsettled_events(source.unsettled_events);
        target->set_peak_cli_streams(source.peak_cli_streams);
        target->set_queue_rejected(source.queue_rejected);
        target->set_idle_waits(source.idle_waits);
        target->set_syscall_dropped(source.syscall_dropped);
        target->set_origin_unattributed(source.origin_unattributed);
    }
    if (stats.kernel_task) {
        const hng::KernelTaskStageStats& source = *stats.kernel_task;
        hng::clisv::kernel_task_stats* target   = out.mutable_kernel_task();
        target->set_entries(source.entries);
        target->set_seeded(source.seeded);
        target->set_births(source.births);
        target->set_exits(source.exits);
        target->set_renames(source.renames);
        target->set_promoted_to_process(source.promoted_to_process);
        target->set_tombstone_rejected(source.tombstone_rejected);
        target->set_tombstone_depth(source.tombstone_depth);
        for (const auto& entry : source.by_class) {
            hng::clisv::kernel_task_class_count* item = target->add_by_class();
            item->set_klass(entry.first);
            item->set_count(entry.second);
        }
    }
    hng::clisv::cli_stream_stats* cli = out.mutable_cli();
    cli->set_active(stats.cli.active);
    cli->set_peak(stats.cli.peak);
    cli->set_dropped(stats.cli.dropped);
}

}  // namespace

CLIRuntimeService::CLIRuntimeService(
    const userver::components::ComponentConfig& config,
    const userver::components::ComponentContext& context)
    : hng::clisv::RuntimeServiceBase::Component(config, context),
      deps_(context.FindComponent<CLIServer>().server_deps()),
      manager_(context.FindComponent<CLIServer>().stream_manager()),
      queue_capacity_(context.FindComponent<CLIServer>().queue_capacity())
{
}

CLIRuntimeService::ReceiveEventResult CLIRuntimeService::ReceiveEvent(
    CallContext& context, hng::clisv::ReceiveEventRequest&& request,
    ReceiveEventWriter& writer)
{
    // 依赖为空说明装配方漏填，不是客户端错误
    if (deps_.subs == nullptr) {
        return grpc::Status(grpc::StatusCode::FAILED_PRECONDITION,
                            "ReceiveEvent: subscriber registry is not installed");
    }

    try {
        std::string filter_error;
        std::optional<RuntimeInfoFilter> filter =
            hng::cli::ToRuntimeInfoFilter(request, filter_error);
        if (!filter.has_value()) {
            return grpc::Status(grpc::StatusCode::INVALID_ARGUMENT, filter_error);
        }

        const std::optional<CLIStreamManager::StreamSlot> slot =
            manager_.acquire();
        if (!slot.has_value()) {
            return grpc::Status(grpc::StatusCode::RESOURCE_EXHAUSTED,
                                "ReceiveEvent: too many concurrent streams");
        }

        CLIStream stream{manager_, *deps_.subs, std::move(*filter),
                         queue_capacity_};
        StreamGuard guard{stream};  // 确保任何退出路径都走 teardown()
        if (!stream.subscribe()) {
            return grpc::Status(grpc::StatusCode::UNAVAILABLE,
                                "ReceiveEvent: the engine is shutting down");
        }

        std::size_t cursor = 0;  // 消费进度只属于本次消费
        uint64_t reported  = 0;
        // 请求的 0 表示取默认值；上界只约束单条消息，不改变流的语义
        const std::size_t batch_size =
            request.batch_size() == 0
                ? kDefaultBatchSize
                : std::min<std::size_t>(request.batch_size(), kMaxBatchSize);
        for (;;) {
            // 取到多少发多少：队列一空就发送部分批，低速率下不引入等待
            hng::clisv::ReceiveEventBatch batch;
            std::size_t taken = 0;
            while (taken < batch_size) {
                hng::RuntimeEvent event{};
                if (!stream.try_pop(event, cursor)) {
                    break;
                }
                hng::cli::ToProto(event, *batch.add_records());
                ++taken;
            }
            if (taken != 0) {
                if (!WriteBatch(writer, std::move(batch))) {
                    break;  // 客户端已断开
                }
            }
            const uint64_t dropped = stream.dropped();
            if (dropped != reported) {
                reported = dropped;
                if (!WriteStats(writer, dropped)) {
                    break;
                }
            }
            if (taken == batch_size) {
                continue;  // 队列里还有事件：立即续取，不判 finished 也不挂起
            }
            if (stream.finished()) {
                break;
            }
            if (!stream.wait()) {
                break;  // 本任务已被取消
            }
        }
    }
    catch (const std::exception& e) {
        LOG_ERROR() << context.GetCallName() << " threw: " << e.what();
        return grpc::Status(grpc::StatusCode::INTERNAL, e.what());
    }
    return grpc::Status::OK;
}

CLIRuntimeService::GetPipelineStatsResult CLIRuntimeService::GetPipelineStats(
    CallContext& context, hng::clisv::GetPipelineStatsRequest&&)
{
    return hng::cli::ToResult<hng::clisv::GetPipelineStatsResponse>(
        context.GetCallName(), [&](hng::clisv::GetPipelineStatsResponse& out) {
            if (deps_.stats == nullptr) {
                throw userver::ugrpc::server::ErrorWithStatus(
                    grpc::StatusCode::FAILED_PRECONDITION,
                    "GetPipelineStats: stats service is not installed");
            }
            hng::PipelineStats stats = deps_.stats->snapshot();
            stats.cli                = manager_.stats();
            FillPipelineStats(stats, *out.mutable_stats());
        });
}
