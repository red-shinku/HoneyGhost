/**
 * @file runtime_engine.cc
 * @brief 运行时引擎的实现
 * @author red-shinku
 * @date 2026.10.11
 */

#include "agent/runtime_engine/src/runtime_engine.hpp"

#include <algorithm>
#include <string_view>
#include <system_error>
#include <utility>

#include "agent/util/include/log.hpp"

namespace {

/// 系统调用源的名字；引擎按名字取它的丢包计数，不依赖源的具体类型
constexpr std::string_view kSyscallSourceName = "syscall";

}  // namespace

RuntimeEngine::RuntimeEngine(hng::RuntimeEngineOptions options)
{
    sources_.reserve(options.sources.size());
    for (auto& source : options.sources) {
        if (source) {
            sources_.push_back(std::move(source));
        }
    }
    if (sources_.empty()) {
        HNG_LOG_WARN("engine has no semantic source; only commands are served");
    }
}

void RuntimeEngine::add_system_sink(RuntimeDecisionSink* sink)
{
    if (sink == nullptr) {
        return;
    }
    dispatcher_.add_system_sink(sink);
}

void RuntimeEngine::register_sources()
{
    loop_.add(commands_wakeup_.fd(), kCommandTag);
    for (std::size_t i = 0; i < sources_.size(); ++i) {
        const int fd = sources_[i]->epoll_fd();
        if (fd >= 0) {
            loop_.add(fd, kSourceTagBase + i);
        }
    }
}

std::uint64_t RuntimeEngine::syscall_dropped() const
{
    std::uint64_t total = 0;
    for (const auto& source : sources_) {
        if (source != nullptr && kSyscallSourceName == source->name()) {
            total += source->dropped();
        }
    }
    return total;
}

std::vector<hng::RuntimeSourceDrop> RuntimeEngine::source_drops() const
{
    std::vector<hng::RuntimeSourceDrop> drops;
    drops.reserve(sources_.size());
    for (const auto& source : sources_) {
        if (source == nullptr) {
            continue;
        }
        hng::RuntimeSourceDrop entry;
        entry.line    = source->name();
        entry.dropped = source->dropped();
        drops.push_back(std::move(entry));
    }
    return drops;
}

void RuntimeEngine::run()
{
    RuntimeDraft drafts[kMaxDraftsPerRound]{};
    hng::EventLoop::Ready ready[hng::EventLoop::capacity()];

    try {
        if (!stopped_.load(std::memory_order_acquire)) {
            register_sources();
            while (!stopped_.load(std::memory_order_acquire)) {
                land_commands();
                if (drain_events(drafts) != 0) {
                    continue;
                }
                // 命令与输入都已取空：它们各自在取空时交还了通知权，
                // 此处的阻塞不会丢唤醒。就绪源由下一轮的排空取走。
                idle_waits_.fetch_add(1, std::memory_order_relaxed);
                (void)loop_.wait(ready, hng::EventLoop::capacity());
            }
        }
    }
    catch (const std::system_error& error) {
        HNG_LOG_ERROR("engine event loop failed: {}; stopping", error.what());
    }

    // 停机：已入队的命令仍会落地，随后排空已入队事件。装配层先停语义再停
    // 引擎，故此时输入不再增长，取空即结束。
    land_commands();
    while (drain_events(drafts) != 0) {
    }
    dispatcher_.clear();

    HNG_LOG_INFO(
        "engine stopped: {} idle wait(s), {} unsettled event(s), {} rejected "
        "command(s), {} syscall drop(s)",
        idle_waits_.load(std::memory_order_relaxed),
        unsettled_events_.load(std::memory_order_relaxed),
        queue_rejected_.load(std::memory_order_relaxed), syscall_dropped());
}

void RuntimeEngine::stop()
{
    // 先关门：此后入队一律被拒，下面的排空不会再遇到新命令
    commands_.stop();
    stopped_.store(true, std::memory_order_release);
    // 唤醒可能阻塞在事件循环上的引擎线程
    loop_.request_stop();
}

bool RuntimeEngine::subscribe(RuntimeEventSink* sink, RuntimeInfoFilter filter,
                              UnsubscribeAck* ack)
{
    Command cmd;
    cmd.kind   = Command::Kind::SUBSCRIBE;
    cmd.sink   = sink;
    cmd.filter = std::move(filter);
    cmd.ack    = ack;

    if (!commands_.push(std::move(cmd))) {
        queue_rejected_.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    commands_wakeup_.notify();
    return true;
}

void RuntimeEngine::unsubscribe(RuntimeEventSink* sink)
{
    Command cmd;
    cmd.kind = Command::Kind::UNSUBSCRIBE;
    cmd.sink = sink;

    if (!commands_.push(std::move(cmd))) {
        queue_rejected_.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    commands_wakeup_.notify();
}

hng::RuntimeEngineStats RuntimeEngine::stats() const
{
    hng::RuntimeEngineStats snapshot;
    snapshot.unsettled_events = unsettled_events_.load(std::memory_order_relaxed);
    snapshot.peak_cli_streams = peak_cli_streams_.load(std::memory_order_relaxed);
    snapshot.queue_rejected   = queue_rejected_.load(std::memory_order_relaxed);
    snapshot.idle_waits       = idle_waits_.load(std::memory_order_relaxed);
    snapshot.syscall_dropped  = syscall_dropped();
    snapshot.origin_unattributed =
        origin_unattributed_.load(std::memory_order_relaxed);
    snapshot.source_drops = source_drops();
    return snapshot;
}

bool RuntimeEngine::next_command(Command& cmd)
{
    if (commands_.try_pop(cmd)) {
        return true;
    }
    // 取空：交还通知权，并复查一次以捕获交还之前的入队
    commands_wakeup_.consume();
    return commands_.try_pop(cmd);
}

void RuntimeEngine::land_commands()
{
    Command cmd;
    while (next_command(cmd)) {
        land(cmd);
    }
}

std::size_t RuntimeEngine::drain_events(RuntimeDraft* drafts)
{
    std::size_t total = 0;
    while (total < kMaxEventsPerWake) {
        std::size_t round = 0;
        for (auto& source : sources_) {
            const std::size_t remaining = kMaxEventsPerWake - total;
            const std::size_t want      = std::min(kBudgetPerSource, remaining);
            const std::size_t taken     = source->take_round(drafts, want);
            for (std::size_t i = 0; i < taken; ++i) {
                const hng::RuntimeInformation& info = drafts[i].event.runtimeInfo;
                if (info.roleID == 0 || info.contextID == 0) {
                    unsettled_events_.fetch_add(1, std::memory_order_relaxed);
                }
                // 发起者未知时不计；发起者已识别但查不到归属才计
                if ((info.corr.initiator.pid != 0 ||
                     info.corr.initiator.pid_start_time != 0) &&
                    info.originRoleID == 0 && info.originContextID == 0) {
                    origin_unattributed_.fetch_add(1, std::memory_order_relaxed);
                }
                dispatcher_.dispatch(drafts[i].event, drafts[i].decision);
            }
            round += taken;
            total += taken;
            if (total >= kMaxEventsPerWake) {
                break;
            }
        }
        if (round == 0) {
            break;
        }
    }
    return total;
}

void RuntimeEngine::land(Command& cmd)
{
    switch (cmd.kind) {
        case Command::Kind::SUBSCRIBE: {
            dispatcher_.add_cli_sink(cmd.sink, std::move(cmd.filter), cmd.ack);

            const std::size_t current = dispatcher_.cli_sink_count();
            if (current > peak_cli_streams_.load(std::memory_order_relaxed)) {
                peak_cli_streams_.store(current, std::memory_order_relaxed);
            }
            break;
        }
        case Command::Kind::UNSUBSCRIBE:
            // 销号回执由分发器在实际摘表时回调
            dispatcher_.remove_cli_sink(cmd.sink);
            break;
    }
}
