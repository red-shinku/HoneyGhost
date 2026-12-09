/**
 * @file semantic.cc
 * @brief 语义聚合的多线轮转与停机排空。
 */
#include "agent/semantic/src/semantic.hpp"
#include "agent/util/include/log.hpp"
#include "agent/util/include/utf8_sanitize.hpp"

#include <cstdint>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace {

/// 每条语义线在单轮内最多处理的事件数
constexpr std::size_t kBudgetPerSource = 64;

const char* state_name(hng::ComponentState state) noexcept
{
    switch (state) {
        case hng::ComponentState::CONSTRUCTED:
            return "CONSTRUCTED";
        case hng::ComponentState::READY:
            return "READY";
        case hng::ComponentState::RUNNING:
            return "RUNNING";
        case hng::ComponentState::STOPPED:
            return "STOPPED";
    }
    return "UNKNOWN";
}

/// @brief 单条系统调用线的构造参数打包为线列表
std::vector<std::unique_ptr<hng::SemanticLine>> make_syscall_lines(
    hng::EventChannelReader<struct syscall_event>* raw_syscall,
    hng::EventChannelWriter<hng::syscall_semantic_data>* out_syscall)
{
    std::vector<std::unique_ptr<hng::SemanticLine>> lines;
    lines.push_back(hng::make_syscall_semantic_line(raw_syscall, out_syscall));
    return lines;
}

}  // namespace

SyscallSemanticLine::SyscallSemanticLine(
    hng::EventChannelReader<struct syscall_event>* raw_syscall,
    hng::EventChannelWriter<hng::syscall_semantic_data>* out_syscall,
    hng::ModuleTextWatch* module_watch)
    : raw_syscall_(raw_syscall),
      out_syscall_(out_syscall),
      module_watch_(module_watch)
{
    if ((raw_syscall_ == nullptr) != (out_syscall_ == nullptr)) {
        HNG_LOG_ERROR(
            "semantic syscall line misconfigured: raw and output channels must "
            "both be set");
    }
}

const char* SyscallSemanticLine::name() const noexcept { return "syscall"; }

int SyscallSemanticLine::epoll_fd() const noexcept
{
    if (raw_syscall_ == nullptr || out_syscall_ == nullptr) {
        return -1;
    }
    return raw_syscall_->fd();
}

std::size_t SyscallSemanticLine::drain(std::size_t budget)
{
    if (raw_syscall_ == nullptr || out_syscall_ == nullptr) {
        return 0;
    }
    std::size_t processed = 0;
    while (processed < budget) {
        struct syscall_event raw;
        if (!raw_syscall_->try_pop(raw)) {
            break;
        }
        hng::syscall_semantic_data out;
        syscall_tool_.transform_one(raw, out);
        observe_module_event(raw);
        // 每条事件至多计一次；输出通道拒收不影响该计数
        if (hng::has_unresolved_path(raw)) {
            path_unresolved_.fetch_add(1, std::memory_order_relaxed);
        }
        // 输出通道满或已关闭时丢弃，计数在通道内
        out_syscall_->push(std::move(out));
        ++processed;
    }
    processed_.fetch_add(processed, std::memory_order_relaxed);
    return processed;
}

void SyscallSemanticLine::close_sink() noexcept
{
    if (out_syscall_ != nullptr) {
        out_syscall_->close();
    }
}

std::uint64_t SyscallSemanticLine::module_updated() const noexcept
{
    return module_updated_.load(std::memory_order_relaxed);
}

void SyscallSemanticLine::observe_module_event(
    const struct syscall_event& raw) noexcept
{
    if (module_watch_ == nullptr) {
        return;
    }
    if (raw.hdr.name != SYSCALL_EVENT_MODULE_LOAD &&
        raw.hdr.name != SYSCALL_EVENT_MODULE_FREE) {
        return;
    }

    try {
        const std::string module = hng::sanitize_utf8(
            raw.kernel_event.module_name, sizeof(raw.kernel_event.module_name));
        if (module.empty()) {
            return;
        }
        if (raw.hdr.name == SYSCALL_EVENT_MODULE_FREE) {
            module_watch_->on_unloaded(module);
        }
        else {
            module_watch_->on_loaded(module);
        }
        module_updated_.fetch_add(1, std::memory_order_relaxed);
    }
    catch (const std::exception& error) {
        HNG_LOG_WARN("module text watch failed: {}", error.what());
    }
    catch (...) {
        HNG_LOG_WARN("module text watch failed with an unknown error");
    }
}

hng::SemanticLineStats SyscallSemanticLine::stats() const
{
    hng::SemanticLineStats snapshot;
    snapshot.line            = name();
    snapshot.processed       = processed_.load(std::memory_order_relaxed);
    snapshot.path_unresolved = path_unresolved_.load(std::memory_order_relaxed);
    if (raw_syscall_ != nullptr) {
        snapshot.raw_dropped  = raw_syscall_->dropped();
        snapshot.raw_rejected = raw_syscall_->rejected();
    }
    if (out_syscall_ != nullptr) {
        snapshot.out_dropped  = out_syscall_->dropped();
        snapshot.out_rejected = out_syscall_->rejected();
    }
    return snapshot;
}

namespace hng {

std::unique_ptr<hng::SemanticLine> make_syscall_semantic_line(
    hng::EventChannelReader<struct syscall_event>* raw_syscall,
    hng::EventChannelWriter<hng::syscall_semantic_data>* out_syscall,
    hng::ModuleTextWatch* module_watch)
{
    return std::make_unique<SyscallSemanticLine>(raw_syscall, out_syscall,
                                                 module_watch);
}

}  // namespace hng

Semantic::Semantic(std::vector<std::unique_ptr<hng::SemanticLine>> lines)
{
    lines_.reserve(lines.size());
    for (auto& line : lines) {
        if (!line) {
            continue;
        }
        lines_.push_back(std::move(line));
    }

    HNG_LOG_INFO("semantic created: {} line(s)", lines_.size());
    if (lines_.empty()) {
        HNG_LOG_WARN("semantic has no line; run() will wait for stop");
    }
    HNG_LOG_DEBUG("semantic budget: {} events per line per round",
                  kBudgetPerSource);
}

Semantic::Semantic(
    hng::EventChannelReader<struct syscall_event>* raw_syscall,
    hng::EventChannelWriter<hng::syscall_semantic_data>* out_syscall)
    : Semantic(make_syscall_lines(raw_syscall, out_syscall))
{
}

Semantic::~Semantic() = default;

std::size_t Semantic::drain_lines(std::size_t budget)
{
    std::size_t processed = 0;
    for (auto& line : lines_) {
        processed += line->drain(budget);
    }
    return processed;
}

void Semantic::register_sources()
{
    for (std::size_t i = 0; i < lines_.size(); ++i) {
        const int fd = lines_[i]->epoll_fd();
        if (fd >= 0) {
            loop_.add(fd, i + 1);
        }
    }
}

void Semantic::close_sinks() noexcept
{
    for (auto& line : lines_) {
        line->close_sink();
    }
}

void Semantic::run()
{
    hng::ComponentState expected = hng::ComponentState::READY;
    if (!lifecycle_.compare_exchange_strong(expected,
                                            hng::ComponentState::RUNNING)) {
        HNG_LOG_WARN("semantic run ignored: state is {}", state_name(expected));
        return;
    }

    HNG_LOG_INFO("semantic running: {} line(s)", lines_.size());

    try {
        register_sources();
        hng::EventLoop::Ready ready[hng::EventLoop::capacity()];
        while (!stopped_.load(std::memory_order_acquire)) {
            if (drain_lines(kBudgetPerSource) != 0) {
                continue;
            }
            // 所有线取空时交还了通知权，此处的阻塞不会丢唤醒。
            // 就绪源由下一轮的排空取走。
            (void)loop_.wait(ready, hng::EventLoop::capacity());
        }
    }
    catch (const std::system_error& error) {
        HNG_LOG_ERROR("semantic event loop failed: {}; stopping", error.what());
    }

    // 采集侧已停机后输入不再增长，逐线排空后退出。
    while (drain_lines(kBudgetPerSource) != 0) {
    }
    close_sinks();

    const hng::SemanticStats snapshot = stats();
    HNG_LOG_INFO("semantic stopped: processed {} syscall event(s)",
                 snapshot.processed_syscall);
    HNG_LOG_INFO("semantic drops: raw syscall {}, out syscall {}",
                 snapshot.raw_syscall_dropped + snapshot.raw_syscall_rejected,
                 snapshot.out_syscall_dropped + snapshot.out_syscall_rejected);

    lifecycle_.store(hng::ComponentState::STOPPED, std::memory_order_release);
}

void Semantic::stop()
{
    if (lifecycle_.load(std::memory_order_acquire) ==
        hng::ComponentState::STOPPED) {
        HNG_LOG_DEBUG("semantic stop ignored: already stopped");
        return;
    }
    if (stopped_.exchange(true, std::memory_order_acq_rel)) {
        HNG_LOG_DEBUG("semantic stop ignored: already requested");
        return;
    }

    const hng::ComponentState before = lifecycle_.load(std::memory_order_acquire);
    HNG_LOG_INFO("semantic stop requested: state {}", state_name(before));

    // 唤醒可能阻塞在事件循环上的语义线程
    loop_.request_stop();

    hng::ComponentState current = before;
    while (current != hng::ComponentState::RUNNING &&
           !lifecycle_.compare_exchange_weak(current,
                                             hng::ComponentState::STOPPED)) {
    }
    if (current != hng::ComponentState::RUNNING &&
        lifecycle_.load(std::memory_order_acquire) ==
            hng::ComponentState::STOPPED) {
        HNG_LOG_INFO("semantic stopped before run: state {}", state_name(before));
    }
}

hng::ComponentState Semantic::state() const
{
    return lifecycle_.load(std::memory_order_acquire);
}

hng::SemanticStats Semantic::stats() const
{
    hng::SemanticStats snapshot;
    snapshot.lines.reserve(lines_.size());
    for (const auto& line : lines_) {
        const hng::SemanticLineStats part = line->stats();
        // 既有 CLI 消费方只看 syscall 线；按线名把所有 syscall 行汇总成
        // 兼容视图，多线时与旧实现一致。
        if (part.line == "syscall") {
            snapshot.processed_syscall    += part.processed;
            snapshot.raw_syscall_dropped  += part.raw_dropped;
            snapshot.raw_syscall_rejected += part.raw_rejected;
            snapshot.out_syscall_dropped  += part.out_dropped;
            snapshot.out_syscall_rejected += part.out_rejected;
            snapshot.path_unresolved      += part.path_unresolved;
        }
        snapshot.lines.push_back(part);
    }
    return snapshot;
}
