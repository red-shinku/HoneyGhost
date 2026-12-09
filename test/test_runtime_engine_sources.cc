/**
 * @file test_runtime_engine_sources.cc
 * @brief 运行时引擎的多源轮转、每源预算与载荷变体，控制平面走替身。
 */
#include "agent/runtime_engine/include/runtime_engine_component.hpp"
#include "agent/runtime_engine/src/runtime_draft.hpp"
#include "agent/runtime_engine/src/runtime_engine.hpp"
#include "agent/util/include/event_channel.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

namespace {

int checks = 0;
#define REQUIRE(expression)                                                   \
    do {                                                                      \
        ++checks;                                                             \
        if (!(expression))                                                    \
            throw std::runtime_error(std::string(#expression) + " at line " + \
                                     std::to_string(__LINE__));               \
    } while (false)

constexpr std::size_t kBudget = 64;

template <class Pred>
bool wait_until(Pred done, int timeout_ms = 3000)
{
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (done()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return done();
}

hng::RuntimeEvent make_event(std::uint32_t pid)
{
    hng::RuntimeEvent event{};
    event.runtimeInfo.process   = hng::Process{pid, pid * 10ull};
    event.runtimeInfo.etype     = hng::EventType::SYSCALL_EVENT;
    event.runtimeInfo.roleID    = 1;
    event.runtimeInfo.contextID = 2;

    hng::syscall_semantic_data& syscall =
        event.data.emplace<hng::syscall_semantic_data>();
    syscall.head.pid            = pid;
    syscall.head.pid_start_time = pid * 10ull;
    syscall.head.type           = hng::EventType::SYSCALL_EVENT;
    syscall.data.emplace<hng::credential_semantic_data>();
    return event;
}

/// @brief 可观察轮转顺序的测试源：按剩余条数产出草稿
class CountingSource final : public hng::SemanticSource {
   public:
    struct Order {
        std::atomic<int> next{0};
        std::atomic<int> first{-1};
        std::atomic<int> second{-1};
    };

    CountingSource(const char* source_name, std::size_t pending,
                   std::uint32_t pid_base, Order& order)
        : name_(source_name),
          pending_(pending),
          pid_base_(pid_base),
          order_(order)
    {
    }

    const char* name() const noexcept override { return name_; }
    int epoll_fd() const noexcept override { return -1; }

    std::size_t take_round(RuntimeDraft* out, std::size_t capacity) override
    {
        const std::size_t call = calls_.fetch_add(1);
        const int tick         = order_.next.fetch_add(1);
        if (call == 0) {
            order_.first.store(tick);
        }
        if (call == 1) {
            order_.second.store(tick);
        }
        max_capacity_.store(std::max(max_capacity_.load(), capacity));
        const std::size_t taken = std::min(pending_.load(), capacity);
        for (std::size_t i = 0; i < taken; ++i) {
            out[i].event = make_event(pid_base_ + static_cast<std::uint32_t>(i));
            out[i].decision = ContextDeriveDecision{};
        }
        pending_.fetch_sub(taken);
        max_taken_.store(std::max(max_taken_.load(), taken));
        return taken;
    }

    std::size_t pending() const noexcept { return pending_.load(); }
    std::size_t calls() const noexcept { return calls_.load(); }

    /// @brief 固定上报的丢包数，用于核对引擎按源名归集
    void set_dropped(std::uint64_t value) noexcept { dropped_ = value; }
    std::uint64_t dropped() const noexcept override { return dropped_; }
    std::size_t max_capacity() const noexcept { return max_capacity_.load(); }
    std::size_t max_taken() const noexcept { return max_taken_.load(); }

   private:
    const char* name_;
    std::atomic<std::size_t> pending_;
    std::uint32_t pid_base_;
    Order& order_;
    std::atomic<std::size_t> calls_{0};
    std::atomic<std::size_t> max_capacity_{0};
    std::atomic<std::size_t> max_taken_{0};
    std::uint64_t dropped_ = 0;
};

/// @brief 记录投递数并核对载荷变体
class Sink final : public RuntimeDecisionSink {
   public:
    void on_event(const hng::RuntimeEvent& event,
                  const ContextDeriveDecision&) override
    {
        if (std::holds_alternative<hng::syscall_semantic_data>(event.data)) {
            const hng::syscall_semantic_data& syscall =
                std::get<hng::syscall_semantic_data>(event.data);
            if (syscall.head.pid != event.runtimeInfo.process.pid) {
                bad_variant.fetch_add(1);
            }
        }
        else if (std::holds_alternative<hng::kthread_semantic_data>(event.data)) {
            const hng::kthread_semantic_data& kthread =
                std::get<hng::kthread_semantic_data>(event.data);
            if (kthread.head.pid != event.runtimeInfo.process.pid) {
                bad_variant.fetch_add(1);
            }
            kthread_calls.fetch_add(1);
        }
        else if (std::holds_alternative<hng::io_uring_semantic_data>(
                     event.data)) {
            const hng::io_uring_semantic_data& io_uring =
                std::get<hng::io_uring_semantic_data>(event.data);
            if (io_uring.head.pid != event.runtimeInfo.process.pid) {
                bad_variant.fetch_add(1);
            }
            io_uring_calls.fetch_add(1);
        }
        else if (std::holds_alternative<hng::workqueue_semantic_data>(
                     event.data)) {
            const hng::workqueue_semantic_data& workqueue =
                std::get<hng::workqueue_semantic_data>(event.data);
            if (workqueue.head.pid != event.runtimeInfo.process.pid) {
                bad_variant.fetch_add(1);
            }
            workqueue_calls.fetch_add(1);
        }
        else if (std::holds_alternative<hng::net_semantic_data>(event.data)) {
            const hng::net_semantic_data& net =
                std::get<hng::net_semantic_data>(event.data);
            if (net.head.pid != event.runtimeInfo.process.pid) {
                bad_variant.fetch_add(1);
            }
            net_calls.fetch_add(1);
        }
        else if (std::holds_alternative<hng::umh_semantic_data>(event.data)) {
            const hng::umh_semantic_data& umh =
                std::get<hng::umh_semantic_data>(event.data);
            if (umh.head.pid != event.runtimeInfo.process.pid) {
                bad_variant.fetch_add(1);
            }
            umh_calls.fetch_add(1);
        }
        else {
            bad_variant.fetch_add(1);
        }
        calls.fetch_add(1);
    }

    std::atomic<int> calls{0};
    std::atomic<int> bad_variant{0};
    std::atomic<int> kthread_calls{0};
    std::atomic<int> io_uring_calls{0};
    std::atomic<int> workqueue_calls{0};
    std::atomic<int> net_calls{0};
    std::atomic<int> umh_calls{0};
};

void run_two_sources()
{
    CountingSource::Order order_a;
    CountingSource::Order order_b;
    auto owned_a = std::make_unique<CountingSource>("a", 100, 1000, order_a);
    auto owned_b = std::make_unique<CountingSource>("b", 5, 2000, order_b);
    CountingSource* source_a = owned_a.get();
    CountingSource* source_b = owned_b.get();

    hng::RuntimeEngineOptions options;
    options.sources.push_back(std::move(owned_a));
    options.sources.push_back(std::move(owned_b));

    RuntimeEngine engine(std::move(options));
    Sink sink;
    engine.add_system_sink(&sink);
    std::thread thread([&engine] { engine.run(); });

    REQUIRE(wait_until([&sink] { return sink.calls.load() == 105; }));
    REQUIRE(order_b.first.load() < order_a.second.load());

    engine.stop();
    thread.join();

    REQUIRE(source_a->pending() == 0);
    REQUIRE(source_b->pending() == 0);
    REQUIRE(source_a->max_capacity() == kBudget);
    REQUIRE(source_b->max_capacity() == kBudget);
    REQUIRE(source_a->max_taken() <= kBudget);
    REQUIRE(source_b->max_taken() <= kBudget);
    REQUIRE(sink.bad_variant.load() == 0);
    REQUIRE(engine.stats().syscall_dropped == 0);
}

/// @brief 一条内核线程语义事件，变体下标与 32..34 对应
hng::kthread_semantic_data make_kthread(std::uint32_t pid, hng::Subtype subtype)
{
    hng::kthread_semantic_data event;
    event.head.pid            = pid;
    event.head.pid_start_time = pid * 10ull;
    event.head.type           = hng::EventType::KTHREAD_EVENT;
    event.head.subtype        = subtype;
    event.head.task_kind      = hng::TaskKind::KTHREAD;
    event.head.tid            = pid;
    event.head.corr.kind      = hng::CorrKind::KTASK;
    event.head.corr.matchType = hng::CorrMatchType::ORPHAN;
    if (subtype == hng::Subtype::BIRTH) {
        event.data.emplace<hng::kthread_birth_semantic_data>();
    }
    else if (subtype == hng::Subtype::EXIT) {
        event.data.emplace<hng::kthread_exit_semantic_data>();
    }
    else {
        event.data.emplace<hng::kthread_rename_semantic_data>();
    }
    return event;
}

/// @brief 真实内核线程源与测试源混跑：轮转、变体与源名归集
void run_kthread_source()
{
    hng::EventChannel<hng::kthread_semantic_data> channel(32);

    CountingSource::Order order_other;
    auto owned_other =
        std::make_unique<CountingSource>("syscall", 4, 1000, order_other);
    CountingSource* source_other = owned_other.get();

    hng::RuntimeEngineOptions options;
    options.sources.push_back(std::move(owned_other));
    // 控制平面未接线：内核线程源只做注册表与归属的空转
    hng::add_kthread_source(options, &channel.reader(), nullptr, nullptr, nullptr,
                            nullptr, nullptr, nullptr);

    RuntimeEngine engine(std::move(options));
    Sink sink;
    engine.add_system_sink(&sink);

    channel.writer().push(make_kthread(3001, hng::Subtype::BIRTH));
    channel.writer().push(make_kthread(3002, hng::Subtype::EXIT));
    channel.writer().push(make_kthread(3003, hng::Subtype::RENAME));

    std::thread thread([&engine] { engine.run(); });

    REQUIRE(wait_until([&sink] { return sink.calls.load() == 7; }));
    engine.stop();
    thread.join();

    REQUIRE(sink.kthread_calls.load() == 3);
    REQUIRE(sink.bad_variant.load() == 0);
    REQUIRE(source_other->pending() == 0);

    const hng::RuntimeEngineStats stats = engine.stats();
    // 内核线程源没有通道丢包，但必须在逐源表里出现一次
    std::size_t kthread_lines           = 0;
    for (const hng::RuntimeSourceDrop& entry : stats.source_drops) {
        if (entry.line == "kthread") {
            ++kthread_lines;
            REQUIRE(entry.dropped == 0);
        }
    }
    REQUIRE(kthread_lines == 1);
    REQUIRE(stats.source_drops.size() == 2);
    REQUIRE(stats.syscall_dropped == 0);
}

hng::io_uring_semantic_data make_io_uring(std::uint32_t pid)
{
    hng::io_uring_semantic_data event;
    event.head.pid            = pid;
    event.head.pid_start_time = pid * 10ull;
    event.head.type           = hng::EventType::IO_URING_EVENT;
    event.head.subtype        = hng::Subtype::SUBMIT;
    event.head.task_kind      = hng::TaskKind::USER;
    event.head.tid            = pid;
    event.head.corr.id        = 0x5678;
    event.head.corr.kind      = hng::CorrKind::IO_URING_REQ;
    event.head.corr.matchType = hng::CorrMatchType::PTR;
    event.data.emplace<hng::io_uring_submit_semantic_data>();
    return event;
}

/// @brief 真实 io_uring 源与测试源混跑：轮转、载荷变体与源名归集
void run_io_uring_source()
{
    hng::EventChannel<hng::io_uring_semantic_data> channel(32);

    CountingSource::Order order_other;
    auto owned_other =
        std::make_unique<CountingSource>("syscall", 2, 1000, order_other);

    hng::RuntimeEngineOptions options;
    options.sources.push_back(std::move(owned_other));
    hng::add_io_uring_source(options, &channel.reader(), nullptr, nullptr,
                             nullptr, nullptr, nullptr, nullptr);

    RuntimeEngine engine(std::move(options));
    Sink sink;
    engine.add_system_sink(&sink);

    channel.writer().push(make_io_uring(5001));
    channel.writer().push(make_io_uring(5002));

    std::thread thread([&engine] { engine.run(); });
    REQUIRE(wait_until([&sink] { return sink.calls.load() == 4; }));
    engine.stop();
    thread.join();

    REQUIRE(sink.io_uring_calls.load() == 2);
    REQUIRE(sink.bad_variant.load() == 0);
    REQUIRE(engine.stats().source_drops.size() == 2);
    REQUIRE(engine.stats().source_drops[1].line == "io_uring");
    REQUIRE(engine.stats().source_drops[1].dropped == 0);
}

hng::workqueue_semantic_data make_workqueue(std::uint32_t pid)
{
    hng::workqueue_semantic_data event;
    event.head.pid            = pid;
    event.head.pid_start_time = pid * 10ull;
    event.head.type           = hng::EventType::WORKQUEUE_EVENT;
    event.head.subtype        = hng::Subtype::ENQUEUE;
    event.head.task_kind      = hng::TaskKind::USER;
    event.head.tid            = pid;
    event.head.corr.id        = 0x1234;
    event.head.corr.kind      = hng::CorrKind::WORK_ITEM;
    event.head.corr.matchType = hng::CorrMatchType::PTR;
    event.data.emplace<hng::workqueue_enqueue_semantic_data>();
    return event;
}

/// @brief 真实 workqueue 源与测试源混跑：轮转、载荷变体与源名归集
void run_workqueue_source()
{
    hng::EventChannel<hng::workqueue_semantic_data> channel(32);

    CountingSource::Order order_other;
    auto owned_other =
        std::make_unique<CountingSource>("syscall", 2, 1000, order_other);

    hng::RuntimeEngineOptions options;
    options.sources.push_back(std::move(owned_other));
    hng::add_workqueue_source(options, &channel.reader(), nullptr, nullptr,
                              nullptr, nullptr, nullptr, nullptr);

    RuntimeEngine engine(std::move(options));
    Sink sink;
    engine.add_system_sink(&sink);

    channel.writer().push(make_workqueue(4001));
    channel.writer().push(make_workqueue(4002));

    std::thread thread([&engine] { engine.run(); });
    REQUIRE(wait_until([&sink] { return sink.calls.load() == 4; }));
    engine.stop();
    thread.join();

    REQUIRE(sink.workqueue_calls.load() == 2);
    REQUIRE(sink.bad_variant.load() == 0);
    REQUIRE(engine.stats().source_drops.size() == 2);
    REQUIRE(engine.stats().source_drops[1].line == "workqueue");
    REQUIRE(engine.stats().source_drops[1].dropped == 0);
}

hng::net_semantic_data make_net(std::uint32_t pid)
{
    hng::net_semantic_data event;
    event.head.pid            = pid;
    event.head.pid_start_time = pid * 10ull;
    event.head.type           = hng::EventType::NET_EVENT;
    event.head.subtype        = hng::Subtype::SOCK_CREATE;
    event.head.task_kind      = hng::TaskKind::KTHREAD;
    event.head.tid            = pid;
    event.head.corr.id        = 0x9abc;
    event.head.corr.kind      = hng::CorrKind::SOCKET;
    event.head.corr.matchType = hng::CorrMatchType::OBJECT;
    event.data.emplace<hng::net_socket_create_semantic_data>();
    return event;
}

/// @brief 真实网络源与测试源混跑：轮转、载荷变体与源名归集
void run_net_source()
{
    hng::EventChannel<hng::net_semantic_data> channel(32);

    CountingSource::Order order_other;
    auto owned_other =
        std::make_unique<CountingSource>("syscall", 2, 1000, order_other);

    hng::RuntimeEngineOptions options;
    options.sources.push_back(std::move(owned_other));
    hng::add_net_source(options, &channel.reader(), nullptr, nullptr, nullptr,
                        nullptr, nullptr, nullptr);

    RuntimeEngine engine(std::move(options));
    Sink sink;
    engine.add_system_sink(&sink);

    channel.writer().push(make_net(6001));
    channel.writer().push(make_net(6002));

    std::thread thread([&engine] { engine.run(); });
    REQUIRE(wait_until([&sink] { return sink.calls.load() == 4; }));
    engine.stop();
    thread.join();

    REQUIRE(sink.net_calls.load() == 2);
    REQUIRE(sink.bad_variant.load() == 0);
    REQUIRE(engine.stats().source_drops.size() == 2);
    REQUIRE(engine.stats().source_drops[1].line == "net");
    REQUIRE(engine.stats().source_drops[1].dropped == 0);
}

hng::umh_semantic_data make_umh(std::uint32_t pid)
{
    hng::umh_semantic_data event;
    event.head.pid            = pid;
    event.head.pid_start_time = pid * 10ull;
    event.head.type           = hng::EventType::UMH_EVENT;
    event.head.subtype        = hng::Subtype::REQUEST;
    event.head.task_kind      = hng::TaskKind::KTHREAD;
    event.head.tid            = pid;
    event.head.corr.id        = 0x5a5a;
    event.head.corr.kind      = hng::CorrKind::UMH;
    event.head.corr.matchType = hng::CorrMatchType::GENERATION;
    event.data.emplace<hng::umh_request_semantic_data>();
    return event;
}

/// @brief 真实 UMH 源与测试源混跑：轮转、载荷变体与源名归集
void run_umh_source()
{
    hng::EventChannel<hng::umh_semantic_data> channel(32);

    CountingSource::Order order_other;
    auto owned_other =
        std::make_unique<CountingSource>("syscall", 2, 1000, order_other);

    hng::RuntimeEngineOptions options;
    options.sources.push_back(std::move(owned_other));
    hng::add_umh_source(options, &channel.reader(), nullptr, nullptr, nullptr,
                        nullptr, nullptr, nullptr);

    RuntimeEngine engine(std::move(options));
    Sink sink;
    engine.add_system_sink(&sink);

    channel.writer().push(make_umh(7001));
    channel.writer().push(make_umh(7002));

    std::thread thread([&engine] { engine.run(); });
    REQUIRE(wait_until([&sink] { return sink.calls.load() == 4; }));
    engine.stop();
    thread.join();

    REQUIRE(sink.umh_calls.load() == 2);
    REQUIRE(sink.bad_variant.load() == 0);
    REQUIRE(engine.stats().source_drops.size() == 2);
    REQUIRE(engine.stats().source_drops[1].line == "umh");
    REQUIRE(engine.stats().source_drops[1].dropped == 0);
}

/// @brief 逐源丢包表按源名归集，legacy syscall_dropped 只取 syscall 源
void run_source_drops()
{
    CountingSource::Order order_syscall;
    CountingSource::Order order_kthread;
    CountingSource::Order order_other;
    auto owned_syscall =
        std::make_unique<CountingSource>("syscall", 0, 0, order_syscall);
    auto owned_kthread =
        std::make_unique<CountingSource>("kthread", 0, 0, order_kthread);
    auto owned_other = std::make_unique<CountingSource>("net", 0, 0, order_other);
    owned_syscall->set_dropped(11);
    owned_kthread->set_dropped(7);
    owned_other->set_dropped(3);

    hng::RuntimeEngineOptions options;
    options.sources.push_back(std::move(owned_syscall));
    options.sources.push_back(std::move(owned_kthread));
    options.sources.push_back(std::move(owned_other));

    RuntimeEngine engine(std::move(options));
    const hng::RuntimeEngineStats stats = engine.stats();

    // legacy 字段只取名为 syscall 的那一条，不求和
    REQUIRE(stats.syscall_dropped == 11);
    REQUIRE(stats.source_drops.size() == 3);
    REQUIRE(stats.source_drops[0].line == "syscall");
    REQUIRE(stats.source_drops[0].dropped == 11);
    REQUIRE(stats.source_drops[1].line == "kthread");
    REQUIRE(stats.source_drops[1].dropped == 7);
    REQUIRE(stats.source_drops[2].line == "net");
    REQUIRE(stats.source_drops[2].dropped == 3);
}

}  // namespace

int main()
{
    try {
        run_two_sources();
        run_kthread_source();
        run_io_uring_source();
        run_workqueue_source();
        run_net_source();
        run_umh_source();
        run_source_drops();
        std::printf("PASS: runtime engine sources, %d checks\n", checks);
        return 0;
    }
    catch (const std::exception& error) {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        return 1;
    }
}
