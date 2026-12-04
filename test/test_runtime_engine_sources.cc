/**
 * @file test_runtime_engine_sources.cc
 * @brief 运行时引擎的多源轮转、每源预算与载荷变体，控制平面走替身。
 */
#include "agent/runtime_engine/include/runtime_draft.hpp"
#include "agent/runtime_engine/src/runtime_engine.hpp"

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
        : name_(source_name), pending_(pending), pid_base_(pid_base),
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
            out[i].event =
                make_event(pid_base_ + static_cast<std::uint32_t>(i));
            out[i].decision = ContextDeriveDecision{};
        }
        pending_.fetch_sub(taken);
        max_taken_.store(std::max(max_taken_.load(), taken));
        return taken;
    }

    std::size_t pending() const noexcept { return pending_.load(); }
    std::size_t calls() const noexcept { return calls_.load(); }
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
};

/// @brief 记录投递数并核对 syscall 载荷变体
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
        else {
            bad_variant.fetch_add(1);
        }
        calls.fetch_add(1);
    }

    std::atomic<int> calls{0};
    std::atomic<int> bad_variant{0};
};

void run_two_sources()
{
    CountingSource::Order order_a;
    CountingSource::Order order_b;
    auto owned_a =
        std::make_unique<CountingSource>("a", 100, 1000, order_a);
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

}  // namespace

int main()
{
    try {
        run_two_sources();
        std::printf("PASS: runtime engine sources, %d checks\n", checks);
        return 0;
    }
    catch (const std::exception& error) {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        return 1;
    }
}
