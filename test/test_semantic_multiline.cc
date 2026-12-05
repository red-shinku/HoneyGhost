/**
 * @file test_semantic_multiline.cc
 * @brief 语义聚合的多线轮转、每线预算与停机排空，无 IO / 无特权。
 */
#include "agent/semantic/src/semantic.hpp"
#include "agent/util/include/event_channel.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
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
bool wait_until(Pred done, int timeout_ms = 2000)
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

/// @brief 可观察轮转顺序的测试线：按剩余条数返回，不接 epoll
class CountingLine final : public hng::SemanticLine {
   public:
    struct Order {
        std::atomic<int> next{0};
        std::atomic<int> first{-1};
        std::atomic<int> second{-1};
    };

    CountingLine(const char* line_name, std::size_t pending, Order& order)
        : name_(line_name), pending_(pending), order_(order)
    {
    }

    const char* name() const noexcept override { return name_; }
    int epoll_fd() const noexcept override { return -1; }

    std::size_t drain(std::size_t budget) override
    {
        const std::size_t call = calls_.fetch_add(1);
        const int tick         = order_.next.fetch_add(1);
        if (call == 0) {
            order_.first.store(tick);
        }
        if (call == 1) {
            order_.second.store(tick);
        }
        max_budget_.store(std::max(max_budget_.load(), budget));
        const std::size_t taken = std::min(pending_.load(), budget);
        pending_.fetch_sub(taken);
        max_taken_.store(std::max(max_taken_.load(), taken));
        processed_.fetch_add(taken);
        return taken;
    }

    std::size_t pending() const noexcept { return pending_.load(); }
    std::size_t processed() const noexcept { return processed_.load(); }
    std::size_t calls() const noexcept { return calls_.load(); }
    std::size_t max_budget() const noexcept { return max_budget_.load(); }
    std::size_t max_taken() const noexcept { return max_taken_.load(); }

    hng::SemanticLineStats stats() const override
    {
        hng::SemanticLineStats snapshot;
        snapshot.line      = name_;
        snapshot.processed = processed_.load();
        return snapshot;
    }

   private:
    const char* name_;
    std::atomic<std::size_t> pending_;
    Order& order_;
    std::atomic<std::size_t> calls_{0};
    std::atomic<std::size_t> processed_{0};
    std::atomic<std::size_t> max_budget_{0};
    std::atomic<std::size_t> max_taken_{0};
};

syscall_event make_syscall_raw(uint32_t pid)
{
    syscall_event raw{};
    raw.hdr.head.pid            = pid;
    raw.hdr.subtype             = PROCESS_EVENT;
    raw.hdr.name                = SYSCALL_EVENT_EXIT_GROUP;
    raw.process_event.exit_code = 0;
    return raw;
}

/// @brief 两条真实 syscall 线：都被消费，停机时都被排空并关闭输出
void two_syscall_lines()
{
    hng::EventChannel<syscall_event> raw_a(64);
    hng::EventChannel<syscall_event> raw_b(64);
    hng::EventChannel<hng::syscall_semantic_data> out_a(64);
    hng::EventChannel<hng::syscall_semantic_data> out_b(64);

    std::vector<std::unique_ptr<hng::SemanticLine>> lines;
    lines.push_back(
        hng::make_syscall_semantic_line(&raw_a.reader(), &out_a.writer()));
    lines.push_back(
        hng::make_syscall_semantic_line(&raw_b.reader(), &out_b.writer()));

    Semantic semantic(std::move(lines));
    std::thread thread([&semantic] { semantic.run(); });

    for (uint32_t i = 0; i < 3; ++i) {
        REQUIRE(raw_a.writer().push(make_syscall_raw(100 + i)));
    }
    for (uint32_t i = 0; i < 5; ++i) {
        REQUIRE(raw_b.writer().push(make_syscall_raw(200 + i)));
    }
    REQUIRE(wait_until(
        [&out_a, &out_b] { return out_a.size() == 3 && out_b.size() == 5; }));

    semantic.stop();
    thread.join();

    REQUIRE(semantic.state() == hng::ComponentState::STOPPED);
    REQUIRE(raw_a.empty());
    REQUIRE(raw_b.empty());
    REQUIRE(out_a.reader().closed());
    REQUIRE(out_b.reader().closed());
    const hng::SemanticStats stats = semantic.stats();
    REQUIRE(stats.processed_syscall == 8);
    REQUIRE(stats.lines.size() == 2);
    REQUIRE(stats.lines[0].line == "syscall");
    REQUIRE(stats.lines[1].line == "syscall");
}

/// @brief 每条线单轮至多 64 条；两条线都取空
void per_line_budget()
{
    CountingLine::Order order_a;
    CountingLine::Order order_b;
    auto owned_a         = std::make_unique<CountingLine>("a", 200, order_a);
    auto owned_b         = std::make_unique<CountingLine>("b", 200, order_b);
    CountingLine* line_a = owned_a.get();
    CountingLine* line_b = owned_b.get();

    std::vector<std::unique_ptr<hng::SemanticLine>> lines;
    lines.push_back(std::move(owned_a));
    lines.push_back(std::move(owned_b));

    Semantic semantic(std::move(lines));
    std::thread thread([&semantic] { semantic.run(); });

    REQUIRE(wait_until([line_a, line_b] {
        return line_a->pending() == 0 && line_b->pending() == 0;
    }));
    semantic.stop();
    thread.join();

    REQUIRE(line_a->pending() == 0);
    REQUIRE(line_b->pending() == 0);
    REQUIRE(line_a->max_budget() == kBudget);
    REQUIRE(line_b->max_budget() == kBudget);
    REQUIRE(line_a->max_taken() <= kBudget);
    REQUIRE(line_b->max_taken() <= kBudget);
    const hng::SemanticStats stats = semantic.stats();
    REQUIRE(stats.lines.size() == 2);
    REQUIRE(stats.lines[0].line == "a");
    REQUIRE(stats.lines[1].line == "b");
}

/// @brief 一条线持续有数据时，另一条线仍能在同一轮的下一槽被消费
void no_starvation()
{
    CountingLine::Order order_a;
    CountingLine::Order order_b;
    auto owned_a         = std::make_unique<CountingLine>("a", 100000, order_a);
    auto owned_b         = std::make_unique<CountingLine>("b", 1, order_b);
    CountingLine* line_a = owned_a.get();
    CountingLine* line_b = owned_b.get();

    std::vector<std::unique_ptr<hng::SemanticLine>> lines;
    lines.push_back(std::move(owned_a));
    lines.push_back(std::move(owned_b));

    Semantic semantic(std::move(lines));
    std::thread thread([&semantic] { semantic.run(); });

    REQUIRE(wait_until([line_a, line_b] {
        return line_a->calls() >= 2 && line_b->calls() >= 1;
    }));
    REQUIRE(order_b.first.load() < order_a.second.load());

    semantic.stop();
    thread.join();

    REQUIRE(line_a->pending() == 0);
    REQUIRE(line_b->pending() == 0);
}

}  // namespace

int main()
{
    try {
        two_syscall_lines();
        per_line_budget();
        no_starvation();
        std::printf("PASS: semantic multiline, %d checks\n", checks);
        return 0;
    }
    catch (const std::exception& error) {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        return 1;
    }
}
