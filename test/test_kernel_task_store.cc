/**
 * @file test_kernel_task_store.cc
 * @brief 内核线程存储层的单元测试
 * @details
 * 单线程直调 KernelTaskStore，并补一个读多写一的并发用例：
 *  - 插入、同身份刷新、comm 更新与 class 重算；
 *  - 退出删除、墓碑拒收迟到诞生、未登记退出的幂等墓碑；
 *  - 墓碑 TTL 过期后允许同身份重新登记；
 *  - exec 升格删除条目、不写墓碑并计 promoted_to_process；
 *  - 播种计数与类别统计；
 *  - 分片并发读写不崩、最终状态自洽。
 * @author red_shinku
 * @date 2026.11.02
 */

#include "agent/control_plane/src/kernel_task_store.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

int g_fail = 0;

#define CHECK(cond, msg)                                                         \
    do {                                                                         \
        if (!(cond)) {                                                           \
            ++g_fail;                                                            \
            std::fprintf(stderr, "[FAIL] %s:%d  %s\n", __FILE__, __LINE__, msg); \
        }                                                                        \
    } while (0)

hng::Process proc(uint32_t pid, uint64_t start)
{
    return hng::Process{pid, start};
}

/// 可控时钟：只随测试推进，供墓碑寿命用例
struct FakeClock {
    hng::RelationTimePoint now{};
};

KernelTaskStoreOptions timed_options(FakeClock& clock)
{
    KernelTaskStoreOptions options;
    options.tombstones.ttl = std::chrono::milliseconds(100);
    options.now            = [&clock] { return clock.now; };
    return options;
}

std::string comm_of(const KernelTaskRecord& record)
{
    return std::string(record.comm, record.comm_len);
}

std::size_t class_index(KthreadClass klass)
{
    return static_cast<std::size_t>(klass);
}

void run_insert_and_refresh()
{
    FakeClock clock;
    KernelTaskStore store(timed_options(clock));
    const hng::Process id = proc(100, 1000);
    const hng::Process creator = proc(1, 10);

    CHECK(store.upsert_birth(id, "kworker/0:1", creator), "首次诞生应插入");
    auto record = store.lookup(id);
    CHECK(record.has_value(), "插入后应可查");
    CHECK(record.has_value() && comm_of(*record) == "kworker/0:1",
          "comm 应保存");
    CHECK(record.has_value() && record->klass == KthreadClass::WORKER,
          "class 应随 comm 计算");
    CHECK(record.has_value() && record->creator == creator,
          "creator 应保存");
    CHECK(record.has_value() && record->first_seen_ns == record->last_seen_ns,
          "首次登记的两个时刻应相同");

    auto stats = store.stats();
    CHECK(stats.births == 1 && stats.entries == 1, "诞生与条目计数");
    CHECK(stats.by_class[class_index(KthreadClass::WORKER)] == 1,
          "WORKER 类别计数");
    CHECK(stats.seeded == 0, "事件诞生不计入播种");

    // 同身份刷新：comm 变化，class 重算，births 不增
    clock.now += std::chrono::milliseconds(10);
    CHECK(store.upsert_birth(id, "kworker/0:2", proc(2, 20)),
          "同身份刷新应成功");
    record = store.lookup(id);
    CHECK(record.has_value() && comm_of(*record) == "kworker/0:2",
          "刷新应更新 comm");
    CHECK(record.has_value() && record->creator == creator,
          "刷新不得改写首次创建者");
    CHECK(record.has_value() && record->last_seen_ns > record->first_seen_ns,
          "刷新应推进 last_seen");
    stats = store.stats();
    CHECK(stats.births == 1, "刷新不得增加 births");
    CHECK(stats.renames == 1, "comm 变化应计 renames");

    // update_comm：class 重算、未命中返回 false
    CHECK(store.update_comm(id, "ksoftirqd/0"), "命中更新应成功");
    record = store.lookup(id);
    CHECK(record.has_value() && record->klass == KthreadClass::SOFTIRQ,
          "update_comm 应重算 class");
    CHECK(!store.update_comm(proc(999, 9999), "kworker/0:3"),
          "未命中的 update_comm 应返回 false");
    CHECK(store.stats().renames == 2, "第二次 comm 变化应再计一次");
}

void run_remove_and_tombstone()
{
    FakeClock clock;
    KernelTaskStore store(timed_options(clock));
    const hng::Process id = proc(200, 2000);

    CHECK(store.upsert_birth(id, "kcompactd0", proc(0, 0)), "诞生应插入");
    CHECK(store.remove(id), "退出恒返回 true");
    CHECK(!store.lookup(id).has_value(), "退出应删除记录");
    CHECK(store.tombstone_size() == 1, "退出应写墓碑");

    CHECK(!store.upsert_birth(id, "kcompactd1", proc(0, 0)),
          "命中墓碑的迟到诞生应被拒");
    CHECK(!store.lookup(id).has_value(), "被拒的诞生不得插入");
    auto stats = store.stats();
    CHECK(stats.tombstone_rejected == 1, "墓碑拒收应计数");
    CHECK(stats.exits == 1, "一次退出事件计一次");
    CHECK(stats.entries == 0, "退出后无存活条目");

    // 未登记退出也写墓碑且幂等
    CHECK(store.remove(proc(201, 2001)), "未登记退出恒返回 true");
    CHECK(store.tombstone_size() == 2, "未登记退出应写墓碑");
    CHECK(store.remove(proc(201, 2001)), "重复退出仍返回 true");
    CHECK(store.tombstone_size() == 2, "重复退出不得新增墓碑");
}

void run_ttl_expiry()
{
    FakeClock clock;
    KernelTaskStore store(timed_options(clock));
    const hng::Process id = proc(300, 3000);

    CHECK(store.upsert_birth(id, "kswapd0", proc(1, 10)), "诞生应插入");
    CHECK(store.remove(id), "退出应成功");
    CHECK(store.tombstone_size() == 1, "退出后墓碑存在");

    clock.now += std::chrono::milliseconds(99);
    CHECK(!store.upsert_birth(id, "kswapd0", proc(1, 10)),
          "墓碑未过期时应拒收");

    clock.now += std::chrono::milliseconds(2);
    CHECK(store.upsert_birth(id, "kswapd0", proc(1, 10)),
          "墓碑过期后应允许重新登记");
    CHECK(store.tombstone_size() == 0, "过期墓碑应被清理");
    CHECK(store.lookup(id).has_value(), "重新登记后应可查");
}

void run_promotion()
{
    FakeClock clock;
    KernelTaskStore store(timed_options(clock));
    const hng::Process id = proc(400, 4000);
    const hng::Process creator = proc(7, 70);

    CHECK(store.upsert_birth(id, "kworker/1:1", creator), "诞生应插入");
    const auto promoted = store.promote_to_process(id);
    CHECK(promoted.has_value() && *promoted == creator,
          "升格应交出创建者");
    CHECK(!store.lookup(id).has_value(), "升格应删除条目");
    CHECK(store.tombstone_size() == 0, "升格不得写墓碑");
    CHECK(store.stats().promoted_to_process == 1, "升格应计数");

    CHECK(!store.promote_to_process(id).has_value(), "未命中升格返回空");
    CHECK(store.stats().promoted_to_process == 1, "未命中不得增加计数");
}

void run_seed()
{
    FakeClock clock;
    KernelTaskStore store(timed_options(clock));

    hng::KernelTaskSeedEntry worker;
    worker.id = proc(500, 5000);
    std::snprintf(worker.comm, sizeof(worker.comm), "%s", "kworker/2:1");

    hng::KernelTaskSeedEntry migration;
    migration.id = proc(501, 5001);
    std::snprintf(migration.comm, sizeof(migration.comm), "%s", "migration/0");

    hng::KernelTaskSeedEntry duplicate = worker;
    hng::KernelTaskSeedEntry invalid;
    invalid.id = proc(0, 0);

    const std::size_t seeded = store.seed(
        std::vector<hng::KernelTaskSeedEntry>{worker, migration, duplicate,
                                              invalid});
    CHECK(seeded == 2, "播种只接受两个合法且不重复的身份");
    CHECK(store.size() == 2, "播种后应有两个条目");
    auto stats = store.stats();
    CHECK(stats.seeded == 2, "播种计数");
    CHECK(stats.births == 0, "播种不增加事件 births");
    CHECK(stats.by_class[class_index(KthreadClass::WORKER)] == 1,
          "播种后的 WORKER 计数");
    CHECK(stats.by_class[class_index(KthreadClass::MIGRATION)] == 1,
          "播种后的 MIGRATION 计数");
    const auto record = store.lookup(worker.id);
    CHECK(record.has_value() && comm_of(*record) == "kworker/2:1",
          "播种应保存 comm");
}

void run_shard_concurrency()
{
    KernelTaskStoreOptions options;
    options.shards = 8;
    KernelTaskStore store(options);

    constexpr int kWriterRounds = 400;
    constexpr int kPidBase      = 1000;
    std::atomic<bool> start{false};
    std::atomic<bool> stop{false};

    std::thread writer([&store, &start, &stop] {
        while (!start.load(std::memory_order_acquire)) {
        }
        for (int i = 0; i < kWriterRounds; ++i) {
            const uint32_t pid = static_cast<uint32_t>(kPidBase + i);
            store.upsert_birth(proc(pid, pid * 10), "kworker/0:1",
                               proc(0, 0));
            store.lookup(proc(pid, pid * 10));
            store.update_comm(proc(pid, pid * 10), "kworker/0:2");
            store.remove(proc(pid, pid * 10));
        }
        stop.store(true, std::memory_order_release);
    });

    std::vector<std::thread> readers;
    for (int i = 0; i < 3; ++i) {
        readers.emplace_back([&store, &start, &stop] {
            while (!start.load(std::memory_order_acquire)) {
            }
            while (!stop.load(std::memory_order_acquire)) {
                (void)store.size();
                (void)store.class_counts();
                (void)store.stats();
                (void)store.lookup(proc(1005, 10050));
                (void)store.records();
            }
        });
    }

    start.store(true, std::memory_order_release);
    writer.join();
    for (std::thread& reader : readers) {
        reader.join();
    }

    CHECK(store.size() == 0, "读写结束后不应遗留条目");
    const KernelTaskStats stats = store.stats();
    CHECK(stats.births == kWriterRounds, "每轮诞生都应计数");
    CHECK(stats.exits == kWriterRounds, "每轮退出都应计数");
    CHECK(stats.renames == kWriterRounds, "每轮 comm 更新都应计数");
    CHECK(stats.tombstone_rejected == 0, "同一身份每轮先删除再插入，不应拒收");
}

void run_zero_shards()
{
    KernelTaskStoreOptions options;
    options.shards = 0;
    KernelTaskStore store(options);
    CHECK(store.upsert_birth(proc(600, 6000), "kthreadd", proc(0, 0)),
          "0 分片应按 1 片工作");
    CHECK(store.size() == 1, "0 分片仍应可写");
}

}  // namespace

int main()
{
    run_insert_and_refresh();
    run_remove_and_tombstone();
    run_ttl_expiry();
    run_promotion();
    run_seed();
    run_shard_concurrency();
    run_zero_shards();

    if (g_fail) {
        std::fprintf(stderr, "TOTAL FAILURES: %d\n", g_fail);
        return 1;
    }
    std::printf("ALL PASS\n");
    return 0;
}
