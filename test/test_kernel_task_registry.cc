/**
 * @file test_kernel_task_registry.cc
 * @brief 内核线程注册表的单元测试
 * @details
 * 覆盖播种计数、过滤名单展开、创建者查询与对外快照；无 IO / 无特权。
 * @author red_shinku
 * @date 2026.11.02
 */

#include "agent/control_plane/include/kernel_task_registry.hpp"

#include <cstdio>
#include <cstring>
#include <string>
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

hng::KernelTaskSeedEntry seed_entry(uint32_t pid, uint64_t start,
                                    const char* comm)
{
    hng::KernelTaskSeedEntry entry;
    entry.id = proc(pid, start);
    std::snprintf(entry.comm, sizeof(entry.comm), "%s", comm);
    return entry;
}

void run_seed_and_stats()
{
    hng::KernelTaskRegistry registry;
    const std::vector<hng::KernelTaskSeedEntry> entries = {
        seed_entry(10, 100, "kworker/0:1"),
        seed_entry(11, 110, "migration/0"),
        seed_entry(12, 120, "rcu_preempt"),
        seed_entry(13, 130, "watchdog/0"),
        seed_entry(14, 140, "kauditd"),
        seed_entry(0, 0, "invalid"),
    };
    CHECK(registry.seed(entries) == 5, "五个合法条目应全部播种");
    CHECK(registry.size() == 5, "播种后条目数应为 5");

    const KernelTaskStats stats = registry.stats();
    CHECK(stats.seeded == 5, "播种计数应为 5");
    CHECK(stats.entries == 5, "统计中的条目数应为 5");
    CHECK(stats.births == 0, "播种不增加事件 births");
    CHECK(stats.by_class[static_cast<std::size_t>(KthreadClass::WORKER)] == 1,
          "WORKER 计数");
    CHECK(stats.by_class[static_cast<std::size_t>(KthreadClass::OTHER)] == 1,
          "OTHER 计数");

    const auto snapshot = registry.lookup(proc(10, 100));
    CHECK(snapshot.has_value(), "播种条目应可查");
    CHECK(snapshot.has_value() && snapshot->comm == "kworker/0:1",
          "对外快照应给出去尾零的 comm");
    CHECK(snapshot.has_value() && snapshot->klass == KthreadClass::WORKER,
          "对外快照应带类别");
    CHECK(!registry.lookup(proc(99, 990)).has_value(), "未登记身份应为空");
}

void run_ignored_entries()
{
    hng::KernelTaskRegistry registry;
    registry.seed({seed_entry(30, 300, "watchdog/1"),
                   seed_entry(10, 100, "migration/1"),
                   seed_entry(20, 200, "rcu_preempt"),
                   seed_entry(40, 400, "kworker/0:1"),
                   seed_entry(50, 500, "irq/24-nvme")});

    const std::vector<hng::Process> ignored = registry.ignored_entries();
    CHECK(ignored.size() == 3, "默认忽略类应展开出三个身份");
    CHECK(ignored.size() == 3 && ignored[0] == proc(10, 100) &&
              ignored[1] == proc(20, 200) && ignored[2] == proc(30, 300),
          "忽略名单应按 pid 升序且只含 MIGRATION/RCU/WATCHDOG");

    registry.remove(proc(20, 200));
    CHECK(registry.ignored_entries().size() == 2, "退出条目应移出忽略名单");
}

void run_creator_of()
{
    hng::KernelTaskRegistry registry;
    const hng::Process id      = proc(60, 600);
    const hng::Process creator = proc(7, 70);
    CHECK(registry.upsert_birth(id, "kworker/1:1", creator), "诞生应插入");
    const auto found = registry.creator_of(id);
    CHECK(found.has_value() && *found == creator, "creator_of 应返回创建者");
    CHECK(!registry.creator_of(proc(61, 610)).has_value(),
          "未命中时 creator_of 应返回空");

    CHECK(registry.remove(id), "退出应成功");
    CHECK(!registry.creator_of(id).has_value(), "退出后 creator_of 应为空");
    CHECK(registry.tombstone_size() == 1, "退出应写墓碑");
}

void run_promotion()
{
    hng::KernelTaskRegistry registry;
    const hng::Process id      = proc(70, 700);
    const hng::Process creator = proc(8, 80);
    CHECK(registry.upsert_birth(id, "kworker/2:1", creator), "诞生应插入");
    const auto promoted = registry.promote_to_process(id);
    CHECK(promoted.has_value() && *promoted == creator,
          "exec 升格应交出创建者");
    CHECK(!registry.lookup(id).has_value(), "exec 升格应删除条目");
    CHECK(registry.stats().promoted_to_process == 1, "升格应计数");
    CHECK(registry.tombstone_size() == 0, "升格不得写墓碑");
}

}  // namespace

int main()
{
    run_seed_and_stats();
    run_ignored_entries();
    run_creator_of();
    run_promotion();

    if (g_fail) {
        std::fprintf(stderr, "TOTAL FAILURES: %d\n", g_fail);
        return 1;
    }
    std::printf("ALL PASS\n");
    return 0;
}
