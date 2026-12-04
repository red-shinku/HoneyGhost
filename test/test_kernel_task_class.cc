/**
 * @file test_kernel_task_class.cc
 * @brief 内核线程分类表的单元测试
 * @details
 * 表驱动覆盖精确匹配、前缀匹配、空名与未命中的口径，并核对默认忽略类。
 * 纯函数，无 IO / 无特权。
 * @author red_shinku
 * @date 2026.11.02
 */

#include "agent/control_plane/include/kernel_task_class.hpp"

#include <cstdio>
#include <string>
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

void run_table()
{
    const std::vector<std::pair<std::string, KthreadClass>> cases = {
        {"kthreadd", KthreadClass::CORE},
        {"init", KthreadClass::CORE},
        {"swapper/0", KthreadClass::CORE},
        {"cpuhp/1", KthreadClass::CORE},
        {"kworker", KthreadClass::WORKER},
        {"kworker/0:1", KthreadClass::WORKER},
        {"kworker/u16:2", KthreadClass::WORKER},
        {"ksoftirqd", KthreadClass::SOFTIRQ},
        {"ksoftirqd/0", KthreadClass::SOFTIRQ},
        {"migration/0", KthreadClass::MIGRATION},
        {"rcu", KthreadClass::RCU},
        {"rcu_preempt", KthreadClass::RCU},
        {"rcuc/0", KthreadClass::RCU},
        {"rcu_tasks_kthre", KthreadClass::RCU},
        {"watchdogd", KthreadClass::WATCHDOG},
        {"watchdog/0", KthreadClass::WATCHDOG},
        {"kcompactd", KthreadClass::COMPACT},
        {"kcompactd0", KthreadClass::COMPACT},
        {"kswapd", KthreadClass::SWAP},
        {"kswapd0", KthreadClass::SWAP},
        {"irq_thread", KthreadClass::IRQ},
        {"irq/24-nvme0q0", KthreadClass::IRQ},
        {"kjournald", KthreadClass::FS_JOURNAL},
        {"jbd2/sda1-8", KthreadClass::FS_JOURNAL},
        {"xfs-log/sda1", KthreadClass::FS_JOURNAL},
        {"writeback", KthreadClass::WRITEBACK},
        {"flush-8:0", KthreadClass::WRITEBACK},
        {"kblockd", KthreadClass::BLOCK},
        {"scsi_eh_0", KthreadClass::BLOCK},
        {"nvme-wq", KthreadClass::BLOCK},
        {"", KthreadClass::UNKNOWN},
        {"kauditd", KthreadClass::OTHER},
    };

    for (const auto& item : cases) {
        const KthreadClass actual = classify_kthread_comm(item.first);
        if (actual != item.second) {
            ++g_fail;
            std::fprintf(stderr, "[FAIL] comm '%s': got %s, want %s\n",
                         item.first.c_str(), kthread_class_name(actual),
                         kthread_class_name(item.second));
        }
    }
}

void run_names()
{
    CHECK(std::string(kthread_class_name(KthreadClass::UNKNOWN)) == "UNKNOWN",
          "UNKNOWN 名称");
    CHECK(std::string(kthread_class_name(KthreadClass::CORE)) == "CORE",
          "CORE 名称");
    CHECK(std::string(kthread_class_name(KthreadClass::FS_JOURNAL)) ==
              "FS_JOURNAL",
          "FS_JOURNAL 名称");
    CHECK(std::string(kthread_class_name(KthreadClass::OTHER)) == "OTHER",
          "OTHER 名称");
}

void run_default_ignored()
{
    const std::vector<KthreadClass> ignored = default_ignored_kthread_classes();
    CHECK(ignored.size() == 3, "默认忽略类应为 3 个");
    bool migration = false;
    bool rcu       = false;
    bool watchdog  = false;
    for (const KthreadClass klass : ignored) {
        migration = migration || klass == KthreadClass::MIGRATION;
        rcu       = rcu || klass == KthreadClass::RCU;
        watchdog  = watchdog || klass == KthreadClass::WATCHDOG;
    }
    CHECK(migration && rcu && watchdog, "默认忽略类应含 MIGRATION/RCU/WATCHDOG");
    CHECK(kthread_class_count == 14, "类别个数应为 14");
}

}  // namespace

int main()
{
    run_table();
    run_names();
    run_default_ignored();

    if (g_fail) {
        std::fprintf(stderr, "TOTAL FAILURES: %d\n", g_fail);
        return 1;
    }
    std::printf("ALL PASS\n");
    return 0;
}
