/**
 * @file kernel_task_stats.hpp
 * @brief 内核线程注册表的公共快照类型
 * @details 供 KernelTaskLookup 与装配层读取；字段均来自一次快照，不保证与其
 *          他快照严格同步。
 * @author red_shinku
 * @date 2026.12.04
 */

#ifndef HNG_KERNEL_TASK_STATS_HPP_
#define HNG_KERNEL_TASK_STATS_HPP_

#include <array>
#include <cstdint>
#include <string>

#include "agent/control_plane/include/kernel_task_class.hpp"
#include "agent/event_data/include/process.hpp"

namespace hng {

/**
 * @brief 一条内核线程的对外快照
 * @details comm 已去掉定长缓冲的尾零；身份与记录字段取自同一把分片锁内。
 */
struct KernelTaskSnapshot {
    hng::Process id{};                           ///< 身份 (pid, start_time)
    std::string comm;                            ///< 内核线程名
    KthreadClass klass = KthreadClass::UNKNOWN;  ///< 按 comm 分类
    hng::Process creator{};                      ///< 创建者；未知时为 (0, 0)
    std::uint64_t first_seen_ns = 0;             ///< 首次登记时刻
    std::uint64_t last_seen_ns  = 0;             ///< 最近一次诞生或刷新时刻
};

/**
 * @brief 内核线程注册表的观测快照
 * @details seeded、births、exits、renames、promoted_to_process 与
 *          tombstone_rejected 为累计计数；entries、tombstone_depth 与
 *          by_class 为当前值。
 */
struct KernelTaskStats {
    std::uint64_t seeded              = 0;  ///< 累计：播种接受的条目
    std::uint64_t births              = 0;  ///< 累计：事件驱动的新条目
    std::uint64_t exits               = 0;  ///< 累计：退出事件的落地次数
    std::uint64_t renames             = 0;  ///< 累计：comm 实际变化的次数
    std::uint64_t promoted_to_process = 0;  ///< 累计：exec 升格删除的条目
    std::uint64_t tombstone_rejected  = 0;  ///< 累计：命中墓碑而拒收的诞生
    /// 当前：仍登记的内核线程条目数
    std::uint64_t entries             = 0;
    /// 当前：墓碑表中的条目数
    std::uint64_t tombstone_depth     = 0;
    /// 当前：按类别统计的存活条目数
    std::array<std::uint64_t, kthread_class_count> by_class{};
};

}  // namespace hng

#endif  // HNG_KERNEL_TASK_STATS_HPP_
