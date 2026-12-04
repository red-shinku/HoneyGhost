/**
 * @file kernel_task_stats.hpp
 * @brief 内核线程注册表的观测快照
 * @details 供 KernelTaskStore::stats()、KernelTaskRegistry::stats() 与装配层
 *          读取；字段均来自一次快照，不保证与其他快照严格同步。
 * @author red_shinku
 * @date 2026.12.04
 */

#ifndef HNG_KERNEL_TASK_STATS_HPP_
#define HNG_KERNEL_TASK_STATS_HPP_

#include <array>
#include <cstdint>

#include "agent/control_plane/include/kernel_task_class.hpp"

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

#endif  // HNG_KERNEL_TASK_STATS_HPP_
