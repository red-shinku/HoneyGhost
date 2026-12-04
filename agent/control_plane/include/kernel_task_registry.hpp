/**
 * @file kernel_task_registry.hpp
 * @brief 内核线程注册表的公共句柄与快照
 * @details 装配层经 ControlPlane 持有该句柄；分片存储与墓碑实现仍在 src/。
 * @author red_shinku
 * @date 2026.12.04
 */

#ifndef HNG_KERNEL_TASK_REGISTRY_HPP_
#define HNG_KERNEL_TASK_REGISTRY_HPP_

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "agent/control_plane/include/kernel_task_class.hpp"
#include "agent/control_plane/include/kernel_task_stats.hpp"
#include "agent/event_data/include/process.hpp"
#include "agent/event_data/include/process_seed.hpp"
#include "agent/util/include/tombstone_table.hpp"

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

/// @brief 内核线程注册表的构造选项
/// @details 默认值可直接运行；测试可注入假时钟、短墓碑寿命与分片数。
struct KernelTaskRegistryOptions {
    hng::TombstoneOptions tombstones;  ///< 已退出身份墓碑表
    /// 当前时间来源，必须是单调时钟
    std::function<hng::RelationTimePoint()> now = [] {
        return std::chrono::steady_clock::now();
    };
    std::size_t shards = 32;  ///< 分片数；0 按 1 处理
};

/**
 * @brief 内核线程身份、分类与统计的注册表
 * @details
 * 表结构、墓碑与落地计数由 src/ 的 KernelTaskStore 持有；本类负责转发写
 * 入口、播种、构造过滤名单与对外快照。注册表不参与 process/context/role
 * 归属决策，也不持有队列与线程。
 *
 * 写入口只由消费线程调用；查询入口可被任意线程并发调用。
 * @see KernelTaskSnapshot, KernelTaskStats
 */
class KernelTaskRegistry final {
   public:
    /// @param options 墓碑表、时钟与分片数
    explicit KernelTaskRegistry(KernelTaskRegistryOptions options = {});

    ~KernelTaskRegistry();

    KernelTaskRegistry(const KernelTaskRegistry&)            = delete;
    KernelTaskRegistry& operator=(const KernelTaskRegistry&) = delete;

    /// @brief 登记诞生的新 task / 刷新同身份的内核线程
    /// @return 写入成功为 true；命中墓碑的迟到重放为 false
    /// @see KernelTaskStore::upsert_birth
    bool upsert_birth(hng::Process id, std::string_view comm,
                      hng::Process creator);

    /// @brief 登记退出并写墓碑
    /// @return 恒为 true
    /// @see KernelTaskStore::remove
    bool remove(hng::Process id);

    /// @brief 更新已登记内核线程的 comm
    /// @return 命中并更新为 true
    /// @see KernelTaskStore::update_comm
    bool update_comm(hng::Process id, std::string_view comm);

    /**
     * @brief 删除指定的 task 记录
     * @param id 身份 (pid, start_time)
     * @return 命中时为指定 task 的创建者；未命中为空
     * @note 在内核线程升格为用户态时使用，只删除实记录，不写墓碑，
     *       不改写事件头的 ppid，也不负责移交进程归属链路。
     */
    std::optional<hng::Process> promote_to_process(hng::Process id);

    /// @brief 按身份查询记录
    std::optional<KernelTaskSnapshot> lookup(hng::Process id) const;

    /// @brief 异常态与容量观测快照
    KernelTaskStats stats() const;

    /// @brief 按类别统计的当前存活条目数
    std::array<std::uint64_t, kthread_class_count> class_counts() const;

    /// @brief 当前存活条目数
    std::size_t size() const;

    /// @brief 当前墓碑条目数
    std::size_t tombstone_size() const;

    /**
     * @brief 用一次 /proc 快照播种内核线程
     * @param entries 内核线程批次
     * @return 实际插入的条目数，累计到 stats().seeded
     * @note 容器 PID 命名空间下 /proc 没有内核线程，本函数返回 0，注册表
     *       退化为纯事件驱动。
     */
    std::size_t seed(const std::vector<hng::KernelTaskSeedEntry>& entries);

    /// @brief 查记录中的创建者
    /// @return 命中时为创建者（可能为 (0, 0)）；未命中为空
    std::optional<hng::Process> creator_of(hng::Process id) const;

    /**
     * @brief 展开默认忽略类的存活身份
     * @details 按 default_ignored_kthread_classes() 过滤当前实记录，返回
     *          (pid, start_time) 列表；顺序按 pid、start_time 升序。
     * @return 供后续下发 eBPF 的身份列表
     */
    std::vector<hng::Process> ignored_entries() const;

   private:
    struct Impl;

    std::unique_ptr<Impl> impl_;
};

}  // namespace hng

#endif  // HNG_KERNEL_TASK_REGISTRY_HPP_
