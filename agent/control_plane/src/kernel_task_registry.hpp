/**
 * @file kernel_task_registry.hpp
 * @brief 内核线程注册表的具体实现
 * @details 由 ControlPlane 持有并经 KernelTaskRegistrar / KernelTaskLookup
 *          对外；分片存储与墓碑实现仍在同目录的 kernel_task_store。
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
#include <string_view>
#include <vector>

#include "agent/control_plane/include/kernel_task_service.hpp"
#include "agent/control_plane/include/kernel_task_stats.hpp"
#include "agent/event_data/include/process_seed.hpp"
#include "agent/util/include/tombstone_table.hpp"

namespace hng {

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
 * @see KernelTaskRegistrar, KernelTaskLookup
 */
class KernelTaskRegistry final : public KernelTaskRegistrar,
                                 public KernelTaskLookup {
   public:
    /// @param options 墓碑表、时钟与分片数
    explicit KernelTaskRegistry(KernelTaskRegistryOptions options = {});

    ~KernelTaskRegistry();

    KernelTaskRegistry(const KernelTaskRegistry&)            = delete;
    KernelTaskRegistry& operator=(const KernelTaskRegistry&) = delete;

    /// @brief 播种初始化批次，返回实际插入条数
    std::size_t seed(const std::vector<hng::KernelTaskSeedEntry>& entries)
        override;

    /// @brief 登记诞生或刷新同身份记录
    /// @note 命中墓碑的迟到重放被静默丢弃
    void upsert_birth(hng::Process id, std::string_view comm,
                      hng::Process creator) override;

    /// @brief 注销身份并写墓碑
    void remove(hng::Process id) override;

    /// @brief 更新 comm 与分类
    void update_comm(hng::Process id, std::string_view comm) override;

    /**
     * @brief 删除指定的 task 记录
     * @param id 身份 (pid, start_time)
     * @return 命中时为指定 task 的创建者；未命中为空
     * @note 在内核线程升格为用户态时使用，只删除实记录，不写墓碑，
     *       不改写事件头的 ppid，也不负责移交进程归属链路。
     */
    std::optional<hng::Process> promote_to_process(hng::Process id) override;

    /// @brief 按身份查询记录
    std::optional<hng::KernelTaskSnapshot> lookup(hng::Process id) const
        override;

    /// @brief 查记录中的创建者
    /// @return 命中时为创建者（可能为 (0, 0)）；未命中为空
    std::optional<hng::Process> creator_of(hng::Process id) const override;

    /// @brief 展开默认忽略类的存活身份
    /// @details 按 default_ignored_kthread_classes() 过滤当前实记录，返回
    ///          (pid, start_time) 列表；顺序按 pid、start_time 升序。
    /// @return 供后续下发 eBPF 的身份列表
    std::vector<hng::Process> ignored_entries() const override;

    /// @brief 异常态与容量观测快照
    hng::KernelTaskStats stats() const override;

    /// @brief 按类别统计的当前存活条目数
    std::array<std::uint64_t, kthread_class_count> class_counts() const;

    /// @brief 当前存活条目数
    std::size_t size() const;

    /// @brief 当前墓碑条目数
    std::size_t tombstone_size() const;

   private:
    struct Impl;

    std::unique_ptr<Impl> impl_;
};

}  // namespace hng

#endif  // HNG_KERNEL_TASK_REGISTRY_HPP_
