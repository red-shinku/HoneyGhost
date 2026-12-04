/**
 * @file kernel_task_service.hpp
 * @brief 内核线程注册表的读写接口，是工作平面访问注册表的方式
 * @details 具体实现位于 src/；注册表统计摊平为流水线上报形态的转换也在
 *          此声明。
 * @author red_shinku
 * @date 2026.12.06
 */

#ifndef HNG_KERNEL_TASK_SERVICE_HPP_
#define HNG_KERNEL_TASK_SERVICE_HPP_

#include <cstddef>
#include <optional>
#include <string_view>
#include <vector>

#include "agent/control_plane/include/kernel_task_stats.hpp"
#include "agent/event_data/include/process.hpp"
#include "agent/event_data/include/process_seed.hpp"
#include "agent/util/include/pipeline_stats.hpp"

namespace hng {

/// @brief 内核线程注册表的写入口；只由事件消费线程调用
class KernelTaskRegistrar {
   protected:
    virtual ~KernelTaskRegistrar() = default;

   public:
    /// @brief 播种初始化批次，返回实际插入条数
    virtual std::size_t seed(const std::vector<hng::KernelTaskSeedEntry>&) = 0;

    /// @brief 登记诞生或刷新同身份记录
    virtual void upsert_birth(hng::Process id, std::string_view comm,
                              hng::Process creator) = 0;

    /// @brief 注销身份（写墓碑）
    virtual void remove(hng::Process id) = 0;

    /// @brief 更新 comm 与分类
    virtual void update_comm(hng::Process id, std::string_view comm) = 0;

    /// @brief exec 升格：删除条目、不写墓碑，返回创建者
    virtual std::optional<hng::Process> promote_to_process(hng::Process id) = 0;
};

/// @brief 内核线程注册表的读入口；可从任意线程调用
class KernelTaskLookup {
   protected:
    virtual ~KernelTaskLookup() = default;

   public:
    /// @brief 按身份查询记录；未登记或已退出为空
    virtual std::optional<hng::KernelTaskSnapshot> lookup(hng::Process) const = 0;

    /// @brief 查记录中的创建者；命中时可能为 (0, 0)
    virtual std::optional<hng::Process> creator_of(hng::Process) const = 0;

    /// @brief 展开默认忽略类的存活身份
    virtual std::vector<hng::Process> ignored_entries() const = 0;

    /// @brief 异常态与容量观测快照
    virtual hng::KernelTaskStats stats() const = 0;
};

/// @brief 把注册表统计摊平成流水线统计的上报形态
/// @param stats 注册表观测快照
/// @return 各类计数的扁平副本；by_class 只含非零类别，标签取自
///         kthread_class_name
hng::KernelTaskStageStats to_stage_stats(const hng::KernelTaskStats& stats);

}  // namespace hng

#endif  // HNG_KERNEL_TASK_SERVICE_HPP_
