/**
 * @file runtime_engine_component.hpp
 * @brief 运行时引擎组件的公共句柄、构造选项与观测类型。
 * @details 装配层经工厂构造并持有该句柄；流水线与分发实现仍在 src/。
 */

#ifndef HNG_RUNTIME_ENGINE_COMPONENT_HPP_
#define HNG_RUNTIME_ENGINE_COMPONENT_HPP_

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "agent/runtime_engine/include/runtime_decision_sink.hpp"
#include "agent/runtime_engine/include/subscriber_reg_service.hpp"
#include "agent/util/include/component.hpp"

class ContextMaintainer;
class ProcessJoinService;
class ProcessUpdateService;
class ProcessLookupService;
class RoleJoinService;
class RoleLookupService;

namespace hng {

template <class T>
class EventChannelReader;

class KernelTaskRegistrar;
class KernelTaskLookup;
struct syscall_semantic_data;
struct kthread_semantic_data;
struct io_uring_semantic_data;
struct workqueue_semantic_data;
struct net_semantic_data;
struct umh_semantic_data;

class SemanticSource;  // 定义在 src/semantic_source.hpp，不对外暴露

/// @brief 单条语义源的累计丢包数
/// @note line 是语义源的 name()，与采集线 / 语义线的线名同源
struct RuntimeSourceDrop {
    std::string line;      ///< 源名
    uint64_t dropped = 0;  ///< 该源累计未入队的语义事件数
};

/** @brief 运行时引擎的观测快照 */
struct RuntimeEngineStats {
    /// 累计：归属未落定（roleID 或 contextID 为 0）的事件数，一条事件最多计一次
    uint64_t unsettled_events    = 0;
    /// 峰值：CLI 订阅表同时存在的订阅流数
    uint64_t peak_cli_streams    = 0;
    /// 累计：stop() 之后的订阅 / 注销命令入队被拒绝
    uint64_t queue_rejected      = 0;
    /// 累计：引擎线程进入阻塞等待的次数；为空闲时不增长
    uint64_t idle_waits          = 0;
    /// 累计：系统调用语义通道未入队的元素数（队列满与通道关闭合计）
    /// @note 是 source_drops 中源名为 syscall 的那一项，保留给既有消费方
    uint64_t syscall_dropped     = 0;
    /// 累计：发起者已识别但归属未落定的事件数
    uint64_t origin_unattributed = 0;
    /// 按源逐条的累计丢包数，顺序与源的登记顺序一致
    std::vector<RuntimeSourceDrop> source_drops;
};

/**
 * @brief 运行时引擎组件的构造选项。
 * @details 源的所有权随选项移交组件；源引用的通道与控制平面服务不归组件所有。
 * @note 元素只能经 hng::add_syscall_source 等工厂追加。
 */
struct RuntimeEngineOptions {
    RuntimeEngineOptions();
    ~RuntimeEngineOptions();
    RuntimeEngineOptions(RuntimeEngineOptions&&) noexcept;
    RuntimeEngineOptions& operator=(RuntimeEngineOptions&&) noexcept;
    RuntimeEngineOptions(const RuntimeEngineOptions&)            = delete;
    RuntimeEngineOptions& operator=(const RuntimeEngineOptions&) = delete;

    /// 各语义源；元素只能经 hng::add_syscall_source 等工厂追加
    std::vector<std::unique_ptr<hng::SemanticSource>> sources;
};

/// @brief 向选项追加一条系统调用语义源
/// @note 通道与控制平面服务须比运行时引擎活得更久；注册表读写入口可空
void add_syscall_source(
    RuntimeEngineOptions& options,
    hng::EventChannelReader<hng::syscall_semantic_data>* input,
    ContextMaintainer* ctx_maintainer, ProcessJoinService* process_join,
    ProcessUpdateService* process_update, ProcessLookupService* process_lookup,
    RoleJoinService* role_join, RoleLookupService* role_lookup,
    hng::KernelTaskRegistrar* kernel_tasks    = nullptr,
    hng::KernelTaskLookup* kernel_task_lookup = nullptr);

/// @brief 向选项追加一条内核线程语义源
/// @note 通道与控制平面服务须比运行时引擎活得更久；注册表读写入口可空
void add_kthread_source(
    RuntimeEngineOptions& options,
    hng::EventChannelReader<hng::kthread_semantic_data>* input,
    ContextMaintainer* ctx_maintainer, ProcessJoinService* process_join,
    ProcessUpdateService* process_update, ProcessLookupService* process_lookup,
    RoleJoinService* role_join, RoleLookupService* role_lookup,
    hng::KernelTaskRegistrar* kernel_tasks    = nullptr,
    hng::KernelTaskLookup* kernel_task_lookup = nullptr);

/// @brief 向选项追加一条 io_uring 语义源
/// @note 通道与控制平面服务须比运行时引擎活得更久；注册表读写入口可空
void add_io_uring_source(
    RuntimeEngineOptions& options,
    hng::EventChannelReader<hng::io_uring_semantic_data>* input,
    ContextMaintainer* ctx_maintainer, ProcessJoinService* process_join,
    ProcessUpdateService* process_update, ProcessLookupService* process_lookup,
    RoleJoinService* role_join, RoleLookupService* role_lookup,
    hng::KernelTaskRegistrar* kernel_tasks    = nullptr,
    hng::KernelTaskLookup* kernel_task_lookup = nullptr);

/// @brief 向选项追加一条 workqueue 语义源
/// @note 通道与控制平面服务须比运行时引擎活得更久；注册表读写入口可空
void add_workqueue_source(
    RuntimeEngineOptions& options,
    hng::EventChannelReader<hng::workqueue_semantic_data>* input,
    ContextMaintainer* ctx_maintainer, ProcessJoinService* process_join,
    ProcessUpdateService* process_update, ProcessLookupService* process_lookup,
    RoleJoinService* role_join, RoleLookupService* role_lookup,
    hng::KernelTaskRegistrar* kernel_tasks    = nullptr,
    hng::KernelTaskLookup* kernel_task_lookup = nullptr);

/// @brief 向选项追加一条网络语义源
/// @note 通道与控制平面服务须比运行时引擎活得更久；注册表读写入口可空
void add_net_source(RuntimeEngineOptions& options,
                    hng::EventChannelReader<hng::net_semantic_data>* input,
                    ContextMaintainer* ctx_maintainer,
                    ProcessJoinService* process_join,
                    ProcessUpdateService* process_update,
                    ProcessLookupService* process_lookup,
                    RoleJoinService* role_join, RoleLookupService* role_lookup,
                    hng::KernelTaskRegistrar* kernel_tasks    = nullptr,
                    hng::KernelTaskLookup* kernel_task_lookup = nullptr);

/// @brief 向选项追加一条用户态辅助程序语义源
/// @note 通道与控制平面服务须比运行时引擎活得更久；注册表读写入口可空
void add_umh_source(RuntimeEngineOptions& options,
                    hng::EventChannelReader<hng::umh_semantic_data>* input,
                    ContextMaintainer* ctx_maintainer,
                    ProcessJoinService* process_join,
                    ProcessUpdateService* process_update,
                    ProcessLookupService* process_lookup,
                    RoleJoinService* role_join, RoleLookupService* role_lookup,
                    hng::KernelTaskRegistrar* kernel_tasks    = nullptr,
                    hng::KernelTaskLookup* kernel_task_lookup = nullptr);

/**
 * @brief 运行时引擎组件的公共句柄。
 * @details 转发订阅服务、系统 sink、统计与引擎线程；组件不持线程，线程由
 *          装配层创建并 join。
 * @note 构造后为 READY；run() 进入 RUNNING，stop() 置 STOPPED。在 STOPPED 上
 *       再次 run() 只排空已入队命令与事件并清空订阅表，不进入 RUNNING；不支持
 *       并发的 run()。
 * @see hng::Component, RuntimeEngineOptions, RuntimeEngineFactory
 */
class RuntimeEngineComponent final : public hng::Component {
   public:
    ~RuntimeEngineComponent() override;

    RuntimeEngineComponent(const RuntimeEngineComponent&)            = delete;
    RuntimeEngineComponent& operator=(const RuntimeEngineComponent&) = delete;
    RuntimeEngineComponent(RuntimeEngineComponent&&)                 = delete;
    RuntimeEngineComponent& operator=(RuntimeEngineComponent&&)      = delete;

    /// @brief 订阅登记接口，供查询面使用
    SubscriberRegService& subscriber_service() noexcept;

    /// @brief 登记系统订阅者
    /// @param sink 空指针忽略；须存活到引擎停机
    /// @note 只可在 run() 之前调用；同一实现重复注册会收到重复投递
    void add_system_sink(RuntimeDecisionSink* sink);

    /// @brief 异常态观测快照；可从任意线程调用
    RuntimeEngineStats stats() const;

    /// @brief 当前生命周期状态
    /// @see hng::Component::state
    hng::ComponentState state() const override;

    /// @brief 组件线程入口
    /// @see hng::Component::run
    void run() override;

    /// @brief 停止组件
    /// @see hng::Component::stop
    void stop() override;

   private:
    struct Impl;

    explicit RuntimeEngineComponent(std::unique_ptr<Impl> impl);

    friend class RuntimeEngineFactory;

    std::unique_ptr<Impl> impl_;
};

}  // namespace hng

#endif  // HNG_RUNTIME_ENGINE_COMPONENT_HPP_
