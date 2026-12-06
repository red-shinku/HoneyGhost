/**
 * @file semantic_source.hpp
 * @brief 语义源：把就绪的语义事件组装成待分发草稿。
 */

#ifndef HNG_RUNTIME_ENGINE_SEMANTIC_SOURCE_HPP_
#define HNG_RUNTIME_ENGINE_SEMANTIC_SOURCE_HPP_

#include <cstddef>
#include <cstdint>
#include <memory>

#include "agent/runtime_engine/src/runtime_draft.hpp"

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

/**
 * @brief 一条语义源：把就绪的语义事件组装成待分发草稿。
 * @details 每条事件 TYPE 对应一个源；源由装配层构造并移交所有权，引擎按
 *          下标顺序轮转消费。
 * @note 不持线程；take_round() 只能由引擎线程调用。未接线的源返回
 *       epoll_fd() == -1，take_round() 恒为 0。
 */
class SemanticSource {
   public:
    virtual ~SemanticSource()                 = default;

    /// @brief 源名，用于统计与日志；返回静态字符串
    virtual const char* name() const noexcept = 0;

    /// @brief 等待该源就绪的 epoll fd；未接线返回 -1
    /// @note 调用方不得关闭
    virtual int epoll_fd() const noexcept     = 0;

    /**
     * @brief 取一轮就绪事件并组装草稿。
     * @param[out] out 本轮产物，槽位数不得少于 capacity
     * @param[in] capacity out 的槽位数
     * @return 本次写入的草稿条数；0 表示已取空
     * @note 每轮至多取 capacity 条，不把就绪源取空
     */
    virtual std::size_t take_round(RuntimeDraft* out, std::size_t capacity) = 0;

    /**
     * @brief 本源累计丢弃的语义事件数
     * @return 输出通道满与通道关闭合计；默认 0 表示本源无通道可丢
     * @note 引擎按源名归集，不依赖具体类型
     */
    virtual std::uint64_t dropped() const noexcept { return 0; }
};

/**
 * @brief 构造系统调用语义源。
 * @param input 系统调用语义通道读端；未接线传 nullptr
 * @param ctx_maintainer 上下文维护模块，非拥有
 * @param process_join 控制平面进程注册接口，非拥有
 * @param process_update 控制平面进程镜像更新接口，非拥有
 * @param process_lookup 控制平面进程查询接口，非拥有；空表示未接线
 * @param role_join 控制平面角色归属接口，非拥有
 * @param role_lookup 控制平面角色查询接口，非拥有
 * @param kernel_tasks 内核线程注册表写入口，非拥有；空表示未接线
 * @param kernel_task_lookup 内核线程注册表读入口，非拥有；空表示未接线
 * @return 一条系统调用语义源
 * @note 通道与服务须比返回的源活得更久。
 */
std::unique_ptr<hng::SemanticSource> make_syscall_semantic_source(
    hng::EventChannelReader<hng::syscall_semantic_data>* input,
    ContextMaintainer* ctx_maintainer, ProcessJoinService* process_join,
    ProcessUpdateService* process_update, ProcessLookupService* process_lookup,
    RoleJoinService* role_join, RoleLookupService* role_lookup,
    hng::KernelTaskRegistrar* kernel_tasks    = nullptr,
    hng::KernelTaskLookup* kernel_task_lookup = nullptr);

/**
 * @brief 构造内核线程语义源。
 * @param input 内核线程语义通道读端；未接线传 nullptr
 * @param ctx_maintainer 上下文维护模块，非拥有
 * @param process_join 控制平面进程注册接口，非拥有
 * @param process_update 控制平面进程镜像更新接口，非拥有
 * @param process_lookup 控制平面进程查询接口，非拥有；空表示未接线
 * @param role_join 控制平面角色归属接口，非拥有
 * @param role_lookup 控制平面角色查询接口，非拥有
 * @param kernel_tasks 内核线程注册表写入口，非拥有；空表示未接线
 * @param kernel_task_lookup 内核线程注册表读入口，非拥有；空表示未接线
 * @return 一条内核线程语义源
 * @note 通道与服务须比返回的源活得更久。
 */
std::unique_ptr<hng::SemanticSource> make_kthread_semantic_source(
    hng::EventChannelReader<hng::kthread_semantic_data>* input,
    ContextMaintainer* ctx_maintainer, ProcessJoinService* process_join,
    ProcessUpdateService* process_update, ProcessLookupService* process_lookup,
    RoleJoinService* role_join, RoleLookupService* role_lookup,
    hng::KernelTaskRegistrar* kernel_tasks    = nullptr,
    hng::KernelTaskLookup* kernel_task_lookup = nullptr);

/**
 * @brief 构造 io_uring 语义源。
 * @param input io_uring 语义通道读端；未接线传 nullptr
 * @param ctx_maintainer 上下文维护模块，非拥有
 * @param process_join 控制平面进程注册接口，非拥有
 * @param process_update 控制平面进程镜像更新接口，非拥有
 * @param process_lookup 控制平面进程查询接口，非拥有；空表示未接线
 * @param role_join 控制平面角色归属接口，非拥有
 * @param role_lookup 控制平面角色查询接口，非拥有
 * @param kernel_tasks 内核线程注册表写入口，非拥有；空表示未接线
 * @param kernel_task_lookup 内核线程注册表读入口，非拥有；空表示未接线
 * @return 一条 io_uring 语义源
 * @note 通道与服务须比返回的源活得更久。
 */
std::unique_ptr<hng::SemanticSource> make_io_uring_semantic_source(
    hng::EventChannelReader<hng::io_uring_semantic_data>* input,
    ContextMaintainer* ctx_maintainer, ProcessJoinService* process_join,
    ProcessUpdateService* process_update, ProcessLookupService* process_lookup,
    RoleJoinService* role_join, RoleLookupService* role_lookup,
    hng::KernelTaskRegistrar* kernel_tasks    = nullptr,
    hng::KernelTaskLookup* kernel_task_lookup = nullptr);

/**
 * @brief 构造 workqueue 语义源。
 * @param input workqueue 语义通道读端；未接线传 nullptr
 * @param ctx_maintainer 上下文维护模块，非拥有
 * @param process_join 控制平面进程注册接口，非拥有
 * @param process_update 控制平面进程镜像更新接口，非拥有
 * @param process_lookup 控制平面进程查询接口，非拥有；空表示未接线
 * @param role_join 控制平面角色归属接口，非拥有
 * @param role_lookup 控制平面角色查询接口，非拥有
 * @param kernel_tasks 内核线程注册表写入口，非拥有；空表示未接线
 * @param kernel_task_lookup 内核线程注册表读入口，非拥有；空表示未接线
 * @return 一条 workqueue 语义源
 * @note 通道与服务须比返回的源活得更久。
 */
std::unique_ptr<hng::SemanticSource> make_workqueue_semantic_source(
    hng::EventChannelReader<hng::workqueue_semantic_data>* input,
    ContextMaintainer* ctx_maintainer, ProcessJoinService* process_join,
    ProcessUpdateService* process_update, ProcessLookupService* process_lookup,
    RoleJoinService* role_join, RoleLookupService* role_lookup,
    hng::KernelTaskRegistrar* kernel_tasks    = nullptr,
    hng::KernelTaskLookup* kernel_task_lookup = nullptr);

/**
 * @brief 构造网络语义源。
 * @param input 网络语义通道读端；未接线传 nullptr
 * @param ctx_maintainer 上下文维护模块，非拥有
 * @param process_join 控制平面进程注册接口，非拥有
 * @param process_update 控制平面进程镜像更新接口，非拥有
 * @param process_lookup 控制平面进程查询接口，非拥有；空表示未接线
 * @param role_join 控制平面角色归属接口，非拥有
 * @param role_lookup 控制平面角色查询接口，非拥有
 * @param kernel_tasks 内核线程注册表写入口，非拥有；空表示未接线
 * @param kernel_task_lookup 内核线程注册表读入口，非拥有；空表示未接线
 * @return 一条网络语义源
 * @note 通道与服务须比返回的源活得更久；网络线只读归属。
 */
std::unique_ptr<hng::SemanticSource> make_net_semantic_source(
    hng::EventChannelReader<hng::net_semantic_data>* input,
    ContextMaintainer* ctx_maintainer, ProcessJoinService* process_join,
    ProcessUpdateService* process_update, ProcessLookupService* process_lookup,
    RoleJoinService* role_join, RoleLookupService* role_lookup,
    hng::KernelTaskRegistrar* kernel_tasks    = nullptr,
    hng::KernelTaskLookup* kernel_task_lookup = nullptr);

/**
 * @brief 构造用户态辅助程序语义源。
 * @param input UMH 语义通道读端；未接线传 nullptr
 * @param ctx_maintainer 上下文维护模块，非拥有
 * @param process_join 控制平面进程注册接口，非拥有
 * @param process_update 控制平面进程镜像更新接口，非拥有
 * @param process_lookup 控制平面进程查询接口，非拥有；空表示未接线
 * @param role_join 控制平面角色归属接口，非拥有
 * @param role_lookup 控制平面角色查询接口，非拥有
 * @param kernel_tasks 内核线程注册表写入口，非拥有；空表示未接线
 * @param kernel_task_lookup 内核线程注册表读入口，非拥有；空表示未接线
 * @return 一条 UMH 语义源
 * @note 通道与服务须比返回的源活得更久；UMH_EXEC 会登记新用户进程。
 */
std::unique_ptr<hng::SemanticSource> make_umh_semantic_source(
    hng::EventChannelReader<hng::umh_semantic_data>* input,
    ContextMaintainer* ctx_maintainer, ProcessJoinService* process_join,
    ProcessUpdateService* process_update, ProcessLookupService* process_lookup,
    RoleJoinService* role_join, RoleLookupService* role_lookup,
    hng::KernelTaskRegistrar* kernel_tasks    = nullptr,
    hng::KernelTaskLookup* kernel_task_lookup = nullptr);

}  // namespace hng

#endif  // HNG_RUNTIME_ENGINE_SEMANTIC_SOURCE_HPP_
