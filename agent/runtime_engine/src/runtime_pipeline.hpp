/**
 * @file runtime_pipeline.hpp
 * @brief 语义事件 → 控制平面分派 → 事件草稿
 * @author red-shinku
 * @date 2026.10.11
 */
#ifndef HNG_RUNTIME_PIPELINE_HPP_
#define HNG_RUNTIME_PIPELINE_HPP_

#include <cstddef>
#include <cstdint>
#include <string>

#include "agent/context_maintainer/include/context_maintainer.hpp"
#include "agent/control_plane/include/process_service.hpp"
#include "agent/control_plane/include/role_service.hpp"
#include "agent/runtime_engine/src/attribution_service.hpp"
#include "agent/event_data/include/io_uring_event.hpp"
#include "agent/event_data/include/net_event.hpp"
#include "agent/event_data/include/umh_event.hpp"
#include "agent/event_data/include/workqueue_event.hpp"
#include "agent/runtime_engine/src/runtime_draft.hpp"

namespace hng {
class KernelTaskRegistrar;
class KernelTaskLookup;
}  // namespace hng

/**
 * @brief 语义事件 → 控制平面分派 → 事件草稿
 * @details 由引擎线程独占使用，自身不加锁。每条事件产生一条草稿
 */
class RuntimePipeline {
   public:
    /// @param ctx_maintainer 上下文维护模块，非拥有
    /// @param process_join 控制平面进程注册接口，非拥有
    /// @param process_update 控制平面进程镜像更新接口，非拥有
    /// @param process_lookup 控制平面进程查询接口，非拥有；空表示未接线
    /// @param role_join 控制平面角色归属接口，非拥有
    /// @param role_lookup 控制平面角色查询接口，非拥有
    /// @param kernel_tasks 内核线程注册表写入口，非拥有；空表示未接线
    /// @param kernel_task_lookup 内核线程注册表读入口，非拥有；空表示未接线
    RuntimePipeline(ContextMaintainer* ctx_maintainer,
                    ProcessJoinService* process_join,
                    ProcessUpdateService* process_update,
                    ProcessLookupService* process_lookup,
                    RoleJoinService* role_join, RoleLookupService* role_lookup,
                    hng::KernelTaskRegistrar* kernel_tasks    = nullptr,
                    hng::KernelTaskLookup* kernel_task_lookup = nullptr);

    /// @brief 把一条已取出的 syscall 语义事件组装成草稿
    /// @param src 语义事件；右值搬入产物
    /// @param[out] out 本轮产物，槽位数不得少于 1；可跨轮复用
    /// @param[in] capacity out 的槽位数
    /// @return capacity 为 0 时返回 0，否则返回 1
    std::size_t take_round(hng::syscall_semantic_data src, RuntimeDraft* out,
                           std::size_t capacity);

    /// @brief 把一条已取出的 io_uring 语义事件组装成草稿
    /// @param src 语义事件；右值搬入产物
    /// @param[out] out 本轮产物，槽位数不得少于 1；可跨轮复用
    /// @param[in] capacity out 的槽位数
    /// @return capacity 为 0 时返回 0，否则返回 1
    std::size_t take_round(hng::io_uring_semantic_data src, RuntimeDraft* out,
                           std::size_t capacity);

    /// @brief 把一条已取出的 workqueue 语义事件组装成草稿
    /// @param src 语义事件；右值搬入产物
    /// @param[out] out 本轮产物，槽位数不得少于 1；可跨轮复用
    /// @param[in] capacity out 的槽位数
    /// @return capacity 为 0 时返回 0，否则返回 1
    std::size_t take_round(hng::workqueue_semantic_data src, RuntimeDraft* out,
                           std::size_t capacity);

    /// @brief 把一条已取出的内核线程语义事件组装成草稿
    /// @param src 语义事件；右值搬入产物
    /// @param[out] out 本轮产物，槽位数不得少于 1；可跨轮复用
    /// @param[in] capacity out 的槽位数
    /// @return capacity 为 0 时返回 0，否则返回 1
    std::size_t take_round(hng::kthread_semantic_data src, RuntimeDraft* out,
                           std::size_t capacity);

    /// @brief 把一条已取出的网络语义事件组装成草稿
    /// @param src 语义事件；右值搬入产物
    /// @param[out] out 本轮产物，槽位数不得少于 1；可跨轮复用
    /// @param[in] capacity out 的槽位数
    /// @return capacity 为 0 时返回 0，否则返回 1
    std::size_t take_round(hng::net_semantic_data src, RuntimeDraft* out,
                           std::size_t capacity);

    /// @brief 把一条已取出的用户态辅助程序语义事件组装成草稿
    /// @param src 语义事件；右值搬入产物
    /// @param[out] out 本轮产物，槽位数不得少于 1；可跨轮复用
    /// @param[in] capacity out 的槽位数
    /// @return capacity 为 0 时返回 0，否则返回 1
    /// @note UMH_EXEC 会向进程管理登记新用户进程（ppid=0），其余只读
    std::size_t take_round(hng::umh_semantic_data src, RuntimeDraft* out,
                           std::size_t capacity);

   private:
    /// syscall 语义载荷的 variant 索引，与 syscall 域 SUBTYPE 的 1..9 一一对应
    static constexpr std::size_t kProcessPayload = 0;
    static constexpr std::size_t kExecPayload    = 1;

    /// kthread 语义载荷的 variant 索引，与内核线程 SUBTYPE 的 32..34 一一对应
    static constexpr std::size_t kBirthPayload   = 0;
    static constexpr std::size_t kExitPayload    = 1;
    static constexpr std::size_t kRenamePayload  = 2;

    /// @brief 分派一条 syscall 语义事件并组装草稿
    void handle_syscall(hng::syscall_semantic_data src, RuntimeDraft& out);

    /// @brief 分派一条内核线程语义事件并组装草稿
    void handle_kthread(hng::kthread_semantic_data src, RuntimeDraft& out);

    /// @brief 分派一条 io_uring 语义事件并组装草稿
    void handle_io_uring(hng::io_uring_semantic_data src, RuntimeDraft& out);

    /// @brief 分派一条 workqueue 语义事件并组装草稿
    void handle_workqueue(hng::workqueue_semantic_data src, RuntimeDraft& out);

    /// @brief 分派一条网络语义事件并组装草稿
    void handle_net(hng::net_semantic_data src, RuntimeDraft& out);

    /// @brief 分派一条用户态辅助程序语义事件并组装草稿
    void handle_umh(hng::umh_semantic_data src, RuntimeDraft& out);

    // TODO: 未来 ContextMaintainer 在栈上构造
    ContextMaintainer* ctx_maintainer_         = nullptr;
    ProcessJoinService* process_join_          = nullptr;
    ProcessUpdateService* process_update_      = nullptr;
    RoleJoinService* role_join_                = nullptr;
    hng::KernelTaskRegistrar* kernel_tasks_    = nullptr;
    /// 内核线程退出/改名回填发起者时用；只读，空表示未接线
    hng::KernelTaskLookup* kernel_task_lookup_ = nullptr;
    AttributionService attribution_;
};

#endif  // HNG_RUNTIME_PIPELINE_HPP_
