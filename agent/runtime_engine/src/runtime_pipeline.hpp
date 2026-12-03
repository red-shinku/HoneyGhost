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
#include "agent/context_maintainer/include/context_maintainer_decision.hpp"
#include "agent/control_plane/include/process_service.hpp"
#include "agent/control_plane/include/role_service.hpp"
#include "agent/event_data/include/runtime_event.hpp"
#include "agent/util/include/event_channel.hpp"

/// @brief 一条待分发的事件，及本条事件引发的 context 派生决策
struct RuntimeDraft {
    hng::RuntimeEvent event;  ///< 已填齐运行时信息快照的事件
    ContextDeriveDecision
        decision;  ///< 本条事件的派生决策；无决策时 kind 为 NONE
};

/**
 * @brief 取出语义事件消费的流水线
 * @details 由引擎线程独占使用，自身不加锁。每轮取至多一条事件
 */
class RuntimePipeline {
   public:
    /// @param syscall_input 系统调用语义通道读端，未接线传 nullptr
    /// @param ctx_maintainer 上下文维护模块，非拥有
    /// @param process_join 控制平面进程注册接口，非拥有
    /// @param process_update 控制平面进程镜像更新接口，非拥有
    /// @param process_lookup 控制平面进程查询接口，非拥有；空表示未接线
    /// @param role_join 控制平面角色归属接口，非拥有
    /// @param role_lookup 控制平面角色查询接口，非拥有
    RuntimePipeline(
        hng::EventChannelReader<hng::syscall_semantic_data>* syscall_input,
        ContextMaintainer* ctx_maintainer, ProcessJoinService* process_join,
        ProcessUpdateService* process_update,
        ProcessLookupService* process_lookup, RoleJoinService* role_join,
        RoleLookupService* role_lookup);

    /// @brief 取一轮事件并组装草稿
    /// @param[out] out 本轮产物，槽位数不得少于 1；可跨轮复用
    /// @param[in] capacity out 的槽位数
    /// @return 本次写入的草稿条数
    std::size_t take_round(RuntimeDraft* out, std::size_t capacity);

    /// @brief 系统调用语义通道的唤醒 fd；未接线为 -1
    /// @note 调用方不得关闭
    int syscall_fd() const noexcept;

    /// @brief 系统调用语义通道未入队的元素数（队列满与通道关闭合计）
    std::uint64_t syscall_dropped() const noexcept;

   private:
    /// syscall 语义载荷的 variant 索引，与 syscall 域 SUBTYPE 的 1..9 一一对应
    static constexpr std::size_t kProcessPayload = 0;
    static constexpr std::size_t kExecPayload    = 1;

    /// @brief 分派一条 syscall 语义事件并组装草稿
    void handle_syscall(hng::syscall_semantic_data src, RuntimeDraft& out);

    /// @brief 取事件时刻的进程镜像快照
    /// @param src 语义事件载荷
    /// @param self 事件主体进程
    /// @param parent 事件头的父进程；未知时为 pid 为 0 的值
    /// @return 镜像绝对路径；四级取值都未命中时为空串
    /// @note EXEC 事件优先用载荷 image（本事件刚换上的镜像，不等异步落库）；
    ///       其余事件查已落库的进程自身，未落库时回退父进程（fork 子进程与父
    ///       同镜像，覆盖新进程尚未落库的窗口）；仍未命中则留空。
    std::string exe_of(const hng::syscall_semantic_data& src,
                       const hng::Process& self,
                       const hng::Process& parent) const;

    /// @brief 归属角色的快照：id 与标签取自同一条归属链
    struct RoleSnapshot {
        uint32_t id = 0;          ///< 未落定时为 0
        hng::role_label_t label;  ///< 未落定时为空
    };

    /// @brief 取角色的归属快照，只按归属表查询
    RoleSnapshot role_of(const hng::Process& p) const;

    /// @brief 取角色的归属快照：自身未落定时改用父进程的归属
    /// @param p 事件所属进程
    /// @param parent 该进程的父进程，取自事件头 ppid；未知时为 pid 为 0 的值
    /// @note fork 继承由 RoleJoinService 异步落地；父回退只覆盖该窗口，
    ///       不写归属表
    /// @see RoleJoinService::bind_to_role
    RoleSnapshot role_of(const hng::Process& p, const hng::Process& parent) const;

    /// @brief 上下文归属快照，未落定时为 0
    uint32_t context_id_of(const hng::Process& p) const;

    hng::EventChannelReader<hng::syscall_semantic_data>* syscall_input_ = nullptr;
    // TODO: 未来 ContextMaintainer 在栈上构造
    ContextMaintainer* ctx_maintainer_                                  = nullptr;
    ProcessJoinService* process_join_                                   = nullptr;
    ProcessUpdateService* process_update_                               = nullptr;
    ProcessLookupService* process_lookup_                               = nullptr;
    RoleJoinService* role_join_                                         = nullptr;
    RoleLookupService* role_lookup_                                     = nullptr;
};

#endif  // HNG_RUNTIME_PIPELINE_HPP_
