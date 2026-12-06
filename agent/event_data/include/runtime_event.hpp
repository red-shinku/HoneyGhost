/**
 * @file runtime_event.hpp
 * @brief 带运行时信息的事件类型
 * @author red-shinku
 * @date 2026.10.10
 */
#ifndef HNG_RUNTIME_EVENT_HPP_
#define HNG_RUNTIME_EVENT_HPP_

#include <cstdint>
#include <variant>

#include "agent/event_data/include/event_corr.hpp"
#include "agent/event_data/include/event_subtype.hpp"
#include "agent/event_data/include/io_uring_event.hpp"
#include "agent/event_data/include/kthread_event.hpp"
#include "agent/event_data/include/net_event.hpp"
#include "agent/event_data/include/process.hpp"
#include "agent/event_data/include/role.hpp"
#include "agent/event_data/include/syscall_event.hpp"
#include "agent/event_data/include/task_kind.hpp"
#include "agent/event_data/include/umh_event.hpp"
#include "agent/event_data/include/workqueue_event.hpp"

namespace hng {

struct RuntimeInformation {
    hng::Process process;  ///< 事件主体进程
    /// 事件发生时刻的父进程，取自事件头的 (ppid, ppid_start_time)
    /// @note 只表示该时刻的父进程：父进程先退出后子进程被 re-parent，后续
    /// 事件的 ppid 随之改变；父进程的 pid 被复用后还会误命中另一个实体。
    /// 故它不是稳定的祖先链。
    hng::Process parent;
    /// 事件来源，取自事件记录的 type，不由采集线硬编码
    hng::EventType etype;
    /// 语义子类型，全局唯一词表，取自事件头，不由载荷 variant 索引推导
    Subtype subtype   = Subtype::UNKNOWN;
    uint64_t tsNs     = 0;               ///< 事件时刻的单调时钟
    uint32_t tid      = 0;               ///< 执行线程
    TaskKind taskKind = TaskKind::USER;  ///< 执行主体类别
    EventCorr corr;                      ///< 关联块；无关联时 id 为 0
    uint32_t roleID;                     ///< 0 表示此刻未落定
    /// 归属角色在包装时刻的标签快照；未落定时为空
    /// @note 与 roleID 同属角色维度，取同一个归属快照
    hng::role_label_t roleLabel;
    uint32_t contextID;  ///< 0 表示此刻未落定
    /// 发起者归属：描述 corr.initiator 的角色与 context，不是主体归属；
    /// 主体归属仍是 roleID / roleLabel / contextID
    /// @note 发起者未知时保持 0/空，与「未落定」不可区分；区分依据是
    /// corr.initiator 的 pid 与 pid_start_time 是否都为 0
    std::uint32_t originRoleID = 0;  ///< 0 表示发起者未知或未落定
    /// 发起者归属的角色标签；同上
    hng::role_label_t originRoleLabel;
    /// 发起者归属的 context；同上
    std::uint32_t originContextID = 0;
    /// 事件时刻的进程镜像绝对路径；未知时为空
    /// @note 归属快照语义：EXEC 事件取本事件刚换上的镜像，其余事件取当刻
    /// 已落库的镜像（进程自身优先，未落库时回退父进程）；它不随后续 exec
    /// 改变，也不保证与 ProcessManager 的当前值一致。
    std::string exe;
};

/// @brief 运行时事件的语义载荷
/// @details 每个备选与一个事件 TYPE 一一对应（syscall、kthread……）；读取方
///          须按 runtimeInfo.etype 选择备选，不得用 variant 下标推导 TYPE 或
///          SUBTYPE。
/// @note 本结构按值拷入分发草稿，新增备选会增大每条事件的拷贝成本。
using SemanticPayload =
    std::variant<hng::syscall_semantic_data, hng::kthread_semantic_data,
                 hng::io_uring_semantic_data, hng::workqueue_semantic_data,
                 hng::net_semantic_data, hng::umh_semantic_data>;

struct RuntimeEvent {
    RuntimeInformation runtimeInfo;
    SemanticPayload data;
};

}  // namespace hng

#endif  // HNG_RUNTIME_EVENT_HPP_
