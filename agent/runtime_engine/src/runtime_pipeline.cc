/**
 * @file runtime_pipeline.cc
 * @brief 流水线的第一段实现
 * @author red-shinku
 * @date 2026.10.11
 */

#include "agent/runtime_engine/src/runtime_pipeline.hpp"

#include <optional>
#include <utility>
#include <variant>

#include "agent/control_plane/include/kernel_task_service.hpp"
#include "agent/event_data/include/task_kind.hpp"
#include "agent/runtime_engine/src/runtime_packaging.hpp"

namespace {

/// 进程生命周期载荷中表示退出的语义名（与语义模块 syscall_name_str 一致）
constexpr char kExitGroupName[] = "exit_group";

/// 发起者身份是否已识别；{0,0} 表示未知
bool initiator_known(const hng::Process& initiator)
{
    return initiator.pid != 0 || initiator.pid_start_time != 0;
}

}  // namespace

RuntimePipeline::RuntimePipeline(ContextMaintainer* ctx_maintainer,
                                 ProcessJoinService* process_join,
                                 ProcessUpdateService* process_update,
                                 ProcessLookupService* process_lookup,
                                 RoleJoinService* role_join,
                                 RoleLookupService* role_lookup,
                                 hng::KernelTaskRegistrar* kernel_tasks,
                                 hng::KernelTaskLookup* kernel_task_lookup)
    : ctx_maintainer_(ctx_maintainer),
      process_join_(process_join),
      process_update_(process_update),
      role_join_(role_join),
      kernel_tasks_(kernel_tasks),
      kernel_task_lookup_(kernel_task_lookup),
      attribution_(process_lookup, role_lookup, ctx_maintainer)
{
}

std::size_t RuntimePipeline::take_round(hng::syscall_semantic_data src,
                                        RuntimeDraft* out, std::size_t capacity)
{
    if (out == nullptr || capacity == 0) {
        return 0;
    }
    handle_syscall(std::move(src), out[0]);
    return 1;
}

void RuntimePipeline::handle_syscall(hng::syscall_semantic_data src,
                                     RuntimeDraft& out)
{
    const hng::Process self{src.head.pid, src.head.pid_start_time};
    const hng::Process parent{src.head.ppid, src.head.ppid_start_time};

    ContextDeriveDecision decision{};
    switch (src.data.index()) {
        case kProcessPayload: {
            const auto& name =
                std::get<hng::process_semantic_data>(src.data).syscall_name();
            if (name == kExitGroupName) {
                process_join_->unregister_pid(self);
                ctx_maintainer_->on_exit(self);
            }
            else if (name == "fork" || name == "clone" || name == "vfork") {
                process_join_->register_pid(src.head);
                role_join_->bind_to_role(self, parent);
                ctx_maintainer_->on_birth(self, parent);
            }
            else {
                decision = ctx_maintainer_->on_event(self);
            }
            break;
        }
        case kExecPayload: {
            const hng::exec_semantic_data& payload =
                std::get<hng::exec_semantic_data>(src.data);
            // exec 升格只做：命中的内核线程条目删除并计
            // promoted_to_process，创建者经返回值交出。用创建者改写 ppid、
            // 把主体移入用户进程树均不在本函数范围，ppid 仍取事件头。
            if (src.head.task_kind == hng::TaskKind::USER &&
                kernel_tasks_ != nullptr) {
                (void)kernel_tasks_->promote_to_process(self);
            }
            // 进程镜像落库真实绝对路径；语义化路径只供规则与基线
            process_update_->update_exe_image(self, payload.image());
            decision = ctx_maintainer_->should_derive_context(
                self, parent, payload.semantic_filename());
            break;
        }
        default: {
            decision = ctx_maintainer_->on_event(self);
            break;
        }
    }

    std::string exe_hint;
    if (src.data.index() == kExecPayload) {
        const hng::exec_semantic_data& payload =
            std::get<hng::exec_semantic_data>(src.data);
        if (!payload.image().empty()) {
            exe_hint = payload.image();
        }
    }
    const AttributionSnapshot subject = attribution_.of(self, parent, exe_hint);

    // 发起者未知时保持全 0/空；区分依据是身份与启动时间是否都为 0
    const hng::EventCorr corr         = src.head.corr;
    AttributionSnapshot origin;
    if (initiator_known(corr.initiator)) {
        origin = attribution_.of(corr.initiator, corr.initiator, {});
    }

    out.event    = RuntimePackaging::pack(std::move(src), subject, origin);
    out.decision = decision;
}

std::size_t RuntimePipeline::take_round(hng::io_uring_semantic_data src,
                                        RuntimeDraft* out, std::size_t capacity)
{
    if (out == nullptr || capacity == 0) {
        return 0;
    }
    handle_io_uring(std::move(src), out[0]);
    return 1;
}

std::size_t RuntimePipeline::take_round(hng::workqueue_semantic_data src,
                                        RuntimeDraft* out, std::size_t capacity)
{
    if (out == nullptr || capacity == 0) {
        return 0;
    }
    handle_workqueue(std::move(src), out[0]);
    return 1;
}

std::size_t RuntimePipeline::take_round(hng::kthread_semantic_data src,
                                        RuntimeDraft* out, std::size_t capacity)
{
    if (out == nullptr || capacity == 0) {
        return 0;
    }
    handle_kthread(std::move(src), out[0]);
    return 1;
}

std::size_t RuntimePipeline::take_round(hng::net_semantic_data src,
                                        RuntimeDraft* out, std::size_t capacity)
{
    if (out == nullptr || capacity == 0) {
        return 0;
    }
    handle_net(std::move(src), out[0]);
    return 1;
}

std::size_t RuntimePipeline::take_round(hng::umh_semantic_data src,
                                        RuntimeDraft* out, std::size_t capacity)
{
    if (out == nullptr || capacity == 0) {
        return 0;
    }
    handle_umh(std::move(src), out[0]);
    return 1;
}

void RuntimePipeline::handle_kthread(hng::kthread_semantic_data src,
                                     RuntimeDraft& out)
{
    const hng::Process self{src.head.pid, src.head.pid_start_time};

    switch (src.data.index()) {
        case kBirthPayload: {
            // 诞生事件的发起者即是事件头里的创建者；可为零身份
            const hng::Process creator = src.head.corr.initiator;
            if (kernel_tasks_ != nullptr) {
                kernel_tasks_->upsert_birth(self, src.head.comm, creator);
            }
            break;
        }
        case kExitPayload:
        case kRenamePayload: {
            // 退出与改名没有自己的链起点：发起者由注册表回填，故须在
            // 注销 / 改写之前查；回填失败时保持全 0，发起者归属未落定由
            // 引擎的 origin_unattributed 统一计数
            std::optional<hng::Process> creator;
            if (kernel_task_lookup_ != nullptr) {
                creator = kernel_task_lookup_->creator_of(self);
            }
            if (kernel_tasks_ != nullptr) {
                if (src.data.index() == kExitPayload) {
                    kernel_tasks_->remove(self);
                }
                else {
                    kernel_tasks_->update_comm(self, src.head.comm);
                }
            }
            if (creator.has_value() && initiator_known(*creator)) {
                src.head.corr.id        = 0;
                src.head.corr.kind      = hng::CorrKind::KTASK;
                src.head.corr.matchType = hng::CorrMatchType::ORPHAN;
                src.head.corr.initiator = *creator;
            }
            break;
        }
        default:
            break;
    }

    // id 与发起者都为空视为无关联，整块不输出；避免把只有 ORPHAN 标记的
    // 空块带到 wire 上。
    if (src.head.corr.id == 0 && !initiator_known(src.head.corr.initiator)) {
        src.head.corr = hng::EventCorr{};
    }

    // 内核线程不进进程树：主体归属恒为 0/0 且无镜像；发起者归属按创建者
    // 快照填，创建者未知时保持全 0/空
    const AttributionSnapshot subject;
    AttributionSnapshot origin;
    const hng::Process initiator = src.head.corr.initiator;
    if (initiator_known(initiator)) {
        origin = attribution_.of(initiator, initiator, {});
    }

    out.event    = RuntimePackaging::pack(std::move(src), subject, origin);
    out.decision = ContextDeriveDecision{};
}

void RuntimePipeline::handle_io_uring(hng::io_uring_semantic_data src,
                                      RuntimeDraft& out)
{
    const hng::Process self{src.head.pid, src.head.pid_start_time};
    const hng::Process parent{src.head.ppid, src.head.ppid_start_time};

    // io_uring 只读归属：执行者可能是 io-wq worker 或 SQPOLL 内核线程，
    // 主体归属按事件头身份快照查；发起者归属仍取 corr.initiator 快照。
    const AttributionSnapshot subject = attribution_.of(self, parent, {});
    AttributionSnapshot origin;
    if (initiator_known(src.head.corr.initiator)) {
        origin =
            attribution_.of(src.head.corr.initiator, src.head.corr.initiator, {});
    }

    out.event    = RuntimePackaging::pack(std::move(src), subject, origin);
    out.decision = ContextDeriveDecision{};
}

void RuntimePipeline::handle_net(hng::net_semantic_data src, RuntimeDraft& out)
{
    const hng::Process self{src.head.pid, src.head.pid_start_time};
    const hng::Process parent{src.head.ppid, src.head.ppid_start_time};

    // 网络线只读归属：执行者可能是 kworker/软中断，主体归属按事件头快照
    // 查；发起者归属仍取 corr.initiator 快照。
    const AttributionSnapshot subject = attribution_.of(self, parent, {});
    AttributionSnapshot origin;
    if (initiator_known(src.head.corr.initiator)) {
        origin =
            attribution_.of(src.head.corr.initiator, src.head.corr.initiator, {});
    }

    out.event    = RuntimePackaging::pack(std::move(src), subject, origin);
    out.decision = ContextDeriveDecision{};
}

void RuntimePipeline::handle_umh(hng::umh_semantic_data src, RuntimeDraft& out)
{
    const hng::Process self{src.head.pid, src.head.pid_start_time};
    const hng::Process parent{src.head.ppid, src.head.ppid_start_time};

    // UMH_EXEC 是本 TYPE 唯一有写副作用的入口：辅助程序子进程诞生时被
    // wake_up_new_task 当作内核线程丢弃，这里补一次进程登记。挂虚拟根
    // （ppid=0），不做角色继承，也不触发 context 派生；PM 侧登记幂等。
    if (src.head.subtype == hng::Subtype::LAND && process_join_ != nullptr) {
        hng::event_head registration = src.head;
        registration.ppid            = 0;
        registration.ppid_start_time = 0;
        process_join_->register_pid(registration);
    }

    // UMH_REQUEST 的主体是发起者；UMH_EXEC 的主体是新用户进程。两者都按
    // 事件头身份查归属快照，发起者归属仍取 corr.initiator 快照。
    const AttributionSnapshot subject = attribution_.of(self, parent, {});
    AttributionSnapshot origin;
    if (initiator_known(src.head.corr.initiator)) {
        origin =
            attribution_.of(src.head.corr.initiator, src.head.corr.initiator, {});
    }

    out.event    = RuntimePackaging::pack(std::move(src), subject, origin);
    out.decision = ContextDeriveDecision{};
}

void RuntimePipeline::handle_workqueue(hng::workqueue_semantic_data src,
                                       RuntimeDraft& out)
{
    const hng::Process self{src.head.pid, src.head.pid_start_time};
    const hng::Process parent{src.head.ppid, src.head.ppid_start_time};

    const AttributionSnapshot subject = attribution_.of(self, parent, {});
    AttributionSnapshot origin;
    if (initiator_known(src.head.corr.initiator)) {
        origin =
            attribution_.of(src.head.corr.initiator, src.head.corr.initiator, {});
    }

    out.event    = RuntimePackaging::pack(std::move(src), subject, origin);
    out.decision = ContextDeriveDecision{};
}
