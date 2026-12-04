/**
 * @file runtime_pipeline.cc
 * @brief 流水线的第一段实现
 * @author red-shinku
 * @date 2026.10.11
 */

#include "agent/runtime_engine/src/runtime_pipeline.hpp"

#include <utility>
#include <variant>

#include "agent/control_plane/include/kernel_task_registry.hpp"
#include "agent/event_data/include/task_kind.hpp"
#include "agent/runtime_engine/src/runtime_packaging.hpp"

namespace {

/// 进程生命周期载荷中表示退出的语义名（与语义模块 syscall_name_str 一致）
constexpr char kExitGroupName[] = "exit_group";

}  // namespace

RuntimePipeline::RuntimePipeline(ContextMaintainer* ctx_maintainer,
                                 ProcessJoinService* process_join,
                                 ProcessUpdateService* process_update,
                                 ProcessLookupService* process_lookup,
                                 RoleJoinService* role_join,
                                 RoleLookupService* role_lookup,
                                 hng::KernelTaskRegistry* kernel_tasks)
    : ctx_maintainer_(ctx_maintainer),
      process_join_(process_join),
      process_update_(process_update),
      role_join_(role_join),
      kernel_tasks_(kernel_tasks),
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
            // 诞生与退出共用一种载荷，以语义名区分（头即主体进程自身）
            const hng::process_semantic_data& payload =
                std::get<hng::process_semantic_data>(src.data);
            if (payload.syscall_name() == kExitGroupName) {
                process_join_->unregister_pid(self);
                ctx_maintainer_->on_exit(self);
            }
            else {
                process_join_->register_pid(src.head);
                role_join_->bind_to_role(self, parent);
                ctx_maintainer_->on_birth(self, parent);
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
    const AttributionSnapshot subject =
        attribution_.of(self, parent, exe_hint);

    // 发起者未知时保持全 0/空；区分依据是身份与启动时间是否都为 0
    const hng::EventCorr corr = src.head.corr;
    AttributionSnapshot origin;
    if (corr.initiator.pid != 0 || corr.initiator.pid_start_time != 0) {
        origin = attribution_.of(corr.initiator, corr.initiator, {});
    }

    out.event    = RuntimePackaging::pack(std::move(src), subject, origin);
    out.decision = decision;
}
