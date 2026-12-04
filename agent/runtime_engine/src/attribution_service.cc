/**
 * @file attribution_service.cc
 * @brief attribution_service.hpp 的实现
 * @author red-shinku
 * @date 2026.10.11
 */

#include "agent/runtime_engine/include/attribution_service.hpp"

#include <optional>

#include "agent/context_maintainer/include/context_maintainer.hpp"
#include "agent/control_plane/include/process_service.hpp"
#include "agent/control_plane/include/role_service.hpp"

namespace {

/// @brief 归属角色的快照：id 与标签取自同一条归属链
struct RoleSnapshot {
    std::uint32_t id = 0;     ///< 未落定时为 0
    hng::role_label_t label;  ///< 未落定时为空
};

/// @brief 取角色的归属快照，只按归属表查询
RoleSnapshot role_of(const RoleLookupService* role_lookup, const hng::Process& p)
{
    if (role_lookup == nullptr) {
        return {};
    }
    const std::optional<uint32_t> role_id = role_lookup->lookup(p);
    if (!role_id.has_value()) {
        return {};
    }

    RoleSnapshot snapshot;
    snapshot.id = *role_id;
    if (const std::optional<hng::Role> role = role_lookup->role(*role_id)) {
        snapshot.label = role->roleLabel;
    }
    return snapshot;
}

/// @brief 取角色的归属快照：自身未落定时改用父进程的归属
/// @param p 事件所属进程
/// @param parent 该进程的父进程，取自事件头 ppid；未知时为 pid 为 0 的值
/// @note fork 继承由 RoleJoinService 异步落地；父回退只覆盖该窗口，
///       不写归属表
/// @see RoleJoinService::bind_to_role
RoleSnapshot role_of(const RoleLookupService* role_lookup,
                     const hng::Process& p, const hng::Process& parent)
{
    const RoleSnapshot own = role_of(role_lookup, p);
    if (own.id != 0) {
        return own;
    }
    if (parent.pid == 0 || parent.pid_start_time == 0 || parent == p) {
        return {};
    }
    return role_of(role_lookup, parent);
}

/// @brief 取事件时刻的进程镜像快照
/// @note EXEC 事件优先用调用方给出的载荷 image（本事件刚换上的镜像，不等
///       异步落库）；其余事件查已落库的进程自身，未落库时回退父进程（fork
///       子进程与父同镜像，覆盖新进程尚未落库的窗口）；仍未命中则留空。
std::string exe_of(const ProcessLookupService* process_lookup,
                   const hng::Process& self, const hng::Process& parent,
                   std::string_view exe_hint)
{
    // 1. EXEC 事件自身刚换上的镜像：不等 update_exe_image 异步落库
    if (!exe_hint.empty()) {
        return std::string(exe_hint);
    }
    if (process_lookup == nullptr) {
        return {};
    }
    // 2. 事件主体已落库的镜像
    const std::optional<hng::ProcessMessage> own =
        process_lookup->lookup(self);
    if (own.has_value() && !own->exe.empty()) {
        return own->exe;
    }
    // 3. fork 的子进程与父同镜像，覆盖新进程尚未落库的窗口
    if (parent.pid == 0 || parent.pid_start_time == 0 || parent == self) {
        return {};
    }
    const std::optional<hng::ProcessMessage> up =
        process_lookup->lookup(parent);
    if (up.has_value() && !up->exe.empty()) {
        return up->exe;
    }
    // 4. 都未知：不呈现
    return {};
}

}  // namespace

AttributionService::AttributionService(ProcessLookupService* process_lookup,
                                       RoleLookupService* role_lookup,
                                       ContextMaintainer* ctx_maintainer)
    : process_lookup_(process_lookup),
      role_lookup_(role_lookup),
      ctx_maintainer_(ctx_maintainer)
{
}

AttributionSnapshot AttributionService::of(const hng::Process& self,
                                           const hng::Process& parent,
                                           std::string_view exe_hint) const
{
    AttributionSnapshot snapshot;
    const RoleSnapshot role = role_of(role_lookup_, self, parent);
    snapshot.roleID          = role.id;
    snapshot.roleLabel       = role.label;
    if (ctx_maintainer_ != nullptr) {
        snapshot.contextID =
            ctx_maintainer_->lookup_contextID(self).value_or(0);
    }
    snapshot.exe = exe_of(process_lookup_, self, parent, exe_hint);
    return snapshot;
}
