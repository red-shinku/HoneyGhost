#include "agent/control_plane/include/control_plane.hpp"

#include <utility>

#include "agent/control_plane/include/context_component.hpp"
#include "agent/control_plane/include/control_plane_factory.hpp"
#include "agent/control_plane/include/kernel_task_service.hpp"
#include "agent/control_plane/include/process_component.hpp"
#include "agent/control_plane/include/role_component.hpp"
#include "agent/control_plane/src/kernel_task_registry.hpp"

namespace hng {

struct ControlPlane::Impl {
    Impl(std::unique_ptr<RoleComponent> role,
         std::unique_ptr<ProcessComponent> process,
         std::unique_ptr<ContextComponent> context,
         std::unique_ptr<KernelTaskRegistry> registry)
        : context(std::move(context)),
          role(std::move(role)),
          process(std::move(process)),
          registry(std::move(registry))
    {
    }

    // 声明顺序即析构的逆序：registry → process → role → context。
    std::unique_ptr<ContextComponent> context;
    std::unique_ptr<RoleComponent> role;
    std::unique_ptr<ProcessComponent> process;
    std::unique_ptr<KernelTaskRegistry> registry;
};

ControlPlane::ControlPlane(std::unique_ptr<Impl> impl) : impl_(std::move(impl))
{
    impl_->process->set_role_join_service(&impl_->role->join_service());
    impl_->process->add_process_lifecycle_sink(
        &impl_->context->lifecycle_sink());
    impl_->process->add_process_lifecycle_sink(&impl_->role->lifecycle_sink());
}

ControlPlane::~ControlPlane() = default;

RoleComponent& ControlPlane::role() noexcept { return *impl_->role; }

ProcessComponent& ControlPlane::process() noexcept { return *impl_->process; }

ContextComponent& ControlPlane::context() noexcept { return *impl_->context; }

KernelTaskRegistrar& ControlPlane::registrar() noexcept
{
    return *impl_->registry;
}

KernelTaskLookup& ControlPlane::lookup() noexcept { return *impl_->registry; }

std::unique_ptr<ControlPlane> ControlPlaneFactory::create(
    RoleComponentOptions options)
{
    auto role     = create_role(std::move(options));
    auto process  = create_process();
    auto context  = create_context();
    auto registry = std::make_unique<KernelTaskRegistry>();
    auto impl     = std::make_unique<ControlPlane::Impl>(
        std::move(role), std::move(process), std::move(context),
        std::move(registry));
    return std::unique_ptr<ControlPlane>(new ControlPlane(std::move(impl)));
}

}  // namespace hng
