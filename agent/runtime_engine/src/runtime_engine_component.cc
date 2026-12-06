/**
 * @file runtime_engine_component.cc
 * @brief 运行时引擎组件：生命周期状态、存活名额与引擎转发。
 */
#include "agent/runtime_engine/include/runtime_engine_component.hpp"

#include "agent/runtime_engine/include/runtime_engine_factory.hpp"
#include "agent/runtime_engine/src/runtime_engine.hpp"
#include "agent/runtime_engine/src/semantic_source.hpp"
#include "agent/util/include/single_instance_guard.hpp"

#include <atomic>
#include <memory>
#include <utility>

namespace hng {

RuntimeEngineOptions::RuntimeEngineOptions()  = default;

RuntimeEngineOptions::~RuntimeEngineOptions() = default;

RuntimeEngineOptions::RuntimeEngineOptions(RuntimeEngineOptions&&) noexcept =
    default;

RuntimeEngineOptions& RuntimeEngineOptions::operator=(
    RuntimeEngineOptions&&) noexcept = default;

void add_syscall_source(
    RuntimeEngineOptions& options,
    hng::EventChannelReader<hng::syscall_semantic_data>* input,
    ContextMaintainer* ctx_maintainer, ProcessJoinService* process_join,
    ProcessUpdateService* process_update, ProcessLookupService* process_lookup,
    RoleJoinService* role_join, RoleLookupService* role_lookup,
    hng::KernelTaskRegistrar* kernel_tasks,
    hng::KernelTaskLookup* kernel_task_lookup)
{
    options.sources.push_back(hng::make_syscall_semantic_source(
        input, ctx_maintainer, process_join, process_update, process_lookup,
        role_join, role_lookup, kernel_tasks, kernel_task_lookup));
}

void add_kthread_source(
    RuntimeEngineOptions& options,
    hng::EventChannelReader<hng::kthread_semantic_data>* input,
    ContextMaintainer* ctx_maintainer, ProcessJoinService* process_join,
    ProcessUpdateService* process_update, ProcessLookupService* process_lookup,
    RoleJoinService* role_join, RoleLookupService* role_lookup,
    hng::KernelTaskRegistrar* kernel_tasks,
    hng::KernelTaskLookup* kernel_task_lookup)
{
    options.sources.push_back(hng::make_kthread_semantic_source(
        input, ctx_maintainer, process_join, process_update, process_lookup,
        role_join, role_lookup, kernel_tasks, kernel_task_lookup));
}

void add_io_uring_source(
    RuntimeEngineOptions& options,
    hng::EventChannelReader<hng::io_uring_semantic_data>* input,
    ContextMaintainer* ctx_maintainer, ProcessJoinService* process_join,
    ProcessUpdateService* process_update, ProcessLookupService* process_lookup,
    RoleJoinService* role_join, RoleLookupService* role_lookup,
    hng::KernelTaskRegistrar* kernel_tasks,
    hng::KernelTaskLookup* kernel_task_lookup)
{
    options.sources.push_back(hng::make_io_uring_semantic_source(
        input, ctx_maintainer, process_join, process_update, process_lookup,
        role_join, role_lookup, kernel_tasks, kernel_task_lookup));
}

void add_workqueue_source(
    RuntimeEngineOptions& options,
    hng::EventChannelReader<hng::workqueue_semantic_data>* input,
    ContextMaintainer* ctx_maintainer, ProcessJoinService* process_join,
    ProcessUpdateService* process_update, ProcessLookupService* process_lookup,
    RoleJoinService* role_join, RoleLookupService* role_lookup,
    hng::KernelTaskRegistrar* kernel_tasks,
    hng::KernelTaskLookup* kernel_task_lookup)
{
    options.sources.push_back(hng::make_workqueue_semantic_source(
        input, ctx_maintainer, process_join, process_update, process_lookup,
        role_join, role_lookup, kernel_tasks, kernel_task_lookup));
}

void add_net_source(RuntimeEngineOptions& options,
                    hng::EventChannelReader<hng::net_semantic_data>* input,
                    ContextMaintainer* ctx_maintainer,
                    ProcessJoinService* process_join,
                    ProcessUpdateService* process_update,
                    ProcessLookupService* process_lookup,
                    RoleJoinService* role_join, RoleLookupService* role_lookup,
                    hng::KernelTaskRegistrar* kernel_tasks,
                    hng::KernelTaskLookup* kernel_task_lookup)
{
    options.sources.push_back(hng::make_net_semantic_source(
        input, ctx_maintainer, process_join, process_update, process_lookup,
        role_join, role_lookup, kernel_tasks, kernel_task_lookup));
}

void add_umh_source(RuntimeEngineOptions& options,
                    hng::EventChannelReader<hng::umh_semantic_data>* input,
                    ContextMaintainer* ctx_maintainer,
                    ProcessJoinService* process_join,
                    ProcessUpdateService* process_update,
                    ProcessLookupService* process_lookup,
                    RoleJoinService* role_join, RoleLookupService* role_lookup,
                    hng::KernelTaskRegistrar* kernel_tasks,
                    hng::KernelTaskLookup* kernel_task_lookup)
{
    options.sources.push_back(hng::make_umh_semantic_source(
        input, ctx_maintainer, process_join, process_update, process_lookup,
        role_join, role_lookup, kernel_tasks, kernel_task_lookup));
}

struct RuntimeEngineComponent::Impl {
    /**
     * @brief 先占用存活名额，再按选项接管语义源。
     * @param taken 本创建方法的存活标志
     * @param options 语义源所有权与控制平面服务的借用指针
     * @throws std::logic_error 名额已被占用
     * @throws std::system_error 事件循环或命令唤醒 fd 创建失败
     */
    Impl(std::atomic<bool>& taken, RuntimeEngineOptions options)
        : guard(taken, "RuntimeEngineComponent"), engine(std::move(options))
    {
    }

    hng::detail::SingleInstanceGuard guard;
    std::atomic<hng::ComponentState> state{hng::ComponentState::READY};
    ::RuntimeEngine engine;
};

RuntimeEngineComponent::RuntimeEngineComponent(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl))
{
}

RuntimeEngineComponent::~RuntimeEngineComponent() = default;

SubscriberRegService& RuntimeEngineComponent::subscriber_service() noexcept
{
    return static_cast<::SubscriberRegService&>(impl_->engine);
}

void RuntimeEngineComponent::add_system_sink(RuntimeDecisionSink* sink)
{
    impl_->engine.add_system_sink(sink);
}

RuntimeEngineStats RuntimeEngineComponent::stats() const
{
    return impl_->engine.stats();
}

hng::ComponentState RuntimeEngineComponent::state() const
{
    return impl_->state.load();
}

void RuntimeEngineComponent::run()
{
    hng::ComponentState expected = hng::ComponentState::READY;
    if (impl_->state.compare_exchange_strong(expected,
                                             hng::ComponentState::RUNNING)) {
        impl_->engine.run();
        impl_->state.store(hng::ComponentState::STOPPED);
        return;
    }
    if (expected == hng::ComponentState::RUNNING) return;
    impl_->engine.run();
}

void RuntimeEngineComponent::stop()
{
    impl_->engine.stop();
    impl_->state.store(hng::ComponentState::STOPPED);
}

std::unique_ptr<RuntimeEngineComponent> RuntimeEngineFactory::create(
    RuntimeEngineOptions options)
{
    static std::atomic<bool> taken{false};
    auto impl =
        std::make_unique<RuntimeEngineComponent::Impl>(taken, std::move(options));
    return std::unique_ptr<RuntimeEngineComponent>(
        new RuntimeEngineComponent(std::move(impl)));
}

}  // namespace hng
