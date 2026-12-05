/**
 * @file semantic_component.cc
 * @brief 语义组件：存活名额与聚合转发。
 */
#include "agent/semantic/include/semantic_component.hpp"

#include "agent/semantic/include/semantic_factory.hpp"
#include "agent/semantic/src/semantic.hpp"
#include "agent/semantic/src/semantic_line.hpp"
#include "agent/util/include/single_instance_guard.hpp"

#include <atomic>
#include <memory>
#include <utility>

namespace hng {

SemanticOptions::SemanticOptions()                                      = default;

SemanticOptions::~SemanticOptions()                                     = default;

SemanticOptions::SemanticOptions(SemanticOptions&&) noexcept            = default;

SemanticOptions& SemanticOptions::operator=(SemanticOptions&&) noexcept = default;

void add_syscall_line(
    SemanticOptions& options,
    hng::EventChannelReader<::syscall_event>* raw_syscall,
    hng::EventChannelWriter<hng::syscall_semantic_data>* out_syscall)
{
    options.lines.push_back(
        hng::make_syscall_semantic_line(raw_syscall, out_syscall));
}

void add_kthread_line(
    SemanticOptions& options,
    hng::EventChannelReader<::kthread_event>* raw_kthread,
    hng::EventChannelWriter<hng::kthread_semantic_data>* out_kthread)
{
    options.lines.push_back(
        hng::make_kthread_semantic_line(raw_kthread, out_kthread));
}

void add_workqueue_line(
    SemanticOptions& options,
    hng::EventChannelReader<::workqueue_event>* raw_workqueue,
    hng::EventChannelWriter<hng::workqueue_semantic_data>* out_workqueue)
{
    options.lines.push_back(
        hng::make_workqueue_semantic_line(raw_workqueue, out_workqueue));
}

struct SemanticComponent::Impl {
    /**
     * @brief 先占用存活名额，再接管各语义线。
     * @param taken 本创建方法的存活标志
     * @param options 各语义线的所有权
     * @throws std::logic_error 名额已被占用
     * @throws std::system_error 事件循环 fd 创建失败
     */
    Impl(std::atomic<bool>& taken, SemanticOptions options)
        : guard(taken, "SemanticComponent"), aggregate(std::move(options.lines))
    {
    }

    hng::detail::SingleInstanceGuard guard;
    ::Semantic aggregate;
};

SemanticComponent::SemanticComponent(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl))
{
}

SemanticComponent::~SemanticComponent() = default;

hng::ComponentState SemanticComponent::state() const
{
    return impl_->aggregate.state();
}

hng::SemanticStats SemanticComponent::stats() const
{
    return impl_->aggregate.stats();
}

void SemanticComponent::run() { impl_->aggregate.run(); }

void SemanticComponent::stop() { impl_->aggregate.stop(); }

std::unique_ptr<SemanticComponent> SemanticFactory::create(
    SemanticOptions options)
{
    static std::atomic<bool> taken{false};
    auto impl =
        std::make_unique<SemanticComponent::Impl>(taken, std::move(options));
    return std::unique_ptr<SemanticComponent>(
        new SemanticComponent(std::move(impl)));
}

std::unique_ptr<SemanticComponent> SemanticFactory::create(
    hng::EventChannelReader<::syscall_event>* raw_syscall,
    hng::EventChannelWriter<hng::syscall_semantic_data>* out_syscall)
{
    SemanticOptions options;
    hng::add_syscall_line(options, raw_syscall, out_syscall);
    return create(std::move(options));
}

}  // namespace hng
