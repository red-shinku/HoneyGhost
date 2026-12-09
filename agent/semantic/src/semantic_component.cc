/**
 * @file semantic_component.cc
 * @brief 语义组件：存活名额与聚合转发。
 */
#include "agent/semantic/include/semantic_component.hpp"

#include "agent/semantic/include/semantic_factory.hpp"
#include "agent/semantic/src/module_text_watch.hpp"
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

namespace {

/// @brief 取共享的模块关注对象；没有时按需创建（不写表）
hng::ModuleTextWatch& ensure_module_watch(hng::SemanticOptions& options)
{
    if (!options.module_watch) {
        options.module_watch =
            std::make_shared<hng::ModuleTextWatch>(std::nullopt);
    }
    return *options.module_watch;
}

}  // namespace

void add_syscall_line(
    SemanticOptions& options,
    hng::EventChannelReader<::syscall_event>* raw_syscall,
    hng::EventChannelWriter<hng::syscall_semantic_data>* out_syscall)
{
    hng::ModuleTextWatch& watch = ensure_module_watch(options);
    options.lines.push_back(
        hng::make_syscall_semantic_line(raw_syscall, out_syscall, &watch));
}

void add_syscall_line(
    SemanticOptions& options,
    hng::EventChannelReader<::syscall_event>* raw_syscall,
    hng::EventChannelWriter<hng::syscall_semantic_data>* out_syscall,
    hng::BpfMapView page_watch)
{
    options.module_watch = std::make_shared<hng::ModuleTextWatch>(page_watch);
    options.lines.push_back(hng::make_syscall_semantic_line(
        raw_syscall, out_syscall, options.module_watch.get()));
}

void add_kthread_line(
    SemanticOptions& options,
    hng::EventChannelReader<::kthread_event>* raw_kthread,
    hng::EventChannelWriter<hng::kthread_semantic_data>* out_kthread)
{
    options.lines.push_back(
        hng::make_kthread_semantic_line(raw_kthread, out_kthread));
}

void add_io_uring_line(
    SemanticOptions& options,
    hng::EventChannelReader<::io_uring_event>* raw_io_uring,
    hng::EventChannelWriter<hng::io_uring_semantic_data>* out_io_uring)
{
    options.lines.push_back(
        hng::make_io_uring_semantic_line(raw_io_uring, out_io_uring));
}

void add_workqueue_line(
    SemanticOptions& options,
    hng::EventChannelReader<::workqueue_event>* raw_workqueue,
    hng::EventChannelWriter<hng::workqueue_semantic_data>* out_workqueue)
{
    hng::ModuleTextWatch& watch = ensure_module_watch(options);
    options.lines.push_back(hng::make_workqueue_semantic_line(
        raw_workqueue, out_workqueue, &watch.symbolizer()));
}

void add_net_line(SemanticOptions& options,
                  hng::EventChannelReader<::net_event>* raw_net,
                  hng::EventChannelWriter<hng::net_semantic_data>* out_net)
{
    options.lines.push_back(hng::make_net_semantic_line(raw_net, out_net));
}

void add_umh_line(SemanticOptions& options,
                  hng::EventChannelReader<::umh_event>* raw_umh,
                  hng::EventChannelWriter<hng::umh_semantic_data>* out_umh)
{
    options.lines.push_back(hng::make_umh_semantic_line(raw_umh, out_umh));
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
        : guard(taken, "SemanticComponent"),
          module_watch(std::move(options.module_watch)),
          aggregate(std::move(options.lines))
    {
    }

    hng::detail::SingleInstanceGuard guard;
    /// @brief 语义线持有的裸指针指向它，须在 aggregate 之前声明
    std::shared_ptr<hng::ModuleTextWatch> module_watch;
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
    // 组件在主线程、进程丢权能之前构造：kallsyms 句柄在此时打开才能读到地址；
    // 这里顺带播种一次，覆盖启动前已加载的模块
    if (options.module_watch) {
        options.module_watch->seed();
    }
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
