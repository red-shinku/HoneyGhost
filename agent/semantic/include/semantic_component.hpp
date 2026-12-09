/**
 * @file semantic_component.hpp
 * @brief 语义聚合组件的公共句柄与构造选项。
 * @details 装配层经工厂构造并持有该句柄；语义工具与聚合仍在 src/。
 */

#ifndef HNG_SEMANTIC_COMPONENT_HPP_
#define HNG_SEMANTIC_COMPONENT_HPP_

#include <memory>
#include <vector>

#include "agent/bpf_loader/include/bpf_map.hpp"
#include "agent/util/include/component.hpp"
#include "agent/util/include/pipeline_stats.hpp"

struct io_uring_event;
struct kthread_event;
struct net_event;
struct syscall_event;
struct umh_event;
struct workqueue_event;

namespace hng {

template <class T>
class EventChannelReader;
template <class T>
class EventChannelWriter;

struct io_uring_semantic_data;
struct kthread_semantic_data;
struct net_semantic_data;
struct syscall_semantic_data;
struct umh_semantic_data;
struct workqueue_semantic_data;

class SemanticLine;     // 定义在 src/semantic_line.hpp，不对外暴露
class ModuleTextWatch;  // 定义在 src/module_text_watch.hpp，不对外暴露

/**
 * @brief 语义组件的构造选项。
 * @details 每条语义线由一个元素表示；线的所有权随选项移交组件。
 * @note 元素只能经 add_syscall_line 等工厂追加。
 */
struct SemanticOptions {
    SemanticOptions();
    ~SemanticOptions();
    SemanticOptions(SemanticOptions&&) noexcept;
    SemanticOptions& operator=(SemanticOptions&&) noexcept;
    SemanticOptions(const SemanticOptions&)            = delete;
    SemanticOptions& operator=(const SemanticOptions&) = delete;

    /// 各语义线；元素只能经 hng::add_syscall_line 等工厂追加
    std::vector<std::unique_ptr<hng::SemanticLine>> lines;

    /// @brief 内部：模块符号字典与 workqueue 关注页
    /// @note 由 add_syscall_line / add_workqueue_line 按需创建，调用方不设置
    std::shared_ptr<hng::ModuleTextWatch> module_watch;
};

/// @brief 向选项追加一条系统调用语义线
/// @param options 目标选项
/// @param raw_syscall 系统调用原始事件通道读端；未接线传 nullptr
/// @param out_syscall 系统调用语义事件通道写端；未接线传 nullptr
/// @note 两端须同时为空或同时非空；通道须比语义组件活得更久
void add_syscall_line(
    SemanticOptions& options,
    hng::EventChannelReader<::syscall_event>* raw_syscall,
    hng::EventChannelWriter<hng::syscall_semantic_data>* out_syscall);

/// @brief 向选项追加一条带模块关注的系统调用语义线
/// @details 模块加载/卸载时刷新共享符号字典，并把模块 text 页写入 page_watch。
/// @param options 目标选项
/// @param raw_syscall 系统调用原始事件通道读端；未接线传 nullptr
/// @param out_syscall 系统调用语义事件通道写端；未接线传 nullptr
/// @param page_watch workqueue 模块 text 页关注表
/// @note 两端须同时为空或同时非空；通道须比语义组件活得更久；表须在组件
///       存活期间有效
void add_syscall_line(
    SemanticOptions& options,
    hng::EventChannelReader<::syscall_event>* raw_syscall,
    hng::EventChannelWriter<hng::syscall_semantic_data>* out_syscall,
    hng::BpfMapView page_watch);

/// @brief 向选项追加一条内核线程语义线
/// @param options 目标选项
/// @param raw_kthread 内核线程原始事件通道读端；未接线传 nullptr
/// @param out_kthread 内核线程语义事件通道写端；未接线传 nullptr
/// @note 两端须同时为空或同时非空；通道须比语义组件活得更久
void add_kthread_line(
    SemanticOptions& options,
    hng::EventChannelReader<::kthread_event>* raw_kthread,
    hng::EventChannelWriter<hng::kthread_semantic_data>* out_kthread);

/// @brief 向选项追加一条 io_uring 语义线
/// @param options 目标选项
/// @param raw_io_uring io_uring 原始事件通道读端；未接线传 nullptr
/// @param out_io_uring io_uring 语义事件通道写端；未接线传 nullptr
/// @note 两端须同时为空或同时非空；通道须比语义组件活得更久
void add_io_uring_line(
    SemanticOptions& options,
    hng::EventChannelReader<::io_uring_event>* raw_io_uring,
    hng::EventChannelWriter<hng::io_uring_semantic_data>* out_io_uring);

/// @brief 向选项追加一条 workqueue 语义线
/// @param options 目标选项
/// @param raw_workqueue workqueue 原始事件通道读端；未接线传 nullptr
/// @param out_workqueue workqueue 语义事件通道写端；未接线传 nullptr
/// @note 两端须同时为空或同时非空；通道须比语义组件活得更久
void add_workqueue_line(
    SemanticOptions& options,
    hng::EventChannelReader<::workqueue_event>* raw_workqueue,
    hng::EventChannelWriter<hng::workqueue_semantic_data>* out_workqueue);

/// @brief 向选项追加一条网络语义线
/// @param options 目标选项
/// @param raw_net 网络原始事件通道读端；未接线传 nullptr
/// @param out_net 网络语义事件通道写端；未接线传 nullptr
/// @note 两端须同时为空或同时非空；通道须比语义组件活得更久
void add_net_line(SemanticOptions& options,
                  hng::EventChannelReader<::net_event>* raw_net,
                  hng::EventChannelWriter<hng::net_semantic_data>* out_net);

/// @brief 向选项追加一条用户态辅助程序语义线
/// @param options 目标选项
/// @param raw_umh UMH 原始事件通道读端；未接线传 nullptr
/// @param out_umh UMH 语义事件通道写端；未接线传 nullptr
/// @note 两端须同时为空或同时非空；通道须比语义组件活得更久
void add_umh_line(SemanticOptions& options,
                  hng::EventChannelReader<::umh_event>* raw_umh,
                  hng::EventChannelWriter<hng::umh_semantic_data>* out_umh);

/**
 * @brief 语义聚合组件。
 * @details 单线程按线轮转消费原始事件通道并写入各自的语义通道；组件不持
 *          线程。
 * @note 构造后即为 READY；run() 退出前排空所有线并关闭各线输出通道。
 * @see hng::Component, SemanticOptions, SemanticFactory
 */
class SemanticComponent final : public hng::Component {
   public:
    ~SemanticComponent() override;

    SemanticComponent(const SemanticComponent&)            = delete;
    SemanticComponent& operator=(const SemanticComponent&) = delete;
    SemanticComponent(SemanticComponent&&)                 = delete;
    SemanticComponent& operator=(SemanticComponent&&)      = delete;

    /// @brief 当前生命周期状态
    /// @see hng::Component::state
    hng::ComponentState state() const override;

    /// @brief 累计计数快照；可从任意线程调用
    hng::SemanticStats stats() const;

    /// @brief 组件线程入口
    /// @see hng::Component::run
    void run() override;

    /// @brief 停止组件
    /// @see hng::Component::stop
    void stop() override;

   private:
    struct Impl;

    explicit SemanticComponent(std::unique_ptr<Impl> impl);

    friend class SemanticFactory;

    std::unique_ptr<Impl> impl_;
};

}  // namespace hng

#endif  // HNG_SEMANTIC_COMPONENT_HPP_
