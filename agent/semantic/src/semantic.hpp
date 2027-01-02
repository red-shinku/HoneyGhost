#ifndef SEMANTIC_HPP
#define SEMANTIC_HPP

#include "agent/event_data/include/io_uring_event.hpp"
#include "agent/event_data/include/kthread_event.hpp"
#include "agent/event_data/include/net_event.hpp"
#include "agent/event_data/include/syscall_event.hpp"
#include "agent/event_data/include/umh_event.hpp"
#include "agent/event_data/include/workqueue_event.hpp"
#include "agent/semantic/src/function_symbolizer.hpp"
#include "agent/semantic/src/module_text_watch.hpp"
#include "agent/semantic/src/semantic_line.hpp"
#include "agent/util/include/component.hpp"
#include "agent/util/include/event_channel.hpp"
#include "agent/util/include/event_loop.hpp"
#include "agent/util/include/pipeline_stats.hpp"
#include "kernel/uapi/events/io_uring_event.h"
#include "kernel/uapi/events/kthread_event.h"
#include "kernel/uapi/events/net_event.h"
#include "kernel/uapi/events/syscall_event.h"
#include "kernel/uapi/events/umh_event.h"
#include "kernel/uapi/events/workqueue_event.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace hng {

/**
 * @brief 原始事件是否承载未解析路径。
 * @param raw 系统调用原始事件
 * @return 文件事件且 path1_flags 或 path2_flags 含 PATH_UNRESOLVED 时为 true。
 * @note 语义层据此按事件累计 path_unresolved，每条事件至多计一次。
 * @see SyscallSemanticLine::drain, hng::SemanticStats
 */
bool has_unresolved_path(const struct syscall_event& raw);

}  // namespace hng

/**
 * @brief 系统调用事件语义化工具。
 * @details 按 hdr.subtype 分派到九种语义载荷；无状态、无队列。
 * @note 同一实例可被单线程重复调用。
 */
class Semantic_syscall {
   public:
    Semantic_syscall() = default;

    /**
     * @brief 单条系统调用原始事件 → 语义事件（纯转换）。
     * @param raw 系统调用原始事件
     * @param[out] out 语义事件；头部按 raw 填充，载荷按 hdr.subtype 构造
     */
    void transform_one(const struct syscall_event& raw,
                       hng::syscall_semantic_data& out) const;
};

/**
 * @brief 系统调用语义线：原始系统调用事件 → 系统调用语义事件。
 * @details 无队列；drain() 做转换、未解析路径计数与写输出。
 * @note 未接线时 drain() 恒为 0；通道须比本对象活得更久。
 */
class SyscallSemanticLine final : public hng::SemanticLine {
   public:
    /**
     * @brief 绑定系统调用原始事件读端与语义事件写端。
     * @param raw_syscall 系统调用原始事件通道读端；未接线传 nullptr
     * @param out_syscall 系统调用语义事件通道写端；未接线传 nullptr
     * @param module_watch 模块符号与页表维护者；可为空，须比本对象活得更久
     */
    SyscallSemanticLine(
        hng::EventChannelReader<struct syscall_event>* raw_syscall,
        hng::EventChannelWriter<hng::syscall_semantic_data>* out_syscall,
        hng::ModuleTextWatch* module_watch = nullptr);

    const char* name() const noexcept override;
    int epoll_fd() const noexcept override;
    std::size_t drain(std::size_t budget) override;
    void close_sink() noexcept override;

    /// @brief 本线的累计计数快照；可从任意线程调用
    hng::SemanticLineStats stats() const override;

    /// @brief 已成功处理的模块加载/卸载事件数
    std::uint64_t module_updated() const noexcept;

   private:
    /// @brief 处理模块加载/卸载事件；只处理 MODULE_LOAD/MODULE_FREE
    /// @note 交给 module_watch_ 刷新符号与页表；异常在内部兜住，只记 WARN
    void observe_module_event(const struct syscall_event& raw) noexcept;

    Semantic_syscall syscall_tool_;
    hng::EventChannelReader<struct syscall_event>* raw_syscall_;
    hng::EventChannelWriter<hng::syscall_semantic_data>* out_syscall_;
    hng::ModuleTextWatch* module_watch_;
    std::atomic<std::uint64_t> processed_{0};
    std::atomic<std::uint64_t> path_unresolved_{0};
    std::atomic<std::uint64_t> module_updated_{0};
};

/**
 * @brief 内核线程事件语义化工具。
 * @details 按 hdr.subtype 分派到三种语义载荷；无状态、无队列。
 * @note 同一实例可被单线程重复调用。
 */
class Semantic_kthread {
   public:
    Semantic_kthread() = default;

    /**
     * @brief 单条内核线程原始事件 → 语义事件（纯转换）。
     * @param raw 内核线程原始事件
     * @param[out] out 语义事件；头部按 raw 填充，载荷按 hdr.subtype 构造
     */
    void transform_one(const struct kthread_event& raw,
                       hng::kthread_semantic_data& out) const;
};

/**
 * @brief 内核线程语义线：原始内核线程事件 → 内核线程语义事件。
 * @details 无队列；drain() 做转换与写输出。
 * @note 未接线时 drain() 恒为 0；通道须比本对象活得更久。
 */
class KthreadSemanticLine final : public hng::SemanticLine {
   public:
    /**
     * @brief 绑定内核线程原始事件读端与语义事件写端。
     * @param raw_kthread 内核线程原始事件通道读端；未接线传 nullptr
     * @param out_kthread 内核线程语义事件通道写端；未接线传 nullptr
     */
    KthreadSemanticLine(
        hng::EventChannelReader<struct kthread_event>* raw_kthread,
        hng::EventChannelWriter<hng::kthread_semantic_data>* out_kthread);

    const char* name() const noexcept override;
    int epoll_fd() const noexcept override;
    std::size_t drain(std::size_t budget) override;
    void close_sink() noexcept override;

    /// @brief 本线的累计计数快照；可从任意线程调用
    hng::SemanticLineStats stats() const override;

   private:
    Semantic_kthread kthread_tool_;
    hng::EventChannelReader<struct kthread_event>* raw_kthread_;
    hng::EventChannelWriter<hng::kthread_semantic_data>* out_kthread_;
    std::atomic<std::uint64_t> processed_{0};
};

/**
 * @brief io_uring 事件语义化工具。
 * @details 按 hdr.subtype 分派到五种语义载荷；无状态、无队列。
 */
class Semantic_io_uring {
   public:
    Semantic_io_uring() = default;

    /**
     * @brief 单条 io_uring 原始事件 → 语义事件（纯转换）。
     * @param raw io_uring 原始事件
     * @param[out] out 语义事件；头部按 raw 填充，载荷按 hdr.subtype 构造
     */
    void transform_one(const struct io_uring_event& raw,
                       hng::io_uring_semantic_data& out) const;
};

/**
 * @brief io_uring 语义线：原始 io_uring 事件 → io_uring 语义事件。
 * @details 无队列；drain() 做转换与写输出。
 * @note 未接线时 drain() 恒为 0；通道须比本对象活得更久。
 */
class IoUringSemanticLine final : public hng::SemanticLine {
   public:
    /**
     * @brief 绑定 io_uring 原始事件读端与语义事件写端。
     * @param raw_io_uring io_uring 原始事件通道读端；未接线传 nullptr
     * @param out_io_uring io_uring 语义事件通道写端；未接线传 nullptr
     */
    IoUringSemanticLine(
        hng::EventChannelReader<struct io_uring_event>* raw_io_uring,
        hng::EventChannelWriter<hng::io_uring_semantic_data>* out_io_uring);

    const char* name() const noexcept override;
    int epoll_fd() const noexcept override;
    std::size_t drain(std::size_t budget) override;
    void close_sink() noexcept override;

    /// @brief 本线的累计计数快照；可从任意线程调用
    hng::SemanticLineStats stats() const override;

   private:
    Semantic_io_uring io_uring_tool_;
    hng::EventChannelReader<struct io_uring_event>* raw_io_uring_;
    hng::EventChannelWriter<hng::io_uring_semantic_data>* out_io_uring_;
    std::atomic<std::uint64_t> processed_{0};
};

/**
 * @brief 网络事件语义化工具。
 * @details 按 hdr.subtype 分派到三种语义载荷；无状态、无队列。
 */
class Semantic_net {
   public:
    Semantic_net() = default;

    /**
     * @brief 单条网络原始事件 → 语义事件（纯转换）。
     * @param raw 网络原始事件
     * @param[out] out 语义事件；头部按 raw 填充，载荷按 hdr.subtype 构造
     */
    void transform_one(const struct net_event& raw,
                       hng::net_semantic_data& out) const;
};

/**
 * @brief 网络语义线：原始网络事件 → 网络语义事件。
 * @details 无队列；drain() 做转换与写输出。
 * @note 未接线时 drain() 恒为 0；通道须比本对象活得更久。
 */
class NetSemanticLine final : public hng::SemanticLine {
   public:
    /**
     * @brief 绑定网络原始事件读端与语义事件写端。
     * @param raw_net 网络原始事件通道读端；未接线传 nullptr
     * @param out_net 网络语义事件通道写端；未接线传 nullptr
     */
    NetSemanticLine(hng::EventChannelReader<struct net_event>* raw_net,
                    hng::EventChannelWriter<hng::net_semantic_data>* out_net);

    const char* name() const noexcept override;
    int epoll_fd() const noexcept override;
    std::size_t drain(std::size_t budget) override;
    void close_sink() noexcept override;

    /// @brief 本线的累计计数快照；可从任意线程调用
    hng::SemanticLineStats stats() const override;

   private:
    Semantic_net net_tool_;
    hng::EventChannelReader<struct net_event>* raw_net_;
    hng::EventChannelWriter<hng::net_semantic_data>* out_net_;
    std::atomic<std::uint64_t> processed_{0};
};

/**
 * @brief workqueue 事件语义化工具。
 * @details 按 hdr.subtype 分派到三种语义载荷；无状态、无队列。
 */
class Semantic_workqueue {
   public:
    /**
     * @brief 绑定 func_id → symbol 字典。
     * @param symbolizer 共享字典；为空时自建一份（读默认 kallsyms）
     */
    explicit Semantic_workqueue(hng::FunctionSymbolizer* symbolizer = nullptr);

    /**
     * @brief 单条 workqueue 原始事件 → 语义事件（纯转换）。
     * @param raw workqueue 原始事件
     * @param[out] out 语义事件；头部按 raw 填充，载荷按 hdr.subtype 构造
     */
    void transform_one(const struct workqueue_event& raw,
                       hng::workqueue_semantic_data& out) const;

   private:
    /// @brief 未共享时才持有的字典
    std::unique_ptr<hng::FunctionSymbolizer> owned_symbolizer_;
    /// @brief func_id → symbol 字典；由系统调用线增量刷新
    hng::FunctionSymbolizer* symbolizer_;
};

/**
 * @brief workqueue 语义线：原始 workqueue 事件 → workqueue 语义事件。
 * @details 无队列；drain() 做转换与写输出。
 * @note 未接线时 drain() 恒为 0；通道须比本对象活得更久。
 */
class WorkqueueSemanticLine final : public hng::SemanticLine {
   public:
    /**
     * @brief 绑定 workqueue 原始事件读端与语义事件写端。
     * @param raw_workqueue workqueue 原始事件通道读端；未接线传 nullptr
     * @param out_workqueue workqueue 语义事件通道写端；未接线传 nullptr
     * @param symbolizer func_id → symbol 字典；为空时本线自建一份
     */
    WorkqueueSemanticLine(
        hng::EventChannelReader<struct workqueue_event>* raw_workqueue,
        hng::EventChannelWriter<hng::workqueue_semantic_data>* out_workqueue,
        hng::FunctionSymbolizer* symbolizer = nullptr);

    const char* name() const noexcept override;
    int epoll_fd() const noexcept override;
    std::size_t drain(std::size_t budget) override;
    void close_sink() noexcept override;

    /// @brief 本线的累计计数快照；可从任意线程调用
    hng::SemanticLineStats stats() const override;

   private:
    Semantic_workqueue workqueue_tool_;
    hng::EventChannelReader<struct workqueue_event>* raw_workqueue_;
    hng::EventChannelWriter<hng::workqueue_semantic_data>* out_workqueue_;
    std::atomic<std::uint64_t> processed_{0};
};

/**
 * @brief 用户态辅助程序事件语义化工具。
 * @details 按 hdr.subtype 分派到两种语义载荷；无状态、无队列。
 */
class Semantic_umh {
   public:
    Semantic_umh() = default;

    /**
     * @brief 单条 UMH 原始事件 → 语义事件（纯转换）。
     * @param raw UMH 原始事件
     * @param[out] out 语义事件；头部按 raw 填充，载荷按 hdr.subtype 构造
     */
    void transform_one(const struct umh_event& raw,
                       hng::umh_semantic_data& out) const;
};

/**
 * @brief UMH 语义线：原始 UMH 事件 → UMH 语义事件。
 * @details 无队列；drain() 做转换与写输出。
 * @note 未接线时 drain() 恒为 0；通道须比本对象活得更久。
 */
class UmhSemanticLine final : public hng::SemanticLine {
   public:
    /**
     * @brief 绑定 UMH 原始事件读端与语义事件写端。
     * @param raw_umh UMH 原始事件通道读端；未接线传 nullptr
     * @param out_umh UMH 语义事件通道写端；未接线传 nullptr
     */
    UmhSemanticLine(hng::EventChannelReader<struct umh_event>* raw_umh,
                    hng::EventChannelWriter<hng::umh_semantic_data>* out_umh);

    const char* name() const noexcept override;
    int epoll_fd() const noexcept override;
    std::size_t drain(std::size_t budget) override;
    void close_sink() noexcept override;

    /// @brief 本线的累计计数快照；可从任意线程调用
    hng::SemanticLineStats stats() const override;

   private:
    Semantic_umh umh_tool_;
    hng::EventChannelReader<struct umh_event>* raw_umh_;
    hng::EventChannelWriter<hng::umh_semantic_data>* out_umh_;
    std::atomic<std::uint64_t> processed_{0};
};

/**
 * @brief 语义聚合：单线程按线轮转消费原始事件通道并写入语义通道。
 * @details 线程由装配层创建；本类不持 std::thread。每轮按线序各取至多
 *          kBudgetPerSource 条，全部取空时阻塞在事件循环上，stop() 用其
 *          停机 fd 唤醒。退出前排空所有线并关闭各线输出通道。
 * @note 生命周期为 READY → RUNNING → STOPPED。线由装配层构造并移交所有权；
 *       通道读写端指针可为空，表示该线未接线；非空通道须比本对象活得更久。
 *       run() 返回前不得析构。
 * @see hng::Component, hng::EventChannel, hng::SemanticLine
 */
class Semantic final : public hng::Component {
   public:
    /**
     * @brief 接管各语义线并创建停机唤醒 fd。
     * @param lines 各语义线；空指针元素被忽略，所有权转移给本对象
     * @throws std::system_error 事件循环 fd 创建失败
     */
    explicit Semantic(std::vector<std::unique_ptr<hng::SemanticLine>> lines);
    /**
     * @brief 以单条系统调用线构造语义聚合。
     * @param raw_syscall 系统调用原始事件通道读端；未接线传 nullptr
     * @param out_syscall 系统调用语义事件通道写端；未接线传 nullptr
     * @throws std::system_error 事件循环 fd 创建失败
     */
    Semantic(hng::EventChannelReader<struct syscall_event>* raw_syscall,
             hng::EventChannelWriter<hng::syscall_semantic_data>* out_syscall);
    ~Semantic() override;

    Semantic(const Semantic&)            = delete;
    Semantic& operator=(const Semantic&) = delete;
    Semantic(Semantic&&)                 = delete;
    Semantic& operator=(Semantic&&)      = delete;

    /**
     * @brief 语义化线程入口：按线轮转取事件，直至 stop()。
     * @pre state() 为 READY；否则立即返回且不改变状态
     * @note 退出前排空所有线并关闭各线输出通道；不创建线程。
     */
    void run() override;
    /**
     * @brief 置停止标志并唤醒事件循环；幂等，可从任意线程调用。
     * @note 未进入 RUNNING 时直接置 STOPPED。
     */
    void stop() override;
    /**
     * @brief 当前生命周期状态。
     * @note 可从任意线程读取。
     */
    hng::ComponentState state() const override;

    /// @brief 累计计数快照；可从任意线程调用
    hng::SemanticStats stats() const;

   private:
    /**
     * @brief 逐线取至多 budget 条。
     * @return 本次各线处理条数之和
     */
    std::size_t drain_lines(std::size_t budget);
    /**
     * @brief 把已接线线的唤醒 fd 登记进事件循环。
     * @throws std::system_error 登记失败
     */
    void register_sources();
    /// @brief 关闭各线输出通道
    void close_sinks() noexcept;

    std::vector<std::unique_ptr<hng::SemanticLine>> lines_;
    /// 输入等待与停机唤醒
    hng::EventLoop loop_;
    std::atomic<hng::ComponentState> lifecycle_{hng::ComponentState::READY};
    std::atomic<bool> stopped_{false};
};

#endif  // SEMANTIC_HPP
