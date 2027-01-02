/**
 * @file collector.hpp
 * @brief 原始事件采集线接口与单线程采集聚合。
 */
#ifndef COLLECTOR_HPP
#define COLLECTOR_HPP

#include "agent/bpf_loader/include/io_uring_probe_maps.hpp"
#include "agent/bpf_loader/include/kthread_probe_maps.hpp"
#include "agent/bpf_loader/include/net_probe_maps.hpp"
#include "agent/bpf_loader/include/syscall_probe_maps.hpp"
#include "agent/bpf_loader/include/umh_probe_maps.hpp"
#include "agent/bpf_loader/include/workqueue_probe_maps.hpp"
#include "agent/event_data/include/event_type.hpp"
#include "agent/util/include/component.hpp"
#include "agent/util/include/event_channel.hpp"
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

// ringbuf 与统计 map Reader 的资源归属及释放方式均为实现细节，定义只存在于 src/。
namespace hng::detail {
struct IoUringCollectorState;
struct KthreadCollectorState;
struct NetCollectorState;
struct SyscallCollectorState;
struct UmhCollectorState;
struct WorkqueueCollectorState;

/**
 * @brief 按 (type, subtype) 给出 ringbuf 记录的精确长度。
 * @param type 事件头里的采集域。
 * @param subtype 事件头里的语义子类型。
 * @return 记录字节数：事件头 + 该子类型的定长载荷；未知组合返回 0。
 * @note 这是内核预留与采集解析的唯一映射，两侧都取内核头的 sizeof，故不会
 * 各自漂移。所有新 TYPE 的事件头都是 120 B。kthread 记录长度按 SUBTYPE 取
 * 120 + 40/24/16（160/144/136）；io_uring 记录长度按 SUBTYPE 取
 * 120 + 24/24/32/24/24（144/144/152/144/144）；workqueue 取 120 + 56/56/24
 * （176/176/144）；net 取 120 + 16/64/96（136/184/216）；umh 取 120 + 64/24
 * （184/144）。
 */
constexpr std::size_t RecordSize(hng::EventType type, uint32_t subtype) noexcept
{
    if (type == hng::EventType::IO_URING_EVENT) {
        switch (subtype) {
            case IO_URING_RING_CREATE:
                return sizeof(struct io_uring_event_head) +
                       sizeof(struct io_uring_ring_create_event);
            case IO_URING_REGISTER:
                return sizeof(struct io_uring_event_head) +
                       sizeof(struct io_uring_register_event);
            case IO_URING_SUBMIT:
                return sizeof(struct io_uring_event_head) +
                       sizeof(struct io_uring_submit_event);
            case IO_URING_ASYNC_START:
                return sizeof(struct io_uring_event_head) +
                       sizeof(struct io_uring_async_start_event);
            case IO_URING_COMPLETE:
                return sizeof(struct io_uring_event_head) +
                       sizeof(struct io_uring_complete_event);
            default:
                return 0;
        }
    }
    if (type == hng::EventType::WORKQUEUE_EVENT) {
        switch (subtype) {
            case WORKQUEUE_ENQUEUE:
            case WORKQUEUE_EXECUTE_START:
                return sizeof(struct workqueue_event_head) +
                       sizeof(struct workqueue_lifecycle_event);
            case WORKQUEUE_EXECUTE_END:
                return sizeof(struct workqueue_event_head) +
                       sizeof(struct workqueue_execute_end_event);
            default:
                return 0;
        }
    }
    if (type == hng::EventType::NET_EVENT) {
        switch (subtype) {
            case NET_SOCKET_CREATE:
                return sizeof(struct net_event_head) +
                       sizeof(struct net_socket_create_event);
            case NET_KERNEL_SEND:
                return sizeof(struct net_event_head) +
                       sizeof(struct net_kernel_send_event);
            case NET_CTRL_CHANGE:
                return sizeof(struct net_event_head) +
                       sizeof(struct net_ctrl_change_event);
            default:
                return 0;
        }
    }
    if (type == hng::EventType::UMH_EVENT) {
        switch (subtype) {
            case UMH_REQUEST:
                return sizeof(struct umh_event_head) +
                       sizeof(struct umh_request_event);
            case UMH_EXEC:
                return sizeof(struct umh_event_head) +
                       sizeof(struct umh_exec_event);
            default:
                return 0;
        }
    }
    if (type == hng::EventType::KTHREAD_EVENT) {
        switch (subtype) {
            case KTHREAD_BIRTH:
                return sizeof(struct kthread_event_head) +
                       sizeof(struct kthread_birth_event);
            case KTHREAD_EXIT:
                return sizeof(struct kthread_event_head) +
                       sizeof(struct kthread_exit_event);
            case KTHREAD_RENAME:
                return sizeof(struct kthread_event_head) +
                       sizeof(struct kthread_rename_event);
            default:
                return 0;
        }
    }
    if (type != hng::EventType::SYSCALL_EVENT) {
        return 0;
    }
    switch (subtype) {
        case PROCESS_EVENT:
            return sizeof(struct syscall_event_head) +
                   sizeof(struct process_event);
        case EXEC_EVENT:
            return sizeof(struct syscall_event_head) + sizeof(struct exec_event);
        case CREDENTIAL_EVENT:
            return sizeof(struct syscall_event_head) +
                   sizeof(struct credential_event);
        case NAMESPACE_EVENT:
            return sizeof(struct syscall_event_head) +
                   sizeof(struct namespace_event);
        case FILE_EVENT:
            return sizeof(struct syscall_event_head) + sizeof(struct file_event);
        case MEMORY_EVENT:
            return sizeof(struct syscall_event_head) +
                   sizeof(struct memory_event);
        case NETWORK_EVENT:
            return sizeof(struct syscall_event_head) +
                   sizeof(struct network_event);
        case KERNEL_EVENT:
            return sizeof(struct syscall_event_head) +
                   sizeof(struct kernel_event);
        case SIGNAL_EVENT:
            return sizeof(struct syscall_event_head) +
                   sizeof(struct signal_event);
        default:
            break;
    }
    return 0;
}

// ringbuf 记录格式与通道元素尺寸是跨内核/用户态的 ABI，锁定在编译期。
static_assert(sizeof(struct syscall_event_head) == 88,
              "syscall_event_head size change breaks subtype payload offsets");
static_assert(sizeof(struct event_head) == 80,
              "event_head size change breaks the shared kernel/user ABI");
static_assert(sizeof(struct process_event) == 304,
              "PROCESS payload size change alters ringbuf record length");
static_assert(sizeof(struct exec_event) == 904,
              "EXEC payload size change alters ringbuf record length");
static_assert(sizeof(struct credential_event) == 72,
              "CREDENTIAL payload size change alters ringbuf record length");
static_assert(sizeof(struct namespace_event) == 576,
              "NAMESPACE payload size change alters ringbuf record length");
static_assert(sizeof(struct file_event) == 584,
              "FILE payload size change alters ringbuf record length");
static_assert(sizeof(struct memory_event) == 312,
              "MEMORY payload size change alters ringbuf record length");
static_assert(sizeof(struct network_event) == 184,
              "NETWORK payload size change alters ringbuf record length");
static_assert(sizeof(struct kernel_event) == 184,
              "KERNEL payload size change alters ringbuf record length");
static_assert(sizeof(struct signal_event) == 16,
              "SIGNAL payload size change alters ringbuf record length");
static_assert(sizeof(struct syscall_event) == 992,
              "user channel element must stay the largest union member size");
static_assert(offsetof(syscall_event, process_event) ==
              sizeof(struct syscall_event_head));
static_assert(offsetof(syscall_event, exec_event) ==
              sizeof(struct syscall_event_head));
static_assert(offsetof(syscall_event, credential_event) ==
              sizeof(struct syscall_event_head));
static_assert(offsetof(syscall_event, namespace_event) ==
              sizeof(struct syscall_event_head));
static_assert(offsetof(syscall_event, file_event) ==
              sizeof(struct syscall_event_head));
static_assert(offsetof(syscall_event, memory_event) ==
              sizeof(struct syscall_event_head));
static_assert(offsetof(syscall_event, network_event) ==
              sizeof(struct syscall_event_head));
static_assert(offsetof(syscall_event, kernel_event) ==
              sizeof(struct syscall_event_head));
static_assert(offsetof(syscall_event, signal_event) ==
              sizeof(struct syscall_event_head));

// io_uring ringbuf 记录与通道元素尺寸同样锁定在编译期。
static_assert(sizeof(struct io_uring_event_head) == 120,
              "io_uring_event_head size change breaks ringbuf record length");
static_assert(offsetof(struct io_uring_event_head, corr) == 80,
              "io_uring_event_head.corr offset change breaks the kernel ABI");
static_assert(offsetof(struct io_uring_event_head, subtype) == 112,
              "io_uring_event_head.subtype offset change breaks the kernel ABI");
static_assert(sizeof(struct io_uring_ring_create_event) == 24,
              "RING_CREATE payload size change alters ringbuf record length");
static_assert(sizeof(struct io_uring_register_event) == 24,
              "REGISTER payload size change alters ringbuf record length");
static_assert(sizeof(struct io_uring_submit_event) == 32,
              "SUBMIT payload size change alters ringbuf record length");
static_assert(sizeof(struct io_uring_async_start_event) == 24,
              "ASYNC_START payload size change alters ringbuf record length");
static_assert(sizeof(struct io_uring_complete_event) == 24,
              "COMPLETE payload size change alters ringbuf record length");
static_assert(sizeof(struct io_uring_event) == 152,
              "user channel element must hold the largest io_uring payload");
static_assert(offsetof(io_uring_event, ring_create_event) ==
              sizeof(struct io_uring_event_head));
static_assert(offsetof(io_uring_event, register_event) ==
              sizeof(struct io_uring_event_head));
static_assert(offsetof(io_uring_event, submit_event) ==
              sizeof(struct io_uring_event_head));
static_assert(offsetof(io_uring_event, async_start_event) ==
              sizeof(struct io_uring_event_head));
static_assert(offsetof(io_uring_event, complete_event) ==
              sizeof(struct io_uring_event_head));

// workqueue ringbuf 记录与通道元素尺寸同样锁定在编译期。
static_assert(sizeof(struct workqueue_event_head) == 120,
              "workqueue_event_head size change breaks ringbuf record length");
static_assert(offsetof(struct workqueue_event_head, corr) == 80,
              "workqueue_event_head.corr offset change breaks the kernel ABI");
static_assert(offsetof(struct workqueue_event_head, subtype) == 112,
              "workqueue_event_head.subtype offset change breaks the kernel ABI");
static_assert(sizeof(struct workqueue_lifecycle_event) == 56,
              "workqueue lifecycle payload size change alters record length");
static_assert(sizeof(struct workqueue_execute_end_event) == 24,
              "workqueue execute_end payload size change alters record length");
static_assert(sizeof(struct workqueue_event) == 176,
              "user channel element must hold the largest workqueue payload");
static_assert(offsetof(workqueue_event, enqueue_event) ==
              sizeof(struct workqueue_event_head));
static_assert(offsetof(workqueue_event, execute_start_event) ==
              sizeof(struct workqueue_event_head));
static_assert(offsetof(workqueue_event, execute_end_event) ==
              sizeof(struct workqueue_event_head));

// kthread ringbuf 记录与通道元素尺寸同样锁定在编译期。
static_assert(sizeof(struct kthread_event_head) == 120,
              "kthread_event_head size change breaks ringbuf record length");
static_assert(offsetof(struct kthread_event_head, corr) == 80,
              "kthread_event_head.corr offset change breaks the kernel ABI");
static_assert(offsetof(struct kthread_event_head, subtype) == 112,
              "kthread_event_head.subtype offset change breaks the kernel ABI");
static_assert(sizeof(struct kthread_birth_event) == 40,
              "KTHREAD_BIRTH payload size change alters ringbuf record length");
static_assert(sizeof(struct kthread_exit_event) == 24,
              "KTHREAD_EXIT payload size change alters ringbuf record length");
static_assert(sizeof(struct kthread_rename_event) == 16,
              "KTHREAD_RENAME payload size change alters ringbuf record length");
static_assert(sizeof(struct kthread_event) == 160,
              "user channel element must hold the largest kthread payload");
static_assert(offsetof(kthread_event, birth_event) ==
              sizeof(struct kthread_event_head));
static_assert(offsetof(kthread_event, exit_event) ==
              sizeof(struct kthread_event_head));
static_assert(offsetof(kthread_event, rename_event) ==
              sizeof(struct kthread_event_head));

// net ringbuf 记录与通道元素尺寸同样锁定在编译期。
static_assert(sizeof(struct net_event_head) == 120,
              "net_event_head size change breaks ringbuf record length");
static_assert(offsetof(struct net_event_head, corr) == 80,
              "net_event_head.corr offset change breaks the kernel ABI");
static_assert(offsetof(struct net_event_head, subtype) == 112,
              "net_event_head.subtype offset change breaks the kernel ABI");
static_assert(sizeof(struct net_socket_create_event) == 16,
              "SOCKET_CREATE payload size change alters ringbuf record length");
static_assert(sizeof(struct net_kernel_send_event) == 64,
              "KERNEL_SEND payload size change alters ringbuf record length");
static_assert(sizeof(struct net_ctrl_change_event) == 96,
              "CTRL_CHANGE payload size change alters ringbuf record length");
static_assert(sizeof(struct net_event) == 216,
              "user channel element must hold the largest net payload");
static_assert(offsetof(net_event, socket_create_event) ==
              sizeof(struct net_event_head));
static_assert(offsetof(net_event, kernel_send_event) ==
              sizeof(struct net_event_head));
static_assert(offsetof(net_event, ctrl_change_event) ==
              sizeof(struct net_event_head));

// umh ringbuf 记录与通道元素尺寸同样锁定在编译期。
static_assert(sizeof(struct umh_event_head) == 120,
              "umh_event_head size change breaks ringbuf record length");
static_assert(offsetof(struct umh_event_head, corr) == 80,
              "umh_event_head.corr offset change breaks the kernel ABI");
static_assert(offsetof(struct umh_event_head, subtype) == 112,
              "umh_event_head.subtype offset change breaks the kernel ABI");
static_assert(sizeof(struct umh_request_event) == 64,
              "UMH_REQUEST payload size change alters ringbuf record length");
static_assert(sizeof(struct umh_exec_event) == 24,
              "UMH_EXEC payload size change alters ringbuf record length");
static_assert(sizeof(struct umh_event) == 184,
              "user channel element must hold the largest umh payload");
static_assert(offsetof(umh_event, request_event) ==
              sizeof(struct umh_event_head));
static_assert(offsetof(umh_event, exec_event) == sizeof(struct umh_event_head));
}  // namespace hng::detail

/**
 * @brief 单条事件线的采集接口。
 * @note 不持线程。prepare、consume 与析构须由同一调用方串行；单个实例仅
 *       允许一个消费线程。回调绑定对象地址，故禁止复制或移动。
 */
class CollectorType {
   public:
    CollectorType()                                = default;
    virtual ~CollectorType()                       = default;

    CollectorType(const CollectorType&)            = delete;
    CollectorType& operator=(const CollectorType&) = delete;
    CollectorType(CollectorType&&)                 = delete;
    CollectorType& operator=(CollectorType&&)      = delete;

    /**
     * @brief 用构造时注入的 map 视图创建 reader。
     * @return 成功为 true；已准备或资源创建失败为 false
     * @note 不管理 BPF 程序生命周期；失败时不保留采集线已获取的资源。
     */
    virtual bool prepare()                         = 0;
    /**
     * @brief 把 ringbuf 中就绪的记录搬到输出通道。
     * @param budget 本次最多消费的记录数；实现可忽略该上限
     * @return 搬到输出通道的记录数；负值为 ringbuf 错误
     * @note 未 prepare() 时返回 0，不访问 ringbuf；通道满时记录被丢弃，
     *       计数在通道内。
     */
    virtual int consume(std::size_t budget)        = 0;
    /**
     * @brief 借用 ringbuf 的 epoll fd；prepare() 前或失败后返回 -1。
     * @note 调用方不得关闭 fd；fd 的生命周期由采集线持有。
     */
    virtual int epoll_fd() const noexcept          = 0;
    /// @brief 线名，用于统计标签；返回静态字符串
    virtual const char* name() const noexcept      = 0;

    /// @brief 本线的累计计数快照；可从任意线程调用
    virtual hng::CollectorLineStats stats() const  = 0;

    /// @brief 标记本线已退回超时轮询
    void mark_polling() noexcept
    {
        polling_.store(true, std::memory_order_relaxed);
    }

    /// @brief 本线是否已退回超时轮询
    bool polling() const noexcept
    {
        return polling_.load(std::memory_order_relaxed);
    }

    /// @brief 记录探针挂载状态，供统计读取
    void mark_attached(bool value) noexcept
    {
        attached_.store(value, std::memory_order_relaxed);
    }

    /// @brief 探针当前是否已挂载
    bool attached() const noexcept
    {
        return attached_.load(std::memory_order_relaxed);
    }

    /// @brief 累计从 ringbuf 搬出的记录数
    void mark_consumed(std::uint64_t count = 1) noexcept
    {
        consumed_.fetch_add(count, std::memory_order_relaxed);
    }

    /// @brief 已搬出的记录数
    std::uint64_t consumed() const noexcept
    {
        return consumed_.load(std::memory_order_relaxed);
    }

    /// @brief 累计 ring_buffer 消费错误
    void mark_consume_error() noexcept
    {
        consume_errors_.fetch_add(1, std::memory_order_relaxed);
    }

    /// @brief 消费错误次数
    std::uint64_t consume_errors() const noexcept
    {
        return consume_errors_.load(std::memory_order_relaxed);
    }

    /// @brief 累计因记录头或长度非法而丢弃的记录数
    void mark_malformed(std::uint64_t count = 1) noexcept
    {
        malformed_.fetch_add(count, std::memory_order_relaxed);
    }

    /// @brief 非法记录数
    std::uint64_t malformed() const noexcept
    {
        return malformed_.load(std::memory_order_relaxed);
    }

   protected:
    std::atomic<bool> polling_{false};
    std::atomic<bool> attached_{false};
    std::atomic<std::uint64_t> consumed_{0};
    std::atomic<std::uint64_t> consume_errors_{0};
    std::atomic<std::uint64_t> malformed_{0};
};

/**
 * @brief 采集聚合：单线程消费多条事件线并写入各自原始事件通道。
 * @details 线程由装配层创建；本类不持 std::thread。run() 用 epoll 等待各线
 *          ringbuf 的 eventfd，stop() 用 eventfd 唤醒。
 * @note 生命周期为 CONSTRUCTED → READY → RUNNING → STOPPED。所有线须由装配层
 *       构造并移交所有权；通道写端须比聚合对象活得更久。run() 返回前不得析构。
 * @see hng::Component
 */
class Collector final : public hng::Component {
   public:
    /**
     * @brief 接管各事件线并创建停机唤醒 fd。
     * @param lines 各线采集器；可为空
     * @note 空指针元素被忽略；所有权转移给本对象。
     */
    explicit Collector(std::vector<std::unique_ptr<CollectorType>> lines);
    ~Collector() override;

    Collector(const Collector&)            = delete;
    Collector& operator=(const Collector&) = delete;
    Collector(Collector&&)                 = delete;
    Collector& operator=(Collector&&)      = delete;

    /**
     * @brief 逐线 prepare()。
     * @return 全部成功为 true；任一失败为 false
     * @note 失败时已准备的线保留资源，由析构回收；只可在 CONSTRUCTED 调用。
     */
    bool prepare();
    /**
     * @brief 标记探针已挂载并转入 READY。
     * @return 成功为 true；状态不是 CONSTRUCTED 时为 false
     * @note 成功后逐线记录挂载状态，供统计读取。
     */
    bool mark_ready();
    /// @brief 各线累计计数快照；可从任意线程调用
    std::vector<hng::CollectorLineStats> stats() const;

    /**
     * @brief 聚合线程入口：epoll 等待各线 ringbuf，逐线 consume。
     * @pre state() 为 READY；否则立即返回且不改变状态
     * @note 退出前逐线记未挂载并排空 ringbuf；不创建线程，不摘探针。
     */
    void run() override;
    /**
     * @brief 置停止标志并唤醒 epoll；幂等，可从任意线程调用。
     * @note 未进入 RUNNING 时直接置 STOPPED。
     */
    void stop() override;
    /**
     * @brief 当前生命周期状态。
     * @note 可从任意线程读取。
     */
    hng::ComponentState state() const override;

   private:
    std::vector<std::unique_ptr<CollectorType>> lines_;
    std::atomic<hng::ComponentState> lifecycle_{hng::ComponentState::CONSTRUCTED};
    std::atomic<bool> stopped_{false};
    int stop_event_fd_ = -1;  ///< eventfd，stop() 写、run() 的 epoll 等待
};

/** @brief 系统调用事件采集线；借用的通道写端必须比采集器活得更久。 */
class SyscallEventCollector : public CollectorType {
   public:
    /**
     * @brief 绑定输出通道与系统调用 map 视图
     * @param sink 输出通道写端
     * @param maps 由装配层提供的 map 视图快照
     * @note 不管理 BPF 程序生命周期；视图只在对应 loader 存活期间有效。
     */
    explicit SyscallEventCollector(hng::EventChannelWriter<syscall_event>& sink,
                                   hng::SyscallProbeMaps maps);
    ~SyscallEventCollector() override;

    bool prepare() override;
    int consume(std::size_t budget) override;
    int epoll_fd() const noexcept override;
    const char* name() const noexcept override;
    hng::CollectorLineStats stats() const override;

   private:
    hng::EventChannelWriter<syscall_event>& syscall_sink;
    hng::SyscallProbeMaps maps_;
    std::unique_ptr<hng::detail::SyscallCollectorState> state_;
    static int handle_rb_event(void* ctx, const void* data,
                               std::size_t data_sz) noexcept;
};

/** @brief 内核线程事件采集线；借用的通道写端必须比采集器活得更久。 */
class KthreadEventCollector : public CollectorType {
   public:
    /**
     * @brief 绑定输出通道与内核线程 map 视图
     * @param sink 输出通道写端
     * @param maps 由装配层提供的 map 视图快照
     * @note 不管理 BPF 程序生命周期；视图只在对应 loader 存活期间有效。
     */
    explicit KthreadEventCollector(hng::EventChannelWriter<kthread_event>& sink,
                                   hng::KthreadProbeMaps maps);
    ~KthreadEventCollector() override;

    bool prepare() override;
    int consume(std::size_t budget) override;
    int epoll_fd() const noexcept override;
    const char* name() const noexcept override;
    hng::CollectorLineStats stats() const override;

   private:
    hng::EventChannelWriter<kthread_event>& kthread_sink;
    hng::KthreadProbeMaps maps_;
    std::unique_ptr<hng::detail::KthreadCollectorState> state_;
    static int handle_rb_event(void* ctx, const void* data,
                               std::size_t data_sz) noexcept;
};

/** @brief io_uring 事件采集线；借用的通道写端必须比采集器活得更久。 */
class IoUringEventCollector : public CollectorType {
   public:
    /**
     * @brief 绑定输出通道与 io_uring map 视图
     * @param sink 输出通道写端
     * @param maps 由装配层提供的 map 视图快照
     * @note 不管理 BPF 程序生命周期；视图只在对应 loader 存活期间有效。
     */
    explicit IoUringEventCollector(hng::EventChannelWriter<io_uring_event>& sink,
                                   hng::IoUringProbeMaps maps);
    ~IoUringEventCollector() override;

    bool prepare() override;
    int consume(std::size_t budget) override;
    int epoll_fd() const noexcept override;
    const char* name() const noexcept override;
    hng::CollectorLineStats stats() const override;

   private:
    hng::EventChannelWriter<io_uring_event>& io_uring_sink;
    hng::IoUringProbeMaps maps_;
    std::unique_ptr<hng::detail::IoUringCollectorState> state_;
    static int handle_rb_event(void* ctx, const void* data,
                               std::size_t data_sz) noexcept;
};

/** @brief workqueue 事件采集线；借用的通道写端必须比采集器活得更久。 */
class WorkqueueEventCollector : public CollectorType {
   public:
    /**
     * @brief 绑定输出通道与 workqueue map 视图
     * @param sink 输出通道写端
     * @param maps 由装配层提供的 map 视图快照
     * @note 不管理 BPF 程序生命周期；视图只在对应 loader 存活期间有效。
     */
    explicit WorkqueueEventCollector(
        hng::EventChannelWriter<workqueue_event>& sink,
        hng::WorkqueueProbeMaps maps);
    ~WorkqueueEventCollector() override;

    bool prepare() override;
    int consume(std::size_t budget) override;
    int epoll_fd() const noexcept override;
    const char* name() const noexcept override;
    hng::CollectorLineStats stats() const override;

   private:
    hng::EventChannelWriter<workqueue_event>& workqueue_sink;
    hng::WorkqueueProbeMaps maps_;
    std::unique_ptr<hng::detail::WorkqueueCollectorState> state_;
    static int handle_rb_event(void* ctx, const void* data,
                               std::size_t data_sz) noexcept;
};

/** @brief net 事件采集线；借用的通道写端必须比采集器活得更久。 */
class NetEventCollector : public CollectorType {
   public:
    /**
     * @brief 绑定输出通道与 net map 视图
     * @param sink 输出通道写端
     * @param maps 由装配层提供的 map 视图快照
     * @note 不管理 BPF 程序生命周期；视图只在对应 loader 存活期间有效。
     */
    explicit NetEventCollector(hng::EventChannelWriter<net_event>& sink,
                               hng::NetProbeMaps maps);
    ~NetEventCollector() override;

    bool prepare() override;
    int consume(std::size_t budget) override;
    int epoll_fd() const noexcept override;
    const char* name() const noexcept override;
    hng::CollectorLineStats stats() const override;

   private:
    hng::EventChannelWriter<net_event>& net_sink;
    hng::NetProbeMaps maps_;
    std::unique_ptr<hng::detail::NetCollectorState> state_;
    static int handle_rb_event(void* ctx, const void* data,
                               std::size_t data_sz) noexcept;
};

/** @brief umh 事件采集线；借用的通道写端必须比采集器活得更久。 */
class UmhEventCollector : public CollectorType {
   public:
    /**
     * @brief 绑定输出通道与 umh map 视图
     * @param sink 输出通道写端
     * @param maps 由装配层提供的 map 视图快照
     * @note 不管理 BPF 程序生命周期；视图只在对应 loader 存活期间有效。
     */
    explicit UmhEventCollector(hng::EventChannelWriter<umh_event>& sink,
                               hng::UmhProbeMaps maps);
    ~UmhEventCollector() override;

    bool prepare() override;
    int consume(std::size_t budget) override;
    int epoll_fd() const noexcept override;
    const char* name() const noexcept override;
    hng::CollectorLineStats stats() const override;

   private:
    hng::EventChannelWriter<umh_event>& umh_sink;
    hng::UmhProbeMaps maps_;
    std::unique_ptr<hng::detail::UmhCollectorState> state_;
    static int handle_rb_event(void* ctx, const void* data,
                               std::size_t data_sz) noexcept;
};

#endif  // COLLECTOR_HPP
