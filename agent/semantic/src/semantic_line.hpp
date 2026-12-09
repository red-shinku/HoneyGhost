/**
 * @file semantic_line.hpp
 * @brief 语义线的公共接口与各 TYPE 语义线构造入口。
 */

#ifndef HNG_SEMANTIC_LINE_HPP_
#define HNG_SEMANTIC_LINE_HPP_

#include "agent/semantic/include/semantic_component.hpp"
#include "agent/util/include/pipeline_stats.hpp"

#include <cstddef>
#include <memory>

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

class FunctionSymbolizer;
class ModuleTextWatch;

struct io_uring_semantic_data;
struct kthread_semantic_data;
struct net_semantic_data;
struct syscall_semantic_data;
struct umh_semantic_data;
struct workqueue_semantic_data;

/**
 * @brief 一条语义线：把一类原始事件转换为语义事件。
 * @details 每个事件 TYPE 对应一条线；线由装配层构造并移交所有权，聚合器按
 *          下标顺序轮转消费。
 * @note 不持线程；drain() 只能由聚合器的消费线程调用。未接线的线返回
 *       epoll_fd() == -1，drain() 恒为 0。
 */
class SemanticLine {
   public:
    virtual ~SemanticLine()                       = default;

    /// @brief 线名，用于统计与日志；返回静态字符串
    virtual const char* name() const noexcept     = 0;

    /// @brief 等待该线就绪的 epoll fd；未接线返回 -1
    /// @note 调用方不得关闭
    virtual int epoll_fd() const noexcept         = 0;

    /// @brief 从该线取至多 budget 条并转换为语义事件
    /// @return 本次处理条数；0 表示已取空
    virtual std::size_t drain(std::size_t budget) = 0;

    /// @brief 本线的累计计数快照；可从任意线程调用
    virtual hng::SemanticLineStats stats() const  = 0;

    /// @brief 关闭该线的输出通道；默认无输出
    /// @note 幂等；聚合器在退出时对所有线调用
    virtual void close_sink() noexcept {}
};

/**
 * @brief 构造系统调用语义线。
 * @param raw_syscall 系统调用原始事件通道读端；未接线传 nullptr
 * @param out_syscall 系统调用语义事件通道写端；未接线传 nullptr
 * @param module_watch 模块符号与页表维护者；可为空，须比返回的线活得更久
 * @return 一条系统调用语义线
 * @note 两端须同时为空或同时非空；通道须比返回的线活得更久。
 */
std::unique_ptr<hng::SemanticLine> make_syscall_semantic_line(
    hng::EventChannelReader<::syscall_event>* raw_syscall,
    hng::EventChannelWriter<hng::syscall_semantic_data>* out_syscall,
    hng::ModuleTextWatch* module_watch = nullptr);

/**
 * @brief 构造内核线程语义线。
 * @param raw_kthread 内核线程原始事件通道读端；未接线传 nullptr
 * @param out_kthread 内核线程语义事件通道写端；未接线传 nullptr
 * @return 一条内核线程语义线
 * @note 两端须同时为空或同时非空；通道须比返回的线活得更久。
 */
std::unique_ptr<hng::SemanticLine> make_kthread_semantic_line(
    hng::EventChannelReader<::kthread_event>* raw_kthread,
    hng::EventChannelWriter<hng::kthread_semantic_data>* out_kthread);

/**
 * @brief 构造 io_uring 语义线。
 * @param raw_io_uring io_uring 原始事件通道读端；未接线传 nullptr
 * @param out_io_uring io_uring 语义事件通道写端；未接线传 nullptr
 * @return 一条 io_uring 语义线
 * @note 两端须同时为空或同时非空；通道须比返回的线活得更久。
 */
std::unique_ptr<hng::SemanticLine> make_io_uring_semantic_line(
    hng::EventChannelReader<::io_uring_event>* raw_io_uring,
    hng::EventChannelWriter<hng::io_uring_semantic_data>* out_io_uring);

/**
 * @brief 构造 workqueue 语义线。
 * @param raw_workqueue workqueue 原始事件通道读端；未接线传 nullptr
 * @param out_workqueue workqueue 语义事件通道写端；未接线传 nullptr
 * @param symbolizer func_id → symbol 字典；为空时该线自建一份
 * @return 一条 workqueue 语义线
 * @note 两端须同时为空或同时非空；通道须比返回的线活得更久；字典须与
 *       系统调用线共用同一个实例才随模块加载刷新。
 */
std::unique_ptr<hng::SemanticLine> make_workqueue_semantic_line(
    hng::EventChannelReader<::workqueue_event>* raw_workqueue,
    hng::EventChannelWriter<hng::workqueue_semantic_data>* out_workqueue,
    hng::FunctionSymbolizer* symbolizer = nullptr);

/**
 * @brief 构造网络语义线。
 * @param raw_net 网络原始事件通道读端；未接线传 nullptr
 * @param out_net 网络语义事件通道写端；未接线传 nullptr
 * @return 一条网络语义线
 * @note 两端须同时为空或同时非空；通道须比返回的线活得更久。
 */
std::unique_ptr<hng::SemanticLine> make_net_semantic_line(
    hng::EventChannelReader<::net_event>* raw_net,
    hng::EventChannelWriter<hng::net_semantic_data>* out_net);

/**
 * @brief 构造用户态辅助程序语义线。
 * @param raw_umh UMH 原始事件通道读端；未接线传 nullptr
 * @param out_umh UMH 语义事件通道写端；未接线传 nullptr
 * @return 一条 UMH 语义线
 * @note 两端须同时为空或同时非空；通道须比返回的线活得更久。
 */
std::unique_ptr<hng::SemanticLine> make_umh_semantic_line(
    hng::EventChannelReader<::umh_event>* raw_umh,
    hng::EventChannelWriter<hng::umh_semantic_data>* out_umh);

}  // namespace hng

#endif  // HNG_SEMANTIC_LINE_HPP_
