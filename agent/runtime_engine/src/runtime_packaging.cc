/**
 * @file runtime_packaging.cc
 * @brief 语义事件 → RuntimeEvent 的组装 实现
 * @author red-shinku
 * @date 2026.10.10
 */

#include "agent/runtime_engine/src/runtime_packaging.hpp"

#include <type_traits>
#include <utility>
#include <variant>

namespace {

/// @brief 语义载荷 variant，备选顺序对应 syscall 域 SUBTYPE 的 1..9
using SemanticPayload = std::decay_t<decltype(hng::syscall_semantic_data::data)>;

static_assert(std::is_same_v<std::variant_alternative_t<0, SemanticPayload>,
                             hng::process_semantic_data>,
              "variant #1 must be process (PROCESS_EVENT = 1)");
static_assert(std::is_same_v<std::variant_alternative_t<1, SemanticPayload>,
                             hng::exec_semantic_data>,
              "variant #2 must be exec (EXEC_EVENT = 2)");
static_assert(std::is_same_v<std::variant_alternative_t<2, SemanticPayload>,
                             hng::credential_semantic_data>,
              "variant #3 must be credential (CREDENTIAL_EVENT = 3)");
static_assert(std::is_same_v<std::variant_alternative_t<3, SemanticPayload>,
                             hng::namespace_semantic_data>,
              "variant #4 must be namespace (NAMESPACE_EVENT = 4)");
static_assert(std::is_same_v<std::variant_alternative_t<4, SemanticPayload>,
                             hng::file_syscall_semantic_data>,
              "variant #5 must be file (FILE_EVENT = 5)");
static_assert(std::is_same_v<std::variant_alternative_t<5, SemanticPayload>,
                             hng::memory_semantic_data>,
              "variant #6 must be memory (MEMORY_EVENT = 6)");
static_assert(std::is_same_v<std::variant_alternative_t<6, SemanticPayload>,
                             hng::network_syscall_semantic_data>,
              "variant #7 must be network (NETWORK_EVENT = 7)");
static_assert(std::is_same_v<std::variant_alternative_t<7, SemanticPayload>,
                             hng::kernel_semantic_data>,
              "variant #8 must be kernel (KERNEL_EVENT = 8)");
static_assert(std::is_same_v<std::variant_alternative_t<8, SemanticPayload>,
                             hng::signal_semantic_data>,
              "variant #9 must be signal (SIGNAL_EVENT = 9)");

/// @brief 按事件头与两份归属快照填运行时信息
/// @param head 语义事件头；进程身份、时刻与关联块都取自它
/// @param subject 主体归属快照
/// @param origin 发起者归属快照
/// @return 除 subtype 与载荷外的运行时信息；subtype 由调用方按载荷域补齐
hng::RuntimeInformation make_runtime_info(const hng::event_head& head,
                                          const AttributionSnapshot& subject,
                                          const AttributionSnapshot& origin)
{
    hng::RuntimeInformation info{};
    info.process         = hng::Process{head.pid, head.pid_start_time};
    info.parent          = hng::Process{head.ppid, head.ppid_start_time};
    info.roleID          = subject.roleID;
    info.roleLabel       = subject.roleLabel;
    info.contextID       = subject.contextID;
    info.originRoleID    = origin.roleID;
    info.originRoleLabel = origin.roleLabel;
    info.originContextID = origin.contextID;
    info.etype           = head.type;
    info.tsNs            = head.ts_ns;
    info.tid             = head.tid;
    info.taskKind        = head.task_kind;
    info.corr            = head.corr;
    info.exe             = subject.exe;
    return info;
}

}  // namespace

hng::RuntimeEvent RuntimePackaging::pack(hng::syscall_semantic_data src,
                                         const AttributionSnapshot& subject,
                                         const AttributionSnapshot& origin)
{
    hng::RuntimeEvent event{};
    event.runtimeInfo = make_runtime_info(src.head, subject, origin);

    static_assert(
        std::variant_size_v<std::decay_t<decltype(src.data)>> == 9,
        "The payload quantity of syscall semantic events must correspond to "
        "1..9 of hng::Subtype");
    // 载荷 variant 的备选顺序与 syscall 域 1..9 一一对应；subtype 由内核
    // 事件头给出，不在此处由变体下标推导。
    event.runtimeInfo.subtype = src.head.subtype;
    event.data                = std::move(src);
    return event;
}

hng::RuntimeEvent RuntimePackaging::pack(hng::kthread_semantic_data src,
                                         const AttributionSnapshot& subject,
                                         const AttributionSnapshot& origin)
{
    hng::RuntimeEvent event{};
    event.runtimeInfo = make_runtime_info(src.head, subject, origin);

    static_assert(
        std::variant_size_v<std::decay_t<decltype(src.data)>> == 3,
        "The payload quantity of kthread semantic events must correspond to "
        "32..34 of hng::Subtype");
    // 载荷 variant 的备选顺序与内核线程域 32..34 一一对应；subtype 由内核
    // 事件头给出，不在此处由变体下标推导。
    event.runtimeInfo.subtype = src.head.subtype;
    event.data                = std::move(src);
    return event;
}

hng::RuntimeEvent RuntimePackaging::pack(hng::io_uring_semantic_data src,
                                         const AttributionSnapshot& subject,
                                         const AttributionSnapshot& origin)
{
    hng::RuntimeEvent event{};
    event.runtimeInfo = make_runtime_info(src.head, subject, origin);

    static_assert(
        std::variant_size_v<std::decay_t<decltype(src.data)>> == 5,
        "The payload quantity of io_uring semantic events must correspond "
        "to 64..68 of hng::Subtype");
    event.runtimeInfo.subtype = src.head.subtype;
    event.data                = std::move(src);
    return event;
}

hng::RuntimeEvent RuntimePackaging::pack(hng::net_semantic_data src,
                                         const AttributionSnapshot& subject,
                                         const AttributionSnapshot& origin)
{
    hng::RuntimeEvent event{};
    event.runtimeInfo = make_runtime_info(src.head, subject, origin);

    static_assert(
        std::variant_size_v<std::decay_t<decltype(src.data)>> == 3,
        "The payload quantity of net semantic events must correspond to "
        "128..130 of hng::Subtype");
    event.runtimeInfo.subtype = src.head.subtype;
    event.data                = std::move(src);
    return event;
}

hng::RuntimeEvent RuntimePackaging::pack(hng::umh_semantic_data src,
                                         const AttributionSnapshot& subject,
                                         const AttributionSnapshot& origin)
{
    hng::RuntimeEvent event{};
    event.runtimeInfo = make_runtime_info(src.head, subject, origin);

    static_assert(
        std::variant_size_v<std::decay_t<decltype(src.data)>> == 2,
        "The payload quantity of umh semantic events must correspond to "
        "192..193 of hng::Subtype");
    event.runtimeInfo.subtype = src.head.subtype;
    event.data                = std::move(src);
    return event;
}

hng::RuntimeEvent RuntimePackaging::pack(hng::workqueue_semantic_data src,
                                         const AttributionSnapshot& subject,
                                         const AttributionSnapshot& origin)
{
    hng::RuntimeEvent event{};
    event.runtimeInfo = make_runtime_info(src.head, subject, origin);

    static_assert(
        std::variant_size_v<std::decay_t<decltype(src.data)>> == 3,
        "The payload quantity of workqueue semantic events must correspond "
        "to 96..98 of hng::Subtype");
    event.runtimeInfo.subtype = src.head.subtype;
    event.data                = std::move(src);
    return event;
}
