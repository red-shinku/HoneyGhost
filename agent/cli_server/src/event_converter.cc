/**
 * @file event_converter.cc
 * @brief event_converter.hpp 的实现
 * @author red-shinku
 * @date 2026.10.16
 */

#include "agent/cli_server/src/event_converter.hpp"

#include <optional>
#include <utility>
#include <variant>

#include "agent/event_data/include/event_subtype.hpp"
#include "agent/event_data/include/syscall_event.hpp"
#include "agent/util/include/utf8_sanitize.hpp"

namespace hng::cli {
namespace {

/// @brief 把 syscall 载荷的 variant 挪进报文的 oneof
/// @note 变体索引与 oneof 成员按各自的定义顺序一一对应；本函数依赖该对应，
///       任一侧增删成员都会在此处暴露（switch 覆盖不全时告警）
void MoveSyscallPayload(hng::syscall_semantic_data& src,
                        hng::clisv::syscall_event_data& out)
{
    switch (src.data.index()) {
        case 0:
            out.set_allocated_process_data(
                new hng::process_semantic_data(std::move(std::get<0>(src.data))));
            break;
        case 1:
            out.set_allocated_exec_data(
                new hng::exec_semantic_data(std::move(std::get<1>(src.data))));
            break;
        case 2:
            out.set_allocated_credential_data(new hng::credential_semantic_data(
                std::move(std::get<2>(src.data))));
            break;
        case 3:
            out.set_allocated_namespace_data(new hng::namespace_semantic_data(
                std::move(std::get<3>(src.data))));
            break;
        case 4:
            out.set_allocated_file_data(new hng::file_syscall_semantic_data(
                std::move(std::get<4>(src.data))));
            break;
        case 5:
            out.set_allocated_memory_data(
                new hng::memory_semantic_data(std::move(std::get<5>(src.data))));
            break;
        case 6:
            out.set_allocated_net_data(new hng::network_syscall_semantic_data(
                std::move(std::get<6>(src.data))));
            break;
        case 7:
            out.set_allocated_kernel_data(
                new hng::kernel_semantic_data(std::move(std::get<7>(src.data))));
            break;
        case 8:
            out.set_allocated_signal_data(
                new hng::signal_semantic_data(std::move(std::get<8>(src.data))));
            break;
    }
}

/// @brief 把 kthread 载荷的 variant 挪进报文的 oneof
/// @note 变体索引与 oneof 成员按各自的定义顺序一一对应；本函数依赖该对应，
///       任一侧增删成员都会在此处暴露（switch 覆盖不全时告警）
void MoveKthreadPayload(hng::kthread_semantic_data& src,
                        hng::clisv::kthread_event_data& out)
{
    switch (src.data.index()) {
        case 0:
            out.set_allocated_birth_data(new hng::kthread_birth_semantic_data(
                std::move(std::get<0>(src.data))));
            break;
        case 1:
            out.set_allocated_exit_data(new hng::kthread_exit_semantic_data(
                std::move(std::get<1>(src.data))));
            break;
        case 2:
            out.set_allocated_rename_data(new hng::kthread_rename_semantic_data(
                std::move(std::get<2>(src.data))));
            break;
    }
}

/// @brief 把 io_uring 载荷的 variant 挪进报文的 oneof
/// @note 变体索引与 oneof 成员按各自定义顺序一一对应。
void MoveIoUringPayload(hng::io_uring_semantic_data& src,
                        hng::clisv::io_uring_event_data& out)
{
    switch (src.data.index()) {
        case 0:
            out.set_allocated_ring_create_data(
                new hng::io_uring_ring_create_semantic_data(
                    std::move(std::get<0>(src.data))));
            break;
        case 1:
            out.set_allocated_register_data(
                new hng::io_uring_register_semantic_data(
                    std::move(std::get<1>(src.data))));
            break;
        case 2:
            out.set_allocated_submit_data(new hng::io_uring_submit_semantic_data(
                std::move(std::get<2>(src.data))));
            break;
        case 3:
            out.set_allocated_async_start_data(
                new hng::io_uring_async_start_semantic_data(
                    std::move(std::get<3>(src.data))));
            break;
        case 4:
            out.set_allocated_complete_data(
                new hng::io_uring_complete_semantic_data(
                    std::move(std::get<4>(src.data))));
            break;
    }
}

/// @brief 把 workqueue 载荷的 variant 挪进报文的 oneof
/// @note 变体索引与 oneof 成员按各自的定义顺序一一对应。
void MoveWorkqueuePayload(hng::workqueue_semantic_data& src,
                          hng::clisv::workqueue_event_data& out)
{
    switch (src.data.index()) {
        case 0:
            out.set_allocated_enqueue_data(
                new hng::workqueue_enqueue_semantic_data(
                    std::move(std::get<0>(src.data))));
            break;
        case 1:
            out.set_allocated_exec_start_data(
                new hng::workqueue_exec_start_semantic_data(
                    std::move(std::get<1>(src.data))));
            break;
        case 2:
            out.set_allocated_exec_end_data(
                new hng::workqueue_exec_end_semantic_data(
                    std::move(std::get<2>(src.data))));
            break;
    }
}

/// @brief 把 net 载荷的 variant 挪进报文的 oneof
/// @note 变体索引与 oneof 成员按各自的定义顺序一一对应。
void MoveNetPayload(hng::net_semantic_data& src, hng::clisv::net_event_data& out)
{
    switch (src.data.index()) {
        case 0:
            out.set_allocated_socket_create_data(
                new hng::net_socket_create_semantic_data(
                    std::move(std::get<0>(src.data))));
            break;
        case 1:
            out.set_allocated_kernel_send_data(
                new hng::net_kernel_send_semantic_data(
                    std::move(std::get<1>(src.data))));
            break;
        case 2:
            out.set_allocated_ctrl_change_data(
                new hng::net_ctrl_change_semantic_data(
                    std::move(std::get<2>(src.data))));
            break;
    }
}

/// @brief 把 umh 载荷的 variant 挪进报文的 oneof
/// @note 变体索引与 oneof 成员按各自定义顺序一一对应。
void MoveUmhPayload(hng::umh_semantic_data& src, hng::clisv::umh_event_data& out)
{
    switch (src.data.index()) {
        case 0:
            out.set_allocated_request_data(new hng::umh_request_semantic_data(
                std::move(std::get<0>(src.data))));
            break;
        case 1:
            out.set_allocated_exec_data(new hng::umh_exec_semantic_data(
                std::move(std::get<1>(src.data))));
            break;
    }
}

/// @brief 语义子类型：公共枚举 → 报文
/// @note 两侧数值一致，由下方 static_assert 在编译期锁定
hng::clisv::Subtype ToProtoSubtype(hng::Subtype subtype)
{
    switch (subtype) {
        case hng::Subtype::UNKNOWN:
            return hng::clisv::SUBTYPE_UNSPECIFIED;
        case hng::Subtype::PROCESS:
            return hng::clisv::SUBTYPE_PROCESS;
        case hng::Subtype::EXEC:
            return hng::clisv::SUBTYPE_EXEC;
        case hng::Subtype::CREDENTIAL:
            return hng::clisv::SUBTYPE_CREDENTIAL;
        case hng::Subtype::NAMESPACE:
            return hng::clisv::SUBTYPE_NAMESPACE;
        case hng::Subtype::FILE:
            return hng::clisv::SUBTYPE_FILE;
        case hng::Subtype::MEMORY:
            return hng::clisv::SUBTYPE_MEMORY;
        case hng::Subtype::NETWORK:
            return hng::clisv::SUBTYPE_NETWORK;
        case hng::Subtype::KERNEL:
            return hng::clisv::SUBTYPE_KERNEL;
        case hng::Subtype::SIGNAL:
            return hng::clisv::SUBTYPE_SIGNAL;
        case hng::Subtype::BIRTH:
            return hng::clisv::SUBTYPE_BIRTH;
        case hng::Subtype::EXIT:
            return hng::clisv::SUBTYPE_EXIT;
        case hng::Subtype::RENAME:
            return hng::clisv::SUBTYPE_RENAME;
        case hng::Subtype::RING_CREATE:
            return hng::clisv::SUBTYPE_RING_CREATE;
        case hng::Subtype::REGISTER:
            return hng::clisv::SUBTYPE_REGISTER;
        case hng::Subtype::SUBMIT:
            return hng::clisv::SUBTYPE_SUBMIT;
        case hng::Subtype::ASYNC_START:
            return hng::clisv::SUBTYPE_ASYNC_START;
        case hng::Subtype::COMPLETE:
            return hng::clisv::SUBTYPE_COMPLETE;
        case hng::Subtype::ENQUEUE:
            return hng::clisv::SUBTYPE_ENQUEUE;
        case hng::Subtype::EXEC_START:
            return hng::clisv::SUBTYPE_EXEC_START;
        case hng::Subtype::EXEC_END:
            return hng::clisv::SUBTYPE_EXEC_END;
        case hng::Subtype::SOCK_CREATE:
            return hng::clisv::SUBTYPE_SOCK_CREATE;
        case hng::Subtype::SEND:
            return hng::clisv::SUBTYPE_SEND;
        case hng::Subtype::CONTROL:
            return hng::clisv::SUBTYPE_CONTROL;
        case hng::Subtype::REQUEST:
            return hng::clisv::SUBTYPE_REQUEST;
        case hng::Subtype::LAND:
            return hng::clisv::SUBTYPE_LAND;
    }
    return hng::clisv::SUBTYPE_UNSPECIFIED;
}

// 公共 Subtype 与 proto Subtype 同数值是词汇统一的前提
static_assert(static_cast<int>(hng::Subtype::UNKNOWN) ==
                  static_cast<int>(hng::clisv::SUBTYPE_UNSPECIFIED),
              "Subtype::UNKNOWN must equal SUBTYPE_UNSPECIFIED");
static_assert(static_cast<int>(hng::Subtype::PROCESS) ==
                  static_cast<int>(hng::clisv::SUBTYPE_PROCESS),
              "Subtype::PROCESS must equal SUBTYPE_PROCESS");
static_assert(static_cast<int>(hng::Subtype::EXEC) ==
                  static_cast<int>(hng::clisv::SUBTYPE_EXEC),
              "Subtype::EXEC must equal SUBTYPE_EXEC");
static_assert(static_cast<int>(hng::Subtype::CREDENTIAL) ==
                  static_cast<int>(hng::clisv::SUBTYPE_CREDENTIAL),
              "Subtype::CREDENTIAL must equal SUBTYPE_CREDENTIAL");
static_assert(static_cast<int>(hng::Subtype::NAMESPACE) ==
                  static_cast<int>(hng::clisv::SUBTYPE_NAMESPACE),
              "Subtype::NAMESPACE must equal SUBTYPE_NAMESPACE");
static_assert(static_cast<int>(hng::Subtype::FILE) ==
                  static_cast<int>(hng::clisv::SUBTYPE_FILE),
              "Subtype::FILE must equal SUBTYPE_FILE");
static_assert(static_cast<int>(hng::Subtype::MEMORY) ==
                  static_cast<int>(hng::clisv::SUBTYPE_MEMORY),
              "Subtype::MEMORY must equal SUBTYPE_MEMORY");
static_assert(static_cast<int>(hng::Subtype::NETWORK) ==
                  static_cast<int>(hng::clisv::SUBTYPE_NETWORK),
              "Subtype::NETWORK must equal SUBTYPE_NETWORK");
static_assert(static_cast<int>(hng::Subtype::KERNEL) ==
                  static_cast<int>(hng::clisv::SUBTYPE_KERNEL),
              "Subtype::KERNEL must equal SUBTYPE_KERNEL");
static_assert(static_cast<int>(hng::Subtype::SIGNAL) ==
                  static_cast<int>(hng::clisv::SUBTYPE_SIGNAL),
              "Subtype::SIGNAL must equal SUBTYPE_SIGNAL");
static_assert(static_cast<int>(hng::Subtype::BIRTH) ==
                  static_cast<int>(hng::clisv::SUBTYPE_BIRTH),
              "Subtype::BIRTH must equal SUBTYPE_BIRTH");
static_assert(static_cast<int>(hng::Subtype::EXIT) ==
                  static_cast<int>(hng::clisv::SUBTYPE_EXIT),
              "Subtype::EXIT must equal SUBTYPE_EXIT");
static_assert(static_cast<int>(hng::Subtype::RENAME) ==
                  static_cast<int>(hng::clisv::SUBTYPE_RENAME),
              "Subtype::RENAME must equal SUBTYPE_RENAME");
static_assert(static_cast<int>(hng::Subtype::RING_CREATE) ==
                  static_cast<int>(hng::clisv::SUBTYPE_RING_CREATE),
              "Subtype::RING_CREATE must equal SUBTYPE_RING_CREATE");
static_assert(static_cast<int>(hng::Subtype::REGISTER) ==
                  static_cast<int>(hng::clisv::SUBTYPE_REGISTER),
              "Subtype::REGISTER must equal SUBTYPE_REGISTER");
static_assert(static_cast<int>(hng::Subtype::SUBMIT) ==
                  static_cast<int>(hng::clisv::SUBTYPE_SUBMIT),
              "Subtype::SUBMIT must equal SUBTYPE_SUBMIT");
static_assert(static_cast<int>(hng::Subtype::ASYNC_START) ==
                  static_cast<int>(hng::clisv::SUBTYPE_ASYNC_START),
              "Subtype::ASYNC_START must equal SUBTYPE_ASYNC_START");
static_assert(static_cast<int>(hng::Subtype::COMPLETE) ==
                  static_cast<int>(hng::clisv::SUBTYPE_COMPLETE),
              "Subtype::COMPLETE must equal SUBTYPE_COMPLETE");
static_assert(static_cast<int>(hng::Subtype::ENQUEUE) ==
                  static_cast<int>(hng::clisv::SUBTYPE_ENQUEUE),
              "Subtype::ENQUEUE must equal SUBTYPE_ENQUEUE");
static_assert(static_cast<int>(hng::Subtype::EXEC_START) ==
                  static_cast<int>(hng::clisv::SUBTYPE_EXEC_START),
              "Subtype::EXEC_START must equal SUBTYPE_EXEC_START");
static_assert(static_cast<int>(hng::Subtype::EXEC_END) ==
                  static_cast<int>(hng::clisv::SUBTYPE_EXEC_END),
              "Subtype::EXEC_END must equal SUBTYPE_EXEC_END");
static_assert(static_cast<int>(hng::Subtype::SOCK_CREATE) ==
                  static_cast<int>(hng::clisv::SUBTYPE_SOCK_CREATE),
              "Subtype::SOCK_CREATE must equal SUBTYPE_SOCK_CREATE");
static_assert(static_cast<int>(hng::Subtype::SEND) ==
                  static_cast<int>(hng::clisv::SUBTYPE_SEND),
              "Subtype::SEND must equal SUBTYPE_SEND");
static_assert(static_cast<int>(hng::Subtype::CONTROL) ==
                  static_cast<int>(hng::clisv::SUBTYPE_CONTROL),
              "Subtype::CONTROL must equal SUBTYPE_CONTROL");
static_assert(static_cast<int>(hng::Subtype::REQUEST) ==
                  static_cast<int>(hng::clisv::SUBTYPE_REQUEST),
              "Subtype::REQUEST must equal SUBTYPE_REQUEST");
static_assert(static_cast<int>(hng::Subtype::LAND) ==
                  static_cast<int>(hng::clisv::SUBTYPE_LAND),
              "Subtype::LAND must equal SUBTYPE_LAND");

// 事件来源：C++ 枚举与 proto 同值
static_assert(static_cast<int>(hng::EventType::SYSCALL_EVENT) ==
                  static_cast<int>(hng::clisv::EVENT_TYPE_SYSCALL),
              "SYSCALL_EVENT must equal EVENT_TYPE_SYSCALL");
static_assert(static_cast<int>(hng::EventType::KTHREAD_EVENT) ==
                  static_cast<int>(hng::clisv::EVENT_TYPE_KTHREAD),
              "KTHREAD_EVENT must equal EVENT_TYPE_KTHREAD");
static_assert(static_cast<int>(hng::EventType::IO_URING_EVENT) ==
                  static_cast<int>(hng::clisv::EVENT_TYPE_IO_URING),
              "IO_URING_EVENT must equal EVENT_TYPE_IO_URING");
static_assert(static_cast<int>(hng::EventType::WORKQUEUE_EVENT) ==
                  static_cast<int>(hng::clisv::EVENT_TYPE_WORKQUEUE),
              "WORKQUEUE_EVENT must equal EVENT_TYPE_WORKQUEUE");
static_assert(static_cast<int>(hng::EventType::NET_EVENT) ==
                  static_cast<int>(hng::clisv::EVENT_TYPE_NET),
              "NET_EVENT must equal EVENT_TYPE_NET");
static_assert(static_cast<int>(hng::EventType::UMH_EVENT) ==
                  static_cast<int>(hng::clisv::EVENT_TYPE_UMH),
              "UMH_EVENT must equal EVENT_TYPE_UMH");

// 执行主体类别：C++ 枚举与 proto 同值
static_assert(static_cast<int>(hng::TaskKind::USER) ==
                  static_cast<int>(hng::clisv::TASK_KIND_USER),
              "TaskKind::USER must equal TASK_KIND_USER");
static_assert(static_cast<int>(hng::TaskKind::KTHREAD) ==
                  static_cast<int>(hng::clisv::TASK_KIND_KTHREAD),
              "TaskKind::KTHREAD must equal TASK_KIND_KTHREAD");
static_assert(static_cast<int>(hng::TaskKind::IO_WORKER) ==
                  static_cast<int>(hng::clisv::TASK_KIND_IO_WORKER),
              "TaskKind::IO_WORKER must equal TASK_KIND_IO_WORKER");

// 关联种类：C++ 枚举与 proto 同值
static_assert(static_cast<int>(hng::CorrKind::NONE) ==
                  static_cast<int>(hng::clisv::CORR_KIND_NONE),
              "CorrKind::NONE must equal CORR_KIND_NONE");
static_assert(static_cast<int>(hng::CorrKind::WORK_ITEM) ==
                  static_cast<int>(hng::clisv::CORR_KIND_WORK_ITEM),
              "CorrKind::WORK_ITEM must equal CORR_KIND_WORK_ITEM");
static_assert(static_cast<int>(hng::CorrKind::IO_URING_REQ) ==
                  static_cast<int>(hng::clisv::CORR_KIND_IO_URING_REQ),
              "CorrKind::IO_URING_REQ must equal CORR_KIND_IO_URING_REQ");
static_assert(static_cast<int>(hng::CorrKind::IO_URING_RING) ==
                  static_cast<int>(hng::clisv::CORR_KIND_IO_URING_RING),
              "CorrKind::IO_URING_RING must equal CORR_KIND_IO_URING_RING");
static_assert(static_cast<int>(hng::CorrKind::KTASK) ==
                  static_cast<int>(hng::clisv::CORR_KIND_KTASK),
              "CorrKind::KTASK must equal CORR_KIND_KTASK");
static_assert(static_cast<int>(hng::CorrKind::SOCKET) ==
                  static_cast<int>(hng::clisv::CORR_KIND_SOCKET),
              "CorrKind::SOCKET must equal CORR_KIND_SOCKET");
static_assert(static_cast<int>(hng::CorrKind::UMH) ==
                  static_cast<int>(hng::clisv::CORR_KIND_UMH),
              "CorrKind::UMH must equal CORR_KIND_UMH");

// 关联匹配方式：C++ 枚举与 proto 同值
static_assert(static_cast<int>(hng::CorrMatchType::NONE) ==
                  static_cast<int>(hng::clisv::CORR_MATCH_NONE),
              "CorrMatchType::NONE must equal CORR_MATCH_NONE");
static_assert(static_cast<int>(hng::CorrMatchType::OBJECT) ==
                  static_cast<int>(hng::clisv::CORR_MATCH_OBJECT),
              "CorrMatchType::OBJECT must equal CORR_MATCH_OBJECT");
static_assert(static_cast<int>(hng::CorrMatchType::PTR) ==
                  static_cast<int>(hng::clisv::CORR_MATCH_PTR),
              "CorrMatchType::PTR must equal CORR_MATCH_PTR");
static_assert(static_cast<int>(hng::CorrMatchType::GENERATION) ==
                  static_cast<int>(hng::clisv::CORR_MATCH_GENERATION),
              "CorrMatchType::GENERATION must equal CORR_MATCH_GENERATION");
static_assert(static_cast<int>(hng::CorrMatchType::TASK) ==
                  static_cast<int>(hng::clisv::CORR_MATCH_TASK),
              "CorrMatchType::TASK must equal CORR_MATCH_TASK");
static_assert(static_cast<int>(hng::CorrMatchType::SOFT_TIME) ==
                  static_cast<int>(hng::clisv::CORR_MATCH_SOFT_TIME),
              "CorrMatchType::SOFT_TIME must equal CORR_MATCH_SOFT_TIME");
static_assert(static_cast<int>(hng::CorrMatchType::ORPHAN) ==
                  static_cast<int>(hng::clisv::CORR_MATCH_ORPHAN),
              "CorrMatchType::ORPHAN must equal CORR_MATCH_ORPHAN");

/// @brief 执行主体类别：内核镜像 → 报文
/// @note 两侧数值一致，由上方 static_assert 在编译期锁定
hng::clisv::TaskKind ToProtoTaskKind(hng::TaskKind kind)
{
    switch (kind) {
        case hng::TaskKind::USER:
            return hng::clisv::TASK_KIND_USER;
        case hng::TaskKind::KTHREAD:
            return hng::clisv::TASK_KIND_KTHREAD;
        case hng::TaskKind::IO_WORKER:
            return hng::clisv::TASK_KIND_IO_WORKER;
    }
    return hng::clisv::TASK_KIND_USER;
}

/// @brief 关联令牌种类：内核镜像 → 报文
/// @note 两侧数值一致，由上方 static_assert 在编译期锁定
hng::clisv::CorrKind ToProtoCorrKind(hng::CorrKind kind)
{
    switch (kind) {
        case hng::CorrKind::NONE:
            return hng::clisv::CORR_KIND_NONE;
        case hng::CorrKind::WORK_ITEM:
            return hng::clisv::CORR_KIND_WORK_ITEM;
        case hng::CorrKind::IO_URING_REQ:
            return hng::clisv::CORR_KIND_IO_URING_REQ;
        case hng::CorrKind::IO_URING_RING:
            return hng::clisv::CORR_KIND_IO_URING_RING;
        case hng::CorrKind::KTASK:
            return hng::clisv::CORR_KIND_KTASK;
        case hng::CorrKind::SOCKET:
            return hng::clisv::CORR_KIND_SOCKET;
        case hng::CorrKind::UMH:
            return hng::clisv::CORR_KIND_UMH;
    }
    return hng::clisv::CORR_KIND_NONE;
}

/// @brief 关联匹配方式：内核镜像 → 报文
/// @note 两侧数值一致，由上方 static_assert 在编译期锁定
hng::clisv::CorrMatchType ToProtoCorrMatchType(hng::CorrMatchType match)
{
    switch (match) {
        case hng::CorrMatchType::NONE:
            return hng::clisv::CORR_MATCH_NONE;
        case hng::CorrMatchType::OBJECT:
            return hng::clisv::CORR_MATCH_OBJECT;
        case hng::CorrMatchType::PTR:
            return hng::clisv::CORR_MATCH_PTR;
        case hng::CorrMatchType::GENERATION:
            return hng::clisv::CORR_MATCH_GENERATION;
        case hng::CorrMatchType::TASK:
            return hng::clisv::CORR_MATCH_TASK;
        case hng::CorrMatchType::SOFT_TIME:
            return hng::clisv::CORR_MATCH_SOFT_TIME;
        case hng::CorrMatchType::ORPHAN:
            return hng::clisv::CORR_MATCH_ORPHAN;
    }
    return hng::clisv::CORR_MATCH_NONE;
}

}  // namespace

hng::clisv::EventType ToProtoEventType(hng::EventType etype)
{
    switch (etype) {
        case hng::EventType::SYSCALL_EVENT:
            return hng::clisv::EVENT_TYPE_SYSCALL;
        case hng::EventType::KTHREAD_EVENT:
            return hng::clisv::EVENT_TYPE_KTHREAD;
        case hng::EventType::IO_URING_EVENT:
            return hng::clisv::EVENT_TYPE_IO_URING;
        case hng::EventType::WORKQUEUE_EVENT:
            return hng::clisv::EVENT_TYPE_WORKQUEUE;
        case hng::EventType::NET_EVENT:
            return hng::clisv::EVENT_TYPE_NET;
        case hng::EventType::UMH_EVENT:
            return hng::clisv::EVENT_TYPE_UMH;
    }
    return hng::clisv::EVENT_TYPE_SYSCALL;
}

std::optional<hng::EventType> FromProtoEventType(hng::clisv::EventType etype)
{
    switch (etype) {
        case hng::clisv::EVENT_TYPE_SYSCALL:
            return hng::EventType::SYSCALL_EVENT;
        case hng::clisv::EVENT_TYPE_KTHREAD:
            return hng::EventType::KTHREAD_EVENT;
        case hng::clisv::EVENT_TYPE_IO_URING:
            return hng::EventType::IO_URING_EVENT;
        case hng::clisv::EVENT_TYPE_WORKQUEUE:
            return hng::EventType::WORKQUEUE_EVENT;
        case hng::clisv::EVENT_TYPE_NET:
            return hng::EventType::NET_EVENT;
        case hng::clisv::EVENT_TYPE_UMH:
            return hng::EventType::UMH_EVENT;
        // proto 为把枚举定宽到 int 而生成的两个哨兵成员，不能省，否则 switch 不全
        case hng::clisv::EventType_INT_MIN_SENTINEL_DO_NOT_USE_:
        case hng::clisv::EventType_INT_MAX_SENTINEL_DO_NOT_USE_:
            break;
    }
    return std::nullopt;
}

void ToProto(hng::RuntimeEvent& event, hng::clisv::eventrecord& out)
{
    const hng::RuntimeInformation& info = event.runtimeInfo;

    hng::clisv::eventhead* head         = out.mutable_head();
    // roleLabel 与 exe 不经过语义层，在此收敛为合法 UTF-8
    head->set_rolelabel(hng::sanitize_utf8(info.roleLabel));
    head->set_roleid(info.roleID);
    head->set_contextid(info.contextID);
    head->set_pid(info.process.pid);
    head->set_type(ToProtoEventType(info.etype));
    head->set_subtype(ToProtoSubtype(info.subtype));
    head->set_exe(hng::sanitize_utf8(info.exe));
    head->set_ts_ns(info.tsNs);
    head->set_tid(info.tid);
    head->set_task_kind(ToProtoTaskKind(info.taskKind));
    head->set_corr_id(info.corr.id);
    head->set_corr_parent_id(info.corr.parentId);
    head->set_corr_kind(ToProtoCorrKind(info.corr.kind));
    head->set_corr_match_type(ToProtoCorrMatchType(info.corr.matchType));
    head->set_corr_initiator_pid(info.corr.initiator.pid);
    head->set_corr_initiator_start_time(info.corr.initiator.pid_start_time);
    head->set_origin_role_id(info.originRoleID);
    head->set_origin_role_label(hng::sanitize_utf8(info.originRoleLabel));
    head->set_origin_context_id(info.originContextID);

    // 余下的头字段来自载荷域的事件头，取当前载荷里的那一个
    const hng::event_head* src_head = nullptr;
    if (const auto* syscall =
            std::get_if<hng::syscall_semantic_data>(&event.data)) {
        src_head = &syscall->head;
    }
    else if (const auto* kthread =
                 std::get_if<hng::kthread_semantic_data>(&event.data)) {
        src_head = &kthread->head;
    }
    else if (const auto* io_uring =
                 std::get_if<hng::io_uring_semantic_data>(&event.data)) {
        src_head = &io_uring->head;
    }
    else if (const auto* workqueue =
                 std::get_if<hng::workqueue_semantic_data>(&event.data)) {
        src_head = &workqueue->head;
    }
    else if (const auto* net = std::get_if<hng::net_semantic_data>(&event.data)) {
        src_head = &net->head;
    }
    else if (const auto* umh = std::get_if<hng::umh_semantic_data>(&event.data)) {
        src_head = &umh->head;
    }
    if (src_head != nullptr) {
        head->set_pid_start_time(src_head->pid_start_time);
        head->set_ppid(src_head->ppid);
        head->set_ppid_start_time(src_head->ppid_start_time);
        head->set_uid(src_head->uid);
        head->set_euid(src_head->euid);
        head->set_ret(src_head->ret);
        head->set_comm(src_head->comm);
        head->set_mnt_ns(src_head->mnt_ns);
    }

    // 载荷 oneof 与 head.type 一一对应，二者由打包层保证一致
    if (auto* syscall = std::get_if<hng::syscall_semantic_data>(&event.data)) {
        MoveSyscallPayload(*syscall, *out.mutable_syscall_ev());
        return;
    }
    if (auto* kthread = std::get_if<hng::kthread_semantic_data>(&event.data)) {
        MoveKthreadPayload(*kthread, *out.mutable_kthread_ev());
        return;
    }
    if (auto* io_uring = std::get_if<hng::io_uring_semantic_data>(&event.data)) {
        MoveIoUringPayload(*io_uring, *out.mutable_io_uring_ev());
        return;
    }
    if (auto* workqueue =
            std::get_if<hng::workqueue_semantic_data>(&event.data)) {
        MoveWorkqueuePayload(*workqueue, *out.mutable_workqueue_ev());
        return;
    }
    if (auto* net = std::get_if<hng::net_semantic_data>(&event.data)) {
        MoveNetPayload(*net, *out.mutable_net_ev());
        return;
    }
    if (auto* umh = std::get_if<hng::umh_semantic_data>(&event.data)) {
        MoveUmhPayload(*umh, *out.mutable_umh_ev());
    }
}

}  // namespace hng::cli
