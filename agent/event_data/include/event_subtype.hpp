/**
 * @file event_subtype.hpp
 * @brief 全机唯一的 SUBTYPE 词表及其 wire 值窄化。
 * @details SUBTYPE 全局唯一，每个 TYPE 独占 32 个槽位：syscall 1..9、
 * kthread 32..34、io_uring 64..68、workqueue 96..98、net 128..130、
 * umh 192..193。取值与 proto 的 Subtype 及各内核 per-TYPE 枚举同值，
 * 只增不改；未分配的槽位与空洞保持未定义。
 * @note 底层类型为 uint16_t，为每个 TYPE 的后续追加留出空间。
 */
#ifndef HNG_EVENT_SUBTYPE_HPP_
#define HNG_EVENT_SUBTYPE_HPP_

#include <cstdint>
#include <optional>

#include "kernel/uapi/events/io_uring_event.h"
#include "kernel/uapi/events/kthread_event.h"
#include "kernel/uapi/events/net_event.h"
#include "kernel/uapi/events/syscall_event.h"
#include "kernel/uapi/events/umh_event.h"
#include "kernel/uapi/events/workqueue_event.h"

namespace hng {

/**
 * @brief 全机唯一的语义子类型。
 * @details 每个 TYPE 独占 32 个槽位，取值与各内核 per-TYPE 枚举及 proto 的
 * Subtype 同值；只增不改，追加时应落在本 TYPE 的未分配槽位内。
 * @see ToSubtype
 */
enum class Subtype : uint16_t {
    UNKNOWN = 0,
    // syscall：1..9
    PROCESS    = 1,
    EXEC       = 2,
    CREDENTIAL = 3,
    NAMESPACE  = 4,
    FILE       = 5,
    MEMORY     = 6,
    NETWORK    = 7,
    KERNEL     = 8,
    SIGNAL     = 9,
    // kthread：32..34
    BIRTH  = 32,
    EXIT   = 33,
    RENAME = 34,
    // io_uring：64..68
    RING_CREATE = 64,
    REGISTER    = 65,
    SUBMIT      = 66,
    ASYNC_START = 67,
    COMPLETE    = 68,
    // workqueue：96..98
    ENQUEUE    = 96,
    EXEC_START = 97,
    EXEC_END   = 98,
    // net：128..130
    SOCK_CREATE = 128,
    SEND        = 129,
    CONTROL     = 130,
    // umh：192..193
    REQUEST = 192,
    LAND    = 193,
};

static_assert(static_cast<int>(Subtype::UNKNOWN) == UNKNOWN_EVENT,
              "Subtype::UNKNOWN must equal UNKNOWN_EVENT");
static_assert(static_cast<int>(Subtype::PROCESS) == PROCESS_EVENT,
              "Subtype::PROCESS must equal PROCESS_EVENT");
static_assert(static_cast<int>(Subtype::EXEC) == EXEC_EVENT,
              "Subtype::EXEC must equal EXEC_EVENT");
static_assert(static_cast<int>(Subtype::CREDENTIAL) == CREDENTIAL_EVENT,
              "Subtype::CREDENTIAL must equal CREDENTIAL_EVENT");
static_assert(static_cast<int>(Subtype::NAMESPACE) == NAMESPACE_EVENT,
              "Subtype::NAMESPACE must equal NAMESPACE_EVENT");
static_assert(static_cast<int>(Subtype::FILE) == FILE_EVENT,
              "Subtype::FILE must equal FILE_EVENT");
static_assert(static_cast<int>(Subtype::MEMORY) == MEMORY_EVENT,
              "Subtype::MEMORY must equal MEMORY_EVENT");
static_assert(static_cast<int>(Subtype::NETWORK) == NETWORK_EVENT,
              "Subtype::NETWORK must equal NETWORK_EVENT");
static_assert(static_cast<int>(Subtype::KERNEL) == KERNEL_EVENT,
              "Subtype::KERNEL must equal KERNEL_EVENT");
static_assert(static_cast<int>(Subtype::SIGNAL) == SIGNAL_EVENT,
              "Subtype::SIGNAL must equal SIGNAL_EVENT");
static_assert(static_cast<int>(Subtype::BIRTH) == KTHREAD_BIRTH,
              "Subtype::BIRTH must equal KTHREAD_BIRTH");
static_assert(static_cast<int>(Subtype::EXIT) == KTHREAD_EXIT,
              "Subtype::EXIT must equal KTHREAD_EXIT");
static_assert(static_cast<int>(Subtype::RENAME) == KTHREAD_RENAME,
              "Subtype::RENAME must equal KTHREAD_RENAME");
static_assert(static_cast<int>(Subtype::RING_CREATE) == IO_URING_RING_CREATE,
              "Subtype::RING_CREATE must equal IO_URING_RING_CREATE");
static_assert(static_cast<int>(Subtype::REGISTER) == IO_URING_REGISTER,
              "Subtype::REGISTER must equal IO_URING_REGISTER");
static_assert(static_cast<int>(Subtype::SUBMIT) == IO_URING_SUBMIT,
              "Subtype::SUBMIT must equal IO_URING_SUBMIT");
static_assert(static_cast<int>(Subtype::ASYNC_START) == IO_URING_ASYNC_START,
              "Subtype::ASYNC_START must equal IO_URING_ASYNC_START");
static_assert(static_cast<int>(Subtype::COMPLETE) == IO_URING_COMPLETE,
              "Subtype::COMPLETE must equal IO_URING_COMPLETE");
static_assert(static_cast<int>(Subtype::ENQUEUE) == WORKQUEUE_ENQUEUE,
              "Subtype::ENQUEUE must equal WORKQUEUE_ENQUEUE");
static_assert(static_cast<int>(Subtype::EXEC_START) == WORKQUEUE_EXECUTE_START,
              "Subtype::EXEC_START must equal WORKQUEUE_EXECUTE_START");
static_assert(static_cast<int>(Subtype::EXEC_END) == WORKQUEUE_EXECUTE_END,
              "Subtype::EXEC_END must equal WORKQUEUE_EXECUTE_END");
static_assert(static_cast<int>(Subtype::SOCK_CREATE) == NET_SOCKET_CREATE,
              "Subtype::SOCK_CREATE must equal NET_SOCKET_CREATE");
static_assert(static_cast<int>(Subtype::SEND) == NET_KERNEL_SEND,
              "Subtype::SEND must equal NET_KERNEL_SEND");
static_assert(static_cast<int>(Subtype::CONTROL) == NET_CTRL_CHANGE,
              "Subtype::CONTROL must equal NET_CTRL_CHANGE");
static_assert(static_cast<int>(Subtype::REQUEST) == UMH_REQUEST,
              "Subtype::REQUEST must equal UMH_REQUEST");
static_assert(static_cast<int>(Subtype::LAND) == UMH_EXEC,
              "Subtype::LAND must equal UMH_EXEC");

/**
 * @brief 把 wire 上的 u32 SUBTYPE 窄化到公共强类型枚举。
 * @param value 事件头或订阅请求里的 SUBTYPE 原始值。
 * @return 25 个已分配取值返回对应枚举；0、10..31、空洞与 224+ 返回
 *         std::nullopt。
 * @note 只做值域校验与窄化，不判断该 SUBTYPE 与 TYPE 的组合是否合法。
 */
constexpr std::optional<Subtype> ToSubtype(uint32_t value)
{
    switch (value) {
        case static_cast<uint32_t>(Subtype::PROCESS):
            return Subtype::PROCESS;
        case static_cast<uint32_t>(Subtype::EXEC):
            return Subtype::EXEC;
        case static_cast<uint32_t>(Subtype::CREDENTIAL):
            return Subtype::CREDENTIAL;
        case static_cast<uint32_t>(Subtype::NAMESPACE):
            return Subtype::NAMESPACE;
        case static_cast<uint32_t>(Subtype::FILE):
            return Subtype::FILE;
        case static_cast<uint32_t>(Subtype::MEMORY):
            return Subtype::MEMORY;
        case static_cast<uint32_t>(Subtype::NETWORK):
            return Subtype::NETWORK;
        case static_cast<uint32_t>(Subtype::KERNEL):
            return Subtype::KERNEL;
        case static_cast<uint32_t>(Subtype::SIGNAL):
            return Subtype::SIGNAL;
        case static_cast<uint32_t>(Subtype::BIRTH):
            return Subtype::BIRTH;
        case static_cast<uint32_t>(Subtype::EXIT):
            return Subtype::EXIT;
        case static_cast<uint32_t>(Subtype::RENAME):
            return Subtype::RENAME;
        case static_cast<uint32_t>(Subtype::RING_CREATE):
            return Subtype::RING_CREATE;
        case static_cast<uint32_t>(Subtype::REGISTER):
            return Subtype::REGISTER;
        case static_cast<uint32_t>(Subtype::SUBMIT):
            return Subtype::SUBMIT;
        case static_cast<uint32_t>(Subtype::ASYNC_START):
            return Subtype::ASYNC_START;
        case static_cast<uint32_t>(Subtype::COMPLETE):
            return Subtype::COMPLETE;
        case static_cast<uint32_t>(Subtype::ENQUEUE):
            return Subtype::ENQUEUE;
        case static_cast<uint32_t>(Subtype::EXEC_START):
            return Subtype::EXEC_START;
        case static_cast<uint32_t>(Subtype::EXEC_END):
            return Subtype::EXEC_END;
        case static_cast<uint32_t>(Subtype::SOCK_CREATE):
            return Subtype::SOCK_CREATE;
        case static_cast<uint32_t>(Subtype::SEND):
            return Subtype::SEND;
        case static_cast<uint32_t>(Subtype::CONTROL):
            return Subtype::CONTROL;
        case static_cast<uint32_t>(Subtype::REQUEST):
            return Subtype::REQUEST;
        case static_cast<uint32_t>(Subtype::LAND):
            return Subtype::LAND;
    }
    return std::nullopt;
}

}  // namespace hng

#endif  // HNG_EVENT_SUBTYPE_HPP_
