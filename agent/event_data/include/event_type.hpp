/**
 * @file event_type.hpp
 * @brief 事件类型定义
 * @author red_shinku
 * @date 2026.9.3
 */

#ifndef _USER_MODE_EVENT_TYPE_HPP_
#define _USER_MODE_EVENT_TYPE_HPP_

#include <cstdint>
#include <optional>

#include "kernel/uapi/events/event_head.h"

namespace hng {

/**
 * @brief 事件的采集域，写入语义层事件头的 type。
 * @details 取值与 kernel/uapi/events/event_head.h 的 enum hng_event_type 同值，
 * proto 的 EventType 亦取同一组数值；只增不改，1..3 未分配。
 * @note 使用强类型枚举，避免与内核侧无作用域枚举的同名成员产生歧义。
 * @see ToEventType
 */
enum class EventType : uint8_t {
    SYSCALL_EVENT   = 0,  ///< syscall 与语义 tracepoint
    KTHREAD_EVENT   = 4,  ///< 内核线程生命周期
    IO_URING_EVENT  = 5,  ///< io_uring 请求生命周期
    WORKQUEUE_EVENT = 6,  ///< workqueue 工作项生命周期
    NET_EVENT       = 7,  ///< 网络套接字生命周期
    UMH_EVENT       = 8   ///< 用户态辅助程序请求
};

static_assert(static_cast<int>(EventType::SYSCALL_EVENT) == HNG_EVENT_SYSCALL,
              "EventType::SYSCALL_EVENT must equal HNG_EVENT_SYSCALL");
static_assert(static_cast<int>(EventType::KTHREAD_EVENT) == HNG_EVENT_KTHREAD,
              "EventType::KTHREAD_EVENT must equal HNG_EVENT_KTHREAD");
static_assert(static_cast<int>(EventType::IO_URING_EVENT) == HNG_EVENT_IO_URING,
              "EventType::IO_URING_EVENT must equal HNG_EVENT_IO_URING");
static_assert(static_cast<int>(EventType::WORKQUEUE_EVENT) ==
                  HNG_EVENT_WORKQUEUE,
              "EventType::WORKQUEUE_EVENT must equal HNG_EVENT_WORKQUEUE");
static_assert(static_cast<int>(EventType::NET_EVENT) == HNG_EVENT_NET,
              "EventType::NET_EVENT must equal HNG_EVENT_NET");
static_assert(static_cast<int>(EventType::UMH_EVENT) == HNG_EVENT_UMH,
              "EventType::UMH_EVENT must equal HNG_EVENT_UMH");

/**
 * @brief 把 wire 上的 u32 事件类型窄化到强类型枚举。
 * @param value 事件头里的 __u32 type 原始值。
 * @return 0、4..8 返回对应类型；其余取值返回 std::nullopt。
 * @note wire 上是 u32，本函数负责值域校验与窄化；1..3 未分配。
 */
constexpr std::optional<EventType> ToEventType(uint32_t value)
{
    switch (value) {
        case static_cast<uint32_t>(EventType::SYSCALL_EVENT):
            return EventType::SYSCALL_EVENT;
        case static_cast<uint32_t>(EventType::KTHREAD_EVENT):
            return EventType::KTHREAD_EVENT;
        case static_cast<uint32_t>(EventType::IO_URING_EVENT):
            return EventType::IO_URING_EVENT;
        case static_cast<uint32_t>(EventType::WORKQUEUE_EVENT):
            return EventType::WORKQUEUE_EVENT;
        case static_cast<uint32_t>(EventType::NET_EVENT):
            return EventType::NET_EVENT;
        case static_cast<uint32_t>(EventType::UMH_EVENT):
            return EventType::UMH_EVENT;
    }
    return std::nullopt;
}

}  // namespace hng

#endif  //_USER_MODE_EVENT_TYPE_HPP_
