/**
 * @file task_kind.hpp
 * @brief 事件执行主体类别：内核 ABI 的用户态镜像。
 * @details 取值与 kernel/uapi/events/task_kind_types.h 的 enum hng_task_kind
 * 同值；proto 的 TaskKind 亦取同一组数值。
 */
#ifndef HNG_TASK_KIND_HPP_
#define HNG_TASK_KIND_HPP_

#include <cstdint>

#include "kernel/uapi/events/task_kind_types.h"

namespace hng {

/**
 * @brief 事件执行主体的类别。
 * @details 取任务自身而非其所属进程组，用于区分用户任务、内核线程与
 * io-wq worker。
 * @see ToTaskKind
 */
enum class TaskKind : uint8_t {
    USER      = 0,  ///< 用户态任务
    KTHREAD   = 1,  ///< 内核线程
    IO_WORKER = 2   ///< io-wq worker
};

static_assert(static_cast<int>(TaskKind::USER) == TASK_USER,
              "TaskKind::USER must equal TASK_USER");
static_assert(static_cast<int>(TaskKind::KTHREAD) == TASK_KTHREAD,
              "TaskKind::KTHREAD must equal TASK_KTHREAD");
static_assert(static_cast<int>(TaskKind::IO_WORKER) == TASK_IO_WORKER,
              "TaskKind::IO_WORKER must equal TASK_IO_WORKER");

/**
 * @brief 把内核记录的 task_kind 窄化到强类型枚举。
 * @param value 事件头里的 __u8 类别值。
 * @return 0..2 返回对应类别；越界值回退 TaskKind::USER。
 * @note 内核只产出 0..2，越界值按用户任务兜底，避免下游拿到无定义类别。
 */
constexpr TaskKind ToTaskKind(uint8_t value)
{
    switch (value) {
        case static_cast<uint8_t>(TaskKind::USER):
            return TaskKind::USER;
        case static_cast<uint8_t>(TaskKind::KTHREAD):
            return TaskKind::KTHREAD;
        case static_cast<uint8_t>(TaskKind::IO_WORKER):
            return TaskKind::IO_WORKER;
    }
    return TaskKind::USER;
}

}  // namespace hng

#endif  // HNG_TASK_KIND_HPP_
