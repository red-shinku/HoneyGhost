#ifndef _USER_MODE_EVENT_HEAD_HPP_
#define _USER_MODE_EVENT_HEAD_HPP_

#include <cstdint>
#include <string>

#include "agent/event_data/include/event_corr.hpp"
#include "agent/event_data/include/event_subtype.hpp"
#include "agent/event_data/include/event_type.hpp"
#include "agent/event_data/include/task_kind.hpp"

namespace hng {

/**
 * @brief 语义层事件头，各语义事件共用的手写头部。
 * @details 前四项为进程身份（pid/ppid 各自配 start_time，作为进程唯一性
 * Process 的判定依据）；subtype 为语义子类型，取自内核侧事件头；type 为
 * 采集域；ts_ns、tid 与 task_kind 描述事件时刻与执行主体；corr 给出与
 * 发起者的 join 键，syscall 事件恒为空，per-TYPE 事件按需携带。
 * @note 字段偏移与内核事件头的对应关系由采集线保证，不在本结构重复断言。
 * @see EventCorr, TaskKind
 */
struct event_head {
    uint32_t pid;
    uint64_t pid_start_time;
    uint32_t ppid;
    uint64_t ppid_start_time;

    uint32_t uid;      ///< 真实 UID
    uint32_t euid;     ///< 有效 UID
    uint32_t mnt_ns;   ///< 挂载命名空间 inode
    int64_t ret;       ///< 系统调用返回值；非系统调用来源恒 0
    std::string comm;  ///< 事件主体进程名

    EventType type;  ///< 采集域
    /// 语义子类型；默认 UNKNOWN，避免默认构造后取到不定值
    Subtype subtype    = Subtype::UNKNOWN;

    uint64_t ts_ns     = 0;               ///< 事件时刻的单调时钟
    uint32_t tid       = 0;               ///< 执行线程，可与 pid 不同
    TaskKind task_kind = TaskKind::USER;  ///< 执行主体类别，取任务自身
    EventCorr corr;                       ///< 关联块；syscall 事件恒为空
};

}  // namespace hng

#endif  //_USER_MODE_EVENT_HEAD_HPP_
