#ifndef _USER_MODE_PROCESS_HPP
#define _USER_MODE_PROCESS_HPP

#include <cstdint>
#include <string>

#include "agent/event_data/include/event_head.hpp"
#include "agent/event_data/include/process_identity.hpp"

namespace hng {

/**
 * @brief 进程具体信息记录
 */
struct ProcessMessage {
    ProcessMessage(const hng::event_head& ehead)
    {
        pid             = ehead.pid;
        ppid            = ehead.ppid;
        pid_start_time  = ehead.pid_start_time;
        ppid_start_time = ehead.ppid_start_time;
        child_count     = 0;
        kind            = ProcessKind::REAL;
    }
    ProcessMessage()
        : ppid(0),
          pid(0),
          ppid_start_time(0),
          pid_start_time(0),
          kind(ProcessKind::REAL),
          child_count(0)
    {
    }

    uint32_t ppid;
    uint32_t pid;
    uint64_t ppid_start_time;
    uint64_t pid_start_time;
    /// 最近一次 exec 的镜像路径；未知时为空
    std::string exe;
    /// 进程性质；注册时为 REAL，转入虚拟根后为 VIRTUAL
    ProcessKind kind;
    uint32_t child_count;
};

}  // namespace hng

#endif  //_USER_MODE_PROCESS_HPP
