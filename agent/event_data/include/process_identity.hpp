/**
 * @file process_identity.hpp
 * @brief 进程身份与身份类别：只依赖标准库的纯数据类型。
 * @details 进程身份由 (pid, pid_start_time) 构成；本头不依赖事件头，供事件头
 * 与事件载荷两侧共同引用，避免互相包含。
 */
#ifndef _USER_MODE_PROCESS_IDENTITY_HPP
#define _USER_MODE_PROCESS_IDENTITY_HPP

#include <cstddef>
#include <cstdint>
#include <functional>

namespace hng {

/**
 * @brief 进程的唯一性表示
 * @details 身份由 (pid, pid_start_time) 共同决定：pid 会被内核复用，
 * 同 pid 而 start_time 不同即为另一个进程实体
 */
struct Process {
    uint32_t pid;
    uint64_t pid_start_time;

    /// @brief 同一进程实体：两个字段均相等
    bool operator==(const Process& other) const
    {
        return pid == other.pid && pid_start_time == other.pid_start_time;
    }
};

/**
 * @brief hng::Process 的类型，区分真实进程、虚拟根进程
 */
enum class ProcessKind : uint8_t {
    // 真实运行在宿主机上的进程
    REAL    = 1,
    // 系统中定义的虚拟根进程
    VIRTUAL = 0
};

}  // namespace hng

namespace std {

/**
 * @brief hng::Process 的哈希
 * @details 须与 hng::Process::operator== 覆盖同一组字段，
 * 保证相等者哈希相同
 */
template <>
struct hash<hng::Process> {
    std::size_t operator()(const hng::Process& p) const
    {
        return std::hash<uint32_t>{}(p.pid) ^
               (std::hash<uint64_t>{}(p.pid_start_time) << 1);
    }
};

}  // namespace std

#endif  //_USER_MODE_PROCESS_IDENTITY_HPP
