/**
 * @file proc_snapshot.hpp
 * @brief /proc 快照读取器
 * @details 只被装配层的启动流程使用，读取结果与异常态计数一起交给进程树的
 *          seed。测试可注入伪造的 /proc 根目录。
 * @author red_shinku
 * @date 2026.10.25
 */

#ifndef HNG_ASSEMBLY_PROC_SNAPSHOT_HPP_
#define HNG_ASSEMBLY_PROC_SNAPSHOT_HPP_

#include <optional>
#include <string>

#include "agent/event_data/include/process_seed.hpp"

/**
 * @brief 读取一次 /proc 进程快照
 * @details 跳过僵尸（Z/X）；带 PF_KTHREAD 的条目收进内核线程批次，其余进程
 *          进用户进程批次。comm 以最后一个 ')' 为界；用户进程的父 starttime
 *          在已读集合内二次解析。不保证条目顺序。
 * @note 容器 PID 命名空间下 /proc 没有内核线程，内核线程批次为空且
 *       kthread_seeded 恒为 0，这是预期退化。
 */
class ProcessSnapshotReader {
   public:
    /// @param proc_root /proc 的根路径；测试可注入临时目录
    explicit ProcessSnapshotReader(std::string proc_root = "/proc");

    /**
     * @brief 读取一次快照
     * @return 已过滤的批次与本次异常态计数；根目录不可读时 proc_available
     *         为 false 且 batch.complete 为 false
     * @note 目录读取不完整时 batch.complete 为 false，已读条目保留
     */
    hng::ProcessSnapshot read() const;

   private:
    std::string proc_root_;
};

/**
 * @brief 读取单个进程的 (tgid, 组长启动时间) 身份
 * @param pid 目标进程 ID；0 视为无效
 * @param proc_root /proc 的根路径；测试可注入临时目录
 * @return 身份；目标不存在、stat 不可读或解析失败时为空
 * @note 启动时间取 /proc/<pid>/stat 的 starttime（USER_HZ），与过滤 map 的
 *       线程组组长口径一致。只读取 stat，不读取 exe 或父进程。
 */
std::optional<hng::Process> read_process_identity(
    pid_t pid, const std::string& proc_root = "/proc");

#endif  // HNG_ASSEMBLY_PROC_SNAPSHOT_HPP_
