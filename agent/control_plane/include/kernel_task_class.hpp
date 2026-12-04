/**
 * @file kernel_task_class.hpp
 * @brief 内核线程 comm 到 KthreadClass 的分类表与纯函数
 * @details 只依赖标准库，供存储层、注册表与统计共用；不做 IO、不加锁。
 * @author red_shinku
 * @date 2026.12.04
 */

#ifndef HNG_KERNEL_TASK_CLASS_HPP_
#define HNG_KERNEL_TASK_CLASS_HPP_

#include <cstdint>
#include <string_view>
#include <vector>

/**
 * @brief 内核线程的粗分类
 * @details 用于过滤名单展开与按类统计；与内核侧 task_kind 正交。
 */
enum class KthreadClass : std::uint8_t {
    UNKNOWN = 0,  ///< comm 为空，类别不可知
    CORE,         ///< 核心内核线程
    WORKER,       ///< workqueue worker
    SOFTIRQ,      ///< 软中断线程
    MIGRATION,    ///< 迁移线程
    RCU,          ///< RCU 相关线程
    WATCHDOG,     ///< 看门狗线程
    COMPACT,      ///< 内存整理线程
    SWAP,         ///< 换页线程
    IRQ,          ///< 线程化中断
    FS_JOURNAL,   ///< 文件系统日志线程
    WRITEBACK,    ///< 回写线程
    BLOCK,        ///< 块层线程
    OTHER         ///< 非空 comm 但不在表内
};

/// @brief KthreadClass 的取值个数，供定长统计数组使用
inline constexpr std::size_t kthread_class_count = 14;

/**
 * @brief 类别的英文名
 * @param klass 类别
 * @return 静态字符串，与枚举值一一对应
 */
inline const char* kthread_class_name(KthreadClass klass)
{
    switch (klass) {
        case KthreadClass::UNKNOWN:
            return "UNKNOWN";
        case KthreadClass::CORE:
            return "CORE";
        case KthreadClass::WORKER:
            return "WORKER";
        case KthreadClass::SOFTIRQ:
            return "SOFTIRQ";
        case KthreadClass::MIGRATION:
            return "MIGRATION";
        case KthreadClass::RCU:
            return "RCU";
        case KthreadClass::WATCHDOG:
            return "WATCHDOG";
        case KthreadClass::COMPACT:
            return "COMPACT";
        case KthreadClass::SWAP:
            return "SWAP";
        case KthreadClass::IRQ:
            return "IRQ";
        case KthreadClass::FS_JOURNAL:
            return "FS_JOURNAL";
        case KthreadClass::WRITEBACK:
            return "WRITEBACK";
        case KthreadClass::BLOCK:
            return "BLOCK";
        case KthreadClass::OTHER:
            return "OTHER";
    }
    return "UNKNOWN";
}

namespace kthread_class_detail {

/// @brief 精确匹配项
struct ExactEntry {
    std::string_view comm;
    KthreadClass klass;
};

/// @brief 前缀匹配项；按表中顺序取首个命中
struct PrefixEntry {
    std::string_view prefix;
    KthreadClass klass;
};

/// @brief 先精确后前缀的精确表
inline constexpr ExactEntry kExactMatches[] = {
    {"kthreadd", KthreadClass::CORE},
    {"init", KthreadClass::CORE},
    {"swapper", KthreadClass::CORE},
    {"ksoftirqd", KthreadClass::SOFTIRQ},
    {"kworker", KthreadClass::WORKER},
    {"watchdogd", KthreadClass::WATCHDOG},
    {"kcompactd", KthreadClass::COMPACT},
    {"kswapd", KthreadClass::SWAP},
    {"kjournald", KthreadClass::FS_JOURNAL},
    {"writeback", KthreadClass::WRITEBACK},
    {"flush", KthreadClass::WRITEBACK},
    {"kblockd", KthreadClass::BLOCK},
    {"irq_thread", KthreadClass::IRQ},
    {"rcu", KthreadClass::RCU},
};

/// @brief 精确表未命中时的前缀表
inline constexpr PrefixEntry kPrefixMatches[] = {
    {"migration/", KthreadClass::MIGRATION},
    {"irq/", KthreadClass::IRQ},
    {"watchdog/", KthreadClass::WATCHDOG},
    {"rcuc/", KthreadClass::RCU},
    {"rcub/", KthreadClass::RCU},
    {"rcu", KthreadClass::RCU},
    {"ksoftirqd", KthreadClass::SOFTIRQ},
    {"kworker", KthreadClass::WORKER},
    {"kcompactd", KthreadClass::COMPACT},
    {"kswapd", KthreadClass::SWAP},
    {"jbd2", KthreadClass::FS_JOURNAL},
    {"kjournald", KthreadClass::FS_JOURNAL},
    {"xfs-log", KthreadClass::FS_JOURNAL},
    {"xfsaild", KthreadClass::FS_JOURNAL},
    {"flush-", KthreadClass::WRITEBACK},
    {"writeback", KthreadClass::WRITEBACK},
    {"scsi_eh_", KthreadClass::BLOCK},
    {"kblockd", KthreadClass::BLOCK},
    {"kdmflush", KthreadClass::BLOCK},
    {"nvme-", KthreadClass::BLOCK},
    {"dm-", KthreadClass::BLOCK},
    {"md", KthreadClass::BLOCK},
    {"loop", KthreadClass::BLOCK},
    {"cpuhp/", KthreadClass::CORE},
    {"swapper/", KthreadClass::CORE},
};

}  // namespace kthread_class_detail

/**
 * @brief 按 comm 分类内核线程
 * @details 空 comm 返回 UNKNOWN；先精确匹配、再按表内顺序做前缀匹配；
 *          非空但两者都未命中返回 OTHER。带斜杠的名字（如 migration/、
 *          irq/）只经前缀表命中。
 * @param comm 内核线程名，来自 /proc/<pid>/stat 或 kthread 事件
 * @return 匹配到的类别
 */
inline KthreadClass classify_kthread_comm(std::string_view comm)
{
    if (comm.empty()) {
        return KthreadClass::UNKNOWN;
    }
    for (const auto& entry : kthread_class_detail::kExactMatches) {
        if (comm == entry.comm) {
            return entry.klass;
        }
    }
    for (const auto& entry : kthread_class_detail::kPrefixMatches) {
        if (comm.size() >= entry.prefix.size() &&
            comm.compare(0, entry.prefix.size(), entry.prefix) == 0) {
            return entry.klass;
        }
    }
    return KthreadClass::OTHER;
}

/**
 * @brief 默认忽略的高频噪声类
 * @details 迁移、RCU 与看门狗线程数量多且不携带业务信息；该列表只是默认
 *          值，可被配置覆盖，调用方不得据此假定过滤名单固定。
 */
inline std::vector<KthreadClass> default_ignored_kthread_classes()
{
    return {KthreadClass::MIGRATION, KthreadClass::RCU, KthreadClass::WATCHDOG};
}

#endif  // HNG_KERNEL_TASK_CLASS_HPP_
