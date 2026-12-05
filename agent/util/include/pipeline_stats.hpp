/**
 * @file pipeline_stats.hpp
 * @brief 事件流水线的运行期统计快照与查询接口
 * @author red-shinku
 * @date 2026.11.12
 */

#ifndef HNG_PIPELINE_STATS_HPP_
#define HNG_PIPELINE_STATS_HPP_

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace hng {

/**
 * @brief 单条采集线的累计计数
 * @note consumed 是成功解析的记录数，包含随后因通道满被丢弃的记录；
 *       malformed 是解析失败直接丢弃的记录数，不计入 consumed。
 *       channel_dropped/channel_rejected 是输出通道的拒收次数。
 */
struct CollectorLineStats {
    std::string line;                        ///< 线名，取自采集线的 name()
    std::uint64_t consumed         = 0;      ///< 已从 ringbuf 消费的记录数
    std::uint64_t consume_errors   = 0;      ///< ring_buffer 消费返回错误的次数
    std::uint64_t malformed        = 0;      ///< 记录头或长度非法被丢弃的记录数
    std::uint64_t channel_dropped  = 0;      ///< 输出通道满导致的拒收
    std::uint64_t channel_rejected = 0;      ///< 输出通道关闭导致的拒收
    std::uint64_t reserve_failures = 0;      ///< 内核 ringbuf 预留失败次数
    std::uint64_t pending_lost     = 0;      ///< enter 暂存后未等到 exit 的事件数
    std::uint64_t skipped_probes   = 0;      ///< 缺失 tracepoint 被跳过的探针数
    std::uint64_t attach_failed    = 0;      ///< 探针挂载失败次数
    bool attached                  = false;  ///< 探针当前是否已挂载
    bool polling                   = false;  ///< 是否退回超时轮询
};

/// @brief 单条语义线的累计计数
/// @note processed 是成功转换并尝试写入输出通道的事件数；raw_* 是输入通道
///       的拒收计数，out_* 是输出通道的拒收计数，两者都由通道累计。
struct SemanticLineStats {
    std::string line;                   ///< 线名，取自语义线的 name()
    std::uint64_t processed       = 0;  ///< 已转换的事件数
    std::uint64_t raw_dropped     = 0;  ///< 输入通道满导致的拒收
    std::uint64_t raw_rejected    = 0;  ///< 输入通道关闭导致的拒收
    std::uint64_t out_dropped     = 0;  ///< 输出通道满导致的拒收
    std::uint64_t out_rejected    = 0;  ///< 输出通道关闭导致的拒收
    std::uint64_t path_unresolved = 0;  ///< 路径无法解析的事件数
};

/// @brief 语义聚合的累计计数
/// @details lines 按线名逐条给出；其余字段是 syscall 线的聚合视图，保留给
///          既有 CLI 消费方。
struct SemanticStats {
    std::uint64_t processed_syscall    = 0;  ///< 已转换的系统调用原始事件
    std::uint64_t raw_syscall_dropped  = 0;
    std::uint64_t raw_syscall_rejected = 0;
    std::uint64_t out_syscall_dropped  = 0;
    std::uint64_t out_syscall_rejected = 0;
    std::uint64_t path_unresolved = 0;  ///< 路径无法解析为绝对路径的文件事件数
    /// 各语义线的累计计数快照
    std::vector<SemanticLineStats> lines;
};

/// @brief 运行时引擎的累计计数，与 RuntimeEngineStats 的字段一一对应
struct PipelineEngineStats {
    std::uint64_t unsettled_events    = 0;
    std::uint64_t peak_cli_streams    = 0;
    std::uint64_t queue_rejected      = 0;
    std::uint64_t idle_waits          = 0;
    std::uint64_t syscall_dropped     = 0;
    /// 发起者已识别但归属未落定的事件数
    std::uint64_t origin_unattributed = 0;
};

/// @brief 内核线程注册表的统计快照
/// @note by_class 的 first 是 class 名（来自 kthread_class_name），仅作展示
///       标签，不是稳定枚举
struct KernelTaskStageStats {
    std::uint64_t entries             = 0;  ///< 当前存活条目
    std::uint64_t seeded              = 0;  ///< /proc 播种条数
    std::uint64_t births              = 0;
    std::uint64_t exits               = 0;
    std::uint64_t renames             = 0;
    std::uint64_t promoted_to_process = 0;
    std::uint64_t tombstone_rejected  = 0;
    std::uint64_t tombstone_depth     = 0;
    std::vector<std::pair<std::string, std::uint64_t>> by_class;
};

/// @brief CLI 订阅流的累计计数
struct CLIStreamStats {
    std::uint64_t active  = 0;  ///< 当前活跃流数
    std::uint64_t peak    = 0;  ///< 历史峰值
    std::uint64_t dropped = 0;  ///< 所有流累计的队列拒收，含已摘除的流
};

/// @brief 一次流水线统计快照；各段可能未接线
struct PipelineStats {
    std::vector<CollectorLineStats> collector;  ///< 空表示采集器未接线
    std::optional<SemanticStats> semantic;      ///< 空表示语义聚合未接线
    std::optional<PipelineEngineStats> engine;  ///< 空表示引擎未接线
    /// 空表示内核线程注册表未接线
    std::optional<KernelTaskStageStats> kernel_task;
    CLIStreamStats cli;
};

/**
 * @brief 流水线统计的查询接口
 * @note snapshot() 可从任意线程调用；返回值是各段计数器的非原子快照，
 *       跨段不保证同一时刻。
 */
class PipelineStatsService {
   public:
    virtual ~PipelineStatsService()        = default;
    virtual PipelineStats snapshot() const = 0;
};

}  // namespace hng

#endif  // HNG_PIPELINE_STATS_HPP_
