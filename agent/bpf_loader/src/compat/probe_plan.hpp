/**
 * @file probe_plan.hpp
 * @brief 定义内核挂点能力和探针启用方案，声明按采集线生成方案的接口。
 */

#ifndef HNG_BPF_LOADER_COMPAT_PROBE_PLAN_HPP_
#define HNG_BPF_LOADER_COMPAT_PROBE_PLAN_HPP_

#include <map>
#include <string>
#include <string_view>

namespace hng::detail {

/**
 * @brief 单个对象的候选 section 及其可用性。
 * @note 各轮检查只处理仍可用的程序；确认缺失时记录原因，检测失败须抛出异常。
 */
struct KernelCapabilities {
    std::map<std::string, bool> sections;
    std::map<std::string, std::string> reasons;  ///< section 对应的首个禁用原因
    std::string workqueue_no_stack_reason;       ///< 非空表示明确缺少任务栈依赖
    bool workqueue_name_available = true;        ///< 是否存在可安全读取的队列名
};

/** @brief 按 section 裁剪的结果；同一 section 下的程序共享决策，统计仍按程序计。
 */
struct ProbePlan {
    std::map<std::string, std::string> disabled;  ///< 禁用项及原因
    std::string error;                            ///< 非空时必须中止准备
    bool has_programs = false;
    std::string workqueue_no_stack_reason;  ///< 非空时关闭栈操作及其 map
    bool workqueue_name_available = true;   ///< 是否存在可安全读取的队列名

    /** @brief 对象是否应加载；为否时先检查 error，再判断整线禁用。 */
    bool enabled() const noexcept { return error.empty() && has_programs; }
};

/**
 * @brief 根据采集线的状态生产、消费和清理关系选择可独立运行的程序。
 * @param line 加载器的采集线名。
 * @param capabilities 对象中全部候选 section 的检测结果；不推断未编入的替代入口。
 * @param select_alternatives 为否时保留依赖满足的替代入口，供后续 ABI 检查。
 */
ProbePlan make_probe_plan(std::string_view line,
                          const KernelCapabilities& capabilities,
                          bool select_alternatives = true);

}  // namespace hng::detail

#endif  // HNG_BPF_LOADER_COMPAT_PROBE_PLAN_HPP_
