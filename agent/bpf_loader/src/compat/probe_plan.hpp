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

/** @brief 单个已打开对象的候选 section 及其挂点可用性。检测失败不得填成缺失。 */
struct KernelCapabilities {
    std::map<std::string, bool> sections;
};

/** @brief 按 section 裁剪的结果；同一 section 下的程序共享决策，统计仍按程序计。
 */
struct ProbePlan {
    std::map<std::string, std::string> disabled;  ///< 禁用项及原因
    std::string error;                            ///< 非空时必须中止准备
    bool has_programs = false;

    /** @brief 对象是否应加载；为否时先检查 error，再判断整线禁用。 */
    bool enabled() const noexcept { return error.empty() && has_programs; }
};

/**
 * @brief 根据采集线的状态生产、消费和清理关系选择可独立运行的程序。
 * @param line 加载器的采集线名。
 * @param capabilities 对象中全部候选 section 的检测结果；不推断未编入的替代入口。
 */
ProbePlan make_probe_plan(std::string_view line,
                          const KernelCapabilities& capabilities);

}  // namespace hng::detail

#endif  // HNG_BPF_LOADER_COMPAT_PROBE_PLAN_HPP_
