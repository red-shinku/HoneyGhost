/**
 * @file btf_checks.hpp
 * @brief 声明基于目标内核 BTF 的探针依赖检查。
 */
#ifndef HNG_BPF_LOADER_COMPAT_BTF_CHECKS_HPP_
#define HNG_BPF_LOADER_COMPAT_BTF_CHECKS_HPP_

#include "agent/bpf_loader/src/compat/probe_plan.hpp"

struct btf;

namespace hng::detail {

/**
 * @brief 读取目标内核 BTF，仅关闭已确认依赖不匹配的候选项并记录原因。
 * @throws std::runtime_error 无法读取或解析 BTF 时抛出。
 */
void check_target_btf(std::string_view line, KernelCapabilities& caps);

/**
 * @brief 借用调用方提供的 BTF 执行相同检查，允许测试注入合成类型。
 * @see check_target_btf(std::string_view, KernelCapabilities&)
 */
void check_target_btf(std::string_view line, KernelCapabilities& caps,
                      const btf* target);

}  // namespace hng::detail

#endif  // HNG_BPF_LOADER_COMPAT_BTF_CHECKS_HPP_
