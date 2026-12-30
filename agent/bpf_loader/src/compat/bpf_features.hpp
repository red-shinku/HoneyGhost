/**
 * @file bpf_features.hpp
 * @brief 声明探针所需的 BPF 指令、任务存储和辅助函数检测接口。
 */
#ifndef HNG_BPF_LOADER_COMPAT_BPF_FEATURES_HPP_
#define HNG_BPF_LOADER_COMPAT_BPF_FEATURES_HPP_

#include <string_view>

namespace hng::detail {

struct KernelCapabilities;

/**
 * @brief 仅探测候选程序的 BPF 能力，将确认不支持的程序及原因写回能力集。
 * @param line 采集线名。
 * @param caps 已完成挂点、BTF 和依赖裁剪的能力集；调用后需重新计算启用方案。
 * @note 仅创建临时 map 和加载最小程序，不挂载、不执行。任务存储类型由 BTF 预检。
 * @throws std::exception 探测失败且不能确认能力缺失。
 */
void check_bpf_features(std::string_view line, KernelCapabilities& caps);

}  // namespace hng::detail

#endif  // HNG_BPF_LOADER_COMPAT_BPF_FEATURES_HPP_
