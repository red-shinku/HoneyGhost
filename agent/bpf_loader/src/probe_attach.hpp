/**
 * @file probe_attach.hpp
 * @brief 声明 BPF 对象的挂点检测、启用方案应用和探针挂载接口。
 */

#ifndef HNG_BPF_LOADER_PROBE_ATTACH_HPP_
#define HNG_BPF_LOADER_PROBE_ATTACH_HPP_

#include "agent/bpf_loader/src/compat/probe_plan.hpp"

#include <bpf/libbpf.h>

#include <filesystem>
#include <vector>

namespace hng::detail {

/**
 * @brief 采集已打开对象的 tracepoint 与 kprobe/kretprobe 挂点能力。
 * @note 显式空 kallsyms 路径关闭符号预检；只读取对象实际需要的检测源。
 * @throws std::exception 检测源不可用、格式错误或 section 无法识别。
 */
KernelCapabilities detect_capabilities(bpf_object* obj,
                                       const std::filesystem::path& tracefs_root,
                                       const std::filesystem::path& kallsyms);

/**
 * @brief 在 load 前关闭计划裁剪的程序，整线禁用时不操作对象。
 * @return 跳过的程序数，含同一 section 下的各个程序。
 * @throws std::exception 计划无效或关闭 autoload 失败，调用方须销毁对象。
 */
std::size_t apply_probe_plan(bpf_object* obj, const ProbePlan& plan);

/**
 * @brief 挂载全部 autoload 程序，成功的链接由调用方释放。
 * @return 挂载失败的程序数；调用方负责失败回滚。
 */
int attach_programs(bpf_object* obj, std::vector<bpf_link*>& links);

}  // namespace hng::detail

#endif  // HNG_BPF_LOADER_PROBE_ATTACH_HPP_
