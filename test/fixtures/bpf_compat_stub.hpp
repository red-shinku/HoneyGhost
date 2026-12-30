/**
 * @file bpf_compat_stub.hpp
 * @brief 向加载器测试注入目标能力检查，未设置的检查不裁剪程序。
 */

#ifndef HNG_TEST_BPF_COMPAT_STUB_HPP_
#define HNG_TEST_BPF_COMPAT_STUB_HPP_

#include "agent/bpf_loader/src/compat/probe_plan.hpp"

#include <functional>
#include <string_view>

namespace hng::test {

using CapabilityCheck =
    std::function<void(std::string_view, detail::KernelCapabilities&)>;
inline CapabilityCheck btf_check;
inline CapabilityCheck feature_check;

}  // namespace hng::test

#endif  // HNG_TEST_BPF_COMPAT_STUB_HPP_
