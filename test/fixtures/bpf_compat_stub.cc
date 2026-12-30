/**
 * @file bpf_compat_stub.cc
 * @brief 替换目标内核能力检查的链接实现，保留加载器的实际检测顺序和错误处理。
 */

#include "test/fixtures/bpf_compat_stub.hpp"

#include "agent/bpf_loader/src/compat/bpf_features.hpp"
#include "agent/bpf_loader/src/compat/btf_checks.hpp"

namespace hng::detail {

void check_target_btf(std::string_view line, KernelCapabilities& caps)
{
    if (test::btf_check) {
        test::btf_check(line, caps);
    }
}

void check_bpf_features(std::string_view line, KernelCapabilities& caps)
{
    if (test::feature_check) {
        test::feature_check(line, caps);
    }
}

}  // namespace hng::detail
