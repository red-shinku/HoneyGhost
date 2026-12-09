/**
 * @file correlation_epoch.cc
 * @brief 令牌分配器 epoch 的生成与写入。
 * @author red_shinku
 * @date 2026.12.05
 */
#include "agent/bpf_loader/include/correlation_epoch.hpp"

#include "agent/bpf_loader/include/bpf_map_writer.hpp"
#include "kernel/include/corr_allocator.h"

#include <linux/bpf.h>

#include <cstdint>
#include <random>
#include <system_error>

namespace hng {

std::uint64_t make_correlation_epoch()
{
    std::random_device device;
    const std::uint64_t value = static_cast<std::uint64_t>(device()) & 0xffULL;
    return value == 0 ? 1 : value;
}

void seed_correlation_epoch(BpfMapView config, std::uint64_t epoch)
{
    const BpfMapSpec expected{BPF_MAP_TYPE_ARRAY, sizeof(std::uint32_t),
                              sizeof(struct hng_corr_config), 1};
    auto writer             = BpfMapWriter::create(config, expected);
    const std::uint32_t key = 0;
    const hng_corr_config value{epoch & 0xffULL};
    const std::error_code error = writer->update(&key, &value);
    if (error) {
        throw std::system_error(error, "write hng_corr_config");
    }
}

}  // namespace hng
