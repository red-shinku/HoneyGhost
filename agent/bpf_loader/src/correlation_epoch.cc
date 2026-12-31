/**
 * @file correlation_epoch.cc
 * @brief 生成共享 epoch 并写入各 BPF 对象的令牌分配器配置。
 * @author red_shinku
 * @date 2026.12.05
 */
#include "agent/bpf_loader/include/correlation_epoch.hpp"

#include "agent/bpf_loader/include/bpf_map_writer.hpp"
#include "kernel/include/corr_allocator.h"
#include "kernel/src/corr_sequence.h"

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
    std::random_device device;
    std::uniform_int_distribution<std::uint64_t> random;
    const hng_corr_config value{hng_corr_seeded_config(epoch, random(device))};
    const std::error_code error = writer->update(&key, &value);
    if (error) {
        throw std::system_error(error, "write hng_corr_config");
    }
}

}  // namespace hng
