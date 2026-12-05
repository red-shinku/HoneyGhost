/**
 * @file correlation_epoch.hpp
 * @brief 向各 BPF 对象的令牌分配器写入 epoch（本次 agent 运行期随机数）。
 * @author red_shinku
 * @date 2026.12.05
 */
#ifndef HNG_BPF_LOADER_INCLUDE_CORRELATION_EPOCH_HPP_
#define HNG_BPF_LOADER_INCLUDE_CORRELATION_EPOCH_HPP_

#include "agent/bpf_loader/include/bpf_map.hpp"

#include <cstdint>

namespace hng {

/**
 * @brief 生成一个 8 bit 随机 epoch。
 * @return 1..255 之间的值；0 只在随机失败时才可能出现。
 * @note 每次 agent 启动只调用一次，并广播到所有使用分配器的对象。
 */
std::uint64_t make_correlation_epoch();

/**
 * @brief 把 epoch 写入一个对象的分配器配置 map。
 * @param config 由 loader maps() 提供的 corr_config 视图。
 * @param epoch epoch 值；只取低 8 位。
 * @throws std::system_error fd 复制失败、map ABI 不符或写入失败。
 * @note 必须在探针 attach 前调用；map key 恒 0。
 */
void seed_correlation_epoch(BpfMapView config, std::uint64_t epoch);

}  // namespace hng

#endif  // HNG_BPF_LOADER_INCLUDE_CORRELATION_EPOCH_HPP_
