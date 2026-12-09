/**
 * @file kthread_probe_maps.hpp
 * @brief kthread 骨架 map schema 的借用视图集合。
 * @details 视图不拥有 fd，只在 loader 存活期间有效。
 * @author red-shinku
 * @date 2026.12.04
 */

#ifndef HNG_BPF_LOADER_INCLUDE_KTHREAD_PROBE_MAPS_HPP_
#define HNG_BPF_LOADER_INCLUDE_KTHREAD_PROBE_MAPS_HPP_

#include "agent/bpf_loader/include/bpf_map.hpp"

#include <utility>

namespace hng {

class KthreadProbeLoader;

/**
 * @brief kthread 骨架中采集所需 map 的借用视图集合。
 * @details 由 KthreadProbeLoader::maps() 返回；视图只在 loader 存活期间
 *          有效，使用方须自行复制 fd 或在其生命周期内读取。
 */
class KthreadProbeMaps {
   public:
    /// @brief 内核线程事件 ringbuf map
    BpfMapView events_ringbuf() const noexcept { return events_; }

    /// @brief ringbuf 预留失败计数 map
    BpfMapView reserve_failures_map() const noexcept { return reserve_; }

    /// @brief 令牌分配器 epoch 配置 map
    BpfMapView corr_config_map() const noexcept { return corr_config_; }

   private:
    friend class KthreadProbeLoader;

    KthreadProbeMaps(BpfMapView events, BpfMapView reserve,
                     BpfMapView corr_config) noexcept
        : events_(std::move(events)),
          reserve_(std::move(reserve)),
          corr_config_(std::move(corr_config))
    {
    }

    BpfMapView events_;
    BpfMapView reserve_;
    BpfMapView corr_config_;
};

}  // namespace hng

#endif  // HNG_BPF_LOADER_INCLUDE_KTHREAD_PROBE_MAPS_HPP_
