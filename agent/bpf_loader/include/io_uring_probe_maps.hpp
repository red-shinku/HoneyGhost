/**
 * @file io_uring_probe_maps.hpp
 * @brief io_uring 骨架 map schema 的借用视图集合。
 * @details 视图不拥有 fd，只在 loader 存活期间有效。
 * @author red_shinku
 * @date 2026.12.07
 */
#ifndef HNG_BPF_LOADER_INCLUDE_IO_URING_PROBE_MAPS_HPP_
#define HNG_BPF_LOADER_INCLUDE_IO_URING_PROBE_MAPS_HPP_

#include "agent/bpf_loader/include/bpf_map.hpp"

#include <utility>

namespace hng {

class IoUringProbeLoader;

/**
 * @brief io_uring 骨架中采集与配置所需 map 的借用视图集合。
 * @details 由 IoUringProbeLoader::maps() 返回；视图只在 loader 存活期间
 *          有效，使用方须自行复制 fd 或在其生命周期内读取。
 */
class IoUringProbeMaps {
   public:
    /// @brief 请求事件 ringbuf map
    BpfMapView events_ringbuf() const noexcept { return events_; }

    /// @brief ringbuf 预留失败计数 map
    BpfMapView reserve_failures_map() const noexcept { return reserve_; }

    /// @brief 角色过滤 HASH map
    BpfMapView role_filter_map() const noexcept { return role_filter_; }

    /// @brief 令牌分配器 epoch 配置 map
    BpfMapView corr_config_map() const noexcept { return corr_config_; }

    /// @brief io_uring 关联计数 map
    BpfMapView counters_map() const noexcept { return counters_; }

    /// @brief ctx → 关注标记 map
    BpfMapView watch_map() const noexcept { return watch_; }

    /// @brief ctx → ring 表项 map
    BpfMapView rings_map() const noexcept { return rings_; }

    /// @brief req → 请求表项 map
    BpfMapView reqs_map() const noexcept { return reqs_; }

   private:
    friend class IoUringProbeLoader;

    IoUringProbeMaps(BpfMapView events, BpfMapView reserve,
                     BpfMapView role_filter, BpfMapView corr_config,
                     BpfMapView counters, BpfMapView watch, BpfMapView rings,
                     BpfMapView reqs) noexcept
        : events_(std::move(events)),
          reserve_(std::move(reserve)),
          role_filter_(std::move(role_filter)),
          corr_config_(std::move(corr_config)),
          counters_(std::move(counters)),
          watch_(std::move(watch)),
          rings_(std::move(rings)),
          reqs_(std::move(reqs))
    {
    }

    BpfMapView events_;
    BpfMapView reserve_;
    BpfMapView role_filter_;
    BpfMapView corr_config_;
    BpfMapView counters_;
    BpfMapView watch_;
    BpfMapView rings_;
    BpfMapView reqs_;
};

}  // namespace hng

#endif  // HNG_BPF_LOADER_INCLUDE_IO_URING_PROBE_MAPS_HPP_
