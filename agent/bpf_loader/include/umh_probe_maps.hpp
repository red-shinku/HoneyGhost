/**
 * @file umh_probe_maps.hpp
 * @brief umh 骨架 map schema 的借用视图集合。
 * @details 视图不拥有 fd，只在 loader 存活期间有效。
 * @author red_shinku
 * @date 2026.12.07
 */
#ifndef HNG_BPF_LOADER_INCLUDE_UMH_PROBE_MAPS_HPP_
#define HNG_BPF_LOADER_INCLUDE_UMH_PROBE_MAPS_HPP_

#include "agent/bpf_loader/include/bpf_map.hpp"

#include <utility>

namespace hng {

class UmhProbeLoader;

/**
 * @brief umh 骨架中采集与配置所需 map 的借用视图集合。
 * @details 由 UmhProbeLoader::maps() 返回；视图只在 loader 存活期间有效，
 *          使用方须自行复制 fd 或在其生命周期内读取。
 */
class UmhProbeMaps {
   public:
    /// @brief UMH 事件 ringbuf map
    BpfMapView events_ringbuf() const noexcept { return events_; }

    /// @brief ringbuf 预留失败计数 map
    BpfMapView reserve_failures_map() const noexcept { return reserve_; }

    /// @brief 角色过滤 HASH map
    BpfMapView role_filter_map() const noexcept { return role_filter_; }

    /// @brief 令牌分配器 epoch 配置 map
    BpfMapView corr_config_map() const noexcept { return corr_config_; }

    /// @brief UMH 关联计数 map
    BpfMapView counters_map() const noexcept { return counters_; }

    /// @brief subprocess_info 指针 → 请求表项 map
    BpfMapView requests_map() const noexcept { return requests_; }

    /// @brief child_pid → 出生表项 map
    BpfMapView children_map() const noexcept { return children_; }

    /// @brief path_hash → 软匹配表项 map
    BpfMapView soft_match_map() const noexcept { return soft_match_; }

   private:
    friend class UmhProbeLoader;

    UmhProbeMaps(BpfMapView events, BpfMapView reserve, BpfMapView role_filter,
                 BpfMapView corr_config, BpfMapView counters, BpfMapView requests,
                 BpfMapView children, BpfMapView soft_match) noexcept
        : events_(std::move(events)),
          reserve_(std::move(reserve)),
          role_filter_(std::move(role_filter)),
          corr_config_(std::move(corr_config)),
          counters_(std::move(counters)),
          requests_(std::move(requests)),
          children_(std::move(children)),
          soft_match_(std::move(soft_match))
    {
    }

    BpfMapView events_;
    BpfMapView reserve_;
    BpfMapView role_filter_;
    BpfMapView corr_config_;
    BpfMapView counters_;
    BpfMapView requests_;
    BpfMapView children_;
    BpfMapView soft_match_;
};

}  // namespace hng

#endif  // HNG_BPF_LOADER_INCLUDE_UMH_PROBE_MAPS_HPP_
