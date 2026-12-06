/**
 * @file net_probe_maps.hpp
 * @brief net 骨架 map schema 的借用视图集合。
 * @details 视图不拥有 fd，只在 loader 存活期间有效。
 * @author red_shinku
 * @date 2026.12.07
 */
#ifndef HNG_BPF_LOADER_INCLUDE_NET_PROBE_MAPS_HPP_
#define HNG_BPF_LOADER_INCLUDE_NET_PROBE_MAPS_HPP_

#include "agent/bpf_loader/include/bpf_map.hpp"

#include <utility>

namespace hng {

class NetProbeLoader;

/**
 * @brief net 骨架中采集与配置所需 map 的借用视图集合。
 * @details 由 NetProbeLoader::maps() 返回；视图只在 loader 存活期间
 *          有效，使用方须自行复制 fd 或在其生命周期内读取。
 */
class NetProbeMaps {
   public:
    /// @brief 网络事件 ringbuf map
    BpfMapView events_ringbuf() const noexcept { return events_; }

    /// @brief ringbuf 预留失败计数 map
    BpfMapView reserve_failures_map() const noexcept { return reserve_; }

    /// @brief 角色过滤 HASH map
    BpfMapView role_filter_map() const noexcept { return role_filter_; }

    /// @brief 令牌分配器 epoch 配置 map
    BpfMapView corr_config_map() const noexcept { return corr_config_; }

    /// @brief 网络关联计数 map
    BpfMapView counters_map() const noexcept { return counters_; }

    /// @brief skc_cookie / sk 指针 → 套接字表项 map
    BpfMapView sockets_map() const noexcept { return sockets_; }

    /// @brief sock_create_kern 的 enter/return 暂存 map
    BpfMapView create_map() const noexcept { return create_; }

   private:
    friend class NetProbeLoader;

    NetProbeMaps(BpfMapView events, BpfMapView reserve, BpfMapView role_filter,
                 BpfMapView corr_config, BpfMapView counters, BpfMapView sockets,
                 BpfMapView create) noexcept
        : events_(std::move(events)),
          reserve_(std::move(reserve)),
          role_filter_(std::move(role_filter)),
          corr_config_(std::move(corr_config)),
          counters_(std::move(counters)),
          sockets_(std::move(sockets)),
          create_(std::move(create))
    {
    }

    BpfMapView events_;
    BpfMapView reserve_;
    BpfMapView role_filter_;
    BpfMapView corr_config_;
    BpfMapView counters_;
    BpfMapView sockets_;
    BpfMapView create_;
};

}  // namespace hng

#endif  // HNG_BPF_LOADER_INCLUDE_NET_PROBE_MAPS_HPP_
