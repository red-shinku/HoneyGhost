/**
 * @file workqueue_probe_maps.hpp
 * @brief workqueue 骨架 map schema 的借用视图集合。
 * @details 视图不拥有 fd，只在 loader 存活期间有效。
 * @author red_shinku
 * @date 2026.12.05
 */
#ifndef HNG_BPF_LOADER_INCLUDE_WORKQUEUE_PROBE_MAPS_HPP_
#define HNG_BPF_LOADER_INCLUDE_WORKQUEUE_PROBE_MAPS_HPP_

#include "agent/bpf_loader/include/bpf_map.hpp"

#include <utility>

namespace hng {

class WorkqueueProbeLoader;

/**
 * @brief workqueue 骨架中采集与配置所需 map 的借用视图集合。
 * @details 由 WorkqueueProbeLoader::maps() 返回；视图只在 loader 存活期间
 *          有效，使用方须自行复制 fd 或在其生命周期内读取。
 */
class WorkqueueProbeMaps {
   public:
    /// @brief 工作项事件 ringbuf map
    BpfMapView events_ringbuf() const noexcept { return events_; }

    /// @brief ringbuf 预留失败计数 map
    BpfMapView reserve_failures_map() const noexcept { return reserve_; }

    /// @brief 角色过滤 HASH map
    BpfMapView role_filter_map() const noexcept { return role_filter_; }

    /// @brief 令牌分配器 epoch 配置 map
    BpfMapView corr_config_map() const noexcept { return corr_config_; }

    /// @brief workqueue 关联计数 map
    BpfMapView counters_map() const noexcept { return counters_; }

    /// @brief 队列名前缀白名单 LPM map
    BpfMapView name_watch_map() const noexcept { return name_watch_; }

    /// @brief 函数关注表 map
    BpfMapView func_watch_map() const noexcept { return func_watch_; }

    /// @brief 模块 text 页关注表 map
    BpfMapView page_watch_map() const noexcept { return page_watch_; }

   private:
    friend class WorkqueueProbeLoader;

    WorkqueueProbeMaps(BpfMapView events, BpfMapView reserve,
                       BpfMapView role_filter, BpfMapView corr_config,
                       BpfMapView counters, BpfMapView name_watch,
                       BpfMapView func_watch, BpfMapView page_watch) noexcept
        : events_(std::move(events)),
          reserve_(std::move(reserve)),
          role_filter_(std::move(role_filter)),
          corr_config_(std::move(corr_config)),
          counters_(std::move(counters)),
          name_watch_(std::move(name_watch)),
          func_watch_(std::move(func_watch)),
          page_watch_(std::move(page_watch))
    {
    }

    BpfMapView events_;
    BpfMapView reserve_;
    BpfMapView role_filter_;
    BpfMapView corr_config_;
    BpfMapView counters_;
    BpfMapView name_watch_;
    BpfMapView func_watch_;
    BpfMapView page_watch_;
};

}  // namespace hng

#endif  // HNG_BPF_LOADER_INCLUDE_WORKQUEUE_PROBE_MAPS_HPP_
