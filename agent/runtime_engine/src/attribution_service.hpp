/**
 * @file attribution_service.hpp
 * @brief 事件时刻的只读归属快照
 * @author red-shinku
 * @date 2026.10.11
 */
#ifndef HNG_ATTRIBUTION_SERVICE_HPP_
#define HNG_ATTRIBUTION_SERVICE_HPP_

#include <cstdint>
#include <string>
#include <string_view>

#include "agent/event_data/include/process.hpp"
#include "agent/event_data/include/role.hpp"

class ProcessLookupService;
class RoleLookupService;
class ContextMaintainer;

/// @brief 一个进程在事件时刻的归属快照
struct AttributionSnapshot {
    std::uint32_t roleID = 0;  ///< 0 表示未落定
    hng::role_label_t roleLabel;  ///< 未落定时为空
    std::uint32_t contextID = 0;  ///< 0 表示未落定
    std::string exe;  ///< 镜像绝对路径；未知时为空
};

/// @brief 只读归属服务：给定进程返回事件时刻的归属快照
/// @details 非拥有三个查询服务；of() 不加锁、不改状态，可从任意线程调用。
///          查询服务为空（未接线）时对应字段留 0/空。
class AttributionService {
   public:
    /// @param process_lookup 进程镜像查询接口，非拥有；空表示未接线
    /// @param role_lookup 角色归属查询接口，非拥有；空表示未接线
    /// @param ctx_maintainer context 归属查询模块，非拥有；空表示未接线
    AttributionService(ProcessLookupService* process_lookup,
                       RoleLookupService* role_lookup,
                       ContextMaintainer* ctx_maintainer);

    /// @brief 取事件时刻的归属快照
    /// @param self 归属对象
    /// @param parent 自身的父进程；用于角色回退与镜像回退
    /// @param exe_hint 已知镜像（EXEC 事件传入载荷 image）；空表示未知
    /// @return 角色、context 与镜像快照；查询不到时对应字段为 0/空
    AttributionSnapshot of(const hng::Process& self, const hng::Process& parent,
                           std::string_view exe_hint) const;

   private:
    ProcessLookupService* process_lookup_;
    RoleLookupService* role_lookup_;
    ContextMaintainer* ctx_maintainer_;
};

#endif  // HNG_ATTRIBUTION_SERVICE_HPP_
