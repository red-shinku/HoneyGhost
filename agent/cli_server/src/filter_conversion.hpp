/**
 * @file filter_conversion.hpp
 * @brief 订阅请求到 RuntimeInfoFilter 的转换
 * @author red-shinku
 * @date 2026.11.13
 */

#ifndef HNG_CLI_FILTER_CONVERSION_HPP_
#define HNG_CLI_FILTER_CONVERSION_HPP_

#include <optional>
#include <string>

#include <proto/cli_service.pb.h>

#include "agent/event_data/include/runtime_info_filter.hpp"

namespace hng::cli {

/// @brief 把订阅请求的 -t / -i 与布尔表达式转成过滤器
/// @param request 订阅请求；未设置的维度表示该维度不限
/// @param error 调用开始时清空，失败时写入可读原因
/// @return 成功时为过滤器；表达式或枚举取值非法、超过上限时为 std::nullopt
/// @note roleID 与 roleLabel 同属主体角色维度，originRoleID 与
/// originRoleLabel 同属发起者角色维度，各自组内取并集
/// @note 上限：表达式节点 128 个、嵌套深度 16 层、单原子取值 4096 个
std::optional<RuntimeInfoFilter> ToRuntimeInfoFilter(
    const hng::clisv::ReceiveEventRequest& request, std::string& error);

}  // namespace hng::cli

#endif  // HNG_CLI_FILTER_CONVERSION_HPP_
