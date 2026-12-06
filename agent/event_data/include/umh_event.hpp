/**
 * @file umh_event.hpp
 * @brief 用户态辅助程序语义事件的输出结构定义。
 * @details 头部为手写通用 POD，载荷为 umh_event.proto 生成的两条消息；
 *          两者组合为 umh_semantic_data，即语义模块推向下游的事件元素。
 * @author red_shinku
 * @date 2026.12.07
 */
#ifndef HNG_EVENT_DATA_INCLUDE_UMH_EVENT_HPP_
#define HNG_EVENT_DATA_INCLUDE_UMH_EVENT_HPP_

#include "agent/event_data/include/event_head.hpp"
#include "umh_event.pb.h"

#include <variant>

namespace hng {

/// @brief 请求用户态辅助程序的语义载荷。
using umh_request_semantic_data = hng::umh_request_data;
/// @brief 辅助程序落地的语义载荷。
using umh_exec_semantic_data    = hng::umh_exec_data;

/**
 * @brief UMH 语义事件：手写头部 + proto 生成的载荷。
 * @details 两种 SUBTYPE 互斥，读取方须按 head.subtype 选择备选。
 */
struct umh_semantic_data {
    hng::event_head head;
    std::variant<hng::umh_request_semantic_data, hng::umh_exec_semantic_data>
        data;
};

}  // namespace hng

#endif  // HNG_EVENT_DATA_INCLUDE_UMH_EVENT_HPP_
