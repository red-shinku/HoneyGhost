/**
 * @file net_event.hpp
 * @brief 网络语义事件的输出结构定义。
 * @details 头部为手写通用 POD，载荷为 net_event.proto 生成的三条消息；
 *          两者组合为 net_semantic_data，即语义模块推向下游的事件元素。
 * @author red_shinku
 * @date 2026.12.07
 */
#ifndef HNG_EVENT_DATA_INCLUDE_NET_EVENT_HPP_
#define HNG_EVENT_DATA_INCLUDE_NET_EVENT_HPP_

#include "agent/event_data/include/event_head.hpp"
#include "net_event.pb.h"

#include <variant>

namespace hng {

/// @brief 套接字创建的语义载荷。
using net_socket_create_semantic_data = hng::net_socket_create_data;
/// @brief 内核发送与状态跃迁的语义载荷。
using net_kernel_send_semantic_data   = hng::net_kernel_send_data;
/// @brief 控制面变更的语义载荷。
using net_ctrl_change_semantic_data   = hng::net_ctrl_change_data;

/**
 * @brief 网络语义事件：手写头部 + proto 生成的载荷。
 * @details 三种 SUBTYPE 互斥，读取方须按 head.subtype 选择备选。
 */
struct net_semantic_data {
    hng::event_head head;
    std::variant<hng::net_socket_create_semantic_data,
                 hng::net_kernel_send_semantic_data,
                 hng::net_ctrl_change_semantic_data>
        data;
};

}  // namespace hng

#endif  // HNG_EVENT_DATA_INCLUDE_NET_EVENT_HPP_
