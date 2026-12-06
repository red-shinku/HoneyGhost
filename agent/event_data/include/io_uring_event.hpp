/**
 * @file io_uring_event.hpp
 * @brief io_uring 语义事件的输出结构定义。
 * @details 头部为手写通用 POD，载荷为 io_uring_event.proto 生成的五条消息；
 *          两者组合为 io_uring_semantic_data，即语义模块推向下游的事件元素。
 * @author red_shinku
 * @date 2026.12.07
 */
#ifndef HNG_EVENT_DATA_INCLUDE_IO_URING_EVENT_HPP_
#define HNG_EVENT_DATA_INCLUDE_IO_URING_EVENT_HPP_

#include "agent/event_data/include/event_head.hpp"
#include "io_uring_event.pb.h"

#include <variant>

namespace hng {

/// @brief 环创建的语义载荷。
using io_uring_ring_create_semantic_data = hng::io_uring_ring_create_data;
/// @brief 资源注册的语义载荷。
using io_uring_register_semantic_data    = hng::io_uring_register_data;
/// @brief 请求提交的语义载荷。
using io_uring_submit_semantic_data      = hng::io_uring_submit_data;
/// @brief 异步执行开始的语义载荷。
using io_uring_async_start_semantic_data = hng::io_uring_async_start_data;
/// @brief 请求完成或失败的语义载荷。
using io_uring_complete_semantic_data    = hng::io_uring_complete_data;

/**
 * @brief io_uring 语义事件：手写头部 + proto 生成的载荷。
 * @details 五种 SUBTYPE 互斥，读取方须按 head.subtype 选择备选。
 */
struct io_uring_semantic_data {
    hng::event_head head;
    std::variant<hng::io_uring_ring_create_semantic_data,
                 hng::io_uring_register_semantic_data,
                 hng::io_uring_submit_semantic_data,
                 hng::io_uring_async_start_semantic_data,
                 hng::io_uring_complete_semantic_data>
        data;
};

}  // namespace hng

#endif  // HNG_EVENT_DATA_INCLUDE_IO_URING_EVENT_HPP_
