/**
 * @file workqueue_event.hpp
 * @brief workqueue 语义事件的输出结构定义。
 * @details 头部为手写通用 POD，载荷为 workqueue_event.proto 生成的三条消息；
 *          两者组合为 workqueue_semantic_data，即语义模块推向下游的事件元素。
 */
#ifndef HNG_EVENT_DATA_INCLUDE_WORKQUEUE_EVENT_HPP_
#define HNG_EVENT_DATA_INCLUDE_WORKQUEUE_EVENT_HPP_

#include "agent/event_data/include/event_head.hpp"
#include "workqueue_event.pb.h"

#include <variant>

namespace hng {

/// @brief 工作项入队的语义载荷。
using workqueue_enqueue_semantic_data    = hng::workqueue_enqueue_data;
/// @brief 工作项开始执行的语义载荷。
using workqueue_exec_start_semantic_data = hng::workqueue_exec_start_data;
/// @brief 工作项执行结束的语义载荷。
using workqueue_exec_end_semantic_data   = hng::workqueue_exec_end_data;

/**
 * @brief workqueue 语义事件：手写头部 + proto 生成的载荷。
 * @details 三种 SUBTYPE 互斥，读取方须按 head.subtype 选择备选。
 */
struct workqueue_semantic_data {
    hng::event_head head;
    std::variant<hng::workqueue_enqueue_semantic_data,
                 hng::workqueue_exec_start_semantic_data,
                 hng::workqueue_exec_end_semantic_data>
        data;
};

}  // namespace hng

#endif  // HNG_EVENT_DATA_INCLUDE_WORKQUEUE_EVENT_HPP_
