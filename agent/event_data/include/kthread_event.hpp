/**
 * @file kthread_event.hpp
 * @brief 内核线程语义事件的输出结构定义。
 * @details 头部（hng::event_head）为手写通用 POD 结构，记录进程身份、事件来源
 *          与关联块；载荷为 cli_service.proto 生成的三条消息，两者组合为
 *          kthread_semantic_data，即语义化模块推向下游的事件元素类型。
 * @note 载荷与内核侧原始结构（kernel/uapi/events/kthread_event.h）内容相似但不
 *       复用，不组合任何 eBPF 侧数据结构。
 * @author red_shinku
 * @date 2026.12.04
 */
#ifndef HNG_EVENT_DATA_INCLUDE_KTHREAD_EVENT_HPP_
#define HNG_EVENT_DATA_INCLUDE_KTHREAD_EVENT_HPP_

#include "agent/event_data/include/event_head.hpp"
#include "kthread_event.pb.h"

#include <variant>

namespace hng {

/// @brief 内核线程诞生事件的语义载荷。
using kthread_birth_semantic_data  = hng::kthread_birth_data;
/// @brief 内核线程退出事件的语义载荷。
using kthread_exit_semantic_data   = hng::kthread_exit_data;
/// @brief 内核线程改名事件的语义载荷；改名后的新 comm 在事件头。
using kthread_rename_semantic_data = hng::kthread_rename_data;

/**
 * @brief 内核线程语义事件：手写头部 + proto 生成的载荷。
 * @details 三种 SUBTYPE 互斥，variant 的备选按 BIRTH / EXIT / RENAME 排列；
 *          读取方须按 head.subtype 选择备选，不得用 variant 下标推导事件类别。
 * @note 载荷按值持有，新增备选会增大每条事件的拷贝成本。
 * @see hng::event_head
 */
struct kthread_semantic_data {
    hng::event_head head;

    std::variant<hng::kthread_birth_semantic_data,
                 hng::kthread_exit_semantic_data,
                 hng::kthread_rename_semantic_data>
        data;
};

}  // namespace hng

#endif  // HNG_EVENT_DATA_INCLUDE_KTHREAD_EVENT_HPP_
