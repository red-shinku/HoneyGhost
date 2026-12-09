/**
 * @file semantic_factory.hpp
 * @brief 语义组件的唯一构造入口。
 */

#ifndef HNG_SEMANTIC_FACTORY_HPP_
#define HNG_SEMANTIC_FACTORY_HPP_

#include <memory>

#include "agent/semantic/include/semantic_component.hpp"

namespace hng {

/**
 * @brief 语义组件工厂。
 * @details create() 至多允许一个经本方法创建的存活实例；组件析构后名额归还。
 */
class SemanticFactory {
   public:
    /**
     * @brief 构造语义组件。
     * @param options 各语义线的所有权；空列表表示未接线的聚合器
     * @return 状态为 READY 的组件
     * @throws std::logic_error 已有经本方法创建的实例存活
     * @throws std::system_error 事件循环 fd 创建失败
     */
    static std::unique_ptr<SemanticComponent> create(
        SemanticOptions options = {});

    /**
     * @brief 以单条系统调用线构造语义组件。
     * @param raw_syscall 系统调用原始事件通道读端；未接线传 nullptr
     * @param out_syscall 系统调用语义事件通道写端；未接线传 nullptr
     * @return 状态为 READY 的组件
     * @note 两端须同时为空或同时非空；通道须比组件活得更久。
     * @see create(SemanticOptions)
     */
    static std::unique_ptr<SemanticComponent> create(
        hng::EventChannelReader<::syscall_event>* raw_syscall,
        hng::EventChannelWriter<hng::syscall_semantic_data>* out_syscall);

    SemanticFactory() = delete;
};

}  // namespace hng

#endif  // HNG_SEMANTIC_FACTORY_HPP_
