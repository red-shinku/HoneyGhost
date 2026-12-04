/**
 * @file semantic_component.hpp
 * @brief 语义聚合组件的公共句柄与构造选项。
 * @details 装配层经工厂构造并持有该句柄；语义工具与聚合仍在 src/。
 */

#ifndef HNG_SEMANTIC_COMPONENT_HPP_
#define HNG_SEMANTIC_COMPONENT_HPP_

#include <memory>
#include <vector>

#include "agent/semantic/include/semantic_line.hpp"
#include "agent/util/include/component.hpp"
#include "agent/util/include/pipeline_stats.hpp"

namespace hng {

/**
 * @brief 语义组件的构造选项。
 * @details 每条语义线由一个元素表示；线的所有权随选项移交组件。
 */
struct SemanticOptions {
    std::vector<std::unique_ptr<hng::SemanticLine>> lines;
};

/**
 * @brief 语义聚合组件。
 * @details 单线程按线轮转消费原始事件通道并写入各自的语义通道；组件不持
 *          线程。
 * @note 构造后即为 READY；run() 退出前排空所有线并关闭各线输出通道。
 * @see hng::Component, SemanticOptions, SemanticFactory
 */
class SemanticComponent final : public hng::Component {
   public:
    ~SemanticComponent() override;

    SemanticComponent(const SemanticComponent&)            = delete;
    SemanticComponent& operator=(const SemanticComponent&) = delete;
    SemanticComponent(SemanticComponent&&)                 = delete;
    SemanticComponent& operator=(SemanticComponent&&)      = delete;

    /// @brief 当前生命周期状态
    /// @see hng::Component::state
    hng::ComponentState state() const override;

    /// @brief 累计计数快照；可从任意线程调用
    hng::SemanticStats stats() const;

    /// @brief 组件线程入口
    /// @see hng::Component::run
    void run() override;

    /// @brief 停止组件
    /// @see hng::Component::stop
    void stop() override;

   private:
    struct Impl;

    explicit SemanticComponent(std::unique_ptr<Impl> impl);

    friend class SemanticFactory;

    std::unique_ptr<Impl> impl_;
};

}  // namespace hng

#endif  // HNG_SEMANTIC_COMPONENT_HPP_
