/**
 * @file kthread_semantic_source.hpp
 * @brief 内核线程语义源：语义通道读端 + 分派组装流水线。
 * @author red_shinku
 * @date 2026.12.04
 */

#ifndef HNG_RUNTIME_ENGINE_KTHREAD_SEMANTIC_SOURCE_HPP_
#define HNG_RUNTIME_ENGINE_KTHREAD_SEMANTIC_SOURCE_HPP_

#include <cstddef>
#include <cstdint>

#include "agent/runtime_engine/src/runtime_pipeline.hpp"
#include "agent/runtime_engine/src/semantic_source.hpp"

namespace hng {

template <class T>
class EventChannelReader;

struct kthread_semantic_data;

/**
 * @brief 内核线程语义源。
 * @details 持有语义通道读端与流水线；take_round() 从通道取事件并组装草稿，
 *          顺带把诞生 / 退出 / 改名写进内核线程注册表。
 * @note 通道与服务须比本对象活得更久；只允许引擎线程调用 take_round()。
 */
class KthreadSemanticSource final : public hng::SemanticSource {
   public:
    /**
     * @brief 绑定语义通道读端与控制平面服务。
     * @param input 内核线程语义通道读端；未接线传 nullptr
     * @param ctx_maintainer 上下文维护模块，非拥有
     * @param process_join 控制平面进程注册接口，非拥有
     * @param process_update 控制平面进程镜像更新接口，非拥有
     * @param process_lookup 控制平面进程查询接口，非拥有；空表示未接线
     * @param role_join 控制平面角色归属接口，非拥有
     * @param role_lookup 控制平面角色查询接口，非拥有
     * @param kernel_tasks 内核线程注册表写入口，非拥有；空表示未接线
     * @param kernel_task_lookup 内核线程注册表读入口，非拥有；空表示未接线
     */
    KthreadSemanticSource(
        hng::EventChannelReader<hng::kthread_semantic_data>* input,
        ContextMaintainer* ctx_maintainer, ProcessJoinService* process_join,
        ProcessUpdateService* process_update,
        ProcessLookupService* process_lookup, RoleJoinService* role_join,
        RoleLookupService* role_lookup,
        hng::KernelTaskRegistrar* kernel_tasks    = nullptr,
        hng::KernelTaskLookup* kernel_task_lookup = nullptr);

    const char* name() const noexcept override;
    int epoll_fd() const noexcept override;
    std::size_t take_round(RuntimeDraft* out, std::size_t capacity) override;

    /// @inheritdoc SemanticSource::dropped
    std::uint64_t dropped() const noexcept override;

   private:
    hng::EventChannelReader<hng::kthread_semantic_data>* input_;
    RuntimePipeline pipeline_;
};

}  // namespace hng

#endif  // HNG_RUNTIME_ENGINE_KTHREAD_SEMANTIC_SOURCE_HPP_
