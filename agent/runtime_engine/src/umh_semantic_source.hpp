/**
 * @file umh_semantic_source.hpp
 * @brief 用户态辅助程序语义源：语义通道读端 + 分派组装流水线。
 * @author red_shinku
 * @date 2026.12.07
 */
#ifndef HNG_RUNTIME_ENGINE_UMH_SEMANTIC_SOURCE_HPP_
#define HNG_RUNTIME_ENGINE_UMH_SEMANTIC_SOURCE_HPP_

#include <cstddef>
#include <cstdint>

#include "agent/runtime_engine/src/runtime_pipeline.hpp"
#include "agent/runtime_engine/src/semantic_source.hpp"

namespace hng {

template <class T>
class EventChannelReader;

struct umh_semantic_data;

/**
 * @brief 用户态辅助程序语义源。
 * @details 持有语义通道读端与流水线；take_round() 从通道取事件并组装草稿。
 * @note 通道与服务须比本对象活得更久；只允许引擎线程调用 take_round()。
 */
class UmhSemanticSource final : public hng::SemanticSource {
   public:
    UmhSemanticSource(hng::EventChannelReader<hng::umh_semantic_data>* input,
                      ContextMaintainer* ctx_maintainer,
                      ProcessJoinService* process_join,
                      ProcessUpdateService* process_update,
                      ProcessLookupService* process_lookup,
                      RoleJoinService* role_join, RoleLookupService* role_lookup,
                      hng::KernelTaskRegistrar* kernel_tasks    = nullptr,
                      hng::KernelTaskLookup* kernel_task_lookup = nullptr);

    const char* name() const noexcept override;
    int epoll_fd() const noexcept override;
    std::size_t take_round(RuntimeDraft* out, std::size_t capacity) override;

    /// @inheritdoc SemanticSource::dropped
    std::uint64_t dropped() const noexcept override;

   private:
    hng::EventChannelReader<hng::umh_semantic_data>* input_;
    RuntimePipeline pipeline_;
};

}  // namespace hng

#endif  // HNG_RUNTIME_ENGINE_UMH_SEMANTIC_SOURCE_HPP_
