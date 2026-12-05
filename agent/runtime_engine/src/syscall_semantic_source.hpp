/**
 * @file syscall_semantic_source.hpp
 * @brief 系统调用语义源：语义通道读端 + 分派组装流水线。
 */

#ifndef HNG_RUNTIME_ENGINE_SYSCALL_SEMANTIC_SOURCE_HPP_
#define HNG_RUNTIME_ENGINE_SYSCALL_SEMANTIC_SOURCE_HPP_

#include <cstddef>
#include <cstdint>

#include "agent/runtime_engine/src/semantic_source.hpp"
#include "agent/runtime_engine/src/runtime_pipeline.hpp"

namespace hng {

template <class T>
class EventChannelReader;

struct syscall_semantic_data;

/**
 * @brief 系统调用语义源。
 * @details 持有语义通道读端与流水线；take_round() 从通道取事件并组装草稿。
 * @note 通道与服务须比本对象活得更久；只允许引擎线程调用 take_round()。
 */
class SyscallSemanticSource final : public hng::SemanticSource {
   public:
    /**
     * @brief 绑定语义通道读端与控制平面服务。
     * @param input 系统调用语义通道读端；未接线传 nullptr
     * @param ctx_maintainer 上下文维护模块，非拥有
     * @param process_join 控制平面进程注册接口，非拥有
     * @param process_update 控制平面进程镜像更新接口，非拥有
     * @param process_lookup 控制平面进程查询接口，非拥有；空表示未接线
     * @param role_join 控制平面角色归属接口，非拥有
     * @param role_lookup 控制平面角色查询接口，非拥有
     * @param kernel_tasks 内核线程注册表写入口，非拥有；空表示未接线
     * @param kernel_task_lookup 内核线程注册表读入口，非拥有；空表示未接线
     */
    SyscallSemanticSource(
        hng::EventChannelReader<hng::syscall_semantic_data>* input,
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
    hng::EventChannelReader<hng::syscall_semantic_data>* input_;
    RuntimePipeline pipeline_;
};

}  // namespace hng

#endif  // HNG_RUNTIME_ENGINE_SYSCALL_SEMANTIC_SOURCE_HPP_
