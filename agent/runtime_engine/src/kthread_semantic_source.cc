/**
 * @file kthread_semantic_source.cc
 * @brief 内核线程语义源实现。
 * @author red_shinku
 * @date 2026.12.04
 */

#include "agent/runtime_engine/src/kthread_semantic_source.hpp"

#include <utility>

#include "agent/util/include/event_channel.hpp"

namespace hng {

KthreadSemanticSource::KthreadSemanticSource(
    hng::EventChannelReader<hng::kthread_semantic_data>* input,
    ContextMaintainer* ctx_maintainer, ProcessJoinService* process_join,
    ProcessUpdateService* process_update, ProcessLookupService* process_lookup,
    RoleJoinService* role_join, RoleLookupService* role_lookup,
    hng::KernelTaskRegistrar* kernel_tasks,
    hng::KernelTaskLookup* kernel_task_lookup)
    : input_(input),
      pipeline_(ctx_maintainer, process_join, process_update, process_lookup,
                role_join, role_lookup, kernel_tasks, kernel_task_lookup)
{
}

const char* KthreadSemanticSource::name() const noexcept { return "kthread"; }

int KthreadSemanticSource::epoll_fd() const noexcept
{
    return input_ == nullptr ? -1 : input_->fd();
}

std::size_t KthreadSemanticSource::take_round(RuntimeDraft* out,
                                              std::size_t capacity)
{
    if (input_ == nullptr || out == nullptr || capacity == 0) {
        return 0;
    }
    std::size_t taken = 0;
    while (taken < capacity) {
        hng::kthread_semantic_data src;
        if (!input_->try_pop(src)) {
            break;
        }
        taken +=
            pipeline_.take_round(std::move(src), out + taken, capacity - taken);
    }
    return taken;
}

std::uint64_t KthreadSemanticSource::dropped() const noexcept
{
    return input_ == nullptr ? 0 : input_->dropped() + input_->rejected();
}

std::unique_ptr<hng::SemanticSource> make_kthread_semantic_source(
    hng::EventChannelReader<hng::kthread_semantic_data>* input,
    ContextMaintainer* ctx_maintainer, ProcessJoinService* process_join,
    ProcessUpdateService* process_update, ProcessLookupService* process_lookup,
    RoleJoinService* role_join, RoleLookupService* role_lookup,
    hng::KernelTaskRegistrar* kernel_tasks,
    hng::KernelTaskLookup* kernel_task_lookup)
{
    return std::make_unique<KthreadSemanticSource>(
        input, ctx_maintainer, process_join, process_update, process_lookup,
        role_join, role_lookup, kernel_tasks, kernel_task_lookup);
}

}  // namespace hng
