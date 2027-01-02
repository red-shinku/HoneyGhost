/**
 * @file workqueue_probe_loader.cc
 * @brief workqueue 采集骨架加载器的实现。
 * @author red_shinku
 * @date 2026.12.05
 */
#include "agent/bpf_loader/include/workqueue_probe_loader.hpp"

#include "agent/bpf_loader/include/bpf_loader_factory.hpp"
#include "agent/bpf_loader/src/compat/probe_plan.hpp"
#include "agent/bpf_loader/src/skeleton_program_loader.hpp"
#include "agent/util/include/log.hpp"
#include "kernel/uapi/events/workqueue_event.h"
#include "kernel/uapi/maps/corr_config.h"
#include "kernel/uapi/maps/role_filter_types.h"
#include "kernel/uapi/maps/workqueue_map_sizes.h"
#include "kernel/workqueue.skel.h"

#include <linux/bpf.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace hng {

namespace {

void* open_skeleton() { return ::workqueue_collector__open(); }

int load_skeleton(void* skeleton)
{
    return ::workqueue_collector__load(
        static_cast<::workqueue_collector*>(skeleton));
}

void destroy_skeleton(void* skeleton)
{
    ::workqueue_collector__destroy(static_cast<::workqueue_collector*>(skeleton));
}

::bpf_object* object_skeleton(void* skeleton)
{
    return static_cast<::workqueue_collector*>(skeleton)->obj;
}

}  // namespace

struct WorkqueueProbeLoader::Impl {
    explicit Impl(BpfLoaderPaths paths)
    {
        detail::SkeletonProgramOps ops;
        ops.line          = "workqueue";
        ops.open          = &open_skeleton;
        ops.load          = &load_skeleton;
        ops.destroy       = &destroy_skeleton;
        ops.object        = &object_skeleton;
        ops.prepare = [this](void* skeleton, const detail::ProbePlan& plan) {
            configure(static_cast<::workqueue_collector*>(skeleton), plan);
        };
        ops.validate_maps = [this](::bpf_object* object) {
            return validate_maps(object);
        };
        loader = std::make_unique<detail::SkeletonProgramLoader>(
            std::move(ops), std::move(paths.tracefs_root),
            std::move(paths.kallsyms));
    }

    void configure(::workqueue_collector* skeleton, const detail::ProbePlan& plan)
    {
        if (!skeleton->rodata || !skeleton->maps.hng_corr_task_stack) {
            throw std::runtime_error(
                "incomplete workqueue skeleton configuration");
        }
        stack_enabled = plan.workqueue_no_stack_reason.empty();
        skeleton->rodata->hng_wq_stack_enabled = stack_enabled ? 1 : 0;
        skeleton->rodata->hng_wq_name_enabled =
            plan.workqueue_name_available ? 1 : 0;
        if (!stack_enabled) {
            const int rc = ::bpf_map__set_autocreate(
                skeleton->maps.hng_corr_task_stack, false);
            if (rc != 0) {
                throw std::system_error(-rc, std::generic_category(),
                                        "cannot disable workqueue stack map");
            }
            HNG_LOG_WARN("workqueue task-stack propagation disabled: {}",
                         plan.workqueue_no_stack_reason);
        }
        if (!plan.workqueue_name_available) {
            HNG_LOG_WARN(
                "workqueue queue-name admission disabled: no safe BTF name "
                "layout");
        }
    }

    bool validate_maps(::bpf_object* object)
    {
        const BpfMapSpec counter_spec{BPF_MAP_TYPE_PERCPU_ARRAY,
                                      sizeof(std::uint32_t),
                                      sizeof(std::uint64_t), 1};
        const BpfMapSpec workqueue_counter_spec{BPF_MAP_TYPE_PERCPU_ARRAY,
                                                sizeof(std::uint32_t),
                                                sizeof(std::uint64_t), 16};
        const BpfMapSpec role_filter_spec{
            BPF_MAP_TYPE_HASH, sizeof(hng_role_filter_key), sizeof(std::uint32_t),
            HNG_ROLE_FILTER_MAX_ENTRIES};
        const BpfMapSpec corr_config_spec{BPF_MAP_TYPE_ARRAY,
                                          sizeof(std::uint32_t),
                                          sizeof(struct hng_corr_config), 1};
        const BpfMapSpec corr_seq_spec{BPF_MAP_TYPE_PERCPU_ARRAY,
                                       sizeof(std::uint32_t),
                                       sizeof(std::uint64_t), 1};
        const BpfMapSpec name_watch_spec{BPF_MAP_TYPE_LPM_TRIE, 36,
                                         sizeof(std::uint32_t), 256};
        const BpfMapSpec func_watch_spec{BPF_MAP_TYPE_HASH, sizeof(std::uint64_t),
                                         sizeof(std::uint32_t), 8192};
        const BpfMapSpec page_watch_spec{BPF_MAP_TYPE_HASH, sizeof(std::uint32_t),
                                         sizeof(std::uint32_t), 8192};
        const BpfMapSpec pending_spec{BPF_MAP_TYPE_HASH, sizeof(std::uint64_t),
                                      112, 8192};
        const BpfMapSpec timer_spec{BPF_MAP_TYPE_HASH, sizeof(std::uint64_t), 56,
                                    4096};
        const BpfMapSpec running_spec{BPF_MAP_TYPE_HASH, sizeof(std::uint32_t),
                                      112, 1024};

        BpfMapView events = detail::skeleton_map_view(object, "workqueue_events");
        if (events.spec().type != BPF_MAP_TYPE_RINGBUF) {
            throw std::system_error(EINVAL, std::generic_category(),
                                    "BPF map ABI mismatch: workqueue_events");
        }
        BpfMapView reserve =
            detail::skeleton_map_view(object, "reserve_failures");
        detail::require_map_spec(reserve, counter_spec, "reserve_failures");
        BpfMapView role_filter =
            detail::skeleton_map_view(object, "hng_role_filter");
        detail::require_map_spec(role_filter, role_filter_spec,
                                 "hng_role_filter");
        BpfMapView config = detail::skeleton_map_view(object, "hng_corr_config");
        detail::require_map_spec(config, corr_config_spec, "hng_corr_config");
        BpfMapView sequence = detail::skeleton_map_view(object, "hng_corr_seq");
        detail::require_map_spec(sequence, corr_seq_spec, "hng_corr_seq");
        BpfMapView counters =
            detail::skeleton_map_view(object, "hng_wq_counters");
        detail::require_map_spec(counters, workqueue_counter_spec,
                                 "hng_wq_counters");
        BpfMapView name_watch =
            detail::skeleton_map_view(object, "hng_wq_name_watch");
        detail::require_map_spec(name_watch, name_watch_spec,
                                 "hng_wq_name_watch");
        BpfMapView func_watch =
            detail::skeleton_map_view(object, "hng_wq_func_watch");
        detail::require_map_spec(func_watch, func_watch_spec,
                                 "hng_wq_func_watch");
        BpfMapView page_watch =
            detail::skeleton_map_view(object, "hng_wq_page_watch");
        detail::require_map_spec(page_watch, page_watch_spec,
                                 "hng_wq_page_watch");
        BpfMapView pending = detail::skeleton_map_view(object, "hng_wq_pending");
        detail::require_map_spec(pending, pending_spec, "hng_wq_pending");
        BpfMapView timer = detail::skeleton_map_view(object, "hng_wq_timer");
        detail::require_map_spec(timer, timer_spec, "hng_wq_timer");
        BpfMapView running = detail::skeleton_map_view(object, "hng_wq_running");
        detail::require_map_spec(running, running_spec, "hng_wq_running");
        if (stack_enabled) {
            const BpfMapSpec task_stack_spec{
                BPF_MAP_TYPE_TASK_STORAGE, sizeof(std::uint32_t),
                HNG_WQ_TASK_STACK_VALUE_SIZE, 0};
            const auto task_stack =
                detail::skeleton_map_view(object, "hng_corr_task_stack");
            detail::require_map_spec(task_stack, task_stack_spec,
                                     "hng_corr_task_stack");
        }

        maps = WorkqueueProbeMaps(events, reserve, role_filter, config, counters,
                                  name_watch, func_watch, page_watch);
        return true;
    }

    std::unique_ptr<detail::SkeletonProgramLoader> loader;
    std::optional<WorkqueueProbeMaps> maps;
    bool stack_enabled = true;
};

WorkqueueProbeLoader::WorkqueueProbeLoader(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl))
{
}

WorkqueueProbeLoader::~WorkqueueProbeLoader() { detach(); }

bool WorkqueueProbeLoader::prepare()
{
    if (impl_ == nullptr) {
        return false;
    }
    impl_->maps.reset();
    return impl_->loader->prepare();
}

bool WorkqueueProbeLoader::attach()
{
    return impl_ == nullptr ? false : impl_->loader->attach();
}

void WorkqueueProbeLoader::detach() noexcept
{
    if (impl_ != nullptr) {
        impl_->loader->detach();
    }
}

BpfProgramState WorkqueueProbeLoader::state() const noexcept
{
    return impl_ == nullptr ? BpfProgramState::UNPREPARED
                            : impl_->loader->state();
}

BpfProgramStats WorkqueueProbeLoader::stats() const noexcept
{
    return impl_ == nullptr ? BpfProgramStats{} : impl_->loader->stats();
}

WorkqueueProbeMaps WorkqueueProbeLoader::maps() const
{
    if (impl_ == nullptr || !impl_->maps) {
        throw std::logic_error("workqueue probe loader is not prepared");
    }
    return *impl_->maps;
}

std::unique_ptr<WorkqueueProbeLoader> BpfLoaderFactory::create_workqueue_probe(
    BpfLoaderPaths paths)
{
    auto impl = std::make_unique<WorkqueueProbeLoader::Impl>(std::move(paths));
    return std::unique_ptr<WorkqueueProbeLoader>(
        new WorkqueueProbeLoader(std::move(impl)));
}

}  // namespace hng
