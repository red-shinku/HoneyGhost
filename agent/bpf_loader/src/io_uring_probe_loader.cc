/**
 * @file io_uring_probe_loader.cc
 * @brief io_uring 采集骨架加载器的实现。
 * @author red_shinku
 * @date 2026.12.07
 */
#include "agent/bpf_loader/include/io_uring_probe_loader.hpp"

#include "agent/bpf_loader/include/bpf_loader_factory.hpp"
#include "agent/bpf_loader/src/skeleton_program_loader.hpp"
#include "kernel/include/corr_allocator.h"
#include "kernel/include/io_uring_event.h"
#include "kernel/include/role_filter_types.h"
#include "kernel/io_uring.skel.h"

#include <linux/bpf.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace hng {

namespace {

void* open_skeleton() { return ::io_uring_collector__open(); }

int load_skeleton(void* skeleton)
{
    return ::io_uring_collector__load(
        static_cast<::io_uring_collector*>(skeleton));
}

void destroy_skeleton(void* skeleton)
{
    ::io_uring_collector__destroy(static_cast<::io_uring_collector*>(skeleton));
}

::bpf_object* object_skeleton(void* skeleton)
{
    return static_cast<::io_uring_collector*>(skeleton)->obj;
}

}  // namespace

struct IoUringProbeLoader::Impl {
    explicit Impl(BpfLoaderPaths paths)
    {
        detail::SkeletonProgramOps ops;
        ops.line          = "io_uring";
        ops.open          = &open_skeleton;
        ops.load          = &load_skeleton;
        ops.destroy       = &destroy_skeleton;
        ops.object        = &object_skeleton;
        ops.validate_maps = [this](::bpf_object* object) {
            return validate_maps(object);
        };
        loader = std::make_unique<detail::SkeletonProgramLoader>(
            std::move(ops), std::move(paths.tracefs_root),
            std::move(paths.kallsyms));
    }

    bool validate_maps(::bpf_object* object)
    {
        const BpfMapSpec counter_spec{BPF_MAP_TYPE_PERCPU_ARRAY,
                                      sizeof(std::uint32_t),
                                      sizeof(std::uint64_t), 1};
        const BpfMapSpec counter_array_spec{BPF_MAP_TYPE_PERCPU_ARRAY,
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
        const BpfMapSpec watch_spec{BPF_MAP_TYPE_LRU_HASH, sizeof(std::uint64_t),
                                    16, 4096};
        const BpfMapSpec rings_spec{BPF_MAP_TYPE_LRU_HASH, sizeof(std::uint64_t),
                                    88, 1024};
        const BpfMapSpec reqs_spec{BPF_MAP_TYPE_LRU_HASH, sizeof(std::uint64_t),
                                   88, 4096};
        const BpfMapSpec task_stack_spec{BPF_MAP_TYPE_TASK_STORAGE,
                                         sizeof(std::uint32_t),
                                         sizeof(struct hng_corr_task_stack), 0};

        BpfMapView events = detail::skeleton_map_view(object, "io_uring_events");
        if (events.spec().type != BPF_MAP_TYPE_RINGBUF) {
            throw std::system_error(EINVAL, std::generic_category(),
                                    "BPF map ABI mismatch: io_uring_events");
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
            detail::skeleton_map_view(object, "hng_iou_counters");
        detail::require_map_spec(counters, counter_array_spec,
                                 "hng_iou_counters");
        BpfMapView watch = detail::skeleton_map_view(object, "hng_iou_watch");
        detail::require_map_spec(watch, watch_spec, "hng_iou_watch");
        BpfMapView rings = detail::skeleton_map_view(object, "hng_iou_rings");
        detail::require_map_spec(rings, rings_spec, "hng_iou_rings");
        BpfMapView reqs = detail::skeleton_map_view(object, "hng_iou_reqs");
        detail::require_map_spec(reqs, reqs_spec, "hng_iou_reqs");
        BpfMapView task_stack =
            detail::skeleton_map_view(object, "hng_corr_task_stack");
        detail::require_map_spec(task_stack, task_stack_spec,
                                 "hng_corr_task_stack");

        maps = IoUringProbeMaps(events, reserve, role_filter, config, counters,
                                watch, rings, reqs);
        return true;
    }

    std::unique_ptr<detail::SkeletonProgramLoader> loader;
    std::optional<IoUringProbeMaps> maps;
};

IoUringProbeLoader::IoUringProbeLoader(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl))
{
}

IoUringProbeLoader::~IoUringProbeLoader() { detach(); }

bool IoUringProbeLoader::prepare()
{
    if (impl_ == nullptr) {
        return false;
    }
    impl_->maps.reset();
    return impl_->loader->prepare();
}

bool IoUringProbeLoader::attach()
{
    return impl_ == nullptr ? false : impl_->loader->attach();
}

void IoUringProbeLoader::detach() noexcept
{
    if (impl_ != nullptr) {
        impl_->loader->detach();
    }
}

BpfProgramState IoUringProbeLoader::state() const noexcept
{
    return impl_ == nullptr ? BpfProgramState::UNPREPARED
                            : impl_->loader->state();
}

BpfProgramStats IoUringProbeLoader::stats() const noexcept
{
    return impl_ == nullptr ? BpfProgramStats{} : impl_->loader->stats();
}

IoUringProbeMaps IoUringProbeLoader::maps() const
{
    if (impl_ == nullptr || !impl_->maps) {
        throw std::logic_error("io_uring probe loader is not prepared");
    }
    return *impl_->maps;
}

std::unique_ptr<IoUringProbeLoader> BpfLoaderFactory::create_io_uring_probe(
    BpfLoaderPaths paths)
{
    auto impl = std::make_unique<IoUringProbeLoader::Impl>(std::move(paths));
    return std::unique_ptr<IoUringProbeLoader>(
        new IoUringProbeLoader(std::move(impl)));
}

}  // namespace hng
