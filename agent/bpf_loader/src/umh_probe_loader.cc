/**
 * @file umh_probe_loader.cc
 * @brief umh 采集骨架加载器的实现。
 * @author red_shinku
 * @date 2026.12.07
 */
#include "agent/bpf_loader/include/umh_probe_loader.hpp"

#include "agent/bpf_loader/include/bpf_loader_factory.hpp"
#include "agent/bpf_loader/src/skeleton_program_loader.hpp"
#include "kernel/uapi/events/umh_event.h"
#include "kernel/uapi/maps/corr_config.h"
#include "kernel/uapi/maps/role_filter_types.h"
#include "kernel/umh.skel.h"

#include <linux/bpf.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace hng {

namespace {

void* open_skeleton() { return ::umh_collector__open(); }

int load_skeleton(void* skeleton)
{
    return ::umh_collector__load(static_cast<::umh_collector*>(skeleton));
}

void destroy_skeleton(void* skeleton)
{
    ::umh_collector__destroy(static_cast<::umh_collector*>(skeleton));
}

::bpf_object* object_skeleton(void* skeleton)
{
    return static_cast<::umh_collector*>(skeleton)->obj;
}

}  // namespace

struct UmhProbeLoader::Impl {
    explicit Impl(BpfLoaderPaths paths)
    {
        detail::SkeletonProgramOps ops;
        ops.line          = "umh";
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
        const BpfMapSpec requests_spec{BPF_MAP_TYPE_LRU_HASH,
                                       sizeof(std::uint64_t),
                                       HNG_UMH_REQ_VALUE_SIZE, 256};
        const BpfMapSpec children_spec{BPF_MAP_TYPE_LRU_HASH,
                                       sizeof(std::uint32_t),
                                       HNG_UMH_CHILD_VALUE_SIZE, 256};
        const BpfMapSpec soft_spec{BPF_MAP_TYPE_LRU_HASH, sizeof(std::uint64_t),
                                   HNG_UMH_CHILD_VALUE_SIZE, 256};

        BpfMapView events = detail::skeleton_map_view(object, "umh_events");
        if (events.spec().type != BPF_MAP_TYPE_RINGBUF) {
            throw std::system_error(EINVAL, std::generic_category(),
                                    "BPF map ABI mismatch: umh_events");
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
            detail::skeleton_map_view(object, "hng_umh_counters");
        detail::require_map_spec(counters, counter_array_spec,
                                 "hng_umh_counters");
        BpfMapView requests = detail::skeleton_map_view(object, "hng_umh_req");
        detail::require_map_spec(requests, requests_spec, "hng_umh_req");
        BpfMapView children = detail::skeleton_map_view(object, "hng_umh_child");
        detail::require_map_spec(children, children_spec, "hng_umh_child");
        BpfMapView soft = detail::skeleton_map_view(object, "hng_umh_soft");
        detail::require_map_spec(soft, soft_spec, "hng_umh_soft");

        maps = UmhProbeMaps(events, reserve, role_filter, config, counters,
                            requests, children, soft);
        return true;
    }

    std::unique_ptr<detail::SkeletonProgramLoader> loader;
    std::optional<UmhProbeMaps> maps;
};

UmhProbeLoader::UmhProbeLoader(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl))
{
}

UmhProbeLoader::~UmhProbeLoader() { detach(); }

bool UmhProbeLoader::prepare()
{
    if (impl_ == nullptr) {
        return false;
    }
    impl_->maps.reset();
    return impl_->loader->prepare();
}

bool UmhProbeLoader::attach()
{
    return impl_ == nullptr ? false : impl_->loader->attach();
}

void UmhProbeLoader::detach() noexcept
{
    if (impl_ != nullptr) {
        impl_->loader->detach();
    }
}

BpfProgramState UmhProbeLoader::state() const noexcept
{
    return impl_ == nullptr ? BpfProgramState::UNPREPARED
                            : impl_->loader->state();
}

BpfProgramStats UmhProbeLoader::stats() const noexcept
{
    return impl_ == nullptr ? BpfProgramStats{} : impl_->loader->stats();
}

UmhProbeMaps UmhProbeLoader::maps() const
{
    if (impl_ == nullptr || !impl_->maps) {
        throw std::logic_error("umh probe loader is not prepared");
    }
    return *impl_->maps;
}

std::unique_ptr<UmhProbeLoader> BpfLoaderFactory::create_umh_probe(
    BpfLoaderPaths paths)
{
    auto impl = std::make_unique<UmhProbeLoader::Impl>(std::move(paths));
    return std::unique_ptr<UmhProbeLoader>(new UmhProbeLoader(std::move(impl)));
}

}  // namespace hng
