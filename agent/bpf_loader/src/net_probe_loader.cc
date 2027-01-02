/**
 * @file net_probe_loader.cc
 * @brief net 采集骨架加载器的实现。
 * @author red_shinku
 * @date 2026.12.07
 */
#include "agent/bpf_loader/include/net_probe_loader.hpp"

#include "agent/bpf_loader/include/bpf_loader_factory.hpp"
#include "agent/bpf_loader/src/skeleton_program_loader.hpp"
#include "kernel/uapi/events/net_event.h"
#include "kernel/uapi/maps/corr_config.h"
#include "kernel/uapi/maps/role_filter_types.h"
#include "kernel/net.skel.h"

#include <linux/bpf.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace hng {

namespace {

void* open_skeleton() { return ::net_collector__open(); }

int load_skeleton(void* skeleton)
{
    return ::net_collector__load(static_cast<::net_collector*>(skeleton));
}

void destroy_skeleton(void* skeleton)
{
    ::net_collector__destroy(static_cast<::net_collector*>(skeleton));
}

::bpf_object* object_skeleton(void* skeleton)
{
    return static_cast<::net_collector*>(skeleton)->obj;
}

}  // namespace

struct NetProbeLoader::Impl {
    explicit Impl(BpfLoaderPaths paths)
    {
        detail::SkeletonProgramOps ops;
        ops.line          = "net";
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
        const BpfMapSpec sockets_spec{BPF_MAP_TYPE_LRU_HASH,
                                      sizeof(std::uint64_t),
                                      HNG_NET_SOCK_VALUE_SIZE, 4096};
        const BpfMapSpec create_spec{BPF_MAP_TYPE_LRU_HASH, sizeof(std::uint32_t),
                                     HNG_NET_CREATE_VALUE_SIZE, 1024};

        BpfMapView events = detail::skeleton_map_view(object, "net_events");
        if (events.spec().type != BPF_MAP_TYPE_RINGBUF) {
            throw std::system_error(EINVAL, std::generic_category(),
                                    "BPF map ABI mismatch: net_events");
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
            detail::skeleton_map_view(object, "hng_net_counters");
        detail::require_map_spec(counters, counter_array_spec,
                                 "hng_net_counters");
        BpfMapView sockets = detail::skeleton_map_view(object, "hng_net_sock");
        detail::require_map_spec(sockets, sockets_spec, "hng_net_sock");
        BpfMapView create = detail::skeleton_map_view(object, "hng_net_create");
        detail::require_map_spec(create, create_spec, "hng_net_create");

        maps = NetProbeMaps(events, reserve, role_filter, config, counters,
                            sockets, create);
        return true;
    }

    std::unique_ptr<detail::SkeletonProgramLoader> loader;
    std::optional<NetProbeMaps> maps;
};

NetProbeLoader::NetProbeLoader(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl))
{
}

NetProbeLoader::~NetProbeLoader() { detach(); }

bool NetProbeLoader::prepare()
{
    if (impl_ == nullptr) {
        return false;
    }
    impl_->maps.reset();
    return impl_->loader->prepare();
}

bool NetProbeLoader::attach()
{
    return impl_ == nullptr ? false : impl_->loader->attach();
}

void NetProbeLoader::detach() noexcept
{
    if (impl_ != nullptr) {
        impl_->loader->detach();
    }
}

BpfProgramState NetProbeLoader::state() const noexcept
{
    return impl_ == nullptr ? BpfProgramState::UNPREPARED
                            : impl_->loader->state();
}

BpfProgramStats NetProbeLoader::stats() const noexcept
{
    return impl_ == nullptr ? BpfProgramStats{} : impl_->loader->stats();
}

NetProbeMaps NetProbeLoader::maps() const
{
    if (impl_ == nullptr || !impl_->maps) {
        throw std::logic_error("net probe loader is not prepared");
    }
    return *impl_->maps;
}

std::unique_ptr<NetProbeLoader> BpfLoaderFactory::create_net_probe(
    BpfLoaderPaths paths)
{
    auto impl = std::make_unique<NetProbeLoader::Impl>(std::move(paths));
    return std::unique_ptr<NetProbeLoader>(new NetProbeLoader(std::move(impl)));
}

}  // namespace hng
