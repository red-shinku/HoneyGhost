/**
 * @file kthread_probe_loader.cc
 * @brief 内核线程采集骨架加载器的实现。
 * @author red-shinku
 * @date 2026.12.04
 */

#include "agent/bpf_loader/include/kthread_probe_loader.hpp"

#include "agent/bpf_loader/include/bpf_loader_factory.hpp"
#include "agent/bpf_loader/src/skeleton_program_loader.hpp"
#include "kernel/include/corr_allocator.h"
#include "kernel/kthread.skel.h"

#include <linux/bpf.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace hng {

namespace {

void* open_skeleton() { return ::kthread_collector__open(); }

int load_skeleton(void* skeleton)
{
    return ::kthread_collector__load(static_cast<::kthread_collector*>(skeleton));
}

void destroy_skeleton(void* skeleton)
{
    ::kthread_collector__destroy(static_cast<::kthread_collector*>(skeleton));
}

::bpf_object* object_skeleton(void* skeleton)
{
    return static_cast<::kthread_collector*>(skeleton)->obj;
}

}  // namespace

struct KthreadProbeLoader::Impl {
    explicit Impl(BpfLoaderPaths paths)
    {
        detail::SkeletonProgramOps ops;
        ops.line          = "kthread";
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

        BpfMapView events = detail::skeleton_map_view(object, "kthread_events");
        if (events.spec().type != BPF_MAP_TYPE_RINGBUF) {
            throw std::system_error(EINVAL, std::generic_category(),
                                    "BPF map ABI mismatch: kthread_events");
        }
        BpfMapView reserve =
            detail::skeleton_map_view(object, "reserve_failures");
        detail::require_map_spec(reserve, counter_spec, "reserve_failures");
        const BpfMapSpec corr_config_spec{BPF_MAP_TYPE_ARRAY,
                                          sizeof(std::uint32_t),
                                          sizeof(struct hng_corr_config), 1};
        BpfMapView config = detail::skeleton_map_view(object, "hng_corr_config");
        detail::require_map_spec(config, corr_config_spec, "hng_corr_config");
        BpfMapView sequence = detail::skeleton_map_view(object, "hng_corr_seq");
        detail::require_map_spec(sequence, counter_spec, "hng_corr_seq");

        maps = KthreadProbeMaps(events, reserve, config);
        return true;
    }

    std::unique_ptr<detail::SkeletonProgramLoader> loader;
    std::optional<KthreadProbeMaps> maps;
};

KthreadProbeLoader::KthreadProbeLoader(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl))
{
}

KthreadProbeLoader::~KthreadProbeLoader() { detach(); }

bool KthreadProbeLoader::prepare()
{
    if (impl_ == nullptr) {
        return false;
    }
    impl_->maps.reset();
    return impl_->loader->prepare();
}

bool KthreadProbeLoader::attach()
{
    return impl_ == nullptr ? false : impl_->loader->attach();
}

void KthreadProbeLoader::detach() noexcept
{
    if (impl_ != nullptr) {
        impl_->loader->detach();
    }
}

BpfProgramState KthreadProbeLoader::state() const noexcept
{
    return impl_ == nullptr ? BpfProgramState::UNPREPARED
                            : impl_->loader->state();
}

BpfProgramStats KthreadProbeLoader::stats() const noexcept
{
    return impl_ == nullptr ? BpfProgramStats{} : impl_->loader->stats();
}

KthreadProbeMaps KthreadProbeLoader::maps() const
{
    if (impl_ == nullptr || !impl_->maps) {
        throw std::logic_error("kthread probe loader is not prepared");
    }
    return *impl_->maps;
}

std::unique_ptr<KthreadProbeLoader> BpfLoaderFactory::create_kthread_probe(
    BpfLoaderPaths paths)
{
    auto impl = std::make_unique<KthreadProbeLoader::Impl>(std::move(paths));
    return std::unique_ptr<KthreadProbeLoader>(
        new KthreadProbeLoader(std::move(impl)));
}

}  // namespace hng
