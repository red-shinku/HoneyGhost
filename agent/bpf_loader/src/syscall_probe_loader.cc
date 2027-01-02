/**
 * @file syscall_probe_loader.cc
 * @brief 系统调用采集骨架加载器的实现。
 */

#include "agent/bpf_loader/include/syscall_probe_loader.hpp"

#include "agent/bpf_loader/include/bpf_loader_factory.hpp"
#include "agent/bpf_loader/src/skeleton_program_loader.hpp"
#include "kernel/uapi/maps/role_filter_types.h"
#include "kernel/syscalls.skel.h"

#include <linux/bpf.h>

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace hng {

namespace {

void* open_skeleton() { return ::syscalls_collector__open(); }

int load_skeleton(void* skeleton)
{
    return ::syscalls_collector__load(
        static_cast<::syscalls_collector*>(skeleton));
}

void destroy_skeleton(void* skeleton)
{
    ::syscalls_collector__destroy(static_cast<::syscalls_collector*>(skeleton));
}

::bpf_object* object_skeleton(void* skeleton)
{
    return static_cast<::syscalls_collector*>(skeleton)->obj;
}

}  // namespace

struct SyscallProbeLoader::Impl {
    explicit Impl(BpfLoaderPaths paths)
    {
        detail::SkeletonProgramOps ops;
        ops.line          = "syscall";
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
        const BpfMapSpec role_filter_spec{
            BPF_MAP_TYPE_HASH, sizeof(hng_role_filter_key), sizeof(std::uint32_t),
            HNG_ROLE_FILTER_MAX_ENTRIES};

        BpfMapView events = detail::skeleton_map_view(object, "syscall_events");
        if (events.spec().type != BPF_MAP_TYPE_RINGBUF) {
            throw std::system_error(EINVAL, std::generic_category(),
                                    "BPF map ABI mismatch: syscall_events");
        }
        BpfMapView reserve =
            detail::skeleton_map_view(object, "reserve_failures");
        detail::require_map_spec(reserve, counter_spec, "reserve_failures");
        BpfMapView pending = detail::skeleton_map_view(object, "pending_lost");
        detail::require_map_spec(pending, counter_spec, "pending_lost");
        BpfMapView role_filter =
            detail::skeleton_map_view(object, "hng_role_filter");
        detail::require_map_spec(role_filter, role_filter_spec,
                                 "hng_role_filter");

        maps = SyscallProbeMaps(events, reserve, pending, role_filter);
        return true;
    }

    std::unique_ptr<detail::SkeletonProgramLoader> loader;
    std::optional<SyscallProbeMaps> maps;
};

SyscallProbeLoader::SyscallProbeLoader(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl))
{
}

SyscallProbeLoader::~SyscallProbeLoader() { detach(); }

bool SyscallProbeLoader::prepare()
{
    if (impl_ == nullptr) {
        return false;
    }
    impl_->maps.reset();
    return impl_->loader->prepare();
}

bool SyscallProbeLoader::attach()
{
    return impl_ == nullptr ? false : impl_->loader->attach();
}

void SyscallProbeLoader::detach() noexcept
{
    if (impl_ != nullptr) {
        impl_->loader->detach();
    }
}

BpfProgramState SyscallProbeLoader::state() const noexcept
{
    return impl_ == nullptr ? BpfProgramState::UNPREPARED
                            : impl_->loader->state();
}

BpfProgramStats SyscallProbeLoader::stats() const noexcept
{
    return impl_ == nullptr ? BpfProgramStats{} : impl_->loader->stats();
}

SyscallProbeMaps SyscallProbeLoader::maps() const
{
    if (impl_ == nullptr || !impl_->maps) {
        throw std::logic_error("syscall probe loader is not prepared");
    }
    return *impl_->maps;
}

std::unique_ptr<SyscallProbeLoader> BpfLoaderFactory::create_syscall_probe(
    BpfLoaderPaths paths)
{
    auto impl = std::make_unique<SyscallProbeLoader::Impl>(std::move(paths));
    return std::unique_ptr<SyscallProbeLoader>(
        new SyscallProbeLoader(std::move(impl)));
}

}  // namespace hng
