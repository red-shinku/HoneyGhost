/**
 * @file skeleton_program_loader.cc
 * @brief 单个 BPF 骨架对象的类型擦除生命周期实现
 * @author red-shinku
 * @date 2026.12.04
 */

#include "agent/bpf_loader/src/skeleton_program_loader.hpp"

#include "agent/bpf_loader/src/compat/bpf_features.hpp"
#include "agent/bpf_loader/src/compat/btf_checks.hpp"
#include "agent/bpf_loader/src/probe_attach.hpp"
#include "agent/util/include/log.hpp"
#include "agent/util/include/tracefs.hpp"

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace hng::detail {

namespace {

/// @brief 用骨架自带的 destroy 函数，释放类型擦除句柄
struct SkeletonDeleter {
    void (*destroy)(void*) = nullptr;

    void operator()(void* pointer) const noexcept
    {
        if (pointer != nullptr && destroy != nullptr) {
            destroy(pointer);
        }
    }
};

using SkeletonHandle = std::unique_ptr<void, SkeletonDeleter>;

// 每轮先关闭不可达的依赖路径，避免为已停用程序探测额外能力。
ProbePlan plan_for_target(std::string_view line, KernelCapabilities caps)
{
    using Check              = void (*)(std::string_view, KernelCapabilities&);
    constexpr Check checks[] = {check_target_btf, check_bpf_features};
    auto plan                = make_probe_plan(line, caps, false);
    for (auto check : checks) {
        if (!plan.enabled()) {
            break;
        }
        for (const auto& [section, reason] : plan.disabled) {
            caps.sections.at(section) = false;
            caps.reasons.emplace(section, reason);
        }
        check(line, caps);
        plan = make_probe_plan(line, caps);
    }
    return plan;
}

std::uint64_t count_programs(::bpf_object* object)
{
    std::uint64_t count  = 0;
    bpf_program* program = nullptr;
    bpf_object__for_each_program(program, object) { ++count; }
    return count;
}

}  // namespace

struct SkeletonProgramLoader::Impl {
    Impl(SkeletonProgramOps program_ops, std::filesystem::path tracefs,
         std::filesystem::path symbols)
        : ops(std::move(program_ops)),
          tracefs_root(std::move(tracefs)),
          kallsyms(std::move(symbols))
    {
    }

    ~Impl()
    {
        for (::bpf_link* link : links) {
            ::bpf_link__destroy(link);
        }
        if (skeleton != nullptr && ops.destroy != nullptr) {
            ops.destroy(skeleton);
        }
    }

    SkeletonProgramOps ops;
    std::filesystem::path tracefs_root;
    std::filesystem::path kallsyms;
    void* skeleton = nullptr;
    std::vector<::bpf_link*> links;
    std::atomic<BpfProgramState> state{BpfProgramState::UNPREPARED};
    std::atomic<std::uint64_t> total_programs{0};
    std::atomic<std::uint64_t> attached_programs{0};
    std::atomic<std::uint64_t> skipped_probes{0};
    std::atomic<std::uint64_t> attach_failed{0};
};

SkeletonProgramLoader::SkeletonProgramLoader(SkeletonProgramOps ops,
                                             std::filesystem::path tracefs_root,
                                             std::filesystem::path kallsyms)
    : impl_(std::make_unique<Impl>(std::move(ops), std::move(tracefs_root),
                                   std::move(kallsyms)))
{
}

SkeletonProgramLoader::~SkeletonProgramLoader() = default;

bool SkeletonProgramLoader::prepare()
{
    if (impl_ == nullptr || impl_->state.load(std::memory_order_acquire) !=
                                BpfProgramState::UNPREPARED) {
        return false;
    }
    if (impl_->ops.open == nullptr || impl_->ops.load == nullptr ||
        impl_->ops.destroy == nullptr || impl_->ops.object == nullptr ||
        !impl_->ops.validate_maps) {
        return false;
    }

    try {
        SkeletonHandle skeleton(impl_->ops.open(),
                                SkeletonDeleter{impl_->ops.destroy});
        if (skeleton == nullptr) {
            return false;
        }

        ::bpf_object* object = impl_->ops.object(skeleton.get());
        if (object == nullptr) {
            return false;
        }

        const std::filesystem::path tracefs_root = impl_->tracefs_root.empty()
                                                       ? find_tracefs_root()
                                                       : impl_->tracefs_root;

        const auto plan                          = plan_for_target(
            impl_->ops.line,
            detect_capabilities(object, tracefs_root, impl_->kallsyms));
        const auto total   = count_programs(object);
        const auto skipped = apply_probe_plan(object, plan);
        impl_->total_programs.store(total, std::memory_order_relaxed);
        impl_->skipped_probes.store(skipped, std::memory_order_relaxed);
        if (!plan.enabled()) {
            HNG_LOG_WARN("line {} disabled: no usable programs", impl_->ops.line);
            skeleton.reset();
            impl_->state.store(BpfProgramState::DISABLED,
                               std::memory_order_release);
            return true;
        }
        impl_->links.reserve(total - skipped);
        if (impl_->ops.prepare) {
            impl_->ops.prepare(skeleton.get(), plan);
        }

        const int load_error = impl_->ops.load(skeleton.get());
        if (load_error != 0) {
            HNG_LOG_ERROR("line {} load failed: {}", impl_->ops.line, load_error);
            return false;
        }
        if (!impl_->ops.validate_maps(object)) {
            HNG_LOG_ERROR("line {} map validation failed", impl_->ops.line);
            return false;
        }

        impl_->skeleton = skeleton.release();
        impl_->state.store(BpfProgramState::PREPARED, std::memory_order_release);
        return true;
    }
    catch (const std::exception& error) {
        HNG_LOG_ERROR("line {} prepare failed: {}", impl_->ops.line,
                      error.what());
        return false;
    }
    catch (...) {
        HNG_LOG_ERROR("line {} prepare failed: unknown error", impl_->ops.line);
        return false;
    }
}

bool SkeletonProgramLoader::attach()
{
    if (impl_ == nullptr || impl_->state.load(std::memory_order_acquire) !=
                                BpfProgramState::PREPARED) {
        return false;
    }

    ::bpf_object* object = impl_->ops.object(impl_->skeleton);
    const auto expected  = impl_->total_programs.load(std::memory_order_relaxed) -
                          impl_->skipped_probes.load(std::memory_order_relaxed);
    const auto failures = attach_programs(object, impl_->links);
    if (failures > 0 || impl_->links.empty() || impl_->links.size() != expected) {
        const auto missed =
            expected > impl_->links.size() ? expected - impl_->links.size() : 0;
        impl_->attach_failed.fetch_add(missed, std::memory_order_relaxed);
        HNG_LOG_ERROR(
            "line {}: attached {} of {} planned probes, {} attach errors; "
            "releasing all links",
            impl_->ops.line, impl_->links.size(), expected, failures);
        detach();
        return false;
    }

    impl_->attached_programs.store(impl_->links.size(),
                                   std::memory_order_relaxed);
    impl_->state.store(BpfProgramState::ATTACHED, std::memory_order_release);
    return true;
}

void SkeletonProgramLoader::detach() noexcept
{
    if (impl_ == nullptr) {
        return;
    }
    for (::bpf_link* link : impl_->links) {
        ::bpf_link__destroy(link);
    }
    impl_->links.clear();
    impl_->attached_programs.store(0, std::memory_order_relaxed);
    if (impl_->state.load(std::memory_order_acquire) ==
        BpfProgramState::ATTACHED) {
        impl_->state.store(BpfProgramState::PREPARED, std::memory_order_release);
    }
}

BpfProgramState SkeletonProgramLoader::state() const noexcept
{
    return impl_ == nullptr ? BpfProgramState::UNPREPARED
                            : impl_->state.load(std::memory_order_acquire);
}

BpfProgramStats SkeletonProgramLoader::stats() const noexcept
{
    BpfProgramStats snapshot;
    if (impl_ == nullptr) {
        return snapshot;
    }
    snapshot.line = impl_->ops.line;
    snapshot.total_programs =
        impl_->total_programs.load(std::memory_order_relaxed);
    snapshot.attached_programs =
        impl_->attached_programs.load(std::memory_order_relaxed);
    snapshot.skipped_probes =
        impl_->skipped_probes.load(std::memory_order_relaxed);
    snapshot.attach_failed = impl_->attach_failed.load(std::memory_order_relaxed);
    return snapshot;
}

BpfMapView skeleton_map_view(::bpf_object* obj, const char* name)
{
    ::bpf_map* map =
        obj == nullptr ? nullptr : ::bpf_object__find_map_by_name(obj, name);
    if (map == nullptr || ::bpf_map__fd(map) < 0) {
        throw std::system_error(EBADF, std::generic_category(),
                                std::string("missing BPF map: ") + name);
    }
    return BpfMapView::from_fd(::bpf_map__fd(map));
}

void require_map_spec(const BpfMapView& view, const BpfMapSpec& expected,
                      const char* name)
{
    if (view.spec() != expected) {
        throw std::system_error(EINVAL, std::generic_category(),
                                std::string("BPF map ABI mismatch: ") + name);
    }
}

}  // namespace hng::detail
