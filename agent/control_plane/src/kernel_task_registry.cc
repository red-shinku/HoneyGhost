#include "agent/control_plane/src/kernel_task_registry.hpp"

#include <algorithm>
#include <array>
#include <utility>

#include "agent/control_plane/include/kernel_task_class.hpp"
#include "agent/control_plane/src/kernel_task_store.hpp"

namespace hng {

struct KernelTaskRegistry::Impl {
    explicit Impl(const KernelTaskRegistryOptions& options)
        : store(KernelTaskStoreOptions{options.tombstones, options.now,
                                       options.shards})
    {
    }

    KernelTaskStore store;
};

KernelTaskRegistry::KernelTaskRegistry(KernelTaskRegistryOptions options)
    : impl_(std::make_unique<Impl>(options))
{
}

KernelTaskRegistry::~KernelTaskRegistry() = default;

std::size_t KernelTaskRegistry::seed(
    const std::vector<hng::KernelTaskSeedEntry>& entries)
{
    return impl_->store.seed(entries);
}

void KernelTaskRegistry::upsert_birth(hng::Process id, std::string_view comm,
                                      hng::Process creator)
{
    (void)impl_->store.upsert_birth(id, comm, creator);
}

void KernelTaskRegistry::remove(hng::Process id)
{
    (void)impl_->store.remove(id);
}

void KernelTaskRegistry::update_comm(hng::Process id, std::string_view comm)
{
    (void)impl_->store.update_comm(id, comm);
}

std::optional<hng::Process> KernelTaskRegistry::promote_to_process(
    hng::Process id)
{
    return impl_->store.promote_to_process(id);
}

std::optional<hng::KernelTaskSnapshot> KernelTaskRegistry::lookup(
    hng::Process id) const
{
    const std::optional<KernelTaskRecord> record = impl_->store.lookup(id);
    if (!record.has_value()) {
        return std::nullopt;
    }

    hng::KernelTaskSnapshot snapshot;
    snapshot.id            = id;
    snapshot.comm.assign(record->comm, record->comm_len);
    snapshot.klass         = record->klass;
    snapshot.creator       = record->creator;
    snapshot.first_seen_ns = record->first_seen_ns;
    snapshot.last_seen_ns  = record->last_seen_ns;
    return snapshot;
}

std::optional<hng::Process> KernelTaskRegistry::creator_of(
    hng::Process id) const
{
    const std::optional<KernelTaskRecord> record = impl_->store.lookup(id);
    if (!record.has_value()) {
        return std::nullopt;
    }
    return record->creator;
}

std::vector<hng::Process> KernelTaskRegistry::ignored_entries() const
{
    std::array<bool, kthread_class_count> ignored{};
    for (const KthreadClass klass : default_ignored_kthread_classes()) {
        const auto index = static_cast<std::size_t>(klass);
        if (index < ignored.size()) {
            ignored[index] = true;
        }
    }

    std::vector<hng::Process> entries;
    for (const auto& entry : impl_->store.records()) {
        const auto index = static_cast<std::size_t>(entry.second.klass);
        if (index < ignored.size() && ignored[index]) {
            entries.push_back(entry.first);
        }
    }
    std::sort(entries.begin(), entries.end(),
              [](const hng::Process& lhs, const hng::Process& rhs) {
                  if (lhs.pid != rhs.pid) {
                      return lhs.pid < rhs.pid;
                  }
                  return lhs.pid_start_time < rhs.pid_start_time;
              });
    return entries;
}

hng::KernelTaskStats KernelTaskRegistry::stats() const
{
    return impl_->store.stats();
}

std::array<std::uint64_t, kthread_class_count>
KernelTaskRegistry::class_counts() const
{
    return impl_->store.class_counts();
}

std::size_t KernelTaskRegistry::size() const { return impl_->store.size(); }

std::size_t KernelTaskRegistry::tombstone_size() const
{
    return impl_->store.tombstone_size();
}

hng::KernelTaskStageStats to_stage_stats(const hng::KernelTaskStats& stats)
{
    hng::KernelTaskStageStats stage;
    stage.entries             = stats.entries;
    stage.seeded              = stats.seeded;
    stage.births              = stats.births;
    stage.exits               = stats.exits;
    stage.renames             = stats.renames;
    stage.promoted_to_process = stats.promoted_to_process;
    stage.tombstone_rejected  = stats.tombstone_rejected;
    stage.tombstone_depth     = stats.tombstone_depth;
    // 只上报非零类别：空类别对观察者没有信息量，全部列出会把 status 刷满
    stage.by_class.reserve(stats.by_class.size());
    for (std::size_t i = 0; i < stats.by_class.size(); ++i) {
        if (stats.by_class[i] == 0) {
            continue;
        }
        const KthreadClass klass = static_cast<KthreadClass>(i);
        stage.by_class.emplace_back(kthread_class_name(klass),
                                    stats.by_class[i]);
    }
    return stage;
}

}  // namespace hng
