#include "agent/control_plane/include/kernel_task_registry.hpp"

#include <algorithm>
#include <array>
#include <utility>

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

bool KernelTaskRegistry::upsert_birth(hng::Process id, std::string_view comm,
                                      hng::Process creator)
{
    return impl_->store.upsert_birth(id, comm, creator);
}

bool KernelTaskRegistry::remove(hng::Process id)
{
    return impl_->store.remove(id);
}

bool KernelTaskRegistry::update_comm(hng::Process id, std::string_view comm)
{
    return impl_->store.update_comm(id, comm);
}

std::optional<hng::Process> KernelTaskRegistry::promote_to_process(
    hng::Process id)
{
    return impl_->store.promote_to_process(id);
}

std::optional<KernelTaskSnapshot> KernelTaskRegistry::lookup(
    hng::Process id) const
{
    const std::optional<KernelTaskRecord> record = impl_->store.lookup(id);
    if (!record.has_value()) {
        return std::nullopt;
    }

    KernelTaskSnapshot snapshot;
    snapshot.id            = id;
    snapshot.comm.assign(record->comm, record->comm_len);
    snapshot.klass         = record->klass;
    snapshot.creator       = record->creator;
    snapshot.first_seen_ns = record->first_seen_ns;
    snapshot.last_seen_ns  = record->last_seen_ns;
    return snapshot;
}

KernelTaskStats KernelTaskRegistry::stats() const { return impl_->store.stats(); }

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

std::size_t KernelTaskRegistry::seed(
    const std::vector<hng::KernelTaskSeedEntry>& entries)
{
    return impl_->store.seed(entries);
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

}  // namespace hng
