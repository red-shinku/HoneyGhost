#include "agent/control_plane/src/kernel_task_store.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <utility>

namespace {

constexpr std::size_t kCommCapacity = sizeof(KernelTaskRecord::comm);

/// @brief 单调时钟时间点转纳秒计数
std::uint64_t to_ns(hng::RelationTimePoint at)
{
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            at.time_since_epoch())
            .count());
}

/// @brief 按截断后的 comm 重写记录的名字与类别
void assign_comm(KernelTaskRecord& record, std::string_view comm)
{
    const std::size_t length = std::min(comm.size(), kCommCapacity - 1);
    std::fill(std::begin(record.comm), std::end(record.comm), '\0');
    if (length != 0) {
        std::memcpy(record.comm, comm.data(), length);
    }
    record.comm_len = static_cast<std::uint8_t>(length);
    record.klass = classify_kthread_comm(
        std::string_view(record.comm, record.comm_len));
}

/// @brief 记录中的 comm 是否与输入截断后一致
bool same_comm(const KernelTaskRecord& record, std::string_view comm)
{
    const std::size_t length = std::min(comm.size(), kCommCapacity - 1);
    return record.comm_len == length &&
           std::string_view(record.comm, record.comm_len) ==
               comm.substr(0, length);
}

}  // namespace

KernelTaskStore::KernelTaskStore(KernelTaskStoreOptions options)
    : options_(std::move(options)),
      shards_(options_.shards == 0 ? 1 : options_.shards),
      tombstones_(options_.tombstones)
{
}

bool KernelTaskStore::upsert_birth(hng::Process id, std::string_view comm,
                                   hng::Process creator)
{
    if (id.pid == 0 || id.pid_start_time == 0) {
        return false;
    }

    const hng::RelationTimePoint at = now();
    if (is_exited_(id, at)) {
        tombstone_rejected_.fetch_add(1, std::memory_order_relaxed);
        return false;
    }

    const std::uint64_t stamp = to_ns(at);
    bool inserted             = false;
    bool renamed              = false;
    {
        Shard& shard = shards_[shard_index(id.pid)];
        std::unique_lock lock(shard.smtx);

        auto it = shard.tasks.find(id);
        if (it == shard.tasks.end()) {
            KernelTaskRecord record;
            assign_comm(record, comm);
            record.creator       = creator;
            record.first_seen_ns = stamp;
            record.last_seen_ns  = stamp;
            shard.tasks.emplace(id, record);
            inserted = true;
        }
        else {
            renamed = !same_comm(it->second, comm);
            assign_comm(it->second, comm);
            it->second.last_seen_ns = stamp;
        }
    }

    if (inserted) {
        births_.fetch_add(1, std::memory_order_relaxed);
    }
    if (renamed) {
        renames_.fetch_add(1, std::memory_order_relaxed);
    }
    expire_tombstones_(at);
    return true;
}

bool KernelTaskStore::remove(hng::Process id)
{
    const hng::RelationTimePoint at = now();
    {
        Shard& shard = shards_[shard_index(id.pid)];
        std::unique_lock lock(shard.smtx);
        auto it = shard.tasks.find(id);
        if (it != shard.tasks.end()) {
            shard.tasks.erase(it);
        }
    }

    exits_.fetch_add(1, std::memory_order_relaxed);
    add_tombstone_(id, at);
    expire_tombstones_(at);
    return true;
}

bool KernelTaskStore::update_comm(hng::Process id, std::string_view comm)
{
    const hng::RelationTimePoint at = now();
    bool updated                    = false;
    bool renamed                    = false;
    {
        Shard& shard = shards_[shard_index(id.pid)];
        std::unique_lock lock(shard.smtx);

        auto it = shard.tasks.find(id);
        if (it != shard.tasks.end()) {
            renamed = !same_comm(it->second, comm);
            assign_comm(it->second, comm);
            updated = true;
        }
    }

    if (renamed) {
        renames_.fetch_add(1, std::memory_order_relaxed);
    }
    expire_tombstones_(at);
    return updated;
}

std::optional<hng::Process> KernelTaskStore::promote_to_process(
    hng::Process id)
{
    const hng::RelationTimePoint at = now();
    std::optional<hng::Process> creator;
    {
        Shard& shard = shards_[shard_index(id.pid)];
        std::unique_lock lock(shard.smtx);
        auto it = shard.tasks.find(id);
        if (it == shard.tasks.end()) {
            return std::nullopt;
        }
        creator = it->second.creator;
        shard.tasks.erase(it);
    }

    promoted_to_process_.fetch_add(1, std::memory_order_relaxed);
    expire_tombstones_(at);
    return creator;
}

std::size_t KernelTaskStore::seed(
    const std::vector<hng::KernelTaskSeedEntry>& entries)
{
    const hng::RelationTimePoint at      = now();
    const std::uint64_t stamp            = to_ns(at);
    std::size_t accepted                 = 0;

    for (const hng::KernelTaskSeedEntry& entry : entries) {
        if (entry.id.pid == 0 || entry.id.pid_start_time == 0) {
            continue;
        }
        if (is_exited_(entry.id, at)) {
            continue;
        }

        Shard& shard = shards_[shard_index(entry.id.pid)];
        std::unique_lock lock(shard.smtx);
        if (!shard.tasks
                 .try_emplace(entry.id, KernelTaskRecord{})
                 .second) {
            continue;
        }

        KernelTaskRecord& record = shard.tasks.at(entry.id);
        assign_comm(record, std::string_view(entry.comm));
        record.first_seen_ns = stamp;
        record.last_seen_ns  = stamp;
        ++accepted;
    }

    if (accepted != 0) {
        seeded_.fetch_add(accepted, std::memory_order_relaxed);
    }
    expire_tombstones_(at);
    return accepted;
}

std::optional<KernelTaskRecord> KernelTaskStore::lookup(hng::Process id) const
{
    const Shard& shard = shards_[shard_index(id.pid)];
    std::shared_lock lock(shard.smtx);
    auto it = shard.tasks.find(id);
    if (it == shard.tasks.end()) {
        return std::nullopt;
    }
    return it->second;
}

hng::KernelTaskStats KernelTaskStore::stats() const
{
    hng::KernelTaskStats snapshot;
    snapshot.seeded = seeded_.load(std::memory_order_relaxed);
    snapshot.births = births_.load(std::memory_order_relaxed);
    snapshot.exits  = exits_.load(std::memory_order_relaxed);
    snapshot.renames = renames_.load(std::memory_order_relaxed);
    snapshot.promoted_to_process =
        promoted_to_process_.load(std::memory_order_relaxed);
    snapshot.tombstone_rejected =
        tombstone_rejected_.load(std::memory_order_relaxed);
    snapshot.by_class = class_counts();
    for (const std::uint64_t count : snapshot.by_class) {
        snapshot.entries += count;
    }
    {
        std::lock_guard lock(tombstone_mutex_);
        snapshot.tombstone_depth = tombstones_.size();
    }
    return snapshot;
}

std::array<std::uint64_t, kthread_class_count> KernelTaskStore::class_counts()
    const
{
    std::array<std::uint64_t, kthread_class_count> counts{};
    for (const Shard& shard : shards_) {
        std::shared_lock lock(shard.smtx);
        for (const auto& entry : shard.tasks) {
            const auto index = static_cast<std::size_t>(entry.second.klass);
            if (index < counts.size()) {
                ++counts[index];
            }
        }
    }
    return counts;
}

std::size_t KernelTaskStore::size() const
{
    std::size_t total = 0;
    for (const Shard& shard : shards_) {
        std::shared_lock lock(shard.smtx);
        total += shard.tasks.size();
    }
    return total;
}

std::size_t KernelTaskStore::tombstone_size() const
{
    std::lock_guard lock(tombstone_mutex_);
    return tombstones_.size();
}

std::vector<std::pair<hng::Process, KernelTaskRecord>> KernelTaskStore::records()
    const
{
    std::vector<std::pair<hng::Process, KernelTaskRecord>> out;
    for (const Shard& shard : shards_) {
        std::shared_lock lock(shard.smtx);
        out.reserve(out.size() + shard.tasks.size());
        for (const auto& entry : shard.tasks) {
            out.emplace_back(entry.first, entry.second);
        }
    }
    return out;
}

std::size_t KernelTaskStore::shard_index(std::uint32_t pid) const
{
    return std::hash<std::uint32_t>{}(pid) % shards_.size();
}

hng::RelationTimePoint KernelTaskStore::now() const
{
    if (options_.now) {
        return options_.now();
    }
    return std::chrono::steady_clock::now();
}

void KernelTaskStore::add_tombstone_(hng::Process id,
                                     hng::RelationTimePoint at)
{
    std::lock_guard lock(tombstone_mutex_);
    tombstones_.add(id, std::monostate{}, at);
}

void KernelTaskStore::expire_tombstones_(hng::RelationTimePoint at)
{
    std::lock_guard lock(tombstone_mutex_);
    tombstones_.expire(at);
}

bool KernelTaskStore::is_exited_(hng::Process id,
                                 hng::RelationTimePoint at) const
{
    std::unique_lock lock(tombstone_mutex_);
    return tombstones_.find(id, at).has_value();
}
