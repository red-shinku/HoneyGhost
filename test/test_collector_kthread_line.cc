/**
 * @file test_collector_kthread_line.cc
 * @brief 内核线程采集线的记录解析、malformed 统计与 loader/reader 合并测试。
 * @note 使用骨架与 libbpf 替身，无特权；不验证真实内核加载。
 */
#include "agent/bpf_loader/include/bpf_loader_factory.hpp"
#include "agent/collector/src/collector.hpp"
#include "test/fixtures/bpf_loader_stub.hpp"

#include <fcntl.h>
#include <linux/bpf.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

int checks = 0;
#define REQUIRE(expression)                                                   \
    do {                                                                      \
        ++checks;                                                             \
        if (!(expression))                                                    \
            throw std::runtime_error(std::string(#expression) + " at line " + \
                                     std::to_string(__LINE__));               \
    } while (false)

constexpr const char* kSkeleton = "kthread_collector";
int backing_fd                  = -1;
std::map<int, int> duplicate_origins;
std::uint64_t reserve_values[2] = {0, 0};

bool split_tracepoint(const std::string& section, std::string& group,
                      std::string& event)
{
    constexpr std::string_view prefix = "tracepoint/";
    if (section.rfind(prefix, 0) != 0) {
        return false;
    }
    const std::size_t separator = section.find('/', prefix.size());
    if (separator == std::string::npos) {
        return false;
    }
    group = section.substr(prefix.size(), separator - prefix.size());
    event = section.substr(separator + 1);
    return !group.empty() && !event.empty() &&
           event.find('/') == std::string::npos;
}

struct TempTracefs {
    std::filesystem::path root;

    TempTracefs()
    {
        std::string pattern = (std::filesystem::temp_directory_path() /
                               "hng_collector_kthread_tracefs_XXXXXX")
                                  .string();
        if (::mkdtemp(pattern.data()) != nullptr) {
            root = pattern;
        }
    }

    ~TempTracefs()
    {
        if (!root.empty()) {
            std::error_code error;
            std::filesystem::remove_all(root, error);
        }
    }

    void add(const std::string& section)
    {
        if (root.empty()) {
            return;
        }
        std::string group;
        std::string event;
        if (!split_tracepoint(section, group, event)) {
            return;
        }
        const std::filesystem::path directory = root / "events" / group / event;
        std::filesystem::create_directories(directory);
        std::ofstream id(directory / "id");
        id << "1\n";
    }
};

struct TempKallsyms {
    std::filesystem::path root;
    std::filesystem::path file;

    TempKallsyms()
    {
        std::string pattern = (std::filesystem::temp_directory_path() /
                               "hng_collector_kthread_kallsyms_XXXXXX")
                                  .string();
        if (::mkdtemp(pattern.data()) == nullptr) {
            return;
        }
        root = pattern;
        file = root / "kallsyms";
        write({"wake_up_new_task", "kthread_create_on_node"});
    }

    ~TempKallsyms()
    {
        if (!root.empty()) {
            std::error_code error;
            std::filesystem::remove_all(root, error);
        }
    }

    void write(const std::vector<std::string>& symbols)
    {
        if (file.empty()) {
            return;
        }
        std::ofstream output(file);
        for (const std::string& symbol : symbols) {
            output << "0000000000000000 T " << symbol << "\n";
        }
    }
};

void add_kthread_programs(TempTracefs& tracefs)
{
    for (const std::string& section : hng_test_program_sections(kSkeleton)) {
        tracefs.add(section);
    }
}

void reset_stub()
{
    hng_test_open_failure                     = false;
    hng_test_load_failure                     = false;
    hng_test_attach_failure                   = false;
    hng_test_ring_failure                     = false;
    hng_test_bad_cleanup_order                = false;
    hng_test_live_skeletons                   = 0;
    hng_test_live_rings                       = 0;
    hng_test_live_links                       = 0;
    hng_test_next_fd                          = 100;
    hng_test_last_kthread_events_fd           = -1;
    hng_test_last_kthread_reserve_failures_fd = -1;
    hng_test_last_kthread_spawn_fd            = -1;
    hng_test_kthread_event_fd_override.reset();
    hng_test_kthread_reserve_fd_override.reset();
    hng_test_kthread_event_spec_override.reset();
    hng_test_kthread_reserve_spec_override.reset();
    hng_test_attach_failure_sections.clear();
    hng_test_map_specs.clear();
    duplicate_origins.clear();
    reserve_values[0]          = 0;
    reserve_values[1]          = 0;
    hng_test_consume_calls     = 0;
    hng_test_consume_successes = 0;
    hng_test_consume_error     = -EIO;
    hng_test_consume_budget    = 0;
    hng_test_deliver_payload   = false;
    hng_test_payload           = nullptr;
    hng_test_payload_size      = 0;
    hng_test_callback_result   = 0;
}

void reset_consume()
{
    hng_test_consume_calls     = 0;
    hng_test_consume_successes = 0;
    hng_test_consume_error     = -EIO;
    hng_test_consume_budget    = 0;
    hng_test_deliver_payload   = false;
    hng_test_payload           = nullptr;
    hng_test_payload_size      = 0;
    hng_test_callback_result   = 0;
}

kthread_event make_event(uint32_t subtype)
{
    kthread_event event{};
    event.hdr.head.ts_ns                = 8812345678901ULL;
    event.hdr.head.type                 = HNG_EVENT_KTHREAD;
    event.hdr.head.pid                  = 2211;
    event.hdr.head.tid                  = 2211;
    event.hdr.head.task_kind            = TASK_KTHREAD;
    event.hdr.subtype                   = subtype;
    event.hdr.corr.id                   = 0x1f3a9c07e4b2ULL;
    event.hdr.corr.kind                 = CORR_KIND_KTASK;
    event.hdr.corr.match_type           = CORR_MATCH_ORPHAN;
    event.hdr.corr.initiator_pid        = 1234;
    event.hdr.corr.initiator_start_time = 99;
    std::memcpy(event.hdr.head.comm, "hng-kt-i", 8);
    switch (subtype) {
        case KTHREAD_BIRTH:
            event.birth_event.task_flags        = 0x400000ULL;
            event.birth_event.creator_tid       = 777;
            event.birth_event.creator_task_kind = TASK_KTHREAD;
            event.birth_event.real_parent_pid   = 2;
            event.birth_event.creator_source    = 1;
            event.birth_event.umh_hint          = 0;
            std::memcpy(event.birth_event.creator_comm, "kthreadd", 8);
            break;
        case KTHREAD_EXIT:
            event.exit_event.exit_code   = -9;
            event.exit_event.exit_signal = 9;
            event.exit_event.lifetime_ns = 123456789ULL;
            event.exit_event.task_flags  = 0x400000ULL;
            break;
        case KTHREAD_RENAME:
            std::memcpy(event.rename_event.old_comm, "old", 3);
            event.rename_event.renamer_tid       = 555;
            event.rename_event.renamer_task_kind = TASK_KTHREAD;
            break;
        default:
            break;
    }
    return event;
}

/// @brief 把本地记录按 ringbuf 长度表序列化为字节数组
template <std::size_t N>
std::size_t serialize(const kthread_event& source, uint32_t subtype,
                      std::array<unsigned char, N>& bytes)
{
    const std::size_t record_size =
        hng::detail::RecordSize(hng::EventType::KTHREAD_EVENT, subtype);
    REQUIRE(record_size != 0);
    REQUIRE(record_size <= bytes.size());
    bytes.fill(0);
    std::memcpy(bytes.data(), &source, record_size);
    return record_size;
}

void verify_line(const std::filesystem::path& tracefs_root,
                 const std::filesystem::path& kallsyms)
{
    reset_stub();
    hng::EventChannel<kthread_event> channel(4);
    auto loader = hng::BpfLoaderFactory::create_kthread_probe(
        hng::BpfLoaderPaths(tracefs_root, kallsyms));
    REQUIRE(loader->prepare());
    KthreadEventCollector collector(channel.writer(), loader->maps());

    REQUIRE(loader->state() == hng::BpfProgramState::PREPARED);
    REQUIRE(collector.stats().consumed == 0);
    REQUIRE(collector.stats().line == "kthread");
    REQUIRE(collector.epoll_fd() == -1);
    REQUIRE(collector.consume(1) == 0);
    REQUIRE(hng_test_consume_calls == 0);

    REQUIRE(collector.prepare());
    REQUIRE(hng_test_live_skeletons == 1 && hng_test_live_rings == 1);
    REQUIRE(collector.epoll_fd() >= 0);
    REQUIRE(!collector.prepare());

    const int programs = static_cast<int>(hng_test_last_object->programs.size());
    REQUIRE(loader->attach());
    REQUIRE(loader->state() == hng::BpfProgramState::ATTACHED);
    REQUIRE(hng_test_live_links == programs);
    collector.mark_attached(true);
    REQUIRE(!loader->attach());

    hng::CollectorLineStats stats = collector.stats();
    REQUIRE(stats.line == "kthread");
    REQUIRE(stats.attached);
    REQUIRE(stats.reserve_failures == 0);
    REQUIRE(stats.pending_lost == 0);
    REQUIRE(stats.malformed == 0);
    reserve_values[0] = 2;
    reserve_values[1] = 3;
    stats             = collector.stats();
    REQUIRE(stats.reserve_failures == 5);
    REQUIRE(stats.pending_lost == 0);

    auto* ring          = hng_test_last_ring;
    kthread_event event = make_event(KTHREAD_BIRTH);
    alignas(kthread_event) std::array<unsigned char, sizeof(kthread_event)>
        record{};
    const std::size_t birth_size = serialize(event, KTHREAD_BIRTH, record);

    REQUIRE(ring->callback(nullptr, record.data(), birth_size) == -EINVAL);
    REQUIRE(ring->callback(ring->context, nullptr, birth_size) == -EINVAL);
    REQUIRE(channel.empty());

    std::uint64_t malformed_before = collector.stats().malformed;
    REQUIRE(ring->callback(ring->context, record.data(), 0) == 0);
    REQUIRE(ring->callback(ring->context, record.data(),
                           sizeof(struct kthread_event_head)) == 0);
    REQUIRE(ring->callback(ring->context, record.data(), birth_size - 1) == 0);
    REQUIRE(ring->callback(ring->context, record.data(), birth_size + 1) == 0);

    kthread_event foreign = event;
    foreign.hdr.head.type = HNG_EVENT_SYSCALL;
    REQUIRE(ring->callback(ring->context, &foreign, birth_size) == 0);
    foreign.hdr.head.type = HNG_EVENT_KTHREAD;
    foreign.hdr.subtype   = 35;
    REQUIRE(ring->callback(ring->context, &foreign, birth_size) == 0);
    REQUIRE(channel.empty());
    REQUIRE(collector.stats().malformed == malformed_before + 6);
    REQUIRE(collector.stats().consumed == 0);
    malformed_before += 6;

    // 三种 SUBTYPE 的合法记录：头与载荷逐字节复制，尾部保持零
    struct Case {
        uint32_t subtype;
        std::size_t payload_size;
    };
    const Case cases[] = {
        {KTHREAD_BIRTH, sizeof(struct kthread_birth_event)},
        {KTHREAD_EXIT, sizeof(struct kthread_exit_event)},
        {KTHREAD_RENAME, sizeof(struct kthread_rename_event)},
    };
    const std::size_t head = sizeof(struct kthread_event_head);
    REQUIRE(head == 112);
    std::uint64_t consumed = 0;
    for (const Case& c : cases) {
        const std::size_t record_size = head + c.payload_size;
        REQUIRE(hng::detail::RecordSize(hng::EventType::KTHREAD_EVENT,
                                        c.subtype) == record_size);

        kthread_event source   = make_event(c.subtype);
        const std::size_t size = serialize(source, c.subtype, record);
        REQUIRE(size == record_size);
        REQUIRE(ring->callback(ring->context, record.data(), record_size) == 0);
        kthread_event received{};
        REQUIRE(channel.reader().try_pop(received));
        REQUIRE(std::memcmp(&received, record.data(), record_size) == 0);
        const auto* bytes = reinterpret_cast<const unsigned char*>(&received);
        for (std::size_t i = record_size; i < sizeof(kthread_event); ++i) {
            REQUIRE(bytes[i] == 0);
        }
        REQUIRE(received.hdr.subtype == c.subtype);
        ++consumed;
        REQUIRE(channel.empty());

        REQUIRE(ring->callback(ring->context, record.data(), record_size + 1) ==
                0);
        REQUIRE(ring->callback(ring->context, record.data(), record_size - 1) ==
                0);
        malformed_before += 2;
        REQUIRE(collector.stats().malformed == malformed_before);
    }
    REQUIRE(collector.stats().consumed == consumed);
    REQUIRE(hng::detail::RecordSize(hng::EventType::KTHREAD_EVENT, 35) == 0);
    REQUIRE(hng::detail::RecordSize(hng::EventType::SYSCALL_EVENT,
                                    PROCESS_EVENT) != 0);
    REQUIRE(hng::detail::RecordSize(hng::EventType::IO_URING_EVENT, 64) == 0);

    // 经 consume() 走真实 reader 回调路径
    alignas(kthread_event) std::array<unsigned char, sizeof(kthread_event) + 2>
        delivery{};
    kthread_event birth             = make_event(KTHREAD_BIRTH);
    const std::size_t delivery_size = serialize(birth, KTHREAD_BIRTH, record);
    std::memcpy(delivery.data() + 1, record.data(), delivery_size);
    reset_consume();
    hng_test_deliver_payload = true;
    hng_test_payload         = delivery.data() + 1;
    hng_test_payload_size    = delivery_size;
    REQUIRE(collector.consume(1) == 1);
    REQUIRE(hng_test_callback_result == 0 && hng_test_consume_calls == 1);
    kthread_event received_birth{};
    REQUIRE(channel.reader().try_pop(received_birth));
    REQUIRE(std::memcmp(&received_birth, record.data(), delivery_size) == 0);
    REQUIRE(channel.empty());

    // 通道满：记录仍计 consumed，丢弃由通道统计
    for (int i = 0; i < 4; ++i) {
        REQUIRE(ring->callback(ring->context, &birth, birth_size) == 0);
    }
    REQUIRE(ring->callback(ring->context, &birth, birth_size) == 0);
    REQUIRE(channel.size() == 4);
    REQUIRE(collector.stats().channel_dropped == 1);
    for (int i = 0; i < 4; ++i) {
        kthread_event drained{};
        REQUIRE(channel.reader().try_pop(drained));
    }
    REQUIRE(channel.empty());

    reset_consume();
    hng_test_consume_error = -EIO;
    REQUIRE(collector.consume(1) == -EIO);
    REQUIRE(collector.stats().consume_errors == 1);

    loader->detach();
    REQUIRE(hng_test_live_links == 0);
    collector.mark_attached(false);
    REQUIRE(!collector.stats().attached);
    REQUIRE(collector.epoll_fd() >= 0);
}

void verify_prepare_failure_cleanup(const std::filesystem::path& tracefs_root,
                                    const std::filesystem::path& kallsyms)
{
    reset_stub();
    hng::EventChannel<kthread_event> channel(4);
    auto loader = hng::BpfLoaderFactory::create_kthread_probe(
        hng::BpfLoaderPaths(tracefs_root, kallsyms));
    REQUIRE(loader->prepare());
    KthreadEventCollector collector(channel.writer(), loader->maps());

    hng_test_ring_failure = true;
    REQUIRE(!collector.prepare());
    REQUIRE(hng_test_live_rings == 0);
    REQUIRE(collector.epoll_fd() == -1);
    REQUIRE(collector.consume(1) == 0);
    hng_test_ring_failure = false;
}

}  // namespace

extern "C" long __wrap_syscall(long number, ...)
{
    va_list args;
    va_start(args, number);
    const int command = va_arg(args, int);
    auto* attr        = va_arg(args, union bpf_attr*);
    const auto size   = va_arg(args, std::size_t);
    va_end(args);

    if (number != SYS_bpf || command != BPF_OBJ_GET_INFO_BY_FD ||
        attr == nullptr || size != sizeof(*attr)) {
        errno = EINVAL;
        return -1;
    }
    const int fd                  = static_cast<int>(attr->info.bpf_fd);
    const hng_test_map_spec* spec = hng_test_find_map_spec(fd);
    if (spec == nullptr || attr->info.info_len != sizeof(bpf_map_info)) {
        errno = EBADF;
        return -1;
    }
    auto* info = reinterpret_cast<bpf_map_info*>(attr->info.info);
    if (info == nullptr) {
        errno = EINVAL;
        return -1;
    }
    *info             = {};
    info->type        = spec->type;
    info->key_size    = spec->key_size;
    info->value_size  = spec->value_size;
    info->max_entries = spec->max_entries;
    return 0;
}

extern "C" int __real_fcntl(int fd, int command, ...);

extern "C" int __wrap_fcntl(int fd, int command, ...)
{
    if (command != F_DUPFD_CLOEXEC) {
        return __real_fcntl(fd, command);
    }
    if (hng_test_find_map_spec(fd) == nullptr || backing_fd < 0) {
        errno = EBADF;
        return -1;
    }
    const int copy = __real_fcntl(backing_fd, F_DUPFD_CLOEXEC, 0);
    if (copy >= 0) {
        duplicate_origins[copy] = fd;
    }
    return copy;
}

extern "C" int __wrap_bpf_map_lookup_elem(int fd, const void* key, void* value)
{
    if (key == nullptr || value == nullptr) {
        errno = EINVAL;
        return -1;
    }
    const auto found = duplicate_origins.find(fd);
    if (found == duplicate_origins.end()) {
        errno = EBADF;
        return -1;
    }
    auto* cells = static_cast<std::uint64_t*>(value);
    if (found->second == hng_test_last_kthread_reserve_failures_fd) {
        cells[0] = reserve_values[0];
        cells[1] = reserve_values[1];
        return 0;
    }
    errno = ENOENT;
    return -1;
}

extern "C" int __wrap_libbpf_num_possible_cpus(void) { return 2; }

int main()
{
    try {
        backing_fd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
        REQUIRE(backing_fd >= 0);
        TempTracefs tracefs;
        TempKallsyms kallsyms;
        REQUIRE(!tracefs.root.empty());
        REQUIRE(!kallsyms.file.empty());
        add_kthread_programs(tracefs);
        verify_line(tracefs.root, kallsyms.file);
        verify_prepare_failure_cleanup(tracefs.root, kallsyms.file);
        ::close(backing_fd);
        REQUIRE(hng_test_live_skeletons == 0);
        REQUIRE(hng_test_live_rings == 0);
        REQUIRE(hng_test_live_links == 0);
        REQUIRE(!hng_test_bad_cleanup_order);
        std::printf("PASS: collector kthread line, %d checks\n", checks);
        return 0;
    }
    catch (const std::exception& error) {
        if (backing_fd >= 0) {
            ::close(backing_fd);
        }
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        return 1;
    }
}
