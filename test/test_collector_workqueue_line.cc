/**
 * @file test_collector_workqueue_line.cc
 * @brief workqueue 采集线的记录解析、malformed 统计与 loader 合并测试。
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

constexpr const char* kSkeleton = "workqueue_collector";
int backing_fd                  = -1;
std::map<int, int> duplicate_origins;
std::uint64_t reserve_values[2] = {0, 0};

bool split_tracepoint(const std::string& section, std::string& group,
                      std::string& event)
{
    constexpr std::string_view prefix = "tracepoint/";
    constexpr std::string_view probe  = "kprobe/";
    if (section.rfind(prefix, 0) == 0) {
        const std::size_t separator = section.find('/', prefix.size());
        if (separator == std::string::npos) {
            return false;
        }
        group = section.substr(prefix.size(), separator - prefix.size());
        event = section.substr(separator + 1);
        return !group.empty() && !event.empty();
    }
    if (section.rfind(probe, 0) == 0) {
        group = "kprobe";
        event = section.substr(probe.size());
        return !event.empty();
    }
    return false;
}

struct TempTracefs {
    std::filesystem::path root;

    TempTracefs()
    {
        std::string pattern = (std::filesystem::temp_directory_path() /
                               "hng_collector_workqueue_tracefs_XXXXXX")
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
                               "hng_collector_workqueue_kallsyms_XXXXXX")
                                  .string();
        if (::mkdtemp(pattern.data()) == nullptr) {
            return;
        }
        root = pattern;
        file = root / "kallsyms";
        write({"queue_delayed_work_on", "mod_delayed_work_on"});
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

void add_workqueue_programs(TempTracefs& tracefs)
{
    for (const std::string& section : hng_test_program_sections(kSkeleton)) {
        tracefs.add(section);
    }
}

void reset_stub()
{
    hng_test_open_failure      = false;
    hng_test_load_failure      = false;
    hng_test_attach_failure    = false;
    hng_test_ring_failure      = false;
    hng_test_bad_cleanup_order = false;
    hng_test_live_skeletons    = 0;
    hng_test_live_rings        = 0;
    hng_test_live_links        = 0;
    hng_test_next_fd           = 100;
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

workqueue_event make_event(uint32_t subtype)
{
    workqueue_event event{};
    event.hdr.head.ts_ns         = 9912345678901ULL;
    event.hdr.head.type          = HNG_EVENT_WORKQUEUE;
    event.hdr.head.pid           = 3311;
    event.hdr.head.tid           = 3312;
    event.hdr.head.task_kind     = TASK_KTHREAD;
    event.hdr.subtype            = static_cast<workqueue_event_type>(subtype);
    event.hdr.corr.id            = 0x1f3a9c07e4b2ULL;
    event.hdr.corr.kind          = CORR_KIND_WORK_ITEM;
    event.hdr.corr.match_type    = CORR_MATCH_PTR;
    event.hdr.corr.initiator_pid = 1234;
    event.hdr.corr.initiator_start_time = 99;
    std::memcpy(event.hdr.head.comm, "kworker/0:1", 11);
    switch (subtype) {
        case WORKQUEUE_ENQUEUE:
            std::memcpy(event.enqueue_event.wq_name, "kblockd", 7);
            event.enqueue_event.func_id = 0x1234;
            event.enqueue_event.req_cpu = 1;
            event.enqueue_event.cpu     = 2;
            event.enqueue_event.flags   = HNG_WQ_F_FROM_TIMER;
            break;
        case WORKQUEUE_EXECUTE_START:
            std::memcpy(event.execute_start_event.wq_name, "kblockd", 7);
            event.execute_start_event.func_id = 0x1234;
            event.execute_start_event.cpu     = 2;
            break;
        case WORKQUEUE_EXECUTE_END:
            event.execute_end_event.func_id     = 0x1234;
            event.execute_end_event.duration_ns = 1000;
            break;
        default:
            break;
    }
    return event;
}

template <std::size_t N>
std::size_t serialize(const workqueue_event& source, uint32_t subtype,
                      std::array<unsigned char, N>& bytes)
{
    const std::size_t record_size =
        hng::detail::RecordSize(hng::EventType::WORKQUEUE_EVENT, subtype);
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
    hng::EventChannel<workqueue_event> channel(4);
    auto loader = hng::BpfLoaderFactory::create_workqueue_probe(
        hng::BpfLoaderPaths(tracefs_root, kallsyms));
    REQUIRE(loader->prepare());
    REQUIRE(loader->stats().line == "workqueue");
    const hng::WorkqueueProbeMaps maps = loader->maps();
    REQUIRE(maps.events_ringbuf().fd() >= 0);
    REQUIRE(maps.corr_config_map().fd() >= 0);
    REQUIRE(maps.name_watch_map().fd() >= 0);
    WorkqueueEventCollector collector(channel.writer(), maps);

    REQUIRE(collector.stats().consumed == 0);
    REQUIRE(collector.stats().line == "workqueue");
    REQUIRE(collector.epoll_fd() == -1);
    REQUIRE(collector.prepare());
    REQUIRE(hng_test_live_skeletons == 1 && hng_test_live_rings == 1);
    REQUIRE(collector.epoll_fd() >= 0);
    REQUIRE(!collector.prepare());

    const int programs = static_cast<int>(hng_test_last_object->programs.size());
    REQUIRE(loader->attach());
    REQUIRE(loader->state() == hng::BpfProgramState::ATTACHED);
    REQUIRE(hng_test_live_links == programs);
    collector.mark_attached(true);

    hng::CollectorLineStats stats = collector.stats();
    REQUIRE(stats.line == "workqueue");
    REQUIRE(stats.attached);
    reserve_values[0] = 4;
    reserve_values[1] = 5;
    stats             = collector.stats();
    REQUIRE(stats.reserve_failures == 9);
    REQUIRE(stats.pending_lost == 0);

    auto* ring = hng_test_last_ring;
    alignas(workqueue_event) std::array<unsigned char, sizeof(workqueue_event)>
        record{};
    workqueue_event enqueue = make_event(WORKQUEUE_ENQUEUE);
    const std::size_t enqueue_size =
        serialize(enqueue, WORKQUEUE_ENQUEUE, record);

    REQUIRE(ring->callback(nullptr, record.data(), enqueue_size) == -EINVAL);
    REQUIRE(ring->callback(ring->context, nullptr, enqueue_size) == -EINVAL);
    REQUIRE(channel.empty());

    std::uint64_t malformed_before = collector.stats().malformed;
    REQUIRE(ring->callback(ring->context, record.data(), 0) == 0);
    REQUIRE(ring->callback(ring->context, record.data(), enqueue_size - 1) == 0);
    REQUIRE(ring->callback(ring->context, record.data(), enqueue_size + 1) == 0);
    workqueue_event foreign = enqueue;
    foreign.hdr.head.type   = HNG_EVENT_KTHREAD;
    REQUIRE(ring->callback(ring->context, &foreign, enqueue_size) == 0);
    foreign.hdr.head.type = HNG_EVENT_WORKQUEUE;
    foreign.hdr.subtype   = static_cast<workqueue_event_type>(99);
    REQUIRE(ring->callback(ring->context, &foreign, enqueue_size) == 0);
    REQUIRE(channel.empty());
    REQUIRE(collector.stats().malformed == malformed_before + 5);

    const struct {
        uint32_t subtype;
        std::size_t payload_size;
    } cases[] = {
        {WORKQUEUE_ENQUEUE, sizeof(struct workqueue_lifecycle_event)},
        {WORKQUEUE_EXECUTE_START, sizeof(struct workqueue_lifecycle_event)},
        {WORKQUEUE_EXECUTE_END, sizeof(struct workqueue_execute_end_event)},
    };
    std::uint64_t consumed = 0;
    for (const auto& c : cases) {
        const std::size_t record_size =
            sizeof(struct workqueue_event_head) + c.payload_size;
        REQUIRE(hng::detail::RecordSize(hng::EventType::WORKQUEUE_EVENT,
                                        c.subtype) == record_size);
        workqueue_event source = make_event(c.subtype);
        const std::size_t size = serialize(source, c.subtype, record);
        REQUIRE(ring->callback(ring->context, record.data(), size) == 0);
        workqueue_event received{};
        REQUIRE(channel.reader().try_pop(received));
        REQUIRE(std::memcmp(&received, record.data(), size) == 0);
        ++consumed;
    }
    REQUIRE(collector.stats().consumed == consumed);
    REQUIRE(hng::detail::RecordSize(hng::EventType::WORKQUEUE_EVENT, 99) == 0);

    loader->detach();
    REQUIRE(hng_test_live_links == 0);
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
    auto* cells          = static_cast<std::uint64_t*>(value);
    const int reserve_fd = hng_test_last_object->maps["reserve_failures"]->fd;
    if (found->second == reserve_fd) {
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
        add_workqueue_programs(tracefs);
        verify_line(tracefs.root, kallsyms.file);
        ::close(backing_fd);
        backing_fd = -1;
        REQUIRE(hng_test_live_skeletons == 0);
        REQUIRE(hng_test_live_rings == 0);
        REQUIRE(hng_test_live_links == 0);
        REQUIRE(!hng_test_bad_cleanup_order);
        std::printf("PASS: collector workqueue line, %d checks\n", checks);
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
