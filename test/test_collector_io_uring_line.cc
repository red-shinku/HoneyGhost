/**
 * @file test_collector_io_uring_line.cc
 * @brief io_uring 采集线的记录解析、malformed 统计与 loader 合并测试。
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

constexpr const char* kSkeleton = "io_uring_collector";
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
    return !group.empty() && !event.empty();
}

struct TempTracefs {
    std::filesystem::path root;

    TempTracefs()
    {
        std::string pattern = (std::filesystem::temp_directory_path() /
                               "hng_collector_io_uring_tracefs_XXXXXX")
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
                               "hng_collector_io_uring_kallsyms_XXXXXX")
                                  .string();
        if (::mkdtemp(pattern.data()) == nullptr) {
            return;
        }
        root = pattern;
        file = root / "kallsyms";
        std::ofstream output(file);
        output << "0000000000000000 T placeholder\n";
    }

    ~TempKallsyms()
    {
        if (!root.empty()) {
            std::error_code error;
            std::filesystem::remove_all(root, error);
        }
    }
};

void add_io_uring_programs(TempTracefs& tracefs)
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

io_uring_event make_event(uint32_t subtype)
{
    io_uring_event event{};
    event.hdr.head.ts_ns                = 9912345678901ULL;
    event.hdr.head.type                 = HNG_EVENT_IO_URING;
    event.hdr.head.pid                  = 3311;
    event.hdr.head.tid                  = 3312;
    event.hdr.head.task_kind            = TASK_IO_WORKER;
    event.hdr.subtype                   = subtype;
    event.hdr.ring_token                = 0x1234;
    event.hdr.corr.id                   = 0x1f3a9c07e4b2ULL;
    event.hdr.corr.kind                 = CORR_KIND_IO_URING_REQ;
    event.hdr.corr.match_type           = CORR_MATCH_PTR;
    event.hdr.corr.initiator_pid        = 1234;
    event.hdr.corr.initiator_start_time = 99;
    std::memcpy(event.hdr.head.comm, "iou-wrk-3311", 12);
    switch (subtype) {
        case IO_URING_RING_CREATE:
            event.ring_create_event.ring_fd        = 8;
            event.ring_create_event.sq_entries     = 64;
            event.ring_create_event.cq_entries     = 128;
            event.ring_create_event.flags          = 2;
            event.ring_create_event.sq_thread_idle = 1000;
            event.ring_create_event.sq_thread_pid  = 3311;
            break;
        case IO_URING_REGISTER:
            event.register_event.opcode      = 9;
            event.register_event.nr_files    = 2;
            event.register_event.watch_flags = 2;
            event.register_event.ret         = 0;
            break;
        case IO_URING_SUBMIT:
            event.submit_event.user_data     = 0xdeadbeef;
            event.submit_event.req_flags     = 0x10;
            event.submit_event.req_token     = 0x1f3a9c07e4b2ULL;
            event.submit_event.opcode        = 22;
            event.submit_event.ring_flags    = 2;
            event.submit_event.submitter_pid = 1234;
            break;
        case IO_URING_ASYNC_START:
            event.async_start_event.req_token   = 0x1f3a9c07e4b2ULL;
            event.async_start_event.issue_ts_ns = 111;
            event.async_start_event.worker_tid  = 3312;
            break;
        case IO_URING_COMPLETE:
            event.complete_event.req_token  = 0x1f3a9c07e4b2ULL;
            event.complete_event.latency_ns = 1234;
            event.complete_event.result     = 512;
            event.complete_event.opcode     = 22;
            break;
        default:
            break;
    }
    return event;
}

template <std::size_t N>
std::size_t serialize(const io_uring_event& source, uint32_t subtype,
                      std::array<unsigned char, N>& bytes)
{
    const std::size_t record_size =
        hng::detail::RecordSize(hng::EventType::IO_URING_EVENT, subtype);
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
    hng::EventChannel<io_uring_event> channel(8);
    auto loader = hng::BpfLoaderFactory::create_io_uring_probe(
        hng::BpfLoaderPaths(tracefs_root, kallsyms));
    REQUIRE(loader->prepare());
    REQUIRE(loader->stats().line == "io_uring");
    const hng::IoUringProbeMaps maps = loader->maps();
    REQUIRE(maps.events_ringbuf().fd() >= 0);
    REQUIRE(maps.corr_config_map().fd() >= 0);
    REQUIRE(maps.watch_map().fd() >= 0);
    IoUringEventCollector collector(channel.writer(), maps);

    REQUIRE(collector.stats().consumed == 0);
    REQUIRE(collector.stats().line == "io_uring");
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
    REQUIRE(stats.line == "io_uring");
    REQUIRE(stats.attached);
    reserve_values[0] = 4;
    reserve_values[1] = 5;
    stats             = collector.stats();
    REQUIRE(stats.reserve_failures == 9);

    auto* ring = hng_test_last_ring;
    alignas(io_uring_event) std::array<unsigned char, sizeof(io_uring_event)>
        record{};
    io_uring_event source  = make_event(IO_URING_SUBMIT);
    const std::size_t size = serialize(source, IO_URING_SUBMIT, record);

    REQUIRE(ring->callback(nullptr, record.data(), size) == -EINVAL);
    REQUIRE(ring->callback(ring->context, nullptr, size) == -EINVAL);
    REQUIRE(channel.empty());

    std::uint64_t malformed_before = collector.stats().malformed;
    REQUIRE(ring->callback(ring->context, record.data(), 0) == 0);
    REQUIRE(ring->callback(ring->context, record.data(), size - 1) == 0);
    REQUIRE(ring->callback(ring->context, record.data(), size + 1) == 0);
    io_uring_event foreign = source;
    foreign.hdr.head.type  = HNG_EVENT_WORKQUEUE;
    REQUIRE(ring->callback(ring->context, &foreign, size) == 0);
    foreign.hdr.head.type = HNG_EVENT_IO_URING;
    foreign.hdr.subtype   = 99;
    REQUIRE(ring->callback(ring->context, &foreign, size) == 0);
    REQUIRE(channel.empty());
    REQUIRE(collector.stats().malformed == malformed_before + 5);

    const struct {
        uint32_t subtype;
        std::size_t payload_size;
    } cases[] = {
        {IO_URING_RING_CREATE, sizeof(struct io_uring_ring_create_event)},
        {IO_URING_REGISTER, sizeof(struct io_uring_register_event)},
        {IO_URING_SUBMIT, sizeof(struct io_uring_submit_event)},
        {IO_URING_ASYNC_START, sizeof(struct io_uring_async_start_event)},
        {IO_URING_COMPLETE, sizeof(struct io_uring_complete_event)},
    };
    std::uint64_t consumed = 0;
    for (const auto& c : cases) {
        const std::size_t record_size =
            sizeof(struct io_uring_event_head) + c.payload_size;
        REQUIRE(hng::detail::RecordSize(hng::EventType::IO_URING_EVENT,
                                        c.subtype) == record_size);
        io_uring_event item         = make_event(c.subtype);
        const std::size_t item_size = serialize(item, c.subtype, record);
        REQUIRE(ring->callback(ring->context, record.data(), item_size) == 0);
        io_uring_event received{};
        REQUIRE(channel.reader().try_pop(received));
        REQUIRE(std::memcmp(&received, record.data(), item_size) == 0);
        ++consumed;
    }
    REQUIRE(collector.stats().consumed == consumed);
    REQUIRE(hng::detail::RecordSize(hng::EventType::IO_URING_EVENT, 99) == 0);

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
        add_io_uring_programs(tracefs);
        verify_line(tracefs.root, kallsyms.file);
        ::close(backing_fd);
        backing_fd = -1;
        REQUIRE(hng_test_live_skeletons == 0);
        REQUIRE(hng_test_live_rings == 0);
        REQUIRE(hng_test_live_links == 0);
        REQUIRE(!hng_test_bad_cleanup_order);
        std::printf("PASS: collector io_uring line, %d checks\n", checks);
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
