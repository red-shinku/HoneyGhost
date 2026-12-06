/**
 * @file test_collector_net_line.cc
 * @brief net 采集线的记录解析、malformed 统计与 loader 合并测试。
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

constexpr const char* kSkeleton = "net_collector";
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
                               "hng_collector_net_tracefs_XXXXXX")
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
                               "hng_collector_net_kallsyms_XXXXXX")
                                  .string();
        if (::mkdtemp(pattern.data()) == nullptr) {
            return;
        }
        root = pattern;
        file = root / "kallsyms";
        std::ofstream output(file);
        output << "0000000000000000 T sock_create_kern\n";
        output << "0000000000000000 T sock_sendmsg\n";
    }

    ~TempKallsyms()
    {
        if (!root.empty()) {
            std::error_code error;
            std::filesystem::remove_all(root, error);
        }
    }
};

void add_net_programs(TempTracefs& tracefs)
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

net_event make_event(uint32_t subtype)
{
    net_event event{};
    event.hdr.head.ts_ns                = 9912345678901ULL;
    event.hdr.head.type                 = HNG_EVENT_NET;
    event.hdr.head.pid                  = 3311;
    event.hdr.head.tid                  = 3312;
    event.hdr.head.task_kind            = TASK_IO_WORKER;
    event.hdr.subtype                   = subtype;
    event.hdr.corr.id                   = 0x1f3a9c07e4b2ULL;
    event.hdr.corr.kind                 = CORR_KIND_SOCKET;
    event.hdr.corr.match_type           = CORR_MATCH_OBJECT;
    event.hdr.corr.initiator_pid        = 1234;
    event.hdr.corr.initiator_start_time = 99;
    std::memcpy(event.hdr.head.comm, "rpciod/3311", 12);
    switch (subtype) {
        case NET_SOCKET_CREATE:
            event.socket_create_event.creator_start_time = 12345;
            event.socket_create_event.sk_uid             = 0;
            event.socket_create_event.fd                 = -1;
            event.socket_create_event.family             = 2;
            event.socket_create_event.type               = 1;
            event.socket_create_event.protocol           = 6;
            event.socket_create_event.flags              = HNG_NET_F_KERN_SOCK;
            break;
        case NET_KERNEL_SEND:
            event.kernel_send_event.saddr[0]   = 0x0100007f;
            event.kernel_send_event.count      = 4096;
            event.kernel_send_event.sport      = 2049;
            event.kernel_send_event.dport      = 1234;
            event.kernel_send_event.protocol   = 6;
            event.kernel_send_event.state      = 1;
            event.kernel_send_event.family     = 2;
            event.kernel_send_event.addr_known = 1;
            break;
        case NET_CTRL_CHANGE:
            event.ctrl_change_event.source      = HNG_NET_CTRL_SRC_NETLINK;
            event.ctrl_change_event.nlmsg_type  = 0x0a06;
            event.ctrl_change_event.nlmsg_count = 3;
            event.ctrl_change_event.flags       = HNG_NET_CTRL_F_NFTABLES;
            break;
        default:
            break;
    }
    return event;
}

template <std::size_t N>
std::size_t serialize(const net_event& source, uint32_t subtype,
                      std::array<unsigned char, N>& bytes)
{
    const std::size_t record_size =
        hng::detail::RecordSize(hng::EventType::NET_EVENT, subtype);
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
    hng::EventChannel<net_event> channel(8);
    auto loader = hng::BpfLoaderFactory::create_net_probe(
        hng::BpfLoaderPaths(tracefs_root, kallsyms));
    REQUIRE(loader->prepare());
    REQUIRE(loader->stats().line == "net");
    const hng::NetProbeMaps maps = loader->maps();
    REQUIRE(maps.events_ringbuf().fd() >= 0);
    REQUIRE(maps.corr_config_map().fd() >= 0);
    REQUIRE(maps.sockets_map().fd() >= 0);
    NetEventCollector collector(channel.writer(), maps);

    REQUIRE(collector.stats().consumed == 0);
    REQUIRE(collector.stats().line == "net");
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
    REQUIRE(stats.line == "net");
    REQUIRE(stats.attached);
    reserve_values[0] = 4;
    reserve_values[1] = 5;
    stats             = collector.stats();
    REQUIRE(stats.reserve_failures == 9);

    auto* ring = hng_test_last_ring;
    alignas(net_event) std::array<unsigned char, sizeof(net_event)> record{};
    net_event source       = make_event(NET_KERNEL_SEND);
    const std::size_t size = serialize(source, NET_KERNEL_SEND, record);

    REQUIRE(ring->callback(nullptr, record.data(), size) == -EINVAL);
    REQUIRE(ring->callback(ring->context, nullptr, size) == -EINVAL);
    REQUIRE(channel.empty());

    std::uint64_t malformed_before = collector.stats().malformed;
    REQUIRE(ring->callback(ring->context, record.data(), 0) == 0);
    REQUIRE(ring->callback(ring->context, record.data(), size - 1) == 0);
    REQUIRE(ring->callback(ring->context, record.data(), size + 1) == 0);
    net_event foreign     = source;
    foreign.hdr.head.type = HNG_EVENT_WORKQUEUE;
    REQUIRE(ring->callback(ring->context, &foreign, size) == 0);
    foreign.hdr.head.type = HNG_EVENT_NET;
    foreign.hdr.subtype   = 99;
    REQUIRE(ring->callback(ring->context, &foreign, size) == 0);
    REQUIRE(channel.empty());
    REQUIRE(collector.stats().malformed == malformed_before + 5);

    const struct {
        uint32_t subtype;
        std::size_t payload_size;
    } cases[] = {
        {NET_SOCKET_CREATE, sizeof(struct net_socket_create_event)},
        {NET_KERNEL_SEND, sizeof(struct net_kernel_send_event)},
        {NET_CTRL_CHANGE, sizeof(struct net_ctrl_change_event)},
    };
    std::uint64_t consumed = 0;
    for (const auto& c : cases) {
        const std::size_t record_size =
            sizeof(struct net_event_head) + c.payload_size;
        REQUIRE(hng::detail::RecordSize(hng::EventType::NET_EVENT, c.subtype) ==
                record_size);
        net_event item              = make_event(c.subtype);
        const std::size_t item_size = serialize(item, c.subtype, record);
        REQUIRE(ring->callback(ring->context, record.data(), item_size) == 0);
        net_event received{};
        REQUIRE(channel.reader().try_pop(received));
        REQUIRE(std::memcmp(&received, record.data(), item_size) == 0);
        ++consumed;
    }
    REQUIRE(collector.stats().consumed == consumed);
    REQUIRE(hng::detail::RecordSize(hng::EventType::NET_EVENT, 99) == 0);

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
        add_net_programs(tracefs);
        verify_line(tracefs.root, kallsyms.file);
        ::close(backing_fd);
        backing_fd = -1;
        REQUIRE(hng_test_live_skeletons == 0);
        REQUIRE(hng_test_live_rings == 0);
        REQUIRE(hng_test_live_links == 0);
        REQUIRE(!hng_test_bad_cleanup_order);
        std::printf("PASS: collector net line, %d checks\n", checks);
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
