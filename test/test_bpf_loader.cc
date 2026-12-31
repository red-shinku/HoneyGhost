/**
 * @file test_bpf_loader.cc
 * @brief 六类探针的挂点检测、成组裁剪、加载生命周期、map 校验与资源释放测试。
 * @note 使用骨架与 libbpf 替身；只用于读取 map ABI，无特权。
 */
#include "agent/bpf_loader/include/bpf_loader_factory.hpp"
#include "agent/bpf_loader/include/io_uring_probe_loader.hpp"
#include "agent/bpf_loader/include/io_uring_probe_maps.hpp"
#include "agent/bpf_loader/include/kthread_probe_loader.hpp"
#include "agent/bpf_loader/include/net_probe_loader.hpp"
#include "agent/bpf_loader/include/net_probe_maps.hpp"
#include "agent/bpf_loader/include/kthread_probe_maps.hpp"
#include "agent/bpf_loader/include/syscall_probe_loader.hpp"
#include "agent/bpf_loader/include/umh_probe_loader.hpp"
#include "agent/bpf_loader/include/umh_probe_maps.hpp"
#include "agent/bpf_loader/include/syscall_probe_maps.hpp"
#include "agent/bpf_loader/include/workqueue_probe_loader.hpp"
#include "agent/bpf_loader/include/workqueue_probe_maps.hpp"
#include "agent/bpf_loader/src/probe_attach.hpp"
#include "test/fixtures/bpf_compat_stub.hpp"
#include "test/fixtures/bpf_loader_stub.hpp"

#include <linux/bpf.h>
#include <sys/syscall.h>

#include <algorithm>
#include <cerrno>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

int checks              = 0;
int map_info_calls      = 0;
int task_storage_checks = 0;
#define REQUIRE(expression)                                                   \
    do {                                                                      \
        ++checks;                                                             \
        if (!(expression))                                                    \
            throw std::runtime_error(std::string(#expression) + " at line " + \
                                     std::to_string(__LINE__));               \
    } while (false)

constexpr const char* kSkeleton          = "syscalls_collector";
constexpr const char* kKthreadSkeleton   = "kthread_collector";
constexpr const char* kIoUringSkeleton   = "io_uring_collector";
constexpr const char* kWorkqueueSkeleton = "workqueue_collector";
constexpr const char* kNetSkeleton       = "net_collector";
constexpr const char* kUmhSkeleton       = "umh_collector";

constexpr char kIoCreate[]               = "tracepoint/io_uring/io_uring_create";
constexpr char kIoRegister[]  = "tracepoint/io_uring/io_uring_register";
constexpr char kIoSubmitSqe[] = "tracepoint/io_uring/io_uring_submit_sqe";
constexpr char kIoSubmitReq[] = "tracepoint/io_uring/io_uring_submit_req";
constexpr char kIoComplete[]  = "tracepoint/io_uring/io_uring_complete";
constexpr char kIoFailed[]    = "tracepoint/io_uring/io_uring_req_failed";
constexpr char kIoAsync[]     = "tracepoint/io_uring/io_uring_queue_async_work";

template <class Action>
void require_logic_error(Action action)
{
    try {
        action();
    }
    catch (const std::logic_error&) {
        return;
    }
    throw std::runtime_error("expected std::logic_error");
}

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
                               "hng_bpf_loader_tracefs_XXXXXX")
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

    void remove(const std::string& section)
    {
        std::string group;
        std::string event;
        if (!split_tracepoint(section, group, event)) {
            return;
        }
        std::error_code error;
        std::filesystem::remove_all(root / "events" / group / event, error);
    }
};

struct TempKallsyms {
    std::filesystem::path root;
    std::filesystem::path file;

    TempKallsyms()
    {
        std::string pattern = (std::filesystem::temp_directory_path() /
                               "hng_bpf_loader_kallsyms_XXXXXX")
                                  .string();
        if (::mkdtemp(pattern.data()) == nullptr) {
            return;
        }
        root = pattern;
        file = root / "kallsyms";
        write({"wake_up_new_task", "kthread_create_on_node", "kernel_thread",
               "__set_task_comm", "queue_delayed_work_on", "mod_delayed_work_on",
               "delayed_work_timer_fn", "sock_create_kern", "sock_sendmsg",
               "call_usermodehelper_exec", "call_usermodehelper_exec_async",
               "____call_usermodehelper"});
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

void add_syscall_programs(TempTracefs& tracefs)
{
    for (const std::string& section : hng_test_program_sections(kSkeleton)) {
        tracefs.add(section);
    }
}

void add_kthread_programs(TempTracefs& tracefs)
{
    for (const std::string& section :
         hng_test_program_sections(kKthreadSkeleton)) {
        tracefs.add(section);
    }
}

void add_io_uring_programs(TempTracefs& tracefs)
{
    for (const std::string& section :
         hng_test_program_sections(kIoUringSkeleton)) {
        tracefs.add(section);
    }
}

void add_workqueue_programs(TempTracefs& tracefs)
{
    for (const std::string& section :
         hng_test_program_sections(kWorkqueueSkeleton)) {
        tracefs.add(section);
    }
}

void add_net_programs(TempTracefs& tracefs)
{
    for (const std::string& section : hng_test_program_sections(kNetSkeleton)) {
        tracefs.add(section);
    }
}

void add_umh_programs(TempTracefs& tracefs)
{
    for (const std::string& section : hng_test_program_sections(kUmhSkeleton)) {
        tracefs.add(section);
    }
}
bpf_program* find_program(const std::string& section)
{
    REQUIRE(hng_test_last_object != nullptr);
    for (bpf_program& program : hng_test_last_object->programs) {
        if (program.section == section) {
            return &program;
        }
    }
    return nullptr;
}

void reset_stub()
{
    hng::test::btf_check                      = {};
    hng::test::feature_check                  = {};
    map_info_calls                            = 0;
    task_storage_checks                       = 0;
    hng_test_load_calls                       = 0;
    hng_test_set_autoload_calls               = 0;
    hng_test_set_autocreate_calls             = 0;
    hng_test_set_autocreate_failure           = false;
    hng_test_wq_stack_enabled_at_load         = 0;
    hng_test_wq_name_enabled_at_load          = 0;
    hng_test_open_failure                     = false;
    hng_test_load_failure                     = false;
    hng_test_set_autoload_failure             = false;
    hng_test_attach_failure                   = false;
    hng_test_ring_failure                     = false;
    hng_test_bad_cleanup_order                = false;
    hng_test_live_skeletons                   = 0;
    hng_test_live_rings                       = 0;
    hng_test_live_links                       = 0;
    hng_test_next_fd                          = 100;
    hng_test_last_filter_fd                   = -1;
    hng_test_last_event_fd                    = -1;
    hng_test_last_reserve_failures_fd         = -1;
    hng_test_last_pending_lost_fd             = -1;
    hng_test_last_kthread_events_fd           = -1;
    hng_test_last_kthread_reserve_failures_fd = -1;
    hng_test_last_kthread_spawn_fd            = -1;
    hng_test_event_fd_override.reset();
    hng_test_filter_fd_override.reset();
    hng_test_pending_lost_fd_override.reset();
    hng_test_event_spec_override.reset();
    hng_test_filter_spec_override.reset();
    hng_test_reserve_spec_override.reset();
    hng_test_pending_spec_override.reset();
    hng_test_kthread_event_fd_override.reset();
    hng_test_kthread_reserve_fd_override.reset();
    hng_test_kthread_event_spec_override.reset();
    hng_test_kthread_reserve_spec_override.reset();
    hng_test_attach_failure_sections.clear();
    hng_test_map_specs.clear();
}

void verify_lifecycle(const hng::BpfLoaderPaths& paths)
{
    reset_stub();
    {
        auto loader = hng::BpfLoaderFactory::create_syscall_probe(paths);
        REQUIRE(loader->state() == hng::BpfProgramState::UNPREPARED);
        const hng::BpfProgramStats empty = loader->stats();
        REQUIRE(empty.line == "syscall");
        REQUIRE(empty.total_programs == 0 && empty.attached_programs == 0);
        REQUIRE(empty.skipped_probes == 0 && empty.attach_failed == 0);
        require_logic_error([&] { (void)loader->maps(); });

        hng_test_open_failure = true;
        REQUIRE(!loader->prepare());
        REQUIRE(loader->state() == hng::BpfProgramState::UNPREPARED);
        REQUIRE(hng_test_live_skeletons == 0);
        hng_test_open_failure = false;

        REQUIRE(loader->prepare());
        const std::uint64_t programs =
            hng_test_program_sections(kSkeleton).size();
        REQUIRE(loader->state() == hng::BpfProgramState::PREPARED);
        REQUIRE(hng_test_live_skeletons == 1 && hng_test_live_rings == 0);
        const hng::BpfProgramStats prepared = loader->stats();
        REQUIRE(prepared.line == "syscall");
        REQUIRE(prepared.total_programs == programs);
        REQUIRE(prepared.attached_programs == 0);
        REQUIRE(prepared.skipped_probes == 0);
        REQUIRE(prepared.attach_failed == 0);
        const hng::SyscallProbeMaps maps = loader->maps();
        REQUIRE(maps.events_ringbuf().fd() == hng_test_last_event_fd);
        REQUIRE(maps.reserve_failures_map().fd() ==
                hng_test_last_reserve_failures_fd);
        REQUIRE(maps.pending_lost_map().fd() == hng_test_last_pending_lost_fd);
        REQUIRE(maps.role_filter_map().fd() == hng_test_last_filter_fd);
        REQUIRE(maps.events_ringbuf().spec().type == BPF_MAP_TYPE_RINGBUF);
        REQUIRE(maps.role_filter_map().spec().key_size == 16);
        REQUIRE(maps.role_filter_map().spec().value_size ==
                sizeof(std::uint32_t));
        REQUIRE(maps.role_filter_map().spec().max_entries == 65536);
        REQUIRE(maps.reserve_failures_map().spec().type ==
                BPF_MAP_TYPE_PERCPU_ARRAY);
        REQUIRE(maps.pending_lost_map().spec().max_entries == 1);

        const int opens_before = hng_test_open_calls;
        REQUIRE(!loader->prepare());
        REQUIRE(hng_test_open_calls == opens_before);

        const int attaches_before = hng_test_attach_calls;
        REQUIRE(loader->attach());
        REQUIRE(loader->state() == hng::BpfProgramState::ATTACHED);
        REQUIRE(hng_test_attach_calls ==
                attaches_before + static_cast<int>(programs));
        REQUIRE(hng_test_live_links == static_cast<int>(programs));
        REQUIRE(loader->stats().attached_programs == programs);
        REQUIRE(!loader->attach());

        loader->detach();
        REQUIRE(loader->state() == hng::BpfProgramState::PREPARED);
        REQUIRE(hng_test_live_links == 0);
        REQUIRE(loader->stats().attached_programs == 0);
        loader->detach();
        REQUIRE(hng_test_live_links == 0);
    }
    REQUIRE(hng_test_live_skeletons == 0);
    REQUIRE(hng_test_live_links == 0);
    REQUIRE(!hng_test_bad_cleanup_order);
}

void verify_skips_missing_tracepoint()
{
    reset_stub();
    TempTracefs tracefs;
    TempKallsyms kallsyms;
    REQUIRE(!tracefs.root.empty());
    REQUIRE(!kallsyms.file.empty());
    add_syscall_programs(tracefs);
    const hng::BpfLoaderPaths paths{tracefs.root, kallsyms.file};
    const auto& sections      = hng_test_program_sections(kSkeleton);
    const std::string missing = "tracepoint/task/task_rename";
    tracefs.remove(missing);

    {
        auto loader = hng::BpfLoaderFactory::create_syscall_probe(paths);
        REQUIRE(loader->prepare());
        const auto programs = static_cast<std::uint64_t>(sections.size());
        REQUIRE(loader->stats().line == "syscall");
        REQUIRE(loader->stats().skipped_probes == 1);
        REQUIRE(loader->stats().total_programs == programs);
        bpf_program* skipped = find_program(missing);
        REQUIRE(skipped != nullptr && !skipped->autoload);

        REQUIRE(loader->attach());
        REQUIRE(loader->stats().attached_programs == programs - 1);
        REQUIRE(hng_test_live_links == static_cast<int>(programs) - 1);
        REQUIRE(!skipped->attached);
        loader->detach();
        REQUIRE(hng_test_live_links == 0);
    }
    REQUIRE(hng_test_live_skeletons == 0);
    REQUIRE(!hng_test_bad_cleanup_order);
}

void verify_umount_pair()
{
    const std::string enter = "tracepoint/syscalls/sys_enter_umount";
    const std::string exit  = "tracepoint/syscalls/sys_exit_umount";
    const auto& sections    = hng_test_program_sections(kSkeleton);
    REQUIRE(std::count(sections.begin(), sections.end(), enter) == 1);
    REQUIRE(std::count(sections.begin(), sections.end(), exit) == 1);
    REQUIRE(std::count(sections.begin(), sections.end(), enter + "2") == 0);
    REQUIRE(std::count(sections.begin(), sections.end(), exit + "2") == 0);

    for (const std::string& missing : {std::string{}, enter, exit}) {
        reset_stub();
        TempTracefs tracefs;
        TempKallsyms kallsyms;
        REQUIRE(!tracefs.root.empty());
        REQUIRE(!kallsyms.file.empty());
        add_syscall_programs(tracefs);
        if (!missing.empty()) {
            tracefs.remove(missing);
        }
        const bool enabled = missing.empty();
        const std::size_t skipped = enabled ? 0 : 2;
        {
            auto loader = hng::BpfLoaderFactory::create_syscall_probe(
                {tracefs.root, kallsyms.file});
            REQUIRE(loader->prepare());
            REQUIRE(loader->stats().skipped_probes == skipped);
            const auto* entry = find_program(enter);
            const auto* completion = find_program(exit);
            REQUIRE(entry && entry->autoload == enabled);
            REQUIRE(completion && completion->autoload == enabled);

            REQUIRE(loader->attach());
            REQUIRE(loader->stats().attached_programs ==
                    sections.size() - skipped);
            REQUIRE(entry->attached == enabled);
            REQUIRE(completion->attached == enabled);
        }
        REQUIRE(hng_test_live_skeletons == 0);
        REQUIRE(hng_test_live_links == 0);
        REQUIRE(!hng_test_bad_cleanup_order);
    }
}

void verify_attach_failure_accounting()
{
    reset_stub();
    TempTracefs tracefs;
    TempKallsyms kallsyms;
    REQUIRE(!tracefs.root.empty());
    REQUIRE(!kallsyms.file.empty());
    add_syscall_programs(tracefs);
    const hng::BpfLoaderPaths paths{tracefs.root, kallsyms.file};
    const auto& sections = hng_test_program_sections(kSkeleton);
    REQUIRE(sections.size() > 1);

    // 单程序挂载失败即整体失败：释放已挂链接，状态保持 PREPARED。
    {
        auto loader = hng::BpfLoaderFactory::create_syscall_probe(paths);
        REQUIRE(loader->prepare());
        const auto programs = static_cast<std::uint64_t>(sections.size());
        hng_test_attach_failure_sections = {sections[1]};
        REQUIRE(!loader->attach());
        REQUIRE(loader->state() == hng::BpfProgramState::PREPARED);
        REQUIRE(loader->stats().attach_failed == 1);
        REQUIRE(loader->stats().attached_programs == 0);
        REQUIRE(hng_test_live_links == 0);

        // 修正 mock 后可再次 attach；失败数保留累计值。
        hng_test_attach_failure_sections.clear();
        REQUIRE(loader->attach());
        REQUIRE(loader->state() == hng::BpfProgramState::ATTACHED);
        REQUIRE(loader->stats().attach_failed == 1);
        REQUIRE(loader->stats().attached_programs == programs);
        REQUIRE(hng_test_live_links == static_cast<int>(programs));

        loader->detach();
        REQUIRE(loader->state() == hng::BpfProgramState::PREPARED);
        REQUIRE(loader->stats().attached_programs == 0);
        REQUIRE(hng_test_live_links == 0);
        loader->detach();
        REQUIRE(hng_test_live_links == 0);
    }
    REQUIRE(hng_test_live_links == 0);

    {
        auto loader = hng::BpfLoaderFactory::create_syscall_probe(paths);
        REQUIRE(loader->prepare());
        const int programs      = static_cast<int>(sections.size());
        hng_test_attach_failure = true;
        REQUIRE(!loader->attach());
        REQUIRE(loader->state() == hng::BpfProgramState::PREPARED);
        REQUIRE(loader->stats().attach_failed ==
                static_cast<std::uint64_t>(programs));
        REQUIRE(loader->stats().attached_programs == 0);
        REQUIRE(hng_test_live_links == 0);

        hng_test_attach_failure = false;
        hng_test_attach_failure_sections.clear();
        REQUIRE(loader->attach());
        REQUIRE(loader->state() == hng::BpfProgramState::ATTACHED);
        REQUIRE(loader->stats().attach_failed ==
                static_cast<std::uint64_t>(programs));
        REQUIRE(hng_test_live_links == programs);
    }
    REQUIRE(hng_test_live_skeletons == 0);
    REQUIRE(hng_test_live_links == 0);
    REQUIRE(!hng_test_bad_cleanup_order);
}

void verify_map_validation_and_cleanup()
{
    reset_stub();
    TempTracefs tracefs;
    TempKallsyms kallsyms;
    REQUIRE(!tracefs.root.empty());
    REQUIRE(!kallsyms.file.empty());
    add_syscall_programs(tracefs);
    const hng::BpfLoaderPaths paths{tracefs.root, kallsyms.file};

    {
        auto loader = hng::BpfLoaderFactory::create_syscall_probe(paths);
        hng_test_load_failure = true;
        REQUIRE(!loader->prepare());
        REQUIRE(loader->state() == hng::BpfProgramState::UNPREPARED);
        REQUIRE(hng_test_live_skeletons == 0);
        hng_test_load_failure = false;
    }

    {
        hng_test_event_spec_override =
            hng_test_map_spec{BPF_MAP_TYPE_HASH, 4, 8, 1};
        auto loader = hng::BpfLoaderFactory::create_syscall_probe(paths);
        REQUIRE(!loader->prepare());
        REQUIRE(hng_test_live_skeletons == 0);
        hng_test_event_spec_override.reset();
    }

    {
        hng_test_reserve_spec_override =
            hng_test_map_spec{BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 2};
        auto loader = hng::BpfLoaderFactory::create_syscall_probe(paths);
        REQUIRE(!loader->prepare());
        REQUIRE(hng_test_live_skeletons == 0);
        hng_test_reserve_spec_override.reset();
    }

    {
        hng_test_pending_spec_override =
            hng_test_map_spec{BPF_MAP_TYPE_PERCPU_ARRAY, 4, 4, 1};
        auto loader = hng::BpfLoaderFactory::create_syscall_probe(paths);
        REQUIRE(!loader->prepare());
        REQUIRE(hng_test_live_skeletons == 0);
        hng_test_pending_spec_override.reset();
    }

    {
        hng_test_filter_spec_override =
            hng_test_map_spec{BPF_MAP_TYPE_HASH, 8, 4, 65536};
        auto loader = hng::BpfLoaderFactory::create_syscall_probe(paths);
        REQUIRE(!loader->prepare());
        REQUIRE(hng_test_live_skeletons == 0);
        hng_test_filter_spec_override.reset();
    }

    {
        hng_test_event_fd_override = -EBADF;
        auto loader = hng::BpfLoaderFactory::create_syscall_probe(paths);
        REQUIRE(!loader->prepare());
        REQUIRE(hng_test_live_skeletons == 0);
        hng_test_event_fd_override.reset();
    }

    // 失败后允许重新 prepare；成功路径仍会完整构造并释放资源。
    {
        auto loader = hng::BpfLoaderFactory::create_syscall_probe(paths);
        hng_test_load_failure = true;
        REQUIRE(!loader->prepare());
        hng_test_load_failure = false;
        REQUIRE(loader->prepare());
        REQUIRE(loader->state() == hng::BpfProgramState::PREPARED);
    }
    REQUIRE(hng_test_live_skeletons == 0);
    REQUIRE(!hng_test_bad_cleanup_order);
}

void verify_kthread_lifecycle()
{
    reset_stub();
    TempTracefs tracefs;
    TempKallsyms kallsyms;
    REQUIRE(!tracefs.root.empty());
    REQUIRE(!kallsyms.file.empty());
    add_kthread_programs(tracefs);
    const hng::BpfLoaderPaths paths{tracefs.root, kallsyms.file};
    const auto& sections = hng_test_program_sections(kKthreadSkeleton);
    const auto programs  = static_cast<std::uint64_t>(sections.size());

    {
        auto loader = hng::BpfLoaderFactory::create_kthread_probe(paths);
        REQUIRE(loader->state() == hng::BpfProgramState::UNPREPARED);
        REQUIRE(loader->stats().line == "kthread");
        require_logic_error([&] { (void)loader->maps(); });

        REQUIRE(loader->prepare());
        REQUIRE(loader->state() == hng::BpfProgramState::PREPARED);
        REQUIRE(hng_test_live_skeletons == 1 && hng_test_live_rings == 0);
        const hng::BpfProgramStats prepared = loader->stats();
        REQUIRE(prepared.line == "kthread");
        REQUIRE(prepared.total_programs == programs);
        REQUIRE(prepared.attached_programs == 0);
        REQUIRE(prepared.skipped_probes == 0);
        REQUIRE(prepared.attach_failed == 0);

        const hng::KthreadProbeMaps maps = loader->maps();
        REQUIRE(maps.events_ringbuf().fd() == hng_test_last_kthread_events_fd);
        REQUIRE(maps.reserve_failures_map().fd() ==
                hng_test_last_kthread_reserve_failures_fd);
        REQUIRE(maps.events_ringbuf().spec().type == BPF_MAP_TYPE_RINGBUF);
        REQUIRE(maps.reserve_failures_map().spec().type ==
                BPF_MAP_TYPE_PERCPU_ARRAY);
        REQUIRE(maps.reserve_failures_map().spec().key_size ==
                sizeof(std::uint32_t));
        REQUIRE(maps.reserve_failures_map().spec().value_size ==
                sizeof(std::uint64_t));
        REQUIRE(maps.reserve_failures_map().spec().max_entries == 1);

        const int attaches_before = hng_test_attach_calls;
        REQUIRE(loader->attach());
        REQUIRE(loader->state() == hng::BpfProgramState::ATTACHED);
        REQUIRE(hng_test_attach_calls ==
                attaches_before + static_cast<int>(programs));
        REQUIRE(hng_test_live_links == static_cast<int>(programs));
        REQUIRE(loader->stats().attached_programs == programs);

        loader->detach();
        REQUIRE(loader->state() == hng::BpfProgramState::PREPARED);
        REQUIRE(hng_test_live_links == 0);
        REQUIRE(loader->stats().attached_programs == 0);
    }
    REQUIRE(hng_test_live_skeletons == 0);
    REQUIRE(!hng_test_bad_cleanup_order);

    reset_stub();
    {
        hng_test_kthread_event_spec_override =
            hng_test_map_spec{BPF_MAP_TYPE_HASH, 4, 8, 1};
        auto loader = hng::BpfLoaderFactory::create_kthread_probe(paths);
        REQUIRE(!loader->prepare());
        REQUIRE(hng_test_live_skeletons == 0);
        hng_test_kthread_event_spec_override.reset();
    }
    {
        hng_test_kthread_reserve_spec_override =
            hng_test_map_spec{BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 2};
        auto loader = hng::BpfLoaderFactory::create_kthread_probe(paths);
        REQUIRE(!loader->prepare());
        REQUIRE(hng_test_live_skeletons == 0);
        hng_test_kthread_reserve_spec_override.reset();
    }
    REQUIRE(!hng_test_bad_cleanup_order);
}

void verify_io_uring_lifecycle()
{
    reset_stub();
    TempTracefs tracefs;
    TempKallsyms kallsyms;
    REQUIRE(!tracefs.root.empty());
    REQUIRE(!kallsyms.file.empty());
    add_io_uring_programs(tracefs);
    const hng::BpfLoaderPaths paths{tracefs.root, kallsyms.file};
    const auto programs = static_cast<std::uint64_t>(
        hng_test_program_sections(kIoUringSkeleton).size());

    {
        auto loader = hng::BpfLoaderFactory::create_io_uring_probe(paths);
        REQUIRE(loader->state() == hng::BpfProgramState::UNPREPARED);
        REQUIRE(loader->stats().line == "io_uring");
        require_logic_error([&] { (void)loader->maps(); });
        REQUIRE(loader->prepare());
        REQUIRE(loader->state() == hng::BpfProgramState::PREPARED);
        REQUIRE(hng_test_live_skeletons == 1 && hng_test_live_rings == 0);
        const hng::BpfProgramStats prepared = loader->stats();
        REQUIRE(prepared.line == "io_uring");
        REQUIRE(prepared.total_programs == programs);
        REQUIRE(prepared.skipped_probes == 1);
        REQUIRE(task_storage_checks == 0);
        REQUIRE(hng_test_last_object->maps.count("hng_corr_task_stack") == 0);
        auto* sqe = find_program(kIoSubmitSqe);
        auto* req = find_program(kIoSubmitReq);
        REQUIRE(req && req->autoload && sqe && !sqe->autoload);

        const hng::IoUringProbeMaps maps = loader->maps();
        REQUIRE(maps.events_ringbuf().spec().type == BPF_MAP_TYPE_RINGBUF);
        REQUIRE(maps.reserve_failures_map().spec().max_entries == 1);
        REQUIRE(maps.role_filter_map().spec().max_entries == 65536);
        REQUIRE(maps.corr_config_map().spec().type == BPF_MAP_TYPE_ARRAY);
        REQUIRE(maps.counters_map().spec().max_entries == 16);
        REQUIRE(maps.watch_map().spec().type == BPF_MAP_TYPE_LRU_HASH);
        REQUIRE(maps.watch_map().spec().max_entries == 4096);
        REQUIRE(maps.rings_map().spec().type == BPF_MAP_TYPE_LRU_HASH);
        REQUIRE(maps.rings_map().spec().value_size == 96);
        REQUIRE(maps.reqs_map().spec().max_entries == 4096);

        REQUIRE(loader->attach());
        REQUIRE(loader->state() == hng::BpfProgramState::ATTACHED);
        REQUIRE(loader->stats().attached_programs == programs - 1);
        REQUIRE(req->attached && !sqe->attached);
        loader->detach();
        REQUIRE(loader->state() == hng::BpfProgramState::PREPARED);
        REQUIRE(hng_test_live_links == 0);
    }
    REQUIRE(hng_test_live_skeletons == 0);
    REQUIRE(hng_test_map_specs.empty());
    REQUIRE(!hng_test_bad_cleanup_order);
}

void verify_workqueue_lifecycle()
{
    reset_stub();
    TempTracefs tracefs;
    TempKallsyms kallsyms;
    REQUIRE(!tracefs.root.empty());
    REQUIRE(!kallsyms.file.empty());
    add_workqueue_programs(tracefs);
    const hng::BpfLoaderPaths paths{tracefs.root, kallsyms.file};
    const auto programs = static_cast<std::uint64_t>(
        hng_test_program_sections(kWorkqueueSkeleton).size());

    {
        auto loader = hng::BpfLoaderFactory::create_workqueue_probe(paths);
        REQUIRE(loader->state() == hng::BpfProgramState::UNPREPARED);
        REQUIRE(loader->stats().line == "workqueue");
        require_logic_error([&] { (void)loader->maps(); });
        REQUIRE(loader->prepare());
        REQUIRE(loader->state() == hng::BpfProgramState::PREPARED);
        REQUIRE(hng_test_live_skeletons == 1 && hng_test_live_rings == 0);
        const hng::BpfProgramStats prepared = loader->stats();
        REQUIRE(prepared.line == "workqueue");
        REQUIRE(prepared.total_programs == programs);
        REQUIRE(prepared.skipped_probes == 0);
        REQUIRE(hng_test_set_autocreate_calls == 0);
        REQUIRE(hng_test_wq_stack_enabled_at_load == 1);
        REQUIRE(hng_test_wq_name_enabled_at_load == 1);
        REQUIRE(task_storage_checks == 1);

        const hng::WorkqueueProbeMaps maps = loader->maps();
        REQUIRE(maps.events_ringbuf().spec().type == BPF_MAP_TYPE_RINGBUF);
        REQUIRE(maps.reserve_failures_map().spec().max_entries == 1);
        REQUIRE(maps.role_filter_map().spec().max_entries == 65536);
        REQUIRE(maps.corr_config_map().spec().type == BPF_MAP_TYPE_ARRAY);
        REQUIRE(maps.counters_map().spec().max_entries == 16);
        REQUIRE(maps.name_watch_map().spec().type == BPF_MAP_TYPE_LPM_TRIE);
        REQUIRE(maps.func_watch_map().spec().max_entries == 8192);
        REQUIRE(maps.page_watch_map().spec().type == BPF_MAP_TYPE_HASH);
        REQUIRE(maps.page_watch_map().spec().max_entries == 8192);

        REQUIRE(loader->attach());
        REQUIRE(loader->state() == hng::BpfProgramState::ATTACHED);
        REQUIRE(loader->stats().attached_programs == programs);
        loader->detach();
        REQUIRE(loader->state() == hng::BpfProgramState::PREPARED);
    }
    REQUIRE(hng_test_live_skeletons == 0);
    REQUIRE(!hng_test_bad_cleanup_order);
}

void verify_workqueue_without_stack()
{
    reset_stub();
    TempTracefs tracefs;
    TempKallsyms kallsyms;
    REQUIRE(!tracefs.root.empty() && !kallsyms.file.empty());
    add_workqueue_programs(tracefs);
    const hng::BpfLoaderPaths paths{tracefs.root, kallsyms.file};
    const auto programs = hng_test_program_sections(kWorkqueueSkeleton).size();
    const auto require_clean = [] {
        REQUIRE(hng_test_live_skeletons == 0 && hng_test_live_links == 0);
        REQUIRE(hng_test_map_specs.empty() && !hng_test_bad_cleanup_order);
    };

    hng::test::btf_check = [](std::string_view line, auto& caps) {
        REQUIRE(line == "workqueue");
        caps.workqueue_no_stack_reason = "missing task storage type";
        caps.workqueue_name_available  = false;
    };
    hng_test_set_autocreate_failure = true;
    {
        auto loader = hng::BpfLoaderFactory::create_workqueue_probe(paths);
        REQUIRE(!loader->prepare());
        REQUIRE(loader->state() == hng::BpfProgramState::UNPREPARED);
        REQUIRE(hng_test_set_autocreate_calls == 1);
        REQUIRE(hng_test_load_calls == 0 && map_info_calls == 0);
        require_logic_error([&] { (void)loader->maps(); });
        require_clean();

        hng_test_set_autocreate_failure = false;
        hng_test_load_failure           = true;
        REQUIRE(!loader->prepare());
        REQUIRE(loader->state() == hng::BpfProgramState::UNPREPARED);
        REQUIRE(hng_test_set_autocreate_calls == 2 && hng_test_load_calls == 1);
        REQUIRE(map_info_calls == 0);
        require_clean();

        hng_test_load_failure = false;
        REQUIRE(loader->prepare());
        REQUIRE(loader->state() == hng::BpfProgramState::PREPARED);
        REQUIRE(hng_test_set_autocreate_calls == 3 && hng_test_load_calls == 2);
        REQUIRE(hng_test_wq_stack_enabled_at_load == 0);
        REQUIRE(hng_test_wq_name_enabled_at_load == 0);
        const auto* stack = hng_test_last_object->maps.at("hng_corr_task_stack");
        REQUIRE(!stack->autocreate && bpf_map__fd(stack) < 0);
        REQUIRE(task_storage_checks == 0 && map_info_calls > 0);
        REQUIRE(loader->maps().events_ringbuf().fd() >= 0);
        REQUIRE(loader->stats().skipped_probes == 0);
        REQUIRE(loader->attach());
        REQUIRE(loader->stats().attached_programs == programs);
    }
    require_clean();
    reset_stub();
}

void verify_net_lifecycle()
{
    reset_stub();
    TempTracefs tracefs;
    TempKallsyms kallsyms;
    REQUIRE(!tracefs.root.empty());
    REQUIRE(!kallsyms.file.empty());
    add_net_programs(tracefs);
    const hng::BpfLoaderPaths paths{tracefs.root, kallsyms.file};
    const auto programs = static_cast<std::uint64_t>(
        hng_test_program_sections(kNetSkeleton).size());

    {
        auto loader = hng::BpfLoaderFactory::create_net_probe(paths);
        REQUIRE(loader->state() == hng::BpfProgramState::UNPREPARED);
        REQUIRE(loader->stats().line == "net");
        require_logic_error([&] { (void)loader->maps(); });
        REQUIRE(loader->prepare());
        REQUIRE(loader->state() == hng::BpfProgramState::PREPARED);
        REQUIRE(hng_test_live_skeletons == 1 && hng_test_live_rings == 0);
        const hng::BpfProgramStats prepared = loader->stats();
        REQUIRE(prepared.line == "net");
        REQUIRE(prepared.total_programs == programs);
        REQUIRE(prepared.skipped_probes == 0);
        REQUIRE(prepared.attach_failed == 0);

        const hng::NetProbeMaps maps = loader->maps();
        REQUIRE(maps.events_ringbuf().spec().type == BPF_MAP_TYPE_RINGBUF);
        REQUIRE(maps.reserve_failures_map().spec().max_entries == 1);
        REQUIRE(maps.role_filter_map().spec().max_entries == 65536);
        REQUIRE(maps.corr_config_map().spec().type == BPF_MAP_TYPE_ARRAY);
        REQUIRE(maps.counters_map().spec().max_entries == 16);
        REQUIRE(maps.sockets_map().spec().type == BPF_MAP_TYPE_LRU_HASH);
        REQUIRE(maps.sockets_map().spec().value_size == 96);
        REQUIRE(maps.sockets_map().spec().max_entries == 4096);
        REQUIRE(maps.create_map().spec().type == BPF_MAP_TYPE_LRU_HASH);
        REQUIRE(maps.create_map().spec().value_size == 32);
        REQUIRE(maps.create_map().spec().max_entries == 1024);

        REQUIRE(loader->attach());
        REQUIRE(loader->state() == hng::BpfProgramState::ATTACHED);
        REQUIRE(loader->stats().attached_programs == programs);
        REQUIRE(hng_test_live_links == static_cast<int>(programs));
        loader->detach();
        REQUIRE(loader->state() == hng::BpfProgramState::PREPARED);
        REQUIRE(hng_test_live_links == 0);
    }
    REQUIRE(hng_test_live_skeletons == 0);
    REQUIRE(!hng_test_bad_cleanup_order);

    // 缺少 inet_sock_set_state tracepoint 只关闭对应程序。
    {
        tracefs.remove("tracepoint/sock/inet_sock_set_state");
        auto loader = hng::BpfLoaderFactory::create_net_probe(paths);
        REQUIRE(loader->prepare());
        REQUIRE(loader->stats().skipped_probes == 1);
        REQUIRE(loader->attach());
        REQUIRE(loader->stats().attached_programs == programs - 1);
        loader->detach();
    }
    REQUIRE(hng_test_live_skeletons == 0);
    REQUIRE(!hng_test_bad_cleanup_order);

    // 缺少 kprobe 符号只关闭对应程序，其余 tracepoint 程序仍挂载。
    {
        kallsyms.write({"placeholder"});
        auto loader = hng::BpfLoaderFactory::create_net_probe(paths);
        REQUIRE(loader->prepare());
        REQUIRE(loader->stats().skipped_probes == 4);
        REQUIRE(loader->attach());
        REQUIRE(loader->stats().attached_programs == programs - 4);
        loader->detach();
    }
    REQUIRE(hng_test_live_skeletons == 0);
    REQUIRE(!hng_test_bad_cleanup_order);
}

template <class Loader>
void require_disabled(Loader& loader, const char* skeleton)
{
    const int loads      = hng_test_load_calls;
    const int changes    = hng_test_set_autoload_calls;
    const int map_checks = map_info_calls;
    REQUIRE(loader->prepare());
    REQUIRE(loader->state() == hng::BpfProgramState::DISABLED);
    REQUIRE(loader->stats().total_programs ==
            hng_test_program_sections(skeleton).size());
    REQUIRE(loader->stats().skipped_probes == loader->stats().total_programs);
    REQUIRE(loader->stats().attached_programs == 0);
    REQUIRE(loader->stats().attach_failed == 0);
    REQUIRE(hng_test_load_calls == loads);
    REQUIRE(hng_test_set_autoload_calls == changes);
    REQUIRE(map_info_calls == map_checks);
    REQUIRE(hng_test_live_skeletons == 0);
    REQUIRE(hng_test_live_links == 0);
    require_logic_error([&] { (void)loader->maps(); });
    REQUIRE(!loader->attach());
    loader->detach();
    REQUIRE(loader->state() == hng::BpfProgramState::DISABLED);
}

void verify_umh_lifecycle()
{
    reset_stub();
    TempTracefs tracefs;
    TempKallsyms kallsyms;
    REQUIRE(!tracefs.root.empty());
    REQUIRE(!kallsyms.file.empty());
    add_umh_programs(tracefs);
    const hng::BpfLoaderPaths paths{tracefs.root, kallsyms.file};
    const auto programs = static_cast<std::uint64_t>(
        hng_test_program_sections(kUmhSkeleton).size());

    {
        auto loader = hng::BpfLoaderFactory::create_umh_probe(paths);
        REQUIRE(loader->state() == hng::BpfProgramState::UNPREPARED);
        REQUIRE(loader->stats().line == "umh");
        require_logic_error([&] { (void)loader->maps(); });
        REQUIRE(loader->prepare());
        REQUIRE(loader->state() == hng::BpfProgramState::PREPARED);
        REQUIRE(hng_test_live_skeletons == 1 && hng_test_live_rings == 0);
        const hng::BpfProgramStats prepared = loader->stats();
        REQUIRE(prepared.line == "umh");
        REQUIRE(prepared.total_programs == programs);
        REQUIRE(prepared.skipped_probes == 1);
        auto* async  = find_program("kprobe/call_usermodehelper_exec_async");
        auto* legacy = find_program("kprobe/____call_usermodehelper");
        REQUIRE(async && async->autoload);
        REQUIRE(legacy && !legacy->autoload);
        REQUIRE(prepared.attach_failed == 0);

        const hng::UmhProbeMaps maps = loader->maps();
        REQUIRE(maps.events_ringbuf().spec().type == BPF_MAP_TYPE_RINGBUF);
        REQUIRE(maps.reserve_failures_map().spec().max_entries == 1);
        REQUIRE(maps.role_filter_map().spec().max_entries == 65536);
        REQUIRE(maps.corr_config_map().spec().type == BPF_MAP_TYPE_ARRAY);
        REQUIRE(maps.counters_map().spec().max_entries == 16);
        REQUIRE(maps.requests_map().spec().type == BPF_MAP_TYPE_LRU_HASH);
        REQUIRE(maps.requests_map().spec().value_size == 120);
        REQUIRE(maps.requests_map().spec().max_entries == 256);
        REQUIRE(maps.children_map().spec().key_size == sizeof(std::uint32_t));
        REQUIRE(maps.children_map().spec().value_size == 80);
        REQUIRE(maps.soft_match_map().spec().key_size == sizeof(std::uint64_t));
        REQUIRE(maps.soft_match_map().spec().value_size == 80);

        REQUIRE(loader->attach());
        REQUIRE(loader->state() == hng::BpfProgramState::ATTACHED);
        REQUIRE(loader->stats().attached_programs == programs - 1);
        REQUIRE(hng_test_live_links == static_cast<int>(programs) - 1);
        REQUIRE(async->attached && !legacy->attached);
        loader->detach();
        REQUIRE(loader->state() == hng::BpfProgramState::PREPARED);
        REQUIRE(hng_test_live_links == 0);
    }
    REQUIRE(hng_test_live_skeletons == 0);
    REQUIRE(!hng_test_bad_cleanup_order);

    // 实测样本只有 async，缺少旧符号不影响请求、出生、落地。
    {
        kallsyms.write(
            {"call_usermodehelper_exec", "call_usermodehelper_exec_async"});
        auto loader = hng::BpfLoaderFactory::create_umh_probe(paths);
        REQUIRE(loader->prepare());
        REQUIRE(loader->stats().skipped_probes == 1);
        auto* request = find_program("kprobe/call_usermodehelper_exec");
        auto* async   = find_program("kprobe/call_usermodehelper_exec_async");
        auto* legacy  = find_program("kprobe/____call_usermodehelper");
        REQUIRE(request && request->autoload);
        REQUIRE(async && async->autoload);
        REQUIRE(legacy && !legacy->autoload);
        REQUIRE(loader->attach());
        REQUIRE(loader->stats().attached_programs == programs - 1);
        REQUIRE(request->attached && !legacy->attached && async->attached);
        loader->detach();
    }
    {
        tracefs.remove("tracepoint/sched/sched_process_exec");
        auto loader = hng::BpfLoaderFactory::create_umh_probe(paths);
        require_disabled(loader, kUmhSkeleton);
    }
    add_umh_programs(tracefs);
    // 旧符号存在不等于已经验证其子任务语义。
    {
        kallsyms.write({"call_usermodehelper_exec", "____call_usermodehelper"});
        auto loader = hng::BpfLoaderFactory::create_umh_probe(paths);
        require_disabled(loader, kUmhSkeleton);
    }
    for (const auto* symbol :
         {"call_usermodehelper_exec", "call_usermodehelper_exec_async"}) {
        kallsyms.write({symbol});
        auto loader = hng::BpfLoaderFactory::create_umh_probe(paths);
        require_disabled(loader, kUmhSkeleton);
    }
    REQUIRE(hng_test_live_skeletons == 0);
    REQUIRE(!hng_test_bad_cleanup_order);
}

void verify_dependency_groups()
{
    using hng::detail::KernelCapabilities;
    using hng::detail::make_probe_plan;
    const auto check = [](const char* line, const char* skeleton,
                          const std::vector<std::string>& group,
                          const std::vector<std::string>& dependents = {}) {
        KernelCapabilities caps;
        for (const auto& section : hng_test_program_sections(skeleton)) {
            caps.sections.emplace(section, true);
        }
        for (const auto& missing : group) {
            caps.sections.at(missing) = false;
            const auto plan           = make_probe_plan(line, caps);
            REQUIRE(plan.error.empty());
            REQUIRE(plan.disabled.size() == group.size() + dependents.size());
            REQUIRE(plan.enabled() ==
                    (plan.disabled.size() < caps.sections.size()));
            for (const auto& item : group) {
                REQUIRE(!plan.disabled.at(item).empty());
            }
            for (const auto& item : dependents) {
                REQUIRE(!plan.disabled.at(item).empty());
            }
            caps.sections.at(missing) = true;
        }
    };
    check("syscall", kSkeleton,
          {"tracepoint/syscalls/sys_enter_openat",
           "tracepoint/syscalls/sys_exit_openat"});
    check("syscall", kSkeleton,
          {"tracepoint/module/module_load", "tracepoint/module/module_free"});
    check("kthread", kKthreadSkeleton,
          {"kprobe/kthread_create_on_node", "kprobe/kernel_thread"});
    check("kthread", kKthreadSkeleton, {"kprobe/__set_task_comm"});
    KernelCapabilities io;
    for (const auto& section : hng_test_program_sections(kIoUringSkeleton)) {
        io.sections.emplace(section, true);
    }
    for (const auto* missing : {kIoComplete, kIoFailed}) {
        io.sections.at(missing) = false;
        const auto plan         = make_probe_plan("io_uring", io);
        REQUIRE(plan.enabled() && plan.disabled.size() == 5);
        for (const auto* section :
             {kIoSubmitSqe, kIoSubmitReq, kIoComplete, kIoFailed, kIoAsync}) {
            REQUIRE(!plan.disabled.at(section).empty());
        }
        io.sections.at(missing) = true;
    }
    for (const auto* missing : {kIoAsync, kIoRegister}) {
        io.sections.at(missing) = false;
        const auto plan         = make_probe_plan("io_uring", io);
        REQUIRE(plan.enabled() && plan.disabled.size() == 2);
        REQUIRE(plan.disabled.count(missing) == 1);
        REQUIRE(plan.disabled.count(kIoSubmitSqe) == 1);
        io.sections.at(missing) = true;
    }
    check("workqueue", kWorkqueueSkeleton,
          {"kprobe/queue_delayed_work_on", "kprobe/mod_delayed_work_on",
           "kprobe/delayed_work_timer_fn"});
    check("net", kNetSkeleton,
          {"kprobe/sock_create_kern", "kretprobe/sock_create_kern"});
    check("net", kNetSkeleton, {"tracepoint/syscalls/sys_enter_sendmsg"});
    check("net", kNetSkeleton, {"tracepoint/syscalls/sys_enter_setsockopt"});
    REQUIRE(!make_probe_plan("unknown", {}).error.empty());
}

void verify_disabled_lines()
{
    reset_stub();
    TempTracefs tracefs;
    TempKallsyms kallsyms;
    REQUIRE(!tracefs.root.empty() && !kallsyms.file.empty());
    const hng::BpfLoaderPaths paths{tracefs.root, kallsyms.file};
    add_io_uring_programs(tracefs);
    tracefs.remove("tracepoint/io_uring/io_uring_create");
    auto iou = hng::BpfLoaderFactory::create_io_uring_probe(paths);
    require_disabled(iou, kIoUringSkeleton);
    for (const auto* section : {"tracepoint/workqueue/workqueue_queue_work",
                                "tracepoint/workqueue/workqueue_execute_start",
                                "tracepoint/workqueue/workqueue_execute_end"}) {
        add_workqueue_programs(tracefs);
        tracefs.remove(section);
        auto wq = hng::BpfLoaderFactory::create_workqueue_probe(paths);
        require_disabled(wq, kWorkqueueSkeleton);
    }
    auto no_exit = hng::BpfLoaderFactory::create_kthread_probe(paths);
    require_disabled(no_exit, kKthreadSkeleton);
    add_kthread_programs(tracefs);
    kallsyms.write(
        {"kernel_thread", "kthread_create_on_node", "__set_task_comm"});
    auto no_birth = hng::BpfLoaderFactory::create_kthread_probe(paths);
    require_disabled(no_birth, kKthreadSkeleton);
    auto no_points = hng::BpfLoaderFactory::create_net_probe(paths);
    require_disabled(no_points, kNetSkeleton);
}

void verify_capability_stages()
{
    using hng::detail::KernelCapabilities;
    using hng::detail::make_probe_plan;
    using hng::test::btf_check;
    using hng::test::feature_check;
    reset_stub();
    TempTracefs tracefs;
    TempKallsyms kallsyms;
    REQUIRE(!tracefs.root.empty() && !kallsyms.file.empty());
    const hng::BpfLoaderPaths paths{tracefs.root, kallsyms.file};
    add_io_uring_programs(tracefs);
    const auto verify_selection = [&](const char* submit) {
        {
            auto loader = hng::BpfLoaderFactory::create_io_uring_probe(paths);
            REQUIRE(loader->prepare());
            REQUIRE(loader->state() == hng::BpfProgramState::PREPARED);
            REQUIRE(task_storage_checks == 0);
            REQUIRE(loader->stats().skipped_probes == (submit ? 1U : 5U));
            REQUIRE(loader->attach());
            REQUIRE(loader->stats().attached_programs == (submit ? 6U : 2U));
            for (const auto* section :
                 {kIoCreate, kIoRegister, kIoSubmitSqe, kIoSubmitReq, kIoComplete,
                  kIoFailed, kIoAsync}) {
                const bool enabled =
                    section == kIoCreate || section == kIoRegister ||
                    (submit && (section == submit || section == kIoComplete ||
                                section == kIoFailed || section == kIoAsync));
                auto* program = find_program(section);
                REQUIRE(program && program->autoload == enabled);
                REQUIRE(program->attached == enabled);
            }
        }
        REQUIRE(hng_test_live_skeletons == 0 && hng_test_live_links == 0);
        REQUIRE(hng_test_map_specs.empty() && !hng_test_bad_cleanup_order);
    };

    verify_selection(kIoSubmitReq);
    tracefs.remove(kIoSubmitReq);
    verify_selection(kIoSubmitSqe);
    tracefs.remove(kIoSubmitSqe);
    verify_selection(nullptr);
    tracefs.add(kIoSubmitReq);
    verify_selection(kIoSubmitReq);
    tracefs.add(kIoSubmitSqe);

    btf_check = [](std::string_view line, KernelCapabilities& caps) {
        REQUIRE(line == "io_uring");
        REQUIRE(caps.sections.at(kIoSubmitSqe) && caps.sections.at(kIoSubmitReq));
        caps.sections.at(kIoSubmitReq) = false;
        caps.reasons.emplace(kIoSubmitReq, "missing submit_req.req");
    };
    feature_check = [](std::string_view line, KernelCapabilities& caps) {
        REQUIRE(line == "io_uring");
        const auto plan = make_probe_plan(line, caps);
        REQUIRE(plan.disabled.at(kIoSubmitReq) == "missing submit_req.req");
        REQUIRE(plan.disabled.count(kIoSubmitSqe) == 0);
    };
    verify_selection(kIoSubmitSqe);

    btf_check = [](std::string_view, KernelCapabilities& caps) {
        caps.sections.at(kIoComplete) = false;
        caps.reasons.emplace(kIoComplete, "missing complete.req");
    };
    feature_check = [](std::string_view line, KernelCapabilities& caps) {
        const auto plan = make_probe_plan(line, caps);
        REQUIRE(plan.disabled.at(kIoComplete) == "missing complete.req");
        for (const auto* section :
             {kIoSubmitSqe, kIoSubmitReq, kIoFailed, kIoAsync}) {
            REQUIRE(!caps.sections.at(section));
            REQUIRE(!plan.disabled.at(section).empty());
        }
    };
    verify_selection(nullptr);

    int btf_calls = 0, feature_calls = 0;
    btf_check = [&](std::string_view, KernelCapabilities& caps) {
        ++btf_calls;
        caps.sections.at(kIoCreate) = false;
        caps.reasons.emplace(kIoCreate, "missing ring type");
    };
    feature_check = [&](std::string_view, KernelCapabilities&) {
        ++feature_calls;
    };
    tracefs.remove(kIoCreate);
    auto no_hook = hng::BpfLoaderFactory::create_io_uring_probe(paths);
    require_disabled(no_hook, kIoUringSkeleton);
    REQUIRE(btf_calls == 0 && feature_calls == 0);
    tracefs.add(kIoCreate);
    auto no_type = hng::BpfLoaderFactory::create_io_uring_probe(paths);
    require_disabled(no_type, kIoUringSkeleton);
    REQUIRE(btf_calls == 1 && feature_calls == 0);

    btf_check     = {};
    feature_check = [](std::string_view, KernelCapabilities& caps) {
        caps.sections.at(kIoComplete) = false;
        caps.reasons.emplace(kIoComplete, "unavailable completion probe");
    };
    verify_selection(nullptr);
    reset_stub();
}

void verify_capability_errors()
{
    reset_stub();
    TempTracefs tracefs;
    TempKallsyms kallsyms;
    REQUIRE(!tracefs.root.empty() && !kallsyms.file.empty());
    add_syscall_programs(tracefs);
    const hng::BpfLoaderPaths paths{tracefs.root, kallsyms.file};
    auto loader         = hng::BpfLoaderFactory::create_syscall_probe(paths);
    const auto rejected = [&] {
        REQUIRE(!loader->prepare());
        REQUIRE(loader->state() == hng::BpfProgramState::UNPREPARED);
        REQUIRE(hng_test_live_skeletons == 0);
        REQUIRE(hng_test_load_calls == 0 && map_info_calls == 0);
        REQUIRE(hng_test_set_autoload_calls == 0);
    };
    bool reached_features    = false;
    hng::test::feature_check = [&](auto, auto&) {
        reached_features = true;
        throw std::runtime_error("feature detection failed");
    };
    hng::test::btf_check = [](auto, auto&) {
        throw std::runtime_error("BTF detection failed");
    };
    rejected();
    REQUIRE(!reached_features);
    hng::test::btf_check = [](auto, auto& caps) {
        caps.sections.at("kprobe/wake_up_new_task") = false;
        caps.reasons.emplace("kprobe/wake_up_new_task", "missing task identity");
    };
    rejected();
    REQUIRE(!reached_features);
    hng::test::btf_check = {};
    rejected();
    REQUIRE(reached_features);
    hng::test::feature_check = {};
    REQUIRE(loader->prepare());
}

void verify_prepare_errors()
{
    reset_stub();
    TempTracefs tracefs;
    TempKallsyms kallsyms;
    REQUIRE(!tracefs.root.empty() && !kallsyms.file.empty());
    const hng::BpfLoaderPaths paths{tracefs.root, kallsyms.file};
    auto loader         = hng::BpfLoaderFactory::create_syscall_probe(paths);
    const auto rejected = [&] {
        const int loads = hng_test_load_calls;
        REQUIRE(!loader->prepare());
        REQUIRE(loader->state() == hng::BpfProgramState::UNPREPARED);
        REQUIRE(hng_test_load_calls == loads);
        REQUIRE(hng_test_live_skeletons == 0);
        REQUIRE(hng_test_live_links == 0);
        require_logic_error([&] { (void)loader->maps(); });
    };
    rejected();
    add_syscall_programs(tracefs);
    for (const auto* core : {"tracepoint/sched/sched_process_exit",
                             "tracepoint/syscalls/sys_enter_execve",
                             "tracepoint/syscalls/sys_exit_execve",
                             "tracepoint/syscalls/sys_enter_execveat",
                             "tracepoint/syscalls/sys_exit_execveat"}) {
        tracefs.remove(core);
        rejected();
        tracefs.add(core);
    }
    kallsyms.write({"placeholder"});
    rejected();
    std::filesystem::remove(kallsyms.file);
    rejected();
    kallsyms.write({});
    rejected();
    std::ofstream(kallsyms.file) << "0 T wake_up_new_task\nmalformed\n";
    rejected();
    kallsyms.write({"wake_up_new_task"});
    // 非核心挂点的检测错误也不能解释为缺失。
    const auto id = tracefs.root / "events/task/task_rename/id";
    std::ofstream(id) << "1 garbage\n";
    rejected();
    std::filesystem::remove(id);
    std::filesystem::create_directory(id);
    rejected();
    tracefs.remove("tracepoint/task/task_rename");
    add_syscall_programs(tracefs);
    tracefs.remove("tracepoint/syscalls/sys_exit_openat");
    const int changes             = hng_test_set_autoload_calls;
    hng_test_set_autoload_failure = true;
    rejected();
    REQUIRE(hng_test_set_autoload_calls > changes);
    hng_test_set_autoload_failure = false;
    REQUIRE(loader->prepare());
    REQUIRE(loader->stats().skipped_probes == 2);
    auto* enter = find_program("tracepoint/syscalls/sys_enter_openat");
    auto* exit  = find_program("tracepoint/syscalls/sys_exit_openat");
    REQUIRE(enter && !enter->autoload && exit && !exit->autoload);
    hng_test_attach_failure_sections = {"tracepoint/task/task_rename"};
    REQUIRE(!loader->attach());
    REQUIRE(loader->stats().attach_failed == 1);
    REQUIRE(hng_test_live_links == 0);
    hng_test_attach_failure_sections.clear();
    REQUIRE(loader->attach());
    REQUIRE(!enter->attached && !exit->attached);
    REQUIRE(loader->stats().attached_programs ==
            hng_test_program_sections(kSkeleton).size() - 2);
    loader->detach();
}

void verify_kallsyms_precheck()
{
    reset_stub();
    TempTracefs tracefs;
    TempKallsyms kallsyms;
    REQUIRE(!tracefs.root.empty());
    REQUIRE(!kallsyms.file.empty());
    add_kthread_programs(tracefs);
    // kthread_create_on_node 缺失，其余探针符号存在。
    kallsyms.write({"wake_up_new_task", "kernel_thread", "__set_task_comm"});
    const hng::BpfLoaderPaths paths{tracefs.root, kallsyms.file};
    const auto& sections = hng_test_program_sections(kKthreadSkeleton);

    {
        auto loader = hng::BpfLoaderFactory::create_kthread_probe(paths);
        REQUIRE(loader->prepare());
        REQUIRE(loader->stats().line == "kthread");
        REQUIRE(loader->stats().total_programs == sections.size());
        REQUIRE(loader->stats().skipped_probes == 2);

        bpf_program* present = find_program("kprobe/wake_up_new_task");
        bpf_program* missing = find_program("kprobe/kthread_create_on_node");
        bpf_program* peer    = find_program("kprobe/kernel_thread");
        REQUIRE(present != nullptr && present->autoload);
        REQUIRE(missing != nullptr && !missing->autoload);
        REQUIRE(peer != nullptr && !peer->autoload);

        REQUIRE(loader->attach());
        REQUIRE(present->attached);
        REQUIRE(!missing->attached);
        REQUIRE(!peer->attached);
        REQUIRE(loader->stats().attached_programs == sections.size() - 2);
        loader->detach();
        REQUIRE(hng_test_live_links == 0);
    }
    REQUIRE(hng_test_live_skeletons == 0);
    REQUIRE(!hng_test_bad_cleanup_order);

    // 非核心探针的符号表不可用也必须失败，不能按符号全缺处理。
    add_net_programs(tracefs);
    auto net        = hng::BpfLoaderFactory::create_net_probe(paths);
    const int loads = hng_test_load_calls;
    std::filesystem::remove(kallsyms.file);
    REQUIRE(!net->prepare());
    kallsyms.write({});
    REQUIRE(!net->prepare());
    std::ofstream(kallsyms.file) << "invalid\n";
    REQUIRE(!net->prepare());
    REQUIRE(hng_test_load_calls == loads);
    REQUIRE(hng_test_live_skeletons == 0);
    REQUIRE(net->state() == hng::BpfProgramState::UNPREPARED);

    // section 中的 +offset 后缀会被剥离；空路径保持全部启用。
    {
        bpf_object object;
        object.programs.push_back(
            bpf_program{"kprobe/wake_up_new_task+0x10", true, false});
        object.programs.push_back(
            bpf_program{"kretprobe/kthread_create_on_node", true, false});
        std::ofstream(kallsyms.file)
            << "0 t wake_up_new_task\n0 D kthread_create_on_node\n"
            << "0 w weak_hook\n0 W global_hook\n";
        object.programs.push_back({"kprobe/weak_hook", true, false});
        object.programs.push_back({"kprobe/global_hook", true, false});
        const auto caps =
            hng::detail::detect_capabilities(&object, {}, kallsyms.file);
        REQUIRE(caps.sections.at(object.programs[0].section));
        REQUIRE(!caps.sections.at(object.programs[1].section));
        REQUIRE(caps.sections.at("kprobe/weak_hook"));
        REQUIRE(caps.sections.at("kprobe/global_hook"));
        REQUIRE(object.programs[1].autoload);
        const auto plan = hng::detail::make_probe_plan("net", caps);
        REQUIRE(hng::detail::apply_probe_plan(&object, plan) == 1);
        REQUIRE(object.programs[0].autoload);
        REQUIRE(!object.programs[1].autoload);
    }
    {
        bpf_object object;
        object.programs.push_back(
            bpf_program{"kprobe/wake_up_new_task", true, false});
        const auto caps = hng::detail::detect_capabilities(&object, {}, {});
        REQUIRE(caps.sections.at("kprobe/wake_up_new_task"));
        const auto plan = hng::detail::make_probe_plan("net", caps);
        REQUIRE(hng::detail::apply_probe_plan(&object, plan) == 0);
        REQUIRE(object.programs[0].autoload);
    }
    // 同一 section 只检测一次，但跳过数以程序为单位；纯 tracepoint 不读符号表。
    {
        bpf_object object;
        const char* missing = "tracepoint/syscalls/sys_enter_sendmsg";
        tracefs.remove(missing);
        object.programs = {{missing, true, false},
                           {missing, true, false},
                           {"tracepoint/sock/inet_sock_set_state", true, false}};
        const auto caps = hng::detail::detect_capabilities(&object, tracefs.root,
                                                           kallsyms.root);
        REQUIRE(caps.sections.size() == 2);
        const auto plan = hng::detail::make_probe_plan("net", caps);
        REQUIRE(plan.enabled() && plan.disabled.size() == 1);
        REQUIRE(hng::detail::apply_probe_plan(&object, plan) == 2);
        REQUIRE(!object.programs[0].autoload && !object.programs[1].autoload);
        REQUIRE(object.programs[2].autoload);
    }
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

    ++map_info_calls;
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
    if (spec->type == BPF_MAP_TYPE_TASK_STORAGE) {
        ++task_storage_checks;
    }
    *info             = {};
    info->type        = spec->type;
    info->key_size    = spec->key_size;
    info->value_size  = spec->value_size;
    info->max_entries = spec->max_entries;
    return 0;
}

int main()
{
    try {
        TempTracefs tracefs;
        TempKallsyms kallsyms;
        REQUIRE(!tracefs.root.empty());
        REQUIRE(!kallsyms.file.empty());
        add_syscall_programs(tracefs);
        verify_lifecycle({tracefs.root, kallsyms.file});
        verify_skips_missing_tracepoint();
        verify_umount_pair();
        verify_attach_failure_accounting();
        verify_map_validation_and_cleanup();
        verify_kthread_lifecycle();
        verify_io_uring_lifecycle();
        verify_workqueue_lifecycle();
        verify_workqueue_without_stack();
        verify_net_lifecycle();
        verify_umh_lifecycle();
        verify_kallsyms_precheck();
        verify_dependency_groups();
        verify_disabled_lines();
        verify_capability_stages();
        verify_capability_errors();
        verify_prepare_errors();
        std::printf("PASS: bpf loader, %d checks (skeleton mocks)\n", checks);
        return 0;
    }
    catch (const std::exception& error) {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        return 1;
    }
}
