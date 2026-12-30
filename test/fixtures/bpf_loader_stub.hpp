/**
 * @file bpf_loader_stub.hpp
 * @brief BPF 加载器测试替身；验证加载、资源归属与回调，不参与生产构建。
 */
#ifndef HNG_TEST_BPF_LOADER_STUB_HPP_
#define HNG_TEST_BPF_LOADER_STUB_HPP_

#include <linux/bpf.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

extern "C" int bpf_map_lookup_elem(int fd, const void* key, void* value);
extern "C" int libbpf_num_possible_cpus(void);

/// @brief 测试骨架暴露给 syscall 替身的 map ABI 信息
struct hng_test_map_spec {
    std::uint32_t type        = 0;
    std::uint32_t key_size    = 0;
    std::uint32_t value_size  = 0;
    std::uint32_t max_entries = 0;
};

inline std::map<int, hng_test_map_spec> hng_test_map_specs;

inline void hng_test_register_map(int fd, hng_test_map_spec spec)
{
    if (fd >= 0) hng_test_map_specs[fd] = spec;
}

inline void hng_test_unregister_map(int fd) { hng_test_map_specs.erase(fd); }

inline const hng_test_map_spec* hng_test_find_map_spec(int fd)
{
    const auto found = hng_test_map_specs.find(fd);
    return found == hng_test_map_specs.end() ? nullptr : &found->second;
}

inline hng_test_map_spec hng_test_ringbuf_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_RINGBUF, 0, 0, 512 * 1024};
}

inline hng_test_map_spec hng_test_counter_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_PERCPU_ARRAY, sizeof(std::uint32_t),
                             sizeof(std::uint64_t), 1};
}

inline hng_test_map_spec hng_test_role_filter_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_HASH, 16, sizeof(std::uint32_t), 65536};
}

inline hng_test_map_spec hng_test_kthread_events_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_RINGBUF, 0, 0, 128 * 1024};
}

inline hng_test_map_spec hng_test_kthread_spawn_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_HASH, sizeof(std::uint32_t), 16, 1024};
}

inline hng_test_map_spec hng_test_corr_config_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_ARRAY, sizeof(std::uint32_t), 8, 1};
}

inline hng_test_map_spec hng_test_corr_seq_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_PERCPU_ARRAY, sizeof(std::uint32_t),
                             sizeof(std::uint64_t), 1};
}

inline hng_test_map_spec hng_test_io_uring_events_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_RINGBUF, 0, 0, 256 * 1024};
}

inline hng_test_map_spec hng_test_io_uring_counters_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_PERCPU_ARRAY, sizeof(std::uint32_t),
                             sizeof(std::uint64_t), 16};
}

inline hng_test_map_spec hng_test_io_uring_watch_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_LRU_HASH, sizeof(std::uint64_t), 16,
                             4096};
}

inline hng_test_map_spec hng_test_io_uring_rings_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_LRU_HASH, sizeof(std::uint64_t), 96,
                             1024};
}

inline hng_test_map_spec hng_test_io_uring_reqs_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_LRU_HASH, sizeof(std::uint64_t), 96,
                             4096};
}

inline hng_test_map_spec hng_test_workqueue_events_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_RINGBUF, 0, 0, 256 * 1024};
}

inline hng_test_map_spec hng_test_workqueue_counters_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_PERCPU_ARRAY, sizeof(std::uint32_t),
                             sizeof(std::uint64_t), 16};
}

inline hng_test_map_spec hng_test_wq_name_watch_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_LPM_TRIE, 36, sizeof(std::uint32_t),
                             256};
}

inline hng_test_map_spec hng_test_wq_func_watch_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_HASH, sizeof(std::uint64_t),
                             sizeof(std::uint32_t), 8192};
}

inline hng_test_map_spec hng_test_wq_page_watch_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_HASH, sizeof(std::uint32_t),
                             sizeof(std::uint32_t), 8192};
}

inline hng_test_map_spec hng_test_wq_pending_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_HASH, sizeof(std::uint64_t), 112, 8192};
}

inline hng_test_map_spec hng_test_wq_timer_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_HASH, sizeof(std::uint64_t), 56, 4096};
}

inline hng_test_map_spec hng_test_wq_running_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_HASH, sizeof(std::uint32_t), 112, 1024};
}

inline hng_test_map_spec hng_test_corr_task_stack_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_TASK_STORAGE, sizeof(std::uint32_t),
                             136, 0};
}

inline hng_test_map_spec hng_test_net_events_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_RINGBUF, 0, 0, 256 * 1024};
}

inline hng_test_map_spec hng_test_net_counters_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_PERCPU_ARRAY, sizeof(std::uint32_t),
                             sizeof(std::uint64_t), 16};
}

inline hng_test_map_spec hng_test_net_sock_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_LRU_HASH, sizeof(std::uint64_t), 96,
                             4096};
}

inline hng_test_map_spec hng_test_net_create_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_LRU_HASH, sizeof(std::uint32_t), 32,
                             1024};
}

inline hng_test_map_spec hng_test_umh_events_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_RINGBUF, 0, 0, 128 * 1024};
}

inline hng_test_map_spec hng_test_umh_counters_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_PERCPU_ARRAY, sizeof(std::uint32_t),
                             sizeof(std::uint64_t), 16};
}

inline hng_test_map_spec hng_test_umh_req_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_LRU_HASH, sizeof(std::uint64_t), 120,
                             256};
}

inline hng_test_map_spec hng_test_umh_child_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_LRU_HASH, sizeof(std::uint32_t), 80,
                             256};
}

inline hng_test_map_spec hng_test_umh_soft_map_spec()
{
    return hng_test_map_spec{BPF_MAP_TYPE_LRU_HASH, sizeof(std::uint64_t), 80,
                             256};
}

struct bpf_map {
    int fd;
    bool autocreate = true;
};
inline int bpf_map__fd(const bpf_map* map) { return map ? map->fd : -EINVAL; }
inline bool hng_test_set_autocreate_failure = false;
inline int hng_test_set_autocreate_calls    = 0;

inline int bpf_map__set_autocreate(bpf_map* map, bool autocreate)
{
    ++hng_test_set_autocreate_calls;
    if (!map || hng_test_set_autocreate_failure) return -EINVAL;
    map->autocreate = autocreate;
    return 0;
}
using ring_callback = int (*)(void*, void*, std::size_t);
struct ring_buffer {
    int map_fd;
    int epoll_fd;
    ring_callback callback;
    void* context;
};

inline bool hng_test_open_failure            = false;
inline bool hng_test_load_failure            = false;
inline bool hng_test_set_autoload_failure    = false;
inline bool hng_test_attach_failure          = false;
inline bool hng_test_ring_failure            = false;
inline bool hng_test_bad_cleanup_order       = false;
inline int hng_test_live_skeletons           = 0;
inline int hng_test_live_rings               = 0;
inline int hng_test_live_links               = 0;
inline int hng_test_next_fd                  = 100;
inline int hng_test_last_filter_fd           = -1;
inline int hng_test_last_event_fd            = -1;
inline int hng_test_last_reserve_failures_fd = -1;
inline int hng_test_last_pending_lost_fd     = -1;
inline std::optional<int> hng_test_event_fd_override;
inline std::optional<int> hng_test_filter_fd_override;
inline std::optional<int> hng_test_pending_lost_fd_override;
inline std::optional<hng_test_map_spec> hng_test_event_spec_override;
inline std::optional<hng_test_map_spec> hng_test_filter_spec_override;
inline std::optional<hng_test_map_spec> hng_test_reserve_spec_override;
inline std::optional<hng_test_map_spec> hng_test_pending_spec_override;
inline int hng_test_last_kthread_events_fd           = -1;
inline int hng_test_last_kthread_reserve_failures_fd = -1;
inline int hng_test_last_kthread_spawn_fd            = -1;
inline std::optional<int> hng_test_kthread_event_fd_override;
inline std::optional<int> hng_test_kthread_reserve_fd_override;
inline std::optional<hng_test_map_spec> hng_test_kthread_event_spec_override;
inline std::optional<hng_test_map_spec> hng_test_kthread_reserve_spec_override;
inline int hng_test_open_calls             = 0;
inline int hng_test_load_calls             = 0;
inline int hng_test_attach_calls           = 0;
inline int hng_test_detach_calls           = 0;
inline int hng_test_link_destroy_calls     = 0;
inline int hng_test_set_autoload_calls     = 0;
inline int hng_test_ring_calls             = 0;
inline int hng_test_consume_calls          = 0;
inline int hng_test_consume_successes      = 0;
inline int hng_test_consume_error          = -EIO;
inline std::size_t hng_test_consume_budget = 0;
inline bool hng_test_deliver_payload       = false;
inline void* hng_test_payload              = nullptr;
inline std::size_t hng_test_payload_size   = 0;
inline int hng_test_callback_result        = 0;
inline ring_buffer* hng_test_last_ring     = nullptr;
inline std::vector<ring_buffer*> hng_test_rings;

/// @brief 按 section 注入挂载失败，用于验证单个探针失败不影响其余
inline std::vector<std::string> hng_test_attach_failure_sections;

inline ring_buffer* ring_buffer__new(int fd, ring_callback callback,
                                     void* context, void*)
{
    ++hng_test_ring_calls;
    if (hng_test_ring_failure || fd < 0) return nullptr;
    auto* buffer = new ring_buffer{fd, hng_test_next_fd++, callback, context};
    hng_test_rings.push_back(buffer);
    ++hng_test_live_rings;
    hng_test_last_ring = buffer;
    return buffer;
}

inline void ring_buffer__free(ring_buffer* buffer)
{
    if (!buffer) return;
    hng_test_rings.erase(
        std::remove(hng_test_rings.begin(), hng_test_rings.end(), buffer),
        hng_test_rings.end());
    if (hng_test_last_ring == buffer) hng_test_last_ring = nullptr;
    --hng_test_live_rings;
    delete buffer;
}

inline int ring_buffer__consume_n(ring_buffer* buffer, std::size_t budget)
{
    if (++hng_test_consume_calls > 16)
        throw std::runtime_error("consume did not stop");
    hng_test_consume_budget = budget;
    if (budget == 0) return 0;
    if (hng_test_deliver_payload) {
        hng_test_callback_result = buffer->callback(
            buffer->context, hng_test_payload, hng_test_payload_size);
        if (hng_test_callback_result) return hng_test_callback_result;
        return 1;
    }
    if (hng_test_consume_successes-- > 0) return 1;
    return hng_test_consume_error;
}

inline int ring_buffer__consume(ring_buffer* buffer)
{
    return ring_buffer__consume_n(buffer, static_cast<std::size_t>(-1));
}

inline int ring_buffer__epoll_fd(const ring_buffer* buffer)
{
    return buffer ? buffer->epoll_fd : -1;
}

// ============================================================
// BPF 对象、程序与链接替身
// ============================================================

struct bpf_program {
    std::string section;
    bool autoload = true;
    bool attached = false;
};

struct bpf_object {
    std::vector<bpf_program> programs;
    std::map<std::string, bpf_map*> maps;
};

struct bpf_link {
    bpf_program* program;
    int id;
};

inline bpf_object* hng_test_last_object = nullptr;

inline std::vector<bpf_link*> hng_test_links;

inline bpf_map* bpf_object__find_map_by_name(const bpf_object* obj,
                                             const char* name)
{
    if (!obj || name == nullptr) return nullptr;
    const auto found = obj->maps.find(name);
    return found == obj->maps.end() ? nullptr : found->second;
}

inline bpf_program* bpf_object__next_program(const bpf_object* obj,
                                             bpf_program* prev)
{
    if (!obj || obj->programs.empty()) return nullptr;
    auto* mutable_obj = const_cast<bpf_object*>(obj);
    if (!prev) return &mutable_obj->programs.front();
    const auto index =
        static_cast<std::size_t>(prev - mutable_obj->programs.data()) + 1;
    if (index >= mutable_obj->programs.size()) return nullptr;
    return &mutable_obj->programs[index];
}

#define bpf_object__for_each_program(pos, obj)                               \
    for ((pos) = bpf_object__next_program((obj), nullptr); (pos) != nullptr; \
         (pos) = bpf_object__next_program((obj), (pos)))

inline const char* bpf_program__section_name(const bpf_program* program)
{
    return program ? program->section.c_str() : nullptr;
}

inline bool bpf_program__autoload(const bpf_program* program)
{
    return program && program->autoload;
}

inline int bpf_program__set_autoload(bpf_program* program, bool autoload)
{
    ++hng_test_set_autoload_calls;
    if (!program || hng_test_set_autoload_failure) return -EINVAL;
    program->autoload = autoload;
    return 0;
}

inline bpf_link* bpf_program__attach(const bpf_program* program)
{
    ++hng_test_attach_calls;
    if (!program || hng_test_attach_failure) return nullptr;
    if (std::find(hng_test_attach_failure_sections.begin(),
                  hng_test_attach_failure_sections.end(),
                  program->section) != hng_test_attach_failure_sections.end()) {
        return nullptr;
    }
    auto* link =
        new bpf_link{const_cast<bpf_program*>(program), hng_test_next_fd++};
    hng_test_links.push_back(link);
    ++hng_test_live_links;
    link->program->attached = true;
    return link;
}

inline int bpf_link__destroy(bpf_link* link)
{
    if (!link) return -EINVAL;
    ++hng_test_link_destroy_calls;
    hng_test_links.erase(
        std::remove(hng_test_links.begin(), hng_test_links.end(), link),
        hng_test_links.end());
    link->program->attached = false;
    --hng_test_live_links;
    delete link;
    return 0;
}

// ============================================================
// 骨架 program 清单
// ============================================================

/// @brief 按骨架名返回其程序 section 清单
inline const std::vector<std::string>& hng_test_program_sections(
    std::string_view skeleton)
{
    static const std::vector<std::string> syscalls = {
        "kprobe/wake_up_new_task",
        "tracepoint/sched/sched_process_exit",
        "tracepoint/task/task_rename",
        "tracepoint/cgroup/cgroup_attach_task",
        "tracepoint/module/module_load",
        "tracepoint/module/module_free",
        "tracepoint/syscalls/sys_enter_execve",
        "tracepoint/syscalls/sys_enter_execveat",
        "tracepoint/syscalls/sys_enter_setuid",
        "tracepoint/syscalls/sys_enter_setgid",
        "tracepoint/syscalls/sys_enter_capset",
        "tracepoint/syscalls/sys_enter_unshare",
        "tracepoint/syscalls/sys_enter_setns",
        "tracepoint/syscalls/sys_enter_open",
        "tracepoint/syscalls/sys_enter_openat",
        "tracepoint/syscalls/sys_enter_openat2",
        "tracepoint/syscalls/sys_enter_creat",
        "tracepoint/syscalls/sys_enter_unlink",
        "tracepoint/syscalls/sys_enter_link",
        "tracepoint/syscalls/sys_enter_rename",
        "tracepoint/syscalls/sys_enter_renameat",
        "tracepoint/syscalls/sys_enter_renameat2",
        "tracepoint/syscalls/sys_enter_unlinkat",
        "tracepoint/syscalls/sys_enter_linkat",
        "tracepoint/syscalls/sys_enter_symlink",
        "tracepoint/syscalls/sys_enter_symlinkat",
        "tracepoint/syscalls/sys_enter_chmod",
        "tracepoint/syscalls/sys_enter_fchmod",
        "tracepoint/syscalls/sys_enter_fchmodat",
        "tracepoint/syscalls/sys_enter_truncate",
        "tracepoint/syscalls/sys_enter_ftruncate",
        "tracepoint/syscalls/sys_enter_mknod",
        "tracepoint/syscalls/sys_enter_mknodat",
        "tracepoint/syscalls/sys_enter_memfd_create",
        "tracepoint/syscalls/sys_enter_open_by_handle_at",
        "tracepoint/syscalls/sys_enter_name_to_handle_at",
        "tracepoint/syscalls/sys_enter_chdir",
        "tracepoint/syscalls/sys_enter_fchdir",
        "tracepoint/syscalls/sys_enter_mmap",
        "tracepoint/syscalls/sys_enter_mprotect",
        "tracepoint/syscalls/sys_enter_mremap",
        "tracepoint/syscalls/sys_enter_munmap",
        "tracepoint/syscalls/sys_enter_connect",
        "tracepoint/syscalls/sys_enter_sendto",
        "tracepoint/syscalls/sys_enter_sendmsg",
        "tracepoint/syscalls/sys_enter_socket",
        "tracepoint/syscalls/sys_enter_bind",
        "tracepoint/syscalls/sys_enter_recvfrom",
        "tracepoint/syscalls/sys_enter_accept4",
        "tracepoint/syscalls/sys_enter_listen",
        "tracepoint/syscalls/sys_enter_ptrace",
        "tracepoint/syscalls/sys_enter_bpf",
        "tracepoint/syscalls/sys_enter_init_module",
        "tracepoint/syscalls/sys_enter_finit_module",
        "tracepoint/syscalls/sys_enter_delete_module",
        "tracepoint/syscalls/sys_enter_kexec_load",
        "tracepoint/syscalls/sys_enter_reboot",
        "tracepoint/syscalls/sys_enter_sethostname",
        "tracepoint/syscalls/sys_enter_setreuid",
        "tracepoint/syscalls/sys_enter_setresuid",
        "tracepoint/syscalls/sys_enter_setfsuid",
        "tracepoint/syscalls/sys_enter_setresgid",
        "tracepoint/syscalls/sys_enter_setgroups",
        "tracepoint/syscalls/sys_enter_prctl",
        "tracepoint/syscalls/sys_enter_mount",
        "tracepoint/syscalls/sys_enter_umount",
        "tracepoint/syscalls/sys_enter_pivot_root",
        "tracepoint/syscalls/sys_enter_chroot",
        "tracepoint/syscalls/sys_enter_kill",
        "tracepoint/syscalls/sys_enter_tkill",
        "tracepoint/syscalls/sys_enter_tgkill",
        "tracepoint/syscalls/sys_enter_rt_sigqueueinfo",
        "tracepoint/syscalls/sys_exit_execve",
        "tracepoint/syscalls/sys_exit_execveat",
        "tracepoint/syscalls/sys_exit_setuid",
        "tracepoint/syscalls/sys_exit_setgid",
        "tracepoint/syscalls/sys_exit_capset",
        "tracepoint/syscalls/sys_exit_unshare",
        "tracepoint/syscalls/sys_exit_setns",
        "tracepoint/syscalls/sys_exit_open",
        "tracepoint/syscalls/sys_exit_openat",
        "tracepoint/syscalls/sys_exit_openat2",
        "tracepoint/syscalls/sys_exit_creat",
        "tracepoint/syscalls/sys_exit_unlink",
        "tracepoint/syscalls/sys_exit_link",
        "tracepoint/syscalls/sys_exit_rename",
        "tracepoint/syscalls/sys_exit_renameat",
        "tracepoint/syscalls/sys_exit_renameat2",
        "tracepoint/syscalls/sys_exit_unlinkat",
        "tracepoint/syscalls/sys_exit_linkat",
        "tracepoint/syscalls/sys_exit_symlink",
        "tracepoint/syscalls/sys_exit_symlinkat",
        "tracepoint/syscalls/sys_exit_chmod",
        "tracepoint/syscalls/sys_exit_fchmod",
        "tracepoint/syscalls/sys_exit_fchmodat",
        "tracepoint/syscalls/sys_exit_truncate",
        "tracepoint/syscalls/sys_exit_ftruncate",
        "tracepoint/syscalls/sys_exit_mknod",
        "tracepoint/syscalls/sys_exit_mknodat",
        "tracepoint/syscalls/sys_exit_memfd_create",
        "tracepoint/syscalls/sys_exit_open_by_handle_at",
        "tracepoint/syscalls/sys_exit_name_to_handle_at",
        "tracepoint/syscalls/sys_exit_chdir",
        "tracepoint/syscalls/sys_exit_fchdir",
        "tracepoint/syscalls/sys_exit_mmap",
        "tracepoint/syscalls/sys_exit_mprotect",
        "tracepoint/syscalls/sys_exit_mremap",
        "tracepoint/syscalls/sys_exit_munmap",
        "tracepoint/syscalls/sys_exit_connect",
        "tracepoint/syscalls/sys_exit_sendto",
        "tracepoint/syscalls/sys_exit_sendmsg",
        "tracepoint/syscalls/sys_exit_socket",
        "tracepoint/syscalls/sys_exit_bind",
        "tracepoint/syscalls/sys_exit_recvfrom",
        "tracepoint/syscalls/sys_exit_accept4",
        "tracepoint/syscalls/sys_exit_listen",
        "tracepoint/syscalls/sys_exit_ptrace",
        "tracepoint/syscalls/sys_exit_bpf",
        "tracepoint/syscalls/sys_exit_init_module",
        "tracepoint/syscalls/sys_exit_finit_module",
        "tracepoint/syscalls/sys_exit_delete_module",
        "tracepoint/syscalls/sys_exit_kexec_load",
        "tracepoint/syscalls/sys_exit_reboot",
        "tracepoint/syscalls/sys_exit_sethostname",
        "tracepoint/syscalls/sys_exit_setreuid",
        "tracepoint/syscalls/sys_exit_setresuid",
        "tracepoint/syscalls/sys_exit_setfsuid",
        "tracepoint/syscalls/sys_exit_setresgid",
        "tracepoint/syscalls/sys_exit_setgroups",
        "tracepoint/syscalls/sys_exit_prctl",
        "tracepoint/syscalls/sys_exit_mount",
        "tracepoint/syscalls/sys_exit_umount",
        "tracepoint/syscalls/sys_exit_pivot_root",
        "tracepoint/syscalls/sys_exit_chroot",
        "tracepoint/syscalls/sys_exit_kill",
        "tracepoint/syscalls/sys_exit_tkill",
        "tracepoint/syscalls/sys_exit_tgkill",
        "tracepoint/syscalls/sys_exit_rt_sigqueueinfo",
    };
    if (skeleton == "syscalls_collector") return syscalls;
    static const std::vector<std::string> kthread = {
        "kprobe/wake_up_new_task",
        "kprobe/kthread_create_on_node",
        "kprobe/kernel_thread",
        "tracepoint/sched/sched_process_exit",
        "kprobe/__set_task_comm",
    };
    if (skeleton == "kthread_collector") return kthread;
    static const std::vector<std::string> io_uring = {
        "tracepoint/io_uring/io_uring_create",
        "tracepoint/io_uring/io_uring_register",
        "tracepoint/io_uring/io_uring_submit_sqe",
        "tracepoint/io_uring/io_uring_submit_req",
        "tracepoint/io_uring/io_uring_queue_async_work",
        "tracepoint/io_uring/io_uring_complete",
        "tracepoint/io_uring/io_uring_req_failed",
    };
    if (skeleton == "io_uring_collector") return io_uring;
    static const std::vector<std::string> workqueue = {
        "kprobe/queue_delayed_work_on",
        "kprobe/mod_delayed_work_on",
        "kprobe/delayed_work_timer_fn",
        "tracepoint/workqueue/workqueue_queue_work",
        "tracepoint/workqueue/workqueue_execute_start",
        "tracepoint/workqueue/workqueue_execute_end",
    };
    if (skeleton == "workqueue_collector") return workqueue;
    static const std::vector<std::string> net = {
        "kprobe/sock_create_kern",
        "kretprobe/sock_create_kern",
        "kprobe/sock_sendmsg",
        "tracepoint/sock/inet_sock_set_state",
        "tracepoint/syscalls/sys_enter_setsockopt",
        "tracepoint/syscalls/sys_enter_sendmsg",
    };
    if (skeleton == "net_collector") return net;
    static const std::vector<std::string> umh = {
        "kprobe/call_usermodehelper_exec",
        "kprobe/call_usermodehelper_exec_async",
        "kprobe/____call_usermodehelper",
        "tracepoint/sched/sched_process_exec",
    };
    if (skeleton == "umh_collector") return umh;
    static const std::vector<std::string> empty;
    return empty;
}

inline std::vector<bpf_program> hng_test_make_programs(std::string_view skeleton)
{
    std::vector<bpf_program> programs;
    for (const std::string& section : hng_test_program_sections(skeleton)) {
        programs.push_back(bpf_program{section, true, false});
    }
    return programs;
}

/** @brief 每个骨架使用不同的 fd，只检查它自己关联的 ringbuf 的销毁顺序。 */
#define HNG_TEST_SKELETON(name, ring)                                        \
    struct name {                                                            \
        bpf_map ring##_storage{                                              \
            hng_test_event_fd_override.value_or(hng_test_next_fd++)};        \
        bpf_map filter_storage{                                              \
            hng_test_filter_fd_override.value_or(hng_test_next_fd++)};       \
        bpf_map failures_storage{hng_test_next_fd++};                        \
        bpf_map pending_lost_storage{                                        \
            hng_test_pending_lost_fd_override.value_or(hng_test_next_fd++)}; \
        struct {                                                             \
            bpf_map* ring;                                                   \
            bpf_map* hng_role_filter;                                        \
            bpf_map* reserve_failures;                                       \
            bpf_map* pending_lost;                                           \
        } maps;                                                              \
        bpf_object* obj = nullptr;                                           \
        name()                                                               \
            : maps{&ring##_storage, &filter_storage, &failures_storage,      \
                   &pending_lost_storage}                                    \
        {                                                                    \
            hng_test_last_event_fd            = ring##_storage.fd;           \
            hng_test_last_filter_fd           = filter_storage.fd;           \
            hng_test_last_reserve_failures_fd = failures_storage.fd;         \
            hng_test_last_pending_lost_fd     = pending_lost_storage.fd;     \
            hng_test_register_map(ring##_storage.fd,                         \
                                  hng_test_event_spec_override.value_or(     \
                                      hng_test_ringbuf_map_spec()));         \
            hng_test_register_map(filter_storage.fd,                         \
                                  hng_test_filter_spec_override.value_or(    \
                                      hng_test_role_filter_map_spec()));     \
            hng_test_register_map(failures_storage.fd,                       \
                                  hng_test_reserve_spec_override.value_or(   \
                                      hng_test_counter_map_spec()));         \
            hng_test_register_map(pending_lost_storage.fd,                   \
                                  hng_test_pending_spec_override.value_or(   \
                                      hng_test_counter_map_spec()));         \
            obj       = new bpf_object{hng_test_make_programs(#name), {}};   \
            obj->maps = {{"syscall_events", &ring##_storage},                \
                         {"hng_role_filter", &filter_storage},               \
                         {"reserve_failures", &failures_storage},            \
                         {"pending_lost", &pending_lost_storage}};           \
            hng_test_last_object = obj;                                      \
        }                                                                    \
    };                                                                       \
    inline name* name##__open()                                              \
    {                                                                        \
        ++hng_test_open_calls;                                               \
        if (hng_test_open_failure) return nullptr;                           \
        auto* result = new name;                                             \
        ++hng_test_live_skeletons;                                           \
        return result;                                                       \
    }                                                                        \
    inline int name##__load(name* skeleton)                                  \
    {                                                                        \
        ++hng_test_load_calls;                                               \
        if (!skeleton) return -EINVAL;                                       \
        return hng_test_load_failure ? -EINVAL : 0;                          \
    }                                                                        \
    inline int name##__attach(name*)                                         \
    {                                                                        \
        ++hng_test_attach_calls;                                             \
        return hng_test_attach_failure ? -EINVAL : 0;                        \
    }                                                                        \
    inline void name##__detach(name* p)                                      \
    {                                                                        \
        if (!p) return;                                                      \
        ++hng_test_detach_calls;                                             \
    }                                                                        \
    inline void name##__destroy(name* p)                                     \
    {                                                                        \
        if (!p) return;                                                      \
        for (const auto* buffer : hng_test_rings) {                          \
            if (buffer->map_fd == p->maps.ring->fd)                          \
                hng_test_bad_cleanup_order = true;                           \
        }                                                                    \
        if (hng_test_last_object == p->obj) hng_test_last_object = nullptr;  \
        hng_test_unregister_map(p->maps.ring->fd);                           \
        hng_test_unregister_map(p->maps.hng_role_filter->fd);                \
        hng_test_unregister_map(p->maps.reserve_failures->fd);               \
        hng_test_unregister_map(p->maps.pending_lost->fd);                   \
        delete p->obj;                                                       \
        --hng_test_live_skeletons;                                           \
        delete p;                                                            \
    }                                                                        \
    inline name* name##__open_and_load()                                     \
    {                                                                        \
        name* skeleton = name##__open();                                     \
        if (!skeleton) return nullptr;                                       \
        if (name##__load(skeleton) != 0) {                                   \
            name##__destroy(skeleton);                                       \
            return nullptr;                                                  \
        }                                                                    \
        return skeleton;                                                     \
    }
HNG_TEST_SKELETON(syscalls_collector, syscall_events)
#undef HNG_TEST_SKELETON

struct kthread_collector {
    bpf_map kthread_events_storage{
        hng_test_kthread_event_fd_override.value_or(hng_test_next_fd++)};
    bpf_map reserve_failures_storage{
        hng_test_kthread_reserve_fd_override.value_or(hng_test_next_fd++)};
    bpf_map hng_kthread_spawn_storage{hng_test_next_fd++};
    bpf_map corr_config_storage{hng_test_next_fd++};
    bpf_map corr_seq_storage{hng_test_next_fd++};
    struct {
        bpf_map* kthread_events;
        bpf_map* reserve_failures;
        bpf_map* hng_kthread_spawn;
        bpf_map* hng_corr_config;
        bpf_map* hng_corr_seq;
    } maps;
    bpf_object* obj = nullptr;

    kthread_collector()
        : maps{&kthread_events_storage, &reserve_failures_storage,
               &hng_kthread_spawn_storage, &corr_config_storage,
               &corr_seq_storage}
    {
        hng_test_last_kthread_events_fd           = kthread_events_storage.fd;
        hng_test_last_kthread_reserve_failures_fd = reserve_failures_storage.fd;
        hng_test_last_kthread_spawn_fd            = hng_kthread_spawn_storage.fd;
        hng_test_register_map(kthread_events_storage.fd,
                              hng_test_kthread_event_spec_override.value_or(
                                  hng_test_kthread_events_map_spec()));
        hng_test_register_map(reserve_failures_storage.fd,
                              hng_test_kthread_reserve_spec_override.value_or(
                                  hng_test_counter_map_spec()));
        hng_test_register_map(hng_kthread_spawn_storage.fd,
                              hng_test_kthread_spawn_map_spec());
        hng_test_register_map(corr_config_storage.fd,
                              hng_test_corr_config_map_spec());
        hng_test_register_map(corr_seq_storage.fd, hng_test_corr_seq_map_spec());
        obj = new bpf_object{hng_test_make_programs("kthread_collector"), {}};
        obj->maps            = {{"kthread_events", &kthread_events_storage},
                                {"reserve_failures", &reserve_failures_storage},
                                {"hng_kthread_spawn", &hng_kthread_spawn_storage},
                                {"hng_corr_config", &corr_config_storage},
                                {"hng_corr_seq", &corr_seq_storage}};
        hng_test_last_object = obj;
    }
};

inline kthread_collector* kthread_collector__open()
{
    ++hng_test_open_calls;
    if (hng_test_open_failure) return nullptr;
    auto* result = new kthread_collector;
    ++hng_test_live_skeletons;
    return result;
}

inline int kthread_collector__load(kthread_collector* skeleton)
{
    ++hng_test_load_calls;
    if (!skeleton) return -EINVAL;
    return hng_test_load_failure ? -EINVAL : 0;
}

inline int kthread_collector__attach(kthread_collector*)
{
    ++hng_test_attach_calls;
    return hng_test_attach_failure ? -EINVAL : 0;
}

inline void kthread_collector__detach(kthread_collector* skeleton)
{
    if (!skeleton) return;
    ++hng_test_detach_calls;
}

inline void kthread_collector__destroy(kthread_collector* skeleton)
{
    if (!skeleton) return;
    for (const auto* buffer : hng_test_rings) {
        if (buffer->map_fd == skeleton->maps.kthread_events->fd)
            hng_test_bad_cleanup_order = true;
    }
    if (hng_test_last_object == skeleton->obj) hng_test_last_object = nullptr;
    hng_test_unregister_map(skeleton->maps.kthread_events->fd);
    hng_test_unregister_map(skeleton->maps.reserve_failures->fd);
    hng_test_unregister_map(skeleton->maps.hng_kthread_spawn->fd);
    hng_test_unregister_map(skeleton->maps.hng_corr_config->fd);
    hng_test_unregister_map(skeleton->maps.hng_corr_seq->fd);
    delete skeleton->obj;
    --hng_test_live_skeletons;
    delete skeleton;
}

inline kthread_collector* kthread_collector__open_and_load()
{
    kthread_collector* skeleton = kthread_collector__open();
    if (!skeleton) return nullptr;
    if (kthread_collector__load(skeleton) != 0) {
        kthread_collector__destroy(skeleton);
        return nullptr;
    }
    return skeleton;
}

struct io_uring_collector {
    bpf_map io_uring_events_storage{hng_test_next_fd++};
    bpf_map reserve_failures_storage{hng_test_next_fd++};
    bpf_map role_filter_storage{hng_test_next_fd++};
    bpf_map corr_config_storage{hng_test_next_fd++};
    bpf_map corr_seq_storage{hng_test_next_fd++};
    bpf_map counters_storage{hng_test_next_fd++};
    bpf_map watch_storage{hng_test_next_fd++};
    bpf_map rings_storage{hng_test_next_fd++};
    bpf_map reqs_storage{hng_test_next_fd++};
    struct {
        bpf_map* io_uring_events;
        bpf_map* reserve_failures;
        bpf_map* hng_role_filter;
        bpf_map* hng_corr_config;
        bpf_map* hng_corr_seq;
        bpf_map* hng_iou_counters;
        bpf_map* hng_iou_watch;
        bpf_map* hng_iou_rings;
        bpf_map* hng_iou_reqs;
    } maps;
    bpf_object* obj = nullptr;

    io_uring_collector()
        : maps{&io_uring_events_storage,
               &reserve_failures_storage,
               &role_filter_storage,
               &corr_config_storage,
               &corr_seq_storage,
               &counters_storage,
               &watch_storage,
               &rings_storage,
               &reqs_storage}
    {
        hng_test_register_map(io_uring_events_storage.fd,
                              hng_test_io_uring_events_map_spec());
        hng_test_register_map(reserve_failures_storage.fd,
                              hng_test_counter_map_spec());
        hng_test_register_map(role_filter_storage.fd,
                              hng_test_role_filter_map_spec());
        hng_test_register_map(corr_config_storage.fd,
                              hng_test_corr_config_map_spec());
        hng_test_register_map(corr_seq_storage.fd, hng_test_corr_seq_map_spec());
        hng_test_register_map(counters_storage.fd,
                              hng_test_io_uring_counters_map_spec());
        hng_test_register_map(watch_storage.fd,
                              hng_test_io_uring_watch_map_spec());
        hng_test_register_map(rings_storage.fd,
                              hng_test_io_uring_rings_map_spec());
        hng_test_register_map(reqs_storage.fd, hng_test_io_uring_reqs_map_spec());
        obj = new bpf_object{hng_test_make_programs("io_uring_collector"), {}};
        obj->maps = {{"io_uring_events", &io_uring_events_storage},
                     {"reserve_failures", &reserve_failures_storage},
                     {"hng_role_filter", &role_filter_storage},
                     {"hng_corr_config", &corr_config_storage},
                     {"hng_corr_seq", &corr_seq_storage},
                     {"hng_iou_counters", &counters_storage},
                     {"hng_iou_watch", &watch_storage},
                     {"hng_iou_rings", &rings_storage},
                     {"hng_iou_reqs", &reqs_storage}};
        hng_test_last_object = obj;
    }
};

inline io_uring_collector* io_uring_collector__open()
{
    ++hng_test_open_calls;
    if (hng_test_open_failure) return nullptr;
    auto* result = new io_uring_collector;
    ++hng_test_live_skeletons;
    return result;
}

inline int io_uring_collector__load(io_uring_collector* skeleton)
{
    ++hng_test_load_calls;
    if (!skeleton) return -EINVAL;
    return hng_test_load_failure ? -EINVAL : 0;
}

inline int io_uring_collector__attach(io_uring_collector*)
{
    ++hng_test_attach_calls;
    return hng_test_attach_failure ? -EINVAL : 0;
}

inline void io_uring_collector__detach(io_uring_collector* skeleton)
{
    if (!skeleton) return;
    ++hng_test_detach_calls;
}

inline void io_uring_collector__destroy(io_uring_collector* skeleton)
{
    if (!skeleton) return;
    for (const auto* buffer : hng_test_rings) {
        if (buffer->map_fd == skeleton->maps.io_uring_events->fd)
            hng_test_bad_cleanup_order = true;
    }
    if (hng_test_last_object == skeleton->obj) hng_test_last_object = nullptr;
    hng_test_unregister_map(skeleton->maps.io_uring_events->fd);
    hng_test_unregister_map(skeleton->maps.reserve_failures->fd);
    hng_test_unregister_map(skeleton->maps.hng_role_filter->fd);
    hng_test_unregister_map(skeleton->maps.hng_corr_config->fd);
    hng_test_unregister_map(skeleton->maps.hng_corr_seq->fd);
    hng_test_unregister_map(skeleton->maps.hng_iou_counters->fd);
    hng_test_unregister_map(skeleton->maps.hng_iou_watch->fd);
    hng_test_unregister_map(skeleton->maps.hng_iou_rings->fd);
    hng_test_unregister_map(skeleton->maps.hng_iou_reqs->fd);
    delete skeleton->obj;
    --hng_test_live_skeletons;
    delete skeleton;
}

inline io_uring_collector* io_uring_collector__open_and_load()
{
    io_uring_collector* skeleton = io_uring_collector__open();
    if (!skeleton) return nullptr;
    if (io_uring_collector__load(skeleton) != 0) {
        io_uring_collector__destroy(skeleton);
        return nullptr;
    }
    return skeleton;
}

struct workqueue_collector {
    bpf_map workqueue_events_storage{hng_test_next_fd++};
    bpf_map reserve_failures_storage{hng_test_next_fd++};
    bpf_map role_filter_storage{hng_test_next_fd++};
    bpf_map corr_config_storage{hng_test_next_fd++};
    bpf_map corr_seq_storage{hng_test_next_fd++};
    bpf_map counters_storage{hng_test_next_fd++};
    bpf_map name_watch_storage{hng_test_next_fd++};
    bpf_map func_watch_storage{hng_test_next_fd++};
    bpf_map page_watch_storage{hng_test_next_fd++};
    bpf_map pending_storage{hng_test_next_fd++};
    bpf_map timer_storage{hng_test_next_fd++};
    bpf_map running_storage{hng_test_next_fd++};
    bpf_map task_stack_storage{hng_test_next_fd++};
    struct {
        bpf_map* workqueue_events;
        bpf_map* reserve_failures;
        bpf_map* hng_role_filter;
        bpf_map* hng_corr_config;
        bpf_map* hng_corr_seq;
        bpf_map* hng_wq_counters;
        bpf_map* hng_wq_name_watch;
        bpf_map* hng_wq_func_watch;
        bpf_map* hng_wq_page_watch;
        bpf_map* hng_wq_pending;
        bpf_map* hng_wq_timer;
        bpf_map* hng_wq_running;
        bpf_map* hng_corr_task_stack;
    } maps;
    struct {
        __u32 hng_wq_stack_enabled = 1;
        __u32 hng_wq_name_enabled  = 1;
    } rodata_storage;
    decltype(rodata_storage)* rodata = &rodata_storage;
    bpf_object* obj = nullptr;

    workqueue_collector()
        : maps{&workqueue_events_storage,
               &reserve_failures_storage,
               &role_filter_storage,
               &corr_config_storage,
               &corr_seq_storage,
               &counters_storage,
               &name_watch_storage,
               &func_watch_storage,
               &page_watch_storage,
               &pending_storage,
               &timer_storage,
               &running_storage,
               &task_stack_storage}
    {
        hng_test_register_map(workqueue_events_storage.fd,
                              hng_test_workqueue_events_map_spec());
        hng_test_register_map(reserve_failures_storage.fd,
                              hng_test_counter_map_spec());
        hng_test_register_map(role_filter_storage.fd,
                              hng_test_role_filter_map_spec());
        hng_test_register_map(corr_config_storage.fd,
                              hng_test_corr_config_map_spec());
        hng_test_register_map(corr_seq_storage.fd, hng_test_corr_seq_map_spec());
        hng_test_register_map(counters_storage.fd,
                              hng_test_workqueue_counters_map_spec());
        hng_test_register_map(name_watch_storage.fd,
                              hng_test_wq_name_watch_map_spec());
        hng_test_register_map(func_watch_storage.fd,
                              hng_test_wq_func_watch_map_spec());
        hng_test_register_map(page_watch_storage.fd,
                              hng_test_wq_page_watch_map_spec());
        hng_test_register_map(pending_storage.fd, hng_test_wq_pending_map_spec());
        hng_test_register_map(timer_storage.fd, hng_test_wq_timer_map_spec());
        hng_test_register_map(running_storage.fd, hng_test_wq_running_map_spec());
        hng_test_register_map(task_stack_storage.fd,
                              hng_test_corr_task_stack_map_spec());
        obj = new bpf_object{hng_test_make_programs("workqueue_collector"), {}};
        obj->maps            = {{"workqueue_events", &workqueue_events_storage},
                                {"reserve_failures", &reserve_failures_storage},
                                {"hng_role_filter", &role_filter_storage},
                                {"hng_corr_config", &corr_config_storage},
                                {"hng_corr_seq", &corr_seq_storage},
                                {"hng_wq_counters", &counters_storage},
                                {"hng_wq_name_watch", &name_watch_storage},
                                {"hng_wq_func_watch", &func_watch_storage},
                                {"hng_wq_page_watch", &page_watch_storage},
                                {"hng_wq_pending", &pending_storage},
                                {"hng_wq_timer", &timer_storage},
                                {"hng_wq_running", &running_storage},
                                {"hng_corr_task_stack", &task_stack_storage}};
        hng_test_last_object = obj;
    }
};

inline workqueue_collector* workqueue_collector__open()
{
    ++hng_test_open_calls;
    if (hng_test_open_failure) return nullptr;
    auto* result = new workqueue_collector;
    ++hng_test_live_skeletons;
    return result;
}

inline __u32 hng_test_wq_stack_enabled_at_load = 0;
inline __u32 hng_test_wq_name_enabled_at_load  = 0;

inline int workqueue_collector__load(workqueue_collector* skeleton)
{
    ++hng_test_load_calls;
    if (!skeleton) return -EINVAL;
    hng_test_wq_stack_enabled_at_load = skeleton->rodata->hng_wq_stack_enabled;
    hng_test_wq_name_enabled_at_load  = skeleton->rodata->hng_wq_name_enabled;
    if (!skeleton->maps.hng_corr_task_stack->autocreate) {
        hng_test_unregister_map(skeleton->maps.hng_corr_task_stack->fd);
        skeleton->maps.hng_corr_task_stack->fd = -ENOENT;
    }
    return hng_test_load_failure ? -EINVAL : 0;
}

inline int workqueue_collector__attach(workqueue_collector*)
{
    ++hng_test_attach_calls;
    return hng_test_attach_failure ? -EINVAL : 0;
}

inline void workqueue_collector__detach(workqueue_collector* skeleton)
{
    if (!skeleton) return;
    ++hng_test_detach_calls;
}

inline void workqueue_collector__destroy(workqueue_collector* skeleton)
{
    if (!skeleton) return;
    for (const auto* buffer : hng_test_rings) {
        if (buffer->map_fd == skeleton->maps.workqueue_events->fd)
            hng_test_bad_cleanup_order = true;
    }
    if (hng_test_last_object == skeleton->obj) hng_test_last_object = nullptr;
    hng_test_unregister_map(skeleton->maps.workqueue_events->fd);
    hng_test_unregister_map(skeleton->maps.reserve_failures->fd);
    hng_test_unregister_map(skeleton->maps.hng_role_filter->fd);
    hng_test_unregister_map(skeleton->maps.hng_corr_config->fd);
    hng_test_unregister_map(skeleton->maps.hng_corr_seq->fd);
    hng_test_unregister_map(skeleton->maps.hng_wq_counters->fd);
    hng_test_unregister_map(skeleton->maps.hng_wq_name_watch->fd);
    hng_test_unregister_map(skeleton->maps.hng_wq_func_watch->fd);
    hng_test_unregister_map(skeleton->maps.hng_wq_page_watch->fd);
    hng_test_unregister_map(skeleton->maps.hng_wq_pending->fd);
    hng_test_unregister_map(skeleton->maps.hng_wq_timer->fd);
    hng_test_unregister_map(skeleton->maps.hng_wq_running->fd);
    hng_test_unregister_map(skeleton->maps.hng_corr_task_stack->fd);
    delete skeleton->obj;
    --hng_test_live_skeletons;
    delete skeleton;
}

inline workqueue_collector* workqueue_collector__open_and_load()
{
    workqueue_collector* skeleton = workqueue_collector__open();
    if (!skeleton) return nullptr;
    if (workqueue_collector__load(skeleton) != 0) {
        workqueue_collector__destroy(skeleton);
        return nullptr;
    }
    return skeleton;
}

struct net_collector {
    bpf_map net_events_storage{hng_test_next_fd++};
    bpf_map reserve_failures_storage{hng_test_next_fd++};
    bpf_map role_filter_storage{hng_test_next_fd++};
    bpf_map corr_config_storage{hng_test_next_fd++};
    bpf_map corr_seq_storage{hng_test_next_fd++};
    bpf_map counters_storage{hng_test_next_fd++};
    bpf_map sock_storage{hng_test_next_fd++};
    bpf_map create_storage{hng_test_next_fd++};
    struct {
        bpf_map* net_events;
        bpf_map* reserve_failures;
        bpf_map* hng_role_filter;
        bpf_map* hng_corr_config;
        bpf_map* hng_corr_seq;
        bpf_map* hng_net_counters;
        bpf_map* hng_net_sock;
        bpf_map* hng_net_create;
    } maps;
    bpf_object* obj = nullptr;

    net_collector()
        : maps{&net_events_storage,  &reserve_failures_storage,
               &role_filter_storage, &corr_config_storage,
               &corr_seq_storage,    &counters_storage,
               &sock_storage,        &create_storage}
    {
        hng_test_register_map(net_events_storage.fd,
                              hng_test_net_events_map_spec());
        hng_test_register_map(reserve_failures_storage.fd,
                              hng_test_counter_map_spec());
        hng_test_register_map(role_filter_storage.fd,
                              hng_test_role_filter_map_spec());
        hng_test_register_map(corr_config_storage.fd,
                              hng_test_corr_config_map_spec());
        hng_test_register_map(corr_seq_storage.fd, hng_test_corr_seq_map_spec());
        hng_test_register_map(counters_storage.fd,
                              hng_test_net_counters_map_spec());
        hng_test_register_map(sock_storage.fd, hng_test_net_sock_map_spec());
        hng_test_register_map(create_storage.fd, hng_test_net_create_map_spec());
        obj       = new bpf_object{hng_test_make_programs("net_collector"), {}};
        obj->maps = {{"net_events", &net_events_storage},
                     {"reserve_failures", &reserve_failures_storage},
                     {"hng_role_filter", &role_filter_storage},
                     {"hng_corr_config", &corr_config_storage},
                     {"hng_corr_seq", &corr_seq_storage},
                     {"hng_net_counters", &counters_storage},
                     {"hng_net_sock", &sock_storage},
                     {"hng_net_create", &create_storage}};
        hng_test_last_object = obj;
    }
};

inline net_collector* net_collector__open()
{
    ++hng_test_open_calls;
    if (hng_test_open_failure) return nullptr;
    auto* result = new net_collector;
    ++hng_test_live_skeletons;
    return result;
}

inline int net_collector__load(net_collector* skeleton)
{
    ++hng_test_load_calls;
    if (!skeleton) return -EINVAL;
    return hng_test_load_failure ? -EINVAL : 0;
}

inline int net_collector__attach(net_collector*)
{
    ++hng_test_attach_calls;
    return hng_test_attach_failure ? -EINVAL : 0;
}

inline void net_collector__detach(net_collector* skeleton)
{
    if (!skeleton) return;
    ++hng_test_detach_calls;
}

inline void net_collector__destroy(net_collector* skeleton)
{
    if (!skeleton) return;
    for (const auto* buffer : hng_test_rings) {
        if (buffer->map_fd == skeleton->maps.net_events->fd)
            hng_test_bad_cleanup_order = true;
    }
    if (hng_test_last_object == skeleton->obj) hng_test_last_object = nullptr;
    hng_test_unregister_map(skeleton->maps.net_events->fd);
    hng_test_unregister_map(skeleton->maps.reserve_failures->fd);
    hng_test_unregister_map(skeleton->maps.hng_role_filter->fd);
    hng_test_unregister_map(skeleton->maps.hng_corr_config->fd);
    hng_test_unregister_map(skeleton->maps.hng_corr_seq->fd);
    hng_test_unregister_map(skeleton->maps.hng_net_counters->fd);
    hng_test_unregister_map(skeleton->maps.hng_net_sock->fd);
    hng_test_unregister_map(skeleton->maps.hng_net_create->fd);
    delete skeleton->obj;
    --hng_test_live_skeletons;
    delete skeleton;
}

inline net_collector* net_collector__open_and_load()
{
    net_collector* skeleton = net_collector__open();
    if (!skeleton) return nullptr;
    if (net_collector__load(skeleton) != 0) {
        net_collector__destroy(skeleton);
        return nullptr;
    }
    return skeleton;
}

struct umh_collector {
    bpf_map umh_events_storage{hng_test_next_fd++};
    bpf_map reserve_failures_storage{hng_test_next_fd++};
    bpf_map role_filter_storage{hng_test_next_fd++};
    bpf_map corr_config_storage{hng_test_next_fd++};
    bpf_map corr_seq_storage{hng_test_next_fd++};
    bpf_map counters_storage{hng_test_next_fd++};
    bpf_map req_storage{hng_test_next_fd++};
    bpf_map child_storage{hng_test_next_fd++};
    bpf_map soft_storage{hng_test_next_fd++};
    struct {
        bpf_map* umh_events;
        bpf_map* reserve_failures;
        bpf_map* hng_role_filter;
        bpf_map* hng_corr_config;
        bpf_map* hng_corr_seq;
        bpf_map* hng_umh_counters;
        bpf_map* hng_umh_req;
        bpf_map* hng_umh_child;
        bpf_map* hng_umh_soft;
    } maps;
    bpf_object* obj = nullptr;

    umh_collector()
        : maps{&umh_events_storage,  &reserve_failures_storage,
               &role_filter_storage, &corr_config_storage,
               &corr_seq_storage,    &counters_storage,
               &req_storage,         &child_storage,
               &soft_storage}
    {
        hng_test_register_map(umh_events_storage.fd,
                              hng_test_umh_events_map_spec());
        hng_test_register_map(reserve_failures_storage.fd,
                              hng_test_counter_map_spec());
        hng_test_register_map(role_filter_storage.fd,
                              hng_test_role_filter_map_spec());
        hng_test_register_map(corr_config_storage.fd,
                              hng_test_corr_config_map_spec());
        hng_test_register_map(corr_seq_storage.fd, hng_test_corr_seq_map_spec());
        hng_test_register_map(counters_storage.fd,
                              hng_test_umh_counters_map_spec());
        hng_test_register_map(req_storage.fd, hng_test_umh_req_map_spec());
        hng_test_register_map(child_storage.fd, hng_test_umh_child_map_spec());
        hng_test_register_map(soft_storage.fd, hng_test_umh_soft_map_spec());
        obj       = new bpf_object{hng_test_make_programs("umh_collector"), {}};
        obj->maps = {{"umh_events", &umh_events_storage},
                     {"reserve_failures", &reserve_failures_storage},
                     {"hng_role_filter", &role_filter_storage},
                     {"hng_corr_config", &corr_config_storage},
                     {"hng_corr_seq", &corr_seq_storage},
                     {"hng_umh_counters", &counters_storage},
                     {"hng_umh_req", &req_storage},
                     {"hng_umh_child", &child_storage},
                     {"hng_umh_soft", &soft_storage}};
        hng_test_last_object = obj;
    }
};

inline umh_collector* umh_collector__open()
{
    ++hng_test_open_calls;
    if (hng_test_open_failure) return nullptr;
    auto* result = new umh_collector;
    ++hng_test_live_skeletons;
    return result;
}

inline int umh_collector__load(umh_collector* skeleton)
{
    ++hng_test_load_calls;
    if (!skeleton) return -EINVAL;
    return hng_test_load_failure ? -EINVAL : 0;
}

inline int umh_collector__attach(umh_collector*)
{
    ++hng_test_attach_calls;
    return hng_test_attach_failure ? -EINVAL : 0;
}

inline void umh_collector__detach(umh_collector* skeleton)
{
    if (!skeleton) return;
    ++hng_test_detach_calls;
}

inline void umh_collector__destroy(umh_collector* skeleton)
{
    if (!skeleton) return;
    for (const auto* buffer : hng_test_rings) {
        if (buffer->map_fd == skeleton->maps.umh_events->fd)
            hng_test_bad_cleanup_order = true;
    }
    if (hng_test_last_object == skeleton->obj) hng_test_last_object = nullptr;
    hng_test_unregister_map(skeleton->maps.umh_events->fd);
    hng_test_unregister_map(skeleton->maps.reserve_failures->fd);
    hng_test_unregister_map(skeleton->maps.hng_role_filter->fd);
    hng_test_unregister_map(skeleton->maps.hng_corr_config->fd);
    hng_test_unregister_map(skeleton->maps.hng_corr_seq->fd);
    hng_test_unregister_map(skeleton->maps.hng_umh_counters->fd);
    hng_test_unregister_map(skeleton->maps.hng_umh_req->fd);
    hng_test_unregister_map(skeleton->maps.hng_umh_child->fd);
    hng_test_unregister_map(skeleton->maps.hng_umh_soft->fd);
    delete skeleton->obj;
    --hng_test_live_skeletons;
    delete skeleton;
}

inline umh_collector* umh_collector__open_and_load()
{
    umh_collector* skeleton = umh_collector__open();
    if (!skeleton) return nullptr;
    if (umh_collector__load(skeleton) != 0) {
        umh_collector__destroy(skeleton);
        return nullptr;
    }
    return skeleton;
}

#endif
