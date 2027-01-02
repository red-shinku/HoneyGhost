/**
 * @file lifecycle.bpf.h
 * @brief 通过 CO-RE 读取任务改名与 cgroup 迁移的目标任务和载荷。
 */
#ifndef HNG_COMPAT_LIFECYCLE_BPF_H_
#define HNG_COMPAT_LIFECYCLE_BPF_H_

#ifdef __bpf__
#include "kernel/src/compat/vmlinux_x86_64.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#define HNG_LIFECYCLE_CORE __attribute__((preserve_access_index))
#else
#define HNG_LIFECYCLE_CORE
#endif
#include "kernel/uapi/events/syscall_event.h"

/** @brief 改名事件的定长字段视图。 */
struct trace_event_raw_task_rename___hng {
    __s32 pid;
    char oldcomm[16];
    char newcomm[16];
} HNG_LIFECYCLE_CORE;

/** @brief cgroup_migrate 事件类的目标任务与动态路径描述符视图。 */
struct trace_event_raw_cgroup_migrate___hng {
    __s32 pid;
    __u32 __data_loc_dst_path;
} HNG_LIFECYCLE_CORE;

#undef HNG_LIFECYCLE_CORE

/** @brief 区分布局不支持、读取失败及无效记录。 */
enum hng_lifecycle_read_result {
    HNG_LIFECYCLE_READ_OK = 0,
    HNG_LIFECYCLE_UNSUPPORTED,
    HNG_LIFECYCLE_READ_FAILED,
    HNG_LIFECYCLE_INVALID_ENTRY,
};

/** @brief 读取改名目标和两个定长名称；失败时调用者须丢弃载荷。 */
static __always_inline enum hng_lifecycle_read_result hng_compat_read_task_rename(
    const void *ctx, struct process_event *out)
{
    const struct trace_event_raw_task_rename___hng *view =
        (const struct trace_event_raw_task_rename___hng *)ctx;
    if (!bpf_core_field_exists(view->pid) ||
        !bpf_core_field_exists(view->oldcomm) ||
        !bpf_core_field_exists(view->newcomm) ||
        bpf_core_field_size(view->pid) != sizeof(__s32) ||
        bpf_core_field_size(view->oldcomm) != sizeof(out->old_comm) ||
        bpf_core_field_size(view->newcomm) != sizeof(out->new_comm))
        return HNG_LIFECYCLE_UNSUPPORTED;

    __s32 pid         = 0;
    const char *entry = (const char *)ctx;
    if (bpf_probe_read_kernel(&pid, sizeof(pid),
                              entry + bpf_core_field_offset(view->pid)))
        return HNG_LIFECYCLE_READ_FAILED;
    if (pid <= 0) return HNG_LIFECYCLE_INVALID_ENTRY;

    const char *old_comm = entry + bpf_core_field_offset(view->oldcomm);
    const char *new_comm = entry + bpf_core_field_offset(view->newcomm);
    if (bpf_probe_read_kernel_str(out->old_comm, sizeof(out->old_comm),
                                  old_comm) <= 0 ||
        bpf_probe_read_kernel_str(out->new_comm, sizeof(out->new_comm),
                                  new_comm) <= 0)
        return HNG_LIFECYCLE_READ_FAILED;

    out->target_pid = (__u32)pid;
    return HNG_LIFECYCLE_READ_OK;
}

/** @brief 读取迁移目标和有界的 __data_loc 路径；失败时调用者须丢弃载荷。 */
static __always_inline enum hng_lifecycle_read_result
hng_compat_read_cgroup_attach_task(const void *ctx, struct process_event *out)
{
    const struct trace_event_raw_cgroup_migrate___hng *view =
        (const struct trace_event_raw_cgroup_migrate___hng *)ctx;
    if (!bpf_core_field_exists(view->pid) ||
        !bpf_core_field_exists(view->__data_loc_dst_path) ||
        bpf_core_field_size(view->pid) != sizeof(__s32) ||
        bpf_core_field_size(view->__data_loc_dst_path) != sizeof(__u32))
        return HNG_LIFECYCLE_UNSUPPORTED;

    const char *entry   = (const char *)ctx;
    const __u32 pid_off = bpf_core_field_offset(view->pid);
    const __u32 loc_off = bpf_core_field_offset(view->__data_loc_dst_path);
    __s32 pid           = 0;
    __u32 loc           = 0;
    if (bpf_probe_read_kernel(&pid, sizeof(pid), entry + pid_off) ||
        bpf_probe_read_kernel(&loc, sizeof(loc), entry + loc_off))
        return HNG_LIFECYCLE_READ_FAILED;
    if (pid <= 0) return HNG_LIFECYCLE_INVALID_ENTRY;

    const __u32 data_off    = loc & 0xffff;
    const __u32 data_len    = loc >> 16;
    // 读取窗口不得覆盖已知固定字段或超出允许的记录范围。
    const __u32 entry_limit = 4096;
    if (!data_len || data_off < loc_off + sizeof(loc) ||
        data_off < pid_off + sizeof(pid) || data_off >= entry_limit ||
        data_len > entry_limit - data_off)
        return HNG_LIFECYCLE_INVALID_ENTRY;

    const __u32 cap   = sizeof(out->cgroup_path);
    const __u32 limit = data_len < cap ? data_len : cap;
    const char *path  = entry + data_off;
    const long copied = bpf_probe_read_kernel_str(out->cgroup_path, limit, path);
    if (copied <= 0) return HNG_LIFECYCLE_READ_FAILED;

    // 缓冲未截断时，描述符范围内必须存在原始终止符。
    if (data_len <= cap && copied == data_len) {
        char last = 0;
        if (bpf_probe_read_kernel(&last, sizeof(last), path + data_len - 1))
            return HNG_LIFECYCLE_READ_FAILED;
        if (last != '\0') return HNG_LIFECYCLE_INVALID_ENTRY;
    }

    out->target_pid = (__u32)pid;
    return HNG_LIFECYCLE_READ_OK;
}

#endif  // HNG_COMPAT_LIFECYCLE_BPF_H_
