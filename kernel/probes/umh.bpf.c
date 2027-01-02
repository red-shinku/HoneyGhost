/**
 * @file umh.bpf.c
 * @brief 用户态辅助程序生命周期探针（TYPE=HNG_EVENT_UMH）
 * @details 请求侧以 subprocess_info 指针建立请求表并分配令牌；出生侧在子任务
 *          上下文里把请求转写为 child_pid 表；落地侧在 sched_process_exec 命中
 *          child 表后提交 UMH_EXEC。出生钩子缺失时退化为 path_hash 软匹配表，
 *          与普通 exec 区分开，不凭 pid 猜测关联。
 * @author red_shinku
 * @date 2026.12.10
 */

#include "kernel/compat/include/vmlinux.bpf.h"
#include "kernel/local_corr/include/corr_allocator.bpf.h"
#include "kernel/event_model/include/task_kind.bpf.h"
#include "kernel/uapi/events/umh_event.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "kernel/probes/src/common/kernel_helpers.bpf.h"
#include "kernel/probes/src/umh/umh_event_builders.bpf.h"
#include "kernel/probes/src/umh/umh_event_commit.bpf.h"
#include "kernel/probes/src/umh/umh_maps.bpf.h"

/// @brief 请求到出生的最长保留时间
#define HNG_UMH_STALE_NS (30ULL * 1000000000ULL)
/// @brief 内核 EEXIST；BPF 程序不引入 host errno.h
#define HNG_UMH_EEXIST 17

/**
 * @brief 把请求的 wait 原值映射成来源标志。
 * @param wait call_usermodehelper_exec 的 wait 入参。
 * @return HNG_UMH_F_NO_WAIT / WAIT_EXEC / WAIT_PROC 之一；KILLABLE 位忽略。
 */
static __always_inline __u32 hng_umh_wait_flags(__s32 wait)
{
    switch (wait & 3) {
        case HNG_UMH_WAIT_EXEC:
            return HNG_UMH_F_WAIT_EXEC;
        case HNG_UMH_WAIT_PROC:
            return HNG_UMH_F_WAIT_PROC;
        default:
            return HNG_UMH_F_NO_WAIT;
    }
}

/**
 * @brief 判定 argv[0] 是否以 modprobe 结尾。
 * @param argv0 已读取的 argv[0] 定长缓冲；可为空。
 * @return 以 modprobe 结尾为 true。
 * @note 只看文件名尾部，不解析符号链接，故只是提示位。
 */
static __always_inline int hng_umh_is_modprobe(const char *argv0)
{
    if (!argv0) {
        return 0;
    }
    __u32 len = 0;
#pragma unroll
    for (__u32 i = 0; i < HNG_UMH_ARGV_LEN; ++i) {
        if (argv0[i] == '\0') {
            break;
        }
        ++len;
    }
    if (len < 8) {
        return 0;
    }
    const char *tail = argv0 + len - 8;
    return tail[0] == 'm' && tail[1] == 'o' && tail[2] == 'd' && tail[3] == 'p' &&
           tail[4] == 'r' && tail[5] == 'o' && tail[6] == 'b' && tail[7] == 'e';
}

/**
 * @brief 写入请求表项；同键冲突按陈旧或拒绝处理。
 * @return 0 成功；负数失败。
 */
static __always_inline int hng_umh_insert_req(
    __u64 key, const struct hng_umh_req_value *value, __u64 now)
{
    long result = bpf_map_update_elem(&hng_umh_req, &key, value, BPF_NOEXIST);
    if (result == 0) {
        return 0;
    }
    if (result != -HNG_UMH_EEXIST) {
        hng_umh_count(HNG_UMH_CNT_CORR_ORPHAN);
        return (int)result;
    }

    struct hng_umh_req_value *old = bpf_map_lookup_elem(&hng_umh_req, &key);
    if (old && now > old->corr.submit_ts + HNG_UMH_STALE_NS) {
        bpf_map_delete_elem(&hng_umh_req, &key);
        hng_umh_count(HNG_UMH_CNT_CORR_STALE);
        result = bpf_map_update_elem(&hng_umh_req, &key, value, BPF_NOEXIST);
        if (result == 0) {
            return 0;
        }
    }
    hng_umh_count(HNG_UMH_CNT_CORR_COLLISION);
    return -HNG_UMH_EEXIST;
}

/**
 * @brief 提交一条 UMH_REQUEST 事件。
 * @param task 事件主体，即发起请求的任务。
 * @param value 请求表项；corr.id 为 0 时按 ORPHAN 提交。
 * @param match_type 本次提交的关联依据。
 */
static __always_inline void hng_umh_emit_request(
    struct task_struct *task, const struct hng_umh_req_value *value,
    __u8 match_type)
{
    if (!task || !value) {
        return;
    }
    struct umh_event *event = hng_umh_reserve_request();
    if (!event) {
        return;
    }
    hng_umh_init_head(&event->hdr, task, UMH_REQUEST);
    hng_umh_corr_from_entry(&event->hdr.corr, &value->corr,
                            value->corr.id == 0 ? CORR_MATCH_ORPHAN : match_type);
    event->request_event.wait_mode = value->wait_mode;
    event->request_event.flags     = value->flags;
    event->request_event.path_hash = value->path_hash;
    __builtin_memcpy(event->request_event.argv0, value->argv0,
                     sizeof(event->request_event.argv0));
    __builtin_memcpy(event->request_event.argv1, value->argv1,
                     sizeof(event->request_event.argv1));
    hng_umh_submit(event);
    hng_umh_count(HNG_UMH_CNT_REQUEST_SUBMITTED);
}

/**
 * @brief call_usermodehelper_exec 入口：建立请求表并提交 UMH_REQUEST。
 * @param[in] ctx 寄存器上下文，PARM1 是 struct subprocess_info *。
 * @return 始终返回 0。
 */
SEC("kprobe/call_usermodehelper_exec")
int trace_umh_request(struct pt_regs *ctx)
{
    if (!ctx) {
        return 0;
    }
    struct subprocess_info *sub_info =
        (struct subprocess_info *)PT_REGS_PARM1(ctx);
    if (!sub_info) {
        return 0;
    }
    if (!hng_should_collect()) {
        hng_umh_count(HNG_UMH_CNT_GATE_SKIPPED);
        return 0;
    }
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task) {
        return 0;
    }

    __u64 now        = bpf_ktime_get_ns();
    __u64 key        = (__u64)sub_info;
    const char *path = BPF_CORE_READ(sub_info, path);
    char **argv      = BPF_CORE_READ(sub_info, argv);
    __s32 wait       = (__s32)BPF_CORE_READ(sub_info, wait);

    struct hng_umh_req_value value;
    __builtin_memset(&value, 0, sizeof(value));
    char path_buf[HNG_UMH_PATH_HASH_LEN];
    __builtin_memset(path_buf, 0, sizeof(path_buf));
    hng_umh_read_path(path_buf, sizeof(path_buf), path);
    value.path_hash      = hng_umh_hash_path(path_buf, sizeof(path_buf));
    value.wait_mode      = (__u32)wait;
    value.flags          = hng_umh_wait_flags(wait);

    __u32 argv_truncated = 0;
    const char *arg      = NULL;
    if (argv && bpf_probe_read_kernel(&arg, sizeof(arg), &argv[0]) == 0 && arg) {
        if (hng_umh_read_argv(value.argv0, sizeof(value.argv0), arg)) {
            argv_truncated = 1;
        }
    }
    arg = NULL;
    if (argv && bpf_probe_read_kernel(&arg, sizeof(arg), &argv[1]) == 0 && arg) {
        if (hng_umh_read_argv(value.argv1, sizeof(value.argv1), arg)) {
            argv_truncated = 1;
        }
    }
    if (argv_truncated) {
        value.flags |= HNG_UMH_F_ARGV_TRUNCATED;
        hng_umh_count(HNG_UMH_CNT_ARGV_TRUNCATED);
    }
    if (hng_umh_is_modprobe(value.argv0)) {
        value.flags |= HNG_UMH_F_MODPROBE;
    }

    __u64 id = hng_corr_alloc(CORR_KIND_UMH);
    if (id == 0) {
        hng_umh_count(HNG_UMH_CNT_ALLOC_FAILED);
    }
    hng_corr_entry_init(&value.corr, id, now, CORR_S_CREATED,
                        CORR_MATCH_GENERATION);

    if (hng_umh_insert_req(key, &value, now) != 0) {
        struct hng_umh_req_value orphan = value;
        __builtin_memset(&orphan.corr, 0, sizeof(orphan.corr));
        hng_umh_emit_request(task, &orphan, CORR_MATCH_ORPHAN);
        return 0;
    }

    struct hng_umh_child_value soft;
    __builtin_memset(&soft, 0, sizeof(soft));
    soft.corr       = value.corr;
    soft.path_hash  = value.path_hash;
    soft.request_ts = now;
    soft.wait_mode  = value.wait_mode;
    soft.flags      = value.flags;
    if (bpf_map_update_elem(&hng_umh_soft, &value.path_hash, &soft, BPF_ANY) !=
        0) {
        hng_umh_count(HNG_UMH_CNT_CORR_ORPHAN);
    }

    hng_umh_emit_request(task, &value, CORR_MATCH_GENERATION);
    return 0;
}

/**
 * @brief 出生钩子的公共实现：把请求表项转写为 child_pid 表项。
 * @param[in] sub_info 当前子任务正在执行的 subprocess_info。
 * @return 始终返回 0。
 * @note 本钩子不提交事件；请求表项在转写后删除，故两个兼容符号同时挂载时
 *       第二次调用不会重复写 child 表。
 */
static __always_inline int hng_umh_child_spawn(struct subprocess_info *sub_info)
{
    if (!sub_info) {
        return 0;
    }
    __u64 key                     = (__u64)sub_info;
    struct hng_umh_req_value *req = bpf_map_lookup_elem(&hng_umh_req, &key);
    if (!req) {
        hng_umh_count(HNG_UMH_CNT_CHILD_MISS);
        return 0;
    }

    __u64 now                      = bpf_ktime_get_ns();
    struct hng_umh_req_value value = *req;
    bpf_map_delete_elem(&hng_umh_req, &key);
    if (now > value.corr.submit_ts + HNG_UMH_STALE_NS) {
        hng_umh_count(HNG_UMH_CNT_CORR_STALE);
        return 0;
    }

    struct task_struct *child = (struct task_struct *)bpf_get_current_task_btf();
    if (!child) {
        return 0;
    }
    __u32 child_pid = BPF_CORE_READ(child, pid);
    if (child_pid == 0) {
        return 0;
    }

    struct hng_umh_child_value child_value;
    __builtin_memset(&child_value, 0, sizeof(child_value));
    child_value.corr       = value.corr;
    child_value.path_hash  = value.path_hash;
    child_value.request_ts = value.corr.submit_ts;
    child_value.wait_mode  = value.wait_mode;
    child_value.flags      = value.flags;
    // 当前请求必须覆盖同 pid 的旧表项：子进程可能未走到 exec 就退出，pid
    // 随后被同一次请求链复用；重复调用同一出生钩子已由请求表删除挡住。
    if (bpf_map_update_elem(&hng_umh_child, &child_pid, &child_value, BPF_ANY) !=
        0) {
        hng_umh_count(HNG_UMH_CNT_CORR_COLLISION);
    }
    // 只删除属于本请求的软匹配项：同一路径的后续请求会覆盖它。
    struct hng_umh_child_value *soft =
        value.path_hash == 0
            ? NULL
            : bpf_map_lookup_elem(&hng_umh_soft, &value.path_hash);
    if (soft && soft->corr.id == value.corr.id) {
        bpf_map_delete_elem(&hng_umh_soft, &value.path_hash);
    }
    return 0;
}

/// @brief call_usermodehelper_exec_async 的出生探针。
SEC("kprobe/call_usermodehelper_exec_async")
int trace_umh_child_async(struct pt_regs *ctx)
{
    if (!ctx) {
        return 0;
    }
    return hng_umh_child_spawn((struct subprocess_info *)PT_REGS_PARM1(ctx));
}

/// @brief 旧符号 ____call_usermodehelper 的兼容探针。
SEC("kprobe/____call_usermodehelper")
int trace_umh_child_legacy(struct pt_regs *ctx)
{
    if (!ctx) {
        return 0;
    }
    return hng_umh_child_spawn((struct subprocess_info *)PT_REGS_PARM1(ctx));
}

/**
 * @brief 辅助程序落地：命中 child 表才算精确关联，否则退软匹配表。
 * @details child 表命中但请求过期或 path_hash 不符时，用 ORPHAN 提交且
 *          不带令牌；child 表与软匹配表都未命中说明这次 exec 没有任何
 *          UMH 请求证据，直接返回，不为普通 exec 产事件。
 */
SEC("tracepoint/sched/sched_process_exec")
int trace_umh_exec(struct trace_event_raw_sched_process_exec *ctx)
{
    if (!ctx) {
        return 0;
    }
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task) {
        return 0;
    }

    __u32 pid     = (__u32)BPF_CORE_READ(ctx, pid);
    __u32 old_pid = (__u32)BPF_CORE_READ(ctx, old_pid);
    __u32 loc     = BPF_CORE_READ(ctx, __data_loc_filename);
    char path[HNG_UMH_PATH_HASH_LEN];
    __builtin_memset(path, 0, sizeof(path));
    hng_read_trace_loc(path, sizeof(path), ctx, loc);
    __u64 path_hash = hng_umh_hash_path(path, sizeof(path));
    __u64 now       = bpf_ktime_get_ns();

    struct hng_umh_child_value matched;
    __builtin_memset(&matched, 0, sizeof(matched));
    int have        = 0;
    __u8 match_type = CORR_MATCH_ORPHAN;
    int emit_orphan = 0;

    struct hng_umh_child_value *child =
        pid == 0 ? NULL : bpf_map_lookup_elem(&hng_umh_child, &pid);
    if (child) {
        matched = *child;
        bpf_map_delete_elem(&hng_umh_child, &pid);
        if (now > matched.request_ts + HNG_UMH_STALE_NS) {
            hng_umh_count(HNG_UMH_CNT_CORR_STALE);
            hng_umh_count(HNG_UMH_CNT_CORR_ORPHAN);
            emit_orphan = 1;
        }
        else if (matched.path_hash != 0 && path_hash != 0 &&
                 matched.path_hash != path_hash) {
            hng_umh_count(HNG_UMH_CNT_HASH_MISMATCH);
            hng_umh_count(HNG_UMH_CNT_CORR_ORPHAN);
            emit_orphan = 1;
        }
        else {
            have       = 1;
            match_type = CORR_MATCH_GENERATION;
        }
    }
    else {
        struct hng_umh_child_value *soft =
            path_hash == 0 ? NULL
                           : bpf_map_lookup_elem(&hng_umh_soft, &path_hash);
        if (!soft) {
            return 0;
        }
        matched = *soft;
        bpf_map_delete_elem(&hng_umh_soft, &path_hash);
        if (now > matched.request_ts + HNG_UMH_STALE_NS) {
            hng_umh_count(HNG_UMH_CNT_CORR_STALE);
            hng_umh_count(HNG_UMH_CNT_CORR_ORPHAN);
            emit_orphan = 1;
        }
        else {
            have       = 1;
            match_type = CORR_MATCH_SOFT_TIME;
            hng_umh_count(HNG_UMH_CNT_SOFT_MATCH);
        }
    }

    if (!have && !emit_orphan) {
        return 0;
    }

    struct hng_umh_child_value orphan;
    __builtin_memset(&orphan, 0, sizeof(orphan));
    const struct hng_umh_child_value *use = have ? &matched : &orphan;

    struct umh_event *event               = hng_umh_reserve_exec();
    if (!event) {
        return 0;
    }
    hng_umh_init_head(&event->hdr, task, UMH_EXEC);
    hng_umh_corr_from_entry(&event->hdr.corr, &use->corr,
                            use->corr.id == 0 ? CORR_MATCH_ORPHAN : match_type);
    event->exec_event.old_pid   = old_pid;
    event->exec_event.path_hash = path_hash;
    if (have && now > matched.request_ts) {
        event->exec_event.latency_ns = now - matched.request_ts;
    }
    hng_umh_submit(event);
    if (have) {
        hng_umh_count(HNG_UMH_CNT_EXEC_MATCHED);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
