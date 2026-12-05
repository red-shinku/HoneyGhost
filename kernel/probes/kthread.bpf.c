/**
 * @file kthread.bpf.c
 * @brief 内核线程生命周期探针（TYPE=HNG_EVENT_KTHREAD）
 * @details 对 wake_up_new_task / kthread_create_on_node / sched_process_exit /
 *          task_rename 四个 hook 只处理内核线程；事件走 kthread_events，
 *          记录长度按 SUBTYPE 在编译期确定。
 * @author red_shinku
 * @date 2026.12.04
 */

#include "kernel/include/vmlinux.h"
#include "kernel/include/kthread_event.h"
#include "kernel/include/task_kind.bpf.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "kernel/src/kernel_helpers.bpf.h"
#include "kernel/src/kthread_maps.bpf.h"
#include "kernel/src/kthread_event_builders.bpf.h"
#include "kernel/src/kthread_event_commit.bpf.h"

/**
 * @brief 内核线程诞生事件。
 * @details 主体是新线程自身；创建者优先取 kthread_create_on_node 登记的
 *          请求者，缺失时退回 current。
 * @param[in] ctx kprobe 寄存器上下文，PARM1 = struct task_struct *child。
 * @return 始终返回 0；非内核线程、线程与事件空间不足时跳过提交。
 * @note 只处理 pid == tgid 的内核线程；线程创建不在此提交。
 * @note 请求者表命中后即删除表项；未命中时 creator_source=0。
 */
SEC("kprobe/wake_up_new_task")
int trace_kthread_birth(struct pt_regs *ctx)
{
    struct task_struct *child = (struct task_struct *)PT_REGS_PARM1(ctx);
    if (!child) {
        return 0;
    }

    if (BPF_CORE_READ(child, pid) != BPF_CORE_READ(child, tgid)) {
        return 0;
    }
    if (hng_task_kind(child) != TASK_KTHREAD) {
        return 0;
    }

    struct task_struct *parent  = BPF_CORE_READ(child, real_parent);
    struct kthread_event *event = hng_kthread_reserve_birth();
    if (!event) {
        return 0;
    }

    //! @note 创建者默认取 current；请求者表命中时改用登记的请求者身份
    __u32 child_pid     = BPF_CORE_READ(child, pid);
    __u32 creator_pid   = 0;
    __u32 creator_tid   = 0;
    __u32 creator_kind  = TASK_USER;
    __u64 creator_start = 0;
    __u8 creator_source = 0;
    char creator_comm[16];
    __builtin_memset(creator_comm, 0, sizeof(creator_comm));

    struct hng_kthread_spawn_info *info =
        bpf_map_lookup_elem(&hng_kthread_spawn, &child_pid);
    if (info) {
        //! @note 表项只存请求者组长身份，creator_tid 取同一标识
        creator_pid   = info->requester_pid;
        creator_tid   = info->requester_pid;
        creator_kind  = info->requester_task_kind;
        creator_start = info->requester_start_time;
        __builtin_memcpy(creator_comm, info->requester_comm,
                         sizeof(creator_comm));
        creator_source = 1;
        bpf_map_delete_elem(&hng_kthread_spawn, &child_pid);
    }
    else {
        struct task_struct *creator =
            (struct task_struct *)bpf_get_current_task();
        if (creator) {
            creator_tid                = BPF_CORE_READ(creator, pid);
            creator_kind               = hng_task_kind(creator);
            struct task_struct *leader = BPF_CORE_READ(creator, group_leader);
            if (leader) {
                creator_pid = BPF_CORE_READ(leader, tgid);
                creator_start =
                    BPF_CORE_READ(leader, start_boottime) / NSEC_PER_USER_HZ;
            }
            BPF_CORE_READ_STR_INTO(&creator_comm, creator, comm);
        }
    }

    hng_kthread_init_head(&event->hdr, child, KTHREAD_BIRTH);
    __u64 corr_id = hng_corr_alloc(CORR_KIND_KTASK);
    hng_kthread_init_birth_corr(&event->hdr, creator_pid, creator_start, corr_id);

    event->birth_event.task_flags        = BPF_CORE_READ(child, flags);
    event->birth_event.creator_tid       = creator_tid;
    event->birth_event.creator_task_kind = creator_kind;
    event->birth_event.real_parent_pid   = 0;
    if (parent) {
        event->birth_event.real_parent_pid = BPF_CORE_READ(parent, tgid);
    }
    event->birth_event.creator_source = creator_source;
    event->birth_event.umh_hint       = 0;
    __builtin_memcpy(event->birth_event.creator_comm, creator_comm,
                     sizeof(event->birth_event.creator_comm));

    hng_kthread_submit(event);
    return 0;
}

/**
 * @brief 登记 kthread_create_on_node 的真实请求者。
 * @param[in] ctx kretprobe 寄存器上下文，RC = struct task_struct *。
 * @return 始终返回 0；返回 NULL、ERR_PTR 或读取失败时跳过登记。
 * @note 键是新线程 tid；wake_up_new_task 侧的诞生探针消费并删除。
 * @note 表项只覆盖 kthread_create 路径的补正，未命中时由诞生探针退回 current。
 */
SEC("kretprobe/kthread_create_on_node")
int trace_kthread_create_return(struct pt_regs *ctx)
{
    __u64 ret = PT_REGS_RC(ctx);
    if (!ret || ret > (__u64)-4096) {
        return 0;
    }

    struct task_struct *child = (struct task_struct *)ret;
    __u32 child_pid           = BPF_CORE_READ(child, pid);
    if (!child_pid) {
        return 0;
    }

    struct task_struct *requester = (struct task_struct *)bpf_get_current_task();
    if (!requester) {
        return 0;
    }

    struct hng_kthread_spawn_info info;
    __builtin_memset(&info, 0, sizeof(info));
    info.requester_pid         = BPF_CORE_READ(requester, tgid);
    info.requester_tid         = BPF_CORE_READ(requester, pid);
    info.requester_task_kind   = hng_task_kind(requester);

    struct task_struct *leader = BPF_CORE_READ(requester, group_leader);
    if (leader) {
        info.requester_start_time =
            BPF_CORE_READ(leader, start_boottime) / NSEC_PER_USER_HZ;
    }
    BPF_CORE_READ_STR_INTO(&info.requester_comm, requester, comm);

    bpf_map_update_elem(&hng_kthread_spawn, &child_pid, &info, BPF_ANY);
    return 0;
}

/**
 * @brief 内核线程退出事件。
 * @param[in] ctx tracepoint 上下文，不使用。
 * @return 始终返回 0；非内核线程或事件空间不足时跳过提交。
 * @note 退出码规则与 syscall 的进程退出事件一致：低 7 位非零表示被信号终止。
 * @note 关联块全 0，发起者由用户态按 registry 回填。
 */
SEC("tracepoint/sched/sched_process_exit")
int trace_kthread_exit(void *ctx)
{
    (void)ctx;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (hng_task_kind(task) != TASK_KTHREAD) {
        return 0;
    }

    struct kthread_event *event = hng_kthread_reserve_exit();
    if (!event) {
        return 0;
    }

    hng_kthread_init_head(&event->hdr, task, KTHREAD_EXIT);

    //! @note 低 7 位非零表示被信号终止，否则高位是退出状态码
    s32 code                      = BPF_CORE_READ(task, exit_code);
    event->exit_event.exit_signal = code & 0x7f;
    if (code & 0x7f) {
        event->exit_event.exit_code = -(code & 0x7f);
    }
    else {
        event->exit_event.exit_code = code >> 8;
    }

    __u64 start = BPF_CORE_READ(task, start_boottime);
    __u64 now   = bpf_ktime_get_ns();
    if (now > start) {
        event->exit_event.lifetime_ns = now - start;
    }
    event->exit_event.task_flags = BPF_CORE_READ(task, flags);

    hng_kthread_submit(event);
    return 0;
}

/**
 * @brief 内核线程改名事件。
 * @param[in] ctx tracepoint raw entry 上下文。
 * @return 始终返回 0；非内核线程、非当前任务改名或事件空间不足时跳过。
 * @note entry 布局：trace_entry(8) + pid(4) + oldcomm(16) + newcomm(16)。
 * @note head.comm 取 current->comm（新名）；old_comm 从 entry 偏移 12 读取。
 * @note 关联块全 0，发起者由用户态按 registry 回填。
 */
SEC("tracepoint/task/task_rename")
int trace_kthread_rename(void *ctx)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (hng_task_kind(task) != TASK_KTHREAD) {
        return 0;
    }

    __u32 entry_pid = 0;
    if (bpf_probe_read_kernel(&entry_pid, sizeof(entry_pid),
                              (const char *)ctx + 8)) {
        return 0;
    }
    if (entry_pid != BPF_CORE_READ(task, pid)) {
        return 0;
    }

    struct kthread_event *event = hng_kthread_reserve_rename();
    if (!event) {
        return 0;
    }

    hng_kthread_init_head(&event->hdr, task, KTHREAD_RENAME);
    hng_read_trace_string(event->rename_event.old_comm,
                          sizeof(event->rename_event.old_comm), ctx, 12);
    event->rename_event.renamer_tid       = BPF_CORE_READ(task, pid);
    event->rename_event.renamer_task_kind = TASK_KTHREAD;

    hng_kthread_submit(event);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
