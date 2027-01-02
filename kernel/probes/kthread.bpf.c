/**
 * @file kthread.bpf.c
 * @brief 内核线程生命周期探针（TYPE=HNG_EVENT_KTHREAD）
 * @details 对 wake_up_new_task / kthread_create_on_node / kernel_thread /
 *          sched_process_exit / __set_task_comm 五个 hook 只处理内核线程；
 *          事件走 kthread_events，记录长度按 SUBTYPE 在编译期确定。
 * @author red_shinku
 * @date 2026.12.04
 */

#include "kernel/compat/include/vmlinux.bpf.h"
#include "kernel/uapi/events/kthread_event.h"
#include "kernel/event_model/include/task_kind.bpf.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "kernel/probes/src/kthread/kthread_maps.bpf.h"
#include "kernel/probes/src/kthread/kthread_event_builders.bpf.h"
#include "kernel/probes/src/kthread/kthread_event_commit.bpf.h"

/**
 * @brief 内核线程诞生事件。
 * @details 主体是新线程自身；创建者优先取 kernel_thread 按线程名登记的
 *          请求者，缺失时区分 kthreadd 代办与 current 直连。
 * @param[in] ctx kprobe 寄存器上下文，PARM1 = struct task_struct *child。
 * @return 始终返回 0；非内核线程、线程与事件空间不足时跳过提交。
 * @note 只处理 pid == tgid 的内核线程；线程创建不在此提交。
 * @note 待诞生表命中后即删除表项；creator_source 见
 *       struct kthread_birth_event。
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

    //! @note 创建者先查待诞生表；命中才视为真实请求者
    __u32 creator_pid   = 0;
    __u32 creator_tid   = 0;
    __u32 creator_kind  = TASK_USER;
    __u64 creator_start = 0;
    __u8 creator_source = 0;
    char creator_comm[16];
    __builtin_memset(creator_comm, 0, sizeof(creator_comm));

    char child_comm[16];
    __builtin_memset(child_comm, 0, sizeof(child_comm));
    BPF_CORE_READ_STR_INTO(&child_comm, child, comm);

    struct hng_kthread_requester_info *pending =
        bpf_map_lookup_elem(&hng_kthread_pending, &child_comm);
    if (pending) {
        creator_pid   = pending->pid;
        creator_tid   = pending->tid;
        creator_kind  = pending->task_kind;
        creator_start = pending->start_time;
        __builtin_memcpy(creator_comm, pending->comm, sizeof(creator_comm));
        creator_source = 1;
        bpf_map_delete_elem(&hng_kthread_pending, &child_comm);
    }
    else {
        struct task_struct *creator =
            (struct task_struct *)bpf_get_current_task();
        if (creator && BPF_CORE_READ(creator, pid) == HNG_KTHREADD_PID) {
            //! @note kthreadd 代办创建，不是真实发起者，证据不足
            creator_source = 2;
        }
        else if (creator) {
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
    init_event_head_parent(&event->hdr.head, parent);
    __u64 corr_id = hng_corr_alloc(CORR_KIND_KTASK);
    hng_kthread_init_birth_corr(&event->hdr, creator_pid, creator_start, corr_id);

    event->birth_event.task_flags        = BPF_CORE_READ(child, flags);
    event->birth_event.creator_tid       = creator_tid;
    event->birth_event.creator_task_kind = creator_kind;
    event->birth_event.creator_source    = creator_source;
    __builtin_memcpy(event->birth_event.creator_comm, creator_comm,
                     sizeof(event->birth_event.creator_comm));

    hng_kthread_submit(event);
    return 0;
}

/**
 * @brief 登记 kthread_create_on_node 的真实请求者。
 * @param[in] ctx kprobe 寄存器上下文，PARM1 = 线程函数，
 *            PARM2 = 线程函数入参。
 * @return 始终返回 0。
 * @note 按 (threadfn, data) 登记 current 的身份，由 kernel_thread 入口消费。
 * @note 未消费的条目由 LRU 回收，容量 1024。
 */
SEC("kprobe/kthread_create_on_node")
int trace_kthread_create(struct pt_regs *ctx)
{
    struct hng_kthread_requester_key key;
    __builtin_memset(&key, 0, sizeof(key));
    key.threadfn                  = (__u64)PT_REGS_PARM1(ctx);
    key.data                      = (__u64)PT_REGS_PARM2(ctx);

    struct task_struct *requester = (struct task_struct *)bpf_get_current_task();
    if (!requester) {
        return 0;
    }

    struct hng_kthread_requester_info info;
    __builtin_memset(&info, 0, sizeof(info));
    info.tid                   = BPF_CORE_READ(requester, pid);
    info.task_kind             = hng_task_kind(requester);

    struct task_struct *leader = BPF_CORE_READ(requester, group_leader);
    if (leader) {
        info.pid = BPF_CORE_READ(leader, tgid);
        info.start_time =
            BPF_CORE_READ(leader, start_boottime) / NSEC_PER_USER_HZ;
    }
    BPF_CORE_READ_STR_INTO(&info.comm, requester, comm);

    bpf_map_update_elem(&hng_kthread_requester, &key, &info, BPF_ANY);
    return 0;
}

/**
 * @brief 把 kthreadd 手上的创建请求转存为待诞生表项。
 * @param[in] ctx kprobe 寄存器上下文，PARM1 = 线程函数，
 *            PARM2 = struct kthread_create_info *，PARM3 = 线程名。
 * @return 始终返回 0；非 kthreadd、参数为空或请求者未登记时跳过。
 * @note 只处理全局 pid 为 2 的 kthreadd；其余任务的 kernel_thread 不归本线。
 * @note 命中请求者表后删除表项；线程名按 comm 的 16 B 截断作键。
 */
SEC("kprobe/kernel_thread")
int trace_kernel_thread(struct pt_regs *ctx)
{
    struct task_struct *kthreadd = (struct task_struct *)bpf_get_current_task();
    if (!kthreadd || BPF_CORE_READ(kthreadd, pid) != HNG_KTHREADD_PID) {
        return 0;
    }

    struct kthread_create_info *create =
        (struct kthread_create_info *)PT_REGS_PARM2(ctx);
    const char *name = (const char *)PT_REGS_PARM3(ctx);
    if (!create || !name) {
        return 0;
    }

    struct hng_kthread_requester_key key;
    __builtin_memset(&key, 0, sizeof(key));
    key.threadfn = (__u64)BPF_CORE_READ(create, threadfn);
    key.data     = (__u64)BPF_CORE_READ(create, data);

    struct hng_kthread_requester_info *info =
        bpf_map_lookup_elem(&hng_kthread_requester, &key);
    if (!info) {
        return 0;
    }

    char thread_name[16];
    __builtin_memset(thread_name, 0, sizeof(thread_name));
    if (bpf_probe_read_kernel_str(thread_name, sizeof(thread_name), name) < 0) {
        return 0;
    }

    bpf_map_update_elem(&hng_kthread_pending, thread_name, info, BPF_ANY);
    bpf_map_delete_elem(&hng_kthread_requester, &key);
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
 * @param[in] ctx kprobe 寄存器上下文，PARM1 = struct task_struct *tsk，
 *            PARM2 = const char *buf。
 * @return 始终返回 0；非内核线程或事件空间不足时跳过。
 * @note 钩在 __set_task_comm 入口：tsk->comm 仍是旧名，buf 是新名；改名可由
 *       任意任务发起，事件主体恒为 tsk。
 * @note 新名按 comm 的 16 B 截断写入 head.comm，buf 为空时写成空串。
 * @note 关联块全 0，发起者由用户态按 registry 回填。
 */
SEC("kprobe/__set_task_comm")
int trace_kthread_rename(struct pt_regs *ctx)
{
    struct task_struct *task = (struct task_struct *)PT_REGS_PARM1(ctx);
    const char *buf          = (const char *)PT_REGS_PARM2(ctx);
    if (!task || hng_task_kind(task) != TASK_KTHREAD) {
        return 0;
    }

    struct kthread_event *event = hng_kthread_reserve_rename();
    if (!event) {
        return 0;
    }

    hng_kthread_init_head(&event->hdr, task, KTHREAD_RENAME);
    BPF_CORE_READ_STR_INTO(&event->rename_event.old_comm, task, comm);

    char new_comm[16];
    __builtin_memset(new_comm, 0, sizeof(new_comm));
    if (buf) {
        bpf_probe_read_kernel_str(new_comm, sizeof(new_comm), buf);
    }
    __builtin_memcpy(event->hdr.head.comm, new_comm,
                     sizeof(event->hdr.head.comm));

    hng_kthread_submit(event);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
