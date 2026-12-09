/**
 * @file lifecycle.bpf.h
 * @brief syscall TYPE 的进程生命周期 tracepoint。
 * @details 由 kernel/probes/syscalls.bpf.c 在包含共享头与 helper 头之后包含。
 *          覆盖进程诞生、线程组末线程退出、任务改名与 cgroup 迁移。
 * @author red_shinku
 * @date 2026.12.04
 */
#ifndef HNG_LIFECYCLE_BPF_H_
#define HNG_LIFECYCLE_BPF_H_

/**
 * @name PROCESS_EVENT 类别的进程生命周期拦截
 * @{
 */

/**
 * @brief 进程诞生事件（fork / clone / vfork / clone3 创建新线程组）
 * @details
 * fork 类 sys_enter tracepoint 触发于子进程存在之前，只能拿到父进程身份，
 * 无法提供新进程。故使用 kprobe wake_up_new_task：入参即新任务的 task_struct，
 * 事件头手动填为 新进程为主体——pid=子 tgid+start_time、ppid=父进程，满足
 * "fork 事件给出子进程身份"。原 fork/clone/vfork 的区分及 clone_flags 不再采集；
 * 线程/内核线程在此直接过滤。
 * @param[in] ctx kprobe 寄存器上下文，PARM1 = struct task_struct *child。
 * @return 始终返回 0；线程、内核线程及事件空间不足时跳过提交。
 */
SEC("kprobe/wake_up_new_task")
int trace_process_birth(struct pt_regs *ctx)
{
    struct task_struct *child = (struct task_struct *)PT_REGS_PARM1(ctx);
    if (!child) {
        return 0;
    }

    //! @note 仅"新线程组"构成新进程：线程（clone 共享
    //! tgid）与内核线程不产生进程上下文
    __u32 child_pid  = BPF_CORE_READ(child, pid);
    __u32 child_tgid = BPF_CORE_READ(child, tgid);
    if (child_pid != child_tgid) {
        return 0; /** @note 线程创建。 */
    }
    if (BPF_CORE_READ(child, flags) & HNG_PF_KTHREAD) {
        return 0; /** @note 内核线程。 */
    }

    struct task_struct *parent = BPF_CORE_READ(child, real_parent);
    if (!parent) {
        return 0;
    }

    struct syscall_event *event = init_process_event(SYSCALL_EVENT_FORK);
    if (!event) {
        return 0;
    }
    /**
     * @note 事件头 = 新进程自身：与子进程后续事件经 init_event_head
     * 产出的头部一致， (pid/pid_start_time, ppid/ppid_start_time) 可精确作为
     * Process 键与父进程键。fork 可能发生在父进程的普通线程上，父进程键按该
     * 线程的组长取，见 @ref init_event_head_parent
     */
    init_event_head_self(&event->hdr.head, child);
    init_event_head_parent(&event->hdr.head, parent);

    /**
     * @note 派生位：与发起创建的 current 比较。CLONE_PARENT 时子进程的
     *       real_parent 不是 current，据此置位；线程已被上方过滤。
     */
    __u8 derived                = 0;
    struct task_struct *creator = (struct task_struct *)bpf_get_current_task();
    if (creator) {
        struct mm_struct *child_mm = BPF_CORE_READ(child, mm);
        if (child_mm && child_mm == BPF_CORE_READ(creator, mm)) {
            derived |= HNG_PROCESS_DERIVED_SHARED_MM;
        }
        if (BPF_CORE_READ(child, real_parent) != creator) {
            derived |= HNG_PROCESS_DERIVED_PARENT;
        }
        if (BPF_CORE_READ(child, nsproxy) != BPF_CORE_READ(creator, nsproxy)) {
            derived |= HNG_PROCESS_DERIVED_NEW_NS;
        }
        const struct cred *child_cred   = BPF_CORE_READ(child, cred);
        const struct cred *creator_cred = BPF_CORE_READ(creator, cred);
        if (child_cred && creator_cred &&
            BPF_CORE_READ(child_cred, user_ns) !=
                BPF_CORE_READ(creator_cred, user_ns)) {
            derived |= HNG_PROCESS_DERIVED_NEW_USER_NS;
        }
    }
    event->process_event.derived_flags = derived;

    bpf_ringbuf_submit(event, 0);
    return 0;
}

/**
 * @brief 处理 sched_process_exit 事件并提交采集结果。
 * @return 始终返回 0；非线程组末线程、内核线程或无法构造事件时跳过提交。
 * @note 以线程组末线程的退出代表进程退出：exit_group 与信号终止两条路径都会
 *       经过该 tracepoint，故覆盖面与退出原因无关。
 * @note 6.14 起该 tracepoint 只带退出任务一个参数，线程组是否终结改由
 *       signal_struct::live 判定：do_exit 在触发 tracepoint 前已把它减到 0。
 * @note 事件头取线程组首领身份，而不是触发退出的线程：多线程进程最后退出的
 *       往往不是首领，按当前线程填会与 fork 事件记录的进程身份不一致。
 * @note 事件名沿用 SYSCALL_EVENT_EXIT_GROUP；exit_code 正常退出时为退出状态码，
 *       被信号终止时为终止信号的负数。
 */
SEC("tracepoint/sched/sched_process_exit")
int trace_process_exit(void *ctx)
{
    (void)ctx;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (BPF_CORE_READ(task, flags) & HNG_PF_KTHREAD) return 0;

    struct signal_struct *sig = BPF_CORE_READ(task, signal);
    if (!sig || BPF_CORE_READ(sig, live.counter) != 0) return 0;

    struct syscall_event *event = init_process_event(SYSCALL_EVENT_EXIT_GROUP);
    if (!event) return 0;

    init_event_head_self(&event->hdr.head, task);
    init_event_head_parent(&event->hdr.head, BPF_CORE_READ(task, real_parent));

    //! @note 低 7 位非零表示被信号终止，否则高位是退出状态码
    s32 code                         = BPF_CORE_READ(task, exit_code);
    //! @note 终止信号号独立保存，避免下游从 exit_code 的负数反推
    event->process_event.exit_signal = code & 0x7f;
    if (code & 0x7f) {
        event->process_event.exit_code = -(code & 0x7f);
    }
    else {
        event->process_event.exit_code = code >> 8;
    }

    bpf_ringbuf_submit(event, 0);
    return 0;
}

/**
 * @brief 处理 task_rename tracepoint：记录改名前后进程名。
 * @param[in] ctx raw entry 上下文。
 * @return 始终返回 0；事件空间不足时跳过提交。
 * @note entry 布局：trace_entry(8) + pid(4) + oldcomm(16) + newcomm(16)；
 *       comm 在 vmlinux BTF 里是定长数组，读取函数同时兼容 __data_loc。
 * @note 事件头的主体取 current（发起改名的任务），tracepoint 的 pid 是被改名的
 *       任务，落在 target_pid：两者多数时候相同，但主体与身份必须自洽，不能把
 *       别的任务的 pid 填进当前任务的启动时间旁边。
 */
SEC("tracepoint/task/task_rename")
int trace_task_rename(void *ctx)
{
    struct syscall_event *event = init_process_event(SYSCALL_EVENT_TASK_RENAME);
    if (!event) return 0;

    bpf_probe_read_kernel(&event->process_event.target_pid,
                          sizeof(event->process_event.target_pid),
                          (const char *)ctx + 8);
    hng_read_trace_string(event->process_event.old_comm,
                          sizeof(event->process_event.old_comm), ctx, 12);
    hng_read_trace_string(event->process_event.new_comm,
                          sizeof(event->process_event.new_comm), ctx, 28);

    bpf_ringbuf_submit(event, 0);
    return 0;
}

/**
 * @brief 处理 cgroup_attach_task tracepoint：记录目标 cgroup 路径。
 * @param[in] ctx raw entry 上下文。
 * @return 始终返回 0；事件空间不足时跳过提交。
 * @note entry 布局：trace_entry(8) + dst_root(4) + dst_id(4) +
 *       __data_loc path(4) + pid(4)，字符串数据在 entry 尾部。
 * @note 事件主体按约定取 current（发起迁移的进程），被迁移的任务落在
 *       target_pid（entry 偏移 20 的 pid）。
 */
SEC("tracepoint/cgroup/cgroup_attach_task")
int trace_cgroup_attach_task(void *ctx)
{
    struct syscall_event *event =
        init_process_event(SYSCALL_EVENT_CGROUP_ATTACH_TASK);
    if (!event) return 0;

    bpf_probe_read_kernel(&event->process_event.target_pid,
                          sizeof(event->process_event.target_pid),
                          (const char *)ctx + 20);
    hng_read_trace_string(event->process_event.cgroup_path,
                          sizeof(event->process_event.cgroup_path), ctx, 16);

    bpf_ringbuf_submit(event, 0);
    return 0;
}

/** @} */

#endif  // HNG_LIFECYCLE_BPF_H_
