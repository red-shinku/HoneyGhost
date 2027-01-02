/**
 * @file event_head.bpf.h
 * @brief 填写 BPF 事件的公共头；调用方须先包含 vmlinux.h。
 */
#ifndef HNG_EVENT_HEAD_BPF_H_
#define HNG_EVENT_HEAD_BPF_H_

#include "kernel/uapi/events/event_head.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

#include "kernel/event_model/include/task_kind.bpf.h"

/**
 * @brief 填写事件头的主体字段：身份、凭据、进程名与挂载命名空间。
 * @param[out] head 待填写的事件头。
 * @param[in] task 事件主体所属的任务；为空时字段保持原值。
 * @note 进程身份由 TGID 与组长启动时间构成：工作线程自身的启动时间不是进程身份。
 * @note 凭据与挂载命名空间由同一进程的线程共享，进程名则取事件主体自身。
 * @note task_kind 与 tid 取传入任务自身，不能取 group_leader：io-wq worker
 *       与 ring 属主共享 tgid。
 * @note 任一环节读取失败时对应字段保持 0。
 */
static __always_inline void init_event_head_self(struct event_head *head,
                                                 struct task_struct *task)
{
    if (!head || !task) {
        return;
    }

    head->type      = 0;
    head->tid       = 0;
    head->task_kind = 0;
    head->ts_ns     = 0;
    __builtin_memset(head->pad, 0, sizeof(head->pad));
    head->uid    = 0;
    head->euid   = 0;
    head->mnt_ns = 0;
    head->ret    = 0;
    __builtin_memset(head->comm, 0, sizeof(head->comm));

    head->ts_ns                = bpf_ktime_get_ns();
    head->tid                  = BPF_CORE_READ(task, pid);
    head->task_kind            = hng_task_kind(task);

    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    if (!leader) {
        return;
    }
    head->pid = BPF_CORE_READ(leader, tgid);
    head->pid_start_time =
        BPF_CORE_READ(leader, start_boottime) / NSEC_PER_USER_HZ;

    const struct cred *cred = BPF_CORE_READ(task, cred);
    if (cred) {
        head->uid  = BPF_CORE_READ(cred, uid.val);
        head->euid = BPF_CORE_READ(cred, euid.val);
    }

    BPF_CORE_READ_STR_INTO(&head->comm, task, comm);

    struct nsproxy *nsproxy = BPF_CORE_READ(task, nsproxy);
    if (!nsproxy) {
        return;
    }
    struct mnt_namespace *mnt_ns = BPF_CORE_READ(nsproxy, mnt_ns);
    if (mnt_ns) {
        head->mnt_ns = BPF_CORE_READ(mnt_ns, ns.inum);
    }
}

/**
 * @brief 填写事件头的父进程字段：父进程的 TGID 与组长启动时间。
 * @param[out] head 待填写的事件头。
 * @param[in] parent 事件主体所属进程的 real_parent；为空时字段保持原值。
 * @note 父进程身份由父进程的 TGID 与组长启动时间构成。real_parent 指向父进程
 *       中发起 fork 的那个任务，可能是普通线程，其自身启动时间不是进程身份。
 */
static __always_inline void init_event_head_parent(struct event_head *head,
                                                   struct task_struct *parent)
{
    if (!head || !parent) {
        return;
    }
    struct task_struct *leader = BPF_CORE_READ(parent, group_leader);
    if (!leader) {
        return;
    }
    head->ppid = BPF_CORE_READ(leader, tgid);
    head->ppid_start_time =
        BPF_CORE_READ(leader, start_boottime) / NSEC_PER_USER_HZ;
}

/**
 * @brief 按当前任务填写事件头：主体取其所属进程，父进程取其线程组的父进程。
 * @param[out] head 待填写的事件头。
 * @note 同组线程共享这两个身份，故同一进程的任一线程给出相同的事件头身份。
 * @see init_event_head_self, init_event_head_parent
 */
static __always_inline void init_event_head(struct event_head *head)
{
    if (!head) {
        return;
    }
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    init_event_head_self(head, task);
    init_event_head_parent(head, BPF_CORE_READ(task, real_parent));
}

#endif  // HNG_EVENT_HEAD_BPF_H_
