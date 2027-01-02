/**
 * @file syscall_event_head.bpf.h
 * @brief 填写 syscall 事件头及其语义子类型；调用方须先包含 vmlinux.h。
 */
#ifndef HNG_SYSCALL_EVENT_HEAD_BPF_H_
#define HNG_SYSCALL_EVENT_HEAD_BPF_H_

#include "kernel/uapi/events/syscall_event.h"
#include "kernel/event_model/include/event_head.bpf.h"

/**
 * @brief 填写 syscall 事件头：公共事件头、名称与语义子类型。
 * @param[out] s_head 待填写的事件头。
 * @param[in] name syscall 或语义 tracepoint 的名称。
 * @note 依赖 init_event_head；名称未归类时 subtype 落到 UNKNOWN_EVENT。
 * @see init_event_head
 */
static __always_inline void init_syscall_event_head(
    struct syscall_event_head *s_head, enum syscall_event_name name)
{
    if (!s_head) {
        return;
    }
    init_event_head(&s_head->head);
    s_head->head.type = HNG_EVENT_SYSCALL;
    s_head->name      = name;
    switch (name) {
        case SYSCALL_EVENT_FORK:
        case SYSCALL_EVENT_CLONE:
        case SYSCALL_EVENT_VFORK:
        case SYSCALL_EVENT_EXIT_GROUP:
        case SYSCALL_EVENT_TASK_RENAME:
        case SYSCALL_EVENT_CGROUP_ATTACH_TASK:
            s_head->subtype = PROCESS_EVENT;
            break;
        case SYSCALL_EVENT_EXECVE:
        case SYSCALL_EVENT_EXECVEAT:
            s_head->subtype = EXEC_EVENT;
            break;
        case SYSCALL_EVENT_SETUID:
        case SYSCALL_EVENT_SETGID:
        case SYSCALL_EVENT_CAPSET:
        case SYSCALL_EVENT_SETREUID:
        case SYSCALL_EVENT_SETRESUID:
        case SYSCALL_EVENT_SETFSUID:
        case SYSCALL_EVENT_SETRESGID:
        case SYSCALL_EVENT_SETGROUPS:
        case SYSCALL_EVENT_PRCTL:
            s_head->subtype = CREDENTIAL_EVENT;
            break;
        case SYSCALL_EVENT_UNSHARE:
        case SYSCALL_EVENT_SETNS:
        case SYSCALL_EVENT_MOUNT:
        case SYSCALL_EVENT_UMOUNT2:
        case SYSCALL_EVENT_PIVOT_ROOT:
        case SYSCALL_EVENT_CHROOT:
            s_head->subtype = NAMESPACE_EVENT;
            break;
        case SYSCALL_EVENT_OPEN:
        case SYSCALL_EVENT_OPENAT:
        case SYSCALL_EVENT_OPENAT2:
        case SYSCALL_EVENT_CREAT:
        case SYSCALL_EVENT_UNLINK:
        case SYSCALL_EVENT_LINK:
        case SYSCALL_EVENT_RENAME:
        case SYSCALL_EVENT_RENAMEAT:
        case SYSCALL_EVENT_RENAMEAT2:
        case SYSCALL_EVENT_UNLINKAT:
        case SYSCALL_EVENT_LINKAT:
        case SYSCALL_EVENT_SYMLINK:
        case SYSCALL_EVENT_SYMLINKAT:
        case SYSCALL_EVENT_CHMOD:
        case SYSCALL_EVENT_FCHMOD:
        case SYSCALL_EVENT_FCHMODAT:
        case SYSCALL_EVENT_TRUNCATE:
        case SYSCALL_EVENT_FTRUNCATE:
        case SYSCALL_EVENT_MKNOD:
        case SYSCALL_EVENT_MKNODAT:
        case SYSCALL_EVENT_MEMFD_CREATE:
        case SYSCALL_EVENT_OPEN_BY_HANDLE_AT:
        case SYSCALL_EVENT_NAME_TO_HANDLE_AT:
        case SYSCALL_EVENT_CHDIR:
        case SYSCALL_EVENT_FCHDIR:
            s_head->subtype = FILE_EVENT;
            break;
        case SYSCALL_EVENT_MMAP:
        case SYSCALL_EVENT_MPROTECT:
        case SYSCALL_EVENT_MREMAP:
        case SYSCALL_EVENT_MUNMAP:
            s_head->subtype = MEMORY_EVENT;
            break;
        case SYSCALL_EVENT_CONNECT:
        case SYSCALL_EVENT_SOCKET:
        case SYSCALL_EVENT_BIND:
        case SYSCALL_EVENT_SENDTO:
        case SYSCALL_EVENT_SENDMSG:
        case SYSCALL_EVENT_RECVFROM:
        case SYSCALL_EVENT_ACCEPT4:
        case SYSCALL_EVENT_LISTEN:
            s_head->subtype = NETWORK_EVENT;
            break;
        case SYSCALL_EVENT_PTRACE:
        case SYSCALL_EVENT_BPF:
        case SYSCALL_EVENT_INIT_MODULE:
        case SYSCALL_EVENT_FINIT_MODULE:
        case SYSCALL_EVENT_DELETE_MODULE:
        case SYSCALL_EVENT_KEXEC_LOAD:
        case SYSCALL_EVENT_REBOOT:
        case SYSCALL_EVENT_SETHOSTNAME:
        case SYSCALL_EVENT_MODULE_LOAD:
        case SYSCALL_EVENT_MODULE_FREE:
            s_head->subtype = KERNEL_EVENT;
            break;
        case SYSCALL_EVENT_KILL:
        case SYSCALL_EVENT_TKILL:
        case SYSCALL_EVENT_TGKILL:
        case SYSCALL_EVENT_RT_SIGQUEUEINFO:
            s_head->subtype = SIGNAL_EVENT;
            break;
        default:
            // 新增 name 尚未归类时落到 0，避免沿用上一条事件的取值
            s_head->subtype = UNKNOWN_EVENT;
            break;
    }
}

#endif  // HNG_SYSCALL_EVENT_HEAD_BPF_H_
