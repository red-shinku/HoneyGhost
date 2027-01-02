/**
 * @file syscalls.bpf.c
 * @brief 监控关键系统调用（syscall TYPE 的翻译单元）
 * @details 收集带语义的系统调用与进程生命周期信息。
 *
 * 被采集的系统调用采用 enter 暂存、exit 提交：enter 探针把组装好的事件写入
 * hng_pending，对应 exit 探针取回、补上返回值后提交 ringbuf。事件因此按完成序
 * 下发，头里的 ret 是真实返回值。
 *
 * 探针按职责拆到 kernel/probes/src/syscall/：syscall_pairs 为 enter/exit 配对，
 * lifecycle 为进程生命周期 tracepoint，kobject 为模块事件；本文件只负责
 * 共享依赖的包含顺序、共享宏与 license。
 *
 * @author red_shinku
 * @date 2026.08.06
 */

#include "kernel/compat/include/vmlinux.bpf.h"
#include "kernel/uapi/events/syscall_event.h"
#include "kernel/event_model/include/task_kind.bpf.h"
#include "kernel/compat/include/uapi_const.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "kernel/probes/src/syscall/syscall_event_builders.bpf.h"
#include "kernel/probes/src/syscall/syscall_event_commit.bpf.h"
#include "kernel/probes/src/common/socket_helpers.bpf.h"
#include "kernel/probes/src/syscall/exec_helpers.bpf.h"
#include "kernel/probes/src/syscall/syscall_path_helpers.bpf.h"
#include "kernel/probes/src/common/kernel_helpers.bpf.h"

/// @brief memfd_create 的路径前缀：匿名文件没有可解析的路径
#define HNG_MEMFD_PREFIX "memfd:"

/// @brief 七个 CLONE_NEW* 命名空间标志之并（include/uapi/linux/sched.h）
#define HNG_CLONE_NEW_ALL                                                       \
    (CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | \
     CLONE_NEWNET | CLONE_NEWCGROUP)

#include "kernel/probes/src/syscall/syscall_pairs.bpf.h"
#include "kernel/probes/src/syscall/lifecycle.bpf.h"
#include "kernel/probes/src/syscall/kobject.bpf.h"

char LICENSE[] SEC("license") = "GPL";
