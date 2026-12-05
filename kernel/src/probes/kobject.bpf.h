/**
 * @file kobject.bpf.h
 * @brief syscall TYPE 的内核对象 tracepoint。
 * @details 由 kernel/probes/syscalls.bpf.c 在包含共享头与 helper 头之后包含。
 *          记录模块加载与卸载。
 * @author red_shinku
 * @date 2026.12.04
 */
#ifndef HNG_KOBJECT_BPF_H_
#define HNG_KOBJECT_BPF_H_

/**
 * @brief 处理 module_load tracepoint：记录被加载的模块名。
 * @param[in] ctx raw entry 上下文。
 * @return 始终返回 0；事件空间不足时跳过提交。
 * @note entry 布局：trace_entry(8) + taints(4) + __data_loc name(4)。
 */
SEC("tracepoint/module/module_load")
int trace_module_load(void *ctx)
{
    struct syscall_event *event =
        init_kernel_trace_event(SYSCALL_EVENT_MODULE_LOAD);
    if (!event) return 0;

    hng_read_trace_string(event->kernel_event.module_name,
                          sizeof(event->kernel_event.module_name), ctx, 12);

    bpf_ringbuf_submit(event, 0);
    return 0;
}

/**
 * @brief 处理 module_free tracepoint：记录被卸载的模块名。
 * @param[in] ctx raw entry 上下文。
 * @return 始终返回 0；事件空间不足时跳过提交。
 * @note entry 布局：trace_entry(8) + __data_loc name(4)。
 */
SEC("tracepoint/module/module_free")
int trace_module_free(void *ctx)
{
    struct syscall_event *event =
        init_kernel_trace_event(SYSCALL_EVENT_MODULE_FREE);
    if (!event) return 0;

    hng_read_trace_string(event->kernel_event.module_name,
                          sizeof(event->kernel_event.module_name), ctx, 8);

    bpf_ringbuf_submit(event, 0);
    return 0;
}

#endif  // HNG_KOBJECT_BPF_H_
