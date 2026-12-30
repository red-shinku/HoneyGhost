/**
 * @file workqueue.bpf.h
 * @brief 通过 CO-RE 读取工作队列名称，区分动态字符串与旧版工作队列指针。
 */
#ifndef HNG_COMPAT_WORKQUEUE_BPF_H_
#define HNG_COMPAT_WORKQUEUE_BPF_H_

#ifdef __bpf__
#include "kernel/src/compat/vmlinux_x86_64.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#define HNG_WQ_CORE __attribute__((preserve_access_index))
#else
#define HNG_WQ_CORE
#endif

#define HNG_WQ_NAME_LEN 32

/** @brief 新旧入队事件的可选名称字段；旧版 workqueue 存放 pwq->wq。 */
struct trace_event_raw_workqueue_queue_work___hng {
    __u32 __data_loc_workqueue;
    void *workqueue;
    char __data[0];
} HNG_WQ_CORE;

/** @brief 工作队列对象的内联名称；CO-RE 提供实际数组长度。 */
struct workqueue_struct___hng {
    char name[HNG_WQ_NAME_LEN];
} HNG_WQ_CORE;

#undef HNG_WQ_CORE

/** @brief 队列名读取的结果；只有成功时可用于名称准入。 */
enum hng_wq_name_result {
    HNG_WQ_NAME_OK = 0,
    HNG_WQ_NAME_UNSUPPORTED,
    HNG_WQ_NAME_READ_FAILED,
    HNG_WQ_NAME_INVALID,
};

/** @brief 读取有界非空字符串；允许截断载荷，但不接受缺失终止符的来源。 */
static __always_inline enum hng_wq_name_result hng_wq_read_bounded_name(
    char out[HNG_WQ_NAME_LEN], const char *src, __u32 len, int exact)
{
    if (len < 2) {
        return HNG_WQ_NAME_INVALID;
    }
    if (exact) {
        char last = 0;
        if (bpf_probe_read_kernel(&last, sizeof(last), src + len - 1)) {
            return HNG_WQ_NAME_READ_FAILED;
        }
        if (last != '\0') {
            return HNG_WQ_NAME_INVALID;
        }
    }

    const __u32 cap   = len < HNG_WQ_NAME_LEN ? len : HNG_WQ_NAME_LEN;
    const long copied = bpf_probe_read_kernel_str(out, cap, src);
    if (copied <= 0) {
        return HNG_WQ_NAME_READ_FAILED;
    }
    if (copied == 1 || (exact && copied != cap)) {
        return HNG_WQ_NAME_INVALID;
    }
    if (!exact && copied == cap && cap == len) {
        char last = 0;
        if (bpf_probe_read_kernel(&last, sizeof(last), src + len - 1)) {
            return HNG_WQ_NAME_READ_FAILED;
        }
        if (last != '\0') {
            return HNG_WQ_NAME_INVALID;
        }
    }
    return HNG_WQ_NAME_OK;
}

/** @brief 读取工作队列对象的内联名称；失败时输出空串。 */
static __always_inline enum hng_wq_name_result hng_compat_wq_object_name(
    const void *wq, char out[HNG_WQ_NAME_LEN])
{
    __builtin_memset(out, 0, HNG_WQ_NAME_LEN);
    const struct workqueue_struct___hng *view =
        (const struct workqueue_struct___hng *)wq;
    if (!bpf_core_field_exists(view->name)) {
        return HNG_WQ_NAME_UNSUPPORTED;
    }
    const __u32 len = bpf_core_field_size(view->name);
    if (len != 24 && len != HNG_WQ_NAME_LEN) {
        return HNG_WQ_NAME_UNSUPPORTED;
    }
    if (!wq) {
        return HNG_WQ_NAME_INVALID;
    }
    const char *src = (const char *)wq + bpf_core_field_offset(view->name);
    const enum hng_wq_name_result result =
        hng_wq_read_bounded_name(out, src, len, 0);
    if (result != HNG_WQ_NAME_OK) {
        __builtin_memset(out, 0, HNG_WQ_NAME_LEN);
    }
    return result;
}

/** @brief 读取入队事件的队列名；只有动态字段缺失才尝试旧版指针。 */
static __always_inline enum hng_wq_name_result hng_compat_wq_queue_name(
    const void *ctx, char out[HNG_WQ_NAME_LEN])
{
    __builtin_memset(out, 0, HNG_WQ_NAME_LEN);
    if (!ctx) {
        return HNG_WQ_NAME_INVALID;
    }
    const struct trace_event_raw_workqueue_queue_work___hng *view =
        (const struct trace_event_raw_workqueue_queue_work___hng *)ctx;
    const char *entry = (const char *)ctx;
    if (bpf_core_field_exists(view->__data_loc_workqueue)) {
        if (bpf_core_field_size(view->__data_loc_workqueue) != sizeof(__u32) ||
            !bpf_core_field_exists(view->__data)) {
            return HNG_WQ_NAME_UNSUPPORTED;
        }
        __u32 loc           = 0;
        const __u32 loc_off = bpf_core_field_offset(view->__data_loc_workqueue);
        if (bpf_probe_read_kernel(&loc, sizeof(loc), entry + loc_off)) {
            return HNG_WQ_NAME_READ_FAILED;
        }
        const __u32 off         = loc & 0xffff;
        const __u32 len         = loc >> 16;
        const __u32 entry_limit = 4096;
        if (off < bpf_core_field_offset(view->__data) ||
            off < loc_off + sizeof(loc) || off >= entry_limit ||
            len > entry_limit - off) {
            return HNG_WQ_NAME_INVALID;
        }
        const enum hng_wq_name_result result =
            hng_wq_read_bounded_name(out, entry + off, len, 1);
        if (result != HNG_WQ_NAME_OK) {
            __builtin_memset(out, 0, HNG_WQ_NAME_LEN);
        }
        return result;
    }
    if (!bpf_core_field_exists(view->workqueue) ||
        bpf_core_field_size(view->workqueue) != sizeof(void *)) {
        return HNG_WQ_NAME_UNSUPPORTED;
    }
    void *wq = 0;
    if (bpf_probe_read_kernel(&wq, sizeof(wq),
                              entry + bpf_core_field_offset(view->workqueue))) {
        return HNG_WQ_NAME_READ_FAILED;
    }
    return hng_compat_wq_object_name(wq, out);
}

#endif  // HNG_COMPAT_WORKQUEUE_BPF_H_
