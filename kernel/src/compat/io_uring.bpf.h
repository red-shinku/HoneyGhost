/**
 * @file io_uring.bpf.h
 * @brief 以 CO-RE 私有视图读取 io_uring 请求事件并校验字段宽度。
 */
#ifndef HNG_COMPAT_IO_URING_BPF_H_
#define HNG_COMPAT_IO_URING_BPF_H_

#ifdef __bpf__
#include "kernel/src/compat/vmlinux_x86_64.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#else
#include <linux/types.h>
#endif

#if __has_attribute(preserve_access_index)
#define HNG_IOU_CORE_VIEW __attribute__((preserve_access_index))
#else
#define HNG_IOU_CORE_VIEW
#endif

/** @brief 同一语义的提交入口字段；flags 读取时按目标宽度零扩展。 */
#define HNG_IOU_SUBMIT_FIELDS \
    void *ctx;                \
    void *req;                \
    __u64 user_data;          \
    __u64 flags;              \
    __u8 opcode;              \
    __u8 sq_thread

struct trace_event_raw_io_uring_submit_req___hng {
    HNG_IOU_SUBMIT_FIELDS;
} HNG_IOU_CORE_VIEW;

struct trace_event_raw_io_uring_submit_sqe___hng {
    HNG_IOU_SUBMIT_FIELDS;
} HNG_IOU_CORE_VIEW;
#undef HNG_IOU_SUBMIT_FIELDS

struct trace_event_raw_io_uring_queue_async_work___hng {
    void *ctx;
    void *req;
    __u64 user_data;
    __u64 flags;
    __u8 opcode;
    __s32 rw;
} HNG_IOU_CORE_VIEW;

struct trace_event_raw_io_uring_complete___hng {
    void *ctx;
    void *req;
    __u64 user_data;
    __s32 res;
    __u32 cflags;
} HNG_IOU_CORE_VIEW;

struct trace_event_raw_io_uring_req_failed___hng {
    void *ctx;
    void *req;
    __u8 opcode;
    __s32 error;
} HNG_IOU_CORE_VIEW;

struct io_kiocb___hng {
    void *ctx;
    __u8 opcode;
} HNG_IOU_CORE_VIEW;
#undef HNG_IOU_CORE_VIEW

/** @brief 请求指针是关联键；用户标签仅交叉核验或写入载荷。 */
struct hng_iou_trace_req {
    void *ctx;
    void *req;
    __u64 user_data;
    __u8 opcode;
};

struct hng_iou_trace_submit {
    struct hng_iou_trace_req request;
    __u64 flags;
    __u8 sq_thread;
};

struct hng_iou_trace_async {
    struct hng_iou_trace_req request;
    __u64 flags;
    __s32 rw;
};

struct hng_iou_trace_complete {
    struct hng_iou_trace_req request;
    __s32 result;
    __u32 cflags;
};

/** @brief 字段缺失、宽度不符或读取失败均不产生有效字段。 */
#define HNG_IOU_READ(view, field, dst)                       \
    (bpf_core_field_exists((view)->field) &&                 \
     bpf_core_field_size((view)->field) == sizeof(*(dst)) && \
     bpf_core_read((dst), sizeof(*(dst)), &(view)->field) == 0)

/** @brief 按目标 flags 字节数读取，旧 u32 无符号扩展为 u64。 */
#define HNG_IOU_READ_FLAGS(view, dst)                                            \
    ({                                                                           \
        int ok = 0;                                                              \
        if (bpf_core_field_exists((view)->flags)) {                              \
            if (bpf_core_field_size((view)->flags) == sizeof(__u32)) {           \
                __u32 flags32 = 0;                                               \
                ok = bpf_core_read(&flags32, sizeof(flags32), &(view)->flags) == \
                     0;                                                          \
                *(dst) = flags32;                                                \
            }                                                                    \
            else if (bpf_core_field_size((view)->flags) == sizeof(__u64)) {      \
                ok = bpf_core_read((dst), sizeof(__u64), &(view)->flags) == 0;   \
            }                                                                    \
        }                                                                        \
        ok;                                                                      \
    })

#define HNG_IOU_READ_REQ_KEY(view, out)                    \
    (HNG_IOU_READ(view, ctx, &(out)->ctx) && (out)->ctx && \
     HNG_IOU_READ(view, req, &(out)->req) && (out)->req)

/** @brief 提交解码状态；仅真实 ctx/req 齐全时允许清除旧快照。 */
enum hng_iou_submit_read_result {
    HNG_IOU_SUBMIT_NO_KEY,
    HNG_IOU_SUBMIT_INCOMPLETE,
    HNG_IOU_SUBMIT_VALID,
};

/** @brief 解码提交事件；两种入口均拒绝不完整的记录。 */
#define HNG_IOU_DEFINE_SUBMIT_READER(name)                                      \
    static __always_inline enum hng_iou_submit_read_result hng_iou_read_##name( \
        const struct trace_event_raw_io_uring_##name##___hng *view,             \
        struct hng_iou_trace_submit *out)                                       \
    {                                                                           \
        if (!view || !HNG_IOU_READ_REQ_KEY(view, &out->request)) {              \
            return HNG_IOU_SUBMIT_NO_KEY;                                       \
        }                                                                       \
        if (!HNG_IOU_READ(view, opcode, &out->request.opcode) ||                \
            !HNG_IOU_READ(view, user_data, &out->request.user_data) ||          \
            !HNG_IOU_READ_FLAGS(view, &out->flags) ||                           \
            !HNG_IOU_READ(view, sq_thread, &out->sq_thread) ||                  \
            out->sq_thread > 1) {                                               \
            return HNG_IOU_SUBMIT_INCOMPLETE;                                   \
        }                                                                       \
        return HNG_IOU_SUBMIT_VALID;                                            \
    }

HNG_IOU_DEFINE_SUBMIT_READER(submit_req)
HNG_IOU_DEFINE_SUBMIT_READER(submit_sqe)
#undef HNG_IOU_DEFINE_SUBMIT_READER

/** @brief 解码 io-wq 入队；可选 rw 不可用时沿用载荷默认值 0。 */
static __always_inline int hng_iou_read_async(
    const struct trace_event_raw_io_uring_queue_async_work___hng *view,
    struct hng_iou_trace_async *out)
{
    if (!view || !HNG_IOU_READ_REQ_KEY(view, &out->request) ||
        !HNG_IOU_READ(view, opcode, &out->request.opcode) ||
        !HNG_IOU_READ(view, user_data, &out->request.user_data) ||
        !HNG_IOU_READ_FLAGS(view, &out->flags)) {
        return 0;
    }
    if (!HNG_IOU_READ(view, rw, &out->rw)) {
        out->rw = 0;
    }
    return 1;
}

/** @brief 解码有真实 req 指针的 CQE，缺 cflags 不判为终态。 */
static __always_inline int hng_iou_read_complete(
    const struct trace_event_raw_io_uring_complete___hng *view,
    struct hng_iou_trace_complete *out)
{
    return view && HNG_IOU_READ_REQ_KEY(view, &out->request) &&
           HNG_IOU_READ(view, user_data, &out->request.user_data) &&
           HNG_IOU_READ(view, cflags, &out->cflags) &&
           HNG_IOU_READ(view, res, &out->result);
}

/** @brief 解码 SQE 初始化失败，不依赖可能尚未初始化的 req->opcode。 */
static __always_inline int hng_iou_read_failed(
    const struct trace_event_raw_io_uring_req_failed___hng *view,
    struct hng_iou_trace_complete *out)
{
    return view && HNG_IOU_READ_REQ_KEY(view, &out->request) &&
           HNG_IOU_READ(view, opcode, &out->request.opcode) &&
           HNG_IOU_READ(view, error, &out->result);
}

/** @brief 核验有效请求对象的 ring，并读取请求自身的 opcode。 */
static __always_inline int hng_iou_read_req_opcode(
    const struct hng_iou_trace_req *request, __u8 *opcode)
{
    const struct io_kiocb___hng *view =
        (const struct io_kiocb___hng *)request->req;
    void *ctx;
    return view && HNG_IOU_READ(view, ctx, &ctx) && ctx && ctx == request->ctx &&
           HNG_IOU_READ(view, opcode, opcode);
}

#undef HNG_IOU_READ_REQ_KEY
#undef HNG_IOU_READ_FLAGS
#undef HNG_IOU_READ
#endif  // HNG_COMPAT_IO_URING_BPF_H_
