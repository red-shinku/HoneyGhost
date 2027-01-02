/**
 * @file io_uring_lifecycle.bpf.h
 * @brief 请求指针命中后的代次核验和 CQE 表项处理规则。
 */
#ifndef HNG_IO_URING_LIFECYCLE_BPF_H_
#define HNG_IO_URING_LIFECYCLE_BPF_H_

#ifndef __bpf__
#include <linux/types.h>
#endif

#define HNG_IOU_REQ_TTL_NS (30ULL * 1000000000ULL)
/// @brief include/uapi/linux/io_uring.h 中的 IORING_CQE_F_MORE 位。
#define HNG_IOU_CQE_F_MORE (1U << 1)

enum hng_iou_req_action {
    HNG_IOU_REQ_IGNORE,
    HNG_IOU_REQ_EXPIRE,
    HNG_IOU_REQ_KEEP,
    HNG_IOU_REQ_DELETE,
};

/** @brief 处理已按真实 req 指针查到的快照；不清理身份不符的表项。 */
static inline enum hng_iou_req_action hng_iou_req_action(
    __u64 stored_ctx, __u64 ctx, __u64 stored_ring_ts, __u64 ring_ts,
    __u32 stored_generation, __u32 ring_generation, __u64 stored_user_data,
    __u64 user_data, __u32 stored_opcode, __u8 opcode, __u64 submit_ts, __u64 now,
    int completion, __u32 cflags)
{
    if (stored_ctx != ctx || stored_generation != ring_generation ||
        stored_ring_ts != ring_ts || stored_user_data != user_data ||
        stored_opcode != opcode || now < submit_ts) {
        return HNG_IOU_REQ_IGNORE;
    }
    if (now - submit_ts > HNG_IOU_REQ_TTL_NS) {
        return HNG_IOU_REQ_EXPIRE;
    }
    return completion && !(cflags & HNG_IOU_CQE_F_MORE) ? HNG_IOU_REQ_DELETE
                                                        : HNG_IOU_REQ_KEEP;
}

#endif  // HNG_IO_URING_LIFECYCLE_BPF_H_
