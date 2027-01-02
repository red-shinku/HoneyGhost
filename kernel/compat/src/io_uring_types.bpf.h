/**
 * @file io_uring_types.bpf.h
 * @brief 仅兼容读取函数使用的 CO-RE 类型视图。
 */
#ifndef HNG_COMPAT_IO_URING_TYPES_BPF_H_
#define HNG_COMPAT_IO_URING_TYPES_BPF_H_

struct io_kiocb___hng {
    void *ctx;
    __u8 opcode;
} HNG_IOU_CORE_VIEW;

#endif  // HNG_COMPAT_IO_URING_TYPES_BPF_H_
