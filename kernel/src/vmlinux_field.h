/**
 * @file vmlinux_field.h
 * @brief 该文件用于补充 vmlinux.h 中缺失的字段。
 *        对于用户态 ABI 结构，在本地使用私有类型名定义。
 * @author red_shinku
 * @date 2026.12.07
 */

#ifndef HNG_VMLINUX_FIELD_H_
#define HNG_VMLINUX_FIELD_H_

struct hng_nfgenmsg {
    __u8 nfgen_family;
    __u8 version;
    __be16 res_id;
};

/**
 * @brief io_uring_queue_async_work tracepoint 的兼容视图。
 * @details rw 字段自 Linux 6.9 起提供，构建机的 vmlinux.h 可能没有。用
 *          私有名称补齐后，CO-RE 按字段名对目标内核重定位；目标内核没有
 *          该字段时 bpf_core_field_exists 返回 0，读取分支不会执行。
 * @note 字段顺序与 tracepoint 的 TP_STRUCT__entry 一致。
 */
struct trace_event_raw_io_uring_queue_async_work___hng {
    struct trace_entry ent;
    void *ctx;
    void *req;
    __u64 user_data;
    __u8 opcode;
    unsigned long long flags;
    struct io_wq_work *work;
    int rw;
    __u32 __data_loc_op_str;
    char __data[0];
};

#endif  // HNG_VMLINUX_FIELD_H_
