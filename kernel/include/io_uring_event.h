/**
 * @file io_uring_event.h
 * @brief io_uring（TYPE=HNG_EVENT_IO_URING）的事件词汇表、事件头与载荷。
 * @details SUBTYPE 全局唯一，本 TYPE 独占 32 槽（64..95），区间由
 *          HNG_STATIC_ASSERT 守住。载荷按目标内核 tracepoint 的实际字段
 *          定义，记录长度仍与采集侧长度表一致。
 *
 *          最终记录布局（偏移 112 起）：
 *          - RING_CREATE：ring_fd/sq_entries/cq_entries/flags/sq_thread_idle/
 *            sq_thread_pid/submitter_pid/pad，共 32 B；
 *          - REGISTER：opcode/nr_files/nr_bufs/watch_flags/ret，共 24 B；ctx
 *            不重复下发，事件头的 ring_token 与 corr.id 已标识环；
 *          - SUBMIT：user_data/req_flags/req_token/opcode/ring_flags/
 *            submitter_pid/sq_thread，共 40 B；submit_req tracepoint 不提供
 *            target_fd，故不以虚构字段填充；
 *          - ASYNC_START：req_token/issue_ts_ns/user_data/opcode/work_flags/
 *            worker_tid/rw，共 40 B；
 *          - COMPLETE：req_token/latency_ns/result/cflags/opcode/pad，共 32 B。
 *          req_failed 也使用 COMPLETE 载荷作为终态，result 为错误码。
 */

#ifndef IO_URING_EVENT_H_
#define IO_URING_EVENT_H_

#include "kernel/include/event_head.h"
#include "kernel/include/event_corr.h"

/**
 * @brief io_uring 事件的 SUBTYPE。
 * @details 取值与 proto/用户态枚举同值，只增不改；全局唯一。
 */
enum io_uring_event_type {
    IO_URING_RING_CREATE = 64,  ///< io_uring 环创建
    IO_URING_REGISTER    = 65,  ///< 资源注册
    IO_URING_SUBMIT      = 66,  ///< 请求提交
    IO_URING_ASYNC_START = 67,  ///< 异步执行开始
    IO_URING_COMPLETE    = 68,  ///< 请求完成或失败
};

/**
 * @brief io_uring 事件头：公共事件头 + 关联块 + SUBTYPE + 环标识。
 * @note ring_token 是辅助标识，由 ctx 指针混合得到，不承担令牌唯一性。
 * @see struct event_head, struct event_corr
 */
struct io_uring_event_head {
    struct event_head head;  ///< 公共 80 B 事件头
    struct event_corr corr;  ///< 关联块
    __u32 subtype;           ///< @see enum io_uring_event_type
    __u32 ring_token;        ///< 辅助环标识，由 ctx 哈希得到，不承担唯一性
};

HNG_STATIC_ASSERT(sizeof(struct io_uring_event_head) == 112,
                  "io_uring_event_head must stay 112 bytes");
HNG_STATIC_ASSERT(__builtin_offsetof(struct io_uring_event_head, corr) == 80,
                  "io_uring_event_head.corr must stay at offset 80");
HNG_STATIC_ASSERT(__builtin_offsetof(struct io_uring_event_head, subtype) == 104,
                  "io_uring_event_head.subtype must stay at offset 104");
HNG_STATIC_ASSERT(IO_URING_RING_CREATE >= 64 && IO_URING_COMPLETE <= 95,
                  "io_uring subtypes must stay in 64..95");

/**
 * @brief 环创建事件载荷。
 * @details sq_thread_pid 由 ctx->sq_data->thread 读取；非 SQPOLL 环或线程
 *          尚未建立时为 0。submitter_pid 是 io_uring_create 时的当前任务 TGID。
 * @note tracepoint 的 flags 字段即 io_ring_ctx::flags。
 */
struct io_uring_ring_create_event {
    __s32 ring_fd;         ///< io_uring fd
    __u32 sq_entries;      ///< SQ 深度
    __u32 cq_entries;      ///< CQ 深度
    __u32 flags;           ///< io_ring_ctx::flags
    __u32 sq_thread_idle;  ///< SQPOLL 空闲毫秒数；非 SQPOLL 为 0
    __u32 sq_thread_pid;   ///< SQPOLL 线程 tid；未知为 0
    __u32 submitter_pid;   ///< 建环任务 TGID
    __u32 pad;             ///< 显式填充，恒 0
};

HNG_STATIC_ASSERT(sizeof(struct io_uring_ring_create_event) == 32,
                  "io_uring_ring_create_event must stay 32 bytes");

/**
 * @brief 资源注册事件载荷。
 * @details register tracepoint 的 ctx 已由事件头的 ring 关联标识表达，载荷只
 *          保存 opcode、注册项数量、关注标记与返回值。
 */
struct io_uring_register_event {
    __u32 opcode;       ///< io_uring_register 的 opcode
    __u32 nr_files;     ///< 注册/更新的文件数；不适用时为 0
    __u32 nr_bufs;      ///< 注册/更新的缓冲区数；不适用时为 0
    __u32 watch_flags;  ///< 本次注册关注到的环资源类别
    __s64 ret;          ///< tracepoint 记录的返回值
};

HNG_STATIC_ASSERT(sizeof(struct io_uring_register_event) == 24,
                  "io_uring_register_event must stay 24 bytes");

/**
 * @brief 请求提交事件载荷。
 * @details user_data 与 tracepoint flags 原样下发；submit_req tracepoint 没有
 *          target_fd，故以 ring_flags、submitter_pid、sq_thread 等实际事实填满
 *          固定长度。
 */
struct io_uring_submit_event {
    __u64 user_data;      ///< 用户提供的 user_data
    __u64 req_flags;      ///< tracepoint 的 flags 字段
    __u64 req_token;      ///< 请求关联令牌；0 表示未建立关联
    __u32 opcode;         ///< IORING_OP_*
    __u32 ring_flags;     ///< 环创建时记录的 io_ring_ctx::flags
    __u32 submitter_pid;  ///< 环属主 TGID
    __u32 sq_thread;      ///< tracepoint 的 sq_thread 标志
};

HNG_STATIC_ASSERT(sizeof(struct io_uring_submit_event) == 40,
                  "io_uring_submit_event must stay 40 bytes");

/**
 * @brief 异步执行开始事件载荷。
 * @details worker_tid 是 tracepoint 发生时的当前线程；SQPOLL 时为 SQPOLL
 *          线程，io-wq 提交路径下为提交线程。issue_ts_ns 是本次事件时刻。
 */
struct io_uring_async_start_event {
    __u64 req_token;    ///< 请求关联令牌；0 表示未建立关联
    __u64 issue_ts_ns;  ///< 异步工作开始时刻
    __u64 user_data;    ///< 用户提供的 user_data
    __u32 opcode;       ///< IORING_OP_*
    __u32 work_flags;   ///< tracepoint 的 flags 字段
    __u32 worker_tid;   ///< 当前执行线程 tid
    __u32 rw;           ///< tracepoint 的 rw 字段
};

HNG_STATIC_ASSERT(sizeof(struct io_uring_async_start_event) == 40,
                  "io_uring_async_start_event must stay 40 bytes");

/**
 * @brief 请求完成或失败事件载荷。
 * @details latency_ns 从请求表项的提交时刻算到本次终态事件。
 */
struct io_uring_complete_event {
    __u64 req_token;   ///< 请求关联令牌；0 表示未建立关联
    __u64 latency_ns;  ///< 提交到完成的时长
    __s32 result;      ///< cqe.res 或 req_failed 的 error
    __u32 cflags;      ///< cqe.flags；req_failed 时为 0
    __u32 opcode;      ///< IORING_OP_*
    __u32 pad;         ///< 显式填充，恒 0
};

HNG_STATIC_ASSERT(sizeof(struct io_uring_complete_event) == 32,
                  "io_uring_complete_event must stay 32 bytes");

/**
 * @brief io_uring 事件的完整记录：定长头 + 五种载荷的联合体。
 * @details 记录长度 = sizeof(io_uring_event_head) + 对应载荷，内核 reserve
 *          与采集侧长度表同源；载荷恒在偏移 112。
 */
struct io_uring_event {
    struct io_uring_event_head hdr;  ///< 定长 112 B 事件头
    union {
        struct io_uring_ring_create_event ring_create_event;  ///< RING_CREATE
        struct io_uring_register_event register_event;        ///< REGISTER
        struct io_uring_submit_event submit_event;            ///< SUBMIT
        struct io_uring_async_start_event async_start_event;  ///< ASYNC_START
        struct io_uring_complete_event complete_event;        ///< COMPLETE
    };
};

HNG_STATIC_ASSERT(sizeof(struct io_uring_event) == 152,
                  "io_uring_event must stay 152 bytes");
HNG_STATIC_ASSERT(__builtin_offsetof(struct io_uring_event, ring_create_event) ==
                      112,
                  "io_uring_event.ring_create_event must stay at offset 112");
HNG_STATIC_ASSERT(__builtin_offsetof(struct io_uring_event, register_event) ==
                      112,
                  "io_uring_event.register_event must stay at offset 112");
HNG_STATIC_ASSERT(__builtin_offsetof(struct io_uring_event, submit_event) == 112,
                  "io_uring_event.submit_event must stay at offset 112");
HNG_STATIC_ASSERT(__builtin_offsetof(struct io_uring_event, async_start_event) ==
                      112,
                  "io_uring_event.async_start_event must stay at offset 112");
HNG_STATIC_ASSERT(__builtin_offsetof(struct io_uring_event, complete_event) ==
                      112,
                  "io_uring_event.complete_event must stay at offset 112");

#endif  // IO_URING_EVENT_H_
