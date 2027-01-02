/**
 * @file umh_event.h
 * @brief 用户态辅助程序（TYPE=HNG_EVENT_UMH）的事件词汇表与事件头。
 * @details SUBTYPE 全局唯一，本 TYPE 独占 32 槽（192..223），区间由
 *          HNG_STATIC_ASSERT 守住。取值同时出现在 proto 的 Subtype 字段。
 */

#ifndef UMH_EVENT_H_
#define UMH_EVENT_H_

#include "kernel/uapi/events/event_head.h"
#include "kernel/uapi/events/event_corr.h"

/**
 * @brief UMH 事件的 SUBTYPE。
 * @details 取值与 proto/用户态枚举同值，只增不改；全局唯一。
 */
enum umh_event_type {
    UMH_REQUEST = 192,  ///< 请求用户态辅助程序
    UMH_EXEC    = 193,  ///< 辅助程序执行
};

/**
 * @brief UMH 事件头：公共事件头 + 关联块 + SUBTYPE。
 * @note 仅随 UMH 事件下发；pad 为显式填充，恒 0。
 * @see struct event_head, struct event_corr
 */
struct umh_event_head {
    struct event_head head;  ///< 公共 80 B 事件头
    struct event_corr corr;  ///< 关联块
    __u32 subtype;           ///< @see enum umh_event_type
    __u32 pad;               ///< 显式填充，恒 0
};

HNG_STATIC_ASSERT(sizeof(struct umh_event_head) == 120,
                  "umh_event_head must stay 120 bytes");
HNG_STATIC_ASSERT(__builtin_offsetof(struct umh_event_head, corr) == 80,
                  "umh_event_head.corr must stay at offset 80");
HNG_STATIC_ASSERT(__builtin_offsetof(struct umh_event_head, subtype) == 112,
                  "umh_event_head.subtype must stay at offset 112");
HNG_STATIC_ASSERT(__builtin_offsetof(struct umh_event_head, pad) == 116,
                  "umh_event_head.pad must stay at offset 116");
HNG_STATIC_ASSERT(UMH_REQUEST >= 192 && UMH_EXEC <= 223,
                  "umh subtypes must stay in 192..223");

/// @brief 请求表项长度（不含 map 元数据）；采集器与内核共用。
#define HNG_UMH_REQ_VALUE_SIZE 120
/// @brief 出生表项长度（不含 map 元数据）；采集器与内核共用。
#define HNG_UMH_CHILD_VALUE_SIZE 80
/// @brief argv 单个元素的载荷长度。
#define HNG_UMH_ARGV_LEN 24
/// @brief 路径哈希计算的字符上限；两侧必须取同一上限。
#define HNG_UMH_PATH_HASH_LEN 128

/**
 * @brief UMH 事件的来源标志。
 * @note 位值与 proto 载荷的 flags 字段一致，只增不改。
 */
enum hng_umh_flags {
    HNG_UMH_F_WAIT_EXEC      = 1,   ///< UMH_WAIT_EXEC
    HNG_UMH_F_WAIT_PROC      = 2,   ///< UMH_WAIT_PROC
    HNG_UMH_F_NO_WAIT        = 4,   ///< UMH_NO_WAIT
    HNG_UMH_F_MODPROBE       = 8,   ///< 疑似模块自动加载
    HNG_UMH_F_ARGV_TRUNCATED = 16,  ///< 至少一个 argv 元素被截断
};

/// @brief 请求阶段的 wait 取值；与内核 UMH_* 宏同值。
/// @note wait_mode 存的是 wait 入参原值，KILLABLE 位可与 EXEC/PROC 叠加。
enum hng_umh_wait_mode {
    HNG_UMH_WAIT_NO_WAIT  = 0,  ///< UMH_NO_WAIT
    HNG_UMH_WAIT_EXEC     = 1,  ///< UMH_WAIT_EXEC
    HNG_UMH_WAIT_PROC     = 2,  ///< UMH_WAIT_PROC
    HNG_UMH_WAIT_KILLABLE = 4,  ///< UMH_KILLABLE 位
};

/**
 * @brief 请求用户态辅助程序事件的载荷。
 * @details path_hash 是对有界 NUL 结尾路径串的乘法混合值，与落地阶段用同一
 *          规则计算，只作软匹配依据，不进对外输出；argv0/argv1 各为定长
 *          缓冲，超出部分截断并在 flags 置 HNG_UMH_F_ARGV_TRUNCATED。
 * @note wait_mode 取 hng_umh_wait_mode；flags 取 hng_umh_flags。
 */
struct umh_request_event {
    __u32 wait_mode;               ///< @see enum hng_umh_wait_mode
    __u32 flags;                   ///< @see enum hng_umh_flags
    __u64 path_hash;               ///< 路径串的混合值；读不到时为 0
    char argv0[HNG_UMH_ARGV_LEN];  ///< argv[0]
    char argv1[HNG_UMH_ARGV_LEN];  ///< argv[1]
};

HNG_STATIC_ASSERT(sizeof(struct umh_request_event) == 64,
                  "umh_request_event must stay 64 bytes");

/**
 * @brief 辅助程序落地事件的载荷。
 * @details old_pid 取自 sched_process_exec tracepoint；latency_ns 是请求到
 *          exec 的单调时钟差；path_hash 用落地时的 filename 计算，只作软
 *          匹配依据，不进对外输出。执行后的任务身份在事件头。
 * @note pad 为显式填充，恒 0。
 */
struct umh_exec_event {
    __u32 old_pid;     ///< exec 前的 tid；非线程组 exec 时等于事件头 pid
    __u32 pad;         ///< 显式填充，恒 0
    __u64 path_hash;   ///< filename 的混合值；读不到时为 0
    __u64 latency_ns;  ///< 请求到落地的 ktime 差
};

HNG_STATIC_ASSERT(sizeof(struct umh_exec_event) == 24,
                  "umh_exec_event must stay 24 bytes");
HNG_STATIC_ASSERT(__builtin_offsetof(struct umh_exec_event, path_hash) == 8,
                  "umh_exec_event.path_hash must stay at offset 8");
HNG_STATIC_ASSERT(__builtin_offsetof(struct umh_exec_event, latency_ns) == 16,
                  "umh_exec_event.latency_ns must stay at offset 16");

/**
 * @brief UMH 事件的完整记录：定长头 + 两种载荷的联合体。
 * @details 记录长度 = sizeof(umh_event_head) + 对应载荷，内核 reserve 与采集侧
 *          长度表同源；载荷恒在偏移 120。
 */
struct umh_event {
    struct umh_event_head hdr;  ///< 定长 120 B 事件头
    union {
        struct umh_request_event request_event;  ///< UMH_REQUEST
        struct umh_exec_event exec_event;        ///< UMH_EXEC
    };
};

HNG_STATIC_ASSERT(sizeof(struct umh_event) == 184,
                  "umh_event must stay 184 bytes");
HNG_STATIC_ASSERT(__builtin_offsetof(struct umh_event, request_event) == 120,
                  "umh_event.request_event must stay at offset 120");
HNG_STATIC_ASSERT(__builtin_offsetof(struct umh_event, exec_event) == 120,
                  "umh_event.exec_event must stay at offset 120");

#endif  // UMH_EVENT_H_
