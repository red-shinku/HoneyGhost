/**
 * @file kthread_event.h
 * @brief 内核线程（TYPE=HNG_EVENT_KTHREAD）的事件词汇表、事件头与载荷。
 * @details SUBTYPE 全局唯一，本 TYPE 独占 32 槽（32..63），区间由
 *          HNG_STATIC_ASSERT 守住。取值同时出现在 proto 的 Subtype 字段。
 */

#ifndef KTHREAD_EVENT_H_
#define KTHREAD_EVENT_H_

#include "kernel/include/event_head.h"
#include "kernel/include/event_corr.h"

/**
 * @brief 内核线程事件的 SUBTYPE。
 * @details 取值与 proto/用户态枚举同值，只增不改；全局唯一。
 */
enum kthread_event_type {
    KTHREAD_BIRTH  = 32,  ///< 内核线程诞生
    KTHREAD_EXIT   = 33,  ///< 内核线程退出
    KTHREAD_RENAME = 34,  ///< 内核线程改名
};

/**
 * @brief 内核线程事件头：公共事件头 + 关联块 + SUBTYPE。
 * @note 仅随内核线程事件下发；pad 为显式填充，恒 0。
 * @see struct event_head, struct event_corr
 */
struct kthread_event_head {
    struct event_head head;  ///< 公共 80 B 事件头
    struct event_corr corr;  ///< 关联块
    __u32 subtype;           ///< @see enum kthread_event_type
    __u32 pad;               ///< 显式填充，恒 0
};

HNG_STATIC_ASSERT(sizeof(struct kthread_event_head) == 112,
                  "kthread_event_head must stay 112 bytes");
HNG_STATIC_ASSERT(__builtin_offsetof(struct kthread_event_head, corr) == 80,
                  "kthread_event_head.corr must stay at offset 80");
HNG_STATIC_ASSERT(__builtin_offsetof(struct kthread_event_head, subtype) == 104,
                  "kthread_event_head.subtype must stay at offset 104");
HNG_STATIC_ASSERT(KTHREAD_BIRTH >= 32 && KTHREAD_RENAME <= 63,
                  "kthread subtypes must stay in 32..63");

/**
 * @brief 内核线程诞生事件的载荷。
 * @details 主体是新建的内核线程，创建者来自 wake_up_new_task 的 current 或
 *          kthread_create_on_node 返回时登记的请求者。
 * @note creator_tid 是创建线程的 tid；请求者表只有组长身份时取 requester_pid。
 * @note creator_source：0 = wake_up_new_task 直连，1 = kthread_create 补正。
 * @note umh_hint：1 = 疑似 usermodehelper 子进程。
 * @note pad 为显式填充，恒 0。
 */
struct kthread_birth_event {
    __u64 task_flags;         ///< 新内核线程的 task_struct.flags
    __u32 creator_tid;        ///< 创建线程的 tid
    __u32 creator_task_kind;  ///< 创建者的 @see enum hng_task_kind
    __u32 real_parent_pid;    ///< 新线程 real_parent 的 TGID
    __u8 creator_source;      ///< 创建者来源，见上文
    __u8 umh_hint;            ///< 疑似 UMH 子进程标志
    __u8 pad[2];              ///< 显式填充，恒 0
    char creator_comm[16];    ///< 创建者进程名
};

HNG_STATIC_ASSERT(sizeof(struct kthread_birth_event) == 40,
                  "kthread_birth_event must stay 40 bytes");
HNG_STATIC_ASSERT(__builtin_offsetof(struct kthread_birth_event, creator_comm) ==
                      24,
                  "kthread_birth_event.creator_comm must stay at offset 24");

/**
 * @brief 内核线程退出事件的载荷。
 * @details 退出码的取值规则与 syscall 的进程退出事件一致：低 7 位非零表示被信号
 *          终止，否则高位是退出状态码。
 * @note exit_signal 独立保存，避免下游从 exit_code 的负数反推。
 */
struct kthread_exit_event {
    __s32 exit_code;    ///< 退出状态码；被信号终止时为终止信号的负数
    __u32 exit_signal;  ///< 终止信号号；正常退出为 0
    __u64 lifetime_ns;  ///< 存活时长，now - start_boottime；无效时为 0
    __u64 task_flags;   ///< 退出线程的 task_struct.flags
};

HNG_STATIC_ASSERT(sizeof(struct kthread_exit_event) == 24,
                  "kthread_exit_event must stay 24 bytes");

/**
 * @brief 内核线程改名事件的载荷。
 * @note 改名后的新 comm 在 head.comm；old_comm 是本载荷记录的原名。
 * @note renamer_task_kind 是执行改名的任务类别（本线恒为 TASK_KTHREAD）。
 */
struct kthread_rename_event {
    char old_comm[16];        ///< 改名前的进程名
    __u32 renamer_tid;        ///< 执行改名的线程 tid
    __u32 renamer_task_kind;  ///< @see enum hng_task_kind
};

HNG_STATIC_ASSERT(sizeof(struct kthread_rename_event) == 24,
                  "kthread_rename_event must stay 24 bytes");

/**
 * @brief 内核线程事件的完整记录：定长头 + 三种载荷的联合体。
 * @details 记录长度 = sizeof(kthread_event_head) + 对应载荷，内核 reserve 与
 *          采集侧长度表同源；载荷恒在偏移 112。
 * @see struct kthread_event_head
 */
struct kthread_event {
    struct kthread_event_head hdr;  ///< 定长 112 B 事件头
    union {
        struct kthread_birth_event birth_event;    ///< KTHREAD_BIRTH
        struct kthread_exit_event exit_event;      ///< KTHREAD_EXIT
        struct kthread_rename_event rename_event;  ///< KTHREAD_RENAME
    };
};

HNG_STATIC_ASSERT(sizeof(struct kthread_event) == 152,
                  "kthread_event must stay 152 bytes");
HNG_STATIC_ASSERT(__builtin_offsetof(struct kthread_event, birth_event) == 112,
                  "kthread_event.birth_event must stay at offset 112");
HNG_STATIC_ASSERT(__builtin_offsetof(struct kthread_event, exit_event) == 112,
                  "kthread_event.exit_event must stay at offset 112");
HNG_STATIC_ASSERT(__builtin_offsetof(struct kthread_event, rename_event) == 112,
                  "kthread_event.rename_event must stay at offset 112");

#endif  // KTHREAD_EVENT_H_
