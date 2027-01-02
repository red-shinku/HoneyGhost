/**
 * @file corr_task_stack.bpf.h
 * @brief eBPF 侧的任务本地令牌栈。
 * @details 异步交接时压栈，回调返回时弹栈；栈满丢弃新令牌，不覆盖外层。
 *          调用方须先包含 vmlinux.h。
 * @author red_shinku
 * @date 2026.12.05
 */
#ifndef HNG_CORR_TASK_STACK_BPF_H_
#define HNG_CORR_TASK_STACK_BPF_H_

#include "kernel/local_corr/src/corr_task_stack_types.h"

#include <bpf/bpf_helpers.h>

/**
 * @brief 任务本地令牌栈 map；每个 BPF 对象一份。
 * @note key 必须是 task_struct 指针类型；实际查找走 bpf_task_storage_get。
 */
struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, __u32);
    __type(value, struct hng_corr_task_stack);
} hng_corr_task_stack SEC(".maps");

/**
 * @brief 读取任务栈。
 * @param task 目标任务。
 * @param create 为真时不存在则创建。
 * @return 栈指针；不存在或创建失败时为 NULL。
 */
static __always_inline struct hng_corr_task_stack *hng_corr_stack_get(
    struct task_struct *task, int create)
{
    if (!task) {
        return NULL;
    }
    return bpf_task_storage_get(&hng_corr_task_stack, task, NULL,
                                create ? BPF_LOCAL_STORAGE_GET_F_CREATE : 0);
}

/**
 * @brief 压入一帧令牌。
 * @param task 接收令牌的任务。
 * @param corr 令牌与发起者快照。
 * @return 成功为 true；栈满或创建失败为 false。
 */
static __always_inline int hng_corr_stack_push(struct task_struct *task,
                                               const struct event_corr *corr)
{
    if (!corr || corr->id == 0) {
        return 0;
    }
    struct hng_corr_task_stack *stack = hng_corr_stack_get(task, 1);
    if (!stack) {
        return 0;
    }
    if (stack->depth >= HNG_CORR_STACK_DEPTH) {
        return -1;
    }
    __u32 index          = stack->depth & (HNG_CORR_STACK_DEPTH - 1);
    stack->frames[index] = *corr;
    __sync_fetch_and_add(&stack->depth, 1);
    return 1;
}

/**
 * @brief 弹出栈顶帧。
 * @param task 目标任务。
 * @param[out] corr 输出被弹出的帧；可为 NULL。
 * @return 成功为 true；空栈或不存在为 false。
 */
static __always_inline int hng_corr_stack_pop(struct task_struct *task,
                                              struct event_corr *corr)
{
    struct hng_corr_task_stack *stack = hng_corr_stack_get(task, 0);
    if (!stack || stack->depth == 0) {
        return 0;
    }
    __u32 depth = stack->depth - 1;
    if (depth >= HNG_CORR_STACK_DEPTH) {
        depth = HNG_CORR_STACK_DEPTH - 1;
    }
    if (corr) {
        *corr = stack->frames[depth];
    }
    __builtin_memset(&stack->frames[depth], 0, sizeof(stack->frames[depth]));
    stack->depth = depth;
    return 1;
}

/**
 * @brief 查看栈顶帧但不弹出。
 * @param task 目标任务。
 * @param[out] corr 输出栈顶帧。
 * @return 成功为 true；空栈或不存在为 false。
 */
static __always_inline int hng_corr_stack_peek(struct task_struct *task,
                                               struct event_corr *corr)
{
    struct hng_corr_task_stack *stack = hng_corr_stack_get(task, 0);
    if (!stack || stack->depth == 0 || !corr) {
        return 0;
    }
    __u32 depth = stack->depth - 1;
    if (depth >= HNG_CORR_STACK_DEPTH) {
        depth = HNG_CORR_STACK_DEPTH - 1;
    }
    *corr = stack->frames[depth];
    return 1;
}

#endif  // HNG_CORR_TASK_STACK_BPF_H_
