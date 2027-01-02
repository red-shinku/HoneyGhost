/**
 * @file workqueue_types.bpf.h
 * @brief 仅兼容读取函数使用的 CO-RE 类型视图。
 */
#ifndef HNG_COMPAT_WORKQUEUE_TYPES_BPF_H_
#define HNG_COMPAT_WORKQUEUE_TYPES_BPF_H_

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

#endif  // HNG_COMPAT_WORKQUEUE_TYPES_BPF_H_
