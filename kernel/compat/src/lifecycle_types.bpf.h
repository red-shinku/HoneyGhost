/**
 * @file lifecycle_types.bpf.h
 * @brief 仅兼容读取函数使用的 CO-RE 类型视图。
 */
#ifndef HNG_COMPAT_LIFECYCLE_TYPES_BPF_H_
#define HNG_COMPAT_LIFECYCLE_TYPES_BPF_H_

/** @brief 改名事件的定长字段视图。 */
struct trace_event_raw_task_rename___hng {
    __s32 pid;
    char oldcomm[16];
    char newcomm[16];
} HNG_LIFECYCLE_CORE;

/** @brief cgroup_migrate 事件类的目标任务与动态路径描述符视图。 */
struct trace_event_raw_cgroup_migrate___hng {
    __s32 pid;
    __u32 __data_loc_dst_path;
} HNG_LIFECYCLE_CORE;

#endif  // HNG_COMPAT_LIFECYCLE_TYPES_BPF_H_
