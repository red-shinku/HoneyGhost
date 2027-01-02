/**
 * @file net_event_builders.bpf.h
 * @brief net TYPE 的定长事件预留、事件头填写、关联块与五元组填写。
 */
#ifndef HNG_NET_EVENT_BUILDERS_BPF_H_
#define HNG_NET_EVENT_BUILDERS_BPF_H_

#include "kernel/event_model/include/event_head.bpf.h"
#include "kernel/uapi/events/net_event.h"
#include "kernel/compat/include/uapi_const.h"
#include "kernel/probes/src/net/net_maps.bpf.h"

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

/// @brief 预留一条 NET_SOCKET_CREATE 记录并清零载荷。
static __always_inline struct net_event *hng_net_reserve_socket_create(void)
{
    struct net_event *event = bpf_ringbuf_reserve(
        &net_events,
        sizeof(struct net_event_head) + sizeof(struct net_socket_create_event),
        0);
    if (!event) {
        count_net_reserve_failure();
        return NULL;
    }
    __builtin_memset(&event->socket_create_event, 0,
                     sizeof(event->socket_create_event));
    return event;
}

/// @brief 预留一条 NET_KERNEL_SEND 记录并清零载荷。
static __always_inline struct net_event *hng_net_reserve_kernel_send(void)
{
    struct net_event *event = bpf_ringbuf_reserve(
        &net_events,
        sizeof(struct net_event_head) + sizeof(struct net_kernel_send_event), 0);
    if (!event) {
        count_net_reserve_failure();
        return NULL;
    }
    __builtin_memset(&event->kernel_send_event, 0,
                     sizeof(event->kernel_send_event));
    return event;
}

/// @brief 预留一条 NET_CTRL_CHANGE 记录并清零载荷。
static __always_inline struct net_event *hng_net_reserve_ctrl_change(void)
{
    struct net_event *event = bpf_ringbuf_reserve(
        &net_events,
        sizeof(struct net_event_head) + sizeof(struct net_ctrl_change_event), 0);
    if (!event) {
        count_net_reserve_failure();
        return NULL;
    }
    __builtin_memset(&event->ctrl_change_event, 0,
                     sizeof(event->ctrl_change_event));
    return event;
}

/**
 * @brief 按主体任务填写网络事件头并清空关联块。
 * @param[out] hdr 待填写的事件头。
 * @param[in] subject 事件主体任务。
 * @param[in] subtype 事件 SUBTYPE。
 */
static __always_inline void hng_net_init_head(struct net_event_head *hdr,
                                              struct task_struct *subject,
                                              enum net_event_type subtype)
{
    if (!hdr || !subject) {
        return;
    }
    init_event_head_self(&hdr->head, subject);
    struct task_struct *parent = BPF_CORE_READ(subject, real_parent);
    init_event_head_parent(&hdr->head, parent);
    hdr->head.type = HNG_EVENT_NET;
    hdr->head.ret  = 0;
    hdr->subtype   = (__u32)subtype;
    hdr->pad       = 0;
    __builtin_memset(&hdr->corr, 0, sizeof(hdr->corr));
}

/**
 * @brief 从套接字读取五元组与状态。
 * @param[out] out 目标载荷；地址字段先清零。
 * @param[in] sk 套接字；为空时 addr_known 保持 0。
 * @param[in] state 写入 out->state 的状态值。
 * @note 地址网络字节序、端口主机字节序；AF_INET6 用四个 32 位字。
 */
static __always_inline void hng_net_fill_sock_tuple(
    struct net_kernel_send_event *out, struct sock *sk, __u32 state)
{
    if (!out) {
        return;
    }
    out->addr_known = 0;
    if (!sk) {
        return;
    }

    out->family   = BPF_CORE_READ(sk, __sk_common.skc_family);
    out->protocol = BPF_CORE_READ(sk, sk_protocol);
    out->state    = state;
    out->sport    = BPF_CORE_READ(sk, __sk_common.skc_num);
    out->dport    = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    out->sk_uid   = BPF_CORE_READ(sk, sk_uid.val);

    if (out->family == AF_INET) {
        out->saddr[0]   = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
        out->daddr[0]   = BPF_CORE_READ(sk, __sk_common.skc_daddr);
        out->addr_known = 1;
    }
    else if (out->family == AF_INET6) {
        struct in6_addr saddr = BPF_CORE_READ(sk, __sk_common.skc_v6_rcv_saddr);
        struct in6_addr daddr = BPF_CORE_READ(sk, __sk_common.skc_v6_daddr);
        __builtin_memcpy(out->saddr, &saddr, sizeof(out->saddr));
        __builtin_memcpy(out->daddr, &daddr, sizeof(out->daddr));
        out->addr_known = 1;
    }
}

/**
 * @brief 从 inet_sock_set_state tracepoint 读取地址并写入载荷。
 * @param[out] out 目标载荷。
 * @param[in] ctx tracepoint 上下文。
 * @param[in] family 地址族。
 * @note 字段偏移走 CO-RE，避免不同内核的 tracepoint 布局漂移。
 */
static __always_inline void hng_net_fill_trace_addr(
    struct net_kernel_send_event *out,
    const struct trace_event_raw_inet_sock_set_state *ctx, __u16 family)
{
    if (!out || !ctx) {
        return;
    }
    if (family == AF_INET) {
        __u32 offset = bpf_core_field_offset(
            struct trace_event_raw_inet_sock_set_state, saddr);
        if (bpf_probe_read_kernel(&out->saddr[0], sizeof(out->saddr[0]),
                                  (const char *)ctx + offset) == 0) {
            offset = bpf_core_field_offset(
                struct trace_event_raw_inet_sock_set_state, daddr);
            if (bpf_probe_read_kernel(&out->daddr[0], sizeof(out->daddr[0]),
                                      (const char *)ctx + offset) == 0) {
                out->addr_known = 1;
            }
        }
    }
    else if (family == AF_INET6) {
        __u32 offset = bpf_core_field_offset(
            struct trace_event_raw_inet_sock_set_state, saddr_v6);
        if (bpf_probe_read_kernel(out->saddr, sizeof(out->saddr),
                                  (const char *)ctx + offset) == 0) {
            offset = bpf_core_field_offset(
                struct trace_event_raw_inet_sock_set_state, daddr_v6);
            if (bpf_probe_read_kernel(out->daddr, sizeof(out->daddr),
                                      (const char *)ctx + offset) == 0) {
                out->addr_known = 1;
            }
        }
    }
}

#endif  // HNG_NET_EVENT_BUILDERS_BPF_H_
