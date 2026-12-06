/**
 * @file net.bpf.c
 * @brief 网络套接字与控制面探针（TYPE=HNG_EVENT_NET）
 * @details 内核创建的套接字在 sock_create_kern 返回时建立关联表项并提交
 *          SOCKET_CREATE；sock_sendmsg 与 inet_sock_set_state 只在该表命中时
 *          带上令牌，未命中按 ORPHAN 提交。控制面只覆盖 nf_tables netlink 与
 *          legacy iptables 的 SO_SET_REPLACE，二者不参与 socket 链。
 * @author red_shinku
 * @date 2026.12.07
 */

#include "kernel/include/vmlinux.h"
#include "kernel/src/vmlinux_field.h"

#include "kernel/include/corr_allocator.bpf.h"
#include "kernel/include/net_event.h"
#include "kernel/include/task_kind.bpf.h"
#include "kernel/include/uapi_const.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "kernel/src/kernel_helpers.bpf.h"
#include "kernel/src/net_event_builders.bpf.h"
#include "kernel/src/net_event_commit.bpf.h"
#include "kernel/src/net_maps.bpf.h"
#include "kernel/src/socket_helpers.bpf.h"

/// @brief 内核 EEXIST；BPF 程序不引入 host errno.h
#define HNG_NET_EEXIST 17
/// @brief 单次控制面 sendmsg 扫描的 nlmsghdr 上限
#define HNG_NET_NLMSG_SCAN_MAX 4
/// @brief 控制面消息内容前缀的读取上限
#define HNG_NET_CTRL_PREFIX_LEN 32

/**
 * @brief 判定套接字是否属于本采集线，并读出身份字段。
 * @param[in] sk 目标套接字。
 * @param[out] cookie skc_cookie；0 表示尚未分配。
 * @param[out] uid sk_uid。
 * @param[out] protocol sk_protocol。
 * @return 内核套接字为 true。
 * @note sk_kern_sock 是位域，必须用 BPF_CORE_READ_BITFIELD_PROBED。
 */
static __always_inline int hng_net_sock_gate(struct sock *sk, __u64 *cookie,
                                             __u32 *uid, __u32 *protocol)
{
    if (!sk) {
        return 0;
    }
    __u64 kern = BPF_CORE_READ_BITFIELD_PROBED(sk, sk_kern_sock);
    if (kern != 1) {
        return 0;
    }
    if (cookie) {
        *cookie = (__u64)BPF_CORE_READ(sk, __sk_common.skc_cookie.counter);
    }
    if (uid) {
        *uid = BPF_CORE_READ(sk, sk_uid.val);
    }
    if (protocol) {
        *protocol = BPF_CORE_READ(sk, sk_protocol);
    }
    return 1;
}

/**
 * @brief 按 cookie 优先、指针兜底查找套接字表项并做多字段复核。
 * @param[in] sk_ptr 套接字指针，仅作局部查找键。
 * @param[in] cookie skc_cookie；0 表示按指针查找。
 * @param[in] uid sk_uid。
 * @param[in] protocol sk_protocol。
 * @param[out] out 命中的表项副本。
 * @param[out] match_type 命中依据。
 * @return 命中且复核通过为 true。
 */
static __always_inline int hng_net_lookup_sock(__u64 sk_ptr, __u64 cookie,
                                               __u32 uid, __u32 protocol,
                                               struct hng_net_sock_value *out,
                                               __u8 *match_type)
{
    __u64 key                        = cookie != 0 ? cookie : sk_ptr;
    struct hng_net_sock_value *entry = bpf_map_lookup_elem(&hng_net_sock, &key);
    if (entry) {
        int key_ok = cookie != 0 ? entry->cookie == cookie : entry->cookie == 0;
        if (entry->sk == sk_ptr && key_ok && entry->sk_uid == uid &&
            entry->protocol == protocol) {
            if (out) {
                *out = *entry;
            }
            if (match_type) {
                *match_type =
                    cookie != 0 ? CORR_MATCH_OBJECT : CORR_MATCH_GENERATION;
            }
            return 1;
        }
        hng_net_count(HNG_NET_CNT_CORR_MISMATCH);
    }

    if (cookie != 0) {
        key   = sk_ptr;
        entry = bpf_map_lookup_elem(&hng_net_sock, &key);
        if (entry && entry->sk == sk_ptr && entry->cookie == 0 &&
            entry->sk_uid == uid && entry->protocol == protocol) {
            if (out) {
                *out = *entry;
            }
            if (match_type) {
                *match_type = CORR_MATCH_GENERATION;
            }
            return 1;
        }
    }
    return 0;
}

/**
 * @brief 插入套接字表项；同键视为旧生命周期已结束。
 * @return 0 成功；负数失败。
 * @note 插入使用 BPF_NOEXIST，冲突时删除陈旧项后重试一次；代次自增。
 */
static __always_inline int hng_net_insert_sock(
    __u64 key, const struct hng_net_sock_value *value)
{
    long result = bpf_map_update_elem(&hng_net_sock, &key, value, BPF_NOEXIST);
    if (result == 0) {
        return 0;
    }
    if (result != -HNG_NET_EEXIST) {
        hng_net_count(HNG_NET_CNT_CORR_LOST);
        return (int)result;
    }

    struct hng_net_sock_value replacement = *value;
    struct hng_net_sock_value *old = bpf_map_lookup_elem(&hng_net_sock, &key);
    if (old) {
        replacement.generation = old->generation + 1;
    }
    bpf_map_delete_elem(&hng_net_sock, &key);
    hng_net_count(HNG_NET_CNT_CORR_STALE);
    result = bpf_map_update_elem(&hng_net_sock, &key, &replacement, BPF_NOEXIST);
    if (result != 0) {
        hng_net_count(HNG_NET_CNT_CORR_COLLISION);
        return (int)result;
    }
    return 0;
}

/**
 * @brief 提交一条 SOCKET_CREATE 事件。
 */
static __always_inline void hng_net_emit_socket_create(
    struct task_struct *task, const struct hng_net_sock_value *entry,
    __u8 match_type, __u32 family, __u32 type, __u32 protocol)
{
    struct net_event *event = hng_net_reserve_socket_create();
    if (!event) {
        return;
    }
    hng_net_init_head(&event->hdr, task, NET_SOCKET_CREATE);
    hng_net_corr_from_sock(
        &event->hdr.corr, entry,
        entry && entry->corr.id == 0 ? CORR_MATCH_ORPHAN : match_type);
    event->socket_create_event.creator_start_time =
        entry ? entry->corr.initiator_start_time : 0;
    event->socket_create_event.sk_uid   = entry ? entry->sk_uid : 0;
    event->socket_create_event.fd       = -1;
    event->socket_create_event.family   = family;
    event->socket_create_event.type     = type;
    event->socket_create_event.protocol = protocol;
    event->socket_create_event.flags    = entry ? entry->flags : 0;
    hng_net_submit(event);
    hng_net_count(HNG_NET_CNT_SOCK_CREATED);
}

/**
 * @brief 提交一条 KERNEL_SEND 事件（发送或状态跃迁）。
 * @param[in] state 写入载荷的状态。
 * @param[in] count 发送字节数；状态跃迁为 0。
 * @param[in] ctx 非空时用 tracepoint 的 family/protocol/端口与地址覆盖五元组。
 */
static __always_inline void hng_net_emit_send(
    struct task_struct *task, struct sock *sk, __u64 cookie, __u32 uid,
    __u32 protocol, __u64 count, __u32 state,
    const struct trace_event_raw_inet_sock_set_state *ctx)
{
    struct hng_net_sock_value entry;
    __u8 match_type = CORR_MATCH_ORPHAN;
    int hit = hng_net_lookup_sock((__u64)sk, cookie, uid, protocol, &entry,
                                  &match_type);
    if (!hit) {
        hng_net_count(HNG_NET_CNT_CORR_ORPHAN);
    }

    struct net_event *event = hng_net_reserve_kernel_send();
    if (!event) {
        return;
    }
    hng_net_init_head(&event->hdr, task, NET_KERNEL_SEND);
    hng_net_corr_from_sock(
        &event->hdr.corr, hit ? &entry : NULL,
        hit && entry.corr.id != 0 ? match_type : CORR_MATCH_ORPHAN);
    hng_net_fill_sock_tuple(&event->kernel_send_event, sk, state);
    event->kernel_send_event.count = count;

    if (ctx) {
        __u16 family                      = (__u16)BPF_CORE_READ(ctx, family);
        event->kernel_send_event.family   = family;
        event->kernel_send_event.protocol = (__u32)BPF_CORE_READ(ctx, protocol);
        event->kernel_send_event.sport    = (__u32)BPF_CORE_READ(ctx, sport);
        event->kernel_send_event.dport    = (__u32)BPF_CORE_READ(ctx, dport);
        hng_net_fill_trace_addr(&event->kernel_send_event, ctx, family);
    }
    if (!event->kernel_send_event.addr_known) {
        hng_net_count(HNG_NET_CNT_ADDR_UNKNOWN);
    }
    hng_net_submit(event);
    hng_net_count(HNG_NET_CNT_SEND_OBSERVED);
}

/**
 * @brief 提交一条 CTRL_CHANGE 事件；控制面不参与 socket 链。
 */
static __always_inline void hng_net_emit_ctrl(
    struct task_struct *task, const struct net_ctrl_change_event *payload)
{
    if (!payload) {
        return;
    }
    struct net_event *event = hng_net_reserve_ctrl_change();
    if (!event) {
        return;
    }
    hng_net_init_head(&event->hdr, task, NET_CTRL_CHANGE);
    event->ctrl_change_event = *payload;
    hng_net_submit(event);
    hng_net_count(HNG_NET_CNT_CTRL_OBSERVED);
}

/**
 * @brief 从当前进程的 fd 表取套接字，并校验文件类型。
 * @return 目标 struct sock；fd 越界、非套接字或读取失败返回 NULL。
 * @note 只读当前任务的 fd 表，不跟随其他进程；fd 表可能在 RCU 下被替换，
 *       读取失败即放弃本次事件。
 */
static __always_inline struct sock *hng_net_sock_from_fd(__u32 fd)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task) {
        return NULL;
    }
    struct files_struct *files = BPF_CORE_READ(task, files);
    if (!files) {
        return NULL;
    }
    struct fdtable *fdt = BPF_CORE_READ(files, fdt);
    if (!fdt) {
        return NULL;
    }
    if (fd >= BPF_CORE_READ(fdt, max_fds)) {
        return NULL;
    }
    struct file **fd_array = BPF_CORE_READ(fdt, fd);
    if (!fd_array) {
        return NULL;
    }
    struct file *file = NULL;
    if (bpf_probe_read_kernel(&file, sizeof(file), &fd_array[fd]) != 0 || !file) {
        return NULL;
    }
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode || (BPF_CORE_READ(inode, i_mode) & S_IFMT) != S_IFSOCK) {
        return NULL;
    }
    struct socket *socket = BPF_CORE_READ(file, private_data);
    if (!socket) {
        return NULL;
    }
    return BPF_CORE_READ(socket, sk);
}

/**
 * @brief 从 netlink 用户消息构造 CTRL_CHANGE 载荷。
 * @param[in] ctx sys_enter_sendmsg tracepoint 上下文。
 * @param[out] out 目标载荷。
 * @return 命中 AF_NETLINK + NETLINK_NETFILTER 且至少读到一条 nlmsghdr 为 true。
 * @note 只读用户态缓冲区；fd 走查失败或用户读取失败时不产出事件。
 */
static __always_inline int hng_net_ctrl_from_netlink(
    struct trace_event_raw_sys_enter *ctx, struct net_ctrl_change_event *out)
{
    if (!ctx || !out) {
        return 0;
    }
    __u32 fd         = (__u32)ctx->args[0];
    const void *umsg = (const void *)ctx->args[1];
    if (!umsg) {
        return 0;
    }

    struct hng_user_msghdr msg;
    __builtin_memset(&msg, 0, sizeof(msg));
    if (bpf_probe_read_user(&msg, sizeof(msg), umsg) != 0) {
        hng_net_count(HNG_NET_CNT_CTRL_USER_READ_FAILED);
        return 0;
    }
    struct sock *sk = hng_net_sock_from_fd(fd);
    if (!sk) {
        hng_net_count(HNG_NET_CNT_CTRL_FD_WALK_FAILED);
        return 0;
    }
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != AF_NETLINK ||
        BPF_CORE_READ(sk, sk_protocol) != NETLINK_NETFILTER) {
        return 0;
    }
    if (!msg.msg_iov || msg.msg_iovlen == 0) {
        hng_net_count(HNG_NET_CNT_CTRL_USER_READ_FAILED);
        return 0;
    }

    struct iovec iov;
    __builtin_memset(&iov, 0, sizeof(iov));
    if (bpf_probe_read_user(&iov, sizeof(iov), msg.msg_iov) != 0 ||
        !iov.iov_base || iov.iov_len < sizeof(struct nlmsghdr)) {
        hng_net_count(HNG_NET_CNT_CTRL_USER_READ_FAILED);
        return 0;
    }

    struct nlmsghdr first;
    __builtin_memset(&first, 0, sizeof(first));
    struct nlmsghdr chosen;
    __builtin_memset(&chosen, 0, sizeof(chosen));
    struct hng_nfgenmsg nfgen;
    __builtin_memset(&nfgen, 0, sizeof(nfgen));
    __u32 message_count = 0;
    __u32 offset        = 0;
    __u32 nft_found     = 0;
    __u64 hash          = 0;

#pragma unroll
    for (int i = 0; i < HNG_NET_NLMSG_SCAN_MAX; ++i) {
        if ((__u64)offset + sizeof(struct nlmsghdr) > iov.iov_len) {
            break;
        }
        struct nlmsghdr nlh;
        __builtin_memset(&nlh, 0, sizeof(nlh));
        if (bpf_probe_read_user(&nlh, sizeof(nlh),
                                (const char *)iov.iov_base + offset) != 0) {
            break;
        }
        if (nlh.nlmsg_len < sizeof(struct nlmsghdr)) {
            break;
        }
        if (message_count == 0) {
            first = nlh;
            if ((__u64)offset + sizeof(struct nlmsghdr) + sizeof(nfgen) <=
                iov.iov_len) {
                bpf_probe_read_user(&nfgen, sizeof(nfgen),
                                    (const char *)iov.iov_base + offset +
                                        sizeof(struct nlmsghdr));
            }
        }
        __u32 subsys = (__u32)(nlh.nlmsg_type >> 8);
        if (subsys == NFNL_SUBSYS_NFTABLES) {
            __u32 type = (__u32)(nlh.nlmsg_type & 0xff);
            if (!nft_found || type == NFT_MSG_NEWRULE ||
                type == NFT_MSG_DELRULE || type == NFT_MSG_NEWTABLE ||
                type == NFT_MSG_NEWCHAIN || type == NFT_MSG_NEWSET ||
                type == NFT_MSG_DELSET) {
                chosen    = nlh;
                nft_found = 1;
            }
        }
        hash ^= hng_mix64(((__u64)nlh.nlmsg_len << 32) | nlh.nlmsg_type);
        hash ^= hng_mix64(((__u64)nlh.nlmsg_seq << 32) | nlh.nlmsg_pid);
        ++message_count;
        offset += (__u32)NLMSG_ALIGN(nlh.nlmsg_len);
        if (offset == 0 || (__u64)offset > iov.iov_len) {
            break;
        }
    }

    if (message_count == 0) {
        hng_net_count(HNG_NET_CNT_CTRL_USER_READ_FAILED);
        return 0;
    }

    const struct nlmsghdr *pick = nft_found ? &chosen : &first;
    __u8 prefix[HNG_NET_CTRL_PREFIX_LEN];
    __builtin_memset(prefix, 0, sizeof(prefix));
    if (iov.iov_len >= sizeof(struct nlmsghdr) + sizeof(prefix) &&
        pick->nlmsg_len >= sizeof(struct nlmsghdr) + sizeof(prefix)) {
        if (bpf_probe_read_user(
                prefix, sizeof(prefix),
                (const char *)iov.iov_base + sizeof(struct nlmsghdr)) == 0) {
#pragma unroll
            for (int i = 0; i < HNG_NET_CTRL_PREFIX_LEN / 8; ++i) {
                __u64 word = 0;
                __builtin_memcpy(&word, prefix + i * 8, sizeof(word));
                hash ^= hng_mix64(word + (__u64)i);
            }
        }
    }

    out->payload_hash  = hash;
    out->source        = HNG_NET_CTRL_SRC_NETLINK;
    out->socket_family = family;
    out->socket_type   = BPF_CORE_READ(sk, sk_type);
    out->protocol      = BPF_CORE_READ(sk, sk_protocol);
    out->nlmsg_type    = pick->nlmsg_type;
    out->nlmsg_flags   = pick->nlmsg_flags;
    out->nlmsg_len     = pick->nlmsg_len;
    out->nlmsg_seq     = pick->nlmsg_seq;
    out->nlmsg_pid     = pick->nlmsg_pid;
    out->nlmsg_count   = message_count;
    out->nfgen_family  = nfgen.nfgen_family;
    out->nfgen_version = nfgen.version;
    out->nfnl_subsys   = (__u32)(pick->nlmsg_type >> 8);
    out->fd            = fd;
    out->payload_len =
        iov.iov_len > 0xffffffffULL ? 0xffffffffU : (__u32)iov.iov_len;
    out->flags    = nft_found ? HNG_NET_CTRL_F_NFTABLES : 0;
    out->sk_uid   = BPF_CORE_READ(sk, sk_uid.val);
    out->sk_state = BPF_CORE_READ(sk, __sk_common.skc_state);
    out->sport    = BPF_CORE_READ(sk, __sk_common.skc_num);
    out->dport    = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    return 1;
}

/**
 * @brief sock_create_kern 入口：记录入参与 struct socket **res。
 */
SEC("kprobe/sock_create_kern")
int trace_net_sock_create_enter(struct pt_regs *ctx)
{
    if (!hng_should_collect()) {
        hng_net_count(HNG_NET_CNT_GATE_SKIPPED);
        return 0;
    }
    if (!ctx) {
        return 0;
    }
    struct socket **res = (struct socket **)PT_REGS_PARM5(ctx);
    if (!res) {
        return 0;
    }

    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task) {
        return 0;
    }
    __u32 key = BPF_CORE_READ(task, pid);
    if (key == 0) {
        key = (__u32)bpf_get_current_pid_tgid();
    }

    struct hng_net_create_value value;
    __builtin_memset(&value, 0, sizeof(value));
    value.res      = (__u64)res;
    value.start_ts = bpf_ktime_get_ns();
    value.family   = (__u32)PT_REGS_PARM2(ctx);
    value.type     = (__u32)PT_REGS_PARM3(ctx);
    value.protocol = (__u32)PT_REGS_PARM4(ctx);
    if (bpf_map_update_elem(&hng_net_create, &key, &value, BPF_ANY) != 0) {
        hng_net_count(HNG_NET_CNT_CORR_LOST);
    }
    return 0;
}

/**
 * @brief sock_create_kern 返回：读取 *res->sk，建立关联表项并提交事件。
 */
SEC("kretprobe/sock_create_kern")
int trace_net_sock_create_exit(struct pt_regs *ctx)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task) {
        return 0;
    }
    __u32 key = BPF_CORE_READ(task, pid);
    if (key == 0) {
        key = (__u32)bpf_get_current_pid_tgid();
    }
    struct hng_net_create_value *pending =
        bpf_map_lookup_elem(&hng_net_create, &key);
    if (!pending) {
        return 0;
    }
    struct hng_net_create_value value = *pending;
    bpf_map_delete_elem(&hng_net_create, &key);

    if (PT_REGS_RC(ctx) != 0 || value.res == 0) {
        hng_net_count(HNG_NET_CNT_STATE_REJECT);
        return 0;
    }

    struct socket *socket = NULL;
    if (bpf_probe_read_kernel(&socket, sizeof(socket), (const void *)value.res) !=
            0 ||
        !socket) {
        hng_net_count(HNG_NET_CNT_STATE_REJECT);
        return 0;
    }
    struct sock *sk = BPF_CORE_READ(socket, sk);
    if (!sk) {
        hng_net_count(HNG_NET_CNT_STATE_REJECT);
        return 0;
    }

    __u64 cookie   = 0;
    __u32 uid      = 0;
    __u32 protocol = 0;
    if (!hng_net_sock_gate(sk, &cookie, &uid, &protocol)) {
        hng_net_count(HNG_NET_CNT_GATE_SKIPPED);
        return 0;
    }

    __u64 now = bpf_ktime_get_ns();
    __u64 id  = cookie != 0 ? cookie : hng_corr_alloc(CORR_KIND_SOCKET);
    if (id == 0) {
        hng_net_count(HNG_NET_CNT_ALLOC_FAILED);
    }

    struct hng_net_sock_value entry;
    __builtin_memset(&entry, 0, sizeof(entry));
    hng_corr_entry_init(&entry.corr, id, now, CORR_S_CREATED,
                        cookie != 0 ? CORR_MATCH_OBJECT : CORR_MATCH_GENERATION);
    entry.sk       = (__u64)sk;
    entry.born_ns  = now;
    entry.cookie   = cookie;
    entry.sk_uid   = uid;
    entry.family   = value.family;
    entry.protocol = protocol;
    entry.flags    = HNG_NET_F_KERN_SOCK;
    if (cookie != 0) {
        entry.flags |= HNG_NET_F_SKC_COOKIE;
    }
    entry.generation = 1;

    __u64 map_key    = cookie != 0 ? cookie : (__u64)sk;
    if (hng_net_insert_sock(map_key, &entry) != 0) {
        hng_net_count(HNG_NET_CNT_CORR_LOST);
    }
    hng_net_emit_socket_create(
        task, &entry, cookie != 0 ? CORR_MATCH_OBJECT : CORR_MATCH_GENERATION,
        value.family, value.type, value.protocol);
    return 0;
}

/**
 * @brief 内核发送：只处理 sk_kern_sock 为 1 的套接字。
 */
SEC("kprobe/sock_sendmsg")
int trace_net_sock_sendmsg(struct pt_regs *ctx)
{
    if (!ctx) {
        return 0;
    }
    struct socket *socket = (struct socket *)PT_REGS_PARM1(ctx);
    struct msghdr *msg    = (struct msghdr *)PT_REGS_PARM2(ctx);
    if (!socket) {
        return 0;
    }
    struct sock *sk = BPF_CORE_READ(socket, sk);
    __u64 cookie    = 0;
    __u32 uid       = 0;
    __u32 protocol  = 0;
    if (!hng_net_sock_gate(sk, &cookie, &uid, &protocol)) {
        hng_net_count(HNG_NET_CNT_GATE_SKIPPED);
        return 0;
    }

    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    __u64 count              = 0;
    if (msg) {
        count = (__u64)BPF_CORE_READ(msg, msg_iter.count);
    }
    __u32 state = BPF_CORE_READ(sk, __sk_common.skc_state);
    hng_net_emit_send(task, sk, cookie, uid, protocol, count, state, NULL);
    return 0;
}

/**
 * @brief 连接状态跃迁：作为 KERNEL_SEND 载荷提交，count 恒为 0。
 */
SEC("tracepoint/sock/inet_sock_set_state")
int trace_net_sock_set_state(struct trace_event_raw_inet_sock_set_state *ctx)
{
    if (!ctx) {
        return 0;
    }
    struct sock *sk = (struct sock *)BPF_CORE_READ(ctx, skaddr);
    __u64 cookie    = 0;
    __u32 uid       = 0;
    __u32 protocol  = 0;
    if (!hng_net_sock_gate(sk, &cookie, &uid, &protocol)) {
        hng_net_count(HNG_NET_CNT_GATE_SKIPPED);
        return 0;
    }
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    __u32 state              = (__u32)BPF_CORE_READ(ctx, newstate);
    hng_net_emit_send(task, sk, cookie, uid, protocol, 0, state, ctx);
    return 0;
}

/**
 * @brief legacy iptables 的 setsockopt 路径：只认 SOL_IP/SOL_IPV6 的
 *        SO_SET_REPLACE。
 */
SEC("tracepoint/syscalls/sys_enter_setsockopt")
int trace_net_ctrl_setsockopt(struct trace_event_raw_sys_enter *ctx)
{
    if (!ctx) {
        return 0;
    }
    if (!hng_should_collect()) {
        hng_net_count(HNG_NET_CNT_GATE_SKIPPED);
        return 0;
    }
    __u32 fd      = (__u32)ctx->args[0];
    __u32 level   = (__u32)ctx->args[1];
    __u32 optname = (__u32)ctx->args[2];
    __u32 optlen  = (__u32)ctx->args[4];
    if (optname != IPT_SO_SET_REPLACE || (level != SOL_IP && level != SOL_IPV6)) {
        return 0;
    }

    struct net_ctrl_change_event payload;
    __builtin_memset(&payload, 0, sizeof(payload));
    payload.source        = HNG_NET_CTRL_SRC_SETSOCKOPT;
    payload.socket_family = level == SOL_IP ? AF_INET : AF_INET6;
    payload.protocol      = level;
    payload.level         = level;
    payload.optname       = optname;
    payload.optlen        = optlen;
    payload.nlmsg_count   = 1;
    payload.flags         = HNG_NET_CTRL_F_LEGACY_IPTABLE;

    struct sock *sk       = hng_net_sock_from_fd(fd);
    if (sk) {
        payload.socket_type = BPF_CORE_READ(sk, sk_type);
        payload.sk_uid      = BPF_CORE_READ(sk, sk_uid.val);
        payload.sk_state    = BPF_CORE_READ(sk, __sk_common.skc_state);
        payload.sport       = BPF_CORE_READ(sk, __sk_common.skc_num);
        payload.dport       = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    }

    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    hng_net_emit_ctrl(task, &payload);
    return 0;
}

/**
 * @brief netfilter netlink 的 sendmsg 路径：fd → socket/sk → 用户 nlmsghdr。
 */
SEC("tracepoint/syscalls/sys_enter_sendmsg")
int trace_net_ctrl_sendmsg(struct trace_event_raw_sys_enter *ctx)
{
    if (!ctx) {
        return 0;
    }
    if (!hng_should_collect()) {
        hng_net_count(HNG_NET_CNT_GATE_SKIPPED);
        return 0;
    }
    struct net_ctrl_change_event payload;
    __builtin_memset(&payload, 0, sizeof(payload));
    if (!hng_net_ctrl_from_netlink(ctx, &payload)) {
        return 0;
    }
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    hng_net_emit_ctrl(task, &payload);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
