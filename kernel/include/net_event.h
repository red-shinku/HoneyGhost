/**
 * @file net_event.h
 * @brief 网络（TYPE=HNG_EVENT_NET）的事件词汇表、事件头与载荷。
 * @details SUBTYPE 全局唯一，本 TYPE 独占 32 槽（128..159），区间由
 *          HNG_STATIC_ASSERT 守住。取值同时出现在 proto 的 Subtype 字段。
 *
 *          最终记录布局（偏移 112 起）：
 *          - SOCKET_CREATE：creator_start_time/sk_uid/fd/family/type/protocol/
 *            flags，共 32 B；sock_create_kern 不分配 fd，fd 恒为 -1；
 *          - KERNEL_SEND：saddr[4]/daddr[4]/count/sport/dport/protocol/state/
 *            sk_uid/family/addr_known/pad，共 64 B；sendmsg 与
 *            inet_sock_set_state 共用本载荷，状态跃迁的 count 为 0；
 *          - CTRL_CHANGE：payload_hash 与 24 个 u32 事实字段，共 104 B；
 *            netlink 与 setsockopt 两条控制面路径共用，corr 恒为空。
 *
 *          netlink 路径依赖当前任务的 fd 表走查与用户 nlmsghdr 读取；任一
 *          环节失败时不产出事件，不以指针或猜测字段填充。
 */

#ifndef NET_EVENT_H_
#define NET_EVENT_H_

#include "kernel/include/event_head.h"
#include "kernel/include/event_corr.h"

/**
 * @brief 网络事件的 SUBTYPE。
 * @details 取值与 proto/用户态枚举同值，只增不改；全局唯一。
 */
enum net_event_type {
    NET_SOCKET_CREATE = 128,  ///< 套接字创建
    NET_KERNEL_SEND   = 129,  ///< 内核侧发送或连接状态跃迁
    NET_CTRL_CHANGE   = 130,  ///< 网络控制参数变更
};

/**
 * @brief 网络事件头：公共事件头 + 关联块 + SUBTYPE。
 * @note 仅随网络事件下发；pad 为显式填充，恒 0。
 * @see struct event_head, struct event_corr
 */
struct net_event_head {
    struct event_head head;  ///< 公共 80 B 事件头
    struct event_corr corr;  ///< 关联块
    __u32 subtype;           ///< @see enum net_event_type
    __u32 pad;               ///< 显式填充，恒 0
};

HNG_STATIC_ASSERT(sizeof(struct net_event_head) == 112,
                  "net_event_head must stay 112 bytes");
HNG_STATIC_ASSERT(__builtin_offsetof(struct net_event_head, corr) == 80,
                  "net_event_head.corr must stay at offset 80");
HNG_STATIC_ASSERT(__builtin_offsetof(struct net_event_head, subtype) == 104,
                  "net_event_head.subtype must stay at offset 104");
HNG_STATIC_ASSERT(NET_SOCKET_CREATE >= 128 && NET_CTRL_CHANGE <= 159,
                  "net subtypes must stay in 128..159");

/// @brief 套接字关联表项长度（不含 map 元数据）；采集器与内核共用。
#define HNG_NET_SOCK_VALUE_SIZE 96
/// @brief sock_create_kern 暂存表项长度。
#define HNG_NET_CREATE_VALUE_SIZE 32

/**
 * @brief 网络事件的来源标志。
 * @note 位值与 proto 载荷的 flags 字段一致，只增不改。
 */
enum hng_net_flags {
    HNG_NET_F_KERN_SOCK  = 1,  ///< sk_kern_sock 为 1，内核创建的套接字
    HNG_NET_F_SKC_COOKIE = 2,  ///< corr.id 直接使用 skc_cookie
    HNG_NET_F_OWNER_PID  = 4,  ///< 命中了 file->f_owner 的 SIGIO 属主
};

/**
 * @brief 套接字创建事件载荷。
 * @details family/type/protocol 来自 sock_create_kern 的入参；sk_uid 与
 *          creator_start_time 来自返回时的套接字与创建线程。fd 只对用户态
 *          创建有意义，内核创建恒为 -1。
 */
struct net_socket_create_event {
    __u64 creator_start_time;  ///< 创建者组长启动时间（USER_HZ）
    __u32 sk_uid;              ///< sk->sk_uid
    __s32 fd;                  ///< 套接字 fd；内核创建为 -1
    __u32 family;              ///< 地址族
    __u32 type;                ///< SOCK_* 类型
    __u32 protocol;            ///< 协议号
    __u32 flags;               ///< @see enum hng_net_flags
};

HNG_STATIC_ASSERT(sizeof(struct net_socket_create_event) == 32,
                  "net_socket_create_event must stay 32 bytes");

/**
 * @brief 内核发送与连接状态跃迁事件载荷。
 * @details 地址是网络字节序，端口是主机字节序；IPv4 只用 saddr[0]/daddr[0]。
 *          addr_known 为 0 时四个地址字全部为 0。sendmsg 的 state 取
 *          skc_state，inet_sock_set_state 的 state 取 newstate。
 */
struct net_kernel_send_event {
    __u32 saddr[4];   ///< 源地址（网络字节序）
    __u32 daddr[4];   ///< 目的地址（网络字节序）
    __u64 count;      ///< 本次发送字节数；状态跃迁为 0
    __u32 sport;      ///< 源端口
    __u32 dport;      ///< 目的端口
    __u32 protocol;   ///< IPPROTO_*
    __u32 state;      ///< skc_state 或 inet_sock_set_state 的 newstate
    __u32 sk_uid;     ///< sk->sk_uid
    __u16 family;     ///< 地址族
    __u8 addr_known;  ///< 地址是否有效
    __u8 pad;         ///< 显式填充，恒 0
};

HNG_STATIC_ASSERT(sizeof(struct net_kernel_send_event) == 64,
                  "net_kernel_send_event must stay 64 bytes");

/**
 * @brief 控制面变更事件的来源。
 * @note 取值与 proto 载荷的 source 字段一致，只增不改。
 */
enum hng_net_ctrl_source {
    HNG_NET_CTRL_SRC_NETLINK    = 1,  ///< sendmsg 发出的 netfilter netlink 消息
    HNG_NET_CTRL_SRC_SETSOCKOPT = 2,  ///< setsockopt 的 legacy iptables 路径
};

/**
 * @brief 控制面变更事件的来源位。
 * @note 位值与 proto 载荷的 flags 字段一致，只增不改。
 */
enum hng_net_ctrl_flags {
    HNG_NET_CTRL_F_NFTABLES = 1,  ///< 命中 nf_tables 子系统
    HNG_NET_CTRL_F_LEGACY_IPTABLE =
        2,  ///< 命中 legacy iptables 的 SO_SET_REPLACE
};

/**
 * @brief 网络控制面变更事件载荷。
 * @details 两条路径共用本布局：netlink 路径填 nlmsg_* 与 nfgen_* 字段，
 *          setsockopt 路径填 level/optname/optlen 字段；未使用字段恒 0。
 *          payload_hash 是消息头、nfgenmsg 与可用载荷前缀的混合值，只作
 *          离线去重提示，不承担身份判据。
 */
struct net_ctrl_change_event {
    __u64 payload_hash;   ///< 消息内容的混合值；无法读取时为 0
    __u32 source;         ///< @see enum hng_net_ctrl_source
    __u32 socket_family;  ///< 套接字地址族（AF_NETLINK 或 AF_INET/AF_INET6）
    __u32 socket_type;    ///< 套接字类型
    __u32 protocol;       ///< netlink 协议号或 setsockopt 的 level
    __u32 nlmsg_type;     ///< 首个命中的 nfnetlink 消息类型；无则首条消息类型
    __u32 nlmsg_flags;    ///< 该条消息的 nlmsg_flags
    __u32 nlmsg_len;      ///< 该条消息的 nlmsg_len
    __u32 nlmsg_seq;      ///< 该条消息的 nlmsg_seq
    __u32 nlmsg_pid;      ///< 该条消息的 nlmsg_pid
    __u32 nlmsg_count;    ///< 本次用户缓冲区中扫描到的消息条数
    __u32 nfgen_family;   ///< nfgenmsg.nfgen_family
    __u32 nfgen_version;  ///< nfgenmsg.version
    __u32 nfnl_subsys;    ///< nlmsg_type 高字节解出的 nfnetlink 子系统号
    __u32 fd;             ///< sendmsg 的文件描述符；setsockopt 时为 0
    __u32 level;          ///< setsockopt 的 level
    __u32 optname;        ///< setsockopt 的 optname
    __u32 optlen;         ///< setsockopt 的 optlen
    __u32 payload_len;    ///< 用户 iovec 声明的字节数；未读取时为 0
    __u32 flags;          ///< @see enum hng_net_ctrl_flags
    __u32 sk_uid;         ///< 目标套接字的 sk_uid
    __u32 sk_state;       ///< 目标套接字的 skc_state
    __u32 sport;          ///< 目标套接字的源端口；AF_NETLINK 为 0
    __u32 dport;          ///< 目标套接字的目的端口；AF_NETLINK 为 0
    __u32 pad;            ///< 显式填充，恒 0
};

HNG_STATIC_ASSERT(sizeof(struct net_ctrl_change_event) == 104,
                  "net_ctrl_change_event must stay 104 bytes");

/**
 * @brief 网络事件的完整记录：定长头 + 三种载荷的联合体。
 * @details 记录长度 = sizeof(net_event_head) + 对应载荷，内核 reserve 与
 *          采集侧长度表同源；载荷恒在偏移 112。
 */
struct net_event {
    struct net_event_head hdr;  ///< 定长 112 B 事件头
    union {
        struct net_socket_create_event socket_create_event;  ///< SOCKET_CREATE
        struct net_kernel_send_event kernel_send_event;      ///< KERNEL_SEND
        struct net_ctrl_change_event ctrl_change_event;      ///< CTRL_CHANGE
    };
};

HNG_STATIC_ASSERT(sizeof(struct net_event) == 216,
                  "net_event must stay 216 bytes");
HNG_STATIC_ASSERT(__builtin_offsetof(struct net_event, socket_create_event) ==
                      112,
                  "net_event.socket_create_event must stay at offset 112");
HNG_STATIC_ASSERT(__builtin_offsetof(struct net_event, kernel_send_event) == 112,
                  "net_event.kernel_send_event must stay at offset 112");
HNG_STATIC_ASSERT(__builtin_offsetof(struct net_event, ctrl_change_event) == 112,
                  "net_event.ctrl_change_event must stay at offset 112");

#endif  // NET_EVENT_H_
