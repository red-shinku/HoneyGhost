/**
 * @file semantic_net.cc
 * @brief 网络事件语义化工具与语义线实现。
 * @details 按 hdr.subtype 把三种网络载荷转换为 proto 语义载荷；除 comm 的
 *          UTF-8 收敛外均为原始字段搬运。
 */
#include "agent/semantic/src/semantic.hpp"
#include "agent/util/include/log.hpp"
#include "agent/util/include/utf8_sanitize.hpp"

#include <utility>

namespace {

/// @brief 套接字创建载荷 → net_socket_create_data。
void socket_create_to_semantic(const struct net_event& raw,
                               hng::net_semantic_data& out)
{
    auto& d = out.data.emplace<hng::net_socket_create_semantic_data>();
    d.set_creator_start_time(raw.socket_create_event.creator_start_time);
    d.set_sk_uid(raw.socket_create_event.sk_uid);
    d.set_fd(raw.socket_create_event.fd);
    d.set_family(raw.socket_create_event.family);
    d.set_type(raw.socket_create_event.type);
    d.set_protocol(raw.socket_create_event.protocol);
    d.set_flags(raw.socket_create_event.flags);
}

/// @brief 发送/状态跃迁载荷 → net_kernel_send_data。
void kernel_send_to_semantic(const struct net_event& raw,
                             hng::net_semantic_data& out)
{
    auto& d = out.data.emplace<hng::net_kernel_send_semantic_data>();
    for (int i = 0; i < 4; ++i) {
        d.add_saddr(raw.kernel_send_event.saddr[i]);
        d.add_daddr(raw.kernel_send_event.daddr[i]);
    }
    d.set_count(raw.kernel_send_event.count);
    d.set_sport(raw.kernel_send_event.sport);
    d.set_dport(raw.kernel_send_event.dport);
    d.set_protocol(raw.kernel_send_event.protocol);
    d.set_state(raw.kernel_send_event.state);
    d.set_sk_uid(raw.kernel_send_event.sk_uid);
    d.set_family(raw.kernel_send_event.family);
    d.set_addr_known(raw.kernel_send_event.addr_known);
}

/// @brief 控制面载荷 → net_ctrl_change_data。
void ctrl_change_to_semantic(const struct net_event& raw,
                             hng::net_semantic_data& out)
{
    auto& d = out.data.emplace<hng::net_ctrl_change_semantic_data>();
    d.set_payload_hash(raw.ctrl_change_event.payload_hash);
    d.set_source(raw.ctrl_change_event.source);
    d.set_socket_family(raw.ctrl_change_event.socket_family);
    d.set_socket_type(raw.ctrl_change_event.socket_type);
    d.set_protocol(raw.ctrl_change_event.protocol);
    d.set_nlmsg_type(raw.ctrl_change_event.nlmsg_type);
    d.set_nlmsg_flags(raw.ctrl_change_event.nlmsg_flags);
    d.set_nlmsg_len(raw.ctrl_change_event.nlmsg_len);
    d.set_nlmsg_seq(raw.ctrl_change_event.nlmsg_seq);
    d.set_nlmsg_pid(raw.ctrl_change_event.nlmsg_pid);
    d.set_nlmsg_count(raw.ctrl_change_event.nlmsg_count);
    d.set_nfgen_family(raw.ctrl_change_event.nfgen_family);
    d.set_nfgen_version(raw.ctrl_change_event.nfgen_version);
    d.set_nfnl_subsys(raw.ctrl_change_event.nfnl_subsys);
    d.set_fd(raw.ctrl_change_event.fd);
    d.set_level(raw.ctrl_change_event.level);
    d.set_optname(raw.ctrl_change_event.optname);
    d.set_optlen(raw.ctrl_change_event.optlen);
    d.set_payload_len(raw.ctrl_change_event.payload_len);
    d.set_flags(raw.ctrl_change_event.flags);
    d.set_sk_uid(raw.ctrl_change_event.sk_uid);
    d.set_sk_state(raw.ctrl_change_event.sk_state);
    d.set_sport(raw.ctrl_change_event.sport);
    d.set_dport(raw.ctrl_change_event.dport);
}

}  // namespace

/**
 * @brief 原始网络事件 → 语义事件纯转换。
 * @details 输入事件头原样拷贝，comm 收敛为合法 UTF-8，关联块逐字段透传；
 *          载荷按 hdr.subtype 分派。
 */
void Semantic_net::transform_one(const struct net_event& raw,
                                 hng::net_semantic_data& out) const
{
    out.head.pid             = raw.hdr.head.pid;
    out.head.pid_start_time  = raw.hdr.head.pid_start_time;
    out.head.ppid            = raw.hdr.head.ppid;
    out.head.ppid_start_time = raw.hdr.head.ppid_start_time;

    out.head.uid             = raw.hdr.head.uid;
    out.head.euid            = raw.hdr.head.euid;
    out.head.mnt_ns          = raw.hdr.head.mnt_ns;
    out.head.ret             = raw.hdr.head.ret;
    out.head.comm =
        hng::sanitize_utf8(raw.hdr.head.comm, sizeof(raw.hdr.head.comm));

    out.head.ts_ns     = raw.hdr.head.ts_ns;
    out.head.tid       = raw.hdr.head.tid;
    out.head.task_kind = hng::ToTaskKind(raw.hdr.head.task_kind);
    out.head.type =
        hng::ToEventType(raw.hdr.head.type).value_or(hng::EventType::NET_EVENT);
    out.head.subtype =
        hng::ToSubtype(raw.hdr.subtype).value_or(hng::Subtype::UNKNOWN);

    out.head.corr.id            = raw.hdr.corr.id;
    out.head.corr.kind          = hng::ToCorrKind(raw.hdr.corr.kind);
    out.head.corr.matchType     = hng::ToCorrMatchType(raw.hdr.corr.match_type);
    out.head.corr.initiator.pid = raw.hdr.corr.initiator_pid;
    out.head.corr.initiator.pid_start_time = raw.hdr.corr.initiator_start_time;

    switch (raw.hdr.subtype) {
        case NET_SOCKET_CREATE:
            socket_create_to_semantic(raw, out);
            break;
        case NET_KERNEL_SEND:
            kernel_send_to_semantic(raw, out);
            break;
        case NET_CTRL_CHANGE:
            ctrl_change_to_semantic(raw, out);
            break;
        default:
            break;
    }
}

NetSemanticLine::NetSemanticLine(
    hng::EventChannelReader<struct net_event>* raw_net,
    hng::EventChannelWriter<hng::net_semantic_data>* out_net)
    : raw_net_(raw_net), out_net_(out_net)
{
    if ((raw_net_ == nullptr) != (out_net_ == nullptr)) {
        HNG_LOG_ERROR(
            "semantic net line misconfigured: raw and output channels must "
            "both be set");
    }
}

const char* NetSemanticLine::name() const noexcept { return "net"; }

int NetSemanticLine::epoll_fd() const noexcept
{
    if (raw_net_ == nullptr || out_net_ == nullptr) {
        return -1;
    }
    return raw_net_->fd();
}

std::size_t NetSemanticLine::drain(std::size_t budget)
{
    if (raw_net_ == nullptr || out_net_ == nullptr) {
        return 0;
    }
    std::size_t processed = 0;
    while (processed < budget) {
        struct net_event raw;
        if (!raw_net_->try_pop(raw)) {
            break;
        }
        hng::net_semantic_data out;
        net_tool_.transform_one(raw, out);
        out_net_->push(std::move(out));
        ++processed;
    }
    processed_.fetch_add(processed, std::memory_order_relaxed);
    return processed;
}

void NetSemanticLine::close_sink() noexcept
{
    if (out_net_ != nullptr) {
        out_net_->close();
    }
}

hng::SemanticLineStats NetSemanticLine::stats() const
{
    hng::SemanticLineStats snapshot;
    snapshot.line      = name();
    snapshot.processed = processed_.load(std::memory_order_relaxed);
    if (raw_net_ != nullptr) {
        snapshot.raw_dropped  = raw_net_->dropped();
        snapshot.raw_rejected = raw_net_->rejected();
    }
    if (out_net_ != nullptr) {
        snapshot.out_dropped  = out_net_->dropped();
        snapshot.out_rejected = out_net_->rejected();
    }
    return snapshot;
}

namespace hng {

std::unique_ptr<hng::SemanticLine> make_net_semantic_line(
    hng::EventChannelReader<::net_event>* raw_net,
    hng::EventChannelWriter<hng::net_semantic_data>* out_net)
{
    return std::make_unique<NetSemanticLine>(raw_net, out_net);
}

}  // namespace hng
