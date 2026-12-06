/**
 * @file test_semantic_net.cc
 * @brief 网络语义转换的字段、关联透传与 UTF-8 收敛测试。
 */
#include "agent/semantic/src/semantic.hpp"
#include "kernel/include/net_event.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>

namespace {

int checks = 0;
#define REQUIRE(expression)                                                   \
    do {                                                                      \
        ++checks;                                                             \
        if (!(expression))                                                    \
            throw std::runtime_error(std::string(#expression) + " at line " + \
                                     std::to_string(__LINE__));               \
    } while (false)

void fill_head(struct net_event& raw, uint32_t subtype)
{
    raw.hdr.head.ts_ns                = 9912345678901ULL;
    raw.hdr.head.type                 = HNG_EVENT_NET;
    raw.hdr.head.pid                  = 3311;
    raw.hdr.head.pid_start_time       = 1730000000123456789ULL;
    raw.hdr.head.tid                  = 3312;
    raw.hdr.head.ppid                 = 2;
    raw.hdr.head.ppid_start_time      = 1730000000000000001ULL;
    raw.hdr.head.uid                  = 1000;
    raw.hdr.head.euid                 = 1000;
    raw.hdr.head.mnt_ns               = 4026531840U;
    raw.hdr.head.task_kind            = TASK_KTHREAD;
    raw.hdr.head.ret                  = 0;
    raw.hdr.subtype                   = subtype;
    raw.hdr.corr.id                   = 0x1f3a9c07e4b2ULL;
    raw.hdr.corr.initiator_pid        = 1234;
    raw.hdr.corr.kind                 = CORR_KIND_SOCKET;
    raw.hdr.corr.match_type           = CORR_MATCH_OBJECT;
    raw.hdr.corr.initiator_start_time = 1730000000987654321ULL;
}

void verify_socket_create()
{
    struct net_event raw{};
    fill_head(raw, NET_SOCKET_CREATE);
    std::memcpy(raw.hdr.head.comm, "rpciod", 6);
    raw.socket_create_event.creator_start_time = 12345;
    raw.socket_create_event.sk_uid             = 0;
    raw.socket_create_event.fd                 = -1;
    raw.socket_create_event.family             = 2;
    raw.socket_create_event.type               = 1;
    raw.socket_create_event.protocol           = 6;
    raw.socket_create_event.flags = HNG_NET_F_KERN_SOCK | HNG_NET_F_SKC_COOKIE;

    hng::net_semantic_data out;
    Semantic_net tool;
    tool.transform_one(raw, out);

    REQUIRE(out.head.type == hng::EventType::NET_EVENT);
    REQUIRE(out.head.subtype == hng::Subtype::SOCK_CREATE);
    REQUIRE(out.head.tid == 3312);
    REQUIRE(out.head.task_kind == hng::TaskKind::KTHREAD);
    REQUIRE(out.head.comm == "rpciod");
    REQUIRE(out.head.corr.id == 0x1f3a9c07e4b2ULL);
    REQUIRE(out.head.corr.kind == hng::CorrKind::SOCKET);
    REQUIRE(out.head.corr.matchType == hng::CorrMatchType::OBJECT);
    REQUIRE(out.head.corr.initiator.pid == 1234);

    const auto* data =
        std::get_if<hng::net_socket_create_semantic_data>(&out.data);
    REQUIRE(data != nullptr);
    REQUIRE(data->creator_start_time() == 12345);
    REQUIRE(data->sk_uid() == 0);
    REQUIRE(data->fd() == -1);
    REQUIRE(data->family() == 2);
    REQUIRE(data->type() == 1);
    REQUIRE(data->protocol() == 6);
    REQUIRE(data->flags() == (HNG_NET_F_KERN_SOCK | HNG_NET_F_SKC_COOKIE));
}

void verify_kernel_send()
{
    struct net_event raw{};
    fill_head(raw, NET_KERNEL_SEND);
    raw.hdr.corr.match_type          = CORR_MATCH_GENERATION;
    raw.kernel_send_event.saddr[0]   = 0x0100007f;
    raw.kernel_send_event.daddr[0]   = 0x04030201;
    raw.kernel_send_event.count      = 4096;
    raw.kernel_send_event.sport      = 2049;
    raw.kernel_send_event.dport      = 1234;
    raw.kernel_send_event.protocol   = 6;
    raw.kernel_send_event.state      = 1;
    raw.kernel_send_event.sk_uid     = 0;
    raw.kernel_send_event.family     = 2;
    raw.kernel_send_event.addr_known = 1;

    hng::net_semantic_data out;
    Semantic_net tool;
    tool.transform_one(raw, out);
    const auto* data = std::get_if<hng::net_kernel_send_semantic_data>(&out.data);
    REQUIRE(data != nullptr);
    REQUIRE(out.head.subtype == hng::Subtype::SEND);
    REQUIRE(out.head.corr.matchType == hng::CorrMatchType::GENERATION);
    REQUIRE(data->saddr_size() == 4);
    REQUIRE(data->saddr(0) == 0x0100007f);
    REQUIRE(data->daddr(0) == 0x04030201);
    REQUIRE(data->count() == 4096);
    REQUIRE(data->sport() == 2049);
    REQUIRE(data->dport() == 1234);
    REQUIRE(data->protocol() == 6);
    REQUIRE(data->state() == 1);
    REQUIRE(data->family() == 2);
    REQUIRE(data->addr_known() == 1);
}

void verify_ctrl_change()
{
    struct net_event raw{};
    fill_head(raw, NET_CTRL_CHANGE);
    raw.hdr.corr.id                     = 0;
    raw.hdr.corr.kind                   = CORR_KIND_NONE;
    raw.hdr.corr.match_type             = CORR_MATCH_NONE;
    raw.hdr.corr.initiator_pid          = 0;
    raw.hdr.corr.initiator_start_time   = 0;
    raw.ctrl_change_event.payload_hash  = 0xdeadbeef;
    raw.ctrl_change_event.source        = HNG_NET_CTRL_SRC_NETLINK;
    raw.ctrl_change_event.socket_family = 16;
    raw.ctrl_change_event.protocol      = 12;
    raw.ctrl_change_event.nlmsg_type    = 0x0a06;
    raw.ctrl_change_event.nlmsg_count   = 3;
    raw.ctrl_change_event.nfgen_family  = 2;
    raw.ctrl_change_event.nfnl_subsys   = 10;
    raw.ctrl_change_event.fd            = 7;
    raw.ctrl_change_event.flags         = HNG_NET_CTRL_F_NFTABLES;

    hng::net_semantic_data out;
    Semantic_net tool;
    tool.transform_one(raw, out);
    const auto* data = std::get_if<hng::net_ctrl_change_semantic_data>(&out.data);
    REQUIRE(data != nullptr);
    REQUIRE(out.head.subtype == hng::Subtype::CONTROL);
    REQUIRE(out.head.corr.id == 0);
    REQUIRE(out.head.corr.kind == hng::CorrKind::NONE);
    REQUIRE(data->payload_hash() == 0xdeadbeef);
    REQUIRE(data->source() == HNG_NET_CTRL_SRC_NETLINK);
    REQUIRE(data->socket_family() == 16);
    REQUIRE(data->protocol() == 12);
    REQUIRE(data->nlmsg_type() == 0x0a06);
    REQUIRE(data->nlmsg_count() == 3);
    REQUIRE(data->nfgen_family() == 2);
    REQUIRE(data->nfnl_subsys() == 10);
    REQUIRE(data->fd() == 7);
    REQUIRE(data->flags() == HNG_NET_CTRL_F_NFTABLES);
}

void verify_invalid_wire_values()
{
    struct net_event raw{};
    fill_head(raw, NET_KERNEL_SEND);
    raw.hdr.head.type = 99;
    raw.hdr.subtype   = 99;

    hng::net_semantic_data out;
    Semantic_net tool;
    tool.transform_one(raw, out);
    REQUIRE(out.head.type == hng::EventType::NET_EVENT);
    REQUIRE(out.head.subtype == hng::Subtype::UNKNOWN);
    REQUIRE(
        std::holds_alternative<hng::net_socket_create_semantic_data>(out.data));
}

}  // namespace

int main()
{
    try {
        verify_socket_create();
        verify_kernel_send();
        verify_ctrl_change();
        verify_invalid_wire_values();
        std::printf("PASS: semantic net, %d checks\n", checks);
        return 0;
    }
    catch (const std::exception& error) {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        return 1;
    }
}
