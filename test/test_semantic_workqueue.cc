/**
 * @file test_semantic_workqueue.cc
 * @brief workqueue 语义转换的字段、关联透传与 UTF-8 收敛测试。
 */
#include "agent/semantic/src/semantic.hpp"
#include "kernel/uapi/events/workqueue_event.h"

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

void fill_head(struct workqueue_event& raw, uint32_t subtype)
{
    raw.hdr.head.ts_ns           = 9912345678901ULL;
    raw.hdr.head.type            = HNG_EVENT_WORKQUEUE;
    raw.hdr.head.pid             = 3311;
    raw.hdr.head.pid_start_time  = 1730000000123456789ULL;
    raw.hdr.head.tid             = 3312;
    raw.hdr.head.ppid            = 2;
    raw.hdr.head.ppid_start_time = 1730000000000000001ULL;
    raw.hdr.head.uid             = 0;
    raw.hdr.head.euid            = 0;
    raw.hdr.head.mnt_ns          = 4026531840U;
    raw.hdr.head.task_kind       = TASK_KTHREAD;
    raw.hdr.head.ret             = 0;
    raw.hdr.subtype              = static_cast<workqueue_event_type>(subtype);
    raw.hdr.corr.id              = 0x1f3a9c07e4b2ULL;
    raw.hdr.corr.parent_id       = 0x515051505150ULL;
    raw.hdr.corr.initiator_pid   = 1234;
    raw.hdr.corr.kind            = CORR_KIND_WORK_ITEM;
    raw.hdr.corr.match_type      = CORR_MATCH_PTR;
    raw.hdr.corr.initiator_start_time = 1730000000987654321ULL;
}

void verify_enqueue()
{
    struct workqueue_event raw{};
    fill_head(raw, WORKQUEUE_ENQUEUE);
    std::memcpy(raw.hdr.head.comm, "kworker/0:1", 11);
    std::memcpy(raw.enqueue_event.wq_name, "xfs-buf/nvme0n1", 15);
    raw.enqueue_event.wq_name[15] = static_cast<char>(0xff);
    raw.enqueue_event.func_id     = 0x2b1c9d4e77a3ULL;
    raw.enqueue_event.req_cpu     = 3;
    raw.enqueue_event.cpu         = 4;
    raw.enqueue_event.flags       = HNG_WQ_F_FROM_TIMER | HNG_WQ_F_WQ_WATCHED;

    hng::workqueue_semantic_data out;
    Semantic_workqueue tool;
    tool.transform_one(raw, out);

    REQUIRE(out.head.type == hng::EventType::WORKQUEUE_EVENT);
    REQUIRE(out.head.subtype == hng::Subtype::ENQUEUE);
    REQUIRE(out.head.tid == 3312);
    REQUIRE(out.head.task_kind == hng::TaskKind::KTHREAD);
    REQUIRE(out.head.comm == "kworker/0:1");
    REQUIRE(out.head.corr.id == 0x1f3a9c07e4b2ULL);
    REQUIRE(out.head.corr.parentId == 0x515051505150ULL);
    REQUIRE(out.head.corr.kind == hng::CorrKind::WORK_ITEM);
    REQUIRE(out.head.corr.matchType == hng::CorrMatchType::PTR);
    REQUIRE(out.head.corr.initiator.pid == 1234);
    REQUIRE(out.head.corr.initiator.pid_start_time == 1730000000987654321ULL);

    const auto* data =
        std::get_if<hng::workqueue_enqueue_semantic_data>(&out.data);
    REQUIRE(data != nullptr);
    REQUIRE(data->wq_name() == "xfs-buf/nvme0n1?");
    REQUIRE(data->func() == "unknown");
    REQUIRE(data->req_cpu() == 3);
    REQUIRE(data->cpu() == 4);
    REQUIRE(data->flags() == (HNG_WQ_F_FROM_TIMER | HNG_WQ_F_WQ_WATCHED));
}

void verify_exec_start()
{
    struct workqueue_event raw{};
    fill_head(raw, WORKQUEUE_EXECUTE_START);
    std::memcpy(raw.execute_start_event.wq_name, "kblockd", 7);
    raw.execute_start_event.func_id = 0xabcdef;
    raw.execute_start_event.req_cpu = 1;
    raw.execute_start_event.cpu     = 7;
    raw.execute_start_event.flags   = HNG_WQ_F_CHAIN_TASK;

    hng::workqueue_semantic_data out;
    Semantic_workqueue tool;
    tool.transform_one(raw, out);

    const auto* data =
        std::get_if<hng::workqueue_exec_start_semantic_data>(&out.data);
    REQUIRE(data != nullptr);
    REQUIRE(out.head.subtype == hng::Subtype::EXEC_START);
    REQUIRE(data->wq_name() == "kblockd");
    REQUIRE(data->req_cpu() == 1);
    REQUIRE(data->cpu() == 7);
    REQUIRE(data->flags() == HNG_WQ_F_CHAIN_TASK);
    REQUIRE(data->func() == "unknown");
}

void verify_exec_end()
{
    struct workqueue_event raw{};
    fill_head(raw, WORKQUEUE_EXECUTE_END);
    raw.execute_end_event.func_id     = 0x123456;
    raw.execute_end_event.duration_ns = 9999;
    raw.execute_end_event.flags       = HNG_WQ_F_FUNC_WATCHED;

    hng::workqueue_semantic_data out;
    Semantic_workqueue tool;
    tool.transform_one(raw, out);

    const auto* data =
        std::get_if<hng::workqueue_exec_end_semantic_data>(&out.data);
    REQUIRE(data != nullptr);
    REQUIRE(out.head.subtype == hng::Subtype::EXEC_END);
    REQUIRE(data->duration_ns() == 9999);
    REQUIRE(data->flags() == HNG_WQ_F_FUNC_WATCHED);
    REQUIRE(data->func() == "unknown");
}

void verify_invalid_wire_values()
{
    struct workqueue_event raw{};
    fill_head(raw, WORKQUEUE_ENQUEUE);
    raw.hdr.head.type = 99;
    raw.hdr.subtype   = static_cast<workqueue_event_type>(127);

    hng::workqueue_semantic_data out;
    Semantic_workqueue tool;
    tool.transform_one(raw, out);

    REQUIRE(out.head.type == hng::EventType::WORKQUEUE_EVENT);
    REQUIRE(out.head.subtype == hng::Subtype::UNKNOWN);
    REQUIRE(
        std::holds_alternative<hng::workqueue_enqueue_semantic_data>(out.data));
}

}  // namespace

int main()
{
    try {
        verify_enqueue();
        verify_exec_start();
        verify_exec_end();
        verify_invalid_wire_values();
        std::printf("PASS: semantic workqueue, %d checks\n", checks);
        return 0;
    }
    catch (const std::exception& error) {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        return 1;
    }
}
