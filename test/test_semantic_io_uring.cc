/**
 * @file test_semantic_io_uring.cc
 * @brief io_uring 语义转换的字段、关联透传与 UTF-8 收敛测试。
 */
#include "agent/semantic/src/semantic.hpp"
#include "kernel/include/io_uring_event.h"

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

void fill_head(struct io_uring_event& raw, uint32_t subtype)
{
    raw.hdr.head.ts_ns                = 9912345678901ULL;
    raw.hdr.head.type                 = HNG_EVENT_IO_URING;
    raw.hdr.head.pid                  = 3311;
    raw.hdr.head.pid_start_time       = 1730000000123456789ULL;
    raw.hdr.head.tid                  = 3312;
    raw.hdr.head.ppid                 = 2;
    raw.hdr.head.ppid_start_time      = 1730000000000000001ULL;
    raw.hdr.head.uid                  = 1000;
    raw.hdr.head.euid                 = 1000;
    raw.hdr.head.mnt_ns               = 4026531840U;
    raw.hdr.head.task_kind            = TASK_IO_WORKER;
    raw.hdr.head.ret                  = 0;
    raw.hdr.subtype                   = subtype;
    raw.hdr.ring_token                = 0x12345678U;
    raw.hdr.corr.id                   = 0x1f3a9c07e4b2ULL;
    raw.hdr.corr.initiator_pid        = 1234;
    raw.hdr.corr.kind                 = CORR_KIND_IO_URING_REQ;
    raw.hdr.corr.match_type           = CORR_MATCH_PTR;
    raw.hdr.corr.initiator_start_time = 1730000000987654321ULL;
}

void verify_ring_create()
{
    struct io_uring_event raw{};
    fill_head(raw, IO_URING_RING_CREATE);
    std::memcpy(raw.hdr.head.comm, "iou-wrk-1234", 12);
    raw.ring_create_event.ring_fd        = 7;
    raw.ring_create_event.sq_entries     = 128;
    raw.ring_create_event.cq_entries     = 256;
    raw.ring_create_event.flags          = 2;
    raw.ring_create_event.sq_thread_idle = 1000;
    raw.ring_create_event.sq_thread_pid  = 4321;
    raw.ring_create_event.submitter_pid  = 1234;

    hng::io_uring_semantic_data out;
    Semantic_io_uring tool;
    tool.transform_one(raw, out);

    REQUIRE(out.head.type == hng::EventType::IO_URING_EVENT);
    REQUIRE(out.head.subtype == hng::Subtype::RING_CREATE);
    REQUIRE(out.head.tid == 3312);
    REQUIRE(out.head.task_kind == hng::TaskKind::IO_WORKER);
    REQUIRE(out.head.comm == "iou-wrk-1234");
    REQUIRE(out.head.corr.id == 0x1f3a9c07e4b2ULL);
    REQUIRE(out.head.corr.kind == hng::CorrKind::IO_URING_REQ);
    REQUIRE(out.head.corr.matchType == hng::CorrMatchType::PTR);
    REQUIRE(out.head.corr.initiator.pid == 1234);

    const auto* data =
        std::get_if<hng::io_uring_ring_create_semantic_data>(&out.data);
    REQUIRE(data != nullptr);
    REQUIRE(data->ring_fd() == 7);
    REQUIRE(data->sq_entries() == 128);
    REQUIRE(data->cq_entries() == 256);
    REQUIRE(data->flags() == 2);
    REQUIRE(data->sq_thread_idle() == 1000);
    REQUIRE(data->sq_thread_pid() == 4321);
    REQUIRE(data->submitter_pid() == 1234);
}

void verify_register()
{
    struct io_uring_event raw{};
    fill_head(raw, IO_URING_REGISTER);
    raw.register_event.opcode      = 9;
    raw.register_event.nr_files    = 3;
    raw.register_event.nr_bufs     = 4;
    raw.register_event.watch_flags = 2;
    raw.register_event.ret         = -22;

    hng::io_uring_semantic_data out;
    Semantic_io_uring tool;
    tool.transform_one(raw, out);
    const auto* data =
        std::get_if<hng::io_uring_register_semantic_data>(&out.data);
    REQUIRE(data != nullptr);
    REQUIRE(out.head.subtype == hng::Subtype::REGISTER);
    REQUIRE(data->opcode() == 9);
    REQUIRE(data->nr_files() == 3);
    REQUIRE(data->nr_bufs() == 4);
    REQUIRE(data->watch_flags() == 2);
    REQUIRE(data->ret() == -22);
}

void verify_submit()
{
    struct io_uring_event raw{};
    fill_head(raw, IO_URING_SUBMIT);
    raw.submit_event.user_data     = 0xdeadbeefULL;
    raw.submit_event.req_flags     = 0x10;
    raw.submit_event.req_token     = 0x1234;
    raw.submit_event.opcode        = 22;
    raw.submit_event.ring_flags    = 2;
    raw.submit_event.submitter_pid = 1234;
    raw.submit_event.sq_thread     = 1;

    hng::io_uring_semantic_data out;
    Semantic_io_uring tool;
    tool.transform_one(raw, out);
    const auto* data = std::get_if<hng::io_uring_submit_semantic_data>(&out.data);
    REQUIRE(data != nullptr);
    REQUIRE(out.head.subtype == hng::Subtype::SUBMIT);
    REQUIRE(data->user_data() == 0xdeadbeefULL);
    REQUIRE(data->req_flags() == 0x10);
    REQUIRE(data->req_token() == 0x1234);
    REQUIRE(data->opcode() == 22);
    REQUIRE(data->ring_flags() == 2);
    REQUIRE(data->submitter_pid() == 1234);
    REQUIRE(data->sq_thread() == 1);
}

void verify_async_start()
{
    struct io_uring_event raw{};
    fill_head(raw, IO_URING_ASYNC_START);
    raw.async_start_event.req_token   = 0x1234;
    raw.async_start_event.issue_ts_ns = 999;
    raw.async_start_event.user_data   = 0x55;
    raw.async_start_event.opcode      = 1;
    raw.async_start_event.work_flags  = 4;
    raw.async_start_event.worker_tid  = 3312;
    raw.async_start_event.rw          = 1;

    hng::io_uring_semantic_data out;
    Semantic_io_uring tool;
    tool.transform_one(raw, out);
    const auto* data =
        std::get_if<hng::io_uring_async_start_semantic_data>(&out.data);
    REQUIRE(data != nullptr);
    REQUIRE(out.head.subtype == hng::Subtype::ASYNC_START);
    REQUIRE(data->req_token() == 0x1234);
    REQUIRE(data->issue_ts_ns() == 999);
    REQUIRE(data->user_data() == 0x55);
    REQUIRE(data->opcode() == 1);
    REQUIRE(data->work_flags() == 4);
    REQUIRE(data->worker_tid() == 3312);
    REQUIRE(data->rw() == 1);
}

void verify_complete()
{
    struct io_uring_event raw{};
    fill_head(raw, IO_URING_COMPLETE);
    raw.complete_event.req_token  = 0x1234;
    raw.complete_event.latency_ns = 5000;
    raw.complete_event.result     = -5;
    raw.complete_event.cflags     = 2;
    raw.complete_event.opcode     = 23;

    hng::io_uring_semantic_data out;
    Semantic_io_uring tool;
    tool.transform_one(raw, out);
    const auto* data =
        std::get_if<hng::io_uring_complete_semantic_data>(&out.data);
    REQUIRE(data != nullptr);
    REQUIRE(out.head.subtype == hng::Subtype::COMPLETE);
    REQUIRE(data->req_token() == 0x1234);
    REQUIRE(data->latency_ns() == 5000);
    REQUIRE(data->result() == -5);
    REQUIRE(data->cflags() == 2);
    REQUIRE(data->opcode() == 23);
}

void verify_invalid_wire_values()
{
    struct io_uring_event raw{};
    fill_head(raw, IO_URING_SUBMIT);
    raw.hdr.head.type = 99;
    raw.hdr.subtype   = 99;

    hng::io_uring_semantic_data out;
    Semantic_io_uring tool;
    tool.transform_one(raw, out);
    REQUIRE(out.head.type == hng::EventType::IO_URING_EVENT);
    REQUIRE(out.head.subtype == hng::Subtype::UNKNOWN);
    REQUIRE(std::holds_alternative<hng::io_uring_ring_create_semantic_data>(
        out.data));
}

}  // namespace

int main()
{
    try {
        verify_ring_create();
        verify_register();
        verify_submit();
        verify_async_start();
        verify_complete();
        verify_invalid_wire_values();
        std::printf("PASS: semantic io_uring, %d checks\n", checks);
        return 0;
    }
    catch (const std::exception& error) {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        return 1;
    }
}
