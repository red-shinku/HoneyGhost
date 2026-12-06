/**
 * @file test_semantic_umh.cc
 * @brief 用户态辅助程序语义转换的字段、关联透传与 UTF-8 收敛测试。
 */
#include "agent/semantic/src/semantic.hpp"
#include "kernel/include/umh_event.h"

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

void fill_head(struct umh_event& raw, uint32_t subtype)
{
    raw.hdr.head.ts_ns                = 8812345678901ULL;
    raw.hdr.head.type                 = HNG_EVENT_UMH;
    raw.hdr.head.pid                  = 2211;
    raw.hdr.head.pid_start_time       = 1730000000123456789ULL;
    raw.hdr.head.tid                  = 2211;
    raw.hdr.head.ppid                 = 2;
    raw.hdr.head.ppid_start_time      = 1730000000000000001ULL;
    raw.hdr.head.uid                  = 0;
    raw.hdr.head.euid                 = 0;
    raw.hdr.head.mnt_ns               = 4026531840U;
    raw.hdr.head.task_kind            = TASK_KTHREAD;
    raw.hdr.head.ret                  = 0;
    raw.hdr.subtype                   = subtype;
    raw.hdr.corr.id                   = 0xfe1d2c3b4a59ULL;
    raw.hdr.corr.initiator_pid        = 1234;
    raw.hdr.corr.kind                 = CORR_KIND_UMH;
    raw.hdr.corr.match_type           = CORR_MATCH_GENERATION;
    raw.hdr.corr.initiator_start_time = 1730000000987654321ULL;
}

void verify_request()
{
    struct umh_event raw{};
    fill_head(raw, UMH_REQUEST);
    std::memcpy(raw.hdr.head.comm, "kworker/u8:1", 12);
    raw.request_event.wait_mode = HNG_UMH_WAIT_PROC;
    raw.request_event.flags     = HNG_UMH_F_WAIT_PROC | HNG_UMH_F_ARGV_TRUNCATED;
    raw.request_event.path_hash = 0xa1b2c3d4e5f6ULL;
    std::memcpy(raw.request_event.argv0, "modprobe", 9);
    std::memcpy(raw.request_event.argv1, "nf_conntrack", 13);

    hng::umh_semantic_data out;
    Semantic_umh tool;
    tool.transform_one(raw, out);

    REQUIRE(out.head.type == hng::EventType::UMH_EVENT);
    REQUIRE(out.head.subtype == hng::Subtype::REQUEST);
    REQUIRE(out.head.tid == 2211);
    REQUIRE(out.head.task_kind == hng::TaskKind::KTHREAD);
    REQUIRE(out.head.comm == "kworker/u8:1");
    REQUIRE(out.head.corr.id == 0xfe1d2c3b4a59ULL);
    REQUIRE(out.head.corr.kind == hng::CorrKind::UMH);
    REQUIRE(out.head.corr.matchType == hng::CorrMatchType::GENERATION);
    REQUIRE(out.head.corr.initiator.pid == 1234);

    const auto* data = std::get_if<hng::umh_request_semantic_data>(&out.data);
    REQUIRE(data != nullptr);
    REQUIRE(data->wait_mode() == HNG_UMH_WAIT_PROC);
    REQUIRE(data->flags() == (HNG_UMH_F_WAIT_PROC | HNG_UMH_F_ARGV_TRUNCATED));
    REQUIRE(data->path_hash() == 0xa1b2c3d4e5f6ULL);
    REQUIRE(data->argv0() == "modprobe");
    REQUIRE(data->argv1() == "nf_conntrack");
}

void verify_exec()
{
    struct umh_event raw{};
    fill_head(raw, UMH_EXEC);
    raw.hdr.corr.match_type   = CORR_MATCH_SOFT_TIME;
    raw.exec_event.exec_pid   = 4411;
    raw.exec_event.old_pid    = 4400;
    raw.exec_event.path_hash  = 0xa1b2c3d4e5f6ULL;
    raw.exec_event.latency_ns = 3456789;

    hng::umh_semantic_data out;
    Semantic_umh tool;
    tool.transform_one(raw, out);

    REQUIRE(out.head.subtype == hng::Subtype::LAND);
    REQUIRE(out.head.corr.matchType == hng::CorrMatchType::SOFT_TIME);
    const auto* data = std::get_if<hng::umh_exec_semantic_data>(&out.data);
    REQUIRE(data != nullptr);
    REQUIRE(data->exec_pid() == 4411);
    REQUIRE(data->old_pid() == 4400);
    REQUIRE(data->path_hash() == 0xa1b2c3d4e5f6ULL);
    REQUIRE(data->latency_ns() == 3456789);
}

void verify_invalid_wire_values()
{
    struct umh_event raw{};
    fill_head(raw, UMH_EXEC);
    raw.hdr.head.type = 99;
    raw.hdr.subtype   = 99;

    hng::umh_semantic_data out;
    Semantic_umh tool;
    tool.transform_one(raw, out);
    REQUIRE(out.head.type == hng::EventType::UMH_EVENT);
    REQUIRE(out.head.subtype == hng::Subtype::UNKNOWN);
    REQUIRE(std::holds_alternative<hng::umh_request_semantic_data>(out.data));
}

void verify_unterminated_argv()
{
    struct umh_event raw{};
    fill_head(raw, UMH_REQUEST);
    // 无 NUL 的定长缓冲：只读到 24 字节，不越界
    std::memset(raw.request_event.argv0, 'A', sizeof(raw.request_event.argv0));

    hng::umh_semantic_data out;
    Semantic_umh tool;
    tool.transform_one(raw, out);
    const auto* data = std::get_if<hng::umh_request_semantic_data>(&out.data);
    REQUIRE(data != nullptr);
    REQUIRE(data->argv0().size() == HNG_UMH_ARGV_LEN);
    REQUIRE(data->argv0() == std::string(HNG_UMH_ARGV_LEN, 'A'));
}

}  // namespace

int main()
{
    try {
        verify_request();
        verify_exec();
        verify_invalid_wire_values();
        verify_unterminated_argv();
        std::printf("PASS: semantic umh, %d checks\n", checks);
        return 0;
    }
    catch (const std::exception& error) {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        return 1;
    }
}
