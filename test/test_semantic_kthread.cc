/**
 * @file test_semantic_kthread.cc
 * @brief 内核线程语义转换的字段、枚举、UTF-8 收敛与关联透传测试。
 * @note 纯值转换，无通道、无 IO、无特权。
 */
#include "agent/semantic/src/semantic.hpp"
#include "kernel/include/kthread_event.h"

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

/// @brief 填满事件头里与内核 ABI 相关的通用字段
void fill_head(struct kthread_event& raw, uint32_t subtype)
{
    raw.hdr.head.ts_ns                = 8812345678901ULL;
    raw.hdr.head.type                 = HNG_EVENT_KTHREAD;
    raw.hdr.head.pid                  = 2211;
    raw.hdr.head.pid_start_time       = 1730000000123456789ULL;
    raw.hdr.head.tid                  = 2211;
    raw.hdr.head.ppid                 = 2;
    raw.hdr.head.ppid_start_time      = 1730000000000000001ULL;
    raw.hdr.head.uid                  = 0;
    raw.hdr.head.euid                 = 0;
    raw.hdr.head.mnt_ns               = 4026531840U;
    raw.hdr.head.task_kind            = TASK_KTHREAD;
    raw.hdr.head.ret                  = -5;
    raw.hdr.subtype                   = subtype;

    raw.hdr.corr.id                   = 0x1f3a9c07e4b2ULL;
    raw.hdr.corr.initiator_pid        = 1234;
    raw.hdr.corr.kind                 = CORR_KIND_KTASK;
    raw.hdr.corr.match_type           = CORR_MATCH_ORPHAN;
    raw.hdr.corr.flags                = 0;
    raw.hdr.corr.initiator_start_time = 1730000000987654321ULL;
}

void verify_head(const hng::kthread_semantic_data& out, uint32_t subtype)
{
    REQUIRE(out.head.ts_ns == 8812345678901ULL);
    REQUIRE(out.head.type == hng::EventType::KTHREAD_EVENT);
    REQUIRE(out.head.subtype == hng::ToSubtype(subtype));
    REQUIRE(out.head.pid == 2211);
    REQUIRE(out.head.pid_start_time == 1730000000123456789ULL);
    REQUIRE(out.head.tid == 2211);
    REQUIRE(out.head.ppid == 2);
    REQUIRE(out.head.ppid_start_time == 1730000000000000001ULL);
    REQUIRE(out.head.uid == 0);
    REQUIRE(out.head.euid == 0);
    REQUIRE(out.head.mnt_ns == 4026531840U);
    REQUIRE(out.head.task_kind == hng::TaskKind::KTHREAD);
    REQUIRE(out.head.ret == -5);

    REQUIRE(out.head.corr.id == 0x1f3a9c07e4b2ULL);
    REQUIRE(out.head.corr.kind == hng::CorrKind::KTASK);
    REQUIRE(out.head.corr.matchType == hng::CorrMatchType::ORPHAN);
    REQUIRE(out.head.corr.initiator.pid == 1234);
    REQUIRE(out.head.corr.initiator.pid_start_time == 1730000000987654321ULL);
}

void verify_birth()
{
    struct kthread_event raw{};
    fill_head(raw, KTHREAD_BIRTH);
    // 合法 UTF-8 原样保留；末尾非法字节收敛为 '?'
    std::memcpy(raw.hdr.head.comm, "hng-kt-i", 8);
    raw.birth_event.task_flags        = 0x400000ULL;
    raw.birth_event.creator_tid       = 777;
    raw.birth_event.creator_task_kind = TASK_KTHREAD;
    raw.birth_event.real_parent_pid   = 2;
    raw.birth_event.creator_source    = 1;
    raw.birth_event.umh_hint          = 0;
    std::memcpy(raw.birth_event.creator_comm, "kthreadd", 8);
    raw.birth_event.creator_comm[8] = static_cast<char>(0xFF);

    hng::kthread_semantic_data out;
    Semantic_kthread tool;
    tool.transform_one(raw, out);

    verify_head(out, KTHREAD_BIRTH);
    REQUIRE(out.head.comm == "hng-kt-i");
    const auto* data = std::get_if<hng::kthread_birth_semantic_data>(&out.data);
    REQUIRE(data != nullptr);
    REQUIRE(data->task_flags() == 0x400000ULL);
    REQUIRE(data->creator_tid() == 777);
    REQUIRE(data->creator_task_kind() == static_cast<uint32_t>(TASK_KTHREAD));
    REQUIRE(data->real_parent_pid() == 2);
    REQUIRE(data->creator_source() == 1);
    REQUIRE(data->umh_hint() == 0);
    REQUIRE(data->creator_comm() == "kthreadd?");
}

void verify_exit()
{
    struct kthread_event raw{};
    fill_head(raw, KTHREAD_EXIT);
    std::memcpy(raw.hdr.head.comm, "kworker/0:1", 11);
    raw.exit_event.exit_code   = -9;
    raw.exit_event.exit_signal = 9;
    raw.exit_event.lifetime_ns = 123456789ULL;
    raw.exit_event.task_flags  = 0x400000ULL;

    hng::kthread_semantic_data out;
    Semantic_kthread tool;
    tool.transform_one(raw, out);

    verify_head(out, KTHREAD_EXIT);
    REQUIRE(out.head.comm == "kworker/0:1");
    const auto* data = std::get_if<hng::kthread_exit_semantic_data>(&out.data);
    REQUIRE(data != nullptr);
    REQUIRE(data->exit_code() == -9);
    REQUIRE(data->exit_signal() == 9);
    REQUIRE(data->lifetime_ns() == 123456789ULL);
    REQUIRE(data->task_flags() == 0x400000ULL);
}

void verify_rename()
{
    struct kthread_event raw{};
    fill_head(raw, KTHREAD_RENAME);
    // 改名后的新 comm 在事件头
    std::memcpy(raw.hdr.head.comm, "hng-kt-new", 10);
    // 旧 comm 含非法 UTF-8，应被收敛
    std::memcpy(raw.rename_event.old_comm, "old", 3);
    raw.rename_event.old_comm[3]       = static_cast<char>(0xFF);
    raw.rename_event.old_comm[4]       = static_cast<char>(0xFE);
    raw.rename_event.renamer_tid       = 555;
    raw.rename_event.renamer_task_kind = TASK_KTHREAD;

    hng::kthread_semantic_data out;
    Semantic_kthread tool;
    tool.transform_one(raw, out);

    verify_head(out, KTHREAD_RENAME);
    REQUIRE(out.head.comm == "hng-kt-new");
    const auto* data = std::get_if<hng::kthread_rename_semantic_data>(&out.data);
    REQUIRE(data != nullptr);
    REQUIRE(data->old_comm() == "old??");
    REQUIRE(data->renamer_tid() == 555);
    REQUIRE(data->renamer_task_kind() == static_cast<uint32_t>(TASK_KTHREAD));
}

/// @brief 零关联块（EXIT/RENAME 的 C1 形态）原样透传，不在语义层回填
void verify_empty_corr()
{
    struct kthread_event raw{};
    fill_head(raw, KTHREAD_EXIT);
    std::memset(&raw.hdr.corr, 0, sizeof(raw.hdr.corr));

    hng::kthread_semantic_data out;
    Semantic_kthread tool;
    tool.transform_one(raw, out);

    REQUIRE(out.head.corr.id == 0);
    REQUIRE(out.head.corr.kind == hng::CorrKind::NONE);
    REQUIRE(out.head.corr.matchType == hng::CorrMatchType::NONE);
    REQUIRE(out.head.corr.initiator.pid == 0);
    REQUIRE(out.head.corr.initiator.pid_start_time == 0);
}

/// @brief 越界 type/subtype 按本域兜底，不产生未定义枚举
void verify_invalid_wire_values()
{
    struct kthread_event raw{};
    fill_head(raw, KTHREAD_BIRTH);
    raw.hdr.head.type = 99;
    raw.hdr.subtype   = 63;

    hng::kthread_semantic_data out;
    Semantic_kthread tool;
    tool.transform_one(raw, out);

    REQUIRE(out.head.type == hng::EventType::KTHREAD_EVENT);
    REQUIRE(out.head.subtype == hng::Subtype::UNKNOWN);
    REQUIRE(std::holds_alternative<hng::kthread_birth_semantic_data>(out.data));
}

}  // namespace

int main()
{
    try {
        verify_birth();
        verify_exit();
        verify_rename();
        verify_empty_corr();
        verify_invalid_wire_values();
        std::printf("PASS: semantic kthread, %d checks\n", checks);
        return 0;
    }
    catch (const std::exception& error) {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        return 1;
    }
}
