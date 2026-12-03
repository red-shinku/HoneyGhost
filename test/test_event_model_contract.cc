/**
 * @file test_event_model_contract.cc
 * @brief 事件模型词汇的 C↔C++ 契约与值域边界测试。
 * @details 覆盖 EventType / TaskKind / CorrKind / CorrMatchType 的同值关系，
 * ToEventType、ToTaskKind 的窄化边界，ToSubtype 的区间与空洞，以及
 * EventCorr 的默认值。不依赖 proto 与 userver。
 */
#include "agent/event_data/include/event_corr.hpp"
#include "agent/event_data/include/event_subtype.hpp"
#include "agent/event_data/include/event_type.hpp"
#include "agent/event_data/include/task_kind.hpp"

#include <cstdint>
#include <cstdio>
#include <optional>

namespace {

int g_fail = 0;

#define CHECK(cond, msg)                                                         \
    do {                                                                         \
        if (!(cond)) {                                                           \
            ++g_fail;                                                            \
            std::fprintf(stderr, "[FAIL] %s:%d  %s\n", __FILE__, __LINE__, msg); \
        }                                                                        \
    } while (0)

static_assert(static_cast<int>(hng::EventType::SYSCALL_EVENT) ==
                  HNG_EVENT_SYSCALL,
              "EventType::SYSCALL_EVENT must equal HNG_EVENT_SYSCALL");
static_assert(static_cast<int>(hng::EventType::KTHREAD_EVENT) ==
                  HNG_EVENT_KTHREAD,
              "EventType::KTHREAD_EVENT must equal HNG_EVENT_KTHREAD");
static_assert(static_cast<int>(hng::EventType::IO_URING_EVENT) ==
                  HNG_EVENT_IO_URING,
              "EventType::IO_URING_EVENT must equal HNG_EVENT_IO_URING");
static_assert(static_cast<int>(hng::EventType::WORKQUEUE_EVENT) ==
                  HNG_EVENT_WORKQUEUE,
              "EventType::WORKQUEUE_EVENT must equal HNG_EVENT_WORKQUEUE");
static_assert(static_cast<int>(hng::EventType::NET_EVENT) == HNG_EVENT_NET,
              "EventType::NET_EVENT must equal HNG_EVENT_NET");
static_assert(static_cast<int>(hng::EventType::UMH_EVENT) == HNG_EVENT_UMH,
              "EventType::UMH_EVENT must equal HNG_EVENT_UMH");

static_assert(static_cast<int>(hng::TaskKind::USER) == TASK_USER,
              "TaskKind::USER must equal TASK_USER");
static_assert(static_cast<int>(hng::TaskKind::KTHREAD) == TASK_KTHREAD,
              "TaskKind::KTHREAD must equal TASK_KTHREAD");
static_assert(static_cast<int>(hng::TaskKind::IO_WORKER) == TASK_IO_WORKER,
              "TaskKind::IO_WORKER must equal TASK_IO_WORKER");

static_assert(static_cast<int>(hng::CorrKind::NONE) == CORR_KIND_NONE,
              "CorrKind::NONE must equal CORR_KIND_NONE");
static_assert(static_cast<int>(hng::CorrKind::WORK_ITEM) ==
                  CORR_KIND_WORK_ITEM,
              "CorrKind::WORK_ITEM must equal CORR_KIND_WORK_ITEM");
static_assert(static_cast<int>(hng::CorrKind::IO_URING_REQ) ==
                  CORR_KIND_IO_URING_REQ,
              "CorrKind::IO_URING_REQ must equal CORR_KIND_IO_URING_REQ");
static_assert(static_cast<int>(hng::CorrKind::IO_URING_RING) ==
                  CORR_KIND_IO_URING_RING,
              "CorrKind::IO_URING_RING must equal CORR_KIND_IO_URING_RING");
static_assert(static_cast<int>(hng::CorrKind::KTASK) == CORR_KIND_KTASK,
              "CorrKind::KTASK must equal CORR_KIND_KTASK");
static_assert(static_cast<int>(hng::CorrKind::SOCKET) == CORR_KIND_SOCKET,
              "CorrKind::SOCKET must equal CORR_KIND_SOCKET");
static_assert(static_cast<int>(hng::CorrKind::UMH) == CORR_KIND_UMH,
              "CorrKind::UMH must equal CORR_KIND_UMH");

static_assert(static_cast<int>(hng::CorrMatchType::NONE) == CORR_MATCH_NONE,
              "CorrMatchType::NONE must equal CORR_MATCH_NONE");
static_assert(static_cast<int>(hng::CorrMatchType::OBJECT) ==
                  CORR_MATCH_OBJECT,
              "CorrMatchType::OBJECT must equal CORR_MATCH_OBJECT");
static_assert(static_cast<int>(hng::CorrMatchType::PTR) == CORR_MATCH_PTR,
              "CorrMatchType::PTR must equal CORR_MATCH_PTR");
static_assert(static_cast<int>(hng::CorrMatchType::GENERATION) ==
                  CORR_MATCH_GENERATION,
              "CorrMatchType::GENERATION must equal CORR_MATCH_GENERATION");
static_assert(static_cast<int>(hng::CorrMatchType::TASK) == CORR_MATCH_TASK,
              "CorrMatchType::TASK must equal CORR_MATCH_TASK");
static_assert(static_cast<int>(hng::CorrMatchType::SOFT_TIME) ==
                  CORR_MATCH_SOFT_TIME,
              "CorrMatchType::SOFT_TIME must equal CORR_MATCH_SOFT_TIME");
static_assert(static_cast<int>(hng::CorrMatchType::ORPHAN) == CORR_MATCH_ORPHAN,
              "CorrMatchType::ORPHAN must equal CORR_MATCH_ORPHAN");

void check_to_event_type()
{
    CHECK(hng::ToEventType(0) ==
              std::optional<hng::EventType>(hng::EventType::SYSCALL_EVENT),
          "type 0 should be SYSCALL");
    CHECK(hng::ToEventType(4) ==
              std::optional<hng::EventType>(hng::EventType::KTHREAD_EVENT),
          "type 4 should be KTHREAD");
    CHECK(hng::ToEventType(5) ==
              std::optional<hng::EventType>(hng::EventType::IO_URING_EVENT),
          "type 5 should be IO_URING");
    CHECK(hng::ToEventType(6) ==
              std::optional<hng::EventType>(hng::EventType::WORKQUEUE_EVENT),
          "type 6 should be WORKQUEUE");
    CHECK(hng::ToEventType(7) ==
              std::optional<hng::EventType>(hng::EventType::NET_EVENT),
          "type 7 should be NET");
    CHECK(hng::ToEventType(8) ==
              std::optional<hng::EventType>(hng::EventType::UMH_EVENT),
          "type 8 should be UMH");

    CHECK(!hng::ToEventType(1).has_value(), "type 1 should be rejected");
    CHECK(!hng::ToEventType(2).has_value(), "type 2 should be rejected");
    CHECK(!hng::ToEventType(3).has_value(), "type 3 should be rejected");
    CHECK(!hng::ToEventType(9).has_value(), "type 9 should be rejected");
    CHECK(!hng::ToEventType(0xFFFFFFFFu).has_value(),
          "type 0xFFFFFFFF should be rejected");
}

void check_to_subtype()
{
    struct Case {
        uint32_t value;
        std::optional<hng::Subtype> expected;
    };
    const Case cases[] = {
        {0, std::nullopt},
        {1, hng::Subtype::PROCESS},
        {9, hng::Subtype::SIGNAL},
        {10, std::nullopt},
        {31, std::nullopt},
        {32, hng::Subtype::BIRTH},
        {34, hng::Subtype::RENAME},
        {35, std::nullopt},
        {63, std::nullopt},
        {64, hng::Subtype::RING_CREATE},
        {68, hng::Subtype::COMPLETE},
        {69, std::nullopt},
        {95, std::nullopt},
        {96, hng::Subtype::ENQUEUE},
        {98, hng::Subtype::EXEC_END},
        {99, std::nullopt},
        {127, std::nullopt},
        {128, hng::Subtype::SOCK_CREATE},
        {130, hng::Subtype::CONTROL},
        {131, std::nullopt},
        {159, std::nullopt},
        {160, std::nullopt},
        {191, std::nullopt},
        {192, hng::Subtype::REQUEST},
        {193, hng::Subtype::LAND},
        {194, std::nullopt},
        {223, std::nullopt},
        {224, std::nullopt},
    };
    for (const Case& c : cases) {
        CHECK(hng::ToSubtype(c.value) == c.expected,
              c.expected.has_value() ? "subtype should map to enum"
                                     : "subtype should be rejected");
    }

    struct Known {
        uint32_t value;
        hng::Subtype expected;
    };
    const Known known[] = {
        {1, hng::Subtype::PROCESS},
        {2, hng::Subtype::EXEC},
        {3, hng::Subtype::CREDENTIAL},
        {4, hng::Subtype::NAMESPACE},
        {5, hng::Subtype::FILE},
        {6, hng::Subtype::MEMORY},
        {7, hng::Subtype::NETWORK},
        {8, hng::Subtype::KERNEL},
        {9, hng::Subtype::SIGNAL},
        {32, hng::Subtype::BIRTH},
        {33, hng::Subtype::EXIT},
        {34, hng::Subtype::RENAME},
        {64, hng::Subtype::RING_CREATE},
        {65, hng::Subtype::REGISTER},
        {66, hng::Subtype::SUBMIT},
        {67, hng::Subtype::ASYNC_START},
        {68, hng::Subtype::COMPLETE},
        {96, hng::Subtype::ENQUEUE},
        {97, hng::Subtype::EXEC_START},
        {98, hng::Subtype::EXEC_END},
        {128, hng::Subtype::SOCK_CREATE},
        {129, hng::Subtype::SEND},
        {130, hng::Subtype::CONTROL},
        {192, hng::Subtype::REQUEST},
        {193, hng::Subtype::LAND},
    };
    for (const Known& k : known) {
        CHECK(hng::ToSubtype(k.value) ==
                  std::optional<hng::Subtype>(k.expected),
              "allocated subtype should map to its enum");
    }
    for (uint32_t value = 1; value <= 9; ++value) {
        CHECK(hng::ToSubtype(value).has_value(),
              "syscall subtype 1..9 should be known");
    }
}

void check_to_task_kind()
{
    CHECK(hng::ToTaskKind(0) == hng::TaskKind::USER, "task kind 0 is USER");
    CHECK(hng::ToTaskKind(1) == hng::TaskKind::KTHREAD, "task kind 1 is KTHREAD");
    CHECK(hng::ToTaskKind(2) == hng::TaskKind::IO_WORKER,
          "task kind 2 is IO_WORKER");
    CHECK(hng::ToTaskKind(3) == hng::TaskKind::USER,
          "out-of-range task kind 3 falls back to USER");
    CHECK(hng::ToTaskKind(255) == hng::TaskKind::USER,
          "out-of-range task kind 255 falls back to USER");
}

void check_to_corr()
{
    CHECK(hng::ToCorrKind(0) == hng::CorrKind::NONE, "corr kind 0 is NONE");
    CHECK(hng::ToCorrKind(6) == hng::CorrKind::UMH, "corr kind 6 is UMH");
    CHECK(hng::ToCorrKind(7) == hng::CorrKind::NONE,
          "out-of-range corr kind falls back to NONE");
    CHECK(hng::ToCorrMatchType(0) == hng::CorrMatchType::NONE,
          "match type 0 is NONE");
    CHECK(hng::ToCorrMatchType(6) == hng::CorrMatchType::ORPHAN,
          "match type 6 is ORPHAN");
    CHECK(hng::ToCorrMatchType(7) == hng::CorrMatchType::NONE,
          "out-of-range match type falls back to NONE");
}

void check_event_corr_defaults()
{
    const hng::EventCorr corr{};
    CHECK(corr.id == 0, "EventCorr id should default to 0");
    CHECK(corr.kind == hng::CorrKind::NONE,
          "EventCorr kind should default to NONE");
    CHECK(corr.matchType == hng::CorrMatchType::NONE,
          "EventCorr matchType should default to NONE");
    CHECK(corr.initiator.pid == 0 && corr.initiator.pid_start_time == 0,
          "EventCorr initiator should default to {0,0}");
}

}  // namespace

int main()
{
    check_to_event_type();
    check_to_subtype();
    check_to_task_kind();
    check_to_corr();
    check_event_corr_defaults();

    if (g_fail) {
        std::fprintf(stderr, "TOTAL FAILURES: %d\n", g_fail);
        return 1;
    }
    std::printf("ALL PASS\n");
    return 0;
}
