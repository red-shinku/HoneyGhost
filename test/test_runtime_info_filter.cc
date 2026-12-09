/**
 * @file test_runtime_info_filter.cc
 * @brief RuntimeInfoFilter 的单元测试
 * @details
 * 覆盖过滤器的维度语义（纯值对象，无 IO / 无特权）：
 *  - 默认构造为全选，且可拷贝；
 *  - 进程维度只比 pid，同 pid 不同 start_time 仍命中；
 *  - 角色 / 上下文 / 事件来源 / 语义子类型维度按集合成员判定；
 *  - 角色维度含 roleID 与 roleLabel 两组，两组之间取并集；
 *  - 维度之内取并集（命中任一成员即可），维度之间取交集；
 *  - tid / taskKind / corrID / corrKind / 发起者 pid / 发起者角色 /
 *    发起者 context 维度均覆盖命中、未命中与空集合不限；
 *  - 发起者维度只看 corr.initiator 与 origin* 字段，不混用主体归属；
 *  - 空集合与未设置的维度一样表示不限；
 *  - set_role({0}, {}) / set_context({0}) 只命中未落定的信息，而非不限；
 *  - 未落定的事件不带标签，不会被非空的标签集合命中。
 *
 * 覆盖表达式语义：
 *  - 取值集合无序、含重复时，构造期排序去重后仍能命中；
 *  - and / or / not 的组合，以及空操作数（and 恒真、or 恒假）；
 *  - != 表示不命中集合中任何值，~= 表示标签前缀，not 下 0 与空标签仍是字面值；
 *  - ppid 与 subtype 只作为表达式原子出现；
 *  - 维度与表达式、各表达式之间均取交集；
 *  - 拷贝同时保持维度与表达式，默认构造的表达式恒真。
 * @author red-shinku
 * @date 2026.10.10
 */

#include "agent/event_data/include/runtime_info_filter.hpp"

#include <cstdint>
#include <cstdio>
#include <utility>
#include <vector>

namespace {

int g_fail = 0;

#define CHECK(cond, msg)                                                         \
    do {                                                                         \
        if (!(cond)) {                                                           \
            ++g_fail;                                                            \
            std::fprintf(stderr, "[FAIL] %s:%d  %s\n", __FILE__, __LINE__, msg); \
        }                                                                        \
    } while (0)

hng::RuntimeInformation make_info(uint32_t pid, uint64_t start_time,
                                  hng::EventType etype, uint32_t roleID,
                                  uint32_t contextID,
                                  hng::role_label_t roleLabel     = {},
                                  hng::Subtype subtype = hng::Subtype::UNKNOWN,
                                  uint32_t ppid                   = 0)
{
    hng::RuntimeInformation info;
    info.process   = hng::Process{pid, start_time};
    info.parent    = hng::Process{ppid, static_cast<uint64_t>(ppid) * 10};
    info.etype     = etype;
    info.subtype   = subtype;
    info.roleID    = roleID;
    info.roleLabel = std::move(roleLabel);
    info.contextID = contextID;
    return info;
}

hng::FilterExpr atom(hng::FilterField field, hng::FilterCompare compare,
                     std::vector<uint32_t> numbers          = {},
                     std::vector<hng::role_label_t> strings = {})
{
    hng::FilterAtom value;
    value.field   = field;
    value.compare = compare;
    value.numbers = std::move(numbers);
    value.strings = std::move(strings);
    return hng::FilterExpr::make_atom(std::move(value));
}

hng::FilterExpr atom64(hng::FilterField field, hng::FilterCompare compare,
                       std::vector<uint64_t> numbers64)
{
    hng::FilterAtom value;
    value.field     = field;
    value.compare   = compare;
    value.numbers64 = std::move(numbers64);
    return hng::FilterExpr::make_atom(std::move(value));
}

hng::RuntimeInformation make_extended_info(
    uint32_t pid, hng::EventType etype, uint32_t roleID, uint32_t contextID,
    hng::role_label_t roleLabel, uint32_t tid, hng::TaskKind taskKind,
    uint64_t corrID, hng::CorrKind corrKind, uint32_t originPid,
    uint32_t originRoleID, hng::role_label_t originRoleLabel,
    uint32_t originContextID)
{
    hng::RuntimeInformation info =
        make_info(pid, pid * 10, etype, roleID, contextID,
                  std::move(roleLabel));
    info.tid             = tid;
    info.taskKind        = taskKind;
    info.corr.id         = corrID;
    info.corr.kind       = corrKind;
    info.corr.initiator  = hng::Process{originPid, originPid * 10};
    info.originRoleID    = originRoleID;
    info.originRoleLabel = std::move(originRoleLabel);
    info.originContextID = originContextID;
    return info;
}

void run_take_all()
{
    const RuntimeInfoFilter take_all;
    CHECK(take_all.should_take(
              make_info(1, 10, hng::EventType::SYSCALL_EVENT, 0, 0)),
          "全选过滤器应命中未落定的信息");
    CHECK(take_all.should_take(
              make_info(99, 12345, hng::EventType::SYSCALL_EVENT, 7, 8)),
          "全选过滤器应命中任意信息");
}

void run_empty_dimension_is_unlimited()
{
    // 显式设成空集合与不设置等价：该维度不限
    const RuntimeInfoFilter filter = RuntimeInfoFilter{}
                                         .set_process({})
                                         .set_role({}, {})
                                         .set_context({})
                                         .set_etype({})
                                         .set_subtype({});
    CHECK(
        filter.should_take(make_info(1, 10, hng::EventType::SYSCALL_EVENT, 7, 8)),
        "空集合维度不应参与判定");
}

void run_process_dimension()
{
    RuntimeInfoFilter filter;
    filter.set_process({100, 200});
    CHECK(filter.should_take(
              make_info(100, 500, hng::EventType::SYSCALL_EVENT, 1, 2)),
          "pid 在集合中应命中");
    CHECK(filter.should_take(
              make_info(200, 999, hng::EventType::SYSCALL_EVENT, 1, 2)),
          "集合内任一 pid 都应命中（并集）");
    CHECK(filter.should_take(
              make_info(100, 501, hng::EventType::SYSCALL_EVENT, 1, 2)),
          "进程维度只比 pid，start_time 不同仍应命中");
    CHECK(!filter.should_take(
              make_info(101, 500, hng::EventType::SYSCALL_EVENT, 1, 2)),
          "pid 不在集合中不应命中");
}

void run_role_dimension()
{
    RuntimeInfoFilter filter;
    filter.set_role({42, 43}, {});
    CHECK(filter.should_take(
              make_info(1, 10, hng::EventType::SYSCALL_EVENT, 42, 0)),
          "角色在集合中应命中");
    CHECK(filter.should_take(
              make_info(1, 10, hng::EventType::SYSCALL_EVENT, 43, 0)),
          "集合内任一角色都应命中（并集）");
    CHECK(!filter.should_take(
              make_info(1, 10, hng::EventType::SYSCALL_EVENT, 44, 0)),
          "角色不在集合中不应命中");
}

void run_role_label_dimension()
{
    // roleID 与 roleLabel 同属角色维度：两组取并集
    RuntimeInfoFilter filter;
    filter.set_role({42}, {"nginx:1.25"});

    CHECK(filter.should_take(
              make_info(1, 10, hng::EventType::SYSCALL_EVENT, 42, 0, "")),
          "roleID 命中应通过");
    CHECK(filter.should_take(make_info(1, 10, hng::EventType::SYSCALL_EVENT, 43,
                                       0, "nginx:1.25")),
          "roleLabel 命中应通过：两组是并集");
    CHECK(!filter.should_take(
              make_info(1, 10, hng::EventType::SYSCALL_EVENT, 43, 0, "redis:7")),
          "两组都不命中则不应通过");
    CHECK(!filter.should_take(
              make_info(1, 10, hng::EventType::SYSCALL_EVENT, 43, 0, "")),
          "未落定的事件不带标签，不应被标签集合命中");
}

void run_role_label_only()
{
    // 只设标签：按 roleID 不限，但未落定的事件仍不命中
    RuntimeInfoFilter filter;
    filter.set_role({}, {"nginx:1.25"});

    CHECK(filter.should_take(make_info(1, 10, hng::EventType::SYSCALL_EVENT, 999,
                                       0, "nginx:1.25")),
          "只设标签时按标签命中");
    CHECK(!filter.should_take(
              make_info(1, 10, hng::EventType::SYSCALL_EVENT, 999, 0, "")),
          "只设标签时不命中未落定");
}

void run_context_dimension()
{
    RuntimeInfoFilter filter;
    filter.set_context({9});
    CHECK(
        filter.should_take(make_info(1, 10, hng::EventType::SYSCALL_EVENT, 0, 9)),
        "上下文在集合中应命中");
    CHECK(!filter.should_take(
              make_info(1, 10, hng::EventType::SYSCALL_EVENT, 0, 0)),
          "上下文不在集合中不应命中");
}

void run_etype_dimension()
{
    RuntimeInfoFilter filter;
    filter.set_etype({hng::EventType::SYSCALL_EVENT});
    CHECK(
        filter.should_take(make_info(1, 10, hng::EventType::SYSCALL_EVENT, 0, 0)),
        "事件来源在集合中应命中");
}

void run_subtype_dimension()
{
    RuntimeInfoFilter filter;
    filter.set_subtype({hng::Subtype::PROCESS, hng::Subtype::EXEC});
    CHECK(filter.should_take(make_info(1, 10, hng::EventType::SYSCALL_EVENT, 0, 0,
                                       {}, hng::Subtype::PROCESS, 0)),
          "子类型在集合中应命中");
    CHECK(filter.should_take(make_info(1, 10, hng::EventType::SYSCALL_EVENT, 0, 0,
                                       {}, hng::Subtype::EXEC, 0)),
          "集合内任一子类型都应命中（并集）");
    CHECK(!filter.should_take(make_info(1, 10, hng::EventType::SYSCALL_EVENT, 0,
                                        0, {}, hng::Subtype::FILE, 0)),
          "子类型不在集合中不应命中");
    CHECK(!filter.should_take(make_info(1, 10, hng::EventType::SYSCALL_EVENT, 0,
                                        0, {}, hng::Subtype::UNKNOWN, 0)),
          "未归类子类型不在集合中不应命中");
}

void run_tid_dimension()
{
    RuntimeInfoFilter filter;
    filter.set_tid({100, 200});
    const hng::RuntimeInformation hit = make_extended_info(
        1, hng::EventType::SYSCALL_EVENT, 0, 0, "", 200, hng::TaskKind::USER,
        0, hng::CorrKind::NONE, 0, 0, "", 0);
    hng::RuntimeInformation miss = hit;
    miss.tid                     = 201;
    CHECK(filter.should_take(hit), "tid 在集合中应命中");
    CHECK(!filter.should_take(miss), "tid 不在集合中不应命中");

    filter.set_tid({});
    CHECK(filter.should_take(miss), "空 tid 集合表示不限");
}

void run_task_kind_dimension()
{
    RuntimeInfoFilter filter;
    filter.set_task_kind({hng::TaskKind::KTHREAD});
    const hng::RuntimeInformation hit = make_extended_info(
        1, hng::EventType::SYSCALL_EVENT, 0, 0, "", 1,
        hng::TaskKind::KTHREAD, 0, hng::CorrKind::NONE, 0, 0, "", 0);
    hng::RuntimeInformation miss = hit;
    miss.taskKind                = hng::TaskKind::IO_WORKER;
    CHECK(filter.should_take(hit), "taskKind 在集合中应命中");
    CHECK(!filter.should_take(miss), "taskKind 不在集合中不应命中");

    filter.set_task_kind({});
    CHECK(filter.should_take(miss), "空 taskKind 集合表示不限");
}

void run_corr_dimension()
{
    constexpr uint64_t kCorrID = 0x1'0000'0001ULL;
    RuntimeInfoFilter filter;
    filter.set_corr_id({kCorrID}).set_corr_kind({hng::CorrKind::WORK_ITEM});
    const hng::RuntimeInformation hit = make_extended_info(
        1, hng::EventType::SYSCALL_EVENT, 0, 0, "", 1, hng::TaskKind::USER,
        kCorrID, hng::CorrKind::WORK_ITEM, 0, 0, "", 0);
    hng::RuntimeInformation miss_id = hit;
    miss_id.corr.id                 = kCorrID + 1;
    hng::RuntimeInformation miss_kind = hit;
    miss_kind.corr.kind               = hng::CorrKind::SOCKET;
    CHECK(filter.should_take(hit), "corrID 与 corrKind 同时命中应通过");
    CHECK(!filter.should_take(miss_id),
          "corrID 不在集合中不应命中（u64 大于 UINT32_MAX）");
    CHECK(!filter.should_take(miss_kind), "corrKind 不在集合中不应命中");

    filter.set_corr_id({}).set_corr_kind({});
    CHECK(filter.should_take(miss_id), "空 corrID 集合表示不限");
    CHECK(filter.should_take(miss_kind), "空 corrKind 集合表示不限");
}

void run_origin_pid_and_context_dimensions()
{
    RuntimeInfoFilter filter;
    filter.set_origin_pid({555}).set_origin_context({9});
    const hng::RuntimeInformation hit = make_extended_info(
        42, hng::EventType::SYSCALL_EVENT, 42, 3, "subject", 7,
        hng::TaskKind::USER, 11, hng::CorrKind::SOCKET, 555, 0, "", 9);
    hng::RuntimeInformation miss_pid = hit;
    miss_pid.corr.initiator.pid      = 556;
    hng::RuntimeInformation miss_context = hit;
    miss_context.originContextID         = 10;

    CHECK(filter.should_take(hit), "originPid 与 originContextID 命中应通过");
    CHECK(!filter.should_take(miss_pid),
          "originPid 只比 corr.initiator.pid，不比主体 pid");
    CHECK(!filter.should_take(miss_context),
          "originContextID 不在集合中不应命中");

    hng::RuntimeInformation wrong_subject = hit;
    wrong_subject.process.pid             = 555;
    wrong_subject.corr.initiator.pid      = 556;
    CHECK(!filter.should_take(wrong_subject),
          "主体 pid 命中但发起者 pid 不命中时必须拒绝");

    filter.set_origin_pid({}).set_origin_context({});
    CHECK(filter.should_take(miss_pid), "空 originPid 集合表示不限");
    CHECK(filter.should_take(miss_context), "空 originContextID 集合表示不限");
}

void run_origin_role_dimension()
{
    RuntimeInfoFilter filter;
    filter.set_origin_role({7}, {"nginx:1.25"});
    const hng::RuntimeInformation by_id = make_extended_info(
        1, hng::EventType::SYSCALL_EVENT, 42, 0, "subject", 1,
        hng::TaskKind::USER, 0, hng::CorrKind::NONE, 555, 7, "", 0);
    const hng::RuntimeInformation by_label = make_extended_info(
        1, hng::EventType::SYSCALL_EVENT, 43, 0, "other", 1,
        hng::TaskKind::USER, 0, hng::CorrKind::NONE, 555, 8, "nginx:1.25", 0);
    const hng::RuntimeInformation miss = make_extended_info(
        1, hng::EventType::SYSCALL_EVENT, 42, 0, "subject", 1,
        hng::TaskKind::USER, 0, hng::CorrKind::NONE, 555, 8, "redis:7", 0);
    const hng::RuntimeInformation unknown = make_extended_info(
        1, hng::EventType::SYSCALL_EVENT, 42, 0, "subject", 1,
        hng::TaskKind::USER, 0, hng::CorrKind::NONE, 0, 0, "", 0);

    CHECK(filter.should_take(by_id), "发起者 roleID 命中应通过");
    CHECK(filter.should_take(by_label),
          "originRoleID 与 originRoleLabel 同维度取并集");
    CHECK(!filter.should_take(miss),
          "发起者角色两组都不命中时必须拒绝");
    CHECK(!filter.should_take(unknown),
          "发起者未知时不命中非空的发起者角色集合");

    RuntimeInfoFilter subject_and_origin;
    subject_and_origin.set_role({42}, {}).set_origin_role({7}, {});
    CHECK(!subject_and_origin.should_take(by_label),
          "主体角色命中但发起者角色不命中时必须拒绝");
    CHECK(subject_and_origin.should_take(by_id),
          "主体角色与发起者角色都命中时通过");

    filter.set_origin_role({}, {});
    CHECK(filter.should_take(unknown), "空发起者角色集合表示不限");
}

void run_new_field_atoms()
{
    constexpr uint64_t kCorrID = 0x1'0000'0002ULL;
    const hng::RuntimeInformation info = make_extended_info(
        42, hng::EventType::SYSCALL_EVENT, 77, 5, "subject", 123,
        hng::TaskKind::KTHREAD, kCorrID, hng::CorrKind::KTASK, 555, 7,
        "nginx:1.25", 9);

    CHECK(atom(hng::FilterField::TID, hng::FilterCompare::EQ, {123})
              .matches(info),
          "TID 原子应取执行线程");
    CHECK(atom(hng::FilterField::TASK_KIND, hng::FilterCompare::EQ, {1})
              .matches(info),
          "TASK_KIND 原子应取执行类别");
    CHECK(atom64(hng::FilterField::CORR_ID, hng::FilterCompare::EQ, {kCorrID})
              .matches(info),
          "CORR_ID 原子应比较 u64 关联 ID");
    CHECK(!atom64(hng::FilterField::CORR_ID, hng::FilterCompare::EQ,
                  {kCorrID + 1})
               .matches(info),
          "CORR_ID 不在集合中不应命中");
    CHECK(atom(hng::FilterField::CORR_KIND, hng::FilterCompare::EQ, {4})
              .matches(info),
          "CORR_KIND 原子应取关联种类");
    CHECK(atom(hng::FilterField::ORIGIN_PID, hng::FilterCompare::EQ, {555})
              .matches(info),
          "ORIGIN_PID 原子应取 corr.initiator.pid");
    CHECK(atom(hng::FilterField::ORIGIN_ROLE_ID, hng::FilterCompare::EQ, {7})
              .matches(info),
          "ORIGIN_ROLE_ID 原子应取发起者角色 ID");
    CHECK(atom(hng::FilterField::ORIGIN_ROLE_LABEL,
               hng::FilterCompare::PREFIX, {}, {"nginx"})
              .matches(info),
          "ORIGIN_ROLE_LABEL 原子应支持前缀比较");
    CHECK(atom(hng::FilterField::ORIGIN_CONTEXT_ID, hng::FilterCompare::EQ,
               {9})
              .matches(info),
          "ORIGIN_CONTEXT_ID 原子应取发起者上下文 ID");

    CHECK(!atom(hng::FilterField::ORIGIN_ROLE_ID, hng::FilterCompare::EQ, {77})
               .matches(info),
          "ORIGIN_ROLE_ID 不应命中主体 roleID");
    CHECK(!atom(hng::FilterField::ORIGIN_ROLE_LABEL, hng::FilterCompare::EQ,
                {}, {"subject"})
               .matches(info),
          "ORIGIN_ROLE_LABEL 不应命中主体 roleLabel");
}

void run_dimensions_are_intersected()
{
    RuntimeInfoFilter filter;
    filter.set_process({7})
        .set_role({3}, {})
        .set_context({5})
        .set_etype({hng::EventType::SYSCALL_EVENT})
        .set_subtype({hng::Subtype::EXEC});

    CHECK(filter.should_take(make_info(7, 70, hng::EventType::SYSCALL_EVENT, 3, 5,
                                       {}, hng::Subtype::EXEC, 0)),
          "五个维度全中应命中");
    CHECK(!filter.should_take(make_info(8, 70, hng::EventType::SYSCALL_EVENT, 3,
                                        5, {}, hng::Subtype::EXEC, 0)),
          "仅进程不符即不命中");
    CHECK(!filter.should_take(make_info(7, 70, hng::EventType::SYSCALL_EVENT, 4,
                                        5, {}, hng::Subtype::EXEC, 0)),
          "仅角色不符即不命中");
    CHECK(!filter.should_take(make_info(7, 70, hng::EventType::SYSCALL_EVENT, 3,
                                        6, {}, hng::Subtype::EXEC, 0)),
          "仅上下文不符即不命中");
    CHECK(!filter.should_take(make_info(7, 70, hng::EventType::SYSCALL_EVENT, 3,
                                        5, {}, hng::Subtype::FILE, 0)),
          "仅语义子类型不符即不命中");
}

void run_zero_is_literal()
{
    // roleID / contextID 的 0 是「未落定」哨兵，按键值比较而非「不限」
    RuntimeInfoFilter filter;
    filter.set_role({0}, {});
    CHECK(filter.should_take(
              make_info(1, 10, hng::EventType::SYSCALL_EVENT, 0, 77)),
          "set_role({0}) 应命中未落定的角色");
    CHECK(!filter.should_take(
              make_info(1, 10, hng::EventType::SYSCALL_EVENT, 3, 77)),
          "set_role({0}) 不应命中已落定的角色");
}

void run_copyable()
{
    RuntimeInfoFilter filter;
    filter.set_role({3}, {})
        .set_etype({hng::EventType::SYSCALL_EVENT})
        .set_subtype({hng::Subtype::EXEC});

    const RuntimeInfoFilter copy = filter;
    CHECK(copy.should_take(make_info(1, 10, hng::EventType::SYSCALL_EVENT, 3, 0,
                                     {}, hng::Subtype::EXEC, 0)),
          "拷贝应保持各维度");
    CHECK(!copy.should_take(make_info(1, 10, hng::EventType::SYSCALL_EVENT, 3, 0,
                                      {}, hng::Subtype::PROCESS, 0)),
          "拷贝应保持各维度（语义子类型）");
}

void run_unordered_duplicates_are_sorted()
{
    // 各维度与表达式的取值集合在构造期排序去重，无序且含重复的输入照常命中
    RuntimeInfoFilter filter;
    filter.set_process({300, 100, 200, 100});
    filter.set_context({9, 9, 3});
    filter.set_role({5, 1, 5}, {"b", "a", "b"});
    filter.set_etype({hng::EventType::SYSCALL_EVENT});
    filter.set_subtype(
        {hng::Subtype::EXEC, hng::Subtype::PROCESS, hng::Subtype::EXEC});
    filter.add_expression(atom(hng::FilterField::PID, hng::FilterCompare::EQ,
                               {300, 100, 200, 100}));

    CHECK(filter.should_take(make_info(200, 20, hng::EventType::SYSCALL_EVENT, 5,
                                       3, "a", hng::Subtype::EXEC, 0)),
          "无序重复的取值集合应能命中");
    CHECK(filter.should_take(make_info(300, 30, hng::EventType::SYSCALL_EVENT, 1,
                                       9, "b", hng::Subtype::PROCESS, 0)),
          "无序重复的取值集合应能命中（另一成员）");
    CHECK(filter.should_take(make_info(200, 20, hng::EventType::SYSCALL_EVENT, 9,
                                       3, "b", hng::Subtype::EXEC, 0)),
          "排序后的标签集合应能命中（角色维度取并集）");
    CHECK(!filter.should_take(
              make_info(400, 40, hng::EventType::SYSCALL_EVENT, 5, 3, "a")),
          "不在集合中的 pid 不应命中");
    CHECK(!filter.should_take(make_info(200, 20, hng::EventType::SYSCALL_EVENT, 5,
                                        3, "a", hng::Subtype::FILE, 0)),
          "不在集合中的语义子类型不应命中");
    CHECK(!filter.should_take(
              make_info(200, 20, hng::EventType::SYSCALL_EVENT, 5, 4, "a")),
          "不在集合中的上下文不应命中");
    CHECK(!filter.should_take(
              make_info(200, 20, hng::EventType::SYSCALL_EVENT, 9, 3, "c")),
          "既不在 roleID 也不在标签集合中不应命中");
}

void run_expression_logic()
{
    const hng::FilterExpr is_exec =
        atom(hng::FilterField::SUBTYPE, hng::FilterCompare::EQ, {2});
    const hng::FilterExpr is_pid7 =
        atom(hng::FilterField::PID, hng::FilterCompare::EQ, {7});

    const hng::RuntimeInformation exec7 =
        make_info(7, 70, hng::EventType::SYSCALL_EVENT, 0, 0, "",
                  hng::Subtype::EXEC);
    const hng::RuntimeInformation exec8 =
        make_info(8, 80, hng::EventType::SYSCALL_EVENT, 0, 0, "",
                  hng::Subtype::EXEC);
    const hng::RuntimeInformation process7 =
        make_info(7, 70, hng::EventType::SYSCALL_EVENT, 0, 0, "",
                  hng::Subtype::PROCESS);
    const hng::RuntimeInformation process8 =
        make_info(8, 80, hng::EventType::SYSCALL_EVENT, 0, 0, "",
                  hng::Subtype::PROCESS);

    const hng::FilterExpr both = hng::FilterExpr::make_and({is_exec, is_pid7});
    CHECK(both.matches(exec7), "and：两个原子全中应命中");
    CHECK(!both.matches(exec8), "and：任一原子不中即不命中");
    CHECK(!both.matches(process7), "and：任一原子不中即不命中");

    const hng::FilterExpr either = hng::FilterExpr::make_or({is_exec, is_pid7});
    CHECK(either.matches(exec8), "or：命中其中一个原子即命中");
    CHECK(either.matches(process7), "or：命中其中一个原子即命中");
    CHECK(!either.matches(process8), "or：两个原子都不中才不命中");

    const hng::FilterExpr neither = hng::FilterExpr::make_not(either);
    CHECK(!neither.matches(exec8), "not：被取反的表达式为真则假");
    CHECK(neither.matches(process8), "not：被取反的表达式为假则真");

    const hng::FilterExpr nested =
        hng::FilterExpr::make_and({is_exec, hng::FilterExpr::make_not(is_pid7)});
    CHECK(nested.matches(exec8), "嵌套：and 与 not 同时命中");
    CHECK(!nested.matches(exec7), "嵌套：not 分支不命中即不命中");
    CHECK(!nested.matches(process8), "嵌套：and 分支不命中即不命中");

    const hng::RuntimeInformation any =
        make_info(1, 10, hng::EventType::SYSCALL_EVENT, 0, 0);
    CHECK(hng::FilterExpr::make_and({}).matches(any), "and 空操作数为恒真");
    CHECK(!hng::FilterExpr::make_or({}).matches(any), "or 空操作数为恒假");
    CHECK(hng::FilterExpr::make_not(hng::FilterExpr::make_or({})).matches(any),
          "not 恒假为恒真");
}

void run_expression_compare_semantics()
{
    const hng::RuntimeInformation nginx =
        make_info(1, 10, hng::EventType::SYSCALL_EVENT, 42, 0, "nginx:1.25");
    const hng::RuntimeInformation redis =
        make_info(1, 10, hng::EventType::SYSCALL_EVENT, 42, 0, "redis:7");
    const hng::RuntimeInformation unsettled =
        make_info(1, 10, hng::EventType::SYSCALL_EVENT, 0, 0, "");

    // != 是不命中集合中任何值（NOT IN）
    const hng::FilterExpr not_nginx = atom(
        hng::FilterField::ROLE_LABEL, hng::FilterCompare::NE, {}, {"nginx:1.25"});
    CHECK(!not_nginx.matches(nginx), "!=：命中集合成员则假");
    CHECK(not_nginx.matches(redis), "!=：不在集合中则真");
    CHECK(not_nginx.matches(unsettled), "!=：空标签不在集合中则为真");

    const hng::FilterExpr not_role_id =
        atom(hng::FilterField::ROLE_ID, hng::FilterCompare::NE, {7, 8});
    CHECK(not_role_id.matches(nginx), "!= 多值：不在集合中则真");
    CHECK(!not_role_id.matches(
              make_info(1, 10, hng::EventType::SYSCALL_EVENT, 8, 0)),
          "!= 多值：命中集合成员则假");

    // ~= 只用于标签，按前缀命中
    const hng::FilterExpr nginx_prefix = atom(
        hng::FilterField::ROLE_LABEL, hng::FilterCompare::PREFIX, {}, {"nginx"});
    CHECK(nginx_prefix.matches(nginx), "~=：以该前缀开头的标签应命中");
    CHECK(nginx_prefix.matches(make_info(1, 10, hng::EventType::SYSCALL_EVENT, 0,
                                         0, "nginx:1.25-alpine")),
          "~=：以该前缀开头的标签应命中（更长标签）");
    CHECK(!nginx_prefix.matches(redis), "~=：不以该前缀开头不命中");
    CHECK(!nginx_prefix.matches(unsettled), "~=：空标签不命中该前缀");

    // 集合中的取值不必都是标签的前缀：较短的前缀仍须命中。单次 lower_bound
    // 会落在 "abcx"（它大于 "abcdef" 且不是前缀），从而漏掉 "ab"
    const hng::FilterExpr ab_abcx =
        atom(hng::FilterField::ROLE_LABEL, hng::FilterCompare::PREFIX, {},
             {"ab", "abcx"});
    CHECK(ab_abcx.matches(
              make_info(1, 10, hng::EventType::SYSCALL_EVENT, 0, 0, "abcdef")),
          "~=：集合中较短的前缀也应命中（单次 lower_bound 会漏）");
    CHECK(!atom(hng::FilterField::ROLE_LABEL, hng::FilterCompare::PREFIX, {},
                {"abcx"})
               .matches(make_info(1, 10, hng::EventType::SYSCALL_EVENT, 0, 0,
                                  "abcdef")),
          "~=：集合中没有该标签的前缀时不命中");

    // PREFIX 只对 ROLE_LABEL 有效：数值字段上的该组合在求值层不求值
    CHECK(!atom(hng::FilterField::PID, hng::FilterCompare::PREFIX, {7})
               .matches(make_info(7, 70, hng::EventType::SYSCALL_EVENT, 0, 0)),
          "PREFIX 用于数值字段是非法组合，不应命中");

    // 0 与空串在 not 下仍是字面值
    const hng::FilterExpr not_unsettled_role = hng::FilterExpr::make_not(
        atom(hng::FilterField::ROLE_ID, hng::FilterCompare::EQ, {0}));
    CHECK(!not_unsettled_role.matches(unsettled), "not roleID=0 不应命中未落定");
    CHECK(not_unsettled_role.matches(nginx), "not roleID=0 应命中已落定");

    const hng::FilterExpr not_empty_label = hng::FilterExpr::make_not(
        atom(hng::FilterField::ROLE_LABEL, hng::FilterCompare::EQ, {}, {""}));
    CHECK(!not_empty_label.matches(unsettled), "not role=\"\" 不应命中空标签");
    CHECK(not_empty_label.matches(nginx), "not role=\"\" 应命中非空标签");

    const hng::FilterExpr not_nginx_label = hng::FilterExpr::make_not(
        atom(hng::FilterField::ROLE_LABEL, hng::FilterCompare::EQ, {},
             {"nginx:1.25"}));
    CHECK(!not_nginx_label.matches(nginx), "not role=nginx 不应命中该标签");
    CHECK(not_nginx_label.matches(unsettled),
          "not role=nginx 会命中未落定（空标签），排除需配合 roleID!=0");
}

void run_parent_and_subtype_atoms()
{
    const hng::RuntimeInformation exec_child = make_info(
        7, 70, hng::EventType::SYSCALL_EVENT, 0, 0, "", hng::Subtype::EXEC, 900);
    const hng::RuntimeInformation memory_child = make_info(
        8, 80, hng::EventType::SYSCALL_EVENT, 0, 0, "", hng::Subtype::MEMORY, 0);

    CHECK(atom(hng::FilterField::PPID, hng::FilterCompare::EQ, {900})
              .matches(exec_child),
          "PPID 原子应取事件发生时刻的父进程 pid");
    CHECK(!atom(hng::FilterField::PPID, hng::FilterCompare::EQ, {901})
               .matches(exec_child),
          "父进程 pid 不在集合中不应命中");
    CHECK(atom(hng::FilterField::PPID, hng::FilterCompare::EQ, {0})
              .matches(memory_child),
          "ppid=0 是合法取值，应能字面命中");
    CHECK(!atom(hng::FilterField::PPID, hng::FilterCompare::EQ, {0})
               .matches(exec_child),
          "ppid=0 不应命中父进程已存在的进程");
    CHECK(atom(hng::FilterField::PPID, hng::FilterCompare::NE, {0})
              .matches(exec_child),
          "PPID != 0 应命中父进程已存在的进程");

    CHECK(atom(hng::FilterField::SUBTYPE, hng::FilterCompare::EQ, {2})
              .matches(exec_child),
          "SUBTYPE 原子应取语义子类型");
    CHECK(!atom(hng::FilterField::SUBTYPE, hng::FilterCompare::EQ, {1})
               .matches(exec_child),
          "语义子类型不在集合中不应命中");
    CHECK(atom(hng::FilterField::SUBTYPE, hng::FilterCompare::EQ, {6})
              .matches(memory_child),
          "MEMORY 事件应被 6 命中");
    CHECK(atom(hng::FilterField::SUBTYPE, hng::FilterCompare::NE, {1})
              .matches(memory_child),
          "SUBTYPE != 1 应命中非进程生命周期事件");
}

void run_expressions_intersect_dimensions()
{
    RuntimeInfoFilter filter;
    filter.set_process({7})
        .add_expression(
            atom(hng::FilterField::SUBTYPE, hng::FilterCompare::EQ, {2}))
        .add_expression(
            atom(hng::FilterField::ROLE_ID, hng::FilterCompare::EQ, {3}));

    CHECK(filter.should_take(make_info(7, 70, hng::EventType::SYSCALL_EVENT, 3, 0,
                                       "", hng::Subtype::EXEC)),
          "维度与各表达式全中应命中");
    CHECK(!filter.should_take(make_info(8, 80, hng::EventType::SYSCALL_EVENT, 3,
                                        0, "", hng::Subtype::EXEC)),
          "维度不中即不命中");
    CHECK(!filter.should_take(make_info(7, 70, hng::EventType::SYSCALL_EVENT, 3,
                                        0, "", hng::Subtype::PROCESS)),
          "表达式其一不中即不命中");
    CHECK(!filter.should_take(make_info(7, 70, hng::EventType::SYSCALL_EVENT, 4,
                                        0, "", hng::Subtype::EXEC)),
          "表达式其二不中即不命中");
}

void run_default_expression_is_true()
{
    const hng::FilterExpr take_all;
    CHECK(take_all.matches(make_info(1, 10, hng::EventType::SYSCALL_EVENT, 0, 0)),
          "默认构造的表达式恒真");
    CHECK(take_all.matches(make_info(99, 990, hng::EventType::SYSCALL_EVENT, 7, 8,
                                     "nginx:1.25", hng::Subtype::KERNEL, 5)),
          "默认构造的表达式恒真（任意信息）");

    RuntimeInfoFilter filter;
    filter.set_process({7}).add_expression(hng::FilterExpr{});
    CHECK(
        filter.should_take(make_info(7, 70, hng::EventType::SYSCALL_EVENT, 0, 0)),
        "追加恒真表达式不改变结果");
}

void run_copy_keeps_expressions()
{
    RuntimeInfoFilter filter;
    filter.set_process({7}).add_expression(
        atom(hng::FilterField::SUBTYPE, hng::FilterCompare::EQ, {2}));

    const RuntimeInfoFilter copy = filter;
    CHECK(copy.should_take(make_info(7, 70, hng::EventType::SYSCALL_EVENT, 0, 0,
                                     "", hng::Subtype::EXEC)),
          "拷贝应保持表达式");
    CHECK(!copy.should_take(make_info(7, 70, hng::EventType::SYSCALL_EVENT, 0, 0,
                                      "", hng::Subtype::PROCESS)),
          "拷贝应保持表达式（语义子类型）");
    CHECK(!copy.should_take(make_info(8, 80, hng::EventType::SYSCALL_EVENT, 0, 0,
                                      "", hng::Subtype::EXEC)),
          "拷贝应保持维度");
}

}  // namespace

int main()
{
    run_take_all();
    run_empty_dimension_is_unlimited();
    run_process_dimension();
    run_role_dimension();
    run_role_label_dimension();
    run_role_label_only();
    run_context_dimension();
    run_etype_dimension();
    run_subtype_dimension();
    run_tid_dimension();
    run_task_kind_dimension();
    run_corr_dimension();
    run_origin_pid_and_context_dimensions();
    run_origin_role_dimension();
    run_new_field_atoms();
    run_dimensions_are_intersected();
    run_zero_is_literal();
    run_copyable();
    run_unordered_duplicates_are_sorted();
    run_expression_logic();
    run_expression_compare_semantics();
    run_parent_and_subtype_atoms();
    run_expressions_intersect_dimensions();
    run_default_expression_is_true();
    run_copy_keeps_expressions();

    if (g_fail) {
        std::fprintf(stderr, "TOTAL FAILURES: %d\n", g_fail);
        return 1;
    }
    std::printf("ALL PASS\n");
    return 0;
}
