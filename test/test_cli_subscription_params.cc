/**
 * @file test_cli_subscription_params.cc
 * @brief 订阅参数 → RuntimeInfoFilter 的表驱动单测
 * @details
 * 纯值对象，无 IO / 无协程。覆盖：
 *  - 空请求为全选；
 *  - -t（语义子类型）单值与多值：维度之内取并集；
 *  - -i 的各维度：角色 / 上下文 / 进程同样是并集；
 *  - 角色维度含 roleID 与 roleLabel 两组，两组之间取并集；
 *  - 维度之间取交集；
 *  - roleID 的 0 只命中未落定的归属；
 *  - 布尔表达式：各字段的 atom、NE、role 标签的 PREFIX、and/or/not 与嵌套；
 *  - 表达式与 -i / -t 取交；
 *  - 表达式的非法节点、非法取值与节点 / 深度 / 取值数上限被拒绝。
 * @author red-shinku
 * @date 2026.10.16
 */

#include "agent/cli_server/src/filter_conversion.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <proto/cli_service.pb.h>

#include "agent/event_data/include/runtime_event.hpp"

namespace {

int g_fail = 0;

#define CHECK(cond, msg)                                                         \
    do {                                                                         \
        if (!(cond)) {                                                           \
            ++g_fail;                                                            \
            std::fprintf(stderr, "[FAIL] %s:%d  %s\n", __FILE__, __LINE__, msg); \
        }                                                                        \
    } while (0)

using hng::clisv::filter_atom;
using hng::clisv::filter_expr;
using hng::clisv::ReceiveEventRequest;

hng::RuntimeInformation make_info(uint32_t pid, hng::EventType etype,
                                  uint32_t roleID, uint32_t contextID,
                                  hng::role_label_t roleLabel     = {},
                                  uint32_t ppid                   = 0,
                                  hng::Subtype subtype = hng::Subtype::UNKNOWN)
{
    hng::RuntimeInformation info;
    info.process   = hng::Process{pid, pid * 10};
    info.parent    = hng::Process{ppid, ppid * 10};
    info.etype     = etype;
    info.subtype   = subtype;
    info.roleID    = roleID;
    info.roleLabel = roleLabel;
    info.contextID = contextID;
    return info;
}

hng::RuntimeInformation make_extended_info(
    uint32_t pid, hng::EventType etype, uint32_t roleID, uint32_t contextID,
    hng::role_label_t roleLabel, uint32_t tid, hng::TaskKind taskKind,
    uint64_t corrID, hng::CorrKind corrKind, uint32_t originPid,
    uint32_t originRoleID, hng::role_label_t originRoleLabel,
    uint32_t originContextID)
{
    hng::RuntimeInformation info =
        make_info(pid, etype, roleID, contextID, std::move(roleLabel));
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

struct Case {
    const char* name;
    std::function<void(ReceiveEventRequest&)> build;
    hng::RuntimeInformation info;
    bool expect;
};

/// 转换失败即视为非法，不需要期望信息
struct InvalidCase {
    const char* name;
    std::function<void(ReceiveEventRequest&)> build;
};

/// -t 的取值：语义子类型集合原样落进过滤器
void add_subtypes(ReceiveEventRequest& request,
                  std::initializer_list<hng::clisv::Subtype> subtypes)
{
    for (const hng::clisv::Subtype subtype : subtypes) {
        request.add_subtype(subtype);
    }
}

/// -i 的角色维度（按 roleID）
void add_roles(ReceiveEventRequest& request, std::initializer_list<uint32_t> ids)
{
    for (const uint32_t id : ids) {
        request.mutable_info()->add_roleid(id);
    }
}

/// -i 的角色维度（按标签）
void add_role_labels(ReceiveEventRequest& request,
                     std::initializer_list<const char*> labels)
{
    for (const char* label : labels) {
        request.mutable_info()->add_rolelabel(label);
    }
}

/// 构造数值字段的 atom
filter_atom number_atom(hng::clisv::FilterField field,
                        hng::clisv::FilterCompare compare,
                        std::initializer_list<uint32_t> values)
{
    filter_atom atom;
    atom.set_field(field);
    atom.set_compare(compare);
    for (const uint32_t value : values) {
        atom.add_numbers(value);
    }
    return atom;
}

/// 构造 role/originRole 标签的 atom
filter_atom label_atom(hng::clisv::FilterCompare compare,
                       std::initializer_list<const char*> values,
                       bool origin = false)
{
    filter_atom atom;
    atom.set_field(origin ? hng::clisv::FILTER_FIELD_ORIGIN_ROLE_LABEL
                          : hng::clisv::FILTER_FIELD_ROLE_LABEL);
    atom.set_compare(compare);
    for (const char* value : values) {
        atom.add_strings(value);
    }
    return atom;
}

/// 构造 corrID 的 u64 atom
filter_atom number64_atom(hng::clisv::FilterField field,
                          hng::clisv::FilterCompare compare,
                          std::initializer_list<uint64_t> values)
{
    filter_atom atom;
    atom.set_field(field);
    atom.set_compare(compare);
    for (const uint64_t value : values) {
        atom.add_numbers64(value);
    }
    return atom;
}

/// 把 atom 包成表达式
filter_expr atom_expr(filter_atom atom)
{
    filter_expr expr;
    *expr.mutable_atom() = std::move(atom);
    return expr;
}

/// 数值字段的原子表达式
filter_expr numeric(hng::clisv::FilterField field,
                    hng::clisv::FilterCompare compare,
                    std::initializer_list<uint32_t> values)
{
    return atom_expr(number_atom(field, compare, values));
}

/// role 标签的原子表达式
filter_expr label(hng::clisv::FilterCompare compare,
                  std::initializer_list<const char*> values)
{
    return atom_expr(label_atom(compare, values));
}

/// originRole 标签的原子表达式
filter_expr origin_label(hng::clisv::FilterCompare compare,
                         std::initializer_list<const char*> values)
{
    return atom_expr(label_atom(compare, values, true));
}

/// corrID 的 u64 原子表达式
filter_expr numeric64(hng::clisv::FilterField field,
                      hng::clisv::FilterCompare compare,
                      std::initializer_list<uint64_t> values)
{
    return atom_expr(number64_atom(field, compare, values));
}

/// 逻辑节点；操作数原样搬入
filter_expr logic_expr(hng::clisv::FilterLogic logic,
                       std::vector<filter_expr> operands)
{
    filter_expr expr;
    hng::clisv::filter_operands* node = expr.mutable_logic();
    node->set_logic(logic);
    for (filter_expr& operand : operands) {
        *node->add_operands() = std::move(operand);
    }
    return expr;
}

filter_expr and_expr(std::vector<filter_expr> operands)
{
    return logic_expr(hng::clisv::FILTER_LOGIC_AND, std::move(operands));
}

filter_expr or_expr(std::vector<filter_expr> operands)
{
    return logic_expr(hng::clisv::FILTER_LOGIC_OR, std::move(operands));
}

filter_expr not_expr(filter_expr operand)
{
    return logic_expr(hng::clisv::FILTER_LOGIC_NOT, {std::move(operand)});
}

/// 表达式取值：type / subtype 用底层枚举的数值
constexpr uint32_t kTypeSyscall =
    static_cast<uint32_t>(hng::EventType::SYSCALL_EVENT);
constexpr uint32_t kSubtypeExec   = static_cast<uint32_t>(hng::Subtype::EXEC);
constexpr uint32_t kSubtypeKernel = static_cast<uint32_t>(hng::Subtype::KERNEL);

const std::vector<Case>& cases()
{
    static const std::vector<Case> table{
        {"空请求为全选", [](ReceiveEventRequest&) {},
         make_info(1, hng::EventType::SYSCALL_EVENT, 9, 9), true},

        {"-t 单值命中该子类型",
         [](ReceiveEventRequest& r) {
             add_subtypes(r, {hng::clisv::SUBTYPE_FILE});
         },
         make_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, {}, 0,
                   hng::Subtype::FILE),
         true},
        {"-t 单值不命中其他子类型",
         [](ReceiveEventRequest& r) {
             add_subtypes(r, {hng::clisv::SUBTYPE_FILE});
         },
         make_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, {}, 0,
                   hng::Subtype::PROCESS),
         false},
        {"-t 多值取并集（命中之一）",
         [](ReceiveEventRequest& r) {
             add_subtypes(r,
                          {hng::clisv::SUBTYPE_FILE, hng::clisv::SUBTYPE_KERNEL});
         },
         make_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, {}, 0,
                   hng::Subtype::FILE),
         true},
        {"-t 多值取并集（都不命中）",
         [](ReceiveEventRequest& r) {
             add_subtypes(r,
                          {hng::clisv::SUBTYPE_FILE, hng::clisv::SUBTYPE_KERNEL});
         },
         make_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, {}, 0,
                   hng::Subtype::PROCESS),
         false},

        {"-i roleID 多值取并集（命中之一）",
         [](ReceiveEventRequest& r) { add_roles(r, {7, 8}); },
         make_info(1, hng::EventType::SYSCALL_EVENT, 8, 0), true},
        {"-i roleID 多值取并集（都不命中）",
         [](ReceiveEventRequest& r) { add_roles(r, {7, 8}); },
         make_info(1, hng::EventType::SYSCALL_EVENT, 9, 0), false},
        {"-i roleID=0 只命中未落定的归属",
         [](ReceiveEventRequest& r) { add_roles(r, {0}); },
         make_info(1, hng::EventType::SYSCALL_EVENT, 0, 0), true},
        {"-i roleID=0 不命中已落定的归属",
         [](ReceiveEventRequest& r) { add_roles(r, {0}); },
         make_info(1, hng::EventType::SYSCALL_EVENT, 3, 0), false},

        {"-i roleLabel 命中集合成员",
         [](ReceiveEventRequest& r) { add_role_labels(r, {"nginx:1.25"}); },
         make_info(1, hng::EventType::SYSCALL_EVENT, 9, 0, "nginx:1.25"), true},
        {"-i roleLabel 不命中集合之外",
         [](ReceiveEventRequest& r) { add_role_labels(r, {"nginx:1.25"}); },
         make_info(1, hng::EventType::SYSCALL_EVENT, 9, 0, "redis:7"), false},
        {"-i roleLabel 不命中未落定的归属",
         [](ReceiveEventRequest& r) { add_role_labels(r, {"nginx:1.25"}); },
         make_info(1, hng::EventType::SYSCALL_EVENT, 0, 0), false},
        {"-i roleID 与 roleLabel 取并集",
         [](ReceiveEventRequest& r) {
             add_roles(r, {7});
             add_role_labels(r, {"nginx:1.25"});
         },
         make_info(1, hng::EventType::SYSCALL_EVENT, 8, 0, "nginx:1.25"), true},

        {"-i contextID 命中集合成员",
         [](ReceiveEventRequest& r) { r.mutable_info()->add_contextid(3); },
         make_info(1, hng::EventType::SYSCALL_EVENT, 0, 3), true},
        {"-i contextID 不命中集合之外",
         [](ReceiveEventRequest& r) { r.mutable_info()->add_contextid(3); },
         make_info(1, hng::EventType::SYSCALL_EVENT, 0, 4), false},

        {"-i pid 命中集合成员",
         [](ReceiveEventRequest& r) {
             r.mutable_info()->add_pid(1001);
             r.mutable_info()->add_pid(2002);
         },
         make_info(2002, hng::EventType::SYSCALL_EVENT, 0, 0), true},
        {"-i pid 不命中集合之外",
         [](ReceiveEventRequest& r) {
             r.mutable_info()->add_pid(1001);
             r.mutable_info()->add_pid(2002);
         },
         make_info(3003, hng::EventType::SYSCALL_EVENT, 0, 0), false},

        {"维度之间取交集：两者全中",
         [](ReceiveEventRequest& r) {
             add_subtypes(r, {hng::clisv::SUBTYPE_FILE});
             add_roles(r, {7});
         },
         make_info(1, hng::EventType::SYSCALL_EVENT, 7, 0, {}, 0,
                   hng::Subtype::FILE),
         true},
        {"维度之间取交集：仅语义子类型不符",
         [](ReceiveEventRequest& r) {
             add_subtypes(r, {hng::clisv::SUBTYPE_FILE});
             add_roles(r, {7});
         },
         make_info(1, hng::EventType::SYSCALL_EVENT, 7, 0, {}, 0,
                   hng::Subtype::PROCESS),
         false},
        {"维度之间取交集：仅角色不符",
         [](ReceiveEventRequest& r) {
             add_subtypes(r, {hng::clisv::SUBTYPE_FILE});
             add_roles(r, {7});
         },
         make_info(1, hng::EventType::SYSCALL_EVENT, 8, 0, {}, 0,
                   hng::Subtype::FILE),
         false},

        {"-i tid 命中集合成员",
         [](ReceiveEventRequest& r) {
             r.mutable_info()->add_tid(200);
             r.mutable_info()->add_tid(300);
         },
         make_extended_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, "", 300,
                            hng::TaskKind::USER, 0, hng::CorrKind::NONE, 0, 0,
                            "", 0),
         true},
        {"-i tid 不命中集合之外",
         [](ReceiveEventRequest& r) { r.mutable_info()->add_tid(200); },
         make_extended_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, "", 201,
                            hng::TaskKind::USER, 0, hng::CorrKind::NONE, 0, 0,
                            "", 0),
         false},

        {"-i taskKind 命中集合成员",
         [](ReceiveEventRequest& r) {
             r.mutable_info()->add_task_kind(
                 hng::clisv::TASK_KIND_KTHREAD);
         },
         make_extended_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, "", 1,
                            hng::TaskKind::KTHREAD, 0,
                            hng::CorrKind::NONE, 0, 0, "", 0),
         true},
        {"-i taskKind 不命中集合之外",
         [](ReceiveEventRequest& r) {
             r.mutable_info()->add_task_kind(
                 hng::clisv::TASK_KIND_KTHREAD);
         },
         make_extended_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, "", 1,
                            hng::TaskKind::IO_WORKER, 0,
                            hng::CorrKind::NONE, 0, 0, "", 0),
         false},

        {"-i corrID 命中大于 UINT32_MAX 的 u64",
         [](ReceiveEventRequest& r) {
             r.mutable_info()->add_corr_id(0x1'0000'0001ULL);
         },
         make_extended_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, "", 1,
                            hng::TaskKind::USER, 0x1'0000'0001ULL,
                            hng::CorrKind::WORK_ITEM, 0, 0, "", 0),
         true},
        {"-i corrID 不命中集合之外",
         [](ReceiveEventRequest& r) {
             r.mutable_info()->add_corr_id(0x1'0000'0001ULL);
         },
         make_extended_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, "", 1,
                            hng::TaskKind::USER, 0x1'0000'0002ULL,
                            hng::CorrKind::WORK_ITEM, 0, 0, "", 0),
         false},

        {"-i originPid 取 corr.initiator.pid",
         [](ReceiveEventRequest& r) {
             r.mutable_info()->add_origin_pid(555);
         },
         make_extended_info(555, hng::EventType::SYSCALL_EVENT, 0, 0, "", 1,
                            hng::TaskKind::USER, 0, hng::CorrKind::NONE, 556,
                            0, "", 0),
         false},
        {"-i originPid 命中发起者而非主体",
         [](ReceiveEventRequest& r) {
             r.mutable_info()->add_origin_pid(556);
         },
         make_extended_info(555, hng::EventType::SYSCALL_EVENT, 0, 0, "", 1,
                            hng::TaskKind::USER, 0, hng::CorrKind::NONE, 556,
                            0, "", 0),
         true},

        {"-i originRoleID 与 originRole 取并集",
         [](ReceiveEventRequest& r) {
             r.mutable_info()->add_origin_role_id(7);
             r.mutable_info()->add_origin_role_label("nginx:1.25");
         },
         make_extended_info(1, hng::EventType::SYSCALL_EVENT, 9, 0, "subject",
                            1, hng::TaskKind::USER, 0, hng::CorrKind::NONE,
                            555, 8, "nginx:1.25", 0),
         true},
        {"-i originContextID 命中发起者上下文",
         [](ReceiveEventRequest& r) {
             r.mutable_info()->add_origin_context_id(9);
         },
         make_extended_info(1, hng::EventType::SYSCALL_EVENT, 0, 3, "", 1,
                            hng::TaskKind::USER, 0, hng::CorrKind::NONE, 555,
                            0, "", 9),
         true},
        {"-i 主体角色命中但发起者角色不命中时必须拒绝",
         [](ReceiveEventRequest& r) {
             add_roles(r, {42});
             r.mutable_info()->add_origin_role_id(7);
         },
         make_extended_info(1, hng::EventType::SYSCALL_EVENT, 42, 0, "", 1,
                            hng::TaskKind::USER, 0, hng::CorrKind::NONE, 555,
                            8, "", 0),
         false},
    };
    return table;
}

const std::vector<Case>& expression_cases()
{
    static const std::vector<Case> table = [] {
        const filter_expr type_syscall =
            numeric(hng::clisv::FILTER_FIELD_TYPE, hng::clisv::FILTER_COMPARE_EQ,
                    {kTypeSyscall});
        const filter_expr subtype_exec =
            numeric(hng::clisv::FILTER_FIELD_SUBTYPE,
                    hng::clisv::FILTER_COMPARE_EQ, {kSubtypeExec});
        const filter_expr pid_1001_2002 =
            numeric(hng::clisv::FILTER_FIELD_PID, hng::clisv::FILTER_COMPARE_EQ,
                    {1001, 2002});
        const filter_expr pid_1001 = numeric(
            hng::clisv::FILTER_FIELD_PID, hng::clisv::FILTER_COMPARE_EQ, {1001});
        const filter_expr ppid_4321 = numeric(
            hng::clisv::FILTER_FIELD_PPID, hng::clisv::FILTER_COMPARE_EQ, {4321});
        const filter_expr ppid_0 = numeric(hng::clisv::FILTER_FIELD_PPID,
                                           hng::clisv::FILTER_COMPARE_EQ, {0});
        const filter_expr role_id_7_8 =
            numeric(hng::clisv::FILTER_FIELD_ROLE_ID,
                    hng::clisv::FILTER_COMPARE_EQ, {7, 8});
        const filter_expr role_id_0 = numeric(hng::clisv::FILTER_FIELD_ROLE_ID,
                                              hng::clisv::FILTER_COMPARE_EQ, {0});
        const filter_expr subtype_kernel =
            numeric(hng::clisv::FILTER_FIELD_SUBTYPE,
                    hng::clisv::FILTER_COMPARE_EQ, {kSubtypeKernel});
        const filter_expr role_nginx =
            label(hng::clisv::FILTER_COMPARE_EQ, {"nginx:1.25"});
        const filter_expr context_id_3 =
            numeric(hng::clisv::FILTER_FIELD_CONTEXT_ID,
                    hng::clisv::FILTER_COMPARE_EQ, {3});
        const filter_expr pid_ne_1001_2002 =
            numeric(hng::clisv::FILTER_FIELD_PID, hng::clisv::FILTER_COMPARE_NE,
                    {1001, 2002});
        const filter_expr role_ne_nginx =
            label(hng::clisv::FILTER_COMPARE_NE, {"nginx:1.25"});
        const filter_expr role_prefix =
            label(hng::clisv::FILTER_COMPARE_PREFIX, {"nginx:", "redis:"});
        const filter_expr tid_123 = numeric(
            hng::clisv::FILTER_FIELD_TID, hng::clisv::FILTER_COMPARE_EQ, {123});
        const filter_expr task_kind_kthread =
            numeric(hng::clisv::FILTER_FIELD_TASK_KIND,
                    hng::clisv::FILTER_COMPARE_EQ, {1});
        const filter_expr corr_id_u64 =
            numeric64(hng::clisv::FILTER_FIELD_CORR_ID,
                      hng::clisv::FILTER_COMPARE_EQ, {0x1'0000'0001ULL});
        const filter_expr corr_kind_ktask =
            numeric(hng::clisv::FILTER_FIELD_CORR_KIND,
                    hng::clisv::FILTER_COMPARE_EQ, {4});
        const filter_expr origin_pid_555 =
            numeric(hng::clisv::FILTER_FIELD_ORIGIN_PID,
                    hng::clisv::FILTER_COMPARE_EQ, {555});
        const filter_expr origin_role_id_7 =
            numeric(hng::clisv::FILTER_FIELD_ORIGIN_ROLE_ID,
                    hng::clisv::FILTER_COMPARE_EQ, {7});
        const filter_expr origin_role_prefix =
            origin_label(hng::clisv::FILTER_COMPARE_PREFIX, {"nginx"});
        const filter_expr origin_context_id_9 =
            numeric(hng::clisv::FILTER_FIELD_ORIGIN_CONTEXT_ID,
                    hng::clisv::FILTER_COMPARE_EQ, {9});
        const filter_expr subtype_exec_and_pid_1001 =
            and_expr({subtype_exec, pid_1001});
        const filter_expr pid_1001_or_subtype_exec =
            or_expr({pid_1001, subtype_exec});
        const filter_expr not_subtype_exec = not_expr(subtype_exec);
        const filter_expr not_subtype_exec_or_pid_1001 =
            not_expr(or_expr({subtype_exec, pid_1001}));

        const auto set = [](filter_expr expr) {
            return [expr = std::move(expr)](ReceiveEventRequest& r) {
                *r.mutable_expr() = expr;
            };
        };

        return std::vector<Case>{
            {"表达式 atom：type 命中", set(type_syscall),
             make_info(1, hng::EventType::SYSCALL_EVENT, 0, 0), true},

            {"表达式 atom：subtype 命中", set(subtype_exec),
             make_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, {}, 0,
                       hng::Subtype::EXEC),
             true},
            {"表达式 atom：subtype 不命中", set(subtype_exec),
             make_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, {}, 0,
                       hng::Subtype::PROCESS),
             false},
            {"表达式 atom：subtype=8 命中 kernel 事件", set(subtype_kernel),
             make_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, {}, 0,
                       hng::Subtype::KERNEL),
             true},

            {"表达式 atom：pid 命中", set(pid_1001_2002),
             make_info(2002, hng::EventType::SYSCALL_EVENT, 0, 0), true},
            {"表达式 atom：pid 不命中", set(pid_1001_2002),
             make_info(3003, hng::EventType::SYSCALL_EVENT, 0, 0), false},

            {"表达式 atom：ppid 命中", set(ppid_4321),
             make_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, {}, 4321), true},
            {"表达式 atom：ppid 不命中", set(ppid_4321),
             make_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, {}, 0), false},
            {"表达式 atom：ppid=0 命中", set(ppid_0),
             make_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, {}, 0), true},

            {"表达式 atom：roleID 命中", set(role_id_7_8),
             make_info(1, hng::EventType::SYSCALL_EVENT, 8, 0), true},
            {"表达式 atom：roleID 不命中", set(role_id_7_8),
             make_info(1, hng::EventType::SYSCALL_EVENT, 9, 0), false},
            {"表达式 atom：roleID=0 命中未落定", set(role_id_0),
             make_info(1, hng::EventType::SYSCALL_EVENT, 0, 0), true},

            {"表达式 atom：roleLabel 命中", set(role_nginx),
             make_info(1, hng::EventType::SYSCALL_EVENT, 9, 0, "nginx:1.25"),
             true},
            {"表达式 atom：roleLabel 不命中", set(role_nginx),
             make_info(1, hng::EventType::SYSCALL_EVENT, 9, 0, "redis:7"), false},

            {"表达式 atom：contextID 命中", set(context_id_3),
             make_info(1, hng::EventType::SYSCALL_EVENT, 0, 3), true},
            {"表达式 atom：contextID 不命中", set(context_id_3),
             make_info(1, hng::EventType::SYSCALL_EVENT, 0, 4), false},

            {"表达式 NE：pid 不在集合内命中", set(pid_ne_1001_2002),
             make_info(3003, hng::EventType::SYSCALL_EVENT, 0, 0), true},
            {"表达式 NE：pid 在集合内不命中", set(pid_ne_1001_2002),
             make_info(2002, hng::EventType::SYSCALL_EVENT, 0, 0), false},
            {"表达式 NE：roleLabel 不等于命中", set(role_ne_nginx),
             make_info(1, hng::EventType::SYSCALL_EVENT, 9, 0, "redis:7"), true},
            {"表达式 NE：roleLabel 等于不命中", set(role_ne_nginx),
             make_info(1, hng::EventType::SYSCALL_EVENT, 9, 0, "nginx:1.25"),
             false},

            {"表达式 PREFIX：roleLabel 前缀命中", set(role_prefix),
             make_info(1, hng::EventType::SYSCALL_EVENT, 9, 0, "nginx:1.25"),
             true},
            {"表达式 PREFIX：roleLabel 前缀不命中", set(role_prefix),
             make_info(1, hng::EventType::SYSCALL_EVENT, 9, 0, "postgres:16"),
             false},

            {"表达式 atom：tid 命中", set(tid_123),
             make_extended_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, "", 123,
                                hng::TaskKind::USER, 0, hng::CorrKind::NONE,
                                0, 0, "", 0),
             true},
            {"表达式 atom：tid 不命中", set(tid_123),
             make_extended_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, "", 124,
                                hng::TaskKind::USER, 0, hng::CorrKind::NONE,
                                0, 0, "", 0),
             false},
            {"表达式 atom：taskKind 命中", set(task_kind_kthread),
             make_extended_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, "", 1,
                                hng::TaskKind::KTHREAD, 0,
                                hng::CorrKind::NONE, 0, 0, "", 0),
             true},
            {"表达式 atom：taskKind 不命中", set(task_kind_kthread),
             make_extended_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, "", 1,
                                hng::TaskKind::USER, 0, hng::CorrKind::NONE,
                                0, 0, "", 0),
             false},
            {"表达式 atom：corrID 以 numbers64 命中 u64", set(corr_id_u64),
             make_extended_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, "", 1,
                                hng::TaskKind::USER, 0x1'0000'0001ULL,
                                hng::CorrKind::WORK_ITEM, 0, 0, "", 0),
             true},
            {"表达式 atom：corrID 不命中", set(corr_id_u64),
             make_extended_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, "", 1,
                                hng::TaskKind::USER, 0x1'0000'0002ULL,
                                hng::CorrKind::WORK_ITEM, 0, 0, "", 0),
             false},
            {"表达式 atom：corrKind 命中", set(corr_kind_ktask),
             make_extended_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, "", 1,
                                hng::TaskKind::USER, 0, hng::CorrKind::KTASK,
                                0, 0, "", 0),
             true},
            {"表达式 atom：originPid 命中发起者", set(origin_pid_555),
             make_extended_info(42, hng::EventType::SYSCALL_EVENT, 0, 0, "", 1,
                                hng::TaskKind::USER, 0, hng::CorrKind::NONE,
                                555, 0, "", 0),
             true},
            {"表达式 atom：originRoleID 命中发起者", set(origin_role_id_7),
             make_extended_info(42, hng::EventType::SYSCALL_EVENT, 7, 0, "", 1,
                                hng::TaskKind::USER, 0, hng::CorrKind::NONE,
                                555, 7, "", 0),
             true},
            {"表达式 atom：originRole 前缀命中", set(origin_role_prefix),
             make_extended_info(42, hng::EventType::SYSCALL_EVENT, 0, 0, "", 1,
                                hng::TaskKind::USER, 0, hng::CorrKind::NONE,
                                555, 8, "nginx:1.25", 0),
             true},
            {"表达式 atom：originContextID 命中", set(origin_context_id_9),
             make_extended_info(42, hng::EventType::SYSCALL_EVENT, 0, 3, "", 1,
                                hng::TaskKind::USER, 0, hng::CorrKind::NONE,
                                555, 0, "", 9),
             true},

            {"表达式 AND：两原子均命中", set(subtype_exec_and_pid_1001),
             make_info(1001, hng::EventType::SYSCALL_EVENT, 0, 0, {}, 0,
                       hng::Subtype::EXEC),
             true},
            {"表达式 AND：仅一原子命中", set(subtype_exec_and_pid_1001),
             make_info(3003, hng::EventType::SYSCALL_EVENT, 0, 0, {}, 0,
                       hng::Subtype::EXEC),
             false},

            {"表达式 OR：任一原子命中", set(pid_1001_or_subtype_exec),
             make_info(3003, hng::EventType::SYSCALL_EVENT, 0, 0, {}, 0,
                       hng::Subtype::EXEC),
             true},
            {"表达式 OR：两原子均不命中", set(pid_1001_or_subtype_exec),
             make_info(3003, hng::EventType::SYSCALL_EVENT, 0, 0, {}, 0,
                       hng::Subtype::PROCESS),
             false},

            {"表达式 NOT：原子不成立时命中", set(not_subtype_exec),
             make_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, {}, 0,
                       hng::Subtype::PROCESS),
             true},
            {"表达式 NOT：原子成立时不命中", set(not_subtype_exec),
             make_info(1, hng::EventType::SYSCALL_EVENT, 0, 0, {}, 0,
                       hng::Subtype::EXEC),
             false},

            {"表达式嵌套：not (A or B) 命中", set(not_subtype_exec_or_pid_1001),
             make_info(3003, hng::EventType::SYSCALL_EVENT, 0, 0, {}, 0,
                       hng::Subtype::PROCESS),
             true},
            {"表达式嵌套：not (A or B) 不命中", set(not_subtype_exec_or_pid_1001),
             make_info(1001, hng::EventType::SYSCALL_EVENT, 0, 0, {}, 0,
                       hng::Subtype::PROCESS),
             false},

            {"表达式与 -i 取交：均命中",
             [pid_1001](ReceiveEventRequest& r) {
                 r.mutable_info()->add_pid(1001);
                 *r.mutable_expr() = pid_1001;
             },
             make_info(1001, hng::EventType::SYSCALL_EVENT, 0, 0), true},
            {"表达式与 -i 取交：仅 -i 不命中",
             [pid_1001](ReceiveEventRequest& r) {
                 r.mutable_info()->add_pid(2002);
                 *r.mutable_expr() = pid_1001;
             },
             make_info(1001, hng::EventType::SYSCALL_EVENT, 0, 0), false},

            {"表达式与 -t 取交：均命中",
             [pid_1001](ReceiveEventRequest& r) {
                 add_subtypes(r, {hng::clisv::SUBTYPE_FILE});
                 *r.mutable_expr() = pid_1001;
             },
             make_info(1001, hng::EventType::SYSCALL_EVENT, 0, 0, {}, 0,
                       hng::Subtype::FILE),
             true},
            {"表达式与 -t 取交：仅 -t 不命中",
             [pid_1001](ReceiveEventRequest& r) {
                 add_subtypes(r, {hng::clisv::SUBTYPE_FILE});
                 *r.mutable_expr() = pid_1001;
             },
             make_info(1001, hng::EventType::SYSCALL_EVENT, 0, 0, {}, 0,
                       hng::Subtype::PROCESS),
             false},
        };
    }();
    return table;
}

const std::vector<InvalidCase>& invalid_cases()
{
    static const std::vector<InvalidCase> table = [] {
        std::vector<InvalidCase> cases;

        cases.push_back({"非法：表达式未设置 node", [](ReceiveEventRequest& r) {
                             *r.mutable_expr() = filter_expr{};
                         }});

        cases.push_back(
            {"非法：field 为 UNSPECIFIED", [](ReceiveEventRequest& r) {
                 *r.mutable_expr() = numeric(hng::clisv::FILTER_FIELD_UNSPECIFIED,
                                             hng::clisv::FILTER_COMPARE_EQ, {1});
             }});

        cases.push_back(
            {"非法：compare 为 UNSPECIFIED", [](ReceiveEventRequest& r) {
                 *r.mutable_expr() =
                     numeric(hng::clisv::FILTER_FIELD_TYPE,
                             hng::clisv::FILTER_COMPARE_UNSPECIFIED, {0});
             }});

        cases.push_back(
            {"非法：logic 为 UNSPECIFIED", [](ReceiveEventRequest& r) {
                 *r.mutable_expr() =
                     logic_expr(hng::clisv::FILTER_LOGIC_UNSPECIFIED,
                                {numeric(hng::clisv::FILTER_FIELD_PID,
                                         hng::clisv::FILTER_COMPARE_EQ, {1})});
             }});

        cases.push_back(
            {"非法：数值字段的取值集合为空", [](ReceiveEventRequest& r) {
                 *r.mutable_expr() = numeric(hng::clisv::FILTER_FIELD_TYPE,
                                             hng::clisv::FILTER_COMPARE_EQ, {});
             }});

        cases.push_back(
            {"非法：role 标签的取值集合为空", [](ReceiveEventRequest& r) {
                 *r.mutable_expr() = label(hng::clisv::FILTER_COMPARE_EQ, {});
             }});

        cases.push_back({"非法：role 标签 EQ 取空串", [](ReceiveEventRequest& r) {
                             *r.mutable_expr() =
                                 label(hng::clisv::FILTER_COMPARE_EQ, {""});
                         }});

        cases.push_back({"非法：role 标签 NE 取空串", [](ReceiveEventRequest& r) {
                             *r.mutable_expr() =
                                 label(hng::clisv::FILTER_COMPARE_NE, {""});
                         }});

        cases.push_back(
            {"非法：role 标签 PREFIX 取空串", [](ReceiveEventRequest& r) {
                 *r.mutable_expr() =
                     label(hng::clisv::FILTER_COMPARE_PREFIX, {""});
             }});

        cases.push_back({"非法：role 标签混有空串", [](ReceiveEventRequest& r) {
                             *r.mutable_expr() =
                                 label(hng::clisv::FILTER_COMPARE_EQ,
                                       {"nginx:1.25", ""});
                         }});

        cases.push_back({"非法：role 标签带 numbers", [](ReceiveEventRequest& r) {
                             filter_atom atom = label_atom(
                                 hng::clisv::FILTER_COMPARE_EQ, {"nginx:1.25"});
                             atom.add_numbers(7);
                             *r.mutable_expr() = atom_expr(std::move(atom));
                         }});

        cases.push_back({"非法：pid 带 strings", [](ReceiveEventRequest& r) {
                             filter_atom atom =
                                 number_atom(hng::clisv::FILTER_FIELD_PID,
                                             hng::clisv::FILTER_COMPARE_EQ, {1});
                             atom.add_strings("nginx:1.25");
                             *r.mutable_expr() = atom_expr(std::move(atom));
                         }});

        cases.push_back({"非法：PREFIX 用于 pid", [](ReceiveEventRequest& r) {
                             *r.mutable_expr() =
                                 numeric(hng::clisv::FILTER_FIELD_PID,
                                         hng::clisv::FILTER_COMPARE_PREFIX, {1});
                         }});

        cases.push_back({"非法：NOT 没有操作数", [](ReceiveEventRequest& r) {
                             *r.mutable_expr() =
                                 logic_expr(hng::clisv::FILTER_LOGIC_NOT, {});
                         }});

        cases.push_back({"非法：NOT 有两个操作数", [](ReceiveEventRequest& r) {
                             *r.mutable_expr() = logic_expr(
                                 hng::clisv::FILTER_LOGIC_NOT,
                                 {numeric(hng::clisv::FILTER_FIELD_PID,
                                          hng::clisv::FILTER_COMPARE_EQ, {1}),
                                  numeric(hng::clisv::FILTER_FIELD_PID,
                                          hng::clisv::FILTER_COMPARE_EQ, {2})});
                         }});

        cases.push_back({"非法：AND 没有操作数", [](ReceiveEventRequest& r) {
                             *r.mutable_expr() =
                                 logic_expr(hng::clisv::FILTER_LOGIC_AND, {});
                         }});

        cases.push_back({"非法：pid 取值为 0", [](ReceiveEventRequest& r) {
                             *r.mutable_expr() =
                                 numeric(hng::clisv::FILTER_FIELD_PID,
                                         hng::clisv::FILTER_COMPARE_EQ, {0});
                         }});

        cases.push_back({"非法：tid 取值为 0", [](ReceiveEventRequest& r) {
                             *r.mutable_expr() =
                                 numeric(hng::clisv::FILTER_FIELD_TID,
                                         hng::clisv::FILTER_COMPARE_EQ, {0});
                         }});

        cases.push_back(
            {"非法：originPid 取值为 0", [](ReceiveEventRequest& r) {
                 *r.mutable_expr() =
                     numeric(hng::clisv::FILTER_FIELD_ORIGIN_PID,
                             hng::clisv::FILTER_COMPARE_EQ, {0});
             }});

        cases.push_back(
            {"非法：taskKind 取值为 3", [](ReceiveEventRequest& r) {
                 *r.mutable_expr() =
                     numeric(hng::clisv::FILTER_FIELD_TASK_KIND,
                             hng::clisv::FILTER_COMPARE_EQ, {3});
             }});

        cases.push_back(
            {"非法：corrKind 取值为 7", [](ReceiveEventRequest& r) {
                 *r.mutable_expr() =
                     numeric(hng::clisv::FILTER_FIELD_CORR_KIND,
                             hng::clisv::FILTER_COMPARE_EQ, {7});
             }});

        cases.push_back(
            {"非法：corrID 被填进 numbers", [](ReceiveEventRequest& r) {
                 *r.mutable_expr() =
                     numeric(hng::clisv::FILTER_FIELD_CORR_ID,
                             hng::clisv::FILTER_COMPARE_EQ, {7});
             }});

        cases.push_back(
            {"非法：u32 字段被填进 numbers64", [](ReceiveEventRequest& r) {
                 *r.mutable_expr() =
                     numeric64(hng::clisv::FILTER_FIELD_TID,
                               hng::clisv::FILTER_COMPARE_EQ, {7});
             }});

        cases.push_back(
            {"非法：corrID 使用 PREFIX", [](ReceiveEventRequest& r) {
                 *r.mutable_expr() =
                     numeric64(hng::clisv::FILTER_FIELD_CORR_ID,
                               hng::clisv::FILTER_COMPARE_PREFIX, {7});
             }});

        cases.push_back(
            {"非法：-i taskKind 取值为 3", [](ReceiveEventRequest& r) {
                 r.mutable_info()->add_task_kind(
                     static_cast<hng::clisv::TaskKind>(3));
             }});

        cases.push_back({"非法：type 取值为 1", [](ReceiveEventRequest& r) {
                             *r.mutable_expr() =
                                 numeric(hng::clisv::FILTER_FIELD_TYPE,
                                         hng::clisv::FILTER_COMPARE_EQ, {1});
                         }});

        cases.push_back({"非法：etype 取值为 1", [](ReceiveEventRequest& r) {
                             r.add_etype(static_cast<hng::clisv::EventType>(1));
                         }});

        cases.push_back({"非法：-t 子类型取值为 0", [](ReceiveEventRequest& r) {
                             r.add_subtype(hng::clisv::SUBTYPE_UNSPECIFIED);
                         }});

        cases.push_back({"非法：-t 子类型取值为 10", [](ReceiveEventRequest& r) {
                             r.add_subtype(static_cast<hng::clisv::Subtype>(10));
                         }});

        cases.push_back({"非法：subtype 取值为 0", [](ReceiveEventRequest& r) {
                             *r.mutable_expr() =
                                 numeric(hng::clisv::FILTER_FIELD_SUBTYPE,
                                         hng::clisv::FILTER_COMPARE_EQ, {0});
                         }});

        cases.push_back({"非法：subtype 取值为 10", [](ReceiveEventRequest& r) {
                             *r.mutable_expr() =
                                 numeric(hng::clisv::FILTER_FIELD_SUBTYPE,
                                         hng::clisv::FILTER_COMPARE_EQ, {10});
                         }});

        cases.push_back({"非法：节点数超过 128", [](ReceiveEventRequest& r) {
                             std::vector<filter_expr> operands;
                             for (int i = 0; i < 128; ++i) {
                                 operands.push_back(
                                     numeric(hng::clisv::FILTER_FIELD_PID,
                                             hng::clisv::FILTER_COMPARE_EQ, {1}));
                             }
                             *r.mutable_expr() = and_expr(std::move(operands));
                         }});

        cases.push_back({"非法：嵌套深度超过 16", [](ReceiveEventRequest& r) {
                             filter_expr expr =
                                 numeric(hng::clisv::FILTER_FIELD_PID,
                                         hng::clisv::FILTER_COMPARE_EQ, {1});
                             for (int i = 0; i < 16; ++i) {
                                 expr = not_expr(expr);
                             }
                             *r.mutable_expr() = std::move(expr);
                         }});

        cases.push_back({"非法：单原子取值超过 4096", [](ReceiveEventRequest& r) {
                             filter_atom atom;
                             atom.set_field(hng::clisv::FILTER_FIELD_TYPE);
                             atom.set_compare(hng::clisv::FILTER_COMPARE_EQ);
                             for (uint32_t i = 0; i < 4097u; ++i) {
                                 atom.add_numbers(0);
                             }
                             *r.mutable_expr() = atom_expr(std::move(atom));
                         }});

        return cases;
    }();
    return table;
}

}  // namespace

int main()
{
    for (const Case& c : cases()) {
        ReceiveEventRequest request;
        c.build(request);

        std::string error;
        const std::optional<RuntimeInfoFilter> filter =
            hng::cli::ToRuntimeInfoFilter(request, error);
        CHECK(filter.has_value(), c.name);
        if (filter.has_value()) {
            CHECK(filter->should_take(c.info) == c.expect, c.name);
        }
    }

    for (const Case& c : expression_cases()) {
        ReceiveEventRequest request;
        c.build(request);

        std::string error;
        const std::optional<RuntimeInfoFilter> filter =
            hng::cli::ToRuntimeInfoFilter(request, error);
        CHECK(filter.has_value(), c.name);
        if (filter.has_value()) {
            CHECK(filter->should_take(c.info) == c.expect, c.name);
        }
    }

    for (const InvalidCase& c : invalid_cases()) {
        ReceiveEventRequest request;
        c.build(request);

        std::string error;
        const std::optional<RuntimeInfoFilter> filter =
            hng::cli::ToRuntimeInfoFilter(request, error);
        CHECK(!filter.has_value(), c.name);
        CHECK(!error.empty(), c.name);
    }

    if (g_fail) {
        std::fprintf(stderr, "TOTAL FAILURES: %d\n", g_fail);
        return 1;
    }
    std::printf("ALL PASS\n");
    return 0;
}
