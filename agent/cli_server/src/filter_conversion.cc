/**
 * @file filter_conversion.cc
 * @brief 订阅请求到 RuntimeInfoFilter 的转换 实现
 * @author red-shinku
 * @date 2026.11.13
 */

#include "agent/cli_server/src/filter_conversion.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "agent/cli_server/src/event_converter.hpp"
#include "agent/event_data/include/event_subtype.hpp"
#include "agent/event_data/include/event_type.hpp"

namespace {

/// 表达式节点数的上限，与 CLI 侧一致
constexpr std::size_t kMaxFilterNodes      = 128;

/// 表达式嵌套深度的上限；请求中的根节点深度为 1
constexpr std::size_t kMaxFilterDepth      = 16;

/// 单个原子的取值个数上限
constexpr std::size_t kMaxFilterAtomValues = 4096;

static_assert(static_cast<int>(hng::FilterField::TYPE) ==
                  hng::clisv::FILTER_FIELD_TYPE,
              "FilterField::TYPE must match the proto value");
static_assert(static_cast<int>(hng::FilterField::SUBTYPE) ==
                  hng::clisv::FILTER_FIELD_SUBTYPE,
              "FilterField::SUBTYPE must match the proto value");
static_assert(static_cast<int>(hng::FilterField::PID) ==
                  hng::clisv::FILTER_FIELD_PID,
              "FilterField::PID must match the proto value");
static_assert(static_cast<int>(hng::FilterField::PPID) ==
                  hng::clisv::FILTER_FIELD_PPID,
              "FilterField::PPID must match the proto value");
static_assert(static_cast<int>(hng::FilterField::ROLE_ID) ==
                  hng::clisv::FILTER_FIELD_ROLE_ID,
              "FilterField::ROLE_ID must match the proto value");
static_assert(static_cast<int>(hng::FilterField::ROLE_LABEL) ==
                  hng::clisv::FILTER_FIELD_ROLE_LABEL,
              "FilterField::ROLE_LABEL must match the proto value");
static_assert(static_cast<int>(hng::FilterField::CONTEXT_ID) ==
                  hng::clisv::FILTER_FIELD_CONTEXT_ID,
              "FilterField::CONTEXT_ID must match the proto value");
static_assert(static_cast<int>(hng::FilterField::TID) ==
                  hng::clisv::FILTER_FIELD_TID,
              "FilterField::TID must match the proto value");
static_assert(static_cast<int>(hng::FilterField::TASK_KIND) ==
                  hng::clisv::FILTER_FIELD_TASK_KIND,
              "FilterField::TASK_KIND must match the proto value");
static_assert(static_cast<int>(hng::FilterField::CORR_ID) ==
                  hng::clisv::FILTER_FIELD_CORR_ID,
              "FilterField::CORR_ID must match the proto value");
static_assert(static_cast<int>(hng::FilterField::CORR_KIND) ==
                  hng::clisv::FILTER_FIELD_CORR_KIND,
              "FilterField::CORR_KIND must match the proto value");
static_assert(static_cast<int>(hng::FilterField::ORIGIN_PID) ==
                  hng::clisv::FILTER_FIELD_ORIGIN_PID,
              "FilterField::ORIGIN_PID must match the proto value");
static_assert(static_cast<int>(hng::FilterField::ORIGIN_ROLE_ID) ==
                  hng::clisv::FILTER_FIELD_ORIGIN_ROLE_ID,
              "FilterField::ORIGIN_ROLE_ID must match the proto value");
static_assert(static_cast<int>(hng::FilterField::ORIGIN_ROLE_LABEL) ==
                  hng::clisv::FILTER_FIELD_ORIGIN_ROLE_LABEL,
              "FilterField::ORIGIN_ROLE_LABEL must match the proto value");
static_assert(static_cast<int>(hng::FilterField::ORIGIN_CONTEXT_ID) ==
                  hng::clisv::FILTER_FIELD_ORIGIN_CONTEXT_ID,
              "FilterField::ORIGIN_CONTEXT_ID must match the proto value");

/// @brief 表达式递归转换的节点预算
struct ExprBudget {
    std::size_t nodes = 0;
};

/// @brief taskKind 的合法数值范围是 0..2
std::optional<hng::TaskKind> ToTaskKindValue(uint32_t value)
{
    if (value > static_cast<uint32_t>(hng::TaskKind::IO_WORKER)) {
        return std::nullopt;
    }
    return static_cast<hng::TaskKind>(value);
}

/// @brief corrKind 的合法数值范围是 0..6
std::optional<hng::CorrKind> ToCorrKindValue(uint32_t value)
{
    if (value > static_cast<uint32_t>(hng::CorrKind::UMH)) {
        return std::nullopt;
    }
    return static_cast<hng::CorrKind>(value);
}

/// @brief 字段是否为标签字段
bool is_label_field(hng::FilterField field)
{
    return field == hng::FilterField::ROLE_LABEL ||
           field == hng::FilterField::ORIGIN_ROLE_LABEL;
}

/// @brief 把 proto 的原子谓词转成 hng::FilterAtom，同时校验字段、比较方式与取值
/// @return 合法时为原子；否则为 std::nullopt 并写 error
std::optional<hng::FilterAtom> ToFilterAtom(const hng::clisv::filter_atom& atom,
                                            std::string& error)
{
    if (atom.field() == hng::clisv::FILTER_FIELD_UNSPECIFIED) {
        error = "invalid filter expression: atom field is UNSPECIFIED";
        return std::nullopt;
    }
    if (atom.compare() == hng::clisv::FILTER_COMPARE_UNSPECIFIED) {
        error = "invalid filter expression: atom compare is UNSPECIFIED";
        return std::nullopt;
    }

    hng::FilterAtom result{};
    switch (atom.field()) {
        case hng::clisv::FILTER_FIELD_TYPE:
            result.field = hng::FilterField::TYPE;
            break;
        case hng::clisv::FILTER_FIELD_SUBTYPE:
            result.field = hng::FilterField::SUBTYPE;
            break;
        case hng::clisv::FILTER_FIELD_PID:
            result.field = hng::FilterField::PID;
            break;
        case hng::clisv::FILTER_FIELD_PPID:
            result.field = hng::FilterField::PPID;
            break;
        case hng::clisv::FILTER_FIELD_ROLE_ID:
            result.field = hng::FilterField::ROLE_ID;
            break;
        case hng::clisv::FILTER_FIELD_ROLE_LABEL:
            result.field = hng::FilterField::ROLE_LABEL;
            break;
        case hng::clisv::FILTER_FIELD_CONTEXT_ID:
            result.field = hng::FilterField::CONTEXT_ID;
            break;
        case hng::clisv::FILTER_FIELD_TID:
            result.field = hng::FilterField::TID;
            break;
        case hng::clisv::FILTER_FIELD_TASK_KIND:
            result.field = hng::FilterField::TASK_KIND;
            break;
        case hng::clisv::FILTER_FIELD_CORR_ID:
            result.field = hng::FilterField::CORR_ID;
            break;
        case hng::clisv::FILTER_FIELD_CORR_KIND:
            result.field = hng::FilterField::CORR_KIND;
            break;
        case hng::clisv::FILTER_FIELD_ORIGIN_PID:
            result.field = hng::FilterField::ORIGIN_PID;
            break;
        case hng::clisv::FILTER_FIELD_ORIGIN_ROLE_ID:
            result.field = hng::FilterField::ORIGIN_ROLE_ID;
            break;
        case hng::clisv::FILTER_FIELD_ORIGIN_ROLE_LABEL:
            result.field = hng::FilterField::ORIGIN_ROLE_LABEL;
            break;
        case hng::clisv::FILTER_FIELD_ORIGIN_CONTEXT_ID:
            result.field = hng::FilterField::ORIGIN_CONTEXT_ID;
            break;
        case hng::clisv::FILTER_FIELD_UNSPECIFIED:
        default:
            error = "invalid filter expression: unknown atom field";
            return std::nullopt;
    }

    switch (atom.compare()) {
        case hng::clisv::FILTER_COMPARE_EQ:
            result.compare = hng::FilterCompare::EQ;
            break;
        case hng::clisv::FILTER_COMPARE_NE:
            result.compare = hng::FilterCompare::NE;
            break;
        case hng::clisv::FILTER_COMPARE_PREFIX:
            result.compare = hng::FilterCompare::PREFIX;
            break;
        case hng::clisv::FILTER_COMPARE_UNSPECIFIED:
        default:
            error = "invalid filter expression: unknown atom compare";
            return std::nullopt;
    }

    if (is_label_field(result.field)) {
        if (atom.numbers_size() != 0 || atom.numbers64_size() != 0) {
            error =
                "invalid filter expression: label field takes strings, not "
                "numbers";
            return std::nullopt;
        }
        if (atom.strings_size() == 0) {
            error = "invalid filter expression: label field requires a value";
            return std::nullopt;
        }
        if (static_cast<std::size_t>(atom.strings_size()) >
            kMaxFilterAtomValues) {
            error = "invalid filter expression: too many values in one atom";
            return std::nullopt;
        }
        for (const std::string& value : atom.strings()) {
            if (value.empty()) {
                error = "invalid filter expression: label value is empty";
                return std::nullopt;
            }
        }
        result.strings.assign(atom.strings().begin(), atom.strings().end());
        return result;
    }

    if (result.compare == hng::FilterCompare::PREFIX) {
        error =
            "invalid filter expression: PREFIX is only valid for label field";
        return std::nullopt;
    }
    if (atom.strings_size() != 0) {
        error =
            "invalid filter expression: numeric field takes numbers, not "
            "strings";
        return std::nullopt;
    }

    if (result.field == hng::FilterField::CORR_ID) {
        if (atom.numbers_size() != 0) {
            error =
                "invalid filter expression: corrID takes numbers64, not "
                "numbers";
            return std::nullopt;
        }
        if (atom.numbers64_size() == 0) {
            error = "invalid filter expression: atom requires a value";
            return std::nullopt;
        }
        if (static_cast<std::size_t>(atom.numbers64_size()) >
            kMaxFilterAtomValues) {
            error = "invalid filter expression: too many values in one atom";
            return std::nullopt;
        }
        result.numbers64.assign(atom.numbers64().begin(),
                                atom.numbers64().end());
        return result;
    }

    if (atom.numbers64_size() != 0) {
        error =
            "invalid filter expression: numeric field takes numbers, not "
            "numbers64";
        return std::nullopt;
    }
    if (atom.numbers_size() == 0) {
        error = "invalid filter expression: atom requires a value";
        return std::nullopt;
    }
    if (static_cast<std::size_t>(atom.numbers_size()) > kMaxFilterAtomValues) {
        error = "invalid filter expression: too many values in one atom";
        return std::nullopt;
    }

    for (const uint32_t value : atom.numbers()) {
        switch (result.field) {
            case hng::FilterField::TYPE:
                if (!hng::ToEventType(value).has_value()) {
                    error = "invalid filter expression: type value " +
                            std::to_string(value) + " is unknown";
                    return std::nullopt;
                }
                break;
            case hng::FilterField::SUBTYPE:
                if (!hng::ToSubtype(value).has_value()) {
                    error = "invalid filter expression: subtype value " +
                            std::to_string(value) + " is unknown";
                    return std::nullopt;
                }
                break;
            case hng::FilterField::PID:
                if (value == 0) {
                    error = "invalid filter expression: pid must be non-zero";
                    return std::nullopt;
                }
                break;
            case hng::FilterField::TID:
                if (value == 0) {
                    error = "invalid filter expression: tid must be non-zero";
                    return std::nullopt;
                }
                break;
            case hng::FilterField::ORIGIN_PID:
                if (value == 0) {
                    error =
                        "invalid filter expression: originPid must be non-zero";
                    return std::nullopt;
                }
                break;
            case hng::FilterField::TASK_KIND:
                if (!ToTaskKindValue(value).has_value()) {
                    error = "invalid filter expression: taskKind value " +
                            std::to_string(value) + " is unknown";
                    return std::nullopt;
                }
                break;
            case hng::FilterField::CORR_KIND:
                if (!ToCorrKindValue(value).has_value()) {
                    error = "invalid filter expression: corrKind value " +
                            std::to_string(value) + " is unknown";
                    return std::nullopt;
                }
                break;
            case hng::FilterField::PPID:
            case hng::FilterField::ROLE_ID:
            case hng::FilterField::CONTEXT_ID:
            case hng::FilterField::ORIGIN_ROLE_ID:
            case hng::FilterField::ORIGIN_CONTEXT_ID:
            case hng::FilterField::ROLE_LABEL:
            case hng::FilterField::ORIGIN_ROLE_LABEL:
            case hng::FilterField::CORR_ID:
                break;
        }
    }

    result.numbers.assign(atom.numbers().begin(), atom.numbers().end());
    return result;
}

std::optional<hng::FilterExpr> ToFilterExpr(const hng::clisv::filter_expr& node,
                                            std::size_t depth, ExprBudget& budget,
                                            std::string& error);

/// @brief 转换 logic 节点：校验操作数个数后递归转换，再构造对应的表达式
std::optional<hng::FilterExpr> ToFilterLogic(
    const hng::clisv::filter_operands& node, std::size_t depth,
    ExprBudget& budget, std::string& error)
{
    const hng::clisv::FilterLogic logic = node.logic();
    switch (logic) {
        case hng::clisv::FILTER_LOGIC_AND:
        case hng::clisv::FILTER_LOGIC_OR:
        case hng::clisv::FILTER_LOGIC_NOT:
            break;
        case hng::clisv::FILTER_LOGIC_UNSPECIFIED:
            error = "invalid filter expression: logic is UNSPECIFIED";
            return std::nullopt;
        default:
            error = "invalid filter expression: unknown logic";
            return std::nullopt;
    }

    if (logic == hng::clisv::FILTER_LOGIC_NOT) {
        if (node.operands_size() != 1) {
            error = "invalid filter expression: NOT requires exactly one operand";
            return std::nullopt;
        }
    }
    else if (node.operands_size() == 0) {
        error = "invalid filter expression: AND/OR requires at least one operand";
        return std::nullopt;
    }

    if (static_cast<std::size_t>(node.operands_size()) > kMaxFilterNodes) {
        error = "invalid filter expression: more than 128 nodes";
        return std::nullopt;
    }

    std::vector<hng::FilterExpr> operands;
    operands.reserve(static_cast<std::size_t>(node.operands_size()));
    for (const hng::clisv::filter_expr& operand : node.operands()) {
        std::optional<hng::FilterExpr> converted =
            ToFilterExpr(operand, depth + 1, budget, error);
        if (!converted.has_value()) {
            return std::nullopt;
        }
        operands.push_back(std::move(*converted));
    }

    switch (logic) {
        case hng::clisv::FILTER_LOGIC_AND:
            return hng::FilterExpr::make_and(std::move(operands));
        case hng::clisv::FILTER_LOGIC_OR:
            return hng::FilterExpr::make_or(std::move(operands));
        case hng::clisv::FILTER_LOGIC_NOT:
            return hng::FilterExpr::make_not(std::move(operands.front()));
        case hng::clisv::FILTER_LOGIC_UNSPECIFIED:
        default:
            break;
    }
    return std::nullopt;
}

/// @brief 递归转换一个 filter_expr 节点
/// @param depth 本节点深度，请求中的根节点为 1
/// @param budget 跨递归共享的节点计数
/// @return 合法时为表达式；否则为 std::nullopt 并写 error
std::optional<hng::FilterExpr> ToFilterExpr(const hng::clisv::filter_expr& node,
                                            std::size_t depth, ExprBudget& budget,
                                            std::string& error)
{
    if (depth > kMaxFilterDepth) {
        error = "invalid filter expression: nesting depth exceeds 16";
        return std::nullopt;
    }
    if (++budget.nodes > kMaxFilterNodes) {
        error = "invalid filter expression: more than 128 nodes";
        return std::nullopt;
    }

    switch (node.node_case()) {
        case hng::clisv::filter_expr::kAtom: {
            std::optional<hng::FilterAtom> atom =
                ToFilterAtom(node.atom(), error);
            if (!atom.has_value()) {
                return std::nullopt;
            }
            return hng::FilterExpr::make_atom(std::move(*atom));
        }
        case hng::clisv::filter_expr::kLogic:
            return ToFilterLogic(node.logic(), depth, budget, error);
        case hng::clisv::filter_expr::NODE_NOT_SET:
            break;
    }
    error = "invalid filter expression: node is not set";
    return std::nullopt;
}

}  // namespace

std::optional<RuntimeInfoFilter> hng::cli::ToRuntimeInfoFilter(
    const hng::clisv::ReceiveEventRequest& request, std::string& error)
{
    error.clear();
    RuntimeInfoFilter filter;

    std::vector<hng::EventType> etypes;
    etypes.reserve(static_cast<std::size_t>(request.etype_size()));
    for (const int raw : request.etype()) {
        std::optional<hng::EventType> etype =
            FromProtoEventType(static_cast<hng::clisv::EventType>(raw));
        if (!etype.has_value()) {
            error = "invalid event type " + std::to_string(raw) +
                    ": unknown event type";
            return std::nullopt;
        }
        etypes.push_back(*etype);
    }
    filter.set_etype(std::move(etypes));

    std::vector<hng::Subtype> subtypes;
    subtypes.reserve(static_cast<std::size_t>(request.subtype_size()));
    for (const int value : request.subtype()) {
        const std::optional<hng::Subtype> subtype =
            hng::ToSubtype(static_cast<uint32_t>(value));
        if (!subtype.has_value()) {
            error = "invalid event subtype " + std::to_string(value) +
                    ": unknown subtype";
            return std::nullopt;
        }
        subtypes.push_back(*subtype);
    }
    filter.set_subtype(std::move(subtypes));

    if (request.has_info()) {
        const hng::clisv::runtimeinfo& info = request.info();
        filter.set_role(
            std::vector<uint32_t>(info.roleid().begin(), info.roleid().end()),
            std::vector<hng::role_label_t>(info.rolelabel().begin(),
                                           info.rolelabel().end()));
        filter.set_context(std::vector<uint32_t>(info.contextid().begin(),
                                                 info.contextid().end()));
        filter.set_process(
            std::vector<uint32_t>(info.pid().begin(), info.pid().end()));
        filter.set_tid(
            std::vector<uint32_t>(info.tid().begin(), info.tid().end()));

        std::vector<hng::TaskKind> taskKinds;
        taskKinds.reserve(static_cast<std::size_t>(info.task_kind_size()));
        for (const int raw : info.task_kind()) {
            const std::optional<hng::TaskKind> taskKind =
                ToTaskKindValue(static_cast<uint32_t>(raw));
            if (!taskKind.has_value()) {
                error = "invalid task kind " + std::to_string(raw) +
                        ": unknown task kind";
                return std::nullopt;
            }
            taskKinds.push_back(*taskKind);
        }
        filter.set_task_kind(std::move(taskKinds));

        filter.set_corr_id(
            std::vector<uint64_t>(info.corr_id().begin(), info.corr_id().end()));
        filter.set_origin_pid(std::vector<uint32_t>(info.origin_pid().begin(),
                                                    info.origin_pid().end()));
        filter.set_origin_role(
            std::vector<uint32_t>(info.origin_role_id().begin(),
                                  info.origin_role_id().end()),
            std::vector<hng::role_label_t>(info.origin_role_label().begin(),
                                           info.origin_role_label().end()));
        filter.set_origin_context(
            std::vector<uint32_t>(info.origin_context_id().begin(),
                                  info.origin_context_id().end()));
    }

    if (request.has_expr()) {
        ExprBudget budget;
        std::optional<hng::FilterExpr> expression =
            ToFilterExpr(request.expr(), 1, budget, error);
        if (!expression.has_value()) {
            return std::nullopt;
        }
        filter.add_expression(std::move(*expression));
    }
    return filter;
}
