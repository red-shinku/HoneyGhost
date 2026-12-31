/**
 * @file bpf_features.cc
 * @brief 通过临时 BPF 对象检测关联令牌与任务存储所需能力。
 */
#include "agent/bpf_loader/src/compat/bpf_features.hpp"
#include "agent/bpf_loader/src/compat/probe_plan.hpp"

#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <linux/bpf.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <memory>
#include <stdexcept>
#include <string>
#include <system_error>

namespace hng::detail {
namespace {

struct Fd {
    explicit Fd(int fd) : value(fd) {}
    ~Fd() { ::close(value); }
    Fd(const Fd&)            = delete;
    Fd& operator=(const Fd&) = delete;
    int value;
};

int create_fd(bpf_cmd cmd, bpf_attr& attr, const char* context)
{
    const int fd = ::syscall(SYS_bpf, cmd, &attr, sizeof(attr));
    if (fd < 0) {
        throw std::system_error(errno, std::generic_category(), context);
    }
    return fd;
}

// TASK_STORAGE 的键为 32 位整数，值使用只含一个字段的结构体。
int task_storage_fd()
{
    std::unique_ptr<btf, decltype(&btf__free)> types(btf__new_empty(), btf__free);
    if (!types || ::libbpf_get_error(types.get())) {
        types.release();
        throw std::runtime_error("cannot allocate task storage probe BTF");
    }
    const int id    = btf__add_int(types.get(), "unsigned int", 4, 0);
    const int value = btf__add_struct(types.get(), "probe_value", 4);
    if (id <= 0 || value <= 0 ||
        btf__add_field(types.get(), "field", id, 0, 0) < 0) {
        throw std::runtime_error("cannot create task storage probe BTF types");
    }
    __u32 size       = 0;
    const void* data = btf__raw_data(types.get(), &size);
    if (!data || !size) {
        throw std::runtime_error("cannot encode task storage probe BTF");
    }
    bpf_attr load{};
    load.btf      = reinterpret_cast<__u64>(data);
    load.btf_size = size;
    const Fd btf_fd(create_fd(BPF_BTF_LOAD, load, "task storage probe BTF load"));
    bpf_attr map{};
    map.map_type  = BPF_MAP_TYPE_TASK_STORAGE;
    map.map_flags = BPF_F_NO_PREALLOC;
    map.key_size = map.value_size = 4;
    map.btf_fd                    = btf_fd.value;
    map.btf_key_type_id           = id;
    map.btf_value_type_id         = value;
    const int fd = ::syscall(SYS_bpf, BPF_MAP_CREATE, &map, sizeof(map));
    if (fd < 0) {
        const int error = errno;
        if (error == EOPNOTSUPP) return -1;
        throw std::system_error(error, std::generic_category(),
                                "task storage probe map creation");
    }
    return fd;
}

const char* helper_name(bpf_func_id helper)
{
    return helper == BPF_FUNC_task_storage_get ? "bpf_task_storage_get"
                                               : "bpf_get_current_task_btf";
}

bool unsupported(std::string_view log, bpf_func_id helper)
{
    const std::string label = helper_name(helper);
    const auto id           = "#" + std::to_string(helper);
    return log == "unknown func " + label + id ||
           log == "invalid func " + label + id ||
           log == "invalid func unknown" + id ||
           log == "invalid func (null)" + id;
}

/// @brief 分析某程序类型下指定的 helper 函数是否可用
/// @param program 该 helper 涉及的 BPF 指令集
/// @note 只接受与当前 helper 精确匹配的诊断，权限、资源和未知错误均向上传递。
bool probe(bpf_prog_type type, bpf_func_id helper,
           std::initializer_list<bpf_insn> program)
{
    std::array<char, 16384> output{};
    bpf_attr attr{};
    attr.prog_type = type;
    attr.insns     = reinterpret_cast<__u64>(program.begin());
    attr.insn_cnt  = program.size();
    attr.license   = reinterpret_cast<__u64>("GPL");
    attr.log_level = 1;
    attr.log_buf   = reinterpret_cast<__u64>(output.data());
    attr.log_size  = output.size() - 1;
    const int fd   = ::syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
    if (fd >= 0) {
        ::close(fd);
        return true;
    }
    const int error = errno;
    std::string_view log(output.data());
    if (error == EINVAL) {
        while (!log.empty()) {
            const auto end = log.find('\n');
            if (unsupported(log.substr(0, end), helper)) {
                return false;
            }
            if (end == log.npos) break;
            log.remove_prefix(end + 1);
        }
    }
    std::string context =
        std::string(helper_name(helper)) +
        (type == BPF_PROG_TYPE_TRACEPOINT ? " tracepoint" : " kprobe") +
        " probe failed";
    if (output[0]) context += std::string(": ") + output.data();
    throw std::system_error(error, std::generic_category(), context);
}

constexpr bpf_insn kZero{BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 0};
constexpr bpf_insn kExit{BPF_JMP | BPF_EXIT, 0, 0, 0, 0};
constexpr bpf_insn kTask{BPF_JMP | BPF_CALL, 0, 0, 0,
                         BPF_FUNC_get_current_task_btf};

bool task_storage(bpf_prog_type type, int map)
{
    return probe(
        type, BPF_FUNC_task_storage_get,
        {kTask,
         {BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_2, BPF_REG_0, 0, 0},
         {BPF_LD | BPF_IMM | BPF_DW, BPF_REG_1, BPF_PSEUDO_MAP_FD, 0, map},
         {},
         {BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_3, 0, 0, 0},
         {BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_4, 0, 0, 0},
         {BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_task_storage_get},
         kZero,
         kExit});
}

bool current_task_btf(bpf_prog_type type)
{
    return probe(type, BPF_FUNC_get_current_task_btf, {kTask, kZero, kExit});
}

void check_workqueue_stack(const ProbePlan& plan, KernelCapabilities& caps)
{
    if (!plan.enabled() || !plan.workqueue_no_stack_reason.empty()) return;

    const int map_fd = task_storage_fd();
    if (map_fd < 0) {
        caps.workqueue_no_stack_reason = "BPF_MAP_TYPE_TASK_STORAGE unavailable";
        return;
    }
    const Fd map(map_fd);
    for (const auto type : {BPF_PROG_TYPE_TRACEPOINT, BPF_PROG_TYPE_KPROBE}) {
        const bool tracepoint = type == BPF_PROG_TYPE_TRACEPOINT;
        for (const auto& [section, enabled] : caps.sections) {
            if (!enabled || plan.disabled.count(section) ||
                section == "kprobe/delayed_work_timer_fn" ||
                (section.rfind("tracepoint/", 0) == 0) != tracepoint)
                continue;
            const char* helper =
                !current_task_btf(type)          ? "bpf_get_current_task_btf"
                : !task_storage(type, map.value) ? "bpf_task_storage_get"
                                                 : nullptr;
            if (helper) {
                caps.workqueue_no_stack_reason =
                    std::string(helper) + " unavailable for " +
                    (tracepoint ? "tracepoint" : "kprobe");
                return;
            }
            break;
        }
    }
}

}  // namespace

void check_bpf_features(std::string_view line, KernelCapabilities& caps)
{
    if (line != "net" && line != "umh" && line != "workqueue") return;

    auto plan = make_probe_plan(line, caps);
    if (line == "workqueue") {
        check_workqueue_stack(plan, caps);
        return;
    }

    for (const auto type : {BPF_PROG_TYPE_TRACEPOINT, BPF_PROG_TYPE_KPROBE}) {
        if (!plan.enabled()) return;
        bool unavailable = false;
        for (auto& [section, enabled] : caps.sections) {
            const bool tracepoint = section.rfind("tracepoint/", 0) == 0;
            if (!enabled || plan.disabled.count(section) ||
                tracepoint != (type == BPF_PROG_TYPE_TRACEPOINT))
                continue;
            if (!unavailable && current_task_btf(type)) break;
            unavailable = true;
            enabled     = false;
            caps.reasons[section] =
                "bpf_get_current_task_btf unavailable for program type";
        }
        if (unavailable) plan = make_probe_plan(line, caps);
    }
}

}  // namespace hng::detail
