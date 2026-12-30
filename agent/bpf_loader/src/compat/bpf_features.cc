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
    return create_fd(BPF_MAP_CREATE, map, "task storage probe map creation");
}

bool unsupported(std::string_view log, bpf_func_id helper)
{
    if (helper == BPF_FUNC_unspec) {
        return log == "BPF_STX uses reserved fields";
    }
    const std::string label = helper == BPF_FUNC_task_storage_get
                                  ? "bpf_task_storage_get"
                                  : "bpf_get_current_task_btf";
    const auto id           = "#" + std::to_string(helper);
    return log == "unknown func " + label + id ||
           log == "invalid func " + label + id ||
           log == "invalid func unknown" + id ||
           log == "invalid func (null)" + id;
}

/// @brief 分析某程序类型下指定的 helper 函数是否可用
/// @param program 该 helper 涉及的 BPF 指令集
/// @note 只接受与当前指令或 helper
/// 精确匹配的诊断，权限、资源和未知错误均向上传递。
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
    const char* feature = helper == BPF_FUNC_unspec ? "atomic fetch-add"
                          : helper == BPF_FUNC_task_storage_get
                              ? "bpf_task_storage_get"
                              : "bpf_get_current_task_btf";
    std::string context =
        std::string(feature) +
        (type == BPF_PROG_TYPE_TRACEPOINT ? " tracepoint" : " kprobe") +
        " probe failed";
    if (output[0]) context += std::string(": ") + output.data();
    throw std::system_error(error, std::generic_category(), context);
}

constexpr bpf_insn kZero{BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 0};
constexpr bpf_insn kExit{BPF_JMP | BPF_EXIT, 0, 0, 0, 0};
constexpr bpf_insn kTask{BPF_JMP | BPF_CALL, 0, 0, 0,
                         BPF_FUNC_get_current_task_btf};

bool fetch_add(bpf_prog_type type)
{
    return probe(type, BPF_FUNC_unspec,
                 {kZero,
                  {BPF_STX | BPF_MEM | BPF_DW, BPF_REG_10, BPF_REG_0, -8, 0},
                  {BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_1, 0, 0, 1},
                  {BPF_STX | BPF_ATOMIC | BPF_DW, BPF_REG_10, BPF_REG_1, -8,
                   BPF_ADD | BPF_FETCH},
                  kExit});
}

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

/// @brief 线中的某个 section 是否需要分配对象
bool allocates(std::string_view line, std::string_view section)
{
    if (line == "kthread") return section == "kprobe/wake_up_new_task";
    if (line == "net") return section == "kretprobe/sock_create_kern";
    if (line == "umh") return section == "kprobe/call_usermodehelper_exec";
    if (line == "io_uring") {
        return section == "tracepoint/io_uring/io_uring_create" ||
               section == "tracepoint/io_uring/io_uring_submit_req";
    }
    return line == "workqueue" &&
           (section == "tracepoint/workqueue/workqueue_queue_work" ||
            section == "kprobe/queue_delayed_work_on" ||
            section == "kprobe/mod_delayed_work_on");
}

bool uses_stack(std::string_view line, std::string_view section)
{
    if (line == "workqueue") return section != "kprobe/delayed_work_timer_fn";
    return line == "io_uring" &&
           (section == "tracepoint/io_uring/io_uring_queue_async_work" ||
            section == "tracepoint/io_uring/io_uring_complete" ||
            section == "tracepoint/io_uring/io_uring_req_failed");
}

}  // namespace

void check_bpf_features(std::string_view line, KernelCapabilities& caps)
{
    if (line == "syscall") return;
    auto plan        = make_probe_plan(line, caps);
    const auto check = [&](auto needed, auto supported, const char* reason) {
        for (const auto type : {BPF_PROG_TYPE_TRACEPOINT, BPF_PROG_TYPE_KPROBE}) {
            if (!plan.enabled()) return;
            bool unavailable = false;
            for (auto& [section, enabled] : caps.sections) {
                const bool tp = section.rfind("tracepoint/", 0) == 0;
                if (!enabled || tp != (type == BPF_PROG_TYPE_TRACEPOINT) ||
                    plan.disabled.count(section) || !needed(section))
                    continue;
                if (!unavailable && supported(type)) break;
                unavailable           = true;
                enabled               = false;
                caps.reasons[section] = reason;
            }
            if (unavailable) plan = make_probe_plan(line, caps);
        }
    };
    check([&](auto& s) { return allocates(line, s); }, fetch_add,
          "64-bit atomic fetch-add unavailable");
    if (line == "kthread") return;
    check([&](auto& s) { return s != "kprobe/delayed_work_timer_fn"; },
          [](auto type) {
              return probe(type, BPF_FUNC_get_current_task_btf,
                           {kTask, kZero, kExit});
          },
          "bpf_get_current_task_btf unavailable for program type");
    if (!plan.enabled() || (line != "io_uring" && line != "workqueue")) return;
    // 只要对象仍需 load，未被引用的 task storage map 也会创建。
    const Fd map(task_storage_fd());
    check([&](auto& s) { return uses_stack(line, s); },
          [&](auto type) { return task_storage(type, map.value); },
          "bpf_task_storage_get unavailable for program type");
}

}  // namespace hng::detail
