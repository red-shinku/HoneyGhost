/**
 * @file test_bpf_features.cc
 * @brief 无特权验证 BPF 能力探测的程序类型、裁剪范围、错误传播及资源释放。
 */
#include "agent/bpf_loader/src/compat/bpf_features.hpp"
#include "agent/bpf_loader/src/compat/probe_plan.hpp"

#include <fcntl.h>
#include <linux/bpf.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <stdexcept>
#include <system_error>
#include <vector>

namespace {
using namespace hng::detail;

#define CHECK(expr)                                   \
    do {                                              \
        if (!(expr)) throw std::runtime_error(#expr); \
    } while (false)

enum class Step { Btf, Map, Task, Storage };
struct Scenario {
    Step fail       = Step::Task;
    int error       = 0;
    const char* log = "";
    unsigned type   = 0;
    std::vector<int> fds;
    std::vector<Step> calls;
};
Scenario scenario;

constexpr char kCreate[]   = "tracepoint/io_uring/io_uring_create";
constexpr char kSubmit[]   = "tracepoint/io_uring/io_uring_submit_req";
constexpr char kComplete[] = "tracepoint/io_uring/io_uring_complete";
constexpr char kFailed[]   = "tracepoint/io_uring/io_uring_req_failed";
constexpr char kAsync[]    = "tracepoint/io_uring/io_uring_queue_async_work";
constexpr char kBirth[]    = "kprobe/wake_up_new_task";
constexpr char kQueue[]    = "tracepoint/workqueue/workqueue_queue_work";
constexpr char kDelayed[]  = "kprobe/queue_delayed_work_on";
constexpr char kTimer[]    = "kprobe/delayed_work_timer_fn";
constexpr char kSocket[]   = "kretprobe/sock_create_kern";
constexpr char kControl[]  = "tracepoint/syscalls/sys_enter_sendmsg";

KernelCapabilities candidates(std::initializer_list<const char*> names)
{
    KernelCapabilities caps;
    for (const auto* s : names) caps.sections[s] = true;
    return caps;
}

Step decode(const bpf_attr& attr, int cmd)
{
    if (cmd == BPF_BTF_LOAD) {
        CHECK(attr.btf && attr.btf_size);
        return Step::Btf;
    }
    if (cmd == BPF_MAP_CREATE) {
        CHECK(attr.map_type == BPF_MAP_TYPE_TASK_STORAGE);
        CHECK(attr.map_flags == BPF_F_NO_PREALLOC && attr.max_entries == 0);
        CHECK(attr.key_size == 4 && attr.value_size == 4);
        CHECK(attr.btf_key_type_id && attr.btf_value_type_id);
        CHECK(fcntl(attr.btf_fd, F_GETFD) >= 0);
        return Step::Map;
    }
    CHECK(cmd == BPF_PROG_LOAD);
    CHECK(attr.prog_type == BPF_PROG_TYPE_TRACEPOINT ||
          attr.prog_type == BPF_PROG_TYPE_KPROBE);
    CHECK(attr.log_level && attr.log_buf && attr.log_size);
    const auto* code = reinterpret_cast<const bpf_insn*>(attr.insns);
    CHECK(attr.insn_cnt >= 3 &&
          code[attr.insn_cnt - 1].code == (BPF_JMP | BPF_EXIT));
    CHECK(code[0].code == (BPF_JMP | BPF_CALL));
    CHECK(code[0].imm == BPF_FUNC_get_current_task_btf);
    if (attr.insn_cnt == 3) return Step::Task;
    CHECK(attr.insn_cnt == 9 && code[6].imm == BPF_FUNC_task_storage_get);
    CHECK(code[2].src_reg == BPF_PSEUDO_MAP_FD &&
          fcntl(code[2].imm, F_GETFD) >= 0);
    return Step::Storage;
}

void run(std::string_view line, KernelCapabilities& caps, Step fail = Step::Task,
         int error = 0, const char* log = "", unsigned type = 0,
         bool fatal = false)
{
    scenario   = {fail, error, log, type, {}, {}};
    bool threw = false;
    try {
        check_bpf_features(line, caps);
    }
    catch (const std::system_error& e) {
        CHECK(e.code().value() == error);
        threw = true;
    }
    CHECK(threw == fatal);
    for (int fd : scenario.fds) CHECK(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
}

constexpr char kTaskMissing[] = "unknown func bpf_get_current_task_btf#158";

void check_no_probes()
{
    constexpr char submit_sqe[] = "tracepoint/io_uring/io_uring_submit_sqe";
    for (const char* submit : {submit_sqe, kSubmit}) {
        auto io = candidates({kCreate, submit, kComplete, kFailed, kAsync});
        run("io_uring", io);
        CHECK(scenario.calls.empty());
        CHECK(make_probe_plan("io_uring", io).enabled());
        CHECK(make_probe_plan("io_uring", io).disabled.empty());
        CHECK(io.reasons.empty());
    }

    auto kt =
        candidates({kBirth, "tracepoint/sched/sched_process_exit",
                    "kprobe/kthread_create_on_node", "kprobe/kernel_thread"});
    run("kthread", kt);
    CHECK(scenario.calls.empty());
    CHECK(make_probe_plan("kthread", kt).enabled());
    CHECK(make_probe_plan("kthread", kt).disabled.empty());
    CHECK(kt.reasons.empty());

    auto sys = candidates({kControl});
    run("syscall", sys);
    CHECK(scenario.calls.empty());
}

void check_helpers()
{
    const auto net_candidates = candidates(
        {"kprobe/sock_create_kern", kSocket, kControl, "kprobe/sock_sendmsg"});
    for (auto type : {BPF_PROG_TYPE_TRACEPOINT, BPF_PROG_TYPE_KPROBE}) {
        auto net              = net_candidates;
        const bool tracepoint = type == BPF_PROG_TYPE_TRACEPOINT;
        run("net", net, Step::Task, EINVAL, kTaskMissing, type);
        CHECK((scenario.calls == std::vector{Step::Task, Step::Task}));
        CHECK(net.sections.at(kControl) != tracepoint);
        CHECK(net.sections.at(kSocket) == tracepoint);
        CHECK(net.sections.at("kprobe/sock_sendmsg") == tracepoint);
        CHECK(net.reasons.count(tracepoint ? kControl : kSocket) == 1);
        CHECK(make_probe_plan("net", net).enabled());
    }

    constexpr char kExec[] = "tracepoint/sched/sched_process_exec";
    auto umh               = candidates({"kprobe/call_usermodehelper_exec",
                                         "kprobe/call_usermodehelper_exec_async", kExec});
    run("umh", umh);
    CHECK((scenario.calls == std::vector{Step::Task, Step::Task}));
    CHECK(make_probe_plan("umh", umh).disabled.empty());

    run("umh", umh, Step::Task, EINVAL, kTaskMissing, BPF_PROG_TYPE_TRACEPOINT);
    CHECK(scenario.calls == std::vector{Step::Task});
    CHECK(!umh.sections.at(kExec) && umh.reasons.count(kExec) == 1);
    CHECK(umh.sections.at("kprobe/call_usermodehelper_exec"));
    CHECK(!make_probe_plan("umh", umh).enabled());
}

void check_workqueue_stack()
{
    const auto candidates_wq =
        candidates({kQueue, "tracepoint/workqueue/workqueue_execute_start",
                    "tracepoint/workqueue/workqueue_execute_end", kDelayed,
                    "kprobe/mod_delayed_work_on", kTimer});
    const auto check_enabled = [](const KernelCapabilities& caps,
                                  std::string_view missing) {
        const auto plan = make_probe_plan("workqueue", caps);
        CHECK(plan.enabled() && plan.disabled.empty());
        CHECK(caps.reasons.empty());
        CHECK(plan.workqueue_no_stack_reason == caps.workqueue_no_stack_reason);
        if (missing.empty())
            CHECK(plan.workqueue_no_stack_reason.empty());
        else
            CHECK(plan.workqueue_no_stack_reason.find(missing) !=
                  std::string::npos);
    };
    auto wq = candidates_wq;
    run("workqueue", wq);
    check_enabled(wq, "");
    CHECK(scenario.calls.back() == Step::Storage);

    for (auto type : {BPF_PROG_TYPE_TRACEPOINT, BPF_PROG_TYPE_KPROBE}) {
        for (auto helper : {Step::Task, Step::Storage}) {
            wq               = candidates_wq;
            const auto* name = helper == Step::Task ? "bpf_get_current_task_btf"
                                                    : "bpf_task_storage_get";
            const auto log   = std::string("unknown func ") + name +
                             (helper == Step::Task ? "#158" : "#156");
            run("workqueue", wq, helper, EINVAL, log.c_str(), type);
            check_enabled(wq, name);
            CHECK(
                wq.workqueue_no_stack_reason.find(
                    type == BPF_PROG_TYPE_TRACEPOINT ? "tracepoint" : "kprobe") !=
                std::string::npos);
            CHECK(scenario.calls.back() == helper);
        }
    }

    wq = candidates_wq;
    run("workqueue", wq, Step::Map, EOPNOTSUPP);
    check_enabled(wq, "BPF_MAP_TYPE_TASK_STORAGE");
    CHECK(scenario.calls.back() == Step::Map);
    run("workqueue", wq, Step::Btf, EPERM);
    check_enabled(wq, "BPF_MAP_TYPE_TASK_STORAGE");
    CHECK(scenario.calls.empty());

    wq                    = candidates_wq;
    wq.sections[kDelayed] = false;
    run("workqueue", wq, Step::Storage, EPERM, "", BPF_PROG_TYPE_KPROBE);
    CHECK(wq.workqueue_no_stack_reason.empty());
    CHECK(make_probe_plan("workqueue", wq).disabled.size() == 3);

    for (auto step : {Step::Map, Step::Btf}) {
        wq = candidates_wq;
        for (int error : {EINVAL, EPERM, ENOMEM})
            run("workqueue", wq, step, error, "", 0, true);
        check_enabled(wq, "");
    }
    run("workqueue", wq, Step::Btf, EOPNOTSUPP, "", 0, true);
    for (auto log :
         {"", "invalid stack read", "unknown func bpf_get_current_task_btf#158",
          "unknown func bpf_task_storage_get#1560"}) {
        run("workqueue", wq, Step::Storage, EINVAL, log, 0, true);
    }
    run("workqueue", wq, Step::Task, EPERM,
        "unknown func bpf_get_current_task_btf#158", 0, true);
    check_enabled(wq, "");
}

void check_errors()
{
    auto net = candidates({kControl});
    for (int error : {EPERM, EACCES, ENOMEM, ENOSPC, EAGAIN, EMFILE}) {
        run("net", net, Step::Task, error, kTaskMissing, 0, true);
    }
    for (auto log :
         {"", "invalid stack read", "unknown func bpf_task_storage_get#156",
          "unknown func bpf_get_current_task_btf#1580"}) {
        run("net", net, Step::Task, EINVAL, log, 0, true);
    }
    CHECK(net.sections.at(kControl) && net.reasons.empty());
}
}  // namespace

extern "C" long __wrap_syscall(long nr, ...)
{
    CHECK(nr == SYS_bpf);
    va_list args;
    va_start(args, nr);
    const int cmd   = va_arg(args, int);
    auto* attr      = va_arg(args, bpf_attr*);
    const auto size = va_arg(args, std::size_t);
    va_end(args);
    CHECK(attr && size == sizeof(*attr));
    auto step = decode(*attr, cmd);
    scenario.calls.push_back(step);
    if (scenario.error && scenario.fail == step &&
        (!scenario.type || scenario.type == attr->prog_type)) {
        if (cmd == BPF_PROG_LOAD)
            std::snprintf(reinterpret_cast<char*>(attr->log_buf), attr->log_size,
                          "%s", scenario.log);
        errno = scenario.error;
        return -1;
    }
    const int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    scenario.fds.push_back(fd);
    return fd;
}

int main()
{
    try {
        check_no_probes();
        check_helpers();
        check_workqueue_stack();
        check_errors();
        std::puts("PASS: BPF feature probes");
        return 0;
    }
    catch (const std::exception& e) {
        std::fprintf(stderr, "FAIL: %s\n", e.what());
        return 1;
    }
}
