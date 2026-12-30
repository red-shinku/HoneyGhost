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

enum class Step { Btf, Map, Fetch, Task, Storage };
struct Scenario {
    Step fail       = Step::Fetch;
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
    if (code[0].code != (BPF_JMP | BPF_CALL)) {
        CHECK(attr.insn_cnt == 5 &&
              code[3].code == (BPF_STX | BPF_ATOMIC | BPF_DW));
        CHECK(code[3].imm == (BPF_ADD | BPF_FETCH));
        return Step::Fetch;
    }
    CHECK(code[0].imm == BPF_FUNC_get_current_task_btf);
    if (attr.insn_cnt == 3) return Step::Task;
    CHECK(attr.insn_cnt == 9 && code[6].imm == BPF_FUNC_task_storage_get);
    CHECK(code[2].src_reg == BPF_PSEUDO_MAP_FD &&
          fcntl(code[2].imm, F_GETFD) >= 0);
    return Step::Storage;
}

void run(std::string_view line, KernelCapabilities& caps, Step fail = Step::Fetch,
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

void check_allocator()
{
    const char* missing = "BPF_STX uses reserved fields\n";
    auto net            = candidates(
        {"kprobe/sock_create_kern", kSocket, kControl, "kprobe/sock_sendmsg"});
    run("net", net, Step::Fetch, EINVAL, missing, BPF_PROG_TYPE_KPROBE);
    CHECK(!net.sections.at(kSocket) && net.sections.at(kControl));
    CHECK(net.sections.at("kprobe/sock_sendmsg") &&
          !net.reasons.at(kSocket).empty());
    CHECK(make_probe_plan("net", net).disabled.size() == 2);
    auto kt = candidates({kBirth, "tracepoint/sched/sched_process_exit"});
    run("kthread", kt, Step::Fetch, EINVAL, missing);
    CHECK(!kt.sections.at(kBirth) && scenario.calls.size() == 1);
    auto umh = candidates({"kprobe/call_usermodehelper_exec",
                           "kprobe/call_usermodehelper_exec_async",
                           "tracepoint/sched/sched_process_exec"});
    run("umh", umh, Step::Fetch, EINVAL, missing);
    CHECK(!make_probe_plan("umh", umh).enabled() && scenario.calls.size() == 1);
    auto io = candidates({kCreate, kSubmit, kComplete, kFailed, kAsync});
    run("io_uring", io, Step::Fetch, EINVAL, missing);
    CHECK(!io.sections.at(kCreate) && !io.sections.at(kSubmit) &&
          scenario.calls.size() == 1);
    auto wq = candidates({kQueue, "tracepoint/workqueue/workqueue_execute_start",
                          "tracepoint/workqueue/workqueue_execute_end"});
    run("workqueue", wq, Step::Fetch, EINVAL, missing);
    CHECK(!wq.sections.at(kQueue) && scenario.calls.size() == 1);
    run("workqueue", wq);
    CHECK(scenario.calls.empty());
}

void check_helpers()
{
    auto io = candidates({kCreate, kSubmit, kComplete, kFailed, kAsync});
    run("io_uring", io, Step::Storage, EINVAL,
        "unknown func bpf_task_storage_get#156\n", BPF_PROG_TYPE_TRACEPOINT);
    CHECK(io.sections.at(kCreate) && io.sections.at(kSubmit));
    for (auto s : {kComplete, kFailed, kAsync})
        CHECK(!io.sections.at(s) && !io.reasons.at(s).empty());
    CHECK(make_probe_plan("io_uring", io).disabled.size() == 4);
    CHECK(scenario.calls.size() == 5);
    io.reasons[kAsync] = "previous reason";
    run("io_uring", io);
    CHECK(io.reasons.at(kAsync) == "previous reason" && !io.sections.at(kAsync));
    CHECK(scenario.calls.size() == 4 && scenario.calls.back() == Step::Map);
    auto wq = candidates({kQueue, "tracepoint/workqueue/workqueue_execute_start",
                          "tracepoint/workqueue/workqueue_execute_end", kDelayed,
                          "kprobe/mod_delayed_work_on", kTimer});
    run("workqueue", wq, Step::Storage, EINVAL,
        "unknown func bpf_task_storage_get#156", BPF_PROG_TYPE_KPROBE);
    CHECK(wq.sections.at(kQueue) && !wq.sections.at(kDelayed) &&
          wq.sections.at(kTimer));
    CHECK(make_probe_plan("workqueue", wq).disabled.size() == 3);
    auto net = candidates({kControl, "kprobe/sock_sendmsg"});
    run("net", net, Step::Task, EINVAL,
        "unknown func bpf_get_current_task_btf#158", BPF_PROG_TYPE_TRACEPOINT);
    CHECK(!net.sections.at(kControl) && net.sections.at("kprobe/sock_sendmsg"));
    run("syscall", net);
    CHECK(scenario.calls.empty());
}

void check_errors()
{
    auto io = candidates({kCreate, kSubmit, kComplete, kFailed, kAsync});
    for (int error : {EPERM, EACCES, ENOMEM, ENOSPC, EAGAIN, EMFILE}) {
        run("io_uring", io, Step::Fetch, error, "BPF_STX uses reserved fields", 0,
            true);
    }
    for (auto step : {Step::Map, Step::Btf})
        run("io_uring", io, step, EINVAL, "", 0, true);
    for (auto log :
         {"", "invalid stack read", "unknown func bpf_get_current_task_btf#158",
          "unknown func bpf_task_storage_get#1560"}) {
        run("io_uring", io, Step::Storage, EINVAL, log, 0, true);
    }
    CHECK(io.reasons.empty());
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
        check_allocator();
        check_helpers();
        check_errors();
        std::puts("PASS: BPF feature probes");
        return 0;
    }
    catch (const std::exception& e) {
        std::fprintf(stderr, "FAIL: %s\n", e.what());
        return 1;
    }
}
