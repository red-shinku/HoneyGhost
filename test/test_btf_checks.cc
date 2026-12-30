/**
 * @file test_btf_checks.cc
 * @brief 用合成 BTF 验证原型、字段布局和任务存储依赖的裁剪范围。
 */
#include "agent/bpf_loader/src/compat/btf_checks.hpp"

#include <bpf/btf.h>

#include <memory>
#include <stdexcept>

namespace {
using hng::detail::check_target_btf;
using hng::detail::KernelCapabilities;

#define REQUIRE(expr)                                                   \
    do {                                                                \
        if (!(expr))                                                    \
            throw std::runtime_error(std::string(#expr) + " at line " + \
                                     std::to_string(__LINE__));         \
    } while (false)

constexpr auto kernel      = "kprobe/kernel_thread";
constexpr auto complete    = "tracepoint/io_uring/io_uring_complete";
constexpr auto async       = "tracepoint/io_uring/io_uring_queue_async_work";
constexpr auto submit      = "tracepoint/io_uring/io_uring_submit_req";
constexpr auto failed      = "tracepoint/io_uring/io_uring_req_failed";
constexpr auto create      = "tracepoint/io_uring/io_uring_create";
constexpr auto queue       = "tracepoint/workqueue/workqueue_queue_work";
constexpr auto rename_task = "tracepoint/task/task_rename";
constexpr auto migrate     = "tracepoint/cgroup/cgroup_attach_task";

int checked(int result)
{
    REQUIRE(result >= 0);
    return result;
}

struct Fixture {
    std::unique_ptr<btf, decltype(&btf__free)> storage{btf__new_empty(),
                                                       btf__free};
    btf* b  = storage.get();
    int i32 = checked(btf__add_int(b, "int", 4, BTF_INT_SIGNED));
    int u32 = checked(btf__add_int(b, "unsigned int", 4, 0));
    int u8  = checked(btf__add_int(b, "unsigned char", 1, 0));
    int u64 = checked(btf__add_int(b, "unsigned long long", 8, 0));
    int ch  = checked(btf__add_int(b, "char", 1, BTF_INT_SIGNED));
    int ptr = checked(btf__add_ptr(b, 0));

    void field(const char* name, int id, int byte, int bits = 0)
    {
        checked(btf__add_field(b, name, id, byte * 8, bits));
    }

    KernelCapabilities run(const char* line,
                           std::initializer_list<const char*> sections)
    {
        KernelCapabilities caps;
        for (auto section : sections) caps.sections.emplace(section, true);
        check_target_btf(line, caps, b);
        for (const auto& [key, enabled] : caps.sections) {
            REQUIRE(enabled ? !caps.reasons.count(key)
                            : !caps.reasons.at(key).empty());
        }
        REQUIRE(caps.sections.size() == sections.size());
        return caps;
    }
};

void kthread_cases()
{
    for (int bad = 0; bad <= 6; ++bad) {
        Fixture f;
        auto* b = f.b;
        int fn  = checked(btf__add_func_proto(b, f.i32));
        checked(btf__add_func_param(b, "arg", f.ptr));
        int callback = checked(btf__add_ptr(b, fn));
        int c        = checked(btf__add_const(b, f.ch));
        int str      = checked(btf__add_ptr(b, bad == 1 ? f.ch : c));
        int alias    = checked(btf__add_typedef(b, "name_t", str));
        int proto    = checked(btf__add_func_proto(b, f.i32));
        checked(btf__add_func_param(b, "fn", callback));
        checked(btf__add_func_param(b, "arg", bad == 2 ? str : f.ptr));
        checked(btf__add_func_param(b, bad == 3 ? "flags" : "name",
                                    bad == 4 ? f.u64 : alias));
        checked(btf__add_func(b, "kernel_thread", BTF_FUNC_GLOBAL, proto));
        checked(btf__add_struct(b, "kthread_create_info", 16));
        f.field("threadfn", bad == 5 ? f.ptr : callback, 0);
        if (bad != 6) f.field("data", f.ptr, 8);
        REQUIRE(f.run("kthread", {kernel}).sections.at(kernel) == (bad == 0));
    }
}

void request_cases()
{
    for (int bad = 0; bad <= 6; ++bad) {
        Fixture f;
        auto* b    = f.b;
        int opcode = checked(btf__add_volatile(b, f.u8));
        int nested = checked(btf__add_union(b, nullptr, 8));
        f.field("opcode", opcode, 0, bad == 1 ? 3 : 0);
        checked(btf__add_struct(b, "io_kiocb", 16));
        f.field(nullptr, nested, 0);
        f.field("ctx", bad == 2 ? f.u64 : f.ptr, 8);
        checked(btf__add_struct(b, "trace_event_raw_io_uring_complete", 16));
        if (bad != 3) f.field("req", f.ptr, 0);
        f.field("cflags", bad == 6 ? f.i32 : f.u32, 8);
        checked(
            btf__add_struct(b, "trace_event_raw_io_uring_queue_async_work", 16));
        f.field("opcode", bad == 4 ? f.u32 : f.u8, 0);
        f.field("user_data", bad == 5 ? f.u32 : f.u64, 8);
        auto caps  = f.run("io_uring", {create, submit, complete, async, failed});
        bool valid = bad != 1 && bad != 2;
        REQUIRE(caps.sections.at(create));
        REQUIRE(caps.sections.at(submit) == valid);
        REQUIRE(caps.sections.at(failed) == valid);
        REQUIRE(caps.sections.at(complete) == (valid && bad != 3 && bad != 6));
        REQUIRE(caps.sections.at(async) == (valid && bad != 4 && bad != 5));
    }
}

void lifecycle_cases()
{
    for (bool shifted : {false, true}) {
        for (int bad = 0; bad <= 12; ++bad) {
            Fixture f;
            auto* b           = f.b;
            int comm          = checked(btf__add_array(b, f.i32, f.ch, 16));
            int short_comm    = checked(btf__add_array(b, f.i32, f.ch, 8));
            int wrong_element = checked(btf__add_array(b, f.i32, f.u8, 16));
            checked(btf__add_struct(b, "trace_event_raw_task_rename", 64));
            if (bad != 1)
                f.field("pid", bad == 2 ? f.u32 : f.i32, shifted ? 16 : 8);
            if (bad != 3)
                f.field("oldcomm", bad == 4 ? short_comm : comm,
                        shifted ? 24 : 12);
            if (bad != 5)
                f.field("newcomm", bad == 6 ? wrong_element : comm,
                        shifted ? 48 : 28);

            checked(btf__add_struct(b, "trace_event_raw_cgroup_migrate", 48));
            if (bad != 7)
                f.field("pid", bad == 8 ? f.u64 : f.i32, shifted ? 24 : 20,
                        bad == 9 ? 16 : 0);
            if (bad != 10)
                f.field("__data_loc_dst_path",
                        bad == 11   ? f.i32
                        : bad == 12 ? comm
                                    : f.u32,
                        shifted ? 36 : 24);

            constexpr auto birth = "kprobe/wake_up_new_task";
            auto caps = f.run("syscall", {rename_task, migrate, birth});
            REQUIRE(caps.sections.at(rename_task) == (bad == 0 || bad > 6));
            REQUIRE(caps.sections.at(migrate) == (bad <= 6));
            REQUIRE(caps.sections.at(birth));
        }
    }
}

void storage_cases()
{
    for (int bad = 0; bad <= 2; ++bad) {
        Fixture f;
        checked(btf__add_enum(f.b, "bpf_map_type", 4));
        checked(btf__add_enum_value(f.b, "BPF_MAP_TYPE_HASH", 1));
        if (bad != 1)
            checked(btf__add_enum_value(f.b, "BPF_MAP_TYPE_TASK_STORAGE", 29));
        checked(btf__add_struct(f.b, "trace_event_raw_workqueue_queue_work", 8));
        if (bad == 2)
            f.field("workqueue", f.ptr, 0);
        else
            f.field("__data_loc_workqueue", f.u32, 0);
        constexpr auto start = "tracepoint/workqueue/workqueue_execute_start";
        auto caps            = f.run("workqueue", {queue, start});
        REQUIRE(caps.sections.at(queue) == (bad == 0));
        REQUIRE(caps.sections.at(start) == (bad != 1));
        REQUIRE(f.run("io_uring", {create}).sections.at(create) == (bad != 1));
    }
}

void error_cases()
{
    Fixture f;
    KernelCapabilities caps;
    caps.sections[kernel] = false;
    caps.reasons[kernel]  = "previous check";
    check_target_btf("kthread", caps, f.b);
    REQUIRE(!caps.sections.at(kernel));
    REQUIRE(caps.reasons.at(kernel) == "previous check");
    try {
        check_target_btf("kthread", caps, nullptr);
    }
    catch (const std::runtime_error&) {
        return;
    }
    throw std::runtime_error("Expected invalid BTF to throw");
}
}  // namespace

int main()
{
    kthread_cases();
    request_cases();
    lifecycle_cases();
    storage_cases();
    error_cases();
}
