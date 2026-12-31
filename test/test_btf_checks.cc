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
constexpr auto submit_sqe  = "tracepoint/io_uring/io_uring_submit_sqe";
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
    enum class Fault {
        none,
        request_bitfield,
        request_ctx,
        complete_req,
        complete_user_data,
        complete_cflags,
        complete_res,
        failed_req,
        failed_error,
        async_opcode,
        async_user_data,
        async_flags,
        submit_flags,
        submit_sq_thread,
        legacy_req,
        legacy_flags,
    };
    for (auto bad :
         {Fault::none, Fault::request_bitfield, Fault::request_ctx,
          Fault::complete_req, Fault::complete_user_data, Fault::complete_cflags,
          Fault::complete_res, Fault::failed_req, Fault::failed_error,
          Fault::async_opcode, Fault::async_user_data, Fault::async_flags,
          Fault::submit_flags, Fault::submit_sq_thread, Fault::legacy_req,
          Fault::legacy_flags}) {
        Fixture f;
        auto* b     = f.b;
        int boolean = checked(btf__add_int(b, "_Bool", 1, BTF_INT_BOOL));
        int opcode  = checked(btf__add_volatile(b, f.u8));
        int nested  = checked(btf__add_union(b, nullptr, 8));
        f.field("opcode", opcode, 0, bad == Fault::request_bitfield ? 3 : 0);
        checked(btf__add_struct(b, "io_kiocb", 16));
        f.field(nullptr, nested, 0);
        f.field("ctx", bad == Fault::request_ctx ? f.u64 : f.ptr, 8);
        checked(btf__add_enum(b, "bpf_map_type", 4));
        checked(btf__add_enum_value(b, "BPF_MAP_TYPE_HASH", 1));

        const auto event = [&](const char* type, bool include_req) {
            checked(btf__add_struct(b, type, 48));
            f.field("ctx", f.ptr, 8);
            if (include_req) f.field("req", f.ptr, 16);
        };
        event("trace_event_raw_io_uring_complete", bad != Fault::complete_req);
        f.field("user_data", bad == Fault::complete_user_data ? f.u32 : f.u64,
                24);
        f.field("res", bad == Fault::complete_res ? f.u32 : f.i32, 32);
        f.field("cflags", bad == Fault::complete_cflags ? f.i32 : f.u32, 36);
        event("trace_event_raw_io_uring_req_failed", bad != Fault::failed_req);
        f.field("opcode", f.u8, 32);
        f.field("error", bad == Fault::failed_error ? f.u64 : f.i32, 36);
        event("trace_event_raw_io_uring_queue_async_work", true);
        f.field("user_data", bad == Fault::async_user_data ? f.u32 : f.u64, 24);
        f.field("opcode", bad == Fault::async_opcode ? f.u32 : f.u8, 32);
        f.field("flags", bad == Fault::async_flags ? f.i32 : f.u32, 40);
        event("trace_event_raw_io_uring_submit_req", true);
        f.field("user_data", f.u64, 24);
        f.field("opcode", f.u8, 32);
        f.field("sq_thread", bad == Fault::submit_sq_thread ? f.u8 : boolean, 33);
        f.field("flags", bad == Fault::submit_flags ? f.u8 : f.u64, 40);
        event("trace_event_raw_io_uring_submit_sqe", bad != Fault::legacy_req);
        f.field("user_data", f.u64, 24);
        f.field("opcode", f.u8, 32);
        f.field("flags", bad == Fault::legacy_flags ? f.i32 : f.u32, 36);
        f.field("sq_thread", boolean, 41);

        auto caps = f.run("io_uring",
                          {create, submit, submit_sqe, complete, async, failed});
        const bool valid =
            bad != Fault::request_bitfield && bad != Fault::request_ctx;
        const bool has_req =
            valid && bad != Fault::submit_flags && bad != Fault::submit_sq_thread;
        const bool has_sqe =
            valid && bad != Fault::legacy_req && bad != Fault::legacy_flags;
        const bool has_complete = valid && bad != Fault::complete_req &&
                                  bad != Fault::complete_user_data &&
                                  bad != Fault::complete_cflags &&
                                  bad != Fault::complete_res;
        const bool has_failed =
            valid && bad != Fault::failed_req && bad != Fault::failed_error;
        const bool has_async = valid && bad != Fault::async_opcode &&
                               bad != Fault::async_user_data &&
                               bad != Fault::async_flags;
        REQUIRE(caps.sections.at(create));
        REQUIRE(caps.sections.at(submit) == has_req);
        REQUIRE(caps.sections.at(submit_sqe) == has_sqe);
        REQUIRE(caps.sections.at(complete) == has_complete);
        REQUIRE(caps.sections.at(failed) == has_failed);
        REQUIRE(caps.sections.at(async) == has_async);

        const bool group = (has_req || has_sqe) && has_complete && has_failed;
        const auto before_btf =
            hng::detail::make_probe_plan("io_uring", caps, false);
        REQUIRE(!before_btf.disabled.count(submit) == (group && has_req));
        REQUIRE(!before_btf.disabled.count(submit_sqe) == (group && has_sqe));

        const auto plan = hng::detail::make_probe_plan("io_uring", caps);
        REQUIRE(plan.enabled());
        REQUIRE(!plan.disabled.count(create));
        REQUIRE(!plan.disabled.count(submit) == (group && has_req));
        REQUIRE(!plan.disabled.count(submit_sqe) == (group && !has_req));
        REQUIRE(!plan.disabled.count(complete) == group);
        REQUIRE(!plan.disabled.count(failed) == group);
        REQUIRE(!plan.disabled.count(async) == (group && has_async));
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

void workqueue_cases()
{
    enum class Fault {
        none,
        storage,
        no_enum,
        unsigned_cpus,
        no_work,
        function,
        req_cpu_width,
        req_cpu_bitfield,
        req_cpu_type,
        cpu_width,
        cpu_bitfield,
        cpu_type,
        signed_loc,
        bitfield_loc,
        delayed_name_length,
        no_name,
        name_length,
        name_type,
        no_pointer,
        wrong_pointer,
        legacy24,
        legacy32,
    };
    constexpr auto start = "tracepoint/workqueue/workqueue_execute_start";
    constexpr auto end   = "tracepoint/workqueue/workqueue_execute_end";
    constexpr auto arm   = "kprobe/queue_delayed_work_on";
    constexpr auto mod   = "kprobe/mod_delayed_work_on";
    constexpr auto timer = "kprobe/delayed_work_timer_fn";
    for (auto bad :
         {Fault::none, Fault::storage, Fault::no_enum, Fault::unsigned_cpus,
          Fault::no_work, Fault::function, Fault::req_cpu_width,
          Fault::req_cpu_bitfield, Fault::req_cpu_type, Fault::cpu_width,
          Fault::cpu_bitfield, Fault::cpu_type, Fault::signed_loc,
          Fault::bitfield_loc, Fault::delayed_name_length, Fault::no_name,
          Fault::name_length, Fault::name_type, Fault::no_pointer,
          Fault::wrong_pointer, Fault::legacy24, Fault::legacy32}) {
        Fixture f;
        if (bad != Fault::no_enum) {
            checked(btf__add_enum(f.b, "bpf_map_type", 4));
            checked(btf__add_enum_value(f.b, "BPF_MAP_TYPE_HASH", 1));
            if (bad != Fault::storage)
                checked(
                    btf__add_enum_value(f.b, "BPF_MAP_TYPE_TASK_STORAGE", 29));
        }
        const bool legacy = bad >= Fault::no_name;
        const auto len =
            bad == Fault::name_length || bad == Fault::delayed_name_length ? 16
            : bad == Fault::legacy24                                       ? 24
                                                                           : 32;
        const int name = checked(btf__add_array(
            f.b, f.i32, bad == Fault::name_type ? f.u8 : f.ch, len));
        const int wq   = checked(btf__add_struct(f.b, "workqueue_struct", 32));
        if (bad != Fault::no_name) f.field("name", name, 0);
        const int unrelated_ptr = checked(btf__add_ptr(f.b, f.u32));
        const int wq_ptr        = checked(btf__add_ptr(f.b, wq));
        const int enum_cpu = checked(btf__add_enum(f.b, "cpu_id", 4));
        checked(btf__add_enum_value(f.b, "CPU_0", 0));
        checked(btf__add_struct(f.b, "trace_event_raw_workqueue_queue_work", 48));
        if (bad != Fault::no_work) f.field("work", f.ptr, 8);
        f.field("function", bad == Fault::function ? f.u64 : f.ptr, 16);
        if (legacy && bad != Fault::no_pointer) {
            f.field("workqueue",
                    bad == Fault::wrong_pointer ? unrelated_ptr
                    : bad == Fault::legacy32    ? wq_ptr
                                                : f.ptr,
                    24);
        }
        if (!legacy)
            f.field("__data_loc_workqueue",
                    bad == Fault::signed_loc ? f.i32 : f.u32, 24,
                    bad == Fault::bitfield_loc ? 8 : 0);
        const int cpu_int = bad == Fault::unsigned_cpus ? f.u32 : f.i32;
        const int req_cpu_type =
            bad == Fault::req_cpu_width  ? f.u8
            : bad == Fault::req_cpu_type ? enum_cpu
                                         : cpu_int;
        const int cpu_type = bad == Fault::cpu_width  ? f.u64
                             : bad == Fault::cpu_type ? enum_cpu
                                                      : cpu_int;
        f.field("req_cpu", req_cpu_type, 32,
                bad == Fault::req_cpu_bitfield ? 16 : 0);
        f.field("cpu", cpu_type, bad == Fault::cpu_width ? 40 : 36,
                bad == Fault::cpu_bitfield ? 16 : 0);
        auto caps = f.run("workqueue", {queue, start, end, arm, mod, timer});
        const bool bad_req_cpu =
            bad >= Fault::req_cpu_width && bad <= Fault::req_cpu_type;
        const bool bad_cpu = bad >= Fault::cpu_width && bad <= Fault::cpu_type;
        const bool valid = bad < Fault::no_work || bad > Fault::cpu_type;
        const bool name_available =
            bad < Fault::signed_loc || bad >= Fault::legacy24;
        REQUIRE(caps.sections.at(queue) == valid);
        if (bad_req_cpu)
            REQUIRE(caps.reasons.at(queue) ==
                    "BTF missing or incompatible workqueue_queue_work.req_cpu");
        if (bad_cpu)
            REQUIRE(caps.reasons.at(queue) ==
                    "BTF missing or incompatible workqueue_queue_work.cpu");
        REQUIRE(caps.sections.at(start) && caps.sections.at(end));
        REQUIRE(caps.workqueue_no_stack_reason.empty() ==
                (bad != Fault::storage));
        const auto plan = hng::detail::make_probe_plan("workqueue", caps);
        REQUIRE(plan.enabled() == valid);
        if (valid) {
            REQUIRE(plan.disabled.empty());
            REQUIRE(plan.workqueue_no_stack_reason ==
                    caps.workqueue_no_stack_reason);
            REQUIRE(plan.workqueue_name_available == name_available);
        }
        if (bad == Fault::delayed_name_length) {
            const auto ordinary = f.run("workqueue", {queue, start, end});
            REQUIRE(ordinary.sections.at(queue) &&
                    ordinary.workqueue_name_available);
        }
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
    workqueue_cases();
    error_cases();
}
