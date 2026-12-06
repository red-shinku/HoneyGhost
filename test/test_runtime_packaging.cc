/**
 * @file test_runtime_packaging.cc
 * @brief RuntimePackaging 的单元测试
 * @details
 * 覆盖单条包装路径（纯转换，无 IO / 无特权）：
 *  - 进程身份取自事件头的 (pid, pid_start_time)，与 ppid 无关；
 *  - 父进程身份取自事件头的 (ppid, ppid_start_time)，与主体进程互不影响；
 *  - 事件来源取自事件头的 type，不由采集线硬编码；
 *  - 语义子类型取自事件头的 subtype（PROCESS..KERNEL），不由载荷 variant
 * 下标推导；
 *  - roleID / contextID 原样透传，0（未落定）不被改写、不视为异常；
 *  - 事件时刻的进程镜像 exe 原样填入运行时信息；
 *  - 发起者归属 originRoleID/originRoleLabel/originContextID 取自 origin 快照；
 *  - 载荷被完整搬运：头部与内层载荷均可从产物中取回；
 *  - 源事件以右值传入时同样保留载荷。
 * @author red-shinku
 * @date 2026.10.10
 */

#include "agent/runtime_engine/src/runtime_packaging.hpp"

#include <cstdint>
#include <cstdio>
#include <utility>
#include <variant>

namespace {

int g_fail = 0;

#define CHECK(cond, msg)                                                         \
    do {                                                                         \
        if (!(cond)) {                                                           \
            ++g_fail;                                                            \
            std::fprintf(stderr, "[FAIL] %s:%d  %s\n", __FILE__, __LINE__, msg); \
        }                                                                        \
    } while (0)

hng::syscall_semantic_data make_syscall(uint32_t pid, uint64_t pid_start_time,
                                        uint32_t ppid, uint64_t ppid_start_time)
{
    hng::syscall_semantic_data ev;
    ev.head.pid             = pid;
    ev.head.pid_start_time  = pid_start_time;
    ev.head.ppid            = ppid;
    ev.head.ppid_start_time = ppid_start_time;
    ev.head.type            = hng::EventType::SYSCALL_EVENT;
    ev.head.subtype         = hng::Subtype::UNKNOWN;
    ev.head.ts_ns           = 123456789;
    ev.head.tid             = 4321;
    ev.head.task_kind       = hng::TaskKind::USER;
    return ev;
}

const hng::syscall_semantic_data& syscall_of(const hng::RuntimeEvent& event)
{
    return std::get<hng::syscall_semantic_data>(event.data);
}

AttributionSnapshot make_subject(uint32_t roleID, hng::role_label_t roleLabel,
                                 uint32_t contextID, std::string exe)
{
    AttributionSnapshot snapshot;
    snapshot.roleID    = roleID;
    snapshot.roleLabel = std::move(roleLabel);
    snapshot.contextID = contextID;
    snapshot.exe       = std::move(exe);
    return snapshot;
}

AttributionSnapshot make_origin(uint32_t roleID, hng::role_label_t roleLabel,
                                uint32_t contextID)
{
    AttributionSnapshot snapshot;
    snapshot.roleID    = roleID;
    snapshot.roleLabel = std::move(roleLabel);
    snapshot.contextID = contextID;
    return snapshot;
}

void run_syscall_identity_and_type()
{
    hng::syscall_semantic_data src = make_syscall(1001, 555, 900, 111);
    src.head.subtype               = hng::Subtype::PROCESS;
    src.data.emplace<hng::process_semantic_data>();

    const hng::RuntimeEvent event = RuntimePackaging::pack(
        src, make_subject(7, "nginx:1.25", 33, "/usr/sbin/nginx"),
        AttributionSnapshot{});

    CHECK(event.runtimeInfo.process.pid == 1001, "进程身份应取事件头的 pid");
    CHECK(event.runtimeInfo.process.pid_start_time == 555,
          "进程身份应取事件头的 pid_start_time");
    CHECK(event.runtimeInfo.etype == hng::EventType::SYSCALL_EVENT,
          "事件来源应取事件头的 type");
    CHECK(event.runtimeInfo.tsNs == 123456789, "事件时刻应取事件头的 ts_ns");
    CHECK(event.runtimeInfo.tid == 4321, "执行线程应取事件头的 tid");
    CHECK(event.runtimeInfo.taskKind == hng::TaskKind::USER,
          "执行主体类别应取事件头的 task_kind");
    CHECK(event.runtimeInfo.subtype == hng::Subtype::PROCESS,
          "语义子类型应取事件头的 subtype");
    CHECK(event.runtimeInfo.roleID == 7 && event.runtimeInfo.contextID == 33,
          "归属应按入参透传");
    CHECK(event.runtimeInfo.roleLabel == "nginx:1.25", "角色标签应按入参透传");
    CHECK(event.runtimeInfo.exe == "/usr/sbin/nginx", "进程镜像应按入参透传");
    CHECK(std::get<hng::syscall_semantic_data>(event.data).head.pid == 1001,
          "头部应随载荷一并搬运");
}

void run_syscall_payload_kinds()
{
    // 内层换成别的载荷，事件来源仍是 SYSCALL_EVENT
    hng::syscall_semantic_data src = make_syscall(3, 30, 1, 10);
    src.head.subtype               = hng::Subtype::EXEC;
    auto& exec_payload             = src.data.emplace<hng::exec_semantic_data>();
    exec_payload.set_semantic_filename("/bin/sh");
    exec_payload.set_syscall_name("execve");

    const hng::RuntimeEvent event = RuntimePackaging::pack(
        std::move(src), make_subject(0, "", 4, "/bin/sh"), AttributionSnapshot{});

    CHECK(event.runtimeInfo.etype == hng::EventType::SYSCALL_EVENT,
          "内层 exec 载荷不应影响事件来源");
    CHECK(event.runtimeInfo.subtype == hng::Subtype::EXEC,
          "语义子类型应取事件头的 EXEC");
    const hng::syscall_semantic_data& packed = syscall_of(event);
    CHECK(packed.data.index() == 1, "内层载荷应保持为 exec");
    const hng::exec_semantic_data& exec_packed =
        std::get<hng::exec_semantic_data>(packed.data);
    CHECK(event.runtimeInfo.exe == "/bin/sh", "进程镜像应随事件一并搬运");
    CHECK(exec_packed.semantic_filename() == "/bin/sh", "内层载荷内容应被搬运");
    CHECK(exec_packed.syscall_name() == "execve", "内层载荷内容应被搬运");
}

void run_unsettled_ids()
{
    hng::syscall_semantic_data src = make_syscall(5, 50, 1, 10);
    src.data.emplace<hng::process_semantic_data>();

    const hng::RuntimeEvent event =
        RuntimePackaging::pack(src, AttributionSnapshot{}, AttributionSnapshot{});

    CHECK(event.runtimeInfo.roleID == 0 && event.runtimeInfo.contextID == 0,
          "未落定（0）应原样透传");
    CHECK(event.runtimeInfo.roleLabel.empty(), "未落定时角色标签为空");
    CHECK(event.runtimeInfo.exe.empty(), "镜像未知时为空");
}

void run_payload_carried_by_value()
{
    hng::syscall_semantic_data src = make_syscall(6, 60, 1, 10);
    auto& payload = src.data.emplace<hng::process_semantic_data>();
    payload.set_exit_code(-11);
    payload.set_syscall_name("exit_group");

    const hng::RuntimeEvent event = RuntimePackaging::pack(
        std::move(src), make_subject(9, "tool:1", 9, "/bin/tool"),
        AttributionSnapshot{});

    const hng::syscall_semantic_data& packed = syscall_of(event);
    CHECK(packed.head.pid == 6 && packed.head.pid_start_time == 60,
          "头部应随载荷一并搬运");
    const hng::process_semantic_data& proc_packed =
        std::get<hng::process_semantic_data>(packed.data);
    CHECK(proc_packed.exit_code() == -11, "退出码应被搬运");
    CHECK(proc_packed.syscall_name() == "exit_group", "系统调用名应被搬运");
}

void run_etype_and_corr_from_head()
{
    hng::syscall_semantic_data src = make_syscall(70, 700, 1, 10);
    src.head.type                  = hng::EventType::KTHREAD_EVENT;
    src.head.task_kind             = hng::TaskKind::KTHREAD;
    src.head.tid                   = 71;
    src.head.corr.id               = 0xABCDEF;
    src.head.corr.kind             = hng::CorrKind::KTASK;
    src.head.corr.matchType        = hng::CorrMatchType::TASK;
    src.head.corr.initiator        = hng::Process{1, 10};
    src.data.emplace<hng::process_semantic_data>();

    const hng::RuntimeEvent event = RuntimePackaging::pack(
        src, AttributionSnapshot{}, make_origin(11, "origin:1", 5));

    CHECK(event.runtimeInfo.etype == hng::EventType::KTHREAD_EVENT,
          "etype 应原样取事件头的 type");
    CHECK(event.runtimeInfo.taskKind == hng::TaskKind::KTHREAD,
          "taskKind 应原样取事件头");
    CHECK(event.runtimeInfo.tid == 71, "tid 应原样取事件头");
    CHECK(event.runtimeInfo.corr.id == 0xABCDEF, "关联令牌应原样取事件头");
    CHECK(event.runtimeInfo.corr.kind == hng::CorrKind::KTASK,
          "关联种类应原样取事件头");
    CHECK(event.runtimeInfo.corr.matchType == hng::CorrMatchType::TASK,
          "关联依据应原样取事件头");
    CHECK(event.runtimeInfo.corr.initiator == (hng::Process{1, 10}),
          "发起者身份应原样取事件头");
    CHECK(event.runtimeInfo.originRoleID == 11 &&
              event.runtimeInfo.originRoleLabel == "origin:1" &&
              event.runtimeInfo.originContextID == 5,
          "发起者归属应取 origin 快照");
}

void run_parent_from_head()
{
    hng::syscall_semantic_data src = make_syscall(1001, 555, 900, 111);
    src.data.emplace<hng::process_semantic_data>();

    const hng::RuntimeEvent event =
        RuntimePackaging::pack(src, AttributionSnapshot{}, AttributionSnapshot{});

    CHECK(event.runtimeInfo.parent.pid == 900, "父进程 pid 应取事件头的 ppid");
    CHECK(event.runtimeInfo.parent.pid_start_time == 111,
          "父进程 start_time 应取事件头的 ppid_start_time");
    CHECK(event.runtimeInfo.process.pid == 1001 &&
              event.runtimeInfo.process.pid_start_time == 555,
          "父进程字段不应影响主体进程");
}

/// @brief 打包一条已填 subtype 的 syscall 事件并核对 subtype 与 etype
void check_syscall_subtype(const hng::syscall_semantic_data& src,
                           hng::Subtype expected, const char* msg)
{
    const hng::RuntimeEvent event =
        RuntimePackaging::pack(src, AttributionSnapshot{}, AttributionSnapshot{});
    CHECK(event.runtimeInfo.subtype == expected, msg);
    CHECK(event.runtimeInfo.etype == hng::EventType::SYSCALL_EVENT,
          "内层载荷变化不应影响 etype");
}

void run_syscall_event_subtypes()
{
    hng::syscall_semantic_data src = make_syscall(9, 90, 1, 10);

    src.head.subtype               = hng::Subtype::PROCESS;
    src.data.emplace<hng::process_semantic_data>();
    check_syscall_subtype(src, hng::Subtype::PROCESS, "第 1 个载荷应为 PROCESS");

    src.head.subtype = hng::Subtype::EXEC;
    src.data.emplace<hng::exec_semantic_data>();
    check_syscall_subtype(src, hng::Subtype::EXEC, "第 2 个载荷应为 EXEC");

    src.head.subtype = hng::Subtype::CREDENTIAL;
    src.data.emplace<hng::credential_semantic_data>();
    check_syscall_subtype(src, hng::Subtype::CREDENTIAL,
                          "第 3 个载荷应为 CREDENTIAL");

    src.head.subtype = hng::Subtype::NAMESPACE;
    src.data.emplace<hng::namespace_semantic_data>();
    check_syscall_subtype(src, hng::Subtype::NAMESPACE,
                          "第 4 个载荷应为 NAMESPACE");

    src.head.subtype = hng::Subtype::FILE;
    src.data.emplace<hng::file_syscall_semantic_data>();
    check_syscall_subtype(src, hng::Subtype::FILE, "第 5 个载荷应为 FILE");

    src.head.subtype = hng::Subtype::MEMORY;
    src.data.emplace<hng::memory_semantic_data>();
    check_syscall_subtype(src, hng::Subtype::MEMORY, "第 6 个载荷应为 MEMORY");

    src.head.subtype = hng::Subtype::NETWORK;
    src.data.emplace<hng::network_syscall_semantic_data>();
    check_syscall_subtype(src, hng::Subtype::NETWORK, "第 7 个载荷应为 NETWORK");

    src.head.subtype = hng::Subtype::KERNEL;
    src.data.emplace<hng::kernel_semantic_data>();
    check_syscall_subtype(src, hng::Subtype::KERNEL, "第 8 个载荷应为 KERNEL");
}

void run_subtype_not_derived_from_index()
{
    // 头里的数值与载荷变体故意错位：产物必须原样保留头里的值
    hng::syscall_semantic_data src = make_syscall(10, 100, 1, 10);
    src.head.subtype               = hng::Subtype::KERNEL;
    src.data.emplace<hng::process_semantic_data>();

    const hng::RuntimeEvent event =
        RuntimePackaging::pack(src, AttributionSnapshot{}, AttributionSnapshot{});
    CHECK(event.runtimeInfo.subtype == hng::Subtype::KERNEL,
          "subtype 不应由变体下标推出");
    CHECK(std::get<hng::syscall_semantic_data>(event.data).data.index() == 0,
          "载荷本身不应被改写");
}

void run_event_subtype_values()
{
    CHECK(static_cast<uint8_t>(hng::Subtype::UNKNOWN) == 0, "UNKNOWN 取 0");
    CHECK(static_cast<uint8_t>(hng::Subtype::PROCESS) == 1, "PROCESS 取 1");
    CHECK(static_cast<uint8_t>(hng::Subtype::EXEC) == 2, "EXEC 取 2");
    CHECK(static_cast<uint8_t>(hng::Subtype::CREDENTIAL) == 3, "CREDENTIAL 取 3");
    CHECK(static_cast<uint8_t>(hng::Subtype::NAMESPACE) == 4, "NAMESPACE 取 4");
    CHECK(static_cast<uint8_t>(hng::Subtype::FILE) == 5, "FILE 取 5");
    CHECK(static_cast<uint8_t>(hng::Subtype::MEMORY) == 6, "MEMORY 取 6");
    CHECK(static_cast<uint8_t>(hng::Subtype::NETWORK) == 7, "NETWORK 取 7");
    CHECK(static_cast<uint8_t>(hng::Subtype::KERNEL) == 8, "KERNEL 取 8");
}

// ---- 内核线程 ----

hng::kthread_semantic_data make_kthread(uint32_t pid, uint64_t pid_start_time,
                                        uint32_t ppid, uint64_t ppid_start_time)
{
    hng::kthread_semantic_data ev;
    ev.head.pid             = pid;
    ev.head.pid_start_time  = pid_start_time;
    ev.head.ppid            = ppid;
    ev.head.ppid_start_time = ppid_start_time;
    ev.head.type            = hng::EventType::KTHREAD_EVENT;
    ev.head.subtype         = hng::Subtype::BIRTH;
    ev.head.ts_ns           = 987654321;
    ev.head.tid             = 1234;
    ev.head.task_kind       = hng::TaskKind::KTHREAD;
    ev.head.comm            = "kworker/0:0";
    return ev;
}

const hng::kthread_semantic_data& kthread_of(const hng::RuntimeEvent& event)
{
    return std::get<hng::kthread_semantic_data>(event.data);
}

/// @brief 内核线程：头字段、关联块、发起者归属、载荷变体与内容一并搬运
void run_kthread_identity_and_type()
{
    hng::kthread_semantic_data src = make_kthread(2211, 22110, 2, 20);
    src.head.corr.id               = 0;
    src.head.corr.kind             = hng::CorrKind::KTASK;
    src.head.corr.matchType        = hng::CorrMatchType::ORPHAN;
    src.head.corr.initiator        = hng::Process{1234, 12340};
    auto& birth = src.data.emplace<hng::kthread_birth_semantic_data>();
    birth.set_task_flags(0x400);
    birth.set_creator_tid(1234);
    birth.set_creator_task_kind(0);
    birth.set_real_parent_pid(2);
    birth.set_creator_source(1);
    birth.set_umh_hint(0);
    birth.set_creator_comm("systemd");

    const hng::RuntimeEvent event = RuntimePackaging::pack(
        src, AttributionSnapshot{}, make_origin(11, "origin:1", 5));

    CHECK((event.runtimeInfo.process == hng::Process{2211, 22110}),
          "内核线程主体身份应取事件头");
    CHECK((event.runtimeInfo.parent == hng::Process{2, 20}),
          "内核线程父进程应取事件头的 ppid");
    CHECK(event.runtimeInfo.etype == hng::EventType::KTHREAD_EVENT,
          "事件来源应取事件头");
    CHECK(event.runtimeInfo.subtype == hng::Subtype::BIRTH,
          "语义子类型应取事件头");
    CHECK(event.runtimeInfo.tsNs == 987654321 && event.runtimeInfo.tid == 1234,
          "时刻与执行线程应取事件头");
    CHECK(event.runtimeInfo.taskKind == hng::TaskKind::KTHREAD,
          "执行主体类别应取事件头");
    CHECK(event.runtimeInfo.corr.id == 0 &&
              event.runtimeInfo.corr.kind == hng::CorrKind::KTASK &&
              event.runtimeInfo.corr.matchType == hng::CorrMatchType::ORPHAN &&
              (event.runtimeInfo.corr.initiator == hng::Process{1234, 12340}),
          "关联块应原样取事件头");
    CHECK(event.runtimeInfo.originRoleID == 11 &&
              event.runtimeInfo.originRoleLabel == "origin:1" &&
              event.runtimeInfo.originContextID == 5,
          "发起者归属应取 origin 快照");
    CHECK(event.runtimeInfo.roleID == 0 && event.runtimeInfo.contextID == 0 &&
              event.runtimeInfo.roleLabel.empty() &&
              event.runtimeInfo.exe.empty(),
          "内核线程主体归属应为空快照");

    const hng::kthread_semantic_data& packed = kthread_of(event);
    CHECK(packed.data.index() == 0, "内层载荷应保持为诞生");
    CHECK(packed.head.comm == "kworker/0:0", "头部应随载荷一并搬运");
    const hng::kthread_birth_semantic_data& birth_packed =
        std::get<hng::kthread_birth_semantic_data>(packed.data);
    CHECK(birth_packed.task_flags() == 0x400, "任务标志应被搬运");
    CHECK(birth_packed.creator_tid() == 1234, "创建者 tid 应被搬运");
    CHECK(birth_packed.creator_task_kind() == 0,
          "创建者类别是内核裸值，按 0..2 原样搬运");
    CHECK(birth_packed.real_parent_pid() == 2 &&
              birth_packed.creator_source() == 1 && birth_packed.umh_hint() == 0,
          "其余数值字段应被搬运");
    CHECK(birth_packed.creator_comm() == "systemd", "创建者进程名应被搬运");
}

/// @brief 三种载荷各落一个变体，subtype 仍取事件头
void run_kthread_payload_kinds()
{
    hng::kthread_semantic_data src = make_kthread(3, 30, 2, 20);

    src.head.subtype               = hng::Subtype::BIRTH;
    src.data.emplace<hng::kthread_birth_semantic_data>();
    CHECK(
        RuntimePackaging::pack(src, AttributionSnapshot{}, AttributionSnapshot{})
                .runtimeInfo.subtype == hng::Subtype::BIRTH,
        "第 1 个载荷应为 BIRTH");

    src.head.subtype   = hng::Subtype::EXIT;
    auto& exit_payload = src.data.emplace<hng::kthread_exit_semantic_data>();
    exit_payload.set_exit_code(-9);
    exit_payload.set_exit_signal(9);
    exit_payload.set_lifetime_ns(123);
    exit_payload.set_task_flags(0x400);
    hng::RuntimeEvent event =
        RuntimePackaging::pack(src, AttributionSnapshot{}, AttributionSnapshot{});
    CHECK(event.runtimeInfo.subtype == hng::Subtype::EXIT,
          "第 2 个载荷应为 EXIT");
    const hng::kthread_semantic_data& packed = kthread_of(event);
    CHECK(packed.data.index() == 1, "退出载荷应保持为第 2 个变体");
    const hng::kthread_exit_semantic_data& exit_packed =
        std::get<hng::kthread_exit_semantic_data>(packed.data);
    CHECK(exit_packed.exit_code() == -9 && exit_packed.exit_signal() == 9 &&
              exit_packed.lifetime_ns() == 123 &&
              exit_packed.task_flags() == 0x400,
          "退出载荷内容应被搬运");

    src.head.subtype     = hng::Subtype::RENAME;
    auto& rename_payload = src.data.emplace<hng::kthread_rename_semantic_data>();
    rename_payload.set_old_comm("kworker/0:0");
    rename_payload.set_renamer_tid(2211);
    rename_payload.set_renamer_task_kind(1);
    event =
        RuntimePackaging::pack(src, AttributionSnapshot{}, AttributionSnapshot{});
    CHECK(event.runtimeInfo.subtype == hng::Subtype::RENAME,
          "第 3 个载荷应为 RENAME");
    const hng::kthread_rename_semantic_data& rename_packed =
        std::get<hng::kthread_rename_semantic_data>(kthread_of(event).data);
    CHECK(rename_packed.old_comm() == "kworker/0:0" &&
              rename_packed.renamer_tid() == 2211 &&
              rename_packed.renamer_task_kind() == 1,
          "改名载荷内容应被搬运");
}

/// @brief subtype 与变体故意错位：产物必须原样保留头里的值
void run_kthread_subtype_not_derived_from_index()
{
    hng::kthread_semantic_data src = make_kthread(4, 40, 2, 20);
    src.head.subtype               = hng::Subtype::RENAME;
    src.data.emplace<hng::kthread_birth_semantic_data>();

    const hng::RuntimeEvent event =
        RuntimePackaging::pack(src, AttributionSnapshot{}, AttributionSnapshot{});
    CHECK(event.runtimeInfo.subtype == hng::Subtype::RENAME,
          "subtype 不应由变体下标推出");
    CHECK(kthread_of(event).data.index() == 0, "载荷本身不应被改写");

    // 子类型值域与内核侧一致
    CHECK(static_cast<int>(hng::Subtype::BIRTH) == 32, "BIRTH 取 32");
    CHECK(static_cast<int>(hng::Subtype::EXIT) == 33, "EXIT 取 33");
    CHECK(static_cast<int>(hng::Subtype::RENAME) == 34, "RENAME 取 34");
}

/// @brief io_uring 五种载荷按头 subtype 搬运，关联块与归属快照原样填齐
void run_io_uring_packaging()
{
    hng::io_uring_semantic_data src;
    src.head.pid            = 1234;
    src.head.pid_start_time = 12340;
    src.head.tid            = 3312;
    src.head.type           = hng::EventType::IO_URING_EVENT;
    src.head.subtype        = hng::Subtype::SUBMIT;
    src.head.task_kind      = hng::TaskKind::IO_WORKER;
    src.head.ts_ns          = 777;
    src.head.corr.id        = 0x5678;
    src.head.corr.kind      = hng::CorrKind::IO_URING_REQ;
    src.head.corr.matchType = hng::CorrMatchType::PTR;
    src.head.corr.initiator = hng::Process{1234, 12340};
    auto& payload = src.data.emplace<hng::io_uring_submit_semantic_data>();
    payload.set_user_data(0xdeadbeef);
    payload.set_opcode(22);
    payload.set_req_token(0x5678);

    const hng::RuntimeEvent event = RuntimePackaging::pack(
        std::move(src), make_subject(7, "nginx:1.25", 33, "/usr/sbin/nginx"),
        make_origin(11, "origin:1", 5));

    CHECK(event.runtimeInfo.etype == hng::EventType::IO_URING_EVENT,
          "io_uring etype 应取事件头");
    CHECK(event.runtimeInfo.subtype == hng::Subtype::SUBMIT,
          "io_uring subtype 应取事件头");
    CHECK(event.runtimeInfo.tid == 3312 &&
              event.runtimeInfo.taskKind == hng::TaskKind::IO_WORKER,
          "io_uring 执行线程与 iowq 类别应取事件头");
    CHECK(event.runtimeInfo.corr.id == 0x5678 &&
              event.runtimeInfo.corr.kind == hng::CorrKind::IO_URING_REQ &&
              event.runtimeInfo.corr.matchType == hng::CorrMatchType::PTR,
          "io_uring 关联块应原样取事件头");
    CHECK(event.runtimeInfo.originRoleID == 11 &&
              event.runtimeInfo.originContextID == 5,
          "io_uring 发起者归属应取 origin 快照");

    const auto* packed = std::get_if<hng::io_uring_semantic_data>(&event.data);
    CHECK(packed != nullptr && packed->data.index() == 2,
          "io_uring 提交载荷应保持为第 3 个变体");
    const auto& submit =
        std::get<hng::io_uring_submit_semantic_data>(packed->data);
    CHECK(submit.user_data() == 0xdeadbeef && submit.opcode() == 22 &&
              submit.req_token() == 0x5678,
          "io_uring 载荷内容应被搬运");
}

void run_net_packaging()
{
    hng::net_semantic_data src;
    src.head.pid             = 3311;
    src.head.pid_start_time  = 33110;
    src.head.ppid            = 2;
    src.head.ppid_start_time = 200;
    src.head.tid             = 3312;
    src.head.type            = hng::EventType::NET_EVENT;
    src.head.subtype         = hng::Subtype::SEND;
    src.head.task_kind       = hng::TaskKind::KTHREAD;
    src.head.ts_ns           = 888;
    src.head.corr.id         = 0xab12;
    src.head.corr.kind       = hng::CorrKind::SOCKET;
    src.head.corr.matchType  = hng::CorrMatchType::OBJECT;
    src.head.corr.initiator  = hng::Process{1234, 12340};
    auto& payload = src.data.emplace<hng::net_kernel_send_semantic_data>();
    payload.add_saddr(0x0100007f);
    payload.add_daddr(0x04030201);
    payload.set_count(4096);
    payload.set_protocol(6);
    payload.set_family(2);
    payload.set_addr_known(1);

    const hng::RuntimeEvent event = RuntimePackaging::pack(
        std::move(src), AttributionSnapshot{}, make_origin(11, "origin:1", 5));

    CHECK(event.runtimeInfo.etype == hng::EventType::NET_EVENT,
          "net etype 应取事件头");
    CHECK(event.runtimeInfo.subtype == hng::Subtype::SEND,
          "net subtype 应取事件头");
    CHECK(event.runtimeInfo.tid == 3312 &&
              event.runtimeInfo.taskKind == hng::TaskKind::KTHREAD,
          "net 执行线程与内核线程类别应取事件头");
    CHECK(event.runtimeInfo.corr.id == 0xab12 &&
              event.runtimeInfo.corr.kind == hng::CorrKind::SOCKET &&
              event.runtimeInfo.corr.matchType == hng::CorrMatchType::OBJECT,
          "net 关联块应原样取事件头");
    CHECK(event.runtimeInfo.originRoleID == 11 &&
              event.runtimeInfo.originContextID == 5,
          "net 发起者归属应取 origin 快照");

    const auto* packed = std::get_if<hng::net_semantic_data>(&event.data);
    CHECK(packed != nullptr && packed->data.index() == 1,
          "net 发送载荷应保持为第 2 个变体");
    const auto& send = std::get<hng::net_kernel_send_semantic_data>(packed->data);
    CHECK(send.count() == 4096 && send.family() == 2 && send.addr_known() == 1,
          "net 载荷内容应被搬运");
}

void run_umh_packaging()
{
    hng::umh_semantic_data src;
    src.head.pid             = 4411;
    src.head.pid_start_time  = 44110;
    src.head.ppid            = 2;
    src.head.ppid_start_time = 200;
    src.head.tid             = 4411;
    src.head.type            = hng::EventType::UMH_EVENT;
    src.head.subtype         = hng::Subtype::LAND;
    src.head.task_kind       = hng::TaskKind::USER;
    src.head.ts_ns           = 999;
    src.head.corr.id         = 0xcd34;
    src.head.corr.kind       = hng::CorrKind::UMH;
    src.head.corr.matchType  = hng::CorrMatchType::GENERATION;
    src.head.corr.initiator  = hng::Process{1234, 12340};
    auto& payload            = src.data.emplace<hng::umh_exec_semantic_data>();
    payload.set_exec_pid(4411);
    payload.set_old_pid(4411);
    payload.set_path_hash(0x99ULL);
    payload.set_latency_ns(1234);

    const hng::RuntimeEvent event = RuntimePackaging::pack(
        std::move(src), make_subject(9, "svc:1", 77, "/sbin/modprobe"),
        make_origin(11, "origin:1", 5));

    CHECK(event.runtimeInfo.etype == hng::EventType::UMH_EVENT,
          "umh etype 应取事件头");
    CHECK(event.runtimeInfo.subtype == hng::Subtype::LAND,
          "umh subtype 应取事件头");
    CHECK(event.runtimeInfo.process.pid == 4411 &&
              event.runtimeInfo.process.pid_start_time == 44110,
          "umh 主体应是新用户进程");
    CHECK(event.runtimeInfo.corr.id == 0xcd34 &&
              event.runtimeInfo.corr.kind == hng::CorrKind::UMH &&
              event.runtimeInfo.corr.matchType == hng::CorrMatchType::GENERATION,
          "umh 关联块应原样取事件头");
    CHECK(event.runtimeInfo.roleID == 9 && event.runtimeInfo.contextID == 77,
          "umh 主体归属应取 subject 快照");
    CHECK(event.runtimeInfo.originRoleID == 11 &&
              event.runtimeInfo.originContextID == 5,
          "umh 发起者归属应取 origin 快照");
    CHECK(event.runtimeInfo.exe == "/sbin/modprobe",
          "umh 进程镜像应取 subject 快照");

    const auto* packed = std::get_if<hng::umh_semantic_data>(&event.data);
    CHECK(packed != nullptr && packed->data.index() == 1,
          "umh 落地载荷应保持为第 2 个变体");
    const auto& exec = std::get<hng::umh_exec_semantic_data>(packed->data);
    CHECK(exec.exec_pid() == 4411 && exec.latency_ns() == 1234,
          "umh 载荷内容应被搬运");
}

}  // namespace

int main()
{
    run_syscall_identity_and_type();
    run_syscall_payload_kinds();
    run_etype_and_corr_from_head();
    run_parent_from_head();
    run_syscall_event_subtypes();
    run_subtype_not_derived_from_index();
    run_event_subtype_values();
    run_unsettled_ids();
    run_payload_carried_by_value();
    run_kthread_identity_and_type();
    run_kthread_payload_kinds();
    run_kthread_subtype_not_derived_from_index();
    run_io_uring_packaging();
    run_net_packaging();
    run_umh_packaging();

    if (g_fail) {
        std::fprintf(stderr, "TOTAL FAILURES: %d\n", g_fail);
        return 1;
    }
    std::printf("ALL PASS\n");
    return 0;
}
