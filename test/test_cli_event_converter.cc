/**
 * @file test_cli_event_converter.cc
 * @brief 运行时事件 → RuntimeService 响应报文的单测
 * @details
 * 纯转换，无 IO / 无协程。覆盖：
 *  - syscall 载荷的九个变体备选各自落到 oneof 的对应成员，载荷内容不丢；
 *  - eventhead 的字段来源：pid、归属（含 roleLabel）与 exe 取自
 *    RuntimeInformation，其余取自事件头（含 uid/euid/ret/comm/mnt_ns）；
 *  - 归属未落定时 roleLabel 留空；
 *  - 事件来源的双边映射可往返，非法报文取值返回 std::nullopt。
 * @author red-shinku
 * @date 2026.10.16
 */

#include "agent/cli_server/src/event_converter.hpp"
#include "agent/event_data/include/event_subtype.hpp"
#include "agent/util/include/utf8_sanitize.hpp"

#include <cstdint>
#include <cstdio>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <variant>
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

constexpr uint32_t kPid                = 1234;
constexpr uint64_t kPidStart           = 111;
constexpr uint32_t kPpid               = 42;
constexpr uint64_t kPpidStart          = 84;
constexpr uint32_t kRoleID             = 7;
constexpr uint32_t kContextID          = 9;
constexpr char kRoleLabel[]            = "nginx:1.25";
constexpr uint64_t kCorrID             = 0x2a;
constexpr uint32_t kCorrInitiatorPID   = 4321;
constexpr uint64_t kCorrInitiatorStart = 987654321;
constexpr uint32_t kOriginRoleID       = 11;
constexpr uint32_t kOriginContextID    = 5;
constexpr char kOriginRoleLabel[]      = "redis:7";
constexpr uint32_t kUid                = 1000;
constexpr uint32_t kEuid               = 0;
constexpr int64_t kRet                 = 3;
constexpr uint32_t kMntNS              = 4026532222;
constexpr char kComm[]                 = "bash";
constexpr char kExe[]                  = "/tmp/test";

hng::syscall_semantic_data& syscall_of(hng::RuntimeEvent& event)
{
    return std::get<hng::syscall_semantic_data>(event.data);
}

/// 一条归属已落定的 syscall 事件，事件头填齐
hng::RuntimeEvent make_syscall()
{
    hng::RuntimeEvent event{};
    event.runtimeInfo.process        = hng::Process{kPid, kPidStart};
    event.runtimeInfo.etype          = hng::EventType::SYSCALL_EVENT;
    event.runtimeInfo.subtype        = hng::Subtype::EXEC;
    event.runtimeInfo.roleID         = kRoleID;
    event.runtimeInfo.roleLabel      = kRoleLabel;
    event.runtimeInfo.contextID      = kContextID;
    event.runtimeInfo.corr.id        = kCorrID;
    event.runtimeInfo.corr.kind      = hng::CorrKind::WORK_ITEM;
    event.runtimeInfo.corr.matchType = hng::CorrMatchType::PTR;
    event.runtimeInfo.corr.initiator =
        hng::Process{kCorrInitiatorPID, kCorrInitiatorStart};
    event.runtimeInfo.originRoleID         = kOriginRoleID;
    event.runtimeInfo.originRoleLabel      = kOriginRoleLabel;
    event.runtimeInfo.originContextID      = kOriginContextID;
    event.runtimeInfo.exe                  = kExe;

    syscall_of(event).head.pid             = kPid;
    syscall_of(event).head.pid_start_time  = kPidStart;
    syscall_of(event).head.ppid            = kPpid;
    syscall_of(event).head.ppid_start_time = kPpidStart;
    syscall_of(event).head.type            = hng::EventType::SYSCALL_EVENT;
    syscall_of(event).head.subtype         = hng::Subtype::EXEC;
    syscall_of(event).head.uid             = kUid;
    syscall_of(event).head.euid            = kEuid;
    syscall_of(event).head.ret             = kRet;
    syscall_of(event).head.comm            = kComm;
    syscall_of(event).head.mnt_ns          = kMntNS;
    return event;
}

// 公共 Subtype 与 proto Subtype 必须同数值
static_assert(static_cast<int>(hng::Subtype::UNKNOWN) ==
                  static_cast<int>(hng::clisv::SUBTYPE_UNSPECIFIED),
              "hng::Subtype::UNKNOWN must equal SUBTYPE_UNSPECIFIED");
static_assert(static_cast<int>(hng::Subtype::PROCESS) ==
                  static_cast<int>(hng::clisv::SUBTYPE_PROCESS),
              "hng::Subtype::PROCESS must equal SUBTYPE_PROCESS");
static_assert(static_cast<int>(hng::Subtype::EXEC) ==
                  static_cast<int>(hng::clisv::SUBTYPE_EXEC),
              "hng::Subtype::EXEC must equal SUBTYPE_EXEC");
static_assert(static_cast<int>(hng::Subtype::CREDENTIAL) ==
                  static_cast<int>(hng::clisv::SUBTYPE_CREDENTIAL),
              "hng::Subtype::CREDENTIAL must equal SUBTYPE_CREDENTIAL");
static_assert(static_cast<int>(hng::Subtype::NAMESPACE) ==
                  static_cast<int>(hng::clisv::SUBTYPE_NAMESPACE),
              "hng::Subtype::NAMESPACE must equal SUBTYPE_NAMESPACE");
static_assert(static_cast<int>(hng::Subtype::FILE) ==
                  static_cast<int>(hng::clisv::SUBTYPE_FILE),
              "hng::Subtype::FILE must equal SUBTYPE_FILE");
static_assert(static_cast<int>(hng::Subtype::MEMORY) ==
                  static_cast<int>(hng::clisv::SUBTYPE_MEMORY),
              "hng::Subtype::MEMORY must equal SUBTYPE_MEMORY");
static_assert(static_cast<int>(hng::Subtype::NETWORK) ==
                  static_cast<int>(hng::clisv::SUBTYPE_NETWORK),
              "hng::Subtype::NETWORK must equal SUBTYPE_NETWORK");
static_assert(static_cast<int>(hng::Subtype::KERNEL) ==
                  static_cast<int>(hng::clisv::SUBTYPE_KERNEL),
              "hng::Subtype::KERNEL must equal SUBTYPE_KERNEL");
static_assert(static_cast<int>(hng::Subtype::SIGNAL) ==
                  static_cast<int>(hng::clisv::SUBTYPE_SIGNAL),
              "hng::Subtype::SIGNAL must equal SUBTYPE_SIGNAL");

using SDataCase = hng::clisv::syscall_event_data::SDataCase;

/// 一个变体备选：怎么填、应落到 oneof 的哪个成员、怎么读回它的 syscall_name
struct PayloadCase {
    const char* name;
    std::function<void(hng::syscall_semantic_data&)> fill;
    SDataCase expected;
    std::function<std::string(const hng::clisv::syscall_event_data&)> read_name;
};

void run_syscall_payload_mapping()
{
    // 变体的备选顺序与 oneof 成员的定义顺序一一对应
    const std::vector<PayloadCase> table{
        {"process",
         [](hng::syscall_semantic_data& s) {
             s.data.emplace<0>().set_syscall_name("process");
         },
         hng::clisv::syscall_event_data::kProcessData,
         [](const hng::clisv::syscall_event_data& d) {
             return d.process_data().syscall_name();
         }},
        {"exec",
         [](hng::syscall_semantic_data& s) {
             s.data.emplace<1>().set_syscall_name("exec");
         },
         hng::clisv::syscall_event_data::kExecData,
         [](const hng::clisv::syscall_event_data& d) {
             return d.exec_data().syscall_name();
         }},
        {"credential",
         [](hng::syscall_semantic_data& s) {
             s.data.emplace<2>().set_syscall_name("credential");
         },
         hng::clisv::syscall_event_data::kCredentialData,
         [](const hng::clisv::syscall_event_data& d) {
             return d.credential_data().syscall_name();
         }},
        {"namespace",
         [](hng::syscall_semantic_data& s) {
             s.data.emplace<3>().set_syscall_name("namespace");
         },
         hng::clisv::syscall_event_data::kNamespaceData,
         [](const hng::clisv::syscall_event_data& d) {
             return d.namespace_data().syscall_name();
         }},
        {"file_syscall",
         [](hng::syscall_semantic_data& s) {
             s.data.emplace<4>().set_syscall_name("file_syscall");
         },
         hng::clisv::syscall_event_data::kFileData,
         [](const hng::clisv::syscall_event_data& d) {
             return d.file_data().syscall_name();
         }},
        {"memory",
         [](hng::syscall_semantic_data& s) {
             s.data.emplace<5>().set_syscall_name("memory");
         },
         hng::clisv::syscall_event_data::kMemoryData,
         [](const hng::clisv::syscall_event_data& d) {
             return d.memory_data().syscall_name();
         }},
        {"network",
         [](hng::syscall_semantic_data& s) {
             s.data.emplace<6>().set_syscall_name("network");
         },
         hng::clisv::syscall_event_data::kNetData,
         [](const hng::clisv::syscall_event_data& d) {
             return d.net_data().syscall_name();
         }},
        {"kernel",
         [](hng::syscall_semantic_data& s) {
             s.data.emplace<7>().set_syscall_name("kernel");
         },
         hng::clisv::syscall_event_data::kKernelData,
         [](const hng::clisv::syscall_event_data& d) {
             return d.kernel_data().syscall_name();
         }},
        {"signal",
         [](hng::syscall_semantic_data& s) {
             s.data.emplace<8>().set_syscall_name("signal");
         },
         hng::clisv::syscall_event_data::kSignalData,
         [](const hng::clisv::syscall_event_data& d) {
             return d.signal_data().syscall_name();
         }},
    };

    for (const PayloadCase& c : table) {
        hng::RuntimeEvent event = make_syscall();
        c.fill(syscall_of(event));

        hng::clisv::eventrecord msg;
        hng::cli::ToProto(event, msg);

        CHECK(msg.event_case() == hng::clisv::eventrecord::kSyscallEv,
              "系统调用事件应走 syscall_ev");
        CHECK(msg.syscall_ev().s_data_case() == c.expected,
              "变体备选应落到对应的 oneof 成员");
        CHECK(c.read_name(msg.syscall_ev()) == c.name, "载荷字段不应丢");
    }
}

void run_head_fields()
{
    hng::RuntimeEvent event = make_syscall();

    hng::clisv::eventrecord msg;
    hng::cli::ToProto(event, msg);

    CHECK(msg.head().pid() == kPid, "pid 取自 RuntimeInformation::process");
    CHECK(msg.head().pid_start_time() == kPidStart, "进程 start_time 取自事件头");
    CHECK(msg.head().roleid() == kRoleID, "roleID 直传");
    CHECK(msg.head().contextid() == kContextID, "contextID 直传");
    CHECK(msg.head().ppid() == kPpid, "ppid 取自事件头");
    CHECK(msg.head().ppid_start_time() == kPpidStart,
          "ppid 的 start_time 取自事件头");
    CHECK(msg.head().type() == hng::clisv::EVENT_TYPE_SYSCALL,
          "事件类型取自事件头");
    CHECK(msg.head().subtype() == hng::clisv::SUBTYPE_EXEC,
          "语义子类型取自事件头");
    CHECK(msg.head().rolelabel() == kRoleLabel, "roleLabel 直传");
    CHECK(msg.head().uid() == kUid, "uid 取自事件头");
    CHECK(msg.head().euid() == kEuid, "euid 取自事件头");
    CHECK(msg.head().ret() == kRet, "ret 取自事件头");
    CHECK(msg.head().comm() == kComm, "comm 取自事件头");
    CHECK(msg.head().mnt_ns() == kMntNS, "mnt_ns 取自事件头");
    CHECK(msg.head().exe() == kExe, "exe 取自 RuntimeInformation");
    CHECK(msg.head().corr_id() == kCorrID, "corr_id 取自关联块");
    CHECK(msg.head().corr_initiator_pid() == kCorrInitiatorPID,
          "发起者 TGID 取自关联块");
    CHECK(msg.head().corr_initiator_start_time() == kCorrInitiatorStart,
          "发起者启动时间取自关联块");
    CHECK(msg.head().origin_role_id() == kOriginRoleID,
          "发起者归属角色取自 RuntimeInformation");
    CHECK(msg.head().origin_role_label() == kOriginRoleLabel,
          "发起者归属角色标签取自 RuntimeInformation");
    CHECK(msg.head().origin_context_id() == kOriginContextID,
          "发起者归属 context 取自 RuntimeInformation");
}

/// roleLabel 与 exe 不经过语义层，应在此收敛为合法 UTF-8
void run_utf8_convergence()
{
    hng::RuntimeEvent event           = make_syscall();
    event.runtimeInfo.roleLabel       = std::string("\xff", 1);
    event.runtimeInfo.originRoleLabel = std::string("\xff", 1);
    event.runtimeInfo.exe             = "a\xe4\xb8";

    hng::clisv::eventrecord msg;
    hng::cli::ToProto(event, msg);

    CHECK(msg.head().rolelabel() == "?", "roleLabel 非法字节替换为 ?");
    CHECK(msg.head().origin_role_label() == "?",
          "originRoleLabel 非法字节替换为 ?");
    CHECK(msg.head().exe() == "a??", "exe 被截断的多字节逐字节替换为 ?");
    CHECK(hng::is_valid_utf8(msg.head().rolelabel()),
          "roleLabel 收敛为合法 UTF-8");
    CHECK(hng::is_valid_utf8(msg.head().origin_role_label()),
          "originRoleLabel 收敛为合法 UTF-8");
    CHECK(hng::is_valid_utf8(msg.head().exe()), "exe 收敛为合法 UTF-8");
}

/// 公共枚举的每个取值都应落到同数值的 Subtype
void run_subtype_mapping()
{
    struct Case {
        hng::Subtype subtype;
        hng::clisv::Subtype expected;
    };
    const Case cases[] = {
        {hng::Subtype::UNKNOWN, hng::clisv::SUBTYPE_UNSPECIFIED},
        {hng::Subtype::PROCESS, hng::clisv::SUBTYPE_PROCESS},
        {hng::Subtype::EXEC, hng::clisv::SUBTYPE_EXEC},
        {hng::Subtype::CREDENTIAL, hng::clisv::SUBTYPE_CREDENTIAL},
        {hng::Subtype::NAMESPACE, hng::clisv::SUBTYPE_NAMESPACE},
        {hng::Subtype::FILE, hng::clisv::SUBTYPE_FILE},
        {hng::Subtype::MEMORY, hng::clisv::SUBTYPE_MEMORY},
        {hng::Subtype::NETWORK, hng::clisv::SUBTYPE_NETWORK},
        {hng::Subtype::KERNEL, hng::clisv::SUBTYPE_KERNEL},
        {hng::Subtype::SIGNAL, hng::clisv::SUBTYPE_SIGNAL},
        {hng::Subtype::BIRTH, hng::clisv::SUBTYPE_BIRTH},
        {hng::Subtype::RING_CREATE, hng::clisv::SUBTYPE_RING_CREATE},
        {hng::Subtype::REGISTER, hng::clisv::SUBTYPE_REGISTER},
        {hng::Subtype::SUBMIT, hng::clisv::SUBTYPE_SUBMIT},
        {hng::Subtype::ASYNC_START, hng::clisv::SUBTYPE_ASYNC_START},
        {hng::Subtype::COMPLETE, hng::clisv::SUBTYPE_COMPLETE},
        {hng::Subtype::ENQUEUE, hng::clisv::SUBTYPE_ENQUEUE},
        {hng::Subtype::SOCK_CREATE, hng::clisv::SUBTYPE_SOCK_CREATE},
        {hng::Subtype::REQUEST, hng::clisv::SUBTYPE_REQUEST},
    };
    for (const Case& c : cases) {
        hng::RuntimeEvent event        = make_syscall();
        event.runtimeInfo.subtype      = c.subtype;
        syscall_of(event).head.subtype = c.subtype;

        hng::clisv::eventrecord msg;
        hng::cli::ToProto(event, msg);
        CHECK(msg.head().subtype() == c.expected,
              "公共 subtype 应映射到同数值的报文 Subtype");
    }
}

// ---- 内核线程 ----

hng::kthread_semantic_data& kthread_of(hng::RuntimeEvent& event)
{
    return std::get<hng::kthread_semantic_data>(event.data);
}

/// 一条 kthread 事件；主体归属为空，关联块与发起者归属按事件头填齐
hng::RuntimeEvent make_kthread()
{
    hng::RuntimeEvent event{};
    event.runtimeInfo.process        = hng::Process{kPid, kPidStart};
    event.runtimeInfo.parent         = hng::Process{kPpid, kPpidStart};
    event.runtimeInfo.etype          = hng::EventType::KTHREAD_EVENT;
    event.runtimeInfo.subtype        = hng::Subtype::BIRTH;
    event.runtimeInfo.taskKind       = hng::TaskKind::KTHREAD;
    event.runtimeInfo.tsNs           = 123456789;
    event.runtimeInfo.tid            = kPid;
    event.runtimeInfo.roleID         = 0;
    event.runtimeInfo.contextID      = 0;
    event.runtimeInfo.corr.kind      = hng::CorrKind::KTASK;
    event.runtimeInfo.corr.matchType = hng::CorrMatchType::ORPHAN;
    event.runtimeInfo.corr.initiator =
        hng::Process{kCorrInitiatorPID, kCorrInitiatorStart};
    event.runtimeInfo.originRoleID    = kOriginRoleID;
    event.runtimeInfo.originRoleLabel = kOriginRoleLabel;
    event.runtimeInfo.originContextID = kOriginContextID;

    hng::kthread_semantic_data& src =
        event.data.emplace<hng::kthread_semantic_data>();
    src.head.pid             = kPid;
    src.head.pid_start_time  = kPidStart;
    src.head.ppid            = kPpid;
    src.head.ppid_start_time = kPpidStart;
    src.head.uid             = kUid;
    src.head.euid            = kEuid;
    src.head.ret             = kRet;
    src.head.comm            = kComm;
    src.head.mnt_ns          = kMntNS;
    src.head.type            = hng::EventType::KTHREAD_EVENT;
    src.head.subtype         = hng::Subtype::BIRTH;
    src.head.task_kind       = hng::TaskKind::KTHREAD;
    src.head.ts_ns           = 123456789;
    src.head.tid             = kPid;
    src.head.corr.kind       = hng::CorrKind::KTASK;
    src.head.corr.matchType  = hng::CorrMatchType::ORPHAN;
    src.head.corr.initiator =
        hng::Process{kCorrInitiatorPID, kCorrInitiatorStart};
    src.data.emplace<hng::kthread_birth_semantic_data>();
    return event;
}

/// 内核线程的事件头字段与其他头字段同口径，不再只认 syscall 载荷
void run_kthread_head_fields()
{
    hng::RuntimeEvent event = make_kthread();

    hng::clisv::eventrecord msg;
    hng::cli::ToProto(event, msg);

    CHECK(msg.event_case() == hng::clisv::eventrecord::kKthreadEv,
          "内核线程事件应走 kthread_ev");
    CHECK(msg.head().pid() == kPid, "pid 取自 RuntimeInformation::process");
    CHECK(msg.head().pid_start_time() == kPidStart,
          "进程 start_time 取自 kthread 事件头");
    CHECK(msg.head().ppid() == kPpid, "ppid 取自 kthread 事件头");
    CHECK(msg.head().ppid_start_time() == kPpidStart,
          "ppid 的 start_time 取自 kthread 事件头");
    CHECK(msg.head().uid() == kUid, "uid 取自 kthread 事件头");
    CHECK(msg.head().euid() == kEuid, "euid 取自 kthread 事件头");
    CHECK(msg.head().ret() == kRet, "ret 取自 kthread 事件头");
    CHECK(msg.head().comm() == kComm, "comm 取自 kthread 事件头");
    CHECK(msg.head().mnt_ns() == kMntNS, "mnt_ns 取自 kthread 事件头");
    CHECK(msg.head().type() == hng::clisv::EVENT_TYPE_KTHREAD,
          "事件类型取自事件头");
    CHECK(msg.head().subtype() == hng::clisv::SUBTYPE_BIRTH,
          "语义子类型取自事件头");
    CHECK(msg.head().task_kind() == hng::clisv::TASK_KIND_KTHREAD,
          "执行主体类别取自事件头");
    CHECK(msg.head().tid() == kPid, "执行线程取自 RuntimeInformation");
    CHECK(msg.head().roleid() == 0 && msg.head().contextid() == 0,
          "内核线程主体归属恒为 0");
    CHECK(msg.head().exe().empty(), "内核线程主体镜像恒为空");
    CHECK(msg.head().corr_kind() == hng::clisv::CORR_KIND_KTASK,
          "关联种类取自关联块");
    CHECK(msg.head().corr_match_type() == hng::clisv::CORR_MATCH_ORPHAN,
          "关联依据取自关联块");
    CHECK(msg.head().corr_initiator_pid() == kCorrInitiatorPID,
          "发起者 TGID 取自关联块");
    CHECK(msg.head().corr_initiator_start_time() == kCorrInitiatorStart,
          "发起者启动时间取自关联块");
    CHECK(msg.head().origin_role_id() == kOriginRoleID,
          "发起者归属角色取自 RuntimeInformation");
    CHECK(msg.head().origin_context_id() == kOriginContextID,
          "发起者归属 context 取自 RuntimeInformation");
}

using KDataCase = hng::clisv::kthread_event_data::KDataCase;

/// 一个 kthread 变体备选：怎么填、应落到 oneof 的哪个成员、怎么读回载荷
struct KthreadCase {
    const char* name;
    std::function<void(hng::kthread_semantic_data&)> fill;
    KDataCase expected;
    std::function<std::string(const hng::clisv::kthread_event_data&)> read;
};

void run_kthread_payload_mapping()
{
    const std::vector<KthreadCase> table{
        {"birth",
         [](hng::kthread_semantic_data& s) {
             auto& d = s.data.emplace<hng::kthread_birth_semantic_data>();
             d.set_task_flags(0x400);
             d.set_creator_tid(kCorrInitiatorPID);
             d.set_creator_task_kind(0);
             d.set_real_parent_pid(1);
             d.set_creator_source(1);
             d.set_umh_hint(0);
             d.set_creator_comm("systemd");
         },
         hng::clisv::kthread_event_data::kBirthData,
         [](const hng::clisv::kthread_event_data& d) {
             return d.birth_data().creator_comm();
         }},
        {"exit",
         [](hng::kthread_semantic_data& s) {
             auto& d = s.data.emplace<hng::kthread_exit_semantic_data>();
             d.set_exit_code(-9);
             d.set_exit_signal(9);
             d.set_lifetime_ns(123);
             d.set_task_flags(0x400);
         },
         hng::clisv::kthread_event_data::kExitData,
         [](const hng::clisv::kthread_event_data& d) {
             return std::to_string(d.exit_data().exit_code());
         }},
        {"rename",
         [](hng::kthread_semantic_data& s) {
             auto& d = s.data.emplace<hng::kthread_rename_semantic_data>();
             d.set_old_comm("kworker/0:0");
             d.set_renamer_tid(2211);
             d.set_renamer_task_kind(1);
         },
         hng::clisv::kthread_event_data::kRenameData,
         [](const hng::clisv::kthread_event_data& d) {
             return d.rename_data().old_comm();
         }},
    };

    for (const KthreadCase& c : table) {
        hng::RuntimeEvent event = make_kthread();
        c.fill(kthread_of(event));

        hng::clisv::eventrecord msg;
        hng::cli::ToProto(event, msg);

        CHECK(msg.event_case() == hng::clisv::eventrecord::kKthreadEv,
              "内核线程事件应走 kthread_ev");
        CHECK(msg.kthread_ev().k_data_case() == c.expected,
              "变体备选应落到对应的 oneof 成员");
        CHECK(!c.read(msg.kthread_ev()).empty(), "载荷字段不应丢");
    }

    // 载荷内容按变体逐字段核对
    hng::RuntimeEvent event = make_kthread();
    auto& birth =
        std::get<hng::kthread_birth_semantic_data>(kthread_of(event).data);
    birth.set_task_flags(0x400);
    birth.set_creator_tid(kCorrInitiatorPID);
    birth.set_creator_task_kind(0);
    birth.set_real_parent_pid(1);
    birth.set_creator_source(1);
    birth.set_umh_hint(1);
    birth.set_creator_comm("systemd");

    hng::clisv::eventrecord msg;
    hng::cli::ToProto(event, msg);
    const hng::kthread_birth_data& packed = msg.kthread_ev().birth_data();
    CHECK(packed.task_flags() == 0x400, "任务标志应被搬运");
    CHECK(packed.creator_tid() == kCorrInitiatorPID, "创建者 tid 应被搬运");
    CHECK(packed.creator_task_kind() == 0, "创建者类别按内核裸值搬运");
    CHECK(packed.real_parent_pid() == 1, "real_parent 应被搬运");
    CHECK(packed.creator_source() == 1, "创建者来源应被搬运");
    CHECK(packed.umh_hint() == 1, "umh 提示应被搬运");
    CHECK(packed.creator_comm() == "systemd", "创建者进程名应被搬运");
}

hng::workqueue_semantic_data& workqueue_of(hng::RuntimeEvent& event)
{
    return std::get<hng::workqueue_semantic_data>(event.data);
}

hng::RuntimeEvent make_workqueue()
{
    hng::RuntimeEvent event{};
    event.runtimeInfo.process        = hng::Process{kPid, kPidStart};
    event.runtimeInfo.etype          = hng::EventType::WORKQUEUE_EVENT;
    event.runtimeInfo.subtype        = hng::Subtype::ENQUEUE;
    event.runtimeInfo.roleID         = 0;
    event.runtimeInfo.contextID      = 0;
    event.runtimeInfo.corr.id        = kCorrID;
    event.runtimeInfo.corr.kind      = hng::CorrKind::WORK_ITEM;
    event.runtimeInfo.corr.matchType = hng::CorrMatchType::PTR;
    event.runtimeInfo.corr.initiator =
        hng::Process{kCorrInitiatorPID, kCorrInitiatorStart};
    event.runtimeInfo.originRoleID    = kOriginRoleID;
    event.runtimeInfo.originContextID = kOriginContextID;

    hng::workqueue_semantic_data& src =
        event.data.emplace<hng::workqueue_semantic_data>();
    src.head.pid             = kPid;
    src.head.pid_start_time  = kPidStart;
    src.head.ppid            = kPpid;
    src.head.ppid_start_time = kPpidStart;
    src.head.type            = hng::EventType::WORKQUEUE_EVENT;
    src.head.subtype         = hng::Subtype::ENQUEUE;
    src.head.uid             = kUid;
    src.head.euid            = kEuid;
    src.head.ret             = kRet;
    src.head.comm            = kComm;
    src.head.mnt_ns          = kMntNS;
    return event;
}

using WqDataCase = hng::clisv::workqueue_event_data::WqDataCase;

void run_workqueue_payload_mapping()
{
    struct Case {
        hng::Subtype subtype;
        std::function<void(hng::workqueue_semantic_data&)> fill;
        WqDataCase expected;
        std::function<std::uint64_t(const hng::clisv::workqueue_event_data&)>
            read;
    };
    const std::vector<Case> table{
        {hng::Subtype::ENQUEUE,
         [](hng::workqueue_semantic_data& s) {
             auto& d = s.data.emplace<hng::workqueue_enqueue_semantic_data>();
             d.set_wq_name("kblockd");
             d.set_func_id(0x1234);
         },
         hng::clisv::workqueue_event_data::kEnqueueData,
         [](const hng::clisv::workqueue_event_data& d) {
             return d.enqueue_data().func_id();
         }},
        {hng::Subtype::EXEC_START,
         [](hng::workqueue_semantic_data& s) {
             auto& d = s.data.emplace<hng::workqueue_exec_start_semantic_data>();
             d.set_wq_name("kblockd");
             d.set_func_id(0x2345);
         },
         hng::clisv::workqueue_event_data::kExecStartData,
         [](const hng::clisv::workqueue_event_data& d) {
             return d.exec_start_data().func_id();
         }},
        {hng::Subtype::EXEC_END,
         [](hng::workqueue_semantic_data& s) {
             auto& d = s.data.emplace<hng::workqueue_exec_end_semantic_data>();
             d.set_func_id(0x3456);
             d.set_duration_ns(77);
         },
         hng::clisv::workqueue_event_data::kExecEndData,
         [](const hng::clisv::workqueue_event_data& d) {
             return d.exec_end_data().func_id();
         }},
    };

    for (const Case& c : table) {
        hng::RuntimeEvent event          = make_workqueue();
        workqueue_of(event).head.subtype = c.subtype;
        event.runtimeInfo.subtype        = c.subtype;
        c.fill(workqueue_of(event));

        hng::clisv::eventrecord msg;
        hng::cli::ToProto(event, msg);
        CHECK(msg.event_case() == hng::clisv::eventrecord::kWorkqueueEv,
              "workqueue 事件应走 workqueue_ev");
        CHECK(msg.workqueue_ev().wq_data_case() == c.expected,
              "变体备选应落到对应的 workqueue oneof 成员");
        CHECK(c.read(msg.workqueue_ev()) != 0, "载荷字段不应丢");
    }

    hng::RuntimeEvent event = make_workqueue();
    auto& data =
        std::get<hng::workqueue_enqueue_semantic_data>(workqueue_of(event).data);
    data.set_wq_name("xfs-buf/nvme0n1");
    data.set_func_id(0x2b1c9d4e77a3ULL);
    data.set_req_cpu(3);
    data.set_cpu(4);
    data.set_flags(6);

    hng::clisv::eventrecord msg;
    hng::cli::ToProto(event, msg);
    const hng::workqueue_enqueue_data& packed = msg.workqueue_ev().enqueue_data();
    CHECK(packed.wq_name() == "xfs-buf/nvme0n1", "队列名应被搬运");
    CHECK(packed.func_id() == 0x2b1c9d4e77a3ULL, "func_id 应被搬运");
    CHECK(packed.req_cpu() == 3, "请求 CPU 应被搬运");
    CHECK(packed.cpu() == 4, "实际 CPU 应被搬运");
    CHECK(packed.flags() == 6, "来源标志应被搬运");
}

hng::io_uring_semantic_data& io_uring_of(hng::RuntimeEvent& event)
{
    return std::get<hng::io_uring_semantic_data>(event.data);
}

hng::RuntimeEvent make_io_uring()
{
    hng::RuntimeEvent event{};
    event.runtimeInfo.process        = hng::Process{kPid, kPidStart};
    event.runtimeInfo.etype          = hng::EventType::IO_URING_EVENT;
    event.runtimeInfo.subtype        = hng::Subtype::SUBMIT;
    event.runtimeInfo.taskKind       = hng::TaskKind::IO_WORKER;
    event.runtimeInfo.tid            = 3312;
    event.runtimeInfo.tsNs           = 999;
    event.runtimeInfo.corr.id        = kCorrID;
    event.runtimeInfo.corr.kind      = hng::CorrKind::IO_URING_REQ;
    event.runtimeInfo.corr.matchType = hng::CorrMatchType::PTR;
    event.runtimeInfo.corr.initiator =
        hng::Process{kCorrInitiatorPID, kCorrInitiatorStart};
    event.runtimeInfo.originRoleID    = kOriginRoleID;
    event.runtimeInfo.originContextID = kOriginContextID;

    hng::io_uring_semantic_data& src =
        event.data.emplace<hng::io_uring_semantic_data>();
    src.head.pid             = kPid;
    src.head.pid_start_time  = kPidStart;
    src.head.ppid            = kPpid;
    src.head.ppid_start_time = kPpidStart;
    src.head.type            = hng::EventType::IO_URING_EVENT;
    src.head.subtype         = hng::Subtype::SUBMIT;
    src.head.task_kind       = hng::TaskKind::IO_WORKER;
    src.head.tid             = 3312;
    src.head.uid             = kUid;
    src.head.euid            = kEuid;
    src.head.ret             = 0;
    src.head.comm            = "iou-wrk-1234";
    src.head.mnt_ns          = kMntNS;
    return event;
}

using IouDataCase = hng::clisv::io_uring_event_data::IouDataCase;

void run_io_uring_payload_mapping()
{
    struct Case {
        hng::Subtype subtype;
        std::function<void(hng::io_uring_semantic_data&)> fill;
        IouDataCase expected;
        std::function<std::uint64_t(const hng::clisv::io_uring_event_data&)> read;
    };
    const std::vector<Case> table{
        {hng::Subtype::RING_CREATE,
         [](hng::io_uring_semantic_data& s) {
             auto& d = s.data.emplace<hng::io_uring_ring_create_semantic_data>();
             d.set_ring_fd(8);
             d.set_sq_entries(64);
         },
         hng::clisv::io_uring_event_data::kRingCreateData,
         [](const hng::clisv::io_uring_event_data& d) {
             return static_cast<std::uint64_t>(d.ring_create_data().ring_fd());
         }},
        {hng::Subtype::REGISTER,
         [](hng::io_uring_semantic_data& s) {
             auto& d = s.data.emplace<hng::io_uring_register_semantic_data>();
             d.set_opcode(9);
             d.set_watch_flags(2);
         },
         hng::clisv::io_uring_event_data::kRegisterData,
         [](const hng::clisv::io_uring_event_data& d) {
             return d.register_data().opcode();
         }},
        {hng::Subtype::SUBMIT,
         [](hng::io_uring_semantic_data& s) {
             auto& d = s.data.emplace<hng::io_uring_submit_semantic_data>();
             d.set_req_token(0x5678);
             d.set_opcode(22);
         },
         hng::clisv::io_uring_event_data::kSubmitData,
         [](const hng::clisv::io_uring_event_data& d) {
             return d.submit_data().req_token();
         }},
        {hng::Subtype::ASYNC_START,
         [](hng::io_uring_semantic_data& s) {
             auto& d = s.data.emplace<hng::io_uring_async_start_semantic_data>();
             d.set_req_token(0x5678);
             d.set_worker_tid(3312);
         },
         hng::clisv::io_uring_event_data::kAsyncStartData,
         [](const hng::clisv::io_uring_event_data& d) {
             return d.async_start_data().req_token();
         }},
        {hng::Subtype::COMPLETE,
         [](hng::io_uring_semantic_data& s) {
             auto& d = s.data.emplace<hng::io_uring_complete_semantic_data>();
             d.set_req_token(0x5678);
             d.set_latency_ns(4321);
         },
         hng::clisv::io_uring_event_data::kCompleteData,
         [](const hng::clisv::io_uring_event_data& d) {
             return d.complete_data().latency_ns();
         }},
    };

    for (const Case& c : table) {
        hng::RuntimeEvent event         = make_io_uring();
        io_uring_of(event).head.subtype = c.subtype;
        event.runtimeInfo.subtype       = c.subtype;
        c.fill(io_uring_of(event));

        hng::clisv::eventrecord msg;
        hng::cli::ToProto(event, msg);
        CHECK(msg.event_case() == hng::clisv::eventrecord::kIoUringEv,
              "io_uring 事件应走 io_uring_ev");
        CHECK(msg.io_uring_ev().iou_data_case() == c.expected,
              "变体备选应落到对应的 io_uring oneof 成员");
        CHECK(c.read(msg.io_uring_ev()) != 0, "io_uring 载荷字段不应丢");
    }

    hng::RuntimeEvent event = make_io_uring();
    auto& data =
        io_uring_of(event).data.emplace<hng::io_uring_submit_semantic_data>();
    data.set_user_data(0xdeadbeef);
    data.set_req_flags(0x10);
    data.set_req_token(0x5678);
    data.set_opcode(22);
    data.set_ring_flags(2);
    data.set_submitter_pid(kPid);
    data.set_sq_thread(1);

    hng::clisv::eventrecord msg;
    hng::cli::ToProto(event, msg);
    const hng::io_uring_submit_data& packed = msg.io_uring_ev().submit_data();
    CHECK(msg.head().type() == hng::clisv::EVENT_TYPE_IO_URING,
          "io_uring 事件类型应进报文头");
    CHECK(msg.head().subtype() == hng::clisv::SUBTYPE_SUBMIT,
          "io_uring 子类型应进报文头");
    CHECK(msg.head().task_kind() == hng::clisv::TASK_KIND_IO_WORKER,
          "io_uring iowq 类别应进报文头");
    CHECK(packed.user_data() == 0xdeadbeef, "user_data 应被搬运");
    CHECK(packed.req_flags() == 0x10, "req_flags 应被搬运");
    CHECK(packed.req_token() == 0x5678, "req_token 应被搬运");
    CHECK(packed.opcode() == 22, "opcode 应被搬运");
    CHECK(packed.ring_flags() == 2, "ring_flags 应被搬运");
    CHECK(packed.submitter_pid() == kPid, "submitter_pid 应被搬运");
    CHECK(packed.sq_thread() == 1, "sq_thread 应被搬运");
}

hng::net_semantic_data& net_of(hng::RuntimeEvent& event)
{
    return std::get<hng::net_semantic_data>(event.data);
}

hng::RuntimeEvent make_net()
{
    hng::RuntimeEvent event{};
    event.runtimeInfo.process        = hng::Process{kPid, kPidStart};
    event.runtimeInfo.etype          = hng::EventType::NET_EVENT;
    event.runtimeInfo.subtype        = hng::Subtype::SEND;
    event.runtimeInfo.taskKind       = hng::TaskKind::KTHREAD;
    event.runtimeInfo.tid            = 3312;
    event.runtimeInfo.tsNs           = 999;
    event.runtimeInfo.corr.id        = kCorrID;
    event.runtimeInfo.corr.kind      = hng::CorrKind::SOCKET;
    event.runtimeInfo.corr.matchType = hng::CorrMatchType::OBJECT;
    event.runtimeInfo.corr.initiator =
        hng::Process{kCorrInitiatorPID, kCorrInitiatorStart};
    event.runtimeInfo.originRoleID    = kOriginRoleID;
    event.runtimeInfo.originContextID = kOriginContextID;

    hng::net_semantic_data& src = event.data.emplace<hng::net_semantic_data>();
    src.head.pid                = kPid;
    src.head.pid_start_time     = kPidStart;
    src.head.ppid               = kPpid;
    src.head.ppid_start_time    = kPpidStart;
    src.head.type               = hng::EventType::NET_EVENT;
    src.head.subtype            = hng::Subtype::SEND;
    src.head.task_kind          = hng::TaskKind::KTHREAD;
    src.head.tid                = 3312;
    src.head.uid                = kUid;
    src.head.euid               = kEuid;
    src.head.ret                = 0;
    src.head.comm               = "rpciod";
    src.head.mnt_ns             = kMntNS;
    return event;
}

using NetDataCase = hng::clisv::net_event_data::NetDataCase;

void run_net_payload_mapping()
{
    struct Case {
        hng::Subtype subtype;
        std::function<void(hng::net_semantic_data&)> fill;
        NetDataCase expected;
        std::function<std::uint64_t(const hng::clisv::net_event_data&)> read;
    };
    const std::vector<Case> table{
        {hng::Subtype::SOCK_CREATE,
         [](hng::net_semantic_data& s) {
             auto& d = s.data.emplace<hng::net_socket_create_semantic_data>();
             d.set_family(2);
             d.set_protocol(6);
         },
         hng::clisv::net_event_data::kSocketCreateData,
         [](const hng::clisv::net_event_data& d) {
             return d.socket_create_data().protocol();
         }},
        {hng::Subtype::SEND,
         [](hng::net_semantic_data& s) {
             auto& d = s.data.emplace<hng::net_kernel_send_semantic_data>();
             d.set_count(4096);
             d.set_family(2);
         },
         hng::clisv::net_event_data::kKernelSendData,
         [](const hng::clisv::net_event_data& d) {
             return d.kernel_send_data().count();
         }},
        {hng::Subtype::CONTROL,
         [](hng::net_semantic_data& s) {
             auto& d = s.data.emplace<hng::net_ctrl_change_semantic_data>();
             d.set_source(1);
             d.set_nlmsg_type(0x0a06);
         },
         hng::clisv::net_event_data::kCtrlChangeData,
         [](const hng::clisv::net_event_data& d) {
             return d.ctrl_change_data().nlmsg_type();
         }},
    };

    for (const Case& c : table) {
        hng::RuntimeEvent event    = make_net();
        net_of(event).head.subtype = c.subtype;
        event.runtimeInfo.subtype  = c.subtype;
        c.fill(net_of(event));

        hng::clisv::eventrecord msg;
        hng::cli::ToProto(event, msg);
        CHECK(msg.event_case() == hng::clisv::eventrecord::kNetEv,
              "net 事件应走 net_ev");
        CHECK(msg.net_ev().net_data_case() == c.expected,
              "变体备选应落到对应的 net oneof 成员");
        CHECK(c.read(msg.net_ev()) != 0, "net 载荷字段不应丢");
    }

    hng::RuntimeEvent event = make_net();
    auto& data = net_of(event).data.emplace<hng::net_kernel_send_semantic_data>();
    data.add_saddr(0x0100007f);
    data.add_daddr(0x04030201);
    data.set_count(4096);
    data.set_sport(2049);
    data.set_dport(1234);
    data.set_protocol(6);
    data.set_state(1);
    data.set_sk_uid(0);
    data.set_family(2);
    data.set_addr_known(1);

    hng::clisv::eventrecord msg;
    hng::cli::ToProto(event, msg);
    const hng::net_kernel_send_data& packed = msg.net_ev().kernel_send_data();
    CHECK(msg.head().type() == hng::clisv::EVENT_TYPE_NET,
          "net 事件类型应进报文头");
    CHECK(msg.head().subtype() == hng::clisv::SUBTYPE_SEND,
          "net 子类型应进报文头");
    CHECK(msg.head().corr_kind() == hng::clisv::CORR_KIND_SOCKET,
          "net 关联种类应进报文头");
    CHECK(packed.saddr_size() == 1 && packed.saddr(0) == 0x0100007f,
          "saddr 应被搬运");
    CHECK(packed.daddr_size() == 1 && packed.daddr(0) == 0x04030201,
          "daddr 应被搬运");
    CHECK(packed.count() == 4096, "count 应被搬运");
    CHECK(packed.sport() == 2049 && packed.dport() == 1234, "端口应被搬运");
    CHECK(packed.protocol() == 6 && packed.state() == 1, "协议与状态应被搬运");
    CHECK(packed.family() == 2 && packed.addr_known() == 1,
          "地址族与 addr_known 应被搬运");
}

hng::umh_semantic_data& umh_of(hng::RuntimeEvent& event)
{
    return std::get<hng::umh_semantic_data>(event.data);
}

hng::RuntimeEvent make_umh()
{
    hng::RuntimeEvent event{};
    event.runtimeInfo.process        = hng::Process{kPid, kPidStart};
    event.runtimeInfo.etype          = hng::EventType::UMH_EVENT;
    event.runtimeInfo.subtype        = hng::Subtype::REQUEST;
    event.runtimeInfo.taskKind       = hng::TaskKind::KTHREAD;
    event.runtimeInfo.tid            = kPid;
    event.runtimeInfo.tsNs           = 888;
    event.runtimeInfo.corr.id        = kCorrID;
    event.runtimeInfo.corr.kind      = hng::CorrKind::UMH;
    event.runtimeInfo.corr.matchType = hng::CorrMatchType::GENERATION;
    event.runtimeInfo.corr.initiator =
        hng::Process{kCorrInitiatorPID, kCorrInitiatorStart};

    hng::umh_semantic_data& src = event.data.emplace<hng::umh_semantic_data>();
    src.head.pid                = kPid;
    src.head.pid_start_time     = kPidStart;
    src.head.ppid               = kPpid;
    src.head.ppid_start_time    = kPpidStart;
    src.head.type               = hng::EventType::UMH_EVENT;
    src.head.subtype            = hng::Subtype::REQUEST;
    src.head.task_kind          = hng::TaskKind::KTHREAD;
    src.head.tid                = kPid;
    src.head.uid                = kUid;
    src.head.euid               = kEuid;
    src.head.ret                = 0;
    src.head.comm               = "kworker/u8:1";
    src.head.mnt_ns             = kMntNS;
    return event;
}

using UmhDataCase = hng::clisv::umh_event_data::UmhDataCase;

void run_umh_payload_mapping()
{
    struct Case {
        hng::Subtype subtype;
        std::function<void(hng::umh_semantic_data&)> fill;
        UmhDataCase expected;
        std::function<std::uint64_t(const hng::clisv::umh_event_data&)> read;
    };
    const std::vector<Case> table{
        {hng::Subtype::REQUEST,
         [](hng::umh_semantic_data& s) {
             auto& d = s.data.emplace<hng::umh_request_semantic_data>();
             d.set_wait_mode(2);
             d.set_flags(2);
             d.set_path_hash(0x99);
             d.set_argv0("modprobe");
         },
         hng::clisv::umh_event_data::kRequestData,
         [](const hng::clisv::umh_event_data& d) {
             return d.request_data().path_hash();
         }},
        {hng::Subtype::LAND,
         [](hng::umh_semantic_data& s) {
             auto& d = s.data.emplace<hng::umh_exec_semantic_data>();
             d.set_exec_pid(4411);
             d.set_old_pid(4400);
             d.set_latency_ns(1234);
         },
         hng::clisv::umh_event_data::kExecData,
         [](const hng::clisv::umh_event_data& d) {
             return d.exec_data().latency_ns();
         }},
    };

    for (const Case& c : table) {
        hng::RuntimeEvent event    = make_umh();
        umh_of(event).head.subtype = c.subtype;
        event.runtimeInfo.subtype  = c.subtype;
        c.fill(umh_of(event));

        hng::clisv::eventrecord msg;
        hng::cli::ToProto(event, msg);
        CHECK(msg.event_case() == hng::clisv::eventrecord::kUmhEv,
              "umh 事件应走 umh_ev");
        CHECK(msg.umh_ev().umh_data_case() == c.expected,
              "变体备选应落到对应的 umh oneof 成员");
        CHECK(c.read(msg.umh_ev()) != 0, "umh 载荷字段不应丢");
    }

    hng::RuntimeEvent event = make_umh();
    auto& data = umh_of(event).data.emplace<hng::umh_request_semantic_data>();
    data.set_wait_mode(2);
    data.set_flags(2);
    data.set_path_hash(0x99);
    data.set_argv0("modprobe");
    data.set_argv1("nf_conntrack");

    hng::clisv::eventrecord msg;
    hng::cli::ToProto(event, msg);
    const hng::umh_request_data& packed = msg.umh_ev().request_data();
    CHECK(msg.head().type() == hng::clisv::EVENT_TYPE_UMH,
          "umh 事件类型应进报文头");
    CHECK(msg.head().subtype() == hng::clisv::SUBTYPE_REQUEST,
          "umh 子类型应进报文头");
    CHECK(msg.head().corr_kind() == hng::clisv::CORR_KIND_UMH,
          "umh 关联种类应进报文头");
    CHECK(packed.wait_mode() == 2 && packed.flags() == 2,
          "wait_mode 与 flags 应被搬运");
    CHECK(packed.path_hash() == 0x99, "path_hash 应被搬运");
    CHECK(packed.argv0() == "modprobe" && packed.argv1() == "nf_conntrack",
          "argv 应被搬运");
    CHECK(msg.head().comm() == "kworker/u8:1", "comm 应取自 umh 事件头");
}

void run_event_type_round_trip()
{
    const hng::EventType types[] = {
        hng::EventType::SYSCALL_EVENT,  hng::EventType::KTHREAD_EVENT,
        hng::EventType::IO_URING_EVENT, hng::EventType::WORKQUEUE_EVENT,
        hng::EventType::NET_EVENT,      hng::EventType::UMH_EVENT,
    };
    for (const hng::EventType type : types) {
        const std::optional<hng::EventType> round_trip =
            hng::cli::FromProtoEventType(hng::cli::ToProtoEventType(type));
        CHECK(round_trip.has_value() && *round_trip == type,
              "事件来源的双边映射应可往返");
    }

    CHECK(!hng::cli::FromProtoEventType(static_cast<hng::clisv::EventType>(1))
               .has_value(),
          "已保留的事件来源取值应被拒绝");
    CHECK(!hng::cli::FromProtoEventType(static_cast<hng::clisv::EventType>(-1))
               .has_value(),
          "非法的事件来源取值应被拒绝");
}

}  // namespace

int main()
{
    run_syscall_payload_mapping();
    run_head_fields();
    run_utf8_convergence();
    run_subtype_mapping();
    run_kthread_head_fields();
    run_kthread_payload_mapping();
    run_workqueue_payload_mapping();
    run_io_uring_payload_mapping();
    run_net_payload_mapping();
    run_umh_payload_mapping();
    run_event_type_round_trip();

    if (g_fail) {
        std::fprintf(stderr, "TOTAL FAILURES: %d\n", g_fail);
        return 1;
    }
    std::printf("ALL PASS\n");
    return 0;
}
