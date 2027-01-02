/**
 * @file test_runtime_pipeline.cc
 * @brief RuntimePipeline 取事件 / 分派 / 组装草稿的单测
 * @details
 * 四个控制平面注入点全部走替身，语义通道为真实事件通道，无 IO / 无特权。
 * 覆盖：
 *  - 空队列与未接线队列：不取任何事件；
 *  - 生命周期分派：诞生 → 注册 + 角色继承 + 开窗，退出 → 注销 + 关窗；
 *  - exec / 其他类型各自的决策入口与缺省决策；
 *  - 事件头 EXE 的四级取值：EXEC 自身 image → 自身已落库镜像 → 父进程镜像
 *    → 空；
 *  - update_exe_image 收到的是 image 而不是 semantic_filename；
 *  - 归属快照与决策值互不干扰：决策为空时快照仍照实填；
 *  - 角色归属的父进程回退：自身未落定时取父进程归属，已落定时不受影响；
 *  - exec 升格：USER 调用升格入口，KTHREAD 不调用；
 *  - 取事件纪律：每轮取至多一条；
 *  - 槽位为 0 时不取事件。
 * @author red-shinku
 * @date 2026.10.11
 */

#include "agent/runtime_engine/src/runtime_pipeline.hpp"
#include "agent/util/include/event_channel.hpp"

#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "agent/control_plane/include/kernel_task_service.hpp"
#include "agent/control_plane/include/process_service.hpp"
#include "agent/control_plane/include/role_service.hpp"
#include "kernel/uapi/events/umh_event.h"

namespace {

int g_fail = 0;

#define CHECK(cond, msg)                                                         \
    do {                                                                         \
        if (!(cond)) {                                                           \
            ++g_fail;                                                            \
            std::fprintf(stderr, "[FAIL] %s:%d  %s\n", __FILE__, __LINE__, msg); \
        }                                                                        \
    } while (0)

hng::Process mk(uint32_t pid, uint64_t start) { return hng::Process{pid, start}; }

// ---- 控制平面替身 ----

/// @brief 内核线程注册表写入口替身：记录各写入口的入参
class FakeKernelTaskRegistrar final : public hng::KernelTaskRegistrar {
   public:
    struct Birth {
        hng::Process id;
        std::string comm;
        hng::Process creator;
    };
    struct Rename {
        hng::Process id;
        std::string comm;
    };

    std::size_t seed(const std::vector<hng::KernelTaskSeedEntry>&) override
    {
        return 0;
    }

    void upsert_birth(hng::Process id, std::string_view comm,
                      hng::Process creator) override
    {
        births.push_back(Birth{id, std::string(comm), creator});
    }

    void remove(hng::Process id) override { removed.push_back(id); }

    void update_comm(hng::Process id, std::string_view comm) override
    {
        renamed.push_back(Rename{id, std::string(comm)});
    }

    std::optional<hng::Process> promote_to_process(hng::Process) override
    {
        ++promote_calls;
        return creator;
    }

    std::vector<Birth> births;
    std::vector<hng::Process> removed;
    std::vector<Rename> renamed;
    int promote_calls = 0;
    std::optional<hng::Process> creator;
};

/// @brief 内核线程注册表读入口替身：按身份给出创建者，记录查表时机
class FakeKernelTaskLookup final : public hng::KernelTaskLookup {
   public:
    void set_creator(hng::Process id, hng::Process creator)
    {
        creators[id] = creator;
    }

    /// @brief 绑定注册表替身，用于核对回填发生在注销 / 改写之前
    void watch(const FakeKernelTaskRegistrar* registrar)
    {
        registrar_ = registrar;
    }

    std::optional<hng::KernelTaskSnapshot> lookup(hng::Process id) const override
    {
        const auto it = creators.find(id);
        if (it == creators.end()) {
            return std::nullopt;
        }
        hng::KernelTaskSnapshot snapshot;
        snapshot.id      = id;
        snapshot.creator = it->second;
        return snapshot;
    }

    std::optional<hng::Process> creator_of(hng::Process id) const override
    {
        ++creator_of_calls;
        if (registrar_ != nullptr) {
            registrar_writes_at_lookup =
                registrar_->removed.size() + registrar_->renamed.size();
        }
        const auto it = creators.find(id);
        if (it == creators.end()) {
            return std::nullopt;
        }
        return it->second;
    }

    std::vector<hng::Process> ignored_entries() const override { return {}; }
    hng::KernelTaskStats stats() const override { return {}; }

    std::unordered_map<hng::Process, hng::Process> creators;
    /// 最近一次 creator_of 调用时，注册表已收到的注销 / 改名条数
    mutable std::size_t registrar_writes_at_lookup = 0;
    mutable std::size_t creator_of_calls           = 0;

   private:
    const FakeKernelTaskRegistrar* registrar_ = nullptr;
};

/// 控制平面 context 服务的极简替身：仅登记 context 根进程 → contextID
class FakeContextService final : public ContextLookupService,
                                 public ContextJoinService,
                                 public ContextUpdateService {
   public:
    struct Key {
        hng::Process p;
        bool operator==(const Key& o) const { return p == o.p; }
    };
    struct KeyHash {
        std::size_t operator()(const Key& k) const
        {
            return std::hash<hng::Process>{}(k.p);
        }
    };

    std::unordered_map<Key, uint32_t, KeyHash> ctx;
    std::size_t register_calls = 0;

    void seed(hng::Process p, uint32_t id) { ctx[Key{p}] = id; }

    std::optional<uint32_t> lookup(hng::Process p) const override
    {
        auto it = ctx.find(Key{p});
        if (it == ctx.end()) {
            return std::nullopt;
        }
        return it->second;
    }
    std::optional<uint32_t> lookup_extra(hng::Process p) const override
    {
        (void)p;
        return std::nullopt;
    }
    std::vector<uint32_t> contexts_by_attr(hng::contextattr) const override
    {
        return {};
    }
    std::optional<ContextProcessSet> members(uint32_t) const override
    {
        return std::nullopt;
    }
    ContextManagerStats stats() const override { return {}; }
    void register_context(hng::Process p, ContextDeriveDecision nd,
                          ContextParentRef) override
    {
        ++register_calls;
        ctx[Key{p}] = nd.contextID;
    }
    void register_extra_context(hng::Process, uint32_t, hng::contextattr) override
    {
    }
    void unregister_context(hng::Process p) override { ctx.erase(Key{p}); }
    void bind_to_ctxroot(hng::Process, ContextParentRef) override {}
    void set_attr(hng::Process, uint32_t, hng::contextattr) override {}
};

/// 记录进程注册 / 注销通知
class FakeProcessJoin final : public ProcessJoinService {
   public:
    std::vector<hng::event_head> registered;
    std::vector<hng::Process> unregistered;

    void register_pid(hng::event_head ehead) override
    {
        registered.push_back(ehead);
    }
    void unregister_pid(hng::Process p) override { unregistered.push_back(p); }
};

/// 提供进程镜像查询：按 (pid, pid_start_time) 命中
class FakeProcessLookup final : public ProcessLookupService {
   public:
    std::unordered_map<hng::Process, std::string> images;

    void set(hng::Process p, std::string exe) { images[p] = std::move(exe); }

    std::optional<hng::ProcessMessage> lookup(hng::Process p) const override
    {
        const auto it = images.find(p);
        if (it == images.end()) {
            return std::nullopt;
        }
        hng::ProcessMessage message;
        message.pid            = p.pid;
        message.pid_start_time = p.pid_start_time;
        message.exe            = it->second;
        return message;
    }
    std::optional<hng::Process> resolve(uint32_t) const override
    {
        return std::nullopt;
    }
    ProcessManagerStats stats() const override { return {}; }
};

/// 记录进程镜像更新通知
class FakeProcessUpdate final : public ProcessUpdateService {
   public:
    struct Update {
        hng::Process process;
        std::string exe;
    };

    std::vector<Update> updates;

    void update_exe_image(hng::Process p, std::string exe) override
    {
        updates.push_back(Update{p, std::move(exe)});
    }
};

/// 记录角色继承通知
class FakeRoleJoin final : public RoleJoinService {
   public:
    std::vector<std::pair<hng::Process, hng::Process>> bound;

    void bind_to_role(hng::Process child, hng::Process parent) override
    {
        bound.emplace_back(child, parent);
    }
};

/// 静态角色归属：命中固定表，其余为空
class FakeRoleLookup final : public RoleLookupService {
   public:
    std::unordered_map<uint32_t, uint32_t> role_of_pid;

    std::optional<uint32_t> lookup(hng::Process p) const override
    {
        auto it = role_of_pid.find(p.pid);
        if (it == role_of_pid.end()) {
            return std::nullopt;
        }
        return it->second;
    }
    std::optional<hng::Role> role(uint32_t roleID) const override
    {
        return hng::Role{roleID, "role-" + std::to_string(roleID)};
    }
    std::vector<hng::Role> roles() const override { return {}; }
    std::optional<hng::Process> main_process(uint32_t) const override
    {
        return std::nullopt;
    }
    std::vector<hng::Role> supervised_roles() const override { return {}; }
    std::vector<hng::Role> ignore_roles() const override { return {}; }
    RoleManagerStats stats() const override { return {}; }
    std::optional<hng::role::RoleIdentity> identity(uint32_t) const override
    {
        return std::nullopt;
    }
    std::vector<hng::Process> members(uint32_t) const override { return {}; }
};

// ---- 装配 ----

/// 替身 + 真实事件通道 + 被测流水线
/// @note 流水线不拥有任何注入点；context 服务替身是同一个对象，装入
/// ContextMaintainer 供其查询与登记
struct Env {
    FakeContextService ctx_svc;
    FakeProcessJoin process_join;
    FakeProcessUpdate process_update;
    FakeProcessLookup process_lookup;
    FakeRoleJoin role_join;
    FakeRoleLookup role_lookup;
    hng::EventChannel<hng::syscall_semantic_data> sys_ch{16};

    ContextMaintainer cm;
    RuntimePipeline pipe{
        &cm,        &process_join, &process_update, &process_lookup,
        &role_join, &role_lookup};

    Env() { cm.set_context_service(&ctx_svc, &ctx_svc, &ctx_svc); }
};

// ---- 事件构造 ----

hng::syscall_semantic_data make_lifecycle(uint32_t pid, uint64_t pstart,
                                          uint32_t ppid, uint64_t ppstart,
                                          const char* syscall_name)
{
    hng::syscall_semantic_data ev;
    ev.head.pid             = pid;
    ev.head.pid_start_time  = pstart;
    ev.head.ppid            = ppid;
    ev.head.ppid_start_time = ppstart;
    ev.head.type            = hng::EventType::SYSCALL_EVENT;
    auto& payload           = ev.data.emplace<hng::process_semantic_data>();
    payload.set_syscall_name(syscall_name);
    return ev;
}

hng::syscall_semantic_data make_exec(uint32_t pid, uint64_t pstart, uint32_t ppid,
                                     uint64_t ppstart, const char* image,
                                     const char* semantic)
{
    hng::syscall_semantic_data ev;
    ev.head.pid             = pid;
    ev.head.pid_start_time  = pstart;
    ev.head.ppid            = ppid;
    ev.head.ppid_start_time = ppstart;
    ev.head.type            = hng::EventType::SYSCALL_EVENT;
    auto& payload           = ev.data.emplace<hng::exec_semantic_data>();
    payload.set_image(image);
    payload.set_semantic_filename(semantic);
    payload.set_syscall_name("execve");
    return ev;
}

hng::syscall_semantic_data make_credential(uint32_t pid, uint64_t pstart,
                                           uint32_t ppid, uint64_t ppstart)
{
    hng::syscall_semantic_data ev;
    ev.head.pid             = pid;
    ev.head.pid_start_time  = pstart;
    ev.head.ppid            = ppid;
    ev.head.ppid_start_time = ppstart;
    ev.head.type            = hng::EventType::SYSCALL_EVENT;
    ev.data.emplace<hng::credential_semantic_data>();
    return ev;
}

hng::workqueue_semantic_data make_workqueue(uint32_t tid, uint64_t tstart,
                                            uint32_t initiator_pid,
                                            uint64_t initiator_start)
{
    hng::workqueue_semantic_data ev;
    ev.head.pid            = tid;
    ev.head.pid_start_time = tstart;
    ev.head.tid            = tid;
    ev.head.type           = hng::EventType::WORKQUEUE_EVENT;
    ev.head.subtype        = hng::Subtype::EXEC_START;
    ev.head.task_kind      = hng::TaskKind::KTHREAD;
    ev.head.corr.id        = 0x1234;
    ev.head.corr.kind      = hng::CorrKind::WORK_ITEM;
    ev.head.corr.matchType = hng::CorrMatchType::PTR;
    ev.head.corr.initiator = mk(initiator_pid, initiator_start);
    auto& payload = ev.data.emplace<hng::workqueue_exec_start_semantic_data>();
    payload.set_wq_name("kblockd");
    payload.set_func("schedule_work");
    payload.set_cpu(3);
    return ev;
}

hng::net_semantic_data make_net(uint32_t tid, uint64_t tstart,
                                uint32_t initiator_pid, uint64_t initiator_start)
{
    hng::net_semantic_data ev;
    ev.head.pid            = tid;
    ev.head.pid_start_time = tstart;
    ev.head.tid            = tid;
    ev.head.type           = hng::EventType::NET_EVENT;
    ev.head.subtype        = hng::Subtype::SEND;
    ev.head.task_kind      = hng::TaskKind::KTHREAD;
    ev.head.corr.id        = 0x4321;
    ev.head.corr.kind      = hng::CorrKind::SOCKET;
    ev.head.corr.matchType = hng::CorrMatchType::OBJECT;
    ev.head.corr.initiator = mk(initiator_pid, initiator_start);
    auto& payload = ev.data.emplace<hng::net_kernel_send_semantic_data>();
    payload.set_count(4096);
    payload.set_family(2);
    return ev;
}

hng::umh_semantic_data make_umh(uint32_t pid, uint64_t pstart, uint32_t ppid,
                                uint64_t ppstart, uint32_t initiator_pid,
                                uint64_t initiator_start, hng::Subtype subtype)
{
    hng::umh_semantic_data ev;
    ev.head.pid             = pid;
    ev.head.pid_start_time  = pstart;
    ev.head.ppid            = ppid;
    ev.head.ppid_start_time = ppstart;
    ev.head.tid             = pid;
    ev.head.type            = hng::EventType::UMH_EVENT;
    ev.head.subtype         = subtype;
    ev.head.task_kind       = hng::TaskKind::KTHREAD;
    ev.head.comm            = "kworker/u8:1";
    ev.head.corr.id         = 0x5a5a5a5aULL;
    ev.head.corr.kind       = hng::CorrKind::UMH;
    ev.head.corr.matchType  = hng::CorrMatchType::GENERATION;
    ev.head.corr.initiator  = mk(initiator_pid, initiator_start);
    if (subtype == hng::Subtype::REQUEST) {
        auto& payload = ev.data.emplace<hng::umh_request_semantic_data>();
        payload.set_wait_mode(HNG_UMH_WAIT_PROC);
        payload.set_flags(HNG_UMH_F_WAIT_PROC);
        payload.set_argv0("modprobe");
    }
    else {
        auto& payload = ev.data.emplace<hng::umh_exec_semantic_data>();
        payload.set_old_pid(pid);
        payload.set_latency_ns(1000);
    }
    return ev;
}

/// 一条草稿的默认决策（无派生）
bool is_default_decision(const ContextDeriveDecision& d)
{
    return d.kind == ContextDecisionKind::NONE && d.contextID == 0;
}

/// @brief 从通道取一条事件并交给流水线组装
std::size_t take_round(
    RuntimePipeline& pipe,
    hng::EventChannelReader<hng::syscall_semantic_data>& reader,
    RuntimeDraft* out, std::size_t capacity)
{
    hng::syscall_semantic_data src;
    if (capacity == 0 || !reader.try_pop(src)) {
        return 0;
    }
    return pipe.take_round(std::move(src), out, capacity);
}

/// 逐轮取事件直到出现空轮，最多取 max_events 条
/// @note 每轮取至多一条，故多条事件需多轮才能取尽
std::size_t drain(RuntimePipeline& pipe,
                  hng::EventChannelReader<hng::syscall_semantic_data>& reader,
                  RuntimeDraft* drafts, std::size_t max_events)
{
    std::size_t total = 0;
    while (total < max_events) {
        const std::size_t n =
            take_round(pipe, reader, drafts + total, max_events - total);
        if (n == 0) {
            break;
        }
        total += n;
    }
    return total;
}

// ---- 空与未接线 ----

void run_empty()
{
    Env env;
    RuntimeDraft drafts[2]{};
    CHECK(take_round(env.pipe, env.sys_ch.reader(), drafts, 2) == 0,
          "空队列不产出草稿");

    // 队列未接线：取轮不崩、不产出
    RuntimePipeline bare(&env.cm, &env.process_join, &env.process_update,
                         &env.process_lookup, &env.role_join, &env.role_lookup);
    CHECK(take_round(bare, env.sys_ch.reader(), drafts, 2) == 0,
          "未接线的队列不产出草稿");
}

// ---- 生命周期分派 ----

void run_birth(const char* name)
{
    Env env;
    const hng::Process parent = mk(50, 500);
    env.ctx_svc.seed(parent, 100);  // 父进程已有 context

    env.role_lookup.role_of_pid[5000] = 7;
    env.sys_ch.writer().push(make_lifecycle(5000, 500, 50, 500, name));

    RuntimeDraft drafts[2]{};
    CHECK(take_round(env.pipe, env.sys_ch.reader(), drafts, 2) == 1,
          "诞生事件取出一条");

    const RuntimeDraft& d = drafts[0];
    CHECK(env.process_join.registered.size() == 1 &&
              env.process_join.registered[0].pid == 5000,
          "诞生应通知注册 PID，且头即新进程自身");
    CHECK(env.process_join.unregistered.empty(), "诞生不通知注销");
    CHECK(env.role_join.bound.size() == 1 &&
              env.role_join.bound[0] == std::make_pair(mk(5000, 500), parent),
          "诞生应按 (子, 父) 通知角色继承");
    CHECK(is_default_decision(d.decision), "诞生不产生派生决策");

    CHECK(d.event.runtimeInfo.etype == hng::EventType::SYSCALL_EVENT,
          "syscall 载荷应推出 SYSCALL_EVENT");
    CHECK(d.event.runtimeInfo.process == mk(5000, 500),
          "事件主体应是事件头的新进程");
    CHECK(d.event.runtimeInfo.roleID == 7, "角色归属应取查询结果");
    CHECK(d.event.runtimeInfo.roleLabel == "role-7", "角色标签应取自同一归属链");
    CHECK(d.event.runtimeInfo.contextID == 100, "窗口期内应归父进程的 context");
}

void run_exit()
{
    Env env;
    const hng::Process parent = mk(50, 500);
    env.ctx_svc.seed(parent, 100);

    // 先诞生再退出：退出应关窗，此后不再归父
    env.sys_ch.writer().push(make_lifecycle(6000, 600, 50, 500, "fork"));
    env.sys_ch.writer().push(make_lifecycle(6000, 600, 50, 500, "exit_group"));

    RuntimeDraft drafts[2]{};
    CHECK(drain(env.pipe, env.sys_ch.reader(), drafts, 2) == 2,
          "诞生与退出分两轮各取出一条");
    CHECK(drafts[0].event.runtimeInfo.contextID == 100, "诞生时归父 context");

    const RuntimeDraft& d = drafts[1];
    CHECK(env.process_join.unregistered.size() == 1 &&
              env.process_join.unregistered[0] == mk(6000, 600),
          "退出应通知注销 PID");
    CHECK(env.process_join.registered.size() == 1, "退出不通知注册");
    CHECK(env.role_join.bound.size() == 1, "退出不通知角色继承");
    CHECK(is_default_decision(d.decision), "退出不产生派生决策");
    CHECK(d.event.runtimeInfo.contextID == 0, "关窗后归属落空，快照为 0");
}

void run_process_events()
{
    Env env;
    const hng::Process parent = mk(50, 500);
    const hng::Process self   = mk(6100, 610);
    env.ctx_svc.seed(parent, 100);
    env.role_lookup.role_of_pid[self.pid] = 7;
    env.process_lookup.set(self, "/usr/bin/worker");

    for (const std::string_view name : {"task_rename", "cgroup_attach_task"}) {
        auto src = make_lifecycle(self.pid, self.pid_start_time, parent.pid,
                                  parent.pid_start_time, name.data());
        src.head.subtype = hng::Subtype::PROCESS;
        auto& payload    = std::get<hng::process_semantic_data>(src.data);
        payload.set_target_pid(6200);
        if (name == "task_rename") {
            payload.set_old_comm("worker");
            payload.set_new_comm("worker-next");
        }
        else {
            payload.set_cgroup_path("/workers");
        }
        const std::string expected_payload = payload.SerializeAsString();

        env.sys_ch.writer().push(std::move(src));
        RuntimeDraft draft{};
        CHECK(take_round(env.pipe, env.sys_ch.reader(), &draft, 1) == 1,
              "Ordinary PROCESS events each emit one draft");
        const auto& info = draft.event.runtimeInfo;
        CHECK(info.etype == hng::EventType::SYSCALL_EVENT &&
                  info.subtype == hng::Subtype::PROCESS && info.process == self &&
                  info.parent == parent,
              "Ordinary PROCESS events preserve type and subject identity");
        CHECK(info.roleID == 7 && info.roleLabel == "role-7" &&
                  info.exe == "/usr/bin/worker" && info.contextID == 0,
              "Ordinary PROCESS events preserve attribution without opening a window");
        const auto* semantic =
            std::get_if<hng::syscall_semantic_data>(&draft.event.data);
        const auto* output = semantic == nullptr
                                 ? nullptr
                                 : std::get_if<hng::process_semantic_data>(
                                       &semantic->data);
        CHECK(output != nullptr && output->SerializeAsString() == expected_payload,
              "Ordinary PROCESS events preserve the full payload");
        CHECK(is_default_decision(draft.decision),
              "Ordinary PROCESS events outside a window do not derive context");
    }
    CHECK(env.process_join.registered.empty() &&
              env.process_join.unregistered.empty() &&
              env.process_update.updates.empty() && env.role_join.bound.empty() &&
              env.ctx_svc.register_calls == 0,
          "Ordinary PROCESS events do not update process, role or context state");
}

void run_process_events_advance_existing_window()
{
    Env env;
    ContextMaintainer cm(3);
    cm.set_context_service(&env.ctx_svc, &env.ctx_svc, &env.ctx_svc);
    RuntimePipeline pipe(&cm, &env.process_join, &env.process_update,
                         &env.process_lookup, &env.role_join, &env.role_lookup);
    cm.on_birth(mk(6100, 610), mk(50, 500));

    for (const char* name : {"task_rename", "cgroup_attach_task"}) {
        RuntimeDraft draft{};
        CHECK(pipe.take_round(make_lifecycle(6100, 610, 50, 500, name), &draft, 1) == 1 &&
                  is_default_decision(draft.decision),
              "Ordinary PROCESS events advance an open window without exhausting it");
    }
    RuntimeDraft draft{};
    CHECK(pipe.take_round(make_credential(6100, 610, 50, 500), &draft, 1) == 1 &&
              draft.decision.kind == ContextDecisionKind::DERIVE,
          "The next event exhausts the window after both PROCESS events");
}

// ---- exec 分派 ----

void run_exec_derive()
{
    Env env;
    const hng::Process parent = mk(50, 500);
    env.ctx_svc.seed(parent, 100);

    env.sys_ch.writer().push(make_lifecycle(7000, 700, 50, 500, "fork"));
    env.sys_ch.writer().push(
        make_exec(7000, 700, 50, 500, "/tmp/test", "/tmp/*"));
    // 已落库的镜像故意落后：EXEC 事件仍应取自身 image
    env.process_lookup.set(mk(7000, 700), "/stale/image");

    RuntimeDraft drafts[2]{};
    CHECK(drain(env.pipe, env.sys_ch.reader(), drafts, 2) == 2,
          "诞生与 exec 分两轮各取出一条");

    const RuntimeDraft& d = drafts[1];
    CHECK(d.decision.kind == ContextDecisionKind::DERIVE, "解释器 exec 应派生");
    CHECK(env.ctx_svc.register_calls == 1, "派生应登记到控制平面");
    CHECK(d.event.runtimeInfo.contextID == d.decision.contextID,
          "派生后的归属快照应即新 context");
    CHECK(d.event.runtimeInfo.contextID != 0, "新 context 不应是未落定哨兵");
    CHECK(env.process_update.updates.size() == 1 &&
              env.process_update.updates[0].process == mk(7000, 700) &&
              env.process_update.updates[0].exe == "/tmp/test",
          "exec 应按真实镜像路径更新进程镜像");
    CHECK(d.event.runtimeInfo.exe == "/tmp/test",
          "EXEC 事件头应取载荷 image，而非语义化路径或已落库镜像");
}

void run_exec_keep_keeps_snapshot()
{
    Env env;
    const hng::Process parent = mk(50, 500);
    env.ctx_svc.seed(parent, 100);

    env.sys_ch.writer().push(make_lifecycle(8000, 800, 50, 500, "fork"));
    env.sys_ch.writer().push(
        make_exec(8000, 800, 50, 500, "/bin/bash", "/bin/bash"));
    env.sys_ch.writer().push(
        make_exec(8000, 800, 50, 500, "/usr/bin/ls", "/usr/bin/ls"));

    RuntimeDraft drafts[3]{};
    CHECK(drain(env.pipe, env.sys_ch.reader(), drafts, 3) == 3,
          "三次事件分三轮取出");
    const uint32_t own = drafts[1].decision.contextID;
    CHECK(own != 0, "第一次 exec 已派生自身 context");

    // 原地重 exec：决策为空，但归属快照仍是自身已登记的 context
    const RuntimeDraft& d = drafts[2];
    CHECK(is_default_decision(d.decision), "原地重 exec 不派生");
    CHECK(d.event.runtimeInfo.contextID == own, "决策为空不影响归属快照");
    CHECK(d.event.runtimeInfo.exe == "/usr/bin/ls", "EXE 应随本次 exec 更新");
}

// ---- 事件头 EXE 的四级取值 ----

/// @brief 非 EXEC：自身已落库镜像优先于父进程
void run_exe_from_lookup()
{
    Env env;
    env.process_lookup.set(mk(7001, 701), "/usr/bin/worker");
    env.process_lookup.set(mk(50, 500), "/bin/parent");
    env.sys_ch.writer().push(make_credential(7001, 701, 50, 500));

    RuntimeDraft drafts[1]{};
    CHECK(take_round(env.pipe, env.sys_ch.reader(), drafts, 1) == 1, "取出一条");
    CHECK(drafts[0].event.runtimeInfo.exe == "/usr/bin/worker",
          "非 EXEC 应取自身已落库镜像");
}

/// @brief 自身未落库时回退父进程；全空留空
void run_exe_from_parent()
{
    {
        Env env;
        env.process_lookup.set(mk(50, 500), "/bin/parent");
        env.sys_ch.writer().push(make_credential(7002, 702, 50, 500));

        RuntimeDraft drafts[1]{};
        CHECK(take_round(env.pipe, env.sys_ch.reader(), drafts, 1) == 1,
              "取出一条");
        CHECK(drafts[0].event.runtimeInfo.exe == "/bin/parent",
              "新进程未落库时应回退父进程镜像");
    }
    {
        Env env;
        env.sys_ch.writer().push(make_credential(7003, 703, 0, 0));

        RuntimeDraft drafts[1]{};
        CHECK(take_round(env.pipe, env.sys_ch.reader(), drafts, 1) == 1,
              "取出一条");
        CHECK(drafts[0].event.runtimeInfo.exe.empty(), "都未知时 EXE 留空");
    }
}

/// @brief EXEC 的 image 为空时，退回已落库镜像
void run_exe_exec_without_image()
{
    Env env;
    env.process_lookup.set(mk(7004, 704), "/old/image");
    env.sys_ch.writer().push(make_exec(7004, 704, 0, 0, "", ""));

    RuntimeDraft drafts[1]{};
    CHECK(take_round(env.pipe, env.sys_ch.reader(), drafts, 1) == 1, "取出一条");
    CHECK(drafts[0].event.runtimeInfo.exe == "/old/image",
          "image 缺失时应退回已落库镜像");
}

// ---- exec 升格 ----

/// @brief USER 的 EXEC 调用升格入口一次
void run_exec_promotion()
{
    Env env;
    FakeKernelTaskRegistrar registrar;
    registrar.creator = mk(1, 10);

    RuntimePipeline pipe(&env.cm, &env.process_join, &env.process_update,
                         &env.process_lookup, &env.role_join, &env.role_lookup,
                         &registrar);
    hng::syscall_semantic_data ev =
        make_exec(7000, 700, 50, 500, "/usr/bin/foo", "/usr/bin/foo");
    ev.head.task_kind = hng::TaskKind::USER;
    env.sys_ch.writer().push(std::move(ev));

    RuntimeDraft drafts[1]{};
    CHECK(take_round(pipe, env.sys_ch.reader(), drafts, 1) == 1,
          "EXEC 事件应取出一条");
    CHECK(registrar.promote_calls == 1, "USER 的 EXEC 应调用升格入口一次");
}

/// @brief KTHREAD 的 EXEC 不触发升格
void run_exec_kthread_not_promoted()
{
    Env env;
    FakeKernelTaskRegistrar registrar;

    RuntimePipeline pipe(&env.cm, &env.process_join, &env.process_update,
                         &env.process_lookup, &env.role_join, &env.role_lookup,
                         &registrar);
    hng::syscall_semantic_data ev =
        make_exec(7100, 710, 50, 500, "/usr/bin/foo", "/usr/bin/foo");
    ev.head.task_kind = hng::TaskKind::KTHREAD;
    env.sys_ch.writer().push(std::move(ev));

    RuntimeDraft drafts[1]{};
    CHECK(take_round(pipe, env.sys_ch.reader(), drafts, 1) == 1,
          "KTHREAD 的 EXEC 也应取出一条");
    CHECK(registrar.promote_calls == 0, "KTHREAD 不得调用升格入口");
}

/// @brief 未接线注册表时 USER 的 EXEC 不调用升格入口
void run_exec_promotion_miss()
{
    Env env;
    RuntimePipeline pipe(&env.cm, &env.process_join, &env.process_update,
                         &env.process_lookup, &env.role_join, &env.role_lookup,
                         nullptr);
    env.sys_ch.writer().push(
        make_exec(7200, 720, 50, 500, "/usr/bin/foo", "/usr/bin/foo"));

    RuntimeDraft drafts[1]{};
    CHECK(take_round(pipe, env.sys_ch.reader(), drafts, 1) == 1,
          "未接线时 EXEC 也应取出一条");
    CHECK(drafts[0].event.runtimeInfo.exe == "/usr/bin/foo",
          "未接线时仍应填齐事件快照");
}

// ---- 其他类型与文件事件 ----

void run_plain_event()
{
    Env env;
    const hng::Process parent = mk(50, 500);
    env.ctx_svc.seed(parent, 100);

    // 窗口配额 2：窗口期内无 exec 的普通事件连续消耗配额，末次触发 NO_EXEC 派生
    ContextMaintainer cm(2);
    cm.set_context_service(&env.ctx_svc, &env.ctx_svc, &env.ctx_svc);
    RuntimePipeline pipe(&cm, &env.process_join, &env.process_update,
                         &env.process_lookup, &env.role_join, &env.role_lookup);

    const hng::Process worker = mk(9100, 910);
    cm.on_birth(worker, parent);

    env.sys_ch.writer().push(make_credential(9100, 910, 50, 500));
    RuntimeDraft drafts[2]{};
    CHECK(take_round(pipe, env.sys_ch.reader(), drafts, 2) == 1,
          "普通事件取出一条");
    CHECK(is_default_decision(drafts[0].decision), "配额未耗尽无派生");
    CHECK(drafts[0].event.runtimeInfo.contextID == 100, "窗口期内归父 context");

    env.sys_ch.writer().push(make_credential(9100, 910, 50, 500));
    CHECK(take_round(pipe, env.sys_ch.reader(), drafts, 2) == 1,
          "普通事件取出一条(2)");
    CHECK(drafts[0].decision.kind == ContextDecisionKind::DERIVE,
          "配额耗尽应由普通事件触发派生");
    CHECK(drafts[0].event.runtimeInfo.contextID == drafts[0].decision.contextID,
          "派生后的归属快照应即新 context");
}

// ---- 取事件纪律 ----

void run_round_discipline()
{
    Env env;
    env.sys_ch.writer().push(make_credential(1, 10, 0, 0));
    env.sys_ch.writer().push(make_credential(2, 20, 0, 0));

    RuntimeDraft drafts[2]{};
    CHECK(take_round(env.pipe, env.sys_ch.reader(), drafts, 2) == 1,
          "每轮取至多一条");
    CHECK(drafts[0].event.runtimeInfo.process == mk(1, 10), "取队首");

    CHECK(take_round(env.pipe, env.sys_ch.reader(), drafts, 2) == 1,
          "下一轮取走剩余一条");
    CHECK(drafts[0].event.runtimeInfo.process == mk(2, 20), "队列前进一条");

    CHECK(take_round(env.pipe, env.sys_ch.reader(), drafts, 2) == 0,
          "空队列不再产出草稿");

    // 槽位为 0 时不取事件
    env.sys_ch.writer().push(make_credential(4, 40, 0, 0));
    CHECK(take_round(env.pipe, env.sys_ch.reader(), drafts, 0) == 0,
          "槽位为 0 时不取事件");
    CHECK(env.sys_ch.size() == 1, "槽位为 0 时事件仍在队列");
}

// ---- 发起者归属 ----

/// @brief 事件头带发起者时，主体与发起者归属各自取快照
void run_origin_snapshot()
{
    Env env;
    const hng::Process initiator      = mk(1234, 123);
    env.role_lookup.role_of_pid[1234] = 5;
    env.process_lookup.set(initiator, "/usr/bin/nginx");
    env.ctx_svc.seed(initiator, 9);

    hng::syscall_semantic_data ev = make_credential(9100, 910, 50, 500);
    ev.head.corr.id               = 0x2a;
    ev.head.corr.kind             = hng::CorrKind::KTASK;
    ev.head.corr.matchType        = hng::CorrMatchType::TASK;
    ev.head.corr.initiator        = initiator;
    env.sys_ch.writer().push(std::move(ev));

    RuntimeDraft drafts[1]{};
    CHECK(take_round(env.pipe, env.sys_ch.reader(), drafts, 1) == 1, "取出一条");
    const hng::RuntimeInformation& info = drafts[0].event.runtimeInfo;
    CHECK(info.originRoleID == 5, "发起者角色应取发起者快照");
    CHECK(info.originRoleLabel == "role-5", "发起者角色标签应同步取回");
    CHECK(info.originContextID == 9, "发起者 context 应取发起者快照");
    CHECK(info.corr.id == 0x2a && info.corr.kind == hng::CorrKind::KTASK &&
              info.corr.matchType == hng::CorrMatchType::TASK &&
              info.corr.initiator == initiator,
          "corr 应原样取事件头");
    CHECK(info.roleID == 0 && info.contextID == 0,
          "主体归属不应被发起者归属顶替");
}

/// @brief 发起者身份为空时，发起者归属保持全 0/空
void run_origin_unknown()
{
    Env env;
    env.sys_ch.writer().push(make_credential(9101, 911, 50, 500));

    RuntimeDraft drafts[1]{};
    CHECK(take_round(env.pipe, env.sys_ch.reader(), drafts, 1) == 1, "取出一条");
    const hng::RuntimeInformation& info = drafts[0].event.runtimeInfo;
    CHECK(info.originRoleID == 0 && info.originRoleLabel.empty() &&
              info.originContextID == 0,
          "发起者未知时归属应保持全 0/空");
}

// ---- 角色归属未命中 ----

void run_role_miss()
{
    Env env;
    env.sys_ch.writer().push(make_credential(1, 10, 0, 0));

    RuntimeDraft drafts[1]{};
    CHECK(take_round(env.pipe, env.sys_ch.reader(), drafts, 1) == 1, "取出一条");
    CHECK(drafts[0].event.runtimeInfo.roleID == 0, "未归属时角色快照为 0");
    CHECK(drafts[0].event.runtimeInfo.roleLabel.empty(), "未归属时角色标签为空");
    CHECK(drafts[0].event.runtimeInfo.contextID == 0, "未登记时上下文快照为 0");
}

// ---- 角色归属的父进程回退 ----

void run_role_inherited_from_parent()
{
    // 子进程尚未落定归属：按父进程的归属填快照
    {
        Env env;
        env.role_lookup.role_of_pid[50] = 9;
        env.sys_ch.writer().push(make_credential(9100, 910, 50, 500));

        RuntimeDraft drafts[1]{};
        CHECK(take_round(env.pipe, env.sys_ch.reader(), drafts, 1) == 1,
              "取出一条");
        CHECK(drafts[0].event.runtimeInfo.roleID == 9, "未落定时取父进程角色");
        CHECK(drafts[0].event.runtimeInfo.roleLabel == "role-9",
              "角色标签应取自同一归属链");
    }

    // 子进程已归属：自身优先，不再看父
    {
        Env env;
        env.role_lookup.role_of_pid[50]   = 9;
        env.role_lookup.role_of_pid[9100] = 3;
        env.sys_ch.writer().push(make_credential(9100, 910, 50, 500));

        RuntimeDraft drafts[1]{};
        CHECK(take_round(env.pipe, env.sys_ch.reader(), drafts, 1) == 1,
              "取出一条(2)");
        CHECK(drafts[0].event.runtimeInfo.roleID == 3, "已落定时取自身角色");
    }

    // 父进程未知：保持未落定
    {
        Env env;
        env.sys_ch.writer().push(make_credential(9200, 920, 0, 0));

        RuntimeDraft drafts[1]{};
        CHECK(take_round(env.pipe, env.sys_ch.reader(), drafts, 1) == 1,
              "取出一条(3)");
        CHECK(drafts[0].event.runtimeInfo.roleID == 0, "父进程未知时不回退");
    }

    // 父就是自身：不回退，避免自指
    {
        Env env;
        env.sys_ch.writer().push(make_credential(9300, 930, 9300, 930));

        RuntimeDraft drafts[1]{};
        CHECK(take_round(env.pipe, env.sys_ch.reader(), drafts, 1) == 1,
              "取出一条(4)");
        CHECK(drafts[0].event.runtimeInfo.roleID == 0, "父即自身时不回退");
    }
}

// ---- 内核线程 ----

hng::kthread_semantic_data make_kthread_birth(uint32_t pid, uint64_t pstart,
                                              uint32_t creator_pid,
                                              uint64_t creator_start,
                                              const char* comm)
{
    hng::kthread_semantic_data ev;
    ev.head.pid             = pid;
    ev.head.pid_start_time  = pstart;
    ev.head.ppid            = creator_pid;
    ev.head.ppid_start_time = creator_start;
    ev.head.comm            = comm;
    ev.head.type            = hng::EventType::KTHREAD_EVENT;
    ev.head.subtype         = hng::Subtype::BIRTH;
    ev.head.task_kind       = hng::TaskKind::KTHREAD;
    ev.head.tid             = pid;
    ev.head.corr.kind       = hng::CorrKind::KTASK;
    ev.head.corr.matchType  = hng::CorrMatchType::ORPHAN;
    ev.head.corr.initiator  = mk(creator_pid, creator_start);
    ev.data.emplace<hng::kthread_birth_semantic_data>();
    return ev;
}

hng::kthread_semantic_data make_kthread_exit(uint32_t pid, uint64_t pstart,
                                             int32_t exit_code)
{
    hng::kthread_semantic_data ev;
    ev.head.pid            = pid;
    ev.head.pid_start_time = pstart;
    ev.head.type           = hng::EventType::KTHREAD_EVENT;
    ev.head.subtype        = hng::Subtype::EXIT;
    ev.head.task_kind      = hng::TaskKind::KTHREAD;
    ev.head.tid            = pid;
    auto& payload          = ev.data.emplace<hng::kthread_exit_semantic_data>();
    payload.set_exit_code(exit_code);
    payload.set_lifetime_ns(1000);
    return ev;
}

hng::kthread_semantic_data make_kthread_rename(uint32_t pid, uint64_t pstart,
                                               const char* old_comm,
                                               const char* new_comm)
{
    hng::kthread_semantic_data ev;
    ev.head.pid            = pid;
    ev.head.pid_start_time = pstart;
    ev.head.comm           = new_comm;
    ev.head.type           = hng::EventType::KTHREAD_EVENT;
    ev.head.subtype        = hng::Subtype::RENAME;
    ev.head.task_kind      = hng::TaskKind::KTHREAD;
    ev.head.tid            = pid;
    auto& payload          = ev.data.emplace<hng::kthread_rename_semantic_data>();
    payload.set_old_comm(old_comm);
    return ev;
}

/// @brief 内核线程测试的装配：注册表替身 + 真实事件通道
struct KthreadEnv {
    FakeContextService ctx_svc;
    FakeProcessJoin process_join;
    FakeProcessUpdate process_update;
    FakeProcessLookup process_lookup;
    FakeRoleJoin role_join;
    FakeRoleLookup role_lookup;
    FakeKernelTaskRegistrar registrar;
    FakeKernelTaskLookup lookup;
    hng::EventChannel<hng::kthread_semantic_data> ch{16};

    ContextMaintainer cm;
    RuntimePipeline pipe{
        &cm,        &process_join, &process_update, &process_lookup,
        &role_join, &role_lookup,  &registrar,      &lookup};

    KthreadEnv()
    {
        cm.set_context_service(&ctx_svc, &ctx_svc, &ctx_svc);
        lookup.watch(&registrar);
    }
};

/// @brief 把一个内核线程事件推进装配好的流水线并返回草稿
bool take_kthread(KthreadEnv& env, hng::kthread_semantic_data src,
                  RuntimeDraft& draft)
{
    env.ch.writer().push(std::move(src));
    hng::kthread_semantic_data popped;
    if (!env.ch.reader().try_pop(popped)) {
        return false;
    }
    return env.pipe.take_round(std::move(popped), &draft, 1) == 1;
}

/// @brief 产物载荷是否为内核线程域且变体下标为 expected
bool kthread_payload_index(const hng::RuntimeEvent& event, std::size_t expected)
{
    const auto* kthread = std::get_if<hng::kthread_semantic_data>(&event.data);
    return kthread != nullptr && kthread->data.index() == expected;
}

/// @brief 诞生：按创建者 upsert，主体归属 0/0，发起者归属取创建者快照
void run_kthread_birth()
{
    KthreadEnv env;
    const hng::Process self    = mk(100, 1000);
    const hng::Process creator = mk(42, 4200);
    env.lookup.set_creator(self, creator);
    env.role_lookup.role_of_pid[creator.pid] = 5;
    env.ctx_svc.seed(creator, 9);
    env.process_lookup.set(creator, "/usr/sbin/sshd");

    RuntimeDraft draft{};
    CHECK(take_kthread(
              env, make_kthread_birth(100, 1000, 42, 4200, "kworker/0:0"), draft),
          "诞生事件应取出一条草稿");

    CHECK(env.registrar.births.size() == 1, "诞生应 upsert 一次");
    CHECK(env.registrar.births[0].id == self, "upsert 的身份取事件头");
    CHECK(env.registrar.births[0].comm == "kworker/0:0",
          "upsert 的 comm 取事件头");
    CHECK(env.registrar.births[0].creator == creator,
          "upsert 的创建者取事件头的发起者");
    CHECK(env.registrar.removed.empty() && env.registrar.renamed.empty(),
          "诞生不注销、不改名");
    CHECK(is_default_decision(draft.decision), "内核线程事件不产生派生决策");

    const hng::RuntimeInformation& info = draft.event.runtimeInfo;
    CHECK(info.etype == hng::EventType::KTHREAD_EVENT, "etype 取事件头");
    CHECK(info.subtype == hng::Subtype::BIRTH, "subtype 取事件头");
    CHECK(info.process == self, "主体身份取事件头");
    CHECK(info.roleID == 0 && info.contextID == 0, "内核线程主体归属恒为 0/0");
    CHECK(info.roleLabel.empty() && info.exe.empty(),
          "内核线程主体无角色标签与镜像");
    CHECK(info.corr.id == 0, "C1 不给内核线程分配令牌");
    CHECK(info.corr.kind == hng::CorrKind::KTASK &&
              info.corr.matchType == hng::CorrMatchType::ORPHAN &&
              info.corr.initiator == creator,
          "诞生保留内核关联块");
    CHECK(info.originRoleID == 5 && info.originRoleLabel == "role-5" &&
              info.originContextID == 9,
          "发起者归属取创建者快照");
    CHECK(kthread_payload_index(draft.event, 0), "载荷应保持为诞生变体");
}

/// @brief 退出：先查创建者再注销，回填关联块，不发明令牌
void run_kthread_exit()
{
    KthreadEnv env;
    const hng::Process self    = mk(200, 2000);
    const hng::Process creator = mk(42, 4200);
    env.lookup.set_creator(self, creator);
    env.role_lookup.role_of_pid[creator.pid] = 6;
    env.ctx_svc.seed(creator, 3);

    hng::kthread_semantic_data src = make_kthread_exit(200, 2000, -11);
    // 内核只提交身份、没有链：即便上游误带了令牌也不得透出
    src.head.corr.id               = 0x99;
    RuntimeDraft draft{};
    CHECK(take_kthread(env, std::move(src), draft), "退出事件应取出一条草稿");

    CHECK(env.lookup.creator_of_calls == 1, "退出应查一次创建者");
    CHECK(env.lookup.registrar_writes_at_lookup == 0, "创建者必须在注销之前查");
    CHECK(env.registrar.removed.size() == 1 && env.registrar.removed[0] == self,
          "退出应注销一次");
    CHECK(env.registrar.births.empty(), "退出不 upsert");

    const hng::RuntimeInformation& info = draft.event.runtimeInfo;
    CHECK(info.corr.id == 0, "退出事件不得带令牌");
    CHECK(info.corr.kind == hng::CorrKind::KTASK &&
              info.corr.matchType == hng::CorrMatchType::ORPHAN &&
              info.corr.initiator == creator,
          "退出应按注册表回填发起者");
    CHECK(info.originRoleID == 6 && info.originContextID == 3,
          "发起者归属取回填的创建者快照");
    CHECK(info.roleID == 0 && info.contextID == 0 && info.exe.empty(),
          "退出主体归属恒为 0/0 且无镜像");
    CHECK(info.subtype == hng::Subtype::EXIT, "subtype 取事件头");
    CHECK(kthread_payload_index(draft.event, 1), "载荷应保持为退出变体");
}

/// @brief 改名：先查创建者再改 comm，回填关联块
void run_kthread_rename()
{
    KthreadEnv env;
    const hng::Process self    = mk(300, 3000);
    const hng::Process creator = mk(42, 4200);
    env.lookup.set_creator(self, creator);
    env.role_lookup.role_of_pid[creator.pid] = 8;
    env.ctx_svc.seed(creator, 4);

    RuntimeDraft draft{};
    CHECK(take_kthread(
              env, make_kthread_rename(300, 3000, "kworker/0:0", "kworker/u8:1"),
              draft),
          "改名事件应取出一条草稿");

    CHECK(env.lookup.creator_of_calls == 1, "改名应查一次创建者");
    CHECK(env.lookup.registrar_writes_at_lookup == 0, "创建者必须在改写之前查");
    CHECK(env.registrar.renamed.size() == 1, "改名应更新一次 comm");
    CHECK(env.registrar.renamed[0].id == self &&
              env.registrar.renamed[0].comm == "kworker/u8:1",
          "更新 comm 的身份取事件头、新名取事件头 comm");
    CHECK(env.registrar.removed.empty(), "改名不注销");

    const hng::RuntimeInformation& info = draft.event.runtimeInfo;
    CHECK(info.corr.id == 0, "改名事件不得带令牌");
    CHECK(info.corr.kind == hng::CorrKind::KTASK &&
              info.corr.matchType == hng::CorrMatchType::ORPHAN &&
              info.corr.initiator == creator,
          "改名应按注册表回填发起者");
    CHECK(info.originRoleID == 8 && info.originContextID == 4,
          "发起者归属取回填的创建者快照");
    CHECK(kthread_payload_index(draft.event, 2), "载荷应保持为改名变体");
}

/// @brief 创建者查不到、以及注册表未接线时：照常出草稿，关联块保持原样
void run_kthread_creator_missing()
{
    {
        KthreadEnv env;
        RuntimeDraft draft{};
        CHECK(take_kthread(env, make_kthread_exit(400, 4000, 0), draft),
              "创建者未知也应出草稿");
        CHECK(env.registrar.removed.size() == 1, "创建者未知也要注销");
        const hng::RuntimeInformation& info = draft.event.runtimeInfo;
        CHECK(info.corr.id == 0 && info.corr.kind == hng::CorrKind::NONE &&
                  info.corr.initiator == mk(0, 0),
              "创建者未知时关联块保持全零");
        CHECK(info.originRoleID == 0 && info.originContextID == 0,
              "创建者未知时发起者归属为空");
    }
    {
        // 读写入口都未接线：不崩、草稿照出
        ContextMaintainer cm;
        FakeContextService ctx_svc;
        FakeProcessJoin process_join;
        FakeProcessUpdate process_update;
        FakeProcessLookup process_lookup;
        FakeRoleJoin role_join;
        FakeRoleLookup role_lookup;
        cm.set_context_service(&ctx_svc, &ctx_svc, &ctx_svc);
        RuntimePipeline pipe(&cm, &process_join, &process_update, &process_lookup,
                             &role_join, &role_lookup, nullptr, nullptr);

        hng::kthread_semantic_data src =
            make_kthread_rename(500, 5000, "old", "new");
        RuntimeDraft draft{};
        CHECK(pipe.take_round(std::move(src), &draft, 1) == 1,
              "未接线时也应出草稿");
        CHECK(draft.event.runtimeInfo.process == mk(500, 5000),
              "未接线时仍应填齐身份");
        CHECK(draft.event.runtimeInfo.corr.kind == hng::CorrKind::NONE,
              "未接线时关联块保持原样");
    }
    {
        // 槽位为 0 时不产出草稿
        KthreadEnv env;
        RuntimeDraft draft{};
        hng::kthread_semantic_data src = make_kthread_exit(600, 6000, 0);
        CHECK(env.pipe.take_round(std::move(src), &draft, 0) == 0,
              "槽位为 0 时不产出草稿");
        CHECK(env.registrar.removed.empty(), "槽位为 0 时无副作用");
    }
}

hng::io_uring_semantic_data make_io_uring(uint32_t pid, uint64_t pstart,
                                          uint32_t tid, uint32_t initiator_pid,
                                          uint64_t initiator_start)
{
    hng::io_uring_semantic_data ev;
    ev.head.pid            = pid;
    ev.head.pid_start_time = pstart;
    ev.head.tid            = tid;
    ev.head.type           = hng::EventType::IO_URING_EVENT;
    ev.head.subtype        = hng::Subtype::ASYNC_START;
    ev.head.task_kind      = hng::TaskKind::IO_WORKER;
    ev.head.corr.id        = 0x5678;
    ev.head.corr.kind      = hng::CorrKind::IO_URING_REQ;
    ev.head.corr.matchType = hng::CorrMatchType::PTR;
    ev.head.corr.initiator = mk(initiator_pid, initiator_start);
    auto& payload = ev.data.emplace<hng::io_uring_async_start_semantic_data>();
    payload.set_user_data(0x5678);
    return ev;
}

/// @brief io_uring 无写副作用，主体与发起者归属分别成快照
void run_io_uring_attribution()
{
    Env env;
    env.role_lookup.role_of_pid[1234] = 7;
    env.ctx_svc.seed(mk(1234, 123400), 55);

    RuntimeDraft draft{};
    hng::io_uring_semantic_data src =
        make_io_uring(1234, 123400, 3312, 1234, 123400);
    CHECK(env.pipe.take_round(std::move(src), &draft, 1) == 1,
          "io_uring 事件应产出草稿");
    CHECK(env.process_join.registered.empty() &&
              env.process_join.unregistered.empty(),
          "io_uring 不写进程树");
    CHECK(env.role_join.bound.empty(), "io_uring 不写角色继承");
    CHECK(env.ctx_svc.register_calls == 0, "io_uring 不写 context");

    const hng::RuntimeInformation& info = draft.event.runtimeInfo;
    CHECK(info.etype == hng::EventType::IO_URING_EVENT, "etype 应取事件头");
    CHECK(info.subtype == hng::Subtype::ASYNC_START, "subtype 应取事件头");
    CHECK(info.tid == 3312 && info.taskKind == hng::TaskKind::IO_WORKER,
          "执行线程与 iowq 类别应透传");
    CHECK(info.corr.id == 0x5678 &&
              info.corr.kind == hng::CorrKind::IO_URING_REQ &&
              info.corr.matchType == hng::CorrMatchType::PTR,
          "关联块应原样透传");
    CHECK(info.roleID == 7 && info.contextID == 55,
          "io-wq 主体执行者按 tgid 取 ring 属主归属");
    CHECK(info.originRoleID == 7 && info.originContextID == 55,
          "发起者归属取 corr.initiator 快照");
}

/// @brief workqueue 无写副作用，主体归属与发起者归属分别成快照
void run_workqueue_attribution()
{
    Env env;
    env.role_lookup.role_of_pid[1234] = 7;
    env.ctx_svc.seed(mk(1234, 123400), 55);

    RuntimeDraft draft{};
    hng::workqueue_semantic_data src = make_workqueue(3311, 331100, 1234, 123400);
    CHECK(env.pipe.take_round(std::move(src), &draft, 1) == 1,
          "workqueue 事件应产出草稿");
    CHECK(env.process_join.registered.empty() &&
              env.process_join.unregistered.empty(),
          "workqueue 不写进程树");
    CHECK(env.role_join.bound.empty(), "workqueue 不写角色继承");
    CHECK(env.ctx_svc.register_calls == 0, "workqueue 不写 context");

    const hng::RuntimeInformation& info = draft.event.runtimeInfo;
    CHECK(info.etype == hng::EventType::WORKQUEUE_EVENT, "etype 应取事件头");
    CHECK(info.subtype == hng::Subtype::EXEC_START, "subtype 应取事件头");
    CHECK(info.corr.id == 0x1234 && info.corr.kind == hng::CorrKind::WORK_ITEM &&
              info.corr.matchType == hng::CorrMatchType::PTR,
          "关联块应原样透传");
    CHECK(info.roleID == 0 && info.contextID == 0, "kworker 主体归属为 0");
    CHECK(info.originRoleID == 7 && info.originContextID == 55,
          "发起者归属取 corr.initiator 快照");
}

/// @brief 网络线无写副作用，主体归属与发起者归属分别成快照
void run_net_attribution()
{
    Env env;
    env.role_lookup.role_of_pid[1234] = 7;
    env.ctx_svc.seed(mk(1234, 123400), 55);

    RuntimeDraft draft{};
    hng::net_semantic_data src = make_net(3311, 331100, 1234, 123400);
    CHECK(env.pipe.take_round(std::move(src), &draft, 1) == 1,
          "net 事件应产出草稿");
    CHECK(env.process_join.registered.empty() &&
              env.process_join.unregistered.empty(),
          "net 不写进程树");
    CHECK(env.role_join.bound.empty(), "net 不写角色继承");
    CHECK(env.ctx_svc.register_calls == 0, "net 不写 context");

    const hng::RuntimeInformation& info = draft.event.runtimeInfo;
    CHECK(info.etype == hng::EventType::NET_EVENT, "etype 应取事件头");
    CHECK(info.subtype == hng::Subtype::SEND, "subtype 应取事件头");
    CHECK(info.corr.id == 0x4321 && info.corr.kind == hng::CorrKind::SOCKET &&
              info.corr.matchType == hng::CorrMatchType::OBJECT,
          "关联块应原样透传");
    CHECK(info.roleID == 0 && info.contextID == 0, "kworker 主体归属为 0");
    CHECK(info.originRoleID == 7 && info.originContextID == 55,
          "发起者归属取 corr.initiator 快照");
    CHECK(std::holds_alternative<hng::net_semantic_data>(draft.event.data),
          "net 草稿应保持网络载荷变体");
}

/// @brief UMH_REQUEST 无写副作用；主体与发起者都是发起请求的任务
void run_umh_request_attribution()
{
    Env env;
    env.role_lookup.role_of_pid[1234] = 7;
    env.ctx_svc.seed(mk(1234, 123400), 55);

    RuntimeDraft draft{};
    hng::umh_semantic_data src =
        make_umh(1234, 123400, 2, 200, 1234, 123400, hng::Subtype::REQUEST);
    CHECK(env.pipe.take_round(std::move(src), &draft, 1) == 1,
          "UMH_REQUEST 应产出草稿");
    CHECK(env.process_join.registered.empty() &&
              env.process_join.unregistered.empty(),
          "UMH_REQUEST 不写进程树");
    CHECK(env.role_join.bound.empty(), "UMH_REQUEST 不写角色继承");
    CHECK(env.ctx_svc.register_calls == 0, "UMH_REQUEST 不写 context");

    const hng::RuntimeInformation& info = draft.event.runtimeInfo;
    CHECK(info.etype == hng::EventType::UMH_EVENT, "etype 应取事件头");
    CHECK(info.subtype == hng::Subtype::REQUEST, "subtype 应取事件头");
    CHECK(info.corr.id == 0x5a5a5a5aULL && info.corr.kind == hng::CorrKind::UMH &&
              info.corr.matchType == hng::CorrMatchType::GENERATION,
          "关联块应原样透传");
    CHECK(info.roleID == 7 && info.contextID == 55,
          "请求主体是发起者，按发起者身份取归属");
    CHECK(info.originRoleID == 7 && info.originContextID == 55,
          "发起者归属取 corr.initiator 快照");
    CHECK(std::holds_alternative<hng::umh_semantic_data>(draft.event.data),
          "umh 草稿应保持 umh 载荷变体");
}

/// @brief UMH_EXEC 的写副作用：只按 ppid=0 登记新用户进程，不继承角色/context
void run_umh_exec_register()
{
    Env env;
    env.role_lookup.role_of_pid[4411] = 9;
    env.ctx_svc.seed(mk(4411, 441100), 77);
    env.role_lookup.role_of_pid[1234] = 7;
    env.ctx_svc.seed(mk(1234, 123400), 55);

    RuntimeDraft draft{};
    hng::umh_semantic_data src =
        make_umh(4411, 441100, 2, 200, 1234, 123400, hng::Subtype::LAND);
    src.head.task_kind = hng::TaskKind::USER;
    src.head.comm      = "modprobe";
    CHECK(env.pipe.take_round(std::move(src), &draft, 1) == 1,
          "UMH_EXEC 应产出草稿");

    CHECK(env.process_join.registered.size() == 1,
          "UMH_EXEC 应登记一次新用户进程");
    if (env.process_join.registered.size() == 1) {
        const hng::event_head& registered = env.process_join.registered[0];
        CHECK(registered.pid == 4411, "登记主体应是辅助程序子进程");
        CHECK(registered.pid_start_time == 441100, "登记应保留启动时间");
        CHECK(registered.ppid == 0 && registered.ppid_start_time == 0,
              "UMH_EXEC 必须挂虚拟根（ppid=0）");
    }
    CHECK(env.process_join.unregistered.empty(), "UMH_EXEC 不注销");
    CHECK(env.role_join.bound.empty(), "UMH_EXEC 不 bind 角色");
    CHECK(env.ctx_svc.register_calls == 0, "UMH_EXEC 不派生 context");

    const hng::RuntimeInformation& info = draft.event.runtimeInfo;
    CHECK(info.etype == hng::EventType::UMH_EVENT, "etype 应取事件头");
    CHECK(info.subtype == hng::Subtype::LAND, "subtype 应取事件头");
    CHECK(info.process == mk(4411, 441100), "主体是新用户进程");
    CHECK(info.parent == mk(2, 200), "语义头仍保留真实 ppid 供输出");
    CHECK(info.roleID == 9 && info.contextID == 77, "新进程按自身身份取归属");
    CHECK(info.originRoleID == 7 && info.originContextID == 55,
          "发起者归属取 corr.initiator 快照");
}

}  // namespace

int main()
{
    run_empty();
    run_birth("fork");
    run_birth("clone");
    run_birth("vfork");
    run_exit();
    run_process_events();
    run_process_events_advance_existing_window();
    run_exec_derive();
    run_exec_keep_keeps_snapshot();
    run_exec_promotion();
    run_exec_kthread_not_promoted();
    run_exec_promotion_miss();
    run_exe_from_lookup();
    run_exe_from_parent();
    run_exe_exec_without_image();
    run_plain_event();
    run_round_discipline();
    run_origin_snapshot();
    run_origin_unknown();
    run_role_miss();
    run_role_inherited_from_parent();
    run_kthread_birth();
    run_kthread_exit();
    run_kthread_rename();
    run_kthread_creator_missing();
    run_io_uring_attribution();
    run_workqueue_attribution();
    run_net_attribution();
    run_umh_request_attribution();
    run_umh_exec_register();

    if (g_fail) {
        std::fprintf(stderr, "TOTAL FAILURES: %d\n", g_fail);
        return 1;
    }
    std::printf("ALL PASS\n");
    return 0;
}
