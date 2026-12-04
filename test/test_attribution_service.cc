/**
 * @file test_attribution_service.cc
 * @brief AttributionService 归属快照的单测
 * @details
 * 控制平面查询接口走替身，ContextMaintainer 接在替身 ContextService 上，
 * 无 IO / 无特权。覆盖：
 *  - 主体角色直接命中，角色标签取同一条归属链；
 *  - 自身未落定时角色回退父进程；
 *  - 自身镜像未落库时回退父进程镜像；
 *  - exe_hint 优先于已落库镜像；
 *  - 三个查询服务都为空时字段全 0/空。
 * @author red-shinku
 * @date 2026.10.11
 */

#include "agent/runtime_engine/include/attribution_service.hpp"

#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "agent/context_maintainer/include/context_maintainer.hpp"
#include "agent/control_plane/include/context_service.hpp"
#include "agent/control_plane/include/process_service.hpp"
#include "agent/control_plane/include/role_service.hpp"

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

/// 按 (pid, pid_start_time) 提供进程镜像与反查的替身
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

/// 按进程身份提供固定角色归属的替身
class FakeRoleLookup final : public RoleLookupService {
   public:
    std::unordered_map<hng::Process, uint32_t> role_of_process;

    std::optional<uint32_t> lookup(hng::Process p) const override
    {
        const auto it = role_of_process.find(p);
        if (it == role_of_process.end()) {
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

/// ContextMaintainer 的最小 ContextService 替身：只按进程身份登记 contextID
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

    std::unordered_map<Key, uint32_t, KeyHash> context_of_process;

    void seed(hng::Process p, uint32_t id) { context_of_process[Key{p}] = id; }

    std::optional<uint32_t> lookup(hng::Process p) const override
    {
        const auto it = context_of_process.find(Key{p});
        if (it == context_of_process.end()) {
            return std::nullopt;
        }
        return it->second;
    }
    std::optional<uint32_t> lookup_extra(hng::Process) const override
    {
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
    void register_context(hng::Process, ContextDeriveDecision,
                          ContextParentRef) override
    {
    }
    void register_extra_context(hng::Process, uint32_t,
                                hng::contextattr) override
    {
    }
    void unregister_context(hng::Process) override {}
    void bind_to_ctxroot(hng::Process, ContextParentRef) override {}
    void set_attr(hng::Process, uint32_t, hng::contextattr) override {}
};

/// 替身查询服务 + 真实 ContextMaintainer + 被测归属服务
struct Env {
    FakeProcessLookup process_lookup;
    FakeRoleLookup role_lookup;
    FakeContextService ctx_service;
    ContextMaintainer cm;
    AttributionService svc{&process_lookup, &role_lookup, &cm};

    Env() { cm.set_context_service(&ctx_service, &ctx_service, &ctx_service); }
};

void run_subject_direct_hit()
{
    Env env;
    const hng::Process self   = mk(100, 1000);
    const hng::Process parent = mk(50, 500);
    env.role_lookup.role_of_process[self]   = 7;
    env.role_lookup.role_of_process[parent] = 3;
    env.process_lookup.set(self, "/usr/bin/self");
    env.ctx_service.seed(self, 33);

    const AttributionSnapshot snapshot = env.svc.of(self, parent, "");
    CHECK(snapshot.roleID == 7, "主体角色应直接命中");
    CHECK(snapshot.roleLabel == "role-7", "角色标签应取同一条归属链");
    CHECK(snapshot.contextID == 33, "context 应直接命中");
    CHECK(snapshot.exe == "/usr/bin/self", "镜像应取自身已落库值");
}

void run_role_from_parent()
{
    Env env;
    const hng::Process self   = mk(101, 1001);
    const hng::Process parent = mk(51, 501);
    env.role_lookup.role_of_process[parent] = 9;

    const AttributionSnapshot snapshot = env.svc.of(self, parent, "");
    CHECK(snapshot.roleID == 9, "自身未落定时应回退父进程角色");
    CHECK(snapshot.roleLabel == "role-9", "父回退的标签应同步取回");
}

void run_exe_from_parent()
{
    Env env;
    const hng::Process self   = mk(102, 1002);
    const hng::Process parent = mk(52, 502);
    env.process_lookup.set(parent, "/bin/parent");

    const AttributionSnapshot snapshot = env.svc.of(self, parent, "");
    CHECK(snapshot.exe == "/bin/parent", "自身未落库时应回退父进程镜像");
}

void run_exe_hint_first()
{
    Env env;
    const hng::Process self   = mk(103, 1003);
    const hng::Process parent = mk(53, 503);
    env.process_lookup.set(self, "/stale/image");
    env.process_lookup.set(parent, "/bin/parent");

    const AttributionSnapshot snapshot = env.svc.of(self, parent, "/fresh/image");
    CHECK(snapshot.exe == "/fresh/image", "exe_hint 应优先于已落库镜像");
}

void run_null_services()
{
    const hng::Process self   = mk(104, 1004);
    const hng::Process parent = mk(54, 504);
    AttributionService bare(nullptr, nullptr, nullptr);

    const AttributionSnapshot snapshot = bare.of(self, parent, "");
    CHECK(snapshot.roleID == 0, "服务为空时角色为 0");
    CHECK(snapshot.roleLabel.empty(), "服务为空时角色标签为空");
    CHECK(snapshot.contextID == 0, "服务为空时 context 为 0");
    CHECK(snapshot.exe.empty(), "服务为空时镜像为空");
}

}  // namespace

int main()
{
    run_subject_direct_hit();
    run_role_from_parent();
    run_exe_from_parent();
    run_exe_hint_first();
    run_null_services();

    if (g_fail) {
        std::fprintf(stderr, "TOTAL FAILURES: %d\n", g_fail);
        return 1;
    }
    std::printf("ALL PASS\n");
    return 0;
}
