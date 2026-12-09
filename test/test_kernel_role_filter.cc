/**
 * @file test_kernel_role_filter.cc
 * @brief 包含真实过滤头，验证进程身份忽略名单及默认采集语义。
 * @note 使用 helpers/CO-RE 替身执行主机测试，不验证 eBPF verifier 或真实加载。
 */
#include <linux/types.h>
#include <linux/bpf.h>
#include <cstdio>
#include <stdexcept>

struct kuid_t {
    __u32 val;
};

struct cred {
    kuid_t uid;
    kuid_t euid;
};

struct mnt_namespace {
    struct {
        unsigned int inum;
    } ns;
};

struct nsproxy {
    mnt_namespace* mnt_ns;
};

struct task_struct {
    __u32 tgid;
    __u64 start_boottime;
    task_struct* group_leader;
    task_struct* real_parent;
    struct cred* cred;
    char comm[16];
    struct nsproxy* nsproxy;
    __u32 pid;
    __u32 flags;
};
static void* bpf_get_current_task();
static __u64 bpf_ktime_get_ns();
static void* bpf_map_lookup_elem(const void*, const void*);
#define __bpf__ 1
#include "kernel/include/role_filter.bpf.h"

namespace {
task_struct leader{100, 1230000000, nullptr, nullptr, nullptr, {}, nullptr, 0, 0};
task_struct thread{100, 4560000000, &leader, &leader, nullptr, {}, nullptr, 0,
                   0};
task_struct* current = &thread;
hng_role_filter_key saved{100, 0, 123};
__u32 value = 1;
bool found  = false;
int checks  = 0;
void require(bool c)
{
    ++checks;
    if (!c) throw std::runtime_error("内核过滤语义检查失败");
}
}  // namespace

static void* bpf_get_current_task() { return current; }
static __u64 bpf_ktime_get_ns() { return 0; }
static void* bpf_map_lookup_elem(const void*, const void* input)
{
    auto key = static_cast<const hng_role_filter_key*>(input);
    require(key->reserved == 0);
    if (found && key->tgid == saved.tgid && key->start_time == saved.start_time)
        return &value;
    return nullptr;
}

int main()
{
    try {
        require(hng_should_collect());
        /** @note 使用 leader 的时间而非 thread 时间。 */
        found = true;
        require(!hng_should_collect());
        value = 0;
        require(!hng_should_collect());
        value = 2;
        require(!hng_should_collect());
        value = 1;
        ++saved.start_time;
        require(hng_should_collect());
        --saved.start_time;
        ++saved.tgid;
        require(hng_should_collect());
        current = nullptr;
        require(hng_should_collect());
        current             = &thread;
        thread.group_leader = nullptr;
        require(hng_should_collect());
        std::printf("PASS: kernel role filter, %d checks (helper mocks)\n",
                    checks);
        return 0;
    }
    catch (const std::exception& e) {
        std::fprintf(stderr, "FAIL: %s\n", e.what());
        return 1;
    }
}
