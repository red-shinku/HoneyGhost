/**
 * @file probe_plan.cc
 * @brief 根据挂点可用性和事件关联依赖决定哪些探针或采集线需要停用。
 */

#include "agent/bpf_loader/src/compat/probe_plan.hpp"

#include <initializer_list>

namespace hng::detail {
namespace {

constexpr char kBirth[]       = "kprobe/wake_up_new_task";
constexpr char kExit[]        = "tracepoint/sched/sched_process_exit";
constexpr char kEnterPrefix[] = "tracepoint/syscalls/sys_enter_";
constexpr char kExitPrefix[]  = "tracepoint/syscalls/sys_exit_";

class Planner {
   public:
    explicit Planner(const KernelCapabilities& caps) : caps_(caps) {}

    ProbePlan build(std::string_view line, bool select_alternatives)
    {
        for (const auto& [section, present] : caps_.sections) {
            if (!present) {
                const auto reason = caps_.reasons.find(section);
                plan_.disabled.emplace(section, reason == caps_.reasons.end()
                                                    ? "attachment point absent"
                                                    : reason->second);
            }
        }

        if (line == "syscall") {
            syscall();
        }
        else if (line == "kthread") {
            require_line({kBirth, kExit});
            group({"kprobe/kthread_create_on_node", "kprobe/kernel_thread"});
        }
        else if (line == "io_uring") {
            io_uring(select_alternatives);
        }
        else if (line == "workqueue") {
            plan_.workqueue_no_stack_reason = caps_.workqueue_no_stack_reason;
            plan_.workqueue_name_available  = caps_.workqueue_name_available;
            require_line({"tracepoint/workqueue/workqueue_queue_work",
                          "tracepoint/workqueue/workqueue_execute_start",
                          "tracepoint/workqueue/workqueue_execute_end"});
            group({"kprobe/queue_delayed_work_on", "kprobe/mod_delayed_work_on",
                   "kprobe/delayed_work_timer_fn"});
        }
        else if (line == "net") {
            // 控制面两个 sys_enter 直接上报，不使用 syscall 对象的暂存表。
            group({"kprobe/sock_create_kern", "kretprobe/sock_create_kern"});
        }
        else if (line == "umh") {
            constexpr char async[]  = "kprobe/call_usermodehelper_exec_async";
            constexpr char legacy[] = "kprobe/____call_usermodehelper";
            // 旧入口仅有同名符号，尚不能证明参数与子任务语义等价。
            disable(legacy, "legacy child hook semantics not verified");
            require_line({"kprobe/call_usermodehelper_exec",
                          "tracepoint/sched/sched_process_exec", async});
        }
        else {
            plan_.error = "unknown probe line: " + std::string(line);
        }
        plan_.has_programs = plan_.disabled.size() < caps_.sections.size();
        return plan_;
    }

   private:
    using Sections = std::initializer_list<std::string>;

    bool available(const std::string& section) const
    {
        const auto it = caps_.sections.find(section);
        return it != caps_.sections.end() && it->second;
    }

    std::string explain(const std::string& section) const
    {
        const auto reason = caps_.reasons.find(section);
        return reason == caps_.reasons.end() ? section
                                             : section + ": " + reason->second;
    }

    void disable(const std::string& section, const std::string& reason)
    {
        if (available(section)) {
            plan_.disabled.emplace(section, reason);
        }
    }

    /// @brief 该线的必须要启用的程序
    /// 任一不可用就禁用整条线
    void require_line(Sections required)
    {
        for (const auto& dependency : required) {
            if (!available(dependency)) {
                const auto reason = "line requires " + explain(dependency);
                for (const auto& item : caps_.sections) {
                    disable(item.first, reason);
                }
                return;
            }
        }
    }

    /// @brief 为程序分组，组内程序的可用性不影响其他程序
    /// 附属程序依赖主组，缺附属程序不影响主组。
    /// @param required 主组
    /// @param dependents 附属组
    void group(Sections required, Sections dependents = {})
    {
        for (const auto& dependency : required) {
            if (!available(dependency)) {
                const auto reason = "group requires " + explain(dependency);
                for (const auto& section : required) {
                    disable(section, reason);
                }
                for (const auto& section : dependents) {
                    disable(section, reason);
                }
                return;
            }
        }
    }

    void io_uring(bool select_alternatives)
    {
        constexpr char req[] = "tracepoint/io_uring/io_uring_submit_req";
        constexpr char sqe[] = "tracepoint/io_uring/io_uring_submit_sqe";
        require_line({"tracepoint/io_uring/io_uring_create"});
        const bool use_req = available(req);
        group({use_req ? req : sqe, "tracepoint/io_uring/io_uring_complete",
               "tracepoint/io_uring/io_uring_req_failed"},
              {"tracepoint/io_uring/io_uring_queue_async_work",
               use_req ? sqe : req});
        if (select_alternatives && use_req)
            disable(sqe, "using io_uring_submit_req");
    }

    void syscall()
    {
        for (const auto* section :
             {kBirth, kExit, "tracepoint/syscalls/sys_enter_execve",
              "tracepoint/syscalls/sys_exit_execve",
              "tracepoint/syscalls/sys_enter_execveat",
              "tracepoint/syscalls/sys_exit_execveat"}) {
            if (!available(section)) {
                plan_.error = "missing core probe: " + explain(section);
                return;
            }
        }
        group({"tracepoint/module/module_load", "tracepoint/module/module_free"});
        for (const auto& [section, present] : caps_.sections) {
            if (!present) {
                continue;
            }
            std::string peer;
            if (section.rfind(kEnterPrefix, 0) == 0) {
                peer = kExitPrefix + section.substr(sizeof(kEnterPrefix) - 1);
            }
            else if (section.rfind(kExitPrefix, 0) == 0) {
                peer = kEnterPrefix + section.substr(sizeof(kExitPrefix) - 1);
            }
            if (!peer.empty() && !available(peer)) {
                disable(section, "syscall pair requires " + explain(peer));
            }
        }
    }

    const KernelCapabilities& caps_;
    ProbePlan plan_;
};

}  // namespace

ProbePlan make_probe_plan(std::string_view line,
                          const KernelCapabilities& capabilities,
                          bool select_alternatives)
{
    return Planner(capabilities).build(line, select_alternatives);
}

}  // namespace hng::detail
