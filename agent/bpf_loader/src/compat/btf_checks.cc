/**
 * @file btf_checks.cc
 * @brief 核对探针依赖的内核原型、必要字段及任务存储枚举。
 */
#include "agent/bpf_loader/src/compat/btf_checks.hpp"

#include <bpf/btf.h>
#include <bpf/libbpf.h>

#include <cerrno>
#include <memory>
#include <stdexcept>
#include <system_error>

namespace hng::detail {
namespace {

class Target {
   public:
    explicit Target(const btf* b) : b_(b) {}

    const btf_type* find(const char* name, unsigned kind) const
    {
        const int id = btf__find_by_name_kind(b_, name, kind);
        if (id == -ENOENT) return nullptr;
        if (id < 0) throw std::system_error(-id, std::generic_category(), name);
        return type(id);
    }

    std::string_view name(unsigned offset) const
    {
        const char* text = btf__name_by_offset(b_, offset);
        if (!text) throw std::runtime_error("Invalid BTF name offset");
        return text;
    }

    const btf_type* type(unsigned id, bool* is_const = nullptr) const
    {
        for (unsigned depth = 0; depth < 32; ++depth) {
            const auto* t = btf__type_by_id(b_, id);
            if (!t) throw std::runtime_error("Invalid BTF type reference");
            if (!btf_is_mod(t) && !btf_is_typedef(t) && !btf_is_type_tag(t))
                return t;
            if (is_const && btf_is_const(t)) *is_const = true;
            id = t->type;
        }
        throw std::runtime_error("Excessive BTF modifier nesting");
    }

    const btf_type* field(const btf_type* owner, std::string_view key,
                          bool* present = nullptr, unsigned depth = 0) const
    {
        if (!owner || !btf_is_composite(owner)) return nullptr;
        if (depth >= 32) throw std::runtime_error("Excessive BTF member nesting");
        for (unsigned i = 0; i < btf_vlen(owner); ++i) {
            const auto& m    = btf_members(owner)[i];
            const auto label = name(m.name_off);
            if (!label.empty() && label != key) continue;
            if (present && !label.empty()) *present = true;
            if (btf_member_bitfield_size(owner, i) ||
                btf_member_bit_offset(owner, i) % 8)
                continue;
            const auto* t = type(m.type);
            if (!label.empty()) return t;
            if (const auto* nested = field(t, key, present, depth + 1))
                return nested;
        }
        return nullptr;
    }

    bool pointer(const btf_type* t) const
    {
        return t && btf_is_ptr(t) && btf__pointer_size(b_) == sizeof(void*);
    }

    bool void_pointer(const btf_type* t) const
    {
        return pointer(t) && btf_is_void(type(t->type));
    }

    bool comm(const btf_type* t) const
    {
        if (!t || !btf_is_array(t) || btf_array(t)->nelems != 16) return false;
        const auto* ch = type(btf_array(t)->type);
        return btf_is_int(ch) && ch->size == 1 && btf_int_bits(ch) == 8 &&
               !btf_int_offset(ch) && !(btf_int_encoding(ch) & BTF_INT_BOOL) &&
               name(ch->name_off) == "char";
    }

    bool kernel_thread() const
    {
        const auto* fn = find("kernel_thread", BTF_KIND_FUNC);
        if (!fn) return false;
        const auto* proto = type(fn->type);
        if (!btf_is_func_proto(proto) || btf_vlen(proto) < 3) return false;
        const auto* args = btf_params(proto);
        const auto* ptr  = type(args[2].type);
        if (!void_pointer(type(args[1].type)) || !pointer(ptr) ||
            name(args[2].name_off) != "name")
            return false;
        bool is_const  = false;
        const auto* ch = type(ptr->type, &is_const);
        return is_const && btf_is_int(ch) && ch->size == 1 &&
               btf_int_bits(ch) == 8 && name(ch->name_off) == "char";
    }

    bool workqueue_name_layout() const
    {
        const auto* wq     = find("workqueue_struct", BTF_KIND_STRUCT);
        const auto* member = field(wq, "name");
        if (!member || !btf_is_array(member)) return false;
        const auto count = btf_array(member)->nelems;
        if (count != 24 && count != 32) return false;
        const auto* ch = type(btf_array(member)->type);
        return btf_is_int(ch) && ch->size == 1 && btf_int_bits(ch) == 8 &&
               !btf_int_offset(ch) && !(btf_int_encoding(ch) & BTF_INT_BOOL) &&
               name(ch->name_off) == "char";
    }

    bool legacy_workqueue_pointer(const btf_type* member) const
    {
        if (!pointer(member)) return false;
        const auto* pointee = type(member->type);
        return btf_is_void(pointee) ||
               (btf_is_struct(pointee) &&
                name(pointee->name_off) == "workqueue_struct");
    }

    bool lacks_task_storage() const
    {
        const auto* t = find("bpf_map_type", BTF_KIND_ENUM);
        if (!t) t = find("bpf_map_type", BTF_KIND_ENUM64);
        if (!t) return false;
        for (unsigned i = 0; i < btf_vlen(t); ++i) {
            const auto offset = btf_is_enum(t) ? btf_enum(t)[i].name_off
                                               : btf_enum64(t)[i].name_off;
            if (name(offset) == "BPF_MAP_TYPE_TASK_STORAGE") return false;
        }
        return true;
    }

   private:
    const btf* b_;
};

bool integer(const btf_type* t, unsigned bytes, bool sign = false)
{
    return t && btf_is_int(t) && t->size == bytes &&
           btf_int_bits(t) == bytes * 8 && !btf_int_offset(t) &&
           btf_int_encoding(t) == (sign ? BTF_INT_SIGNED : 0);
}

const char* io_uring_mismatch(const Target& target, std::string_view section)
{
    constexpr std::string_view prefix = "tracepoint/io_uring/";
    if (section.substr(0, prefix.size()) != prefix) return nullptr;
    const auto name     = section.substr(prefix.size());
    const bool req      = name == "io_uring_submit_req";
    const bool sqe      = name == "io_uring_submit_sqe";
    const bool complete = name == "io_uring_complete";
    const bool failed   = name == "io_uring_req_failed";
    const bool async    = name == "io_uring_queue_async_work";
    if (!req && !sqe && !complete && !failed && !async) return nullptr;

    const auto type   = "trace_event_raw_" + std::string(name);
    const auto* event = target.find(type.c_str(), BTF_KIND_STRUCT);
    const auto field  = [&](std::string_view key) {
        return target.field(event, key);
    };
    if (!target.pointer(field("req"))) {
        if (complete) return "BTF missing or incompatible io_uring_complete.req";
        if (failed) return "BTF missing or incompatible io_uring_req_failed.req";
        return "BTF missing or incompatible io_uring request tracepoint req";
    }
    if (!target.pointer(field("ctx")))
        return "BTF missing or incompatible io_uring request tracepoint ctx";

    if (complete) {
        if (!integer(field("user_data"), 8))
            return "BTF missing or incompatible io_uring_complete.user_data";
        if (!integer(field("res"), 4, true))
            return "BTF missing or incompatible io_uring_complete.res";
        if (!integer(field("cflags"), 4))
            return "BTF missing or incompatible io_uring_complete.cflags";
    }
    else if (!integer(field("opcode"), 1)) {
        return "BTF missing or incompatible io_uring request tracepoint opcode";
    }
    if (failed && !integer(field("error"), 4, true))
        return "BTF missing or incompatible io_uring_req_failed.error";
    if (req || sqe || async) {
        if (!integer(field("user_data"), 8))
            return "BTF missing or incompatible io_uring request tracepoint "
                   "user_data";
        const auto* flags = field("flags");
        if (!integer(flags, 4) && !integer(flags, 8))
            return "BTF missing or incompatible io_uring request tracepoint "
                   "flags";
    }
    if (req || sqe) {
        const auto* sq_thread = field("sq_thread");
        if (!sq_thread || !btf_is_int(sq_thread) || sq_thread->size != 1 ||
            btf_int_bits(sq_thread) != 8 || btf_int_offset(sq_thread) ||
            btf_int_encoding(sq_thread) != BTF_INT_BOOL)
            return "BTF missing or incompatible io_uring submit sq_thread";
    }

    const auto* request = target.find("io_kiocb", BTF_KIND_STRUCT);
    if (!target.pointer(target.field(request, "ctx")))
        return "BTF missing or incompatible io_kiocb.ctx";
    if (!integer(target.field(request, "opcode"), 1))
        return "BTF missing or incompatible io_kiocb.opcode";
    return nullptr;
}

const char* workqueue_mismatch(const Target& target, const ProbePlan& plan,
                               KernelCapabilities& caps)
{
    const auto* event =
        target.find("trace_event_raw_workqueue_queue_work", BTF_KIND_STRUCT);
    if (!target.pointer(target.field(event, "work")))
        return "BTF missing or incompatible workqueue_queue_work.work";
    if (!target.pointer(target.field(event, "function")))
        return "BTF missing or incompatible workqueue_queue_work.function";
    // CPU 字段按 32 位位模式读取。
    const auto cpu_field_compatible = [&](std::string_view key) {
        const auto* field = target.field(event, key);
        return integer(field, 4) || integer(field, 4, true);
    };
    if (!cpu_field_compatible("req_cpu"))
        return "BTF missing or incompatible workqueue_queue_work.req_cpu";
    if (!cpu_field_compatible("cpu"))
        return "BTF missing or incompatible workqueue_queue_work.cpu";

    bool loc_present = false;
    const auto* loc  = target.field(event, "__data_loc_workqueue", &loc_present);
    if (loc_present && !integer(loc, 4)) {
        caps.workqueue_name_available = false;
        return nullptr;
    }

    constexpr char delayed[] = "kprobe/queue_delayed_work_on";
    const auto it            = caps.sections.find(delayed);
    const bool delayed_enabled =
        it != caps.sections.end() && it->second && !plan.disabled.count(delayed);
    if (!loc_present || delayed_enabled) {
        caps.workqueue_name_available =
            target.workqueue_name_layout() &&
            (loc_present ||
             target.legacy_workqueue_pointer(target.field(event, "workqueue")));
    }
    return nullptr;
}

const char* mismatch(const Target& target, std::string_view line,
                     std::string_view section)
{
    if (line == "kthread" && section == "kprobe/kernel_thread") {
        if (!target.kernel_thread())
            return "BTF kernel_thread requires void * and const char *name at "
                   "arguments 2 and 3";
        const auto* info = target.find("kthread_create_info", BTF_KIND_STRUCT);
        const auto* fn   = target.field(info, "threadfn");
        if (!target.pointer(fn) || !btf_is_func_proto(target.type(fn->type)))
            return "BTF missing or incompatible kthread_create_info.threadfn";
        if (!target.void_pointer(target.field(info, "data")))
            return "BTF missing or incompatible kthread_create_info.data";
    }
    if (line == "io_uring") return io_uring_mismatch(target, section);
    if (line == "syscall" && section == "tracepoint/task/task_rename") {
        const auto* event =
            target.find("trace_event_raw_task_rename", BTF_KIND_STRUCT);
        if (!integer(target.field(event, "pid"), 4, true))
            return "BTF missing or incompatible task_rename.pid";
        if (!target.comm(target.field(event, "oldcomm")))
            return "BTF requires task_rename.oldcomm as char[16]";
        if (!target.comm(target.field(event, "newcomm")))
            return "BTF requires task_rename.newcomm as char[16]";
    }
    if (line == "syscall" && section == "tracepoint/cgroup/cgroup_attach_task") {
        const auto* event =
            target.find("trace_event_raw_cgroup_migrate", BTF_KIND_STRUCT);
        if (!integer(target.field(event, "pid"), 4, true))
            return "BTF missing or incompatible cgroup_migrate.pid";
        if (!integer(target.field(event, "__data_loc_dst_path"), 4))
            return "BTF missing or incompatible "
                   "cgroup_migrate.__data_loc_dst_path";
    }
    return nullptr;
}

}  // namespace

void check_target_btf(std::string_view line, KernelCapabilities& caps,
                      const btf* target)
{
    if (!target || libbpf_get_error(target))
        throw std::runtime_error("Invalid target BTF");
    const Target view(target);
    if (line == "workqueue") {
        if (caps.workqueue_no_stack_reason.empty() && view.lacks_task_storage())
            caps.workqueue_no_stack_reason =
                "BTF bpf_map_type lacks BPF_MAP_TYPE_TASK_STORAGE";
        constexpr char queue[] = "tracepoint/workqueue/workqueue_queue_work";
        const auto it          = caps.sections.find(queue);
        if (it != caps.sections.end() && it->second) {
            const auto plan = make_probe_plan(line, caps);
            if (const char* reason = workqueue_mismatch(view, plan, caps)) {
                it->second          = false;
                caps.reasons[queue] = reason;
            }
        }
        return;
    }
    for (const auto& [section, enabled] : caps.sections) {
        if (!enabled) continue;
        if (const char* reason = mismatch(view, line, section)) {
            caps.sections.at(section) = false;
            caps.reasons[section]     = reason;
        }
    }
}

void check_target_btf(std::string_view line, KernelCapabilities& caps)
{
    if (line != "syscall" && line != "io_uring" && line != "workqueue" &&
        line != "kthread")
        return;
    auto* raw      = btf__load_vmlinux_btf();
    const auto err = libbpf_get_error(raw);
    if (err || !raw)
        throw std::system_error(err ? -err : EIO, std::generic_category(),
                                "Cannot load target kernel BTF");
    std::unique_ptr<btf, decltype(&btf__free)> target(raw, btf__free);
    check_target_btf(line, caps, target.get());
}

}  // namespace hng::detail
