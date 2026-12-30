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
                          int expected_byte = -1, unsigned depth = 0) const
    {
        if (!owner || !btf_is_composite(owner)) return nullptr;
        if (depth >= 32) throw std::runtime_error("Excessive BTF member nesting");
        for (unsigned i = 0; i < btf_vlen(owner); ++i) {
            const auto& m    = btf_members(owner)[i];
            const auto label = name(m.name_off);
            if (!label.empty() && label != key) continue;
            if (btf_member_bitfield_size(owner, i) ||
                btf_member_bit_offset(owner, i) % 8)
                continue;
            const int offset = btf_member_bit_offset(owner, i) / 8;
            if (expected_byte >= 0 && offset > expected_byte) continue;
            const auto* t = type(m.type);
            if (!label.empty())
                return expected_byte < 0 || offset == expected_byte ? t : nullptr;
            const int relative = expected_byte < 0 ? -1 : expected_byte - offset;
            if (const auto* nested = field(t, key, relative, depth + 1))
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
    if (line == "io_uring") {
        const bool complete = section == "tracepoint/io_uring/io_uring_complete";
        const bool async =
            section == "tracepoint/io_uring/io_uring_queue_async_work";
        if (complete) {
            const auto* event =
                target.find("trace_event_raw_io_uring_complete", BTF_KIND_STRUCT);
            if (!target.pointer(target.field(event, "req")))
                return "BTF missing or incompatible io_uring_complete.req";
            if (!integer(target.field(event, "cflags"), 4))
                return "BTF missing or incompatible io_uring_complete.cflags";
        }
        if (async) {
            const auto* event = target.find(
                "trace_event_raw_io_uring_queue_async_work", BTF_KIND_STRUCT);
            if (!integer(target.field(event, "opcode"), 1))
                return "BTF missing or incompatible "
                       "io_uring_queue_async_work.opcode";
            if (!integer(target.field(event, "user_data"), 8))
                return "BTF missing or incompatible "
                       "io_uring_queue_async_work.user_data";
        }
        if (complete || async ||
            section == "tracepoint/io_uring/io_uring_submit_req" ||
            section == "tracepoint/io_uring/io_uring_req_failed") {
            const auto* req = target.find("io_kiocb", BTF_KIND_STRUCT);
            if (!target.pointer(target.field(req, "ctx")))
                return "BTF missing or incompatible io_kiocb.ctx";
            if (!integer(target.field(req, "opcode"), 1))
                return "BTF missing or incompatible io_kiocb.opcode";
        }
    }
    if (line == "workqueue" &&
        section == "tracepoint/workqueue/workqueue_queue_work") {
        const auto* event =
            target.find("trace_event_raw_workqueue_queue_work", BTF_KIND_STRUCT);
        if (!integer(target.field(event, "__data_loc_workqueue"), 4))
            return "BTF missing or incompatible "
                   "workqueue_queue_work.__data_loc_workqueue";
    }
    if (line == "syscall" && section == "tracepoint/task/task_rename") {
        const auto* event =
            target.find("trace_event_raw_task_rename", BTF_KIND_STRUCT);
        // 生命周期探针按固定字节偏移读取，字段同名但位置变化也不可用。
        if (!integer(target.field(event, "pid", 8), 4, true))
            return "BTF requires task_rename.pid at byte 8";
        if (!target.comm(target.field(event, "oldcomm", 12)) ||
            !target.comm(target.field(event, "newcomm", 28)))
            return "BTF requires task_rename.oldcomm/newcomm as char[16] at "
                   "bytes 12/28";
    }
    if (line == "syscall" && section == "tracepoint/cgroup/cgroup_attach_task") {
        const auto* event =
            target.find("trace_event_raw_cgroup_migrate", BTF_KIND_STRUCT);
        if (!integer(target.field(event, "pid", 20), 4, true))
            return "BTF requires cgroup_migrate.pid at byte 20";
        if (!integer(target.field(event, "__data_loc_dst_path", 16), 4))
            return "BTF requires cgroup_migrate.__data_loc_dst_path at byte 16";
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
    const bool no_stack =
        (line == "io_uring" || line == "workqueue") && view.lacks_task_storage();
    for (const auto& [section, enabled] : caps.sections) {
        if (!enabled) continue;
        if (const char* reason =
                no_stack ? "BTF bpf_map_type lacks BPF_MAP_TYPE_TASK_STORAGE"
                         : mismatch(view, line, section)) {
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
