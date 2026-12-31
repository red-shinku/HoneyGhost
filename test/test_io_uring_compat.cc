/**
 * @file test_io_uring_compat.cc
 * @brief 在主机执行真实 io_uring 探针，覆盖解码、复用及 CQE 关联。
 * @note CO-RE 元数据、map 和 ringbuf 使用替身，不验证内核重定位或 verifier。
 */
#include <linux/bpf.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unordered_map>
#include <vector>

struct kuid_t {
    __u32 val;
};
struct cred {
    kuid_t uid, euid;
};
struct mnt_namespace {
    struct {
        __u32 inum;
    } ns;
};
struct nsproxy {
    mnt_namespace* mnt_ns;
};
struct task_struct {
    task_struct* group_leader;
    task_struct* real_parent;
    __u64 start_boottime;
    __u32 tgid, pid, flags;
    const struct cred* cred;
    struct nsproxy* nsproxy;
    char comm[16];
};
struct io_sq_data {
    task_struct* thread;
};
struct io_ring_ctx {
    __u32 sq_thread_idle;
    io_sq_data* sq_data;
};
struct trace_event_raw_io_uring_create {
    void* ctx;
    __s32 fd;
    __u32 sq_entries, cq_entries, flags;
};
struct trace_event_raw_io_uring_register {
    void* ctx;
    __u32 opcode, nr_files, nr_bufs;
    __s64 ret;
};

namespace {

const char* missing    = nullptr;
const void* unreadable = nullptr;
unsigned flags_width   = sizeof(__u64);

bool field_exists(const char* name)
{
    return !missing || std::strcmp(name, missing) != 0;
}

unsigned field_size(const char* name, unsigned size)
{
    return std::strcmp(name, "flags") == 0 ? flags_width : size;
}

int core_read(void* dst, unsigned size, const void* src)
{
    if (src == unreadable) {
        return -1;
    }
    std::memcpy(dst, src, size);
    return 0;
}

}  // namespace

#define bpf_core_field_exists(field) field_exists(#field + sizeof("(view)->") - 1)
#define bpf_core_field_size(field) \
    field_size(#field + sizeof("(view)->") - 1, sizeof(field))
#define bpf_core_read(dst, size, src) core_read(dst, size, src)

static task_struct* bpf_get_current_task();
static __u64 bpf_ktime_get_ns();
static __u32 bpf_get_smp_processor_id();
struct HelperPointer {
    void* value;
    template <typename T>
    operator T*() const
    {
        return static_cast<T*>(value);
    }
    explicit operator bool() const { return value != nullptr; }
};
static void* map_lookup(const void*, const void*);
static HelperPointer bpf_map_lookup_elem(const void* map, const void* key)
{
    return {map_lookup(map, key)};
}
static long bpf_map_update_elem(const void*, const void*, const void*, __u64);
static long bpf_map_delete_elem(const void*, const void*);
struct io_uring_event;
static io_uring_event* bpf_ringbuf_reserve(const void*, __u64, __u64);
static void bpf_ringbuf_submit(const void*, __u64);

#define __VMLINUX_H__
#define __bpf__ 1
#include "kernel/probes/io_uring.bpf.c"
#undef __bpf__

namespace {

std::unordered_map<__u64, hng_iou_req_value> requests;
std::unordered_map<__u64, hng_iou_ring_value> rings;
std::unordered_map<__u64, hng_iou_watch_value> watches;
std::vector<io_uring_event> submitted;
io_uring_event reserved;
struct hng_corr_config config{1};
__u64 sequence, reserve_failures_count, now = 100;
__u64 counters[HNG_IOU_CNT_MAX];
unsigned request_deletes;
bool reserve_failure, update_failure, ring_update_failure, ignored;
__u32 role = 1;
task_struct owner{}, worker{};
task_struct* current = &owner;

#define CHECK(expr)                                            \
    do {                                                       \
        if (!(expr)) {                                         \
            std::fprintf(stderr, "%d: %s\n", __LINE__, #expr); \
            std::abort();                                      \
        }                                                      \
    } while (0)

template <typename Value>
void* lookup(std::unordered_map<__u64, Value>& map, const void* key)
{
    const auto it = map.find(*static_cast<const __u64*>(key));
    return it == map.end() ? nullptr : &it->second;
}

template <typename Value>
long update(std::unordered_map<__u64, Value>& map, const void* key,
            const void* value)
{
    map.insert_or_assign(*static_cast<const __u64*>(key),
                         *static_cast<const Value*>(value));
    return 0;
}

}  // namespace

static task_struct* bpf_get_current_task() { return current; }
static __u64 bpf_ktime_get_ns() { return now; }
static __u32 bpf_get_smp_processor_id() { return 0; }

static void* map_lookup(const void* map, const void* key)
{
    if (map == &hng_iou_reqs) return lookup(requests, key);
    if (map == &hng_iou_rings) return lookup(rings, key);
    if (map == &hng_iou_watch) return lookup(watches, key);
    if (map == &hng_corr_config) return &config;
    if (map == &hng_corr_seq) return &sequence;
    if (map == &hng_iou_counters)
        return &counters[*static_cast<const __u32*>(key)];
    if (map == &reserve_failures) return &reserve_failures_count;
    if (map == &hng_role_filter) return ignored ? &role : nullptr;
    std::abort();
}

static long bpf_map_update_elem(const void* map, const void* key,
                                const void* value, __u64)
{
    if (map == &hng_iou_reqs)
        return update_failure ? -1 : update(requests, key, value);
    if (map == &hng_iou_rings)
        return ring_update_failure ? -1 : update(rings, key, value);
    if (map == &hng_iou_watch) return update(watches, key, value);
    std::abort();
}

static long bpf_map_delete_elem(const void* map, const void* key)
{
    const auto id = *static_cast<const __u64*>(key);
    if (map == &hng_iou_reqs) {
        if (requests.erase(id) == 0) return -1;
        ++request_deletes;
        return 0;
    }
    if (map == &hng_iou_rings) return rings.erase(id) ? 0 : -1;
    if (map == &hng_iou_watch) return watches.erase(id) ? 0 : -1;
    std::abort();
}

static io_uring_event* bpf_ringbuf_reserve(const void*, __u64, __u64)
{
    if (reserve_failure) return nullptr;
    reserved = {};
    return &reserved;
}

static void bpf_ringbuf_submit(const void* ptr, __u64)
{
    submitted.push_back(*static_cast<const io_uring_event*>(ptr));
}

int main()
{
    owner.group_leader = &owner;
    owner.tgid = owner.pid = 41;
    worker.group_leader    = &worker;
    worker.tgid = worker.pid = 99;
    worker.flags             = HNG_PF_IO_WORKER;
    io_ring_ctx ring{};
    const auto ring_key = reinterpret_cast<__u64>(&ring);
    trace_event_raw_io_uring_create create{&ring, 3, 64, 128,
                                           IORING_SETUP_SQPOLL};
    trace_io_uring_create(&create);
    CHECK(submitted.back().hdr.subtype == IO_URING_RING_CREATE);

    io_kiocb___hng req{&ring, 1}, other{&ring, 1};
    const auto key      = reinterpret_cast<__u64>(&req);
    constexpr __u64 tag = 0x0123456789abcdefULL;
    trace_event_raw_io_uring_submit_sqe___hng old{
        &ring, &req, tag, 0xdeadbeef80000001ULL, 1, 1};
    trace_event_raw_io_uring_submit_req___hng modern{
        &ring, &other, tag, 0xdeadbeef80000001ULL, 1, 1};

    for (const char* field :
         {"ctx", "req", "user_data", "flags", "opcode", "sq_thread"}) {
        missing = field;
        trace_io_uring_submit_sqe(&old);
        trace_io_uring_submit(&modern);
        CHECK(requests.empty() && submitted.size() == 1);
    }
    missing    = nullptr;
    unreadable = &old.req;
    trace_io_uring_submit_sqe(&old);
    unreadable  = nullptr;
    flags_width = 2;
    trace_io_uring_submit(&modern);
    CHECK(requests.empty() && submitted.size() == 1);

    flags_width = sizeof(__u32);
    trace_io_uring_submit_sqe(&old);
    CHECK(submitted.back().submit_event.req_flags == 0x80000001ULL);
    const auto old_token = submitted.back().hdr.corr.id;
    CHECK(old_token != 0 && submitted.back().submit_event.sq_thread == 1);
    flags_width = sizeof(__u64);
    trace_io_uring_submit(&modern);
    CHECK(submitted.back().submit_event.req_flags == modern.flags);
    const auto other_token = submitted.back().hdr.corr.id;
    CHECK(other_token != old_token && requests.size() == 2);

    current = &worker;
    trace_event_raw_io_uring_queue_async_work___hng queued{
        &ring, &req, tag, 0xdeadbeef80000001ULL, 1, 1};
    missing     = "rw";
    flags_width = sizeof(__u32);
    trace_io_uring_async_start(&queued);
    missing = nullptr;
    CHECK(submitted.back().hdr.subtype == IO_URING_ASYNC_START);
    CHECK(submitted.back().hdr.corr.id == old_token);
    CHECK(submitted.back().hdr.corr.match_type == CORR_MATCH_PTR);
    CHECK(submitted.back().hdr.corr.initiator_pid == owner.tgid);
    CHECK(submitted.back().hdr.head.tid == worker.pid);
    CHECK(submitted.back().async_start_event.rw == 0);
    CHECK(submitted.back().async_start_event.work_flags == 0x80000001U);

    trace_event_raw_io_uring_complete___hng complete{&ring, &req, tag, -5,
                                                     HNG_IOU_CQE_F_MORE};
    ++now;
    reserve_failure = true;
    trace_io_uring_complete(&complete);
    reserve_failure = false;
    CHECK(requests.at(key).corr.id == old_token && request_deletes == 0);
    CHECK(reserve_failures_count == 1);
    trace_io_uring_complete(&complete);
    CHECK(submitted.back().complete_event.cflags == HNG_IOU_CQE_F_MORE);
    CHECK(submitted.back().hdr.corr.id == old_token && request_deletes == 0);
    const auto more_size = submitted.size();
    complete.cflags      = 0;
    missing              = "cflags";
    trace_io_uring_complete(&complete);
    missing    = nullptr;
    unreadable = &complete.cflags;
    trace_io_uring_complete(&complete);
    unreadable = nullptr;
    CHECK(request_deletes == 0 && submitted.size() == more_size);
    complete.req = nullptr;
    trace_io_uring_complete(&complete);
    complete.req       = &req;
    complete.user_data = tag + 1;
    trace_io_uring_complete(&complete);
    complete.user_data = tag;
    CHECK(request_deletes == 0 && submitted.size() == more_size);

    reserve_failure = true;
    trace_io_uring_complete(&complete);
    reserve_failure = false;
    trace_io_uring_complete(&complete);
    CHECK(request_deletes == 1 && !requests.count(key));
    CHECK(submitted.size() == more_size && reserve_failures_count == 2);
    complete.req = &other;
    trace_io_uring_complete(&complete);
    CHECK(request_deletes == 2 && submitted.back().hdr.corr.id == other_token);
    CHECK(submitted.back().complete_event.result == -5);
    CHECK(submitted.back().complete_event.latency_ns == 1);

    flags_width = sizeof(__u64);
    current     = &owner;
    trace_io_uring_submit_sqe(&old);
    const auto reused_token = requests.at(key).corr.id;
    CHECK(reused_token != old_token);
    trace_io_uring_submit_sqe(&old);
    CHECK(requests.at(key).corr.id != reused_token);
    ++now;
    rings.erase(
        ring_key);  // 模拟 ring LRU 驱逐后同地址建环，代次数字重新从 1 开始。
    trace_io_uring_create(&create);
    CHECK(rings.at(ring_key).generation == requests.at(key).ring_generation);
    complete.req = &req;
    trace_io_uring_complete(&complete);
    CHECK(request_deletes == 2 && requests.count(key));
    trace_io_uring_submit_sqe(&old);
    now             += HNG_IOU_REQ_TTL_NS + 1;
    complete.cflags  = HNG_IOU_CQE_F_MORE;
    trace_io_uring_complete(&complete);
    CHECK(request_deletes == 3 && !requests.count(key));

    trace_io_uring_submit_sqe(&old);
    missing = "req";
    trace_io_uring_submit_sqe(&old);
    CHECK(requests.count(key) == 1);
    missing = "flags";
    trace_io_uring_submit_sqe(&old);
    missing = nullptr;
    CHECK(requests.count(key) == 0);

    trace_io_uring_submit_sqe(&old);
    update_failure = true;
    trace_io_uring_submit_sqe(&old);
    update_failure = false;
    CHECK(!requests.count(key) && submitted.back().hdr.corr.id == 0);

    trace_event_raw_io_uring_req_failed___hng failed{&ring, &req, 1, -22};
    trace_io_uring_submit_sqe(&old);
    const auto before_failure = submitted.size();
    trace_io_uring_req_failed(&failed);
    CHECK(!requests.count(key) && submitted.size() == before_failure + 1);
    CHECK(submitted.back().hdr.subtype == IO_URING_COMPLETE);
    CHECK(submitted.back().hdr.corr.id == 0 &&
          submitted.back().hdr.corr.match_type == CORR_MATCH_ORPHAN);
    CHECK(submitted.back().complete_event.result == -22);
    complete.cflags = 0;
    trace_io_uring_complete(&complete);
    ignored = true;
    trace_io_uring_req_failed(&failed);
    ignored       = false;
    failed.opcode = IORING_OP_NOP;
    trace_io_uring_req_failed(&failed);
    CHECK(submitted.size() == before_failure + 1);

    ring_update_failure = true;
    trace_io_uring_create(&create);
    CHECK(rings.count(ring_key) == 0 && watches.count(ring_key) == 0);
    trace_io_uring_submit_sqe(&old);
    failed.opcode = 1;
    trace_io_uring_req_failed(&failed);
    CHECK(requests.empty() && submitted.size() == before_failure + 1);
    std::puts("io_uring compatibility checks passed");
}
