/**
 * @file test_lifecycle_reads.cc
 * @brief 模拟 CO-RE 位移和内核读取，验证真实生命周期兼容接口的载荷读取。
 */
#include <linux/types.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <string_view>

namespace {

#define REQUIRE(expr)                                 \
    do {                                              \
        if (!(expr)) throw std::runtime_error(#expr); \
    } while (false)

struct Field {
    std::string_view name;
    __u32 offset;
    __u32 width;
};

std::array<Field, 4> fields{{{"view->pid", 24, 4},
                             {"view->oldcomm", 40, 16},
                             {"view->newcomm", 64, 16},
                             {"view->__data_loc_dst_path", 36, 4}}};
std::array<char, 4096> entry;
std::size_t entry_size;
std::size_t fault_offset;
unsigned reads;

/** @brief 返回测试字段的目标布局。 */
Field& field(std::string_view name)
{
    for (auto& f : fields) {
        if (f.name == name) return f;
    }
    throw std::runtime_error("Unexpected CO-RE field");
}

/** @brief 模拟定长 helper；越界或命中注入位置返回错误。 */
long bpf_probe_read_kernel(void* dst, __u32 size, const void* src)
{
    ++reads;
    const auto distance = static_cast<const char*>(src) - entry.data();
    if (distance < 0) return -EFAULT;
    const auto offset = static_cast<std::size_t>(distance);
    if (offset > entry_size || size > entry_size - offset ||
        (fault_offset >= offset && fault_offset < offset + size))
        return -EFAULT;
    std::memcpy(dst, src, size);
    return 0;
}

/** @brief 模拟字符串 helper，截断时也写入 NUL 并返回写入长度。 */
long bpf_probe_read_kernel_str(char* dst, __u32 size, const void* src)
{
    REQUIRE(size != 0);
    for (__u32 i = 0; i < size; ++i) {
        char ch;
        if (bpf_probe_read_kernel(&ch, 1, static_cast<const char*>(src) + i))
            return -EFAULT;
        dst[i] = ch;
        if (!ch) return i + 1;
    }
    dst[size - 1] = '\0';
    return size;
}

}  // namespace

#define bpf_core_field_exists(expr) ((void)sizeof(expr), field(#expr).width != 0)
#define bpf_core_field_size(expr) ((void)sizeof(expr), field(#expr).width)
#define bpf_core_field_offset(expr) ((void)sizeof(expr), field(#expr).offset)
#include "kernel/compat/include/lifecycle.bpf.h"
#undef bpf_core_field_offset
#undef bpf_core_field_size
#undef bpf_core_field_exists

namespace {

/** @brief 写入模拟记录的定长整数。 */
template <typename T>
void store(__u32 offset, T value)
{
    std::memcpy(entry.data() + offset, &value, sizeof(value));
}

/** @brief 清空模拟记录与读失败注入。 */
void reset()
{
    entry.fill(0);
    entry_size   = entry.size();
    fault_offset = entry.size();
    reads        = 0;
    store(24, __s32{4321});
}

/** @brief 验证定长名称不解释为定位符，且失败不发布目标 PID。 */
void rename_cases()
{
    reset();
    const char old_comm[] = {90, '\0', 6, '\0'};
    std::memcpy(entry.data() + 40, old_comm, sizeof(old_comm));
    std::memcpy(entry.data() + 90, "decoy", 6);
    std::memcpy(entry.data() + 64, "0123456789abcdef", 16);
    process_event out{};
    REQUIRE(hng_compat_read_task_rename(entry.data(), &out) ==
            HNG_LIFECYCLE_READ_OK);
    REQUIRE(out.target_pid == 4321);
    REQUIRE(std::string_view(out.old_comm) == old_comm);
    REQUIRE(std::string_view(out.new_comm) == "0123456789abcde");

    for (auto name : {"view->pid", "view->oldcomm", "view->newcomm"}) {
        auto& f          = field(name);
        const auto width = f.width;
        f.width          = 0;
        reads            = 0;
        REQUIRE(hng_compat_read_task_rename(entry.data(), &out) ==
                HNG_LIFECYCLE_UNSUPPORTED);
        REQUIRE(reads == 0);
        f.width        = width;
        fault_offset   = f.offset;
        out.target_pid = 0;
        REQUIRE(hng_compat_read_task_rename(entry.data(), &out) ==
                HNG_LIFECYCLE_READ_FAILED);
        REQUIRE(out.target_pid == 0);
        fault_offset = entry.size();
    }
    store(24, __s32{-1});
    REQUIRE(hng_compat_read_task_rename(entry.data(), &out) ==
            HNG_LIFECYCLE_INVALID_ENTRY);
}

/** @brief 验证迁移动态路径、截断、畸形范围及读取失败。 */
void cgroup_cases()
{
    reset();
    process_event out{};
    const auto read_path = [&](const __u32 data_off, const __u32 data_len) {
        out.target_pid = 0;
        store(36, (data_len << 16) | data_off);
        return hng_compat_read_cgroup_attach_task(entry.data(), &out);
    };
    std::memcpy(entry.data() + 72, "/test", 6);
    entry_size = 78;
    REQUIRE(read_path(72, 6) == HNG_LIFECYCLE_READ_OK);
    REQUIRE(out.target_pid == 4321);
    REQUIRE(std::string_view(out.cgroup_path) == "/test");
    REQUIRE(read_path(72, 5) == HNG_LIFECYCLE_INVALID_ENTRY);
    REQUIRE(out.target_pid == 0);
    REQUIRE(read_path(72, 0) == HNG_LIFECYCLE_INVALID_ENTRY);
    REQUIRE(read_path(39, 5) == HNG_LIFECYCLE_INVALID_ENTRY);
    REQUIRE(read_path(4096, 1) == HNG_LIFECYCLE_INVALID_ENTRY);
    REQUIRE(read_path(4095, 2) == HNG_LIFECYCLE_INVALID_ENTRY);

    for (const unsigned offset : {24, 36, 72}) {
        fault_offset = offset;
        REQUIRE(read_path(72, 6) == HNG_LIFECYCLE_READ_FAILED);
        REQUIRE(out.target_pid == 0);
    }
    for (auto name : {"view->pid", "view->__data_loc_dst_path"}) {
        auto& f = field(name);
        f.width = 0;
        reads   = 0;
        REQUIRE(read_path(72, 6) == HNG_LIFECYCLE_UNSUPPORTED);
        REQUIRE(reads == 0);
        f.width = 4;
    }

    reset();
    std::memset(entry.data() + 72, 'a', 299);
    entry_size = 372;
    REQUIRE(read_path(72, 300) == HNG_LIFECYCLE_READ_OK);
    REQUIRE(std::string_view(out.cgroup_path).size() == 255);
    REQUIRE(out.target_pid == 4321);
}

}  // namespace

/** @brief 执行生命周期兼容读取用例。 */
int main()
{
    rename_cases();
    cgroup_cases();
}
