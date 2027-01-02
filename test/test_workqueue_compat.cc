/**
 * @file test_workqueue_compat.cc
 * @brief 使用模拟 CO-RE 字段和内核读操作验证工作队列兼容接口。
 */
#include <linux/types.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string_view>

namespace {

#define REQUIRE(expr)                                 \
    do {                                              \
        if (!(expr)) throw std::runtime_error(#expr); \
    } while (false)

struct Field {
    __u32 offset;
    __u32 size;
    bool present;
};

Field dynamic_loc{24, 4, true};
Field dynamic_data{36, 0, true};
Field legacy_pointer{24, sizeof(void*), false};
Field object_name{48, 24, true};
std::array<char, 128> entry;
std::array<char, 80> queue;
std::size_t queue_size;
const char* fault;
unsigned reads;

/** @brief 返回模拟目标内核的重定位结果。 */
const Field& field(std::string_view member)
{
    if (member == "view->__data_loc_workqueue") return dynamic_loc;
    if (member == "view->__data") return dynamic_data;
    if (member == "view->workqueue") return legacy_pointer;
    if (member == "view->name") return object_name;
    throw std::runtime_error("Unexpected CO-RE field");
}

/** @brief 将读取限制在模拟事件和对象的存储范围内。 */
bool within(const void* addr, __u32 size, const void* base, std::size_t len)
{
    const auto source = reinterpret_cast<std::uintptr_t>(addr);
    const auto start  = reinterpret_cast<std::uintptr_t>(base);
    return source >= start && source - start <= len &&
           size <= len - (source - start);
}

/** @brief 模拟定长内核读取和错误注入。 */
long bpf_probe_read_kernel(void* dst, __u32 size, const void* src)
{
    ++reads;
    if ((!within(src, size, entry.data(), entry.size()) &&
         !within(src, size, queue.data(), queue_size)) ||
        (fault && within(fault, 1, src, size))) {
        return -EFAULT;
    }
    std::memcpy(dst, src, size);
    return 0;
}

/** @brief 模拟内核字符串读取，截断时写入终止符。 */
long bpf_probe_read_kernel_str(char* dst, __u32 size, const void* src)
{
    REQUIRE(size != 0);
    for (__u32 i = 0; i < size; ++i) {
        if (bpf_probe_read_kernel(dst + i, 1,
                                  static_cast<const char*>(src) + i)) {
            return -EFAULT;
        }
        if (dst[i] == '\0') return i + 1;
    }
    dst[size - 1] = '\0';
    return size;
}

}  // namespace

#define bpf_core_field_exists(expr) ((void)sizeof(expr), field(#expr).present)
#define bpf_core_field_offset(expr) ((void)sizeof(expr), field(#expr).offset)
#define bpf_core_field_size(expr) ((void)sizeof(expr), field(#expr).size)
#include "kernel/compat/include/workqueue.bpf.h"
#undef bpf_core_field_size
#undef bpf_core_field_offset
#undef bpf_core_field_exists

namespace {

/** @brief 写入模拟 tracepoint 记录的定长值。 */
template <typename T>
void store(__u32 offset, T value)
{
    std::memcpy(entry.data() + offset, &value, sizeof(value));
}

/** @brief 初始化两种独立布局；旧指针和实际名称使用不同的偏移。 */
void reset(bool modern)
{
    entry.fill(0);
    queue.fill(0);
    fault          = nullptr;
    reads          = 0;
    dynamic_loc    = {24, 4, modern};
    dynamic_data   = {36, 0, modern};
    legacy_pointer = {24, sizeof(void*), !modern};
    object_name    = {48, 24, true};
    queue_size     = object_name.offset + object_name.size;
}

/** @brief 验证动态名称解码、截断及不可信描述符。 */
void dynamic_cases()
{
    reset(true);
    char out[HNG_WQ_NAME_LEN];
    const auto read = [&](const __u32 off, const __u32 len) {
        store(dynamic_loc.offset, (len << 16) | off);
        return hng_compat_wq_queue_name(entry.data(), out);
    };
    std::memcpy(entry.data() + 60, "dynamic", 8);
    REQUIRE(read(60, 8) == HNG_WQ_NAME_OK);
    REQUIRE(std::string_view(out) == "dynamic");
    REQUIRE(read(60, 9) == HNG_WQ_NAME_INVALID);
    REQUIRE(out[0] == '\0');
    REQUIRE(read(60, 7) == HNG_WQ_NAME_INVALID);
    REQUIRE(read(60, 0) == HNG_WQ_NAME_INVALID);
    REQUIRE(read(28, 8) == HNG_WQ_NAME_INVALID);
    REQUIRE(read(4096, 8) == HNG_WQ_NAME_INVALID);
    REQUIRE(read(4095, 8) == HNG_WQ_NAME_INVALID);

    std::memset(entry.data() + 60, 'x', 40);
    REQUIRE(read(60, 41) == HNG_WQ_NAME_OK);
    REQUIRE(std::string_view(out).size() == HNG_WQ_NAME_LEN - 1);
    fault = entry.data() + 65;
    REQUIRE(read(60, 41) == HNG_WQ_NAME_READ_FAILED);
    REQUIRE(out[0] == '\0');
    fault                  = entry.data() + dynamic_loc.offset;
    legacy_pointer.present = true;
    legacy_pointer.offset  = 48;
    store(legacy_pointer.offset, static_cast<void*>(queue.data()));
    std::memcpy(queue.data() + object_name.offset, "legacy", 7);
    REQUIRE(read(60, 41) == HNG_WQ_NAME_READ_FAILED);
    REQUIRE(out[0] == '\0');
    dynamic_loc.size = 8;
    REQUIRE(read(60, 41) == HNG_WQ_NAME_UNSUPPORTED);
    dynamic_loc.size     = 4;
    dynamic_data.present = false;
    REQUIRE(read(60, 41) == HNG_WQ_NAME_UNSUPPORTED);
}

/** @brief 验证旧指针读取对象内名称，且不能越过 24 字节字段。 */
void legacy_cases()
{
    reset(false);
    char out[HNG_WQ_NAME_LEN];
    const auto read = [&] { return hng_compat_wq_queue_name(entry.data(), out); };
    store(legacy_pointer.offset, static_cast<void*>(queue.data()));
    std::memcpy(queue.data(), "decoy", 6);
    std::memset(queue.data() + object_name.offset, 'q', object_name.size - 1);
    REQUIRE(read() == HNG_WQ_NAME_OK);
    REQUIRE(std::string_view(out) == std::string_view(queue.data() + 48, 23));
    REQUIRE(hng_compat_wq_object_name(queue.data(), out) == HNG_WQ_NAME_OK);
    queue[queue_size - 1] = 'q';
    REQUIRE(read() == HNG_WQ_NAME_INVALID);
    REQUIRE(out[0] == '\0');

    fault = queue.data() + object_name.offset + 3;
    REQUIRE(read() == HNG_WQ_NAME_READ_FAILED);
    REQUIRE(out[0] == '\0');
    fault = entry.data() + legacy_pointer.offset;
    REQUIRE(read() == HNG_WQ_NAME_READ_FAILED);
    fault               = nullptr;
    object_name.present = false;
    REQUIRE(read() == HNG_WQ_NAME_UNSUPPORTED);
    object_name.present = true;
    object_name.size    = sizeof(void*);
    REQUIRE(read() == HNG_WQ_NAME_UNSUPPORTED);
    object_name.size = 24;
    store(legacy_pointer.offset, static_cast<void*>(nullptr));
    REQUIRE(read() == HNG_WQ_NAME_INVALID);
    reads               = 0;
    legacy_pointer.size = sizeof(void*) / 2;
    REQUIRE(read() == HNG_WQ_NAME_UNSUPPORTED);
    legacy_pointer.present = false;
    REQUIRE(read() == HNG_WQ_NAME_UNSUPPORTED);
    REQUIRE(out[0] == '\0');
    REQUIRE(reads == 0);
}

}  // namespace

int main()
{
    dynamic_cases();
    legacy_cases();
}
