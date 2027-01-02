/**
 * @file test_semantic_module_watch.cc
 * @brief 模块事件 → 符号字典与 text 页集合，无 IO / 无特权。
 */
#include "agent/semantic/include/semantic_component.hpp"
#include "agent/semantic/src/module_text_watch.hpp"
#include "agent/semantic/src/semantic.hpp"
#include "agent/util/include/event_channel.hpp"
#include "kernel/uapi/events/workqueue_func_id.h"
#include "kernel/uapi/events/syscall_event.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace {

int checks = 0;
#define REQUIRE(expression)                                                   \
    do {                                                                      \
        ++checks;                                                             \
        if (!(expression))                                                    \
            throw std::runtime_error(std::string(#expression) + " at line " + \
                                     std::to_string(__LINE__));               \
    } while (false)

/// @brief 测试夹具与源文件同目录；__FILE__ 由 CMake 以绝对路径传入
std::filesystem::path fixture_path(const char* name)
{
    return std::filesystem::path(__FILE__).parent_path() / "fixtures" / name;
}

struct syscall_event make_module_event(enum syscall_event_name name,
                                       const char* module)
{
    struct syscall_event raw{};
    raw.hdr.name           = name;
    raw.hdr.subtype        = KERNEL_EVENT;
    raw.hdr.head.type      = HNG_EVENT_SYSCALL;
    raw.hdr.head.pid       = 4321;
    raw.hdr.head.ts_ns     = 123456789;
    raw.hdr.head.task_kind = TASK_KTHREAD;
    std::strncpy(raw.kernel_event.module_name, module,
                 sizeof(raw.kernel_event.module_name) - 1);
    return raw;
}

std::uint32_t page_of(std::uint64_t address)
{
    return static_cast<std::uint32_t>(address >> 12);
}

void verify_module_events()
{
    constexpr std::uint64_t kExt4Init = 0xffffffffc0010000ULL;
    const std::string fixture = fixture_path("kallsyms_sample.txt").string();

    hng::EventChannel<struct syscall_event> raw(8);
    hng::EventChannel<hng::syscall_semantic_data> out(16);
    hng::ModuleTextWatch watch(std::nullopt, fixture);
    auto line =
        hng::make_syscall_semantic_line(&raw.reader(), &out.writer(), &watch);
    auto* syscall_line = static_cast<SyscallSemanticLine*>(line.get());

    REQUIRE(
        raw.writer().push(make_module_event(SYSCALL_EVENT_MODULE_LOAD, "ext4")));
    REQUIRE(line->drain(8) == 1);
    const std::vector<std::uint32_t>* pages = watch.pages_of("ext4");
    REQUIRE(pages != nullptr);
    REQUIRE(pages->size() == 3);
    REQUIRE(std::find(pages->begin(), pages->end(), page_of(kExt4Init)) !=
            pages->end());
    // data 段不进关注页：ext4_data 的页不在集合中
    REQUIRE(std::find(pages->begin(), pages->end(),
                      page_of(0xffffffffc0013000ULL)) == pages->end());
    REQUIRE(watch.symbolizer().resolve(hng_corr_mix64(kExt4Init)) ==
            "ext4_init_fs");
    REQUIRE(syscall_line->module_updated() == 1);

    hng::syscall_semantic_data semantic;
    REQUIRE(out.reader().try_pop(semantic));
    REQUIRE(semantic.head.type == hng::EventType::SYSCALL_EVENT);
    const auto* kernel = std::get_if<hng::kernel_semantic_data>(&semantic.data);
    REQUIRE(kernel != nullptr);
    REQUIRE(kernel->module_name() == "ext4");

    REQUIRE(
        raw.writer().push(make_module_event(SYSCALL_EVENT_MODULE_FREE, "ext4")));
    REQUIRE(line->drain(8) == 1);
    REQUIRE(watch.pages_of("ext4") == nullptr);
    REQUIRE(watch.symbolizer().resolve(hng_corr_mix64(kExt4Init)).empty());
    REQUIRE(syscall_line->module_updated() == 2);

    // 空模块名不计入处理数，也不改动符号与页表
    REQUIRE(raw.writer().push(make_module_event(SYSCALL_EVENT_MODULE_LOAD, "")));
    REQUIRE(line->drain(8) == 1);
    REQUIRE(syscall_line->module_updated() == 2);
}

void verify_seed_and_pages()
{
    const std::string fixture = fixture_path("kallsyms_sample.txt").string();
    {
        // 未给关注表时只维护符号与页登记，不写 map
        hng::ModuleTextWatch watch(std::nullopt, fixture);
        watch.seed();
        REQUIRE(watch.pages_of("ext4") != nullptr);
        REQUIRE(watch.pages_of("xfs") != nullptr);
        REQUIRE(watch.symbolizer().resolve(
                    hng_corr_mix64(0xffffffffc0010000ULL)) == "ext4_init_fs");
    }

    const std::filesystem::path temp =
        std::filesystem::temp_directory_path() / "hng_module_pages.txt";
    {
        std::ofstream out(temp);
        for (std::uint32_t i = 0; i < 600; ++i) {
            const std::uint64_t address =
                0xffffffffc1000000ULL + static_cast<std::uint64_t>(i) * 0x1000ULL;
            out << std::hex << address << std::dec << " t big_fn" << i
                << " [big]\n";
        }
        out << "ffffffffc2000000 d big_data [big]\n";
    }

    hng::ModuleTextWatch watch(std::nullopt, temp.string());
    watch.on_loaded("big");
    const std::vector<std::uint32_t>* pages = watch.pages_of("big");
    REQUIRE(pages != nullptr);
    // 只登记 text 页并截断到 512；截断按低地址保留
    REQUIRE(pages->size() == 512);
    REQUIRE(pages->front() == page_of(0xffffffffc1000000ULL));
    REQUIRE(std::is_sorted(pages->begin(), pages->end()));
    REQUIRE(std::find(pages->begin(), pages->end(),
                      page_of(0xffffffffc2000000ULL)) == pages->end());

    std::error_code error;
    std::filesystem::remove(temp, error);
}

void verify_unreadable_kallsyms()
{
    hng::ModuleTextWatch watch(std::nullopt, "/nonexistent/hng-kallsyms");
    watch.seed();
    watch.on_loaded("ghost");
    REQUIRE(watch.pages_of("ghost") == nullptr);
    watch.on_unloaded("ghost");
    REQUIRE(watch.pages_of("ghost") == nullptr);
}

}  // namespace

int main()
{
    try {
        verify_module_events();
        verify_seed_and_pages();
        verify_unreadable_kallsyms();
        std::printf("PASS: semantic module watch, %d checks\n", checks);
        return 0;
    }
    catch (const std::exception& error) {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        return 1;
    }
}
