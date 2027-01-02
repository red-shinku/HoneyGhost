/**
 * @file test_function_symbolizer.cc
 * @brief kallsyms → func_id 字典的解析、模块增量与卸载测试。
 */
#include "agent/semantic/src/function_symbolizer.hpp"
#include "agent/semantic/src/kallsyms.hpp"
#include "kernel/uapi/events/workqueue_func_id.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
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

class TempFile {
   public:
    TempFile()
    {
        std::string pattern =
            (std::filesystem::temp_directory_path() / "hng_symbolizer_XXXXXX")
                .string();
        if (::mkstemp(pattern.data()) >= 0) {
            path = pattern;
        }
    }
    ~TempFile()
    {
        if (!path.empty()) {
            std::error_code error;
            std::filesystem::remove(path, error);
        }
    }
    std::filesystem::path path;
};

void verify_lookup()
{
    TempFile file;
    REQUIRE(!file.path.empty());
    {
        std::ofstream out(file.path);
        out << "0000000000001000 T work_fn\n";
        out << "0000000000000000 T hidden\n";
        out << "malformed line\n";
    }

    hng::FunctionSymbolizer symbolizer(file.path.string());
    REQUIRE(!symbolizer.empty());
    REQUIRE(symbolizer.resolve(hng_corr_mix64(0x1000)) == "work_fn");
    REQUIRE(symbolizer.resolve(hng_corr_mix64(0x2000)).empty());
}

void verify_module_incremental()
{
    constexpr std::uint64_t kCoreSymbol = 0xffffffff81001000ULL;
    constexpr std::uint64_t kExt4Symbol = 0xffffffffc0010000ULL;
    constexpr std::uint64_t kXfsSymbol  = 0xffffffffc0020000ULL;
    const std::string path = fixture_path("kallsyms_sample.txt").string();

    // 全量读取：核心与模块符号在构造时都已入字典
    hng::FunctionSymbolizer symbolizer(path);
    REQUIRE(symbolizer.resolve(hng_corr_mix64(kCoreSymbol)) == "core_symbol");
    REQUIRE(symbolizer.resolve(hng_corr_mix64(kExt4Symbol)) == "ext4_init_fs");

    // 卸载删除：只删该模块的符号，核心与其它模块保留
    symbolizer.remove_module("ext4");
    REQUIRE(symbolizer.resolve(hng_corr_mix64(kExt4Symbol)).empty());
    REQUIRE(!symbolizer.resolve(hng_corr_mix64(kCoreSymbol)).empty());
    REQUIRE(!symbolizer.resolve(hng_corr_mix64(kXfsSymbol)).empty());

    // 增量登记：按模块过滤后再加回字典
    const std::vector<hng::KallsymsEntry> ext4 = hng::read_kallsyms(path, "ext4");
    REQUIRE(ext4.size() == 4);
    const std::vector<std::uint32_t> ext4_pages = hng::text_pages(ext4);
    REQUIRE(ext4_pages.size() == 3);
    const std::uint32_t ext4_data_page =
        static_cast<std::uint32_t>(0xffffffffc0013000ULL >> 12);
    REQUIRE(std::find(ext4_pages.begin(), ext4_pages.end(), ext4_data_page) ==
            ext4_pages.end());
    symbolizer.add_symbols("ext4", ext4);
    REQUIRE(symbolizer.resolve(hng_corr_mix64(kExt4Symbol)) == "ext4_init_fs");
    REQUIRE(symbolizer.resolve(hng_corr_mix64(0xffffffffc0011000ULL)) ==
            "ext4_put_super");

    // 再次卸载：仅删该模块
    symbolizer.remove_module("ext4");
    REQUIRE(symbolizer.resolve(hng_corr_mix64(kExt4Symbol)).empty());
    REQUIRE(symbolizer.resolve(hng_corr_mix64(kXfsSymbol)) == "xfs_init_fs");

    // 空模块名忽略，地址为 0 的条目不登记
    symbolizer.add_symbols("", ext4);
    hng::KallsymsEntry zero;
    zero.address = 0;
    zero.name    = "hidden";
    zero.module  = "ext4";
    symbolizer.add_symbols("ext4", {zero});
    REQUIRE(symbolizer.resolve(hng_corr_mix64(0)).empty());
}

void verify_kallsyms_filter()
{
    const std::string path = fixture_path("kallsyms_sample.txt").string();
    const std::vector<hng::KallsymsEntry> all = hng::read_kallsyms(path);
    REQUIRE(all.size() == 11);
    // 核心 text 3 页、ext4 3 页、xfs 2 页；data/bss 不计入
    REQUIRE(hng::text_pages(all).size() == 8);

    const std::vector<hng::KallsymsEntry> xfs = hng::read_kallsyms(path, "xfs");
    REQUIRE(xfs.size() == 3);
    REQUIRE(hng::text_pages(xfs).size() == 2);
    for (const hng::KallsymsEntry& entry : xfs) {
        REQUIRE(entry.module == "xfs");
        REQUIRE(entry.address != 0);
    }
    REQUIRE(xfs[0].type == 't');
    REQUIRE(xfs[2].type == 'b');

    REQUIRE(hng::read_kallsyms(path, "missing").empty());
    REQUIRE(hng::read_kallsyms("/nonexistent/kallsyms").empty());
}

}  // namespace

int main()
{
    try {
        verify_lookup();
        verify_kallsyms_filter();
        verify_module_incremental();
        std::printf("PASS: function symbolizer, %d checks\n", checks);
        return 0;
    }
    catch (const std::exception& error) {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        return 1;
    }
}
