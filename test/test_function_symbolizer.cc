/**
 * @file test_function_symbolizer.cc
 * @brief kallsyms → func_id 字典的纯文件解析测试。
 */
#include "agent/semantic/src/function_symbolizer.hpp"
#include "kernel/include/corr_allocator.h"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>

namespace {
int checks = 0;
#define REQUIRE(expression)                                                   \
    do {                                                                      \
        ++checks;                                                             \
        if (!(expression))                                                    \
            throw std::runtime_error(std::string(#expression) + " at line " + \
                                     std::to_string(__LINE__));               \
    } while (false)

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

}  // namespace

int main()
{
    try {
        verify_lookup();
        std::printf("PASS: function symbolizer, %d checks\n", checks);
        return 0;
    }
    catch (const std::exception& error) {
        std::fprintf(stderr, "FAIL: %s\n", error.what());
        return 1;
    }
}
