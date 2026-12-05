/**
 * @file function_symbolizer.cc
 * @brief kallsyms → func_id 字典实现。
 */
#include "agent/semantic/src/function_symbolizer.hpp"

#include "kernel/include/corr_allocator.h"

#include <fstream>
#include <sstream>
#include <string>

namespace hng {

FunctionSymbolizer::FunctionSymbolizer(const std::string& path)
{
    std::ifstream input(path);
    if (!input) {
        return;
    }

    std::string line;
    while (std::getline(input, line)) {
        std::istringstream fields(line);
        std::string address;
        std::string type;
        std::string name;
        if (!(fields >> address >> type >> name)) {
            continue;
        }
        try {
            const std::uint64_t value = std::stoull(address, nullptr, 16);
            if (value != 0) {
                symbols_[hng_corr_mix64(value)] = name;
            }
        }
        catch (...) {
            continue;
        }
    }
}

std::string FunctionSymbolizer::resolve(std::uint64_t func_id) const
{
    const auto found = symbols_.find(func_id);
    return found == symbols_.end() ? std::string{} : found->second;
}

}  // namespace hng
