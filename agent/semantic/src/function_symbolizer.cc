/**
 * @file function_symbolizer.cc
 * @brief kallsyms → func_id 字典实现。
 */
#include "agent/semantic/src/function_symbolizer.hpp"

#include "kernel/uapi/events/workqueue_func_id.h"

#include <utility>

namespace hng {

FunctionSymbolizer::FunctionSymbolizer(const std::string& path)
{
    const std::vector<KallsymsEntry> entries = read_kallsyms(path);
    for (const KallsymsEntry& entry : entries) {
        const std::uint64_t func_id = hng_corr_mix64(entry.address);
        symbols_[func_id]           = entry.name;
        if (!entry.module.empty()) {
            modules_[entry.module].push_back(func_id);
        }
    }
}

std::string FunctionSymbolizer::resolve(std::uint64_t func_id) const
{
    const auto found = symbols_.find(func_id);
    return found == symbols_.end() ? std::string{} : found->second;
}

void FunctionSymbolizer::add_symbols(std::string_view module,
                                     const std::vector<KallsymsEntry>& entries)
{
    if (module.empty()) {
        return;
    }
    remove_module(module);

    std::vector<std::uint64_t>& ids = modules_[std::string(module)];
    ids.reserve(entries.size());
    for (const KallsymsEntry& entry : entries) {
        if (entry.address == 0) {
            continue;
        }
        const std::uint64_t func_id = hng_corr_mix64(entry.address);
        symbols_[func_id]           = entry.name;
        ids.push_back(func_id);
    }
}

void FunctionSymbolizer::remove_module(std::string_view module)
{
    const auto found = modules_.find(std::string(module));
    if (found == modules_.end()) {
        return;
    }
    for (std::uint64_t func_id : found->second) {
        symbols_.erase(func_id);
    }
    modules_.erase(found);
}

}  // namespace hng
