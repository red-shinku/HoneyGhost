/**
 * @file module_text_watch.cc
 * @brief 模块符号刷新与 workqueue 关注页写入实现。
 */
#include "agent/semantic/src/module_text_watch.hpp"

#include "agent/semantic/src/kallsyms.hpp"
#include "agent/util/include/log.hpp"

#include <linux/bpf.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <exception>
#include <utility>

namespace {

/// @brief 打开 kallsyms；"e" 让句柄随 exec 关闭
std::FILE* open_kallsyms(const std::string& path)
{
    return std::fopen(path.c_str(), "re");
}

/// @brief 页在关注表中的值；非 0 即命中
constexpr std::uint32_t kPageMark = 1;
/// @brief 单个模块登记的页上限
constexpr std::size_t kPageLimit  = 512;

/**
 * @brief 去重升序后按上限截断页集合。
 * @param[in] pages text_pages 的结果
 * @param[out] truncated 是否发生截断
 */
std::vector<std::uint32_t> limit_pages(const std::vector<std::uint32_t>& pages,
                                       bool& truncated)
{
    if (pages.size() <= kPageLimit) {
        return pages;
    }
    truncated = true;
    return std::vector<std::uint32_t>(pages.begin(), pages.begin() + kPageLimit);
}

}  // namespace

namespace hng {

ModuleTextWatch::ModuleTextWatch(std::optional<hng::BpfMapView> page_watch,
                                 std::string kallsyms_path)
    : kallsyms_path_(std::move(kallsyms_path)),
      symbolizer_(kallsyms_path_),
      kallsyms_(open_kallsyms(kallsyms_path_), &std::fclose)
{
    if (kallsyms_ == nullptr) {
        HNG_LOG_WARN(
            "cannot open kallsyms {}: {}; module symbol/page refresh disabled",
            kallsyms_path_, std::strerror(errno));
    }
    if (!page_watch.has_value()) {
        return;
    }
    writer_ = hng::BpfMapWriter::create(
        *page_watch,
        hng::BpfMapSpec{BPF_MAP_TYPE_HASH, sizeof(std::uint32_t),
                        sizeof(std::uint32_t), 8192},
        hng::BpfMapWriter::Options{true});
}

void ModuleTextWatch::seed() noexcept
{
    try {
        std::unordered_map<std::string, std::vector<hng::KallsymsEntry>> grouped;
        for (hng::KallsymsEntry& entry : hng::scan_kallsyms(kallsyms_.get())) {
            if (entry.module.empty()) {
                continue;
            }
            grouped[entry.module].push_back(std::move(entry));
        }
        for (const auto& [module, entries] : grouped) {
            write_pages(module, hng::text_pages(entries));
        }
        if (grouped.empty()) {
            HNG_LOG_WARN(
                "kallsyms seed found no module symbols; workqueue function "
                "names stay unknown and module page watch stays empty");
        }
        HNG_LOG_INFO(
            "module text seed: {} module(s), {} page(s) written, {} error(s)",
            grouped.size(), pages_written_.load(std::memory_order_relaxed),
            write_errors_.load(std::memory_order_relaxed));
    }
    catch (const std::exception& error) {
        HNG_LOG_WARN("module text seed failed: {}", error.what());
    }
}

void ModuleTextWatch::on_loaded(std::string_view module) noexcept
{
    if (module.empty()) {
        return;
    }
    try {
        const std::string name(module);
        const std::vector<hng::KallsymsEntry> entries =
            hng::scan_kallsyms(kallsyms_.get(), module);
        symbolizer_.add_symbols(module, entries);

        forget_pages(name);
        write_pages(name, hng::text_pages(entries));
        if (entries.empty()) {
            HNG_LOG_WARN(
                "kallsyms returned no symbols for module {}; page watch not "
                "updated (addresses masked?)",
                name);
            return;
        }
        HNG_LOG_INFO("module text added: {} ({} symbol(s))", name,
                     entries.size());
    }
    catch (const std::exception& error) {
        write_errors_.fetch_add(1, std::memory_order_relaxed);
        HNG_LOG_WARN("module text update failed: {}", error.what());
    }
    catch (...) {
        write_errors_.fetch_add(1, std::memory_order_relaxed);
        HNG_LOG_WARN("module text update failed with an unknown error");
    }
}

void ModuleTextWatch::on_unloaded(std::string_view module) noexcept
{
    try {
        const std::string name(module);
        symbolizer_.remove_module(module);
        forget_pages(name);
        HNG_LOG_INFO("module text removed: {}", name);
    }
    catch (...) {
        HNG_LOG_WARN("module text removal failed with an unknown error");
    }
}

const std::vector<std::uint32_t>* ModuleTextWatch::pages_of(
    std::string_view module) const noexcept
{
    const auto found = pages_.find(std::string(module));
    return found == pages_.end() ? nullptr : &found->second;
}

void ModuleTextWatch::forget_pages(const std::string& module) noexcept
{
    const auto found = pages_.find(module);
    if (found == pages_.end()) {
        return;
    }
    if (writer_ != nullptr) {
        for (std::uint32_t page : found->second) {
            const std::error_code error = writer_->erase(&page);
            if (error && error != std::errc::no_such_file_or_directory) {
                write_errors_.fetch_add(1, std::memory_order_relaxed);
                HNG_LOG_WARN("cannot erase module page: module {}, page {}, {}",
                             module, page, error.message());
            }
        }
    }
    pages_.erase(found);
}

void ModuleTextWatch::write_pages(
    const std::string& module, const std::vector<std::uint32_t>& pages) noexcept
{
    if (pages.empty()) {
        return;
    }
    bool truncated                  = false;
    std::vector<std::uint32_t> kept = limit_pages(pages, truncated);
    if (truncated) {
        truncated_.fetch_add(1, std::memory_order_relaxed);
        HNG_LOG_WARN("module text pages truncated: module {}, kept {}", module,
                     kept.size());
    }
    pages_.emplace(module, kept);

    if (writer_ == nullptr) {
        return;
    }
    for (std::uint32_t page : kept) {
        const std::error_code error = writer_->update(&page, &kPageMark);
        if (error) {
            write_errors_.fetch_add(1, std::memory_order_relaxed);
            HNG_LOG_WARN("cannot write module page: module {}, page {}, {}",
                         module, page, error.message());
            continue;
        }
        pages_written_.fetch_add(1, std::memory_order_relaxed);
    }
}

}  // namespace hng
