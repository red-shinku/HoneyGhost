/**
 * @file kallsyms.cc
 * @brief kallsyms 行解析与 text 页提取实现。
 */
#include "agent/semantic/src/kallsyms.hpp"

#include "agent/util/include/log.hpp"

#include <sys/types.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <utility>

namespace {

/// @brief 跳过行内空白
const char* skip_space(const char* cursor)
{
    while (*cursor == ' ' || *cursor == '\t') {
        ++cursor;
    }
    return cursor;
}

/**
 * @brief 解析一行 "addr type name[ [module]]"。
 * @param line 行起始；内容会被就地截断
 * @param[out] entry 解析结果
 * @return 字段齐全且地址非 0 时为 true
 */
bool parse_line(char* line, hng::KallsymsEntry& entry)
{
    errno                            = 0;
    char* end                        = nullptr;
    const unsigned long long address = std::strtoull(line, &end, 16);
    if (end == line || address == 0) {
        return false;
    }
    const char* cursor = skip_space(end);

    const char type    = *cursor;
    if (type == '\0') {
        return false;
    }
    cursor                 = skip_space(cursor + 1);

    const char* name_begin = cursor;
    while (*cursor != '\0' && *cursor != ' ' && *cursor != '\t' &&
           *cursor != '\n') {
        ++cursor;
    }
    if (cursor == name_begin) {
        return false;
    }
    std::string name(name_begin, static_cast<std::size_t>(cursor - name_begin));

    cursor = skip_space(cursor);
    std::string module;
    if (*cursor == '[') {
        const char* module_begin = cursor + 1;
        const char* module_end   = std::strchr(module_begin, ']');
        if (module_end != nullptr) {
            module.assign(module_begin,
                          static_cast<std::size_t>(module_end - module_begin));
        }
    }

    entry.address = address;
    entry.type    = type;
    entry.name    = std::move(name);
    entry.module  = std::move(module);
    return true;
}

}  // namespace

namespace hng {

std::vector<KallsymsEntry> scan_kallsyms(std::FILE* file,
                                         std::string_view only_module)
{
    std::vector<KallsymsEntry> entries;
    if (file == nullptr) {
        return entries;
    }

    std::rewind(file);
    char* line           = nullptr;
    std::size_t capacity = 0;
    ssize_t length       = 0;
    while ((length = ::getline(&line, &capacity, file)) > 0) {
        KallsymsEntry entry;
        if (!parse_line(line, entry)) {
            continue;
        }
        if (!only_module.empty() && entry.module != only_module) {
            continue;
        }
        entries.push_back(std::move(entry));
    }
    std::free(line);

    if (std::ferror(file) != 0) {
        HNG_LOG_WARN("kallsyms read interrupted after {} entries",
                     entries.size());
        std::clearerr(file);
    }
    return entries;
}

std::vector<KallsymsEntry> read_kallsyms(const std::string& path,
                                         std::string_view only_module)
{
    std::FILE* file = std::fopen(path.c_str(), "r");
    if (file == nullptr) {
        return {};
    }
    std::vector<KallsymsEntry> entries = scan_kallsyms(file, only_module);
    std::fclose(file);
    return entries;
}

std::vector<std::uint32_t> text_pages(const std::vector<KallsymsEntry>& entries)
{
    std::vector<std::uint32_t> pages;
    pages.reserve(entries.size());
    for (const KallsymsEntry& entry : entries) {
        if (entry.address == 0) {
            continue;
        }
        if (entry.type != 't' && entry.type != 'T' && entry.type != 'w' &&
            entry.type != 'W') {
            continue;
        }
        pages.push_back(static_cast<std::uint32_t>(entry.address >> 12));
    }
    std::sort(pages.begin(), pages.end());
    pages.erase(std::unique(pages.begin(), pages.end()), pages.end());
    return pages;
}

}  // namespace hng
