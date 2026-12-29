/**
 * @file probe_attach.cc
 * @brief 通过 tracefs 和 kallsyms 检测挂点，按方案关闭指定程序的自动加载并挂载其余探针。
 */

#include "agent/bpf_loader/src/probe_attach.hpp"

#include "agent/util/include/log.hpp"

#include <sys/stat.h>

#include <cerrno>
#include <cstring>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <unordered_set>

namespace hng::detail {
namespace {

bool tracepoint_available(const std::filesystem::path& events,
                          const std::string& name)
{
    const auto slash = name.find('/');
    if (slash == 0 || slash == std::string::npos || slash + 1 == name.size() ||
        name.find('/', slash + 1) != std::string::npos) {
        throw std::runtime_error("invalid tracepoint: " + name);
    }
    const auto id = events / name / "id";
    struct stat info{};
    if (::stat(id.c_str(), &info) != 0) {
        if (errno == ENOENT) {
            return false;
        }
        throw std::system_error(errno, std::generic_category(), id.string());
    }
    if (!S_ISREG(info.st_mode)) {
        throw std::runtime_error("invalid tracepoint id file: " + id.string());
    }
    std::ifstream input(id);
    int number = 0;
    char extra = 0;
    if (!(input >> number) || number <= 0 || (input >> extra) || !input.eof() ||
        input.bad()) {
        throw std::runtime_error("cannot read tracepoint id: " + id.string());
    }
    return true;
}

// 仅保留对象引用的符号；即使全部命中也须确认文件完整可读。
void check_symbols(const std::filesystem::path& path,
                   const std::map<std::string, std::string>& probes,
                   KernelCapabilities& caps)
{
    std::unordered_set<std::string> missing;
    for (const auto& probe : probes) {
        missing.insert(probe.second);
    }
    std::ifstream input(path);
    std::string line;
    bool any = false;
    while (std::getline(input, line)) {
        std::istringstream fields(line);
        std::string address, type, symbol;
        if (!(fields >> address >> type >> symbol) || type.size() != 1 ||
            address.find_first_not_of("0123456789abcdefABCDEF") !=
                std::string::npos) {
            throw std::runtime_error("invalid kallsyms entry in " +
                                     path.string());
        }
        any = true;
        if (type == "t" || type == "T" || type == "w" || type == "W") {
            missing.erase(symbol);
        }
    }
    if (!any || input.bad() || !input.eof()) {
        throw std::runtime_error("cannot read kallsyms: " + path.string());
    }
    for (const auto& [section, symbol] : probes) {
        caps.sections.at(section) = missing.count(symbol) == 0;
    }
}

}  // namespace

KernelCapabilities detect_capabilities(bpf_object* obj,
                                       const std::filesystem::path& tracefs_root,
                                       const std::filesystem::path& kallsyms)
{
    if (!obj) {
        throw std::invalid_argument("missing BPF object");
    }
    KernelCapabilities caps;
    std::map<std::string, std::string> probes;
    const auto events    = tracefs_root / "events";
    bool checked_events  = false;
    bpf_program* program = nullptr;
    bpf_object__for_each_program(program, obj)
    {
        const char* label = ::bpf_program__section_name(program);
        if (!label || !*label) {
            throw std::runtime_error("missing BPF program section");
        }
        const std::string section(label);
        auto [item, inserted] = caps.sections.emplace(section, true);
        if (!inserted) {
            continue;
        }
        const auto slash = section.find('/');
        const auto kind  = section.substr(0, slash);
        if (slash == std::string::npos || slash + 1 == section.size()) {
            throw std::runtime_error("invalid BPF section: " + section);
        }
        if (kind == "tracepoint") {
            if (!checked_events) {
                if (tracefs_root.empty() ||
                    !std::filesystem::is_directory(events)) {
                    throw std::runtime_error("missing tracefs events: " +
                                             events.string());
                }
                checked_events = true;
            }
            item->second =
                tracepoint_available(events, section.substr(slash + 1));
        }
        else if (kind == "kprobe" || kind == "kretprobe") {
            auto symbol = section.substr(slash + 1);
            symbol      = symbol.substr(0, symbol.find('+'));
            if (symbol.empty() || symbol.find('/') != std::string::npos) {
                throw std::runtime_error("invalid kprobe: " + section);
            }
            probes.emplace(section, symbol);
        }
        else {
            throw std::runtime_error("unsupported BPF section: " + section);
        }
    }
    if (!probes.empty() && !kallsyms.empty()) {
        check_symbols(kallsyms, probes, caps);
    }
    return caps;
}

std::size_t apply_probe_plan(bpf_object* obj, const ProbePlan& plan)
{
    if (!obj || !plan.error.empty()) {
        throw std::invalid_argument(obj ? plan.error : "missing BPF object");
    }
    std::size_t skipped  = 0;
    bpf_program* program = nullptr;
    bpf_object__for_each_program(program, obj)
    {
        const char* section = ::bpf_program__section_name(program);
        const auto reason   = plan.disabled.find(section);
        if (reason == plan.disabled.end()) {
            if (!::bpf_program__autoload(program)) {
                throw std::runtime_error(
                    std::string("unexpected disabled program: ") + section);
            }
            continue;
        }
        if (plan.enabled() && ::bpf_program__autoload(program)) {
            const int result = ::bpf_program__set_autoload(program, false);
            if (result != 0) {
                throw std::system_error(
                    -result, std::generic_category(),
                    std::string("cannot disable program: ") + section);
            }
        }
        HNG_LOG_WARN("disabling probe {}: {}", section, reason->second);
        ++skipped;
    }
    return skipped;
}

int attach_programs(bpf_object* obj, std::vector<bpf_link*>& links)
{
    if (!obj) {
        return 0;
    }
    int failures         = 0;
    bpf_program* program = nullptr;
    bpf_object__for_each_program(program, obj)
    {
        if (!::bpf_program__autoload(program)) {
            continue;
        }
        bpf_link* link = ::bpf_program__attach(program);
        if (!link) {
            ++failures;
            HNG_LOG_ERROR("probe {} attach failed: {}",
                          ::bpf_program__section_name(program),
                          std::strerror(errno));
            continue;
        }
        links.push_back(link);
    }
    return failures;
}

}  // namespace hng::detail
