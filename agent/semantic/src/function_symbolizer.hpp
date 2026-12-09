/**
 * @file function_symbolizer.hpp
 * @brief 按 func_id 反查内核函数符号。
 * @details 内核只下发布置混合后的 func_id；用户态用同一个混合函数建立
 *          func_id → symbol 字典，并随模块加载/卸载增量刷新。
 */
#ifndef HNG_SEMANTIC_INCLUDE_FUNCTION_SYMBOLIZER_HPP_
#define HNG_SEMANTIC_INCLUDE_FUNCTION_SYMBOLIZER_HPP_

#include "agent/semantic/src/kallsyms.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace hng {

/**
 * @brief 函数指针混合值到符号名的字典。
 * @details 构造时读全量 kallsyms；模块加载时经 add_symbols 追加，卸载时经
 *          remove_module 删除。解析失败时字典为空，调用方退回十六进制。
 * @note 只在 semantic 线程读写，构造除外；不加锁。
 */
class FunctionSymbolizer {
   public:
    /**
     * @brief 读取 kallsyms 并建立字典。
     * @param path kallsyms 路径；默认 /proc/kallsyms
     * @note 地址为 0（kptr_restrict）的行跳过，字典允许为空
     */
    explicit FunctionSymbolizer(const std::string& path = "/proc/kallsyms");

    /**
     * @brief 反查符号名。
     * @param func_id 内核下发的混合函数标识。
     * @return 符号名；未命中时返回空串。
     */
    std::string resolve(std::uint64_t func_id) const;

    /// @brief 字典是否非空
    bool empty() const noexcept { return symbols_.empty(); }

    /**
     * @brief 登记一个模块的符号。
     * @param module 模块名；空串忽略
     * @param entries 该模块的 kallsyms 条目
     * @note 同一模块重复登记时覆盖旧符号；地址为 0 的条目跳过
     */
    void add_symbols(std::string_view module,
                     const std::vector<KallsymsEntry>& entries);

    /**
     * @brief 删除一个模块登记的符号。
     * @param module 模块名；未登记时无操作
     */
    void remove_module(std::string_view module);

   private:
    std::unordered_map<std::uint64_t, std::string> symbols_;
    /// 模块 → 已写入的 func_id，供卸载时删除
    std::unordered_map<std::string, std::vector<std::uint64_t>> modules_;
};

}  // namespace hng

#endif  // HNG_SEMANTIC_INCLUDE_FUNCTION_SYMBOLIZER_HPP_
