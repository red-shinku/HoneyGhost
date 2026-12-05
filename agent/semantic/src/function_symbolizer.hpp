/**
 * @file function_symbolizer.hpp
 * @brief 按 func_id 反查内核函数符号。
 * @details 内核只下发布置混合后的 func_id；用户态启动时扫描 kallsyms，
 *          用同一个混合函数建立 func_id → symbol 字典。
 */
#ifndef HNG_SEMANTIC_FUNCTION_SYMBOLIZER_HPP_
#define HNG_SEMANTIC_FUNCTION_SYMBOLIZER_HPP_

#include <cstdint>
#include <string>
#include <unordered_map>

namespace hng {

/**
 * @brief 函数指针混合值到符号名的只读字典。
 * @note 构造时读取一次 kallsyms；读取失败时字典为空，调用方退回十六进制。
 */
class FunctionSymbolizer {
   public:
    /**
     * @brief 读取 kallsyms 并建立字典。
     * @param path kallsyms 路径；默认 /proc/kallsyms
     * @note 地址为 0（kptr_restrict）的行跳过，字典允许为空。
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

   private:
    std::unordered_map<std::uint64_t, std::string> symbols_;
};

}  // namespace hng

#endif  // HNG_SEMANTIC_FUNCTION_SYMBOLIZER_HPP_
