/**
 * @file kallsyms.hpp
 * @brief /proc/kallsyms 的解析、按模块过滤与 text 页提取。
 */
#ifndef HNG_SEMANTIC_SRC_KALLSYMS_HPP_
#define HNG_SEMANTIC_SRC_KALLSYMS_HPP_

#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

namespace hng {

/// @brief kallsyms 的一行：地址、类型、符号名与所属模块。
struct KallsymsEntry {
    std::uint64_t address = 0;  ///< 符号地址
    char type             = 0;  ///< 类型列首字符；t/T/w/W 为 text
    std::string name;           ///< 符号名
    std::string module;         ///< 模块名；核心符号为空
};

/**
 * @brief 从已打开的 kallsyms 文件重读并解析符号行。
 * @param file 已打开的文件；为空时返回空
 * @param only_module 非空时只返回该模块的符号
 * @return 按文件顺序的符号条目；地址为 0 的行跳过
 * @note 扫描前 rewind，因此同一句柄可反复调用；读中断时保留已解析条目并记
 *       WARN，不抛异常。
 * @note 地址可见性由 fopen 时的凭据决定（内核在 open 时缓存），运行期复用
 *       初始化阶段打开的句柄才能在丢权能后仍读到地址。
 */
std::vector<KallsymsEntry> scan_kallsyms(std::FILE* file,
                                         std::string_view only_module = {});

/**
 * @brief 打开路径并扫描一次符号行。
 * @param path kallsyms 路径
 * @param only_module 非空时只返回该模块的符号
 * @return 符号条目；文件打不开时为空
 * @see scan_kallsyms
 */
std::vector<KallsymsEntry> read_kallsyms(const std::string& path,
                                         std::string_view only_module = {});

/**
 * @brief 从符号条目提取模块 text 页号。
 * @param entries 符号条目
 * @return type 为 t/T/w/W 的地址页号（地址 >> 12），去重升序；不截断
 * @note 截断上限由关注表写入方负责
 */
std::vector<std::uint32_t> text_pages(const std::vector<KallsymsEntry>& entries);

}  // namespace hng

#endif  // HNG_SEMANTIC_SRC_KALLSYMS_HPP_
