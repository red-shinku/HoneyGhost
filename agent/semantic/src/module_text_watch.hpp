/**
 * @file module_text_watch.hpp
 * @brief 模块符号字典与 workqueue text 页关注表的维护。
 * @details 把模块加载/卸载变成两件事：刷新 func_id → 符号字典，把模块 text
 *          符号所在页写入关注表；启动时全量播种一次。
 * @note 只在 semantic 线程使用；seed 在语义线程启动前调用，与回调不并发。
 */
#ifndef HNG_SEMANTIC_SRC_MODULE_TEXT_WATCH_HPP_
#define HNG_SEMANTIC_SRC_MODULE_TEXT_WATCH_HPP_

#include "agent/bpf_loader/include/bpf_map.hpp"
#include "agent/bpf_loader/include/bpf_map_writer.hpp"
#include "agent/semantic/src/function_symbolizer.hpp"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace hng {

/**
 * @brief 模块符号与 workqueue 关注页的维护者。
 * @details 符号来自 kallsyms；页只取 text 符号的地址 >> 12，去重升序，
 *          每模块最多登记 512 页。
 * @note 三个事件入口都不抛异常，失败只记 WARN 并计数；构造在给了关注表时
 *       校验 map ABI，失败抛 std::system_error。
 */
class ModuleTextWatch {
   public:
    /**
     * @brief 绑定关注表并打开 kallsyms。
     * @param page_watch 目标 map；为空表示只维护符号字典、不写表
     * @param kallsyms_path 符号来源路径
     * @note 句柄在这里打开并在对象生命周期内复用：内核按 open 时的凭据缓存
     *       地址可见性，因此构造必须发生在进程丢权能之前。
     * @throws std::system_error page_watch 非空且 map ABI 不符
     */
    ModuleTextWatch(std::optional<hng::BpfMapView> page_watch,
                    std::string kallsyms_path = "/proc/kallsyms");

    /// @brief 扫描全量符号，把已加载模块的 text 页写入关注表
    void seed() noexcept;

    /// @brief 模块加载：刷新符号并写页
    void on_loaded(std::string_view module) noexcept;

    /// @brief 模块卸载：删符号并删页
    void on_unloaded(std::string_view module) noexcept;

    /// @brief 与 workqueue 语义线共用的符号字典
    hng::FunctionSymbolizer& symbolizer() noexcept { return symbolizer_; }

    /**
     * @brief 已登记的页
     * @param module 模块名
     * @return 页集合；未登记时返回 nullptr
     */
    const std::vector<std::uint32_t>* pages_of(
        std::string_view module) const noexcept;

   private:
    /// @brief 删除登记页并清登记；未登记时无操作
    void forget_pages(const std::string& module) noexcept;

    /// @brief 截断后登记并写页；空集合不登记
    void write_pages(const std::string& module,
                     const std::vector<std::uint32_t>& pages) noexcept;

    std::unique_ptr<hng::BpfMapWriter> writer_;
    std::string kallsyms_path_;
    hng::FunctionSymbolizer symbolizer_;
    /// kallsyms 句柄；扫描前 rewind，地址可见性沿用打开时的凭据
    std::unique_ptr<std::FILE, int (*)(std::FILE*)> kallsyms_;
    /// 模块 → 已登记页；只在 semantic 线程读写
    std::unordered_map<std::string, std::vector<std::uint32_t>> pages_;
    std::atomic<std::uint64_t> pages_written_{0};
    std::atomic<std::uint64_t> write_errors_{0};
    std::atomic<std::uint64_t> truncated_{0};
};

}  // namespace hng

#endif  // HNG_SEMANTIC_SRC_MODULE_TEXT_WATCH_HPP_
