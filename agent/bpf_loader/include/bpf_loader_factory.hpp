/**
 * @file bpf_loader_factory.hpp
 * @brief BPF 程序加载器的唯一构造入口。
 */

#ifndef HNG_BPF_LOADER_INCLUDE_BPF_LOADER_FACTORY_HPP_
#define HNG_BPF_LOADER_INCLUDE_BPF_LOADER_FACTORY_HPP_

#include "agent/bpf_loader/include/io_uring_probe_loader.hpp"
#include "agent/bpf_loader/include/kthread_probe_loader.hpp"
#include "agent/bpf_loader/include/net_probe_loader.hpp"
#include "agent/bpf_loader/include/syscall_probe_loader.hpp"
#include "agent/bpf_loader/include/umh_probe_loader.hpp"
#include "agent/bpf_loader/include/workqueue_probe_loader.hpp"

#include <filesystem>
#include <memory>
#include <utility>

namespace hng {

/**
 * @brief 加载器使用的文件系统路径
 * @details tracefs_root 为空时由 loader 在 prepare() 中自动解析；
 *          kallsyms 为空或不可读时跳过 kprobe 预检并保持全部探针启用。
 */
struct BpfLoaderPaths {
    /// tracefs 根
    std::filesystem::path tracefs_root;
    /// 内核符号表；用于 kprobe/kretprobe 预检
    std::filesystem::path kallsyms = "/proc/kallsyms";

    BpfLoaderPaths()               = default;

    /// @brief 仅指定 tracefs 根；kallsyms 保持默认路径
    BpfLoaderPaths(std::filesystem::path tracefs)
        : tracefs_root(std::move(tracefs))
    {
    }

    /// @brief 同时指定 tracefs 根与 kallsyms 路径
    BpfLoaderPaths(std::filesystem::path tracefs, std::filesystem::path symbols)
        : tracefs_root(std::move(tracefs)), kallsyms(std::move(symbols))
    {
    }
};

/// @brief BPF 程序加载器工厂
class BpfLoaderFactory {
   public:
    /**
     * @brief 构造系统调用采集骨架的加载器
     * @param paths tracefs 与 kallsyms 路径
     * @return 尚未准备的 loader
     */
    static std::unique_ptr<SyscallProbeLoader> create_syscall_probe(
        BpfLoaderPaths paths = {});

    /**
     * @brief 构造内核线程采集骨架的加载器
     * @param paths tracefs 与 kallsyms 路径
     * @return 尚未准备的 loader
     */
    static std::unique_ptr<KthreadProbeLoader> create_kthread_probe(
        BpfLoaderPaths paths = {});

    /**
     * @brief 构造 io_uring 采集骨架的加载器
     * @param paths tracefs 与 kallsyms 路径
     * @return 尚未准备的 loader
     */
    static std::unique_ptr<IoUringProbeLoader> create_io_uring_probe(
        BpfLoaderPaths paths = {});

    /**
     * @brief 构造 workqueue 采集骨架的加载器
     * @param paths tracefs 与 kallsyms 路径
     * @return 尚未准备的 loader
     */
    static std::unique_ptr<WorkqueueProbeLoader> create_workqueue_probe(
        BpfLoaderPaths paths = {});

    /**
     * @brief 构造 net 采集骨架的加载器
     * @param paths tracefs 与 kallsyms 路径
     * @return 尚未准备的 loader
     */
    static std::unique_ptr<NetProbeLoader> create_net_probe(
        BpfLoaderPaths paths = {});

    /**
     * @brief 构造 umh 采集骨架的加载器
     * @param paths tracefs 与 kallsyms 路径
     * @return 尚未准备的 loader
     * @note kprobe 符号缺失时由 kallsyms 预检关闭对应程序
     */
    static std::unique_ptr<UmhProbeLoader> create_umh_probe(
        BpfLoaderPaths paths = {});

    BpfLoaderFactory() = delete;
};

}  // namespace hng

#endif  // HNG_BPF_LOADER_INCLUDE_BPF_LOADER_FACTORY_HPP_
