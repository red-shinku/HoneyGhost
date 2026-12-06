/**
 * @file io_uring_probe_loader.hpp
 * @brief io_uring 采集骨架的 BPF 程序加载器。
 * @details 公共头不暴露骨架或 libbpf 类型；map fd 由 loader 持有。
 * @author red_shinku
 * @date 2026.12.07
 */
#ifndef HNG_BPF_LOADER_INCLUDE_IO_URING_PROBE_LOADER_HPP_
#define HNG_BPF_LOADER_INCLUDE_IO_URING_PROBE_LOADER_HPP_

#include "agent/bpf_loader/include/bpf_program_loader.hpp"
#include "agent/bpf_loader/include/io_uring_probe_maps.hpp"

#include <memory>

namespace hng {

/**
 * @brief io_uring 骨架的加载器。
 * @details 管理骨架、探针链接与采集所需 map；map 视图只在 loader 存活且
 *          已 prepare() 后有效。目标内核缺少 io_uring tracepoint 时由通用
 *          tracepoint 预检关闭对应程序，加载器仍可 prepared/attached。
 */
class IoUringProbeLoader final : public BpfProgramLoader {
   public:
    ~IoUringProbeLoader() override;

    /// @brief 打开、跳过缺失探针、加载并校验采集 map
    bool prepare() override;
    /// @brief 挂载全部 autoload 程序
    bool attach() override;
    /// @brief 销毁全部程序链接；幂等
    void detach() noexcept override;

    BpfProgramState state() const noexcept override;
    BpfProgramStats stats() const noexcept override;

    /**
     * @brief 采集与配置所需 map 视图的快照
     * @return 值对象；视图只在 loader 存活期间有效
     * @throws std::logic_error prepare() 尚未成功
     */
    IoUringProbeMaps maps() const;

   private:
    struct Impl;
    explicit IoUringProbeLoader(std::unique_ptr<Impl> impl);
    friend class BpfLoaderFactory;

    std::unique_ptr<Impl> impl_;
};

}  // namespace hng

#endif  // HNG_BPF_LOADER_INCLUDE_IO_URING_PROBE_LOADER_HPP_
