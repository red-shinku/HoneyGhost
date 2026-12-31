/**
 * @file skeleton_program_loader.hpp
 * @brief 单个 BPF 骨架对象的类型擦除生命周期设施
 * @note 仅供 agent/bpf_loader/src 内部使用；公共头不暴露 libbpf 类型。
 * @author red-shinku
 * @date 2026.12.04
 */

#ifndef HNG_BPF_LOADER_SKELETON_PROGRAM_LOADER_HPP_
#define HNG_BPF_LOADER_SKELETON_PROGRAM_LOADER_HPP_

#include "agent/bpf_loader/include/bpf_map.hpp"
#include "agent/bpf_loader/include/bpf_program_loader.hpp"

#include <bpf/libbpf.h>

#include <filesystem>
#include <functional>
#include <memory>
#include <string>

namespace hng::detail {

struct ProbePlan;

/**
 * @brief 单个骨架的类型擦除操作表
 * @details 各采集线只提供打开、加载、销毁与对象访问函数，生命周期与统计由
 *          SkeletonProgramLoader 统一实现。
 */
struct SkeletonProgramOps {
    /// 采集线名，写入 BpfProgramStats::line
    std::string line;
    /// 打开骨架；失败时返回 nullptr
    void* (*open)()                = nullptr;
    /// 加载骨架对象；0 为成功
    int (*load)(void*)             = nullptr;
    /// 销毁骨架及其全部资源
    void (*destroy)(void*)         = nullptr;
    /// 借用骨架持有的 bpf_object
    ::bpf_object* (*object)(void*) = nullptr;
    /// 加载后校验 map ABI；返回 false 或抛出异常均为失败
    std::function<bool(::bpf_object*)> validate_maps;
    /// 可选：按方案配置打开的骨架；在 load 前调用，失败时抛出异常
    std::function<void(void*, const ProbePlan&)> prepare;
};

/**
 * @brief 类型擦除的单个骨架加载器
 * @details 统一完成 open、探针预检、load、map 校验、attach、detach 与统计；
 *          不持线程、不消费事件。骨架资源由本对象独占。
 * @note 只允许 prepare() 一次；失败后可重新创建加载器再试。
 */
class SkeletonProgramLoader final : public BpfProgramLoader {
   public:
    /**
     * @brief 构造加载器
     * @param ops 骨架操作表；line、函数指针与校验回调均须有效
     * @param tracefs_root tracefs 根；为空时在 prepare() 中自动解析
     * @param kallsyms kallsyms 路径；为空时跳过 kprobe 预检
     */
    SkeletonProgramLoader(SkeletonProgramOps ops,
                          std::filesystem::path tracefs_root,
                          std::filesystem::path kallsyms);

    ~SkeletonProgramLoader() override;

    bool prepare() override;
    bool attach() override;
    void detach() noexcept override;

    BpfProgramState state() const noexcept override;
    BpfProgramStats stats() const noexcept override;

   private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

/**
 * @brief 按名称取已加载 bpf_object 的 map 借用视图
 * @param obj 已加载的 BPF 对象
 * @param name 骨架中的 map 名
 * @return map 视图；视图只在 obj 与 loader 存活期间有效
 * @throws std::system_error map 不存在或 fd 无效
 */
BpfMapView skeleton_map_view(::bpf_object* obj, const char* name);

/**
 * @brief 校验 map 的类型、键值大小与容量
 * @param view 被校验的 map 视图
 * @param expected 调用方期望的 map ABI
 * @param name 报错使用的 map 名
 * @throws std::system_error ABI 不符
 */
void require_map_spec(const BpfMapView& view, const BpfMapSpec& expected,
                      const char* name);

}  // namespace hng::detail

#endif  // HNG_BPF_LOADER_SKELETON_PROGRAM_LOADER_HPP_
