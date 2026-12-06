/**
 * @file runtime_packaging.hpp
 * @brief 语义事件 → RuntimeEvent 的组装
 * @author red-shinku
 * @date 2026.10.10
 */
#ifndef HNG_RUNTIME_PACKAGING_HPP_
#define HNG_RUNTIME_PACKAGING_HPP_

#include "agent/event_data/include/runtime_event.hpp"
#include "agent/runtime_engine/src/attribution_service.hpp"

/**
 * @brief 把语义事件组装成 RuntimeEvent
 * @details 无状态、与队列和线程无关的纯转换：进程身份取事件头的
 * (pid, pid_start_time)，父进程取 (ppid, ppid_start_time)，事件来源与语义
 * 子类型取事件头，归属取调用方给出的快照，载荷按值搬运。
 */
class RuntimePackaging {
   public:
    /// @brief 系统调用语义事件 → RuntimeEvent
    /// @param src 语义事件；右值搬入产物
    /// @param subject 主体归属快照，填入 roleID/roleLabel/contextID/exe
    /// @param origin 发起者归属快照，填入 originRoleID/originRoleLabel/
    ///               originContextID；corr 仍原样取事件头，不由它反推
    static hng::RuntimeEvent pack(hng::syscall_semantic_data src,
                                  const AttributionSnapshot& subject,
                                  const AttributionSnapshot& origin);

    /// @brief io_uring 语义事件 → RuntimeEvent
    /// @param src 语义事件；右值搬入产物
    /// @param subject 主体归属快照
    /// @param origin 发起者归属快照
    static hng::RuntimeEvent pack(hng::io_uring_semantic_data src,
                                  const AttributionSnapshot& subject,
                                  const AttributionSnapshot& origin);

    /// @brief workqueue 语义事件 → RuntimeEvent
    /// @param src 语义事件；右值搬入产物
    /// @param subject 主体归属快照
    /// @param origin 发起者归属快照
    static hng::RuntimeEvent pack(hng::workqueue_semantic_data src,
                                  const AttributionSnapshot& subject,
                                  const AttributionSnapshot& origin);

    /// @brief 内核线程语义事件 → RuntimeEvent
    /// @param src 语义事件；右值搬入产物
    /// @param subject 主体归属快照；内核线程恒为空快照（0/0、exe 为空）
    /// @param origin 发起者归属快照，填入 originRoleID/originRoleLabel/
    ///               originContextID；corr 仍原样取事件头，不由它反推
    static hng::RuntimeEvent pack(hng::kthread_semantic_data src,
                                  const AttributionSnapshot& subject,
                                  const AttributionSnapshot& origin);

    /// @brief 网络语义事件 → RuntimeEvent
    /// @param src 语义事件；右值搬入产物
    /// @param subject 主体归属快照
    /// @param origin 发起者归属快照
    static hng::RuntimeEvent pack(hng::net_semantic_data src,
                                  const AttributionSnapshot& subject,
                                  const AttributionSnapshot& origin);

    /// @brief 用户态辅助程序语义事件 → RuntimeEvent
    /// @param src 语义事件；右值搬入产物
    /// @param subject 主体归属快照
    /// @param origin 发起者归属快照
    static hng::RuntimeEvent pack(hng::umh_semantic_data src,
                                  const AttributionSnapshot& subject,
                                  const AttributionSnapshot& origin);
};

#endif  // HNG_RUNTIME_PACKAGING_HPP_
