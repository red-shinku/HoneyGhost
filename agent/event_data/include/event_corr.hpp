/**
 * @file event_corr.hpp
 * @brief 随事件下发的关联块：用户态镜像与窄化入口。
 * @details 取值与 kernel/uapi/events/event_corr.h 的 enum corr_kind /
 * enum corr_match_type 同值；proto 的同名枚举亦取同一组数值。
 */
#ifndef HNG_EVENT_CORR_HPP_
#define HNG_EVENT_CORR_HPP_

#include <cstdint>

#include "agent/event_data/include/process_identity.hpp"
#include "kernel/uapi/events/event_corr.h"

namespace hng {

/**
 * @brief 关联令牌的种类。
 * @details 令牌不透明，用户态只当 join 键使用，不解析其内部结构。
 * @see EventCorr, ToCorrKind
 */
enum class CorrKind : uint8_t {
    NONE          = 0,  ///< 无关联
    WORK_ITEM     = 1,  ///< workqueue 工作项
    IO_URING_REQ  = 2,  ///< io_uring 请求
    IO_URING_RING = 3,  ///< io_uring 环
    KTASK         = 4,  ///< 内核线程任务
    SOCKET        = 5,  ///< 套接字
    UMH           = 6   ///< 用户态辅助程序请求
};

/**
 * @brief 关联块的匹配方式。
 * @details 表示令牌是怎样命中的，供下游判断关联可信度。
 * @see EventCorr, ToCorrMatchType
 */
enum class CorrMatchType : uint8_t {
    NONE       = 0,  ///< 无令牌
    OBJECT     = 1,  ///< 内核稳定身份命中并复核通过
    PTR        = 2,  ///< 指针键命中且多字段交叉校验通过
    GENERATION = 3,  ///< 指针键命中且状态、代际、时刻校验通过
    TASK       = 4,  ///< 任务本地存储的令牌栈命中
    SOFT_TIME  = 5,  ///< 只有时间窗与内容哈希的软匹配
    ORPHAN     = 6   ///< 未命中，仅提交发起者快照或什么都没有
};

static_assert(static_cast<int>(CorrKind::NONE) == CORR_KIND_NONE,
              "CorrKind::NONE must equal CORR_KIND_NONE");
static_assert(static_cast<int>(CorrKind::WORK_ITEM) == CORR_KIND_WORK_ITEM,
              "CorrKind::WORK_ITEM must equal CORR_KIND_WORK_ITEM");
static_assert(static_cast<int>(CorrKind::IO_URING_REQ) == CORR_KIND_IO_URING_REQ,
              "CorrKind::IO_URING_REQ must equal CORR_KIND_IO_URING_REQ");
static_assert(static_cast<int>(CorrKind::IO_URING_RING) ==
                  CORR_KIND_IO_URING_RING,
              "CorrKind::IO_URING_RING must equal CORR_KIND_IO_URING_RING");
static_assert(static_cast<int>(CorrKind::KTASK) == CORR_KIND_KTASK,
              "CorrKind::KTASK must equal CORR_KIND_KTASK");
static_assert(static_cast<int>(CorrKind::SOCKET) == CORR_KIND_SOCKET,
              "CorrKind::SOCKET must equal CORR_KIND_SOCKET");
static_assert(static_cast<int>(CorrKind::UMH) == CORR_KIND_UMH,
              "CorrKind::UMH must equal CORR_KIND_UMH");

static_assert(static_cast<int>(CorrMatchType::NONE) == CORR_MATCH_NONE,
              "CorrMatchType::NONE must equal CORR_MATCH_NONE");
static_assert(static_cast<int>(CorrMatchType::OBJECT) == CORR_MATCH_OBJECT,
              "CorrMatchType::OBJECT must equal CORR_MATCH_OBJECT");
static_assert(static_cast<int>(CorrMatchType::PTR) == CORR_MATCH_PTR,
              "CorrMatchType::PTR must equal CORR_MATCH_PTR");
static_assert(static_cast<int>(CorrMatchType::GENERATION) ==
                  CORR_MATCH_GENERATION,
              "CorrMatchType::GENERATION must equal CORR_MATCH_GENERATION");
static_assert(static_cast<int>(CorrMatchType::TASK) == CORR_MATCH_TASK,
              "CorrMatchType::TASK must equal CORR_MATCH_TASK");
static_assert(static_cast<int>(CorrMatchType::SOFT_TIME) == CORR_MATCH_SOFT_TIME,
              "CorrMatchType::SOFT_TIME must equal CORR_MATCH_SOFT_TIME");
static_assert(static_cast<int>(CorrMatchType::ORPHAN) == CORR_MATCH_ORPHAN,
              "CorrMatchType::ORPHAN must equal CORR_MATCH_ORPHAN");

/**
 * @brief 把内核记录的关联种类窄化到强类型枚举。
 * @param value 事件关联块里的 __u16 类别值。
 * @return 0..6 返回对应种类；越界值回退 CorrKind::NONE。
 */
constexpr CorrKind ToCorrKind(uint16_t value)
{
    switch (value) {
        case static_cast<uint16_t>(CorrKind::NONE):
            return CorrKind::NONE;
        case static_cast<uint16_t>(CorrKind::WORK_ITEM):
            return CorrKind::WORK_ITEM;
        case static_cast<uint16_t>(CorrKind::IO_URING_REQ):
            return CorrKind::IO_URING_REQ;
        case static_cast<uint16_t>(CorrKind::IO_URING_RING):
            return CorrKind::IO_URING_RING;
        case static_cast<uint16_t>(CorrKind::KTASK):
            return CorrKind::KTASK;
        case static_cast<uint16_t>(CorrKind::SOCKET):
            return CorrKind::SOCKET;
        case static_cast<uint16_t>(CorrKind::UMH):
            return CorrKind::UMH;
    }
    return CorrKind::NONE;
}

/**
 * @brief 把内核记录的匹配方式窄化到强类型枚举。
 * @param value 事件关联块里的 __u8 匹配方式。
 * @return 0..6 返回对应方式；越界值回退 CorrMatchType::NONE。
 */
constexpr CorrMatchType ToCorrMatchType(uint8_t value)
{
    switch (value) {
        case static_cast<uint8_t>(CorrMatchType::NONE):
            return CorrMatchType::NONE;
        case static_cast<uint8_t>(CorrMatchType::OBJECT):
            return CorrMatchType::OBJECT;
        case static_cast<uint8_t>(CorrMatchType::PTR):
            return CorrMatchType::PTR;
        case static_cast<uint8_t>(CorrMatchType::GENERATION):
            return CorrMatchType::GENERATION;
        case static_cast<uint8_t>(CorrMatchType::TASK):
            return CorrMatchType::TASK;
        case static_cast<uint8_t>(CorrMatchType::SOFT_TIME):
            return CorrMatchType::SOFT_TIME;
        case static_cast<uint8_t>(CorrMatchType::ORPHAN):
            return CorrMatchType::ORPHAN;
    }
    return CorrMatchType::NONE;
}

/**
 * @brief 事件与发起者之间的关联块。
 * @details id 为 0 表示无关联；initiator 是发起者身份快照，{0,0} 表示
 * 未知；令牌不透明，用户态只当 join 键使用，不解析其内部结构。
 * @note parentId 是直接父项的 corr.id，不是进程 ppid，0 表示无父项；
 *       父项与本事件同 TYPE。
 */
struct EventCorr {
    uint64_t id             = 0;  ///< 关联令牌；0 表示无关联
    uint64_t parentId       = 0;  ///< 直接父项的 corr.id；0 表示无父项
    CorrKind kind           = CorrKind::NONE;       ///< 令牌种类
    CorrMatchType matchType = CorrMatchType::NONE;  ///< 关联依据
    hng::Process initiator{};  ///< 发起者身份快照；{0,0} 表示未知
};

}  // namespace hng

#endif  // HNG_EVENT_CORR_HPP_
