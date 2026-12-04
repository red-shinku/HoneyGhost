/**
 * @file runtime_draft.hpp
 * @brief 一条待分发的事件及其派生决策。
 */

#ifndef HNG_RUNTIME_ENGINE_RUNTIME_DRAFT_HPP_
#define HNG_RUNTIME_ENGINE_RUNTIME_DRAFT_HPP_

#include "agent/context_maintainer/include/context_maintainer_decision.hpp"
#include "agent/event_data/include/runtime_event.hpp"

/// @brief 一条待分发的事件，及本条事件引发的 context 派生决策
struct RuntimeDraft {
    hng::RuntimeEvent event;  ///< 已填齐运行时信息快照的事件
    ContextDeriveDecision
        decision;  ///< 本条事件的派生决策；无决策时 kind 为 NONE
};

#endif  // HNG_RUNTIME_ENGINE_RUNTIME_DRAFT_HPP_
