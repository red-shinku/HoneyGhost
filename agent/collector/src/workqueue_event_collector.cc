/**
 * @file workqueue_event_collector.cc
 * @brief workqueue 事件采集线：ringbuf 消费与按 type/subtype 解析记录。
 * @author red_shinku
 * @date 2026.12.05
 */
#include "agent/collector/src/collector.hpp"
#include "agent/collector/src/record_reader.hpp"

#include "agent/bpf_loader/include/bpf_map_reader.hpp"
#include "agent/bpf_loader/include/bpf_ringbuf_reader.hpp"

#include <cerrno>
#include <cstdint>
#include <memory>
#include <utility>

namespace hng::detail {
/** @brief workqueue 采集线持有的 ringbuf 与统计 map 资源。 */
struct WorkqueueCollectorState {
    std::unique_ptr<RingBufferReader> ring;
    std::unique_ptr<BpfMapReader> reserve_failures;
};
}  // namespace hng::detail

WorkqueueEventCollector::WorkqueueEventCollector(
    hng::EventChannelWriter<workqueue_event>& sink, hng::WorkqueueProbeMaps maps)
    : workqueue_sink(sink), maps_(std::move(maps))
{
}

WorkqueueEventCollector::~WorkqueueEventCollector() = default;

/**
 * @brief 按 type/subtype 解析一条 ringbuf 记录并放入输出通道。
 * @note 本线只接受 type 为 HNG_EVENT_WORKQUEUE 的记录；域不符、未知
 *       subtype、长度不符或不足一个头都计入 malformed 并丢弃。
 */
int WorkqueueEventCollector::handle_rb_event(void* ctx, const void* data,
                                             std::size_t data_sz) noexcept
{
    if (!ctx || !data) {
        return -EINVAL;
    }
    auto* self = static_cast<WorkqueueEventCollector*>(ctx);
    workqueue_event event{};
    if (!hng::detail::CopyRecord(data, data_sz, hng::EventType::WORKQUEUE_EVENT,
                                 event)) {
        self->mark_malformed();
        return 0;
    }
    self->workqueue_sink.push(event);
    self->mark_consumed();
    return 0;
}

bool WorkqueueEventCollector::prepare()
{
    if (state_) {
        return false;
    }

    try {
        auto ring = hng::RingBufferReader::create(
            maps_.events_ringbuf(), &WorkqueueEventCollector::handle_rb_event,
            this);
        const hng::BpfMapView reserve_view = maps_.reserve_failures_map();
        auto reserve_failures =
            hng::BpfMapReader::create(reserve_view, reserve_view.spec());

        auto candidate = std::make_unique<hng::detail::WorkqueueCollectorState>();
        candidate->ring             = std::move(ring);
        candidate->reserve_failures = std::move(reserve_failures);
        state_                      = std::move(candidate);
        return true;
    }
    catch (...) {
        return false;
    }
}

int WorkqueueEventCollector::consume(std::size_t budget)
{
    if (!state_) {
        return 0;
    }
    const int consumed = state_->ring->consume(budget);
    if (consumed < 0) {
        mark_consume_error();
    }
    return consumed;
}

int WorkqueueEventCollector::epoll_fd() const noexcept
{
    if (!state_) {
        return -1;
    }
    return state_->ring->epoll_fd();
}

const char* WorkqueueEventCollector::name() const noexcept { return "workqueue"; }

hng::CollectorLineStats WorkqueueEventCollector::stats() const
{
    hng::CollectorLineStats snapshot;
    snapshot.line             = name();
    snapshot.consumed         = consumed();
    snapshot.consume_errors   = consume_errors();
    snapshot.malformed        = malformed();
    snapshot.channel_dropped  = workqueue_sink.dropped();
    snapshot.channel_rejected = workqueue_sink.rejected();
    snapshot.attached         = attached();
    snapshot.polling          = polling();
    snapshot.pending_lost     = 0;

    if (state_ && state_->reserve_failures != nullptr) {
        const std::uint32_t key = 0;
        std::uint64_t total     = 0;
        if (!state_->reserve_failures->sum_percpu_u64(&key, total)) {
            snapshot.reserve_failures = total;
        }
    }
    return snapshot;
}
