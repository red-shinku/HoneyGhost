/**
 * @file kthread_event_collector.cc
 * @brief 内核线程事件采集线：ringbuf 消费与按 type/subtype 解析记录。
 * @author red_shinku
 * @date 2026.12.04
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
/** @brief 内核线程采集线持有的 ringbuf 与统计 map 资源。 */
struct KthreadCollectorState {
    std::unique_ptr<RingBufferReader> ring;
    std::unique_ptr<BpfMapReader> reserve_failures;
};
}  // namespace hng::detail

KthreadEventCollector::KthreadEventCollector(
    hng::EventChannelWriter<kthread_event>& sink, hng::KthreadProbeMaps maps)
    : kthread_sink(sink), maps_(std::move(maps))
{
}

KthreadEventCollector::~KthreadEventCollector() = default;

/**
 * @brief 按 type/subtype 解析一条 ringbuf 记录并放入输出通道。
 * @param[in] ctx 采集器自身。
 * @param[in] data ringbuf 记录：事件头 + 该 subtype 的定长载荷。
 * @param[in] data_sz 记录长度。
 * @return 头或长度非法时也返回 0，让 libbpf 继续消费后续记录；仅参数为空
 *         指针时返回 -EINVAL。
 * @note 本线只接受 type 为 HNG_EVENT_KTHREAD 的记录；域不符、未知 subtype、
 *       长度不符或不足一个头都计入 malformed 并丢弃。
 * @note 载荷按字节复制进清零后的本地 kthread_event，不保留 ringbuf 指针，
 *       也不假定字符数组以 NUL 结束。通道满时丢弃计数由通道累计。
 */
int KthreadEventCollector::handle_rb_event(void* ctx, const void* data,
                                           std::size_t data_sz) noexcept
{
    if (!ctx || !data) {
        return -EINVAL;
    }
    auto* self = static_cast<KthreadEventCollector*>(ctx);
    kthread_event event{};
    if (!hng::detail::CopyRecord(data, data_sz, hng::EventType::KTHREAD_EVENT,
                                 event)) {
        self->mark_malformed();
        return 0;
    }
    self->kthread_sink.push(event);
    self->mark_consumed();
    return 0;
}

bool KthreadEventCollector::prepare()
{
    if (state_) {
        return false;
    }

    try {
        auto ring = hng::RingBufferReader::create(
            maps_.events_ringbuf(), &KthreadEventCollector::handle_rb_event,
            this);
        const hng::BpfMapView reserve_view = maps_.reserve_failures_map();
        auto reserve_failures =
            hng::BpfMapReader::create(reserve_view, reserve_view.spec());

        auto candidate  = std::make_unique<hng::detail::KthreadCollectorState>();
        candidate->ring = std::move(ring);
        candidate->reserve_failures = std::move(reserve_failures);
        state_                      = std::move(candidate);
        return true;
    }
    catch (...) {
        return false;
    }
}

int KthreadEventCollector::consume(std::size_t budget)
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

int KthreadEventCollector::epoll_fd() const noexcept
{
    if (!state_) {
        return -1;
    }
    return state_->ring->epoll_fd();
}

const char* KthreadEventCollector::name() const noexcept { return "kthread"; }

hng::CollectorLineStats KthreadEventCollector::stats() const
{
    hng::CollectorLineStats snapshot;
    snapshot.line             = name();
    snapshot.consumed         = consumed();
    snapshot.consume_errors   = consume_errors();
    snapshot.malformed        = malformed();
    snapshot.channel_dropped  = kthread_sink.dropped();
    snapshot.channel_rejected = kthread_sink.rejected();
    snapshot.attached         = attached();
    snapshot.polling          = polling();
    // 本线没有 enter/exit 暂存，pending_lost 恒为 0。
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
