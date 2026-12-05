/**
 * @file semantic_kthread.cc
 * @brief 内核线程事件语义化工具与语义线实现。
 * @details 按 hdr.subtype 把三种内核线程载荷转换为 proto 语义载荷，组装为
 *          kthread_semantic_data。本工具不持有队列与线程状态。
 * @note 语义化原则：除字符串字段收敛为合法 UTF-8 外均为纯字段搬运；关联块
 *       原样透传，退出/改名事件不在此回填发起者身份。
 * @author red_shinku
 * @date 2026.12.04
 */
#include "agent/semantic/src/semantic.hpp"
#include "agent/util/include/log.hpp"
#include "agent/util/include/utf8_sanitize.hpp"

#include <utility>

namespace {

/**
 * @brief 内核记录的 task_kind 窄化后转回 wire 数值。
 * @param value 内核载荷里的 __u32 类别值。
 * @return 0..2 的合法类别值；越界值按用户任务兜底。
 * @note 载荷字段保持内核事实的裸数值，不用 proto 枚举表达。
 */
uint32_t task_kind_to_wire(uint32_t value)
{
    return static_cast<uint32_t>(hng::ToTaskKind(static_cast<uint8_t>(value)));
}

/**
 * @brief 内核线程诞生事件 → kthread_birth_data。
 * @details creator_comm 收敛为合法 UTF-8 后搬运，其余数值与枚举字段原样
 * 透传；创建者身份同时出现在事件头的关联块里。
 */
void birth_to_semantic(const struct kthread_event& raw,
                       hng::kthread_semantic_data& out)
{
    auto& d = out.data.emplace<hng::kthread_birth_semantic_data>();
    d.set_task_flags(raw.birth_event.task_flags);
    d.set_creator_tid(raw.birth_event.creator_tid);
    d.set_creator_task_kind(task_kind_to_wire(raw.birth_event.creator_task_kind));
    d.set_real_parent_pid(raw.birth_event.real_parent_pid);
    d.set_creator_source(raw.birth_event.creator_source);
    d.set_umh_hint(raw.birth_event.umh_hint);
    d.set_creator_comm(hng::sanitize_utf8(raw.birth_event.creator_comm,
                                          sizeof(raw.birth_event.creator_comm)));
}

/**
 * @brief 内核线程退出事件 → kthread_exit_data。
 * @details 退出码、终止信号、存活时长与任务标志均纯搬运。
 */
void exit_to_semantic(const struct kthread_event& raw,
                      hng::kthread_semantic_data& out)
{
    auto& d = out.data.emplace<hng::kthread_exit_semantic_data>();
    d.set_exit_code(raw.exit_event.exit_code);
    d.set_exit_signal(raw.exit_event.exit_signal);
    d.set_lifetime_ns(raw.exit_event.lifetime_ns);
    d.set_task_flags(raw.exit_event.task_flags);
}

/**
 * @brief 内核线程改名事件 → kthread_rename_data。
 * @details 新 comm 在事件头，旧 comm 收敛为合法 UTF-8 后搬运；改名执行者
 * 的 tid 与类别原样透传。
 */
void rename_to_semantic(const struct kthread_event& raw,
                        hng::kthread_semantic_data& out)
{
    auto& d = out.data.emplace<hng::kthread_rename_semantic_data>();
    d.set_old_comm(hng::sanitize_utf8(raw.rename_event.old_comm,
                                      sizeof(raw.rename_event.old_comm)));
    d.set_renamer_tid(raw.rename_event.renamer_tid);
    d.set_renamer_task_kind(
        task_kind_to_wire(raw.rename_event.renamer_task_kind));
}

}  // namespace

/**
 * @brief 原始内核线程事件 → 语义事件纯转换。
 * @details 输入事件头（进程身份、凭据、挂载命名空间、时刻、线程与执行主体
 * 类别）原样拷贝，进程名 comm 收敛为合法 UTF-8 后写入语义事件头部；
 * 关联块逐字段透传。载荷按 hdr.subtype 分派到对应 helper。
 */
void Semantic_kthread::transform_one(const struct kthread_event& raw,
                                     hng::kthread_semantic_data& out) const
{
    out.head.pid             = raw.hdr.head.pid;
    out.head.pid_start_time  = raw.hdr.head.pid_start_time;
    out.head.ppid            = raw.hdr.head.ppid;
    out.head.ppid_start_time = raw.hdr.head.ppid_start_time;

    out.head.uid             = raw.hdr.head.uid;
    out.head.euid            = raw.hdr.head.euid;
    out.head.mnt_ns          = raw.hdr.head.mnt_ns;
    out.head.ret             = raw.hdr.head.ret;
    out.head.comm =
        hng::sanitize_utf8(raw.hdr.head.comm, sizeof(raw.hdr.head.comm));

    out.head.ts_ns     = raw.hdr.head.ts_ns;
    out.head.tid       = raw.hdr.head.tid;
    out.head.task_kind = hng::ToTaskKind(raw.hdr.head.task_kind);
    // type 取自事件记录；采集线已保证本域记录是 kthread，故越界时兜底为
    // KTHREAD_EVENT
    out.head.type      = hng::ToEventType(raw.hdr.head.type)
                        .value_or(hng::EventType::KTHREAD_EVENT);
    // 语义子类型由内核头携带；本线只产出 kthread 域 32..34，越界按 UNKNOWN
    // 兜底
    out.head.subtype =
        hng::ToSubtype(raw.hdr.subtype).value_or(hng::Subtype::UNKNOWN);

    out.head.corr.id            = raw.hdr.corr.id;
    out.head.corr.kind          = hng::ToCorrKind(raw.hdr.corr.kind);
    out.head.corr.matchType     = hng::ToCorrMatchType(raw.hdr.corr.match_type);
    out.head.corr.initiator.pid = raw.hdr.corr.initiator_pid;
    out.head.corr.initiator.pid_start_time = raw.hdr.corr.initiator_start_time;

    switch (raw.hdr.subtype) {
        case KTHREAD_BIRTH:
            birth_to_semantic(raw, out);
            break;
        case KTHREAD_EXIT:
            exit_to_semantic(raw, out);
            break;
        case KTHREAD_RENAME:
            rename_to_semantic(raw, out);
            break;
        default:
            break;
    }
}

KthreadSemanticLine::KthreadSemanticLine(
    hng::EventChannelReader<struct kthread_event>* raw_kthread,
    hng::EventChannelWriter<hng::kthread_semantic_data>* out_kthread)
    : raw_kthread_(raw_kthread), out_kthread_(out_kthread)
{
    if ((raw_kthread_ == nullptr) != (out_kthread_ == nullptr)) {
        HNG_LOG_ERROR(
            "semantic kthread line misconfigured: raw and output channels must "
            "both be set");
    }
}

const char* KthreadSemanticLine::name() const noexcept { return "kthread"; }

int KthreadSemanticLine::epoll_fd() const noexcept
{
    if (raw_kthread_ == nullptr || out_kthread_ == nullptr) {
        return -1;
    }
    return raw_kthread_->fd();
}

std::size_t KthreadSemanticLine::drain(std::size_t budget)
{
    if (raw_kthread_ == nullptr || out_kthread_ == nullptr) {
        return 0;
    }
    std::size_t processed = 0;
    while (processed < budget) {
        struct kthread_event raw;
        if (!raw_kthread_->try_pop(raw)) {
            break;
        }
        hng::kthread_semantic_data out;
        kthread_tool_.transform_one(raw, out);
        // 输出通道满或已关闭时丢弃，计数在通道内
        out_kthread_->push(std::move(out));
        ++processed;
    }
    processed_.fetch_add(processed, std::memory_order_relaxed);
    return processed;
}

void KthreadSemanticLine::close_sink() noexcept
{
    if (out_kthread_ != nullptr) {
        out_kthread_->close();
    }
}

hng::SemanticLineStats KthreadSemanticLine::stats() const
{
    hng::SemanticLineStats snapshot;
    snapshot.line      = name();
    snapshot.processed = processed_.load(std::memory_order_relaxed);
    if (raw_kthread_ != nullptr) {
        snapshot.raw_dropped  = raw_kthread_->dropped();
        snapshot.raw_rejected = raw_kthread_->rejected();
    }
    if (out_kthread_ != nullptr) {
        snapshot.out_dropped  = out_kthread_->dropped();
        snapshot.out_rejected = out_kthread_->rejected();
    }
    return snapshot;
}

namespace hng {

std::unique_ptr<hng::SemanticLine> make_kthread_semantic_line(
    hng::EventChannelReader<::kthread_event>* raw_kthread,
    hng::EventChannelWriter<hng::kthread_semantic_data>* out_kthread)
{
    return std::make_unique<KthreadSemanticLine>(raw_kthread, out_kthread);
}

}  // namespace hng
