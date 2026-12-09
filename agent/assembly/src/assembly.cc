/**
 * @file assembly.cc
 * @brief 装配层的构造、启动与停机实现
 * @details 启动顺序：内核能力预检（启用采集时）→ 构造与接线 → 名单 → 角色源
 *          → 初始化（含探针挂载与读快照）→ 消费线程；停机按“先停生产者、再停
 *          消费者”执行。启动按 require_kernel_support()、build_control_plane()、
 *          build_pipeline()、build_filter()、start_role_sources()、initialize()、
 *          start_consumers() 分段；停机按 stop_stages() 与 release_components()
 *          分段。
 * @author red_shinku
 * @date 2026.10.27
 */

#include "agent/assembly/include/assembly.hpp"

#include "agent/assembly/src/apparmor_profile.hpp"
#include "agent/assembly/src/capability_drop.hpp"
#include "agent/assembly/src/component_threads.hpp"
#include "agent/bpf_loader/include/bpf_environment.hpp"
#include "agent/bpf_loader/include/bpf_loader_factory.hpp"
#include "agent/bpf_loader/include/bpf_map_writer.hpp"
#include "agent/bpf_loader/include/bpf_program_group.hpp"
#include "agent/bpf_loader/include/correlation_epoch.hpp"
#include "agent/bpf_loader/include/io_uring_probe_loader.hpp"
#include "agent/bpf_loader/include/kthread_probe_loader.hpp"
#include "agent/bpf_loader/include/net_probe_loader.hpp"
#include "agent/bpf_loader/include/syscall_probe_loader.hpp"
#include "agent/bpf_loader/include/umh_probe_loader.hpp"
#include "agent/bpf_loader/include/workqueue_probe_loader.hpp"
#include "agent/assembly/src/proc_snapshot.hpp"
#include "agent/collector/include/collector_component.hpp"
#include "agent/collector/include/collector_factory.hpp"
#include "agent/context_maintainer/include/context_maintainer.hpp"
#include "agent/control_plane/include/context_component.hpp"
#include "agent/control_plane/include/control_plane.hpp"
#include "agent/control_plane/include/control_plane_factory.hpp"
#include "agent/control_plane/include/kernel_task_service.hpp"
#include "agent/control_plane/include/process_component.hpp"
#include "agent/control_plane/include/role_component.hpp"
#include "agent/event_data/include/io_uring_event.hpp"
#include "agent/event_data/include/kthread_event.hpp"
#include "agent/event_data/include/net_event.hpp"
#include "agent/event_data/include/workqueue_event.hpp"
#include "agent/event_data/include/syscall_event.hpp"
#include "agent/event_data/include/umh_event.hpp"
#include "agent/role_discovery/include/role_discovery_component.hpp"
#include "agent/role_discovery/include/role_discovery_factory.hpp"
#include "agent/role_discovery/include/role_source_barrier.hpp"
#include "agent/role_filter/include/process_filter_map.hpp"
#include "agent/role_filter/include/role_filter_component.hpp"
#include "agent/role_filter/include/role_filter_factory.hpp"
#include "agent/runtime_engine/include/runtime_engine_component.hpp"
#include "agent/runtime_engine/include/runtime_engine_factory.hpp"
#include "agent/semantic/include/semantic_component.hpp"
#include "agent/semantic/include/semantic_factory.hpp"
#include "agent/util/include/event_channel.hpp"
#include "agent/util/include/log.hpp"
#include "agent/util/include/pipeline_stats.hpp"
#include "kernel/include/io_uring_event.h"
#include "kernel/include/net_event.h"
#include "kernel/include/syscall_event.h"
#include "kernel/include/umh_event.h"
#include "kernel/include/workqueue_event.h"

#include <algorithm>
#include <linux/bpf.h>

#include <atomic>
#include <cstring>
#include <cstddef>
#include <exception>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <unistd.h>
#include <utility>

namespace hng {

namespace {

/// @brief 默认关注的 workqueue 队列名前缀
constexpr const char* kDefaultWorkqueueNames[] = {
    "kblockd",        "writeback", "jbd2",     "xfs-", "ext4-",
    "btrfs-",         "nvme-",     "dm-",      "md",   "cryptd",
    "usermodehelper", "netns",     "cfg80211",
};

/**
 * @brief 写入 workqueue 队列名前缀白名单。
 * @param maps 已 prepare 的 workqueue map 视图。
 * @throws std::system_error map ABI 不符或写入失败。
 */
void seed_workqueue_watches(const hng::WorkqueueProbeMaps& maps)
{
    const hng::BpfMapSpec expected{BPF_MAP_TYPE_LPM_TRIE,
                                   sizeof(struct hng_wq_name_key),
                                   sizeof(std::uint32_t), 256};
    auto writer = hng::BpfMapWriter::create(maps.name_watch_map(), expected);
    for (const char* name : kDefaultWorkqueueNames) {
        struct hng_wq_name_key key{};
        const std::size_t length =
            std::min<std::size_t>(std::strlen(name), sizeof(key.data) - 1);
        if (length == 0) {
            continue;
        }
        key.prefixlen = static_cast<__u32>(length * 8);
        std::memcpy(key.data, name, length);
        const std::uint32_t value   = 1;
        const std::error_code error = writer->update(&key, &value);
        if (error) {
            throw std::system_error(error, "write hng_wq_name_watch");
        }
    }
}

}  // namespace

struct Assembly::Impl final : public PipelineStatsService {
    /**
     * @brief 保存选项并按容量创建各采集线事件通道
     * @param opts 通道容量与启动参数
     * @throws std::system_error 通道唤醒 fd 创建失败
     */
    explicit Impl(AssemblyOptions opts)
        : options(std::move(opts)),
          raw_syscall_ch(options.raw_queue_capacity),
          semantic_syscall_ch(options.semantic_queue_capacity),
          raw_kthread_ch(options.raw_queue_capacity),
          semantic_kthread_ch(options.semantic_queue_capacity),
          raw_io_uring_ch(options.raw_queue_capacity),
          semantic_io_uring_ch(options.semantic_queue_capacity),
          raw_workqueue_ch(options.raw_queue_capacity),
          semantic_workqueue_ch(options.semantic_queue_capacity),
          raw_net_ch(options.raw_queue_capacity),
          semantic_net_ch(options.semantic_queue_capacity),
          raw_umh_ch(options.raw_queue_capacity),
          semantic_umh_ch(options.semantic_queue_capacity)
    {
    }

    /// @brief 执行一次性启动；失败时由调用方 shutdown()
    InitReport start_impl();

    /// @brief 汇总采集、语义与引擎的累计计数
    hng::PipelineStats snapshot() const override;

#ifdef HNG_HAVE_COLLECTOR
    /// @brief 检查目标内核是否满足探针加载要求
    /// @throws std::runtime_error 内核版本、BTF 或 tracefs 不满足
    void require_kernel_support();
#endif

    /// @brief 至多执行一次 do_shutdown()
    void shutdown();

    /// @brief 按停机顺序停止并 join，再逆序释放组件
    void do_shutdown();

    /// @brief S0 构造控制面聚合，并向维护器注入 context 服务
    void build_control_plane();

    /// @brief 构造采集、语义与引擎组件
    void build_pipeline();

#ifdef HNG_HAVE_COLLECTOR
    /// @brief S1–S2 准备采集器名单 map，构造名单组件并注册生命周期出口
    void build_filter();
#endif

    /// @brief S3 构造角色发现源、登记屏障并启动其线程
    void start_role_sources();

    /// @brief S4 挂探针、读快照并执行初始化
    /// @return 初始化报告；state 为 FAILED 时调用方须停机
    InitReport initialize();

    /// @brief S5–S7 启动控制面、引擎与消费线程
    void start_consumers();

    /// @brief T1–T8 按停机顺序停止并 join 各组件
    void stop_stages();

    /// @brief 逆序释放组件，归还工厂名额
    void release_components();

    AssemblyOptions options;
    hng::EventChannel<::syscall_event> raw_syscall_ch;
    hng::EventChannel<hng::syscall_semantic_data> semantic_syscall_ch;
    hng::EventChannel<::kthread_event> raw_kthread_ch;
    hng::EventChannel<hng::kthread_semantic_data> semantic_kthread_ch;
    hng::EventChannel<::io_uring_event> raw_io_uring_ch;
    hng::EventChannel<hng::io_uring_semantic_data> semantic_io_uring_ch;
    hng::EventChannel<::workqueue_event> raw_workqueue_ch;
    hng::EventChannel<hng::workqueue_semantic_data> semantic_workqueue_ch;
    hng::EventChannel<::net_event> raw_net_ch;
    hng::EventChannel<hng::net_semantic_data> semantic_net_ch;
    hng::EventChannel<::umh_event> raw_umh_ch;
    hng::EventChannel<hng::umh_semantic_data> semantic_umh_ch;
    ::ContextMaintainer maintainer;
    /// @brief 控制面三个组件的聚合句柄
    std::unique_ptr<hng::ControlPlane> control_plane;
#ifdef HNG_HAVE_COLLECTOR
    /// @brief 系统调用 BPF 程序加载器；collect 为 false 时为空
    std::unique_ptr<hng::SyscallProbeLoader> syscall_loader;
    /// @brief 内核线程 BPF 程序加载器；collect 为 false 时为空
    std::unique_ptr<hng::KthreadProbeLoader> kthread_loader;
    /// @brief io_uring BPF 程序加载器；collect 为 false 时为空
    std::unique_ptr<hng::IoUringProbeLoader> io_uring_loader;
    /// @brief workqueue BPF 程序加载器；collect 为 false 时为空
    std::unique_ptr<hng::WorkqueueProbeLoader> workqueue_loader;
    /// @brief net BPF 程序加载器；collect 为 false 时为空
    std::unique_ptr<hng::NetProbeLoader> net_loader;
    /// @brief umh BPF 程序加载器；collect 为 false 时为空
    std::unique_ptr<hng::UmhProbeLoader> umh_loader;
    /// @brief 非拥有登记 BPF 程序加载器，统一驱动生命周期
    hng::BpfProgramGroup bpf_programs;
    /// @brief 采集组件；collect 为 false 时为空
    std::unique_ptr<hng::CollectorComponent> collector;
#endif
    std::unique_ptr<hng::SemanticComponent> semantic;
    std::unique_ptr<hng::RuntimeEngineComponent> engine;
    std::unique_ptr<hng::RoleFilterComponent> role_filter;
    ::RoleSourceBarrier barrier;
    std::unique_ptr<hng::RoleDiscoveryComponent> systemd_source;
    std::unique_ptr<hng::RoleDiscoveryComponent> containerd_source;

    /// @brief 组件线程表；每个已启动组件至多一个线程
    hng::ComponentThreads threads;

    InitReport report;
    std::atomic<bool> running{false};
    std::atomic<bool> start_attempted{false};
    std::atomic<bool> stop_called{false};
    std::once_flag shutdown_once;
};

#ifdef HNG_HAVE_COLLECTOR
void Assembly::Impl::require_kernel_support()
{
    const detail::KernelSupport support = detail::check_kernel_support();
    if (support.ok()) {
        HNG_LOG_INFO("kernel support ok: {}; BTF and tracefs available",
                     support.release);
        return;
    }
    for (const std::string& reason : support.failures()) {
        HNG_LOG_ERROR("unsupported kernel: {}", reason);
    }
    throw std::runtime_error(
        "target kernel does not meet eBPF probe requirements");
}
#endif

void Assembly::Impl::build_control_plane()
{
    // S0 构造控制面聚合句柄；组件间接线由 ControlPlane 完成
    control_plane = ControlPlaneFactory::create();
    maintainer.set_context_service(&control_plane->context().lookup_service(),
                                   &control_plane->context().join_service(),
                                   &control_plane->context().update_service());
}

void Assembly::Impl::build_pipeline()
{
#ifdef HNG_HAVE_COLLECTOR
    if (options.collect) {
        syscall_loader   = BpfLoaderFactory::create_syscall_probe();
        kthread_loader   = BpfLoaderFactory::create_kthread_probe();
        io_uring_loader  = BpfLoaderFactory::create_io_uring_probe();
        workqueue_loader = BpfLoaderFactory::create_workqueue_probe();
        net_loader       = BpfLoaderFactory::create_net_probe();
        umh_loader       = BpfLoaderFactory::create_umh_probe();
        bpf_programs.add(*syscall_loader);
        bpf_programs.add(*kthread_loader);
        bpf_programs.add(*io_uring_loader);
        bpf_programs.add(*workqueue_loader);
        bpf_programs.add(*net_loader);
        bpf_programs.add(*umh_loader);
        if (!bpf_programs.prepare_all()) {
            throw std::runtime_error("fail to prepare BPF programs");
        }
        hng::CollectorOptions collector_options;
        collector_options.syscall_sink   = &raw_syscall_ch.writer();
        collector_options.syscall_maps   = syscall_loader->maps();
        collector_options.kthread_sink   = &raw_kthread_ch.writer();
        collector_options.kthread_maps   = kthread_loader->maps();
        collector_options.io_uring_sink  = &raw_io_uring_ch.writer();
        collector_options.io_uring_maps  = io_uring_loader->maps();
        collector_options.workqueue_sink = &raw_workqueue_ch.writer();
        collector_options.workqueue_maps = workqueue_loader->maps();
        collector_options.net_sink       = &raw_net_ch.writer();
        collector_options.net_maps       = net_loader->maps();
        collector_options.umh_sink       = &raw_umh_ch.writer();
        collector_options.umh_maps       = umh_loader->maps();
        collector = CollectorFactory::create(std::move(collector_options));
        if (!collector->prepare()) {
            throw std::runtime_error("fail to prepare collector");
        }
        hng::SemanticOptions semantic_options;
        // 模块符号字典与 text 页表都由语义组件内部维护，这里只给关注表
        hng::add_syscall_line(semantic_options, &raw_syscall_ch.reader(),
                              &semantic_syscall_ch.writer(),
                              workqueue_loader->maps().page_watch_map());
        hng::add_kthread_line(semantic_options, &raw_kthread_ch.reader(),
                              &semantic_kthread_ch.writer());
        hng::add_io_uring_line(semantic_options, &raw_io_uring_ch.reader(),
                               &semantic_io_uring_ch.writer());
        hng::add_workqueue_line(semantic_options, &raw_workqueue_ch.reader(),
                                &semantic_workqueue_ch.writer());
        hng::add_net_line(semantic_options, &raw_net_ch.reader(),
                          &semantic_net_ch.writer());
        hng::add_umh_line(semantic_options, &raw_umh_ch.reader(),
                          &semantic_umh_ch.writer());
        semantic = SemanticFactory::create(std::move(semantic_options));
    }
#endif

    hng::RuntimeEngineOptions engine_options;
    hng::add_syscall_source(engine_options, &semantic_syscall_ch.reader(),
                            &maintainer, &control_plane->process().join_service(),
                            &control_plane->process().update_service(),
                            &control_plane->process().lookup_service(),
                            &control_plane->role().join_service(),
                            &control_plane->role().lookup_service(),
                            &control_plane->registrar(),
                            &control_plane->lookup());
    hng::add_kthread_source(engine_options, &semantic_kthread_ch.reader(),
                            &maintainer, &control_plane->process().join_service(),
                            &control_plane->process().update_service(),
                            &control_plane->process().lookup_service(),
                            &control_plane->role().join_service(),
                            &control_plane->role().lookup_service(),
                            &control_plane->registrar(),
                            &control_plane->lookup());
    hng::add_io_uring_source(
        engine_options, &semantic_io_uring_ch.reader(), &maintainer,
        &control_plane->process().join_service(),
        &control_plane->process().update_service(),
        &control_plane->process().lookup_service(),
        &control_plane->role().join_service(),
        &control_plane->role().lookup_service(), &control_plane->registrar(),
        &control_plane->lookup());
    hng::add_workqueue_source(
        engine_options, &semantic_workqueue_ch.reader(), &maintainer,
        &control_plane->process().join_service(),
        &control_plane->process().update_service(),
        &control_plane->process().lookup_service(),
        &control_plane->role().join_service(),
        &control_plane->role().lookup_service(), &control_plane->registrar(),
        &control_plane->lookup());
    hng::add_net_source(engine_options, &semantic_net_ch.reader(), &maintainer,
                        &control_plane->process().join_service(),
                        &control_plane->process().update_service(),
                        &control_plane->process().lookup_service(),
                        &control_plane->role().join_service(),
                        &control_plane->role().lookup_service(),
                        &control_plane->registrar(), &control_plane->lookup());
    hng::add_umh_source(engine_options, &semantic_umh_ch.reader(), &maintainer,
                        &control_plane->process().join_service(),
                        &control_plane->process().update_service(),
                        &control_plane->process().lookup_service(),
                        &control_plane->role().join_service(),
                        &control_plane->role().lookup_service(),
                        &control_plane->registrar(), &control_plane->lookup());
    engine = RuntimeEngineFactory::create(std::move(engine_options));
}

hng::PipelineStats Assembly::Impl::snapshot() const
{
    hng::PipelineStats stats;
#ifdef HNG_HAVE_COLLECTOR
    if (collector != nullptr) {
        stats.collector = collector->stats();
    }
    for (const hng::BpfProgramStats& program : bpf_programs.stats()) {
        for (hng::CollectorLineStats& line : stats.collector) {
            if (line.line != program.line) {
                continue;
            }
            line.skipped_probes = program.skipped_probes;
            line.attach_failed  = program.attach_failed;
            break;
        }
    }
#endif
    if (semantic != nullptr) {
        stats.semantic = semantic->stats();
    }
    if (engine != nullptr) {
        const hng::RuntimeEngineStats source = engine->stats();
        hng::PipelineEngineStats target;
        target.unsettled_events    = source.unsettled_events;
        target.peak_cli_streams    = source.peak_cli_streams;
        target.queue_rejected      = source.queue_rejected;
        target.idle_waits          = source.idle_waits;
        target.syscall_dropped     = source.syscall_dropped;
        target.origin_unattributed = source.origin_unattributed;
        stats.engine               = target;
    }
    if (control_plane != nullptr) {
        stats.kernel_task = hng::to_stage_stats(control_plane->lookup().stats());
    }
    return stats;
}

#ifdef HNG_HAVE_COLLECTOR
void Assembly::Impl::build_filter()
{
    // S1 名单 map 已在 build_pipeline() 的准备阶段校验并可取 map 视图
    // S2 用过滤 map 视图构造名单组件，并注册为 RM 的生命周期出口
    if (collector != nullptr) {
        RoleFilterComponentOptions ropt;
        ropt.lookup = &control_plane->role().lookup_service();
        ropt.ignore = &control_plane->role().ignore_service();
        ropt.policy = RoleFilterPolicy(options.role_filter_config);
        ropt.map    = make_bpf_process_filter_map(
            {syscall_loader->maps().role_filter_map(),
                io_uring_loader->maps().role_filter_map(),
                workqueue_loader->maps().role_filter_map(),
                net_loader->maps().role_filter_map(),
                umh_loader->maps().role_filter_map()});
        ropt.filter_options = options.role_filter_options;
        role_filter         = RoleFilterFactory::create(std::move(ropt));
        control_plane->role().add_lifecycle_sink(&role_filter->lifecycle_sink());
    }
}
#endif

void Assembly::Impl::start_role_sources()
{
    // S3 先登记角色源再启动其线程；工厂返回空表示该源未编入构建
    if (options.enable_systemd) {
        systemd_source = RoleDiscoveryFactory::create_systemd(
            control_plane->role().event_sink(), barrier,
            SystemdSourceOptions{options.systemd_snapshot_interval});
        if (systemd_source != nullptr) {
            barrier.expect(role::RoleSource::SYSTEMD);
            threads.start(*systemd_source);
        }
        else {
            HNG_LOG_WARN("systemd role source not built in; skipped");
        }
    }
    if (options.enable_containerd) {
        containerd_source = RoleDiscoveryFactory::create_containerd(
            control_plane->role().event_sink(), barrier,
            ContainerdSourceOptions{options.containerd_socket_path});
        if (containerd_source != nullptr) {
            barrier.expect(role::RoleSource::CONTAINERD);
            threads.start(*containerd_source);
        }
        else {
            HNG_LOG_WARN("containerd role source not built in; skipped");
        }
    }
}

InitReport Assembly::Impl::initialize()
{
    // S4 名单播种后挂探针，再读快照
    ProcessSnapshotReader reader;
    InitializationCoordinator coordinator(
        control_plane->process(), control_plane->context(), control_plane->role(),
        maintainer, role_filter.get(), &barrier, options.initialization);
    InitializationIO io;
    io.read_snapshot = [this, &reader] {
        hng::ProcessSnapshot snapshot = reader.read();
        // 容器 PID 命名空间下 /proc 无内核线程，播种恒 0，注册表退化为
        // 纯事件驱动；播种计数保留在快照异常态与注册表统计中。
        const std::size_t seeded =
            control_plane->registrar().seed(snapshot.kthreads.entries);
        HNG_LOG_INFO("kernel thread seed: {} entries", seeded);
        return snapshot;
    };
#ifdef HNG_HAVE_COLLECTOR
    if (collector != nullptr) {
        io.attach_probe = [this] {
            // 自我排除须先于挂探针写入名单；失败时不挂探针，避免采集自身。
            const std::optional<hng::Process> self =
                read_process_identity(::getpid());
            if (!self.has_value()) {
                HNG_LOG_ERROR(
                    "cannot read agent process identity; refusing to attach");
                return false;
            }
            if (role_filter != nullptr &&
                !role_filter->add_persistent_ignore(*self)) {
                HNG_LOG_ERROR(
                    "cannot add agent process to ignore list; refusing to "
                    "attach");
                return false;
            }
            try {
                const std::uint64_t epoch = hng::make_correlation_epoch();
                hng::seed_correlation_epoch(
                    kthread_loader->maps().corr_config_map(), epoch);
                hng::seed_correlation_epoch(
                    io_uring_loader->maps().corr_config_map(), epoch);
                hng::seed_correlation_epoch(
                    workqueue_loader->maps().corr_config_map(), epoch);
                hng::seed_correlation_epoch(net_loader->maps().corr_config_map(),
                                            epoch);
                hng::seed_correlation_epoch(umh_loader->maps().corr_config_map(),
                                            epoch);
                seed_workqueue_watches(workqueue_loader->maps());
            }
            catch (const std::exception& error) {
                HNG_LOG_ERROR("cannot seed workqueue correlation config: {}",
                              error.what());
                return false;
            }
            return bpf_programs.attach_all() && collector->mark_ready();
        };
    }
#endif
    return coordinator.run(io);
}

void Assembly::Impl::start_consumers()
{
    // S5 控制面线程：PM、CM、RM，名单组件存在时一并启动
    threads.start(control_plane->process());
    threads.start(control_plane->context());
    threads.start(control_plane->role());
    if (role_filter != nullptr) {
        threads.start(*role_filter);
    }

    // S6 引擎线程：初始化完成后启动
    threads.start(*engine);

#ifdef HNG_HAVE_COLLECTOR
    // S7 探针已在初始化阶段挂载；这里只启动采集与语义线程
    if (collector != nullptr) {
        threads.start(*collector);
        threads.start(*semantic);
    }
#endif
}

void Assembly::Impl::stop_stages()
{
    // 先停生产者再停消费者；可选组件未构造时跳过
#ifdef HNG_HAVE_COLLECTOR
    // 先停生产者，让 collector 停机时只排空已有记录；无 collector 也要卸载
    bpf_programs.detach_all();
    if (collector != nullptr) {
        threads.stop_and_join(*collector);  // T1
    }
#endif
    if (semantic != nullptr) {
        threads.stop_and_join(*semantic);  // T2
    }
    if (systemd_source != nullptr) {
        threads.stop_and_join(*systemd_source);  // T3
    }
    if (containerd_source != nullptr) {
        threads.stop_and_join(*containerd_source);
    }
    if (engine != nullptr) {
        threads.stop_and_join(*engine);  // T4
    }
    if (control_plane != nullptr) {
        threads.stop_and_join(control_plane->process());  // T5
        threads.stop_and_join(control_plane->role());     // T6
    }
    if (role_filter != nullptr) {
        threads.stop_and_join(*role_filter);  // T7
    }
    if (control_plane != nullptr) {
        threads.stop_and_join(control_plane->context());  // T8
    }
}

void Assembly::Impl::release_components()
{
    // 逆序释放组件，归还工厂名额；队列与维护器活到 Impl 析构
    systemd_source.reset();
    containerd_source.reset();
    engine.reset();
    role_filter.reset();
    semantic.reset();
#ifdef HNG_HAVE_COLLECTOR
    // collector 先释放 reader/fd 副本，再销毁 loader；group 只登记非拥有指针
    collector.reset();
    umh_loader.reset();
    net_loader.reset();
    workqueue_loader.reset();
    io_uring_loader.reset();
    kthread_loader.reset();
    syscall_loader.reset();
#endif
    control_plane.reset();
}

InitReport Assembly::Impl::start_impl()
{
#ifndef HNG_HAVE_COLLECTOR
    if (options.collect) {
        throw std::runtime_error("collector not in build: use --no-collect");
    }
#endif

#ifdef HNG_HAVE_COLLECTOR
    // 探针加载的内核前提先于组件构造检查，避免半启动后才失败
    if (options.collect) {
        require_kernel_support();
    }
#endif

    build_control_plane();
    build_pipeline();
#ifdef HNG_HAVE_COLLECTOR
    build_filter();
#endif
    start_role_sources();
    report = initialize();

    if (report.state == InitState::FAILED) {
        HNG_LOG_ERROR("initialization failed; consumer threads not started");
        shutdown();
        return report;
    }

    start_consumers();
    // S8 探针已挂载、快照已读完：主线程及其后续创建的线程不再需要权能，
    // 也不再需要入口 profile 里为快照放行的 ptrace
    detail::drop_capabilities();
    detail::enter_steady_profile();
    running.store(true);
    HNG_LOG_INFO(
        "agent ready: state {}, collect {}, systemd {}, containerd {}, "
        "process inserted {}, context inserted {}, role filter ignored {}",
        to_string(report.state), options.collect, systemd_source != nullptr,
        containerd_source != nullptr, report.process.inserted,
        report.context.inserted, report.role_filter.applied_processes);
    return report;
}

void Assembly::Impl::shutdown()
{
    std::call_once(shutdown_once, [this] { do_shutdown(); });
}

void Assembly::Impl::do_shutdown()
{
    running.store(false);
    stop_stages();
    release_components();

    HNG_LOG_INFO("agent stopped");
}

Assembly::Assembly(AssemblyOptions options)
    : impl_(std::make_unique<Impl>(std::move(options)))
{
}

Assembly::~Assembly() { stop(); }

InitReport Assembly::start()
{
    if (impl_->start_attempted.exchange(true)) {
        throw std::logic_error("Assembly::start can only call once");
    }
    if (impl_->stop_called.load()) {
        throw std::logic_error("Assembly already stopped, cannot start again");
    }
    try {
        return impl_->start_impl();
    }
    catch (...) {
        stop();
        throw;
    }
}

void Assembly::stop()
{
    impl_->stop_called.store(true);
    try {
        impl_->shutdown();
    }
    catch (const std::exception& error) {
        HNG_LOG_ERROR("shutdown failed: {}", error.what());
    }
    catch (...) {
        HNG_LOG_ERROR("shutdown failed with an unknown exception");
    }
}

bool Assembly::running() const { return impl_->running.load(); }

AgentServices Assembly::services() const
{
    if (!impl_->running.load()) {
        throw std::logic_error("assembly is not running");
    }

    AgentServices services;
    services.role       = &impl_->control_plane->role().lookup_service();
    services.context    = &impl_->control_plane->context().lookup_service();
    services.process    = &impl_->control_plane->process().lookup_service();
    services.subscriber = &impl_->engine->subscriber_service();
    services.stats      = impl_.get();
    return services;
}

const InitReport& Assembly::init_report() const { return impl_->report; }

}  // namespace hng
