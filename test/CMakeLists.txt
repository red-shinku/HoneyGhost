# ============================================================
# 文件语义化表驱动单元测试
#
# 本目录是顶层项目的子目录，不可独立配置（cmake test/），必须经顶层
# add_subdirectory(test) 构建，以便链接 hng_semantic 及其传递的 include 要求：
#   cmake -S . -B build-agent            # BUILD_TESTING 默认 ON
#   cmake --build build-agent --target test_semantic_file
#   ctest --test-dir build-agent
# ============================================================

# 防呆：独立配置时顶层目标不存在，给出明确指引
if(NOT TARGET hng_semantic)
    message(FATAL_ERROR
        "test/ 是顶层项目的子目录，请从仓库根构建：\n"
        "  cmake -S . -B build-agent && cmake --build build-agent\n"
        "（不要直接对 test/ 执行 cmake）")
endif()

add_executable(test_semantic_syscall test_semantic_syscall.cc)
target_link_libraries(test_semantic_syscall PRIVATE hng_semantic)
add_test(NAME test_semantic_syscall COMMAND test_semantic_syscall)

# 语义聚合：真实 SPSC 单线验证转换、预算与停机排空
add_executable(test_semantic_aggregate test_semantic_aggregate.cc)
target_link_libraries(test_semantic_aggregate PRIVATE
    hng_semantic Threads::Threads)
add_test(NAME test_semantic_aggregate COMMAND test_semantic_aggregate)

# 语义聚合多线：真实双通道 + 测试线验证轮转、每线预算与停机排空
add_executable(test_semantic_multiline test_semantic_multiline.cc)
target_link_libraries(test_semantic_multiline PRIVATE
    hng_semantic Threads::Threads)
add_test(NAME test_semantic_multiline COMMAND test_semantic_multiline)

add_executable(test_context_rule test_context_rule.cc)
target_link_libraries(test_context_rule PRIVATE hng_context_rule)
add_test(NAME test_context_rule COMMAND test_context_rule)

add_executable(test_context_maintainer test_context_maintainer.cc)
target_link_libraries(test_context_maintainer PRIVATE hng_context_maintainer)
add_test(NAME test_context_maintainer COMMAND test_context_maintainer)

# 角色发现公共骨架：状态表与 cgroup 读取，无 IO / 无特权
add_executable(test_role_signal_table test_role_signal_table.cc)
target_link_libraries(test_role_signal_table PRIVATE hng_role_discovery)
add_test(NAME test_role_signal_table COMMAND test_role_signal_table)

add_executable(test_role_cgroup_reader test_role_cgroup_reader.cc)
target_link_libraries(test_role_cgroup_reader PRIVATE hng_role_discovery)
add_test(NAME test_role_cgroup_reader COMMAND test_role_cgroup_reader)

# 控制平面的上下文管理器：五个写接口经队列落地，无 IO / 无特权
add_executable(test_context_manager test_context_manager.cc)
target_link_libraries(test_context_manager PRIVATE hng_context_manager)
add_test(NAME test_context_manager COMMAND test_context_manager)

# 控制平面的上下文关系存储层：单线程直调，无队列 / 无 IO / 无特权
add_executable(test_context_store test_context_store.cc)
target_link_libraries(test_context_store PRIVATE hng_context_manager)
add_test(NAME test_context_store COMMAND test_context_store)

# context 初始计划与 CM seed：计划生成 + 落地，无 IO / 无特权
add_executable(test_context_seed test_context_seed.cc)
target_link_libraries(test_context_seed PRIVATE
    hng_context_maintainer hng_context_manager)
add_test(NAME test_context_seed COMMAND test_context_seed)

# 控制平面的进程管理器：三个注入点走替身，无 IO / 无特权
add_executable(test_process_manager test_process_manager.cc)
target_link_libraries(test_process_manager PRIVATE hng_process_manager)
add_test(NAME test_process_manager COMMAND test_process_manager)

# 控制平面的进程树存储层：单线程直调，无队列 / 无 IO / 无特权
add_executable(test_process_store test_process_store.cc)
target_link_libraries(test_process_store PRIVATE hng_process_manager)
add_test(NAME test_process_store COMMAND test_process_store)

# 内核线程分类：表驱动纯函数，无 IO / 无特权
add_executable(test_kernel_task_class test_kernel_task_class.cc)
target_link_libraries(test_kernel_task_class PRIVATE hng_kernel_task_registry)
add_test(NAME test_kernel_task_class COMMAND test_kernel_task_class)

# 内核线程存储层：单线程直调 + 读多写一并发，无 IO / 无特权
add_executable(test_kernel_task_store test_kernel_task_store.cc)
target_link_libraries(test_kernel_task_store PRIVATE
    hng_kernel_task_registry Threads::Threads)
add_test(NAME test_kernel_task_store COMMAND test_kernel_task_store)

# 内核线程注册表：播种、过滤名单展开与创建者查询，无 IO / 无特权
add_executable(test_kernel_task_registry test_kernel_task_registry.cc)
target_link_libraries(test_kernel_task_registry PRIVATE
    hng_kernel_task_registry)
add_test(NAME test_kernel_task_registry COMMAND test_kernel_task_registry)

# 进程树初始化 seed：单线程直调与临时消费线程，无 IO / 无特权
add_executable(test_process_seed test_process_seed.cc)
target_link_libraries(test_process_seed PRIVATE hng_process_manager)
add_test(NAME test_process_seed COMMAND test_process_seed)

# /proc 快照读取器：伪造根目录验证用户进程与内核线程分流，无特权
add_executable(test_proc_snapshot test_proc_snapshot.cc)
target_link_libraries(test_proc_snapshot PRIVATE hng_assembly hng_process_manager)
add_test(NAME test_proc_snapshot COMMAND test_proc_snapshot)

# 初始化协调器：真实控制面组件 + 手工快照与假 map/probe，不启动组件线程
add_executable(test_init_coordinator test_init_coordinator.cc)
target_link_libraries(test_init_coordinator PRIVATE
    hng_assembly hng_role_filter)
add_test(NAME test_init_coordinator COMMAND test_init_coordinator)

# 装配层生命周期：不加载探针、不连角色源，无 IO / 无特权
add_executable(test_assembly test_assembly.cc)
target_link_libraries(test_assembly PRIVATE hng_assembly)
add_test(NAME test_assembly COMMAND test_assembly)

# 探针加载前内核预检：发行串解析、版本下限与 BTF/tracefs 探测；
# 路径指向临时伪造根目录，无 IO / 无特权
add_executable(test_kernel_preflight
    test_kernel_preflight.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/bpf_environment.cc)
target_include_directories(test_kernel_preflight PRIVATE ${HNG_SOURCE_DIR})
target_link_libraries(test_kernel_preflight PRIVATE hng_util)
add_test(NAME test_kernel_preflight COMMAND test_kernel_preflight)

# BPF map 基础件：仅 hng_bpf_map 与 bpf syscall 替身，无 libbpf / 无特权
add_executable(test_bpf_map test_bpf_map.cc)
target_link_libraries(test_bpf_map PRIVATE hng_bpf_map)
target_link_options(test_bpf_map PRIVATE "LINKER:--wrap=syscall")
add_test(NAME test_bpf_map COMMAND test_bpf_map)

# BPF map 只读接口：syscall 与 libbpf 调用走替身，无 libbpf 权限要求
if(TARGET hng_bpf_loader)
    add_executable(test_bpf_map_reader test_bpf_map_reader.cc)
    target_link_libraries(test_bpf_map_reader PRIVATE hng_bpf_loader)
    target_link_options(test_bpf_map_reader PRIVATE
        "LINKER:--wrap=syscall"
        "LINKER:--wrap=bpf_map_lookup_elem"
        "LINKER:--wrap=libbpf_num_possible_cpus")
    add_test(NAME test_bpf_map_reader COMMAND test_bpf_map_reader)
endif()

# 目标内核能力检查使用真实 libbpf，不依赖骨架替身。
if(TARGET hng_bpf_loader)
    foreach(check IN ITEMS btf_checks bpf_features)
        add_executable(test_${check} test_${check}.cc)
        target_include_directories(test_${check} PRIVATE ${HNG_BPF_LOADER_LIBBPF_INCLUDE_DIR})
        target_link_libraries(test_${check} PRIVATE hng_bpf_loader ${HNG_BPF_LOADER_LIBBPF_LIBRARY})
        add_test(NAME test_${check} COMMAND test_${check})
    endforeach()
    target_link_options(test_bpf_features PRIVATE "LINKER:--wrap=syscall")
endif()

# 公共头不得拉入 libbpf 或 linux/bpf.h；只编译头与静态断言，不链接实现
add_executable(test_bpf_public_header test_bpf_public_header.cc)
target_include_directories(test_bpf_public_header PRIVATE ${HNG_SOURCE_DIR})
add_test(NAME test_bpf_public_header COMMAND test_bpf_public_header)

# tracefs 根与 tracepoint 存在性：临时目录伪造 events 树与挂载表，无特权
add_executable(test_tracefs test_tracefs.cc)
target_link_libraries(test_tracefs PRIVATE hng_util)
add_test(NAME test_tracefs COMMAND test_tracefs)

# UTF-8 收敛：合法序列保留、非法字节替换与定长缓冲边界，无 IO / 无特权
add_executable(test_utf8_sanitize test_utf8_sanitize.cc)
target_link_libraries(test_utf8_sanitize PRIVATE hng_util)
add_test(NAME test_utf8_sanitize COMMAND test_utf8_sanitize)

# 可执行目标的用法输出：不阻塞信号、不构造装配层
add_test(NAME hng_agent_help COMMAND hng_agent --help)

# 通知队列（公共件，header-only）：无 IO / 无特权
add_executable(test_notification_queue test_notification_queue.cc)
target_include_directories(test_notification_queue PRIVATE ${HNG_SOURCE_DIR})
add_test(NAME test_notification_queue COMMAND test_notification_queue)

# 延迟关系表（公共件，header-only）：无 IO / 无特权
add_executable(test_deferred_relation_table test_deferred_relation_table.cc)
target_include_directories(test_deferred_relation_table PRIVATE ${HNG_SOURCE_DIR})
add_test(NAME test_deferred_relation_table COMMAND test_deferred_relation_table)

# 墓碑表（公共件，header-only）：无 IO / 无特权
add_executable(test_tombstone_table test_tombstone_table.cc)
target_include_directories(test_tombstone_table PRIVATE ${HNG_SOURCE_DIR})
add_test(NAME test_tombstone_table COMMAND test_tombstone_table)

# SPSC 无锁队列（公共件，header-only）：单生产者单消费者，无 IO / 无特权
add_executable(test_spsc_queue test_spsc_queue.cc)
target_include_directories(test_spsc_queue PRIVATE ${HNG_SOURCE_DIR})
add_test(NAME test_spsc_queue COMMAND test_spsc_queue)

# 事件通道与事件循环（公共件，header-only）：合并唤醒、关闭与按 tag 报就绪
add_executable(test_event_channel test_event_channel.cc)
target_include_directories(test_event_channel PRIVATE ${HNG_SOURCE_DIR})
target_link_libraries(test_event_channel PRIVATE Threads::Threads)
add_test(NAME test_event_channel COMMAND test_event_channel)

# 统一日志（公共件，spdlog 后端）：重定向 stderr 断言输出，无 IO / 无特权
add_executable(test_log test_log.cc)
target_link_libraries(test_log PRIVATE hng_log)
target_compile_definitions(test_log PRIVATE HNG_LOG_TAG="test")
add_test(NAME test_log COMMAND test_log)

# 配置文档：通用 INI 子集解析与类型读取，无 IO / 无特权
add_executable(test_config_document test_config_document.cc)
target_link_libraries(test_config_document PRIVATE hng_config)
add_test(NAME test_config_document COMMAND test_config_document)

# 主配置：文件、环境变量、路径解析与引用检查；用例从仓库根读 config/agent.conf
add_executable(test_agent_config test_agent_config.cc)
target_link_libraries(test_agent_config PRIVATE hng_config)
add_test(NAME test_agent_config COMMAND test_agent_config)
set_tests_properties(test_agent_config PROPERTIES
    WORKING_DIRECTORY ${HNG_SOURCE_DIR})

# 运行时信息过滤器（实现在 hng_event_data；头文件传递需要 proto 生成物）
add_executable(test_runtime_info_filter test_runtime_info_filter.cc)
target_link_libraries(test_runtime_info_filter PRIVATE hng_event_data)
add_test(NAME test_runtime_info_filter COMMAND test_runtime_info_filter)

# 事件模型契约：C↔C++ 枚举同值、窄化边界与 SUBTYPE 值域，无 proto / 无特权
add_executable(test_event_model_contract test_event_model_contract.cc)
target_link_libraries(test_event_model_contract PRIVATE hng_event_data)
add_test(NAME test_event_model_contract COMMAND test_event_model_contract)

# 归属快照服务：查询接口走替身，无 IO / 无特权
add_executable(test_attribution_service test_attribution_service.cc)
target_link_libraries(test_attribution_service PRIVATE hng_runtime_engine)
add_test(NAME test_attribution_service COMMAND test_attribution_service)

# 运行时引擎的包装器：纯转换，无 IO / 无特权
add_executable(test_runtime_packaging test_runtime_packaging.cc)
target_link_libraries(test_runtime_packaging PRIVATE hng_runtime_engine)
add_test(NAME test_runtime_packaging COMMAND test_runtime_packaging)

# 运行时引擎的流水线：控制平面的注入点走替身，语义队列为真实 SPSC，无特权
add_executable(test_runtime_pipeline test_runtime_pipeline.cc)
target_link_libraries(test_runtime_pipeline PRIVATE hng_runtime_engine)
add_test(NAME test_runtime_pipeline COMMAND test_runtime_pipeline)

# 运行时引擎的分发器：订阅者走替身，无 IO / 无特权
add_executable(test_runtime_event_dispatcher test_runtime_event_dispatcher.cc)
target_link_libraries(test_runtime_event_dispatcher PRIVATE hng_runtime_engine)
add_test(NAME test_runtime_event_dispatcher COMMAND test_runtime_event_dispatcher)

# 运行时引擎的主循环：控制平面走替身，引擎独占一条测试线程，无特权
add_executable(test_runtime_engine test_runtime_engine.cc)
target_link_libraries(test_runtime_engine PRIVATE hng_runtime_engine)
add_test(NAME test_runtime_engine COMMAND test_runtime_engine)

# 运行时引擎多源：测试源验证轮转、每源预算与载荷变体，无特权
add_executable(test_runtime_engine_sources test_runtime_engine_sources.cc)
target_link_libraries(test_runtime_engine_sources PRIVATE
    hng_runtime_engine Threads::Threads)
add_test(NAME test_runtime_engine_sources COMMAND test_runtime_engine_sources)

# ============================================================
# CLI 服务端模块
#
# 订阅队列与订阅流的挂起要用协程引擎，故链接 hng_cli_server（传递 userver::core）
# 与 hng_cli_proto；-DHNG_ENABLE_CLI_SERVER=OFF 时该目标不存在，整段跳过
# ============================================================
if(TARGET hng_cli_server)
    # 订阅流的事件队列：生产者普通线程、消费者 userver 任务
    add_executable(test_cli_event_queue test_cli_event_queue.cc)
    target_link_libraries(test_cli_event_queue PRIVATE hng_cli_server)
    add_test(NAME test_cli_event_queue COMMAND test_cli_event_queue)

    # 订阅流与流表：引擎走替身，无特权
    add_executable(test_cli_stream test_cli_stream.cc)
    target_link_libraries(test_cli_stream PRIVATE hng_cli_server)
    add_test(NAME test_cli_stream COMMAND test_cli_stream)

    # 订阅参数 → 过滤器：表驱动，纯值对象
    add_executable(test_cli_subscription_params test_cli_subscription_params.cc)
    target_link_libraries(test_cli_subscription_params PRIVATE hng_cli_server)
    add_test(NAME test_cli_subscription_params COMMAND test_cli_subscription_params)

    # 事件 → 响应报文：纯转换，无 IO
    add_executable(test_cli_event_converter test_cli_event_converter.cc)
    target_link_libraries(test_cli_event_converter PRIVATE hng_cli_server)
    add_test(NAME test_cli_event_converter COMMAND test_cli_event_converter)

    # 静态配置 schema：解析 YAML 文本并核对配置项
    add_executable(test_cli_server_config test_cli_server_config.cc)
    target_link_libraries(test_cli_server_config PRIVATE hng_cli_server)
    add_test(NAME test_cli_server_config COMMAND test_cli_server_config)

    # 端到端：子进程跑粗糙装配的 userver 应用，父进程用标准 gRPC 客户端断言
    # 依赖 Unix socket 与 fork，故仅在类 Unix 平台注册
    add_executable(e2e_cli_server e2e_cli_server.cc)
    target_link_libraries(e2e_cli_server PRIVATE hng_cli_server userver::grpc)
    add_test(NAME e2e_cli_server COMMAND e2e_cli_server)
    set_tests_properties(e2e_cli_server PROPERTIES TIMEOUT 120)

    # 真实 agent：子进程跑 hng_agent，父进程断言查询面、CLI 关闭与旧参数拒绝；
    # 需要 /proc 与 /tmp，无特权
    add_executable(e2e_agent_cli e2e_agent_cli.cc)
    target_link_libraries(e2e_agent_cli PRIVATE hng_cli_server userver::grpc)
    add_test(NAME e2e_agent_cli COMMAND e2e_agent_cli $<TARGET_FILE:hng_agent>)
    # 就绪判定读 CLI 关闭模式的 info 日志，固定级别避免宿主环境覆盖
    set_tests_properties(e2e_agent_cli PROPERTIES
        TIMEOUT 120
        ENVIRONMENT "HNG_LOG_LEVEL=info")
endif()

# 控制平面的角色关系表：纯内存，无 IO / 无特权
add_executable(test_role_relation_store test_role_relation_store.cc)
target_link_libraries(test_role_relation_store PRIVATE hng_control_plane)
add_test(NAME test_role_relation_store COMMAND test_role_relation_store)

# 控制面组件句柄：经公共头构造、状态初值、服务访问器身份，无 IO / 无特权
add_executable(test_component_handles test_component_handles.cc)
target_link_libraries(test_component_handles PRIVATE
    hng_process_manager hng_context_manager hng_control_plane)
add_test(NAME test_component_handles COMMAND test_component_handles)

# 控制面聚合句柄：装配三组件、服务取用、名额互斥与释放后重建，无 IO / 无特权
add_executable(test_control_plane_aggregate test_control_plane_aggregate.cc)
target_link_libraries(test_control_plane_aggregate PRIVATE hng_control_plane)
add_test(NAME test_control_plane_aggregate COMMAND test_control_plane_aggregate)

# 控制平面的角色管理器：队列与消费线程，cgroup 读取走注入点，无特权
add_executable(test_role_manager test_role_manager.cc)
target_link_libraries(test_role_manager PRIVATE hng_control_plane)
add_test(NAME test_role_manager COMMAND test_role_manager)

# 角色初始化期：源屏障、drain、状态机与对账，无 IO / 无特权
add_executable(test_role_init test_role_init.cc)
target_link_libraries(test_role_init PRIVATE hng_control_plane hng_role_discovery)
add_test(NAME test_role_init COMMAND test_role_init)

# 角色管理器端到端校验：装配形态 + 假发现器 + 真实 cgroup 读取，无特权
add_executable(verify_role_manager verify_role_manager.cc)
target_link_libraries(verify_role_manager PRIVATE hng_control_plane)
add_test(NAME verify_role_manager COMMAND verify_role_manager)

# 用户态角色过滤：策略、成员刷新、初始名单与消费线程，无 IO / 无特权
add_executable(test_role_filter test_role_filter.cc)
target_link_libraries(test_role_filter PRIVATE hng_role_filter)
add_test(NAME test_role_filter COMMAND test_role_filter)
# 用例按 scripts/test-role-filter.sh 的方式从仓库根读取 config/ 并用 build-agent/
set_tests_properties(test_role_filter PROPERTIES
    WORKING_DIRECTORY ${HNG_SOURCE_DIR})

# 真实 RoleManager → RoleFilter：成员枚举与 map 走替身，无 IO / 无特权
add_executable(test_role_filter_integration test_role_filter_integration.cc)
target_link_libraries(test_role_filter_integration PRIVATE
    hng_role_filter hng_control_plane)
add_test(NAME test_role_filter_integration COMMAND test_role_filter_integration)

# 名单 map 的 BPF 后端：仅本测试程序用 --wrap 替换 syscall，无 IO / 无特权
add_executable(test_process_filter_map_backend
    test_process_filter_map_backend.cc
    ${HNG_SOURCE_DIR}/agent/role_filter/src/process_filter_map.cc)
target_include_directories(test_process_filter_map_backend PRIVATE
    ${HNG_SOURCE_DIR})
target_link_libraries(test_process_filter_map_backend PRIVATE
    Threads::Threads hng_bpf_map)
target_link_options(test_process_filter_map_backend PRIVATE
    "LINKER:--wrap=syscall")
add_test(NAME test_process_filter_map_backend
    COMMAND test_process_filter_map_backend)

# 内核侧角色过滤：包含真实过滤头与探针源码，主机模拟 bpf 辅助函数
add_executable(test_kernel_role_filter test_kernel_role_filter.cc)
target_include_directories(test_kernel_role_filter PRIVATE
    ${HNG_SOURCE_DIR} ${HNG_SOURCE_DIR}/test/fixtures/kernel_filter)
add_test(NAME test_kernel_role_filter COMMAND test_kernel_role_filter)

# 内核侧路径解析：包含真实解析头，主机模拟 CO-RE 宏与读取 helper
add_executable(test_path_resolver test_path_resolver.cc)
target_include_directories(test_path_resolver PRIVATE
    ${HNG_SOURCE_DIR} ${HNG_SOURCE_DIR}/test/fixtures/kernel_path)
add_test(NAME test_path_resolver COMMAND test_path_resolver)

# 内核侧生命周期读取：主机模拟 CO-RE 位移和内核读取 helper。
add_executable(test_lifecycle_reads test_lifecycle_reads.cc)
target_include_directories(test_lifecycle_reads PRIVATE ${HNG_SOURCE_DIR})
add_test(NAME test_lifecycle_reads COMMAND test_lifecycle_reads)

# 内核侧 io_uring 与 workqueue 兼容读取：主机模拟 CO-RE 与读取 helper。
foreach(probe IN ITEMS io_uring workqueue)
    add_executable(test_${probe}_compat test_${probe}_compat.cc)
    target_include_directories(test_${probe}_compat PRIVATE ${HNG_SOURCE_DIR})
    add_test(NAME test_${probe}_compat COMMAND test_${probe}_compat)
endforeach()
target_include_directories(test_io_uring_compat BEFORE PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/kernel_filter)

# containerd 角色发现源：经真实 Unix socket 与假翻译进程对打，无特权
if(TARGET hng_role_containerd)
    add_executable(test_role_containerd_discoverer test_role_containerd_discoverer.cc)
    target_link_libraries(test_role_containerd_discoverer PRIVATE hng_role_containerd)
    add_test(NAME test_role_containerd_discoverer COMMAND test_role_containerd_discoverer)

    # 阶段 04 端到端校验（需先起翻译进程，不注册为 ctest 用例）
    #   sudo build-agent/test/verify_role_containerd
    add_executable(verify_role_containerd verify_role_containerd.cc)
    target_link_libraries(verify_role_containerd PRIVATE hng_role_containerd)
endif()

# systemd 角色发现源：libsystemd 不可用时该目标不存在，一并跳过
if(TARGET hng_role_systemd)
    add_executable(test_role_systemd_discoverer test_role_systemd_discoverer.cc)
    target_link_libraries(test_role_systemd_discoverer PRIVATE hng_role_systemd)
    add_test(NAME test_role_systemd_discoverer COMMAND test_role_systemd_discoverer)

    # 阶段 03 端到端校验（需 root 连真实 system bus，不注册为 ctest 用例）
    #   sudo build-agent/test/verify_role_systemd
    add_executable(verify_role_systemd verify_role_systemd.cc)
    target_link_libraries(verify_role_systemd PRIVATE hng_role_systemd)
endif()

# ============================================================
# 阶段 01 端到端校验（需 root 与 BPF 权限，不注册为 ctest 用例）
#
#   make ebpf        # 产出 kernel/build/syscalls.bpf.o，见 kernel/CMakeLists.txt
#   sudo build-agent/test/verify_starttime
#
# libbpf 缺失时跳过，不影响其余目标
# ============================================================
find_library(LIBBPF_LIB bpf)
if(LIBBPF_LIB)
    add_executable(verify_starttime verify_starttime.cc)
    target_include_directories(verify_starttime PRIVATE ${HNG_SOURCE_DIR})
    target_link_libraries(verify_starttime PRIVATE ${LIBBPF_LIB}
                                                      Threads::Threads)
else()
    message(STATUS "libbpf 未找到，跳过 verify_starttime")
endif()

# ============================================================
# 采集吞吐压测（需 root 与 BPF 权限，不注册为 ctest 用例）
#
#   make ebpf        # 产出 kernel/build/syscalls.bpf.o
#   sudo build-agent/test/bench_syscalls --profile mixed --seconds 10
#
# 只链接 hng_util 与 libbpf：不引入 hng_collector 的 spdlog 运行时依赖，
# 构建产物可直接在宿主上运行。libbpf 缺失时跳过。
# ============================================================
if(LIBBPF_LIB)
    add_executable(bench_syscalls bench/bench_syscalls.cc)
    target_include_directories(bench_syscalls PRIVATE ${HNG_SOURCE_DIR})
    target_link_libraries(bench_syscalls PRIVATE hng_util Threads::Threads
                                                    ${LIBBPF_LIB})
else()
    message(STATUS "libbpf 未找到，跳过 bench_syscalls")
endif()

# ============================================================
# 事件流水线分段压测（语料回放，不依赖 BPF 与 root）
#
# 不注册为 ctest 用例：结果依赖宿主 CPU 与调度，不适合作为断言。
#   build-bench/test/bench_event_pipeline --stage semantic --trace /tmp/p1.trace
# ============================================================
add_executable(bench_event_pipeline
    bench/bench_event_pipeline.cc
    bench/bench_semantic.cc
    bench/bench_engine.cc
    bench/bench_chain.cc
    bench/chain_core.cc)
target_include_directories(bench_event_pipeline PRIVATE ${HNG_SOURCE_DIR})
# hng_control_plane 提供 L2 的 Process/Context 真实组件与工厂
# （PUBLIC 带出 hng_process_manager 与 hng_context_manager）
target_link_libraries(bench_event_pipeline PRIVATE
    hng_semantic hng_runtime_engine hng_control_plane Threads::Threads)

# CLI 段：子进程跑 userver CLI 服务端、父进程用裸 grpc++ 收流。
# -DHNG_ENABLE_CLI_SERVER=OFF 时 hng_cli_server 不存在，整段跳过。
if(TARGET hng_cli_server)
    target_sources(bench_event_pipeline PRIVATE bench/bench_cli.cc)
    target_compile_definitions(bench_event_pipeline PRIVATE
        HNG_BENCH_CLI_STAGE=1)
    # 与 e2e_cli_server 相同的链接项：userver::grpc 带出 grpc++ 与生成代码
    target_link_libraries(bench_event_pipeline PRIVATE
        hng_cli_server userver::grpc)
endif()

# BPF 加载器与采集线测试：骨架替身 + --wrap 系统调用，不依赖真实 eBPF。
set(HNG_BPF_LOADER_MOCK_DIR ${CMAKE_CURRENT_BINARY_DIR}/bpf-loader-mocks)
file(MAKE_DIRECTORY ${HNG_BPF_LOADER_MOCK_DIR}/kernel)
file(MAKE_DIRECTORY ${HNG_BPF_LOADER_MOCK_DIR}/bpf)
foreach(probe syscalls kthread io_uring workqueue net umh)
    configure_file(fixtures/bpf_loader_stub.hpp
        ${HNG_BPF_LOADER_MOCK_DIR}/kernel/${probe}.skel.h COPYONLY)
endforeach()
configure_file(fixtures/bpf_loader_stub.hpp
    ${HNG_BPF_LOADER_MOCK_DIR}/bpf/libbpf.h COPYONLY)
configure_file(fixtures/bpf_loader_stub.hpp
    ${HNG_BPF_LOADER_MOCK_DIR}/bpf/bpf.h COPYONLY)
configure_file(fixtures/libbpf_version_stub.h
    ${HNG_BPF_LOADER_MOCK_DIR}/bpf/libbpf_version.h COPYONLY)

# 保留真实决策逻辑，只替换依赖目标内核的 BTF 和 BPF 检查。
set(HNG_BPF_MOCK_COMPAT_SOURCES
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/compat/probe_plan.cc
    fixtures/bpf_compat_stub.cc)

# 加载器生命周期：open/load、map ABI、跳过 tracepoint、attach/detach。
add_executable(test_bpf_loader
    test_bpf_loader.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/io_uring_probe_loader.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/kthread_probe_loader.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/net_probe_loader.cc
    ${HNG_BPF_MOCK_COMPAT_SOURCES}
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/probe_attach.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/skeleton_program_loader.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/syscall_probe_loader.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/umh_probe_loader.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/workqueue_probe_loader.cc)
target_include_directories(test_bpf_loader PRIVATE
    ${HNG_BPF_LOADER_MOCK_DIR} ${HNG_SOURCE_DIR})
target_link_libraries(test_bpf_loader PRIVATE
    hng_bpf_map hng_util hng_log)
target_compile_definitions(test_bpf_loader
    PRIVATE HNG_LOG_TAG="bpf_loader")
target_link_options(test_bpf_loader PRIVATE "LINKER:--wrap=syscall")
add_test(NAME test_bpf_loader COMMAND test_bpf_loader)

# 加载器聚合：假 loader 验证顺序、fail-fast、回滚与统计，不链接 libbpf。
add_executable(test_bpf_program_group
    test_bpf_program_group.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/bpf_program_group.cc)
target_include_directories(test_bpf_program_group PRIVATE ${HNG_SOURCE_DIR})
add_test(NAME test_bpf_program_group COMMAND test_bpf_program_group)

# ringbuf reader：handler 注入、预算、epoll fd 与 fd 释放。
add_executable(test_bpf_ringbuf_reader
    test_bpf_ringbuf_reader.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/ringbuf_reader.cc)
target_include_directories(test_bpf_ringbuf_reader PRIVATE
    ${HNG_BPF_LOADER_MOCK_DIR} ${HNG_SOURCE_DIR})
target_link_libraries(test_bpf_ringbuf_reader PRIVATE hng_bpf_map)
target_link_options(test_bpf_ringbuf_reader PRIVATE
    "LINKER:--wrap=syscall"
    "LINKER:--wrap=fcntl")
add_test(NAME test_bpf_ringbuf_reader COMMAND test_bpf_ringbuf_reader)

# 采集线：真实 loader + reader（替身骨架）验证解析、malformed、通道与统计。
add_executable(test_collector_syscall_line
    test_collector_syscall_line.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/bpf_map_reader.cc
    ${HNG_BPF_MOCK_COMPAT_SOURCES}
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/probe_attach.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/ringbuf_reader.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/skeleton_program_loader.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/syscall_probe_loader.cc
    ${HNG_SOURCE_DIR}/agent/collector/src/syscall_event_collector.cc)
target_include_directories(test_collector_syscall_line PRIVATE
    ${HNG_BPF_LOADER_MOCK_DIR} ${HNG_SOURCE_DIR})
target_link_libraries(test_collector_syscall_line PRIVATE
    hng_bpf_map hng_util hng_log)
target_compile_definitions(test_collector_syscall_line
    PRIVATE HNG_LOG_TAG="collector")
target_link_options(test_collector_syscall_line PRIVATE
    "LINKER:--wrap=syscall"
    "LINKER:--wrap=fcntl"
    "LINKER:--wrap=bpf_map_lookup_elem"
    "LINKER:--wrap=libbpf_num_possible_cpus")
add_test(NAME test_collector_syscall_line
    COMMAND test_collector_syscall_line)

# 内核线程语义线：纯转换，无 IO / 无特权
add_executable(test_semantic_kthread test_semantic_kthread.cc)
target_link_libraries(test_semantic_kthread PRIVATE hng_semantic)
add_test(NAME test_semantic_kthread COMMAND test_semantic_kthread)

add_executable(test_semantic_workqueue test_semantic_workqueue.cc)
target_link_libraries(test_semantic_workqueue PRIVATE hng_semantic)
add_test(NAME test_semantic_workqueue COMMAND test_semantic_workqueue)

add_executable(test_semantic_io_uring test_semantic_io_uring.cc)
target_link_libraries(test_semantic_io_uring PRIVATE hng_semantic)
add_test(NAME test_semantic_io_uring COMMAND test_semantic_io_uring)

add_executable(test_semantic_net test_semantic_net.cc)
target_link_libraries(test_semantic_net PRIVATE hng_semantic)
add_test(NAME test_semantic_net COMMAND test_semantic_net)

add_executable(test_semantic_umh test_semantic_umh.cc)
target_link_libraries(test_semantic_umh PRIVATE hng_semantic)
add_test(NAME test_semantic_umh COMMAND test_semantic_umh)

add_executable(test_function_symbolizer test_function_symbolizer.cc)
target_link_libraries(test_function_symbolizer PRIVATE hng_semantic)
add_test(NAME test_function_symbolizer COMMAND test_function_symbolizer)

# 系统调用线的模块关注：模块加载/卸载驱动符号字典与 text 页集合，无 IO /
# 无特权
add_executable(test_semantic_module_watch test_semantic_module_watch.cc)
target_link_libraries(test_semantic_module_watch PRIVATE hng_semantic)
add_test(NAME test_semantic_module_watch COMMAND test_semantic_module_watch)

# 令牌分配器与关联表 ABI：纯常量与布局断言，无 IO / 无特权
add_executable(test_corr_allocator test_corr_allocator.cc)
target_include_directories(test_corr_allocator PRIVATE ${HNG_SOURCE_DIR})
add_test(NAME test_corr_allocator COMMAND test_corr_allocator)

# 内核线程采集线：真实 loader + reader（替身骨架）验证解析、malformed 与统计。
add_executable(test_collector_kthread_line
    test_collector_kthread_line.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/bpf_map_reader.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/kthread_probe_loader.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/net_probe_loader.cc
    ${HNG_BPF_MOCK_COMPAT_SOURCES}
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/probe_attach.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/ringbuf_reader.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/skeleton_program_loader.cc
    ${HNG_SOURCE_DIR}/agent/collector/src/kthread_event_collector.cc)
target_include_directories(test_collector_kthread_line PRIVATE
    ${HNG_BPF_LOADER_MOCK_DIR} ${HNG_SOURCE_DIR})
target_link_libraries(test_collector_kthread_line PRIVATE
    hng_bpf_map hng_util hng_log)
target_compile_definitions(test_collector_kthread_line
    PRIVATE HNG_LOG_TAG="collector")
target_link_options(test_collector_kthread_line PRIVATE
    "LINKER:--wrap=syscall"
    "LINKER:--wrap=fcntl"
    "LINKER:--wrap=bpf_map_lookup_elem"
    "LINKER:--wrap=libbpf_num_possible_cpus")
add_test(NAME test_collector_kthread_line
    COMMAND test_collector_kthread_line)


# workqueue 采集线：真实 loader + reader（替身骨架）验证解析、malformed 与统计。
add_executable(test_collector_workqueue_line
    test_collector_workqueue_line.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/bpf_map_reader.cc
    ${HNG_BPF_MOCK_COMPAT_SOURCES}
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/probe_attach.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/ringbuf_reader.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/skeleton_program_loader.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/workqueue_probe_loader.cc
    ${HNG_SOURCE_DIR}/agent/collector/src/workqueue_event_collector.cc)
target_include_directories(test_collector_workqueue_line PRIVATE
    ${HNG_BPF_LOADER_MOCK_DIR} ${HNG_SOURCE_DIR})
target_link_libraries(test_collector_workqueue_line PRIVATE
    hng_bpf_map hng_util hng_log)
target_compile_definitions(test_collector_workqueue_line
    PRIVATE HNG_LOG_TAG="collector")
target_link_options(test_collector_workqueue_line PRIVATE
    "LINKER:--wrap=syscall"
    "LINKER:--wrap=fcntl"
    "LINKER:--wrap=bpf_map_lookup_elem"
    "LINKER:--wrap=libbpf_num_possible_cpus")
add_test(NAME test_collector_workqueue_line
    COMMAND test_collector_workqueue_line)
# io_uring 采集线：真实 loader + reader（替身骨架）验证解析、malformed 与统计。
add_executable(test_collector_io_uring_line
    test_collector_io_uring_line.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/bpf_map_reader.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/io_uring_probe_loader.cc
    ${HNG_BPF_MOCK_COMPAT_SOURCES}
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/probe_attach.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/ringbuf_reader.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/skeleton_program_loader.cc
    ${HNG_SOURCE_DIR}/agent/collector/src/io_uring_event_collector.cc)
target_include_directories(test_collector_io_uring_line PRIVATE
    ${HNG_BPF_LOADER_MOCK_DIR} ${HNG_SOURCE_DIR})
target_link_libraries(test_collector_io_uring_line PRIVATE
    hng_bpf_map hng_util hng_log)
target_compile_definitions(test_collector_io_uring_line
    PRIVATE HNG_LOG_TAG="collector")
target_link_options(test_collector_io_uring_line PRIVATE
    "LINKER:--wrap=syscall"
    "LINKER:--wrap=fcntl"
    "LINKER:--wrap=bpf_map_lookup_elem"
    "LINKER:--wrap=libbpf_num_possible_cpus")
add_test(NAME test_collector_io_uring_line
    COMMAND test_collector_io_uring_line)
# net 采集线：真实 loader + reader（替身骨架）验证解析、malformed 与统计。
add_executable(test_collector_net_line
    test_collector_net_line.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/bpf_map_reader.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/net_probe_loader.cc
    ${HNG_BPF_MOCK_COMPAT_SOURCES}
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/probe_attach.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/ringbuf_reader.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/skeleton_program_loader.cc
    ${HNG_SOURCE_DIR}/agent/collector/src/net_event_collector.cc)
target_include_directories(test_collector_net_line PRIVATE
    ${HNG_BPF_LOADER_MOCK_DIR} ${HNG_SOURCE_DIR})
target_link_libraries(test_collector_net_line PRIVATE
    hng_bpf_map hng_util hng_log)
target_compile_definitions(test_collector_net_line
    PRIVATE HNG_LOG_TAG="collector")
target_link_options(test_collector_net_line PRIVATE
    "LINKER:--wrap=syscall"
    "LINKER:--wrap=fcntl"
    "LINKER:--wrap=bpf_map_lookup_elem"
    "LINKER:--wrap=libbpf_num_possible_cpus")
add_test(NAME test_collector_net_line
    COMMAND test_collector_net_line)

# umh 采集线：真实 loader + reader（替身骨架）验证解析、malformed 与统计。
add_executable(test_collector_umh_line
    test_collector_umh_line.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/bpf_map_reader.cc
    ${HNG_BPF_MOCK_COMPAT_SOURCES}
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/probe_attach.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/ringbuf_reader.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/skeleton_program_loader.cc
    ${HNG_SOURCE_DIR}/agent/bpf_loader/src/umh_probe_loader.cc
    ${HNG_SOURCE_DIR}/agent/collector/src/umh_event_collector.cc)
target_include_directories(test_collector_umh_line PRIVATE
    ${HNG_BPF_LOADER_MOCK_DIR} ${HNG_SOURCE_DIR})
target_link_libraries(test_collector_umh_line PRIVATE
    hng_bpf_map hng_util hng_log)
target_compile_definitions(test_collector_umh_line
    PRIVATE HNG_LOG_TAG="collector")
target_link_options(test_collector_umh_line PRIVATE
    "LINKER:--wrap=syscall"
    "LINKER:--wrap=fcntl"
    "LINKER:--wrap=bpf_map_lookup_elem"
    "LINKER:--wrap=libbpf_num_possible_cpus")
add_test(NAME test_collector_umh_line COMMAND test_collector_umh_line)

# 采集聚合：假线 + eventfd 验证 epoll 唤醒、预算与停机排空，不依赖 libbpf。
add_executable(test_collector_aggregate
    test_collector_aggregate.cc
    ${HNG_SOURCE_DIR}/agent/collector/src/collector.cc)
target_include_directories(test_collector_aggregate PRIVATE ${HNG_SOURCE_DIR})
target_link_libraries(test_collector_aggregate PRIVATE
    Threads::Threads hng_log)
target_compile_definitions(test_collector_aggregate
    PRIVATE HNG_LOG_TAG="collector")
add_test(NAME test_collector_aggregate COMMAND test_collector_aggregate)

# 公共头独立编译：不提供骨架替身或 libbpf 的 include 路径。
add_library(test_collector_public_header OBJECT test_collector_public_header.cc)
target_include_directories(test_collector_public_header PRIVATE ${HNG_SOURCE_DIR})

# 组件工厂的存活名额契约：采集组件随目标存在，其余组件始终可测。
add_executable(test_component_factories test_component_factories.cc)
target_link_libraries(test_component_factories PRIVATE
    hng_semantic hng_role_filter hng_runtime_engine
    hng_process_manager hng_context_manager hng_control_plane
    hng_role_discovery_component)
if(TARGET hng_collector)
    target_link_libraries(test_component_factories PRIVATE hng_collector)
    target_compile_definitions(test_component_factories
        PRIVATE HNG_HAVE_COLLECTOR=1)
endif()
add_test(NAME test_component_factories COMMAND test_component_factories)
