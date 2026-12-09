cmake_minimum_required(VERSION 3.16)
project(HoneyGhostAgent LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
# 供 clangd 等语言服务器使用：导出编译数据库到构建目录
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Debug)
endif()
add_compile_options(-Wall -Wextra)

# ============================================================
# 构建版本信息
#
# 由 Makefile 或 CI 以 -D 注入；缺省值只在直接调用 cmake 且未传参时出现。
# ============================================================
set(HNG_VERSION "dev" CACHE STRING "构建版本号")
set(HNG_COMMIT "unknown" CACHE STRING "构建提交哈希")
set(HNG_BUILD_DATE "unknown" CACHE STRING "构建时间（UTC，ISO 8601）")

# 仓库根目录作为 include 根，统一以 repo-root-relative 形式包含头文件
set(HNG_SOURCE_DIR ${CMAKE_CURRENT_SOURCE_DIR})

# ============================================================
# eBPF 探针与骨架
#
# 不依赖任何 C++ 目标，产物落源码树；clang / bpftool 缺失时整个子目录为空目标。
# ============================================================
add_subdirectory(kernel)

# ============================================================
# 事件数据结构：proto 生成载荷 + 手写组合结构
#   proto/syscall_event.proto → ${PROTO_GEN_DIR}/syscall_event.pb.{h,cc}
# ============================================================
find_package(Protobuf REQUIRED)
set(PROTO_GEN_DIR ${CMAKE_BINARY_DIR}/generated/event_data)
file(MAKE_DIRECTORY ${PROTO_GEN_DIR})

# 载荷由 proto 生成；手写的事件结构 syscall_event.hpp / kthread_event.hpp 为
# header-only，订阅过滤器 filter_expr / runtime_info_filter 有实现源文件。
# 各 TYPE 的语义载荷分别落在 syscall_event.proto / kthread_event.proto；
# cli_service.proto 只承载服务报文与 eventrecord 的 oneof 包装，由 CLI 模块
# 单独生成并引用这里生成的载荷头。
add_library(hng_event_data STATIC
    agent/event_data/src/filter_expr.cc
    agent/event_data/src/runtime_info_filter.cc
)
target_include_directories(hng_event_data PUBLIC
    ${PROTO_GEN_DIR}
    ${HNG_SOURCE_DIR}
)
target_link_libraries(hng_event_data PUBLIC protobuf::libprotobuf)
protobuf_generate(TARGET hng_event_data LANGUAGE cpp
    PROTOS proto/syscall_event.proto proto/kthread_event.proto
           proto/io_uring_event.proto proto/workqueue_event.proto
           proto/net_event.proto proto/umh_event.proto
    IMPORT_DIRS ${HNG_SOURCE_DIR}/proto
    PROTOC_OUT_DIR ${PROTO_GEN_DIR}
)

# ============================================================
# 统一日志
#
# 公共头只依赖 fmt；spdlog 仅出现在 log.cc。系统 spdlog 为 external fmt
# 构建，与 fmt 10 同版本，故不切换到 header-only 或内置 fmt。
# ============================================================
find_package(fmt REQUIRED)
find_package(spdlog REQUIRED)
add_library(hng_log STATIC
    agent/util/src/log.cc
)
target_include_directories(hng_log PUBLIC
    ${HNG_SOURCE_DIR}
)
target_link_libraries(hng_log
    PUBLIC fmt::fmt
    PRIVATE spdlog::spdlog
)
# log.cc 自身的告警（如无法识别的 HNG_LOG_LEVEL）以 "log" 为模块名
target_compile_definitions(hng_log PRIVATE HNG_LOG_TAG="log")

# ============================================================
# 公共工具
#
# 只依赖标准库；tracefs 解析供装配层预检与采集器共用。
# ============================================================
add_library(hng_util STATIC
    agent/util/src/tracefs.cc
    agent/util/src/utf8_sanitize.cc
)
target_include_directories(hng_util PUBLIC
    ${HNG_SOURCE_DIR}
)

# ============================================================
# BPF map 与加载基础设施
#
# hng_bpf_map 始终构建；hng_bpf_loader 仅在 libbpf 可用时构建。
# ============================================================
add_subdirectory(agent/bpf_loader)

# ============================================================
# 配置来源（通用 INI 文档 + 主配置 schema）
#
# 只依赖标准库。本阶段只提供目标与测试，不接入 hng_agent 或其它目标。
# ============================================================
add_library(hng_config STATIC
    agent/config/src/config_document.cc
    agent/config/src/config_loader.cc
)
target_include_directories(hng_config PUBLIC
    ${HNG_SOURCE_DIR}
)

# ============================================================
# 采集聚合（单线程消费多条事件线）
#
# 只在 libbpf 与骨架可用时构建；骨架缺失时整目录跳过。
# ============================================================
add_subdirectory(agent/collector)

# ============================================================
# 语义化模块（无状态工具 + 单线程语义聚合）
# ============================================================
find_package(Threads REQUIRED)
add_library(hng_semantic STATIC
    agent/semantic/src/path/path_normalizer.cc
    agent/semantic/src/path/path_rule.cc
    agent/semantic/src/path/token_validator.cc
    agent/semantic/src/semantic.cc
    agent/semantic/src/semantic_component.cc
    agent/semantic/src/semantic_io_uring.cc
    agent/semantic/src/semantic_kthread.cc
    agent/semantic/src/semantic_net.cc
    agent/semantic/src/function_symbolizer.cc
    agent/semantic/src/kallsyms.cc
    agent/semantic/src/module_text_watch.cc
    agent/semantic/src/semantic_syscall.cc
    agent/semantic/src/semantic_umh.cc
    agent/semantic/src/semantic_workqueue.cc
)
target_include_directories(hng_semantic PUBLIC
    ${HNG_SOURCE_DIR}
)
target_link_libraries(hng_semantic
    PUBLIC hng_event_data
           Threads::Threads
)
target_link_libraries(hng_semantic PRIVATE hng_log hng_util hng_bpf_map)
target_compile_definitions(hng_semantic PRIVATE HNG_LOG_TAG="semantic")

# ============================================================
# context 派生规则模块
# ============================================================
add_library(hng_context_rule STATIC
    agent/context_maintainer/src/rule/derive_types.cc
    agent/context_maintainer/src/rule/pending_table.cc
)
target_include_directories(hng_context_rule PUBLIC
    ${HNG_SOURCE_DIR}
)
target_link_libraries(hng_context_rule PUBLIC hng_event_data)

# ============================================================
# context 维护模块（ContextMaintainer，消费 rule 派生规则，经 ContextService 接入）
# ============================================================
add_library(hng_context_maintainer STATIC
    agent/context_maintainer/src/context_maintainer.cc
)
target_include_directories(hng_context_maintainer PUBLIC
    ${HNG_SOURCE_DIR}
)
target_link_libraries(hng_context_maintainer
    PUBLIC
        hng_context_rule
        hng_event_data
    PRIVATE
        hng_log
)
target_compile_definitions(hng_context_maintainer
    PRIVATE HNG_LOG_TAG="context_maintainer")

# ============================================================
# 角色发现模块（公共骨架：状态表与 cgroup 读取）
#
# 无第三方依赖，也不链接 hng_event_data——锚点类型 hng::Process 所在的
# agent/event_data/include/process.hpp 是 header-only 且只依赖 <cstdint>。
# 各发现源按源再配一个 STATIC 库（libsystemd / gRPC）。
# ============================================================
add_library(hng_role_discovery STATIC
    agent/role_discovery/src/role_signal_table.cc
    agent/role_discovery/src/role_cgroup_reader.cc
)
target_include_directories(hng_role_discovery PUBLIC
    ${HNG_SOURCE_DIR}
)

# ============================================================
# systemd 角色发现源（sd-bus）
#
# libsystemd 不可用时只跳过本目标，不使整体构建失败——纯 k8s 节点上不装
# libsystemd-dev 是常见情况。探测先走 pkg-config，退回 find_path/find_library。
# ============================================================
option(HNG_ENABLE_ROLE_SYSTEMD "build systemd role discovery module (need libsystemd-dev)" ON)
if(HNG_ENABLE_ROLE_SYSTEMD)
    set(HNG_SYSTEMD_DEP "")
    find_package(PkgConfig QUIET)
    if(PKG_CONFIG_FOUND)
        pkg_check_modules(SYSTEMD QUIET IMPORTED_TARGET libsystemd)
        if(TARGET PkgConfig::SYSTEMD)
            set(HNG_SYSTEMD_DEP PkgConfig::SYSTEMD)
        endif()
    endif()

    if(NOT HNG_SYSTEMD_DEP)
        find_path(SYSTEMD_INCLUDE_DIR systemd/sd-bus.h)
        find_library(SYSTEMD_LIBRARY systemd)
        if(SYSTEMD_INCLUDE_DIR AND SYSTEMD_LIBRARY)
            add_library(hng_systemd_dep UNKNOWN IMPORTED)
            set_target_properties(hng_systemd_dep PROPERTIES
                IMPORTED_LOCATION "${SYSTEMD_LIBRARY}"
                INTERFACE_INCLUDE_DIRECTORIES "${SYSTEMD_INCLUDE_DIR}"
            )
            set(HNG_SYSTEMD_DEP hng_systemd_dep)
        endif()
    endif()

    if(HNG_SYSTEMD_DEP)
        add_library(hng_role_systemd STATIC
            agent/role_discovery/src/role_systemd_discoverer.cc
        )
        target_include_directories(hng_role_systemd PUBLIC
            ${HNG_SOURCE_DIR}
        )
        target_link_libraries(hng_role_systemd
            PUBLIC hng_role_discovery
            PRIVATE ${HNG_SYSTEMD_DEP}
                    hng_log
        )
        target_compile_definitions(hng_role_systemd
            PRIVATE HNG_LOG_TAG="role_systemd")
    else()
        message(STATUS "libsystemd 未找到，跳过 hng_role_systemd")
    endif()
endif()

# ============================================================
# containerd 角色发现源（经翻译进程，无 gRPC）
#
# C++ 侧只连翻译进程的 Unix socket，协议 .proto 由本仓库双端生成：C++ 侧在
# 构建时生成，Go 侧产物入库（见 agent/role_discovery/containerd_bridge/gen.sh）。
# 翻译进程的构建不接 CMake，见 agent/role_discovery/containerd_bridge/README.md。
# ============================================================
option(HNG_ENABLE_ROLE_CONTAINERD "build containerd role discovery module(need protobuf)" ON)
if(HNG_ENABLE_ROLE_CONTAINERD)
    set(ROLE_BRIDGE_GEN_DIR ${CMAKE_BINARY_DIR}/generated/role_bridge)
    file(MAKE_DIRECTORY ${ROLE_BRIDGE_GEN_DIR})

    add_library(hng_role_containerd STATIC
        agent/role_discovery/src/role_containerd_discoverer.cc
    )
    target_include_directories(hng_role_containerd PUBLIC
        ${HNG_SOURCE_DIR}
        ${ROLE_BRIDGE_GEN_DIR}
    )
    # 生成物头文件自身包含 protobuf 头，故 protobuf 是公开依赖：
    # 单测要构造真实帧来验解码
    target_link_libraries(hng_role_containerd
        PUBLIC hng_role_discovery
               protobuf::libprotobuf
        PRIVATE hng_log
    )
    target_compile_definitions(hng_role_containerd
        PRIVATE HNG_LOG_TAG="role_containerd")
    protobuf_generate(TARGET hng_role_containerd LANGUAGE cpp
        PROTOS proto/role_containerd_bridge.proto
        IMPORT_DIRS ${HNG_SOURCE_DIR}/proto
        PROTOC_OUT_DIR ${ROLE_BRIDGE_GEN_DIR}
    )
endif()

# ============================================================
# 角色发现组件（工厂 + 运行期句柄）
#
# 包装 systemd 与 containerd 两个发现源。可用性宏只对本目标 PRIVATE，不进入
# 公共头；源未编入构建时对应工厂方法返回空指针。
# ============================================================
add_library(hng_role_discovery_component STATIC
    agent/role_discovery/src/role_discovery_component.cc
)
target_include_directories(hng_role_discovery_component PUBLIC
    ${HNG_SOURCE_DIR}
)
target_link_libraries(hng_role_discovery_component PUBLIC hng_role_discovery)
if(TARGET hng_role_systemd)
    target_link_libraries(hng_role_discovery_component
        PUBLIC hng_role_systemd)
    target_compile_definitions(hng_role_discovery_component
        PRIVATE HNG_HAVE_ROLE_SYSTEMD=1)
endif()
if(TARGET hng_role_containerd)
    target_link_libraries(hng_role_discovery_component
        PUBLIC hng_role_containerd)
    target_compile_definitions(hng_role_discovery_component
        PRIVATE HNG_HAVE_ROLE_CONTAINERD=1)
endif()

# ============================================================
# 控制平面（内核线程注册表）
#
# 只依赖 event_data 的进程身份/种子类型与公共墓碑表；不含队列与线程。
# ============================================================
add_library(hng_kernel_task_registry STATIC
    agent/control_plane/src/kernel_task_registry.cc
    agent/control_plane/src/kernel_task_store.cc
)
target_include_directories(hng_kernel_task_registry PUBLIC
    ${HNG_SOURCE_DIR}
)
target_link_libraries(hng_kernel_task_registry PUBLIC Threads::Threads)

# ============================================================
# 控制平面（角色关系表 + 角色管理器 + 角色组件句柄 + 聚合句柄）
#
# 依赖角色发现公共骨架（RoleEvent / RolePayload 类型与 RoleCgroupReader）。
# ProcessManager / ContextManager 在各自目标中；聚合句柄经链接依赖取用，
# 装配三个组件后完成控制面内部接线。
# ============================================================
add_library(hng_control_plane STATIC
    agent/control_plane/src/control_plane.cc
    agent/control_plane/src/role_component.cc
    agent/control_plane/src/role_label_builder.cc
    agent/control_plane/src/role_manager.cc
    agent/control_plane/src/role_relation_store.cc
)
target_include_directories(hng_control_plane PUBLIC
    ${HNG_SOURCE_DIR}
)
target_link_libraries(hng_control_plane PUBLIC
    hng_role_discovery
    hng_process_manager
    hng_context_manager
    hng_kernel_task_registry
)

# ============================================================
# 控制平面（进程管理器）
#
# 只依赖 event_data 与两个服务接口（均 header-only），不含 ContextManager。
# ============================================================
add_library(hng_process_manager STATIC
    agent/control_plane/src/process_component.cc
    agent/control_plane/src/process_manager.cc
    agent/control_plane/src/process_store.cc
)
target_include_directories(hng_process_manager PUBLIC
    ${HNG_SOURCE_DIR}
)

# ============================================================
# 控制平面（上下文管理器）
#
# 只依赖 event_data 与 context 服务接口（均 header-only）；
# 工作平面的 ContextMaintainer 不在本目标内。
# ============================================================
add_library(hng_context_manager STATIC
    agent/control_plane/src/context_component.cc
    agent/control_plane/src/context_manager.cc
    agent/control_plane/src/context_store.cc
)
target_include_directories(hng_context_manager PUBLIC
    ${HNG_SOURCE_DIR}
)

# ============================================================
# 用户态角色过滤
#
# 只依赖公共头与线程库；本阶段只纳入构建目标，组件接口在后续阶段接入。
# ============================================================
add_subdirectory(agent/role_filter)

# ============================================================
# 运行时引擎（语义事件流的分发中枢）
#
# 依赖 event_data 的事件契约（含 proto 生成物）、context_maintainer 的派生决策
# 与控制平面的两个服务接口（header-only）。本模块对外接口在 include/，实现细节
# 在 src/。
# ============================================================
add_library(hng_runtime_engine STATIC
    agent/runtime_engine/src/attribution_service.cc
    agent/runtime_engine/src/io_uring_semantic_source.cc
    agent/runtime_engine/src/kthread_semantic_source.cc
    agent/runtime_engine/src/net_semantic_source.cc
    agent/runtime_engine/src/runtime_engine.cc
    agent/runtime_engine/src/runtime_engine_component.cc
    agent/runtime_engine/src/runtime_event_dispatcher.cc
    agent/runtime_engine/src/runtime_packaging.cc
    agent/runtime_engine/src/runtime_pipeline.cc
    agent/runtime_engine/src/syscall_semantic_source.cc
    agent/runtime_engine/src/umh_semantic_source.cc
    agent/runtime_engine/src/workqueue_semantic_source.cc
)
target_include_directories(hng_runtime_engine PUBLIC
    ${HNG_SOURCE_DIR}
)
target_link_libraries(hng_runtime_engine PUBLIC
    hng_context_maintainer
    hng_event_data
    hng_kernel_task_registry
)
target_link_libraries(hng_runtime_engine PRIVATE hng_log)
target_compile_definitions(hng_runtime_engine PRIVATE
    HNG_LOG_TAG="runtime_engine")

# ============================================================
# 装配层
#
# 构造组件、跨模块接线、线程与启停顺序；初始化协调器与 /proc 快照在
# 本目标内。放在运行时引擎之后，以便链接各模块目标。
# ============================================================
add_subdirectory(agent/assembly)

# ============================================================
# 节点代理可执行目标
#
# 参数解析、角色过滤配置加载、信号处理与装配层启停；CLI 服务端编入构建时
# 一并接入。
# ============================================================
add_executable(hng_agent agent/main.cc)
target_link_libraries(hng_agent PRIVATE hng_assembly hng_config)
target_compile_definitions(hng_agent PRIVATE
    HNG_LOG_TAG="main"
    HNG_VERSION="${HNG_VERSION}"
    HNG_COMMIT="${HNG_COMMIT}"
    HNG_BUILD_DATE="${HNG_BUILD_DATE}")

# ============================================================
# CLI 服务端
# ============================================================
option(HNG_ENABLE_CLI_SERVER "build CLI server(need userver)" ON)
if(HNG_ENABLE_CLI_SERVER)
    # 临时抬 c++ 标准
    set(HNG_CXX_STANDARD_SAVED "${CMAKE_CXX_STANDARD}")
    set(CMAKE_CXX_STANDARD 20)
    get_property(HNG_COMPILE_OPTIONS_SAVED DIRECTORY PROPERTY COMPILE_OPTIONS)

    find_package(userver QUIET COMPONENTS core grpc)

    set(CMAKE_CXX_STANDARD "${HNG_CXX_STANDARD_SAVED}")

    set(CMAKE_CXX_STANDARD "${HNG_CXX_STANDARD_SAVED}")
    unset(CMAKE_CXX_EXTENSIONS)             # userver 置 OFF；本项目未使用该变量
    unset(CMAKE_VISIBILITY_INLINES_HIDDEN)  # userver 置 ON；同上
    set_property(DIRECTORY PROPERTY COMPILE_OPTIONS "${HNG_COMPILE_OPTIONS_SAVED}")
    unset(HNG_CXX_STANDARD_SAVED)
    unset(HNG_COMPILE_OPTIONS_SAVED)

    if(NOT userver_FOUND)
        message(FATAL_ERROR
            "cannot userver( find_package(userver COMPONENTS core grpc) failed)。\n"
            "  inside devcontainer: run scripts/install-userver.sh, see .devcontainer/README.md \n"
            "  outside devcontainer: -Duserver_ROOT=<userver install-perfix>\n"
            "  do not need this module: -DHNG_ENABLE_CLI_SERVER=OFF")
    endif()

    # 摘掉 userver 接口依赖里 Release 下已无人引用的库。userver::core 把
    # Boost.Locale 列为普通接口依赖，而 Release 中引用它的代码被 --gc-sections 删除，
    # 链接器却已在扫描阶段把该库记进 DT_NEEDED，运行镜像因此连带约 38 MB 的 ICU 数据。
    # Debug 变体确实引用 Boost.Locale，故默认关闭，只由镜像构建显式打开；摘错时链接期
    # 会因未定义符号报错，不会静默丢功能。
    option(HNG_TRIM_USERVER_LIBS
        "摘掉 userver 接口里 Release 下未被引用的库（镜像构建用）" OFF)
    if(HNG_TRIM_USERVER_LIBS)
        get_target_property(HNG_USERVER_CORE_LIBS userver::core INTERFACE_LINK_LIBRARIES)
        if(HNG_USERVER_CORE_LIBS)
            list(FILTER HNG_USERVER_CORE_LIBS EXCLUDE REGEX "^Boost::locale$")
            set_property(TARGET userver::core
                PROPERTY INTERFACE_LINK_LIBRARIES "${HNG_USERVER_CORE_LIBS}")
            unset(HNG_USERVER_CORE_LIBS)
        endif()
    endif()

    add_subdirectory(agent/cli_server)

    if(TARGET hng_agent)
        target_link_libraries(hng_agent PRIVATE hng_cli_server)
        target_compile_definitions(hng_agent PRIVATE HNG_HAVE_CLI_SERVER=1)
    endif()
endif()

# ============================================================
# 单元测试（表驱动，独立子目录；-DBUILD_TESTING=OFF 可跳过）
# ============================================================
include(CTest)
if(BUILD_TESTING)
    add_subdirectory(test)
endif()
