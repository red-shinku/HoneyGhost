# ============================================================
# eBPF 探针与骨架
#
# 产物落源码树：kernel/<n>.skel.h 与 kernel/build/<n>.bpf.o。
# 理由：采集器实现以 "kernel/syscalls.skel.h" 包含骨架、verify_starttime.cc
# 默认读 "kernel/build/syscalls.bpf.o"，落源码树可做到零代码改动。两者均已被
# .gitignore 覆盖（*.skel.h 与 build/）。
#
# 骨架名必须显式给 <n>_collector：bpftool 的默认名只去掉 .o 扩展名（得
# syscalls_bpf），而采集器引用的是 syscalls_collector。
#
# 探针的 include 一律仓库根相对，故 -I 指向仓库根，与 C++ 侧同款。
#
# clang 或 bpftool 缺失时只跳过本目录，不使整体构建失败（同 HNG_ENABLE_ROLE_SYSTEMD
# 的策略）。hng_ebpf 目标在任何分支下都存在，否则 Makefile 的 ebpf 目标会变成
# unknown target。
# ============================================================

# 防呆：独立配置时顶层项目未设置 HNG_SOURCE_DIR
if(NOT HNG_SOURCE_DIR)
    message(FATAL_ERROR
        "kernel/ 是顶层项目的子目录，请从仓库根构建：\n"
        "  cmake -S . -B build-agent && cmake --build build-agent\n"
        "（不要直接对 kernel/ 执行 cmake）")
endif()

option(HNG_ENABLE_EBPF "构建 eBPF 探针与骨架（需 clang 与 bpftool）" ON)

set(HNG_EBPF_PROBES syscalls kthread io_uring workqueue net umh)

set(HNG_EBPF_OBJ_DIR ${CMAKE_CURRENT_SOURCE_DIR}/build)
# x86_64 类型基线取自 6.18.58.1-microsoft-standard-WSL2，构建不读取宿主 BTF。
set(HNG_VMLINUX ${CMAKE_CURRENT_SOURCE_DIR}/compat/src/vmlinux_x86_64.h)

# 探针依赖的全部头。共用头若不在依赖里，改它不会触发重编，骨架会静默沿用旧 BTF。
set(HNG_EBPF_HEADERS
    ${HNG_VMLINUX}
    ${CMAKE_CURRENT_SOURCE_DIR}/compat/include/vmlinux.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/compat/src/io_uring_types.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/compat/src/lifecycle_types.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/compat/src/workqueue_types.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/local_corr/src/corr_task_stack_types.h
    ${CMAKE_CURRENT_SOURCE_DIR}/event_model/include/event_head.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/syscall/syscall_event_head.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/uapi/events/workqueue_func_id.h
    ${CMAKE_CURRENT_SOURCE_DIR}/uapi/maps/corr_config.h
    ${CMAKE_CURRENT_SOURCE_DIR}/uapi/maps/workqueue_map_sizes.h
    ${CMAKE_CURRENT_SOURCE_DIR}/compat/include/io_uring.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/compat/include/lifecycle.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/compat/include/net_uapi.h
    ${CMAKE_CURRENT_SOURCE_DIR}/compat/include/workqueue.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/local_corr/src/corr_sequence.h
    ${CMAKE_CURRENT_SOURCE_DIR}/uapi/maps/role_filter_types.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/common/role_filter.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/uapi/abi_assert.h
    ${CMAKE_CURRENT_SOURCE_DIR}/uapi/events/event_head.h
    ${CMAKE_CURRENT_SOURCE_DIR}/uapi/events/event_corr.h
    ${CMAKE_CURRENT_SOURCE_DIR}/local_corr/include/corr_types.h
    ${CMAKE_CURRENT_SOURCE_DIR}/local_corr/include/corr_allocator.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/local_corr/include/corr_task_stack.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/uapi/events/task_kind_types.h
    ${CMAKE_CURRENT_SOURCE_DIR}/event_model/include/task_kind.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/uapi/events/kthread_event.h
    ${CMAKE_CURRENT_SOURCE_DIR}/uapi/events/io_uring_event.h
    ${CMAKE_CURRENT_SOURCE_DIR}/uapi/events/workqueue_event.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/io_uring/io_uring_maps.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/io_uring/io_uring_event_builders.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/io_uring/io_uring_event_commit.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/io_uring/io_uring_lifecycle.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/uapi/events/net_event.h
    ${CMAKE_CURRENT_SOURCE_DIR}/uapi/events/umh_event.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/common/path_resolver.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/uapi/events/syscall_event.h
    ${CMAKE_CURRENT_SOURCE_DIR}/compat/include/uapi_const.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/syscall/syscall_maps.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/syscall/syscall_event_builders.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/syscall/syscall_event_commit.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/common/socket_helpers.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/syscall/exec_helpers.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/syscall/syscall_path_helpers.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/common/kernel_helpers.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/syscall/syscall_pairs.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/syscall/lifecycle.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/syscall/kobject.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/kthread/kthread_maps.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/kthread/kthread_event_builders.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/kthread/kthread_event_commit.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/workqueue/workqueue_maps.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/workqueue/workqueue_event_builders.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/workqueue/workqueue_event_commit.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/net/net_maps.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/net/net_event_builders.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/net/net_event_commit.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/umh/umh_maps.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/umh/umh_event_builders.bpf.h
    ${CMAKE_CURRENT_SOURCE_DIR}/probes/src/umh/umh_event_commit.bpf.h
)

if(NOT HNG_ENABLE_EBPF)
    add_custom_target(hng_ebpf)
    message(STATUS "HNG_ENABLE_EBPF=OFF，跳过 eBPF 构建")
    return()
endif()

if(NOT EXISTS "${HNG_VMLINUX}")
    message(FATAL_ERROR "Missing x86_64 eBPF type baseline: ${HNG_VMLINUX}")
endif()

find_program(HNG_CLANG NAMES clang)

# /usr/sbin 不在 find_program 的默认搜索路径（只含 /bin），bpftool 常装在那里，
# 故显式给 HINTS；否则会静默判为未找到。
find_program(HNG_BPFTOOL NAMES bpftool HINTS /usr/sbin /usr/local/sbin /sbin)

if(NOT HNG_CLANG OR NOT HNG_BPFTOOL)
    add_custom_target(hng_ebpf)
    message(STATUS "clang 或 bpftool 未找到，跳过 eBPF 构建")
    return()
endif()

foreach(probe IN LISTS HNG_EBPF_PROBES)
    set(probe_src ${CMAKE_CURRENT_SOURCE_DIR}/probes/${probe}.bpf.c)
    set(probe_obj ${HNG_EBPF_OBJ_DIR}/${probe}.bpf.o)
    set(probe_skel ${CMAKE_CURRENT_SOURCE_DIR}/${probe}.skel.h)

    # 目标架构当前只支持 x86_64
    add_custom_command(OUTPUT ${probe_obj}
        COMMAND ${CMAKE_COMMAND} -E make_directory ${HNG_EBPF_OBJ_DIR}
        COMMAND ${HNG_CLANG} -O2 -g -target bpf -D__TARGET_ARCH_x86
                -I${HNG_SOURCE_DIR} -c ${probe_src} -o ${probe_obj}
        DEPENDS ${probe_src} ${HNG_EBPF_HEADERS}
        COMMENT "编译 eBPF 探针 ${probe}"
        VERBATIM)

    add_custom_command(OUTPUT ${probe_skel}
        COMMAND sh -c "\"${HNG_BPFTOOL}\" gen skeleton \"${probe_obj}\" name ${probe}_collector > \"${probe_skel}.tmp\" && mv \"${probe_skel}.tmp\" \"${probe_skel}\""
        DEPENDS ${probe_obj}
        COMMENT "生成骨架 ${probe}.skel.h（name ${probe}_collector）"
        VERBATIM)

    list(APPEND HNG_EBPF_OUTPUTS ${probe_obj} ${probe_skel})
endforeach()

# ALL：既有的 `cmake --build build-agent`（不带 --target）也要产出探针与骨架
add_custom_target(hng_ebpf ALL DEPENDS ${HNG_EBPF_OUTPUTS})
# 消费方据此区分真实生成目标与缺少工具链时的空目标。
set_property(TARGET hng_ebpf PROPERTY HNG_HAS_SKELETON_GENERATION TRUE)

# 仅供 clangd / CLion 等：CMake 只为编译目标导出 compile_commands.json，而上面探针是
# add_custom_command 直接调 clang，不是编译目标，语言服务器因此拿不到探针参数（会退化成
# 套用邻近 C++ 文件的 -std=gnu++17 等，与探针的 C 语言冲突）。此目标只用来导出条目，
# EXCLUDE_FROM_ALL 使其不参与正常构建。
#
# C 编译器必须指定为 clang：探针用了 __builtin_preserve_access_index 等 clang 内建，
# gcc 无法解析；CLion 收集编译信息时若调用 gcc 会直接报错。
set(CMAKE_C_COMPILER ${HNG_CLANG})
enable_language(C)
add_library(hng_ebpf_cdb OBJECT EXCLUDE_FROM_ALL)
foreach(probe IN LISTS HNG_EBPF_PROBES)
    target_sources(hng_ebpf_cdb PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/probes/${probe}.bpf.c)
endforeach()
target_include_directories(hng_ebpf_cdb PRIVATE ${HNG_SOURCE_DIR})
target_compile_options(hng_ebpf_cdb PRIVATE
    -target bpf -D__TARGET_ARCH_x86 -O2 -g)
