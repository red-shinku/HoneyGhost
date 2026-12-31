# 内核探针兼容矩阵

## 结论

- 当前代码在全部 6 个探针对象上，样本内核中只有 **6.6 及以上**能全部完成加载与挂载。
- README 声明的“内核 ≥ 5.11”与现状不符
- 5.11–6.4 的阻塞分别来自 io_uring 字段重定位、net verifier 未初始化栈读、5.11 的指令/helper 兼容问题；缺失 tracepoint 会被现有预检跳过，但 io_uring 在 5.18–6.1 会因缺少 `submit_req` 丢失主要事件链。
- 加载成功不等于语义正确：`task_rename`、`cgroup_attach_task` 仍按固定偏移读取 tracepoint ctx，部分版本会读错字段（见“tracepoint 布局”）。

## 测试方法

- 内核样本：Ubuntu mainline generic 的 5.11.0、5.13.0、5.15.0、5.18.0、6.1.0、6.4.0、6.6.0、6.12.0、6.14.0、6.18.0。全部提供 BTF、tracefs，且打开 `CONFIG_IO_URING`、`CONFIG_KPROBES`、`CONFIG_TRACING`、`CONFIG_BPF_SYSCALL`、`CONFIG_KALLSYMS_ALL`。
- 探针对象：按当前源码重新编译 6 个 `.bpf.o`，clang 19.1.7，`-target bpf`，`vmlinux.h` 来自 6.18.58.1 的 BTF。
- 测试机：CentOS Stream 10 虚拟机内使用 virtme-ng 1.42 + QEMU 11.1 的 TCG 模式启动各内核。每个内核的启动、采集与测试约 1–2 分钟。
- 加载测试：独立 libbpf 1.7.0 加载器复现 agent 的预检逻辑（tracefs 中缺 tracepoint、kallsyms 中缺 kprobe 符号的程序不加载），逐个对象加载并挂载，采集 libbpf/verifier 日志；未运行完整 agent 和业务事件回归。
- 字段语义：除加载结果外，静态对比各内核对 tracefs `events/*/*/format` 与 BTF。

> 注：加载器使用的 libbpf 为 1.7.0，与发布镜像构建环境的 libbpf 版本可能不同；上表结论反映内核侧兼容性，不覆盖 libbpf 版本差异。

## 对象级兼容总表

图例：

- ✓：对象内所有存在的探针均加载并挂载成功；缺失 tracepoint/kallsyms 的程序按预检跳过。
- △：对象加载成功，但缺少关键 tracepoint，主要事件链不完整。
- ✗：至少有 1 个存在的探针加载失败；在 agent 中该对象整体加载失败。
- †：syscalls 对象加载全部通过，但部分 tracepoint 字段按固定偏移读取，存在版本相关的语义错误（见下文）。

| 内核 | io_uring | kthread | net | syscalls | umh | workqueue |
| --- | --- | --- | --- | --- | --- | --- |
| 5.11 | ✗ | ✗ | ✗ | ✓† | ✗ | ✗ |
| 5.13 | ✗ | ✓ | ✗ | ✓† | ✓ | ✓ |
| 5.15 | ✗ | ✓ | ✗ | ✓† | ✓ | ✓ |
| 5.18 | △ | ✓ | ✗ | ✓† | ✓ | ✓ |
| 6.1 | △ | ✓ | ✗ | ✓† | ✓ | ✓ |
| 6.4 | ✓ | ✓ | ✗ | ✓† | ✓ | ✓ |
| 6.6 | ✓ | ✓ | ✓ | ✓† | ✓ | ✓ |
| 6.12 | ✓ | ✓ | ✓ | ✓† | ✓ | ✓ |
| 6.14 | ✓ | ✓ | ✓ | ✓† | ✓ | ✓ |
| 6.18 | ✓ | ✓ | ✓ | ✓† | ✓ | ✓ |

补充说明：

- 全部 10 个内核都缺少 `syscalls/sys_enter_umount2` 和 `sys_exit_umount2`，探针 `trace_umount2`、`trace_exit_umount2` 一直处于跳过状态；内核实际暴露的是 `sys_enter_umount` / `sys_exit_umount`。
- `kprobe/____call_usermodehelper` 在全部 10 个内核的 kallsyms 中都不存在，`trace_umh_child_legacy` 一直跳过；其余 11 个 kprobe 符号均存在。
- io_uring 的 `submit_req` 在 5.11–6.1 不存在，只有 `submit_sqe`；当前探针未覆盖 `submit_sqe`，因此 5.18–6.1 虽然加载成功，但不会产生 SUBMIT、ASYNC_START、COMPLETE、REQ_FAILED 事件，实际只保留 RING_CREATE 和 REGISTER。
- 发行版配置也会改变 tracepoint 集合：CentOS 10 的 6.12 内核上 `sys_enter_kexec_load` 也不存在（主线的 6.12 样本存在该 tracepoint）。

## 问题归类

### 1. 5.11 的指令与 helper 兼容

5.11 有 13 个程序加载失败，其中多数与探针字段无关：

- **BPF 原子指令**：clang 19 对 `__sync_fetch_and_add` 生成 `atomic_fetch_add` 指令（`BPF_STX` 的 `imm=1`）；5.11 verifier 报 `BPF_STX uses reserved fields`。5.13 样本正常。
  - 涉及：`trace_io_uring_create`、`trace_kthread_birth`、`trace_net_sock_create_exit`、`trace_umh_request`、`trace_workqueue_queue_delayed`、`trace_workqueue_mod_delayed`、`trace_workqueue_enqueue`。
- **task storage helper**：5.11 上 workqueue 的 `trace_workqueue_execute_start`/`trace_workqueue_execute_end` 报 `unknown func bpf_task_storage_get#156`；5.13 样本正常。
- **CO-RE 字段缺失**：同一版本上 io_uring 和 workqueue 另有字段重定位失败（见下节），因此 5.11 同时存在三类问题。

结论：5.11 当前不满足声明下限。5.12 未实测；若要支持 5.11/5.12，需要先处理原子指令生成和 helper 兼容，再验证最低版本。

### 2. io_uring 字段演进

当前探针读取的字段变化如下（只列关键差异）：

| 内核 | `queue_async_work` | `complete` | submit 事件 | `req_failed` |
| --- | --- | --- | --- | --- |
| 5.11 | 缺 `opcode`、`user_data` | 缺 `req`、`cflags` | 只有 `submit_sqe`（无 `req`/`flags`） | 无 |
| 5.13 | 缺 `opcode`、`user_data` | 缺 `req`，有 `cflags` | 只有 `submit_sqe`（无 `req`/`flags`） | 无 |
| 5.15 | 缺 `opcode`、`user_data` | 缺 `req`，有 `cflags` | 只有 `submit_sqe`（有 `req`/`flags`） | 无 |
| 5.18–6.1 | 完整 | 完整 | 只有 `submit_sqe`（当前探针未覆盖） | 有 |
| 6.4 起 | 完整 | 完整 | 改为 `submit_req` | 有 |

- 上游 5.13/5.15 仍有 `create`、`register`、`submit_sqe`、`queue_async_work`、`complete`，缺的是 `submit_req`/`req_failed`，同时已有事件的字段与当前探针读取不一致。
- 5.11–5.15：`trace_io_uring_async_start` 因 `trace_event_raw_io_uring_queue_async_work.opcode` 不存在失败，`trace_io_uring_complete` 因 `trace_event_raw_io_uring_complete.req` 不存在失败。
- `io_uring_register` 在 5.11–5.15 有 `eventfd`，5.18 起删除；当前探针不读 `eventfd`，CO-RE 可处理其余字段偏移。`create` 字段在全部样本中稳定。
- 5.18–6.1 的加载成功是“表面可用”：`hng_iou_reqs` 只由 `trace_io_uring_submit` 写入，缺少 `submit_req` 后异步/完成事件都不再产出。若支持 5.18–6.1，需要为 `submit_sqe` 提供兼容探针或降级语义说明。

### 3. net verifier 未初始化栈读

- 5.11–6.4 的 `trace_net_sock_sendmsg`、`trace_net_sock_set_state` 均报 `invalid read from stack off -72+0 size 8`（6.4 日志格式为 `invalid read from stack R10 off=-72 size=8`），整个 net 对象加载失败；5.11 的 `trace_net_sock_create_exit` 还因原子指令失败。
- 根因在源码：`hng_net_emit_send` 的 `struct hng_net_sock_value entry` 未初始化，查找 miss 时未写入；编译器把对 `entry` 的读取提升到 `hit` 判断之前，反汇编中是 `r10 - 0x48`（-72）的 8 字节读。旧 verifier 拒绝该读取；6.6 样本允许，6.4 样本仍拒绝（未测试 6.5）。
- 这是应当修复的源码问题（清零 `entry` 等局部变量），不应通过提高最低内核版本来规避。

### 4. tracepoint 布局与固定偏移

`task_rename` 与 `cgroup_attach_task` 没有使用 CO-RE，而按硬编码偏移读取 ctx：

| tracepoint | 内核 | 实际字段布局 | 当前探针读取 |
| --- | --- | --- | --- |
| `task_rename` | 5.11–6.12 | `pid@8`，`oldcomm@12`，`newcomm@28` | 8/12/28，正确 |
| `task_rename` | 6.14、6.18 | 无 `pid`；`oldcomm@8`，`newcomm@24` | `target_pid` 读到 `oldcomm` 前 4 字节，`old_comm`/`new_comm` 也错位（即已知问题“target_pid 疑似错位”的根因） |
| `cgroup_attach_task` | 5.11、5.13 | `pid@20`，`dst_path@24`（data_loc） | `pid@20` 正确；路径按偏移 16 读取，错误 |
| `cgroup_attach_task` | 5.18–6.18 | `dst_level@12`，`dst_id@16`，`pid@24`，`dst_path@28` | `pid@20`、路径偏移 16 均错误 |

其他相关 tracepoint 在样本中布局稳定：`inet_sock_set_state`、`sched_process_exec`、`module_load`/`module_free`、`workqueue_execute_start`/`end`。`workqueue_queue_work` 在 5.11 的 `workqueue` 是 8 字节指针，5.12 起才是 `__data_loc_workqueue` 字符串，因此 5.11 的当前探针还会报字段不存在。

建议后续将这些 tracepoint 字段改为 CO-RE 读取；无法使用 BTF 的字段由加载器解析目标 tracefs `format` 后传入偏移，而不是硬编码。

### 5. 构建与加载器影响

- `vmlinux.h` 不由仓库固定，而是在构建时由构建机的 `/sys/kernel/btf/vmlinux` 生成；构建机内核变化会改变对象里可引用的字段，进而影响产物。
- 当前 loader 只对 tracepoint 和 kallsyms 符号做存在性预检；不预检 BTF 字段/类型，也不预检程序级 verifier 问题。任何一个程序加载失败都会让整个对象 load 失败；`prepare_all()` 遇到首个失败就中止 agent 启动。
- 本次测试中 5.11–6.4 在默认开启采集时均无法启动即由上述对象加载失败导致（5.11–5.15 至少 io_uring/net，5.18–6.4 net）。
