# Changelog

记录面向用户与部署的可见变更。格式参考 Keep a Changelog，版本号遵循语义化版本；
0.x 不承诺跨版本兼容。

## [Unreleased]

## [v0.2.1] - 2027-01-01

### Fixed

- 修复项目无法稳定在不同机器上编译成功；以构建好的镜像（由于内核 BTF 差异）可能出现不必要的启动失败的问题。

## [v0.2.0] - 2026-12-09

### Added

- 47 个 tracepoint 探针；完善事件信息。  
- 新增 workqueue、io_uring、kthread、net、umh(user mode helper) 类探针。
  更全面地覆盖系统行为。可以建立子系统内的事件关联，还原网络连接、异步工作执行链。

### Changed

- 默认采集全部事件，写在 `role_filter.conf` 黑名单中的角色事件不采集，白名单只在
  黑名单命中时作为例外生效。
- 事件由 TYPE、SUBTYPE 分类。
  原顶层 TYPE 的 file、network、ipc 被收敛到 syscalls 的 SUBTYPE 下。
- 将 MIT 许可证更换为 Apache-2.0。

### Fixed

- fchmodat 探针对 args 的越界读。
- 订阅事件流在持续过载时，CLI客户端无法收到丢事件计数。

## [v0.1.2] - 2026-11-16

### Added

- `hghost status` 新增 RUNTIME STATS：内核侧 ringbuf 失败计数、collector/semantic/engine
  通道与 CLI 流的异常计数。
- `hghost events -e/--expr` 以布尔表达式过滤事件流：支持 `and`/`or`/`not`（及
  `&&`/`||`/`!`）、括号与 `=`/`!=`/`~=`，可作用于事件类型、语义子类型、pid/ppid、
  roleID/role 与 contextID。重复的 `-e` 取交，并与 `-i`/`-t` 取交。
  新 CLI 的 `-e` 需要同版本 agent：旧 agent 会忽略 `expr`，`-e` 静默不生效。
- 订阅过滤新增 `ppid` 与语义子类型 `kind`（`process`、`exec`、`credential`、
  `namespace`、`file_syscall`、`memory`、`network_syscall`、`kernel`、`file`）。

### Changed

- 显式 `-t` 与 `-e` 中的 `type` 原子互斥，混用是用法错误。
- CLI 事件流改为批量 gRPC 消息：
  优化 CLIServer 的背压问题。目前全线承压约 30k+ 事件每秒。
  可用 `hghost events --batch N`指定一批事件数量（默认 64，上限 256）。
  不兼容旧 CLI。
- CLI 每流队列默认容量由 1024 提高到 8192。  
- 优化 agent 镜像体积。
- 两个镜像的基础镜像改为 distroless，本地构建支持更换基础镜像。镜像健康检查改跑 `hng_agent --health-check`。  
- `-i` 的 `roleID` / `contextID` 接受 `0`，字面匹配未落定；`pid=0` 仍被拒绝。

### Fixed

- containerd-bridge 对 containerd 在 `/tasks/exit` 上的 `TaskExit` 事件未做区分导致的角色误删。

## [v0.1.1] - 2026-11-12

### Added

- CLI 工具支持将事件流写入文件：`hghost events -w/--write <path>`，此时默认关闭终端输出，可用 `--tee` 保留。 

### Changed

- 最小化容器权限：
  - 权能：初始权能集 [BPF, PERFMON, SYS_PTRACE, SETPCAP]，初始化完毕后进程自主放弃。  
  - MAC：基于 `docker-default`，自定义 AppArmor 的安全配置文件（用于 D-Bus 与 /proc/<pid>/exe 访问的最小化安全策略，初始化后切换至更小的策略集）。SELinux 暂时不考虑支持。  

### Fixed

- 线程事件的 start_time 与线程组组长不一致，导致后续不能对该事件进行正确的处理。

## [v0.1.0] - 2026-11-05

### Added

- 基础功能：
  - 对系统调用事件和文件访问事件的捕获。
  - Process、Role、Context 的维护。系统内维护进程树；支持自动发现容器服务或 systemd unit 服务；Context 的语义和规则目前不完备。  
  - 提供 CLI 工具查询系统状态，支持以 pid、roleID、contextID、rolelabel、eventtype 为键输出运行时事件流。  
  - 支持编写角色名单，令系统根据黑白名单机制捕获所指角色的事件。  
- 启动时预检目标内核：要求 ≥ 5.8、BTF 与 tracefs，不满足时逐项报错并退出。

### Changed

- `agent.Dockerfile` 改为基于 builder 镜像，不再在镜像内编译 userver。
- 版本信息由 `-DHNG_VERSION`、`-DHNG_COMMIT`、`-DHNG_BUILD_DATE` 注入，Makefile 自动传参。
