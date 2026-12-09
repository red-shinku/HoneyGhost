# hghost

[English](README.en.md) | **简体中文**

HoneyGhost 的本地命令行客户端。它通过本地 Unix socket 查询角色、上下文与系统计数，
并以流式方式输出 syscall、kthread、io_uring、workqueue、net、umh 六类运行时事件。

## 注意事项

* 只连接本地 Unix socket，暂时不做跨网络访问、没有鉴权或 TLS；socket 文件的权限就是访问控制。
* 事件流断开即结束，不会静默续订；需要时请重新运行。
* `--timeout` 只适用于一元命令；`events` 使用 `--duration`，显式传 `--timeout` 是用法错误。
* 只有 `--socket` 读取环境变量 `HGHOST_SOCKET`，其余选项没有隐式来源。
* 下游提前关闭管道（如 `| head`）时停止输出，并以 `0` 退出。

## 构建

需要 Go >= 1.26.3，以及 protoc 与 Go 插件（`protoc-gen-go` 1.36.x、
`protoc-gen-go-grpc` 1.6.x）：

```sh
go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.12
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.6.2

# 在仓库根目录构建，产物 bin/hghost
make go-cli
```

也可以直接 `go -C cli build ./cmd/hghost`，需要先生成协议代码（运行 `cli/gen.sh`）。

## 使用

```
hghost [全局标志] <资源> <动作> [参数] [标志]
hghost [全局标志] <独立命令> [参数] [标志]
```

| 全局标志 | 默认值 | 含义 |
| --- | --- | --- |
| `--socket` | `$HGHOST_SOCKET`，否则 `/run/honeyghost/cli.sock` | 服务端 Unix socket 的文件系统路径 |
| `--timeout` | `5s` | 一元命令的总时长上限；`0` 表示不限 |
| `-o, --output` | `table` | `table` / `json` |
| `--no-headers` | `false` | 表格不输出表头；JSON 模式忽略 |

`--socket` 必须是绝对路径；传 `unix:` 或 `unix://` 形式会按用法错误拒绝。

### 版本信息与智能补全

```sh
hghost version
hghost --version
hghost completion bash    # 也支持 zsh / fish / powershell
```

`completion` 输出补全脚本到 stdout，按所使用 shell 的约定保存或 source 即可。

### role（角色）

```sh
hghost role list                 # 被采集的角色
hghost role list -a              # 节点上发现的全部角色
hghost role list -i              # 被忽略的角色
hghost role show 7               # 按 roleID 查询
hghost role show nginx:1.25      # 按标签查询
hghost role show --label 12345   # 参数一律按标签处理
hghost role stats                # 角色管理器计数
hghost role which 1234           # 进程所属角色
```

`-a` 与 `-i` 互斥。

`role show` 默认把全数字参数当作 `roleID`（不得为 0），其余按标签精确匹配；
纯数字标签必须用 `--label`。目标不存在或标签匹配到多个角色时退出 `1`。
角色详情中的进程与上下文相互独立：查询失败的部分不输出（JSON 为 `null`），
其余部分照常输出，整条命令退出 `1`。

### context（上下文）

```sh
hghost context list                 # 异常上下文（默认）
hghost context list -k extra        # 附属上下文
hghost context list -k excep,extra  # 两类都要
hghost context show 3               # 上下文的进程集合
hghost context stats
hghost context which 1234
```

`-k` 可重复或逗号分隔，取值为 `excep` / `extra` / `all`。同时查询两类时，
一类失败不影响另一类：成功类照常输出，失败原因写 stderr，整条命令退出 `1`；
两类都失败时不输出数据。

### process（进程）

```sh
hghost process stats               # 进程管理器计数
```

### status（系统总览）

```sh
hghost status
hghost status -o json
```

汇总监管角色数、异常/附属上下文数、角色/上下文/进程三个管理器的计数，以及采集器
逐线、语义、引擎、内核线程与 CLI 流的运行期计数（RUNTIME STATS）。其中 `DROPS` 块按
接缝去重：collector→semantic、semantic→engine，最后一行是 CLI 队列；同一接缝不会重复
计数。各段独立：
失败的段在 table 模式不输出、JSON 为 `null`，其余段照常输出，整条命令退出 `1`。

### events（事件流）

```sh
hghost events                                  # 全部来源、全部子类型，直到 Ctrl-C
hghost events -t file,exec,ring_create,send    # 只看指定子类型
hghost events -t request,land                  # UMH 请求与落地
hghost events -i role=nginx:1.25 -i pid=1234   # 按主体运行时信息过滤
hghost events -i taskKind=iowq -i tid=1234     # 只看 io-wq 工作线程
hghost events -i corrID=0x1f3a9c07e4b2         # 按关联令牌追踪
hghost events -i originPid=1234                # 按发起者 PID 过滤
hghost events -i originRole=nginx:1.25         # 按发起者角色过滤
hghost events -e 'type=workqueue'              # 按事件来源过滤
hghost events -e 'type=io_uring and corrKind=io_uring_ring'
hghost events -e 'taskKind=kthread and not subtype=exit'
hghost events -i pid=1234 -e 'subtype=exec'    # 与 -i 取交
hghost events --duration 30s                   # 到时间自动停止
hghost events --batch 64                       # 每条消息最多携带 64 条事件
hghost events -o json | jq 'select(.kind == "event")'
hghost events -w capture.jsonl -o json        # 只写文件，stdout 静默
hghost events -w capture.jsonl --tee -o json  # 同时写文件与 stdout
```

`TYPE` 是事件来源，`SUBTYPE` 是语义子类型；所有来源共用一套全局唯一的
`SUBTYPE` 名，因此 `-t` 直接按子类型字符串过滤，不能传 TYPE 名。只按来源过滤请
用 `-e 'type=...'`。

| TYPE | 可用 SUBTYPE | 说明 |
| --- | --- | --- |
| `syscall` | `process` `exec` `credential` `namespace` `file` `memory` `network` `kernel` `signal` | 用户系统调用语义线 |
| `kthread` | `birth` `exit` `rename` | 内核线程生命周期 |
| `io_uring` | `ring_create` `register` `submit` `async_start` `complete` | io_uring 环与请求线 |
| `workqueue` | `enqueue` `exec_start` `exec_end` | workqueue 工作项线 |
| `net` | `sock_create` `send` `control` | 内核 socket、发送与网络控制面 |
| `umh` | `request` `land` | 用户态辅助程序请求与 exec 落地 |

syscall 的 `network` 子类型与内核的 `net` TYPE 不是一回事：前者描述用户系统调用，
后者描述内核 socket 线与网络控制面。

* `-t` 按语义子类型过滤，可重复或逗号分隔，大小写不敏感；取值见上表，省略表示
  全部。`-t` 不接受 `syscall` / `net` 等 TYPE 名。
* `-i` 按运行时信息过滤，语法为 `key=value[,value...]`，可重复。key 为 `roleID` /
  `role` / `contextID` / `pid` / `tid` / `taskKind` / `corrID` / `originPid` /
  `originRoleID` / `originRole` / `originContextID`。同一 key 的多个值取并集，
  不同 key 之间取交集；`roleID` 与 `role` 同属主体角色维度，取并集，
  `originRoleID` 与 `originRole` 同属发起者角色维度，同样取并集。
  `taskKind` 取 `user` / `kthread` / `iowq`；`corrID` 接受十进制或 `0x` 前缀的
  uint64。`roleID` / `contextID` / `originRoleID` / `originContextID` 允许 `0`
  （字面未落定），`pid` / `tid` / `originPid` 必须大于 `0`。
* `role` / `roleID` / `contextID` 恒指事件主体，不因 table 的发起者兜底列而改变；
  要按发起者过滤，使用 `originPid` / `originRoleID` / `originRole` /
  `originContextID`。`originPid` 匹配 `corr.initiator_pid`，不是事件主体 `pid`。
* `-e, --expr` 为布尔过滤表达式，可重复，重复的表达式取交。原子写作
  `key=value[,value...]`；`=` 命中任一取值，`!=` 一个都不命中，`~=` 仅用于
  `role` / `originRole` 且按前缀命中。`and` / `or` / `not` 可与 `&&` / `||` / `!`
  互换，括号改变优先级，`not` 高于 `and`、`and` 高于 `or`。
* `-e` 的 key 为 `type` / `subtype` / `pid` / `ppid` / `roleID` / `role` /
  `contextID` / `tid` / `taskKind` / `corrID` / `corrKind` / `originPid` /
  `originRoleID` / `originRole` / `originContextID`，大小写敏感。`type` 取
  `syscall` / `kthread` / `io_uring` / `workqueue` / `net` / `umh`；`subtype` 取
  上表全部值；`taskKind` 取 `user` / `kthread` / `iowq`；`corrKind` 取
  `work_item` / `io_uring_req` / `io_uring_ring` / `ktask` / `socket` / `umh`。
  `type` / `subtype` / `taskKind` / `corrKind` 的取值大小写不敏感，`role` /
  `originRole` 标签大小写敏感。`pid` / `tid` / `originPid` 必须大于 `0`；
  `ppid` / `roleID` / `contextID` / `originRoleID` / `originContextID` 允许 `0`；
  `corrID` 接受十进制或 `0x` 前缀的 uint64。`not` 之下的 `0` 与空标签仍是字面值。
* `-e` 与 `-i` / `-t` 取交；显式 `-t` 与 `-e` 中的 `subtype` 原子互斥，混用
  是用法错误。上限为单条 4096 字节、合并后 128 个节点、嵌套深度 16、单个原子
  4096 个取值；语法错误与超限都按用法错误退出 `2`。
* 值含空白、逗号或操作符时用单/双引号；bare 值里的逗号写作 `\,`，其余反斜杠
  按字面保留；quoted 值用反斜杠转义下一个字符。
* `--batch` 为单条 gRPC 消息携带的事件数，默认 64，取值 1..256；值越大吞吐越高，单条消息的延迟上界也越大。
* `-w, --write <path>` 把事件数据流写入文件，默认不再写 stdout；相对路径按当前工作
  目录解析，`-` 不是特殊值。文件在拨号成功后、订阅前创建或截断；父目录不创建；
  新建文件权限为 `0600`，已存在的文件保留原权限。`-w` 的值为空是用法错误。
* 使用 `--tee` 时，stdout 的 EPIPE（如 `| head`）只停止 stdout 输出，文件继续写；
  未使用 `--tee` 时 stdout 不是数据目标。
* table 列：`TYPE` `SUBTYPE` `UID` `EUID` `PID` `PPID` `ROLE` `CTX` `DETAIL`。
  `ROLE` / `CTX` 优先显示主体归属；主体未落定而发起者有归属时显示
  `←<角色>` / `←<context>`，`←` 表示该行执行者不是该角色。`ROLE` 优先显示标签，
  标签为空但 `roleID` 非 0 时显示 `#<id>`；`CTX` 为 0 时显示 `-`。
* table 不显示时间列；JSON 的 `head.ts_ns` 是单调时钟，不是墙钟，只用于做差与同一 CPU 内的排序。

`-o json` 为 JSON Lines，每行一个对象：

```json
{"kind":"event","head":{"role_label":"nginx:1.25","role_id":7,"context_id":3,"pid":2211,"pid_start_time":0,"ppid":2,"ppid_start_time":0,"type":"workqueue","subtype":"exec_start","ts_ns":8812345678901,"tid":2212,"task_kind":"kthread","corr":{"kind":"work_item","id":"0x1f3a9c07e4b2","match_type":"ptr","initiator_pid":1234,"initiator_start_time":1730000000987654321},"origin":{"role_id":7,"role_label":"nginx:1.25","context_id":3},"uid":0,"euid":0,"ret":0,"comm":"kworker/u8:1","mnt_ns":4026531840,"exe":""},"payload":{"kind":"exec_start","fields":{"cpu":3,"flags":2,"func_id":47401898244003,"req_cpu":3,"wq_name":"xfs-buf/nvme0n1"}}}
{"kind":"stats","dropped_events":12}
```

`head.type` 为事件来源，`head.subtype` 与 `payload.kind` 取同一套子类型名；`fields`
为对应载荷字段。`head.task_kind` 取 `user` / `kthread` / `iowq`。`head.corr` 是关联
令牌与发起者快照，`head.origin` 是发起者归属快照，无值时两者均为 `null`；
`head.corr.id` 是十六进制字符串，`head.corr.match_type` 取 `object` / `ptr` /
`generation` / `task` / `soft_time` / `orphan`。`head` 的顶层键始终出现，缺省
值为 `0`、空串或 `null`。
服务端上报丢弃计数时，table 模式在计数变化时写 stderr，JSON 模式写 `stats` 对象；
流结束时 table 模式在 stderr 输出 `events: N received, M dropped`。这些 stderr
诊断不写入 `-w` 文件。

## 输出与退出码

stdout 只承载数据；错误、提示与丢弃统计写 stderr。JSON 使用 snake_case 字段名；
空集合在 JSON 中为 `[]`。`which` 未找到时退出码仍为 `0`，table 模式在 stderr 提示。
使用 `events -w` 时，文件只承载事件数据流；错误、提示与 table 诊断仍写 stderr。

| 退出码 | 含义 |
| --- | --- |
| `0` | 成功，包括空列表、`which` 未找到、事件流被中断或到期 |
| `1` | 运行期失败：连接失败、RPC 失败、目标不存在、写输出失败、事件文件打开/写入/关闭失败 |
| `2` | 用法错误：未知命令/标志、参数格式不对、枚举值非法 |
| `130` | 一元命令执行期间被 SIGINT/SIGTERM 中断 |

## 联调与测试

```sh
make test-go              # Go 单测
scripts/test-cli-e2e.sh   # 与 C++ CLIServer 的端到端联调
```

联调脚本复用 `test/e2e_cli_server.cc` 的替身装配，需要先 `make agent` 与 `make go-cli`。

## 已知问题

工作区存在 `go.work` 时，Go workspace 模式可能报 ambiguous import，使 `make go` 失败。临时兜底：

```sh
GOWORK=off go -C cli build ./cmd/hghost
```
