# 内核探针兼容策略

**设计目标，非实测结果。** 同一架构一次构建，面向 Linux 5.11+ 按能力启用。原始[兼容矩阵](kernel_compatibility_matrix.md)仅验证旧产物的加载、挂载及部分布局；不证明事件正确或下述回退可用。表中依赖描述现有路径，回退和禁用列是实施要求。

## 决策边界

- 构建使用仓库固定的架构类型基线，不读取构建机 BTF。差异字段用 `___hng` CO-RE 私有视图，用户 ABI 用独立定宽定义。探针调用按语义命名的接口；不改变事件 ABI。
- BPF 侧用 `bpf_core_field_exists`、`bpf_core_type_exists`、`bpf_core_enum_value_exists` 选择可重定位分支；检查宽度、位域和编码。缺字段与读取失败分开处理，身份、关联键、清理条件不得用默认值冒充。
- Loader 将能力事实（`KernelCapabilities`）与启用决策（`ProbePlan`）分开。先登记候选 loader，open 后按对象的实际 section 检测挂点、选择互斥实现，核对状态的写入、消费和清理是否配套。load 前按方案裁剪程序，整线禁用则直接释放骨架；prepare 后按启用集合接线。记录原因和覆盖损失，零挂载不算启用。
- 只有确认缺失才降级。检测报错、未知依赖、设置 autoload 失败、意外 load/attach 失败均报告并中止，释放已取得的资源。
- 禁用须同时消除不可用指令、重定位、外部引用和 map 创建依赖；只跳过 attach 不够。按方案校验 map。整对象停用需另确认装配接线：只为启用线创建读写端、同步过滤、播种 epoch；无 workqueue 时使用不带 `page_watch` 的 `add_syscall_line`。

## 公共能力

| 能力 | 依赖 | 回退 | 禁用范围 |
|---|---|---|---|
| 基础环境 | 目标 BTF、tracefs、BPF 权限、ringbuf、核心 map 与读内存 helper | 版本只作下限；按实际程序类型验证 helper，枚举存在不等于可调用 | 核心缺失拒绝启动；专用能力仅裁剪依赖组 |
| 挂点与 API | tracefs 事件及 format、kallsyms、BTF 原型、程序类型 | 可选 ksym/kfunc 用弱引用及 `bpf_ksym_exists`，另验签名、调用权限；只选已验证等价的旧入口 | 无等价实现按下表，不凭符号同名放行 |
| 主体、父进程、过滤 | 组长 `tgid + start_boottime / NSEC_PER_USER_HZ`，自身 pid、flags 判任务类别；父身份取 real_parent 的组长 | 保持普通事件忽略名单和生命周期旁路；不得改用线程启动时间或混淆 io-worker 与内核线程 | 核心身份或必要过滤不可用拒绝启动 |
| 关联令牌 | 非 syscall 五对象各有 `hng_corr_config/seq`；挂载前写 epoch，按 CPU 分配序列 | 单独验证取旧值的原子加指令；普通自增、随机数、统计计数器的非取值加法均非等价替代 | 无安全实现关闭依赖分配器的路径，不伪造 ID |
| 任务栈 | io_uring、workqueue 各有独立 `hng_corr_task_stack`，均校验 map；依赖 TASK_STORAGE、带类型的 task 和 `bpf_task_storage_get` | 不假定跨对象传播。无栈模式须同时移除读取、压栈、弹栈和专用 map 依赖 | 无法隔离则关闭依赖组；不可只删弹栈端 |

## 各对象的启用单元

### syscalls

| 能力 | 依赖 | 回退 | 禁用范围 |
|---|---|---|---|
| 进程生灭 | `wake_up_new_task` 取非内核新线程组及真实父；`sched_process_exit` 以 `signal.live.counter == 0` 判末线程 | 直接提交，保留子主体、派生位、组长身份和退出原因；fork 入口无子身份，不能代替 | 任一端不可靠拒绝启动 |
| 系统调用配对 | enter 写 `hng_pending[pid_tgid]`；exit 核对事件名、补返回值；成功、错名、预留失败均删除，无 exit 由覆盖/LRU 兜底 | `umount2` 可在参数及返回约定验证后选 `umount` 一对；不得重复挂载 | 普通调用缺一端关整对；execve/execveat 涉及镜像、上下文和内核线程升格，缺必要路径拒绝启动 |
| 改名、迁移 | `task_rename` 的 pid、oldcomm/newcomm；`cgroup_attach_task` 的 pid、`__data_loc_dst_path` | CO-RE 或校验 format 的类型、宽度及偏移；发起者不是目标，不能用 current 补 pid | 缺必要字段关对应探针；现有非退出 PROCESS 载荷走出生分支，须验证不误登记 |
| 模块变更 | `module_load/free` 名称驱动模块符号及 workqueue 页关注刷新 | 按实际 `data_loc` 解码，不能依赖固定偏移 | 缺一端关闭相应事件及不再可靠的增量关注，不能沿用陈旧页归属 |

### io_uring

| 能力 | 依赖 | 回退 | 禁用范围 |
|---|---|---|---|
| 建环与注册 | CREATE 建 `hng_iou_rings/watch[ctx]`，复用时更新代次，两表均为 LRU；REGISTER 只更新关注位 | 后续操作校验两表同代；请求沿用环发起者快照，不能换成 worker | 无 CREATE 关整线；无 REGISTER 仅关注册及其关注位 |
| 请求链 | SUBMIT 写 `hng_iou_reqs[req]`；复核 `io_kiocb.ctx/opcode`、环代次、30 秒有效期；COMPLETE 与 REQ_FAILED 共用完成载荷 | `submit_req` 优先，`submit_sqe` 仅在时机、req、opcode、flags、user_data、sq_thread 等语义验证后替代；`user_data` 不唯一 | 缺提交、完成 req、终态判定或失败清理保证，关闭提交、异步、完成、失败组；保留独立环事件 |
| 多次完成 | 当前 COMPLETE 不判 `cflags` 的 `IORING_CQE_F_MORE`，预留失败也删请求；REQ_FAILED 按终态清理 | MORE 保留请求，最后一次或已证实失败终态才清理一次；预留失败同规则，过期作关联丢失 | 无法辨别终态则排除可能多次完成的请求；不能可靠筛选则关请求组 |
| 异步 | `queue_async_work` 校验请求后更新状态并压当前任务栈，终态仅尝试弹当前任务同 ID 栈顶 | `rw` 缺失沿用 0；跨任务完成、重复入队或超时不能保证配平时停用栈传播 | 缺异步必要字段关 ASYNC_START 及对应栈操作，不影响可独立完成的请求 |

### workqueue

| 能力 | 依赖 | 回退 | 禁用范围 |
|---|---|---|---|
| 普通执行 | ENQUEUE 写 `pending[work]`，START 核函数、删 pending、写 `running[tid]`，END 核函数并删 running；两表均为 HASH | 函数不符不得沿用旧令牌；仅为成功压入且同 ID 的帧出栈。无栈只保留独立准入，不继承父令牌 | 缺任一主端关整线；不能留下无消费者的 HASH 写入 |
| 准入 | 用户上下文、队列名前缀、函数或模块页关注；任务栈或定时器可传递来源 | 旧 `workqueue` 指针仅在类型确认后读队列名，不能当 `__data_loc_workqueue`；否则明确停用名称准入 | 仅保留能独立判定的来源，不放宽为全部采集 |
| 延迟交接 | `queue_delayed_work_on/mod_delayed_work_on` 写 `timer[timer]`，`delayed_work_timer_fn` 转 `claimed[work]` 并删 timer，入队核函数并消费 claimed | 验证 delayed_work 布局、改期、取消和复用；timer 是 HASH，无自动淘汰。零延迟走普通入队 | 不完整则关闭整条延迟交接及相关访问；普通入队不得冒认原提交者 |

### net、kthread、umh

| 能力 | 依赖 | 回退 | 禁用范围 |
|---|---|---|---|
| net 创建 | `sock_create_kern` 入口暂存 `hng_net_create[tid]`，返回先删再验成功及 socket；`hng_net_sock` 同键换代、LRU 淘汰 | cookie 优先；未分配时以 sk 为内部键并另分令牌，非原始地址作 ID | 缺任一端或分配能力关创建对，不留下单边写入 |
| net 发送、状态 | 与创建共用 `sk_kern_sock` 位域门控；按 cookie 或原零 cookie 指针项复核 sk、UID、协议 | 清零查找输出以兼容旧 verifier；缺创建证据仅 ORPHAN，无销毁钩子，不以地址相同证明同代 | 门控不可信关内核 socket 组；`sock_sendmsg` 与 `inet_sock_set_state` 可分别关闭 |
| net 控制 | setsockopt 的旧 iptables 替换与 sendmsg 的 nf_tables 解析各有独立条件 | 保留各自参数、协议和消息校验，不借用 socket 关联 | 按入口分别关 |
| kthread 生灭 | `wake_up_new_task` 登记 BIRTH，EXIT 查创建者再注销；`__set_task_comm` 按目标任务回填并更新名 | EXIT/RENAME 的创建者来自用户态注册表，不复用出生令牌 | 缺生灭一端关整线；改名可单关 |
| kthread 请求者 | `kthread_create_on_node` 写 requester[threadfn,data]，kthreadd 的 `kernel_thread` 转 pending[截断名]，出生消费；均为 LRU | 验证第二参 create、第三参确为名称，不能只查符号。冲突或不可证时创建者未知，不将代办者当发起人 | 关闭请求者两钩及 pending 关联，保留可证实的直接创建 |
| umh 请求与出生 | `call_usermodehelper_exec` 写 req[subprocess_info] 和 soft[path_hash]；出生消费 req、写 child[pid]、仅删同令牌 soft | 优先 `call_usermodehelper_exec_async`；旧 `____call_usermodehelper` 须验证原型及子任务语义 | 无请求关整线；无可信出生或落地时至多保留不写关联表的独立 REQUEST |
| umh 落地 | `sched_process_exec` 消费 child，未命中才消费 soft；30 秒时限，三表均 LRU；LAND 会补登记用户进程 | 过期或路径冲突仅 ORPHAN，无证据不报；路径时间仅 SOFT_TIME，不升级为精确匹配 | 不得因缺出生扩大软匹配；无法保证登记正确则关落地及上游关联写入，明示登记缺口 |

## 矩阵样本的预期决策

以下按已知缺口叠加，版本号不是代码分支。未列出的必要能力仍须检测。

| 样本 | 预期决策 |
|---|---|
| 全部 | 校验后选 `umount` 配对；UMH 不依赖缺失的旧出生符号；按布局读迁移目标和路径。 |
| 5.11 | 先处理取旧值原子加；无等价实现时裁剪所有依赖路径，不能承诺保留建环。分别检测任务栈 helper 与 map；队列指针不按字符串描述符读。 |
| 5.11–5.15 | `complete.req` 缺失，即使 5.15 能取得提交 req 也关闭请求组；独立评估建环和注册。 |
| 5.18、6.1 | 验证 `submit_sqe` 及终态清理后恢复请求组；不能仅凭对象加载成功判定恢复。 |
| 5.11–6.4 | 验证 net 查表未命中时的栈初始化修复；所有版本使用同一修复，不以提高版本门槛规避。 |
| 6.4 及以上样本 | 优先 `submit_req`，与旧入口互斥。 |
| 6.14、6.18 | `task_rename` 无目标 pid，找不到等价来源则只关该探针，不影响 kthread 的独立改名入口。 |

## 验证要求

1. 在 devcontainer 分别使用不同宿主 BTF 和无宿主 BTF 的干净环境构建六对象及骨架；检查兼容头变更触发重编。对能力组合测试互斥选择、依赖闭包、缺失与检测错误、map 校验和失败回滚。
2. 同一组产物在矩阵十个样本及发行版缺挂点配置上运行完整 agent，记录内核、架构、libbpf、实际启用项、降级原因、load/attach 和事件断言；未测版本不外推。
3. 核对父子、非组长最后退出、exec、跨任务改名、迁移和模块卸载的实际字段与登记副作用；检查过滤、角色绑定、关联 ID、发起者、时间及匹配等级。
4. 覆盖重复 user_data、多次完成与失败、跨任务异步、延迟改期/取消、嵌套入队、cookie 迟分配、同名线程、同路径并发 UMH；注入预留失败、map 满、超时和键复用，断言无误关联、重复终态、误弹栈或无界残留。
