# 内核探针兼容策略

**工作树策略，非实测结果。** 目标是在 x86_64 上一次构建，面向 Linux 5.11+ 按能力启用。原始[兼容矩阵](kernel_compatibility_matrix.md)记录的是旧产物的加载、挂载及部分布局检查，不证明当前产物可加载或事件语义正确。

## 构建与启用

- 六个 BPF 对象使用仓库固定的 x86_64 类型基线，构建不读取宿主 BTF。差异字段使用 `___hng` CO-RE 私有视图；事件 ABI 独立，布局不变。
- Loader 按对象实际 section 检查 tracefs/kallsyms，再对可达路径检查所需目标 BTF 和特定程序类型的 helper。`KernelCapabilities` 记录能力，`ProbePlan` 按依赖裁剪、选择互斥入口；版本号不是分支条件。
- 已知缺失或布局不兼容才裁剪；检测报错、必要探针缺失或意外 load/attach 失败不静默降级。load 前关闭 autoload，整线禁用则不加载骨架；只装配启用的采集线，按方案校验 map，零挂载不算成功。无 workqueue 时 syscall 线不接 `page_watch`。

## 进程与 syscall

- `wake_up_new_task` 记录新用户线程组和真实父身份，`sched_process_exit` 以 `signal.live.counter == 0` 识别最后退出；保持组长 `tgid` 与启动时间身份。运行时对 PROCESS 载荷只认 `fork`、`clone`、`vfork` 为出生，才登记、绑定角色并派生上下文；`exit_group` 注销，其余走普通事件，不误登记。生灭或必要 execve/execveat 探针不全则拒绝启动。
- x86_64 只挂 `sys_enter_umount`/`sys_exit_umount`，入口读目标路径及 32 位 flags，出口沿用返回值配对；事件仍叫 `umount2`。普通 syscall 缺任一端则关整对。
- `task_rename` 以 CO-RE 读取目标 pid 和定长名称，`cgroup_attach_task` 读取目标 pid 与有界 `__data_loc_dst_path`。必要布局不符则关闭对应探针，单条读取失败或无效则丢弃，不用 current 补目标；不影响 kthread 独立改名。`module_load/free` 成对启用。

## 关联令牌

- 五个非 syscall 对象各有 `hng_corr_config` 和从零开始的 per-CPU 64 位 `hng_corr_seq`。挂载前写入共享的 8 位启动 epoch 和各对象独立抽取的 48 位序号轮转偏移；令牌仍为 `epoch:8 / CPU:8 / seq:48`，序号跳过 0。
- 先读完整计数，再做**非取值** XADD 加一，再读完整计数；仅在 `after == before + 1` 时按 `after` 轮转编码，不用掩码后的值检查增量，不依赖取旧值的 `BPF_FETCH`。CPU 编号 >255、map 查找失败、序号耗尽或同 CPU 重入造成增量不符时返回 0（无令牌），不重试、不回退计数。

## io_uring

- CREATE 是整线前提；REGISTER 可独立停用。请求组要求一个可用提交入口、COMPLETE 和 REQ_FAILED；先核对必要字段，再优先 `submit_req`，不兼容或缺失时才选 `submit_sqe`，不双挂。无真实 `complete.req` 或可信 `cflags` 等必要字段时关请求组及异步，仍可保留建环和注册。32 位 flags 零扩展读取。
- 按真实 req 指针关联，复核 `io_kiocb.ctx/opcode`、环创建时间与代次、`user_data` 和 30 秒有效期；`user_data` 不是键。关联发起者沿用环属主。`ASYNC_START` 仅表示 io-wq 入队，不表示开始执行；它可单独停用，`rw` 不可读时为 0。io_uring 不使用任务栈、task storage map 或相关 helper。
- COMPLETE 遇 `IORING_CQE_F_MORE` 保留有效请求；无 MORE 的有效终态在 ringbuf 预留前删表，删除成功才尝试上报，预留失败不改变清理规则。无有效关联的 COMPLETE 不上报。REQ_FAILED 是成功提交前的 SQE 初始化失败：解码后按 req 地址清理旧快照，不读未必初始化的 `req->opcode`，不借旧令牌；通过采集门控后沿用 COMPLETE 载荷，报无请求/父令牌的 ORPHAN。

## workqueue

- 入队、执行开始、执行结束三端缺一则关整线。名称优先用有界 `__data_loc_workqueue`；仅字段缺失才尝试旧指针，按目标 BTF 和 CO-RE 读 `workqueue_struct.name` 的 24/32 字节内联数组。布局不安全则停用名称读取和名称准入；单条名称无效只少一个准入来源，不放宽过滤。启用延迟组时名称能力还要求安全的对象内联名称。
- TASK_STORAGE map 或所需程序类型的 `bpf_get_current_task_btf`/`bpf_task_storage_get` 确认不可用时，load 前设无栈开关、禁止创建并跳过校验栈 map，使栈读取、压入、弹出路径不可达。不继承任务栈父令牌，但保留用户上下文、可用队列名、函数/模块页准入及独立的定时器交接。启用栈时只尝试弹出成功压入且 ID 匹配的栈顶。
- `queue_delayed_work_on`、`mod_delayed_work_on` 与 `delayed_work_timer_fn` 成组启用；零延迟走普通入队。函数不匹配时不沿用旧工作项令牌。

## 其他采集线

- net 的 socket 创建入口/返回成对启用；cookie 优先，无 cookie 才以 sk 为内部键并分配令牌。发送和状态入口可分别裁剪；共用的发送/状态构建路径对查表输出先清零，缺创建证据只作 ORPHAN。控制面入口独立。
- kthread 生灭成组，改名单独；创建请求者两个钩子成组并检查 `kernel_thread` 原型和请求布局。退出/改名通过用户态注册表取创建者，不复用出生令牌。
- UMH 只用 `call_usermodehelper_exec_async` 作出生入口；旧 `____call_usermodehelper` 不启用。请求、出生、落地缺一则关整线；落地先查子身份，再尝试 30 秒内路径软匹配，不将路径命中当作精确关联。

## 剩余风险与验证

- 旧矩阵只能给出条件预期：5.11–5.15 样本缺 `complete.req`，保留可用的环事件；5.18/6.1 的 `submit_sqe`、6.4 起样本的 `submit_req` 仍需全链路验收；6.14/6.18 样本的 syscall `task_rename` 缺 pid，预期只裁剪该入口。5.11 的非取值 XADD、无栈 workqueue 及 5.11–6.4 的 net 栈修复须重新加载验证。
- 随机偏移不是跨对象或跨重启的唯一性保证。ringbuf 丢事件、map 满或 LRU 淘汰、指针复用和超时仍可能造成关联丢失。workqueue 的延迟取消、改期及 HASH 残留尚需验证，普通入队仍访问交接表；net 没有销毁钩子，不能以地址相同证明同代；同名 kthread、同路径 UMH 不能作精确关联。
- 在 devcontainer 构建并检查实际 BPF 指令与兼容头依赖；以同一套对象在原矩阵样本及缺挂点配置上运行完整 agent，记录实际启用项、裁剪原因、load/attach 和事件断言。重点覆盖跨任务目标、角色登记副作用、终态与 MORE、失败/预留失败、指针复用、无栈准入和延迟交接。不以对象加载成功替代语义验证。
