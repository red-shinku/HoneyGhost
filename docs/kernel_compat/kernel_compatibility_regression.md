# 内核兼容性回归

## 测试条件

- 提交：`0b97963d1df309e8bb7740adf98f938cf30c3988`；使用原版 `deploy/docker/agent.Dockerfile`，镜像 ID：`sha256:b34d5453e26e5ff09f0823cb26ab128ad9bd722c2641edf5c964807f9071b822`。
- 十个样本使用同一 agent，SHA256：`1fcb1839174922dcba5c61761810497bfc6bc8c1fcb77a796f44e67981bfc1b7`。根文件系统在来宾内通过 `chroot` 使用，关闭 systemd/containerd 发现，采集 CLI `status` 和 JSONL。
- 沿用[原兼容矩阵](kernel_compatibility_matrix.md)的 Ubuntu mainline generic 样本：5.11、5.13、5.15、5.18、6.1、6.4、6.6、6.12、6.14、6.18。环境仍为 CentOS Stream 10、virtme-ng 1.42、QEMU 11.1（TCG）。原矩阵保留。
- 测试机证据：`~/hng-matrix-0b97963.0maEcX/matrix-evidence.tar.gz`（含十份来宾日志、验收脚本及断言结果）。

## 已验证结果

- **启动和挂载**：十个样本均启动，所有启用的采集线均成功 load/attach；`attach_failed`、`reserve_failures`、`malformed` 和 CLI `dropped` 均为 0。`syscall`、`kthread`、`io_uring`、`net`、`umh` 十个样本均挂载；其中 `kthread` 创建请求者的两个钩子在 5.11–6.1 样本跳过，UMH legacy 入口在全部样本跳过。
- **workqueue**：5.11、5.13、5.15、5.18 整线裁剪：实际 BTF 中 `req_cpu`、`cpu` 为无符号 32 位，而 loader 要求有符号（6.1 样本为有符号）。5.11 未实际走到无栈分支。6.1 起的六个样本均挂载并观察到 enqueue/start/end，但不能据此证明定时器或父子栈语义。
- **io_uring**：5.11、5.13、5.15 的建环和注册事件使用同一令牌，请求组裁剪。5.18、6.1 使用 `submit_sqe`，6.4 起使用 `submit_req`。这七个样本均通过 10 字节 forced-async READV：`SUBMIT`、`ASYNC_START`、`COMPLETE` 的请求 ID 相同且非零，发起者是环属主，CQE `result=10`、`cflags=0`。请求事件的 `parent_id` 为空；`526e1f2` 的实现也不填此字段，不能用它从 CLI 把请求反查到环。
- **目标字段**：十个样本的 `umount2` 目标路径、`flags=2`、`ret=0` 以及跨进程 cgroup 的目标和路径均正确。跨线程 `task_rename` 的目标、旧名和新名在 5.11–6.12 的八个样本均正确；6.14、6.18 的 BTF 缺少 `pid`，仅裁剪该入口。

## workqueue CPU 字段修复复测

Loader 接受 `req_cpu`、`cpu` 的普通 32 位有符号或无符号整数，事件 ABI 不变。同一修复版 agent（SHA256 `d54f799feeea5c7a8103b29f648d7ee15195899f19cd15623c72105b39814167`）复测如下：

| 内核 | workqueue 挂载 | 任务栈 | 同一令牌的入队/开始/结束 |
| --- | --- | --- | ---: |
| 5.11 | 6/6 | 关闭：tracepoint 不支持 `bpf_task_storage_get` | 304 |
| 5.13 | 6/6 | 启用 | 375 |
| 5.15 | 6/6 | 启用 | 407 |
| 5.18 | 6/6 | 启用 | 430 |
| 6.1 | 6/6 | 启用 | 378 |

上述完整链均有非空队列名，5.11 链未继承父令牌。旧指针布局的名称读取和无栈时的独立关联已验证；未验证延时取消/改期或父子栈传播。证据：`~/hng-wq-compat.k8qh5l/workqueue-evidence.tar.gz`。

## 未覆盖

未覆盖实际 `MORE` / `REQ_FAILED` 事件、异常或丢失注入、进程登记副作用与角色全链路、`net` / `kthread` / `UMH` 的业务语义，以及真实容器安全策略。
