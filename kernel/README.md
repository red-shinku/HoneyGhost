# 内核探针目录

- `uapi/`：同一版本 BPF 对象与 agent 共享的事件及 map 协议，不是跨版本 SDK。生产 agent 的手写内核头引用仅限此目录。
- `probes/`：各采集域的 BPF 入口；`src/<域>/` 为该域私有实现，`src/common/` 仅供探针共用。
- `event_model/`、`local_corr/`、`compat/`：各模块的 `include/` 是内核模块间接口，`src/` 是模块内部实现。白盒测试可直接包含内部头。
- 探针先包含 `compat/include/vmlinux.bpf.h`，使用仓库内固定的 x86_64 类型定义，不读取构建机的 BTF。

构建产物仍为 `build/<name>.bpf.o` 和 `<name>.skel.h`。生产代码中仅 loader 直接包含生成的骨架。
