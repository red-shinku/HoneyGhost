# HoneyGhost

![C++17](https://img.shields.io/badge/C%2B%2B-17-00599C?logo=cplusplus&logoColor=white)
![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C?logo=cplusplus&logoColor=white)
![Go 1.26](https://img.shields.io/badge/-Go%201.26-00ADD8?logo=go&logoColor=white)
![eBPF](https://img.shields.io/badge/-eBPF-00AEEF?logo=ebpf&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-blue)

**English** | [简体中文](README.zh-cn.md)

HoneyGhost is an eBPF-based Linux runtime observability agent. It can trace user-program system calls, cover kernel-level behavior from multiple angles—kernel threads, some kernel subsystems and modules—and correlate asynchronous work within subsystems. It currently produces six types of events:

| Event type | Coverage |
| --- | --- |
| `syscall` | Process lifecycle, exec, credentials, namespaces, files, memory, network, privileged operations such as kernel module/BPF/kexec/reboot, and signals |
| `kthread` | Kernel thread creation, exit, rename |
| `workqueue` | Work item enqueue, execution start, completion |
| `io_uring` | Ring creation/registration, request submission, asynchronous execution, completion |
| `net` | Kernel socket creation, send, control-plane changes |
| `umh` | Kernel requests to execute user-space programs, exec landing |

Events produced by the same asynchronous operation share a correlation token and initiator identity; nested work items also carry parent edges, so the event stream can be read as chains rather than as a set of isolated records. HoneyGhost maintains real-time views of processes, roles (systemd services and containerd containers), and contexts, and exposes these views and filtered correlated event streams to the `hghost` command-line client over a local Unix socket.

> **Project status**: Advanced features such as security policies and intrusion detection
> are still in planning / development. Configuration, CLI output, and protocol formats may change between versions. See
> [Project Status](#project-status) for known limitations.

> Hopefully this can become a sweet-honey-softly ghost on your server... (in the future). There is still a long way to go, and there are many things I need to slowly learn.

## Features

- **Asynchronous correlation**: Asynchronous events carry correlation tokens, allowing execution chains to be reconstructed and resolved to processes, roles, and contexts; nested workqueue work item correlations carry parent edges.
- **Semanticization**: Raw kernel records are converted into a stable, typed event model before reaching consumers.
- **Control plane**: A process tree with a virtual root process, role discovery backed by systemd and containerd, and context derivation based on exec and environment information.
- **Streaming query surface**: A gRPC server embedded in the agent (can be disabled at build time), per-stream queues and global concurrent stream quotas, and filtering by role, context, PID/TID, task category, correlation, and initiator identity, with support for boolean expressions.
- **Local CLI**: `hghost` queries roles, contexts, processes, runtime statistics, and dropped-event counts, or outputs event streams in table / JSON Lines format.

## Architecture

```
kernel probes ──► Collector ──► Semantic ──► RuntimeEngine ──► CLI streams ──► hghost
                                                  │
                                                  ▼
                                   Control plane (Process / Context / Role)
                                                  ▲
                                                  │
                              Role discovery (systemd / containerd)
```

The kernel side has one BPF object and one ring buffer per event type;
user-space collectors feed their records through the semantic layer into the
runtime engine, which updates the control plane and fans events out to
registered CLI streams. Role discovery runs beside this path and feeds the role
manager.

Roughly, a *role* identifies a workload by its systemd unit or container image,
while a *context* groups processes that belong together according to exec and
environment rules.

| Path | Responsibility |
| --- | --- |
| `kernel/` | eBPF probes and shared kernel headers |
| `agent/bpf_loader/` | multi-object BPF loader with per-program attach checks |
| `agent/collector/` | ring-buffer consumption and raw event queues, one line per event type |
| `agent/semantic/` | normalization into typed semantic events and kernel symbol resolution |
| `agent/control_plane/` | process, context and role managers and their stores |
| `agent/context_maintainer/` | context derivation rules |
| `agent/role_discovery/` | systemd and containerd role discovery, plus the containerd bridge |
| `agent/role_filter/` | ignore rules and the kernel process filter map |
| `agent/runtime_engine/` | event dispatch, runtime information, attribution and subscription fan-out |
| `agent/cli_server/` | gRPC query and streaming services |
| `agent/assembly/` | component graph, initialization barrier, threads and shutdown |
| `agent/config/` | configuration document and schema |
| `cli/` | Go `hghost` client |
| `proto/` | event and CLI protocol definitions |
| `test/`, `scripts/`, `deploy/` | tests, helper scripts and deployment assets |

## Requirements

- Linux on x86_64, kernel 5.11 or newer, with BTF
  (`/sys/kernel/btf/vmlinux`) and tracefs mounted. Ring buffer maps need 5.8;
  the correlation layer uses task-local storage and `bpf_get_current_task_btf`,
  both added in 5.11. BTF and tracefs are checked at startup; unmet
  requirements are reported in the log.
- Root, or the capability set listed in the Docker README: loading probes and
  reading `/proc/<pid>/exe` of other users' processes require elevated
  privileges. The agent drops all capabilities once initialization completes.
- For C++ builds: CMake ≥ 3.16, a C++17 compiler (C++20 for the CLI server),
  `clang` and `bpftool`, libbpf, protobuf, libsystemd (optional), fmt 11 and
  spdlog. userver 3.x is required when the CLI server is enabled.
- For the Go programs: Go ≥ 1.26.3. Regenerating protocol code additionally
  needs `protoc` with `protoc-gen-go` and `protoc-gen-go-grpc`.

The dev container in `.devcontainer/` provides this toolchain; see
[`.devcontainer/README.md`](.devcontainer/README.md) for setup details.


## Deployment

### Quick Start

Get the deployment package from releases, which includes `docker-compose.yaml`, project configuration files, custom security policy configurations, and more.  
After entering the folder and writing the configuration, run `docker compose up -d` to start.

### Container Images

Pull the release images:
```sh
docker pull fifseason/honeyghost-agent:latest  
docker pull fifseason/honeyghost-containerd-bridge:latest
```

You can perform a local build in the project root directory (custom base images are allowed):
```sh
make image
```

## Using CLI tools to access Agent

See [`cli/README.md`](cli/README.md) for the full command reference, output
formats and exit codes.


## Configuration

Sample files live in `config/`:

| File | Purpose |
| --- | --- |
| `agent.conf` | collection switches, discovery sources, paths to the role filter and CLI server configs, CLI on/off and socket override |
| `role_filter.conf` | exact/regex blacklist of ignored role labels and whitelist of exceptions; **ordinary events are collected by default** |
| `cli_server.conf` | concurrent stream limit, queue capacity, drain timeout and CLI socket path |

`agent.conf`:

```ini
[collector]
enabled = true

[role_discovery]
systemd = true
containerd = true
containerd_socket_path = /run/honeyghost/containerd-bridge.sock

[role_filter]
path = role_filter.conf

[cli]
# Must be false when the CLI server was not compiled in.
enabled = true
# Empty means: keep the socket path from the CLI server config.
socket_path =
config = cli_server.conf
```

`role_filter.conf`:

```ini
[blacklist]
exact: cron.service
regex: registry/example/honeypot:v1\.debug
```

- A role label comes from the discovery source: a systemd unit name or a
  container image label.
- `exact` matches the full role label; `regex` is a case-sensitive
  ECMAScript full-string match.
- Ordinary events are collected by default. Roles matching the blacklist are
  ignored, and the whitelist only overrides a blacklist hit, as an exception.
  Process/exec lifecycle events are always collected. With the sample rules,
  `cron.service` and the `honeypot:v1.debug` image label are not collected;
  everything else is.
- Precedence is built-in defaults < configuration file < environment variables.
  Every key can be overridden with `HNG_<SECTION>_<KEY>` in upper case (for
  example `HNG_COLLECTOR_ENABLED=false`); `HNG_CONFIG` selects the main
  configuration file.
- Unknown sections and keys are rejected at startup.


## Run Tips

The agent creates the CLI socket at `/run/honeyghost/cli.sock` by default.
Adjust `[cli] socket_path` or `[cli_server] socket_path` if needed; the socket
file's permissions are the only access control. Because the agent runs as root
in this example, the socket is root-owned; run `hghost` with sufficient
privileges or adjust the socket permissions.

The sample configuration enables both discovery sources. The systemd source
works on a normal host; container roles additionally require the containerd
bridge (`agent/role_discovery/containerd_bridge/`). If the bridge is not
running, startup continues after the role-source timeout, but container roles
are missing. Disable discovery sources the host does not provide: set
`[role_discovery] containerd = false`, or `systemd = false` on a host without
systemd.


## Build system

The `Makefile` at the repository root is the single build entry point.

```sh
make agent   # C++ agent and eBPF probes/skeletons
make ebpf    # eBPF only (a subset of agent)
make go      # Go containerd bridge and hghost CLI, output in bin/
make all     # agent + go
make test    # C++ unit tests (ctest)
make test-go # Go unit tests
```

A first build inside the dev container:

```sh
make ebpf                  # generate vmlinux.h and *.skel.h
scripts/install-userver.sh # install userver into the container volume
make agent
make go
```

`vmlinux.h` is generated from the build host's BTF, so artifacts built on
different kernels are not byte-identical.

The CLI server is enabled by default, which makes `make agent` require userver.
Point CMake at an existing install with `-Duserver_ROOT=<prefix>`, or disable
the CLI server and build the rest:

```sh
cmake -S . -B build-agent -DHNG_ENABLE_CLI_SERVER=OFF
cmake --build build-agent --parallel
```

With that option, set `[cli] enabled = false` in `agent.conf`; otherwise
`hng_agent` refuses to start.



## Testing

```sh
make test                 # C++ unit tests
make test-go              # Go unit tests, with -race
scripts/test-cli-e2e.sh   # end-to-end test against the C++ CLIServer
```

Some checks must run on the host with root privileges because they load probes
or connect to real system services: `verify_starttime`, `verify_role_systemd`
and `verify_role_containerd`.

## Project status

- Context definition and maintenance are not complete yet.
- The anomaly detector (`agent/detector/`) is not wired into the runtime yet.
- Correlation stays within one event type; cross-type chains (for example, a
  workqueue callback back to the syscall event that queued it) are not built
  yet.
- The agent is Linux-only and currently x86_64-only; the eBPF probes are
  compiled with `-D__TARGET_ARCH_x86`.
- The CLI server has no authentication or TLS. It listens on a local Unix
  socket, and socket file permissions are the access control.

## Documentation

- [CLI reference](cli/README.en.md)
- [Docker deployment](deploy/docker/README.en.md)
- [Development container](.devcontainer/README.en.md)
- [Benchmark](docs/bench.md)

## Credits and License

[LINUX DO](https://linux.do/) ; [MIT](LICENSE)
