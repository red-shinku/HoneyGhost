# Changelog

Records user- and deployment-visible changes. The format follows Keep a Changelog, and version numbers follow Semantic Versioning;
0.x does not promise cross-version compatibility.

## [Unreleased]

## [v0.2.1] - 2027-01-01

### Fixed

- Fixed the issue where the project could not be reliably compiled successfully on different machines, and where pre-built images could experience unnecessary startup failures due to kernel BTF differences.

## [v0.2.0] - 2026-12-09

### Added

- 47 tracepoint probes; improved event information.
- Added workqueue, io_uring, kthread, net, and umh (user mode helper) probe categories.
  More comprehensive coverage of system behavior. Event correlation within subsystems can be established to reconstruct network connections and asynchronous work execution chains.

### Changed

- All events are collected by default. Role events written in the `role_filter.conf` blacklist are not collected. The whitelist takes effect as an exception only when the blacklist is matched.
- Events are classified by TYPE and SUBTYPE.
  The original top-level TYPEs file, network, and ipc have been consolidated under the SUBTYPE of syscalls.
- License changed from MIT to Apache-2.0.

### Fixed

- Out-of-bounds read of args in the fchmodat probe.
- When the subscribed event stream is continuously overloaded, the CLI client cannot receive the dropped event count.

## [v0.1.2] - 2026-11-16

### Added

- `hghost status` adds RUNTIME STATS: kernel-side ringbuf failure counts, and exception counts for collector/semantic/engine channels and CLI streams.
- `hghost events -e/--expr` filters the stream with a boolean expression:
  `and`/`or`/`not` (also `&&`/`||`/`!`), parentheses and the comparisons `=`, `!=`, `~=`,
  over event type, semantic kind, pid/ppid, roleID/role and contextID.
  Repeated `-e` expressions intersect, and also intersect with `-i`/`-t`.
  A new CLI's `-e` requires an agent of the same version; older agents ignore `expr`, so `-e` silently has no effect.
- Subscription filters add `ppid` and the `kind` semantic subtype (`process`, `exec`, `credential`, `namespace`, `file_syscall`, `memory`, `network_syscall`, `kernel`, `file`).

### Changed

- An explicit `-t` cannot be combined with a `type` predicate in `-e`; mixing them is a usage error.
- The CLI event stream is changed to batched gRPC messages:
  to optimize the backpressure problem of CLIServer. Currently the entire line is under pressure of about 30k+ events per second.
  You can use `hghost events --batch N` to specify the number of events in a batch (default 64, upper limit 256).
  Incompatible with the old CLI.
- The default capacity of each CLI stream queue is increased from 1024 to 8192.  
- Optimize the volume of the agent image.
- Changed the base image for both images to distroless, and local builds now support swapping the base image. The image health check now runs `hng_agent --health-check`.
- `-i` accepts `roleID=0` and `contextID=0`, which match events whose role or context is not settled yet; `pid=0` is still rejected.

### Fixed

- Role misdeletion caused by containerd-bridge failing to distinguish between containerd’s `TaskExit` events on `/tasks/exit`.

## [v0.1.1] - 2026-11-12

### Added

- The CLI tool now supports writing the event stream to a file: `hghost events -w/--write <path>`. In this mode, terminal output is disabled by default; use `--tee` to retain it.

### Changed

- Minimize container privileges:
  - Capabilities: initial capability set [BPF, PERFMON, SYS_PTRACE, SETPCAP], which the process voluntarily drops after initialization.
  - MAC: based on `docker-default`, a custom AppArmor security profile (a minimal security policy for D-Bus and /proc/<pid>/exe access; switch to a smaller policy set after initialization). SELinux support is not considered for now.

### Fixed

- The start_time of a thread event is inconsistent with that of the thread group leader, causing subsequent handling of the event to be incorrect.  

## [v0.1.0] - 2026-11-05

### Added

- Core features:
  - Capture of system call events and file access events.
  - Maintenance of Process, Role, and Context. The system maintains a process tree; supports automatic discovery of container services or systemd unit services; the semantics and rules of Context are currently incomplete.
  - Provides a CLI tool to query system status, supporting output of runtime event streams keyed by pid, roleID, contextID, rolelabel, and eventtype.
  - Supports writing role rosters, enabling the system to capture events of the specified roles based on a blacklist/whitelist mechanism.
- Preflights the target kernel at startup: requires ≥ 5.8, BTF, and tracefs; if not satisfied, reports errors item by item and exits.

### Changed

- `agent.Dockerfile` is changed to be based on a builder image and no longer compiles userver within the image.
- Version information is injected via `-DHNG_VERSION`, `-DHNG_COMMIT`, and `-DHNG_BUILD_DATE`; the Makefile automatically passes the parameters.