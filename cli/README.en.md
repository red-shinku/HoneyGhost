# hghost

**English** | [简体中文](README.md)

The local command-line client for HoneyGhost. It queries roles, contexts, and system counts through a local Unix socket, and streams runtime events from syscall, kthread, io_uring, workqueue, net, and umh sources.

## Notes

* Only connects to a local Unix socket; no cross-network access, authentication, or TLS for now; the permissions of the socket file are the access control.
* The event stream ends when disconnected and does not silently resume; re-run when needed.
* `--timeout` only applies to unary commands; `events` uses `--duration`, and explicitly passing `--timeout` is a usage error.
* Only `--socket` reads the environment variable `HGHOST_SOCKET`; the other options have no implicit sources.
* When a downstream consumer closes the pipe early (e.g. `| head`), output stops and the command exits with `0`.

## Build

Requires Go >= 1.26.3, as well as protoc and the Go plugins (`protoc-gen-go` 1.36.x,
`protoc-gen-go-grpc` 1.6.x):

```sh
go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.12
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.6.2

# Build at the repository root, output bin/hghost
make go-cli
```

You can also run `go -C cli build ./cmd/hghost` directly, but you need to generate the protocol code first (run `cli/gen.sh`).

## Usage

```
hghost [global flags] <resource> <action> [arguments] [flags]
hghost [global flags] <standalone command> [arguments] [flags]
```

| Global flag | Default | Meaning |
| --- | --- | --- |
| `--socket` | `$HGHOST_SOCKET`, otherwise `/run/honeyghost/cli.sock` | Filesystem path of the server's Unix socket |
| `--timeout` | `5s` | Total time limit for unary commands; `0` means unlimited |
| `-o, --output` | `table` | `table` / `json` |
| `--no-headers` | `false` | Do not print table headers; ignored in JSON mode |

`--socket` must be an absolute path; passing `unix:` or `unix://` forms is rejected as a usage error.

### Version information and shell completion

```sh
hghost version
hghost --version
hghost completion bash    # also supports zsh / fish / powershell
```

`completion` outputs the completion script to stdout; save or source it according to your shell's conventions.

### role

```sh
hghost role list                 # captured roles
hghost role list -a              # all roles discovered on the node
hghost role list -i              # ignored roles
hghost role show 7               # query by roleID
hghost role show nginx:1.25      # query by label
hghost role show --label 12345   # arguments are always treated as labels
hghost role stats                # role manager counts
hghost role which 1234           # role a process belongs to
```

`-a` and `-i` are mutually exclusive.

`role show` treats all-numeric arguments as `roleID` by default (must not be 0), and treats everything else as an exact label match; purely numeric labels must use `--label`. Exits `1` if the target does not exist or the label matches multiple roles. The process and context parts of role details are independent: parts that fail to query are not output (JSON is `null`), the remaining parts are output as usual, and the whole command exits `1`.

### context

```sh
hghost context list                 # exceptional contexts (default)
hghost context list -k extra        # extra contexts
hghost context list -k excep,extra  # both kinds
hghost context show 3               # process set of a context
hghost context stats
hghost context which 1234
```

`-k` can be repeated or comma-separated, with values `excep` / `extra` / `all`. When querying both kinds, a failure of one kind does not affect the other: the successful kind is output as usual, the failure reason is written to stderr, and the whole command exits `1`; if both kinds fail, no data is output.

### process

```sh
hghost process stats               # process manager counts
```

### status

```sh
hghost status
hghost status -o json
```

Summarizes the number of supervised roles, exceptional/extra context counts, the counts of the role, context, and process managers, and the runtime counts of the per-line collectors, semantic stage, engine, kernel task tracker, and CLI streams (RUNTIME STATS). The `DROPS` block deduplicates by pipeline seam: collector→semantic and semantic→engine, followed by the CLI queue; no seam is counted twice. Each section is independent: a failed section is not output in table mode and is `null` in JSON, the remaining sections are output as usual, and the whole command exits `1`.

### events

```sh
hghost events                                  # all sources and subtypes, until Ctrl-C
hghost events -t file,exec,ring_create,send    # only the listed subtypes
hghost events -t request,land                  # UMH request and exec landing
hghost events -i role=nginx:1.25 -i pid=1234   # filter by subject runtime info
hghost events -i taskKind=iowq -i tid=1234     # only io-wq worker threads
hghost events -i corrID=0x1f3a9c07e4b2         # follow one correlation token
hghost events -i originPid=1234                # filter by initiator PID
hghost events -i originRole=nginx:1.25         # filter by initiator role
hghost events -e 'type=workqueue'              # filter by event source
hghost events -e 'type=io_uring and corrKind=io_uring_ring'
hghost events -e 'taskKind=kthread and not subtype=exit'
hghost events -i pid=1234 -e 'subtype=exec'    # intersected with -i
hghost events --duration 30s                   # stop automatically when time is up
hghost events --batch 64                       # at most 64 events per message
hghost events -o json | jq 'select(.kind == "event")'
hghost events -w capture.jsonl -o json        # file only; stdout stays silent
hghost events -w capture.jsonl --tee -o json  # write both the file and stdout
```

`TYPE` is the event source and `SUBTYPE` is the semantic subtype. All sources share
one global `SUBTYPE` namespace, so `-t` filters directly by subtype string and does
not accept TYPE names. Use `-e 'type=...'` to filter by source alone.

| TYPE | Available SUBTYPEs | Meaning |
| --- | --- | --- |
| `syscall` | `process` `exec` `credential` `namespace` `file` `memory` `network` `kernel` `signal` | User syscall semantic line |
| `kthread` | `birth` `exit` `rename` | Kernel thread lifecycle |
| `io_uring` | `ring_create` `register` `submit` `async_start` `complete` | io_uring ring and request line |
| `workqueue` | `enqueue` `exec_start` `exec_end` | Workqueue work item line |
| `net` | `sock_create` `send` `control` | Kernel sockets, sends, and network control plane |
| `umh` | `request` `land` | User-mode helper request and exec landing |

The `network` subtype of `syscall` and the `net` TYPE are different things: the
former describes a user syscall, while the latter describes the kernel socket
line and network control plane.

* `-t` filters by semantic subtype; it can be repeated or comma-separated and is
  case-insensitive. See the table above; omitting it means all. `-t` does not
  accept TYPE names such as `syscall` or `net`.
* `-i` filters by runtime information with the syntax `key=value[,value...]`; it is
  repeatable. The keys are `roleID` / `role` / `contextID` / `pid` / `tid` /
  `taskKind` / `corrID` / `originPid` / `originRoleID` / `originRole` /
  `originContextID`. Multiple values for the same key are unioned, different keys
  are intersected, and `roleID` / `role` form the same subject role dimension
  and are unioned; `originRoleID` / `originRole` do the same for the initiator
  role dimension. `taskKind` is `user` / `kthread` / `iowq`; `corrID` accepts a decimal
  or `0x`-prefixed uint64. `roleID` / `contextID` / `originRoleID` /
  `originContextID` accept `0` (the literal unsettled value), while `pid` /
  `tid` / `originPid` must be greater than `0`.
* `role` / `roleID` / `contextID` always refer to the event subject, regardless of
  the table's initiator fallback columns. Use `originPid` / `originRoleID` /
  `originRole` / `originContextID` to filter by initiator. `originPid` matches
  `corr.initiator_pid`, not the subject `pid`.
* `-e, --expr` is a boolean filter expression; it is repeatable, and repeated
  expressions intersect. An atom is written `key=value[,value...]`: `=` hits any
  of the values, `!=` hits none of them, and `~=` applies only to `role` /
  `originRole` and matches by prefix. `and` / `or` / `not` are interchangeable
  with `&&` / `||` / `!`; parentheses change precedence, and `not` binds tighter
  than `and`, which binds tighter than `or`.
* The keys of `-e` are `type` / `subtype` / `pid` / `ppid` / `roleID` / `role` /
  `contextID` / `tid` / `taskKind` / `corrID` / `corrKind` / `originPid` /
  `originRoleID` / `originRole` / `originContextID`, case-sensitive. `type` is
  `syscall` / `kthread` / `io_uring` / `workqueue` / `net` / `umh`; `subtype`
  takes every value in the table above; `taskKind` is `user` / `kthread` /
  `iowq`; `corrKind` is `work_item` / `io_uring_req` / `io_uring_ring` / `ktask`
  / `socket` / `umh`. Values of `type` / `subtype` / `taskKind` / `corrKind` are
  case-insensitive, while `role` / `originRole` labels are case-sensitive.
  `pid` / `tid` / `originPid` must be greater than `0`; `ppid` / `roleID` /
  `contextID` / `originRoleID` / `originContextID` accept `0`; `corrID` accepts a
  decimal or `0x`-prefixed uint64. Under `not`, `0` and the empty label are still
  literal values.
* `-e` intersects with `-i` / `-t`; an explicit `-t` and a `subtype` atom in `-e`
  are mutually exclusive, and mixing them is a usage error. The limits are 4096
  bytes per expression, 128 nodes after merging, nesting depth 16, and 4096 values
  per atom; syntax errors and limit violations both exit `2` as usage errors.
* Values containing whitespace, commas, or operators must be single- or
  double-quoted; inside a bare value a comma is written `\,` and other backslashes
  are kept literally; a quoted value uses a backslash to escape the next character.

* `--batch` is the number of events carried by one gRPC message; default 64, range
  1..256. Larger values raise throughput and the per-message latency bound.
* `--duration` of `0` means until interrupted. Ctrl-C, SIGTERM, `--duration`
  expiry, and the server ending the stream normally all exit with `0`; RPC errors
  exit `1`.
* `-w, --write <path>` writes the event data stream to a file and silences stdout
  by default; relative paths resolve against the current working directory, and
  `-` is not special. The file is created or truncated after dialing succeeds and
  before subscribing; parent directories are not created; a new file is created
  with mode `0600`, and an existing file keeps its permissions. An empty `-w`
  value is a usage error.
* With `--tee`, EPIPE on stdout (e.g. `| head`) stops only stdout, and the file
  keeps being written; without `--tee`, stdout is not a data target.
* Table columns: `TYPE` `SUBTYPE` `UID` `EUID` `PID` `PPID` `ROLE` `CTX`
  `DETAIL`. `ROLE` / `CTX` prefer the subject's attribution; when the subject is
  unsettled but the initiator has attribution, they show `←<role>` /
  `←<context>`, where `←` means the row's executor is not that role. `ROLE`
  prefers the label; when the label is empty but `roleID` is non-zero, it shows
  `#<id>`; `CTX` shows `-` when 0.
* The table has no time column; JSON `head.ts_ns` is a monotonic clock, not wall
  time, and is only meant for differences and ordering within the same CPU.

`-o json` is JSON Lines, one object per line:

```json
{"kind":"event","head":{"role_label":"nginx:1.25","role_id":7,"context_id":3,"pid":2211,"pid_start_time":0,"ppid":2,"ppid_start_time":0,"type":"workqueue","subtype":"exec_start","ts_ns":8812345678901,"tid":2212,"task_kind":"kthread","corr":{"kind":"work_item","id":"0x1f3a9c07e4b2","match_type":"ptr","initiator_pid":1234,"initiator_start_time":1730000000987654321},"origin":{"role_id":7,"role_label":"nginx:1.25","context_id":3},"uid":0,"euid":0,"ret":0,"comm":"kworker/u8:1","mnt_ns":4026531840,"exe":""},"payload":{"kind":"exec_start","fields":{"cpu":3,"flags":2,"func_id":47401898244003,"req_cpu":3,"wq_name":"xfs-buf/nvme0n1"}}}
{"kind":"stats","dropped_events":12}
```

`head.type` is the event source; `head.subtype` and `payload.kind` use the same
subtype names; `fields` holds the corresponding payload fields. `head.task_kind`
is `user` / `kthread` / `iowq`. `head.corr` is the correlation token and
initiator snapshot, and `head.origin` is the initiator's attribution snapshot;
both are `null` when absent. `head.corr.id` is a hexadecimal string, and
`head.corr.match_type` is `object` / `ptr` / `generation` / `task` /
`soft_time` / `orphan`. All top-level `head` keys are always present, with a
default of `0`, an empty string, or `null`.
When the server reports dropped counts, table mode writes to stderr when the count
changes, and JSON mode writes a `stats` object; at the end of the stream, table
mode outputs `events: N received, M dropped` to stderr. These stderr diagnostics
are not written to the `-w` file.

## Output and exit codes

stdout carries only data; errors, hints, and dropped statistics are written to stderr. JSON uses snake_case field names; empty collections are `[]` in JSON. `which` still exits `0` when not found, and table mode prints a hint to stderr.
When `events -w` is used, the file carries only the event data stream; errors, hints, and table diagnostics still go to stderr.

| Exit code | Meaning |
| --- | --- |
| `0` | Success, including empty lists, `which` not found, and event stream interrupted or expired |
| `1` | Runtime failure: connection failure, RPC failure, target does not exist, output write failure, events file open/write/close failure |
| `2` | Usage error: unknown command/flag, malformed argument, invalid enum value |
| `130` | Interrupted by SIGINT/SIGTERM during a unary command |

## Integration and testing

```sh
make test-go              # Go unit tests
scripts/test-cli-e2e.sh   # end-to-end integration with the C++ CLIServer
```

The integration script reuses the test double setup from `test/e2e_cli_server.cc`, and requires `make agent` and `make go-cli` first.

## Known issues

When a `go.work` exists in the workspace, Go workspace mode may report an ambiguous import, causing `make go` to fail. Temporary workaround:

```sh
GOWORK=off go -C cli build ./cmd/hghost
```
