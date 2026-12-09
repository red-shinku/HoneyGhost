// Package model 定义 CLI 的输出视图模型。
//
// 本包是命令层、传输层与渲染层的共同语言，不依赖 proto、Cobra 与 IO。
// JSON tag 是脚本消费者的稳定契约：字段名与 proto 同形，但不随生成代码变化。
package model

// Role 是角色的最小视图。
type Role struct {
	ID    uint32 `json:"role_id"`
	Label string `json:"role_label"`
}

// ProcessSet 是角色或上下文的进程集合。
//
// RootPID 为 0 表示服务端未提供锚点；PIDs 为空切片表示确实没有成员。
type ProcessSet struct {
	RootPID uint32   `json:"root_pid"`
	PIDs    []uint32 `json:"pids"`
}

// RoleDetail 是 role show 的输出。
//
// 指针字段为 nil 表示该段查询失败或未提供，与空集合（非 nil）区分。
type RoleDetail struct {
	RoleID     uint32      `json:"role_id"`
	Label      *string     `json:"role_label"`
	Processes  *ProcessSet `json:"processes"`
	ContextIDs *[]uint32   `json:"context_ids"`
}

// RoleScope 选择 role list 的查询范围。
type RoleScope int

const (
	// RoleScopeSupervision 只返回被采集的角色（全部角色减去忽略名单）。
	RoleScopeSupervision RoleScope = iota
	// RoleScopeAll 返回节点上发现的全部角色。
	RoleScopeAll
	// RoleScopeIgnored 只返回系统忽略的角色。
	RoleScopeIgnored
)

// RoleStats 是角色管理器的计数快照。
//
// 每个计数为 nil 表示服务端未提供该 optional 字段。
type RoleStats struct {
	Rejected           *uint64 `json:"rejected"`
	UnknownInstance    *uint64 `json:"unknown_instance"`
	OwnerConflict      *uint64 `json:"owner_conflict"`
	AnchorsRemoved     *uint64 `json:"anchors_removed"`
	CgroupReadEmpty    *uint64 `json:"cgroup_read_empty"`
	QueueRejected      *uint64 `json:"queue_rejected"`
	BindDeferred       *uint64 `json:"bind_deferred"`
	BindResolved       *uint64 `json:"bind_resolved"`
	BindRejected       *uint64 `json:"bind_rejected"`
	BindExpired        *uint64 `json:"bind_expired"`
	BindIgnored        *uint64 `json:"bind_ignored"`
	LateAdoptRejected  *uint64 `json:"late_adopt_rejected"`
	TombstoneDepth     *uint64 `json:"tombstone_depth"`
	DeadMemberRejected *uint64 `json:"dead_member_rejected"`
	DeadAnchorRejected *uint64 `json:"dead_anchor_rejected"`
}

// ContextStats 是上下文管理器的计数快照。
type ContextStats struct {
	CtxrootParentUnsettled *uint64 `json:"ctxroot_parent_unsettled"`
	UnknownUnregister      *uint64 `json:"unknown_unregister"`
	PendingDeferred        *uint64 `json:"pending_deferred"`
	PendingResolved        *uint64 `json:"pending_resolved"`
	PendingRejected        *uint64 `json:"pending_rejected"`
	PendingExpired         *uint64 `json:"pending_expired"`
	PendingCancelled       *uint64 `json:"pending_cancelled"`
	PendingDepth           *uint64 `json:"pending_depth"`
	BindOrphaned           *uint64 `json:"bind_orphaned"`
	ExtraOrphaned          *uint64 `json:"extra_orphaned"`
	ParentMissing          *uint64 `json:"parent_missing"`
	LateRegister           *uint64 `json:"late_register"`
	LateBind               *uint64 `json:"late_bind"`
	DuplicateContext       *uint64 `json:"duplicate_context"`
	OwnershipConflict      *uint64 `json:"ownership_conflict"`
	TombstoneHits          *uint64 `json:"tombstone_hits"`
	TombstoneDepth         *uint64 `json:"tombstone_depth"`
}

// ProcessStats 是进程管理器的计数快照。
//
// 每个计数为 nil 表示服务端未提供该 optional 字段。
type ProcessStats struct {
	PidReused      *uint64 `json:"pid_reused"`
	StaleAdd       *uint64 `json:"stale_add"`
	ParentMissing  *uint64 `json:"parent_missing"`
	TombstoneDepth *uint64 `json:"tombstone_depth"`
}

// CollectorLineStats 是单条采集线的累计计数。
type CollectorLineStats struct {
	Line            string `json:"line"`
	Consumed        uint64 `json:"consumed"`
	ConsumeErrors   uint64 `json:"consume_errors"`
	ChannelDropped  uint64 `json:"channel_dropped"`
	ChannelRejected uint64 `json:"channel_rejected"`
	ReserveFailures uint64 `json:"reserve_failures"`
	SkippedProbes   uint64 `json:"skipped_probes"`
	AttachFailed    uint64 `json:"attach_failed"`
	PendingLost     uint64 `json:"pending_lost"`
	Malformed       uint64 `json:"malformed"`
	Attached        bool   `json:"attached"`
	Polling         bool   `json:"polling"`
}

// LineDropStats 是单条线在两个流水线接缝上的累计丢失数。
//
// Collector 是 Collector→Semantic 接缝，Semantic 是 Semantic→Engine 接缝；
// 两者是同一个 EventChannel 的两端，消费方不得把不同段再重复相加。
type LineDropStats struct {
	Line              string `json:"line"`
	CollectorDropped  uint64 `json:"collector_dropped"`
	CollectorRejected uint64 `json:"collector_rejected"`
	SemanticDropped   uint64 `json:"semantic_dropped"`
	SemanticRejected  uint64 `json:"semantic_rejected"`
}

// SemanticStats 是语义聚合的累计计数。
type SemanticStats struct {
	ProcessedSyscall   uint64 `json:"processed_syscall"`
	RawSyscallDropped  uint64 `json:"raw_syscall_dropped"`
	RawSyscallRejected uint64 `json:"raw_syscall_rejected"`
	OutSyscallDropped  uint64 `json:"out_syscall_dropped"`
	OutSyscallRejected uint64 `json:"out_syscall_rejected"`
	PathUnresolved     uint64 `json:"path_unresolved"`
}

// EngineStats 是运行时引擎的累计计数。
type EngineStats struct {
	UnsettledEvents    uint64 `json:"unsettled_events"`
	PeakCLIStreams     uint64 `json:"peak_cli_streams"`
	QueueRejected      uint64 `json:"queue_rejected"`
	IdleWaits          uint64 `json:"idle_waits"`
	SyscallDropped     uint64 `json:"syscall_dropped"`
	OriginUnattributed uint64 `json:"origin_unattributed"`
}

// KernelTaskClassCount 是内核线程类别的一项计数。
//
// Klass 是展示标签（来自 kthread_class_name），不是稳定枚举。
type KernelTaskClassCount struct {
	Klass string `json:"klass"`
	Count uint64 `json:"count"`
}

// KernelTaskStats 是内核线程注册表的计数快照。
type KernelTaskStats struct {
	Entries           uint64                 `json:"entries"`
	Seeded            uint64                 `json:"seeded"`
	Births            uint64                 `json:"births"`
	Exits             uint64                 `json:"exits"`
	Renames           uint64                 `json:"renames"`
	PromotedToProcess uint64                 `json:"promoted_to_process"`
	TombstoneRejected uint64                 `json:"tombstone_rejected"`
	TombstoneDepth    uint64                 `json:"tombstone_depth"`
	ByClass           []KernelTaskClassCount `json:"by_class"`
}

// CLIStreamStats 是 CLI 订阅流的累计计数。
type CLIStreamStats struct {
	Active  uint64 `json:"active"`
	Peak    uint64 `json:"peak"`
	Dropped uint64 `json:"dropped"`
}

// PipelineStats 是事件流水线各段的累计计数快照。
type PipelineStats struct {
	Collector  []CollectorLineStats `json:"collector"`
	Drops      []LineDropStats      `json:"drops"`
	Semantic   *SemanticStats       `json:"semantic,omitempty"`
	Engine     *EngineStats         `json:"engine,omitempty"`
	KernelTask *KernelTaskStats     `json:"kernel_task,omitempty"`
	CLI        *CLIStreamStats      `json:"cli,omitempty"`
}

// Status 是 status 命令的总览。
//
// 计数字段为 nil 表示对应段查询失败。
type Status struct {
	SupervisedRoleCount   *int           `json:"supervised_role_count"`
	ExceptionContextCount *int           `json:"exception_context_count"`
	ExtraContextCount     *int           `json:"extra_context_count"`
	RoleStats             *RoleStats     `json:"role_stats"`
	ContextStats          *ContextStats  `json:"context_stats"`
	ProcessStats          *ProcessStats  `json:"process_stats"`
	RuntimeStats          *PipelineStats `json:"runtime_stats"`
}

// 上下文属性名，同时用作 context list 的 KIND 列与 JSON 的 kind 值。
const (
	ContextKindException = "excep"
	ContextKindExtra     = "extra"
)

// ContextRef 是 context list 的一行。
type ContextRef struct {
	Kind string `json:"kind"`
	ID   uint32 `json:"context_id"`
}

// RuntimeSelector 是 events 的 -i 过滤条件。
//
// 维度之内取并集，维度之间取交集；空值表示该维度不加过滤。
type RuntimeSelector struct {
	RoleIDs          []uint32
	RoleLabels       []string
	ContextIDs       []uint32
	PIDs             []uint32
	TIDs             []uint32
	TaskKinds        []TaskKind
	CorrIDs          []uint64
	OriginPIDs       []uint32
	OriginRoleIDs    []uint32
	OriginRoleLabels []string
	OriginContextIDs []uint32
}

// IsZero 报告是否没有任何过滤条件。
func (s RuntimeSelector) IsZero() bool {
	return len(s.RoleIDs) == 0 && len(s.RoleLabels) == 0 &&
		len(s.ContextIDs) == 0 && len(s.PIDs) == 0 &&
		len(s.TIDs) == 0 && len(s.TaskKinds) == 0 &&
		len(s.CorrIDs) == 0 && len(s.OriginPIDs) == 0 &&
		len(s.OriginRoleIDs) == 0 && len(s.OriginRoleLabels) == 0 &&
		len(s.OriginContextIDs) == 0
}

// EventType 是事件的来源。
type EventType string

const (
	EventTypeSyscall   EventType = "syscall"
	EventTypeKthread   EventType = "kthread"
	EventTypeIOUring   EventType = "io_uring"
	EventTypeWorkqueue EventType = "workqueue"
	EventTypeNet       EventType = "net"
	EventTypeUMH       EventType = "umh"
)

// TaskKind 是事件执行主体的类别。
type TaskKind string

const (
	TaskKindUser    TaskKind = "user"
	TaskKindKthread TaskKind = "kthread"
	TaskKindIowq    TaskKind = "iowq"
)

// CorrKind 是关联令牌的种类；无关联时整个 Corr 为 nil。
type CorrKind string

const (
	CorrKindWorkItem    CorrKind = "work_item"
	CorrKindIOUringReq  CorrKind = "io_uring_req"
	CorrKindIOUringRing CorrKind = "io_uring_ring"
	CorrKindKtask       CorrKind = "ktask"
	CorrKindSocket      CorrKind = "socket"
	CorrKindUMH         CorrKind = "umh"
)

// CorrMatch 是关联令牌的匹配依据；无关联时不取值。
type CorrMatch string

const (
	CorrMatchObject     CorrMatch = "object"
	CorrMatchPtr        CorrMatch = "ptr"
	CorrMatchGeneration CorrMatch = "generation"
	CorrMatchTask       CorrMatch = "task"
	CorrMatchSoftTime   CorrMatch = "soft_time"
	CorrMatchOrphan     CorrMatch = "orphan"
)

// Corr 是事件头的关联令牌与发起者快照；无关联时整个字段为 nil。
//
// ParentID 是直接父项的令牌，不是进程 ppid；无父项时为空串。
type Corr struct {
	Kind               CorrKind  `json:"kind"`
	ID                 string    `json:"id"`
	ParentID           string    `json:"parent_id"`
	MatchType          CorrMatch `json:"match_type"`
	InitiatorPID       uint32    `json:"initiator_pid"`
	InitiatorStartTime uint64    `json:"initiator_start_time"`
}

// Origin 是事件发起者的归属快照；发起者未知或未落定时整个字段为 nil。
//
// 它描述 corr.initiator，不是主体；主体归属仍是 RoleID / RoleLabel / ContextID。
type Origin struct {
	RoleID    uint32 `json:"role_id"`
	RoleLabel string `json:"role_label"`
	ContextID uint32 `json:"context_id"`
}

// Head 是事件头。ts_ns 是事件时刻的单调时钟，只用于做差与排序。
type Head struct {
	RoleLabel     string    `json:"role_label"`
	RoleID        uint32    `json:"role_id"`
	ContextID     uint32    `json:"context_id"`
	PID           uint32    `json:"pid"`
	PIDStartTime  uint64    `json:"pid_start_time"`
	PPID          uint32    `json:"ppid"`
	PPIDStartTime uint64    `json:"ppid_start_time"`
	Type          EventType `json:"type"`
	Subtype       Subtype   `json:"subtype"`
	TsNs          uint64    `json:"ts_ns"`
	TID           uint32    `json:"tid"`
	TaskKind      TaskKind  `json:"task_kind"`
	Corr          *Corr     `json:"corr"`
	Origin        *Origin   `json:"origin"`
	UID           uint32    `json:"uid"`
	EUID          uint32    `json:"euid"`
	Ret           int64     `json:"ret"`
	Comm          string    `json:"comm"`
	MntNS         uint32    `json:"mnt_ns"`
	// Exe 是事件时刻的进程镜像绝对路径；未知时为空。
	Exe string `json:"exe"`
}

// Payload 是事件载荷。Kind 为语义子类型，Fields 的键与 proto 字段同名。
type Payload struct {
	Kind   Subtype        `json:"kind"`
	Fields map[string]any `json:"fields"`
}

// Event 是 events 输出的一条事件。
type Event struct {
	Head    Head    `json:"head"`
	Payload Payload `json:"payload"`
}

// StreamStats 是服务端上报的累计丢弃计数。
type StreamStats struct {
	DroppedEvents uint64 `json:"dropped_events"`
}

// StreamItem 是订阅流的一次接收结果；Event 与 Stats 恰有一个非 nil。
type StreamItem struct {
	Event *Event
	Stats *StreamStats
}
