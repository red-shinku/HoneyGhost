package client

import (
	"context"
	"errors"
	"fmt"
	"io"

	"google.golang.org/grpc"

	"honeyghost/cli/internal/gen/hng"
	"honeyghost/cli/internal/gen/hng/clisv"
	"honeyghost/cli/internal/model"
)

type eventStream struct {
	stream  grpc.ServerStreamingClient[clisv.ReceiveEventResponse]
	pending []model.StreamItem
	cursor  int
}

// Recv 从当前事件批中逐条返回；批取完再读下一条消息。
func (s *eventStream) Recv() (model.StreamItem, error) {
	for s.cursor >= len(s.pending) {
		response, err := s.stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return model.StreamItem{}, io.EOF
			}
			return model.StreamItem{}, statusError("ReceiveEvent", err)
		}
		items, err := convertEventResponse(response)
		if err != nil {
			return model.StreamItem{}, err
		}
		s.pending = items
		s.cursor = 0
	}
	item := s.pending[s.cursor]
	s.cursor++
	return item, nil
}

func (s *eventStream) Close() error {
	return s.stream.CloseSend()
}

// Stats 查询服务端流水线各段的累计计数。
func (s eventService) Stats(ctx context.Context) (model.PipelineStats, error) {
	response, err := s.c.events.GetPipelineStats(ctx, &clisv.GetPipelineStatsRequest{})
	if err != nil {
		return model.PipelineStats{}, statusError("GetPipelineStats", err)
	}
	return convertPipelineStats(response.GetStats()), nil
}

func convertPipelineStats(in *clisv.PipelineStats) model.PipelineStats {
	if in == nil {
		return model.PipelineStats{Collector: []model.CollectorLineStats{}}
	}
	out := model.PipelineStats{
		Collector: make([]model.CollectorLineStats, 0, len(in.GetCollector())),
	}
	for _, line := range in.GetCollector() {
		out.Collector = append(out.Collector, model.CollectorLineStats{
			Line:            line.GetLine(),
			Consumed:        line.GetConsumed(),
			ConsumeErrors:   line.GetConsumeErrors(),
			ChannelDropped:  line.GetChannelDropped(),
			ChannelRejected: line.GetChannelRejected(),
			ReserveFailures: line.GetReserveFailures(),
			SkippedProbes:   line.GetSkippedProbes(),
			AttachFailed:    line.GetAttachFailed(),
			PendingLost:     line.GetPendingLost(),
			Malformed:       line.GetMalformed(),
			Attached:        line.GetAttached(),
			Polling:         line.GetPolling(),
		})
	}
	if semantic := in.GetSemantic(); semantic != nil {
		out.Semantic = &model.SemanticStats{
			ProcessedSyscall:   semantic.GetProcessedSyscall(),
			RawSyscallDropped:  semantic.GetRawSyscallDropped(),
			RawSyscallRejected: semantic.GetRawSyscallRejected(),
			OutSyscallDropped:  semantic.GetOutSyscallDropped(),
			OutSyscallRejected: semantic.GetOutSyscallRejected(),
			PathUnresolved:     semantic.GetPathUnresolved(),
		}
	}
	if engine := in.GetEngine(); engine != nil {
		out.Engine = &model.EngineStats{
			UnsettledEvents:    engine.GetUnsettledEvents(),
			PeakCLIStreams:     engine.GetPeakCliStreams(),
			QueueRejected:      engine.GetQueueRejected(),
			IdleWaits:          engine.GetIdleWaits(),
			SyscallDropped:     engine.GetSyscallDropped(),
			OriginUnattributed: engine.GetOriginUnattributed(),
		}
	}
	if kernelTask := in.GetKernelTask(); kernelTask != nil {
		byClass := make([]model.KernelTaskClassCount, 0,
			len(kernelTask.GetByClass()))
		for _, entry := range kernelTask.GetByClass() {
			byClass = append(byClass, model.KernelTaskClassCount{
				Klass: entry.GetKlass(),
				Count: entry.GetCount(),
			})
		}
		out.KernelTask = &model.KernelTaskStats{
			Entries:           kernelTask.GetEntries(),
			Seeded:            kernelTask.GetSeeded(),
			Births:            kernelTask.GetBirths(),
			Exits:             kernelTask.GetExits(),
			Renames:           kernelTask.GetRenames(),
			PromotedToProcess: kernelTask.GetPromotedToProcess(),
			TombstoneRejected: kernelTask.GetTombstoneRejected(),
			TombstoneDepth:    kernelTask.GetTombstoneDepth(),
			ByClass:           byClass,
		}
	}
	if cli := in.GetCli(); cli != nil {
		out.CLI = &model.CLIStreamStats{
			Active:  cli.GetActive(),
			Peak:    cli.GetPeak(),
			Dropped: cli.GetDropped(),
		}
	}
	return out
}

func eventTypeFromProto(eventType clisv.EventType) model.EventType {
	switch eventType {
	case clisv.EventType_EVENT_TYPE_SYSCALL:
		return model.EventTypeSyscall
	case clisv.EventType_EVENT_TYPE_KTHREAD:
		return model.EventTypeKthread
	case clisv.EventType_EVENT_TYPE_IO_URING:
		return model.EventTypeIOUring
	case clisv.EventType_EVENT_TYPE_WORKQUEUE:
		return model.EventTypeWorkqueue
	case clisv.EventType_EVENT_TYPE_NET:
		return model.EventTypeNet
	case clisv.EventType_EVENT_TYPE_UMH:
		return model.EventTypeUMH
	default:
		return ""
	}
}

func subtypeFromProto(subtype clisv.Subtype) model.Subtype {
	switch subtype {
	case clisv.Subtype_SUBTYPE_PROCESS:
		return model.SubtypeProcess
	case clisv.Subtype_SUBTYPE_EXEC:
		return model.SubtypeExec
	case clisv.Subtype_SUBTYPE_CREDENTIAL:
		return model.SubtypeCredential
	case clisv.Subtype_SUBTYPE_NAMESPACE:
		return model.SubtypeNamespace
	case clisv.Subtype_SUBTYPE_FILE:
		return model.SubtypeFile
	case clisv.Subtype_SUBTYPE_MEMORY:
		return model.SubtypeMemory
	case clisv.Subtype_SUBTYPE_NETWORK:
		return model.SubtypeNetwork
	case clisv.Subtype_SUBTYPE_KERNEL:
		return model.SubtypeKernel
	case clisv.Subtype_SUBTYPE_SIGNAL:
		return model.SubtypeSignal
	case clisv.Subtype_SUBTYPE_BIRTH:
		return model.SubtypeBirth
	case clisv.Subtype_SUBTYPE_EXIT:
		return model.SubtypeExit
	case clisv.Subtype_SUBTYPE_RENAME:
		return model.SubtypeRename
	case clisv.Subtype_SUBTYPE_RING_CREATE:
		return model.SubtypeRingCreate
	case clisv.Subtype_SUBTYPE_REGISTER:
		return model.SubtypeRegister
	case clisv.Subtype_SUBTYPE_SUBMIT:
		return model.SubtypeSubmit
	case clisv.Subtype_SUBTYPE_ASYNC_START:
		return model.SubtypeAsyncStart
	case clisv.Subtype_SUBTYPE_COMPLETE:
		return model.SubtypeComplete
	case clisv.Subtype_SUBTYPE_ENQUEUE:
		return model.SubtypeEnqueue
	case clisv.Subtype_SUBTYPE_EXEC_START:
		return model.SubtypeExecStart
	case clisv.Subtype_SUBTYPE_EXEC_END:
		return model.SubtypeExecEnd
	case clisv.Subtype_SUBTYPE_SOCK_CREATE:
		return model.SubtypeSockCreate
	case clisv.Subtype_SUBTYPE_SEND:
		return model.SubtypeSend
	case clisv.Subtype_SUBTYPE_CONTROL:
		return model.SubtypeControl
	case clisv.Subtype_SUBTYPE_REQUEST:
		return model.SubtypeRequest
	case clisv.Subtype_SUBTYPE_LAND:
		return model.SubtypeLand
	default:
		return ""
	}
}

func taskKindFromProto(kind clisv.TaskKind) model.TaskKind {
	switch kind {
	case clisv.TaskKind_TASK_KIND_USER:
		return model.TaskKindUser
	case clisv.TaskKind_TASK_KIND_KTHREAD:
		return model.TaskKindKthread
	case clisv.TaskKind_TASK_KIND_IO_WORKER:
		return model.TaskKindIowq
	default:
		return model.TaskKindUser
	}
}

func corrKindFromProto(kind clisv.CorrKind) model.CorrKind {
	switch kind {
	case clisv.CorrKind_CORR_KIND_WORK_ITEM:
		return model.CorrKindWorkItem
	case clisv.CorrKind_CORR_KIND_IO_URING_REQ:
		return model.CorrKindIOUringReq
	case clisv.CorrKind_CORR_KIND_IO_URING_RING:
		return model.CorrKindIOUringRing
	case clisv.CorrKind_CORR_KIND_KTASK:
		return model.CorrKindKtask
	case clisv.CorrKind_CORR_KIND_SOCKET:
		return model.CorrKindSocket
	case clisv.CorrKind_CORR_KIND_UMH:
		return model.CorrKindUMH
	case clisv.CorrKind_CORR_KIND_NONE:
		return ""
	default:
		return ""
	}
}

func corrMatchFromProto(match clisv.CorrMatchType) model.CorrMatch {
	switch match {
	case clisv.CorrMatchType_CORR_MATCH_OBJECT:
		return model.CorrMatchObject
	case clisv.CorrMatchType_CORR_MATCH_PTR:
		return model.CorrMatchPtr
	case clisv.CorrMatchType_CORR_MATCH_GENERATION:
		return model.CorrMatchGeneration
	case clisv.CorrMatchType_CORR_MATCH_TASK:
		return model.CorrMatchTask
	case clisv.CorrMatchType_CORR_MATCH_SOFT_TIME:
		return model.CorrMatchSoftTime
	case clisv.CorrMatchType_CORR_MATCH_ORPHAN:
		return model.CorrMatchOrphan
	case clisv.CorrMatchType_CORR_MATCH_NONE:
		return ""
	default:
		return ""
	}
}

// convertEventResponse 把一条流消息展开成待消费的记录；stats 消息只产出一项。
func convertEventResponse(response *clisv.ReceiveEventResponse) ([]model.StreamItem, error) {
	if stats := response.GetStats(); stats != nil {
		return []model.StreamItem{{Stats: &model.StreamStats{
			DroppedEvents: stats.GetDroppedEvents(),
		}}}, nil
	}
	batch := response.GetBatch()
	if batch == nil {
		return nil, fmt.Errorf("ReceiveEvent: unknown response payload")
	}
	items := make([]model.StreamItem, 0, len(batch.GetRecords()))
	for _, record := range batch.GetRecords() {
		event, err := convertEventRecord(record)
		if err != nil {
			return nil, err
		}
		items = append(items, model.StreamItem{Event: &event})
	}
	return items, nil
}

func convertEventRecord(record *clisv.Eventrecord) (model.Event, error) {
	var payload model.Payload
	var err error
	switch data := record.GetEvent().(type) {
	case *clisv.Eventrecord_SyscallEv:
		payload, err = convertSyscallPayload(data.SyscallEv)
	case *clisv.Eventrecord_IoUringEv:
		payload, err = convertIoUringPayload(data.IoUringEv)
	case *clisv.Eventrecord_KthreadEv:
		payload, err = convertKthreadPayload(data.KthreadEv)
	case *clisv.Eventrecord_WorkqueueEv:
		payload, err = convertWorkqueuePayload(data.WorkqueueEv)
	case *clisv.Eventrecord_NetEv:
		payload, err = convertNetPayload(data.NetEv)
	case *clisv.Eventrecord_UmhEv:
		payload, err = convertUmhPayload(data.UmhEv)
	default:
		return model.Event{}, fmt.Errorf("ReceiveEvent: unknown event payload")
	}
	if err != nil {
		return model.Event{}, err
	}
	return model.Event{
		Head:    convertEventHead(record.GetHead()),
		Payload: payload,
	}, nil
}

// convertIoUringPayload 把 io_uring 载荷转成 model.Payload；Kind 取 subtype 名。
func convertIoUringPayload(in *clisv.IoUringEventData) (model.Payload, error) {
	switch data := in.GetIouData().(type) {
	case *clisv.IoUringEventData_RingCreateData:
		value := data.RingCreateData
		return payload(model.SubtypeRingCreate, map[string]any{
			"ring_fd":        value.GetRingFd(),
			"sq_entries":     value.GetSqEntries(),
			"cq_entries":     value.GetCqEntries(),
			"flags":          value.GetFlags(),
			"sq_thread_idle": value.GetSqThreadIdle(),
			"sq_thread_pid":  value.GetSqThreadPid(),
			"submitter_pid":  value.GetSubmitterPid(),
		}), nil

	case *clisv.IoUringEventData_RegisterData:
		value := data.RegisterData
		return payload(model.SubtypeRegister, map[string]any{
			"opcode":      value.GetOpcode(),
			"nr_files":    value.GetNrFiles(),
			"nr_bufs":     value.GetNrBufs(),
			"watch_flags": value.GetWatchFlags(),
			"ret":         value.GetRet(),
		}), nil

	case *clisv.IoUringEventData_SubmitData:
		value := data.SubmitData
		return payload(model.SubtypeSubmit, map[string]any{
			"user_data":     value.GetUserData(),
			"req_flags":     value.GetReqFlags(),
			"req_token":     value.GetReqToken(),
			"opcode":        value.GetOpcode(),
			"ring_flags":    value.GetRingFlags(),
			"submitter_pid": value.GetSubmitterPid(),
			"sq_thread":     value.GetSqThread(),
		}), nil

	case *clisv.IoUringEventData_AsyncStartData:
		value := data.AsyncStartData
		return payload(model.SubtypeAsyncStart, map[string]any{
			"req_token":   value.GetReqToken(),
			"issue_ts_ns": value.GetIssueTsNs(),
			"user_data":   value.GetUserData(),
			"opcode":      value.GetOpcode(),
			"work_flags":  value.GetWorkFlags(),
			"worker_tid":  value.GetWorkerTid(),
			"rw":          value.GetRw(),
		}), nil

	case *clisv.IoUringEventData_CompleteData:
		value := data.CompleteData
		return payload(model.SubtypeComplete, map[string]any{
			"req_token":  value.GetReqToken(),
			"latency_ns": value.GetLatencyNs(),
			"result":     value.GetResult(),
			"cflags":     value.GetCflags(),
			"opcode":     value.GetOpcode(),
		}), nil

	default:
		return model.Payload{}, fmt.Errorf("ReceiveEvent: unknown io_uring payload")
	}
}

// convertKthreadPayload 把内核线程载荷转成 model.Payload；Kind 取 subtype 名。
// 载荷字段是内核事实的裸值，task_kind 类字段按 0..2 的原始取值下发。
func convertKthreadPayload(in *clisv.KthreadEventData) (model.Payload, error) {
	switch data := in.GetKData().(type) {
	case *clisv.KthreadEventData_BirthData:
		value := data.BirthData
		return payload(model.SubtypeBirth, map[string]any{
			"task_flags":        value.GetTaskFlags(),
			"creator_tid":       value.GetCreatorTid(),
			"creator_task_kind": value.GetCreatorTaskKind(),
			"real_parent_pid":   value.GetRealParentPid(),
			"creator_source":    value.GetCreatorSource(),
			"umh_hint":          value.GetUmhHint(),
			"creator_comm":      value.GetCreatorComm(),
		}), nil

	case *clisv.KthreadEventData_ExitData:
		value := data.ExitData
		return payload(model.SubtypeExit, map[string]any{
			"exit_code":   value.GetExitCode(),
			"exit_signal": value.GetExitSignal(),
			"lifetime_ns": value.GetLifetimeNs(),
			"task_flags":  value.GetTaskFlags(),
		}), nil

	case *clisv.KthreadEventData_RenameData:
		value := data.RenameData
		return payload(model.SubtypeRename, map[string]any{
			"old_comm":          value.GetOldComm(),
			"renamer_tid":       value.GetRenamerTid(),
			"renamer_task_kind": value.GetRenamerTaskKind(),
		}), nil

	default:
		return model.Payload{}, fmt.Errorf("ReceiveEvent: unknown kthread payload")
	}
}

// convertWorkqueuePayload 把 workqueue 载荷转成 model.Payload；Kind 取 subtype 名。
func convertWorkqueuePayload(in *clisv.WorkqueueEventData) (model.Payload, error) {
	switch data := in.GetWqData().(type) {
	case *clisv.WorkqueueEventData_EnqueueData:
		value := data.EnqueueData
		return payload(model.SubtypeEnqueue, map[string]any{
			"wq_name": value.GetWqName(),
			"func_id": value.GetFuncId(),
			"func":    value.GetFunc(),
			"req_cpu": value.GetReqCpu(),
			"cpu":     value.GetCpu(),
			"flags":   value.GetFlags(),
		}), nil

	case *clisv.WorkqueueEventData_ExecStartData:
		value := data.ExecStartData
		return payload(model.SubtypeExecStart, map[string]any{
			"wq_name": value.GetWqName(),
			"func_id": value.GetFuncId(),
			"func":    value.GetFunc(),
			"req_cpu": value.GetReqCpu(),
			"cpu":     value.GetCpu(),
			"flags":   value.GetFlags(),
		}), nil

	case *clisv.WorkqueueEventData_ExecEndData:
		value := data.ExecEndData
		return payload(model.SubtypeExecEnd, map[string]any{
			"func_id":     value.GetFuncId(),
			"func":        value.GetFunc(),
			"duration_ns": value.GetDurationNs(),
			"flags":       value.GetFlags(),
		}), nil

	default:
		return model.Payload{}, fmt.Errorf("ReceiveEvent: unknown workqueue payload")
	}
}

// convertNetPayload 把网络载荷转成 model.Payload；Kind 取 subtype 名。
func convertNetPayload(in *clisv.NetEventData) (model.Payload, error) {
	switch data := in.GetNetData().(type) {
	case *clisv.NetEventData_SocketCreateData:
		value := data.SocketCreateData
		return payload(model.SubtypeSockCreate, map[string]any{
			"creator_start_time": value.GetCreatorStartTime(),
			"sk_uid":             value.GetSkUid(),
			"fd":                 value.GetFd(),
			"family":             value.GetFamily(),
			"type":               value.GetType(),
			"protocol":           value.GetProtocol(),
			"flags":              value.GetFlags(),
		}), nil

	case *clisv.NetEventData_KernelSendData:
		value := data.KernelSendData
		saddr := value.GetSaddr()
		if saddr == nil {
			saddr = []uint32{}
		}
		daddr := value.GetDaddr()
		if daddr == nil {
			daddr = []uint32{}
		}
		return payload(model.SubtypeSend, map[string]any{
			"saddr":      saddr,
			"daddr":      daddr,
			"count":      value.GetCount(),
			"sport":      value.GetSport(),
			"dport":      value.GetDport(),
			"protocol":   value.GetProtocol(),
			"state":      value.GetState(),
			"sk_uid":     value.GetSkUid(),
			"family":     value.GetFamily(),
			"addr_known": value.GetAddrKnown(),
		}), nil

	case *clisv.NetEventData_CtrlChangeData:
		value := data.CtrlChangeData
		return payload(model.SubtypeControl, map[string]any{
			"payload_hash":  value.GetPayloadHash(),
			"source":        value.GetSource(),
			"socket_family": value.GetSocketFamily(),
			"socket_type":   value.GetSocketType(),
			"protocol":      value.GetProtocol(),
			"nlmsg_type":    value.GetNlmsgType(),
			"nlmsg_flags":   value.GetNlmsgFlags(),
			"nlmsg_len":     value.GetNlmsgLen(),
			"nlmsg_seq":     value.GetNlmsgSeq(),
			"nlmsg_pid":     value.GetNlmsgPid(),
			"nlmsg_count":   value.GetNlmsgCount(),
			"nfgen_family":  value.GetNfgenFamily(),
			"nfgen_version": value.GetNfgenVersion(),
			"nfnl_subsys":   value.GetNfnlSubsys(),
			"fd":            value.GetFd(),
			"level":         value.GetLevel(),
			"optname":       value.GetOptname(),
			"optlen":        value.GetOptlen(),
			"payload_len":   value.GetPayloadLen(),
			"flags":         value.GetFlags(),
			"sk_uid":        value.GetSkUid(),
			"sk_state":      value.GetSkState(),
			"sport":         value.GetSport(),
			"dport":         value.GetDport(),
		}), nil

	default:
		return model.Payload{}, fmt.Errorf("ReceiveEvent: unknown net payload")
	}
}

// convertUmhPayload 把用户态辅助程序载荷转成 model.Payload；Kind 取 subtype 名。
func convertUmhPayload(in *clisv.UmhEventData) (model.Payload, error) {
	switch data := in.GetUmhData().(type) {
	case *clisv.UmhEventData_RequestData:
		value := data.RequestData
		return payload(model.SubtypeRequest, map[string]any{
			"wait_mode": value.GetWaitMode(),
			"flags":     value.GetFlags(),
			"path_hash": value.GetPathHash(),
			"argv0":     value.GetArgv0(),
			"argv1":     value.GetArgv1(),
		}), nil

	case *clisv.UmhEventData_ExecData:
		value := data.ExecData
		return payload(model.SubtypeLand, map[string]any{
			"exec_pid":   value.GetExecPid(),
			"old_pid":    value.GetOldPid(),
			"path_hash":  value.GetPathHash(),
			"latency_ns": value.GetLatencyNs(),
		}), nil

	default:
		return model.Payload{}, fmt.Errorf("ReceiveEvent: unknown umh payload")
	}
}

func convertEventHead(in *clisv.Eventhead) model.Head {
	if in == nil {
		return model.Head{}
	}
	var corr *model.Corr
	if in.GetCorrId() != 0 ||
		in.GetCorrMatchType() != clisv.CorrMatchType_CORR_MATCH_NONE {
		id := ""
		if in.GetCorrId() != 0 {
			id = fmt.Sprintf("0x%x", in.GetCorrId())
		}
		corr = &model.Corr{
			Kind:               corrKindFromProto(in.GetCorrKind()),
			ID:                 id,
			MatchType:          corrMatchFromProto(in.GetCorrMatchType()),
			InitiatorPID:       in.GetCorrInitiatorPid(),
			InitiatorStartTime: in.GetCorrInitiatorStartTime(),
		}
	}
	var origin *model.Origin
	if in.GetOriginRoleId() != 0 || in.GetOriginRoleLabel() != "" ||
		in.GetOriginContextId() != 0 {
		origin = &model.Origin{
			RoleID:    in.GetOriginRoleId(),
			RoleLabel: in.GetOriginRoleLabel(),
			ContextID: in.GetOriginContextId(),
		}
	}
	return model.Head{
		RoleLabel:     in.GetRoleLabel(),
		RoleID:        in.GetRoleID(),
		ContextID:     in.GetContextID(),
		PID:           in.GetPid(),
		PIDStartTime:  in.GetPidStartTime(),
		PPID:          in.GetPpid(),
		PPIDStartTime: in.GetPpidStartTime(),
		Type:          eventTypeFromProto(in.GetType()),
		Subtype:       subtypeFromProto(in.GetSubtype()),
		TsNs:          in.GetTsNs(),
		TID:           in.GetTid(),
		TaskKind:      taskKindFromProto(in.GetTaskKind()),
		Corr:          corr,
		Origin:        origin,
		UID:           in.GetUid(),
		EUID:          in.GetEuid(),
		Ret:           in.GetRet(),
		Comm:          in.GetComm(),
		MntNS:         in.GetMntNs(),
		Exe:           in.GetExe(),
	}
}

func convertSyscallPayload(in *clisv.SyscallEventData) (model.Payload, error) {
	switch data := in.GetSData().(type) {
	case *clisv.SyscallEventData_ProcessData:
		value := data.ProcessData
		return payload(model.SubtypeProcess, map[string]any{
			"exit_code":     value.GetExitCode(),
			"derived_flags": value.GetDerivedFlags(),
			"exit_signal":   value.GetExitSignal(),
			"old_comm":      value.GetOldComm(),
			"new_comm":      value.GetNewComm(),
			"cgroup_path":   value.GetCgroupPath(),
			"target_pid":    value.GetTargetPid(),
			"syscall_name":  value.GetSyscallName(),
		}), nil

	case *clisv.SyscallEventData_ExecData:
		value := data.ExecData
		return payload(model.SubtypeExec, map[string]any{
			"semantic_filename": value.GetSemanticFilename(),
			"argv0":             value.GetArgv0(),
			"argv1":             value.GetArgv1(),
			"argv2":             value.GetArgv2(),
			"argv3":             value.GetArgv3(),
			"ld_preload":        value.GetLdPreload(),
			"ld_library_path":   value.GetLdLibraryPath(),
			"flags":             value.GetFlags(),
			"invoked":           value.GetInvoked(),
			"image":             value.GetImage(),
			"image_flags":       value.GetImageFlags(),
			"syscall_name":      value.GetSyscallName(),
		}), nil

	case *clisv.SyscallEventData_CredentialData:
		return convertCredentialPayload(data.CredentialData), nil

	case *clisv.SyscallEventData_NamespaceData:
		value := data.NamespaceData
		return payload(model.SubtypeNamespace, map[string]any{
			"flags":        value.GetFlags(),
			"ns_mask":      value.GetNsMask(),
			"fd":           value.GetFd(),
			"source":       value.GetSource(),
			"target":       value.GetTarget(),
			"source_flags": value.GetSourceFlags(),
			"target_flags": value.GetTargetFlags(),
			"fstype":       value.GetFstype(),
			"mount_flags":  value.GetMountFlags(),
			"syscall_name": value.GetSyscallName(),
		}), nil

	case *clisv.SyscallEventData_FileData:
		value := data.FileData
		handle := value.GetHandle()
		if handle == nil {
			handle = []byte{}
		}
		return payload(model.SubtypeFile, map[string]any{
			"flags":        value.GetFlags(),
			"mode":         value.GetMode(),
			"path1":        value.GetPath1(),
			"path2":        value.GetPath2(),
			"path1_flags":  value.GetPath1Flags(),
			"path2_flags":  value.GetPath2Flags(),
			"dirfd":        value.GetDirfd(),
			"dirfd2":       value.GetDirfd2(),
			"at_flags":     value.GetAtFlags(),
			"resolve":      value.GetResolve(),
			"length":       value.GetLength(),
			"dev":          value.GetDev(),
			"handle":       handle,
			"fd":           value.GetFd(),
			"syscall_name": value.GetSyscallName(),
		}), nil

	case *clisv.SyscallEventData_MemoryData:
		value := data.MemoryData
		return payload(model.SubtypeMemory, map[string]any{
			"prot":         value.GetProt(),
			"flags":        value.GetFlags(),
			"addr":         value.GetAddr(),
			"length":       value.GetLength(),
			"offset":       value.GetOffset(),
			"fd":           value.GetFd(),
			"anonymous":    value.GetAnonymous(),
			"wx":           value.GetWx(),
			"path":         value.GetPath(),
			"path_flags":   value.GetPathFlags(),
			"syscall_name": value.GetSyscallName(),
		}), nil

	case *clisv.SyscallEventData_NetData:
		value := data.NetData
		dstIP := value.GetDstIp()
		if dstIP == nil {
			dstIP = []uint32{}
		}
		srcIP := value.GetSrcIp()
		if srcIP == nil {
			srcIP = []uint32{}
		}
		return payload(model.SubtypeNetwork, map[string]any{
			"family":       value.GetFamily(),
			"type":         value.GetType(),
			"protocol":     value.GetProtocol(),
			"dst_ip":       dstIP,
			"src_ip":       srcIP,
			"dst_port":     value.GetDstPort(),
			"src_port":     value.GetSrcPort(),
			"sockfd":       value.GetSockfd(),
			"count":        value.GetCount(),
			"backlog":      value.GetBacklog(),
			"flags":        value.GetFlags(),
			"unix_path":    value.GetUnixPath(),
			"syscall_name": value.GetSyscallName(),
		}), nil

	case *clisv.SyscallEventData_SignalData:
		value := data.SignalData
		return payload(model.SubtypeSignal, map[string]any{
			"sig":          value.GetSig(),
			"target_pid":   value.GetTargetPid(),
			"target_tid":   value.GetTargetTid(),
			"si_code":      value.GetSiCode(),
			"syscall_name": value.GetSyscallName(),
		}), nil

	case *clisv.SyscallEventData_KernelData:
		value := data.KernelData
		bpfAttr := value.GetBpfAttr()
		if bpfAttr == nil {
			bpfAttr = []uint32{}
		}
		return payload(model.SubtypeKernel, map[string]any{
			"command":        value.GetCommand(),
			"target_pid":     value.GetTargetPid(),
			"arg":            value.GetArg(),
			"bpf_attr":       bpfAttr,
			"bpf_type":       value.GetBpfType(),
			"module_name":    value.GetModuleName(),
			"module_len":     value.GetModuleLen(),
			"kexec_entry":    value.GetKexecEntry(),
			"kexec_segments": value.GetKexecSegments(),
			"reboot_cmd":     value.GetRebootCmd(),
			"hostname":       value.GetHostname(),
			"syscall_name":   value.GetSyscallName(),
		}), nil

	default:
		return model.Payload{}, fmt.Errorf("ReceiveEvent: unknown syscall payload")
	}
}

func convertCredentialPayload(in *hng.CredentialSemanticData) model.Payload {
	requested := in.GetRequested()
	if requested == nil {
		requested = []uint32{}
	}
	fields := map[string]any{
		"syscall_name": in.GetSyscallName(),
		"kind":         in.GetKind(),
		"requested":    requested,
		"prctl_option": in.GetPrctlOption(),
		"arg2":         in.GetArg2(),
		"securebits":   in.GetSecurebits(),
	}
	// capset 只在 kind=CAPS 时由内核侧填充；其余 kind 不呈现该字段
	if capset := in.GetCapset(); capset != nil {
		fields["capset"] = map[string]any{
			"effective":   capset.GetEffective(),
			"permitted":   capset.GetPermitted(),
			"inheritable": capset.GetInheritable(),
		}
	}
	return payload(model.SubtypeCredential, fields)
}

func payload(kind model.Subtype, fields map[string]any) model.Payload {
	return model.Payload{Kind: kind, Fields: fields}
}
