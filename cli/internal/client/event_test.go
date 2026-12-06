package client

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"honeyghost/cli/internal/api"
	"honeyghost/cli/internal/gen/hng"
	"honeyghost/cli/internal/gen/hng/clisv"
	"honeyghost/cli/internal/model"
)

func testHead() *clisv.Eventhead {
	head := &clisv.Eventhead{
		RoleLabel:     "nginx:1.25",
		RoleID:        7,
		ContextID:     3,
		Pid:           1234,
		PidStartTime:  100,
		Ppid:          1,
		PpidStartTime: 2,
		Type:          clisv.EventType_EVENT_TYPE_SYSCALL,
		Subtype:       clisv.Subtype_SUBTYPE_EXEC,
		Uid:           1000,
		Euid:          0,
		Ret:           3,
		Comm:          "bash",
		MntNs:         4026532222,
		Exe:           "/tmp/test",
		TsNs:          8812345678901,
		Tid:           2200,
		TaskKind:      clisv.TaskKind_TASK_KIND_KTHREAD,
		CorrId:        0x2a,
		CorrKind:      clisv.CorrKind_CORR_KIND_WORK_ITEM,
		CorrMatchType: clisv.CorrMatchType_CORR_MATCH_PTR,
	}
	head.CorrInitiatorPid = 4321
	head.CorrInitiatorStartTime = 987654321
	head.OriginRoleId = 11
	head.OriginRoleLabel = "redis:7"
	head.OriginContextId = 5
	return head
}

func syscallRecord(data *clisv.SyscallEventData) *clisv.Eventrecord {
	return &clisv.Eventrecord{
		Head:  testHead(),
		Event: &clisv.Eventrecord_SyscallEv{SyscallEv: data},
	}
}

func kthreadRecord(data *clisv.KthreadEventData) *clisv.Eventrecord {
	head := testHead()
	head.Type = clisv.EventType_EVENT_TYPE_KTHREAD
	head.Subtype = clisv.Subtype_SUBTYPE_BIRTH
	return &clisv.Eventrecord{
		Head:  head,
		Event: &clisv.Eventrecord_KthreadEv{KthreadEv: data},
	}
}

func workqueueRecord(data *clisv.WorkqueueEventData) *clisv.Eventrecord {
	head := testHead()
	head.Type = clisv.EventType_EVENT_TYPE_WORKQUEUE
	head.Subtype = clisv.Subtype_SUBTYPE_ENQUEUE
	return &clisv.Eventrecord{
		Head:  head,
		Event: &clisv.Eventrecord_WorkqueueEv{WorkqueueEv: data},
	}
}

func netRecord(data *clisv.NetEventData) *clisv.Eventrecord {
	head := testHead()
	head.Type = clisv.EventType_EVENT_TYPE_NET
	head.Subtype = clisv.Subtype_SUBTYPE_SEND
	head.CorrKind = clisv.CorrKind_CORR_KIND_SOCKET
	head.CorrMatchType = clisv.CorrMatchType_CORR_MATCH_OBJECT
	return &clisv.Eventrecord{
		Head:  head,
		Event: &clisv.Eventrecord_NetEv{NetEv: data},
	}
}

func umhRecord(data *clisv.UmhEventData) *clisv.Eventrecord {
	head := testHead()
	head.Type = clisv.EventType_EVENT_TYPE_UMH
	head.Subtype = clisv.Subtype_SUBTYPE_REQUEST
	head.CorrKind = clisv.CorrKind_CORR_KIND_UMH
	head.CorrMatchType = clisv.CorrMatchType_CORR_MATCH_GENERATION
	return &clisv.Eventrecord{
		Head:  head,
		Event: &clisv.Eventrecord_UmhEv{UmhEv: data},
	}
}

func ioUringRecord(data *clisv.IoUringEventData) *clisv.Eventrecord {
	head := testHead()
	head.Type = clisv.EventType_EVENT_TYPE_IO_URING
	head.Subtype = clisv.Subtype_SUBTYPE_SUBMIT
	head.TaskKind = clisv.TaskKind_TASK_KIND_IO_WORKER
	head.Tid = 3312
	return &clisv.Eventrecord{
		Head:  head,
		Event: &clisv.Eventrecord_IoUringEv{IoUringEv: data},
	}
}

func TestConvertEventHead(t *testing.T) {
	got := convertEventHead(testHead())
	want := model.Head{
		RoleLabel:     "nginx:1.25",
		RoleID:        7,
		ContextID:     3,
		PID:           1234,
		PIDStartTime:  100,
		PPID:          1,
		PPIDStartTime: 2,
		Type:          model.EventTypeSyscall,
		Subtype:       model.SubtypeExec,
		UID:           1000,
		EUID:          0,
		Ret:           3,
		Comm:          "bash",
		MntNS:         4026532222,
		Exe:           "/tmp/test",
		TsNs:          8812345678901,
		TID:           2200,
		TaskKind:      model.TaskKindKthread,
		Corr: &model.Corr{
			Kind:               model.CorrKindWorkItem,
			ID:                 "0x2a",
			MatchType:          model.CorrMatchPtr,
			InitiatorPID:       4321,
			InitiatorStartTime: 987654321,
		},
		Origin: &model.Origin{
			RoleID:    11,
			RoleLabel: "redis:7",
			ContextID: 5,
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("convertEventHead = %+v, want %+v", got, want)
	}
	if got := convertEventHead(nil); !reflect.DeepEqual(got, model.Head{}) {
		t.Errorf("convertEventHead(nil) = %+v, want zero", got)
	}
}

func TestConvertEventTypes(t *testing.T) {
	tests := map[clisv.EventType]model.EventType{
		clisv.EventType_EVENT_TYPE_SYSCALL:   model.EventTypeSyscall,
		clisv.EventType_EVENT_TYPE_KTHREAD:   model.EventTypeKthread,
		clisv.EventType_EVENT_TYPE_IO_URING:  model.EventTypeIOUring,
		clisv.EventType_EVENT_TYPE_WORKQUEUE: model.EventTypeWorkqueue,
		clisv.EventType_EVENT_TYPE_NET:       model.EventTypeNet,
		clisv.EventType_EVENT_TYPE_UMH:       model.EventTypeUMH,
		clisv.EventType(1):                   "",
		clisv.EventType(99):                  "",
	}
	for in, want := range tests {
		if got := eventTypeFromProto(in); got != want {
			t.Errorf("eventTypeFromProto(%v) = %q, want %q", in, got, want)
		}
	}
}

func TestConvertEventSubtypes(t *testing.T) {
	tests := map[clisv.Subtype]model.Subtype{
		clisv.Subtype_SUBTYPE_PROCESS:     model.SubtypeProcess,
		clisv.Subtype_SUBTYPE_EXEC:        model.SubtypeExec,
		clisv.Subtype_SUBTYPE_CREDENTIAL:  model.SubtypeCredential,
		clisv.Subtype_SUBTYPE_NAMESPACE:   model.SubtypeNamespace,
		clisv.Subtype_SUBTYPE_FILE:        model.SubtypeFile,
		clisv.Subtype_SUBTYPE_MEMORY:      model.SubtypeMemory,
		clisv.Subtype_SUBTYPE_NETWORK:     model.SubtypeNetwork,
		clisv.Subtype_SUBTYPE_KERNEL:      model.SubtypeKernel,
		clisv.Subtype_SUBTYPE_SIGNAL:      model.SubtypeSignal,
		clisv.Subtype_SUBTYPE_BIRTH:       model.SubtypeBirth,
		clisv.Subtype_SUBTYPE_RING_CREATE: model.SubtypeRingCreate,
		clisv.Subtype_SUBTYPE_REGISTER:    model.SubtypeRegister,
		clisv.Subtype_SUBTYPE_SUBMIT:      model.SubtypeSubmit,
		clisv.Subtype_SUBTYPE_ASYNC_START: model.SubtypeAsyncStart,
		clisv.Subtype_SUBTYPE_COMPLETE:    model.SubtypeComplete,
		clisv.Subtype_SUBTYPE_ENQUEUE:     model.SubtypeEnqueue,
		clisv.Subtype_SUBTYPE_SOCK_CREATE: model.SubtypeSockCreate,
		clisv.Subtype_SUBTYPE_REQUEST:     model.SubtypeRequest,
		clisv.Subtype_SUBTYPE_UNSPECIFIED: "",
		clisv.Subtype(99):                 "",
	}
	for in, want := range tests {
		if got := subtypeFromProto(in); got != want {
			t.Errorf("subtypeFromProto(%v) = %q, want %q", in, got, want)
		}
	}
}

func TestConvertTaskKinds(t *testing.T) {
	tests := map[clisv.TaskKind]model.TaskKind{
		clisv.TaskKind_TASK_KIND_USER:      model.TaskKindUser,
		clisv.TaskKind_TASK_KIND_KTHREAD:   model.TaskKindKthread,
		clisv.TaskKind_TASK_KIND_IO_WORKER: model.TaskKindIowq,
		clisv.TaskKind(99):                 model.TaskKindUser,
	}
	for in, want := range tests {
		if got := taskKindFromProto(in); got != want {
			t.Errorf("taskKindFromProto(%v) = %q, want %q", in, got, want)
		}
	}
}

func TestConvertCorrKinds(t *testing.T) {
	tests := map[clisv.CorrKind]model.CorrKind{
		clisv.CorrKind_CORR_KIND_NONE:          "",
		clisv.CorrKind_CORR_KIND_WORK_ITEM:     model.CorrKindWorkItem,
		clisv.CorrKind_CORR_KIND_IO_URING_REQ:  model.CorrKindIOUringReq,
		clisv.CorrKind_CORR_KIND_IO_URING_RING: model.CorrKindIOUringRing,
		clisv.CorrKind_CORR_KIND_KTASK:         model.CorrKindKtask,
		clisv.CorrKind_CORR_KIND_SOCKET:        model.CorrKindSocket,
		clisv.CorrKind_CORR_KIND_UMH:           model.CorrKindUMH,
		clisv.CorrKind(99):                     "",
	}
	for in, want := range tests {
		if got := corrKindFromProto(in); got != want {
			t.Errorf("corrKindFromProto(%v) = %q, want %q", in, got, want)
		}
	}
}

func TestConvertCorrMatches(t *testing.T) {
	tests := map[clisv.CorrMatchType]model.CorrMatch{
		clisv.CorrMatchType_CORR_MATCH_NONE:       "",
		clisv.CorrMatchType_CORR_MATCH_OBJECT:     model.CorrMatchObject,
		clisv.CorrMatchType_CORR_MATCH_PTR:        model.CorrMatchPtr,
		clisv.CorrMatchType_CORR_MATCH_GENERATION: model.CorrMatchGeneration,
		clisv.CorrMatchType_CORR_MATCH_TASK:       model.CorrMatchTask,
		clisv.CorrMatchType_CORR_MATCH_SOFT_TIME:  model.CorrMatchSoftTime,
		clisv.CorrMatchType_CORR_MATCH_ORPHAN:     model.CorrMatchOrphan,
		clisv.CorrMatchType(99):                   "",
	}
	for in, want := range tests {
		if got := corrMatchFromProto(in); got != want {
			t.Errorf("corrMatchFromProto(%v) = %q, want %q", in, got, want)
		}
	}
}

func TestConvertEventHeadCorr(t *testing.T) {
	got := convertEventHead(testHead())
	if got.Corr == nil {
		t.Fatal("Corr = nil, want a correlation block")
	}
	if got.Corr.ID != "0x2a" {
		t.Errorf("Corr.ID = %q, want 0x2a", got.Corr.ID)
	}
	if got.Corr.Kind != model.CorrKindWorkItem {
		t.Errorf("Corr.Kind = %q, want work_item", got.Corr.Kind)
	}
	if got.Corr.MatchType != model.CorrMatchPtr {
		t.Errorf("Corr.MatchType = %q, want ptr", got.Corr.MatchType)
	}
	if got.Corr.InitiatorPID != 4321 ||
		got.Corr.InitiatorStartTime != 987654321 {
		t.Errorf("Corr initiator = %d/%d, want 4321/987654321",
			got.Corr.InitiatorPID, got.Corr.InitiatorStartTime)
	}

	noCorr := testHead()
	noCorr.CorrId = 0
	noCorr.CorrKind = clisv.CorrKind_CORR_KIND_NONE
	noCorr.CorrMatchType = clisv.CorrMatchType_CORR_MATCH_NONE
	if got := convertEventHead(noCorr); got.Corr != nil {
		t.Errorf("Corr = %+v, want nil", got.Corr)
	}

	orphan := testHead()
	orphan.CorrId = 0
	orphan.CorrKind = clisv.CorrKind_CORR_KIND_NONE
	orphan.CorrMatchType = clisv.CorrMatchType_CORR_MATCH_ORPHAN
	if got := convertEventHead(orphan); got.Corr == nil {
		t.Error("Corr = nil, want an orphan correlation block")
	} else if got.Corr.ID != "" {
		t.Errorf("Corr.ID = %q, want empty when the token is absent", got.Corr.ID)
	}
}

func TestConvertEventHeadOrigin(t *testing.T) {
	got := convertEventHead(testHead())
	if got.Origin == nil {
		t.Fatal("Origin = nil, want an origin snapshot")
	}
	if got.Origin.RoleID != 11 || got.Origin.RoleLabel != "redis:7" ||
		got.Origin.ContextID != 5 {
		t.Errorf("Origin = %+v, want 11/redis:7/5", *got.Origin)
	}

	none := testHead()
	none.OriginRoleId = 0
	none.OriginRoleLabel = ""
	none.OriginContextId = 0
	if got := convertEventHead(none); got.Origin != nil {
		t.Errorf("Origin = %+v, want nil", *got.Origin)
	}
}

func TestConvertIoUringPayloads(t *testing.T) {
	tests := []struct {
		name   string
		data   *clisv.IoUringEventData
		kind   model.Subtype
		fields map[string]any
	}{
		{
			name: "ring_create",
			data: &clisv.IoUringEventData{IouData: &clisv.IoUringEventData_RingCreateData{
				RingCreateData: &hng.IoUringRingCreateData{
					RingFd: 8, SqEntries: 64, CqEntries: 128,
					Flags: 2, SqThreadIdle: 1000, SqThreadPid: 3311,
					SubmitterPid: 1234,
				},
			}},
			kind: model.SubtypeRingCreate,
			fields: map[string]any{
				"ring_fd": int32(8), "sq_entries": uint32(64),
				"cq_entries": uint32(128), "flags": uint32(2),
				"sq_thread_idle": uint32(1000),
				"sq_thread_pid":  uint32(3311), "submitter_pid": uint32(1234),
			},
		},
		{
			name: "register",
			data: &clisv.IoUringEventData{IouData: &clisv.IoUringEventData_RegisterData{
				RegisterData: &hng.IoUringRegisterData{
					Opcode: 9, NrFiles: 2, NrBufs: 3, WatchFlags: 2, Ret: -22,
				},
			}},
			kind: model.SubtypeRegister,
			fields: map[string]any{
				"opcode": uint32(9), "nr_files": uint32(2),
				"nr_bufs": uint32(3), "watch_flags": uint32(2),
				"ret": int64(-22),
			},
		},
		{
			name: "submit",
			data: &clisv.IoUringEventData{IouData: &clisv.IoUringEventData_SubmitData{
				SubmitData: &hng.IoUringSubmitData{
					UserData: 0xdeadbeef, ReqFlags: 0x10, ReqToken: 0x5678,
					Opcode: 22, RingFlags: 2, SubmitterPid: 1234, SqThread: 1,
				},
			}},
			kind: model.SubtypeSubmit,
			fields: map[string]any{
				"user_data": uint64(0xdeadbeef), "req_flags": uint64(0x10),
				"req_token": uint64(0x5678), "opcode": uint32(22),
				"ring_flags": uint32(2), "submitter_pid": uint32(1234),
				"sq_thread": uint32(1),
			},
		},
		{
			name: "async_start",
			data: &clisv.IoUringEventData{IouData: &clisv.IoUringEventData_AsyncStartData{
				AsyncStartData: &hng.IoUringAsyncStartData{
					ReqToken: 0x5678, IssueTsNs: 999, UserData: 0x55,
					Opcode: 1, WorkFlags: 4, WorkerTid: 3312, Rw: 1,
				},
			}},
			kind: model.SubtypeAsyncStart,
			fields: map[string]any{
				"req_token": uint64(0x5678), "issue_ts_ns": uint64(999),
				"user_data": uint64(0x55), "opcode": uint32(1),
				"work_flags": uint32(4), "worker_tid": uint32(3312),
				"rw": uint32(1),
			},
		},
		{
			name: "complete",
			data: &clisv.IoUringEventData{IouData: &clisv.IoUringEventData_CompleteData{
				CompleteData: &hng.IoUringCompleteData{
					ReqToken: 0x5678, LatencyNs: 4321, Result: -5,
					Cflags: 2, Opcode: 23,
				},
			}},
			kind: model.SubtypeComplete,
			fields: map[string]any{
				"req_token": uint64(0x5678), "latency_ns": uint64(4321),
				"result": int32(-5), "cflags": uint32(2),
				"opcode": uint32(23),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event, err := convertEventRecord(ioUringRecord(tt.data))
			if err != nil {
				t.Fatalf("convertEventRecord: %v", err)
			}
			if event.Head.Type != model.EventTypeIOUring {
				t.Errorf("Head.Type = %q, want io_uring", event.Head.Type)
			}
			if event.Payload.Kind != tt.kind {
				t.Errorf("Payload.Kind = %q, want %q", event.Payload.Kind, tt.kind)
			}
			if !reflect.DeepEqual(event.Payload.Fields, tt.fields) {
				t.Errorf("Payload.Fields = %+v, want %+v",
					event.Payload.Fields, tt.fields)
			}
		})
	}
}

func TestConvertNetPayloads(t *testing.T) {
	tests := []struct {
		name   string
		data   *clisv.NetEventData
		kind   model.Subtype
		fields map[string]any
	}{
		{
			name: "socket_create",
			data: &clisv.NetEventData{NetData: &clisv.NetEventData_SocketCreateData{
				SocketCreateData: &hng.NetSocketCreateData{
					CreatorStartTime: 12345, SkUid: 0, Fd: -1,
					Family: 2, Type: 1, Protocol: 6, Flags: 3,
				},
			}},
			kind: model.SubtypeSockCreate,
			fields: map[string]any{
				"creator_start_time": uint64(12345), "sk_uid": uint32(0),
				"fd": int32(-1), "family": uint32(2), "type": uint32(1),
				"protocol": uint32(6), "flags": uint32(3),
			},
		},
		{
			name: "kernel_send",
			data: &clisv.NetEventData{NetData: &clisv.NetEventData_KernelSendData{
				KernelSendData: &hng.NetKernelSendData{
					Saddr: []uint32{0x0100007f}, Daddr: []uint32{0x04030201},
					Count: 4096, Sport: 2049, Dport: 1234, Protocol: 6,
					State: 1, SkUid: 0, Family: 2, AddrKnown: 1,
				},
			}},
			kind: model.SubtypeSend,
			fields: map[string]any{
				"saddr": []uint32{0x0100007f}, "daddr": []uint32{0x04030201},
				"count": uint64(4096), "sport": uint32(2049),
				"dport": uint32(1234), "protocol": uint32(6),
				"state": uint32(1), "sk_uid": uint32(0),
				"family": uint32(2), "addr_known": uint32(1),
			},
		},
		{
			name: "ctrl_change",
			data: &clisv.NetEventData{NetData: &clisv.NetEventData_CtrlChangeData{
				CtrlChangeData: &hng.NetCtrlChangeData{
					PayloadHash: 0xdeadbeef, Source: 1, SocketFamily: 16,
					SocketType: 3, Protocol: 12, NlmsgType: 0x0a06,
					NlmsgFlags: 1, NlmsgLen: 64, NlmsgSeq: 7, NlmsgPid: 0,
					NlmsgCount: 3, NfgenFamily: 2, NfgenVersion: 0,
					NfnlSubsys: 10, Fd: 5, Level: 0, Optname: 0, Optlen: 0,
					PayloadLen: 128, Flags: 1, SkUid: 0, SkState: 1,
					Sport: 0, Dport: 0,
				},
			}},
			kind: model.SubtypeControl,
			fields: map[string]any{
				"payload_hash": uint64(0xdeadbeef), "source": uint32(1),
				"socket_family": uint32(16), "socket_type": uint32(3),
				"protocol": uint32(12), "nlmsg_type": uint32(0x0a06),
				"nlmsg_flags": uint32(1), "nlmsg_len": uint32(64),
				"nlmsg_seq": uint32(7), "nlmsg_pid": uint32(0),
				"nlmsg_count": uint32(3), "nfgen_family": uint32(2),
				"nfgen_version": uint32(0), "nfnl_subsys": uint32(10),
				"fd": uint32(5), "level": uint32(0), "optname": uint32(0),
				"optlen": uint32(0), "payload_len": uint32(128),
				"flags": uint32(1), "sk_uid": uint32(0),
				"sk_state": uint32(1), "sport": uint32(0),
				"dport": uint32(0),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event, err := convertEventRecord(netRecord(tt.data))
			if err != nil {
				t.Fatalf("convertEventRecord: %v", err)
			}
			if event.Head.Type != model.EventTypeNet {
				t.Errorf("Head.Type = %q, want net", event.Head.Type)
			}
			if event.Payload.Kind != tt.kind {
				t.Errorf("Payload.Kind = %q, want %q", event.Payload.Kind, tt.kind)
			}
			if !reflect.DeepEqual(event.Payload.Fields, tt.fields) {
				t.Errorf("Payload.Fields = %+v, want %+v",
					event.Payload.Fields, tt.fields)
			}
		})
	}
}

func TestConvertUmhPayloads(t *testing.T) {
	tests := []struct {
		name   string
		data   *clisv.UmhEventData
		subyet clisv.Subtype
		kind   model.Subtype
		fields map[string]any
	}{
		{
			name: "request",
			data: &clisv.UmhEventData{UmhData: &clisv.UmhEventData_RequestData{
				RequestData: &hng.UmhRequestData{
					WaitMode: 2, Flags: 10, PathHash: 0xa1b2c3d4e5f6,
					Argv0: "modprobe", Argv1: "nf_conntrack",
				},
			}},
			subyet: clisv.Subtype_SUBTYPE_REQUEST,
			kind:   model.SubtypeRequest,
			fields: map[string]any{
				"wait_mode": uint32(2), "flags": uint32(10),
				"path_hash": uint64(0xa1b2c3d4e5f6), "argv0": "modprobe",
				"argv1": "nf_conntrack",
			},
		},
		{
			name: "exec",
			data: &clisv.UmhEventData{UmhData: &clisv.UmhEventData_ExecData{
				ExecData: &hng.UmhExecData{
					ExecPid: 4411, OldPid: 4400, PathHash: 0xa1b2c3d4e5f6,
					LatencyNs: 3456789,
				},
			}},
			subyet: clisv.Subtype_SUBTYPE_LAND,
			kind:   model.SubtypeLand,
			fields: map[string]any{
				"exec_pid": uint32(4411), "old_pid": uint32(4400),
				"path_hash":  uint64(0xa1b2c3d4e5f6),
				"latency_ns": uint64(3456789),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			record := umhRecord(tt.data)
			record.Head.Subtype = tt.subyet
			event, err := convertEventRecord(record)
			if err != nil {
				t.Fatalf("convertEventRecord: %v", err)
			}
			if event.Head.Type != model.EventTypeUMH {
				t.Errorf("Head.Type = %q, want umh", event.Head.Type)
			}
			if event.Payload.Kind != tt.kind {
				t.Errorf("Payload.Kind = %q, want %q", event.Payload.Kind, tt.kind)
			}
			if !reflect.DeepEqual(event.Payload.Fields, tt.fields) {
				t.Errorf("Payload.Fields = %+v, want %+v",
					event.Payload.Fields, tt.fields)
			}
		})
	}
}

func TestConvertSyscallPayloads(t *testing.T) {
	tests := []struct {
		name   string
		data   *clisv.SyscallEventData
		kind   model.Subtype
		fields map[string]any
	}{
		{
			name: "process",
			data: &clisv.SyscallEventData{SData: &clisv.SyscallEventData_ProcessData{
				ProcessData: &hng.ProcessSemanticData{ExitCode: -9, SyscallName: "exit_group"},
			}},
			kind: model.SubtypeProcess,
			fields: map[string]any{
				"exit_code": int32(-9), "derived_flags": uint32(0),
				"exit_signal": int32(0), "old_comm": "", "new_comm": "",
				"cgroup_path": "", "target_pid": uint32(0),
				"syscall_name": "exit_group",
			},
		},
		{
			name: "exec",
			data: &clisv.SyscallEventData{SData: &clisv.SyscallEventData_ExecData{
				ExecData: &hng.ExecSemanticData{
					SemanticFilename: "/usr/sbin/nginx",
					Argv0:            "nginx",
					Argv1:            "-g",
					Argv2:            "--flag",
					Argv3:            "value",
					LdPreload:        "/tmp/inject.so",
					LdLibraryPath:    "/opt/lib",
					Flags:            1,
					Invoked:          "./nginx",
					Image:            "/usr/sbin/nginx",
					ImageFlags:       0,
					SyscallName:      "execve",
				},
			}},
			kind: model.SubtypeExec,
			fields: map[string]any{
				"semantic_filename": "/usr/sbin/nginx",
				"argv0":             "nginx",
				"argv1":             "-g",
				"argv2":             "--flag",
				"argv3":             "value",
				"ld_preload":        "/tmp/inject.so",
				"ld_library_path":   "/opt/lib",
				"flags":             uint32(1),
				"invoked":           "./nginx",
				"image":             "/usr/sbin/nginx",
				"image_flags":       uint32(0),
				"syscall_name":      "execve",
			},
		},
		{
			name: "credential setuid",
			data: &clisv.SyscallEventData{SData: &clisv.SyscallEventData_CredentialData{
				CredentialData: &hng.CredentialSemanticData{
					Kind:        1,
					Requested:   []uint32{1000},
					SyscallName: "setuid",
				},
			}},
			kind: model.SubtypeCredential,
			fields: map[string]any{
				"kind": uint32(1), "requested": []uint32{1000},
				"prctl_option": uint32(0), "arg2": uint64(0),
				"securebits": uint32(0), "syscall_name": "setuid",
			},
		},
		{
			name: "credential capset",
			data: &clisv.SyscallEventData{SData: &clisv.SyscallEventData_CredentialData{
				CredentialData: &hng.CredentialSemanticData{
					Kind: 3,
					Capset: &hng.CredentialSemanticDataCapabilitySet{
						Effective: 1, Permitted: 2, Inheritable: 3,
					},
					SyscallName: "capset",
				},
			}},
			kind: model.SubtypeCredential,
			fields: map[string]any{
				"kind": uint32(3), "requested": []uint32{},
				"capset": map[string]any{
					"effective": uint64(1), "permitted": uint64(2), "inheritable": uint64(3),
				},
				"prctl_option": uint32(0), "arg2": uint64(0),
				"securebits": uint32(0), "syscall_name": "capset",
			},
		},
		{
			name: "namespace unshare",
			data: &clisv.SyscallEventData{SData: &clisv.SyscallEventData_NamespaceData{
				NamespaceData: &hng.NamespaceSemanticData{
					Flags: 0x10020000, NsMask: 0x10020000, Fd: -1, SyscallName: "unshare",
				},
			}},
			kind: model.SubtypeNamespace,
			fields: map[string]any{
				"flags": uint64(0x10020000), "ns_mask": uint32(0x10020000),
				"fd": int32(-1), "source": "", "target": "",
				"source_flags": uint32(0), "target_flags": uint32(0),
				"fstype": "", "mount_flags": uint64(0),
				"syscall_name": "unshare",
			},
		},
		{
			name: "namespace setns",
			data: &clisv.SyscallEventData{SData: &clisv.SyscallEventData_NamespaceData{
				NamespaceData: &hng.NamespaceSemanticData{
					NsMask: 0x40000000, Fd: 5, SyscallName: "setns",
				},
			}},
			kind: model.SubtypeNamespace,
			fields: map[string]any{
				"flags": uint64(0), "ns_mask": uint32(0x40000000),
				"fd": int32(5), "source": "", "target": "",
				"source_flags": uint32(0), "target_flags": uint32(0),
				"fstype": "", "mount_flags": uint64(0),
				"syscall_name": "setns",
			},
		},
		{
			name: "credential prctl",
			data: &clisv.SyscallEventData{SData: &clisv.SyscallEventData_CredentialData{
				CredentialData: &hng.CredentialSemanticData{
					Kind: 4, PrctlOption: 28, Arg2: 63, Securebits: 63,
					SyscallName: "prctl",
				},
			}},
			kind: model.SubtypeCredential,
			fields: map[string]any{
				"kind": uint32(4), "requested": []uint32{},
				"prctl_option": uint32(28), "arg2": uint64(63),
				"securebits": uint32(63), "syscall_name": "prctl",
			},
		},
		{
			name: "namespace mount",
			data: &clisv.SyscallEventData{SData: &clisv.SyscallEventData_NamespaceData{
				NamespaceData: &hng.NamespaceSemanticData{
					Fd: -1, Source: "/dev/sda1", Target: "/mnt",
					SourceFlags: 1, TargetFlags: 2, Fstype: "ext4",
					MountFlags: 1, SyscallName: "mount",
				},
			}},
			kind: model.SubtypeNamespace,
			fields: map[string]any{
				"flags": uint64(0), "ns_mask": uint32(0), "fd": int32(-1),
				"source": "/dev/sda1", "target": "/mnt",
				"source_flags": uint32(1), "target_flags": uint32(2),
				"fstype": "ext4", "mount_flags": uint64(1),
				"syscall_name": "mount",
			},
		},
		{
			name: "file_syscall",
			data: &clisv.SyscallEventData{SData: &clisv.SyscallEventData_FileData{
				FileData: &hng.FileSyscallSemanticData{
					Flags: 3, Mode: 420, Path1: "../x", Path2: "rel/y",
					Path1Flags: 2, Path2Flags: 0, Dirfd: -100, Dirfd2: 7,
					Fd: -1, SyscallName: "openat",
				},
			}},
			kind: model.SubtypeFile,
			fields: map[string]any{
				"flags": uint32(3), "mode": uint32(420), "path1": "../x",
				"path2": "rel/y", "path1_flags": uint32(2), "path2_flags": uint32(0),
				"dirfd": int32(-100), "dirfd2": int32(7),
				"at_flags": uint32(0), "resolve": uint64(0), "length": int64(0),
				"dev": uint32(0), "handle": []byte{}, "fd": int32(-1),
				"syscall_name": "openat",
			},
		},
		{
			name: "file_syscall_handle",
			data: &clisv.SyscallEventData{SData: &clisv.SyscallEventData_FileData{
				FileData: &hng.FileSyscallSemanticData{
					AtFlags: 0x100, Resolve: 3, Length: 4096, Dev: 0x1234,
					Handle: []byte{1, 2, 3}, Fd: 3,
					SyscallName: "name_to_handle_at",
				},
			}},
			kind: model.SubtypeFile,
			fields: map[string]any{
				"flags": uint32(0), "mode": uint32(0), "path1": "",
				"path2": "", "path1_flags": uint32(0), "path2_flags": uint32(0),
				"dirfd": int32(0), "dirfd2": int32(0), "at_flags": uint32(0x100),
				"resolve": uint64(3), "length": int64(4096), "dev": uint32(0x1234),
				"handle": []byte{1, 2, 3}, "fd": int32(3),
				"syscall_name": "name_to_handle_at",
			},
		},
		{
			name: "memory",
			data: &clisv.SyscallEventData{SData: &clisv.SyscallEventData_MemoryData{
				MemoryData: &hng.MemorySemanticData{
					Prot: 4, Flags: 5, Addr: 0x7f0000000000, Length: 4096,
					Offset: 4096, Fd: 3, Anonymous: false, Wx: true,
					Path: "/usr/lib/libc.so.6", PathFlags: 1, SyscallName: "mmap",
				},
			}},
			kind: model.SubtypeMemory,
			fields: map[string]any{
				"prot": uint64(4), "flags": uint64(5),
				"addr": uint64(0x7f0000000000), "length": uint64(4096),
				"offset": uint64(4096), "fd": int32(3), "anonymous": false,
				"wx": true, "path": "/usr/lib/libc.so.6", "path_flags": uint32(1),
				"syscall_name": "mmap",
			},
		},
		{
			name: "network_syscall",
			data: &clisv.SyscallEventData{SData: &clisv.SyscallEventData_NetData{
				NetData: &hng.NetworkSyscallSemanticData{
					Family: 2, Type: 1, Protocol: 6,
					DstIp: []uint32{0x0a01a8c0, 0, 0, 0}, DstPort: 443, SrcPort: 50000,
					Sockfd: 3, Count: 512, UnixPath: "/run/x.sock",
					SyscallName: "connect",
				},
			}},
			kind: model.SubtypeNetwork,
			fields: map[string]any{
				"family": uint32(2), "type": uint32(1), "protocol": uint32(6),
				"dst_ip":   []uint32{0x0a01a8c0, 0, 0, 0},
				"src_ip":   []uint32{},
				"dst_port": uint32(443), "src_port": uint32(50000),
				"sockfd": int32(3), "count": uint64(512), "backlog": int32(0),
				"flags":     uint32(0),
				"unix_path": "/run/x.sock", "syscall_name": "connect",
			},
		},
		{
			name: "network_syscall_no_dst",
			data: &clisv.SyscallEventData{SData: &clisv.SyscallEventData_NetData{
				NetData: &hng.NetworkSyscallSemanticData{
					Family: 2, Type: 1, Protocol: 6, Sockfd: -1,
					SyscallName: "socket",
				},
			}},
			kind: model.SubtypeNetwork,
			fields: map[string]any{
				"family": uint32(2), "type": uint32(1), "protocol": uint32(6),
				"dst_ip": []uint32{}, "src_ip": []uint32{},
				"dst_port": uint32(0), "src_port": uint32(0),
				"sockfd": int32(-1), "count": uint64(0), "backlog": int32(0),
				"flags":     uint32(0),
				"unix_path": "", "syscall_name": "socket",
			},
		},
		{
			name: "process_rename",
			data: &clisv.SyscallEventData{SData: &clisv.SyscallEventData_ProcessData{
				ProcessData: &hng.ProcessSemanticData{
					DerivedFlags: 3, ExitSignal: 9, OldComm: "bash",
					NewComm: "nginx", CgroupPath: "/system.slice/nginx.service",
					SyscallName: "task_rename",
				},
			}},
			kind: model.SubtypeProcess,
			fields: map[string]any{
				"exit_code": int32(0), "derived_flags": uint32(3),
				"exit_signal": int32(9), "old_comm": "bash", "new_comm": "nginx",
				"cgroup_path":  "/system.slice/nginx.service",
				"target_pid":   uint32(0),
				"syscall_name": "task_rename",
			},
		},
		{
			name: "kernel_module_load",
			data: &clisv.SyscallEventData{SData: &clisv.SyscallEventData_KernelData{
				KernelData: &hng.KernelSemanticData{
					ModuleName: "nfs", ModuleLen: 4096,
					KexecEntry: 0x1000, KexecSegments: 3, RebootCmd: 0x01234567,
					Hostname: "evil", SyscallName: "module_load",
				},
			}},
			kind: model.SubtypeKernel,
			fields: map[string]any{
				"command": uint32(0), "target_pid": uint32(0), "arg": uint64(0),
				"bpf_attr": []uint32{}, "bpf_type": uint32(0),
				"module_name": "nfs", "module_len": uint32(4096),
				"kexec_entry": uint64(0x1000), "kexec_segments": uint32(3),
				"reboot_cmd": uint32(0x01234567), "hostname": "evil",
				"syscall_name": "module_load",
			},
		},
		{
			name: "network_recvfrom",
			data: &clisv.SyscallEventData{SData: &clisv.SyscallEventData_NetData{
				NetData: &hng.NetworkSyscallSemanticData{
					Family: 2, Count: 512, Sockfd: 3,
					SrcIp:   []uint32{0x0a01a8c0, 0, 0, 0},
					SrcPort: 443, Backlog: 0, SyscallName: "recvfrom",
				},
			}},
			kind: model.SubtypeNetwork,
			fields: map[string]any{
				"family": uint32(2), "type": uint32(0), "protocol": uint32(0),
				"dst_ip": []uint32{}, "src_ip": []uint32{0x0a01a8c0, 0, 0, 0},
				"dst_port": uint32(0), "src_port": uint32(443),
				"sockfd": int32(3), "count": uint64(512), "backlog": int32(0),
				"flags":     uint32(0),
				"unix_path": "", "syscall_name": "recvfrom",
			},
		},
		{
			name: "network_listen",
			data: &clisv.SyscallEventData{SData: &clisv.SyscallEventData_NetData{
				NetData: &hng.NetworkSyscallSemanticData{
					Family: 2, Type: 1, Protocol: 6, Sockfd: 5,
					Backlog: 128, SyscallName: "listen",
				},
			}},
			kind: model.SubtypeNetwork,
			fields: map[string]any{
				"family": uint32(2), "type": uint32(1), "protocol": uint32(6),
				"dst_ip": []uint32{}, "src_ip": []uint32{},
				"dst_port": uint32(0), "src_port": uint32(0),
				"sockfd": int32(5), "count": uint64(0), "backlog": int32(128),
				"flags":     uint32(0),
				"unix_path": "", "syscall_name": "listen",
			},
		},
		{
			name: "signal",
			data: &clisv.SyscallEventData{SData: &clisv.SyscallEventData_SignalData{
				SignalData: &hng.SignalSemanticData{
					Sig: 9, TargetPid: 1234, TargetTid: 2, SiCode: -6,
					SyscallName: "tgkill",
				},
			}},
			kind: model.SubtypeSignal,
			fields: map[string]any{
				"sig": uint32(9), "target_pid": uint32(1234),
				"target_tid": uint32(2), "si_code": int32(-6),
				"syscall_name": "tgkill",
			},
		},
		{
			name: "kernel",
			data: &clisv.SyscallEventData{SData: &clisv.SyscallEventData_KernelData{
				KernelData: &hng.KernelSemanticData{
					Command: 7, TargetPid: 4242, Arg: 8,
					BpfAttr: []uint32{6, 4, 4, 0}, BpfType: 6,
					SyscallName: "bpf",
				},
			}},
			kind: model.SubtypeKernel,
			fields: map[string]any{
				"command": uint32(7), "target_pid": uint32(4242), "arg": uint64(8),
				"bpf_attr": []uint32{6, 4, 4, 0}, "bpf_type": uint32(6),
				"module_name": "", "module_len": uint32(0),
				"kexec_entry": uint64(0), "kexec_segments": uint32(0),
				"reboot_cmd": uint32(0), "hostname": "",
				"syscall_name": "bpf",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event, err := convertEventRecord(syscallRecord(tt.data))
			if err != nil {
				t.Fatalf("convertEventRecord: %v", err)
			}
			if event.Payload.Kind != tt.kind {
				t.Errorf("Kind = %q, want %q", event.Payload.Kind, tt.kind)
			}
			if !reflect.DeepEqual(event.Payload.Fields, tt.fields) {
				t.Errorf("Fields = %#v, want %#v", event.Payload.Fields, tt.fields)
			}
		})
	}
}

func TestConvertKthreadPayloads(t *testing.T) {
	tests := []struct {
		name   string
		data   *clisv.KthreadEventData
		kind   model.Subtype
		fields map[string]any
	}{
		{
			name: "birth",
			data: &clisv.KthreadEventData{KData: &clisv.KthreadEventData_BirthData{
				BirthData: &hng.KthreadBirthData{
					TaskFlags:       0x400,
					CreatorTid:      4242,
					CreatorTaskKind: 0,
					RealParentPid:   1,
					CreatorSource:   1,
					UmhHint:         1,
					CreatorComm:     "systemd",
				},
			}},
			kind: model.SubtypeBirth,
			fields: map[string]any{
				"task_flags":        uint64(0x400),
				"creator_tid":       uint32(4242),
				"creator_task_kind": uint32(0),
				"real_parent_pid":   uint32(1),
				"creator_source":    uint32(1),
				"umh_hint":          uint32(1),
				"creator_comm":      "systemd",
			},
		},
		{
			name: "exit",
			data: &clisv.KthreadEventData{KData: &clisv.KthreadEventData_ExitData{
				ExitData: &hng.KthreadExitData{
					ExitCode:   -11,
					ExitSignal: 9,
					LifetimeNs: 123456789,
					TaskFlags:  0x400,
				},
			}},
			kind: model.SubtypeExit,
			fields: map[string]any{
				"exit_code":   int32(-11),
				"exit_signal": uint32(9),
				"lifetime_ns": uint64(123456789),
				"task_flags":  uint64(0x400),
			},
		},
		{
			name: "rename",
			data: &clisv.KthreadEventData{KData: &clisv.KthreadEventData_RenameData{
				RenameData: &hng.KthreadRenameData{
					OldComm:         "kworker/0:0",
					RenamerTid:      2211,
					RenamerTaskKind: 1,
				},
			}},
			kind: model.SubtypeRename,
			fields: map[string]any{
				"old_comm":          "kworker/0:0",
				"renamer_tid":       uint32(2211),
				"renamer_task_kind": uint32(1),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event, err := convertEventRecord(kthreadRecord(tt.data))
			if err != nil {
				t.Fatalf("convertEventRecord: %v", err)
			}
			if event.Head.Type != model.EventTypeKthread {
				t.Errorf("Head.Type = %q, want %q", event.Head.Type, model.EventTypeKthread)
			}
			if event.Payload.Kind != tt.kind {
				t.Errorf("Kind = %q, want %q", event.Payload.Kind, tt.kind)
			}
			if !reflect.DeepEqual(event.Payload.Fields, tt.fields) {
				t.Errorf("Fields = %#v, want %#v", event.Payload.Fields, tt.fields)
			}
		})
	}
}

func TestConvertStreamStats(t *testing.T) {
	response := &clisv.ReceiveEventResponse{
		Payload: &clisv.ReceiveEventResponse_Stats{Stats: &clisv.Streamstats{DroppedEvents: 12}},
	}
	items, err := convertEventResponse(response)
	if err != nil {
		t.Fatalf("convertEventResponse: %v", err)
	}
	if len(items) != 1 || items[0].Stats == nil || items[0].Stats.DroppedEvents != 12 {
		t.Fatalf("Stats = %+v, want 12 dropped", items)
	}
	if items[0].Event != nil {
		t.Errorf("Event = %+v, want nil", items[0].Event)
	}
}

func TestConvertPipelineStats(t *testing.T) {
	in := &clisv.PipelineStats{Collector: []*clisv.CollectorLineStats{{
		Line:            "file",
		Consumed:        10,
		ConsumeErrors:   1,
		ChannelDropped:  2,
		ChannelRejected: 3,
		ReserveFailures: 4,
		SkippedProbes:   5,
		AttachFailed:    6,
		PendingLost:     7,
		Malformed:       8,
		Attached:        true,
		Polling:         true,
	}}, Semantic: &clisv.SemanticStats{
		ProcessedSyscall: 9, PathUnresolved: 10,
	}}
	want := model.PipelineStats{Collector: []model.CollectorLineStats{{
		Line:            "file",
		Consumed:        10,
		ConsumeErrors:   1,
		ChannelDropped:  2,
		ChannelRejected: 3,
		ReserveFailures: 4,
		SkippedProbes:   5,
		AttachFailed:    6,
		PendingLost:     7,
		Malformed:       8,
		Attached:        true,
		Polling:         true,
	}}, Semantic: &model.SemanticStats{
		ProcessedSyscall: 9, PathUnresolved: 10,
	}}
	if got := convertPipelineStats(in); !reflect.DeepEqual(got, want) {
		t.Errorf("convertPipelineStats = %#v, want %#v", got, want)
	}
}

func TestConvertBatch(t *testing.T) {
	response := &clisv.ReceiveEventResponse{
		Payload: &clisv.ReceiveEventResponse_Batch{Batch: &clisv.ReceiveEventBatch{
			Records: []*clisv.Eventrecord{
				syscallRecord(&clisv.SyscallEventData{SData: &clisv.SyscallEventData_ProcessData{
					ProcessData: &hng.ProcessSemanticData{SyscallName: "fork"},
				}}),
				syscallRecord(&clisv.SyscallEventData{SData: &clisv.SyscallEventData_ExecData{
					ExecData: &hng.ExecSemanticData{SyscallName: "execve"},
				}}),
			},
		}},
	}
	items, err := convertEventResponse(response)
	if err != nil {
		t.Fatalf("convertEventResponse: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("len(items) = %d, want 2", len(items))
	}
	if items[0].Event == nil || items[0].Event.Payload.Kind != model.SubtypeProcess {
		t.Errorf("items[0] = %+v, want process payload", items[0])
	}
	if items[1].Event == nil || items[1].Event.Payload.Kind != model.SubtypeExec {
		t.Errorf("items[1] = %+v, want exec payload", items[1])
	}
}

func TestConvertWorkqueuePayloads(t *testing.T) {
	tests := []struct {
		name     string
		data     *clisv.WorkqueueEventData
		subtype  model.Subtype
		wantFunc uint64
	}{
		{
			name: "enqueue",
			data: &clisv.WorkqueueEventData{WqData: &clisv.WorkqueueEventData_EnqueueData{
				EnqueueData: &hng.WorkqueueEnqueueData{
					WqName: "kblockd", FuncId: 0x1234, ReqCpu: 1, Cpu: 2, Flags: 3,
				},
			}},
			subtype:  model.SubtypeEnqueue,
			wantFunc: 0x1234,
		},
		{
			name: "exec_start",
			data: &clisv.WorkqueueEventData{WqData: &clisv.WorkqueueEventData_ExecStartData{
				ExecStartData: &hng.WorkqueueExecStartData{
					WqName: "xfs-buf", FuncId: 0x2345, ReqCpu: 3, Cpu: 4, Flags: 5,
				},
			}},
			subtype:  model.SubtypeExecStart,
			wantFunc: 0x2345,
		},
		{
			name: "exec_end",
			data: &clisv.WorkqueueEventData{WqData: &clisv.WorkqueueEventData_ExecEndData{
				ExecEndData: &hng.WorkqueueExecEndData{
					FuncId: 0x3456, DurationNs: 77, Flags: 6,
				},
			}},
			subtype:  model.SubtypeExecEnd,
			wantFunc: 0x3456,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event, err := convertEventRecord(workqueueRecord(tt.data))
			if err != nil {
				t.Fatalf("convertEventRecord: %v", err)
			}
			if event.Head.Type != model.EventTypeWorkqueue {
				t.Errorf("Head.Type = %q, want %q", event.Head.Type, model.EventTypeWorkqueue)
			}
			if event.Payload.Kind != tt.subtype {
				t.Errorf("Payload.Kind = %q, want %q", event.Payload.Kind, tt.subtype)
			}
			if got := event.Payload.Fields["func_id"]; got != tt.wantFunc {
				t.Errorf("func_id = %v, want %#x", got, tt.wantFunc)
			}
		})
	}
}

func TestConvertUnknownPayload(t *testing.T) {
	if _, err := convertEventResponse(&clisv.ReceiveEventResponse{}); err == nil {
		t.Error("expected an error for a missing payload")
	}
	if _, err := convertEventRecord(&clisv.Eventrecord{}); err == nil {
		t.Error("expected an error for a missing record payload")
	}
	if _, err := convertSyscallPayload(&clisv.SyscallEventData{}); err == nil {
		t.Error("expected an error for a missing syscall payload")
	}
	if _, err := convertKthreadPayload(&clisv.KthreadEventData{}); err == nil {
		t.Error("expected an error for a missing kthread payload")
	}
	if _, err := convertWorkqueuePayload(&clisv.WorkqueueEventData{}); err == nil {
		t.Error("expected an error for a missing workqueue payload")
	}
}

// fakeRuntimeClient 记录订阅请求，不建立真实流。
type fakeRuntimeClient struct {
	request *clisv.ReceiveEventRequest
}

func (f *fakeRuntimeClient) ReceiveEvent(_ context.Context, in *clisv.ReceiveEventRequest,
	_ ...grpc.CallOption) (grpc.ServerStreamingClient[clisv.ReceiveEventResponse], error) {
	f.request = in
	return nil, nil
}

func (f *fakeRuntimeClient) GetPipelineStats(context.Context,
	*clisv.GetPipelineStatsRequest,
	...grpc.CallOption) (*clisv.GetPipelineStatsResponse, error) {
	return &clisv.GetPipelineStatsResponse{}, nil
}

func TestSubscribeSendsExpr(t *testing.T) {
	fake := &fakeRuntimeClient{}
	service := eventService{c: &Client{events: fake}}
	expr := &model.FilterExpr{Logic: model.FilterLogicNot, Kids: []model.FilterExpr{
		{Atom: &model.FilterAtom{
			Field: model.FilterFieldSubtype, Compare: model.FilterCompareEq,
			Subtypes: []model.Subtype{model.SubtypeExec},
		}},
	}}
	if _, err := service.Subscribe(context.Background(), model.RuntimeSelector{}, nil,
		api.SubscribeOptions{BatchSize: 7, Expr: expr}); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	want, err := toProtoFilter(expr)
	if err != nil {
		t.Fatalf("toProtoFilter: %v", err)
	}
	if !proto.Equal(fake.request.GetExpr(), want) {
		t.Errorf("Expr = %v, want %v", fake.request.GetExpr(), want)
	}
	if fake.request.GetBatchSize() != 7 {
		t.Errorf("BatchSize = %d, want 7", fake.request.GetBatchSize())
	}
}

func TestSubscribeSendsRuntimeSelector(t *testing.T) {
	fake := &fakeRuntimeClient{}
	service := eventService{c: &Client{events: fake}}
	selector := model.RuntimeSelector{
		TIDs:             []uint32{123},
		TaskKinds:        []model.TaskKind{model.TaskKindKthread},
		CorrIDs:          []uint64{0x1f3a},
		OriginPIDs:       []uint32{555},
		OriginRoleIDs:    []uint32{0, 7},
		OriginRoleLabels: []string{"nginx"},
		OriginContextIDs: []uint32{9},
	}
	if _, err := service.Subscribe(context.Background(), selector, nil,
		api.SubscribeOptions{BatchSize: 7}); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	info := fake.request.GetInfo()
	if got := info.GetTid(); !reflect.DeepEqual(got, []uint32{123}) {
		t.Errorf("Tid = %v, want [123]", got)
	}
	if got := info.GetTaskKind(); !reflect.DeepEqual(got,
		[]clisv.TaskKind{clisv.TaskKind_TASK_KIND_KTHREAD}) {
		t.Errorf("TaskKind = %v, want [kthread]", got)
	}
	if got := info.GetCorrId(); !reflect.DeepEqual(got, []uint64{0x1f3a}) {
		t.Errorf("CorrId = %v, want [0x1f3a]", got)
	}
	if got := info.GetOriginPid(); !reflect.DeepEqual(got, []uint32{555}) {
		t.Errorf("OriginPid = %v, want [555]", got)
	}
	if got := info.GetOriginRoleId(); !reflect.DeepEqual(got, []uint32{0, 7}) {
		t.Errorf("OriginRoleId = %v, want [0 7]", got)
	}
	if got := info.GetOriginRoleLabel(); !reflect.DeepEqual(got,
		[]string{"nginx"}) {
		t.Errorf("OriginRoleLabel = %v, want [nginx]", got)
	}
	if got := info.GetOriginContextId(); !reflect.DeepEqual(got, []uint32{9}) {
		t.Errorf("OriginContextId = %v, want [9]", got)
	}
}

func TestSubscribeOmitsNilExpr(t *testing.T) {
	fake := &fakeRuntimeClient{}
	service := eventService{c: &Client{events: fake}}
	if _, err := service.Subscribe(context.Background(), model.RuntimeSelector{}, nil,
		api.SubscribeOptions{BatchSize: 1}); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	if fake.request.GetExpr() != nil {
		t.Errorf("Expr = %v, want nil", fake.request.GetExpr())
	}
}

func TestSubscribeRejectsInvalidExpr(t *testing.T) {
	fake := &fakeRuntimeClient{}
	service := eventService{c: &Client{events: fake}}
	expr := &model.FilterExpr{Atom: &model.FilterAtom{
		Field: model.FilterField(99), Compare: model.FilterCompareEq,
		Numbers: []uint32{1},
	}}
	if _, err := service.Subscribe(context.Background(), model.RuntimeSelector{}, nil,
		api.SubscribeOptions{Expr: expr}); err == nil ||
		!strings.Contains(err.Error(), "unknown field") {
		t.Errorf("error = %v, want an unknown field error", err)
	}
	if fake.request != nil {
		t.Error("request was sent with an invalid expression")
	}
}
