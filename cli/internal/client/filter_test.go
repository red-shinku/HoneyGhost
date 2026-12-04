package client

import (
	"reflect"
	"strings"
	"testing"

	"honeyghost/cli/internal/gen/hng/clisv"
	"honeyghost/cli/internal/model"
)

func protoAtom(field clisv.FilterField, compare clisv.FilterCompare,
	numbers []uint32, labels []string) *clisv.FilterExpr {
	return &clisv.FilterExpr{Node: &clisv.FilterExpr_Atom{Atom: &clisv.FilterAtom{
		Field: field, Compare: compare, Numbers: numbers, Strings: labels,
	}}}
}

func protoLogic(logic clisv.FilterLogic, operands ...*clisv.FilterExpr) *clisv.FilterExpr {
	return &clisv.FilterExpr{Node: &clisv.FilterExpr_Logic{
		Logic: &clisv.FilterOperands{Logic: logic, Operands: operands},
	}}
}

func TestToProtoFilterNil(t *testing.T) {
	got, err := toProtoFilter(nil)
	if err != nil {
		t.Fatalf("toProtoFilter(nil): %v", err)
	}
	if got != nil {
		t.Errorf("toProtoFilter(nil) = %+v, want nil", got)
	}
}

func TestToProtoFilterAtom(t *testing.T) {
	tests := []struct {
		name string
		atom *model.FilterAtom
		want *clisv.FilterAtom
	}{
		{
			name: "type",
			atom: &model.FilterAtom{
				Field: model.FilterFieldType, Compare: model.FilterCompareEq,
				Types: []model.EventType{model.EventTypeSyscall},
			},
			want: &clisv.FilterAtom{
				Field:   clisv.FilterField_FILTER_FIELD_TYPE,
				Compare: clisv.FilterCompare_FILTER_COMPARE_EQ,
				Numbers: []uint32{
					uint32(clisv.EventType_EVENT_TYPE_SYSCALL),
				},
			},
		},
		{
			name: "new type",
			atom: &model.FilterAtom{
				Field: model.FilterFieldType, Compare: model.FilterCompareEq,
				Types: []model.EventType{
					model.EventTypeWorkqueue, model.EventTypeUMH,
				},
			},
			want: &clisv.FilterAtom{
				Field:   clisv.FilterField_FILTER_FIELD_TYPE,
				Compare: clisv.FilterCompare_FILTER_COMPARE_EQ,
				Numbers: []uint32{
					uint32(clisv.EventType_EVENT_TYPE_WORKQUEUE),
					uint32(clisv.EventType_EVENT_TYPE_UMH),
				},
			},
		},
		{
			name: "new subtype",
			atom: &model.FilterAtom{
				Field: model.FilterFieldSubtype, Compare: model.FilterCompareEq,
				Subtypes: []model.Subtype{
					model.SubtypeBirth, model.SubtypeExecStart,
				},
			},
			want: &clisv.FilterAtom{
				Field:   clisv.FilterField_FILTER_FIELD_SUBTYPE,
				Compare: clisv.FilterCompare_FILTER_COMPARE_EQ,
				Numbers: []uint32{
					uint32(clisv.Subtype_SUBTYPE_BIRTH),
					uint32(clisv.Subtype_SUBTYPE_EXEC_START),
				},
			},
		},
		{
			name: "subtype not in",
			atom: &model.FilterAtom{
				Field: model.FilterFieldSubtype, Compare: model.FilterCompareNe,
				Subtypes: []model.Subtype{model.SubtypeExec, model.SubtypeKernel},
			},
			want: &clisv.FilterAtom{
				Field:   clisv.FilterField_FILTER_FIELD_SUBTYPE,
				Compare: clisv.FilterCompare_FILTER_COMPARE_NE,
				Numbers: []uint32{
					uint32(clisv.Subtype_SUBTYPE_EXEC),
					uint32(clisv.Subtype_SUBTYPE_KERNEL),
				},
			},
		},
		{
			name: "pid",
			atom: &model.FilterAtom{
				Field: model.FilterFieldPID, Compare: model.FilterCompareEq,
				Numbers: []uint32{1, 2},
			},
			want: &clisv.FilterAtom{
				Field:   clisv.FilterField_FILTER_FIELD_PID,
				Compare: clisv.FilterCompare_FILTER_COMPARE_EQ,
				Numbers: []uint32{1, 2},
			},
		},
		{
			name: "ppid zero",
			atom: &model.FilterAtom{
				Field: model.FilterFieldPPID, Compare: model.FilterCompareEq,
				Numbers: []uint32{0},
			},
			want: &clisv.FilterAtom{
				Field:   clisv.FilterField_FILTER_FIELD_PPID,
				Compare: clisv.FilterCompare_FILTER_COMPARE_EQ,
				Numbers: []uint32{0},
			},
		},
		{
			name: "role id zero",
			atom: &model.FilterAtom{
				Field: model.FilterFieldRoleID, Compare: model.FilterCompareEq,
				Numbers: []uint32{0, 7},
			},
			want: &clisv.FilterAtom{
				Field:   clisv.FilterField_FILTER_FIELD_ROLE_ID,
				Compare: clisv.FilterCompare_FILTER_COMPARE_EQ,
				Numbers: []uint32{0, 7},
			},
		},
		{
			name: "context id",
			atom: &model.FilterAtom{
				Field: model.FilterFieldContextID, Compare: model.FilterCompareEq,
				Numbers: []uint32{0},
			},
			want: &clisv.FilterAtom{
				Field:   clisv.FilterField_FILTER_FIELD_CONTEXT_ID,
				Compare: clisv.FilterCompare_FILTER_COMPARE_EQ,
				Numbers: []uint32{0},
			},
		},
		{
			name: "role labels",
			atom: &model.FilterAtom{
				Field: model.FilterFieldRoleLabel, Compare: model.FilterCompareEq,
				Strings: []string{"a", "b"},
			},
			want: &clisv.FilterAtom{
				Field:   clisv.FilterField_FILTER_FIELD_ROLE_LABEL,
				Compare: clisv.FilterCompare_FILTER_COMPARE_EQ,
				Strings: []string{"a", "b"},
			},
		},
		{
			name: "role prefix",
			atom: &model.FilterAtom{
				Field: model.FilterFieldRoleLabel, Compare: model.FilterComparePrefix,
				Strings: []string{"registry/"},
			},
			want: &clisv.FilterAtom{
				Field:   clisv.FilterField_FILTER_FIELD_ROLE_LABEL,
				Compare: clisv.FilterCompare_FILTER_COMPARE_PREFIX,
				Strings: []string{"registry/"},
			},
		},
		{
			name: "corr id uses numbers64",
			atom: &model.FilterAtom{
				Field: model.FilterFieldCorrID, Compare: model.FilterCompareEq,
				Numbers64: []uint64{0x1f3a},
			},
			want: &clisv.FilterAtom{
				Field:     clisv.FilterField_FILTER_FIELD_CORR_ID,
				Compare:   clisv.FilterCompare_FILTER_COMPARE_EQ,
				Numbers64: []uint64{0x1f3a},
			},
		},
		{
			name: "task kind",
			atom: &model.FilterAtom{
				Field: model.FilterFieldTaskKind, Compare: model.FilterCompareEq,
				Numbers: []uint32{1},
			},
			want: &clisv.FilterAtom{
				Field:   clisv.FilterField_FILTER_FIELD_TASK_KIND,
				Compare: clisv.FilterCompare_FILTER_COMPARE_EQ,
				Numbers: []uint32{1},
			},
		},
		{
			name: "origin role prefix",
			atom: &model.FilterAtom{
				Field:   model.FilterFieldOriginRoleLabel,
				Compare: model.FilterComparePrefix,
				Strings: []string{"nginx"},
			},
			want: &clisv.FilterAtom{
				Field:   clisv.FilterField_FILTER_FIELD_ORIGIN_ROLE_LABEL,
				Compare: clisv.FilterCompare_FILTER_COMPARE_PREFIX,
				Strings: []string{"nginx"},
			},
		},
		{
			name: "origin context id",
			atom: &model.FilterAtom{
				Field:   model.FilterFieldOriginContextID,
				Compare: model.FilterCompareEq,
				Numbers: []uint32{9},
			},
			want: &clisv.FilterAtom{
				Field:   clisv.FilterField_FILTER_FIELD_ORIGIN_CONTEXT_ID,
				Compare: clisv.FilterCompare_FILTER_COMPARE_EQ,
				Numbers: []uint32{9},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := toProtoFilter(&model.FilterExpr{Atom: tt.atom})
			if err != nil {
				t.Fatalf("toProtoFilter: %v", err)
			}
			if msg := got.GetAtom(); !reflect.DeepEqual(msg, tt.want) {
				t.Errorf("atom = %v, want %v", msg, tt.want)
			}
		})
	}
}

func TestProtoEventVocabulary(t *testing.T) {
	types := map[model.EventType]clisv.EventType{
		model.EventTypeSyscall:   clisv.EventType_EVENT_TYPE_SYSCALL,
		model.EventTypeKthread:   clisv.EventType_EVENT_TYPE_KTHREAD,
		model.EventTypeIOUring:   clisv.EventType_EVENT_TYPE_IO_URING,
		model.EventTypeWorkqueue: clisv.EventType_EVENT_TYPE_WORKQUEUE,
		model.EventTypeNet:       clisv.EventType_EVENT_TYPE_NET,
		model.EventTypeUMH:       clisv.EventType_EVENT_TYPE_UMH,
	}
	for in, want := range types {
		got, err := toProtoEventType(in)
		if err != nil {
			t.Errorf("toProtoEventType(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("toProtoEventType(%q) = %v, want %v", in, got, want)
		}
	}

	subtypes := map[model.Subtype]clisv.Subtype{
		model.SubtypeProcess:    clisv.Subtype_SUBTYPE_PROCESS,
		model.SubtypeExec:       clisv.Subtype_SUBTYPE_EXEC,
		model.SubtypeCredential: clisv.Subtype_SUBTYPE_CREDENTIAL,
		model.SubtypeNamespace:  clisv.Subtype_SUBTYPE_NAMESPACE,
		model.SubtypeFile:       clisv.Subtype_SUBTYPE_FILE,
		model.SubtypeMemory:     clisv.Subtype_SUBTYPE_MEMORY,
		model.SubtypeNetwork:    clisv.Subtype_SUBTYPE_NETWORK,
		model.SubtypeKernel:     clisv.Subtype_SUBTYPE_KERNEL,
		model.SubtypeSignal:     clisv.Subtype_SUBTYPE_SIGNAL,
		model.SubtypeBirth:      clisv.Subtype_SUBTYPE_BIRTH,
		model.SubtypeExit:       clisv.Subtype_SUBTYPE_EXIT,
		model.SubtypeRename:     clisv.Subtype_SUBTYPE_RENAME,
		model.SubtypeRingCreate: clisv.Subtype_SUBTYPE_RING_CREATE,
		model.SubtypeRegister:   clisv.Subtype_SUBTYPE_REGISTER,
		model.SubtypeSubmit:     clisv.Subtype_SUBTYPE_SUBMIT,
		model.SubtypeAsyncStart: clisv.Subtype_SUBTYPE_ASYNC_START,
		model.SubtypeComplete:   clisv.Subtype_SUBTYPE_COMPLETE,
		model.SubtypeEnqueue:    clisv.Subtype_SUBTYPE_ENQUEUE,
		model.SubtypeExecStart:  clisv.Subtype_SUBTYPE_EXEC_START,
		model.SubtypeExecEnd:    clisv.Subtype_SUBTYPE_EXEC_END,
		model.SubtypeSockCreate: clisv.Subtype_SUBTYPE_SOCK_CREATE,
		model.SubtypeSend:       clisv.Subtype_SUBTYPE_SEND,
		model.SubtypeControl:    clisv.Subtype_SUBTYPE_CONTROL,
		model.SubtypeRequest:    clisv.Subtype_SUBTYPE_REQUEST,
		model.SubtypeLand:       clisv.Subtype_SUBTYPE_LAND,
	}
	for in, want := range subtypes {
		got, err := toProtoSubtype(in)
		if err != nil {
			t.Errorf("toProtoSubtype(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("toProtoSubtype(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestProtoTaskKind(t *testing.T) {
	tests := map[model.TaskKind]clisv.TaskKind{
		model.TaskKindUser:    clisv.TaskKind_TASK_KIND_USER,
		model.TaskKindKthread: clisv.TaskKind_TASK_KIND_KTHREAD,
		model.TaskKindIowq:    clisv.TaskKind_TASK_KIND_IO_WORKER,
	}
	for in, want := range tests {
		got, err := toProtoTaskKind(in)
		if err != nil {
			t.Errorf("toProtoTaskKind(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("toProtoTaskKind(%q) = %v, want %v", in, got, want)
		}
	}
	if _, err := toProtoTaskKind(model.TaskKind("bogus")); err == nil {
		t.Error("toProtoTaskKind(bogus) succeeded, want an error")
	}
}

func TestToProtoFilterNested(t *testing.T) {
	expr := &model.FilterExpr{
		Logic: model.FilterLogicAnd,
		Kids: []model.FilterExpr{
			{Atom: &model.FilterAtom{
				Field: model.FilterFieldPID, Compare: model.FilterCompareEq,
				Numbers: []uint32{1},
			}},
			{Logic: model.FilterLogicOr, Kids: []model.FilterExpr{
				{Atom: &model.FilterAtom{
					Field: model.FilterFieldType, Compare: model.FilterCompareEq,
					Types: []model.EventType{model.EventTypeSyscall},
				}},
				{Atom: &model.FilterAtom{
					Field: model.FilterFieldSubtype, Compare: model.FilterCompareEq,
					Subtypes: []model.Subtype{model.SubtypeExec},
				}},
			}},
			{Logic: model.FilterLogicNot, Kids: []model.FilterExpr{
				{Atom: &model.FilterAtom{
					Field: model.FilterFieldRoleLabel, Compare: model.FilterComparePrefix,
					Strings: []string{"registry/"},
				}},
			}},
		},
	}
	want := protoLogic(clisv.FilterLogic_FILTER_LOGIC_AND,
		protoAtom(clisv.FilterField_FILTER_FIELD_PID,
			clisv.FilterCompare_FILTER_COMPARE_EQ, []uint32{1}, nil),
		protoLogic(clisv.FilterLogic_FILTER_LOGIC_OR,
			protoAtom(clisv.FilterField_FILTER_FIELD_TYPE,
				clisv.FilterCompare_FILTER_COMPARE_EQ,
				[]uint32{uint32(clisv.EventType_EVENT_TYPE_SYSCALL)}, nil),
			protoAtom(clisv.FilterField_FILTER_FIELD_SUBTYPE,
				clisv.FilterCompare_FILTER_COMPARE_EQ,
				[]uint32{uint32(clisv.Subtype_SUBTYPE_EXEC)}, nil)),
		protoLogic(clisv.FilterLogic_FILTER_LOGIC_NOT,
			protoAtom(clisv.FilterField_FILTER_FIELD_ROLE_LABEL,
				clisv.FilterCompare_FILTER_COMPARE_PREFIX, nil, []string{"registry/"})))

	got, err := toProtoFilter(expr)
	if err != nil {
		t.Fatalf("toProtoFilter: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("toProtoFilter = %#v, want %#v", got, want)
	}
}

func TestToProtoFilterErrors(t *testing.T) {
	tests := []struct {
		name string
		expr *model.FilterExpr
		want string
	}{
		{
			name: "atom without predicate",
			expr: &model.FilterExpr{},
			want: "atom node without a predicate",
		},
		{
			name: "unknown field",
			expr: &model.FilterExpr{Atom: &model.FilterAtom{
				Field: model.FilterField(99), Compare: model.FilterCompareEq,
				Numbers: []uint32{1},
			}},
			want: "unknown field",
		},
		{
			name: "unknown comparison",
			expr: &model.FilterExpr{Atom: &model.FilterAtom{
				Field: model.FilterFieldPID, Compare: model.FilterCompare(99),
				Numbers: []uint32{1},
			}},
			want: "unknown comparison",
		},
		{
			name: "unknown logic",
			expr: &model.FilterExpr{Logic: model.FilterLogic(99)},
			want: "unknown logic",
		},
		{
			name: "logical node without operands",
			expr: &model.FilterExpr{Logic: model.FilterLogicAnd},
			want: "without operands",
		},
		{
			name: "not with two operands",
			expr: &model.FilterExpr{Logic: model.FilterLogicNot, Kids: []model.FilterExpr{
				{Atom: &model.FilterAtom{
					Field: model.FilterFieldPID, Compare: model.FilterCompareEq,
					Numbers: []uint32{1},
				}},
				{Atom: &model.FilterAtom{
					Field: model.FilterFieldPID, Compare: model.FilterCompareEq,
					Numbers: []uint32{2},
				}},
			}},
			want: "want 1",
		},
		{
			name: "unknown event type",
			expr: &model.FilterExpr{Atom: &model.FilterAtom{
				Field: model.FilterFieldType, Compare: model.FilterCompareEq,
				Types: []model.EventType{"bogus"},
			}},
			want: "unknown event type",
		},
		{
			name: "unknown event subtype",
			expr: &model.FilterExpr{Atom: &model.FilterAtom{
				Field: model.FilterFieldSubtype, Compare: model.FilterCompareEq,
				Subtypes: []model.Subtype{"bogus"},
			}},
			want: "unknown event subtype",
		},
		{
			name: "prefix on numeric field",
			expr: &model.FilterExpr{Atom: &model.FilterAtom{
				Field: model.FilterFieldPID, Compare: model.FilterComparePrefix,
				Numbers: []uint32{1},
			}},
			want: "only supported for role",
		},
		{
			name: "predicate without values",
			expr: &model.FilterExpr{Atom: &model.FilterAtom{
				Field: model.FilterFieldPID, Compare: model.FilterCompareEq,
			}},
			want: "no values",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := toProtoFilter(tt.expr); err == nil ||
				!strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want substring %q", err, tt.want)
			}
		})
	}
}
