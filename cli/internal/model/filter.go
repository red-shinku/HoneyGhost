package model

// FilterField 是过滤原子谓词作用的字段。
type FilterField int

const (
	FilterFieldType FilterField = iota + 1
	FilterFieldSubtype
	FilterFieldPID
	FilterFieldPPID
	FilterFieldRoleID
	FilterFieldRoleLabel
	FilterFieldContextID
	FilterFieldTID
	FilterFieldTaskKind
	FilterFieldCorrID
	FilterFieldCorrKind
	FilterFieldOriginPID
	FilterFieldOriginRoleID
	FilterFieldOriginRoleLabel
	FilterFieldOriginContextID
)

// FilterCompare 是原子谓词的比较方式。
//
// Eq 命中任一取值，Ne 不命中任何取值，Prefix 按字符串前缀命中。
type FilterCompare int

const (
	FilterCompareEq FilterCompare = iota + 1
	FilterCompareNe
	FilterComparePrefix
)

// FilterLogic 是表达式节点种类。FilterLogicAtom 表示叶子，使用 Atom 字段；
// 其余节点使用 Kids 字段，FilterLogicNot 恰好有一个 kid。
type FilterLogic int

const (
	FilterLogicAtom FilterLogic = iota
	FilterLogicAnd
	FilterLogicOr
	FilterLogicNot
)

// Subtype 是事件的语义子类型，与输出 payload 的 kind 同值。
type Subtype string

const (
	SubtypeProcess    Subtype = "process"
	SubtypeExec       Subtype = "exec"
	SubtypeCredential Subtype = "credential"
	SubtypeNamespace  Subtype = "namespace"
	SubtypeFile       Subtype = "file"
	SubtypeMemory     Subtype = "memory"
	SubtypeNetwork    Subtype = "network"
	SubtypeKernel     Subtype = "kernel"
	SubtypeSignal     Subtype = "signal"

	SubtypeBirth  Subtype = "birth"
	SubtypeExit   Subtype = "exit"
	SubtypeRename Subtype = "rename"

	SubtypeRingCreate Subtype = "ring_create"
	SubtypeRegister   Subtype = "register"
	SubtypeSubmit     Subtype = "submit"
	SubtypeAsyncStart Subtype = "async_start"
	SubtypeComplete   Subtype = "complete"

	SubtypeEnqueue   Subtype = "enqueue"
	SubtypeExecStart Subtype = "exec_start"
	SubtypeExecEnd   Subtype = "exec_end"

	SubtypeSockCreate Subtype = "sock_create"
	SubtypeSend       Subtype = "send"
	SubtypeControl    Subtype = "control"

	SubtypeRequest Subtype = "request"
	SubtypeLand    Subtype = "land"
)

// FilterAtom 是单个谓词。
//
// 取值按字段分列：uint32 数值字段用 Numbers，corrID 用 Numbers64，
// type 用 Types，subtype 用 Subtypes，role/originRole 标签用 Strings。
// 每个取值集合在解析期排序去重。
type FilterAtom struct {
	Field     FilterField
	Compare   FilterCompare
	Numbers   []uint32
	Numbers64 []uint64
	Strings   []string
	Types     []EventType
	Subtypes  []Subtype
}

// FilterExpr 是不可变布尔表达式；零值为没有原子与 kid 的叶子。
type FilterExpr struct {
	Logic FilterLogic
	Kids  []FilterExpr
	Atom  *FilterAtom
}

// UsesField 报告表达式是否含作用于 field 的原子。
func UsesField(expr *FilterExpr, field FilterField) bool {
	if expr == nil {
		return false
	}
	if expr.Atom != nil && expr.Atom.Field == field {
		return true
	}
	for i := range expr.Kids {
		if UsesField(&expr.Kids[i], field) {
			return true
		}
	}
	return false
}
