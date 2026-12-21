// Package recorder collects Linux system calls from a program and its descendants.
package recorder

import (
	"cmp"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"time"
)

// Options describes a single recording session.
type Options struct {
	Command           []string
	Duration          time.Duration
	TransitionSyscall string
	TransitionFunc    string
	TransitionAfter   time.Duration
	StackDepth        int
	ScalarEvidence    bool // record guard arguments and matched syscall exit status
	Stdout            *os.File
	RuntimeSyscalls   []int
	// AllowFrom maps a function to the syscalls outside RuntimeSyscalls that
	// calls made within it may still use (rare features such as redis BGSAVE).
	AllowFrom map[string][]string
	// Sockets, when set, limits a runtime-allowed socket() to these kinds
	// (those the serving phase was recorded using).
	Sockets []SocketKind
	// LandlockNet, when set, limits TCP bind and connect to these ports for the whole run.
	LandlockNet *NetPorts
	// LandlockPaths, when set, confines runtime processes to these directories
	// and lets the runtime layer allow path syscalls.
	LandlockPaths *FilePaths
}

type Transition struct {
	Method   string `json:"method"`
	Value    string `json:"value,omitempty"`
	Observed bool   `json:"observed"`
	At       string `json:"at,omitempty"`
}

type Frame struct {
	Address  string `json:"address"`
	Offset   string `json:"offset,omitempty"`
	Binary   string `json:"binary"`
	Function string `json:"function"`
	FileLine string `json:"file_line"`
	Source   string `json:"source"`
	Unwind   string `json:"unwind,omitempty"`
	rawMap   *mapping
}

type Event struct {
	Phase       string  `json:"phase"`
	SyscallID   int     `json:"syscall_id"`
	SyscallName string  `json:"syscall_name"`
	Count       uint64  `json:"count"`
	Frames      []Frame `json:"frames"`
}

type Summary struct {
	TotalUniqueSyscalls     int     `json:"total_unique_syscalls"`
	InitUniqueSyscalls      int     `json:"init_unique_syscalls"`
	RuntimeUniqueSyscalls   int     `json:"runtime_unique_syscalls"`
	InitOnlySyscalls        int     `json:"init_only_syscalls"`
	RuntimeReductionPercent float64 `json:"runtime_reduction_percent"`
}

type Trace struct {
	SchemaVersion        string              `json:"schema_version"`
	Backend              string              `json:"backend"`
	RecordedAt           string              `json:"recorded_at"`
	Arch                 string              `json:"arch"`
	KernelRelease        string              `json:"kernel_release"`
	BinaryPath           string              `json:"binary_path"`
	Arguments            []string            `json:"arguments"`
	PID                  int                 `json:"pid"`
	Processes            int                 `json:"process_count"`
	Tasks                int                 `json:"task_count"`
	DurationSec          float64             `json:"duration_sec"`
	StopReason           string              `json:"stop_reason"`
	ExitCode             int                 `json:"exit_code"`
	Transition           Transition          `json:"transition"`
	RuntimeInstallations int                 `json:"runtime_installations,omitempty"`
	Summary              Summary             `json:"summary"`
	Events               []Event             `json:"events"`
	ScalarObservations   []ScalarObservation `json:"scalar_observations,omitempty"`
	rawMaps              map[mapping]bool
	// RuntimeSocketFamilies are the address families socket() used in the serving phase.
	RuntimeSocketFamilies []int `json:"runtime_socket_families,omitempty"`
	// RuntimeSockets are the family and type pairs behind them (absent in older traces).
	RuntimeSockets []SocketKind `json:"runtime_sockets,omitempty"`
	// NetPorts are the IPv4/IPv6 ports passed to bind and connect in any phase
	// (nil in traces recorded before they were collected).
	NetPorts *NetPorts `json:"net_ports,omitempty"`
	// Paths are the files and directories the program used (nil in older traces).
	Paths       *FilePaths `json:"paths,omitempty"`
	attackLines []string   // test-only injected attack results
}

func (t *Trace) computeSummary() {
	initSet, runtimeSet, all := map[int]bool{}, map[int]bool{}, map[int]bool{}
	for _, event := range t.Events {
		all[event.SyscallID] = true
		if event.Phase == "init" {
			initSet[event.SyscallID] = true
		} else {
			runtimeSet[event.SyscallID] = true
		}
	}
	t.Summary = Summary{
		TotalUniqueSyscalls:   len(all),
		InitUniqueSyscalls:    len(initSet),
		RuntimeUniqueSyscalls: len(runtimeSet),
		InitOnlySyscalls:      len(all) - len(runtimeSet),
	}
	if len(all) > 0 && t.Transition.Observed {
		t.Summary.RuntimeReductionPercent = float64(len(all)-len(runtimeSet)) / float64(len(all)) * 100
	}
}

func (t *Trace) Finish() {
	t.computeSummary()
	sort.Slice(t.Events, func(i, j int) bool {
		a, b := t.Events[i], t.Events[j]
		if a.Phase != b.Phase {
			return a.Phase < b.Phase
		}
		if a.SyscallID != b.SyscallID {
			return a.SyscallID < b.SyscallID
		}
		return frameKey(a.Frames) < frameKey(b.Frames)
	})
}

// NetPorts lists the TCP ports a program binds and connects to; the launcher
// turns them into a Landlock network ruleset.
type NetPorts struct {
	Bind    []int `json:"bind"`
	Connect []int `json:"connect"`
	// BindAny/ConnectAny mark a direction that used a port from the kernel's
	// ephemeral range: such ports change every run, so it is left unlimited.
	BindAny    bool `json:"bind_any,omitempty"`
	ConnectAny bool `json:"connect_any,omitempty"`
}

// SocketKind is what socket() creates: an address family, a type (the
// argument's low four bits, without SOCK_NONBLOCK and SOCK_CLOEXEC) and a
// protocol. -1 admits any value, for profiles recorded before types and
// protocols were. Landlock's network rules cover only TCP, so a TCP client's
// AF_INET must admit neither UDP nor SCTP or MPTCP behind SOCK_STREAM.
type SocketKind struct {
	Family   int `json:"family"`
	Type     int `json:"type"`
	Protocol int `json:"protocol"`
}

// SocketTypeMask selects the type from socket()'s second argument.
const SocketTypeMask = 0xf

// Linux values (this file builds on every platform).
const (
	afInet, afInet6, sockStream, sockDgram, ipprotoTCP, ipprotoUDP = 2, 10, 1, 2, 6, 17
)

// SocketKindOf reads socket()'s arguments. An inet protocol named explicitly
// as the type's default (TCP for SOCK_STREAM, UDP for SOCK_DGRAM) is filed as 0.
func SocketKindOf(args [6]uint64) SocketKind {
	kind := SocketKind{int(int32(args[0])), int(args[1] & SocketTypeMask), int(int32(args[2]))}
	return kind.normal()
}

func (k SocketKind) normal() SocketKind {
	if defaultProtocol := k.defaultProtocol(); defaultProtocol > 0 && (k.Family == afInet || k.Family == afInet6) && k.Protocol == defaultProtocol {
		k.Protocol = 0
	}
	return k
}

func (k SocketKind) defaultProtocol() int {
	switch k.Type {
	case sockStream:
		return ipprotoTCP
	case sockDgram:
		return ipprotoUDP
	}
	return -1
}

// Protocols are the protocol arguments a normalized kind admits.
func (k SocketKind) Protocols() []int {
	if k.Protocol == 0 && (k.Family == afInet || k.Family == afInet6) && k.defaultProtocol() > 0 {
		return []int{0, k.defaultProtocol()}
	}
	return []int{k.Protocol}
}

// Allows reports whether a socket() of kind made (from SocketKindOf) fits k.
func (k SocketKind) Allows(made SocketKind) bool {
	return k.Family == made.Family && (k.Type < 0 || k.Type == made.Type) && (k.Protocol < 0 || k.Protocol == made.Protocol)
}

func CompareSocketKinds(a, b SocketKind) int {
	return cmp.Or(a.Family-b.Family, a.Type-b.Type, a.Protocol-b.Protocol)
}

func insertSorted(values []int, value int) []int {
	if index, found := slices.BinarySearch(values, value); !found {
		values = slices.Insert(values, index, value)
	}
	return values
}

func insertSortedString(values []string, value string) []string {
	if index, found := slices.BinarySearch(values, value); !found {
		values = slices.Insert(values, index, value)
	}
	return values
}

// printAttackLines writes the test hook's results to stderr. With
// SANDSMITH_COLOR=1 (for log viewers such as k9s) a call the layers refused
// (EPERM, EACCES) is green, one that succeeded is red, other failures plain.
func printAttackLines(lines []string) {
	color := os.Getenv("SANDSMITH_COLOR") == "1"
	for _, line := range lines {
		fmt.Fprintln(os.Stderr, colorAttack(line, color))
	}
}

func colorAttack(line string, color bool) string {
	fields := strings.Fields(line)
	if !color || len(fields) != 4 || fields[0] != "ATTACK" || fields[1] == "write_existing_socket" {
		return line // the existing-socket write is expected to work: it is the control
	}
	switch {
	case fields[3] == "errno=1" || fields[3] == "errno=13":
		return "\x1b[32m" + line + "\x1b[0m"
	case !strings.HasPrefix(fields[2], "ret=-"):
		return "\x1b[31m" + line + "\x1b[0m"
	}
	return line
}
