// Package recorder collects Linux system calls from a program and its descendants.
package recorder

import (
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
	Stdout            *os.File
	RuntimeSyscalls   []int
	// AllowFrom maps a function to the syscalls outside RuntimeSyscalls that
	// calls made within it may still use (rare features such as redis BGSAVE).
	AllowFrom map[string][]string
	// SocketFamilies, when set, limits a runtime-allowed socket() to these
	// address families (those the serving phase was recorded using).
	SocketFamilies []int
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
	SchemaVersion        string     `json:"schema_version"`
	Backend              string     `json:"backend"`
	RecordedAt           string     `json:"recorded_at"`
	Arch                 string     `json:"arch"`
	KernelRelease        string     `json:"kernel_release"`
	BinaryPath           string     `json:"binary_path"`
	Arguments            []string   `json:"arguments"`
	PID                  int        `json:"pid"`
	Processes            int        `json:"process_count"`
	Tasks                int        `json:"task_count"`
	DurationSec          float64    `json:"duration_sec"`
	StopReason           string     `json:"stop_reason"`
	ExitCode             int        `json:"exit_code"`
	Transition           Transition `json:"transition"`
	RuntimeInstallations int        `json:"runtime_installations,omitempty"`
	Summary              Summary    `json:"summary"`
	Events               []Event    `json:"events"`
	rawMaps              map[mapping]bool
	// RuntimeSocketFamilies are the address families socket() used in the serving phase.
	RuntimeSocketFamilies []int `json:"runtime_socket_families,omitempty"`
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
