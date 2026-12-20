// Package recorder collects Linux system calls from a program and its descendants.
package recorder

import (
	"os"
	"sort"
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
