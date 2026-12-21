//go:build linux && amd64

package recorder

import (
	"slices"

	"golang.org/x/sys/unix"
)

// RuntimeFilters contains the programs and scalar policy installed by Enforce.
// Verification tools use the same construction so their bytecode and supervisor
// metadata reflect the launcher's actual configuration.
type RuntimeFilters struct {
	Program    []byte       `json:"program"`
	ForkFilter []byte       `json:"fork_filter,omitempty"`
	Allowlist  []int        `json:"allowlist"`
	Sockets    []SocketKind `json:"sockets"`
	Notify     []int        `json:"notify"`
}

// BuildRuntimeFilters adds the syscalls delegated to Landlock, forces exec and
// the transition syscall (if nonnegative) through USER_NOTIF, and constructs
// the fork filter when forks are denied in the kernel after transition.
func BuildRuntimeFilters(numbers []int, sockets []SocketKind, transition int, paths, forkInKernel bool) RuntimeFilters {
	numbers = slices.Clone(numbers)
	if paths {
		ids := architecture().SyscallNames
		for _, name := range LandlockPathCalls {
			if number, ok := ids[name]; ok && !slices.Contains(numbers, number) {
				numbers = append(numbers, number)
			}
		}
	}
	notify := []int{unix.SYS_EXECVE, unix.SYS_EXECVEAT}
	if transition >= 0 {
		notify = append(notify, transition)
	}
	filters := RuntimeFilters{
		Program:   RuntimeFilterBytes(numbers, sockets, notify, forkInKernel),
		Allowlist: numbers,
		Sockets:   sockets,
		Notify:    notify,
	}
	if forkInKernel {
		filters.ForkFilter = ForkFilterBytes()
	}
	return filters
}
