package recorder

// ScalarArgument records an argument used by SandSmith's scalar guards. Pointer
// values and application data are intentionally omitted from this evidence.
type ScalarArgument struct {
	Index int    `json:"index"`
	Value uint64 `json:"value"`
}

// ScalarObservation aggregates completed syscall attempts with the same
// syscall, phase, guard arguments and exit status. Count is the number of
// matched kernel exit stops (or a successful exec event).
type ScalarObservation struct {
	Phase       string           `json:"phase"`
	SyscallID   int              `json:"syscall_id"`
	SyscallName string           `json:"syscall_name"`
	Arguments   []ScalarArgument `json:"arguments"`
	Success     bool             `json:"success"`
	Errno       int64            `json:"errno,omitempty"`
	Count       uint64           `json:"count"`
}

// scalarEntry is comparable for aggregation and retains only guard-relevant
// scalar values while a thread is between syscall entry and exit.
type scalarEntry struct {
	Phase  string
	Number int
	Name   string
	Mask   uint8
	Args   [6]uint64
}

type scalarKey struct {
	Entry   scalarEntry
	Success bool
	Errno   int64
}

func scalarEntryOf(phase string, number int, name string, args [6]uint64) scalarEntry {
	var mask uint8
	switch name {
	case "socket":
		mask = 1<<0 | 1<<1 | 1<<2
	case "clone":
		mask = 1 << 0
	case "mmap", "mprotect":
		mask = 1 << 2
	case "ioctl":
		mask = 1 << 1
	case "renameat2":
		mask = 1 << 4
	}
	entry := scalarEntry{Phase: phase, Number: number, Name: name, Mask: mask}
	for i, value := range args {
		if mask&(1<<i) != 0 {
			entry.Args[i] = value
		}
	}
	return entry
}

func (entry scalarEntry) observation(success bool, errno int64) ScalarObservation {
	args := []ScalarArgument{}
	for i, value := range entry.Args {
		if entry.Mask&(1<<i) != 0 {
			args = append(args, ScalarArgument{Index: i, Value: value})
		}
	}
	return ScalarObservation{Phase: entry.Phase, SyscallID: entry.Number, SyscallName: entry.Name,
		Arguments: args, Success: success, Errno: errno, Count: 1}
}
