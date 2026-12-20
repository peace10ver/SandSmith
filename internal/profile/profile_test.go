package profile

import (
	"reflect"
	"testing"

	"sandsmith/internal/recorder"
)

func fixture() *recorder.Trace {
	return &recorder.Trace{Arch: "x86_64", Events: []recorder.Event{
		{Phase: "init", SyscallID: 0, SyscallName: "read", Count: 1},
		{Phase: "runtime", SyscallID: 1, SyscallName: "write", Count: 2},
	}}
}

func TestPhaseAndBaseExport(t *testing.T) {
	policy, err := Build(fixture(), "runtime", []string{"exit_group", "write"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(policy.Syscalls[0].Names, []string{"exit_group", "write"}) {
		t.Fatalf("unexpected allowlist: %v", policy.Syscalls)
	}
}

func TestRejectUnknownSyscallOrMissingPhase(t *testing.T) {
	trace := fixture()
	trace.Events = trace.Events[:1]
	if _, err := Build(trace, "runtime", nil); err == nil {
		t.Fatal("expected an error when no runtime events were observed")
	}
	trace.Events[0].SyscallName = "syscall_999"
	if _, err := Build(trace, "all", nil); err == nil {
		t.Fatal("unknown syscall cannot be emitted into a Docker profile")
	}
}

func TestDiffPreservesAddedSourceFrame(t *testing.T) {
	base := fixture()
	head := fixture()
	head.Events = append(head.Events, recorder.Event{
		Phase: "runtime", SyscallID: 42, SyscallName: "connect", Count: 1,
		Frames: []recorder.Frame{{Binary: "/bin/example", Function: "request", FileLine: "main.c:42"}},
	})
	diff, err := Diff(base, head, "runtime")
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.Added) != 1 || diff.Added[0].Syscall != "connect" ||
		diff.Added[0].Locations[0].FileLine != "main.c:42" || len(diff.Removed) != 0 {
		t.Fatalf("unexpected change: %+v", diff)
	}
}

func TestLayerExport(t *testing.T) {
	outer, runtime, err := BuildLayers(fixture(), nil)
	if err != nil {
		t.Fatal(err)
	}
	inRuntime := map[string]bool{}
	for _, name := range runtime.Syscalls[0].Names {
		inRuntime[name] = true
	}
	// Recorded runtime calls plus the capability-neutral base, nothing that opens,
	// spawns, connects, escalates or traces (clone is present but the launcher
	// limits it to threads, see argGuard).
	for _, name := range []string{"write", "mmap", "futex", "sendfile"} {
		if !inRuntime[name] {
			t.Fatalf("runtime profile missing %s: %v", name, runtime.Syscalls[0].Names)
		}
	}
	for _, name := range []string{"execve", "clone3", "socket", "connect", "openat", "ptrace", "mount", "setuid", "memfd_create", "ioctl"} {
		if inRuntime[name] {
			t.Fatalf("runtime profile must not allow %s", name)
		}
	}
	found := map[string]bool{}
	for _, name := range outer.Syscalls[0].Names {
		found[name] = true
	}
	for _, name := range []string{"read", "write", "execve", "ptrace", "seccomp", "prctl", "exit_group"} {
		if !found[name] {
			t.Fatalf("missing outer syscall %s", name)
		}
	}
	for name := range inRuntime {
		if !found[name] {
			t.Fatalf("stacked filters: runtime syscall %s is missing from the outer layer", name)
		}
	}
}

func TestRuntimePolicyRejectsArgumentFilters(t *testing.T) {
	data := []byte(`{"defaultAction":"SCMP_ACT_ERRNO","architectures":["SCMP_ARCH_X86_64"],"syscalls":[{"names":["read"],"action":"SCMP_ACT_ALLOW","args":[{}]}]}`)
	if _, err := ReadRuntime(data, "x86_64"); err == nil {
		t.Fatal("conditional rules must not be silently widened")
	}
}
