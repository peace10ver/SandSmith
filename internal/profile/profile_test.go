package profile

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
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
	outer, runtime, err := BuildLayers(fixture(), nil, false)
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
	if _, _, err := ReadRuntime(data, "x86_64"); err == nil {
		t.Fatal("conditional rules must not be silently widened")
	}
}

func TestRuntimeBaseHasNoPathOrCreateCalls(t *testing.T) {
	forbidden := map[string]bool{"open": true, "openat": true, "openat2": true, "creat": true, "mkdir": true, "mkdirat": true,
		"unlink": true, "unlinkat": true, "rename": true, "renameat": true, "renameat2": true, "truncate": true,
		"socket": true, "connect": true, "bind": true, "execve": true, "execveat": true, "fork": true, "vfork": true, "clone3": true}
	for _, name := range RuntimeBase {
		if forbidden[name] {
			t.Errorf("RuntimeBase must not include %s: it reaches resources the process does not already hold", name)
		}
	}
}

func TestRuntimeSocketFamilies(t *testing.T) {
	trace := &recorder.Trace{Arch: "x86_64", RuntimeSocketFamilies: []int{2, 10},
		RuntimeSockets: []recorder.SocketKind{{Family: 2, Type: 1}, {Family: 10, Type: 1}, {Family: 16, Type: 3, Protocol: 0}},
		NetPorts:       &recorder.NetPorts{Bind: []int{8080}, Connect: []int{}, ConnectAny: true},
		Paths:          &recorder.FilePaths{Write: []string{"/data"}, Read: []string{}, InitRead: []string{"/etc/app.conf"}}, Events: []recorder.Event{
			{Phase: "runtime", SyscallID: 41, SyscallName: "socket", Count: 1}, {Phase: "runtime", SyscallID: 0, SyscallName: "read", Count: 1}}}
	_, runtime, err := BuildLayers(trace, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(runtime)
	if err != nil {
		t.Fatal(err)
	}
	ids, kinds, err := ReadRuntime(data, "x86_64")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(kinds, trace.RuntimeSockets) || !slices.Contains(ids, 41) { // 41 = socket on x86_64
		t.Fatalf("kinds %v, socket in ids %v", kinds, slices.Contains(ids, 41))
	}
	net, paths, err := ReadLandlock(data)
	if err != nil || !reflect.DeepEqual(net, trace.NetPorts) || !reflect.DeepEqual(paths, trace.Paths) {
		t.Fatalf("Landlock round trip: %+v %+v %v", net, paths, err)
	}
	if !strings.Contains(CPolicy(runtime), "SCMP_SYS(socket), 3, SCMP_A0(SCMP_CMP_EQ, 10), SCMP_A1(SCMP_CMP_MASKED_EQ, 15, 1), SCMP_A2(SCMP_CMP_EQ, 6)") {
		t.Fatal("C policy lost the socket kind condition")
	}
	// Older traces carry families only: any type of those families.
	trace.RuntimeSockets = nil
	_, runtime, _ = BuildLayers(trace, nil, false)
	data, _ = json.Marshal(runtime)
	if _, kinds, _ := ReadRuntime(data, "x86_64"); !reflect.DeepEqual(kinds, []recorder.SocketKind{{Family: 2, Type: -1, Protocol: -1}, {Family: 10, Type: -1, Protocol: -1}}) {
		t.Fatalf("family-only kinds %v", kinds)
	}
	// Still older traces carry no families: socket stays unconditional.
	trace.RuntimeSocketFamilies = nil
	_, runtime, _ = BuildLayers(trace, nil, false)
	data, _ = json.Marshal(runtime)
	if _, kinds, _ := ReadRuntime(data, "x86_64"); kinds != nil {
		t.Fatalf("unconditional socket must yield no kinds, got %v", kinds)
	}
	bad := []byte(`{"defaultAction":"SCMP_ACT_ERRNO","architectures":["SCMP_ARCH_X86_64"],"syscalls":[{"names":["socket"],"action":"SCMP_ACT_ALLOW","args":[{"index":1,"value":1,"valueTwo":0,"op":"SCMP_CMP_EQ"}]}]}`)
	if _, _, err := ReadRuntime(bad, "x86_64"); err == nil {
		t.Fatal("only socket arg 0 equality is supported")
	}
}

func TestRecommendAllowFrom(t *testing.T) {
	app := func(function string) []recorder.Frame {
		return []recorder.Frame{{Binary: "/lib/libc.so.6", Function: "pipe2", Source: "elf"},
			{Binary: "/bin/app", Function: function, Source: "elf"}, {Binary: "/bin/app", Function: "main", Source: "elf"}}
	}
	trace := &recorder.Trace{Arch: "x86_64", BinaryPath: "/bin/app", Events: []recorder.Event{
		{Phase: "runtime", SyscallID: 0, SyscallName: "read", Count: 1, Frames: app("serve")},
		{Phase: "runtime", SyscallID: 293, SyscallName: "pipe2", Count: 1, Frames: app("aofCreatePipes")},
		{Phase: "runtime", SyscallID: 59, SyscallName: "execve", Count: 1, Frames: app("aofCreatePipes")},
		{Phase: "runtime", SyscallID: 74, SyscallName: "fsync", Count: 1, Frames: app("aofFsync")},
		{Phase: "runtime", SyscallID: 56, SyscallName: "clone", Count: 1, Frames: append([]recorder.Frame{{Binary: "/lib/libc.so.6", Function: "_Fork"}}, app("rewriteBackground")[1:]...)},
		{Phase: "runtime", SyscallID: 56, SyscallName: "clone", Count: 1, Frames: app("startThread")},
		{Phase: "runtime", SyscallID: 87, SyscallName: "unlink", Count: 1, Frames: app("")[:1]},
		{Phase: "init", SyscallID: 2, SyscallName: "open", Count: 1, Frames: app("loadConfig")},
	}}
	policy := []byte(`{"defaultAction":"SCMP_ACT_ERRNO","architectures":["SCMP_ARCH_X86_64"],"syscalls":[{"names":["read","clone"],"action":"SCMP_ACT_ALLOW"}]}`)
	lists, review, err := RecommendAllowFrom(trace, policy)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{"aofCreatePipes": {"pipe2"}, "aofFsync": {"fsync"}, "rewriteBackground": {"clone"}}
	if !reflect.DeepEqual(lists, want) {
		t.Fatalf("lists %v, want %v", lists, want)
	}
	if len(review) != 2 || !strings.HasPrefix(review[0], "execve from aofCreatePipes") || !strings.HasPrefix(review[1], "unlink: no frame") {
		t.Fatalf("review %v", review)
	}
}

func TestLayersDropIOURing(t *testing.T) {
	trace := fixture()
	trace.Events = append(trace.Events,
		recorder.Event{Phase: "init", SyscallID: 425, SyscallName: "io_uring_setup", Count: 1},
		recorder.Event{Phase: "runtime", SyscallID: 426, SyscallName: "io_uring_enter", Count: 9})
	has := func(p *DockerProfile, name string) bool {
		return slices.ContainsFunc(p.Syscalls, func(r syscallRule) bool { return slices.Contains(r.Names, name) })
	}
	outer, runtime, err := BuildLayers(trace, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if has(outer, "io_uring_setup") || has(runtime, "io_uring_enter") || !has(runtime, "write") {
		t.Fatal("io_uring kept by default, or other calls lost")
	}
	outer, runtime, _ = BuildLayers(trace, nil, true)
	if !has(outer, "io_uring_setup") || !has(runtime, "io_uring_enter") {
		t.Fatal("--allow-io-uring dropped io_uring")
	}
}

func TestOuterAllowsLandlockPathCalls(t *testing.T) {
	trace := fixture()
	trace.Paths = &recorder.FilePaths{Write: []string{"/tmp"}}
	outer, _, err := BuildLayers(trace, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, rule := range outer.Syscalls {
		for _, name := range rule.Names {
			names[name] = true
		}
	}
	for _, name := range []string{"renameat", "mkdirat", "unlinkat"} {
		if !names[name] {
			t.Errorf("outer layer lacks %s although Landlock judges paths", name)
		}
	}
}
