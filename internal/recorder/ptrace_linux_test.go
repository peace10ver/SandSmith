//go:build linux && (amd64 || arm64)

package recorder

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestMain(m *testing.M) {
	MaybeStage2() // Enforce re-executes this test binary as its launch helper
	os.Exit(m.Run())
}

// enforceTest runs a fixture under the runtime layer (sandsmith run).
func enforceTest(t *testing.T, options Options) *Trace {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	trace, err := Enforce(ctx, options)
	if err != nil {
		t.Fatal(err)
	}
	return trace
}

// markerSyscall makes a fixture's runtime_marker a getpgrp call, the
// transition syscall of enforcement tests (run has no symbol breakpoints).
const markerSyscall = `#include <unistd.h>
#include <sys/syscall.h>
__attribute__((noinline)) void runtime_marker(void) { syscall(SYS_getpgrp); }`

func recordTest(t *testing.T, options Options) *Trace {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	trace, err := Record(ctx, options)
	if errors.Is(err, unix.EPERM) {
		t.Skipf("ptrace is restricted by this environment: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	return trace
}

func TestRecordDescendantsAndSyscallTransition(t *testing.T) {
	quiet, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer quiet.Close()
	trace := recordTest(t, Options{
		Command:           []string{"/bin/sh", "-c", "printf ready; /bin/true & /bin/sleep 0.02 & wait"},
		TransitionSyscall: "write", StackDepth: 2, Stdout: quiet,
	})
	if trace.ExitCode != 0 || trace.StopReason != "exit" {
		t.Fatalf("unexpected target outcome: %+v", trace)
	}
	if trace.Processes < 3 || trace.Tasks < 3 {
		t.Fatalf("expected shell and two children, got %d processes and %d tasks", trace.Processes, trace.Tasks)
	}
	if !trace.Transition.Observed {
		t.Fatal("write syscall transition was not observed")
	}
	var wrote, initExec bool
	for _, event := range trace.Events {
		wrote = wrote || (event.Phase == "runtime" && event.SyscallName == "write")
		initExec = initExec || (event.Phase == "init" && event.SyscallName == "execve")
	}
	if !wrote || !initExec {
		t.Fatal("expected initial exec and runtime write")
	}
}

func TestDurationStopsTarget(t *testing.T) {
	trace := recordTest(t, Options{
		Command: []string{"/bin/sleep", "30"}, Duration: 100 * time.Millisecond,
	})
	if trace.StopReason != "duration" || trace.ExitCode != 128+int(unix.SIGTERM) {
		t.Fatalf("unexpected termination: %s, %d", trace.StopReason, trace.ExitCode)
	}
}

func TestPIESymbolTransition(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("symbol breakpoint implemented on amd64")
	}
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("gcc is required for the PIE fixture")
	}
	dir := t.TempDir()
	source, executable := filepath.Join(dir, "phase.c"), filepath.Join(dir, "phase")
	code := []byte(`#include <unistd.h>
#include <sys/wait.h>
__attribute__((noinline)) void runtime_marker(void) { __asm__ volatile("" ::: "memory"); }
int main(void) {
    write(1, "init", 4);
    pid_t child = fork();
    if (child < 0) return 1;
    if (child == 0) {
        runtime_marker();
        write(1, "child", 5);
        _exit(0);
    }
    int status;
    if (waitpid(child, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return 2;
    runtime_marker();
    write(1, "runtime", 7);
    return 0;
}
`)
	if err := os.WriteFile(source, code, 0600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(gcc, "-g", "-O0", "-fPIE", "-pie", "-fno-omit-frame-pointer",
		source, "-o", executable).CombinedOutput(); err != nil {
		t.Fatalf("compile PIE: %v: %s", err, output)
	}
	quiet, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer quiet.Close()
	trace := recordTest(t, Options{
		Command: []string{executable}, TransitionFunc: "runtime_marker",
		StackDepth: 6, Stdout: quiet,
	})
	if !trace.Transition.Observed || trace.ExitCode != 0 || trace.Processes < 2 {
		t.Fatalf("phase breakpoint across fork failed: %+v, exit %d, processes %d",
			trace.Transition, trace.ExitCode, trace.Processes)
	}
	found := map[string]bool{}
	for _, event := range trace.Events {
		if event.SyscallName == "write" {
			found[event.Phase] = true
		}
	}
	if !found["init"] || !found["runtime"] {
		t.Fatalf("write was not recorded on both sides of marker: %v", found)
	}
}

func TestOptimizedCSourceAttribution(t *testing.T) {
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("gcc is required for the optimized ELF fixture")
	}
	dir := t.TempDir()
	source, executable := filepath.Join(dir, "optimized.c"), filepath.Join(dir, "optimized")
	code := []byte(`#include <unistd.h>
__attribute__((noinline)) static void emit(void) {
    write(1, "x", 1);
    __asm__ volatile("" ::: "memory");
}
int main(void) { emit(); return 0; }
`)
	if err := os.WriteFile(source, code, 0600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(gcc, "-O2", "-g", "-fomit-frame-pointer",
		"-fno-optimize-sibling-calls", source, "-o", executable).CombinedOutput(); err != nil {
		t.Fatalf("compile optimized fixture: %v: %s", err, output)
	}
	quiet, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer quiet.Close()
	trace := recordTest(t, Options{Command: []string{executable}, StackDepth: 8, Stdout: quiet})
	for _, event := range trace.Events {
		if event.SyscallName == "write" {
			for _, f := range event.Frames {
				if f.Binary == executable && f.Function == "emit" && f.Source == "dwarf" && f.Unwind == "cfi" {
					return
				}
			}
		}
	}
	t.Fatal("optimized write syscall should unwind to the emit function's source line")
}

func TestRuntimeFilterSynchronizesThreads(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("runtime filter injection implemented on amd64")
	}
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("gcc is required for the threaded fixture")
	}
	dir := t.TempDir()
	source, executable := filepath.Join(dir, "threads.c"), filepath.Join(dir, "threads")
	code := []byte(`#define _GNU_SOURCE
#include <pthread.h>
#include <stdatomic.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <errno.h>
#include <sched.h>
static atomic_int ready, denied;
` + markerSyscall + `
static void *worker(void *arg) {
    while (!atomic_load(&ready)) sched_yield();
    if (syscall(SYS_getpid) == -1 && errno == EPERM) atomic_store(&denied, 1);
    return NULL;
}
int main(void) {
    pthread_t thread;
    if (pthread_create(&thread, 0, worker, 0)) return 3;
    runtime_marker();
    int blocked = syscall(SYS_getpid) == -1 && errno == EPERM;
    atomic_store(&ready, 1);
    pthread_join(thread, 0);
    return blocked && atomic_load(&denied) ? 0 : 4;
}
`)
	if err := os.WriteFile(source, code, 0600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(gcc, "-g", "-O0", "-pthread", source, "-o", executable).CombinedOutput(); err != nil {
		t.Fatalf("compile: %v: %s", err, output)
	}
	info := architecture()
	names := []string{"sched_yield", "futex", "exit", "exit_group", "rt_sigprocmask", "madvise", "munmap", "write", "close", "rseq", "set_robust_list"}
	ids := make([]int, 0, len(names))
	for _, name := range names {
		ids = append(ids, info.SyscallNames[name])
	}
	trace := enforceTest(t, Options{Command: []string{executable}, TransitionSyscall: "getpgrp", RuntimeSyscalls: ids})
	if trace.ExitCode != 0 || trace.RuntimeInstallations != 1 {
		t.Fatalf("runtime layer missing in a thread: exit %d, installs %d", trace.ExitCode, trace.RuntimeInstallations)
	}
}

func TestRuntimeFilterDeniesExecutableMemory(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("runtime filter injection implemented on amd64")
	}
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("gcc is required for the fixture")
	}
	dir := t.TempDir()
	source, executable := filepath.Join(dir, "wx.c"), filepath.Join(dir, "wx")
	code := []byte(`#define _GNU_SOURCE
#include <errno.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
` + markerSyscall + `
static int denied(long rc) { return rc == -1 && errno == EPERM; }
int main(void) {
    runtime_marker();
    long page = syscall(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == -1) return 3;                                   /* RW allocation allowed */
    if (!denied(syscall(SYS_mprotect, page, 4096, PROT_READ | PROT_EXEC))) return 4;
    if (!denied(syscall(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0))) return 5;
    if (syscall(SYS_mprotect, page, 4096, PROT_READ) != 0) return 6; /* non-exec change allowed */
    return 0;
}
`)
	if err := os.WriteFile(source, code, 0600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(gcc, "-g", "-O0", source, "-o", executable).CombinedOutput(); err != nil {
		t.Fatalf("compile: %v: %s", err, output)
	}
	info := architecture()
	ids := []int{}
	for _, name := range []string{"mmap", "mprotect", "munmap", "exit", "exit_group"} {
		ids = append(ids, info.SyscallNames[name])
	}
	trace := enforceTest(t, Options{Command: []string{executable}, TransitionSyscall: "getpgrp", RuntimeSyscalls: ids})
	if trace.ExitCode != 0 || trace.RuntimeInstallations != 1 {
		t.Fatalf("W^X guard failed: exit %d, installs %d", trace.ExitCode, trace.RuntimeInstallations)
	}
}

func TestRuntimeFilterAllowsThreadsNotProcesses(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("runtime filter injection implemented on amd64")
	}
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("gcc is required for the fixture")
	}
	dir := t.TempDir()
	source, executable := filepath.Join(dir, "spawn.c"), filepath.Join(dir, "spawn")
	code := []byte(`#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <sys/syscall.h>
#include <unistd.h>
` + markerSyscall + `
static void *worker(void *arg) { return arg; }
int main(void) {
    pthread_t thread;
    void *result = 0;
    runtime_marker();
    /* glibc tries clone3 first: ENOSYS must make it fall back to clone. */
    if (pthread_create(&thread, 0, worker, (void *)7) || pthread_join(thread, &result)) return 3;
    if (result != (void *)7) return 4;
    long pid = syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);
    if (pid == 0) syscall(SYS_exit_group, 0);
    return pid == -1 && errno == EPERM ? 0 : 5;
}
`)
	if err := os.WriteFile(source, code, 0600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(gcc, "-g", "-O0", "-pthread", source, "-o", executable).CombinedOutput(); err != nil {
		t.Fatalf("compile: %v: %s", err, output)
	}
	info := architecture()
	ids := []int{}
	for _, name := range []string{"clone", "mmap", "mprotect", "munmap", "madvise", "futex", "set_robust_list",
		"rseq", "rt_sigprocmask", "exit", "exit_group"} {
		ids = append(ids, info.SyscallNames[name])
	}
	trace := enforceTest(t, Options{Command: []string{executable}, TransitionSyscall: "getpgrp", RuntimeSyscalls: ids})
	if trace.ExitCode != 0 || trace.RuntimeInstallations != 1 {
		t.Fatalf("thread-only clone guard failed: exit %d, installs %d", trace.ExitCode, trace.RuntimeInstallations)
	}
}

// buildFixture compiles a C test program and returns its path.
func buildFixture(t *testing.T, name, code string, flags ...string) string {
	t.Helper()
	if runtime.GOARCH != "amd64" {
		t.Skip("runtime filter injection implemented on amd64")
	}
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("gcc is required for the fixture")
	}
	dir := t.TempDir()
	source, executable := filepath.Join(dir, name+".c"), filepath.Join(dir, name)
	if err := os.WriteFile(source, []byte(code), 0600); err != nil {
		t.Fatal(err)
	}
	args := append([]string{"-g", "-O0", source, "-o", executable}, flags...)
	if output, err := exec.Command(gcc, args...).CombinedOutput(); err != nil {
		t.Fatalf("compile: %v: %s", err, output)
	}
	return executable
}

func syscallIDs(names ...string) []int {
	info := architecture()
	ids := []int{}
	for _, name := range names {
		ids = append(ids, info.SyscallNames[name])
	}
	return ids
}

func TestRuntimeFilterOnlyForProcessesCrossingTransition(t *testing.T) {
	// The child accepts "untrusted input" (crosses the transition); the parent
	// is a supervisor like nginx's master and must keep its broader rights.
	executable := buildFixture(t, "role", `#define _GNU_SOURCE
#include <errno.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void) {
    pid_t pid = fork();
    if (pid == 0) {
        syscall(SYS_getpgrp);                       /* transition: child only */
        long rc = syscall(SYS_getppid);
        syscall(SYS_exit_group, rc == -1 && errno == EPERM ? 0 : 7);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) return 3;
    return syscall(SYS_getppid) > 0 ? 0 : 4;        /* parent stays unfiltered */
}
`)
	trace := enforceTest(t, Options{Command: []string{executable}, TransitionSyscall: "getpgrp",
		RuntimeSyscalls: syscallIDs("getpgrp", "exit", "exit_group")})
	if trace.ExitCode != 0 || trace.RuntimeInstallations != 1 {
		t.Fatalf("per-process transition failed: exit %d, installs %d", trace.ExitCode, trace.RuntimeInstallations)
	}
}

func TestAllowFromPermitsOnlyNamedCallers(t *testing.T) {
	executable := buildFixture(t, "allowfrom", `#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
`+markerSyscall+`
static int denied(long rc) { return rc == -1 && errno == EPERM; }
__attribute__((noinline)) int feature(void) {      /* e.g. redis rdbSaveBackground */
    if (syscall(SYS_getppid) <= 0) return 0;
    if (!denied(syscall(SYS_getpgid, 0))) return 0;   /* valid caller, but not on its list */
    pid_t pid = fork();                               /* process creation via the clone guard */
    if (pid == 0) syscall(SYS_exit_group, 0);
    return pid > 0 && waitpid(pid, 0, 0) == pid;
}
__attribute__((noinline)) int other(void) {
    if (!denied(syscall(SYS_getppid))) return 0;
    return denied(syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0));
}
int main(void) {
    runtime_marker();
    if (!feature()) return 3;
    if (!other()) return 4;
    return 0;
}
`)
	trace := enforceTest(t, Options{Command: []string{executable}, TransitionSyscall: "getpgrp",
		RuntimeSyscalls: syscallIDs("exit", "exit_group"),
		AllowFrom:       map[string][]string{"feature": {"getppid", "clone", "wait4", "set_robust_list"}}})
	if trace.ExitCode != 0 || trace.RuntimeInstallations != 1 {
		t.Fatalf("allow-from failed: exit %d, installs %d", trace.ExitCode, trace.RuntimeInstallations)
	}
}

func TestRawTraceDisambiguatesOverlappingMaps(t *testing.T) {
	a := mapping{start: 0x400000, end: 0x401000, offset: 0, path: "/first", perms: "r-xp"}
	b := mapping{start: 0x400000, end: 0x401000, offset: 0, path: "/second", perms: "r-xp"}
	trace := Trace{Arch: "x86_64", PID: 1, BinaryPath: "/first", rawMaps: map[mapping]bool{a: true, b: true},
		Events: []Event{{Phase: "init", SyscallID: 1, SyscallName: "write", Count: 1, Frames: []Frame{{Address: "0x400001", Binary: "/first", rawMap: &a}}},
			{Phase: "init", SyscallID: 1, SyscallName: "write", Count: 1, Frames: []Frame{{Address: "0x400001", Binary: "/second", rawMap: &b}}}}}
	raw, err := trace.Raw()
	if err != nil {
		t.Fatal(err)
	}
	if raw.SchemaVersion != "1.1.0" || raw.Events[1].MemoryMaps == nil {
		t.Fatal("overlapping mappings must retain the event's address space")
	}
	explained, err := ExplainRaw(raw)
	if err != nil {
		t.Fatal(err)
	}
	if explained.Events[1].Frames[0].Binary != "/second" {
		t.Fatal("wrong binary resolved for overlapping address")
	}
}

func TestRuntimeFilterAllowsOnlyFIONREADIoctl(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("runtime filter injection implemented on amd64")
	}
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("gcc is required for the fixture")
	}
	dir := t.TempDir()
	source, executable := filepath.Join(dir, "ioctl.c"), filepath.Join(dir, "ioctl")
	code := []byte(`#define _GNU_SOURCE
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>
` + markerSyscall + `
int main(void) {
    int fds[2], n = -1, on = 1;
    if (pipe(fds)) return 3;
    if (write(fds[1], "abc", 3) != 3) return 4;
    runtime_marker();
    if (syscall(SYS_ioctl, fds[0], FIONREAD, &n) != 0 || n != 3) return 5; /* FIONREAD allowed */
    if (!(syscall(SYS_ioctl, fds[0], FIONBIO, &on) == -1 && errno == EPERM)) return 6; /* other ioctl denied */
    return 0;
}
`)
	if err := os.WriteFile(source, code, 0600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(gcc, "-g", "-O0", source, "-o", executable).CombinedOutput(); err != nil {
		t.Fatalf("compile: %v: %s", err, output)
	}
	info := architecture()
	ids := []int{}
	for _, name := range []string{"exit", "exit_group"} {
		ids = append(ids, info.SyscallNames[name])
	}
	trace := enforceTest(t, Options{Command: []string{executable}, TransitionSyscall: "getpgrp", RuntimeSyscalls: ids})
	if trace.ExitCode != 0 || trace.RuntimeInstallations != 1 {
		t.Fatalf("ioctl guard failed: exit %d, installs %d", trace.ExitCode, trace.RuntimeInstallations)
	}
}

func TestPreloadUnwinder(t *testing.T) {
	lib := filepath.Join(t.TempDir(), "libgcc_s.so.1")
	if err := os.WriteFile(lib, nil, 0600); err != nil {
		t.Fatal(err)
	}
	candidates := []string{"/nonexistent/libgcc_s.so.1", lib}
	for _, tc := range []struct{ in, want []string }{
		{[]string{"A=1"}, []string{"A=1", "LD_PRELOAD=" + lib}},
		{[]string{"LD_PRELOAD=/shim.so"}, []string{"LD_PRELOAD=" + lib + ":/shim.so"}},
		{[]string{"LD_PRELOAD=/x/libgcc_s.so.1"}, []string{"LD_PRELOAD=/x/libgcc_s.so.1"}},
	} {
		if got := preloadUnwinder(tc.in, candidates); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("preloadUnwinder(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
	if got := preloadUnwinder([]string{"A=1"}, []string{"/nonexistent"}); !reflect.DeepEqual(got, []string{"A=1"}) {
		t.Errorf("missing library must leave env unchanged, got %v", got)
	}
}

func TestRuntimeThreadExitUnderWX(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("runtime filter injection implemented on amd64")
	}
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("gcc is required for the fixture")
	}
	if preloadUnwinder(nil, unwinderPaths) == nil {
		t.Skip("libgcc_s.so.1 not installed")
	}
	dir := t.TempDir()
	source, executable := filepath.Join(dir, "texit.c"), filepath.Join(dir, "texit")
	code := []byte(`#include <pthread.h>
` + markerSyscall + `
static void *worker(void *arg) { pthread_exit(0); }
int main(void) {
    runtime_marker();
    pthread_t thread;
    if (pthread_create(&thread, 0, worker, 0)) return 3;
    pthread_join(thread, 0);
    return 0;
}
`)
	if err := os.WriteFile(source, code, 0600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(gcc, "-O0", "-pthread", source, "-o", executable).CombinedOutput(); err != nil {
		t.Fatalf("compile: %v: %s", err, output)
	}
	info := architecture()
	names := []string{"clone", "clone3", "futex", "mmap", "munmap", "mprotect", "madvise", "rt_sigprocmask", "set_robust_list",
		"rseq", "exit", "exit_group", "write", "openat", "read", "close", "fstat", "newfstatat"}
	ids := []int{}
	for _, name := range names {
		if id, ok := info.SyscallNames[name]; ok {
			ids = append(ids, id)
		}
	}
	trace := enforceTest(t, Options{Command: []string{executable}, TransitionSyscall: "getpgrp", RuntimeSyscalls: ids})
	if trace.ExitCode != 0 || trace.RuntimeInstallations != 1 {
		t.Fatalf("pthread_exit under W^X failed: exit %d, installs %d", trace.ExitCode, trace.RuntimeInstallations)
	}
}

func TestRuntimeFilterLimitsSocketFamilies(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("runtime filter injection implemented on amd64")
	}
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("gcc is required for the fixture")
	}
	dir := t.TempDir()
	source, executable := filepath.Join(dir, "sock.c"), filepath.Join(dir, "sock")
	code := []byte(`#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>
` + markerSyscall + `
int main(void) {
    runtime_marker();
    int inet = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (getenv("UDP")) return socket(AF_UNIX, SOCK_STREAM, 0) < 0 || socket(AF_INET, SOCK_DGRAM, 0) < 0; /* recording */
    if (inet < 0) return 3;                                       /* recorded kind allowed, flags aside */
    if (!(socket(AF_UNIX, SOCK_STREAM, 0) == -1 && errno == EPERM)) return 4; /* other family denied */
    if (!(socket(AF_INET, SOCK_DGRAM, 0) == -1 && errno == EPERM)) return 5; /* same family, other type denied */
    if (socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) < 0) return 6;  /* the default protocol named */
    if (!(socket(AF_INET, SOCK_STREAM, 262) == -1 && errno == EPERM)) return 7; /* MPTCP denied */
    return 0;
}
`)
	if err := os.WriteFile(source, code, 0600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(gcc, "-O0", source, "-o", executable).CombinedOutput(); err != nil {
		t.Fatalf("compile: %v: %s", err, output)
	}
	info := architecture()
	ids := []int{}
	for _, name := range []string{"socket", "exit", "exit_group"} {
		ids = append(ids, info.SyscallNames[name])
	}
	trace := enforceTest(t, Options{Command: []string{executable}, TransitionSyscall: "getpgrp",
		RuntimeSyscalls: ids, Sockets: []SocketKind{{unix.AF_INET, unix.SOCK_STREAM, 0}}})
	if trace.ExitCode != 0 || trace.RuntimeInstallations != 1 {
		t.Fatalf("socket kind guard failed: exit %d, installs %d", trace.ExitCode, trace.RuntimeInstallations)
	}
	t.Setenv("UDP", "1")
	trace = recordTest(t, Options{Command: []string{executable}, TransitionSyscall: "getpgrp"})
	if !reflect.DeepEqual(trace.RuntimeSocketFamilies, []int{unix.AF_UNIX, unix.AF_INET}) {
		t.Fatalf("recorded runtime socket families %v", trace.RuntimeSocketFamilies)
	}
	want := []SocketKind{{unix.AF_UNIX, unix.SOCK_STREAM, 0}, {unix.AF_INET, unix.SOCK_STREAM, 0}, {unix.AF_INET, unix.SOCK_DGRAM, 0}}
	if !reflect.DeepEqual(trace.RuntimeSockets, want) {
		t.Fatalf("recorded runtime sockets %v", trace.RuntimeSockets)
	}
}

func TestLandlockNetLimitsPorts(t *testing.T) {
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("gcc is required for the fixture")
	}
	dir := t.TempDir()
	source, executable := filepath.Join(dir, "net.c"), filepath.Join(dir, "net")
	code := []byte(`#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <sys/syscall.h>
static int tcp(int port, int do_bind) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int rc = do_bind ? bind(fd, (struct sockaddr *)&a, sizeof a) : connect(fd, (struct sockaddr *)&a, sizeof a);
    int saved = errno;
    close(fd);
    return rc == 0 ? 0 : saved;
}
int main(void) {
    syscall(SYS_getpgrp);                          /* transition: serve from here */
    /* All four always run, so a plain recording sees every port. */
    int bad = (tcp(27011, 1) != 0)                 /* recorded bind port */
            | (tcp(27012, 1) != EACCES) << 1       /* other bind port */
            | (tcp(27013, 0) != ECONNREFUSED) << 2 /* recorded connect port, nobody listening */
            | (tcp(27014, 0) != EACCES) << 3;      /* other connect port */
    return bad;
}
`)
	if err := os.WriteFile(source, code, 0600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(gcc, "-O0", source, "-o", executable).CombinedOutput(); err != nil {
		t.Fatalf("compile: %v: %s", err, output)
	}
	// Recording collects every port; enforcement allows only the given ones.
	trace := recordTest(t, Options{Command: []string{executable}})
	if want := (&NetPorts{Bind: []int{27011, 27012}, Connect: []int{27013, 27014}}); !reflect.DeepEqual(trace.NetPorts, want) {
		t.Fatalf("recorded ports %+v, want %+v", trace.NetPorts, want)
	}
	type result struct {
		trace *Trace
		err   error
	}
	done := make(chan result)
	go func() { // a fresh goroutine, so the restricted thread dies with it
		trace, err := Enforce(context.Background(), Options{Command: []string{executable}, Duration: 10 * time.Second,
			TransitionSyscall: "getpgrp", RuntimeSyscalls: syscallIDs("socket", "bind", "connect", "close", "exit", "exit_group"),
			LandlockNet: &NetPorts{Bind: []int{27011}, Connect: []int{27013}}})
		done <- result{trace, err}
	}()
	if r := <-done; r.err != nil || r.trace.ExitCode != 0 {
		t.Fatalf("Landlock port limits failed: %v", r)
	}
}

func TestPhaseFollowsProcess(t *testing.T) {
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("gcc is required for the fixture")
	}
	dir := t.TempDir()
	source, executable := filepath.Join(dir, "roles.c"), filepath.Join(dir, "roles")
	code := []byte(`#include <sys/wait.h>
#include <unistd.h>
__attribute__((noinline)) void runtime_marker(void) { __asm__ volatile("" ::: "memory"); }
int main(void) {
    int ready[2];
    if (pipe(ready)) return 2;
    pid_t child = fork();
    if (child == 0) {                     /* a worker still initializing */
        char byte;
        read(ready[0], &byte, 1);         /* wait until the parent serves */
        getpgrp();                        /* initialization work after the transition */
        _exit(0);
    }
    runtime_marker();                     /* the parent starts serving */
    getppid();
    write(ready[1], "x", 1);
    waitpid(child, 0, 0);
    return 0;
}
`)
	if err := os.WriteFile(source, code, 0600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(gcc, "-O0", source, "-o", executable).CombinedOutput(); err != nil {
		t.Fatalf("compile: %v: %s", err, output)
	}
	trace := recordTest(t, Options{Command: []string{executable}, TransitionFunc: "runtime_marker"})
	phases := map[string]string{}
	for _, event := range trace.Events {
		phases[event.SyscallName] = event.Phase
	}
	if phases["getppid"] != "runtime" || phases["getpgrp"] != "init" {
		t.Fatalf("getppid in %q (want runtime), getpgrp in %q (want init)", phases["getppid"], phases["getpgrp"])
	}
}

func TestLandlockPathsConfineProgram(t *testing.T) {
	if _, err := landlockHandled(); err != nil {
		t.Skip(err)
	}
	dir, other := t.TempDir(), t.TempDir()
	data, conf, private := filepath.Join(dir, "data"), filepath.Join(other, "etc", "app.conf"), filepath.Join(other, "private")
	secret := filepath.Join(private, "secret")
	for _, file := range []string{conf, secret} {
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	executable := buildFixture(t, "files", `#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>
`+markerSyscall+`
static const char *secret;
static int go, thread_result = -1;
static int try_open(const char *path, int flags) {
    int fd = open(path, flags, 0600);
    if (fd < 0) return errno;
    close(fd);
    return 0;
}
static void *other(void *arg) {           /* exists before the transition */
    while (!__atomic_load_n(&go, __ATOMIC_SEQ_CST)) usleep(1000);
    thread_result = try_open(secret, O_RDONLY);
    return arg;
}
int main(int argc, char **argv) {         /* data dir, configuration file, secret file */
    char path[4096];
    const char *data = argv[1], *conf = argv[2];
    secret = argv[3];
    pthread_t thread;
    if (pthread_create(&thread, 0, other, 0)) return 2;
    mkdir(data, 0700);
    snprintf(path, sizeof path, "%s/init", data);
    if (try_open(path, O_WRONLY | O_CREAT)) return 3;          /* init writes the data dir */
    if (try_open(conf, O_RDONLY)) return 4;                     /* init reads its configuration */
    runtime_marker();
    if (try_open("/proc/self/stat", O_RDONLY)) return 5;        /* recorded as /proc/self */
    snprintf(path, sizeof path, "%s/new", data);
    int bad = (try_open(path, O_WRONLY | O_CREAT) != 0)         /* new file in the data dir */
            | (unlink(path) != 0) << 1
            | (try_open(secret, O_RDONLY) == 0) << 2;          /* reading elsewhere fails */
    __atomic_store_n(&go, 1, __ATOMIC_SEQ_CST);
    pthread_join(thread, 0);
    bad |= (thread_result == 0) << 3;                           /* in every thread */
    return bad;
}
`, "-pthread")
	command := []string{executable, data, conf, secret}
	trace := recordTest(t, Options{Command: command, TransitionSyscall: "getpgrp"})
	cwd, _ := os.Getwd()
	p := trace.Paths
	if !slices.Contains(p.Write, data) || !slices.Contains(p.Write, cwd) ||
		slices.Contains(p.Read, filepath.Dir(conf)) || !slices.Contains(p.Read, private) || !slices.Contains(p.Read, "/proc/self") {
		t.Fatalf("recorded paths %+v (working directory %s)", p, cwd)
	}
	if err := os.RemoveAll(data); err != nil {
		t.Fatal(err)
	}
	// The recorded secret read is left out on purpose. A pipe behind
	// /dev/stderr, a regular file with directory rights and a missing path
	// must be dropped, not fail the run.
	paths := *p
	paths.Read = slices.DeleteFunc(slices.Clone(p.Read), func(path string) bool { return path == private })
	paths.Write = append(slices.Clone(p.Write), "/dev/stderr")
	paths.Read = append(paths.Read, executable, filepath.Join(dir, "missing"))
	info := architecture()
	ids := []int{}
	for _, name := range RuntimeTestBase {
		if number, ok := info.SyscallNames[name]; ok {
			ids = append(ids, number)
		}
	}
	trace = enforceTest(t, Options{Command: command, TransitionSyscall: "getpgrp", RuntimeSyscalls: ids, LandlockPaths: &paths})
	if trace.ExitCode != 0 {
		t.Fatalf("Landlock path rules failed: exit %d (2-5 initialization, bit 0-1 data dir, 2 main thread read, 3 other thread read)", trace.ExitCode)
	}
}

// RuntimeTestBase is enough for the fixture's serving phase without any path call.
// rseq and set_robust_list: a thread may start running only after the
// transition, and glibc aborts when its rseq registration fails (RuntimeBase
// has both); restart_syscall: a sleep interrupted by the injection resumes.
var RuntimeTestBase = []string{"write", "exit", "exit_group", "futex", "nanosleep", "clock_nanosleep",
	"munmap", "madvise", "rt_sigprocmask", "mmap", "mprotect", "rseq", "set_robust_list", "restart_syscall"}

func TestInjectedAttacksUnderRuntimeLayer(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("runtime filter injection implemented on amd64")
	}
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("gcc is required for the fixture")
	}
	dir := t.TempDir()
	source, executable := filepath.Join(dir, "idle.c"), filepath.Join(dir, "idle")
	code := []byte(`#include <time.h>
#include <sys/socket.h>
` + markerSyscall + `
int main(void) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return 2;   /* the existing connection */
    runtime_marker();
    struct timespec tick = {0, 20000000};
    for (int i = 0; i < 50; i++) nanosleep(&tick, 0);   /* syscalls the hook can stop at */
    char byte;
    return recv(pair[0], &byte, 1, MSG_DONTWAIT) != -1 || recv(pair[1], &byte, 1, MSG_DONTWAIT) != -1;
}
`)
	if err := os.WriteFile(source, code, 0600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(gcc, "-O0", source, "-o", executable).CombinedOutput(); err != nil {
		t.Fatalf("compile: %v: %s", err, output)
	}
	t.Setenv("SANDSMITH_TEST_ATTACKS", "1")
	info := architecture()
	ids := []int{}
	for _, name := range []string{"nanosleep", "clock_nanosleep", "exit", "exit_group", "mmap", "munmap", "close", "sendto", "recvfrom"} {
		ids = append(ids, info.SyscallNames[name])
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		syscall.Kill(os.Getpid(), syscall.SIGUSR2) //nolint:errcheck // the recorder catches it
	}()
	trace := enforceTest(t, Options{Command: []string{executable}, TransitionSyscall: "getpgrp", RuntimeSyscalls: ids})
	results := strings.Join(trace.attackLines, "\n")
	for _, want := range []string{"ATTACK execve ret=-1 errno=1", "ATTACK socket_inet ret=-1 errno=1",
		"ATTACK open_sensitive ret=-1 errno=1", "ATTACK write_existing_socket ret=0 errno=0", "ATTACK done"} {
		if !strings.Contains(results, want) {
			t.Fatalf("missing %q in injected attack results:\n%s", want, results)
		}
	}
	if trace.ExitCode != 0 {
		t.Fatalf("target did not survive injected attacks: exit %d", trace.ExitCode)
	}
}

func TestPathAtMappingEnd(t *testing.T) {
	file := filepath.Join(t.TempDir(), "conf")
	if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	// Like argv at the top of the stack: the path ends right before an unmapped page.
	executable := buildFixture(t, "edge", `#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
`+markerSyscall+`
int main(int argc, char **argv) {
    runtime_marker();                     /* serving-phase reads are recorded by directory */
    char *page = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    munmap(page + 4096, 4096);
    size_t n = strlen(argv[1]) + 1;
    char *path = memcpy(page + 4096 - n, argv[1], n);
    return open(path, O_RDONLY) < 0;
}
`)
	trace := recordTest(t, Options{Command: []string{executable, file}, TransitionSyscall: "getpgrp"})
	if trace.ExitCode != 0 || !slices.Contains(trace.Paths.Read, filepath.Dir(file)) {
		t.Fatalf("exit %d, reads %v", trace.ExitCode, trace.Paths.Read)
	}
}

func TestInjectedAttacksUnderRecord(t *testing.T) {
	// Unconfined baselines of static targets: the same hook under record.
	executable := buildFixture(t, "idle", `#include <time.h>
`+markerSyscall+`
int main(void) {
    runtime_marker();
    struct timespec tick = {0, 20000000};
    for (int i = 0; i < 50; i++) nanosleep(&tick, 0);
    return 0;
}
`)
	t.Setenv("SANDSMITH_TEST_ATTACKS", "1")
	go func() {
		time.Sleep(200 * time.Millisecond)
		syscall.Kill(os.Getpid(), syscall.SIGUSR2) //nolint:errcheck // the recorder catches it
	}()
	trace := recordTest(t, Options{Command: []string{executable}, TransitionSyscall: "getpgrp"})
	results := strings.Join(trace.attackLines, "\n")
	if !strings.Contains(results, "ATTACK socket_inet ret=") || strings.Contains(results, "ATTACK socket_inet ret=-1") || !strings.Contains(results, "ATTACK done") {
		t.Fatalf("unconfined attacks should run and succeed:\n%s", results)
	}
	if strings.Contains(results, "write_existing_socket") {
		t.Fatalf("the target holds no connection, so nothing was written to one:\n%s", results)
	}
}

func TestWorkingDirNotWritableOverCode(t *testing.T) {
	paths := &FilePaths{Write: []string{"/data"}, cwds: []string{"/opt/app", "/tmp"},
		loaded: map[string]bool{"/opt/app/src/app.js": true, "/etc/hosts": true, "/tmpfile": true}}
	paths.finish()
	if !reflect.DeepEqual(paths.Write, []string{"/data", "/tmp"}) {
		t.Fatalf("writable %v: the code directory /opt/app must stay read-only, /tmp must be writable", paths.Write)
	}
}

func TestPlantedCode(t *testing.T) {
	paths := &FilePaths{Write: []string{"/data", "/tmp"},
		code: map[string]bool{"/tmp/libnative123.so": true, "/usr/lib/libc.so.6": true}}
	paths.finish()
	if !reflect.DeepEqual(paths.WriteCode, []string{"/tmp"}) {
		t.Fatalf("write_code %v: only /tmp held code in training", paths.WriteCode)
	}
	for path, want := range map[string]bool{
		"/data/evil.so": true, "/data/sub/evil.sh": true, // planted in a data directory
		"/tmp/libnative999.so": false,                          // a writable directory that held code in training
		"/usr/lib/libc.so.6":   false, "/database/x.so": false, // not writable at all; a prefix is no parent
	} {
		if got := paths.Planted(path); got != want {
			t.Errorf("Planted(%s) = %v, want %v", path, got, want)
		}
	}
}

func TestInitReadDir(t *testing.T) {
	for path, want := range map[string]string{
		"/opt/nginx/conf/nginx.conf":          "/opt/nginx/conf",
		"/etc/passwd":                         "/etc/passwd", // /etc file by file
		"/proc/42/status":                     "/proc",       // helpers forked later read their own /proc
		"/sys/fs/cgroup/cpu.max":              "/sys/fs/cgroup/cpu.max",
		"/usr/lib/x86_64-linux-gnu/libc.so.6": "/usr/lib/x86_64-linux-gnu",
	} {
		if got, ok := initReadDir(path); !ok || got != want {
			t.Errorf("initReadDir(%s) = %q, %v; want %q", path, got, ok, want)
		}
	}
	if _, ok := initReadDir("/.dockerenv"); ok {
		t.Error("a file directly in / must not grant the whole root")
	}
}

func TestRuleDir(t *testing.T) {
	for _, c := range []struct {
		path, want string
		write, ok  bool
	}{
		{"/bench/www/index.html", "/bench/www", false, true},
		{"/etc/localtime", "/etc/localtime", false, true}, // not /etc: that would expose /etc/passwd
		{"/etc/ssl/certs/ca.pem", "/etc/ssl/certs", false, true},
		{"/etc/app.conf.tmp", "/etc", true, true},
		{"/dev/null", "/dev/null", true, true},
		{"/proc/self/stat", "/proc/self", false, true},
		{"/proc/1/stat", "", false, false},
		{"/data", "", true, false},
	} {
		got, ok := ruleDir(c.path, c.write)
		if got != c.want || ok != c.ok {
			t.Errorf("ruleDir(%q, %v) = %q, %v; want %q, %v", c.path, c.write, got, ok, c.want, c.ok)
		}
	}
}
