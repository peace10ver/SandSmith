//go:build linux && (amd64 || arm64)

package recorder

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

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
__attribute__((noinline)) void runtime_marker(void) { __asm__ volatile("" ::: "memory"); }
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
	names := []string{"sched_yield", "futex", "exit", "exit_group", "rt_sigprocmask", "madvise", "munmap", "write", "close"}
	ids := make([]int, 0, len(names))
	for _, name := range names {
		ids = append(ids, info.SyscallNames[name])
	}
	trace := recordTest(t, Options{Command: []string{executable}, TransitionFunc: "runtime_marker", RuntimeSyscalls: ids})
	if trace.ExitCode != 0 || trace.RuntimeInstallations != 1 || trace.Tasks < 2 {
		t.Fatalf("runtime TSYNC failed: exit %d, installs %d, tasks %d", trace.ExitCode, trace.RuntimeInstallations, trace.Tasks)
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
__attribute__((noinline)) void runtime_marker(void) { __asm__ volatile("" ::: "memory"); }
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
	trace := recordTest(t, Options{Command: []string{executable}, TransitionFunc: "runtime_marker", RuntimeSyscalls: ids})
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
__attribute__((noinline)) void runtime_marker(void) { __asm__ volatile("" ::: "memory"); }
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
	trace := recordTest(t, Options{Command: []string{executable}, TransitionFunc: "runtime_marker", RuntimeSyscalls: ids})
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
	trace := recordTest(t, Options{Command: []string{executable}, TransitionSyscall: "getpgrp",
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
__attribute__((noinline)) void runtime_marker(void) { __asm__ volatile("" ::: "memory"); }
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
	trace := recordTest(t, Options{Command: []string{executable}, TransitionFunc: "runtime_marker",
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
