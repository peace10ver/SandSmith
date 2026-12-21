package profile

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/elastic/go-seccomp-bpf/arch"
	"sandsmith/internal/recorder"
)

//go:embed oci-base-syscalls.json
var ociBaseJSON []byte

// Additional syscalls the launcher itself needs (ptrace recording, the run
// helper, taking and serving the seccomp listener). Not added to runtime.
var launcherBase = []string{
	"pidfd_open", "pidfd_getfd", "process_vm_readv", "setpgid",
	"ptrace", "wait4", "waitid", "clone3", "getrandom", "getcwd", "getrlimit",
	"landlock_create_ruleset", "landlock_add_rule", "landlock_restrict_self",
	"prlimit64", "setrlimit", "gettimeofday", "madvise", "mremap", "eventfd2",
	"epoll_create1", "epoll_ctl", "epoll_pwait", "clock_gettime", "clock_nanosleep",
	"kill", "exit", "restart_syscall", "rseq", "getrusage", "poll", "ppoll",
	"setitimer", "getitimer", "getcpu", "uname", "sysinfo", "sched_getaffinity",
	"rt_sigreturn", "sigaltstack", "tgkill", "futex", "gettid", "getpid",
	"set_robust_list", "set_tid_address", "rt_sigaction", "rt_sigprocmask",
	"futex_waitv", "membarrier", "getppid", "getuid", "geteuid", "getgid",
	"getegid", "socketpair", "dup", "dup2", "dup3", "fstatfs", "lstat",
	"readlink", "readlinkat", "statx", "readv", "writev", "pread64", "pwrite64",
	"getdents64", "fcntl", "ioctl", "sched_yield", "prctl", "seccomp",
}

// RuntimeBase is always allowed in the serving phase. These calls act only on
// descriptors the process already holds or on its own memory, threads and
// clock, so they add no new capability (no new files, sockets, processes,
// privileges or executable memory). The launcher enforces the argument limits
// a plain Docker JSON cannot express: mmap/mprotect never executable, clone
// threads only. Dynamic recording misses these on rare paths: large
// allocations, contended locks, sendfile for Range, Go spawning OS threads,
// vectored writes when PostgreSQL extends a table file.
// Path-based calls (openat, mkdirat, unlinkat, truncate) stay out: they reach
// files the process does not hold yet.
var RuntimeBase = []string{
	"getdents64", // lists a directory fd already held (NATS JetStream store)
	"getcwd",     // reads its own working directory (redis error messages)
	"brk", "mmap", "munmap", "mremap", "madvise", "mprotect", "clone", "getrandom",
	"futex", "sched_yield", "gettid", "getpid", "rt_sigprocmask", "rt_sigreturn", "restart_syscall",
	"rseq", "set_robust_list", // a thread started while serving registers its own (glibc aborts if rseq fails)
	"sigaltstack", "tgkill", // new threads' signal stack (Go), signals to own threads (preemption, abort)
	"wait4", // reaping the process's own children, e.g. after an allowed BGSAVE fork
	"clock_gettime", "clock_nanosleep", "nanosleep", "gettimeofday",
	"read", "readv", "pread64", "preadv", "preadv2", "recvfrom", "recvmsg",
	"write", "writev", "pwrite64", "pwritev", "pwritev2", "sendto", "sendmsg", "sendfile",
	"fadvise64",          // page-cache hint on a held fd (PostgreSQL)
	"fsync", "fdatasync", // flush a held fd (PostgreSQL TRUNCATE, Redis BGSAVE)
	"fallocate",        // reserve space in a held fd (Prometheus cuts a head chunk file after minutes of samples)
	"getrusage",        // own CPU accounting (Redis INFO, PostgreSQL)
	"uname", "sysinfo", // system facts any process may read (Redis INFO, SORT; Docker's default allows both)
	"getuid", "geteuid", "getgid", "getegid", // its own identity
	"umask",         // its own file-creation mask; Landlock still decides where it may create files
	"pipe", "pipe2", // an anonymous pipe reaches nothing outside the process (Redis BGREWRITEAOF, Lua)
	"lseek", "fstat", "newfstatat", "fcntl", "close", "shutdown",
	"getsockopt", "setsockopt", "getsockname", "getpeername",
	"epoll_wait", "epoll_pwait", "epoll_ctl", "poll", "ppoll", "exit", "exit_group",
	"select", "pselect6", // poll's older form on held fds (Apache under load)
	"rt_sigaction", "timer_settime", "timer_gettime", // own signal handlers and timers (HAProxy under load)
}

// available drops names the architecture does not have (e.g. poll on arm64).
func available(info *arch.Info, names []string) []string {
	kept := []string{}
	for _, name := range names {
		if _, ok := info.SyscallNames[name]; ok {
			kept = append(kept, name)
		}
	}
	return kept
}

// ioURing runs file and socket operations that seccomp never sees: through a
// ring, a serving process that was denied socket() still opened a UDP socket
// and sent a packet (Landlock limits TCP only). Dropped unless allowed;
// libraries fall back to ordinary calls when io_uring_setup fails, as under
// Docker's default profile.
var ioURing = []string{"io_uring_setup", "io_uring_enter", "io_uring_register"}

func dropNames(policy *DockerProfile, names []string) {
	kept := policy.Syscalls[:0]
	for _, rule := range policy.Syscalls {
		rule.Names = slices.DeleteFunc(rule.Names, func(name string) bool { return slices.Contains(names, name) })
		if len(rule.Names) > 0 {
			kept = append(kept, rule)
		}
	}
	policy.Syscalls = kept
}

func BuildLayers(trace *recorder.Trace, extra []string, allowIOURing bool) (outer, runtime *DockerProfile, err error) {
	info, err := arch.GetInfo(trace.Arch)
	if err != nil {
		return nil, nil, err
	}
	runtime, err = Build(trace, "runtime", available(info, RuntimeBase))
	if err != nil {
		return nil, nil, err
	}
	runtime.LandlockNet, runtime.LandlockPaths = trace.NetPorts, trace.Paths
	var base struct {
		Names []string `json:"names"`
	}
	if err := json.Unmarshal(ociBaseJSON, &base); err != nil {
		return nil, nil, err
	}
	// Filters stack, so the outer layer must also allow every runtime-base call.
	// The reference OCI list contains calls specific to other architectures.
	names := available(info, append(append(base.Names, launcherBase...), RuntimeBase...))
	if trace.Paths != nil { // the launcher adds these for Landlock to judge; the outer layer must not stop them first
		names = append(names, available(info, recorder.LandlockPathCalls)...)
	}
	names = append(names, extra...)
	outer, err = Build(trace, "all", names)
	if err == nil && !allowIOURing {
		dropNames(outer, ioURing)
		dropNames(runtime, ioURing)
	}
	return outer, runtime, err
}

// CPolicy preserves the old Python exporter's linkable policy function.
func CPolicy(policy *DockerProfile) string {
	var out strings.Builder
	out.WriteString("/* SandSmith generated libseccomp policy. */\n#include <seccomp.h>\n#include <errno.h>\n\n#ifndef SCMP_ACT_KILL_PROCESS\n#define SCMP_ACT_KILL_PROCESS SCMP_ACT_KILL\n#endif\n\nint sandsmith_apply_seccomp(void) {\n    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL_PROCESS);\n    if (ctx == NULL) return -ENOMEM;\n    int rc = 0;\n")
	for _, rule := range policy.Syscalls {
		for _, name := range rule.Names {
			if len(rule.Args) > 0 { // socket(family[, type[, protocol]]), the only conditions the exporter emits
				conditions := []string{}
				for _, arg := range rule.Args {
					if arg.Op == "SCMP_CMP_MASKED_EQ" {
						conditions = append(conditions, fmt.Sprintf("SCMP_A%d(SCMP_CMP_MASKED_EQ, %d, %d)", arg.Index, arg.Value, arg.ValueTwo))
					} else {
						conditions = append(conditions, fmt.Sprintf("SCMP_A%d(SCMP_CMP_EQ, %d)", arg.Index, arg.Value))
					}
				}
				fmt.Fprintf(&out, "    if ((rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(%s), %d, %s)) < 0) goto done;\n", name, len(conditions), strings.Join(conditions, ", "))
				continue
			}
			fmt.Fprintf(&out, "    if ((rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(%s), 0)) < 0) goto done;\n", name)
		}
	}
	out.WriteString("    rc = seccomp_load(ctx);\ndone:\n    seccomp_release(ctx);\n    return rc;\n}\n\n#ifdef SANDSMITH_POLICY_DEMO\nint main(void) { return sandsmith_apply_seccomp() < 0 ? 1 : 0; }\n#endif\n")
	return out.String()
}

// ReadRuntime accepts the generated simple allowlist JSON, including the old
// Python exporter's optional comments. Reject conditional or non-allow rules.
// It also returns the socket kinds when socket() is allowed only
// conditionally (nil when socket is unconditional or absent).
func ReadRuntime(data []byte, architecture string) ([]int, []recorder.SocketKind, error) {
	var policy struct {
		DefaultAction   string   `json:"defaultAction"`
		DefaultErrnoRet *int     `json:"defaultErrnoRet"`
		Architectures   []string `json:"architectures"`
		Syscalls        []struct {
			Names   []string  `json:"names"`
			Action  string    `json:"action"`
			Comment string    `json:"comment,omitempty"`
			Args    []ruleArg `json:"args,omitempty"`
		} `json:"syscalls"`
		LandlockNet   json.RawMessage `json:"sandsmith_landlock_net"` // read by ReadLandlock
		LandlockPaths json.RawMessage `json:"sandsmith_landlock_paths"`
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&policy); err != nil {
		return nil, nil, err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, nil, errors.New("runtime policy must contain one JSON object")
	}
	if policy.DefaultAction != "SCMP_ACT_ERRNO" || (policy.DefaultErrnoRet != nil && *policy.DefaultErrnoRet != 1) {
		return nil, nil, errors.New("runtime policy requires SCMP_ACT_ERRNO with EPERM")
	}
	expected := map[string]string{"x86_64": "SCMP_ARCH_X86_64", "aarch64": "SCMP_ARCH_AARCH64"}[architecture]
	if len(policy.Architectures) != 1 || policy.Architectures[0] != expected {
		return nil, nil, errors.New("runtime policy architecture does not match launcher")
	}
	info, err := arch.GetInfo(architecture)
	if err != nil {
		return nil, nil, err
	}
	seen := map[int]bool{}
	kinds, unconditionalSocket := []recorder.SocketKind{}, false
	for _, rule := range policy.Syscalls {
		if len(rule.Args) > 0 {
			kind, ok := socketCondition(rule.Names, rule.Args)
			if !ok {
				return nil, nil, errors.New("runtime policy supports conditions only as socket(family) equality, optionally with a masked type")
			}
			kinds = append(kinds, kind)
		} else if slices.Contains(rule.Names, "socket") {
			unconditionalSocket = true
		}
		if rule.Action != "SCMP_ACT_ALLOW" {
			return nil, nil, errors.New("runtime policy supports only ALLOW rules")
		}
		for _, name := range rule.Names {
			id, ok := info.SyscallNames[name]
			if !ok {
				return nil, nil, fmt.Errorf("unknown runtime syscall %q", name)
			}
			seen[id] = true
		}
	}
	if len(seen) == 0 {
		return nil, nil, errors.New("runtime allowlist is empty")
	}
	ids := make([]int, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	if unconditionalSocket || len(kinds) == 0 {
		return ids, nil, nil
	}
	slices.SortFunc(kinds, recorder.CompareSocketKinds)
	return ids, slices.Compact(kinds), nil
}

// socketCondition reads a socket rule's arguments: family equality, then
// optionally the type under SocketTypeMask, then optionally protocol equality.
func socketCondition(names []string, args []ruleArg) (recorder.SocketKind, bool) {
	family := args[0]
	if len(names) != 1 || names[0] != "socket" || len(args) > 3 || family.Index != 0 || family.Op != "SCMP_CMP_EQ" || family.Value > math.MaxInt32 {
		return recorder.SocketKind{}, false
	}
	kind := recorder.SocketKind{Family: int(family.Value), Type: -1, Protocol: -1}
	if len(args) >= 2 {
		typ := args[1]
		if typ.Index != 1 || typ.Op != "SCMP_CMP_MASKED_EQ" || typ.Value != recorder.SocketTypeMask || typ.ValueTwo > recorder.SocketTypeMask {
			return recorder.SocketKind{}, false
		}
		kind.Type = int(typ.ValueTwo)
	}
	if len(args) == 3 {
		protocol := args[2]
		if protocol.Index != 2 || protocol.Op != "SCMP_CMP_EQ" || protocol.Value > math.MaxInt32 {
			return recorder.SocketKind{}, false
		}
		kind.Protocol = int(protocol.Value)
		kind = recorder.SocketKindOf([6]uint64{uint64(kind.Family), uint64(kind.Type), uint64(kind.Protocol)})
	}
	return kind, true
}

// ReadLandlock returns the TCP ports and directories a runtime profile limits
// the program to; each is nil when the profile carries no such data.
func ReadLandlock(data []byte) (*recorder.NetPorts, *recorder.FilePaths, error) {
	var policy struct {
		LandlockNet   *recorder.NetPorts  `json:"sandsmith_landlock_net"`
		LandlockPaths *recorder.FilePaths `json:"sandsmith_landlock_paths"`
	}
	if err := json.Unmarshal(data, &policy); err != nil {
		return nil, nil, err
	}
	if policy.LandlockPaths != nil {
		for _, path := range slices.Concat(policy.LandlockPaths.Write, policy.LandlockPaths.Read, policy.LandlockPaths.InitRead) {
			if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" ||
				(strings.HasPrefix(path, "/proc/") && slices.Contains(policy.LandlockPaths.Write, path)) {
				return nil, nil, fmt.Errorf("invalid Landlock path %q", path)
			}
		}
	}
	if policy.LandlockNet != nil {
		for _, port := range append(slices.Clone(policy.LandlockNet.Bind), policy.LandlockNet.Connect...) {
			if port < 0 || port > 65535 {
				return nil, nil, fmt.Errorf("invalid Landlock port %d", port)
			}
		}
	}
	return policy.LandlockNet, policy.LandlockPaths, nil
}
