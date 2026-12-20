package profile

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/elastic/go-seccomp-bpf/arch"
	"sandsmith/internal/recorder"
)

//go:embed oci-base-syscalls.json
var ociBaseJSON []byte

// Additional syscalls required by the standalone ptrace launcher before the
// child enters its protected serving phase. They are not added to runtime.
var launcherBase = []string{
	"ptrace", "wait4", "waitid", "clone3", "getrandom", "getcwd", "getrlimit",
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
// allocations, contended locks, sendfile for Range, Go spawning OS threads.
var RuntimeBase = []string{
	"brk", "mmap", "munmap", "mremap", "madvise", "mprotect", "clone", "getrandom",
	"futex", "sched_yield", "gettid", "getpid", "rt_sigprocmask", "rt_sigreturn", "restart_syscall",
	"sigaltstack", "tgkill", // new threads' signal stack (Go), signals to own threads (preemption, abort)
	"wait4", // reaping the process's own children, e.g. after an allowed BGSAVE fork
	"clock_gettime", "clock_nanosleep", "nanosleep", "gettimeofday",
	"read", "readv", "pread64", "recvfrom", "recvmsg",
	"write", "writev", "pwrite64", "sendto", "sendmsg", "sendfile",
	"lseek", "fstat", "newfstatat", "fcntl", "close", "shutdown",
	"getsockopt", "setsockopt", "getsockname", "getpeername",
	"epoll_wait", "epoll_pwait", "epoll_ctl", "poll", "ppoll", "exit", "exit_group",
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

func BuildLayers(trace *recorder.Trace, extra []string) (outer, runtime *DockerProfile, err error) {
	info, err := arch.GetInfo(trace.Arch)
	if err != nil {
		return nil, nil, err
	}
	runtime, err = Build(trace, "runtime", available(info, RuntimeBase))
	if err != nil {
		return nil, nil, err
	}
	var base struct {
		Names []string `json:"names"`
	}
	if err := json.Unmarshal(ociBaseJSON, &base); err != nil {
		return nil, nil, err
	}
	// Filters stack, so the outer layer must also allow every runtime-base call.
	// The reference OCI list contains calls specific to other architectures.
	names := available(info, append(append(base.Names, launcherBase...), RuntimeBase...))
	names = append(names, extra...)
	outer, err = Build(trace, "all", names)
	return outer, runtime, err
}

// CPolicy preserves the old Python exporter's linkable policy function.
func CPolicy(policy *DockerProfile) string {
	var out strings.Builder
	out.WriteString("/* SandSmith generated libseccomp policy. */\n#include <seccomp.h>\n#include <errno.h>\n\n#ifndef SCMP_ACT_KILL_PROCESS\n#define SCMP_ACT_KILL_PROCESS SCMP_ACT_KILL\n#endif\n\nint sandsmith_apply_seccomp(void) {\n    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL_PROCESS);\n    if (ctx == NULL) return -ENOMEM;\n    int rc = 0;\n")
	for _, name := range policy.Syscalls[0].Names {
		fmt.Fprintf(&out, "    if ((rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(%s), 0)) < 0) goto done;\n", name)
	}
	out.WriteString("    rc = seccomp_load(ctx);\ndone:\n    seccomp_release(ctx);\n    return rc;\n}\n\n#ifdef SANDSMITH_POLICY_DEMO\nint main(void) { return sandsmith_apply_seccomp() < 0 ? 1 : 0; }\n#endif\n")
	return out.String()
}

// ReadRuntime accepts the generated simple allowlist JSON, including the old
// Python exporter's optional comments. Reject conditional or non-allow rules.
func ReadRuntime(data []byte, architecture string) ([]int, error) {
	var policy struct {
		DefaultAction   string   `json:"defaultAction"`
		DefaultErrnoRet *int     `json:"defaultErrnoRet"`
		Architectures   []string `json:"architectures"`
		Syscalls        []struct {
			Names   []string `json:"names"`
			Action  string   `json:"action"`
			Comment string   `json:"comment,omitempty"`
		} `json:"syscalls"`
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&policy); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, errors.New("runtime policy must contain one JSON object")
	}
	if policy.DefaultAction != "SCMP_ACT_ERRNO" || (policy.DefaultErrnoRet != nil && *policy.DefaultErrnoRet != 1) {
		return nil, errors.New("runtime policy requires SCMP_ACT_ERRNO with EPERM")
	}
	expected := map[string]string{"x86_64": "SCMP_ARCH_X86_64", "aarch64": "SCMP_ARCH_AARCH64"}[architecture]
	if len(policy.Architectures) != 1 || policy.Architectures[0] != expected {
		return nil, errors.New("runtime policy architecture does not match launcher")
	}
	info, err := arch.GetInfo(architecture)
	if err != nil {
		return nil, err
	}
	seen := map[int]bool{}
	for _, rule := range policy.Syscalls {
		if rule.Action != "SCMP_ACT_ALLOW" {
			return nil, errors.New("runtime policy supports only ALLOW rules")
		}
		for _, name := range rule.Names {
			id, ok := info.SyscallNames[name]
			if !ok {
				return nil, fmt.Errorf("unknown runtime syscall %q", name)
			}
			seen[id] = true
		}
	}
	if len(seen) == 0 {
		return nil, errors.New("runtime allowlist is empty")
	}
	ids := make([]int, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	return ids, nil
}
