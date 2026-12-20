package profile

import (
	"fmt"
	"sort"
	"strings"

	"github.com/elastic/go-seccomp-bpf/arch"
	"sandsmith/internal/recorder"
)

// neverRecommended syscalls hand an attacker new capability whatever function
// calls them; they are listed for review instead of being recommended.
var neverRecommended = map[string]bool{
	"execve": true, "execveat": true, "memfd_create": true, "socket": true, "connect": true, "bind": true,
	"listen": true, "ptrace": true, "process_vm_readv": true, "process_vm_writev": true, "mount": true,
	"umount2": true, "unshare": true, "setns": true, "bpf": true, "keyctl": true, "io_uring_setup": true,
	"setuid": true, "setgid": true, "init_module": true, "finit_module": true, "kexec_load": true,
	"pivot_root": true, "chroot": true,
}

// RecommendAllowFrom proposes --allow-from lists from a trace that exercised a
// rare feature: each runtime syscall outside the runtime profile is assigned to
// the nearest function of the traced executable on its stack.
func RecommendAllowFrom(trace *recorder.Trace, runtimePolicy []byte) (map[string][]string, []string, error) {
	ids, families, err := ReadRuntime(runtimePolicy, trace.Arch)
	if err != nil {
		return nil, nil, err
	}
	info, err := arch.GetInfo(trace.Arch)
	if err != nil {
		return nil, nil, err
	}
	allowed := map[string]bool{}
	for _, id := range ids {
		allowed[info.SyscallNumbers[id]] = true
	}
	if families != nil {
		delete(allowed, "socket") // conditional: a socket call here may use another family
	}
	lists := map[string]map[string]bool{}
	reviewSet := map[string]bool{}
	for _, event := range trace.Events {
		name := event.SyscallName
		// The launcher allows clone only for threads, so a fork's clone is not covered by the name.
		forked := name == "clone" && len(event.Frames) > 0 && strings.Contains(strings.ToLower(event.Frames[0].Function), "fork")
		if event.Phase != "runtime" || (allowed[name] && !forked) {
			continue
		}
		caller := ""
		for _, frame := range event.Frames {
			if frame.Binary == trace.BinaryPath && frame.Function != "" {
				caller = frame.Function
				break
			}
		}
		switch {
		case neverRecommended[name]:
			reviewSet[fmt.Sprintf("%s from %s: grants new capability, not recommended", name, orUnknown(caller))] = true
		case caller == "":
			reviewSet[fmt.Sprintf("%s: no frame in %s on its stack", name, trace.BinaryPath)] = true
		default:
			if lists[caller] == nil {
				lists[caller] = map[string]bool{}
			}
			lists[caller][name] = true
		}
	}
	out := map[string][]string{}
	for function, names := range lists {
		for name := range names {
			out[function] = append(out[function], name)
		}
		sort.Strings(out[function])
	}
	review := make([]string, 0, len(reviewSet))
	for line := range reviewSet {
		review = append(review, line)
	}
	sort.Strings(review)
	return out, review, nil
}

func orUnknown(function string) string {
	if function == "" {
		return "an unresolved caller"
	}
	return function
}
