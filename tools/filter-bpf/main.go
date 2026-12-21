//go:build linux && amd64

// Command filter-bpf emits the same runtime filter that sandsmith run installs.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"slices"

	"github.com/elastic/go-seccomp-bpf/arch"
	"sandsmith/internal/profile"
	"sandsmith/internal/recorder"
)

func run() error {
	path := flag.String("runtime-profile", "", "exported runtime JSON")
	transition := flag.String("transition-syscall", "", "the run's transition syscall, which always notifies")
	forkClone := flag.Bool("allow-from-clone", false, "an --allow-from function lists clone: the supervisor judges forks")
	flag.Parse()
	if *path == "" {
		return fmt.Errorf("--runtime-profile is required")
	}
	data, err := os.ReadFile(*path)
	if err != nil {
		return err
	}
	numbers, sockets, err := profile.ReadRuntime(data, "x86_64")
	if err != nil {
		return err
	}
	_, paths, err := profile.ReadLandlock(data)
	if err != nil {
		return err
	}
	info, err := arch.GetInfo("x86_64")
	if err != nil {
		return err
	}
	if paths != nil { // the launcher allows path calls once Landlock confines them
		for _, name := range recorder.LandlockPathCalls {
			if number, ok := info.SyscallNames[name]; ok && !slices.Contains(numbers, number) {
				numbers = append(numbers, number)
			}
		}
		slices.Sort(numbers)
	}
	notify := []int{info.SyscallNames["execve"], info.SyscallNames["execveat"]}
	if *transition != "" {
		number, ok := info.SyscallNames[*transition]
		if !ok {
			return fmt.Errorf("unknown transition syscall %q", *transition)
		}
		notify = append(notify, number)
	}
	var fork []byte // injected into each process that starts serving
	if !*forkClone {
		fork = recorder.ForkFilterBytes()
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Program    []byte                `json:"program"`
		ForkFilter []byte                `json:"fork_filter,omitempty"`
		Allowlist  []int                 `json:"allowlist"`
		Sockets    []recorder.SocketKind `json:"sockets"`
		Notify     []int                 `json:"notify"`
		Syscalls   map[string]int        `json:"syscalls"`
	}{recorder.RuntimeFilterBytes(numbers, sockets, notify, !*forkClone), fork, numbers, sockets, notify, info.SyscallNames})
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
