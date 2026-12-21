//go:build linux && amd64

// Command filter-bpf emits the same runtime filter that sandsmith run installs.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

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
	transitionNumber := -1
	if *transition != "" {
		number, ok := info.SyscallNames[*transition]
		if !ok {
			return fmt.Errorf("unknown transition syscall %q", *transition)
		}
		transitionNumber = number
	}
	filters := recorder.BuildRuntimeFilters(numbers, sockets, transitionNumber, paths != nil, !*forkClone)
	return json.NewEncoder(os.Stdout).Encode(struct {
		recorder.RuntimeFilters
		Syscalls map[string]int `json:"syscalls"`
	}{filters, info.SyscallNames})
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
