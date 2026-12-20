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
	traceRest := flag.Bool("trace-rest", false, "emit the allow-from tracing variant")
	flag.Parse()
	if *path == "" {
		return fmt.Errorf("--runtime-profile is required")
	}
	data, err := os.ReadFile(*path)
	if err != nil {
		return err
	}
	numbers, families, err := profile.ReadRuntime(data, "x86_64")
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
	return json.NewEncoder(os.Stdout).Encode(struct {
		Program        []byte         `json:"program"`
		Allowlist      []int          `json:"allowlist"`
		SocketFamilies []int          `json:"socket_families"`
		Syscalls       map[string]int `json:"syscalls"`
		TraceRest      bool           `json:"trace_rest"`
	}{recorder.RuntimeFilterBytes(numbers, families, *traceRest), numbers, families, info.SyscallNames, *traceRest})
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
