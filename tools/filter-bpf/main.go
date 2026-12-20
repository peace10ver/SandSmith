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
	traceRest := flag.Bool("trace-rest", false, "emit the allow-from tracing variant")
	flag.Parse()
	if *path == "" {
		return fmt.Errorf("--runtime-profile is required")
	}
	data, err := os.ReadFile(*path)
	if err != nil {
		return err
	}
	numbers, err := profile.ReadRuntime(data, "x86_64")
	if err != nil {
		return err
	}
	info, err := arch.GetInfo("x86_64")
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Program   []byte         `json:"program"`
		Allowlist []int          `json:"allowlist"`
		Syscalls  map[string]int `json:"syscalls"`
		TraceRest bool           `json:"trace_rest"`
	}{recorder.RuntimeFilterBytes(numbers, *traceRest), numbers, info.SyscallNames, *traceRest})
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
