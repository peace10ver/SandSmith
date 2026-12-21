//go:build linux && (amd64 || arm64)

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"

	"sandsmith/internal/profile"
	"sandsmith/internal/recorder"
)

func distinctOutputs(paths ...string) error {
	seen := map[string]bool{}
	for _, path := range paths {
		if path == "" {
			continue
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		if seen[absolute] {
			return errors.New("output destinations must differ")
		}
		seen[absolute] = true
	}
	return nil
}

func record(args []string, enforcing bool) (int, error) {
	name := "record"
	defaultOutput, defaultDepth := "output/raw_trace.json", 8
	if enforcing {
		name, defaultOutput, defaultDepth = "run", "", 0
	}
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	backend := flags.String("backend", "ptrace", "recording backend (run always enforces with seccomp user notification)")
	output := flags.String("output", defaultOutput, "legacy-compatible raw trace JSON destination")
	explainedOutput := flags.String("explained-output", "", "optional rich Go explained trace JSON destination")
	runtimePath := flags.String("runtime-profile", "", "runtime allowlist installed at the phase transition (run)")
	profileOutput := flags.String("profile-output", "", "optional Docker seccomp JSON destination")
	phase := flags.String("phase", "all", "profile scope: all, init, or runtime")
	basePath := flags.String("base-syscalls", "", "optional JSON file containing OCI base syscall names")
	duration := flags.Duration("duration", 0, "recording limit (e.g. 10s); 0 waits for target exit")
	transitionSyscall := flags.String("transition-syscall", "", "switch phase on first entry to this syscall")
	transitionFunc := flags.String("transition-func", "", "switch phase at an ELF function symbol (record only, amd64)")
	transitionAfter := flags.Duration("transition-after", 0, "switch phase after elapsed time")
	stackDepth := flags.Int("stack-depth", defaultDepth, "maximum number of user stack frames; 0 disables stacks")
	scalarEvidence := flags.Bool("scalar-evidence", false, "record guard arguments and syscall exit status (record only)")
	allowFrom := map[string][]string{}
	flags.Func("allow-from", "FUNC=SYSCALL,... calls made within FUNC may also use these syscalls; repeatable (run)", func(value string) error {
		function, list, ok := strings.Cut(value, "=")
		if !ok || function == "" || list == "" {
			return errors.New("expected FUNC=SYSCALL[,SYSCALL...]")
		}
		allowFrom[function] = append(allowFrom[function], strings.Split(list, ",")...)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return 1, err
	}
	if *backend != "ptrace" {
		return 1, fmt.Errorf("backend %q is not implemented; available backend: ptrace", *backend)
	}
	base, err := profile.ReadBase(*basePath)
	if err != nil {
		return 1, err
	}
	if *basePath != "" && *profileOutput == "" {
		return 1, errors.New("--base-syscalls requires --profile-output")
	}
	if *profileOutput != "" && *phase != "all" && *phase != "init" && *phase != "runtime" {
		return 1, fmt.Errorf("invalid profile phase %q", *phase)
	}
	if err := distinctOutputs(*output, *explainedOutput, *profileOutput); err != nil {
		return 1, err
	}
	stdout := os.Stdout
	if *output == "-" || *explainedOutput == "-" || *profileOutput == "-" {
		stdout = os.Stderr
	}
	var runtimeIDs []int
	var sockets []recorder.SocketKind
	var landlockNet *recorder.NetPorts
	var landlockPaths *recorder.FilePaths
	if enforcing {
		if *scalarEvidence {
			return 1, errors.New("--scalar-evidence is supported by record")
		}
		if *runtimePath == "" {
			return 1, errors.New("run requires --runtime-profile")
		}
		data, err := os.ReadFile(*runtimePath)
		if err != nil {
			return 1, err
		}
		architecture := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
		runtimeIDs, sockets, err = profile.ReadRuntime(data, architecture)
		if err != nil {
			return 1, err
		}
		if landlockNet, landlockPaths, err = profile.ReadLandlock(data); err != nil {
			return 1, err
		}
	} else if *runtimePath != "" || len(allowFrom) > 0 {
		return 1, errors.New("use the run command to install a runtime profile")
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	options := recorder.Options{
		Command: flags.Args(), Duration: *duration, TransitionSyscall: *transitionSyscall,
		TransitionFunc: *transitionFunc, TransitionAfter: *transitionAfter, StackDepth: *stackDepth, ScalarEvidence: *scalarEvidence, Stdout: stdout, RuntimeSyscalls: runtimeIDs, Sockets: sockets, LandlockNet: landlockNet, LandlockPaths: landlockPaths,
		AllowFrom: allowFrom,
	}
	run := recorder.Record
	if enforcing {
		run = recorder.Enforce // seccomp user notification; recording stays on ptrace
	}
	trace, err := run(ctx, options)
	if err != nil {
		return 1, err
	}
	if *output != "" {
		raw, err := trace.Raw()
		if err != nil {
			return 1, err
		}
		if err := profile.WriteJSON(*output, raw); err != nil {
			return 1, err
		}
	}
	if *explainedOutput != "" {
		if err := profile.WriteJSON(*explainedOutput, trace); err != nil {
			return 1, err
		}
	}
	if *profileOutput != "" {
		policy, err := profile.Build(trace, *phase, base)
		if err != nil {
			return 1, err
		}
		if err := profile.WriteJSON(*profileOutput, policy); err != nil {
			return 1, err
		}
	}
	if enforcing {
		fmt.Fprintf(os.Stderr, "Ran under the runtime layer: %d serving process(es); stop=%s; exit=%d\n",
			trace.RuntimeInstallations, trace.StopReason, trace.ExitCode)
	} else {
		fmt.Fprintf(os.Stderr, "Recorded %d syscalls, %d task(s), %d process(es); stop=%s; trace=%s\n",
			trace.Summary.TotalUniqueSyscalls, trace.Tasks, trace.Processes, trace.StopReason, *output)
	}
	if trace.StopReason == "exit" && trace.ExitCode >= 0 {
		return trace.ExitCode, nil
	}
	return 0, nil
}

func exportProfile(args []string) error {
	flags := flag.NewFlagSet("export", flag.ContinueOnError)
	input := flags.String("input", "output/explained_trace.json", "trace JSON")
	output := flags.String("output", "output/seccomp_profile.json", "Docker seccomp JSON")
	runtimeOutput := flags.String("runtime-output", "", "export paired outer and runtime Docker rules")
	cOutput := flags.String("c-output", "", "optional linkable libseccomp C runtime policy")
	phase := flags.String("phase", "all", "all, init, or runtime")
	basePath := flags.String("base-syscalls", "", "optional JSON file containing OCI base syscall names")
	allowIOURing := flags.Bool("allow-io-uring", false, "keep io_uring calls in paired layers (ring operations bypass both seccomp layers)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := distinctOutputs(*output, *runtimeOutput, *cOutput); err != nil {
		return err
	}
	trace, err := profile.ReadTrace(*input)
	if err != nil {
		return err
	}
	base, err := profile.ReadBase(*basePath)
	if err != nil {
		return err
	}
	var policy, runtimePolicy *profile.DockerProfile
	if *runtimeOutput != "" {
		if *phase != "all" {
			return errors.New("paired layers require --phase all")
		}
		if *runtimeOutput == *output {
			return errors.New("outer and runtime destinations must differ")
		}
		policy, runtimePolicy, err = profile.BuildLayers(trace, base, *allowIOURing)
	} else {
		policy, err = profile.Build(trace, *phase, base)
		runtimePolicy = policy
	}
	if err != nil {
		return err
	}
	if err := profile.WriteJSON(*output, policy); err != nil {
		return err
	}
	if *runtimeOutput != "" {
		if err := profile.WriteJSON(*runtimeOutput, runtimePolicy); err != nil {
			return err
		}
	}
	if *cOutput != "" {
		return profile.WriteText(*cOutput, profile.CPolicy(runtimePolicy))
	}
	return nil
}

func diff(args []string) error {
	flags := flag.NewFlagSet("diff", flag.ContinueOnError)
	basePath := flags.String("base", "", "baseline trace JSON")
	headPath := flags.String("head", "", "updated trace JSON")
	phase := flags.String("phase", "all", "all, init, or runtime")
	output := flags.String("output", "-", "difference destination")
	format := flags.String("format", "markdown", "markdown or json")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *basePath == "" || *headPath == "" {
		return errors.New("--base and --head are required")
	}
	base, err := profile.ReadTrace(*basePath)
	if err != nil {
		return err
	}
	head, err := profile.ReadTrace(*headPath)
	if err != nil {
		return err
	}
	result, err := profile.Diff(base, head, *phase)
	if err != nil {
		return err
	}
	switch *format {
	case "markdown":
		return profile.WriteText(*output, profile.MarkdownDiff(result))
	case "json":
		return profile.WriteJSON(*output, result)
	default:
		return fmt.Errorf("unknown diff format %q", *format)
	}
}

func recommend(args []string) error {
	flags := flag.NewFlagSet("recommend", flag.ContinueOnError)
	tracePath := flags.String("trace", "", "trace of a run that exercised the rare feature")
	runtimePath := flags.String("runtime-profile", "", "runtime profile the feature is blocked by")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *tracePath == "" || *runtimePath == "" {
		return errors.New("--trace and --runtime-profile are required")
	}
	trace, err := profile.ReadTrace(*tracePath)
	if err != nil {
		return err
	}
	policy, err := os.ReadFile(*runtimePath)
	if err != nil {
		return err
	}
	lists, review, err := profile.RecommendAllowFrom(trace, policy)
	if err != nil {
		return err
	}
	functions := make([]string, 0, len(lists))
	for function := range lists {
		functions = append(functions, function)
	}
	sort.Strings(functions)
	for _, function := range functions {
		fmt.Printf("--allow-from %s=%s\n", function, strings.Join(lists[function], ","))
	}
	for _, line := range review {
		fmt.Fprintln(os.Stderr, "review:", line)
	}
	return nil
}

func explain(args []string) error {
	flags := flag.NewFlagSet("explain", flag.ContinueOnError)
	input := flags.String("input", "output/raw_trace.json", "raw trace JSON")
	output := flags.String("output", "output/explained_trace.json", "legacy-compatible explained JSON")
	report := flags.String("report-output", "output/explain_report.md", "Markdown report")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := distinctOutputs(*output, *report); err != nil {
		return err
	}
	data, err := os.ReadFile(*input)
	if err != nil {
		return err
	}
	var raw recorder.RawTrace
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if raw.SchemaVersion != "1.0.0" && raw.SchemaVersion != "1.1.0" {
		return errors.New("explain requires a v1 raw trace")
	}
	trace, err := recorder.ExplainRaw(&raw)
	if err != nil {
		return err
	}
	if err := profile.WriteJSON(*output, recorder.LegacyExplained(&raw, trace)); err != nil {
		return err
	}
	return profile.WriteText(*report, profile.MarkdownReport(trace))
}

// version is set at build time: go build -ldflags "-X main.version=v0.8.1".
var version = "dev"

func main() {
	recorder.MaybeStage2() // returns unless this process is run's launch helper
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: sandsmith <record|explain|export|run|diff|recommend|version> [options]")
		os.Exit(1)
	}
	var err error
	code := 0
	switch os.Args[1] {
	case "record":
		code, err = record(os.Args[2:], false)
	case "run":
		code, err = record(os.Args[2:], true)
	case "explain":
		err = explain(os.Args[2:])
	case "export":
		err = exportProfile(os.Args[2:])
	case "diff":
		err = diff(os.Args[2:])
	case "recommend":
		err = recommend(os.Args[2:])
	case "version", "--version":
		fmt.Println("sandsmith", version)
	case "help", "-h", "--help":
		fmt.Println("Usage: sandsmith <record|explain|export|run|diff|recommend|version> [options]")
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sandsmith:", err)
		os.Exit(1)
	}
	os.Exit(code)
}
