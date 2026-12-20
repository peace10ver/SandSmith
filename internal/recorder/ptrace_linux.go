//go:build linux && (amd64 || arm64)

package recorder

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/elastic/go-seccomp-bpf/arch"
	"golang.org/x/sys/unix"
)

const (
	syscallEntry = 1
	syscallExit  = 2
	waitOptions  = unix.WALL | unix.WNOTHREAD
	traceOptions = unix.PTRACE_O_TRACESYSGOOD | unix.PTRACE_O_TRACECLONE |
		unix.PTRACE_O_TRACEFORK | unix.PTRACE_O_TRACEVFORK | unix.PTRACE_O_TRACEEXEC |
		unix.PTRACE_O_EXITKILL | unix.PTRACE_O_TRACESECCOMP
	syscallSeccomp = 3 // PTRACE_SYSCALL_INFO_SECCOMP
	allowFromDepth = 64
)

type syscallInfo struct {
	Operation uint8
	_         [3]byte
	Arch      uint32
	IP        uint64
	SP        uint64
	Number    uint64
	Arguments [6]uint64
}

func getSyscallInfo(pid int) (syscallInfo, error) {
	var info syscallInfo
	size, _, errno := unix.Syscall6(unix.SYS_PTRACE, uintptr(unix.PTRACE_GET_SYSCALL_INFO),
		uintptr(pid), unsafe.Sizeof(info), uintptr(unsafe.Pointer(&info)), 0, 0)
	if errno != 0 {
		return info, fmt.Errorf("PTRACE_GET_SYSCALL_INFO: %w", errno)
	}
	if size < 24 || (info.Operation == syscallEntry && size < 32) {
		return info, fmt.Errorf("short PTRACE_GET_SYSCALL_INFO response: %d bytes", size)
	}
	return info, nil
}

type task struct {
	tgid        int
	newborn     bool
	awaitParent bool
	lastSyscall string
	breakpoint  *breakpoint
}

type eventKey struct {
	phase  string
	number int
	frames string
}

type session struct {
	options    Options
	arch       *arch.Info
	trace      *Trace
	start      time.Time
	symbolizer *symbolizer
	tasks      map[int]*task
	seenTasks  map[int]bool
	processes  map[int]bool
	maps       map[int][]mapping
	events     map[eventKey]int
	phase      string
	applied    map[int]bool
	runtimeSet map[int]bool
	denied     map[string]bool
	// runtimeProcs holds the processes that crossed the transition themselves
	// (or descend from one). Only they get the runtime filter: a supervisor
	// such as nginx's master never accepts untrusted input and keeps the
	// outer layer, so it can still respawn workers or reopen logs.
	runtimeProcs map[int]bool
	allowFrom    map[string]map[int]bool // function -> syscall numbers it may use
	allowedFrom  map[string]bool
}

func syscallArchitecture(name string) (*arch.Info, error) {
	return arch.GetInfo(name)
}

func architecture() *arch.Info {
	if runtime.GOARCH == "arm64" {
		return arch.AARCH64
	}
	return arch.X86_64
}

func validateOptions(options Options, info *arch.Info) (Transition, error) {
	if len(options.Command) == 0 {
		return Transition{}, errors.New("a target command is required")
	}
	if options.Duration < 0 || options.TransitionAfter < 0 || options.StackDepth < 0 || options.StackDepth > 64 {
		return Transition{}, errors.New("durations must be nonnegative and stack depth must be between 0 and 64")
	}
	var transitions []Transition
	if options.TransitionSyscall != "" {
		if _, ok := info.SyscallNames[options.TransitionSyscall]; !ok {
			return Transition{}, fmt.Errorf("unknown transition syscall %q", options.TransitionSyscall)
		}
		transitions = append(transitions, Transition{Method: "syscall", Value: options.TransitionSyscall})
	}
	if options.TransitionFunc != "" {
		transitions = append(transitions, Transition{Method: "symbol", Value: options.TransitionFunc})
	}
	if options.TransitionAfter > 0 {
		transitions = append(transitions, Transition{Method: "time", Value: options.TransitionAfter.String()})
	}
	if len(transitions) > 1 {
		return Transition{}, errors.New("select only one phase transition method")
	}
	for function, names := range options.AllowFrom {
		if len(options.RuntimeSyscalls) == 0 {
			return Transition{}, errors.New("allow-from requires a runtime profile")
		}
		if function == "" || len(names) == 0 {
			return Transition{}, fmt.Errorf("allow-from %q needs a function and at least one syscall", function)
		}
		for _, name := range names {
			if _, ok := info.SyscallNames[name]; !ok {
				return Transition{}, fmt.Errorf("allow-from %s: unknown syscall %q", function, name)
			}
		}
	}
	if len(options.RuntimeSyscalls) > 0 {
		if len(transitions) != 1 {
			return Transition{}, errors.New("runtime enforcement requires one transition method")
		}
		if runtime.GOARCH != "amd64" {
			return Transition{}, errors.New("runtime enforcement is implemented on amd64")
		}
	}
	if len(transitions) == 1 {
		return transitions[0], nil
	}
	return Transition{Method: "none"}, nil
}

func kernelRelease() string {
	var data unix.Utsname
	if unix.Uname(&data) != nil {
		return "unknown"
	}
	return unix.ByteSliceToString(data.Release[:])
}

func taskGroup(pid int) int {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if value, ok := strings.CutPrefix(line, "Tgid:"); ok {
				if tgid, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
					return tgid
				}
			}
		}
	}
	return pid
}

func (s *session) addTask(pid int, newborn bool, bp *breakpoint) *task {
	if existing := s.tasks[pid]; existing != nil {
		return existing
	}
	t := &task{tgid: taskGroup(pid), newborn: newborn, breakpoint: bp}
	s.tasks[pid] = t
	s.seenTasks[pid] = true
	s.processes[t.tgid] = true
	return t
}

func (s *session) trigger(t *task) {
	if s.trace.Transition.Method != "none" {
		s.runtimeProcs[t.tgid] = true
	}
	if !s.trace.Transition.Observed && s.trace.Transition.Method != "none" {
		s.phase = "runtime"
		s.trace.Transition.Observed = true
		s.trace.Transition.At = time.Now().UTC().Format(time.RFC3339Nano)
	}
}

func (s *session) readMaps(pid, tgid int) []mapping {
	if maps, ok := s.maps[tgid]; ok {
		return maps
	}
	maps, err := processMaps(pid)
	if err == nil {
		s.maps[tgid] = maps
		for _, m := range maps {
			s.trace.rawMaps[m] = true
		}
	}
	return maps
}

func (s *session) frames(pid int, t *task, info syscallInfo) []Frame {
	depth := s.options.StackDepth
	if depth == 0 {
		return []Frame{}
	}
	maps := s.readMaps(pid, t.tgid)
	pc := info.IP
	if pc > 0 {
		pc--
	}
	if _, ok := findMapping(maps, pc); !ok {
		delete(s.maps, t.tgid)
		maps = s.readMaps(pid, t.tgid)
	}
	return s.symbolizer.unwind(pid, maps, info.IP, info.SP, depth)
}

func (s *session) addEvent(number int, name string, frames []Frame) {
	key := eventKey{s.phase, number, frameKey(frames)}
	if index, ok := s.events[key]; ok {
		s.trace.Events[index].Count++
		return
	}
	s.events[key] = len(s.trace.Events)
	s.trace.Events = append(s.trace.Events, Event{s.phase, number, name, 1, frames})
}

func (s *session) syscallStop(pid int, t *task) error {
	info, err := getSyscallInfo(pid)
	if err != nil {
		return err
	}
	if info.Operation == syscallEntry {
		// Mixing ABI syscall numbers in one architecture profile is unsafe.
		if info.Arch != uint32(s.arch.ID) || info.Number >= 1<<30 {
			return fmt.Errorf("unsupported syscall ABI: audit arch 0x%x, number %d", info.Arch, info.Number)
		}
		number := int(info.Number)
		name, ok := s.arch.SyscallNumbers[number]
		if !ok {
			name = fmt.Sprintf("syscall_%d", number)
		}
		if (s.options.TransitionSyscall != "" && name == s.options.TransitionSyscall) ||
			(s.options.TransitionAfter > 0 && time.Since(s.start) >= s.options.TransitionAfter) {
			s.trigger(t)
		}
		// A time-based transition has no per-process event, so it covers every process.
		inRuntime := s.runtimeProcs[t.tgid] || (s.options.TransitionAfter > 0 && s.phase == "runtime")
		if len(s.options.RuntimeSyscalls) > 0 && inRuntime && !s.applied[t.tgid] {
			if err := installRuntime(pid, info, s.options.RuntimeSyscalls, len(s.allowFrom) > 0); err != nil {
				return fmt.Errorf("install runtime filter in process %d: %w", t.tgid, err)
			}
			s.applied[t.tgid] = true
			s.trace.RuntimeInstallations++
			fmt.Fprintf(os.Stderr, "SANDSMITH_RUNTIME_APPLIED pid=%d\n", t.tgid)
			// The pending entry was cancelled and will be observed again on
			// replay, now under the runtime filter.
			return nil
		}
		t.lastSyscall = name
		s.addEvent(number, name, s.frames(pid, t, info))
	} else if info.Operation == syscallExit {
		if s.applied[t.tgid] && t.lastSyscall != "" && int64(info.Number) == -int64(unix.EPERM) {
			number, known := s.arch.SyscallNames[t.lastSyscall]
			if !known || !s.runtimeSet[number] {
				if !s.denied[t.lastSyscall] {
					s.denied[t.lastSyscall] = true
					fmt.Fprintf(os.Stderr, "SANDSMITH_RUNTIME_DENIED syscall=%s errno=1\n", t.lastSyscall)
				}
			}
		}
		switch t.lastSyscall {
		case "mmap", "mprotect", "munmap", "mremap":
			delete(s.maps, t.tgid)
		}
		t.lastSyscall = ""
	}
	return nil
}

// seccompStop judges a runtime call outside the allowlist (SECCOMP_RET_TRACE):
// it proceeds only if a caller on the stack is an AllowFrom function whose
// list holds this syscall. A forged frame therefore yields only that list.
// shortcut: a stack is attacker-influenced memory, so ROP can fake a caller; this raises the bar, it is not a proof.
func (s *session) seccompStop(pid int, t *task) error {
	info, err := getSyscallInfo(pid)
	if err != nil {
		return err
	}
	if info.Operation != syscallSeccomp {
		return fmt.Errorf("expected a seccomp stop, got operation %d", info.Operation)
	}
	name, ok := s.arch.SyscallNumbers[int(info.Number)]
	if !ok {
		name = fmt.Sprintf("syscall_%d", info.Number)
	}
	if function, ok := s.allowedCaller(pid, t, info, int(info.Number)); ok {
		if key := name + " " + function; !s.allowedFrom[key] {
			s.allowedFrom[key] = true
			fmt.Fprintf(os.Stderr, "SANDSMITH_RUNTIME_ALLOWED syscall=%s from=%s\n", name, function)
		}
		return nil
	}
	return denySyscall(pid) // the exit stop then reports SANDSMITH_RUNTIME_DENIED
}

func (s *session) allowedCaller(pid int, t *task, info syscallInfo, number int) (string, bool) {
	delete(s.maps, t.tgid) // forks and mappings change; judge against current maps
	maps := s.readMaps(pid, t.tgid)
	for _, f := range s.symbolizer.unwind(pid, maps, info.IP, info.SP, allowFromDepth) {
		if f.Source != "elf" {
			continue
		}
		pc, err := strconv.ParseUint(strings.TrimPrefix(f.Offset, "0x"), 16, 64)
		if err != nil {
			continue
		}
		if function := s.symbolizer.module(f.Binary).resolve(pc).Function; s.allowFrom[function][number] {
			return function, true
		}
	}
	return "", false
}

func (s *session) stop(pid int, status unix.WaitStatus) error {
	t := s.tasks[pid]
	sig := status.StopSignal()
	if t == nil {
		t = s.addTask(pid, true, nil)
		if sig == unix.SIGSTOP {
			// The newborn stop can arrive before its parent's fork/clone event.
			// Keep it stopped until we know whether its address space inherited
			// the parent's breakpoint.
			t.awaitParent = true
			return nil
		}
	}
	switch {
	case sig == unix.SIGTRAP|0x80:
		if err := s.syscallStop(pid, t); err != nil {
			return err
		}
		sig = 0
	case status.TrapCause() == unix.PTRACE_EVENT_FORK ||
		status.TrapCause() == unix.PTRACE_EVENT_VFORK ||
		status.TrapCause() == unix.PTRACE_EVENT_CLONE:
		child, err := unix.PtraceGetEventMsg(pid)
		if err != nil {
			return err
		}
		childTask := s.addTask(int(child), true, t.breakpoint)
		if s.applied[t.tgid] {
			s.applied[childTask.tgid] = true
		}
		if s.runtimeProcs[t.tgid] {
			s.runtimeProcs[childTask.tgid] = true
		}
		if childTask.awaitParent {
			childTask.breakpoint = t.breakpoint
			childTask.awaitParent = false
			childTask.newborn = false
			if err := unix.PtraceSyscall(int(child), 0); err != nil && !errors.Is(err, unix.ESRCH) {
				return err
			}
		}
		sig = 0
	case status.TrapCause() == unix.PTRACE_EVENT_SECCOMP:
		if err := s.seccompStop(pid, t); err != nil {
			return err
		}
		sig = 0
	case status.TrapCause() == unix.PTRACE_EVENT_EXEC:
		old, err := unix.PtraceGetEventMsg(pid)
		if err != nil {
			return err
		}
		if int(old) != pid {
			delete(s.tasks, int(old))
		}
		delete(s.maps, t.tgid)
		t.tgid = taskGroup(pid)
		t.breakpoint = nil
		t.lastSyscall = ""
		sig = 0
	case sig == unix.SIGTRAP && t.breakpoint != nil:
		hit, err := t.breakpoint.handle(pid)
		if err != nil {
			return err
		}
		if hit {
			s.trigger(t)
			sig = 0
		}
	case t.newborn && sig == unix.SIGSTOP:
		// Ptrace-generated stop of an automatically attached child.
		sig = 0
	}
	t.newborn = false
	if err := unix.PtraceSyscall(pid, int(sig)); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	return nil
}

func (s *session) signalAll(sig unix.Signal) {
	groups := make(map[int]bool)
	for _, t := range s.tasks {
		groups[t.tgid] = true
	}
	for group := range groups {
		_ = unix.Kill(group, sig)
	}
}

func (s *session) drain() {
	s.signalAll(unix.SIGKILL)
	for {
		var status unix.WaitStatus
		pid, err := unix.Wait4(-1, &status, waitOptions, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return
		}
		if status.Stopped() {
			_ = unix.Kill(pid, unix.SIGKILL)
		}
	}
}

func (s *session) run(ctx context.Context, signals <-chan os.Signal) error {
	done := ctx.Done()
	var killAt time.Time
	for len(s.tasks) != 0 {
		if done != nil && ctx.Err() != nil {
			s.trace.StopReason = "signal"
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				s.trace.StopReason = "duration"
			}
			s.signalAll(unix.SIGTERM)
			killAt = time.Now().Add(2 * time.Second)
			done = nil
		}
		if !killAt.IsZero() && time.Now().After(killAt) {
			s.signalAll(unix.SIGKILL)
			// A child may have been created immediately before its parent died.
			killAt = time.Now().Add(100 * time.Millisecond)
		}
		var status unix.WaitStatus
		pid, err := unix.Wait4(-1, &status, waitOptions|unix.WNOHANG, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.ECHILD) {
			if s.trace.ExitCode < 0 {
				return errors.New("tracees disappeared before the initial process exit was observed")
			}
			return nil
		}
		if err != nil {
			return err
		}
		if pid == 0 {
			select {
			case <-signals:
			case <-done:
			case <-time.After(5 * time.Millisecond):
			}
			continue
		}
		if status.Exited() || status.Signaled() {
			if pid == s.trace.PID {
				if status.Exited() {
					s.trace.ExitCode = status.ExitStatus()
				} else {
					s.trace.ExitCode = 128 + int(status.Signal())
				}
			}
			if task := s.tasks[pid]; task != nil {
				group := task.tgid
				delete(s.tasks, pid)
				live := false
				for _, remaining := range s.tasks {
					if remaining.tgid == group {
						live = true
						break
					}
				}
				if !live {
					delete(s.applied, group)
				}
			}
			continue
		}
		if status.Stopped() {
			if err := s.stop(pid, status); err != nil && !errors.Is(err, unix.ESRCH) {
				return fmt.Errorf("tracing task %d: %w", pid, err)
			}
		}
	}
	return nil
}

// Record traces a child command without requiring root. All ptrace and wait
// operations occur on one OS thread, as required by Linux ptrace.
func Record(ctx context.Context, options Options) (*Trace, error) {
	info := architecture()
	transition, err := validateOptions(options, info)
	if err != nil {
		return nil, err
	}
	executable, err := exec.LookPath(options.Command[0])
	if err != nil {
		return nil, err
	}
	executable, err = filepath.Abs(executable)
	if err != nil {
		return nil, err
	}
	if resolved, err := filepath.EvalSymlinks(executable); err == nil {
		executable = resolved
	}
	if options.Duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, options.Duration)
		defer cancel()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGCHLD)
	defer signal.Stop(signals)

	start := time.Now()
	stdout := options.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	process, err := os.StartProcess(executable, options.Command, &os.ProcAttr{
		Env: os.Environ(), Files: []*os.File{os.Stdin, stdout, os.Stderr},
		Sys: &syscall.SysProcAttr{Ptrace: true},
	})
	if err != nil {
		return nil, fmt.Errorf("start tracee: %w", err)
	}
	defer process.Release()
	trace := &Trace{
		SchemaVersion: "2.0.0", Backend: "ptrace", RecordedAt: start.UTC().Format(time.RFC3339Nano),
		Arch: info.Name, KernelRelease: kernelRelease(), BinaryPath: executable,
		Arguments: options.Command, PID: process.Pid, StopReason: "exit", ExitCode: -1,
		Transition: transition, Events: []Event{}, rawMaps: make(map[mapping]bool),
	}
	s := &session{
		options: options, arch: info, trace: trace, start: start, symbolizer: newSymbolizer(),
		tasks: make(map[int]*task), seenTasks: make(map[int]bool), processes: make(map[int]bool),
		maps: make(map[int][]mapping), events: make(map[eventKey]int), phase: "init", applied: make(map[int]bool), runtimeSet: make(map[int]bool), denied: make(map[string]bool),
		runtimeProcs: make(map[int]bool), allowFrom: make(map[string]map[int]bool), allowedFrom: make(map[string]bool),
	}
	for function, names := range options.AllowFrom {
		s.allowFrom[function] = make(map[int]bool)
		for _, name := range names {
			s.allowFrom[function][info.SyscallNames[name]] = true
		}
	}
	for _, number := range options.RuntimeSyscalls {
		s.runtimeSet[number] = true
	}
	defer s.symbolizer.close()
	root := s.addTask(process.Pid, false, nil)
	complete := false
	defer func() {
		if !complete {
			s.drain()
		}
	}()

	var status unix.WaitStatus
	for {
		_, err = unix.Wait4(process.Pid, &status, waitOptions, nil)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil || !status.Stopped() {
		return nil, fmt.Errorf("target did not reach initial exec stop: %v (status %#x)", err, status)
	}
	if err := unix.PtraceSetOptions(process.Pid, traceOptions); err != nil {
		return nil, fmt.Errorf("set ptrace options: %w", err)
	}
	if options.TransitionFunc != "" {
		address, err := s.symbolizer.symbolAddress(process.Pid, options.TransitionFunc, s.readMaps(process.Pid, root.tgid))
		if err != nil {
			return nil, err
		}
		bp, err := setBreakpoint(process.Pid, address)
		if err != nil {
			return nil, fmt.Errorf("set phase breakpoint: %w", err)
		}
		root.breakpoint = bp
	}
	// PTRACE_TRACEME stops after the initial successful exec. Record that
	// known launch operation; later execve entries are observed normally.
	if options.TransitionSyscall == "execve" {
		s.trigger(root)
	}
	s.addEvent(info.SyscallNames["execve"], "execve", []Frame{})
	if err := unix.PtraceSyscall(process.Pid, 0); err != nil {
		return nil, err
	}
	if err := s.run(ctx, signals); err != nil {
		return nil, err
	}
	complete = true
	if len(options.RuntimeSyscalls) > 0 && trace.RuntimeInstallations == 0 {
		return nil, errors.New("target exited before runtime filter was installed")
	}
	trace.DurationSec = time.Since(start).Seconds()
	trace.Processes, trace.Tasks = len(s.processes), len(s.seenTasks)
	s.symbolizer.explain(trace.Events)
	trace.Finish()
	return trace, nil
}
