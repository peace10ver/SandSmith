//go:build linux && (amd64 || arm64)

package recorder

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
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
	runtimeProcs      map[int]bool
	allowFrom         map[string]map[int]bool // function -> syscall numbers it may use
	allowedFrom       map[string]bool
	landlocked        map[int]bool // threads confined by Landlock
	landlockRules     []landlockRule
	landlockHandled   uint64
	ephemeral         [2]int       // the kernel's ephemeral port range
	attackRequested   atomic.Bool  // SIGUSR2 under SANDSMITH_TEST_ATTACKS=1
	shadowStackChecks int          // --allow-from decisions taken from the CET shadow stack
	cwdRecorded       map[int]bool // serving processes whose working directory is filed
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

// addEvent files a syscall under the phase of the process that made it, so a
// worker still initializing when another one starts serving stays in "init",
// matching where the runtime layer is installed.
func (s *session) addEvent(phase string, number int, name string, frames []Frame) {
	key := eventKey{phase, number, frameKey(frames)}
	if index, ok := s.events[key]; ok {
		s.trace.Events[index].Count++
		return
	}
	s.events[key] = len(s.trace.Events)
	s.trace.Events = append(s.trace.Events, Event{phase, number, name, 1, frames})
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
			if err := installRuntime(pid, info, s.options.RuntimeSyscalls, s.options.SocketFamilies, len(s.allowFrom) > 0); err != nil {
				return fmt.Errorf("install runtime filter in process %d: %w", t.tgid, err)
			}
			s.applied[t.tgid] = true
			s.trace.RuntimeInstallations++
			fmt.Fprintf(os.Stderr, "SANDSMITH_RUNTIME_APPLIED pid=%d\n", t.tgid)
			// The pending entry was cancelled and will be observed again on
			// replay, now under the runtime filter.
			return nil
		}
		// Landlock binds one thread; each runtime thread gets it before its
		// first syscall under the runtime layer, which allows path calls.
		if s.landlockRules != nil && s.applied[t.tgid] && !s.landlocked[pid] {
			if err := installLandlock(pid, info, s.landlockRules, s.landlockHandled); err != nil {
				return fmt.Errorf("install Landlock in thread %d: %w", pid, err)
			}
			s.landlocked[pid] = true
			return nil
		}
		if inRuntime && s.attackRequested.CompareAndSwap(true, false) {
			lines, err := injectAttacks(pid, info)
			s.trace.attackLines = append(s.trace.attackLines, lines...)
			for _, line := range lines {
				fmt.Fprintln(os.Stderr, line)
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "SANDSMITH_TEST_ATTACKS failed: %v\n", err)
			}
			return nil
		}
		t.lastSyscall = name
		phase := "init"
		if inRuntime {
			phase = "runtime"
		}
		s.addEvent(phase, number, name, s.frames(pid, t, info))
		recordPath(s.trace.Paths, pid, t.tgid, name, info.Arguments, inRuntime)
		if inRuntime && !s.cwdRecorded[t.tgid] {
			s.cwdRecorded[t.tgid] = true
			recordWorkingDir(s.trace.Paths, pid)
		}
		if name == "socket" && inRuntime {
			s.trace.RuntimeSocketFamilies = insertSorted(s.trace.RuntimeSocketFamilies, int(int32(info.Arguments[0])))
		}
		if name == "bind" || name == "connect" {
			port, ok := inetPort(pid, info.Arguments[1], info.Arguments[2])
			ephemeral := port >= s.ephemeral[0] && port <= s.ephemeral[1]
			switch {
			case !ok:
			case name == "bind" && ephemeral:
				s.trace.NetPorts.BindAny = true
			case name == "bind":
				s.trace.NetPorts.Bind = insertSorted(s.trace.NetPorts.Bind, port)
			case ephemeral:
				s.trace.NetPorts.ConnectAny = true
			default:
				s.trace.NetPorts.Connect = insertSorted(s.trace.NetPorts.Connect, port)
			}
		}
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
	if !isSyscallInstruction(readBefore(pid, info.IP, syscallInstructionLength)) {
		fmt.Fprintf(os.Stderr, "SANDSMITH_CALLCHAIN_REJECTED syscall=%d reason=no-syscall-instruction\n", number)
		return "", false
	}
	// With a CET shadow stack the hardware keeps the return addresses, so a
	// ROP chain cannot forge the caller: judge from it and skip unwinding.
	if ssp, ok := shadowStackPointer(pid); ok {
		// The function holding the syscall instruction is not on the shadow stack; its callers are.
		if function, ok := s.allowedFunction(s.symbolizer.frame(maps, info.IP-1), number); ok {
			s.trace.shadowStackChecks++
			return function, true
		}
		for i := 0; i < allowFromDepth; i++ {
			var entry [8]byte
			if n, err := unix.PtracePeekData(pid, uintptr(ssp)+uintptr(8*i), entry[:]); err != nil || n != 8 {
				break
			}
			ret := binary.LittleEndian.Uint64(entry[:])
			if ret == 0 {
				break
			}
			if function, ok := s.allowedFunction(s.symbolizer.frame(maps, ret-1), number); ok {
				s.trace.shadowStackChecks++
				return function, true
			}
		}
		return "", false
	}
	seen := []string{}
	for i, f := range s.symbolizer.unwind(pid, maps, info.IP, info.SP, allowFromDepth) {
		seen = append(seen, f.Function+"@"+f.Source)
		// Every caller frame must return just after a call instruction; ROP
		// chains built from arbitrary gadgets usually fail this.
		if address, err := strconv.ParseUint(strings.TrimPrefix(f.Address, "0x"), 16, 64); i > 0 && (err != nil || !callPrecedes(readBefore(pid, address+1, 7))) {
			fmt.Fprintf(os.Stderr, "SANDSMITH_CALLCHAIN_REJECTED syscall=%d reason=frame-%d-not-after-call\n", number, i)
			return "", false
		}
		if function, ok := s.allowedFunction(f, number); ok {
			return function, true
		}
	}
	fmt.Fprintf(os.Stderr, "SANDSMITH_CALLCHAIN_NO_MATCH syscall=%d frames=%s\n", number, strings.Join(seen, ","))
	return "", false
}

// allowedFunction reports the function of frame f when --allow-from lets it make syscall number.
func (s *session) allowedFunction(f Frame, number int) (string, bool) {
	if f.Source != "elf" {
		return "", false
	}
	pc, err := strconv.ParseUint(strings.TrimPrefix(f.Offset, "0x"), 16, 64)
	if err != nil {
		return "", false
	}
	function := s.symbolizer.module(f.Binary).resolve(pc).Function
	return function, s.allowFrom[function][number]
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
	env := os.Environ()
	if len(options.RuntimeSyscalls) > 0 {
		env = preloadUnwinder(env, unwinderPaths)
	}
	if options.LandlockNet != nil {
		// Landlock is per thread and inherited by children: restricting this
		// locked thread confines the tracee from exec on. The launcher itself
		// never binds or connects.
		runtime.LockOSThread() // never unlocked: the restricted thread must not serve other goroutines
		if err := restrictNet(options.LandlockNet); err != nil {
			return nil, fmt.Errorf("landlock: %w", err)
		}
		fmt.Fprintf(os.Stderr, "SANDSMITH_LANDLOCK_NET bind=%v (any=%t) connect=%v (any=%t)\n", options.LandlockNet.Bind, options.LandlockNet.BindAny, options.LandlockNet.Connect, options.LandlockNet.ConnectAny)
	}
	process, err := os.StartProcess(executable, options.Command, &os.ProcAttr{
		Env: env, Files: []*os.File{os.Stdin, stdout, os.Stderr},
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
		NetPorts: &NetPorts{Bind: []int{}, Connect: []int{}}, Paths: &FilePaths{Write: []string{}, Read: []string{}},
	}
	s := &session{
		options: options, arch: info, trace: trace, start: start, symbolizer: newSymbolizer(),
		tasks: make(map[int]*task), seenTasks: make(map[int]bool), processes: make(map[int]bool),
		maps: make(map[int][]mapping), events: make(map[eventKey]int), phase: "init", applied: make(map[int]bool), runtimeSet: make(map[int]bool), denied: make(map[string]bool),
		runtimeProcs: make(map[int]bool), allowFrom: make(map[string]map[int]bool), allowedFrom: make(map[string]bool),
		landlocked: make(map[int]bool), ephemeral: ephemeralPorts(), cwdRecorded: make(map[int]bool),
	}
	if options.LandlockPaths != nil && len(options.RuntimeSyscalls) > 0 {
		if s.landlockHandled, err = landlockHandled(); err != nil {
			return nil, err
		}
		s.landlockRules = landlockRules(options.LandlockPaths)
		s.options.RuntimeSyscalls = slices.Clone(s.options.RuntimeSyscalls) // never grow the caller's slice
		for _, name := range LandlockPathCalls {
			if number, ok := info.SyscallNames[name]; ok && !slices.Contains(s.options.RuntimeSyscalls, number) {
				s.options.RuntimeSyscalls = append(s.options.RuntimeSyscalls, number)
			}
		}
		fmt.Fprintf(os.Stderr, "SANDSMITH_LANDLOCK_PATHS write=%v read=%v\n", options.LandlockPaths.Write, options.LandlockPaths.Read)
	}
	for function, names := range options.AllowFrom {
		s.allowFrom[function] = make(map[int]bool)
		for _, name := range names {
			s.allowFrom[function][info.SyscallNames[name]] = true
		}
	}
	for _, number := range s.options.RuntimeSyscalls {
		s.runtimeSet[number] = true
	}
	if os.Getenv("SANDSMITH_TEST_ATTACKS") == "1" { // test-only: bench in-process attacks for static binaries
		requests := make(chan os.Signal, 1)
		signal.Notify(requests, syscall.SIGUSR2)
		defer signal.Stop(requests)
		go func() {
			for range requests {
				s.attackRequested.Store(true)
			}
		}()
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
	s.addEvent("init", info.SyscallNames["execve"], "execve", []Frame{})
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

var unwinderPaths = []string{"/lib/x86_64-linux-gnu/libgcc_s.so.1", "/usr/lib/x86_64-linux-gnu/libgcc_s.so.1",
	"/lib/aarch64-linux-gnu/libgcc_s.so.1", "/usr/lib/aarch64-linux-gnu/libgcc_s.so.1",
	"/lib64/libgcc_s.so.1", "/usr/lib64/libgcc_s.so.1", "/lib/libgcc_s.so.1", "/usr/lib/libgcc_s.so.1"}

// preloadUnwinder loads libgcc_s up front. glibc dlopens it lazily in
// pthread_exit/pthread_cancel, and the runtime layer's W^X guard denies that
// executable mapping, so a worker thread exiting in the serving phase aborts
// (Apache graceful reload). Static binaries ignore LD_PRELOAD.
// shortcut: covers libgcc_s only; NSS or iconv modules dlopened while serving still fail, preload them the same way when a target needs them.
func preloadUnwinder(env []string, candidates []string) []string {
	library := ""
	for _, path := range candidates {
		if _, err := os.Stat(path); err == nil {
			library = path
			break
		}
	}
	if library == "" {
		return env
	}
	for i, entry := range env {
		if value, ok := strings.CutPrefix(entry, "LD_PRELOAD="); ok {
			if strings.Contains(value, "libgcc_s") {
				return env
			}
			out := append([]string{}, env...)
			out[i] = "LD_PRELOAD=" + library + ":" + value
			return out
		}
	}
	return append(append([]string{}, env...), "LD_PRELOAD="+library)
}

// readBefore returns the n bytes of tracee memory ending at address (nil on failure).
func readBefore(pid int, address uint64, n int) []byte {
	if address < uint64(n) {
		return nil
	}
	buf := make([]byte, n)
	if count, err := unix.PtracePeekData(pid, uintptr(address-uint64(n)), buf); err != nil || count != n {
		return nil
	}
	return buf
}

// inetPort reads the port of an AF_INET or AF_INET6 sockaddr in tracee memory.
func inetPort(pid int, address, length uint64) (int, bool) {
	if length < 4 {
		return 0, false
	}
	buf := make([]byte, 4)
	if count, err := unix.PtracePeekData(pid, uintptr(address), buf); err != nil || count != 4 {
		return 0, false
	}
	family := int(buf[0]) | int(buf[1])<<8
	if family != unix.AF_INET && family != unix.AF_INET6 {
		return 0, false
	}
	return int(buf[2])<<8 | int(buf[3]), true
}

// landlockNetPortAttr mirrors struct landlock_net_port_attr (Landlock ABI 4).
type landlockNetPortAttr struct {
	AllowedAccess uint64
	Port          uint64
}

const landlockRuleNetPort = 2

// restrictNet confines the calling thread, and every process it starts, to
// binding and connecting the listed TCP ports.
func restrictNet(ports *NetPorts) error {
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 || abi < 4 {
		return fmt.Errorf("kernel lacks Landlock network rules (ABI %d, errno %v)", abi, errno)
	}
	attr := unix.LandlockRulesetAttr{}
	if !ports.BindAny {
		attr.Access_net |= unix.LANDLOCK_ACCESS_NET_BIND_TCP
	}
	if !ports.ConnectAny {
		attr.Access_net |= unix.LANDLOCK_ACCESS_NET_CONNECT_TCP
	}
	if attr.Access_net == 0 {
		return nil // both directions use ephemeral ports: nothing to limit
	}
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), 16, 0) // sizeof(attr) up to access_net
	if errno != 0 {
		return fmt.Errorf("create ruleset: %w", errno)
	}
	defer unix.Close(int(fd))
	add := func(access uint64, ports []int) error {
		for _, port := range ports {
			if access == 0 {
				break // direction not handled
			}
			rule := landlockNetPortAttr{AllowedAccess: access, Port: uint64(port)}
			if _, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, fd, landlockRuleNetPort, uintptr(unsafe.Pointer(&rule)), 0, 0, 0); errno != 0 {
				return fmt.Errorf("add port %d: %w", port, errno)
			}
		}
		return nil
	}
	if err := add(attr.Access_net&unix.LANDLOCK_ACCESS_NET_BIND_TCP, ports.Bind); err != nil {
		return err
	}
	if err := add(attr.Access_net&unix.LANDLOCK_ACCESS_NET_CONNECT_TCP, ports.Connect); err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); errno != 0 {
		return fmt.Errorf("restrict self: %w", errno)
	}
	return nil
}

// ephemeralPorts reads the local port range the kernel picks ephemeral ports from.
func ephemeralPorts() [2]int {
	ports := [2]int{32768, 60999}
	if data, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range"); err == nil {
		fmt.Sscan(string(data), &ports[0], &ports[1]) //nolint:errcheck // keep the default on a parse error
	}
	return ports
}
