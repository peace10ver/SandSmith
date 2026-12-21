//go:build linux && amd64

package recorder

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// sandsmith run installs the runtime layer with seccomp user notification
// instead of tracing every syscall: a helper process applies a filter whose
// non-allowlisted calls go to the launcher (SECCOMP_RET_USER_NOTIF), then
// executes the target. When a process crosses the transition, the launcher
// attaches to each of its threads only long enough to inject Landlock.

// stage2Arg is argv[0] of the launcher's re-executed helper.
const stage2Arg = "sandsmith-stage2"

type stage2Config struct {
	Executable string   `json:"executable"`
	Argv       []string `json:"argv"`
	Env        []string `json:"env"`
	Filter     []byte   `json:"filter"`
}

// MaybeStage2 runs the helper when this process is one; call it first in main.
// Go cannot run code between fork and exec, so the launcher re-executes itself.
func MaybeStage2() {
	if len(os.Args) == 0 || os.Args[0] != stage2Arg {
		return
	}
	err := stage2()
	fmt.Fprintf(os.Stderr, "sandsmith: launch target: %v\n", err)
	os.Exit(127)
}

func stage2() error {
	runtime.LockOSThread() // seccomp binds this thread, which then executes the target
	config := os.NewFile(3, "config")
	var cfg stage2Config
	if err := json.NewDecoder(config).Decode(&cfg); err != nil {
		return err
	}
	config.Close()
	if len(cfg.Filter) == 0 || len(cfg.Filter)%8 != 0 {
		return errors.New("invalid filter")
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	prog := unix.SockFprog{Len: uint16(len(cfg.Filter) / 8), Filter: (*unix.SockFilter)(unsafe.Pointer(&cfg.Filter[0]))}
	// Once the launcher has received a call, a signal no longer interrupts the
	// wait (Linux 5.19+): without this a SIGCHLD storm fails calls that never
	// fail natively (gunicorn's arbiter dies on os.umask under load).
	flags := uintptr(unix.SECCOMP_FILTER_FLAG_NEW_LISTENER | unix.SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV)
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, flags, uintptr(unsafe.Pointer(&prog)))
	if errno == unix.EINVAL { // an older kernel
		_, _, errno = unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_NEW_LISTENER, uintptr(unsafe.Pointer(&prog)))
	}
	if errno != 0 {
		return fmt.Errorf("install filter: %w", errno)
	}
	// The listener is close-on-exec. execve always notifies, so it waits
	// until the launcher has taken the listener from this process.
	return syscall.Exec(cfg.Executable, cfg.Argv, cfg.Env)
}

// Mirrors of struct seccomp_notif, seccomp_data and seccomp_notif_resp.
type seccompData struct {
	Nr   int32
	Arch uint32
	IP   uint64
	Args [6]uint64
}

type seccompNotif struct {
	ID    uint64
	Pid   uint32
	Flags uint32
	Data  seccompData
}

type seccompResp struct {
	ID    uint64
	Val   int64
	Error int32
	Flags uint32
}

type verdict int

const (
	allowCall verdict = iota
	denyCall
	denyExecutableMemory
	checkCaller     // outside the allowlist: an --allow-from caller may still use it
	denyPlantedCode // running or mapping code from a writable directory that held none in training
)

type procPhase struct {
	start   string // /proc/PID/stat start time, so a reused PID is not mistaken for its predecessor
	runtime bool
	jit     int8 // writable code mapped: 0 not yet checked, 1 yes, -1 no
}

type supervisor struct {
	listener   int
	allowed    map[int]bool
	sockets    []SocketKind // nil: any socket
	transition int          // syscall number, -1 for none
	after      time.Duration
	start      time.Time
	allowFrom  map[string]map[int]bool
	names      map[int]string
	launcher   int
	root       int
	rules      []landlockRule // nil: no Landlock path rules
	execs      []string       // programs the exec lock lets initializing processes run
	paths      *FilePaths     // nil: no Landlock path rules, no planted-code check
	forkFilter []byte         // injected at the transition: forks denied in the kernel (nil: the supervisor judges them)
	handled    uint64

	mu            sync.Mutex
	procs         map[int]procPhase      // thread group -> phase
	held          map[int][]seccompNotif // thread group being confined -> its calls, answered once it is
	anyRuntime    bool
	installations int
	reported      map[string]bool
	attackLines   []string

	reap       sync.Mutex   // held while ptrace stops are pending, so the reaper cannot take them
	confineMu  sync.Mutex   // one process at a time is confined
	injecting  atomic.Int64 // thread whose Landlock calls are being injected: let them through
	execLocked atomic.Bool  // processes still initializing may only execute the target (lockExec)

	symbolMu   sync.Mutex // the symbolizer caches are not safe for concurrent use
	symbolizer *symbolizer
}

// decide judges one call by the phase of the process making it. It runs
// only on scalar arguments, which the kernel has already copied, so letting
// the call continue cannot race with the caller rewriting its memory.
func (sv *supervisor) decide(inRuntime bool, number int, args [6]uint64) verdict {
	if !inRuntime {
		return allowCall
	}
	switch {
	case (number == unix.SYS_MMAP || number == unix.SYS_MPROTECT) && args[2]&unix.PROT_EXEC != 0:
		return denyExecutableMemory // no call site may create executable memory while serving
	case !sv.allowed[number]:
		return checkCaller
	case number == unix.SYS_CLONE && args[0]&unix.CLONE_THREAD == 0:
		return checkCaller // a new process, not a thread
	case number == unix.SYS_RENAMEAT2 && args[4]&unix.RENAME_WHITEOUT != 0:
		return checkCaller // overlayfs whiteout: Landlock missed it (CVE-2026-89560)
	case number == unix.SYS_SOCKET && sv.sockets != nil && !slices.ContainsFunc(sv.sockets, func(k SocketKind) bool { return k.Allows(SocketKindOf(args)) }):
		return checkCaller
	}
	return allowCall
}

func readStatusIDs(tid int) (tgid, ppid int, err error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", tid))
	if err != nil {
		return 0, 0, err
	}
	tgid, ppid = -1, -1
	for _, line := range strings.Split(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, "Tgid:"); ok {
			tgid, _ = strconv.Atoi(strings.TrimSpace(value))
		} else if value, ok := strings.CutPrefix(line, "PPid:"); ok {
			ppid, _ = strconv.Atoi(strings.TrimSpace(value))
		}
	}
	if tgid <= 0 || ppid < 0 {
		return 0, 0, fmt.Errorf("unreadable status of %d", tid)
	}
	return tgid, ppid, nil
}

// startTime returns field 22 of /proc/PID/stat (after the parenthesized name).
func startTime(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return ""
	}
	end := strings.LastIndexByte(string(data), ')')
	if end < 0 {
		return ""
	}
	fields := strings.Fields(string(data[end+1:]))
	if len(fields) < 20 {
		return ""
	}
	return fields[19]
}

type ancestor struct {
	pid   int
	start string
}

// phase returns a thread's process and whether it is serving, advancing it
// when this call is the transition; confine reports that Landlock must now
// be injected into the process's threads. A process first seen inherits the phase
// of its nearest known ancestor, as forked children inherit filters.
// shortcut: an orphan whose ancestors all exited counts as serving once any process serves (fail closed); track forks when a daemonizing target needs it.
func (sv *supervisor) phase(tid, number int) (tgid int, serving, confine bool, err error) {
	tgid, ppid, err := readStatusIDs(tid)
	if err != nil {
		return 0, false, false, err
	}
	start := startTime(tgid)
	sv.mu.Lock()
	current, known := sv.procs[tgid]
	sv.mu.Unlock()
	var chain []ancestor
	if !known || current.start != start {
		for p := ppid; p > 1 && p != sv.launcher && len(chain) < 64; {
			chain = append(chain, ancestor{p, startTime(p)})
			if _, next, err := readStatusIDs(p); err == nil {
				p = next
			} else {
				break
			}
		}
	}
	sv.mu.Lock()
	defer sv.mu.Unlock()
	current, known = sv.procs[tgid]
	if !known || current.start != start {
		current = procPhase{start: start, runtime: sv.anyRuntime}
		for _, a := range chain {
			if parent, ok := sv.procs[a.pid]; ok && parent.start == a.start {
				current.runtime = parent.runtime
				break
			}
		}
	}
	if !current.runtime && (number == sv.transition || (sv.after > 0 && time.Since(sv.start) >= sv.after)) {
		current.runtime, confine = true, sv.rules != nil || sv.forkFilter != nil || sv.needsExecLock()
		if confine {
			sv.held[tgid] = []seccompNotif{}
		}
		sv.anyRuntime = true
		sv.installations++
		fmt.Fprintf(os.Stderr, "SANDSMITH_RUNTIME_APPLIED pid=%d\n", tgid)
	}
	sv.procs[tgid] = current
	return tgid, current.runtime, confine, nil
}

// confine injects Landlock into every thread of a process that has just
// entered the serving phase. Threads created by confined threads inherit
// the domain, so rescanning until no new thread appears covers them all.
// A failure kills the target: serving without the path rules would be
// silently weaker.
func (sv *supervisor) confine(tgid int, start string) {
	sv.confineMu.Lock()
	defer sv.confineMu.Unlock()
	sv.reap.Lock()
	var err error
	if sv.rules != nil || sv.forkFilter != nil {
		err = sv.confineThreads(tgid, sv.rules, sv.handled, sv.forkFilter)
	}
	if err == nil && sv.needsExecLock() && sv.execLocked.CompareAndSwap(false, true) {
		err = sv.lockExec(tgid) // before this process's held calls are answered
	}
	sv.reap.Unlock()
	defer func() { // answer the held calls; ones whose caller confine interrupted get ENOENT
		sv.mu.Lock()
		held := sv.held[tgid]
		delete(sv.held, tgid)
		sv.mu.Unlock()
		for _, n := range held {
			sv.handle(n)
		}
	}()
	if err != nil && startTime(tgid) == start && !exiting(tgid) { // a process that exited meanwhile needs nothing
		fmt.Fprintf(os.Stderr, "SANDSMITH_LANDLOCK_FAILED pid=%d error=%v\n", tgid, err)
		unix.Kill(-sv.root, unix.SIGKILL) //nolint:errcheck
	}
}

// initLock says what lockExec confines in processes still initializing:
// execution when training saw no exec once serving had begun, files when
// the profile records where they read (init_read).
func (sv *supervisor) initLock() (execs, files bool) {
	return !sv.allowed[unix.SYS_EXECVE] && !sv.allowed[unix.SYS_EXECVEAT], sv.paths != nil && sv.paths.InitRead != nil
}

func (sv *supervisor) needsExecLock() bool {
	execs, files := sv.initLock()
	return (execs || files) && !sv.execLocked.Load()
}

// lockExec runs when the first process starts serving. Processes that never
// serve (a master, PostgreSQL's background processes) keep initialization's
// freedom, and a worker that corrupts their shared memory (CVE-2019-0211)
// could make one run a shell. Each gets a Landlock layer that handles only
// execution and allows only the target and its ELF interpreter, so a master
// can still re-execute itself on reload (HAProxy). Landlock checks the path
// in the kernel; judging execve's path argument here could be raced.
// With init_read the layer also confines files: reads to where training read
// (init_read, read) and writes to where it wrote, so a hijacked master or a
// helper shell (Erlang's erl_child_setup runs os:cmd) cannot read files the
// program never read, while a reload rereads the same configuration.
func (sv *supervisor) lockExec(serving int) error {
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", sv.root))
	if err != nil {
		return err
	}
	lockExecs, lockFiles := sv.initLock()
	var rules []landlockRule
	var handled uint64
	if lockFiles {
		handled = sv.handled &^ unix.LANDLOCK_ACCESS_FS_EXECUTE // no execution from data directories
		for _, rule := range landlockRules(sv.paths) {
			rule.access &^= unix.LANDLOCK_ACCESS_FS_EXECUTE
			rules = append(rules, rule)
		}
		for _, dir := range sv.paths.InitRead {
			rules = append(rules, landlockRule{dir, landlockRead})
		}
		// a /proc/self rule opened here covers only this process, not workers it forks later
		if slices.ContainsFunc(sv.paths.Read, func(path string) bool { return under(path, "/proc/self") }) {
			rules = append(rules, landlockRule{"/proc", landlockRead})
		}
	}
	if lockExecs {
		handled |= unix.LANDLOCK_ACCESS_FS_EXECUTE
		for _, program := range append([]string{exe}, sv.execs...) {
			for _, path := range []string{program, elfInterpreter(program), scriptInterpreter(program)} {
				if path != "" { // a script's interpreter reads it
					rules = append(rules, landlockRule{path, unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_READ_FILE})
				}
			}
		}
	}
	done := map[int]bool{serving: true}
	for { // a process forked meanwhile by one not yet locked is found by the next scan
		fresh := false
		for _, tgid := range descendants(sv.root) {
			sv.mu.Lock()
			isServing := sv.procs[tgid].runtime
			sv.mu.Unlock()
			if done[tgid] || isServing { // serving processes cannot exec: the runtime layer denies it
				continue
			}
			fresh, done[tgid] = true, true
			own := rules
			if lockFiles { // logs it holds open: a master reopens them on USR1 and HUP, wherever this run's configuration put them
				for _, dir := range openWriteDirs(tgid) {
					own = append(slices.Clip(own), landlockRule{dir, landlockWrite &^ unix.LANDLOCK_ACCESS_FS_EXECUTE})
				}
			}
			if err := sv.confineThreads(tgid, own, handled, nil); err != nil && !exiting(tgid) {
				return fmt.Errorf("exec lock of %d: %w", tgid, err)
			}
		}
		if !fresh {
			return nil
		}
	}
}

// openWriteDirs are the directories of regular files pid holds open for writing.
func openWriteDirs(pid int) []string {
	entries, _ := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	var dirs []string
	for _, entry := range entries {
		path, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, entry.Name()))
		info, statErr := os.Stat(path)
		if err != nil || statErr != nil || !info.Mode().IsRegular() {
			continue
		}
		fdinfo, _ := os.ReadFile(fmt.Sprintf("/proc/%d/fdinfo/%s", pid, entry.Name()))
		for _, line := range strings.Split(string(fdinfo), "\n") {
			if value, ok := strings.CutPrefix(line, "flags:"); ok {
				flags, _ := strconv.ParseUint(strings.TrimSpace(value), 8, 64)
				if dir, ok := ruleDir(path, true); ok && flags&unix.O_ACCMODE != unix.O_RDONLY {
					dirs = insertSortedString(dirs, dir)
				}
			}
		}
	}
	return dirs
}

// descendants lists root and every process below it.
func descendants(root int) []int {
	entries, _ := os.ReadDir("/proc")
	parent := map[int]int{}
	for _, entry := range entries {
		if pid, err := strconv.Atoi(entry.Name()); err == nil {
			if _, ppid, err := readStatusIDs(pid); err == nil {
				parent[pid] = ppid
			}
		}
	}
	return treeOf(root, parent)
}

func treeOf(root int, parent map[int]int) []int {
	var tree []int
	for pid := range parent {
		for p, depth := pid, 0; p > 1 && depth < 64; p, depth = parent[p], depth+1 {
			if p == root {
				tree = append(tree, pid)
				break
			}
		}
	}
	slices.Sort(tree)
	return tree
}

// elfInterpreter returns a dynamic executable's PT_INTERP, which execve also opens for execution.
// scriptInterpreter is the program a "#!" line names, which the kernel also
// executes; "" for anything else.
func scriptInterpreter(path string) string {
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	head := make([]byte, 256)
	n, _ := file.Read(head)
	line, _, _ := strings.Cut(string(head[:n]), "\n")
	if fields := strings.Fields(strings.TrimPrefix(line, "#!")); strings.HasPrefix(line, "#!") && len(fields) > 0 {
		return fields[0]
	}
	return ""
}

func elfInterpreter(path string) string {
	file, err := elf.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	for _, prog := range file.Progs {
		if prog.Type == elf.PT_INTERP {
			data := make([]byte, prog.Filesz)
			if _, err := prog.ReadAt(data, 0); err == nil {
				return strings.TrimRight(string(data), "\x00")
			}
		}
	}
	return ""
}

// jit reports whether a serving process already has writable code: memory
// that is writable and executable at once (the JVM's code cache, V8) or one
// file mapped both writable and executable (Erlang's JIT maps a memfd twice).
// Injected code can be written there, so W^X protects nothing and would only
// break the next compilation. A serving process cannot create such a mapping
// (that needs executable memory, which W^X denies), so the answer is kept.
func (sv *supervisor) jit(tgid int) bool {
	sv.mu.Lock()
	known := sv.procs[tgid].jit
	sv.mu.Unlock()
	if known != 0 {
		return known > 0
	}
	maps, _ := os.ReadFile(fmt.Sprintf("/proc/%d/maps", tgid))
	n := writableCode(string(maps))
	sv.mu.Lock()
	if current, ok := sv.procs[tgid]; ok {
		current.jit = map[bool]int8{true: 1, false: -1}[n > 0]
		sv.procs[tgid] = current
	}
	sv.mu.Unlock()
	if n > 0 {
		sv.reportOnce(fmt.Sprintf("SANDSMITH_WX_RELAXED pid=%d writable_code_mappings=%d", tgid, n))
	}
	return n > 0
}

func writableCode(maps string) int {
	n := 0
	shared := map[string]string{} // device:inode -> permissions seen
	for _, line := range strings.Split(maps, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		perms := fields[1]
		if strings.HasPrefix(perms, "rwx") {
			n++
		} else if fields[4] != "0" && strings.HasSuffix(perms, "s") {
			key := fields[3] + ":" + fields[4]
			seen := shared[key] + perms
			if strings.Contains(seen, "w") && strings.Contains(seen, "x") && !strings.Contains(shared[key], "done") {
				n++
				seen += "done"
			}
			shared[key] = seen
		}
	}
	return n
}

// hold queues a call from a process that is being confined.
// releaseHeld answers a thread's held calls with ERESTARTSYS once confine
// has asked it to stop: the stop is pending, so the kernel restarts each
// call after it instead of returning the error, and the replay is held again.
func (sv *supervisor) releaseHeld(tid int) {
	sv.mu.Lock()
	var mine []seccompNotif
	for tgid, queue := range sv.held {
		kept := queue[:0]
		for _, n := range queue {
			if int(n.Pid) == tid {
				mine = append(mine, n)
			} else {
				kept = append(kept, n)
			}
		}
		sv.held[tgid] = kept
	}
	sv.mu.Unlock()
	for _, n := range mine {
		resp := seccompResp{ID: n.ID, Error: -errRestartSys}
		unix.Syscall(unix.SYS_IOCTL, uintptr(sv.listener), unix.SECCOMP_IOCTL_NOTIF_SEND, uintptr(unsafe.Pointer(&resp))) //nolint:errcheck
	}
}

const errRestartSys = 512 // ERESTARTSYS, kernel-internal: never reaches the program when a stop or signal is pending

func (sv *supervisor) hold(tgid int, n seccompNotif) bool {
	sv.mu.Lock()
	defer sv.mu.Unlock()
	queue, confining := sv.held[tgid]
	if confining {
		sv.held[tgid] = append(queue, n)
	}
	return confining
}

func (sv *supervisor) confineThreads(tgid int, rules []landlockRule, handled uint64, filter []byte) error {
	runtime.LockOSThread() // every ptrace request must come from the attaching thread
	defer runtime.UnlockOSThread()
	done := map[int]bool{}
	for {
		entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", tgid))
		if err != nil {
			return err
		}
		fresh := false
		for _, entry := range entries {
			tid, err := strconv.Atoi(entry.Name())
			if err != nil || done[tid] {
				continue
			}
			fresh, done[tid] = true, true
			if ioWorker(tid) {
				continue
			}
			info, err := seizeToEntry(tid, sv.releaseHeld)
			if errors.Is(err, errThreadGone) {
				continue
			}
			if err == nil {
				sv.injecting.Store(int64(tid))
				err = installConfinement(tid, info, rules, handled, filter)
				sv.injecting.Store(0)
			}
			unix.PtraceDetach(tid) //nolint:errcheck
			if err != nil && !errors.Is(err, unix.ESRCH) {
				return fmt.Errorf("thread %d: %w", tid, err)
			}
		}
		if !fresh {
			return nil
		}
	}
}

func (sv *supervisor) reportOnce(line string) {
	sv.mu.Lock()
	defer sv.mu.Unlock()
	if !sv.reported[line] {
		sv.reported[line] = true
		fmt.Fprintln(os.Stderr, line)
	}
}

func (sv *supervisor) name(number int) string {
	if name, ok := sv.names[number]; ok {
		return name
	}
	return fmt.Sprintf("syscall_%d", number)
}

func (sv *supervisor) handle(n seccompNotif) {
	number := int(n.Data.Nr)
	resp := seccompResp{ID: n.ID}
	if int64(n.Pid) == sv.injecting.Load() {
		resp.Flags = unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE
		unix.Syscall(unix.SYS_IOCTL, uintptr(sv.listener), unix.SECCOMP_IOCTL_NOTIF_SEND, uintptr(unsafe.Pointer(&resp))) //nolint:errcheck
		return
	}
	tgid, inRuntime, confine, err := sv.phase(int(n.Pid), number)
	if err == nil && sv.hold(tgid, n) {
		// Unanswered until every thread is confined: a caller that confine
		// interrupts replays its call, which must not be served (accept a
		// connection for a thread still without Landlock) before then.
		// Not on a worker: the injected calls need the workers.
		if confine {
			go sv.confine(tgid, startTime(tgid))
		}
		return
	}
	v := denyCall // the caller vanished or is unreadable: fail closed
	if err == nil {
		v = sv.decide(inRuntime, number, n.Data.Args)
	}
	if v == checkCaller && len(sv.allowFrom) > 0 {
		if function, ok := sv.allowedCaller(int(n.Pid), tgid, n.Data.IP, number); ok {
			sv.reportOnce(fmt.Sprintf("SANDSMITH_RUNTIME_ALLOWED syscall=%s from=%s", sv.name(number), function))
			v = allowCall
		}
	}
	if v == denyExecutableMemory && sv.jit(tgid) {
		v = allowCall
	}
	planted := ""
	if v == allowCall && sv.paths != nil {
		if path := codeTarget(int(n.Pid), number, n.Data.Args); path != "" && sv.paths.Planted(path) {
			v, planted = denyPlantedCode, path
		}
	}
	switch v {
	case allowCall:
		resp.Flags = unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE
	case denyExecutableMemory:
		resp.Error = -int32(unix.EPERM)
		sv.reportOnce("SANDSMITH_WX_DENIED syscall=" + sv.name(number))
	case denyPlantedCode: // EACCES, as from a noexec mount
		resp.Error = -int32(unix.EACCES)
		sv.reportOnce(fmt.Sprintf("SANDSMITH_PLANTED_CODE_DENIED syscall=%s path=%s", sv.name(number), planted))
	default:
		resp.Error = -int32(unix.EPERM)
		sv.reportOnce(fmt.Sprintf("SANDSMITH_RUNTIME_DENIED syscall=%s errno=1", sv.name(number)))
	}
	// ENOENT: the caller died or was interrupted; nothing waits for this answer.
	unix.Syscall(unix.SYS_IOCTL, uintptr(sv.listener), unix.SECCOMP_IOCTL_NOTIF_SEND, uintptr(unsafe.Pointer(&resp))) //nolint:errcheck
}

// serve receives notifications on one goroutine and judges them on a pool
// of workers, so a slow --allow-from stack walk does not hold up other
// threads. It returns when no process uses the filter any more, or on done.
func (sv *supervisor) serve(done <-chan struct{}) {
	workers := min(max(runtime.NumCPU(), 2), 8)
	jobs := make(chan seccompNotif, 64)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range jobs {
				sv.handle(n)
			}
		}()
	}
	defer func() {
		close(jobs)
		wg.Wait()
	}()
	fds := []unix.PollFd{{Fd: int32(sv.listener), Events: unix.POLLIN}}
	for {
		select {
		case <-done:
			return
		default:
		}
		count, err := unix.Poll(fds, 100)
		if errors.Is(err, unix.EINTR) || count == 0 {
			continue
		}
		if err != nil {
			return
		}
		if fds[0].Revents&unix.POLLIN != 0 {
			var n seccompNotif // RECV requires a zeroed buffer
			if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(sv.listener), unix.SECCOMP_IOCTL_NOTIF_RECV, uintptr(unsafe.Pointer(&n))); errno == 0 {
				jobs <- n
			}
			continue
		}
		if fds[0].Revents&(unix.POLLHUP|unix.POLLERR) != 0 {
			return
		}
	}
}

// syscallSP reads the stack pointer of a thread blocked in a syscall.
func syscallSP(tid int) (uint64, bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/syscall", tid))
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(data)) // nr, six arguments, sp, pc
	if len(fields) != 9 {
		return 0, false
	}
	sp, err := strconv.ParseUint(strings.TrimPrefix(fields[7], "0x"), 16, 64)
	return sp, err == nil
}

// allowedCaller lets a call outside the allowlist proceed only if a caller
// on the stack is an AllowFrom function whose list holds it. Without ptrace
// only the stack pointer is known, so frames whose unwind rule needs another
// register (a frame-pointer CFA) end the walk; that only narrows.
// shortcut: a stack is attacker-influenced memory, so ROP can fake a caller; this raises the bar, it is not a proof.
func (sv *supervisor) allowedCaller(tid, tgid int, ip uint64, number int) (string, bool) {
	sp, ok := syscallSP(tid)
	if !ok {
		return "", false
	}
	maps, err := processMaps(tgid)
	if err != nil {
		return "", false
	}
	if !isSyscallInstruction(readBefore(tid, ip, syscallInstructionLength)) {
		fmt.Fprintf(os.Stderr, "SANDSMITH_CALLCHAIN_REJECTED syscall=%d reason=no-syscall-instruction\n", number)
		return "", false
	}
	regs := registers{stackRegister: sp}
	if fp, ok := frameBase(tid, maps, sp); ok {
		regs[baseRegister] = fp
	}
	sv.symbolMu.Lock()
	defer sv.symbolMu.Unlock()
	first := sv.symbolizer.frame(maps, ip-1)
	first.Unwind = "instruction"
	frames := sv.symbolizer.unwindFrom(tid, maps, []Frame{first}, regs, allowFromDepth)
	seen := []string{}
	for i, f := range frames {
		// Every caller frame must return just after a call instruction; ROP
		// chains built from arbitrary gadgets usually fail this.
		if address, err := strconv.ParseUint(strings.TrimPrefix(f.Address, "0x"), 16, 64); i > 0 && (err != nil || !callPrecedes(readBefore(tid, address+1, 7))) {
			fmt.Fprintf(os.Stderr, "SANDSMITH_CALLCHAIN_REJECTED syscall=%d reason=frame-%d-not-after-call\n", number, i)
			return "", false
		}
		function := "??"
		if pc, err := strconv.ParseUint(strings.TrimPrefix(f.Offset, "0x"), 16, 64); err == nil && f.Source == "elf" {
			function = sv.symbolizer.module(f.Binary).resolve(pc).Function
		}
		if sv.allowFrom[function][number] {
			return function, true
		}
		seen = append(seen, fmt.Sprintf("%s@%s+%s", function, f.Binary, f.Offset))
	}
	fmt.Fprintf(os.Stderr, "SANDSMITH_CALLCHAIN_NO_MATCH syscall=%d frames=%s\n", number, strings.Join(seen, ","))
	return "", false
}

// frameBase recovers the frame pointer from the stack alone: frame-pointer
// code (Ubuntu builds glibc so) finds its CFA through RBP, which a seccomp
// notification does not carry. RBP points at the lowest saved-frame slot
// above sp; a slot qualifies when it starts two links, each a saved RBP
// higher on the stack next to a return address just after a call.
// A function that saves RBP itself overrides the guess through its CFI.
// shortcut: stale locals shaped like two frame links would mislead it; read the registers with a brief ptrace stop if that shows up.
func frameBase(pid int, maps []mapping, sp uint64) (uint64, bool) {
	link := func(slot uint64) (uint64, bool) {
		var data [16]byte
		if n, err := readMemory(pid, slot, data[:]); err != nil || n != 16 {
			return 0, false
		}
		next, ret := binary.LittleEndian.Uint64(data[:8]), binary.LittleEndian.Uint64(data[8:])
		m, ok := findMapping(maps, ret-1)
		return next, ok && strings.Contains(m.perms, "x") && callPrecedes(readBefore(pid, ret, 7))
	}
	upward := func(slot, next uint64) bool { return next == 0 || (next > slot && next-slot < 1<<20 && next%8 == 0) }
	for slot := sp; slot < sp+16384; slot += 8 {
		next, ok := link(slot)
		if !ok || next == 0 || !upward(slot, next) {
			continue
		}
		if after, ok := link(next); ok && upward(next, after) {
			return slot, true
		}
	}
	return 0, false
}

// takeListener copies the helper's seccomp listener into the launcher.
func takeListener(pid int, timeout time.Duration) (int, error) {
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return -1, fmt.Errorf("pidfd_open: %w", err)
	}
	defer unix.Close(pidfd)
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		var status unix.WaitStatus
		if done, _ := unix.Wait4(pid, &status, unix.WNOHANG, nil); done == pid {
			return -1, fmt.Errorf("helper exited before installing the filter (status %#x)", status)
		}
		entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if link, _ := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, entry.Name())); link == "anon_inode:seccomp notify" {
				fd, _ := strconv.Atoi(entry.Name())
				listener, err := unix.PidfdGetfd(pidfd, fd, 0)
				if err != nil {
					return -1, fmt.Errorf("pidfd_getfd: %w", err)
				}
				return listener, nil
			}
		}
	}
	return -1, errors.New("timed out waiting for the helper's seccomp listener")
}

// Enforce runs a command under the runtime layer: the filter from exec on,
// with the supervisor answering calls outside the allowlist, and Landlock
// injected into each process when it crosses the transition.
func Enforce(ctx context.Context, options Options) (*Trace, error) {
	info := architecture()
	transition, err := validateOptions(options, info)
	if err != nil {
		return nil, err
	}
	if len(options.RuntimeSyscalls) == 0 || len(options.RuntimeSyscalls) > 2000 {
		return nil, fmt.Errorf("invalid runtime allowlist size %d", len(options.RuntimeSyscalls))
	}
	if transition.Method != "syscall" && transition.Method != "time" {
		return nil, errors.New("run needs --transition-syscall or --transition-after")
	}
	for function, names := range options.AllowFrom {
		if function == "" || len(names) == 0 {
			return nil, fmt.Errorf("allow-from %q needs a function and at least one syscall", function)
		}
		for _, name := range names {
			if _, ok := info.SyscallNames[name]; !ok {
				return nil, fmt.Errorf("allow-from %s: unknown syscall %q", function, name)
			}
		}
	}
	executable, err := resolveExecutable(options.Command[0])
	if err != nil {
		return nil, err
	}
	if options.Duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, options.Duration)
		defer cancel()
	}
	start := time.Now()
	numbers := slices.Clone(options.RuntimeSyscalls)
	env := preloadUnwinder(os.Environ(), unwinderPaths)
	cfg := stage2Config{Executable: executable, Argv: options.Command, Env: env}
	var rules []landlockRule
	var handled uint64
	var execs []string
	if options.LandlockPaths != nil {
		execs = options.LandlockPaths.Exec
		if handled, err = landlockHandled(); err != nil {
			return nil, fmt.Errorf("landlock: %w", err)
		}
		rules = append([]landlockRule{}, landlockRules(options.LandlockPaths)...)
		for _, name := range LandlockPathCalls { // seccomp cannot judge a path, Landlock can
			if number, ok := info.SyscallNames[name]; ok && !slices.Contains(numbers, number) {
				numbers = append(numbers, number)
			}
		}
		fmt.Fprintf(os.Stderr, "SANDSMITH_LANDLOCK_PATHS write=%v read=%v\n", options.LandlockPaths.Write, options.LandlockPaths.Read)
	}
	sv := &supervisor{
		allowed: map[int]bool{}, transition: -1, after: options.TransitionAfter, start: start,
		allowFrom: map[string]map[int]bool{}, names: info.SyscallNumbers, launcher: os.Getpid(),
		rules: rules, handled: handled, execs: execs, paths: options.LandlockPaths,
		procs: map[int]procPhase{}, held: map[int][]seccompNotif{}, reported: map[string]bool{}, symbolizer: newSymbolizer(),
	}
	defer sv.symbolizer.close()
	for _, number := range numbers {
		sv.allowed[number] = true
	}
	sv.sockets = options.Sockets
	for function, names := range options.AllowFrom {
		sv.allowFrom[function] = map[int]bool{}
		for _, name := range names {
			sv.allowFrom[function][info.SyscallNames[name]] = true
		}
	}
	notify := []int{unix.SYS_EXECVE, unix.SYS_EXECVEAT}
	if options.TransitionSyscall != "" {
		sv.transition = info.SyscallNames[options.TransitionSyscall]
		notify = append(notify, sv.transition)
	}
	forkInKernel := true // unless an --allow-from function may fork while serving: the supervisor checks its caller
	for _, numbers := range sv.allowFrom {
		forkInKernel = forkInKernel && !numbers[unix.SYS_CLONE]
	}
	if forkInKernel {
		sv.forkFilter = ForkFilterBytes()
	}
	cfg.Filter = RuntimeFilterBytes(numbers, options.Sockets, notify, forkInKernel)

	if options.LandlockNet != nil {
		// Landlock is per thread and inherited by children: restricting this
		// locked thread confines the helper and target. The launcher itself
		// never binds or connects.
		runtime.LockOSThread() // never unlocked: the restricted thread must not serve other goroutines
		if err := restrictNet(options.LandlockNet); err != nil {
			return nil, fmt.Errorf("landlock: %w", err)
		}
		fmt.Fprintf(os.Stderr, "SANDSMITH_LANDLOCK_NET bind=%v (any=%t) connect=%v (any=%t)\n", options.LandlockNet.Bind, options.LandlockNet.BindAny, options.LandlockNet.Connect, options.LandlockNet.ConnectAny)
	}
	stdout := options.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	configRead, configWrite, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGCHLD)
	defer signal.Stop(signals)
	process, err := os.StartProcess("/proc/self/exe", []string{stage2Arg}, &os.ProcAttr{
		Env: env, Files: []*os.File{os.Stdin, stdout, os.Stderr, configRead},
		Sys: &syscall.SysProcAttr{Setpgid: true}, // its own group, so signals reach the target's children
	})
	configRead.Close()
	if err != nil {
		configWrite.Close()
		return nil, fmt.Errorf("start helper: %w", err)
	}
	root := process.Pid
	sv.root = root
	err = json.NewEncoder(configWrite).Encode(cfg)
	configWrite.Close()
	if err == nil {
		sv.listener, err = takeListener(root, 10*time.Second)
	}
	if err != nil {
		unix.Kill(-root, unix.SIGKILL) //nolint:errcheck
		process.Wait()                 //nolint:errcheck
		return nil, err
	}
	defer unix.Close(sv.listener)
	sv.procs[root] = procPhase{start: startTime(root)}

	done := make(chan struct{})
	served := make(chan struct{})
	go func() {
		defer close(served)
		sv.serve(done)
	}()
	if os.Getenv("SANDSMITH_TEST_ATTACKS") == "1" { // test-only: in-process attacks for static binaries
		requests := make(chan os.Signal, 1)
		signal.Notify(requests, syscall.SIGUSR2)
		defer signal.Stop(requests)
		go func() {
			for range requests {
				sv.reap.Lock()
				lines, err := sv.attack(root)
				sv.reap.Unlock()
				if err != nil {
					lines = append(lines, fmt.Sprintf("SANDSMITH_TEST_ATTACKS failed: %v", err))
				}
				sv.mu.Lock()
				sv.attackLines = append(sv.attackLines, lines...)
				sv.mu.Unlock()
				printAttackLines(lines)
			}
		}()
	}

	trace := &Trace{
		SchemaVersion: "2.0.0", Backend: "seccomp-notify", RecordedAt: start.UTC().Format(time.RFC3339Nano),
		Arch: info.Name, KernelRelease: kernelRelease(), BinaryPath: executable,
		Arguments: options.Command, PID: root, StopReason: "exit", ExitCode: -1,
		Transition: transition, Events: []Event{}, rawMaps: map[mapping]bool{},
	}
	cancelled := ctx.Done()
	var killAt time.Time
	for trace.ExitCode < 0 {
		if cancelled != nil && ctx.Err() != nil {
			trace.StopReason = "signal"
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				trace.StopReason = "duration"
			}
			unix.Kill(-root, unix.SIGTERM) //nolint:errcheck
			killAt, cancelled = time.Now().Add(2*time.Second), nil
		}
		if !killAt.IsZero() && time.Now().After(killAt) {
			unix.Kill(-root, unix.SIGKILL) //nolint:errcheck
		}
		var status unix.WaitStatus
		sv.reap.Lock()
		pid, err := unix.Wait4(-1, &status, unix.WNOHANG, nil) // the target, or orphans when the launcher is PID 1
		sv.reap.Unlock()
		switch {
		case errors.Is(err, unix.EINTR):
		case err != nil:
			return nil, fmt.Errorf("wait for target: %w", err)
		case pid == root && status.Exited():
			trace.ExitCode = status.ExitStatus()
		case pid == root && status.Signaled():
			trace.ExitCode = 128 + int(status.Signal())
		case pid == 0:
			select {
			case <-signals:
			case <-cancelled:
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	unix.Kill(-root, unix.SIGKILL) //nolint:errcheck // leftovers in the target's group
	close(done)
	<-served
	sv.mu.Lock()
	defer sv.mu.Unlock()
	trace.RuntimeInstallations, trace.Processes = sv.installations, len(sv.procs)
	trace.Transition.Observed = sv.installations > 0
	trace.attackLines = sv.attackLines
	trace.DurationSec = time.Since(start).Seconds()
	trace.Finish()
	if sv.installations == 0 && trace.StopReason == "exit" {
		return nil, errors.New("target exited before entering the serving phase")
	}
	return trace, nil
}

// attack is the test-only hook (SANDSMITH_TEST_ATTACKS=1, SIGUSR2): it
// attaches to a serving thread with PTRACE_SEIZE, makes it attempt the
// attack syscalls (which the filter and supervisor judge as usual), then
// detaches. It prefers a thread other than root, which the reaper waits for.
func (sv *supervisor) attack(root int) ([]string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	sv.mu.Lock()
	var tid int
	for tgid, p := range sv.procs {
		if !p.runtime {
			continue
		}
		entries, _ := os.ReadDir(fmt.Sprintf("/proc/%d/task", tgid))
		for _, entry := range entries {
			if candidate, err := strconv.Atoi(entry.Name()); err == nil && (tid == 0 || tid == root) {
				tid = candidate
			}
		}
	}
	sv.mu.Unlock()
	if tid == 0 {
		return nil, errors.New("no serving thread")
	}
	info, err := seizeToEntry(tid, nil)
	defer unix.PtraceDetach(tid) //nolint:errcheck
	if err != nil {
		return nil, err
	}
	return injectAttacks(tid, info)
}

var errThreadGone = errors.New("thread exited")

// exiting reports whether a thread is gone or a zombie (state Z or X).
func exiting(tid int) bool {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", tid))
	if err != nil {
		return true
	}
	end := strings.LastIndexByte(string(data), ')')
	state := strings.Fields(string(data[end+1:]))
	return end < 0 || len(state) == 0 || state[0] == "Z" || state[0] == "X"
}

// ioWorker reports an io_uring worker (PF_IO_WORKER): a kernel thread listed
// among the process's tasks that never enters a syscall from user space, so
// seizing it to a syscall entry would wait forever.
// Ring requests are still checked against the submitter's Landlock domain
// (a ring set up before the transition could not open /etc/passwd after it).
func ioWorker(tid int) bool {
	data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", tid))
	return ioWorkerStat(string(data))
}

func ioWorkerStat(stat string) bool {
	fields := strings.Fields(stat[strings.LastIndexByte(stat, ')')+1:])
	if len(fields) < 7 {
		return false
	}
	flags, err := strconv.ParseUint(fields[6], 10, 64)
	return err == nil && flags&0x10 != 0 // PF_IO_WORKER
}

// statusSummary names a thread for error messages: why ptrace may refuse it.
func statusSummary(tid int) string {
	data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", tid))
	var fields []string
	for _, line := range strings.Split(string(data), "\n") {
		for _, key := range []string{"Name:", "PPid:", "TracerPid:", "Uid:"} {
			if strings.HasPrefix(line, key) {
				fields = append(fields, strings.Join(strings.Fields(line), " "))
			}
		}
	}
	return strings.Join(fields, ", ")
}

// seizeToEntry attaches to a thread with PTRACE_SEIZE and runs it to its
// next syscall entry, where calls can be injected and the original replayed.
// A blocked call is interrupted and restarted. The caller detaches, on the
// same OS thread, and holds sv.reap so the reaper cannot take the stops.
// seizeToEntry stops a thread at a syscall entry. A thread held in a call
// the launcher received waits killably and does not stop; release answers
// its held calls with ERESTARTSYS, and the pending stop restarts them.
func seizeToEntry(tid int, release func(tid int)) (syscallInfo, error) {
	if _, _, errno := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_SEIZE, uintptr(tid), 0, unix.PTRACE_O_TRACESYSGOOD, 0, 0); errno != 0 {
		if errno == unix.ESRCH || (errno == unix.EPERM && exiting(tid)) { // the kernel refuses exiting tasks with EPERM
			return syscallInfo{}, errThreadGone
		}
		return syscallInfo{}, fmt.Errorf("seize %d (%s): %w", tid, statusSummary(tid), errno)
	}
	if _, _, errno := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_INTERRUPT, uintptr(tid), 0, 0, 0, 0); errno != 0 {
		return syscallInfo{}, fmt.Errorf("interrupt %d: %w", tid, errno)
	}
	sig := 0
	for tries := 0; tries < 100; tries++ {
		var status unix.WaitStatus
		stopped, err := unix.Wait4(tid, &status, waitOptions|unix.WNOHANG, nil)
		for err == nil && stopped == 0 { // a call held after release ran (it arrived meanwhile) is released next round
			if release != nil {
				release(tid)
			}
			time.Sleep(200 * time.Microsecond)
			stopped, err = unix.Wait4(tid, &status, waitOptions|unix.WNOHANG, nil)
		}
		if err != nil {
			if errors.Is(err, unix.ECHILD) {
				return syscallInfo{}, errThreadGone
			}
			return syscallInfo{}, err
		}
		if !status.Stopped() {
			return syscallInfo{}, errThreadGone
		}
		if status.StopSignal() == unix.SIGTRAP|0x80 {
			if info, err := getSyscallInfo(tid); err == nil && info.Operation == syscallEntry {
				return info, nil
			}
		} else if status.TrapCause() == 0 && status.StopSignal() != unix.SIGTRAP && status.StopSignal() != unix.SIGSTOP {
			sig = int(status.StopSignal()) // a real signal: deliver it
		}
		if err := unix.PtraceSyscall(tid, sig); err != nil {
			if errors.Is(err, unix.ESRCH) {
				return syscallInfo{}, errThreadGone
			}
			return syscallInfo{}, err
		}
		sig = 0
	}
	return syscallInfo{}, errors.New("no syscall entry reached")
}
