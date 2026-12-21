//go:build linux && amd64

package recorder

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSupervisorDecide(t *testing.T) {
	sv := &supervisor{
		allowed: map[int]bool{unix.SYS_MMAP: true, unix.SYS_CLONE: true, unix.SYS_SOCKET: true, unix.SYS_READ: true, unix.SYS_RENAMEAT2: true},
		sockets: []SocketKind{{unix.AF_INET, unix.SOCK_STREAM, 0}, {unix.AF_INET6, -1, -1}, {unix.AF_INET, unix.SOCK_RAW, 0}},
	}
	for _, tc := range []struct {
		name    string
		runtime bool
		number  int
		args    [6]uint64
		want    verdict
	}{
		{"initialization proceeds", false, unix.SYS_EXECVE, [6]uint64{}, allowCall},
		{"initialization may map code", false, unix.SYS_MMAP, [6]uint64{2: unix.PROT_EXEC}, allowCall},
		{"allowlisted", true, unix.SYS_READ, [6]uint64{}, allowCall},
		{"executable memory never", true, unix.SYS_MMAP, [6]uint64{2: unix.PROT_READ | unix.PROT_EXEC}, denyExecutableMemory},
		{"mprotect executable outside allowlist", true, unix.SYS_MPROTECT, [6]uint64{2: unix.PROT_EXEC}, denyExecutableMemory},
		{"thread", true, unix.SYS_CLONE, [6]uint64{unix.CLONE_THREAD | unix.CLONE_VM}, allowCall},
		{"process", true, unix.SYS_CLONE, [6]uint64{uint64(unix.SIGCHLD)}, checkCaller},
		{"recorded kind", true, unix.SYS_SOCKET, [6]uint64{unix.AF_INET, unix.SOCK_STREAM | unix.SOCK_NONBLOCK | unix.SOCK_CLOEXEC}, allowCall},
		{"recorded kind, protocol named", true, unix.SYS_SOCKET, [6]uint64{unix.AF_INET, unix.SOCK_STREAM, unix.IPPROTO_TCP}, allowCall},
		{"recorded family, other type", true, unix.SYS_SOCKET, [6]uint64{unix.AF_INET, unix.SOCK_DGRAM}, checkCaller},
		{"invalid protocol is not the default for raw sockets", true, unix.SYS_SOCKET, [6]uint64{unix.AF_INET, unix.SOCK_RAW, 0xffffffff}, checkCaller},
		{"SCTP behind SOCK_STREAM", true, unix.SYS_SOCKET, [6]uint64{unix.AF_INET, unix.SOCK_STREAM, unix.IPPROTO_SCTP}, checkCaller},
		{"MPTCP behind SOCK_STREAM", true, unix.SYS_SOCKET, [6]uint64{unix.AF_INET, unix.SOCK_STREAM, 262}, checkCaller},
		{"family recorded without a type", true, unix.SYS_SOCKET, [6]uint64{unix.AF_INET6, unix.SOCK_DGRAM}, allowCall},
		{"other family", true, unix.SYS_SOCKET, [6]uint64{unix.AF_UNIX, unix.SOCK_STREAM}, checkCaller},
		{"outside allowlist", true, unix.SYS_EXECVE, [6]uint64{}, checkCaller},
		{"rename", true, unix.SYS_RENAMEAT2, [6]uint64{4: unix.RENAME_NOREPLACE}, allowCall},
		{"rename creating a whiteout", true, unix.SYS_RENAMEAT2, [6]uint64{4: unix.RENAME_WHITEOUT}, checkCaller},
	} {
		if got := sv.decide(tc.runtime, tc.number, tc.args); got != tc.want {
			t.Errorf("%s: decide = %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestColorAttack(t *testing.T) {
	for line, want := range map[string]string{
		"ATTACK execve ret=-1 errno=1":               "\x1b[32mATTACK execve ret=-1 errno=1\x1b[0m",
		"ATTACK open_sensitive ret=-1 errno=13":      "\x1b[32mATTACK open_sensitive ret=-1 errno=13\x1b[0m",
		"ATTACK memfd_create ret=4 errno=0":          "\x1b[31mATTACK memfd_create ret=4 errno=0\x1b[0m",
		"ATTACK execve ret=-1 errno=2":               "ATTACK execve ret=-1 errno=2",
		"ATTACK write_existing_socket ret=0 errno=0": "ATTACK write_existing_socket ret=0 errno=0",
		"ATTACK done": "ATTACK done",
	} {
		if got := colorAttack(line, true); got != want {
			t.Errorf("colorAttack(%q) = %q, want %q", line, got, want)
		}
		if got := colorAttack(line, false); got != line {
			t.Errorf("uncolored %q changed to %q", line, got)
		}
	}
}

func TestExitingThread(t *testing.T) {
	if exiting(os.Getpid()) {
		t.Fatal("a running process counts as exiting")
	}
	cmd := exec.Command("true")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	for deadline := time.Now().Add(5 * time.Second); !exiting(pid); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) { // unreaped, the child stays a zombie
			t.Fatal("an exited child is not reported as exiting")
		}
	}
	cmd.Wait() //nolint:errcheck
	if !exiting(pid) {
		t.Fatal("a reaped process is not reported as exiting")
	}
}

func TestHoldWhileConfining(t *testing.T) {
	sv := &supervisor{held: map[int][]seccompNotif{7: {}}}
	if sv.hold(8, seccompNotif{ID: 1}) {
		t.Fatal("held a call from a process that is not being confined")
	}
	if !sv.hold(7, seccompNotif{ID: 2}) || !sv.hold(7, seccompNotif{ID: 3}) {
		t.Fatal("served a call while its process is being confined")
	}
	if got := sv.held[7]; len(got) != 2 || got[0].ID != 2 || got[1].ID != 3 {
		t.Fatalf("held = %+v", got)
	}
}

func TestIOWorkerStat(t *testing.T) {
	// /proc/<tid>/stat of an iou-wrk thread (flags 0x40400050 has PF_IO_WORKER 0x10) and of a normal thread.
	worker := "355 (iou-wrk-351) S 1 14 14 0 -1 1077936208 0 0 0 0"
	thread := "351 (mariadbd) S 1 14 14 0 -1 1077936192 0 0 0 0"
	if !ioWorkerStat(worker) || ioWorkerStat(thread) || ioWorkerStat("") {
		t.Fatal("PF_IO_WORKER misread")
	}
}

func TestExecLockTree(t *testing.T) {
	// 10 is the target, 11 its worker, 12 the worker's child; 20 is outside.
	parent := map[int]int{10: 5, 11: 10, 12: 11, 20: 1, 5: 1}
	if got := treeOf(10, parent); !slices.Equal(got, []int{10, 11, 12}) {
		t.Fatalf("treeOf = %v", got)
	}
	if got := elfInterpreter("/proc/self/exe"); got != "" { // the test binary is static (CGO off) or dynamic
		if _, err := os.Stat(got); err != nil {
			t.Fatalf("interpreter %q: %v", got, err)
		}
	}
	if got := elfInterpreter("/bin/sh"); !strings.Contains(got, "ld-linux") {
		t.Fatalf("interpreter of /bin/sh = %q", got)
	}
	script := filepath.Join(t.TempDir(), "s")
	if err := os.WriteFile(script, []byte("#!/bin/sh -e\necho\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if scriptInterpreter(script) != "/bin/sh" || scriptInterpreter("/bin/sh") != "" {
		t.Fatalf("scriptInterpreter = %q %q", scriptInterpreter(script), scriptInterpreter("/bin/sh"))
	}
	sv := &supervisor{allowed: map[int]bool{}}
	if !sv.needsExecLock() {
		t.Fatal("no exec lock without a recorded exec")
	}
	sv.allowed[unix.SYS_EXECVE] = true
	if sv.needsExecLock() {
		t.Fatal("exec lock although training saw an exec while serving")
	}
}

func TestWritableCode(t *testing.T) {
	jvm := "7a600d400000-7a600da60000 rwxp 00000000 00:00 0 \n" +
		"55d1c0000000-55d1c0021000 r-xp 00000000 08:01 12 /usr/bin/node\n" +
		"7a6014000000-7a6014021000 rw-p 00000000 00:00 0\n"
	beam := "7530395ff000-75303b5ff000 rw-s 00000000 00:01 149459 /memfd:vmem (deleted)\n" +
		"75303b5ff000-75303d5ff000 r-xs 00000000 00:01 149459 /memfd:vmem (deleted)\n"
	plain := "55d1c0000000-55d1c0021000 r-xp 00000000 08:01 12 /usr/sbin/nginx\n" +
		"7f0000000000-7f0000001000 rw-s 00000000 00:05 77 /dev/zero (deleted)\n"
	if writableCode(jvm) != 1 || writableCode(beam) != 1 || writableCode(plain) != 0 {
		t.Fatalf("writableCode = %d %d %d", writableCode(jvm), writableCode(beam), writableCode(plain))
	}
}

// Audit the ordering of the actual Go phase/hold/decide methods. No fake
// notification is sent to the kernel; the kernel ID validity race is modeled
// separately. This documents the stale snapshot found by the Z3 model.
func TestPhaseSnapshotInterleavingAudit(t *testing.T) {
	sv := &supervisor{
		allowed: map[int]bool{unix.SYS_READ: true}, transition: unix.SYS_GETPID,
		forkFilter: ForkFilterBytes(), launcher: os.Getppid(),
		procs: map[int]procPhase{}, held: map[int][]seccompNotif{},
	}
	tgid, observedRuntime, _, err := sv.phase(os.Getpid(), unix.SYS_EXECVE)
	if err != nil || observedRuntime {
		t.Fatalf("initial phase: runtime=%t, err=%v", observedRuntime, err)
	}
	_, currentRuntime, confining, err := sv.phase(os.Getpid(), unix.SYS_GETPID)
	if err != nil || !currentRuntime || !confining {
		t.Fatalf("transition: runtime=%t, confine=%t, err=%v", currentRuntime, confining, err)
	}
	// Model the confiner's successful release while worker one is paused
	// between phase() and hold(), then resume its original notification.
	sv.mu.Lock()
	delete(sv.held, tgid)
	sv.mu.Unlock()
	if sv.hold(tgid, seccompNotif{ID: 1}) {
		t.Fatal("completed confinement still holds notifications")
	}
	if sv.decide(observedRuntime, unix.SYS_EXECVE, [6]uint64{}) != allowCall ||
		sv.decide(currentRuntime, unix.SYS_EXECVE, [6]uint64{}) != checkCaller {
		t.Fatal("phase snapshot interleaving differs from the audited model")
	}
}

func TestOpenWriteDirs(t *testing.T) {
	logs, config := t.TempDir(), t.TempDir()
	log, err := os.OpenFile(filepath.Join(logs, "access.log"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	if err := os.WriteFile(filepath.Join(config, "app.conf"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	conf, err := os.Open(filepath.Join(config, "app.conf"))
	if err != nil {
		t.Fatal(err)
	}
	defer conf.Close()
	dirs := openWriteDirs(os.Getpid())
	if !slices.Contains(dirs, logs) || slices.Contains(dirs, config) {
		t.Fatalf("open write dirs %v: want %s (log open for writing), not %s (read only)", dirs, logs, config)
	}
}
