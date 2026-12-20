//go:build linux && amd64

package recorder

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestSupervisorDecide(t *testing.T) {
	sv := &supervisor{
		allowed:  map[int]bool{unix.SYS_MMAP: true, unix.SYS_CLONE: true, unix.SYS_SOCKET: true, unix.SYS_READ: true},
		families: map[int]bool{unix.AF_INET: true},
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
		{"recorded family", true, unix.SYS_SOCKET, [6]uint64{unix.AF_INET}, allowCall},
		{"other family", true, unix.SYS_SOCKET, [6]uint64{unix.AF_UNIX}, checkCaller},
		{"outside allowlist", true, unix.SYS_EXECVE, [6]uint64{}, checkCaller},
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
