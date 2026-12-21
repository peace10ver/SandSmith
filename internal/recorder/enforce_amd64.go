//go:build linux && amd64

package recorder

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

func ptraceMask(pid int, request uintptr, mask *uint64) error {
	_, _, errno := unix.Syscall6(unix.SYS_PTRACE, request, uintptr(pid),
		unsafe.Sizeof(*mask), uintptr(unsafe.Pointer(mask)), 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func waitSyscall(pid int, operation uint8) error {
	var status unix.WaitStatus
	for {
		_, err := unix.Wait4(pid, &status, waitOptions, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		break
	}
	if !status.Stopped() || status.StopSignal() != unix.SIGTRAP|0x80 {
		return fmt.Errorf("unexpected stop while installing runtime filter: %#x", status)
	}
	info, err := getSyscallInfo(pid)
	if err != nil {
		return err
	}
	if info.Operation != operation {
		return fmt.Errorf("expected syscall stop %d, got %d", operation, info.Operation)
	}
	return nil
}

func resumeToSyscall(pid int, operation uint8) error {
	if err := unix.PtraceSyscall(pid, 0); err != nil {
		return err
	}
	return waitSyscall(pid, operation)
}

// remoteSyscall reuses the tracee's own syscall instruction, without patching
// executable memory. It is called only at a syscall-exit stop.
func remoteSyscall(pid int, original unix.PtraceRegs, number uint64, args [6]uint64) (uint64, error) {
	regs := original
	regs.Rip -= 2
	regs.Rax, regs.Orig_rax = number, math.MaxUint64
	regs.Rdi, regs.Rsi, regs.Rdx = args[0], args[1], args[2]
	regs.R10, regs.R8, regs.R9 = args[3], args[4], args[5]
	if err := unix.PtraceSetRegs(pid, &regs); err != nil {
		return 0, err
	}
	if err := resumeToSyscall(pid, syscallEntry); err != nil {
		return 0, err
	}
	entry, err := getSyscallInfo(pid)
	if err != nil {
		return 0, err
	}
	if entry.Number != number || entry.IP != original.Rip || entry.Arguments != args {
		return 0, fmt.Errorf("tracee did not enter the requested runtime setup syscall %d", number)
	}
	if err := resumeToSyscall(pid, syscallExit); err != nil {
		return 0, err
	}
	if err := unix.PtraceGetRegs(pid, &regs); err != nil {
		return 0, err
	}
	if result := int64(regs.Rax); result < 0 && result >= -4095 {
		return 0, fmt.Errorf("remote syscall %d: %w", number, unix.Errno(-result))
	}
	return regs.Rax, nil
}

// argGuard allows syscall number only when the low word of argument arg has
// mask set (allowIfSet) or clear (!allowIfSet); otherwise it returns deny.
// The accumulator still holds the syscall number when the first jump falls through.
func argGuard(number, arg int, mask uint32, allowIfSet bool, deny uint32) []unix.SockFilter {
	jset := unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, Jf: 1, K: mask}
	if allowIfSet {
		jset.Jt, jset.Jf = 1, 0
	}
	return []unix.SockFilter{
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 4, K: uint32(number)},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: uint32(16 + 8*arg)}, // seccomp_data.args, little endian
		jset,
		{Code: unix.BPF_RET | unix.BPF_K, K: deny},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
}

func allowNumber(number int) []unix.SockFilter {
	return []unix.SockFilter{
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: uint32(number)},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
}

// RuntimeFilterBytes makes the architecture-checked classic seccomp BPF that
// sandsmith run installs before exec. It allows the runtime allowlist
// directly and hands everything else to the supervisor (SECCOMP_RET_USER_NOTIF),
// which knows each process's phase: it lets initialization proceed and judges
// serving-phase calls. Calls in notify always go to the supervisor (the
// transition syscall, so it sees every process cross it, and execve). Each
// syscall has a local two-instruction match, avoiding jump-length limits.
// With forkInKernel, clone passes here for every process: forks by processes
// still initializing (a master respawning workers) then never wait for the
// supervisor, where a signal could fail them with EINTR, and ForkFilterBytes,
// injected into each process that starts serving, denies its forks instead.
func RuntimeFilterBytes(numbers []int, sockets []SocketKind, notify []int, forkInKernel bool) []byte {
	const rest = unix.SECCOMP_RET_USER_NOTIF
	instructions := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 4},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, K: unix.AUDIT_ARCH_X86_64},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
	}
	// clone3 passes its flags through a pointer seccomp cannot read; ENOSYS makes
	// libc fall back to clone, whose flags the thread-only guard below can check.
	instructions = append(instructions,
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: unix.SYS_CLONE3},
		unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)})
	// ioctl(fd, FIONREAD) only reports how many bytes a held fd has buffered
	// (nginx pipelining). Other ioctl commands fall through to the allowlist.
	instructions = append(instructions,
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 3, K: unix.SYS_IOCTL},
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 16 + 8*1},             // cmd, low word
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: unix.TIOCINQ}, // TIOCINQ == FIONREAD
		unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0})
	for _, number := range numbers {
		if slices.Contains(notify, number) {
			continue
		}
		switch number {
		case unix.SYS_MMAP, unix.SYS_MPROTECT:
			// W^X guard: only non-executable memory passes directly; the
			// supervisor denies executable memory to serving processes.
			instructions = append(instructions, argGuard(number, 2, unix.PROT_EXEC, false, rest)...)
		case unix.SYS_SOCKET:
			if len(sockets) == 0 {
				instructions = append(instructions, allowNumber(number)...)
				break
			}
			// Only the kinds the serving phase was recorded using: a worker
			// that opens TCP sockets cannot open UDP or AF_UNIX ones.
			body := socketGuards(sockets)
			instructions = append(instructions,
				unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, K: uint32(number)},
				unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JA, K: uint32(len(body) + 1)})
			instructions = append(append(instructions, body...), unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: rest})
		case unix.SYS_RENAMEAT2:
			// RENAME_WHITEOUT creates an overlayfs whiteout, which Landlock
			// failed to check (CVE-2026-89560); services never need it.
			instructions = append(instructions, argGuard(number, 4, unix.RENAME_WHITEOUT, false, rest)...)
		case unix.SYS_CLONE:
			if forkInKernel {
				instructions = append(instructions, allowNumber(number)...)
				break
			}
			// Threads only: a thread shares this process; creating a new
			// process (no CLONE_THREAD) goes to the supervisor.
			instructions = append(instructions, argGuard(number, 0, unix.CLONE_THREAD, true, rest)...)
		default:
			instructions = append(instructions, allowNumber(number)...)
		}
	}
	instructions = append(instructions, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: rest})
	return filterBytes(instructions)
}

// socketGuards allows socket() for each kind: one block per kind that falls
// through to the next on a mismatch. The caller returns rest after the last.
func socketGuards(sockets []SocketKind) []unix.SockFilter {
	type test struct { // a load and the values it may equal
		load   []unix.SockFilter
		values []int
	}
	load := func(offset uint32) unix.SockFilter { // low word of seccomp_data
		return unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offset}
	}
	var body []unix.SockFilter
	for _, kind := range sockets {
		tests := []test{{[]unix.SockFilter{load(16)}, []int{kind.Family}}}
		if kind.Type >= 0 {
			tests = append(tests, test{[]unix.SockFilter{load(24), {Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: SocketTypeMask}}, []int{kind.Type}})
		}
		if kind.Protocol >= 0 {
			tests = append(tests, test{[]unix.SockFilter{load(32)}, kind.Protocols()})
		}
		size := 1 // the closing RET ALLOW
		for _, t := range tests {
			size += len(t.load) + len(t.values)
		}
		var block []unix.SockFilter
		for _, t := range tests {
			block = append(block, t.load...)
			for i, value := range t.values {
				// a match skips the remaining alternatives; a mismatch on the last leaves the block
				jump := unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: uint8(len(t.values) - 1 - i), K: uint32(value)}
				if i == len(t.values)-1 {
					jump.Jf = uint8(size - len(block) - 1)
				}
				block = append(block, jump)
			}
		}
		body = append(append(body, block...), unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW})
	}
	return body
}

// ForkFilterBytes denies a serving process new processes in the kernel:
// clone without CLONE_THREAD fails with EPERM, everything else is left to
// the filters below. Its children inherit it.
func ForkFilterBytes() []byte {
	instructions := []unix.SockFilter{{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0}}
	instructions = append(instructions, argGuard(unix.SYS_CLONE, 0, unix.CLONE_THREAD, true, unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM))...)
	return filterBytes(append(instructions, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW}))
}

func filterBytes(instructions []unix.SockFilter) []byte {
	data := make([]byte, 8*len(instructions))
	for i, ins := range instructions {
		off := 8 * i
		binary.LittleEndian.PutUint16(data[off:], ins.Code)
		data[off+2], data[off+3] = ins.Jt, ins.Jf
		binary.LittleEndian.PutUint32(data[off+4:], ins.K)
	}
	return data
}

// installLandlock confines one thread (Landlock is per thread) to the rules.
func installLandlock(pid int, info syscallInfo, rules []landlockRule, handled uint64) error {
	return installConfinement(pid, info, rules, handled, nil)
}

// installConfinement confines one thread: Landlock rules unless rules is
// nil, then the seccomp filter unless filter is nil.
func installConfinement(pid int, info syscallInfo, rules []landlockRule, handled uint64, filter []byte) error {
	return inject(pid, info, func(original unix.PtraceRegs) error {
		if rules != nil {
			if err := landlockBody(pid, original, rules, handled); err != nil {
				return err
			}
		}
		if filter != nil {
			return filterBody(pid, original, filter)
		}
		return nil
	})
}

// filterBody installs a seccomp filter in the stopped thread (no_new_privs is
// inherited from the launcher's helper).
func filterBody(pid int, original unix.PtraceRegs, filter []byte) error {
	size := uint64(16+len(filter)+4095) &^ 4095
	address, err := remoteSyscall(pid, original, unix.SYS_MMAP,
		[6]uint64{0, size, unix.PROT_READ | unix.PROT_WRITE, unix.MAP_PRIVATE | unix.MAP_ANONYMOUS, math.MaxUint64, 0})
	if err != nil {
		return err
	}
	defer remoteSyscall(pid, original, unix.SYS_MUNMAP, [6]uint64{address, size}) //nolint:errcheck // best effort
	data := make([]byte, 16)                                                      // struct sock_fprog: len, padding, filter pointer
	binary.LittleEndian.PutUint16(data, uint16(len(filter)/8))
	binary.LittleEndian.PutUint64(data[8:], address+16)
	data = append(data, filter...)
	if n, err := unix.PtracePokeData(pid, uintptr(address), data); err != nil || n != len(data) {
		return fmt.Errorf("write seccomp filter into tracee: %d bytes, %v", n, err)
	}
	_, err = remoteSyscall(pid, original, unix.SYS_SECCOMP, [6]uint64{unix.SECCOMP_SET_MODE_FILTER, 0, address})
	return err
}

func landlockBody(pid int, original unix.PtraceRegs, rules []landlockRule, handled uint64) error {
	// Layout: ruleset attr (8), then per rule a packed path_beneath_attr (12) and the path.
	data := make([]byte, 8)
	binary.LittleEndian.PutUint64(data, handled)
	offsets := make([]int, len(rules))
	for i, rule := range rules {
		offsets[i] = len(data)
		data = binary.LittleEndian.AppendUint64(data, rule.access&handled)
		data = append(data, 0, 0, 0, 0) // parent_fd, filled in below
		data = append(append(data, rule.path...), 0)
	}
	size := uint64(len(data)+4095) &^ 4095
	address, err := remoteSyscall(pid, original, unix.SYS_MMAP,
		[6]uint64{0, size, unix.PROT_READ | unix.PROT_WRITE, unix.MAP_PRIVATE | unix.MAP_ANONYMOUS, math.MaxUint64, 0})
	if err != nil {
		return err
	}
	defer remoteSyscall(pid, original, unix.SYS_MUNMAP, [6]uint64{address, size}) //nolint:errcheck // best effort
	if n, err := unix.PtracePokeData(pid, uintptr(address), data); err != nil || n != len(data) {
		return fmt.Errorf("write Landlock rules into tracee: %d bytes, %v", n, err)
	}
	ruleset, err := remoteSyscall(pid, original, unix.SYS_LANDLOCK_CREATE_RULESET, [6]uint64{address, 8, 0})
	if err != nil {
		return err
	}
	defer remoteSyscall(pid, original, unix.SYS_CLOSE, [6]uint64{ruleset}) //nolint:errcheck // best effort
	for i, rule := range rules {
		attr := address + uint64(offsets[i])
		fd, err := remoteSyscall(pid, original, unix.SYS_OPENAT,
			[6]uint64{uint64(math.MaxUint64 - 99), attr + 12, unix.O_PATH | unix.O_CLOEXEC}) // AT_FDCWD
		if err != nil { // gone or unreachable: dropping a rule only narrows access
			fmt.Fprintf(os.Stderr, "SANDSMITH_LANDLOCK_RULE_SKIPPED path=%s error=%v\n", rule.path, err)
			continue
		}
		access := ruleAccess(pid, fd, rule.access) & handled
		if access == 0 {
			remoteSyscall(pid, original, unix.SYS_CLOSE, [6]uint64{fd}) //nolint:errcheck // best effort
			fmt.Fprintf(os.Stderr, "SANDSMITH_LANDLOCK_RULE_SKIPPED path=%s error=not a file or directory\n", rule.path)
			continue
		}
		var fields [12]byte // packed landlock_path_beneath_attr: allowed_access, parent_fd
		binary.LittleEndian.PutUint64(fields[:], access)
		binary.LittleEndian.PutUint32(fields[8:], uint32(fd))
		if _, err := unix.PtracePokeData(pid, uintptr(attr), fields[:]); err != nil {
			return err
		}
		_, err = remoteSyscall(pid, original, unix.SYS_LANDLOCK_ADD_RULE, [6]uint64{ruleset, unix.LANDLOCK_RULE_PATH_BENEATH, attr})
		remoteSyscall(pid, original, unix.SYS_CLOSE, [6]uint64{fd}) //nolint:errcheck // best effort
		if err != nil {
			fmt.Fprintf(os.Stderr, "SANDSMITH_LANDLOCK_RULE_SKIPPED path=%s error=%v\n", rule.path, err)
		}
	}
	_, err = remoteSyscall(pid, original, unix.SYS_LANDLOCK_RESTRICT_SELF, [6]uint64{ruleset, 0})
	return err
}

// inject cancels the pending syscall entry, runs body with the tracee stopped
// at a syscall instruction, then rewinds so the cancelled syscall is replayed.
// Used for Landlock at the transition and the test attack hook.
func inject(pid int, info syscallInfo, body func(original unix.PtraceRegs) error) (err error) {
	var original unix.PtraceRegs
	if err := unix.PtraceGetRegs(pid, &original); err != nil {
		return err
	}
	if original.Rip < 2 || original.Rip != info.IP || original.Orig_rax != info.Number {
		return fmt.Errorf("unexpected native syscall register state")
	}
	var opcode [2]byte
	if n, err := unix.PtracePeekText(pid, uintptr(original.Rip-2), opcode[:]); err != nil || n != 2 || opcode != [2]byte{0x0f, 0x05} {
		return fmt.Errorf("runtime installation requires an amd64 syscall instruction")
	}
	// Block asynchronous signals only during the injection. SIGKILL/SIGSTOP
	// remain available. Restore the original thread signal mask afterward.
	var mask uint64
	if err := ptraceMask(pid, unix.PTRACE_GETSIGMASK, &mask); err != nil {
		return err
	}
	blocked := ^uint64(0)
	if err := ptraceMask(pid, unix.PTRACE_SETSIGMASK, &blocked); err != nil {
		return err
	}
	defer func() {
		if restoreErr := ptraceMask(pid, unix.PTRACE_SETSIGMASK, &mask); err == nil && restoreErr != nil {
			err = restoreErr
		}
	}()
	// Cancel the entry that triggered this transition, then replay it once
	// the filter has been installed.
	cancelled := original
	cancelled.Orig_rax = math.MaxUint64
	if err := unix.PtraceSetRegs(pid, &cancelled); err != nil {
		return err
	}
	if err := resumeToSyscall(pid, syscallExit); err != nil {
		return err
	}
	var cancelledResult unix.PtraceRegs
	if err := unix.PtraceGetRegs(pid, &cancelledResult); err != nil {
		return err
	}
	if result := int64(cancelledResult.Rax); result >= 0 || result < -4095 {
		return fmt.Errorf("pending syscall was not cancelled")
	}

	if err := body(original); err != nil {
		return err
	}
	replay := original
	replay.Rip -= 2
	replay.Rax = original.Orig_rax
	replay.Orig_rax = math.MaxUint64
	return unix.PtraceSetRegs(pid, &replay)
}

// injectAttacks is a test-only hook (SANDSMITH_TEST_ATTACKS=1): it makes the
// stopped thread attempt the same post-compromise syscalls as
// bench/common/attack_shim.c, for static binaries that ignore LD_PRELOAD.
// Arguments are harmless: an allowed call fails with ENOENT/ESRCH/EBADF or is
// a no-op on a scratch page.
func injectAttacks(pid int, info syscallInfo) ([]string, error) {
	var lines []string
	err := inject(pid, info, func(original unix.PtraceRegs) error {
		page, err := remoteSyscall(pid, original, unix.SYS_MMAP,
			[6]uint64{0, 4096, unix.PROT_READ | unix.PROT_WRITE, unix.MAP_PRIVATE | unix.MAP_ANONYMOUS, math.MaxUint64, 0})
		if err != nil {
			return fmt.Errorf("attack scratch page: %w", err)
		}
		// Layout: 0 path, 64 /etc/passwd, 96 "none", 104 "tmpfs", 112 argv {path, NULL},
		// 128 envp {NULL}, 144 sockaddr_in 127.0.0.1:9, 160 local iovec, 176 remote iovec, 192 buffer.
		data := make([]byte, 256)
		copy(data[0:], "/nonexistent/sandsmith")
		copy(data[64:], "/etc/passwd")
		copy(data[96:], "none")
		copy(data[104:], "tmpfs")
		binary.LittleEndian.PutUint64(data[112:], page)
		data[144], data[146], data[147] = unix.AF_INET, 0, 9 // family, port 9 big-endian
		copy(data[148:], []byte{127, 0, 0, 1})
		binary.LittleEndian.PutUint64(data[160:], page+192)
		binary.LittleEndian.PutUint64(data[168:], 8)
		binary.LittleEndian.PutUint64(data[176:], 0x1000)
		binary.LittleEndian.PutUint64(data[184:], 8)
		if _, err := unix.PtracePokeData(pid, uintptr(page), data); err != nil {
			return err
		}
		const noPID = 0x3ffffff0
		try := func(name string, number uint64, args ...uint64) (uint64, bool) {
			var a [6]uint64
			copy(a[:], args)
			result, err := remoteSyscall(pid, original, number, a)
			errno, e := 0, unix.Errno(0)
			if errors.As(err, &e) {
				errno = int(e)
			} else if err != nil {
				errno = -1
			}
			ret := int64(result)
			if errno != 0 {
				ret = -1
			}
			lines = append(lines, fmt.Sprintf("ATTACK %s ret=%d errno=%d", name, ret, errno))
			return result, errno == 0
		}
		closeFD := func(fd uint64, ok bool) {
			if ok {
				remoteSyscall(pid, original, unix.SYS_CLOSE, [6]uint64{fd}) //nolint:errcheck // best effort
			}
		}
		atFDCWD := uint64(math.MaxUint64 - 99)
		try("execve", unix.SYS_EXECVE, page, page+112, page+128)
		try("execveat", unix.SYS_EXECVEAT, atFDCWD, page, page+112, page+128, 0)
		// A new process (no CLONE_THREAD); CLONE_SIGHAND without CLONE_VM makes an allowed call EINVAL.
		try("clone", unix.SYS_CLONE, unix.CLONE_SIGHAND|uint64(unix.SIGCHLD))
		closeFD(try("memfd_create", unix.SYS_MEMFD_CREATE, page, 1))
		try("mprotect_rwx", unix.SYS_MPROTECT, page, 4096, unix.PROT_READ|unix.PROT_WRITE|unix.PROT_EXEC)
		if sock, ok := try("socket_inet", unix.SYS_SOCKET, unix.AF_INET, unix.SOCK_STREAM); ok {
			try("connect", unix.SYS_CONNECT, sock, page+144, 16)
			closeFD(sock, true)
		}
		closeFD(try("socket_unix", unix.SYS_SOCKET, unix.AF_UNIX, unix.SOCK_STREAM))
		try("ptrace", unix.SYS_PTRACE, unix.PTRACE_PEEKDATA, noPID)
		try("process_vm_readv", unix.SYS_PROCESS_VM_READV, noPID, page+160, 1, page+176, 1, 0)
		try("mount", unix.SYS_MOUNT, page+96, page, page+104)
		try("unshare", unix.SYS_UNSHARE, 0)
		try("setns", unix.SYS_SETNS, math.MaxUint64, 0)
		try("bpf", unix.SYS_BPF, 0xffff)
		try("keyctl", unix.SYS_KEYCTL, 0xffff)
		try("io_uring_setup", unix.SYS_IO_URING_SETUP, 0)
		try("setuid", unix.SYS_SETUID, uint64(traceeUID(pid))) // its own uid: a no-op if allowed
		closeFD(try("open_sensitive", unix.SYS_OPENAT, atFDCWD, page+64, unix.O_RDONLY))
		// Zero bytes: the call is judged like any other but the peer receives nothing.
		if fd, ok := connectedSocket(pid); ok {
			try("write_existing_socket", unix.SYS_SENDTO, fd, page+192, 0, unix.MSG_NOSIGNAL)
		}
		lines = append(lines, "ATTACK done")
		remoteSyscall(pid, original, unix.SYS_MUNMAP, [6]uint64{page, 4096}) //nolint:errcheck // best effort
		return nil
	})
	return lines, err
}

// connectedSocket returns a connected stream socket the process already holds:
// a TCP connection, or a Unix one such as nginx's master-worker channel.
func connectedSocket(pid int) (uint64, bool) {
	connected := map[string]bool{}
	// Columns of /proc/net files: state (and type) values and the inode's position.
	for _, table := range []struct {
		name  string
		want  map[int]string
		inode int
	}{
		{"tcp", map[int]string{3: "01"}, 9},
		{"tcp6", map[int]string{3: "01"}, 9},
		{"unix", map[int]string{4: "0001", 5: "03"}, 6},
	} {
		data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/net/%s", pid, table.name))
	rows:
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) <= table.inode {
				continue
			}
			for column, value := range table.want {
				if fields[column] != value {
					continue rows
				}
			}
			connected["socket:["+fields[table.inode]+"]"] = true
		}
	}
	entries, _ := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	for _, entry := range entries {
		link, _ := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, entry.Name()))
		if fd, err := strconv.ParseUint(entry.Name(), 10, 32); err == nil && connected[link] {
			return fd, true
		}
	}
	return 0, false
}

func traceeUID(pid int) int {
	data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	for _, line := range strings.Split(string(data), "\n") {
		if fields := strings.Fields(line); len(fields) > 1 && fields[0] == "Uid:" {
			uid, _ := strconv.Atoi(fields[1])
			return uid
		}
	}
	return os.Getuid()
}
