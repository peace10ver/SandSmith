//go:build linux && amd64

package recorder

import (
	"encoding/binary"
	"fmt"
	"math"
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

const denyEPERM = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)

// denySyscall skips the syscall at a seccomp stop and makes it return EPERM.
func denySyscall(pid int) error {
	var regs unix.PtraceRegs
	if err := unix.PtraceGetRegs(pid, &regs); err != nil {
		return err
	}
	regs.Orig_rax = math.MaxUint64
	regs.Rax = ^uint64(unix.EPERM) + 1 // -EPERM
	return unix.PtraceSetRegs(pid, &regs)
}

// RuntimeFilterBytes makes an architecture-checked classic seccomp BPF allowlist.
// Each syscall has a local two-instruction match, avoiding jump-length limits.
// With traceRest, calls outside the allowlist go to the launcher (SECCOMP_RET_TRACE)
// to be judged by call stack instead of failing outright.
func RuntimeFilterBytes(numbers []int, traceRest bool) []byte {
	rest := denyEPERM
	if traceRest {
		rest = unix.SECCOMP_RET_TRACE
	}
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
	for _, number := range numbers {
		switch number {
		case unix.SYS_MMAP, unix.SYS_MPROTECT:
			// W^X guard: the serving phase may manage memory but never make it
			// executable, so allowing allocations does not open fileless payloads.
			// Never traced: no call site may create executable memory.
			instructions = append(instructions, argGuard(number, 2, unix.PROT_EXEC, false, denyEPERM)...)
		case unix.SYS_CLONE:
			// Threads only: a thread shares this process and inherits its filter;
			// creating a new process (no CLONE_THREAD) stays denied.
			instructions = append(instructions, argGuard(number, 0, unix.CLONE_THREAD, true, rest)...)
		default:
			instructions = append(instructions,
				unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: uint32(number)},
				unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW})
		}
	}
	instructions = append(instructions, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: rest})
	data := make([]byte, 8*len(instructions))
	for i, ins := range instructions {
		off := 8 * i
		binary.LittleEndian.PutUint16(data[off:], ins.Code)
		data[off+2], data[off+3] = ins.Jt, ins.Jf
		binary.LittleEndian.PutUint32(data[off+4:], ins.K)
	}
	return data
}

// installRuntime stops the pending application syscall, installs an additional
// seccomp filter in its thread group using TSYNC, then rewinds to replay the
// application syscall under the new filter. Errors are fatal to the tracee.
func installRuntime(pid int, info syscallInfo, numbers []int, traceRest bool) (err error) {
	if len(numbers) == 0 || len(numbers) > 2000 {
		return fmt.Errorf("invalid runtime allowlist size %d", len(numbers))
	}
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

	program := RuntimeFilterBytes(numbers, traceRest)
	address, err := remoteSyscall(pid, original, unix.SYS_MMAP,
		[6]uint64{0, uint64(16 + len(program)), unix.PROT_READ | unix.PROT_WRITE, unix.MAP_PRIVATE | unix.MAP_ANONYMOUS, math.MaxUint64, 0})
	if err != nil {
		return err
	}
	// struct sock_fprog on amd64: uint16 len, alignment padding, pointer.
	data := make([]byte, 16+len(program))
	binary.LittleEndian.PutUint16(data, uint16(len(program)/8))
	binary.LittleEndian.PutUint64(data[8:], address+16)
	copy(data[16:], program)
	if n, err := unix.PtracePokeData(pid, uintptr(address), data); err != nil || n != len(data) {
		return fmt.Errorf("write runtime filter into tracee: %d bytes, %v", n, err)
	}
	if _, err := remoteSyscall(pid, original, unix.SYS_PRCTL, [6]uint64{unix.PR_SET_NO_NEW_PRIVS, 1}); err != nil {
		return err
	}
	result, err := remoteSyscall(pid, original, unix.SYS_SECCOMP,
		[6]uint64{unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, address})
	if err != nil {
		return err
	}
	if result != 0 {
		return fmt.Errorf("seccomp TSYNC failed at thread %d", result)
	}

	// The memory holding the filter is no longer needed, but munmap might
	// itself be denied by the new runtime policy. Leave the bounded mapping
	// until process exit instead of expanding the runtime allowlist.
	replay := original
	replay.Rip -= 2
	replay.Rax = original.Orig_rax
	replay.Orig_rax = math.MaxUint64
	return unix.PtraceSetRegs(pid, &replay)
}
