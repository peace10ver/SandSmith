//go:build linux && amd64

package recorder

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	stackRegister = 7
	baseRegister  = 6
)

var calleeSavedRegisters = []uint64{3, 6, 12, 13, 14, 15}

func readRegisters(pid int) (registers, error) {
	var regs unix.PtraceRegs
	if err := unix.PtraceGetRegs(pid, &regs); err != nil {
		return nil, err
	}
	return registers{
		0: regs.Rax, 1: regs.Rdx, 2: regs.Rcx, 3: regs.Rbx, 4: regs.Rsi,
		5: regs.Rdi, 6: regs.Rbp, 7: regs.Rsp, 8: regs.R8, 9: regs.R9,
		10: regs.R10, 11: regs.R11, 12: regs.R12, 13: regs.R13,
		14: regs.R14, 15: regs.R15, 16: regs.Rip,
	}, nil
}

type breakpoint struct {
	address  uint64
	original byte
}

func setBreakpoint(pid int, address uint64) (*breakpoint, error) {
	var original [1]byte
	if _, err := unix.PtracePeekText(pid, uintptr(address), original[:]); err != nil {
		return nil, err
	}
	if _, err := unix.PtracePokeText(pid, uintptr(address), []byte{0xcc}); err != nil {
		return nil, err
	}
	return &breakpoint{address: address, original: original[0]}, nil
}

func (b *breakpoint) handle(pid int) (bool, error) {
	var regs unix.PtraceRegs
	if err := unix.PtraceGetRegs(pid, &regs); err != nil {
		return false, err
	}
	if regs.Rip != b.address+1 {
		return false, nil
	}
	if _, err := unix.PtracePokeText(pid, uintptr(b.address), []byte{b.original}); err != nil {
		return false, err
	}
	regs.Rip = b.address
	return true, unix.PtraceSetRegs(pid, &regs)
}

// syscallInstructionLength is the size of the instruction ending at a syscall stop's IP.
const syscallInstructionLength = 2

func isSyscallInstruction(code []byte) bool {
	return len(code) == 2 && code[0] == 0x0f && code[1] == 0x05
}

// callPrecedes reports whether code, the bytes ending at a return address,
// ends with a call: E8 rel32, or FF /2 with any ModRM addressing (optionally
// REX-prefixed). A forged ROP frame usually points after something else.
func callPrecedes(code []byte) bool {
	n := len(code)
	if n >= 5 && code[n-5] == 0xe8 {
		return true
	}
	for k := 2; k <= 7 && k <= n; k++ {
		if code[n-k] != 0xff {
			continue
		}
		modrm := code[n-k+1]
		if (modrm>>3)&7 != 2 {
			continue
		}
		length, mod, rm := 2, modrm>>6, modrm&7
		if mod != 3 && rm == 4 { // SIB byte
			length++
			if mod == 0 && k >= 3 && code[n-k+2]&7 == 5 {
				length += 4
			}
		}
		switch {
		case mod == 1:
			length++
		case mod == 2, mod == 0 && rm == 5:
			length += 4
		}
		if length == k {
			return true
		}
	}
	return false
}

const ntX86Shstk = 0x204 // NT_X86_SHSTK

// shadowStackPointer returns the thread's CET shadow stack pointer when one is enabled.
func shadowStackPointer(pid int) (uint64, bool) {
	var ssp uint64
	iov := unix.Iovec{Base: (*byte)(unsafe.Pointer(&ssp)), Len: 8}
	_, _, errno := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_GETREGSET, uintptr(pid), ntX86Shstk, uintptr(unsafe.Pointer(&iov)), 0, 0)
	return ssp, errno == 0 && ssp != 0
}
