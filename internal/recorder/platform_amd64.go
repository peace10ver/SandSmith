//go:build linux && amd64

package recorder

import "golang.org/x/sys/unix"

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
