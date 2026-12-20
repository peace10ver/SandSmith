//go:build linux && arm64

package recorder

import (
	"errors"

	"golang.org/x/sys/unix"
)

const (
	stackRegister = 31
	baseRegister  = 29
)

var calleeSavedRegisters = []uint64{19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29}

func readRegisters(pid int) (registers, error) {
	var regs unix.PtraceRegs
	if err := unix.PtraceGetRegs(pid, &regs); err != nil {
		return nil, err
	}
	result := make(registers)
	for i, reg := range regs.Regs {
		result[uint64(i)] = reg
	}
	result[31], result[32] = regs.Sp, regs.Pc
	return result, nil
}

type breakpoint struct{}

func setBreakpoint(_ int, _ uint64) (*breakpoint, error) {
	return nil, errors.New("symbol transitions are currently implemented on amd64; use a syscall or time transition on arm64")
}

func (b *breakpoint) handle(_ int) (bool, error) {
	return false, nil
}

const syscallInstructionLength = 4

func isSyscallInstruction(code []byte) bool {
	return len(code) == 4 && uint32(code[0])|uint32(code[1])<<8|uint32(code[2])<<16|uint32(code[3])<<24 == 0xd4000001 // svc #0
}

// callPrecedes reports whether the instruction before a return address is BL or BLR.
func callPrecedes(code []byte) bool {
	if len(code) < 4 {
		return false
	}
	c := code[len(code)-4:]
	insn := uint32(c[0]) | uint32(c[1])<<8 | uint32(c[2])<<16 | uint32(c[3])<<24
	return insn&0xfc000000 == 0x94000000 || insn&0xfffffc1f == 0xd63f0000
}

func shadowStackPointer(_ int) (uint64, bool) { return 0, false }
