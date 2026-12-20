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
