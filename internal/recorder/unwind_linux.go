//go:build linux && (amd64 || arm64)

package recorder

import (
	"encoding/binary"
	"strconv"
	"strings"

	"github.com/go-delve/delve/pkg/dwarf/frame"
	"golang.org/x/sys/unix"
)

type registers map[uint64]uint64

// readMemory reads another process's memory. It needs no ptrace stop, so
// the notification supervisor can use it as well as the recorder.
func readMemory(pid int, address uint64, buf []byte) (int, error) {
	local := []unix.Iovec{{Base: &buf[0], Len: uint64(len(buf))}}
	remote := []unix.RemoteIovec{{Base: uintptr(address), Len: len(buf)}}
	return unix.ProcessVMReadv(pid, local, remote, 0)
}

func readWord(pid int, address uint64) (uint64, bool) {
	var data [8]byte
	n, err := readMemory(pid, address, data[:])
	if err != nil || n != len(data) {
		return 0, false
	}
	return binary.NativeEndian.Uint64(data[:]), true
}

func offsetAddress(base uint64, offset int64) (uint64, bool) {
	result := base + uint64(offset)
	if (offset < 0 && result > base) || (offset > 0 && result < base) {
		return 0, false
	}
	return result, true
}

// Malformed or unsupported unwind programs can occur in arbitrary ELF files.
// The recorder can still retain the instruction pointer and use frame pointers.
func parseFrames(data []byte, order binary.ByteOrder, address uint64) (entries frame.FrameDescriptionEntries) {
	defer func() {
		if recover() != nil {
			entries = nil
		}
	}()
	parsed, err := frame.Parse(data, order, 0, 8, address)
	if err != nil {
		return nil
	}
	return entries.Append(parsed)
}

func establishFrame(entries frame.FrameDescriptionEntries, pc uint64) (result *frame.FrameContext) {
	defer func() {
		if recover() != nil {
			result = nil
		}
	}()
	fde, err := entries.FDEForPC(pc)
	if err != nil {
		return nil
	}
	result, _ = fde.EstablishFrame(pc)
	return result
}

func (m *module) frameContext(pc uint64) *frame.FrameContext {
	if m.file == nil {
		return nil
	}
	if !m.cfiLoaded {
		m.cfiLoaded = true
		m.cfiCache = make(map[uint64]*frame.FrameContext)
		if section := m.file.Section(".eh_frame"); section != nil {
			if data, err := section.Data(); err == nil {
				m.cfi = parseFrames(data, m.file.ByteOrder, section.Addr)
			}
		}
		if len(m.cfi) == 0 {
			if section := m.file.Section(".debug_frame"); section != nil {
				if data, err := section.Data(); err == nil {
					m.cfi = parseFrames(data, m.file.ByteOrder, 0)
				}
			}
		}
	}
	if result, ok := m.cfiCache[pc]; ok {
		return result
	}
	result := establishFrame(m.cfi, pc)
	m.cfiCache[pc] = result
	return result
}

func preservedRegisters(current registers) registers {
	next := make(registers)
	for _, reg := range calleeSavedRegisters {
		if value, ok := current[reg]; ok {
			next[reg] = value
		}
	}
	return next
}

func unwindCFI(pid int, current registers, ctx *frame.FrameContext) (registers, uint64, bool) {
	if ctx == nil || ctx.CFA.Rule != frame.RuleCFA {
		return nil, 0, false
	}
	base, ok := current[ctx.CFA.Reg]
	if !ok {
		return nil, 0, false
	}
	cfa, ok := offsetAddress(base, ctx.CFA.Offset)
	if sp, valid := current[stackRegister]; !ok || !valid || cfa < sp || cfa-sp > 8<<20 {
		return nil, 0, false
	}
	next := preservedRegisters(current)
	for reg, rule := range ctx.Regs {
		var value uint64
		ok := false
		switch rule.Rule {
		case frame.RuleSameVal:
			value, ok = current[reg]
		case frame.RuleOffset:
			if address, valid := offsetAddress(cfa, rule.Offset); valid {
				value, ok = readWord(pid, address)
			}
		case frame.RuleValOffset:
			value, ok = offsetAddress(cfa, rule.Offset)
		case frame.RuleRegister:
			value, ok = current[rule.Reg]
		}
		if ok {
			next[reg] = value
		} else {
			delete(next, reg)
		}
	}
	next[stackRegister] = cfa
	// The caller PC must have an explicit unwind rule. Carrying the current
	// link register into an unrelated caller would manufacture stack frames.
	ret, ok := next[ctx.RetAddrReg]
	return next, ret, ok && ret != 0
}

func unwindFramePointer(pid int, current registers) (registers, uint64, bool) {
	fp, fpOK := current[baseRegister]
	sp, spOK := current[stackRegister]
	if !fpOK || !spOK || fp < sp || fp-sp >= 8<<20 || fp%8 != 0 {
		return nil, 0, false
	}
	var data [16]byte
	n, err := readMemory(pid, fp, data[:])
	if err != nil || n != len(data) {
		return nil, 0, false
	}
	nextFP := binary.NativeEndian.Uint64(data[:8])
	ret := binary.NativeEndian.Uint64(data[8:])
	next := preservedRegisters(current)
	if nextFP > fp {
		next[baseRegister] = nextFP
	} else {
		delete(next, baseRegister)
	}
	next[stackRegister] = fp + 16
	return next, ret, ret != 0
}

func (s *symbolizer) unwind(pid int, maps []mapping, ip, sp uint64, depth int) []Frame {
	if depth == 0 {
		return []Frame{}
	}
	pc := ip
	if pc > 0 {
		pc--
	}
	first := s.frame(maps, pc)
	first.Unwind = "instruction"
	frames := []Frame{first}
	if depth == 1 {
		return frames
	}
	regs, err := readRegisters(pid)
	if err != nil {
		return frames
	}
	regs[stackRegister] = sp
	return s.unwindFrom(pid, maps, frames, regs, depth)
}

// unwindFrom continues frames from the registers known at its last frame.
// A missing register only stops rules that need it.
func (s *symbolizer) unwindFrom(pid int, maps []mapping, frames []Frame, regs registers, depth int) []Frame {
	for len(frames) < depth {
		pc, _ := strconv.ParseUint(strings.TrimPrefix(frames[len(frames)-1].Address, "0x"), 16, 64)
		current := frames[len(frames)-1]
		var next registers
		var ret uint64
		var ok bool
		method := "cfi"
		if current.Source == "elf" {
			if offset, err := strconv.ParseUint(strings.TrimPrefix(current.Offset, "0x"), 16, 64); err == nil {
				next, ret, ok = unwindCFI(pid, regs, s.module(current.Binary).frameContext(offset))
			}
		}
		if !ok {
			method = "frame-pointer"
			next, ret, ok = unwindFramePointer(pid, regs)
		}
		if !ok || ret-1 == pc {
			break
		}
		if _, ok := findMapping(maps, ret-1); !ok {
			break
		}
		f := s.frame(maps, ret-1)
		f.Unwind = method
		frames = append(frames, f)
		regs = next
	}
	return frames
}
