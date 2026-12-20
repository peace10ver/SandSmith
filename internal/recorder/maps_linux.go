//go:build linux

package recorder

import (
	"bufio"
	"debug/dwarf"
	"debug/elf"
	"debug/gosym"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/go-delve/delve/pkg/dwarf/frame"
)

type mapping struct {
	start, end, offset uint64
	path               string
	perms              string
}

func processMaps(pid int) ([]mapping, error) {
	file, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var maps []mapping
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 6 || !strings.Contains(fields[1], "x") {
			continue
		}
		startText, endText, ok := strings.Cut(fields[0], "-")
		if !ok {
			continue
		}
		start, e1 := strconv.ParseUint(startText, 16, 64)
		end, e2 := strconv.ParseUint(endText, 16, 64)
		offset, e3 := strconv.ParseUint(fields[2], 16, 64)
		if e1 != nil || e2 != nil || e3 != nil || end <= start {
			continue
		}
		maps = append(maps, mapping{start, end, offset, strings.Join(fields[5:], " "), fields[1]})
	}
	return maps, scanner.Err()
}

func findMapping(maps []mapping, address uint64) (mapping, bool) {
	i := sort.Search(len(maps), func(i int) bool { return maps[i].end > address })
	if i < len(maps) && maps[i].start <= address {
		return maps[i], true
	}
	return mapping{}, false
}

type module struct {
	file      *elf.File
	symbols   []elf.Symbol
	dwarf     *dwarf.Data
	dreader   *dwarf.Reader
	goTable   *gosym.Table
	loaded    bool
	cache     map[uint64]Frame
	cfiLoaded bool
	cfi       frame.FrameDescriptionEntries
	cfiCache  map[uint64]*frame.FrameContext
}

type symbolizer struct {
	modules map[string]*module
}

func newSymbolizer() *symbolizer {
	return &symbolizer{modules: make(map[string]*module)}
}

func (s *symbolizer) module(path string) *module {
	if m, ok := s.modules[path]; ok {
		return m
	}
	m := &module{cache: make(map[uint64]Frame)}
	s.modules[path] = m
	if strings.HasPrefix(path, "/") && !strings.HasSuffix(path, " (deleted)") {
		m.file, _ = elf.Open(path)
	}
	return m
}

func (s *symbolizer) close() {
	for _, m := range s.modules {
		if m.file != nil {
			m.file.Close()
		}
	}
}

func (m *module) virtualAddress(offset uint64) (uint64, bool) {
	if m.file == nil {
		return offset, false
	}
	for _, segment := range m.file.Progs {
		if segment.Type == elf.PT_LOAD && segment.Flags&elf.PF_X != 0 &&
			offset >= segment.Off && offset-segment.Off < segment.Filesz {
			return segment.Vaddr + offset - segment.Off, true
		}
	}
	return offset, false
}

func (s *symbolizer) frame(maps []mapping, address uint64) Frame {
	frame := Frame{
		Address: fmt.Sprintf("0x%x", address),
		Binary:  "<unmapped>", Function: "??", FileLine: "??:0", Source: "unmapped",
	}
	if mapping, ok := findMapping(maps, address); ok {
		frame.Binary = mapping.path
		frame.rawMap = &mapping
		fileOffset := mapping.offset + address - mapping.start
		pc, valid := s.module(mapping.path).virtualAddress(fileOffset)
		frame.Offset = fmt.Sprintf("0x%x", pc)
		frame.Source = "mapping"
		if valid {
			frame.Source = "elf"
		}
	}
	return frame
}

func (m *module) loadSymbols() {
	if m.loaded || m.file == nil {
		return
	}
	m.loaded = true
	symbols, _ := m.file.Symbols()
	dynamic, _ := m.file.DynamicSymbols()
	for _, symbol := range append(symbols, dynamic...) {
		if elf.ST_TYPE(symbol.Info) == elf.STT_FUNC && symbol.Value != 0 {
			m.symbols = append(m.symbols, symbol)
		}
	}
	sort.Slice(m.symbols, func(i, j int) bool { return m.symbols[i].Value < m.symbols[j].Value })
	m.dwarf, _ = m.file.DWARF()
	if m.dwarf != nil {
		m.dreader = m.dwarf.Reader()
	}
	// Stripped Go executables may still carry the runtime's PC/line table.
	if pcln, text := m.file.Section(".gopclntab"), m.file.Section(".text"); pcln != nil && text != nil {
		if data, err := pcln.Data(); err == nil {
			m.goTable, _ = gosym.NewTable(nil, gosym.NewLineTable(data, text.Addr))
		}
	}
}

func (m *module) resolve(pc uint64) Frame {
	if f, ok := m.cache[pc]; ok {
		return f
	}
	m.loadSymbols()
	result := Frame{Function: "??", FileLine: "??:0", Source: "elf"}
	i := sort.Search(len(m.symbols), func(i int) bool { return m.symbols[i].Value > pc })
	if i > 0 {
		symbol := m.symbols[i-1]
		if pc == symbol.Value || pc-symbol.Value < symbol.Size {
			result.Function = symbol.Name
			result.Source = "elf-symbol"
		}
	}
	if m.goTable != nil {
		file, line, function := m.goTable.PCToLine(pc)
		if function != nil {
			result.Function = function.Name
			result.Source = "go-pclntab"
			if file != "" && line > 0 {
				result.FileLine = fmt.Sprintf("%s:%d", file, line)
			}
		}
	}
	if m.dreader != nil {
		if entry, err := m.dreader.SeekPC(pc); err == nil {
			if reader, err := m.dwarf.LineReader(entry); err == nil && reader != nil {
				var line dwarf.LineEntry
				if reader.SeekPC(pc, &line) == nil && line.File != nil {
					result.FileLine = fmt.Sprintf("%s:%d", line.File.Name, line.Line)
					result.Source = "dwarf"
				}
			}
		}
	}
	m.cache[pc] = result
	return result
}

func (s *symbolizer) explain(events []Event) {
	for i := range events {
		for j := range events[i].Frames {
			f := &events[i].Frames[j]
			if f.Source != "elf" {
				continue
			}
			pc, err := strconv.ParseUint(strings.TrimPrefix(f.Offset, "0x"), 16, 64)
			if err != nil {
				continue
			}
			result := s.module(f.Binary).resolve(pc)
			f.Function, f.FileLine, f.Source = result.Function, result.FileLine, result.Source
		}
	}
}

func (s *symbolizer) symbolAddress(pid int, name string, maps []mapping) (uint64, error) {
	path, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return 0, err
	}
	m := s.module(path)
	if m.file == nil {
		return 0, fmt.Errorf("cannot open target ELF %s", path)
	}
	symbols, _ := m.file.Symbols()
	dynamic, _ := m.file.DynamicSymbols()
	for _, symbol := range append(symbols, dynamic...) {
		if symbol.Name != name || symbol.Value == 0 || elf.ST_TYPE(symbol.Info) != elf.STT_FUNC {
			continue
		}
		for _, segment := range m.file.Progs {
			if segment.Type != elf.PT_LOAD || segment.Flags&elf.PF_X == 0 ||
				symbol.Value < segment.Vaddr || symbol.Value-segment.Vaddr >= segment.Filesz {
				continue
			}
			fileOffset := segment.Off + symbol.Value - segment.Vaddr
			for _, mapping := range maps {
				if mapping.path == path && fileOffset >= mapping.offset &&
					fileOffset-mapping.offset < mapping.end-mapping.start {
					return mapping.start + fileOffset - mapping.offset, nil
				}
			}
		}
	}
	return 0, fmt.Errorf("executable symbol %q was not found in %s", name, path)
}

func frameKey(frames []Frame) string {
	var key strings.Builder
	for _, frame := range frames {
		key.WriteString(frame.Binary)
		key.WriteByte(0)
		if frame.Offset != "" {
			key.WriteString(frame.Offset)
		} else {
			key.WriteString(frame.Address)
		}
		key.WriteByte(0)
	}
	return key.String()
}
