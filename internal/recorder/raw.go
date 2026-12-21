package recorder

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"time"
)

// RawTrace is the v1 raw trace that record writes and explain reads. An optional
// event-local map list is used only for ambiguous address spaces after exec.
type RawTrace struct {
	SchemaVersion      string              `json:"schema_version"`
	RecordedAt         string              `json:"recorded_at"`
	Arch               string              `json:"arch"`
	KernelRelease      string              `json:"kernel_release,omitempty"`
	BinaryPath         string              `json:"binary_path"`
	PID                int                 `json:"pid"`
	TransitionFunc     *string             `json:"transition_func"`
	UprobeAttached     bool                `json:"uprobe_attached"`
	DurationSec        float64             `json:"duration_sec"`
	MemoryMaps         []MemoryMap         `json:"memory_maps"`
	Events             []RawEvent          `json:"events"`
	ScalarObservations []ScalarObservation `json:"scalar_observations,omitempty"`
	// RuntimeSocketFamilies is optional (schema 1.1); absent in older traces.
	RuntimeSocketFamilies []int        `json:"runtime_socket_families,omitempty"`
	RuntimeSockets        []SocketKind `json:"runtime_sockets,omitempty"`
	NetPorts              *NetPorts    `json:"net_ports,omitempty"`
	Paths                 *FilePaths   `json:"paths,omitempty"`
}

type MemoryMap struct {
	Start    string `json:"start"`
	End      string `json:"end"`
	Offset   string `json:"offset"`
	Pathname string `json:"pathname"`
	Perms    string `json:"perms,omitempty"`
}

type RawEvent struct {
	Phase       string       `json:"phase"`
	SyscallID   int          `json:"syscall_id"`
	SyscallName string       `json:"syscall_name,omitempty"`
	Count       uint64       `json:"count"`
	UserStack   []string     `json:"user_stack"`
	MemoryMaps  *[]MemoryMap `json:"memory_maps,omitempty"`
}

func hexAddress(value uint64) string            { return fmt.Sprintf("0x%x", value) }
func parseAddress(value string) (uint64, error) { return strconv.ParseUint(value, 0, 64) }

func mapJSON(m mapping) MemoryMap {
	return MemoryMap{hexAddress(m.start), hexAddress(m.end), hexAddress(m.offset), m.path, m.perms}
}

func parseMaps(input []MemoryMap) ([]mapping, error) {
	result := make([]mapping, 0, len(input))
	for _, m := range input {
		start, e1 := parseAddress(m.Start)
		end, e2 := parseAddress(m.End)
		offset, e3 := parseAddress(m.Offset)
		if e1 != nil || e2 != nil || e3 != nil || end <= start || m.Pathname == "" {
			return nil, fmt.Errorf("invalid executable mapping %+v", m)
		}
		result = append(result, mapping{start: start, end: end, offset: offset, path: m.Pathname, perms: m.Perms})
	}
	return result, nil
}

func sortedMaps(input map[mapping]bool) []mapping {
	result := make([]mapping, 0, len(input))
	for m := range input {
		result = append(result, m)
	}
	sort.Slice(result, func(i, j int) bool {
		a, b := result[i], result[j]
		if a.start != b.start {
			return a.start < b.start
		}
		if a.end != b.end {
			return a.end < b.end
		}
		if a.path != b.path {
			return a.path < b.path
		}
		return a.offset < b.offset
	})
	return result
}

func mapAt(maps []mapping, address uint64) (mapping, bool) {
	// Preserve the legacy explainer's first-match semantics for overlapping maps.
	for _, m := range maps {
		if address >= m.start && address < m.end {
			return m, true
		}
	}
	return mapping{}, false
}

func (t *Trace) Raw() (*RawTrace, error) {
	raw := &RawTrace{
		SchemaVersion: "1.0.0", RecordedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Arch: t.Arch, KernelRelease: t.KernelRelease, BinaryPath: t.BinaryPath, PID: t.PID,
		DurationSec: t.DurationSec, MemoryMaps: []MemoryMap{}, Events: []RawEvent{},
		RuntimeSocketFamilies: t.RuntimeSocketFamilies, RuntimeSockets: t.RuntimeSockets, NetPorts: t.NetPorts, Paths: t.Paths,
		ScalarObservations: t.ScalarObservations,
	}
	if t.Transition.Method != "none" {
		value := t.Transition.Value
		raw.TransitionFunc = &value
	}
	maps := sortedMaps(t.rawMaps)
	for _, m := range maps {
		raw.MemoryMaps = append(raw.MemoryMaps, mapJSON(m))
	}
	for _, event := range t.Events {
		e := RawEvent{Phase: event.Phase, SyscallID: event.SyscallID, SyscallName: event.SyscallName,
			Count: event.Count, UserStack: []string{}}
		local := make(map[mapping]bool)
		ambiguous := false
		for index, f := range event.Frames {
			address, err := parseAddress(f.Address)
			if err != nil {
				return nil, err
			}
			// Go has already adjusted caller return PCs. The legacy explainer
			// subtracts one byte from caller PCs itself.
			if index > 0 && (f.rawMap == nil || address+1 < f.rawMap.end) {
				address++
			}
			e.UserStack = append(e.UserStack, hexAddress(address))
			actual, found := mapAt(maps, address)
			if f.rawMap != nil {
				local[*f.rawMap] = true
				if !found || actual.path != f.rawMap.path || actual.offset+address-actual.start != f.rawMap.offset+address-f.rawMap.start {
					ambiguous = true
				}
			} else if found {
				ambiguous = true
			}
		}
		if ambiguous {
			raw.SchemaVersion = "1.1.0"
			eventMaps := []MemoryMap{}
			for _, m := range sortedMaps(local) {
				eventMaps = append(eventMaps, mapJSON(m))
			}
			e.MemoryMaps = &eventMaps
		}
		raw.Events = append(raw.Events, e)
	}
	return raw, nil
}

// ExplainRaw resolves an existing v1 trace with the Go symbolizer. It retains
// the old event layout through LegacyExplained below.
func ExplainRaw(raw *RawTrace) (*Trace, error) {
	global, err := parseMaps(raw.MemoryMaps)
	if err != nil {
		return nil, err
	}
	sym := newSymbolizer()
	defer sym.close()
	t := &Trace{
		SchemaVersion: "2.0.0", Backend: "ptrace", RecordedAt: raw.RecordedAt, Arch: raw.Arch,
		KernelRelease: raw.KernelRelease, BinaryPath: raw.BinaryPath, PID: raw.PID,
		DurationSec: raw.DurationSec, Events: []Event{}, Transition: Transition{Method: "none"},
		RuntimeSocketFamilies: raw.RuntimeSocketFamilies, RuntimeSockets: raw.RuntimeSockets, NetPorts: raw.NetPorts, Paths: raw.Paths,
		ScalarObservations: raw.ScalarObservations,
	}
	if raw.TransitionFunc != nil {
		t.Transition = Transition{Method: "legacy", Value: *raw.TransitionFunc}
	}
	info, err := syscallArchitecture(raw.Arch)
	if err != nil {
		return nil, err
	}
	for _, event := range raw.Events {
		maps := global
		if event.MemoryMaps != nil {
			maps, err = parseMaps(*event.MemoryMaps)
			if err != nil {
				return nil, err
			}
		}
		name := info.SyscallNumbers[event.SyscallID]
		if name == "" {
			name = event.SyscallName
		}
		if name == "" {
			name = fmt.Sprintf("syscall_%d", event.SyscallID)
		}
		e := Event{Phase: event.Phase, SyscallID: event.SyscallID, SyscallName: name, Count: event.Count, Frames: []Frame{}}
		for i, address := range event.UserStack {
			pc, err := parseAddress(address)
			if err != nil {
				return nil, err
			}
			if i > 0 {
				if m, ok := mapAt(maps, pc); ok && pc > m.start {
					pc--
				}
			}
			// frame() uses sorted nonoverlapping mappings. Select this exact
			// mapping first, so overlapping maps keep first-match semantics.
			var one []mapping
			if m, ok := mapAt(maps, pc); ok {
				one = []mapping{m}
			}
			e.Frames = append(e.Frames, sym.frame(one, pc))
		}
		t.Events = append(t.Events, e)
		if e.Phase == "runtime" {
			t.Transition.Observed = true
		}
	}
	sym.explain(t.Events)
	// Keep event order for alignment with the v1 user_stack fields.
	t.computeSummary()
	return t, nil
}

func LegacyExplained(raw *RawTrace, trace *Trace) map[string]any {
	events := make([]map[string]any, 0, len(raw.Events))
	for index, event := range raw.Events {
		e := trace.Events[index]
		events = append(events, map[string]any{
			"phase": event.Phase, "syscall_id": event.SyscallID, "syscall_name": e.SyscallName,
			"count": event.Count, "user_stack": event.UserStack, "frames": e.Frames,
		})
	}
	summary := trace.Summary
	summary.RuntimeReductionPercent = math.Round(summary.RuntimeReductionPercent*100) / 100
	result := map[string]any{
		"schema_version": raw.SchemaVersion, "recorded_at": raw.RecordedAt,
		"explained_at": time.Now().UTC().Format(time.RFC3339Nano), "arch": raw.Arch,
		"kernel_release": raw.KernelRelease, "binary_path": raw.BinaryPath, "pid": raw.PID,
		"transition_func": raw.TransitionFunc, "uprobe_attached": raw.UprobeAttached,
		"duration_sec": raw.DurationSec, "memory_maps": raw.MemoryMaps,
		"summary": summary, "events": events,
	}
	if len(trace.ScalarObservations) > 0 {
		result["scalar_observations"] = trace.ScalarObservations
	}
	return result
}
