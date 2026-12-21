// Package profile exports and compares syscall allowlists from recorded traces.
package profile

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/elastic/go-seccomp-bpf/arch"
	"sandsmith/internal/recorder"
)

type syscallRule struct {
	Names  []string  `json:"names"`
	Action string    `json:"action"`
	Args   []ruleArg `json:"args,omitempty"`
}

// ruleArg is the Docker/OCI seccomp argument condition.
type ruleArg struct {
	Index    uint   `json:"index"`
	Value    uint64 `json:"value"`
	ValueTwo uint64 `json:"valueTwo"`
	Op       string `json:"op"`
}

type DockerProfile struct {
	DefaultAction   string        `json:"defaultAction"`
	DefaultErrnoRet int           `json:"defaultErrnoRet"`
	Architectures   []string      `json:"architectures"`
	Syscalls        []syscallRule `json:"syscalls"`
	// LandlockNet is SandSmith's own extension, read by the launcher; set only on runtime profiles.
	LandlockNet   *recorder.NetPorts  `json:"sandsmith_landlock_net,omitempty"`
	LandlockPaths *recorder.FilePaths `json:"sandsmith_landlock_paths,omitempty"`
}

func ReadTrace(path string) (*recorder.Trace, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var trace recorder.Trace
	if err := json.Unmarshal(data, &trace); err != nil {
		return nil, fmt.Errorf("read trace: %w", err)
	}
	if trace.Arch == "" || len(trace.Events) == 0 {
		return nil, errors.New("trace must contain architecture and syscall events")
	}
	if strings.HasPrefix(trace.SchemaVersion, "1.") && trace.Events[0].Frames == nil {
		var raw recorder.RawTrace
		if err := json.Unmarshal(data, &raw); err != nil {
			return nil, err
		}
		return recorder.ExplainRaw(&raw)
	}
	return &trace, nil
}

func selected(trace *recorder.Trace, phase string) ([]recorder.Event, error) {
	if phase != "all" && phase != "init" && phase != "runtime" {
		return nil, fmt.Errorf("invalid phase %q", phase)
	}
	events := make([]recorder.Event, 0, len(trace.Events))
	for _, event := range trace.Events {
		if phase == "all" || event.Phase == phase {
			events = append(events, event)
		}
	}
	if len(events) == 0 {
		return nil, fmt.Errorf("no events in phase %q; check whether the transition was observed", phase)
	}
	return events, nil
}

func syscallNames(trace *recorder.Trace, phase string) (map[string][]recorder.Event, error) {
	events, err := selected(trace, phase)
	if err != nil {
		return nil, err
	}
	info, err := arch.GetInfo(trace.Arch)
	if err != nil {
		return nil, err
	}
	names := make(map[string][]recorder.Event)
	for _, event := range events {
		number, ok := info.SyscallNames[event.SyscallName]
		if !ok || number != event.SyscallID || event.Count == 0 {
			return nil, fmt.Errorf("unresolved or inconsistent syscall %q (%d)", event.SyscallName, event.SyscallID)
		}
		names[event.SyscallName] = append(names[event.SyscallName], event)
	}
	return names, nil
}

func Build(trace *recorder.Trace, phase string, base []string) (*DockerProfile, error) {
	names, err := syscallNames(trace, phase)
	if err != nil {
		return nil, err
	}
	info, err := arch.GetInfo(trace.Arch)
	if err != nil {
		return nil, err
	}
	for _, name := range base {
		if _, ok := info.SyscallNames[name]; !ok {
			return nil, fmt.Errorf("base syscall %q is unavailable on %s", name, trace.Arch)
		}
		names[name] = nil
	}
	dockerArch := map[string]string{"x86_64": "SCMP_ARCH_X86_64", "aarch64": "SCMP_ARCH_AARCH64"}[trace.Arch]
	if dockerArch == "" {
		return nil, fmt.Errorf("unsupported Docker architecture %q", trace.Arch)
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	rules := []syscallRule{{Names: ordered, Action: "SCMP_ACT_ALLOW"}}
	// The serving phase gets socket() only for the kinds it used (older
	// traces: the address families, any type).
	kinds := trace.RuntimeSockets
	if len(kinds) == 0 {
		for _, family := range trace.RuntimeSocketFamilies {
			kinds = append(kinds, recorder.SocketKind{Family: family, Type: -1, Protocol: -1})
		}
	}
	if _, ok := names["socket"]; ok && phase == "runtime" && len(kinds) > 0 {
		rules[0].Names = slices.DeleteFunc(ordered, func(name string) bool { return name == "socket" })
		for _, kind := range kinds {
			args := []ruleArg{{Index: 0, Value: uint64(kind.Family), Op: "SCMP_CMP_EQ"}}
			if kind.Type >= 0 { // Docker's MASKED_EQ: value is the mask, valueTwo the datum
				args = append(args, ruleArg{Index: 1, Value: recorder.SocketTypeMask, ValueTwo: uint64(kind.Type), Op: "SCMP_CMP_MASKED_EQ"})
			}
			if kind.Protocol < 0 {
				rules = append(rules, syscallRule{Names: []string{"socket"}, Action: "SCMP_ACT_ALLOW", Args: args})
				continue
			}
			for _, protocol := range kind.Protocols() { // conditions in one rule are ANDed: one rule per protocol
				withProtocol := append(slices.Clone(args), ruleArg{Index: 2, Value: uint64(protocol), Op: "SCMP_CMP_EQ"})
				rules = append(rules, syscallRule{Names: []string{"socket"}, Action: "SCMP_ACT_ALLOW", Args: withProtocol})
			}
		}
	}
	return &DockerProfile{
		DefaultAction: "SCMP_ACT_ERRNO", DefaultErrnoRet: 1,
		Architectures: []string{dockerArch},
		Syscalls:      rules,
	}, nil
}

func ReadBase(path string) ([]string, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var base struct {
		Names []string `json:"names"`
	}
	if err := json.Unmarshal(data, &base); err != nil {
		return nil, err
	}
	if len(base.Names) == 0 {
		return nil, fmt.Errorf("base syscall file %s must contain a nonempty names array", path)
	}
	return base.Names, nil
}

type Change struct {
	Syscall   string           `json:"syscall"`
	Locations []recorder.Frame `json:"locations"`
}

type Difference struct {
	Arch    string   `json:"arch"`
	Phase   string   `json:"phase"`
	Added   []Change `json:"added"`
	Removed []Change `json:"removed"`
}

func changes(from, to map[string][]recorder.Event) []Change {
	result := []Change{}
	for name, events := range to {
		if _, exists := from[name]; exists {
			continue
		}
		change := Change{Syscall: name, Locations: []recorder.Frame{}}
		seen := make(map[string]bool)
		for _, event := range events {
			for _, frame := range event.Frames {
				key := strings.Join([]string{frame.Binary, frame.Offset, frame.Function, frame.FileLine}, "\x00")
				if !seen[key] {
					seen[key] = true
					change.Locations = append(change.Locations, frame)
				}
			}
		}
		result = append(result, change)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Syscall < result[j].Syscall })
	return result
}

func Diff(base, head *recorder.Trace, phase string) (*Difference, error) {
	if base.Arch != head.Arch {
		return nil, errors.New("cannot compare traces from different syscall architectures")
	}
	oldNames, err := syscallNames(base, phase)
	if err != nil {
		return nil, err
	}
	newNames, err := syscallNames(head, phase)
	if err != nil {
		return nil, err
	}
	return &Difference{base.Arch, phase, changes(oldNames, newNames), changes(newNames, oldNames)}, nil
}

// WriteJSON writes a complete result atomically so an interrupted recording does
// not leave a malformed profile at the requested path. "-" writes to stdout.
func WriteJSON(path string, value any) error {
	if path == "-" {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(value)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".sandsmith-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, ok := value.(*DockerProfile); ok {
		if err := file.Chmod(0644); err != nil {
			file.Close()
			return err
		}
	}
	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}
