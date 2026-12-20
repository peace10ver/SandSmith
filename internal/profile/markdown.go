package profile

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"sandsmith/internal/recorder"
)

func mdCell(value string) string {
	return strings.NewReplacer("\\", "\\\\", "|", "\\|", "\n", " ", "\r", " ", "<", "&lt;", ">", "&gt;").Replace(value)
}

func bestLocations(frames []recorder.Frame) string {
	seen := map[string]bool{}
	var locations []string
	for _, f := range frames {
		if f.FileLine == "" || f.FileLine == "??:0" {
			continue
		}
		loc := f.FileLine
		if f.Function != "" && f.Function != "??" {
			loc = f.Function + " (" + loc + ")"
		}
		if !seen[loc] {
			seen[loc] = true
			locations = append(locations, mdCell(loc))
		}
	}
	if len(locations) == 0 {
		for _, f := range frames {
			if f.Function != "" && f.Function != "??" {
				return mdCell(f.Function + " (" + filepath.Base(f.Binary) + ")")
			}
		}
		return "Source unavailable"
	}
	if len(locations) > 3 {
		return strings.Join(locations[:3], "<br>") + fmt.Sprintf("<br>+%d more", len(locations)-3)
	}
	return strings.Join(locations, "<br>")
}

func MarkdownDiff(diff *Difference) string {
	var out strings.Builder
	fmt.Fprintf(&out, "## SandSmith syscall behavior changes\n\nArchitecture: **%s** · Phase: **%s**\n\n", mdCell(diff.Arch), mdCell(diff.Phase))
	fmt.Fprintf(&out, "**%d added**, **%d removed**\n\n", len(diff.Added), len(diff.Removed))
	for _, group := range []struct {
		title   string
		changes []Change
	}{
		{"Added syscalls", diff.Added}, {"Removed syscalls", diff.Removed},
	} {
		fmt.Fprintf(&out, "### %s\n\n", group.title)
		if len(group.changes) == 0 {
			out.WriteString("None.\n\n")
			continue
		}
		out.WriteString("| Syscall | Observed source locations |\n| --- | --- |\n")
		for _, c := range group.changes {
			fmt.Fprintf(&out, "| `%s` | %s |\n", mdCell(c.Syscall), bestLocations(c.Locations))
		}
		out.WriteString("\n")
	}
	return out.String()
}

func MarkdownReport(trace *recorder.Trace) string {
	var out strings.Builder
	fmt.Fprintf(&out, "# SandSmith syscall explanation\n\nTarget: %s\n\n", mdCell(trace.BinaryPath))
	fmt.Fprintf(&out, "Architecture: %s · Transition: %s %s (observed: %t)\n\n",
		mdCell(trace.Arch), mdCell(trace.Transition.Method), mdCell(trace.Transition.Value), trace.Transition.Observed)
	fmt.Fprintf(&out, "| All | Init | Runtime | Runtime reduction |\n| ---: | ---: | ---: | ---: |\n| %d | %d | %d | %.1f%% |\n\n",
		trace.Summary.TotalUniqueSyscalls, trace.Summary.InitUniqueSyscalls, trace.Summary.RuntimeUniqueSyscalls, trace.Summary.RuntimeReductionPercent)
	for _, phase := range []string{"init", "runtime"} {
		fmt.Fprintf(&out, "## %s syscalls\n\n", phase)
		type row struct {
			count  uint64
			frames []recorder.Frame
		}
		rows := map[string]*row{}
		for _, e := range trace.Events {
			if e.Phase != phase {
				continue
			}
			if rows[e.SyscallName] == nil {
				rows[e.SyscallName] = &row{}
			}
			r := rows[e.SyscallName]
			r.count += e.Count
			r.frames = append(r.frames, e.Frames...)
		}
		names := make([]string, 0, len(rows))
		for name := range rows {
			names = append(names, name)
		}
		sort.Strings(names)
		if len(names) == 0 {
			out.WriteString("No events recorded.\n\n")
			continue
		}
		out.WriteString("| Syscall | Hits | Observed source locations |\n| --- | ---: | --- |\n")
		for _, name := range names {
			r := rows[name]
			fmt.Fprintf(&out, "| `%s` | %d | %s |\n", mdCell(name), r.count, bestLocations(r.frames))
		}
		out.WriteString("\n")
	}
	return out.String()
}

func WriteText(path, text string) error {
	if path == "-" {
		_, err := fmt.Fprint(os.Stdout, text)
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".sandsmith-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.WriteString(text); err != nil {
		file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}
