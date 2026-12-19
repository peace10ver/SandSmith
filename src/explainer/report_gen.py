#!/usr/bin/env python3
"""SandSmith Explainer — Human-Readable Report Generator.

Reads output/explained_trace.json and produces a concise Markdown report
(output/explain_report.md) summarizing syscall reduction metrics and
explaining each syscall by execution phase (init vs. runtime).
"""

import argparse
import json
import os
import sys
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_INPUT_PATH = "output/explained_trace.json"
DEFAULT_OUTPUT_PATH = "output/explain_report.md"

TARGET_REDUCTION_PCT = 40.0

# Concise explanations for common Linux syscalls to aid security review.
SYSCALL_ROLES: Dict[str, str] = {
    "read": "Read bytes from an open file descriptor",
    "write": "Write bytes to an open file descriptor (stdout/log)",
    "open": "Open file path (legacy)",
    "openat": "Open file relative to directory FD",
    "close": "Close an open file descriptor",
    "stat": "Query file metadata by path",
    "fstat": "Query file metadata by file descriptor",
    "newfstatat": "Query file metadata (fstatat/fstat wrapper)",
    "lseek": "Reposition read/write file offset",
    "mmap": "Map files or anonymous memory (ELF loader / allocator)",
    "mprotect": "Change memory page protections (RELRO / loader)",
    "munmap": "Unmap memory pages",
    "brk": "Expand or shrink process heap (malloc)",
    "pread64": "Read from file descriptor at fixed offset (ELF loader)",
    "access": "Check file accessibility (ld.so preload check)",
    "getpid": "Retrieve current process ID",
    "arch_prctl": "Set x86_64 thread-local storage (FS/GS base)",
    "set_tid_address": "Register clear_child_tid address (libc startup)",
    "set_robust_list": "Register futex robust list (libc startup)",
    "prlimit64": "Query or set process resource limits",
    "getrandom": "Fetch kernel randomness (stack canary / ASLR / libc)",
    "rseq": "Register restartable sequences (glibc startup)",
    "clock_nanosleep": "High-resolution sleep timer (`sleep`/`nanosleep`)",
    "nanosleep": "Sleep timer",
    "clock_gettime": "Read system/monotonic clock",
    "exit": "Terminate calling thread",
    "exit_group": "Terminate all threads in process group",
    "execve": "Execute new program image (high-risk in runtime)",
    "ptrace": "Trace/debug another process (high-risk in runtime)",
    "socket": "Create network socket",
    "connect": "Initiate outbound network connection",
    "clone": "Create child process or thread",
    "clone3": "Create child process or thread (extended)",
    "fork": "Fork child process",
    "vfork": "Fork child process sharing address space",
    "rt_sigaction": "Install signal handler",
    "rt_sigprocmask": "Modify blocked signal mask",
    "rt_sigreturn": "Return from signal handler",
    "futex": "Fast user-space locking primitive",
    "ioctl": "Device/terminal control operation",
    "fcntl": "File descriptor control",
}


def _escape_md(text: str) -> str:
    """Escape pipe characters so Markdown table columns stay aligned."""
    return text.replace("|", "\\|")


def _format_file_line(file_line: str) -> str:
    """Shorten full source paths to basename:line for compact table display."""
    if not file_line or file_line == "??:0":
        return ""
    if ":" in file_line:
        path_part, line_part = file_line.rsplit(":", 1)
        return f"{os.path.basename(path_part)}:{line_part}"
    return os.path.basename(file_line)


def _describe_event_location(event: Dict[str, Any], target_binary: str) -> str:
    """Select the clearest source or libc call-site attribution for a trace event."""
    frames = event.get("frames", [])
    target_frame: Optional[Dict[str, Any]] = None
    lib_frame: Optional[Dict[str, Any]] = None

    for frame in frames:
        binary = frame.get("binary", "")
        func = frame.get("function", "??")
        if binary == "<unmapped>" or func == "??":
            continue

        if target_binary and binary == target_binary and target_frame is None:
            target_frame = frame
        elif binary != target_binary and lib_frame is None:
            lib_frame = frame

    parts: List[str] = []
    if target_frame is not None:
        fn = target_frame["function"]
        loc = _format_file_line(target_frame.get("file_line", ""))
        if loc:
            parts.append(f"`{fn}()` ({loc})")
        else:
            parts.append(f"`{fn}()`")

    if lib_frame is not None:
        fn = lib_frame["function"]
        lib_name = os.path.basename(lib_frame.get("binary", ""))
        if target_frame is not None:
            parts.append(f"via `{fn}` in `{lib_name}`")
        else:
            loc = _format_file_line(lib_frame.get("file_line", ""))
            if loc and lib_frame.get("source") == "addr2line":
                parts.append(f"`{fn}()` ({loc})")
            else:
                parts.append(f"`{fn}` (`{lib_name}`)")

    if parts:
        return " ".join(parts)

    # Fallback: show the first mapped binary if symbolization could not resolve a name.
    for frame in frames:
        binary = frame.get("binary", "")
        if binary and binary != "<unmapped>":
            offset = frame.get("offset") or frame.get("address", "")
            return f"`{os.path.basename(binary)}` ({offset})"

    return "_unresolved_"


def _aggregate_phase_events(
    events: List[Dict[str, Any]],
    phase: str,
    target_binary: str,
) -> List[Dict[str, Any]]:
    """Group events within a single phase by syscall_id."""
    grouped: Dict[int, Dict[str, Any]] = {}
    locations: Dict[int, List[str]] = defaultdict(list)

    for event in events:
        if event.get("phase") != phase:
            continue
        sid = int(event["syscall_id"])
        sname = event.get("syscall_name") or f"syscall_{sid}"
        count = int(event.get("count", 0))

        if sid not in grouped:
            grouped[sid] = {
                "syscall_id": sid,
                "syscall_name": sname,
                "count": 0,
            }
        grouped[sid]["count"] += count

        loc = _describe_event_location(event, target_binary)
        if loc not in locations[sid]:
            locations[sid].append(loc)

    rows: List[Dict[str, Any]] = []
    for sid in sorted(grouped.keys()):
        row = grouped[sid]
        # Prefer target-binary attributions first when multiple call paths hit the same syscall.
        locs = sorted(
            locations[sid],
            key=lambda s: (0 if "via `" in s or ".c:" in s else 1, s),
        )
        display_locs = locs[:2]
        if len(locs) > 2:
            display_locs.append(f"(+{len(locs) - 2} more)")
        row["location"] = "; ".join(display_locs)
        row["role"] = SYSCALL_ROLES.get(row["syscall_name"], "Linux system call")
        rows.append(row)

    return rows


def generate_report(
    input_path: str = DEFAULT_INPUT_PATH,
    output_path: str = DEFAULT_OUTPUT_PATH,
) -> Tuple[str, Dict[str, Any]]:
    """Generate Markdown explainability report from explained_trace.json."""
    abs_input = os.path.abspath(input_path)
    if not os.path.isfile(abs_input):
        raise FileNotFoundError(f"Explained trace JSON not found: {abs_input}")

    abs_output = os.path.abspath(output_path)
    if os.path.isdir(abs_output):
        raise IsADirectoryError(f"Output path is a directory, expected a file path: {abs_output}")

    with open(abs_input, "r", encoding="utf-8") as handle:
        data = json.load(handle)

    target_binary = data.get("binary_path", "")
    events = data.get("events", [])

    init_rows = _aggregate_phase_events(events, "init", target_binary)
    runtime_rows = _aggregate_phase_events(events, "runtime", target_binary)

    init_map = {r["syscall_id"]: r["syscall_name"] for r in init_rows}
    runtime_map = {r["syscall_id"]: r["syscall_name"] for r in runtime_rows}
    all_map = {**init_map, **runtime_map}

    total_distinct = len(all_map)
    init_distinct = len(init_map)
    runtime_distinct = len(runtime_map)
    eliminated_ids = sorted(set(init_map.keys()) - set(runtime_map.keys()))
    reduction_pct = (
        (1.0 - runtime_distinct / total_distinct) * 100.0 if total_distinct > 0 else 0.0
    )
    target_met = reduction_pct >= TARGET_REDUCTION_PCT

    lines: List[str] = [
        "# SandSmith Explainable Syscall Report",
        "",
        "## Target Metadata",
        "",
        f"- **Binary**: `{target_binary}`",
        f"- **Architecture**: `{data.get('arch', 'unknown')}`",
        f"- **Kernel**: `{data.get('kernel_release', 'unknown')}`",
        f"- **Phase Transition Uprobe**: `{data.get('transition_func')}` "
        f"({'attached' if data.get('uprobe_attached') else 'not attached'})",
        f"- **Recorded At (UTC)**: `{data.get('recorded_at', 'unknown')}`",
        "",
        "## Quantitative Whitelist Reduction Summary",
        "",
        "| Policy Scope | Distinct Syscalls | Notes |",
        "| --- | ---: | --- |",
        f"| Naive `strace`-all policy (`init` ∪ `runtime`) | **{total_distinct}** | Admits startup & loader syscalls forever |",
        f"| `init` phase only | **{init_distinct}** | Startup, ELF dynamic linker, and configuration |",
        f"| `runtime` phase only (tight seccomp whitelist) | **{runtime_distinct}** | Steady-state loop execution |",
        f"| Eliminated startup-only syscalls | **{len(eliminated_ids)}** | Removed once runtime phase begins |",
        f"| **Runtime Whitelist Reduction** | **{reduction_pct:.1f}%** | "
        f"Target >= {TARGET_REDUCTION_PCT:.0f}% ({'MET' if target_met else 'BELOW TARGET'}) |",
        "",
    ]

    if eliminated_ids:
        eliminated_names = ", ".join(f"`{all_map[sid]}` ({sid})" for sid in eliminated_ids)
        lines.extend(
            [
                f"**Syscalls restricted to `init` (excluded from `runtime`):** {eliminated_names}",
                "",
            ]
        )

    def append_phase_section(title: str, subtitle: str, rows: List[Dict[str, Any]]) -> None:
        lines.append(f"## {title}")
        lines.append("")
        lines.append(subtitle)
        lines.append("")
        if not rows:
            lines.append("_No syscalls recorded in this phase._")
            lines.append("")
            return
        lines.append("| Syscall ID | Syscall Name | Hits | Closest Resolved Source / Libc Call | Role |")
        lines.append("| ---: | --- | ---: | --- | --- |")
        for row in rows:
            lines.append(
                f"| {row['syscall_id']} "
                f"| `{_escape_md(row['syscall_name'])}` "
                f"| {row['count']} "
                f"| {_escape_md(row['location'])} "
                f"| {_escape_md(row['role'])} |"
            )
        lines.append("")

    append_phase_section(
        "Runtime Phase Syscalls (Steady-State Whitelist)",
        f"Only these **{runtime_distinct}** syscalls are required during steady-state execution:",
        runtime_rows,
    )
    append_phase_section(
        "Init Phase Syscalls (Startup & Dynamic Loader)",
        f"These **{init_distinct}** syscalls were observed before `{data.get('transition_func') or 'runtime'}`:",
        init_rows,
    )

    report_text = "\n".join(lines)
    out_dir = os.path.dirname(abs_output)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(abs_output, "w", encoding="utf-8") as handle:
        handle.write(report_text)

    stats = {
        "total_distinct": total_distinct,
        "init_distinct": init_distinct,
        "runtime_distinct": runtime_distinct,
        "eliminated_count": len(eliminated_ids),
        "reduction_pct": reduction_pct,
        "target_met": target_met,
        "output_path": abs_output,
    }

    print("=== SandSmith Explainability Summary ===")
    print(f"Binary           : {target_binary}")
    print(f"Naive all-phases : {total_distinct} distinct syscalls")
    print(f"Init phase       : {init_distinct} distinct syscalls")
    print(f"Runtime phase    : {runtime_distinct} distinct syscalls")
    print(
        f"Reduction        : {reduction_pct:.1f}% "
        f"({'PASS >= 40%' if target_met else 'BELOW 40% TARGET'})"
    )
    print(f"Runtime whitelist: {', '.join(r['syscall_name'] for r in runtime_rows)}")
    print(f"Report written   : {abs_output}")
    return report_text, stats


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="SandSmith Report Generator: create human-readable Markdown syscall report.",
    )
    parser.add_argument(
        "--input",
        default=DEFAULT_INPUT_PATH,
        help=f"Path to explained trace JSON (default: {DEFAULT_INPUT_PATH}).",
    )
    parser.add_argument(
        "--output",
        default=DEFAULT_OUTPUT_PATH,
        help=f"Path to write Markdown report (default: {DEFAULT_OUTPUT_PATH}).",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        generate_report(input_path=args.input, output_path=args.output)
    except Exception as exc:
        print(f"[!] Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
