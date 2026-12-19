#!/usr/bin/env python3
"""SandSmith Explainer — Symbolizer.

Reads a validated raw trace (output/raw_trace.json), resolves raw Linux
syscall numbers to human-readable names, maps user-space stack addresses
through /proc/<pid>/maps segments, and resolves source file/line numbers
via batched `addr2line` (with `.dynsym` fallback via `nm -D` for stripped
shared libraries such as libc.so.6).

Outputs an enriched trace to output/explained_trace.json.
"""

import argparse
import bisect
import json
import os
import re
import shutil
import struct
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_INPUT_PATH = "output/raw_trace.json"
DEFAULT_OUTPUT_PATH = "output/explained_trace.json"

ADDR2LINE_BATCH_SIZE = 128
HEX_LINE_RE = re.compile(r"^0x[0-9a-fA-F]+$")
UNISTD_DEFINE_RE = re.compile(r"^#define\s+__NR_([A-Za-z0-9_]+)\s+(\d+)\b")

# Baseline syscall tables for x86_64 and aarch64 (augmented by host headers / ausyscall).
X86_64_SYSCALLS: Dict[int, str] = {
    0: "read",
    1: "write",
    2: "open",
    3: "close",
    4: "stat",
    5: "fstat",
    6: "lstat",
    7: "poll",
    8: "lseek",
    9: "mmap",
    10: "mprotect",
    11: "munmap",
    12: "brk",
    13: "rt_sigaction",
    14: "rt_sigprocmask",
    15: "rt_sigreturn",
    16: "ioctl",
    17: "pread64",
    18: "pwrite64",
    19: "readv",
    20: "writev",
    21: "access",
    22: "pipe",
    23: "select",
    24: "sched_yield",
    25: "mremap",
    26: "msync",
    27: "mincore",
    28: "madvise",
    32: "dup",
    33: "dup2",
    35: "nanosleep",
    39: "getpid",
    41: "socket",
    42: "connect",
    43: "accept",
    44: "sendto",
    45: "recvfrom",
    46: "sendmsg",
    47: "recvmsg",
    48: "shutdown",
    49: "bind",
    50: "listen",
    51: "getsockname",
    52: "getpeername",
    53: "socketpair",
    54: "setsockopt",
    55: "getsockopt",
    56: "clone",
    57: "fork",
    58: "vfork",
    59: "execve",
    60: "exit",
    61: "wait4",
    62: "kill",
    63: "uname",
    72: "fcntl",
    78: "getdents",
    79: "getcwd",
    80: "chdir",
    82: "rename",
    83: "mkdir",
    84: "rmdir",
    87: "unlink",
    89: "readlink",
    90: "chmod",
    96: "gettimeofday",
    97: "getrlimit",
    99: "sysinfo",
    101: "ptrace",
    102: "getuid",
    104: "getgid",
    107: "geteuid",
    108: "getegid",
    110: "getppid",
    131: "sigaltstack",
    137: "statfs",
    157: "prctl",
    158: "arch_prctl",
    186: "gettid",
    202: "futex",
    204: "sched_getaffinity",
    217: "getdents64",
    218: "set_tid_address",
    228: "clock_gettime",
    229: "clock_getres",
    230: "clock_nanosleep",
    231: "exit_group",
    232: "epoll_wait",
    233: "epoll_ctl",
    234: "tgkill",
    257: "openat",
    262: "newfstatat",
    263: "unlinkat",
    267: "readlinkat",
    269: "faccessat",
    270: "pselect6",
    271: "ppoll",
    273: "set_robust_list",
    281: "epoll_pwait",
    288: "accept4",
    291: "epoll_create1",
    292: "dup3",
    293: "pipe2",
    302: "prlimit64",
    317: "seccomp",
    318: "getrandom",
    319: "memfd_create",
    322: "execveat",
    332: "statx",
    334: "rseq",
    435: "clone3",
    436: "close_range",
    437: "openat2",
    439: "faccessat2",
}

AARCH64_SYSCALLS: Dict[int, str] = {
    17: "getcwd",
    23: "dup",
    24: "dup3",
    25: "fcntl",
    29: "ioctl",
    34: "mkdirat",
    35: "unlinkat",
    48: "faccessat",
    49: "chdir",
    56: "openat",
    57: "close",
    59: "pipe2",
    61: "getdents64",
    62: "lseek",
    63: "read",
    64: "write",
    65: "readv",
    66: "writev",
    67: "pread64",
    68: "pwrite64",
    72: "pselect6",
    73: "ppoll",
    78: "readlinkat",
    79: "newfstatat",
    80: "fstat",
    93: "exit",
    94: "exit_group",
    96: "set_tid_address",
    98: "futex",
    99: "set_robust_list",
    101: "nanosleep",
    113: "clock_gettime",
    114: "clock_getres",
    115: "clock_nanosleep",
    117: "ptrace",
    124: "sched_yield",
    129: "kill",
    131: "tgkill",
    134: "rt_sigaction",
    135: "rt_sigprocmask",
    139: "rt_sigreturn",
    160: "uname",
    167: "prctl",
    172: "getpid",
    173: "getppid",
    174: "getuid",
    175: "geteuid",
    176: "getgid",
    177: "getegid",
    178: "gettid",
    198: "socket",
    199: "socketpair",
    200: "bind",
    201: "listen",
    202: "accept",
    203: "connect",
    204: "getsockname",
    205: "getpeername",
    206: "sendto",
    207: "recvfrom",
    208: "setsockopt",
    209: "getsockopt",
    210: "shutdown",
    211: "sendmsg",
    212: "recvmsg",
    214: "brk",
    215: "munmap",
    216: "mremap",
    220: "clone",
    221: "execve",
    222: "mmap",
    226: "mprotect",
    233: "madvise",
    242: "accept4",
    260: "wait4",
    261: "prlimit64",
    277: "seccomp",
    278: "getrandom",
    279: "memfd_create",
    281: "execveat",
    291: "statx",
    293: "rseq",
    435: "clone3",
    436: "close_range",
    437: "openat2",
    439: "faccessat2",
}


class SyscallResolver:
    """Resolves Linux syscall numbers to names for a given CPU architecture."""

    def __init__(self, arch: str) -> None:
        self.arch = arch
        self._table: Dict[int, str] = dict(
            X86_64_SYSCALLS if arch == "x86_64" else AARCH64_SYSCALLS
        )
        self._load_system_unistd_headers()
        self._ausyscall_bin = shutil.which("ausyscall")

    def _load_system_unistd_headers(self) -> None:
        """Augment the built-in syscall table from local Linux unistd headers if present."""
        if self.arch == "x86_64":
            candidates = [
                "/usr/include/x86_64-linux-gnu/asm/unistd_64.h",
                "/usr/include/asm/unistd_64.h",
            ]
        else:
            candidates = [
                "/usr/include/aarch64-linux-gnu/asm/unistd.h",
                "/usr/include/asm-generic/unistd.h",
            ]

        for header in candidates:
            if not os.path.isfile(header):
                continue
            try:
                with open(header, "r", encoding="utf-8", errors="replace") as handle:
                    for line in handle:
                        match = UNISTD_DEFINE_RE.match(line.strip())
                        if match:
                            name, num_str = match.group(1), match.group(2)
                            self._table.setdefault(int(num_str), name)
            except OSError:
                continue

    def resolve(self, syscall_id: int) -> str:
        """Return the syscall name for syscall_id, falling back to ausyscall or syscall_<id>."""
        if syscall_id in self._table:
            return self._table[syscall_id]

        if self._ausyscall_bin:
            try:
                proc = subprocess.run(
                    [self._ausyscall_bin, self.arch, str(syscall_id)],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=5,
                )
                if proc.returncode == 0:
                    name = proc.stdout.strip().splitlines()[0].strip()
                    if name and " " not in name:
                        self._table[syscall_id] = name
                        return name
            except (OSError, subprocess.SubprocessError, IndexError):
                pass

        return f"syscall_{syscall_id}"


def is_elf_shared_or_pie(elf_path: str) -> bool:
    """Return True if elf_path is ET_DYN (PIE executable or shared object), False for ET_EXEC."""
    try:
        with open(elf_path, "rb") as handle:
            header = handle.read(18)
        if len(header) < 18 or header[:4] != b"\x7fELF":
            return True
        ei_data = header[5]
        endian = "<" if ei_data == 1 else ">"
        (e_type,) = struct.unpack(f"{endian}H", header[16:18])
        # ET_EXEC == 2 (fixed virtual address / -no-pie); ET_DYN == 3 (PIE / .so)
        return e_type == 3
    except OSError:
        return True


def is_readable_elf_file(pathname: str) -> bool:
    """Verify pathname is an existing, readable regular ELF file on disk."""
    if not pathname or not pathname.startswith("/"):
        return False
    abs_path = os.path.abspath(pathname)
    if not os.path.isfile(abs_path) or not os.access(abs_path, os.R_OK):
        return False
    try:
        with open(abs_path, "rb") as handle:
            return handle.read(4) == b"\x7fELF"
    except OSError:
        return False


def find_memory_segment(
    addr: int,
    parsed_maps: List[Tuple[int, int, int, str]],
) -> Optional[Tuple[int, int, int, str]]:
    """Find the memory_maps segment containing addr (start <= addr < end)."""
    for seg in parsed_maps:
        start, end, _, _ = seg
        if start <= addr < end:
            return seg
    return None


def batch_addr2line(
    elf_path: str,
    hex_addrs: List[str],
    addr2line_bin: Optional[str],
) -> Dict[str, Tuple[str, str]]:
    """Resolve a list of hex addresses in elf_path using batched addr2line calls.

    Returns mapping: input_hex_addr -> (function_name, file_line).
    """
    results: Dict[str, Tuple[str, str]] = {}
    if not addr2line_bin or not hex_addrs:
        return results

    abs_elf = os.path.abspath(elf_path)
    if not is_readable_elf_file(abs_elf):
        return results

    for idx in range(0, len(hex_addrs), ADDR2LINE_BATCH_SIZE):
        batch = hex_addrs[idx : idx + ADDR2LINE_BATCH_SIZE]
        try:
            proc = subprocess.run(
                [addr2line_bin, "-a", "-e", abs_elf, "-f", "-C", "-i", *batch],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError):
            continue

        if proc.returncode != 0 or not proc.stdout:
            continue

        lines = [line.strip() for line in proc.stdout.splitlines()]
        groups: List[List[str]] = []
        current: List[str] = []
        for line in lines:
            if HEX_LINE_RE.match(line):
                if current:
                    groups.append(current)
                current = [line]
            elif current:
                current.append(line)
        if current:
            groups.append(current)

        for req_addr, group in zip(batch, groups):
            # group[0] is the echoed address; subsequent lines are (func, file:line) pairs.
            payload = group[1:]
            chosen_func, chosen_loc = "??", "??:0"
            for pair_idx in range(0, len(payload) - 1, 2):
                func_name = payload[pair_idx] or "??"
                file_line = payload[pair_idx + 1] or "??:0"
                if chosen_func == "??" and func_name != "??":
                    chosen_func = func_name
                    chosen_loc = file_line
                    break
            if chosen_func == "??" and len(payload) >= 2:
                chosen_func = payload[0] or "??"
                chosen_loc = payload[1] or "??:0"
            results[req_addr] = (chosen_func, chosen_loc)

    return results


class DynSymResolver:
    """Resolves addresses in stripped shared libraries using `nm -D` dynamic symbols."""

    def __init__(self) -> None:
        self._nm_bin = shutil.which("nm")
        self._cache: Dict[str, Tuple[List[int], List[Tuple[int, int, str]]]] = {}

    def _load_symbols(self, elf_path: str) -> Tuple[List[int], List[Tuple[int, int, str]]]:
        abs_elf = os.path.abspath(elf_path)
        if abs_elf in self._cache:
            return self._cache[abs_elf]

        addrs: List[int] = []
        entries: List[Tuple[int, int, str]] = []
        if not self._nm_bin or not is_readable_elf_file(abs_elf):
            self._cache[abs_elf] = (addrs, entries)
            return addrs, entries

        try:
            proc = subprocess.run(
                [self._nm_bin, "-D", "--defined-only", "-n", "-S", abs_elf],
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
        except (OSError, subprocess.SubprocessError):
            self._cache[abs_elf] = (addrs, entries)
            return addrs, entries

        if proc.returncode == 0 and proc.stdout:
            for raw_line in proc.stdout.splitlines():
                parts = raw_line.split()
                if len(parts) == 4:
                    addr_hex, size_hex, sym_type, sym_name = parts
                    sym_size = int(size_hex, 16)
                elif len(parts) == 3:
                    addr_hex, sym_type, sym_name = parts
                    sym_size = 0
                else:
                    continue
                if sym_type.upper() not in ("T", "W", "I"):
                    continue
                try:
                    sym_addr = int(addr_hex, 16)
                except ValueError:
                    continue
                # Strip ELF symbol version suffix like "@@GLIBC_2.2.5" for cleaner reporting
                clean_name = sym_name.split("@", 1)[0]
                entries.append((sym_addr, sym_size, clean_name))

            entries.sort(
                key=lambda item: (
                    item[0],
                    1 if item[1] > 0 else 0,
                    0 if item[2].startswith("_") else 1,
                    -len(item[2]),
                    item[2],
                )
            )
            addrs = [item[0] for item in entries]

        self._cache[abs_elf] = (addrs, entries)
        return addrs, entries

    def resolve(self, elf_path: str, offset: int) -> Optional[str]:
        """Return 'func+0x...' if offset falls within a dynamic symbol in elf_path."""
        addrs, entries = self._load_symbols(elf_path)
        if not addrs:
            return None

        pos = bisect.bisect_right(addrs, offset) - 1
        if pos < 0:
            return None

        sym_addr, sym_size, sym_name = entries[pos]
        delta = offset - sym_addr
        # Accept match if inside known symbol size, or within a reasonable 4KB window when size is 0.
        if (sym_size > 0 and delta < sym_size) or (sym_size == 0 and 0 <= delta < 0x1000):
            return f"{sym_name}+0x{delta:x}" if delta else sym_name
        return None


def symbolize_trace(
    input_path: str = DEFAULT_INPUT_PATH,
    output_path: str = DEFAULT_OUTPUT_PATH,
) -> Dict[str, Any]:
    """Symbolize raw_trace.json and write enriched JSON to output_path."""
    abs_input = os.path.abspath(input_path)
    if not os.path.isfile(abs_input):
        raise FileNotFoundError(f"Input raw trace not found: {abs_input}")

    abs_output = os.path.abspath(output_path)
    if os.path.isdir(abs_output):
        raise IsADirectoryError(f"Output path is a directory, expected a file path: {abs_output}")

    with open(abs_input, "r", encoding="utf-8") as handle:
        raw_data = json.load(handle)

    arch = raw_data.get("arch", "x86_64")
    syscall_resolver = SyscallResolver(arch)
    addr2line_bin = shutil.which("addr2line")
    if not addr2line_bin:
        print("[!] Warning: 'addr2line' not found in PATH; DWARF source lines will be unavailable.")
    dynsym_resolver = DynSymResolver()

    parsed_maps: List[Tuple[int, int, int, str]] = []
    elf_is_dyn: Dict[str, bool] = {}
    elf_readable: Dict[str, bool] = {}

    for seg in raw_data.get("memory_maps", []):
        start = int(seg["start"], 16)
        end = int(seg["end"], 16)
        offset = int(seg["offset"], 16)
        pathname = seg["pathname"]
        parsed_maps.append((start, end, offset, pathname))
        if pathname not in elf_readable:
            readable = is_readable_elf_file(pathname)
            elf_readable[pathname] = readable
            elf_is_dyn[pathname] = is_elf_shared_or_pie(pathname) if readable else True

    # First pass: collect unique (elf_path, lookup_hex) queries so addr2line runs in minimal batches.
    queries_by_elf: Dict[str, set] = {}
    frame_plans: List[List[Dict[str, Any]]] = []

    for event in raw_data.get("events", []):
        event_plan: List[Dict[str, Any]] = []
        for frame_idx, hex_addr in enumerate(event.get("user_stack", [])):
            raw_addr = int(hex_addr, 16)
            seg = find_memory_segment(raw_addr, parsed_maps)
            if seg is None:
                event_plan.append(
                    {
                        "address": hex_addr,
                        "offset": None,
                        "binary": "<unmapped>",
                        "lookup_hex": None,
                        "lookup_int": None,
                        "is_readable_elf": False,
                    }
                )
                continue

            start, _, seg_offset, pathname = seg
            # Caller return addresses (frame_idx > 0) point to the instruction after `call`;
            # step back 1 byte within the same segment to land on the actual call site line.
            effective_addr = raw_addr - 1 if (frame_idx > 0 and raw_addr > start) else raw_addr

            if elf_readable.get(pathname, False):
                if elf_is_dyn.get(pathname, True):
                    lookup_int = effective_addr - start + seg_offset
                else:
                    lookup_int = effective_addr
                lookup_hex = f"0x{lookup_int:x}"
                queries_by_elf.setdefault(pathname, set()).add(lookup_hex)
            else:
                lookup_int = effective_addr - start + seg_offset
                lookup_hex = f"0x{lookup_int:x}"

            event_plan.append(
                {
                    "address": hex_addr,
                    "offset": lookup_hex,
                    "binary": pathname,
                    "lookup_hex": lookup_hex,
                    "lookup_int": lookup_int,
                    "is_readable_elf": elf_readable.get(pathname, False),
                }
            )
        frame_plans.append(event_plan)

    # Second pass: run batched addr2line once per ELF binary.
    resolved_by_elf: Dict[str, Dict[str, Tuple[str, str]]] = {}
    for elf_path, addr_set in queries_by_elf.items():
        sorted_addrs = sorted(addr_set, key=lambda h: int(h, 16))
        resolved_by_elf[elf_path] = batch_addr2line(elf_path, sorted_addrs, addr2line_bin)

    # Third pass: assemble enriched events with DWARF + dynsym fallback.
    explained_events: List[Dict[str, Any]] = []
    for event, event_plan in zip(raw_data.get("events", []), frame_plans):
        syscall_id = int(event["syscall_id"])
        syscall_name = syscall_resolver.resolve(syscall_id)

        frames: List[Dict[str, Any]] = []
        for item in event_plan:
            binary = item["binary"]
            if binary == "<unmapped>":
                frames.append(
                    {
                        "address": item["address"],
                        "offset": None,
                        "binary": "<unmapped>",
                        "function": "??",
                        "file_line": "??:0",
                        "source": "unmapped",
                    }
                )
                continue

            if not item["is_readable_elf"]:
                frames.append(
                    {
                        "address": item["address"],
                        "offset": item["offset"],
                        "binary": binary,
                        "function": "??",
                        "file_line": "??:0",
                        "source": "special",
                    }
                )
                continue

            lookup_hex = item["lookup_hex"]
            func_name, file_line = resolved_by_elf.get(binary, {}).get(
                lookup_hex, ("??", "??:0")
            )
            source = "addr2line"

            if func_name == "??" and item["lookup_int"] is not None:
                dynsym = dynsym_resolver.resolve(binary, item["lookup_int"])
                if dynsym:
                    func_name = dynsym
                    file_line = f"{os.path.basename(binary)}:{lookup_hex}"
                    source = "dynsym"

            frames.append(
                {
                    "address": item["address"],
                    "offset": lookup_hex,
                    "binary": binary,
                    "function": func_name,
                    "file_line": file_line,
                    "source": source,
                }
            )

        explained_events.append(
            {
                "phase": event["phase"],
                "syscall_id": syscall_id,
                "syscall_name": syscall_name,
                "count": int(event["count"]),
                "user_stack": event.get("user_stack", []),
                "frames": frames,
            }
        )

    init_ids = {e["syscall_id"] for e in explained_events if e["phase"] == "init"}
    runtime_ids = {e["syscall_id"] for e in explained_events if e["phase"] == "runtime"}
    all_ids = init_ids | runtime_ids
    reduction_pct = (
        round((1.0 - len(runtime_ids) / len(all_ids)) * 100.0, 2) if all_ids else 0.0
    )

    explained_trace: Dict[str, Any] = {
        "schema_version": raw_data.get("schema_version", "1.0.0"),
        "recorded_at": raw_data.get("recorded_at"),
        "explained_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "arch": arch,
        "kernel_release": raw_data.get("kernel_release"),
        "binary_path": raw_data.get("binary_path"),
        "pid": raw_data.get("pid"),
        "transition_func": raw_data.get("transition_func"),
        "uprobe_attached": raw_data.get("uprobe_attached"),
        "duration_sec": raw_data.get("duration_sec"),
        "memory_maps": raw_data.get("memory_maps", []),
        "summary": {
            "total_unique_syscalls": len(all_ids),
            "init_unique_syscalls": len(init_ids),
            "runtime_unique_syscalls": len(runtime_ids),
            "init_only_syscalls": len(init_ids - runtime_ids),
            "runtime_reduction_percent": reduction_pct,
        },
        "events": explained_events,
    }

    out_dir = os.path.dirname(abs_output)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(abs_output, "w", encoding="utf-8") as handle:
        json.dump(explained_trace, handle, indent=2)
        handle.write("\n")

    resolved_frames = sum(
        1
        for event in explained_events
        for frame in event["frames"]
        if frame["function"] != "??"
    )
    total_frames = sum(len(event["frames"]) for event in explained_events)
    print(
        f"[+] Symbolized {len(explained_events)} trace events "
        f"({resolved_frames}/{total_frames} stack frames resolved)"
    )
    print(f"[+] Saved explained trace to: {abs_output}")
    return explained_trace


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="SandSmith Symbolizer: resolve syscall names and DWARF/dynsym stack frames.",
    )
    parser.add_argument(
        "--input",
        default=DEFAULT_INPUT_PATH,
        help=f"Path to raw trace JSON (default: {DEFAULT_INPUT_PATH}).",
    )
    parser.add_argument(
        "--output",
        default=DEFAULT_OUTPUT_PATH,
        help=f"Path to write enriched trace JSON (default: {DEFAULT_OUTPUT_PATH}).",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        symbolize_trace(input_path=args.input, output_path=args.output)
    except Exception as exc:
        print(f"[!] Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
