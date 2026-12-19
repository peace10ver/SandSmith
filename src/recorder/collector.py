#!/usr/bin/env python3
"""SandSmith Recorder: eBPF/BCC syscall and user-space stack tracer.

Traces a target Linux ELF binary across two execution phases:
  - "init": startup and initialization (default initial phase)
  - "runtime": steady-state execution after calling the transition marker function

Outputs a JSON trace profile strictly validated against
schemas/trace_profile.schema.json.
"""

import argparse
import glob
import json
import os
import platform
import signal
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCHEMA_VERSION = "1.0.0"
PHASE_INIT = 0
PHASE_RUNTIME = 1
TASK_COMM_LEN = 16

DEFAULT_SCHEMA_PATH = (
    Path(__file__).resolve().parents[2] / "schemas" / "trace_profile.schema.json"
)
DEFAULT_OUTPUT_PATH = "output/raw_trace.json"
DEFAULT_TRANSITION_FUNC = "enter_runtime_phase"
DEFAULT_DURATION_SEC = 5.0

BPF_PROGRAM = r"""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

struct key_t {
    u32 phase;
    u32 syscall_id;
    int user_stack_id;
};

struct comm_t {
    char name[TASK_COMM_LEN];
};

/*
 * Target process comm (basename truncated to TASK_COMM_LEN - 1).
 * Filtering by comm instead of user-space PID works reliably inside nested
 * PID namespaces such as WSL2 where user PID != kernel root-namespace TGID.
 */
BPF_ARRAY(target_comm_map, struct comm_t, 1);

/* Maps kernel root-namespace TGID -> current phase (0 = init, 1 = runtime). */
BPF_HASH(pid_phase, u32, u32);

/* Captures user-space instruction pointer call stacks. */
BPF_STACK_TRACE(stack_traces, 4096);

/* Counts occurrences of each (phase, syscall_id, user_stack_id) tuple. */
BPF_HASH(counts, struct key_t, u64);

static __always_inline int is_target_comm(void) {
    u32 zero_key = 0;
    struct comm_t *target = target_comm_map.lookup(&zero_key);
    if (!target || target->name[0] == '\0') {
        return 0;
    }

    char comm[TASK_COMM_LEN] = {};
    bpf_get_current_comm(&comm, sizeof(comm));

#pragma unroll
    for (int i = 0; i < TASK_COMM_LEN; i++) {
        if (comm[i] != target->name[i]) {
            return 0;
        }
        if (comm[i] == '\0') {
            return 1;
        }
    }
    return 1;
}

/* Uprobe handler: transitions the matched kernel TGID from init -> runtime. */
int switch_to_runtime(struct pt_regs *ctx) {
    if (!is_target_comm()) {
        return 0;
    }

    u32 ktgid = bpf_get_current_pid_tgid() >> 32;
    u32 runtime_phase = 1;
    pid_phase.update(&ktgid, &runtime_phase);
    return 0;
}

/* Tracepoint handler: records syscalls and user stacks for matching target comm. */
TRACEPOINT_PROBE(raw_syscalls, sys_enter) {
    if (!is_target_comm()) {
        return 0;
    }

    if (args->id < 0) {
        return 0;
    }

    u32 ktgid = bpf_get_current_pid_tgid() >> 32;
    u32 *phase_ptr = pid_phase.lookup(&ktgid);
    u32 current_phase = phase_ptr ? *phase_ptr : 0;

    struct key_t key = {};
    key.phase = current_phase;
    key.syscall_id = (u32)args->id;
    key.user_stack_id = stack_traces.get_stackid(args, BPF_F_USER_STACK);

    u64 zero = 0;
    u64 *val = counts.lookup_or_try_init(&key, &zero);
    if (val) {
        (*val)++;
    }
    return 0;
}
"""


def configure_kernel_source() -> Optional[str]:
    """Configure BCC_KERNEL_SOURCE from HDR_DIR (or Ubuntu generic headers) for WSL2."""
    existing = os.environ.get("BCC_KERNEL_SOURCE")
    if existing:
        return existing

    hdr_dir = os.environ.get("HDR_DIR")
    if hdr_dir and os.path.isdir(hdr_dir):
        os.environ["BCC_KERNEL_SOURCE"] = hdr_dir
        return hdr_dir

    candidates = sorted(glob.glob("/usr/src/linux-headers-*-generic"))
    if candidates:
        os.environ["BCC_KERNEL_SOURCE"] = candidates[-1]
        return candidates[-1]

    return None


def detect_arch() -> str:
    """Normalize host CPU architecture to values allowed by the trace schema."""
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        return "x86_64"
    if machine in ("aarch64", "arm64"):
        return "aarch64"
    raise ValueError(f"Unsupported architecture for SandSmith trace schema: {machine}")


def validate_target_binary(target_path: str) -> str:
    """Normalize and validate that the target path is an existing executable file."""
    abs_binary = os.path.realpath(os.path.abspath(target_path))
    if not os.path.isfile(abs_binary):
        raise FileNotFoundError(f"Target binary not found or not a regular file: {abs_binary}")
    if not os.access(abs_binary, os.X_OK):
        raise PermissionError(f"Target binary is not executable: {abs_binary}")
    return abs_binary


def parse_proc_maps(pid: int) -> List[Dict[str, str]]:
    """Parse executable (r-xp) memory segments from /proc/<pid>/maps."""
    entries: List[Dict[str, str]] = []
    maps_path = f"/proc/{pid}/maps"
    try:
        with open(maps_path, "r", encoding="utf-8", errors="replace") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line:
                    continue
                parts = line.split(None, 5)
                if len(parts) < 5:
                    continue
                addr_range, perms, offset_hex = parts[0], parts[1], parts[2]
                if len(perms) != 4 or "x" not in perms:
                    continue
                if "-" not in addr_range:
                    continue

                start_hex, end_hex = addr_range.split("-", 1)
                pathname = parts[5].strip() if len(parts) == 6 and parts[5].strip() else "[anonymous]"

                entries.append(
                    {
                        "start": f"0x{int(start_hex, 16):x}",
                        "end": f"0x{int(end_hex, 16):x}",
                        "offset": f"0x{int(offset_hex, 16):x}",
                        "perms": perms,
                        "pathname": pathname,
                    }
                )
    except OSError:
        return []
    return entries


def merge_memory_maps(
    merged: Dict[Tuple[str, str, str, str], Dict[str, str]],
    entries: List[Dict[str, str]],
) -> None:
    """Merge newly observed executable mappings into a deduplicated table."""
    for entry in entries:
        key = (entry["start"], entry["end"], entry["offset"], entry["pathname"])
        merged[key] = entry


def snapshot_maps_if_loaded(
    pid: int,
    abs_binary: str,
    merged: Dict[Tuple[str, str, str, str], Dict[str, str]],
) -> bool:
    """Snapshot /proc/<pid>/maps only after execve has loaded the target binary."""
    try:
        current_exe = os.path.realpath(f"/proc/{pid}/exe")
    except OSError:
        return False

    if current_exe != abs_binary:
        return False

    entries = parse_proc_maps(pid)
    if not entries:
        return False

    merge_memory_maps(merged, entries)
    return True


def validate_trace_profile(data: Dict[str, Any], schema_path: Path) -> None:
    """Validate trace output strictly against schemas/trace_profile.schema.json."""
    resolved_schema = Path(os.path.abspath(str(schema_path)))
    if not resolved_schema.is_file():
        raise FileNotFoundError(f"Schema file not found: {resolved_schema}")

    try:
        import jsonschema
    except ImportError as exc:
        raise RuntimeError(
            "python3-jsonschema is required to validate trace output. "
            "Install it with: sudo apt-get install -y python3-jsonschema"
        ) from exc

    with open(resolved_schema, "r", encoding="utf-8") as handle:
        schema = json.load(handle)

    validator = jsonschema.Draft7Validator(
        schema,
        format_checker=jsonschema.FormatChecker(),
    )
    validator.validate(data)


def _spawn_target_paused(abs_binary: str) -> Tuple[int, int]:
    """Fork a child blocked on a pipe read until the parent releases it to execv.

    Returns (child_pid, release_write_fd) in the parent process.
    """
    ready_r, ready_w = os.pipe()
    sys.stdout.flush()
    sys.stderr.flush()
    try:
        pid = os.fork()
    except OSError:
        os.close(ready_r)
        os.close(ready_w)
        raise

    if pid == 0:
        # Child process: wait for parent go-signal before execv; never unwind into parent finally blocks.
        try:
            os.close(ready_w)
            signal_byte = os.read(ready_r, 1)
            os.close(ready_r)
            if signal_byte != b"G":
                os._exit(1)
            os.execv(abs_binary, [abs_binary])
        except BaseException as exc:
            msg = f"[!] Child execv failed for {abs_binary}: {exc}\n".encode(
                "utf-8", errors="replace"
            )
            try:
                os.write(2, msg)
            except OSError:
                pass
            os._exit(127)
        os._exit(127)

    os.close(ready_r)
    return pid, ready_w


def _poll_child_exited(pid: int) -> bool:
    """Non-blocking check whether child PID has terminated (reaping it if exited)."""
    try:
        waited_pid, _ = os.waitpid(pid, os.WNOHANG)
        return waited_pid == pid
    except ChildProcessError:
        return True


def _terminate_child(pid: int, timeout: float = 2.0) -> None:
    """Gracefully terminate a running child process with SIGTERM, escalating to SIGKILL."""
    if _poll_child_exited(pid):
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        _poll_child_exited(pid)
        return

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _poll_child_exited(pid):
            return
        time.sleep(0.05)

    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        os.waitpid(pid, 0)
    except ChildProcessError:
        pass


def run_recorder(
    target_path: str,
    output_path: str = DEFAULT_OUTPUT_PATH,
    duration: float = DEFAULT_DURATION_SEC,
    transition_func: Optional[str] = DEFAULT_TRANSITION_FUNC,
    schema_path: Path = DEFAULT_SCHEMA_PATH,
) -> Dict[str, Any]:
    """Trace target_path with eBPF/BCC, validate output against schema, and write JSON."""
    if duration <= 0:
        raise ValueError(f"--duration must be positive, got: {duration}")

    abs_binary = validate_target_binary(target_path)
    abs_output = os.path.abspath(output_path)
    if os.path.isdir(abs_output):
        raise IsADirectoryError(f"Output path is a directory, expected a file path: {abs_output}")

    arch = detect_arch()
    kernel_src = configure_kernel_source()
    if kernel_src:
        print(f"[*] Using BCC_KERNEL_SOURCE={kernel_src}")

    try:
        from bcc import BPF
    except ImportError as exc:
        raise RuntimeError(
            "BCC Python bindings (python3-bpfcc) are required to run collector.py."
        ) from exc

    print("[*] Compiling and loading eBPF probes...")
    bpf = BPF(text=BPF_PROGRAM)
    uprobe_attached = False
    clean_transition_func = transition_func.strip() if transition_func else None

    try:
        if clean_transition_func:
            try:
                bpf.attach_uprobe(
                    name=abs_binary,
                    sym=clean_transition_func,
                    fn_name="switch_to_runtime",
                )
                uprobe_attached = True
                print(f"[*] Attached phase-transition uprobe on: {clean_transition_func}()")
            except Exception as exc:
                print(
                    f"[!] Warning: could not attach uprobe to '{clean_transition_func}' "
                    f"({exc}); all events will be recorded under 'init' phase."
                )
        else:
            print("[*] No transition function configured; all events will be recorded under 'init' phase.")

        pid, release_fd = _spawn_target_paused(abs_binary)
        child_exited = False
        merged_maps: Dict[Tuple[str, str, str, str], Dict[str, str]] = {}

        target_comm_bytes = os.fsencode(os.path.basename(abs_binary))[: TASK_COMM_LEN - 1]
        target_comm_display = target_comm_bytes.decode("utf-8", errors="replace")
        target_comm_map = bpf.get_table("target_comm_map")

        try:
            comm_leaf = target_comm_map.Leaf()
            comm_leaf.name = target_comm_bytes
            target_comm_map[target_comm_map.Key(0)] = comm_leaf

            print(
                f"[*] Tracing PID={pid} (comm='{target_comm_display}', binary={abs_binary}) "
                f"for up to {duration:.2f}s..."
            )
            os.write(release_fd, b"G")
            os.close(release_fd)
            release_fd = -1

            deadline = time.monotonic() + duration
            last_resnapshot = 0.0
            initial_captured = False

            while time.monotonic() < deadline:
                if not initial_captured:
                    initial_captured = snapshot_maps_if_loaded(pid, abs_binary, merged_maps)
                    if initial_captured:
                        last_resnapshot = time.monotonic()
                elif time.monotonic() - last_resnapshot >= 0.25:
                    snapshot_maps_if_loaded(pid, abs_binary, merged_maps)
                    last_resnapshot = time.monotonic()

                if _poll_child_exited(pid):
                    child_exited = True
                    break

                sleep_interval = 0.005 if not initial_captured else 0.05
                remaining = deadline - time.monotonic()
                if remaining > 0:
                    time.sleep(min(sleep_interval, remaining))

            # Final /proc/<pid>/maps re-snapshot before termination in case libraries were dlopen'd late.
            if not child_exited:
                snapshot_maps_if_loaded(pid, abs_binary, merged_maps)
        finally:
            if release_fd != -1:
                try:
                    os.close(release_fd)
                except OSError:
                    pass
            if not child_exited:
                _terminate_child(pid)
            # Clear target comm filter before reading BPF maps.
            target_comm_map[target_comm_map.Key(0)] = target_comm_map.Leaf()

        if not merged_maps:
            print(
                "[!] Warning: target exited before /proc/<pid>/maps could be snapshotted; "
                "memory_maps is empty."
            )

        counts = bpf.get_table("counts")
        stack_traces = bpf.get_table("stack_traces")

        events: List[Dict[str, Any]] = []
        for key, value in counts.items():
            if value.value < 1:
                continue
            phase_name = "runtime" if key.phase == PHASE_RUNTIME else "init"
            user_stack: List[str] = []
            if key.user_stack_id >= 0:
                for addr in stack_traces.walk(key.user_stack_id):
                    user_stack.append(f"0x{addr:x}")

            events.append(
                {
                    "phase": phase_name,
                    "syscall_id": int(key.syscall_id),
                    "count": int(value.value),
                    "user_stack": user_stack,
                }
            )
    finally:
        bpf.cleanup()

    sorted_maps = sorted(
        merged_maps.values(),
        key=lambda m: (int(m["start"], 16), int(m["end"], 16), m["pathname"]),
    )
    sorted_events = sorted(
        events,
        key=lambda e: (e["phase"], e["syscall_id"], -e["count"], e["user_stack"]),
    )

    trace_profile: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "recorded_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "arch": arch,
        "kernel_release": platform.release(),
        "binary_path": abs_binary,
        "pid": int(pid),
        "transition_func": clean_transition_func,
        "uprobe_attached": uprobe_attached,
        "duration_sec": float(duration),
        "memory_maps": sorted_maps,
        "events": sorted_events,
    }

    validate_trace_profile(trace_profile, schema_path)

    out_dir = os.path.dirname(abs_output)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(abs_output, "w", encoding="utf-8") as handle:
        json.dump(trace_profile, handle, indent=2)
        handle.write("\n")

    init_syscalls = {e["syscall_id"] for e in sorted_events if e["phase"] == "init"}
    runtime_syscalls = {e["syscall_id"] for e in sorted_events if e["phase"] == "runtime"}
    print(f"[+] Schema validation passed ({schema_path})")
    print(
        f"[+] Trace complete: {len(sorted_events)} unique call paths "
        f"(init: {len(init_syscalls)} distinct syscalls, "
        f"runtime: {len(runtime_syscalls)} distinct syscalls, "
        f"memory_maps: {len(sorted_maps)} segments)"
    )
    print(f"[+] Saved to: {abs_output}")
    return trace_profile


def build_arg_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for the SandSmith recorder."""
    parser = argparse.ArgumentParser(
        description="SandSmith eBPF Recorder: trace target syscalls split into init and runtime phases.",
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Path to the target Linux ELF binary to trace.",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=DEFAULT_DURATION_SEC,
        help=f"Maximum tracing duration in seconds (default: {DEFAULT_DURATION_SEC}).",
    )
    parser.add_argument(
        "--output",
        default=DEFAULT_OUTPUT_PATH,
        help=f"Output JSON file path (default: {DEFAULT_OUTPUT_PATH}).",
    )
    parser.add_argument(
        "--transition-func",
        default=DEFAULT_TRANSITION_FUNC,
        help=(
            "Symbol name for the init->runtime uprobe marker "
            f"(default: {DEFAULT_TRANSITION_FUNC}; pass '' to disable)."
        ),
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=DEFAULT_SCHEMA_PATH,
        help=f"Path to trace_profile.schema.json (default: {DEFAULT_SCHEMA_PATH}).",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        run_recorder(
            target_path=args.target,
            output_path=args.output,
            duration=args.duration,
            transition_func=args.transition_func,
            schema_path=args.schema,
        )
    except Exception as exc:
        print(f"[!] Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
