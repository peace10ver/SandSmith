"""Kernel experiment driven by the model's direct-before-confinement schedule."""

import json
from pathlib import Path
import queue
import re
import subprocess
import threading
import time

from ..seccomp import ROOT

# Same profile for every run; Landlock's write/read rule list deliberately
# excludes the scratch directory containing the denied file.
BASE = (
    "read",
    "write",
    "close",
    "getpid",
    "gettid",
    "clone",
    "futex",
    "rseq",
    "set_robust_list",
    "set_tid_address",
    "rt_sigaction",
    "rt_sigprocmask",
    "rt_sigreturn",
    "exit",
    "exit_group",
    "mmap",
    "mprotect",
    "munmap",
    "madvise",
    "brk",
    "getrandom",
    "sched_yield",
    "getcwd",
    "fstat",
    "newfstatat",
    "clock_gettime",
    "clock_nanosleep",
    "restart_syscall",
    "sigaltstack",
    "tgkill",
    "futex_waitv",
    "prlimit64",
    "arch_prctl",
    "wait4",
)
MARKER = re.compile(r"^(CONTROL_BEFORE|CONTROL_AFTER|WINDOW_OPEN|GATE_FAILED) (-?\d+) (-?\d+) (\d+)$")


def prepare(directory, compiler="cc"):
    directory = Path(directory).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    allowed = directory / "allowed"
    denied = directory / "denied"
    allowed.mkdir(exist_ok=True)
    denied.mkdir(exist_ok=True)
    file = denied / "probe.txt"
    file.write_text("controlled probe data\n")
    profile = {
        "defaultAction": "SCMP_ACT_ERRNO",
        "defaultErrnoRet": 1,
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": [{"names": list(BASE), "action": "SCMP_ACT_ALLOW"}],
        "sandsmith_landlock_paths": {"write": [], "read": [str(allowed)]},
    }
    (directory / "runtime.json").write_text(json.dumps(profile, indent=2) + "\n")
    subprocess.run(
        [
            compiler,
            "-O2",
            "-Wall",
            "-Wextra",
            "-pthread",
            "-static",
            "-o",
            str(directory / "probe"),
            str(ROOT / "tools/formal/concurrency_probe.c"),
        ],
        check=True,
    )
    return file


def run_once(directory, sandsmith, file, workers, timeout=15, operation="path"):
    command = [
        str(sandsmith),
        "run",
        "--runtime-profile",
        str(directory / "runtime.json"),
        "--transition-syscall",
        "getpid",
        "--",
        str(directory / "probe"),
        str(workers),
        str(file),
        operation,
    ]
    process = subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1
    )
    lines = queue.Queue()

    def reader():
        try:
            for line in process.stdout:
                lines.put(line)
        finally:
            lines.put(None)

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    deadline = time.monotonic() + timeout
    logs = []
    gated = False
    timed_out = False
    markers = []
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise queue.Empty
            line = lines.get(timeout=remaining)
            if line is None:
                break
            logs.append(line)
            if "SANDSMITH_RUNTIME_APPLIED" in line and not gated:
                # The worker cannot attempt its open before this observed marker.
                process.stdin.write("G" * workers)
                process.stdin.flush()
                gated = True
            match = MARKER.match(line.strip())
            if match:
                markers.append(
                    {
                        "event": match.group(1),
                        "thread": int(match.group(2)),
                        "return": int(match.group(3)),
                        "errno": int(match.group(4)),
                    }
                )
    except (queue.Empty, BrokenPipeError):
        timed_out = True
        process.kill()
    finally:
        process.stdin.close()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        thread.join(timeout=1)
        process.stdout.close()
    before = [m for m in markers if m["event"] == "CONTROL_BEFORE"]
    after = [m for m in markers if m["event"] == "CONTROL_AFTER"]
    window = [m for m in markers if m["event"] == "WINDOW_OPEN"]
    baseline_ok = bool(before and before[-1]["return"] >= 0)
    control_denied = bool(after and after[-1]["return"] < 0 and after[-1]["errno"] in (1, 13))
    escaped = sum(m["return"] >= 0 for m in window)
    if baseline_ok and control_denied and gated and escaped:
        status = "reproduced"
    elif baseline_ok and control_denied and gated and len(window) == workers and not timed_out:
        status = "not-observed"
    else:
        status = "inconclusive"
    return {
        "status": status,
        "gated_after_transition": gated,
        "before_allowed": baseline_ok,
        "after_denied": control_denied,
        "window_successes": escaped,
        "window_attempts": len(window),
        "exit_code": process.returncode,
        "timed_out": timed_out,
        "markers": markers,
    }, "".join(logs)


def run(directory, sandsmith, workers=16, repeats=3, timeout=15, operation="path"):
    directory = Path(directory).resolve()
    sandsmith = Path(sandsmith).resolve()
    file = prepare(directory)
    runs = []
    for i in range(repeats):
        result, log = run_once(directory, sandsmith, file, workers, timeout, operation)
        log_path = directory / f"{operation}-run-{i+1}.log"
        log_path.write_text(log)
        result["log"] = log_path.name
        runs.append(result)
        print(
            f"Run {i+1}: {result['status']}, window calls {result['window_successes']}/{result['window_attempts']}",
            flush=True,
        )
    report = {"operation": operation, "workers": workers, "repeats": repeats, "runs": runs}
    (directory / f"results-{operation}.json").write_text(json.dumps(report, indent=2) + "\n")
    return report
