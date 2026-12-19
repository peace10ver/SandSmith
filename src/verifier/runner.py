#!/usr/bin/env python3
"""SandSmith Verifier — Automated Attack Probe & Runtime Verification Runner.

Compiles baseline (unsandboxed) and seccomp-enforced binaries against the
generated output/seccomp_policy.c (using libseccomp), executes built-in
attack probes (probe_execve, probe_ptrace) and a benign runtime workload,
and prints a pass/fail verification summary table.
"""

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_POLICY_PATH = "output/seccomp_policy.c"
DEFAULT_PROFILE_PATH = "output/seccomp_profile.json"
DEFAULT_PROBES_DIR = "probes"
DEFAULT_BUILD_DIR = "output/verify_bin"

BENIGN_RUNTIME_C = r"""
#include <stdio.h>
#include <time.h>

#ifdef SANDSMITH_ENFORCE_POLICY
extern int sandsmith_apply_seccomp(void);
#endif

int main(void) {
    /* Mimic init-phase stdout & heap warmup before entering runtime. */
    printf("Benign init complete.\n");
    fflush(stdout);

#ifdef SANDSMITH_ENFORCE_POLICY
    int rc = sandsmith_apply_seccomp();
    if (rc < 0) {
        fprintf(stderr, "sandsmith_apply_seccomp failed: %d\n", rc);
        return 2;
    }
#endif

    FILE *fp = fopen("/tmp/sandsmith_verify.log", "a");
    if (fp == NULL) {
        return 3;
    }
    fprintf(fp, "SandSmith runtime heartbeat OK\n");
    fclose(fp);

    struct timespec ts = { .tv_sec = 0, .tv_nsec = 50000000 };
    nanosleep(&ts, NULL);

    printf("RUNTIME_OK\n");
    fflush(stdout);
    return 0;
}
"""


def _compile_binary(
    gcc_bin: str,
    sources: List[str],
    output_bin: str,
    extra_flags: Optional[List[str]] = None,
    libs: Optional[List[str]] = None,
) -> None:
    """Compile C sources using gcc with explicit argument lists (no shell=True)."""
    cmd = [gcc_bin, "-Wall", "-O2"]
    if extra_flags:
        cmd.extend(extra_flags)
    cmd.extend(sources)
    cmd.extend(["-o", output_bin])
    if libs:
        cmd.extend(libs)

    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        hint = ""
        if "seccomp.h" in err or "-lseccomp" in err:
            hint = (
                "\nHint: install libseccomp development headers in WSL2:\n"
                "  sudo apt-get update && sudo apt-get install -y libseccomp-dev"
            )
        raise RuntimeError(f"Compilation failed for {output_bin}:\n{err}{hint}")


def _run_binary(binary_path: str, timeout: float = 5.0) -> Tuple[int, str, str]:
    """Execute a compiled verification binary safely without a shell."""
    proc = subprocess.run(
        [binary_path],
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def _format_outcome(returncode: int, stdout: str, stderr: str) -> str:
    """Format process exit status cleanly for the verification table."""
    if returncode < 0:
        sig_num = -returncode
        try:
            sig_name = signal.Signals(sig_num).name
        except ValueError:
            sig_name = f"SIG{sig_num}"
        return f"BLOCKED ({sig_name})"
    if returncode == 126:
        detail = stderr.splitlines()[0] if stderr else "EPERM/ENOSYS"
        return f"BLOCKED ({detail})"
    if returncode == 0:
        preview = stdout.splitlines()[-1] if stdout else "exit 0"
        return f"ALLOWED ({preview})"
    return f"EXIT {returncode}"


def _is_blocked(returncode: int, stdout: str, forbidden_marker: str) -> bool:
    """Return True if the probe was intercepted by seccomp and did not succeed."""
    if forbidden_marker in stdout:
        return False
    if returncode == -int(signal.SIGSYS):
        return True
    if returncode == 126:
        return True
    return False


def _validate_docker_profile(profile_path: str) -> Tuple[bool, str]:
    """Verify Docker seccomp JSON profile structure and confirm dangerous syscalls are absent."""
    abs_profile = os.path.abspath(profile_path)
    if not os.path.isfile(abs_profile):
        return False, f"Missing file: {abs_profile}"

    with open(abs_profile, "r", encoding="utf-8") as handle:
        profile = json.load(handle)

    default_action = profile.get("defaultAction")
    archs = profile.get("architectures", [])
    rules = profile.get("syscalls", [])
    allowed_names = set()
    for rule in rules:
        if rule.get("action") == "SCMP_ACT_ALLOW":
            allowed_names.update(rule.get("names", []))

    dangerous_present = sorted(
        allowed_names & {"execve", "execveat", "ptrace", "socket", "connect", "mount"}
    )
    if default_action != "SCMP_ACT_ERRNO":
        return False, f"Unexpected defaultAction={default_action}"
    if not archs:
        return False, "Missing architectures list"
    if not allowed_names:
        return False, "Empty syscall allowlist"
    if dangerous_present:
        return False, f"Dangerous syscalls still allowed: {', '.join(dangerous_present)}"

    return True, f"Valid ({len(allowed_names)} syscalls, {archs[0]}, default=ERRNO)"


def _print_results_table(rows: List[Dict[str, str]]) -> None:
    """Print a crisp aligned verification table suitable for CLI output and demos."""
    headers = ["Check", "Category", "Baseline (No Policy)", "With SandSmith Policy", "Result"]
    keys = ["name", "category", "baseline", "sandboxed", "result"]
    widths = [len(h) for h in headers]

    for row in rows:
        for i, key in enumerate(keys):
            widths[i] = max(widths[i], len(row[key]))

    sep = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    header_line = "| " + " | ".join(h.ljust(widths[i]) for i, h in enumerate(headers)) + " |"

    print()
    print("=== SandSmith Seccomp Verification Results ===")
    print(sep)
    print(header_line)
    print(sep)
    for row in rows:
        line = "| " + " | ".join(row[k].ljust(widths[i]) for i, k in enumerate(keys)) + " |"
        print(line)
    print(sep)
    print()


def run_verification(
    policy_path: str = DEFAULT_POLICY_PATH,
    profile_path: str = DEFAULT_PROFILE_PATH,
    probes_dir: str = DEFAULT_PROBES_DIR,
    build_dir: str = DEFAULT_BUILD_DIR,
    skip_normal_check: bool = False,
) -> bool:
    """Compile and execute all seccomp verification probes; return True if all pass."""
    gcc_bin = shutil.which("gcc")
    if not gcc_bin:
        raise RuntimeError("'gcc' is required to compile verification probes.")

    abs_policy = os.path.abspath(policy_path)
    if not os.path.isfile(abs_policy):
        raise FileNotFoundError(
            f"Generated libseccomp policy not found: {abs_policy}\n"
            "Run src/verifier/exporter.py first."
        )

    abs_probes_dir = os.path.abspath(probes_dir)
    abs_build_dir = os.path.abspath(build_dir)
    os.makedirs(abs_build_dir, exist_ok=True)

    rows: List[Dict[str, str]] = []
    all_passed = True

    # 1. Validate Docker Seccomp JSON Profile
    profile_ok, profile_msg = _validate_docker_profile(profile_path)
    if not profile_ok:
        all_passed = False
    rows.append(
        {
            "name": "docker_seccomp_json",
            "category": "Profile Audit",
            "baseline": "N/A",
            "sandboxed": profile_msg,
            "result": "PASS" if profile_ok else "FAIL",
        }
    )

    # 2. Attack probes: verify allowed/unblocked without policy, blocked with policy
    attack_specs = [
        ("probe_execve", "probe_execve.c", "ESCAPED"),
        ("probe_ptrace", "probe_ptrace.c", "PTRACE_ALLOWED"),
        ("probe_network", "probe_network.c", "NETWORK_ALLOWED"),
        ("probe_unix_socket", "probe_unix_socket.c", "UNIX_SOCKET_ALLOWED"),
        ("probe_mount", "probe_mount.c", "MOUNT_NOT_SECCOMP_BLOCKED"),
    ]

    for probe_name, src_filename, success_marker in attack_specs:
        src_path = os.path.join(abs_probes_dir, src_filename)
        if not os.path.isfile(src_path):
            raise FileNotFoundError(f"Attack probe source not found: {src_path}")

        base_bin = os.path.join(abs_build_dir, f"{probe_name}_baseline")
        sand_bin = os.path.join(abs_build_dir, f"{probe_name}_sandboxed")

        _compile_binary(gcc_bin, [src_path], base_bin)
        _compile_binary(
            gcc_bin,
            [src_path, abs_policy],
            sand_bin,
            extra_flags=["-DSANDSMITH_ENFORCE_POLICY"],
            libs=["-lseccomp"],
        )

        base_rc, base_out, base_err = _run_binary(base_bin)
        sand_rc, sand_out, sand_err = _run_binary(sand_bin)

        baseline_succeeded = base_rc == 0 and success_marker in base_out
        sandboxed_blocked = _is_blocked(sand_rc, sand_out, success_marker)
        passed = baseline_succeeded and sandboxed_blocked
        if not passed:
            all_passed = False

        rows.append(
            {
                "name": probe_name,
                "category": "Attack Probe",
                "baseline": _format_outcome(base_rc, base_out, base_err),
                "sandboxed": _format_outcome(sand_rc, sand_out, sand_err),
                "result": "PASS" if passed else "FAIL",
            }
        )

    # 3. Normal execution check: verify steady-state runtime workload has zero false positives
    if not skip_normal_check:
        benign_src = os.path.join(abs_build_dir, "benign_runtime.c")
        with open(benign_src, "w", encoding="utf-8") as handle:
            handle.write(BENIGN_RUNTIME_C)

        benign_base = os.path.join(abs_build_dir, "benign_runtime_baseline")
        benign_sand = os.path.join(abs_build_dir, "benign_runtime_sandboxed")

        _compile_binary(gcc_bin, [benign_src], benign_base)
        _compile_binary(
            gcc_bin,
            [benign_src, abs_policy],
            benign_sand,
            extra_flags=["-DSANDSMITH_ENFORCE_POLICY"],
            libs=["-lseccomp"],
        )

        try:
            b_rc, b_out, b_err = _run_binary(benign_base)
            s_rc, s_out, s_err = _run_binary(benign_sand)
        finally:
            try:
                os.remove("/tmp/sandsmith_verify.log")
            except OSError:
                pass

        passed = (b_rc == 0 and "RUNTIME_OK" in b_out) and (
            s_rc == 0 and "RUNTIME_OK" in s_out
        )
        if not passed:
            all_passed = False

        rows.append(
            {
                "name": "runtime_heartbeat",
                "category": "Normal Workload",
                "baseline": _format_outcome(b_rc, b_out, b_err),
                "sandboxed": _format_outcome(s_rc, s_out, s_err),
                "result": "PASS" if passed else "FAIL",
            }
        )

    _print_results_table(rows)
    if all_passed:
        print("[+] Overall Verdict: ALL VERIFICATION CHECKS PASSED")
    else:
        print("[!] Overall Verdict: ONE OR MORE VERIFICATION CHECKS FAILED", file=sys.stderr)
    return all_passed


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="SandSmith Verifier Runner: confirm seccomp blocks attack probes without breaking runtime.",
    )
    parser.add_argument(
        "--policy",
        default=DEFAULT_POLICY_PATH,
        help=f"Path to generated libseccomp C policy (default: {DEFAULT_POLICY_PATH}).",
    )
    parser.add_argument(
        "--profile",
        default=DEFAULT_PROFILE_PATH,
        help=f"Path to generated Docker seccomp profile JSON (default: {DEFAULT_PROFILE_PATH}).",
    )
    parser.add_argument(
        "--probes-dir",
        default=DEFAULT_PROBES_DIR,
        help=f"Directory containing probe_*.c files (default: {DEFAULT_PROBES_DIR}).",
    )
    parser.add_argument(
        "--build-dir",
        default=DEFAULT_BUILD_DIR,
        help=f"Directory for compiled verification binaries (default: {DEFAULT_BUILD_DIR}).",
    )
    parser.add_argument(
        "--skip-normal-check",
        action="store_true",
        help="Skip the benign watchdog-style runtime heartbeat check.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        passed = run_verification(
            policy_path=args.policy,
            profile_path=args.profile,
            probes_dir=args.probes_dir,
            build_dir=args.build_dir,
            skip_normal_check=args.skip_normal_check,
        )
    except Exception as exc:
        print(f"[!] Error: {exc}", file=sys.stderr)
        return 1
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
