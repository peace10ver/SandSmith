#!/usr/bin/env python3
"""SandSmith Verifier — Seccomp Policy Exporter.

Reads output/explained_trace.json and exports:
  1. Docker Seccomp Profile JSON (output/seccomp_profile.json)
  2. libseccomp C policy snippet (output/seccomp_policy.c)

By default, exports only the tight `runtime`-phase whitelist.
"""

import argparse
import json
import os
import re
import sys
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_INPUT_PATH = "output/explained_trace.json"
DEFAULT_DOCKER_OUTPUT = "output/seccomp_profile.json"
DEFAULT_LIBSECCOMP_OUTPUT = "output/seccomp_policy.c"

SYSCALL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")

ARCH_TO_DOCKER_SECCOMP: Dict[str, List[str]] = {
    "x86_64": ["SCMP_ARCH_X86_64"],
    "aarch64": ["SCMP_ARCH_AARCH64"],
}


def _extract_allowed_syscalls(
    explained_data: Dict[str, Any],
    phase: str = "runtime",
) -> List[Tuple[int, str]]:
    """Extract sorted, validated (syscall_id, syscall_name) pairs for the target phase."""
    seen: Dict[int, str] = {}
    for event in explained_data.get("events", []):
        ev_phase = event.get("phase")
        if phase != "all" and ev_phase != phase:
            continue
        sid = int(event["syscall_id"])
        sname = str(event.get("syscall_name", "")).strip()
        if not SYSCALL_NAME_RE.match(sname):
            raise ValueError(
                f"Unsafe or unresolved syscall name '{sname}' (id={sid}); "
                "refusing to emit into seccomp policy."
            )
        seen[sid] = sname

    if not seen:
        raise ValueError(
            f"No syscalls found for phase='{phase}' in explained trace. "
            "Check that uprobe phase separation succeeded or pass --phase all."
        )

    return sorted(seen.items(), key=lambda item: item[1])


def build_docker_seccomp_profile(
    arch: str,
    allowed_syscalls: List[Tuple[int, str]],
    source_binary: str,
    phase: str,
) -> Dict[str, Any]:
    """Build an OCI/Docker Seccomp Profile JSON dictionary."""
    if arch not in ARCH_TO_DOCKER_SECCOMP:
        raise ValueError(f"Unsupported architecture for Docker seccomp profile: {arch}")

    names = [name for _, name in allowed_syscalls]
    return {
        "defaultAction": "SCMP_ACT_ERRNO",
        "defaultErrnoRet": 1,
        "architectures": ARCH_TO_DOCKER_SECCOMP[arch],
        "syscalls": [
            {
                "names": names,
                "action": "SCMP_ACT_ALLOW",
                "comment": (
                    f"SandSmith {phase}-phase whitelist for {os.path.basename(source_binary)} "
                    f"({len(names)} syscalls)"
                ),
            }
        ],
    }


def _sanitize_c_comment(text: str) -> str:
    """Prevent comment breakout or multi-line injection in generated C headers."""
    return text.replace("*/", "* /").replace("\r", " ").replace("\n", " ")


def render_libseccomp_c(
    arch: str,
    allowed_syscalls: List[Tuple[int, str]],
    source_binary: str,
    source_trace: str,
    phase: str,
) -> str:
    """Render a clean, linkable libseccomp C policy enforcing SCMP_ACT_KILL_PROCESS."""
    rule_lines = [
        f"    if ((rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS({name}), 0)) < 0) {{ goto fail; }} /* #{sid} */"
        for sid, name in allowed_syscalls
    ]
    rules_block = "\n".join(rule_lines)
    safe_binary = _sanitize_c_comment(source_binary)
    safe_trace = _sanitize_c_comment(source_trace)
    safe_arch = _sanitize_c_comment(arch)
    safe_phase = _sanitize_c_comment(phase)

    return f"""/*
 * SandSmith Auto-Generated libseccomp Policy ({safe_phase} phase)
 * Target binary : {safe_binary}
 * Source trace  : {safe_trace}
 * Architecture  : {safe_arch}
 * Allowed count : {len(allowed_syscalls)} syscalls
 *
 * Link with a program/probe:
 *   gcc -Wall -O2 -DSANDSMITH_ENFORCE_POLICY your_prog.c output/seccomp_policy.c -lseccomp -o your_prog
 *
 * Or compile standalone smoke test:
 *   gcc -Wall -O2 -DSANDSMITH_POLICY_DEMO output/seccomp_policy.c -lseccomp -o output/seccomp_policy_demo
 */

#include <errno.h>
#include <seccomp.h>
#include <stdio.h>

#ifndef SCMP_ACT_KILL_PROCESS
#define SCMP_ACT_KILL_PROCESS SCMP_ACT_KILL
#endif

int sandsmith_apply_seccomp(void) {{
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL_PROCESS);
    if (ctx == NULL) {{
        return -ENOMEM;
    }}

    int rc = 0;
{rules_block}

    rc = seccomp_load(ctx);
    seccomp_release(ctx);
    return rc;

fail:
    seccomp_release(ctx);
    return rc;
}}

#ifdef SANDSMITH_POLICY_DEMO
int main(void) {{
    int rc = sandsmith_apply_seccomp();
    if (rc < 0) {{
        fprintf(stderr, "sandsmith_apply_seccomp failed: %d\\n", rc);
        return 1;
    }}
    return 0;
}}
#endif
"""


def export_policies(
    input_path: str = DEFAULT_INPUT_PATH,
    docker_output: str = DEFAULT_DOCKER_OUTPUT,
    libseccomp_output: str = DEFAULT_LIBSECCOMP_OUTPUT,
    phase: str = "runtime",
) -> Dict[str, Any]:
    """Read explained_trace.json and export Docker JSON + libseccomp C policies."""
    abs_input = os.path.abspath(input_path)
    if not os.path.isfile(abs_input):
        raise FileNotFoundError(f"Explained trace JSON not found: {abs_input}")

    abs_docker = os.path.abspath(docker_output)
    abs_c = os.path.abspath(libseccomp_output)
    for out_path in (abs_docker, abs_c):
        if os.path.isdir(out_path):
            raise IsADirectoryError(f"Output path is a directory, expected a file: {out_path}")

    with open(abs_input, "r", encoding="utf-8") as handle:
        explained_data = json.load(handle)

    arch = str(explained_data.get("arch", "x86_64"))
    source_binary = str(explained_data.get("binary_path", "unknown"))
    allowed_syscalls = _extract_allowed_syscalls(explained_data, phase=phase)

    docker_profile = build_docker_seccomp_profile(
        arch=arch,
        allowed_syscalls=allowed_syscalls,
        source_binary=source_binary,
        phase=phase,
    )
    c_source = render_libseccomp_c(
        arch=arch,
        allowed_syscalls=allowed_syscalls,
        source_binary=source_binary,
        source_trace=abs_input,
        phase=phase,
    )

    for out_path in (abs_docker, abs_c):
        parent = os.path.dirname(out_path)
        if parent:
            os.makedirs(parent, exist_ok=True)

    with open(abs_docker, "w", encoding="utf-8") as handle:
        json.dump(docker_profile, handle, indent=2)
        handle.write("\n")

    with open(abs_c, "w", encoding="utf-8") as handle:
        handle.write(c_source)

    names = [name for _, name in allowed_syscalls]
    print(f"[+] Exported {phase}-phase whitelist ({len(names)} syscalls): {', '.join(names)}")
    print(f"[+] Docker Seccomp Profile : {abs_docker}")
    print(f"[+] libseccomp C Policy    : {abs_c}")

    return {
        "phase": phase,
        "arch": arch,
        "allowed_syscalls": names,
        "docker_profile_path": abs_docker,
        "libseccomp_c_path": abs_c,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="SandSmith Policy Exporter: generate Docker JSON and libseccomp C rules.",
    )
    parser.add_argument(
        "--input",
        default=DEFAULT_INPUT_PATH,
        help=f"Path to explained trace JSON (default: {DEFAULT_INPUT_PATH}).",
    )
    parser.add_argument(
        "--docker-output",
        default=DEFAULT_DOCKER_OUTPUT,
        help=f"Path to write Docker seccomp profile JSON (default: {DEFAULT_DOCKER_OUTPUT}).",
    )
    parser.add_argument(
        "--c-output",
        default=DEFAULT_LIBSECCOMP_OUTPUT,
        help=f"Path to write libseccomp C policy file (default: {DEFAULT_LIBSECCOMP_OUTPUT}).",
    )
    parser.add_argument(
        "--phase",
        choices=["runtime", "init", "all"],
        default="runtime",
        help="Which traced phase to export into the allowlist (default: runtime).",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        export_policies(
            input_path=args.input,
            docker_output=args.docker_output,
            libseccomp_output=args.c_output,
            phase=args.phase,
        )
    except Exception as exc:
        print(f"[!] Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
