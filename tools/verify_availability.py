#!/usr/bin/env python3
"""Check expected workload permissions against the actual amd64 seccomp stack."""
import argparse
import json
import sys
from pathlib import Path

from formal.availability import failed, markdown, verify
from formal.generator import filter_data
from formal.requirements import from_contract, from_static, from_trace
from formal.seccomp import ROOT


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-profile", required=True, type=Path)
    parser.add_argument("--container-profile", required=True, type=Path)
    parser.add_argument("--trace", action="append", type=Path, default=[], help="raw or explained SandSmith trace (repeatable)")
    parser.add_argument("--requirements", action="append", type=Path, default=[], help="JSON workload contract (repeatable)")
    parser.add_argument("--static-syscalls", action="append", type=Path, default=[], help="SysPart text list or exported JSON names array")
    parser.add_argument("--static-phase", choices=("init", "runtime"), default="runtime")
    parser.add_argument("--target", help="read transition/allow-from options from bench/targets.json")
    parser.add_argument("--targets", type=Path, default=ROOT / "bench/targets.json")
    parser.add_argument("--transition-syscall", help="override target transition syscall")
    parser.add_argument("--allow-from", action="append", default=[], metavar="FUNC=SYSCALL,...")
    parser.add_argument("--bpf-tool", type=Path)
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--output", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--strict", action="store_true", help="fail also on conditional trace or static candidates")
    mode.add_argument("--report-only", action="store_true", help="emit findings, fail only on invalid/unknown verification")
    args = parser.parse_args()
    if not (args.trace or args.requirements or args.static_syscalls):
        parser.error("provide at least one trace, requirements file, or static syscall list")
    targets = json.loads(args.targets.read_text()) if args.target else {}
    if args.target and args.target not in targets:
        parser.error(f"unknown target {args.target!r}")
    target = targets.get(args.target, {})
    transition = args.transition_syscall or target.get("transition_syscall")
    allow_from = {name: list(calls) for name, calls in (target.get("allow_from") or {}).items()}
    for option in args.allow_from:
        function, sep, calls = option.partition("=")
        if not sep or not function or not calls or any(not name for name in calls.split(",")):
            parser.error(f"invalid --allow-from {option!r}")
        allow_from.setdefault(function, []).extend(calls.split(","))
    data = filter_data(args.runtime_profile, args.bpf_tool, transition,
                       any("clone" in calls for calls in allow_from.values()))
    ids = data["syscalls"]
    unknown = {name for calls in allow_from.values() for name in calls} - ids.keys()
    if unknown:
        parser.error(f"unknown --allow-from syscalls: {sorted(unknown)}")
    requirements = []
    for path in args.trace:
        requirements.extend(from_trace(json.loads(path.read_text()), ids, str(path)))
    for path in args.requirements:
        requirements.extend(from_contract(json.loads(path.read_text()), ids, str(path)))
    for path in args.static_syscalls:
        requirements.extend(from_static(path.read_text(), ids, str(path), args.static_phase))
    report = verify(data, json.loads(args.container_profile.read_text()), json.loads(args.runtime_profile.read_text()),
                    requirements, allow_from, transition)
    text = markdown(report) if args.format == "markdown" else json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(text)
    else:
        print(text, end="")
    return int(failed(report, args.strict, args.report_only))


if __name__ == "__main__":
    sys.exit(main())
