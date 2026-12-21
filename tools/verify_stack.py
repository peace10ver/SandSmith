#!/usr/bin/env python3
"""Verify the composed SandSmith seccomp stack using Z3."""
import argparse
import copy
import json
import sys
from pathlib import Path

import z3

from formal.generator import filter_data
from formal.seccomp import ALLOW, ENOSYS, EPERM, KILL, NOTIFY, ROOT, stack
from formal.stack import verify


def check_directory(directory, bpf_tool, targets, outer_override=None):
    target = targets.get(directory.parent.name, {})
    allow_from = target.get("allow_from") or {}
    transition = target.get("transition_syscall")
    runtime = directory / "runtime.json"
    data = filter_data(runtime, bpf_tool, transition, any("clone" in v for v in allow_from.values()))
    outer = outer_override or json.loads((directory / "container.json").read_text())
    return verify(data, outer, json.loads(runtime.read_text()), transition, allow_from)


def self_test(directory, bpf_tool, targets):
    """Negative tests: the stack combination's tie rule, then a mutated profile."""
    def combined(*values):
        return z3.simplify(stack([z3.BitVecVal(v, 32) for v in values])).as_long()
    assert combined(ENOSYS, EPERM) == ENOSYS and combined(EPERM, ENOSYS) == EPERM  # tie: newest wins
    assert combined(NOTIFY, KILL) == KILL and combined(ALLOW, NOTIFY) == NOTIFY and combined(NOTIFY, EPERM) == EPERM
    outer = json.loads((directory / "container.json").read_text())
    runtime_names = {n for r in json.loads((directory / "runtime.json").read_text())["syscalls"] for n in r["names"]}
    if check_directory(directory, bpf_tool, targets):
        print("SELF-TEST FAILED: original profile did not verify")
        return 1
    victim = next((n for n in ("fallocate", "renameat", "fsync", "read") if n in runtime_names), None)
    if victim is None:
        raise ValueError("self-test requires one of fallocate, renameat, fsync, read")
    mutated = copy.deepcopy(outer)
    for rule in mutated["syscalls"]:
        rule["names"] = [n for n in rule["names"] if n != victim]
    print(f"--- self-test: {victim} removed from {directory / 'container.json'}; expect FAIL")
    if not check_directory(directory, bpf_tool, targets, mutated):
        print("SELF-TEST FAILED: the mutated profile verified")
        return 1
    print("SELF-TEST PASSED: Z3 found the outer-layer denial")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directories", type=Path, nargs="+",
                        help="layer directories holding container.json and runtime.json")
    parser.add_argument("--bpf-tool", type=Path, help="prebuilt tools/filter-bpf binary; defaults to go run")
    parser.add_argument("--targets", type=Path, default=ROOT / "bench/targets.json",
                        help="transition syscall and --allow-from of each target (directory parent name)")
    parser.add_argument("--self-test", action="store_true",
                        help="drop a runtime syscall from the first directory's outer layer and expect a counterexample")
    args = parser.parse_args()
    targets = json.loads(args.targets.read_text())
    bpf_tool = args.bpf_tool.resolve() if args.bpf_tool else None
    if args.self_test:
        return self_test(args.directories[0], bpf_tool, targets)
    failed = []
    for directory in args.directories:
        print(f"=== {directory}")
        if check_directory(directory, bpf_tool, targets):
            failed.append(directory)
    print(f"{len(args.directories) - len(failed)}/{len(args.directories)} layer stacks verified")
    for directory in failed:
        print(f"FAILED {directory}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
