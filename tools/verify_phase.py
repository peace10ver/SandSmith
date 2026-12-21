#!/usr/bin/env python3
"""Verify supervisor phase invariants and optionally search for race schedules."""
import argparse
import json
import sys
from pathlib import Path

import z3

from formal.generator import filter_data
from formal.phase import audit_preconditions, counterexample, verify_identity, verify_protocol


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit", action="store_true", help="search stronger temporal properties; SAT exits 1")
    parser.add_argument("--bound", type=int, default=8, help="maximum event count for the race audit")
    parser.add_argument("--runtime-profile", type=Path, help="use actual generated BPF to check audit syscall preconditions")
    parser.add_argument("--container-profile", type=Path, help="also require the OCI layer to allow audit witnesses")
    parser.add_argument("--transition-syscall")
    parser.add_argument("--allow-from-clone", action="store_true")
    parser.add_argument("--bpf-tool", type=Path)
    args = parser.parse_args()
    if (args.runtime_profile or args.container_profile) and not args.audit:
        parser.error("profile arguments require --audit")
    if args.container_profile and not args.runtime_profile:
        parser.error("--container-profile requires --runtime-profile")
    if args.bound < 1:
        parser.error("--bound must be positive")
    identity = verify_identity()
    protocol = verify_protocol()
    failed = not (identity and protocol)
    if args.audit:
        preconditions = {}
        if args.runtime_profile:
            data = filter_data(args.runtime_profile, args.bpf_tool, args.transition_syscall, args.allow_from_clone)
            outer = json.loads(args.container_profile.read_text()) if args.container_profile else None
            preconditions = audit_preconditions(data, json.loads(args.runtime_profile.read_text()), outer)
        for name in ("direct-before-confinement", "stale-phase-reply"):
            if name in preconditions:
                status, detail = preconditions[name]
                print(f"{name} syscall precondition: {status}: {detail}")
                if status != z3.sat:
                    failed |= status == z3.unknown
                    continue
            result, trace = counterexample(name, args.bound)
            print(f"{name}: {result} (bound={args.bound})")
            for line in trace:
                print(f"  {line}")
            failed |= result != z3.unsat
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
