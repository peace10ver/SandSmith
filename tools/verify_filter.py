#!/usr/bin/env python3
"""Verify actual amd64 SandSmith cBPF against the runtime JSON specification."""
import argparse
import json
import sys
from pathlib import Path

from formal.filter import verify
from formal.generator import filter_data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runtime_profile", type=Path)
    parser.add_argument("--transition-syscall")
    parser.add_argument("--bpf-tool", type=Path, help="prebuilt filter-bpf; defaults to go run")
    parser.add_argument("--allow-from-clone", action="store_true")
    args = parser.parse_args()
    data = filter_data(args.runtime_profile, args.bpf_tool, args.transition_syscall, args.allow_from_clone)
    profile = json.loads(args.runtime_profile.read_text())
    return 0 if verify(data, profile, args.transition_syscall, args.allow_from_clone) else 1


if __name__ == "__main__":
    sys.exit(main())
