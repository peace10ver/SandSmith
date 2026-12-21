#!/usr/bin/env python3
"""Check that the head runtime profile adds no scalar syscall permissions."""
import argparse
import json
import sys
from pathlib import Path

from formal.capability import compare_landlock
from formal.filter import verify as verify_filter
from formal.generator import filter_data
from formal.refinement import compare, markdown


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, type=Path)
    parser.add_argument("--head", required=True, type=Path)
    parser.add_argument("--bpf-tool", type=Path, help="prebuilt filter-bpf; defaults to go run")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--include-landlock", action="store_true", help="also compare declared TCP ports and lexical path rules")
    parser.add_argument("--report-only", action="store_true", help="report additions without failing (UNKNOWN still fails)")
    args = parser.parse_args()
    # Validate both inputs through the Go parser, obtain architecture syscall IDs.
    base = filter_data(args.base, args.bpf_tool)
    head = filter_data(args.head, args.bpf_tool)
    if base["syscalls"] != head["syscalls"]:
        raise ValueError("base and head syscall tables differ")
    base_profile, head_profile = json.loads(args.base.read_text()), json.loads(args.head.read_text())
    for label, data, profile in (("base", base, base_profile), ("head", head, head_profile)):
        log = []
        if not verify_filter(data, profile, emit=log.append):
            print(f"{label} policy translation validation failed\n" + "\n".join(log), file=sys.stderr)
            return 1
    results = compare(base_profile, head_profile, base["syscalls"])
    landlock = compare_landlock(base_profile, head_profile) if args.include_landlock else None
    report_data = {**results, "landlock": landlock} if landlock is not None else results
    report = markdown(results, landlock) if args.format == "markdown" else json.dumps(report_data, indent=2) + "\n"
    if args.output:
        args.output.write_text(report)
    else:
        print(report, end="")
    comparisons = [results, *(landlock or {}).values()]
    return int(any(r["status"] == "unknown" for changes in comparisons for r in changes.values()) or
               (not args.report_only and any(changes["added"]["status"] == "sat" for changes in comparisons)))


if __name__ == "__main__":
    sys.exit(main())
