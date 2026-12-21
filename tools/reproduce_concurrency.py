#!/usr/bin/env python3
"""Run a bounded kernel experiment for direct calls during confinement."""

import argparse
from pathlib import Path
import sys

from formal.concurrency.kernel import run
from formal.seccomp import ROOT


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "output/formal-concurrency-kernel")
    parser.add_argument("--sandsmith", type=Path, default=ROOT / "output/sandsmith")
    parser.add_argument("--operation", choices=("path", "fork", "all"), default="all")
    parser.add_argument("--workers", type=int, default=16)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--timeout", type=int, default=15)
    args = parser.parse_args()
    if not 2 <= args.workers <= 128 or args.repeats < 1 or args.timeout < 1:
        parser.error("workers must be between 2 and 128; repeats and timeout must be positive")
    if not args.sandsmith.is_file():
        parser.error("build sandsmith first or pass --sandsmith")
    operations = ("path", "fork") if args.operation == "all" else (args.operation,)
    reports = [
        run(args.output_dir, args.sandsmith, args.workers, args.repeats, args.timeout, operation)
        for operation in operations
    ]
    print(f"Results: {args.output_dir.resolve()}")
    return int(any(r["status"] != "not-observed" for report in reports for r in report["runs"]))


if __name__ == "__main__":
    sys.exit(main())
