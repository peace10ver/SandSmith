#!/usr/bin/env python3
"""Generate C probes from availability findings and optionally execute them in Docker."""

import argparse
import json
from pathlib import Path
import sys

from formal.repro import generate
from formal.repro_runner import compile_probe, run
from formal.seccomp import ROOT


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument(
        "--profile-dir", type=Path, help="container.json and runtime.json for a single-profile report"
    )
    parser.add_argument("--image", help="override the inferred benchmark image for all cases")
    parser.add_argument("--run", action="store_true", help="compile and compare probes in Docker")
    parser.add_argument("--run-status", choices=("all", "blocked", "conditional"), default="all")
    parser.add_argument("--compiler", default="cc")
    parser.add_argument("--sandsmith", type=Path, default=ROOT / "output/sandsmith")
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--timeout", type=int, default=25)
    args = parser.parse_args()
    if args.jobs < 1 or args.timeout < 1:
        parser.error("--jobs and --timeout must be positive")
    directory = args.output_dir.resolve()
    manifest = generate(json.loads(args.report.read_text()), directory, args.profile_dir, args.image)
    print(f"Generated {manifest['generated']} probes; {manifest['unsupported']} require additional fixtures")
    print(f"Manifest: {directory / 'manifest.json'}")
    if args.run:
        if not args.sandsmith.is_file():
            parser.error("build sandsmith first or pass --sandsmith")
        compile_probe(directory, args.compiler)
        statuses = ("blocked", "conditional") if args.run_status == "all" else (args.run_status,)
        results = run(manifest, directory, args.sandsmith, args.jobs, args.timeout, statuses)
        print(json.dumps(results["summary"], indent=2))
        print(f"Results: {directory / 'results.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
