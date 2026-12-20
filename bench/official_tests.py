#!/usr/bin/env python3
"""False blocks measured with Redis's own test suite instead of our functional tests.

Each unit file runs (runtest --host/--port --single) against a fresh server started
under each method. A false block is a test that passes unconfined but not confined.
Integration tests restart servers themselves and cannot run against an external one.
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

from benchmark import ROOT, TARGETS, docker, dump_json, get_workload, image_name, server
from cve import methods

RESULT = re.compile(r"^\[(ok|err|exception)\]:? ?(.*?)(?: \(\d+ ms\))?(?: in tests/\S+)?$", re.MULTILINE)


def units(version):
    helper = docker("run", "--rm", f"sandsmith-redis-tests:{version}", "cat", "tests/test_helper.tcl").stdout
    block = helper[helper.index("set ::all_tests"):]
    return re.findall(r"^\s+(unit/\S+)", block[:block.index("}")], re.MULTILINE)


def run_unit(version, unit, label, profile, runtime, args, directory):
    target = "redis"
    workload = get_workload(target)
    log = directory / f"{label}-{unit.replace('/', '_')}.log"
    try:
        with server(image_name(target, version), TARGETS[target]["command"], workload, profile, log,
                    go_recorder=args.go_recorder.resolve() if runtime else None, runtime_profile=runtime,
                    transition_syscall=TARGETS[target]["transition_syscall"],
                    allow_from=TARGETS[target].get("allow_from", {})) as port:
            workload.ready(port)  # past the transition, as the suite's first command would be
            output = subprocess.run(
                ["docker", "run", "--rm", "--network", "host", f"sandsmith-redis-tests:{version}", "./runtest",
                 "--host", "127.0.0.1", "--port", str(port), "--single", unit, "--clients", "1", "--timeout", "120"],
                capture_output=True, text=True, timeout=900).stdout
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        return {"error": str(exc), "tests": {}}
    log.with_suffix(".suite.log").write_text(output)
    tests = {name.strip(): kind == "ok" for kind, name in RESULT.findall(output) if kind != "exception"}
    return {"exception": "[exception]" in output, "tests": tests}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", action="append", choices=TARGETS["redis"]["versions"])
    parser.add_argument("--layers", default="output/repeat-v83/r1/layers/{target}/{version}")
    parser.add_argument("--spoc", default="output/bench-spoc-recordings/{target}/{version}/spoc.json")
    parser.add_argument("--kubescape", default="output/bench-kubescape-recordings/{target}/{version}/kubescape.json")
    parser.add_argument("--go-recorder", type=Path, default=ROOT / "output" / "sandsmith-v83")
    parser.add_argument("--output", type=Path, default=ROOT / "output" / "official-redis")
    parser.add_argument("--method", action="append", help="run only these methods (unconfined always runs)")
    args = parser.parse_args()
    summary = []
    for version in args.version or TARGETS["redis"]["versions"]:
        directory = args.output / version
        directory.mkdir(parents=True, exist_ok=True)
        results = {}
        for label, profile, runtime in methods("redis", version, args):
            if args.method and label != "unconfined" and label not in args.method:
                continue
            results[label] = {}
            for unit in units(version):
                print(f"  redis:{version} / {label} / {unit}", flush=True)
                results[label][unit] = run_unit(version, unit, label, profile, runtime, args, directory)
        dump_json(directory / "results.json", results)
        baseline = {(unit, name) for unit, r in results["unconfined"].items() for name, ok in r["tests"].items() if ok}
        for label, by_unit in results.items():
            passed = {(unit, name) for unit, r in by_unit.items() for name, ok in r["tests"].items() if ok}
            blocked = sorted(baseline - passed)
            summary.append({"version": version, "method": label, "baseline_passing": len(baseline),
                            "false_blocks": len(blocked), "rate_pct": round(100 * len(blocked) / len(baseline), 2),
                            "units_with_exception": sorted(u for u, r in by_unit.items()
                                                           if r.get("exception") or r.get("error")),
                            "blocked_tests": [f"{u}: {n}" for u, n in blocked]})
    dump_json(args.output / "summary.json", summary)
    print("| version | method | official tests failing (of passing unconfined) | units aborted |\n|---|---|---|---|")
    for s in summary:
        print(f"| {s['version']} | {s['method']} | {s['false_blocks']}/{s['baseline_passing']} ({s['rate_pct']}%) | "
              f"{len(s['units_with_exception'])} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
