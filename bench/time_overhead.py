"""Timing-only pass: recording and runtime overhead for profiles another run already built.

Correctness runs can go in parallel; these timings must not, so they live here and run one at a time.
"""
import argparse
import json
import sys
from pathlib import Path

import benchmark as b


def measure(target, version, layers, recorder, directory, iterations):
    directory.mkdir(parents=True, exist_ok=True)
    image, command, workload = b.image_name(target, version), b.TARGETS[target]["command"], b.get_workload(target)
    transition = b.TARGETS[target]["transition_syscall"]
    row = {"target": target, "version": version}
    plain = b.training(image, command, workload, iterations, directory, "unconfined")
    traced = b.training(image, command, workload, iterations, directory, "go",
                        go_recorder=recorder, transition_syscall=transition)
    row["recording_overhead_pct"] = round(100 * (traced["workload_seconds"] / plain["workload_seconds"] - 1), 2)
    container = (layers / target / version / "container.json").resolve()
    runtime = (layers / target / version / "runtime.json").resolve()
    serving = b.timed_workload(image, command, workload, "unconfined", directory / "unconfined-timing.log", iterations)
    enforced = b.timed_workload(image, command, workload, container, directory / "SandSmith-timing.log", iterations,
                                go_recorder=recorder, runtime_profile=runtime, transition_syscall=transition,
                                allow_from=b.TARGETS[target].get("allow_from", {}))
    row["runtime_overhead_pct"] = round(100 * (enforced / serving - 1), 2)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, choices=sorted(b.TARGETS))
    parser.add_argument("--layers", type=Path, required=True, help="directory holding TARGET/VERSION/{container,runtime}.json")
    parser.add_argument("--go-recorder", type=Path, required=True)
    parser.add_argument("--iterations", type=int, default=50)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    rows = []
    for version in b.TARGETS[args.target]["versions"]:
        try:
            rows.append(measure(args.target, version, args.layers, args.go_recorder.resolve(),
                                args.output / args.target / version, args.iterations))
        except (RuntimeError, OSError, b.subprocess.TimeoutExpired) as exc:
            rows.append({"target": args.target, "version": version, "status": "timing_failed", "error": str(exc)})
        print(json.dumps(rows[-1]), flush=True)
    b.dump_json(args.output / "timing.json", rows)
    return 0 if all("error" not in row for row in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
