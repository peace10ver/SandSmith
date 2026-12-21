#!/usr/bin/env python3
"""Reusable bounded model checking for the SandSmith concurrency protocols."""

import argparse
from collections import Counter
import json
from pathlib import Path
import sys

from formal.concurrency import confinement, exceptions, identity, inheritance, notifications, ptrace
from formal.modelcheck import check, markdown, replay

BUILDERS = {
    "notifications": notifications.build,
    "confinement": confinement.build,
    "inheritance": inheritance.build,
    "identity": identity.build,
    "exceptions": exceptions.build,
    "ptrace": ptrace.build,
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", choices=(*BUILDERS, "all"), default="all")
    parser.add_argument("--mode", choices=("implementation", "reference", "both"), default="implementation")
    parser.add_argument("--bound", type=int, default=16, help="maximum number of events")
    parser.add_argument("--workers", type=int, default=2, help="number of notification/JIT workers")
    parser.add_argument("--threads", type=int, default=2, help="number of reusable thread slots")
    parser.add_argument("--timeout-ms", type=int, default=15000, help="per-query solver timeout")
    parser.add_argument(
        "--property", action="append", dest="properties", help="check selected properties in a single model"
    )
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--output", type=Path)
    parser.add_argument(
        "--replay", type=Path, help="replay one implementation counterexample from a JSON report"
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--report-only",
        action="store_true",
        help="SAT reports counterexamples without failing; UNKNOWN still fails",
    )
    mode.add_argument(
        "--check-expectations",
        action="store_true",
        help="check the regression expectation of each model property",
    )
    args = parser.parse_args()
    if args.bound < 1 or args.workers < 1 or args.threads < 2 or args.timeout_ms < 1:
        parser.error("bound, workers and timeout must be positive; threads must be at least two")
    if args.properties and args.model == "all":
        parser.error("--property requires a single --model")
    if args.replay:
        if args.model == "all" or len(args.properties or []) != 1 or args.mode == "both":
            parser.error("--replay requires one model, one property, and implementation or reference mode")
        payload = json.loads(args.replay.read_text())
        model = next((r for r in payload["reports"] if r["model"] == args.model + "-implementation"), None)
        if model is None or model["properties"].get(args.properties[0], {}).get("status") != "sat":
            parser.error("report has no implementation counterexample for that property")
        options = {"reference": args.mode == "reference"}
        if args.model in ("notifications", "exceptions"):
            options["workers"] = args.workers
        if args.model == "confinement":
            options["threads"] = args.threads
        system = BUILDERS[args.model](**options)
        schedule = [step["action"] for step in model["properties"][args.properties[0]]["trace"][1:]]
        result = replay(system, args.properties[0], schedule, args.timeout_ms)
        text = json.dumps(result, indent=2) + "\n"
        if args.output:
            args.output.write_text(text)
        else:
            print(text, end="")
        return int(result["status"] == "unknown" or (result["status"] == "sat" and not args.report_only))
    names = list(BUILDERS) if args.model == "all" else [args.model]
    references = (False, True) if args.mode == "both" else (args.mode == "reference",)
    reports = []
    for name in names:
        for reference in references:
            options = {"reference": reference}
            if name in ("notifications", "exceptions"):
                options["workers"] = args.workers
            if name == "confinement":
                options["threads"] = args.threads
            system = BUILDERS[name](**options)
            if args.properties and set(args.properties) - system.properties.keys():
                parser.error(f"unknown property for {name}: {set(args.properties)-system.properties.keys()}")
            reports.append(check(system, args.bound, args.properties, args.timeout_ms))
    statuses = [r for report in reports for r in report["properties"].values()]
    payload = {"summary": dict(Counter(r["status"] for r in statuses)), "reports": reports}
    text = json.dumps(payload, indent=2) + "\n" if args.format == "json" else markdown(reports)
    if args.output:
        args.output.write_text(text)
    else:
        print(text, end="")
    if any(r["status"] == "unknown" for r in statuses):
        return 1
    if args.check_expectations:
        return int(any(r["expected"] and r["status"] != r["expected"] for r in statuses))
    return int(not args.report_only and any(r["status"] == "sat" for r in statuses))


if __name__ == "__main__":
    sys.exit(main())
