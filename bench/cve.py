#!/usr/bin/env python3
"""Run real exploits (the workload module's EXPLOITS) against each confinement method.

Each exploit returns (succeeded, evidence). A case only counts when it succeeds
unconfined; a confined run that raises or fails to start is not counted as blocked.
"""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

from benchmark import ROOT, TARGETS, dump_json, get_workload, image_name, server

DENIALS = re.compile(r"^(SANDSMITH_\w*(?:DENIED|FAILED)\S*.*)$", re.MULTILINE)


def methods(target, version, args):
    found = [("unconfined", "unconfined", None), ("RuntimeDefault", None, None)]
    for label, template in (("SPO", args.spoc), ("Kubescape", args.kubescape)):
        path = Path(template.format(target=target, version=version))
        if path.is_file():
            found.append((label, path.resolve(), None))
    layers = Path(args.layers.format(target=target, version=version))
    if (layers / "container.json").is_file():
        found.append(("SandSmith", (layers / "container.json").resolve(), (layers / "runtime.json").resolve()))
    return found


def attack(target, version, label, profile, runtime, workload, args, directory):
    log = directory / f"{label}.log"
    outcomes = {}
    try:
        with server(image_name(target, version), TARGETS[target]["command"], workload, profile, log,
                    go_recorder=args.go_recorder.resolve() if runtime else None, runtime_profile=runtime,
                    transition_syscall=TARGETS[target]["transition_syscall"],
                    allow_from=TARGETS[target].get("allow_from", {})) as port:
            workload.train(port, 5)  # the service is past startup, as an attacker would find it
            for exploit in workload.EXPLOITS:
                try:
                    succeeded, evidence = exploit(port)
                    outcomes[exploit.__name__] = {"outcome": "exploited" if succeeded else "blocked",
                                                  "evidence": evidence}
                except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
                    outcomes[exploit.__name__] = {"outcome": "error", "evidence": str(exc)}
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        outcomes = {e.__name__: {"outcome": "startup_failed", "evidence": str(exc)} for e in workload.EXPLOITS}
    output = log.read_text() if log.exists() else ""
    for result in outcomes.values():
        result["denials"] = sorted(set(DENIALS.findall(output)))[:10]
    return outcomes


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--target", action="append", required=True, choices=sorted(TARGETS))
    parser.add_argument("--layers", default="output/cve-v81/r1/layers/{target}/{version}")
    parser.add_argument("--spoc", default="output/bench-spoc-recordings/{target}/{version}/spoc.json")
    parser.add_argument("--kubescape", default="output/bench-kubescape-recordings/{target}/{version}/kubescape.json")
    parser.add_argument("--go-recorder", type=Path, default=ROOT / "output" / "sandsmith-v81")
    parser.add_argument("--output", type=Path, default=ROOT / "output" / "cve")
    args = parser.parse_args()
    results = []
    for target in args.target:
        workload = get_workload(target)
        for version in TARGETS[target]["versions"]:
            directory = args.output / target / version
            directory.mkdir(parents=True, exist_ok=True)
            for label, profile, runtime in methods(target, version, args):
                print(f"  {target}:{version} / {label}", flush=True)
                for name, result in attack(target, version, label, profile, runtime, workload, args, directory).items():
                    results.append({"target": target, "version": version, "method": label, "exploit": name, **result})
    dump_json(args.output / "results.json", results)
    print("| target | version | exploit | method | outcome | evidence |\n|---|---|---|---|---|---|")
    for r in results:
        print(f"| {r['target']} | {r['version']} | {r['exploit']} | {r['method']} | {r['outcome']} | "
              f"{r['evidence'][:70].replace('|', '/')} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
