#!/usr/bin/env python3
"""Sustained load against a confined service: failures that light training never reaches (JIT, lazy loading).

wrk (or redis-benchmark for redis) runs for --duration seconds; afterwards the service must
still answer and pass its functional tests. Denials logged by the runtime layer are reported.
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

from benchmark import ROOT, TARGETS, dump_json, get_workload, image_name, server
from cve import DENIALS, methods

PATHS = {"gunicorn": "/fixture", "haproxy": "/fixture", "envoy": "/fixture", "fastify": "/json",
         "prometheus": "/api/v1/query?query=up", "etcd": "/health"}
HTTP = ("nginx", "lighttpd", "caddy", "apache", "gunicorn", "haproxy", "envoy", "prometheus", "fastify", "jetty", "etcd")


def load(target, port, seconds):
    if target == "redis":
        command = ["docker", "run", "--rm", "--network", "host", "sandsmith-redis-tests:6.0.20", "src/redis-benchmark",
                   "-h", "127.0.0.1", "-p", str(port), "-c", "64", "-t", "set,get,incr,lpush,lpop",
                   "-n", str(10000 * seconds), "-q", "--csv"]  # about `seconds` at ~50k requests/s per test
    else:
        command = ["docker", "run", "--rm", "--network", "host", "sandsmith-wrk:1", "wrk", "-t4", "-c64",
                   f"-d{seconds}s", "--timeout", "5s", f"http://127.0.0.1:{port}{PATHS.get(target, '/index.html')}"]
    output = subprocess.run(command, capture_output=True, text=True, timeout=seconds * 4 + 120).stdout
    if target == "redis":
        rates = [float(v) for v in re.findall(r'^"[^"]+","([\d.]+)"', output, re.MULTILINE)]
        return {"tool": "redis-benchmark", "tests": len(rates), "min_rps": min(rates, default=0), "raw": output[-2000:]}
    socket = re.search(r"Socket errors: connect (\d+), read (\d+), write (\d+), timeout (\d+)", output)
    return {"tool": "wrk", "requests": int(re.search(r"(\d+) requests in", output).group(1)) if "requests in" in output else 0,
            "rps": float(re.search(r"Requests/sec:\s+([\d.]+)", output).group(1)) if "Requests/sec" in output else 0,
            "non_2xx": int(re.search(r"Non-2xx or 3xx responses: (\d+)", output).group(1)) if "Non-2xx" in output else 0,
            "socket_errors": sum(map(int, socket.groups())) if socket else 0, "raw": output[-2000:]}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--target", action="append", choices=(*HTTP, "redis"))
    parser.add_argument("--duration", type=int, default=300)
    parser.add_argument("--control-duration", type=int, default=60, help="unconfined control run")
    parser.add_argument("--layers", default="output/repeat-v83/r1/layers/{target}/{version}",
                        help="a missing target falls back to the same path under holdout-")
    parser.add_argument("--go-recorder", type=Path, default=ROOT / "output" / "sandsmith-v83")
    parser.add_argument("--output", type=Path, default=ROOT / "output" / "load")
    args = parser.parse_args()
    args.spoc = args.kubescape = "/nonexistent"  # SandSmith against an unconfined control only
    rows = []
    for target in args.target or (*HTTP, "redis"):
        version = TARGETS[target]["versions"][0]
        workload = get_workload(target)
        target_args = argparse.Namespace(**vars(args))
        if not Path(args.layers.format(target=target, version=version)).exists():
            target_args.layers = args.layers.replace("repeat-", "holdout-")
        directory = args.output / target / version
        directory.mkdir(parents=True, exist_ok=True)
        for label, profile, runtime in methods(target, version, target_args):
            if label == "RuntimeDefault":
                continue
            seconds = args.control_duration if label == "unconfined" else args.duration
            print(f"  {target}:{version} / {label} / {seconds}s", flush=True)
            log = directory / f"{label}.log"
            row = {"target": target, "version": version, "method": label, "seconds": seconds}
            try:
                with server(image_name(target, version), TARGETS[target]["command"], workload, profile, log,
                            go_recorder=args.go_recorder.resolve() if runtime else None, runtime_profile=runtime,
                            transition_syscall=TARGETS[target]["transition_syscall"],
                            allow_from=TARGETS[target].get("allow_from", {})) as port:
                    row["load"] = load(target, port, seconds)
                    failed = []
                    for test in [workload.ready, *workload.TESTS]:
                        try:
                            test(port)
                        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
                            failed.append(f"{test.__name__}: {exc}")
                    row["after_load_failures"] = failed
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
                row["error"] = str(exc)
            output = log.read_text() if log.exists() else ""
            row["denials"] = sorted(set(DENIALS.findall(output)))
            rows.append(row)
            dump_json(args.output / "results.json", rows)
    print("| target | method | seconds | requests | rps | non-2xx | socket errors | failed after load | denials |")
    print("|---|---|---|---|---|---|---|---|---|")
    for r in rows:
        l = r.get("load", {})
        print(f"| {r['target']} | {r['method']} | {r['seconds']} | {l.get('requests', l.get('tests', '-'))} | "
              f"{l.get('rps', l.get('min_rps', '-'))} | {l.get('non_2xx', '-')} | {l.get('socket_errors', '-')} | "
              f"{len(r.get('after_load_failures', [])) if 'error' not in r else 'ERROR'} | {'; '.join(r['denials'])[:80]} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
