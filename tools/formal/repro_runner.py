"""Compare generated probes in unconfined, OCI-only and full SandSmith containers."""

from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import errno
import json
from pathlib import Path
import re
import subprocess
import uuid

from .seccomp import ROOT

RESULT = re.compile(r"^PROBE (case-\d+) (result|setup) (-?\d+) (\d+)$", re.MULTILINE)


def compile_probe(directory, compiler="cc"):
    subprocess.run(
        [
            compiler,
            "-O2",
            "-Wall",
            "-Wextra",
            "-static",
            "-o",
            str(directory / "probe"),
            str(directory / "probe.c"),
        ],
        check=True,
    )


def collect(output, returncode, ids, phase, mode):
    matches = {
        match.group(1): {"stage": match.group(2), "return": int(match.group(3)), "errno": int(match.group(4))}
        for match in RESULT.finditer(output)
    }
    runtime = "SANDSMITH_RUNTIME_APPLIED" in output
    for case_id in ids:
        if case_id not in matches:
            matches[case_id] = {"stage": "missing", "exit_code": returncode}
        elif mode == "stack" and (phase == "runtime") != runtime:
            matches[case_id]["stage"] = "phase-mismatch"
    return matches


def run_container(cases, mode, directory, sandsmith, targets, timeout):
    first = cases[0]
    profile = Path(first["profile"])
    ids = [case["id"] for case in cases]
    container_name = "sandsmith-repro-" + uuid.uuid4().hex[:16]
    seccomp = "unconfined" if mode == "baseline" else str(profile / "container.json")
    command = [
        "docker",
        "run",
        "--rm",
        "--name",
        container_name,
        "--pull",
        "never",
        "--network",
        "none",
        "--cap-drop",
        "ALL",
        "--user",
        "65534:65534",
        "--security-opt",
        "no-new-privileges",
        "--security-opt",
        f"seccomp={seccomp}",
        "-v",
        f"{directory}:/repro:ro",
    ]
    if mode == "stack":
        command += [
            "-v",
            f"{profile}:/profile:ro",
            "-v",
            f"{sandsmith}:/sandsmith:ro",
            "--entrypoint",
            "/sandsmith",
            first["image"],
            "run",
            "--runtime-profile",
            "/profile/runtime.json",
            "--transition-syscall",
            "getpid",
        ]
        for caller, names in (targets.get(profile.parent.name, {}).get("allow_from") or {}).items():
            command += ["--allow-from", f"{caller}={','.join(names)}"]
        command += ["--", "/repro/probe", *ids]
    else:
        command += ["--entrypoint", "/repro/probe", first["image"], *ids]
    try:
        run = subprocess.run(
            command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout
        )
        output, returncode = run.stdout, run.returncode
    except subprocess.TimeoutExpired as exc:
        subprocess.run(
            ["docker", "rm", "-f", container_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        output = (
            (exc.stdout or b"").decode(errors="replace")
            if isinstance(exc.stdout, bytes)
            else (exc.stdout or "")
        )
        output += "\nPROBE RUN TIMEOUT\n"
        returncode = 124
    log = directory / "logs" / f"{ids[0]}-{mode}.log"
    log.write_text(output)
    results = collect(output, returncode, ids, first["phase"], mode)
    for value in results.values():
        value["log"] = str(log.relative_to(directory))
    return results


def succeeded(case, result):
    return result["stage"] == "result" and (
        result["return"] != -1 or (case["operation"] == "rt_sigsuspend" and result["errno"] == errno.EINTR)
    )


def denied(result):
    return (
        result["stage"] == "result"
        and result["return"] == -1
        and result["errno"] in (errno.EPERM, errno.EACCES, errno.ENOSYS)
    )


def classify(case, baseline, outer, stack):
    if not succeeded(case, baseline):
        return "baseline-unavailable"
    if denied(outer):
        return "oci-denial-reproduced"
    if not succeeded(case, outer):
        return "oci-inconclusive"
    if denied(stack):
        return "runtime-denial-reproduced"
    if succeeded(case, stack):
        return "permitted"
    return "runtime-inconclusive"


def run(manifest, directory, sandsmith, jobs=3, timeout=25, statuses=("blocked", "conditional")):
    directory = Path(directory).resolve()
    sandsmith = Path(sandsmith).resolve()
    (directory / "logs").mkdir(exist_ok=True)
    targets = json.loads((ROOT / "bench/targets.json").read_text())
    groups = defaultdict(list)
    skipped = []
    for case in manifest["cases"]:
        if not case["operation"]:
            skipped.append({"id": case["id"], "status": "unsupported", "reason": case["unsupported_reason"]})
        elif case["finding"]["status"] not in statuses:
            skipped.append({"id": case["id"], "status": "not-selected"})
        else:
            # Directory-open probes have no preparation and can share one
            # container/phase; other operations get isolated processes.
            group = (
                case["profile"],
                case["image"],
                case["phase"],
                "directories" if case["operation"] == "path-read" else case["id"],
            )
            groups[group].append(case)

    def execute(cases):
        modes = {
            mode: run_container(cases, mode, directory, sandsmith, targets, timeout)
            for mode in ("baseline", "oci", "stack")
        }
        results = []
        for case in cases:
            outcomes = {mode: values[case["id"]] for mode, values in modes.items()}
            status = classify(case, outcomes["baseline"], outcomes["oci"], outcomes["stack"])
            results.append({"id": case["id"], "status": status, **outcomes})
        return results

    results = []
    with ThreadPoolExecutor(max_workers=jobs) as executor:
        for group_results in executor.map(execute, groups.values()):
            results.extend(group_results)
            print(f"Completed {len(results)}/{sum(len(g) for g in groups.values())} probes", flush=True)
    results.extend(skipped)
    summary = dict(Counter(result["status"] for result in results))
    report = {"summary": summary, "results": results}
    (directory / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    by_id = {case["id"]: case for case in manifest["cases"]}
    lines = ["# Availability reproduction results", "", "| Result | Count |", "| --- | ---: |"]
    lines.extend(f"| {name} | {count} |" for name, count in sorted(summary.items()))
    lines.extend(
        [
            "",
            "| Probe | Profile | Image | Finding | Baseline | OCI | Stack | Result |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )

    def outcome(result):
        if not result:
            return "—"
        if "return" in result:
            description = f"{result['stage']} ret={result['return']} errno={result['errno']}"
        else:
            description = result["stage"]
        return f"[{description}]({result['log']})"

    for result in results:
        c = by_id[result["id"]]
        finding = c["finding"]
        label = f"{finding['name']} {finding.get('path') or ''}".strip()
        profile = Path(c["profile"])
        lines.append(
            f"| {c['id']} | {profile.parent.name}/{profile.name} | {c['image']} | {label} | "
            f"{outcome(result.get('baseline'))} | {outcome(result.get('oci'))} | {outcome(result.get('stack'))} | {result['status']} |"
        )
    (directory / "results.md").write_text("\n".join(lines) + "\n")
    return report
