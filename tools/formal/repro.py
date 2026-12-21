"""Generate executable, bounded syscall probes from availability counterexamples."""

import json
import shutil
from pathlib import Path

from .seccomp import ROOT

# Recipes construct valid arguments instead of executing arbitrary SMT model values.
RECIPES = {
    "fchmod",
    "io_uring_setup",
    "io_uring_enter",
    "rt_sigsuspend",
    "mmap",
    "mprotect",
    "clone",
    "ioctl",
}


def findings(report, profile_dir=None):
    if "matching" in report and "cross_version" in report:
        runs = report["matching"]["runs"] + report["cross_version"]["runs"]
    elif "runs" in report:
        runs = report["runs"]
    else:
        runs = [{"profile": str(profile_dir) if profile_dir else None, "results": report["results"]}]
    for run in runs:
        directory = run.get("profile") or profile_dir
        if directory is None:
            raise ValueError("single-profile reports require --profile-dir")
        directory = (ROOT / directory).resolve()
        for result in run["results"]:
            if result["status"] in ("blocked", "conditional"):
                yield directory, result


def case_image(profile, source, image):
    if image:
        return image
    # Benchmark inputs are grouped by target/version; use the trace's version
    # so its versioned paths actually exist even when testing an older profile.
    target, version = profile.parent.name, profile.name
    trace = Path(source)
    if trace.parent.parent.name == target and trace.name.endswith(".json"):
        version = trace.parent.name
    return f"sandsmith-bench-{target}:{version}"


def recipe(result):
    if result["kind"] == "path" and result["name"] == "read":
        return "path-read", None
    if result["kind"] == "syscall" and result["name"] in RECIPES:
        # An explicit argument/caller contract may require a value or execution
        # context the predefined recipe doesn't establish. Keep it for review.
        if result.get("evidence") == "contract" and (
            result.get("variants") != [[]] or result.get("caller") or result.get("jit")
        ):
            return None, "explicit argument/caller/JIT contract needs a matching fixture"
        if any(result.get("variants") or [[]]):
            return None, "argument-restricted requirement needs a matching fixture"
        return result["name"], None
    return None, "no safe resource-building recipe for this requirement"


def generate(report, output_dir, profile_dir=None, image=None):
    output_dir = Path(output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    cases, seen = [], set()
    for profile, result in findings(report, profile_dir):
        phase = result.get("witness", {}).get("effective_phase") or result.get("phase") or "runtime"
        container_image = case_image(profile, result["source"], image)
        operation, reason = recipe(result)
        key = (
            str(profile),
            container_image,
            phase,
            result["kind"],
            result["name"],
            result.get("path"),
            result.get("port"),
            result["status"],
            json.dumps(result.get("variants"), sort_keys=True),
            result.get("caller"),
            result.get("jit"),
        )
        if key in seen:
            continue
        seen.add(key)
        cases.append(
            {
                "id": f"case-{len(cases) + 1:04d}",
                "profile": str(profile),
                "image": container_image,
                "phase": phase,
                "operation": operation,
                "unsupported_reason": reason,
                "finding": result,
            }
        )
    supported = [case for case in cases if case["operation"]]
    rows = []
    for case in supported:
        strings = [
            json.dumps(case["id"]),
            json.dumps(case["operation"]),
            str(int(case["phase"] == "runtime")),
            json.dumps(case["finding"].get("path") or "", ensure_ascii=False),
        ]
        rows.append("    {" + ", ".join(strings) + "},")
    if not rows:
        # C requires a nonempty static initializer on some toolchains.
        rows.append('    {"", "", 0, ""},')
    (output_dir / "cases.h").write_text(
        "static const struct probe_case cases[] = {\n" + "\n".join(rows) + "\n};\n"
    )
    shutil.copyfile(Path(__file__).with_name("repro_probe.c"), output_dir / "probe.c")
    manifest = {"cases": cases, "generated": len(supported), "unsupported": len(cases) - len(supported)}
    (output_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest
