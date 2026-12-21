#!/usr/bin/env python3
"""Privileged SPO recording stage. Evaluation is performed separately as a normal user."""

import argparse
import contextlib
import hashlib
import json
import os
import platform
import subprocess
import sys
import time
import uuid
from pathlib import Path

from benchmark import ROOT, TARGETS, DEFAULT_TARGETS, allowed_names, docker, get_workload, image_name, training, wait_ready

# The SPO recorder needs the capabilities in its published security model,
# plus SETUID/SETGID to launch the target as nobody and KILL to forward signals.
RECORDER_CAPS = (
    "BPF", "PERFMON", "SYS_ADMIN", "SYS_RESOURCE", "SYS_PTRACE",
    "DAC_READ_SEARCH", "CHOWN", "SETUID", "SETGID", "KILL",
)
VARIANTS = {"default": "spoc", "raw": "spoc-raw"}
PROFILE_PATH = "/tmp/sandsmith-spoc-profile.json"


def container_command(name, image, binary, command, variant, extra=(), home=None):
    args = [
        "run", "-d", "--name", name, "--pid=host", "--user=0:0",
        "--cap-drop=ALL", "--security-opt=seccomp=unconfined",
        "--security-opt=apparmor=unconfined", "--security-opt=no-new-privileges",
        "--ulimit", "memlock=-1:-1",
        "-e", "SUDO_UID=65534", "-e", "SUDO_GID=65534", "-e", "SUDO_USER=nobody",
        "--mount", f"type=bind,source={binary},target=/bench/spoc,readonly",
        "--mount", "type=bind,source=/sys/kernel/tracing,target=/sys/kernel/tracing,readonly",
        "-p", "127.0.0.1::8080",
    ]
    for cap in RECORDER_CAPS:
        args.extend(["--cap-add", cap])
    args.extend(extra)  # the workload's fixture options (config mounts, upstream addresses)
    # lighttpd reopens /dev/stderr rather than only using its inherited fd.
    # Match the ownership of a container started directly as UID 65534,
    # before spoc begins recording or drops the child's credentials.
    args.extend([image, "/bin/sh", "-c",
                 'chown 65534:65534 /proc/self/fd/2 && exec "$@"',
                 "sandsmith-spoc", "/bench/spoc", "record", "--type", "raw-seccomp",
                 "--output-file", PROFILE_PATH])
    if variant == "raw":
        args.append("--no-base-syscalls")
    if home:  # spoc's privilege drop sets nobody's HOME; keep the image's, as docker run --user does
        command = ["/usr/bin/env", f"HOME={home}", *command]
    args.extend(["--", *command])
    return args


def image_home(image):
    env = docker("image", "inspect", "--format", "{{range .Config.Env}}{{println .}}{{end}}", image).stdout
    return next((line[5:] for line in env.splitlines() if line.startswith("HOME=")), None)


def record(image, command, workload, binary, variant, iterations, directory):
    label = VARIANTS[variant]
    name = f"sandsmith-spoc-{uuid.uuid4().hex[:12]}"
    destination = directory / f"{label}.json"
    temporary = directory / f".{label}-{uuid.uuid4().hex}.json"
    log_path = directory / f"{label}-train.log"
    started = False
    success = False
    messages = []
    start = time.perf_counter()
    stack = contextlib.ExitStack()
    try:
        fixture = getattr(workload, "fixture", None)
        extra = stack.enter_context(fixture(name)) if fixture is not None else ()
        docker(*container_command(name, image, binary, command, variant, extra, image_home(image)), timeout=60)
        started = True
        port = wait_ready(name, workload, timeout=60)
        ready = time.perf_counter()
        workload.train(port, iterations)
        finished = time.perf_counter()

        # spoc forwards SIGTERM to the target, waits for BPF events, then
        # serializes the profile. Do not kill it before that finishes.
        docker("stop", "-t", "30", name, timeout=40)
        exit_code = int(docker("inspect", "--format", "{{.State.ExitCode}}", name).stdout)
        if exit_code != 0:
            raise RuntimeError(f"spoc container exited with status {exit_code}")
        docker("cp", f"{name}:{PROFILE_PATH}", temporary, timeout=20)
        names = allowed_names(temporary)
        if not names:
            raise RuntimeError("spoc returned an empty or unrestricted profile")
        temporary.replace(destination)
        success = True
        return {
            "status": "ok", "allowlist_size": len(names),
            "profile_sha256": hashlib.sha256(destination.read_bytes()).hexdigest(),
            "startup_seconds": ready - start,
            "workload_seconds": finished - ready,
        }
    finally:
        try:
            if started and not success:
                docker("stop", "-t", "30", name, check=False, timeout=40)
            logs = docker("logs", name, check=False, timeout=10)
            messages.append(logs.stdout + logs.stderr)
        except (RuntimeError, subprocess.TimeoutExpired) as exc:
            messages.append(f"Cleanup/log collection: {exc}")
        finally:
            try:
                removed = docker("rm", "-f", name, check=False, timeout=15)
                if started and removed.returncode:
                    messages.append(removed.stderr)
            except subprocess.TimeoutExpired as exc:
                messages.append(f"Container cleanup: {exc}")
            log_path.write_text("\n".join(messages))
            temporary.unlink(missing_ok=True)
            stack.close()


def get_owner():
    """Return the invoking sudo user, so generated reports remain user-owned."""
    return int(os.getenv("SUDO_UID", str(os.getuid()))), int(os.getenv("SUDO_GID", str(os.getgid())))


def ensure_directory(path, owner):
    if not path.exists():
        path.mkdir(parents=True, exist_ok=True)
        os.chown(path, *owner)


def write_metadata(path, metadata, owner):
    path.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n")
    os.chown(path, *owner)


def matching_metadata(path, identity):
    if not path.is_file():
        return None
    try:
        previous = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    return previous if previous.get("identity") == identity else None


def run_target(target, version, args, recorder, owner):
    directory = args.output / target / version
    ensure_directory(directory.parent, owner)
    ensure_directory(directory, owner)
    image = image_name(target, version)
    command = TARGETS[target]["command"]
    workload = get_workload(target)
    identity = {
        "target": target, "version": version, "image": image,
        "image_id": docker("image", "inspect", "--format", "{{.Id}}", image).stdout.strip(),
        "command": command, "iterations": args.iterations, "recorder": recorder,
        "kernel": platform.release(), "architecture": platform.machine(),
    }
    metadata_path = directory / "metadata.json"
    metadata = matching_metadata(metadata_path, identity) if args.resume else None
    if metadata is None:
        metadata = {"identity": identity, "variants": {}}
    pending = []
    for variant in args.variants:
        label = VARIANTS[variant]
        previous = metadata["variants"].get(label, {})
        path = directory / f"{label}.json"
        reusable = False
        if previous.get("status") == "ok" and path.is_file():
            try:
                names = allowed_names(path)
                digest = previous.get("profile_sha256")
                reusable = bool(names) and len(names) == previous.get("allowlist_size") and (
                    digest is None or hashlib.sha256(path.read_bytes()).hexdigest() == digest)
            except (OSError, ValueError, TypeError):
                pass
        if reusable:
            print(f"  Reusing {target}:{version} / {label}", flush=True)
        else:
            pending.append(variant)
    if not pending:
        return True

    # The same benchmark helper supplies baseline training without seccomp.
    baseline = training(image, command, workload, args.iterations, directory, "unconfined")
    os.chown(directory / "unconfined-train.log", *owner)
    passed = True
    for variant in pending:
        label = VARIANTS[variant]
        print(f"  Recording {target}:{version} / {label}", flush=True)
        try:
            result = record(image, command, workload, args.binary, variant, args.iterations, directory)
            result["baseline"] = baseline
            result["recording_overhead_pct"] = round(
                100 * (result["workload_seconds"] / baseline["workload_seconds"] - 1), 2)
            os.chown(directory / f"{label}.json", *owner)
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            result = {"status": "recording_failed", "error": str(exc)}
            passed = False
            print(f"  Failed: {exc}", file=sys.stderr, flush=True)
        log_path = directory / f"{label}-train.log"
        if log_path.is_file():
            os.chown(log_path, *owner)
        metadata["variants"][label] = result
        write_metadata(metadata_path, metadata, owner)
    return passed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True, help="verified standalone spoc executable")
    parser.add_argument("--target", choices=TARGETS, action="append")
    parser.add_argument("--versions", choices=["first", "both"], default="both")
    parser.add_argument("--variants", choices=VARIANTS, nargs="+", default=list(VARIANTS))
    parser.add_argument("--iterations", type=int, default=50)
    parser.add_argument("--output", type=Path, default=ROOT / "output" / "bench-spoc-recordings")
    parser.add_argument("--resume", action="store_true", help="reuse successful matching recordings")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("run the recording stage explicitly with sudo; evaluation does not require sudo")
    if args.iterations <= 0:
        parser.error("--iterations must be positive")
    args.binary = args.binary.resolve()
    args.output = args.output.resolve()
    if not args.binary.is_file() or not os.access(args.binary, os.X_OK):
        parser.error("--binary must point to an executable spoc binary")
    if not Path("/sys/kernel/btf/vmlinux").is_file() or not Path("/sys/kernel/tracing").is_mount():
        parser.error("recording requires kernel BTF and mounted tracefs")
    if "name=rootless" in docker("info", "--format", "{{json .SecurityOptions}}").stdout:
        parser.error("the eBPF recording stage needs a rootful Docker daemon")
    version = subprocess.run([str(args.binary), "--version"], text=True,
                             capture_output=True, check=True, timeout=10).stdout.strip()
    recorder = {"version": version, "sha256": hashlib.sha256(args.binary.read_bytes()).hexdigest()}
    owner = get_owner()
    ensure_directory(args.output, owner)
    write_metadata(args.output / "recorder.json", recorder, owner)
    passed = True
    for target in args.target or DEFAULT_TARGETS:
        for version in TARGETS[target]["versions"][:1 if args.versions == "first" else 2]:
            try:
                passed = run_target(target, version, args, recorder, owner) and passed
            except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
                print(f"{target}:{version} failed: {exc}", file=sys.stderr, flush=True)
                passed = False
    return int(not passed)


if __name__ == "__main__":
    sys.exit(main())
