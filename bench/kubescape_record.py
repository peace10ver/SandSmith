#!/usr/bin/env python3
"""Learn seccomp allowlists with Kubescape's node-agent in a local kind cluster.

Each bench image runs as a pod (same command, UID 65534, no capabilities,
unconfined seccomp). The train workload reaches it through a hostPort on the
kind node (kubectl port-forward dropped connections under ten parallel
workloads) until node-agent marks the ContainerProfile complete. Open-source Kubescape
stores the learned syscall names but has no seccomp generator, so two Docker
profiles are written from them:
  kubescape.json      learned names only, defaultAction ERRNO
  kubescape-oci.json  learned names plus the SPO OCI base syscalls
Setup: docs/setup.md. Evaluate with benchmark.py --profile.
"""

import argparse
import contextlib
import json
import os
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

from benchmark import BENCH, ROOT, TARGETS, DEFAULT_TARGETS, get_workload, image_name, write_profile

K8S = ROOT / "output" / "_toolchain" / "k8s"
CLUSTER = "sandsmith-ks"
SETTLE_MINUTES = 7.5  # maxLearningPeriod 6m + updatePeriod 1m in the Helm values of docs/setup.md
ENV = {**os.environ, "KUBECONFIG": str(K8S / "kubeconfig"),
       "PATH": f"{K8S}{os.pathsep}{os.environ['PATH']}"}


def kubectl(*args, input=None, check=True, timeout=60):
    result = subprocess.run(["kubectl", *args], input=input, capture_output=True, text=True,
                            env=ENV, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"kubectl {' '.join(args)}: {result.stderr.strip()}")
    return result.stdout


def fixture_options(args):
    """Split a workload fixture's docker run options into pod env and files (target path -> text)."""
    env, files = [], {}
    pairs = iter(args)
    for flag in pairs:
        value = next(pairs)
        if flag == "-e":
            key, _, val = value.partition("=")
            env.append({"name": key, "value": val})
        elif flag == "--mount":
            fields = dict(part.split("=", 1) for part in value.split(",") if "=" in part)
            files[fields["target"]] = Path(fields["source"]).read_text()
        else:
            raise ValueError(f"unsupported fixture option {flag}")
    return env, files


def pod_manifest(name, image, command, host_port, env=(), files={}):
    mounts = [{"name": "fixture", "mountPath": target, "subPath": f"f{i}", "readOnly": True}
              for i, target in enumerate(files)]
    volumes = [{"name": "fixture", "configMap": {"name": name}}] if files else []
    return json.dumps({
        "apiVersion": "v1", "kind": "Pod", "metadata": {"name": name},
        "spec": {"restartPolicy": "Never", "containers": [{
            "name": "target", "image": image, "imagePullPolicy": "Never", "command": command,
            "ports": [{"containerPort": 8080, "hostPort": host_port}],
            "env": list(env), "volumeMounts": mounts,
            "securityContext": {"runAsUser": 65534, "runAsGroup": 65534,
                                "allowPrivilegeEscalation": False,
                                "capabilities": {"drop": ["ALL"]},
                                "seccompProfile": {"type": "Unconfined"}}}],
                 "volumes": volumes}})


def config_map(name, files):
    return json.dumps({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name},
                       "data": {f"f{i}": text for i, text in enumerate(files.values())}})


def container_profile(pod, since):
    """The profile node-agent wrote for this pod instance (created at or after since)."""
    data = json.loads(kubectl("get", "containerprofiles", "-n", "default", "-o", "json"))
    # A deleted earlier pod can still flush a profile with the same workload name.
    items = [item for item in data["items"]
             if item["metadata"].get("labels", {}).get("kubescape.io/workload-name") == pod
             and item["metadata"]["creationTimestamp"] >= since]
    latest = max(items, key=lambda item: item["metadata"]["creationTimestamp"], default=None)
    if latest is None:
        return None
    # Kubescape Storage lists compact objects without the learned syscall data.
    # Fetch the selected object by name to retrieve its full spec.
    body = kubectl("get", "containerprofile", latest["metadata"]["name"],
                   "-n", "default", "-o", "json", "--ignore-not-found")
    return json.loads(body) if body.strip() else None


def finished(profile):
    annotations = profile["metadata"].get("annotations", {}) if profile else {}
    if annotations.get("kubescape.io/status") == "failed":
        raise RuntimeError(f"node-agent marked the profile failed: {annotations}")
    return (annotations.get("kubescape.io/completion") == "complete"
            and annotations.get("kubescape.io/status") in ("ready", "completed"))


def record(target, version, output, deadline_minutes, host_port):
    workload = get_workload(target)
    fixture = getattr(workload, "fixture", None)
    pod = f"ks-{target}-{version.replace('.', '-')}-{uuid.uuid4().hex[:6]}"
    # Fixture origins (haproxy, envoy) must keep serving for the whole learning window.
    with fixture(pod) if fixture is not None else contextlib.nullcontext(()) as args:
        try:
            return learn(pod, target, version, output, deadline_minutes, host_port, workload, *fixture_options(args))
        finally:
            kubectl("delete", "pod,configmap", pod, "--ignore-not-found", "--wait=false", check=False)


def learn(pod, target, version, output, deadline_minutes, host_port, workload, env, files):
    # node-agent keys profiles by workload name and will not re-learn a name it has
    # already profiled, so every run uses a fresh pod name.
    directory = output / target / version
    directory.mkdir(parents=True, exist_ok=True)
    if files:
        kubectl("apply", "-f", "-", input=config_map(pod, files))
    kubectl("apply", "-f", "-", input=pod_manifest(pod, image_name(target, version), TARGETS[target]["command"],
                                                    host_port, env, files))
    kubectl("wait", "--for=condition=Ready", f"pod/{pod}", "--timeout=120s", timeout=130)
    since = kubectl("get", "pod", pod, "-o", "jsonpath={.metadata.creationTimestamp}")
    requests, started, profile = 0, time.monotonic(), None
    while True:  # readiness: the server may need a moment after the container starts
        try:
            workload.ready(host_port)
            break
        except (OSError, RuntimeError, ValueError):
            if time.monotonic() - started > 120:  # JVM and Erlang targets take tens of seconds
                raise
            time.sleep(0.5)
    # The learning status can become complete before the maximum learning window
    # has elapsed. Let all scheduled profile updates finish before exporting.
    settle = SETTLE_MINUTES * 60
    training_error = None
    while time.monotonic() - started < deadline_minutes * 60:
        try:
            workload.train(host_port, 50)
            requests += 50
        except (OSError, RuntimeError, ValueError) as exc:
            # A failure after learning has finished must not discard a completed
            # recording. Keep the error in metadata and count only full batches.
            if time.monotonic() - started < settle:
                raise
            profile = container_profile(pod, since)
            if not finished(profile) or not profile["spec"].get("syscalls"):
                raise
            training_error = f"{type(exc).__name__}: {exc}"
            break
        profile = container_profile(pod, since)
        if time.monotonic() - started > settle and finished(profile) and profile["spec"].get("syscalls"):
            break
        time.sleep(1)
    if not finished(profile) or not profile["spec"].get("syscalls"):
        if profile:
            (directory / "incomplete-profile.json").write_text(json.dumps(profile, indent=2) + "\n")
        raise RuntimeError(f"no complete profile with syscalls after {deadline_minutes} minutes")
    names = set(profile["spec"]["syscalls"])
    (directory / "containerprofile.json").write_text(json.dumps(profile, indent=2) + "\n")
    write_profile(directory / "kubescape.json", names)
    base = set(json.loads((BENCH / "common" / "spo-base-syscalls.json").read_text())["names"])
    write_profile(directory / "kubescape-oci.json", names | base)
    metadata = {"pod": pod, "image": image_name(target, version), "learned_syscalls": len(names),
                "train_requests": requests, "learning_seconds": round(time.monotonic() - started),
                "annotations": profile["metadata"]["annotations"],
                "learning_period": profile["metadata"].get("labels", {}).get("kubescape.io/learning-period")}
    if training_error is not None:
        metadata["training_error"] = training_error
    (directory / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
    return len(names), requests


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--target", choices=TARGETS, action="append")
    parser.add_argument("--output", type=Path, default=ROOT / "output" / "bench-kubescape-recordings")
    parser.add_argument("--deadline-minutes", type=float, default=12)
    args = parser.parse_args()
    jobs = [(t, v) for t in (args.target or DEFAULT_TARGETS) for v in TARGETS[t]["versions"]]
    node = subprocess.run(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                           f"{CLUSTER}-control-plane"], capture_output=True, text=True, check=True).stdout.strip()
    os.environ["SANDSMITH_BENCH_HOST"] = node  # read by the workload modules at import time

    for target, version in jobs:
        subprocess.run(["kind", "load", "docker-image", "--name", CLUSTER, image_name(target, version)],
                       env=ENV, check=True, capture_output=True, timeout=300)
    failures = []

    def run(target, version, host_port):
        try:
            names, requests = record(target, version, args.output.resolve(), args.deadline_minutes, host_port)
            print(f"{target} {version}: {names} syscalls, {requests} train requests", flush=True)
        except Exception as exc:  # one failed pod must not stop the others
            failures.append(f"{target} {version}: {exc}")

    threads = [threading.Thread(target=run, args=(*job, 30080 + i)) for i, job in enumerate(jobs)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    for failure in failures:
        print("FAILED", failure, file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
