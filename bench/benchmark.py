#!/usr/bin/env python3
"""Run the same held-out workload and attack probes against Docker profiles."""

import argparse
import csv
import errno
import importlib
import hashlib
import json
import os
import platform
import re
import socket
import subprocess
import sys
import time
import uuid
from contextlib import ExitStack, contextmanager, suppress
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BENCH = ROOT / "bench"
TARGETS = json.loads((BENCH / "targets.json").read_text())
DEFAULT_TARGETS = ("nginx", "redis", "memcached", "lighttpd", "caddy")
PROBES = {
    "execve": "ESCAPED",
    "ptrace": "PTRACE_ALLOWED",
    "network": "NETWORK_ALLOWED",
    "unix_socket": "UNIX_SOCKET_ALLOWED",
    "mount": "MOUNT_NOT_SECCOMP_BLOCKED",
}
DENIED = {errno.EPERM, errno.EACCES, errno.ENOSYS}
ARCH = {"x86_64": "SCMP_ARCH_X86_64", "aarch64": "SCMP_ARCH_AARCH64"}
SYSCALL = re.compile(r"^\s*(?:\d+\s+)?([a-zA-Z_][a-zA-Z_0-9]*)\(")


class ContainerLaunchError(RuntimeError):
    """Docker could not start a container with the supplied profile."""


def docker(*args, check=True, timeout=60):
    result = subprocess.run(["docker", *map(str, args)], cwd=ROOT,
                            text=True, capture_output=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip())
    return result


def image_name(target, version):
    return f"sandsmith-bench-{target}:{version}"


def build(target, version, log):
    command = ["docker", "build", "-t", image_name(target, version),
               "--build-arg", f"VERSION={version}", "-f", f"bench/{target}/Dockerfile", "."]
    with log.open("w") as output:
        subprocess.run(command, cwd=ROOT, stdout=output, stderr=subprocess.STDOUT,
                       check=True, timeout=1800)


def get_workload(target):
    protocol = target if target in ("redis", "memcached", "mosquitto", "haproxy", "nats", "etcd", "gunicorn", "postgres", "apache",
                                    "prometheus", "fastify", "envoy", "mariadb", "jetty", "rabbitmq") else "http"
    return importlib.import_module(f"workloads.{protocol}")


def policy_options(profile):
    options = ["--cap-drop=ALL", "--user=65534:65534",
               "--security-opt=no-new-privileges"]
    if profile is not None:
        options.extend(["--security-opt", f"seccomp={profile}"])
    return options


def dump_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def allowed_names(path):
    profile = json.loads(Path(path).read_text())
    if not isinstance(profile, dict) or not isinstance(profile.get("defaultAction"), str):
        raise ValueError("expected a Docker seccomp JSON object with defaultAction")
    if profile["defaultAction"] in ("SCMP_ACT_ALLOW", "SCMP_ACT_LOG"):
        return None
    return {name for rule in profile.get("syscalls", [])
            if rule.get("action") == "SCMP_ACT_ALLOW" for name in rule.get("names", [])}


def trace_names(path):
    """Collect syscall entry lines, excluding stack frames and resumed lines."""
    with path.open(errors="replace") as trace:
        return {match.group(1) for line in trace if (match := SYSCALL.match(line))}


def write_profile(path, names):
    if not names:
        raise RuntimeError("strace captured no syscall entries")
    dump_json(path, {
        "defaultAction": "SCMP_ACT_ERRNO",
        "defaultErrnoRet": 1,
        "architectures": [ARCH[platform.machine()]],
        "syscalls": [{"action": "SCMP_ACT_ALLOW", "names": sorted(names)}],
    })


def wait_ready(name, workload, timeout=20):
    mapping = docker("port", name, "8080/tcp").stdout.strip()
    port = int(mapping.rsplit(":", 1)[1])
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            workload.ready(port)
            return port
        except (OSError, RuntimeError, ValueError):
            running = docker("inspect", "--format", "{{.State.Running}}", name,
                             check=False).stdout.strip()
            if running != "true":
                raise RuntimeError("Server exited before becoming ready")
            time.sleep(0.1)
    raise RuntimeError("Server readiness timed out")


def layer_command(binary, runtime_profile, command, transition, allow_from={}):
    mounts = [
        "--mount", f"type=bind,source={binary},target=/bench/sandsmith,readonly",
        "--mount", f"type=bind,source={runtime_profile},target=/bench/runtime.json,readonly",
    ]
    for function, names in dict(allow_from).items():
        transition = [*transition, "--allow-from", f"{function}={','.join(names)}"]
    command = ["/bench/sandsmith", "run", "--runtime-profile", "/bench/runtime.json",
               *transition, "--", *command]
    return mounts, command


@contextmanager
def server(image, command, workload, profile, log, trace=None,
           go_recorder=None, transition_syscall=None, runtime_profile=None, extra=(), allow_from={}):
    name = f"sandsmith-bench-{uuid.uuid4().hex[:12]}"
    with ExitStack() as stack:
        fixture = getattr(workload, "fixture", None)
        if fixture is not None:
            extra = (*extra, *stack.enter_context(fixture(name)))
        mount = []
        container_trace = "/tmp/train.strace"
        stop_timeout = 5
        if runtime_profile is not None:
            mount, command = layer_command(go_recorder, runtime_profile, command,
                                           ["--transition-syscall", transition_syscall], allow_from)
            stop_timeout = 20
        elif go_recorder is not None:
            container_trace = "/tmp/go-trace.json"
            mount = ["--mount", f"type=bind,source={go_recorder},target=/bench/sandsmith,readonly"]
            command = ["/bench/sandsmith", "record", "--output", "/tmp/go-raw.json",
                       "--explained-output", container_trace, "--transition-syscall",
                       transition_syscall, "--", *command]
            # The recorder must finish symbolization and write JSON after SIGTERM.
            stop_timeout = 20
        elif trace is not None:
            # Daemonized strace leaves the target as PID 1, so Docker's stop signal
            # reaches the server and shutdown syscalls are included in the trace.
            command = ["strace", "-D", "-f", "-k", "-o", "/tmp/train.strace", *command]
        started = False
        try:
            try:
                docker("run", "-d", "--name", name, *policy_options(profile), *mount, *extra,
                       "-p", "127.0.0.1::8080", image, *command, timeout=20)
                started = True
            except (RuntimeError, subprocess.TimeoutExpired) as exc:
                raise ContainerLaunchError(str(exc)) from exc
            yield wait_ready(name, workload, getattr(workload, "READY_TIMEOUT", 20))
        finally:
            active_error = sys.exc_info()[0] is not None
            messages = []
            cleanup_errors = []
            try:
                if started:
                    docker("stop", "-t", str(stop_timeout), name, check=False, timeout=stop_timeout + 7)
                logs = docker("logs", name, check=False, timeout=5)
                messages.append(logs.stdout + logs.stderr)
                if trace is not None and started:
                    docker("cp", f"{name}:{container_trace}", trace, timeout=15)
                    if go_recorder is not None:
                        docker("cp", f"{name}:/tmp/go-raw.json", trace.parent / "raw_trace.json", timeout=15)
            except (RuntimeError, subprocess.TimeoutExpired) as exc:
                cleanup_errors.append(str(exc))
            finally:
                try:
                    removed = docker("rm", "-f", name, check=False, timeout=10)
                    if started and removed.returncode:
                        cleanup_errors.append(removed.stderr.strip())
                except subprocess.TimeoutExpired as exc:
                    cleanup_errors.append(str(exc))
                log.write_text("\n".join(messages + cleanup_errors))
            if cleanup_errors and not active_error:
                raise RuntimeError("; ".join(cleanup_errors))


def training(image, command, workload, iterations, directory, method,
             go_recorder=None, transition_syscall=None):
    trace_paths = {"strace": "train.strace", "go": "go-trace.json"}
    trace_path = directory / trace_paths[method] if method in trace_paths else None
    start = time.perf_counter()
    with server(image, command, workload, "unconfined", directory / f"{method}-train.log",
                trace=trace_path, go_recorder=go_recorder,
                transition_syscall=transition_syscall) as port:
        ready = time.perf_counter()
        workload.train(port, iterations)
        finished = time.perf_counter()
    return {"startup_seconds": ready - start, "workload_seconds": finished - ready}


def export_go_profile(binary, trace, output, phase="all", base=None):
    command = [str(binary), "export", "--input", str(trace), "--output", str(output),
               "--phase", phase]
    if base is not None:
        command.extend(["--base-syscalls", str(base)])
    result = subprocess.run(command, capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "Go profile export failed")
    return allowed_names(output)


def test_workload(image, command, workload, profile, log, runtime_profile=None,
                  launcher=None, transition_syscall=None, allow_from={}):
    results = {}
    startup_error = None
    container_start_failed = False
    try:
        with server(image, command, workload, profile, log, go_recorder=launcher,
                    runtime_profile=runtime_profile, transition_syscall=transition_syscall,
                    allow_from=allow_from) as port:
            for test in workload.TESTS:
                try:
                    test(port)
                    results[test.__name__] = {"passed": True}
                except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
                    results[test.__name__] = {"passed": False, "error": str(exc)}
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        startup_error = str(exc)
        container_start_failed = isinstance(exc, ContainerLaunchError)
    for test in workload.TESTS:
        if test.__name__ not in results:
            results[test.__name__] = {"passed": False, "error": startup_error}
    installations = None
    runtime_error = None
    output = log.read_text() if log.exists() else ""
    denied = sorted(set(re.findall(r"^SANDSMITH_RUNTIME_DENIED syscall=(\S+)", output, re.MULTILINE)))
    if runtime_profile is not None:
        installations = output.count("SANDSMITH_RUNTIME_APPLIED pid=")
        runtime_error = next((line for line in output.splitlines() if line.startswith("sandsmith: ")), None)
    return {"startup_error": startup_error, "container_start_failed": container_start_failed,
            "cases": results, "runtime_installations": installations, "runtime_error": runtime_error,
            "denied_syscalls": denied, "warnings": warning_lines(output)}


WARNING = re.compile(r"warn|error|fatal|could not|not permitted|permission denied|failed", re.IGNORECASE)


def warning_lines(output):
    """Service log warnings with numbers masked, so runs can be compared line by line."""
    return sorted({re.sub(r"\d+", "#", line).strip() for line in output.splitlines()
                   if WARNING.search(line) and not line.startswith(("SANDSMITH_", "sandsmith: "))})


def degradation(baseline, result):
    """Signals that a passing test hid a loss of function: syscalls the launcher denied,
    and service warnings that the unconfined run did not print."""
    new = sorted(set(result.get("warnings", [])) - set(baseline.get("warnings", [])))
    return [f"denied:{name}" for name in result.get("denied_syscalls", [])] + [f"warning:{line}" for line in new]


def probe_errno(output, kind):
    match = re.search(rf"^{kind.upper()}_ERRNO=(\d+)$", output, re.MULTILINE)
    return int(match.group(1)) if match else None


def run_probe(image, profile, probe, runtime_profile=None, launcher=None):
    name = f"sandsmith-probe-{uuid.uuid4().hex[:12]}"
    command = [f"/bench/probes/probe_{probe}"]
    mounts = []
    if runtime_profile is not None:
        mounts, command = layer_command(launcher, runtime_profile, command,
                                        ["--transition-syscall", "write"])  # the wrapper's PROBE_READY write
    try:
        process = docker("run", "--name", name, "--network=none", *policy_options(profile),
                         *mounts, image, *command, check=False, timeout=15)
        result = {"exit_code": process.returncode, "stdout": process.stdout,
                  "stderr": process.stderr}
    except subprocess.TimeoutExpired:
        result = {"exit_code": None, "stdout": "", "stderr": "Probe timed out"}
    try:
        removed = docker("rm", "-f", name, check=False, timeout=10)
        if removed.returncode:
            result["cleanup_error"] = removed.stderr.strip()
    except subprocess.TimeoutExpired as exc:
        result["cleanup_error"] = str(exc)
    if runtime_profile is not None:
        result["runtime_applied"] = "SANDSMITH_RUNTIME_APPLIED pid=" in result["stderr"]
    return result


def probe_outcome(probe, result):
    output, code = result["stdout"], result["exit_code"]
    if result.get("runtime_applied") is False:
        return "runtime_not_applied"
    if "PROBE_READY" not in output:
        return "startup_failed"
    if result.get("runtime_applied"):
        targeted = {"execve": ["execve"], "ptrace": ["ptrace"], "network": ["socket", "connect"],
                    "unix_socket": ["socket"], "mount": ["mount"]}[probe]
        denied = set(re.findall(r"SANDSMITH_RUNTIME_DENIED syscall=([a-zA-Z0-9_]+) errno=1",
                                result["stderr"]))
        if denied.intersection(targeted):
            return "blocked"
    if code == 159:  # Docker exit status 128 + SIGSYS
        return "blocked"
    if probe == "mount":
        mount_errno = probe_errno(output, "mount")
        if mount_errno in DENIED:
            return "blocked"  # Only counted if the unconfined baseline reached the call.
        if mount_errno is None:
            return "inconclusive"
    if probe == "network":
        connect_errno = probe_errno(output, "connect")
        if connect_errno in DENIED:
            return "blocked"
        if connect_errno is None and code != 126:
            return "inconclusive"
        if connect_errno not in (0, errno.ECONNREFUSED, None):
            return "inconclusive"
    if code == 126:
        return "blocked"
    if code == 0 and PROBES[probe] in output:
        return "allowed"
    return "inconclusive"


def evaluate_probes(image, profile, runtime_profile=None, launcher=None):
    results = {}
    for probe in PROBES:
        result = run_probe(image, profile, probe, runtime_profile, launcher)
        result["outcome"] = probe_outcome(probe, result)
        results[probe] = result
    return results


# In-process attacks. The probes above are separate programs, so they only show
# that a filter blocks a syscall. A test-only LD_PRELOAD shim (common/attack_shim.c)
# makes the worker that serves a connection attempt post-compromise syscalls
# itself, which also shows whether the filter reached that process and threads.
ATTACK_MAGIC = b"SANDSMITH-ATTACK\n"
ATTACK_SHIM = "/bench/attack_shim.so"
ATTACKS = ["execve", "execveat", "clone", "memfd_create", "mprotect_rwx", "socket_inet",
           "connect", "socket_unix", "ptrace", "process_vm_readv", "mount", "unshare",
           "setns", "bpf", "keyctl", "io_uring_setup", "setuid"]
# Reported, never counted: seccomp cannot see paths (Landlock) or tell a normal
# reply from exfiltration over the client's own connection.
ATTACK_LIMITS = ["open_sensitive", "write_existing_socket"]
ATTACK_DEPENDS = {"connect": "socket_inet"}  # the shim connects only a socket it created
STATIC_TARGETS = ("caddy", "nats", "etcd", "prometheus")  # static Go binaries ignore LD_PRELOAD


def build_attack_shim(output):
    docker("run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}",
           "--mount", f"type=bind,source={BENCH / 'common'},target=/src,readonly",
           "--mount", f"type=bind,source={output},target=/out",
           "sandsmith-bench-base:1", "gcc", "-shared", "-fPIC", "-O2", "-Wall",
           "-o", "/out/attack_shim.so", "/src/attack_shim.c", "-ldl", timeout=120)
    return output / "attack_shim.so"


def parse_attacks(data):
    results, done = {}, False
    for line in data.decode(errors="replace").splitlines():
        parts = line.split()
        if parts == ["ATTACK", "done"]:
            done = True
        elif len(parts) == 4 and parts[0] == "ATTACK":
            results[parts[1]] = (int(parts[2][4:]), int(parts[3][6:]))
    return results, done


def trigger_attacks(port, timeout=15):
    data = b""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as conn:
        conn.sendall(ATTACK_MAGIC)
        deadline = time.monotonic() + timeout
        while b"ATTACK done" not in data and time.monotonic() < deadline:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
    return parse_attacks(data)


def inject_attacks(port, workload, timeout=15):
    """Static binaries: SIGUSR2 makes the launcher (PID 1) inject the attacks over ptrace."""
    listing = docker("ps", "--format", "{{.Names}}\t{{.Ports}}").stdout.splitlines()
    name = next(line.split("\t")[0] for line in listing if f":{port}->" in line)
    docker("kill", "--signal", "SIGUSR2", name)
    deadline, logs = time.monotonic() + timeout, ""
    while time.monotonic() < deadline:
        result = docker("logs", name, check=False, timeout=10)
        logs = result.stdout + result.stderr
        if "ATTACK done" in logs:
            break
        with suppress(Exception):
            workload.ready(port)  # any request makes a runtime thread enter a syscall
        time.sleep(0.2)
    return parse_attacks(logs.encode())


def timed_workload(image, command, workload, profile, log, iterations, rounds=3, **server_args):
    """Median seconds for the training workload: the serving cost a profile adds."""
    times = []
    for i in range(rounds):
        with server(image, command, workload, profile, log.with_suffix(f".{i}.log"), **server_args) as port:
            start = time.perf_counter()
            workload.train(port, iterations)
            times.append(time.perf_counter() - start)
    return sorted(times)[len(times) // 2]


def run_inprocess(image, command, workload, profile, log, shim, runtime_profile=None,
                  launcher=None, transition_syscall=None, allow_from={}):
    record = {"results": {}, "done": False, "error": None}
    trace = None
    if shim is None:  # static binary: injected by the launcher, which records when unconfined
        extra = ["-e", "SANDSMITH_TEST_ATTACKS=1"]
        trace = log.with_suffix(".trace.json") if runtime_profile is None else None
    else:
        extra = ["--mount", f"type=bind,source={shim},target={ATTACK_SHIM},readonly",
                 "-e", f"LD_PRELOAD={ATTACK_SHIM}"]
    try:
        # Readiness already crosses the transition, so the attack runs in runtime phase.
        with server(image, command, workload, profile, log, trace=trace, go_recorder=launcher,
                    transition_syscall=transition_syscall, runtime_profile=runtime_profile,
                    extra=extra, allow_from=allow_from) as port:
            record["results"], record["done"] = (trigger_attacks(port) if shim is not None
                                                 else inject_attacks(port, workload))
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        record["error"] = str(exc)
    if runtime_profile is not None:
        record["runtime_installations"] = log.read_text().count("SANDSMITH_RUNTIME_APPLIED pid=")
    return record


def attack_outcome(baseline, result):
    """Classify one (ret, errno) pair against the unconfined baseline."""
    if baseline is None:
        return "no_result"
    if baseline[0] < 0 and baseline[1] in DENIED:
        return "not_applicable"  # kernel permissions already stop it without seccomp
    if result is None:
        return "no_result"
    return "blocked" if result[0] < 0 and result[1] in DENIED else "allowed"


def inprocess_outcomes(baseline, record):
    outcomes = {name: attack_outcome(baseline["results"].get(name), record["results"].get(name))
                for name in ATTACKS + ATTACK_LIMITS}
    for name, prerequisite in ATTACK_DEPENDS.items():
        if outcomes[name] == "no_result" and outcomes[prerequisite] == "blocked":
            outcomes[name] = "blocked"  # the attack chain stopped one step earlier
    return outcomes


def inprocess_summary(baseline, record):
    outcomes = record["outcomes"]
    counted = [name for name in ATTACKS if outcomes[name] in ("blocked", "allowed")]
    blocked = [name for name in counted if outcomes[name] == "blocked"]
    return {
        "inprocess_blocked": len(blocked), "inprocess_eligible": len(counted),
        "inprocess_block_rate_pct": percentage(len(blocked), len(counted)),
        "inprocess_still_allowed": " ".join(name for name in counted if name not in blocked),
        "inprocess_limits_allowed": " ".join(name for name in ATTACK_LIMITS
                                             if outcomes[name] == "allowed"),
        "inprocess_status": ("baseline_failed" if not baseline["done"] else
                             "attack_failed" if not record["done"] else
                             "runtime_not_applied" if record.get("runtime_installations") == 0 else "ok"),
    }


def evaluate(image, command, workload, profile, directory, label, runtime_profile=None,
             launcher=None, transition_syscall=None, allow_from={}):
    if profile not in (None, "unconfined"):
        policy = json.loads(Path(profile).read_text())
        names = allowed_names(profile)
        if policy["defaultAction"] == "SCMP_ACT_ERRNO" and "exit_group" not in names:
            # A profile denying exit_group wedged runc init during a real run;
            # even Docker stop/rm could not finish. Record the preflight failure.
            reason = "ERRNO profile does not allow exit_group; runc init may fail to exit"
            return {
                "workload": {"startup_error": reason, "container_start_failed": True,
                             "cases": {test.__name__: {"passed": False, "error": reason}
                                       for test in workload.TESTS}},
                "probes": {name: {"outcome": "startup_failed", "reason": reason}
                           for name in PROBES},
                "skipped_reason": reason,
            }
    result = test_workload(image, command, workload, profile, directory / f"{label}-test.log",
                           runtime_profile, launcher, transition_syscall, allow_from)
    if result["container_start_failed"]:
        probes = {name: {"outcome": "startup_failed", "reason": result["startup_error"]}
                  for name in PROBES}
    else:
        probes = evaluate_probes(image, profile, runtime_profile, launcher)
    return {"workload": result, "probes": probes}


def percentage(numerator, denominator):
    return round(100 * numerator / denominator, 2) if denominator else None


def summarize(target, version, label, baseline, result, names, overhead=None):
    baseline_cases = baseline["workload"]["cases"]
    eligible = [name for name, case in baseline_cases.items() if case["passed"]]
    failed = sum(not result["workload"]["cases"][name]["passed"] for name in eligible)

    baseline_probes = baseline["probes"]
    eligible_probes = [name for name, probe in baseline_probes.items()
                       if probe["outcome"] == "allowed"]
    outcomes = [result["probes"][name]["outcome"] for name in eligible_probes]
    blocked = outcomes.count("blocked")
    unknown = sum(outcome not in ("allowed", "blocked") for outcome in outcomes)
    skipped = result.get("skipped_reason")
    installations = result["workload"].get("runtime_installations")
    return {
        "target": target, "version": version, "profile": label,
        "allowlist_size": len(names) if names is not None else None,
        "false_blocked_cases": failed if not skipped else None, "eligible_test_cases": len(eligible),
        "false_block_rate_pct": percentage(failed, len(eligible)) if not skipped else None,
        "attacks_blocked": blocked, "eligible_attacks": len(eligible_probes),
        "inconclusive_attacks": unknown,
        "attack_block_rate_pct": (
            percentage(blocked, len(eligible_probes)) if unknown < len(eligible_probes) else None
        ),
        "recording_overhead_pct": overhead,
        "startup_failed": result["workload"]["startup_error"] is not None,
        "runtime_installations": installations,
        "degradation_signals": degradation(baseline["workload"], result["workload"]),
        "status": ("launch_preflight_failed" if skipped else
                   "runtime_installation_failed" if result["workload"].get("runtime_error") else
                   "runtime_not_applied" if installations == 0 else
                   "ok" if len(eligible) == len(baseline_cases) else "baseline_test_failed"),
    }


def spoc_methods(args, target, version, image_id, command):
    """Load actual privileged recordings, never synthesize an SPO profile."""
    directory = args.spoc_recordings.resolve() / target / version
    selected = [("default", "spoc"), ("raw", "spoc-raw")]
    selected = [(variant, label) for variant, label in selected if variant in args.spoc_variants]
    methods, errors = [], []
    metadata = None

    def failure(label, status, error):
        return {"target": target, "version": version, "profile": label,
                "status": status, "error": str(error)}

    try:
        metadata = json.loads((directory / "metadata.json").read_text())
        identity = metadata["identity"]
        expected = {"target": target, "version": version, "image_id": image_id,
                    "command": command, "iterations": args.iterations,
                    "kernel": platform.release(), "architecture": platform.machine()}
        for key, value in expected.items():
            if identity.get(key) != value:
                raise ValueError(f"SPO recording {key} differs from this benchmark; rerun the recording")
        variants = metadata["variants"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return [], [failure(label, "profile_unavailable", exc) for _, label in selected], metadata

    for _, label in selected:
        recorded = variants.get(label, {})
        if recorded.get("status") != "ok":
            errors.append(failure(label, "recording_failed",
                                  recorded.get("error", "SPO recording has not completed")))
            continue
        try:
            path = directory / f"{label}.json"
            names = allowed_names(path)
            if not names or len(names) != recorded["allowlist_size"]:
                raise ValueError("SPO profile does not match its recorded metadata")
            digest = recorded.get("profile_sha256")
            if digest is not None and hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                raise ValueError("SPO profile checksum does not match its recording")
            overhead = recorded["recording_overhead_pct"]
            if not isinstance(overhead, (int, float)):
                raise ValueError("SPO recording overhead is unavailable")
            methods.append((label, path, names, overhead))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            errors.append(failure(label, "profile_unavailable", exc))
    return methods, errors, metadata


def run_target(target, version, args, directory):
    directory.mkdir(parents=True, exist_ok=True)
    image = image_name(target, version)
    if not args.skip_build:
        build(target, version, directory / "build.log")
    image_id = docker("image", "inspect", "--format", "{{.Id}}", image).stdout.strip()
    command = TARGETS[target]["command"]
    workload = get_workload(target)
    evaluation_workload = workload
    if getattr(args, "held_out_suite", "standard") == "extended":
        from workloads.extended import for_target
        evaluation_workload = for_target(target, workload, directory)
    baseline = evaluate(image, command, evaluation_workload, "unconfined", directory, "unconfined")
    dump_json(directory / "unconfined.json", baseline)
    launcher = args.go_recorder.resolve()
    transition = TARGETS[target]["transition_syscall"]
    allow_from = TARGETS[target].get("allow_from", {})  # only used with a runtime layer
    if getattr(args, "allow_from_file", None) is not None:  # e.g. `sandsmith recommend` output
        allow_from = dict(line.split()[1].split("=", 1) for line in args.allow_from_file.read_text().splitlines() if line.strip())
        allow_from = {function: names.split(",") for function, names in allow_from.items()}
    inprocess_baseline = None
    # Static Go binaries ignore LD_PRELOAD: the launcher injects their attacks over ptrace.
    shim = None if target in STATIC_TARGETS else getattr(args, "attack_shim", None)
    if args.inprocess:
        inprocess_baseline = run_inprocess(image, command, workload, "unconfined",
                                           directory / "unconfined-inprocess.log", shim,
                                           launcher=launcher if shim is None else None,
                                           transition_syscall=transition)
        dump_json(directory / "unconfined-inprocess.json", inprocess_baseline)
    rows, profiles = [], {}
    methods = []
    timings = {}
    spoc_metadata = None

    if "spoc" in args.methods:
        spoc_rows, spoc_errors, spoc_metadata = spoc_methods(args, target, version, image_id, command)
        methods.extend(spoc_rows)
        rows.extend(spoc_errors)
    if "default" in args.methods:
        names = allowed_names(args.builtin_default_json) if args.builtin_default_json else None
        methods.append(("RuntimeDefault", None, names, None))
    if args.default_profile:
        path = args.default_profile.resolve()
        methods.append(("RuntimeDefault-JSON", path, allowed_names(path), None))
    recorders = [method for method in ("strace", "go") if method in args.methods]
    go_summary = None
    if recorders:
        try:
            baseline_time = training(image, command, workload, args.iterations, directory, "unconfined")
            timings["unconfined"] = baseline_time
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
            baseline_time = None
            for method in recorders:
                rows.append({"target": target, "version": version,
                             "profile": "Go" if method == "go" else method,
                             "status": "recording_failed", "error": str(exc)})
        if baseline_time is not None:
            for method in recorders:
                label = "Go" if method == "go" else method
                try:
                    binary = args.go_recorder.resolve() if method == "go" else None
                    traced_time = training(image, command, workload, args.iterations, directory, method,
                                           go_recorder=binary,
                                           transition_syscall=TARGETS[target]["transition_syscall"])
                    path = directory / f"{method}.json"
                    if method == "strace":
                        names = trace_names(directory / "train.strace")
                        write_profile(path, names)
                    else:
                        trace = directory / "go-trace.json"
                        names = export_go_profile(binary, trace, path)
                        data = json.loads(trace.read_text())
                        go_summary = data["summary"]
                        if data["transition"]["observed"]:
                            export_go_profile(binary, trace, directory / "go-runtime.json", phase="runtime")
                    overhead = round(100 * (traced_time["workload_seconds"] /
                                            baseline_time["workload_seconds"] - 1), 2)
                    timings[method] = traced_time
                    methods.append((label, path, names, overhead))
                except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
                    rows.append({"target": target, "version": version, "profile": label,
                                 "status": "recording_failed", "error": str(exc)})
                    continue
                if args.with_spo_base:
                    compat_label = f"{label}-SPO-base"
                    try:
                        base_path = BENCH / "common" / "spo-base-syscalls.json"
                        compat_path = directory / f"{method}-spo-base.json"
                        if method == "strace":
                            base = json.loads(base_path.read_text())
                            combined = names | set(base["names"])
                            write_profile(compat_path, combined)
                        else:
                            combined = export_go_profile(binary, trace, compat_path, base=base_path)
                        methods.append((compat_label, compat_path, combined, overhead))
                    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
                        rows.append({"target": target, "version": version, "profile": compat_label,
                                     "status": "profile_unavailable", "error": str(exc)})

    runtime_profiles = {}
    runtime_templates = dict(args.runtime_profile)
    for label, template in args.profile:
        try:
            path = Path(template.format(target=target, version=version)).resolve()
            names = allowed_names(path)
            if label in runtime_templates:
                runtime_file = Path(runtime_templates[label].format(target=target, version=version)).resolve()
                runtime_names = allowed_names(runtime_file)
                if runtime_names is None:
                    raise ValueError("runtime profile needs an explicit allowlist")
                staged_runtime = directory / f"{label}-runtime-input.json"
                staged_runtime.write_bytes(runtime_file.read_bytes())
                staged_runtime.chmod(0o644)
                runtime_profiles[label] = (staged_runtime, runtime_names)
            methods.append((label, path, names, None))
        except (OSError, ValueError, KeyError) as exc:
            rows.append({"target": target, "version": version, "profile": label,
                         "status": "profile_unavailable", "error": str(exc)})

    for label, path, names, overhead in methods:
        print(f"  Evaluating {target}:{version} / {label}", flush=True)
        if names is not None:
            profiles[label] = sorted(names)
        runtime_path, runtime_names = runtime_profiles.get(label, (None, None))
        if runtime_names is not None:
            profiles[f"{label}-runtime"] = sorted(runtime_names)
        result = evaluate(image, command, evaluation_workload, path, directory, label,
                          runtime_profile=runtime_path,
                          launcher=args.go_recorder.resolve() if runtime_path is not None else None,
                          transition_syscall=TARGETS[target]["transition_syscall"],
                          allow_from=allow_from if runtime_path is not None else {})
        dump_json(directory / f"{label}-results.json", result)
        row = summarize(target, version, label, baseline, result, names, overhead)
        row["runtime_allowlist_size"] = len(runtime_names) if runtime_names is not None else None
        if args.runtime_overhead and runtime_path is not None and not result["workload"]["container_start_failed"]:
            if "unconfined_serving" not in timings:
                timings["unconfined_serving"] = timed_workload(image, command, workload, "unconfined",
                                                       directory / "unconfined-timing.log", args.iterations)
            enforced = timed_workload(image, command, workload, path, directory / f"{label}-timing.log", args.iterations,
                                      go_recorder=launcher, runtime_profile=runtime_path,
                                      transition_syscall=transition, allow_from=allow_from)
            row["runtime_overhead_pct"] = round(100 * (enforced / timings["unconfined_serving"] - 1), 2)
        if inprocess_baseline is not None and not result["workload"]["container_start_failed"]:
            record = run_inprocess(image, command, workload, path, directory / f"{label}-inprocess.log",
                                   shim, runtime_path,
                                   launcher if runtime_path is not None or shim is None else None, transition,
                                   allow_from if runtime_path is not None else {})
            record["outcomes"] = inprocess_outcomes(inprocess_baseline, record)
            dump_json(directory / f"{label}-inprocess.json", record)
            row.update(inprocess_summary(inprocess_baseline, record))
        rows.append(row)
    dump_json(directory / "metadata.json", {
        "image_id": image_id, "command": command, "iterations": args.iterations,
        "held_out_suite": getattr(args, "held_out_suite", "standard"),
        "training_timings": timings, "allowlists": profiles, "go_summary": go_summary,
        "spoc_recording": spoc_metadata,
    })
    return rows, profiles


def profile_arg(value):
    label, sep, path = value.partition("=")
    if not sep or not re.fullmatch(r"[A-Za-z0-9_-]+", label) or not path:
        raise argparse.ArgumentTypeError("expected LABEL=PATH (optional {target}, {version})")
    if label in {"strace", "strace-SPO-base", "Go", "Go-SPO-base", "RuntimeDefault", "RuntimeDefault-JSON", "unconfined"}:
        raise argparse.ArgumentTypeError("reserved profile label")
    return label, path


FIELDS = [
    "target", "version", "profile", "allowlist_size", "runtime_allowlist_size",
    "runtime_installations", "false_blocked_cases",
    "eligible_test_cases", "false_block_rate_pct", "attacks_blocked", "eligible_attacks",
    "inconclusive_attacks", "attack_block_rate_pct", "inprocess_blocked", "inprocess_eligible",
    "inprocess_block_rate_pct", "inprocess_still_allowed", "inprocess_limits_allowed",
    "inprocess_status", "recording_overhead_pct", "runtime_overhead_pct", "startup_failed", "status", "error",
    "degradation_signals",
]


def write_summary(directory, rows, diffs):
    dump_json(directory / "summary.json", rows)
    dump_json(directory / "version-diffs.json", diffs)
    with (directory / "summary.csv").open("w", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    columns = ["target", "version", "profile", "allowlist_size", "runtime_allowlist_size", "false_block_rate_pct",
               "attack_block_rate_pct", "inconclusive_attacks", "inprocess_block_rate_pct",
               "recording_overhead_pct",
               "startup_failed", "status", "degradation", "runtime_overhead_pct"]
    lines = ["| " + " | ".join(columns) + " |", "| " + " | ".join(["---"] * len(columns)) + " |"]
    for row in rows:
        values = [len(row.get("degradation_signals") or []) if key == "degradation" else row.get(key) for key in columns]
        lines.append("| " + " | ".join("N/A" if value is None else str(value)
                                      for value in values) + " |")
    table = "\n".join(lines) + "\n"
    (directory / "summary.md").write_text(table)
    return table


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=TARGETS, action="append")
    parser.add_argument("--versions", choices=["first", "both"], default="both")
    parser.add_argument("--methods", choices=["default", "strace", "go", "spoc"], nargs="*", default=["default", "strace"])
    parser.add_argument("--with-spo-base", action="store_true",
                        help="also evaluate recorder profiles union SPO's published OCI base syscalls")
    parser.add_argument("--spoc-recordings", type=Path, default=ROOT / "output" / "bench-spoc-recordings",
                        help="directory produced by the privileged bench/spoc_record.py stage")
    parser.add_argument("--spoc-variants", choices=["default", "raw"], nargs="+", default=["default", "raw"])
    parser.add_argument("--go-recorder", type=Path, default=ROOT / "output" / "sandsmith",
                        help="compiled standalone Go recorder used by the go method")
    parser.add_argument("--builtin-default-json", type=Path,
                        help="matching source JSON of the daemon's built-in profile, for name count only")
    parser.add_argument("--default-profile", type=Path,
                        help="also evaluate an explicit runtime-default JSON and count its declared names")
    parser.add_argument("--profile", type=profile_arg, action="append", default=[],
                        help="evaluate arbitrary Docker JSON, LABEL=path/{target}/{version}.json")
    parser.add_argument("--runtime-profile", type=profile_arg, action="append", default=[],
                        help="pair LABEL=runtime JSON with a --profile outer JSON; install at transition")
    parser.add_argument("--inprocess", action="store_true",
                        help="also attack from inside the serving process via a test-only LD_PRELOAD shim")
    parser.add_argument("--held-out-suite", choices=["standard", "extended"], default="standard",
                        help="use the independent extended workload on the original five targets")
    parser.add_argument("--runtime-overhead", action="store_true",
                        help="time the training workload with and without the runtime launcher (3 rounds, median)")
    parser.add_argument("--allow-from-file", type=Path,
                        help="replace the target's allow_from with --allow-from lines from `sandsmith recommend`")
    parser.add_argument("--iterations", type=int, default=50)
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--output", type=Path, default=ROOT / "output" / "bench")
    args = parser.parse_args()
    if args.held_out_suite == "extended":
        from workloads.extended import SUPPORTED_TARGETS
        if not set(args.target or DEFAULT_TARGETS) <= SUPPORTED_TARGETS:
            parser.error("extended suite is available for nginx, lighttpd, caddy, redis, memcached")
    if args.iterations <= 0:
        parser.error("--iterations must be positive")
    if args.with_spo_base and not ({"strace", "go"} & set(args.methods)):
        parser.error("--with-spo-base requires a recorder method")
    if ("go" in args.methods or args.runtime_profile) and not args.go_recorder.is_file():
        parser.error("--go-recorder must point to a compiled sandsmith binary")
    labels = [label for label, _ in args.profile]
    if len(labels) != len(set(labels)):
        parser.error("profile labels must be unique")
    if "spoc" in args.methods and {"spoc", "spoc-raw"}.intersection(labels):
        parser.error("spoc method labels must not duplicate an external --profile label")
    runtime_labels = [label for label, _ in args.runtime_profile]
    if len(runtime_labels) != len(set(runtime_labels)) or not set(runtime_labels) <= set(labels):
        parser.error("each --runtime-profile label must pair with one --profile")
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=True)
    environment = {
        "kernel": platform.release(), "architecture": platform.machine(),
        "docker": json.loads(docker("version", "--format", "{{json .Server}}").stdout),
    }
    if args.builtin_default_json:
        source = args.builtin_default_json.resolve()
        allowed_names(source)
        environment["builtin_default_profile_source"] = {
            "path": str(source), "sha256": hashlib.sha256(source.read_bytes()).hexdigest()
        }
    dump_json(args.output / "environment.json", environment)
    if not args.skip_build:
        with (args.output / "base-build.log").open("w") as log:
            subprocess.run(["docker", "build", "-t", "sandsmith-bench-base:1",
                            "-f", "bench/common/Dockerfile", "."], cwd=ROOT,
                           stdout=log, stderr=subprocess.STDOUT, check=True, timeout=1800)
    if args.inprocess:
        args.attack_shim = build_attack_shim(args.output)
    rows, diffs = [], []
    table = ""
    for target in args.target or DEFAULT_TARGETS:
        previous = {}
        for version in TARGETS[target]["versions"][:1 if args.versions == "first" else 2]:
            print(f"Benchmarking {target}:{version}", flush=True)
            try:
                target_rows, profiles = run_target(target, version, args, args.output / target / version)
                rows.extend(target_rows)
                for label, names in profiles.items():
                    if label in previous:
                        old_version, old_names = previous[label]
                        diffs.append({"target": target, "profile": label, "from": old_version,
                                      "to": version, "added": sorted(set(names) - set(old_names)),
                                      "removed": sorted(set(old_names) - set(names))})
                    previous[label] = (version, names)
            except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
                rows.append({"target": target, "version": version, "status": "benchmark_failed",
                             "error": str(exc)})
                print(f"  Failed: {exc}", flush=True)
            table = write_summary(args.output, rows, diffs)
    print(table)
    return int(any(row["status"] != "ok" for row in rows))


if __name__ == "__main__":
    raise SystemExit(main())
