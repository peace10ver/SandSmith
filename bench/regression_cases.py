#!/usr/bin/env python3
"""Reproduce version-specific syscall regressions and compare actual Go traces."""

import argparse
import io
import json
import os
import subprocess
import tarfile
import uuid
from pathlib import Path

from benchmark import ROOT, BENCH, allowed_names, dump_json, write_profile

# Registry digests pin the actual images used for the reproduction.
CASES = {
    "clone3": {
        "issue": "https://github.com/moby/moby/issues/42680",
        "images": [
            "python:3.11.9-slim-bullseye@sha256:fe8df05de0fe659668a0b6fa204c652092e3e96832a9c7d6f8cc1e0e03e663d8",
            "python:3.11.9-slim-bookworm@sha256:8fb099199b9f2d70342674bd9dbccd3ed03a258f26bbd1d556822c6dfc60c317",
        ],
        "command": ["/usr/local/bin/python3", "-c",
                    "import threading; out=[]; t=threading.Thread(target=lambda: out.append(42)); "
                    "t.start(); t.join(); assert out==[42]; print('REGRESSION_OK')"],
    },
    "fchmodat2": {
        "build": "bench/regression/Dockerfile.tar",
        "issue": "https://github.com/docker-library/official-images/issues/16829",
        "images": [
            "alpine:3.19.1@sha256:c5b1261d6d3e43071626931fc004f70149baeba2c8ec672bd4f27761f8e1ad6b",
            "alpine:3.20.0@sha256:77726ef6b57ddf65bb551896826ec38bc3e53f75cdde31354fbffb4f25238ebd",
        ],
        "command": ["/bin/sh", "-ec",
                    "mkdir /tmp/extract; tar -xzf /fixture/archive.tar.gz -C /tmp/extract; "
                    'test "$(cat /tmp/extract/item)" = payload; '
                    'test "$(stat -c %a /tmp/extract/item)" = 640; '
                    'test "$(readlink /tmp/extract/link)" = item; echo REGRESSION_OK'],
    },
    "close_range": {
        "build": "bench/regression/Dockerfile.glib",
        "issue": "https://github.com/moby/moby/issues/43595",
        "images": [
            "debian:bullseye-20240130-slim@sha256:8481471cacd29779e7b6fe64a891f4b6771d8c3c7e57bb410542a3db10d1897a",
            "debian:12.9-slim@sha256:12c396bd585df7ec21d5679bb6a83d4878bc4415ce926c9e5ea6426d23c60bdc",
        ],
        "command": ["/usr/local/bin/glib-spawn"],
    },
    "pwritev2": {
        "issue": "https://github.com/nginx/docker-nginx/issues/1059",
        "images": [
            "nginx:1.31.2-alpine@sha256:54f2a904c251d5a34adf545a72d32515a15e08418dae0266e23be2e18c66fefa",
            "nginx:1.31.3-alpine@sha256:4a73073bd557c65b759505da037898b61f1be6cbcc3c2c3aeac22d2a470c1752",
        ],
        "command": ["/bin/sh", "-ec",
                    "nginx -c /fixture/nginx.conf; "
                    "for i in 1 2 3 4 5; do test -s /tmp/nginx.pid && break; sleep 0.1; done; "
                    "test -s /tmp/nginx.pid; nginx -c /fixture/nginx.conf -s stop; echo REGRESSION_OK"],
    },

}


def run(command, log):
    try:
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired as exc:
        name = command[command.index("--name") + 1]
        subprocess.run(["docker", "rm", "-f", name], cwd=ROOT,
                       capture_output=True, check=False, timeout=15)
        log.write_text(str(exc))
        return {"exit_code": None, "oracle_passed": False, "error": "container timeout"}
    log.write_text(result.stdout + result.stderr)
    return {"exit_code": result.returncode, "oracle_passed": result.returncode == 0 and
            "REGRESSION_OK" in result.stdout.splitlines()}


def container(image, fixture, binary, profile, command, result_directory=None):
    args = ["docker", "run", "--rm", "--name", f"sandsmith-regression-{uuid.uuid4().hex[:12]}", "--network=none",
            "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--user", f"{os.getuid()}:{os.getgid()}",
            "--security-opt", f"seccomp={profile}",
            "--mount", f"type=bind,source={fixture},target=/fixture,readonly",
            "--mount", f"type=bind,source={binary},target=/sandsmith,readonly",
            "--entrypoint", ""]
    if result_directory:
        args += ["--mount", f"type=bind,source={result_directory},target=/results"]
    return [*args, image, *command]


def create_fixture(directory):
    directory.mkdir(exist_ok=True)
    (directory / "nginx.conf").write_text(
        "pid /tmp/nginx.pid; error_log stderr; worker_processes 1; events {} "
        "http { access_log off; client_body_temp_path /tmp/nginx-client; "
        "proxy_temp_path /tmp/nginx-proxy; fastcgi_temp_path /tmp/nginx-fastcgi; "
        "uwsgi_temp_path /tmp/nginx-uwsgi; scgi_temp_path /tmp/nginx-scgi; "
        "server { listen 8080; return 200 'ok'; } }\n")
    with tarfile.open(directory / "archive.tar.gz", "w:gz") as archive:
        data = b"payload\n"
        info = tarfile.TarInfo("item")
        info.mode = 0o640
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
        link = tarfile.TarInfo("link")
        link.type = tarfile.SYMTYPE
        link.linkname = "item"
        archive.addfile(link)


def errno_profile(syscall, errno_value, path):
    # Minimal equivalent of the historical denial for this syscall. All other
    # calls are left unaffected to attribute a failure to this particular rule.
    dump_json(path, {
        "defaultAction": "SCMP_ACT_ALLOW",
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": [{"names": [syscall], "action": "SCMP_ACT_ERRNO", "errnoRet": errno_value}],
    })


def evaluate_case(name, case, output, binary):
    directory = output / name
    directory.mkdir(parents=True, exist_ok=True)
    fixture = directory / "fixture"
    create_fixture(fixture)
    profiles = {}
    runs = {}
    base_names = set(json.loads((BENCH / "common/spo-base-syscalls.json").read_text())["names"])

    images = {}
    for version, source_image in zip(("base", "head"), case["images"]):
        work = directory / version
        work.mkdir(exist_ok=True)
        pull = subprocess.run(["docker", "pull", source_image], cwd=ROOT, capture_output=True, text=True, timeout=180)
        if pull.returncode:
            raise RuntimeError(pull.stderr.strip() or pull.stdout.strip())
        image = source_image
        if case.get("build"):
            image = f"sandsmith-regression-{name}-{version}:1"
            with (work / "build.log").open("w") as log:
                subprocess.run(["docker", "build", "-t", image, "-f", case["build"],
                                "--build-arg", f"BASE_IMAGE={source_image}", "."],
                               cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=600)
        images[version] = image
        image_details = subprocess.check_output(["docker", "image", "inspect", image], text=True)
        dump_json(work / "image.json", json.loads(image_details)[0])
        if name == "close_range":
            versions = subprocess.check_output(["docker", "run", "--rm", "--entrypoint", "cat", image,
                                                "/glib-versions.txt"], text=True)
            (work / "packages.txt").write_text(versions)

        command = container(image, fixture, binary, "unconfined", case["command"])
        runs[version] = {"unconfined": run(command, work / "unconfined.log")}
        trace = work / "trace.json"
        trace_command = ["/sandsmith", "record", "--output", "/results/raw.json",
                         "--explained-output", "/results/trace.json",
                         "--profile-output", "/results/recorded-profile.json", "--", *case["command"]]
        result = run(container(image, fixture, binary, "unconfined", trace_command, work),
                     work / "record.log")
        runs[version]["record"] = result
        if not result["oracle_passed"] or not trace.is_file():
            return {"case": name, "issue": case["issue"], "runs": runs, "status": "recording_failed"}
        # Use the same OCI bootstrap names as the service benchmark.
        names = allowed_names(work / "recorded-profile.json")
        path = work / "profile.json"
        write_profile(path, names | base_names)
        profiles[version] = path

    diff_path = directory / "diff.json"
    diff = subprocess.run([str(binary), "diff", "--base", str(directory / "base/trace.json"),
                           "--head", str(directory / "head/trace.json"), "--format", "json",
                           "--output", str(diff_path)], cwd=ROOT, capture_output=True, text=True, timeout=30)
    if diff.returncode:
        raise RuntimeError(diff.stderr)
    subprocess.run([str(binary), "diff", "--base", str(directory / "base/trace.json"),
                    "--head", str(directory / "head/trace.json"),
                    "--output", str(directory / "diff.md")], cwd=ROOT, check=True, timeout=30)
    added = [item["syscall"] for item in json.loads(diff_path.read_text())["added"]]
    historical = directory / "historical-eperm.json"
    fallback = directory / "fallback-enosys.json"
    errno_profile(name, 1, historical)
    errno_profile(name, 38, fallback)

    for version, image in images.items():
        for policy, path in (("historical_eperm", historical), ("fallback_enosys", fallback),
                             ("base_learned", profiles["base"]), ("head_learned", profiles["head"])):
            runs[version][policy] = run(container(image, fixture, binary, str(path), case["command"]),
                                        directory / version / f"{policy}.log")
    base, head = runs["base"], runs["head"]
    reproduced = (base["historical_eperm"]["oracle_passed"] and not head["historical_eperm"]["oracle_passed"]
                  and head["unconfined"]["oracle_passed"])
    return {"case": name, "issue": case["issue"], "images": case["images"], "added_syscalls": added,
            "target_syscall_added": name in added, "historical_reproduced": reproduced,
            "learned_regression": (base["base_learned"]["oracle_passed"] and
                                   not head["base_learned"]["oracle_passed"]),
            "updated_profile_passed": head["head_learned"]["oracle_passed"],
            "runs": runs, "status": "ok"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=CASES, action="append")
    parser.add_argument("--output", type=Path, default=ROOT / "output/bench-regressions")
    parser.add_argument("--binary", type=Path, default=ROOT / "output/sandsmith")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    binary = args.binary.resolve()
    results = []
    for name in args.case or CASES:
        print(f"Reproducing {name}", flush=True)
        try:
            result = evaluate_case(name, CASES[name], output, binary)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            result = {"case": name, "status": "failed", "error": str(exc)}
        results.append(result)
        dump_json(output / "summary.json", results)
        print(json.dumps({key: value for key, value in result.items() if key != "runs"}), flush=True)
    return int(any(result["status"] != "ok" for result in results))


if __name__ == "__main__":
    raise SystemExit(main())
