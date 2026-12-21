"""Regression tests for profile parsing and conservative benchmark accounting."""
import http.client
import json
import hashlib
import platform
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from types import SimpleNamespace

from workloads import http as http_workload
from benchmark import allowed_names, probe_outcome, summarize, trace_names, write_profile, spoc_methods
from benchmark import attack_outcome, inprocess_outcomes, inprocess_summary, parse_attacks
from benchmark import degradation, warning_lines
import errno
from spoc_record import container_command
from kubescape_record import container_profile, fixture_options, pod_manifest


class BenchmarkTests(unittest.TestCase):
    def test_kubescape_pod_carries_fixture_env_and_files(self):
        with tempfile.TemporaryDirectory() as root:
            config = Path(root) / "haproxy.cfg"
            config.write_text("global\n")
            env, files = fixture_options(("-e", "BENCH_ORIGIN_A=172.17.0.1:9", "--mount",
                                          f"type=bind,source={config},target=/bench/haproxy.cfg,readonly"))
        self.assertEqual(env, [{"name": "BENCH_ORIGIN_A", "value": "172.17.0.1:9"}])
        self.assertEqual(files, {"/bench/haproxy.cfg": "global\n"})
        spec = json.loads(pod_manifest("p", "image", ["haproxy"], 30080, env, files))["spec"]
        self.assertEqual(spec["volumes"], [{"name": "fixture", "configMap": {"name": "p"}}])
        self.assertEqual(spec["containers"][0]["volumeMounts"][0]["mountPath"], "/bench/haproxy.cfg")
        self.assertEqual(json.loads(pod_manifest("p", "image", ["nginx"], 30080))["spec"]["volumes"], [])

    def test_kubescape_fetches_full_profile_after_compact_list(self):
        def profile(name, timestamp, syscalls):
            return {"metadata": {"name": name, "creationTimestamp": timestamp,
                                 "labels": {"kubescape.io/workload-name": "test-pod"}},
                    "spec": {"syscalls": syscalls}}

        previous = profile("old", "2026-12-20T00:00:00Z", None)
        compact = profile("new", "2026-12-20T00:10:00Z", None)
        full = profile("new", "2026-12-20T00:10:00Z", ["read", "write"])
        with patch("kubescape_record.kubectl", side_effect=[
            json.dumps({"items": [previous, compact]}), json.dumps(full)
        ]) as kubectl:
            self.assertEqual(container_profile("test-pod", "2026-12-20T00:05:00Z"), full)
            kubectl.assert_called_with("get", "containerprofile", "new", "-n", "default",
                                       "-o", "json", "--ignore-not-found")

    def test_degradation_reports_denials_and_only_new_warnings(self):
        baseline_log = "2026-12-20 10:00:01 [1] WARNING: disk is slow\nready\n"
        confined_log = ("SANDSMITH_RUNTIME_DENIED syscall=truncate errno=1\n"
                        "2026-12-20 11:22:33 [9] WARNING: disk is slow\n"
                        "2026-12-20 11:22:34 [9] WARNING: could not truncate file \"base/5/1\"\n"
                        "sandsmith: launcher noise is not service output\n")
        baseline = {"warnings": warning_lines(baseline_log), "denied_syscalls": []}
        confined = {"warnings": warning_lines(confined_log), "denied_syscalls": ["truncate"]}
        signals = degradation(baseline, confined)
        self.assertEqual(signals[0], "denied:truncate")
        self.assertEqual(len(signals), 2)  # the masked "disk is slow" line matches the baseline
        self.assertIn("could not truncate", signals[1])

    def test_strace_parser_counts_syscall_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "train.strace"
            path.write_text(
                "10    execve(\"/bin/true\", [], []) = 0\n"
                " > /lib/libc.so.6(openat+0x10) [0x123]\n"
                "10    read(3,  <unfinished ...>\n"
                "11    write(1, \"x\", 1) = 1\n"
                "10    <... read resumed>\"x\", 1) = 1\n"
                "10    read(3, \"\", 1) = 0\n"
            )
            names = trace_names(path)
            self.assertEqual(names, {"execve", "read", "write"})
            profile = Path(directory) / "profile.json"
            write_profile(profile, names)
            self.assertEqual(allowed_names(profile), names)

    def test_allowlist_counts_distinct_names_and_handles_permissive_defaults(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.json"
            profile = {"defaultAction": "SCMP_ACT_ERRNO", "syscalls": [
                {"action": "SCMP_ACT_ALLOW", "names": ["read", "write"]},
                {"action": "SCMP_ACT_ALLOW", "names": ["read"]},
                {"action": "SCMP_ACT_ERRNO", "names": ["mount"]},
            ]}
            path.write_text(json.dumps(profile))
            self.assertEqual(allowed_names(path), {"read", "write"})
            profile["defaultAction"] = "SCMP_ACT_LOG"
            path.write_text(json.dumps(profile))
            self.assertIsNone(allowed_names(path))

    def test_attack_startup_failure_cannot_count_as_interception(self):
        baseline = {
            "workload": {"cases": {"normal": {"passed": True}}},
            "probes": {"execve": {"outcome": "allowed"}},
        }
        result = {
            "workload": {"startup_error": "OCI startup failed",
                         "cases": {"normal": {"passed": False}}},
            "probes": {"execve": {"outcome": "startup_failed"}},
        }
        row = summarize("nginx", "1", "strace", baseline, result, {"read"})
        self.assertEqual(row["false_block_rate_pct"], 100)
        self.assertEqual(row["inconclusive_attacks"], 1)
        self.assertIsNone(row["attack_block_rate_pct"])

    def test_incomplete_http_response_is_a_functional_failure(self):
        with patch("workloads.http.http.client.HTTPConnection") as connection:
            response = connection.return_value.getresponse.return_value
            response.status = 206
            response.read.side_effect = http.client.IncompleteRead(b"", 8)
            with self.assertRaisesRegex(RuntimeError, "HTTP response was incomplete"):
                http_workload.request(8080, "GET", "/held-out.txt")

    def test_spoc_recording_import_uses_real_profile_and_metadata(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root) / "nginx" / "1"
            directory.mkdir(parents=True)
            path = directory / "spoc.json"
            write_profile(path, {"read", "write", "exit_group"})
            command = ["/usr/bin/nginx"]
            metadata = {
                "identity": {"target": "nginx", "version": "1", "image_id": "sha256:image",
                             "command": command, "iterations": 50, "kernel": platform.release(),
                             "architecture": platform.machine()},
                "variants": {
                    "spoc": {"status": "ok", "allowlist_size": 3, "recording_overhead_pct": 12.5,
                             "profile_sha256": hashlib.sha256(path.read_bytes()).hexdigest()},
                    "spoc-raw": {"status": "recording_failed", "error": "recorder failed"},
                },
            }
            (directory / "metadata.json").write_text(json.dumps(metadata))
            args = SimpleNamespace(spoc_recordings=Path(root), spoc_variants=["default", "raw"], iterations=50)
            methods, failures, _ = spoc_methods(args, "nginx", "1", "sha256:image", command)
            self.assertEqual(methods, [("spoc", path, {"read", "write", "exit_group"}, 12.5)])
            self.assertEqual(failures[0]["status"], "recording_failed")
            self.assertEqual(failures[0]["profile"], "spoc-raw")
            # A stale image or altered profile cannot silently become a comparison row.
            methods, failures, _ = spoc_methods(args, "nginx", "1", "sha256:new", command)
            self.assertEqual(methods, [])
            self.assertEqual(len(failures), 2)
            write_profile(path, {"read", "write", "execve"})
            methods, failures, _ = spoc_methods(args, "nginx", "1", "sha256:image", command)
            self.assertEqual(methods, [])
            self.assertIn("checksum", failures[0]["error"])

    def test_spoc_command_drops_target_privileges_and_preserves_args(self):
        target = ["/usr/local/bin/redis-server", "--save", ""]
        default = container_command("test", "image", "/tmp/spoc", target, "default")
        raw = container_command("test", "image", "/tmp/spoc", target, "raw")
        self.assertIn("--pid=host", default)
        self.assertIn("SUDO_UID=65534", default)
        self.assertIn("--security-opt=no-new-privileges", default)
        self.assertNotIn("--privileged", default)
        self.assertNotIn("--no-base-syscalls", default)
        self.assertIn("--no-base-syscalls", raw)
        self.assertEqual(raw[-len(target):], target)
        wrapped = container_command("test", "image", "/tmp/spoc", target, "default",
                                    ["--mount", "type=bind,source=/c,target=/bench/c"], "/tmp")
        self.assertLess(wrapped.index("--mount", wrapped.index("--cap-add")), wrapped.index("image"))
        self.assertEqual(wrapped[-len(target) - 2:], ["/usr/bin/env", "HOME=/tmp", *target])

    def test_mount_errno_and_tcp_connect_errno_are_observed(self):
        self.assertEqual(probe_outcome("mount", {
            "stdout": "PROBE_READY\nMOUNT_ERRNO=2\nMOUNT_NOT_SECCOMP_BLOCKED\n",
            "exit_code": 0,
        }), "allowed")
        self.assertEqual(probe_outcome("mount", {
            "stdout": "PROBE_READY\nMOUNT_ERRNO=1\nMOUNT_NOT_SECCOMP_BLOCKED\n",
            "exit_code": 0,
        }), "blocked")
        self.assertEqual(probe_outcome("network", {
            "stdout": "PROBE_READY\nCONNECT_ERRNO=1\nNETWORK_ALLOWED\n",
            "exit_code": 0,
        }), "blocked")


    def test_inprocess_attack_needs_seccomp_evidence(self):
        enoent, eperm = (-1, errno.ENOENT), (-1, errno.EPERM)
        self.assertEqual(attack_outcome(enoent, eperm), "blocked")
        self.assertEqual(attack_outcome(enoent, enoent), "allowed")
        self.assertEqual(attack_outcome((0, 0), (0, 0)), "allowed")
        # Kernel permissions already deny it without seccomp: not seccomp's credit.
        self.assertEqual(attack_outcome(eperm, eperm), "not_applicable")
        # A worker that died or never answered is not an interception.
        self.assertEqual(attack_outcome(enoent, None), "no_result")

    def test_inprocess_parsing_chains_and_summary(self):
        self.assertEqual(parse_attacks(b"ATTACK clone ret=-1 errno=1\nATTACK done\n"),
                         ({"clone": (-1, 1)}, True))
        baseline = {"done": True, "results": {"socket_inet": (3, 0), "connect": (-1, errno.ECONNREFUSED),
                                              "open_sensitive": (4, 0)}}
        record = {"done": True, "results": {"socket_inet": (-1, errno.EPERM), "open_sensitive": (4, 0)},
                  "runtime_installations": 1}
        record["outcomes"] = inprocess_outcomes(baseline, record)
        self.assertEqual(record["outcomes"]["connect"], "blocked")  # socket was already denied
        row = inprocess_summary(baseline, record)
        self.assertEqual((row["inprocess_blocked"], row["inprocess_eligible"]), (2, 2))
        self.assertEqual(row["inprocess_limits_allowed"], "open_sensitive")
        self.assertEqual(row["inprocess_status"], "ok")


if __name__ == "__main__":
    unittest.main()
