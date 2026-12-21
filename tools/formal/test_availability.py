"""Availability regression tests using real Go-generated runtime filters."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from formal.availability import failed, verify
from formal.generator import filter_data
from formal.requirements import from_contract, from_static, from_trace
from formal.seccomp import ROOT


def allow(*names, args=None):
    rule = {"names": list(names), "action": "SCMP_ACT_ALLOW"}
    if args is not None:
        rule["args"] = args
    return rule


def profile(*rules, **extensions):
    return {"defaultAction": "SCMP_ACT_ERRNO", "defaultErrnoRet": 1,
            "architectures": ["SCMP_ARCH_X86_64"], "syscalls": list(rules), **extensions}


def eq(index, value):
    return {"index": index, "op": "SCMP_CMP_EQ", "value": value}


def mask(index, value, two):
    return {"index": index, "op": "SCMP_CMP_MASKED_EQ", "value": value, "valueTwo": two}


class AvailabilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.path = Path(cls.temp.name)
        cls.bpf = os.environ.get("SANDSMITH_BPF_TOOL")
        if not cls.bpf:
            cls.bpf = cls.path / "filter-bpf"
            subprocess.run(["go", "build", "-o", str(cls.bpf), "./tools/filter-bpf"], cwd=ROOT, check=True)

    def generate(self, runtime, transition=None, allow_from=None):
        path = self.path / "runtime.json"
        path.write_text(json.dumps(runtime))
        return filter_data(path, self.bpf, transition, any("clone" in names for names in (allow_from or {}).values()))

    def contract(self, runtime, outer, contract, transition=None, allow_from=None):
        data = self.generate(runtime, transition, allow_from)
        requirements = from_contract(contract, data["syscalls"], "contract.json")
        return verify(data, outer, runtime, requirements, allow_from, transition)

    def test_outer_and_supervisor_block_distinct_required_calls(self):
        runtime = profile(allow("read", "write"))
        outer = profile(allow("read", "fsync"))
        report = self.contract(runtime, outer, {"syscalls": [
            {"name": "read", "phase": "runtime"}, {"name": "write", "phase": "runtime"},
            {"name": "fsync", "phase": "runtime"}, {"name": "fsync", "phase": "init"}]})
        self.assertEqual([r["status"] for r in report["results"]], ["allowed", "blocked", "blocked", "allowed"])
        self.assertEqual(report["results"][1]["witness"]["layers"], ["oci"])
        self.assertEqual(report["results"][2]["witness"]["layers"], ["supervisor"])
        self.assertTrue(failed(report))

    def test_argument_denial_even_when_syscall_name_allowed(self):
        runtime = profile(allow("read"), allow("socket", args=[eq(0, 2), mask(1, 15, 1), eq(2, 6)]))
        outer = profile(allow("read", "socket"))
        report = self.contract(runtime, outer, {"syscalls": [
            {"name": "socket", "phase": "runtime", "args": [eq(0, 2), mask(1, 15, 1), eq(2, 0)]},
            {"name": "socket", "phase": "runtime", "args": [eq(0, 2), mask(1, 15, 2), eq(2, 17)]},
            {"name": "socket", "phase": "runtime", "args": [eq(0, 2)]}]})
        self.assertEqual([r["status"] for r in report["results"]], ["allowed", "blocked", "conditional"])
        self.assertEqual(report["results"][1]["witness"]["layers"], ["supervisor"])
        self.assertEqual(int(report["results"][1]["witness"]["arguments"][2], 16), 17)

    def test_whiteout_guard(self):
        runtime = profile(allow("renameat2"))
        report = self.contract(runtime, runtime, {"syscalls": [
            {"name": "renameat2", "phase": "runtime", "args": [eq(4, 1)]},
            {"name": "renameat2", "phase": "runtime", "args": [eq(4, 4)]},
            {"name": "renameat2", "phase": "init", "args": [eq(4, 4)]}]})
        self.assertEqual([r["status"] for r in report["results"]], ["allowed", "blocked", "allowed"])

    def test_fork_filter_and_caller_jit_exceptions(self):
        runtime = profile(allow("clone", "mmap"))
        outer = profile(allow("clone", "mmap"))
        requirements = {"syscalls": [
            {"name": "clone", "phase": "runtime", "args": [eq(0, 17)], "caller": "save"},
            {"name": "clone", "phase": "runtime", "args": [eq(0, 17)], "caller": "other"},
            {"name": "mmap", "phase": "runtime", "args": [mask(2, 4, 4)], "jit": True},
            {"name": "mmap", "phase": "runtime", "args": [mask(2, 4, 4)]}]}
        report = self.contract(runtime, outer, requirements, allow_from={"save": ["clone"]})
        self.assertEqual([r["status"] for r in report["results"]], ["allowed", "blocked", "allowed", "blocked"])
        report = self.contract(runtime, outer, {"syscalls": requirements["syscalls"][:1]})
        self.assertEqual(report["results"][0]["witness"]["layers"], ["fork-filter"])

    def test_transition_call_is_judged_in_runtime(self):
        runtime = profile(allow("read"))
        outer = profile(allow("read", "accept4"))
        report = self.contract(runtime, outer, {"syscalls": [{"name": "accept4", "phase": "init"}]}, transition="accept4")
        self.assertEqual(report["results"][0]["status"], "blocked")
        self.assertEqual(report["results"][0]["witness"]["effective_phase"], "runtime")

    def test_trace_partial_and_fallback_are_not_definite_denial(self):
        runtime = profile(allow("read", "mmap", "clone"))
        outer = profile(allow("read", "mmap", "clone", "clone3"))
        data = self.generate(runtime)
        ids = data["syscalls"]
        trace = {"arch": "x86_64", "events": [
            {"phase": "runtime", "syscall_id": ids["read"], "count": 5},
            {"phase": "runtime", "syscall_id": ids["mmap"]},
            {"phase": "init", "syscall_id": ids["clone3"]}]}
        report = verify(data, outer, runtime, from_trace(trace, ids, "raw.json"))
        self.assertEqual(report["summary"], {"fallback": 1, "allowed": 1, "conditional": 1})
        self.assertFalse(failed(report))
        self.assertTrue(failed(report, strict=True))
        explicit = self.contract(runtime, outer, {"syscalls": [{"name": "clone3", "phase": "init"}]})
        self.assertEqual(explicit["results"][0]["status"], "blocked")

    def test_each_recorded_socket_kind_is_checked(self):
        runtime = profile(allow("read"), allow("socket", args=[eq(0, 2), mask(1, 15, 1), eq(2, 6)]))
        outer = profile(allow("socket"))
        data = self.generate(runtime)
        trace = {"arch": "x86_64", "events": [{"phase": "runtime", "syscall_id": data["syscalls"]["socket"], "count": 3}],
                 "runtime_sockets": [{"family": 2, "type": 1, "protocol": 0}, {"family": 2, "type": 2, "protocol": 0}]}
        report = verify(data, outer, runtime, from_trace(trace, data["syscalls"], "trace.json"))
        self.assertEqual(report["summary"], {"allowed": 1, "blocked": 1})
        self.assertTrue(failed(report))

    def test_normalized_protocol_does_not_claim_both_forms_were_observed(self):
        runtime = profile(allow("read"), allow("socket", args=[eq(0, 2), mask(1, 15, 1), eq(2, 6)]))
        outer = profile(allow("socket", args=[eq(2, 6)]))
        data = self.generate(runtime)
        trace = {"arch": "x86_64", "events": [{"phase": "runtime", "syscall_id": data["syscalls"]["socket"]}],
                 "runtime_sockets": [{"family": 2, "type": 1, "protocol": 0}]}
        report = verify(data, outer, runtime, from_trace(trace, data["syscalls"], "trace.json"))
        self.assertEqual(report["summary"], {"conditional": 1})
        self.assertFalse(failed(report))

    def test_landlock_missing_port_and_path(self):
        runtime = profile(allow("read"), sandsmith_landlock_net={"connect": [80]},
                          sandsmith_landlock_paths={"write": ["/data/a"], "read": ["/etc"]})
        outer = profile(allow("read"))
        report = self.contract(runtime, outer, {"tcp": [{"direction": "connect", "port": 443}, {"direction": "connect", "port": 80}],
                                               "paths": [{"right": "read", "path": "/etc/config"}, {"right": "write", "path": "/data/ab"}]})
        self.assertEqual([r["status"] for r in report["results"]], ["blocked", "allowed", "allowed", "blocked"])
        self.assertEqual(report["results"][0]["witness"]["layers"], ["landlock-net"])
        self.assertEqual(report["results"][3]["witness"]["layers"], ["landlock-path"])

    def test_static_and_empty_domain(self):
        runtime = profile(allow("read"))
        outer = profile(allow("read", "fsync"))
        data = self.generate(runtime)
        report = verify(data, outer, runtime, from_static("read\nfsync\n", data["syscalls"], "syspart.txt"))
        self.assertEqual(report["summary"], {"blocked": 1, "allowed": 1})
        self.assertFalse(failed(report))
        self.assertTrue(failed(report, strict=True))
        exported = verify(data, outer, runtime, from_static('{"names": ["read", "fsync"]}', data["syscalls"], "syspart.json"))
        self.assertEqual(exported["summary"], report["summary"])
        bad = self.contract(runtime, outer, {"syscalls": [{"name": "read", "phase": "runtime", "args": [eq(0, 1), eq(0, 2)]}]})
        self.assertEqual(bad["results"][0]["status"], "invalid")
        self.assertTrue(failed(bad, report_only=True))

    def test_completed_scalar_evidence_excludes_failed_attempts_from_success_contract(self):
        runtime = profile(allow("mmap"))
        outer = profile(allow("mmap", "clone3"))
        data = self.generate(runtime)
        ids = data["syscalls"]
        trace = {"arch": "x86_64", "events": [
            {"phase": "runtime", "syscall_id": ids["mmap"], "count": 2},
            {"phase": "init", "syscall_id": ids["clone3"], "count": 1}],
            "scalar_observations": [
                {"phase":"runtime", "syscall_id":ids["mmap"], "syscall_name":"mmap", "arguments":[{"index":2,"value":3}], "success":True,"count":1},
                {"phase":"runtime", "syscall_id":ids["mmap"], "syscall_name":"mmap", "arguments":[{"index":2,"value":4}], "success":False,"errno":1,"count":1},
                {"phase":"init", "syscall_id":ids["clone3"], "syscall_name":"clone3", "arguments":[], "success":True,"count":1}]}
        report=verify(data,outer,runtime,from_trace(trace,ids,"scalar.json"))
        self.assertEqual([(r["evidence"],r["status"]) for r in report["results"]],
                         [("observed-success","allowed"),("failed-attempt","conditional"),("observed-success","blocked")])
        self.assertTrue(failed(report))
        trace["scalar_observations"][0]["count"]=3
        with self.assertRaises(ValueError):from_trace(trace,ids,"invalid.json")

    def test_cli_reports_and_exit_codes(self):
        runtime = profile(allow("read"))
        self.generate(runtime)
        outer_path = self.path / "container.json"
        outer_path.write_text(json.dumps(profile(allow("read", "write"))))
        contract = self.path / "requirements.json"
        contract.write_text(json.dumps({"syscalls": [{"name": "write", "phase": "runtime"}]}))
        command = [sys.executable, str(ROOT / "tools/verify_availability.py"), "--runtime-profile", str(self.path / "runtime.json"),
                   "--container-profile", str(outer_path), "--requirements", str(contract), "--format", "json", "--bpf-tool", str(Path(self.bpf).resolve())]
        result = subprocess.run(command, capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)["summary"], {"blocked": 1})
        result = subprocess.run(command + ["--report-only"], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(result.returncode, 0, result.stderr)
