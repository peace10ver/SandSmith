"""Regression and negative tests against the real Go-generated cBPF."""
import base64
import copy
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

import z3

from formal.capability import compare_landlock
from formal.filter import verify as verify_filter
from formal.generator import filter_data
from formal.phase import audit_preconditions, counterexample, verify_identity, verify_protocol
from formal.refinement import compare
from formal.seccomp import ALLOW, ENOSYS, EPERM, KILL, NOTIFY, ROOT, stack
from formal.stack import verify as verify_stack


def rule(*names, args=None):
    result = {"names": list(names), "action": "SCMP_ACT_ALLOW"}
    if args is not None:
        result["args"] = args
    return result


def socket_rule(family, typ=None, protocol=None):
    args = [{"index": 0, "op": "SCMP_CMP_EQ", "value": family}]
    if typ is not None:
        args.append({"index": 1, "op": "SCMP_CMP_MASKED_EQ", "value": 15, "valueTwo": typ})
    if protocol is not None:
        args.append({"index": 2, "op": "SCMP_CMP_EQ", "value": protocol})
    return rule("socket", args=args)


def profile(*rules):
    return {"defaultAction": "SCMP_ACT_ERRNO", "defaultErrnoRet": 1,
            "architectures": ["SCMP_ARCH_X86_64"], "syscalls": list(rules)}


class VerificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.path = Path(cls.temp.name)
        cls.bpf = os.environ.get("SANDSMITH_BPF_TOOL")
        if not cls.bpf:
            cls.bpf = cls.path / "filter-bpf"
            subprocess.run(["go", "build", "-o", str(cls.bpf), "./tools/filter-bpf"], cwd=ROOT, check=True)

    def generate(self, runtime, transition=None, allow_from_clone=False):
        path = self.path / "runtime.json"
        path.write_text(json.dumps(runtime))
        return filter_data(path, self.bpf, transition, allow_from_clone)

    def check_filter(self, runtime, data=None, transition=None, allow_from_clone=False):
        data = data or self.generate(runtime, transition, allow_from_clone)
        log = StringIO()
        with redirect_stdout(log):
            passed = verify_filter(data, runtime, transition, allow_from_clone)
        return passed, log.getvalue()

    def test_filter_old_and_new_socket_formats(self):
        for socket in (rule("socket"), socket_rule(2), socket_rule(2, 1), socket_rule(2, 1, 6),
                       socket_rule(2, 3, 0), socket_rule(10, 2, 17)):
            runtime = profile(rule("read", "mmap", "mprotect", "clone", "accept4"), socket)
            for allow_from in (False, True):
                with self.subTest(socket=socket, allow_from_clone=allow_from):
                    passed, log = self.check_filter(runtime, transition="accept4", allow_from_clone=allow_from)
                    self.assertTrue(passed, log)

    def test_socket_block_larger_than_conditional_jump(self):
        runtime = profile(rule("read", "write"), *[socket_rule(family, 1, 6) for family in range(40)])
        passed, log = self.check_filter(runtime)
        self.assertTrue(passed, log)

    def test_whiteout_filter_and_stack(self):
        runtime = profile(rule("read", "renameat2"))
        outer = profile(rule("read", "renameat2", "execve", "execveat", "ioctl"))
        data = self.generate(runtime)
        passed, log = self.check_filter(runtime, data)
        self.assertTrue(passed, log)
        self.assertIn("PASS renameat2 with RENAME_WHITEOUT", log)
        with redirect_stdout(StringIO()):
            self.assertEqual(verify_stack(data, outer, runtime, None, {}), 0)

    def test_lost_socket_argument_guard_is_detected(self):
        runtime = profile(rule("read", "write"), socket_rule(2, 1, 6))
        data = self.generate(profile(rule("read", "write"), socket_rule(2)))
        passed, log = self.check_filter(runtime, data)
        self.assertFalse(passed)
        self.assertIn("FAIL full runtime BPF equivalence", log)
        self.assertIn("syscall socket", log)

    def test_mutated_metadata_cannot_hide_permission_expansion(self):
        runtime = profile(rule("read"))
        data = self.generate(profile(rule("read", "write")))
        data["allowlist"] = [data["syscalls"]["read"]]
        passed, log = self.check_filter(runtime, data)
        self.assertFalse(passed)
        self.assertIn("syscall write", log)

    def test_mutated_bpf_bytes_fail(self):
        runtime = profile(rule("read"))
        data = self.generate(runtime)
        raw = bytearray(base64.b64decode(data["program"]))
        for offset in range(0, len(raw), 8):
            code, _, _, constant = struct.unpack_from("<HBBI", raw, offset)
            if code == 0x06 and constant == NOTIFY:
                struct.pack_into("<I", raw, offset + 4, ALLOW)
        data["program"] = base64.b64encode(raw).decode()
        passed, log = self.check_filter(runtime, data)
        self.assertFalse(passed, log)

    def test_outer_composition(self):
        runtime = profile(rule("read", "clone", "mmap", "accept4", "ioctl"))
        outer = profile(rule("read", "clone", "mmap", "accept4", "ioctl", "execve", "execveat"))
        data = self.generate(runtime, "accept4")
        log = StringIO()
        with redirect_stdout(log):
            self.assertEqual(verify_stack(data, outer, runtime, "accept4", {}), 0, log.getvalue())
            mutated = copy.deepcopy(outer)
            mutated["syscalls"][0]["names"].remove("read")
            self.assertGreater(verify_stack(data, mutated, runtime, "accept4", {}), 0)
        self.assertIn("syscall read", log.getvalue())

    def test_phase_audit_checks_actual_filter_and_outer_preconditions(self):
        runtime = profile(rule("read", "clone"))
        data = self.generate(runtime)
        outer = profile(rule("read", "clone", "execve"))
        result = audit_preconditions(data, runtime, outer)
        self.assertEqual(result["direct-before-confinement"][0], z3.sat)
        self.assertIn("syscall clone", result["direct-before-confinement"][1])
        self.assertEqual(result["stale-phase-reply"][0], z3.sat)
        restricted = audit_preconditions(data, runtime, profile(rule("read")))
        self.assertTrue(all(status == z3.unsat for status, _ in restricted.values()))

    def test_refinement_cli_exit_codes_and_json_report(self):
        base_path, head_path = self.path / "base.json", self.path / "head.json"
        base_path.write_text(json.dumps(profile(rule("read"), socket_rule(2, 1, 6))))
        head_path.write_text(json.dumps(profile(rule("read"), socket_rule(2, 1))))
        command = [sys.executable, str(ROOT / "tools/verify_refinement.py"), "--base", str(base_path),
                   "--head", str(head_path), "--bpf-tool", str(Path(self.bpf).resolve()), "--format", "json"]
        result = subprocess.run(command, capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)["added"]["syscall"], "socket")
        approved = subprocess.run(command + ["--report-only", "--include-landlock"], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(approved.returncode, 0, approved.stderr)
        self.assertEqual(json.loads(approved.stdout)["added"]["status"], "sat")

    def test_stack_action_precedence(self):
        for actions, expected in [([ENOSYS, EPERM], ENOSYS), ([EPERM, ENOSYS], EPERM),
                                  ([NOTIFY, KILL], KILL), ([ALLOW, NOTIFY], NOTIFY)]:
            self.assertEqual(z3.simplify(stack([z3.BitVecVal(a, 32) for a in actions])).as_long(), expected)

    def test_refinement_detects_socket_widening_without_new_syscall(self):
        base = profile(rule("read"), socket_rule(2, 1, 6))
        head = profile(rule("read"), socket_rule(2, 1))
        ids = self.generate(base)["syscalls"]
        result = compare(base, head, ids)
        self.assertEqual(result["added"]["status"], "sat")
        self.assertEqual(result["added"]["syscall"], "socket")
        self.assertEqual(result["removed"]["status"], "unsat")
        self.assertEqual(compare(head, base, ids)["added"]["status"], "unsat")
        equivalent = profile(rule("read"), socket_rule(2, 1, 0))
        self.assertTrue(all(r["status"] == "unsat" for r in compare(base, equivalent, ids).values()))


class CapabilityTests(unittest.TestCase):
    def test_nested_paths_and_tcp_ports(self):
        base = {"sandsmith_landlock_paths": {"write": ["/data/a"], "read": ["/etc"]},
                "sandsmith_landlock_net": {"bind": [8080], "connect": [80]}}
        head = {"sandsmith_landlock_paths": {"write": ["/data"], "read": ["/etc"]},
                "sandsmith_landlock_net": {"bind": [8080], "connect": [80, 443]}}
        result = compare_landlock(base, head)
        self.assertEqual(result["tcp-connect"]["added"], {"status": "sat", "port": 443})
        self.assertEqual(result["path-write"]["added"]["status"], "sat")
        self.assertEqual(result["path-read"]["added"]["status"], "sat")
        self.assertTrue(all(r["removed"]["status"] == "unsat" for r in result.values()))
        self.assertEqual(compare_landlock(head, base)["path-write"]["added"]["status"], "unsat")

    def test_unrestricted_rules_and_directory_boundaries(self):
        base = {"sandsmith_landlock_paths": {"write": ["/data/a"]},
                "sandsmith_landlock_net": {"connect": [80], "bind": []}}
        head = {"sandsmith_landlock_paths": {"write": ["/data/ab"]},
                "sandsmith_landlock_net": {"connect_any": True, "bind": []}}
        result = compare_landlock(base, head)
        self.assertEqual(result["path-write"]["added"]["status"], "sat")
        self.assertEqual(result["path-write"]["removed"]["status"], "sat")
        self.assertEqual(result["tcp-connect"]["added"]["status"], "sat")
        self.assertEqual(compare_landlock(base, {})["path-write"]["added"]["status"], "sat")


class PhaseTests(unittest.TestCase):
    def test_inductive_properties(self):
        self.assertTrue(verify_identity(emit=lambda _: None))
        self.assertTrue(verify_protocol(emit=lambda _: None))

    def test_temporal_audit_returns_concrete_shortest_schedules(self):
        for name, length in [("direct-before-confinement", 2), ("stale-phase-reply", 6)]:
            with self.subTest(property=name):
                self.assertEqual(counterexample(name, length - 1)[0], z3.unsat)
                result, trace = counterexample(name, length)
                self.assertEqual(result, z3.sat)
                self.assertEqual(len(trace), length + 1)
