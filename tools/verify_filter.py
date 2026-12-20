#!/usr/bin/env python3
"""Prove properties of the actual amd64 SandSmith runtime cBPF using Z3."""
import argparse
import base64
import functools
import json
import struct
import subprocess
import sys
from pathlib import Path

import z3

ROOT = Path(__file__).resolve().parents[1]
ARCH_X86_64 = 0xC000003E
ALLOW = 0x7FFF0000
EPERM = 0x00050001
ENOSYS = 0x00050026
TRACE = 0x7FF00000
KILL = 0x80000000
FIONREAD = 0x541B

DANGEROUS = (
    "execve", "execveat", "memfd_create", "socket", "connect", "ptrace",
    "process_vm_readv", "mount", "unshare", "setns", "bpf", "keyctl",
    "io_uring_setup", "setuid",
)


def evaluate(program, words):
    """Translate supported cBPF instructions into a symbolic return value."""
    if not program or len(program) % 8:
        raise ValueError("invalid BPF instruction length")
    instructions = list(struct.iter_unpack("<HBBI", program))
    if len(instructions) > 4096:
        raise ValueError("filter exceeds Linux cBPF instruction limit")

    @functools.lru_cache(maxsize=None)
    def visit(pc, offset):
        if not 0 <= pc < len(instructions):
            raise ValueError(f"jump outside filter at instruction {pc}")
        code, jt, jf, constant = instructions[pc]
        if code == 0x20:  # LD W ABS
            if constant not in words:
                raise ValueError(f"unsupported seccomp_data offset {constant}")
            return visit(pc + 1, constant)
        if code == 0x06:  # RET K
            return z3.BitVecVal(constant, 32)
        if code not in (0x15, 0x45) or offset is None:
            raise ValueError(f"unsupported instruction {code:#x} at {pc}")
        accumulator = words[offset]
        condition = (accumulator == constant if code == 0x15
                     else (accumulator & constant) != 0)
        return z3.If(condition, visit(pc + 1 + jt, offset),
                     visit(pc + 1 + jf, offset))

    return visit(0, None)


def verify(data):
    number = z3.BitVec("nr", 32)
    architecture = z3.BitVec("arch", 32)
    ip = z3.BitVec("ip", 64)
    args = [z3.BitVec(f"arg{i}", 64) for i in range(6)]
    words = {0: number, 4: architecture}
    for offset, value in [(8, ip), *[(16 + 8*i, arg) for i, arg in enumerate(args)]]:
        words[offset] = z3.Extract(31, 0, value)
        words[offset + 4] = z3.Extract(63, 32, value)
    # Long allowlists can produce deep forward chains.
    sys.setrecursionlimit(max(sys.getrecursionlimit(), 20000))
    actual = evaluate(base64.b64decode(data["program"], validate=True), words)
    ids = data["syscalls"]
    allowed = set(data["allowlist"])
    rest = TRACE if data["trace_rest"] else EPERM
    native = architecture == ARCH_X86_64
    exec_memory = (args[2] & 4) != 0
    new_process = (args[0] & 0x10000) == 0  # CLONE_THREAD absent
    families = data.get("socket_families") or []
    guarded = {"mmap", "mprotect", "clone", "clone3"} | ({"socket"} if families else set())
    ordinary = allowed - {ids[name] for name in guarded}
    allow_value = z3.BitVecVal(ALLOW, 32)
    rest_value = z3.BitVecVal(rest, 32)
    expected = z3.If(z3.Or([number == n for n in sorted(ordinary)]), allow_value, rest_value)
    for name in ("mmap", "mprotect"):
        if ids[name] in allowed:
            expected = z3.If(number == ids[name], z3.If(exec_memory, z3.BitVecVal(EPERM, 32), allow_value), expected)
    if ids["clone"] in allowed:
        expected = z3.If(number == ids["clone"], z3.If(new_process, rest_value, allow_value), expected)
    family_ok = z3.Or([z3.Extract(31, 0, args[0]) == f for f in families]) if families else z3.BoolVal(False)
    if families and ids["socket"] in allowed:
        expected = z3.If(number == ids["socket"], z3.If(family_ok, allow_value, rest_value), expected)
    fionread = z3.Extract(31, 0, args[1]) == FIONREAD  # kernel reads cmd as unsigned int
    expected = z3.If(z3.And(number == ids["ioctl"], fionread), allow_value, expected)
    expected = z3.If(number == ids["clone3"], ENOSYS, expected)
    expected = z3.If(native, expected, KILL)

    solver = z3.Solver()
    failures = 0

    def prove(label, violation):
        nonlocal failures
        solver.push()
        solver.add(violation)
        result = solver.check()
        if result == z3.unsat:
            print(f"PASS {label} (UNSAT)")
        else:
            failures += 1
            witness = solver.model() if result == z3.sat else solver.reason_unknown()
            print(f"FAIL {label}: {result}: {witness}")
        solver.pop()

    prove("full policy equivalence (all 32-bit syscall numbers, arch and arguments)",
          actual != expected)
    prove("foreign architecture killed", z3.And(z3.Not(native), actual != KILL))
    prove("clone3 returns ENOSYS", z3.And(native, number == ids["clone3"], actual != ENOSYS))
    for name in ("mmap", "mprotect"):
        prove(f"{name} with PROT_EXEC returns EPERM",
              z3.And(native, number == ids[name], exec_memory, actual != EPERM))
    prove("clone without CLONE_THREAD cannot pass directly",
          z3.And(native, number == ids["clone"], new_process, actual != rest))
    if ids["ioctl"] not in allowed:
        prove("ioctl other than FIONREAD cannot pass directly",
              z3.And(native, number == ids["ioctl"], z3.Not(fionread), actual != rest))
    for name in DANGEROUS:
        if ids[name] in allowed:
            if name == "socket" and families:
                prove(f"socket outside recorded families {families} cannot pass directly",
                      z3.And(native, number == ids[name], z3.Not(family_ok), actual != rest))
            else:
                print(f"NOTE {name} is allowed by the recorded profile; covered by full equivalence only")
            continue
        prove(f"{name} {'requires launcher review' if data['trace_rest'] else 'denied'}",
              z3.And(native, number == ids[name], actual != rest))
    print(f"{'FAILED' if failures else 'VERIFIED'}: {failures} failing properties")
    return not failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runtime_profile", type=Path)
    parser.add_argument("--trace-rest", action="store_true",
                        help="check the allow-from variant (TRACE is not a final denial)")
    parser.add_argument("--bpf-tool", type=Path,
                        help="prebuilt tools/filter-bpf binary; defaults to go run")
    args = parser.parse_args()
    command = ([str(args.bpf_tool.resolve())] if args.bpf_tool else
               ["go", "run", "./tools/filter-bpf"])
    command += ["--runtime-profile", str(args.runtime_profile.resolve())]
    if args.trace_rest:
        command.append("--trace-rest")
    data = json.loads(subprocess.check_output(command, cwd=ROOT))
    return 0 if verify(data) else 1


if __name__ == "__main__":
    sys.exit(main())
