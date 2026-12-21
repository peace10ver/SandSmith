#!/usr/bin/env python3
"""Prove properties of the actual amd64 SandSmith runtime cBPF using Z3.

The filter allows the runtime allowlist directly and hands every other call
to the supervisor (SECCOMP_RET_USER_NOTIF), which lets initialization proceed
and judges serving-phase calls; its decisions are tested in Go, not here."""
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
ENOSYS = 0x00050026
EPERM = 0x00050001
NOTIFY = 0x7FC00000  # SECCOMP_RET_USER_NOTIF: the supervisor decides
KILL = 0x80000000
FIONREAD = 0x541B
RENAME_WHITEOUT = 4  # overlayfs whiteout, missed by Landlock (CVE-2026-89560)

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

    # The accumulator is a loaded seccomp_data word, ANDed with mask (None: no AND).
    @functools.lru_cache(maxsize=None)
    def visit(pc, offset, mask=None):
        if not 0 <= pc < len(instructions):
            raise ValueError(f"jump outside filter at instruction {pc}")
        code, jt, jf, constant = instructions[pc]
        if code == 0x20:  # LD W ABS
            if constant not in words:
                raise ValueError(f"unsupported seccomp_data offset {constant}")
            return visit(pc + 1, constant)
        if code == 0x06:  # RET K
            return z3.BitVecVal(constant, 32)
        if code == 0x54 and offset is not None:  # ALU AND K
            return visit(pc + 1, offset, constant if mask is None else mask & constant)
        if code not in (0x15, 0x45) or offset is None:
            raise ValueError(f"unsupported instruction {code:#x} at {pc}")
        accumulator = words[offset] if mask is None else words[offset] & mask
        condition = (accumulator == constant if code == 0x15
                     else (accumulator & constant) != 0)
        return z3.If(condition, visit(pc + 1 + jt, offset, mask),
                     visit(pc + 1 + jf, offset, mask))

    return visit(0, None)


def protocols(kind):
    """Protocol arguments a kind admits: an inet type's default (TCP, UDP) also as 0."""
    default = {1: 6, 2: 17}.get(kind["type"])  # SOCK_STREAM: TCP, SOCK_DGRAM: UDP
    if kind["protocol"] == 0 and kind["family"] in (2, 10) and default:
        return [0, default]
    return [kind["protocol"]]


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
    notify = set(data["notify"])
    native = architecture == ARCH_X86_64
    exec_memory = (args[2] & 4) != 0
    new_process = (args[0] & 0x10000) == 0  # CLONE_THREAD absent
    sockets = data.get("sockets") or []  # [{family, type, protocol}], -1: any value
    guarded = {"mmap", "mprotect", "clone", "clone3", "renameat2"} | ({"socket"} if sockets else set())
    ordinary = allowed - {ids[name] for name in guarded} - notify
    allow_value = z3.BitVecVal(ALLOW, 32)
    rest_value = z3.BitVecVal(NOTIFY, 32)
    expected = z3.If(z3.Or([number == n for n in sorted(ordinary)]), allow_value, rest_value)
    for name in ("mmap", "mprotect"):
        if ids[name] in allowed:
            expected = z3.If(number == ids[name], z3.If(exec_memory, rest_value, allow_value), expected)
    fork_filter = data.get("fork_filter")  # forks pass here; the injected filter denies serving ones
    if ids["clone"] in allowed:
        expected = z3.If(number == ids["clone"], allow_value if fork_filter else z3.If(new_process, rest_value, allow_value), expected)
    socket_type = z3.Extract(31, 0, args[1]) & 0xF  # without SOCK_NONBLOCK, SOCK_CLOEXEC
    family_ok = z3.Or([z3.And(z3.Extract(31, 0, args[0]) == k["family"],
                              z3.BoolVal(True) if k["type"] < 0 else socket_type == k["type"],
                              z3.BoolVal(True) if k["protocol"] < 0 else
                              z3.Or([z3.Extract(31, 0, args[2]) == p for p in protocols(k)]))
                       for k in sockets]) if sockets else z3.BoolVal(False)
    if sockets and ids["socket"] in allowed:
        expected = z3.If(number == ids["socket"], z3.If(family_ok, allow_value, rest_value), expected)
    whiteout = (z3.Extract(31, 0, args[4]) & RENAME_WHITEOUT) != 0
    if ids["renameat2"] in allowed and ids["renameat2"] not in notify:
        expected = z3.If(number == ids["renameat2"], z3.If(whiteout, rest_value, allow_value), expected)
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
        prove(f"{name} with PROT_EXEC cannot pass directly",
              z3.And(native, number == ids[name], exec_memory, actual != NOTIFY))
    if fork_filter:
        fork = evaluate(base64.b64decode(fork_filter, validate=True), words)
        prove("fork filter: clone without CLONE_THREAD fails with EPERM",
              z3.And(number == ids["clone"], new_process, fork != EPERM))
        prove("fork filter: everything else passes to the filters below",
              z3.And(z3.Not(z3.And(number == ids["clone"], new_process)), fork != ALLOW))
    else:
        prove("clone without CLONE_THREAD cannot pass directly",
              z3.And(native, number == ids["clone"], new_process, actual != NOTIFY))
    for number_value in sorted(notify):
        prove(f"syscall {number_value} always reaches the supervisor",
              z3.And(native, number == number_value, actual != NOTIFY))
    if ids["renameat2"] in allowed:
        prove("renameat2 with RENAME_WHITEOUT cannot pass directly",
              z3.And(native, number == ids["renameat2"], whiteout, actual != NOTIFY))
    if ids["ioctl"] not in allowed:
        prove("ioctl other than FIONREAD cannot pass directly",
              z3.And(native, number == ids["ioctl"], z3.Not(fionread), actual != NOTIFY))
    for name in DANGEROUS:
        if ids[name] in allowed and ids[name] not in notify:
            if name == "socket" and sockets:
                kinds = [(k["family"], k["type"], k["protocol"]) for k in sockets]
                prove(f"socket outside recorded (family, type, protocol) {kinds} cannot pass directly",
                      z3.And(native, number == ids[name], z3.Not(family_ok), actual != NOTIFY))
            else:
                print(f"NOTE {name} is allowed by the recorded profile; covered by full equivalence only")
            continue
        prove(f"{name} cannot pass directly",
              z3.And(native, number == ids[name], actual != NOTIFY))
    print(f"{'FAILED' if failures else 'VERIFIED'}: {failures} failing properties")
    return not failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runtime_profile", type=Path)
    parser.add_argument("--transition-syscall",
                        help="the run's transition syscall, which always reaches the supervisor")
    parser.add_argument("--bpf-tool", type=Path,
                        help="prebuilt tools/filter-bpf binary; defaults to go run")
    parser.add_argument("--allow-from-clone", action="store_true",
                        help="an --allow-from function lists clone, so the supervisor judges forks")
    args = parser.parse_args()
    command = ([str(args.bpf_tool.resolve())] if args.bpf_tool else
               ["go", "run", "./tools/filter-bpf"])
    command += ["--runtime-profile", str(args.runtime_profile.resolve())]
    if args.transition_syscall:
        command += ["--transition-syscall", args.transition_syscall]
    if args.allow_from_clone:
        command += ["--allow-from-clone"]
    data = json.loads(subprocess.check_output(command, cwd=ROOT))
    return 0 if verify(data) else 1


if __name__ == "__main__":
    sys.exit(main())
