#!/usr/bin/env python3
"""Prove properties of the whole SandSmith seccomp stack with Z3.

A target under `sandsmith run` has up to three seccomp filters: the outer
Docker profile (container.json, oldest), the runtime base filter installed at
exec, and the fork filter injected into each process that starts serving
(newest). The kernel runs all of them and keeps the first-seen action of
highest precedence, newest filter first (kernel/seccomp.c,
seccomp_run_filters). USER_NOTIF results go to the supervisor, modelled here
from decide() in internal/recorder/notify_amd64.go.

Each property asks Z3 for a counterexample over a symbolic seccomp_data
(syscall number, architecture, instruction pointer, six 64-bit arguments)."""
import argparse
import base64
import copy
import json
import subprocess
import sys
from pathlib import Path

import z3

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_filter import (ALLOW, ARCH_X86_64, DANGEROUS, ENOSYS, EPERM, FIONREAD,  # noqa: E402
                           KILL, NOTIFY, ROOT, evaluate)

ACTION = 0xFFFF0000
ERRNO = 0x00050000
X32_BIT = 0x40000000
CLONE_THREAD = 0x10000
PROT_EXEC = 4


def action(value):
    return value & ACTION


def stack(results):
    """The kernel's combination: filters newest first, a later result replaces
    the kept one only if its action is strictly lower as a signed 32-bit value."""
    kept = z3.BitVecVal(ALLOW, 32)
    for result in results:
        kept = z3.If(action(result) < action(kept), result, kept)  # z3 < on bit-vectors is signed
    return kept


def arg_condition(arg, args):
    """One libseccomp comparison; on x86_64 libseccomp compares all 64 bits."""
    value, two, index = arg["value"], arg.get("valueTwo", 0), arg["index"]
    a = args[index]
    return {
        "SCMP_CMP_EQ": lambda: a == value,
        "SCMP_CMP_NE": lambda: a != value,
        "SCMP_CMP_LT": lambda: z3.ULT(a, value),
        "SCMP_CMP_LE": lambda: z3.ULE(a, value),
        "SCMP_CMP_GT": lambda: z3.UGT(a, value),
        "SCMP_CMP_GE": lambda: z3.UGE(a, value),
        "SCMP_CMP_MASKED_EQ": lambda: (a & value) == two,
    }[arg["op"]]()


def outer_filter(profile, ids, nr, arch, args, foreign, x32, deny_errno):
    """The Docker profile as runc and libseccomp install it. What they do for a
    foreign architecture or an x32 number (bad-arch action, runc's ENOSYS stub)
    varies by version, so those are free deny actions (KILL, TRAP or ERRNO);
    the errno of a plain denial is free too (EPERM, or ENOSYS from runc's stub)."""
    if profile.get("defaultAction") != "SCMP_ACT_ERRNO" or profile.get("architectures") != ["SCMP_ARCH_X86_64"]:
        raise ValueError("outer profile must deny by SCMP_ACT_ERRNO and list only SCMP_ARCH_X86_64")
    allowed, unknown = [], []
    for rule in profile["syscalls"]:
        if rule.get("action") != "SCMP_ACT_ALLOW" or set(rule) - {"names", "action", "args", "comment"}:
            raise ValueError(f"unsupported outer rule {rule}")
        condition = z3.And([arg_condition(a, args) for a in rule.get("args") or []])
        for name in rule["names"]:
            if name in ids:
                allowed.append(z3.And(nr == ids[name], condition))
            else:
                unknown.append(name)  # runc skips names the kernel table lacks
    denied = z3.BitVecVal(ERRNO, 32) | z3.ZeroExt(16, deny_errno)
    native = z3.If(z3.UGE(nr, X32_BIT), x32, z3.If(z3.Or(allowed), z3.BitVecVal(ALLOW, 32), denied))
    return z3.If(arch == ARCH_X86_64, native, foreign), unknown


def filter_data(runtime, bpf_tool, transition, allow_from_clone):
    command = [str(bpf_tool)] if bpf_tool else ["go", "run", "./tools/filter-bpf"]
    command += ["--runtime-profile", str(runtime.resolve())]
    if transition:
        command += ["--transition-syscall", transition]
    if allow_from_clone:
        command += ["--allow-from-clone"]
    return json.loads(subprocess.check_output(command, cwd=ROOT))


def verify(data, outer_profile, runtime_profile, transition, allow_from):
    ids = data["syscalls"]
    names = {number: name for name, number in ids.items()}
    nr, arch, ip = z3.BitVec("nr", 32), z3.BitVec("arch", 32), z3.BitVec("ip", 64)
    args = [z3.BitVec(f"arg{i}", 64) for i in range(6)]
    words = {0: nr, 4: arch}
    for offset, value in [(8, ip), *[(16 + 8 * i, a) for i, a in enumerate(args)]]:
        words[offset], words[offset + 4] = z3.Extract(31, 0, value), z3.Extract(63, 32, value)
    sys.setrecursionlimit(max(sys.getrecursionlimit(), 20000))
    base = evaluate(base64.b64decode(data["program"], validate=True), words)
    fork = evaluate(base64.b64decode(data["fork_filter"], validate=True), words) if data.get("fork_filter") else None
    foreign, x32 = z3.BitVec("outer_foreign", 32), z3.BitVec("outer_x32", 32)
    deny_errno = z3.BitVec("outer_errno", 16)
    outer, unknown = outer_filter(outer_profile, ids, nr, arch, args, foreign, x32, deny_errno)
    assumptions = [action(foreign) <= ERRNO, action(x32) <= ERRNO]  # deny-class: KILL, TRAP or ERRNO

    init = stack([base, outer])  # before the transition: base filter over the container's
    serving = stack(([fork] if fork is not None else []) + [base, outer])

    allowlist = set(data["allowlist"])
    kinds = data.get("sockets") or []
    allow_from_numbers = {ids[n] for names_ in allow_from.values() for n in names_}
    native = arch == ARCH_X86_64
    low = [z3.Extract(31, 0, a) for a in args]
    exec_memory = z3.And(z3.Or(nr == ids["mmap"], nr == ids["mprotect"]), (args[2] & PROT_EXEC) != 0)
    new_process = z3.And(nr == ids["clone"], (args[0] & CLONE_THREAD) == 0)
    in_allowlist = z3.Or([nr == n for n in sorted(allowlist)])

    # decide()'s socket test, read literally: SocketKindOf(args) normalized, then Allows.
    family, sock_type, protocol = low[0], z3.Extract(3, 0, low[1]), low[2]
    default = z3.If(sock_type == 1, z3.BitVecVal(6, 32), z3.If(sock_type == 2, z3.BitVecVal(17, 32), z3.BitVecVal(-1, 32)))
    made_protocol = z3.If(z3.And(z3.Or(family == 2, family == 10), protocol == default), z3.BitVecVal(0, 32), protocol)
    kind_ok = z3.Or([z3.And(family == k["family"],
                            z3.BoolVal(True) if k["type"] < 0 else sock_type == k["type"],
                            z3.BoolVal(True) if k["protocol"] < 0 else made_protocol == k["protocol"])
                     for k in kinds])
    bad_socket = z3.And(nr == ids["socket"], bool(kinds), z3.Not(kind_ok))
    decide_allows = z3.And(z3.Not(exec_memory), in_allowlist, z3.Not(new_process), z3.Not(bad_socket))
    check_caller = z3.And(z3.Not(exec_memory), z3.Not(decide_allows))

    # The policy the runtime profile states for a serving process, written
    # from the profile, not from the filter generator.
    intended = z3.And(native, z3.Or(
        z3.And(in_allowlist, z3.Not(exec_memory), z3.Not(new_process), z3.Not(bad_socket)),
        z3.And(nr == ids["ioctl"], low[1] == FIONREAD)),  # FIONREAD always passes (nginx pipelining)
        nr != ids["clone3"])
    proceeds = z3.Or(serving == ALLOW, z3.And(serving == NOTIFY, decide_allows))
    # Also what --allow-from (a listed caller) and a JIT process (exec memory) may add.
    may_proceed = z3.Or(serving == ALLOW, z3.And(serving == NOTIFY, z3.Or(
        decide_allows, z3.And(check_caller, z3.Or([nr == n for n in sorted(allow_from_numbers)])), exec_memory)))

    solver = z3.Solver()
    solver.add(assumptions)
    if solver.check() != z3.sat:
        raise ValueError("outer-layer assumptions are contradictory: every proof would be vacuous")
    failures = 0

    def prove(label, violation):
        nonlocal failures
        solver.push()
        solver.add(violation)
        result = solver.check()
        if result == z3.unsat:
            print(f"PASS {label}")
        else:
            failures += 1
            if result == z3.sat:
                m = solver.model()
                number = m.eval(nr, model_completion=True).as_long()
                values = [hex(m.eval(a, model_completion=True).as_long()) for a in args]
                outcome = {s: hex(m.eval(e, model_completion=True).as_long())
                           for s, e in [("outer", outer), ("base", base), ("init", init), ("serving", serving)]}
                print(f"FAIL {label}: syscall {names.get(number, number)} ({number}) "
                      f"arch={m.eval(arch, model_completion=True).as_long():#x} args={values} results={outcome}")
            else:
                print(f"FAIL {label}: {result}: {solver.reason_unknown()}")
        solver.pop()

    runtime_names = {n for rule in runtime_profile["syscalls"] for n in rule["names"]}
    added = sorted(allowlist - {ids[n] for n in runtime_names if n in ids})
    if not {ids[n] for n in runtime_names if n in ids} <= allowlist:
        failures += 1
        print("FAIL the generated allowlist misses runtime profile names")
    if unknown:
        print(f"NOTE outer names unknown to the syscall table, ignored: {sorted(unknown)}")
    if added:
        print(f"NOTE the launcher adds {[names[n] for n in added]} for Landlock (profile has path rules)")

    prove("every call the base filter allows passes the outer layer",
          z3.And(native, base == ALLOW, outer != ALLOW))
    prove("serving: stack + supervisor decide() run exactly the runtime policy",
          proceeds != intended)
    prove("serving: with --allow-from callers and JIT, nothing else can run",
          z3.And(may_proceed, z3.Not(intended), z3.Not(exec_memory),
                 z3.Not(z3.Or([nr == n for n in sorted(allow_from_numbers)]))))
    for name in DANGEROUS:
        if ids[name] not in allowlist | allow_from_numbers:
            prove(f"serving: {name} never runs", z3.And(nr == ids[name], may_proceed))
    if fork is not None:
        prove("serving: fork (clone without CLONE_THREAD) fails with EPERM",
              z3.And(native, new_process, serving != (ERRNO | EPERM)))
    else:
        prove("serving: fork reaches the supervisor (an --allow-from function lists clone)",
              z3.And(native, new_process, serving != NOTIFY))
    for number in sorted(allow_from_numbers - allowlist):
        prove(f"serving: --allow-from {names[number]} reaches the supervisor",
              z3.And(native, nr == number, z3.Not(exec_memory), serving != NOTIFY))
    for label, result in [("init", init), ("serving", serving)]:
        prove(f"{label}: clone3 fails with ENOSYS, whatever errno the outer layer picks",
              z3.And(native, nr == ids["clone3"], result != ENOSYS))
        prove(f"{label}: foreign architecture killed, whatever the outer layer does",
              z3.And(z3.Not(native), result != KILL))
    prove("init: nothing runs that the outer layer denies",
          z3.And(z3.Or(init == ALLOW, init == NOTIFY), outer != ALLOW))
    if transition:
        prove(f"init: transition syscall {transition} reaches the supervisor",
              z3.And(native, nr == ids[transition], init != NOTIFY))
    print(f"{'FAILED' if failures else 'VERIFIED'}: {failures} failing properties")
    return failures


def check_directory(directory, bpf_tool, targets, outer_override=None):
    target = targets.get(directory.parent.name, {})
    allow_from = target.get("allow_from") or {}
    transition = target.get("transition_syscall")
    runtime = directory / "runtime.json"
    data = filter_data(runtime, bpf_tool, transition, any("clone" in v for v in allow_from.values()))
    outer = outer_override or json.loads((directory / "container.json").read_text())
    return verify(data, outer, json.loads(runtime.read_text()), transition, allow_from)


def self_test(directory, bpf_tool, targets):
    """Negative tests: the stack combination's tie rule, then a mutated profile."""
    def combined(*values):
        return z3.simplify(stack([z3.BitVecVal(v, 32) for v in values])).as_long()
    assert combined(ENOSYS, EPERM) == ENOSYS and combined(EPERM, ENOSYS) == EPERM  # tie: newest wins
    assert combined(NOTIFY, KILL) == KILL and combined(ALLOW, NOTIFY) == NOTIFY and combined(NOTIFY, EPERM) == EPERM
    outer = json.loads((directory / "container.json").read_text())
    runtime_names = {n for r in json.loads((directory / "runtime.json").read_text())["syscalls"] for n in r["names"]}
    victim = next(n for n in ("fallocate", "renameat", "fsync", "read") if n in runtime_names)
    mutated = copy.deepcopy(outer)
    for rule in mutated["syscalls"]:
        rule["names"] = [n for n in rule["names"] if n != victim]
    print(f"--- self-test: {victim} removed from {directory / 'container.json'}; expect FAIL")
    if not check_directory(directory, bpf_tool, targets, mutated):
        print("SELF-TEST FAILED: the mutated profile verified")
        return 1
    print("SELF-TEST PASSED: Z3 found the outer-layer denial")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directories", type=Path, nargs="+",
                        help="layer directories holding container.json and runtime.json")
    parser.add_argument("--bpf-tool", type=Path, help="prebuilt tools/filter-bpf binary; defaults to go run")
    parser.add_argument("--targets", type=Path, default=ROOT / "bench/targets.json",
                        help="transition syscall and --allow-from of each target (directory parent name)")
    parser.add_argument("--self-test", action="store_true",
                        help="drop a runtime syscall from the first directory's outer layer and expect a counterexample")
    args = parser.parse_args()
    targets = json.loads(args.targets.read_text())
    bpf_tool = args.bpf_tool.resolve() if args.bpf_tool else None
    if args.self_test:
        return self_test(args.directories[0], bpf_tool, targets)
    failed = []
    for directory in args.directories:
        print(f"=== {directory}")
        if check_directory(directory, bpf_tool, targets):
            failed.append(directory)
    print(f"{len(args.directories) - len(failed)}/{len(args.directories)} layer stacks verified")
    for directory in failed:
        print(f"FAILED {directory}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
