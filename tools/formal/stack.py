"""Compositional verification of OCI, runtime, fork, and supervisor policies."""
import z3

from .policy import RuntimePolicy, outer_filter, supervisor_decision
from .proof import Proofs
from .seccomp import ALLOW, DANGEROUS, ENOSYS, EPERM, KILL, NOTIFY, Syscall, stack


class EffectiveStack:
    """Shared symbolic seccomp actions and supervisor permission predicates."""

    def __init__(self, data, outer_profile, allow_from):
        self.call = call = Syscall(data["syscalls"])
        self.base = call.evaluate(data["program"])
        self.fork = call.evaluate(data["fork_filter"]) if data.get("fork_filter") else None
        self.outer, self.assumptions = outer_filter(outer_profile, call)
        self.init = stack([self.base, self.outer])
        self.serving = stack(([self.fork] if self.fork is not None else []) + [self.base, self.outer])
        self.allows, self.check_caller = supervisor_decision(data, call)
        self.callers = {call.ids[n] for names in allow_from.values() for n in names}
        self.caller_match = z3.Bool("listed_caller")
        self.jit = z3.Bool("jit_process")

    def supervisor_allows(self, phase, caller_match=False, jit=False):
        if phase == "init":
            return z3.BoolVal(True)
        if phase != "runtime":
            raise ValueError(f"invalid phase {phase}")
        exception = z3.Or(z3.And(self.check_caller, self.call.in_numbers(self.callers), caller_match),
                          z3.And(self.call.exec_memory, jit))
        return z3.Or(self.allows, exception)

    def permission(self, phase, caller_match=False, jit=False):
        result = self.init if phase == "init" else self.serving
        return z3.Or(result == ALLOW, z3.And(result == NOTIFY, self.supervisor_allows(phase, caller_match, jit)))


def verify(data, outer_profile, runtime_profile, transition, allow_from):
    model = EffectiveStack(data, outer_profile, allow_from)
    call = model.call
    spec = RuntimePolicy(runtime_profile, call)
    base, fork, outer = model.base, model.fork, model.outer
    init, serving = model.init, model.serving
    callers, caller_match, jit = model.callers, model.caller_match, model.jit
    proceeds = model.permission("runtime")
    may_proceed = model.permission("runtime", caller_match, jit)
    assumptions = model.assumptions
    proof = Proofs(*assumptions, witness=lambda m: call.witness(m, outer=outer, base=base,
                                                               init=init, serving=serving,
                                                               proceeds=proceeds, may_proceed=may_proceed))
    proof.check("every call the base filter allows passes the outer layer", z3.And(base == ALLOW, outer != ALLOW))
    proof.check("serving stack + supervisor implements independent runtime policy", proceeds != spec.serving)
    permitted_exception = z3.Or(z3.And(call.in_numbers(callers), caller_match, z3.Not(call.exec_memory)),
                                z3.And(call.exec_memory, jit))
    proof.check("caller/JIT exceptions cannot grant other permissions",
                z3.And(may_proceed, z3.Not(spec.serving), z3.Not(permitted_exception)))
    proof.check("outer denial cannot be overridden by any supervisor decision",
                z3.And(may_proceed, outer != ALLOW))
    for name in DANGEROUS:
        if call.ids[name] not in spec.numbers | callers:
            proof.check(f"serving: {name} never runs", z3.And(call.is_call(name), may_proceed))
    if fork is not None:
        proof.check("serving: fork fails with EPERM", z3.And(call.native, call.new_process, serving != EPERM))
    else:
        proof.check("serving: fork reaches supervisor", z3.And(call.native, call.new_process, serving != NOTIFY))
    for number in sorted(callers - spec.numbers):
        proof.check(f"--allow-from {call.names[number]} reaches supervisor",
                    z3.And(call.native, call.nr == number, z3.Not(call.exec_memory), serving != NOTIFY))
    for label, result in [("init", init), ("serving", serving)]:
        proof.check(f"{label}: clone3 fails with ENOSYS", z3.And(call.native, call.is_call("clone3"), result != ENOSYS))
        proof.check(f"{label}: foreign architecture killed", z3.And(z3.Not(call.native), result != KILL))
        proof.check(f"{label}: unsupported x32 syscall denied",
                    z3.And(call.native, (call.nr & 0x40000000) != 0, z3.Or(result == ALLOW, result == NOTIFY)))
    proof.check("init cannot bypass outer denial", z3.And(z3.Or(init == ALLOW, init == NOTIFY), outer != ALLOW))
    if transition:
        proof.check(f"init: transition syscall {transition} reaches supervisor",
                    z3.And(call.native, call.is_call(transition), init != NOTIFY))
    proof.finish()
    return proof.failures
