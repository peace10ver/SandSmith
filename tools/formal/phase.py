"""Abstract transition system for supervisor phase and confinement.

Process identities are represented by the PID/start-time match used by phase().
For concurrency, two live threads and one outstanding notification suffice to
expose the ordering hazards. Successful installation and termination are
abstract events; kernel/ptrace and Go mutex implementations are outside the model.
"""
from dataclasses import dataclass
from enum import IntEnum

import z3

from .policy import outer_filter, supervisor_decision
from .proof import Proofs
from .seccomp import ALLOW, NOTIFY, Syscall


class Phase(IntEnum):
    INIT = 0
    CONFINING = 1
    SERVING = 2
    FAILED = 3


class Event(IntEnum):
    IDLE = 0
    TRIGGER = 1
    INSTALL_FIRST = 2
    INSTALL_SECOND = 3
    COMPLETE = 4
    FAIL = 5
    OBSERVE = 6
    HOLD = 7
    REPLY = 8
    DIRECT = 9


@dataclass(frozen=True)
class State:
    phase: z3.ArithRef
    first_confined: z3.BoolRef
    second_confined: z3.BoolRef
    pending: z3.BoolRef
    observed_init: z3.BoolRef

    @classmethod
    def symbolic(cls, step):
        return cls(z3.Int(f"phase_{step}"), *(z3.Bool(f"{name}_{step}") for name in
                   ("first_confined", "second_confined", "pending", "observed_init")))

    def all_confined(self):
        return z3.And(self.first_confined, self.second_confined)

    def initial(self):
        return z3.And(self.phase == Phase.INIT, z3.Not(self.first_confined),
                      z3.Not(self.second_confined), z3.Not(self.pending), z3.Not(self.observed_init))

    def invariant(self):
        return z3.And(self.phase >= Phase.INIT, self.phase <= Phase.FAILED,
                      z3.Implies(self.phase == Phase.SERVING, self.all_confined()))

    def equals(self, other):
        return z3.And(*(getattr(self, name) == getattr(other, name) for name in self.__dataclass_fields__))

    def describe(self, model):
        def value(field):
            return model.eval(field, model_completion=True)
        return (f"{Phase(value(self.phase).as_long()).name} "
                f"confined=[{value(self.first_confined)}, {value(self.second_confined)}] "
                f"pending={value(self.pending)} cached_init={value(self.observed_init)}")


def transition(before, after, event):
    """Actions mirror phase(), confine(), hold(), and handle() ordering.

    A phase observation and hold/reply are separate actions, as in Go. DIRECT
    models a call which returns ALLOW from cBPF before Landlock is installed.
    """
    def edge(kind, guard, **updates):
        state = State(**{name: updates.get(name, getattr(before, name)) for name in before.__dataclass_fields__})
        return z3.And(event == kind, guard, after.equals(state))

    live = before.phase != Phase.FAILED
    confining = before.phase == Phase.CONFINING
    return z3.Or(
        edge(Event.IDLE, True),
        edge(Event.TRIGGER, before.phase == Phase.INIT, phase=Phase.CONFINING),
        edge(Event.INSTALL_FIRST, confining, first_confined=True),
        edge(Event.INSTALL_SECOND, confining, second_confined=True),
        edge(Event.COMPLETE, z3.And(confining, before.all_confined()), phase=Phase.SERVING),
        edge(Event.FAIL, confining, phase=Phase.FAILED, pending=False),
        edge(Event.OBSERVE, z3.And(live, z3.Not(before.pending)), pending=True,
             observed_init=before.phase == Phase.INIT),
        edge(Event.HOLD, z3.And(confining, before.pending), pending=False),
        edge(Event.REPLY, z3.And(live, z3.Not(confining), before.pending), pending=False),
        edge(Event.DIRECT, live),
    )


def verify_identity(emit=print):
    """Prove phase inheritance and PID reuse handling for any 64-entry chain."""
    known, same_start, current, any_runtime, trigger = z3.Bools("known same_start current any_runtime trigger")
    matches = [z3.Bool(f"ancestor_match_{i}") for i in range(64)]
    phases = [z3.Bool(f"ancestor_runtime_{i}") for i in range(64)]
    inherited = any_runtime
    for match, phase in reversed(list(zip(matches, phases))):
        inherited = z3.If(match, phase, inherited)
    effective = z3.If(z3.And(known, same_start), current, inherited)
    serving = z3.Or(effective, trigger)
    proof = Proofs(emit=emit)
    proof.check("known process identity cannot revert from runtime", z3.And(known, same_start, current, z3.Not(serving)))
    proof.check("transition observation advances a process", z3.And(trigger, z3.Not(serving)))
    proof.check("PID reuse ignores the predecessor's cached phase",
                z3.And(known, z3.Not(same_start), effective != inherited))
    proof.check("orphan inherits anyRuntime when no matching ancestor exists",
                z3.And(z3.Not(z3.And(known, same_start)), z3.Not(z3.Or(matches)), effective != any_runtime))
    # Independently encode the first matching ancestor, for all 64 indices at once.
    closest = z3.Or([z3.And(match, z3.Not(z3.Or(matches[:i])), phases[i] != inherited)
                     for i, match in enumerate(matches)])
    proof.check("nearest matching ancestor supplies inherited phase", closest)
    return proof.finish()


def verify_protocol(emit=print):
    """Induction over the abstract protocol, independent of a time horizon."""
    before, after = State.symbolic(0), State.symbolic(1)
    event = z3.Int("event")
    initial = Proofs(emit=emit)
    initial.check("initial state satisfies confinement invariant", z3.And(before.initial(), z3.Not(before.invariant())))
    step = Proofs(before.invariant(), transition(before, after, event), emit=emit,
                  witness=lambda m: f"{before.describe(m)} -> {after.describe(m)} event={m.eval(event)}")
    step.check("confinement invariant preserved by every action", z3.Not(after.invariant()))
    step.check("phase cannot revert within one process lifetime", after.phase < before.phase)
    step.check("notified call cannot be replied to while hold barrier is active",
               z3.And(before.phase == Phase.CONFINING, event == Event.REPLY))
    step.check("successful completion requires both threads confined",
               z3.And(event == Event.COMPLETE, z3.Not(before.all_confined())))
    step.check("terminated state has no outgoing live phase", z3.And(before.phase == Phase.FAILED, after.phase != Phase.FAILED))
    return initial.finish() and step.finish()


def counterexample(property_name, bound):
    """Find the shortest schedule violating a stronger temporal property."""
    if bound < 1:
        raise ValueError("bound must be positive")
    states = [State.symbolic(i) for i in range(bound + 1)]
    events = [z3.Int(f"event_{i}") for i in range(bound)]
    solver = z3.Solver()
    solver.add(states[0].initial())
    for i, event in enumerate(events):
        before, after = states[i:i + 2]
        solver.add(transition(before, after, event))
        if property_name == "direct-before-confinement":
            violation = z3.And(event == Event.DIRECT, before.phase == Phase.CONFINING,
                               z3.Not(before.second_confined))
        elif property_name == "stale-phase-reply":
            violation = z3.And(event == Event.REPLY, before.phase == Phase.SERVING, before.observed_init)
        else:
            raise ValueError(f"unknown temporal property {property_name}")
        solver.push()
        solver.add(violation)
        result = solver.check()
        if result == z3.sat:
            model = solver.model()
            trace = [states[0].describe(model)]
            for j in range(i + 1):
                trace.append(f"{Event(model.eval(events[j]).as_long()).name} -> {states[j + 1].describe(model)}")
            return result, trace
        if result == z3.unknown:
            return result, [solver.reason_unknown()]
        solver.pop()
    return z3.unsat, []


def audit_preconditions(data, runtime_profile, outer_profile=None):
    """Find actual syscall witnesses for the abstract temporal audit events."""
    call = Syscall(data["syscalls"])
    base = call.evaluate(data["program"])
    solver = z3.Solver()
    solver.add(call.native)
    if outer_profile is not None:
        outer, assumptions = outer_filter(outer_profile, call)
        solver.add(*assumptions, outer == ALLOW)
    allows, _ = supervisor_decision(data, call)
    path_op = z3.And(runtime_profile.get("sandsmith_landlock_paths") is not None, call.is_call("open", "openat"))
    fork_op = z3.And(bool(data.get("fork_filter")), call.new_process)
    queries = {
        "direct-before-confinement": z3.And(base == ALLOW, z3.Or(path_op, fork_op)),
        "stale-phase-reply": z3.And(base == NOTIFY, z3.Not(allows), call.in_numbers(call.ids.values())),
    }
    results = {}
    for name, query in queries.items():
        solver.push()
        try:
            solver.add(query)
            result = solver.check()
            witness = call.witness(solver.model(), base=base) if result == z3.sat else (
                solver.reason_unknown() if result == z3.unknown else "no matching syscall")
            results[name] = (result, witness)
        finally:
            solver.pop()
    return results
