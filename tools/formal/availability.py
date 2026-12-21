"""Search for requirements denied by the effective seccomp and Landlock models."""
from collections import Counter
from dataclasses import asdict

import z3

from .capability import path_permission, tcp_permission
from .policy import arg_condition
from .seccomp import ALLOW, ENOSYS, NOTIFY
from .stack import EffectiveStack


def query(solver, domain, allowed, witness):
    """Distinguish universally allowed, universally blocked, and mixed domains."""
    solver.push()
    try:
        solver.add(domain)
        solver.push()
        try:
            solver.add(z3.Not(allowed))
            denied = solver.check()
            if denied == z3.unknown:
                return {"status": "unknown", "reason": solver.reason_unknown()}
            counterexample = witness(solver.model()) if denied == z3.sat else None
        finally:
            solver.pop()
        solver.add(allowed)
        permitted = solver.check()
        if permitted == z3.unknown:
            return {"status": "unknown", "reason": solver.reason_unknown()}
        if denied == z3.unsat and permitted == z3.unsat:
            return {"status": "invalid", "reason": "requirement domain is empty"}
        if denied == z3.unsat:
            return {"status": "allowed"}
        return {"status": "blocked" if permitted == z3.unsat else "conditional", "witness": counterexample}
    finally:
        solver.pop()


def syscall_result(solver, requirement, model, allow_from, transition):
    call = model.call
    phase = requirement.phase
    # phase() advances the process before judging the transition notification.
    # The fork filter is installed before held notifications are replayed.
    if phase == "init" and requirement.name == transition:
        phase = "runtime"
    if requirement.evidence == "contract":
        caller_match = requirement.name in allow_from.get(requirement.caller, [])
        jit = requirement.jit
    else:
        # Trace and static lists don't establish the live unwinder verdict or JIT state.
        caller_match = model.caller_match if requirement.number in model.callers else False
        jit = model.jit if requirement.name in ("mmap", "mprotect") else False
    permission = model.permission(phase, caller_match, jit)
    action = model.init if phase == "init" else model.serving
    supervisor = model.supervisor_allows(phase, caller_match, jit)
    domain = z3.And(call.native, call.nr == requirement.number, z3.Or([
        z3.And([arg_condition(a, call.args) for a in variant]) for variant in requirement.variants
    ]))

    def witness(m):
        def value(expr):
            return m.eval(expr, model_completion=True)
        outer, base, effective = (value(e).as_long() for e in (model.outer, model.base, action))
        fork = value(model.fork).as_long() if model.fork is not None and phase == "runtime" else None
        layers = []
        if outer != ALLOW:
            layers.append("oci")
        if base not in (ALLOW, NOTIFY):
            layers.append("runtime-bpf")
        if fork is not None and fork != ALLOW:
            layers.append("fork-filter")
        if effective == NOTIFY and not z3.is_true(value(supervisor)):
            layers.append("supervisor")
        return {"syscall": requirement.name, "number": requirement.number, "effective_phase": phase,
                "arguments": [hex(value(a).as_long()) for a in call.args],
                "layers": layers, "actions": {"oci": hex(outer), "runtime_bpf": hex(base),
                    "fork_filter": hex(fork) if fork is not None else None, "effective": hex(effective)},
                "caller_match": z3.is_true(value(z3.BoolVal(caller_match) if isinstance(caller_match, bool) else caller_match)),
                "jit": z3.is_true(value(z3.BoolVal(jit) if isinstance(jit, bool) else jit))}

    result = query(solver, domain, permission, witness)
    # clone3 intentionally returns ENOSYS to trigger libc's clone fallback.
    # A recorded attempt is not evidence that clone3 must succeed; an explicit
    # contract requiring it remains a failed requirement.
    if requirement.evidence in ("trace", "static", "failed-attempt") and requirement.name == "clone3" and result["status"] == "blocked":
        solver.push()
        try:
            solver.add(domain, action != ENOSYS)
            if solver.check() == z3.unsat:
                result["status"] = "fallback"
        finally:
            solver.pop()
    return result


def capability_result(solver, requirement, runtime):
    if requirement.kind == "tcp":
        port = z3.BitVec("required_tcp_port", 16)
        domain = z3.BoolVal(True) if requirement.port is None else port == requirement.port
        return query(solver, domain, tcp_permission(runtime, requirement.name, port),
                     lambda m: {"port": m.eval(port, model_completion=True).as_long(), "layers": ["landlock-net"]})
    path = z3.StringVal(requirement.path)
    return query(solver, z3.BoolVal(True), path_permission(runtime, requirement.name, path),
                 lambda _: {"path": requirement.path, "layers": ["landlock-path"]})


def verify(data, outer, runtime, requirements, allow_from=None, transition=None):
    allow_from = allow_from or {}
    if not requirements:
        raise ValueError("availability verification needs at least one requirement")
    model = EffectiveStack(data, outer, allow_from)
    solver = z3.Solver()
    solver.add(*model.assumptions)
    if solver.check() != z3.sat:
        raise ValueError("availability assumptions must be satisfiable")
    results = []
    for requirement in requirements:
        if requirement.kind == "syscall":
            result = syscall_result(solver, requirement, model, allow_from, transition)
        else:
            result = capability_result(solver, requirement, runtime)
        results.append({**asdict(requirement), **result})
    summary = dict(Counter(result["status"] for result in results))
    return {"summary": summary, "results": results}


def failed(report, strict=False, report_only=False):
    for result in report["results"]:
        status, evidence = result["status"], result["evidence"]
        if status in ("invalid", "unknown"):
            return True
        if report_only:
            continue
        if status in ("blocked", "conditional") and (strict or evidence == "contract" or
                                                       (evidence in ("trace", "observed-success") and status == "blocked")):
            return True
    return False


def markdown(report):
    lines = ["## Workload availability verification", "", "| Evidence | Allowed | Blocked | Conditional | Fallback | Unknown/invalid |",
             "| --- | ---: | ---: | ---: | ---: | ---: |"]
    for evidence in sorted({r["evidence"] for r in report["results"]}):
        counts = Counter(r["status"] for r in report["results"] if r["evidence"] == evidence)
        lines.append(f"| {evidence} | {counts['allowed']} | {counts['blocked']} | {counts['conditional']} | {counts['fallback']} | {counts['unknown'] + counts['invalid']} |")
    lines.extend(["", "Blocked and conditional entries from traces or static analysis need workload review. Observed-success entries have a matched kernel exit.",
                  "Legacy traces lack exit evidence; opt-in scalar observations preserve guard arguments and success/errno.", ""])
    for result in report["results"]:
        if result["status"] == "allowed":
            continue
        label = f"{result['kind']} {result['name']}"
        if result["phase"]:
            label += f" ({result['phase']})"
        witness = result.get("witness", {})
        detail = result.get("reason", "")
        if witness:
            if "arguments" in witness:
                detail = f"args=[{', '.join(witness['arguments'])}]"
            else:
                detail = str(witness.get("port", witness.get("path")))
            detail += f"; layers={', '.join(witness['layers'])}"
        lines.append(f"- **{result['status'].upper()}** {label} [{result['evidence']}, `{result['source']}`] — {detail}")
        if result["status"] == "blocked" and result["representative_frames"]:
            frames = result["representative_frames"][:8]
            lines.append("  - Representative recorded stack: " + " → ".join(f"`{f}`" for f in frames))
    return "\n".join(lines) + "\n"
