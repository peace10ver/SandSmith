"""SMT inclusion checks for the serving-phase scalar syscall permissions."""
from .policy import RuntimePolicy
from .proof import difference
from .seccomp import Syscall


def compare(base_profile, head_profile, ids):
    """Find one witness in each direction of the permission set difference.

    A result of unknown is a verification failure. No concrete enumeration of
    syscall arguments is needed: each query covers all seccomp_data values.
    """
    call = Syscall(ids)
    base = RuntimePolicy(base_profile, call).serving
    head = RuntimePolicy(head_profile, call).serving

    def witness(model):
        number = model.eval(call.nr, model_completion=True).as_long()
        return {"syscall": call.names.get(number, str(number)), "number": number,
                "architecture": hex(model.eval(call.arch, model_completion=True).as_long()),
                "arguments": [hex(model.eval(a, model_completion=True).as_long()) for a in call.args]}

    return difference(base, head, witness)


def markdown(results, landlock=None):
    lines = ["## Formal runtime policy refinement", "",
             "Scope: amd64 serving-phase scalar syscall permissions, including socket argument rules and implicit Landlock path syscalls.", ""]
    for direction, result in results.items():
        label = "New permission" if direction == "added" else "Removed permission"
        if result["status"] == "unsat":
            lines.append(f"- **{label}** — UNSAT (no counterexample)")
        elif result["status"] == "sat":
            args = ", ".join(result["arguments"])
            lines.append(f"- **{label}** — SAT: `{result['syscall']}({args})` (nr={result['number']})")
        else:
            lines.append(f"- **{label}** — UNKNOWN ({result['reason']})")
    if landlock is not None:
        lines.extend(["", "### Landlock rule refinement", "", "TCP ports and lexical path rules (assuming stable canonical directory paths).", ""])
        for capability, changes in landlock.items():
            for direction, result in changes.items():
                witness = result.get("port", result.get("path", result.get("reason", "")))
                detail = f" — `{witness}`" if result["status"] != "unsat" else ""
                lines.append(f"- **{capability} {direction}** — {result['status'].upper()}{detail}")
    return "\n".join(lines) + "\n"
