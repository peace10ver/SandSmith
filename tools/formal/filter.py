"""Translation validation for the runtime and fork cBPF generators."""
import z3

from .policy import RuntimePolicy, supervisor_decision
from .proof import Proofs
from .seccomp import ALLOW, ENOSYS, EPERM, KILL, NOTIFY, Syscall


def verify(data, profile, transition=None, allow_from_clone=False, emit=print):
    call = Syscall(data["syscalls"])
    spec = RuntimePolicy(profile, call)
    base = call.evaluate(data["program"])
    notify = {call.ids[name] for name in ("execve", "execveat")}
    if transition:
        notify.add(call.ids[transition])
    expected = spec.base_result(notify, not allow_from_clone)
    proofs = Proofs(witness=lambda m: call.witness(m, actual=base, expected=expected), emit=emit)
    proofs.check("parsed syscall allowlist matches runtime JSON", z3.BoolVal(set(data["allowlist"]) != spec.numbers))
    proofs.check("notification configuration matches launcher options", z3.BoolVal(set(data["notify"]) != notify))
    proofs.check("fork filter presence matches launcher options", z3.BoolVal(bool(data.get("fork_filter")) == allow_from_clone))
    proofs.check("full runtime BPF equivalence to independent JSON specification", base != expected)
    proofs.check("foreign architecture killed", z3.And(z3.Not(call.native), base != KILL))
    proofs.check("clone3 returns ENOSYS", z3.And(call.native, call.is_call("clone3"), base != ENOSYS))
    proofs.check("executable memory cannot pass directly", z3.And(call.native, call.exec_memory, base != NOTIFY))
    proofs.check("renameat2 with RENAME_WHITEOUT cannot pass directly", z3.And(call.native, call.whiteout, base != NOTIFY))
    for number in sorted(notify):
        proofs.check(f"{call.names[number]} reaches supervisor", z3.And(call.native, call.nr == number, base != NOTIFY))
    if data.get("fork_filter"):
        fork = call.evaluate(data["fork_filter"])
        expected_fork = z3.If(call.new_process, z3.BitVecVal(EPERM, 32), z3.BitVecVal(ALLOW, 32))
        proofs.check("fork filter denies only clone without CLONE_THREAD", fork != expected_fork,
                     witness=lambda m: call.witness(m, actual=fork, expected=expected_fork))
    else:
        proofs.check("new process reaches supervisor", z3.And(call.native, call.new_process, base != NOTIFY))
    allows, _ = supervisor_decision(data, call)
    # Compare the scalar supervisor decision with the raw specification even
    # for calls normally handled directly by BPF.
    expected_supervisor = z3.And(spec.allowed, z3.Not(call.exec_memory), z3.Not(call.new_process), z3.Not(call.whiteout))
    proofs.check("supervisor scalar policy agrees with independent JSON specification", allows != expected_supervisor,
                 witness=lambda m: call.witness(m, actual=allows, expected=expected_supervisor))
    return proofs.finish()
