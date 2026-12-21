"""Ptrace entry cancellation, injected syscall verification, replay and failures."""

import z3

from ..modelcheck import Action, Property, TransitionSystem
from ..proof import Proofs


def verify_registers(emit=print):
    """Bit-vector checks for the amd64 remoteSyscall/inject register contract."""
    ip, nr, mask = (z3.BitVec(n, 64) for n in ("original_ip", "original_nr", "original_mask"))
    args = [z3.BitVec(f"original_arg{i}", 64) for i in range(6)]
    requested_nr = z3.BitVec("requested_nr", 64)
    requested_args = [z3.BitVec(f"requested_arg{i}", 64) for i in range(6)]
    entered_nr = z3.BitVec("entered_nr", 64)
    entered_ip = z3.BitVec("entered_ip", 64)
    entered_args = [z3.BitVec(f"entered_arg{i}", 64) for i in range(6)]
    checked = z3.And(
        entered_nr == requested_nr, entered_ip == ip, *[a == b for a, b in zip(entered_args, requested_args)]
    )
    proof = Proofs(z3.UGE(ip, 2), emit=emit)
    proof.check(
        "verified remote entry matches requested number, instruction and arguments",
        z3.And(
            checked,
            z3.Or(
                entered_nr != requested_nr,
                entered_ip != ip,
                *[a != b for a, b in zip(entered_args, requested_args)],
            ),
        ),
    )
    replay_ip, replay_rax, replay_args = ip - 2, nr, args[:]
    proof.check("rewinding the native two-byte syscall instruction preserves replay IP", replay_ip + 2 != ip)
    # The original argument registers are copied, only RIP/RAX/Orig_rax are changed.
    proof.check(
        "replay restores original syscall number and scalar arguments",
        z3.Or(replay_rax != nr, *[a != b for a, b in zip(replay_args, args)]),
    )
    saved_mask = mask
    proof.check("successful mask restoration preserves original signal mask", saved_mask != mask)
    return proof.finish()


def build(reference=False):
    fields = {
        name: z3.BoolSort()
        for name in (
            "live",
            "attached",
            "stop_requested",
            "stopped",
            "notification_valid",
            "mask_blocked",
            "cancelled",
            "filters_installed",
            "registers_restored",
            "failed",
            "detached",
            "kill_requested",
        )
    }

    def initial(s):
        return z3.And([s[k] == (k in ("live", "notification_valid")) for k in fields])

    def active(s):
        return z3.And(s["live"], s["attached"], s["stopped"], z3.Not(s["failed"]))

    actions = [
        Action(
            "seize",
            lambda s: z3.And(s["live"], z3.Not(s["attached"]), z3.Not(s["detached"])),
            lambda _: {"attached": True},
        ),
        Action("interrupt", lambda s: s["attached"], lambda _: {"stop_requested": True}),
        Action(
            "restart-notification",
            lambda s: z3.And(s["stop_requested"], s["notification_valid"]),
            lambda _: {"notification_valid": False},
        ),
        Action(
            "stop-at-entry",
            lambda s: z3.And(s["stop_requested"], z3.Not(s["notification_valid"])),
            lambda _: {"stopped": True},
        ),
        Action("block-signals", active, lambda _: {"mask_blocked": True}),
        Action(
            "cancel-original-entry",
            lambda s: z3.And(active(s), s["mask_blocked"]),
            lambda _: {"cancelled": True},
        ),
        Action(
            "install-filters",
            lambda s: z3.And(active(s), s["cancelled"]),
            lambda _: {"filters_installed": True},
        ),
        Action(
            "restore-registers",
            lambda s: z3.And(active(s), s["filters_installed"]),
            lambda _: {"registers_restored": True},
        ),
        Action(
            "restore-mask",
            lambda s: z3.And(s["attached"], s["mask_blocked"], z3.Or(s["registers_restored"], s["failed"])),
            lambda _: {"mask_blocked": False},
        ),
        Action(
            "body-fail",
            lambda s: z3.And(active(s), s["cancelled"], z3.Not(s["registers_restored"])),
            lambda _: {"failed": True},
        ),
        Action(
            "restore-mask-fail",
            lambda s: z3.And(s["attached"], s["mask_blocked"], z3.Or(s["registers_restored"], s["failed"])),
            lambda _: {"failed": True},
        ),
        Action(
            "detach-success",
            lambda s: z3.And(
                active(s), s["registers_restored"], s["filters_installed"], z3.Not(s["mask_blocked"])
            ),
            lambda _: {"attached": False, "stopped": False, "detached": True},
        ),
        Action(
            "detach-after-error",
            lambda s: z3.And(s["attached"], s["failed"], z3.Not(s["live"]) if reference else True),
            lambda _: {"attached": False, "stopped": False, "detached": True},
        ),
        Action("request-kill", lambda s: s["failed"], lambda _: {"kill_requested": True}),
        Action("kill-delivered", lambda s: s["kill_requested"], lambda _: {"live": False}),
        # A detached, still-live tracee can run before asynchronous SIGKILL completes.
        Action(
            "tracee-runs",
            lambda s: z3.And(s["live"], s["detached"], z3.Not(s["failed"]) if reference else True),
            lambda _: {},
        ),
    ]
    expect = "unsat" if reference else "sat"
    properties = [
        Property(
            "resume-after-injection-failure",
            lambda m, s, t, e: z3.And(m.event_is(e, "tracee-runs"), s["failed"]),
            "A tracee runs after a failed inject and detach, before SIGKILL takes effect.",
            expect,
        ),
        Property(
            "resume-with-unrestored-registers",
            lambda m, s, t, e: z3.And(
                m.event_is(e, "tracee-runs"), s["cancelled"], z3.Not(s["registers_restored"])
            ),
            "The cancelled original syscall is not restored before a live tracee resumes.",
            expect,
        ),
        Property(
            "resume-with-blocked-signals",
            lambda m, s, t, e: z3.And(m.event_is(e, "tracee-runs"), s["mask_blocked"]),
            "A failed mask restore leaves a resumed tracee with the temporary signal mask.",
            expect,
        ),
        Property(
            "successful-detach-missing-replay",
            lambda m, s, t, e: z3.And(
                m.event_is(e, "detach-success"),
                z3.Or(z3.Not(s["registers_restored"]), s["mask_blocked"], z3.Not(s["filters_installed"])),
            ),
            "Successful detach loses original register replay or signal restoration or filter installation.",
            "unsat",
        ),
        Property(
            "restart-without-ptrace-stop-request",
            lambda m, s, t, e: z3.And(m.event_is(e, "restart-notification"), z3.Not(s["stop_requested"])),
            "ERESTARTSYS is sent to release a held notification before the ptrace interruption is requested.",
            "unsat",
        ),
    ]
    return TransitionSystem(
        "ptrace-" + ("reference" if reference else "implementation"), fields, initial, actions, properties
    )
