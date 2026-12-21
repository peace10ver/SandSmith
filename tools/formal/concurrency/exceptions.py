"""Exec lock publication, JIT cache ownership, and mutable caller evidence."""

import z3

from ..modelcheck import Action, Property, TransitionSystem


def build(workers=2, reference=False):
    if workers < 1:
        raise ValueError("workers must be positive")
    fields = {
        name: z3.BoolSort()
        for name in (
            "serving_started",
            "exec_reserved",
            "exec_installed",
            "exec_failed",
            "live",
            "writable_code",
            "cache_known",
            "cache_value",
            "caller_match",
            "caller_pending",
        )
    }
    fields.update(
        {
            name: z3.IntSort()
            for name in ("generation", "cache_generation", "stack_epoch", "checked_stack_epoch")
        }
    )
    for i in range(workers):
        fields[f"jit_read_{i}"] = z3.BoolSort()
        fields[f"jit_value_{i}"] = z3.BoolSort()
        fields[f"jit_generation_{i}"] = z3.IntSort()

    def initial(s):
        return z3.And(
            [
                s[k]
                == (
                    True
                    if k in ("live", "writable_code", "caller_match")
                    else 0 if sort == z3.IntSort() else False
                )
                for k, sort in fields.items()
            ]
        )

    actions = [
        Action("start-serving", lambda s: z3.Not(s["serving_started"]), lambda _: {"serving_started": True}),
        Action(
            "reserve-exec-lock",
            lambda s: z3.And(s["serving_started"], z3.Not(s["exec_reserved"])),
            lambda _: {"exec_reserved": True},
        ),
        Action(
            "install-exec-lock",
            lambda s: z3.And(s["exec_reserved"], z3.Not(s["exec_failed"])),
            lambda _: {"exec_installed": True},
        ),
        Action(
            "fail-exec-lock",
            lambda s: z3.And(s["exec_reserved"], z3.Not(s["exec_installed"])),
            lambda _: {"exec_failed": True},
        ),
        Action(
            "initializing-exec-other",
            lambda s: z3.And(
                s["live"], z3.Not(s["exec_installed"]), z3.Not(s["serving_started"]) if reference else True
            ),
            lambda _: {},
        ),
        Action("exit", lambda s: s["live"], lambda _: {"live": False, "caller_pending": False}),
        Action(
            "reuse-pid",
            lambda s: z3.Not(s["live"]),
            lambda s: {
                "live": True,
                "generation": s["generation"] + 1,
                "writable_code": False,
                "cache_known": False,
                "cache_value": False,
                "caller_match": False,
                "caller_pending": False,
            },
        ),
        Action(
            "jit-use-cache",
            lambda s: z3.And(
                s["live"],
                s["cache_known"],
                s["cache_value"],
                s["cache_generation"] == s["generation"] if reference else True,
            ),
            lambda _: {},
        ),
        Action(
            "caller-check",
            lambda s: z3.And(s["live"], s["caller_match"], z3.Not(s["caller_pending"])),
            lambda s: {"caller_pending": True, "checked_stack_epoch": s["stack_epoch"]},
        ),
        # A separate thread may modify shared stack memory after the unwinder
        # finished. This abstracts attacker influence, not a demonstrated ROP chain.
        Action(
            "change-shared-stack",
            lambda s: s["live"],
            lambda s: {"stack_epoch": s["stack_epoch"] + 1, "caller_match": False},
        ),
        Action(
            "caller-continue",
            lambda s: z3.And(
                s["live"],
                s["caller_pending"],
                (
                    z3.And(s["caller_match"], s["checked_stack_epoch"] == s["stack_epoch"])
                    if reference
                    else True
                ),
            ),
            lambda _: {"caller_pending": False},
        ),
    ]
    for i in range(workers):
        read, value, generation = f"jit_read_{i}", f"jit_value_{i}", f"jit_generation_{i}"
        actions.extend(
            [
                Action(
                    f"jit-read-maps-{i}",
                    lambda s, r=read: z3.And(s["live"], z3.Not(s["cache_known"]), z3.Not(s[r])),
                    lambda s, r=read, v=value, g=generation: {
                        r: True,
                        v: s["writable_code"],
                        g: s["generation"],
                    },
                ),
                Action(
                    f"jit-write-cache-{i}",
                    lambda s, r=read, g=generation: z3.And(
                        s["live"], s[r], s[g] == s["generation"] if reference else True
                    ),
                    lambda s, r=read, v=value, g=generation: {
                        r: False,
                        "cache_known": True,
                        "cache_value": s[v],
                        "cache_generation": s[g],
                    },
                ),
                Action(f"jit-discard-read-{i}", lambda s, r=read: s[r], lambda _, r=read: {r: False}),
            ]
        )
    expect = "unsat" if reference else "sat"
    properties = [
        Property(
            "exec-before-lock-ready",
            lambda m, s, t, e: z3.And(
                m.event_is(e, "initializing-exec-other"), s["serving_started"], z3.Not(s["exec_installed"])
            ),
            "A still-initializing process executes another program after serving starts but before exec confinement is installed.",
            expect,
        ),
        Property(
            "exec-reservation-is-not-completion",
            lambda m, s, t, e: z3.And(
                m.event_is(e, "reserve-exec-lock"), t["exec_reserved"], z3.Not(t["exec_installed"])
            ),
            "The atomic reservation flag is published before kernel installation; it is not an installation certificate.",
            "sat",
        ),
        Property(
            "exec-after-lock-failure",
            lambda m, s, t, e: z3.And(m.event_is(e, "initializing-exec-other"), s["exec_failed"]),
            "Before termination becomes effective, a failed exec-lock operation leaves an initializing process executable.",
            expect,
        ),
        Property(
            "stale-jit-cache-after-pid-reuse",
            lambda m, s, t, e: z3.And(
                m.event_is(e, "jit-use-cache"),
                s["cache_generation"] != s["generation"],
                z3.Not(s["writable_code"]),
            ),
            "A worker writes an old process's positive JIT result into the cache for a reused PID.",
            expect,
        ),
        Property(
            "caller-evidence-changed-before-reply",
            lambda m, s, t, e: z3.And(
                m.event_is(e, "caller-continue"),
                s["checked_stack_epoch"] != s["stack_epoch"],
                z3.Not(s["caller_match"]),
            ),
            "Shared stack evidence changes between the successful allow-from check and CONTINUE.",
            expect,
        ),
    ]
    return TransitionSystem(
        "exceptions-" + ("reference" if reference else "implementation"), fields, initial, actions, properties
    )
