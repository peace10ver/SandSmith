"""Confinement worker ownership and ptrace injection authorization over PID/TID reuse."""

import z3

from ..modelcheck import Action, Property, TransitionSystem


def build(reference=False):
    fields = {
        name: z3.IntSort()
        for name in ("generation", "epoch", "old_worker_generation", "old_worker_epoch", "inject_generation")
    }
    fields.update(
        {
            name: z3.BoolSort()
            for name in (
                "live",
                "runtime",
                "barrier",
                "old_worker",
                "injecting",
                "pending",
                "pending_injected",
            )
        }
    )

    def initial(s):
        return z3.And(
            [
                s[k] == (True if k == "live" else 0 if sort == z3.IntSort() else False)
                for k, sort in fields.items()
            ]
        )

    def worker_matches(s):
        return z3.And(s["old_worker_generation"] == s["generation"], s["old_worker_epoch"] == s["epoch"])

    def release(s):
        return {
            "old_worker": False,
            "barrier": z3.If(worker_matches(s), False, s["barrier"]) if reference else False,
        }

    actions = [
        Action(
            "transition",
            lambda s: z3.And(s["live"], z3.Not(s["runtime"])),
            lambda s: {"runtime": True, "barrier": True, "epoch": s["epoch"] + 1},
        ),
        Action(
            "worker-start",
            lambda s: z3.And(s["barrier"], z3.Not(s["old_worker"])),
            lambda s: {
                "old_worker": True,
                "old_worker_generation": s["generation"],
                "old_worker_epoch": s["epoch"],
            },
        ),
        Action("worker-release", lambda s: s["old_worker"], release),
        Action("exit", lambda s: s["live"], lambda _: {"live": False, "pending": False}),
        Action(
            "reuse-pid-tid",
            lambda s: z3.Not(s["live"]),
            lambda s: {
                "live": True,
                "generation": s["generation"] + 1,
                "runtime": False,
                "barrier": False,
                "pending": False,
            },
        ),
        Action(
            "inject-start",
            lambda s: z3.And(s["live"], s["old_worker"], worker_matches(s), z3.Not(s["injecting"])),
            lambda s: {"injecting": True, "inject_generation": s["generation"]},
        ),
        Action("inject-end", lambda s: s["injecting"], lambda _: {"injecting": False}),
        Action(
            "notify-injected",
            lambda s: z3.And(
                s["live"], s["injecting"], s["inject_generation"] == s["generation"], z3.Not(s["pending"])
            ),
            lambda _: {"pending": True, "pending_injected": True},
        ),
        # A live thread that is not the stopped injection owner may issue an
        # ordinary notification with the same numeric TID after reuse.
        Action(
            "notify-ordinary",
            lambda s: z3.And(
                s["live"],
                z3.Not(s["pending"]),
                z3.Or(z3.Not(s["injecting"]), s["inject_generation"] != s["generation"]),
            ),
            lambda _: {"pending": True, "pending_injected": False},
        ),
        Action(
            "bypass-notification",
            lambda s: z3.And(
                s["live"],
                s["pending"],
                s["injecting"],
                (
                    z3.And(s["inject_generation"] == s["generation"], s["pending_injected"])
                    if reference
                    else True
                ),
            ),
            lambda _: {"pending": False},
        ),
    ]
    expect = "unsat" if reference else "sat"
    properties = [
        Property(
            "old-worker-releases-new-generation",
            lambda m, s, t, e: z3.And(
                m.event_is(e, "worker-release"), s["barrier"], z3.Not(worker_matches(s)), z3.Not(t["barrier"])
            ),
            "A delayed confiner removes a queue belonging to a newer PID/confinement generation.",
            expect,
        ),
        Property(
            "stale-injection-tid-bypass",
            lambda m, s, t, e: z3.And(
                m.event_is(e, "bypass-notification"),
                s["inject_generation"] != s["generation"],
                z3.Not(s["pending_injected"]),
            ),
            "A numeric TID reused while injecting is still set authorizes a new thread's ordinary notification.",
            expect,
        ),
        Property(
            "valid-injected-notification-unrecognized",
            lambda m, s, t, e: z3.And(
                m.event_is(e, "bypass-notification"),
                s["pending_injected"],
                s["inject_generation"] != s["generation"],
            ),
            "An injected notification from a dead generation survives kernel cancellation.",
            "unsat",
        ),
    ]
    return TransitionSystem(
        "identity-" + ("reference" if reference else "implementation"), fields, initial, actions, properties
    )
