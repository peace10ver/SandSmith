"""Notification queue, phase generations, valid IDs, asynchronous termination."""

import z3

from ..modelcheck import Action, Property, TransitionSystem

EMPTY, RECEIVED, OBSERVED, HELD, DECIDED = range(5)


def build(workers=2, reference=False):
    if workers < 1:
        raise ValueError("workers must be positive")
    fields = {
        "runtime": z3.BoolSort(),
        "barrier": z3.BoolSort(),
        "confined": z3.BoolSort(),
        "failed": z3.BoolSort(),
        "live": z3.BoolSort(),
        "process_generation": z3.IntSort(),
        "confinement_generation": z3.IntSort(),
        "next_id": z3.IntSort(),
        "confiner": z3.BoolSort(),
        "confiner_generation": z3.IntSort(),
        "confiner_epoch": z3.IntSort(),
    }
    for i in range(workers):
        for key in ("stage", "id", "owner", "observed_epoch"):
            fields[f"{key}_{i}"] = z3.IntSort()
        for key in ("valid", "observed_runtime", "runtime_allowed", "decision"):
            fields[f"{key}_{i}"] = z3.BoolSort()

    def initial(s):
        return z3.And(
            *[
                s[k] == (True if k == "live" else 0 if sort == z3.IntSort() else False)
                for k, sort in fields.items()
            ]
        )

    def queued(s, drop=False):
        return {
            f"stage_{i}": z3.If(s[f"stage_{i}"] == HELD, EMPTY if drop else RECEIVED, s[f"stage_{i}"])
            for i in range(workers)
        } | (
            {f"valid_{i}": z3.If(s[f"stage_{i}"] == HELD, False, s[f"valid_{i}"]) for i in range(workers)}
            if drop
            else {}
        )

    actions = [
        Action(
            "trigger",
            lambda s: z3.And(s["live"], z3.Not(s["runtime"])),
            lambda s: {
                "runtime": True,
                "barrier": True,
                "confiner": True,
                "confinement_generation": s["confinement_generation"] + 1,
                "confiner_generation": s["process_generation"],
                "confiner_epoch": s["confinement_generation"] + 1,
            },
        ),
        Action(
            "install",
            lambda s: z3.And(
                s["confiner"], s["live"], s["barrier"], s["confiner_generation"] == s["process_generation"]
            ),
            lambda _: {"confined": True},
        ),
        Action(
            "complete",
            lambda s: z3.And(
                s["confiner"],
                s["confined"],
                s["barrier"],
                (
                    z3.And(
                        s["confiner_generation"] == s["process_generation"],
                        s["confiner_epoch"] == s["confinement_generation"],
                    )
                    if reference
                    else True
                ),
            ),
            lambda s: {"barrier": False, "confiner": False, **queued(s)},
        ),
        Action(
            "fail-install",
            lambda s: z3.And(s["confiner"], s["barrier"], s["live"]),
            lambda s: {"failed": True, "barrier": False, "confiner": False, **queued(s, drop=reference)},
        ),
        Action(
            "kill-delivered",
            lambda s: z3.And(s["live"], s["failed"]),
            lambda _: {"live": False, **{f"valid_{i}": False for i in range(workers)}},
        ),
        Action(
            "exit",
            lambda s: s["live"],
            lambda _: {"live": False, **{f"valid_{i}": False for i in range(workers)}},
        ),
        Action(
            "reuse-pid",
            lambda s: z3.Not(s["live"]),
            lambda s: {
                "live": True,
                "process_generation": s["process_generation"] + 1,
                "runtime": False,
                "barrier": False,
                "confined": False,
                "failed": False,
                **({"confiner": False} if reference else {}),
            },
        ),
    ]
    # A notification ID is assigned by the kernel and invalidated on exit or
    # interruption. Distinct slots represent different workers/held calls.
    for i in range(workers):
        stage, nid, valid = f"stage_{i}", f"id_{i}", f"valid_{i}"
        owner, observed, epoch = f"owner_{i}", f"observed_runtime_{i}", f"observed_epoch_{i}"
        allowed, decision = f"runtime_allowed_{i}", f"decision_{i}"
        for permissible in (False, True):
            actions.append(
                Action(
                    f"receive-{'allowed' if permissible else 'denied'}-{i}",
                    lambda s, st=stage: z3.And(s["live"], s[st] == EMPTY),
                    lambda s, st=stage, n=nid, v=valid, o=owner, a=allowed, p=permissible: {
                        st: RECEIVED,
                        n: s["next_id"] + 1,
                        "next_id": s["next_id"] + 1,
                        v: True,
                        o: s["process_generation"],
                        a: p,
                    },
                )
            )
        actions.extend(
            [
                Action(
                    f"observe-{i}",
                    lambda s, st=stage: s[st] == RECEIVED,
                    lambda s, st=stage, ob=observed, ep=epoch: {
                        st: OBSERVED,
                        ob: s["runtime"],
                        ep: s["confinement_generation"],
                    },
                ),
                Action(
                    f"hold-{i}",
                    lambda s, st=stage: z3.And(s[st] == OBSERVED, s["barrier"]),
                    lambda _, st=stage: {st: HELD},
                ),
                Action(
                    f"decide-{i}",
                    lambda s, st=stage: z3.And(s[st] == OBSERVED, z3.Not(s["barrier"])),
                    lambda s, st=stage, ob=observed, a=allowed, d=decision: {
                        st: DECIDED,
                        d: z3.Or(z3.Not(s[ob]), s[a]),
                    },
                ),
                Action(
                    f"interrupt-{i}",
                    lambda s, v=valid, st=stage: z3.And(s[v], s[st] != EMPTY),
                    lambda _, v=valid: {v: False},
                ),
                Action(
                    f"restart-held-{i}",
                    lambda s, st=stage: s[st] == HELD,
                    lambda _, st=stage, v=valid: {st: EMPTY, v: False},
                ),
                Action(
                    f"continue-{i}",
                    lambda s, st=stage, v=valid, o=owner, d=decision, a=allowed, ep=epoch: z3.And(
                        s[st] == DECIDED,
                        s[v],
                        s["live"],
                        s[o] == s["process_generation"],
                        s[d],
                        (
                            z3.And(
                                z3.Not(s["failed"]),
                                z3.Not(s["barrier"]),
                                z3.Or(z3.Not(s["runtime"]), z3.And(s["confined"], s[a])),
                                s[ep] == s["confinement_generation"],
                            )
                            if reference
                            else True
                        ),
                    ),
                    lambda _, st=stage, v=valid: {st: EMPTY, v: False},
                ),
                Action(
                    f"reject-or-stale-reply-{i}",
                    lambda s, st=stage, v=valid, o=owner, d=decision, a=allowed, ep=epoch: z3.And(
                        s[st] == DECIDED,
                        z3.Or(
                            z3.Not(s[v]),
                            z3.Not(s[d]),
                            s[o] != s["process_generation"],
                            (
                                z3.Or(
                                    s["failed"],
                                    s["barrier"],
                                    s[ep] != s["confinement_generation"],
                                    z3.And(s["runtime"], z3.Or(z3.Not(s["confined"]), z3.Not(s[a]))),
                                )
                                if reference
                                else False
                            ),
                        ),
                    ),
                    lambda _, st=stage, v=valid: {st: EMPTY, v: False},
                ),
            ]
        )

    def continued(system, s, event, condition):
        return z3.Or(
            [z3.And(system.event_is(event, f"continue-{i}"), condition(i, s)) for i in range(workers)]
        )

    expect = "unsat" if reference else "sat"
    properties = [
        Property(
            "stale-phase-continue",
            lambda m, s, t, e: continued(
                m, s, e, lambda i, b: z3.And(b["runtime"], z3.Not(b[f"runtime_allowed_{i}"]))
            ),
            "A cached initializing decision permits a disallowed serving syscall.",
            expect,
        ),
        Property(
            "continue-during-confinement",
            lambda m, s, t, e: continued(m, s, e, lambda i, b: z3.And(b["runtime"], z3.Not(b["confined"]))),
            "A worker sends CONTINUE before the current process confinement completes.",
            expect,
        ),
        Property(
            "continue-after-failure",
            lambda m, s, t, e: continued(m, s, e, lambda i, b: b["failed"]),
            "After requesting SIGKILL on injection failure, a valid notification is continued before process death.",
            expect,
        ),
        Property(
            "invalid-id-accepted",
            lambda m, s, t, e: continued(m, s, e, lambda i, b: z3.Not(b[f"valid_{i}"])),
            "A kernel-invalidated notification ID is accepted (kernel ID validity assumption).",
            "unsat",
        ),
        Property(
            "reused-pid-old-notification",
            lambda m, s, t, e: continued(m, s, e, lambda i, b: b[f"owner_{i}"] != b["process_generation"]),
            "A notification from an old PID generation is accepted (kernel ID validity assumption).",
            "unsat",
        ),
        Property(
            "held-call-continued",
            lambda m, s, t, e: continued(m, s, e, lambda i, b: b[f"stage_{i}"] == HELD),
            "A queued notification continues before being dequeued and re-observed.",
            "unsat",
        ),
    ]
    return TransitionSystem(
        "notifications-" + ("reference" if reference else "implementation"),
        fields,
        initial,
        actions,
        properties,
    )
