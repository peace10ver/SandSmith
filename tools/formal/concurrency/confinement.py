"""Ptrace scan/attach/inject/detach model with finite reusable TID slots."""

import z3

from ..modelcheck import Action, Property, TransitionSystem

INIT, CONFINING, SERVING, FAILED = range(4)


def build(threads=2, reference=False):
    if threads < 2:
        raise ValueError("at least two thread slots are required for the scanner model")
    fields = {"phase": z3.IntSort(), "owner": z3.IntSort(), "scan_empty": z3.BoolSort()}
    for i in range(threads):
        for name in ("generation", "snapshot", "done"):
            fields[f"{name}_{i}"] = z3.IntSort()
        for name in ("live", "landlock", "fork", "stopped", "detach_failed"):
            fields[f"{name}_{i}"] = z3.BoolSort()

    def initial(s):
        values = {"phase": INIT, "owner": -1, "scan_empty": False}
        for i in range(threads):
            values.update(
                {
                    f"generation_{i}": 0,
                    f"snapshot_{i}": -1,
                    f"done_{i}": -1,
                    f"live_{i}": i < 2,
                    f"landlock_{i}": False,
                    f"fork_{i}": False,
                    f"stopped_{i}": False,
                    f"detach_failed_{i}": False,
                }
            )
        return z3.And([s[k] == v for k, v in values.items()])

    def seen(s, i):
        return s[f"done_{i}"] == s[f"generation_{i}"] if reference else s[f"done_{i}"] >= 0

    def confined(s, i):
        return z3.And(s[f"landlock_{i}"], s[f"fork_{i}"])

    def all_confined(s):
        return z3.And([z3.Implies(s[f"live_{i}"], confined(s, i)) for i in range(threads)])

    def scan(s):
        return {
            **{f"snapshot_{i}": z3.If(s[f"live_{i}"], s[f"generation_{i}"], -1) for i in range(threads)},
            "scan_empty": z3.And([z3.Or(z3.Not(s[f"live_{i}"]), seen(s, i)) for i in range(threads)]),
        }

    def ready(s, i):
        return z3.And(
            s["phase"] == CONFINING,
            s["owner"] == -1,
            s[f"snapshot_{i}"] >= 0,
            s[f"live_{i}"],
            z3.Not(seen(s, i)),
            s[f"snapshot_{i}"] == s[f"generation_{i}"] if reference else True,
        )

    def attached(s, i):
        return z3.And(s["phase"] == CONFINING, s["owner"] == i, s[f"live_{i}"], s[f"stopped_{i}"])

    actions = [
        Action("trigger", lambda s: s["phase"] == INIT, lambda _: {"phase": CONFINING}),
        Action("scan", lambda s: z3.And(s["phase"] == CONFINING, s["owner"] == -1), scan),
        Action(
            "complete",
            lambda s: z3.And(
                s["phase"] == CONFINING,
                s["owner"] == -1,
                s["scan_empty"],
                (
                    z3.And(all_confined(s), *[z3.Not(s[f"detach_failed_{i}"]) for i in range(threads)])
                    if reference
                    else True
                ),
            ),
            lambda _: {"phase": SERVING},
        ),
    ]
    for i in range(threads):
        live, stopped, landlock, fork = (f"{name}_{i}" for name in ("live", "stopped", "landlock", "fork"))
        actions.extend(
            [
                Action(
                    f"attach-{i}",
                    lambda s, j=i: ready(s, j),
                    lambda s, j=i, st=stopped: {"owner": j, st: True, f"done_{j}": s[f"generation_{j}"]},
                ),
                Action(f"attach-fail-{i}", lambda s, j=i: ready(s, j), lambda _: {"phase": FAILED}),
                Action(f"landlock-{i}", lambda s, j=i: attached(s, j), lambda _, ll=landlock: {ll: True}),
                Action(
                    f"fork-filter-{i}",
                    lambda s, j=i, ll=landlock: z3.And(attached(s, j), s[ll]),
                    lambda _, ff=fork: {ff: True},
                ),
                Action(
                    f"inject-fail-{i}",
                    lambda s, j=i: attached(s, j),
                    lambda _: {"phase": FAILED, "owner": -1},
                ),
                Action(
                    f"detach-{i}",
                    lambda s, j=i: z3.And(attached(s, j), confined(s, j)),
                    lambda _, st=stopped: {"owner": -1, st: False},
                ),
                Action(
                    f"detach-fail-{i}",
                    lambda s, j=i: z3.And(attached(s, j), confined(s, j)),
                    lambda _, j=i: {
                        "owner": -1,
                        f"detach_failed_{j}": True,
                        **({"phase": FAILED} if reference else {}),
                    },
                ),
                Action(
                    f"exit-{i}",
                    lambda s, l=live: s[l],
                    lambda s, j=i, l=live, st=stopped: {
                        l: False,
                        st: False,
                        "owner": z3.If(s["owner"] == j, -1, s["owner"]),
                    },
                ),
                Action(
                    f"direct-{i}",
                    lambda s, j=i, l=live, st=stopped: z3.And(
                        s[l],
                        z3.Not(s[st]),
                        s["phase"] != FAILED,
                        z3.Or(s["phase"] == INIT, confined(s, j)) if reference else True,
                    ),
                    lambda _: {},
                ),
            ]
        )
        for parent in range(threads):
            if parent == i:
                continue

            def spawn(s, child=i, p=parent):
                return {
                    f"live_{child}": True,
                    f"generation_{child}": s[f"generation_{child}"] + 1,
                    f"landlock_{child}": s[f"landlock_{p}"],
                    f"fork_{child}": s[f"fork_{p}"],
                    f"stopped_{child}": False,
                    f"detach_failed_{child}": False,
                }

            actions.append(
                Action(
                    f"spawn-{parent}-to-{i}",
                    lambda s, child=i, p=parent: z3.And(
                        s[f"live_{p}"],
                        z3.Not(s[f"stopped_{p}"]),
                        z3.Not(s[f"live_{child}"]),
                        s["phase"] != FAILED,
                    ),
                    spawn,
                )
            )

    expect = "unsat" if reference else "sat"
    properties = [
        Property(
            "complete-with-unconfined-thread",
            lambda m, s, t, e: z3.And(m.event_is(e, "complete"), z3.Not(all_confined(t))),
            "TID reuse or scan/attach interleaving leaves a live thread without all filters.",
            expect,
        ),
        Property(
            "direct-before-thread-confinement",
            lambda m, s, t, e: z3.Or(
                [
                    z3.And(m.event_is(e, f"direct-{i}"), s["phase"] != INIT, z3.Not(confined(s, i)))
                    for i in range(threads)
                ]
            ),
            "A base-BPF direct call runs after transition while the calling thread lacks a required filter.",
            expect,
        ),
        Property(
            "complete-after-detach-failure",
            lambda m, s, t, e: z3.And(
                m.event_is(e, "complete"),
                z3.Or([z3.And(s[f"live_{i}"], s[f"detach_failed_{i}"]) for i in range(threads)]),
            ),
            "A live thread may remain ptrace-stopped after an ignored detach failure.",
            expect,
        ),
        Property(
            "failed-install-completes",
            lambda m, s, t, e: z3.And(s["phase"] == FAILED, m.event_is(e, "complete")),
            "A fatal attach or injection error is followed by successful confinement completion.",
            "unsat",
        ),
        Property(
            "child-loses-parent-confinement",
            lambda m, s, t, e: z3.Or(
                [
                    z3.And(m.event_is(e, f"spawn-{p}-to-{i}"), confined(s, p), z3.Not(confined(t, i)))
                    for i in range(threads)
                    for p in range(threads)
                    if i != p
                ]
            ),
            "A child loses filters inherited from a confined parent (kernel inheritance assumption).",
            "unsat",
        ),
    ]
    return TransitionSystem(
        "confinement-" + ("reference" if reference else "implementation"),
        fields,
        initial,
        actions,
        properties,
    )
