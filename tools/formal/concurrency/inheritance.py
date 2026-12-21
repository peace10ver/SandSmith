"""Process phase inheritance versus kernel filter inheritance and orphan fallback."""

import z3

from ..modelcheck import Action, Property, TransitionSystem


def build(reference=False, allow_forks=True):
    fields = {
        name: z3.BoolSort()
        for name in (
            "parent_live",
            "parent_runtime",
            "parent_confined",
            "any_runtime",
            "child_live",
            "child_known",
            "child_runtime",
            "child_confined",
            "child_barrier",
        )
    }
    fields.update({"parent_generation": z3.IntSort(), "child_parent_generation": z3.IntSort()})

    def initial(s):
        return z3.And(
            [
                s[k] == (True if k == "parent_live" else 0 if sort == z3.IntSort() else False)
                for k, sort in fields.items()
            ]
        )

    def ancestor_matches(s):
        return z3.And(s["parent_live"], s["parent_generation"] == s["child_parent_generation"])

    def inherited(s):
        return z3.If(ancestor_matches(s), s["parent_runtime"], s["any_runtime"])

    def discover(s):
        phase = inherited(s)
        return {
            "child_known": True,
            "child_runtime": phase,
            "child_barrier": z3.And(phase, z3.Not(s["child_confined"])) if reference else False,
        }

    actions = [
        Action(
            "parent-trigger",
            lambda s: z3.And(s["parent_live"], z3.Not(s["parent_runtime"])),
            lambda _: {"parent_runtime": True, "any_runtime": True},
        ),
        Action(
            "parent-install",
            lambda s: z3.And(s["parent_live"], s["parent_runtime"]),
            lambda _: {"parent_confined": True},
        ),
        Action(
            "fork-child",
            lambda s: z3.And(
                s["parent_live"], z3.Not(s["child_live"]), z3.Or(allow_forks, z3.Not(s["parent_confined"]))
            ),
            lambda s: {
                "child_live": True,
                "child_known": False,
                "child_runtime": False,
                "child_barrier": False,
                "child_confined": s["parent_confined"],
                "child_parent_generation": s["parent_generation"],
            },
        ),
        Action("parent-exit", lambda s: s["parent_live"], lambda _: {"parent_live": False}),
        Action(
            "reuse-parent-pid",
            lambda s: z3.Not(s["parent_live"]),
            lambda s: {
                "parent_live": True,
                "parent_runtime": False,
                "parent_confined": False,
                "parent_generation": s["parent_generation"] + 1,
            },
        ),
        Action("discover-child", lambda s: z3.And(s["child_live"], z3.Not(s["child_known"])), discover),
        Action(
            "child-trigger",
            lambda s: z3.And(s["child_live"], s["child_known"], z3.Not(s["child_runtime"])),
            lambda _: {"child_runtime": True, "child_barrier": True, "any_runtime": True},
        ),
        Action(
            "child-install",
            lambda s: z3.And(s["child_live"], s["child_barrier"]),
            lambda _: {"child_confined": True},
        ),
        Action(
            "child-complete",
            lambda s: z3.And(s["child_live"], s["child_barrier"], s["child_confined"]),
            lambda _: {"child_barrier": False},
        ),
        Action(
            "child-direct",
            lambda s: z3.And(
                s["child_live"], z3.Or(z3.Not(s["child_runtime"]), s["child_confined"]) if reference else True
            ),
            lambda _: {},
        ),
        Action("child-exit", lambda s: s["child_live"], lambda _: {"child_live": False}),
    ]
    expect = "unsat" if reference else "sat"
    properties = [
        Property(
            "inherited-runtime-without-domain",
            lambda m, s, t, e: z3.And(
                m.event_is(e, "discover-child"),
                ancestor_matches(s),
                t["child_runtime"],
                z3.Not(t["child_confined"]),
                z3.Not(t["child_barrier"]),
            ),
            "A child discovers a serving parent but did not inherit completed kernel confinement.",
            expect,
        ),
        Property(
            "orphan-runtime-without-domain",
            lambda m, s, t, e: z3.And(
                m.event_is(e, "discover-child"),
                z3.Not(ancestor_matches(s)),
                t["child_runtime"],
                z3.Not(t["child_confined"]),
                z3.Not(t["child_barrier"]),
            ),
            "The anyRuntime orphan fallback marks an unconfined child as serving without scheduling confinement.",
            expect,
        ),
        Property(
            "unconfined-serving-child-direct",
            lambda m, s, t, e: z3.And(
                m.event_is(e, "child-direct"), s["child_runtime"], z3.Not(s["child_confined"])
            ),
            "A direct call in a child marked serving executes without inherited or installed kernel confinement.",
            expect,
        ),
        Property(
            "fork-inheritance-lost",
            lambda m, s, t, e: z3.And(
                m.event_is(e, "fork-child"), s["parent_confined"], z3.Not(t["child_confined"])
            ),
            "A child loses an existing parent domain (kernel inheritance assumption).",
            "unsat",
        ),
        Property(
            "pid-reuse-inherits-unrelated-ancestor",
            lambda m, s, t, e: z3.And(
                m.event_is(e, "discover-child"),
                z3.Not(ancestor_matches(s)),
                t["child_runtime"] != s["any_runtime"],
            ),
            "A reused parent PID supplies its cached phase despite a start-time mismatch.",
            "unsat",
        ),
    ]
    return TransitionSystem(
        "inheritance-" + ("reference" if reference else "implementation"),
        fields,
        initial,
        actions,
        properties,
    )
