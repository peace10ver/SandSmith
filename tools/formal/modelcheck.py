"""Reusable finite-state transition systems and Z3 bounded model checking.

Models supply state fields, initial constraints, guarded atomic events and
properties. Every event explicitly preserves fields it does not update.
"""

from dataclasses import dataclass

import z3


@dataclass(frozen=True)
class Action:
    name: str
    guard: object
    updates: object


@dataclass(frozen=True)
class Property:
    name: str
    violation: object
    description: str
    expected: str | None = None


class TransitionSystem:
    def __init__(self, name, fields, initial, actions, properties):
        self.name = name
        self.fields = fields
        self.initial = initial
        self.actions = [Action("idle", lambda _: True, lambda _: {}), *actions]
        self.properties = {p.name: p for p in properties}
        if len({a.name for a in self.actions}) != len(self.actions):
            raise ValueError("duplicate action names")

    def state(self, step):
        return {name: z3.Const(f"{self.name}_{name}_{step}", sort) for name, sort in self.fields.items()}

    def step(self, before, after, event):
        branches = []
        for index, action in enumerate(self.actions):
            changes = action.updates(before)
            if set(changes) - self.fields.keys():
                raise ValueError(f"{action.name}: unknown state fields {set(changes) - self.fields.keys()}")
            branches.append(
                z3.And(
                    event == index,
                    action.guard(before),
                    *[after[name] == changes.get(name, before[name]) for name in self.fields],
                )
            )
        return z3.Or(branches)

    def event_is(self, event, *names):
        indices = {a.name: i for i, a in enumerate(self.actions)}
        return z3.Or([event == indices[name] for name in names])

    def describe(self, state, model):
        def value(expr):
            v = model.eval(expr, model_completion=True)
            return z3.is_true(v) if z3.is_bool(v) else v.as_long()

        return {name: value(expr) for name, expr in state.items()}


def check(system, bound, names=None, timeout_ms=15000):
    """Return shortest bounded counterexamples for all requested properties.

    Incrementally unroll once and query each unresolved property at every step.
    A SAT result includes the complete state/action sequence, UNKNOWN is explicit.
    UNSAT here only covers schedules up to the supplied event bound.
    """
    if bound < 1:
        raise ValueError("bound must be positive")
    properties = [system.properties[n] for n in names] if names else list(system.properties.values())
    results = {}
    states = [system.state(i) for i in range(bound + 1)]
    events = [z3.Int(f"{system.name}_event_{i}") for i in range(bound)]
    solver = z3.Solver()
    solver.set(timeout=timeout_ms)
    solver.add(system.initial(states[0]))
    initial = solver.check()
    if initial != z3.sat:
        raise ValueError(f"{system.name}: initial state must be satisfiable ({initial})")
    for i, event in enumerate(events):
        before, after = states[i : i + 2]
        solver.add(system.step(before, after, event))
        for prop in properties:
            if prop.name in results:
                continue
            solver.push()
            try:
                solver.add(prop.violation(system, before, after, event))
                result = solver.check()
                if result == z3.sat:
                    model = solver.model()
                    trace = [{"step": 0, "action": "initial", "state": system.describe(states[0], model)}]
                    for j in range(i + 1):
                        action = system.actions[model.eval(events[j]).as_long()].name
                        trace.append(
                            {"step": j + 1, "action": action, "state": system.describe(states[j + 1], model)}
                        )
                    results[prop.name] = {"status": "sat", "steps": i + 1, "trace": trace}
                elif result == z3.unknown:
                    results[prop.name] = {
                        "status": "unknown",
                        "reason": solver.reason_unknown(),
                        "steps": i + 1,
                    }
            finally:
                solver.pop()
        if len(results) == len(properties):
            break
    return {
        "model": system.name,
        "bound": bound,
        "properties": {
            prop.name: {
                "description": prop.description,
                "expected": prop.expected,
                **results.get(prop.name, {"status": "unsat"}),
            }
            for prop in properties
        },
    }


def replay(system, property_name, actions, timeout_ms=15000):
    """Re-check a serialized action schedule against a model and property."""
    if not actions:
        raise ValueError("replay requires at least one event")
    indices = {action.name: i for i, action in enumerate(system.actions)}
    prop = system.properties[property_name]
    states = [system.state(i) for i in range(len(actions) + 1)]
    events = [z3.Int(f"{system.name}_replay_{i}") for i in range(len(actions))]
    solver = z3.Solver()
    solver.set(timeout=timeout_ms)
    solver.add(system.initial(states[0]))
    for i, name in enumerate(actions):
        solver.add(events[i] == indices[name], system.step(states[i], states[i + 1], events[i]))
    solver.add(prop.violation(system, states[-2], states[-1], events[-1]))
    result = solver.check()
    return {"model": system.name, "property": property_name, "status": str(result), "actions": actions}


def markdown(reports):
    lines = [
        "# Concurrency model checking",
        "",
        "UNSAT covers all schedules up to the configured event bound.",
        "",
    ]
    for report in reports:
        lines.extend(
            [
                f"## {report['model']} (bound {report['bound']})",
                "",
                "| Property | Z3 | Steps |",
                "| --- | --- | ---: |",
            ]
        )
        for name, result in report["properties"].items():
            lines.append(f"| {name} | {result['status'].upper()} | {result.get('steps', '—')} |")
        for name, result in report["properties"].items():
            if result["status"] != "sat":
                continue
            lines.extend(["", f"### {name}", "", result["description"], ""])
            for event in result["trace"]:
                if event["step"]:
                    lines.append(f"{event['step']}. `{event['action']}`")
        lines.append("")
    return "\n".join(lines) + "\n"
