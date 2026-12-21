"""Counterexample-based proof runner shared by all verification techniques."""
import z3


class Proofs:
    def __init__(self, *assumptions, witness=str, emit=print):
        self.solver = z3.Solver()
        self.solver.add(*assumptions)
        result = self.solver.check()
        if result != z3.sat:
            raise ValueError(f"proof assumptions must be satisfiable: {result}")
        self.witness = witness
        self.emit = emit
        self.failures = 0

    def check(self, label, violation, witness=None):
        """Prove absence of a violation; SAT and UNKNOWN both fail the proof."""
        self.solver.push()
        try:
            self.solver.add(violation)
            result = self.solver.check()
            if result == z3.unsat:
                self.emit(f"PASS {label} (UNSAT)")
                return True
            self.failures += 1
            detail = (witness or self.witness)(self.solver.model()) if result == z3.sat else self.solver.reason_unknown()
            self.emit(f"FAIL {label}: {result}: {detail}")
            return False
        finally:
            self.solver.pop()

    def finish(self):
        self.emit(f"{'FAILED' if self.failures else 'VERIFIED'}: {self.failures} failing properties")
        return self.failures == 0


def difference(base, head, witness, *assumptions):
    results = {}
    solver = z3.Solver()
    solver.add(*assumptions)
    if solver.check() != z3.sat:
        raise ValueError("permission query assumptions must be satisfiable")
    for direction, violation in [("added", z3.And(head, z3.Not(base))),
                                 ("removed", z3.And(base, z3.Not(head)))]:
        solver.push()
        try:
            solver.add(violation)
            status = solver.check()
            result = {"status": str(status)}
            if status == z3.sat:
                result.update(witness(solver.model()))
            elif status == z3.unknown:
                result["reason"] = solver.reason_unknown()
            results[direction] = result
        finally:
            solver.pop()
    return results
