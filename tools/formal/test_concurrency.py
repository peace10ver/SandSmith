"""Regression expectations for bounded concurrency models and schedule replay."""

import unittest

from formal.concurrency import confinement, exceptions, identity, inheritance, notifications, ptrace
from formal.modelcheck import check, replay


class ConcurrencyTests(unittest.TestCase):
    def test_implementation_and_reference_models(self):
        for module in (notifications, confinement, inheritance, identity, exceptions, ptrace):
            for reference in (False, True):
                system = module.build(reference=reference)
                with self.subTest(model=system.name):
                    report = check(system, 16)
                    for name, result in report["properties"].items():
                        self.assertEqual(result["status"], result["expected"], f"{system.name}: {name}")
                        if result["status"] == "sat":
                            actions = [step["action"] for step in result["trace"][1:]]
                            self.assertEqual(replay(system, name, actions)["status"], "sat")

    def test_reference_rejects_stale_worker_and_direct_call_schedules(self):
        for module, name in (
            (notifications, "stale-phase-continue"),
            (confinement, "direct-before-thread-confinement"),
            (identity, "old-worker-releases-new-generation"),
            (exceptions, "stale-jit-cache-after-pid-reuse"),
        ):
            result = check(module.build(), 16, [name])["properties"][name]
            self.assertEqual(result["status"], "sat")
            schedule = [s["action"] for s in result["trace"][1:]]
            self.assertEqual(replay(module.build(reference=True), name, schedule)["status"], "unsat")

    def test_register_contract(self):
        self.assertTrue(ptrace.verify_registers(emit=lambda _: None))
