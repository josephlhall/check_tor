"""Exercise orchestration without requiring measured platform inputs."""

import unittest

from . import integrated, private_history, records


class Cleanup(unittest.TestCase):
    def test_interrupt_after_partial_state(self):
        started = []

        def interrupt(root, project, plan):
            started.append(root)
            (root / "partial").write_bytes(b"left by interrupted exercise")
            raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            integrated.run(None, exercise=interrupt)
        self.assertEqual(len(started), 1)
        self.assertFalse(started[0].exists())

    def test_never_fall_back_to_inert_kit(self):
        from . import kits
        with self.assertRaises(FileNotFoundError):
            kits.read_plan("missing-exercise-plan.invalid")


class Measurements(unittest.TestCase):
    def test_history_reads_count_only_the_measured_phase(self):
        generation = integrated.Generation.__new__(integrated.Generation)
        generation.history = private_history.History.create(
            records.scope(records.Authority().profile))
        generation.history.quiet()

        def reserve():
            generation.history.append(1, "claim", b"review")
            generation.history.check({(1, "claim"): b"review"})
            return "reserved"

        result, measurement = generation.measure(reserve, 1)

        self.assertEqual(result, "reserved")
        self.assertEqual(measurement["approval_decisions"], 1)
        self.assertGreaterEqual(measurement["elapsed_ns"], 0)
        self.assertEqual(measurement["history_reads"], {
            "identity": 3, "download": 1, "list:history": 1, "list:emergency": 1,
        })
