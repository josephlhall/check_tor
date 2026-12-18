"""Exercise orchestration without requiring measured platform inputs."""

import unittest

from . import integrated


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
