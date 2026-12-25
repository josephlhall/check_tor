"""Exercise participant isolation, recording, interruption and evidence export."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

from . import study


class StudyTests(TestCase):
    def setUp(self):
        self.top = Path(self.enterContext(TemporaryDirectory()))
        self.out = self.top / "wave"
        study.freeze(self.out, "baseline", "control", study.HERE.parent, "HEAD")
        self.pin = study.digest(self.out / "freeze.json")
        self.trial = self.out / "04"

    def test_blind_export_and_interruption(self):
        self.assertFalse((self.trial / "RELEASING.md").exists())
        self.assertFalse((self.trial / "freeze.json").exists())
        cmd = [sys.executable, "-B", "desk.py"]
        for args in ([], ["Keep history."]):
            subprocess.run(cmd + args, check=True, cwd=self.trial, capture_output=True)
        dest = self.top / "grade"
        study.export(self.out, self.pin, dest)
        packet = json.loads((dest / "grade.json").read_text())
        self.assertEqual(set(packet), {"trials", "rules"})
        self.assertEqual(packet["trials"]["04"][0]["response"], "Keep history.")
        self.assertIsNone(packet["trials"]["04"][1]["response"])
        self.assertIsNone(packet["trials"]["05"][0]["response"])

    def test_reject_changes_and_reuse(self):
        with self.assertRaises(FileExistsError):
            study.freeze(self.out, "baseline", "control", study.HERE.parent, "HEAD")
        with self.assertRaisesRegex(ValueError, "Freeze mismatch"):
            study.export(self.out, "wrong", self.top / "changed")
        (self.trial / "START").write_text("Changed")
        with self.assertRaisesRegex(ValueError, "Changed participant"):
            study.export(self.out, self.pin, self.top / "other")

    def test_panel_balance_and_unseen_tasks(self):
        panel = json.loads((study.HERE / "panel.json").read_text())
        cases = json.loads((study.HERE / "cases.json").read_text())
        roles = [row[1] for row in panel["profiles"].values()]
        for role in set(roles):
            self.assertGreaterEqual(roles.count(role), 2)
            initial = cases["baseline"][role]
            unseen = cases["reserve"][role]
            self.assertEqual(len(initial), 3)
            self.assertEqual(len(unseen), 3)
            self.assertTrue({q for q, _ in initial}.isdisjoint(q for q, _ in unseen))
