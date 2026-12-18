"""Verify the recovery authority and resume the exact reviewed replacement."""

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from . import contract as c
from . import incidents, observer, publication as p, records, recovery
from .test_numbered_publication import START, Interrupted, Scenario


def reference(owner):
    raw = c.encode(owner.profile)
    return recovery.Reference(raw, owner.anchor, c.digest(raw))


class Replacement(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        prior, current = records.Authority(), records.Authority(generation=2)
        self.prior = reference(prior)
        with patch.object(records, "Authority", return_value=current):
            self.s = Scenario(root)
        entry = self.s.git.entry
        entry["version"] = "v2.0.0"
        previous = prior.policy(denied=["v1.0.0"])
        self.policy = current.policy(entries=previous["releases"] + [entry], denied=previous["denied"])
        self.step = recovery.Transition(prior.stop, c.encode(previous),
                                        prior.transition(previous, current, self.policy),
                                        reference(current), c.encode(self.policy))
        self.batch = current.publish(self.policy)
        self.ci = p.CIResult("quince", entry["commit"], frozenset(current.profile["jobs"]))
        self.time = START
        self.restart()

    def restart(self):
        self.pub = self.s.open()
        self.pub.clock = lambda: self.time

    def reserve(self):
        self.pub.reserve_replacement(self.prior, self.step, self.batch, self.ci, START)

    def test_exact_replacement_after_draft_upload_receipt_and_promotion_cuts(self):
        self.reserve()
        self.assertFalse(self.s.store.sends)
        self.restart()
        with self.assertRaisesRegex(p.Indeterminate, "already started"):
            self.reserve()
        self.s.store.cut = ("1.timestamp.json", "after")
        with self.assertRaises(Interrupted):
            self.pub.resume(START, self.s.git)
        self.assertIsNone(self.s.git.public_entry)
        self.restart()

        def interrupt(*args):
            raise Interrupted

        with patch.object(observer.Gate, "accept", side_effect=interrupt), self.assertRaises(Interrupted):
            self.pub.resume(START, self.s.git)
        self.assertIsNone(self.s.git.public_entry)
        self.restart()
        publish = self.s.git.publish

        def lost(entry):
            publish(entry)
            raise Interrupted

        with patch.object(self.s.git, "publish", lost), self.assertRaises(Interrupted):
            self.pub.resume(START, self.s.git)
        self.assertIsNotNone(self.pub.reservation())
        self.restart()
        self.assertEqual(self.pub.resume(START, self.s.git), self.policy)
        self.assertEqual(len(self.s.store.sends), 4)
        self.assertEqual(len({c.decode(raw)["challenge"] for raw in self.s.request_log}), 3)
        self.assertEqual(sum(op == "publish" for op, _ in self.s.git.calls), 1)
        self.assertFalse(self.s.sign_log)

    def test_late_receipt_then_withdrawal(self):
        self.reserve()

        def slow(request, now):
            reply = self.s.observe(request, now)
            self.time += 120
            return reply

        self.pub.observe = slow
        with self.assertRaises(p.Indeterminate):
            self.pub.resume(START, self.s.git)
        self.assertIsNone(self.s.git.public_entry)
        self.restart()
        self.s.evidence = incidents.Evidence(notice=incidents.notice_reply(
            self.s.profile, self.s.authority.stop))
        with self.assertRaises(p.PublicationError):
            self.pub.resume(self.time, self.s.git)
        self.assertIsNone(self.s.git.public_entry)

    def test_wrong_checkpoint_ci_and_incomplete_archive(self):
        step = self.step
        self.step = replace(step, initial=c.encode(self.policy | {"denied": []}))
        with self.assertRaisesRegex(ValueError, "initial policy"):
            self.reserve()
        self.step = step
        ci = self.ci
        self.ci = replace(ci, successful_jobs=frozenset())
        with self.assertRaisesRegex(ValueError, "CI"):
            self.reserve()
        self.ci = ci
        del self.batch["1.snapshot.json"]
        with self.assertRaisesRegex(ValueError, "archive"):
            self.reserve()
        self.assertFalse(self.s.store.sends)
        self.assertIsNone(self.pub.reservation())
