"""Policy, independent observation and authenticated cross-generation controls."""

from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from . import bolt, contract as c, incidents, numbered, observer, records as r, recovery
from .test_replacement import reference


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.owner = r.Authority()
        self.first = self.owner.policy()
        self.legacy = self.first["releases"][0]
        self.coverage = (r.H(c.encode(self.legacy)),)
        self.start = dict(self.owner.policy(previous=self.first, k=2, minimum=2),
                          kind="policy-v3", commitments=[])
        self.entry = dict(self.legacy, version="v0.1.0", commit="c" * 40, tag="d" * 40)
        self.ref = bolt.reference(b"synthetic")
        self.next = dict(self.owner.policy(previous=self.start, k=2, minimum=2,
                                           entries=[self.legacy, self.entry]),
                         kind="policy-v3", commitments=[self.ref])

    def check(self, policy, previous=None):
        return r.policy(self.owner.profile, c.encode(policy), r.START, previous, coverage=self.coverage)

    def test_frozen_prefix_and_gap(self):
        self.check(self.first)
        self.check(self.start, self.first)
        self.check(self.next, self.first)
        self.check(self.next, self.start)
        with self.assertRaisesRegex(ValueError, "independent coverage"):
            r.policy(self.owner.profile, c.encode(self.start), r.START)
        with self.assertRaisesRegex(ValueError, "legacy release changed"):
            self.check(dict(self.first, releases=[self.entry]))
        with self.assertRaisesRegex(ValueError, "uncovered release"):
            self.check(dict(self.first, releases=self.next["releases"]))
        with self.assertRaisesRegex(ValueError, "activation"):
            self.check(dict(self.start, releases=self.next["releases"], commitments=[self.ref]),
                       self.first)
        with self.assertRaisesRegex(ValueError, "legacy kit"):
            self.check(dict(self.start, kit=self.first["kit"]), self.first)
        with self.assertRaisesRegex(ValueError, "downgrade"):
            self.check(self.owner.policy(previous=self.start, k=2, minimum=2), self.start)
        for refs in ([], [self.ref, self.ref], [dict(self.ref, size=True)],
                     [dict(self.ref, extra=True)], [dict(self.ref, size=65537)],
                     [dict(self.ref, sha384="A" * 96)]):
            with self.subTest(refs=refs), self.assertRaises(ValueError):
                self.check(dict(self.next, commitments=refs))
        later = dict(self.next, revision=6, commitments=[bolt.reference(b"substitute")])
        with self.assertRaisesRegex(ValueError, "changed companion"):
            self.check(later, self.next)

    def link(self, new, prior, initial):
        step = recovery.Transition(self.owner.stop, c.encode(prior),
                                   self.owner.transition(prior, new, initial),
                                   reference(new), c.encode(initial))
        return recovery.verify_link(self.owner.profile, step, r.START, coverage=self.coverage)[2]

    def test_signed_replacements_preserve_denied_commitments(self):
        new = r.Authority(generation=2)
        with self.assertRaisesRegex(ValueError, "downgrade"):
            self.link(new, self.start, new.policy())
        prior = dict(self.next, denied=[self.entry["version"]])
        first = dict(new.policy(entries=prior["releases"], denied=prior["denied"]),
                     kind="policy-v3", commitments=[self.ref])
        self.assertEqual(first, self.link(new, prior, first))
        for changed in (dict(first, denied=[]), dict(first, commitments=[]),
                        dict(first, commitments=[bolt.reference(b"substitute")]),
                        dict(first, releases=[self.entry, self.legacy])):
            with self.assertRaises(ValueError):
                self.link(new, prior, changed)
        moved = r.Authority(generation=2)
        moved.profile["git_origin"] += "/moved"
        initial = dict(moved.policy(entries=prior["releases"]), kind="policy-v3",
                       commitments=[self.ref])
        with self.assertRaisesRegex(ValueError, "original Git origin"):
            self.link(moved, self.next, initial)

    def test_observer_keeps_floor_and_stop_on_missing_companion(self):
        top = Path(self.enterContext(TemporaryDirectory()))
        profile = self.owner.profile
        peer = observer.Peer("independent")
        gate = observer.Gate(top / "gate", profile, peer)
        public = numbered.batch(3, self.owner.publish(self.next))
        source = numbered.Numbered(profile, public.get, 3)
        evidence = incidents.normal(profile)

        def watch():
            return observer.Observer(top / "observer", profile, self.owner.anchor,
                                     peer, lambda _: 2, coverage=self.coverage)

        def respond():
            return watch().respond(gate.issue(r.START, companions=1), r.START,
                                   lambda: source, lambda: evidence)

        self.assertIsNone(c.decode(respond().raw)["revision"])
        self.assertEqual(watch()._state()["policy"], self.next)
        public[r.companion_name(self.ref)] = b"synthetic"
        body = c.decode(respond().raw)
        self.assertEqual(body.pop("companions"), 1)
        body["kind"] = "receipt-v1"
        expected = 3, r.H(c.encode(self.next)), self.next["expires"]
        with self.assertRaisesRegex(ValueError, "missing companion observation"):
            gate.accept(observer.Reply(peer, c.encode(body)), r.START, expected)
        gate.accept(respond(), r.START, expected)
        del public[r.companion_name(self.ref)]
        evidence = replace(evidence, notice=incidents.notice_reply(profile, self.owner.stop))
        with self.assertRaisesRegex(ValueError, "withdrawal"):
            gate.accept(respond(), r.START, expected)
        self.assertEqual(gate.incident()["stop"], "valid")
