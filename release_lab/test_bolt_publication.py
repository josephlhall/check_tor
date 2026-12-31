"""Offline publisher cutover, withholding and reservation tests."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from . import bolt, contract as c, numbered, observer, private_history, records, recovery
from . import publication as p
from .test_numbered_publication import Git, R2, Scenario
from .test_replacement import reference


DIGEST = "0" * 51 + "1"
COMPANION = b"disposable companion fixture"


class CoveredGit(Git):
    hosting_pin = records.H(b"synthetic hosting intent")

    def __init__(self, signer):
        super().__init__()
        self.signer = signer
        self.entry.update(signer=signer, version="v1.1.0", commit="c" * 40, tag="d" * 40)

    def bolt_expectation(self):
        self.calls.append(("expectation",))
        return DIGEST

    def sign_companion(self, profile, entry, digest):
        if entry != self.entry or digest != DIGEST:
            raise AssertionError("wrong approved scope")
        self.calls.append(("companion",))
        return COMPANION

    def verify_companion(self, profile, entry, raw):
        if entry != self.entry or raw != COMPANION:
            raise AssertionError("wrong companion")
        return DIGEST

    def verify(self, entry, phase, *, bolt_digest=None):
        if bolt_digest != DIGEST:
            raise AssertionError("missing reviewed Bolt digest")
        super().verify(entry, phase)


class BoltPublicationTests(unittest.TestCase):
    def setUp(self):
        self.s = Scenario(Path(self.enterContext(TemporaryDirectory())))
        self.s.history = private_history.History.create(records.scope(self.s.profile))
        self.legacy = self.s.initial()
        self.coverage = tuple(records.H(c.encode(row)) for row in self.legacy["releases"])
        self.until = R2 + self.s.profile["lifetime"]
        self.archive = {}
        self.withheld = False
        self.git = CoveredGit(self.s.profile["signers"][0])
        self.companion = records.companion_name(bolt.reference(COMPANION))

    def observe(self, request, now):
        def get(name):
            if self.withheld and name == self.companion:
                return None
            return self.s.store.get(name)

        watch = observer.Observer(self.s.home / "bolt-observer", self.s.profile,
                                  self.s.authority.anchor, self.s.peer,
                                  lambda policy: policy["kit"]["body"]["revision"],
                                  coverage=self.coverage)
        return watch.respond(request, now, lambda: numbered.Numbered(self.s.profile, get),
                             lambda: self.s.evidence)

    def open(self):
        def preserve(revision, raw, batch, summary, git, entry):
            exact = (raw, batch, summary, entry)
            self.assertEqual(self.archive.setdefault(revision, exact), exact)

        mode = p.NumberedPublication(self.s.store, self.s.store, p.Continuity(self.s.witness_path),
                                     history=self.s.history, preserve=preserve)
        gate = observer.Gate(self.s.home / "gate.db", self.s.profile, self.s.peer)
        return p.Publisher(self.s.publisher_path, self.s.profile, self.s.authority.anchor, None,
                           self.s.sign, gate, self.observe, lambda: self.s.evidence,
                           preflight=lambda policy, now: True, numbered=mode, coverage=self.coverage)

    def activate(self, pub):
        target = self.s.authority.policy(R2, previous=self.legacy, k=2, minimum=2)
        new, preview = pub.preview_change(R2, self.until, activate=True,
                                          kit=target["kit"], locations=target["locations"])
        review = p.Change(self.s.profile["project"], 1, 1, R2,
                          preview["policy_digest"], preview["deadline"])
        return pub.change(review, new, R2)

    def release_preview(self, pub):
        review = p.Review(self.s.profile["project"], 1, 2, R2 + 1,
                          self.git.entry["version"], self.git.entry["commit"])
        ci = p.CIResult(review.project, review.commit, frozenset(self.s.profile["jobs"]))
        deadline = review.approved_at + self.s.profile["lifetime"]
        return review, ci, pub.preview_release(review, deadline, ci=ci, git=self.git)

    def test_activation_requires_raised_minimum_and_frozen_coverage(self):
        pub = self.open()
        target = self.s.authority.policy(R2, previous=self.legacy, k=2, minimum=1)
        with self.assertRaisesRegex(p.PublicationError, "new mandatory kit"):
            pub.preview_change(R2, self.until, activate=True,
                               kit=target["kit"], locations=target["locations"])
        activated = self.activate(pub)
        self.assertEqual(activated["kind"], "policy-v3")
        self.assertEqual(activated["releases"], self.legacy["releases"])
        self.assertEqual(activated["commitments"], [])
        self.assertEqual(set(self.archive[2][1]), {
            numbered.slot(2), "2.targets.json", "2.snapshot.json",
            c.digest(c.encode(activated)) + ".policy",
        })
        with self.assertRaisesRegex(p.Indeterminate, "frozen legacy coverage"):
            self.s.open()

    def test_companion_dependency_receipt_retry_and_quiet_renewal(self):
        from .test_history_report import reporter

        pub = self.open()
        self.activate(pub)
        review, ci, preview = self.release_preview(pub)
        self.assertEqual((preview["signer"], preview["bolt_digest"]), (self.git.signer, DIGEST))
        decision = p.Approval.confirm(review, preview)
        self.s.store.fault = self.companion
        with self.assertRaisesRegex(p.RetryablePublication, "write unconfirmed"):
            pub.release(decision, ci, self.git, R2 + 1)
        self.assertIsNone(self.s.store.get(numbered.slot(3)))
        self.assertEqual(self.archive[3][1][self.companion], COMPANION)
        self.withheld = True
        with self.assertRaisesRegex(p.Indeterminate, "independent observation failed"):
            self.open().resume(R2 + 2, self.git)
        self.assertIsNotNone(self.s.store.get(numbered.slot(3)))
        self.assertIsNone(self.git.public_entry)
        self.withheld = False
        settled = self.open().resume(R2 + 3, self.git)
        self.assertEqual(settled["commitments"], [bolt.reference(COMPANION)])
        sent_names = [name for name, _ in self.s.store.sends]
        self.assertLess(sent_names.index(self.companion), sent_names.index(numbered.slot(3)))
        self.assertEqual(self.git.calls.count(("expectation",)), 1)
        self.assertEqual(self.git.calls.count(("companion",)), 1)
        self.assertEqual(self.git.calls.count(("sign", review.commit)), 1)
        self.assertEqual(len(self.s.sign_log), 3)

        history = reporter(self.s.home / "report", self.s.authority, self.coverage, 3)
        history.observe(self.s.store.get, clock=lambda: R2 + 3)
        calls, sends = self.git.calls.copy(), len(self.s.store.sends)
        pub = self.open()
        renewal = p.Renewal(review.project, 1, 3, R2 + 4)
        preview = pub.preview_renewal(R2 + 4, renewal.approved_at + self.s.profile["lifetime"])
        renewed = pub.renew(p.Approval.confirm(renewal, preview), R2 + 4)
        self.assertEqual(renewed["commitments"], settled["commitments"])
        history.observe(self.s.store.get, clock=lambda: R2 + 4)
        row = history.report()["rows"][-1]
        self.assertEqual((row["decision"], row["covered"]), ("renewed", [review.version]))
        self.assertEqual(self.git.calls, calls)
        self.assertEqual(len(self.s.store.sends) - sends, 4)

    def test_changed_hosting_after_review(self):
        pub = self.open()
        self.activate(pub)
        review, ci, preview = self.release_preview(pub)
        self.git.hosting_pin = records.H(b"different run or release notes")
        with self.assertRaisesRegex(p.PublicationError, "differs from preview"):
            pub.release(p.Approval.confirm(review, preview), ci, self.git, R2 + 1)
        self.assertIsNone(pub.reservation())
        self.assertNotIn(("sign", review.commit), self.git.calls)

    def test_uncertain_companion_signing_leaves_supervised_claim(self):
        pub = self.open()
        self.activate(pub)
        review, ci, preview = self.release_preview(pub)
        approval = p.Approval.confirm(review, preview)
        with patch.object(self.git, "sign_companion", side_effect=InterruptedError):
            with self.assertRaises(InterruptedError):
                pub.release(approval, ci, self.git, R2 + 1)
        self.assertIn(self.s.history.name(3, "claim"), self.s.history.store.versions)
        self.assertNotIn(self.s.history.name(3, "batch"), self.s.history.store.versions)
        with patch.object(self.git, "sign_companion", side_effect=AssertionError):
            with self.assertRaises(p.Indeterminate):
                self.open().release(approval, ci, self.git, R2 + 1)
        self.assertIsNone(self.s.store.get(numbered.slot(3)))

    def test_replacement_rehosts_exact_retained_and_new_companions(self):
        prior = self.s.authority
        visible = b"retained companion of a now-denied release"
        name = records.companion_name(bolt.reference(visible))
        denied = dict(self.git.entry, version="v1.0.1", tag="e" * 40)
        previous = prior.policy(R2, previous=self.legacy, k=2, minimum=2,
                                entries=self.legacy["releases"] + [denied],
                                denied=[denied["version"]])
        previous.update(kind="policy-v3", commitments=[bolt.reference(visible)])
        self.s = Scenario(self.s.home / "replacement", generation=2)
        current = self.s.authority
        policy = current.policy(R2 + 1, entries=previous["releases"] + [self.git.entry],
                                denied=previous["denied"])
        policy.update(kind="policy-v3", commitments=previous["commitments"] + [bolt.reference(COMPANION)])
        step = recovery.Transition(prior.stop, c.encode(previous),
                                   prior.transition(previous, current, policy),
                                   reference(current), c.encode(policy))
        logical = current.publish(policy)
        ci = p.CIResult(current.profile["project"], self.git.entry["commit"],
                        frozenset(current.profile["jobs"]))
        self.s.history = private_history.History.create(records.scope(self.s.profile))
        pub = self.open()
        pub.clock = lambda: R2 + 1
        with self.assertRaisesRegex(ValueError, "incomplete replacement archive"):
            pub.reserve_replacement(reference(prior), step, logical | {self.companion: COMPANION},
                                    ci, R2 + 1)
        with self.assertRaisesRegex(p.PublicationError, "missing or differing commitment"):
            pub.reserve_replacement(reference(prior), step,
                                    logical | {name: b"incorrect", self.companion: COMPANION},
                                    ci, R2 + 1)
        self.assertFalse(self.s.store.sends)
        self.assertIsNone(pub.reservation())
        pub.reserve_replacement(reference(prior), step,
                                logical | {name: visible, self.companion: COMPANION}, ci, R2 + 1)
        self.assertEqual(pub.resume(R2 + 1, self.git), policy)
        self.assertEqual(self.s.store.get(name), visible)
        self.assertEqual(self.s.store.get(self.companion), COMPANION)
        self.assertEqual(self.s.store.sends[-1][0], numbered.slot(1))
        self.assertNotIn(("companion",), self.git.calls)
        self.assertFalse(self.s.sign_log)
