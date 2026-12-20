"""Guided numbered renewal using an advancing synthetic clock and offline adapters."""

import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path

from . import contract as c, local_peer, numbered, observer, renewal, schedule
from . import publication as p
from .test_numbered_publication import Interrupted, R2, Scenario
from .test_schedule import Provider


class GuidedRenewalTests(unittest.TestCase):
    def setUp(self):
        self.scenario = Scenario(Path(self.enterContext(tempfile.TemporaryDirectory())),
                                 origins=local_peer.origins, peer="independent")
        self.scenario.initial()
        self.reviewed = []
        self.now = R2
        self.waited = []
        self.provider = Provider()
        self.provider.now = self.now
        self.checks = schedule.Checks({"pending": "https://checks.invalid/pending"}, self.provider)

    def open(self, observe=None):
        pub = self.scenario.open(observe)
        pub.clock = lambda: self.now
        return pub

    def approve(self, preview):
        self.reviewed.append(preview)
        self.now += 10  # Reading the preview takes time.
        scope = preview["scope"]
        request = p.Renewal(scope["project"], scope["generation"],
                            preview["previous"], preview["approved"])
        return p.Approval.confirm(request, preview, approved_at=self.now)

    def wait(self, seconds):
        self.waited.append(seconds)
        self.now += seconds

    def run_renewal(self, pub, **options):
        deadline = R2 + self.scenario.profile["lifetime"]
        return renewal.run(pub, deadline, self.approve, self.checks, wait=self.wait, **options)

    def test_saturday_approval_then_tuesday_renewal(self):
        # The fixture's R2 is Tuesday at 09:00 New York time.
        saturday = R2 - 3 * 86400
        monitor = observer.Monitor(self.scenario.home / "week.db", self.scenario.profile, saturday)
        for index, when in enumerate((saturday, R2, R2 + 7 * 86400), start=2):
            self.now = self.provider.now = when
            policy = renewal.run(self.open(), when + 216 * 3600, self.approve, self.checks)
            self.assertEqual((policy["revision"], policy["approved"], policy["expires"]),
                             (index, when, when + 216 * 3600))
            self.assertEqual(self.open().summary()["confirmed_at"], when + 10)
            monitor.sample(self.scenario.latest(when + 15))
            self.assertNotIn("missed", monitor.status(when + 3600).alerts)
        self.assertEqual(len(self.reviewed), 3)

    def test_busy_observer_and_lost_response_use_fresh_challenges_with_one_review(self):
        requested = []
        overlapping = self.scenario.home / "overlap"
        overlapping.mkdir()
        anchor = self.scenario.authority.anchor
        grant = self.scenario.sign_log[0][0]["kit"]
        local_peer.configure(overlapping, self.scenario.profile, anchor, grant)
        child = local_peer.Child(overlapping, self.scenario.peer)
        public = overlapping / "public"

        def observe(raw, now):
            requested.append(c.decode(raw))
            for name, contents in self.scenario.store._objects.items():
                (public / name).write_bytes(contents)
            reply = child(raw, now)
            if len(requested) == 2:
                raise TimeoutError("synthetic response lost after successful observation")
            return reply

        with ExitStack() as overlap:
            overlap.enter_context(local_peer.service(overlapping)._locked())

            def wait(seconds):
                overlap.close()
                self.wait(seconds)

            pub = self.open(observe)
            deadline = R2 + self.scenario.profile["lifetime"]
            result = renewal.run(pub, deadline, self.approve, self.checks, wait=wait)
        self.assertEqual((result["revision"], result["approved"]), (2, R2))
        self.assertEqual(len(self.reviewed), 1)
        self.assertEqual([request["issued"] for request in requested], [R2 + 10, R2 + 40, R2 + 130])
        self.assertEqual(len({request["challenge"] for request in requested}), 3)
        self.assertEqual(self.waited, [30, 90])
        self.assertEqual(self.provider.accepted, [("pending", True), ("pending", False)])
        self.assertEqual(len(self.scenario.sign_log), 2)
        self.assertEqual(len(self.scenario.store.sends), 8)

    def test_restart_resumes_exact_reserved_bytes_without_review_or_signing(self):
        self.scenario.store.cut = (numbered.slot(2), "after")
        with self.assertRaises(Interrupted):
            self.run_renewal(self.open())
        before = self.scenario.store.sends.copy()
        first = self.open().reservation()
        self.assertEqual(len(self.reviewed), 1)
        self.now += 1
        result = self.run_renewal(self.open())
        self.assertEqual(first["policy_digest"], c.digest(c.encode(result)))
        self.assertEqual(self.scenario.store.sends, before)
        self.assertEqual(len(self.scenario.sign_log), 2)
        self.assertEqual(len(self.reviewed), 1)
        self.assertEqual(self.provider.accepted, [("pending", True), ("pending", False)])

    def test_contention_exhausts_budget_with_reservation_and_alert_intact(self):
        requested = []

        def busy(raw, now):
            requested.append(raw)
            raise BlockingIOError

        pub = self.open(busy)
        with self.assertRaisesRegex(p.Indeterminate, "observation failed"):
            self.run_renewal(pub, attempts=2)
        self.assertEqual(len(set(requested)), 2)
        self.assertEqual(pub.pending_status(self.now).revision, 2)
        self.assertEqual(self.waited, [30])
        self.assertEqual(self.provider.accepted, [("pending", True), ("pending", True)])
        self.assertEqual(len(self.scenario.sign_log), 2)

    def test_expiry_during_transport_prevents_retry_and_preserves_pending(self):
        def slow(raw, now):
            self.now = R2 + self.scenario.profile["lifetime"]
            raise TimeoutError

        pub = self.open(slow)
        with self.assertRaises(p.StalledReservation):
            self.run_renewal(pub)
        self.assertTrue(pub.pending_status(self.now).expired)
        self.assertEqual(self.waited, [])
        self.assertEqual(self.provider.accepted, [("pending", True)])

    def test_requires_live_clock_before_preview(self):
        with self.assertRaisesRegex(p.PublicationError, "live clock"):
            self.run_renewal(self.scenario.open())
        self.assertEqual(self.reviewed, [])
        self.assertEqual(len(self.scenario.sign_log), 1)

    def test_reports_notification_rejection_without_reverting_confirmation(self):
        self.provider.faults["pending"] = "reject"
        pub = self.open()
        with self.assertRaisesRegex(p.Indeterminate, "renewal confirmed; pending notification"):
            self.run_renewal(pub)
        self.assertEqual(pub.active(self.now)["revision"], 2)
        self.assertIsNone(pub.pending_status(self.now))
