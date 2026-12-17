"""Independent observer transport, civil cadence and incident notification tests."""

from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zoneinfo import ZoneInfo

from . import contract as c, incidents, observer as o, records, tufpath
from .test_publication import timestamp_expiry

DAY = 86400
HOUR = 3600
WEEK = 7 * DAY
NY = ZoneInfo("America/New_York")


def at(month, day, hour, minute=0):
    return int(datetime(2027, month, day, hour, minute, tzinfo=NY).timestamp())


class ObserverTest(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.authority = records.Authority()
        self.profile = self.authority.profile
        self.peer = o.Peer("independent")
        self.installation = 1
        self.incidents = incidents.normal(self.profile)
        self.watcher = self.open()
        self.first = self.authority.policy()
        self.objects = self.authority.publish(self.first)

    def read_objects(self):
        return self.objects.copy()

    def evidence(self):
        return self.incidents

    def open(self):
        return o.Observer(self.home / "watcher", self.profile, self.authority.anchor,
                          self.peer, lambda policy: self.installation)

    def gate(self):
        return o.Gate(self.home / "gate.db", self.profile, self.peer)

    def reply(self, raw, now):
        return self.watcher.respond(raw, now, self.read_objects, self.evidence)

    def expected(self, policy=None, deadline=None):
        policy = self.first if policy is None else policy
        return policy["revision"], records.H(c.encode(policy)), deadline or policy["expires"]

    def test_expired_request_preserves_time_and_stop_before_refusing(self):
        expiry = self.first["expires"]
        request = self.gate().issue(expiry - 120)
        with self.assertRaisesRegex(ValueError, "request expired"):
            self.reply(request, expiry)
        self.watcher = self.open()
        rolled_back = c.decode(self.reply(request, expiry - 1).raw)
        self.assertIsNone(rolled_back["revision"])

        self.incidents = replace(self.incidents, notice=incidents.notice_reply(
            self.profile, self.authority.stop))
        with self.assertRaisesRegex(ValueError, "request expired"):
            self.reply(request, expiry)
        self.incidents = incidents.normal(self.profile)
        fresh = self.authority.policy(expiry, previous=self.first)
        self.objects.update(self.authority.publish(fresh))
        result = self.open().evaluate(expiry + 1, self.read_objects, self.evidence)
        self.assertTrue(result.withdrawal)
        self.assertEqual(result.decision, (None, None, None))

    def test_transport_exact_decision_challenge_and_scope(self):
        now = self.first["approved"]
        gate = self.gate()

        def normal(when=now):
            request = gate.issue(when)
            return self.reply(request, when)

        receipt = normal()
        self.assertEqual(gate.accept(receipt, now, self.expected())["revision"], 1)
        with self.assertRaisesRegex(ValueError, "outstanding"):
            gate.accept(receipt, now, self.expected())
        with self.assertRaisesRegex(ValueError, "outstanding"):
            self.gate().accept(receipt, now, self.expected())
        gate = self.gate()
        previous = receipt
        for modification, reason in [
            (None, "authenticated peer"),
            ({"project": "foreign"}, "identity"),
            ({"profile": "f"*64}, "identity"),
            ({"observed": now + 1}, "window"),
            ({"revision": None, "policy": None, "deadline": None}, "decision"),
            ({"dns": ["check", "unknown"]}, "incident readback"),
        ]:
            with self.subTest(reason=reason):
                fresh = normal()
                if modification is None:
                    candidate = o.Reply(o.Peer(self.peer.name), fresh.raw)
                else:
                    body = c.decode(fresh.raw) | modification
                    candidate = o.Reply(self.peer, c.encode(body))
                with self.assertRaisesRegex(ValueError, reason):
                    gate.accept(candidate, now, self.expected())
        normal()
        with self.assertRaisesRegex(ValueError, "challenge mismatch"):
            gate.accept(previous, now, self.expected())
        current = normal()
        self.assertIsNotNone(gate.accept(current, now + 119, self.expected()))
        current = normal(now + 120)
        with self.assertRaisesRegex(ValueError, "challenge window"):
            gate.accept(current, now + 240, self.expected())
        with self.assertRaisesRegex(ValueError, "clock regressed"):
            self.gate().issue(now + 239)

    def test_valid_different_decision_and_late_authenticated_hold(self):
        now = records.START + 60
        second = self.authority.policy(now, previous=self.first)
        self.objects.update(self.authority.publish(second))
        gate = self.gate()
        reply = self.reply(gate.issue(now), now)
        self.assertEqual(c.decode(reply.raw)["policy"], records.H(c.encode(second)))
        with self.assertRaisesRegex(ValueError, "mismatched"):
            gate.accept(reply, now, self.expected())
        good = self.reply(gate.issue(now), now)
        self.assertEqual(gate.accept(good, now, self.expected(second))["revision"], 2)
        raw = gate.issue(now)
        body = c.decode(self.reply(raw, now).raw)
        digest = records.H(self.authority.stop)
        body.update(dns=["hold", "check"], dns_sha384=[digest, None])
        with self.assertRaisesRegex(ValueError, "withdrawal"):
            gate.accept(o.Reply(self.peer, c.encode(body)), now + 120, self.expected(second))
        gate = self.gate()
        self.assertEqual(gate.incident()["dns_sha384"], [digest, None])

    def test_C18_missed_renewal_silence_and_five_day_gap(self):
        start = records.START
        monitor = o.Monitor(self.home / "monitor.db", self.profile, start)
        monitor.sample(self.watcher.evaluate(start, self.read_objects, self.evidence))
        cutoff = at(1, 12, 10)
        self.assertEqual(monitor.alerts(cutoff), {"silence", "missed"})
        self.watcher = self.open()
        monitor = o.Monitor(self.home / "monitor.db", self.profile, start)
        monitor.sample(self.watcher.evaluate(cutoff, self.read_objects, self.evidence))
        self.assertEqual(monitor.alerts(cutoff), {"missed"})
        expiry = self.first["expires"]
        expired = self.watcher.evaluate(expiry, self.read_objects, self.evidence)
        self.assertEqual(expired.decision, (None, None, None))
        self.assertEqual(expired.deadline, expiry)
        monitor.sample(expired)
        self.assertEqual(monitor.alerts(expiry), {"expired", "missed", "unverified"})
        next_approval = records.START + 2 * WEEK
        self.assertEqual(next_approval - expiry, 5 * DAY)
        second = self.authority.policy(next_approval, previous=self.first)
        self.objects.update(self.authority.publish(second))
        monitor.sample(self.watcher.evaluate(next_approval, self.read_objects, self.evidence))
        self.assertEqual(monitor.alerts(next_approval), set())

    def test_monitored_expiry_survives_clock_regression_and_signer_outage(self):
        start, expiry = self.first["approved"], self.first["expires"]
        path = self.home / "clock-monitor.db"
        # Prepare the public evidence before taking the signer offline.
        stop = incidents.Evidence((None, None), incidents.notice_reply(self.profile, self.authority.stop))
        with patch.object(tufpath, "_sign", side_effect=OSError("signer offline")) as signer:
            monitor = o.Monitor(path, self.profile, start)
            monitor.sample(self.watcher.evaluate(start, self.read_objects, self.evidence))
            self.assertEqual(monitor.alerts(expiry), {"expired", "missed", "silence"})
            monitor = o.Monitor(path, self.profile, start)
            watcher = self.open()
            # Still-valid TUF bytes replayed one second earlier cannot refresh liveness.
            earlier = watcher.evaluate(expiry - 1, self.read_objects, self.evidence)
            self.assertEqual(earlier.decision, self.expected())
            monitor.sample(earlier)
            expected = {"expired", "missed", "silence", "clock-regressed"}
            self.assertEqual(monitor.alerts(expiry - 1), expected)
            self.incidents = stop
            monitor.sample(watcher.evaluate(expiry - 1, self.read_objects, self.evidence))
            expected.add("withdrawal")
            self.assertEqual(monitor.alerts(expiry - 1), expected)
            monitor = o.Monitor(path, self.profile, start)
            self.assertEqual(monitor.alerts(expiry - 1), expected)
            self.assertEqual(monitor.alerts(expiry), expected - {"clock-regressed"})
            signer.assert_not_called()

    def test_refused_sample_retains_monitor_time_and_stop(self):
        start, expiry = self.first["approved"], self.first["expires"]
        path = self.home / "sample-monitor.db"
        monitor = o.Monitor(path, self.profile, start)
        sample = self.watcher.evaluate(start, self.read_objects, self.evidence)
        monitor.sample(sample)
        with self.assertRaisesRegex(ValueError, "policy scope"):
            monitor.sample(replace(sample, now=expiry, withdrawal=True,
                                   policy=self.first | {"project": "foreign"}))
        monitor = o.Monitor(path, self.profile, start)
        self.assertEqual(monitor.alerts(expiry - 1),
                         {"clock-regressed", "expired", "missed", "silence", "withdrawal"})

    def test_C19_civil_window_and_earliest_role_deadline(self):
        tests = [
            (at(1, 12, 9), at(1, 19, 10), 47),
            (at(1, 12, 10), at(1, 19, 10), 48),
            (at(3, 9, 8), at(3, 16, 10), 47),
            (at(3, 9, 10), at(3, 16, 10), 49),
            (at(11, 2, 8), at(11, 9, 10), 45),
            (at(11, 2, 10), at(11, 9, 10), 47),
        ]
        for approved, cutoff, hours in tests:
            with self.subTest(approved=approved):
                opening, closing = o._weekly_window(approved)
                self.assertLessEqual(opening, approved)
                self.assertLessEqual(approved, closing)
                self.assertEqual(approved + records.LIFETIME - cutoff, hours * HOUR)

        due = at(1, 12, 10)
        for early_role in ("timestamp", "root"):
            with self.subTest(role=early_role):
                owner = records.Authority("second")
                deadline = due + HOUR
                if early_role == "root":
                    root = tufpath._metadata(owner.anchor, "root")
                    root.signed.expires = datetime.fromtimestamp(deadline, timezone.utc)
                    owner.anchor = tufpath._sign(root.signed, owner.keys["root"])
                    owner.profile["anchor"] = c.digest(owner.anchor)
                first = owner.policy()
                batch = owner.publish(first)
                if early_role == "timestamp":
                    batch = timestamp_expiry(owner, batch, deadline)
                profile = owner.profile
                watcher = o.Observer(self.home / early_role, profile, owner.anchor, self.peer, lambda _: 1)
                monitor = o.Monitor(self.home / f"{early_role}.db", profile, records.START)
                normal = lambda: incidents.normal(profile)
                read = lambda: batch
                sample = watcher.evaluate(due, read, normal)
                self.assertEqual(sample.deadline, deadline)
                monitor.sample(sample)
                self.assertEqual(monitor.alerts(due), {"urgent", "missed"})

                def offline():
                    raise OSError("public read unavailable")

                monitor.sample(watcher.evaluate(due + 1, offline, normal))
                self.assertEqual(monitor.alerts(due + 1), {"urgent", "missed", "unverified"})
                result = watcher.evaluate(deadline, read, normal)
                monitor.sample(result)
                self.assertEqual(result.decision, (None, None, None))
                self.assertEqual(monitor.alerts(deadline), {"expired", "missed", "unverified"})

    def test_C19_approval_at_cutoff_and_late_current_week(self):
        for approved in (at(1, 12, 9), at(1, 12, 10), at(1, 12, 10, 1)):
            with self.subTest(approved=approved):
                home = self.home / str(approved)
                watcher = o.Observer(home, self.profile, self.authority.anchor, self.peer, lambda _: 1)
                monitor = o.Monitor(home / "monitor.db", self.profile, records.START)
                due = at(1, 12, 10)
                self.assertIn("missed", monitor.alerts(due))
                policy = self.authority.policy(approved, previous=self.first)
                self.objects.update(self.authority.publish(policy))
                observed = max(due, approved)
                monitor.sample(watcher.evaluate(observed, self.read_objects, self.evidence))
                self.assertEqual(monitor.alerts(observed), set())

    def test_C20_observer_stall_and_withdrawal_notification(self):
        start, due = records.START, at(1, 12, 10)
        path = self.home / "monitor.db"
        monitor = o.Monitor(path, self.profile, start)
        sink = o.NotificationSink({"email": "shared", "push": "shared", "local": "local"},
                                  dropped={"email"})
        gate = self.gate()
        sent = self.reply(gate.issue(start), start)
        gate.accept(sent, start, self.expected())
        monitor.sample(self.watcher.evaluate(start, self.read_objects, self.evidence))
        with self.assertRaisesRegex(ValueError, "outstanding"):
            self.gate().accept(sent, start, self.expected())
        self.assertEqual(monitor.alerts(due), {"silence", "missed"})
        self.assertEqual({item.event for item in monitor.notify(due, sink)}, {"silence", "missed"})
        self.incidents = incidents.Evidence((None, None),
                                           incidents.notice_reply(self.profile, self.authority.stop))
        monitor.sample(self.watcher.evaluate(due, self.read_objects, self.evidence))
        self.assertEqual(monitor.alerts(due), {"missed", "unverified", "withdrawal"})
        notices = monitor.notify(due, sink)
        self.assertEqual({item.event for item in notices}, {"unverified", "withdrawal"})
        withdrawal = {item.route: item for item in notices if item.event == "withdrawal"}
        email, push = withdrawal["email"], withdrawal["push"]
        self.assertEqual(o.Monitor(path, self.profile, start).notify(due, sink), ())
        self.incidents = incidents.normal(self.profile)
        monitor.sample(self.open().evaluate(due + 1, self.read_objects, self.evidence))
        self.assertIn("withdrawal", monitor.alerts(due + 1))
        for message in (email, push):
            sink.deliver(message)
        self.assertTrue(email.accepted)
        self.assertFalse(email.delivered)
        with self.assertRaisesRegex(ValueError, "delivery"):
            sink.acknowledge(email)
        self.assertTrue(push.delivered)
        self.assertFalse(push.acknowledged)
        sink.acknowledge(push)
        self.assertTrue(push.acknowledged)
        sink.offline.add("shared")
        expiry = self.first["expires"]
        notices = monitor.notify(expiry, sink)
        self.assertEqual({item.event for item in notices}, {"expired", "silence"})
        self.assertEqual({item.route: item.accepted for item in notices if item.event == "expired"},
                         {"email": False, "push": False, "local": True})
        self.assertIn("withdrawal", monitor.alerts(expiry))
        sink.offline.clear()
        monitor = o.Monitor(path, self.profile, start)
        retried = monitor.notify(expiry, sink)
        self.assertEqual({item.event for item in retried}, {"expired", "silence"})
        self.assertTrue(all(item.accepted for item in retried))
        self.assertEqual(monitor.notify(expiry, sink), ())

    def test_incompatible_kit_retains_authenticated_floor_and_last_confirmation(self):
        start, due = self.first["approved"], at(1, 12, 10)
        monitor = o.Monitor(self.home / "monitor.db", self.profile, start)
        monitor.sample(self.watcher.evaluate(start, self.read_objects, self.evidence))
        next_policy = self.authority.policy(due, previous=self.first, k=2, minimum=2)
        deadline = due + HOUR
        public = self.authority.publish(next_policy)
        self.objects.update(timestamp_expiry(self.authority, public, deadline))
        denied = self.watcher.evaluate(due, self.read_objects, self.evidence)
        self.assertEqual(denied.decision, (None, None, None))
        self.assertIn("incompatible", denied.error)
        monitor.sample(denied)
        status = monitor.status(due)
        self.assertEqual(status.alerts, {"missed", "unverified", "urgent"})
        self.assertEqual(status.last_confirmed, self.expected())
        self.assertEqual(status.conservative_deadline, deadline)

        # New TUF metadata carrying R1 passes the TUF version check but must fail the policy floor.
        self.objects.update(tufpath.publish(self.authority.keys, 3, c.encode(self.first), due + 1))
        stale = self.open().evaluate(due + 1, self.read_objects, self.evidence)
        self.assertIn("policy regression", stale.error)
        self.assertEqual(stale.decision, (None, None, None))
        self.assertEqual(stale.deadline, deadline)

    def test_recheck_incidents_during_failed_read_and_incompatible_installation(self):
        now = self.first["approved"]
        self.assertEqual(self.watcher.evaluate(now, self.read_objects, self.evidence).policy, self.first)
        next_policy = self.authority.policy(now + 1, previous=self.first, k=3, minimum=3)
        self.objects.update(self.authority.publish(next_policy))
        unavailable = self.watcher.evaluate(now + 1, self.read_objects, self.evidence)
        self.assertEqual(unavailable.decision, (None, None, None))
        self.assertEqual(unavailable.deadline, self.first["expires"])
        self.installation = 3
        watcher = self.open()
        self.assertEqual(watcher.evaluate(now + 2, self.read_objects, self.evidence).policy, next_policy)

        def failed():
            self.incidents = incidents.Evidence((None, None),
                                               incidents.notice_reply(self.profile, self.authority.stop))
            raise OSError("read failed during stop")

        withdrawal = watcher.evaluate(now + 3, failed, self.evidence)
        self.assertIsNone(withdrawal.policy)
        self.assertEqual(withdrawal.stop_sha384, records.H(self.authority.stop))
        self.assertTrue(withdrawal.withdrawal)
