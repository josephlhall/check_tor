"""Portable alert cadence with an independent synthetic silence detector."""

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

from . import journal, local_peer, numbered, observer, schedule, wire
from . import records as r
from .test_observer import at

EVENTS = ("withdrawal", "observation", "renewal")
URLS = {event: "https://checks.invalid/" + event for event in EVENTS}


class Provider:
    def __init__(self):
        self.faults = {}
        self.pulses = {}
        self.accepted = []
        self.delivered = []
        self.queue = []

    def __call__(self, request, *, timeout, max_bytes):
        assert request.body == b"" and request.method == "POST" and not request.headers
        assert timeout == 4 and max_bytes == 256
        event = request.url.split("/")[3]
        failed = request.url.endswith("/fail")
        fault = self.faults.get(event)
        if fault == "delay":
            self.queue.append(request)
            raise TimeoutError
        if fault == "timeout":
            raise TimeoutError(request.url)
        if fault == "reject":
            return wire.Response(request.url, 403)
        self.pulses[event] = self.now, failed
        self.accepted.append((event, failed))
        if not fault:
            self.delivered.extend((event, failed, route) for route in ("email", "Signal"))
        return wire.Response(request.url, 200, body=b"OK")

    def silent(self, now):
        return now - self.pulses["observation"][0] >= 86400


class Schedule(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.a = r.Authority()
        local_peer.origins(self.a)
        self.policy = self.a.policy()
        local_peer.configure(self.home, self.a.profile, self.a.anchor, self.policy["kit"])
        self.public = self.home / "public"
        self.write()
        journal.save(self.home / "config/notifications.json", dict(start=r.START, checks=URLS))
        self.provider = Provider()

    def write(self):
        for name, raw in numbered.batch(self.policy["revision"], self.a.publish(self.policy)).items():
            (self.public / name).write_bytes(raw)

    def tick(self, now):
        self.provider.now = now
        return schedule.run(local_peer.service(self.home), now, self.provider)[0].alerts

    def test_two_events_loss_and_restart(self):
        provider = self.provider
        self.assertFalse(self.tick(r.START))
        due = at(1, 12, 10)
        self.assertTrue(provider.silent(due))
        self.assertIn("missed", self.tick(due))
        self.assertFalse(provider.silent(due))
        (self.public / "stop.json").write_bytes(self.a.stop)
        provider.faults.update(renewal="timeout", withdrawal="drop", observation="reject")
        with self.assertRaisesRegex(ValueError, "^notification acceptance incomplete$"):
            self.tick(due + 1)
        self.assertIn(("withdrawal", True), provider.accepted)
        self.assertNotIn(("withdrawal", True, "Signal"), provider.delivered)
        (self.public / "stop.json").unlink()
        provider.faults = dict.fromkeys(EVENTS, "timeout")
        with self.assertRaises(ValueError):
            self.tick(due + 2)
        provider.faults.clear()
        self.assertTrue({"missed", "withdrawal"} <= self.tick(due + 3))
        for route in ("email", "Signal"):
            for event in ("renewal", "withdrawal"):
                self.assertIn((event, True, route), provider.delivered)
        self.assertIn("clock-regressed", self.tick(due))
        self.assertIn("expired", self.tick(self.policy["expires"]))

    def test_notification_outage_cannot_suppress_stop(self):
        settings = self.home / "config/notifications.json"
        good = settings.read_bytes()
        settings.unlink()
        (self.public / "stop.json").write_bytes(self.a.stop)
        with self.assertRaises(FileNotFoundError):
            self.tick(r.START)
        settings.write_bytes(good)
        (self.public / "stop.json").unlink()
        self.assertIn("withdrawal", self.tick(r.START + 5))

    def test_requested_observation_shares_clock_floor_with_schedule(self):
        from .observer import Gate
        service = local_peer.service(self.home)
        raw = Gate(self.home / "gate", self.a.profile, service.peer).issue(r.START + 60)
        service.observe(raw, r.START + 60)
        self.tick(r.START)
        self.assertTrue(self.provider.pulses["observation"][1])

    def test_late_approval_and_separate_pending(self):
        due = at(1, 12, 10)
        self.tick(r.START)
        self.tick(due - 1)
        self.assertEqual(self.provider.pulses["renewal"], (r.START, False))
        self.assertIn("missed", self.tick(due))
        checks = schedule.Checks({"pending": "https://checks.invalid/pending"}, self.provider)
        publisher = Mock()
        publisher.path = self.home / "publisher.db"
        publisher.pending_status.return_value = object()
        self.assertTrue(schedule.pending(publisher, due, checks).failed)
        self.policy = self.a.policy(due + 1, self.policy)
        self.write()
        self.assertFalse(self.tick(due + 1))
        self.assertTrue(self.provider.pulses["pending"][1])
        publisher.pending_status.return_value = None
        self.assertFalse(schedule.pending(publisher, due + 1, checks).failed)
        publisher.pending_status.side_effect = OSError()
        self.assertTrue(schedule.pending(publisher, due + 1, checks).failed)
        publisher.resume.assert_not_called()

    def test_concurrent_pending_send_cannot_overtake_a_delayed_sample(self):
        publisher = Mock()
        publisher.path = self.home / "publisher.db"
        publisher.pending_status.return_value = object()
        signals = []

        def delayed_send(request, **bounds):
            publisher.pending_status.return_value = None
            signals.append(schedule.pending(publisher, r.START + 1, checks))
            return self.provider(request, **bounds)

        checks = schedule.Checks({"pending": "https://checks.invalid/pending"}, delayed_send)
        self.provider.now = r.START
        self.assertTrue(schedule.pending(publisher, r.START, checks).accepted)
        self.assertEqual(signals, [schedule.Signal("pending", True, False)])
        self.assertEqual(self.provider.accepted, [("pending", True)])
        checks = schedule.Checks({"pending": "https://checks.invalid/pending"}, self.provider)
        self.assertTrue(schedule.pending(publisher, r.START + 2, checks).accepted)
        self.assertEqual(self.provider.accepted, [("pending", True), ("pending", False)])

    def test_delayed_success_can_only_change_provider_view(self):
        self.provider.faults["renewal"] = "delay"
        with self.assertRaises(ValueError):
            self.tick(r.START)
        self.provider.faults.clear()
        due = at(1, 12, 10)
        self.assertIn("missed", self.tick(due))
        self.assertTrue(self.provider.pulses["renewal"][1])
        self.provider(self.provider.queue.pop(), timeout=4, max_bytes=256)
        self.assertFalse(self.provider.pulses["renewal"][1])
        self.assertIn("missed", self.tick(due + 300))
        self.assertTrue(self.provider.pulses["renewal"][1])

    def test_early_deadline_and_delayed_prior_sample(self):
        monitor = observer.Monitor(self.home / "monitor", self.a.profile, r.START)
        checks = schedule.Checks(URLS, self.provider)
        result = local_peer.service(self.home).scheduled(r.START, lambda result: result)
        self.provider.now = r.START
        urgent = replace(result, deadline=r.START + 500)
        status, _ = schedule.report(monitor, urgent, checks)
        self.assertIn("urgent", status.alerts)
        later = replace(urgent, now=r.START + 500, policy=None, deadline=result.deadline)
        self.assertIn("expired", schedule.report(monitor, later, checks)[0].alerts)
        status, signals = schedule.report(monitor, result, checks)
        self.assertIn("expired", status.alerts)
        self.assertTrue(next(item.failed for item in signals if item.event == "renewal"))

    def test_reporter_does_not_clear_a_newer_warning(self):
        from .test_history_report import Scenario

        s = Scenario(self.home)
        now = s.record()["observed"]
        with self.assertRaises(TimeoutError):
            s.history.observe(s.objects.get, clock=iter([now + 1, now + 61]).__next__)
        before = s.history.report()
        self.assertEqual(before["checked"], now)
        self.assertEqual(before["warning"], now + 1)
        with self.assertRaisesRegex(ValueError, "delayed"):
            s.read(now)
        self.assertEqual(s.history.report(), before)
        self.assertEqual(s.read(now + 62)["warning"], now + 1)
        self.assertFalse(self.provider.accepted)
