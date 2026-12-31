"""Real policy evidence, synthetic storage and independent anonymous delivery."""

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from release_history import delivery, job, report
from . import contract as c, records, wire
from .test_history_report import Scenario


class Bucket:
    """Simulate one object with an atomic create or compare-and-swap."""

    def __init__(self):
        self.item = self.cache = None
        self.conditions = []
        self.fault = None

    def read(self, name, limit):
        assert name == "history.html" and limit == delivery.MAX_PAGE
        return self.item

    def put(self, name, body, condition):
        assert name == "history.html"
        self.conditions.append(condition)
        if self.fault == "race":
            self.item = ('"raced"', b"other")
        needed = ("If-Match", self.item[0]) if self.item else ("If-None-Match", "*")
        if condition != needed:
            raise ValueError("precondition failed")
        if self.fault == "before":
            raise TimeoutError
        tag = f'"v{len(self.conditions)}"'
        self.item = (tag, body)
        if self.fault != "stale":
            self.cache = body
        if self.fault == "after":
            raise TimeoutError
        return tag

    def get(self, request, *, timeout, max_bytes):
        assert request == wire.Request("GET", "https://history.invalid/history.html",
                                       (("Accept-Encoding", "identity"),))
        assert timeout == 5 and max_bytes == delivery.MAX_PAGE
        return wire.Response(request.url, 200, body=self.cache)


class JobTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.s = Scenario(self.root, native=True)
        self.s.publish()
        self.now = records.START + 30
        self.bucket = Bucket()
        self.writer = self.open_writer()
        self.writer.initialize()

    def open_writer(self):
        return delivery.Delivery(self.root / "writer", self.s.history.scope,
                                 "https://history.invalid/history.html", self.bucket, self.bucket.get)

    def exchange(self, request, *, timeout, max_bytes):
        self.assertEqual(request.method, "GET")
        self.assertLessEqual(timeout, 5)
        self.assertEqual(max_bytes, 512000)
        name = request.url.removeprefix(self.s.owner.profile["metadata_origin"] + "/")
        self.assertNotIn("/", name)
        data = self.s.objects.get(name)
        return wire.Response(request.url, 200 if data else 404, body=data or b"")

    def clock(self):
        return self.now

    def verify(self, run):
        return job.verify(self.s.history, self.exchange, run, clock=self.clock)

    def upload(self, raw, run):
        return self.writer.publish(raw, run, clock=self.clock)

    def daily(self):
        return job.once(self.root, self.verify, self.upload)

    def test_create_repeat_update_and_rollback(self):
        first = self.daily()
        self.assertEqual(first["revision"], 5)
        self.assertEqual(first["digest"], c.digest(self.bucket.cache))
        self.now += 5
        self.daily()
        stale = self.s.objects.copy()
        self.s.advance()
        self.s.publish()
        self.now += records.DAY
        self.assertEqual(self.daily()["revision"], 6)
        self.assertEqual(self.s.history.report()["rows"][-1]["decision"], "renewed")
        self.s.objects = stale
        self.now += 10
        with self.assertRaises(ValueError):
            self.daily()
        self.assertEqual(self.bucket.conditions, [("If-None-Match", "*"), ("If-Match", '"v1"'),
                                                 ("If-Match", '"v2"')])

    def test_failed_refresh_and_render_never_publish_last_good(self):
        self.daily()
        before = self.bucket.item
        self.now += 1
        with patch.object(self, "exchange", side_effect=OSError), self.assertRaises(ConnectionError):
            self.daily()
        self.now += 1
        with patch.object(job.page, "render", return_value="x" * (delivery.MAX_PAGE + 1)), \
                self.assertRaises(ValueError):
            self.daily()
        self.assertEqual(self.bucket.item, before)
        self.now += 1
        self.daily()
        self.assertEqual(len(self.bucket.conditions), 2)

    def test_lost_ack_and_cache_require_explicit_readback(self):
        self.daily()
        for fault in ("after", "stale"):
            self.now += 5
            self.bucket.fault = fault
            with self.assertRaises((TimeoutError, ValueError)):
                self.daily()
            count = len(self.bucket.conditions)
            self.writer = self.open_writer()
            self.now += 1
            with self.assertRaisesRegex(ValueError, "prior attempt"):
                self.daily()
            if fault == "stale":
                with self.assertRaisesRegex(ValueError, "delivery reconciliation"):
                    self.writer.reconcile()
                self.bucket.cache = self.bucket.item[1]
            self.writer.reconcile()
            self.assertEqual(len(self.bucket.conditions), count)

    def test_unresolved_and_competing_writes(self):
        for fault in ("before", "race"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as root:
                self.root = Path(root)
                self.bucket = Bucket()
                self.writer = self.open_writer()
                self.writer.initialize()
                self.bucket.fault = fault
                self.now += 1
                with self.assertRaises((TimeoutError, ValueError)):
                    self.daily()
                with self.assertRaisesRegex(ValueError, "storage reconciliation"):
                    self.writer.reconcile()
                self.now += 1
                with self.assertRaisesRegex(ValueError, "prior attempt"):
                    self.daily()
                self.assertEqual(len(self.bucket.conditions), 1)

    def test_unexpected_object_is_sticky(self):
        self.daily()
        tag, body = self.bucket.item
        self.bucket.item = (tag, b"replaced")
        self.now += 1
        with self.assertRaisesRegex(ValueError, "unexpected"):
            self.daily()
        self.bucket.item = (tag, body)
        self.now += 1
        with self.assertRaisesRegex(ValueError, "prior attempt"):
            self.daily()
        with self.assertRaises(ValueError):
            self.writer.reconcile()
        self.assertEqual(len(self.bucket.conditions), 1)

    def test_bad_handoffs_and_missing_journal(self):
        run = "a" * 64
        packet = self.verify(run)
        for bad in (packet + b"x", packet[:100], b"x" * (delivery.MAX_PACKET + 1),
                    packet.replace(self.s.history.scope.encode(), b"0" * 64)):
            with self.assertRaises(ValueError):
                self.upload(bad, run)
        with self.assertRaises(ValueError):
            self.upload(packet, "b" * 64)
        self.now += delivery.MAX_AGE
        with self.assertRaises(ValueError):
            self.upload(packet, run)
        self.writer.path.unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            self.upload(packet, run)
        self.assertFalse(self.bucket.conditions)

    def test_overlap_and_oversized_read(self):
        with self.assertRaises(BlockingIOError):
            job.once(self.root, lambda _: self.daily(), self.upload)
        with self.writer._locked(), self.assertRaises(BlockingIOError):
            self.daily()
        self.now += 1
        self.s.objects["6.timestamp.json"] = b"x" * 512001
        with self.assertRaises(ValueError):
            self.daily()
        self.assertEqual(self.s.history.report()["suspended"], "refused")
        self.assertFalse(self.bucket.conditions)

    def test_failed_anonymous_checks_cannot_confirm(self):
        self.writer.anonymous = lambda req, **kw: replace(self.bucket.get(req, **kw), redirected=True)
        with self.assertRaises(ValueError):
            self.daily()
        self.bucket.cache = b"old delivery"
        with self.assertRaises(ValueError):
            self.open_writer().reconcile()
        self.assertEqual(len(self.bucket.conditions), 1)

    def test_restart_and_display_rollover(self):
        self.s.advance(denied=["v1.0.0"])
        for i in range(53):
            if i:
                self.s.advance(3600)
            self.s.publish()
            self.now = self.s.policy["approved"] + 20
            self.s.history = report.History(self.s.path, self.s.authority)
            self.writer = self.open_writer()
            self.daily()
            if i == 0:
                stale = self.s.objects.copy()
        rows = self.s.history.report()["rows"]
        self.assertEqual([r["revision"] for r in rows], list(range(7, 59)))
        self.assertEqual(rows[-1]["denied"], ["v1.0.0"])
        self.assertEqual(rows[-1]["decision"], "renewed")
        self.assertEqual(rows[-1]["predecessor"], rows[-2]["fingerprint"])
        self.s.objects = stale
        self.now += 1
        with self.assertRaises(ValueError):
            self.daily()
        self.s.history = report.History(self.s.path, self.s.authority)
        self.assertEqual(self.s.history.report()["suspended"], "refused")
        self.assertEqual(len(self.bucket.conditions), 53)

    def test_interrupted_restored_and_lost_checkpoint(self):
        self.daily()
        self.now += 1
        with patch.object(self, "exchange", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            self.daily()
        self.s.history = report.History(self.s.path, self.s.authority)
        with self.assertRaisesRegex(ValueError, "reconciliation"):
            self.daily()
        self.s.history.path.unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            self.daily()
        with tempfile.TemporaryDirectory() as tmp:
            self.s = Scenario(tmp, native=True)
            self.s.history.mark_restored()
            with self.assertRaisesRegex(ValueError, "reconciliation"):
                self.daily()
        self.assertEqual(len(self.bucket.conditions), 1)

    def test_restored_uploader_and_damaged_receipt(self):
        self.daily()
        self.now += 1
        self.writer.mark_restored()
        with self.assertRaisesRegex(ValueError, "restored"):
            self.daily()
        with self.assertRaisesRegex(ValueError, "restored"):
            self.open_writer().reconcile()
        path = self.writer.path
        path.write_bytes(path.read_bytes().replace(b'"restored":true', b'"restored":false'))
        self.now += 1
        with self.assertRaisesRegex(ValueError, "checkpoint mismatch"):
            self.daily()
        self.assertEqual(len(self.bucket.conditions), 1)

    def test_race_on_existing_object_and_integrity_on_settlement(self):
        self.daily()
        self.now += 1
        self.bucket.fault = "race"
        with self.assertRaisesRegex(ValueError, "precondition"):
            self.daily()
        self.assertEqual(self.bucket.item, ('"raced"', b"other"))
        self.assertEqual(self.bucket.conditions[-1], ("If-Match", '"v1"'))
        self.bucket.cache = b"other"
        with self.assertRaisesRegex(ValueError, "storage reconciliation"):
            self.open_writer().reconcile()

    def test_delay_before_upload_and_observation_regression(self):
        raw = self.verify("a" * 64)
        times = iter((self.now, self.now + delivery.MAX_AGE))
        with self.assertRaisesRegex(ValueError, "expired"):
            self.writer.publish(raw, "a" * 64, clock=lambda: next(times))
        self.assertFalse(self.bucket.conditions)
        self.now += delivery.MAX_AGE + 1
        self.daily()
        with self.assertRaisesRegex(ValueError, "regression"):
            self.upload(raw, "a" * 64)
        self.assertEqual(len(self.bucket.conditions), 1)
