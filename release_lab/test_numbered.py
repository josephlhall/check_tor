"""Discovery controls. All records and clocks are synthetic."""

import tempfile
import unittest
from pathlib import Path

from . import contract as c
from . import numbered
from . import records as r
from . import tufpath as tuf


class Discovery(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.cache = Path(folder.name) / "cache"
        self.a = r.Authority()
        self.p = self.a.policy()
        self.store = numbered.batch(1, self.a.publish(self.p))
        self.requests = []

    def read(self, now=r.START, previous=None, get=None, **options):
        def probe(name):
            self.requests.append(name)
            return (get or self.store.get)(name)

        view = numbered.Numbered(self.a.profile, probe, **options)
        return r.fetch(self.a.profile, self.a.anchor, view, now, self.cache, previous)[0]

    def add(self, now=r.START):
        self.p = self.a.policy(now, self.p)
        self.store.update(numbered.batch(self.p["revision"], self.a.publish(self.p)))

    def test_year_and_delayed_duplicate(self):
        old = self.read()
        self.assertEqual(len(self.requests), 6)
        for week in range(1, 53):
            now = r.START + 7 * week * r.DAY
            self.add(now)
            if week == 1:
                retry = numbered.batch(2, self.a.publish(self.p))
            if week % 13 == 0:
                self.add(now)
        self.store.update(retry)
        self.requests.clear()
        self.assertEqual(self.read(now, old), self.p)
        self.assertEqual(len(self.requests), 62)
        self.requests.clear()
        self.assertEqual(self.read(now), self.p)
        self.assertEqual(len(self.requests), 6)
        with self.assertRaises(ValueError):
            self.read(now + r.DAY)

    def test_hidden_records_and_independent_floor(self):
        self.add()
        self.add()
        for hidden in (2, 3):
            self.cache = self.cache.parent / str(hidden)
            def stale(name):
                return None if name == numbered.slot(hidden) else self.store.get(name)
            # LIMIT: without a stronger requirement a false absence hides the suffix.
            self.assertEqual(self.read(get=stale)["revision"], hidden - 1)
            with self.assertRaises(ValueError):
                self.read(get=stale, floor=hidden)
            self.assertEqual(self.read(floor=3), self.p)
            with self.assertRaises(ValueError):
                self.read(get=lambda k: None if k == numbered.slot(3) else self.store.get(k))
            self.assertEqual(self.read(), self.p)

    def test_bad_selection_cannot_replace_known_history(self):
        old = self.read()
        floors = tuf.floors(self.cache)
        self.add()
        for name in numbered.batch(2, self.a.publish(self.p)):
            for wrong in (b"bad", None if name != numbered.slot(2) else self.store[numbered.slot(1)]):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    self.read(previous=old, get=(self.store | {name: wrong}).get)
                self.assertEqual(tuf.floors(self.cache), floors)
        forged = numbered.batch(2, tuf.publish(self.a.keys, 2, c.encode(old), r.START))
        with self.assertRaisesRegex(ValueError, "slot"):
            self.read(get=(self.store | forged).get)
        self.assertEqual(tuf.floors(self.cache), floors)
        self.store[numbered.slot(1)] += b" "
        with self.assertRaisesRegex(ValueError, "conflicting"):
            self.read()

    def test_ambiguous_or_exhausted(self):
        def unavailable(name):
            if name == numbered.slot(2):
                raise TimeoutError
            return self.store.get(name)
        with self.assertRaises(TimeoutError):
            self.read(get=unavailable)
        for limits in (numbered.Limits(requests=5), numbered.Limits(size=32)):
            with self.assertRaisesRegex(ValueError, "bound"):
                self.read(limits=limits)
        with self.assertRaisesRegex(ValueError, "timeout"):
            self.read(clock=iter((0, 1, 61)).__next__)
        self.assertFalse(self.cache.exists())

    def test_reporter_floor_and_incomplete_successor(self):
        from .test_history_report import Scenario

        s = Scenario(self.cache.parent)
        s.record()
        s.advance()
        s.publish()
        seen = []

        def get(name):
            seen.append(name)
            if name == "6.snapshot.json":
                raise OSError("temporary outage")
            return s.objects.get(name)

        with self.assertRaises(ConnectionError):
            s.history.observe(get, clock=lambda: s.policy["approved"])
        self.assertEqual(seen[:2], ["2.root.json", "5.timestamp.json"])
        self.assertEqual(len(s.history.report()["rows"]), 1)
        self.assertEqual(s.read()["rows"][-1]["decision"], "renewed")

    def test_repeated_dependencies_and_rotation(self):
        root = tuf.validate_anchor(self.a.anchor).signed
        root.version = 2
        self.store["2.root.json"] = tuf._sign(root, self.a.keys["root"])
        self.read()
        del self.store["2.root.json"]
        self.read()
        self.assertEqual(tuf.floors(self.cache)["root"][0], 2)
        self.store["1.snapshot.json"] += b" "
        with self.assertRaises(ValueError):
            self.read()
