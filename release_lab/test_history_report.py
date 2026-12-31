"""Disposable signed objects only. Exercise real numbered discovery and TUF."""

import tempfile
import unittest
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from release_history import report
from . import contract as c, installed_reader, numbered, records as r, tufpath


def reporter(folder, owner, coverage, activation):
    raw = c.encode(owner.profile)
    trust = installed_reader.Trust(
        owner.profile["project"], r.H(raw), owner.profile["git_origin"],
        owner.profile["metadata_origin"], owner.profile["stop_origin"],
        owner.profile["kit_origin"], coverage=coverage, activation=activation)
    history = report.History(folder, installed_reader.Authority(raw, owner.anchor, trust))
    history.initialize()
    return history


class Scenario:
    def __init__(self, folder, *, native=False):
        self.owner = a = r.Authority()
        if native:
            base = "https://store.quince.invalid/file/lab-quince/quince"
            a.profile.update(metadata_origin=base + "/routine/g1", stop_origin=base + "/emergency/g1",
                             kit_origin="https://files.quince.invalid/b2api/v2/b2_download_file_by_id")
        first = a.policy()
        legacy = first["releases"][0]
        first["releases"].append(dict(legacy, version="v1.1.0", tag="c" * 40, commit="d" * 40))
        first.update(kind="policy-v3", commitments=[dict(size=12, sha384="1" * 96)],
                     revision=5, previous="a" * 64)
        self.path = Path(folder) / "report"
        self.history = reporter(self.path, a, (r.H(c.encode(legacy)),), 5)
        self.authority = self.history.authority
        self.objects = {}
        self.policy = first

    def advance(self, seconds=r.DAY, **changes):
        old = self.policy
        self.policy = self.owner.policy(old["approved"] + seconds, old)
        self.policy.update(kind="policy-v3", commitments=deepcopy(old["commitments"]))
        self.policy.update(changes)

    def publish(self):
        self.objects.update(numbered.batch(self.policy["revision"], self.owner.publish(self.policy)))

    def read(self, at=None, **kwargs):
        now = at or self.policy["approved"] + 30
        self.history.observe(self.objects.get, clock=lambda: now, **kwargs)
        return self.history.report()

    def record(self):
        self.publish()
        return self.read()["rows"][-1]


class HistoryTest(unittest.TestCase):
    def setUp(self):
        self.s = Scenario(self.enterContext(tempfile.TemporaryDirectory()))

    def test_quiet_renewal_repeat_and_timing(self):
        s = self.s
        old = s.record()
        s.advance(6 * r.DAY)
        new = s.record()
        self.assertEqual((old["revision"], new["revision"], new["decision"]), (5, 6, "renewed"))
        self.assertEqual(new["prior_deadline"], old["deadline"])
        self.assertGreater(new["deadline"], old["deadline"])
        self.assertEqual(new["predecessor"], old["fingerprint"])
        self.assertEqual(new["covered"], ["v1.1.0"])
        self.assertEqual(new["observed"], new["approved"] + 30)
        repeated = s.read(new["observed"] + 1)
        self.assertEqual(repeated["rows"], [old, new])
        self.assertEqual(repeated["checked"], new["observed"] + 1)

    def test_all_four_role_expirations(self):
        for role in tufpath.ROLES:
            with self.subTest(role=role), tempfile.TemporaryDirectory() as folder:
                s = Scenario(folder)
                if role == "root":
                    s.policy.update(approved=r.START + 360 * r.DAY, expires=r.START + 369 * r.DAY)
                    first = s.record()
                    s.advance()
                    second = s.record()
                else:
                    with patch.dict(tufpath._ROLE_DAYS, {role: 5}):
                        first = s.record()
                    s.advance()
                    with patch.dict(tufpath._ROLE_DAYS, {role: 4}):
                        second = s.record()
                self.assertEqual(second["decision"], "renewed")
                self.assertLess(second["deadline"], second["expires"])
                self.assertEqual(second["deadline"], first["deadline"])

    def test_changes_and_withdrawals(self):
        s = self.s
        s.record()
        s.advance(denied=["v1.0.0"])
        row = s.record()
        self.assertEqual(row["withdrawn"], row["denied"])
        self.assertEqual(row["changes"], ["denied"])
        s.advance()
        s.policy["locations"][0]["file_id"] = "another-id"
        self.assertEqual(s.record()["changes"], ["locations"])
        s.advance(kit=s.owner.grant(2)[0])
        self.assertIn("kit", s.record()["changes"])
        s.advance(kit=s.owner.grant(2)[0])
        s.policy["releases"].append(dict(s.policy["releases"][0], version="v1.2.0"))
        s.policy["commitments"].append(dict(size=11, sha384="2" * 96))
        row = s.record()
        self.assertEqual(row["added"], ["v1.2.0"])
        self.assertEqual(row["changes"], ["commitments", "releases"])
        self.assertEqual(row["decision"], "changed")

    def test_substitutions_cannot_be_renewals(self):
        for field, value in [("version", "v9.9.9"), ("commit", "f" * 40), ("tag", "e" * 40),
                             ("signer", "ssh-mldsa44-ed25519 YmFk"), ("size", 13),
                             ("sha384", "3" * 96), ("previous", "4" * 64),
                             ("generation", 2), ("profile", "5" * 64), ("project", "other"),
                             ("kind", "policy-v2")]:
            with self.subTest(field=field), tempfile.TemporaryDirectory() as folder:
                s = Scenario(folder)
                first = s.record()
                s.advance()
                where = (s.policy["releases"][-1] if field in s.policy["releases"][-1]
                         else s.policy["commitments"][0] if field in ("size", "sha384") else s.policy)
                where[field] = value
                with self.assertRaises(ValueError):
                    s.record()
                self.assertEqual(s.history.report()["rows"], [first])
                self.assertEqual(s.history.report()["suspended"], "refused")

    def test_gap_same_approval_and_changed_root(self):
        s = self.s
        s.record()
        s.advance()
        s.publish()
        s.advance(denied=["v1.0.0"])
        row = s.record()
        self.assertEqual(row["decision"], "gap")
        self.assertEqual(row["denied"], ["v1.0.0"])
        self.assertNotIn("withdrawn", row)
        s.advance(0)
        s.publish()
        self.assertEqual(s.read(row["observed"] + 5)["rows"][-1]["decision"], "observed")
        root = tufpath.validate_anchor(s.owner.anchor).signed
        root.version = 2
        s.objects["2.root.json"] = tufpath._sign(root, s.owner.keys["root"])
        s.advance()
        self.assertEqual(s.record()["decision"], "authority")

    def test_restart_after_eviction_and_regression(self):
        s = self.s
        s.policy["denied"] = ["v1.0.0"]
        s.record()
        stale = s.objects.copy()
        for _ in range(52):
            s.advance(3600)
            s.record()
        s.history = report.History(s.path, s.authority)
        rows = s.history.report()["rows"]
        self.assertEqual([x["revision"] for x in rows], list(range(6, 58)))
        self.assertEqual(rows[-1]["denied"], ["v1.0.0"])
        self.assertEqual(rows[-1]["covered"], ["v1.1.0"])
        with self.assertRaises(ValueError):
            s.history.observe(stale.get, clock=lambda: rows[-1]["observed"] + 1)
        self.assertEqual(s.history.report()["rows"], rows)
        with self.assertRaisesRegex(ValueError, "reconciliation"):
            s.read(rows[-1]["observed"] + 2)

    def test_companion_order_and_persistent_denials(self):
        for fault in ("reorder", "forget"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as folder:
                s = Scenario(folder)
                s.policy["releases"].append(dict(s.policy["releases"][1], version="v1.2.0"))
                s.policy["commitments"].append(dict(size=21, sha384="2" * 96))
                s.policy["denied"] = ["v1.0.0"]
                s.record()
                s.advance()
                if fault == "reorder":
                    s.policy["commitments"].reverse()
                else:
                    s.policy["denied"].clear()
                with self.assertRaises(ValueError):
                    s.record()
                self.assertEqual(s.history.report()["suspended"], "refused")

    def test_lost_corrupt_restored_and_overlapping(self):
        s = self.s
        s.record()
        with s.history._locked(), self.assertRaises(BlockingIOError):
            s.read(r.START + 60)
        s.history.mark_restored()
        with self.assertRaisesRegex(ValueError, "reconciliation"):
            s.read(r.START + 60)
        path = s.history.path
        path.write_bytes(path.read_bytes().replace(b"quince", b"apple"))
        with self.assertRaisesRegex(ValueError, "conflicting"):
            s.history.report()
        path.unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            s.read()
        with self.assertRaises(FileExistsError):
            s.history.initialize()

    def test_conflict_expiry_and_bounds(self):
        for fault in ("conflict", "expiry", "oversize", "budget", "bad signature"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as folder:
                s = Scenario(folder)
                old = s.record()
                at = old["observed"] + 1
                if fault == "conflict":
                    s.policy["expires"] -= 1
                    s.publish()
                if fault == "expiry":
                    at = old["deadline"]
                if fault == "oversize":
                    s.objects[numbered.slot(6)] = b"x" * (tufpath.LIMIT + 1)
                if fault == "bad signature":
                    s.advance()
                    s.publish()
                    at = s.policy["approved"] + 1
                    s.objects["6.targets.json"] = s.objects["5.targets.json"]
                limits = numbered.Limits(requests=2) if fault == "budget" else numbered.Limits()
                with patch.object(numbered, "DEFAULT_LIMITS", limits), self.assertRaises(ValueError):
                    s.read(at)
                result = s.history.report()
                self.assertEqual(result["checked"], old["observed"])
                self.assertEqual(result["suspended"], "refused")

    def test_coverage_and_floor_are_independent_pins(self):
        s = self.s
        s.record()
        for trust in (replace(s.authority.trust, coverage=()), replace(s.authority.trust, activation=1)):
            changed = report.History(s.path, replace(s.authority, trust=trust))
            with self.assertRaisesRegex(ValueError, "conflicting"):
                changed.report()

    def test_interruption_does_not_advance_or_retry(self):
        s = self.s
        old = s.record()
        with self.assertRaises(KeyboardInterrupt):
            s.history.observe(lambda _: (_ for _ in ()).throw(KeyboardInterrupt()),
                              clock=lambda: old["observed"] + 1)
        self.assertEqual(s.history.report()["suspended"], "interrupted")
        self.assertEqual(s.history.report()["checked"], old["observed"])
        with self.assertRaisesRegex(ValueError, "reconciliation"):
            s.read(old["observed"] + 2)

    def test_storage_limit_keeps_prior_checkpoint(self):
        s = self.s
        old = s.record()
        s.advance()
        with patch.object(report, "MAX_CACHE", 1), self.assertRaisesRegex(ValueError, "cache byte"):
            s.record()
        self.assertEqual(s.history.report()["rows"], [old])
        self.assertEqual(s.history.report()["suspended"], "refused")
