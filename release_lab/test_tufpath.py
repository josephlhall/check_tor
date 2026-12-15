"""Offline controls for TUF signing, validation and durable rollback checks."""

from datetime import timedelta
import json
from pathlib import Path
import tempfile
import unittest

from securesystemslib.signer import CryptoSigner
from tuf.api.metadata import MetaFile, Metadata

from release_lab import tufpath as tuf

NOW = 1_800_000_000
DAY = 24 * 60 * 60


class TestTuf(unittest.TestCase):
    def setUp(self):
        scope = tempfile.TemporaryDirectory()
        self.addCleanup(scope.cleanup)
        self.cache = Path(scope.name) / "trusted"
        self.keys, self.root = tuf.make_roles(NOW)
        self.first = tuf.publish(self.keys, 1, b'{"release":"first"}', NOW)
        self.second = tuf.publish(self.keys, 2, b'{"release":"second"}', NOW)

    def read(self, objects=None, now=NOW, root=None):
        return tuf.fetch(root or self.root, self.first if objects is None else objects, now, self.cache)

    def assertFirst(self, objects=None, now=NOW):
        self.assertEqual(self.read(objects, now), b'{"release":"first"}')

    def assertSecond(self, objects=None):
        self.assertEqual(self.read(objects), b'{"release":"second"}')

    def reseal(self, objects, role, edit, signers=None):
        """Make all upstream links valid for the modified metadata bytes."""
        objects = objects.copy()
        name = {"targets": "1.targets.json", "snapshot": "1.snapshot.json",
                "timestamp": "timestamp.json"}[role]
        payload = Metadata.from_bytes(objects[name]).signed
        edit(payload)
        objects[name] = tuf._sign(payload, self.keys[role] if signers is None else signers)
        if role == "targets":
            objects = self.reseal(objects, "snapshot", lambda snapshot: snapshot.meta.update({
                "targets.json": MetaFile.from_data(1, objects[name], ["sha256"]),
            }))
        if role == "snapshot":
            objects = self.reseal(objects, "timestamp", lambda stamp: setattr(
                stamp, "snapshot_meta", MetaFile.from_data(1, objects[name], ["sha256"]),
            ))
        return objects

    def test_current_fetch_and_repeat(self):
        self.assertFirst()
        self.assertFirst()
        self.assertSecond(self.second)
        self.assertTrue((self.cache / "anchor.sha256").is_file())

    def test_cached_snapshot_must_match_current_timestamp_bytes(self):
        self.assertFirst()
        path = self.cache / "snapshot.json"
        saved = path.read_bytes()
        # Even a valid signature over the same payload cannot replace
        # the exact serialized snapshot named by the timestamp.
        path.write_bytes(saved + b"\n")
        # ngclient discards a bad local snapshot and fetches a verified copy.
        with self.assertRaisesRegex(tuf.TufError, "fixture object missing"):
            self.read({k: v for k, v in self.first.items() if k != "1.snapshot.json"})
        self.assertFirst()
        self.assertEqual(path.read_bytes(), saved)

    def test_role_expiry_excludes_boundary(self):
        for role, filename in [
            ("root", "1.root.json"), ("timestamp", "timestamp.json"),
            ("snapshot", "1.snapshot.json"), ("targets", "1.targets.json"),
        ]:
            with self.subTest(role=role):
                path = self.cache / role
                path.parent.mkdir(exist_ok=True)
                base = self.root if role == "root" else self.first[filename]
                expiry = Metadata.from_bytes(base).signed.expires
                if role in {"root", "snapshot", "targets"}:
                    # Shorten this role alone, keeping all other roles live.
                    expiry = tuf._at(NOW, 1)
                root, objects = self.root, self.first
                if role == "root":
                    updated = Metadata.from_bytes(self.root).signed
                    updated.expires = expiry
                    root = tuf._sign(updated, self.keys["root"])
                elif role != "timestamp":
                    objects = self.reseal(objects, role, lambda payload: setattr(payload, "expires", expiry))
                seconds = int(expiry.timestamp())
                self.assertEqual(tuf.fetch(root, objects, seconds - 1, path), b'{"release":"first"}')
                with self.assertRaisesRegex(tuf.TufError, "expired"):
                    tuf.fetch(root, objects, seconds, path)

    def test_reject_missing_timestamp_or_policy_on_repeated_fetch(self):
        self.assertFirst()
        policy = next(key for key in self.first if key.endswith(".policy"))
        for name in ("timestamp.json", policy):
            with self.subTest(name=name):
                incomplete = self.first.copy()
                del incomplete[name]
                with self.assertRaisesRegex(tuf.TufError, "missing"):
                    self.read(incomplete)
                self.assertFirst()

    def test_reject_corrupt_target(self):
        corrupted = {key: value + b"!" if key.endswith(".policy") else value
                     for key, value in self.first.items()}
        with self.assertRaisesRegex(tuf.TufError, "length|hash"):
            self.read(corrupted)
        self.assertFirst()

    def test_same_version_different_timestamp_payload(self):
        self.assertFirst()
        alternate = self.reseal(self.first, "timestamp",
                                lambda stamp: setattr(stamp, "expires", stamp.expires + timedelta(days=1)))
        with self.assertRaisesRegex(tuf.TufError, "conflicting timestamp version"):
            self.read(alternate)
        self.assertFirst()

    def test_missing_snapshot_after_new_timestamp_does_not_erase_floor(self):
        self.assertFirst()
        objects = self.second.copy()
        del objects["2.snapshot.json"]
        with self.assertRaisesRegex(tuf.TufError, "missing"):
            self.read(objects)
        with self.assertRaisesRegex(tuf.TufError, "timestamp version rollback"):
            self.read(self.first)
        self.assertSecond(self.second)

    def test_new_timestamp_cannot_point_to_prior_snapshot(self):
        self.assertSecond(self.second)
        stale = self.reseal(self.first, "timestamp", lambda stamp: setattr(stamp, "version", 3))
        with self.assertRaisesRegex(tuf.TufError, "rolls back"):
            self.read(stale)
        self.assertSecond(self.second)

    def test_new_snapshot_cannot_change_old_version_link(self):
        self.assertFirst()
        changed = tuf.publish(self.keys, 1, b"changed", NOW)
        snapshot = Metadata.from_bytes(changed.pop("1.snapshot.json")).signed
        snapshot.version = 2
        changed["2.snapshot.json"] = tuf._sign(snapshot, self.keys["snapshot"])
        stamp = Metadata.from_bytes(changed["timestamp.json"]).signed
        stamp.version = 2
        stamp.snapshot_meta = MetaFile.from_data(2, changed["2.snapshot.json"], ["sha256"])
        changed["timestamp.json"] = tuf._sign(stamp, self.keys["timestamp"])
        with self.assertRaisesRegex(tuf.TufError, "conflicting snapshot metadata link"):
            self.read(changed)
        recovery = tuf.publish(self.keys, 3, b'{"release":"second"}', NOW)
        self.assertSecond(recovery)

    def test_strict_json_envelope(self):
        for timestamp in (
            self.first["timestamp.json"].replace(b'"signed":', b'"signed":{},"signed":', 1),
            self.first["timestamp.json"].replace(b'"version":1', b'"version":1.0', 1),
        ):
            with self.subTest(timestamp=timestamp[:15]):
                with self.assertRaisesRegex(tuf.TufError, "duplicate|non-integer"):
                    self.read(dict(self.first, **{"timestamp.json": timestamp}))
        self.assertFirst()

    def test_each_operational_role_requires_both_signers(self):
        for role in ("timestamp", "snapshot", "targets"):
            for signers in ([self.keys[role][0]], [self.keys[role][1]], self.keys["root"]):
                with self.subTest(role=role, signers=len(signers)):
                    self.cache = self.cache.with_name(f"{role}-{signers[0].public_key.keyid}")
                    forged = self.reseal(self.first, role, lambda _: None, signers)
                    with self.assertRaisesRegex(tuf.TufError, "signature list|signed|signatures"):
                        self.read(forged)
                    self.assertSecond(self.second)

    def new_root(self, keys=None, version=2, base=None):
        keys = keys or self.keys
        payload = Metadata.from_bytes(base or self.root).signed
        payload.version = version
        for role, pair in keys.items():
            for keyid in list(payload.roles[role].keyids):
                payload.revoke_key(keyid, role)
            for signer in pair:
                payload.add_key(signer.public_key, role)
        return payload

    def test_rotation_validates_new_and_old_authorities_and_cached_chain(self):
        self.assertFirst()
        keys, _ = tuf.make_roles(NOW)
        updated = self.new_root(keys)
        new_policy = tuf.publish(keys, 2, b'{"release":"second"}', NOW)
        for signers in (self.keys["root"], keys["root"]):
            flawed = new_policy | {"2.root.json": tuf._sign(updated, signers)}
            with self.assertRaisesRegex(tuf.TufError, "signed|signatures"):
                self.read(flawed)
        root2 = tuf._sign(updated, self.keys["root"] + keys["root"])
        self.assertSecond(new_policy | {"2.root.json": root2})
        self.assertSecond(new_policy)
        with self.assertRaisesRegex(tuf.TufError, "timestamp version rollback"):
            self.read(self.first)
        self.assertSecond(new_policy)

    def test_classical_intermediate_rejected_before_hybrid_final_root(self):
        replacement = self.keys.copy()
        replacement["root"] = [CryptoSigner.generate_ed25519(), CryptoSigner.generate_ed25519()]
        root2 = tuf._sign(self.new_root(replacement), self.keys["root"] + replacement["root"])
        root3 = tuf._sign(self.new_root(version=3), replacement["root"] + self.keys["root"])
        with self.assertRaisesRegex(tuf.TufError, "requires Ed25519 and ML-DSA-44"):
            self.read(self.second | {"2.root.json": root2, "3.root.json": root3})
        self.assertFirst()

    def test_emergency_authority_cannot_become_timestamp_key(self):
        keys, _ = tuf.make_roles(NOW)
        reserved = frozenset(k.public_key.keyval["public"] for k in keys["timestamp"])
        rotated = tuf._sign(self.new_root(keys), self.keys["root"] + keys["root"])
        objects = tuf.publish(keys, 2, b'{"release":"second"}', NOW)
        batch = objects | {"2.root.json": rotated}
        with self.assertRaisesRegex(tuf.TufError, "changed roles"):
            tuf.fetch(self.root, batch, NOW, self.cache, reserved=reserved)
        self.assertSecond(batch)
        with self.assertRaisesRegex(tuf.TufError, "changed roles"):
            tuf.fetch(self.root, objects, NOW, self.cache, reserved=reserved)

    def test_bootstrap_and_cached_root_profile(self):
        bootstrap = Metadata.from_bytes(self.root).signed
        bootstrap.consistent_snapshot = False
        with self.assertRaisesRegex(tuf.TufError, "consistent TUF snapshots"):
            self.read(root=tuf._sign(bootstrap, self.keys["root"]))
        self.assertFirst()
        invalid = self.new_root()
        invalid.roles["targets"].threshold = 1
        (self.cache / "root_history" / "2.root.json").write_bytes(
            tuf._sign(invalid, self.keys["root"]),
        )
        with self.assertRaisesRegex(tuf.TufError, "require both"):
            self.read(self.second)

    def test_disallow_key_reuse_across_roles(self):
        keys = self.keys | {"timestamp": self.keys["targets"]}
        root = self.new_root(keys, version=1)
        with self.assertRaisesRegex(tuf.TufError, "unique across roles"):
            self.read(root=tuf._sign(root, keys["root"]))

    def test_disallow_key_reassignment_across_rotation(self):
        keys = self.keys | {"targets": self.keys["timestamp"], "timestamp": self.keys["targets"]}
        rotated = self.new_root(keys)
        forged = self.second | {"2.root.json": tuf._sign(rotated, keys["root"])}
        with self.assertRaisesRegex(tuf.TufError, "changed roles"):
            self.read(forged)
        self.assertFirst()

    def test_cache_pinned_to_one_anchor(self):
        self.assertFirst()
        _, other_anchor = tuf.make_roles(NOW)
        with self.assertRaisesRegex(tuf.TufError, "belongs to another anchor"):
            self.read(root=other_anchor)
        self.assertFirst()

    def test_higher_clock_expiry_on_replaceable_cache(self):
        self.assertFirst()
        with self.assertRaisesRegex(tuf.TufError, "expired"):
            self.read(self.first, NOW + 30 * DAY)
        newer = tuf.publish(self.keys, 2, b'{"release":"second"}', NOW + 30 * DAY)
        self.assertEqual(self.read(newer, NOW + 30 * DAY), b'{"release":"second"}')


if __name__ == "__main__":
    unittest.main()
