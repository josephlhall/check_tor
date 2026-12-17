"""Independent v2 authority and decision tests, including crossed project inputs."""

import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from tuf.api.metadata import Metadata

from . import contract as c, records as r, tufpath
from .records import START, DAY


class RecordsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        self.a = r.Authority()
        self.p = self.a.profile
        self.first = self.a.policy()

    def test_projects(self):
        second = r.Authority("medlar")
        cache = self.home
        for a, b in ((self.a, second), (second, self.a)):
            local, foreign = a.policy(), b.policy()
            p, root = a.profile, a.anchor
            r.fetch(p, root, a.publish(local), START, cache / p["project"])
            with self.assertRaises(ValueError):
                r.fetch(p, root, b.publish(foreign), START, cache / p["project"])
            for field in ("kit", "releases"):
                with self.assertRaises(ValueError):
                    r.policy(p, c.encode(local | {field: foreign[field]}), START)
            with self.assertRaises(ValueError):
                r.policy(p, c.encode(local), START, foreign)
            for field in ("git_origin", "signers", "jobs"):
                value = b.profile[field] if field != "jobs" else ["other job"]
                with self.assertRaises(ValueError):
                    r.profile(c.encode(p | {field: value}), local["profile"], p["project"], root)
            with self.assertRaises(ValueError):
                r.profile(c.encode(p), local["profile"], p["project"], b.anchor)

    def test_exact_records(self):
        for raw in (b'{"a":1,"a":1}', b'{"a": 1}', b'{"a":1}\n', b'{"a":false}',
                    b'{"a":1.0}', b'{"a":0}', b'{"a":9223372036854775808}',
                    b'{"a":' + b'[' * 16 + b']' * 16 + b'}',
                    c.encode({"a": "a" * 65536})):
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                r.decode(raw)
        for change in (dict(other="unknown"), dict(lifetime=1), dict(kit=self.p["stop"]),
                       dict(kit=c.grants(self.a.keys["root"])),
                       dict(stop_origin=self.p["metadata_origin"]),
                       dict(dns="_release-g2.quince.invalid"),
                       dict(git_origin="https://-invalid.example"), dict(kind="profile-v1")):
            raw = c.encode(self.p | change)
            with self.assertRaises(ValueError):
                r.profile(raw, c.digest(raw), "quince", self.a.anchor)

    def test_tuf_does_not_replace_kit_signatures(self):
        for i, change in enumerate(("drop", "flip0", "flip1", "wrong role", "unknown", "state")):
            bad = deepcopy(self.first)
            grant = bad["kit"]
            if change == "drop":
                grant["signatures"].pop()
            elif change.startswith("flip"):
                grant["signatures"][int(change[-1])]["sig"] = "00"
            elif change == "wrong role":
                bad["kit"] = c.decode(c.seal(grant["body"], self.a.recovery))
            else:
                grant["body"][change] = 2
                bad["kit"] = c.decode(c.seal(grant["body"], self.a.kits))
            cache = self.home / str(i)
            with self.subTest(change=change), self.assertRaises(ValueError):
                r.fetch(self.p, self.a.anchor, self.a.publish(bad), START, cache)
            self.assertEqual(tufpath.floors(cache)["timestamp"][0], 1)

    def test_new_generation_starts_at_k1_and_retries_reuse_bytes(self):
        with self.assertRaisesRegex(ValueError, "initial kit revision"):
            r.policy(self.p, c.encode(self.a.policy(k=2)), START)
        first = self.a.publish(self.first)
        self.assertEqual(first, self.a.publish(deepcopy(self.first)))
        first.clear()
        self.assertIn("timestamp.json", self.a.publish(self.first))

    def test_authority_and_kit_rotation(self):
        root = Metadata.from_bytes(self.a.anchor).signed
        root.version = 2
        for key in list(root.roles["timestamp"].keyids):
            root.revoke_key(key, "timestamp")
        for signer in self.a.kits:
            root.add_key(signer.public_key, "timestamp")
        files = self.a.publish(self.first)
        files["2.root.json"] = tufpath._sign(root, self.a.keys["root"])
        with self.assertRaisesRegex(ValueError, "changed roles"):
            r.fetch(self.p, self.a.anchor, files, START, self.home / "cache")

    def test_renewal_repair_and_continuity(self):
        renewal = self.a.policy(START+DAY, self.first)
        self.assertEqual(renewal["kit"], self.first["kit"])
        repair = self.a.policy(START+2*DAY, renewal)
        repair["locations"][0]["file_id"] = "replacement"
        offer = self.a.policy(START+3*DAY, repair, 2)
        required = self.a.policy(START+4*DAY, offer, 3, 3, denied=["v1.0.0"])
        old = None
        for decision in (self.first, renewal, repair, offer, required):
            old = r.policy(self.p, c.encode(decision), decision["approved"], old)
        r.policy(self.p, c.encode(required), START+5*DAY, self.first)
        c.authenticate(self.a.stop, self.p, "stop")
        new = self.a.policy(START+5*DAY, required, 3, 3)
        for bad in (new | {"previous": "0"*64}, new | {"denied": []},
                    new | {"kit": self.a.grant(4, 2)[0]},
                    new | {"kit": offer["kit"]}, new | {"locations": []},
                    new | {"releases": [new["releases"][0] | {"tag": "f"*40}]},
                    new | {"releases": []}, new | {"approved": START},
                    required | {"expires": required["expires"] - 1}, self.first):
            with self.assertRaises(ValueError):
                r.policy(self.p, c.encode(bad), START+5*DAY, required)
        changed = deepcopy(new)
        body = changed["kit"]["body"]
        body["assets"][0]["size"] += 1
        changed["kit"] = c.decode(c.seal(body, self.a.kits))
        with self.assertRaisesRegex(ValueError, "kit rollback"):
            r.policy(self.p, c.encode(changed), START+5*DAY, required)
        with self.assertRaises(ValueError):
            r.policy(self.p, c.encode(new), new["expires"], required)
