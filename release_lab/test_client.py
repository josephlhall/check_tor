"""Signed decision vectors and on-disk continuity checks. No Git required here."""

import multiprocessing
import os
import tempfile
import unittest
import unittest.mock
from dataclasses import replace
from pathlib import Path

from . import contract as c
from .client import Client, Source
from .fixtures import Authority, DAY, TUESDAY as T

KEY = "ssh-mldsa44-ed25519 Zml4dHVyZQ=="
ENTRY = dict(version="v1.0.0", signer=KEY, tag="a"*40, commit="b"*40)
OTHER = dict(ENTRY, version="v2.0.0", commit="c"*40)
TOOLS = dict(verifier="0"*64, ssh="1"*64, instructions="2"*64)


def _interrupt(client, notice, after, ready, release):
    save = client._commit

    def barrier(state):
        if state["halt"]:
            if after:
                save(state)
            ready.set()
            release.wait(20)
            os._exit(67)
        save(state)

    client._commit = barrier
    client.verify(Source("", {}, notice), T, "v1.0.0")


def _compete(client, source, started):
    started.set()
    try:
        client.verify(source, T, "v1.0.0")
    except ValueError as exc:
        if "halted generation" in str(exc):
            return
        raise
    raise AssertionError("concurrent rollback accepted")


class DecisionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.a = Authority("alpha", [KEY], TOOLS)
        self.p = self.a.policy([ENTRY])
        self.src = self.a.source(self.p)
        self.client = self.a.client(self.home)
        self.client.enroll()

    def verify(self, src=None, now=T):
        return self.client.verify(src or self.src, now, ENTRY["version"])

    def test_record_encoding(self):
        for raw in (b'{"a":1,"a":1}', b'{ "a":1}', b'{"a":NaN}', b'[]', b'{}\n'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                c.decode(raw)
        for change in (dict(approved=True), dict(generation=True), dict(kind='policy-v2'),
                       dict(expires=T+9*DAY+1), dict(commands=['true']),
                       dict(releases=[ENTRY, ENTRY]), dict(approved=T+1),
                       dict(releases=[dict(ENTRY, signer='ssh-ed25519 YQ==')])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                c.validate_policy(dict(self.p, **change), self.a.profile, T)

    def test_independent_inputs(self):
        original = self.a.trust
        for key in TOOLS:
            with self.assertRaisesRegex(ValueError, 'tool identity'):
                Client(self.home, original, dict(TOOLS, **{key: 'f'*64}))
        for change in (dict(project="beta"), dict(pin="0"*64), dict(anchor=b"foo"),
                       dict(profile=c.encode(dict(self.a.profile, jobs=["fake"])))):
            with self.assertRaises(ValueError):
                Client(self.home, replace(original, **change), TOOLS)
        for change in (dict(extra=True), dict(recovery=self.a.profile['stop']),
                       dict(git_origin='file:///tmp'), dict(metadata_origin='https://x.y/..')):
            raw = c.encode(dict(self.a.profile, **change))
            with self.assertRaises(ValueError):
                Client(self.home, replace(original, profile=raw, pin=c.digest(raw)), TOOLS)
        with self.assertRaisesRegex(ValueError, 'origin'):
            self.verify(replace(self.src, origin="https://different.invalid"))

    def test_enrollment_rejects_an_invalid_but_pinned_root(self):
        from . import tufpath
        root = tufpath.Metadata.from_bytes(self.a.trust.anchor).signed
        root.roles["targets"].threshold = 1
        anchor = tufpath._sign(root, self.a.keys["root"])
        profile = c.encode(dict(self.a.profile, anchor=c.digest(anchor)))
        invalid = replace(self.a.trust, anchor=anchor, profile=profile, pin=c.digest(profile))
        with self.assertRaisesRegex(ValueError, "require both"):
            Client(self.home / "bad", invalid, TOOLS).enroll()
        self.assertFalse((self.home / "bad" / "alpha" / "state").exists())

    def test_role_separation_rejects_aliases_of_stop_keys(self):
        original = self.a.trust
        for index in (0, 1):
            profile = c.decode(original.profile)
            material = profile["stop"][index]["key"]["keyval"]["public"]
            alias = material.upper() if index == 0 else material + "\n"
            profile["recovery"][index]["key"]["keyval"]["public"] = alias
            raw = c.encode(profile)
            modified = replace(original, profile=raw, pin=c.digest(raw))
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, "public key|role separation"):
                modified.checked(TOOLS)
        self.assertEqual(original.checked(TOOLS), self.a.profile)

    def test_independent_stop_precedes_failed_metadata_read(self):
        read = unittest.mock.Mock(side_effect=OSError("mirror down"))
        source = replace(self.src, objects=read)
        with self.assertRaisesRegex(OSError, "mirror down"):
            self.verify(source)
        with self.assertRaisesRegex(ValueError, "halted generation"):
            self.verify(replace(source, notice=self.a.stop))
        read.assert_called_once_with()
        with self.assertRaisesRegex(ValueError, "halted generation"):
            self.verify()

    def test_expiry_and_clock(self):
        self.assertEqual(self.verify(now=T+9*DAY-1), ENTRY)
        with self.assertRaisesRegex(ValueError, 'clock regression'):
            self.verify()
        with self.assertRaisesRegex(ValueError, 'policy time'):
            self.verify(now=T+9*DAY)
        self.assertTrue(self.client.history()['historical_only'])
        # A fresh reader with a slow clock has no evidence of actual time.
        fresh = self.a.client(self.home / "behind")
        fresh.enroll()
        self.assertEqual(fresh.verify(self.src, T, ENTRY['version']), ENTRY)

    def test_partial_retry_and_immutable_history(self):
        with self.assertRaises(ValueError):
            self.verify(replace(self.src, objects={}))
        self.assertEqual(self.verify(), ENTRY)
        with self.assertRaisesRegex(ValueError, 'changed tuple'):
            self.verify(self.a.source(self.a.policy([dict(ENTRY, tag='f'*40)],
                                                     previous=self.p, denied=['v1.0.0'])))
        self.assertEqual(self.client.history()['policy'], self.p)

    def test_skipped_revisions_and_conflict(self):
        self.verify()
        p2 = self.a.policy([ENTRY], previous=self.p)
        p3 = self.a.policy([ENTRY, OTHER], previous=p2, denied=['v1.0.0'])
        with self.assertRaisesRegex(ValueError, 'withdrawn version'):
            self.verify(self.a.source(p3))
        with self.assertRaises(ValueError):
            self.verify(self.a.source(dict(p3, denied=[])))
        p4 = self.a.policy([ENTRY, OTHER], previous=p3)
        with self.assertRaisesRegex(ValueError, 'forgotten denial'):
            self.verify(self.a.source(p4))

    def test_bad_stop_and_real_stop(self):
        for index in (0, 1):
            doc = c.decode(self.a.stop)
            sig = doc["signatures"][index]
            sig["sig"] = ("1" if sig["sig"][0] == "0" else "0") + sig["sig"][1:]
            with self.assertRaisesRegex(ValueError, "signature"):
                self.verify(replace(self.src, notice=c.encode(doc)))
        self.verify()
        with self.assertRaisesRegex(ValueError, 'halted'):
            self.verify(Source("", {}, self.a.stop), T-1)
        with self.assertRaisesRegex(ValueError, 'halted'):
            self.verify()

    def test_interrupted_invalid_notice_cannot_mask_new_stop(self):
        # Crash after saving an unverified candidate. The next response has a
        # valid stop, then the mirror conceals it on every later attempt.
        with unittest.mock.patch.object(c, "authenticate", side_effect=InterruptedError):
            with self.assertRaises(InterruptedError):
                self.verify(replace(self.src, notice=b"invalid"))
        with self.assertRaises(ValueError):
            self.verify(replace(self.src, notice=self.a.stop))
        with self.assertRaisesRegex(ValueError, "halted generation"):
            self.verify()

    def test_stale_checkpoint_cannot_mask_replacement_stop(self):
        new = Authority("alpha", [KEY], TOOLS, generation=2)
        replacement = new.client(self.home)
        fresh = new.policy([ENTRY, OTHER], denied=["v1.0.0"])
        candidate = new.source(fresh)
        checkpoint = self.a.checkpoint(self.p, new, fresh)

        def recover(notice, pin):
            self.client.recover(replacement, replace(candidate, notice=notice), T,
                                checkpoint, pin, self.a.stop, c.encode(self.p))

        with self.assertRaises(ValueError):
            recover(new.stop, "f"*64)
        with self.assertRaisesRegex(ValueError, "replacement generation halted"):
            recover(None, c.digest(checkpoint))

    def test_crash_and_concurrent_mirror_replay(self):
        ctx = multiprocessing.get_context('spawn')
        for after in (False, True):
            client = self.a.client(self.home / str(after))
            client.enroll()
            ready, release, started = ctx.Event(), ctx.Event(), ctx.Event()
            first = ctx.Process(target=_interrupt,
                                args=(client, self.a.stop, after, ready, release))
            second = ctx.Process(target=_compete, args=(client, self.src, started))
            try:
                first.start()
                self.assertTrue(ready.wait(15))
                second.start()
                self.assertTrue(started.wait(15))
                release.set()
                first.join(15)
                second.join(15)
                self.assertEqual((first.exitcode, second.exitcode), (67, 0))
            finally:
                for proc in (first, second):
                    if proc.is_alive():
                        proc.kill()
                        proc.join()

    def test_recovery_from_poisoned_history_and_restoration(self):
        self.verify()
        self.client.mark_restored()
        with self.assertRaisesRegex(ValueError, "independent recovery"):
            self.verify()
        # A trusted archive retains the genuine tuples despite a poisoned counter.
        state = self.client._load()
        state["policy"]["revision"] = 2**63-1
        self.client._commit(state)
        new = Authority("alpha", [KEY], TOOLS, generation=2)
        next_client = new.client(self.home)
        fresh = new.policy([ENTRY, OTHER], denied=['v1.0.0'])
        record = self.a.checkpoint(self.p, new, fresh)
        args = (next_client, new.source(fresh), T, record)
        with self.assertRaisesRegex(ValueError, 'stale checkpoint'):
            self.client.recover(*args, "f"*64, self.a.stop, c.encode(self.p))
        self.client.recover(*args, c.digest(record), self.a.stop, c.encode(self.p))
        self.assertEqual(next_client.verify(args[1], T, OTHER["version"]), OTHER)
        with self.assertRaisesRegex(ValueError, 'state identity'):
            self.client.recover(*args, c.digest(record), self.a.stop, c.encode(self.p))

    def test_lost_state_and_root(self):
        lost = self.a.client(self.home / "lost")
        with self.assertRaisesRegex(ValueError, 'missing state'):
            lost.verify(self.src, T, 'v1.0.0')
        prior = self.a.policy([ENTRY], denied=['v1.0.0'])
        for denied in ([], ['v1.0.0']):
            # A corrected issuance uses a new anchor. Never reuse a TUF version
            # for different signed bytes in the rejected candidate's cache.
            new = Authority("alpha", [KEY], TOOLS, generation=2)
            nc = new.client(self.home / "lost")
            fresh = new.policy([ENTRY, OTHER], denied=denied)
            record = self.a.checkpoint(prior, new, fresh)
            args = nc, new.source(fresh), T, record, c.digest(record), self.a.stop, c.encode(prior)
            if denied:
                lost.recover(*args)
            else:
                with self.assertRaisesRegex(ValueError, "forgotten denial"):
                    lost.recover(*args)
        with self.assertRaisesRegex(ValueError, 'withdrawn'):
            nc.verify(args[1], T, 'v1.0.0')

    def test_empty_known_restore_is_not_enrollment(self):
        restored = self.a.client(self.home / "restored")
        restored.mark_restored()
        with self.assertRaisesRegex(ValueError, "existing state"):
            restored.enroll()
        with self.assertRaisesRegex(ValueError, "independent recovery"):
            restored.verify(self.src, T, ENTRY["version"])

    def test_partial_cache_restore(self):
        self.verify()
        cache = self.client.folder / self.a.trust.pin
        saved = (cache / "timestamp.json").read_bytes()
        second = self.a.source(self.a.policy([ENTRY], previous=self.p))
        self.verify(second)
        (cache / "timestamp.json").write_bytes(saved)
        with self.assertRaisesRegex(ValueError, "restored TUF history"):
            self.verify(second)
        (cache / "timestamp.json").unlink()
        with self.assertRaisesRegex(ValueError, "lost TUF cache"):
            self.verify(second)

    def test_disputed_record_requires_explicit_recovery(self):
        prior = self.a.policy([ENTRY], denied=[ENTRY["version"]])
        false_entry = dict(OTHER, version="v9.9.9")
        poisoned = self.a.policy([ENTRY, false_entry], denied=[ENTRY["version"]])
        self.client.verify(self.a.source(poisoned), T, "v9.9.9")
        new = Authority("alpha", [KEY], TOOLS, generation=2)
        nc = new.client(self.home)
        fresh = new.policy([ENTRY, OTHER], T, denied=[ENTRY["version"]])
        source = new.source(fresh)

        def recover(disputed):
            record = self.a.checkpoint(prior, new, fresh, disputed)
            self.client.recover(nc, source, T, record, c.digest(record),
                                self.a.stop, c.encode(prior))

        with self.assertRaisesRegex(ValueError, "changed tuple"):
            recover(None)
        with self.assertRaisesRegex(ValueError, "changed tuple"):
            recover(prior)
        recover(poisoned)
        self.assertEqual(nc.verify(source, T, OTHER["version"]), OTHER)
        with self.assertRaisesRegex(ValueError, "withdrawn"):
            nc.verify(source, T, ENTRY["version"])

    def test_one_checkpoint_for_readers_with_different_histories(self):
        # A compromised authority added a bogus version after the last
        # genuine decision. Only that exact disputed record may be ignored.
        poisoned = self.a.policy([ENTRY, dict(OTHER, version="v9.0.0")], previous=self.p)
        different = self.a.policy([ENTRY, dict(OTHER, version="v8.0.0")], previous=self.p)
        new = Authority("alpha", [KEY], TOOLS, generation=2)
        fresh = new.policy([ENTRY, OTHER], denied=[ENTRY["version"]])
        candidate = new.source(fresh)
        record = self.a.checkpoint(self.p, new, fresh, disputed=poisoned)
        for label, known in (("poisoned", poisoned), ("unaffected", self.p),
                             ("lost", None), ("unrelated", different)):
            with self.subTest(reader=label):
                reader = self.a.client(self.home / label)
                replacement = new.client(self.home / label)
                if known:
                    reader.enroll()
                    reader.verify(self.a.source(known), T, ENTRY["version"])
                args = (replacement, candidate, T, record, c.digest(record),
                        self.a.stop, c.encode(self.p))
                if known is different:
                    with self.assertRaisesRegex(ValueError, "changed tuple"):
                        reader.recover(*args)
                    continue
                reader.recover(*args)
                self.assertEqual(replacement.verify(candidate, T, OTHER["version"]), OTHER)
                with self.assertRaisesRegex(ValueError, "withdrawn"):
                    replacement.verify(candidate, T, ENTRY["version"])

    def test_stop_delivered_before_replacement_becomes_active(self):
        new = Authority("alpha", [KEY], TOOLS, generation=2)
        replacement = new.client(self.home)
        fresh = new.policy([ENTRY, OTHER], denied=[ENTRY["version"]])
        candidate = new.source(fresh)
        checkpoint = self.a.checkpoint(self.p, new, fresh)
        # The new client has its independent pin but the state still belongs
        # to generation one. A rejected install must retain the new stop.
        with self.assertRaisesRegex(ValueError, "state identity"):
            replacement.verify(replace(candidate, notice=new.stop), T, OTHER["version"])
        self.assertEqual(self.verify(), ENTRY)
        with self.assertRaisesRegex(ValueError, "replacement generation halted"):
            self.client.recover(replacement, candidate, T, checkpoint,
                                c.digest(checkpoint), self.a.stop, c.encode(self.p))

    def test_halt_during_recovery_survives_concealment(self):
        new = Authority("alpha", [KEY], TOOLS, generation=2)
        replacement = new.client(self.home)
        fresh = new.policy([ENTRY, OTHER], denied=["v1.0.0"])
        candidate = new.source(fresh)
        checkpoint = self.a.checkpoint(self.p, new, fresh)
        for notice in (new.stop, None):
            with self.assertRaisesRegex(ValueError, "replacement generation halted"):
                self.client.recover(replacement, replace(candidate, notice=notice), T,
                                    checkpoint, c.digest(checkpoint), self.a.stop,
                                    c.encode(self.p))
        with self.assertRaisesRegex(ValueError, "halted generation"):
            self.verify()
