"""Offline supervised recovery cases, including failures that must retain stops."""

from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from unittest import TestCase

from . import contract as c
from . import enrollment as e
from . import incidents, records as r, recovery as g, tufpath
from .test_enrollment import direct, offer
from .upgrades import Reader, Source


def at(month, day, hour=15, second=0):
    return int(datetime(2027, month, day, hour, 0, second, tzinfo=timezone.utc).timestamp())


def reference(authority):
    return g.Reference(c.encode(authority.profile), authority.anchor, r.scope(authority.profile)["profile"])


def step(old, predecessor, new, first, disputed=None):
    return g.Transition(old.stop, c.encode(predecessor), old.transition(predecessor, new, first, disputed),
                        reference(new), c.encode(first))


def source(authority, policy, evidence=None):
    return Source(authority.profile["metadata_origin"], authority.publish(policy),
                  evidence or incidents.normal(authority.profile))


class RecoveryTests(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.peer = object()
        self.g1 = r.Authority()
        self.g2 = r.Authority(generation=2, now=at(2, 9))
        self.g3 = r.Authority(generation=3, now=at(3, 2))
        self.old = self.g1.policy()
        r2 = self.g1.policy(at(1, 12, 14), self.old)
        r3 = self.g1.policy(at(1, 19), r2, k=2)
        r4 = self.g1.policy(at(1, 26), r3, k=2)
        self.archive = self.g1.policy(at(2, 2), r4, k=3, minimum=3)
        self.g21 = self.g2.policy(at(2, 9), entries=self.archive["releases"])
        self.g22 = self.g2.policy(at(2, 16), self.g21)
        next_row = {**self.old["releases"][0], "version": "v2.0.0", "tag": "c" * 40,
                    "commit": "d" * 40}
        self.g23 = self.g2.policy(at(2, 23), self.g22, entries=self.g22["releases"] + [next_row])
        self.g24 = self.g2.policy(at(2, 23, 16), self.g23, denied=["v2.0.0"])
        self.g31 = self.g3.policy(at(3, 2), entries=self.g24["releases"], denied=self.g24["denied"])
        self.one = step(self.g1, self.archive, self.g2, self.g21)
        self.two = replace(step(self.g2, self.g24, self.g3, self.g31),
                           history=tuple(c.encode(p) for p in (self.g22, self.g23)))

    def enroll(self, name, selected=None):
        policy = selected or self.old
        now = policy["approved"] + 65
        reader = Reader(self.home / name, self.g1.profile["project"])
        exchange = e.Exchange(reader, self.peer)
        decision, reply, introduction = offer(exchange, self.home / (name + "-enroll"), self.g1,
                                              policy, now)
        staged = exchange.stage(reply, introduction, self.peer, decision,
                                direct(introduction, self.g1.grant()[1]), now)
        e.commit(exchange, staged, self.g1.profile, self.g1.anchor,
                 lambda: self.g1.publish(policy), lambda: incidents.normal(self.g1.profile),
                 lambda: now)
        return reader

    def attempt(self, reader, final, expected, now, steps, *, served=None, offered_steps=None,
                evidence=None, historical=(), reconstruction=None, override_final=None, clock=None,
                independent_checker=False):
        exchange = e.Exchange(reader, self.peer)
        checkpoints = offered_steps if offered_steps is not None else steps
        _, reply, introduction = offer(
            exchange, self.home / f"{reader.home.name}-replacement-peer-{reference(final).pin}",
            final, expected, now, mode="recover", prior=reference(self.g1).pin,
            transitions=tuple(row.checkpoint for row in checkpoints))
        return g.recover(exchange, reference(self.g1), steps, override_final or reference(final),
                         reply, introduction, self.peer, direct(introduction, final.grant()[1]),
                         lambda: final.publish(expected if served is None else served),
                         evidence or (lambda: incidents.normal(final.profile)), clock or (lambda: now),
                         final_history=historical, reconstruction=reconstruction,
                         independent_checker=independent_checker)

    def assert_retired(self, reader, authority):
        result = incidents.inspect(reader.folder, authority.profile, incidents.normal(authority.profile))
        self.assertTrue(result.retired)

    def test_renewal_during_recovery_download_requires_new_handoff(self):
        reader = self.enroll("changed-during-download")
        now = self.g22["approved"]
        exchange = e.Exchange(reader, self.peer)
        _, reply, intro = offer(exchange, self.home / "changing-peer", self.g2, self.g21, now,
                                mode="recover", prior=reference(self.g1).pin,
                                transitions=(self.one.checkpoint,))
        objects = self.g2.publish(self.g21)

        def download(url):
            objects.update(self.g2.publish(self.g22))
            return direct(intro, self.g2.grant()[1])(url)

        with self.assertRaisesRegex(ValueError, "activation decision changed"):
            g.recover(exchange, reference(self.g1), [self.one], reference(self.g2), reply,
                      intro, self.peer, download, lambda: objects,
                      lambda: incidents.normal(self.g2.profile), lambda: now)
        self.assert_retired(reader, self.g1)
        self.assertEqual(reader.history()["policy"], self.old)
        self.attempt(reader, self.g2, self.g22, now, (self.one,))
        self.assertEqual(reader.history()["policy"], self.g22)

    def test_request_advances_time_even_when_peer_never_replies(self):
        reader = self.enroll("request")
        when = at(1, 6)
        e.Exchange(reader, self.peer).request("recover", r.PLATFORM, when, reference(self.g1).pin)
        with self.assertRaisesRegex(ValueError, "clock regression"):
            reader.verify(self.g1.profile, self.g1.anchor, source(self.g1, self.old),
                          lambda: when - 1, "v1.0.0")

    def test_stop_during_failed_recovery_read(self):
        reader = self.enroll("interrupted")
        normal = incidents.normal(self.g2.profile)
        stopped = incidents.Evidence(normal.dns, incidents.notice_reply(self.g2.profile, self.g2.stop))
        readings = iter((normal, stopped))
        with self.assertRaises(ValueError):
            self.attempt(reader, self.g2, self.g21, at(2, 10), (self.one,),
                         served=self.g24, evidence=lambda: next(readings))
        self.assert_retired(reader, self.g2)
        self.assertEqual(reader.history()["policy"], self.old)

    def test_c06_known_loss_requires_reconstruction_and_complete_rollback_limit(self):
        reader = self.enroll("before-loss")
        backup = self.home / "old-complete-backup"
        shutil.copytree(reader.home, backup)
        renewed = self.g1.policy(at(1, 12, 14), self.old)
        now = at(1, 12)
        row = reader.verify(self.g1.profile, self.g1.anchor, source(self.g1, renewed),
                            lambda: now, "v1.0.0")
        self.assertEqual(row, renewed["releases"][0])
        floors = reader._load()["floors"]

        # With every local reference rolled back and R1 still current, the old
        # client has no evidence that R2 ever happened.
        restored_copy = Reader(backup, "quince")
        self.assertEqual(restored_copy.verify(self.g1.profile, self.g1.anchor,
                                            source(self.g1, self.old), lambda: now, "v1.0.0"), row)

        reader.file.unlink()
        shutil.rmtree(reader.cache(self.g1.profile))
        reader.mark_restored()
        with self.assertRaisesRegex(ValueError, "missing reader state"):
            reader.verify(self.g1.profile, self.g1.anchor, source(self.g1, self.old),
                          lambda: now, "v1.0.0")
        with self.assertRaisesRegex(ValueError, "independent recovery"):
            e.Exchange(reader, self.peer).request("enroll", r.PLATFORM, now)
        with self.assertRaisesRegex(ValueError, "independent reconstruction"):
            self.attempt(reader, self.g1, renewed, now, ())
        reconstruction = g.Reconstruction(c.encode(renewed), floors, now, True)
        with self.assertRaisesRegex(ValueError, "policy regression"):
            self.attempt(reader, self.g1, renewed, now, (), served=self.old,
                         reconstruction=reconstruction)
        state = self.attempt(reader, self.g1, renewed, now, (), reconstruction=reconstruction)
        self.assertEqual(state["policy"], renewed)
        self.assertFalse(reader.restored.exists())
        self.assertEqual(tufpath.floors(reader.cache(self.g1.profile)), floors)

    def test_failed_same_generation_recovery_keeps_new_application_floor(self):
        reader = self.enroll("partial")
        reader.mark_restored()
        now = at(1, 12)
        proof = g.Reconstruction(c.encode(self.old), reader._load()["floors"], now, True)
        newer = self.g1.policy(now, self.old, 2, 2, denied=["v1.0.0"])
        # The authenticated public policy advanced but the handoff is stale.
        with self.assertRaisesRegex(ValueError, "handoff disagrees"):
            self.attempt(reader, self.g1, self.old, now, (), served=newer, reconstruction=proof)
        self.assertEqual(reader.history()["policy"], newer)
        self.assertTrue(reader._load()["uncertain"])
        with self.assertRaisesRegex(ValueError, "policy regression"):
            self.attempt(reader, self.g1, self.old, now, (), reconstruction=proof)

    def test_late_denial_survives_refused_same_generation_activation(self):
        reader = self.enroll("late-denial")
        now = at(1, 6)
        proof = g.Reconstruction(c.encode(self.old), reader._load()["floors"], now, True)
        exchange = e.Exchange(reader, self.peer)
        _, reply, intro = offer(exchange, self.home / "late-peer", self.g1, self.old, now,
                                mode="recover", prior=reference(self.g1).pin)
        denied = self.g1.policy(now, self.old, denied=["v1.0.0"])
        batches = iter((self.g1.publish(self.old), self.g1.publish(denied)))
        with self.assertRaisesRegex(ValueError, "activation decision changed"):
            g.recover(exchange, reference(self.g1), (), reference(self.g1), reply, intro,
                      self.peer, direct(intro, self.g1.grant()[1]), lambda: next(batches),
                      lambda: incidents.normal(self.g1.profile), lambda: now, reconstruction=proof)
        restarted = Reader(reader.home, reader.project)
        self.assertEqual(restarted.history()["policy"], denied)
        later = self.g1.policy(now + 1, denied, denied=[])
        with self.assertRaisesRegex(ValueError, "forgotten denial"):
            restarted.verify(self.g1.profile, self.g1.anchor, source(self.g1, later),
                             lambda: now + 1, "v1.0.0")

    def test_last_recovery_clock_check_retains_expiry_across_restart(self):
        reader = self.enroll("late-final-guard")
        expiry = self.old["expires"]
        now = expiry - 2
        proof = g.Reconstruction(c.encode(self.old), reader._load()["floors"], now, True)
        ticks = iter((now, now, expiry))
        with self.assertRaisesRegex(ValueError, "activation time"):
            self.attempt(reader, self.g1, self.old, now, (), reconstruction=proof,
                         clock=lambda: next(ticks))
        restarted = Reader(reader.home, reader.project)
        self.assertEqual(restarted._load()["time"], expiry)
        with self.assertRaisesRegex(ValueError, "clock regression"):
            restarted.verify(self.g1.profile, self.g1.anchor, source(self.g1, self.old),
                             lambda: expiry - 1, "v1.0.0")

        stop = incidents.Evidence(notice=incidents.notice_reply(self.g1.profile, self.g1.stop))
        with self.assertRaisesRegex(ValueError, "retired generation"):
            restarted.verify(self.g1.profile, self.g1.anchor, source(self.g1, self.old, stop),
                             lambda: expiry - 1, "v1.0.0")
        self.assert_retired(restarted, self.g1)

    def test_independent_checker_repairs_damaged_same_kit_and_preserves_denial(self):
        reader = self.enroll("suspect-damaged-checker")
        now = at(1, 6)
        v2 = {**self.old["releases"][0], "version": "v2.0.0"}
        renewed = self.g1.policy(now, self.old, entries=self.old["releases"] + [v2],
                                 denied=["v2.0.0"])
        same_source = source(self.g1, renewed)
        reader.verify(self.g1.profile, self.g1.anchor, same_source, lambda: now, "v1.0.0")
        before = reader._load()
        original = reader._slot(self.g1.profile, before["installed"])
        (original / "checker").write_bytes(b"damaged")
        with self.assertRaisesRegex(ValueError, "file size"):
            reader.verify(self.g1.profile, self.g1.anchor, same_source, lambda: now, "v1.0.0")
        with self.assertRaisesRegex(ValueError, "independent recovery required"):
            reader.verify(self.g1.profile, self.g1.anchor, same_source, lambda: now, "v1.0.0",
                          trusted=False)

        restarted = Reader(reader.home, reader.project)
        proof = g.Reconstruction(c.encode(renewed), before["floors"], now, True)
        with self.assertRaisesRegex(ValueError, "independent recovery checker required"):
            self.attempt(restarted, self.g1, renewed, now, (), reconstruction=proof)
        after = self.attempt(restarted, self.g1, renewed, now, (), reconstruction=proof,
                             independent_checker=True)
        self.assertEqual(after["floors"], before["floors"])
        self.assertEqual(after["pin"], before["pin"])
        self.assertEqual(after["policy"], renewed)
        self.assertEqual(after["installed"]["grant"], before["installed"]["grant"])
        self.assertNotEqual(restarted._slot(self.g1.profile, after["installed"]), original)
        self.assertEqual((original / "checker").read_bytes(), b"damaged")
        restarted.verify(self.g1.profile, self.g1.anchor, same_source, lambda: now, "v1.0.0")
        with self.assertRaisesRegex(ValueError, "withdrawn version"):
            restarted.verify(self.g1.profile, self.g1.anchor, same_source, lambda: now, "v2.0.0")

    def test_suspect_kit_pair_requires_independent_checker_and_new_authority(self):
        reader = self.enroll("suspect-kit")
        now = at(1, 6)
        with self.assertRaisesRegex(ValueError, "independent recovery required"):
            reader.verify(self.g1.profile, self.g1.anchor, source(self.g1, self.old),
                          lambda: now, "v1.0.0", suspect_kit=True)
        restarted = Reader(reader.home, reader.project)
        with self.assertRaisesRegex(ValueError, "independent recovery required"):
            restarted.upgrade(self.g1.profile, self.g1.anchor, source(self.g1, self.old),
                              lambda: now, r.PLATFORM)
        proof = g.Reconstruction(c.encode(self.old), reader._load()["floors"], now, True)
        with self.assertRaisesRegex(ValueError, "independent replacement kit authority"):
            self.attempt(restarted, self.g1, self.old, now, (), reconstruction=proof,
                         independent_checker=True)

        reused = r.Authority(generation=2, now=at(2, 9))
        reused.kits = self.g1.kits
        reused.profile["kit"] = self.g1.profile["kit"]
        initial = reused.policy(at(2, 9), entries=self.archive["releases"])
        reused_step = step(self.g1, self.archive, reused, initial)
        now = at(2, 9) + 65
        with self.assertRaisesRegex(ValueError, "independent replacement kit authority"):
            self.attempt(restarted, reused, initial, now, (reused_step,), independent_checker=True)
        with self.assertRaisesRegex(ValueError, "independent recovery checker required"):
            self.attempt(restarted, self.g2, self.g21, now, (self.one,))
        state = self.attempt(restarted, self.g2, self.g21, now, (self.one,), independent_checker=True)
        self.assertEqual(state["profile"], self.g2.profile)
        self.assert_retired(restarted, self.g1)
        restarted.verify(self.g2.profile, self.g2.anchor, source(self.g2, self.g21),
                         lambda: now, "v1.0.0")

    def test_c14_current_r4_after_historical_r2_expiry(self):
        for date in (at(2, 24), at(2, 25, second=1)):
            with self.subTest(date=date):
                reader = self.enroll(f"c14-{date}")
                if date >= self.g22["expires"]:
                    with self.assertRaisesRegex(ValueError, "approval window"):
                        r.policy(self.g2.profile, c.encode(self.g22), date)
                history = (c.encode(self.g22),)
                with self.assertRaisesRegex(ValueError, "handoff disagrees"):
                    self.attempt(reader, self.g2, self.g24, date, (self.one,),
                                 served=self.g23, historical=history)
                self.assert_retired(reader, self.g1)
                self.assertEqual(reader.history()["policy"], self.old)
                committed = self.attempt(reader, self.g2, self.g24, date, (self.one,), historical=history)
                self.assertEqual(committed["policy"], self.g24)
                self.assertEqual(reader.verify(self.g2.profile, self.g2.anchor, source(self.g2, self.g24),
                                               lambda: date, "v1.0.0"), self.old["releases"][0])
                with self.assertRaisesRegex(ValueError, "withdrawn version"):
                    reader.verify(self.g2.profile, self.g2.anchor, source(self.g2, self.g24),
                                  lambda: date, "v2.0.0")

    def test_c15_two_retirements_only_activate_final(self):
        now = at(3, 2) + 65
        reader = self.enroll("c15")
        wrong_archive = replace(self.two, predecessor=c.encode(self.g23))
        wrong_project = reference(r.Authority("other", generation=3, now=at(3, 2)))
        stale = replace(self.two, checkpoint=self.g2.transition(self.g24, self.g3, self.g31, self.g23))
        options = (
            ("incomplete", (self.one,), {}),
            ("archive", (self.one, wrong_archive), {}),
            ("identity", (self.one, self.two), {"override_final": wrong_project}),
            ("handoff disagrees", (self.one, stale), {"offered_steps": (self.one, self.two)}),
        )
        for diagnostic, steps, kwargs in options:
            with self.subTest(fault=diagnostic):
                with self.assertRaisesRegex(ValueError, diagnostic):
                    self.attempt(reader, self.g3, self.g31, now, steps, **kwargs)
                self.assert_retired(reader, self.g1)
                self.assertEqual(reader.history()["policy"], self.old)

        def interrupted():
            readings = iter((now, now + 600))
            return lambda: next(readings)

        with self.assertRaisesRegex(ValueError, "staged handoff expired"):
            self.attempt(reader, self.g3, self.g31, now, (self.one, self.two), clock=interrupted())
        self.assert_retired(reader, self.g2)
        self.assertEqual(reader.history()["policy"], self.old)
        with self.assertRaisesRegex(ValueError, "clock regression"):
            self.attempt(reader, self.g3, self.g31, now, (self.one, self.two))
        committed = self.attempt(reader, self.g3, self.g31, now + 601, (self.one, self.two))
        with self.assertRaisesRegex(ValueError, "stale recovery state"):
            self.attempt(reader, self.g2, self.g24, now + 601, (self.one,))
        self.assertEqual(committed["profile"], self.g3.profile)
        self.assertEqual(committed["policy"]["denied"], ["v2.0.0"])
        self.assertEqual([item["generation"] for item in committed["history"]], [1, 2])
        self.assertFalse(reader.cache(self.g2.profile).exists())
        with self.assertRaisesRegex(ValueError, "retired generation"):
            reader.verify(self.g2.profile, self.g2.anchor, source(self.g2, self.g24),
                          lambda: now, "v1.0.0")

        stopped = self.enroll("c15-new-stop")
        evidence = incidents.Evidence(incidents.normal(self.g3.profile).dns,
                                      incidents.notice_reply(self.g3.profile, self.g3.stop))
        with self.assertRaisesRegex(ValueError, "current recovery authority is refused"):
            self.attempt(stopped, self.g3, self.g31, now, (self.one, self.two), evidence=lambda: evidence)
        with self.assertRaisesRegex(ValueError, "current recovery authority is refused"):
            self.attempt(stopped, self.g3, self.g31, now, (self.one, self.two))
        self.assert_retired(stopped, self.g1)
        self.assert_retired(stopped, self.g3)
        self.assertEqual(stopped.history()["policy"], self.old)

    def test_lost_main_state_recovers_each_verified_predecessor(self):
        cases = (
            (self.g2, self.g21, (self.one,), (self.archive,)),
            (self.g3, self.g31, (self.one, self.two), (self.archive, self.g24)),
        )
        for final, policy, steps, archives in cases:
            with self.subTest(generation=final.profile["generation"]):
                reader = self.enroll(f"lost-before-g{final.profile['generation']}")
                reader.file.unlink()
                self.attempt(reader, final, policy, policy["approved"] + 65, steps)
                self.assertEqual(reader.history()["prior"], [
                    {"pin": row["profile"], "generation": row["generation"],
                     "policy": c.digest(c.encode(row))} for row in archives
                ])

    def test_c16_exception_covers_only_the_named_local_policy(self):
        poison_a = self.g1.policy(at(1, 12, 14), self.old,
                                 entries=[{**self.old["releases"][0], "tag": "f" * 40}])
        poison_b = self.g1.policy(at(1, 12, 14), self.old,
                                 entries=[{**self.old["releases"][0], "tag": "e" * 40}])
        named = self.enroll("named", poison_a)
        unrelated = self.enroll("unrelated", poison_b)
        exception = step(self.g1, self.archive, self.g2, self.g21, disputed=poison_a)
        now = at(2, 9) + 65
        with self.assertRaisesRegex(ValueError, "genuine archive mismatch"):
            self.attempt(named, self.g2, self.g21, now,
                         (replace(exception, predecessor=c.encode(self.old)),))
        committed = self.attempt(named, self.g2, self.g21, now, (exception,))
        self.assertEqual(committed["policy"]["releases"], self.archive["releases"])
        self.assertEqual(committed["history"], [
            dict(pin=reference(self.g1).pin, generation=1, policy=c.digest(c.encode(self.archive)),
                 disputed=c.digest(c.encode(poison_a)))
        ])
        with self.assertRaisesRegex(ValueError, "changed tuple"):
            self.attempt(unrelated, self.g2, self.g21, now, (exception,))
        self.assert_retired(unrelated, self.g1)
        self.assertEqual(unrelated.history()["policy"], poison_b)
