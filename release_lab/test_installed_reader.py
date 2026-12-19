"""End-to-end reader operations with installed Python and synthetic local peers."""

import os
import shutil
from dataclasses import asdict, replace
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic_ns
from unittest import TestCase
from unittest.mock import patch

from . import contract as c
from . import gitpath, incidents, kits, local_peer, native, numbered, recovery, tufpath
from . import installed_reader as reader
from . import records as r
from .test_kits import fixture_package


class SupervisionClockTests(TestCase):
    def test_elapsed_time_across_zero(self):
        with patch.object(reader, "monotonic_ns", return_value=2_000_000_000):
            self.assertEqual(reader._clock(r.START, -598_000_000_000)(), r.START + 600)
            self.assertEqual(reader._clock(r.START, 0)(), r.START + 2)
            for start in (True, 0.5, -(2**63) - 1, 2_000_000_001):
                with self.subTest(start=start), self.assertRaisesRegex(ValueError, "invalid supervision timer"):
                    reader._clock(r.START, start)


class InstalledReaderChecks(TestCase):
    def setUp(self):
        inputs = os.environ.get("LAB_KIT_INPUTS")
        if not inputs:
            self.skipTest("set LAB_KIT_INPUTS to an independently measured plan containing G")
        work = TemporaryDirectory(prefix="reader-kit-")
        self.addCleanup(work.cleanup)
        self.top = Path(work.name)
        self.plan = kits.read_plan(inputs)
        self.platform = self.plan["platform"]
        ssh = self.top / "ssh-keygen"
        ssh.write_bytes(kits._measured(self.plan["inputs"]["ssh"]))
        ssh.chmod(0o700)
        self.repo, self.release = gitpath.make_fixture(self.top / "git", "quince", "v1.0.0", ssh)
        self.owner = r.Authority(signers=[self.release["signer"]])
        self.folder, self.authority = self.generation(self.owner)
        self.assets = {}
        self.first = self.policy(self.owner, r.START, revision=1)
        self.publish(self.folder, self.owner, self.first)
        self.initial = self.checkpoint(self.folder, self.owner, self.first, r.START + 10)

    def generation(self, owner, *, suffix=""):
        local_peer.origins(owner)
        profile = owner.profile
        raw = c.encode(profile)
        trust = reader.Trust(profile["project"], r.H(raw),
                             *(profile[name] for name in ("git_origin", "metadata_origin",
                                                         "stop_origin", "kit_origin")))
        directory = self.top / f"site-g{profile['generation']}{suffix}"
        (directory / "public").mkdir(parents=True)
        return directory, reader.Authority(raw, owner.anchor, trust)

    def select(self, directory, authority, name):
        return reader.InstalledReader(self.top / name, authority, directory, self.platform)

    def policy(self, owner, now, *, revision, prior=None, kit=1, minimum=1,
               releases=None, denied=None):
        key = r.scope(owner.profile)["profile"], kit, minimum
        if key not in self.assets:
            raw, grant, verified = fixture_package(owner, kit, minimum, self.plan)
            self.assets[key] = raw, verified
            owner._grants[kit, minimum] = c.decode(grant), raw
        result = owner.policy(now, prior, kit, minimum, releases or [self.release], denied=denied)
        result["locations"][0]["platform"] = self.platform
        self.assertEqual(result["revision"], revision)
        return result

    def publish(self, directory, owner, policy, *, package=True):
        files = directory / "public"
        for name, raw in numbered.batch(policy["revision"], owner.publish(policy)).items():
            (files / name).write_bytes(raw)
        if package:
            grant = policy["kit"]["body"]
            raw, _ = self.assets[r.scope(owner.profile)["profile"], grant["revision"], grant["minimum"]]
            (files / ("kit-" + policy["locations"][0]["file_id"])).write_bytes(raw)

    def checkpoint(self, directory, owner, policy, now):
        profile = owner.profile
        with TemporaryDirectory() as folder:
            adapter = native.AnonymousReader(profile, local_peer.Public(directory, profile))
            source = numbered.Numbered(profile, adapter.get, policy["revision"])
            current, deadline = r.fetch(profile, owner.anchor, source, now, Path(folder))
        self.assertEqual(current, policy)
        grant = policy["kit"]["body"]
        url = native.kit_url(profile["kit_origin"], policy["locations"][0]["file_id"])
        return reader.Checkpoint(policy["revision"], r.H(c.encode(policy)), deadline, grant["minimum"],
                                 grant["assets"][0]["sha384"], url,
                                 self.plan["inputs"]["checker"].sha384)

    def check(self, client, label, when):
        output = self.top / label
        self.assertEqual(client.checkout("v1.0.0", self.repo, output, when), self.release)
        self.assertEqual((output / ".git" / "HEAD").read_text().strip(), self.release["commit"])

    def interrupt_child(self, operation, prelude):
        # Instrument the trusted launcher for one invocation, after it has
        # installed and rechecked the measured kit. Exit inside the child so
        # Python cleanup cannot make an interrupted write appear durable.
        entry = "runpy.run_module(module, "
        launcher = kits._CHILD.replace(entry, f"{prelude}\n{entry}")
        self.assertNotEqual(launcher, kits._CHILD)
        run = kits.run_installed

        def check_exit(*args, **kwargs):
            process = run(*args, **kwargs)
            self.assertEqual(process.returncode, 86, process.stderr.decode())
            return process

        with (patch.object(kits, "_CHILD", launcher),
              patch.object(kits, "run_installed", side_effect=check_exit) as installed):
            with self.assertRaisesRegex(ValueError, "installed checker process failed"):
                operation()
            installed.assert_called_once()

    def introduction(self):
        return reader.PublicIntroduction(1, 1, self.initial.archive_sha384, self.initial.url,
                                         self.initial.checker_sha384)

    def test_public_replay_until_expiry_and_retained_denial(self):
        intro = self.introduction()
        recalled = self.top / "recalled"
        shutil.copytree(self.folder, recalled)
        denied = self.policy(self.owner, r.START + 3600, revision=2, prior=self.first,
                             denied=("v1.0.0",))
        self.publish(self.folder, self.owner, denied)
        client = self.select(recalled, self.authority, "new")
        self.assertEqual(client.enroll_public(intro, r.START + 4000)["revision"], 1)
        self.assertFalse((client.reader.folder / "handoff-v2.json").exists())
        self.check(client, "stale-but-valid", r.START + 4020)
        current = self.select(self.folder, self.authority, "new")
        with self.assertRaisesRegex(ValueError, "withdrawn version"):
            current.checkout("v1.0.0", self.repo, self.top / "denied", r.START + 4030)
        with self.assertRaisesRegex(ValueError, "independent recovery"):
            client.enroll_public(intro, r.START + 4050)
        with self.assertRaises(ValueError):
            client.checkout("v1.0.0", self.repo, self.top / "replay", r.START + 4060)
        with self.assertRaises(ValueError):
            self.select(recalled, self.authority, "expired").enroll_public(
                intro, self.initial.deadline)

    def test_public_pins_and_floors_before_execution(self):
        intro = self.introduction()
        for changes in (dict(minimum_revision=2), dict(minimum_kit=2),
                        dict(checker_sha384="0" * 96), dict(archive_sha384="0" * 96),
                        dict(url=intro.url + "other")):
            with self.subTest(changes=changes), patch.object(kits, "run_installed") as run:
                client = self.select(self.folder, self.authority, "pins")
                with self.assertRaises(ValueError):
                    client.enroll_public(replace(intro, **changes), r.START + 20)
                run.assert_not_called()
        changed = self.policy(self.owner, r.START + 40, revision=2, prior=self.first, kit=2, minimum=2)
        self.publish(self.folder, self.owner, changed)
        with self.assertRaisesRegex(ValueError, "selection mismatch"):
            client.enroll_public(intro, r.START + 50)
        updated = self.checkpoint(self.folder, self.owner, changed, r.START + 60)
        fresh = reader.PublicIntroduction(2, 2, updated.archive_sha384, updated.url, updated.checker_sha384)
        self.assertEqual(client.enroll_public(fresh, r.START + 70)["kit"], 2)

    def test_public_incidents_survive_restart_before_installation(self):
        for path, value, message in (("dns-0", r.H(self.owner.stop).encode(), "pending incident hold"),
                                     ("stop.json", self.owner.stop, "retired generation")):
            signal = self.folder / "public" / path
            signal.write_bytes(value)
            for attempt in range(2):
                client = self.select(self.folder, self.authority, path)
                with self.assertRaisesRegex(ValueError, message):
                    client.enroll_public(self.introduction(), r.START + 10 + attempt)
                signal.unlink(missing_ok=True)
                self.assertFalse(client.reader.file.exists())

    def test_public_hold_then_stop_cannot_be_bypassed_with_a_new_profile(self):
        client = self.select(self.folder, self.authority, "interrupted")
        (self.folder / "public/dns-0").write_text(r.H(self.owner.stop))
        with self.assertRaisesRegex(ValueError, "pending incident hold"):
            client.enroll_public(self.introduction(), r.START + 10)
        (self.folder / "public/stop.json").write_bytes(self.owner.stop)
        with self.assertRaisesRegex(ValueError, "retired generation"):
            client.enroll_public(self.introduction(), r.START + 15)
        folder, authority = self.generation(r.Authority(generation=2))
        replacement = self.select(folder, authority, "interrupted")
        with self.assertRaisesRegex(ValueError, "prior incident requires independent recovery"):
            replacement.enroll_public(self.introduction(), r.START + 20)

    def test_interrupted_stop_journal_survives_reader_restart(self):
        client = self.select(self.folder, self.authority, "journal-restart")
        notice = self.folder / "public/stop.json"
        notice.write_bytes(self.owner.stop)
        with patch.object(incidents, "_candidate", side_effect=InterruptedError):
            with self.assertRaises(InterruptedError):
                client.enroll_public(self.introduction(), r.START + 10)
        notice.unlink()

        folder, authority = self.generation(r.Authority(generation=2))
        replacement = self.select(folder, authority, "journal-restart")
        with self.assertRaisesRegex(ValueError, "prior incident requires independent recovery"):
            replacement.enroll_public(self.introduction(), r.START + 15)
        restarted = self.select(self.folder, self.authority, "journal-restart")
        with self.assertRaisesRegex(ValueError, "retired generation"):
            restarted.enroll_public(self.introduction(), r.START + 20)
        self.assertFalse(restarted.reader.file.exists())

    def test_partial_loss_with_surviving_kit_requires_recovery(self):
        client = self.select(self.folder, self.authority, "partial-loss")
        client.enroll_public(self.introduction(), r.START + 10)
        client.reader.file.unlink()
        client.reader.enrolled.unlink()
        shutil.rmtree(client.reader.cache(self.owner.profile))
        with self.assertRaisesRegex(ValueError, "installed kit requires independent recovery"):
            client.enroll_public(self.introduction(), r.START + 20)

    def test_public_retry_accepts_empty_incident_records_and_same_authority_cache(self):
        client = self.select(self.folder, self.authority, "public-retry")
        dns = self.folder / "public/dns-0"
        dns.write_text("offline")
        with self.assertRaisesRegex(ValueError, "unavailable incident evidence"):
            client.enroll_public(self.introduction(), r.START + 10)
        dns.unlink()
        self.assertTrue(client.reader.cache(self.owner.profile).is_dir())
        foreign_pin = "a" * 64
        (client.reader.folder / f"holds-{foreign_pin}").write_bytes(c.encode({}))
        (client.reader.folder / f"stop-candidate-{foreign_pin}").write_bytes(c.encode({"notice": None}))
        foreign_cache = client.reader.folder / f"tuf-v2-{foreign_pin}"
        foreign_cache.mkdir()
        with self.assertRaisesRegex(ValueError, "prior metadata requires independent recovery"):
            client.enroll_public(self.introduction(), r.START + 20)
        foreign_cache.rmdir()
        self.assertEqual(client.enroll_public(self.introduction(), r.START + 30)["revision"], 1)

    def test_public_enrollment_preserves_supervised_exchange_history(self):
        client = self.select(self.folder, self.authority, "supervised-retry")
        with self.assertRaisesRegex(ValueError, "observation time"):
            _, verified = self.assets[self.authority.reference().pin, 1, 1]
            client._run(verified, "enroll", r.START + 10, monotonic_ns() - 601_000_000_000,
                        checkpoint=asdict(self.initial))
        with self.assertRaisesRegex(ValueError, "supervised history requires independent recovery"):
            client.enroll_public(self.introduction(), r.START + 620)
        self.assertEqual(client.enroll(self.initial, r.START + 630)["revision"], 1)

    def test_public_timeout_and_missing_incident_evidence(self):
        client = self.select(self.folder, self.authority, "timeout")
        _, verified = self.assets[self.authority.reference().pin, 1, 1]
        with self.assertRaisesRegex(ValueError, "public enrollment expired"):
            client._run(verified, "public", r.START + 10, monotonic_ns() - 600_000_000_000,
                        selection=asdict(self.initial))
        dns = self.folder / "public/dns-0"
        dns.write_text("offline")
        with self.assertRaisesRegex(ValueError, "unavailable incident evidence"):
            client.enroll_public(self.introduction(), r.START + 620)
        self.assertFalse(client.reader.file.exists())

    def test_public_change_between_preflight_and_installed_reader(self):
        client = self.select(self.folder, self.authority, "race")
        run = client._run

        def renew(*args, **kwargs):
            new = self.policy(self.owner, r.START + 20, revision=2, prior=self.first)
            self.publish(self.folder, self.owner, new)
            return run(*args, **kwargs)

        with patch.object(client, "_run", renew), self.assertRaisesRegex(ValueError, "selection mismatch"):
            client.enroll_public(self.introduction(), r.START + 30)
        self.assertFalse(client.reader.file.exists())
        self.assertEqual(client.enroll_public(self.introduction(), r.START + 40)["revision"], 2)

    def test_current_kit_only_and_signed_file_id_repair(self):
        client = self.select(self.folder, self.authority, "original")
        with self.assertRaisesRegex(ValueError, "independent origin"):
            bad = replace(self.authority, trust=replace(self.authority.trust,
                                                        kit_origin="https://other.invalid/id"))
            self.select(self.folder, bad, "wrong-origin")
        with self.assertRaisesRegex(ValueError, "checker pin mismatch"):
            client.enroll(replace(self.initial, checker_sha384="0" * 96), r.START + 10)
        self.assertEqual(client.enroll(self.initial, r.START + 20)["kit"], 1)
        self.check(self.select(self.folder, self.authority, "original"), "verified-restart", r.START + 30)

        repaired = self.policy(self.owner, r.START + 40, revision=2, prior=self.first)
        repaired["locations"][0]["file_id"] = "replacement-file-id"
        (self.folder / "public" / ("kit-" + self.first["locations"][0]["file_id"])).unlink()
        self.publish(self.folder, self.owner, repaired)
        corrected = self.checkpoint(self.folder, self.owner, repaired, r.START + 50)
        with self.assertRaisesRegex(ValueError, "checkpoint mismatch"):
            self.select(self.folder, self.authority, "bad-id").enroll(
                replace(corrected, url=self.initial.url), r.START + 50)
        fresh = self.select(self.folder, self.authority, "repaired")
        self.assertEqual(fresh.enroll(corrected, r.START + 60)["revision"], 2)
        self.check(fresh, "verified-repair", r.START + 70)

    def test_independent_checkpoint_vs_complete_replay_and_substitution(self):
        recalled = self.top / "old-view"
        shutil.copytree(self.folder, recalled)
        next_policy = self.policy(self.owner, r.START + 40, revision=2, prior=self.first,
                                  kit=2, minimum=2)
        self.publish(self.folder, self.owner, next_policy)
        current = self.checkpoint(self.folder, self.owner, next_policy, r.START + 50)
        with self.assertRaises((OSError, ValueError)):
            self.select(recalled, self.authority, "current-knowledge").enroll(current, r.START + 60)
        old = self.select(recalled, self.authority, "undetected-replay")
        self.assertEqual(old.enroll(self.initial, r.START + 60)["kit"], 1)
        self.check(old, "replayed-checkout", r.START + 70)
        shutil.copytree(old.home, self.top / "whole-state-backup")
        with self.assertRaisesRegex(ValueError, "authenticated kit update required"):
            self.select(self.folder, self.authority, "undetected-replay").checkout(
                "v1.0.0", self.repo, self.top / "must-not-checkout", r.START + 80)
        restored = self.select(recalled, self.authority, "whole-state-backup")
        self.check(restored, "whole-state-replay", r.START + 90)

        file = self.folder / "public" / ("kit-" + next_policy["locations"][0]["file_id"])
        altered = file.read_bytes()[:-1] + b"!"
        file.write_bytes(altered)
        with self.assertRaisesRegex(ValueError, "checkpoint mismatch"):
            self.select(self.folder, self.authority, "substituted").enroll(
                replace(current, archive_sha384=r.H(altered)), r.START + 90)
        public = reader.PublicIntroduction(2, 2, r.H(altered), current.url, current.checker_sha384)
        with patch.object(kits, "run_installed") as run, self.assertRaisesRegex(ValueError, "selection mismatch"):
            self.select(self.folder, self.authority, "public-substitution").enroll_public(
                public, r.START + 90)
        run.assert_not_called()
        self.assertFalse((self.top / "must-not-checkout").exists())

    def test_interrupted_enrollment_begins_a_fresh_exchange(self):
        client = self.select(self.folder, self.authority, "interrupted")
        _, verified = self.assets[self.authority.reference().pin, 1, 1]
        with self.assertRaisesRegex(ValueError, "observation time"):
            client._run(verified, "enroll", r.START + 10, monotonic_ns() - 601_000_000_000,
                        checkpoint=asdict(self.initial))
        challenge = set(client.reader.folder.joinpath("handoff-challenges").iterdir())
        self.assertEqual(len(challenge), 1)
        self.assertFalse(client.reader.file.exists())
        self.assertEqual(client.enroll(self.initial, r.START + 20)["kit"], 1)
        self.assertGreater(set(client.reader.folder.joinpath("handoff-challenges").iterdir()), challenge)

    def test_upgrade_hold_withheld_and_supervised_replacement_from_two_views(self):
        last = self.select(self.folder, self.authority, "last-confirmed")
        later = self.select(self.folder, self.authority, "later-visible")
        for client in (last, later):
            client.enroll(self.initial, r.START + 20)
        current = self.policy(self.owner, r.START + 40, revision=2, prior=self.first,
                              kit=2, minimum=2, denied=("v1.0.0",))
        self.publish(self.folder, self.owner, current)
        self.assertEqual(later.upgrade(r.START + 50), 2)
        with self.assertRaisesRegex(ValueError, "withdrawn version"):
            later.checkout("v1.0.0", self.repo, self.top / "denied", r.START + 60)

        notice = self.folder / "public/stop.json"
        notice.write_bytes(self.owner.stop)
        for client in (last, later):
            with self.assertRaisesRegex(ValueError, "retired generation"):
                client.upgrade(r.START + 70)
        notice.unlink()
        for name in ("last-confirmed", "later-visible"):
            with self.assertRaisesRegex(ValueError, "retired generation"):
                self.select(self.folder, self.authority, name).upgrade(r.START + 80)

        then = current["expires"] + 60
        successor = r.Authority(generation=2, now=then, signers=[self.release["signer"]])
        folder, authority = self.generation(successor)
        replacement = self.policy(successor, then, revision=1, denied=("v1.0.0",))
        self.publish(folder, successor, replacement)
        checkpoint = self.checkpoint(folder, successor, replacement, then + 10)
        prior = self.authority.reference()
        transition = recovery.Transition(
            self.owner.stop, c.encode(current), self.owner.transition(current, successor, replacement),
            authority.reference(), c.encode(replacement),
        )
        one = self.select(folder, authority, "last-confirmed")
        with self.assertRaisesRegex(ValueError, "missing recovery transition"):
            one.recover(prior, (), checkpoint, then + 20)
        with self.assertRaisesRegex(ValueError, "genuine archive mismatch"):
            one.recover(prior, (replace(transition, predecessor=c.encode(self.first)),),
                        checkpoint, then + 25)
        for name in ("last-confirmed", "later-visible"):
            client = self.select(folder, authority, name)
            self.assertEqual(client.recover(prior, (transition,), checkpoint, then + 40)["generation"], 2)
            with self.assertRaisesRegex(ValueError, "withdrawn version"):
                client.checkout("v1.0.0", self.repo, self.top / "replacement-denied", then + 50)

    def test_upgrade_child_interruption_retains_minimum_and_resumes_by_slot(self):
        boundaries = ("after_staging", "before_switch", "after_switch", "after_commit")
        for boundary in boundaries:
            self.select(self.folder, self.authority, boundary).enroll(self.initial, r.START + 10)

        offered = self.policy(self.owner, r.START + 40, revision=2, prior=self.first,
                              kit=2, minimum=2)
        self.publish(self.folder, self.owner, offered)
        for boundary in boundaries:
            with self.subTest(boundary=boundary):
                client = self.select(self.folder, self.authority, boundary)
                self.interrupt_child(partial(client.upgrade, r.START + 50), f"""
from release_lab import upgrades
upgrade = upgrades.Reader.upgrade

def interrupted(self, *args, **kwargs):
    def checkpoint(boundary):
        if boundary == {boundary!r}:
            os._exit(86)
    result = upgrade(self, *args, checkpoint=checkpoint, **kwargs)
    if {boundary!r} == "after_commit":
        os._exit(86)
    return result

upgrades.Reader.upgrade = interrupted
""")
                restarted = self.select(self.folder, self.authority, boundary)
                state = restarted.reader._load()
                self.assertEqual(state["policy"], offered)
                committed = boundary == "after_commit"
                self.assertEqual(state["installed"]["grant"], (offered if committed else self.first)["kit"])
                if committed:
                    self.assertIsNone(state["pending"])
                else:
                    candidate = state["pending"]["candidate"]
                    self.assertEqual(candidate["grant"], offered["kit"])
                    moved = boundary == "after_switch"
                    self.assertTrue(restarted.reader._slot(self.owner.profile, candidate,
                                                           staging=not moved).is_dir())
                    self.assertFalse(restarted.reader._slot(self.owner.profile, candidate,
                                                            staging=moved).exists())
                    output = self.top / ("unavailable-" + boundary)
                    with self.assertRaisesRegex(ValueError, "authenticated kit update required"):
                        restarted.checkout("v1.0.0", self.repo, output, r.START + 60)
                    self.assertFalse(output.exists())

                # Only the authenticated local bytes can complete this upgrade.
                package = self.folder / "public" / ("kit-" + offered["locations"][0]["file_id"])
                package.rename(package.with_suffix(".hidden"))
                try:
                    self.assertEqual(restarted.upgrade(r.START + 70), 2)
                    self.assertIsNone(restarted.reader._load()["pending"])
                    self.check(restarted, "resumed-" + boundary, r.START + 80)
                finally:
                    package.with_suffix(".hidden").rename(package)

    def test_disputed_recovery_authenticates_histories_and_preserves_the_named_exception(self):
        added = dict(self.release, version="v2.0.0")
        views = {}
        for name, tag in (("named", "a" * 40), ("unrelated", "b" * 40)):
            folder = self.top / (name + "-view")
            shutil.copytree(self.folder, folder)
            disputed = self.policy(self.owner, r.START + 40, revision=2, prior=self.first,
                                   releases=[self.release, dict(added, tag=tag)])
            self.publish(folder, self.owner, disputed)
            observed = self.checkpoint(folder, self.owner, disputed, r.START + 50)
            self.select(folder, self.authority, name).enroll(observed, r.START + 60)
            views[name] = disputed

        genuine = self.policy(self.owner, r.START + 40, revision=2, prior=self.first,
                              releases=[self.release, added])
        archive = self.policy(self.owner, r.START + 50, revision=3, prior=genuine,
                              releases=genuine["releases"], denied=["v2.0.0"])
        then = archive["expires"] + 60
        successor = r.Authority(generation=2, now=then, signers=[self.release["signer"]])
        folder, authority = self.generation(successor)
        policies = []
        for revision in (1, 2, 3):
            policy = self.policy(successor, then + revision, revision=revision,
                                 prior=policies[-1] if policies else None,
                                 releases=archive["releases"], denied=archive["denied"])
            self.publish(folder, successor, policy)
            policies.append(policy)
        initial, middle, current = policies
        checkpoint = self.checkpoint(folder, successor, current, then + 10)
        prior = self.authority.reference()
        step = recovery.Transition(
            self.owner.stop, c.encode(archive),
            self.owner.transition(archive, successor, initial, disputed=views["named"]),
            authority.reference(), c.encode(initial),
            history=(c.encode(self.first), c.encode(genuine)),
        )
        with self.assertRaisesRegex(ValueError, "broken link"):
            self.select(folder, authority, "unrelated").recover(
                prior, (step,), checkpoint, then + 20, final_history=(c.encode(middle),))
        named = self.select(folder, authority, "named")
        with self.assertRaisesRegex(ValueError, "conflicting policy revision"):
            named.recover(prior, (replace(step, history=(*step.history, c.encode(views["named"]))),),
                          checkpoint, then + 20, final_history=(c.encode(middle),))
        wrong_middle = dict(middle, previous="0" * 64)
        with self.assertRaisesRegex(ValueError, "broken link"):
            named.recover(prior, (step,), checkpoint, then + 20,
                          final_history=(c.encode(wrong_middle),))
        self.assertEqual(named.reader.history()["policy"], views["named"])
        self.assertEqual(self.select(folder, authority, "unrelated").reader.history()["policy"],
                         views["unrelated"])

        self.assertEqual(named.recover(prior, (step,), checkpoint, then + 30,
                                       final_history=(c.encode(middle),))["revision"], 3)
        self.assertEqual(named.reader.history()["prior"], [
            {"pin": prior.pin, "generation": 1, "policy": c.digest(c.encode(archive)),
             "disputed": c.digest(c.encode(views["named"]))}
        ])
        self.check(named, "reconciled-checkout", then + 40)
        output = self.top / "denied-after-reconciliation"
        # Child verification charges elapsed monotonic time to the simulated
        # clock. A checkout under emulation can take more than a second.
        next_read = named.reader._load()["time"] + 1
        with self.assertRaisesRegex(ValueError, "withdrawn version"):
            named.checkout("v2.0.0", self.repo, output, next_read)
        self.assertFalse(output.exists())

    def test_damaged_selected_slot_requires_independent_repair(self):
        client = self.select(self.folder, self.authority, "damaged")
        client.enroll(self.initial, r.START + 10)
        before = client.reader._load()
        damaged = client.reader._slot(self.owner.profile, before["installed"]) / "checker"
        original = damaged.read_bytes()
        corrupted = b"!" + original[1:]
        damaged.write_bytes(corrupted)
        with patch.object(kits, "run_installed") as run:
            with self.assertRaisesRegex(ValueError, "installed kit file digest"):
                client.upgrade(r.START + 20)
            run.assert_not_called()
        client.mark_suspect()

        restarted = self.select(self.folder, self.authority, "damaged")
        proof = recovery.Reconstruction(c.encode(self.first), before["floors"], r.START + 20, True)
        with self.assertRaisesRegex(ValueError, "independent checker pin mismatch"):
            restarted.recover(self.authority.reference(), (), replace(self.initial, checker_sha384="0" * 96),
                              r.START + 30, reconstruction=proof)
        self.assertEqual(restarted.recover(self.authority.reference(), (), self.initial,
                                           r.START + 40, reconstruction=proof)["kit"], 1)
        after = restarted.reader._load()
        self.assertEqual(after["floors"], before["floors"])
        self.assertEqual(after["installed"]["grant"], before["installed"]["grant"])
        clean = restarted.reader._slot(self.owner.profile, after["installed"]) / "checker"
        self.assertNotEqual(clean, damaged)
        self.assertEqual(clean.read_bytes(), original)
        self.assertEqual(damaged.read_bytes(), corrupted)
        self.check(restarted, "repaired-checkout", r.START + 50)

    def test_large_adjacent_chain_crosses_installed_pipe(self):
        client = self.select(self.folder, self.authority, "long-history")
        client.enroll(self.initial, r.START + 10)
        prior = self.authority.reference()
        old = self.owner
        history = self.first
        steps = []
        entries = [self.release] + [dict(self.release, version=f"v1.0.{i}")
                                    for i in range(1, 128)]
        for generation in (2, 3):
            now = r.START + generation * 60
            successor = r.Authority(generation=generation, now=now, signers=[self.release["signer"]])
            folder, authority = self.generation(successor)
            replacement = self.policy(successor, now, revision=1)
            replacement["releases"] = entries
            steps.append(recovery.Transition(
                old.stop, c.encode(history), old.transition(history, successor, replacement),
                authority.reference(), c.encode(replacement)))
            old, history = successor, replacement
        self.assertGreater(len(c.encode([reader._transition(s) for s in steps])), 2**20)
        self.publish(folder, successor, replacement)
        checkpoint = self.checkpoint(folder, successor, replacement, now + 5)
        current = self.select(folder, authority, "long-history")
        result = current.recover(prior, steps, checkpoint, now + 10)
        self.assertEqual(result["generation"], 3)

    def test_known_loss_needs_independent_reconstruction(self):
        client = self.select(self.folder, self.authority, "restoration")
        client.enroll_public(self.introduction(), r.START + 15)
        saved = tufpath.floors(client.reader.cache(self.owner.profile))
        client.reader.file.unlink()
        shutil.rmtree(client.reader.cache(self.owner.profile))
        with self.assertRaisesRegex(ValueError, "independent recovery"):
            client.enroll_public(self.introduction(), r.START + 20)
        client.mark_restored()
        with self.assertRaisesRegex(ValueError, "independent recovery"):
            client.enroll_public(self.introduction(), r.START + 22)
        local = reader._Selection(**asdict(self.initial))
        for untrusted in (self.introduction(), local):
            with self.assertRaisesRegex(ValueError, "recovery checkpoint required"):
                client.recover(self.authority.reference(), (), untrusted, r.START + 24)
        with self.assertRaisesRegex(ValueError, "independent recovery"):
            client.enroll(self.initial, r.START + 25)
        with self.assertRaisesRegex(ValueError, "independent reconstruction"):
            client.recover(self.authority.reference(), (), self.initial, r.START + 30)
        prior = recovery.Reconstruction(c.encode(self.first), saved, r.START + 15, True)
        result = client.recover(self.authority.reference(), (), self.initial,
                                r.START + 40, reconstruction=prior)
        self.assertEqual(result["revision"], 1)
        self.check(client, "reconstructed-checkout", r.START + 50)

    def test_explicit_kit_suspicion_blocks_ordinary_and_same_generation_start(self):
        client = self.select(self.folder, self.authority, "kit-suspicion")
        client.mark_suspect(kit=True)
        with self.assertRaisesRegex(ValueError, "independent recovery required"):
            client.enroll_public(self.introduction(), r.START + 15)
        with self.assertRaisesRegex(ValueError, "independent recovery required"):
            client.enroll(self.initial, r.START + 15)

        active = self.select(self.folder, self.authority, "same-generation")
        active.enroll(self.initial, r.START + 15)
        saved = tufpath.floors(active.reader.cache(self.owner.profile))
        active.mark_suspect(kit=True)
        reconstruction = recovery.Reconstruction(c.encode(self.first), saved, r.START + 15, True)
        with self.assertRaisesRegex(ValueError, "independent replacement kit authority"):
            active.recover(self.authority.reference(), (), self.initial, r.START + 20,
                           reconstruction=reconstruction)

    def test_suspect_kit_replacement_restarts_on_both_sides_of_activation(self):
        for label in ("before_commit", "after_commit"):
            client = self.select(self.folder, self.authority, label)
            client.enroll(self.initial, r.START + 10)
            client.mark_suspect(kit=True)

        then = r.START + 60
        prior = self.authority.reference()

        def replacement(*, reuse_kit=False):
            successor = r.Authority(generation=2, now=then, signers=[self.release["signer"]])
            if reuse_kit:
                successor.kits = self.owner.kits
                successor.profile["kit"] = self.owner.profile["kit"]
            folder, authority = self.generation(successor, suffix="-reused" if reuse_kit else "")
            initial = self.policy(successor, then, revision=1)
            self.publish(folder, successor, initial)
            checkpoint = self.checkpoint(folder, successor, initial, then + 10)
            step = recovery.Transition(self.owner.stop, c.encode(self.first),
                                       self.owner.transition(self.first, successor, initial),
                                       authority.reference(), c.encode(initial))
            return folder, authority, checkpoint, step

        folder, authority, checkpoint, step = replacement(reuse_kit=True)
        with patch.object(kits, "run_installed") as run:
            with self.assertRaisesRegex(ValueError, "independent replacement kit authority"):
                self.select(folder, authority, "before_commit").recover(
                    prior, (step,), checkpoint, then + 20)
            run.assert_not_called()

        folder, authority, checkpoint, step = replacement()
        for boundary in ("before_commit", "after_commit"):
            with self.subTest(boundary=boundary):
                client = self.select(folder, authority, boundary)
                challenges = client.reader.folder / "handoff-challenges"
                existing = set(challenges.iterdir())
                attempt = partial(client.recover, prior, (step,), checkpoint, then + 30)
                self.interrupt_child(attempt, f"""
from release_lab import upgrades
commit = upgrades.Reader._commit

def interrupted(self, state):
    if {boundary!r} == "after_commit":
        commit(self, state)
    os._exit(86)

upgrades.Reader._commit = interrupted
""")
                used = set(challenges.iterdir())
                self.assertEqual(len(used - existing), 1)
                with self.assertRaisesRegex(ValueError, "retired generation"):
                    self.select(self.folder, self.authority, boundary).upgrade(then + 40)
                restarted = self.select(folder, authority, boundary)
                if boundary == "before_commit":
                    self.assertEqual(restarted.reader._load()["pin"], prior.pin)
                    self.assertEqual(restarted.recover(prior, (step,), checkpoint,
                                                      then + 50)["generation"], 2)
                    self.assertEqual(len(set(challenges.iterdir()) - used), 1)
                else:
                    self.assertEqual(restarted.reader._load()["pin"], authority.reference().pin)
                    with self.assertRaisesRegex(ValueError, "stale recovery state"):
                        restarted.recover(prior, (step,), checkpoint, then + 50)
                    self.assertEqual(set(challenges.iterdir()), used)
                self.assertEqual(restarted.reader._suspicion(prior.pin), "kit")
                self.check(restarted, "replacement-" + boundary, then + 60)
