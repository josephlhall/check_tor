"""End-to-end supervised operations with installed Python and synthetic local peers."""

import os
import shutil
from dataclasses import asdict, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic_ns
from unittest import TestCase

from . import contract as c
from . import gitpath, kits, local_peer, native, numbered, recovery, tufpath
from . import installed_reader as reader
from . import records as r
from .test_kits import fixture_package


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

    def generation(self, owner):
        local_peer.origins(owner)
        profile = owner.profile
        raw = c.encode(profile)
        trust = reader.Trust(profile["project"], r.H(raw),
                             *(profile[name] for name in ("git_origin", "metadata_origin",
                                                         "stop_origin", "kit_origin")))
        directory = self.top / f"site-g{profile['generation']}"
        (directory / "public").mkdir(parents=True)
        return directory, reader.Authority(raw, owner.anchor, trust)

    def select(self, directory, authority, name):
        return reader.InstalledReader(self.top / name, authority, directory, self.platform)

    def policy(self, owner, now, *, revision, prior=None, kit=1, minimum=1, denied=()):
        key = owner.profile["generation"], kit, minimum
        if key not in self.assets:
            raw, grant, verified = fixture_package(owner, kit, minimum, self.plan)
            self.assets[key] = raw, verified
            owner._grants[kit, minimum] = c.decode(grant), raw
        result = owner.policy(now, prior, kit, minimum, [self.release], denied=list(denied))
        result["locations"][0]["platform"] = self.platform
        self.assertEqual(result["revision"], revision)
        return result

    def publish(self, directory, owner, policy, *, package=True):
        files = directory / "public"
        for name, raw in numbered.batch(policy["revision"], owner.publish(policy)).items():
            (files / name).write_bytes(raw)
        if package:
            grant = policy["kit"]["body"]
            raw, _ = self.assets[owner.profile["generation"], grant["revision"], grant["minimum"]]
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
        self.assertFalse((self.top / "must-not-checkout").exists())

    def test_interrupted_enrollment_begins_a_fresh_exchange(self):
        client = self.select(self.folder, self.authority, "interrupted")
        _, verified = self.assets[1, 1, 1]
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
        client.enroll(self.initial, r.START + 15)
        saved = tufpath.floors(client.reader.cache(self.owner.profile))
        client.reader.file.unlink()
        shutil.rmtree(client.reader.cache(self.owner.profile))
        client.mark_restored()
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
            client.enroll(self.initial, r.START + 15)

        active = self.select(self.folder, self.authority, "same-generation")
        active.enroll(self.initial, r.START + 15)
        saved = tufpath.floors(active.reader.cache(self.owner.profile))
        active.mark_suspect(kit=True)
        reconstruction = recovery.Reconstruction(c.encode(self.first), saved, r.START + 15, True)
        with self.assertRaisesRegex(ValueError, "independent replacement kit authority"):
            active.recover(self.authority.reference(), (), self.initial, r.START + 20,
                           reconstruction=reconstruction)
