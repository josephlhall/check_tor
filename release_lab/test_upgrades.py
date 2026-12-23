"""Offline upgrade boundaries and reader decision regressions."""

from dataclasses import replace
import os
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from . import contract as c
from . import bolt, enrollment, gitpath, incidents, journal, records as r, upgrades


class Scenario:
    """Load independently selected synthetic reader inputs for a case."""

    def __init__(self, home, authority, policy, *, coverage=None):
        self.coverage = coverage
        self.home = home
        self.authority = authority
        self.profile = authority.profile
        self.anchor = authority.anchor
        self.reader = self.restart()
        self.now = policy["approved"]
        self.evidence = incidents.normal(self.profile)
        self.package_reads = []
        grant = policy["kit"]["body"]
        _, package = authority.grant(grant["revision"], grant["minimum"])
        files = enrollment.validate_package(self.profile, self.anchor, policy["kit"], r.PLATFORM, package)
        with self.reader._locked():
            cache = self.reader.cache(self.profile)
            verified, deadline = r.fetch(self.profile, self.anchor, authority.publish(policy), self.now, cache,
                                         coverage=coverage)
            self.reader._activate(self.profile, self.anchor, verified, r.PLATFORM, files, deadline, self.now, cache)

    def restart(self):
        return upgrades.Reader(self.home, self.profile["project"], coverage=self.coverage)

    def source(self, policy, *, package=None):
        def download(url):
            self.package_reads.append(url)
            grant = policy["kit"]["body"]
            return enrollment.Download(url, 200, self.authority.grant(grant["revision"], grant["minimum"])[1])

        return upgrades.Source(self.profile["metadata_origin"], self.authority.publish(policy),
                               lambda: self.evidence, package or download, self.profile["git_origin"])

    def verify(self, policy, *, reader=None, source=None, **kwargs):
        return (reader or self.reader).verify(self.profile, self.anchor, source or self.source(policy),
                                              lambda: self.now, "v1.0.0", **kwargs)

    def upgrade(self, policy, *, reader=None, source=None, **kwargs):
        return (reader or self.reader).upgrade(self.profile, self.anchor, source or self.source(policy),
                                               lambda: self.now, r.PLATFORM, **kwargs)

    def state(self):
        with self.reader._locked():
            return self.reader._load()


class UpgradeTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.home = Path(work.name)
        self.authority = r.Authority()
        self.first = self.authority.policy()
        self.offer = self.authority.policy(now=r.START + 100, previous=self.first, k=2)
        self.mandatory = self.authority.policy(now=r.START + 200, previous=self.offer, k=3, minimum=3)

    def scenario(self, label="reader"):
        return Scenario(self.home / label, self.authority, self.first)

    def test_optional_then_mandatory_kit_from_both_old_revisions(self):
        for old in (1, 2):
            with self.subTest(old=old):
                s = self.scenario(str(old))
                s.now = self.offer["approved"]
                self.assertEqual(s.verify(self.offer), self.first["releases"][0])
                self.assertEqual(s.package_reads, [])
                if old == 2:
                    self.assertEqual(s.upgrade(self.offer), 2)
                s.now = self.mandatory["approved"]
                with self.assertRaisesRegex(ValueError, "kit update required"):
                    s.verify(self.mandatory)
                self.assertEqual(s.upgrade(self.mandatory), 3)
                after = s.state()
                self.assertEqual(after["profile"], self.authority.profile)
                self.assertEqual(after["floors"]["timestamp"][0], 3)
                self.assertEqual(after["installed"]["grant"], self.mandatory["kit"])
                self.assertEqual(s.package_reads[-1], s.profile["kit_origin"] + "/quince-g1-k3")
                self.assertEqual(len(s.package_reads), old)
                self.assertEqual(s.verify(self.mandatory), self.first["releases"][0])

    def test_new_minimum_after_slot_move_prevents_old_selection(self):
        s = self.scenario()
        s.now = self.mandatory["approved"]
        src = s.source(self.offer)

        def advance(boundary):
            if boundary == "after_switch":
                src.objects.update(self.authority.publish(self.mandatory))

        with self.assertRaisesRegex(ValueError, "approval changed during upgrade"):
            s.upgrade(self.offer, source=src, checkpoint=advance)
        self.assertEqual(s.state()["installed"]["grant"], self.first["kit"])
        self.assertEqual(s.state()["policy"], self.mandatory)
        with self.assertRaisesRegex(ValueError, "kit update required"):
            s.verify(self.mandatory, reader=s.restart())
        self.assertEqual(s.upgrade(self.mandatory, reader=s.restart()), 3)

    def test_each_switch_interruption_keeps_minimum_and_resumes_exact_material(self):
        for boundary in ("after_staging", "before_switch", "after_switch"):
            with self.subTest(boundary=boundary):
                s = self.scenario(boundary)
                s.now = self.mandatory["approved"]

                def interrupt(current):
                    if current == boundary:
                        raise RuntimeError(boundary)

                with self.assertRaisesRegex(RuntimeError, boundary):
                    s.upgrade(self.mandatory, checkpoint=interrupt)
                durable = s.state()
                self.assertEqual(durable["policy"], self.mandatory)
                self.assertEqual(durable["installed"]["grant"], self.first["kit"])
                self.assertIsNotNone(durable["pending"])
                with self.assertRaisesRegex(ValueError, "kit update required"):
                    s.verify(self.mandatory, reader=s.restart())
                self.assertEqual(s.upgrade(self.mandatory, reader=s.restart()), 3)
                self.assertEqual(len(s.package_reads), 1)
                self.assertIsNone(s.state()["pending"])

    def test_old_kit_available_only_while_the_committed_minimum_permits(self):
        s = self.scenario()
        s.now = self.offer["approved"]

        def interrupt(_boundary):
            raise RuntimeError("interrupted optional upgrade")

        with self.assertRaises(RuntimeError):
            s.upgrade(self.offer, checkpoint=interrupt)
        self.assertEqual(s.verify(self.offer, reader=s.restart()), self.first["releases"][0])
        s.now = self.mandatory["approved"]
        missing = s.source(self.mandatory, package=lambda url: enrollment.Download(url, 404))
        with self.assertRaisesRegex(ValueError, "package ID unavailable"):
            s.upgrade(self.mandatory, source=missing)
        with self.assertRaisesRegex(ValueError, "kit update required"):
            s.verify(self.mandatory, reader=s.restart())
        self.assertEqual(s.state()["policy"], self.mandatory)

    def test_interrupted_switch_reuses_exact_slot_under_current_renewal(self):
        for damaged in (False, True):
            with self.subTest(damaged=damaged):
                s = self.scenario(f"renewed-{damaged}")
                s.now = self.mandatory["approved"]

                def interrupt(boundary):
                    if boundary == "after_switch":
                        raise RuntimeError("lost durable selection")

                with self.assertRaisesRegex(RuntimeError, "lost durable selection"):
                    s.upgrade(self.mandatory, checkpoint=interrupt)
                candidate = s.state()["pending"]["candidate"]
                if damaged:
                    slot = s.reader._slot(s.profile, candidate)
                    (slot / "checker").unlink()
                s.now += 1
                renewed = self.authority.policy(s.now, self.mandatory, 3, 3)
                missing = s.source(renewed, package=lambda url: enrollment.Download(url, 404))
                if damaged:
                    with self.assertRaisesRegex(ValueError, "installed kit file set"):
                        s.upgrade(renewed, reader=s.restart(), source=missing)
                    with self.assertRaisesRegex(ValueError, "kit update required"):
                        s.verify(renewed, reader=s.restart(), source=missing)
                else:
                    self.assertEqual(s.upgrade(renewed, reader=s.restart(), source=missing), 3)
                    self.assertEqual(s.verify(renewed, reader=s.restart(), source=missing),
                                     self.first["releases"][0])
                    self.assertIsNone(s.state()["pending"])
                self.assertEqual(s.state()["policy"], renewed)
                self.assertEqual(len(s.package_reads), 1)

    def test_changed_grant_lower_minimum_and_unknown_state_are_rejected(self):
        for label in ("equal grant", "lower floor", "unknown kit state"):
            with self.subTest(label=label):
                s = self.scenario(label)
                s.now = self.mandatory["approved"]
                s.upgrade(self.mandatory)
                revision, minimum = {"equal grant": (3, 3), "lower floor": (4, 2),
                                     "unknown kit state": (4, 4)}[label]
                bad = self.authority.policy(now=s.now + 1, previous=self.mandatory, k=revision, minimum=minimum)
                if label != "lower floor":
                    body = bad["kit"]["body"]
                    if label == "unknown kit state":
                        body["state"] = 2
                    else:
                        body["assets"][0]["sha384"] = "a" * 96
                    bad["kit"] = c.decode(c.seal(body, self.authority.kits))
                s.now += 1
                with self.assertRaises(ValueError):
                    s.upgrade(bad)
                self.assertEqual(s.state()["policy"], self.mandatory)
        s = self.scenario("reader format")
        state = s.state()
        state["format"] = 2
        journal.save(s.reader.file, state)
        with self.assertRaisesRegex(ValueError, "state format"):
            s.verify(self.first)

    def test_package_and_installed_measurements_and_trust(self):
        s = self.scenario()
        host_component = self.home / "host-library"
        host_component.write_text("compatible patch")
        self.assertEqual(s.verify(self.first), self.first["releases"][0])
        s.now = self.offer["approved"]
        archive = self.authority.grant(2, 1)[1]
        for response in (lambda url: enrollment.Download(url, 200, archive, redirected=True),
                         lambda url: enrollment.Download(url + "-alternate", 200, archive),
                         lambda url: enrollment.Download(url, 200, archive, authenticated=False)):
            with self.assertRaisesRegex(ValueError, "package ID unavailable"):
                s.upgrade(self.offer, source=s.source(self.offer, package=response))
        altered = s.source(self.offer, package=lambda url: enrollment.Download(url, 200, archive[:-1] + b"X"))
        with self.assertRaisesRegex(ValueError, "package digest"):
            s.upgrade(self.offer, source=altered)
        installed = s.reader._slot(s.profile, s.state()["installed"])
        (installed / "checker").write_bytes(b"X" * (installed / "checker").stat().st_size)
        with self.assertRaisesRegex(ValueError, "file digest"):
            s.upgrade(self.offer)
        self.assertEqual(s.package_reads, [])

    def test_suspect_checker_blocks_ordinary_retry_and_still_reads_stop(self):
        s = self.scenario()
        s.now = self.offer["approved"]
        with self.assertRaisesRegex(ValueError, "independent recovery required"):
            s.upgrade(self.offer, trusted=False)
        s.now = self.mandatory["approved"]
        for operation in (s.verify, s.upgrade):
            with self.assertRaisesRegex(ValueError, "independent recovery required"):
                operation(self.mandatory, reader=s.restart())
        self.assertEqual(s.package_reads, [])
        self.assertEqual(s.state()["policy"], self.first)
        s.evidence = incidents.Evidence(notice=incidents.notice_reply(s.profile, self.authority.stop))
        with self.assertRaisesRegex(ValueError, "retired generation"):
            s.upgrade(self.mandatory, reader=s.restart())
        self.assertTrue(incidents.inspect(
            s.reader.folder, s.profile, incidents.normal(s.profile)).retired)

    def test_hold_arrives_during_staging_and_never_expires(self):
        s = self.scenario()
        s.now = self.mandatory["approved"]
        clean = s.evidence

        def during(boundary):
            if boundary == "after_staging":
                hold = incidents.dns_reply(s.profile, 1, r.H(self.authority.stop))
                s.evidence = replace(clean, dns=(clean.dns[0], hold))

        with self.assertRaisesRegex(ValueError, "pending incident hold"):
            s.upgrade(self.mandatory, checkpoint=during)
        s.evidence = clean
        s.now += 73 * 3600
        with self.assertRaisesRegex(ValueError, "pending incident hold"):
            s.verify(self.mandatory, reader=s.restart())
        self.assertEqual(s.state()["installed"]["grant"], self.first["kit"])
        report = incidents.inspect(s.reader.folder, s.profile, clean)
        self.assertTrue(report.pending)
        self.assertFalse(report.retired)

    def test_stop_arrives_when_package_fails_then_remains_after_concealment(self):
        s = self.scenario()
        s.now = self.mandatory["approved"]
        clean = s.evidence

        def unavailable(url):
            s.evidence = incidents.Evidence(notice=incidents.notice_reply(s.profile, self.authority.stop))
            return enrollment.Download(url, 404)

        with self.assertRaisesRegex(ValueError, "retired generation"):
            s.upgrade(self.mandatory, source=s.source(self.mandatory, package=unavailable))
        s.evidence = clean
        with self.assertRaisesRegex(ValueError, "retired generation"):
            s.verify(self.mandatory, reader=s.restart())

    def test_stop_arrives_when_ordinary_metadata_fails(self):
        s = self.scenario()

        def unavailable():
            s.evidence = incidents.Evidence(notice=incidents.notice_reply(s.profile, self.authority.stop))
            raise OSError("metadata unavailable")

        source = replace(s.source(self.first), objects=unavailable)
        with self.assertRaisesRegex(ValueError, "retired generation"):
            s.verify(self.first, source=source)
        s.evidence = incidents.normal(s.profile)
        with self.assertRaisesRegex(ValueError, "retired generation"):
            s.verify(self.first, reader=s.restart())

    def test_original_stop_and_denials_survive_kit_change_concealment_and_late_approval(self):
        releases = self.first["releases"] + [dict(self.first["releases"][0], version="v2.0.0")]
        offer = self.authority.policy(now=r.START + 100, previous=self.first, k=2, entries=releases,
                                      denied=["v2.0.0"])
        mandatory = self.authority.policy(now=r.START + 200, previous=offer, k=3, minimum=3)
        late = self.authority.policy(now=r.START + 201, previous=mandatory, k=3, minimum=3)
        s, unaware = self.scenario("informed"), self.scenario("unaware")
        s.now = mandatory["approved"]
        s.upgrade(mandatory)
        self.assertEqual(s.state()["policy"]["denied"], ["v2.0.0"])
        s.evidence = incidents.Evidence(dns=(None, incidents.dns_reply(s.profile, 1, "a" * 96)),
                                        notice=incidents.notice_reply(s.profile, self.authority.stop))
        with self.assertRaisesRegex(ValueError, "retired generation"):
            s.verify(late)
        s.evidence = incidents.normal(s.profile)
        s.now = unaware.now = late["approved"]
        with self.assertRaisesRegex(ValueError, "retired generation"):
            s.verify(late, reader=s.restart())
        self.assertEqual(unaware.verify(self.first), self.first["releases"][0])
        s.now = unaware.now = self.first["expires"]
        with self.assertRaisesRegex(ValueError, "retired generation"):
            s.verify(self.first, reader=s.restart())
        with self.assertRaisesRegex(ValueError, "approval window"):
            unaware.verify(self.first, reader=unaware.restart())

    @unittest.skipUnless(os.getenv("LAB_GIT_BOLT") and os.getenv("LAB_SSH_KEYGEN"),
                         "requires measured Bolt and disposable signing")
    def test_covered_comparison_interrupted_or_withdrawn_before_handoff(self):
        ssh, tool = Path(os.environ["LAB_SSH_KEYGEN"]), Path(os.environ["LAB_GIT_BOLT"])
        repo, entry = gitpath.make_fixture(self.home / "source", "quince", "v2.0.0", ssh)
        owner = r.Authority(signers=[entry["signer"]])
        first = owner.policy()
        coverage = (r.H(c.encode(first["releases"][0])),)
        active = dict(owner.policy(previous=first, k=2, minimum=2), kind="policy-v3", commitments=[])
        digest = bolt.expectation(repo, entry["commit"], tool)
        raw = bolt.sign(owner.profile, entry, digest, ssh, repo.parent / "disposable")
        policy = dict(owner.policy(previous=active, k=2, minimum=2, denied=["v1.0.0"],
                                   entries=first["releases"] + [entry]),
                      kind="policy-v3", commitments=[bolt.reference(raw)])
        run = subprocess.run
        for mode, reason in (("timeout", "trusted tool"), ("expired", "expired at handoff"),
                             ("hold", "pending incident hold"), ("stop", "retired generation")):
            with self.subTest(mode=mode):
                s = Scenario(self.home / mode, owner, active, coverage=coverage)
                source = replace(s.source(policy), companion=lambda name: raw)
                out = self.home / ("private-" + mode)

                def compare(args, **options):
                    if args[1:3] == ["verify", "checkout"]:
                        self.assertFalse(out.exists())
                        if mode == "timeout":
                            self.assertEqual(options["timeout"], 30)
                            raise subprocess.TimeoutExpired(args, options["timeout"])
                        if mode == "expired":
                            s.now = policy["expires"]
                        if mode == "hold":
                            hold = incidents.dns_reply(s.profile, 0, r.H(owner.stop))
                            s.evidence = replace(s.evidence, dns=(hold, s.evidence.dns[1]))
                        if mode == "stop":
                            notice = incidents.notice_reply(s.profile, owner.stop)
                            s.evidence = replace(s.evidence, notice=notice)
                    return run(args, **options)

                def verify():
                    s.restart().verify(s.profile, s.anchor, source, lambda: s.now, "v2.0.0",
                                       repo=repo, destination=out, ssh=ssh, bolt_tool=tool)

                with patch.object(subprocess, "run", side_effect=compare), self.assertRaisesRegex(
                        ValueError, reason):
                    verify()
                self.assertFalse(out.exists())
                self.assertEqual(s.restart().history()["policy"], policy)
                s.evidence = incidents.normal(s.profile)
                if mode in ("hold", "stop"):
                    with self.assertRaisesRegex(ValueError, reason):
                        verify()
                    self.assertFalse(out.exists())
                if mode == "timeout":
                    with self.assertRaisesRegex(ValueError, "withdrawn version"):
                        s.verify(policy, reader=s.restart(), source=source)
                    verify()
                    self.assertTrue((out / "README.md").is_file())

    def test_real_git_checkout_remains_private_through_final_expiry_or_hold(self):
        ssh = os.getenv("LAB_SSH_KEYGEN")
        if not ssh:
            self.skipTest("set LAB_SSH_KEYGEN to an authenticated hybrid-capable ssh-keygen")
        repo, release = gitpath.make_fixture(self.home / "source", "quince", "v1.0.0", Path(ssh))
        authority = r.Authority(signers=[release["signer"]])
        policy = authority.policy(entries=[release])
        marker = self.home / "hook-ran"
        hook = repo / ".git/hooks/post-checkout"
        hook.parent.mkdir(exist_ok=True)
        hook.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
        hook.chmod(0o700)
        for mode in ("allow", "expires", "hold", "failed Git", "hold at fence"):
            with self.subTest(mode=mode):
                s = Scenario(self.home / mode, authority, policy)
                destination = self.home / ("destination-" + mode)
                real_checkout = gitpath.checkout

                def stage(*args):
                    if mode == "failed Git":
                        notice = incidents.notice_reply(s.profile, authority.stop)
                        s.evidence = replace(s.evidence, notice=notice)
                        raise gitpath.GitRejected("invalid repository")
                    real_checkout(*args)
                    self.assertFalse(destination.exists())
                    if mode == "expires":
                        s.now = policy["expires"]
                    if mode == "hold":
                        hold = incidents.dns_reply(s.profile, 0, r.H(authority.stop))
                        s.evidence = replace(s.evidence, dns=(hold, s.evidence.dns[1]))

                authorize = incidents.authorized

                def fence(home, profile):
                    if mode == "hold at fence":
                        hold = incidents.dns_reply(profile, 0, r.H(authority.stop))
                        incidents.inspect(home, profile, replace(s.evidence, dns=(hold, s.evidence.dns[1])))
                    return authorize(home, profile)

                with (patch.object(gitpath, "checkout", side_effect=stage),
                      patch.object(incidents, "authorized", side_effect=fence)):
                    if mode == "allow":
                        s.verify(policy, repo=repo, destination=destination, ssh=Path(ssh))
                        self.assertEqual((destination / ".git/HEAD").read_text().strip(), release["commit"])
                    else:
                        with self.assertRaisesRegex(ValueError, "expired at handoff|pending incident hold|retired generation"):
                            s.verify(policy, repo=repo, destination=destination, ssh=Path(ssh))
                        self.assertFalse(destination.exists())
                self.assertFalse(marker.exists())
