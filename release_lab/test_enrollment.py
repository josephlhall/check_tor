"""Deterministic enrollment and exact-ID acquisition exercises."""

from copy import deepcopy
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from . import contract as c
from . import enrollment as e
from . import incidents, records as r
from .upgrades import Reader, Source


def offer(exchange, peer_cache, authority, policy, now, *, mode="enroll", prior=None,
          transitions=(), platform=r.PLATFORM):
    request = exchange.request(mode, platform, now, prior)
    current = e.decision(authority.profile, authority.anchor, authority.publish(policy), now,
                         peer_cache, transitions=transitions)
    reply = e.handoff(request, current, now, archive_checked=True, confirmed=True, allowed=True)
    body = r.decode(reply, 8192)
    introduction = e.Introduction(body["url"], body["authority"], body["package"])
    return current, reply, introduction


def direct(introduction, package):
    return lambda url: e.Download(url, 200, package) if url == introduction.url else None


class EnrollmentTests(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.reader = Reader(self.home / "reader", "quince")
        self.peer = object()
        self.exchange = e.Exchange(self.reader, self.peer)
        self.authority = r.Authority()
        self.policy = self.authority.policy()
        self.grant, self.package = self.authority.grant()
        self.now = r.START + 65

    def offer(self, policy=None, now=None):
        return offer(self.exchange, self.home / "peer", self.authority, policy or self.policy,
                     now or self.now)

    def stage(self, current, reply, introduction, transport=None, now=None):
        return self.exchange.stage(reply, introduction, self.peer, current,
                                   transport or direct(introduction, self.package), now or self.now)

    def commit(self, staged, policy=None, now=None, evidence=None):
        profile = self.authority.profile
        return e.commit(self.exchange, staged, profile, self.authority.anchor,
                        lambda: self.authority.publish(policy or self.policy),
                        evidence or (lambda: incidents.normal(profile)),
                        lambda: now or self.now)

    def test_c01_recognized_peer_and_exact_inert_package(self):
        stranger = e.Exchange(self.reader, None)
        with self.assertRaisesRegex(ValueError, "recognized independent peer"):
            stranger.request("enroll", r.PLATFORM, self.now)
        current, reply, introduction = self.offer()
        bogus = b"kit linked by misleading README"
        poisoned = e.Introduction(introduction.url, introduction.authority, r.H(bogus))
        with self.assertRaisesRegex(ValueError, "introduction mismatch"):
            self.stage(current, reply, poisoned, direct(poisoned, bogus))
        self.assertFalse(self.reader.file.exists())
        with self.assertRaisesRegex(ValueError, "no outstanding exchange"):
            self.stage(current, reply, introduction)
        staged = self.stage(*self.offer())
        self.assertIn(b"inert", staged.files["checker"])
        self.assertFalse(self.reader.file.exists())
        state = self.commit(staged)
        self.assertEqual(state["policy"], self.policy)
        with self.assertRaises(ValueError):
            self.exchange.request("enroll", r.PLATFORM, self.now)

    def test_prior_incident_takes_precedence_over_foreign_metadata(self):
        current = r.scope(self.authority.profile)["profile"]
        previous = "a" * 64
        cache = self.reader.folder / f"tuf-v2-{previous}"
        stop = self.reader.folder / f"stop-v2-{previous}"
        for markers in ((cache, stop), (stop, cache)):
            with self.subTest(first=markers[0].name):
                with patch.object(Path, "iterdir", return_value=iter(markers)):
                    with self.assertRaisesRegex(ValueError, "prior incident requires independent recovery"):
                        self.reader._require_first_use(current, public=True)

    def test_commit_requires_resolution_of_prior_incident(self):
        staged = self.stage(*self.offer())
        prior = r.Authority()
        pin = r.scope(prior.profile)["profile"]
        (self.reader.folder / f"stop-candidate-{pin}").write_bytes(c.encode({"notice": prior.stop.hex()}))
        with self.assertRaisesRegex(ValueError, "prior incident requires independent recovery"):
            self.commit(staged)
        self.assertFalse(self.reader.file.exists())

    def test_scope_request_window_restart_and_commit_checks(self):
        current, reply, introduction = self.offer()
        with self.assertRaisesRegex(ValueError, "unrecognized peer"):
            self.exchange.stage(reply, introduction, object(), current, lambda url: None, self.now)
        other_session = e.Exchange(self.reader, self.peer)
        with self.assertRaisesRegex(ValueError, "no outstanding exchange"):
            other_session.stage(reply, introduction, self.peer, current, lambda url: None, self.now)

        body = r.decode(reply)
        mutations = (("project", "other"), ("platform", "darwin-arm64"),
                     ("request", "0" * 96), ("observed", self.now + 1))
        for key, value in mutations:
            with self.subTest(field=key):
                current, reply, introduction = self.offer()
                invalid = r.decode(reply)
                invalid[key] = value
                with self.assertRaises(ValueError):
                    self.stage(current, c.encode(invalid), introduction)
        request = self.exchange.request("enroll", r.PLATFORM, self.now, challenge="a" * 64)
        self.assertEqual(r.decode(request)["until"], self.now + 600)
        with self.assertRaisesRegex(ValueError, "reused challenge"):
            self.exchange.request("enroll", r.PLATFORM, self.now, challenge="a" * 64)
        self.assertIsNone(e.handoff(request, current, body["observed"], archive_checked=True,
                                    confirmed=False, allowed=True))
        current, reply, introduction = self.offer()
        with self.assertRaisesRegex(ValueError, "handoff time"):
            self.stage(current, reply, introduction, now=self.now + 600)
        staged = self.stage(*self.offer(now=self.now + 601), now=self.now + 601)
        with self.assertRaisesRegex(ValueError, "staged handoff expired"):
            self.commit(staged, now=self.now + 1201)

    def test_changed_live_decision_and_incident_block_activation(self):
        staged = self.stage(*self.offer())
        next_policy = self.authority.policy(now=self.now + 1, previous=self.policy)
        with self.assertRaisesRegex(ValueError, "staged decision changed"):
            self.commit(staged, policy=next_policy, now=self.now + 1)
        staged = self.stage(*self.offer(policy=next_policy, now=self.now + 2), now=self.now + 2)
        profile = self.authority.profile
        normal = incidents.normal(profile)
        stop = incidents.Evidence(normal.dns, incidents.notice_reply(profile, self.authority.stop))
        readings = iter((normal, stop))
        with self.assertRaisesRegex(ValueError, "enrollment incident refusal"):
            self.commit(staged, policy=next_policy, now=self.now + 2, evidence=lambda: next(readings))
        self.assertFalse(self.reader.file.exists())
        self.assertTrue(incidents.inspect(self.reader.folder, profile, normal).retired)

    def test_changed_decision_before_first_activation(self):
        staged = self.stage(*self.offer())
        later = self.authority.policy(self.now, self.policy)
        replies = iter([self.policy, later])
        with self.assertRaisesRegex(ValueError, "activation decision changed"):
            e.commit(self.exchange, staged, self.authority.profile, self.authority.anchor,
                     lambda: self.authority.publish(next(replies)),
                     lambda: incidents.normal(self.authority.profile), lambda: self.now)
        self.assertFalse(self.reader.file.exists())
        self.commit(self.stage(*self.offer(later)), policy=later)

    def test_interrupted_final_check_preserves_evidence_of_installation(self):
        staged = self.stage(*self.offer())
        objects = iter((self.authority.publish(self.policy),))

        def read():
            try:
                return next(objects)
            except StopIteration:
                raise KeyboardInterrupt from None

        with self.assertRaises(KeyboardInterrupt):
            e.commit(self.exchange, staged, self.authority.profile, self.authority.anchor,
                     read, lambda: incidents.normal(self.authority.profile), lambda: self.now)
        self.assertFalse(self.reader.file.exists())
        self.assertTrue(list(self.reader.folder.glob("kits-v2-*/kit-*")))
        with self.assertRaisesRegex(ValueError, "installed kit requires independent recovery"):
            self.offer()

    def test_withdrawal_during_failed_metadata_is_retained(self):
        staged = self.stage(*self.offer())
        profile = self.authority.profile
        normal = incidents.normal(profile)
        stop = incidents.Evidence(normal.dns, incidents.notice_reply(profile, self.authority.stop))
        replies = iter((normal, stop))

        def unavailable():
            raise OSError("no metadata")

        with self.assertRaisesRegex(OSError, "no metadata"):
            e.commit(self.exchange, staged, profile, self.authority.anchor,
                     unavailable, lambda: next(replies), lambda: self.now)
        self.assertTrue(incidents.inspect(self.reader.folder, profile, normal).retired)
        self.assertFalse(self.reader.file.exists())

    def test_elapsed_first_use_does_not_activate_or_prevent_fresh_handoff(self):
        staged = self.stage(*self.offer())
        times = iter((self.now, self.now, self.now+600))
        with self.assertRaisesRegex(ValueError, "activation time"):
            e.commit(self.exchange, staged, self.authority.profile, self.authority.anchor,
                     lambda: self.authority.publish(self.policy),
                     lambda: incidents.normal(self.authority.profile), lambda: next(times))
        self.assertFalse(self.reader.file.exists())
        restarted = e.Exchange(Reader(self.reader.home, self.reader.project), self.peer)
        with self.assertRaisesRegex(ValueError, "clock regression"):
            restarted.request("enroll", r.PLATFORM, self.now + 599)
        retry = self.now + 601
        self.commit(self.stage(*self.offer(now=retry), now=retry), now=retry)
        self.assertTrue(self.reader.file.is_file())

    def test_c10_missing_exact_id_redirect_and_authenticated_repair(self):
        attempted = []
        named = self.authority.profile["kit_origin"] + "/checker.tar"

        def missing(url):
            attempted.append(url)
            return e.Download(named, 200, self.package) if url == named else e.Download(url, 404)

        current, reply, introduction = self.offer()
        with self.assertRaisesRegex(ValueError, "exact package ID"):
            self.stage(current, reply, introduction, missing)
        self.assertEqual(attempted, [introduction.url])
        current, reply, introduction = self.offer()
        with self.assertRaisesRegex(ValueError, "exact package ID"):
            self.stage(current, reply, introduction, lambda _: e.Download(named, 200, self.package))
        current, reply, introduction = self.offer()
        with self.assertRaisesRegex(ValueError, "exact package ID"):
            self.stage(current, reply, introduction,
                       lambda url: e.Download(url, 200, self.package, redirected=True))
        staged = self.stage(*self.offer())
        initial = self.commit(staged)
        repaired = self.authority.policy(now=self.now + 1, previous=self.policy)
        repaired["locations"][0]["file_id"] = "new-exact-id"
        profile = self.authority.profile
        source = Source(profile["metadata_origin"], self.authority.publish(self.policy),
                        incidents.normal(profile), missing)
        self.assertEqual(self.reader.verify(profile, self.authority.anchor, source,
                                            lambda: self.now, "v1.0.0"),
                         self.policy["releases"][0])
        self.assertEqual(attempted, [introduction.url])
        another = Reader(self.home / "second-reader", "quince")
        exchange = e.Exchange(another, self.peer)
        newer, reply, repaired_intro = offer(exchange, self.home / "peer", self.authority,
                                             repaired, self.now + 1)
        self.assertNotEqual(introduction.url, repaired_intro.url)
        self.assertEqual(introduction.package, repaired_intro.package)
        staged = exchange.stage(reply, repaired_intro, self.peer, newer,
                                direct(repaired_intro, self.package), self.now + 1)
        self.assertEqual(staged.files[e.MANIFEST], e.validate_package(
            self.authority.profile, self.authority.anchor, initial["policy"]["kit"],
            r.PLATFORM, self.package)[e.MANIFEST])
        activated = e.commit(exchange, staged, profile, self.authority.anchor,
                             lambda: self.authority.publish(repaired),
                             lambda: incidents.normal(profile), lambda: self.now + 1)
        self.assertEqual(activated["policy"], repaired)

    def test_package_validates_container_and_all_measured_contents(self):
        authority = self.authority
        checked = e.validate_package(authority.profile, authority.anchor, self.grant,
                                     r.PLATFORM, self.package)
        manifest = checked[e.MANIFEST]
        with self.assertRaisesRegex(ValueError, "missing package for platform"):
            e.validate_package(authority.profile, authority.anchor, self.grant,
                               "darwin-arm64", self.package)

        def verify_changed(raw, manifest_raw=manifest, state=1):
            body = deepcopy(self.grant["body"])
            body["assets"][0].update(manifest=r.H(manifest_raw), sha384=r.H(raw), size=len(raw))
            body["state"] = state
            valid_signature = c.decode(c.seal(body, authority.kits))
            return e.validate_package(authority.profile, authority.anchor, valid_signature,
                                      r.PLATFORM, raw)

        changed = self.package.replace(b"inert synthetic checker", b"other synthetic checker", 1)
        wrong_mode = tarfile.TarInfo("checker")
        wrong_mode.mode = 0o755
        wrong_mode.size = len(checked["checker"])
        wrong_path = tarfile.TarInfo("../escape")
        wrong_path.size = len(checked["checker"])
        symlink = tarfile.TarInfo("checker")
        symlink.type = tarfile.SYMTYPE
        symlink.linkname = "ssh"
        no_sha = b"0" * len(manifest)
        for bad in (changed, self.package + bytes(512),
                    wrong_mode.tobuf() + self.package[512:],
                    wrong_path.tobuf() + self.package[512:],
                    symlink.tobuf() + self.package[512:]):
            with self.subTest(raw=r.H(bad)[:8]), self.assertRaises(ValueError):
                verify_changed(bad)
        with self.assertRaisesRegex(ValueError, "manifest digest"):
            verify_changed(self.package, no_sha)
        with self.assertRaisesRegex(ValueError, "kit minimum/state"):
            verify_changed(self.package, state=2)
        with self.assertRaisesRegex(ValueError, "package digest"):
            e.validate_package(authority.profile, authority.anchor, self.grant, r.PLATFORM, changed)
