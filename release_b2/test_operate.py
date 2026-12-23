"""Offline operator checks. Only the external services and human input are substituted."""

from contextlib import redirect_stdout
from dataclasses import replace
from hashlib import sha1
from io import StringIO
import json
import os
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from release_lab import channel, integrated, kits, local_peer, numbered, records as r
from release_lab import contract as c, publication as p
from . import operate, test_history, test_hosting


@unittest.skipUnless(os.getenv("LAB_KIT_INPUTS") and os.getenv("LAB_SSH_KEYGEN"),
                     "requires measured kit and disposable signing tool")
class OperatorFixture(test_hosting.GitHubFixture):
    generation = 1

    def setUp(self):
        super().setUp()
        self.root = self.home
        self.now = r.START
        origins = local_peer.origins

        def configure(owner):
            origins(owner)
            profile = owner.profile
            profile.update(git_origin="https://github.com/" + self.repo,
                           jobs=sorted(operate.hosting._JOBS))
            for key in ("dns", "metadata_origin", "kit_origin", "stop_origin"):
                profile[key] = profile[key].replace("store.invalid", "f001.backblazeb2.com").replace(".invalid", ".example.org")
            owner.stop = c.seal(dict(kind="stop-v1", **r.scope(profile)), owner.stops)

        def mock(obj, name, value):
            self.enterContext(patch.object(obj, name, value))

        mock(local_peer, "origins", configure)
        mock(local_peer, "transport", local_peer.Public)
        mock(local_peer, "RESOLVERS", ("https://a.example.org/dns-query", "https://b.example.org/dns-query"))
        plan = kits.read_plan(Path(os.environ["LAB_KIT_INPUTS"]))
        g = self.g = integrated.Generation(self.root, "quince", self.generation, plan, self.now)
        self.version = g.git.version
        self.raw = c.encode(g.profile)
        self.state_dir = self.folder = self.root / "operator"
        self.b2 = test_history.NativeHistory()
        self.addCleanup(self.b2.doCleanups)
        self.b2.fixture(r.scope(g.profile))
        self.site = operate.Site("quince", r.H(self.raw), self.repo, 7, "b" * 24,
                                 test_history.BUCKET, self.b2.initial.file_id,
                                 local_peer.RESOLVERS, self.root / "continuity")
        operate.history.HTTPSConnection.return_value.request.side_effect = self.storage

        def exchange(request, **limits):
            if request.url.startswith("https://checks.invalid/"):
                g.provider.now = self.now
                return g.provider(request, **limits)
            return g.store.read(request, **limits)

        mock(channel, "https", exchange)
        mock(channel, "_exchange", lambda argv, raw, timeout: g.oversight.observe(raw, self.now))
        mock(operate, "_now", lambda: self.now)
        self.set_ci(g.git.commit)
        signing = self.root / "bare"
        signing.mkdir(mode=0o700)
        test_hosting._git(self.home, "clone", "--bare", "--quiet", g.git.repo, signing)
        test_hosting._git(signing, "config", "user.name", "Fixture")
        test_hosting._git(signing, "config", "user.email", "fixture@example.invalid")
        test_hosting._git(self.home, "init", "--bare", "--quiet", self.remote)
        self.options = dict(title="TEST", notes="TEST", signing_repo=signing, ssh=g.git.ssh,
                            signing_key=g.git.repo.parent / "disposable", gh=Path("/synthetic/gh"))
        mock(operate.hosting, "_run", self._command)
        mock(operate.hosting.reader_cli, "_fetch", self._fetch)
        self.hosts = self.root / "hosts"
        self.hosts.write_bytes(b"test")
        self.keys = Mock(return_value={k: v for k, v in g.owner.keys.items() if k != "root"})
        self.url = "https://checks.invalid/pending"
        self.output = self.enterContext(redirect_stdout(StringIO()))
        self.prompt = self.enterContext(patch("builtins.input", side_effect=self.confirm))

    def private(self, role):
        root = f"quince/g{self.generation}/"
        return test_history.grant("reader", root), test_history.grant(role, root)

    def public(self, role):
        grant = test_history.grant(role)
        grant["authorizationToken"] = "public-" + role
        grant["apiInfo"]["storageApi"]["allowed"].update(
            buckets=[dict(id=self.site.public_bucket, name="lab-store")],
            namePrefix=f"quince/{role}/g{self.generation}/")
        return grant

    def storage(self, method, path, body, headers):
        token = headers["Authorization"]
        if not token.startswith("public-"):
            return self.b2.request(method, path, body, headers)
        if path.endswith("get_upload_url"):
            self.b2.reply = test_history.Reply(dict(bucketId=self.site.public_bucket,
                uploadUrl=test_history.URL, authorizationToken=token + "-ticket"))
            return
        full = headers["X-Bz-File-Name"]
        project, role, generation, name = full.split("/")
        self.assertEqual((project, generation, token), ("quince", f"g{self.generation}", f"public-{role}-ticket"))
        if name in self.g.store.delay:
            self.g.store.delay.remove(name)
            raise TimeoutError
        (self.g.public / name).write_bytes(body)
        self.b2.reply = test_history.Reply(dict(bucketId=self.site.public_bucket, fileName=full,
            contentLength=len(body), contentSha1=sha1(body).hexdigest(), fileId="upload", action="upload"))

    def confirm(self, prompt):
        self.now += 10
        return "APPROVE"

    def controller(self, initialize=False):
        return operate.Controller(self.site, self.raw, self.g.anchor, self.folder,
            peer="independent", host="observer.example.org", account="reader",
            identity=self.root / "key", known_hosts=self.hosts, host_pin=r.H(b"test"),
            writer=self.public("routine"), grants=lambda: self.private("history"),
            keys=self.keys, pending_url=self.url, installed_grant=r.H(c.encode(self.g.initial)),
            initialize=initialize)

    def check_push(self):
        saved = c.decode((self.root / "continuity.reservation-1.json").read_bytes(), limit=2**20)
        self.assertEqual(saved["release"]["intent"]["run_id"], 12)
        self.assertIn(b"BEGIN SSH SIGNATURE", bytes.fromhex(saved["release"]["tag"]))

    def initial_release(self):
        g = self.g
        return self.controller(True).release("v1.0.0", g.git.commit, g.git.signer, 12, 2,
            **self.options, kit=g.initial,
            locations=[dict(platform=g.platform, file_id=g.owner.kit_id(1))])

    def pending(self):
        return operate.pending(self.site, self.raw, self.g.anchor, self.folder, self.url)


class Operations(OperatorFixture):
    def activate_history(self):
        from release_lab import bolt_rehearsal

        first = self.initial_release()
        g = self.g
        self.now += 120
        g.initial, locations = bolt_rehearsal.stage_history(g, first, g.plan)
        self.site = replace(self.site, coverage=g.coverage, bolt_sha384=os.environ["LAB_BOLT_SHA384"])
        activated = self.controller().change(activate=True, kit=g.initial, locations=locations)
        self.assertEqual(activated["commitments"], [])
        self.version, self.release = "v2.0.0", None
        self.now += 120
        return dict(self.options, bolt_tool=Path(os.environ["LAB_GIT_BOLT"]))

    @unittest.skipUnless(os.getenv("LAB_GIT_BOLT") and os.getenv("LAB_BOLT_SHA384"),
                         "requires LAB_GIT_BOLT and LAB_BOLT_SHA384")
    def test_resume_covered_draft_without_review_tree(self):
        from release_lab import bolt

        args = self.activate_history()
        git = self.g.git
        with patch.object(operate, "_confirm", wraps=operate._confirm) as confirm, \
                patch.object(channel, "_exchange", return_value=b"{}"), \
                self.assertRaisesRegex(p.Indeterminate, "observation"):
            self.controller().release(self.version, git.commit, git.signer, 12, 2, **args)
        self.assertFalse(Path(confirm.call_args.kwargs["review_tree"]).exists())
        self.assertTrue(self.pending())
        ctl = self.controller()
        saved = ctl.pub.reservation()
        before = ctl.pub.archived_batch(3)
        selected = (3, saved["policy_digest"], self.version, git.commit, git.signer)
        del args["signing_key"]
        args.update(run_id=12, attempt=2)
        counts = self.keys.call_count, self.prompt.call_count
        with self.assertRaisesRegex(p.PublicationError, "intent"):
            ctl.resume_release(*selected, **dict(args, notes="changed"))
        self.assertTrue(self.release["draft"])
        self.now += 240
        with patch.object(bolt, "sign", side_effect=AssertionError("signed again")):
            result = self.controller().resume_release(*selected, **args)
        self.assertFalse(self.release["draft"])
        self.assertFalse(self.pending())
        self.assertEqual(before, self.controller().pub.archived_batch(3))
        self.assertEqual(counts, (self.keys.call_count, self.prompt.call_count))
        self.assertEqual(len(result["commitments"]), 1)

    @unittest.skipUnless(os.getenv("LAB_GIT_BOLT") and os.getenv("LAB_BOLT_SHA384"),
                         "requires LAB_GIT_BOLT and LAB_BOLT_SHA384")
    def test_attended_activation_and_history_release(self):
        g = self.g
        args = self.activate_history()
        # Inspect the very checkout shown during approval. A change while
        # the prompt is open must stop the release before a tag is created.
        trees = []

        def inspect(prompt):
            context = json.loads(self.output.getvalue())["context"]
            tree = Path(context["review_tree"])
            trees.append(tree)
            readme = tree / "README.md"
            self.assertEqual(readme.read_bytes(), (g.git.repo / "README.md").read_bytes())
            if len(trees) == 1:
                readme.write_bytes(b"changed during review")
            return self.confirm(prompt)

        self.prompt.side_effect = inspect
        self.output.truncate(0)
        self.output.seek(0)
        with self.assertRaisesRegex(ValueError, "checkout is dirty"):
            self.controller().release(self.version, g.git.commit, g.git.signer, 12, 2, **args)
        self.assertFalse(trees[0].exists())
        self.assertFalse(test_hosting._git(args["signing_repo"], "tag", "--list", self.version))
        self.output.truncate(0)
        self.output.seek(0)
        policy = self.controller().release(self.version, g.git.commit, g.git.signer, 12, 2, **args)
        self.assertFalse(trees[1].exists())
        self.assertNotEqual(*trees)
        self.prompt.side_effect = self.confirm
        name = r.companion_name(policy["commitments"][0])
        saved = c.decode((self.root / "continuity.reservation-3.json").read_bytes())
        self.assertEqual(bytes.fromhex(saved["objects"][name]), (g.public / name).read_bytes())
        self.assertIn("bolt_digest", self.output.getvalue())
        self.assertFalse(self.release["draft"])
        self.now += 7 * 86400
        self.assertEqual(self.controller().renew()["commitments"], policy["commitments"])
        self.assertEqual(self.prompt.call_count, 5)

    def test_attended(self):
        g = self.g
        self.loss = "create"
        first = self.initial_release()
        self.assertFalse(self.release["draft"])
        self.assertEqual(self.fetches, 2)
        self.assertEqual(first["revision"], 1)
        summary = self.controller().pub.summary()
        self.assertEqual(summary["confirmed_at"], r.START + 10)
        self.assertTrue(summary["release_review"]["ci_displayed"])
        self.assertIn(g.git.commit, self.output.getvalue())
        self.assertFalse(self.pending())
        self.now += 7 * 86400
        g.store.delay.add(numbered.slot(2))
        with patch.object(operate.renewal, "_BACKOFF", (0, 0)):
            second = self.controller().renew()
        self.assertEqual(second["revision"], 2)
        self.assertEqual(self.keys.call_count, 2)
        self.assertEqual(self.prompt.call_count, 2)
        self.assertFalse(self.pending())

    def interrupt_before_archive(self, owner, method):
        # Both cuts leave signed bytes locally. Only the later cut has
        # independent evidence for the exact batch.
        with patch.object(owner, method, side_effect=InterruptedError):
            with self.assertRaises(InterruptedError):
                self.initial_release()
        self.assertTrue(self.pending())
        self.assertIsNone(self.release)
        self.assertFalse((self.root / "continuity.reservation-1.json").exists())
        ctl = self.controller()
        saved = ctl.pub.reservation()
        raw, batch = ctl.pub.archived_batch(1)
        self.assertEqual((saved["revision"], saved["policy_digest"]), (1, c.digest(raw)))
        self.assertIn(numbered.slot(1), batch)
        return ctl, saved

    def resume_initial(self, ctl, saved):
        # The original tag must suffice without access to its signing key.
        return ctl.resume_release(saved["revision"], saved["policy_digest"], self.version,
                                  self.commit, self.g.git.signer, run_id=12, attempt=2,
                                  **{k: v for k, v in self.options.items() if k != "signing_key"})

    def test_local_batch_without_private_manifest_requires_supervision(self):
        ctl, saved = self.interrupt_before_archive(p.Publisher, "_record_batch")
        with self.assertRaisesRegex(p.Indeterminate, "private history requires supervised recovery"):
            self.resume_initial(ctl, saved)
        with self.assertRaisesRegex(p.Indeterminate, "supervised recovery"):
            self.controller()
        self.assertIsNone(self.release)
        self.assertFalse((self.g.public / numbered.slot(1)).exists())
        self.assertEqual((self.keys.call_count, self.prompt.call_count), (1, 1))

    def test_exact_resume_before_first_archive_write(self):
        ctl, saved = self.interrupt_before_archive(operate, "_preserve")
        raw, batch = ctl.pub.archived_batch(1)
        with patch.object(ctl.pub.history, "check", side_effect=p.Unavailable):
            with self.assertRaisesRegex(p.Indeterminate, "private history unavailable"):
                self.resume_initial(ctl, saved)
        self.assertIsNone(self.release)
        archive = self.root / "continuity.reservation-1.json"
        self.assertFalse(archive.exists())
        self.resume_initial(self.controller(), saved)
        retained = c.decode(archive.read_bytes())
        self.assertEqual(retained["policy"], raw.hex())
        self.assertEqual(retained["objects"], {name: body.hex() for name, body in batch.items()})
        self.assertFalse(self.release["draft"])
        self.assertFalse(self.pending())
        self.assertEqual((self.keys.call_count, self.prompt.call_count), (1, 1))

    def test_missing_archive_after_visibility_needs_supervision(self):
        with patch.object(channel, "_exchange", return_value=b"{}"):
            with self.assertRaisesRegex(p.Indeterminate, "observation"):
                self.initial_release()
        self.assertTrue((self.g.public / numbered.slot(1)).exists())
        archive = self.root / "continuity.reservation-1.json"
        archive.unlink()
        ctl = self.controller()
        with self.assertRaisesRegex(p.Indeterminate, "missing independent archive"):
            self.resume_initial(ctl, ctl.pub.reservation())
        self.assertFalse(archive.exists())
        self.assertTrue(self.release["draft"])

    def test_interrupted_release_and_independent_timer(self):
        g = self.g
        with patch.object(channel, "_exchange", return_value=b"{}"):
            with self.assertRaisesRegex(p.Indeterminate, "observation"):
                self.initial_release()
        self.assertTrue(self.release["draft"])
        self.assertTrue(self.pending())
        self.assertEqual(g.provider.accepted, [("pending", True)])
        ctl = self.controller()
        saved = ctl.pub.reservation()
        before = ctl.pub.archived_batch(1)
        self.options.update(run_id=12, attempt=2)
        args = (1, saved["policy_digest"], self.version, self.commit, g.git.signer)
        with self.assertRaisesRegex(p.PublicationError, "intent"):
            ctl.resume_release(*args, **{**self.options, "notes": "wrong"})
        self.assertTrue(self.release["draft"])
        self.now += 240
        exchange = channel._exchange

        def sample(argv, raw, timeout):
            self.assertTrue(self.pending())
            return exchange(argv, raw, timeout)

        with patch.object(channel, "_exchange", sample):
            self.controller().resume_release(*args, **self.options)
        self.assertFalse(self.release["draft"])
        self.assertFalse(self.pending())
        self.assertEqual(before, self.controller().pub.archived_batch(1))
        self.assertEqual((self.keys.call_count, self.prompt.call_count), (1, 1))

    def test_stop_without_publisher_and_restore(self):
        self.initial_release()
        g = self.g
        stopped = r.H(g.owner.stop)
        off = self.root / "unavailable"
        self.folder.rename(off)
        self.assertTrue(self.pending())
        for i in (0, 1):
            (g.public / f"dns-{i}").write_text(stopped)
        emergency_site = replace(self.site, witness=self.root / "offline")
        with self.assertRaisesRegex(p.Indeterminate, "public stop confirmed"):
            operate.withdraw(emergency_site, self.raw, g.anchor, self.root / "emergency.db",
                             g.owner.stop, stopped, self.public("emergency"),
                             lambda: self.private("emergency"))
        self.assertEqual((g.public / "stop.json").read_bytes(), g.owner.stop)
        off.rename(self.folder)
        with self.assertRaisesRegex(p.PublicationError, "stopped"):
            self.controller().renew()
        (g.public / "stop.json").unlink()
        for i in (0, 1):
            (g.public / f"dns-{i}").unlink()
        with self.assertRaises(p.PublicationError):
            self.controller().renew()
        self.assertEqual(self.prompt.call_count, 1)

    def test_missed_window_and_expired_retry(self):
        self.initial_release()
        self.now += 10 * 86400
        ctl = self.controller()
        self.assertIsNone(ctl.pub.active(self.now))
        self.assertFalse(self.pending())
        self.g.store.delay.add(numbered.slot(2))
        run = operate.renewal.run
        with patch.object(operate.renewal, "run", lambda *a: run(*a, attempts=1)):
            with self.assertRaises(p.RetryablePublication):
                ctl.renew()
        self.assertTrue(self.pending())
        self.now += r.LIFETIME
        with self.assertRaises(p.StalledReservation):
            self.controller().renew()
        self.assertTrue(self.pending())
        self.assertEqual(self.keys.call_count, 2)

    def test_pins_and_missing_state(self):
        g = self.g
        with self.assertRaisesRegex(ValueError, "profile mismatch"):
            self.site.load(self.raw + b" ", g.anchor)
        with self.assertRaisesRegex(ValueError, "recovery"):
            self.controller()
        self.controller(True)
        self.hosts.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "host pin"):
            self.controller()
        (self.folder / "publication.db").write_bytes(b"not a database")
        self.assertTrue(self.pending())
        self.keys.assert_not_called()

    def test_slow_unlock_leaves_an_unresolved_claim(self):
        def late():
            self.now += r.LIFETIME
            return self.keys.return_value

        self.keys.side_effect = late
        with patch.object(operate.tufpath, "publish", side_effect=AssertionError):
            with self.assertRaisesRegex(ValueError, "expired"):
                self.initial_release()
        self.assertIsNone(self.release)
        self.assertTrue(self.pending())
        with self.assertRaisesRegex(p.Indeterminate, "private history"):
            self.controller().renew()
        self.assertEqual(self.prompt.call_count, 1)

    def test_expiry_during_ticket_acquisition(self):
        original = self.storage
        def slow(method, path, body, headers):
            original(method, path, body, headers)
            if headers["Authorization"] == "public-routine":
                self.now += r.LIFETIME
        operate.history.HTTPSConnection.return_value.request.side_effect = slow
        with self.assertRaises(p.PublicationError):
            self.initial_release()
        self.assertTrue(self.pending())
        self.assertTrue(self.release["draft"])
        self.assertFalse((self.g.public / numbered.slot(1)).exists())
        with self.assertRaisesRegex(p.PublicationError, "own reconciliation"):
            self.controller().renew()
        ctl = self.controller()
        saved = ctl.pub.reservation()
        with self.assertRaises(p.StalledReservation):
            ctl.resume_release(1, saved["policy_digest"], self.version, self.commit,
                               self.g.git.signer, run_id=12, attempt=2, **self.options)

    def test_fixture_profile_and_wrong_bucket(self):
        test = r.Authority()
        profile = c.encode(test.profile)
        with self.assertRaisesRegex(ValueError, "wrong deployment"):
            replace(self.site, profile_sha384=r.H(profile)).load(profile, test.anchor)
        with self.assertRaises(ValueError):
            operate._PublicWriter(self.g.profile, self.site.public_bucket, "routine",
                                  self.public("emergency"), lambda: None)
        self.keys.assert_not_called()

    def test_material_review_and_exact_retry(self):
        self.initial_release()
        self.now += 600
        self.g.store.delay.add(numbered.slot(2))
        with self.assertRaises(p.RetryablePublication):
            self.controller().change(denied=[self.version])
        ctl = self.controller()
        saved = ctl.pub.reservation()
        self.assertEqual(saved["confirmed_at"], self.now)
        self.assertEqual(saved["changes"]["denied"]["next"], [self.version])
        result = ctl.resume_change(2, saved["policy_digest"])
        self.assertEqual(result["denied"], [self.version])
        self.assertFalse(self.pending())
        self.assertEqual((self.keys.call_count, self.prompt.call_count), (2, 2))

    def test_ci_change_after_confirmation(self):
        def confirm(prompt):
            self.run_info["head_sha"] = "d" * 40
            return "APPROVE"
        self.prompt.side_effect = confirm
        with self.assertRaisesRegex(p.PublicationError, "CI attempt"):
            self.initial_release()
        self.assertFalse(self.pending())
        self.keys.assert_not_called()
        self.assertIsNone(self.release)


class Replacement(OperatorFixture):
    generation = 2

    @unittest.skipUnless(os.getenv("LAB_GIT_BOLT") and os.getenv("LAB_BOLT_SHA384"),
                         "requires LAB_GIT_BOLT and LAB_BOLT_SHA384")
    def test_check_covered_replacement_before_reservation(self):
        from release_lab import bolt, recovery

        g = self.g
        prior = r.Authority("quince", 1, [g.git.signer])
        reference = integrated.identity(prior.profile, prior.anchor)
        previous = prior.policy(denied=["v1.0.0"])
        coverage = (r.H(c.encode(previous["releases"][0])),)
        self.site = replace(self.site, predecessor_sha384=r.H(reference.profile),
                            coverage=coverage, bolt_sha384=os.environ["LAB_BOLT_SHA384"])
        tool = Path(os.environ["LAB_GIT_BOLT"])
        digest = bolt.expectation(g.git.repo, g.git.commit, tool)
        entry = g.git.sign(g.git.commit)
        test_hosting._git(self.options["signing_repo"], "fetch", g.git.repo,
                          "refs/tags/v2.0.0:refs/tags/v2.0.0")
        ctl = self.controller(True)

        def attempt(expected):
            raw = g.git.sign_companion(g.profile, entry, expected)
            ref = bolt.reference(raw)
            policy = g.owner.policy(entries=previous["releases"] + [entry], denied=previous["denied"])
            policy.update(kind="policy-v3", commitments=[ref], kit=g.initial,
                          locations=[dict(platform=g.platform, file_id=g.owner.kit_id(1))])
            step = recovery.Transition(prior.stop, c.encode(previous),
                                       prior.transition(previous, g.owner, policy),
                                       g.reference, c.encode(policy))
            batch = g.owner.publish(policy)
            batch[r.companion_name(ref)] = raw
            ctl.replacement(reference, step, batch, 12, 2, bolt_tool=tool, **self.options)

        with self.assertRaisesRegex(p.PublicationError, "history verification"):
            attempt("0" * 51 + "1")
        self.prompt.assert_not_called()
        self.assertIsNone(ctl.pub.reservation())

        def change(prompt):
            context = json.loads(self.output.getvalue())["context"]
            self.assertEqual(context["bolt_digest"], digest)
            (Path(context["review_tree"]) / "README.md").write_text("changed")
            return self.confirm(prompt)

        self.prompt.side_effect = change
        with self.assertRaisesRegex(ValueError, "checkout is dirty"):
            attempt(digest)
        self.assertIsNone(ctl.pub.reservation())
        self.assertIsNone(self.release)
        self.keys.assert_not_called()

    def test_import_authenticated_archive(self):
        from release_lab import recovery

        g = self.g
        prior = r.Authority("quince", 1, [g.git.signer])
        reference = integrated.identity(prior.profile, prior.anchor)
        previous = prior.policy(denied=["v1.0.0"])
        entry = g.git.sign(g.git.commit)
        test_hosting._git(self.options["signing_repo"], "fetch", g.git.repo, "refs/tags/v2.0.0:refs/tags/v2.0.0")
        policy = g.owner.policy(entries=previous["releases"] + [entry], denied=previous["denied"])
        policy.update(kit=g.initial, locations=[dict(platform=g.platform, file_id=g.owner.kit_id(1))])
        step = recovery.Transition(prior.stop, c.encode(previous), prior.transition(previous, g.owner, policy),
                                   g.reference, c.encode(policy))
        from release_lab.test_publication import timestamp_expiry
        deadline = self.now + 900
        batch = timestamp_expiry(g.owner, g.owner.publish(policy), deadline)
        self.site = replace(self.site, predecessor_sha384=r.H(reference.profile))
        ctl = self.controller(True)
        with self.assertRaisesRegex(ValueError, "prior authority"):
            ctl.replacement(g.reference, step, batch, 12, 2, **self.options)
        result = ctl.replacement(reference, step, batch, 12, 2, **self.options)
        self.assertIn(f'"deadline": {deadline}', self.output.getvalue())
        self.assertIn("Reference lab", self.output.getvalue())
        self.assertIn(r.H(batch[p.TIMESTAMP]), self.output.getvalue())
        self.assertEqual(ctl.pub.summary()["deadline"], deadline)
        self.assertEqual(ctl.pub.summary()["imported_at"], self.now)
        self.assertEqual(result, policy)
        self.keys.assert_not_called()
        self.assertFalse(self.release["draft"])
