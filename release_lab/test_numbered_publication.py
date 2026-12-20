"""Numbered publication with disposable Git and offline provider failures."""

import os
import shutil
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from . import contract as c
from . import incidents, journal, numbered, observer, private_history, records
from . import publication as p
from .git_fixture import LocalGitRelease
from .test_publication import timestamp_expiry
from .publisher import EmergencyStop, NumberedStop
from .test_publisher import FixtureGit, ObservedStore

START = records.START
R2 = START + 7 * 86400 - 3600


class Interrupted(Exception):
    """The fixture process was terminated between durable operations."""


class Store(ObservedStore):
    def __init__(self):
        super().__init__()
        self.sends, self.delayed, self.fault = [], {}, None
        self.cut = None
        self.hide = set()

    def _cut(self, name, where):
        if self.cut == (name, where):
            self.cut = None
            raise Interrupted

    def get(self, name):
        if not self.online:
            raise OSError("storage unavailable")
        self._cut(name, "readback" if name in self._objects else "lookup")
        return None if name in self.hide else self._objects.get(name)

    def put(self, name, body):
        self._cut(name, "before")
        self.sends.append((name, body))
        if name == self.fault:
            self.fault = None
            self.delayed[name] = body
            raise OSError("response lost before commit")
        self._objects[name] = body
        self._cut(name, "after")

    def finish(self, name):
        self._objects[name] = self.delayed.pop(name)

    def in_flight(self, name):
        raise AssertionError("numbered adapter cannot establish provider settlement")


class Git(FixtureGit):
    def inspect(self, entry):
        for state, found in (("published", self.public_entry), ("draft", self.draft_entry)):
            if found is not None:
                if found != entry:
                    raise p.PublicationError("conflicting hosting object")
                return state
        return None


class Scenario:
    def __init__(self, home, *, git=None, project="quince", generation=1, origins=None,
                 peer="independent-observer"):
        self.home = home
        home.mkdir(exist_ok=True)
        self.git = git or Git()
        self.authority = records.Authority(project=project, generation=generation,
                                           signers=None if git is None else [git.signer])
        if origins is not None:
            origins(self.authority)
        self.profile = self.authority.profile
        if git is None:
            self.git.entry["signer"] = self.profile["signers"][0]
        self.publisher_path = home / "publisher.db"
        self.witness_path = home / "independent" / "witness.db"
        self.witness_path.parent.mkdir()
        p.Continuity.initialize(self.witness_path, self.profile)
        self.store = Store()
        self.peer = observer.Peer(peer)
        self.request_log = []
        self.sign_log = []
        self.evidence = incidents.normal(self.profile)
        self.next_fault = None
        self.history = None  # Historical fixtures explicitly omit the private store.

    def watch(self, label="observer"):
        return observer.Observer(self.home / label, self.profile, self.authority.anchor,
                                 self.peer, lambda policy: 1)

    def observe(self, request, now):
        self.request_log.append(request)
        return self.watch().respond(request, now,
                                    lambda: numbered.Numbered(self.profile, self.store.get),
                                    lambda: self.evidence)

    def sign(self, policy):
        logical = self.authority.publish(policy)
        self.sign_log.append((policy, logical))
        if self.next_fault:
            self.next_fault(numbered.batch(policy["revision"], logical))
            self.next_fault = None
        return logical

    def open(self, observe=None, *, watch=None, settlement=None):
        gate = observer.Gate(self.home / "gate.db", self.profile, self.peer)
        mode = p.NumberedPublication(self.store, self.store, p.Continuity(watch or self.witness_path),
                                     settlement=settlement, history=self.history)
        return p.Publisher(self.publisher_path, self.profile, self.authority.anchor,
                           None, self.sign, gate, observe or self.observe,
                           lambda: self.evidence, preflight=lambda policy, now: True, numbered=mode)

    def initial(self, publisher=None):
        pub = publisher or self.open()
        version = self.git.version if isinstance(self.git, LocalGitRelease) else self.git.entry["version"]
        commit = self.git.commit if isinstance(self.git, LocalGitRelease) else self.git.entry["commit"]
        initial = self.authority.policy(START)
        package = dict(kit=initial["kit"], locations=initial["locations"])
        review = p.Review(self.profile["project"], 1, 0, START, version, commit)
        ci = p.CIResult(self.profile["project"], commit, frozenset(self.profile["jobs"]))
        preview = pub.preview_release(review, initial["expires"], **package)
        return pub.release(p.Approval.confirm(review, preview), ci, self.git, START, **package)

    def renew(self, publisher=None, *, deadline=None):
        pub = publisher or self.open()
        review = p.Renewal(self.profile["project"], 1, 1, R2)
        preview = pub.preview_renewal(R2, deadline or R2 + self.profile["lifetime"])
        return pub.renew(p.Approval.confirm(review, preview), R2)

    def deny(self, previous):
        now = R2 + 2
        denied = [previous["releases"][0]["version"]]
        policy = self.authority.policy(now, previous=previous, denied=denied)
        review = p.Change(self.profile["project"], 1, 2, now, c.digest(c.encode(policy)), policy["expires"])
        return self.open().change(review, policy, now)

    def latest(self, now, label="fresh"):
        return self.watch(label).evaluate(now, lambda: numbered.Numbered(self.profile, self.store.get),
                                         lambda: self.evidence)


def all_names(batch, revision=2):
    slot = numbered.slot(revision)
    return sorted(name for name in batch if name != slot) + [slot]


class NumberedPublisherTests(unittest.TestCase):
    def scenario(self, *, git=None, project="quince", directory=None, generation=1):
        directory = directory or Path(self.enterContext(tempfile.TemporaryDirectory()))
        return Scenario(directory, git=git, project=project, generation=generation)

    def release_inputs(self, scenario):
        entry = scenario.git.entry
        review = p.Review(scenario.profile["project"], 1, 0, START, entry["version"], entry["commit"])
        ci = p.CIResult(review.project, review.commit, frozenset(scenario.profile["jobs"]))
        initial = scenario.authority.policy(START)
        return review, ci, dict(kit=initial["kit"], locations=initial["locations"])

    def test_delayed_preview_refuses_substitution_and_invalid_clock(self):
        s = self.scenario()
        pub = s.open()
        review, ci, package = self.release_inputs(s)
        now, deadline = START + 2, START + 30
        pub.clock = lambda: now
        preview = pub.preview_release(review, deadline, ci=ci, **package)
        self.assertEqual(preview["approved"], now)

        now += 10
        approval = p.Approval.confirm(review, preview, approved_at=now)
        for substituted, reported, assets in (
                (replace(review, version="v9.0.0"), ci, package),
                (replace(review, commit="f" * 40), ci, package),
                (review, replace(ci, successful_jobs=ci.successful_jobs | {"unreviewed"}), package),
                (review, ci, dict(package, locations=[dict(package["locations"][0], file_id="other")])),
                (review, ci, dict(package, kit=s.authority.policy(START, k=2)["kit"]))):
            with self.subTest(review=substituted, jobs=reported.successful_jobs):
                with self.assertRaisesRegex(p.PublicationError, "release differs from preview"):
                    pub.release(replace(approval, request=substituted), reported, s.git, now, **assets)
        for invalid in (START + 1, now + 1):
            with self.subTest(confirmed_at=invalid):
                with self.assertRaisesRegex(p.PublicationError, "confirmation must follow display"):
                    pub.release(replace(approval, approved_at=invalid), ci, s.git, now, **package)
        now -= 1
        with self.assertRaisesRegex(p.PublicationError, "clock regressed"):
            pub.release(approval, ci, s.git, now, **package)
        now = deadline
        with self.assertRaisesRegex(p.PublicationError, "outside its validity interval"):
            pub.release(approval, ci, s.git, now, **package)
        self.assertFalse(s.sign_log or s.store.sends or s.git.calls)
        self.assertIsNone(pub.reservation())

    def test_delayed_release_stalls_at_earlier_signed_expiry_after_restart(self):
        s = self.scenario()
        pub = s.open()
        review, ci, package = self.release_inputs(s)
        now, deadline = START, START + 60
        pub.clock = lambda: now
        pub.sign_policy = lambda policy: timestamp_expiry(s.authority, s.sign(policy), deadline)
        preview = pub.preview_release(review, deadline, ci=ci, **package)
        now += 10
        approval = p.Approval.confirm(review, preview, approved_at=now)
        s.store.cut = (numbered.slot(1), "before")
        with self.assertRaises(Interrupted):
            pub.release(approval, ci, s.git, now, **package)

        archived = pub.archived_batch(1)
        now = deadline
        reopened = s.open()
        reopened.clock = lambda: now
        with self.assertRaises(p.StalledReservation):
            reopened.resume(now, s.git, expected=(1, c.digest(archived[0])))
        self.assertTrue(reopened.pending_status(now).expired)
        self.assertEqual(reopened.archived_batch(1), archived)
        self.assertEqual(len(s.sign_log), 1)
        self.assertIsNone(s.store.get(numbered.slot(1)))
        self.assertIsNone(s.git.public_entry)

    def test_delayed_release_refuses_withdrawal_before_signing(self):
        s = self.scenario()
        pub = s.open()
        review, ci, package = self.release_inputs(s)
        now = START
        pub.clock = lambda: now
        preview = pub.preview_release(review, START + records.LIFETIME, ci=ci, **package)
        now += 10
        approval = p.Approval.confirm(review, preview, approved_at=now)
        s.evidence = incidents.Evidence(notice=incidents.notice_reply(s.profile, s.authority.stop))
        with self.assertRaisesRegex(p.PublicationError, "generation stopped"):
            pub.release(approval, ci, s.git, now, **package)
        self.assertFalse(s.sign_log or s.store.sends or s.git.calls)
        self.assertIsNone(pub.reservation())

    def test_material_change_preserves_reviewed_policy_after_confirmation_delay(self):
        s = self.scenario()
        first = s.initial()
        pub = s.open()
        now = R2 + 10
        pub.clock = lambda: now
        material = s.authority.policy(R2, previous=first, k=2)
        review = p.Change(s.profile["project"], 1, 1, now, c.digest(c.encode(material)),
                          material["expires"])
        now += 1
        changed = dict(material, denied=[first["releases"][0]["version"]])
        with self.assertRaisesRegex(p.PublicationError, "material policy differs from approval"):
            pub.change(review, changed, now)
        self.assertEqual(len(s.sign_log), 1)
        self.assertEqual(pub.change(review, material, now), material)
        self.assertEqual(pub.summary()["confirmed_at"], R2 + 10)
        self.assertEqual(pub.summary()["deadline"], material["expires"])

    def test_four_object_interruption_matrix(self):
        for index in range(4):
            for phase in ("before", "after", "readback"):
                with self.subTest(object=index, phase=phase):
                    s = self.scenario()
                    first = s.initial()
                    s.next_fault = lambda batch: setattr(s.store, "cut", (all_names(batch)[index], phase))
                    with self.assertRaises(Interrupted):
                        s.renew()
                    opened = s.open()
                    second, logical = s.sign_log[-1]
                    raw, archived = opened.archived_batch(2)
                    self.assertEqual(raw, c.encode(second))
                    self.assertEqual(archived, numbered.batch(2, logical))
                    before = second if index == 3 and phase != "before" else first
                    self.assertEqual(s.latest(R2 + 1).policy, before)
                    pending = opened.pending_status(R2 + 1)
                    self.assertEqual((pending.revision, pending.deadline, pending.expired),
                                     (2, second["expires"], False))
                    self.assertEqual(opened.resume(R2 + 1), second)
                    self.assertEqual(len(s.sign_log), 2)
                    self.assertEqual([name for name, _ in s.store.sends[4:]], all_names(archived))
                    self.assertIsNone(opened.pending_status(R2 + 1))

    def test_each_delayed_exact_retry_cannot_replace_confirmed_r3(self):
        for index in range(4):
            with self.subTest(object=index):
                s = self.scenario()
                s.initial()
                s.next_fault = lambda batch: setattr(s.store, "fault", all_names(batch)[index])
                with self.assertRaisesRegex(p.Indeterminate, "unconfirmed"):
                    s.renew()
                name, = s.store.delayed
                with self.assertRaisesRegex(p.Indeterminate, "reserved publication"):
                    s.open().preview_renewal(R2 + 1, R2 + 1000)
                second = s.open().resume(R2 + 1)
                third = s.deny(second)
                before = s.store._objects.copy()
                s.store.finish(name)
                self.assertEqual(s.store._objects, before)
                self.assertEqual([body for candidate, body in s.store.sends if name == candidate],
                                 [before[name], before[name]])
                self.assertEqual(s.latest(R2 + 3).policy, third)
                self.assertNotIn(p.TIMESTAMP, s.store._objects)
                self.assertEqual(len(s.sign_log), 3)

    def test_conflicts_and_withheld_dependency_block_confirmation(self):
        s = self.scenario()
        s.initial()
        s.store._objects["2.snapshot.json"] = b"unreviewed snapshot"
        with self.assertRaisesRegex(p.PublicationError, "conflicting bytes"):
            s.renew()
        self.assertNotIn(numbered.slot(2), s.store._objects)
        del s.store._objects["2.snapshot.json"]
        s.store.hide.add("2.snapshot.json")
        with self.assertRaisesRegex(p.Indeterminate, "unconfirmed"):
            s.open().resume(R2 + 1)
        self.assertNotIn(numbered.slot(2), s.store._objects)
        s.store.hide.clear()
        self.assertEqual(s.open().resume(R2 + 1)["revision"], 2)

    def test_loss_and_restored_journal_cannot_reuse_reserved_number(self):
        s = self.scenario()
        s.initial()
        copy = s.home / "before-reservation.db"
        shutil.copyfile(s.publisher_path, copy)
        s.store.fault = numbered.slot(2)
        with self.assertRaises(p.Indeterminate):
            s.renew()
        opened = s.open()
        self.assertEqual(opened.pending_status(R2).revision, 2)
        shutil.copyfile(copy, s.publisher_path)
        with self.assertRaisesRegex(p.Indeterminate, "continuity mismatch"):
            opened.pending_status(R2)
        with self.assertRaisesRegex(p.Indeterminate, "continuity mismatch"):
            s.open()
        with self.assertRaisesRegex(p.Indeterminate, "continuity unavailable"):
            s.open(watch=s.home / "missing.db")
        self.assertFalse((s.home / "missing.db").exists())
        s.store.finish(numbered.slot(2))
        with self.assertRaisesRegex(p.Indeterminate, "supervised recovery"):
            s.open()
        self.assertEqual(len(s.sign_log), 2)

    def test_known_restore_latch_blocks_even_identical_databases(self):
        s = self.scenario()
        s.initial()
        reopened = s.open()
        p.Continuity(s.witness_path).mark_restored(s.profile)
        with self.assertRaisesRegex(p.Indeterminate, "supervised recovery"):
            reopened.resume(START + 1)
        self.assertEqual(len(s.store.sends), 4)

    def test_expired_uncertainty_status_and_independent_history(self):
        s = self.scenario()
        s.initial()
        s.store.fault = numbered.slot(2)
        with self.assertRaises(p.Indeterminate):
            s.renew()
        pub = s.open()
        policy, archived = pub.archived_batch(2)
        pending = pub.reservation()
        time = pending["deadline"]
        count = len(s.store.sends)
        with patch.object(s.store, "get", side_effect=AssertionError("pending status must be local")):
            status = pub.pending_status(time)
        self.assertEqual((status.revision, status.deadline, status.expired), (2, time, True))
        with self.assertRaises(p.StalledReservation):
            pub.resume(time)
        self.assertTrue(pub.pending_status(time - 1).expired)
        s.store.finish(numbered.slot(2))
        def history(outstanding):
            return p.HistoricalEvidence(policy, archived, s.store._objects.copy(), outstanding)
        with self.assertRaisesRegex(p.StalledReservation, "unresolved writes"):
            pub.reconcile(time, lambda: history(None))
        with self.assertRaisesRegex(p.StalledReservation, "unresolved writes"):
            pub.reconcile(time, lambda: history(()))
        checked = []
        def provider_settlement(names):
            checked.append(set(names))
            return ()
        reconciler = s.open(settlement=provider_settlement)
        recovered = reconciler.reconcile(time, lambda: history(()))
        self.assertEqual(c.encode(recovered), policy)
        self.assertEqual(checked, [set(archived)])
        self.assertIsNone(reconciler.active(time))
        self.assertEqual(len(s.store.sends), count)

    def test_lost_receipt_retries_fresh_challenge_without_new_signatures_or_writes(self):
        s = self.scenario()
        s.initial()

        def lose(request, now):
            s.observe(request, now)
            raise OSError("independent response lost")

        with self.assertRaisesRegex(p.Indeterminate, "observation"):
            s.renew(s.open(lose))
        prior_request = s.request_log[-1]
        before = s.store.sends.copy()
        self.assertEqual(s.open().resume(R2 + 1)["revision"], 2)
        self.assertNotEqual(s.request_log[-1], prior_request)
        self.assertEqual(s.store.sends, before)
        self.assertEqual(len(s.sign_log), 2)

    def test_seed_refuses_missing_snapshot_and_preserves_exact_recovery_slot(self):
        s = self.scenario(generation=2)
        first = s.authority.policy(entries=[s.git.entry])
        batch = numbered.batch(1, s.authority.publish(first))
        s.store._objects.update(batch)
        s.store.hide.add("1.snapshot.json")
        with self.assertRaisesRegex(p.Indeterminate, "recovered batch missing"):
            s.open().seed(first, START)
        self.assertIsNone(s.open().head())
        s.store.hide.clear()
        self.assertEqual(s.open().seed(first, START + 1), first)
        self.assertEqual(s.open().seed(first, START + 2), first)
        self.assertEqual(s.open().archived_batch(1), (c.encode(first), batch))
        self.assertEqual((s.sign_log, s.store.sends), ([], []))

    def test_expired_numbered_release_draft_requires_exact_denial_before_renewal(self):
        s = self.scenario()

        def unavailable(*_):
            raise TimeoutError("synthetic observer outage")

        with self.assertRaisesRegex(p.Indeterminate, "observation failed"):
            s.initial(s.open(observe=unavailable))
        version = s.git.entry["version"]
        self.assertEqual(s.git.inspect(s.git.entry), "draft")
        pub = s.open(settlement=lambda _: ())
        raw, batch = pub.archived_batch(1)
        now = pub.pending_status(START).deadline
        facts = p.HistoricalEvidence(raw, batch, s.store._objects.copy(), ())
        before = (s.git.calls.copy(), s.store.sends.copy())

        with self.assertRaises(p.StalledReservation):
            pub.resume(now, s.git)
        historical = pub.reconcile(now, lambda: facts)
        self.assertEqual(c.encode(historical), raw)
        self.assertIsNone(pub.active())
        with self.assertRaisesRegex(p.Indeterminate, f"historical draft {version}"):
            pub.preview_renewal(now, now + s.profile["lifetime"])
        self.assertEqual((s.git.calls, s.store.sends), before)

        denied = s.authority.policy(now, previous=historical, denied=[version])
        change = p.Change(s.profile["project"], 1, 1, now, c.digest(c.encode(denied)), denied["expires"])
        self.assertEqual(pub.change(change, denied, now), denied)
        preview = pub.preview_renewal(now + 1, now + 1 + s.profile["lifetime"])
        self.assertEqual(preview["revision"], 3)
        self.assertEqual(preview["changes"], {})
        self.assertEqual(s.git.inspect(s.git.entry), "draft")
        self.assertEqual(s.git.calls, before[0])

    def test_slow_incident_read_exhausts_publication_window(self):
        s = self.scenario()
        pub = s.open()
        now = START
        pub.clock = lambda: now

        def delay():
            nonlocal now
            if s.store.sends:
                now = START + records.LIFETIME
            return s.evidence

        pub.evidence = delay
        with self.assertRaises(p.StalledReservation):
            s.initial(pub)
        self.assertEqual(len(s.store.sends), 1)
        self.assertIsNone(s.git.public_entry)

    def test_promotion_must_start_inside_challenge_window(self):
        s = self.scenario()
        pub = s.open()
        now = START

        def accept_then_delay(*args):
            nonlocal now
            receipt = accept(*args)
            now += 120
            return receipt

        accept = pub.gate.accept
        pub.gate.accept = accept_then_delay
        pub.clock = lambda: now
        with self.assertRaisesRegex(p.Indeterminate, "receipt expired"):
            s.initial(pub)
        self.assertIsNone(s.git.public_entry)
        self.assertEqual(s.open().resume(now, s.git)["revision"], 1)

    def test_invalid_receipt_clock_still_latches_withdrawal(self):
        s = self.scenario()
        pub = s.open()

        def withdraw(request, now):
            s.evidence = incidents.Evidence(notice=incidents.notice_reply(s.profile, s.authority.stop))
            reply = s.observe(request, now)
            pub.clock = lambda: None
            return reply

        pub.observe = withdraw
        with self.assertRaises(ValueError):
            s.initial(pub)
        self.assertEqual(pub.gate.incident()["stop"], "valid")
        self.assertIsNone(s.git.public_entry)

    def test_signed_stop_exact_retry_and_independent_visibility(self):
        s = self.scenario()
        s.initial()
        notice = s.authority.stop
        digest = records.H(notice)
        reads = []
        writes = []
        visible = None
        pending = None
        hold = False

        class EmergencyWriter:
            def put(self, name, raw):
                nonlocal visible, pending
                self_test.assertEqual(name, "stop.json")
                self_test.assertTrue(s.publisher_path.with_name("publisher.db.stop").exists())
                writes.append(raw)
                if pending is None:
                    pending = raw
                    raise OSError("partial upload")
                visible = raw

        self_test = self

        def read_stop():
            reads.append("storage")
            return incidents.notice_reply(s.profile, visible)

        def read_dns():
            reads.append("dns")
            return tuple(incidents.dns_reply(s.profile, i, digest if hold else None) for i in range(2))

        def emergency():
            return EmergencyStop(s.publisher_path, s.profile, None,
                                 lambda raw: bool(c.authenticate(raw, s.profile, "stop")),
                                 numbered=NumberedStop(read_stop, EmergencyWriter(), read_dns,
                                                       p.Continuity(s.witness_path), history=s.history))

        s.store.fault = numbered.slot(2)
        with self.assertRaises(p.Indeterminate):
            s.renew()
        with self.assertRaisesRegex(p.Indeterminate, "public stop unconfirmed"):
            emergency().activate(notice)
        with self.assertRaisesRegex(p.Indeterminate, "DNS commitments"):
            emergency().activate(notice)
        self.assertEqual(emergency().status(notice).storage, "valid")
        self.assertEqual(emergency().status(notice).dns, ("check", "check"))
        hold = True
        emergency().activate(notice)
        self.assertEqual(writes, [notice, notice])
        self.assertTrue(emergency().status(notice).confirmed)
        s.evidence = replace(s.evidence, notice=read_stop())
        self.assertTrue(s.latest(R2 + 1, "known").withdrawal)
        s.store.finish(numbered.slot(2))
        visible = pending
        s.evidence = incidents.normal(s.profile)
        self.assertTrue(s.latest(R2 + 2, "known").withdrawal)
        with self.assertRaisesRegex(p.PublicationError, "generation stopped"):
            s.open().resume(R2 + 2)
        # Keep the independent witness and restore local stop and incident files
        # to their pre-withdrawal absence. No current public signal is supplied.
        s.publisher_path.with_name("publisher.db.stop").unlink()
        shutil.rmtree(s.publisher_path.with_name("publisher.db.incidents"))
        self.assertEqual(s.open().pending_status(R2 + 2).revision, 2)
        with self.assertRaisesRegex(p.PublicationError, "generation stopped"):
            s.open().resume(R2 + 2)
        replacement = c.seal(c.authenticate(notice, s.profile, "stop"), s.authority.stops)
        self.assertNotEqual(replacement, notice)
        with self.assertRaisesRegex(p.PublicationError, "retained stop bytes"):
            emergency().activate(replacement)
        self.assertEqual(writes, [notice, notice])
        self.assertEqual(set(reads), {"storage", "dns"})

    def local_fixture(self):
        env = os.environ.get("LAB_SSH_KEYGEN")
        if not env:
            self.skipTest("requires trusted hybrid LAB_SSH_KEYGEN")
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        git = LocalGitRelease.prepare(home / "git", "quince", "v1.0.0", Path(env))
        return self.scenario(git=git, directory=home / "publication"), git

    def test_local_git_delayed_approval_and_exact_resume(self):
        for delay in (0, 1, 10, 3600):
            with self.subTest(delay=delay):
                s, git = self.local_fixture()
                s.history = private_history.History.create(records.scope(s.profile))
                pub = s.open()
                initial = s.authority.policy(START)
                package = dict(kit=initial["kit"], locations=initial["locations"])
                review = p.Review(s.profile["project"], 1, 0, START, git.version, git.commit)
                ci = p.CIResult(review.project, review.commit, frozenset(s.profile["jobs"]))
                now = START
                pub.clock = lambda: now
                deadline = START + 7200 if delay == 3600 else initial["expires"]
                if deadline < initial["expires"]:
                    pub.sign_policy = lambda policy: timestamp_expiry(s.authority, s.sign(policy), deadline)
                preview = pub.preview_release(review, deadline, ci=ci, **package)
                now += delay
                approval = p.Approval.confirm(review, preview, approved_at=now)
                now += 1 if delay else 0
                s.store.cut = (numbered.slot(1), "before")
                with patch.object(LocalGitRelease, "sign", autospec=True, side_effect=LocalGitRelease.sign) as sign:
                    with self.assertRaises(Interrupted):
                        pub.release(approval, ci, git, now, **package)
                    archived = pub.archived_batch(1)
                    summary = pub.reservation()
                    self.assertEqual((summary["approved"], summary["confirmed_at"], summary["deadline"]),
                                     (START, START + delay, deadline))
                    self.assertEqual(summary["release_review"]["successful_jobs"], preview["ci"]["successful_jobs"])
                    self.assertLessEqual(deadline, summary["confirmed_at"] + records.LIFETIME)
                    now += 1
                    reopened = s.open()
                    reopened.clock = lambda: now
                    resumed = reopened.resume(now, replace(git), expected=(1, c.digest(archived[0])))
                    sign.assert_called_once_with(git, git.commit)
                self.assertEqual(reopened.archived_batch(1), archived)
                self.assertEqual(dict(s.store.sends), archived[1])
                self.assertEqual(len(s.sign_log), 1)
                self.assertEqual(git.inspect(resumed["releases"][0]), "published")
                with self.assertRaisesRegex(p.PublicationError, "predecessor"):
                    reopened.release(approval, ci, git, now, **package)
                now = deadline
                with self.assertRaisesRegex(p.PublicationError, "outside its validity interval"):
                    reopened.resume(now, git, expected=(1, c.digest(archived[0])))

    def test_local_git_lost_draft_and_interrupted_promotion(self):
        s, git = self.local_fixture()
        draft, publish = LocalGitRelease.draft, LocalGitRelease.publish
        calls = []

        def lost_draft(adapter, entry):
            calls.append("draft")
            draft(adapter, entry)
            raise OSError("draft reply lost")

        def cut_after_promotion(adapter, entry):
            calls.append("promote")
            publish(adapter, entry)
            raise Interrupted

        with patch.object(LocalGitRelease, "draft", lost_draft), \
                patch.object(LocalGitRelease, "publish", cut_after_promotion):
            with self.assertRaises(Interrupted):
                s.initial()
        raw, contents = s.open().archived_batch(1)
        expected = c.decode(raw)["releases"][0]
        self.assertEqual(git.inspect(expected), "published")
        self.assertEqual(s.open().pending_status(START).revision, 1)
        resumed = s.open().resume(START + 1, replace(git))
        self.assertEqual(resumed["releases"], [expected])
        self.assertEqual(calls, ["draft", "promote"])
        self.assertEqual(len(s.sign_log), 1)
        self.assertEqual(dict(s.store.sends), contents)
        summary = s.open().summary(1)
        self.assertEqual(summary["release_review"]["ci_commit"], git.commit)
        self.assertEqual(summary["release_review"]["successful_jobs"], sorted(s.profile["jobs"]))

    def test_local_git_reconciles_an_existing_tag_and_refuses_ambiguous_host(self):
        s, git = self.local_fixture()
        real_sign = s.sign

        def lose_signature_reply(policy):
            raise OSError("policy signer unavailable after local tag creation")

        s.sign = lose_signature_reply
        with self.assertRaises(OSError):
            s.initial()
        checked = git.sign(git.commit)
        s.sign = real_sign
        with patch.object(LocalGitRelease, "draft",
                          side_effect=OSError("hosting unavailable before committing draft")):
            with self.assertRaisesRegex(p.Indeterminate, "draft"):
                s.initial()
        self.assertEqual(s.open().pending_status(START).revision, 1)
        git.draft(checked)
        journal.save(git.remote / "release.json", dict(entry=dict(checked, version="v2.0.0"), phase="draft"))
        with self.assertRaisesRegex(p.PublicationError, "identity differs"):
            s.open().resume(START + 1, git)
        self.assertEqual(s.store.sends, [])
