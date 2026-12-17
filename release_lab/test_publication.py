"""Publication reservations, late writes and historical decisions."""

from datetime import datetime, timezone
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from . import contract as c, incidents, observer, publication as p, records, tufpath
from .test_publisher import FixtureGit, ObservedStore

R2_TIME = records.START + 7 * 86400 - 3600


def timestamp_expiry(authority, objects, when):
    changed = objects.copy()
    envelope = tufpath._metadata(changed[p.TIMESTAMP], "timestamp")
    envelope.signed.expires = datetime.fromtimestamp(when, timezone.utc)
    changed[p.TIMESTAMP] = tufpath._sign(envelope.signed, authority.keys["timestamp"])
    return changed


class PublicationTest(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.authority = records.Authority()
        self.profile = self.authority.profile
        self.project = self.profile["project"]
        self.peer = observer.Peer("observer")
        self.store = ObservedStore()
        self.git = FixtureGit()
        self.git.entry["signer"] = self.profile["signers"][0]
        self.evidence = incidents.normal(self.profile)
        self.signed = []
        self.requests = []
        self.deadline = None
        self.installed = 1
        self.preflights = []
        self.watcher = observer.Observer(self.home / "observer", self.profile, self.authority.anchor,
                                         self.peer, lambda policy: self.installed)

    def sign(self, policy):
        batch = self.authority.publish(policy)
        if self.deadline is not None:
            batch = timestamp_expiry(self.authority, batch, self.deadline)
        self.signed.append((policy, batch))
        return batch

    def read_incidents(self):
        return self.evidence

    def observe(self, raw, now):
        self.requests.append(raw)
        return self.watcher.respond(raw, now, self.store.read_metadata, self.read_incidents)

    def preflight(self, policy, now):
        self.preflights.append((policy, now))
        return True

    def open(self, observe=None, *, preflight=True):
        gate = observer.Gate(self.home / "gate.db", self.profile, self.peer)
        return p.Publisher(self.home / "publisher.db", self.profile, self.authority.anchor,
                           self.store, self.sign, gate, self.observe if observe is None else observe,
                           self.read_incidents, preflight=self.preflight if preflight else None)

    def release_inputs(self, publisher, now=records.START):
        first = self.authority.policy(now, entries=[self.git.entry])
        review = p.Review(self.project, 1, 0, now, self.git.entry["version"],
                          self.git.entry["commit"])
        ci = p.CIResult(self.project, review.commit, frozenset(self.profile["jobs"]))
        package = dict(kit=first["kit"], locations=first["locations"])
        preview = publisher.preview_release(review, first["expires"], **package)
        return first, (p.Approval.confirm(review, preview), ci, self.git, now), package

    def first(self, publisher):
        first, args, kwargs = self.release_inputs(publisher)
        self.assertEqual(publisher.release(*args, **kwargs), first)
        self.assertEqual(self.git.public_entry, self.git.entry)
        return first

    def review(self, revision, now):
        return p.Renewal(self.project, 1, revision, now)

    def renew(self, publisher, revision, now, role_deadline=None):
        preview = publisher.preview_renewal(now, role_deadline or self.deadline
                                            or now + self.profile["lifetime"])
        return publisher.renew(p.Approval.confirm(self.review(revision, now), preview), now)

    def change_review(self, policy, *, deadline=None):
        return p.Change(self.project, 1, policy["revision"] - 1, policy["approved"],
                        c.digest(c.encode(policy)), deadline or policy["expires"])

    def interrupted(self, early_deadline=None):
        publisher = self.open()
        first = self.first(publisher)
        self.deadline = early_deadline
        self.store.fault_once(p.TIMESTAMP, "in-flight")
        with self.assertRaisesRegex(p.Indeterminate, "unconfirmed"):
            self.renew(publisher, 1, R2_TIME)
        self.assertEqual(publisher.active(), first)
        self.assertEqual(publisher.reservation()["changes"], {})
        return publisher

    def archive(self, outstanding=()):
        policy, batch = self.signed[-1]
        return p.HistoricalEvidence(c.encode(policy), batch.copy(),
                                    self.store.read_metadata(), outstanding)

    def test_late_write_before_expiry_confirmed_exactly_once(self):
        publisher = self.interrupted()
        second, batch = self.signed[-1]
        self.store.complete_in_flight(p.TIMESTAMP)
        git_calls, writes = self.git.calls.copy(), self.store.writes.copy()
        publisher = self.open()
        self.assertEqual(publisher.resume(second["expires"] - 1), second)
        self.assertEqual(publisher.resume(second["expires"] - 1), second)
        self.assertEqual(len(self.signed), 2)
        self.assertEqual(len(self.requests), 2)
        summary = publisher.summary(2)
        self.assertEqual((summary["previous"], summary["revision"]), (1, 2))
        self.assertEqual(summary["approved"], R2_TIME)
        self.assertEqual(summary["deadline"], second["expires"])
        self.assertEqual(summary["last_observation"]["revision"], 1)
        self.assertFalse(summary["authority_changed"])
        self.assertEqual(self.store.get(p.TIMESTAMP), batch[p.TIMESTAMP])
        self.assertEqual(self.store.writes, writes)
        self.assertEqual(self.git.calls, git_calls)
        self.assertIsNone(publisher.reservation())

    def test_expiry_reconciliation_runs_without_write_and_requires_successor(self):
        deadline = R2_TIME + 3600
        publisher = self.interrupted(early_deadline=deadline)
        second, batch = self.signed[-1]
        self.assertLess(deadline, second["expires"])
        self.assertEqual(publisher.reservation()["deadline"], deadline)
        with self.assertRaisesRegex(p.PublicationError, "still live"):
            publisher.reconcile(deadline - 1, self.archive)
        self.store.complete_in_flight(p.TIMESTAMP)
        publisher = self.open()
        with self.assertRaisesRegex(p.PublicationError, "validity"):
            publisher.resume(deadline)
        original_writes = self.store.writes.copy()
        self.assertEqual(publisher.reconcile(deadline, self.archive), second)
        self.assertEqual(publisher.head(), second)
        self.assertIsNone(publisher.active(deadline))
        self.assertEqual(publisher.reconcile(deadline + 1, self.archive), second)
        self.assertEqual(self.store.get(p.TIMESTAMP), batch[p.TIMESTAMP])
        self.assertEqual(self.store.writes, original_writes)
        self.assertEqual(len(self.signed), 2)
        self.deadline = None
        with self.assertRaisesRegex(p.PublicationError, "predecessor"):
            self.renew(publisher, 1, deadline + 1)
        next_policy = self.renew(publisher, 2, deadline + 1)
        self.assertEqual(next_policy["previous"], c.digest(c.encode(second)))
        self.assertEqual(len(self.signed), 3)

    def test_unknown_conflicting_missing_and_interrupted_archive_stay_reserved(self):
        publisher = self.interrupted()
        second, _ = self.signed[-1]
        now = second["expires"]
        with self.assertRaisesRegex(p.Indeterminate, "unresolved writes"):
            publisher.reconcile(now, self.archive)
        self.store.complete_in_flight(p.TIMESTAMP)
        variants = [None, self.archive(outstanding=None), self.archive(outstanding=(p.TIMESTAMP,))]
        correct = self.archive()
        for altered_archive in ({}, {**correct.archived_objects, p.TIMESTAMP: b"conflict"}):
            variants.append(p.HistoricalEvidence(correct.policy, altered_archive,
                                                  correct.public_objects, ()))
        for candidate in variants:
            with self.subTest(candidate=type(candidate)), self.assertRaises(p.Indeterminate):
                publisher.reconcile(now, lambda: candidate)
            with self.assertRaisesRegex(p.Indeterminate, "reserved"):
                self.renew(publisher, 2, now)
        real = publisher._check_running
        steps = iter([None, InterruptedError("simulated crash after archive authentication")])

        def fail_before_commit():
            real()
            if error := next(steps):
                raise error

        with mock.patch.object(publisher, "_check_running", side_effect=fail_before_commit):
            with self.assertRaises(InterruptedError):
                publisher.reconcile(now, self.archive)
        resumed = self.open()
        self.assertEqual(resumed.active()["revision"], 1)
        self.assertEqual(resumed.reservation()["revision"], 2)
        self.assertEqual(resumed.reconcile(now, self.archive), second)

    def test_stop_wins_even_if_delayed_timestamp_commits_afterward(self):
        publisher = self.interrupted()
        second, batch = self.signed[-1]
        stop = p.EmergencyStop(publisher.path, self.profile, self.store,
                               lambda raw: bool(c.authenticate(raw, self.profile, "stop")))
        stop.activate(self.authority.stop)
        self.store.complete_in_flight(p.TIMESTAMP)
        self.assertEqual(self.store.get(p.TIMESTAMP), batch[p.TIMESTAMP])
        publisher = self.open()
        for action in (lambda: publisher.resume(R2_TIME),
                       lambda: publisher.reconcile(second["expires"], self.archive),
                       lambda: self.renew(publisher, 2, second["expires"])):
            with self.assertRaisesRegex(p.PublicationError, "stopped"):
                action()
        self.assertEqual(publisher.reservation()["revision"], 2)

    def test_observer_retry_uses_new_challenge_without_resigning(self):
        publisher = self.open()
        self.first(publisher)
        attempts = []

        def unavailable(raw, _):
            attempts.append(raw)
            raise OSError("route unavailable")

        publisher.observe = unavailable
        with self.assertRaisesRegex(p.Indeterminate, "observation failed"):
            self.renew(publisher, 1, R2_TIME)
        self.assertEqual(publisher.active()["revision"], 1)
        self.assertEqual(self.open().resume(R2_TIME)["revision"], 2)
        self.assertNotEqual(c.decode(attempts[0])["challenge"], c.decode(self.requests[-1])["challenge"])
        self.assertEqual(len(self.signed), 2)

    def test_expired_draft_can_be_accounted_without_public_release(self):
        def unavailable(raw, now):
            raise OSError("independent observer offline")

        publisher = self.open(observe=unavailable)
        first, args, kwargs = self.release_inputs(publisher)
        with self.assertRaisesRegex(p.Indeterminate, "observation failed"):
            publisher.release(*args, **kwargs)
        self.assertEqual(self.git.draft_entry, self.git.entry)
        self.assertIsNone(self.git.public_entry)
        self.assertIsNone(publisher.active())
        publisher = self.open()
        now = first["expires"]
        with self.assertRaisesRegex(p.PublicationError, "validity interval"):
            publisher.resume(now, self.git)
        self.assertEqual(publisher.reconcile(now, self.archive), first)
        self.assertIsNone(publisher.active())
        self.assertIsNone(self.git.public_entry)
        self.assertEqual(sum(name == "sign" for name, _ in self.git.calls), 1)
        reopened = self.open()
        writes, git_calls = self.store.writes.copy(), self.git.calls.copy()
        with self.assertRaisesRegex(p.Indeterminate, "historical draft v1.0.0"):
            reopened.preview_renewal(now, now + self.profile["lifetime"])
        self.assertEqual((self.store.writes, self.git.calls), (writes, git_calls))
        denial = self.authority.policy(now, previous=first, denied=[self.git.entry["version"]])
        self.assertEqual(reopened.change(self.change_review(denial), denial, now), denial)
        renewed = self.renew(reopened, 2, now + 1)
        self.assertEqual(renewed["releases"], first["releases"])
        self.assertEqual(renewed["denied"], denial["denied"])
        self.assertIsNone(self.git.public_entry)
        self.assertEqual(self.git.calls, git_calls)

    def test_quiet_preview_no_signing_or_reservation(self):
        publisher = self.open()
        self.first(publisher)
        signed = list(self.signed)
        preview = publisher.preview_renewal(R2_TIME, R2_TIME + 60)
        self.assertEqual(self.signed, signed)
        self.assertIsNone(publisher.reservation())
        self.assertEqual(preview["deadline"], R2_TIME + 60)
        self.assertEqual(preview["changes"], {})
        self.assertEqual(preview["last_observation"]["revision"], 1)
        self.assertEqual((preview["previous"], preview["revision"]), (1, 2))

    def test_reviewed_material_changes_stay_out_of_quiet_renewal(self):
        publisher = self.open()
        first = self.first(publisher)
        changed = self.authority.policy(R2_TIME, previous=first, k=2)
        with self.assertRaisesRegex(p.PublicationError, "explicit review"):
            publisher.change(self.review(1, R2_TIME), changed, R2_TIME)
        git = self.git.calls.copy()
        self.assertEqual(publisher.change(self.change_review(changed), changed, R2_TIME), changed)
        repair = self.authority.policy(R2_TIME + 1, previous=changed, k=2)
        repair["locations"][0]["file_id"] = "new-file-id"
        self.assertEqual(publisher.change(self.change_review(repair),
                                          repair, R2_TIME + 1), repair)
        denial = self.authority.policy(R2_TIME + 2, previous=repair, k=2,
                                       denied=[first["releases"][0]["version"]])
        denial["locations"] = repair["locations"]
        self.assertEqual(publisher.change(self.change_review(denial),
                                          denial, R2_TIME + 2), denial)
        renewed = self.renew(publisher, 4, R2_TIME + 3)
        for field in ("kit", "locations", "releases", "denied"):
            self.assertEqual(renewed[field], denial[field])
        self.assertEqual(git, self.git.calls)

    def test_quiet_approval_binds_deadline_in_both_directions(self):
        publisher = self.open()
        first = self.first(publisher)
        early = R2_TIME + 3600
        full = R2_TIME + self.profile["lifetime"]
        writes = self.store.writes.copy()
        preflights = self.preflights.copy()
        for displayed, signed in ((full, early), (early, full)):
            with self.subTest(displayed=displayed):
                preview = publisher.preview_renewal(R2_TIME, displayed)
                self.deadline = signed
                with self.assertRaisesRegex(p.PublicationError, "signed deadline.*fresh review"):
                    publisher.renew(p.Approval.confirm(self.review(1, R2_TIME), preview), R2_TIME)
                self.assertEqual(self.store.writes, writes)
                self.assertEqual(publisher.head(), first)
                self.assertIsNone(publisher.reservation())
        renewal = self.renew(publisher, 1, R2_TIME)
        self.assertEqual(renewal["revision"], 2)
        self.assertEqual(self.preflights, preflights)

    def test_confirmation_freezes_displayed_deadline_and_release_inputs(self):
        publisher = self.open()
        _, args, package = self.release_inputs(publisher)
        approved, ci, git, now = args
        preview = publisher.preview_release(approved.request, now + 3600, **package)
        short = p.Approval.confirm(approved.request, preview)
        preview["locations"][0]["file_id"] = "substitution"
        with self.assertRaisesRegex(p.PublicationError, "differs from preview"):
            publisher.release(short, ci, git, now, kit=package["kit"], locations=preview["locations"])
        self.assertEqual(self.git.calls, [])
        self.first(publisher)
        writes = self.store.writes.copy()
        display = publisher.preview_renewal(R2_TIME, R2_TIME + 3600)
        approval = p.Approval.confirm(self.review(1, R2_TIME), display)
        display["deadline"] = R2_TIME + records.LIFETIME
        with self.assertRaisesRegex(p.PublicationError, "signed deadline"):
            publisher.renew(approval, R2_TIME)
        with self.assertRaisesRegex(p.PublicationError, "confirmed preview"):
            publisher.renew(approval.request, R2_TIME)
        self.assertEqual(self.store.writes, writes)
        self.assertIsNone(publisher.reservation())

    def test_material_approval_binds_exact_policy_and_deadline(self):
        publisher = self.open()
        first = self.first(publisher)
        candidate = self.authority.policy(R2_TIME, previous=first, k=2)
        review = self.change_review(candidate)
        denied = dict(candidate, denied=[self.git.entry["version"]])
        relocated = dict(candidate, locations=[dict(candidate["locations"][0], file_id="other-id")])
        writes = self.store.writes.copy()
        preflights = self.preflights.copy()
        for substituted in (denied, relocated, self.authority.policy(R2_TIME, previous=first, k=3)):
            with self.subTest(substituted=substituted["locations"]):
                with self.assertRaisesRegex(p.PublicationError, "policy differs.*fresh review"):
                    publisher.change(review, substituted, R2_TIME)
                self.assertEqual(self.preflights, preflights)
        self.assertEqual(len(self.signed), 1)
        self.deadline = R2_TIME + 1
        with self.assertRaisesRegex(p.PublicationError, "signed deadline.*fresh review"):
            publisher.change(review, candidate, R2_TIME)
        self.assertEqual(self.store.writes, writes)
        self.assertIsNone(publisher.reservation())
        self.assertEqual(publisher.head(), first)
        self.assertEqual(publisher.change(self.change_review(candidate, deadline=self.deadline),
                                          candidate, R2_TIME), candidate)

    def test_material_preflight_requires_package_and_observer_then_retries(self):
        publisher = self.open()
        first = self.first(publisher)
        candidate = self.authority.policy(R2_TIME, previous=first, k=2, minimum=2)
        file_id = candidate["locations"][0]["file_id"]
        available = set()

        def check(policy, _):
            self.assertEqual(policy["kit"], candidate["kit"])
            self.assertEqual(policy["locations"], candidate["locations"])
            return policy["locations"][0]["file_id"] in available and self.installed == 2

        publisher.preflight = check
        writes = self.store.writes.copy()
        git_calls = self.git.calls.copy()
        for packages in ({file_id + "-mismatch"}, {file_id}):
            available.update(packages)
            with self.assertRaisesRegex(p.Indeterminate, "preflight"):
                publisher.change(self.change_review(candidate), candidate, R2_TIME)
            self.assertEqual(self.store.writes, writes)
            self.assertEqual(self.git.calls, git_calls)
            self.assertIsNone(publisher.reservation())
            self.assertEqual(publisher.head(), first)
            self.assertEqual(len(self.signed), 1)
        self.installed = 2
        original_sign = publisher.sign_policy

        def environment_changes(policy):
            batch = original_sign(policy)
            available.remove(file_id)
            return batch

        publisher.sign_policy = environment_changes
        with self.assertRaisesRegex(p.Indeterminate, "preflight"):
            publisher.change(self.change_review(candidate), candidate, R2_TIME)
        self.assertEqual(self.store.writes, writes)
        self.assertEqual(publisher.reservation()["revision"], 2)
        available.add(file_id)
        reopened = self.open()
        reopened.preflight = check
        # A package can disappear while the versioned objects are being staged.
        original = self.store.get(p.TIMESTAMP)
        def until_staged(policy, now):
            return self.store.get("2.snapshot.json") is None
        reopened.preflight = until_staged
        with self.assertRaisesRegex(p.Indeterminate, "preflight"):
            reopened.resume(R2_TIME)
        self.assertEqual(self.store.get(p.TIMESTAMP), original)
        reopened.preflight = check
        self.assertEqual(reopened.resume(R2_TIME), candidate)
        self.assertEqual(len(self.signed), 2)

    def test_release_preflight_and_approval_precede_public_writes(self):
        publisher = self.open(preflight=False)
        first, args, kwargs = self.release_inputs(publisher)
        with self.assertRaisesRegex(p.Indeterminate, "preflight unavailable"):
            publisher.release(*args, **kwargs)
        self.assertFalse(publisher.intent_log.exists())
        self.assertEqual(self.git.calls, [])
        self.assertEqual(self.signed, [])
        publisher = self.open()
        with self.assertRaisesRegex(p.PublicationError, "release differs from preview"):
            publisher.release(*args, **dict(kwargs, locations=[dict(first["locations"][0],
                                                                   file_id="other-id")]))
        self.assertEqual(self.git.calls, [])
        self.deadline = records.START + 3600
        with self.assertRaisesRegex(p.PublicationError, "signed deadline.*fresh review"):
            publisher.release(*args, **kwargs)
        self.assertIsNone(publisher.reservation())
        self.assertIsNone(self.git.draft_entry)
        self.assertEqual(self.store.writes, [])

    def test_tag_intent_survives_signer_failure_and_rejects_unrelated_release(self):
        publisher = self.open()
        _, args, kwargs = self.release_inputs(publisher)
        review, ci, git, now = args
        bad_ci = p.CIResult(ci.project, ci.commit, frozenset())
        with self.assertRaisesRegex(p.PublicationError, "required CI"):
            publisher.release(review, bad_ci, git, now, **kwargs)
        self.assertFalse(publisher.intent_log.exists())
        with mock.patch.object(publisher, "sign_policy", side_effect=OSError("offline signer")):
            with self.assertRaisesRegex(OSError, "offline signer"):
                publisher.release(*args, **kwargs)
        self.assertIsNone(publisher.reservation())
        self.assertIsNone(self.git.draft_entry)
        self.assertEqual(self.store.writes, [])
        reopened = self.open()
        with self.assertRaisesRegex(p.Indeterminate, "unresolved release intent"):
            reopened.preview_renewal(now + 1, now + self.profile["lifetime"])
        wrong = p.Review(self.project, 1, 0, now + 1, review.request.version, "f" * 40)
        with self.assertRaisesRegex(p.Indeterminate, "differs from unresolved release intent"):
            reopened.preview_release(wrong, now + self.profile["lifetime"],
                                     kit=kwargs["kit"], locations=kwargs["locations"])
        first, retry_args, retry_kwargs = self.release_inputs(reopened, now + 1)
        self.assertEqual(reopened.release(*retry_args, **retry_kwargs), first)
        self.assertEqual(self.git.public_entry, first["releases"][0])

    def test_clock_survives_expired_resume_and_active_after_restart(self):
        publisher = self.interrupted()
        second, _ = self.signed[-1]
        self.store.complete_in_flight(p.TIMESTAMP)
        expiry = second["expires"]
        with self.assertRaisesRegex(p.StalledReservation, "expired reserved R2"):
            publisher.resume(expiry)
        restarted = self.open()
        with self.assertRaisesRegex(p.PublicationError, "clock regressed"):
            restarted.resume(expiry - 1)
        self.assertEqual(restarted.reconcile(expiry, self.archive), second)
        successor = self.renew(restarted, 2, expiry)
        self.assertIsNone(restarted.active(successor["expires"]))
        with self.assertRaisesRegex(p.PublicationError, "clock regressed"):
            self.open().active(successor["expires"] - 1)

    def test_expired_partial_batch_stays_reserved_without_publication_proof(self):
        publisher = self.open()
        first = self.first(publisher)
        original_timestamp = self.store.get(p.TIMESTAMP)
        self.store.fault_once(p.TIMESTAMP, "before-commit")
        with self.assertRaisesRegex(p.Indeterminate, "unconfirmed"):
            self.renew(publisher, 1, R2_TIME)
        second, batch = self.signed[-1]
        self.assertEqual(self.store.get("2.snapshot.json"), batch["2.snapshot.json"])
        self.assertEqual(self.store.get(p.TIMESTAMP), original_timestamp)
        self.assertFalse(self.store.in_flight(p.TIMESTAMP))
        writes = self.store.writes.copy()
        restarted = self.open()
        expiry = second["expires"]
        for action in (lambda: restarted.resume(expiry),
                       lambda: restarted.reconcile(expiry, self.archive),
                       lambda: self.renew(restarted, 1, expiry)):
            with self.assertRaisesRegex(p.StalledReservation, "independently confirmed exact archive"):
                action()
        self.assertEqual(restarted.reservation()["policy_digest"], c.digest(c.encode(second)))
        self.assertEqual(restarted.head(), first)
        self.assertEqual(self.store.writes, writes)
        self.assertEqual(len(self.signed), 2)
        self.assertIn("expired reserved R2", c.decode(restarted.diagnostic.read_bytes())["reason"])

    def test_late_independent_withdrawal_stays_latched(self):
        publisher = self.open()
        self.first(publisher)
        deadline = R2_TIME + 1
        self.deadline = deadline
        clock = [R2_TIME]
        publisher.clock = lambda: clock[0]

        def delayed_withdrawal(raw, issued):
            clock[0] = deadline
            return observer.Reply(self.peer, c.encode(dict(
                kind="receipt-v1", **publisher.scope, observer=self.peer.name,
                challenge=c.decode(raw)["challenge"], observed=issued,
                revision=None, policy=None, deadline=None, dns=["check", "check"],
                dns_sha384=[None, None], stop="valid", stop_sha384=records.H(self.authority.stop),
            )))

        publisher.observe = delayed_withdrawal
        with self.assertRaisesRegex(p.Indeterminate, "withdrawal"):
            self.renew(publisher, 1, R2_TIME)
        restarted = self.open()
        self.assertEqual(restarted.gate.incident()["stop"], "valid")
        with self.assertRaisesRegex(p.Indeterminate, "withdrawal"):
            restarted.resume(deadline - 1)
        self.assertEqual(restarted.reservation()["revision"], 2)
        self.assertEqual(restarted.head()["revision"], 1)
