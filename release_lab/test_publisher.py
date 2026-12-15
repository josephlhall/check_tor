"""Supervised operator fault tests with synthetic CI, Git and host inputs."""

import json
import sqlite3
from unittest import mock
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from release_lab.contract import digest, encode
from release_lab.publisher import (
    Alert, CIResult, EmergencyStop, Indeterminate, MemoryStore, PublicationError,
    Publisher, Renewal, Review, TIMESTAMP, inspect_expiry,
)

HOUR = 3600
WEEK = 7 * 24 * HOUR
LIFETIME = 9 * 24 * HOUR
START = 1_800_000_000
COMMIT = "a" * 40
ENTRY = {
    "version": "v1.0.0", "commit": COMMIT, "tag": "b" * 40,
    "signer": "ssh-mldsa44-ed25519 YQ==",
}


class FixtureGit:
    def __init__(self):
        self.calls = []
        self.entry = ENTRY.copy()
        self.draft_entry = None
        self.public_entry = None
        self.mismatch_on = None

    def sign(self, commit):
        self.calls.append(("sign", commit))
        return self.entry.copy()

    def draft(self, entry):
        self.calls.append(("draft", entry["tag"]))
        if self.draft_entry is not None and self.draft_entry != entry:
            raise PublicationError("ref already occupied")
        self.draft_entry = entry.copy()

    def publish(self, entry):
        self.calls.append(("publish", entry["tag"]))
        if self.public_entry is not None and self.public_entry != entry:
            raise PublicationError("release already occupied")
        self.public_entry = entry.copy()

    def verify(self, entry, phase):
        self.calls.append(("verify", phase))
        sources = {"local": self.entry, "remote": self.draft_entry, "post": self.public_entry}
        if phase == self.mismatch_on or sources[phase] != entry:
            raise PublicationError("tag or commit mismatch")


class ObservedStore(MemoryStore):
    def __init__(self):
        super().__init__()
        self.writes = []

    def put_metadata(self, name, body):
        self.writes.append(name)
        super().put_metadata(name, body)


class PublisherTest(unittest.TestCase):
    def setUp(self):
        work = self.enterContext(tempfile.TemporaryDirectory())
        self.ledger = Path(work) / "publish.db"
        self.profile = {
            "project": "fixture",
            "generation": 1,
            "signers": [ENTRY["signer"]],
            "lifetime": LIFETIME,
            "jobs": ["Linux", "macOS"],
        }
        self.signed = []
        self.store = ObservedStore()
        self.git = FixtureGit()
        self.p = self.open_publisher()
        self.review = Review("fixture", 1, 0, START, "v1.0.0", COMMIT)
        self.ci = CIResult("fixture", COMMIT, frozenset({"Linux", "macOS"}))

    def sign_policy(self, revision, policy, now):
        """Deterministic format for publisher control tests, unrelated to TUF."""
        self.signed.append((revision, policy, now))
        return {TIMESTAMP: f"time {revision}".encode(),
                f"{revision}.snapshot.json": f"snap {revision}".encode(),
                f"{revision}.targets.json": f"targets {revision}".encode(),
                digest(policy) + ".policy": policy}

    def open_publisher(self):
        return Publisher(self.ledger, self.profile, self.store, self.sign_policy)

    def publish(self):
        active = self.p.release(self.review, self.ci, self.git, START)
        self.assertEqual(active, self.p.active())
        return active

    def renew(self, at, previous=1):
        return self.p.renew(Renewal("fixture", 1, previous, at), at)

    def stop(self):
        def authenticate(notice):
            if notice != b"fixture generation 1 stop":
                raise PublicationError("invalid stop")
            return True
        return EmergencyStop(self.ledger, self.profile, self.store, authenticate)

    def test_ci_gates_and_independent_review(self):
        for ci in (CIResult("other", COMMIT, self.ci.successful_jobs),
                   CIResult("fixture", "c" * 40, self.ci.successful_jobs),
                   CIResult("fixture", COMMIT, frozenset({"Linux"}))):
            with self.subTest(ci=ci), self.assertRaisesRegex(PublicationError, "CI"):
                self.p.release(self.review, ci, self.git, START)
        with self.assertRaisesRegex(PublicationError, "current time"):
            self.p.release(self.review, self.ci, self.git, START - 1)
        foreign = Review("other", 1, 0, START, "v1.0.0", COMMIT)
        with self.assertRaisesRegex(PublicationError, "match project"):
            self.p.release(foreign, self.ci, self.git, START)
        self.assertEqual(self.git.calls, [])
        self.assertEqual(self.signed, [])

    def test_exact_git_approval_and_remote_verification(self):
        self.git.entry = dict(ENTRY, version="v1.0.1")
        with self.assertRaisesRegex(PublicationError, "does not match"):
            self.publish()
        self.assertEqual(self.store.writes, [])
        self.git.entry = ENTRY.copy()
        self.git.mismatch_on = "remote"
        with self.assertRaisesRegex(PublicationError, "mismatch"):
            self.publish()
        self.assertEqual(self.store.writes, [])
        self.git.mismatch_on = None
        active = self.open_publisher().resume(START, self.git)
        self.assertEqual(active["releases"], [ENTRY])
        self.assertEqual([phase for call, phase in self.git.calls if call == "verify"],
                         ["local", "local", "remote", "local", "remote", "post"])
        self.assertEqual(self.git.public_entry, ENTRY)
        self.assertEqual(self.store.writes[-1], TIMESTAMP)

    def test_weekly_approval_and_missed_expiry(self):
        initial = self.publish()
        on_tuesday = self.renew(START + WEEK)
        self.assertEqual(on_tuesday["approved"], START + WEEK)
        self.assertEqual(on_tuesday["expires"] - initial["expires"], WEEK)
        self.assertEqual(on_tuesday["expires"] - (START + 2 * WEEK), 48 * HOUR)
        after_missed_week = self.renew(START + 3 * WEEK, 2)
        self.assertEqual(after_missed_week["approved"] - on_tuesday["expires"], 5 * 24 * HOUR)
        self.assertEqual(after_missed_week["releases"], initial["releases"])
        self.assertEqual(after_missed_week["denied"], initial["denied"])
        self.assertEqual(after_missed_week["expires"] - after_missed_week["approved"], LIFETIME)

    def test_no_unsigned_time_extension_or_version_replacement(self):
        self.publish()
        later = START + WEEK
        with self.assertRaisesRegex(PublicationError, "current time"):
            self.p.renew(Renewal("fixture", 1, 1, later + 1), later)
        with self.assertRaisesRegex(PublicationError, "predecessor"):
            self.renew(later, 0)
        with self.assertRaisesRegex(PublicationError, "time|regressed"):
            self.renew(START - 1)
        with self.assertRaisesRegex(PublicationError, "already issued"):
            self.p.release(Review("fixture", 1, 1, later, "v1.0.0", COMMIT),
                           self.ci, self.git, later)
        with self.assertRaisesRegex(PublicationError, "different profile"):
            Publisher(self.ledger, dict(self.profile, project="other"),
                      self.store, self.sign_policy)
        self.assertEqual(len(self.signed), 1)

    def test_lost_acknowledgment_and_partial_upload_resume(self):
        self.publish()
        self.store.fault_once("2.targets.json", "in-flight")
        later = START + WEEK
        with self.assertRaises(Indeterminate):
            self.renew(later)
        self.assertEqual(self.store.get(TIMESTAMP), b"time 1")
        with self.assertRaises(Indeterminate):
            self.renew(later)
        self.assertEqual(len(self.signed), 2)
        with self.assertRaises(Indeterminate):
            self.open_publisher().resume(later)
        self.store.complete_in_flight("2.targets.json")
        self.store.fault_once(TIMESTAMP, "lost-response")
        self.assertEqual(self.open_publisher().resume(later)["revision"], 2)
        self.assertEqual(self.store.get(TIMESTAMP), b"time 2")
        self.assertEqual(len(self.signed), 2)

    def test_busy_ledger_blocks_approval_until_reconciled(self):
        holder = sqlite3.connect(self.ledger)
        connect = sqlite3.connect
        try:
            holder.execute("BEGIN IMMEDIATE")
            # Exercise a real competing writer without the default five-second wait.
            with mock.patch.object(sqlite3, "connect",
                                   lambda *a, **kw: connect(*a, timeout=0, **kw)):
                with self.assertRaisesRegex(Indeterminate, "ledger busy"):
                    self.publish()
            self.assertEqual(self.git.calls, [])
        finally:
            holder.close()
        self.publish()

    def test_two_publishers_cannot_reserve_the_same_revision(self):
        self.publish()
        ready = threading.Event()
        unblock = threading.Event()
        later = START + WEEK

        def pause_while_signing(revision, policy, now):
            ready.set()
            if not unblock.wait(3):
                raise RuntimeError("test did not release signing")
            return self.sign_policy(revision, policy, now)

        left = Publisher(self.ledger, self.profile, self.store, pause_while_signing)
        right = self.open_publisher()
        review = Renewal("fixture", 1, 1, later)
        with ThreadPoolExecutor(max_workers=2) as executor:
            first = executor.submit(left.renew, review, later)
            try:
                self.assertTrue(ready.wait(3))
                second = executor.submit(right.renew, review, later)
            finally:
                unblock.set()
            self.assertEqual(first.result()["revision"], 2)
            with self.assertRaises(PublicationError):
                second.result()
        self.assertEqual([revision for revision, _, _ in self.signed], [1, 2])

    def test_post_publish_verification_failure_requires_reconciliation(self):
        self.git.mismatch_on = "post"
        with self.assertRaisesRegex(PublicationError, "mismatch"):
            self.publish()
        self.assertIsNone(self.p.active())
        writes = list(self.store.writes)
        self.git.mismatch_on = None
        self.assertEqual(self.open_publisher().resume(START, self.git)["revision"], 1)
        self.assertEqual(self.store.writes, writes)
        self.assertEqual(len(self.signed), 1)

    def test_tuesday_civil_time_transitions_preserve_elapsed_lifetime(self):
        zone = ZoneInfo("America/New_York")
        spring = datetime(2027, 3, 9, 10, tzinfo=zone)
        fall = datetime(2027, 11, 2, 10, tzinfo=zone)
        for week, hours_remaining in [(spring, 49), (fall, 47)]:
            with self.subTest(week=week):
                ledger = self.ledger.with_name(f"cadence-{week.month}.db")
                pub = Publisher(ledger, self.profile, MemoryStore(), self.sign_policy)
                now = int(week.timestamp())
                due = int((week + timedelta(days=7)).timestamp())
                review = Review("fixture", 1, 0, now, "v1.0.0", COMMIT)
                active = pub.release(review, self.ci, FixtureGit(), now)
                self.assertEqual(active["expires"] - due, hours_remaining * HOUR)
                self.assertEqual(active["expires"] - now, LIFETIME)
                utc_due = week.astimezone(timezone.utc) + timedelta(days=7)
                self.assertEqual(active["expires"] - int(utc_due.timestamp()), 48 * HOUR)

    def test_conflicting_versioned_object_stops_before_timestamp(self):
        self.publish()
        self.store.put_metadata("2.snapshot.json", b"foreign")
        with self.assertRaisesRegex(PublicationError, "conflicting bytes"):
            self.renew(START + WEEK)
        self.assertEqual(self.store.get(TIMESTAMP), b"time 1")
        self.assertEqual(self.p.active()["revision"], 1)

    def test_halt_then_in_flight_renewal_completes(self):
        self.publish()
        later = START + WEEK
        self.store.fault_once(TIMESTAMP, "in-flight")
        with self.assertRaises(Indeterminate):
            self.renew(later)
        notice = b"fixture generation 1 stop"
        self.stop().activate(notice)
        self.store.complete_in_flight(TIMESTAMP)
        self.stop().activate(notice)
        self.assertEqual(self.store.get(TIMESTAMP), b"time 2")
        self.assertEqual(self.store.read_halt(1), notice)
        with self.assertRaisesRegex(PublicationError, "stopped"):
            self.open_publisher().resume(later)
        with self.assertRaisesRegex(PublicationError, "ordinary writer"):
            self.store.put_metadata("halt-gen-1.json", b"clear")

    def test_ambiguous_stop_verification_is_rejected(self):
        for result in (None, 0, False):
            stop = EmergencyStop(self.ledger, self.profile, self.store, lambda raw: result)
            with self.subTest(result=result), self.assertRaisesRegex(PublicationError, "invalid stop"):
                stop.activate(b"unverified")
        self.assertIsNone(self.store.read_halt(1))
        self.publish()

    def test_publisher_remembers_stop_from_an_independent_ledger(self):
        self._independent_stop(interrupt=False)

    def test_publisher_interrupted_after_authenticating_public_stop(self):
        self._independent_stop(interrupt=True)

    def _independent_stop(self, interrupt):
        from . import contract
        from .contract import authenticate
        from .fixtures import Authority

        tools = dict(verifier="0"*64, ssh="1"*64, instructions="2"*64)
        authority = Authority("fixture", [ENTRY["signer"]], tools, jobs=self.profile["jobs"])
        profile = authority.profile
        path = self.ledger.with_name("ordinary.db")

        def open_writer():
            return Publisher(path, profile, self.store, self.sign_policy)

        writer = open_writer()
        writer.release(self.review, self.ci, self.git, START)
        due = START + WEEK
        renewal = Renewal("fixture", 1, 1, due)
        # Unauthenticated mirror bytes refuse this attempt only.
        with mock.patch.object(self.store, "read_halt", return_value=b"invalid"):
            with self.assertRaisesRegex(ValueError, "invalid encoding"):
                writer.renew(renewal, due)
        self.assertEqual(open_writer().resume(due)["revision"], 1)
        independent = EmergencyStop(self.ledger.with_name("emergency.db"), profile, self.store,
                                    lambda raw: bool(authenticate(raw, profile, "stop")))
        independent.activate(authority.stop)
        if interrupt:
            def interrupt_after_authentication(*args):
                authenticate(*args)
                raise InterruptedError("after authentication")

            with mock.patch.object(contract, "authenticate", interrupt_after_authentication):
                with self.assertRaisesRegex(InterruptedError, "after authentication"):
                    writer.renew(renewal, due)
        else:
            with self.assertRaisesRegex(PublicationError, "stopped"):
                writer.renew(renewal, due)
        # Simulate a restart and a mirror suppressing the previously seen notice.
        with mock.patch.object(self.store, "read_halt", return_value=None):
            with self.assertRaisesRegex(PublicationError, "stopped"):
                open_writer().renew(renewal, due)
        self.assertEqual(len(self.signed), 1)
        self.assertEqual(self.store.get(TIMESTAMP), b"time 1")

    def test_unconfirmed_halt_then_reconcile_lost_acknowledgment(self):
        self.publish()
        self.renew(START + WEEK)
        notice = b"fixture generation 1 stop"
        self.store.online = False
        with self.assertRaises(Indeterminate):
            self.stop().activate(notice)
        self.store.online = True
        self.assertIsNone(self.store.read_halt(1))
        with self.assertRaisesRegex(PublicationError, "stopped"):
            self.renew(START + 2 * WEEK, 2)
        self.store.fault_once(1, "lost-response")
        self.stop().activate(notice)
        self.assertEqual(self.store.read_halt(1), notice)

    def test_independent_alerts_track_earliest_deadline(self):
        p = self.publish()
        due = START + WEEK
        active_read = lambda: (p, (START + LIFETIME + HOUR,))
        self.assertEqual(inspect_expiry(active_read, due - 1, due),
                         Alert("healthy", START + LIFETIME))
        self.assertEqual(inspect_expiry(active_read, due, due).state, "missed")
        early_read = lambda: (p, (due + HOUR, START + LIFETIME))
        self.assertEqual(inspect_expiry(early_read, due, due), Alert("urgent", due + HOUR))
        self.assertEqual(inspect_expiry(early_read, due + HOUR, due).state, "expired")
        latest = self.renew(due)
        self.assertEqual(inspect_expiry(lambda: (latest, ()), due, due).state, "healthy")

        def unavailable():
            raise OSError("simulated unavailable read")
        self.assertEqual(inspect_expiry(unavailable, due, due), Alert("unverified", None))

    def test_recovery_seed_is_explicit_and_renewal_preserves_denial(self):
        previous = self.publish()
        replacement_profile = dict(self.profile, generation=2)
        replacement = dict(previous, generation=2, denied=["v1.0.0"])
        clean_store = MemoryStore()
        ledger = self.ledger.with_name("replacement.db")
        issue = lambda **kwargs: Publisher(ledger, replacement_profile, clean_store,
                                           self.sign_policy, **kwargs)
        with self.assertRaisesRegex(PublicationError, "independent recovery is required"):
            issue()
        with self.assertRaisesRegex(PublicationError, "is missing"):
            issue(recovery_policy=replacement)
        for name, data in self.sign_policy(1, encode(replacement), START).items():
            clean_store.put_metadata(name, data)
        resumed = issue(recovery_policy=replacement)
        self.assertEqual(resumed.active(), replacement)
        self.assertEqual(issue().active(), replacement)
        with self.assertRaisesRegex(PublicationError, "conflicting recovery policy"):
            issue(recovery_policy=dict(replacement, denied=[]))
        later = START + WEEK
        renewed = resumed.renew(Renewal("fixture", 2, 1, later), later)
        self.assertEqual(renewed["releases"], [ENTRY])
        self.assertEqual(renewed["denied"], ["v1.0.0"])

    def test_stored_fixture_policy_matches_bytes_passed_to_signer(self):
        p = self.publish()
        _, body, _ = self.signed[0]
        self.assertEqual(json.loads(body), p)
        self.assertEqual(self.store.get(digest(body) + ".policy"), body)


if __name__ == "__main__":
    unittest.main()
