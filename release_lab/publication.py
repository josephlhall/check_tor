"""Candidate 02 supervised publication and historical reconciliation."""

from __future__ import annotations

import sqlite3
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace

from . import bolt, contract as c, incidents, journal, numbered as numbered_records, records
from .private_history import History, HistoryError, Unavailable
from .publisher import (
    TIMESTAMP, CIResult, EmergencyStop, Indeterminate, MemoryStore, PublicationError,
    Renewal, Review, _check_release_ci, _serialized, _sign_reviewed_tag, _stop_signal,
)

__all__ = [
    "Approval", "CIResult", "Change", "Continuity", "EmergencyStop", "HistoricalEvidence",
    "Indeterminate", "MemoryStore", "NumberedPublication", "PendingLedger", "PendingStatus", "PublicationError",
    "Publisher", "Renewal", "Review", "StalledReservation", "TIMESTAMP",
]

_CHANGES = ("releases", "denied", "kit", "locations")
_PENDING, _CONFIRMED, _HISTORY = 0, 1, 2


@dataclass(frozen=True)
class Approval:
    """One human decision, frozen independently of mutable display inputs."""

    request: Review | Renewal
    preview: bytes
    approved_at: int | None = None

    @classmethod
    def confirm(cls, request, displayed, *, approved_at=None):
        """Freeze the display and, when supplied, the time of the human decision."""
        return cls(request, c.encode(displayed), approved_at)


@dataclass(frozen=True)
class Change:
    project: str
    generation: int
    expected_revision: int
    approved_at: int
    policy_digest: str
    deadline: int


class StalledReservation(Indeterminate):
    """An expired reservation needs affirmative historical settlement evidence."""


class RetryablePublication(Indeterminate):
    """A numbered upload or independent exchange can be attempted again."""


@dataclass(frozen=True)
class HistoricalEvidence:
    """Separate archive and anonymous readback, plus resolved transport evidence.

    An empty tuple reports known settlement. None signifies unknown settlement.
    The lab's MemoryStore can model this fact, which a real provider must establish.
    """

    policy: bytes
    archived_objects: dict[str, bytes]
    public_objects: dict[str, bytes]
    outstanding: tuple[str, ...] | None


class Continuity:
    """Monotonic checkpoint held independently from the publisher and its backups.

    Commission only once under independently established fresh generation
    authority. A mismatch after interruption or restoration blocks routine
    work. The caller must use supervised recovery to resolve it.
    """

    def __init__(self, path: Path):
        self.path = Path(path)

    @classmethod
    def initialize(cls, path: Path, profile: dict):
        witness = cls(path)
        try:
            witness.path.touch(mode=0o600, exist_ok=False)
        except FileExistsError:
            raise PublicationError("publication continuity is already initialized") from None
        with _serialized(witness.path) as db:
            db.execute("CREATE TABLE witness (id INT PRIMARY KEY CHECK (id=1), scope BLOB NOT NULL, "
                       "fingerprint TEXT, time INT NOT NULL, stopped INT NOT NULL, stop_digest TEXT)")
            db.execute("INSERT INTO witness VALUES (1, ?, NULL, 0, 0, NULL)",
                       (c.encode(records.scope(profile)),))
        return witness

    def _access(self, scope, *, expected=None, compare=False, update=None, time=None, stop=0,
                stop_digest=None, report=False):
        if not self.path.is_file() or self.path.is_symlink():
            raise Indeterminate("publication continuity unavailable; supervised recovery required")
        try:
            with _serialized(self.path) as db:
                saved = db.execute("SELECT scope, fingerprint, time, stopped, stop_digest "
                                   "FROM witness WHERE id=1").fetchone()
                if saved is None or saved[0] != c.encode(scope):
                    raise Indeterminate("publication continuity identity mismatch")
                if stop:
                    if stop_digest is not None and saved[4] not in (None, stop_digest):
                        raise PublicationError("conflicting independently retained stop bytes")
                    db.execute("UPDATE witness SET stopped=MAX(stopped, ?), "
                               "stop_digest=COALESCE(stop_digest, ?) WHERE id=1", (stop, stop_digest))
                    return
                if saved[3] == 1:
                    raise Indeterminate("publication continuity stopped; supervised recovery required")
                if saved[3] == 2 and not report:
                    raise PublicationError("generation stopped")
                if compare and saved[1] != expected:
                    raise Indeterminate("publication continuity mismatch; supervised recovery required")
                if time is not None:
                    if time < saved[2]:
                        raise PublicationError("publisher clock regressed")
                    if time > saved[2]:
                        db.execute("UPDATE witness SET time=? WHERE id=1", (time,))
                if update is not None:
                    db.execute("UPDATE witness SET fingerprint=? WHERE id=1", (update,))
                return saved[2]
        except (sqlite3.Error, OSError):
            raise Indeterminate("publication continuity unavailable; supervised recovery required") from None

    def check(self, scope, fingerprint, *, report=False):
        return self._access(scope, expected=fingerprint, compare=True, report=report)

    def advance(self, scope, before, after):
        self._access(scope, expected=before, compare=True, update=after)

    def advance_time(self, scope, now):
        self._access(scope, time=now)

    def archive_creation(self, revision, raw, *, reserve=False):
        # Record permission in the independent witness only after the private
        # manifest exists. Consume before creating bytes. A crash in between
        # requires supervision, as does an archive disappearing after use.
        with _serialized(self.path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS archive_creation "
                       "(revision INTEGER PRIMARY KEY, policy TEXT, attempted INTEGER)")
            if reserve:
                db.execute("INSERT INTO archive_creation VALUES (?, ?, 0)",
                           (revision, records.H(raw)))
            else:
                row = db.execute("UPDATE archive_creation SET attempted=1 WHERE revision=? "
                                 "AND policy=? AND attempted=0", (revision, records.H(raw)))
                if row.rowcount != 1:
                    raise Indeterminate("missing independent archive; supervised recovery required")

    def mark_restored(self, profile):
        """Latch known loss, restoration or suspicion before any routine retry."""
        self._access(records.scope(profile), stop=1)

    def retire(self, profile, expected_sha384):
        """Retain the signed notice fingerprint outside the publisher's rollback domain."""
        c.matches(expected_sha384, records.SHA384, "stop fingerprint")
        self._access(records.scope(profile), stop=2, stop_digest=expected_sha384)


@dataclass(frozen=True)
class NumberedPublication:
    reader: object
    writer: object
    continuity: Continuity
    settlement: Callable[[tuple[str, ...]], tuple[str, ...] | None] | None = None
    history: History | None = field(kw_only=True)
    preserve: Callable[[int, bytes, dict[str, bytes], bytes, object, bytes | None], None] | None = field(default=None, kw_only=True)


@dataclass(frozen=True)
class PendingStatus:
    revision: int
    deadline: int
    expired: bool
    policy_digest: str


@dataclass(frozen=True)
class PendingLedger:
    """Open existing status without initializing publication or restarting the SSH gate."""

    path: Path
    scope: dict
    continuity: Continuity

    def pending_status(self, now):
        c.integer(now)
        if not self.path.is_file() or self.path.is_symlink():
            raise Indeterminate("publisher ledger missing")
        try:
            return self._status(now)
        except sqlite3.Error:
            raise Indeterminate("publisher ledger unreadable") from None

    def _status(self, now):
        db = sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True)
        try:
            db.execute("BEGIN")
            identity = db.execute("SELECT profile FROM identity WHERE id=1").fetchone()
            if identity is None or records.scope(c.decode(identity[0])) != self.scope:
                raise Indeterminate("wrong publisher ledger")
            floor = self.continuity.check(self.scope, Publisher._fingerprint(db), report=True)
            marker = self.path.with_name(self.path.name + ".claim")
            if marker.exists():
                intent = c.decode(marker.read_bytes())
                c.integer(intent.get("revision"))
                if (intent.get("scope") != self.scope or not db.execute(
                        "SELECT 1 FROM decisions WHERE revision=?", (intent.get("revision"),)).fetchone()):
                    raise Indeterminate("unresolved publication claim")
            return Publisher._pending(db, now, floor)
        finally:
            db.close()


class Publisher:
    """Preserve reservations through publication and reconcile expiry as history."""

    def __init__(self, path: Path, profile: dict, anchor: bytes, store: MemoryStore,
                 sign_policy, gate, observe, evidence, *, clock=None, preflight=None,
                 numbered: NumberedPublication | None = None, coverage=None):
        self.path, self.anchor, self.store = path, anchor, store
        self.sign_policy, self.gate, self.observe = sign_policy, gate, observe
        self.evidence, self.clock, self.preflight = evidence, clock, preflight
        self.profile = records.profile(c.encode(profile), records.scope(profile)["profile"],
                                       profile["project"], anchor)
        self.scope = records.scope(self.profile)
        self.numbered = numbered
        self.coverage = coverage
        if numbered is not None and (self.path.resolve() == numbered.continuity.path.resolve()
                                     or store is not None):
            raise PublicationError("numbered publication requires a separate continuity store and scoped I/O")
        self.intent_log = path.with_name(path.name + ".release-intent")
        self.promotion_log = path.with_name(path.name + ".promotion-intent")
        self.time_log = path.with_name(path.name + ".time")
        self.diagnostic = path.with_name(path.name + ".diagnostic")
        with _serialized(path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS identity (id INT PRIMARY KEY CHECK (id=1), "
                       "profile BLOB NOT NULL)")
            db.execute("INSERT OR IGNORE INTO identity VALUES (1, ?)", (c.encode(profile),))
            if db.execute("SELECT profile FROM identity").fetchone()[0] != c.encode(profile):
                raise PublicationError("publication ledger belongs to a different profile")
            db.execute("CREATE TABLE IF NOT EXISTS decisions "
                       "(revision INT PRIMARY KEY, policy BLOB NOT NULL, "
                       "release BLOB, deadline INT NOT NULL, status INT NOT NULL, "
                       "review BLOB NOT NULL, observation BLOB)")
            db.execute("CREATE TABLE IF NOT EXISTS batch (revision INT, name TEXT, contents BLOB, "
                       "PRIMARY KEY (revision, name))")
            self._check_continuity(db, report=True)
            self._history = numbered.history if numbered is not None else None
            self.history_id = self._history.identity if self._history is not None else None
            if self._history is not None and (not self.history_id or self._history.scope != self.scope):
                raise Indeterminate("private history scope mismatch")
            self._pin_history(db)
            self._pin_coverage(db)
            self._policy(self._row(db, _PENDING))
            self._policy(self._row(db, _CONFIRMED))
            if numbered is not None:
                with _serialized(numbered.continuity.path) as witness:
                    self._pin_history(witness)
                    self._pin_coverage(witness)

    def _pin_coverage(self, db):
        # A legacy deployment can add an independent prefix once. Subsequent
        # operation cannot turn off enforcement or choose a different prefix.
        db.execute("CREATE TABLE IF NOT EXISTS coverage_pin "
                   "(id INT PRIMARY KEY CHECK (id=1), prefix BLOB NOT NULL)")
        if self.coverage is not None:
            for pin in self.coverage:
                c.matches(pin, r"[0-9a-f]{96}", "frozen legacy tuple hash")
            db.execute("INSERT OR IGNORE INTO coverage_pin VALUES (1, ?)",
                       (c.encode(list(self.coverage)),))
        saved = db.execute("SELECT prefix FROM coverage_pin WHERE id=1").fetchone()
        if saved is not None and (self.coverage is None or saved[0] != c.encode(list(self.coverage))):
            raise Indeterminate("frozen legacy coverage changed")

    @property
    def history(self):
        current = self.numbered.history if self.numbered is not None else None
        if current is not self._history:
            raise Indeterminate("private history configuration changed")
        return current

    def _pin_history(self, db):
        # Pin even the legacy fixture mode. Reopening a protected journal
        # without its adapter must never turn off enforcement.
        db.execute("CREATE TABLE IF NOT EXISTS history_pin (id INT PRIMARY KEY CHECK (id=1), store TEXT)")
        db.execute("INSERT OR IGNORE INTO history_pin VALUES (1, ?)", (self.history_id,))
        if db.execute("SELECT store FROM history_pin WHERE id=1").fetchone() != (self.history_id,):
            raise Indeterminate("private history configuration changed")

    def _private(self, method, *args):
        try:
            if self.history.scope != self.scope or self.history.identity != self.history_id:
                raise HistoryError("changed identity")
            method(*args)
        except Unavailable as exc:
            raise Indeterminate("private history unavailable") from exc
        except HistoryError as exc:
            # This survives rollback of the publication transaction. A
            # subsequent empty emergency listing cannot clear an incident.
            self.numbered.continuity.mark_restored(self.profile)
            raise Indeterminate("private history requires supervised recovery") from exc

    def _quiet(self):
        if self.history is not None:
            self._private(self.history.quiet)

    def _claim(self, review):
        return c.encode(dict(scope=self.scope, revision=review["revision"],
                             previous=review["previous_policy"], operation=review["operation"],
                             intent=records.H(c.encode(review))))

    def _manifest(self, db, revision, raw, claim):
        parts = self._batch(db, revision)
        return c.encode(dict(claim=records.H(claim), policy=records.H(raw),
                             objects={name: records.H(body) for name, body in parts.items()}))

    def _compare_history(self, db, extra=None):
        if self.history is None:
            return
        expected = {}
        for revision, raw, review in db.execute("SELECT revision, policy, review FROM decisions"):
            summary = c.decode(review)
            if summary["operation"] == "release":
                # Reconstruct the approved preview without copying its large
                # kit and location fields into the journal a second time.
                checked = summary["release_review"]
                ci = (CIResult(checked["ci_project"], checked["ci_commit"],
                               frozenset(checked["successful_jobs"]))
                      if checked.get("ci_displayed") else None)
                preview = self._release_preview(SimpleNamespace(**checked), c.decode(raw),
                                                summary["deadline"], ci,
                                                digest=checked.get("bolt_digest"),
                                                signer=checked.get("signer"),
                                                hosting=checked.get("hosting"))
                if "confirmed_at" in summary:
                    preview["confirmed_at"] = summary["confirmed_at"]
                summary = preview
            claim = self._claim(summary)
            expected[revision, "claim"] = claim
            expected[revision, "batch"] = self._manifest(db, revision, raw, claim)
        if extra is not None:
            revision, claim = extra
            expected[revision, "claim"] = claim
        self._private(self.history.check, expected)

    def _reserve_claim(self, db, review):
        if self.history is not None:
            revision, claim = review["revision"], self._claim(review)
            if self.numbered.preserve is not None:
                # A process can die between the private claim and the SQLite
                # commit. The independent timer must still report pending work.
                journal.save(self.path.with_name(self.path.name + ".claim"), review)
            self._private(self.history.append, revision, "claim", claim)
            self._compare_history(db, (revision, claim))

    def _record_batch(self, revision, raw, review):
        # Publish the digest only after SQLite has committed the exact
        # signed bytes. Failure leaves a pending archive, never a new signing.
        if self.history is not None:
            with _serialized(self.path) as db:
                self._check_continuity(db)
                body = self._manifest(db, revision, raw, self._claim(review))
                self._private(self.history.append, revision, "batch", body)
                if self.numbered.preserve is not None:
                    self.numbered.continuity.archive_creation(revision, raw, reserve=True)

    @staticmethod
    def _fingerprint(db):
        row = db.execute("SELECT revision, policy, release, deadline, status, review, observation "
                         "FROM decisions ORDER BY revision DESC LIMIT 1").fetchone()
        if row is None:
            return None
        revision, raw, entry, deadline, status, review, receipt = row
        measurements = {name: c.digest(body) for name, body in Publisher._batch(db, revision).items()}
        return c.digest(c.encode(dict(
            revision=revision, policy=c.digest(raw), entry=None if entry is None else c.digest(entry),
            deadline=deadline, status=status, review=c.digest(review), measurements=measurements,
            receipt=None if receipt is None else c.digest(receipt))))

    def _check_continuity(self, db, *, report=False):
        if self.numbered is None:
            return 0
        return self.numbered.continuity.check(self.scope, self._fingerprint(db), report=report)

    def _advance_continuity(self, db, before):
        if self.numbered is not None:
            # A process failure between the two database commits requires
            # supervised recovery. It must never permit slot reuse.
            self.numbered.continuity.advance(self.scope, before, self._fingerprint(db))

    def _sample(self, supplied):
        now = supplied if self.clock is None else self.clock()
        c.integer(now)
        return now

    def _remember_time(self, now):
        if self.numbered is not None:
            self.numbered.continuity.advance_time(self.scope, now)
            return now
        if self.time_log.exists():
            saved = c.decode(self.time_log.read_bytes())
            if saved["scope"] != self.scope or type(saved["time"]) is not int:
                raise PublicationError("publication time belongs to a different profile or is invalid")
            if now < saved["time"]:
                raise PublicationError("publisher clock regressed")
            if now == saved["time"]:
                return now
        # The ledger lock serializes this sidecar. Its time survives a failed
        # reservation, upload or historical check that rolls back the database.
        journal.save(self.time_log, dict(scope=self.scope, time=now))
        return now

    def _now(self, supplied):
        return self._remember_time(self._sample(supplied))

    def _start(self, supplied):
        try:
            return self._now(supplied)
        finally:
            self._check_running()

    def _check_running(self):
        if _stop_signal(self.path):
            raise PublicationError("generation stopped")
        try:
            evidence = self.evidence()
        except (OSError, ValueError):
            evidence = None
        verdict = incidents.inspect(self.path.with_name(self.path.name + ".incidents"),
                                    self.profile, evidence)
        if verdict.retired and verdict.stop_sha384 is not None and self.numbered is not None:
            self.numbered.continuity.retire(self.profile, verdict.stop_sha384)
        if verdict.retired or _stop_signal(self.path):
            raise PublicationError("generation stopped")
        if not verdict.allowed or (self.gate is not None and self.gate.incident() is not None):
            raise Indeterminate("unresolved incident or withdrawal")

    def _check_window(self, now, policy, deadline):
        if not policy["approved"] <= self._now(now) < deadline:
            raise PublicationError("reserved approval is outside its validity interval")

    @staticmethod
    def _row(db, status):
        relation = "=" if status == _PENDING else "!="
        return db.execute(f"SELECT revision, policy, release, deadline, status, review "
                          f"FROM decisions WHERE status {relation} ? "
                          "ORDER BY revision DESC LIMIT 1", (_PENDING,)).fetchone()

    def _policy(self, row):
        if row is None:
            return None
        policy = records.decode(row[1], 512000)
        records.check_coverage(policy, self.coverage)
        return policy

    def active(self, now=None):
        """Return the latest acknowledged decision, with optional live deadline filtering."""
        with _serialized(self.path) as db:
            if now is not None:
                now = self._now(now)
            latest = self._row(db, _CONFIRMED)
            if latest is None or latest[4] != _CONFIRMED:
                return None
            if now is not None and now >= latest[3]:
                return None
            return self._policy(latest)

    def head(self):
        """Read the latest accounted approval, including history."""
        with _serialized(self.path) as db:
            return self._policy(self._row(db, _CONFIRMED))

    def reservation(self):
        with _serialized(self.path) as db:
            row = self._row(db, _PENDING)
            return c.decode(row[5]) if row else None

    def pending_status(self, now):
        """Read current reservation status without invoking publication or I/O adapters."""
        if self.numbered is not None and self.numbered.preserve is not None:
            return PendingLedger(self.path, self.scope, self.numbered.continuity).pending_status(now)
        c.integer(now)
        if not self.path.is_file():
            raise Indeterminate("publisher reservation ledger unavailable")
        try:
            with _serialized(self.path) as db:
                floor = self._check_continuity(db, report=True)
                return self._pending(db, now, floor)
        except (sqlite3.Error, OSError):
            raise Indeterminate("publisher reservation ledger unavailable") from None

    @staticmethod
    def _pending(db, now, floor):
        row = Publisher._row(db, _PENDING)
        if row is None:
            return None
        return PendingStatus(row[0], row[3], max(now, floor) >= row[3], c.digest(row[1]))

    def archived_batch(self, revision):
        """Return copies of the exact archived policy and storage bytes for independent custody."""
        c.integer(revision)
        with _serialized(self.path) as db:
            self._check_continuity(db)
            row = db.execute("SELECT policy FROM decisions WHERE revision=?", (revision,)).fetchone()
            if row is None:
                raise PublicationError("unknown publication revision")
            return row[0], self._batch(db, revision)

    def summary(self, revision=None):
        """Read the supervised review summary for an exact or latest reservation."""
        with _serialized(self.path) as db:
            if revision is None:
                row = db.execute("SELECT review FROM decisions ORDER BY revision DESC LIMIT 1").fetchone()
            else:
                row = db.execute("SELECT review FROM decisions WHERE revision=?", (revision,)).fetchone()
            return c.decode(row[0]) if row is not None else None

    @staticmethod
    def _batch(db, revision):
        return dict(db.execute("SELECT name, contents FROM batch WHERE revision=?", (revision,)))

    def _fetch(self, raw, objects, now, previous=None):
        if self.numbered is not None:
            revision = records.decode(raw, 512_000)["revision"]
            physical = numbered_records.batch(revision, objects)
            objects = numbered_records.Numbered(self.profile, physical.get, floor=revision)
        with tempfile.TemporaryDirectory(prefix="policy-verification-") as tmp:
            policy, deadline = records.fetch(self.profile, self.anchor, objects, now,
                                             Path(tmp) / "tuf", previous, coverage=self.coverage)
        if c.encode(policy) != raw:
            raise PublicationError("authenticated batch contains a different policy")
        return deadline

    @staticmethod
    def _names(revision, raw):
        return {TIMESTAMP, f"{revision}.targets.json", f"{revision}.snapshot.json",
                c.digest(raw) + ".policy"}

    def _validate(self, policy, now, previous=None):
        return records.policy(self.profile, c.encode(policy), now, previous,
                              coverage=self.coverage)

    @staticmethod
    def _changes(policy, previous):
        fields = _CHANGES
        if policy["kind"] == "policy-v3" or previous is not None and previous["kind"] == "policy-v3":
            fields += ("kind", "commitments")
        return {key: {"prior": None if previous is None else previous.get(key),
                      "next": policy.get(key)} for key in fields
                if previous is None or previous.get(key) != policy.get(key)}

    @staticmethod
    def _companions(policy, count):
        refs = policy.get("commitments", [])[-count:] if count else []
        return {records.companion_name(ref): ref for ref in refs}

    @staticmethod
    def _check_companions(refs, objects):
        for name, ref in refs.items():
            raw = objects.get(name)
            if type(raw) is not bytes or bolt.reference(raw) != ref:
                raise PublicationError(f"missing or differing commitment at {name}")

    def _summary(self, db, policy, previous, deadline, operation):
        row = db.execute("SELECT observation FROM decisions WHERE observation IS NOT NULL "
                         "ORDER BY revision DESC LIMIT 1").fetchone()
        changes = self._changes(policy, previous)
        return dict(scope=self.scope.copy(), previous=0 if previous is None else previous["revision"],
                    revision=policy["revision"], approved=policy["approved"], deadline=deadline,
                    operation=operation, previous_policy=policy["previous"],
                    policy_digest=c.digest(c.encode(policy)), authority_changed=False, changes=changes,
                    last_observation=None if row is None else records.decode(row[0], 8192))

    def _stalled(self, revision, reason):
        blocked = (f"expired reserved R{revision}: {reason}; preserve the reservation and "
                   "supply an independently confirmed exact archive, public readback and "
                   "settlement evidence before publishing a successor")
        journal.save(self.diagnostic, dict(scope=self.scope, revision=revision, reason=blocked))
        return StalledReservation(blocked)

    def _predecessor(self, db, now, *, release=False):
        self._check_continuity(db)
        self._compare_history(db)
        pending = self._row(db, _PENDING)
        if pending is not None:
            if now >= pending[3]:
                raise self._stalled(pending[0], "approval is outside its validity interval")
            raise Indeterminate("reconcile the reserved publication before a successor")
        if not release and (intent := self._release_intent(db)) is not None:
            raise Indeterminate(f"unresolved release intent for {intent['version']}; "
                                "retry the matching reviewed release")
        return self._policy(self._row(db, _CONFIRMED))

    def _release_intent(self, db):
        if not self.intent_log.exists():
            return None
        saved = c.decode(self.intent_log.read_bytes())
        if saved["scope"] != self.scope:
            raise PublicationError("release intent belongs to a different profile")
        if db.execute("SELECT 1 FROM decisions WHERE revision=?", (saved["revision"],)).fetchone():
            return None
        return saved

    def _release_tag(self, db, review, ci, git, now, policy, preview, intent):
        def sign(commit):
            # The tag gate has checked the reviewed identities and CI before
            # invoking the adapter. Never spend a reservation on rejected CI.
            self._reserve_claim(db, preview)
            journal.save(self.intent_log, intent)
            self._check_running()
            self._quiet()
            self._check_window(now, policy, preview["deadline"])
            return git.sign(commit)

        return _sign_reviewed_tag(self.profile, review, ci, None if git is None else
                                  SimpleNamespace(sign=sign), policy["releases"])

    def _check_release_intent(self, db, preview):
        intent = {key: preview[key] for key in ("scope", "previous_policy", "revision",
                                               "version", "commit", "kit", "locations")}
        if "bolt_digest" in preview:
            intent.update(bolt_digest=preview["bolt_digest"], signer=preview["signer"],
                          ci=preview["ci"], hosting=preview["hosting"])
        saved = self._release_intent(db)
        if saved is not None and saved.get("companion_started"):
            raise Indeterminate("unresolved companion signing; supervised recovery required")
        if saved is not None and c.encode(intent) != c.encode(saved):
            raise Indeterminate("release differs from unresolved release intent; "
                                "retry the matching reviewed release")
        return intent

    def _check_historical_drafts(self, db, denied):
        for (raw,) in db.execute("SELECT release FROM decisions WHERE status=? AND release IS NOT NULL",
                                 (_HISTORY,)):
            version = records.decode(raw)["version"]
            if version not in denied:
                raise Indeterminate(f"unresolved historical draft {version}; review a material "
                                    "denial for that exact version before offering quiet renewal")

    def _new_policy(self, previous, now, kit=None, locations=None):
        policy = dict(kind="policy-v2" if previous is None else previous["kind"], **self.scope,
                    revision=1 if previous is None else previous["revision"] + 1,
                    approved=now, expires=now + self.profile["lifetime"],
                    previous=None if previous is None else c.digest(c.encode(previous)),
                    releases=[] if previous is None else previous["releases"].copy(),
                    denied=[] if previous is None else previous["denied"],
                    kit=kit if kit is not None else previous["kit"] if previous else None,
                    locations=locations if locations is not None
                    else previous["locations"] if previous else None)
        if previous is not None and "commitments" in previous:
            policy["commitments"] = previous["commitments"].copy()
        return policy

    def _check_activation(self, policy, previous):
        if previous is None or previous["kind"] != "policy-v2" or policy["kind"] != "policy-v3":
            raise PublicationError("activation requires a legacy predecessor")
        grant, before = policy["kit"]["body"], previous["kit"]["body"]
        if (self.coverage is None or self.numbered is None or policy["commitments"]
                or policy["releases"] != previous["releases"]
                or policy["denied"] != previous["denied"]
                or grant["minimum"] != grant["revision"] or grant["minimum"] <= before["revision"]):
            raise PublicationError("activation requires unchanged history and a new mandatory kit")

    def _planned_deadline(self, policy, role_deadline):
        c.integer(role_deadline)
        deadline = min(policy["expires"], role_deadline)
        if deadline <= policy["approved"]:
            raise PublicationError("review deadline must follow approval time")
        return deadline

    def preview_renewal(self, now, planned_role_deadline):
        """Display the exact quiet decision before the fixture operator approves it."""
        with _serialized(self.path) as db:
            now = self._start(now)
            previous = self._predecessor(db, now)
            if previous is None:
                raise Indeterminate("no settled predecessor for renewal")
            self._check_historical_drafts(db, previous["denied"])
            proposed = self._new_policy(previous, now)
            deadline = self._planned_deadline(proposed, planned_role_deadline)
            return self._summary(db, proposed, previous, deadline, "renewal")

    def preview_change(self, now, planned_role_deadline, *, kit=None, locations=None, denied=None,
                       activate=False):
        """Review a successor with explicit material changes and no new release."""
        with _serialized(self.path) as db:
            now = self._start(now)
            previous = self._predecessor(db, now)
            if previous is None:
                raise Indeterminate("no settled predecessor for change")
            proposed = self._new_policy(previous, now, kit, locations)
            if denied is not None:
                proposed["denied"] = denied
            if activate:
                proposed.update(kind="policy-v3", commitments=[])
                self._check_activation(proposed, previous)
            policy = self._validate(proposed, now, previous)
            self._check_historical_drafts(db, policy["denied"])
            deadline = self._planned_deadline(policy, planned_role_deadline)
            summary = self._summary(db, policy, previous, deadline, "change")
            c.require(summary["changes"], "no material change")
            return policy, summary

    def _release_preview(self, review, policy, deadline, ci=None, *, digest=None, signer=None, hosting=None):
        # The signed tag object is generated locally after review. Its commit
        # and version are reviewed here, and the adapter verifies the full entry.
        preview = dict(scope=self.scope.copy(), operation="release",
                       previous_policy=policy["previous"], revision=policy["revision"],
                       approved=policy["approved"], deadline=deadline, version=review.version,
                       commit=review.commit, kit=policy["kit"], locations=policy["locations"])
        if ci is not None:
            preview["ci"] = dict(project=ci.project, commit=ci.commit,
                                 successful_jobs=sorted(ci.successful_jobs))
        if digest is not None:
            c.matches(hosting, records.SHA384, "reviewed hosting identity")
            preview.update(bolt_digest=digest, signer=signer, hosting=hosting)
        return preview

    def preview_release(self, review, planned_role_deadline, *, ci=None, kit=None, locations=None,
                        git=None):
        """Display the release identity, material inputs and effective deadline."""
        with _serialized(self.path) as db:
            now = self._start(review.approved_at)
            previous = self._predecessor(db, now, release=True)
            self._check_review(review, previous)
            now = self._now(now)
            if review.approved_at > now:
                raise PublicationError("review request is ahead of the publisher clock")
            if ci is not None:
                _check_release_ci(self.profile, review, ci)
            proposed = self._new_policy(previous, now, kit, locations)
            deadline = self._planned_deadline(proposed, planned_role_deadline)
            digest = signer = None
            if proposed["kind"] == "policy-v3":
                if ci is None or git is None or git.signer not in self.profile["signers"]:
                    raise PublicationError("covered release requires exact CI and an authorized signer")
                signer = git.signer
                digest = bolt.validate_digest(git.bolt_expectation())
            preview = self._release_preview(review, proposed, deadline, ci,
                                            digest=digest, signer=signer,
                                            hosting=git.hosting_pin if digest else None)
            self._check_release_intent(db, preview)
            return records.decode(c.encode(preview), 512000)

    def _save(self, db, policy, raw, contents, deadline, status, entry, summary):
        revision = policy["revision"]
        before = self._fingerprint(db) if self.numbered is not None else None
        db.execute("INSERT INTO decisions VALUES (?, ?, ?, ?, ?, ?, NULL)",
                   (revision, raw, None if entry is None else c.encode(entry), deadline,
                    status, c.encode(summary)))
        physical = numbered_records.batch(revision, contents) if self.numbered is not None else contents
        db.executemany("INSERT INTO batch VALUES (?, ?, ?)",
                       ((revision, name, body) for name, body in physical.items()))
        self._advance_continuity(db, before)

    def reserve_replacement(self, prior, step, batch, ci, now, *, confirm=None):
        """Reserve a supervised adjacent generation before any remote mutation.

        The prior reference and the exact signed input archive are supplied
        independently. The normal resume path owns all writes and promotion.
        """
        from . import recovery

        if self.numbered is None or not callable(self.clock):
            raise PublicationError("replacement requires numbered publication and a live clock")
        with _serialized(self.path) as db:
            now = self._start(now)
            self._check_continuity(db)
            if db.execute("SELECT 1 FROM decisions").fetchone() or self._release_intent(db):
                raise Indeterminate("replacement already started; reconcile existing history")
            old = prior.checked(self.profile["project"])
            _, profile, policy = recovery.verify_link(old, step, now, coverage=self.coverage)
            c.require(profile == self.profile, "different supervised replacement")
            previous = records.decode(step.predecessor, 512000)
            c.require(len(policy["releases"]) == len(previous["releases"]) + 1,
                      "expected one new replacement release")
            entry = policy["releases"][-1]
            c.require(entry["version"] not in policy["denied"] and
                      ci.project == self.profile["project"] and ci.commit == entry["commit"]
                      and set(self.profile["jobs"]) <= ci.successful_jobs, "replacement CI or release")
            raw = step.initial
            batch = batch.copy()
            refs = self._companions(policy, len(policy.get("commitments", [])))
            c.require(set(batch) == self._names(1, raw) | refs.keys(), "incomplete replacement archive")
            self._check_companions(refs, batch)
            deadline = self._fetch(raw, batch, now)
            self._check_window(self._start(now), policy, deadline)
            summary = self._summary(db, policy, None, deadline, "replacement")
            summary.update(authority_changed=True, checkpoint=c.digest(step.checkpoint),
                           commit=entry["commit"], jobs=sorted(ci.successful_jobs))
            self._compare_history(db)
            if confirm is not None:
                summary["objects"] = {name: records.H(body) for name, body in batch.items()}
                displayed = self._start(now)
                self._check_window(displayed, policy, deadline)
                imported = confirm(c.decode(c.encode(summary)))
                self._check_approval_time(displayed, imported, self._start(now), deadline)
                summary["imported_at"] = imported
            self._reserve_claim(db, summary)
            self._check_window(self._start(now), policy, deadline)
            self._save(db, policy, raw, batch, deadline, _PENDING, entry, summary)
        self._record_batch(1, raw, summary)

    def seed(self, policy, now):
        """Record a replacement first decision from independent recovery evidence."""
        if self.history is not None:
            raise PublicationError("private history requires supervised reserve_replacement")
        with _serialized(self.path) as db:
            now = self._start(now)
            self._check_continuity(db)
            if self.profile["generation"] <= 1 or policy["revision"] != 1:
                raise PublicationError("expected a recovered first decision")
            row = db.execute("SELECT policy FROM decisions WHERE revision=1 AND status=?",
                             (_CONFIRMED,)).fetchone()
            raw = c.encode(policy)
            refs = self._companions(policy, len(policy.get("commitments", [])))
            if row is not None:
                if row[0] != raw:
                    raise PublicationError("conflicting recovered decision")
                return policy
            if self.numbered is None:
                public = self.store.read_metadata()
            else:
                public = self._read_numbered(1, self._names(1, raw) | refs.keys())
                try:
                    if self.numbered.reader.get(numbered_records.slot(2)) is not None:
                        raise Indeterminate("replacement public head differs from supervised first decision")
                except (OSError, ValueError) as exc:
                    raise Indeterminate("replacement numbered readback unavailable") from exc
            if any(public.get(name) is None for name in self._names(1, raw)):
                raise Indeterminate("recovered batch missing from store")
            self._check_companions(refs, public)
            exact = {name: public[name] for name in self._names(1, raw) | refs.keys()}
            deadline = self._fetch(raw, public, now)
            self._check_running()
            self._check_window(now, policy, deadline)
            self._save(db, policy, raw, exact, deadline, _CONFIRMED, None,
                       self._summary(db, policy, None, deadline, "recovery"))
            return policy

    def _check_review(self, review, previous):
        revision = 0 if previous is None else previous["revision"]
        if (type(review.generation) is not int or type(review.expected_revision) is not int
                or type(review.approved_at) is not int):
            raise PublicationError("approval numeric fields must be integers")
        c.integer(review.approved_at)
        if (review.project, review.generation, review.expected_revision) != (
                self.scope["project"], self.scope["generation"], revision):
            raise PublicationError("approval must match project, generation and predecessor")
        if previous is None and (type(review) is not Review or self.scope["generation"] != 1):
            raise PublicationError("first publication requires a reviewed release or independent recovery")

    @staticmethod
    def _check_approval_time(displayed, confirmed, now, deadline):
        c.integer(confirmed)
        if not displayed <= confirmed <= now:
            raise PublicationError("confirmation must follow display and match the publisher clock")
        if now >= deadline:
            raise PublicationError("reviewed approval is outside its validity interval")

    @staticmethod
    def _needs_preflight(policy, previous):
        return previous is None or any(policy[key] != previous[key] for key in ("kit", "locations"))

    def _preflight(self, policy, now):
        if self.preflight is None:
            raise Indeterminate("kit and location preflight unavailable")
        try:
            checked = self.preflight(records.decode(c.encode(policy), 512000), now)
        except (OSError, ValueError) as exc:
            raise Indeterminate(f"kit and location preflight failed: {exc}") from exc
        if checked is not True:
            raise Indeterminate("kit and location preflight did not confirm availability and observer readiness")

    def _prepare(self, operation, review, now, ci=None, git=None, kit=None, locations=None,
                 change=None, preview=None, confirmed_at=None):
        with _serialized(self.path) as db:
            now = self._start(now)
            expected_review = {"release": Review, "renewal": Renewal, "change": Change}[operation]
            if type(review) is not expected_review:
                raise PublicationError(f"{operation} requires explicit review")
            if operation in {"release", "renewal"} and type(preview) is not dict:
                raise PublicationError(f"{operation} requires its approved preview")
            previous = self._predecessor(db, now, release=operation == "release")
            self._check_review(review, previous)
            explicit_confirmation = confirmed_at is not None
            entry = None
            companions = {}
            if operation == "change":
                policy = records.decode(c.encode(change), 512000)
                approved, confirmed_at = policy["approved"], review.approved_at
                c.integer(approved)
                expected_deadline = self._planned_deadline(policy, review.deadline)
                if (review.policy_digest != c.digest(c.encode(policy)) or
                        expected_deadline != review.deadline):
                    raise PublicationError("material policy differs from approval; obtain a fresh review")
                self._check_approval_time(approved, confirmed_at, now, expected_deadline)
            else:
                # Keep the signed interval anchored to its display even if
                # confirmation or reservation takes place later.
                approved = preview.get("approved")
                c.integer(approved)
                if (operation == "release" and review.approved_at > approved or
                        operation == "renewal" and review.approved_at != approved):
                    raise PublicationError(f"{operation} differs from preview; obtain a fresh review")
                confirmed_at = now if confirmed_at is None else confirmed_at
                policy = records.decode(c.encode(self._new_policy(previous, approved, kit, locations)),
                                        512000)
                expected_deadline = self._planned_deadline(policy, preview.get("deadline"))
                self._check_approval_time(approved, confirmed_at, now, expected_deadline)
                if operation == "release":
                    displayed_ci = ci if "ci" in preview else None
                    digest = signer = None
                    if policy["kind"] == "policy-v3":
                        if displayed_ci is None or git is None or git.signer not in self.profile["signers"]:
                            raise PublicationError("covered release requires exact CI and an authorized signer")
                        digest, signer = bolt.validate_digest(preview.get("bolt_digest")), git.signer
                    expected = self._release_preview(review, policy, expected_deadline, displayed_ci,
                                                     digest=digest, signer=signer,
                                                     hosting=git.hosting_pin if digest else None)
                    if c.encode(expected) != c.encode(preview):
                        raise PublicationError("release differs from preview; obtain a fresh review")
                    intent = self._check_release_intent(db, expected)
                    expected["confirmed_at"] = confirmed_at
                    # Check all known policy fields before creating an immutable tag.
                    candidate = dict(version=review.version, commit=review.commit,
                                     signer=signer or self.profile["signers"][0], tag="0" * 40)
                    proposed = dict(policy, releases=[*policy["releases"], candidate])
                    if digest is not None:
                        # The actual reference depends on the immutable tag and signature.
                        proposed["commitments"] = [*policy["commitments"],
                                                   dict(sha384="0" * 96, size=1)]
                    self._validate(proposed, now, previous)
                    if self._needs_preflight(policy, previous):
                        if previous is not None:
                            raise PublicationError("kit and location changes require their own review")
                        self._preflight(proposed, self._now(now))
                    self._check_historical_drafts(db, policy["denied"])
                    self._check_running()
                    self._check_window(now, policy, expected_deadline)
                    entry = self._release_tag(db, review, ci, git, now, policy, expected, intent)
                    policy["releases"].append(entry)
                    if digest is not None:
                        c.require(entry["signer"] == signer, "tag signer differs from reviewed signer")
                        git.verify(entry, "local", bolt_digest=digest)
                        self._quiet()
                        self._check_running()
                        self._check_window(now, policy, expected_deadline)
                        # Once signing may have begun, only an exact reservation
                        # can be resumed. A missing result requires supervision.
                        journal.save(self.intent_log, dict(intent, companion_started=True))
                        companion = git.sign_companion(self.profile, entry, digest)
                        c.require(git.verify_companion(self.profile, entry, companion) == digest,
                                  "companion differs from reviewed expectation")
                        ref = bolt.reference(companion)
                        policy["commitments"].append(ref)
                        companions[records.companion_name(ref)] = companion
                else:
                    expected = self._summary(db, policy, previous, expected_deadline, operation)
                    if c.encode(expected) != c.encode(preview):
                        raise PublicationError("renewal differs from preview; obtain a fresh review")
            raw = c.encode(policy)
            self._validate(policy, now, previous)
            revision = policy["revision"]
            if revision != (1 if previous is None else previous["revision"] + 1) or policy["approved"] != approved:
                raise PublicationError("reviewed policy revision or approval time mismatch")
            if previous is not None:
                differences = self._changes(policy, previous).keys()
                if "kind" in differences:
                    if operation != "change":
                        raise PublicationError("activation requires a separate material change")
                    self._check_activation(policy, previous)
                permitted = ({"releases", "commitments"} if operation == "release" else
                             {"denied", "kit", "locations", "kind", "commitments"}
                             if operation == "change" else set())
                if not differences <= permitted or operation == "change" and not differences:
                    raise PublicationError("policy change requires its own appropriate review")
            self._check_historical_drafts(db, policy["denied"])
            if operation == "change" and self._needs_preflight(policy, previous):
                self._preflight(policy, self._now(now))
            if entry is not None and not companions:
                git.verify(entry, "local")
            self._check_running()
            self._check_window(now, policy, expected_deadline)
            if operation != "release":
                expected = self._summary(db, policy, previous, expected_deadline, operation)
                if explicit_confirmation or confirmed_at != approved:
                    expected["confirmed_at"] = confirmed_at
                self._reserve_claim(db, expected)
            if self.history is not None:
                self._check_running()
                self._quiet()
                self._check_window(now, policy, expected_deadline)
            contents = self.sign_policy(records.decode(raw, 512000))
            if set(contents) != self._names(revision, raw) or any(
                    type(body) is not bytes or not body for body in contents.values()):
                raise PublicationError("unexpected signed publication batch")
            deadline = self._fetch(raw, contents, now, previous)
            if deadline != expected_deadline:
                raise PublicationError("signed deadline differs from approval; obtain a fresh review")
            self._check_running()
            self._check_window(now, policy, deadline)
            summary = self._summary(db, policy, previous, deadline, operation)
            if "confirmed_at" in expected:
                summary["confirmed_at"] = confirmed_at
            if self.numbered is not None and entry is not None:
                summary["release_review"] = dict(version=review.version, commit=review.commit,
                                                 ci_project=ci.project, ci_commit=ci.commit,
                                                 successful_jobs=sorted(ci.successful_jobs),
                                                 ci_displayed="ci" in expected)
                if "bolt_digest" in expected:
                    summary["release_review"].update(bolt_digest=expected["bolt_digest"],
                                                      signer=expected["signer"], hosting=expected["hosting"])
            self._save(db, policy, raw, contents | companions, deadline, _PENDING, entry, summary)
        self._record_batch(revision, raw, expected)

    def release(self, approval: Approval, ci: CIResult, git, now, *, kit=None, locations=None):
        if type(approval) is not Approval:
            raise PublicationError("release requires a confirmed preview")
        self._prepare("release", approval.request, now, ci, git, kit, locations,
                      preview=c.decode(approval.preview), confirmed_at=approval.approved_at)
        return self.resume(now, git)

    def reserve_renewal(self, approval: Approval, now):
        """Validate and sign one acknowledged preview, then commit its exact bytes."""
        if type(approval) is not Approval:
            raise PublicationError("renewal requires a confirmed preview")
        self._prepare("renewal", approval.request, now,
                      preview=c.decode(approval.preview), confirmed_at=approval.approved_at)

    def renew(self, approval: Approval, now):
        self.reserve_renewal(approval, now)
        return self.resume(now)

    def change(self, review: Change, policy: dict, now):
        self._prepare("change", review, now, change=policy)
        return self.resume(now)

    def _write(self, name, contents, guard, predecessor=None):
        try:
            got = self.store.get(name)
            if self.store.in_flight(name):
                raise Indeterminate(f"outstanding request for {name}")
            if got == contents:
                return
            if got != predecessor:
                raise PublicationError(f"conflicting bytes at {name}")
            guard()
            self.store.put_metadata(name, contents)
        except OSError:
            # The transport can lose its acknowledgment after committing.
            pass
        try:
            if self.store.get(name) == contents and not self.store.in_flight(name):
                return
        except OSError:
            pass
        raise Indeterminate(f"write unconfirmed for {name}")

    def _read_numbered(self, revision, names):
        try:
            return {name: self.numbered.reader.get(numbered_records.slot(revision) if name == TIMESTAMP else name)
                    for name in names}
        except (OSError, ValueError):
            raise RetryablePublication("numbered anonymous readback unavailable") from None

    def _write_numbered(self, name, body, guard):
        # Repeated sends can remain outstanding. They target the same slot
        # with the same archived bytes. Visibility confirms the exact bytes
        # available now and makes no statement about outstanding requests.
        try:
            current = self.numbered.reader.get(name)
        except (OSError, ValueError):
            raise RetryablePublication(f"anonymous read unavailable for {name}") from None
        if current is None:
            guard(visible=name.endswith((".timestamp.json", ".bolt")))
            try:
                self.numbered.writer.put(name, body)
            except (OSError, ValueError):
                pass
            try:
                current = self.numbered.reader.get(name)
            except (OSError, ValueError):
                raise RetryablePublication(f"write unconfirmed for {name}") from None
        if current is None:
            raise RetryablePublication(f"write unconfirmed for {name}")
        if current != body:
            raise PublicationError(f"conflicting bytes at {name}")

    def _git_state(self, git, entry):
        if not callable(getattr(git, "inspect", None)):
            raise PublicationError("numbered release requires exact hosting reconciliation")
        try:
            state = git.inspect(entry)
        except OSError:
            raise Indeterminate("release hosting readback unavailable") from None
        if state not in (None, "draft", "published"):
            raise PublicationError("ambiguous release hosting state")
        return state

    def _promotion_intent(self, revision, entry):
        expected = dict(scope=self.scope, revision=revision, entry=c.digest(c.encode(entry)))
        saved = c.decode(self.promotion_log.read_bytes()) if self.promotion_log.exists() else {}
        if any(saved.get(key) != value for key, value in expected.items()) or "receipt" not in saved:
            raise PublicationError("published release lacks exact local promotion intent")
        return expected

    def _stage_numbered_git(self, git, entry, revision, guard, verification):
        state = self._git_state(git, entry)
        if state is None:
            guard()
            try:
                git.draft(entry)
            except OSError:
                pass
            state = self._git_state(git, entry)
        if state is None:
            raise Indeterminate("release draft unconfirmed")
        if state == "published":
            self._promotion_intent(revision, entry)
        git.verify(entry, "remote", **verification)

    def _promote_numbered_git(self, git, entry, revision, receipt, guard, verification):
        state = self._git_state(git, entry)
        if state == "draft":
            guard()
            journal.save(self.promotion_log, dict(scope=self.scope, revision=revision,
                                                  entry=c.digest(c.encode(entry)),
                                                  receipt=c.digest(c.encode(receipt))))
            guard(visible=True)
            try:
                git.publish(entry)
            except OSError:
                pass
            state = self._git_state(git, entry)
        if state != "published":
            raise Indeterminate("release promotion unconfirmed")
        self._promotion_intent(revision, entry)
        git.verify(entry, "post", **verification)

    def resume(self, now, git=None, *, expected=None):
        with _serialized(self.path) as db:
            now = self._start(now)
            self._check_continuity(db)
            self._compare_history(db)
            pending = self._row(db, _PENDING)
            if expected is not None:
                current = pending if pending is not None else self._row(db, _CONFIRMED)
                if current is None or (current[0], c.digest(current[1])) != expected:
                    raise PublicationError("publication differs from the exact reservation")
            if pending is None:
                head = self._row(db, _CONFIRMED)
                if head is None or head[4] == _HISTORY:
                    raise PublicationError("no current publication to resume")
                policy = self._policy(head)
                self._check_window(now, policy, head[3])
                return policy
            revision, raw, entry_bytes, deadline, _, _ = pending
            policy = self._policy(pending)

            receipt_until = None

            def guard(*, visible=False):
                checked = self._start(now)
                self._check_continuity(db)
                if visible:
                    # Start at the emergency prefix after all potentially slow
                    # external reads. Resample time before using their result.
                    self._quiet()
                if self.numbered is not None:
                    # The incident reads and continuity lock can consume the
                    # rest of an approval or challenge before a mutation.
                    checked = self._now(now)
                if checked >= deadline:
                    raise self._stalled(revision, "approval is outside its validity interval")
                if checked < policy["approved"]:
                    raise PublicationError("reserved approval is outside its validity interval")
                if receipt_until is not None and checked >= receipt_until:
                    raise Indeterminate("independent receipt expired before confirmation")
                return checked

            guard()
            if self.gate is None or self.observe is None:
                raise Indeterminate("independent observer unavailable")
            prior = self._row(db, _CONFIRMED)
            material = self._needs_preflight(policy, self._policy(prior))
            if material:
                self._preflight(policy, guard())
                guard()
            batch = self._batch(db, revision)
            summary = c.decode(pending[5])
            count = 0
            if policy["kind"] == "policy-v3":
                if summary["operation"] == "replacement":
                    count = len(policy["commitments"])
                elif summary["operation"] == "release":
                    count = 1
            refs = self._companions(policy, count)
            self._check_companions(refs, batch)
            timestamp = TIMESTAMP if self.numbered is None else numbered_records.slot(revision)
            logical_names = self._names(revision, raw) | refs.keys()
            if set(batch) != (logical_names - {TIMESTAMP}) | {timestamp}:
                raise Indeterminate("reserved batch has missing or unexpected objects")
            if self.numbered is not None and self.numbered.preserve is not None:
                self.numbered.preserve(revision, raw, batch.copy(), pending[5], git, entry_bytes)
                guard()
            if entry_bytes is not None:
                if git is None:
                    raise PublicationError("release reconciliation requires its Git adapter")
                entry = records.decode(entry_bytes)
                verification = {}
                if refs and summary["operation"] == "release":
                    c.require(git.hosting_pin == summary["release_review"]["hosting"],
                              "hosting differs from approved release")
                if refs:
                    raw_companion = batch[records.companion_name(policy["commitments"][-1])]
                    digest = git.verify_companion(self.profile, entry, raw_companion)
                    if summary["operation"] == "release":
                        c.require(digest == summary["release_review"]["bolt_digest"],
                                  "companion differs from reviewed expectation")
                    verification["bolt_digest"] = digest
                git.verify(entry, "local", **verification)
                if self.numbered is None:
                    git.draft(entry)
                    git.verify(entry, "remote")
                else:
                    self._stage_numbered_git(git, entry, revision, guard, verification)
            predecessor = (None if prior is None or self.numbered is not None
                           else self._batch(db, prior[0])[TIMESTAMP])
            names = sorted(name for name in batch if name != timestamp) + [timestamp]

            for name in names:
                # Staging may outlast availability. Check again at the visibility boundary.
                if name == timestamp and material:
                    self._preflight(policy, guard())
                guard()
                if self.numbered is None:
                    self._write(name, batch[name], guard,
                                predecessor if name == TIMESTAMP else None)
                else:
                    self._write_numbered(name, batch[name], guard)
            public = (self.store.read_metadata() if self.numbered is None else
                      numbered_records.batch(revision,
                                             self._read_numbered(revision, logical_names)))
            for name in names:
                if self.numbered is not None and public.get(name) is None:
                    raise RetryablePublication("published batch failed anonymous readback")
                if public.get(name) != batch[name]:
                    raise Indeterminate("published batch failed anonymous readback")
            issued = guard()
            request = self.gate.issue(issued, companions=count) if count else self.gate.issue(issued)
            try:
                reply = self.observe(request, issued)
            except (OSError, ValueError):
                guard()
                raise RetryablePublication("independent observation failed") from None
            received = None
            failure = None
            try:
                received = self._sample(now)
                self._remember_time(received)
            finally:
                # The gate latches an authenticated withdrawal even when this
                # ordinary receipt arrived late or the clock regressed.
                try:
                    receipt = self.gate.accept(reply, received, (revision, records.H(raw), deadline))
                except (OSError, ValueError) as exc:
                    failure = exc
            if self.numbered is not None and failure is None:
                receipt_until = issued + 120
            guard()
            if failure is not None:
                raise Indeterminate(f"independent observation failed: {failure}") from failure
            if entry_bytes is not None:
                if self.numbered is None:
                    git.publish(entry)
                    git.verify(entry, "post")
                else:
                    self._promote_numbered_git(git, entry, revision, receipt, guard, verification)
            guard(visible=True)
            before = self._fingerprint(db) if self.numbered is not None else None
            db.execute("UPDATE decisions SET status=?, observation=? WHERE revision=?",
                       (_CONFIRMED, c.encode(receipt), revision))
            self._advance_continuity(db, before)
            return policy

    def reconcile(self, now, independent):
        """Account for an expired confirmed publication without replaying bytes."""
        with _serialized(self.path) as db:
            now = self._start(now)
            self._check_continuity(db)
            self._compare_history(db)
            pending = self._row(db, _PENDING)
            if pending is None:
                head = self._row(db, _CONFIRMED)
                if head is not None and head[4] == _HISTORY:
                    return self._policy(head)
                raise PublicationError("no expired reservation to reconcile")
            revision, raw, _, deadline, _, _ = pending
            if now < deadline:
                raise PublicationError("reservation is still live")
            try:
                if independent is None:
                    raise Indeterminate("missing independent historical evidence")
                evidence = independent()
                if (not isinstance(evidence, HistoricalEvidence) or evidence.policy != raw
                        or type(evidence.archived_objects) is not dict
                        or type(evidence.public_objects) is not dict):
                    raise Indeterminate("missing or mismatched independent archive")
                batch = self._batch(db, revision)
                if self.numbered is None:
                    settled = not any(self.store.in_flight(name) for name in batch)
                else:
                    settlement = self.numbered.settlement
                    settled = settlement is not None and settlement(tuple(sorted(batch))) == ()
                if evidence.outstanding != () or not settled:
                    raise Indeterminate("historical publication has unresolved writes")
                if any(evidence.archived_objects.get(name) != body or
                       evidence.public_objects.get(name) != body for name, body in batch.items()):
                    raise Indeterminate("historical batch conflicts or is missing")
                policy = self._policy(pending)
                previous = self._policy(self._row(db, _CONFIRMED))
                archive = evidence.archived_objects
                if self.numbered is not None:
                    archive = {name: archive[numbered_records.slot(revision) if name == TIMESTAMP else name]
                               for name in self._names(revision, raw)}
                if self._fetch(raw, archive, policy["approved"], previous) != deadline:
                    raise Indeterminate("historical deadline mismatch")
                self._check_running()
                self._quiet()
                before = self._fingerprint(db) if self.numbered is not None else None
                db.execute("UPDATE decisions SET status=? WHERE revision=?", (_HISTORY, revision))
                self._advance_continuity(db, before)
            except Indeterminate as exc:
                raise self._stalled(revision, str(exc)) from exc
            except (InterruptedError, PublicationError) as exc:
                journal.save(self.diagnostic, dict(scope=self.scope, revision=revision, reason=str(exc)))
                raise
            except (OSError, ValueError) as exc:
                raise self._stalled(revision, str(exc)) from exc
            return policy
