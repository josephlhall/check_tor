"""Supervised publication against a simulated static store.

The review and Git adapter describe the local rehearsal. They carry no cloud
credentials and do not run repository code. The caller supplies an authenticated
profile and signing implementation that cannot be invoked by a Git host event.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from hashlib import sha384
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

from . import incidents, journal
from .contract import VERSION, digest, encode, validate_policy

if TYPE_CHECKING:
    # The staged read-only observer imports our journal helpers without
    # carrying the publisher's private storage implementation.
    from . import private_history

TIMESTAMP = "timestamp.json"
_METADATA_NAME = re.compile(r"(?:[1-9][0-9]*\.(?:snapshot|targets)\.json|[0-9a-f]{64}\.policy)\Z")
_OBJECT_ID = re.compile(r"[0-9a-f]{40}\Z")


class PublicationError(ValueError):
    """Publication cannot safely proceed."""


class Indeterminate(PublicationError):
    """An acknowledged outcome could not be established."""


@dataclass(frozen=True)
class Review:
    project: str
    generation: int
    expected_revision: int
    approved_at: int
    version: str
    commit: str


@dataclass(frozen=True)
class CIResult:
    project: str
    commit: str
    successful_jobs: frozenset[str]


@dataclass(frozen=True)
class Renewal:
    project: str
    generation: int
    expected_revision: int
    approved_at: int


class GitRelease(Protocol):
    """Idempotent adapters must compare existing objects and refuse replacement."""

    def sign(self, commit: str) -> dict: ...
    def draft(self, entry: dict) -> None: ...
    def publish(self, entry: dict) -> None: ...
    def verify(self, entry: dict, phase: str) -> None: ...


def reviewed_tag(profile, approval: Review, ci: CIResult, git: GitRelease, now, entries):
    """Apply the legacy same-time approval gate before signing."""
    if approval.approved_at != now:
        raise PublicationError("approval context mismatch")
    return _sign_reviewed_tag(profile, approval, ci, git, entries)


def _check_release_ci(profile, review, ci):
    if ci is None or ci.project != review.project or ci.commit != review.commit:
        raise PublicationError("CI results do not correspond to the reviewed commit")
    if not set(profile["jobs"]).issubset(ci.successful_jobs):
        raise PublicationError("required CI jobs have not succeeded")


def _sign_reviewed_tag(profile, approval, ci, git, entries):
    if (approval.project, approval.generation) != (profile["project"], profile["generation"]):
        raise PublicationError("approval context mismatch")
    if not isinstance(approval.commit, str) or not _OBJECT_ID.fullmatch(approval.commit):
        raise PublicationError("review must identify a full commit ID")
    if not isinstance(approval.version, str) or not re.fullmatch(VERSION, approval.version):
        raise PublicationError("invalid version")
    if git is None:
        raise PublicationError("CI results do not correspond to the reviewed commit")
    _check_release_ci(profile, approval, ci)
    if any(prior["version"] == approval.version for prior in entries):
        raise PublicationError("version was already issued")
    entry = git.sign(approval.commit)
    if entry.get("commit") != approval.commit or entry.get("version") != approval.version:
        raise PublicationError("signed release does not match the review")
    return entry


class MemoryStore:
    """Static byte storage with separate paths for metadata and stop notices."""

    def __init__(self) -> None:
        self._objects: dict[str, bytes] = {}
        self._stops: dict[int, bytes] = {}
        self._faults: dict[str | int, str] = {}
        self._in_flight: dict[str | int, bytes] = {}
        self._lock = threading.Lock()
        self.online = True

    def fault_once(self, name: str | int, behavior: str) -> None:
        """Model a readback failure, lost write response or in-flight request."""
        if behavior not in {"before-commit", "lost-response", "in-flight", "read"}:
            raise ValueError("unknown fixture storage fault")
        with self._lock:
            self._faults[name] = behavior

    def _read(self, name: str | int) -> bytes | None:
        if not self.online:
            raise OSError("simulated storage outage")
        if self._faults.get(name) == "read":
            del self._faults[name]
            raise OSError("simulated readback failure")
        if isinstance(name, int):
            return self._stops.get(name)
        return self._objects.get(name)

    def get(self, name: str) -> bytes | None:
        with self._lock:
            return self._read(name)

    def read_metadata(self) -> dict[str, bytes]:
        with self._lock:
            if not self.online:
                raise OSError("simulated metadata outage")
            return self._objects.copy()

    def read_halt(self, generation: int) -> bytes | None:
        with self._lock:
            return self._read(generation)

    def in_flight(self, name: str | int) -> bool:
        with self._lock:
            return name in self._in_flight

    def complete_in_flight(self, name: str | int) -> None:
        """Resolve a fixture transfer whose first part had already been sent."""
        with self._lock:
            self._commit(name, self._in_flight.pop(name))

    def _commit(self, name: str | int, body: bytes) -> None:
        if isinstance(name, str):
            self._objects[name] = body
            return
        saved = self._stops.get(name)
        if saved is not None and body != saved:
            raise PublicationError("conflicting stop notice for this generation")
        self._stops[name] = body

    def _put(self, name: str | int, body: bytes) -> None:
        if not self.online:
            raise OSError("simulated storage outage")
        fault = self._faults.get(name)
        if fault is not None and fault != "read":
            del self._faults[name]
        if fault == "before-commit":
            raise OSError("simulated rejected write")
        if fault == "in-flight":
            self._in_flight[name] = body
            raise OSError("simulated partly transmitted request")
        self._commit(name, body)
        if fault == "lost-response":
            raise OSError("simulated lost write acknowledgment")

    def put_metadata(self, name: str, body: bytes) -> None:
        if name != TIMESTAMP and not _METADATA_NAME.fullmatch(name):
            raise PublicationError("ordinary writer may only publish TUF objects")
        with self._lock:
            self._put(name, body)

    def put_halt(self, generation: int, notice: bytes) -> None:
        with self._lock:
            self._put(generation, notice)


@contextmanager
def _serialized(path: Path) -> Iterator[sqlite3.Connection]:
    """Serialize local state and commit reservations independently of publication."""
    connection = sqlite3.connect(path, isolation_level=None)
    try:
        connection.execute("PRAGMA synchronous = FULL")
        try:
            connection.execute("BEGIN IMMEDIATE")
        except sqlite3.OperationalError as exc:
            if exc.sqlite_errorcode in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise Indeterminate("publication ledger busy, reconcile before retrying") from exc
            raise
        yield connection
        connection.commit()
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.close()


def _stop_ledger(ledger: Path) -> Path:
    return ledger.with_name(ledger.name + ".stop")


def _stop_signal(ledger: Path) -> bool:
    path = _stop_ledger(ledger)
    if not path.exists():
        return False
    connection = sqlite3.connect(path)
    try:
        return connection.execute("SELECT EXISTS(SELECT 1 FROM halt)").fetchone()[0] != 0
    except sqlite3.Error as exc:
        raise PublicationError("cannot establish local stop state") from exc
    finally:
        connection.close()


def _record_stop(path: Path, profile: dict, notice: bytes) -> None:
    """Commit separately so aborting a publication cannot roll back a halt."""
    with _serialized(path) as db:
        db.execute("CREATE TABLE IF NOT EXISTS halt (single INTEGER PRIMARY KEY CHECK (single = 1), "
                   "profile BLOB NOT NULL, notice BLOB NOT NULL)")
        row = db.execute("SELECT profile, notice FROM halt WHERE single = 1").fetchone()
        expected = (encode(profile), notice)
        if row is not None and row != expected:
            raise PublicationError("conflicting local stop notice or profile")
        if row is None:
            db.execute("INSERT INTO halt VALUES (1, ?, ?)", expected)


@dataclass(frozen=True)
class NumberedStop:
    read_stop: Callable[[], incidents.NoticeReply]
    writer: object
    read_dns: Callable[[], tuple]
    continuity: object
    peers: tuple[str, str] = incidents.PEERS
    history: private_history.History | None = field(kw_only=True)


@dataclass(frozen=True)
class StopStatus:
    storage: str
    dns: tuple[str, str]
    confirmed: bool


class EmergencyStop:
    """Activate an authenticated, already signed notice. Retry the same bytes."""

    def __init__(self, ledger: Path, profile: dict, store: MemoryStore,
                 verify_notice: Callable[[bytes], bool], *, numbered: NumberedStop | None = None):
        self.path = _stop_ledger(ledger)
        self.profile = json.loads(encode(profile))
        self.store = store
        self.verify_notice = verify_notice
        self.numbered = numbered
        if numbered is not None and store is not None:
            raise PublicationError("numbered stop requires separate scoped I/O")

    def _status(self, notice):
        def resolver(index):
            def read():
                item = dns()[index]
                return item() if callable(item) else item
            return read

        def public_stop():
            nonlocal observed
            observed = self.numbered.read_stop()
            return observed

        def dns():
            nonlocal answers
            if answers is None:
                try:
                    replies = self.numbered.read_dns()
                    answers = replies if type(replies) is tuple and len(replies) == 2 else (None, None)
                except (OSError, ValueError):
                    answers = (None, None)
            return answers

        observed, answers = None, None
        expected = sha384(notice).hexdigest()
        evidence = incidents.Evidence((resolver(0), resolver(1)), public_stop, self.numbered.peers)
        report = incidents.inspect(self.path.with_name(self.path.name + ".evidence"), self.profile, evidence)
        storage = report.stop
        if storage == "valid" and (report.stop_sha384 != expected or observed.raw != notice):
            storage = "conflict"
        dns_status = tuple("matches" if actual == expected else "conflict" if actual is not None else status
                           for status, actual in zip(report.dns, report.dns_sha384))
        return StopStatus(storage, dns_status, storage == "valid" and report.confirms_stop(expected))

    def status(self, notice):
        """Check stop visibility separately from the two validating DNS commitments."""
        if self.numbered is None or self.verify_notice(notice) is not True:
            raise PublicationError("invalid numbered stop status request")
        return self._status(notice)

    def _activate_numbered(self, notice):
        status = self._status(notice)
        if status.storage in ("invalid", "conflict", "valid"):
            return status
        # Only the independently signed and locally latched bytes can be
        # sent. Another copy of those bytes may already be in flight.
        try:
            self.numbered.writer.put("stop.json", notice)
        except (OSError, ValueError):
            pass
        return self._status(notice)

    def _archive_emergency(self, kind, body):
        from . import records

        try:
            history = self.numbered.history
            if history.scope != records.scope(self.profile):
                return False
            history.emergency(kind, encode(body))
        except (ValueError, OSError):
            return False
        return True

    def _activate_numbered_stop(self, notice):
        expected = sha384(notice).hexdigest()
        retirement_failed = False
        try:
            self.numbered.continuity.retire(self.profile, expected)
        except Indeterminate:
            retirement_failed = True
        _record_stop(self.path, self.profile, notice)
        # Use each archive operation once. Public withdrawal must still run
        # when the archive cannot confirm that it retained either record.
        missing = []
        history = self.numbered.history
        if history is not None and not self._archive_emergency("intent", {"notice_sha384": expected}):
            missing.append("intent")
        status = self._activate_numbered(notice)
        if history is not None and not self._archive_emergency(
                "activation", {"notice_sha384": expected, "storage": status.storage,
                               "dns": list(status.dns), "confirmed": int(status.confirmed)}):
            missing.append("activation")
        follow_up = ""
        if missing:
            follow_up = (f"; private history recording unconfirmed ({', '.join(missing)}), "
                         "independent follow-up required")
        if status.storage in ("invalid", "conflict"):
            raise PublicationError(f"conflicting public stop notice{follow_up}")
        if not status.confirmed:
            if status.storage == "valid":
                raise Indeterminate(f"stop visible, independent DNS commitments unconfirmed{follow_up}")
            raise Indeterminate(f"stop requested locally, public stop unconfirmed{follow_up}")
        if retirement_failed:
            raise Indeterminate(f"public stop confirmed, continuity retirement unavailable{follow_up}")
        if missing:
            raise Indeterminate(f"public stop confirmed{follow_up}")

    def activate(self, notice: bytes) -> None:
        # The callback must authenticate the notice against the selected profile.
        if self.verify_notice(notice) is not True:
            raise PublicationError("invalid stop notice")
        if self.numbered is not None:
            self._activate_numbered_stop(notice)
            return
        _record_stop(self.path, self.profile, notice)
        # A failed or delayed upload still blocks routine publication locally.
        generation = self.profile["generation"]
        try:
            current = self.store.read_halt(generation)
            if current is not None and current != notice:
                raise PublicationError("conflicting public stop notice")
            if current is None and not self.store.in_flight(generation):
                self.store.put_halt(generation, notice)
        except OSError:
            # The write may have landed. Require independent readback.
            pass
        try:
            if self.store.read_halt(generation) == notice and not self.store.in_flight(generation):
                return
        except OSError:
            pass
        raise Indeterminate("stop requested locally, public stop unconfirmed")


class Publisher:
    """Persist exact signed bytes before simulated remote writes."""

    def __init__(self, ledger: Path, profile: dict, store: MemoryStore,
                 sign_policy: Callable[[int, bytes, int], dict[str, bytes]],
                 *, recovery_policy: dict | None = None,
                 verify_public: Callable[[dict, int], None] | None = None):
        self.path = ledger
        self.profile = json.loads(encode(profile))
        self.store = store
        self.sign_policy = sign_policy
        self.verify_public = verify_public
        with _serialized(ledger) as db:
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='history_pin'").fetchone():
                raise PublicationError("numbered publication journal requires its original controller")
            db.execute("CREATE TABLE IF NOT EXISTS identity "
                       "(single INTEGER PRIMARY KEY CHECK (single = 1), profile BLOB NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS approval "
                       "(revision INTEGER PRIMARY KEY, policy BLOB NOT NULL, release BLOB, "
                       "published INTEGER NOT NULL CHECK (published IN (0, 1)))")
            db.execute("CREATE TABLE IF NOT EXISTS object "
                       "(revision INTEGER NOT NULL, name TEXT NOT NULL, contents BLOB NOT NULL, "
                       "PRIMARY KEY (revision, name))")
            db.execute("INSERT OR IGNORE INTO identity VALUES (1, ?)", (encode(self.profile),))
            pinned = db.execute("SELECT profile FROM identity").fetchone()[0]
            if pinned != encode(self.profile):
                raise PublicationError("publication ledger belongs to a different profile")
            if recovery_policy is not None:
                self._seed_recovery(db, recovery_policy)
            if self.profile["generation"] > 1 and self._active(db) is None:
                raise PublicationError("independent recovery is required to seed a new generation")

    def _seed_recovery(self, db: sqlite3.Connection, policy: dict) -> None:
        """Record replacement state already authenticated by independent recovery."""
        if self.profile["generation"] <= 1 or policy.get("revision") != 1:
            raise PublicationError("expected an independently recovered initial policy")
        body = encode(policy)
        saved = db.execute("SELECT policy FROM approval WHERE revision = 1 AND published = 1").fetchone()
        if saved is not None:
            if saved[0] != body:
                raise PublicationError("conflicting recovery policy")
            return
        self._check_running()
        validate_policy(policy, self.profile, policy["approved"])
        public = self.store.read_metadata()
        target = digest(body) + ".policy"
        names = (TIMESTAMP, "1.snapshot.json", "1.targets.json", target)
        if any(not public.get(name) for name in names) or public[target] != body:
            raise PublicationError("independently authenticated replacement policy is missing")
        db.execute("INSERT INTO approval VALUES (1, ?, NULL, 1)", (body,))
        db.executemany("INSERT INTO object VALUES (1, ?, ?)", [(name, public[name]) for name in names])

    def _check_running(self) -> None:
        if _stop_signal(self.path):
            raise PublicationError("generation stopped")
        try:
            stopped = self.store.read_halt(self.profile["generation"])
        except OSError as exc:
            raise Indeterminate("stop path unavailable") from exc
        # A different operator may have activated this notice. Keep the
        # candidate outside the ordinary transaction so even an interruption
        # during authentication cannot let a retry forget it.
        observed = self.path.with_name(self.path.name + ".observed-stop")
        if journal.remember_stop(observed, self.profile, stopped) is not None:
            raise PublicationError("generation stopped")
        # Local activation could have occurred while reading the public path.
        if _stop_signal(self.path):
            raise PublicationError("generation stopped")

    @staticmethod
    def _active(db: sqlite3.Connection) -> dict | None:
        row = db.execute("SELECT policy FROM approval WHERE published = 1 "
                         "ORDER BY revision DESC LIMIT 1").fetchone()
        return json.loads(row[0]) if row is not None else None

    def active(self) -> dict | None:
        """Read the last completely acknowledged policy for this local ledger."""
        with _serialized(self.path) as db:
            return self._active(db)

    def _prepare(self, approval: Review | Renewal, now: int, ci: CIResult | None,
                 git: GitRelease | None) -> None:
        with _serialized(self.path) as db:
            self._check_running()
            if db.execute("SELECT 1 FROM approval WHERE published = 0").fetchone() is not None:
                raise Indeterminate("reconcile the reserved publication before issuing another approval")
            previous = self._active(db)
            revision = 0 if previous is None else previous["revision"]
            expected = (self.profile["project"], self.profile["generation"], revision, now)
            if (approval.project, approval.generation, approval.expected_revision, approval.approved_at) != expected:
                raise PublicationError("approval must match project, generation, predecessor and current time")
            if previous is not None and now < previous["approved"]:
                raise PublicationError("approval clock regressed")
            entries = [] if previous is None else previous["releases"].copy()
            denied = [] if previous is None else previous["denied"].copy()
            entry = None
            if isinstance(approval, Review):
                entry = reviewed_tag(self.profile, approval, ci, git, now, entries)
                entries.append(entry)
            elif previous is None:
                raise PublicationError("initial approval requires a reviewed release")
            policy = {
                "kind": "policy-v1",
                "project": self.profile["project"],
                "generation": self.profile["generation"],
                "revision": revision + 1,
                "approved": now,
                "expires": now + self.profile["lifetime"],
                "previous": None if previous is None else digest(encode(previous)),
                "releases": entries,
                "denied": denied,
            }
            validate_policy(policy, self.profile, now, previous)
            if entry is not None:
                git.verify(entry, "local")
            self._check_running()
            policy_bytes = encode(policy)
            version = revision + 1
            target = digest(policy_bytes) + ".policy"
            contents = self.sign_policy(version, policy_bytes, now)
            expected_names = {TIMESTAMP, f"{version}.snapshot.json", f"{version}.targets.json", target}
            if set(contents) != expected_names or contents[target] != policy_bytes:
                raise PublicationError("unexpected publication batch")
            if any(not isinstance(body, bytes) or not body for body in contents.values()):
                raise PublicationError("publisher expected complete signed bytes")
            db.execute("INSERT INTO approval VALUES (?, ?, ?, 0)",
                       (revision + 1, encode(policy), None if entry is None else encode(entry)))
            db.executemany("INSERT INTO object VALUES (?, ?, ?)",
                           [(revision + 1, name, body) for name, body in contents.items()])

    def release(self, review: Review, results: CIResult, git: GitRelease, now: int) -> dict:
        self._prepare(review, now, results, git)
        return self.resume(now, git)

    def renew(self, review: Renewal, now: int) -> dict:
        self._prepare(review, now, None, None)
        return self.resume(now)

    def _write(self, name: str, body: bytes, predecessor: bytes | None = None) -> None:
        try:
            current = self.store.get(name)
            if self.store.in_flight(name):
                raise Indeterminate(f"outstanding request for {name}")
            if current == body:
                return
            if current != predecessor:
                raise PublicationError(f"conflicting bytes at {name}")
            self.store.put_metadata(name, body)
        except OSError:
            # A successful independent read may reconcile a lost acknowledgment.
            pass
        try:
            if self.store.get(name) == body and not self.store.in_flight(name):
                return
        except OSError:
            pass
        raise Indeterminate(f"write unconfirmed for {name}")

    def resume(self, now: int, git: GitRelease | None = None) -> dict:
        """Resume the existing reservation of identical signed bytes."""
        with _serialized(self.path) as db:
            self._check_running()
            pending = db.execute("SELECT revision, policy, release FROM approval WHERE published = 0").fetchone()
            if pending is None:
                active = self._active(db)
                if active is None:
                    raise PublicationError("no publication to resume")
                return active
            revision, policy_bytes, entry_bytes = pending
            policy = json.loads(policy_bytes)
            if not policy["approved"] <= now < policy["expires"]:
                raise PublicationError("reserved approval is outside its validity interval")
            if entry_bytes is not None:
                if git is None:
                    raise PublicationError("release reconciliation requires its Git adapter")
                entry = json.loads(entry_bytes)
                git.verify(entry, "local")
                git.draft(entry)
                git.verify(entry, "remote")
            contents = dict(db.execute("SELECT name, contents FROM object WHERE revision = ?", (revision,)))
            predecessor = db.execute("SELECT contents FROM object INNER JOIN approval USING (revision) "
                                     "WHERE published = 1 AND name = ? ORDER BY revision DESC LIMIT 1",
                                     (TIMESTAMP,)).fetchone()
            timestamp = contents.pop(TIMESTAMP)
            for name, body in sorted(contents.items()):
                self._check_running()
                self._write(name, body)
            self._check_running()
            self._write(TIMESTAMP, timestamp, None if predecessor is None else predecessor[0])
            self._check_running()
            public = self.store.read_metadata()
            if any(public.get(name) != body for name, body in {**contents, TIMESTAMP: timestamp}.items()):
                raise Indeterminate("published batch failed anonymous readback")
            if self.verify_public:
                self.verify_public(policy, now)
            self._check_running()
            if entry_bytes is not None:
                git.publish(entry)
                git.verify(entry, "post")
            self._check_running()
            db.execute("UPDATE approval SET published = 1 WHERE revision = ?", (revision,))
            return policy


@dataclass(frozen=True)
class Alert:
    state: str
    deadline: int | None


def inspect_expiry(read: Callable[[], tuple[dict, tuple[int, ...]]],
                   now: int, due: int) -> Alert:
    """Evaluate independently retrieved policy and all relevant upstream deadlines."""
    try:
        policy, deadlines = read()
        deadline = min(policy["expires"], *deadlines) if deadlines else policy["expires"]
    except (OSError, ValueError, KeyError):
        return Alert("unverified", None)
    if now >= deadline:
        return Alert("expired", deadline)
    if deadline - now <= 86400:
        return Alert("urgent", deadline)
    if now >= due and policy["approved"] < due:
        return Alert("missed", deadline)
    return Alert("healthy", deadline)
