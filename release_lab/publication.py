"""Candidate 02 supervised publication and historical reconciliation."""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

from . import contract as c, incidents, journal, records
from .publisher import (
    TIMESTAMP, CIResult, EmergencyStop, Indeterminate, MemoryStore, PublicationError,
    Renewal, Review, _serialized, _stop_signal, reviewed_tag,
)

__all__ = [
    "Approval", "CIResult", "Change", "EmergencyStop", "HistoricalEvidence", "Indeterminate",
    "MemoryStore", "PublicationError", "Publisher", "Renewal", "Review",
    "StalledReservation", "TIMESTAMP",
]

_CHANGES = ("releases", "denied", "kit", "locations")
_PENDING, _CONFIRMED, _HISTORY = 0, 1, 2


@dataclass(frozen=True)
class Approval:
    """One simulated human decision, frozen independently of mutable display inputs."""

    request: Review | Renewal
    preview: bytes

    @classmethod
    def confirm(cls, request, displayed):
        return cls(request, c.encode(displayed))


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


class Publisher:
    """Preserve reservations through publication and reconcile expiry as history."""

    def __init__(self, path: Path, profile: dict, anchor: bytes, store: MemoryStore,
                 sign_policy, gate, observe, evidence, *, clock=None, preflight=None):
        self.path, self.anchor, self.store = path, anchor, store
        self.sign_policy, self.gate, self.observe = sign_policy, gate, observe
        self.evidence, self.clock, self.preflight = evidence, clock, preflight
        self.profile = records.profile(c.encode(profile), records.scope(profile)["profile"],
                                       profile["project"], anchor)
        self.scope = records.scope(self.profile)
        self.write_log = path.with_name(path.name + ".writes")
        self.intent_log = path.with_name(path.name + ".release-intent")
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

    def _sample(self, supplied):
        now = supplied if self.clock is None else self.clock()
        c.integer(now)
        return now

    def _remember_time(self, now):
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

    @staticmethod
    def _policy(row):
        return records.decode(row[1], 512000) if row is not None else None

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

    def summary(self, revision=None):
        """Read the supervised review summary for an exact or latest reservation."""
        with _serialized(self.path) as db:
            if revision is None:
                row = db.execute("SELECT review FROM decisions ORDER BY revision DESC LIMIT 1").fetchone()
            else:
                row = db.execute("SELECT review FROM decisions WHERE revision=?", (revision,)).fetchone()
            return c.decode(row[0]) if row is not None else None

    def _batch(self, db, revision):
        return dict(db.execute("SELECT name, contents FROM batch WHERE revision=?", (revision,)))

    def _fetch(self, raw, objects, now, previous=None):
        with tempfile.TemporaryDirectory(prefix="policy-verification-") as tmp:
            policy, deadline = records.fetch(self.profile, self.anchor, objects, now,
                                             Path(tmp) / "tuf", previous)
        if c.encode(policy) != raw:
            raise PublicationError("authenticated batch contains a different policy")
        return deadline

    @staticmethod
    def _names(revision, raw):
        return {TIMESTAMP, f"{revision}.targets.json", f"{revision}.snapshot.json",
                c.digest(raw) + ".policy"}

    def _summary(self, db, policy, previous, deadline, operation):
        row = db.execute("SELECT observation FROM decisions WHERE observation IS NOT NULL "
                         "ORDER BY revision DESC LIMIT 1").fetchone()
        changes = {field: {"prior": None if previous is None else previous[field],
                           "next": policy[field]} for field in _CHANGES
                   if previous is None or previous[field] != policy[field]}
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

    def _release_tag(self, review, ci, git, now, entries, intent):
        def sign(commit):
            # reviewed_tag has checked the reviewed identities and CI before
            # invoking the adapter. Journal first so failed signing is retryable.
            journal.save(self.intent_log, intent)
            return git.sign(commit)

        return reviewed_tag(self.profile, review, ci, None if git is None else
                            SimpleNamespace(sign=sign), now, entries)

    def _check_release_intent(self, db, preview):
        intent = {key: preview[key] for key in ("scope", "previous_policy", "revision",
                                               "version", "commit", "kit", "locations")}
        saved = self._release_intent(db)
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
        return dict(kind="policy-v2", **self.scope,
                    revision=1 if previous is None else previous["revision"] + 1,
                    approved=now, expires=now + self.profile["lifetime"],
                    previous=None if previous is None else c.digest(c.encode(previous)),
                    releases=[] if previous is None else previous["releases"].copy(),
                    denied=[] if previous is None else previous["denied"],
                    kit=kit if kit is not None else previous["kit"] if previous else None,
                    locations=locations if locations is not None
                    else previous["locations"] if previous else None)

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

    def _release_preview(self, review, policy, deadline):
        # The signed tag object is generated locally after review. Its commit
        # and version are reviewed here, and the adapter verifies the full entry.
        return dict(scope=self.scope.copy(), operation="release",
                    previous_policy=policy["previous"], revision=policy["revision"],
                    approved=policy["approved"], deadline=deadline, version=review.version,
                    commit=review.commit, kit=policy["kit"], locations=policy["locations"])

    def preview_release(self, review, planned_role_deadline, *, kit=None, locations=None):
        """Display the release identity, material inputs and effective deadline."""
        with _serialized(self.path) as db:
            now = self._start(review.approved_at)
            previous = self._predecessor(db, now, release=True)
            self._check_review(review, previous, now)
            proposed = self._new_policy(previous, now, kit, locations)
            deadline = self._planned_deadline(proposed, planned_role_deadline)
            preview = self._release_preview(review, proposed, deadline)
            self._check_release_intent(db, preview)
            return records.decode(c.encode(preview), 512000)

    def _save(self, db, policy, raw, contents, deadline, status, entry, summary):
        revision = policy["revision"]
        db.execute("INSERT INTO decisions VALUES (?, ?, ?, ?, ?, ?, NULL)",
                   (revision, raw, None if entry is None else c.encode(entry), deadline,
                    status, c.encode(summary)))
        db.executemany("INSERT INTO batch VALUES (?, ?, ?)",
                       ((revision, name, contents[name]) for name in self._names(revision, raw)))

    def seed(self, policy, now):
        """Record a replacement first decision from independent recovery evidence."""
        with _serialized(self.path) as db:
            now = self._start(now)
            if self.profile["generation"] <= 1 or policy["revision"] != 1:
                raise PublicationError("expected a recovered first decision")
            row = db.execute("SELECT policy FROM decisions WHERE revision=1 AND status=?",
                             (_CONFIRMED,)).fetchone()
            raw = c.encode(policy)
            if row is not None:
                if row[0] != raw:
                    raise PublicationError("conflicting recovered decision")
                return policy
            public = self.store.read_metadata()
            if not self._names(1, raw) <= public.keys():
                raise Indeterminate("recovered batch missing from store")
            deadline = self._fetch(raw, public, now)
            self._check_running()
            self._save(db, policy, raw, public, deadline, _CONFIRMED, None,
                       self._summary(db, policy, None, deadline, "recovery"))
            return policy

    def _check_review(self, review, previous, now):
        revision = 0 if previous is None else previous["revision"]
        if (type(review.generation) is not int or type(review.expected_revision) is not int
                or type(review.approved_at) is not int):
            raise PublicationError("approval numeric fields must be integers")
        if (review.project, review.generation, review.expected_revision, review.approved_at) != (
                self.scope["project"], self.scope["generation"], revision, now):
            raise PublicationError("approval must match project, generation, predecessor and current time")
        if previous is None and (type(review) is not Review or self.scope["generation"] != 1):
            raise PublicationError("first publication requires a reviewed release or independent recovery")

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
                 change=None, preview=None):
        with _serialized(self.path) as db:
            now = self._start(now)
            expected_review = {"release": Review, "renewal": Renewal, "change": Change}[operation]
            if type(review) is not expected_review:
                raise PublicationError(f"{operation} requires explicit review")
            if operation in {"release", "renewal"} and type(preview) is not dict:
                raise PublicationError(f"{operation} requires its approved preview")
            previous = self._predecessor(db, now, release=operation == "release")
            self._check_review(review, previous, now)
            entry = None
            if operation == "change":
                policy = records.decode(c.encode(change), 512000)
                expected_deadline = self._planned_deadline(policy, review.deadline)
                if (review.policy_digest != c.digest(c.encode(policy)) or
                        expected_deadline != review.deadline):
                    raise PublicationError("material policy differs from approval; obtain a fresh review")
            else:
                policy = records.decode(c.encode(self._new_policy(previous, now, kit, locations)),
                                        512000)
                expected_deadline = self._planned_deadline(policy, preview.get("deadline"))
                if operation == "release":
                    expected = self._release_preview(review, policy, expected_deadline)
                    if c.encode(expected) != c.encode(preview):
                        raise PublicationError("release differs from preview; obtain a fresh review")
                    intent = self._check_release_intent(db, expected)
                    # Check all known policy fields before creating an immutable tag.
                    candidate = dict(version=review.version, commit=review.commit,
                                     signer=self.profile["signers"][0], tag="0" * 40)
                    proposed = dict(policy, releases=[*policy["releases"], candidate])
                    records.policy(self.profile, c.encode(proposed), now, previous)
                    if self._needs_preflight(policy, previous):
                        if previous is not None:
                            raise PublicationError("kit and location changes require their own review")
                        self._preflight(proposed, self._now(now))
                    self._check_historical_drafts(db, policy["denied"])
                    self._check_running()
                    self._check_window(now, policy, expected_deadline)
                    entry = self._release_tag(review, ci, git, now, policy["releases"], intent)
                    policy["releases"].append(entry)
                else:
                    expected = self._summary(db, policy, previous, expected_deadline, operation)
                    if c.encode(expected) != c.encode(preview):
                        raise PublicationError("renewal differs from preview; obtain a fresh review")
            raw = c.encode(policy)
            records.policy(self.profile, raw, now, previous)
            revision = policy["revision"]
            if revision != (1 if previous is None else previous["revision"] + 1) or policy["approved"] != now:
                raise PublicationError("reviewed policy revision or approval time mismatch")
            if previous is not None:
                differences = {key for key in _CHANGES if policy[key] != previous[key]}
                permitted = ({"releases"} if operation == "release" else
                             {"denied", "kit", "locations"} if operation == "change" else set())
                if not differences <= permitted or operation == "change" and not differences:
                    raise PublicationError("policy change requires its own appropriate review")
            self._check_historical_drafts(db, policy["denied"])
            if operation == "change" and self._needs_preflight(policy, previous):
                self._preflight(policy, self._now(now))
            if entry is not None:
                git.verify(entry, "local")
            self._check_running()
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
            self._save(db, policy, raw, contents, deadline, _PENDING, entry, summary)

    def release(self, approval: Approval, ci: CIResult, git, now, *, kit=None, locations=None):
        if type(approval) is not Approval:
            raise PublicationError("release requires a confirmed preview")
        self._prepare("release", approval.request, now, ci, git, kit, locations,
                      preview=c.decode(approval.preview))
        return self.resume(now, git)

    def renew(self, approval: Approval, now):
        if type(approval) is not Approval:
            raise PublicationError("renewal requires a confirmed preview")
        self._prepare("renewal", approval.request, now,
                      preview=c.decode(approval.preview))
        return self.resume(now)

    def change(self, review: Change, policy: dict, now):
        self._prepare("change", review, now, change=policy)
        return self.resume(now)

    def _record_write(self, revision, name, unresolved):
        current = c.decode(self.write_log.read_bytes()) if self.write_log.exists() else {}
        writes = current["writes"] if current.get("revision") == revision else {}
        writes[name] = unresolved
        journal.save(self.write_log, dict(scope=self.scope, revision=revision, writes=writes))

    def _write(self, revision, name, contents, guard, predecessor=None):
        try:
            got = self.store.get(name)
            if self.store.in_flight(name):
                raise Indeterminate(f"outstanding request for {name}")
            if got == contents:
                self._record_write(revision, name, False)
                return
            if got != predecessor:
                raise PublicationError(f"conflicting bytes at {name}")
            guard()
            self._record_write(revision, name, True)
            guard()
            self.store.put_metadata(name, contents)
        except OSError:
            # The transport can lose its acknowledgment after committing.
            pass
        try:
            if self.store.get(name) == contents and not self.store.in_flight(name):
                self._record_write(revision, name, False)
                return
        except OSError:
            pass
        raise Indeterminate(f"write unconfirmed for {name}")

    def resume(self, now, git=None):
        with _serialized(self.path) as db:
            now = self._start(now)
            pending = self._row(db, _PENDING)
            if pending is None:
                head = self._row(db, _CONFIRMED)
                if head is None or head[4] == _HISTORY:
                    raise PublicationError("no current publication to resume")
                policy = self._policy(head)
                self._check_window(now, policy, head[3])
                return policy
            revision, raw, entry_bytes, deadline, _, _ = pending
            policy = self._policy(pending)

            def guard():
                checked = self._start(now)
                if checked >= deadline:
                    raise self._stalled(revision, "approval is outside its validity interval")
                if checked < policy["approved"]:
                    raise PublicationError("reserved approval is outside its validity interval")
                return checked

            guard()
            if self.gate is None or self.observe is None:
                raise Indeterminate("independent observer unavailable")
            prior = self._row(db, _CONFIRMED)
            material = self._needs_preflight(policy, self._policy(prior))
            if material:
                self._preflight(policy, guard())
                guard()
            if entry_bytes is not None:
                if git is None:
                    raise PublicationError("release reconciliation requires its Git adapter")
                entry = records.decode(entry_bytes)
                git.verify(entry, "local")
                git.draft(entry)
                git.verify(entry, "remote")
            batch = self._batch(db, revision)
            predecessor = None if prior is None else self._batch(db, prior[0])[TIMESTAMP]
            names = sorted(name for name in batch if name != TIMESTAMP) + [TIMESTAMP]

            for name in names:
                # Staging may outlast availability. Check again at the visibility boundary.
                if name == TIMESTAMP and material:
                    self._preflight(policy, guard())
                guard()
                self._write(revision, name, batch[name], guard,
                            predecessor if name == TIMESTAMP else None)
            public = self.store.read_metadata()
            if any(public.get(name) != batch[name] for name in names):
                raise Indeterminate("published batch failed anonymous readback")
            issued = guard()
            request = self.gate.issue(issued)
            try:
                reply = self.observe(request, issued)
            except (OSError, ValueError) as exc:
                raise Indeterminate(f"independent observation failed: {exc}") from exc
            received = self._sample(now)
            failure = None
            try:
                self._remember_time(received)
            finally:
                # The gate latches an authenticated withdrawal even when this
                # ordinary receipt arrived late or the clock regressed.
                try:
                    receipt = self.gate.accept(reply, received, (revision, records.H(raw), deadline))
                except (OSError, ValueError) as exc:
                    failure = exc
            guard()
            if failure is not None:
                raise Indeterminate(f"independent observation failed: {failure}") from failure
            if entry_bytes is not None:
                git.publish(entry)
                git.verify(entry, "post")
            guard()
            db.execute("UPDATE decisions SET status=?, observation=? WHERE revision=?",
                       (_CONFIRMED, c.encode(receipt), revision))
            return policy

    def reconcile(self, now, independent):
        """Account for an expired confirmed publication without replaying bytes."""
        with _serialized(self.path) as db:
            now = self._start(now)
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
                if evidence.outstanding != () or any(self.store.in_flight(name) for name in batch):
                    raise Indeterminate("historical publication has unresolved writes")
                if any(evidence.archived_objects.get(name) != body or
                       evidence.public_objects.get(name) != body for name, body in batch.items()):
                    raise Indeterminate("historical batch conflicts or is missing")
                policy = self._policy(pending)
                previous = self._policy(self._row(db, _CONFIRMED))
                if self._fetch(raw, evidence.archived_objects, policy["approved"], previous) != deadline:
                    raise Indeterminate("historical deadline mismatch")
                self._check_running()
                # The ledger update is the only mutation. A crash leaves the original reservation.
                db.execute("UPDATE decisions SET status=? WHERE revision=?", (_HISTORY, revision))
            except Indeterminate as exc:
                raise self._stalled(revision, str(exc)) from exc
            except (InterruptedError, PublicationError) as exc:
                journal.save(self.diagnostic, dict(scope=self.scope, revision=revision, reason=str(exc)))
                raise
            except (OSError, ValueError) as exc:
                raise self._stalled(revision, str(exc)) from exc
            return policy
