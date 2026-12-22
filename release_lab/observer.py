"""Independent publication observations and offline renewal oversight."""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

from . import contract as c, incidents, journal, records
from .publisher import _serialized

_EXCHANGE_LIMIT = 8192
_SLUG = r"[a-z][a-z0-9-]{0,62}"
_CHALLENGE = r"[a-f0-9]{64}"
_SHA384 = r"[a-f0-9]{96}"
_DIRECT = {"check", "hold", "unknown"}
_STOP = {"absent", "valid", "invalid", "unknown"}
_TUESDAY = 1
_NY = ZoneInfo("America/New_York")


def _positive(value):
    return type(value) is int and value > 0


def _match(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _extension(body, kind):
    if body.get("kind") != kind + "-v2":
        c.require(body.get("kind") == kind + "-v1", "observation identity")
        return ""
    count = body.get("companions")
    c.require(_positive(count) and count <= 128, "invalid companion count")
    return " companions"


def _request(raw, scope, name):
    body = records.decode(raw, _EXCHANGE_LIMIT)
    c.fields(body, "kind project generation profile observer challenge issued until"
             + _extension(body, "observe"))
    c.require(all(body[key] == value for key, value in scope.items())
              and body["observer"] == name, "observation request identity")
    c.require(_match(body["challenge"], _CHALLENGE) and _positive(body["issued"])
              and _positive(body["until"]) and body["until"] == body["issued"] + 120,
              "observation request timing or challenge")
    return body


def _receipt(raw, scope, name):
    body = records.decode(raw, _EXCHANGE_LIMIT)
    c.fields(body, "kind project generation profile observer challenge observed revision policy deadline "
                   "dns dns_sha384 stop stop_sha384" + _extension(body, "receipt"))
    c.require(all(body[key] == value for key, value in scope.items())
              and body["observer"] == name, "receipt identity")
    c.require(_match(body["challenge"], _CHALLENGE) and _positive(body["observed"]),
              "receipt challenge or observed time")
    dns, digests = body["dns"], body["dns_sha384"]
    c.require(type(dns) is list and type(digests) is list and len(dns) == len(digests) == 2,
              "receipt resolver evidence")
    for verdict, digest in zip(dns, digests):
        c.require(isinstance(verdict, str) and verdict in _DIRECT
                  and (_match(digest, _SHA384) if verdict == "hold" else digest is None),
                  "receipt resolver verdict or digest")
    stop = body["stop"]
    c.require(isinstance(stop, str) and stop in _STOP
              and (_match(body["stop_sha384"], _SHA384) if stop == "valid"
                   else body["stop_sha384"] is None), "receipt stop verdict or digest")
    return body


@dataclass(frozen=True, eq=False)
class Peer:
    """Opaque simulated transport identity, pinned separately from the byte store."""

    name: str

    def __post_init__(self):
        c.require(_match(self.name, _SLUG), "invalid observer identity")


@dataclass(frozen=True)
class Reply:
    """Transport-authenticated peer and payload. JSON alone carries no identity."""

    peer: Peer
    raw: bytes


class Gate:
    """Persist one challenge per attempt, consume it once and invalidate on restart."""

    def __init__(self, path: Path, profile: dict, peer: Peer):
        self.path, self.scope, self.peer = path, records.scope(profile), peer
        self.session = secrets.token_hex(32)
        with _serialized(path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS gate (id INT PRIMARY KEY CHECK (id=1), "
                       "scope BLOB, peer TEXT, session TEXT, pending BLOB, incident BLOB, "
                       "floor INT NOT NULL)")
            db.execute("INSERT OR IGNORE INTO gate VALUES (1, ?, ?, ?, NULL, NULL, 0)",
                       (c.encode(self.scope), peer.name, self.session))
            row = db.execute("SELECT scope, peer FROM gate").fetchone()
            c.require(row == (c.encode(self.scope), peer.name), "observation gate identity mismatch")
            db.execute("UPDATE gate SET session=?, pending=NULL", (self.session,))

    def issue(self, now: int, *, companions=0) -> bytes:
        c.integer(now)
        c.require(type(companions) is int and 0 <= companions <= 128, "invalid companion count")
        request = dict(kind="observe-v1", **self.scope, observer=self.peer.name,
                       challenge=secrets.token_hex(32), issued=now, until=now + 120)
        if companions:
            request.update(kind="observe-v2", companions=companions)
        request = c.encode(request)
        with _serialized(self.path) as db:
            session, floor = db.execute("SELECT session, floor FROM gate").fetchone()
            c.require(session == self.session, "observation gate restarted")
            c.require(now >= floor, "observation controller clock regressed")
            db.execute("UPDATE gate SET pending=?, floor=?", (request, now))
        return request

    def incident(self) -> dict | None:
        with _serialized(self.path) as db:
            row = db.execute("SELECT incident FROM gate").fetchone()[0]
        return None if row is None else records.decode(row, _EXCHANGE_LIMIT)

    def accept(self, reply: Reply, now: int, expected: tuple[int, str, int]) -> dict:
        # Preserve learned withdrawal before reporting a failed ordinary exchange.
        failure = None
        body = None
        with _serialized(self.path) as db:
            session, raw, retired, floor = db.execute(
                "SELECT session, pending, incident, floor FROM gate").fetchone()
            if session == self.session:
                valid_clock = _positive(now) and now < 2**63
                db.execute("UPDATE gate SET pending=NULL, floor=?",
                           (max(floor, now) if valid_clock else floor,))
            try:
                c.require(isinstance(reply, Reply) and reply.peer is self.peer,
                          "receipt lacks the pinned authenticated peer")
                body = _receipt(reply.raw, self.scope, self.peer.name)
                if "hold" in body["dns"] or body["stop"] == "valid":
                    db.execute("UPDATE gate SET incident=?", (reply.raw,))
                    raise ValueError("observation reports withdrawal")
                c.integer(now)
                c.require(retired is None, "observer withdrawal remains latched")
                c.require(session == self.session and raw is not None, "no outstanding observation")
                c.require(now >= floor, "observation controller clock regressed")
                request = _request(raw, self.scope, self.peer.name)
                c.require(body["challenge"] == request["challenge"], "observation challenge mismatch")
                c.require(body.get("companions") == request.get("companions"),
                          "missing companion observation")
                c.require(request["issued"] <= body["observed"] <= now < request["until"],
                          "observation outside challenge window")
                c.require(body["dns"] == ["check", "check"] and body["stop"] == "absent",
                          "incomplete incident readback")
                triple = body["revision"], body["policy"], body["deadline"]
                c.require(_positive(triple[0]) and _match(triple[1], _SHA384) and _positive(triple[2])
                          and triple == expected and now < triple[2], "unverified or mismatched decision")
            except ValueError as exc:
                failure = exc
        if failure is not None:
            raise failure
        return body


@dataclass(frozen=True)
class Evaluation:
    """Carry the conservative deadline even when the receipt decision is unavailable."""

    scope: dict
    now: int
    policy: dict | None
    deadline: int | None
    dns: list
    dns_sha384: list
    stop: str
    stop_sha384: str | None
    withdrawal: bool
    error: str | None
    regressed: bool = False

    @property
    def decision(self):
        if self.policy is None:
            return None, None, None
        return self.policy["revision"], records.H(c.encode(self.policy)), self.deadline


class Observer:
    """Read anonymously under independent local trust, without signing authority."""

    def __init__(self, home: Path, profile: dict, anchor: bytes, peer: Peer, installed, *,
                 coverage=None):
        self.coverage = coverage
        self.home, self.anchor, self.peer, self.installed = home, anchor, peer, installed
        self.profile = records.profile(c.encode(profile), records.scope(profile)["profile"],
                                       profile["project"], anchor)
        self.scope = records.scope(self.profile)
        home.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = home / "observation.json"
        self.lock = home / "observation.lock"
        with _serialized(self.lock):
            if self.path.exists():
                self._state()
            else:
                journal.save(self.path, dict(scope=self.scope, peer=peer.name, now=0,
                                             policy=None, deadline=None))

    def _state(self):
        state = c.decode(self.path.read_bytes())
        c.require(state["scope"] == self.scope and state["peer"] == self.peer.name,
                  "observer state identity mismatch")
        return state

    def _incidents(self, read_incidents):
        try:
            evidence = read_incidents()
        except (OSError, ValueError):
            evidence = None
        return incidents.inspect(self.home / "incidents", self.profile, evidence)

    def evaluate(self, now: int, read_objects, read_incidents, *, companions=0) -> Evaluation:
        c.integer(now)
        with _serialized(self.lock):
            state = self._state()
            regressed = now < state["now"]
            if now > state["now"]:
                # A failed incident or metadata read must still retain this time.
                state["now"] = now
                journal.save(self.path, state)
            first = self._incidents(read_incidents)
            decision, deadline, error = None, None, None
            try:
                c.require(not regressed, "observer clock regressed")
                objects = read_objects()
                policy, deadline = records.fetch(self.profile, self.anchor, objects, now,
                                                 self.home / "tuf", state["policy"], coverage=self.coverage)
                # Keep authenticated continuity even if the installed kit cannot confirm the policy.
                state["policy"] = policy
                minimum = policy["kit"]["body"]["minimum"]
                installed = self.installed(policy)
                c.require(_positive(installed) and minimum <= installed <= policy["kit"]["body"]["revision"],
                          "observer installed kit is incompatible")
                if companions:
                    # The controller asks for a suffix length, never a digest or
                    # URL. The observer must find these bytes on its own channel.
                    refs = policy.get("commitments", [])
                    c.require(len(refs) >= companions, "missing companion references")
                    journal.save(self.path, state)
                    for ref in refs[-companions:]:
                        records.read_companion(objects.get, ref)
                decision = policy
            except (OSError, ValueError) as exc:
                error = str(exc)
            verdict = self._incidents(read_incidents)
            if not first.allowed or not verdict.allowed:
                decision = None
                error = "observer incident evidence prevents confirmation"
            if decision is not None:
                state["deadline"] = deadline
            elif deadline is not None:
                state["deadline"] = min(state["deadline"] or deadline, deadline)
            if deadline is not None:
                journal.save(self.path, state)
            # Keep a hold or valid stop learned on either read visible in the receipt.
            dns = [first.dns[i] if first.dns[i] == "hold" else verdict.dns[i] for i in range(2)]
            digests = [first.dns_sha384[i] if first.dns[i] == "hold" else verdict.dns_sha384[i]
                       for i in range(2)]
            stop = first if first.stop == "valid" else verdict
            status, digest = stop.stop, stop.stop_sha384
            if verdict.retired or verdict.pending:
                # Receipts convey the strongest authenticated refusal, even
                # after suppression. Only direct reads confirm live delivery.
                retained, holds = incidents.remembered(self.home / "incidents", self.profile)
                if retained:
                    status, digest = "valid", retained
                for index, peer in enumerate(verdict.peers):
                    if peer in holds and dns[index] != "hold":
                        dns[index], digests[index] = "hold", holds[peer]
            return Evaluation(self.scope, now, decision, state["deadline"], dns, digests,
                              status, digest, verdict.retired or verdict.pending, error, regressed)

    def respond(self, raw: bytes, now: int, read_objects, read_incidents) -> Reply:
        request = _request(raw, self.scope, self.peer.name)
        # An expired challenge cannot authorize a reply. Its arrival still
        # provides local time and an opportunity to learn a withdrawal.
        result = self.evaluate(now, read_objects, read_incidents, companions=request.get("companions", 0))
        c.require(request["issued"] <= now < request["until"], "observation request expired or future")
        revision, policy, deadline = result.decision
        body = dict(kind="receipt-v1", **self.scope, observer=self.peer.name,
                    challenge=request["challenge"], observed=now, revision=revision,
                    policy=policy, deadline=deadline, dns=result.dns, dns_sha384=result.dns_sha384,
                    stop=result.stop, stop_sha384=result.stop_sha384)
        if "companions" in request:
            body.update(kind="receipt-v2", companions=request["companions"])
        return Reply(self.peer, c.encode(body))


def _weekly_window(now: int) -> tuple[int, int]:
    """Opening and inclusive cutoff of this civil week's Tuesday window."""
    local = datetime.fromtimestamp(now, _NY)
    monday = local.date() - timedelta(days=local.weekday())
    tuesday = monday + timedelta(days=_TUESDAY)
    return tuple(int(datetime.combine(tuesday, time(hour), _NY).timestamp()) for hour in (8, 10))


@dataclass(frozen=True)
class MonitorStatus:
    conservative_deadline: int | None
    last_confirmed: tuple[int, str, int] | None
    alerts: frozenset[str]


class Monitor:
    """Compare independent liveness, approval and deadline clocks."""

    def __init__(self, path: Path, profile: dict, start: int, silence: int = 86400):
        self.path, self.scope, self.start, self.silence = path, records.scope(profile), start, silence
        c.integer(start)
        c.integer(silence)
        with _serialized(path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS monitor (id INT PRIMARY KEY CHECK (id=1), "
                       "scope BLOB, start INT, last INT, approved INT, deadline INT, "
                       "withdrawal INT, verified INT, floor INT NOT NULL, "
                       "confirmation BLOB, notified TEXT NOT NULL DEFAULT '')")
            db.execute("INSERT OR IGNORE INTO monitor (id, scope, start, floor, withdrawal, verified) "
                       "VALUES (1, ?, ?, ?, 0, 0)",
                       (c.encode(self.scope), start, start))
            c.require(db.execute("SELECT scope, start FROM monitor").fetchone() ==
                      (c.encode(self.scope), start), "monitor identity mismatch")

    def _clock(self, db, now: int) -> tuple[int, bool]:
        floor = db.execute("SELECT floor FROM monitor").fetchone()[0]
        if now > floor:
            db.execute("UPDATE monitor SET floor=?", (now,))
        return max(now, floor), now < floor

    def sample(self, result: Evaluation) -> None:
        c.require(result.scope == self.scope, "monitor evaluation scope mismatch")
        c.integer(result.now)
        failure = None
        with _serialized(self.path) as db:
            _, regressed = self._clock(db, result.now)
            # An older evaluation can still carry incident evidence.
            if result.withdrawal:
                db.execute("UPDATE monitor SET withdrawal=1")
            if regressed:
                return
            approved, deadline, confirmation = db.execute(
                "SELECT approved, deadline, confirmation FROM monitor").fetchone()
            verified = result.policy is not None
            try:
                if verified:
                    c.require(all(result.policy.get(name) == value for name, value in self.scope.items()),
                              "monitor policy scope mismatch")
                    approved = max(approved or 0, result.policy["approved"])
                    deadline = result.deadline
                    confirmation = c.encode({"decision": result.decision})
                elif result.deadline is not None:
                    deadline = min(deadline or result.deadline, result.deadline)
                db.execute("UPDATE monitor SET last=?, approved=?, deadline=?, verified=?, confirmation=?",
                           (result.now, approved, deadline, verified, confirmation))
            except ValueError as exc:
                failure = exc
        if failure is not None:
            raise failure

    def alerts(self, now: int) -> frozenset[str]:
        return self.status(now).alerts

    def status(self, now: int) -> MonitorStatus:
        c.integer(now)
        with _serialized(self.path) as db:
            return self._status(db, now)

    def _status(self, db, now: int) -> MonitorStatus:
        now, regressed = self._clock(db, now)
        last, approved, deadline, withdrawn, verified, confirmation = db.execute(
            "SELECT last, approved, deadline, withdrawal, verified, confirmation FROM monitor").fetchone()
        opening, cutoff = _weekly_window(now)
        if now < cutoff:
            opening, cutoff = _weekly_window(opening - 86400 * 2)
        flags = set()
        if regressed:
            flags.add("clock-regressed")
        if cutoff >= self.start and now >= cutoff and (approved is None or approved < opening):
            flags.add("missed")
        if now >= (last or self.start) + self.silence:
            flags.add("silence")
        if last is not None and not verified:
            flags.add("unverified")
        if deadline is not None:
            if now >= deadline:
                flags.add("expired")
            elif deadline - now <= 86400:
                flags.add("urgent")
        if withdrawn:
            flags.add("withdrawal")
        last_confirmed = None if confirmation is None else tuple(c.decode(confirmation)["decision"])
        return MonitorStatus(deadline, last_confirmed, frozenset(flags))

    def notify(self, now: int, sink: NotificationSink) -> tuple[Notification, ...]:
        """Send newly active alarms and retry active alarms without full provider acceptance."""
        c.integer(now)
        notices = []
        with _serialized(self.path) as db:
            flags = self._status(db, now).alerts
            previous = set(db.execute("SELECT notified FROM monitor").fetchone()[0].split())
            accepted = previous & flags
            for event in sorted(flags - previous):
                attempts = [sink.send(event, route) for route in sink.providers]
                notices.extend(attempts)
                if attempts and all(item.accepted for item in attempts):
                    accepted.add(event)
            db.execute("UPDATE monitor SET notified=?", (" ".join(sorted(accepted)),))
        return tuple(notices)


@dataclass
class Notification:
    event: str
    route: str
    accepted: bool
    delivered: bool = False
    acknowledged: bool = False


@dataclass
class NotificationSink:
    """Record provider acceptance, device delivery and human acknowledgment separately."""

    providers: dict[str, str]
    offline: set[str] = field(default_factory=set)
    dropped: set[str] = field(default_factory=set)
    records: list[Notification] = field(default_factory=list)

    def send(self, event: str, route: str) -> Notification:
        provider = self.providers[route]
        record = Notification(event, route, provider not in self.offline)
        self.records.append(record)
        return record

    def deliver(self, record: Notification) -> None:
        if record.accepted and record.route not in self.dropped:
            record.delivered = True

    def acknowledge(self, record: Notification) -> None:
        c.require(record.delivered, "no independently recorded delivery")
        record.acknowledged = True
