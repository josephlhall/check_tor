"""Local decision store for the offline lab. The caller supplies independent pins."""

import fcntl
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import contract as c
from . import journal, tufpath


@dataclass(frozen=True)
class Trust:
    project: str
    pin: str
    profile: bytes
    anchor: bytes

    def checked(self, measurements):
        profile = c.bootstrap(self.profile, self.pin, self.project, self.anchor, measurements)
        tufpath.validate_anchor(self.anchor)
        return profile


@dataclass(frozen=True)
class Source:
    """Trusted adapter reports which simulated origin supplied these bytes."""
    origin: str
    objects: dict | Callable[[], dict]
    notice: bytes | None

    def metadata(self):
        # A failing mirror must not prevent delivery of an independent stop.
        return self.objects() if callable(self.objects) else self.objects


class Client:
    """One private state directory per independently selected project."""

    def __init__(self, home: Path, trust: Trust, measurements: dict):
        self.trust = trust
        self.profile = trust.checked(measurements)
        self.folder = home / trust.project
        self.file = self.folder / "state"

    @contextmanager
    def _locked(self):
        self.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (self.folder / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

    def enroll(self):
        """Explicit first use from independent pins. Never called by an ordinary retry."""
        with self._locked():
            c.require(set(self.folder.iterdir()) == {self.folder / "lock"}, "existing state")
            self._commit(dict(pin=self.trust.pin, policy=None, time=0,
                              halt=None, uncertain=False, floors={}))

    def _commit(self, state):
        journal.save(self.file, state)

    def _load(self):
        c.require(self.file.is_file(), "missing state requires recovery")
        state = c.decode(self.file.read_bytes())
        c.fields(state, "pin policy time halt uncertain floors")
        c.require(state["pin"] == self.trust.pin, "state identity")
        return state

    def mark_restored(self):
        """The fixture operator knows continuity was lost. Persist that knowledge."""
        with self._locked():
            if self.file.exists():
                state = self._load()
                state["uncertain"] = True
                self._commit(state)
            else:
                # A restored but empty directory must not look like first use.
                self._commit(dict(pin=self.trust.pin, policy=None, time=0,
                                  halt=None, uncertain=True, floors={}))

    def _remember_stop(self, notice):
        path = self.folder / ("stop-" + self.trust.pin)
        return journal.remember_stop(path, self.profile, notice)

    def _load_with_notice(self, notice, *, allow_missing=False):
        # A pinned profile can receive a valid stop before recovery installs
        # its state. Keep the notice even if loading that state fails.
        body = self._remember_stop(notice)
        if allow_missing and not self.file.exists():
            return None
        state = self._load()
        if body is not None and not state["halt"]:
            state["halt"] = c.digest(c.encode(body))
            self._commit(state)
        return state

    def _floors(self):
        return tufpath.floors(self.folder / self.trust.pin)

    def _policy(self, source, now, previous, floors=None):
        c.require(source.origin == self.profile["metadata_origin"], "metadata origin")
        cache = self.folder / self.trust.pin
        if previous is not None:
            c.require(floors, "missing TUF history")
            present = self._floors()
            for role, (version, identity) in floors.items():
                current, found = present[role]
                c.require(current > version or (current == version and found == identity),
                          "restored TUF history")
        reserved = frozenset(i["key"]["keyval"]["public"] for role in ("stop", "recovery")
                             for i in self.profile[role])
        policy = c.decode(tufpath.fetch(self.trust.anchor, source.metadata(), now, cache,
                                        reserved=reserved))
        c.validate_policy(policy, self.profile, now)
        if previous is not None:
            delta = policy["revision"] - previous["revision"]
            c.require(delta >= 0, "policy rollback")
            if delta == 0:
                c.require(policy == previous, "conflicting policy")
            elif delta == 1:
                c.validate_policy(policy, self.profile, now, previous)
            else:
                # A returning reader can miss renewals. The complete signed policy
                # must still preserve every decision this reader can authenticate.
                c.continuity(previous, policy)
                c.require(policy["approved"] >= previous["approved"], "approval regression")
        return policy

    def verify(self, source: Source, now: int, version: str, checkout=None):
        """Linearize local decisions through checkout. No cached success on errors."""
        with self._locked():
            state = self._load_with_notice(source.notice)
            c.require(not state["halt"], "halted generation")
            c.require(not state["uncertain"], "independent recovery required")
            c.integer(now)
            c.require(now >= state["time"], "clock regression")
            state["time"] = now
            self._commit(state)
            policy = self._policy(source, now, state["policy"], state["floors"])
            state["floors"] = self._floors()
            state["policy"] = policy
            self._commit(state)
            c.require(version not in policy["denied"], "withdrawn version")
            row = next((r for r in policy["releases"] if r["version"] == version), None)
            c.require(row is not None, "unapproved version")
            if checkout is not None:
                checkout(row)
            return row

    def history(self):
        with self._locked():
            state = self._load()
            return {"historical_only": True, "policy": state["policy"]}

    def recover(self, replacement, source, now, checkpoint, current_pin, stop, preserved):
        """Use an independently delivered *current* checkpoint and trusted archive.

        The old TUF chain may be unavailable. A recovery signature alone does not
        show freshness. The externally obtained pin is a distinct requirement.
        """
        with self._locked():
            c.require(self.folder == replacement.folder, "wrong project")
            # Both profiles are independently pinned. Preserve either stop
            # even if the other notice, checkpoint or clock fails this attempt.
            try:
                state = self._load_with_notice(stop, allow_missing=True)
            finally:
                candidate_stop = replacement._remember_stop(source.notice)
            c.require(candidate_stop is None, "replacement generation halted")
            c.integer(now)
            old = None
            if state is not None:
                c.require(state["halt"] and now >= state["time"], "recovery state")
                state["time"] = now
                self._commit(state)
                old = state["policy"]
            c.require(c.digest(checkpoint) == current_pin, "stale checkpoint")
            record = c.authenticate(checkpoint, self.profile, "recovery")
            notice = c.authenticate(stop, self.profile, "stop")
            c.require(record["incident"] == c.digest(c.encode(notice)), "incident")
            c.require(record["predecessor"] == c.digest(preserved), "archive")
            archive = c.decode(preserved)
            c.validate_policy(archive, self.profile, archive["approved"])
            c.require(record["replacement"] == replacement.trust.pin and
                      replacement.profile["generation"] == self.profile["generation"] + 1,
                      "replacement profile")
            fresh = replacement._policy(source, now, None)
            c.require(c.digest(c.encode(fresh)) == record["policy"], "replacement policy")
            c.continuity(archive, fresh)
            # A compromised policy may poison history as well as the counter.
            # An exceptional recovery must identify the exact disputed record.
            # The separately preserved genuine archive remains mandatory.
            # Other readers may have missed the poisoned policy or lost state.
            # Only the named record gets an exception to local continuity.
            if old is not None and record["disputed"] != c.digest(c.encode(old)):
                c.continuity(old, fresh)
            self._commit(dict(pin=replacement.trust.pin, policy=fresh, time=now,
                              halt=None, uncertain=False,
                              floors=replacement._floors()))
