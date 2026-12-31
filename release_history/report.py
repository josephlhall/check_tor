"""One independent checkpoint for bounded, offline observations of policy v3."""

import base64
import fcntl
import os
import tempfile
import time
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path

from release_lab import contract as c
from release_lab import journal, numbered, records, tufpath
from release_lab.installed_reader import Authority

WINDOW = 52
MAX_STATE = 12 * 1024 * 1024
MAX_CACHE = 6 * 1024 * 1024
MAX_ROOTS = 65
ROUTINE = {"revision", "previous", "approved", "expires"}
TOP = {"anchor.sha256", "timestamp.json", "snapshot.json", "targets.json"}


def _decision(old, policy, prior, root):
    """Called only after continuity, scope, coverage and the TUF chain passed."""
    if old is None:
        return "initial", []
    if policy["revision"] != old["revision"] + 1:
        return "gap", []
    c.require(policy["previous"] == c.digest(c.encode(old)), "broken predecessor")
    if root != prior["root"] or policy["kind"] != old["kind"]:
        return "authority", []
    # Compare the complete canonical values, including array order. Unknown
    # future fields must never silently join the renewal exception list.
    changes = sorted(k for k in policy.keys() | old.keys() if k not in ROUTINE
                     and (k not in policy or k not in old or c.encode(policy[k]) != c.encode(old[k])))
    if changes:
        return "changed", changes
    return ("renewed" if policy["approved"] > old["approved"] else "observed"), []


def _append(state, policy, deadline, root, observed):
    rows, old = state["rows"], state["policy"]
    prior = rows[-1] if rows else None
    if old and old["revision"] == policy["revision"]:
        # The original observation (including its expiry) is historical.
        # Do not silently attach a different root to the same evidence.
        c.require(prior["root"] == root and prior["deadline"] == deadline,
                  "changed authority for recorded revision")
        return
    decision, changes = _decision(old, policy, prior, root)
    versions = [r["version"] for r in policy["releases"]]
    c.require(all(len(version) <= 128 for version in versions), "display version bound")
    covered = len(policy["commitments"])
    row = dict(revision=policy["revision"], fingerprint=c.digest(c.encode(policy)),
               approved=policy["approved"], expires=policy["expires"], observed=observed,
               deadline=deadline, root=root, decision=decision, changes=changes,
               versions=versions, covered=versions[len(versions) - covered:], denied=policy["denied"])
    # Keep enough context for the oldest displayed comparison after eviction.
    if decision in ("renewed", "changed"):
        row.update(predecessor=policy["previous"], prior_deadline=prior["deadline"],
                   added=versions[len(old["releases"]):],
                   withdrawn=sorted(set(policy["denied"]) - set(old["denied"])))
    rows.append(row)
    del rows[:-WINDOW]


def _snapshot(cache):
    roots = list((cache / "root_history").iterdir())
    c.require(0 < len(roots) <= MAX_ROOTS, "root history bound")
    files = [cache / name for name in TOP] + roots
    c.require(sum(p.stat().st_size for p in files) <= MAX_CACHE, "cache byte bound")
    return {p.relative_to(cache).as_posix(): base64.b64encode(p.read_bytes()).decode("ascii")
            for p in files}


def _restore(state, cache):
    if state["policy"] is None:
        c.require(not state["cache"] and not state["floors"] and not state["rows"]
                  and state["checked"] is None, "incomplete first observation")
        return
    (cache / "root_history").mkdir()
    for name, encoded in state["cache"].items():
        c.require(name in TOP or (name.startswith("root_history/") and
                  tufpath.ROOT_FILE.fullmatch(name.split("/", 1)[1])), "invalid cache member")
        (cache / name).write_bytes(base64.b64decode(encoded, validate=True))
    c.require(_snapshot(cache) == state["cache"] and tufpath.floors(cache) == state["floors"],
              "lost trust checkpoint")
    last = state["rows"][-1]
    c.require(last["fingerprint"] == c.digest(c.encode(state["policy"]))
              and last["revision"] == state["policy"]["revision"]
              and last["root"] == state["floors"]["root"][0]
              and last["observed"] <= state["checked"] < last["deadline"],
              "inconsistent observation")


class History:
    """Private directory, exclusive writer. Initialization is a separate decision."""

    def __init__(self, folder, authority: Authority):
        self.folder = Path(folder)
        self.path = self.folder / "checkpoint"
        self.profile = authority.checked()
        self.authority = authority
        self.scope = c.digest(c.encode(asdict(authority.trust)))
        c.require(type(authority.trust.coverage) is tuple, "independent coverage required")

    def initialize(self):
        self.folder.mkdir(mode=0o700)
        self._save(dict(scope=self.scope, policy=None, rows=[], cache={}, floors={},
                        checked=None, attempted=0, warning=None, suspended=None))

    def _save(self, state):
        raw = c.encode(dict(data=state, sha256=c.digest(c.encode(state))))
        c.require(len(raw) <= MAX_STATE, "checkpoint size bound")
        journal.replace(self.path, raw)

    @contextmanager
    def _locked(self):
        fd = os.open(self.folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            info = os.fstat(fd)
            c.require(info.st_uid == os.getuid() and not info.st_mode & 0o077, "private state required")
            c.require(os.listdir(fd) == ["checkpoint"] and not self.path.is_symlink()
                      and self.path.is_file(), "missing or interrupted checkpoint")
            with self.path.open("rb") as stream:
                envelope = c.decode(stream.read(MAX_STATE + 1), limit=MAX_STATE)
            state = envelope["data"]
            c.require(envelope["sha256"] == c.digest(c.encode(state))
                      and state["scope"] == self.scope and len(state["rows"]) <= WINDOW,
                      "conflicting checkpoint or trust pins")
            yield state
        finally:
            os.close(fd)

    def report(self):
        with self._locked() as state:
            return dict(project=self.profile["project"], generation=self.profile["generation"],
                        **{k: state[k] for k in ("rows", "checked", "warning", "suspended")})

    def mark_restored(self):
        with self._locked() as state:
            state["suspended"] = state["suspended"] or "restored"
            self._save(state)

    def observe(self, get, *, clock=time.time, timer=time.monotonic):
        """Verify a bounded local object source. A transport must bound each read too."""
        with self._locked() as state:
            c.require(not state["suspended"], "reconciliation required")
            start = int(clock())
            c.integer(start)
            c.require(start > state["attempted"], "delayed or duplicate observation")
            state.update(attempted=start, suspended="interrupted")
            # A crash after seeing a conflict must never look like a clean retry.
            self._save(state)
            try:
                with tempfile.TemporaryDirectory(dir=self.folder) as directory:
                    result = self._verify(state, Path(directory), get, start, clock, timer)
                policy, deadline, floors, snapshot, end = result
                _append(state, policy, deadline, floors["root"][0], end)
            except (TimeoutError, ConnectionError):
                state.update(warning=start, suspended=None)
                self._save(state)
                raise
            except ValueError:
                state.update(warning=start, suspended="refused")
                self._save(state)
                raise
            state.update(policy=policy, checked=end, attempted=end, suspended=None,
                         floors=floors, cache=snapshot)
            self._save(state)

    def _verify(self, state, cache, get, start, clock, timer):
        limits = numbered.DEFAULT_LIMITS
        until = timer() + limits.seconds
        _restore(state, cache)
        trust = self.authority.trust
        intro = trust.introduction
        floor = max(trust.activation, intro.minimum_revision if intro else 1)

        def read(name):
            try:
                return get(name)
            except OSError as exc:
                # Only a source outage is retryable. Never turn local state
                # or persistence errors into a routine network warning.
                raise ConnectionError("source unavailable") from exc

        source = numbered.Numbered(self.profile, read, floor, limits=limits,
                                   clock=timer, require_history=True)
        policy, deadline = records.fetch(self.profile, self.authority.anchor, source, start,
                                         cache, state["policy"], coverage=trust.coverage)
        if intro:
            c.require(policy["kit"]["body"]["revision"] >= intro.minimum_kit, "kit floor")
        floors, snapshot = tufpath.floors(cache), _snapshot(cache)
        end = int(clock())
        if timer() >= until or end - start >= limits.seconds:
            raise TimeoutError("observation took too long")
        c.require(start <= end < deadline, "clock regression or expired observation")
        return policy, deadline, floors, snapshot, end
