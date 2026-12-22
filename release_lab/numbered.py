"""Bounded, read-only discovery. A missing successor is never proof of latest."""

from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from . import contract as c
from . import tufpath as tuf


def slot(revision):
    c.integer(revision)
    return f"{revision}.timestamp.json"


def batch(revision, objects):
    """Map one logical TUF batch to physical names without changing signed bytes."""
    return {slot(revision) if name == "timestamp.json" else name: raw
            for name, raw in objects.items()}


@dataclass(frozen=True)
class Limits:
    requests: int = 128
    size: int = 16 * 1024 * 1024
    seconds: int = 60


DEFAULT_LIMITS = Limits()


class Numbered:
    """One origin per validated profile. get returns None only for direct absence."""

    def __init__(self, profile, get, floor=1, *, limits=DEFAULT_LIMITS, clock=monotonic,
                 require_history=False):
        self.require_history = require_history
        c.integer(floor)
        for value in (limits.requests, limits.size, limits.seconds):
            c.integer(value)
        self.pin = c.digest(c.encode(profile))
        self.get, self.floor, self.limits, self.clock = get, floor, limits, clock

    def _discover(self, start, root_version, remembered):
        requests = size = 0
        end = self.clock() + self.limits.seconds

        def read(name, optional=False):
            nonlocal requests, size
            requests += 1
            c.require(requests <= self.limits.requests and self.clock() < end, "discovery bound")
            data = self.get(name)
            c.require(self.clock() < end, "discovery timeout")
            if optional and data is None:
                return None
            c.require(type(data) is bytes and 0 < len(data) <= tuf.LIMIT, "missing or invalid object")
            size += len(data)
            c.require(size <= self.limits.size, "discovery byte bound")
            return data

        objects = {}
        for offset in range(1, tuf.MAX_ROTATIONS + 2):
            name = f"{root_version + offset}.root.json"
            raw = read(name, optional=True)
            if raw is None:
                break
            c.require(offset <= tuf.MAX_ROTATIONS, "excessive root rotations")
            objects[name] = raw

        n = start
        while True:
            raw = read(slot(n), optional=n > start)
            if raw is None:
                break
            # Structural checks only. Never activate an intermediate approval.
            tuf._metadata_path(raw, "timestamp", n)
            if n in remembered:
                c.require(raw == remembered[n], "conflicting numbered timestamp")
            objects["timestamp.json"] = raw
            n += 1
        n -= 1
        for role in ("snapshot", "targets"):
            name = f"{n}.{role}.json"
            objects[name] = read(name)
            metadata = tuf._metadata_path(objects[name], role, n)
        digest = metadata.signed.targets["policy"].hashes["sha256"]
        c.matches(digest, c.HEX, "policy hash")
        objects[digest + ".policy"] = read(digest + ".policy")
        return n, objects

    def fetch(self, profile, anchor, now, cache, previous, *, coverage=None):
        from . import records

        c.require(c.digest(c.encode(profile)) == self.pin, "wrong discovery profile")
        cache = Path(cache)
        c.require(not cache.is_symlink(), "invalid cache")
        root, _ = tuf._cache_root(cache, tuf.validate_anchor(anchor),
                                  frozenset(records._reserved(profile)))
        start = max(self.floor, previous["revision"] if previous else 1)
        remembered = {}
        for role in ("timestamp", "snapshot", "targets"):
            path = cache / f"{role}.json"
            if path.exists():
                raw = tuf._read(path)
                version = tuf._metadata(raw, role).signed.version
                start = max(start, version)
                if role == "timestamp":
                    remembered[version] = raw

        try:
            n, objects = self._discover(start, root.signed.version, remembered)
        except (tuf.exceptions.RepositoryError, OverflowError, RecursionError) as exc:
            # These parses precede tuf.fetch's exception boundary. Report a
            # normal refusal so the caller still samples the incident channels.
            raise tuf.TufError("invalid numbered metadata") from exc
        # Verify without cached top-level files first. Even a repeat must supply
        # all signed dependencies. No network reads during the locked replay.
        with TemporaryDirectory() as folder:
            staged = Path(folder)
            history = cache / "root_history"
            if history.exists():
                (staged / "anchor.sha256").write_bytes(tuf._read(cache / "anchor.sha256"))
                (staged / "root_history").mkdir()
                for item in history.iterdir():
                    (staged / "root_history" / item.name).write_bytes(tuf._read(item))
            policy, _ = records.fetch(profile, anchor, objects, now, staged, previous, coverage=coverage)
            c.require(policy["revision"] == n, "policy disagrees with timestamp slot")
            c.require(not self.require_history or policy["kind"] == "policy-v3",
                      "history policy required")
        return records.fetch(profile, anchor, objects, now, cache, previous, coverage=coverage)
