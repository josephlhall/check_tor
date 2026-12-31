"""Conditional delivery of one history page. Storage and anonymous HTTP are injected."""

import fcntl
import os
import time
from contextlib import contextmanager
from pathlib import Path

from release_lab import contract as c, journal, wire

MAX_PAGE = 1024 * 1024
MAX_HEADER = 1024
MAX_PACKET = MAX_HEADER + 1 + MAX_PAGE
MAX_AGE = 120
KEY = "history.html"


def _fresh(entry, now):
    c.require(entry["checked"] <= now < min(entry["checked"] + MAX_AGE, entry["deadline"]),
              "expired or delayed handoff")


def _packet(raw, scope, run, last):
    c.require(type(raw) is bytes and len(raw) <= MAX_PACKET, "packet bound")
    header, _, body = raw.partition(b"\n")
    entry = c.decode(header, limit=MAX_HEADER)
    c.fields(entry, "run scope checked revision policy deadline digest")
    for key in ("run", "scope", "policy"):
        c.matches(entry[key], c.HEX, key)
    for key in ("checked", "deadline", "revision"):
        c.integer(entry[key])
    c.require(entry["scope"] == scope and entry["run"] == run, "foreign or stale handoff")
    c.require(0 < len(body) <= MAX_PAGE and c.digest(body) == entry["digest"], "page integrity")
    if last:
        c.require(entry["checked"] > last["checked"] and entry["revision"] >= last["revision"],
                  "observation regression")
        if entry["revision"] == last["revision"]:
            c.require((entry["policy"], entry["deadline"]) == (last["policy"], last["deadline"]),
                      "conflicting revision")
    return entry, body


def _tag(value):
    # Accept only strong, quoted, opaque entity tags for the storage precondition.
    c.matches(value, r'"[a-zA-Z0-9._-]{1,128}"', "storage entity tag")
    return value


class Delivery:
    """Private uploader state. The owner pins both endpoints outside the packet.

    store.read(key, limit) returns None on confirmed absence or (strong ETag, bytes).
    store.put(key, body, condition) applies exactly one atomic conditional write and
    returns its ETag. The adapter must bound time and bytes and never retry a PUT.
    """

    def __init__(self, folder, scope, public_url, store, anonymous):
        c.matches(scope, c.HEX, "pinned history scope")
        c.matches(public_url, r"https://[a-z0-9.-]+/history\.html", "public destination")
        c.require(len(public_url) <= 512, "public destination size")
        self.path = Path(folder) / "delivery"
        self.scope, self.url = scope, public_url
        self.store, self.anonymous = store, anonymous

    def initialize(self):
        self.path.parent.mkdir(mode=0o700)
        self._save(dict(scope=self.scope, url=self.url, last=None, pending=None, restored=False))

    def _save(self, state):
        raw = c.encode(dict(state=state, digest=c.digest(c.encode(state))))
        c.require(len(raw) <= 4096, "delivery record bound")
        journal.replace(self.path, raw)

    @contextmanager
    def _locked(self):
        fd = os.open(self.path.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            info = os.fstat(fd)
            c.require(info.st_uid == os.getuid() and not info.st_mode & 0o077
                      and os.listdir(fd) == ["delivery"] and self.path.is_file()
                      and not self.path.is_symlink(), "missing or interrupted delivery record")
            with self.path.open("rb") as stream:
                record = c.decode(stream.read(4097), limit=4096)
            state = record["state"]
            c.require(record["digest"] == c.digest(c.encode(state)) and state["scope"] == self.scope
                      and state["url"] == self.url, "delivery checkpoint mismatch")
            c.require(state["restored"] is False, "restored delivery state requires review")
            yield state
        finally:
            os.close(fd)

    def mark_restored(self):
        """Record a known restore even when the remote and local copies still match."""
        with self._locked() as state:
            state["restored"] = True
            self._save(state)

    def _read(self):
        item = self.store.read(KEY, MAX_PAGE)
        if item is None:
            return None
        tag, body = item
        c.require(type(body) is bytes and 0 < len(body) <= MAX_PAGE, "storage response bound")
        return _tag(tag), c.digest(body)

    def _confirm(self, state, tag=None):
        # Compare both paths with a digest recorded locally before the request.
        # A CDN response or an ETag alone cannot establish what was written.
        entry = state["pending"]
        stored = self._read()
        c.require(stored and stored[1] == entry["digest"] and (tag is None or tag == stored[0]),
                  "storage reconciliation required")
        request = wire.Request("GET", self.url, (("Accept-Encoding", "identity"),))
        reply = wire.send(self.anonymous, request, timeout=5, max_bytes=MAX_PAGE)
        c.require(reply.status == 200 and wire.header(reply, "Content-Range") is None
                  and c.digest(reply.body) == entry["digest"], "delivery reconciliation required")
        state.update(last=dict(entry, tag=stored[0]), pending=None)
        self._save(state)
        return state["last"]

    def publish(self, raw, run, *, clock=time.time):
        with self._locked() as state:
            c.require(state["pending"] is None, "prior attempt requires reconciliation")
            last = state["last"]
            entry, body = _packet(raw, self.scope, run, last)
            _fresh(entry, int(clock()))
            prior = (last["tag"], last["digest"]) if last else None
            observed = self._read()
            if observed != prior:
                # An unexpected object must stay a hold even if it later disappears.
                state["pending"] = "conflict"
                self._save(state)
                raise ValueError("unexpected storage identity")
            condition = ("If-Match", _tag(last["tag"])) if last else ("If-None-Match", "*")
            _fresh(entry, int(clock()))
            state["pending"] = entry
            self._save(state)
            _fresh(entry, int(clock()))
            tag = _tag(self.store.put(KEY, body, condition))
            return self._confirm(state, tag)

    def reconcile(self):
        """Explicit read-only remote settlement. Never replay an uncertain PUT."""
        with self._locked() as state:
            c.require(type(state["pending"]) is dict, "no reconcilable attempt")
            return self._confirm(state)
