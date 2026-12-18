"""Redo one exact observer file replacement while holding the service lock."""

from pathlib import Path

from . import contract as c
from . import journal


class HistoryError(ValueError):
    """Operator reconciliation is required."""


def check(condition):
    if not condition:
        raise HistoryError("uncertain observer state")


class History:
    """Keep the expected hashes independent of the files they describe.

    A pending checkpoint commits the intended bytes *before* installation.
    Recovery accepts only the exact previous or next state, including every
    other tracked file. The operator must flag known whole-directory restores.
    """

    def __init__(self, home, scope):
        self.home, self.scope = home, scope
        self.path = home / "continuity.json"
        self.files = None

    def _tracked(self, path):
        if not path.is_relative_to(self.home):
            return False
        name = path.relative_to(self.home).as_posix()
        return (name == "observation.json" or
                (name.startswith("incidents/") and not path.name.startswith("incident-lock-")) or
                (name.startswith("tuf/") and name != "tuf/root.json"))

    def _inventory(self):
        # python-tuf's root.json is a convenience symlink. The verified
        # versioned roots and anchor pin are the source of truth.
        paths = [self.home / "observation.json"]
        for sub in ("incidents", "tuf"):
            parent = self.home / sub
            check(not parent.is_symlink())
            for p in parent.rglob("*"):
                if self._tracked(p):
                    check(not p.is_symlink())
                    if not p.is_dir():
                        paths.append(p)
        result = {}
        for path in paths:
            check(path.is_file() and not path.is_symlink())
            result[str(path.relative_to(self.home))] = c.digest(path.read_bytes())
        return result

    def _record(self, pending=None):
        journal.replace(self.path, c.encode(dict(scope=self.scope, files=self.files, pending=pending)))

    def initialize(self):
        check(not self.path.exists())
        self.files = self._inventory()
        self._record()

    def recover(self):
        check(not (self.home / "uncertain").exists())
        check(self.path.is_file() and not self.path.is_symlink())
        saved = c.decode(self.path.read_bytes(), limit=4 << 20)
        c.fields(saved, "scope files pending")
        check(saved["scope"] == self.scope and type(saved["files"]) is dict)
        self.files = saved["files"]
        actual = self._inventory()
        pending = saved["pending"]
        if pending is not None:
            c.fields(pending, "name content")
            name = pending["name"]
            rel = Path(name)
            check(not rel.is_absolute() and ".." not in rel.parts and str(rel) == name)
            path = self.home / rel
            check(self._tracked(path))
            raw = bytes.fromhex(pending["content"])
            after = self.files | {name: c.digest(raw)}
            check(actual == self.files or actual == after)
            if actual != after:
                journal.replace(path, raw, staging=self.home)
            self.files = after
            self._record()
        else:
            check(actual == self.files)

    def write(self, path, raw):
        if not self._tracked(path):
            # Includes the verifier's independent scratch cache.
            return journal.replace(path, raw)
        check(self.files is not None)
        name = str(path.relative_to(self.home))
        digest = c.digest(raw)
        if self.files.get(name) == digest:
            return
        try:
            self._record(dict(name=name, content=raw.hex()))
            journal.replace(path, raw, staging=self.home)
            self.files[name] = digest
            self._record()
        except OSError:
            # Even if a caller catches the I/O error, never overwrite an
            # unresolved intent with a second transition in this invocation.
            self.files = None
            raise

    def verify(self):
        check(self.files is not None and self.files == self._inventory())
