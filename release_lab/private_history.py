"""Private version evidence for the offline numbered publisher."""

from collections import Counter
from dataclasses import dataclass
import re
from uuid import uuid4

from . import contract as c


class HistoryError(ValueError):
    """The available evidence does not justify routine publication."""


class Unavailable(HistoryError):
    """A read was temporarily unavailable."""


class EmergencyPresent(HistoryError):
    """The independent emergency prefix contains evidence."""


_MAX_PAGE_SIZE = 1000
_MAX_PAGES = 256
_MAX_VERSIONS = 4096
_MAX_RECORD = 1 << 20
_MAX_BYTES = 16 << 20
_ID = r"[A-Za-z0-9_-]{1,200}"


def _require(condition, message):
    if not condition:
        raise HistoryError(message)


@dataclass(frozen=True)
class Version:
    name: str
    file_id: str
    action: str
    body: bytes

    def listed(self):
        return dict(fileName=self.name, fileId=self.file_id, action=self.action,
                    contentLength=len(self.body))


class MemoryStore:
    """Synthetic B2-shaped versions. The next cursor is inclusive and unsnapshotted.

    Tests can insert versions after a page, suppress listings, and interrupt a
    write before storage or after storage but before its acknowledgment.
    """

    def __init__(self, identity, initialization):
        self.identity = identity
        self.initialization = initialization
        self.versions = {}
        self._by_id = {}
        self.requests = Counter()
        self.exists = True
        self.outage = False
        self.interrupt = {}
        self.after_page = None

    def _read(self, operation):
        self.requests[operation] += 1
        if self.outage:
            raise Unavailable("private history read unavailable")
        _require(self.exists, "private history store missing")

    def identify(self, name):
        self._read("identity")
        init_name, body = self.initialization or (None, None)
        return self.identity, body if init_name == name else None

    def upload(self, name, body, *, action="upload"):
        version = Version(name, f"v-{len(self._by_id) + 1}", action, body)
        self.versions.setdefault(name, []).append(version)
        self._by_id[version.file_id] = version
        return version

    def write(self, name, kind, body):
        self.requests[f"write:{kind}"] += 1
        _require(self.exists and not self.outage, "private history write unavailable")
        interruption = self.interrupt.pop(kind, None)
        if interruption != "before":
            self.upload(name, body)
        _require(interruption is None, "private history write outcome uncertain")

    def download(self, file_id):
        self._read("download")
        return self._by_id.get(file_id)

    def list_versions(self, prefix, limit, *, start_file_name=None, start_file_id=None):
        role = prefix.rstrip("/").split("/")[-1]
        self._read(f"list:{role}")
        records = [item for name in sorted(self.versions) if name.startswith(prefix)
                   for item in reversed(self.versions[name])]
        start = 0
        if start_file_name is not None or start_file_id is not None:
            start = next((i for i, item in enumerate(records)
                          if (item.name, item.file_id) == (start_file_name, start_file_id)), -1)
            _require(start >= 0, "private history continuation missing")
        end = start + limit
        following = records[end] if end < len(records) else None
        response = dict(files=[item.listed() for item in records[start:end]],
                        nextFileName=following.name if following else None,
                        nextFileId=following.file_id if following else None)
        if self.after_page is not None:
            self.after_page(prefix, response)
        return response


class History:
    """Compare every listed reservation version with independently held local bytes."""

    def __init__(self, store, scope, identity, *, page_size=64):
        try:
            c.fields(scope, "project generation profile")
            c.matches(scope["project"], r"[a-z][a-z0-9-]{0,62}", "private history project")
            c.integer(scope["generation"])
            c.matches(scope["profile"], c.HEX, "private history profile")
            c.matches(identity, _ID, "private history store identity")
        except ValueError as exc:
            raise HistoryError("invalid private history configuration") from exc
        _require(type(page_size) is int and 0 < page_size <= _MAX_PAGE_SIZE,
                 "invalid private history page size")
        self.store = store
        self._scope = scope.copy()
        self._identity = identity
        self._page_size = page_size
        prefix = f"{scope['project']}/g{scope['generation']}/"
        self.history_prefix = prefix + "history/"
        self.emergency_prefix = prefix + "emergency/"
        self.initialization_name = prefix + "initialized"
        self._initialization = c.encode(dict(scope=scope, store=identity))

    @classmethod
    def create(cls, scope, **options):
        identity = uuid4().hex
        history = cls(None, scope, identity, **options)
        history.store = MemoryStore(identity, (history.initialization_name, history._initialization))
        return history

    @property
    def identity(self):
        return self._identity

    @property
    def scope(self):
        return self._scope.copy()

    def _pin(self):
        _require(self.store is not None, "private history store missing")
        _require(self.store.identify(self.initialization_name) ==
                 (self.identity, self._initialization), "private history identity mismatch")

    def name(self, revision, kind):
        _require(type(revision) is int and 0 < revision < 2**63 and kind in ("claim", "batch"),
                 "invalid private history record name")
        return f"{self.history_prefix}{revision:019d}.{kind}"

    def append(self, revision, kind, body):
        name = self.name(revision, kind)
        self._write(name, kind, body)

    def emergency(self, kind, body):
        _require(kind in ("intent", "activation"), "invalid private emergency record kind")
        self._write(self.emergency_prefix + kind, kind, body)

    def _write(self, name, kind, body):
        _require(type(body) is bytes and 0 < len(body) <= _MAX_RECORD,
                 "invalid private history record size")
        self._pin()
        self.store.write(name, kind, body)

    def _page(self, prefix, limit, cursor=(None, None)):
        response = self.store.list_versions(prefix, limit, start_file_name=cursor[0],
                                            start_file_id=cursor[1])
        _require(type(response) is dict and {"files", "nextFileName", "nextFileId"} <= response.keys()
                 and type(response["files"]) is list and len(response["files"]) <= limit,
                 "malformed private history page")
        return response["files"], (response["nextFileName"], response["nextFileId"])

    def quiet(self):
        """Only an independently identified store and a fresh empty page are quiet."""
        self._pin()
        entries, following = self._page(self.emergency_prefix, 1)
        if entries:
            raise EmergencyPresent("private emergency evidence present")
        _require(following == (None, None), "incomplete private emergency read")

    @staticmethod
    def _key(entry):
        _require(type(entry) is dict, "malformed private history version")
        name, file_id = entry.get("fileName"), entry.get("fileId")
        _require(type(name) is str and len(name) <= 128 and
                 type(file_id) is str and re.fullmatch(_ID, file_id),
                 "malformed private history version")
        return name, file_id

    def _inventory(self, expected):
        cursor = (None, None)
        names, ids = set(), set()
        previous_name, size = "", 0
        for _ in range(_MAX_PAGES):
            entries, following = self._page(self.history_prefix, self._page_size, cursor)
            if cursor != (None, None):
                _require(entries and self._key(entries[0]) == cursor,
                         "private history continuation mismatch")
            for entry in entries:
                name, file_id = self._key(entry)
                _require(name in expected and name >= previous_name,
                         "unexpected private history record")
                _require(file_id not in ids and len(ids) < _MAX_VERSIONS,
                         "repeated version or private history version bound")
                _require(entry.get("action") == "upload", "non-upload private history version")
                length = entry.get("contentLength")
                _require(type(length) is int and length == len(expected[name]),
                         "private history version length mismatch")
                size += length
                _require(size <= _MAX_BYTES, "private history byte bound")
                stored = self.store.download(file_id)
                _require(stored == Version(name, file_id, "upload", expected[name]),
                         "private history version contents mismatch")
                names.add(name)
                ids.add(file_id)
                previous_name = name

            if following == (None, None):
                _require(names == expected.keys(), "missing private history record")
                return
            next_name, next_id = following
            _require(len(entries) == self._page_size and type(next_name) is str and
                     next_name in expected and next_name >= previous_name and
                     type(next_id) is str and re.fullmatch(_ID, next_id) and next_id not in ids,
                     "invalid private history continuation")
            cursor = following
        raise HistoryError("private history page bound")

    def _expected(self, local):
        _require(type(local) is dict and len(local) <= _MAX_VERSIONS,
                 "invalid local private history")
        expected = {}
        revisions = {}
        for key, body in local.items():
            _require(type(key) is tuple and len(key) == 2 and type(body) is bytes and
                     0 < len(body) <= _MAX_RECORD, "invalid local private history record")
            revision, kind = key
            expected[self.name(revision, kind)] = body
            revisions.setdefault(revision, set()).add(kind)
        for position, revision in enumerate(sorted(revisions), start=1):
            required = {"claim", "batch"} if position < len(revisions) else {"claim"}
            _require(revision == position and required <= revisions[revision],
                     "gap in local private history")
        return expected

    def check(self, expected):
        """Reconcile exact bytes by immutable ID, then check emergency independently.

        The walk cannot see a suffix that both local restoration and a store
        administrator have suppressed. It does not provide a snapshot or a
        settlement guarantee for a write whose response was lost.
        """
        expected = self._expected(expected)
        self._pin()
        self._inventory(expected)
        self.quiet()
