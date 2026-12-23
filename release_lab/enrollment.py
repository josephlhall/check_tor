"""Supervised enrollment with inert, exactly measured kit packages."""

import re
import secrets
import tarfile
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from . import contract as c
from . import journal, native, records as r


REQUIRED = frozenset({"profile.json", "root.json", "checker", "ssh", "instructions.txt"})
MANIFEST = "manifest.json"
DEPENDENCY = re.compile(r"dep-[a-z0-9][a-z0-9._-]{0,95}")
BLOCK = tarfile.BLOCKSIZE
MAX_PACKAGE = native.MAX_PACKAGE
MAX_FILE = 64 * 1024 * 1024


def _header(name, size):
    info = tarfile.TarInfo(name)
    info.size = size
    info.mode = 0o644
    return info.tobuf(tarfile.USTAR_FORMAT, encoding="ascii", errors="strict")


def _members(raw):
    # Inspect fixed-size headers so alternate encodings and extensions have
    # no opportunity to give an otherwise verified member extra semantics.
    files = {}
    offset = 0
    last = ""
    view = memoryview(raw)
    while offset + BLOCK <= len(raw):
        header = raw[offset:offset + BLOCK]
        if not any(header):
            break
        try:
            name = header[:100].split(b"\x00", 1)[0].decode("ascii")
        except UnicodeError as exc:
            raise ValueError("archive member name encoding") from exc
        c.require(name in REQUIRED or name == MANIFEST or DEPENDENCY.fullmatch(name),
                  "unsafe or unexpected archive member")
        c.require(name > last and len(files) < 257, "archive member order or count")
        c.require(re.fullmatch(rb"[0-7]{11}\x00", header[124:136]), "archive member size encoding")
        size = int(header[124:135], 8)
        c.require(0 < size <= MAX_FILE, "archive member size")
        c.require(header == _header(name, size), "noncanonical ordinary ustar member")
        start = offset + BLOCK
        end = start + size
        offset = end + (-size % BLOCK)
        c.require(offset <= len(raw) and not any(view[end:offset]), "archive member padding")
        files[name] = raw[start:end]
        last = name
    terminator = offset + 2 * BLOCK
    padded = terminator + (-terminator % tarfile.RECORDSIZE)
    c.require(len(raw) in (terminator, padded) and not any(view[offset:]),
              "archive terminator or extra data")
    c.require(REQUIRED | {MANIFEST} <= files.keys(), "missing package component")
    return files


def validate_package(profile, anchor, envelope, platform, raw):
    """Return measured members by flat name without extracting or executing them."""
    grant = r.kit(profile, envelope)
    selected = [item for item in grant["assets"] if item["platform"] == platform]
    c.require(len(selected) == 1, "missing package for platform")
    asset = selected[0]
    c.require(grant["state"] == 1, "unsupported package state")
    c.require(type(raw) is bytes and 0 < len(raw) <= MAX_PACKAGE
              and len(raw) == asset["size"], "package size")
    c.require(r.H(raw) == asset["sha384"], "package digest")
    return _package_members(profile, anchor, grant, asset, platform, raw)


def _package_members(profile, anchor, grant, asset, platform, raw):
    files = _members(raw)
    manifest_raw = files.pop(MANIFEST)
    c.require(r.H(manifest_raw) == asset["manifest"], "manifest digest")
    manifest = r.decode(manifest_raw)
    c.fields(manifest, "kind project generation profile revision platform files")
    c.integer(manifest["generation"])
    c.integer(manifest["revision"])
    c.require(manifest["kind"] == "files-v1" and manifest["revision"] == grant["revision"]
              and manifest["platform"] == platform
              and all(manifest[key] == value for key, value in r.scope(profile).items()),
              "manifest identity")
    measured = manifest["files"]
    c.require(type(measured) is list and len(measured) == len(files), "manifest file count")
    for row, (name, content) in zip(measured, files.items()):
        c.fields(row, "path size sha384")
        c.integer(row["size"])
        c.require((row["path"], row["size"], row["sha384"]) == (name, len(content), r.H(content)),
                  "manifest component mismatch")
    c.require(files["profile.json"] == c.encode(profile) and files["root.json"] == anchor
              and c.digest(anchor) == profile["anchor"], "package authority mismatch")
    return files | {MANIFEST: manifest_raw}


@dataclass(frozen=True)
class Decision:
    profile: dict
    anchor: bytes
    policy: dict
    deadline: int
    transitions: tuple


def decision(profile, anchor, objects, now, cache, previous=None, transitions=(), *, coverage=None):
    """Read current TUF evidence under the supplied generation authority."""
    raw = c.encode(profile)
    checked = r.profile(raw, c.digest(raw), profile["project"], anchor)
    policy, deadline = r.fetch(checked, anchor, objects, now, cache, previous, coverage=coverage)
    return Decision(checked, anchor, policy, deadline, tuple(transitions))


def _request(raw):
    record = r.decode(raw, 8192)
    c.fields(record, "kind mode project platform challenge issued until prior")
    c.require(record["kind"] == "request-v1", "request kind")
    c.matches(record["project"], r"[a-z][a-z0-9-]{0,62}", "request project")
    c.matches(record["challenge"], c.HEX, "request challenge")
    c.integer(record["issued"])
    c.integer(record["until"])
    c.require(record["until"] == record["issued"] + 600, "request deadline")
    c.require(type(record["platform"]) is str and record["platform"] in r.PLATFORMS, "request platform")
    if record["mode"] == "enroll":
        c.require(record["prior"] is None, "initial authority must be explicit")
    else:
        c.require(record["mode"] == "recover", "request mode")
        c.matches(record["prior"], c.HEX, "recovery authority")
    return record


def _handoff(request, current, observed):
    ask = _request(request)
    c.integer(observed)
    c.require(ask["issued"] <= observed < min(ask["until"], current.deadline),
              "observation time")
    c.require(ask["project"] == current.profile["project"], "handoff project")
    c.require(len(current.transitions) <= 16, "too many recovery transitions")
    c.require(ask["mode"] == "recover" or not current.transitions, "enrollment transitions")
    platform = ask["platform"]
    grant = r.kit(current.profile, current.policy["kit"])
    assets = [item for item in grant["assets"] if item["platform"] == platform]
    locations = [item for item in current.policy["locations"] if item["platform"] == platform]
    c.require(len(assets) == len(locations) == 1, "missing platform asset or locator")
    asset, location = assets[0], locations[0]
    return dict(kind="handoff-v1", **r.scope(current.profile), request=r.H(request),
                observed=observed, status="check", authority=r.H(c.encode(current.profile)),
                platform=platform, kit=grant["revision"], package=asset["sha384"],
                size=asset["size"], url=native.kit_url(current.profile["kit_origin"], location["file_id"]),
                revision=current.policy["revision"], policy=r.H(c.encode(current.policy)),
                deadline=current.deadline, transitions=[r.H(raw) for raw in current.transitions])


def handoff(request, current, observed, *, archive_checked, confirmed, allowed):
    """Simulate the recognized peer replying after independent readback."""
    if not (archive_checked and confirmed and allowed):
        return None
    return c.encode(_handoff(request, current, observed))


@dataclass(frozen=True)
class Introduction:
    """Independent observation of the destination and complete fingerprints."""

    url: str
    authority: str
    package: str


@dataclass(frozen=True)
class Download:
    url: str
    status: int
    raw: bytes | None = None
    authenticated: bool = True
    redirected: bool = False
    file_id: str | None = None


def download_package(profile, anchor, policy, platform, transport):
    """Download and validate a policy-bound package before staging or preflight."""
    grant = r.kit(profile, policy["kit"])
    asset = next((item for item in grant["assets"] if item["platform"] == platform), None)
    location = next((item for item in policy["locations"] if item["platform"] == platform), None)
    c.require(asset is not None and location is not None, "missing platform asset or locator")
    c.require(callable(transport), "exact kit package unavailable")
    endpoint, file_id = profile["kit_origin"], location["file_id"]
    result = transport(native.kit_url(endpoint, file_id))
    raw = native.check_download(endpoint, file_id, asset["size"], asset["sha384"], result)
    return _package_members(profile, anchor, grant, asset, platform, raw)


@dataclass(frozen=True)
class Staged:
    request: bytes
    reply: bytes
    received: int
    platform: str
    files: Mapping[str, bytes]


class Exchange:
    """Bound a single-use reader exchange to a recognized simulated peer."""

    def __init__(self, reader, peer):
        self.reader = reader
        self.peer = peer
        self.session = secrets.token_hex(32)
        self.file = reader.folder / "handoff-v2.json"
        self.challenges = reader.folder / "handoff-challenges"
        self._staged = None

    def _load(self):
        if not self.file.exists():
            return dict(session=None, request=None, time=0)
        return c.decode(self.file.read_bytes())

    def request(self, mode, platform, now, prior=None, challenge=None):
        challenge = secrets.token_hex(32) if challenge is None else challenge
        c.integer(now)
        raw = c.encode(dict(kind="request-v1", mode=mode, project=self.reader.project,
                            platform=platform, challenge=challenge, issued=now,
                            until=now + 600, prior=prior))
        _request(raw)
        c.require(self.peer is not None, "recognized independent peer required")
        with self.reader._locked():
            saved = self._load()
            state = self.reader._load(allow_missing=True)
            self.reader._time(state, lambda: now, minimum=saved["time"])
            if mode == "enroll":
                self.reader._require_first_use()
            self.challenges.mkdir(mode=0o700, exist_ok=True)
            marker = self.challenges / challenge
            c.require(not marker.exists(), "reused challenge")
            journal.save(marker, {})
            journal.save(self.file, dict(session=self.session, request=raw.hex(), time=now))
            self._staged = None
        return raw

    def _consume(self, peer, now):
        c.require(self.peer is not None and peer is self.peer, "unrecognized peer")
        saved = self._load()
        self.reader._time(self.reader._load(allow_missing=True), lambda: now, minimum=saved["time"])
        c.require(saved["session"] == self.session and saved["request"] is not None,
                  "no outstanding exchange")
        request = bytes.fromhex(saved["request"])
        journal.save(self.file, dict(session=self.session, request=None, time=now))
        return request

    def _stage_claimed(self, request, reply, introduction, current, transport, now):
        ask = _request(request)
        body = r.decode(reply, 8192)
        c.require(type(body.get("observed")) is int and ask["issued"] <= body["observed"]
                  <= now < min(ask["until"], current.deadline), "handoff time")
        c.require(reply == c.encode(_handoff(request, current, body["observed"])),
                  "handoff disagrees with authenticated decision")
        c.require(introduction == Introduction(body["url"], body["authority"], body["package"]),
                  "independent introduction mismatch")
        files = download_package(current.profile, current.anchor, current.policy,
                                 ask["platform"], transport)
        self._staged = Staged(request, reply, now, ask["platform"], MappingProxyType(files))
        return self._staged

    def stage(self, reply, introduction, peer, current, transport, now):
        """Make inert verified bytes available for a separate activation check."""
        with self.reader._locked():
            request = self._consume(peer, now)
            return self._stage_claimed(request, reply, introduction, current, transport, now)

    def _finish(self, staged, current, now):
        saved = self._load()
        c.require(isinstance(staged, Staged) and self._staged is staged and saved["session"] == self.session
                  and saved["request"] is None, "no outstanding staged activation")
        self._staged = None
        ask = _request(staged.request)
        c.integer(now)
        c.require(now >= max(staged.received, saved["time"]), "exchange clock regression")
        journal.save(self.file, dict(session=self.session, request=None, time=now))
        c.require(now < min(ask["until"], current.deadline), "staged handoff expired")
        observed = r.decode(staged.reply, 8192)["observed"]
        c.require(staged.reply == c.encode(_handoff(staged.request, current, observed)),
                  "staged decision changed")
        return ask


def activation_guard(reader, current, objects, evidence, clock, staged, earliest, *, active=None):
    return guard_until(reader, current, objects, evidence, clock, _request(staged.request)["until"],
                       earliest, active=active)


def guard_until(reader, current, objects, evidence, clock, until, earliest, *, active=None):
    """Recheck the selected decision after package and slot I/O."""
    from . import incidents

    def guard():
        profile = current.profile
        try:
            refreshed, deadline = r.fetch(profile, current.anchor, objects(), earliest,
                                          reader.cache(profile), current.policy, coverage=reader.coverage)
            if active is not None and refreshed != current.policy:
                # A new denial observed during same-generation repair survives
                # the refused handoff. Never activate an unselected generation.
                reader._remember_policy(active, refreshed, deadline)
            c.require(refreshed == current.policy and deadline == current.deadline,
                      "activation decision changed")
        finally:
            try:
                c.require(incidents.inspect(reader.folder, profile, evidence()).allowed,
                          "activation incident refusal")
            finally:
                finished = reader._time(None, clock)
        c.require(earliest <= finished < min(deadline, until),
                  "activation time changed")
        return finished
    return guard


def commit(exchange, staged, profile, anchor, objects, evidence, clock):
    """Activate verified first use after checking the live decision and incident again."""
    from . import incidents

    reader = exchange.reader
    with reader._locked():
        c.require(profile["project"] == reader.project, "enrollment project")
        try:
            incidents_at_commit = incidents.inspect(reader.folder, profile, evidence())
        finally:
            now = reader._time(None, clock)
        c.require(incidents_at_commit.allowed, "enrollment incident refusal")
        reader._require_first_use(r.scope(profile)["profile"])
        cache = reader.cache(profile)
        try:
            current = decision(profile, anchor, objects(), now, cache, coverage=reader.coverage)
        finally:
            # Even a failed download can race a genuine withdrawal.
            latest = incidents.inspect(reader.folder, profile, evidence())
        finished = reader._time(None, clock)
        c.require(latest.allowed, "enrollment incident refusal")
        ask = exchange._finish(staged, current, finished)
        c.require(ask["mode"] == "enroll", "recovery cannot activate as first use")
        return reader._activate(profile, anchor, current.policy, staged.platform, staged.files,
                                current.deadline, finished, cache,
                                final_guard=activation_guard(reader, current, objects, evidence,
                                                             clock, staged, finished))
