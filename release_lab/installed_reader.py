"""Candidate 02 reader with separate HTTPS and offline fixture transports."""

import fcntl
import os
import sys
import tempfile
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from time import monotonic_ns

from . import contract as c
from . import (
    channel as transport,
    enrollment,
    evidence,
    journal,
    kits,
    local_peer,
    native,
    numbered,
    recovery,
    upgrades,
)
from . import records as r

# The local pipe can carry up to 16 adjacent recovery links with two
# hex-encoded 512 kB policies per link. Individual public limits still apply.
PIPE_LIMIT = 40 * 1024 * 1024


@dataclass(frozen=True)
class Trust:
    """Values from the recognized source, supplied independently of the download."""

    project: str
    profile_sha384: str
    git_origin: str
    metadata_origin: str
    stop_origin: str
    kit_origin: str
    resolvers: tuple[str, str] = local_peer.RESOLVERS
    coverage: tuple[str, ...] | None = None
    activation: int = 1
    introduction: "PublicIntroduction | None" = None

    @classmethod
    def unpack(cls, fields):
        values = dict(fields, resolvers=tuple(fields["resolvers"]))
        if values.get("coverage") is not None:
            values["coverage"] = tuple(values["coverage"])
        if values.get("introduction") is not None:
            values["introduction"] = PublicIntroduction(**values["introduction"])
        return cls(**values)


@dataclass(frozen=True)
class Authority:
    profile_raw: bytes
    anchor: bytes
    trust: Trust

    def checked(self):
        c.integer(self.trust.activation)
        if self.trust.introduction:
            c.integer(self.trust.introduction.minimum_kit)
            c.integer(self.trust.introduction.minimum_revision)
        c.require(r.H(self.profile_raw) == self.trust.profile_sha384, "independent profile pin")
        profile = r.profile(self.profile_raw, c.digest(self.profile_raw), self.trust.project, self.anchor)
        for field in ("git_origin", "metadata_origin", "stop_origin", "kit_origin"):
            c.require(profile[field] == getattr(self.trust, field), "independent origin pin")
        return profile

    def reference(self):
        return recovery.Reference(self.profile_raw, self.anchor, c.digest(self.profile_raw))


@dataclass(frozen=True)
class _Selection:
    """Exact decision and executable pins for one installation attempt."""

    revision: int
    policy_sha384: str
    deadline: int
    minimum_kit: int
    archive_sha384: str
    url: str
    checker_sha384: str

    def confirm(self, current, platform, clock):
        c.integer(self.minimum_kit)
        c.integer(self.revision)
        c.integer(self.deadline)
        c.matches(self.checker_sha384, r.SHA384, "independent checker pin")
        grant = r.kit(current.profile, current.policy["kit"])
        asset = next((row for row in grant["assets"] if row["platform"] == platform), None)
        location = next((row for row in current.policy["locations"] if row["platform"] == platform), None)
        c.require(asset is not None and location is not None, "missing platform asset or locator")
        url = native.kit_url(current.profile["kit_origin"], location["file_id"])
        c.require((current.policy["revision"], r.H(c.encode(current.policy)), current.deadline,
                   asset["sha384"], url)
                  == (self.revision, self.policy_sha384, self.deadline, self.archive_sha384, self.url)
                  and grant["revision"] >= self.minimum_kit and clock < current.deadline,
                  "independent current checkpoint mismatch" if isinstance(self, Checkpoint)
                  else "public enrollment selection mismatch")
        return enrollment.Introduction(self.url, r.H(c.encode(current.profile)), self.archive_sha384)


@dataclass(frozen=True)
class Checkpoint(_Selection):
    """Independent current observation required for supervised operations."""


@dataclass(frozen=True)
class PublicIntroduction:
    """Stable pins from the independent source. Authority supplies project and origins."""

    minimum_revision: int
    minimum_kit: int
    archive_sha384: str
    url: str
    checker_sha384: str

    def check_upgrade(self, profile, policy, platform):
        # A later offline grant may supersede this exact kit. At the
        # introduced revision require the same archive and file-ID pins.
        grant = policy["kit"]["body"]
        c.require(grant["revision"] >= self.minimum_kit, "below independent kit floor")
        if grant["revision"] == self.minimum_kit:
            for location, asset in zip(policy["locations"], grant["assets"]):
                if location["platform"] == platform:
                    url = native.kit_url(profile["kit_origin"], location["file_id"])
                    c.require((asset["sha384"], url) == (self.archive_sha384, self.url),
                              "independent upgrade pins")
                    return
            raise ValueError("missing introduced platform")

    def select(self, current):
        c.integer(self.minimum_revision)
        c.require(current.policy["revision"] >= self.minimum_revision, "below introduction floor")
        # Freeze this observation across the process boundary. This comparison
        # catches a changing view, but cannot prove a newer decision is absent.
        return _Selection(current.policy["revision"], r.H(c.encode(current.policy)),
                          current.deadline, self.minimum_kit, self.archive_sha384,
                          self.url, self.checker_sha384)


class _Channels:
    def __init__(self, authority, folder, floor=1):
        self.profile = authority.checked()
        self.anchor = authority.anchor
        # Only the trusted controller selects the transport. Never fall back
        # to a local mirror after a failed network request.
        public = transport.https if folder is None else local_peer.transport(folder, self.profile)
        self.native = native.AnonymousReader(self.profile, public)
        self.coverage = authority.trust.coverage
        self.introduction = authority.trust.introduction
        if self.introduction:
            floor = max(floor, self.introduction.minimum_revision)
        self.objects = numbered.Numbered(self.profile, self.native.get,
                                         max(floor, authority.trust.activation),
                                         require_history=self.coverage is not None)
        self.incidents = evidence.Reader(self.profile, authority.trust.resolvers,
                                         self.native.notice, exchange=public)

    def source(self, platform):
        def executable(files, grant):
            kits._installed_files(kits.from_members(self.profile, platform, files, grant, self.anchor,
                                                    coverage=self.coverage))
        return upgrades.Source(self.profile["metadata_origin"], self.objects,
                               self.incidents.read_incidents, self.native.download,
                               self.profile["git_origin"], executable, self.native.get,
                               self.introduction)


def _clock(now, started):
    c.integer(now)
    # A monotonic clock has an arbitrary origin. Only the elapsed interval
    # is meaningful, including when the interval spans zero.
    c.require(type(started) is int and -(2**63) <= started < 2**63
              and started <= monotonic_ns(), "invalid supervision timer")
    return lambda: now + (monotonic_ns() - started) // 1_000_000_000


def _reference(ref):
    return dict(profile=ref.profile.hex(), anchor=ref.anchor.hex(), pin=ref.pin)


def _reference_from(record):
    return recovery.Reference(bytes.fromhex(record["profile"]), bytes.fromhex(record["anchor"]),
                              record["pin"])


def _transition(step):
    return dict(stop=step.stop.hex(), predecessor=step.predecessor.hex(),
                checkpoint=step.checkpoint.hex(), replacement=_reference(step.replacement),
                initial=step.initial.hex(), history=[raw.hex() for raw in step.history])


def _transition_from(record):
    return recovery.Transition(bytes.fromhex(record["stop"]), bytes.fromhex(record["predecessor"]),
                               bytes.fromhex(record["checkpoint"]), _reference_from(record["replacement"]),
                               bytes.fromhex(record["initial"]),
                               tuple(bytes.fromhex(raw) for raw in record["history"]))


def _reconstruction(proof):
    if proof is None:
        return None
    return {**asdict(proof), "policy": proof.policy.hex()}


def _reconstruction_from(record):
    if record is None:
        return None
    return recovery.Reconstruction(**{**record, "policy": bytes.fromhex(record["policy"])})


class InstalledReader:
    """A trusted controller launches only the authenticated, selected checker."""

    def __init__(self, home, authority, public_folder, platform):
        self.home = Path(home).absolute()
        self.public_folder = None if public_folder is None else Path(public_folder).absolute()
        self.authority, self.platform = authority, platform
        self.profile = authority.checked()
        self.reader = upgrades.Reader(self.home, self.profile["project"], coverage=authority.trust.coverage)

    @contextmanager
    def _session(self):
        self.reader.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Do not hold the Reader lock across a child request. This separate
        # lock serializes executable selection with its subsequent child operation.
        with (self.reader.folder / "installed-reader.lock").open("a") as stream:
            fcntl.flock(stream, fcntl.LOCK_EX)
            yield

    def _run(self, verified, method, now, started, **parameters):
        trust = {**asdict(self.authority.trust), "resolvers": list(self.authority.trust.resolvers)}
        if trust["coverage"] is None:
            # Preserve the original child protocol for genuine v2 installations.
            del trust["coverage"], trust["activation"], trust["introduction"]
        request = c.encode(dict(method=method, now=now, started=started,
                                home=str(self.home),
                                public_folder=None if self.public_folder is None else str(self.public_folder),
                                platform=self.platform, trust=trust,
                                authority=_reference(self.authority.reference()), parameters=parameters))
        c.require(len(request) <= PIPE_LIMIT, "installed request size")
        with tempfile.TemporaryDirectory(prefix="release-lab-reader-") as root:
            slot = Path(root) / "verified"
            kits.install(verified, slot)
            reply = kits.run_installed(verified, slot, "release_lab.installed_reader", data=request)
        c.require(reply.returncode == 0, "installed checker process failed")
        decoded = c.decode(reply.stdout)
        c.fields(decoded, "error result")
        c.require(decoded["error"] is None, decoded["error"])
        return decoded["result"]

    def _fresh(self, checkpoint, clock, *, transitions=()):
        channel = _Channels(self.authority, self.public_folder, checkpoint.revision)
        with tempfile.TemporaryDirectory(prefix="release-lab-preflight-") as root:
            try:
                current = enrollment.decision(self.profile, self.authority.anchor, channel.objects,
                                              clock(), Path(root), transitions=transitions,
                                              coverage=self.reader.coverage)
                return self._verify_kit(channel, checkpoint, current, clock)
            finally:
                self.reader._incident(self.profile, channel.source(self.platform))

    def _verify_kit(self, channel, checkpoint, current, clock):
        intro = checkpoint.confirm(current, self.platform, clock())
        download = channel.native.download(intro.url)
        verified = kits.verify_archive(
            download.raw, self.authority.profile_raw, self.authority.anchor,
            c.encode(current.policy["kit"]),
            kits.Introduction(self.reader.project, self.platform, intro.authority,
                              intro.package, checkpoint.minimum_kit),
        )
        c.require(kits.coverage_pins(verified.files) == self.reader.coverage, "kit coverage mismatch")
        c.require(r.H(verified.files["checker"]) == checkpoint.checker_sha384,
                  "independent checker pin mismatch")
        return verified

    def enroll_public(self, introduction, now):
        """Only a new reader may use a stable introduction instead of a live handoff."""
        c.require(type(introduction) is PublicIntroduction, "public introduction required")
        started = monotonic_ns()
        clock = _clock(now, started)
        with self._session():
            with self.reader._locked():
                self.reader._require_first_use(self.authority.reference().pin, public=True)
                channel = _Channels(self.authority, self.public_folder, introduction.minimum_revision)
                try:
                    current = enrollment.decision(
                        self.profile, self.authority.anchor, channel.objects,
                        self.reader._time(None, clock), self.reader.cache(self.profile),
                        coverage=self.reader.coverage)
                    selected = introduction.select(current)
                    verified = self._verify_kit(channel, selected, current, clock)
                finally:
                    self.reader._incident(self.profile, channel.source(self.platform))
                c.require(self.reader._time(None, clock) < min(now + 600, current.deadline),
                          "public enrollment expired")
            return self._run(verified, "public", now, started, selection=asdict(selected))

    def enroll(self, checkpoint, now):
        c.require(type(checkpoint) is Checkpoint, "independent enrollment checkpoint required")
        started = monotonic_ns()
        with self._session():
            with self.reader._locked():
                self.reader._require_first_use(self.authority.reference().pin)
            verified = self._fresh(checkpoint, _clock(now, started))
            return self._run(verified, "enroll", now, started, checkpoint=asdict(checkpoint))

    def _selected(self, clock):
        channel = _Channels(self.authority, self.public_folder)
        with self.reader._locked():
            try:
                state = self.reader._load()
                c.require(state["pin"] == self.authority.reference().pin
                          and state["installed"]["platform"] == self.platform,
                          "wrong installed authority or platform")
                self.reader._time(state, clock)
                c.require(not state["uncertain"] and self.reader._suspicion(state["pin"]) is None,
                          "independent recovery required")
                self.reader._installed(self.profile, state)
                installation = state["installed"]
                slot = self.reader._slot(self.profile, installation)
                files = {name: (slot / name).read_bytes() for name in installation["files"]}
                return kits.from_members(self.profile, self.platform, files,
                                         installation["grant"], self.authority.anchor)
            finally:
                self.reader._incident(self.profile, channel.source(self.platform))

    def checkout(self, version, repo, destination, now):
        started = monotonic_ns()
        with self._session():
            verified = self._selected(_clock(now, started))
            c.require(kits.coverage_pins(verified.files) == self.reader.coverage,
                      "authenticated kit update required")
            intro = self.authority.trust.introduction
            if intro:
                c.require(verified.revision >= intro.minimum_kit, "authenticated kit update required")
                if verified.revision == intro.minimum_kit:
                    c.require(r.H(verified.files["checker"]) == intro.checker_sha384,
                              "independent checker pin mismatch")
            return self._run(verified, "checkout", now, started,
                             version=version, repo=str(Path(repo).absolute()),
                             destination=str(Path(destination).absolute()))

    def upgrade(self, now):
        started = monotonic_ns()
        with self._session():
            clock = _clock(now, started)
            verified = self._selected(clock)
            if self.reader.coverage is not None and kits.coverage_pins(verified.files) is None:
                # Only the independently introduced controller understands both
                # layouts. Never ask the installed legacy child to parse v3.
                channel = _Channels(self.authority, self.public_folder)
                return self.reader.upgrade(self.profile, self.authority.anchor,
                                           channel.source(self.platform), clock, self.platform)
            c.require(kits.coverage_pins(verified.files) == self.reader.coverage, "kit coverage mismatch")
            return self._run(verified, "upgrade", now, started)

    def mark_restored(self):
        with self._session():
            self.reader.mark_restored()

    def mark_suspect(self, *, kit=False):
        with self._session(), self.reader._locked():
            pin = self.authority.reference().pin
            known = self.reader._suspicion(pin)
            if known is None or kit and known != "kit":
                journal.save(self.reader._suspicion_file(pin), {"reason": "kit" if kit else "checker"})

    def recover(self, prior, steps, checkpoint, now, *, final_history=(), reconstruction=None):
        started = monotonic_ns()
        c.require(type(checkpoint) is Checkpoint, "independent recovery checkpoint required")
        steps = tuple(steps)
        c.require(len(steps) <= 16, "recovery chain length")
        with self._session():
            with self.reader._locked():
                old = prior.checked(self.reader.project)
                state = self.reader._load(allow_missing=True)
                c.require(state is None or state["pin"] == prior.pin, "stale recovery state")
                if steps:
                    ending, _, _ = recovery._chain(self.reader, old, steps,
                                                   state["policy"] if state else None, now)
                    c.require(ending == self.profile, "incomplete or incorrect recovery path")
                else:
                    c.require(prior.pin == self.authority.reference().pin, "missing recovery transition")
                    recovery._reconstruct(old, reconstruction, state, now, coverage=self.reader.coverage)
                recovery._require_independent_checker(
                    self.reader, prior.pin, old, self.profile, self.authority.anchor, steps,
                    independent_checker=True,
                )
            verified = self._fresh(checkpoint, _clock(now, started),
                                   transitions=tuple(step.checkpoint for step in steps))
            return self._run(verified, "recover", now, started, checkpoint=asdict(checkpoint),
                             prior=_reference(prior), steps=[_transition(step) for step in steps],
                             final_history=[raw.hex() for raw in final_history],
                             reconstruction=_reconstruction(reconstruction))


def _activate_public(reader, channel, platform, selection, clock, until):
    """Recheck the parent's selection without asserting an independent observation."""
    profile, anchor = channel.profile, channel.anchor
    source = channel.source(platform)
    with reader._locked():
        reader._require_first_use(r.scope(profile)["profile"], public=True)
        cache = reader.cache(profile)
        try:
            now = reader._time(None, clock)
            c.require(now < until, "public enrollment expired")
            current = enrollment.decision(profile, anchor, channel.objects, now, cache,
                                          coverage=reader.coverage)
            selection.confirm(current, platform, clock())
            files = enrollment.download_package(profile, anchor, current.policy, platform, source.package)
        finally:
            reader._incident(profile, source)
        finished = reader._time(None, clock)
        c.require(finished < until, "public enrollment expired")
        guard = enrollment.guard_until(reader, current, source.metadata, source.incident_evidence,
                                       clock, until, finished)
        return reader._activate(profile, anchor, current.policy, platform, files, current.deadline,
                                finished, cache, final_guard=guard)


def _serve(request):
    method, params = request["method"], request["parameters"]
    clock = _clock(request["now"], request["started"])
    trust = request["trust"]
    ref = _reference_from(request["authority"])
    authority = Authority(ref.profile, ref.anchor,
                          Trust.unpack(trust))
    platform = request["platform"]
    folder = request["public_folder"]
    parent = None if folder is None else Path(folder)
    reader = upgrades.Reader(Path(request["home"]), authority.trust.project,
                             coverage=authority.trust.coverage)
    if reader.coverage is not None:
        root = Path(os.environ["LAB_SSH_KEYGEN"]).parent
        c.require(kits.coverage_pins({"dep-coverage": (root / "coverage.json").read_bytes()})
                  == reader.coverage, "checker coverage mismatch")
    if method == "public":
        selection = _Selection(**params["selection"])
        channel = _Channels(authority, parent, selection.revision)
        return _summary(_activate_public(reader, channel, platform, selection, clock,
                                         request["now"] + 600))
    checkpoint = Checkpoint(**params["checkpoint"]) if method in ("enroll", "recover") else None
    channel = _Channels(authority, parent, checkpoint.revision if checkpoint else 1)
    profile, anchor = channel.profile, authority.anchor
    source = channel.source(platform)
    if method == "checkout":
        return reader.verify(profile, anchor, source, clock, params["version"],
                             repo=Path(params["repo"]), destination=Path(params["destination"]),
                             ssh=Path(os.environ["LAB_SSH_KEYGEN"]),
                             bolt_tool=os.environ.get("LAB_GIT_BOLT"))
    if method == "upgrade":
        return reader.upgrade(profile, anchor, source, clock, platform)
    c.require(checkpoint is not None, "unsupported installed reader operation")
    prior = _reference_from(params["prior"]) if method == "recover" else None
    steps = tuple(_transition_from(item) for item in params.get("steps", []))
    # A private pipe supplies the independently recognized fixture's current
    # checkpoint. Every new child starts a fresh single-use supervised exchange.
    peer = object()
    exchange = enrollment.Exchange(reader, peer)
    raw = exchange.request(method, platform, request["now"], prior.pin if prior else None)
    with tempfile.TemporaryDirectory(prefix="release-lab-checkpoint-") as root:
        try:
            when = clock()
            current = enrollment.decision(profile, anchor, channel.objects, when, Path(root),
                                          transitions=tuple(step.checkpoint for step in steps),
                                          coverage=reader.coverage)
            intro = checkpoint.confirm(current, platform, when)
        finally:
            reader._incident(profile, source)
        reply = enrollment.handoff(raw, current, when, archive_checked=True, confirmed=True, allowed=True)
    if method == "enroll":
        staged = exchange.stage(reply, intro, peer, current, source.package, clock())
        result = enrollment.commit(exchange, staged, profile, anchor,
                                   source.metadata, source.incident_evidence, clock)
    else:
        result = recovery.recover(
            exchange, prior, steps, ref, reply, intro, peer, source.package,
            source.metadata, source.incident_evidence, clock,
            final_history=tuple(bytes.fromhex(item) for item in params["final_history"]),
            reconstruction=_reconstruction_from(params["reconstruction"]),
            independent_checker=True,
        )
    return _summary(result)


def _summary(result):
    return r.scope(result["profile"]) | {
        "revision": result["policy"]["revision"],
        "kit": result["installed"]["grant"]["body"]["revision"],
    }


def main():
    try:
        request = c.decode(sys.stdin.buffer.read(PIPE_LIMIT + 1), limit=PIPE_LIMIT)
        reply = {"error": None, "result": _serve(request)}
    except (OSError, ValueError) as exc:
        reply = {"error": str(exc)[:512], "result": None}
    sys.stdout.buffer.write(c.encode(reply))


if __name__ == "__main__":
    main()
