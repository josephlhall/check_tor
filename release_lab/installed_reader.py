"""Supervised Candidate 02 reader using installed code and local synthetic sources."""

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


@dataclass(frozen=True)
class Authority:
    profile_raw: bytes
    anchor: bytes
    trust: Trust

    def checked(self):
        c.require(r.H(self.profile_raw) == self.trust.profile_sha384, "independent profile pin")
        profile = r.profile(self.profile_raw, c.digest(self.profile_raw), self.trust.project, self.anchor)
        for field in ("git_origin", "metadata_origin", "stop_origin", "kit_origin"):
            c.require(profile[field] == getattr(self.trust, field), "independent origin pin")
        return profile

    def reference(self):
        return recovery.Reference(self.profile_raw, self.anchor, c.digest(self.profile_raw))


@dataclass(frozen=True)
class Checkpoint:
    """Independent current observation and the first executable it permits."""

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
                  "independent current checkpoint mismatch")
        return enrollment.Introduction(self.url, r.H(c.encode(current.profile)), self.archive_sha384)



class _Channels:
    def __init__(self, authority, folder, floor=1):
        self.profile = authority.checked()
        self.anchor = authority.anchor
        public = local_peer.transport(folder, self.profile)
        self.native = native.AnonymousReader(self.profile, public)
        self.objects = numbered.Numbered(self.profile, self.native.get, floor)
        self.incidents = evidence.Reader(self.profile, authority.trust.resolvers,
                                         self.native.notice, exchange=public)

    def source(self, platform):
        def executable(files, grant):
            kits._installed_files(kits.from_members(self.profile, platform, files, grant, self.anchor))
        return upgrades.Source(self.profile["metadata_origin"], self.objects,
                               self.incidents.read_incidents, self.native.download,
                               self.profile["git_origin"], executable)


def _clock(now, started):
    c.integer(now)
    c.integer(started)
    c.require(started <= monotonic_ns(), "invalid supervision timer")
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
        self.public_folder = Path(public_folder).absolute()
        self.authority, self.platform = authority, platform
        self.profile = authority.checked()
        self.reader = upgrades.Reader(self.home, self.profile["project"])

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
        request = c.encode(dict(method=method, now=now, started=started,
                                home=str(self.home), public_folder=str(self.public_folder),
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
                                              clock(), Path(root), transitions=transitions)
                intro = checkpoint.confirm(current, self.platform, clock())
                download = channel.native.download(intro.url)
                verified = kits.verify_archive(
                    download.raw, self.authority.profile_raw, self.authority.anchor,
                    c.encode(current.policy["kit"]),
                    kits.Introduction(self.reader.project, self.platform, intro.authority,
                                      intro.package, checkpoint.minimum_kit),
                )
                c.require(r.H(verified.files["checker"]) == checkpoint.checker_sha384,
                          "independent checker pin mismatch")
                return verified
            finally:
                self.reader._incident(self.profile, channel.source(self.platform))

    def enroll(self, checkpoint, now):
        started = monotonic_ns()
        with self._session():
            with self.reader._locked():
                self.reader._require_first_use()
                c.require(self.reader._suspicion(self.authority.reference().pin) is None,
                          "independent recovery required")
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
            return self._run(self._selected(_clock(now, started)), "checkout", now, started,
                             version=version, repo=str(Path(repo).absolute()),
                             destination=str(Path(destination).absolute()))

    def upgrade(self, now):
        started = monotonic_ns()
        with self._session():
            return self._run(self._selected(_clock(now, started)), "upgrade", now, started)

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
                    recovery._reconstruct(old, reconstruction, state, now)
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


def _serve(request):
    method, params = request["method"], request["parameters"]
    clock = _clock(request["now"], request["started"])
    trust = request["trust"]
    ref = _reference_from(request["authority"])
    authority = Authority(ref.profile, ref.anchor,
                          Trust(**{**trust, "resolvers": tuple(trust["resolvers"])}))
    platform = request["platform"]
    parent = Path(request["public_folder"])
    reader = upgrades.Reader(Path(request["home"]), authority.trust.project)
    checkpoint = Checkpoint(**params["checkpoint"]) if method in ("enroll", "recover") else None
    channel = _Channels(authority, parent, checkpoint.revision if checkpoint else 1)
    profile, anchor = channel.profile, authority.anchor
    source = channel.source(platform)
    if method == "checkout":
        return reader.verify(profile, anchor, source, clock, params["version"],
                             repo=Path(params["repo"]), destination=Path(params["destination"]),
                             ssh=Path(os.environ["LAB_SSH_KEYGEN"]))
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
                                          transitions=tuple(step.checkpoint for step in steps))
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
