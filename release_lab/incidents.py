"""Injected incident observations and private checkout handoff for the v2 lab."""

from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import os
from pathlib import Path
import re
import tempfile
from typing import Callable

from . import contract as c
from . import gitpath, journal

PEERS = ("resolver-a.invalid", "resolver-b.invalid")
_HEX384 = rb"[a-f0-9]{96}"


@dataclass(frozen=True)
class TXT:
    owner: str
    rdata: bytes
    kind: str = "TXT"
    rrclass: str = "IN"


@dataclass(frozen=True)
class DNSReply:
    peer: str
    question: TXT
    answers: tuple[TXT, ...]
    authenticated: bool = True
    checking: bool = True
    ad: bool = True
    truncated: bool = False
    redirected: bool = False
    aliases: bool = False
    rcode: str = "NOERROR"


@dataclass(frozen=True)
class NoticeReply:
    url: str
    status: int
    raw: bytes | None = None
    authenticated: bool = True
    redirected: bool = False


@dataclass(frozen=True)
class Evidence:
    dns: tuple = (None, None)
    notice: NoticeReply | Callable[[], NoticeReply | None] | None = None
    peers: tuple[str, str] = PEERS


@dataclass(frozen=True)
class Observation:
    allowed: bool
    dns: list
    dns_sha384: list
    stop: str
    stop_sha384: str | None
    pending: bool
    retired: bool
    peers: tuple = PEERS

    def confirms_stop(self, expected_sha384: str) -> bool:
        """Confirm exact stop visibility and both DNS commitments."""
        return (self.stop == "valid" and self.stop_sha384 == expected_sha384
                and self.dns == ["hold", "hold"]
                and self.dns_sha384 == [expected_sha384, expected_sha384])


def _h(raw):
    return hashlib.sha384(raw).hexdigest()


def _text(profile, status, digest):
    return (f"v=2 p={profile['project']} g={profile['generation']} s={status} "
            f"b={_h(c.encode(profile))} x={digest}").encode("ascii")


def dns_reply(profile, index=0, sha384=None, *, peers=PEERS):
    """Build the adapter's exact normal or hold response from synthetic inputs."""
    payload = _text(profile, "check", "-") if sha384 is None else _text(profile, "hold", sha384)
    chunks = (payload[i:i + 255] for i in range(0, len(payload), 255))
    rdata = b"".join(bytes([len(chunk)]) + chunk for chunk in chunks)
    return DNSReply(peers[index], TXT(profile["dns"], b""), (TXT(profile["dns"], rdata),))


def notice_reply(profile, raw=None):
    return NoticeReply(profile["stop_origin"] + "/stop.json", 404 if raw is None else 200, raw)


def normal(profile, *, peers=PEERS):
    return Evidence(tuple(dns_reply(profile, i, peers=peers) for i in range(2)),
                    notice_reply(profile), peers)


def _payload(rdata):
    if type(rdata) is not bytes or not 2 <= len(rdata) <= 322:
        return None
    first = rdata[0]
    if first == len(rdata) - 1:
        return rdata[1:]
    if first == 255 and len(rdata) >= 258 and rdata[256] == len(rdata) - 257:
        return rdata[1:256] + rdata[257:]
    return None


def _dns(reply, profile, peer):
    if (not isinstance(reply, DNSReply) or reply.peer != peer
            or reply.authenticated is not True or reply.checking is not True or reply.ad is not True
            or reply.truncated is not False or reply.redirected is not False
            or reply.aliases is not False or reply.rcode != "NOERROR"
            or reply.question != TXT(profile["dns"], b"")
            or type(reply.answers) is not tuple or len(reply.answers) != 1):
        return "unknown", None
    record = reply.answers[0]
    if (not isinstance(record, TXT) or record.owner != profile["dns"]
            or record.kind != "TXT" or record.rrclass != "IN"):
        return "unknown", None
    payload = _payload(record.rdata)
    if payload == _text(profile, "check", "-"):
        return "check", None
    prefix = _text(profile, "hold", "")
    if payload is not None and payload.startswith(prefix):
        digest = payload[len(prefix):]
        if re.fullmatch(_HEX384, digest):
            return "hold", digest.decode("ascii")
    return "unknown", None


def _candidate(path, profile, raw):
    try:
        c.authenticate(raw, profile, "stop")
    except ValueError:
        return False
    if not path.exists():
        journal.save(path, {"notice": raw.hex()})
    return True


def _notice(home, pin, profile, reply):
    candidate = home / f"stop-candidate-{pin}"
    stop = home / f"stop-v2-{pin}"
    if candidate.exists():
        pending = c.decode(candidate.read_bytes())["notice"]
        if pending is not None:
            _candidate(stop, profile, bytes.fromhex(pending))
            journal.save(candidate, {"notice": None})
    if (not isinstance(reply, NoticeReply) or reply.url != notice_reply(profile).url
            or reply.authenticated is not True or reply.redirected is not False):
        return "unknown", None, stop.exists()
    if type(reply.status) is int and reply.status == 404 and reply.raw is None:
        return "absent", None, stop.exists()
    if type(reply.status) is not int or reply.status != 200:
        return "unknown", None, stop.exists()
    raw = reply.raw
    if type(raw) is not bytes or not 0 < len(raw) <= 65536:
        return "invalid", None, stop.exists()
    journal.save(candidate, {"notice": raw.hex()})
    valid = _candidate(stop, profile, raw)
    journal.save(candidate, {"notice": None})
    if valid:
        return "valid", _h(raw), True
    return "invalid", None, stop.exists()


def _read(reply):
    try:
        return reply() if callable(reply) else reply
    except (OSError, ValueError):
        return None


@contextmanager
def _locked(home, pin):
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (home / f"incident-lock-{pin}").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


@contextmanager
def authorized(home: Path, profile: dict):
    """Fence the final handoff against an independent, concurrent incident observation."""
    pin = c.digest(c.encode(profile))
    with _locked(home, pin):
        c.require(not (home / f"stop-v2-{pin}").exists(), "retired generation")
        pending = home / f"stop-candidate-{pin}"
        c.require(not pending.exists() or c.decode(pending.read_bytes())["notice"] is None,
                  "unprocessed stop candidate")
        holds = home / f"holds-{pin}"
        c.require(not holds.exists() or not c.decode(holds.read_bytes()), "pending incident hold")
        yield


def inspect(home: Path, profile: dict, evidence: Evidence | None, *, peers=None):
    """Record both incident channels, including a valid stop on an otherwise failed read.

    The caller selects a trusted project directory and serializes project operations.
    The incident lock also lets an independent observation durably latch refusal.
    """
    pin = c.digest(c.encode(profile))
    with _locked(home, pin):
        evidence = evidence if isinstance(evidence, Evidence) else Evidence()
        stop, stop_digest, retired = _notice(home, pin, profile, _read(evidence.notice))
        peers = evidence.peers if peers is None else peers
        c.require(type(peers) is tuple and len(peers) == 2
                  and all(type(peer) is str and peer for peer in peers)
                  and peers[0] != peers[1], "two independent DNS peers required")
        replies = evidence.dns
        if type(replies) is not tuple or len(replies) != 2:
            replies = (None, None)
        verdicts, digests = [], []
        holds = home / f"holds-{pin}"
        known = c.decode(holds.read_bytes()) if holds.exists() else {}
        for reply, peer in zip(replies, peers):
            status, digest = _dns(_read(reply), profile, peer)
            verdicts.append(status)
            digests.append(digest)
            # Commit each hold before asking the next resolver, which may fail or interrupt.
            if digest is not None and known.get(peer) != digest:
                known[peer] = digest
                journal.save(holds, known)
        allowed = not retired and not known and stop == "absent" and verdicts == ["check", "check"]
        return Observation(allowed, verdicts, digests, stop, stop_digest, bool(known), retired, peers)


def remembered(home, profile):
    """Return retained refusal evidence for an observer, never for live delivery."""
    pin = c.digest(c.encode(profile))
    with _locked(home, pin):
        stop = home / f"stop-v2-{pin}"
        digest = None
        if stop.exists():
            raw = bytes.fromhex(c.decode(stop.read_bytes())["notice"])
            c.authenticate(raw, profile, "stop")
            digest = _h(raw)
        holds = home / f"holds-{pin}"
        return digest, c.decode(holds.read_bytes()) if holds.exists() else {}


def checkout(repo: Path, destination: Path, project: str, entry: dict, ssh: Path, guard, *, bolt_check=None):
    """Keep verified Git data private until the caller's final decision succeeds."""
    destination = Path(destination).absolute()
    with tempfile.TemporaryDirectory(prefix=".release-decision-", dir=destination.parent) as scratch:
        private = Path(scratch) / "checkout"
        checks = {} if bolt_check is None else {"bolt_check": bolt_check}
        gitpath.checkout(repo, private, project, entry, ssh, **checks)
        with guard():
            c.require(not os.path.lexists(destination), "checkout destination already exists")
            private.rename(destination)
