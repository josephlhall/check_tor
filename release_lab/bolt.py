"""Authenticated history expectations and offline Git Bolt verification."""

import base64
from dataclasses import dataclass
import json
from pathlib import Path
import tempfile

from . import contract as c
from . import gitpath as g
from . import records

MAX_COMPANION = 65_536
_MAX_RESULT = 65_536
_KIND = "bolt-commitment-v1"
_NAMESPACE = "release-witness-bolt-v1"
_PROFILE = "b31"
_ALGORITHM = "blake3"
_ENCODING = "crockford-base32"
_DIGEST = r"[0-9abcdefghjkmnpqrstvwxyz]{51}[1h]"
_ORIGIN = r"https://[a-z0-9.-]+(?:/[a-zA-Z0-9_-]+)*"


def validate_digest(value):
    """Require the exact lowercase encoding, including the b31 format bits."""
    c.matches(value, _DIGEST, "noncanonical Bolt digest")
    return value


def _body(profile, entry, digest):
    c.require(type(profile) is dict, "invalid authority profile")
    project, origin, signers = (profile.get(key) for key in ("project", "git_origin", "signers"))
    g._entry(project, entry)
    c.require(type(origin) is str and len(origin) <= 512, "Git origin length")
    c.matches(origin, _ORIGIN, "canonical Git origin")
    records._domain(origin[8:].split("/")[0])
    c.strings(signers, "release signers")
    c.require(entry["signer"] in signers, "unauthorized companion signer")
    c.signer(entry["signer"])
    # A recovery generation can retain the same approved tuple and companion.
    # The repository origin and signer must still agree with its successor.
    return dict(kind=_KIND, project=project, git_origin=origin,
                version=entry["version"], tag=entry["tag"], commit=entry["commit"],
                profile=_PROFILE, algorithm=_ALGORITHM, encoding=_ENCODING,
                digest=validate_digest(digest))


def _signature(encoded):
    c.matches(encoded, r"[A-Za-z0-9+/]+={0,2}", "companion signature encoding")
    binary = base64.b64decode(encoded, validate=True)
    c.require(base64.b64encode(binary).decode("ascii") == encoded,
              "noncanonical companion signature")
    # Only the SSH transport encoding is converted here. The trusted ssh-keygen
    # parses the SSHSIG and checks both components of the authorized key.
    lines = (encoded[offset:offset + 70] + "\n" for offset in range(0, len(encoded), 70))
    return g._BEGIN + "".join(lines).encode("ascii") + g._END


def sign(profile, entry, digest, ssh, signing_key):
    """Sign the commitment once, using the exact already verified release tuple."""
    body = _body(profile, entry, digest)
    try:
        key = Path(signing_key)
        c.require(key.is_absolute(), "an absolute signing key path is required")
        with tempfile.TemporaryDirectory(prefix="release-bolt-sign-") as tmp:
            home = Path(tmp)
            armor = g._command(ssh, ["-Y", "sign", "-f", key, "-n", _NAMESPACE],
                               home, home, data=c.encode(body), timeout=300)
            c.require(armor.startswith(g._BEGIN) and armor.endswith(g._END),
                      "invalid companion signature armor")
            encoded = armor[len(g._BEGIN):-len(g._END)].replace(b"\n", b"").decode("ascii")
            c.require(_signature(encoded) == armor, "invalid companion signature armor")
        raw = c.encode(dict(body=body, signature=encoded))
        c.require(verify(profile, entry, raw, ssh) == digest, "companion signature did not verify")
        return raw
    except (OSError, TypeError) as error:
        raise g.GitRejected("invalid local companion signing input") from error


def verify(profile, entry, raw, ssh):
    """Use the authenticated profile and approved release tuple to verify a companion."""
    record = c.decode(raw, limit=MAX_COMPANION)
    c.fields(record, "body signature")
    body = record["body"]
    c.fields(body, "kind project git_origin version tag commit profile algorithm encoding digest")
    digest = body["digest"]
    # Reconstruct the signed fields from the approved tag and trusted origin.
    # A valid signature on a different release would otherwise be valid here too.
    c.require(body == _body(profile, entry, digest), "companion differs from approved release")
    armor = _signature(record["signature"])
    try:
        with tempfile.TemporaryDirectory(prefix="release-bolt-verify-") as tmp:
            home = Path(tmp)
            principal = f'release@{body["project"]}'
            allowed = home / "allowed_signers"
            allowed.write_text(f'{principal} namespaces="{_NAMESPACE}" {entry["signer"]}\n',
                               encoding="ascii")
            signature = home / "companion.sig"
            signature.write_bytes(armor)
            g._command(ssh, ["-Y", "verify", "-f", allowed, "-I", principal,
                             "-n", _NAMESPACE, "-s", signature], home, home, data=c.encode(body))
    except (OSError, TypeError) as error:
        raise g.GitRejected("invalid local companion verification input") from error
    return digest


def reference(raw):
    c.require(type(raw) is bytes and 0 < len(raw) <= MAX_COMPANION, "companion size")
    return dict(sha384=records.H(raw), size=len(raw))


def _unique_object(fields):
    obj = dict(fields)
    c.require(len(obj) == len(fields), "ambiguous Bolt JSON output")
    return obj


def _unexpected_constant(_):
    raise g.GitRejected("non-JSON constant in Bolt output")


def _history(repo, commit, tool, home, expected=None):
    args = ["check", commit, "--no-shallow", "--json"]
    if expected is not None:
        args.extend(("--expect", "b3:" + expected))
    raw = g._command(tool, args, repo, home, data=b"", action="history verification")
    try:
        c.require(len(raw) <= _MAX_RESULT, "Bolt JSON output size")
        result = json.loads(raw.decode("ascii"), object_pairs_hook=_unique_object,
                            parse_constant=_unexpected_constant)
    except (ValueError, RecursionError) as error:
        raise g.GitRejected("invalid Bolt history result") from error
    c.fields(result, "commit digest files compared stamp other_stamps history_ends_at "
             "submodules commits stamped_commits error")
    c.require(result["commit"] == commit and result["error"] is None,
              "Bolt result commit or error mismatch")
    c.require(result["history_ends_at"] is None and type(result["commits"]) is int
              and result["commits"] > 0 and type(result["stamped_commits"]) is int
              and 0 <= result["stamped_commits"] <= result["commits"],
              "Bolt requires complete ancestry")
    # A successful checkout can include an empty, uninitialized submodule.
    # Its Git ID alone does not establish the contents of another repository.
    c.require(result["submodules"] is False, "unsupported release gitlinks")
    # Only the initial measurement has no expectation. A repository stamp
    # cannot stand in for comparison with the separately signed digest.
    c.require(result["compared"] == ([] if expected is None else ["--expect"])
              and result["stamp"] in ("none", "verified") and result["other_stamps"] == [],
              "ambiguous Bolt history result")
    for field in ("files", "digest"):
        c.matches(result[field], "b3:" + _DIGEST, "noncanonical Bolt result")
    digest = result["digest"][3:]
    c.require(expected is None or digest == expected, "Bolt history digest mismatch")
    return digest


def _commit(value):
    c.require(type(value) is str and g._OID.fullmatch(value), "an exact Git commit ID is required")


@dataclass(frozen=True)
class Verifier:
    """Bind both checks to one reviewed tool and one authenticated commitment."""

    digest: str
    tool: Path

    def __post_init__(self):
        validate_digest(self.digest)

    def history(self, work, commit, home):
        _commit(commit)
        _history(work, commit, self.tool, home, expected=self.digest)

    def files(self, work, commit, home):
        _commit(commit)
        # Git can report a clean tree after converting line endings.
        # Check materialized bytes against the same digest as the ancestry.
        g._command(self.tool, ["verify", "checkout", commit, "--no-shallow",
                               "--expect", "b3:" + self.digest], work, home,
                   data=b"", action="checkout verification")


def expectation(repo, commit, tool, *, review_tree=None):
    """Measure isolated objects and check the exact files offered for review."""
    _commit(commit)
    try:
        with tempfile.TemporaryDirectory(prefix="release-bolt-review-") as tmp:
            home = Path(tmp)
            work = home / "checkout" if review_tree is None else review_tree
            work.mkdir(mode=0o700)
            g._git(work, home, "init", "--template=", "--object-format=sha1", "--quiet")
            g._snapshot_objects(Path(repo).absolute(), work / ".git")
            c.require(g._git(work, home, "cat-file", "-t", commit) == b"commit\n",
                      "reviewed object must be a commit")
            g._git(work, home, "fsck", "--strict", "--no-reflogs", "--no-dangling", commit)
            digest = _history(work, commit, tool, home)
            g._materialize(work, commit, home)
            Verifier(digest, tool).files(work, commit, home)
            return digest
    except (OSError, TypeError) as error:
        raise g.GitRejected("invalid local Bolt review input") from error
