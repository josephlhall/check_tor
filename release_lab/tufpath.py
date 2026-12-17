"""Strict TUF profile and in-memory transport for the offline release lab.

The caller supplies the independently authenticated root, trusted time and an
exclusive private cache for one project and trust generation. Losing the whole
cache requires the caller's continuity and recovery checks.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

from cryptography.exceptions import UnsupportedAlgorithm
from securesystemslib.signer import CryptoSigner
from tuf.api import exceptions
from tuf.api.metadata import MetaFile, Metadata, Root, Snapshot, TargetFile, Targets, Timestamp
from tuf.ngclient import Updater, UpdaterConfig
from tuf.ngclient.fetcher import FetcherInterface

from .contract import ALGORITHMS, valid_public_key

ROLE_TYPES = (Root, Targets, Snapshot, Timestamp)
ROLES = frozenset(role.type for role in ROLE_TYPES)
ED25519, MLDSA44 = ALGORITHMS
SUITES = {ED25519, MLDSA44}
NAME = re.compile(r"(?:[1-9][0-9]*\.(?:root|snapshot|targets)\.json|timestamp\.json|[0-9a-f]{64}\.policy)")
ROOT_FILE = re.compile(r"([1-9][0-9]*)\.root\.json")
HEX = re.compile(r"[0-9a-f]+")
LIMIT = 512_000
MAX_ROTATIONS = 64
BASE = "https://tuf-fixture.invalid/"


class TufError(ValueError):
    """The supplied data did not establish authenticated current policy."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise TufError(message)


def _objects(pairs: list) -> dict:
    result = {}
    for name, value in pairs:
        _require(name not in result, "duplicate TUF JSON field")
        result[name] = value
    return result


def _invalid_number(value: str) -> None:
    raise TufError("non-integer TUF JSON number")


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hex_length(value: str, size: int) -> bool:
    return isinstance(value, str) and len(value) == size and HEX.fullmatch(value) is not None


def _positive(value: int) -> bool:
    return type(value) is int and value > 0


def _shape(obj: dict, required: set) -> None:
    _require(isinstance(obj, dict) and obj.keys() == required, "unexpected TUF metadata fields")


def _sha_link(value: dict, *, versioned: bool) -> None:
    keys = {"length", "hashes", "version"} if versioned else {"length", "hashes"}
    _shape(value, keys)
    _shape(value["hashes"], {"sha256"})
    _require(_hex_length(value["hashes"]["sha256"], 64), "invalid TUF SHA-256 link")
    _require(_positive(value["length"]) and value["length"] <= LIMIT, "invalid TUF object length")
    if versioned:
        _require(_positive(value["version"]), "invalid TUF link version")


def _root_roles(signed: dict) -> None:
    _require(signed["consistent_snapshot"] is True, "consistent TUF snapshots required")
    keys, roles = signed["keys"], signed["roles"]
    _shape(roles, set(ROLES))
    _require(isinstance(keys, dict), "invalid TUF root keys")
    used_ids = set()
    used_keys = set()
    for role, grant in roles.items():
        _shape(grant, {"keyids", "threshold"})
        ids = grant["keyids"]
        _require(type(grant["threshold"]) is int and grant["threshold"] == 2
                 and isinstance(ids, list) and len(ids) == 2, f"{role} must require both hybrid keys")
        schemes = set()
        for keyid in ids:
            _require(_hex_length(keyid, 64) and keyid in keys and keyid not in used_ids,
                     "TUF key IDs must be unique across roles")
            key = keys[keyid]
            _shape(key, {"keytype", "scheme", "keyval"})
            _shape(key["keyval"], {"public"})
            alg = key["keytype"], key["scheme"]
            public = key["keyval"]["public"]
            _require(valid_public_key(alg, public), "unsupported TUF signing key")
            _require(public not in used_keys, "TUF public key reused across roles")
            schemes.add(alg)
            used_ids.add(keyid)
            used_keys.add(public)
        _require(schemes == SUITES, "each TUF role requires Ed25519 and ML-DSA-44")
    _require(used_ids == keys.keys(), "unreferenced TUF root keys")


def _metadata(data: bytes, role: str) -> Metadata:
    _require(isinstance(data, bytes) and len(data) <= LIMIT, "invalid or oversized TUF metadata")
    envelope = json.loads(data.decode("utf-8"), object_pairs_hook=_objects,
                          parse_constant=_invalid_number, parse_float=_invalid_number)
    _shape(envelope, {"signed", "signatures"})
    signed, signatures = envelope["signed"], envelope["signatures"]
    fields = {
        "root": {"roles", "keys", "consistent_snapshot"},
        "targets": {"targets"},
        "snapshot": {"meta"},
        "timestamp": {"meta"},
    }
    _shape(signed, {"_type", "spec_version", "version", "expires"} | fields[role])
    _require(signed["_type"] == role and _positive(signed["version"]), "wrong TUF role or version")
    _require(isinstance(signed["spec_version"], str)
             and re.fullmatch(r"1\.[0-9]+\.[0-9]+", signed["spec_version"]) is not None,
             "unsupported TUF spec version")
    _require(isinstance(signatures, list) and (2 <= len(signatures) <= 4 if role == "root" else len(signatures) == 2), "invalid TUF signature list")
    seen = set()
    for sig in signatures:
        _shape(sig, {"keyid", "sig"})
        keyid = sig["keyid"]
        _require(_hex_length(keyid, 64) and keyid not in seen, "invalid or duplicate TUF signature key ID")
        _require(_hex_length(sig["sig"], 128) or _hex_length(sig["sig"], 4840), "invalid TUF signature encoding")
        seen.add(keyid)
    if role == "root":
        _root_roles(signed)
    elif role == "targets":
        _shape(signed["targets"], {"policy"})
        _sha_link(signed["targets"]["policy"], versioned=False)
    else:
        link = "snapshot.json" if role == "timestamp" else "targets.json"
        _shape(signed["meta"], {link})
        _sha_link(signed["meta"][link], versioned=True)
    return Metadata.from_bytes(data)


def _metadata_path(data: bytes, role: str, version: int) -> Metadata:
    result = _metadata(data, role)
    _require(result.signed.version == version, "TUF metadata disagrees with versioned path")
    return result


def _pub_roles(root: Root) -> dict[str, str]:
    # Namespaces distinguish an Ed25519 public value from a hex key ID.
    return {identity: role for role, grant in root.roles.items() for keyid in grant.keyids
            for identity in (root.keys[keyid].keyval["public"], "id:" + keyid)}


def _root_transition(old: Metadata, new: Metadata, history: dict[str, str]) -> None:
    for root in (old, new):
        root.signed.verify_delegate("root", new.signed_bytes, new.signatures)
    current = _pub_roles(new.signed)
    for public, role in current.items():
        _require(history.get(public, role) == role, "TUF key changed roles")
    history.update(current)


def _sign(payload, signers: list) -> bytes:
    metadata = Metadata(payload)
    for signer in signers:
        metadata.sign(signer, append=True)
    return metadata.to_bytes()


def _at(now: int, days: int = 0) -> datetime:
    _require(type(now) is int, "TUF time must be UTC epoch seconds")
    return datetime.fromtimestamp(now, timezone.utc) + timedelta(days=days)


def make_roles(now: int) -> tuple[dict, bytes]:
    """Generate disposable distinct hybrid signer pairs and a v1 root."""
    keys = {role.type: [CryptoSigner.generate_ed25519(),
                        CryptoSigner.generate_mldsa(scheme="ml-dsa-44/1")] for role in ROLE_TYPES}
    root = Root(version=1, expires=_at(now, 365), consistent_snapshot=True)
    for role, pair in keys.items():
        for signer in pair:
            root.add_key(signer.public_key, role)
        root.roles[role].threshold = 2
    return keys, _sign(root, keys["root"])


_ROLE_DAYS = {"targets": 90, "snapshot": 90, "timestamp": 14}


def planned_deadline(anchor: bytes, now: int) -> int:
    """Use the same schedule as the fixture signer. Check actual bytes separately."""
    root = validate_anchor(anchor)
    return min(int(root.signed.expires.timestamp()), int(_at(now, min(_ROLE_DAYS.values())).timestamp()))


def publish(keys: dict, version: int, policy: bytes, now: int) -> dict[str, bytes]:
    """Prepare signed TUF objects in the order the fixture publisher stages them."""
    _require(_positive(version), "invalid metadata version")
    _require(isinstance(policy, bytes) and 0 < len(policy) <= LIMIT, "invalid or oversized policy")
    target = TargetFile.from_data("policy", policy, ["sha256"])
    targets = _sign(Targets(version=version, expires=_at(now, _ROLE_DAYS["targets"]), targets={"policy": target}),
                    keys["targets"])
    snapshot = _sign(Snapshot(version=version, expires=_at(now, _ROLE_DAYS["snapshot"]), meta={
        "targets.json": MetaFile.from_data(version, targets, ["sha256"]),
    }), keys["snapshot"])
    timestamp = _sign(Timestamp(version=version, expires=_at(now, _ROLE_DAYS["timestamp"]),
                                snapshot_meta=MetaFile.from_data(version, snapshot, ["sha256"])),
                      keys["timestamp"])
    return {
        f"{target.hashes['sha256']}.policy": policy,
        f"{version}.targets.json": targets,
        f"{version}.snapshot.json": snapshot,
        "timestamp.json": timestamp,
    }


class _MemoryFetcher(FetcherInterface):
    def __init__(self, objects: dict[str, bytes]):
        self.objects = objects

    def _fetch(self, url: str):
        name = url.removeprefix(BASE)
        _require(url == BASE + name and NAME.fullmatch(name) is not None, "unexpected TUF object path")
        try:
            value = self.objects[name]
        except KeyError:
            raise exceptions.DownloadHTTPError("fixture object missing", 404) from None
        _require(isinstance(value, bytes) and len(value) <= LIMIT, "invalid fixture object")
        yield value


def _read(path: Path) -> bytes:
    _require(not path.is_symlink(), "symlink in private TUF cache")
    with path.open("rb") as f:
        data = f.read(LIMIT + 1)
    _require(len(data) <= LIMIT, "oversized TUF cache file")
    return data


def _sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _replace(path: Path, data: bytes) -> None:
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
            temporary = Path(output.name)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        _sync_directory(path.parent)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _cache_root(cache: Path, root: Metadata, reserved: frozenset[str]) -> tuple[Metadata, dict[str, str]]:
    """Validate cached root history as a contiguous chain from the pinned input."""
    roots = cache / "root_history"
    role_use = _pub_roles(root.signed)
    _require(reserved.isdisjoint(role_use), "TUF key overlaps emergency authority")
    role_use.update(dict.fromkeys(reserved, "reserved"))
    _require(not roots.is_symlink(), "symlink in cached TUF root history")
    versioned = {}
    if roots.exists():
        for path in roots.iterdir():
            m = ROOT_FILE.fullmatch(path.name)
            _require(m is not None, "unexpected file in cached TUF root history")
            versioned[int(m[1])] = path
    first = root.signed.version
    for version in sorted(versioned):
        candidate = _metadata_path(_read(versioned[version]), "root", version)
        if version == first:
            _require(candidate == root, "cached root differs from the pinned root")
            continue
        _require(version == root.signed.version + 1, "gap in cached TUF root history")
        _root_transition(root, candidate, role_use)
        root = candidate
    return root, role_use


def validate_anchor(anchor: bytes) -> Metadata:
    """Check the root profile and self-signatures before enrollment or use."""
    bootstrap = _metadata(anchor, "root")
    bootstrap.signed.verify_delegate("root", bootstrap.signed_bytes, bootstrap.signatures)
    return bootstrap


class _ProfileUpdater(Updater):
    """Add profile checks around the pinned python-tuf 7.0.1 client."""

    def __init__(self, anchor: bytes, objects: dict, cache: Path, now: int, reserved: frozenset[str]):
        bootstrap = validate_anchor(anchor)
        _require(not cache.is_symlink(), "symlink in private TUF cache path")
        cache.mkdir(mode=0o700, exist_ok=True)
        pin = cache / "anchor.sha256"
        digest = _digest(anchor).encode("ascii")
        if pin.exists():
            _require(_read(pin) == digest, "TUF cache belongs to another anchor")
        else:
            _require(not any(cache.iterdir()), "TUF cache lost its anchor pin")
            _replace(pin, digest)
            _sync_directory(cache.parent)
        self._last_root, self._role_use = _cache_root(cache, bootstrap, reserved)
        self._cached = {}
        for role in sorted(ROLES - {"root"}):
            try:
                data = _read(cache / f"{role}.json")
            except FileNotFoundError:
                continue
            self._cached[role] = _metadata(data, role)
        trusted_root = anchor
        if self._last_root.signed.version != bootstrap.signed.version:
            trusted_root = _read(cache / "root_history" / f"{self._last_root.signed.version}.root.json")
        super().__init__(str(cache), BASE, target_base_url=BASE, fetcher=_MemoryFetcher(objects),
                         config=UpdaterConfig(max_root_rotations=MAX_ROTATIONS, max_delegations=0),
                         bootstrap=trusted_root)
        # python-tuf fixes one reference time for the entire update cycle.
        self._trusted_set.reference_time = _at(now)

    def _persist_file(self, filename: str, data: bytes) -> None:
        path = Path(filename)
        _replace(path, data)
        if path.parent.name == "root_history":
            _sync_directory(path.parent.parent)

    def _load_local_metadata(self, rolename: str) -> bytes:
        data = _read(Path(self._dir) / f"{rolename}.json")
        if rolename == "snapshot":
            expected = self._trusted_set.timestamp.snapshot_meta
            if self._cached["snapshot"].signed.version == expected.version:
                # ngclient skips the hash of a locally trusted snapshot. It
                # still must match the *current* timestamp for this version.
                expected.verify_length_and_hashes(data)
        return data

    def _check_history(self, candidate: Metadata, role: str) -> None:
        previous = self._cached.get(role)
        if previous is None:
            return
        fresh, known = candidate.signed, previous.signed
        _require(fresh.version >= known.version, f"cached {role} version rollback")
        if fresh.version == known.version:
            _require(candidate.signed_bytes == previous.signed_bytes, f"conflicting {role} version")
        if role in {"timestamp", "snapshot"}:
            if role == "timestamp":
                incoming, saved = fresh.snapshot_meta, known.snapshot_meta
            else:
                incoming, saved = fresh.meta["targets.json"], known.meta["targets.json"]
            _require(incoming.version >= saved.version, f"{role} rolls back its signed metadata link")
            if incoming.version == saved.version:
                _require(incoming.to_dict() == saved.to_dict(), f"conflicting {role} metadata link")

    def _download_metadata(self, rolename: str, length: int, version: int | None = None) -> bytes:
        data = super()._download_metadata(rolename, min(length, LIMIT), version)
        if version is None:
            metadata = _metadata(data, rolename)
        else:
            metadata = _metadata_path(data, rolename, version)
        if rolename == "root":
            _require(metadata.signed.version == self._last_root.signed.version + 1,
                     "TUF root chain disagrees with cached history")
            _root_transition(self._last_root, metadata, self._role_use)
            self._last_root = metadata
        self._check_history(metadata, rolename)
        return data


def fetch(anchor: bytes, objects: dict[str, bytes], now: int, cache: Path, *,
          reserved: frozenset[str] = frozenset()) -> bytes:
    """Return the exact verified policy bytes using the caller's private cache.

    The caller serializes access, keeps state outside untrusted checkouts, and
    authenticates the target's allowed semantics. Every call requires current
    timestamp and target reads. Pinning alone cannot detect a full cache restore.
    """
    try:
        client = _ProfileUpdater(anchor, objects, Path(cache), now, reserved)
        client.refresh()
        _require(client._trusted_set.root.version == client._last_root.signed.version,
                 "TUF root rotation limit would ignore cached roots")
        next_root = f"{client._last_root.signed.version + 1}.root.json"
        _require(next_root not in objects, "TUF root rotation limit reached")
        target = client.get_targetinfo("policy")
        _require(target is not None, "TUF policy target missing")
        with tempfile.TemporaryDirectory() as scratch:
            path = client.download_target(target, filepath=str(Path(scratch) / "policy"))
            return _read(Path(path))
    except TufError:
        raise
    except (exceptions.RepositoryError, exceptions.DownloadError, OSError, TypeError,
            ValueError, KeyError, OverflowError, RecursionError, UnsupportedAlgorithm) as exc:
        raise TufError(f"TUF verification failed: {exc}") from exc


def deadline(cache: Path) -> int:
    """Earliest role expiry immediately after a successful locked refresh."""
    versions = floors(cache)
    root = cache / "root_history" / f"{versions['root'][0]}.root.json"
    return min(int(_metadata(_read(root if role == "root" else cache / f"{role}.json"),
                             role).signed.expires.timestamp()) for role in ROLES)


def floors(cache: Path) -> dict:
    """Keep a second copy of committed role identities outside the TUF directory."""
    try:
        roots = cache / "root_history"
        versions = [int(m[1]) for f in roots.iterdir() if (m := ROOT_FILE.fullmatch(f.name))]
        _require(bool(versions), "missing root history")
        result = {}
        for role in ROLES:
            path = roots / f"{max(versions)}.root.json" if role == "root" else cache / f"{role}.json"
            record = _metadata(_read(path), role)
            result[role] = [record.signed.version, _digest(record.signed_bytes)]
        return result
    except OSError as exc:
        raise TufError("lost TUF cache") from exc
