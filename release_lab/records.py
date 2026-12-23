"""Candidate 02 application records. Only the fixture authority holds signing keys."""

import base64
import hashlib
import io
import tarfile
from copy import deepcopy

from . import contract as c
from . import native, tufpath
from .numbered import Numbered

DAY = 86400

START = 1799161200  # 2027-01-05 15:00 UTC
PLATFORM = "linux-x86_64"
PLATFORMS = {"darwin-arm64", "darwin-x86_64", "linux-arm64", PLATFORM}
SHA384 = r"[a-f0-9]{96}"
LIFETIME = 9 * DAY
ROLES = ("stop", "recovery", "kit")


def H(raw):
    return hashlib.sha384(raw).hexdigest()


def scope(authority):
    return dict(project=authority["project"], generation=authority["generation"],
                profile=c.digest(c.encode(authority)))


def decode(raw, limit=65536):
    c.require(type(raw) is bytes and len(raw) <= limit, "application record size")
    record = c.decode(raw)

    def check(item, depth):
        if type(item) in (list, dict):
            c.require(depth <= 16, "record depth")
            for value in (item.values() if isinstance(item, dict) else item):
                check(value, depth + 1)
        elif isinstance(item, str):
            # Only public key material may contain newlines. public_keys
            # subsequently checks the exact PEM representation.
            c.matches(item, r"[\x20-\x7e\n]*", "non-ASCII text")
        elif item is not None:
            c.integer(item)

    check(record, 1)
    return record


def _domain(host):
    labels = host.split(".")
    c.require(len(labels) >= 2 and len(host) <= 253, "domain length")
    for label in labels:
        c.matches(label, r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", "domain label")


def _reserved(p):
    return [value for role in ROLES for entry in p[role]
            for value in (entry["key"]["keyval"]["public"], "id:" + entry["id"])]


def profile(raw, pin, project, anchor):
    """Caller supplies an independent pin and project, never inferred from Git."""
    p = decode(raw)
    c.fields(p, "kind project generation anchor git_origin metadata_origin stop_origin "
                "kit_origin dns jobs signers lifetime kit stop recovery")
    c.require(c.digest(raw) == pin and p["kind"] == "profile-v2"
              and p["project"] == project, "authority identity")
    c.matches(project, r"[a-z][a-z0-9-]{0,62}", "project slug")
    c.integer(p["generation"])
    c.require(p["lifetime"] == LIFETIME, "approval lifetime")
    for name in ("git_origin", "metadata_origin", "stop_origin", "kit_origin"):
        origin = p[name]
        c.matches(origin, r"https://[a-z0-9.-]+(?:/[a-zA-Z0-9_-]+)*", "canonical origin")
        c.require(len(origin) <= 512, "origin length")
        _domain(origin[8:].split("/")[0])
    suffix = f"/g{p['generation']}"
    paths = (p["metadata_origin"], p["stop_origin"])
    c.require(all(x.endswith(suffix) for x in paths)
              and not any((x + "/").startswith(y + "/") for x, y in (paths, paths[::-1])),
              "generation storage separation")
    prefix = f"_release-g{p['generation']}."
    c.require(isinstance(p["dns"], str) and len(p["dns"]) <= 253
              and p["dns"].startswith(prefix), "DNS owner")
    _domain(p["dns"][len(prefix):])
    for name in ("jobs", "signers"):
        c.strings(p[name], name)
        c.require(p[name], name)
    for job in p["jobs"]:
        c.matches(job, r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,99}", "job")
    for signer in p["signers"]:
        c.signer(signer)
    for role in ROLES:
        c.public_keys(p[role])
    c.require(type(anchor) is bytes and p["anchor"] == c.digest(anchor), "anchor pin")
    root = tufpath.validate_anchor(anchor)
    identities = _reserved(p)
    c.require(len(identities) == len(set(identities))
              and set(identities).isdisjoint(tufpath._pub_roles(root.signed)), "role reuse")
    return p


def _identity(p, record, kind):
    c.require(record["kind"] == kind and all(record[k] == v for k, v in scope(p).items()),
              "wrong record identity")


def kit(profile, envelope):
    raw = c.encode(envelope)
    checked = decode(raw)
    body = c.verify_pair(raw, profile, "kit")
    for sig, size in zip(checked["signatures"], (64, 2420)):
        c.require(len(sig["sig"]) == 2 * size, "signature length")
    c.fields(body, "kind project generation profile revision minimum state assets")
    _identity(profile, body, "kit-v1")
    c.integer(body["revision"])
    c.integer(body["minimum"])
    c.require(body["minimum"] <= body["revision"] and body["state"] == 1, "kit minimum/state")
    assets = body["assets"]
    c.require(type(assets) is list and 1 <= len(assets) <= 4, "kit assets")
    last = ""
    for asset in assets:
        c.fields(asset, "platform manifest size sha384")
        name = asset["platform"]
        c.require(type(name) is str and name in PLATFORMS and name > last, "platform order")
        last = name
        c.integer(asset["size"])
        c.require(asset["size"] <= 128 * 2**20, "kit size")
        for key in ("manifest", "sha384"):
            c.matches(asset[key], SHA384, key)
    return body


def companion_name(ref):
    c.fields(ref, "sha384 size")
    c.matches(ref["sha384"], SHA384, "companion SHA-384")
    c.integer(ref["size"])
    c.require(ref["size"] <= 65536, "companion size")
    return ref["sha384"] + ".bolt"


def read_companion(get, ref):
    raw = get(companion_name(ref))
    c.require(type(raw) is bytes and len(raw) == ref["size"] and H(raw) == ref["sha384"],
              "missing or changed release companion")
    return raw


def check_coverage(policy, coverage):
    """Only independently frozen tuple hashes can exempt a release from Bolt."""
    v3 = policy["kind"] == "policy-v3"
    # None means the reader lacks independent pins. An empty tuple is
    # different: it requires companions from the very first release.
    if coverage is None:
        c.require(not v3, "independent coverage pins required")
        return
    c.require(type(coverage) is tuple and len(coverage) <= 128, "invalid coverage pins")
    for pin in coverage:
        c.matches(pin, SHA384, "legacy tuple hash")
    rows = policy["releases"]
    prefix = tuple(H(c.encode(row)) for row in rows[:len(coverage)])
    c.require(prefix == coverage[:len(rows)], "legacy release changed")
    if not v3:
        c.require(len(rows) <= len(coverage), "uncovered release in legacy policy")
        return
    refs = policy["commitments"]
    c.require(type(refs) is list and len(refs) == len(rows) - len(coverage),
              "incomplete companion list")
    c.require(len({companion_name(ref) for ref in refs}) == len(refs),
              "duplicate companion reference")


def policy(profile, raw, now, previous=None, *, coverage=None):
    """Check semantics after TUF verification, or against authenticated history."""
    p = decode(raw, 512000)
    v3 = p.get("kind") == "policy-v3"
    c.fields(p, "kind project generation profile revision approved expires previous "
                "releases denied kit locations" + (" commitments" if v3 else ""))
    _identity(profile, p, "policy-v3" if v3 else "policy-v2")
    for value in (now, p["revision"], p["approved"], p["expires"]):
        c.integer(value)
    c.require(p["approved"] <= now < p["expires"] <= p["approved"] + profile["lifetime"],
              "approval window")
    if p["revision"] == 1:
        c.require(p["previous"] is None, "initial predecessor")
    else:
        c.matches(p["previous"], c.HEX, "predecessor")
    c.require(type(p["releases"]) is list and 1 <= len(p["releases"]) <= 128, "release count")
    c.validate_releases(p, profile)
    check_coverage(p, coverage)
    grant = kit(profile, p["kit"])
    c.require(p["revision"] != 1 or grant["revision"] == 1, "initial kit revision")
    locations = p["locations"]
    c.require(type(locations) is list and len(locations) == len(grant["assets"]), "locations")
    for loc, asset in zip(locations, grant["assets"]):
        c.fields(loc, "platform file_id")
        c.require(loc["platform"] == asset["platform"], "platform mismatch")
        native.kit_url(profile["kit_origin"], loc["file_id"])
    if previous is not None:
        _identity(profile, previous, "policy-v3" if previous["kind"] == "policy-v3" else "policy-v2")
        check_coverage(previous, coverage)
        delta = p["revision"] - previous["revision"]
        c.require(delta >= 0 and p["approved"] >= previous["approved"], "policy regression")
        if not delta:
            c.require(raw == c.encode(previous), "conflicting policy revision")
        elif delta == 1:
            c.require(p["previous"] == c.digest(c.encode(previous)), "broken link")
        # Gaps preserve known cumulative history but prove nothing about unseen R.
        c.continuity(previous, p)
        old = previous["kit"]["body"]
        if v3 and previous["kind"] == "policy-v2":
            c.require(grant["minimum"] > old["revision"], "legacy kit still permitted")
            # Skipped revisions need only preserve cumulative history. A directly
            # observed cutover is a separate material decision, never a release.
            if delta == 1:
                c.require(not p["commitments"] and p["releases"] == previous["releases"]
                          and grant["minimum"] == grant["revision"], "invalid coverage activation")
        c.require(grant["minimum"] >= old["minimum"] and
                  (grant["revision"] > old["revision"] or p["kit"] == previous["kit"]),
                  "kit rollback or conflict")
    return p


def fetch(profile, anchor, objects, now, cache, previous=None, *, coverage=None):
    """Use a private, locked, generation-specific cache and an already pinned profile."""
    c.integer(now)
    c.require(c.digest(anchor) == profile["anchor"], "anchor pin")
    if isinstance(objects, Numbered):
        return objects.fetch(profile, anchor, now, cache, previous, coverage=coverage)
    raw = tufpath.fetch(anchor, objects, now, cache, reserved=frozenset(_reserved(profile)))
    p = policy(profile, raw, now, previous, coverage=coverage)
    return p, min(p["expires"], tufpath.deadline(cache))


def make_package(profile, anchor, revision, platform, payload=None):
    """Build deterministic, uncompressed ustar bytes using only synthetic files."""
    files = {"profile.json": c.encode(profile), "root.json": anchor,
             "checker": b"inert synthetic checker\n", "ssh": b"inert synthetic ssh\n",
             "instructions.txt": b"Offline fixture. Do not execute bundled files.\n"}
    if payload is not None:
        files.update(payload)
    manifest = c.encode(dict(kind="files-v1", **scope(profile), revision=revision,
                             platform=platform, files=[
                                 dict(path=name, size=len(raw), sha384=H(raw))
                                 for name, raw in sorted(files.items())]))
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, raw in sorted({**files, "manifest.json": manifest}.items()):
            info = tarfile.TarInfo(name)
            info.size = len(raw)
            archive.addfile(info, io.BytesIO(raw))
    return manifest, stream.getvalue()


class Authority:
    """Synthetic builders. The default SSH identity is inert for record-only tests."""

    def __init__(self, project="quince", generation=1, signers=None, now=START):
        from .fixtures import pair

        self.keys, self.anchor = tufpath.make_roles(now)
        self.kits, self.stops, self.recovery = pair(), pair(), pair()
        self._grants = {}
        self._batches = {}
        label = base64.b64encode(project.encode()).decode()
        self.profile = dict(
            kind="profile-v2", project=project, generation=generation,
            anchor=c.digest(self.anchor), git_origin=f"https://git.{project}.invalid/source",
            metadata_origin=f"https://store.{project}.invalid/routine/g{generation}",
            stop_origin=f"https://store.{project}.invalid/emergency/g{generation}",
            kit_origin=f"https://files.{project}.invalid/id",
            dns=f"_release-g{generation}.{project}.invalid", jobs=["Linux", "macOS"],
            signers=list(signers) if signers is not None else ["ssh-mldsa44-ed25519 " + label],
            lifetime=LIFETIME, kit=c.grants(self.kits), stop=c.grants(self.stops),
            recovery=c.grants(self.recovery))
        raw = c.encode(self.profile)
        profile(raw, c.digest(raw), project, self.anchor)
        self.stop = c.seal(dict(kind="stop-v1", **scope(self.profile)), self.stops)

    def kit_id(self, k):
        return f"{self.profile['project']}-g{self.profile['generation']}-k{k}"

    def grant(self, k=1, minimum=1):
        key = k, minimum
        if key not in self._grants:
            manifest, package = make_package(self.profile, self.anchor, k, PLATFORM)
            asset = dict(platform=PLATFORM, manifest=H(manifest), size=len(package),
                         sha384=H(package))
            body = dict(kind="kit-v1", **scope(self.profile), revision=k,
                        minimum=minimum, state=1, assets=[asset])
            self._grants[key] = c.decode(c.seal(body, self.kits)), package
        return deepcopy(self._grants[key])

    def policy(self, now=START, previous=None, k=1, minimum=1, entries=None, denied=None):
        envelope, _ = self.grant(k, minimum)
        if entries is None:
            entries = previous["releases"] if previous else [
                dict(version="v1.0.0", signer=self.profile["signers"][0], tag="a" * 40, commit="b" * 40)]
        if denied is None:
            denied = previous["denied"] if previous else []
        loc = dict(platform=PLATFORM, file_id=self.kit_id(k))
        return dict(kind="policy-v2", **scope(self.profile), revision=previous["revision"] + 1
                    if previous else 1, approved=now, expires=now + LIFETIME,
                    previous=c.digest(c.encode(previous)) if previous else None,
                    releases=deepcopy(entries), denied=sorted(denied), kit=envelope, locations=[loc])

    def publish(self, policy):
        # Hybrid signatures can vary. A retry must reuse the original links.
        raw = c.encode(policy)
        if raw not in self._batches:
            self._batches[raw] = tufpath.publish(self.keys, policy["revision"], raw, policy["approved"])
        return self._batches[raw].copy()

    def transition(self, previous, replacement, first, disputed=None):
        stop = c.authenticate(self.stop, self.profile, "stop")
        body = dict(kind="recovery-v1", **scope(self.profile), incident=c.digest(c.encode(stop)),
                    predecessor=c.digest(c.encode(previous)),
                    replacement=scope(replacement.profile)["profile"], policy=c.digest(c.encode(first)),
                    disputed=c.digest(c.encode(disputed)) if disputed else None)
        return c.seal(body, self.recovery)
