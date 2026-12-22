"""Versioned project records. TUF authenticates policy bytes, not their meaning."""

import base64
import hashlib
import json
import re
from copy import deepcopy

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from securesystemslib.signer import Key, Signature

ALGORITHMS = (("ed25519", "ed25519"), ("ml-dsa", "ml-dsa-44/1"))
HEX = r"[a-f0-9]{64}"
VERSION = r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def encode(record):
    return json.dumps(record, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(",", ":")).encode("ascii")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def decode(data, *, limit=2**20):
    require(type(data) is bytes and len(data) <= limit, "record size")
    try:
        record = json.loads(data.decode("ascii"))
        # A duplicate field, even an identical one, cannot round-trip.
        require(type(record) is dict and encode(record) == data, "noncanonical record")
        return record
    except (RecursionError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid encoding") from exc


def fields(obj, expected):
    require(type(obj) is dict and set(obj) == set(expected.split()), "record fields")


def matches(value, pattern, name):
    require(type(value) is str and re.fullmatch(pattern, value), name)


def integer(value):
    require(type(value) is int and 0 < value < 2**63, "positive integer required")


def strings(items, name):
    require(type(items) is list and all(type(x) is str for x in items)
            and len(items) == len(set(items)), name)


def signer(key):
    matches(key, r"ssh-mldsa44-ed25519 [A-Za-z0-9+/]+=*", "hybrid release signer")
    value = key.split()[1]
    require(base64.b64encode(base64.b64decode(value, validate=True)).decode() == value,
            "signer encoding")


def grants(pair):
    return [{"id": k.public_key.keyid, "key": k.public_key.to_dict()} for k in pair]


def valid_public_key(alg: tuple, public: str) -> bool:
    """One encoding per key so textual role separation compares key material."""
    if alg == ALGORITHMS[0]:
        return isinstance(public, str) and re.fullmatch(HEX, public) is not None
    if alg != ALGORITHMS[1] or not isinstance(public, str) or len(public) > 2048:
        return False
    body = public.encode("ascii")
    key = serialization.load_pem_public_key(body)
    return (isinstance(key, mldsa.MLDSA44PublicKey)
            and key.public_bytes(serialization.Encoding.PEM,
                                 serialization.PublicFormat.SubjectPublicKeyInfo) == body)


def public_keys(records):
    require(type(records) is list and len(records) == 2, "hybrid pair")
    keys = []
    for item, algorithm in zip(records, ALGORITHMS):
        fields(item, "id key")
        matches(item["id"], HEX, "key id")
        spec = item["key"]
        fields(spec, "keytype scheme keyval")
        fields(spec["keyval"], "public")
        require((spec["keytype"], spec["scheme"]) == algorithm, "hybrid algorithms")
        require(valid_public_key(algorithm, spec["keyval"]["public"]), "noncanonical public key")
        keys.append(Key.from_dict(item["id"], deepcopy(spec)))
    require(keys[0].keyid != keys[1].keyid, "duplicate key")
    return keys


def bootstrap(raw, pin, project, anchor, tools):
    """The pin, expected project and actual tool measurements come from outside Git."""
    require(digest(raw) == pin, "bootstrap digest")
    p = decode(raw)
    fields(p, "kind project generation metadata_origin git_origin signers jobs "
              "lifetime anchor tools stop recovery")
    require(p["kind"] == "profile-v1" and p["project"] == project, "bootstrap project")
    matches(project, r"[a-z][a-z0-9-]{0,62}", "project slug")
    integer(p["generation"])
    integer(p["lifetime"])
    for name in ("metadata_origin", "git_origin"):
        matches(p[name], r"https://[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:/[a-zA-Z0-9_-]+)*",
                "canonical origin")
    require(p["anchor"] == digest(anchor), "root digest")
    fields(p["tools"], "verifier ssh instructions")
    for value in p["tools"].values():
        matches(value, HEX, "tool hash")
    require(p["tools"] == tools, "tool identity")
    for name in ("signers", "jobs"):
        strings(p[name], name)
        require(p[name], name)
    for key in p["signers"]:
        signer(key)
    for job in p["jobs"]:
        matches(job, r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,99}", "job name")
    for name in ("stop", "recovery"):
        public_keys(p[name])
    extra = p["stop"] + p["recovery"]
    role_keys = list(json.loads(anchor)["signed"]["keys"].values())
    material = [k["keyval"]["public"] for k in role_keys + [i["key"] for i in extra]]
    require(len(set(material)) == len(material), "role separation")
    return p


def validate_policy(policy, profile, now, previous=None):
    fields(policy, "kind project generation revision approved expires previous releases denied")
    for name in ("generation", "revision", "approved", "expires"):
        integer(policy[name])
    require(policy["kind"] == "policy-v1" and all(
        policy[k] == profile[k] for k in ("project", "generation")), "policy identity")
    require(policy["approved"] <= now < policy["expires"], "policy time")
    require(policy["expires"] - policy["approved"] <= profile["lifetime"], "lifetime")
    if policy["revision"] == 1:
        require(policy["previous"] is None, "initial predecessor")
    else:
        matches(policy["previous"], HEX, "predecessor")
    validate_releases(policy, profile)
    if previous is not None:
        require(policy["revision"] == previous["revision"] + 1
                and policy["previous"] == digest(encode(previous)), "broken chain")
        require(policy["approved"] >= previous["approved"], "approval regression")
        continuity(previous, policy)


def validate_releases(policy, profile):
    rows = policy["releases"]
    require(type(rows) is list, "releases")
    denied = policy["denied"]
    strings(denied, "denials")
    require(denied == sorted(denied), "denial order")
    versions = set()
    for row in rows:
        fields(row, "version signer tag commit")
        matches(row["version"], VERSION, "version")
        require(row["version"] not in versions, "duplicate version")
        versions.add(row["version"])
        for name in ("tag", "commit"):
            matches(row[name], r"[0-9a-f]{40}", name)
        signer(row["signer"])
        require(row["signer"] in profile["signers"] or row["version"] in denied,
                "unauthorized signer")
    require(set(denied) <= versions, "unknown denial")


def continuity(old, new):
    require(new["releases"][:len(old["releases"])] == old["releases"], "changed tuple")
    require(set(old["denied"]) <= set(new["denied"]), "forgotten denial")
    # This same check guards skipped revisions and signed generation changes.
    if old["kind"] == "policy-v3":
        require(new["kind"] == "policy-v3", "coverage downgrade")
        refs = old["commitments"]
        require(new["commitments"][:len(refs)] == refs, "changed companion history")


def seal(body, pair):
    message = encode(body)
    return encode({"body": body, "signatures": [k.sign(message).to_dict() for k in pair]})


def verify_pair(raw, profile, role):
    envelope = decode(raw)
    fields(envelope, "body signatures")
    body, signatures = envelope["body"], envelope["signatures"]
    require(type(signatures) is list
            and len(signatures) == 2, "signature count")
    for key, sig in zip(public_keys(profile[role]), signatures):
        fields(sig, "keyid sig")
        require(sig["keyid"] == key.keyid, "signature key")
        matches(sig["sig"], r"[a-f0-9]+", "signature")
        try:
            key.verify_signature(Signature.from_dict(dict(sig)), encode(body))
        except Exception as exc:
            raise ValueError("invalid signature") from exc
    return body


def authenticate(raw, profile, role):
    require(role in ("stop", "recovery"), "signature role")
    body = verify_pair(raw, profile, role)
    names = "kind project generation profile"
    if role == "recovery":
        names += " incident predecessor replacement policy disputed"
    fields(body, names)
    integer(body["generation"])
    require(body["kind"] == role + "-v1" and body["project"] == profile["project"]
            and body["generation"] == profile["generation"]
            and body["profile"] == digest(encode(profile)), "wrong authority")
    if role == "recovery":
        if body["disputed"] is not None:
            matches(body["disputed"], HEX, "disputed policy")
        for k in ("incident", "predecessor", "replacement", "policy"):
            matches(body[k], HEX, k)
    return body
