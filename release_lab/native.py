"""Backblaze B2 Native v2 I/O for the offline release lab.

Readers use pinned public endpoints and carry no writer credentials. Writers
check their separately provisioned role on each authorization and can upload
only to that role. Publication ordering and settlement belong to the caller.
"""

import hashlib
import json
import math
import re
from base64 import b64encode
from dataclasses import dataclass, field
from time import monotonic
from urllib.parse import quote

from .wire import Request, header, send

KIT_PATH = "/b2api/v2/b2_download_file_by_id"
AUTHORIZE = "https://api.backblazeb2.com/b2api/v2/b2_authorize_account"
MAX_PACKAGE = 128 * 1024 * 1024
MAX_METADATA = 512_000
MAX_NOTICE = 65_536
MAX_API_REPLY = 32_768
_FILE_ID = r"[A-Za-z0-9_-]{1,200}"
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST = rf"{_LABEL}(?:\.{_LABEL})+"
_HTTPS = rf"https://{_HOST}"
_ORIGIN = rf"{_HTTPS}(?:/[A-Za-z0-9_-]+)*"
_KIT_ENDPOINT = re.compile(rf"{_HTTPS}{KIT_PATH}")
_BUCKET = r"[A-Za-z0-9-]{6,50}"
_METADATA = re.compile(
    r"(?:[1-9][0-9]{0,18}\.(?:root|snapshot|targets|timestamp)\.json|[0-9a-f]{64}\.policy)"
)
_TOKEN = r"[!-~]{1,4096}"


def _match(pattern, value):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _origin(endpoint):
    _require(type(endpoint) is str and len(endpoint) <= 512 and _match(_ORIGIN, endpoint),
             "canonical storage origin")
    _require(len(endpoint[8:].partition("/")[0]) <= 253, "storage hostname length")


def kit_url(endpoint, file_id):
    """Construct a direct download URL from a trusted kit endpoint and validated ID.

    Synthetic profiles retain their existing path-style locator. A Native
    endpoint has exactly one query slot and never falls back to a named read.
    """
    _origin(endpoint)
    _require(_match(_FILE_ID, file_id), "invalid kit file ID")
    if _KIT_ENDPOINT.fullmatch(endpoint):
        return f"{endpoint}?fileId={file_id}"
    _require("b2api" not in endpoint[8:].split("/")[1:], "invalid Native kit endpoint")
    return f"{endpoint}/{file_id}"


def check_download(endpoint, file_id, size, sha384, result):
    """Check the download against the authenticated locator and complete measurement."""
    from .enrollment import Download

    url = kit_url(endpoint, file_id)
    _require(isinstance(result, Download) and result.url == url
             and type(result.status) is int and result.status == 200
             and result.authenticated is True and result.redirected is False,
             "exact package ID unavailable")
    if _KIT_ENDPOINT.fullmatch(endpoint):
        _require(result.file_id == file_id, "Native kit response file ID mismatch")
    raw = result.raw
    _require(type(raw) is bytes and type(size) is int and 0 < size <= MAX_PACKAGE
             and len(raw) == size, "package size")
    _require(hashlib.sha384(raw).hexdigest() == sha384, "package digest")
    return raw


def _read_origins(profile):
    project, generation = profile.get("project"), profile.get("generation")
    _require(_match(r"[a-z][a-z0-9-]{0,62}", project)
             and type(generation) is int and 0 < generation < 2**63,
             "Native project and generation")
    origins = (profile.get("metadata_origin"), profile.get("stop_origin"))
    matches = []
    for role, origin in zip(("routine", "emergency"), origins):
        _origin(origin)
        match = re.fullmatch(rf"({_HTTPS})/file/({_BUCKET})/({project}/{role}/g{generation})", origin)
        _require(match is not None, "Native origin must match the explicit project, generation and role")
        matches.append(match.groups())
    _require(matches[0][:2] == matches[1][:2], "Native reader bucket identity mismatch")
    return origins, matches


def _object_limit(role, name):
    if role == "routine":
        if _match(r"[0-9a-f]{96}\.bolt", name):
            return 65536
        _require(_match(_METADATA, name), "noncanonical Native metadata name")
        return MAX_METADATA
    _require(type(name) is str and name == "stop.json", "noncanonical Native stop name")
    return MAX_NOTICE


def _timeout(timeout):
    _require(type(timeout) in (int, float) and 0 < timeout <= 60 and math.isfinite(timeout),
             "Native time budget")
    return timeout


def _remaining(deadline):
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise OSError("Native exchange deadline elapsed")
    return remaining


class AnonymousReader:
    """Bounded public reads of the pinned metadata, stop and kit locations."""

    def __init__(self, profile, exchange, *, timeout=10, attempts=2):
        (self.metadata_origin, self.stop_origin), _ = _read_origins(profile)
        self.kit_origin = profile.get("kit_origin")
        _origin(self.kit_origin)
        _require(_KIT_ENDPOINT.fullmatch(self.kit_origin), "Native kit endpoint required")
        _require(type(attempts) is int and 1 <= attempts <= 3, "Native read attempt limit")
        self.exchange, self.timeout, self.attempts = exchange, _timeout(timeout), attempts

    def _get(self, url, limit, *, optional=False):
        deadline = monotonic() + self.timeout
        request = Request("GET", url, (("Accept-Encoding", "identity"),))
        for attempt in range(self.attempts):
            try:
                reply = send(self.exchange, request, timeout=_remaining(deadline), max_bytes=limit)
                if reply.status == 429 or reply.status >= 500:
                    raise OSError("Native read temporarily unavailable")
            except OSError:
                if attempt + 1 == self.attempts:
                    raise
                continue
            _require(header(reply, "Content-Range") is None, "partial Native response")
            if optional and reply.status == 404:
                return None
            if reply.status != 200:
                raise OSError("Native read unavailable")
            _require(bool(reply.body), "empty Native response")
            return reply

    def get(self, name):
        """Return opaque metadata bytes or None for an authenticated direct 404."""
        limit = _object_limit("routine", name)
        reply = self._get(f"{self.metadata_origin}/{name}", limit, optional=True)
        return None if reply is None else reply.body

    def notice(self):
        """Fetch the signed notice envelope for independent incident verification."""
        from .incidents import NoticeReply

        url = f"{self.stop_origin}/stop.json"
        reply = self._get(url, MAX_NOTICE, optional=True)
        return NoticeReply(url, 404) if reply is None else NoticeReply(url, 200, reply.body)

    def download(self, url):
        """Fetch an exact ID and measure its bytes with check_download before use."""
        from .enrollment import Download

        pattern = rf"{re.escape(self.kit_origin)}\?fileId=({_FILE_ID})"
        match = re.fullmatch(pattern, url) if type(url) is str else None
        _require(match is not None, "noncanonical Native kit download URL")
        reply = self._get(url, MAX_PACKAGE)
        file_id = header(reply, "X-Bz-File-Id")
        _require(file_id == match[1], "Native kit response file ID mismatch")
        return Download(url, 200, reply.body, file_id=file_id)


@dataclass(frozen=True)
class Credentials:
    key_id: str = field(repr=False)
    application_key: str = field(repr=False)

    def __post_init__(self):
        for value in (self.key_id, self.application_key):
            _require(_match(_FILE_ID, value), "invalid Native writer credentials")


class UncertainWrite(OSError):
    """The upload may have reached storage. Preserve the reservation and exact bytes."""


def _fields(pairs):
    result = dict(pairs)
    _require(len(result) == len(pairs), "duplicate Native API response field")
    return result


def _json(reply):
    if reply.status != 200:
        raise OSError("Native API request failed")
    try:
        result = json.loads(reply.body.decode("utf-8"), object_pairs_hook=_fields)
    except (ValueError, RecursionError):
        raise ValueError("invalid Native API response") from None
    _require(type(result) is dict, "invalid Native API response")
    return result


def _api_token(body):
    token = body.get("authorizationToken")
    _require(_match(_TOKEN, token), "invalid Native API authorization token")
    return token


class Writer:
    """An explicitly configured single-role writer with no settlement inference."""

    def __init__(self, profile, bucket_id, role, credentials, exchange, *, timeout=10):
        _require(type(role) is str and role in ("routine", "emergency"), "invalid Native writer role")
        _require(_match(_FILE_ID, bucket_id), "invalid Native bucket ID")
        _require(isinstance(credentials, Credentials), "explicit Native writer credentials required")
        _, origins = _read_origins(profile)
        self._download_host, self._bucket_name, prefix = origins[0 if role == "routine" else 1]
        self._prefix = prefix + "/"
        self._bucket_id, self._role, self._credentials = bucket_id, role, credentials
        self._exchange, self._timeout = exchange, _timeout(timeout)

    def _send(self, request, deadline):
        return send(self._exchange, request, timeout=_remaining(deadline), max_bytes=MAX_API_REPLY)

    def _upload_destination(self, deadline):
        key = self._credentials
        basic = b64encode(f"{key.key_id}:{key.application_key}".encode("ascii")).decode("ascii")
        auth = _json(self._send(Request("GET", AUTHORIZE, (("Authorization", "Basic " + basic),)),
                                deadline))
        allowed = auth.get("allowed")
        _require(type(allowed) is dict and allowed.get("bucketId") == self._bucket_id
                 and allowed.get("bucketName") == self._bucket_name
                 and allowed.get("namePrefix") == self._prefix
                 and allowed.get("capabilities") == ["writeFiles"],
                 "Native writer authorization does not match the configured role")
        _require(auth.get("downloadUrl") == self._download_host, "wrong Native download host")
        api = auth.get("apiUrl")
        _require(_match(r"https://api[0-9]+\.backblazeb2\.com", api), "invalid Native API origin")
        request = Request("POST", f"{api}/b2api/v2/b2_get_upload_url",
                          (("Authorization", _api_token(auth)), ("Content-Type", "application/json")),
                          json.dumps({"bucketId": self._bucket_id}, separators=(",", ":")).encode("ascii"))
        reply = _json(self._send(request, deadline))
        url = reply.get("uploadUrl")
        path = r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*"
        pattern = rf"https://pod-{_LABEL}\.backblazeb2\.com/b2api/v2/b2_upload_file/{path}"
        _require(reply.get("bucketId") == self._bucket_id
                 and _match(pattern, url) and len(url) <= 512, "invalid Native upload destination")
        return url, _api_token(reply)

    def put(self, name, body):
        """Upload once. A lost or malformed outcome after sending is uncertain."""
        limit = _object_limit(self._role, name)
        _require(type(body) is bytes and 0 < len(body) <= limit, "Native upload size")
        deadline = monotonic() + self._timeout
        url, token = self._upload_destination(deadline)
        filename = self._prefix + name
        sha1 = hashlib.sha1(body).hexdigest()  # B2's required upload checksum, not a trust digest.
        headers = (
            ("Authorization", token), ("X-Bz-File-Name", quote(filename, safe="/")),
            ("Content-Length", str(len(body))), ("Content-Type", "application/octet-stream"),
            ("X-Bz-Content-Sha1", sha1),
        )
        try:
            reply = _json(self._send(Request("POST", url, headers, body), deadline))
            _require(reply.get("bucketId") == self._bucket_id
                     and reply.get("fileName") == filename
                     and _match(_FILE_ID, reply.get("fileId"))
                     and type(reply.get("contentLength")) is int and reply["contentLength"] == len(body)
                     and reply.get("contentSha1") == sha1 and reply.get("action") == "upload",
                     "Native upload acknowledgment mismatch")
        except (OSError, ValueError):
            raise UncertainWrite("Native upload outcome uncertain") from None
