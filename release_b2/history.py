"""Private B2 Native API v4 transport for the numbered publisher rehearsal.

Each process supplies its own in-memory v4 authorizations and independently
provisioned bucket and initialization pins. No account cache or provisioning.
"""
from contextlib import contextmanager
from hashlib import sha1
from http.client import HTTPException, HTTPSConnection
import json
import re
from urllib.parse import quote, unquote, urlsplit

from release_lab.private_history import History, HistoryError, Unavailable, Version


_API = "/b2api/v4/b2_"
_LIMIT = 2 ** 20


def _check(condition):
    if not condition:
        raise HistoryError("unexpected B2 authority or response")


def _host(url, pattern):
    _check(isinstance(url, str) and re.fullmatch(r"https://" + pattern + "/?", url))
    return urlsplit(url).netloc


def _request(host, path, token, *, data=None, upload=None, download=False, connections=None):
    # One attempt. Automatic retries can leave an ambiguous extra version.
    headers = {"Authorization": token}
    if upload is not None:
        headers.update({"X-Bz-File-Name": quote(upload, safe="/"),
                        "Content-Type": "application/octet-stream",
                        "X-Bz-Content-Sha1": sha1(data).hexdigest()})
    elif data is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(data).encode()
    conn = None if connections is None else connections.pop(host, None)
    if conn is None:
        conn = HTTPSConnection(host, timeout=5)
    try:
        conn.request("GET" if data is None else "POST", path, body=data, headers=headers)
        reply = conn.getresponse()
        if reply.status == 429 or reply.status >= 500:
            raise Unavailable("B2 temporarily unavailable")
        _check(reply.status == 200)
        body = reply.read(_LIMIT + 1)
        _check(len(body) <= _LIMIT)
        length = reply.getheader("Content-Length")
        _check(length is None or length == str(len(body)))
        if download:
            _check(length is not None)
            result = Version(unquote(reply.getheader("X-Bz-File-Name", "")),
                             reply.getheader("X-Bz-File-Id"), "upload", body)
        else:
            result = json.loads(body)
            _check(type(result) is dict)
        # Only retain a fully consumed, persistent response's connection.
        if connections is not None and reply.isclosed() and not reply.will_close:
            connections[host] = conn
        return result
    except (HTTPException, OSError):
        raise Unavailable("B2 request interrupted") from None
    except HistoryError:
        raise
    except (ValueError, RecursionError):
        raise HistoryError("invalid B2 response") from None
    finally:
        if connections is None or host not in connections:
            conn.close()


def _grant(info, bucket, prefix, capabilities):
    try:
        storage = info["apiInfo"]["storageApi"]
        grant = storage["allowed"]
        buckets = grant["buckets"]
        _check(type(buckets) is list and len(buckets) == 1 and buckets[0]["id"] == bucket
               and grant["namePrefix"] == prefix and sorted(grant["capabilities"]) == capabilities)
        api = _host(storage["apiUrl"], r"api[0-9]*\.backblazeb2\.com")
        download = _host(storage["downloadUrl"], r"f[0-9]{3,4}\.backblazeb2\.com")
        token = info["authorizationToken"]
        _check(isinstance(token, str) and token)
        return api, download, token
    except (KeyError, TypeError, IndexError):
        raise HistoryError("incomplete B2 authorization") from None


def open_history(scope, bucket_id, initialization_id, reader, writer, *, role, page_size=64):
    """Use only the history OR emergency writer, never an account-wide grant."""
    _check(role in ("history", "emergency") and isinstance(bucket_id, str)
           and re.fullmatch(r"[0-9a-f]{24}", bucket_id) and isinstance(initialization_id, str)
           and re.fullmatch(r"[A-Za-z0-9_-]{1,200}", initialization_id))
    history = History(None, scope, bucket_id, page_size=page_size)
    _check(page_size < 1000)  # Leave room for the inclusive continuation row.
    root = history.initialization_name.rsplit("/", 1)[0] + "/"
    history.store = _Store(bucket_id, initialization_id, root, role, reader, writer)
    return history


class EmergencyRecorder:
    """Defer private setup until EmergencyStop can report failure and still withdraw."""

    def __init__(self, scope, connect):
        self.scope = scope.copy()
        self._connect = connect

    def emergency(self, kind, body):
        archive = self._connect()
        _check(archive.scope == self.scope)
        archive.emergency(kind, body)


class _Store:
    def __init__(self, bucket, initialization, root, role, reader, writer):
        self.bucket = bucket
        self.initialization = initialization
        self.root = root
        self.prefix = root + role + "/"
        self.api, self.download_host, self.reader = _grant(
            reader, bucket, root, ["listFiles", "readFiles"])
        self.upload_api, _, self.writer = _grant(writer, bucket, self.prefix, ["writeFiles"])
        self._reads = None

    @contextmanager
    def reuse_reads(self):
        """Reuse only this reader's download connection for one operation."""
        _check(self._reads is None)
        self._reads = {}
        try:
            yield
        finally:
            reads, self._reads = self._reads, None
            for conn in reads.values():
                conn.close()

    def identify(self, name):
        version = self.download(self.initialization)
        _check(version.name == name == self.root + "initialized")
        return self.bucket, version.body

    def download(self, file_id):
        version = _request(self.download_host, _API + "download_file_by_id?fileId=" + quote(file_id, safe=""),
                           self.reader, download=True, connections=self._reads)
        _check(version.file_id == file_id and version.name.startswith(self.root))
        return version

    def list_versions(self, prefix, limit, *, start_file_name=None, start_file_id=None):
        _check(prefix in (self.root + "history/", self.root + "emergency/"))
        # B2's continuation can be a position between versions. Request one
        # extra actual row and resume inclusively at that exact name and ID.
        # Emergency reads always start fresh and need only the first entry.
        history = prefix == self.root + "history/"
        count = limit + 1 if history else limit
        params = dict(bucketId=self.bucket, prefix=prefix, maxFileCount=count)
        if start_file_name is not None:
            _check(start_file_name.startswith(prefix) and start_file_id)
            params.update(startFileName=start_file_name, startFileId=start_file_id)
        # A listing connection can go idle while we download the entire page.
        page = _request(self.api, _API + "list_file_versions", self.reader, data=params)
        rows = page.get("files")
        _check(type(rows) is list and len(rows) <= count and all(
            type(row) is dict and row.get("bucketId") == self.bucket for row in rows))
        if history:
            _check("nextFileName" in page and "nextFileId" in page)
            cursor = page["nextFileName"], page["nextFileId"]
            _check(cursor == (None, None) or
                   (len(rows) == count and all(isinstance(v, str) and v for v in cursor)))
            if len(rows) == count:
                extra = rows[-1]
                _check(extra.get("fileName") and extra.get("fileId"))
                return dict(files=rows[:-1], nextFileName=extra["fileName"], nextFileId=extra["fileId"])
        return page

    def write(self, name, kind, body):
        _check(name.startswith(self.prefix))
        try:
            ticket = _request(self.upload_api, _API + "get_upload_url", self.writer,
                              data={"bucketId": self.bucket})
            _upload(ticket, self.bucket, name, body)
        except Unavailable:
            # Only reads are retryable. A lost acknowledgment must latch a hold.
            raise HistoryError("private B2 write outcome uncertain") from None


def _upload(ticket, bucket, name, body):
    _check(ticket.get("bucketId") == bucket)
    url = ticket.get("uploadUrl")
    # B2 can put routing information in a path suffix or directly in the query.
    _check(isinstance(url, str) and re.fullmatch(
        r"https://pod-[a-z0-9-]+\.backblaze(?:b2)?\.com/b2api/v4/b2_upload_file(?:[/?][^#\s]*)?", url))
    dest = urlsplit(url)
    token = ticket.get("authorizationToken")
    _check(isinstance(token, str) and token)
    path = dest.path + ("?" + dest.query if dest.query else "")
    result = _request(dest.netloc, path, token, data=body, upload=name)
    _check(result.get("bucketId") == bucket and result.get("fileName") == name
           and result.get("action") == "upload" and result.get("fileId")
           and result.get("contentLength") == len(body)
           and result.get("contentSha1") == sha1(body).hexdigest())
    return result
