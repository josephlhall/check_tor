"""Isolated Native service for the numbered publication exercise."""

from base64 import b64encode
from collections import Counter
from urllib.parse import urlsplit

from . import contract as c
from . import local_peer, local_tls, native, wire

_API = "https://api000.backblazeb2.com"
_UPLOAD = "https://pod-fixture.backblazeb2.com/b2api/v2/b2_upload_file/bucket/"
_BUCKET = "synthetic-bucket"


class Storage:
    """Keep delayed requests outside storage and expose no settlement oracle."""

    def __init__(self, folder, profile):
        self.profile = profile
        self.public = folder / "public"
        self.read = local_peer.Public(folder, profile)
        self.delay = set()
        self.lost = set()
        self.queue = {}
        self.uploads = Counter()
        hosts = [urlsplit(url).hostname for url in (
            native.AUTHORIZE, _API, _UPLOAD, profile["metadata_origin"], *local_peer.RESOLVERS)]
        self.exchange = local_tls.HTTPS(hosts, self.dispatch)
        self.reader = native.AnonymousReader(profile, self.exchange)

    def writer(self, role):
        return native.Writer(self.profile, _BUCKET, role, native.Credentials(role, "synthetic"),
                             self.exchange)

    def prefix(self, role):
        return f"{self.profile['project']}/{role}/g{self.profile['generation']}/"

    def finish(self, name):
        (self.public / name).write_bytes(self.queue.pop(name))

    def dispatch(self, request):
        url = request.url
        token = dict(request.headers).get("Authorization")
        for role in ("routine", "emergency"):
            prefix = self.prefix(role)
            if url == native.AUTHORIZE:
                basic = b64encode((role + ":synthetic").encode()).decode()
                if token == "Basic " + basic:
                    grant = dict(bucketId=_BUCKET, bucketName="lab-store", namePrefix=prefix,
                                 capabilities=["writeFiles"])
                    return wire.Response(url, 200, body=c.encode(dict(
                        allowed=grant, authorizationToken="account-" + role,
                        apiUrl=_API, downloadUrl="https://store.invalid")))
            elif url == _API + "/b2api/v2/b2_get_upload_url":
                if token == "account-" + role and c.decode(request.body) == {"bucketId": _BUCKET}:
                    return wire.Response(url, 200, body=c.encode(dict(
                        bucketId=_BUCKET, uploadUrl=_UPLOAD + role, authorizationToken="upload-" + role)))
            elif url == _UPLOAD + role and token == "upload-" + role:
                headers = dict(request.headers)
                filename = headers["X-Bz-File-Name"]
                c.require(filename.startswith(prefix), "cross-role upload")
                name = filename[len(prefix):]
                c.matches(name, r"[a-z0-9]+(?:\.[a-z]+)+", "fixture basename")
                self.uploads[name] += 1
                if name in self.delay:
                    self.delay.remove(name)
                    self.queue[name] = request.body
                    return None
                (self.public / name).write_bytes(request.body)
                if name in self.lost:
                    self.lost.remove(name)
                    return None
                return wire.Response(url, 200, body=c.encode(dict(
                    bucketId=_BUCKET, fileName=filename, contentLength=len(request.body),
                    fileId="example", contentSha1=headers["X-Bz-Content-Sha1"], action="upload")))
        if token is not None:
            return wire.Response(url, 401)
        if url.startswith(self.profile["kit_origin"] + "?fileId="):
            file_id = url.split("=")[-1]
            c.matches(file_id, r"[A-Za-z0-9_-]{1,200}", "fixture locator")
            path = self.public / ("kit-" + file_id)
            if not path.exists():
                return wire.Response(url, 404)
            return wire.Response(url, 200, (("X-Bz-File-Id", file_id),), path.read_bytes())
        return self.read(request, timeout=5, max_bytes=native.MAX_METADATA)
