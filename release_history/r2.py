"""Fixed-key R2 object access through the system curl SigV4 implementation."""

import hashlib
import re
import subprocess
import tempfile
from pathlib import Path
from xml.etree import ElementTree

from release_lab import contract as c, wire
from .delivery import KEY, MAX_PAGE, _tag


def runtime_checked():
    """Curl 8.4 applies max-filesize during transfer without Content-Length."""
    try:
        result = subprocess.run(["/usr/bin/curl", "--disable", "--version"], capture_output=True,
                                check=True, timeout=3, env={"LC_ALL": "C"})
        version = re.match(rb"curl ([0-9]+)\.([0-9]+)\.", result.stdout)
        c.require(version is not None and tuple(map(int, version.groups())) >= (8, 4),
                  "curl streaming byte limit required")
    except (OSError, subprocess.SubprocessError):
        raise OSError("curl unavailable") from None


class R2:
    def __init__(self, account, bucket, access, secret, scratch, *, run=subprocess.run):
        c.matches(account, r"[0-9a-f]{32}", "R2 account")
        c.matches(bucket, r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", "R2 bucket")
        c.matches(access, r"[a-fA-F0-9]{32}", "R2 access key")
        c.matches(secret, r"[a-fA-F0-9]{64}", "R2 secret")
        self.url = f"https://{account}.r2.cloudflarestorage.com/{bucket}/{KEY}"
        self._auth = f'user = "{access}:{secret}"\n'.encode("ascii")
        self._scratch = Path(scratch)
        self._run = run

    def _curl(self, request, *, timeout, max_bytes):
        # No startup file, inherited proxy, redirect or retry. The key travels
        # only through stdin. The body is staged on the bounded filesystem.
        c.require(request.url == self.url and request.method in ("GET", "PUT"), "R2 destination")
        argv = ["/usr/bin/curl", "--disable", "--config", "-", "--silent", "--http1.1",
                "--noproxy", "*", "--proto", "=https", "--retry", "0",
                "--connect-timeout", "3", "--max-time", str(timeout - 0.5),
                "--max-filesize", str(max_bytes), "--include", "--aws-sigv4", "aws:amz:auto:s3",
                "--request", request.method]
        for k, v in request.headers:
            argv.extend(("--header", f"{k}: {v}"))
        try:
            if request.body is None:
                result = self._run(argv + [self.url], input=self._auth, capture_output=True,
                                   timeout=timeout, env={"LC_ALL": "C"})
            else:
                with tempfile.TemporaryFile(dir=self._scratch) as payload:
                    payload.write(request.body)
                    payload.seek(0)
                    result = self._run(argv + ["--header", "Expect:",
                                               "--data-binary", f"@/dev/fd/{payload.fileno()}",
                                               self.url], pass_fds=(payload.fileno(),),
                                       input=self._auth, capture_output=True, timeout=timeout,
                                       env={"LC_ALL": "C"})
        except (OSError, subprocess.TimeoutExpired):
            raise OSError("R2 request unavailable") from None
        c.require(result.returncode == 0, "R2 transfer failed")
        head, separator, body = result.stdout.partition(b"\r\n\r\n")
        c.require(bool(separator) and 0 < len(head) <= 64 * 1024 and len(body) <= max_bytes,
                  "R2 response bounds")
        first, *fields = head.decode("latin-1").split("\r\n")
        match = re.fullmatch(r"HTTP/1\.1 ([0-9]{3})(?: [^\r\n]*)?", first)
        c.require(match is not None, "R2 response status")
        headers = tuple((k, v.strip(" \t")) for k, v in (field.split(":", 1) for field in fields))
        return wire.Response(self.url, int(match[1]), headers, body)

    def read(self, key, limit):
        c.require(key == KEY and type(limit) is int and 0 < limit <= MAX_PAGE, "R2 read bounds")
        request = wire.Request("GET", self.url, (("Accept-Encoding", "identity"),))
        reply = wire.send(self._curl, request, timeout=6, max_bytes=limit)
        if reply.status == 404 and len(reply.body) <= 4096:
            try:
                error = ElementTree.fromstring(reply.body)
            except ElementTree.ParseError:
                raise ValueError("unconfirmed R2 absence") from None
            c.require(error.tag == "Error" and error.findtext("Code") == "NoSuchKey",
                      "unconfirmed R2 absence")
            return None
        c.require(reply.status == 200 and wire.header(reply, "Content-Range") is None,
                  "R2 read refused")
        return _tag(wire.header(reply, "ETag")), reply.body

    def put(self, key, body, condition):
        c.require(key == KEY and type(body) is bytes and 0 < len(body) <= MAX_PAGE, "R2 write bounds")
        name, value = condition
        if (name, value) != ("If-None-Match", "*"):
            c.require(name == "If-Match", "conditional R2 write required")
            _tag(value)
        headers = (condition, ("Content-Type", "text/html; charset=utf-8"),
                   ("Cache-Control", "no-store"), ("Accept-Encoding", "identity"),
                   ("x-amz-content-sha256", hashlib.sha256(body).hexdigest()))
        request = wire.Request("PUT", self.url, headers, body)
        reply = wire.send(self._curl, request, timeout=8, max_bytes=16384)
        c.require(reply.status == 200, "R2 write refused or uncertain")
        return _tag(wire.header(reply, "ETag"))
