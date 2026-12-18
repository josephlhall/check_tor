"""One request over a restricted SSH session and direct read-only HTTPS."""

import os
import selectors
import subprocess
from dataclasses import dataclass
from http.client import HTTPException, HTTPSConnection
from ipaddress import IPv6Address
from pathlib import Path
from time import monotonic
from urllib.parse import urlsplit

from . import contract as c
from . import observer, wire


def https(request, *, timeout, max_bytes, connection=HTTPSConnection):
    """No proxy, cookie jar, redirects or retries. The service also has a wall timer."""
    url = urlsplit(request.url)
    c.require(url.scheme == "https" and url.hostname == url.netloc and not url.fragment,
              "direct HTTPS destination required")
    deadline = monotonic() + timeout
    conn = connection(url.hostname, timeout=timeout)
    try:
        path = url.path + ("?" + url.query if url.query else "")
        conn.request(request.method, path, body=request.body, headers=dict(request.headers))
        response = conn.getresponse()
        data = bytearray()
        while True:
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise TimeoutError
            if conn.sock:
                conn.sock.settimeout(remaining)
            block = response.read1(min(65536, max_bytes + 1 - len(data)))
            if not block:
                break
            data.extend(block)
            c.require(len(data) <= max_bytes, "oversized response")
        return wire.Response(request.url, response.status, tuple(response.getheaders()), bytes(data))
    except (HTTPException, OSError):
        raise OSError("HTTPS unavailable") from None
    finally:
        conn.close()


def _exchange(argv, raw, timeout):
    """Bound both pipes and require a clean exit. Never expose SSH diagnostics."""
    c.require(0 < len(raw) <= observer._EXCHANGE_LIMIT and 0 < timeout <= 120, "exchange bounds")
    end = monotonic() + timeout
    with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin"},
                          cwd="/", start_new_session=True) as process:
        try:
            data = bytearray()
            with selectors.DefaultSelector() as poll:
                for stream, event in ((process.stdin, selectors.EVENT_WRITE),
                                      (process.stdout, selectors.EVENT_READ)):
                    os.set_blocking(stream.fileno(), False)
                    poll.register(stream, event)
                while poll.get_map():
                    ready = poll.select(max(0, end - monotonic()))
                    if not ready or monotonic() >= end:
                        raise TimeoutError("observer timeout")
                    for key, event in ready:
                        if event == selectors.EVENT_WRITE:
                            raw = raw[os.write(key.fd, raw):]
                            if not raw:
                                poll.unregister(key.fd)
                                process.stdin.close()
                        else:
                            chunk = os.read(key.fd, observer._EXCHANGE_LIMIT + 1)
                            if not chunk:
                                poll.unregister(key.fd)
                            data.extend(chunk)
                            c.require(len(data) <= observer._EXCHANGE_LIMIT, "oversized receipt")
            c.require(process.wait(timeout=max(0, end - monotonic())) == 0, "observer unavailable")
            return bytes(data)
        except subprocess.TimeoutExpired:
            raise TimeoutError("observer timeout") from None
        finally:
            if process.poll() is None:
                process.kill()


@dataclass(frozen=True)
class SSH:
    """All fields are pinned by local setup. The remote accepts only observe-v1."""

    peer: observer.Peer
    scope: dict
    host: str
    account: str
    identity: Path
    known_hosts: Path

    def command(self):
        if ":" in self.host:
            c.require("%" not in self.host and str(IPv6Address(self.host)) == self.host,
                      "canonical observer IPv6 address")
        else:
            c.matches(self.host, r"[a-z0-9][a-z0-9.-]{0,252}", "observer host")
        c.matches(self.account, r"[a-z][a-z0-9_-]{0,31}", "observer account")
        for path in (self.identity, self.known_hosts):
            c.matches(str(path), r"/[a-zA-Z0-9_./-]+", "absolute SSH input")
        return ["/usr/bin/ssh", "-F", "/dev/null", "-T", "-x", "-a",
                "-oBatchMode=yes", "-oClearAllForwardings=yes", "-oPermitLocalCommand=no",
                "-oIdentitiesOnly=yes", "-oIdentityAgent=none", "-oStrictHostKeyChecking=yes",
                "-oUpdateHostKeys=no", "-oGlobalKnownHostsFile=/dev/null",
                "-oUserKnownHostsFile=" + str(self.known_hosts), "-oPreferredAuthentications=publickey",
                "-oConnectTimeout=10", "-i", str(self.identity), "-l", self.account,
                self.host, "observe-v1"]

    def __call__(self, raw, now):
        observer._request(raw, self.scope, self.peer.name)
        return observer.Reply(self.peer, _exchange(self.command(), raw, 115))
