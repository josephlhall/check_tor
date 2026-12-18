"""Offline process fixture. Private pipes replace the forced SSH session.

Only the local test driver creates this child. Public object files model an
untrusted HTTP service. No signing keys or writer credentials enter the child.
"""

import os
import stat
import sys
from pathlib import Path

from . import channel, incidents, journal, native, observer, records, watch, wire
from . import contract as c

RESOLVERS = ("https://first.invalid/dns-query", "https://second.invalid/dns-query")


def origins(owner):
    p = owner.profile
    base = f"https://store.invalid/file/lab-store/{p['project']}"
    p.update(metadata_origin=f"{base}/routine/g{p['generation']}",
             stop_origin=f"{base}/emergency/g{p['generation']}",
             kit_origin="https://store.invalid" + native.KIT_PATH)
    owner.stop = c.seal(dict(kind="stop-v1", **records.scope(p)), owner.stops)


def configure(folder, profile, anchor, grant, *, floor=1, verifier=None):
    config = folder / "config"
    config.mkdir()
    (folder / "public").mkdir()
    (config / "profile.json").write_bytes(c.encode(profile))
    (config / "root.json").write_bytes(anchor)
    journal.save(config / "observer.json", dict(project=profile["project"],
                 profile=records.scope(profile)["profile"], peer="independent",
                 resolvers=RESOLVERS, floor=floor))
    if verifier is None:
        verifier = config / "verifier"
        verifier.mkdir()
        (verifier / "checker").write_bytes(b"inert measurement control")
    else:
        from shutil import copytree
        copytree(verifier, config / "verifier")
    journal.save(config / "installed.json", dict(
        grant=grant, measurement=watch.measurement(verifier), application=watch.service_measurement()))
    service(folder).initialize()


class Public:
    def __init__(self, folder, profile):
        self.root = folder / "public"
        self.profile = profile

    def __call__(self, request, *, timeout, max_bytes):
        from struct import pack
        url = request.url
        if url in RESOLVERS:
            index = RESOLVERS.index(url)
            path = self.root / f"dns-{index}"
            digest = path.read_text() if path.exists() else None
            if digest == "offline":
                raise OSError
            data = incidents.dns_reply(self.profile, index, digest).answers[0].rdata
            packet = (pack("!6H", 0, 0x81A0, 1, 1, 0, 0) + request.body[12:] +
                      b"\xc0\x0c" + pack("!HHIH", 16, 1, 60, len(data)) + data)
            return wire.Response(url, 200, (("Content-Type", "application/dns-message"),), packet)
        if url.startswith(self.profile["kit_origin"] + "?"):
            endpoint, _, file_id = url.partition("?fileId=")
            c.require(native.kit_url(self.profile["kit_origin"], file_id) == url
                      and endpoint == self.profile["kit_origin"], "unexpected fixture kit URL")
            return self._file("kit-" + file_id, url, max_bytes,
                              (("X-Bz-File-Id", file_id),))
        if url == self.profile["stop_origin"] + "/stop.json":
            name = "stop.json"
        else:
            prefix = self.profile["metadata_origin"] + "/"
            c.require(url.startswith(prefix), "unexpected fixture origin")
            name = url[len(prefix):]
            c.matches(name, r"[a-z0-9]+(?:\.[a-z]+)+", "fixture object")
        return self._file(name, url, max_bytes)

    def _file(self, name, url, max_bytes, headers=()):
        try:
            fd = os.open(self.root / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                c.require(stat.S_ISREG(info.st_mode), "invalid fixture file")
                # Large transport bounds must not preallocate a kit-sized buffer
                # for every tiny metadata file in the constrained host rehearsal.
                c.require(info.st_size <= max_bytes, "oversized fixture")
                body = stream.read(info.st_size + 1)
                c.require(len(body) == info.st_size, "fixture changed during read")
                return wire.Response(url, 200, headers, body)
        except FileNotFoundError:
            return wire.Response(url, 404)


def transport(folder, profile):
    """Run anonymous fixture reads over TLS without host DNS or a listener."""
    from .local_tls import HTTPS

    public = Public(folder, profile)
    return HTTPS(["first.invalid", "second.invalid", "store.invalid"],
                 lambda request: public(request, timeout=5, max_bytes=native.MAX_PACKAGE))


def service(folder):
    config = folder / "config"
    return watch.Service(config, folder / "state", transport(folder, c.decode((config / "profile.json").read_bytes())))


class Child:
    """Bind the reply to the process launched locally, without a listener."""

    def __init__(self, folder, peer):
        self.folder, self.peer = folder, peer

    def __call__(self, raw, now):
        program = ("import sys; sys.path.insert(0,sys.argv[1]); "
                   "from release_lab.local_peer import respond; respond()")
        command = [sys.executable, "-IB", "-c", program, str(Path(__file__).resolve().parents[1]),
                   str(self.folder.absolute()), str(now)]
        return observer.Reply(self.peer, channel._exchange(command, raw, 20))


def respond():
    raw = sys.stdin.buffer.read(observer._EXCHANGE_LIMIT + 1)
    sys.stdout.buffer.write(service(Path(sys.argv[2])).observe(raw, int(sys.argv[3])))
