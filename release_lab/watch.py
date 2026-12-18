"""Restricted observer entry point. Provision local trust and history separately."""

import fcntl
import signal
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from . import channel, evidence, journal, native, numbered, observer, records, tufpath
from . import contract as c

CONFIG = Path("/etc/release-observer")
STATE = Path("/var/lib/release-observer")


def measurement(directory):
    """Measure the installed verifier tree, independent of the incoming request."""
    c.require(directory.is_dir() and not directory.is_symlink(), "missing verifier")
    files = {}
    for path in directory.rglob("*"):
        c.require(not path.is_symlink(), "linked verifier input")
        if not path.is_dir():
            c.require(path.is_file(), "invalid verifier file")
            files[str(path.relative_to(directory))] = records.H(path.read_bytes())
    c.require(bool(files), "empty verifier")
    return records.H(c.encode(files))


def service_measurement():
    """Measure the actual protected application, separately from the candidate kit."""
    package = Path(__file__).resolve().parent
    files = {path.name: records.H(path.read_bytes()) for path in package.glob("*.py")}
    c.require("watch.py" in files and "observer.py" in files, "missing observer application")
    return records.H(c.encode(files))


class Service:
    """One pre-enrolled project. Call initialize only from supervised setup."""

    def __init__(self, config, home, exchange=channel.https):
        self.config, self.home = config, home
        pins = records.decode((config / "observer.json").read_bytes())
        c.fields(pins, "project profile peer resolvers floor")
        self.peer = observer.Peer(pins["peer"])
        self.anchor = (config / "root.json").read_bytes()
        self.profile = records.profile((config / "profile.json").read_bytes(),
                                       pins["profile"], pins["project"], self.anchor)
        self.scope = records.scope(self.profile)
        # Leave room for both incident rounds and the scheduled notifications
        # inside the enclosing service timeout, even on a slow final probe.
        reader = native.AnonymousReader(self.profile, exchange, timeout=5)
        self.source = numbered.Numbered(self.profile, reader.get, pins["floor"],
                                        limits=numbered.Limits(seconds=45))
        self.incidents = evidence.Reader(self.profile, tuple(pins["resolvers"]),
                                         reader.notice, exchange=exchange, timeout=4)
        self.checkpoint = home / "continuity.json"

    def installed(self, policy):
        local = records.decode((self.config / "installed.json").read_bytes())
        c.fields(local, "grant measurement application")
        c.require(local["application"] == service_measurement(), "observer application changed")
        grant = records.kit(self.profile, local["grant"])
        c.require(measurement(self.config / "verifier") == local["measurement"],
                  "observer installation changed")
        if grant["revision"] == policy["kit"]["body"]["revision"]:
            c.require(local["grant"] == policy["kit"], "conflicting installed kit")
        return grant["revision"]

    def _open(self):
        return observer.Observer(self.home, self.profile, self.anchor, self.peer, self.installed)

    def _history(self):
        files = [self.home / "observation.json"]
        files.extend((self.home / "incidents").glob("*"))
        tuf = self.home / "tuf"
        floors = tufpath.floors(tuf) if tuf.exists() else None
        return dict(scope=self.scope, floors=floors, files={
            path.name: records.H(path.read_bytes()) for path in files
            if not path.name.startswith("incident-lock-")})

    def initialize(self):
        self.home.mkdir(mode=0o700, parents=True, exist_ok=False)
        self._open()
        journal.save(self.checkpoint, self._history())

    @contextmanager
    def _locked(self):
        # No implicit reenrollment on loss. A crash between a state write and
        # its checkpoint requires supervised reconciliation, never a reset.
        with (self.home / "service.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            c.require(not (self.home / "uncertain").exists()
                      and c.decode(self.checkpoint.read_bytes()) == self._history(),
                      "uncertain observer state")
            watcher = self._open()
            yield watcher
            journal.save(self.checkpoint, self._history())

    def observe(self, raw, now):
        request = observer._request(raw, self.scope, self.peer.name)
        c.require(request["issued"] <= now < request["until"], "request outside window")
        with self._locked() as watcher:
            return watcher.respond(raw, now, lambda: self.source, self.incidents.read_incidents).raw

    def scheduled(self, now, handle):
        with self._locked() as watcher:
            result = watcher.evaluate(now, lambda: self.source, self.incidents.read_incidents)
            # Notification failures must not lose an authenticated observation.
            journal.save(self.checkpoint, self._history())
            return handle(result)


def main():
    signal.alarm(110)
    try:
        service = Service(CONFIG, STATE)
        now = int(time.time())
        if sys.argv[1:] == ["observe-v1"]:
            raw = sys.stdin.buffer.read(observer._EXCHANGE_LIMIT + 1)
            sys.stdout.buffer.write(service.observe(raw, int(time.time())))
        elif sys.argv[1:] == ["scheduled"]:
            from .schedule import run
            run(service, now)
        else:
            return 2
    except Exception:
        # Do not surface provider errors or destinations on the SSH channel.
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
