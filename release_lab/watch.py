"""Restricted observer entry point. Provision local trust and history separately."""

import fcntl
import signal
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from . import channel, continuity, evidence, journal, native, numbered, observer, records, schedule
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


# This explicit deployment list excludes the fixture authority, tests and
# rehearsal drivers. Validate the exact installed package before starting it.
SERVICE_FILES = tuple(name + ".py" for name in (
    "__init__ channel continuity contract evidence gitpath incidents journal "
    "native numbered observer publisher records schedule tufpath watch wire"
).split())


def service_measurement():
    package = Path(__file__).resolve().parent
    return records.H(c.encode({name: records.H((package / name).read_bytes())
                               for name in SERVICE_FILES}))


class Service:
    """One pre-enrolled project. Call initialize only from supervised setup."""

    def __init__(self, config, home, exchange=channel.https):
        self.config, self.home = config, home
        pins = records.decode((config / "observer.json").read_bytes())
        c.fields(pins, "project profile peer resolvers floor" + (" coverage" if "coverage" in pins else ""))
        self.coverage = None
        if "coverage" in pins:
            c.require(type(pins["coverage"]) is list, "observer coverage pins")
            self.coverage = tuple(pins["coverage"])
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
        self.history = continuity.History(home, self.scope)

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
        return observer.Observer(self.home, self.profile, self.anchor, self.peer, self.installed,
                                 coverage=self.coverage)

    def initialize(self):
        self.home.mkdir(mode=0o700, parents=True, exist_ok=False)
        self._open()
        self.history.initialize()

    @contextmanager
    def _locked(self):
        with (self.home / "service.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.history.recover()
            with journal.track(self.history.write):
                yield self._open()
            self.history.verify()

    def observe(self, raw, now):
        request = observer._request(raw, self.scope, self.peer.name)
        c.require(request["issued"] <= now < request["until"], "request outside window")
        with self._locked() as watcher:
            return watcher.respond(raw, now, lambda: self.source, self.incidents.read_incidents).raw

    def scheduled(self, now, handle):
        with self._locked() as watcher:
            result = watcher.evaluate(now, lambda: self.source, self.incidents.read_incidents)
            # Notification failures must not lose an authenticated observation.
            self.history.verify()
            return handle(result)


def main():
    signal.alarm(110)
    reason = "observer-config"
    try:
        package = Path(__file__).resolve().parent
        c.require({f.name for f in package.iterdir()} == set(SERVICE_FILES)
                  and all(not f.is_symlink() and f.is_file() for f in package.iterdir()),
                  "unexpected observer package contents")
        service = Service(CONFIG, STATE)
        reason = "observer-failed"
        now = int(time.time())
        if sys.argv[1:] == ["observe-v1"]:
            raw = sys.stdin.buffer.read(observer._EXCHANGE_LIMIT + 1)
            sys.stdout.buffer.write(service.observe(raw, int(time.time())))
        elif sys.argv[1:] == ["scheduled"]:
            schedule.run(service, now)
        else:
            return 2
    except BlockingIOError:
        reason = "observer-busy"
    except continuity.HistoryError:
        reason = "observer-history"
    except schedule.DeliveryError:
        reason = "observer-delivery"
    except Exception:
        pass
    else:
        return 0
    if sys.argv[1:] == ["scheduled"]:
        print(reason, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
