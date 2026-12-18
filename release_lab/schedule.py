"""Independent scheduled evaluation and bounded, content-free check signals."""

import fcntl
from dataclasses import dataclass

from . import channel, observer, records, wire
from . import contract as c


class DeliveryError(ValueError):
    """The provider did not acknowledge every notification."""


@dataclass(frozen=True)
class Signal:
    event: str
    failed: bool
    accepted: bool


class Checks:
    """One provider routes each event to both destinations. Never log its URLs."""

    def __init__(self, endpoints, exchange):
        c.require(set(endpoints) in ({"observation", "renewal", "withdrawal"}, {"pending"}),
                  "separate observer and controller notification configuration")
        for url in endpoints.values():
            c.matches(url, r"https://[a-z0-9.-]+/[a-zA-Z0-9_-]{1,128}", "check URL")
        c.require(len(set(endpoints.values())) == len(endpoints), "checks must be distinct")
        self._urls = dict(endpoints)
        self._exchange = exchange

    def signal(self, event, failed):
        url = self._urls[event] + ("/fail" if failed else "")
        try:
            reply = wire.send(self._exchange, wire.Request("POST", url, body=b""),
                              timeout=4, max_bytes=256)
            accepted = reply.status == 200 and reply.body.strip() == b"OK"
        except (ValueError, OSError):
            accepted = False
        return Signal(event, failed, accepted)


def report(monitor, result, checks):
    """Run while holding the shared observation lock. Reassert on every tick."""
    monitor.sample(result)
    status = monitor.status(result.now)
    flags = status.alerts
    signals = []
    if "withdrawal" in flags:
        signals.append(checks.signal("withdrawal", True))
    elif result.stop == "absent" and result.dns == ["check", "check"]:
        signals.append(checks.signal("withdrawal", False))
    # A completed but inconclusive evaluation is evidence of life only.
    signals.append(checks.signal("observation", result.regressed or "clock-regressed" in flags))
    problems = {"missed", "clock-regressed", "unverified", "urgent", "expired"}
    opening, cutoff = observer._weekly_window(result.now)
    if result.now < opening:
        opening, cutoff = observer._weekly_window(opening - 2 * 86400)
    if flags & problems or result.policy is None:
        signals.append(checks.signal("renewal", True))
    elif result.policy["approved"] >= opening:
        signals.append(checks.signal("renewal", False))
    elif result.now >= cutoff:
        signals.append(checks.signal("renewal", True))
    return status, tuple(signals)


def pending(publisher, now, checks):
    """Serialize local pending samples and their sends across controller processes."""
    path = publisher.path.with_name(publisher.path.name + ".pending-lock")
    try:
        with path.open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                failed = publisher.pending_status(now) is not None
            except (OSError, ValueError, RuntimeError):
                failed = True
            return checks.signal("pending", failed)
    except OSError:
        return Signal("pending", True, False)


def run(service, now, exchange=channel.https):
    def send(result):
        # Even missing delivery configuration must not mask a new stop.
        settings = records.decode((service.config / "notifications.json").read_bytes())
        c.fields(settings, "start checks")
        checks = Checks(settings["checks"], exchange)
        monitor = observer.Monitor(service.home / "schedule.db", service.profile, settings["start"])
        return report(monitor, result, checks)

    status, signals = service.scheduled(now, send)
    if not all(item.accepted for item in signals):
        raise DeliveryError("notification acceptance incomplete")
    return status, signals
