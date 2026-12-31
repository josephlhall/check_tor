"""One supervised observation. The account running this has no publication access."""

import fcntl
import os
import secrets
import time

from release_lab import contract as c, native
from . import page
from .delivery import MAX_HEADER, MAX_PACKET, MAX_PAGE


def verify(history, exchange, run, *, clock=time.time):
    """Return exactly one packet to the supervising process on success only."""
    c.matches(run, c.HEX, "run identifier")
    source = native.AnonymousReader(history.profile, exchange, timeout=5, attempts=1)
    history.observe(source.get, clock=clock)
    # The renderer can display older evidence for diagnostics even on failure.
    # Never render from a scheduled finally block or reuse an earlier file.
    data = history.report()
    row = data["rows"][-1]
    body = page.render(history).encode("utf-8")
    c.require(0 < len(body) <= MAX_PAGE, "page size")
    c.require(not data["suspended"] and history.report() == data
              and data["checked"] <= int(clock()) < row["deadline"], "observation changed or expired")
    header = c.encode(dict(run=run, scope=history.scope, checked=data["checked"],
                           revision=row["revision"], policy=row["fingerprint"],
                           deadline=row["deadline"], digest=c.digest(body)))
    c.require(len(header) <= MAX_HEADER, "header size")
    return header + b"\n" + body


def once(lock_dir, verifier, uploader):
    """Supervisor entry. Each callback waits for a separate, successful child.

    The supervisor owns the lock directory. A bounded pipe or fresh private
    spool carries verifier output. No shared 'latest' file survives a run.
    """
    fd = os.open(lock_dir, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        info = os.fstat(fd)
        c.require(info.st_uid == os.getuid() and not info.st_mode & 0o077, "private job lock")
        nonce = secrets.token_hex(32)
        raw = verifier(nonce)
        c.require(type(raw) is bytes and 0 < len(raw) <= MAX_PACKET, "packet bound")
        return uploader(raw, nonce)
    finally:
        os.close(fd)
