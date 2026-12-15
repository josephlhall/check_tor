"""Durable records for callers holding an exclusive client or publisher lock."""

import os
import tempfile

from . import contract as c


def save(path, data):
    # Only rename a complete record. Synchronize both file and directory.
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(c.encode(data))
        tmp.flush()
        os.fsync(tmp.fileno())
    os.replace(tmp.name, path)
    fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def remember_stop(path, profile, notice):
    """Journal before verification, including for proposed replacements."""
    if path.exists():
        raw = bytes.fromhex(c.decode(path.read_bytes())["notice"])
        try:
            return c.authenticate(raw, profile, "stop")
        except ValueError:
            # An interrupted invalid candidate cannot mask a new valid one.
            path.unlink()
            if notice is None:
                raise
    if notice is None:
        return None
    c.require(type(notice) is bytes and len(notice) <= 65536, "stop size")
    save(path, {"notice": notice.hex()})
    try:
        return c.authenticate(notice, profile, "stop")
    except ValueError:
        path.unlink()
        raise
