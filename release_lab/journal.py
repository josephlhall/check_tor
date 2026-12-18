"""Durable records for callers holding an exclusive client or publisher lock."""

import os
import tempfile
from contextlib import contextmanager
from contextvars import ContextVar

from . import contract as c


_writer = ContextVar("locked_state_writer", default=None)


@contextmanager
def track(writer):
    """Route durable writes in this execution context through the service checkpoint."""
    token = _writer.set(writer)
    try:
        yield
    finally:
        _writer.reset(token)


def save(path, data):
    write(path, c.encode(data))


def write(path, raw):
    (_writer.get() or replace)(path, raw)


def replace(path, raw, *, staging=None):
    # Only rename a complete record. Synchronize both file and directory.
    folder = staging or path.parent
    with tempfile.NamedTemporaryFile(dir=folder, delete=False) as tmp:
        tmp.write(raw)
        tmp.flush()
        os.fsync(tmp.fileno())
    try:
        os.replace(tmp.name, path)
    finally:
        if os.path.exists(tmp.name):
            os.unlink(tmp.name)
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
