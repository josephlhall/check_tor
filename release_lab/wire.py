"""Bounded HTTP exchange contract for injectable release lab transports."""

from dataclasses import dataclass, field
import math
import re
from time import monotonic


_TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"


@dataclass(frozen=True)
class Request:
    method: str
    url: str = field(repr=False)
    headers: tuple[tuple[str, str], ...] = field(default=(), repr=False)
    body: bytes | None = field(default=None, repr=False)


@dataclass(frozen=True)
class Response:
    url: str = field(repr=False)
    status: int
    headers: tuple[tuple[str, str], ...] = field(default=(), repr=False)
    body: bytes = field(default=b"", repr=False)
    redirected: bool = False
    authenticated: bool = True


def header(response, name):
    """Read a case-insensitive singleton header, rejecting ambiguity."""
    found = [value for key, value in response.headers if key.lower() == name.lower()]
    if len(found) > 1:
        raise ValueError("duplicate HTTP response header")
    return found[0] if found else None


def send(exchange, request, *, timeout, max_bytes):
    """Require direct authenticated HTTP within the supplied time and byte budget.

    The injected exchange verifies TLS against the exact request URL, follows
    no redirects, and enforces its timeout and read limit during network I/O.
    The checks here also refuse an invalid or late result from that boundary.
    Transport failures use OSError and malformed responses use ValueError.
    """
    if (type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0
            or type(max_bytes) is not int or max_bytes <= 0):
        raise ValueError("invalid HTTP budget")
    deadline = monotonic() + timeout
    try:
        response = exchange(request, timeout=timeout, max_bytes=max_bytes)
    except OSError:
        raise OSError("HTTP exchange failed") from None
    except ValueError:
        raise ValueError("invalid HTTP exchange") from None
    if monotonic() >= deadline:
        raise OSError("HTTP deadline elapsed")
    if (not isinstance(response, Response) or response.url != request.url
            or response.redirected is not False or response.authenticated is not True
            or type(response.status) is not int or not 200 <= response.status <= 599):
        raise ValueError("invalid HTTP destination or status")
    if type(response.body) is not bytes or len(response.body) > max_bytes:
        raise ValueError("HTTP response exceeds byte limit or is malformed")
    if (type(response.headers) is not tuple or len(response.headers) > 128
            or any(type(pair) is not tuple or len(pair) != 2
                   or type(pair[0]) is not str or type(pair[1]) is not str
                   or len(pair[0]) > 128 or len(pair[1]) > 8192
                   or not re.fullmatch(_TOKEN, pair[0])
                   or not re.fullmatch(r"[\t\x20-\x7e\x80-\xff]*", pair[1])
                   for pair in response.headers)):
        raise ValueError("malformed HTTP response headers")
    length = header(response, "Content-Length")
    if (length is not None and
            (not re.fullmatch(r"[0-9]{1,18}", length) or int(length) != len(response.body))):
        raise ValueError("HTTP response length mismatch")
    if 300 <= response.status < 400 or header(response, "Location") is not None:
        raise ValueError("HTTP redirect refused")
    if header(response, "Content-Encoding") not in (None, "identity"):
        raise ValueError("HTTP response encoding refused")
    return response
