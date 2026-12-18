"""Bounded wire-format incident observations for the offline release lab."""

import re
from collections.abc import Callable
from functools import partial
from struct import Struct
from urllib.parse import urlsplit

from . import incidents
from .contract import require
from .wire import Request, header, send

_HEADER = Struct("!6H")
_TYPE_CLASS = Struct("!HH")
_RR = Struct("!HHIH")
_TXT_IN = (16, 1)
_QUERY_FLAGS = 0x0120  # RD and AD request recursive lookup with validation status.
_REPLY_FLAGS = 0x81A0  # QR, RD, RA and AD, with CD, TC and RCODE clear.
_MEDIA_TYPE = "application/dns-message"
# One maximal question and uncompressed answer owner, one TXT and no EDNS.
_DNS_LIMIT = _HEADER.size + 255 + _TYPE_CLASS.size + 255 + _RR.size + 322
_HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_ENDPOINT = rf"https://{_HOST_LABEL}(?:\.{_HOST_LABEL})+(?:/[a-zA-Z0-9_-]+)+"


def _query(labels):
    # With one HTTPS request per transaction, the DNS message ID is zero.
    name = b"".join(bytes([len(label)]) + label for label in labels) + b"\0"
    return _HEADER.pack(0, _QUERY_FLAGS, 1, 0, 0, 0) + name + _TYPE_CLASS.pack(*_TXT_IN)


def _name(raw, start, pointers):
    """Read one name and accept compression to label boundaries in the question."""
    labels = []
    offset = start
    while offset < len(raw) and offset - start < 255:
        length = raw[offset]
        if length == 0:
            return tuple(labels), offset + 1
        if (length & 0xC0) == 0xC0:
            require(offset + 1 < len(raw), "incomplete DNS name pointer")
            target = (length & 0x3F) << 8 | raw[offset + 1]
            require(target in pointers, "invalid DNS name pointer")
            return tuple(labels) + pointers[target], offset + 2
        require(1 <= length <= 63 and offset + 1 + length < len(raw), "invalid DNS label")
        labels.append(raw[offset + 1:offset + 1 + length].lower())
        offset += 1 + length
    raise ValueError("incomplete DNS name")


def _reply(raw, owner, labels, peer):
    require(_HEADER.size <= len(raw) <= _DNS_LIMIT, "DNS message size")
    ident, flags, questions, answers, authority, additional = _HEADER.unpack_from(raw)
    # Allow AA. The query omitted EDNS and did not request DNSSEC proof records.
    require(ident == 0 and (flags & ~0x0400) == _REPLY_FLAGS
            and (questions, answers, authority, additional) == (1, 1, 0, 0),
            "incomplete or unvalidated DNS TXT response")
    question, offset = _name(raw, _HEADER.size, {})
    require(question == labels and offset + _TYPE_CLASS.size <= len(raw)
            and _TYPE_CLASS.unpack_from(raw, offset) == _TXT_IN, "wrong DNS question")
    pointers = {}
    label_offset = _HEADER.size
    for index, label in enumerate(labels):
        pointers[label_offset] = labels[index:]
        label_offset += 1 + len(label)
    pointers[label_offset] = ()
    answer, offset = _name(raw, offset + _TYPE_CLASS.size, pointers)
    require(answer == labels and offset + _RR.size <= len(raw), "wrong DNS answer owner")
    kind, rrclass, _, size = _RR.unpack_from(raw, offset)
    data = raw[offset + _RR.size:]
    require((kind, rrclass) == _TXT_IN and size == len(data), "wrong or incomplete DNS answer")
    # incidents.inspect checks the contract's canonical TXT chunking and record scope.
    return incidents.DNSReply(peer, incidents.TXT(owner, b""), (incidents.TXT(owner, data),))


class Reader:
    """Bind exact HTTPS resolver endpoints and an independently configured stop reader.

    The injected exchange authenticates TLS and enforces the supplied limits as
    it streams. DNS checking and completeness come from the received message.
    Configure different validating operators outside the checkout.
    """

    def __init__(self, profile: dict, resolver_urls: tuple[str, str],
                 read_stop: Callable[[], incidents.NoticeReply | None], *,
                 exchange, timeout=5):
        require(type(resolver_urls) is tuple and len(resolver_urls) == 2,
                "two configured resolver endpoints required")
        peers = []
        for endpoint in resolver_urls:
            require(type(endpoint) is str and len(endpoint) <= 512
                    and re.fullmatch(_ENDPOINT, endpoint), "invalid DNS resolver HTTPS endpoint")
            host = urlsplit(endpoint).hostname
            require(len(host) <= 253, "invalid DNS resolver hostname")
            peers.append(host)
        require(peers[0] != peers[1], "two distinct resolver hostnames required")
        require(type(timeout) in (int, float) and 0 < timeout <= 10, "DNS request timeout")
        self._endpoints = resolver_urls
        self._peers = tuple(peers)
        self._read_stop = read_stop
        self._exchange = exchange
        self._timeout = timeout
        self._owner = profile["dns"]
        self._labels = tuple(label.encode("ascii") for label in self._owner.split("."))
        require(all(1 <= len(label) <= 63 for label in self._labels)
                and sum(len(label) + 1 for label in self._labels) < 255, "invalid DNS owner")
        self._query = _query(self._labels)

    def _read_dns(self, endpoint, peer):
        request = Request("POST", endpoint,
                          (("Accept", _MEDIA_TYPE), ("Content-Type", _MEDIA_TYPE)), self._query)
        reply = send(self._exchange, request, timeout=self._timeout, max_bytes=_DNS_LIMIT)
        require(reply.status == 200 and (header(reply, "Content-Type") or "").lower() == _MEDIA_TYPE,
                "unexpected DNS HTTP response")
        return _reply(reply.body, self._owner, self._labels, peer)

    def read_incidents(self) -> incidents.Evidence:
        """Defer each read so the evaluator can persist evidence as it arrives."""
        reads = tuple(partial(self._read_dns, endpoint, peer)
                      for endpoint, peer in zip(self._endpoints, self._peers))
        return incidents.Evidence(reads, self._read_stop, self._peers)
