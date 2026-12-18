"""Offline HTTPS wire fixtures for the common incident decision path."""

import unittest
from dataclasses import replace
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from unittest.mock import patch

from . import contract as c
from . import enrollment, evidence, incidents, observer, records, recovery, upgrades
from .test_enrollment import direct, offer
from .test_publication import timestamp_expiry
from .test_recovery import reference, step
from .test_upgrades import Scenario
from .wire import Response

RESOLVERS = ("https://first-resolver.invalid/dns-query", "https://second-resolver.invalid/dns-query")
TXT_IN = b"\x00\x10\x00\x01"
MEDIA = (("content-type", "application/dns-message"),)


def name(owner):
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in owner.split(".")) + b"\0"


def packet(owner, rdata, *, flags=0x81A0, ident=0, counts=(1, 1, 0, 0),
           question=None, answer=b"\xc0\x0c", rrtype=16, rrclass=1, size=None):
    question = name(owner) + TXT_IN if question is None else question
    record = pack("!HHIH", rrtype, rrclass, 60, len(rdata) if size is None else size)
    return pack("!6H", ident, flags, *counts) + question + answer + record + rdata


class Fixture:
    def __init__(self, authority):
        self.authority = authority
        self.profile = authority.profile
        self.owner = self.profile["dns"]
        self.missing = incidents.NoticeReply(self.profile["stop_origin"] + "/stop.json", 404)
        self.calls = []
        self.reader = evidence.Reader(self.profile, RESOLVERS, self.read_stop, exchange=self.exchange)
        self.clear()

    def clear(self):
        self.answers = [self.reply(index) for index in range(2)]
        self.notice = self.missing

    def rdata(self, digest=None):
        return incidents.dns_reply(self.profile, sha384=digest).answers[0].rdata

    def reply(self, index, raw=None):
        if raw is None:
            raw = packet(self.owner, self.rdata())
        return Response(RESOLVERS[index], 200, MEDIA, raw)

    def hold(self, index, digest=None):
        expected = records.H(self.authority.stop) if digest is None else digest
        self.answers[index] = self.reply(index, packet(self.owner, self.rdata(expected)))
        return expected

    def publish_stop(self, raw=None):
        self.notice = replace(self.missing, status=200,
                              raw=self.authority.stop if raw is None else raw)

    def read_stop(self):
        self.calls.append("stop")
        if isinstance(self.notice, Exception):
            raise self.notice
        return self.notice

    def exchange(self, request, *, timeout, max_bytes):
        assert request.method == "POST" and request.headers == (
            ("Accept", "application/dns-message"), ("Content-Type", "application/dns-message"))
        assert request.body == bytes.fromhex("000001200001000000000000") + name(self.owner) + TXT_IN
        assert timeout == 5 and max_bytes == 858
        index = RESOLVERS.index(request.url)
        self.calls.append(index)
        result = self.answers[index]
        if isinstance(result, Exception):
            raise result
        return result

    def inspect(self, home):
        return incidents.inspect(home, self.profile, self.reader.read_incidents())

    def source(self, objects):
        return upgrades.Source(self.profile["metadata_origin"], objects, self.reader.read_incidents,
                               git_origin=self.profile["git_origin"])


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(TemporaryDirectory()))
        self.authority = records.Authority()
        self.fixture = Fixture(self.authority)

    def test_exact_validating_peers_and_both_answer_encodings(self):
        f = self.fixture
        f.answers[1] = f.reply(1, packet(f.owner, f.rdata(), answer=name(f.owner.upper())))
        reading = f.reader.read_incidents()
        self.assertEqual(f.calls, [])
        self.assertEqual(reading.peers, ("first-resolver.invalid", "second-resolver.invalid"))
        verdict = incidents.inspect(self.home, f.profile, reading)
        self.assertTrue(verdict.allowed)
        self.assertEqual(f.calls, ["stop", 0, 1])
        for urls in ((RESOLVERS[0], RESOLVERS[0] + "-another"),
                     ("http://first-resolver.invalid/path", RESOLVERS[1]),
                     (RESOLVERS[0] + "?cd=true", RESOLVERS[1]),
                     (RESOLVERS[0].replace("/dns-query", ":444/dns-query"), RESOLVERS[1])):
            with self.subTest(urls=urls), self.assertRaises(ValueError):
                evidence.Reader(f.profile, urls, f.read_stop, exchange=f.exchange)

    def test_malformed_wire_looks_unavailable_even_if_the_http_exchange_succeeds(self):
        f = self.fixture
        owner, data = f.owner, f.rdata()
        valid = packet(owner, data)
        packets = {
            "short header": valid[:11], "extra bytes": valid + b"\0",
            "missing data": valid[:-1], "bad length": packet(owner, data, size=0),
            "oversize": valid + b"x" * 858, "wrong ID": packet(owner, data, ident=1),
            "no authentication": packet(owner, data, flags=0x8180),
            "no recursion": packet(owner, data, flags=0x8120),
            "checking disabled": packet(owner, data, flags=0x81B0),
            "truncated": packet(owner, data, flags=0x83A0),
            "wrong opcode": packet(owner, data, flags=0x89A0),
            "NXDOMAIN": packet(owner, data, flags=0x81A3),
            "ambiguous answers": packet(owner, data, counts=(1, 2, 0, 0)),
            "missing additional": packet(owner, data, counts=(1, 1, 0, 1)),
            "foreign question": packet(owner, data, question=name("foreign.invalid") + TXT_IN),
            "wrong question class": packet(owner, data, question=name(owner) + b"\x00\x10\x00\x03"),
            "wrong question type": packet(owner, data, question=name(owner) + b"\x00\x01\x00\x01"),
            "CNAME": packet(owner, data, rrtype=5), "DNAME": packet(owner, data, rrtype=39),
            "wrong answer class": packet(owner, data, rrclass=3),
            "foreign answer": packet(owner, data, answer=name("foreign.invalid")),
            "pointer cycle": packet(owner, data, answer=pack("!H", 0xC000 + 12 + len(name(owner)) + 4)),
            "fake pointer boundary": packet(owner, data, answer=b"\xc0\x0d"),
            "ambiguous TXT chunks": packet(owner, b"\x01" + data[1:2] + bytes([len(data) - 2]) + data[2:]),
            "foreign TXT scope": packet(owner, data.replace(b"g=1", b"g=2")),
            "extra empty TXT chunk": packet(owner, data + b"\0"),
        }
        for label, raw in packets.items():
            with self.subTest(label=label):
                f.answers[0] = f.reply(0, raw)
                verdict = f.inspect(self.home)
                self.assertEqual(verdict.dns, ["unknown", "check"])
                self.assertFalse(verdict.allowed)
                self.assertFalse(verdict.pending)

    def test_dns_http_refusals_and_direct_stop_absence(self):
        f = self.fixture
        valid = f.answers[0]
        variants = (
            replace(valid, status=503), replace(valid, status=301),
            replace(valid, url=RESOLVERS[1]), replace(valid, redirected=True),
            replace(valid, authenticated=False), replace(valid, headers=()),
            replace(valid, headers=MEDIA + MEDIA),
            replace(valid, headers=MEDIA + (("Location", RESOLVERS[1]),)),
            replace(valid, headers=MEDIA + (("Content-Length", "1"),)),
            TimeoutError("resolver outage"),
        )
        for reply in variants:
            with self.subTest(reply=reply):
                f.answers[0] = reply
                verdict = f.inspect(self.home)
                self.assertEqual(verdict.dns, ["unknown", "check"])
                self.assertFalse(verdict.allowed)
        f.clear()
        for reply in (TimeoutError("stop outage"), replace(f.missing, authenticated=False),
                      replace(f.missing, redirected=True), replace(f.missing, status=403),
                      replace(f.missing, raw=b"unexpected"), replace(f.missing, url=RESOLVERS[0])):
            with self.subTest(reply=reply):
                f.notice = reply
                verdict = f.inspect(self.home)
                self.assertEqual(verdict.stop, "unknown")
                self.assertFalse(verdict.allowed)
        f.clear()
        self.assertEqual(f.inspect(self.home).stop, "absent")
        self.assertTrue(f.inspect(self.home).allowed)

    def test_split_hold_survives_interruption_disagreement_and_normal_reversal(self):
        f = Fixture(records.Authority("q" * 62))
        expected = f.hold(0)
        self.assertEqual(f.rdata(expected)[0], 255)
        f.answers[1] = RuntimeError("process interrupted before second resolver reply")
        with self.assertRaisesRegex(RuntimeError, "process interrupted"):
            f.inspect(self.home)
        restarted = Fixture(f.authority)
        restarted.hold(1)
        disagreement = restarted.inspect(self.home)
        self.assertEqual(disagreement.dns, ["check", "hold"])
        self.assertEqual(disagreement.stop, "absent")
        self.assertTrue(disagreement.pending)
        restarted.clear()
        reversed_dns = restarted.inspect(self.home)
        self.assertEqual(reversed_dns.dns, ["check", "check"])
        self.assertTrue(reversed_dns.pending)
        self.assertFalse(reversed_dns.allowed)

    def test_stop_scope_signature_size_and_commitment(self):
        f = self.fixture
        invalid_signature = c.decode(self.authority.stop)
        signature = invalid_signature["signatures"][1]["sig"]
        invalid_signature["signatures"][1]["sig"] = ("1" if signature[0] == "0" else "0") + signature[1:]
        foreign = records.Authority("foreign").stop
        wrong_scope = c.decode(self.authority.stop)["body"] | {"generation": 2}
        for raw in (c.encode(invalid_signature), foreign, c.seal(wrong_scope, self.authority.stops),
                    b"x" * 65537):
            with self.subTest(size=len(raw)):
                f.publish_stop(raw)
                verdict = f.inspect(self.home)
                self.assertEqual(verdict.stop, "invalid")
                self.assertFalse(verdict.retired)
        digest = f.hold(0)
        f.hold(1, "f" * 96)
        f.publish_stop()
        conflicting = f.inspect(self.home)
        self.assertTrue(conflicting.retired)
        self.assertTrue(conflicting.pending)
        self.assertFalse(conflicting.confirms_stop(digest))
        f.hold(1)
        self.assertTrue(f.inspect(self.home).confirms_stop(digest))
        f.clear()
        self.assertFalse(f.inspect(self.home).allowed)

    def test_stop_during_metadata_failure_survives_outage_and_clock_regression(self):
        f = self.fixture
        policy = self.authority.policy()
        scenario = Scenario(self.home, self.authority, policy)
        scenario.now += 10

        def disappear():
            f.publish_stop()
            f.answers[:] = [OSError("unavailable resolver")] * 2
            raise OSError("unavailable policy")

        with self.assertRaisesRegex(ValueError, "retired generation"):
            scenario.verify(policy, source=f.source(disappear))
        self.assertEqual(f.calls, ["stop", 0, 1, "stop", 0, 1])
        f.clear()
        scenario.now -= 1
        with self.assertRaisesRegex(ValueError, "retired generation"):
            scenario.verify(policy, reader=scenario.restart(), source=f.source(self.authority.publish(policy)))
        self.assertTrue(f.inspect(scenario.reader.folder).retired)

    def test_regressed_clock_cannot_prevent_learning_a_new_stop(self):
        f = self.fixture
        policy = self.authority.policy()
        scenario = Scenario(self.home, self.authority, policy)
        source = f.source(self.authority.publish(policy))
        scenario.now += 10
        scenario.verify(policy, source=source)
        scenario.now -= 1
        with self.assertRaisesRegex(ValueError, "clock regression"):
            scenario.verify(policy, source=source)
        f.publish_stop()
        f.answers[:] = [OSError("resolver outage")] * 2
        with self.assertRaisesRegex(ValueError, "retired generation"):
            scenario.verify(policy, source=source)
        f.clear()
        scenario.now += 2
        with self.assertRaisesRegex(ValueError, "retired generation"):
            scenario.verify(policy, reader=scenario.restart(), source=source)

    def test_readiness_and_checkout_boundary_refuse_withdrawal_seen_on_either_check(self):
        f = self.fixture
        policy = self.authority.policy()
        objects = self.authority.publish(policy)
        peer = observer.Peer("synthetic-observer")
        watcher = observer.Observer(self.home / "observer", f.profile, self.authority.anchor, peer,
                                    lambda _: 1)

        def latch_halfway():
            f.hold(1)
            return objects

        seen = watcher.evaluate(policy["approved"], latch_halfway, f.reader.read_incidents)
        self.assertTrue(seen.withdrawal)
        self.assertEqual(seen.dns, ["check", "hold"])
        self.assertEqual(seen.decision, (None, None, None))
        for boundary in ("before", "final"):
            with self.subTest(boundary=boundary):
                f.clear()
                reader = Scenario(self.home / boundary, self.authority, policy)
                dest = self.home / f"{boundary}-export"
                if boundary == "before":
                    f.hold(0)

                def staged(_repo, private, _project, _release, _ssh):
                    private.mkdir()
                    f.hold(0)

                with patch.object(incidents.gitpath, "checkout", side_effect=staged) as checkout:
                    with self.assertRaisesRegex(ValueError, "pending incident hold"):
                        reader.verify(policy, source=f.source(objects), repo=self.home,
                                      destination=dest, ssh=self.home / "unused")
                self.assertEqual(checkout.call_count, int(boundary == "final"))
                self.assertFalse(dest.exists())
                f.clear()
                with self.assertRaisesRegex(ValueError, "pending incident hold"):
                    reader.verify(policy, reader=reader.restart(), source=f.source(objects))

    def test_unaware_reader_can_only_use_prior_approval_until_earliest_deadline(self):
        f = self.fixture
        policy = self.authority.policy()
        # An administrator hides stop.json while both peers still return stale checks.
        # The signed timestamp ends first, well before the nine-day approval limit.
        deadline = policy["approved"] + 3600
        objects = timestamp_expiry(self.authority, self.authority.publish(policy), deadline)
        with patch.object(self.authority, "publish", return_value=objects):
            scenario = Scenario(self.home / "unaware", self.authority, policy)
        scenario.now = deadline - 1
        source = f.source(objects)
        self.assertEqual(scenario.verify(policy, source=source), policy["releases"][0])
        self.assertEqual(scenario.state()["deadline"], deadline)
        scenario.now = deadline
        with self.assertRaisesRegex(ValueError, "expired"):
            scenario.verify(policy, source=source)
        scenario.now -= 1
        with self.assertRaisesRegex(ValueError, "clock regression"):
            scenario.verify(policy, reader=scenario.restart(), source=source)

    def test_supervised_recovery_keeps_old_stop_and_checks_new_wire_evidence(self):
        f = self.fixture
        first = self.authority.policy()
        scenario = Scenario(self.home / "reader", self.authority, first)
        f.publish_stop()
        self.assertTrue(f.inspect(scenario.reader.folder).retired)
        f.clear()

        now = first["approved"] + 3600
        next_authority = records.Authority(generation=2, now=now)
        new = Fixture(next_authority)
        replacement = next_authority.policy()
        transition = step(self.authority, first, next_authority, replacement)
        peer = object()
        exchange = enrollment.Exchange(scenario.restart(), peer)
        _, reply, intro = offer(exchange, self.home / "peer", next_authority, replacement,
                                now, mode="recover", prior=reference(self.authority).pin,
                                transitions=(transition.checkpoint,))
        state = recovery.recover(exchange, reference(self.authority), (transition,),
                                 reference(next_authority), reply, intro, peer,
                                 direct(intro, next_authority.grant()[1]),
                                 lambda: next_authority.publish(replacement), new.reader.read_incidents,
                                 lambda: now)
        self.assertEqual(state["profile"], new.profile)
        self.assertTrue(f.inspect(scenario.reader.folder).retired)
        self.assertTrue(new.inspect(scenario.reader.folder).allowed)
