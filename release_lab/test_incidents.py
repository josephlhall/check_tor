"""Scoped incident replies and crash persistence over synthetic channels."""

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from . import incidents as i
from . import records as r


class IncidentTests(unittest.TestCase):
    def setUp(self):
        self.authority = r.Authority()
        self.profile = self.authority.profile
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.home = Path(private.name)
        self.clean = i.normal(self.profile)

    def test_valid_hold_persists_in_either_resolver_order(self):
        expected = r.H(self.authority.stop)
        for index in range(2):
            with self.subTest(index=index):
                home = self.home / str(index)
                replies = [None, None]
                replies[index] = i.dns_reply(self.profile, index, expected)
                first = i.inspect(home, self.profile, replace(self.clean, dns=tuple(replies)))
                self.assertFalse(first.allowed)
                self.assertTrue(first.pending)
                self.assertFalse(first.retired)
                self.assertEqual(first.dns[index], "hold")
                self.assertEqual(first.dns_sha384[index], expected)
                again = i.inspect(home, self.profile, self.clean)
                self.assertTrue(again.pending)
                self.assertEqual(again.dns, ["check", "check"])
                self.assertFalse(again.allowed)

    def test_strict_txt_adapter_and_direct_notice(self):
        first, second = self.clean.dns
        txt = first.answers[0]
        altered = (
            replace(first, authenticated=False), replace(first, peer=second.peer),
            replace(first, checking=False), replace(first, ad=False), replace(first, truncated=True),
            replace(first, aliases=True), replace(first, redirected=True), replace(first, rcode="NXDOMAIN"),
            replace(first, question=replace(first.question, rrclass="CH")),
            replace(first, question=replace(first.question, kind="A")),
            replace(first, question=replace(first.question, owner=txt.owner + ".")),
            replace(first, answers=(txt, txt)), replace(first, answers=(replace(txt, kind="CNAME"),)),
            replace(first, answers=(replace(txt, rdata=b"\xff" + b"a" * 255 + b"\x42" + b"b" * 66),)),
            replace(first, answers=(replace(txt, rdata=b"\x01a" + txt.rdata),)),
            replace(first, answers=(replace(txt, rdata=txt.rdata + b"\x00"),)),
            replace(first, answers=(replace(txt, rdata=txt.rdata.replace(b"g=1", b"g=0")),)),
        )
        for reply in altered:
            with self.subTest(reply=reply):
                result = i.inspect(self.home, self.profile, replace(self.clean, dns=(reply, second)))
                self.assertFalse(result.allowed)
                self.assertFalse(result.pending)
                self.assertEqual(result.dns, ["unknown", "check"])
        for notice in (None, replace(self.clean.notice, url=self.profile["stop_origin"]),
                       replace(self.clean.notice, redirected=True), replace(self.clean.notice, status=503),
                       replace(self.clean.notice, authenticated=False)):
            report = i.inspect(self.home, self.profile, replace(self.clean, notice=notice))
            self.assertFalse(report.allowed)
            self.assertEqual(report.stop, "unknown")
        self.assertTrue(i.inspect(self.home, self.profile, self.clean).allowed)

    def test_hold_is_persisted_before_querying_the_other_resolver(self):
        def interrupted():
            raise RuntimeError("second resolver interrupted")

        hold = i.dns_reply(self.profile, 0, r.H(self.authority.stop))
        evidence = replace(self.clean, dns=(hold, interrupted))
        with self.assertRaisesRegex(RuntimeError, "second resolver interrupted"):
            i.inspect(self.home, self.profile, evidence)
        self.assertTrue(i.inspect(self.home, self.profile, self.clean).pending)

    def test_handoff_fence_blocks_an_independently_latched_hold(self):
        unseen = i.inspect(self.home, self.profile, self.clean)
        self.assertTrue(unseen.allowed)
        hold = i.dns_reply(self.profile, 1, r.H(self.authority.stop))
        i.inspect(self.home, self.profile, replace(self.clean, dns=(self.clean.dns[0], hold)))
        with self.assertRaisesRegex(ValueError, "pending incident hold"):
            with i.authorized(self.home, self.profile):
                self.fail("handoff attempted after independently latched hold")

    def test_maximal_first_chunk_of_a_split_hold(self):
        authority = r.Authority("q" * 60)
        profile = authority.profile
        expected = r.H(authority.stop)
        hold = i.dns_reply(profile, 0, expected)
        self.assertEqual(hold.answers[0].rdata[0], 255)
        normal = i.normal(profile)
        report = i.inspect(self.home, profile, replace(normal, dns=(hold, normal.dns[1])))
        self.assertEqual(report.dns, ["hold", "check"])
        self.assertEqual(report.dns_sha384, [expected, None])

    def test_notice_with_unavailable_dns_and_a_mismatched_hold(self):
        raw = self.authority.stop
        advertised = "f" * 96
        evidence = i.Evidence((i.dns_reply(self.profile, 0, advertised), None),
                              i.notice_reply(self.profile, raw))
        report = i.inspect(self.home, self.profile, evidence)
        self.assertFalse(report.allowed)
        self.assertTrue(report.retired)
        self.assertEqual(report.stop, "valid")
        self.assertEqual(report.stop_sha384, r.H(raw))
        self.assertNotEqual(report.dns_sha384[0], report.stop_sha384)
        concealed = i.inspect(self.home, self.profile, self.clean)
        self.assertEqual(concealed.stop, "absent")
        self.assertTrue(concealed.retired)
        self.assertFalse(concealed.allowed)

    def test_interrupted_candidate_is_replayed(self):
        raw = self.authority.stop
        for candidate in (raw, raw + b"\n"):
            with self.subTest(genuine=candidate == raw):
                home = self.home / str(candidate == raw)
                evidence = replace(self.clean, notice=i.notice_reply(self.profile, candidate))
                with patch.object(i.c, "authenticate", side_effect=RuntimeError("interruption")):
                    with self.assertRaisesRegex(RuntimeError, "interruption"):
                        i.inspect(home, self.profile, evidence)
                report = i.inspect(home, self.profile, self.clean)
                self.assertEqual(report.retired, candidate == raw)
                self.assertEqual(report.allowed, candidate != raw)
                real = i.inspect(home, self.profile,
                                 replace(self.clean, notice=i.notice_reply(self.profile, raw)))
                self.assertTrue(real.retired)
        invalid = i.inspect(self.home, self.profile,
                            replace(self.clean, notice=i.notice_reply(self.profile, raw + b"\n")))
        self.assertEqual(invalid.stop, "invalid")
        self.assertFalse(invalid.retired)
