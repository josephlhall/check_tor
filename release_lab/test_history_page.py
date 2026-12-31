"""Offline content and link checks for the public history."""

from html.parser import HTMLParser
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from release_history.page import ESSAY, GUIDE, render
from . import records as r, tufpath
from .test_history_report import Scenario


class Document(HTMLParser):
    def __init__(self, source):
        super().__init__()
        self.links = []
        self.tags = []
        self.feed(source)
        self.close()

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        for key, value in attrs:
            if key == "href" and tag == "a":
                self.links.append(value)
            elif key.startswith("on") or key in ("src", "srcset", "action", "href", "ping"):
                raise AssertionError(key)


class HistoryPage(unittest.TestCase):
    def setUp(self):
        self.s = Scenario(self.enterContext(TemporaryDirectory()))

    def page(self):
        return render(self.s.history)

    def test_renewal_links_and_order(self):
        first = self.s.record()
        self.s.advance(7 * r.DAY)
        second = self.s.record()
        source = self.page()
        self.assertEqual(source, self.page())
        self.assertIn("Fictional example", source)
        self.assertIn("carries forward my earlier approvals", source)
        self.assertIn("last successful check recorded on this page", source)
        self.assertIn("A later decision, including a withdrawal, may not yet appear here.", source)
        self.assertIn("Approval renewed for the same two releases", source)
        self.assertIn("signed Git Bolt record for v1.1.0", source)
        self.assertIn("January 12, 2027 at 15:00:30 UTC", source)
        self.assertIn("earliest expiration moved from", source)
        self.assertIn("January 21, 2027 at 15:00:00 UTC", source)
        self.assertIn("keep your reader history and stop", source)
        self.assertLess(source.index("run the reader"), source.index("<article>"))
        self.assertLess(source.index(second["fingerprint"]), source.index(first["fingerprint"]))
        doc = Document(source)
        self.assertEqual(doc.tags.count("h1"), 1)
        self.assertEqual(doc.tags.count("summary"), 2)
        self.assertFalse(set(doc.tags) & {"script", "iframe", "link", "img", "form", "object", "base"})
        self.assertNotIn("url(", source)
        self.assertNotIn("@import", source)
        self.assertIn("default-src 'none'", source)
        expected = {GUIDE, ESSAY + "#renewal", ESSAY + "#tuf"}
        for row in (first, second):
            origin = self.s.authority.trust.metadata_origin
            expected.add(f"{origin}/{row['fingerprint']}.policy")
            for role in ("targets", "snapshot", "timestamp"):
                expected.add(f"{origin}/{row['revision']}.{role}.json")
        self.assertEqual(set(doc.links), expected)

    def test_empty_and_expired(self):
        self.assertIn("No policy has been authenticated", self.page())
        row = self.s.record()
        with self.assertRaises(ValueError):
            self.s.read(row["deadline"])
        source = self.page()
        self.assertIn("Verification stopped", source)
        self.assertIn("January 5, 2027 at 15:00:30 UTC", source)
        self.assertIn("January 14, 2027 at 15:00:00 UTC", source)
        self.assertNotIn("Approval renewed", source)

    def test_earlier_metadata_and_no_extension(self):
        with patch.dict(tufpath._ROLE_DAYS, {"timestamp": 5}):
            self.s.record()
        self.s.advance()
        with patch.dict(tufpath._ROLE_DAYS, {"timestamp": 4}):
            self.s.record()
        page = self.page()
        self.assertIn("earliest expiration stayed", page)
        self.assertIn("January 10, 2027", page)
        self.assertIn("January 15, 2027", page)
        self.assertIn("set an earlier limit", page)
        self.assertNotIn("moved from", page)

    def test_gap_withdrawal_and_retained_denial(self):
        self.s.record()
        self.s.advance(denied=["v1.0.0"])
        self.s.record()
        self.assertIn("withdrew approval for v1.0.0", self.page())
        self.s.advance()
        self.s.publish()
        self.s.advance()
        self.s.record()
        source = self.page().split("</article>")[0]
        self.assertIn("Gap in the record", source)
        self.assertIn("listed v1.0.0 as withdrawn", source)
        self.assertNotIn("compared", source)
        self.assertNotIn("renewed", source)
        self.s.advance()
        self.s.record()
        self.assertIn("carried forward approval for v1.1.0.", self.page())

    def test_kit_change_and_conflict(self):
        self.s.record()
        self.s.advance()
        self.s.record()
        self.s.advance(kit=self.s.owner.grant(2)[0])
        self.s.record()
        self.assertIn("verification kit changed", self.page())
        self.s.policy["expires"] -= 1
        self.s.publish()
        with self.assertRaises(ValueError):
            self.s.read(self.s.policy["approved"] + 40)
        self.assertIn("suspended", self.page())
        self.assertNotIn("We compared", self.page())
        self.assertNotIn("Approval renewed", self.page())

    def test_transport_failure_and_earlier_deadline(self):
        self.s.record()
        self.s.advance()
        with patch.dict(tufpath._ROLE_DAYS, {"timestamp": 2}):
            row = self.s.record()
        self.assertLess(row["deadline"], row["prior_deadline"])
        self.assertIn("Approval renewed", self.page())
        self.assertIn("January 8, 2027", self.page())

        def unavailable(name):
            raise TimeoutError("private diagnostic")

        with self.assertRaises(ConnectionError):
            self.s.history.observe(unavailable, clock=lambda: row["observed"] + 60)
        page = self.page()
        self.assertIn("January 6, 2027 at 15:01:30 UTC", page)
        self.assertIn("January 6, 2027 at 15:00:30 UTC", page)
        self.assertNotIn("private diagnostic", page)
        self.assertNotIn("extended", page)

    def test_escaping_and_safe_destinations(self):
        self.s.record()
        history = self.s.history
        data = history.report()
        row = data["rows"][0]
        row["versions"] = ['<script>alert("test")</script>']
        with patch.object(history, "report", return_value=data):
            self.assertIn("&lt;script&gt;", self.page())
            self.assertNotIn("<script", self.page())
            row["fingerprint"] = "../escape"
            with self.assertRaises(ValueError):
                self.page()
        with patch.dict(history.profile, metadata_origin="https://untrusted.invalid"):
            with self.assertRaises(ValueError):
                self.page()

    def test_rollover(self):
        first = self.s.record()
        for _ in range(52):
            self.s.advance(3600)
            self.s.record()
        page = self.page()
        self.assertEqual(page.count("<article>"), 52)
        self.assertNotIn(first["fingerprint"], page)
        self.assertIn("Evidence for revision 57", page)
        self.assertNotIn("Evidence for revision 5<", page)
