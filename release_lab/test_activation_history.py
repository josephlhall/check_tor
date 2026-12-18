"""Private intent and outcome records for offline numbered emergency activation."""

import tempfile
import unittest
from pathlib import Path

from . import contract as c
from . import incidents, private_history, records
from .publication import Continuity
from .publisher import EmergencyStop, Indeterminate, NumberedStop, PublicationError


class ActivationHistoryTest(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.authority = records.Authority()
        self.profile = self.authority.profile
        self.notice = self.authority.stop
        self.expected = records.H(self.notice)
        self.ledger = self.home / "publisher.db"
        self.witness = self.home / "witness.db"
        Continuity.initialize(self.witness, self.profile)
        self.history = private_history.History.create(records.scope(self.profile))
        self.visible = None
        self.dns_holds = True
        self.events = []

    def open(self, send=None, history=None):
        archive = history if history is not None else self.history
        case = self

        class Archive:
            scope = archive.scope
            identity = archive.identity

            def emergency(self, kind, body):
                case.events.append((kind, c.decode(body)))
                return archive.emergency(kind, body)

        class Writer:
            def put(self, name, raw):
                case.events.append(("send", raw))
                case.assertEqual(name, "stop.json")
                case.assertEqual(raw, case.notice)
                case.assertTrue(case.ledger.with_name("publisher.db.stop").is_file())
                if send is not None:
                    send()
                case.visible = raw

        def read_dns():
            expected = self.expected if self.dns_holds else None
            return tuple(incidents.dns_reply(self.profile, i, expected) for i in range(2))

        stop = NumberedStop(lambda: incidents.notice_reply(self.profile, self.visible),
                            Writer(), read_dns, Continuity(self.witness), history=Archive())
        return EmergencyStop(self.ledger, self.profile, None,
                             lambda raw: bool(c.authenticate(raw, self.profile, "stop")),
                             numbered=stop)

    def test_intent_precedes_first_send_and_result_records_readback(self):
        def send():
            with self.assertRaises(private_history.EmergencyPresent):
                self.history.quiet()

        self.assertIsNone(self.history.quiet())
        self.open(send=send).activate(self.notice)
        self.assertEqual(self.events, [
            ("intent", {"notice_sha384": self.expected}),
            ("send", self.notice),
            ("activation", {"notice_sha384": self.expected, "storage": "valid",
                            "dns": ["matches", "matches"], "confirmed": 1}),
        ])

    def test_archive_failure_does_not_prevent_stop_and_evidence_survives_quiet_restart(self):
        self.history.store.outage = True
        self.witness.unlink()
        with self.assertRaisesRegex(Indeterminate,
                                    r"public stop confirmed.*retirement unavailable.*intent, activation"):
            self.open().activate(self.notice)
        self.assertEqual([kind for kind, _ in self.events], ["intent", "send", "activation"])
        self.assertEqual(self.visible, self.notice)
        self.history.store.outage = False
        self.assertIsNone(self.history.quiet())
        self.visible = None
        self.dns_holds = False
        self.assertEqual(self.open().status(self.notice).storage, "absent")
        evidence = self.ledger.with_name("publisher.db.stop.evidence")
        self.assertEqual(incidents.remembered(evidence, self.profile),
                         (self.expected, dict.fromkeys(incidents.PEERS, self.expected)))
        replacement = c.seal(c.authenticate(self.notice, self.profile, "stop"), self.authority.stops)
        with self.assertRaisesRegex(PublicationError, "conflicting local stop notice"):
            self.open().activate(replacement)
        self.assertEqual([kind for kind, _ in self.events], ["intent", "send", "activation"])

    def assert_withdrawal_requires_follow_up(self):
        with self.assertRaisesRegex(Indeterminate, "public stop confirmed.*intent, activation.*independent follow-up"):
            self.open().activate(self.notice)
        self.assertEqual(self.visible, self.notice)
        self.assertEqual([kind for kind, _ in self.events], ["intent", "send", "activation"])

    def test_missing_private_store_still_allows_withdrawal(self):
        self.history.store.exists = False
        self.assert_withdrawal_requires_follow_up()

    def test_uninitialized_private_store_still_allows_withdrawal(self):
        self.history.store.initialization = None
        self.assert_withdrawal_requires_follow_up()

    def test_pending_dns_is_retained_and_restart_does_not_resend_visible_bytes(self):
        self.dns_holds = False
        with self.assertRaisesRegex(Indeterminate,
                                    "stop visible, independent DNS commitments unconfirmed"):
            self.open().activate(self.notice)
        self.assertEqual(self.events[-1], ("activation", {
            "notice_sha384": self.expected, "storage": "valid", "dns": ["check", "check"], "confirmed": 0,
        }))
        self.dns_holds = True
        self.open().activate(self.notice)
        self.assertEqual([kind for kind, _ in self.events],
                         ["intent", "send", "activation", "intent", "activation"])
        self.assertEqual(self.events[-1][1]["confirmed"], 1)

    def test_lost_archive_response_is_reported_without_repeating_the_write(self):
        self.history.store.interrupt["activation"] = "after"
        with self.assertRaisesRegex(Indeterminate, "public stop confirmed.*activation"):
            self.open().activate(self.notice)
        self.assertEqual(self.history.store.requests["write:intent"], 1)
        self.assertEqual(self.history.store.requests["write:activation"], 1)
        versions = self.history.store.versions[self.history.emergency_prefix + "activation"]
        self.assertEqual([c.decode(version.body) for version in versions], [self.events[-1][1]])

    def test_bad_history_scope_still_allows_withdrawal(self):
        other_scope = dict(records.scope(self.profile), project="other")
        other_archive = private_history.History.create(other_scope)
        with self.assertRaisesRegex(Indeterminate, "public stop confirmed.*intent, activation"):
            self.open(history=other_archive).activate(self.notice)
        self.assertEqual(self.events, [("send", self.notice)])
        self.assertIsNone(other_archive.quiet())
