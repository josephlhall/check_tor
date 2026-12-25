"""Characterize offline decisions at the operator and installed-reader boundaries."""

from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from release_b2 import history, operate, test_history, test_operate
from release_lab import incidents, private_history, publication, records
from release_lab import test_bolt, test_recovery, bolt
from release_lab.contract import encode
from release_lab.recovery import Reconstruction


class Boundaries(TestCase):
    def fixture(self, case):
        if getattr(case, "__unittest_skip__", False):
            self.skipTest(case.__unittest_skip_why__)
        self.addCleanup(case.doCleanups)
        case.setUp()
        return case

    def test_hold_survives_normal_dns_and_same_generation_reconstruction(self):
        case = self.fixture(test_recovery.RecoveryTests())
        reader = case.enroll("remembered")
        profile = case.g1.profile
        clean = incidents.normal(profile)
        hold = incidents.dns_reply(profile, 0, records.H(case.g1.stop))
        seen = incidents.inspect(reader.folder, profile, replace(clean, dns=(hold, clean.dns[1])))
        self.assertTrue(seen.pending)
        self.assertFalse(seen.retired)
        reader.mark_restored()
        now = test_recovery.at(1, 6)
        proof = Reconstruction(encode(case.old), reader._load()["floors"], now, True)
        with self.assertRaisesRegex(ValueError, "current recovery authority is refused"):
            case.attempt(reader, case.g1, case.old, now, (), reconstruction=proof)
        self.assertTrue(incidents.inspect(reader.folder, profile, clean).pending)
        case.attempt(reader, case.g2, case.g21, test_recovery.at(2, 10), (case.one,))
        case.assert_retired(reader, case.g1)
        self.assertEqual(reader.history()["policy"], case.g21)

    def test_private_read_authorization_failure_requires_supervision(self):
        case = self.fixture(test_history.NativeHistory())
        case.scenario.initial()
        with patch.object(history.HTTPSConnection.return_value, "request"):
            case.reply = test_history.Reply({"code": "expired_auth_token"}, 401)
            with self.assertRaisesRegex(publication.Indeterminate, "supervised recovery"):
                case.scenario.renew()
        case.scenario.history = case.open()
        case.scenario.history.quiet()
        with self.assertRaisesRegex(publication.Indeterminate, "continuity stopped"):
            case.scenario.renew()
        self.assertEqual(len(case.scenario.sign_log), 1)

    def test_wrong_emergency_scope_refused_before_activation(self):
        case = self.fixture(test_operate.Operations())
        case.initial_release()
        ledger = case.root / "emergency.db"
        notice = case.g.owner.stop
        with patch.object(operate.publisher.EmergencyStop, "activate") as activate:
            with self.assertRaises(private_history.HistoryError):
                operate.withdraw(case.site, case.raw, case.g.anchor, ledger, notice,
                                 records.H(notice), case.public("routine"),
                                 lambda: case.private("emergency"))
            activate.assert_not_called()
        self.assertFalse(ledger.exists())
        self.assertFalse((case.g.public / "stop.json").exists())

    def test_marked_source_with_complete_objects_isolated_before_review(self):
        case = self.fixture(test_bolt.History())
        case.git("commit", "--allow-empty", "-m", "Tip")
        tip = case.oid("HEAD")
        expected = bolt.expectation(case.repo, tip, case.tool)
        (case.repo / ".git" / "shallow").write_text(tip + "\n")
        # A shallow marker does not mean a parent is missing. The existing
        # test_shallow_boundary removes the parent as the negative control.
        bolt.Verifier(expected, case.tool).history(case.repo, tip, case.home)
        self.assertEqual(bolt.expectation(case.repo, tip, case.tool), expected)

    def test_expired_service_challenge_is_not_an_incident_poll(self):
        from release_lab import local_peer, test_watch

        case = self.fixture(test_watch.Process())
        service = local_peer.service(case.home)
        request = case.gate.issue(records.START)
        now = records.START + 120
        notice = case.public / "stop.json"
        notice.write_bytes(case.a.stop)
        with self.assertRaisesRegex(ValueError, "request outside window"):
            service.observe(request, now)
        notice.unlink()
        case.gate.accept(case.call(case.gate.issue(now), now), now, case.want)
        # A scheduled observation, unlike a rejected challenge, samples the Stop.
        notice.write_bytes(case.a.stop)
        self.assertTrue(service.scheduled(now, lambda result: result.withdrawal))
        notice.unlink()
        with self.assertRaisesRegex(ValueError, "withdrawal"):
            case.gate.accept(case.call(case.gate.issue(now), now), now, case.want)
