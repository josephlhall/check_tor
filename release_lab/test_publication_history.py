"""Offline integration of private history with the numbered decision journal."""

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from . import numbered, private_history, publisher, records
from . import publication as p
from .test_numbered_publication import Interrupted, R2, START, Scenario


class PrivatePublisher(unittest.TestCase):
    def scenario(self, *, start=True):
        s = Scenario(Path(self.enterContext(tempfile.TemporaryDirectory())))
        s.history = private_history.History.create(records.scope(s.profile))
        if start:
            s.initial()
        return s

    def test_protected_publisher_refuses_legacy_seed(self):
        s = self.scenario(start=False)
        with self.assertRaisesRegex(p.PublicationError, "requires supervised reserve_replacement"):
            s.open().seed(s.authority.policy(START), START)
        self.assertFalse(s.history.store.versions)
        self.assertFalse(s.sign_log)

    def test_older_conflict_during_claim_stops_renewal_before_signing(self):
        s = self.scenario()
        store = s.history.store
        write = store.write
        signatures = list(s.sign_log)

        def append(name, kind, body):
            write(name, kind, body)
            if kind == "claim":
                store.upload(s.history.name(1, "batch"), b"conflicting")

        with patch.object(store, "write", append):
            with self.assertRaisesRegex(p.Indeterminate, "private history requires supervised recovery"):
                s.renew()
        self.assertEqual(s.sign_log, signatures)
        self.assertIsNone(s.store.get(numbered.slot(2)))

    def test_no_downgrade_or_rebinding_on_restart(self):
        s = self.scenario()
        history = s.history
        for change in (None, private_history.History.create(history.scope)):
            s.history = change
            with self.assertRaisesRegex(p.Indeterminate, "private history"):
                s.open()
        s.history = history
        pub = s.open()
        pub.numbered = replace(pub.numbered, history=None)
        with self.assertRaisesRegex(p.Indeterminate, "private history"):
            pub.resume(R2)
        with self.assertRaisesRegex(p.PublicationError, "original controller"):
            publisher.Publisher(s.publisher_path, s.profile, s.store, s.sign)
        self.assertEqual(s.renew()["revision"], 2)

    def test_interrupted_write_never_reissues_or_publishes(self):
        for kind in ("claim", "batch"):
            for when in ("before", "after"):
                with self.subTest(kind=kind, when=when):
                    s = self.scenario()
                    pub = s.open()
                    s.history.store.interrupt[kind] = when
                    with self.assertRaisesRegex(p.Indeterminate, "private history"):
                        s.renew(pub)
                    self.assertEqual(pub.reservation() is not None, kind == "batch")
                    with self.assertRaisesRegex(p.Indeterminate, "continuity stopped"):
                        s.open()
                    self.assertEqual(len(s.sign_log), 1 + (kind == "batch"))
                    self.assertEqual(len(s.store.sends), 4)

    def test_before_and_between_tag_and_policy_signing(self):
        s = self.scenario(start=False)
        s.history.store.interrupt["claim"] = "after"
        with patch.object(s.git, "sign", side_effect=AssertionError):
            with self.assertRaisesRegex(p.Indeterminate, "private history"):
                s.initial()
        s = self.scenario(start=False)
        sign = s.git.sign

        def withdraw(commit):
            self.assertIn(s.history.name(1, "claim"), s.history.store.versions)
            s.history.emergency("intent", b"hold")
            return sign(commit)

        with patch.object(s.git, "sign", withdraw):
            with self.assertRaisesRegex(p.Indeterminate, "private history"):
                s.initial()
        self.assertFalse(s.sign_log or s.store.sends)

    def test_lost_claim_response_requires_supervision_even_after_local_rollback(self):
        s = self.scenario()
        before = [path.read_bytes() for path in (s.publisher_path, s.witness_path)]
        s.history.store.interrupt["claim"] = "after"
        with self.assertRaises(p.Indeterminate):
            s.renew()
        for path, data in zip((s.publisher_path, s.witness_path), before):
            path.write_bytes(data)
        with self.assertRaisesRegex(p.Indeterminate, "private history"):
            s.renew()
        self.assertEqual(len(s.sign_log), 1)

    def test_direct_resume_during_outage_then_exact_retry(self):
        s = self.scenario()
        s.store.cut = (numbered.slot(2), "before")
        with self.assertRaises(Interrupted):
            s.renew()
        s.history.store.outage = True
        with self.assertRaisesRegex(p.Indeterminate, "private history unavailable"):
            s.open().resume(R2)
        self.assertEqual(len(s.store.sends), 7)
        s.history.store.outage = False
        pub = s.open()
        self.assertEqual(pub.resume(R2)["revision"], 2)
        self.assertEqual(dict(s.store.sends[4:]), pub.archived_batch(2)[1])
        self.assertEqual(len(s.sign_log), 2)

    def test_guard_at_timestamp_and_during_send(self):
        for during in (False, True):
            s = self.scenario()
            s.store.cut = (numbered.slot(2), "before")
            with self.assertRaises(Interrupted):
                s.renew()
            method = "put" if during else "get"
            original = getattr(s.store, method)

            def inject(name, *args):
                if name == numbered.slot(2):
                    s.history.emergency("intent", b"hold")
                return original(name, *args)

            pub = s.open()
            with patch.object(s.store, method, inject):
                with self.assertRaisesRegex(p.Indeterminate, "private history"):
                    pub.resume(R2)
            self.assertEqual(s.latest(R2).policy["revision"], 2 if during else 1)
            self.assertEqual(pub.reservation()["revision"], 2)
            self.assertEqual(len(s.sign_log), 2)

    def test_withdrawal_after_observation_blocks_git_promotion(self):
        s = self.scenario(start=False)

        def observe(*args):
            result = s.observe(*args)
            s.history.emergency("intent", b"hold")
            return result

        with self.assertRaisesRegex(p.Indeterminate, "private history"):
            s.initial(s.open(observe))
        self.assertIsNone(s.git.public_entry)

    def test_material_change_and_historical_reconciliation(self):
        s = self.scenario()
        renewed = s.renew()
        s.store.cut = (numbered.slot(3), "after")
        with self.assertRaises(Interrupted):
            s.deny(renewed)
        pub = s.open(settlement=lambda names: ())
        deadline = pub.reservation()["deadline"]
        policy, archive = pub.archived_batch(3)
        self.assertIn(s.history.name(3, "batch"), s.history.store.versions)

        def evidence():
            s.history.emergency("intent", b"hold")
            return p.HistoricalEvidence(policy, archive, s.store._objects.copy(), ())

        with self.assertRaisesRegex(p.StalledReservation, "private history"):
            pub.reconcile(deadline, evidence)
        self.assertEqual(pub.reservation()["revision"], 3)

    def test_rejected_ci_does_not_consume_a_claim(self):
        s = self.scenario(start=False)
        pub = s.open()
        with patch.object(p, "CIResult", return_value=p.CIResult("quince", "0" * 40, frozenset())):
            with self.assertRaisesRegex(p.PublicationError, "CI results"):
                s.initial(pub)
        self.assertFalse(s.history.store.versions)
        self.assertEqual(s.initial()["revision"], 1)

    def test_emergency_during_incident_read_before_timestamp(self):
        s = self.scenario()
        pub = s.open()
        get = s.store.get
        checked = False

        def lookup(name):
            nonlocal checked
            if name == numbered.slot(2):
                checked = True
            return get(name)

        def evidence():
            if checked:
                s.history.emergency("intent", b"hold")
            return s.evidence

        pub.evidence = evidence
        with patch.object(s.store, "get", lookup):
            with self.assertRaisesRegex(p.Indeterminate, "private history"):
                s.renew(pub)
        self.assertEqual(len(s.store.sends), 7)
        self.assertIsNone(get(numbered.slot(2)))

    def test_slow_emergency_check_exhausts_timestamp_deadline(self):
        s = self.scenario()
        pub = s.open()
        now = R2
        pub.clock = lambda: now
        get = s.store.get

        def lookup(name):
            if name == numbered.slot(2):
                def expire(prefix, page):
                    nonlocal now
                    if prefix == s.history.emergency_prefix:
                        now = R2 + s.profile["lifetime"]
                s.history.store.after_page = expire
            return get(name)

        with patch.object(s.store, "get", lookup):
            with self.assertRaises(p.StalledReservation):
                s.renew(pub)
        self.assertIsNone(get(numbered.slot(2)))
        self.assertEqual(len(s.store.sends), 7)

    def test_conflict_or_hide_behind_matching_version_blocks_direct_retry(self):
        for action in ("hide", "upload", "missing"):
            with self.subTest(action=action):
                s = self.scenario()
                s.store.cut = (numbered.slot(2), "before")
                with self.assertRaises(Interrupted):
                    s.renew()
                remote = s.history.store
                key = s.history.name(2, "batch")
                if action == "missing":
                    del remote.versions[key]
                else:
                    exact = remote.versions[key][-1].body
                    remote.upload(key, b"other", action=action)
                    remote.upload(key, exact)
                with self.assertRaisesRegex(p.Indeterminate, "private history"):
                    s.open().resume(R2)
                self.assertEqual((len(s.sign_log), len(s.store.sends)), (2, 7))
