"""Offline version-listing and emergency controls with synthetic records."""

import unittest
from unittest.mock import patch

from . import contract as c
from . import private_history as private


class PrivateHistory(unittest.TestCase):
    def setUp(self):
        self.scope = dict(project="example", generation=2, profile="a" * 64)
        self.history = private.History.create(self.scope, page_size=1)
        self.store = self.history.store
        self.local = {}

    def add(self, revision, kind):
        body = c.encode(dict(revision=revision, kind=kind))
        self.history.append(revision, kind, body)
        self.local[revision, kind] = body
        return body

    def test_empty_and_missing_are_distinct(self):
        self.history.check({})
        self.assertEqual(self.store.requests["list:emergency"], 1)
        with patch.object(self.store, "initialization", None), self.assertRaisesRegex(
                private.HistoryError, "identity mismatch"):
            self.history.quiet()
        with patch.object(self.store, "exists", False), self.assertRaisesRegex(
                private.HistoryError, "store missing"):
            self.history.check({})
        with patch.object(self.store, "outage", True), self.assertRaises(private.Unavailable):
            self.history.quiet()
        self.assertEqual(self.store.requests["list:emergency"], 1)

    def test_reopen_pins_store_scope_and_initialization(self):
        rebound = private.History(self.store, self.scope, self.history.identity)
        rebound.check({})
        for scope in (self.scope | {"generation": 1}, self.scope | {"project": "other"},
                      self.scope | {"profile": "b" * 64}):
            with self.subTest(scope=scope), self.assertRaisesRegex(private.HistoryError, "identity"):
                private.History(self.store, scope, self.history.identity).check({})
        replacement = private.History.create(self.scope)
        with self.assertRaisesRegex(private.HistoryError, "identity mismatch"):
            private.History(replacement.store, self.scope, self.history.identity).quiet()
        exposed = self.history.scope
        exposed["generation"] = 3
        self.assertEqual(self.history.scope, self.scope)

    def test_follows_both_cursor_fields_and_reads_duplicates_by_id(self):
        claim = self.add(1, "claim")
        self.add(1, "batch")
        self.store.upload(self.history.name(1, "claim"), claim)
        self.add(2, "claim")
        with patch.object(self.store, "list_versions", wraps=self.store.list_versions) as pages:
            self.history.check(self.local)
        calls = pages.call_args_list
        self.assertEqual(len(calls), 5)
        self.assertEqual(calls[0].kwargs, dict(start_file_name=None, start_file_id=None))
        self.assertEqual(calls[-1].args[0], self.history.emergency_prefix)
        self.assertEqual(calls[-1].kwargs, calls[0].kwargs)
        self.assertEqual(calls[1].kwargs["start_file_name"], calls[2].kwargs["start_file_name"])
        self.assertNotEqual(calls[1].kwargs["start_file_id"], calls[2].kwargs["start_file_id"])
        self.assertEqual(self.store.requests["download"], 4)
        with self.assertRaisesRegex(private.HistoryError, "unexpected"):
            self.history.check({})

    def test_rejects_rollback_and_missing_remote_version(self):
        self.add(1, "claim")
        self.add(1, "batch")
        old = self.local.copy()
        self.add(2, "claim")
        newer = self.history.name(2, "claim")
        with self.assertRaises(private.HistoryError):
            self.history.check(old)
        self.store.versions.pop(newer)
        with self.assertRaisesRegex(private.HistoryError, "missing"):
            self.history.check(self.local)
        # Administrative suppression together with a local rollback can agree.
        self.history.check(old)

    def test_rejects_gaps_and_unclaimed_batches(self):
        first = self.add(1, "claim")
        self.add(1, "batch")
        third = self.add(3, "claim")
        for local in (self.local, {(1, "claim"): first, (2, "batch"): third},
                      {(1, "batch"): first}, {(2, "claim"): third}):
            with self.subTest(local=local), self.assertRaisesRegex(private.HistoryError, "gap"):
                self.history.check(local)

    def test_rejects_conflicting_upload_even_behind_exact_version(self):
        claim = self.add(1, "claim")
        name = self.history.name(1, "claim")
        self.store.upload(name, b"X" * len(claim))
        self.store.upload(name, claim)
        with self.assertRaisesRegex(private.HistoryError, "contents mismatch"):
            self.history.check(self.local)
        self.assertEqual(self.store.requests["download"], 2)

    def test_rejects_hide_marker_even_with_matching_latest_upload(self):
        claim = self.add(1, "claim")
        name = self.history.name(1, "claim")
        self.store.upload(name, b"", action="hide")
        self.store.upload(name, claim)
        with self.assertRaisesRegex(private.HistoryError, "non-upload"):
            self.history.check(self.local)

    def test_rejects_incomplete_and_repeated_cursors(self):
        self.add(1, "claim")
        self.add(1, "batch")
        edits = (
            {"nextFileId": None},
            {"nextFileName": None},
            {"nextFileName": self.history.emergency_prefix},
            {"nextFileId": "v-2"},
            {"files": []},
            {"nextFileName": None, "nextFileId": None},
        )
        for updates in edits:
            def corrupt_first(prefix, response):
                if response["nextFileName"] is not None:
                    response.update(updates)

            with self.subTest(updates=updates), patch.object(self.store, "after_page", corrupt_first):
                with self.assertRaises(private.HistoryError):
                    self.history.check(self.local)

    def test_rejects_mismatched_and_empty_resumed_page(self):
        self.add(1, "claim")
        self.add(1, "batch")
        for entries in ([], [self.store.versions[self.history.name(1, "batch")][0].listed()]):
            def corrupt_last(prefix, response):
                if response["nextFileName"] is None:
                    response["files"] = entries

            with self.subTest(entries=entries), patch.object(self.store, "after_page", corrupt_last):
                with self.assertRaisesRegex(private.HistoryError, "continuation mismatch"):
                    self.history.check(self.local)

    def test_rejects_page_version_and_byte_bounds(self):
        claim = self.add(1, "claim")
        self.store.upload(self.history.name(1, "claim"), claim)
        for attr, limit, message in (("_MAX_PAGES", 1, "page bound"),
                                     ("_MAX_VERSIONS", 1, "version bound"),
                                     ("_MAX_BYTES", len(claim), "byte bound")):
            with self.subTest(attr=attr), patch.object(private, attr, limit):
                with self.assertRaisesRegex(private.HistoryError, message):
                    self.history.check(self.local)

    def test_interrupted_and_unacknowledged_writes_remain_uncertain(self):
        claim = c.encode(dict(revision=1, kind="claim"))
        self.store.interrupt["claim"] = "before"
        with self.assertRaisesRegex(private.HistoryError, "outcome uncertain"):
            self.history.append(1, "claim", claim)
        self.history.check({})
        self.store.interrupt["claim"] = "after"
        with self.assertRaisesRegex(private.HistoryError, "outcome uncertain"):
            self.history.append(1, "claim", claim)
        with self.assertRaisesRegex(private.HistoryError, "unexpected"):
            self.history.check({})
        self.history.check({(1, "claim"): claim})

    def test_fresh_emergency_read_catches_insertion_missed_by_cursor(self):
        self.add(1, "claim")
        self.add(1, "batch")
        prefix = self.history.history_prefix.removesuffix("history/")
        first = self.store.list_versions(prefix, 1)
        inserted = self.history.emergency_prefix + "intent"
        self.history.emergency("intent", c.encode(dict(withdrawn=True)))
        continuation = self.store.list_versions(prefix, 1, start_file_name=first["nextFileName"],
                                                start_file_id=first["nextFileId"])
        self.assertEqual(continuation["files"][0]["fileName"], self.history.name(1, "claim"))
        self.assertNotEqual(continuation["files"][0]["fileName"], inserted)
        self.assertIsNone(continuation["nextFileName"])
        with self.assertRaises(private.EmergencyPresent):
            self.history.check(self.local)

    def test_insert_during_private_walk_detected_at_end(self):
        self.add(1, "claim")
        self.add(1, "batch")

        def insert(prefix, response):
            if prefix == self.history.history_prefix and response["nextFileName"]:
                self.history.emergency("activation", c.encode(dict(confirmed=True)))

        self.store.after_page = insert
        with self.assertRaises(private.EmergencyPresent):
            self.history.check(self.local)
        self.assertEqual(self.store.requests["download"], 2)
        self.assertEqual(self.store.requests["write:activation"], 1)

    def test_emergency_requires_its_own_complete_empty_response(self):
        def incomplete(prefix, response):
            response["nextFileId"] = "v-1"

        with patch.object(self.store, "after_page", incomplete), self.assertRaisesRegex(
                private.HistoryError, "incomplete"):
            self.history.quiet()
        self.store.upload(self.history.emergency_prefix + "unknown", b"", action="hide")
        with self.assertRaises(private.EmergencyPresent):
            self.history.quiet()
