"""Exercise the Native API adapter without opening sockets or using real credentials."""
from dataclasses import replace
from hashlib import sha1
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import unquote

from release_lab import private_history as private, publication, records
from release_lab import test_activation_history as activation
from release_lab.test_numbered_publication import R2, Scenario
from . import history


BUCKET = "a" * 24
ROOT = "quince/g1/"
ORIGIN = "https://pod-000-01.backblaze.com"
ENDPOINT = "/b2api/v4/b2_upload_file"
URL = ORIGIN + ENDPOINT + "/opaque?part=1"


def grant(role, root=ROOT):
    caps = ["readFiles", "listFiles"] if role == "reader" else ["writeFiles"]
    prefix = root if role == "reader" else root + role + "/"
    allowed = dict(buckets=[dict(id=BUCKET)], namePrefix=prefix, capabilities=caps)
    storage = dict(apiUrl="https://api001.backblazeb2.com",
                   downloadUrl="https://f001.backblazeb2.com", allowed=allowed)
    return dict(apiInfo=dict(storageApi=storage), authorizationToken=role)


class Reply:
    will_close = False

    def isclosed(self):
        return True

    def __init__(self, data, status=200, **headers):
        self.status = status
        self.body = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.headers = {"Content-Length": str(len(self.body)), **headers}

    def getheader(self, name, default=None):
        return self.headers.get(name, default)

    def read(self, limit):
        return self.body[:limit]


class NativeHistory(unittest.TestCase):
    def setUp(self):
        self.scenario = Scenario(Path(self.enterContext(tempfile.TemporaryDirectory())))
        self.fixture(records.scope(self.scenario.profile))
        self.scenario.history = self.open()

    def fixture(self, scope):
        self.scope = scope
        self.remote = private.MemoryStore(BUCKET, None)
        pin = private.History(None, self.scope, BUCKET)
        self.initial = self.remote.upload(pin.initialization_name, pin._initialization)
        self.url = URL
        self.drop = False
        self.calls = []
        connection = self.enterContext(patch.object(history, "HTTPSConnection")).return_value
        connection.request.side_effect = self.request
        connection.getresponse.side_effect = lambda: self.reply

    def open(self, role="history", writer=None):
        return history.open_history(self.scope, BUCKET, self.initial.file_id,
                                    grant("reader"), writer or grant(role), role=role, page_size=1)

    def request(self, method, path, body, headers):
        token = headers["Authorization"]
        self.calls.append((token, path))
        if method == "GET":
            self.assertEqual(token, "reader")
            v = self.remote.download(path.split("fileId=")[1])
            self.reply = Reply(v.body, **{"X-Bz-File-Id": v.file_id, "X-Bz-File-Name": v.name})
        elif path.endswith("list_file_versions"):
            self.assertEqual(token, "reader")
            params = json.loads(body)
            self.assertEqual(params["bucketId"], BUCKET)
            page = self.remote.list_versions(params["prefix"], params["maxFileCount"],
                                             start_file_name=params.get("startFileName"),
                                             start_file_id=params.get("startFileId"))
            for row in page["files"]:
                row.update(bucketId=BUCKET)
            self.reply = Reply(page)
        elif path.endswith("get_upload_url"):
            self.assertIn(token, ("history", "emergency"))
            self.reply = Reply(dict(bucketId=BUCKET, uploadUrl=self.url,
                                    authorizationToken="ticket-" + token))
        else:
            self.assertEqual(ORIGIN + path, self.url)
            name = unquote(headers["X-Bz-File-Name"])
            self.assertEqual(token, "ticket-" + name.split("/")[2])
            self.assertEqual(headers["X-Bz-Content-Sha1"], sha1(body).hexdigest())
            v = self.remote.upload(name, body)
            if self.drop:
                raise TimeoutError
            self.reply = Reply(dict(v.listed(), bucketId=BUCKET, contentSha1=sha1(body).hexdigest()))

    def test_reuse_preserves_fresh_reads_and_isolates_writers_and_roles(self):
        routine, emergency = self.open(), self.open("emergency")
        factory = history.HTTPSConnection
        with routine.store.reuse_reads(), emergency.store.reuse_reads():
            routine.quiet()
            routine.quiet()
            self.assertEqual(len(self.calls), 4)
            hosts = [call.args[0] for call in factory.call_args_list]
            self.assertEqual(hosts.count(routine.store.download_host), 1)
            self.assertEqual(hosts.count(routine.store.api), 2)
            emergency.quiet()
            self.assertEqual(factory.call_count, 5)
            emergency.emergency("intent", b"withdraw")
            self.assertEqual(factory.call_count, 7)  # Ticket and upload each use a new socket.
            with self.assertRaises(private.EmergencyPresent):
                routine.quiet()
            self.assertEqual(factory.call_count, 8)
        self.assertEqual(factory.return_value.close.call_count, 8)

    def test_failed_read_is_discarded_without_retry(self):
        archive = self.open()
        factory = history.HTTPSConnection
        with archive.store.reuse_reads():
            archive.quiet()
            with patch.object(factory.return_value, "getresponse", side_effect=TimeoutError):
                with self.assertRaises(private.Unavailable):
                    archive.quiet()
            self.assertEqual(len(self.calls), 3)
            self.assertEqual(factory.return_value.close.call_count, 2)
            archive.quiet()
            self.assertEqual(factory.call_count, 4)
        self.assertEqual(factory.return_value.close.call_count, 4)

    def test_server_close_and_interrupted_scope_release_connections(self):
        archive = self.open()
        factory = history.HTTPSConnection
        with self.assertRaises(InterruptedError):
            with archive.store.reuse_reads():
                with patch.object(Reply, "will_close", True):
                    archive.quiet()
                archive.quiet()
                raise InterruptedError
        self.assertEqual(factory.call_count, 4)
        self.assertEqual(factory.return_value.close.call_count, 4)

    def test_release_renewal_and_off_host_stop_on_direct_resume(self):
        s = self.scenario
        s.initial()
        s.history = self.open()
        self.assertEqual(s.renew()["revision"], 2)
        self.open("emergency").emergency("intent", b"withdraw")
        with self.assertRaisesRegex(publication.Indeterminate, "supervised recovery"):
            s.open().resume(R2)
        self.remote.versions.pop(ROOT + "emergency/intent")
        with self.assertRaises(publication.Indeterminate):
            s.open().resume(R2)

    def test_query_only_upload_ticket_preserves_request_target(self):
        self.url = ORIGIN + ENDPOINT + "?cvt=opaque%2Fvalue&bucket=" + BUCKET
        self.scenario.initial()
        self.assertEqual(self.scenario.renew()["revision"], 2)
        self.open("emergency").emergency("intent", b"withdraw")

    def test_lost_upload_response_blocks_before_signing_and_never_retries(self):
        self.drop = True
        with self.assertRaises(publication.Indeterminate):
            self.scenario.initial()
        self.assertFalse(self.scenario.sign_log)
        self.assertEqual(sum(token.startswith("ticket-") for token, _ in self.calls), 1)
        with self.assertRaises(publication.Indeterminate):
            self.scenario.initial()

    def test_provider_cursor_need_not_identify_a_real_version(self):
        archive = self.open()
        expected = {}
        for revision, kind in ((1, "claim"), (1, "batch"), (2, "claim")):
            body = f"{revision}.{kind}".encode()
            expected[revision, kind] = body
            archive.append(revision, kind, body)

        def between_records(prefix, page):
            if page["nextFileName"] is not None:
                page.update(nextFileName=prefix + "between", nextFileId="synthetic-position")

        self.remote.after_page = between_records
        archive.check(expected)
        self.remote.upload(archive.name(1, "batch"), b"1.batch", action="hide")
        with self.assertRaisesRegex(private.HistoryError, "non-upload"):
            archive.check(expected)

    def test_role_confusion_and_excess_authority_rejected_locally(self):
        for change in (dict(buckets=None), dict(buckets=[dict(id="b" * 24)]),
                       dict(namePrefix=ROOT), dict(namePrefix=ROOT + "history"),
                       dict(capabilities=["writeFiles", "deleteFiles"]),
                       dict(capabilities=["writeFiles", "writeKeys"])):
            writer = grant("history")
            writer["apiInfo"]["storageApi"]["allowed"].update(change)
            with self.assertRaises(private.HistoryError):
                self.open(writer=writer)
        with self.assertRaises(private.HistoryError):
            self.open(writer=grant("emergency"))
        self.assertEqual(self.calls, [])

    def test_wrong_writer_never_gets_a_ticket(self):
        with self.assertRaises(private.HistoryError):
            self.open().emergency("intent", b"stop")
        with self.assertRaises(private.HistoryError):
            self.open("emergency").append(1, "claim", b"hello")
        self.assertTrue(all(token == "reader" for token, _ in self.calls))

    def test_unexpected_upload_destinations_do_not_receive_ticket(self):
        for url in (URL.replace(".com/", ".com.invalid/"), URL.replace("https:", "http:"),
                    ORIGIN + ENDPOINT + "_other?cvt=x", ORIGIN + ENDPOINT + "?cvt=x#fragment",
                    ORIGIN + ENDPOINT + "?cvt=bad value"):
            with self.subTest(url=url):
                self.url = url
                with self.assertRaises(private.HistoryError):
                    self.open().append(1, "claim", b"hello")
                self.assertFalse(any(token.startswith("ticket-") for token, _ in self.calls))

    def test_identity_and_missing_store_are_not_quiet(self):
        with patch.object(self, "reply", Reply(b"hidden", 404), create=True):
            with patch.object(history.HTTPSConnection.return_value, "request"):
                with self.assertRaises(private.HistoryError):
                    self.open().quiet()
        self.remote._by_id[self.initial.file_id] = private.Version(
            self.initial.name, "wrong", "upload", self.initial.body)
        with self.assertRaises(private.HistoryError):
            self.open().quiet()

    def test_read_outage_is_retryable_but_redirects_are_refused(self):
        with patch.object(history.HTTPSConnection.return_value, "request"):
            self.reply = Reply(b"", 503)
            with self.assertRaises(private.Unavailable):
                self.open().quiet()
            self.reply = Reply(b"", 307, Location=URL)
            with self.assertRaises(private.HistoryError) as raised:
                self.open().quiet()
            self.assertNotIsInstance(raised.exception, private.Unavailable)

    def test_broader_read_grant_and_untrusted_origin_refused_before_io(self):
        for field, value in (("apiUrl", "https://api001.backblazeb2.com.invalid"),
                             ("downloadUrl", "http://f001.backblazeb2.com"),
                             ("allowed", dict(buckets=[dict(id=BUCKET)], namePrefix=None,
                                              capabilities=["listFiles", "readFiles"]))):
            reader = grant("reader")
            reader["apiInfo"]["storageApi"][field] = value
            with self.assertRaises(private.HistoryError):
                history.open_history(self.scope, BUCKET, self.initial.file_id,
                                     reader, grant("history"), role="history")
        self.assertFalse(self.calls)

    def test_private_setup_failure_cannot_prevent_public_stop(self):
        case = activation.ActivationHistoryTest()
        self.addCleanup(case.doCleanups)
        case.setUp()
        scope = records.scope(case.profile)
        recorder = history.EmergencyRecorder(scope, lambda: history.open_history(
            scope, BUCKET, self.initial.file_id, None, None, role="emergency"))
        stop = case.open()
        stop.numbered = replace(stop.numbered, history=recorder)
        with self.assertRaisesRegex(publication.Indeterminate, "public stop confirmed.*intent, activation"):
            stop.activate(case.notice)
        self.assertEqual(case.visible, case.notice)
        self.assertFalse(self.calls)
