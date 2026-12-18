"""Offline request vectors and failure controls for Native B2 I/O."""

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from . import enrollment, incidents, native, records, wire
from .upgrades import Reader


PROFILE = {
    "project": "quince",
    "generation": 2,
    "metadata_origin": "https://f000.backblazeb2.com/file/lab-quince/quince/routine/g2",
    "stop_origin": "https://f000.backblazeb2.com/file/lab-quince/quince/emergency/g2",
    "kit_origin": "https://f001.backblazeb2.com/b2api/v2/b2_download_file_by_id",
}
DOWNLOAD = PROFILE["kit_origin"] + "?fileId=opaque_A-123"
BUCKET_ID = "synthetic-bucket-id"
META_NAME = "15.timestamp.json"
META_URL = PROFILE["metadata_origin"] + "/" + META_NAME
STOP_URL = PROFILE["stop_origin"] + "/stop.json"
UPLOAD = "https://pod-000-synthetic-00.backblazeb2.com/b2api/v2/b2_upload_file/bucket/token"
API = "https://api000.backblazeb2.com"
CREDS = native.Credentials("synthetic-key-id", "synthetic-app-key")


class Script:
    def __init__(self, *replies):
        self.replies = iter(replies)
        self.requests = []

    def __call__(self, request, *, timeout, max_bytes):
        self.requests.append((request, timeout, max_bytes))
        step = next(self.replies)
        if isinstance(step, Exception):
            raise step
        return step(request) if callable(step) else step


def response(request, data):
    return wire.Response(request.url, 200, body=json.dumps(data).encode("utf-8"))


def auth(request, **changes):
    grant = dict(bucketId=BUCKET_ID, bucketName="lab-quince", namePrefix="quince/routine/g2/",
                 capabilities=["writeFiles"])
    grant.update(changes)
    return response(request, dict(allowed=grant, authorizationToken="account-token",
                                  apiUrl=API, downloadUrl="https://f000.backblazeb2.com"))


def get_upload(request):
    return response(request, dict(bucketId=BUCKET_ID, uploadUrl=UPLOAD, authorizationToken="upload-token"))


def ack(request):
    headers = dict(request.headers)
    return response(request, dict(bucketId=BUCKET_ID, fileName=headers["X-Bz-File-Name"],
                                  contentLength=len(request.body), fileId="upload-id",
                                  contentSha1=headers["X-Bz-Content-Sha1"], action="upload"))


class NativeReads(unittest.TestCase):
    def test_anonymous_absence_then_delayed_visibility_and_changed_object(self):
        exchange = Script(wire.Response(META_URL, 404),
                          wire.Response(META_URL, 200, (("Content-Length", "4"),), b"old!"),
                          wire.Response(META_URL, 200, body=b"new!"),
                          wire.Response(STOP_URL, 404), wire.Response(STOP_URL, 200, body=b"stop"))
        reader = native.AnonymousReader(PROFILE, exchange)
        self.assertIsNone(reader.get(META_NAME))
        self.assertEqual(reader.get(META_NAME), b"old!")
        self.assertEqual(reader.get(META_NAME), b"new!")
        self.assertEqual(reader.notice(), incidents.NoticeReply(STOP_URL, 404))
        self.assertEqual(reader.notice(), incidents.NoticeReply(STOP_URL, 200, b"stop"))
        self.assertEqual([request.url for request, _, _ in exchange.requests],
                         [META_URL, META_URL, META_URL, STOP_URL, STOP_URL])
        for request, timeout, limit in exchange.requests:
            self.assertGreater(timeout, 0)
            self.assertLessEqual(timeout, 10)
            self.assertIn(limit, (native.MAX_METADATA, native.MAX_NOTICE))
            self.assertEqual((request.method, request.body), ("GET", None))
            self.assertEqual(request.headers, (("Accept-Encoding", "identity"),))

    def test_reads_are_scoped_before_exchange(self):
        exchange = Script()
        reader = native.AnonymousReader(PROFILE, exchange)
        for name in ("timestamp.json", "015.timestamp.json", "0.root.json", "stop.json",
                     "../15.timestamp.json", "a/15.snapshot.json", "1.targets.json?other=1",
                     "https://other.invalid/file", "%2e%2e", "1.timestamp.json\n"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                reader.get(name)
        for key, origin in (("stop_origin", PROFILE["metadata_origin"]),
                            ("metadata_origin", PROFILE["metadata_origin"] + "0"),
                            ("stop_origin", PROFILE["stop_origin"].replace("/quince/", "/other/")),
                            ("stop_origin", PROFILE["stop_origin"].replace("f000", "f001"))):
            with self.subTest(key=key, origin=origin), self.assertRaises(ValueError):
                native.AnonymousReader(dict(PROFILE, **{key: origin}), exchange)
        self.assertEqual(exchange.requests, [])

    def test_absence_is_distinct_from_denial_and_outages(self):
        for steps, attempts in (((wire.Response(META_URL, 401),), 1),
                                ((wire.Response(META_URL, 403),), 1),
                                ((TimeoutError("synthetic"), OSError("synthetic")), 2),
                                ((wire.Response(META_URL, 503), wire.Response(META_URL, 500)), 2)):
            with self.subTest(steps=steps):
                exchange = Script(*steps)
                with self.assertRaises(OSError):
                    native.AnonymousReader(PROFILE, exchange).get(META_NAME)
                self.assertEqual(len(exchange.requests), attempts)
        exchange = Script(TimeoutError("synthetic"), wire.Response(META_URL, 200, body=b"found"))
        self.assertEqual(native.AnonymousReader(PROFILE, exchange).get(META_NAME), b"found")
        self.assertEqual(len(exchange.requests), 2)

    def test_malformed_and_transformed_replies_refused(self):
        cases = [
            wire.Response(META_URL, 404, (("Location", "https://other.invalid/"),)),
            wire.Response(META_URL, 404, (("Content-Length", "1"),)),
            wire.Response(META_URL, 404, authenticated=False),
            wire.Response(META_URL, 404, redirected=True),
            wire.Response(META_URL + "/", 404),
            wire.Response(META_URL, 302),
            wire.Response(META_URL, 206, (("Content-Range", "bytes 0-1/4"),), b"ab"),
            wire.Response(META_URL, 200, (("Content-Encoding", "gzip"),), b"data"),
            wire.Response(META_URL, 200, (("Content-Length", "1"), ("content-length", "1")), b"x"),
            wire.Response(META_URL, 200, body=b""),
            wire.Response(META_URL, 200, body=b"x" * (native.MAX_METADATA + 1)),
        ]
        for malformed in cases:
            with self.subTest(malformed=malformed):
                exchange = Script(malformed)
                with self.assertRaises(ValueError):
                    native.AnonymousReader(PROFILE, exchange).get(META_NAME)
                self.assertEqual(len(exchange.requests), 1)

    def test_late_response_and_attempt_caps(self):
        with self.assertRaises(ValueError):
            native.AnonymousReader(PROFILE, Script(), attempts=4)
        with self.assertRaises(ValueError):
            native.AnonymousReader(PROFILE, Script(), timeout=61)
        exchange = Script(wire.Response(META_URL, 404))
        reader = native.AnonymousReader(PROFILE, exchange, timeout=1)
        with patch("release_lab.native.monotonic", side_effect=(100, 100, 101)), \
             patch("release_lab.wire.monotonic", side_effect=(100, 101)):
            with self.assertRaisesRegex(OSError, "deadline"):
                reader.get(META_NAME)
        self.assertEqual(len(exchange.requests), 1)

    def test_exact_kit_destination_response_id_and_measurement(self):
        self.assertEqual(native.kit_url(PROFILE["kit_origin"], "opaque_A-123"), DOWNLOAD)
        empty = Script()
        reader = native.AnonymousReader(PROFILE, empty)
        for altered in (DOWNLOAD + "&extra=1", DOWNLOAD + "&fileId=same", DOWNLOAD + "#fragment",
                        DOWNLOAD.replace("f001", "f002"), PROFILE["kit_origin"] + "/opaque_A-123",
                        DOWNLOAD.replace("opaque", "%6fpaque"), DOWNLOAD.replace("fileId", "filename")):
            with self.subTest(url=altered), self.assertRaises(ValueError):
                reader.download(altered)
        for invalid_id in (None, "", ".", "../id", "x&x=y", "a%2f", "a" * 201):
            with self.subTest(file_id=invalid_id), self.assertRaises(ValueError):
                native.kit_url(PROFILE["kit_origin"], invalid_id)
        self.assertEqual(empty.requests, [])

        data = b"complete kit"
        exact = wire.Response(DOWNLOAD, 200, (("X-Bz-File-Id", "opaque_A-123"),), data)
        for altered in (
            replace(exact, headers=()), replace(exact, url=DOWNLOAD + "&x=1"),
            replace(exact, status=206), replace(exact, status=404), replace(exact, redirected=True),
            replace(exact, headers=(("X-Bz-File-Id", "another-id"),)),
            replace(exact, headers=exact.headers + (("x-bz-file-id", "opaque_A-123"),)),
        ):
            with self.subTest(altered=altered), self.assertRaises((OSError, ValueError)):
                native.AnonymousReader(PROFILE, Script(altered)).download(DOWNLOAD)
        result = native.AnonymousReader(PROFILE, Script(exact)).download(DOWNLOAD)
        def check(result):
            return native.check_download(PROFILE["kit_origin"], "opaque_A-123",
                                         len(data), records.H(data), result)

        self.assertEqual(check(result), data)
        for bad in (replace(result, raw=b"COMPLETE KIT"), replace(result, raw=data[:-1]),
                    replace(result, file_id=None), replace(result, url=DOWNLOAD + "&x=1")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                check(bad)

    def test_authenticated_relocation_keeps_identical_package(self):
        authority = records.Authority(generation=2)
        authority.profile.update(PROFILE)
        policy = authority.policy()
        repaired = authority.policy(now=records.START + 1, previous=policy)
        repaired["locations"][0]["file_id"] = "replacement-file-id"
        _, raw = authority.grant()
        seen = []

        def exchange(request, *, timeout, max_bytes):
            seen.append(request.url)
            return wire.Response(request.url, 200,
                                 (("X-Bz-File-Id", request.url.split("=", 1)[1]),), raw)

        transport = native.AnonymousReader(authority.profile, exchange)
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            staged = []
            for index, signed in enumerate((policy, repaired)):
                now = signed["approved"]
                current = enrollment.decision(authority.profile, authority.anchor,
                                              authority.publish(signed), now, home / f"cache-{index}")
                peer = object()
                session = enrollment.Exchange(Reader(home / str(index), "quince"), peer)
                request = session.request("enroll", records.PLATFORM, now)
                reply = enrollment.handoff(request, current, now, archive_checked=True,
                                           confirmed=True, allowed=True)
                intro = enrollment.Introduction(
                    native.kit_url(PROFILE["kit_origin"], signed["locations"][0]["file_id"]),
                    records.H(records.c.encode(authority.profile)), records.H(raw))
                staged.append(session.stage(reply, intro, peer, current, transport.download, now))
        self.assertEqual(staged[0].files, staged[1].files)
        self.assertEqual(seen, [PROFILE["kit_origin"] + "?fileId=quince-g2-k1",
                                PROFILE["kit_origin"] + "?fileId=replacement-file-id"])


class NativeWrites(unittest.TestCase):
    def writer(self, exchange, role="routine"):
        return native.Writer(PROFILE, BUCKET_ID, role, CREDS, exchange)

    def test_exact_role_scope_and_request_sequence(self):
        for role, name in (("routine", META_NAME), ("emergency", "stop.json")):
            exchange = Script(lambda req: auth(req, namePrefix=f"quince/{role}/g2/"), get_upload, ack)
            writer = self.writer(exchange, role)
            writer.put(name, b"example")
            requests = [item[0] for item in exchange.requests]
            self.assertEqual([(request.method, request.url) for request in requests], [
                ("GET", native.AUTHORIZE), ("POST", API + "/b2api/v2/b2_get_upload_url"),
                ("POST", UPLOAD),
            ])
            self.assertEqual(dict(requests[0].headers)["Authorization"],
                             "Basic c3ludGhldGljLWtleS1pZDpzeW50aGV0aWMtYXBwLWtleQ==")
            self.assertEqual(dict(requests[1].headers)["Authorization"], "account-token")
            self.assertEqual(json.loads(requests[1].body), {"bucketId": BUCKET_ID})
            self.assertEqual(dict(requests[2].headers)["Authorization"], "upload-token")
            self.assertEqual(dict(requests[2].headers)["X-Bz-File-Name"], f"quince/{role}/g2/{name}")
            self.assertEqual(dict(requests[2].headers)["X-Bz-Content-Sha1"], hashlib.sha1(b"example").hexdigest())
            self.assertEqual(requests[2].body, b"example")
            self.assertNotIn("upload-token", repr(requests[2]))
            self.assertNotIn("synthetic", repr(CREDS))

    def test_local_names_and_provider_grants_are_narrow(self):
        for role, name in (("routine", "stop.json"), ("emergency", META_NAME),
                           ("routine", "../g3/1.timestamp.json"), ("routine", "timestamp.json")):
            exchange = Script()
            with self.assertRaises(ValueError):
                self.writer(exchange, role).put(name, b"valid body")
            self.assertEqual(exchange.requests, [])
        for changes in ({"bucketId": "adjacent"}, {"bucketName": "wrong-bucket"},
                        {"namePrefix": None}, {"namePrefix": "quince/routine/"},
                        {"namePrefix": "quince/emergency/g2/"}, {"namePrefix": "quince/routine/g20/"},
                        {"namePrefix": "quince/routine/g2"}, {"capabilities": ["writeFiles", "listFiles"]},
                        {"capabilities": ["writeFiles", "deleteFiles"]}):
            with self.subTest(grant=changes):
                exchange = Script(lambda req: auth(req, **changes))
                with self.assertRaisesRegex(ValueError, "configured role"):
                    self.writer(exchange).put(META_NAME, b"reserved bytes")
                self.assertEqual(len(exchange.requests), 1)

    def test_upload_token_cannot_leave_its_provider_or_bucket(self):
        for url, bucket in ((UPLOAD.replace(".com", ".com.untrusted.invalid"), BUCKET_ID),
                            (UPLOAD + "?unexpected=1", BUCKET_ID), (UPLOAD, "other-bucket")):
            with self.subTest(url=url, bucket=bucket):
                exchange = Script(auth, lambda req: response(
                    req, dict(bucketId=bucket, uploadUrl=url, authorizationToken="upload-token")))
                with self.assertRaisesRegex(ValueError, "upload destination"):
                    self.writer(exchange).put(META_NAME, b"reserved bytes")
                self.assertEqual(len(exchange.requests), 2)

    def test_partial_send_and_lost_reply_are_both_uncertain(self):
        for partial in (True, False):
            with self.subTest(partial_send=partial):
                visible = {}
                data = b"reserved bytes"
                sent = []

                def interrupted(request):
                    sent.append(request.body[:1] if partial else request.body)
                    if not partial:
                        visible[META_URL] = request.body
                    raise OSError("synthetic transport detail: upload-token")

                exchange = Script(auth, get_upload, interrupted)
                with self.assertRaises(native.UncertainWrite) as error:
                    self.writer(exchange).put(META_NAME, data)
                self.assertNotIn("upload-token", str(error.exception))
                self.assertEqual(len(exchange.requests), 3)
                self.assertEqual(sent, [data[:1] if partial else data])
                reader = native.AnonymousReader(PROFILE, Script(
                    wire.Response(META_URL, 404 if partial else 200, body=visible.get(META_URL, b""))))
                self.assertEqual(reader.get(META_NAME), None if partial else data)

    def test_malformed_acknowledgment_is_uncertain(self):
        exchange = Script(auth, get_upload, lambda req: response(req, {"fileId": "upload-id"}))
        with self.assertRaises(native.UncertainWrite):
            self.writer(exchange).put(META_NAME, b"reserved bytes")
        self.assertEqual(len(exchange.requests), 3)
