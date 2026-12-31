"""Exercise the fixed-key transport without network access or real credentials."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from release_history import delivery, r2


class R2TransportTests(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.call = Mock()
        self.store = r2.R2("a"*32, "fixture-history", "b"*32, "d"*64, folder, run=self.call)

    @staticmethod
    def reply(status=200, body=b"", headers=b'ETag: "opaque"\r\n'):
        return subprocess.CompletedProcess((), 0,
            f"HTTP/1.1 {status} Sample\r\n".encode() + headers + b"\r\n" + body)

    def test_exact_read_and_confirmed_absence(self):
        self.call.side_effect = [
            self.reply(200, b"ok"),
            self.reply(404, b"<Error><Code>NoSuchKey</Code></Error>", b""),
            self.reply(404, b"<Error><Code>NoSuchBucket</Code></Error>", b""),
            self.reply(403, b"<Error><Code>AccessDenied</Code></Error>", b""),
        ]
        self.assertEqual(self.store.read(delivery.KEY, delivery.MAX_PAGE), ('"opaque"', b"ok"))
        self.assertIsNone(self.store.read(delivery.KEY, delivery.MAX_PAGE))
        for _ in range(2):
            with self.assertRaises(ValueError):
                self.store.read(delivery.KEY, delivery.MAX_PAGE)
        args, kw = self.call.call_args
        # Some curl versions refuse SigV4 combined with path-as-is.
        self.assertNotIn("--path-as-is", args[0])
        self.assertIn("--aws-sigv4", args[0])
        self.assertEqual(args[0][-1], self.store.url)
        self.assertNotIn("d"*64, repr(args))
        self.assertIn(b"d"*64, kw["input"])
        self.assertEqual(kw["env"], {"LC_ALL":"C"})

    def test_exact_conditional_body_signed_and_passed_by_fd(self):
        def call(argv, **kwargs):
            self.assertNotIn("--path-as-is", argv)
            value = argv[argv.index("--data-binary") + 1]
            (fd,) = kwargs["pass_fds"]
            self.assertEqual(value, f"@/dev/fd/{fd}")
            self.assertEqual(os.read(fd, 100), b"<p>dummy</p>")
            self.assertIn('If-Match: "old"', argv)
            self.assertTrue(any(k.startswith("x-amz-content-sha256:") for k in argv))
            self.assertNotIn("<p>dummy</p>", argv)
            self.assertEqual(argv[argv.index("--retry")+1], "0")
            return self.reply()
        self.call.side_effect = call
        self.assertEqual(self.store.put(delivery.KEY,b"<p>dummy</p>",("If-Match",'"old"')), '"opaque"')
        self.call.assert_called_once()

    def test_no_replays_and_refuses_ambiguous_responses(self):
        for value in (self.reply(412), self.reply(303), self.reply(200, headers=b'ETag: W/"weak"\r\n'),
                      subprocess.TimeoutExpired("synthetic",8)):
            self.call.reset_mock()
            self.call.side_effect = lambda *a, **k: (_ for _ in ()).throw(value) if isinstance(value, Exception) else value
            with self.assertRaises((OSError, ValueError)):
                self.store.put(delivery.KEY, b"dummy", ("If-None-Match","*"))
            self.call.assert_called_once()
        for response in (self.reply(200, b"x"*11), self.reply(200, headers=b'ETag: "a"\r\nETag: "b"\r\n'),
                         self.reply(200, headers=b'ETag: "a"\r\nContent-Encoding: gzip\r\n')):
            self.call.side_effect = None
            self.call.return_value = response
            with self.assertRaises(ValueError):
                self.store.read(delivery.KEY,10)

    @patch.object(r2.subprocess, "run")
    def test_curl_byte_limit_version_floor(self, run):
        for version in (b"curl 8.3.0", b"unavailable", b"curl 8.4.0", b"curl 9.0.0"):
            run.return_value = subprocess.CompletedProcess((), 0, version)
            if version in (b"curl 8.3.0", b"unavailable"):
                with self.assertRaises(ValueError):
                    r2.runtime_checked()
            else:
                r2.runtime_checked()

    def test_paths_and_conditions_cannot_drift(self):
        for k, cond in (("other.html", ("If-None-Match","*")), (delivery.KEY,("If-Match","*")),
                        (delivery.KEY,("Unrelated","none")), (delivery.KEY,("If-Match",'"bad\nheader"'))):
            with self.assertRaises(ValueError):
                self.store.put(k, b"dummy", cond)
        self.call.assert_not_called()
