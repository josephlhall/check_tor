"""Offline forced-command and shared observer-state controls."""

import sys
import tempfile
import unittest
from pathlib import Path

from . import channel, local_peer, numbered, observer
from . import contract as c
from . import records as r


class Process(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        a = self.a = r.Authority()
        local_peer.origins(a)
        self.first = a.policy()
        local_peer.configure(self.home, a.profile, a.anchor, self.first["kit"])
        self.public = self.home / "public"
        for name, raw in numbered.batch(1, a.publish(self.first)).items():
            (self.public / name).write_bytes(raw)
        self.peer = observer.Peer("independent")
        self.call = local_peer.Child(self.home, self.peer)
        self.gate = observer.Gate(self.home / "gate", a.profile, self.peer)
        self.want = 1, r.H(c.encode(self.first)), self.first["expires"]

    def test_process_exchange_and_restart(self):
        request = self.gate.issue(r.START)
        reply = self.call(request, r.START)
        self.gate.accept(reply, r.START, self.want)
        for copy in (reply, reply.raw, observer.Reply(observer.Peer(self.peer.name), reply.raw)):
            self.gate.issue(r.START)
            with self.assertRaises(ValueError):
                self.gate.accept(copy, r.START, self.want)
        stale = self.call(self.gate.issue(r.START), r.START)
        with self.assertRaises(ValueError):
            self.gate.accept(stale, r.START + 120, self.want)
        current = self.call(self.gate.issue(r.START + 120), r.START + 120)
        restarted = observer.Gate(self.home / "gate", self.a.profile, self.peer)
        with self.assertRaises(ValueError):
            restarted.accept(current, r.START + 120, self.want)

    def test_no_request_extension_or_shell(self):
        raw = self.gate.issue(r.START)
        for name in ("destination", "program", "policy", "token"):
            with self.assertRaises(ValueError):
                self.call(c.encode(c.decode(raw) | {name: "ignored"}), r.START)
        ssh = channel.SSH(self.peer, self.gate.scope, "peer.invalid", "observer", Path("/key"), Path("/pins"))
        self.assertEqual(ssh.command()[-2:], ["peer.invalid", "observe-v1"])
        self.assertIn("-oStrictHostKeyChecking=yes", ssh.command())
        from dataclasses import replace
        self.assertEqual(replace(ssh, host="2001:db8::1").command()[-2], "2001:db8::1")
        with self.assertRaises(ValueError):
            replace(ssh, host="2001:db8::1%eth0").command()
        for source, error in (("import time; time.sleep(5)", TimeoutError),
                              ("print('x'*8193)", ValueError)):
            with self.assertRaises(error):
                channel._exchange([sys.executable, "-I", "-c", source], raw, 0.5)

    def test_shared_state_and_latched_stop(self):
        service = local_peer.service(self.home)
        self.assertEqual(service.scheduled(r.START, lambda result: result.decision), self.want)
        (self.public / "stop.json").write_bytes(self.a.stop)
        (self.public / "dns-0").write_text("offline")
        (self.public / numbered.slot(1)).unlink()
        reply = self.call(self.gate.issue(r.START), r.START)
        with self.assertRaisesRegex(ValueError, "withdrawal"):
            self.gate.accept(reply, r.START, self.want)
        self.assertIsNotNone(self.gate.incident())
        (self.public / "stop.json").unlink()
        (self.public / "dns-0").unlink()
        (self.public / numbered.slot(1)).write_bytes(self.a.publish(self.first)["timestamp.json"])
        self.assertTrue(local_peer.service(self.home).scheduled(r.START, lambda result: result.withdrawal))
        self.assertIsNone(c.decode(self.call(self.gate.issue(r.START), r.START).raw)["revision"])

    def test_malformed_timestamp_cannot_skip_final_stop_check(self):
        import json

        service = local_peer.service(self.home)
        path = self.public / numbered.slot(1)
        timestamp = json.loads(path.read_bytes())
        timestamp["signed"]["expires"] = "invalid"
        path.write_bytes(c.encode(timestamp))
        read = service.source.get

        def during(name):
            if name == numbered.slot(1):
                (self.public / "stop.json").write_bytes(self.a.stop)
            return read(name)

        service.source.get = during
        result = service.scheduled(r.START, lambda result: result)
        self.assertIsNone(result.policy)
        self.assertTrue(result.withdrawal)
        self.assertEqual(result.stop_sha384, r.H(self.a.stop))

    def test_new_gate_learns_withheld_stop_and_reversed_hold_after_restart(self):
        digest = r.H(self.a.stop)
        (self.public / "stop.json").write_bytes(self.a.stop)
        (self.public / "dns-1").write_text(digest)
        local_peer.service(self.home).scheduled(r.START, lambda result: result)
        (self.public / "stop.json").unlink()
        (self.public / "dns-1").unlink()
        reply = self.call(self.gate.issue(r.START), r.START)
        with self.assertRaisesRegex(ValueError, "withdrawal"):
            self.gate.accept(reply, r.START, self.want)
        self.assertEqual(self.gate.incident()["stop_sha384"], digest)
        self.assertEqual(self.gate.incident()["dns_sha384"], [None, digest])

    def test_changed_application_cannot_confirm_measured_kit(self):
        from unittest.mock import patch
        with patch("release_lab.watch.service_measurement", return_value="different"):
            actual = local_peer.service(self.home).scheduled(r.START, lambda result: result)
        self.assertIsNone(actual.policy)
        self.assertEqual(actual.error, "observer application changed")

    def test_rollback_overlap_and_incompatible_installation(self):
        service = local_peer.service(self.home)
        state = self.home / "state" / "observation.json"
        old = state.read_bytes()
        with service._locked(), self.assertRaises(BlockingIOError):
            service.scheduled(r.START, lambda result: result)
        (self.home / "config/verifier/checker").write_bytes(b"different")
        result = service.scheduled(r.START, lambda result: result)
        self.assertEqual(result.deadline, self.first["expires"])
        self.assertIsNone(result.policy)
        self.assertEqual(c.decode(state.read_bytes())["policy"], self.first)
        state.write_bytes(old)
        with self.assertRaisesRegex(ValueError, "uncertain"):
            service.scheduled(r.START, lambda result: result)

    def cut(self, folder, target, when):
        """Simulate a hard exit without running any cleanup or unwinding locks."""
        import subprocess

        source = """
import os, sys
from pathlib import Path
from release_lab import journal, local_peer, records

service = local_peer.service(Path(sys.argv[1]))
target, when = sys.argv[2:]
real = journal.replace
def write(path, raw, **kwargs):
    match = kwargs.get("staging") == service.home and path.name.startswith(target)
    if match and when == "before":
        os._exit(71)
    real(path, raw, **kwargs)
    if match and when == "after":
        os._exit(71)
journal.replace = write
if when == "read":
    service.incidents.read_incidents = lambda: os._exit(71)
service.scheduled(records.START + 1, lambda result: result)
"""
        child = subprocess.run([sys.executable, "-B", "-c", source, folder, target, when],
                               cwd=Path(__file__).resolve().parent.parent, timeout=15)
        self.assertEqual(child.returncode, 71)

    def test_network_exit_preserves_clock_and_allows_fresh_observation(self):
        service = local_peer.service(self.home)
        service.scheduled(r.START, lambda result: result)
        self.cut(self.home, "", "read")
        old = local_peer.service(self.home).scheduled(r.START, lambda result: result)
        self.assertTrue(old.regressed)
        self.assertIsNone(old.policy)
        now = r.START + 2
        self.gate.accept(self.call(self.gate.issue(now), now), now, self.want)

    def test_redo_clock_incidents_and_partial_tuf_after_process_exit(self):
        import shutil

        for target in ("observation.json", "stop-candidate-", "stop-v2-", "holds-",
                       "anchor.sha256", "1.root.json", "timestamp.json", "snapshot.json", "targets.json"):
            for when in ("before", "after"):
                with self.subTest(target=target, when=when):
                    folder = self.home / (target + when)
                    folder.mkdir()
                    for name in ("config", "state", "public"):
                        shutil.copytree(self.home / name, folder / name, symlinks=True)
                    stop = folder / "public/stop.json"
                    hold = folder / "public/dns-0"
                    if target.startswith("stop"):
                        stop.write_bytes(self.a.stop)
                    if target == "holds-":
                        hold.write_text(r.H(self.a.stop))
                    self.cut(folder, target, when)
                    stop.unlink(missing_ok=True)
                    hold.unlink(missing_ok=True)
                    for offset in (2, 3):
                        result = local_peer.service(folder).scheduled(r.START + offset, lambda x: x)
                        if target.startswith(("stop", "holds")):
                            self.assertTrue(result.withdrawal)
                            self.assertIsNone(result.policy)
                        else:
                            self.assertEqual(result.decision, self.want)

    def test_partial_write_does_not_authorize_other_changes_or_known_restore(self):
        self.cut(self.home, "timestamp.json", "before")
        state = self.home / "state"
        saved = (state / "observation.json").read_bytes()
        for path in (state / "uncertain", state / "observation.json"):
            path.write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError, "uncertain"):
                local_peer.service(self.home).scheduled(r.START + 2, lambda x: x)
            path.unlink()
        (state / "observation.json").write_bytes(saved)
        self.assertEqual(local_peer.service(self.home).scheduled(r.START + 2, lambda x: x.decision),
                         self.want)

    def test_staged_service_has_no_fixture_dependency_or_raw_diagnostics(self):
        import shutil
        import subprocess

        from . import watch

        package = self.home / "release_lab"
        package.mkdir()
        for name in watch.SERVICE_FILES:
            shutil.copyfile(Path(watch.__file__).parent / name, package / name)
        # The exact staged package starts with the normal isolated entry point.
        # Replace only the transport and config locations with the lab fixture.
        start = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from release_lab import watch
watch.CONFIG = Path(sys.argv[1]) / 'config'
watch.STATE = Path(sys.argv[1]) / 'state'
def fail(*args, **kwargs):
    raise RuntimeError('private URL must never be logged')
service = watch.Service
watch.Service = lambda config, home: service(config, home, fail)
sys.argv = ['watch', sys.argv[2]]
raise SystemExit(watch.main())
"""
        def invoke(mode, expected):
            result = subprocess.run([sys.executable, "-IB", "-c", start, self.home, mode],
                                    input=b"", capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(result.stderr, expected)

        invoke("scheduled", b"observer-failed\n")
        invoke("observe-v1", b"")
        (package / "test_extra.py").touch()
        invoke("scheduled", b"observer-config\n")
