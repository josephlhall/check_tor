"""Isolated reader sessions with no repository code on the caller's import path."""

import io
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from . import channel, gitpath, installed_reader, kits, local_peer, native, numbered, reader_cli
from . import contract as c
from . import records as r
from .test_kits import fixture_package


def prepare(folder, plan, ssh):
    site = folder / "rehearsal-site"
    public = site / "public"
    public.mkdir(parents=True)
    with tempfile.TemporaryDirectory() as tmp:
        repo, entry = gitpath.make_fixture(Path(tmp) / "git", "quince", "v1.0.0", ssh)
        shutil.copytree(repo / ".git", site / "repository")
    now = int(time.time())
    owner = r.Authority(signers=[entry["signer"]], now=now)
    local_peer.origins(owner)
    profile = owner.profile
    raw, grant, verified = fixture_package(owner, 1, 1, plan)
    owner._grants[1, 1] = c.decode(grant), raw
    policy = owner.policy(now, entries=[entry])
    policy["locations"][0]["platform"] = plan["platform"]
    for name, data in numbered.batch(1, owner.publish(policy)).items():
        (public / name).write_bytes(data)
    file_id = policy["locations"][0]["file_id"]
    (public / ("kit-" + file_id)).write_bytes(raw)
    trust = installed_reader.Trust("quince", r.H(c.encode(profile)), profile["git_origin"],
                                   profile["metadata_origin"], profile["stop_origin"], profile["kit_origin"])
    intro = installed_reader.PublicIntroduction(
        1, 1, r.H(raw), native.kit_url(profile["kit_origin"], file_id), r.H(verified.files["checker"]))
    return verified, trust, intro, entry, owner, policy


class ReaderCommandTests(unittest.TestCase):
    def test_linux_bootstrap_before_extraction(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "reader.pyz"
            with zipfile.ZipFile(app, "w") as archive:
                abi = f"cp{sys.version_info.major}{sys.version_info.minor}"
                archive.writestr("runtime", f"linux-{os.uname().machine}-{abi}")
                archive.writestr("__main__.py", reader_cli._MAIN)
            script = """import os, runpy, sys, zipfile
from unittest.mock import patch
sys.platform = "linux"
value = {"missing": None, "invalid": ValueError(), "error": OSError()}.get(sys.argv[2], sys.argv[2])
with patch.object(os, "confstr", side_effect=[value]), patch.object(
        zipfile.ZipFile, "extractall", side_effect=SystemExit("extraction reached")):
    runpy.run_path(sys.argv[1], run_name="__main__")
"""
            for libc in ("glibc 2.35", "missing", "invalid", "error", "glibc 2.36"):
                with self.subTest(libc=libc):
                    result = subprocess.run([sys.executable, "-ISB", "-c", script, app, libc],
                                            text=True, capture_output=True, timeout=20)
                    self.assertEqual(result.returncode, 1)
                    if libc == "glibc 2.36":
                        self.assertEqual(result.stderr.strip(), "extraction reached")
                    else:
                        self.assertEqual(result.stderr.splitlines(), [
                            "REFUSED unsupported kit libc",
                            "Compare your Linux glibc version with the current independent installation page.",
                        ])

    def test_bootstrap_flags_refuse_before_extraction(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "reader.pyz"
            with zipfile.ZipFile(app, "w") as archive:
                archive.writestr("runtime", f"linux-{os.uname().machine}-cp{sys.version_info.major}{sys.version_info.minor}")
                archive.writestr("__main__.py", reader_cli._MAIN)
            script = """import runpy, sys, zipfile
def fail(*args, **kwargs):
    raise SystemExit('extraction reached')
zipfile.ZipFile.extractall = fail
runpy.run_path(sys.argv[1], run_name='__main__')
"""
            result = subprocess.run([sys.executable, "-B", "-c", script, app], text=True,
                                    capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr.splitlines(), [
            "REFUSED run with -ISB",
            "Use the exact command and matching interpreter from the independently confirmed installation page. Keep the -ISB options.",
        ])

    def test_refusal_hints(self):
        errors = {
            "authenticated kit update required": "Run upgrade, then retry verify with a new destination.",
            "existing reader requires independent recovery": "preserve the history and get recovery help.",
            "public enrollment expired": "Retry first only if you know enrollment did not finish.",
            "public enrollment selection mismatch": "Stop if the mismatch persists or enrollment is uncertain.",
            "could not fetch the selected Git tag": "No checkout was verified.",
            "private reader directory required": "Check the reader directory ownership and permissions.",
            "invalid release version": "Use the exact release tag listed",
            "destination already exists": "Choose a destination that does not exist.",
            "checkout destination already exists": "Choose a destination that does not exist.",
            "keep checkouts outside reader state": "Choose a destination outside ~/.release-reader.",
            "approval window": "Check your clock and stop",
            "unapproved version": "does not list this version",
            "pending incident hold": "Do not run the checkout",
            "incomplete companion list": "Do not run the checkout",
            "withdrawn version": "An upgrade cannot clear a withdrawal.",
            "retired generation": "Do not run the checkout or enroll again.",
            "independent recovery required": "Do not enroll again.",
            "required history verifier unavailable": "Do not run the checkout or substitute a weaker result.",
            "git-bolt rejected history verification": "Do not run the checkout or substitute a weaker result.",
            "git-bolt rejected checkout verification": "Do not run the checkout or substitute a weaker result.",
            "ssh-keygen rejected -Y": "Do not run the checkout or substitute a weaker result.",
            "decision expired at handoff": "The approval expired before verification finished.",
        }
        for message, hint in errors.items():
            with self.subTest(message=message), patch.object(sys, "stderr", io.StringIO()) as output, \
                    patch.object(sys, "argv", ["reader.pyz", "first", "v1.0.0", "dest"]), \
                    patch.object(reader_cli, "run", side_effect=ValueError(message)):
                with self.assertRaises(SystemExit) as exit_code:
                    reader_cli.main(None)
                self.assertEqual(exit_code.exception.code, 1)
                self.assertTrue(output.getvalue().startswith("REFUSED " + message + "\n"))
                self.assertIn(hint, output.getvalue())

    def test_os_errors_do_not_expose_local_paths(self):
        with patch.object(sys, "stderr", io.StringIO()) as output, \
                patch.object(sys, "argv", ["reader.pyz", "first", "v1.0.0", "dest"]), \
                patch.object(reader_cli, "run", side_effect=OSError("/private/reader-state")):
            with self.assertRaises(SystemExit) as exit_code:
                reader_cli.main(None)
            self.assertEqual(exit_code.exception.code, 1)
        self.assertEqual(output.getvalue().splitlines(), [
            "REFUSED local reader operation failed",
            "A required local reader operation could not complete. Preserve the reader history and get help.",
        ])

    def test_help_describes_the_actual_reader_contract(self):
        with patch.object(sys, "argv", ["reader.pyz", "--help"]), \
                patch.object(sys, "stdout", io.StringIO()) as output:
            with self.assertRaises(SystemExit) as exit_code:
                reader_cli.main(None)
            self.assertEqual(exit_code.exception.code, 0)
        self.assertIn("without running it", output.getvalue())
        self.assertIn("Check the reader's fingerprint before each use.", output.getvalue())
        self.assertIn("Enroll this computer once", output.getvalue())
        self.assertRegex(output.getvalue(), r"saved\s+reader history")
        self.assertIn("No release is checked out.", output.getvalue())

    def test_wrong_runtime_before_extraction(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "reader.pyz"
            with zipfile.ZipFile(app, "w") as archive:
                archive.writestr("runtime", "unsupported")
                archive.writestr("__main__.py", reader_cli._MAIN)
            script = """import runpy, sys, zipfile
def fail(*args, **kwargs):
    raise SystemExit('extraction reached')
zipfile.ZipFile.extractall = fail
runpy.run_path(sys.argv[1], run_name='__main__')
"""
            result = subprocess.run([sys.executable, "-ISB", "-c", script, app],
                                    capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr.splitlines(), [
            "REFUSED unsupported kit runtime",
            "Compare your Python build and processor architecture with the current independent installation page.",
        ])

    def test_progress_is_tty_only(self):
        class Terminal(io.StringIO):
            def isatty(self):
                return True

        with patch.object(sys, "stderr", io.StringIO()) as redirected:
            reader_cli._progress("Checking the selected release…")
            self.assertEqual(redirected.getvalue(), "")
        with patch.object(sys, "stderr", Terminal()) as terminal:
            reader_cli._progress("Checking the selected release…")
            self.assertEqual(terminal.getvalue(), "Checking the selected release…\n")

    def test_upgrade_takes_no_checkout_arguments(self):
        with patch.object(sys, "argv", ["reader.pyz", "upgrade", "v1.0.0", "dest"]), \
                patch.object(sys, "stderr", io.StringIO()), patch.object(reader_cli, "run") as run:
            with self.assertRaises(SystemExit) as exit_code:
                reader_cli.main(None)
            self.assertEqual(exit_code.exception.code, 2)
            run.assert_not_called()

    @unittest.skipUnless(all(os.getenv(name) for name in (
        "LAB_KIT_INPUTS", "LAB_SSH_KEYGEN", "LAB_GIT_BOLT", "LAB_BOLT_SHA384",
        "LAB_LEGACY_CHECKER", "LAB_LEGACY_SHA384")),
        "requires measured SSH, kit, Bolt and legacy inputs (see INTEGRATED.md)")
    def test_history_command_with_measured_kit_and_ordinary_state(self):
        from . import bolt, bolt_rehearsal, integrated

        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        plan = kits.read_plan(os.environ["LAB_KIT_INPUTS"])
        now = int(time.time()) - 600
        with patch.object(r, "START", now):
            site = integrated.Generation(folder, "quince", 1, bolt_rehearsal.legacy_plan(plan), now)
            first = site.release()
        (folder / ".release-rehearsal").mkdir(mode=0o700)
        old = bolt_rehearsal._introduce(site, first, ".release-rehearsal")
        original = site.git.remote
        self.assertEqual(old.checkout("v1.0.0", original, folder / "old", now + 20),
                         first["releases"][0])
        activated = bolt_rehearsal._activate(site, first, plan, now + 60)
        pins = site.checkpoint(activated)
        intro = installed_reader.PublicIntroduction(
            2, 2, pins.archive_sha384, pins.url, pins.checker_sha384)
        trust = site.reader().authority.trust
        raw = (site.public / ("kit-" + site.owner.kit_id(2))).read_bytes()
        verified = kits.verify_archive(
            raw, site.reference.profile, site.anchor, c.encode(activated["kit"]),
            kits.Introduction("quince", site.platform, trust.profile_sha384, pins.archive_sha384, 2))
        app = folder / "reader.pyz"
        with self.assertRaisesRegex(ValueError, "reader introduction mismatch"):
            reader_cli.build(app, verified, trust, replace(intro, checker_sha384="0" * 96),
                             rehearsal=True)
        reader_cli.build(app, verified, trust, intro, rehearsal=True)
        with zipfile.ZipFile(app) as archive:
            self.assertTrue({"ssh", "git-bolt"}.isdisjoint(archive.namelist()))
        policy = bolt_rehearsal._release(site, "v2.0.0", now + 120)
        fixture = folder / "rehearsal-site"
        shutil.copytree(site.public, fixture / "public")
        shutil.copytree(original, fixture / "repository")

        def run(*args, home=folder):
            return subprocess.run([sys.executable, "-ISB", app, *args], cwd=folder,
                                  env=dict(HOME=str(home), PATH="/usr/bin:/bin",
                                           LAB_GIT_BOLT="/does-not-exist"),
                                  capture_output=True, text=True, timeout=120)

        # Before activation is visible, neither an upgrade nor first use
        # may silently select the original kit.
        slot = fixture / "public" / numbered.slot(2)
        slot.rename(folder / "withheld")
        fresh = folder / "new-home"
        fresh.mkdir()
        early = run("first", "v1.0.0", folder / "early", home=fresh)
        self.assertIn("missing or invalid object", early.stderr)
        self.assertNotEqual(early.returncode, 0)
        self.assertFalse((folder / "early").exists())
        self.assertIn("missing or invalid object", run("upgrade").stderr)
        (folder / "withheld").rename(slot)
        upgraded = run("upgrade")
        self.assertEqual(upgraded.returncode, 0, upgraded.stderr)
        self.assertEqual(upgraded.stdout, "TEST ONLY quince revision 2\n")
        legacy = run("verify", "v1.0.0", folder / "legacy")
        self.assertEqual(legacy.returncode, 0, legacy.stderr)
        self.assertEqual(legacy.stdout.strip(), "TEST ONLY quince v1.0.0 " + first["releases"][0]["commit"])
        (fixture / "repository").rename(folder / "original")
        shutil.copytree(site.git.remote, fixture / "repository")
        enrolled = run("first", "v2.0.0", folder / "fresh", home=fresh)
        self.assertEqual(enrolled.returncode, 0, enrolled.stderr)
        self.assertEqual(enrolled.stdout.splitlines()[-1], "TEST ONLY HISTORY quince v2.0.0 " + site.git.commit)
        result = run("verify", "v2.0.0", folder / "history")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "TEST ONLY HISTORY quince v2.0.0 " + site.git.commit)
        name = r.companion_name(policy["commitments"][0])
        (fixture / "public" / name).unlink()
        blocked = run("verify", "v2.0.0", folder / "missing")
        self.assertNotEqual(blocked.returncode, 0)
        self.assertIn("missing or changed release companion", blocked.stderr)
        self.assertFalse((folder / "missing").exists())

        # Construct an otherwise valid release that a conforming publisher
        # would refuse. The independently installed child must refuse it too.
        repo = site.git.repo
        (repo / ".gitattributes").write_text("README.md text eol=crlf\n")
        gitpath._git(repo, repo.parent, "add", ".gitattributes")
        with patch.object(bolt.Verifier, "files", return_value=None):
            bolt_rehearsal._release(site, "v3.0.0", now + 240)
        shutil.copytree(site.public, fixture / "public", dirs_exist_ok=True)
        shutil.copytree(site.git.remote, fixture / "repository", dirs_exist_ok=True)
        refused = run("verify", "v3.0.0", folder / "converted")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("checkout verification", refused.stderr)
        self.assertFalse((folder / "converted").exists())

    def test_exact_git_request(self):
        with patch.object(subprocess, "run") as call:
            reader_cli._fetch(Path("/tmp"), "https://git.example.org/source", "v1.0.0")
        args, kwargs = call.call_args
        self.assertEqual(args[0][-2:], ["https://git.example.org/source",
                                       "refs/tags/v1.0.0:refs/tags/v1.0.0"])
        self.assertIn("http.followRedirects=false", args[0])
        self.assertEqual(kwargs["env"]["GIT_ALLOW_PROTOCOL"], "https")

    @unittest.skipUnless(os.environ.get("LAB_KIT_INPUTS"), "requires measured kit inputs")
    def test_first_and_return(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        folder = Path(tmp.name)
        plan = kits.read_plan(os.environ["LAB_KIT_INPUTS"])
        ssh = folder / "ssh"
        ssh.write_bytes(kits._measured(plan["inputs"]["ssh"]))
        ssh.chmod(0o700)
        verified, trust, intro, entry, owner, policy = prepare(folder, plan, ssh)
        app = folder / "reader.pyz"
        with self.assertRaisesRegex(ValueError, "source mode"):
            reader_cli.build(app, verified, trust, intro)
        with self.assertRaisesRegex(ValueError, "archive pin"):
            reader_cli.build(app, verified, trust, replace(intro, archive_sha384="0" * 96),
                             rehearsal=True)
        authority = installed_reader.Authority(verified.files["profile.json"],
                                             verified.files["root.json"], trust)
        with patch.object(channel, "https", side_effect=OSError) as exchange:
            direct = installed_reader._Channels(authority, None)
            with self.assertRaises(OSError):
                direct.native.notice()
            self.assertEqual(exchange.call_args.args[0].url, trust.stop_origin + "/stop.json")
        digest = reader_cli.build(app, verified, trust, intro, rehearsal=True)
        self.assertEqual(r.H(app.read_bytes()), digest)

        def check(action, name, *, version="v1.0.0", refusal=None):
            dest = folder / name
            args = [] if action == "upgrade" else [version, dest]
            result = subprocess.run([sys.executable, "-ISB", app, action, *args],
                                    cwd=folder, env=dict(HOME=str(folder), PATH="/usr/bin:/bin"),
                                    capture_output=True, text=True, timeout=120)
            if refusal:
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("REFUSED " + refusal, result.stderr)
                self.assertFalse(dest.exists())
                if refusal == "authenticated kit update required":
                    self.assertIn("Run upgrade", result.stderr)
            elif action == "upgrade":
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), "TEST ONLY quince revision 2")
            else:
                self.assertEqual(result.returncode, 0, result.stderr)
                lines = ["TEST ONLY quince v1.0.0 " + entry["commit"]]
                if action == "first":
                    lines.insert(0, "Enrolled. Use verify for subsequent checkouts.")
                self.assertEqual(result.stdout.splitlines(), lines)
                self.assertEqual(result.stderr, "")
                self.assertEqual((dest / ".git/HEAD").read_text().strip(), entry["commit"])
                self.assertEqual((dest / "README.md").read_text(), "# Synthetic project quince\n")

        check("first", "one")
        check("first", "duplicate", refusal="existing reader requires independent recovery")
        check("verify", "wrong", version="v2.0.0", refusal="unapproved version")
        check("verify", "two")
        notice = folder / "rehearsal-site/public/stop.json"
        raw, grant, _ = fixture_package(owner, 2, 2, plan)
        owner._grants[2, 2] = c.decode(grant), raw
        change = owner.policy(int(time.time()), policy, k=2, minimum=2)
        change["locations"][0]["platform"] = plan["platform"]
        for name, data in numbered.batch(2, owner.publish(change)).items():
            (notice.parent / name).write_bytes(data)
        check("verify", "blocked", refusal="authenticated kit update required")
        package = notice.parent / ("kit-" + change["locations"][0]["file_id"])
        check("upgrade", "unavailable", refusal="Native read unavailable")
        check("verify", "still-blocked", refusal="authenticated kit update required")
        package.write_bytes(raw)
        check("upgrade", "update")
        check("upgrade", "repeat")
        check("verify", "updated")
        notice.write_bytes(owner.stop)
        check("verify", "three", refusal="retired generation")
        notice.unlink()
        check("upgrade", "retired", refusal="retired generation")
        check("verify", "four", refusal="retired generation")
