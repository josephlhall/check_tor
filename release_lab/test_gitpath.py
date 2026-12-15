"""Disposable Git/SSH rejection cases for the offline release rehearsal."""

import base64
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from release_lab import gitpath


class GitVerification(unittest.TestCase):
    def setUp(self):
        verifier = os.environ.get("LAB_SSH_KEYGEN")
        if not verifier:
            self.skipTest("set LAB_SSH_KEYGEN to an authenticated hybrid-capable ssh-keygen")
        self.ssh = Path(verifier).absolute()
        self.work = tempfile.TemporaryDirectory(prefix="ct92-git-", dir="/tmp")
        self.addCleanup(self.work.cleanup)
        self.top = Path(self.work.name)
        self.home = self.top / "fixture"
        self.project, self.version = "example-project", "v1.0.0"
        self.repo, self.entry = gitpath.make_fixture(self.home, self.project, self.version, self.ssh)
        self.dest = self.top / "verified"

    @property
    def ref(self):
        return "refs/tags/" + self.version

    def fixture_git(self, *args, data=None, env=None):
        shell_env = {
            "HOME": str(self.top),
            "PATH": "/usr/bin:/bin",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_NO_REPLACE_OBJECTS": "1",
            "LC_ALL": "C",
            **(env or {}),
        }
        return subprocess.run(
            ["/usr/bin/git", "-c", "user.name=Fixture", "-c",
             "user.email=fixture@example.invalid", *args],
            cwd=self.repo, env=shell_env, input=data,
            check=True, capture_output=True, timeout=30,
        ).stdout

    def oid(self, ref):
        return self.fixture_git("rev-parse", ref).decode("ascii").strip()

    def make_tag(self, key=None, project=None, name=None, *, backdate=False):
        key = key or self.home / "disposable"
        name = name or self.version
        project = project or self.project
        self.fixture_git("-c", "gpg.format=ssh", "-c", f"gpg.ssh.program={self.ssh}",
                         "-c", f"user.signingKey={key}", "tag", "-f", "-s",
                         "-m", f"Release {project} {name}", name,
                         env={"GIT_COMMITTER_DATE": "2001-01-01T00:00:00Z"} if backdate else None)
        return self.oid(f"refs/tags/{name}")

    def read_tag(self):
        return self.fixture_git("cat-file", "tag", self.ref)

    def write_tag(self, raw):
        oid = self.fixture_git("hash-object", "-w", "--literally", "-t", "tag", "--stdin",
                               data=raw).decode("ascii").strip()
        # The fixture tools intentionally construct several invalid objects.
        # Git update-ref itself may refuse a malformed tag header.
        (self.repo / ".git" / self.ref).write_text(oid + "\n", encoding="ascii")
        return oid

    def new_key(self, kind):
        key = self.top / kind
        gitpath._command(self.ssh, ["-q", "-t", kind, "-N", "", "-f", key], self.top, self.top)
        return key

    def allow(self, entry=None, **kwargs):
        gitpath.checkout(self.repo, self.dest, self.project, entry or self.entry, self.ssh, **kwargs)
        self.assertEqual((self.dest / ".git" / "HEAD").read_text().strip(),
                         (entry or self.entry)["commit"])
        self.assertTrue((self.dest / "README.md").is_file())

    def reject(self, entry=None, *, reason=None, **kwargs):
        with self.assertRaisesRegex(gitpath.GitRejected, reason or ".+"):
            gitpath.checkout(self.repo, self.dest, self.project, entry or self.entry,
                             self.ssh, **kwargs)
        self.assertFalse(self.dest.exists())

    def test_project_must_start_with_a_letter(self):
        with self.assertRaisesRegex(gitpath.GitRejected, "invalid project"):
            gitpath.checkout(self.repo, self.dest, "1project", self.entry, self.ssh)
        self.assertFalse(self.dest.exists())
        self.allow()

    def test_positive_and_packed_only(self):
        self.fixture_git("gc", "--prune=now")
        self.assertFalse((self.repo / ".git" / self.ref).exists())
        self.allow()

    def test_unsigned_and_lightweight(self):
        self.fixture_git("tag", "-f", "-a", "-m",
                         f"Release {self.project} {self.version}", self.version)
        self.reject({**self.entry, "tag": self.oid(self.ref)}, reason="signature format")
        self.fixture_git("tag", "-f", self.version)
        self.reject({**self.entry, "tag": self.oid(self.ref)}, reason="annotated")

    def test_unauthorized_hybrid(self):
        oid = self.make_tag(key=self.new_key("mldsa44-ed25519"))
        self.reject({**self.entry, "tag": oid}, reason="ssh-keygen rejected -Y")

    def test_classical_ssh_signature(self):
        oid = self.make_tag(key=self.new_key("ed25519"))
        self.reject({**self.entry, "tag": oid}, reason="ssh-keygen rejected -Y")

    def test_corrupted_hybrid_components(self):
        raw = self.read_tag()
        signed, _, tail = raw.partition(gitpath._BEGIN)
        encoded, _, _ = tail.partition(gitpath._END)
        decoded = base64.b64decode(encoded)
        # SSHSIG ends in the SSH signature blob. Its final string is the
        # composite signature of 2420 ML-DSA-44 and 64 Ed25519 bytes.
        for index in (-2484, -1):
            with self.subTest(index=index):
                changed = bytearray(decoded)
                changed[index] ^= 1
                encoded = base64.encodebytes(changed)
                oid = self.write_tag(signed + gitpath._BEGIN + encoded + gitpath._END)
                self.reject({**self.entry, "tag": oid}, reason="ssh-keygen rejected -Y")

    def test_wrong_signed_project_even_with_same_key(self):
        wrong = self.make_tag(project="second-project")
        self.reject({**self.entry, "tag": wrong}, reason="wrong project")

    def test_wrong_embedded_version(self):
        wrong = self.make_tag(name="v1.0.1")
        self.fixture_git("update-ref", self.ref, wrong)
        self.reject({**self.entry, "tag": wrong}, reason="signed tag headers")

    def test_wrong_approved_commit(self):
        self.fixture_git("commit", "--allow-empty", "-m", "A different commit")
        self.reject({**self.entry, "commit": self.oid("HEAD")}, reason="signed tag headers")

    def test_replacement_tag_same_commit_with_backdated_signature(self):
        new = self.make_tag(backdate=True)
        self.assertNotEqual(new, self.entry["tag"])
        self.reject(reason="differs from approval")
        self.allow({**self.entry, "tag": new})

    def test_branch_refs_and_replace_objects_have_no_effect(self):
        self.fixture_git("commit", "--allow-empty", "-m", "Wrong branch")
        self.fixture_git("branch", self.version)
        self.fixture_git("replace", self.entry["commit"], self.oid("HEAD"))
        self.allow()

    def test_reference_swap_after_resolution(self):
        self.fixture_git("commit", "--allow-empty", "-m", "Later unapproved checkout")
        original = gitpath._git

        def read_and_move(repo, home, *args, **kwargs):
            result = original(repo, home, *args, **kwargs)
            if args == ("rev-parse", "--verify", self.ref):
                self.fixture_git("update-ref", self.ref, self.oid("HEAD"))
            return result

        with mock.patch.object(gitpath, "_git", side_effect=read_and_move):
            self.allow()
        self.assertNotEqual(self.oid(self.ref), self.entry["tag"])

    def test_existing_and_dirty_destination(self):
        self.dest.mkdir()
        (self.dest / "existing").write_text("preserve this")
        with self.assertRaisesRegex(gitpath.GitRejected, "already exists"):
            self.allow()
        (self.dest / "existing").unlink()
        self.dest.rmdir()
        original = gitpath._git

        def add_untracked(repo, home, *args, **kwargs):
            result = original(repo, home, *args, **kwargs)
            if args[0] == "checkout":
                (repo / "untracked").touch()
            return result

        with mock.patch.object(gitpath, "_git", side_effect=add_untracked):
            self.reject(reason="dirty")

    def test_untrusted_source_configuration_is_ignored(self):
        self.fixture_git("config", "core.fsmonitor", "/invalid/fixture-only-monitor")
        hooks = self.top / "fixture-hooks"
        hooks.mkdir()
        sentinel = self.top / "hook-was-called"
        # Benign instrumentation for the disposable source configuration.
        hook = hooks / "post-checkout"
        hook.write_text(f"#!/bin/sh\n/usr/bin/touch '{sentinel}'\n", encoding="ascii")
        hook.chmod(0o700)
        self.fixture_git("config", "core.hooksPath", str(hooks))
        invalid_home = self.top / "foreign-home"
        invalid_home.mkdir()
        (invalid_home / ".gitconfig").write_text("[init]\n templateDir = /not/used\n")
        with mock.patch.dict(os.environ, {
            "HOME": str(invalid_home),
            "GIT_DIR": "/invalid/fixture-only-repository",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.fsmonitor",
            "GIT_CONFIG_VALUE_0": "/invalid/fixture-only-monitor",
        }):
            self.allow()
        self.assertFalse(sentinel.exists())

    def test_missing_duplicate_or_malformed_headers(self):
        raw = self.read_tag()
        headers, body = raw.split(b"\n\n", 1)
        lines = headers.split(b"\n")
        for corrupted in (lines[:1] + lines[2:], lines + lines[2:3],
                          [b"object invalid"] + lines[1:], lines + [b" extra"]):
            with self.subTest(headers=corrupted):
                oid = self.write_tag(b"\n".join(corrupted) + b"\n\n" + body)
                # fsck may reject malformed object headers before the reader.
                self.reject({**self.entry, "tag": oid})

    def test_noncommit_and_nested_tags(self):
        self.fixture_git("tag", "-a", "-m", "Nested", "nested", self.ref)
        self.fixture_git("update-ref", self.ref, self.oid("refs/tags/nested"))
        self.reject({**self.entry, "tag": self.oid(self.ref)}, reason="signed tag headers")
        tree = self.oid("HEAD^{tree}")
        self.fixture_git("tag", "-f", "-a", "-m", "Tree", self.version, tree)
        self.reject({**self.entry, "tag": self.oid(self.ref), "commit": tree},
                    reason="must be a commit")

    def test_unavailable_tool_and_missing_revocation_input(self):
        with self.assertRaisesRegex(gitpath.GitRejected, "trusted tool"):
            gitpath.checkout(self.repo, self.dest, self.project, self.entry, self.top / "missing")
        self.assertFalse(self.dest.exists())
        self.reject(revocation=(self.top / "absent", "0" * 64))

    def test_stock_ssh_keygen_without_hybrid_support(self):
        stock = Path("/usr/bin/ssh-keygen")
        if not stock.is_file():
            self.skipTest("system ssh-keygen unavailable")
        control = self.top / "stock-control"
        try:
            gitpath._command(stock, ["-q", "-t", "mldsa44-ed25519", "-N", "", "-f", control],
                             self.top, self.top)
            supported = control.with_suffix(".pub").read_text().split()[0] == gitpath._HYBRID
        except gitpath.GitRejected:
            supported = False
        if not supported:
            with self.assertRaises(gitpath.GitRejected):
                gitpath.checkout(self.repo, self.dest, self.project, self.entry, stock)
            self.assertFalse(self.dest.exists())
        else:
            gitpath.checkout(self.repo, self.dest, self.project, self.entry, stock)

    def test_signing_requires_the_reviewed_commit_and_key_when_supplied(self):
        repo, commit, signer = gitpath.prepare_fixture(self.top / "unsigned", self.project,
                                                        self.version, self.ssh)
        for inputs in ({"expected_commit": "0" * 40}, {"expected_signer": "other"}):
            with self.assertRaisesRegex(gitpath.GitRejected, "reviewed .* changed"):
                gitpath.sign_fixture(repo, self.project, self.version, self.ssh, **inputs)
            self.assertFalse((repo / ".git" / self.ref).exists())
        entry = gitpath.sign_fixture(repo, self.project, self.version, self.ssh,
                                     expected_commit=commit, expected_signer=signer)
        self.assertEqual(entry["commit"], commit)
        self.assertEqual(entry["signer"], signer)

    def test_authenticated_revocation_list(self):
        krl = self.top / "revoked.krl"
        args = ["-q", "-k", "-f", krl]
        gitpath._command(self.ssh, [*args, self.home / "disposable.pub"], self.top, self.top)
        digest = hashlib.sha256(krl.read_bytes()).hexdigest()
        self.reject(revocation=(krl, "0" * 64), reason="digest")
        self.reject(revocation=(krl, digest), reason="ssh-keygen rejected -Y")
        krl.unlink()
        other = self.new_key("ed25519")
        gitpath._command(self.ssh, [*args, other.with_suffix(".pub")], self.top, self.top)
        self.allow(revocation=(krl, hashlib.sha256(krl.read_bytes()).hexdigest()))

    def gnupg(self, name):
        tool = shutil.which(name)
        if not tool:
            self.skipTest(f"{name} is unavailable for the signed alternate-format control")
        return tool

    def gpg_home(self):
        env = {"GNUPGHOME": str(self.top / "gnupg"), "HOME": str(self.top),
               "PATH": "/usr/bin:/bin", "LC_ALL": "C"}
        Path(env["GNUPGHOME"]).mkdir(mode=0o700)
        gpgconf = self.gnupg("gpgconf")
        self.addCleanup(lambda: subprocess.run(
            [gpgconf, "--kill", "all"], env=env, check=False, capture_output=True, timeout=30
        ))
        return env

    def test_trusted_openpgp_is_rejected(self):
        gpg = self.gnupg("gpg")
        env = self.gpg_home()
        uid = "Fixture <fixture@example.invalid>"
        subprocess.run(
            [gpg, "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
             "--quick-generate-key", uid, "ed25519", "sign", "1d"],
            env=env, check=True, capture_output=True, timeout=30,
        )
        fmt = ("-c", "gpg.format=openpgp", "-c", f"gpg.openpgp.program={gpg}")
        self.fixture_git(*fmt, "tag", "-f", "-s", "-u", "fixture@example.invalid",
                         "-m", f"Release {self.project} {self.version}", self.version, env=env)
        self.fixture_git(*fmt, "-c", "gpg.minTrustLevel=fully", "verify-tag", self.ref, env=env)
        self.reject({**self.entry, "tag": self.oid(self.ref)}, reason="signature format")

    def test_trusted_x509_is_rejected(self):
        gpgsm, openssl = self.gnupg("gpgsm"), self.gnupg("openssl")
        env = self.gpg_home()

        def openssl_call(*args, data=None):
            return subprocess.run(
                [openssl, *map(str, args)], input=data, check=True, capture_output=True, timeout=30,
            ).stdout

        key, cert = self.top / "cms-key", self.top / "cms-cert"
        openssl_call("req", "-new", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
                     "-keyout", key, "-out", cert, "-subj", "/CN=Fixture",
                     "-addext", "keyUsage=digitalSignature,keyCertSign")
        fingerprint = openssl_call("x509", "-in", cert, "-noout", "-fingerprint", "-sha1")
        trustlist = Path(env["GNUPGHOME"]) / "trustlist.txt"
        trustlist.write_bytes(fingerprint.split(b"=", 1)[1].strip() + b" S\n")
        subprocess.run([gpgsm, "--batch", "--import", str(cert)], env=env, check=True,
                       capture_output=True, timeout=30)
        self.fixture_git("tag", "-f", "-a", "-m",
                         f"Release {self.project} {self.version}", self.version)
        raw = self.read_tag()
        signature = openssl_call("cms", "-sign", "-binary", "-md", "sha256",
                                 "-signer", cert, "-inkey", key, "-outform", "DER", data=raw)
        armor = b"-----BEGIN SIGNED MESSAGE-----\n" + base64.encodebytes(signature)
        oid = self.write_tag(raw + armor + b"-----END SIGNED MESSAGE-----\n")
        self.fixture_git("-c", "gpg.format=x509", "-c", f"gpg.x509.program={gpgsm}",
                         "-c", "gpg.minTrustLevel=fully", "verify-tag", self.ref, env=env)
        self.reject({**self.entry, "tag": oid}, reason="signature format")
