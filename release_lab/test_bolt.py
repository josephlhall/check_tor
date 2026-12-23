"""Offline Bolt controls. Only disposable Git objects and signing keys are used."""

import base64
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from . import bolt
from . import contract as c
from . import gitpath as g
from . import records


def _tool(case, variable):
    value = os.environ.get(variable)
    if not value:
        case.skipTest(f"set {variable} to the absolute path of the reviewed tool")
    path = Path(value)
    case.assertTrue(path.is_absolute(), variable)
    return path


class Companion(unittest.TestCase):
    def setUp(self):
        self.ssh = _tool(self, "LAB_SSH_KEYGEN")
        work = tempfile.TemporaryDirectory(prefix="ct93-companion-")
        self.addCleanup(work.cleanup)
        self.home = Path(work.name) / "fixture"
        self.repo, self.entry = g.make_fixture(self.home, "quince", "v1.0.0", self.ssh)
        self.key = self.home / "disposable"
        self.profile = dict(project="quince", git_origin="https://git.example.invalid/source",
                            signers=[self.entry["signer"]])
        self.digest = "0" * 51 + "h"

    def sign(self):
        return bolt.sign(self.profile, self.entry, self.digest, self.ssh, self.key)

    def verify(self, raw, *, profile=None, entry=None):
        return bolt.verify(profile or self.profile, entry or self.entry, raw, self.ssh)

    def resign(self, body, *, namespace=bolt._NAMESPACE, key=None):
        armor = g._command(self.ssh, ["-Y", "sign", "-f", key or self.key, "-n", namespace],
                           self.home, self.home, data=c.encode(body))
        signature = armor[len(g._BEGIN):-len(g._END)].replace(b"\n", b"").decode("ascii")
        return c.encode(dict(body=body, signature=signature))

    def test_reference_and_binding(self):
        raw = self.sign()
        self.assertEqual(bolt.reference(raw), dict(sha384=records.H(raw), size=len(raw)))
        self.assertEqual(self.verify(raw), self.digest)
        for key, value in (("version", "v1.0.1"), ("tag", "f" * 40), ("commit", "f" * 40)):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "differs from approved"):
                self.verify(raw, entry=dict(self.entry, **{key: value}))
        for altered_profile in (
            dict(self.profile, project="medlar"),
            dict(self.profile, git_origin="https://another.example.invalid/source"),
        ):
            with self.assertRaisesRegex(ValueError, "differs from approved"):
                self.verify(raw, profile=altered_profile)

    def test_tamper_wrong_key_and_namespace(self):
        obj = c.decode(self.sign())
        body = dict(obj["body"], digest="f" * 51 + "1")
        self.assertEqual(self.verify(self.resign(body)), body["digest"])
        other = self.home / "second-key"
        g._command(self.ssh, ["-q", "-t", "mldsa44-ed25519", "-N", "", "-f", other],
                   self.home, self.home)
        for raw in (c.encode(dict(obj, body=body)), self.resign(body, key=other),
                    self.resign(body, namespace="git")):
            with self.assertRaisesRegex(ValueError, "rejected -Y"):
                self.verify(raw)
        with self.assertRaises(ValueError):
            bolt.sign(self.profile, self.entry, self.digest, self.ssh, other)

    def test_signed_invalid_fields_and_noncanonical_encoding(self):
        raw = self.sign()
        obj = c.decode(raw)
        body = obj["body"]
        for key, value in (("kind", "bolt-commitment-v2"), ("algorithm", "sha256"),
                           ("encoding", "hex"), ("profile", "git-bolt-blake3-v3"),
                           ("digest", self.digest[:-1] + "g"), ("unexpected", "field")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify(self.resign(dict(body, **{key: value})))
        self.verify(self.resign(body))
        binary = base64.b64decode(obj["signature"])
        for altered in (raw + b"\n", b'{"body":{},' + raw[1:],
                        c.encode(dict(obj, signature=base64.b64encode(binary).decode() + "=")),
                        c.encode(dict(obj, signature=obj["signature"] + "\n")),
                        b"x" * (bolt.MAX_COMPANION + 1)):
            with self.assertRaises(ValueError):
                self.verify(altered)


class History(unittest.TestCase):
    def setUp(self):
        self.ssh = _tool(self, "LAB_SSH_KEYGEN")
        self.tool = _tool(self, "LAB_GIT_BOLT")
        work = tempfile.TemporaryDirectory(prefix="ct93-history-")
        self.addCleanup(work.cleanup)
        self.top = Path(work.name)
        self.home = self.top / "fixture"
        self.repo, self.root, _ = g.prepare_fixture(self.home, "quince", "v1.0.0", self.ssh)

    def git(self, *args):
        return g._git(self.repo, self.home, "-c", "user.name=Fixture",
                      "-c", "user.email=fixture@example.invalid", *args)

    def oid(self, ref):
        return self.git("rev-parse", ref).decode("ascii").strip()

    def test_ordinary_merge_before_tag_and_isolated_checkout(self):
        self.git("branch", "side")
        self.git("commit", "--allow-empty", "-m", "Main review")
        main = self.oid("HEAD")
        self.git("checkout", "side")
        self.git("commit", "--allow-empty", "-m", "Side review")
        self.git("checkout", "--detach", main)
        self.git("merge", "--no-ff", "-m", "Ordinary merge", "side")
        commit = self.oid("HEAD")
        self.assertEqual(self.oid("HEAD^{tree}"), self.oid(f"{self.root}^{{tree}}"))
        self.assertEqual(self.git("tag"), b"")
        expected = bolt.expectation(self.repo, commit, self.tool)
        self.assertNotEqual(expected, bolt.expectation(self.repo, self.root, self.tool))
        self.git("gc", "--prune=now")
        self.assertEqual(expected, bolt.expectation(self.repo, commit, self.tool))
        entry = g.sign_fixture(self.repo, "quince", "v1.0.0", self.ssh, expected_commit=commit)
        profile = dict(project="quince", git_origin="https://git.example.invalid/source",
                       signers=[entry["signer"]])
        raw = bolt.sign(profile, entry, expected, self.ssh, self.home / "disposable")
        verified = bolt.verify(profile, entry, raw, self.ssh)
        dest = self.top / "checkout"

        verifier = bolt.Verifier(verified, self.tool)
        stages = []

        def history(work, oid, home):
            self.assertFalse((work / "README.md").exists())
            self.assertEqual(oid, commit)
            stages.append("history")
            verifier.history(work, oid, home)

        def files(work, oid, home):
            self.assertTrue((work / "README.md").is_file())
            self.assertFalse(dest.exists())
            self.assertEqual(oid, commit)
            stages.append("files")
            verifier.files(work, oid, home)

        checks = mock.Mock(history=history, files=files)
        g.checkout(self.repo, dest, "quince", entry, self.ssh, bolt_check=checks)
        self.assertEqual(stages, ["history", "files"])
        self.assertTrue((dest / "README.md").is_file())
        self.assertEqual((dest / ".git" / "HEAD").read_text().strip(), commit)

        wrong = bolt.sign(profile, entry, "0" * 51 + "1", self.ssh, self.home / "disposable")
        signed = bolt.verify(profile, entry, wrong, self.ssh)
        with self.assertRaises(ValueError):
            g.checkout(self.repo, self.top / "refused", "quince", entry, self.ssh,
                       bolt_check=bolt.Verifier(signed, self.tool))
        self.assertFalse((self.top / "refused").exists())
        hook = mock.Mock()
        with self.assertRaises(ValueError):
            g.checkout(self.repo, self.top / "bad-tag", "quince", dict(entry, tag=self.root),
                       self.ssh, bolt_check=hook)
        self.assertEqual(hook.mock_calls, [])

    def test_gitlink_is_not_a_verified_checkout(self):
        self.git("update-index", "--add", "--cacheinfo", f"160000,{self.root},other")
        self.git("commit", "-m", "Link to another repository")
        with self.assertRaisesRegex(ValueError, "unsupported release gitlinks"):
            bolt.expectation(self.repo, self.oid("HEAD"), self.tool)

    def test_bytes_mode_symlink_and_parent_order(self):
        def record():
            self.git("add", "-A")
            self.git("commit", "-m", "Review")
            return self.oid("HEAD")

        path = self.repo / "README.md"
        path.write_text("new bytes")
        changed = record()
        self.git("update-index", "--chmod=+x", "README.md")
        self.git("commit", "-m", "Review")
        executable = self.oid("HEAD")
        link = self.repo / "link"
        link.symlink_to("README.md")
        first = record()
        link.unlink()
        link.symlink_to("other")
        second = record()
        tree = self.oid("HEAD^{tree}")

        def merge(left, right):
            return self.git("commit-tree", tree, "-p", left, "-p", right, "-m", "Review").decode().strip()

        commits = [self.root, changed, executable, first, second,
                   merge(first, second), merge(second, first)]
        digests = {bolt.expectation(self.repo, commit, self.tool) for commit in commits}
        self.assertEqual(len(digests), len(commits))

    def test_missing_ancestor_object(self):
        older_blob = self.oid("HEAD:README.md")
        (self.repo / "README.md").write_text("Different release bytes\n")
        self.git("commit", "-a", "-m", "New readme")
        commit = self.oid("HEAD")
        expected = bolt.expectation(self.repo, commit, self.tool)
        (self.repo / ".git" / "objects" / older_blob[:2] / older_blob[2:]).unlink()
        with self.assertRaisesRegex(ValueError, "rejected fsck"):
            bolt.expectation(self.repo, commit, self.tool)
        with self.assertRaises(ValueError):
            bolt.Verifier(expected, self.tool).history(self.repo, commit, self.home)

    def test_shallow_boundary(self):
        self.git("commit", "--allow-empty", "-m", "Tip")
        tip = self.oid("HEAD")
        expected = bolt.expectation(self.repo, tip, self.tool)
        git_dir = self.repo / ".git"
        (git_dir / "shallow").write_text(tip + "\n")
        (git_dir / "objects" / self.root[:2] / self.root[2:]).unlink()
        with self.assertRaises(ValueError):
            bolt.Verifier(expected, self.tool).history(self.repo, tip, self.home)
        with self.assertRaises(ValueError):
            bolt.expectation(self.repo, tip, self.tool)

    def test_tool_failure_and_malformed_result(self):
        expected = bolt.expectation(self.repo, self.root, self.tool)
        for tool in (Path("git-bolt"), self.top / "missing-bolt", Path("/usr/bin/false")):
            with self.subTest(tool=tool), self.assertRaises(ValueError):
                bolt.Verifier(expected, tool).history(self.repo, self.root, self.home)
        valid = dict(commit=self.root, digest="b3:" + expected, files="b3:" + expected,
                     compared=["--expect"], stamp="none", other_stamps=[], submodules=False,
                     commits=1, stamped_commits=0, history_ends_at=None, error=None)
        control = c.encode(valid)
        outputs = [
            control + b"{}",
            b'{"digest":null,' + control[1:],
            c.encode({k: v for k, v in valid.items() if k != "history_ends_at"}),
            c.encode(dict(valid, profile="git-bolt-blake3-v3")),
        ]
        for field, value in (
            ("commit", "a" * 40), ("digest", "b3:G" + expected[1:]),
            ("digest", "b3:" + "0" * 51 + "1"), ("files", "b3:" + "0" * 52),
            ("history_ends_at", self.root), ("compared", []), ("error", "incomplete"),
            ("stamp", "partial"), ("other_stamps", ["unknown"]), ("submodules", 0),
            ("commits", True), ("stamped_commits", 2),
        ):
            outputs.append(c.encode(dict(valid, **{field: value})))
        verifier = bolt.Verifier(expected, self.tool)
        with mock.patch.object(g, "_command", return_value=control) as command:
            verifier.history(self.repo, self.root, self.home)
            self.assertEqual(command.call_args.args[1],
                             ["check", self.root, "--no-shallow", "--json",
                              "--expect", "b3:" + expected])
            for output in outputs:
                with self.subTest(output=output), self.assertRaises(ValueError):
                    command.return_value = output
                    verifier.history(self.repo, self.root, self.home)

    def test_clean_crlf_conversion_refused_at_review_and_delivery(self):
        (self.repo / ".gitattributes").write_text("README.md text eol=crlf\n")
        self.git("add", ".gitattributes")
        self.git("commit", "-m", "Convert on checkout")
        commit = self.oid("HEAD")
        blob = self.git("cat-file", "blob", commit + ":README.md")
        with self.assertRaisesRegex(ValueError, "checkout verification"):
            bolt.expectation(self.repo, commit, self.tool)
        self.assertEqual(self.git("tag"), b"")
        # Model a valid independently signed tuple despite a local transformation.
        digest = bolt._history(self.repo, commit, self.tool, self.home)
        entry = g.sign_fixture(self.repo, "quince", "v1.0.0", self.ssh, expected_commit=commit)
        ordinary = self.top / "ordinary"
        g.checkout(self.repo, ordinary, "quince", entry, self.ssh)
        self.assertEqual(len(blob), 27)
        self.assertEqual((ordinary / "README.md").read_bytes(), blob[:-1] + b"\r\n")
        dest = self.top / "refused"
        with self.assertRaisesRegex(ValueError, "checkout verification"):
            g.checkout(self.repo, dest, "quince", entry, self.ssh,
                       bolt_check=bolt.Verifier(digest, self.tool))
        self.assertFalse(dest.exists())

    def test_exact_path_names_and_special_entries(self):
        name = "space tab\tline\nend"
        (self.repo / name).write_bytes(b"exact name")
        self.git("add", "--", name)
        self.git("commit", "-m", "Raw path")
        commit = self.oid("HEAD")
        tree = self.top / "review"
        digest = bolt.expectation(self.repo, commit, self.tool, review_tree=tree)
        verifier = bolt.Verifier(digest, self.tool)
        path = tree / name
        self.assertEqual(path.read_bytes(), b"exact name")
        other = tree / name.upper()
        path.rename(other)
        with self.assertRaises(ValueError):
            verifier.files(tree, commit, self.home)
        other.unlink()
        os.mkfifo(path)
        with self.assertRaisesRegex(ValueError, "checkout verification"):
            verifier.files(tree, commit, self.home)

    def test_review_checks_files_that_git_status_can_ignore(self):
        (self.repo / ".gitignore").write_text("ignored\n")
        (self.repo / "link").symlink_to("README.md")
        self.git("add", ".gitignore", "link")
        self.git("commit", "-m", "Review all paths")
        commit = self.oid("HEAD")
        tree = self.top / "review"
        digest = bolt.expectation(self.repo, commit, self.tool, review_tree=tree)
        verifier = bolt.Verifier(digest, self.tool)
        path = tree / "README.md"
        extra = tree / "ignored"
        extra.write_bytes(b"extra")
        self.assertEqual(g._git(tree, self.home, "status", "--porcelain"), b"")
        with self.assertRaises(ValueError):
            verifier.files(tree, commit, self.home)
        extra.unlink()
        path.chmod(0o755)
        with self.assertRaises(ValueError):
            verifier.files(tree, commit, self.home)
        path.chmod(0o644)
        link = tree / "link"
        link.unlink()
        with self.assertRaises(ValueError):
            verifier.files(tree, commit, self.home)
        link.symlink_to("other")
        with self.assertRaises(ValueError):
            verifier.files(tree, commit, self.home)
