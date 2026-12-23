"""Exercise GitHub release operations with disposable Git and a fake remote API."""

from dataclasses import replace
from hashlib import sha384
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from release_b2 import hosting
from release_lab import bolt, gitpath, records
from release_lab.publisher import Indeterminate, PublicationError


_RUN = hosting._run


def _git(cwd, *args):
    return subprocess.check_output(["/usr/bin/git", *map(str, args)], cwd=cwd,
                                   stderr=subprocess.PIPE).strip()


class GitHubFixture(unittest.TestCase):
    version = "v1.2.3"
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = self.state_dir = Path(self.tmp.name)
        self.repo = "synthetic-owner/synthetic-repo"
        self.api = f"repos/{self.repo}"
        self.origin = f"https://github.com/{self.repo}.git"
        self.remote = self.home / "remote"
        self.commit = "a" * 40
        self.signer = "ssh-mldsa44-ed25519 YQ=="
        self.repo_info = dict(id=7, full_name=self.repo, visibility="public",
                              default_branch="main", permissions={"push": True})
        self.set_ci(self.commit)

    def set_ci(self, commit):
        self.commit = commit
        self.run_info = dict(id=12, run_attempt=2, head_sha=self.commit, head_branch="main",
                             event="push", path=".github/workflows/offline-tests.yml",
                             status="completed", conclusion="success", repository={"id": 7},
                             head_repository={"id": 7})
        self.jobs = [dict(name=name, run_id=12, run_attempt=2, head_sha=self.commit,
                          status="completed", conclusion="success")
                     for name in ("ubuntu-latest", "macos-latest", "Reference lab")]
        self.calls = []
        self.guards = []
        self.release = None
        self.loss = None
        self.fetches = 0

    def adapter(self, *, real_git=False, notes="Reviewed changes.\n"):
        signing = self.home / "signing"
        signing.mkdir(mode=0o700)
        if real_git:
            ssh = os.getenv("LAB_SSH_KEYGEN")
            if not ssh:
                self.skipTest("LAB_SSH_KEYGEN must point to the reviewed hybrid-capable helper")
            ssh = Path(ssh)
            work, self.commit, self.signer = gitpath.prepare_fixture(
                self.home / "fixture", "synthetic-project", "v1.2.3", ssh)
            _git(self.home, "clone", "--bare", "--quiet", work, signing)
            _git(signing, "config", "user.name", "Fixture")
            _git(signing, "config", "user.email", "fixture@example.invalid")
            _git(self.home, "init", "--bare", "--quiet", self.remote)
            signing_key = self.home / "fixture" / "disposable"
        else:
            _git(signing, "init", "--bare", "--quiet")
            signing_key = None
            ssh = Path("/usr/bin/ssh-keygen")
        api = patch.object(hosting, "_run", side_effect=self._command)
        api.start()
        self.addCleanup(api.stop)
        fetch = patch.object(hosting.reader_cli, "_fetch", side_effect=self._fetch)
        fetch.start()
        self.addCleanup(fetch.stop)
        return hosting.GitHubRelease(
            repository=self.repo, repository_id=7, project="synthetic-project", version="v1.2.3",
            run_id=12, attempt=2, commit=self.commit, signer=self.signer, signing_repo=signing,
            ssh=ssh, gh=Path("/synthetic/gh"), state=self.home / "github-v1.2.3.json",
            title="Synthetic release", notes=notes, guard=lambda: self.guards.append("checked"),
            signing_key=signing_key)

    def check_push(self):
        self.assertGreater(len(self.guards), 0)

    def _command(self, command, cwd, env, *, data=None, interactive=False):
        if command[0] == "/usr/bin/git":
            if self.origin in command:
                command = [str(self.remote) if item == self.origin else item for item in command]
                env = dict(env, GIT_ALLOW_PROTOCOL="file")
                if "push" in command:
                    self.calls.append(("PUSH", command[-1]))
                    self.check_push()
                    self.assertNotIn("--force", command)
                    _RUN(command, cwd, env, data=data, interactive=interactive)
                    if self.loss == "push":
                        self.loss = None
                        raise Indeterminate("synthetic lost push reply")
                    return b""
            return _RUN(command, cwd, env, data=data, interactive=interactive)
        self.assertEqual(command[:4], ["/synthetic/gh", "api", "--hostname", "github.com"])
        method = command[command.index("--method") + 1]
        endpoint = command[command.index("--method") + 2]
        self.assertTrue(endpoint.startswith(self.api))
        endpoint = endpoint[len(self.api):]
        self.calls.append((method, endpoint))
        value = self._api_reply(method, endpoint, data)
        return json.dumps(value).encode()

    def _fetch(self, folder, origin, version):
        self.assertEqual(origin, self.origin)
        self.assertEqual(version, self.version)
        self.fetches += 1
        ref = "refs/tags/" + version
        _git(folder, "init", "--bare", "--template=", "--quiet")
        _git(folder, "fetch", "--no-tags", "--no-recurse-submodules", self.remote, f"{ref}:{ref}")

    def _api_reply(self, method, endpoint, data):
        if endpoint == "":
            return self.repo_info
        if endpoint == "/git/ref/heads/main":
            return dict(ref="refs/heads/main", object={"sha": self.commit, "type": "commit"})
        if endpoint in ("/actions/runs/12", "/actions/runs/12/attempts/2"):
            return self.run_info
        if endpoint == "/actions/runs/12/attempts/2/jobs?per_page=100":
            return [dict(total_count=len(self.jobs), jobs=self.jobs)]
        if endpoint == "/releases?per_page=100":
            return [[self.release]] if self.release else [[]]
        if method == "POST" and endpoint == "/releases":
            self.assertIsNone(self.release)
            self.assertEqual(json.loads((self.state_dir / f"github-{self.version}.json").read_bytes())
                             ["create_started"], True)
            if self.loss == "unseen create":
                self.loss = None
                raise Indeterminate("synthetic unobservable create")
            self.release = dict(json.loads(data), id=21, assets=[],
                                url=f"https://api.github.com/{self.api}/releases/21")
            # GitHub ignores target_commitish for a tag that already exists.
            self.release["target_commitish"] = "main"
            if self.loss == "create":
                self.loss = None
                raise Indeterminate("synthetic lost create reply")
            return self.release
        if method == "PATCH":
            self.assertEqual(endpoint, "/releases/21")
            self.assertEqual(json.loads(data), {"draft": False})
            self.release["draft"] = False
            if self.loss == "promotion":
                self.loss = None
                raise Indeterminate("synthetic lost promotion reply")
            return self.release
        if self.release and endpoint == f"/releases/{self.release['id']}":
            return self.release
        self.fail(f"unexpected API call {method} {endpoint}")


class HostingTest(GitHubFixture):
    def test_ci_requires_exact_successful_attempt_and_all_jobs(self):
        git = self.adapter()
        result = git.ci()
        self.assertEqual((result.project, result.commit), ("synthetic-project", self.commit))
        self.assertEqual(result.successful_jobs, {"ubuntu-latest", "macos-latest", "Reference lab"})
        for field, bad in (("head_sha", "b" * 40), ("head_branch", "testing"),
                           ("path", ".github/workflows/other.yml"), ("event", "pull_request"),
                           ("conclusion", "failure"), ("head_repository", {"id": 8})):
            with self.subTest(field=field):
                original = self.run_info[field]
                self.run_info[field] = bad
                with self.assertRaisesRegex(PublicationError, "CI attempt differs"):
                    git.ci()
                self.run_info[field] = original
        self.run_info["path"] += "@main"
        del self.jobs[0]["run_attempt"]
        self.assertEqual(git.ci(), result)
        self.jobs[0]["run_attempt"] = 1
        with self.assertRaisesRegex(PublicationError, "inconsistent CI job"):
            git.ci()
        self.jobs[0]["run_attempt"] = 2
        self.jobs[0]["conclusion"] = "skipped"
        with self.assertRaisesRegex(PublicationError, "jobs have not succeeded"):
            git.ci()
        self.jobs[0]["conclusion"] = "success"
        self.jobs.append(self.jobs[0].copy())
        with self.assertRaisesRegex(PublicationError, "jobs have not succeeded"):
            git.ci()

    def test_lost_push_create_and_promotion_reconcile_across_restart(self):
        git = self.adapter(real_git=True)
        record = git.sign(self.commit)
        git.verify(record, "local")
        self.assertIsNone(git.inspect(record))
        self.loss = "push"
        # Lose both mutation acknowledgments in separate runs of draft().
        def pause_after_push():
            if len(self.guards) == 2:
                raise Indeterminate("synthetic stop before draft create")
            self.guards.append("checked")

        with self.assertRaisesRegex(Indeterminate, "synthetic stop"):
            replace(git, guard=pause_after_push).draft(record)
        self.assertIsNone(self.release)
        restarted = replace(git, signing_key=None)
        self.assertEqual(restarted.sign(self.commit), record)
        self.loss = "create"
        restarted.draft(record)
        replacement = replace(restarted)
        self.assertEqual(replacement.inspect(record), "draft")
        replacement.verify(record, "remote")
        self.loss = "promotion"
        replacement.publish(record)
        restarted.verify(record, "post")
        restarted.draft(record)
        restarted.publish(record)
        self.assertEqual(restarted.inspect(record), "published")
        self.assertEqual([method for method, _ in self.calls if method != "GET"], ["PUSH", "POST", "PATCH"])
        self.assertEqual(self.fetches, 2)
        self.assertEqual(len(self.guards), 4)

    def test_lost_create_without_readback_never_creates_twice(self):
        git = self.adapter(real_git=True)
        entry = git.sign(self.commit)
        self.loss = "unseen create"
        for adapter in (git, replace(git)):
            with self.assertRaisesRegex(Indeterminate, "creation unconfirmed"):
                adapter.draft(entry)
        self.assertEqual(self.calls.count(("POST", "/releases")), 1)

    def test_refuse_altered_notes_permissions_and_replacement_release(self):
        git = self.adapter(real_git=True)
        entry = git.sign(self.commit)
        git.draft(entry)
        with self.assertRaisesRegex(PublicationError, "journal differs"):
            replace(git, notes="Changed locally").inspect(entry)
        self.release["body"] = "Changed on GitHub"
        with self.assertRaisesRegex(PublicationError, "differs from reviewed association"):
            git.publish(entry)
        self.release["body"] = git.notes
        self.repo_info["permissions"]["push"] = False
        with self.assertRaisesRegex(PublicationError, "visibility of drafts"):
            git.inspect(entry)
        self.repo_info["permissions"]["push"] = True
        self.release["id"] = 22
        self.release["url"] = f"https://api.github.com/{self.api}/releases/22"
        with self.assertRaisesRegex(PublicationError, "release ID differs"):
            git.publish(entry)
        self.assertFalse(any(method == "PATCH" for method, _ in self.calls))

    def test_refuse_preexisting_tag_and_remote_tag_deletion(self):
        git = self.adapter(real_git=True)
        entry = git.sign(self.commit)
        _git(git.signing_repo, "push", self.remote, f"{entry['tag']}:refs/tags/{git.version}")
        with self.assertRaisesRegex(PublicationError, "without push intent"):
            git.draft(entry)
        _git(self.remote, "update-ref", "-d", f"refs/tags/{git.version}")
        git.draft(entry)
        _git(self.remote, "update-ref", "-d", f"refs/tags/{git.version}")
        with self.assertRaisesRegex(PublicationError, "disappeared"):
            git.draft(entry)
        self.assertEqual(self.calls.count(("POST", "/releases")), 1)

    def test_measured_bolt_companion_survives_fresh_hosting_retrieval(self):
        tool = os.getenv("LAB_GIT_BOLT")
        if not tool:
            self.skipTest("LAB_GIT_BOLT must point to the reviewed Bolt helper")
        base = self.adapter(real_git=True)
        path = Path(tool)
        git = replace(base, bolt_tool=path, bolt_sha384=sha384(path.read_bytes()).hexdigest())
        with self.assertRaisesRegex(PublicationError, "measurement differs"):
            replace(git, bolt_sha384="0" * 96).bolt_expectation()
        expectation = git.bolt_expectation()
        profile = records.Authority(project=git.project, signers=[git.signer]).profile
        profile["git_origin"] = git._origin.removesuffix(".git")
        entry = git.sign(self.commit)
        companion = git.sign_companion(profile, entry, expectation)
        self.assertEqual(git.verify_companion(profile, entry, companion), expectation)
        with patch.object(bolt.Verifier, "files", autospec=True,
                          side_effect=bolt.Verifier.files) as files:
            git.verify(entry, "local", bolt_digest=expectation)
            git.draft(entry)
            git.verify(entry, "remote", bolt_digest=expectation)
            git.publish(entry)
            git.verify(entry, "post", bolt_digest=expectation)
        self.assertEqual(self.fetches, 2)
        self.assertEqual(files.call_count, 3)
        self.assertEqual(len({call.args[1] for call in files.call_args_list}), 3)
        for call in files.call_args_list:
            self.assertEqual((call.args[0].digest, call.args[2]), (expectation, self.commit))
