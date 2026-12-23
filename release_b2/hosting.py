"""Attended Git and GitHub operations for one reviewed release."""

import json
import os
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha384
from pathlib import Path
import re
import shlex
import stat
import subprocess
import tempfile

from release_lab import bolt, contract, gitpath, journal, reader_cli
from release_lab.publisher import CIResult, Indeterminate, PublicationError, _serialized


_WORKFLOW = ".github/workflows/offline-tests.yml"
_JOBS = frozenset({"ubuntu-latest", "macos-latest", "Reference lab"})
_OID = r"[0-9a-f]{40}"


def _require(condition, reason):
    if not condition:
        raise PublicationError(reason)


def _positive(value):
    return type(value) is int and value > 0


def _private_directory(path):
    info = path.lstat()
    _require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
             and not info.st_mode & 0o077, "owner-private directory required")


def _run(command, cwd, env, *, data=None, interactive=False):
    options = {} if interactive else (
        {"input": data, "capture_output": True} if data is not None else
        {"stdin": subprocess.DEVNULL, "capture_output": True})
    try:
        result = subprocess.run(command, cwd=cwd, env=env, **options,
                                timeout=300 if interactive else 90, check=True)
    except (OSError, subprocess.SubprocessError):
        raise Indeterminate("Git or GitHub command outcome unconfirmed") from None
    return result.stdout


@dataclass(frozen=True, kw_only=True)
class GitHubRelease:
    """Use a private bare signing repository and one durable journal per release.

    The owner supplies trusted tool paths and an exclusive, reviewed Git
    configuration. The guard refreshes the applicable publication gates.
    """

    repository: str
    repository_id: int
    project: str
    version: str
    commit: str
    signer: str
    run_id: int
    attempt: int
    signing_repo: Path
    ssh: Path
    gh: Path
    state: Path
    title: str
    notes: str
    guard: Callable[[], object]
    signing_key: Path | None = None
    bolt_tool: Path | None = None
    bolt_sha384: str | None = None
    review_tree: Path | None = None

    def __post_init__(self):
        _require(isinstance(self.repository, str)
                 and re.fullmatch(r"[a-zA-Z0-9-]+/[a-zA-Z0-9_.-]+", self.repository)
                 and self.repository.split("/")[1] not in (".", "..")
                 and _positive(self.repository_id), "invalid GitHub repository pin")
        _require(_positive(self.run_id) and _positive(self.attempt), "exact workflow attempt required")
        gitpath._entry(self.project, self._entry(self.commit))
        _require(isinstance(self.title, str) and self.title.strip() and len(self.title) <= 256
                 and isinstance(self.notes, str) and len(self.notes) <= 120000
                 and callable(self.guard), "reviewed release metadata and publication guard required")
        paths = (self.signing_repo, self.ssh, self.gh, self.state)
        if self.signing_key is not None:
            paths += (self.signing_key,)
        if self.review_tree is not None:
            paths += (self.review_tree,)
        if self.bolt_tool is not None:
            paths += (self.bolt_tool,)
        _require(all(isinstance(path, Path) and path.is_absolute() for path in paths),
                 "absolute release input paths required")
        _private_directory(self.state.parent)
        _private_directory(self.signing_repo)
        _require(self._git("rev-parse", "--is-bare-repository", "--show-object-format")
                 == b"true\nsha1\n", "trusted bare SHA-1 signing repository required")

    def _entry(self, tag):
        return dict(version=self.version, commit=self.commit, signer=self.signer, tag=tag)

    @property
    def _intent(self):
        return dict(repository=self.repository, repository_id=self.repository_id,
                    project=self.project, version=self.version, commit=self.commit,
                    run_id=self.run_id, attempt=self.attempt,
                    signer=self.signer, title=self.title, notes_sha384=sha384(
                        self.notes.encode("utf-8")).hexdigest())

    @property
    def hosting_pin(self):
        return sha384(contract.encode(self._intent)).hexdigest()

    @property
    def _lock(self):
        return self.state.with_name(self.state.name + ".lock")

    def _save(self, record, **changes):
        record.update(changes)
        # A publisher rollback cannot undo an intent for an already sent request.
        journal.replace(self.state, contract.encode(record))

    def _record(self):
        if not os.path.lexists(self.state):
            return None
        try:
            with gitpath._read_file(self.state) as stream:
                record = contract.decode(stream.read(32769), limit=32768)
            contract.fields(record, "intent tag push_started pushed create_started release_id published")
            _require(record["intent"] == self._intent, "hosting journal differs from reviewed intent")
            _require(record["tag"] is None or (isinstance(record["tag"], str)
                     and re.fullmatch(_OID, record["tag"])), "invalid hosting tag pin")
            _require(all(type(record[key]) is bool for key in
                         ("push_started", "pushed", "create_started", "published"))
                     and (not record["push_started"] or record["tag"] is not None)
                     and (not record["pushed"] or record["push_started"])
                     and (not record["create_started"] or record["pushed"])
                     and (record["release_id"] is None
                          or (_positive(record["release_id"]) and record["create_started"]))
                     and (not record["published"] or record["release_id"] is not None),
                     "invalid hosting journal phase")
        except PublicationError:
            raise
        except (OSError, ValueError):
            raise PublicationError("cannot read hosting journal") from None
        return record

    def _exact(self, entry):
        gitpath._entry(self.project, entry)
        record = self._record()
        _require(record is not None and record["tag"] is not None
                 and entry == self._entry(record["tag"]), "release differs from signed hosting intent")
        return record

    @property
    def _api(self):
        return f"repos/{self.repository}"

    @property
    def _origin(self):
        return f"https://github.com/{self.repository}.git"

    @property
    def _ref(self):
        return f"refs/tags/{self.version}"

    def _env(self):
        # Preserve the normal gh login location while ignoring ambient host,
        # repository, Git configuration and credential overrides.
        return dict(HOME=str(Path.home()), PATH="/usr/bin:/bin", LC_ALL="C",
                    GH_HOST="github.com", GH_PROMPT_DISABLED="1",
                    GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                    GIT_NO_REPLACE_OBJECTS="1", GIT_TERMINAL_PROMPT="0",
                    GIT_ALLOW_PROTOCOL="https")

    def _github(self, endpoint, *args, method="GET", body=None):
        command = [str(self.gh), "api", "--hostname", "github.com",
                   "-H", "X-GitHub-Api-Version: 2026-03-10",
                   "--method", method, f"{self._api}{endpoint}", *args]
        if body is not None:
            command.extend(("--input", "-"))
        raw = _run(command, self.state.parent, self._env(),
                   data=None if body is None else contract.encode(body))
        try:
            return json.loads(raw)
        except ValueError:
            raise Indeterminate("GitHub returned invalid JSON") from None

    def _repository(self, *, drafts=False):
        repo = self._github("")
        _require(isinstance(repo, dict) and repo.get("full_name") == self.repository
                 and repo.get("id") == self.repository_id and repo.get("visibility") == "public"
                 and repo.get("default_branch") == "main", "GitHub repository differs from its pin")
        if drafts:
            permissions = repo.get("permissions")
            _require(isinstance(permissions, dict) and permissions.get("push") is True,
                     "GitHub authentication cannot establish visibility of drafts")

    def _main(self):
        ref = self._github("/git/ref/heads/main")
        _require(isinstance(ref, dict) and ref.get("ref") == "refs/heads/main"
                 and isinstance(ref.get("object"), dict)
                 and ref["object"].get("sha") == self.commit
                 and ref["object"].get("type") == "commit", "reviewed commit is not the current main")

    def ci(self) -> CIResult:
        """Read the pinned main workflow attempt and its required jobs."""
        self._repository()
        run_id, attempt = self.run_id, self.attempt
        endpoint = f"/actions/runs/{run_id}/attempts/{attempt}"
        run = self._github(endpoint)
        expected = dict(id=run_id, run_attempt=attempt, head_sha=self.commit, head_branch="main",
                        event="push", status="completed", conclusion="success")
        _require(isinstance(run, dict) and run.get("path") in (_WORKFLOW, _WORKFLOW + "@main")
                 and all(run.get(key) == value for key, value in expected.items())
                 and all(isinstance(run.get(key), dict) and run[key].get("id") == self.repository_id
                         for key in ("repository", "head_repository")),
                 "CI attempt differs from the reviewed successful main workflow")
        pages = self._github(f"{endpoint}/jobs?per_page=100", "--paginate", "--slurp")
        _require(isinstance(pages, list) and pages and all(isinstance(page, dict)
                 and isinstance(page.get("jobs"), list) for page in pages), "invalid CI job response")
        jobs = [job for page in pages for job in page["jobs"]]
        _require(all(page.get("total_count") == len(jobs) for page in pages)
                 and all(isinstance(job, dict) and isinstance(job.get("name"), str)
                         and job.get("run_id") == run_id and job.get("run_attempt", attempt) == attempt
                         and job.get("head_sha") == self.commit for job in jobs),
                 "incomplete or inconsistent CI job response")
        counts = Counter(job["name"] for job in jobs)
        successful = frozenset(job["name"] for job in jobs
                               if counts[job["name"]] == 1 and job.get("status") == "completed"
                               and job.get("conclusion") == "success")
        _require(_JOBS <= successful, "required CI jobs have not succeeded")
        self._main()
        return CIResult(self.project, self.commit, successful)

    def _git(self, *args, interactive=False, credentials=False):
        settings = ["-c", f"core.hooksPath={os.devnull}", "-c", "http.followRedirects=false",
                    "-c", "credential.helper=", "-c", "submodule.recurse=false"]
        if credentials:
            settings.extend(("-c", f"credential.helper=!{shlex.quote(str(self.gh))} auth git-credential"))
        return _run(["/usr/bin/git", f"--git-dir={self.signing_repo}", *settings, *args],
                    self.state.parent, self._env(), interactive=interactive)

    def _local_tag(self):
        raw = self._git("for-each-ref", "--format=%(objectname)", self._ref)
        if not raw:
            return None
        _require(re.fullmatch(rb"[0-9a-f]{40}\n", raw), "ambiguous local release tag")
        return raw[:-1].decode("ascii")

    def _measured_bolt(self):
        _require(self.bolt_tool is not None and isinstance(self.bolt_sha384, str)
                 and re.fullmatch(r"[0-9a-f]{96}", self.bolt_sha384),
                 "independently measured operator Bolt required")
        try:
            with gitpath._read_file(self.bolt_tool) as stream:
                raw = stream.read(32 * 2**20 + 1)
        except (OSError, gitpath.GitRejected):
            raise PublicationError("operator Bolt executable unavailable") from None
        _require(0 < len(raw) <= 32 * 2**20 and sha384(raw).hexdigest() == self.bolt_sha384,
                 "operator Bolt measurement differs")
        return raw

    def bolt_expectation(self):
        with tempfile.TemporaryDirectory(dir=self.state.parent) as tmp:
            tool = self._copy_bolt(Path(tmp))
            return bolt.expectation(self.signing_repo, self.commit, tool, review_tree=self.review_tree)

    def recheck_review(self, digest):
        """Refuse changes made while the operator inspected the displayed checkout."""
        _require(self.review_tree is not None, "missing private review checkout")
        with tempfile.TemporaryDirectory(dir=self.state.parent) as tmp:
            home = Path(tmp)
            verifier = bolt.Verifier(digest, self._copy_bolt(home))
            gitpath._clean_detached(self.review_tree, self.commit, home)
            verifier.files(self.review_tree, self.commit, home)

    def _copy_bolt(self, folder):
        tool = folder / "git-bolt"
        tool.write_bytes(self._measured_bolt())
        tool.chmod(0o500)
        return tool

    def sign_companion(self, profile, entry, digest):
        with _serialized(self._lock):
            self._exact(entry)
            _require(self.signing_key is not None, "attended release signing key required")
            self.guard()
            return bolt.sign(profile, entry, digest, self.ssh, self.signing_key)

    def verify_companion(self, profile, entry, raw):
        self._exact(entry)
        return bolt.verify(profile, entry, raw, self.ssh)

    def _verified_checkout(self, repo, entry, destination, bolt_digest=None):
        try:
            if bolt_digest is None:
                gitpath.checkout(repo, destination, self.project, entry, self.ssh)
            else:
                tool = self._copy_bolt(destination.parent)
                gitpath.checkout(repo, destination, self.project, entry, self.ssh,
                                 bolt_check=bolt.Verifier(bolt_digest, tool))
        except gitpath.GitRejected as error:
            raise PublicationError(f"Git release verification failed: {error}") from None

    def _verify_local(self, entry, bolt_digest=None):
        with tempfile.TemporaryDirectory(dir=self.state.parent) as tmp:
            self._verified_checkout(self.signing_repo, entry, Path(tmp) / "checkout", bolt_digest)

    def review_replacement(self, profile, entry, raw):
        """Check a pre-signed replacement before creating any hosting intent."""
        _require(self.review_tree is not None, "missing private review checkout")
        digest = bolt.verify(profile, entry, raw, self.ssh)
        self._verified_checkout(self.signing_repo, entry, self.review_tree, digest)
        return digest

    def bind_replacement(self, entry, *, bolt_digest=None):
        """A verified recovery link supplies an already signed, unpublished tag."""
        with _serialized(self._lock):
            tag = self._local_tag()
            _require(tag and self._entry(tag) == entry, "replacement tag differs from archive")
            self._verify_local(entry, bolt_digest)
            if self._record() is None:
                self._save(dict(intent=self._intent, tag=tag, push_started=False, pushed=False,
                                create_started=False, release_id=None, published=False))
            self._exact(entry)

    def sign(self, commit):
        _require(commit == self.commit, "reviewed Git commit changed")
        with _serialized(self._lock):
            record = self._record()
            tag = self._local_tag()
            if record is None:
                _require(tag is None, "pre-existing local release tag has no signing intent")
                record = dict(intent=self._intent, tag=None, push_started=False, pushed=False,
                              create_started=False, release_id=None, published=False)
                self._save(record)
            _require(record["tag"] is None or tag == record["tag"], "local release tag changed")
            if tag is None:
                _require(self.signing_key is not None, "attended release signing key required")
                self._repository()
                self._main()
                self.guard()
                self._git("-c", "gpg.format=ssh", "-c", f"gpg.ssh.program={self.ssh}",
                          "-c", f"user.signingKey={self.signing_key}", "tag", "-s", "-m",
                          f"Release {self.project} {self.version}", self.version, self.commit,
                          interactive=True)
                tag = self._local_tag()
                _require(tag is not None, "signed local release tag is missing")
            entry = self._entry(tag)
            self._verify_local(entry)
            if record["tag"] is None:
                self._save(record, tag=tag)
            return entry

    def archive(self, entry):
        """Preserve the signed annotated object and its exact hosting association."""
        self._exact(entry)
        self._verify_local(entry)
        return dict(intent=self._intent, tag=self._git("cat-file", "tag", entry["tag"]).hex())

    def _remote_tag(self, entry):
        raw = self._git("ls-remote", "--tags", "--", self._origin, self._ref, self._ref + "^{}")
        if not raw:
            return False
        expected = [f"{entry['tag']}\t{self._ref}", f"{self.commit}\t{self._ref}^{{}}"]
        _require(sorted(raw.splitlines()) == sorted(line.encode("ascii") for line in expected),
                 "remote tag or peeled commit differs from approval")
        return True

    def _release_list(self):
        pages = self._github("/releases?per_page=100", "--paginate", "--slurp")
        _require(isinstance(pages, list) and pages and all(isinstance(page, list) for page in pages)
                 and all(isinstance(item, dict) and isinstance(item.get("tag_name"), str)
                         for page in pages for item in page), "invalid GitHub releases response")
        return [item for page in pages for item in page if item["tag_name"] == self.version]

    def _check_release(self, item):
        release_id = item.get("id") if isinstance(item, dict) else None
        _require(_positive(release_id)
                 and item.get("url") == f"https://api.github.com/{self._api}/releases/{release_id}"
                 and item.get("tag_name") == self.version
                 and item.get("name") == self.title and item.get("body") == self.notes
                 and item.get("assets") == [] and item.get("prerelease") is False
                 and type(item.get("draft")) is bool, "GitHub release differs from reviewed association")
        return release_id

    def _inspect(self, entry, record):
        self._repository(drafts=True)
        tagged = self._remote_tag(entry)
        candidates = self._release_list()
        _require((not tagged or record["push_started"]) and (tagged or not record["pushed"]),
                 "remote tag appears without push intent or disappeared after confirmation")
        if tagged and not record["pushed"]:
            self._save(record, pushed=True)
        _require(len(candidates) <= 1, "multiple GitHub releases share the reviewed tag")
        if not candidates:
            _require(record["release_id"] is None, "pinned GitHub release disappeared")
            if record["create_started"]:
                raise Indeterminate("draft creation unconfirmed; preserve the original create intent")
            return None
        _require(tagged and record["create_started"], "existing GitHub release lacks exact create intent")
        candidate = candidates[0]
        release_id = self._check_release(candidate)
        _require(record["release_id"] in (None, release_id), "GitHub release ID differs from the pin")
        item = self._github(f"/releases/{release_id}")
        _require(self._check_release(item) == release_id and candidate["draft"] == item["draft"],
                 "GitHub release lookup disagrees with the release list")
        if record["release_id"] is None:
            _require(item["draft"], "cannot bind an already published release to draft creation")
            self._save(record, release_id=release_id)
        if item["draft"]:
            _require(not record["published"], "published GitHub release reverted to draft")
            return "draft"
        if not record["published"]:
            self._save(record, published=True)
        return "published"

    def inspect(self, entry):
        with _serialized(self._lock):
            return self._inspect(entry, self._exact(entry))

    def draft(self, entry):
        with _serialized(self._lock):
            record = self._exact(entry)
            if self._inspect(entry, record) is not None:
                return
            if not record["pushed"]:
                self._verify_local(entry)
                if not record["push_started"]:
                    self._save(record, push_started=True)
                self.guard()
                try:
                    self._git("push", "--no-follow-tags", "--no-signed", "--", self._origin,
                              f"{entry['tag']}:{self._ref}", credentials=True)
                except Indeterminate:
                    pass
                if self._inspect(entry, record) is not None:
                    return
                if not record["pushed"]:
                    raise Indeterminate("exact tag push unconfirmed")
            # A second POST can create a second draft. If the result is
            # unknown, only exact readback of the first request can settle it.
            self._save(record, create_started=True)
            try:
                self.guard()
            except BaseException:
                # The guard failed locally before any create could be sent.
                self._save(record, create_started=False)
                raise
            try:
                item = self._github("/releases", method="POST",
                                    body=dict(tag_name=self.version, target_commitish=self.commit,
                                              name=self.title, body=self.notes, draft=True,
                                              prerelease=False))
            except Indeterminate:
                pass
            else:
                release_id = self._check_release(item)
                _require(item["draft"], "GitHub did not create the requested draft")
                self._save(record, release_id=release_id)
            _require(self._inspect(entry, record) == "draft", "exact GitHub draft unconfirmed")

    def publish(self, entry):
        with _serialized(self._lock):
            record = self._exact(entry)
            phase = self._inspect(entry, record)
            if phase == "published":
                return
            _require(phase == "draft", "exact GitHub draft is missing")
            self.guard()
            try:
                self._github(f"/releases/{record['release_id']}", method="PATCH", body={"draft": False})
            except Indeterminate:
                pass
            if self._inspect(entry, record) != "published":
                raise Indeterminate("GitHub release promotion unconfirmed")

    def verify(self, entry, phase, *, bolt_digest=None):
        with _serialized(self._lock):
            record = self._exact(entry)
            if phase == "local":
                self._verify_local(entry, bolt_digest)
                return
            _require(phase in ("remote", "post"), "invalid release verification phase")
            state = self._inspect(entry, record)
            _require(state == "published" or (phase == "remote" and state == "draft"),
                     "exact release absent from expected GitHub phase")
            with tempfile.TemporaryDirectory(dir=self.state.parent) as tmp:
                repo = Path(tmp) / "fetched"
                repo.mkdir(mode=0o700)
                try:
                    reader_cli._fetch(repo, self._origin, self.version)
                except ValueError:
                    raise Indeterminate("could not freshly fetch the GitHub release tag") from None
                self._verified_checkout(repo, entry, Path(tmp) / "checkout", bolt_digest)
