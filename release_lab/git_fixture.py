"""Disposable signed Git objects and durable synthetic release hosting."""

import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import contract as c
from . import bolt, gitpath, journal, records
from .publisher import PublicationError, _serialized


@dataclass(frozen=True)
class LocalGitRelease:
    repo: Path
    remote: Path
    project: str
    version: str
    commit: str
    signer: str
    ssh: Path
    tool: Path | None = None

    @property
    def hosting_pin(self):
        return records.H(c.encode(dict(project=self.project, version=self.version)))

    def bolt_expectation(self):
        return bolt.expectation(self.repo, self.commit, self.tool)

    def sign_companion(self, profile, entry, digest):
        return bolt.sign(profile, entry, digest, self.ssh, self.repo.parent / "disposable")

    def verify_companion(self, profile, entry, raw):
        return bolt.verify(profile, entry, raw, self.ssh)

    @classmethod
    def prepare(cls, folder, project, version, ssh):
        """Generate a reviewed commit and an ephemeral signing identity."""
        folder.mkdir(mode=0o700)
        repo, commit, signer = gitpath.prepare_fixture(folder / "signing", project, version, ssh)
        return cls(repo, folder / "hosted", project, version, commit, signer, Path(ssh))

    def sign(self, commit):
        if commit != self.commit:
            raise PublicationError("reviewed Git commit changed")
        ref = self.repo / ".git" / "refs" / "tags" / self.version
        if not os.path.lexists(ref):
            return gitpath.sign_fixture(self.repo, self.project, self.version, self.ssh,
                                        expected_commit=self.commit, expected_signer=self.signer)
        with gitpath._read_file(ref) as stream:
            tag = stream.read(42)
        if len(tag) != 41 or not tag.endswith(b"\n"):
            raise PublicationError("ambiguous local release tag")
        entry = dict(version=self.version, commit=self.commit, tag=tag[:-1].decode("ascii"),
                     signer=self.signer)
        self.verify(entry, "local")
        return entry

    def _verify_tag(self, repo, entry, digest=None):
        if (entry["version"], entry["commit"], entry["signer"]) != (
                self.version, self.commit, self.signer):
            raise PublicationError("release identity differs from reviewed Git inputs")
        with tempfile.TemporaryDirectory(dir=self.remote.parent) as folder:
            def check(work, commit):
                bolt.check(work, commit, digest, self.tool)

            gitpath.checkout(repo, Path(folder) / "inspect", self.project, entry, self.ssh,
                             bolt_check=check if digest is not None else None)

    @property
    def _lock(self):
        return self.remote.with_name(self.remote.name + ".lock")

    def _inspect(self, entry):
        if not os.path.lexists(self.remote):
            return None
        self._verify_tag(self.remote, entry)
        try:
            with gitpath._read_file(self.remote / "release.json") as stream:
                state = c.decode(stream.read(8193))
        except (OSError, ValueError):
            raise PublicationError("ambiguous hosted release metadata") from None
        if (state.get("entry") != entry or state.get("phase") not in ("draft", "published")
                or set(state) != {"entry", "phase"}):
            raise PublicationError("hosted release identity differs from review")
        return state["phase"]

    def inspect(self, entry):
        """Return the exact hosted phase after checking both signed Git and release identity."""
        with _serialized(self._lock):
            return self._inspect(entry)

    def draft(self, entry):
        with _serialized(self._lock):
            if self._inspect(entry) is not None:
                return
            self._verify_tag(self.repo, entry)
            with tempfile.TemporaryDirectory(dir=self.remote.parent) as folder:
                staging = Path(folder) / "git"
                (staging / "objects" / "pack").mkdir(parents=True)
                (staging / "refs" / "tags").mkdir(parents=True)
                gitpath._snapshot_source(self.repo, staging, self.version)
                journal.save(staging / "release.json", dict(entry=entry, phase="draft"))
                self._verify_tag(staging, entry)
                staging.rename(self.remote)
                descriptor = os.open(self.remote.parent, os.O_RDONLY)
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)

    def publish(self, entry):
        with _serialized(self._lock):
            state = self._inspect(entry)
            if state is None:
                raise PublicationError("release draft missing")
            if state == "draft":
                journal.save(self.remote / "release.json", dict(entry=entry, phase="published"))

    def verify(self, entry, phase, *, bolt_digest=None):
        if phase == "local":
            self._verify_tag(self.repo, entry, bolt_digest)
            return
        state = self.inspect(entry)
        if bolt_digest is not None:
            self._verify_tag(self.remote, entry, bolt_digest)
        if ((phase == "remote" and state in ("draft", "published"))
                or (phase == "post" and state == "published")):
            return
        raise PublicationError("exact release absent from expected hosting phase")
