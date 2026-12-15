"""Rehearse two complete synthetic releases without a network or persistent keys."""

import os
from pathlib import Path
import shutil
import tempfile

from . import contract as c
from . import gitpath, publisher, tufpath
from .client import Source
from .fixtures import Authority, DAY, TUESDAY, measurements


class Draft:
    """A local source repository and a separate simulated GitHub repository."""

    def __init__(self, folder, project, version, ssh):
        self.folder, self.project, self.version, self.ssh = folder, project, version, ssh
        self.repo, self.commit, self.signer = gitpath.prepare_fixture(
            folder / "signing", project, version, ssh)
        self.remote = folder / "remote"
        self.published = False
        self.phases = set()

    def sign(self, commit):
        c.require(commit == self.commit, "review mismatch")
        return gitpath.sign_fixture(self.repo, self.project, self.version, self.ssh,
                                    expected_commit=commit, expected_signer=self.signer)

    def draft(self, entry):
        if not self.remote.exists():
            # Transfer only public Git objects and refs, never the signing directory.
            for part in ("objects", "refs"):
                shutil.copytree(self.repo / ".git" / part, self.remote / part)

    def publish(self, entry):
        c.require("remote" in self.phases, "missing draft check")
        self.published = True

    def verify(self, entry, phase):
        c.require(entry["signer"] == self.signer and entry["commit"] == self.commit,
                  "approval changed")
        if phase == "post":
            c.require(self.published, "unpublished")
        with tempfile.TemporaryDirectory(dir=self.folder) as tmp:
            source = self.repo if phase == "local" else self.remote
            gitpath.checkout(source, Path(tmp) / "inspect", self.project, entry, self.ssh)
        self.phases.add(phase)


def install(client, metadata, now, origin, repo, version, ssh, destination):
    """Bind a local fixture to an authenticated Git origin before consuming it."""
    def checkout(entry):
        c.require(client.profile["git_origin"] == origin, "Git origin")
        c.require(c.digest(ssh.read_bytes()) == client.profile["tools"]["ssh"], "SSH tool")
        gitpath.checkout(repo, destination, client.trust.project, entry, ssh)
    return client.verify(metadata, now, version, checkout)


def reject(operation, reason):
    try:
        operation()
    except ValueError as exc:
        if reason in str(exc):
            return
        raise
    raise AssertionError("unexpected authorization: " + reason)


def rehearse(folder, project, jobs, successor, ssh, report=print):
    folder.mkdir()
    first = "v1.0.0"
    git = Draft(folder, project, first, ssh)
    tools = measurements(ssh)
    owner = Authority(project, [git.signer], tools, jobs=jobs)
    profile = owner.profile
    now = TUESDAY
    ledger = folder / "operator.sqlite"
    store = publisher.MemoryStore()
    def source():
        notice = store.read_halt(1)
        return Source(profile["metadata_origin"], store.read_metadata, notice)

    monitor = owner.client(folder / "monitor")
    monitor.enroll()

    def confirm(policy, when):
        monitor.verify(source(), when, first)
        c.require(monitor.history()["policy"] == policy, "public policy mismatch")

    operator = publisher.Publisher(
        ledger, profile, store,
        lambda rev, data, when: tufpath.publish(owner.keys, rev, data, when),
        verify_public=confirm)
    grant = operator.release(
        publisher.Review(project, 1, 0, now, first, git.commit),
        publisher.CIResult(project, git.commit, frozenset(jobs)), git, now)
    c.require(git.phases == {"local", "remote", "post"}, "incomplete Git verification")
    client = owner.client(folder / "reader")
    client.enroll()
    entry = install(client, source(), now, profile["git_origin"], git.remote, first, ssh,
                    folder / "checked")
    c.require(grant["releases"] == [entry], "different published approval")
    report(f"{project}  ALLOW {first}  signed tag and detached checkout verified")

    due = now + 7 * DAY
    renewed = operator.renew(publisher.Renewal(project, 1, 1, due), due)
    client.verify(source(), due, first)
    late = owner.client(folder / "expiry")
    late.enroll()
    late.verify(source(), due + 9 * DAY - 1, first)
    reject(lambda: late.verify(source(), due + 9 * DAY, first), "policy time")
    report(f"{project}  EXPIRE at 216 hours from Tuesday renewal")

    # A request has already left the publisher before emergency activation.
    race = due + 7 * DAY
    store.fault_once("timestamp.json", "in-flight")
    try:
        operator.renew(publisher.Renewal(project, 1, 2, race), race)
    except publisher.Indeterminate:
        c.require(store.in_flight("timestamp.json"), "missing delayed renewal")
    else:
        raise AssertionError("expected uncertainty")
    stop = publisher.EmergencyStop(
        ledger, profile, store, lambda raw: bool(c.authenticate(raw, profile, "stop")))
    stop.activate(owner.stop)
    store.complete_in_flight("timestamp.json")
    reject(lambda: client.verify(source(), race, first), "halted generation")
    concealed = Source(profile["metadata_origin"], store.read_metadata(), None)
    reject(lambda: client.verify(concealed, race, first), "halted generation")
    unaware = owner.client(folder / "unaware")
    unaware.enroll()
    unaware.verify(concealed, race, first)
    reject(lambda: unaware.verify(concealed, race + 9 * DAY, first), "policy time")
    report(f"{project}  STOP survives delayed renewal and replay")
    report(f"{project}  LIMIT unseen stop permits replay before the outstanding deadline")

    # Offline recovery approves a distinct signer, root and exact replacement.
    recovered_at = race + DAY
    replacement = folder / "replacement"
    replacement.mkdir()
    new_git = Draft(replacement, project, successor, ssh)
    new = Authority(project, [new_git.signer], tools, generation=2, jobs=jobs)
    new_entry = publisher.reviewed_tag(
        new.profile, publisher.Review(project, 2, 0, recovered_at, successor, new_git.commit),
        publisher.CIResult(project, new_git.commit, frozenset(jobs)), new_git,
        recovered_at, [entry])
    new_git.verify(new_entry, "local")
    new_git.draft(new_entry)
    new_git.verify(new_entry, "remote")
    fresh = new.policy([entry, new_entry], recovered_at, denied=[first])
    next_source = new.source(fresh)
    checkpoint = owner.checkpoint(renewed, new, fresh)
    next_client = new.client(folder / "reader")
    # A digest supplied independently is modeled here. Never learn it from a mirror.
    def resume(candidate):
        client.recover(next_client, candidate, recovered_at, checkpoint,
                       c.digest(checkpoint), owner.stop, c.encode(renewed))
    reject(lambda: resume(Source(next_source.origin, {}, None)), "TUF")
    reject(lambda: client.verify(concealed, recovered_at, first), "halted generation")
    resume(next_source)
    new_git.publish(new_entry)
    new_git.verify(new_entry, "post")
    reject(lambda: next_client.verify(next_source, recovered_at, first), "withdrawn")
    install(next_client, next_source, recovered_at, new.profile["git_origin"],
            new_git.remote, successor, ssh, folder / "recovered")
    recovered_store = publisher.MemoryStore()
    for name, data in next_source.objects.items():
        recovered_store.put_metadata(name, data)
    recovered = publisher.Publisher(
        replacement / "operator.sqlite", new.profile, recovered_store,
        lambda rev, data, when: tufpath.publish(new.keys, rev, data, when),
        recovery_policy=fresh)
    next_due = now + 21 * DAY
    recovered.renew(publisher.Renewal(project, 2, 1, next_due), next_due)
    current = Source(next_source.origin, recovered_store.read_metadata(), None)
    next_client.verify(current, next_due, successor)
    reject(lambda: next_client.verify(current, next_due, first), "withdrawn")
    report(f"{project}  RECOVER {successor}  {first} remains withdrawn")


def run(report=print):
    ssh = Path(os.environ["LAB_SSH_KEYGEN"])
    with tempfile.TemporaryDirectory() as tmp:
        for project, jobs, successor in (
            ("fake-check-tor", ("ubuntu-latest", "macos-latest"), "v1.0.1"),
            ("orchard", ("build", "lint", "test"), "v2.0.0"),
        ):
            rehearse(Path(tmp) / project, project, jobs, successor, ssh, report)


if __name__ == "__main__":
    run()
