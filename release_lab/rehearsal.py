"""Run the Candidate 02 rehearsal on disposable projects, without a network."""

import os
import sqlite3
from collections import Counter
from contextlib import closing
import shutil
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path

from . import contract as c, enrollment, gitpath, incidents, publisher, recovery
from . import journal, native, publication, records as r, tufpath
from .demo import Draft
from .upgrades import Reader, Source
from .records import DAY, PLATFORM, START

V1, V2 = "v1.0.0", "v2.0.0"
WEEK = 7 * DAY
PEER = "supervised-operator"


def refused(operation, *expected):
    """A fault must refuse for the intended reason, never by crashing."""
    try:
        operation()
    except ValueError as error:
        if any(reason in str(error) for reason in expected):
            return
        raise
    raise AssertionError(f"missing refusal for {expected}")


class Releases(Draft):
    """Reuse the pinned Git fixture and its approved signer for both versions."""

    def sign(self, commit):
        """A policy signer outage can leave a valid local tag before reservation."""
        intent = self.folder / ("intent-" + self.version)
        expected = dict(project=self.project, version=self.version, commit=commit, signer=self.signer)
        ref = "refs/tags/" + self.version
        existing = gitpath._git(self.repo, self.repo.parent, "for-each-ref", "--format=%(objectname)", ref)
        if not intent.exists():
            c.require(not existing, "tag already present without recorded review")
            journal.save(intent, dict(expected=expected, tag=None))
        saved = c.decode(intent.read_bytes())
        c.require(saved["expected"] == expected and commit == self.commit, "changed signing intent")
        if existing:
            entry = dict(version=self.version, commit=commit, signer=self.signer,
                         tag=existing.strip().decode("ascii"))
            c.require(saved["tag"] in (None, entry["tag"]), "local tag changed")
            self.verify(entry, "local")
        else:
            c.require(saved["tag"] is None, "recorded tag is missing")
            entry = super().sign(commit)
        if saved["tag"] is None:
            journal.save(intent, dict(expected=expected, tag=entry["tag"]))
        return entry

    def advance(self):
        repo, home = self.repo, self.repo.parent
        (repo / "README.md").write_text("Second synthetic version\n", encoding="ascii")
        gitpath._git(repo, home, "add", "--", "README.md")
        gitpath._git(repo, home, "-c", "user.name=Fixture", "-c",
                     "user.email=fixture@example.invalid", "commit", "--quiet", "-m", "Second")
        self.version = V2
        self.commit = gitpath._git(repo, home, "rev-parse", "HEAD").decode().strip()
        self.published = False
        self.phases = set()
        # Copy to a fresh remote snapshot. Existing Git objects are read-only.
        self.remote = self.folder / "remote-v2"


@dataclass(frozen=True)
class Snapshot:
    """Exact readback for one branch of the simulated timeline."""

    owner: r.Authority
    policy: dict
    objects: dict
    packages: dict

    @property
    def profile(self):
        return self.owner.profile

    @property
    def when(self):
        return self.policy["approved"]

    @property
    def reference(self):
        return recovery.Reference(c.encode(self.profile), self.owner.anchor, self.policy["profile"])

    @property
    def url(self):
        return native.kit_url(self.profile["kit_origin"], self.policy["locations"][0]["file_id"])

    @property
    def package(self):
        return self.packages[self.url]

    def download(self, url):
        if url not in self.packages:
            return enrollment.Download(url, 404)
        return enrollment.Download(url, 200, self.packages[url])

    def source(self, evidence=None):
        return Source(self.profile["metadata_origin"], self.objects,
                      evidence or incidents.normal(self.profile), self.download, self.profile["git_origin"])

    def stop(self):
        return incidents.Evidence(
            tuple(incidents.dns_reply(self.profile, i, r.H(self.owner.stop)) for i in range(2)),
            incidents.notice_reply(self.profile, self.owner.stop))

    def handoff(self, reader, now, prior=None, steps=()):
        """A fresh peer fetches its own view and compares it with its archive."""
        exchange = enrollment.Exchange(reader, PEER)
        request = exchange.request("recover" if prior else "enroll", PLATFORM, now,
                                   prior.pin if prior else None)
        with tempfile.TemporaryDirectory() as tmp:
            current = enrollment.decision(self.profile, self.owner.anchor, self.objects,
                                          now, Path(tmp) / "peer",
                                          transitions=tuple(s.checkpoint for s in steps))
            observed = incidents.inspect(Path(tmp), self.profile, incidents.normal(self.profile))
            reply = enrollment.handoff(request, current, now, archive_checked=True,
                                       confirmed=current.policy == self.policy, allowed=observed.allowed)
        asset = self.policy["kit"]["body"]["assets"][0]
        intro = enrollment.Introduction(self.url, r.H(c.encode(self.profile)), asset["sha384"])
        return exchange, current, reply, intro

    def enroll(self, reader, now=None):
        now = now or self.when
        exchange, current, reply, intro = self.handoff(reader, now)
        staged = exchange.stage(reply, intro, PEER, current, self.download, now)
        enrollment.commit(exchange, staged, self.profile, self.owner.anchor,
                          lambda: self.objects, lambda: incidents.normal(self.profile), lambda: now)

    def recover(self, reader, prior, steps, now, *, presented=None, evidence=None,
                reconstruction=None, history=(), delay=0):
        exchange, _, reply, intro = self.handoff(reader, now, prior, steps)
        offered = presented or self
        recovery.recover(exchange, prior, steps, self.reference, reply, intro, PEER,
                         offered.download, lambda: offered.objects,
                         lambda: evidence or incidents.normal(self.profile), lambda: now + delay,
                         reconstruction=reconstruction, final_history=history)

    def verify(self, reader, now=None, version=V1, evidence=None, **kwargs):
        return reader.verify(self.profile, self.owner.anchor, self.source(evidence),
                             lambda: now or self.when, version, **kwargs)

    def upgrade(self, reader, source=None, **kwargs):
        reader.upgrade(self.profile, self.owner.anchor, source or self.source(),
                       lambda: self.when, PLATFORM, **kwargs)


def transition(old, new, history=(), disputed=None):
    checkpoint = old.owner.transition(old.policy, new.owner, new.policy, disputed)
    return recovery.Transition(old.owner.stop, c.encode(old.policy), checkpoint, new.reference,
                               c.encode(new.policy), tuple(c.encode(s.policy) for s in history))


def crossed(first, second, directory):
    """Exercise two real, pinned TUF repositories with the same release name."""
    directory.mkdir(exist_ok=True)
    for a, b in ((first, second), (second, first)):
        p, other = a.profile, b.profile
        pin = r.scope(p)["profile"]
        cache = directory / p["project"]
        policy = a.policy()
        foreign = b.policy()
        c.require(policy["releases"][0]["version"] == foreign["releases"][0]["version"],
                  "projects must share a version")
        r.profile(c.encode(p), pin, p["project"], a.anchor)
        r.fetch(p, a.anchor, a.publish(policy), START, cache)
        operations = [
            lambda: r.profile(c.encode(other), pin, p["project"], b.anchor),
            lambda: r.profile(c.encode(p), pin, p["project"], b.anchor),
            lambda: r.fetch(p, a.anchor, b.publish(foreign), START, cache),
            lambda: r.policy(p, c.encode(foreign), START),
            lambda: r.policy(p, c.encode(dict(policy, kit=foreign["kit"])), START),
            lambda: r.policy(p, c.encode(dict(policy, releases=foreign["releases"])), START),
            lambda: r.policy(p, c.encode(policy), START, foreign),
            lambda: r.fetch(other, b.anchor, b.publish(foreign), START, cache),
        ]
        for field in ("git_origin", "jobs", "signers", "metadata_origin"):
            value = ["different-job"] if field == "jobs" else other[field]
            operations.append(lambda field=field, value=value: r.profile(
                c.encode(p | {field: value}), pin, p["project"], a.anchor))
        from . import observer
        peer = observer.Peer("observer-" + p["project"])
        foreign_peer = observer.Peer("observer-" + other["project"])
        gate_path = directory / (p["project"] + "-gate")
        observer.Gate(gate_path, p, peer)
        operations.append(lambda: observer.Gate(gate_path, p, foreign_peer))
        for operation in operations:
            try:
                operation()
            except ValueError:
                continue
            raise AssertionError("accepted a crossed input")


def branch(snapshot, policy):
    """Fork the synthetic timeline without editing the source branch or its signatures."""
    return Snapshot(snapshot.owner, policy, snapshot.owner.publish(policy), snapshot.packages.copy())


def reader_cases(folder, git, weeks, passed):
    first, quiet, offer, last, required = weeks

    def enrolled(name):
        reader = Reader(folder / name, git.project)
        first.enroll(reader)
        return reader

    stranger = Reader(folder / "stranger", git.project)
    refused(lambda: enrollment.Exchange(stranger, None).request("enroll", PLATFORM, START),
            "recognized independent peer")
    exchange, decision, reply, intro = first.handoff(stranger, START)
    wrong = replace(intro, package=r.H(b"substitute"))
    refused(lambda: exchange.stage(reply, wrong, PEER, decision,
                                   lambda url: enrollment.Download(url, 200, b"substitute"), START),
            "introduction mismatch")
    reader = enrolled("first")
    target = folder / "verified"
    git_args = dict(repo=git.remote, ssh=git.ssh, destination=target)
    first.verify(reader, **git_args)
    c.require((target / "README.md").is_file(), "missing verified checkout")
    passed("C01", "README and matched substitutions refused, supervised checkout verified")

    # The same policy is enforced on either side of a private checkout.
    fault = enrolled("expiry")
    rejected = folder / "rejected"
    clock = iter((first.policy["expires"] - 1, first.policy["expires"]))
    refused(lambda: fault.verify(first.profile, first.owner.anchor, first.source(),
                                 lambda: next(clock), V1, repo=git.remote, ssh=git.ssh,
                                 destination=rejected), "expired at handoff")
    moved = folder / "moved"
    shutil.copytree(git.remote, moved)
    (moved / "refs" / "tags" / V1).write_text(git.commit + "\n", encoding="ascii")
    refused(lambda: first.verify(reader, repo=moved, ssh=git.ssh, destination=rejected),
            "tag differs")
    c.require(not rejected.exists(), "failed checkout exposed")
    passed("C05", "moved tag and expiry at checkout refused, no destination exposed")

    for step in (quiet, offer, last):
        step.verify(reader)
    required.upgrade(reader)
    required.verify(reader)
    optional = enrolled("optional")
    offer.upgrade(optional)
    required.upgrade(optional)
    required.verify(optional)
    passed("C07", "K1 and K2 advanced directly to K3 under the same authority")

    faults = Counter()
    for boundary in ("after_staging", "before_switch", "after_switch"):
        trial = enrolled(boundary)

        def interrupt(point):
            if point == boundary:
                raise InterruptedError(point)

        try:
            required.upgrade(trial, checkpoint=interrupt)
        except InterruptedError as exc:
            c.require(str(exc) == boundary, "unrelated interruption")
            faults["interruptions"] += 1
        else:
            raise AssertionError("missed upgrade interruption")
        trial = Reader(trial.home, git.project)
        refused(lambda: required.verify(trial), "kit update required")
        c.require(trial.history()["policy"] == required.policy, "lost minimum")
        required.upgrade(trial)
        faults["retries"] += 1
        required.verify(trial)
    passed("C08", "three interrupted switches retained minimum and recovered on retry")

    stale = first.owner.policy(required.when + 1, required.policy, 4, 1)
    refused(lambda: branch(required, stale).verify(reader), "kit rollback")
    conflict = first.owner.policy(offer.when + 1, offer.policy, 2, 2)
    changed = enrolled("conflict")
    offer.verify(changed)
    refused(lambda: branch(offer, conflict).verify(changed), "kit rollback")
    passed("C09", "lower minimum and changed grant at the same K refused")

    newcomer = Reader(folder / "repair", git.project)
    exchange, decision, reply, intro = first.handoff(newcomer, START)
    refused(lambda: exchange.stage(reply, intro, PEER, decision,
                                   lambda url: enrollment.Download(url, 404), START),
            "exact package ID unavailable")
    exchange, decision, reply, intro = first.handoff(newcomer, START)
    refused(lambda: exchange.stage(reply, intro, PEER, decision,
                                   lambda url: enrollment.Download(url + "-named", 200,
                                                                   first.package), START),
            "exact package ID unavailable")
    repair = first.owner.policy(quiet.when, first.policy)
    repair["locations"][0]["file_id"] = "new-id"
    fixed = branch(first, repair)
    fixed.packages[fixed.url] = first.package
    c.require(fixed.package == first.package and fixed.url != first.url, "locator repair")
    fixed.enroll(newcomer)
    fixed.verify(newcomer)
    passed("C10", "named fallback refused, authenticated repair retained exact package")

    held = enrolled("held")
    evidence = incidents.Evidence((incidents.dns_reply(first.profile, 0, r.H(first.owner.stop)),
                                   incidents.dns_reply(first.profile, 1)),
                                  incidents.notice_reply(first.profile))

    def hold(point):
        if point == "after_staging":
            incidents.inspect(held.folder, first.profile, evidence)

    refused(lambda: offer.upgrade(held, checkpoint=hold), "incident hold")
    held = Reader(held.home, git.project)
    refused(lambda: offer.verify(held, offer.when + 73 * 3600), "incident hold")
    passed("C11", "a single hold survived switch refusal, normal DNS and restart")

    # Use a separate reader so the preceding invalid proposal cannot poison this control.
    stopped = enrolled("stopped")
    required.upgrade(stopped)
    stop = required.stop()
    refused(lambda: required.verify(stopped, evidence=replace(stop, dns=(None, None))),
            "retired generation")
    late = branch(required, required.owner.policy(required.when+1, required.policy, 3, 3))
    refused(lambda: late.verify(Reader(stopped.home, git.project)), "retired generation")
    passed("C12", "original G1 stop retired K3 despite DNS outage and later renewal")
    suspect = enrolled("suspect")
    refused(lambda: required.upgrade(suspect, trusted=False), "independent recovery")
    suspect = Reader(suspect.home, git.project)
    refused(lambda: required.upgrade(suspect), "independent recovery")
    refused(lambda: required.verify(suspect), "independent recovery")
    passed("C13", "suspect checker stayed blocked through restart")

    unaware = enrolled("unaware")
    end = required.policy["expires"]
    required.upgrade(unaware)
    required.verify(unaware, end-1)
    refused(lambda: required.verify(unaware, end), "approval window")
    refused(lambda: required.verify(stopped, end-1), "retired generation")
    passed("C17", "LIMIT concealed stop allowed an unaware reader until exclusive expiry")
    return faults


def recovery_cases(folder, git, weeks, second, third, passed):
    first, last = weeks[0], weeks[-1]
    start, renewal, released, denied = second
    prior = first.reference
    one = transition(last, start, weeks[:-1])
    two = transition(denied, third, [renewal, released])
    project = git.project

    # Keep this simulated restore inside a separate branch of synthetic time.
    restored = Reader(folder / "restore", project)
    first.enroll(restored)
    copy = folder / "old-backup"
    shutil.copytree(restored.home, copy)
    weeks[1].verify(restored)
    restored.mark_restored()
    refused(lambda: first.verify(restored, weeks[1].when), "independent recovery")
    refused(lambda: first.enroll(restored, weeks[1].when), "independent recovery")
    refused(lambda: first.recover(restored, prior, [], weeks[1].when),
            "independent reconstruction")
    first.verify(Reader(copy, project), weeks[1].when)
    proof = recovery.Reconstruction(c.encode(weeks[1].policy), restored._load()["floors"],
                                    weeks[1].when, True)
    weeks[1].recover(restored, prior, [], weeks[1].when, reconstruction=proof)
    weeks[1].verify(restored)
    passed("C06", "known restore blocked, LIMIT undetected whole backup accepted unexpired R1")

    for when in (renewal.policy["expires"] - DAY, renewal.policy["expires"] + 1):
        reader = Reader(folder / f"delayed-{when}", project)
        first.enroll(reader)
        refused(lambda: denied.recover(reader, prior, [one], when, presented=released),
                "handoff disagrees")
        refused(lambda: last.verify(reader, when), "retired generation")
        denied.recover(reader, prior, [one], when, history=(c.encode(renewal.policy),
                                                          c.encode(released.policy)))
        denied.verify(reader, when)
        refused(lambda: denied.verify(reader, when, V2), "withdrawn version")
    passed("C14", "R3 refused against R4, only v1 allowed across intermediate expiry")

    reader = Reader(folder / "skipped", project)
    first.enroll(reader)
    refused(lambda: third.recover(reader, prior, [one], third.when), "incomplete")
    corrupt = replace(two, predecessor=c.encode(released.policy))
    refused(lambda: third.recover(reader, prior, [one, corrupt], third.when), "archive mismatch")
    refused(lambda: last.verify(reader, third.when), "retired generation")
    separate = Reader(folder / "third-stop", project)
    first.enroll(separate)
    refused(lambda: third.recover(separate, prior, [one, two], third.when, evidence=third.stop()),
            "authority is refused")
    refused(lambda: third.recover(separate, prior, [one, two], third.when), "authority is refused")
    third.recover(reader, prior, [one, two], third.when)
    c.require([item["generation"] for item in reader.history()["prior"]] == [1, 2],
              "missing archived transition")
    c.require(not reader.cache(start.profile).exists(), "activated intermediate authority")
    third.verify(reader, repo=git.remote, ssh=git.ssh, destination=folder / "recovered")
    refused(lambda: third.verify(reader, version=V2), "withdrawn version")
    passed("C15", "retired G2 authenticated as history only, G3 retained v2 denial")

    # Two inconsistent but individually authenticated forks of the same R.
    forks = [branch(last, last.policy | {"denied": [V1], "expires": last.policy["expires"] - i})
             for i in (1, 2)]
    exception = transition(last, start, weeks[:-1], disputed=forks[0].policy)
    for i, fork in enumerate(forks):
        reader = Reader(folder / f"dispute-{i}", project)
        fork.enroll(reader)
        invalid = replace(exception, predecessor=c.encode(fork.policy))
        refused(lambda: start.recover(reader, prior, [invalid], start.when), "archive mismatch")
        if i == 0:
            start.recover(reader, prior, [exception], start.when)
            start.verify(reader)
        else:
            refused(lambda: start.recover(reader, prior, [exception], start.when),
                    "conflicting policy revision")
            refused(lambda: last.verify(reader, start.when), "retired generation")
    passed("C16", "one exact exception used, other conflict and wrong archives blocked")


def workload(folder, weeks, count, reviews, replacement):
    """Count actual requests on separate routine and recovery timelines."""
    from unittest.mock import patch

    first = weeks[0]
    readers = [Reader(folder / f"cohort-{count}-{i}", first.profile["project"])
               for i in range(count)]
    original = enrollment.Exchange.request
    requests = Counter()

    def traced(exchange, mode, *args, **kwargs):
        requests[mode] += 1
        return original(exchange, mode, *args, **kwargs)

    with patch.object(enrollment.Exchange, "request", traced):
        for reader in readers:
            first.enroll(reader)
        enrollments = requests["enroll"]
        c.require(requests == {"enroll": count}, "unexpected first-use requests")
        requests.clear()
        upgrades = 0
        for week in weeks:
            for reader in readers:
                if week is weeks[-1]:
                    week.upgrade(reader)
                    upgrades += 1
                week.verify(reader)
        contacts = sum(requests.values())
        c.require(not contacts and upgrades == count, "recurring reader supervision")

        # Each challenge has its own window. A slow reader must not hold up the rest.
        steps = [transition(weeks[-1], replacement, weeks[:-1])]
        late = readers[:2] if count == 20 else []
        for reader in readers:
            if reader in late:
                refused(lambda: replacement.recover(reader, first.reference, steps,
                                                    replacement.when, delay=600), "handoff time")
                refused(lambda: weeks[-1].verify(reader, replacement.when + 600), "retired generation")
            else:
                replacement.recover(reader, first.reference, steps, replacement.when)
                replacement.verify(reader)
        for reader in late:
            replacement.recover(reader, first.reference, steps, replacement.when + 601)
            replacement.verify(reader, replacement.when + 602)
        c.require(requests == {"recover": count + len(late)}, "unexpected recovery requests")

    c.require(reviews == ["release", "renew", "kit", "renew", "kit"], "unexpected reviews")
    return (f"readers={count} first-use={enrollments} automatic-upgrades={upgrades} "
            f"routine-contacts={contacts} quiet-approvals={reviews.count('renew')}/2 "
            f"release-reviews={reviews.count('release')} kit-reviews={reviews.count('kit')} "
            f"recovery-requests={requests['recover']} recovery-retries={requests['recover'] - count}")


class Channel:
    """One generation's isolated storage, observer, controller and local archive."""

    def __init__(self, home, owner):
        from . import observer
        self.home = home
        home.mkdir()
        self.owner = owner
        self.profile = owner.profile
        self.store = publisher.MemoryStore()
        self.peer = observer.Peer("observer-" + self.profile["project"])
        self.watcher = observer.Observer(home / "watch", self.profile, owner.anchor,
                                         self.peer, self.installed)
        self.batches = []
        self.signatures = []
        self.reviews = []
        self.packages = {}
        self.stage_package(1, 1)
        self.prepare(1, 1)
        self.operator = self.restart()

    def stage_package(self, k, minimum):
        """Publish inert bytes on an independent exact-ID fixture channel."""
        _, package = self.owner.grant(k, minimum)
        url = native.kit_url(self.profile["kit_origin"], self.owner.kit_id(k))
        c.require(self.packages.setdefault(url, package) == package, "conflicting kit ID")
        return url

    def prepare(self, k, minimum):
        # A prepared local slot is distinct from the copy available to a new reader.
        grant, package = self.owner.grant(k, minimum)
        files = enrollment.validate_package(self.profile, self.owner.anchor, grant, PLATFORM, package)
        self.staged = grant, files, {name: r.H(raw) for name, raw in files.items()}

    def installed(self, policy):
        grant, files, measurements = self.staged
        c.require({name: r.H(raw) for name, raw in files.items()} == measurements,
                  "observer installation changed")
        k = r.kit(self.profile, grant)["revision"]
        proposed = policy["kit"]["body"]
        c.require(k <= proposed["revision"] and (k < proposed["revision"] or grant == policy["kit"]),
                  "observer grant mismatch")
        return k

    def preflight(self, policy, now):
        def download(url):
            c.require(url in self.packages, "kit unavailable at exact ID")
            return enrollment.Download(url, 200, self.packages[url])

        for location in policy["locations"]:
            enrollment.download_package(self.profile, self.owner.anchor, policy,
                                        location["platform"], download)
        c.require(self.installed(policy) >= policy["kit"]["body"]["minimum"],
                  "observer upgrade required")
        return True

    def evidence(self):
        normal = incidents.normal(self.profile)
        notice = self.store.read_halt(self.profile["generation"])
        return replace(normal, notice=incidents.notice_reply(self.profile, notice))

    def restart(self):
        from . import observer

        def sign(policy):
            self.signatures.append(r.H(c.encode(policy)))
            return self.owner.publish(policy)

        def observe(request, now):
            return self.watcher.respond(request, now, self.store.read_metadata, self.evidence)

        gate = observer.Gate(self.home / "controller", self.profile, self.peer)
        return publication.Publisher(self.home / "ledger", self.profile, self.owner.anchor,
                                     self.store, sign, gate, observe, self.evidence,
                                     preflight=self.preflight)

    def record(self, kind, now):
        policy = self.operator.active()
        c.require(policy is not None and policy["approved"] == now, "publication not confirmed")
        files = self.store.read_metadata()
        previous = self.batches[-1].policy if self.batches else None
        found, deadline = r.fetch(self.profile, self.owner.anchor, files, now,
                                  self.home / "readback", previous)
        c.require(found == policy and deadline == self.deadline(now), "incorrect public grant")
        self.batches.append(Snapshot(self.owner, found, files, self.packages.copy()))
        self.reviews.append(kind)
        return self.batches[-1]

    def approval(self, now):
        return (self.profile["project"], self.profile["generation"], len(self.batches), now)

    def deadline(self, now):
        return min(now + self.profile["lifetime"], tufpath.planned_deadline(self.owner.anchor, now))

    def release(self, git, now):
        review = publisher.Review(*self.approval(now), git.version, git.commit)
        ci = publisher.CIResult(git.project, git.commit, frozenset(self.profile["jobs"]))
        previous = self.batches[-1].policy if self.batches else None
        template = self.owner.policy(now, previous)
        assets = dict(kit=template["kit"], locations=template["locations"])
        preview = self.operator.preview_release(review, self.deadline(now), **assets)
        self.operator.release(publication.Approval.confirm(review, preview), ci, git, now, **assets)
        c.require(git.published and git.phases == {"local", "remote", "post"}, "draft verification")
        return self.record("release", now)

    def renew(self, now):
        summary = self.operator.preview_renewal(now, self.deadline(now))
        c.require(not summary["changes"] and not summary["authority_changed"]
                  and summary["previous"] == len(self.batches), "material renewal")
        request = publisher.Renewal(*self.approval(now))
        self.operator.renew(publication.Approval.confirm(request, summary), now)
        c.require(summary == self.operator.summary(), "decision differs from preview")
        return self.record("renew", now)

    def change(self, now, k=1, minimum=1, denied=None):
        updated = self.owner.policy(now, self.batches[-1].policy, k, minimum, denied=denied)
        review = publication.Change(*self.approval(now), c.digest(c.encode(updated)), self.deadline(now))
        self.operator.change(review, updated, now)
        return self.record("kit" if denied is None else "deny", now)

    def retire(self, now):
        previous = self.batches[-1]
        c.require(previous.when < now < previous.policy["expires"], "incident timing")
        self.store.put_halt(self.profile["generation"], self.owner.stop)
        evidence = replace(previous.stop(), notice=self.evidence().notice)
        report = incidents.inspect(self.home / "incident", self.profile, evidence)
        c.require(report.retired and report.stop_sha384 == r.H(self.owner.stop)
                  and report.dns_sha384 == [report.stop_sha384] * 2, "stop delivery")
        return previous


    def seed(self, old, now):
        """Treat generation provisioning as an independently authorized fixture input."""
        initial = self.owner.policy(now, entries=old.policy["releases"], denied=old.policy["denied"])
        c.continuity(old.policy, initial)
        batch = self.owner.publish(initial)
        for name in sorted(batch, key=lambda name: name == publisher.TIMESTAMP):
            self.store.put_metadata(name, batch[name])
        self.operator.seed(initial, now)
        return self.record("recovery", now)


def fork_channel(home, source):
    """Copy a settled ledger and public data. Do not reuse a controller session."""
    channel = Channel(home, source.owner)
    channel.batches = source.batches.copy()
    channel.packages = source.packages.copy()
    current = channel.batches[-1]
    for name in sorted(current.objects, key=lambda name: name == publisher.TIMESTAMP):
        channel.store.put_metadata(name, current.objects[name])
    with closing(sqlite3.connect(source.operator.path)) as src, closing(sqlite3.connect(channel.operator.path)) as dst:
        src.backup(dst)
    c.require(channel.operator.active() == current.policy, "incorrect fork")
    return channel


def publication_cases(folder, source, passed):

    first = source.batches[0]
    due = START + WEEK - 3600
    expiry = due + r.LIFETIME
    for label, now in (("reopen", due+2), ("last-second", expiry-1), ("elapsed", expiry)):
        channel = fork_channel(folder / label, source)
        channel.store.fault_once(publisher.TIMESTAMP, "in-flight")
        try:
            channel.renew(due)
        except publisher.Indeterminate:
            c.require(channel.store.in_flight(publisher.TIMESTAMP), "missing delayed transfer")
        else:
            raise AssertionError("unacknowledged renewal confirmed")
        channel.store.complete_in_flight(publisher.TIMESTAMP)
        captured = channel.store.read_metadata()
        expected = first.owner.policy(due, first.policy)
        raw = c.encode(expected)
        c.require(channel.signatures == [r.H(raw)], "duplicate signing")
        channel.operator = channel.restart()
        if now < expiry:
            channel.operator.resume(now)
            c.require(channel.operator.active() == expected, "failed exact reconciliation")
        else:
            refused(lambda: channel.operator.resume(now), "expir", "deadline", "validity interval")
            archive = first.owner.publish(expected)

            def history(outstanding):
                return publication.HistoricalEvidence(
                    raw, archive, channel.store.read_metadata(), outstanding)

            refused(lambda: channel.operator.reconcile(now, lambda: history(("timestamp.json",))),
                    "outstanding", "uncertain", "settled", "unresolved writes")
            channel.operator.reconcile(now, lambda: history(()))
            c.require(channel.operator.head() == expected and channel.operator.active() != expected,
                      "historical accounting restored expired approval")
        c.require(channel.signatures == [r.H(raw)] and captured == channel.store.read_metadata(),
                  "retry did not reuse reserved bytes")
    passed("C03", "in-flight renewal reconciled after restart with one signature batch")
    passed("C04", "last second accepted, unsettled write refused, expiry became history only")


def oversight_cases(folder, weeks, late, passed):
    from . import observer

    first, second, _, _, required = weeks
    peer = observer.Peer("monitor-" + first.profile["project"])
    grant, package = first.owner.grant()

    def installed(policy):
        enrollment.validate_package(first.profile, first.owner.anchor, grant, PLATFORM, package)
        return grant["body"]["revision"]

    def watcher(name):
        return observer.Observer(folder / name, first.profile, first.owner.anchor, peer, installed)

    def read(watch, sample, now, evidence=None):
        return watch.evaluate(now, lambda: sample.objects,
                              lambda: evidence or incidents.normal(sample.profile))

    monitor = observer.Monitor(folder / "oversight", first.profile, START)
    watch = watcher("late")
    monitor.sample(read(watch, first, START))
    cutoff = START + WEEK
    c.require({"missed", "silence"} <= monitor.alerts(cutoff + 1), "missing independent alarms")
    monitor.sample(read(watch, first, cutoff + 2))
    c.require(monitor.alerts(cutoff + 2) == {"missed"}, "old decision satisfied new week")
    expiry = first.policy["expires"]
    # A separate branch tests expiry and restoration through the real publisher.
    expired = observer.Monitor(folder / "missed-week", first.profile, START)
    def sample(now):
        expired.sample(late.watcher.evaluate(now, late.store.read_metadata, late.evidence))
        return expired.alerts(now)

    c.require(not sample(START) and "expired" in sample(expiry), "missing expiry alarm")
    missed = Reader(folder / "missed-reader", first.profile["project"])
    first.enroll(missed)
    refused(lambda: first.verify(missed, expiry), "approval window")
    resumed = late.renew(expiry + 1)
    resumed.verify(missed)
    c.require(not sample(expiry + 1), "late renewal left alarms active")
    c.require(START + 2*WEEK - expiry == 5*DAY, "missed week outage")
    passed("C18", "late approval restored service, waiting until Tuesday would cost five days")

    timely = observer.Monitor(folder / "timely", first.profile, START)
    on_time = watcher("early")
    result = read(on_time, second, second.when)
    timely.sample(result)
    c.require(result.deadline - (cutoff + WEEK) == 47 * 3600 and not timely.alerts(cutoff),
              "early renewal calendar")
    gate_path = folder / "gate"
    gate = observer.Gate(gate_path, first.profile, peer)
    message = gate.issue(cutoff)
    reply = on_time.respond(message, cutoff, lambda: second.objects,
                            lambda: incidents.normal(first.profile))
    gate.accept(reply, cutoff, result.decision)
    c.require(result.decision[1] == r.H(c.encode(second.policy)), "observer decision")
    passed("C19", "09:00 renewal confirmed, 47 hours left at following cutoff")

    gate = observer.Gate(gate_path, first.profile, peer)
    refused(lambda: gate.accept(reply, cutoff, result.decision), "outstanding", "challenge")
    monitor.sample(read(watch, first, cutoff + 3, first.stop()))
    c.require({"withdrawal", "missed"} <= monitor.alerts(cutoff + 3), "masked withdrawal")
    sink = observer.NotificationSink({"mail": "shared", "chat": "shared"}, dropped={"mail"})
    notices = [item for item in monitor.notify(cutoff + 3, sink) if item.event == "withdrawal"]
    for notice in notices:
        sink.deliver(notice)
        if notice.delivered:
            sink.acknowledge(notice)
    c.require({item.route: item.acknowledged for item in notices} == {"mail": False, "chat": True},
              "route loss hidden")
    sink.offline.add("shared")
    failed = [item for item in monitor.notify(expiry, sink) if item.event == "expired"]
    c.require(len(failed) == 2 and not any(item.accepted for item in failed), "provider outage hidden")
    c.require("withdrawal" in monitor.alerts(expiry), "notification loss cleared incident")
    sink.offline.clear()
    retried = [item for item in monitor.notify(expiry + 1, sink) if item.event == "expired"]
    c.require(len(retried) == 2 and all(item.accepted for item in retried), "missing provider retry")
    passed("C20", "replay refused, withdrawal and missed renewal coexist, shared outage simulated")

    # This observer retains K1. It cannot confirm R5, even if all TUF bytes match.
    stale = watcher("unavailable-upgrade")
    c.require(read(stale, first, START).policy == first.policy, "K1 control")
    minimum = read(stale, required, required.when)
    c.require(minimum.policy is None and "kit" in minimum.error, "incompatible observer confirmed")
    blocked = observer.Gate(folder / "blocked", first.profile, peer)
    query = blocked.issue(required.when)
    answer = stale.respond(query, required.when, lambda: required.objects,
                           lambda: incidents.normal(required.profile))
    expected = (5, r.H(c.encode(required.policy)), required.policy["expires"])
    refused(lambda: blocked.accept(answer, required.when, expected), "unverified")
    stopped = read(stale, required, required.when + 1, required.stop())
    concealed = read(watcher("unavailable-upgrade"), required, required.when + 2)
    c.require(stopped.withdrawal and concealed.withdrawal and concealed.policy is None,
              "obsolete observer forgot withdrawal")
    passed("C21", "stale observer withheld confirmation and retained stop, prepared observer confirmed")


def exercise(folder, git, owner, emit):
    done = set()

    def passed(case, description):
        c.require(case not in done, "duplicate case")
        emit(f"{git.project} {case} {description}")
        done.add(case)

    channel = Channel(folder / "g1", owner)
    first = channel.release(git, START)
    publication_cases(folder, channel, passed)
    late = fork_channel(folder / "late", channel)
    channel.renew(START + WEEK - 3600)
    channel.stage_package(2, 1)
    channel.change(START + 2*WEEK, 2)
    channel.renew(START + 3*WEEK)
    trial = fork_channel(folder / "preflight", channel)
    before = trial.store.read_metadata()
    required_at = START + 4*WEEK
    refused(lambda: trial.change(required_at, 3, 3), "kit unavailable at exact ID")
    location = trial.stage_package(3, 3)
    good = trial.packages[location]
    trial.packages[location] = good[:-1] + b"X"
    refused(lambda: trial.change(required_at, 3, 3), "package digest")
    trial.packages[location] = good
    refused(lambda: trial.change(required_at, 3, 3), "observer upgrade required")
    c.require(trial.store.read_metadata() == before and trial.operator.reservation() is None,
              "preflight exposed a higher minimum")
    channel.stage_package(3, 3)
    channel.prepare(3, 3)
    channel.change(START + 4*WEEK, 3, 3)
    weeks = channel.batches
    faults = reader_cases(folder, git, weeks, passed)
    oversight_cases(folder, weeks, late, passed)

    def replace_generation(previous, generation, now):
        old = previous.retire(now - 300)
        faults["retirements"] += 1
        replacement = Channel(folder / f"g{generation}", r.Authority(
            git.project, generation, [git.signer], now))
        replacement.seed(old, now)
        return replacement

    second = replace_generation(channel, 2, START + 5*WEEK)
    reports = [workload(folder, weeks, size, channel.reviews, second.batches[0]) for size in (1, 20)]
    passed("C22", "MODELED " + " | ".join(reports))
    second.renew(START + 6*WEEK)
    git.advance()
    released = second.release(git, START + 7*WEEK)
    c.require(released.policy["releases"][0]["commit"] != git.commit, "repeated commit")
    second.change(START + 7*WEEK + 3600, denied=[V2])
    third = replace_generation(second, 3, START + 8*WEEK)
    recovery_cases(folder, git, weeks, second.batches, third.batches[0], passed)
    emit(f"{git.project} MODEL switch interruptions={faults['interruptions']} "
         f"switch retries={faults['retries']} retirements={faults['retirements']}. "
         "Human time, key prompts, manual transfers and live DNS edits unmeasured.")
    c.require(done == {f"C{i:02}" for i in range(1, 23)} - {"C02"}, "missing scenario")


def run(report=print):
    ssh = Path(os.environ["LAB_SSH_KEYGEN"])
    with tempfile.TemporaryDirectory(prefix="candidate02-") as scratch:
        root = Path(scratch)
        trials = []
        for project in ("quince", "medlar"):
            folder = root / project
            folder.mkdir()
            git = Releases(folder, project, V1, ssh)
            trials.append((folder, git, r.Authority(project, signers=[git.signer])))
        # Isolate the deliberate substitutions from the two live rehearsal branches.
        crossed(*(r.Authority(git.project, signers=[git.signer]) for _, git, _ in trials),
                root / "crossed")
        for folder, git, owner in trials:
            report(f"{git.project} C02 crossed identities, jobs, signers and trust state refused")
            exercise(folder, git, owner, report)
    c.require(not root.exists(), "temporary rehearsal directory remains")
    report("PASS C01-C22 on both projects. Temporary fixture tree removed.")


if __name__ == "__main__":
    run()
