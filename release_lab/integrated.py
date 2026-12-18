"""Offline, opt-in exercise with measured executable kits and separate processes."""

import argparse
import json
import os
import resource
import shutil
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from . import contract as c
from . import (
    enrollment,
    journal,
    kits,
    local_peer,
    local_storage,
    native,
    numbered,
    observer,
    publisher,
    recovery,
    renewal,
    schedule,
)
from . import publication as p
from . import records as r
from .git_fixture import LocalGitRelease
from .rehearsal import V1, V2, WEEK, refused
from .test_kits import fixture_package
from .test_schedule import URLS, Provider

RENEW = r.START + WEEK - 3600


def identity(profile, anchor):
    raw = c.encode(profile)
    return recovery.Reference(raw, anchor, c.digest(raw))


class Generation:
    """Test driver only. The installed clients never receive the authority object."""

    def __init__(self, root, project, generation, plan, now):
        self.root = root
        self.folder = root / f"generation-{generation}"
        self.folder.mkdir()
        self.plan = plan
        self.platform = plan["platform"]
        self.git = LocalGitRelease.prepare(self.folder / "git", project, V1 if generation == 1 else V2,
                                           Path(os.environ["LAB_SSH_KEYGEN"]))
        self.owner = r.Authority(project, generation, [self.git.signer], now)
        local_peer.origins(self.owner)
        self.profile, self.anchor = self.owner.profile, self.owner.anchor
        self.reference = identity(self.profile, self.anchor)
        self.public = self.folder / "public"
        raw, grant, verified = fixture_package(self.owner, 1, 1, plan)
        self.initial = c.decode(grant)
        verifier = self.folder / "measured"
        kits.install(verified, verifier)
        local_peer.configure(self.folder, self.profile, self.anchor, self.initial, verifier=verifier)
        self.stage(1, raw)
        self.store = local_storage.Storage(self.folder, self.profile)
        self.peer = observer.Peer("independent")
        self.child = local_peer.Child(self.folder, self.peer)
        self.controller = self.folder / "controller"
        self.controller.mkdir()
        self.ledger = self.controller / "publication.db"
        self.witness = p.Continuity.initialize(root / f"witness-{generation}", self.profile)
        self.oversight = local_peer.service(self.folder)
        self.provider = Provider()
        journal.save(self.folder / "config/notifications.json", dict(start=now, checks=URLS))
        self.pending_check = schedule.Checks({"pending": "https://checks.invalid/pending"}, self.provider)
        self.requests = 0
        self.resumes = 0
        self.stop_calls = 0
        self.lost = False
        self.restart()

    def stage(self, revision, raw):
        file_id = self.owner.kit_id(revision)
        (self.public / ("kit-" + file_id)).write_bytes(raw)
        return [dict(platform=self.platform, file_id=file_id)]

    def observe(self, request, now):
        self.requests += 1
        reply = self.child(request, now)
        if self.lost:
            self.lost = False
            raise TimeoutError("synthetic receipt lost")
        return reply

    def restart(self, clock=None):
        self.gate = observer.Gate(self.controller / "gate", self.profile, self.peer)
        mode = p.NumberedPublication(self.store.reader, self.store.writer("routine"), self.witness)
        self.pub = p.Publisher(self.ledger, self.profile, self.anchor, None, self.owner.publish,
                               self.gate, self.observe, self.oversight.incidents.read_incidents,
                               clock=clock, preflight=self.preflight, numbered=mode)

    def preflight(self, policy, now):
        enrollment.download_package(self.profile, self.anchor, policy, self.platform,
                                    self.store.reader.download)
        # Local equivalent of a separately supervised installation check.
        return self.oversight.installed(policy) >= policy["kit"]["body"]["minimum"]

    def tick(self, now):
        self.provider.now = now
        return schedule.run(local_peer.service(self.folder), now, self.provider)[0]

    def pending(self, now):
        self.provider.now = now
        signal = schedule.pending(self.pub, now, self.pending_check)
        c.require(signal.accepted, "pending alarm unavailable")
        return signal.failed

    def release(self):
        review = p.Review(self.profile["project"], 1, 0, r.START, V1, self.git.commit)
        ci = p.CIResult(review.project, self.git.commit, frozenset(self.profile["jobs"]))
        package = dict(kit=self.initial, locations=[dict(platform=self.platform, file_id=self.owner.kit_id(1))])
        preview = self.pub.preview_release(review, r.START + r.LIFETIME, **package)
        self.store.lost.add(numbered.slot(1))
        first = self.pub.release(p.Approval.confirm(review, preview), ci, self.git, r.START, **package)
        c.require(self.git.inspect(first["releases"][0]) == "published", "missing publication")
        return first

    def renew(self, now):
        review = p.Renewal(self.profile["project"], self.profile["generation"], 1, now)
        preview = self.pub.preview_renewal(now, now + r.LIFETIME)
        self.store.delay.add(numbered.slot(2))
        refused(lambda: self.pub.renew(p.Approval.confirm(review, preview), now), "unconfirmed")
        c.require(self.pending(now), "lost pending alert")

    def guided_renewal(self, now):
        reviews = []
        self.provider.now = now
        self.store.delay.add(numbered.slot(2))

        def approve(preview):
            reviews.append(preview)
            return p.Approval.confirm(p.Renewal(self.profile["project"], 1, 1, now), preview)

        def backoff(seconds):
            self.resumes += 1
            c.require(self.pending(self.provider.now), "lost pending alert")
            # Advance a short simulated interval. The approval is unchanged.
            self.provider.now += 5
            if self.resumes == 1:
                raise InterruptedError("synthetic controller restart")

        for attempt in range(2):
            self.restart(clock=lambda: self.provider.now)
            try:
                second = renewal.run(self.pub, now + r.LIFETIME, approve, self.pending_check,
                                     wait=backoff)
            except InterruptedError:
                c.require(attempt == 0, "unexpected second interruption")
                self.lost = True
            else:
                break
        c.require(len(reviews) == 1 and self.resumes == 2 and not self.pending(self.provider.now)
                  and self.store.uploads[numbered.slot(2)] == 2, "renewal retry accounting")
        self.restart()
        return second

    def deny(self, second, now):
        raw, grant, _ = fixture_package(self.owner, 2, 1, self.plan)
        policy = self.owner.policy(now, second, denied=[V1])
        policy.update(kit=c.decode(grant), locations=self.stage(2, raw))
        review = p.Change(self.profile["project"], 1, 2, now, c.digest(c.encode(policy)), policy["expires"])
        third = self.pub.change(review, policy, now)
        self.store.finish(numbered.slot(2))
        for rev in (2, 3):
            _, batch = self.pub.archived_batch(rev)
            c.require(all(self.store.reader.get(k) == v for k, v in batch.items()), "archive mismatch")
        return third

    def stop(self):
        def verify(raw):
            c.authenticate(raw, self.profile, "stop")
            return raw == self.owner.stop

        read = self.oversight.incidents.read_incidents
        mode = publisher.NumberedStop(self.store.reader.notice, self.store.writer("emergency"),
                                      lambda: read().dns, peers=read().peers, continuity=self.witness)
        emergency = publisher.EmergencyStop(self.ledger, self.profile, None, verify, numbered=mode)
        self.store.delay.add("stop.json")
        notice = self.owner.stop
        self.stop_calls += 1
        refused(lambda: emergency.activate(notice), "unconfirmed")
        (self.public / "dns-0").write_text(r.H(notice))
        c.require(emergency.status(notice).dns == ("matches", "check"), "missing DNS disagreement")
        (self.public / "dns-1").write_text("offline")
        self.stop_calls += 1
        refused(lambda: emergency.activate(notice), "unconfirmed")
        report = emergency.status(notice)
        c.require(report.storage == "valid" and not report.confirmed, "partial stop acknowledgment")
        self.store.finish("stop.json")
        (self.public / "dns-1").write_text(r.H(notice))
        self.stop_calls += 1
        emergency.activate(notice)
        c.require(emergency.status(notice).confirmed and self.store.uploads["stop.json"] == 2,
                  "stop not confirmed")

    def replace(self, prior, old, now):
        review = p.Review(self.profile["project"], 2, 0, now, V2, self.git.commit)
        ci = p.CIResult(review.project, review.commit, frozenset(self.profile["jobs"]))
        entry = publisher.reviewed_tag(self.profile, review, ci, self.git, now, old["releases"])
        policy = self.owner.policy(now, entries=old["releases"] + [entry], denied=old["denied"])
        policy.update(kit=self.initial, locations=[dict(platform=self.platform, file_id=self.owner.kit_id(1))])
        step = recovery.Transition(prior.owner.stop, c.encode(old),
                                   prior.owner.transition(old, self.owner, policy),
                                   self.reference, c.encode(policy))
        archive = self.root / "replacement-seed"
        archive.mkdir(mode=0o700)
        batch = self.owner.publish(policy)
        for name, body in batch.items():
            journal.save(archive / name, {"contents": body.hex()})
        saved = {k: bytes.fromhex(c.decode((archive / k).read_bytes())["contents"]) for k in batch}
        self.restart(clock=lambda: now)
        self.pub.reserve_replacement(prior.reference, step, saved, ci, now)
        # Simulate a restart after reservation and another after losing the
        # receipt. Neither may need signing or a new recovery decision.
        self.restart(clock=lambda: now + 1)
        self.lost = True
        refused(lambda: self.pub.resume(now + 1, self.git), "observation failed")
        c.require(self.git.inspect(entry) == "draft", "replacement promoted without a receipt")
        self.restart(clock=lambda: now + 2)
        confirmed = self.pub.resume(now + 2, self.git, expected=(1, c.digest(step.initial)))
        c.require(confirmed == policy and self.git.inspect(entry) == "published",
                  "unconfirmed replacement")
        self.restart()
        return policy, step

    def reader(self):
        from .installed_reader import Authority, InstalledReader, Trust

        profile = self.profile
        trust = Trust(profile["project"], r.H(self.reference.profile), profile["git_origin"],
                      profile["metadata_origin"], profile["stop_origin"], profile["kit_origin"])
        authority = Authority(self.reference.profile, self.anchor, trust)
        return InstalledReader(self.root / "reader", authority, self.folder, self.platform)

    def checkpoint(self, policy):
        from .installed_reader import Checkpoint

        grant = policy["kit"]["body"]
        url = native.kit_url(self.profile["kit_origin"], policy["locations"][0]["file_id"])
        return Checkpoint(policy["revision"], r.H(c.encode(policy)), policy["expires"],
                          grant["minimum"], grant["assets"][0]["sha384"], url,
                          self.plan["inputs"]["checker"].sha384)

    def replay(self, now, first, third):
        # Hide just the interior timestamp. A fresh reader without a current
        # checkpoint can be shown R1 although an intact R3 is still available.
        def hidden(name):
            return None if name == numbered.slot(2) else self.store.reader.get(name)

        def see(floor):
            return r.fetch(self.profile, self.anchor, numbered.Numbered(self.profile, hidden, floor),
                           now, self.folder / f"fresh-{floor}")[0]

        c.require(see(1) == first and see(3) == third, "unexpected replay result")
        refused(lambda: see(2), "missing or invalid object")

    def alerts(self, due):
        self.provider.faults.update(renewal="reject", withdrawal="drop")
        refused(lambda: self.tick(due + 1), "acceptance incomplete")
        c.require(("withdrawal", True) in self.provider.accepted and
                  ("withdrawal", True, "Signal") not in self.provider.delivered, "silent drop")
        for name in ("stop.json", "dns-0", "dns-1"):
            (self.public / name).unlink()
        self.provider.faults = dict.fromkeys(URLS, "timeout")
        refused(lambda: self.tick(due + 2), "acceptance incomplete")
        self.provider.faults.clear()
        c.require({"missed", "withdrawal"} <= self.tick(due + 3).alerts, "alert lost on restart")


def project_run(root, project, plan):
    cases = {}
    old = Generation(root, project, 1, plan, r.START)
    first = old.release()
    reader = old.reader()
    c.require(reader.enroll(old.checkpoint(first), r.START + 10)["revision"] == 1, "enrollment")
    selected = reader.checkout(V1, old.git.remote, root / "initial", r.START + 30)
    c.require(selected == first["releases"][0], "checkout mismatch")
    c.require(not old.tick(r.START + 60).alerts, "initial schedule")
    cases["I01"] = "confirmed release and supervised checkout"

    second = old.guided_renewal(RENEW)
    c.require(old.reader().checkout(V1, old.git.remote, root / "repeat", RENEW + 30) == selected,
              "repeat checkout mismatch")
    cases["I02"] = "pending until fresh receipt after delayed R2 and lost reply"

    third = old.deny(second, RENEW + 60)
    old.replay(RENEW + 90, first, third)
    cases["I03"] = "LIMIT hidden R2 masks R3 without independent floor"
    c.require(reader.upgrade(RENEW + 120) == 2, "upgrade not selected")
    denied = root / "denied"
    refused(lambda: old.reader().checkout(V1, old.git.remote, denied, RENEW + 150), "withdrawn version")
    c.require(not denied.exists(), "denied checkout escaped")
    cases["I04"] = "K2 installed and R3 denial retained after late R2"

    due = r.START + 2 * WEEK
    # Learn the stop while it is visible. Observe the later suppression separately.
    c.require("missed" in old.tick(due).alerts, "missed renewal cleared")
    due += r.DAY
    c.require(old.provider.silent(due), "missing silence alarm")
    old.stop()
    c.require(("withdrawal", True) not in old.provider.accepted, "unavailable observer sent a signal")
    refused(lambda: reader.checkout(V1, old.git.remote, denied, due + 10), "retired generation")
    old.alerts(due + 20)
    refused(lambda: old.reader().checkout(V1, old.git.remote, denied, due + 30), "retired generation")
    cases["I05"] = "withdrawal and missed renewal survive suppression and provider loss"

    when = due + 120
    new = Generation(root, project, 2, plan, when)
    replacement, step = new.replace(old, third, when)
    restored = new.reader().recover(old.reference, (step,), new.checkpoint(replacement), when + 15)
    c.require(restored["generation"] == 2, "replacement not activated")
    c.require(new.reader().checkout(V2, new.git.remote, root / "recovered", when + 45)
              == replacement["releases"][-1], "replacement checkout mismatch")
    refused(lambda: new.reader().checkout(V1, new.git.remote, denied, when + 60), "withdrawn version")
    cases["I06"] = "supervised G2 permits V2 and preserves V1 denial"

    later = when + WEEK
    backup = root / "old-journal"
    shutil.copyfile(new.ledger, backup)
    new.renew(later)
    expiry = later + r.LIFETIME
    refused(lambda: new.pub.resume(expiry), "validity interval")
    c.require(new.pub.pending_status(expiry).expired and new.pending(expiry), "expired uncertainty lost")
    shutil.copyfile(backup, new.ledger)
    refused(lambda: new.pub.pending_status(expiry), "continuity mismatch")
    new.witness.mark_restored(new.profile)
    refused(lambda: new.pub.resume(expiry), "supervised recovery")
    cases["I07"] = "expired uncertainty and known restore block publication"
    return dict(project=project, cases=cases, identity=r.H(old.reference.profile),
                publisher_https_requests=sum(g.store.exchange.requests for g in (old, new)),
                publisher_https_body_bytes=sum(g.store.exchange.bytes for g in (old, new)),
                receipt_requests=old.requests + new.requests,
                scripted_reviews=dict(release=1, renewal=2, material_change=1, replacement=1),
                scripted_handoffs=2, retries=dict(renewal=old.resumes, stop=old.stop_calls - 1, replacement=1))


def run(plan, *, exercise=project_run):
    results = []
    for project in ("quince", "medlar"):
        with TemporaryDirectory(prefix="integrated-release-") as folder:
            results.append(exercise(Path(folder), project, plan))
        c.require(not os.path.lexists(folder), "temporary exercise remains")
    c.require(results[0]["cases"] == results[1]["cases"]
              and results[0]["identity"] != results[1]["identity"], "project comparison")
    factor = 1 if sys.platform == "darwin" else 1024
    return dict(projects=results, peak_bytes=factor * resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                child_peak_bytes=factor * resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    print(json.dumps(run(kits.read_plan(parser.parse_args().plan)), indent=2))
