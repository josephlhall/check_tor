"""Integrated cutover using a real pre-transition checker and disposable keys."""

import os
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from . import bolt, contract as c, gitpath, journal, kits, local_peer, numbered, publisher
from . import publication as p
from . import records as r
from . import recovery, watch
from .installed_reader import PublicIntroduction
from .rehearsal import V1, V2, WEEK, refused
from .test_kits import fixture_package


def _input(name, digest, provenance):
    for variable in (name, digest):
        c.require(bool(os.getenv(variable)), f"missing measured rehearsal input {variable}")
    path = Path(os.environ[name])
    c.require(path.is_absolute(), "absolute measured rehearsal input required")
    return kits.MeasuredInput(path, os.environ[digest], provenance, "see distribution")


def legacy_plan(plan):
    checker = _input("LAB_LEGACY_CHECKER", "LAB_LEGACY_SHA384", "pre-transition reader")
    return dict(plan, inputs=dict(plan["inputs"], checker=checker))


def _introduce(site, policy, name):
    pins = site.checkpoint(policy)
    intro = PublicIntroduction(pins.revision, pins.minimum_kit, pins.archive_sha384,
                               pins.url, pins.checker_sha384)
    reader = site.reader(name)
    result = reader.enroll_public(intro, policy["approved"] + 10)
    c.require(result["kit"] == pins.minimum_kit, "incorrect public installation")
    return reader


def _change(site, now, **options):
    policy, preview = site.pub.preview_change(now, now + r.LIFETIME, **options)
    change = p.Change(site.profile["project"], 1, preview["previous"], now,
                      preview["policy_digest"], preview["deadline"])
    return site.pub.change(change, policy, now)


def _configure(site):
    path = site.folder / "config/observer.json"
    journal.save(path, dict(c.decode(path.read_bytes()), coverage=site.coverage))
    site.oversight = local_peer.service(site.folder)
    site.restart()


def stage_history(site, first, plan):
    site.coverage = tuple(r.H(c.encode(row)) for row in first["releases"])
    site.activation = 2
    path = site.root / "coverage.json"
    data = c.encode(dict(kind="coverage-v1", legacy=site.coverage))
    path.write_bytes(data)
    inputs = plan["inputs"] | {
        "dep-coverage": kits.MeasuredInput(path, r.H(data), "synthetic legacy approval", "fixture"),
        "dep-bolt": _input("LAB_GIT_BOLT", "LAB_BOLT_SHA384", "Git Bolt 6.1.0"),
    }
    site.plan = dict(plan, inputs=inputs)
    raw, grant, verified = fixture_package(site.owner, 2, 2, site.plan)
    config = site.folder / "config"
    staged = config / "staged"
    kits.install(verified, staged)
    _configure(site)
    c.require(site.oversight.installed(first) == 1, "staging selected a kit")
    (config / "verifier").rename(config / "old")
    staged.rename(config / "verifier")
    journal.save(config / "installed.json", dict(
        grant=c.decode(grant), measurement=watch.measurement(config / "verifier"),
        application=watch.service_measurement()))
    return c.decode(grant), site.stage(2, raw)


def _activate(site, first, plan, now):
    grant, locations = stage_history(site, first, plan)
    return _change(site, now, kit=grant, locations=locations, activate=True)


def _migrate(site, now):
    def check_mismatch(when):
        # Direct callers may supply inconsistent pins that the public
        # builder rejects. Keep the old selection even when resuming.
        intro = site.introduction
        site.introduction = replace(intro, checker_sha384="0" * 96)
        try:
            client = site.reader()
            refused(lambda: client.upgrade(when), "independent checker pin mismatch")
            state = client.reader._load()
            c.require(state["installed"]["grant"]["body"]["revision"] == 1, "wrong kit selected")
        finally:
            site.introduction = intro

    for index, point in enumerate(("after_staging", "after_switch")):
        check_mismatch(now + 10 * index)
        client = site.reader()
        upgrade = client.reader.upgrade

        def interrupt(boundary):
            if boundary == point:
                raise InterruptedError(point)

        with patch.object(client.reader, "upgrade",
                          side_effect=lambda *args: upgrade(*args, checkpoint=interrupt)):
            try:
                client.upgrade(now + 10 * index + 5)
            except InterruptedError as error:
                c.require(str(error) == point, "unexpected interruption")
            else:
                raise AssertionError("migration did not reach " + point)
        state = client.reader._load()
        c.require(state["installed"]["grant"]["body"]["revision"] == 1 and state["pending"]
                  and state["policy"]["kind"] == "policy-v3", "wrong migration state")
    check_mismatch(now + 20)
    c.require(site.reader().upgrade(now + 30) == 2, "direct migration failed")


def _release(site, version, now, *, interrupt=False):
    git = site.git
    gitpath._git(git.repo, git.repo.parent, "-c", "user.name=Fixture", "-c",
                 "user.email=fixture@example.invalid", "commit", "--allow-empty", "-m", version)
    commit = gitpath._git(git.repo, git.repo.parent, "rev-parse", "HEAD").decode().strip()
    site.git = replace(git, version=version, commit=commit, remote=git.remote.parent / version,
                       tool=site.plan["inputs"]["dep-bolt"].path)
    review = p.Review(site.profile["project"], 1, site.pub.head()["revision"], now, version, commit)
    ci = p.CIResult(review.project, commit, frozenset(site.profile["jobs"]))
    preview = site.pub.preview_release(review, now + r.LIFETIME, ci=ci, git=site.git)
    approval = p.Approval.confirm(review, preview)
    if not interrupt:
        return site.pub.release(approval, ci, site.git, now)
    site.lost = True
    refused(lambda: site.pub.release(approval, ci, site.git, now), "observation failed")
    _, saved = site.pub.archived_batch(review.expected_revision + 1)
    site.restart()
    with patch.object(bolt, "sign", side_effect=AssertionError("companion signed twice")):
        result = site.pub.resume(now + 10, site.git)
    name = r.companion_name(result["commitments"][-1])
    c.require(saved[name] == site.store.reader.get(name) and site.store.uploads[name] == 1,
              "lost receipt changed the reservation")
    return result


def _replace(generation, site, previous, original, now):
    project = site.profile["project"]
    new = generation(site.root, project, 2, site.plan, now, coverage=site.coverage,
                     version="v4.0.0", retained_signers=(site.git.signer,))
    _configure(new)
    git = replace(new.git, tool=site.git.tool)
    review = p.Review(project, 2, 0, now, git.version, git.commit)
    ci = p.CIResult(project, git.commit, frozenset(new.profile["jobs"]))
    digest = git.bolt_expectation()
    entry = publisher.reviewed_tag(new.profile, review, ci, git, now, previous["releases"])
    git.verify(entry, "local", bolt_digest=digest)
    companion = git.sign_companion(new.profile, entry, digest)
    refs = previous["commitments"] + [bolt.reference(companion)]
    first = new.owner.policy(now, entries=previous["releases"] + [entry], denied=previous["denied"])
    first.update(kind="policy-v3", commitments=refs, kit=new.initial,
                 locations=[dict(platform=new.platform, file_id=new.owner.kit_id(1))])
    step = recovery.Transition(site.owner.stop, c.encode(previous),
                               site.owner.transition(previous, new.owner, first),
                               new.reference, c.encode(first))
    batch = new.owner.publish(first)
    for ref in previous["commitments"]:
        batch[r.companion_name(ref)] = r.read_companion(site.store.reader.get, ref)
    batch[r.companion_name(refs[-1])] = companion
    new.restart(clock=lambda: now)
    new.pub.reserve_replacement(site.reference, step, batch, ci, now)
    new.restart(clock=lambda: now + 5)
    c.require(new.pub.resume(now + 5, git) == first, "replacement publication")
    result = new.reader().recover(site.reference, (step,), new.checkpoint(first), now + 20)
    c.require((result["generation"], result["kit"]) == (2, 1), "replacement activation")
    # A new reader starts at the replacement's R1/K1. Both it and the
    # recovered reader must report history only for covered rows.
    fresh = _introduce(new, first, "fresh-replacement")
    for label, reader in (("fresh", fresh), ("recovered", new.reader())):
        latest = reader.checkout(git.version, git.remote, site.root / (label + "-latest"), now + 25)
        c.require(latest == dict(entry, history=True), "replacement proof mismatch")
        legacy = reader.checkout(V1, original, site.root / (label + "-legacy"), now + 30)
        c.require(legacy == first["releases"][0], "replacement mislabeled legacy release")
    retained = new.reader().checkout("v3.0.0", site.git.remote, site.root / "restored", now + 40)
    c.require(retained == dict(previous["releases"][-1], history=True), "retained proof mismatch")
    refused(lambda: new.reader().checkout(V2, site.git.remote, site.root / "denied", now + 60),
            "withdrawn version")


def exercise_history(generation, root, project, plan, cases):
    root.mkdir()
    site = generation(root, project, 1, legacy_plan(plan), r.START)
    first = site.release()
    old = _introduce(site, first, "reader")
    _introduce(site, first, "late")
    original = site.git.remote
    c.require(old.checkout(V1, original, root / "ordinary", r.START + 20)
              == first["releases"][0], "legacy checkout failed")
    now = r.START + 120
    activation = _activate(site, first, plan, now)
    refused(lambda: old.checkout(V1, original, root / "legacy", now + 5), "record fields")
    slot = site.public / numbered.slot(2)
    timestamp = slot.read_bytes()
    slot.unlink()
    refused(lambda: site.reader().upgrade(now + 10), "missing or invalid object")
    slot.write_bytes(timestamp)
    pins = site.checkpoint(activation)
    intro = PublicIntroduction(2, 2, pins.archive_sha384, pins.url, pins.checker_sha384)
    site.introduction = replace(intro, minimum_kit=5)
    refused(lambda: site.reader().upgrade(now + 14), "below independent kit floor")
    site.introduction = replace(intro, archive_sha384="a" * 96)
    refused(lambda: site.reader().upgrade(now + 20), "independent upgrade pins")
    site.introduction = intro
    _migrate(site, now + 30)
    fresh = _introduce(site, activation, "fresh")
    c.require(fresh.checkout(V1, original, root / "retained", now + 70)
              == first["releases"][0], "legacy release mislabeled")
    cases["B01"] = "old checker refuses v3, interrupted migration resumes, V1 remains ordinary"

    now += 120
    second = _release(site, V2, now, interrupt=True)
    covered = site.git.remote
    c.require(site.reader("late").upgrade(now + 20) == 2, "missed activation")
    checked = site.reader().checkout(V2, covered, root / "verified", now + 40)
    c.require(checked == dict(second["releases"][-1], history=True), "missing history result")
    cases["B02"] = "exact release retry and direct upgrade across the transition"
    now += WEEK
    with patch.object(bolt, "_history", side_effect=AssertionError("weekly Bolt execution")), \
            patch.object(bolt, "sign", side_effect=AssertionError("weekly Bolt signing")):
        renewed = site.renew(now)
    c.require(renewed["commitments"] == second["commitments"], "renewal changed coverage")
    denied = _change(site, now + 30, denied=[V2])
    third = _release(site, "v3.0.0", now + 60)
    last = site.public / r.companion_name(third["commitments"][-1])
    raw = last.read_bytes()
    last.unlink()
    dest = root / "refused"
    refused(lambda: site.reader().checkout("v3.0.0", site.git.remote, dest, now + 80),
            "missing or changed release companion")
    c.require(site.reader().reader.history()["policy"] == third and not dest.exists(),
              "failed proof lost an intervening denial")
    last.write_bytes(site.store.reader.get(r.companion_name(second["commitments"][0])))
    refused(lambda: site.reader().checkout("v3.0.0", site.git.remote, dest, now + 90),
            "missing or changed release companion")
    last.write_bytes(raw)
    latest = site.public / numbered.slot(third["revision"])
    hidden = latest.read_bytes()
    latest.unlink()
    refused(lambda: site.reader().checkout(V2, covered, dest, now + 100), "missing or invalid object")
    latest.write_bytes(hidden)
    refused(lambda: site.reader().checkout(V2, covered, dest, now + 110), "withdrawn version")
    c.require(denied["denied"] == third["denied"] and not dest.exists(), "denied checkout escaped")
    cases["B03"] = "renewal retained references, denied V2 survived missing and replayed V3 evidence"
    (site.public / "stop.json").write_bytes(site.owner.stop)
    refused(lambda: site.reader().checkout("v3.0.0", site.git.remote, dest, now + 120),
            "retired generation")
    _replace(generation, site, third, original, now + 180)
    cases["B04"] = "Stop and G2/K1 replacement retained V2 denial and usable V3 history"
    return dict(identity=r.H(site.reference.profile), companion_bytes=len(raw),
                policy_bytes=len(c.encode(third)), kit_bytes=third["kit"]["body"]["assets"][0]["size"])
