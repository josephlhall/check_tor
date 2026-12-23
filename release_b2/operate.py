"""Supervised Release Witness operations. Only trusted local code supplies custody inputs."""

from dataclasses import dataclass
import json
from pathlib import Path
import tempfile
import time
from urllib.parse import urlsplit

from release_lab import channel, enrollment, evidence, journal, kits, native, observer, publisher, renewal, schedule
from release_lab import contract as c, publication as p, records, recovery, tufpath
from . import history, hosting


def _now():
    return int(time.time())


@dataclass(frozen=True)
class Site:
    """Owner-provisioned outside Git and outside the routine publisher's restore domain."""

    project: str
    profile_sha384: str
    repository: str
    repository_id: int
    public_bucket: str
    private_bucket: str
    initialization_id: str
    resolvers: tuple[str, str]
    witness: Path
    predecessor_sha384: str | None = None
    coverage: tuple[str, ...] | None = None
    bolt_sha384: str | None = None

    def load(self, profile_bytes, root):
        c.require(records.H(profile_bytes) == self.profile_sha384, "independent profile mismatch")
        profile = records.profile(profile_bytes, c.digest(profile_bytes), self.project, root)
        c.require(profile["git_origin"] == "https://github.com/" + self.repository
                  and not profile["dns"].endswith(".invalid")
                  and self.public_bucket != self.private_bucket, "wrong deployment")
        for url in (*self.resolvers, profile["metadata_origin"], profile["stop_origin"],
                    profile["kit_origin"]):
            c.require(not urlsplit(url).hostname.endswith(".invalid"), "test endpoint")
        reader = native.AnonymousReader(profile, channel.https)
        incident = evidence.Reader(profile, self.resolvers, reader.notice, exchange=channel.https)
        return profile, reader, incident

    def archive(self, profile, grants, role):
        return history.open_history(records.scope(profile), self.private_bucket,
                                    self.initialization_id, *grants(), role=role)


class _PublicWriter:
    """Use the same scoped Native v4 tickets as the hosted rehearsal."""

    def __init__(self, profile, bucket, role, grant, guard):
        _, origins = native._read_origins(profile)
        host, name, prefix = origins[0 if role == "routine" else 1]
        self.prefix, self.role, self.guard = prefix + "/", role, guard
        self.bucket = bucket
        self.api, download, self.token = history._grant(grant, bucket, self.prefix, ["writeFiles"])
        allowed = grant["apiInfo"]["storageApi"]["allowed"]
        c.require(allowed["buckets"][0].get("name") == name and host == "https://" + download,
                  "public mirror differs from reviewed bucket")

    def put(self, name, body):
        limit = native._object_limit(self.role, name)
        c.require(type(body) is bytes and 0 < len(body) <= limit, "public object size")
        ticket = history._request(self.api, history._API + "get_upload_url", self.token,
                                  data={"bucketId": self.bucket})
        self.guard()
        history._upload(ticket, self.bucket, self.prefix + name, body)


def withdraw(site, profile_bytes, root, ledger, notice, digest, writer, grants):
    """Independent emergency device. DNS activation is manual and checked on readback."""
    profile, reader, incident = site.load(profile_bytes, root)
    c.require(records.H(notice) == digest, "wrong retained stop")
    c.authenticate(notice, profile, "stop")
    archive = history.EmergencyRecorder(records.scope(profile),
                                       lambda: site.archive(profile, grants, "emergency"))
    mode = publisher.NumberedStop(reader.notice,
        _PublicWriter(profile, site.public_bucket, "emergency", writer, lambda: None),
        lambda: incident.read_incidents().dns, p.Continuity(site.witness),
        peers=incident.read_incidents().peers, history=archive)
    emergency = publisher.EmergencyStop(ledger, profile, None, lambda raw: raw == notice,
                                        numbered=mode)
    emergency.activate(notice)


def _preserve(witness, revision, raw, batch, summary, git, entry):
    # The private B2 history binds digests. Keep the recoverable bytes too,
    # under the same publisher lock and before the first public mutation.
    path = witness.with_name(f"{witness.name}.reservation-{revision}.json")
    c.require(entry is None or git is not None, "hosting adapter required for release")
    release = None if entry is None else git.archive(c.decode(entry))
    body = c.encode(dict(release=release, policy=raw.hex(), summary=summary.hex(),
                         objects={name: value.hex() for name, value in batch.items()}))
    c.require(not path.is_symlink(), "linked reservation archive")
    if not path.exists():
        p.Continuity(witness).archive_creation(revision, raw)
        journal.replace(path, body)
    c.require(not path.is_symlink() and path.read_bytes() == body, "reservation archive mismatch")


def _confirm(preview, **context):
    # Do not expose the full kit signature envelope in the human review.
    display = dict(preview)
    if display.get("kit"):
        display["kit"] = records.H(c.encode(display["kit"]))
    if "kit" in display.get("changes", {}):
        display["changes"] = dict(display["changes"])
        display["changes"]["kit"] = {
            side: records.H(c.encode(grant)) if grant else None
            for side, grant in display["changes"]["kit"].items()
        }
    print(json.dumps(dict(context=context, decision=display), sort_keys=True, indent=2))
    if input("Type APPROVE to authorize this exact decision: ") != "APPROVE":
        raise p.PublicationError("decision not approved")
    return _now()


def _checks(url):
    return schedule.Checks({"pending": url}, channel.https)


def pending(site, profile_bytes, root, folder, url):
    """No SSH session, writer, signing key or challenge invalidation on the timer."""
    profile, _, _ = site.load(profile_bytes, root)
    ledger = p.PendingLedger(folder / "publication.db", records.scope(profile),
                             p.Continuity(site.witness))
    checks = _checks(url)
    # Missing publisher storage also takes its sample lock offline.
    signal = schedule.pending(ledger, _now(), checks) if folder.is_dir() else checks.signal("pending", True)
    c.require(signal.accepted, "pending signal unconfirmed")
    return signal.failed


class Controller:
    """One attended operation per process. Trust inputs come from the owner, never a checkout."""

    def __init__(self, site, profile_bytes, root, folder, *, peer, host, account, identity,
                 known_hosts, host_pin, writer, grants, keys, pending_url, installed_grant,
                 initialize=False):
        self.site, self.folder, self.root = site, folder, root
        profile, reader, incident = site.load(profile_bytes, root)
        self.profile = profile
        self.checks = _checks(pending_url)
        scope = records.scope(profile)
        name = observer.Peer(peer)
        c.require(records.H(known_hosts.read_bytes()) == host_pin, "observer host pin changed")
        ssh = channel.SSH(name, scope, host, account, identity, known_hosts)
        ssh.command()
        gate_path, ledger = folder / "gate.db", folder / "publication.db"
        c.require(not site.witness.resolve().is_relative_to(folder.resolve()),
                  "keep independent continuity outside publisher state")
        archive = site.archive(profile, grants, "history")
        public = _PublicWriter(profile, site.public_bucket, "routine", writer, self._guard)
        if initialize:
            folder.mkdir(mode=0o700)
            witness = p.Continuity.initialize(site.witness, profile)
        else:
            witness = p.Continuity(site.witness)
            for path in (gate_path, ledger, site.witness):
                c.require(path.is_file() and not path.is_symlink() and path.stat().st_size,
                          "lost state requires independent recovery")

        self._until = None

        def preserve(revision, raw, batch, summary, git, entry):
            self._until = c.decode(summary)["deadline"]
            _preserve(site.witness, revision, raw, batch, summary, git, entry)

        mode = p.NumberedPublication(reader, public, witness, history=archive, preserve=preserve)

        def observe(request, now):
            c.require(records.H(known_hosts.read_bytes()) == host_pin, "observer host pin changed")
            if self._until is not None:
                self._until = min(self._until, c.decode(request)["until"])
            return ssh(request, now)

        def preflight(policy, now):
            # Independently confirmed during observer installation. The subsequent
            # challenge still has to prove the running service saw this decision.
            c.require(records.H(c.encode(policy["kit"])) == installed_grant,
                      "confirm observer installation for this grant")
            for location in policy["locations"]:
                platform = location["platform"]
                files = enrollment.download_package(profile, root, policy, platform, reader.download)
                if policy["kind"] == "policy-v3":
                    kits.from_members(profile, platform, files, policy["kit"], root,
                                      coverage=site.coverage)
            return True

        def sign(policy):
            roles = keys()
            c.require(set(roles) == {"targets", "snapshot", "timestamp"}, "routine roles only")
            root_roles = tufpath.validate_anchor(root).signed.roles
            for role, pair in roles.items():
                c.require(len(pair) == 2 and {key.public_key.keyid for key in pair}
                          == set(root_roles[role].keyids), "wrong role signers")
            self._guard()
            return tufpath.publish(roles, policy["revision"], c.encode(policy), policy["approved"])

        self.pub = p.Publisher(ledger, profile, root, None, sign,
                               observer.Gate(gate_path, profile, name), observe,
                               incident.read_incidents, clock=_now, preflight=preflight, numbered=mode,
                               coverage=site.coverage)

    def _guard(self):
        # Refresh after local key unlock, GitHub inspection or B2 ticket acquisition.
        self.pub._check_running()
        self.pub._quiet()
        c.require(self._until is not None and self.pub._now(_now()) < self._until,
                  "approval or receipt expired")

    def _github(self, version, commit, signer, **options):
        c.matches(version, c.VERSION, "version")
        c.require(signer in self.profile["signers"], "unapproved tag signer")

        return hosting.GitHubRelease(repository=self.site.repository,
            repository_id=self.site.repository_id, project=self.site.project,
            version=version, commit=commit, signer=signer, guard=self._guard,
            state=self.folder / f"github-{version}.json", bolt_sha384=self.site.bolt_sha384,
            **options)

    def release(self, version, commit, signer, run_id, attempt, *, kit=None, locations=None, **options):
        c.integer(run_id)
        c.integer(attempt)
        head = self.pub.head()
        c.require(head is not None or self.profile["generation"] == 1,
                  "supervised replacement required")
        review = p.Review(self.site.project, self.profile["generation"],
                          head["revision"] if head else 0, _now(), version, commit)
        deadline = tufpath.planned_deadline(self.root, _now())
        # The private path is operator context only. Never journal it or depend
        # on its continued existence when resuming an exact reservation.
        with tempfile.TemporaryDirectory(dir=self.folder) as tmp:
            tree = Path(tmp) / "review"
            git = self._github(version, commit, signer, run_id=run_id, attempt=attempt,
                               review_tree=tree, **options)
            ci = git.ci()
            package = dict(kit=kit, locations=locations)
            preview = self.pub.preview_release(review, deadline, ci=ci, git=git, **package)
            self._until = preview["deadline"]
            context = {"review_tree": str(tree)} if "bolt_digest" in preview else {}
            approved = _confirm(preview, signer=signer, repository=self.site.repository,
                                run=run_id, attempt=attempt, title=options["title"],
                                notes=options["notes"], **context)
            approval = p.Approval.confirm(review, preview, approved_at=approved)
            c.require(git.ci() == ci, "CI changed after review")
            if "bolt_digest" in preview:
                git.recheck_review(preview["bolt_digest"])
        return self.pub.release(approval, ci, git, _now(), **package)

    def resume_release(self, revision, policy_digest, version, commit, signer, **options):
        saved = self.pub.reservation()
        c.require(saved and saved["operation"] in ("release", "replacement") and
                  (saved["revision"], saved["policy_digest"]) == (revision, policy_digest),
                  "no matching pending release")
        self._until = saved["deadline"]
        git = self._github(version, commit, signer, **options)
        return self.pub.resume(_now(), git, expected=(revision, policy_digest))

    def replacement(self, prior, step, batch, run_id, attempt, **options):
        """Import only an independently authorized adjacent generation and signed tag."""
        c.require(records.H(prior.profile) == self.site.predecessor_sha384, "wrong prior authority")
        _, profile, policy = recovery.verify_link(prior.checked(self.site.project), step, _now(),
                                                  coverage=self.site.coverage)
        c.require(profile == self.profile and self.pub.head() is None and self.pub.reservation() is None,
                  "wrong replacement or existing reservation")
        entry = policy["releases"][-1]
        batch = batch.copy()
        with tempfile.TemporaryDirectory(dir=self.folder) as tmp:
            tree = Path(tmp) / "review"
            git = self._github(entry["version"], entry["commit"], entry["signer"],
                               run_id=run_id, attempt=attempt, review_tree=tree, **options)
            ci = git.ci()

            def confirm(summary):
                # The publisher has checked the signed policy and exact batch.
                # Authenticate the new tag and companion before committing to import.
                digest = None
                context = {}
                if policy.get("commitments"):
                    raw = records.read_companion(batch.get, policy["commitments"][-1])
                    digest = git.review_replacement(profile, entry, raw)
                    context.update(review_tree=str(tree), bolt_digest=digest)
                imported = _confirm(summary, run=run_id, attempt=attempt, repository=self.site.repository,
                                    title=options["title"], notes=options["notes"], **context)
                c.require(git.ci() == ci, "CI changed after review")
                if digest is not None:
                    git.recheck_review(digest)
                git.bind_replacement(entry, bolt_digest=digest)
                return imported

            self.pub.reserve_replacement(prior, step, batch, ci, _now(), confirm=confirm)
        return self.pub.resume(_now(), git, expected=(1, c.digest(step.initial)))

    def change(self, *, denied=None, kit=None, locations=None, activate=False):
        policy, summary = self.pub.preview_change(
            _now(), tufpath.planned_deadline(self.root, _now()),
            denied=denied, kit=kit, locations=locations, activate=activate)
        self._until = summary["deadline"]
        approved = _confirm(summary)
        review = p.Change(self.site.project, self.profile["generation"], summary["previous"],
                          approved, summary["policy_digest"], summary["deadline"])
        return self.pub.change(review, policy, _now())

    def resume_change(self, revision, policy_digest):
        saved = self.pub.reservation()
        c.require(saved and saved["operation"] == "change", "no pending material change")
        return self.pub.resume(_now(), expected=(revision, policy_digest))

    def renew(self):
        def confirm(preview):
            self._until = preview["deadline"]
            approved = _confirm(preview)
            request = p.Renewal(self.site.project, self.profile["generation"],
                                preview["previous"], preview["approved"])
            return p.Approval.confirm(request, preview, approved_at=approved)

        with self.pub.history.store.reuse_reads():
            return renewal.run(self.pub, tufpath.planned_deadline(self.root, _now()),
                               confirm, self.checks)
