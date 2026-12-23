"""Offline v2 reader and durable same-generation verifier kit selection."""

from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import os
from pathlib import Path
import secrets
import shutil
import stat
import tempfile

from . import incidents, journal, tufpath
from . import records as r
from .contract import digest, encode, fields, integer, matches, require


@dataclass(frozen=True)
class Source:
    """Transport fixture supplying independently identified channels."""

    origin: str
    objects: object
    evidence: object
    package: object = None
    git_origin: str | None = None
    validate_package: object = None
    companion: object = None
    introduction: object = None

    def metadata(self):
        return self.objects() if callable(self.objects) else self.objects

    def incident_evidence(self):
        try:
            return self.evidence() if callable(self.evidence) else self.evidence
        except (OSError, ValueError):
            return None


def _sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_slot(path, files):
    work = Path(tempfile.mkdtemp(prefix=".kit-write-", dir=path.parent))
    try:
        for name, data in files.items():
            require(name == Path(name).name and name not in (".", ".."), "kit file name")
            with (work / name).open("xb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        _sync_directory(work)
        work.rename(path)
        _sync_directory(path.parent)
    finally:
        if work.exists():
            shutil.rmtree(work)


def _file_h(path, size):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size == size, "installed kit file size")
        return r.H(stream.read(size + 1))


def _files_match(path, measured):
    try:
        require(stat.S_ISDIR(path.lstat().st_mode), "kit slot is not a directory")
        require({item.name for item in path.iterdir()} == set(measured), "installed kit file set")
        for name, (size, sha384) in measured.items():
            require(type(size) is int and 0 <= size <= 64 * 1024**2, "kit file size")
            require(_file_h(path / name, size) == sha384, "installed kit file digest")
    except OSError as exc:
        raise ValueError("installed kit files unavailable") from exc


def _asset(body, platform):
    row = next((asset for asset in body["assets"] if asset["platform"] == platform), None)
    require(row is not None, "kit does not support this platform")
    return row


class Reader:
    """One durable state store for a reader and project."""

    def __init__(self, home: Path, project: str, *, coverage=None):
        self.coverage = coverage
        matches(project, r"[a-z][a-z0-9-]{0,62}", "reader project")
        self.project = project
        self.home = Path(home)
        self.folder = self.home / project
        self.file = self.folder / "reader-v2.json"
        self.enrolled = self.folder / "reader-v2-enrolled"
        self.restored = self.folder / "reader-v2-restored"
        self.time_floor = self.folder / "reader-v2-time"

    @contextmanager
    def _locked(self):
        self.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (self.folder / "reader-v2.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

    def cache(self, profile):
        return self.folder / ("tuf-v2-" + r.scope(profile)["profile"])

    def _load(self, allow_missing=False):
        if allow_missing and not self.file.exists():
            return None
        require(self.file.is_file(), "missing reader state requires independent recovery")
        state = r.c.decode(self.file.read_bytes())
        fields(state, "format pin profile anchor policy time deadline floors uncertain installed pending history")
        require(type(state["format"]) is int and state["format"] == 1, "unsupported reader state format")
        require(type(state["profile"]) is dict and state["profile"].get("project") == self.project
                and state["pin"] == r.scope(state["profile"])["profile"], "reader state identity")
        if self.restored.exists():
            state["uncertain"] = True
        state["time"] = max(state["time"], self._time_floor())
        return state

    def _require_first_use(self, pin=None, *, public=False):
        require(self._load(allow_missing=True) is None and not self.restored.exists()
                and not self.enrolled.exists(),
                "existing reader requires independent recovery")
        # Report an unresolved incident before a foreign cache, regardless
        # of the order in which the filesystem returns their markers.
        foreign_cache = False
        for marker in self.folder.iterdir():
            name = marker.name
            require(not name.startswith("suspect-v2-"), "independent recovery required")
            require(not name.startswith("kits-v2-"), "installed kit requires independent recovery")
            if public:
                require(name not in ("handoff-v2.json", "handoff-challenges"),
                        "supervised history requires independent recovery")
            # A bare exchange request has no authority yet. Its commit checks
            # the actual pin. Preserve the same-authority cache on preflight retry.
            if pin is None:
                continue
            if name.startswith("tuf-v2-") and name != f"tuf-v2-{pin}":
                foreign_cache = True
            if name.startswith("stop-v2-"):
                require(name == f"stop-v2-{pin}", "prior incident requires independent recovery")
            if name.startswith("holds-") and name != f"holds-{pin}":
                holds = r.c.decode(marker.read_bytes())
                require(type(holds) is dict and not holds, "prior incident requires independent recovery")
            if name.startswith("stop-candidate-") and name != f"stop-candidate-{pin}":
                candidate = r.c.decode(marker.read_bytes())
                fields(candidate, "notice")
                require(candidate["notice"] is None, "prior incident requires independent recovery")
        require(not foreign_cache, "prior metadata requires independent recovery")

    def _commit(self, state):
        journal.save(self.file, state)

    def mark_restored(self):
        with self._locked():
            journal.save(self.restored, {"restore": True})
            state = self._load(allow_missing=True)
            if state is not None:
                self._commit(state)

    def history(self):
        with self._locked():
            state = self._load()
            return {"historical_only": True, "policy": state["policy"], "prior": state["history"]}

    def _slot(self, profile, installation, *, staging=False):
        stem = "staged-" if staging else "kit-"
        suffix = ""
        if "repair" in installation:
            matches(installation["repair"], r"[a-f0-9]{32}", "repair slot identity")
            suffix = "-" + installation["repair"]
        return self.folder / ("kits-v2-" + r.scope(profile)["profile"]) / (
            stem + installation["platform"] + "-" + r.H(encode(installation["grant"])) + suffix)

    def _installation(self, profile, grant, platform, files):
        asset = _asset(r.kit(profile, grant), platform)
        require("manifest.json" in files and r.H(files["manifest.json"]) == asset["manifest"],
                "installed kit manifest binding")
        return {"grant": grant, "platform": platform,
                "files": {name: [len(raw), r.H(raw)] for name, raw in files.items()}}

    def _installed(self, profile, state):
        installed = state["installed"]
        fields(installed, "grant platform files repair" if "repair" in installed else "grant platform files")
        grant = r.kit(profile, installed["grant"])
        asset = _asset(grant, installed["platform"])
        measured = installed["files"]
        require("manifest.json" in measured and measured["manifest.json"][1] == asset["manifest"],
                "installed kit manifest binding")
        _files_match(self._slot(profile, installed), measured)
        return grant["revision"]

    def _activate(self, profile, anchor, policy, platform, files, deadline, now, cache,
                  previous_state=None, *, retired=(), repair=False, final_guard=None):
        """Commit independently verified enrollment or recovery under the project lock."""
        pin = r.scope(profile)["profile"]
        require(profile["project"] == self.project and cache == self.cache(profile), "activation identity")
        integer(now)
        require(now < deadline <= policy["expires"], "activation deadline")
        history = []
        if previous_state is not None:
            require(now >= previous_state["time"], "clock regression")
            history = list(previous_state["history"])
            if previous_state["pin"] == pin:
                r.policy(profile, encode(policy), now, previous_state["policy"], coverage=self.coverage)
                self._check_floors(cache, previous_state["floors"])
                current = r.kit(profile, previous_state["installed"]["grant"])["revision"]
                require(r.kit(profile, policy["kit"])["revision"] >= current, "kit downgrade")
        history.extend(retired)
        installed = self._installation(profile, policy["kit"], platform, files)
        slot = self._slot(profile, installed)
        slot.parent.mkdir(mode=0o700, exist_ok=True)
        _sync_directory(self.folder)
        if os.path.lexists(slot):
            try:
                _files_match(slot, installed["files"])
            except ValueError:
                require(repair, "independent kit repair required")
                # Keep a damaged or interrupted slot out of the active selection.
                installed["repair"] = secrets.token_hex(16)
                slot = self._slot(profile, installed)
        new_slot = not slot.exists()
        if new_slot:
            _write_slot(slot, files)
        _files_match(slot, installed["files"])
        state = {"format": 1, "pin": pin, "profile": profile, "anchor": anchor.hex(), "policy": policy,
                 "time": now, "deadline": deadline, "uncertain": False,
                 "installed": installed, "pending": None, "history": history}
        if final_guard is not None:
            try:
                finished = final_guard()
                integer(finished)
                require(now <= finished < deadline, "activation deadline or clock regression")
            except (OSError, ValueError):
                # An orderly refusal can discard the slot created by this attempt.
                # A slot left by a crash still signals prior installation work.
                if new_slot:
                    shutil.rmtree(slot)
                    if not any(slot.parent.iterdir()):
                        slot.parent.rmdir()
                        _sync_directory(self.folder)
                    else:
                        _sync_directory(slot.parent)
                raise
            state["time"] = finished
        state["floors"] = tufpath.floors(cache)
        with incidents.authorized(self.folder, profile):
            self._commit(state)
            if not self.enrolled.exists():
                journal.save(self.enrolled, {"enrolled": True})
            if self.restored.exists():
                self.restored.unlink()
                _sync_directory(self.folder)
            if repair and self._suspicion(pin) is not None:
                self._suspicion_file(pin).unlink()
                _sync_directory(self.folder)
        return state

    @staticmethod
    def _check_floors(cache, saved):
        current = tufpath.floors(cache)
        require(saved.keys() == current.keys(), "missing trusted TUF floors")
        for role, (version, identity) in saved.items():
            found, seen = current[role]
            require(found > version or (found == version and seen == identity), "restored TUF history")

    def _incident(self, profile, source):
        observation = incidents.inspect(self.folder, profile, source.incident_evidence())
        require(not observation.retired, "retired generation")
        require(not observation.pending, "pending incident hold")
        require(observation.allowed, "unavailable incident evidence")

    def _time_floor(self):
        if not self.time_floor.exists():
            return 0
        floor = r.c.decode(self.time_floor.read_bytes())["time"]
        integer(floor)
        return floor

    def _time(self, state, clock, *, minimum=0):
        now = clock()
        integer(now)
        floor = self._time_floor()
        require(now >= max(floor, minimum, state["time"] if state is not None else 0),
                "clock regression")
        # The floor survives refusal, failed activation, and loss of the main state.
        if now > floor:
            journal.save(self.time_floor, {"time": now})
        if state is not None:
            state["time"] = now
        return now

    def _suspicion_file(self, pin):
        return self.folder / ("suspect-v2-" + pin)

    def _suspicion(self, pin):
        path = self._suspicion_file(pin)
        if not path.exists():
            return None
        reason = r.c.decode(path.read_bytes())["reason"]
        require(reason in ("checker", "kit"), "unknown reader refusal")
        return reason

    def _open(self, profile, anchor, source, clock, trusted, suspect_kit):
        require(profile["project"] == self.project, "reader project")
        try:
            state = self._load()
            pin = state["pin"]
            require(pin == r.scope(profile)["profile"] and state["anchor"] == anchor.hex(),
                    "wrong reader authority")
            reason = self._suspicion(pin)
            if suspect_kit is True and reason != "kit":
                reason = "kit"
                journal.save(self._suspicion_file(pin), {"reason": reason})
            elif trusted is not True and reason is None:
                reason = "checker"
                journal.save(self._suspicion_file(pin), {"reason": reason})
            now = self._time(state, clock)
        finally:
            self._incident(profile, source)
        require(not state["uncertain"] and reason is None, "independent recovery required")
        return state, now

    def _remember_policy(self, state, policy, deadline):
        """A verified policy can raise floors even if the operation later refuses."""
        require(state["pin"] == policy["profile"], "wrong policy history")
        state.update(policy=policy, deadline=deadline, floors=tufpath.floors(self.cache(state["profile"])))
        self._commit(state)

    def _fresh(self, profile, anchor, source, state, now):
        try:
            require(source.origin == profile["metadata_origin"], "metadata origin")
            cache = self.cache(profile)
            self._check_floors(cache, state["floors"])
            policy, deadline = r.fetch(profile, anchor, source.metadata(), now, cache, state["policy"],
                                       coverage=self.coverage)
        except (OSError, ValueError):
            self._incident(profile, source)
            raise
        self._remember_policy(state, policy, deadline)
        return policy, deadline

    @contextmanager
    def _authorized(self, profile, source, state, clock, deadline):
        checked = False
        try:
            self._incident(profile, source)
            with incidents.authorized(self.folder, profile):
                checked = True
                require(self._time(state, clock) < deadline, "decision expired at handoff")
                yield
        finally:
            if not checked:
                self._time(state, clock)

    def verify(self, profile, anchor, source, clock, version, *,
               repo=None, destination=None, ssh=None, bolt_tool=None, trusted=True, suspect_kit=False):
        """Verify the selected release from fresh evidence and optionally expose a checkout."""
        with self._locked():
            state, now = self._open(profile, anchor, source, clock, trusted, suspect_kit)
            current = self._installed(profile, state)
            policy, deadline = self._fresh(profile, anchor, source, state, now)
            final_started = False

            def final():
                nonlocal final_started
                final_started = True
                return self._authorized(profile, source, state, clock, deadline)

            try:
                require(current >= r.kit(profile, policy["kit"])["minimum"], "authenticated kit update required")
                require(version not in policy["denied"], "withdrawn version")
                release = next((row for row in policy["releases"] if row["version"] == version), None)
                require(release is not None, "unapproved version")
                ref = None
                if policy["kind"] == "policy-v3":
                    # check_coverage authenticated the legacy prefix and required
                    # one reference for every later release. Only a negative
                    # index exempts a release, never a missing companion.
                    index = policy["releases"].index(release) - len(self.coverage)
                    if index >= 0:
                        ref = policy["commitments"][index]
                if ref is not None or any(value is not None for value in (repo, destination, ssh)):
                    require(all(value is not None for value in (repo, destination, ssh))
                            and source.git_origin == profile["git_origin"], "source Git origin")
                    check = None
                    if ref is not None:
                        from . import bolt

                        require(callable(source.companion) and bolt_tool is not None,
                                "required history verifier unavailable")
                        raw = r.read_companion(source.companion, ref)
                        digest = bolt.verify(profile, release, raw, ssh)
                        check = bolt.Verifier(digest, bolt_tool)

                    incidents.checkout(repo, destination, self.project, release, ssh, final,
                                       bolt_check=check)
                    return release if ref is None else dict(release, history=True)
                with final():
                    return release
            except (OSError, ValueError):
                if not final_started:
                    self._incident(profile, source)
                raise

    def upgrade(self, profile, anchor, source, clock, platform, *,
                trusted=True, suspect_kit=False, checkpoint=None):
        """Install a higher exact kit using only simulated package and incident adapters."""
        with self._locked():
            state, now = self._open(profile, anchor, source, clock, trusted, suspect_kit)
            current = self._installed(profile, state)
            policy, deadline = self._fresh(profile, anchor, source, state, now)
            if source.introduction:
                try:
                    source.introduction.check_upgrade(profile, policy, platform)
                finally:
                    self._incident(profile, source)
            require(platform == state["installed"]["platform"], "upgrade platform changed")
            offered = r.kit(profile, policy["kit"])
            require(offered["revision"] >= current, "kit downgrade")

            def check_checker_pin(installation):
                # A restart may reuse measured files without another download.
                # Compare the independent pin even on that path, but let a
                # newer signed kit supersede the introduced checker.
                intro = source.introduction
                if intro and offered["revision"] == intro.minimum_kit:
                    checker = installation["files"].get("checker")
                    require(checker and checker[1] == intro.checker_sha384,
                            "independent checker pin mismatch")

            if offered["revision"] == current:
                check_checker_pin(state["installed"])
                with self._authorized(profile, source, state, clock, deadline):
                    return current

            def at(boundary):
                if checkpoint is not None:
                    checkpoint(boundary)

            policy_digest = digest(encode(policy))
            pending = state["pending"]
            if pending is not None and pending["revision"] < policy["revision"]:
                candidate = pending["candidate"]
                # A renewal can authorize the same measured slot at a new deadline.
                if (pending["previous"] == state["installed"] and candidate["grant"] == policy["kit"]
                        and candidate["platform"] == platform):
                    pending.update(policy=policy_digest, revision=policy["revision"])
                else:
                    state["pending"] = pending = None
                self._commit(state)
            if pending is None:
                # The package adapter receives only the authenticated exact file-ID URL.
                # A failed acquisition may race an independent incident response.
                try:
                    files = self._package(profile, anchor, source, policy, platform)
                finally:
                    self._incident(profile, source)
                candidate = self._installation(profile, policy["kit"], platform, files)
                check_checker_pin(candidate)
                pending = {"previous": state["installed"], "candidate": candidate,
                           "policy": policy_digest, "revision": policy["revision"], "status": "planned"}
                state["pending"] = pending
                self._commit(state)
            else:
                candidate = pending["candidate"]
                require(pending["policy"] == policy_digest and pending["previous"] == state["installed"]
                        and candidate["grant"] == policy["kit"] and candidate["platform"] == platform,
                        "staged upgrade requires matching verified decision")
                check_checker_pin(candidate)
                files = None

            slot = self._slot(profile, candidate)
            staged = self._slot(profile, candidate, staging=True)
            slot.parent.mkdir(mode=0o700, exist_ok=True)
            _sync_directory(self.folder)
            if not slot.exists():
                if not staged.exists():
                    if files is None:
                        try:
                            files = self._package(profile, anchor, source, policy, platform)
                        finally:
                            self._incident(profile, source)
                        require(candidate == self._installation(profile, policy["kit"], platform, files),
                                "staged upgrade files changed")
                    _write_slot(staged, files)
                _files_match(staged, candidate["files"])
                pending["status"] = "staged"
                self._commit(state)
                at("after_staging")
            def recheck():
                try:
                    checked = self._time(state, clock)
                finally:
                    self._incident(profile, source)
                fresh, expires = self._fresh(profile, anchor, source, state, checked)
                require(digest(encode(fresh)) == policy_digest and expires == deadline,
                        "approval changed during upgrade")

            at("before_switch")
            recheck()
            with self._authorized(profile, source, state, clock, deadline):
                if not slot.exists():
                    staged.rename(slot)
                    _sync_directory(slot.parent)
            at("after_switch")
            _files_match(slot, candidate["files"])
            # Moving files does not select them. A new minimum may have
            # arrived while the slot was being installed or measured.
            pending["status"] = "switched"
            recheck()
            with self._authorized(profile, source, state, clock, deadline):
                state.update(installed=candidate, pending=None)
                self._commit(state)
                return offered["revision"]

    @staticmethod
    def _package(profile, anchor, source, policy, platform):
        from .enrollment import download_package

        files = download_package(profile, anchor, policy, platform, source.package)
        if source.validate_package is not None:
            source.validate_package(files, policy["kit"])
        return files
