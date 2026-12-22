"""Verify archived retirements before activating one current supervised decision."""

from dataclasses import dataclass

from . import contract as c
from . import enrollment, incidents, records as r, tufpath


@dataclass(frozen=True)
class Reference:
    """Independently established profile bytes and pinned initial root."""

    profile: bytes
    anchor: bytes
    pin: str

    def checked(self, project):
        return r.profile(self.profile, self.pin, project, self.anchor)


@dataclass(frozen=True)
class Transition:
    stop: bytes
    predecessor: bytes
    checkpoint: bytes
    replacement: Reference
    initial: bytes
    history: tuple[bytes, ...] = ()


@dataclass(frozen=True)
class Reconstruction:
    """Independent current-generation archive and restored TUF cache floors."""

    policy: bytes
    floors: dict
    time: int
    incident_history_clear: bool


def historical(profile, raw, previous=None, *, coverage=None):
    """Validate an archived decision at its own approval time."""
    candidate = r.decode(raw, 512000)
    c.require("approved" in candidate, "missing archival approval time")
    return r.policy(profile, raw, candidate["approved"], previous, coverage=coverage)


def _with_stop(reader, profile, raw):
    # A signed archived notice carries authority for the stop alone.
    return incidents.inspect(reader.folder, profile,
                             incidents.Evidence(notice=incidents.notice_reply(profile, raw)))


def _history(profile, decisions, previous, coverage):
    for raw in decisions:
        previous = historical(profile, raw, previous, coverage=coverage)
    return previous


def verify_link(current, step, now, initial=None, *, coverage=None):
    """Authenticate the same adjacent generation link on both sides of a handoff."""
    r.decode(step.stop)
    r.decode(step.checkpoint)
    notice = c.authenticate(step.stop, current, "stop")
    checkpoint = c.authenticate(step.checkpoint, current, "recovery")
    c.require(checkpoint["incident"] == c.digest(c.encode(notice)), "archive incident mismatch")
    c.require(checkpoint["predecessor"] == c.digest(step.predecessor), "genuine archive mismatch")
    previous = _history(current, step.history, initial, coverage)
    archive = historical(current, step.predecessor, previous, coverage=coverage)
    replacement = step.replacement.checked(current["project"])
    c.require(replacement["generation"] == current["generation"] + 1
              and checkpoint["replacement"] == step.replacement.pin, "nonadjacent replacement")
    c.require(checkpoint["policy"] == c.digest(step.initial), "replacement initial policy")
    initial = historical(replacement, step.initial, coverage=coverage)
    c.require(initial["revision"] == 1
              and archive["approved"] <= initial["approved"] <= now, "replacement approval")
    c.continuity(archive, initial)
    if archive.get("commitments"):
        covered = archive["releases"][-len(archive["commitments"]):]
        if any(row["version"] not in initial["denied"] for row in covered):
            c.require(current["git_origin"] == replacement["git_origin"],
                      "retained companion requires the original Git origin")
    return checkpoint, replacement, initial


def _chain(reader, prior, steps, local, now):
    """Only a signed, adjacent link can authorize inspecting the next profile."""
    current = prior
    initial = None
    retired = []
    for index, step in enumerate(steps):
        _with_stop(reader, current, step.stop)
        checkpoint, replacement, initial = verify_link(current, step, now, initial, coverage=reader.coverage)
        entry = dict(pin=r.scope(current)["profile"], generation=current["generation"],
                     policy=c.digest(step.predecessor))
        if index == 0 and local is not None:
            local_digest = c.digest(c.encode(local))
            if checkpoint["disputed"] == local_digest and local_digest != entry["policy"]:
                entry["disputed"] = local_digest
            else:
                historical(current, step.predecessor, local, coverage=reader.coverage)
        retired.append(entry)
        current = replacement
    return current, initial, retired


def _require_floors(cache, required):
    present = tufpath.floors(cache)
    c.require(type(required) is dict and required.keys() == present.keys(),
              "independent reconstruction needs complete TUF floors")
    for role, (version, identity) in required.items():
        c.integer(version)
        c.matches(identity, c.HEX, "TUF floor identity")
        current, found = present[role]
        c.require(current > version or (current == version and found == identity),
                  "restored TUF floors")


def _reconstruct(profile, reconstruction, state, now, *, coverage=None):
    c.require(reconstruction is not None and reconstruction.incident_history_clear is True,
              "independent reconstruction of incident history required")
    c.integer(reconstruction.time)
    c.require(now >= reconstruction.time, "reconstructed time regression")
    local = state["policy"] if state else None
    previous = historical(profile, reconstruction.policy, local, coverage=coverage)
    c.require(previous["approved"] <= reconstruction.time, "reconstruction approval time")
    return previous


def _require_independent_checker(reader, prior_pin, old, candidate, candidate_anchor, steps,
                                 independent_checker):
    suspicion = reader._suspicion(prior_pin)
    c.require(suspicion is None or independent_checker is True, "independent recovery checker required")
    if suspicion == "kit":
        compromised = {entry["key"]["keyval"]["public"] for entry in old["kit"]}
        final_authority = r._reserved(candidate) + list(
            tufpath._pub_roles(tufpath.validate_anchor(candidate_anchor).signed))
        c.require(steps and compromised.isdisjoint(final_authority),
                  "independent replacement kit authority required")


def recover(exchange, prior, steps, final, reply, introduction, peer, transport,
            objects, evidence, clock, *, final_history=(), reconstruction=None,
            independent_checker=False):
    """Refuse on missing trust. Commit only the final generation and its usable kit.

    Reference and reconstruction objects represent facts from the independent
    archive. Transport objects are fixtures and never authenticate themselves.
    """
    reader = exchange.reader
    with reader._locked():
        # Independently pinned endpoints may report stops even when an exchange
        # or historical transition is unusable. Keep those observations first.
        try:
            old = prior.checked(reader.project)
            if steps:
                _with_stop(reader, old, steps[0].stop)
        finally:
            candidate = final.checked(reader.project)
            result = incidents.inspect(reader.folder, candidate, evidence())
        state = reader._load(allow_missing=True)
        now = reader._time(state, clock)
        request = exchange._consume(peer, now)
        ask = enrollment._request(request)
        c.require(ask["mode"] == "recover" and ask["prior"] == prior.pin,
                  "wrong starting authority")
        if state is not None:
            c.require(state["pin"] == prior.pin, "stale recovery state")
        _require_independent_checker(reader, prior.pin, old, candidate, final.anchor, steps,
                                     independent_checker)
        c.require(steps is not None and len(steps) <= 16, "recovery chain length")
        cache = reader.cache(candidate)
        retired = []
        if steps:
            local = state["policy"] if state else None
            end, initial, retired = _chain(reader, old, steps, local, now)
            c.require(end == candidate, "incomplete or incorrect recovery path")
            current_from = initial
        else:
            c.require(prior.pin == final.pin, "missing recovery transition")
            current_from = _reconstruct(old, reconstruction, state, now, coverage=reader.coverage)
        c.require(result.allowed, "current recovery authority is refused")
        previous = _history(candidate, final_history, current_from, reader.coverage)
        try:
            current = enrollment.decision(candidate, final.anchor, objects(), now, cache,
                                          previous, tuple(step.checkpoint for step in steps),
                                          coverage=reader.coverage)
            if not steps:
                # A lost cache can be rebuilt from the pinned root and fresh TUF
                # metadata, but the replacement must meet every independent floor.
                _require_floors(cache, reconstruction.floors)
                if state is not None:
                    _require_floors(cache, state["floors"])
                    # Authentication can advance denial/minimum floors even if
                    # package staging fails. Do not clear the restoration flag.
                    reader._remember_policy(state, current.policy, current.deadline)
            staged = exchange._stage_claimed(request, reply, introduction, current, transport, now)
        finally:
            latest = incidents.inspect(reader.folder, candidate, evidence())
        finished = reader._time(state, clock)
        c.require(latest.allowed, "current recovery authority is refused")
        exchange._finish(staged, current, finished)
        return reader._activate(candidate, final.anchor, current.policy, staged.platform,
                                staged.files, current.deadline, finished, cache, state, retired=retired,
                                repair=not steps,
                                final_guard=enrollment.activation_guard(
                                    reader, current, objects, evidence, clock, staged, finished,
                                    active=state if not steps else None))
