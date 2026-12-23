# Releasing check_tor

Release the reviewed `main` commit after the checks for that exact commit
pass. A release consists of an annotated Git tag and a GitHub Release. Users
receive the repository source, so leave generated packages and archives out
of the release assets. If a tag is intended only as a source checkpoint,
record that decision before tagging.

Starting with `v1.12.0`, the [release plan](https://github.com/josephlhall/check_tor/issues/100) calls for **Release Witness**, a software signing system that requires both conventional and post-quantum signatures. The maintainer approves each release, and an observer on another network checks the published approval before the GitHub Release goes live.

Direct users to the [verification guide](VERIFYING.md). The installation page at [verify.josephhall.org](https://verify.josephhall.org/check_tor/) lists the versions users can verify. The reader checks whether the maintainer’s approval is still valid when someone requests a checkout. Use the [covered-release procedure](#publish-a-covered-release) for [commissioning](https://github.com/josephlhall/check_tor/issues/101). Rehearse with disposable keys and synthetic releases. External trials, production setup and publication require separate authorization. Leave earlier tags unsigned.

The status statements in the [lab overview](release_lab/README.md) and
[installed reader notes](release_lab/INSTALLED-READER.md) describe the
pre-commissioning build. Those files are part of the measured checker.
Account for documentation changes inside `release_lab/` when comparing
kit inputs. Never replace an artifact under an existing signed grant.

If commissioning is substantially delayed, ask the maintainer whether to wait
or separately authorize an [unsigned maintenance release](#publish-an-unsigned-release).
Reassess the version sequence and first covered version before changing plans.

## Choose the version

Use Semantic Versioning and tag the release `vMAJOR.MINOR.PATCH`.

- Increment MAJOR for an incompatible change to the command, inputs, behavior,
  or output contract.
- Increment MINOR for a backward-compatible scanner capability or other
  substantial user-facing improvement.
- Increment PATCH for backward-compatible fixes, documentation, tests, and
  maintenance.

Review the full range since the last published release before choosing the
next version. Fetch the current branch and tags, then enter the tag from the
published release you are comparing against.

```zsh
git fetch origin main --tags
gh release list --repo josephlhall/check_tor --limit 5
read -r 'previous_tag?Previous published release tag > '
git log --oneline "$previous_tag"..origin/main
git diff --stat "$previous_tag"..origin/main
```

## Prepare and verify the release commit

Make any release documentation changes through the normal review process.
Stage changes by explicit path and inspect the staged diff before committing.
Keep real target lists and raw results outside the repository. Leave
`targets.txt`, `scans/`, and `*.private.txt` out of the staged changes.

```zsh
git status --short
git diff --check
git diff --cached --check
git diff --cached --name-only
```

After confirming the staged paths are safe to inspect, review the changes.

```zsh
git diff --cached
```

Run the [local offline checks](README.md#testing) for the proposed changes.
Once they are merged, update a clean checkout of `main` and record the commit
SHA. Confirm that `git status --short` is empty and the SHA check passes
before continuing. Keep using this `release_commit` in the following steps
so CI verification and tagging refer to the same revision.

```zsh
git switch main
git pull --ff-only origin main
git status --short
release_commit=$(git rev-parse HEAD)
test "$release_commit" = "$(git rev-parse origin/main)"
```

Find the **Offline tests** run for this commit. Set `run_id` to the ID
shown by `gh run list`. Check that the `ubuntu-latest` and `macos-latest`
jobs both succeeded. For covered releases, also require **Reference lab**
to succeed in that exact-commit run. Wait if any required job is missing,
skipped, pending, or unsuccessful.

```zsh
gh run list \
  --repo josephlhall/check_tor \
  --workflow "Offline tests" \
  --branch main \
  --commit "$release_commit" \
  --limit 5
run_id=123456789
gh run view "$run_id" --repo josephlhall/check_tor
```

**Reference lab** tests the measurement reference environment in
`reference-lab/`. For a covered release, also run the separate
[integrated verification procedure](release_lab/INTEGRATED.md#reproduce)
on the exact release commit with the reviewed tools and disposable keys.
Set both `LAB_SSH_KEYGEN` and `LAB_KIT_INPUTS`. Record the full commit,
workflow run and attempt, all three job results and the separate lab and
operator suite counts. Require no skips and compare both runs of each
two-project rehearsal. Match measured checker, helper, dependencies and
kit inputs to the artifacts selected for deployment.

## Publish an unsigned release

Enter the chosen release tag. Create an annotated tag on `release_commit`
and confirm it resolves to that SHA.

```zsh
read -r 'version?New release tag > '
git tag --annotate "$version" --message "check_tor $version" "$release_commit"
git show --no-patch "$version"
test "$(git rev-parse "refs/tags/${version}^{commit}")" = "$release_commit"
```

Once that check passes, push the tag and create the GitHub Release as a
draft. `--verify-tag` requires the tag to exist on the remote.

```zsh
git push origin "refs/tags/$version"
gh release create "$version" \
  --repo josephlhall/check_tor \
  --verify-tag \
  --title "check_tor $version" \
  --draft \
  --generate-notes
```

Review the draft's title and generated notes for completeness and accuracy.
Edit them as needed before publishing. If you saved revised notes in a
file, pass that file to `gh release edit` with `--notes-file`.

```zsh
gh release view "$version" --repo josephlhall/check_tor
```

Publish the reviewed draft.

```zsh
gh release edit "$version" --repo josephlhall/check_tor --draft=false
```

Verify that the remote annotated tag resolves to `release_commit` and the
GitHub Release reports the expected `tagName` with `isDraft: false`.
The `^{}` suffix asks Git for the commit referenced by the annotated tag.

```zsh
remote_commit=$(git ls-remote --exit-code --tags origin "refs/tags/${version}^{}" | cut -f1)
test "$remote_commit" = "$release_commit"
gh release view "$version" --repo josephlhall/check_tor --json tagName,isDraft,url
```

### Recover an unsigned release

If a tag points to the wrong commit and is still local, delete it with
`git tag --delete "$version"` and recreate it on the validated commit.

Keep pushed tags in place during routine recovery. If the tagged code is
sound, correct release notes or other metadata on the existing GitHub
Release. If the tagged code needs a fix, review the fix and release it
as a new patch version.

If the tag push succeeded but GitHub Release creation failed, fix the
publication problem and rerun `gh release create` for the same tag.

## Publish a covered release

### Authorize the candidate

Review the full delta since the last published tag. For `v1.12.0`,
include the reader capability and the [ordinary scanner changes](MEASUREMENT-VALIDATION.md#ordinary-scan-integrity-and-comparability).
Explain stricter startup admission and exit 1 without a completion summary
on local processing failure. Check compatibility and scientific comparability
before confirming SemVer. Record the maintainer's approval of the exact
commit, version, coverage, trust and recovery channels, alert coverage,
renewal responsibility and residual risks before signing.

Use [prior qualification](https://github.com/josephlhall/check_tor/issues/100)
where the platform, tools and assumptions still match. The hosted Linux
runs used emulation. Native Debian 12 passed offline. Repeat on native
x86-64 Debian 12 with the final independent instructions and authenticated
installation and recovery materials. Starting at a known address does not
test unaided discovery. Target other repeats at changed or uncovered cases.

Confirm the approved deployment's independent installation reference, verifier
kits, trust authorities, observer, alert delivery and recovery access before
enabling it. Keep approval and signing authority, the independent installation
reference and recovery custody outside GitHub's control. Use one active
publisher and separate routine, emergency and recovery privileges. Recheck the
actual permissions before enabling writes. The [release lab](release_lab/README.md)
exercises these controls with fixtures. Use the
[operator runbook](release_b2/OPERATIONS.md) for the attended interface and
its separate commissioning checks. Record backup and recovery checks
privately. At commissioning and the first Tuesday renewal, record elapsed
and hands-on time, approvals, key unlocks, retries and human alert receipt.
Keep the public handoff free of private operational details.

For each release, the maintainer reviews the version, project, full commit ID,
checks, kit, authorized locations, predecessor policy and intended changes.
Read the publisher journal, independent continuity evidence and incident
history. Resolve any outstanding reservation, hold or discrepancy before
proceeding. Record explicit approval and signing intent before creating a tag.
Record the actual approval time and the earliest applicable deadline. A workflow
event, passing CI or a draft on GitHub supplies no maintainer approval.

### Activate history verification separately

The [history protocol](release_lab/BOLT.md) applies to future releases after
an explicit material change. It adds no retroactive commitment to `v1.12.0`.
Before activation, independently freeze the legacy tuple list, qualify and
stage the updated reader, kit and observer, and prepare the public upgrade
instructions. Confirm the transition on its own, including fresh enrollment
and an existing reader's upgrade, before approving another release.
Follow the [operator steps](release_b2/OPERATIONS.md#activate-history-verification)
for the exact inputs and restart rules.

### Sign and publish

Use the project identifier pinned in the independent introduction. The
candidate uses `check-tor` for the `josephlhall/check_tor` repository.
The verifier rejects underscores in project identifiers. Never infer the
identifier from the repository name. The signed annotation must contain
exactly `Release <project> <version>` followed by one newline before the SSH
signature. For example, a rehearsal of `v1.12.0` uses
`Release check-tor v1.12.0`. Keep the release notes in the GitHub draft.

1. **Sign and verify locally.** Create an annotated `vMAJOR.MINOR.PATCH` tag on
   the reviewed commit with the dedicated, passphrase-protected OpenSSH
   `ssh-mldsa44-ed25519` release key. Keep the key separate from Git transport
   credentials and out of CI. Use a controlled Git environment and the approved
   hybrid-capable signer and verifier. Disable local object replacements and
   alternative signature backends, including OpenPGP and X.509. Verify by full
   tag object ID. Require a successful verifier exit status, both signature
   components and the exact authorized signer. Compare the project, embedded
   version and direct commit target with the reviewed selection. Record the
   full tag object ID and full commit ID together.
   Under policy-v3, inspect the verified private checkout and review its
   Bolt commitment **before** creating the tag. Require the same comparison
   on the local tag and fresh retrieval of the draft and published release.
   After checking the tag, sign its separate history record once under the
   dedicated namespace using the same release key. Verify both signatures
   and check the signed companion against the digest approved during
   review before reserving publication.
2. **Reserve the signed decision.** Bind the project, version, authorized signer,
   exact tag and direct commit IDs to the independent release policy. Confirm
   the signed policy and effective deadline match the reviewed decision. Preserve
   the exact signed bytes, reserved revision, policy digest, intended GitHub
   release association and publication intent in the journal and independent
   archive before the first public write. Stop if the deadline or decision
   changes.
3. **Push only the verified tag and inspect the draft.** Push the fully qualified
   tag ref and create a GitHub draft against that existing tag. The
   `--verify-tag` flag checks that the tag exists on the remote. It does
   not authenticate its signature.
   Fetch the tag into a fresh clone without checking out source. Verify
   the exact object and its direct commit using the same release controls.
   Confirm the intended repository, tag, draft status, title and release notes.
   Stop if the ref, object, signature, commit or draft association differs
   from the recorded intent.
4. **Confirm the independent publication before promoting the draft.** Publish
   the reserved numbered batch, dependencies first and timestamp last. Check
   for expiry and emergency signals before signing, sending the timestamp,
   promoting the draft and recording completion. Require exact anonymous
   readback and a fresh, authenticated challenge receipt from the independent
   observer on a separate network. Match the revision, policy digest and
   deadline to the reservation. Include the exact new companion before the
   timestamp and require independent confirmation of its availability.
   An observer receipt confirms the policy view and the requested bytes.
   Check the GitHub release state separately.
5. **Read back the published release.** Confirm the expected GitHub release is
   published, then fetch from a fresh clone without checking out source.
   Use the independently authenticated reader procedure to verify the exact
   tag object, check out the full approved commit ID detached and confirm
   `HEAD` and a clean checkout. For a new v3 release require
   `VERIFIED HISTORY`. Record the results with the release evidence.
   Treat any post-promotion mismatch as an incident.

### Renew and monitor

The first approval can happen on any day. Renew on the next Tuesday from
08:00 to 10:00 America/New_York, even if the first approval still has time
left. Continue weekly in that window. Each renewal starts its own lifetime.
If the current deadline falls sooner, act before that deadline. For a
quiet renewal, review the previous policy, proposed policy
digest, actual approval time, earliest expiry and latest independent observation.
One supervised decision suffices for an unchanged release list. Review any
material policy, signer, kit or location change explicitly, including its
new full policy digest. Confirm new kits and locations and observer readiness
before raising installation requirements. Check the independent page against
each new reader digest and kit location. Rehearse both fresh enrollment and
`upgrade` followed by `verify` from the previous kit. Never pre-sign future
approvals.

An approval expires at the earlier of its own deadline and applicable signed
metadata expirations. Its deadline is at most 216 hours after actual approval.
A new timestamp cannot extend it. A reader who misses every withdrawal signal
can still accept an outstanding approval until its effective expiry, assuming
an accurate clock, uncompromised approval authority and no further approvals.
A missed Tuesday can cause an outage of about five days before the following
Tuesday, with a longer outage if metadata expires earlier or recovery is
delayed. Accept the outage when the checks needed for renewal cannot be
completed safely.

When Healthchecks sends an email or Signal message, use the [alert guide](ALERTS.md) to distinguish a reported failure from a missing report. It covers G1 Observation, G1 Renewal, G1 Withdrawal and G1 Pending. A missed renewal and an expired approval can trigger the same alert, so check the actual deadline even if the check comes back up.

Track missed renewals, approaching and past deadlines, interruptions in reporting, unfinished publications and withdrawals separately. Confirm that the maintainer received the alerts on both channels. Healthchecks can accept a report without delivering either message. Investigate any gap in observation or delivery. No gap extends an approval. Exercise a missed renewal and complete the first real scheduled renewal before relying on the schedule.

### Resume, withdraw and recover

- **Interrupted publication.** Follow the [operator recovery steps](release_b2/OPERATIONS.md#interruption-and-recovery)
  to distinguish an interrupted first archive write from lost evidence.
  Reopen the original journal and independent history. If a local tag already
  exists, verify it against the recorded intent before using it. Investigate
  signing failures before retrying. If a push, draft creation or promotion
  may have succeeded, read the remote state and exact objects first. Resume
  only the original unexpired reservation with the same bytes and revision,
  repeating the relevant public checks and obtaining a fresh observer receipt.
  Stop on a mismatch, a continuity gap or an unresolved competing write.
  Preserve reviewed commits and pushed tags. Use a new reviewed version when
  a published version's source needs a fix.
- **Expiry with uncertain publication.** Keep the reservation blocked and
  preserve the evidence. Historical reconciliation needs an independently
  authenticated archive, exact public readback and affirmative settlement of
  outstanding writes. An older visible timestamp or a successful retry
  supplies no settlement proof. If settlement cannot be established, keep the
  generation blocked and use supervised recovery. An expired approval cannot
  authorize publication. Review a successor separately and explicitly deny
  an unresolved release before resuming routine renewal.
- **Withdrawal.** Stop routine decisions. Use the separate emergency path to
  activate the pre-signed generation stop and its validating DNS hold.
  Preserve independent incident evidence and the exact stop. Verify the notice
  on fresh anonymous readback and confirm both expected DNS commitments with
  fresh results from the validating peers before acknowledging delivery. A
  remembered observer refusal can block work but cannot prove current
  delivery. Record partial delivery and alert the maintainer while any
  check is unresolved. A validated hold
  blocks installation while unresolved. A verified stop retires the
  generation even during a DNS outage. A late write, renewal or disappearance
  of the public signal cannot clear a remembered withdrawal.
- **Loss, compromise or restoration.** Pause for supervised recovery when
  publisher or observer state is missing, known restored or suspect, or a
  signer, key or role is compromised. Establish the current state against
  independently retained evidence, including archives, incident records and
  the current authenticated checkpoint. Use the independent recovery authority
  to authorize replacement keys or a new generation as required. Keep
  withdrawal and denial history through any transition and verify the reader
  and publisher both enforce it before resuming. Joint rollback or suppression
  of all evidence can conceal an event. Routine publication cannot resolve
  that uncertainty.

Use the [publication rehearsal](release_lab/NUMBERED-PUBLICATION.md) to exercise
interruption and settlement. Record elapsed operator time, approvals, key
prompts, transfers, notification receipt and recovery effort. Rehearse signer
replacement, compromised roles, independent root recovery, restored state and
algorithm transitions. Verify withdrawal survives routine operations before
enabling publication.

### Maintain the installation

- Keep measured readers for macOS arm64 CPython 3.15 and Linux x86-64
  CPython 3.11–3.14. Recheck the affected combinations on Debian 12/13
  and Ubuntu 24.04/26.04 when rebuilding. For dependency or helper changes,
  review [kit inputs](release_lab/KITS.md), revalidate private python-tuf
  clock, cache and root hooks, and test existing state through upgrade.
- Track the earliest root, role and policy expirations. Plan replacement
  before a shorter lifetime cuts into the next renewal. Review changes to
  the helper or kit separately from an unchanged Tuesday renewal.
- Test discovery from the independent introduction's minimum revision and
  a long-absent reader. [Numbered discovery](release_lab/numbered.py) defaults
  to 128 requests, 16 MiB and 60 seconds, including root checks. Refresh
  the authenticated [introduction](release_lab/INSTALLED-READER.md#prepare-the-independent-introduction)
  and reader pins before approaching any bound. Retain numbered history,
  prior roots, kits, withdrawals and transition evidence. If an existing
  reader cannot catch up safely, preserve its state for supervised recovery.
