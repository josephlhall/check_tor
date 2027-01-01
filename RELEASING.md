# Releasing check_tor

## What are you trying to do?

| Task | Go to | First decision |
| --- | --- | --- |
| Release a new version | [Prepare and verify the release commit](#prepare-and-verify-the-release-commit), then [Publish a covered release](#publish-a-covered-release) | Are the exact commit, checks, tools, coverage, notes and intended changes ready for review? |
| Renew an unchanged approval | [Renew and monitor](#renew-and-monitor) | Are all substantive choices unchanged and the current evidence trustworthy? |
| Change a kit, location or authority | [Maintain the installation](#maintain-the-installation) and the applicable authority procedure | Which signed inputs, installations and independent instructions have to change together? |
| Decline further installations of one release | [Selective denial](#selective-denial) | Does the complete denial list preserve every prior denial? |
| Respond to a suspected emergency | [Resume, withdraw and recover](#resume-withdraw-and-recover) | Stop routine work. Have you confirmed the signed Stop and both DNS commitments? |
| Resume interrupted work | [Resume, withdraw and recover](#resume-withdraw-and-recover) | What was already authorized, signed, reserved and possibly visible? |
| Recover lost, restored or suspect state | [Resume, withdraw and recover](#resume-withdraw-and-recover) | What independent evidence establishes continuity and incident history? |
| Interpret a notification | [Alert guide](ALERTS.md) | Did the sender report a failure, or did reports stop arriving? |

Release the reviewed `main` commit after the checks for that exact commit
pass. A release consists of an annotated Git tag and a GitHub Release. Users
receive the repository source, so leave generated packages and archives out
of the release assets. If a tag is intended only as a source checkpoint,
record that decision before tagging.

**Historical context.** The `v1.12.0` [release plan](https://github.com/josephlhall/check_tor/issues/100)
introduced **Release Witness**, a software signing system that requires both
conventional and post-quantum signatures. The maintainer approves each
release, and an observer on another network checks the published approval
before the GitHub Release goes live.

Direct users to the [verification guide](VERIFYING.md). The installation page at [verify.josephhall.org](https://verify.josephhall.org/check_tor/) lists the versions readers can verify. The reader checks whether the maintainer’s approval is still valid when someone requests a checkout. Rehearse with disposable keys and synthetic releases. Production changes and publication require separate authorization.

For the public design boundary and history-check rationale, see
[How Release Witness works](RELEASE-WITNESS.md). This runbook remains the
attended maintainer procedure.

Check the actual file inventories of the selected checker, kits and reader
applications. The Kit 2 checkers included Python sources and tests from
`release_lab/`. They contained no repository Markdown. Instructions, bundled
notices and embedded reader inputs have their own measurements. A documentation
change in Git still changes the release candidate and its history digest. Never
replace an artifact under an existing signed grant.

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

## Publish a covered release

### Authorize the candidate

Review the full delta since the last published tag. The `v1.12.0` decision
included the reader capability and the [ordinary scanner changes](MEASUREMENT-VALIDATION.md#ordinary-scan-integrity-and-comparability),
including stricter startup admission and exit 1 without a completion summary
on local processing failure. Treat that as historical context, not a checklist
for a new candidate. Check the actual candidate's compatibility and scientific
comparability before confirming SemVer. Record the maintainer's approval of
the exact commit, version, coverage, trust and recovery channels, alert
coverage, renewal responsibility and residual risks before signing.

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
privately. [G1 commissioning](https://github.com/josephlhall/check_tor/issues/101)
included the first attended Tuesday renewal on December 22, 2026. It preceded
the history cutover. Record the first ordinary renewal retaining a published
companion separately, including elapsed and hands-on time, prompts, retries,
reused inputs and human alert receipt.
Keep the public handoff free of private operational details.

For each release, the maintainer reviews the version, project, full commit ID,
checks, kit, authorized locations, predecessor policy and intended changes.
Read the publisher journal, independent continuity evidence and incident
history. Resolve any outstanding reservation, hold or discrepancy before
proceeding. Record explicit approval and signing intent before creating a tag.
Record the actual approval time and the earliest applicable deadline. A workflow
event, passing CI or a draft on GitHub supplies no maintainer approval.

<a name="activate-history-verification-separately"></a>

### Historical transition to history verification

The initial policy-v3 activation was a one-time material transition. It added
no retroactive commitment to `v1.12.0`. Preserve its frozen legacy coverage,
reader history and transition evidence. Do not repeat `activate=True` for a
routine release or a kit replacement. A new generation has its own separately
authorized transition and recovery procedure.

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
   a successful exit and full equality with the independently established
   `VERIFIED HISTORY` line for the project, version and entire commit ID.
   Record the results with the release evidence.
   Treat any post-promotion mismatch as an incident.

### Renew and monitor

Use the [Tuesday checklist](release_b2/OPERATIONS.md#tuesday-renewal-and-monitoring).
For an interrupted operation, [resolve the original decision](release_b2/OPERATIONS.md#i-approved-something-and-the-process-stopped)
before considering a new one.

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

### Selective denial

A denial changes the signed release list; it is not an unchanged Tuesday
renewal. Reconcile the published decision, local journal, independent
continuity evidence and incident record before preparing the successor.
Retain every earlier denial and add the newly denied version to one complete,
sorted list. Review the exact resulting policy digest, deadline, affected
reader behavior and recovery consequences before approving it. Do not use a
denial to repair an uncertain publication or to clear a withdrawal: preserve
the uncertainty and follow the recovery procedure instead.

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
  check is unresolved. A reader that validated even one DNS hold keeps
  refusing that generation. Normal DNS answers, elapsed time and renewal
  cannot lift the hold. Even a mistaken hold can require deliberate retirement
  and supervised replacement. A verified Stop retires the generation even
  during a DNS outage.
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

#### Confirm the installation address through an independent channel

For routine requests to confirm the reader's installation address, use the
text replacement shortcut `ct-verify` on Apple devices. Its one-line
expansion is:

```text
As the maintainer of check_tor, I confirm the official installation address for its verification reader:  https://verify.josephhall.org/check_tor/  If you already trust this channel as a way to reach me independently of GitHub, compare it with the address in your browser before downloading.
```

Use the same wording in an existing trusted conversation or on an established
social account. The recipient must independently trust that channel as a way to
reach the maintainer. A copy of this text in the repository, a forwarded message
or a screenshot does not by itself establish that trust. This confirmation
identifies the installation address; the reader verifies approval of the
selected release. If the installation address changes, update the shortcut and
any standing public confirmations as part of the independently authenticated
transition.

## Publish an unsigned release only with separate authorization

This is an exception for a separately authorized release. It is not a fallback
for a failed covered-release check. Preserve the failure evidence and use the
[recovery procedure](#resume-withdraw-and-recover) when a covered release
cannot proceed.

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
