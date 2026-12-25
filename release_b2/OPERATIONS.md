# Release Witness operator runbook

These operations can write to real services. Use the [offline exercise](../release_lab/INTEGRATED.md)
to qualify the code. A passing exercise supplies no permission to commission
a site or publish a release. Follow [RELEASING.md](../RELEASING.md) for those decisions.

For the public design boundary, history-companion rationale and reader limits,
see [How Release Witness works](../RELEASE-WITNESS.md). Keep deployment-specific inputs in separate private records.

## Which code to use

| Task | Existing implementation and source of authority | What to retain |
| --- | --- | --- |
| Install and verify | [Public reader](../release_lab/INSTALLED-READER.md) from the recognized independent introduction | Private reader history and exact checkout ID |
| Release | `operate.Controller`, `publication.Publisher`, `hosting.GitHubRelease` and Git verification | Human decision, CI attempt, signed tag and policy, draft ID, receipt and public readback |
| Renew | `Controller.renew` calls `renewal.run` with an advancing clock and the same publisher | One approval or an exact retry of the saved reservation |
| Publish and audit | Native anonymous reads, scoped v4 uploads and [private version history](README.md) | Signed bytes outside the publisher backup, immutable version evidence and independent continuity checkpoint |
| Observe | `watch.Service`, restricted SSH and `schedule.run` on another network | Local history, independent alerts and authenticated challenge responses |
| Detect unfinished work | `operate.pending` on the controller | Separate Pending check and a timeout if the controller goes silent |
| Withdraw | `operate.withdraw`, retained signed stop and manual DNS control | Emergency intent, readbacks, outcome and human receipt |
| Recover | `InstalledReader.recover`, `recovery.verify_link` and `Controller.replacement` | Independently confirmed history and any signed transition |

The publisher's independently retained **continuity record** helps resolve an
interrupted decision. The **network observer** reads a public view and returns
an authenticated challenge response. The observer is operated by the same
maintainer. Use *continuity witness* only for the storage or API term used by
the implementation.

The original demo, shared-name publisher, local Git host, synthetic peers,
`rehearsal` and `integrated` are test drivers. The disposable hosting and SSH
trials informed the adapters below. Their temporary scripts, credentials and
test identities are unnecessary. Keep the operator package off the observer
and out of reader kits.

## Tuesday renewal and monitoring

Review on Tuesday, 08:00–10:00 America/New_York, or earlier if a deadline
requires it. Never pre-sign future approvals. If work stopped, start with
[interruption triage](#i-approved-something-and-the-process-stopped).
Use the [attended setup](#prepare-an-attended-session) before any call.

1. Before the decision, check pending operations, incident channels,
   observation, the prior policy, kit, locations, releases, denials,
   commitment references, clock and earliest expiry.
2. For an unchanged decision, call `ctl.renew()`. At the prompt, compare the current and proposed decision, time, effective
   deadline and policy digest. An unchanged renewal needs one attended
   decision. A changed list, denial, kit or location needs material review.
3. After publication, confirm exact readback, observation, incident status,
   no pending work, the next deadline and actual human alert delivery.

The helper retries transient
failures with fresh challenges. The committed references stay unchanged.
An unchanged renewal needs no new Bolt measurement, companion signature,
upload of the companion, extra prompt or scheduled Bolt job. A later timestamp
cannot extend approval. A reserved renewal resumes without another
approval. A change in kit, locations, release list or denials needs a separate
material review. Add a release with `ctl.release`. For a denial call
`ctl.change(denied=versions)` with the complete sorted list including all prior
denials. For a kit or location change pass `kit=signed_kit, locations=locations`
to `ctl.change` after independent installation checks. Compare the prior and
next values and effective deadline before confirming. Leave all unspecified
values unchanged. Use only the attended methods for mutations. A missed window can
leave verification unavailable. Accept lapse whenever renewal is unsafe.
Never extend a deadline to restore availability.

Schedule `operate.pending(site, profile_bytes, root_bytes, folder, pending_url)`
separately with access to current local status, its lock and the witness.
It needs no signing, upload or SSH capability. True indicates a problem.
Investigate exceptions and missing pulses too. Set a provider timeout longer
than the expected pulse interval. Keep the observer's Observation, Renewal
and Withdrawal destinations separate. Only the independently installed
`release_lab.watch scheduled` process sends those signals. Its forced SSH
command accepts only `observe-v1`. Investigate silence, missing renewal,
expiry, pending work and withdrawal independently. Confirm human receipt
over both configured routes. A provider acknowledgment alone cannot do that.

## Prepare an attended session

Use a reviewed installation and the [qualified interpreter and tools](../release_lab/README.md#reproduce-the-exercise)
outside the source being released. Use a private working directory, restrictive
umask and one active publisher. Run each example as a separate operation in
a trusted local Python session with the reviewed modules importable. Supply
the named values from the independently maintained site record and interactive
credential custody. Never put credentials in command arguments, history, logs
or the repository. Keep exception reporting free of locals and HTTP payloads.

Treat approval transcripts, terminal screenshots, diagnostic output and
recovery records as private. They can contain local paths, unpublished release
notes and operational identifiers even when no password is visible. Prepare
a separate sanitized summary for public issues and pull requests.

For the active G1 installation use the ordered tuple of independently frozen
release-record hashes as `frozen_legacy_hashes`. Preserve that tuple verbatim.
Use the independently approved SHA-384 for the operator's exact Git Bolt
executable as `approved_bolt_sha384`. Match that digest to the file at
`approved_bolt_path` before use. Confirm the project is `check-tor`.

```python
from release_b2 import operate
from release_lab import contract, publication, records

site = operate.Site(
    project, profile_sha384, repository, repository_id, public_bucket_id,
    private_bucket_id, initialization_file_id, (first_resolver, second_resolver),
    witness_path, predecessor_sha384=previous_profile_pin,
    coverage=frozen_legacy_hashes, bolt_sha384=approved_bolt_sha384,
)
profile, _, _ = site.load(profile_bytes, root_bytes)
```

- For the current policy, inspect the authenticated Site coverage tuple before
  any attended mutation. When that coverage requires history verification,
  compare the approved Git Bolt executable and its measured digest with the
  retained installation record. `approved_bolt_path` is the exact measured
  executable for this operation, not merely a version name or a shell lookup.
  Stop on a missing, changed, or unmeasured tool; do not substitute another
  executable during a release or resume.
- Confirm the project slug, exact profile SHA-384, initial TUF root, numeric
  GitHub repository ID, owner/name and two validating HTTPS DNS endpoints
  independently. Check the actual profile against the installation record.
  Pin the **prior** profile SHA-384 for a replacement. Use `None` initially.
- Use absolute `Path` objects. Keep a different witness path for every project
  and generation on independently retained storage. Check the actual mount,
  restore history and custody before use. A pathname cannot prove independence.
  Preserve that database and its sibling reservation archives together.
  Keep the publisher directory, Git journal and signing repository private.
- Obtain fresh, scoped B2 Native v4 authorizations in memory. `writer` is
  the authorization response for just the public bucket and
  `<project>/routine/g<generation>/` with only `writeFiles`. `grants()`
  returns the private reader and private history writer responses in that
  order. Use the [custody table](README.md#custody). Use a bounded lookup
  that raises `OSError` or `HistoryError` on failure. Never reuse an account
  administrator grant. Confirm public bucket name, download origin, private
  initialization version and distinct writer permissions.
- Obtain the observer's peer name, restricted account, address, dedicated
  identity path and known-hosts file through independent provisioning. Pin
  the SHA-384 of that file. Verify the installed application and verifier
  on the observer and retain the SHA-384 of the canonical signed kit envelope
  as `installed_grant`. Check each platform's exact file ID and archive.
  These are installation facts. A later receipt proves a policy observation.
- `keys()` unlocks only the targets, snapshot and timestamp roles. Return a
  mapping from those three names to pairs of signer handles in the form used
  by `tufpath.publish`. Check them against the root. Keep root, recovery,
  kit and stop authority offline and separate. Resolve access and unlock
  problems before approving. Never use the fixture authority.

```python
ctl = operate.Controller(
    site, profile_bytes, root_bytes, folder,
    peer=peer, host=host, account=account, identity=identity,
    known_hosts=known_hosts, host_pin=host_pin, installed_grant=installed_grant,
    writer=writer, grants=grants, keys=keys, pending_url=pending_url,
    initialize=False,
)
saved = ctl.pub.reservation()
latest = ctl.pub.head()
```

Use `initialize=True` **once** for independently established new state with
an absent publisher directory and unused witness path. A partial setup,
missing file or known restore requires investigation. Never initialize over
lost history. Compare the last decision, pending work, observer status and
incident evidence before continuing. The latest recorded decision can be
expired. Use `ctl.pub.active(int(time.time()))` with Python's `time` module
to check its local lifetime. This alone does not establish permission.

## Prepare an attended offline session

Stage the entire session before disconnecting the signing or recovery host.
The operator should be able to copy commands from a local plain-text runbook
into a local terminal and complete every offline checkpoint from those
instructions.

1. **Prepare the helper and runbook.** Package the reviewed helper, its
   required runtime inputs, and one text file with the exact commands in
   order. Include the working directory, expected prompts and success
   messages, media connection and remount steps, and what to preserve if
   interrupted. Identify which steps change state and what the operator must
   verify and approve before running them. Keep site-specific instructions
   and output paths outside the repository.
2. **Verify on the destination before disconnecting.** Transfer the files
   over an authenticated path. Check the complete SHA-384 digests against
   expected values obtained through a trusted reference separate from the
   transferred files. Run a preflight with disposable materials. Open the
   verified text file in a local editor and confirm the commands can be copied
   from it with the network unavailable.
3. **Check readiness offline.** Disconnect the host and use its local
   console. Follow the runbook's read-only checks for disconnection, the
   intended media, pinned inputs and destination readiness. Resolve any
   discrepancy before unlocking keys or writing files. Enter secrets only at
   the expected hidden prompts. Approve only the exact operation and inputs
   reviewed for the session.
4. **Verify the result before reconnecting.** Follow the operation's separate
   verification step. For media backups, physically unplug and remount the
   copy before testing recovery. If a write may have started and the
   operation stops, preserve the outputs and reconcile them before any retry.
   Eject and physically disconnect offline key media before restoring
   connectivity. If a handoff is required, identify the exact public output
   authorized for transfer and verify it again at the destination.

<a name="activate-history-verification"></a>

## Historical transition to history verification

The initial policy-v3 activation is retained as historical procedure in the
[history protocol](../release_lab/BOLT.md). Do not repeat `activate=True` for
a later release or a replacement kit. Retain the authenticated coverage tuple,
the measured Bolt executable and the related observer configuration through
restarts, renewals, denials and generation changes. A new generation requires
its own separately authorized transition.

## Publish a reviewed source release

Verify the exact candidate suite and release notes separately. Prepare a
private bare SHA-1 Git repository with the reviewed commit, trusted local
Git configuration, tagger name and email, and no pre-existing tag. Before
signing, confirm that the tagger name and email address are suitable for
permanent public disclosure. Git embeds both in the annotated tag.

Review the absolute paths of GitHub CLI, hybrid-capable ssh-keygen and the dedicated
passphrase-protected tag key. Verify the CLI's interactive account can see
drafts, push the tag and create and update releases, including applicable
workflow permissions. Recording a successful job requires a push on main
with the correct workflow and all three required jobs in one attempt.

Use the exact authorized public signer string, integer run ID and attempt. The
normal release path leaves unchanged kit and location inputs out of the call.
Use a separately authorized material change when those inputs change. Put the
qualified Bolt path in `hosting` before any release or matching resume call.

Before the call, check the predecessor, expiry, alerts, unresolved work,
independent continuity and permissions. Confirm the exact commit, CI run and
attempt, scope, tool measurements, title and notes. Passing CI grants no
authority. At the approval prompt, inspect the files in `review_tree` without
editing them or running code. Compare
the displayed b31 commit digest against an independent calculation over
the reviewed commit. The operator checks the files before the prompt and
again after confirmation, then removes the temporary checkout. If either
check fails, stop and resolve the difference before starting a fresh review.
A reserved retry uses its original signed bytes and fresh checkouts.
The hosting digest binds the repository ID, run, attempt, release details
and notes. The attended session can prompt again to unlock the same key
for the separate companion. Preserve the exact signed result. An uncertain
companion signing attempt requires supervision. Review the
displayed scope, predecessor digest, commit, version, signer, job results,
notes, grant digest, locations and deadline against the retained inputs.
Type `APPROVE` only for that decision. The tag passphrase prompt is separate.
The signed interval starts at preview. Reading time consumes that interval.
The recorded confirmation time and any earlier signed expiry must still
fit the [adopted limits](../RELEASING.md).

```python
hosting = dict(signing_repo=bare, ssh=ssh_keygen, gh=gh,
               title=title, notes=notes)
hosting["bolt_tool"] = approved_bolt_path
policy = ctl.release(version, full_commit, public_signer, run_id, attempt,
                     signing_key=tag_key_path, **hosting)
summary = ctl.pub.summary()
```

The publisher records the claim before signing. Verify the exact annotated
tag and its direct commit, then the separate companion against the reviewed
expectation. Treat irreversible signing with an uncertain result as a stop. Before public writes it
checks the private manifest and preserves the exact batch and Git association
beside the witness. The hosting journal pins the release ID on draft creation.
Check the remote tag and peeled commit, draft, anonymous numbered readback,
fresh SSH challenge, promotion and fresh checkout. An existing Git tag
determines the source even when GitHub reports a branch as the release target.
Require the expected public association and independent reader result before
announcing coverage. No checkout needs to execute.

## I approved something and the process stopped

Stop competing sessions and preserve the original private working state. Reopen
existing state without initialization. The table directs the next action; the
detailed rules follow in [Interruption and recovery](#interruption-and-recovery).

| What can be established | Next step |
| --- | --- |
| Nothing was claimed, signed or reserved, and no write was possible | Recheck readiness before fresh review. An empty local lookup alone is insufficient. |
| A read failed temporarily | Pause. Recheck the original evidence and remaining time. A failed read cannot establish absence. |
| Exact intact, unexpired reservation, continuity, original intent and safe retry | Resume the matching operation with the original bytes and revision, then obtain a fresh challenge response. |
| Known interruption before the first independent archive write | Apply the narrow existing rule for intact records, independent proof and the unconsumed one-time permission. Missing archive alone is insufficient. |
| A draft creation, upload, promotion or receipt may have succeeded | Reconcile the remote state and exact evidence. A lost receipt needs a new challenge. Never repeat an ambiguous create request. |
| Uncertain signing, missing or conflicting records, lost permission, restoration, incident, expiry or unresolved writes | Stop routine processing. Preserve evidence for supervised reconciliation or recovery. |

For a shift handoff, record the original operation, revision, digest, earliest
deadline, incident evidence, remaining uncertainty and who can check it.
Keep this record private. For an eligible pending renewal, use `ctl.renew()`
to resume the existing reservation. Finish the [Tuesday checks](#tuesday-renewal-and-monitoring),
including a fresh observer response and confirmation that alerts reached a person.

## Interruption and recovery

1. Stop competing sessions. Preserve the publisher directory, original bare
   repository, witness, any archives and independent evidence. Reopen with
   `initialize=False`. Read `saved = ctl.pub.reservation()`. A pending row
   means signed bytes were committed locally. It does not establish that
   routine resumption is safe. Check the original approval, deadline, incident
   history and hosting intent. Follow the [stop rules](../release_lab/NUMBERED-PUBLICATION.md#when-to-stop-and-what-to-retain)
   before choosing a retry.

   - **Temporary read failure.** Pause and recheck the original evidence and
     deadline when the store is reachable. An unavailable read cannot tell
     you whether a record exists. Distinguish a transient outage from
     `private history requires supervised recovery`. For example, an HTTP
     401 during a protected private history read can trigger that refusal.
     Restoring access alone does not clear the continuity record. Preserve
     it and stop for supervised reconciliation.
   - **Uncertain history.** Stop for supervised reconciliation if a claim has
     no local batch, a private write went unacknowledged, a private manifest
     is missing or conflicting, or you suspect loss or restoration. Never
     recreate a signature, fill in a missing manifest or delete a marker.
   - **Archive already written.** Match the saved revision and policy digest
     to the independent archive. Stop on any mismatch.
   - **Known interruption before the first archive write.** The private
     manifest can exist before the independent archive. Require an intact
     journal and witness, independent evidence of the original decision and
     a known interruption at this step. Absence alone cannot distinguish
     this case from a lost archive. If uncertain, stop for supervision.
     Exact resume checks private history against the signed local batch and
     writes the archive before the first public change. The independent
     witness records a one-time permission after the private manifest.
     It is consumed before writing the archive. A missing archive without
     that permission requires supervision, even if the local bytes match.

2. For an eligible, unexpired reservation use `revision = saved["revision"]`
   and `policy_digest = saved["policy_digest"]`. Supply the original metadata
   and tools. For a release or replacement call
   `ctl.resume_release(revision, policy_digest, version, full_commit, public_signer, run_id=run_id, attempt=attempt, **hosting)`.
   Leave the signing key out. For a pending renewal use `ctl.renew()`.
   For a material change use `ctl.resume_change(revision, policy_digest)`.
   A missing reply to draft creation requires exact readback.
   A rejected or ambiguous create can remain unresolved even after repairing
   permissions. Do not repeat the POST or infer settlement from an empty list.
   The [numbered rules](../release_lab/NUMBERED-PUBLICATION.md) also keep
   expired, uncertain reservations blocked. B2 supplies no settlement oracle.
   Numbered publication makes dependencies visible before the timestamp that
   readers use as the decision boundary. In a disposable delayed-write trial,
   a later renewal appeared after a halt had already been read back; a single
   successful read of a replaceable object did not establish what a later
   reader would see. Preserve incident memory and the exact retry rules, and
   retain the remaining concealed-withdrawal limit. See the numbered design
   and [I03, I05 and I09](../release_lab/INTEGRATED.md#what-each-case-establishes).
3. For withdrawal stop routine work. On the independent emergency device
   compare the retained stop with its independently recorded SHA-384.
   Activate the precomputed DNS hold for that profile and digest through
   independent DNS administration. Use the emergency public writer for
   `<project>/emergency/g<generation>/` and the private reader plus
   emergency writer. With a separate durable emergency ledger path call
   `operate.withdraw(site, profile_bytes, root_bytes, ledger, notice_bytes, stop_sha384, emergency_writer, emergency_grants)`.
   The function checks the public writer scope before it starts recording
   or delivering the Stop. If that check fails, preserve the failure
   independently. Do not assume this call recorded retirement, created a
   private incident record or checked public visibility. Keep routine
   work stopped. A reader remembers even one validated hold after DNS
   returns to normal. A hold alone cannot confirm delivery of the Stop.

   Attempt both channels even during an outage. Repeat only with identical
   notice bytes. Retain intent, outcome, exact anonymous readback and both
   validating answers. Record any missing private history or unavailable
   witness separately. A public stop still retires the generation.
4. After loss or suspected rollback, latch it with
   `publication.Continuity(site.witness).mark_restored(profile)` if available.
   Preserve independent incident records, alerts, monitoring gaps, private
   versions, signed decisions and clock floors. Never reset or infer clearance
   from today's quiet endpoints. Joint loss can conceal an incident. Stay
   stopped whenever independent clearance is unavailable.
5. For a supervised replacement authenticate the previous `recovery.Reference`
   and adjacent `recovery.Transition` with the old signed stop, predecessor
   history, recovery signature, replacement reference and exact initial policy.
   For v3 include the exact files for all retained commitments, including
   denied releases, plus the new release's pre-signed companion. Preserve
   the Git origin of any retained live commitment. Supply `bolt_tool` for
   verification. Use a capable measured K1 and recheck the new introduction.
   Before signing the replacement tag and companion, apply the same private
   checkout review as for a routine covered release. At import, compare the
   authenticated digest and inspect the displayed checkout again. A mismatch
   must stop the import before the publisher reserves the batch.
   Supply the separately approved signed batch and matching pre-signed local
   tag in a new generation. Use `ctl.replacement(prior, step, batch, run_id, attempt, **hosting)`.
   Check the authenticated effective deadline, CI jobs and object digests
   against the recovery record before confirming the import. It cannot refresh the
   existing signed decision. Resume a committed reservation as in step 1.
6. For an existing reader retain the original home and authenticate a
   separate checker. Use `installed_reader.InstalledReader` with the final
   pinned authority, public folder `None` and the correct platform.
   Call `client.recover(prior, steps, checkpoint, now, final_history=history, reconstruction=proof)`.
   Supply a current independent `Checkpoint` with revision, policy SHA-384,
   deadline, kit floor, archive SHA-384, file URL and checker SHA-384. For
   same-generation restoration provide `recovery.Reconstruction` with the
   authenticated policy, TUF floors, time and independently established
   incident clearance. For transition supply each adjacent link and intervening
   decisions. Never substitute public enrollment. Verify the resulting checkout
   and denial history independently.

## Qualification record

Run the [offline suites](../release_lab/INTEGRATED.md#reproduce) with disposable
keys. Operator tests exercise the real Git, journal and verification code with
synthetic provider replies, a local observer and scripted confirmation.
Record simulated time separately from elapsed machine time. For commissioning
record actual decisions, key prompts, transfers, manual interventions, human
time and notification receipt separately. Verify the real candidate, supported
platforms, custody, permissions, recovery access, independent introduction,
hosting, observer, timer, delivery and rollback under separate authorization.
