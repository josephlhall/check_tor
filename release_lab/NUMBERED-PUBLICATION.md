# Offline numbered publication

A routine operator reviews one policy decision. The publisher validates its
signed batch and stores the exact policy, storage names and bytes in the
publisher ledger before public writes. Earlier reads and private reservation
claims are required. A release reservation
also keeps the reviewed commit and reported successful CI jobs. The publisher
uploads dependencies before the numbered timestamp. It requires exact bytes
from anonymous readback and a fresh challenge receipt from the independent
observer before it promotes or confirms a release.

For [history releases](BOLT.md), preview also pins the exact hosting
intent, authorized signer and pre-tag Bolt digest. Preserve the signed
companion in the reservation and its digest in the private manifest. Its
content-derived name is a dependency of the timestamp. Require a new
independent receipt for one companion on release, or all companions on
replacement. Ordinary renewal reuses the references without requesting
another history signature or invoking Bolt.

## Guided renewal

Call `renewal.run` with the numbered publisher, a planned signed-role deadline,
the operator's approval callback and the controller's pending check. Bind the
publisher to an advancing wall-clock source. The operator confirms the exact
preview once. Review time stays part of the decision while the controller
checks current time before signing and after I/O.

The controller resumes a durable renewal with the same revision, policy digest
and archived objects. An interrupted run can resume that reservation without
another review or signature. A failed numbered readback or unavailable
observer exchange allows up to three attempts with 30- and 90-second delays,
bounded by the approval deadline. Every observer attempt has a fresh
challenge. The gate still refuses invalid receipts and latches authenticated
withdrawals. An unresolved reservation for a release or material change
requires its own reconciliation.

The controller reports pending status when an attempt needs retry and samples
again on exit. Use the same `schedule.pending` job for recurring checks. Its
local lock serializes status sampling and each corresponding send. A concurrent
sender gets an unaccepted result and sends nothing. Provider acceptance is
distinct from delivery, and a timed-out provider request may arrive later.
Launching the controller against real services and operating the external
pending timer remain deployment gates.

## Visibility and settlement

The numbered path can retry a missing object at the same name with the exact
reserved bytes. A copy of that write may still arrive later. Anonymous readback
establishes what was available for verification, while provider settlement
requires separate affirmative evidence. Shared-name publication still uses its
existing settlement checks. An expired reservation blocks live publication.
Independent historical reconciliation requires the exact archive, matching
public objects and affirmative settlement from an independently configured
provider boundary. The Native adapter supplies no such settlement proof, so its
expired reservations remain blocked. Historical reconciliation never reinstates
an expired approval.

## Restart and restoration

On supervised first use of a generation, initialize its continuity checkpoint
once. The lab models independent custody with a separate SQLite file. Keep it
outside the publisher's restore domain. Maintain a separate copy of the exact
archives and the authority used to authenticate them. The witness records the
latest reservation fingerprint, confirmation or historical status, clock floor
and emergency retirement.

On ordinary restart, reopen an unchanged publisher ledger and its existing
checkpoint. After known loss, backup restoration or suspicion, latch that fact
with `Continuity.mark_restored`. A missing or mismatched checkpoint blocks
routine publication. A crash between two durable commits can also leave a
mismatch. Use supervised recovery in each case. Rolling back both independent
stores together can conceal their divergence from public history.

## Supervised replacement

Supply the independently authenticated previous profile, signed retirement,
adjacent recovery link, exact signed initial batch and successful CI evidence
for the reviewed new release. Archive them separately before reserving.
`reserve_replacement` verifies the same link as the reader and binds the
batch to the new ledger. Reopen the ledger and use `resume` with the expected
revision and policy digest after interruption. This reuses the normal draft,
readback, fresh receipt and promotion checks. An existing promoted release
must still match the saved intent. The fixture's older `seed` operation
imports previously confirmed history and cannot promote a release.

## Withdrawal and hosting

The emergency operation records the independently signed notice fingerprint in
the continuity checkpoint and latches the exact envelope in a separate local
stop ledger before upload. The emergency operator can retry only the same
envelope. Public notice visibility and each validating DNS commitment result
are recorded separately. Activation acknowledgment requires the exact notice
and both matching commitments. Routine publication remains stopped during an
outage and after restoration within the publisher restore domain.

For the attended path see the [operator runbook](../release_b2/OPERATIONS.md).
The synthetic hosting adapter checks the exact hybrid-signed local and hosted
Git tag and commit, and compares the stored release identity and phase. A
published release after a lost response is examined against the archived
promotion intent and a fresh observer receipt. The separate GitHub adapter checks this contract against
Git and the authenticated API. The lab creates only disposable Git
objects and synthetic release metadata.

## Private history in the integrated rehearsal

Use one active publisher. Give it a separately initialized history for the
project and generation. Pin the store identity and scope at setup and retain
the same configuration across restarts. The publisher journal and continuity
witness remember that choice. Older offline fixtures explicitly pass
`history=None`. A protected journal cannot switch to that mode or import a
confirmed decision with `seed`.

The private store can stop work when it disagrees with the publisher. It
cannot authorize recovery. The lab models version listings and immutable
file IDs in memory. It has no provider credentials or live storage adapter.

1. Compare the local journal with every private reservation and batch version
   before offering a decision. After review, record a claim bound to the
   predecessor, revision and reviewed intent. Check it before signing, including
   before creating a Git tag. A supervised replacement brings an independently
   signed archive and recovery link instead of requesting another signature.
2. Commit the signed bytes locally. Record a digest manifest bound to the
   claim. Keep the exact signed archive separately. Digests cannot reconstruct
   missing bytes.
3. On every resume, compare the archive with private history again. Walk both
   parts of each continuation cursor and check contents by version ID. A
   repeated upload of identical bytes is acceptable. A conflicting version
   or hide marker blocks progress even if the latest version looks correct.
4. Check the emergency prefix from its beginning, independently of reservation
   pagination. A writer can insert a record behind a listing cursor. Even one
   entry requires a hold. Repeat this short read before signing, sending the
   timestamp, promoting a release and confirming locally. Check the clock
   again after slow reads. These reads add no routine operator approvals.

### When to stop and what to retain

- If a read is temporarily unavailable, pause. Recheck the original reservation
  and deadlines before retrying. Never treat an inaccessible store as empty.
- For a lost write acknowledgment, an orphan claim, a missing or conflicting
  manifest, or a known restore, preserve the journal and archive. Escalate for
  supervised reconciliation. Do not reuse the number, recreate a signature,
  initialize another store or edit the witness to clear a hold.
- During withdrawal, retain the exact authenticated notice locally. Attempt
  one independent intent record before dispatch and one outcome afterward.
  Proceed with withdrawal even when recording fails. Record any failure and
  the observed public result separately with the operator. Preserve alerts
  and monitoring gaps before service resumes. A quiet sample cannot explain
  an outage. Require independent incident history and a current authenticated
  checkpoint before allowing recovery. A signed retirement remains binding.

A timestamp already in flight may become visible while local confirmation
remains pending. A withdrawal after the last read may arrive too late to
prevent confirmation. A withdrawal that left no surviving evidence, or a
joint rollback of local and private history, can go undetected. When the
private store and public mirror share administrative control, an administrator
may suppress evidence in both places. Account for that common failure mode
when evaluating recovery arrangements.
The checks assume a single writer and provide neither exclusive reservation
nor atomic ordering with an external emergency.
