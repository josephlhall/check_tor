# Pilot contract, version 1

See [Candidate 02](CANDIDATE-02.md) for the separate v2 authority, kit and
policy formats. Keep the two versions distinct.

The application authenticates a selected version. It cannot prove that the
version is the newest, authenticate an arbitrary archive or recall code
already checked out. Hybrid release signatures do not upgrade Git's SHA-1
object format.

## Records and authorities

Application records use the exact bytes from `contract.encode`, sorted keys,
compact separators and ASCII JSON escapes. Reject unknown fields, duplicate
fields, ambiguous encodings and out-of-domain values. Time values are positive
integer UTC epoch seconds. Digests are lowercase SHA-256 of exact bytes.
TUF retains its own signed serialization. Do not reserialize TUF files on retries.

| Record | Authenticated meaning |
| --- | --- |
| `profile-v1` | Independent digest plus expected project slug. Binds generation, HTTPS origins, TUF root digest, verifier, SSH tool and instruction digests, exact release public keys, required job names, maximum lifetime, stop and recovery public key pairs. No executable settings. |
| `policy-v1` | TUF target named `policy`. Binds project and generation to a revision, actual approval and exclusive expiry, previous policy digest (null for revision one), ordered release tuples and sorted cumulative denied versions. |
| `stop-v1` | Signed by the stop pair over kind, project, generation and profile digest. No authority to select a release or a replacement. The scope lasts for the entire generation. |
| `recovery-v1` | Old independent recovery pair signs the same context plus incident (digest of the stop body), predecessor (preserved policy digest), replacement (new profile digest), policy (replacement policy digest), and disputed (null or digest of a specific poisoned local policy). Require independent confirmation of the current checkpoint digest. |

The executable field sets and fixtures are in `contract.py` and `fixtures.py`.
Stop and recovery envelopes contain `body` and exactly two signatures on
its canonical bytes, Ed25519 then ML-DSA-44. Require distinct role keys.
Each TUF role uses a disjoint pair with threshold two. Check every cached and
downloaded root in sequence, with both old and new root authorizations.
Reject an intermediate classical downgrade. Root rotation stays within the
existing generation. Recovery authenticates a new profile and a new TUF
cache separately. Never reset version counters in an existing chain.

A release tuple contains version, signer public key, annotated tag ID and
direct commit ID. Approved entries cannot change, including after withdrawal.
The complete policy must retain every known genuine tuple and denial. Adjacent
revisions link by digest. A reader missing revisions checks the full current
list against its own history and cannot audit unseen intermediate policies.
Permission requires all role deadlines and `approved <= now < expires`, with
`expires - approved <= lifetime`. The pilot lifetime is 777600 seconds.
The clock is a trust input. Recorded time can detect regression but cannot
correct a slow fresh clock or detect an intact older backup on its own.

## Local state and decisions

| Input or event | Decision and state |
| --- | --- |
| Independent first use | Check pinned bytes and measured tools. Explicitly enroll in a private per-project directory outside the checkout. Never silently reenroll on a failed read. |
| Ordinary return | Lock the project, journal stops against the pinned profile before loading active state, check continuity and time, refresh TUF, persist authenticated history, then authorize only the requested tuple. Hold the lock through checkout. |
| Broken download or stale metadata | Refuse this run. Retain the last decision and authenticated TUF floors, including new metadata already learned. Retry with complete inputs. No cached permission on failure. |
| Interrupted stop | Save the received candidate before checking signatures. Recheck after a crash. Persist a valid stop before consulting Git, other metadata or the clock. A malformed candidate fails that attempt. |
| Expiry | Refuse current installation. A new supervised approval can restore availability if there is no halt. Historical inspection yields data only. |
| Known restoration, missing continuity or halt | Stop ordinary verification. Independently reestablish the archive and current checkpoint. An absent state file is never an implicit invitation to enroll. |
| Recovery | Verify incident, predecessor, generation increase of one, new profile and new policy. Reject a stale pin, changed genuine history or forgotten denials. Only a checkpoint explicitly naming a disputed record can override poisoned local history. The archive remains mandatory. Persist a valid stop for a proposed replacement across retries. Atomically commit the new state only on success. |

One recovery checkpoint can serve readers with different local histories.
Always check continuity against the independently preserved archive. Skip
the additional local continuity check only when the checkpoint names the
exact local policy as disputed. A reader without local history still needs
the archive, incident, trusted old profile and current checkpoint. A reader
with any other conflicting policy must refuse the transition.

The reader assumes a trusted local caller and private directory. A complete
rollback of all local evidence needs independent detection. Local file locks,
fsync and process interruption tests do not demonstrate physical power-loss
durability. A new authorization is evaluated at the verification time.
An operation already underway can overlap a subsequent halt.

## Publication and checkout

Reserve exact signed bytes in a local journal. The rehearsal holds the
ordinary writer lock during simulated I/O. A competing writer that times
out must reconcile before retrying. Stop activation uses a separate ledger.
Readers and publishers save a received stop in a private journal before
authenticating it. After an interruption they recheck that saved notice,
even if a different operator activated it and the mirror now conceals it.
Invalid notices block the current attempt. A publisher that never sees a stop still needs an
independent operational signal to cease approval.

Store hash-named targets and versioned metadata before updating
`timestamp.json` last. Reconcile ambiguous
results by exact readback. Keep stop activation independent of ordinary writes.
The fake store exposes in-flight operations to the fixture. Real callers cannot
assume that visibility. Separate authority, paths, account recovery and access
controls need live validation.

A transport must bind a source to the independently authenticated origin,
reject redirects and distinguish failure from an absent optional stop. No
response code proves a negative. Positive policy, authenticated withdrawal
history and all required inputs are mandatory. A dishonest host can conceal a
stop from an unaware client. Exposure depends on all outstanding approvals,
trustworthy time and cessation of further approval. A compromised approval
authority that keeps issuing grants defeats the deadline assumption.

The lab imports only the selected tag ref and local Git objects into a fresh
isolated repository. The supported signed message is exactly
`Release <project> <version>` followed by LF. Versions are `vMAJOR.MINOR.PATCH`.
Check strict tag headers, direct commit, exact IDs and OpenSSH signature under
the Git namespace and authorized public key. Reject alternate formats. If a
KRL is required, authenticate and copy it before invoking verification.
The pilot uses policy denials and tests the optional KRL separately. Check
detached HEAD and cleanliness before exposing the destination. The local
source and destination parents must be stable, and the destination parent
trusted. No real fetch, submodule installation or scanner execution occurs.
