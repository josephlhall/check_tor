# Candidate 02 · Offline release authentication

A maintainer should be able to approve an unchanged release list once a week.
A reader should be able to update a trusted verifier without losing an emergency
stop. This experiment measures those two properties together. It uses the
[original lab](CONTRACT.md) for hybrid signatures, TUF and local Git verification.

After preparing the [isolated lab environment](README.md), run both commands
from the repository root. The first runs the two-project scenario. The second
includes that scenario and the focused fault and format tests.

```sh
python -B -m release_lab.rehearsal
python -B -m unittest discover -s release_lab -t . -v
```

Run the scenario twice. Compare case IDs and outcomes. Each run generates new
disposable keys, signatures and object IDs. It uses local Git, inert package
files, synthetic UTC clocks and temporary directories. The simulated peers,
storage, DNS, CI and notification services never contact a provider.
No package contents execute. This exercise cannot authorize a real release.

## Three counters

* **Generation G** identifies the project authority, roots, origins, role keys
  and pre-signed stop. Only authenticated recovery changes G.
* **Revision R** identifies a decision to allow specific releases, under an
  expiry. An unchanged week still needs an approval at its actual decision time.
* **Kit K** identifies a signed grant for the verifier package. An offline kit
  signer sets the minimum acceptable installed revision. The routine publisher
  can offer only an authorized kit.

All three start at one. A compatible kit change advances K and R, leaving G
unchanged. An earlier installed grant remains usable if intact and at or above
the minimum. Keep the highest observed K and minimum separately from the installed
revision. Never downgrade either. For example, a reader can ignore an optional
K2 offer and go directly from K1 to mandatory K3. The original G1 stop applies
to all three. A suspect checker or kit authority requires independent recovery.

## Byte contract

[records.py](records.py) implements the application rules. Field lists below
are exhaustive. Expand `scope` inline as `project, generation, profile`.
The project is a lowercase slug beginning with a letter, up to 63 characters.
The profile field is D of the exact authority record. D means lowercase SHA-256
hex. H means lowercase SHA-384 hex. Always hash whole byte strings unless the
field explicitly identifies the signed body alone.

Use `contract.encode` for application JSON. Serialize sorted keys, ASCII escapes,
no extra spaces or newline. Reject duplicate fields and noncanonical input.
All integers are positive and below 2^63. Reject booleans and floats in records.
Times are UTC epoch seconds with an exclusive deadline. Bound application JSON
to 16 nested containers. Limit profiles, manifests and signed envelopes to
65,536 bytes each, exchanges to 8,192 and policies and individual TUF objects
to 512,000. Refuse oversize history. Never trim it to fit.

A pair consists of Ed25519 followed by ML-DSA-44. Both signatures in
`{body,signatures}` cover the same encoded body and must verify in that order.
Each signature contains `keyid,sig`. Use the existing public key encodings and
lowercase hex signatures. Keep kit, stop, recovery and each TUF role disjoint
by key ID and public material through sequential root rotation. Use the
dedicated hybrid SSH identity for Git tags.

| Kind | Fields after kind | Meaning |
| --- | --- | --- |
| profile-v2 | project, generation, anchor, git_origin, metadata_origin, stop_origin, kit_origin, dns, jobs, signers, lifetime, kit, stop, recovery | D of the initial TUF root, pinned origins, DNS owner, required jobs, allowed SSH signers, 777600 seconds and three role pairs |
| kit-v1 | scope, revision, minimum, state, assets | K, minimum between 1 and K, state format 1 and 1–4 sorted unique assets |
| files-v1 | scope, revision, platform, files | K and 5–256 sorted unique measured components |
| policy-v2 | scope, revision, approved, expires, previous, releases, denied, kit, locations | R, actual approval and expiry, predecessor D or null at R1, 1–128 immutable tuples, sorted cumulative denials, signed kit envelope and current locators |
| stop-v1 | scope | Pre-signed once and held separately until withdrawal |
| recovery-v1 | scope, incident, predecessor, replacement, policy, disputed | D of stop body, genuine final policy, replacement profile, replacement R1 and optionally one disputed local policy |

Require canonical HTTPS origins up to 512 ASCII bytes with ordinary host labels
and simple alphanumeric, underscore or hyphen path segments. Reject ports,
redirects, overrides and escaping. Metadata and emergency prefixes are disjoint
and end in `/g<G>`. The optional notice is `stop.json` under the emergency prefix.
A direct 404 permits continuing to other checks. It cannot prove nobody withdrew.

Each asset contains `platform,manifest,size,sha384` with H of the manifest,
the package byte count and H of the whole archive. Platform is darwin-arm64,
darwin-x86_64, linux-arm64 or linux-x86_64. This test uses an inert Linux label.
Match sorted `platform,file_id` locations one to one. Append only an ID matching
`[A-Za-z0-9_-]{1,200}` to the kit origin. An authenticated repair may select
identical bytes under a new ID with a fresh introduction. Never try a named
fallback. Existing intact installations do not depend on the old ID.

Compare the entire archive before reading members. Use uncompressed ustar
with canonical ordinary headers, ASCII name order, mode 0644, zero owner IDs,
time and padding, two zero end blocks and optional zero fill to the record
boundary. Limit archives to 128 MiB and members to 64 MiB. Each manifest entry
contains `path,size,sha384`. Measure profile.json, root.json, checker, ssh,
instructions.txt and optional flat dependency names matching
`dep-[a-z0-9][a-z0-9._-]{0,95}`. Exclude manifest.json itself. Bind its hash
and the whole archive outside the package. Reject links, extensions, duplicate
names, unexpected files and unsupported state. No installation into host paths.

### Current authority and publication

Verify the exact bytes of the single TUF target `policy`. Enforce the earlier
of the policy deadline and all applicable TUF role expirations. Preserve time,
TUF and application floors. Equal R or K requires identical corresponding bytes.
Adjacent policies link by D. Across larger gaps compare the known cumulative
history. Missing decisions cannot be audited from the endpoints alone.

A quiet Tuesday needs one decision. Review the predecessor, proposed policy
digest, actual approval time, earliest deadline and last independent report.
The signer and preview share a role schedule. Compare the signed result with
the approved deadline before writing anything public. A longer or shorter
validity period needs fresh review. A material change binds the digest of the
whole intended policy and deadline. A release review binds the version, commit,
kit and locations before the tag ID exists.

Check the required CI results. Record signing intent before creating the
annotated tag. After an interruption, retry only the same reviewed intent
and verify any existing tag against the original selection. Never replace
a tag. Verify the exact object locally, in the remote draft and after release.

For a new kit or location, check the package at each exact ID and verify
observer readiness before making the new minimum visible. Ordinary renewals
check the measured installation without downloading the archive. The observer
uses measured inert files in memory. This models compatibility only. It
cannot establish that software runs on a real host.

Reserve all signed bytes before uploading. Upload the hash-named target and
versioned metadata before timestamp. Retry exactly those bytes. Before expiry,
require anonymous readback and independent confirmation of the reserved decision.
Public visibility can precede confirmation. Availability can change even
after a successful preflight.

After expiry, only independent archive evidence, exact public readback and
settled writes establish historical publication. A successor needs separate
approval. If a release remained unresolved, this lab requires an explicit
denial of its version before routine renewal. A previous timestamp still
visible today cannot establish that a newer one never appeared. Preserve
the reservation and its identifiers if evidence is missing. If the evidence
cannot be recovered the generation may remain blocked. The fake store can
see outstanding writes. A real provider may lack that capability.

Persist the highest trusted time across refusals and restarts. A backward
clock must not restore expired permission or erase a warning. Keep processing
authenticated withdrawals even when a normal decision fails.

### Authenticated exchanges

These messages travel over already authenticated simulated channels. A copy
of a JSON file has no authority on its own. Pin identities outside Git and the
routine store. Require a fresh 32-byte challenge in lowercase hex, persist it
before sending and accept only one matching reply. Require
`issued <= observed <= received < until`. Restart invalidates outstanding
requests. A retry needs a new challenge.

| Kind | Fields after kind | Interpretation |
| --- | --- | --- |
| request-v1 | mode, project, platform, challenge, issued, until, prior | 600 seconds. Enroll with null prior or recover from D of a known profile |
| handoff-v1 | scope, request, observed, status, authority, platform, kit, package, size, url, revision, policy, deadline, transitions | H of request, check only, H of profile, K, H and length of exact package, authenticated ID URL, R, H of policy, earliest deadline and ordered H of each recovery envelope |
| observe-v1 | scope, observer, challenge, issued, until | 120 seconds. The controller withholds the expected decision digest |
| receipt-v1 | scope, observer, challenge, observed, revision, policy, deadline, dns, dns_sha384, stop, stop_sha384 | Independent R, H of policy and effective deadline, or three nulls when unavailable. Include both resolver results and notice status |

Require the full independently introduced URL and both SHA-384 fingerprints
before accepting a supervised handoff. A README alone cannot introduce the
peer. Refuse missing or restored reader state until independently reconstructed.
Authenticate each retired generation through its genuine archive, stop and
signed adjacent transition. At most 16 transitions are allowed. Check history
at original approval time. Only the last decision may activate, after all
current checks and an independent fresh handoff. One signed dispute exception
affects only the named local record.

Recovery records each verified predecessor digest, including the first when
local state is missing. Preserve a disputed local digest separately. A
suspect checker remains blocked across restarts until an independent trusted
checker performs recovery. A suspect kit signing pair additionally requires
a replacement authority with fresh keys. The lab models trust in the recovery
checker as an explicit caller assertion. Independent repair can select a clean
slot without clearing withdrawal or rollback history. An interrupted upgrade
may reuse an intact slot after renewal when the authenticated grant and
platform still match. Repeat the decision check before selecting an installation.
If the decision changed, refuse the old handoff. Keep any new denial or kit
minimum learned for the active generation, even when repair fails.

### Incidents and alerts

The owner is `_release-g<G>.<domain>`. The TXT payload is at most 320 bytes,
ASCII, exactly one space between fields and no trailing newline. Use a maximal
first 255-byte chunk if split. In the examples substitute H of the exact profile
and whole stop envelope.

```text
v=2 p=<project> g=<G> s=check b=<profile H> x=-
v=2 p=<project> g=<G> s=hold b=<profile H> x=<stop H>
```

Require two distinct authenticated validating peers with checking enabled, AD
set and a complete unambiguous response for the requested owner. Report ordered
check, hold or unknown values, with the advertised digest only on hold. Report
stop as absent, valid, invalid or unknown with H only for a verified notice.
Preserve each hold immediately. Disagreement, later normal answers, a renewal
or the passage of time cannot clear it. In a refusal receipt the observer retains a previously authenticated stop
or hold for that peer even after the public evidence disappears. These are
effective refusal signals, never confirmation of current visibility. Require
fresh direct results for emergency delivery. A mismatched advertised hash withholds
delivery confirmation. A valid signed stop still retires the generation, even
if DNS fails. A false hold can therefore force deliberate retirement and recovery.

Use the Tuesday 08:00–10:00 America/New_York window for the experiment. Count
a verified decision for the intended week separately from completed observation.
A persistent monitor models an independent silence check. Keep missed renewal,
silence, urgency within 24 hours, expiry and withdrawal separately visible.
An observer can retain authenticated history and an earlier warning deadline
while withholding confirmation. Keep that deadline separate from the last
confirmed decision. The monitor sends new alarms to both simulated routes
and retries an active alarm after provider rejection. This can produce
duplicates. Acceptance, delivery and human receipt are separate observations.
A shared provider can interrupt both routes.


## Rehearsal map

[rehearsal.py](rehearsal.py) runs each case on Quince and Medlar. The focused
tests add fault permutations and detailed assertions. Each variation starts from
a separate synthetic branch. The generated keys and archive are local to a run.

All dates below are in 2027 at 15:00 UTC unless noted. Start G1 on January 5
with v1.0.0. Renew January 12 at 14:00, offer K2 on January 19, renew January 26,
and require K3 on February 2. Retire G1 on February 9 at 14:55. Provision G2
five minutes later, renew February 16 and add v2.0.0 on February 23. One hour
later deny v2. Retire G2 on March 2 at 14:55, then start G3 with the denial intact.
Provisioning the replacement authority is an independent input. The reader
checks every transition before activating its replacement.

| Case | Decision to check | Scenario and additional controls |
| --- | --- | --- |
| C01 | Reject README-only and substituted introductions. Complete supervised first use | reader_cases, test_enrollment |
| C02 | Reject another project’s inputs even when both offer v1.0.0 | crossed, test_records, test_observer |
| C03 | Resume the same in-flight timestamp reservation once | publication_cases, test_publication |
| C04 | Reconcile at the last second or record only proven history after expiry | publication_cases, test_publication |
| C05 | Verify an exact detached checkout. Refuse changed tags or expiry during checkout | reader_cases, test_gitpath, test_upgrades |
| C06 | Require reconstruction on known restore. Show the complete rollback limit | recovery_cases, test_recovery |
| C07 | Upgrade to K3 directly from K1 and K2 | reader_cases, test_upgrades |
| C08 | Interrupt on both sides of the switch. Keep the minimum through restart | reader_cases, test_upgrades |
| C09 | Reject changed grants, measurements, minimums and incompatible state | reader_cases, test_upgrades |
| C10 | Refuse named fallback and require an authenticated replacement ID | reader_cases, test_enrollment |
| C11 | Retain one resolver’s hold for 73 hours across restart and DNS reversal | reader_cases, test_incidents |
| C12 | Keep the original stop effective after upgrade, late writes and concealment | reader_cases, test_publication |
| C13 | Keep a suspect checker blocked through restart | reader_cases, test_upgrades |
| C14 | Recover against R4 before and after G2 R2 expires. Refuse replayed R3 | recovery_cases, test_recovery |
| C15 | Verify both transitions without activating G2. Preserve the denial | recovery_cases, test_recovery |
| C16 | Exempt exactly one disputed record while still requiring genuine history | recovery_cases, test_recovery |
| C17 | Contrast a remembered stop with complete suppression before expiry | reader_cases, test_incidents |
| C18 | Miss renewal and observation. Restore service with a late approval | oversight_cases, test_observer |
| C19 | Respect civil time, clock changes and early role expiry | oversight_cases, test_observer |
| C20 | Refuse a spent receipt and keep overlapping alerts visible | oversight_cases, test_observer |
| C21 | Refuse missing or altered packages and a stale observer before raising the minimum | oversight_cases, Channel |
| C22 | Compare one and twenty readers over five weeks and a retirement | workload, test_rehearsal |

### Reading the report

A refusal is a passing result when the case requires it. Two lines explicitly
report a limit. C06 demonstrates that undetected rollback of all local evidence
can look like an earlier legitimate state. C17 demonstrates that a reader who
misses every withdrawal signal can accept a still-current grant. With an accurate
clock, intact authorities and no further approvals, exposure ends at the earliest
deadline, at most 216 hours after actual approval. Withdrawal does not restart
that clock. Missing one Tuesday can instead cost five days of availability.

The two cohorts consume the same five decisions. Each project models one
release review, two quiet approvals and two kit reviews. Each quiet approval
signs targets, snapshot and timestamp with two keys per role. Six signatures
do not tell us how many key unlocks a maintainer will face.

In this baseline, first use and recovery each need a fresh exchange per
reader. The [integrated rehearsal](INTEGRATED.md) keeps supervision for
recovery and exercises public first use separately. In the baseline, compatible
updates and quiet approvals need no new introductions. In the larger cohort two of twenty recovery handoffs reach
their individual ten-minute deadlines. The other eighteen finish, then the
two retry with fresh challenges. Each reader verifies the replacement.

The report counts requests, interruptions and retries. It cannot measure
human time, key prompts, manual transfers or live DNS work. Trusted first use,
platform packaging, storage settlement, account independence, real unattended
alerts and recovery effort still need separate qualification.

### Numbered retrieval (#112)

The numbered profile uses the pinned metadata origin ending in
`/<project>/routine/g<generation>`. All numbers are positive decimal integers
without padding. Under that origin read `N.timestamp.json`, `N.snapshot.json`,
`N.targets.json`, `<lowercase SHA-256>.policy` and any `V.root.json` rotations.
The separately pinned emergency origin ends in `/<project>/emergency/g<generation>`
and holds `stop.json`. Object names do not enforce immutability.

Start at the maximum of 1, the independent requirement, retained policy and
cached top-level versions. Require that timestamp and probe consecutively to
the first direct absence. An outage, malformed record, exhausted budget or
bad selected batch ends verification. No older approval substitutes. Map
only the final timestamp to TUF's logical timestamp.json. Verify all its
dependencies afresh, enforce the same N throughout including the policy,
then replay those exact bytes against locked local history. Root rotations
have their own sequence. Intermediate timestamps locate the tip only. They
may be expired and do not establish any unseen decision. Check incidents
independently even if discovery fails.

With no rotation, N visible timestamps cost N + 5 logical reads, including
both negative probes. The synthetic year with 52 weekly and four additional
changes takes 62 reads from revision one and six on repeat. Default bounds
are 128 logical reads, 16 MiB total body bytes and 60 seconds for discovery.
Each adapter bounds its own retries and blocking I/O. A late response fails.
If exhausted, obtain a supervised current checkpoint and re-enter with a
higher authenticated floor, retaining all known history. Never skip ahead
based solely on a storage hint.

A stale negative at an interior slot hides the entire suffix. Even an
authentic earlier approval may then be accepted until its effective expiry.
A returning reader that already knows the later version requires it directly.
A fresh reader would need an independent current checkpoint for that protection.
[Public first use](INSTALLED-READER.md) accepts this bounded replay risk.
Its independent introduction sets a floor and pins the executable.
A direct 404 cannot prove global freshness or settlement.
