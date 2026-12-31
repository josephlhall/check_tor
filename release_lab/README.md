# Offline release authentication lab

[Verify a release](../VERIFYING.md) · [Understand the design](../RELEASE-WITNESS.md) ·
[Qualify a candidate](INTEGRATED.md#reproduce) · [Operate the deployment](../release_b2/OPERATIONS.md)

## Status and documentation map

This directory documents the engineering work and synthetic exercises behind
Release Witness. For a checkout today, [verify the release](../VERIFYING.md)
with the independently distributed reader. A successful rehearsal cannot
establish current approval. [How Release Witness works](../RELEASE-WITNESS.md)
explains what the reader can establish.

On December 23, 2026, Generation 1 adopted policy v3 and introduced Kit 2
and five history-capable readers. They preserved the original `VERIFIED`
result for v1.12.0. Kit 3 followed, with Kit 2 still supported for
existing enrollments. Later on December 23,
[v1.13.0](https://github.com/josephlhall/check_tor/releases/tag/v1.13.0)
became the first release to require `VERIFIED HISTORY`. The
[December 29, 2026 renewal](https://github.com/josephlhall/check_tor/issues/144)
extended approval for both releases and kept the signed Git Bolt commitment
for v1.13.0. Renewing approval left each release’s verification requirements
unchanged.

The exercises here use synthetic releases and disposable authority. The reader,
observer and [attended operator](../release_b2/OPERATIONS.md) reuse the checked
records and decision logic. Keep exercise drivers out of live operations.
The scanner has no dependency on this code.

The [reader command](INSTALLED-READER.md) uses synthetic sources in tests.
Only the separately built public reader uses live HTTPS and Git for user
verification. See the [reader guide](../VERIFYING.md) for covered releases.
To qualify a candidate, follow the [integrated procedure](INTEGRATED.md#reproduce),
including the separate adapter and operator tests. To operate an already
authorized deployment, use the [release guide](../RELEASING.md) and
[attended operator runbook](../release_b2/OPERATIONS.md). Qualification
requires independently measured kit inputs.

The [source and history comparison](SOURCE-COMMITMENTS.md) records an earlier
experiment with Git Bolt and a SHA-256 snapshot of the v1.12.0 merge. That
release has neither commitment. The [history protocol](BOLT.md) requires a
separate signed Bolt companion for every subsequent covered release.
It keeps the existing tag and leaves the snapshot out.

## Candidate 02 (December 2026 synthetic exercise)

For the two-project rehearsal in [#99](https://github.com/josephlhall/check_tor/issues/99),
use the same trusted environment described below and run
`python -B -m release_lab.rehearsal`. This exercises supervised first use, quiet
renewal, verifier updates, incident handling and delayed recovery. Read the
[record contract and case map](CANDIDATE-02.md) for expected decisions and limits.
The original demo remains available for comparison.

## Reproduce the exercise

Use a trusted local copy of this lab. Running code from an unauthenticated
checkout cannot establish trust in that checkout. The test process plays all
the actors and simulates a separate handoff of trusted digests.

Use an isolated Python environment with the versions in [requirements.txt](requirements.txt).
The fixture uses python-tuf 7.0.1, including private updater hooks for the clock,
cache and root checks. Revalidate those hooks before changing versions.
The cryptographic backend must implement ML-DSA-44. The local reference run
used Python 3.15.3, Git 2.54.0 at `/usr/bin/git`, and an independently built
OpenSSH 10.6p2 `ssh-keygen`. Use the unsuffixed `ssh-mldsa44-ed25519` format.
Earlier experimental spellings are incompatible. Keep system SSH unchanged.
The host must supply a trusted OS installation of Git at `/usr/bin/git`.
The lab does not measure that executable, the OS or the Python runtime.
Full alternate-format controls require GnuPG (`gpg`, `gpgsm`, `gpgconf`),
OpenSSL with CMS support and permission to use local GnuPG sockets. Use a POSIX
filesystem with advisory locking, private temporary directories and zoneinfo
for America/New_York.

Prepare the interpreter and tools separately using authenticated sources. The
pins identify fixture versions only. Verify the packages and their hashes
independently. Set `LAB_SSH_KEYGEN` to the absolute path of the trusted binary.
Set `LAB_KIT_INPUTS` to the [measured base plan](KITS.md) for the host.
Supply `LAB_GIT_BOLT` and `LAB_BOLT_SHA384` as described in the
[integrated procedure](INTEGRATED.md). From the repository root, run the
lab portion of the offline suite with

```sh
python -B -m unittest discover -s release_lab -t . -v
```

Check for skipped controls before accepting a run. To see just the walkthrough, run

```sh
python -B -m release_lab.demo
```

Both commands generate fresh disposable keys and local Git objects. Outcomes
are repeatable, keys and object IDs vary. The demo uses no production accounts,
network transport or existing release repositories. It removes its temporary
checkouts and keys on normal exit.

## Read the demonstration

1. **ALLOW.** Simulated review and CI refer to one full commit. Sign its
   annotated tag, verify the local object and simulated remote draft, publish
   the metadata and independently read it back. Check the remote again after
   publication. A new reader verifies a detached checkout before any source is run.
2. **EXPIRE.** Approve again on Tuesday. The approval ends exactly 216 hours
   later. A newer timestamp cannot extend that deadline. A missing or expired
   upstream role can stop installation earlier.
3. **STOP.** Delay a timestamp upload. Activate a pre-signed generation-wide
   halt, then let the upload finish. A reader that learns the halt refuses even
   when subsequently shown only the approval.
4. **LIMIT.** An unaware reader can still accept a concealed withdrawal until
   the last outstanding approval expires. This expected acceptance demonstrates
   the boundary of the static design.
5. **RECOVER.** Reject an incomplete recovery. Check independent approval of
   the replacement generation and its retained denials. Verify a new release
   under the replacement key and renew without reauthorizing the old version.

## Adapt the technique

Start with [the record and transition contract](CONTRACT.md). The two examples
in `demo.run` supply different project identities, jobs and versions to the same
code. Each has distinct roots, keys, origins and history. Both use `v1.0.0` so
a successful substitution would be visible. Try changing only fixture project
data, then run `test_demo.py` through the suite. Add a negative substitution
test for each new trusted input.

Keep the project profile declarative. Configure identity, allowed origins,
release keys, CI requirements and maximum approval lifetime there. Keep
signature checks, strict expiry, denial retention and checkout isolation in the
verifier. This example supports a single Git tag grammar, one TUF policy
target and one generation-wide stop mechanism. A new format needs explicit
review and a new contract.

For a real deployment, distribute the verifier and bootstrap evidence outside
the source repository. Authenticate the tools *before* executing them. Isolate
untrusted data processing from signing authority. The lab uses synthetic
measurements of its own files and a temporary signer on one machine. None
of this proves administrative isolation, deployment security or availability.

## Operator rehearsal

- Use the independently reviewed commit and exact successful CI results.
  Never infer approval from a workflow event. Preserve a published tag and
  inspect any mismatch before continuing. Archive original approvals and
  authentic denials separately from the publisher.
- On Tuesday inspect the active policy, outstanding reservations and any
  withdrawals. Approve only the reviewed state at the current time. A weekly
  cadence leaves 48 hours at fixed UTC under the nine-day pilot. Local wall
  time can change this by an hour. Evaluate the earliest actual deadline.
  A separate observer should check public bytes and alert on missing renewal,
  retrieval failure, imminent expiry and expiration. Only the decision logic
  is simulated here.
- If a publication response is lost, reconcile reserved bytes before retrying.
  Expired, unresolved reservations require independent operator reconciliation.
  Do not issue future grants for vacations. Arrange supervised coverage or
  accept an installation outage. One missed Tuesday can mean five days
  without current authorization. Renew with a new approval after ordinary expiry.
- During an incident activate the pre-signed stop through separate authority.
  Acknowledge public activation only after reading back the expected notice.
  An uncertain response leaves routine operations stopped locally. Repeat the
  same activation and check visibility independently. A stolen notice can
  cause denial of service. Keep the activation capability separate.
- Use the recovery path for a suspected compromise, lost continuity or a
  remembered stop. Reconcile an independently preserved archive and authenticate
  a current checkpoint outside the mirror. Keep genuine denials through the
  transition. A routine key rotation or clock change cannot restore permission.

For a new or materially changed deployment, the next human gates are review of
the implementation, independent bootstrap and provider qualification, rehearsal
on the supported platforms and explicit production approval. No test here
establishes that a B2 endpoint, DNS configuration, CI service, public clock,
backup or recovery account satisfies those requirements.
