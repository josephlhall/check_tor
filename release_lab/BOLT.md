# Release Witness history verification

This is the transition procedure for a future activation. It changes no
published approval. The tag on `v1.12.0` carries no authenticated history
digest. The [comparison](SOURCE-COMMITMENTS.md) explains what the extra
evidence can establish. The scanner and its installation dependencies are
unchanged.

## What makes a companion mandatory

The project independently distributes the ordered SHA-384 fingerprints of
the exact legacy tuples. Derive them once from an authenticated, independently
confirmed archive in release order, including denied versions. For check_tor
the list contains only the tuple for `v1.12.0`. Do not take this list from
GitHub, a version range, an HTTP response or a newly encountered policy.

```python
coverage = tuple(records.H(contract.encode(row)) for row in approved_legacy_rows)
coverage_bytes = contract.encode(dict(kind="coverage-v1", legacy=coverage))
```

Canonical bytes here and below use `contract.encode` with sorted keys, ASCII
JSON, no extra whitespace or trailing newline and no duplicate fields.
Each tuple has the same four fields as before, `version`, `signer`, `tag`
and `commit`. A historical v2 decision must be an exact prefix of the list.
A v3 decision must include the whole prefix. Its only new field,
`commitments`, contains one reference per subsequent tuple, in order.
Each reference has precisely `sha384` (96 lowercase hex digits) and
`size` (bytes, 1 through 65,536). References must be unique. Fetch
`<sha384>.bolt` directly under the authenticated metadata origin.
A required file that is missing, too large, malformed or changed stops
verification. An unrelated file at that origin has no effect.

The sole TUF target remains `policy`. Both role signatures, the SHA-256
predecessor and TUF checks, the independent SHA-384 measurements and the
hybrid SSH tag check remain required. Equal revisions must match exactly.
An adjacent revision links its predecessor. Across gaps and supervised
generation changes, retain the complete known ordered tuple and reference
prefixes and all denials. A v3 history cannot return to v2. Keep the previous
policy, clock and TUF floors, installed slot, pending selection and incident
journals. A restarted reader must honor a newly learned denial even when
a different release's proof failed.

## What the signer and reader compare

Before creating the tag, review the full commit, version, signer, repository,
CI run and attempt, successful jobs, title, notes, scope, deadline and Bolt
commit digest. Compare the digest against the exact reviewed objects with
the qualified tool. Ordinary unstamped commits and merges work. Keep the
annotation exactly as in [the release procedure](../RELEASING.md#sign-and-publish).

After verifying the tag, sign the canonical body with the same dedicated
`ssh-mldsa44-ed25519` release key, using SSH namespace
`release-witness-bolt-v1`. The envelope contains only `body` and `signature`.
The signature is canonical padded standard Base64 of the binary SSHSIG,
without armor or line breaks. The principal is `release@<project>`.
The signed body has these exact fields.

| Field | Value |
| --- | --- |
| `kind` | `bolt-commitment-v1` |
| `project`, `git_origin` | Exact project slug and pinned HTTPS repository |
| `version`, `tag`, `commit` | Exact version, annotated tag ID and direct commit ID from the tuple |
| `algorithm`, `profile`, `encoding` | `blake3`, `git-bolt-blake3-v3`, `crockford-base32` |
| `digest` | Reviewed 256-bit commit digest in 52 lowercase Crockford Base32 characters, ending in `0` or `g` |

After policy freshness and incident checks, reject a denied version before
requesting its companion. Authenticate the referenced bytes and hybrid
signature. In the reader's private Git repository, verify the exact signed
tag, then run the selected kit's executable with
`verify history <commit> --no-shallow --json --expect <digest>`.
Require success, the exact profile, commit and digest, unambiguous links,
no unknown companion algorithms and complete ancestry to the roots. Reject
gitlinks in the release tree. This procedure does not verify another
repository's contents. A shallow boundary, missing object, unsupported
verifier or wrong digest fails closed. Never retry without the expectation.

Only expose a clean detached checkout after final incident and deadline
checks. The evidence binds the approved Git history. It says nothing about
who originally wrote each change, whether earlier code was reviewed or the
safety of running it. There is no SHA-256 snapshot or Git hash migration.

## Activate once, separately from a release

1. Confirm the last genuine decision and incident status. Resolve pending
   publication and custody discrepancies. Freeze the prefix and prepare
   the [measured kits](KITS.md) and a separately authenticated
   [controller and instructions](INSTALLED-READER.md) for each supported
   runtime. Use the same coverage tuple in `Site` and `Trust`, and its JSON
   array in `observer.json`. Pin the planned activation revision in
   `Trust.activation` and the introduction. Pin the exact archive, checker,
   file-ID URL and new kit revision. Keep them available independently of
   GitHub. Explain when to switch and what refusal looks like.
2. Stage the upgraded observer and verifier separately. Establish the
   updated service measurement under supervision. Verify the previous
   approval still works on the old installation. A newer installed kit
   exceeds the old offer, so switch the measured installation at cutover.
   Check all platforms and the signed grant in advance. Rehearse failure
   and a missed response. An interruption can temporarily stop confirmation.
3. Make one attended material change with `activate=True`, the new grant
   and exact locations. Raise the minimum to the newly offered revision
   above the old offer. Keep the generation, releases and denials unchanged.
   Require an empty reference list, exact anonymous readback and a fresh
   receipt. Resume only the exact reservation if interrupted. Never publish
   a v2 fallback. Confirm first use and a returning reader's upgrade before
   reviewing the first new release in a separate session.
4. An enrolled reader uses the newly authenticated controller's `upgrade`
   with its existing state. The controller reauthenticates the old kit,
   uses the normal locks and rechecks the approved slot before selection.
   It can cross the transition directly, subject to discovery bounds.
   At the introduced kit revision the archive and locator must match the
   introduction. A newer signed kit may supersede it with the same frozen
   coverage. Missing or suspect state requires supervised recovery.
   Refresh the independent introduction if its pins or discovery floor
   become obsolete.

A legacy reader presented with v3 refuses. A reader missing every signal
can still see a concealed unexpired v2 approval for an old release until
its earliest expiry. The new introduction requires v3 even on first use.
Neither generation of reader can infer the latest approval from a missing
successor. Preserve the nine-day upper bound, DNS holds and permanent Stop.

## Publication and recovery

Follow [the operator runbook](../release_b2/OPERATIONS.md). The private claim
binds the pre-tag expectation and hosting intent. The exact reservation adds
the verified tag ID, signed companion and its reference. Keep the independent
archive, signed batch and private manifest. Publish dependencies before the
numbered timestamp. Confirm the new companion by anonymous readback and
independent observation before promotion. Recheck Git and Bolt on fresh
retrieval. Visibility can precede confirmation. A lost receipt needs a fresh
challenge, never another signature. Any unresolved signing attempt, ambiguous
loss, conflicting history or expired reservation requires supervision.

After a Stop, independently verify the archived predecessor and adjacent
recovery link. Preserve the exact legacy list and references even when
revision and kit numbers restart at one. Use a measured capable replacement
kit. Keep the original Git origin and authorized signer for every retained
live commitment. Include every exact companion, even for denied rows, in
the independently approved replacement batch. Rehost and observe them
at the replacement metadata origin before promotion. Do not reconstruct
missing companions by signing again.

## Recurring cost and limits

Each new release adds one hybrid signing operation, one immutable file
and one policy reference. Local review and draft and published checks read
the history. A reader fetches only the selected release's companion and
checks the complete history offline. The Tuesday decision reuses all
references and adds no Bolt invocation, signature, upload, prompt or job.
The usual policy signatures, monitoring, incident channels and expiry rules
still apply.

One disposable Quince run used 5,643 bytes for a companion. A sizing trial
with a real disposable hybrid key, synthetic IDs, one legacy row and 127
signed companions used 275,318 bytes of policy, 537,081 bytes for the
before/after change summary, 322,168 bytes for reader state and 275,510
bytes for observer state. The 127 files totaled 716,807 bytes. A hex-encoded
archive with the policy, summary and batch took about 3.7 MB before hosting
evidence. Allow for that expansion when recovering an archive. These are
sample sizes. They do not establish network timing for a large recovery.

Enforce the existing 128-row and 512,000-byte policy bounds, 1 MiB local
decision record bound, 128 MiB kit bound, discovery limits and observer
deadline. Check actual sizes and readback times before signing or migrating.
Plan a separately reviewed transition before reaching a limit. Never drop
history to make a decision fit.
