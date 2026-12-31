# Release Witness history verification

Generation 1 adopted policy v3 on December 23, 2026. Only the exact
v1.12.0 record appears on its independently authenticated legacy list, so
that release keeps its original `VERIFIED` result. Each later covered
release requires a signed history companion and a check of the delivered
files. [v1.13.0](https://github.com/josephlhall/check_tor/releases/tag/v1.13.0)
was the first release to require both checks. The reader must exit with
status zero and print the entire expected `VERIFIED HISTORY` line, including
the full commit ID.

On December 29, 2026, the [first ordinary renewal after v1.13.0](https://github.com/josephlhall/check_tor/issues/144)
extended approval for both releases. The new policy referred to exactly the
same signed companion for v1.13.0. The commitment identifies the approved
history, while the policy limits how long that approval lasts. For a
checkout today, [run the reader](../VERIFYING.md) to check the evidence again.

The one-time activation procedure below is for deployments that still need
this transition. The [comparison](SOURCE-COMMITMENTS.md) records the earlier
5.1.0 study. This contract uses independently qualified Git Bolt 6.1.0
behavior. The scanner does not require Git Bolt to run.

Four records have distinct roles:

| Record | Role |
| --- | --- |
| Signed annotated tag | Binds the authorized signer to the exact release and direct commit. |
| Signed companion | Binds the expected `b31` digest to the release, repository and tag under a separate signature namespace. |
| Authenticated policy | Binds ordered releases, denials, companion references, deadlines and kit requirements. |
| Independently introduced legacy fingerprints | Define which exact records predate mandatory companions; a server cannot enlarge this exception. |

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
commit digest. Inspect the private detached checkout shown in the approval
prompt. Before displaying it, the operator computes the commitment from
isolated objects and checks the files against that exact commit. After
confirmation it checks the same directory again before signing. A failure
requires fresh review. Ordinary unstamped commits and merges work. Keep the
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
| `algorithm`, `profile`, `encoding` | `blake3`, `b31`, `crockford-base32` |
| `digest` | Reviewed 256-bit commit digest in 52 lowercase Crockford Base32 characters, ending in `1` or `h` |

After policy freshness and incident checks, reject a denied version before
requesting its companion. Authenticate the referenced bytes and hybrid
signature. In the reader's private Git repository, verify the exact signed
tag, then run the selected kit's executable with
`check <commit> --no-shallow --json --expect b3:<digest>`.
Require the full commit ID, canonical b31 digests, explicit comparison,
complete ancestry to the roots and no error. Accept an absent or verified
stamp. Reject other stamps and any release tree with gitlinks, including
uninitialized submodules. Never fall back to a tree digest, an older format
or an unchecked checkout. Only the initial calculation omits `--expect`.

After Git materializes the files, run the same measured executable with
`verify checkout <commit> --no-shallow --expect b3:<digest>`. Require
success on the actual directory, including at local verification and on
fresh retrieval of the draft and published release. Compare paths, file
bytes, executable bits and symlink targets without following links. Missing
or extra entries, even ignored files, fail verification. The repository's
own top-level Git metadata is separate. Keep hooks disabled. For example,
`eol=crlf` in `.gitattributes` can add a carriage return while Git reports
a clean checkout. Refuse that output even if the history matched.

Only expose a clean detached checkout after final incident and deadline
checks. The evidence binds the approved Git history. It says nothing about
who originally wrote each change, whether earlier code was reviewed or the
safety of running it. There is no SHA-256 snapshot or Git hash migration.

<a name="activate-once-separately-from-a-release"></a>

## One-time activation for another deployment

1. Confirm the last genuine decision and incident status. Resolve pending
   publication and custody discrepancies. Freeze the prefix and prepare
   the [measured kits](KITS.md) and a separately authenticated
   [controller and instructions](INSTALLED-READER.md) for each supported
   runtime. Use the same coverage tuple in `Site` and `Trust`, and its JSON
   array in `observer.json`. Pin the planned activation revision in
   `Trust.activation` and the introduction. Pin the exact archive, checker,
   file-ID URL and new kit revision. Keep them available independently of
   GitHub. Stage the instructions with a clear switch time. If a renewal or
   other decision takes the planned revision, stop and authenticate the new
   predecessor. Recheck the legacy list, denials and offered kit. A changed
   legacy list requires fresh independent approval of the coverage pins.
   Repeat affected kit, operator and observer preparation, ensuring the new
   mandatory kit exceeds the latest offer. Update the activation pins,
   rebuild the controllers and verify their new fingerprints before proceeding.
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
   a v2 fallback. Only after readback and receipt confirmation, publish the
   independent installation page with the matching controller fingerprints
   and tell readers to switch. Confirm first use and a returning reader's upgrade before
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

<a name="publication-and-recovery"></a>

## Normal release, renewal, kit change and recovery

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

Each new history-covered release adds one hybrid signing operation, one immutable file
and one policy reference. Local review and draft and published checks read
the history and compare the files on disk. A reader fetches only the
selected release's companion and runs both checks offline. The Tuesday decision reuses all
references and adds no Bolt invocation, signature, upload, prompt or job.
The usual policy signatures, monitoring, incident channels and expiry rules
still apply.

A sizing trial
with a real disposable hybrid key, synthetic IDs, one legacy row and 127
signed companions used 275,318 bytes of policy, 537,081 bytes for the
before/after change summary, 322,168 bytes for reader state and 275,510
bytes for observer state. The 127 files totaled 714,902 bytes. A hex-encoded
archive with the policy, summary and batch took about 3.7 MB before hosting
evidence. Allow for that expansion when recovering an archive. These are
sample sizes. They do not establish network timing for a large recovery.

Enforce the existing 128-row and 512,000-byte policy bounds, 1 MiB local
decision record bound, 128 MiB kit bound, discovery limits and observer
deadline. Check actual sizes and readback times before signing or migrating.
Plan a separately reviewed transition before reaching a limit. Never drop
history to make a decision fit.
