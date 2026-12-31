# How Release Witness works

I wanted to know what a single maintainer could do about post-quantum release signing
today, using an ordinary Git repository and the GitHub review process I already had.
One way of answering that question is to sign a tag. Another is to sit down at a
computer that doesn’t understand the signature and try to get a verified copy of the
software.

For `check_tor` I also wanted to be able to change my mind about a release after
signing it. That decision accounts for much of the work I have to do when there’s no
new code to release.

To [verify a release](VERIFYING.md), start with the user guide. For an
example of how the checks work together, [follow v1.13.0 through its first
renewal](https://verify.josephhall.org/how-it-works/). This guide explains
the design choices and what you’d need to adopt them in your own project.

## Who has to trust whom?

Suppose someone can change the repository, GitHub Release or automation that builds
it. They can change the instructions there, too. A distributor might return an old,
genuine decision, hide a later withdrawal or simply fail to deliver a file. A delayed
write, an interrupted publication or a missed renewal can also leave a user without
the evidence they need.

The user starts with an independently confirmed installation address. That page
identifies the reader appropriate to the user’s platform and its SHA-384 fingerprint.
The authenticated reader contains the starting trust information and verifies the kit
it installs. The user still needs trustworthy local tools, an accurate clock and
intact reader history. The maintainer protects the signing authority. An unavailable
host can interrupt verification.

| Question | Evidence | What it leaves open |
|---|---|---|
| Who signed the release? | Hybrid signature on the exact annotated tag, checked against the authorized signer and direct commit. | A signature survives a change of mind. |
| Is it approved for installation? | Authenticated policy, expiry, incident checks and the reader’s retained history. | A concealed withdrawal can leave an older approval usable until its deadline. |
| Could someone else retrieve the decision? | A fresh response from an observer on another network. | Other users may see something different. |
| Is this the approved history? | A separately signed Git Bolt digest and a complete calculation from the release back to the roots. | It doesn’t establish who wrote or reviewed each change. |
| What actually landed on disk? | Direct comparison with the verified commit before the reader delivers the checkout. | Local changes after that point are outside the check. |

The reader checks the signature and installation approval for every covered
release. Starting with v1.13.0, it also verifies the history and the files
on disk. The publisher uses the observer to check what another network
can retrieve before promoting a release or confirming a renewal.

```mermaid
flowchart TD
    accTitle: Approval and verification of a release
    accDescr: The publisher checks public evidence from a second network before promotion. The reader combines independent trust, retained history, incident information and selected Git source.
    P["Maintainer reviews and signs"] --> G["GitHub tag and draft"]
    P --> M["Numbered policy and required records"]
    M --> O["Observer on another network"]
    O --> R["Publisher checks fresh receipt"]
    G --> R
    R --> H["Promote and read back on GitHub"]
    I["Independently confirmed installation page"] --> V["Reader and authenticated kit"]
    L["Retained reader history"] --> V
    M --> V
    E["Incident information"] --> O
    E --> V
    H -->|"Selected Git source"| V
    V --> C["Fresh detached checkout"]
```

*The observer checks public evidence before promotion. The user’s reader obtains and
checks the evidence again.*

The maintainer puts the tag and draft on GitHub and publishes signed evidence
separately. The observer reports what it can retrieve. The publisher checks the
receipt and verifies GitHub’s resulting state separately. The reader brings the two
sources together with its own trust information, incident checks and retained history.
Just before handing over the checkout, the reader checks the emergency
channels again and confirms that approval hasn’t expired. It never runs
code from the checkout.

## What is being signed?

The release key stays outside GitHub CI. Both Ed25519 and ML-DSA-44 have to verify in
the OpenSSH signature on the annotated tag. The existing review and CI records
identify what was tested. The release signature identifies what I signed. Neither a
GitHub badge nor a successful CI job authorizes publication.

The second decision is whether to approve installation. I publish an expiring policy
through [The Update Framework](https://theupdateframework.io/) (TUF). The root role
establishes trusted keys and signature thresholds. Targets authenticates the policy,
the sole target. Snapshot binds the metadata versions together. Timestamp identifies
the current snapshot and limits how long an old view remains usable. Each role here
has a distinct pair of keys and requires both signatures. Those thresholds are
separate from the two algorithms in the SSH signature.

TUF lets me reuse a protocol for authenticating updates and checking versions and
expiration. Release Witness defines the project, approved release records, denials,
deadlines and which history evidence each record requires. The reader retains what it
learns, including withdrawals. Restoring an old backup can erase information the
reader needs to recognize an old decision.

## What’s in the history commitment?

Two lines of development can end with identical files. A digest of those files would
quite properly give the same answer for both. Git already identifies the two histories
differently. This repository uses SHA-1 Git object IDs. I wanted another way to check
the ancestry without changing those IDs, rewriting commits or requiring contributors
to install hooks.

[Git Bolt’s `b31` format](https://github.com/servil-software-factory/git-bolt/blob/a0e48ca07e2f36365f30993f47318be90508fc1b/SPEC.md#3-what-is-hashed)
uses BLAKE3 to produce a 256-bit digest. A file contributes a digest of its raw bytes.
A directory commits to ordered names, canonical modes and child digests. A commit
includes the tree digest, ordered parent digests, retained headers and message.
Recursion reaches the roots, including merged history. This covers the selected
ancestry. Unrelated branches are outside it.

The representation has deliberate exclusions, including specified Git signature
headers, `mergetag` and Bolt stamp headers. Recorded authors and dates are data. Their
inclusion doesn’t establish that the claims are true. Git keeps its existing object
format. This design adds a second representation of the history and makes no
end-to-end post-quantum security claim.

For a new release, the maintainer compares the digest with an independent calculation
before signing the tag. Once the tag exists, the same authorized hybrid release key
signs a separate document, the *companion*, in the SSH namespace
`release-witness-bolt-v1`. It binds the project, repository origin, version, exact
annotated tag and direct commit to the algorithm, profile, encoding and digest. The
policy authenticates the companion’s exact SHA-384 fingerprint and byte length. This
keeps the tag annotation compatible with the existing verifier and makes the expected
history independently checkable without stamping each historical commit.

**What if the distributor leaves that file out?** The reader starts with independently
authenticated, ordered fingerprints of the exact release records that predate this
requirement. Here the list contains only v1.12.0. Each record includes the version,
signer, tag and commit. Policy v3 must preserve the entire prefix and supply exactly
one ordered reference for each later record. Known references and denials persist.
Missing required evidence stops verification. Neither the version string nor the
presence of a download determines which checks apply.

## What does Release Witness require of Git Bolt?

| Git Bolt capability | Requirement here |
|---|---|
| Report a partial history or tree when available | Require complete ancestry through every root. Refuse missing objects and incomplete ancestry. A shallow marker alone does not truncate a calculation when every ancestor is present. No lazy retrieval during the calculation or fallback to a tree digest. |
| Calculate or compare a digest | After initial measurement, require comparison with the authenticated expectation, the full commit ID, the exact profile, the structured check result and successful exit. |
| Support embedded stamps | Accept an absent or verified stamp under the specified result model. Refuse other results. |
| Represent a submodule by a Git reference | Refuse release trees containing gitlinks, even when the submodule hasn’t been initialized. |
| Compare a checkout with a commit | Require the check on the actual directory the user will receive. |

Git Bolt 6.0 introduced the current digest rules. [Version 6.1.0](https://github.com/servil-software-factory/git-bolt/releases/tag/v6.1.0%2Bb3-3enznhvxfgcv3zge9jq2406sm8p9wrs0bkar4pyzad6hxxywatzh)
added direct checkout verification following [the line-ending example](https://github.com/servil-software-factory/git-bolt/issues/222) and [the upstream change](https://github.com/servil-software-factory/git-bolt/pull/226). Git
can report a clean checkout even after changing a file from 27 to 28 bytes. The reader
checks paths, bytes, executable bits and symlink targets without following links.
Missing entries and extras, including ignored files, fail the check. The repository’s
own top-level Git metadata is separate. The check doesn’t cover ownership, ACLs or
every filesystem permission.

## What does the witness do?

The publisher records its decision and exact bytes before uploading numbered metadata
to separate storage on Backblaze B2. It publishes dependencies before the timestamp.
An observer on another network checks public evidence and incident information. The
publisher requires a fresh challenge response matching the reviewed revision, policy
digest and deadline, with confirmation of the required new companion. It then promotes
the GitHub draft and checks GitHub separately.

I operate the publisher and the observer. The observer adds a second view of the Internet. I’m still the
only person who can decide to approve a release. A separate continuity record helps
the publisher reconstruct what it had already authorized if a write was interrupted.
Retrying the exact saved batch shouldn’t create a second approval.

## What would you take on?

| If you want to… | Work to plan for |
|---|---|
| Use a hybrid signature | Protect the release key and get a compatible verifier to users through a channel they trust. Keep the tools working on their machines. |
| Check a reviewed history and checkout | Authenticate the expected digest and the rule for requiring it. Preserve complete history and a compatible verifier. Each covered release here adds one companion signature, one immutable file and one policy reference. |
| Withdraw approval later | Distribute fresh decisions, remember withdrawals, choose a lifetime and plan for missed renewals, expired evidence and recovery. |
| Check public availability before announcing | Arrange a separate vantage point, an exact comparison and a way to respond to missing or inconsistent reports. |

I ordinarily review approvals every Tuesday. If the full nine days are available, the
weekly schedule leaves about two days of slack. Missing one Tuesday and waiting for
the next could interrupt new checkouts for about five days. This assumes an accurate
clock, intact authority and no intervening approval. Earlier signed deadlines win.
Withdrawal doesn’t reset the clock and expiry leaves existing installations alone.

An unchanged renewal keeps the existing references. It needs no new Bolt calculation,
companion signature, companion upload, Bolt prompt or scheduled Bolt job. It still
needs review, policy signatures, publication, observation and incident checks. The
weekly obligation follows from the promise to limit how long an old approval can be
used. Hybrid signing by itself sets no schedule.

You can use Git Bolt independently, or adopt one of these checks in an existing
release process. This deployment’s authorities, platform kits, storage, incident
channels and recovery arrangements belong to `check_tor`. Another project needs its
own trusted starting point.

### Can I start with one project?

Before offering verification to users, write down who can do each job
and which evidence survives loss of the publishing computer.

1. Establish your own project identity, origins, authorized signers and
   recovery authority. Keep signing outside CI. Distribute the reader,
   fingerprints and instructions over an independently trusted channel.
2. Identify the runtimes you can test and maintain. Prepare your own
   [measured kits](release_lab/KITS.md) and preserve reader history.
3. Arrange [separate storage permissions](release_b2/README.md), independent
   continuity records, a second network for observation and a way to
   deliver and confirm both emergency signals.
4. Assign the attended renewal, deadline monitoring and recovery work.
   [Rehearse offline](release_lab/INTEGRATED.md) with disposable inputs,
   including loss of the publisher and an interrupted renewal.

With only a laptop and a CI job, you can try the offline lab. Before
commissioning, resolve missing capabilities and review the deployment
separately. This repository supplies project-specific procedures and test
drivers. It has no general-purpose witness setup command.

## Evidence and implementation

[v1.12.0](https://github.com/josephlhall/check_tor/releases/tag/v1.12.0)
predates history verification. The [December commissioning](https://github.com/josephlhall/check_tor/issues/101)
included a renewal on December 22, 2026. On December 23, the project
activated policy v3 and distributed Kit 2 and five history-capable readers.
On macOS, both a fresh enrollment and an upgrade that retained the existing
reader history verified v1.12.0 under its original rules (`VERIFIED`).

Later that day, new enrollments began using Kit 3 and required policy
revision 4 or later. Existing Kit 2 enrollments remained supported. If you
use the revised reader with Kit 2, follow the [upgrade instructions](https://verify.josephhall.org/check_tor/#return)
with your existing reader history.

[v1.13.0](https://github.com/josephlhall/check_tor/releases/tag/v1.13.0)
was published on December 23, 2026. It was the first release to require
`VERIFIED HISTORY`. The installed readers checked its tag, signed companion
and all 165 files. On December 29, the [first ordinary renewal
after v1.13.0](https://github.com/josephlhall/check_tor/issues/144) extended
approval for both releases without changing either commit. The publisher
and observer confirmed a new policy that kept the original Git Bolt
commitment. The renewal required no new Bolt calculation, companion
signature or upload of the companion.

Those checks establish what the readers and observer saw on those dates.
For a checkout today, [run the reader](VERIFYING.md) to check the approval
and withdrawal evidence available to you.

These exercises do not establish independent audit, compatibility with every computer,
reproducible builds or the isolated cost of the two Git Bolt 6.1.0 checks. See the
[release guide](RELEASING.md) for decisions and recovery procedures.

The [dated source comparison](release_lab/SOURCE-COMMITMENTS.md) explains the original
choice. Its 5.1.0 timings predate both the current digest rules and the checkout
check. The [history protocol](release_lab/BOLT.md),
[reader](release_lab/INSTALLED-READER.md), [kit build](release_lab/KITS.md),
[integrated exercises](release_lab/INTEGRATED.md) and [operator procedure](release_b2/OPERATIONS.md) describe the implementation. [Issue #93](https://github.com/josephlhall/check_tor/issues/93), [PR #143](https://github.com/josephlhall/check_tor/pull/143) and [commissioning issue #144](https://github.com/josephlhall/check_tor/issues/144) track different stages of
the work.
