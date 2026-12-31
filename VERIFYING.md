# Verify a check_tor release

Release Witness helps you get a verified copy of the version of `check_tor`
you choose. The verification program, called the *reader*, checks the
signature on the release tag and determines whether the available evidence
still authorizes installation. Starting with v1.13.0, it also checks the
Git history leading to the release and compares the files Git wrote to disk
with the approved commit. It gives you a fresh checkout and never runs the
scanner.

There’s a limit to what the reader can learn. If it hasn’t seen a recent
withdrawal, [a server could conceal it](https://verify.josephhall.org/how-it-works/#withdrawal)
by returning an older approval that hasn’t expired. A successful check
can’t tell you whether you have the newest version or whether the software
is safe to run.

GitHub’s API may report `malformed_signature` for the hybrid-signed tags
v1.12.0 and v1.13.0. This means [GitHub could not parse the signature](https://docs.github.com/en/rest/git/tags).
GitHub is [tracking support for `ssh-mldsa44-ed25519`](https://github.com/orgs/community/discussions/214623#discussioncomment-20144230)
but hasn’t confirmed why these tags produced that result.

Use Release Witness to verify the release independently. Check the
[exact result required for your version](#what-should-i-see-before-i-run-anything).
If verification fails or required evidence is missing, **stop**.

[First use](#first-use) · [Returning to the reader](#returning-to-the-reader)
· [Troubleshooting](#troubleshooting) · [When to stop](#when-to-stop) ·
[Why I built Release Witness](#why-i-built-release-witness)

<a name="when-the-installation-page-announces-history-verification"></a>

## What should I see before I run anything?

[Confirm the installation address outside GitHub](#before-you-download-anything)
before using the [installation page](https://verify.josephhall.org/check_tor/)
for current downloads and the complete expected result. Require the reader
to exit with status zero. Compare its **entire final line of standard output**
with the line for your release, including the label, project, version and
full commit ID. If a [script or agent is helping](https://verify.josephhall.org/check_tor/#agents),
keep standard error separate so progress messages stay out of the comparison.

| Release | Required label | What the reader verifies |
| --- | --- | --- |
| Earlier than v1.12.0 | No Release Witness result | Those releases were unsigned. |
| v1.12.0 | `VERIFIED` | The hybrid signature, exact tag and commit, approval and withdrawal evidence. |
| v1.13.0 | `VERIFIED HISTORY` | The same checks as for v1.12.0, plus the signed history commitment, complete ancestry and comparison of the files on disk. |

**v1.13.0 is the first release that requires `VERIFIED HISTORY`.** Stop
if you see plain `VERIFIED` for that release, any other mismatch, a nonzero
exit status or missing evidence. You may see several messages along the way.

- `reader.pyz: OK` means the downloaded reader matched the fingerprint you
  checked.
- `Enrolled` means the reader established a local record on this computer. The
  checkout can still fail.
- `KIT` reports the installed verification tools. Run `verify` to check a
  release.
- `TEST ONLY` belongs to a rehearsal. Never rely on it for a real release.

### What the December checks showed

During the [December 23, 2026 release checks](https://github.com/josephlhall/check_tor/issues/144),
the checksum, enrollment and first checkout of v1.12.0 produced these
messages.

```text
reader.pyz: OK
Enrolled. Use verify for subsequent checkouts.
VERIFIED check-tor v1.12.0 3f19c22a26a69f374f6e0341e7797ae727606f24
```

Later that day, verification of [v1.13.0](https://github.com/josephlhall/check_tor/releases/tag/v1.13.0)
finished with this line.

```text
VERIFIED HISTORY check-tor v1.13.0 7542027814be22dcbaf6e2240c57e75f3773ea91
```

On December 29, 2026, the maintainer renewed approval for both releases.
The new installation policy extended the deadline without changing either
commit or the signed Git Bolt commitment for v1.13.0. The expected lines
stayed the same because they identify the source. To find out whether
the evidence still supports a new checkout, run the reader again.

The kit revision changed during the December 23 checks. An early upgrade
reported `KIT check-tor revision 2` and a later one reported
`KIT check-tor revision 3`. Use the installation page for the exact kit
line to expect today.

The revised reader can refuse before it even opens the kit. For example,
this diagnostic means the interpreter options were wrong.

```text
REFUSED run with -ISB
Use the exact command and matching interpreter from the independently confirmed installation page. Keep the -ISB options.
```

## Before you download anything

GitHub hosts the source. The reader and its installation instructions come
from a separate site so you can check the source independently of GitHub.

Before downloading the reader, confirm the exact address
`https://verify.josephhall.org/check_tor/` with the maintainer, Joseph
Lorenzo Hall, through a channel you already trust outside GitHub. A checksum
can establish that you downloaded the file described on a page. It cannot
establish that you are on the right page.

If you cannot confirm or reach the site, the page says commissioning is in
progress, or you cannot reconcile conflicting evidence, wait before running
anything.

Use a trusted, regular build of CPython, an accurate clock and Git at
`/usr/bin/git`. For history verification, Git must be version 2.36 or later.
On Apple silicon Macs, use native CPython 3.15. On x86-64 Linux, use CPython
3.11 through 3.14 and glibc 2.36 or later. Follow the installation page's
compatibility check for your machine.

| What you will encounter | What it does |
| --- | --- |
| Reader (`reader.pyz`) | The Python program you download and authenticate. It manages enrollment, upgrades and verification. |
| Verification kit | Tools the reader authenticates and installs, including hybrid-capable SSH and, for history-covered releases, Git Bolt. |
| Reader history (`~/.release-reader`) | The local record that remembers approvals, withdrawals and installed tools between runs. |

Your **reader history** records what your computer has learned. **Git history**
describes the changes leading to a release. Keep the former even after deleting
a checkout.

The procedure creates a new checkout. It cannot verify a directory you already
use or a ZIP or tarball generated by GitHub.

## First use

1. Choose the reader for your platform and Python version on the confirmed
   installation page. Save it as `reader.pyz` in a new private folder outside
   any Git checkout.
2. In that folder, use the page's SHA-384 command for that download. Continue
   only after success and `reader.pyz: OK`. Repeat this check before each use.
3. Use `first` only for a genuinely new enrollment. If you have already
   enrolled, follow the returning-user instructions. If you are unsure whether
   enrollment completed, preserve what you have and get help.
4. Use the installation page's command for your release. Choose a destination
   that does not exist yet and is outside `~/.release-reader`. Wait for a
   successful exit and compare the complete final line with the page.
5. Once the result matches and the command succeeds, open the new checkout.
   For example, if you used `./source-v1.13.0`, run `cd ./source-v1.13.0`
   and then `./check_tor.zsh --help`. Help works without Tor. Before
   contacting any sites, read the [routing options](README.md#run-your-first-scan)
   in the `README.md` from your verified checkout.

## Returning to the reader

Once you have seen `Enrolled`, keep `~/.release-reader` and use `verify` for
another checkout. If only the Git download failed, check the version and
connection, repeat the reader checksum and use `verify` with a new destination.
If you are unsure whether enrollment finished or your history is intact,
stop and use the [recovery guidance](#when-to-stop).

Check the current installation page before upgrading. If it calls for a new
`reader.pyz`, download it and authenticate its fingerprint first. `upgrade`
updates installed verification tools. It does not replace the reader you
downloaded, verify a release or clear a withdrawal.

If you have an older kit, do not know which kit you have or see
`authenticated kit update required`, follow the current page's upgrade
instructions with your existing reader history. Require a successful exit and
the exact `KIT` line the page specifies. If an upgrade was interrupted and your
history is intact, repeat `upgrade` with that same history. Preserve unexpected
state for recovery.

The deployed history-capable reader can verify v1.12.0 under its original
rules. Updating tools does not add a history commitment to that release or turn
an ordinary success into a history result.

## Troubleshooting

| What you see | What to do next |
| --- | --- |
| `existing reader requires independent recovery` after `first` | If you recognize the enrollment and know it is intact, use the returning-user instructions. Otherwise preserve the history and get help. |
| `authenticated kit update required` | Authenticate the current reader against the independent page, keep your history, run `upgrade`, then retry `verify` with a new destination. |
| Only the Git fetch failed (`could not fetch the selected Git tag`) | The fetch can fail before a withdrawal check. Check the version and your connection to GitHub. After `Enrolled`, repeat the reader checksum and use `verify` with a new destination. |
| `public enrollment expired` | Check the current independent instructions and the clock. Retry `first` only if you know enrollment never finished and there’s no previous history to recover. Otherwise preserve the state and get help. |
| `public enrollment selection mismatch` | Check the reader against the current independent instructions. Stop if the mismatch persists or enrollment is uncertain. |
| `unsupported kit runtime` or `unsupported kit libc` | Compare your Python build, architecture and, on Linux, glibc version with the installation page. |
| A history-covered release reported plain `VERIFIED` | Do not run the checkout. Recheck the release selection, reader fingerprint and expected result. |
| History is incomplete or files differ | A clean Git status, matching tag signature or another download cannot satisfy the missing check. Preserve the error and get help. |

## When to stop

**A hold stays with the reader that saw it.** If the reader reports
`pending incident hold`, it will keep refusing that generation even after
both DNS answers return to normal. Waiting, upgrading the kit or renewing
approval won’t clear the hold. The reader can see a hold even if it can’t
retrieve a signed Stop. A verified Stop permanently retires that generation.

Keep your reader history. Do not start over with `first`. Ask the maintainer
through a channel you already trust for independent recovery instructions.
Send only your platform and the sanitized error.

Do not run the checkout if a signature or fingerprint fails to match, an
approval has expired, evidence is missing or contradictory, or the reader
reports a hold, withdrawal or retired generation. A retryable failure still
leaves the checkout unverified. Upgrading cannot clear a withdrawal.

If you lost or restored reader history, suspect a compromise or are unsure
whether enrollment finished, preserve what remains and seek help through
the same trusted channel. Never send credentials, the history directory or
a complete log.

<a name="the-philosophy-behind-release-witness"></a>

## Why I built Release Witness

How do you verify a software release with a post-quantum signature when the
software already on your computer does not understand that signature?

I maintain `check_tor` on my own. I wanted to see how far I could get with
post-quantum release signing on a small open source project while continuing to
use Git and GitHub. I also wanted people to be able to check my work without
replacing their system OpenSSH installation.

If you are about to run `check_tor`, there are four questions I would like you
to answer independently of GitHub.

1. Did I sign this particular release?
2. Do I still approve it for installation?
3. Does the Git history leading to it match the history I approved?
4. Did Git put the files I approved on your computer?

The first signed release, v1.12.0, addresses the first two questions.
With v1.13.0 the reader checks all four.

### Why two signature algorithms?

A sufficiently powerful quantum computer could eventually forge a conventional
signature such as Ed25519. [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
is a digital signature algorithm NIST standardized to resist that threat.

I sign an annotated Git tag with a
[hybrid](https://csrc.nist.gov/Projects/post-quantum-cryptography/faqs)
OpenSSH signature combining Ed25519 and ML-DSA-44. Both components must
verify. The reader checks the signer, project, version, exact tag and direct
commit. Its kit includes SSH software that understands the hybrid signature.

### Why would a signed release need my continued approval?

Suppose I sign a release on Monday, discover a serious bug on Friday and tell
everyone to stop using it. Monday's signature can still verify on Saturday.

I publish an *installation policy* that identifies the releases I approve
and says when that approval expires. I use [The Update Framework](https://theupdateframework.io/)
to authenticate updates to the policy. That lets me withdraw approval
without changing the Git tag. A reader that learns of the withdrawal
remembers it, even if a server later offers an older policy.

### Why check the Git history?

Two development histories can end with identical files. A checksum of the
final files alone cannot distinguish them. Git already assigns those histories
different commit IDs. This repository still uses SHA-1 object identifiers, so
I wanted an independent representation of the source and its ancestry without
rewriting project history.

[Git Bolt](https://github.com/servil-software-factory/git-bolt) calculates a
BLAKE3 digest from files, commit information and history back to the roots. For
a release that requires this check, I sign a separate document called the
*companion* that binds the expected digest to the release. The reader
calculates the digest from the Git objects it received and compares it
with the signed digest. The reader knows independently which releases
predate this requirement. If someone omits a required companion,
verification stops.

### Why check the files again?

Git can also materialize different files from a verified commit. In the
[line-ending case that led to Git Bolt 6.1.0](https://github.com/servil-software-factory/git-bolt/issues/222),
a 27-byte repository file became 28 bytes on disk while Git reported a clean
working tree. The reader checks paths, file contents, executable bits and
symbolic-link targets. Missing or unexpected files, including ignored files,
stop verification.

<a name="what-does-the-witness-witness"></a>

### What does the observer check?

When I publish a release or renew approval, an observer on another network
retrieves the public evidence and checks for incident signals. My publishing
software checks that the observer saw the policy revision, fingerprint and
expiration I expected. For a new release, I require that confirmation before
promoting the GitHub draft.

I operate the observer too. It can tell me what was visible from another
network, but it can’t tell me what you saw or whether I made a good decision.

### Why do approvals expire?

I review approvals on Tuesdays. A full nine-day approval leaves about two
days of margin. If I miss one Tuesday and wait until the next, new checkouts
could be unavailable for about five days.

Expiration limits how long an older approval can still work when a reader has
missed a withdrawal. With an accurate clock, uncompromised signing authority
and no later approval, the limit is at most 216 hours from approval. Other
signed information can expire sooner. Existing installations stay on your
computer after approval expires.

### What am I still asking you to trust?

You need a trustworthy way to find the reader outside GitHub, a computer and
local tools you trust, and intact reader history. You also rely on me to
protect the signing authority and make reasonable decisions about releases.

I can approve the wrong commit or write buggy software. A successful check
does not establish that software is safe, that each person named in its history
wrote or reviewed the corresponding change, or that this is the newest version.
The file comparison applies when the reader delivers the checkout. It cannot
protect against later changes on your computer.

If you would like to adapt part of this approach, see
[How Release Witness works](RELEASE-WITNESS.md).
