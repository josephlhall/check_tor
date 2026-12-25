# Verify a check_tor release

Release Witness downloads the version of `check_tor` you choose and creates a
fresh Git checkout after its checks succeed. The verification program, called
the *reader*, never runs the scanner.

The reader checks that I signed the release and that it has a valid approval
under the evidence available to it. Where a release requires it, the reader
also verifies its Git history and checks the files it put on disk. A successful
check applies to that version. It cannot tell you whether it is the newest or
whether the software is safe to run.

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

The command must exit successfully. Compare the **entire final line** with the
expected result for your chosen release on the independently confirmed
[installation page](https://verify.josephhall.org/check_tor/), including the
label, project, version and full commit ID.

| Release | Required beginning of the final line | What succeeded |
| --- | --- | --- |
| Earlier than v1.12.0 | No Release Witness result | Those releases were unsigned. |
| v1.12.0 | `VERIFIED check-tor v1.12.0` | The reader checked the hybrid signature, exact tag and commit, approval and withdrawal evidence. |
| A release marked for history verification | `VERIFIED HISTORY check-tor` followed by the version | The same checks, plus the signed history commitment, complete ancestry and comparison of the files on disk. |

For a history-covered release, plain `VERIFIED` is insufficient. Stop if the
result differs, the command fails or required evidence is missing. The first
word alone is never enough.

- `reader.pyz: OK` means the downloaded reader matched the fingerprint you
  checked.
- `Enrolled` means the reader established a local record on this computer. The
  checkout can still fail.
- `KIT` reports the installed verification tools. Run `verify` to check a
  release.
- `TEST ONLY` belongs to a rehearsal. Never rely on it for a real release.

These are observed, sanitized lines from the ordinary v1.12.0 path. They show
what each stage means; the independently confirmed installation page remains
the authority for the current command, kit result and complete final line.

```text
reader.pyz: OK
Enrolled. Use verify for subsequent checkouts.
VERIFIED check-tor v1.12.0 3f19c22a26a69f374f6e0341e7797ae727606f24
```

An upgrade reports a `KIT` line and does not verify a checkout. This result
was observed on December 23, 2026.

```text
KIT check-tor revision 2
```

It is historical, not a value to copy for a later distribution. Use the
current page's exact kit line after every upgrade.

The revised reader can refuse before it even opens the kit. For example,
this diagnostic means the interpreter options were wrong.

```text
REFUSED run with -ISB
Use the exact command and matching interpreter from the independently confirmed installation page. Keep the -ISB options.
```

No production `VERIFIED HISTORY` line is shown here: on December 23, 2026, the history-capable reader was deployed but no published
release yet required that result. When one does, use only the full result on
the independently confirmed installation page.

## Before you download anything

GitHub hosts the source. I distribute the reader and the current installation
instructions separately so you can verify source independently of GitHub.

Confirm the exact address,
`https://verify.josephhall.org/check_tor/`, through a channel you already
trust outside GitHub. A checksum can establish that you downloaded the file
described on a page. It cannot establish that you are on the right page.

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
5. Only after the result matches, open the new checkout. If you used
   `./source`, run `cd ./source` and then `./check_tor.zsh --help`. Help works
   without Tor. Read the [routing options](README.md#run-your-first-scan)
   before contacting any sites.

## Returning to the reader

Once you have seen `Enrolled`, keep `~/.release-reader` and use `verify` for
another checkout, even if the first Git download failed. Choose a new
destination each time. If you are unsure whether enrollment finished or your
history is intact, stop and use the recovery guidance below.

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
| Only the Git fetch failed (`could not fetch the selected Git tag`) | The fetch can fail before a withdrawal check. Check the version and connection. After enrollment, retry `verify` with a new destination. |
| `public enrollment expired` | Check the current independent instructions and the clock. Retry `first` only if you know enrollment did not finish; otherwise preserve the state and get help. |
| `public enrollment selection mismatch` | Check the reader against the current independent instructions. Stop if the mismatch persists or enrollment is uncertain. |
| `unsupported kit runtime` or `unsupported kit libc` | Compare your Python build, architecture and, on Linux, glibc version with the installation page. |
| A history-covered release reported plain `VERIFIED` | Do not run the checkout. Recheck the release selection, reader fingerprint and expected result. |
| History is incomplete or files differ | A clean Git status, matching tag signature or another download cannot satisfy the missing check. Preserve the error and get help. |

## When to stop

**A hold stays with the reader that saw it.** If the reader reports
`pending incident hold`, it will keep refusing that generation even after
both DNS answers return to normal, time passes or the maintainer renews
approval. A hold alone does not prove that the reader saw a signed Stop.
A verified Stop permanently retires that generation.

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

The first signed release, v1.12.0, addresses the first two questions. The
current reader also checks the last two for releases that require history
verification.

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

I also publish a signed, expiring list of releases I approve for installation.
I use [The Update Framework](https://theupdateframework.io/) to authenticate
that list and its updates. I can withdraw approval without changing the Git
tag. A reader that learned the withdrawal refuses the release even if someone
later removes the notice.

### Why check the Git history?

Two development histories can end with identical files. A checksum of the
final files alone cannot distinguish them. Git already assigns those histories
different commit IDs. This repository still uses SHA-1 object identifiers, so
I wanted an independent representation of the source and its ancestry without
rewriting project history.

[Git Bolt](https://github.com/servil-software-factory/git-bolt) calculates a
BLAKE3 digest from files, commit information and history back to the roots. For
a release that requires this check, I sign a separate record identifying the
expected digest and release. The reader calculates the digest from the Git
objects it received and compares the two. It independently knows which earlier
releases predate the requirement, so omitting a required record stops
verification.

### Why check the files again?

Git can also materialize different files from a verified commit. In the
[line-ending case that led to Git Bolt 6.1.0](https://github.com/servil-software-factory/git-bolt/issues/222),
a 27-byte repository file became 28 bytes on disk while Git reported a clean
working tree. The reader checks paths, file contents, executable bits and
symbolic-link targets. Missing or unexpected files, including ignored files,
stop verification.

### What does the witness witness?

Before promoting a GitHub Release, an observer on another network checks what
public evidence it can retrieve, including incident information and the exact
approval. I operate the observer too. It adds a second view of the Internet;
it does not decide which release to approve and your network can see something
different.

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
