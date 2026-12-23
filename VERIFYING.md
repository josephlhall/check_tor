# Verify a check_tor release

**Release Witness** is a software signing system that combines conventional and post-quantum signatures. You can use it to check that you have the exact source the maintainer signed and that the maintainer still approves it for installation.

The verification program, called the *reader*, downloads the version you choose and gives you a clean Git checkout. It never runs the scanner.

[Getting started](#before-you-download-anything) · [Already enrolled?](#returning-to-the-reader) · [The philosophy behind Release Witness](#the-philosophy-behind-release-witness)

## Before you download anything

GitHub hosts the source. The maintainer keeps the [installation instructions and reader downloads at verify.josephhall.org](https://verify.josephhall.org/check_tor/) so you can verify the source independently of GitHub. That page lists the versions you can verify and gives you a fingerprint for each download.

**How do you know you’re on the right site?** Someone who could change this repository could also change that link. If you’ve corresponded with the maintainer outside GitHub, for example, ask for the address in that conversation and compare it with the one in your browser. If you can’t confirm the address independently, the site is unavailable or the page still shows a commissioning notice, wait before running anything.

Versions before `v1.12.0` are unsigned. The reader creates a fresh checkout for you. It can’t verify a directory you already have or one of GitHub’s ZIP or tarball downloads.

## First use

1. **Choose the right reader on [verify.josephhall.org](https://verify.josephhall.org/check_tor/).** On macOS with Apple silicon, use native Python 3.15. On x86-64 Linux, use Python 3.11–3.14 with glibc 2.36 or newer. Both require a standard build of CPython from a source you trust, Git at `/usr/bin/git` and an accurate clock. Leave your system SSH tools in place.
2. **Check the reader before you run it.** Save it as `reader.pyz` in a new private folder outside any Git checkout. From that folder, run the SHA-384 command on the installation page. It compares the file with the maintainer’s published fingerprint. Continue only if the command exits successfully and prints `reader.pyz: OK`. Repeat this check before each use.
3. **Choose between `first` and `verify`.** If you’ve already enrolled on this device, [use `verify`](#returning-to-the-reader). Otherwise, use the page’s `first` command to set up your verification history and check the release. A previous scanner installation doesn’t enroll you. Both commands need a destination that doesn’t exist yet, outside `~/.release-reader`.
4. **Look for `VERIFIED` on the last line.** The command must exit successfully, and the project, version and full commit ID must match the example for that release on the installation page. `Enrolled` only tells you that setup succeeded. `TEST ONLY` belongs to a rehearsal.

Once you’ve verified the release, open the new checkout. If you used `./source`, run `cd ./source` and then `./check_tor.zsh --help`. You can read the help without starting Tor. Before contacting any sites, review the routing options in [Run your first scan](README.md#run-your-first-scan).

## Returning to the reader

Once you’ve seen `Enrolled`, use the installation page’s `verify` command with a fresh destination, even if the Git download failed. Recheck the reader’s fingerprint first. Keep `~/.release-reader`, where the reader remembers approvals and withdrawals between runs. Never delete it to start over.

### When the installation page announces history verification

`v1.12.0` has ordinary release verification only. A future reader can also check the history leading to a newly covered release. The independent installation page will identify the reader to use, the releases that require this check and the expected success line. An older reader may report a record error when it encounters the new format.

If you’re enrolled, authenticate the updated `reader.pyz` using that page, keep your existing reader state and run its `upgrade` command. After a successful `KIT` result, run `verify`. If interrupted, repeat `upgrade` with the same history. History verification requires Git 2.36 or newer at `/usr/bin/git`. The installed kit supplies Git Bolt. You don’t need to install it yourself.

For a release marked as requiring history verification, look for **`VERIFIED HISTORY`** followed by the exact project, version and commit ID. Plain `VERIFIED` is sufficient only for an ordinary release. Stop if the required evidence is missing or the result differs. A successful history check compares the source and ancestry to what the maintainer approved. Before handing you the directory, the reader also checks the files on disk against that commit. Even a line ending changed during checkout will stop verification. It can’t tell you whether each past change was safe.

## Troubleshooting

| What you see | What to do next |
| --- | --- |
| `existing reader requires independent recovery` after you ran `first` again | If you recognize your enrollment and know it’s intact, use `verify`. If you didn’t expect to find an enrollment, [stop and get help](#when-to-stop). |
| `authenticated kit update required` | The reader needs newer verification tools. Check `reader.pyz` against the current installation page, run `upgrade` and look for a successful `KIT` result. Then run `verify` again. The upgrade keeps your history, reader file and existing checkouts. |
| A download or discovery timed out, or `could not fetch the selected Git tag` | Check your connection and the version you requested. A failed Git download can interrupt verification before the reader checks for withdrawals. After enrollment, retry `verify` with a new destination. If an upgrade was interrupted, retry `upgrade` with the same history. |
| `public enrollment expired` or `public enrollment selection mismatch` | Check the independent instructions and reader again. Enrollment must finish within ten minutes and before the earliest signed deadline. Retry `first` only if you’re certain enrollment never finished. Get help if the mismatch persists. |
| `unsupported kit runtime` or `unsupported kit libc` | Check the Python version and processor architecture against the installation page. On Linux, also check the glibc version. |

## When to stop

Don’t run the checkout if a signature or fingerprint fails to match, an approval has expired, the evidence is missing or contradictory, or the reader reports a hold, a withdrawn version or a retired generation. Upgrading cannot clear a withdrawal.

If you lost or restored the reader’s history, suspect a compromise or aren’t sure whether enrollment finished, preserve what you have. Contact the maintainer by a method you already trust. To help you recover, the maintainer needs an independently verified record of the current approval and a verified history of incidents and withdrawals.

## The philosophy behind Release Witness

You should be able to download software from GitHub and find out independently whether you have the release the maintainer intended you to run. That’s why the verification tool and the evidence it checks are available outside GitHub.

There’s a question of timing, too. Suppose the maintainer signs a release on Monday, discovers a serious bug and withdraws it on Friday. If you download it on Saturday, Monday’s signature can still be valid. How would you know about Friday’s decision?

Release Witness separates signing the code from approving it for use. The signatures tie a particular release to the maintainer’s keys. The maintainer can renew or withdraw approval for that release without changing the code or signing a new tag. We want to learn whether a project with one maintainer can offer both checks in a way that people can actually use.

### Why two signatures?

A sufficiently powerful quantum computer could allow someone to forge a conventional signature such as Ed25519. Moving to a new signing system takes time. People need to be able to verify releases on the computers they already use, and maintainers need a way to distribute and update the verification tools. We’re trying that transition now with `check_tor`.

Each covered release has a Git tag that identifies the exact commit. We use a [hybrid signature](https://csrc.nist.gov/Projects/post-quantum-cryptography/faqs) on that tag, pairing Ed25519 with [ML-DSA-44](https://csrc.nist.gov/pubs/fips/204/final), a post-quantum algorithm designed to resist that threat. The reader accepts the tag only if **both signatures verify**. That lets us use post-quantum signatures on real releases while keeping the protection of Ed25519.

### What does the witness check?

When the maintainer publishes a signed list of approved releases, how can they tell whether anyone else can retrieve it? A computer on another network, the *observer*, fetches the list from its public location. Before the GitHub Release goes live, the observer must confirm that the list and its expiration time match what the maintainer approved.

That’s what “witness” means here. The same maintainer operates both computers. The observer checks what people can retrieve from another network. It doesn’t review the code or decide which releases to approve.

When you ask for a checkout, your reader verifies its tools and checks the signer, tag and exact commit against the release list. In the example above, a reader that learns about Friday’s withdrawal refuses to check out Monday’s release, even though both signatures still verify. A successful check applies only to the version you chose. It can’t tell you whether that version is the newest or free of bugs.

### Why renew approvals every week?

A reader might miss every withdrawal notice, or someone might restore both its local history and the public records to an earlier state without the reader detecting it. Expiration limits how long that older approval can still work. With an accurate clock, uncompromised signing authority and no further approvals, the limit is **216 hours (nine days)** from the maintainer’s decision. Signed metadata can expire sooner. After that deadline the reader refuses a new checkout, while software you already installed stays on your computer.

When the full nine days are available, renewing every Tuesday leaves about two days to catch up if a renewal is late. If the maintainer can’t renew safely in time, verification pauses until a fresh approval is available.

The [release lab](release_lab/README.md) describes the rehearsals. Its availability notes date from those tests. For current downloads, use the [installation page at verify.josephhall.org](https://verify.josephhall.org/check_tor/).
