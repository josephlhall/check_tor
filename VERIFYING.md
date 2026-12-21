# Verify a check_tor release

Start at the [independent installation page](https://verify.josephhall.org/check_tor/).
**Confirm that address through a maintainer channel you already recognize
outside GitHub.** A link from this repository alone cannot authenticate the
first program you run. If you cannot confirm the address, the page is
unavailable or it still shows a commissioning notice, wait.

Release Witness verifies a selected Git checkout. Versions before v1.12.0
are unsigned. Consult the independent page for coverage. Neither a GitHub
“Latest” label nor successful verification of one version establishes which
version is newest. GitHub’s generated archives are outside this procedure.

## First use

1. **Check your computer.** Use an accurate clock, Git at `/usr/bin/git` and
   a regular CPython build from a trusted distribution. The reader supports
   Apple silicon with native Python 3.15 and x86-64 Linux with glibc 2.36 or
   later and Python 3.11–3.14. Follow the page’s instructions for your
   platform and interpreter. Leave system SSH in place.
2. **Check the download before running it.** Save the matching reader as
   `reader.pyz` in a new private folder outside any checkout. Run the
   independent page’s SHA-384 check from that folder. Continue only on a
   successful exit and `reader.pyz: OK`. Repeat this check before each use.
3. **Choose the right command.** An existing scanner installation does not
   enroll you. Use the page’s `first` command only for your first enrollment
   on this device. If you have enrolled before, [use verify](#returning-to-the-reader).
   Pick a destination that does not exist, outside `~/.release-reader`.
4. **Check the result.** Require a successful exit and a final `VERIFIED`
   line matching the expected project, version and full commit ID.
   Neither `Enrolled` nor `TEST ONLY` is enough. The reader never runs the
   checkout. If you chose `./source`, run `cd ./source`
   and then `./check_tor.zsh --help`. For another destination, enter that
   directory instead. See [Run your first scan](README.md#run-your-first-scan).

## Returning to the reader

Keep `~/.release-reader`. It records approvals and withdrawals. Never
delete it to retry. Use `verify` with a new destination after `Enrolled`,
even if the subsequent Git download failed.

| What happened | What to do |
| --- | --- |
| You accidentally ran `first` again and saw `existing reader requires independent recovery` | If you know this is your intact enrollment, use `verify`. If the state is unexpected or uncertain, stop and seek recovery. |
| `authenticated kit update required` | Authenticate the current reader, run `upgrade` and wait for a successful `KIT` result. Then run `verify`. An upgrade preserves history and leaves `reader.pyz` and existing checkouts alone. |
| A download or discovery timed out | Check connectivity and the tag. Retry an interrupted `upgrade` with the same history. After enrollment, retry `verify` with a fresh destination. A failed tag fetch can end before withdrawal checks. |
| `public enrollment expired` or `public enrollment selection mismatch` | Check the independent page and reader again. First enrollment must finish within ten minutes and before the earliest signed deadline. Retry `first` only if enrollment definitely never completed. Seek help if the mismatch persists. |
| `unsupported kit runtime` or `unsupported kit libc` | Recheck the interpreter, architecture and Linux glibc version against the independent page. |

## When to stop

Stop on a bad signature or digest, an expired approval, missing or
contradictory evidence, a hold, a retired generation or a withdrawn
version. Upgrading cannot clear a withdrawal. If state was lost or restored,
you suspect compromise or you cannot tell whether enrollment finished,
preserve what remains. Contact the maintainer through a channel you already
trust for supervised recovery. This requires a current independent checkpoint
and verified incident history.

The reader checks the verifier kit, time-limited approval, withdrawal
evidence, both tag signatures and the exact commit. A reader that misses
every withdrawal signal or experiences an undetected rollback of local
and public history may accept an older approval until the earliest applicable
deadline. With an accurate clock, intact signing authority and no further
approvals, that is at most 216 hours from actual approval. Historical
records cannot authorize a checkout today. Expiry does not remove software
already installed.

The [release lab](release_lab/README.md) describes disposable exercises.
Its availability statements date from qualification. Use the independent
page for current downloads and instructions.
