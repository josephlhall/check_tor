# Observing installation policies offline

A check answers which policy the reporter authenticated at a particular time.
It cannot establish that a newer decision is absent. To verify a release, use
the [independent reader](https://verify.josephhall.org/check_tor/). This package
only compares public policy evidence. It never consults local reader history,
publisher records, incident channels, private receipts or observer state.

## Evidence contract

Give `report.History` a new private directory path and an independently pinned
`installed_reader.Authority` with frozen coverage. Call `initialize()` once for
a deliberate first enrollment. Reopen the same path and pins on subsequent
runs. Call `observe(get)` with a bounded, read-only local object lookup that
returns bytes or `None` for direct absence and raises `OSError` for an outage.
There is no network client or schedule here. The wall clock supplies UTC
seconds. Only synthetic tests substitute clocks.

`numbered.Numbered` and `records.fetch` authenticate the selection from the
pinned profile and root, including numbered dependencies, version floors,
policy semantics, coverage and cumulative history. We require policy v3.
The default discovery limits are 128 reads, 16 MiB total, 512,000 bytes per
object and 60 seconds. A slow completion or expiry during verification cannot
be accepted. The caller must bound blocking reads themselves. A future job
also needs independent process and storage limits.

`report()` returns a detached dictionary in observation order. For the same
checkpoint, `contract.encode(history.report())` gives identical bytes. There
is no import from the report. All times are integer Unix seconds.

* `project`, `generation`, `checked` (last successful verification, including
  repeats), `warning` (start of the most recent failed check) and `suspended`
  (interrupted, restored or refused) describe the run. Absent values are null.
  A later success retains the earlier warning date.
* `rows` contains up to 52 distinct observed revisions. Each row gives
  `revision`, the canonical policy SHA-256 `fingerprint`, TUF `root` version,
  signed `approved` and `expires`, first successful `observed` and `deadline`.
  The last is the minimum expiry of the policy, root, targets, snapshot and
  timestamp. `versions` includes withdrawn releases, `denied` names them and
  `covered` identifies versions with a signed commitment reference. The
  reporter compares references without downloading or verifying Git history.
* `decision` is `initial`, `gap`, `authority` (root changed), `observed`
  (no later approval), `changed` or `renewed`. Only the last two carry
  `predecessor`, `prior_deadline`, `added` and `withdrawn`. `changes` names
  verified substantive differences. A gap preserves cumulative denials
  without assigning a withdrawal date. A repeat leaves its row intact.

For example, the disposable fixture in `release_lab/test_history_report.py`
starts at revision 5 with v1.0.0 and a commitment for v1.1.0. Revision 6
links to its exact digest. If approval advances and only revision, previous,
approved and expires differ, the result is `renewed`. Even then, compare
the two deadlines separately. An unchanged root expiry can cap both.
A new denial instead yields `changed` and names the withdrawn version.
Skipping revision 6 yields `gap` for revision 7.

## Continuity and failure

The display window can roll off without changing the last policy, TUF cache,
root chain or role floors. The private checkpoint contains both sections in
one checksummed, atomically replaced file. The checksum detects damage and
does not authenticate a hostile local writer. The directory owner, storage
and clock are trusted. The reporter locks the directory and records an
interruption marker before processing evidence. Each run reconstructs its
own temporary cache. Limits are 12 MiB for the checkpoint, 6 MiB for cached
bytes, 65 roots and 128 characters per displayed version. Allow additional
space for staging. Exceeding a bound stops progress.

A transport outage can be retried with a later check. A refusal, conflicting
state, incomplete write or interruption requires reconciliation. Preserve
the directory. On a known restore call `mark_restored()` before use. Missing
state must never trigger automatic initialization. A complete undetectable
restore can replay an internally consistent old checkpoint. The HTML cannot
repair it. Do not publish if the state cannot be read or is suspended.

Use the [offline lab environment](../release_lab/README.md#reproduce-the-exercise)
and run from the repository root.

```sh
python -B -m unittest release_lab.test_history_report release_lab.test_numbered release_lab.test_bolt_publication release_lab.test_schedule
python -B -m unittest discover -s release_lab -t . -v
```
