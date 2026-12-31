# Observing installation policies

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
The observation API leaves transport and scheduling to its caller. The wall clock supplies UTC
seconds. Only synthetic tests substitute clocks.

`numbered.Numbered` and `records.fetch` authenticate the selection from the
pinned profile and root, including numbered dependencies, version floors,
policy semantics, coverage and cumulative history. We require policy v3.
The default discovery limits are 128 reads, 16 MiB total, 512,000 bytes per
object and 60 seconds. A slow completion or expiry during verification cannot
be accepted. The caller must bound blocking reads themselves. The supervisor must also enforce independent process and storage limits.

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

## Running a daily check

A supervisor calls `job.once` with a private lock directory and two callbacks.
It holds one nonblocking lock across verification and delivery. The first
callback runs `job.verify` under a verifier account with its own history and
an injected, bounded HTTPS exchange. It can read only public evidence. The
second callback receives one completed page with a small header. It runs
`Delivery.publish` under an uploader account with a separate journal, a fixed
destination and no access to the verifier's checkpoint. The supervisor must
check the child's exit status, limit the channel to `MAX_PACKET` while reading,
and supply the same fresh run ID to both children through a trusted channel.
The ID prevents accidental reuse. It cannot authenticate an untrusted verifier.

The uploader checks the pinned scope, run ID, digest, effective deadline,
observation age and prior revision. It compares the object's bytes and strong
entity tag with its last local receipt. One conditional write can create
`history.html` if absent or replace the exact prior object. A private record
of the attempt reaches disk first. Confirmation requires matching bytes from
both direct storage and a separate anonymous request. Timeouts, redirects,
an unexpected object or a stale cache cannot trigger an unconditional rewrite.

After an ambiguous write, preserve the local journals. Explicit
`Delivery.reconcile()` makes only remote reads. It records success locally
only if both paths match the previously recorded candidate digest. Otherwise
leave publication suspended. Never seed either journal from public HTML.
Initialize each directory once. Mark both restored before use after a known
restore. A complete undetected rollback can defeat local consistency checks.

Run the offline exercise with the same lab dependencies.

```sh
python -B -m unittest -v release_lab.test_history_job release_lab.test_history_report release_lab.test_history_page release_lab.test_history_r2
```

These tests use synthetic signed policies, simulated storage, an independent
cache fixture and a substitute for the curl process. They never contact R2.

## Delivering the page

The optional [R2 adapter](r2.py) uses the system curl with AWS SigV4 and a
fixed object path. Call `runtime_checked()` before using it. Curl 8.4 or later
is required to enforce the transfer limit when the server omits the length.
Use a dedicated private bucket and supply the uploader with an object-only
credential for that bucket. Pass the credential privately to the uploader.
It sends authentication to curl on standard input and supplies the HTML
through a temporary descriptor on bounded storage. Redirects and automatic
retries are disabled. Only an explicit missing-key response permits creation.

See [Serving the history page](WORKER.md) for the independently controlled
response policy and withdrawal switch. Keep the supervisor, service accounts,
schedule, trust pins and actual deployment configuration outside the checkout.
Before enabling delivery, prove the resource limits, access restrictions and
withdrawal procedure in the intended environment.
