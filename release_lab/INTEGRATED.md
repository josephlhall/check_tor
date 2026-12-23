# Integrated offline release rehearsal

This is a disposable qualification exercise, not a production deployment
record. It demonstrates the current controller, kit and history-companion
rules using synthetic identities and local transport. It cannot establish
public reachability, operational separation or authorization for a release.
For public behavior see [VERIFYING.md](../VERIFYING.md); for the history rule
see [BOLT.md](BOLT.md).

This exercises the candidate across an installed verifier, an independent
observer process and a synthetic publisher. It uses only disposable identities.
It does not contact a provider, open a listener, or execute a checkout.

## Reproduce

Start with the [trusted lab environment](README.md) and a separately measured
[kit plan](KITS.md) for the host. Include the explicitly selected, reviewed
runtime members in the checker ZIP; do not treat the entire `release_lab/`
tree as the runtime inventory. Set LAB_SSH_KEYGEN to the absolute path of the
independently verified hybrid-capable helper. Point LAB_KIT_INPUTS at the
approved base plan, outside the checkout. The rehearsal adds measured
history components only after freezing each disposable project's first
release. Set `LAB_GIT_BOLT` to the absolute path of the independently
qualified executable and `LAB_BOLT_SHA384` to its full lowercase SHA-384.
Include the licenses with the base plan's instructions. Provide the host
SSH client too, so the stock verifier control runs.

For the mixed-version check, authenticate and review the pre-transition
source at `3afcc7cf4a4dc05f2aaba2678fef2e1eb3c05488`. Use
`git archive --format=zip --output=/private/path/legacy.zip 3afcc7cf4a4dc05f2aaba2678fef2e1eb3c05488 release_lab`
with a private local output path. Export that absolute path as
`LAB_LEGACY_CHECKER` and the independently approved archive's lowercase
SHA-384 as `LAB_LEGACY_SHA384`. Check the historical code before executing
it. No signing material belongs in either archive. A missing input stops
the integrated run. A skipped fixture means qualification is incomplete.

Keep the measured ZIP and its provenance as a separate qualification input.
An extracted repository can use this archive directly without the old Git
history. The trial archive from the commit above had SHA-384
`285759b6a4473b256a8508afb3c8845d456d4e05ffb7fa8285150d5f6dc19c36ceb14e123de8b581fc9786fcd69b17a8`.
Verify the retained bytes against the independent record before use.
If a rebuilt ZIP differs, check its exact member list and contents against
the authenticated historical source and approve its own measurement
before executing it.

Run all six commands below with new disposable authorities. Repeat the
runtime checks on macOS arm64 CPython 3.15 and Linux x86-64 with Debian
12 / 3.11, Ubuntu 24.04 / 3.12, Debian 13 / 3.13 and Ubuntu 26.04 / 3.14.
Record architecture and emulation explicitly. Native Debian 12 is a
separate gate. Keep previous commissioning evidence separate.

```sh
python -B -m unittest discover -s release_lab -t . -v
python -B -m unittest -v release_b2.test_history release_b2.test_hosting release_b2.test_operate
python -B -m release_lab.rehearsal
python -B -m release_lab.rehearsal
python -B -m release_lab.integrated "$LAB_KIT_INPUTS"
python -B -m release_lab.integrated "$LAB_KIT_INPUTS"
```

Require no skips. Each integrated invocation runs Quince and Medlar. Compare
the case maps and counts across invocations. The four main profile identities and four additional history
identities must all differ. Bytes and memory are observations and can vary. Temporary state
is removed on return or ordinary exception. A hard kill may leave a private
temporary directory. Discard that rehearsal and restart with new identities.

## What each case establishes

| Case | Expected outcome |
| --- | --- |
| B01 | The actual old checker accepts the original release and refuses v3. An independent floor blocks a hidden activation. A returning reader rejects inconsistent checker pins before and after interruptions, then resumes with the correct pins. A fresh reader reports ordinary verification for the original release. |
| B02 | A lost receipt leads to exact retry. A reader skipping activation goes directly to the capable kit and verifies history and the delivered files. |
| B03 | A quiet renewal reuses the references. A later release with missing or substituted evidence leaves an intervening denial in force across restart and replay. |
| B04 | An authenticated Stop prevents use. A signed replacement rehosts exact companions, retains a denial and permits another retained release through its new K1. Both fresh and recovered readers verify the new release and recognize the original legacy release. |
| I01 | A lost upload reply is reconciled. A fresh receipt precedes promotion. Public first use selects the exact signed checkout. |
| I02 | One approval survives a delayed write, a controller restart and a lost receipt. The guided retry confirms the same reservation. A second new reader uses the unchanged introduction for R2. |
| I03 | Hiding the second timestamp can conceal the third from a clean reader. An independent third-revision requirement reaches the denial directly. |
| I04 | Installing the second kit and completing the delayed renewal cannot undo the third decision’s denial. |
| I05 | A missed renewal and observation silence overlap a withdrawal. Disagreeing resolvers and incomplete reads withhold confirmation. After restart the observer and reader retain withdrawal through suppression and simulated delivery failures. |
| I06 | A supervised replacement resumes from its archive after restart and a lost receipt. It permits the second release and retains the denial. |
| I07 | Expiry leaves publication unresolved. Restoring both the journal and continuity witness still blocks direct resume because the private history is ahead. The refused attempt sends and signs nothing. |
| I08 | A different project's history cannot open the controller. An off-host withdrawal is confirmed publicly while the controller and observer are idle. After public suppression, private history blocks resume. A second attempt inserts the withdrawal during a paginated history scan and the fresh emergency read catches it. A restart preserves the learned incident after the simulator suppresses the emergency records. |
| I09 | A quiet weekly renewal uses one approval. The guided retry after an interrupted attempt uses the exact existing reservation and zero additional approvals. An exact recheck of an already confirmed renewal makes no signature, send or observation. |
| I10 | An intent inserted after the last emergency read can leave the current attempt already confirmed. The next resume sees the retained intent and stops. |

The baseline C01–C22 and focused suites cover additional permutations,
including interruption at each upload, tag or hosting ambiguity, failed
promotion, deadline and daylight changes, an authentic obsolete verifier,
two recovery predecessors and whole-state rollback. The focused private
history and publication suites inject missing, stale, conflicting and hidden
records. They interrupt claim and batch writes before storage commits them
and after commit but before acknowledgement. These cases distinguish refusal before signing from refusal after an exact batch
has been archived and before sending. A withdrawal during publication can
leave public bytes visible while local confirmation remains pending. See the [numbered
contract](CANDIDATE-02.md), [publication procedure](NUMBERED-PUBLICATION.md),
[installed reader](INSTALLED-READER.md) and [observer](OBSERVER.md).

## Evidence boundaries

* Git objects, hybrid signatures, TUF verification, temporary installed
  processes, TLS certificate and hostname checks, and local state are real.
  Socket pairs connect clients to synthetic HTTP handlers. They never route
  to the named hosts. The client trusts a disposable local certificate.
  No live B2, DNSSEC chain, resolver independence, network cache or propagation
  property follows from this test.
* The operator, CI, Git hosting, classified failure times, current checkpoint,
  delivery provider and devices are scripted. The independently recognized
  introduction is a test input. OS pipes stand in for the SSH session. All
  roles share a test machine. Separate state paths model custody and do not
  isolate a malicious principal. The supervised replacement fixture archives
  the signed batch before publication and uses the ordinary promotion gate.
  It does not test a live replacement ceremony after a crash.
* The separate history run reports its own profile identity, companion,
  policy and kit bytes. The original I01–I10 counters exclude B01–B04.
  Publisher HTTPS counts include the routine and emergency Native operations,
  archive preflights and public controls through that adapter. They count
  application body bytes in both directions, excluding HTTP headers, TLS
  overhead and separate observer, installed-reader and notification traffic.
  The report counts observation challenges and retry calls separately.
  The renewal comparison includes wall time, scripted decisions and private
  history reads grouped by operation. It compares a complete quiet renewal
  with a restarted guided retry and an exact recheck after confirmation.
  These phases encounter different existing history depths. The fixture
  simulates backoff without waiting the configured production intervals.
  The two public enrollments need no handoff. The single scripted handoff
  is for supervised recovery. Peak resident sizes
  are for the driver and the largest child reported by the OS.

A public withdrawal can briefly satisfy the stop operator's readback while
the publisher and observer retain no local evidence. The rehearsal suppresses
the public signals and shows that a controller unaware of that episode also
misses it if the administrator conceals the relevant private records or if
the recording attempt fails. The controller that had learned an incident
remains blocked and requires independently supervised recovery. The private
history model and the installed exercise share one host and one synthetic
backend. A deployment still needs independent verification of storage
availability and administrative separation.

## Qualification boundaries

[#99](https://github.com/josephlhall/check_tor/issues/99) records the
disposable operational trials. [#100](https://github.com/josephlhall/check_tor/issues/100)
records the hosted reader rehearsal and adoption decision. Neither authorizes
production. Use the [release procedure](../RELEASING.md#publish-a-covered-release)
for final candidate checks, independent recovery, actual permissions, alert
receipt and the first supervised Tuesday renewal.
