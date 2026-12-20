# Validating the `check_tor` Measurement Model

`check_tor` reports how websites respond to automated requests over Tor. This
research asks how those reports relate to a person's ability to use the same
site in Tor Browser, and where the scanner's language needs qualification.

The first pilot completed 26 deliberately selected cases across 14 endpoints.
It found 20 strong agreements, one case where the scanner reported `PASS` but
Tor Browser could not reach meaningful content, and five inconclusive
comparisons. All three `CHALLENGE` cases used synthetic HTTP 202 responses;
none demonstrated a visible browser challenge. These findings identify limits
worth investigating, but the selected and repeated cases cannot estimate
general accuracy or the prevalence of Tor blocking. The
[pilot report](VALIDATION-PILOT-RESULTS.md) gives the counts and interpretation.

This document explains the research direction and how to find its evidence.
The completed studies retain their original methods. The first `TACP-0.4`
reference batch is also complete; its [reviewed report](https://github.com/josephlhall/check_tor/issues/42)
keeps both readable HTTP 202 scanner comparisons inconclusive. The reusable
protocol grants no authority for a new batch, endpoint deployment, or screening.

## Find the method or evidence

| Reader's question | Authoritative document |
|---|---|
| What did the first pilot find? | [Pilot calibration results](VALIDATION-PILOT-RESULTS.md) |
| How were its cases chosen and scheduled? | [Completed pilot manifest](VALIDATION-PILOT-MANIFEST.md) |
| What procedure and fields governed that pilot? | [Frozen `TACP-0.2` protocol](VALIDATION-PROTOCOL.md) |
| What did the earlier five-case dry run change? | [Dry-run evidence and freeze decision](VALIDATION-DRY-RUN.md) |
| What rules would govern the next reference observations? | [Prospective `TACP-0.4` protocol](VALIDATION-REFERENCE-PROTOCOL.md) |
| What did the first reference batch find? | [Reviewed batch report](https://github.com/josephlhall/check_tor/issues/42) |
| What happened in the later controlled lab checks? | [Sanitized lab qualification results](reference-lab/QUALIFICATION.md) |
| What would a future reference batch require? | [Reference experiment packet](VALIDATION-REFERENCE-PACKET.md) |
| How are endpoints described and reviewed? | [Reference endpoint catalog](REFERENCE-ENDPOINTS.md) |
| What interactions and data handling are permitted? | [Ethics and data-stewardship policy](ETHICS-AND-DATA-STEWARDSHIP.md) |
| How can I run a controlled local experiment and inspect records? | [Experiment guide](EXPERIMENTS.md) |
| What can today's scanner record? | [Detailed measurement output](DETAILED-OUTPUT.md) and the [README](README.md) |

## Next research steps

The first reference batch used normal navigation and a readable HTTP 202
page. A separate 202 repeat followed. Both 202 scanner comparisons remain
inconclusive. The preparation packet describes a wider set of conditions for
future use.

[Issue #39](https://github.com/josephlhall/check_tor/issues/39) completed the
`TACP-0.3` protocol and reference packet, approved on 2026-09-25. The owner
approved `TACP-0.4` on 2026-11-07 to clarify when observations advance, how
delays are measured, and how matching browser outcome categories compare.
The [revision history](VALIDATION-REFERENCE-PROTOCOL.md#revision-history)
preserves the earlier method. The protocol and packet specify
five conditions: normal navigation, an intelligible HTTP 202 page, an
authorized challenge, client-dependent refusal, and a Tor-versus-clearnet
difference. Each condition needs an expectation supported independently of
the scanner result, such as operator documentation or a reviewed endpoint
configuration. That prevents selecting cases merely because they yield the
verdict being tested.

[Readiness #41](https://github.com/josephlhall/check_tor/issues/41) and
[collection/reporting #42](https://github.com/josephlhall/check_tor/issues/42)
are complete. The temporary public HTTP 202 page has been retired.

Reusable offline recipes now cover the client-dependent condition (#44),
Tor-address condition (#45), and real managed-challenge setup (#46). See the [reference lab handoff](reference-lab/OPERATIONS.md).
Maintain the recipes and tests; no continuously hosted service is required.
If a later batch is worthwhile, select its conditions and obtain fresh
qualification, hosting, privacy, traffic, and retirement decisions before any
live use. Unqualified conditions remain deferred.

The reference packet limits the planned experiment to at most seven analytic
cases across at most five condition endpoints. A missing condition remains
visible rather than being replaced after outcomes are known. Timing or
classification questions must be resolved through a reviewed prospective
protocol revision before collection, without recoding the completed pilot.

Later work may examine additional verdicts, repeated dates, browser security
levels, edge providers, or agreement between reviewers. Same-exit comparisons
or selected exit regions would need a separately reviewed design and changes
to the current restrictions. Expand only when the remaining question and the
meaning of the added variation are clear.

## The central measurement question

Four related questions require different evidence:

1. Does the server accept HTTP traffic from Tor exits?
2. Does it treat automated Tor traffic worse than comparable automated non-Tor traffic?
3. Can a person using Tor Browser reach meaningful content and complete a public task?
4. Is that person materially disadvantaged compared with an ordinary browser user?

The scanner directly supports automated comparisons in question 2. Its default
policy retries certain failures and, if they persist, sends a control without
the configured Tor SOCKS proxy. In legacy modes, environment proxy settings
still affect that route; the [README](README.md#read-the-results) explains the
comparison limits. Questions 3 and 4 require browser observations. Tor Browser's TLS and HTTP
fingerprints, JavaScript, cookies, session state, and rendering differ from
curl's behavior, even when curl sends browser-like headers.

For example, repeated HTTP 403 responses can establish refusal of the sampled
automated requests while Tor Browser completes the public task. That result
may call for clearer verdict language rather than a classifier change. Human
challenge solving remains prohibited in the approved study; a hypothetical
browser capability does not authorize exercising it.

## Measurement principles

### Validate claims against the task

A verdict is useful when its wording describes the observed request and its
limits. Evaluate scanner optimism and pessimism separately: optimism can hide
a barrier to Tor Browser users, while pessimism can overstate a site-wide
block. Neither repeated refusals nor an edge signature establishes an
operator's intent.

Browser outcomes distinguish normal completion, completion with friction,
severely degraded use, blocking under the permitted actions, and inconclusive
evidence. Define the public task before collection and apply the exact rubric
in the chosen protocol. The historical and prospective protocols have distinct
rules; this summary does not replace either one.

### Compare the clients within a bounded window

Pair scanner observations with Tor Browser and an ordinary non-Tor browser.
The ordinary browser shows whether the same problem also affected that
observed non-Tor session; one comparison cannot establish what every visitor
would experience. Record exact UTC times because origin health,
rate limits, challenges, and exit reputation can change between observations.

Requests can also affect later results. Preassign scanner/browser order and
keep volume low so that the test is less likely to induce a rate limit or
change session state. Record delays, deviations, and missing observations
instead of adding unplanned requests to obtain a complete comparison.

### Distinguish real-world comparison from causal explanation

The scanner and Tor Browser may use different exits, and the protocol does
not verify whether they match. Comparing them around the same time addresses
practical access under ordinary conditions;
it does not isolate exit reputation from client behavior. Distinct circuits
also do not guarantee distinct exits.

Record agreement separately from explanations. Client behavior, exit
reputation, timing, or origin state may explain a disagreement, but they remain
competing hypotheses unless independent evidence isolates the cause. A later
same-exit experiment could help answer some of these questions; it is outside
the approved comparison protocols.

### Freeze decisions before observing outcomes

Record the scanner commit and settings, software versions, browser security
level, task, order, attempts, timing limits, inclusion rules, and observation
fields before collection. Preserve deviations explicitly. Changing a rule to
fit an observed result undermines the comparison even if the resulting labels
appear more consistent.

## Current measurement capabilities

Detailed records and scheduling policies shipped in
[PR #55](https://github.com/josephlhall/check_tor/pull/55), completing issues
#51–#53. The approved `TACP-0.4` preparation still specifies JSONL v1; it has not
been migrated to detailed output or a new schedule. The completed `TACP-0.2`
pilot also retains its original instrument and findings.

The optional `--execution-policy paired-cautious` schedule prioritizes ready
partners and omits further work for an input hostname after an explicit HTTP
429. Those omissions are missing observations, not measured negative responses
or replacement trials. Detailed records distinguish a shortened schedule from
full coverage and scanner failure. Bounded `Retry-After` evidence records
server metadata with explicit clock limitations; it cannot establish when
access will succeed. For fixed always-controlled trials, the optional
`--rate-limit-stop after-pair` preserves the triggering comparison by allowing
only its unissued partner. Record that choice when describing a schedule.
The partner may start before the advised delay elapses, and a different route
does not establish a separate limit. Keep suppressed later observations
separate from a permitted partner that failed to complete. Offline tests establish this policy's software behavior,
not its calibration against browser access.

## Optional detailed scanner observations

The opt-in `--format jsonl-v2` contract preserves individual automated requests,
run lifecycle, effective settings, and explicit target/trial/pair identities.
[Detailed measurement output](DETAILED-OUTPUT.md) defines that instrument and
its fixed-trial, control-order, routing, concurrency, and pacing policies.
The existing text and JSONL v1 interfaces and default stopping rules remain
available. Neither the new format nor its scheduling options amend frozen
`TACP-0.2` or retroactively add evidence to the completed pilot.

Detailed target observations can retain `Onion-Location` origins and onion
`Alt-Svc` transport advertisements from the final response on either route.
Use the source flags and evidence states to distinguish the two mechanisms
and separate absent evidence from failed or ambiguous capture. These fields
describe what a server advertised during the observed request. They cannot
establish how Tor Browser would handle the advertisement or whether the
advertised service works. The scanner does not follow advertisements or
inspect HTML for onion discovery. Older records without the evidence field
did not collect it.

Fixed trials retain successful as well as unsuccessful observations. They do
not make repeated requests statistically independent. Paired paths are
sequential, their start-to-start gap is recorded, and late or missing partners
remain visible. A shared target-level control is not a matched control for
every trial. Native verdicts remain automated curl outcomes, not browser
access claims or evidence of deliberate site policy.

The configurable redirect boundary (`--max-redirects`, default ten) counts
redirects followed after the initial request. Zero and one enable bounded
observations. If curl stops because another redirect would exceed that budget,
`WARN` means subsequent access was not observed; it establishes neither a loop
nor inaccessibility nor Tor blocking. Terminal responses reached within the
budget keep their usual classification. Intentional stops do not trigger
failure retries or conditional controls; fixed trials and always-controls keep
their explicit schedules, and preflight remains separate.

Detailed records preserve bounded, sanitized followed-hop evidence and an
unvisited next destination where available, alongside the native final visited
URL, HTTP status, and redirect count. Evidence quality and missing/truncated
metadata are explicit; an unvisited destination has no observed response.
[The output contract](DETAILED-OUTPUT.md#redirect-observations) defines the
finite bounds and sensitive query/fragment handling. Freeze the chosen redirect
limit prospectively for new studies. Synthetic offline chain/contact tests
establish software behavior only; they add no live findings or evidence to
frozen protocols or completed pilots.

For new studies, choose the target response-body cap prospectively and keep
it consistent across Tor and direct observations. Detailed runs record it in
`settings.request_profile.max_body_bytes`. The default is 10 MiB
(10,485,760 bytes) per response. For comparisons with runs that used the
previous 1 MiB default, set `--max-body-bytes 1MiB` to match their cutoff.
A response that reaches the cap is inconclusive because uninspected content
could change the classification. Raising the cap may change verdicts and
use more time and temporary storage per active probe.
Request timeouts and the independent 1 MiB preflight cap still apply. A
successful curl retrieval alone does not establish browser usability.

For new studies, freeze the startup verification policy prospectively.
Detailed mode defaults to one attempt; `--preflight-retry transient` allows
three attempts with 15- and 30-second waits after eligible transport failures,
with the selected `--timeout-preflight` limit per attempt (default 20
seconds), the independent 1 MiB cap, and global pacing. Freeze the timeout
alongside the retry policy and scanner revision. The scanner requires
completed successful Tor verification before any target work. The [finite retry policy and output contract](DETAILED-OUTPUT.md#tor-verification-and-retries)
exclude HTTP, certificate, invalid/non-Tor response, body-cap, and local
failures. Each preflight is recorded separately from target denominators;
planned preflight counts are upper bounds, while terminal counts report actual
issued and completed observations. Retrying startup can change which runs
reach targets and their start times; retain failed preflights in analysis.
Synthetic tests establish scheduling, accounting, and interruption behavior,
not live recovery rates or causes of transport failure. Existing frozen
protocols and completed findings are unchanged.

Bounded workers share Tor and network capacity. Global pacing controls the
coordinator's top-level probe invocations, including preflight; it does not
bound redirect hops, packet starts, or aggregate traffic to a provider reached
through several hostnames. New scheduling policies use explicit reproducible
proxy routing while preserving TLS trust configuration. Legacy mode records
inherited routing as uncertain rather than asserting that a nominal direct
request necessarily bypassed every configured proxy.

Offline fixtures establish record and scheduling behavior, including failure
and interruption handling. They do not establish live-site accuracy, distinct
exit relays, browser equivalence, or calibration of any new collection design.
Future governed measurement must freeze its chosen settings and protocol
prospectively. Raw detailed output remains sensitive and belongs outside the
repository; it contains no response bodies or exit-IP enrichment.

## Ordinary scan integrity and comparability

[Issue #131](https://github.com/josephlhall/check_tor/issues/131) tightened
the startup and completion rules for text and JSONL v1. Freeze the scanner
revision and these rules in any new manifest. Before pooling observations
across revisions, account for which runs reach targets, which targets remain
observed after a local failure, and whether each run completed. Preserve
attempted cases and mark missing observations explicitly. A v1 local
processing failure now retains earlier complete records, exits with status 1,
and omits the affected target and completion summary. The retry wording
now describes the final outcome and actual attempt count. Compare the
structured attempt counts across revisions and treat prior circuit
attribution as display text.

### Bounded review of earlier evidence

Offline fixtures at `32cee10d` demonstrated the mechanisms below. The ranges
refer to ordinary modes through published `v1.11.0`. Review of historical
source and public summaries can identify when the defects were possible and
which published analyses used the relevant fields.

| Mechanism | First affected revision and release range | Evidence needed to identify an affected observation |
|---|---|---|
| Startup admission | Text from `c84dad6` (tagged from `v1.0.0`, published releases from `v1.2.0`). JSONL v1 from `4d9d874` (`v1.3.0`). The bounded preflight capture in `0ebc5a5` (`v1.7.0`) still accepted an affirmative substring after curl failure. From `a4860e3` (`v1.9.1`), curl exit 28 stopped the scan. Other failed transfers, non-200 or missing status, and unsupported bodies containing the substring could still admit target requests. | A target request following a startup transfer with a failed curl exit, non-200 status, or an unusable affirmative body. This requires contemporaneous startup evidence. A v1 target record alone contains neither the startup status nor the curl exit. |
| Local processing and comparison | The exact empty-verdict and false-positive paths began in `024ae7a` (`v1.5.0`) in text and v1. The probe and classifier flagged local failures while the ordinary scan continued. Earlier revisions already ignored some utility failures, but those revisions predate this specific empty-verdict path. | A failed local probe or classification on either route can corrupt the verdict or comparison. Empty verdicts, totals that do not match known verdict counts, and positive comparisons with a missing or inconclusive control are detectable if the relevant records survive. These anomalies alone do not establish which utility or operation failed. |
| Retry explanation | Text from `63b97f0` (tagged from `v1.0.0`, published releases from `v1.2.0`). JSONL v1 from `4d9d874` (`v1.3.0`). After retries the detail could use the attempt ceiling as the number sampled or infer distinct circuits and causation from the last outcome. | Compare v1 `tor_attempts` with `tor_attempt_limit` and the final verdict. These fields can establish the number of attempts and distinguish a terminal `CERT` or `WARN` from `PASS`. They do not reconstruct each earlier outcome or identify circuits, exits, or causes. |

The detailed v2 instrument has its own startup and completion rules. This
review concerns the ordinary text and v1 paths.

- The [five-case dry run](VALIDATION-DRY-RUN.md) used JSONL v1 at
  `fc13260`. The [26-case pilot](VALIDATION-PILOT-RESULTS.md) used v1 at
  `c11c021`. The two instruments used a three-attempt ceiling,
  60/30/20-second target timeouts, conditional control, a 1 MiB target cap,
  and a single 10-second startup check. Both revisions predated the exact
  empty-verdict path.
  The pilot kept all 26 attempted cases, including one documented preflight
  failure with no target request. The other 25 have reported verdicts. All
  seven performed controls returned the same verdict as Tor and recorded
  `tor_specific: false`. The published agreement used verdicts and browser
  outcomes, and the comparison used structured controls. Retry prose and
  scanner summary totals did not supply the published denominators. Startup
  transport and status on admitted runs remain indeterminate from the
  published aggregates. [Frozen pilot settings](VALIDATION-PILOT-MANIFEST.md),
  [analysis rules](VALIDATION-PROTOCOL.md#direct-scanner-observations).
- The [reference preparation](VALIDATION-REFERENCE-PACKET.md) reviewed
  `567faea`, which was in the same affected ranges as the pilot. The
  [completed reference batch and authorized repeat](https://github.com/josephlhall/check_tor/issues/42)
  used v1 at `6b132e6` (`v1.9.0`), with a single 10-second preflight, a
  1 MiB target cap, and explicit 60/30/20-second target timeouts. At that
  revision all three mechanisms were possible. The normal case reported a
  first-attempt `PASS` with no control, which excludes the retry detail and
  empty-control defects for that case. Both HTTP 202 observations report no
  target request and already count as inconclusive. The separate successful
  startup diagnostic does not establish why the earlier checks failed or
  give startup transport or HTTP status for the admitted normal case. The
  reported comparisons used the structured outcomes and retained the
  incomplete cases. [Approved reference settings](https://github.com/josephlhall/check_tor/issues/41).
- The [reference lab qualification](reference-lab/QUALIFICATION.md) reports
  `d7426bb` and its 20-second startup limit. That revision was later included
  in `v1.9.2` (tagged commit `7e59953`). In the reported
  Tor-exit-list comparison, the scanner recorded three Tor refusals and a
  passing direct control, with origin evidence corroborating the treatment
  difference. The reported navigation and HTTP 202 comparisons also have
  concrete results on both routes. None relies on an empty control or
  asserts verified circuit identities. The qualification report does not
  specify the complete invocation settings or preserve startup status for
  the admitted runs.

The demonstrated effects are confined to synthetic tests. The reviewed
public evidence did not identify a published count or conclusion requiring
correction. Further checking of a specific result would require the owner to
review any retained startup transport and HTTP status, target and control
verdicts, attempt counts, and the relevant analysis rule or denominator.
Where those facts were never retained, the earlier outcome remains
indeterminate. The frozen methods and reports remain the historical record.

## Completed studies and their records

| Date | Completed work | Evidence |
|---|---|---|
| 2026-08-30 | Issue #32 established the measurement contract, endpoint catalog, ethics policy, and five-case dry run under `TACP-0.1`; one post-run revision produced frozen `TACP-0.2`. | [Dry-run report](VALIDATION-DRY-RUN.md) and [protocol revision history](VALIDATION-PROTOCOL.md#revision-history) |
| 2026-09-07 | Issue #33 completed the stratified 26-case manual pilot, private review, and public calibration report under `TACP-0.2`. | [Manifest](VALIDATION-PILOT-MANIFEST.md) and [results](VALIDATION-PILOT-RESULTS.md) |
| 2026-09-25 | Issue #39 completed the prospective `TACP-0.3` method and reference-condition preparation. | [Original protocol](https://github.com/josephlhall/check_tor/blob/ec80623c2ec737ee2aecfc70eae99ca8e02bf602/VALIDATION-REFERENCE-PROTOCOL.md) and [packet](https://github.com/josephlhall/check_tor/blob/ec80623c2ec737ee2aecfc70eae99ca8e02bf602/VALIDATION-REFERENCE-PACKET.md) |
| 2026-11-07 | The owner approved `TACP-0.4` for future observations, clarifying timing and comparison by browser outcome category. | [Revision history](VALIDATION-REFERENCE-PROTOCOL.md#revision-history) |
| 2026-11-14 | The first `TACP-0.4` batch and a separately authorized HTTP 202 repeat completed. Normal navigation agreed; both 202 scanner comparisons were inconclusive because startup failed before the target requests. | [Reviewed sanitized report](https://github.com/josephlhall/check_tor/issues/42) |

The five-case dry run tested whether the procedure could be followed and what
fields were missing. It was not an accuracy study. The subsequent pilot used
a deliberately stratified design, balanced scanner/browser order, and a frozen
observation window. Its reviewer recorded browser outcomes, classified
agreement, and considered competing explanations without changing the scanner
mid-pilot. The evidence did not justify a classifier change.

The earlier roadmap's draft flat observation form and execution checklist have
been superseded by the linked protocol and manifest. Those documents preserve
the exact fields, instrument settings, queues, revisions, and approval records
used in the completed studies. New scanner options do not amend those records.

## Questions that remain

The pilot answered some of its original questions only within the selected
cases. Its [interpretation by verdict](VALIDATION-PILOT-RESULTS.md#interpretation-by-verdict)
explains the evidence and its limits:

- `PASS` did not guarantee Tor Browser task completion. The one optimistic
  case leaves client, exit, and other causal explanations unresolved.
- The three synthetic HTTP 202 cases did not test visible challenge friction
  or whether a browser could pass a genuine challenge.
- The deliberate `FAIL`, `RATELIMIT`, and certificate-error cases blocked both
  browsers, so they did not establish differential treatment of Tor users.
- The pilot did not observe `DROP`, `TIMEOUT`, browser friction, severely
  degraded access, or scanner pessimism. Those remain coverage gaps.

A useful follow-up should explain which gap it addresses, how the new
observations could distinguish alternatives, and what would remain unknown.
Possible outputs include clearer verdict descriptions, an interpretation
guide, examples of recurring disagreements, and regression tests for any
verified deterministic bug. Change classification code only when evidence
identifies a correctable problem; maximizing agreement with this small sample
is not a research objective.

## Data handling and repository boundaries

The [stewardship policy](ETHICS-AND-DATA-STEWARDSHIP.md) controls endpoint
eligibility, permitted interactions, traffic budgets, storage, retention,
incidents, and publication. Each live study needs its own approved scope and
authority; earlier dry-run or pilot approval does not extend to later work.

Use deliberately selected public validation cases or authorized controlled
endpoints. Non-public operational or historical lists are ineligible. Keep raw
JSONL, screenshots, browser notes, observed IP addresses, and other restricted
artifacts outside this repository. An ignored directory inside the checkout is
not an acceptable private study-data root.

Commit only methods, reviewed aggregate findings, and deliberately public case
descriptions whose association is safe to disclose. Do not publish private
endpoints, cookies, tokens, credentials, personal information, or raw records.
Approve storage and retention before collection, and keep request volume and
interactions within the selected protocol.

## Model-assisted interpretation

Models may help organize approved evidence and suggest hypotheses for human
review. Useful tasks include drafting verdict explanations, grouping repeated
disagreements, identifying missing case coverage, proposing falsifiable
follow-up questions, and checking that each interpretation separates direct
observations from inferences. A consistent case summary can include the
scanner verdict, browser outcomes, likely and alternative explanations,
confidence, and any proposed follow-up.

An earlier planning proposal suggested a review after each 5–10 paired
observations, retaining well-supported hypotheses for follow-up. This was not
an adopted change to the frozen methods. Any future workflow must follow the
chosen protocol and the [model-use data rules](ETHICS-AND-DATA-STEWARDSHIP.md#model-assisted-work).
Models must not receive restricted raw artifacts or other data not approved
for that model and purpose. Human review remains authoritative for browser
classification, causal claims, protocol changes, and publication.

## What success looks like

The research succeeds when users understand what the scanner measures, how its
verdicts relate to browser access, and which conclusions the evidence cannot
support. A repeatable procedure, an interpretation guide grounded in actual
observations, and a clear reason to pursue or decline further collection are
useful outcomes even when the scanner code does not change.

## TLS environment and test coverage

Keep the measurement environment’s curl and certificate trust store updated,
and record intentional CA or proxy configuration alongside the runtime
context. The scanner verifies certificates and ignores `.curlrc`; environment
CA settings still apply. Routing behavior depends on the selected mode, as
described in the [detailed-output guide](DETAILED-OUTPUT.md).

Offline local TLS tests exercise certificate acceptance and rejection through
the scanner’s real curl probe. They establish regression coverage, not the
freshness of an operator’s trust store or calibration against Tor Browser.
Existing pilot findings retain their historical runtime and protocol context.

## Initial hypotheses by verdict

This table preserves the initial planning hypotheses and descriptions. It is
historical context, not the current verdict reference or a set of validated
predictions. In particular, a challenge-like HTTP response need not present a
browser challenge, and a SOCKS failure need not originate at the exit. Use the
[README verdict reference](README.md#output-legend) for current software
behavior and the [pilot results](VALIDATION-PILOT-RESULTS.md) for observed
browser outcomes.

| `check_tor` verdict | What the scanner directly observed | Initial human-experience hypothesis |
|---|---|---|
| `PASS` | A successful automated response over Tor after redirects, possibly after an earlier exit-specific problem | Strong predictor that Tor Browser reaches meaningful content and completes the public task |
| `CHALLENGE` | The edge returned a recognizable challenge or challenge-like response | Predictor of user friction; browser may solve or pass the challenge |
| `RATELIMIT` (`RATE LIMIT` in text output) | HTTP 429 over Tor | Predictor of unreliable or severely degraded access, especially on shared exits |
| `FAIL` | Repeated HTTP 401/403 responses across the configured Tor attempts | Strong evidence that automated Tor requests are refused; may overstate complete human blocking |
| `DROP` | Connection reset, empty reply, or truncated transfer | Predictor of serious impairment; browser behavior may still differ |
| `TIMEOUT` | No timely meaningful response | Predictor of degradation, but sensitive to patience, protocol, origin health, and exit conditions |
| `CERT` (`CERT ERROR` in text output) | TLS certificate validation prevented an HTTP exchange | Likely user-visible security failure, though browsers may present different interstitial behavior |
| `SOCKS` (`SOCKS ERROR` in text output) | The Tor exit could not complete the connection | Often exit-specific or network-specific rather than evidence of site policy |
| `WARN` (`WARNING` in text output) | The result fell outside a confident classification | Should remain inconclusive unless manual review establishes a recurring pattern |
