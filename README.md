<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/branding/check-tor-reverse.svg">
  <img src="assets/branding/check-tor.svg" width="128" height="128" alt="check_tor logo: an onion outline with a checkmark">
</picture>

# Tor Reachability Scanner

`check_tor` sends automated requests through a local Tor proxy and reports what
happened, including HTTP refusals, challenge-like responses, and connection
failures. If a result such as a refusal or timeout persists, the scanner can
compare the outcome with a second request outside Tor. Use Tor Browser to
check whether a person can load a page or complete a task. Curl and Tor Browser
can receive different responses or handle the same response differently.

`check_tor` is an independent volunteer project by a Tor donor and fan. It is
not affiliated with or endorsed by [The Tor Project](https://www.torproject.org/).

## Verify a release before running it

**No published release is covered yet.** The project has adopted Release
Witness for independent verification of source releases. The first covered
version still requires commissioning. Use the steps below once the independent
installation page identifies that version. The [release lab](release_lab/README.md)
uses disposable examples.

### First installation

1. **Find the current instructions.** Start at the exact installation address
   you learned independently of GitHub and the project's publishing tools.
   Use that page for the first covered version, verifier and trust information.
   If you know only this README, ask through a maintainer channel you already
   recognize. If the page is down, wait. An old announcement or a mirror
   cannot establish which verifier is current.
2. **Check your platform.** Use Git and a regular CPython build from a trusted
   distribution. The candidate kits expect Git at `/usr/bin/git`. On Apple
   silicon use native arm64 CPython 3.15. On x86-64 Debian 12 or 13 and
   Ubuntu use CPython 3.11–3.14 with glibc 2.36 or later. Use the interpreter
   named by the independent instructions. For example, on macOS run

   ```sh
   /usr/bin/git --version
   python3.15 -ISB -c 'import platform, sys; print(platform.machine(), sys.version, repr(sys.abiflags))'
   ```

   Look for `arm64`, Python `3.15.x` and empty ABI flags (`''`). The Python
   shipped with developer tools may be too old. If the interpreter is missing
   or incompatible, obtain a matching build separately before continuing.
   Leave system Python and SSH in place. The isolated kit includes its own
   Python dependencies and an OpenSSH helper for `ssh-mldsa44-ed25519`.
3. **Authenticate the reader before running it.** Get the exact reader file
   for your platform and Python version from the independent instructions.
   Save it as `reader.pyz` in a new private directory outside any checkout.
   The file includes the controller, its Python dependencies and the project's
   initial trust information. Compare its full SHA-384 digest with the current
   independent instructions. Compare all 96 hexadecimal characters. A digest from the
   download site alone is insufficient. If the digest differs, stop without running the file.

   ```sh
   # macOS
   shasum -a 384 ./reader.pyz
   # Linux
   sha384sum ./reader.pyz
   ```

4. **Select a release.** The following example is prospective. Replace
   `v1.2.3` with a covered version and use the matching Python interpreter.
   Run `first` only if you have never enrolled on this device. Choose a new
   destination in a directory you control.

   ```sh
   python3.15 -ISB ./reader.pyz first v1.2.3 ./source
   ```

   The reader checks policy, withdrawal evidence and the exact verifier kit
   before activating it. It fetches the requested Git tag without checking
   out files, verifies both ML-DSA-44 and Ed25519 against the approved signer,
   and checks the annotated tag and direct commit. Look for a final
   `VERIFIED` line with the expected project, version and full commit ID and
   a successful exit. Only then use the clean, detached checkout in `./source`.
   Neither `Enrolled` nor `TEST ONLY` authorizes running a release.

### Return, refusal, and recovery

After `Enrolled`, including when the subsequent checkout failed, use
`verify` with a new destination. Check the reader against the current
independent instructions again before running it.

```sh
python3.15 -ISB ./reader.pyz verify v1.2.3 ./another-checkout
```

Keep `~/.release-reader` between runs. It records approvals and withdrawals.
Never clear it to retry. A successful checkout requires current checks.
A failed Git fetch can end the command before it checks for withdrawals.

If you see `authenticated kit update required`, check the reader file against
the current independent instructions, then run

```sh
python3.15 -ISB ./reader.pyz upgrade
```

This updates the installed verifier using your existing history. It leaves
`reader.pyz` alone. A successful `KIT` line gives the active kit revision,
even if already current. Run `verify` again to obtain a checkout.

- For `discovery timeout` or a failed tag fetch, check the connection and
  requested tag. Retry with the same history and a fresh destination.
  After `Enrolled`, use `verify`. If an upgrade download was interrupted,
  retry `upgrade` with the same history once the source is available.
- First enrollment must finish within ten minutes and before the earliest
  signed deadline. For `public enrollment expired` or `public enrollment
  selection mismatch`, revisit the independent page and authenticate its
  current reader. Retry `first` only if enrollment definitely never completed.
  If the mismatch persists or enrollment is uncertain, stop and seek help.
- For `unsupported kit runtime` or `unsupported kit libc`, check the platform
  requirements above. Stop on expired approval, missing or contradictory
  evidence, failed signatures or digests, `pending incident hold`,
  `retired generation` or `withdrawn version`. An upgrade cannot clear a stop.

If you lost or restored state, suspect compromise or cannot establish whether
enrollment completed, preserve what remains and contact the independently
recognized maintainer. Supervised recovery is separate from these commands.
It requires a current independent checkpoint and verified incident history.

A reader who misses every withdrawal signal can still accept an older
approval until its earliest applicable deadline. With an accurate clock,
intact signing authority and no further approvals, that is at most 216
hours after the last actual approval. A complete undetected rollback of
local state and the public view can also conceal newer decisions during
that window. Expiry does not remove software already installed.

### What verification covers

Verification authenticates the selected version under current release
policy. To establish which release is newest, you need current release
information from the independent source. A GitHub “Latest” label or a
successful verification of one version does not establish that. A verified
Git tag authenticates the checked-out source commit. A downloaded ZIP or
tarball would need its own authenticated evidence.
Previously authenticated records can be inspected as historical evidence
even when current checks fail, but that inspection grants no current
authorization. Earlier unsigned releases remain outside the scheme.

## Run your first scan

### Install and start Tor

For a covered release, open a terminal in the verified checkout. For earlier
[releases](https://github.com/josephlhall/check_tor/releases), the source
checkout or extracted archive lacks this independent verification.
You can run `./check_tor.zsh` from your usual shell.
The scanner needs Zsh and curl on `PATH`, plus the standard utilities `awk`,
`grep`, `head`, `cut`, `tr`, `wc`, and `mktemp`.

Install and start Tor on **macOS with Homebrew**.

```zsh
brew install tor
brew services start tor
```

Use these commands on **Debian or Ubuntu**, including in a ChromeOS Linux
environment that runs services.

```zsh
sudo apt update && sudo apt install zsh tor curl
sudo service tor start
```

The scanner connects to Tor’s SOCKS proxy at `localhost:9050` by default. If your Tor
service listens elsewhere, pass `--proxy HOST:PORT` when you run the scan.

### Prepare a private target list

Keep `check_tor.zsh` and its helper files together. Store your list of sites in
a private directory outside the source tree. From the scanner directory, make
a private copy of the example list.

```zsh
umask 077
mkdir -p "$HOME/tor-targets"
cp -i targets-EXAMPLE.txt "$HOME/tor-targets/mylist.txt"
```

Edit the copy and put one domain or URL on each line. Blank lines and lines
starting with `#` are ignored. The scanner trims whitespace and requires at
least one target. It adds `https://` to bare targets and rewrites an initial
`http://` to `https://`. Curl can follow redirects from that starting URL.

### Run the scan

Pass the path to your target list.

```zsh
./check_tor.zsh "$HOME/tor-targets/mylist.txt"
```

Before requesting your targets, the scanner checks that its proxy reaches
Tor by contacting `check.torproject.org`. Some target results then trigger a
[comparison outside the configured Tor proxy](#retries-and-comparisons).
Add `--no-clearnet` to skip that comparison.

If you started Tor for this scan, stop it afterward with
`brew services stop tor` on macOS or `sudo service tor stop` on Debian or Ubuntu.

## Read the results

Start with the verdict next to each target. For example, `FAIL` means curl
received HTTP 401 or 403 without a recognized challenge signature. If the
comparison request returned `PASS`, the sampled Tor request fared worse.
Open the site in Tor Browser if you need to know whether a person can
complete a task.

### Retries and comparisons

In the default scan, the scanner retries `FAIL`, `CHALLENGE`, `RATELIMIT`,
`DROP`, `TIMEOUT`, and `SOCKS` up to the attempt limit. Each Tor attempt uses
a disposable SOCKS username to request circuit isolation. Circuits can share
an exit relay, so repeated observations can share an exit. After retries,
the result detail gives the final outcome and the number of Tor attempts
actually made. Different outcomes across attempts do not establish that the
circuit, exit, or site policy caused the difference.

If the final Tor result is still one of those verdicts, the default scan
makes a comparison request without the configured Tor SOCKS proxy. Curl's
environment proxy settings still apply in text mode and JSONL v1.
`HTTPS_PROXY` or `ALL_PROXY` can route the comparison through a proxy, and
`NO_PROXY` can bypass the configured Tor proxy for matching hosts. Review
those settings before using the comparison as evidence about Tor versus
direct access. Detailed mode can [set both routes
explicitly](DETAILED-OUTPUT.md#routing-and-request-configuration).

The comparison ranks `PASS` as least severe, then `CHALLENGE` and `RATELIMIT`,
then `FAIL`, `DROP`, `TIMEOUT`, and `SOCKS`. A `CERT` or `WARN` comparison is
inconclusive. The text summary groups targets where Tor fared worse and
targets with inconclusive comparisons under “Likely blocking or challenging
Tor”. Check the details for the reason each target appears there.

### Output legend

| Text label | JSON verdict | What curl observed |
| --- | --- | --- |
| `PASS` | `PASS` | Final HTTP 200 with no recognized challenge condition. |
| `CHALLENGE` | `CHALLENGE` | HTTP 202, HTTP 200/401/403 with a recognized challenge signature, HTTP 200 with `/cdn-cgi/` in the final URL, or HTTP 503 with a recognized provider or challenge signature. |
| `RATE LIMIT` | `RATELIMIT` | HTTP 429. A shared Tor exit can contribute to rate limiting. |
| `FAIL` | `FAIL` | HTTP 401 or 403 without a recognized challenge signature. |
| `DROP` | `DROP` | Receive failure, empty reply, or truncated transfer (curl `56`, `52`, or `18`). |
| `CERT ERROR` | `CERT` | Certificate verification or TLS handshake failure. |
| `SOCKS ERROR` | `SOCKS` | Proxy resolution or SOCKS handshake failure. |
| `TIMEOUT` | `TIMEOUT` | Curl timed out or could not connect. Detail indicates when curl reported a completed TLS handshake. |
| `WARNING` | `WARN` | An inconclusive outcome, such as a redirect or response-body limit, unexpected HTTP status, or other curl error. |

The scanner recognizes response signatures such as Cloudflare error codes and
challenge markers and headers associated with Akamai, Sucuri, and
Imperva/Incapsula. These markers can help identify the infrastructure serving
the final response. Responsibility for the site's policy requires separate
evidence. When a response body reaches the inspection limit, the scanner
reports `WARN` because later content may change how the response is understood.

## Options and output formats

Run `./check_tor.zsh --help` for the full command reference without starting a
scan. The following options apply to ordinary scans and detailed measurements.

| Option | Default | What it controls |
| --- | --- | --- |
| `--format text\|jsonl\|jsonl-v2` | `text` | Human-readable output, per-target JSON Lines, or per-request measurement records. |
| `--proxy HOST:PORT` | `localhost:9050` | Tor SOCKS endpoint. Use brackets around an IPv6 literal. |
| `--circuits N` | `3` | Maximum Tor attempts for failure-driven retries, from 1 to 100. |
| `--max-redirects N` | `10` | Redirects curl may follow per Tor or comparison probe, from 0 to 100. |
| `--max-body-bytes SIZE` | `10MiB` | Maximum bytes retained from each target response on either route, from 1 byte through 10 MiB. |
| `--timeout-preflight N` | `20` | Each Tor verification request’s timeout in seconds, from 1 to 3600. |
| `--timeout-first N` | `180` | First Tor attempt's timeout in seconds, from 1 to 3600. |
| `--timeout-retry N` | `180` | Later Tor attempts' timeout in seconds, from 1 to 3600. |
| `--timeout-clearnet N` | `20` | Comparison request's timeout in seconds, from 1 to 3600. |
| `--no-clearnet` | Comparison enabled | Skip the comparison request. Tor specificity then remains unknown. |

### Timeouts and request limits

The 180-second Tor target timeouts give slow requests more time to finish and
can increase scan duration. Record the effective timeouts when comparing
runs. The startup check for Tor (the preflight) has a separate timeout, set
with `--timeout-preflight N` in any output mode. It defaults to 20 seconds.
The scanner reports a terminal preflight timeout on stderr. This setting affects each
verification request and is independent of the target request timeouts.

The redirect budget excludes the initial request. With `--max-redirects 1`,
curl can reach the first redirect destination. If that destination sends
another redirect, the scanner reports an inconclusive warning and leaves
subsequent access unobserved. A terminal response within the budget keeps
its normal classification. Reaching the limit triggers neither a failure
retry nor a conditional comparison. Explicit fixed trials and always-controls
in detailed mode still apply. The Tor preflight never follows redirects.

Field scans encountered responses larger than 1 MiB, so the scanner now
retains up to 10 MiB (10,485,760 bytes) per target response. Use
`--max-body-bytes 1MiB` to match the previous limit. The option accepts whole
bytes or a case-insensitive `KiB` or `MiB` suffix, as in `512KiB`.

The cap applies separately to each Tor and direct target probe, including
repeated trials. A response that reaches the cap is inconclusive even if
curl reports HTTP 200. Larger caps can increase download and inspection time
and temporary disk use, especially with concurrent workers. Request timeouts
still apply. Tor preflight has its own fixed 1 MiB cap and fails verification
if it reaches that cap.

### HTTPS certificate verification

Curl verifies HTTPS certificates using its configured trust store. Keep curl
and that store updated. If you need a custom CA bundle, set `CURL_CA_BUNDLE`
and, where applicable, `SSL_CERT_FILE` or `SSL_CERT_DIR`. The scanner ignores
`.curlrc`, so settings in that file do not affect its requests.

### Text and JSON Lines v1

Text mode writes the scan to stdout, including the exit IP if Tor preflight
succeeds. Transient progress and color appear only at a terminal. Set
[`NO_COLOR`](https://no-color.org/) to disable color. The scanner writes errors
to stderr, and a failed Tor preflight can leave the opening text on stdout.

Text and JSONL v1 make one startup request. Verification requires a successful
curl transfer, a recorded HTTP 200 status, and a successfully captured
response smaller than 1 MiB. The shell accepts `{"IsTor":true}` or
`{"IsTor":true,"IP":"192.0.2.10"}` in that field order, with ordinary JSON
whitespace permitted. The optional `IP` is limited to 1–45 hexadecimal
digits, periods, or colons for display. This check supports these two object
shapes and rejects additional, duplicate, or nested fields. See the
[detailed output contract](DETAILED-OUTPUT.md#tor-verification-and-retries)
for v2 startup verification.

Use `--format jsonl` for automation. Save the scanner output to a private
file outside the repository.

```zsh
./check_tor.zsh --format jsonl "$HOME/tor-targets/mylist.txt" \
  > "$HOME/tor-targets/results.jsonl"
```

JSONL v1 writes one JSON object per input occurrence, then a summary. A
failure before the scan begins leaves stdout empty. Both text and JSONL v1
return `0` for a completed scan regardless of the verdicts and `1` for an
invocation, input, dependency, Tor preflight, or local request processing
failure. A curl setup or write failure can stop the scan. A write error
caused by the configured body cutoff remains a `WARN` observation. If local
processing fails on either route during the scan, the scanner
reports the error on stderr, stops issuing requests, and leaves earlier
complete target results on stdout. It omits the affected target and the
completion summary. Check the exit status and final summary before treating
JSONL v1 output as a complete run.

Each JSONL v1 record has `schema_version: 1` and `type: "target"` or
`type: "summary"`. Target records include:

- `target`, `verdict`, and a human-readable `detail`
- `tor_attempts` and `tor_attempt_limit`
- `clearnet_control.enabled`, `clearnet_control.performed`, and nullable
  `clearnet_control.verdict`
- `tor_specific` as `true` when the Tor result was worse, `false` when the
  control fared no better, and `null` when no conclusive comparison was made
- `body_limited` for the final Tor response's body cutoff

A completed summary has `complete: true`, `total`, every verdict in `counts`,
and `tor_specific_findings`, which counts conclusive Tor-worse comparisons.
Use the structured fields for decisions. Treat `detail` as display text.
Schema v1 may gain optional fields. Removing a field or changing its meaning
or type requires a new schema version.

### Detailed measurement output

Use `--format jsonl-v2` when you need every observation, fixed trials, or a
specific schedule for Tor and direct comparisons. This mode requires Python
3.9 or newer and uses only its standard library. This example schedules three
Tor/direct pairs per target, starting each pair with Tor.

The scheduling options in this example make the direct requests bypass
proxies set in the environment.

```zsh
./check_tor.zsh --format jsonl-v2 --trials 3 \
  --control always --control-scope trial \
  "$HOME/tor-targets/mylist.txt" > "$HOME/tor-targets/observations.jsonl"
```

The records identify which requests belong together and include timings,
redirect evidence, and a terminal run state. They also retain bounded
`Onion-Location` and onion `Alt-Svc` evidence from the final response on each
route. The scanner does not contact an advertised service. You can change
pair order, let different hostnames overlap, and pace the start of probes.
Direct requests can reveal your ordinary connection to target sites. Repeated trials can
share a Tor exit and other conditions, so treat them as repeated observations
rather than independent samples.

The optional `--execution-policy paired-cautious` prioritizes finishing
started pairs. After a completed HTTP 429 on either route, it stops pending
work for that hostname and continues with other hostnames. With fixed trials
and a comparison on every trial, `--rate-limit-stop after-pair` lets the
other request in the same pair start if it was still waiting.
A run that otherwise succeeds but omits work exits `3` and records
`state: "policy_stopped"` with `complete: false`. Check the
[cautious policy reference](DETAILED-OUTPUT.md#cautious-collection-and-completion)
before enabling it in an automated workflow.

See the [detailed output reference](DETAILED-OUTPUT.md) for the scheduling
options, routing guarantees, record fields, and how to interpret partial runs.

### Retrying Tor verification

Detailed mode normally verifies Tor once before starting targets. Opt in to
`--format jsonl-v2 --preflight-retry transient` to allow up to three
verification requests. Eligible transport failures wait 15 seconds before the
second attempt and 30 seconds before the third. Each uses the selected
`--timeout-preflight` and a fixed 1 MiB body cap. With timeout `T`, one
attempt permits up to `T` seconds of transport wait. Three attempts permit
up to `3 × T + 45` seconds including backoff, plus any extra global
`--start-gap` pacing and local process overhead. Targets start only after
completed, valid Tor verification.

Retries apply to specified transport errors when curl reports no HTTP
response. See [Tor verification and retries](DETAILED-OUTPUT.md#tor-verification-and-retries)
for the eligible errors and the records a JSONL v2 reader needs to handle.

## Handling target lists

Keep operational target lists and raw results outside the repository in a
private directory. Even when individual domains are public, their inclusion
in a list can reveal sensitive associations or research priorities. Text
output may include the observed Tor exit IP. Both JSON formats can contain
sensitive URLs or other data that identify the scan.

`targets-EXAMPLE.txt` contains public examples. Git ignores `targets.txt`,
`scans/`, and `*.private.txt`. The text and JSONL v1 scanner can warn about
tracked inputs when Git is available. Keep files outside the checkout even
if they match an ignore rule.

If a sensitive list enters Git history, stop sharing it and follow the
[incident process](ETHICS-AND-DATA-STEWARDSHIP.md#incident-response). Removing
the file in a later commit leaves earlier copies in Git history. Published
copies may also persist in clones, forks, or archives.

## Measurement validation

Start with the [offline experiment guide](EXPERIMENTS.md) to compare controlled
HTTP responses and TLS failures with scanner observations. It includes a
reusable local runner, saved-run inspection, and a capture recipe for future
authorized measurements.

The completed TACP-0.2 pilot compared scanner results with practical access in
Tor Browser. Of 26 cases, 20 strongly agreed, one scanner result was more
optimistic than the browser outcome, and five comparisons were inconclusive.
The study deliberately chose 14 endpoints to exercise different verdicts
and repeated some endpoints. Interpret these counts as evidence about the
selected cases. Estimating accuracy or blocking prevalence across sites
would require a different sample. See the [pilot
results](VALIDATION-PILOT-RESULTS.md) and [measurement
roadmap](MEASUREMENT-VALIDATION.md) for methods, limits, and follow-up.
The [reference lab qualification](reference-lab/QUALIFICATION.md) records a
later, separate set of checks on controlled examples.

### Background on the Tor timeouts

A preliminary comparison of automated Tor and direct retrieval covered
785 civil-society and technology organization hostnames. A later configuration
appeared to produce more successful observations. It raised the route budget
from 60 to 180 seconds, the redirect limit from one
to ten, and the response-body limit from 1 MiB to 10 MiB. The comparison
cannot isolate the effect of the timeout.

## Testing

Run the offline checks from the repository root with Zsh, curl, and
Python 3.9 or newer. The local TLS tests also need the `openssl` command to
generate temporary test certificates; it is not a scanner dependency. The
tests use synthetic targets and temporary files. The transport, redirect, and
TLS suites open loopback connections. No Tor process or Internet access is
needed.

```zsh
(
  set -e
  test -x check_tor.zsh
  for script in check_tor.zsh check_tor_core.zsh check_tor_probe.zsh tests/*.zsh; do
    zsh -n "$script"
  done
  zsh tests/check_tor_test.zsh
  zsh tests/check_tor_integration_test.zsh
  python3 -m unittest discover -s tests -p 'test_measurement.py'
  python3 -m unittest discover -s tests -p 'test_transport_review.py'
  python3 -m unittest discover -s tests -p 'test_redirects.py'
  python3 -m unittest discover -s tests -p 'test_retry_after.py'
  python3 -m unittest discover -s tests -p 'test_tls.py'
  python3 -m unittest discover -s tests -p 'test_inspect.py'
  git diff --check
)
```

The Zsh tests cover verdicts and the ordinary CLI. The Python tests cover
detailed measurements, transport and redirect behavior, `Retry-After` and
onion advertisement evidence, and real curl certificate validation against a
local HTTPS server.
The loopback TLS and transport tests cover certificate trust and hostname
checks, stalls during and after a TLS handshake, an empty HTTP reply, and a
server-side truncated response. The stall tests verify the stage reached on the
server and use a two-second curl deadline without asserting elapsed time. The
empty-reply test uses a clean close so the result is independent of how the OS
reports a TCP reset. TLS uses a disposable CA without changing the machine’s
trust store. These fixtures cover curl and scanner behavior on the local
connection. Live Tor and browser comparisons use a separate study protocol.

The [Offline tests workflow](.github/workflows/offline-tests.yml) runs those
suites on Ubuntu and macOS for pull requests and pushes to `main`, and can run
on demand. On macOS, it also runs the Python suites with Apple’s system
Python. A separate Ubuntu job installs nginx and exercises the optional lab
and experiment runner. The tests make no requests to public control hosts.

For interactive experiments and retained observations, follow the
[experiment guide](EXPERIMENTS.md).

The optional [local HTTPS reference lab](reference-lab/OPERATIONS.md) has its
own loopback tests. nginx is a lab dependency. Routine scanner checks use the
tools listed above.

After installing nginx, run all lab fixtures with:

```sh
python3 -m unittest discover -s reference-lab -p 'test_*.py' -v
```

These tests use local HTTPS and synthetic inputs. The
[browser-header and Tor-address conditions](reference-lab/CONDITIONS.md) and
[managed-challenge recipe](reference-lab/CHALLENGE.md) use temporary hosting
when separately approved for a live run.

## Releases and license

Use the tagged source from [GitHub
Releases](https://github.com/josephlhall/check_tor/releases). The
[release guide](RELEASING.md) documents how maintainers choose versions and
verify releases.

Created by [Joseph Lorenzo Hall](https://josephhall.org/), 2026. The project
is dedicated to the public domain under [CC0 1.0 Universal](LICENSE).

See the [branding guide](BRANDING.md) for artwork and suggested visual style.
