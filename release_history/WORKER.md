# Serving the history page

The [reporter](README.md) delivers one HTML object. Treat everything in its
bucket as replaceable by the uploader. A separately administered Worker
reads only `history.html` from a private R2 binding. The Worker controls the
hostname, availability switch, content type, browser policy and cache
settings. Keep the installation site and the observer independent.

The [example configuration](wrangler.example.json) is disabled and has no
public route. Keep real names and account configuration outside the checkout.
Only an owner-controlled setting of `HISTORY_ENABLED` to the exact string
`yes` permits reads. Keep Worker caching disabled independently of HTTP
headers. Never configure a fallback origin, cached error response or public
bucket alias. Disable development, preview and version URLs and check the
deployed routing inventory separately. Do not forward request headers,
object metadata, ranges or client validators.

The allowed route accepts GET and HEAD. A missing or disabled switch returns
410 without reading storage. A missing, empty, oversized, encoded, invalid
UTF-8, truncated or unreadable object returns the Worker's own 503 response.
Requests outside the allowed route or methods receive 404. The Worker checks
the object and buffers its entire body before committing a successful
response. It neither parses the installation policy nor authenticates HTML.
The body can contain false claims or links a visitor can choose to follow.
Use the [reader](https://verify.josephhall.org/check_tor/) for an installation
decision.

## Local checks

From the repository root with Node.js 24, run

```sh
node --check release_history/worker.mjs
node --test release_history/worker.test.mjs
```

The tests need no provider account. They check the switch, fixed object and
response headers, stale validators, failure cases and the stylesheet hash.
Review any change to the literal stylesheet in `page.py` and its pin together.
The browser enforces the header independently of any policy in the document.

## Disposable qualification

* Compare a separate registrable domain with the proposed sibling. Check
  parent-domain cookies, cross-origin trust and sign-in redirects. Cookies
  can accompany the initial request before the sandbox applies. Record
  residual risk acceptance before enabling a sibling.
* Restrict object credentials to the single dedicated bucket. Verify grants
  and test denial using disposable resources. Require no authority over
  unrelated storage, DNS, Worker code, policy, browser controls or account
  administration. A presigned storage link is a bearer credential on a
  separate origin. Keep it out of logs and public examples.
* Start disabled. Verify a normal synthetic page renders and its evidence
  expands. Exercise deliberately inert test HTML in Chromium, Firefox and
  Safari. Use controlled sinks for script, CSS, form, image, frame, prefetch,
  base URL and automatic redirect tests. Record unexpected requests. Verify
  embedding is blocked visually or from the child frame itself. Inability
  to read a frame from its parent alone cannot distinguish sandboxing from
  blocking. Check deliberate navigation separately. CSP does not validate
  links or the truth of a document.
* Agree the withdrawal bound first. Exercise caches with synthetic content,
  disable publication independently, purge earlier responses and check the
  public hostname and every alternative from independent anonymous paths.
  Include old validators and attempted replacement by the uploader while
  disabled. Require no stale body or 304. Confirm the installation bytes and
  ordinary observer runs remain unchanged. A previously downloaded copy can
  survive withdrawal.

These are distinct gates. An offline pass leaves provider permissions,
deployed cache behavior, withdrawal time and live service isolation open.
