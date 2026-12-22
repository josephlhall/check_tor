# Independent observer process

The installed command is `python -I -B -m release_lab.watch observe-v1` in a
protected environment. An authenticated controller may send exactly one
canonical [observe-v1](CANDIDATE-02.md) or [observe-v2](BOLT.md) record on
stdin, then EOF. The forced command stays the same. On success
stdout contains only one canonical receipt. Both limits are 8,192 bytes, with
no newline. Treat a nonzero exit, timeout, extra bytes or unavailable history
as refusal. The service stops after 110 seconds. The controller gives SSH
115 seconds and checks the full 120-second challenge window at acceptance.
A retry always uses a new challenge. The observer receives no proposed result.

A v2 challenge adds only a positive `companions` count, at most 128.
The service learns the actual suffix of references from the signed policy.
It preserves the authenticated policy before fetching the files and checks
each length and SHA-384 independently. Its `receipt-v2` must return the
same count. A legacy receipt cannot confirm that challenge. Ordinary
renewals keep the original exchange. The observer confirms availability
of the requested bytes. Readers check the signatures and Git history.

Use a dedicated SSH account with one forced command, a pinned controller key
and source, no shell, forwarding, transfer, PTY or other commands. Check the
original command for exact equality to `observe-v1`. Configure channel.SSH
locally with the approved scope, dedicated identity and a single independently
verified host key. Its Peer object is a capability inside the trusted controller.
Only hand the gate replies produced directly by that channel. JSON files and
scheduler output have no authority. The SSH server configuration, authenticated
host provisioning and actual second-network exchange remain deployment gates.

The independent operator supplies the following read-only inputs under
`/etc/release-observer`, outside the checkout and publication store.

* `observer.json` contains project, profile (SHA-256 pin of the independently
  introduced profile), peer, resolvers (two distinct validating HTTPS endpoints)
  and floor (independently established minimum revision). For history
  verification add `coverage`, the independently authenticated ordered
  array of legacy tuple hashes. Retain previously observed state at cutover.
* `profile.json` and `root.json` are the introduced bytes. `installed.json`
  contains the authenticated grant, application digest and measurement of the installed
  `verifier/` directory. Commission only after independently verifying and
  installing the kit. Measure all relative paths and SHA-384 file digests
  using watch.measurement. Independently verify and pin the deployed
  Python module sources using watch.service_measurement for the application
  field. This self-check detects drift and assumes trustworthy execution. A change requires another supervised measurement.
  This checks the installation against local pins. The interpreter, service
  code, operator and host remain trusted.

Stage only the files listed by `watch.SERVICE_FILES` in the protected
`release_lab` package. Keep tests, fixtures and bytecode out. Independently
inspect and measure the exact staged tree before executing it. The command
refuses unexpected package entries. This check cannot authenticate the
already running interpreter or its imports.

Provision Service.initialize once with an absent private state directory at
`/var/lib/release-observer` and an independent current checkpoint. Both
entry points use the same nonblocking lock and observation history. Preserve
the directory through restarts. The service commits each intended clock,
incident, policy or TUF file replacement to the checkpoint before installation.
After interruption it can finish that exact replacement if the file has
either the previous or intended digest and all other tracked files still
match. Never rebuild the checkpoint from whatever happens to be on disk.
Earlier lab checkpoints use a different format and require supervised
reconstruction. Set the `uncertain` marker before using any restored
copy. Missing or inconsistent history requires supervised reconstruction with
current evidence, retaining holds and denials. A self-consistent whole-host
rollback cannot be detected by a second file on that host.

The local_peer fixture launches a fixed child with private OS pipes. Its
installer, public object directory and synthetic clock are test-driver inputs
outside the challenge. This tests separate processes and request framing.
It does not exercise an SSH server or prove administrative independence.

## Scheduled alerts

Only scheduled failures may emit a single fixed reason on stderr.
`observer-busy` means retry later. For `observer-config`, check the protected
installation. For `observer-delivery`, inspect the notification provider.
For `observer-history`, preserve state and obtain supervised reconciliation.
For `observer-failed`, check service health and inputs. Never include provider
messages or addresses in diagnostics.

Invoke the same command with `scheduled` locally, without stdin. Both modes
use the same private history. The scheduled job cannot return a receipt.
Configure a protected `notifications.json` with UTC epoch `start` and `checks`
mapping observation, renewal and withdrawal to three distinct private HTTPS
ping URLs. Configure both email and Signal at the provider. Keep notification
credentials out of the publisher and verifier packages. The controller has
only the fourth check, pending. Run schedule.pending locally there after
reservations and confirmations and on an independent timer. It queries the
publisher journal and never attempts a promotion.

* Expect observation heartbeats externally even when the signer is offline.
  A completed check can show life while rejecting the approval. Missing
  heartbeats require a timer outside the observer.
* Evaluate Tuesday 08:00 through 10:00 America/New_York using the signed
  approval time. At opening, withhold success for a prior approval. At
  cutoff report failure until a current approval verifies. An inconclusive
  result, clock regression, expiry or less than a day of remaining permission
  (including exactly 24 hours) also triggers failure.
* Withdrawal has its own signal even during an outstanding renewal alarm.
  A scheduled check cannot clear a learned withdrawal. An unresolved or
  unreadable publication independently fails the pending check. Arrange
  external silence detection for the controller check too.

Send empty POSTs to the check URL or its /fail suffix. Repeat current state
on the next sample after any failure, including ambiguous timeouts. This can
duplicate events. Delivery order is outside our control. A delayed success
can temporarily change provider status until the next assertion. The local
journal remains authoritative. Even a successful response proves only provider
acceptance. The provider may silently drop a notification or lose both routes
in one outage. Rehearse actual schedules, independent silence alarms, delayed
delivery, device alerts and human acknowledgment before relying on the service.

The scheduled service reserves 45 seconds for numbered discovery plus a
possible final five-second read. Two incident rounds budget 26 seconds and
three signals budget 12. These are decision cutoffs and socket timeouts.
DNS, TLS or header handling can exceed an individual timeout. Enforce a
separate process wall timer on both the service and controller notification
job. If interrupted during a state write, use the recovery procedure above.
A stopped observer cannot report a new withdrawal until it resumes.
