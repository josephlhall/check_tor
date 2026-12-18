# Independent observer process

The installed command is `python -I -B -m release_lab.watch observe-v1` in a
protected environment. An authenticated controller may send exactly one
canonical [observe-v1](CANDIDATE-02.md) record on stdin, then EOF. On success
stdout contains only one canonical receipt. Both limits are 8,192 bytes, with
no newline. Treat a nonzero exit, timeout, extra bytes or unavailable history
as refusal. The service stops after 110 seconds. The controller gives SSH
115 seconds and checks the full 120-second challenge window at acceptance.
A retry always uses a new challenge. The observer receives no proposed result.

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
  and floor (independently established minimum revision).
* `profile.json` and `root.json` are the introduced bytes. `installed.json`
  contains the authenticated grant and measurement of the installed
  `verifier/` directory. Commission only after independently verifying and
  installing the kit. Measure all relative paths and SHA-384 file digests
  using watch.measurement. A change requires another supervised measurement.
  This checks the installation against local pins. The interpreter, service
  code, operator and host remain trusted.

Provision Service.initialize once with an absent private state directory at
`/var/lib/release-observer` and an independent current checkpoint. Both
entry points use the same nonblocking lock and observation history. Preserve
the directory through restarts. A crash during a state update may require
supervised reconciliation. Set the `uncertain` marker before using any restored
copy. Missing or inconsistent history requires supervised reconstruction with
current evidence, retaining holds and denials. A self-consistent whole-host
rollback cannot be detected by a second file on that host.

The local_peer fixture launches a fixed child with private OS pipes. Its
installer, public object directory and synthetic clock are test-driver inputs
outside the challenge. This tests separate processes and request framing.
It does not exercise an SSH server or prove administrative independence.
