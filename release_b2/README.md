# Release Witness operator adapters

Start with the [attended operations runbook](OPERATIONS.md). Keep this directory
out of public readers and observer installations.

## Private B2 history

`history.py` connects the numbered publisher in `release_lab` to Backblaze B2
Native API v4. Only private recovery evidence goes through this adapter.
The public store, Git host, DNS and observer in these tests remain synthetic.
Keep this module out of reader kits. Never run unreviewed checkout code with
account administration or signing authority.

## Custody

Use a dedicated private bucket with all versions retained. One operator
administers it independently of the website, builds and routine release jobs.
Keep administrative access interactive. A second bucket under the same
administrator does not protect against account loss or deliberate suppression.

For one project and generation, let the root be `quince/g1/` in this example.
Use the exact bucket ID and enforce the trailing slash on directory prefixes.

| Authority | Prefix | Capabilities |
| --- | --- | --- |
| One-time setup | `quince/g1/initialized` | `writeFiles` |
| Private reader | `quince/g1/` | `listFiles`, `readFiles` |
| Routine writer | `quince/g1/history/` | `writeFiles` |
| Emergency writer | `quince/g1/emergency/` | `writeFiles` |

B2 prefixes are starts-with restrictions. Revoke setup access after recording
the initialization file ID. A writer can hide versions in its own prefix.
History reconciliation checks all versions, including hide markers. The
emergency check stops on any entry. Neither writer should have access to the
other writer's grant. Public uploaders and observers need no private access.

## Interface

Provision the canonical initialization record for the reviewed scope using
the bucket ID as the history identity. Retain the bucket ID, scope and
initialization file ID independently of listings and publisher backups.
The adapter reads that immutable version by ID on every identity check.
Hiding its name does not revoke the pin.

Pass in-memory results of B2 v4 authorization to `open_history` separately
for each role. The adapter does not look up credentials, refresh grants,
follow redirects, provision buckets or automatically retry writes. The caller
must authenticate the grants and supply the correct independent pins. Never
print authorization responses. Pass the routine history to
`NumberedPublication`. For `NumberedStop`, use `EmergencyRecorder` with a
callback that opens the emergency history and raises `HistoryError` or
`OSError` on setup failure. This lets withdrawal proceed with an explicit
warning if private recording fails. Bound the callback separately. The socket
timeout is per operation, not an overall withdrawal deadline.

For one sequential renewal, wrap the publisher call in
`with archive.store.reuse_reads():`, where `archive` is the history returned
by `open_history` for that publisher. Only downloads reuse an HTTPS connection.
Each listing opens a fresh connection because the previous one may have
closed while the reader downloaded a page. Each comparison still lists versions and
downloads their contents. A server can close a connection at any time.
Read errors still interrupt the operation. Upload tickets and uploads always
use fresh connections, even when the reader and writer share an API host.
Do not share the context between concurrent operations or keep it open
between renewals.

In a synthetic rehearsal one process may play all actors. Confirm actual
custody and recovery paths separately before using real authority. A retained
conflict can stop work. Matching storage alone cannot clear an incident.

## Offline verification

Use the environment described in [the lab instructions](../release_lab/README.md).
Run from the repository root with no credentials or network access.

```sh
python -B -m unittest release_b2.test_history
```

The tests replace HTTPS connections and exercise the publisher's release,
renewal and restart paths. Live testing requires separate approval. For a new
or materially changed deployment, measure the full comparison with realistic
history before authorizing that deployment.
