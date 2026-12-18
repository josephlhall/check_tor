# Installed reader

This is an offline Candidate 02 rehearsal with synthetic peers and
disposable Git repositories. The trusted controller is
[`InstalledReader`](installed_reader.py). Provider authentication, human
discovery and the final instructions for actual readers remain separate
qualification work.

## Public first use

Prepare the trusted offline Python environment and verifier measurements using
[the kit procedure](KITS.md). Provide the project, full profile digest, exact
Git, metadata, stop and kit origins, and resolver endpoints through the
recognized independent source.

For a genuinely new reader, call `InstalledReader.enroll_public` with a
`PublicIntroduction` from that same independent source. It pins minimum
policy and kit revisions, the exact file-ID URL and full SHA-384 digests of
the archive and checker. Verify these pins against authenticated metadata and
the downloaded bytes before running the checker. Reject a substituted kit
even when the advertised digest matches it. Renewing the same kit requires
no introduction change. Refresh the introduction independently when pins
change or the starting revision falls too far behind bounded discovery.

The controller freezes the observed policy and deadline for this attempt.
The installed child checks them again and rechecks policy and incidents
before activation. Finish within ten minutes and before the earliest signed
deadline. No operator reply or independent current policy is required.
A missing successor can conceal a newer denial. Given an accurate clock,
intact signing authority and no further approvals, an old authorization
can be accepted for at most 216 hours from approval. This limit does not
expire the executable or undo an installation. The publication gate still
requires independent confirmation.

A retry may reuse authenticated metadata cached for the same authority
during preflight. Surviving kit slots, supervised exchange records,
metadata from another authority or unresolved incidents from another
authority rule out public first use. If the final guard refuses normally,
the reader removes the new unselected slot so the attempt can be retried.
An abrupt interruption can leave the slot and require supervised recovery.

## Supervised enrollment and recovery

The supervised comparison path (`enroll`) and recovery (`recover`) require
an independently current `Checkpoint`. It binds the exact policy revision,
digest and deadline as well as the kit pins. A genuine obsolete checkpoint
cannot establish freshness. The fixture uses a private pipe and a fresh
single-use challenge to model the recognized peer. It does not authenticate
a real person. Never retry a failed recovery as public first use.

If a loss or restoration is known, mark it in the reader and obtain an
independent reconstruction including verified policy and TUF floors.
A suspected checker requires independent executable verification. A suspected
kit-signing pair requires a separately authorized replacement kit authority.
For generation replacement supply every adjacent signed recovery transition and
the required archived decisions. Archived predecessors may be expired. A
replacement must present a current signed decision and fresh incident evidence.
The reader retains authenticated denials and retired generations. A signed
recovery transition can identify one disputed local policy by its digest.
Only a reader with that exact local policy can use the exception. It keeps
the disputed digest alongside the genuine archive digest.

If the installed child exits during recovery, check the reader under the
independently confirmed replacement authority. Before state commits, recovery
requires a fresh supervision exchange. After state commits, the replacement
can verify a checkout and a recovery request from the former authority is stale.
A damaged retained kit requires independent recovery. The verified replacement
files go into a separate slot and the damaged files remain outside selection.

## Normal use

The original reader state holds the selected archive members under its
generation. On each operation the controller reauthenticates the exact
retained kit against its signed grant, populates a private runtime directory
and runs the approved installed code with isolated Python and bundled SSH.
The installed child reads numbered policy and independent incident evidence,
then uses the controlled Git path to verify the selected version's exact tag,
hybrid signer, direct commit and clean detached checkout. It never runs
the checkout's files. A policy may authorize a compatible kit upgrade or
repair the exact file ID. Repeat verification uses the locally retained
verified kit. A learned stop still refuses when the public notice disappears.

Run the installed-process controls with an independently measured
`LAB_KIT_INPUTS` plan for this host, including the installed reader module in
the checker ZIP.

```sh
python -B -m unittest -v release_lab.test_installed_reader
```

Local object files model the public B2 store, DNS and published stop notice.
The fixture runs the transport's exact endpoint, file ID, response and signature
checks without an external network. Git verification, fresh child processes and
on-disk state are real. The interruption controls terminate the child after
staging, before and after moving the kit into place, and after recording the
selection. Checkout remains blocked by the new minimum until selection
commits. A restarted upgrade can complete from the retained, reverified kit
files when the current decision still authorizes them.

A reader given a complete undetected rollback of its state
and public view can still accept the older view while its signed approval is
valid. Supervised recovery still requires a current independent checkpoint even
when public enrollment is available.

The local supervision pipe carries up to 40 MiB of canonical JSON for the
entire request, including up to 16 transitions and any additional archive
history. Each public record remains subject to its own smaller limit.
Oversized histories require a supervised checkpoint. A supplied Git
repository is a disposable untrusted mirror. The caller associates it with
the independently pinned origin. The client verifies exact contents and
signature without establishing a network connection to that origin.
