# Installed reader

Start with the [user guide](../VERIFYING.md) and confirm the independent
[installation address](https://verify.josephhall.org/check_tor/) outside GitHub.

The [reader command](reader_cli.py) combines first enrollment, authenticated
kit upgrades and verification of a selected version. The installed model
supports both ordinary legacy releases and history-covered releases described
in [BOLT.md](BOLT.md). A reader still needs an independently authenticated
controller and current independent installation page; this document describes
the implementation and synthetic exercises, not a public command sequence.

The **controller** is the separately authenticated application a person first
downloads. The **kit** is the signed, measured archive it authenticates. The
**installed checker** is the selected code the controller runs from that kit.
**Reader state** retains policy, incident and kit knowledge between operations.
The sequence is: authenticate the controller from an independent introduction,
authenticate the kit, then verify a selected release in a new checkout. The
bootstrap enforces interpreter requirements before normal argument handling;
the installed checker performs the final incident and deadline checks.

| Operation | Purpose | Does not do |
| --- | --- | --- |
| `first` | Enrolls once, then attempts the selected checkout. An enrolled reader retains its history even if the fetch fails. | Replace an existing enrollment or guarantee a successful checkout. |
| `upgrade` | Authenticates and selects an authorized measured kit. | Replace the downloaded controller, clear a withdrawal or verify a checkout. |
| `verify` | Checks one selected release in a new detached checkout. | Run the checkout or decide it is the newest safe version. |
| supervised recovery | Reconstructs known-loss or disputed state from an independent checkpoint. | Act as public first use or discard retained denials. |

## Prepare the independent introduction

Build on the target platform with its matching regular CPython. Use reviewed
sources and the [verified kit](KITS.md) returned by `kits.verify_archive`.
Prepare `Trust` and `PublicIntroduction` from separately reviewed values
as described below. Check both resolver URLs explicitly. The default pair
is for offline tests. In a trusted packaging environment use

```python
from release_lab.reader_cli import build

sha384 = build("reader.pyz", verified, trust, introduction)
```

This produces one Python application per platform and Python minor version.
It contains the bootstrap controller, dependencies, profile, root and pins.
Both SSH and, for history-capable kits, Git Bolt come from the selected
authenticated kit. For a history-capable generation set `Trust.coverage` to the independent tuple of
legacy hashes, `Trust.activation` to the first mandatory revision in this
generation, and the introduction to the current revision, kit and exact pins.
The builder embeds the introduction for upgrades too. For a v3 replacement
starting at R1 set the activation floor to one and retain the legacy hashes.
Keep signer material out of every input. Review the final bytes and record
the printed or returned digest independently before distributing the file.

For each supported runtime, the independent page must supply the project,
first covered version, direct reader file URL, full SHA-384 of that exact
file, prerequisites, first, repeat and upgrade commands, expected result and recovery
contact. Bind the digest to the reader file, not the kit it later fetches.
Do not source these instructions from the repository being verified.
Update the page when the reader or its pins change. Weekly approvals alone
do not require new readers.

The public controller and installed child use direct HTTPS for metadata,
kit retrieval, both DNS resolvers and the stop notice. Git fetches only
the requested tag into a temporary bare repository from the pinned origin.
No redirects, user Git configuration, credential prompts or submodule
fetches are required. The installed checker performs the final incident and
deadline checks before exposing the checkout. The command never runs it.
Use `verify` after enrollment, even when fetching the tag failed. Preserve
the reader state for supervised recovery if enrollment is uncertain.
For `authenticated kit update required`, reauthenticate the controller
against the current independent page and run `python3.15 -ISB ./reader.pyz upgrade`
with the matching interpreter. For an installed v2 kit the updated controller
authenticates the existing slot and performs the upgrade directly under the
same locks and incident checks. At the introduced kit revision the
controller checks the measured checker fingerprint before selection,
including on restart. A mismatch stops the upgrade. Verify the controller
against the independent page and preserve the existing reader state.
An older child cannot interpret the history-capable policy. Subsequent
upgrades use the authenticated installed checker. The command reports the
active kit revision without
fetching a Git tag or replacing the controller. Repeat `verify` for the release.
Supervised recovery remains separate.

## Offline command rehearsal

Run `python -B -m unittest -v release_lab.test_reader_cli` with
`LAB_KIT_INPUTS` pointing to a measured plan whose checker includes the
current controller. For the migration test, also set the SSH, Bolt and
legacy checker inputs listed in [the integrated rehearsal](INTEGRATED.md#reproduce).
The fixture uses a disposable signed tag, a separate
`rehearsal-site` directory and a temporary home. Only the builder selects
rehearsal mode. Its result is marked `TEST ONLY` and uses separate state.
The fixture tests local HTTPS exchanges and a local object database.
It raises the required kit revision, withholds and restores the download,
repeats the upgrade and checks that a remembered withdrawal still blocks it.
It cannot establish public reachability, discovery or provider behavior.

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
before it delivers a checkout. Complete enrollment within ten minutes and before
the earliest signed deadline. An interrupted enrollment may leave a slot
that requires recovery. A later checkout failure after `Enrolled` calls for
returning-reader instructions with the same state. No operator reply or independent current policy is required.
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
Oversized histories require a supervised checkpoint. In the offline exercise the supplied Git
repository is a disposable untrusted mirror. The caller associates it with
the independently pinned origin. The client verifies exact contents and
signature without establishing a network connection to that origin.
