# Git Bolt source-commitment study (historical)

[Study #93](https://github.com/josephlhall/check_tor/issues/93) · 21 December 2026 · [check_tor v1.12.0](https://github.com/josephlhall/check_tor/releases/tag/v1.12.0)

**Historical decision.** On 21 December 2026, this study compared a SHA-256
snapshot of tracked files with a Git Bolt 5.1.0 digest of the history leading
to v1.12.0. It led to the separately authenticated companion design now
specified in [BOLT.md](BOLT.md). Git Bolt 6.0 introduced the current `b31`
format and 6.1.0 added checkout comparison. The study did not add a commitment
to `v1.12.0`, and its measurements are not a current reader result.

The evaluation recommended deferring adoption until the project needed ancestry verification. The maintainer chose to pursue that capability in [#93](https://github.com/josephlhall/check_tor/issues/93). A source snapshot alone cannot distinguish different histories that produce identical files. Git Bolt worked on the unstamped GitHub merge without hooks or history changes.

**v1.12.0 has no signed Bolt or snapshot commitment.** The values below are
retrospective measurements. Git Bolt 6.1.0 and strict checkout qualification
are documented separately in [BOLT.md](BOLT.md) and [KITS.md](KITS.md). For
installation, follow the [reader guide](../VERIFYING.md).

## What changes for a reader?

Imagine two histories. One contains an earlier edit that the other never had. Their final files, names and modes agree.

| Check | What a trusted expectation binds | Result for these histories |
| --- | --- | --- |
| Current Release Witness | Project, version, approved hybrid signer, exact signed tag, direct Git commit and time-limited approval | Different ordinary commit IDs already distinguish them. Changing the approved commit fails the existing check. |
| Add a SHA-256 snapshot | Tracked paths, entry types, modes and bytes independently of Git's object IDs | Same snapshot, as intended. |
| Add Git Bolt's BLAKE3 commit digest | Canonical tree, selected commit metadata, message and ordered ancestry back to the roots | Different digests, even with the same final tree. |

The additional assurance is an **independent representation** of the source or history. Git here uses SHA-1 object IDs. Finding two inputs with a common digest and replacing a particular previously approved input are distinct problems. All changed objects in this study had different ordinary IDs. We did not demonstrate replacement under an unchanged Git ID.

The maintainer and the reader must calculate the same representation over the same objects. If the maintainer initially approves the wrong input, both extra checks can succeed. In a disposable test, authorizing a changed history with its own fresh commitment passed. Neither method establishes who actually wrote a commit or whether it received review. Bolt excludes signature headers such as `gpgsig` from its commit calculation. Keep the separate checks of signer, release identity, expiration and withdrawal.

## Reproduce the release comparison

Use two separate full public clones without local alternates. Use trusted tools in isolation with no credentials, network access during calculation, hooks, replacement objects or lazy fetching. The experiment used bare clones, separate temporary homes for the platforms and no checkout code. Set `GIT_NO_REPLACE_OBJECTS=1` and `GIT_NO_LAZY_FETCH=1`. Disable transport during local checks. Use a separately obtained Git Bolt 5.1.0 executable on the test PATH. No `enable` or stamping step is required.

```sh
commit=3f19c22a26a69f374f6e0341e7797ae727606f24
git rev-parse refs/tags/v1.12.0 'refs/tags/v1.12.0^{}'
git fsck --strict --no-reflogs --no-dangling
git rev-list --count "$commit"
git bolt id "$commit" --tree
git bolt id "$commit" --commit
```

Compare with the following measurements. Supply the value from the first clone as a fixed expectation in the second. Copying the output from the very object under test into its own verification command would only test internal consistency.

| Value | Result |
| --- | --- |
| Annotated tag | `ce5ff763390f2b7970168c3f78a5f8c4f73ef229` |
| Direct commit | `3f19c22a26a69f374f6e0341e7797ae727606f24` |
| Git tree | `4128eab04f4f1a1b3e42b88c4b2a06fd6a98a702` |
| Experimental SHA-256 snapshot | `178684baecac9d38046a7ff414ce0d145a8d8a39f0380c949a9e78b47ec70308` |
| Bolt tree | `5kvzvrpa25zng535rwp1k3zh3gbr750d6k4e3sc0x4gfhmed8xk0` |
| Bolt commit | `aspe16hw9md3mt29653a0npfzvwwmqn1t822n8z7a4vngf12xp30` |

```sh
expected=aspe16hw9md3mt29653a0npfzvwwmqn1t822n8z7a4vngf12xp30
git bolt verify history "$commit" --expect "$expected" --no-shallow --json
```

For this merge, require exit 0, the exact expected commit and `b3`, profile `git-bolt-blake3-v3`, and `ancestry.kind` equal to `complete_to_roots`. All 227 commits were plain. The reported `status: absent` means the commit had no embedded stamp. It occurred both with and without a matching explicit expectation. Substituting the tree digest for the expected commit digest gave exit 2. Adding `--strict` or `--strict-v3` gave exit 1 because this target was unstamped.

### How much history must be available?

The tag signature by itself verified in all six repositories. The [existing checkout verifier](gitpath.py) also imports the objects into isolation and runs strict Git consistency checks. Only the two full clones passed that entire step. This was an offline replay of the approved Git inputs. It did not refresh the live policy or enroll a reader.

| Local objects | Existing checkout | SHA-256 snapshot and Bolt tree, each alone | Bolt history with fixed expectation |
| --- | --- | --- | --- |
| Two full clones | Both passed | Both matched | Matched |
| Depth one | Refused | Matched | Refused |
| Blobless, 644 blobs missing | Refused | Refused | Refused |
| Blobless plus all tip blobs, 489 older blobs missing | Refused | Matched | Refused |
| Full graph missing the release README blob, no promisor | Refused | Refused | Refused |

Recreate the first two restricted forms with `--depth=1` or `--filter=blob:none` at the tag from a filter-capable source. For the tip-only variant, import just the blobs enumerated by `git ls-tree -rz "$commit"`. For the last variant, pack all objects reachable from the tag except the one named by `$commit:README.md` into a new bare repository. Check missing counts with `git rev-list --objects --missing=print "$commit"`. A server that ignores a filter can accidentally turn a partial-clone test into a full-clone pass.

Plain `verify history` without an expectation or `--no-shallow` returned **exit 0** on the shallow clone with `shallow_boundary` and a null digest. Do not equate that result with history verification. Full packs were about 1,296 KiB each versus 661 KiB at depth one. The existing reader already retrieved full history here, so Bolt required no additional history transfer for this release.

### Experimental source encoding

The prototype consumed Git objects directly. A Git archive can omit paths through `export-ignore` or include commit-specific metadata. A checkout can normalize names or transform bytes.

1. Start SHA-256 with ASCII `ct-source-v1` and one NUL byte.
2. Enumerate every tracked entry below the root, including subdirectories. Sort by unsigned bytes of the complete slash-separated path. No leading or trailing slash, Unicode conversion or case folding. Reject duplicate paths, empty components, `.`, `..`, unsupported types and missing objects.
3. For each entry append its six ASCII mode digits, path length, path bytes, payload length and payload bytes, in that order. Both lengths are unsigned 64-bit big-endian byte counts. Stop at the end of the last record.
4. Directories (`040000`) have zero payload bytes. Files (`100644`, `100755`) contain exact blob bytes. Symlinks (`120000`) contain target bytes without dereferencing. Refuse gitlinks (`160000`). The release contains none. A synthetic gitlink was reported by Bolt as one legacy SHA-1 link and zero verified submodules.

One calculation used NUL-delimited `git ls-tree -rzt --full-tree` with `git cat-file --batch`. A second walked raw trees and read each blob separately. Both yielded 165 entries including ten directories, with 2,000,178 payload bytes. The primary calculation took about 30 lines of Python for small trusted fixtures. Production would need resource bounds, a maintained encoding specification, test vectors and upgrade rules.

For a small comparison fixture, use mode 100644 for `file` containing `hello` and LF, a 120000 symlink named `link` pointing to `file`, and a 100644 file with path bytes `6e 0a 65 77 09 ff` and payload `00 01`. Expected snapshot SHA-256 is `f30ea2e4ea43a444374409e2105f9aa40e64f3105d617c9e1e10605af9b30bd3`. The non-UTF-8 path hashed consistently but failed the macOS clean checkout check. Separate newline and tab controls passed. Keep checkout verification.

With the original expectations fixed, changing bytes, executable mode or symlink target changed both source and history digests. Changing only ancestry, commit message or parent order changed the commit digest while both tree calculations stayed equal. Use two different root commits followed by the same final tree, then compare two merges with opposite parent orders. Keep authors and times fixed.

## How could the expectation travel?

- **Signed annotation.** Keep the ordinary SemVer name. In six disposable hybrid-signed tags, Git verified every signature. Bolt's `verify tag` accepted the correct `Bolt-Tree: b3:…` and `Bolt-Commit: b3:…` pair. Wrong tree or commit failed with exit 2. Missing, duplicate or malformed trailers failed with exit 1. This route needs no extra download. However, the v1.12.0 reader requires signature armor immediately after `Release <project> <version>` and refused the extended tag. Adding trailers requires an authenticated reader and kit transition, support for historic tags and an explicit rule defining when the new fields become mandatory.
- **Separate authenticated statement (selected).** In the disposable test, a hybrid-signed record bound the repository, project, version, tag object, direct commit, schema, algorithm and experimental SHA-256 snapshot digest. The original tag still verified. Changing the record's version invalidated its signature. We tested Bolt's history digest separately. The future feature must bring those two steps together and authenticate the expected Bolt profile, encoding and commit digest before relying on them.

The experimental parser verified the hybrid signature before consuming fields. It rejected twelve signed variations covering wrong scope, unknown algorithms or profiles, malformed, missing, duplicated, ambiguous and unexpected fields. A validly signed wrong expectation failed the corresponding recomputation. A matching digest supplied alongside changed content cannot replace the signed expectation. A plain tag still verified without Bolt. Report additional assurance only when the required tool, authenticated expectation and complete comparison all succeed.

## Cost, portability and decision

| Median local time over ten observations per platform | Experimental snapshot | Bolt history with expectation |
| --- | ---: | ---: |
| Apple silicon, Git 2.54.0, Python 3.15.3 | 24 ms | 62 ms |
| Emulated x86-64 Debian 12, Git 2.39.5, Python 3.11.18 | 68 ms | 129 ms |

Five repeats per full clone used locally available objects. Timings include subprocesses and the macOS sandbox launcher for Bolt. They exclude downloads, enrollment and the rest of Release Witness. These small warm runs do not predict native Linux latency or scaling. The Bolt executable was 3,855,328 bytes on macOS and 5,199,528 bytes on Linux. No hooks, administrator installation or system SSH changes were needed. Mismatch diagnostics saved object evidence under the isolated home. Plan for its privacy and retention.

The [5.1.0 release](https://github.com/servil-software-factory/git-bolt/releases/tag/v5.1.0%2Bb3-419p3zgycyk9zka1c2k0vrafaxp3hwsryavse6wvcs2wgnctrv40) binaries matched GitHub asset digests and accompanying SHA-256 files. Those share a distribution channel. Production would need a separately trusted build and a maintenance plan. Upstream publishes [quality and AI review records](https://github.com/servil-software-factory/git-bolt/blob/009f5d00581a726748447e27a5edd40b3703c170/QUALITY.md). This study did not establish an independent human audit of the shipped tools.

On macOS, 5.0 and 5.1 agreed. Version 4.0 emitted `blake3` with 64 lowercase hex characters. Version 5.1 accepted that legacy expectation, while 4.0 rejected the newer 52-character `b3` format. Pin the [profile and encoding](https://github.com/servil-software-factory/git-bolt/blob/009f5d00581a726748447e27a5edd40b3703c170/SPEC-v3.md) as well as the verifier. Agreement on this unstamped graph does not establish compatibility for every history.

## Before introducing the feature

The main cost is maintaining another verifier and a separate record that the publisher and reader must authenticate, distribute and retain. Define how readers learn which releases have a commitment, so a missing record cannot silently downgrade a required check. Preserve ordinary verification for earlier releases. Report verified history only after checking the authenticated expectation and complete ancestry.

Require supported builds, reproducible cross-version tests and a reader migration plan before deployment. Reassess the added value if the project moves to native Git SHA-256. That would change the underlying object identifiers without replacing approval, freshness, withdrawal or recovery.
