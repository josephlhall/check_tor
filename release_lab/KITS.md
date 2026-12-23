# Offline executable verifier kits

This document describes both an offline assembly exercise and the evidence
needed to package a deployed kit. They are not interchangeable: Candidate 02
uses synthetic inputs, while a deployment must select and measure its exact
runtime members, instructions, notices and embedded reader inputs.

For example, both December 23 Kit 2 checker ZIPs contained 70 Python
sources, including 32 test modules, and no repository Markdown. The five
reader applications included those same Python bytes. Those are historical
observations. Compare each new checker against its reviewed source list,
then compare every packaged reader's Python members with its checker.
Measure `instructions.txt`, dependency notices, provenance and the embedded
trust and introduction separately. A changed bootstrapping application
alone cannot replace the code in a signed kit.

Candidate 02 uses the existing signed `kit-v1` grant, flat archive and
`files-v1` manifest. [Kit assembly and verification](kits.py) have no provider
client or runtime acquisition step. The inert packages created by
`records.Authority.grant` remain available for record and protocol tests.

## Build from independently measured inputs

Use a trusted local copy of the packaging code and the offline Python
environment in [the lab instructions](README.md). Prepare the following files
outside the repository in a private directory.

- **Checker.** A ZIP containing an explicit, reviewed member list from
  `release_lab/`. `git archive ... release_lab` is a useful broad review input,
  not proof that it is the runtime inventory: it can include Markdown and
  other non-runtime files. Authenticate the full commit, review both the
  selected member list and resulting archive, then measure the exact ZIP.
  Keep any signer or operational data out of the ZIP.
- **SSH helper.** The approved OpenSSH 10.6p2 `ssh-keygen` build for the target.
  Debian 12 uses a Debian 12-compatible binary. Keep the host's SSH installation
  unchanged. Retain the build's source, toolchain, runtime linkage, independent
  binary digest and accompanying OpenSSH license notices.
- **Instructions.** Plain text that identifies the offline synthetic exercise
  and includes the project and SSH notices. Instructions in the archive are
  available only after authentication. The project uses CC0-1.0.
- **Dependencies.** Supply one ZIP or wheel per component. Preserve each
  distribution's metadata and license files, including bundled native library
  notices. Use the versions in [requirements.txt](requirements.txt). For Linux,
  use the tested `cryptography` CPython 3.11 stable-ABI Linux x86-64 wheel
  compatible with glibc 2.36, the four matching `cffi` x86-64 wheels, and the
  four pure Python distributions. For Darwin, supply previously measured
  arm64 libraries for the applicable runtime. A component ZIP with the
  installed layout is supported when its source bytes and projection are
  independently measured. This layout accepts ordinary importable paths
  and rejects wheel install scripts, arbitrary data destinations and unsafe
  archive paths.

Prepare a local JSON plan with `platform`, `revision` and `inputs`. Each
key in `inputs` identifies a file. Its value contains an absolute `path`,
expected full lowercase `sha384`, `provenance` and `license`. Record the
expected hashes outside the checkout and authenticate them before handing the
plan to the builder. A fresh hash of bytes from an untrusted source cannot
establish their provenance. The builder checks the supplied hashes and includes
the resulting inventory as `dep-provenance`, without recording local paths.

| Platform | Required Python variant components | Other components |
| --- | --- | --- |
| `darwin-arm64` | `dep-cffi-cp315` | `checker`, `ssh`, `instructions.txt`, `dep-cryptography`, `dep-pycparser`, `dep-securesystemslib`, `dep-tuf`, `dep-urllib3` |
| `linux-x86_64` | `dep-cffi-cp311`, `dep-cffi-cp312`, `dep-cffi-cp313`, `dep-cffi-cp314` | Same names, with Linux-compatible input bytes |

Run this command in the trusted build environment.

```sh
python -B -m release_lab.kits assemble kit-plan.json profile.json root.json kit.tar
```

The command prints the unsigned asset row. The issuer independently checks its
archive and manifest hashes and signs the grant with both kit-role keys. The
reader receives the grant, the archive, the profile and the initial TUF root
as separate inputs. Keep grant creation and signer custody outside this
builder. `release_lab.test_kits.fixture_package` is a synthetic test helper
that uses a disposable fixture authority.

## Additional inputs for history verification

The base plan above is also the legacy layout. For a history-capable kit
add **both** `dep-coverage` and `dep-bolt` to the measured inputs. The first
is the canonical [frozen legacy list](BOLT.md#what-makes-a-companion-mandatory).
The second is the bare executable for this platform. Include the reviewed
`release_lab/bolt.py` in the checker. Include the Git Bolt and both dependency
license notices in `instructions.txt`. Retain full SHA-384 measurements,
provenance and license fields for both inputs. Never substitute an executable
from the user's PATH, Git installation, checkout or release host.

The offline kit authority signs the same grant and manifest measurements.
The installed process receives the remeasured tools by absolute path under a
private home. The controller archive excludes both executables. The operator
separately pins the local executable in `Site.bolt_sha384` and passes its
absolute path as `bolt_tool`. A kit revision number alone indicates no
particular capabilities.

### Build and independently qualify Git Bolt

The disposable trial used [Git Bolt 6.1.0 source](https://github.com/servil-software-factory/git-bolt/tree/a0e48ca07e2f36365f30993f47318be90508fc1b)
and the [crates.io index](https://index.crates.io/gi/t-/git-bolt).
Retain the following identifiers with reviewed inputs.

- Git commit `a0e48ca07e2f36365f30993f47318be90508fc1b`.
- Registry version `6.1.0+b3-0sw1zek7hkaekwrbybmd0cvm8nggrhe80b2zr7ydnhdmsw64njbh`.
- Crate SHA-256 `5d338a44b0a19d746324aaf37c5bdde98eef018ff22847b880e99b5d9c66b75e`.

Verify the full source revision, registry checksum and packaged VCS revision
through independently authenticated channels. Compare the source tree,
original Cargo manifest and lockfile. Review build scripts, toolchain,
dependencies and licensing. Verify the locked registry archives for
`blake3-servil-core` and `blake3-servil-version` against their SHA-256 pins
and vendor them in isolation. Use a separately authenticated Rust toolchain.
Two matching builds cannot establish that shared inputs are trustworthy.

Build each source independently in an empty target directory with
`cargo build --frozen --release`, offline, using the same compiler and
path remapping. The trial used Rust 1.98.0, native Apple silicon with
`CARGO_PROFILE_RELEASE_STRIP=none`, and a Debian 12 x86-64 build environment
under emulation with the upstream release profile. Compare the binaries
byte for byte on each platform. Check runtime linkage and exercise upstream
vectors and checkout behavior with
`cargo nextest run --frozen --release --test vectors --test checkout`.
The trial used Nextest 0.9.152 and passed all 18 tests on both platforms.
The toolchain and test runner are build inputs only.

| Trial executable | SHA-384 of both builds |
| --- | --- |
| macOS arm64 | `b01d5474e5f271a590fd5b50cce65979d8dc7742c4f142ba133b822a99d560ccb5e21b11c24f6d68ca41398f2af3814d` |
| Linux x86-64 | `c255a01ede79327f559515c77f666d1110248864467e8f54181d39e3ae4c7c6e05d51842d747c711c2dad8b57215080b` |

These identify disposable trials. Establish new independent pins for any
distribution. Run the [full qualification](INTEGRATED.md) with the measured
tools, including native Debian 12 x86-64. Recheck all of this before accepting
a new build, version or profile. Preserve old profile verification and old
evidence through any future change.

## Authenticate the first executable

Use a recognized independent peer for first use. Obtain the current project,
platform, minimum kit revision, complete profile SHA-384 and complete archive
SHA-384 through that channel. Authenticate the code and dependency environment
for the first step separately. Before invoking an unfamiliar verifier, compare
its complete code artifact digest with the digest supplied by the recognized
peer using a tool the reader already trusts. Stop if the code, environment or
current introduction cannot be authenticated. A downloaded shell command,
installer, checkout, or zipapp never supplies that first step.

From an independently authenticated release lab and matching offline Python
dependencies, run the verification command below. Set `reviewed_source` to
the authenticated source directory containing `release_lab`, `reviewed_site`
to the independently authenticated dependency directory, and use an absolute
path for `trusted_python`. The two directories are explicit so the command
can disable ambient packages during the first step as well.

```sh
"$trusted_python" -ISB -c '
import runpy, sys
source, packages, *args = sys.argv[1:]
sys.path[:0] = [source, packages]
sys.argv[:] = ["release_lab.kits", *args]
runpy.run_module("release_lab.kits", run_name="__main__")
' "$reviewed_source" "$reviewed_site" verify kit.tar profile.json root.json grant.json \
  --project "$project" --platform "$platform" --minimum-kit "$minimum_kit" \
  --authority-sha384 "$profile_sha384" --archive-sha384 "$archive_sha384"
```

The first step reads the archive into bounded memory, matches its independent
digest before parsing, authenticates the pinned authority and both grant
signatures, and checks the exact manifest, selected platform and minimum
revision before inspecting ZIP paths. No kit process has started. If
verification succeeds, the same command can add `--install NEW_PRIVATE_SLOT`
to install the verified bytes into a new slot. Keep the slot and its parent
under the reader's exclusive control. The Python API can pass the returned
`VerifiedKit` directly to `install` and `run_installed`. Keep the authenticated
inputs available for verification on each later launch. Supply absolute paths
to a checker entry point when needed, since it starts in a fresh private
working directory.

The installed process uses isolated CPython with regular, non-debug,
non-free-threaded ABI and a trusted system standard library. Linux needs
glibc 2.36 or later and the package's compatible shared-library prerequisites.
History verification requires Git 2.36 or newer for `cat-file --batch-command`.
The checker expects system Git at `/usr/bin/git`, a named OS user, a private
executable filesystem and working host timezone data. It selects the exact
Python ABI locally and loads only the matching packaged dependency variant.
The runner compares the installed tree against the verified inputs on every
launch and supplies its bundled SSH helper explicitly.

These checks authenticate executable bytes against the introduction. Freshness
still depends on independently obtaining the current introduction and enforcing
the reader's current authenticated policy and incident checks. A completely
replayed introduction can still match old signed bytes on a clean reader.
Use the [installed reader](INSTALLED-READER.md) for public first use.
Known loss, restoration or suspicion requires supervised recovery.

## Test evidence

Run the focused tests with `python -B -m unittest release_lab.test_kits`.
A real installed-child control requires `LAB_KIT_INPUTS` set to a locally
approved, independently measured plan for the host. It starts two isolated child
processes and tests a valid hybrid signature and denial for an unauthorized
hybrid signer in disposable Git repositories. Run the broader two-project
Candidate 02 rehearsal from an installed slot using the
`release_lab.rehearsal` entry point. Use a disconnected test host or a local
network-disabled container for the platform exercise. No package manager runs
during installation or later launch.

The implemented kits ran both hybrid controls and C01–C22 for both synthetic
projects on macOS 27.2.1 arm64 with CPython 3.15.3 and on a network-disabled
Debian 12 x86-64 container under emulation with CPython 3.11.18 and Git 2.39.5.
The four Linux selector branches ran with synthetic ABI probes. The earlier
four-distribution experiment in
[#99](https://github.com/josephlhall/check_tor/issues/99) exercised CPython
3.11–3.14 using its own archive and launcher. The subsequent
[reader qualification](https://github.com/josephlhall/check_tor/issues/100)
covered five runtimes, including native Debian 12 offline and emulated Linux
hosted checks. See [commissioning](../RELEASING.md#authorize-the-candidate)
for the remaining native and exact-candidate checks.
