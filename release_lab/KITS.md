# Offline executable verifier kits

Candidate 02 uses the existing signed `kit-v1` grant, flat archive and
`files-v1` manifest. [Kit assembly and verification](kits.py) have no provider
client or runtime acquisition step. The inert packages created by
`records.Authority.grant` remain available for record and protocol tests.

## Build from independently measured inputs

Use a trusted local copy of the packaging code and the offline Python
environment in [the lab instructions](README.md). Prepare the following files
outside the repository in a private directory.

- **Checker.** A ZIP containing the reviewed `release_lab/` code, for example
  `git archive --format=zip --output=checker.zip REVIEWED_COMMIT release_lab`.
  Authenticate the full commit and review the resulting archive and code
  before measuring it. Keep any signer or operational data out of the ZIP.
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
