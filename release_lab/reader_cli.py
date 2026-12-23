"""Build and run an independently authenticated, platform-specific reader."""

import argparse
import os
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
from dataclasses import asdict
from pathlib import Path
from urllib.parse import urlsplit

from . import contract as c
from . import installed_reader as reader
from . import kits, records

# The independently supplied SHA-384 covers this entire zipapp, including
# the initial trust record. Native modules must be loaded from real files.
_MAIN = br"""import os, re, sys, tempfile, zipfile
from pathlib import Path
def refuse(reason, hint):
    sys.exit("REFUSED " + reason + "\n" + hint)
if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    refuse("run with -ISB", "Use the exact command and matching interpreter from the independently confirmed installation page. Keep the -ISB options.")
os.umask(0o077)
with tempfile.TemporaryDirectory() as tmp:
    with zipfile.ZipFile(sys.argv[0]) as z:
        expected = z.read("runtime").decode("ascii")
        actual = f"{sys.platform}-{os.uname().machine}-cp{sys.version_info.major}{sys.version_info.minor}"
        if actual != expected or sys.abiflags or sys.implementation.name != "cpython":
            refuse("unsupported kit runtime", "Compare your Python build and processor architecture with the current independent installation page.")
        # Match kits._runtime before importing any native dependency.
        if sys.platform == "linux":
            try:
                libc = os.confstr("CS_GNU_LIBC_VERSION")
            except (OSError, ValueError):
                libc = None
            match = re.fullmatch(r"glibc (\d+)\.(\d+)", libc or "")
            if not match or tuple(map(int, match.groups())) < (2, 36):
                refuse("unsupported kit libc", "Compare your Linux glibc version with the current independent installation page.")
        z.extractall(tmp)
    sys.path.insert(0, str(Path(tmp) / "python"))
    from release_lab.reader_cli import main
    main(Path(tmp))
"""


def build(output, verified, trust, introduction, *, rehearsal=False):
    """Bundle only reviewed public inputs. Authenticate the resulting file separately."""
    files = verified.files
    authority = reader.Authority(files["profile.json"], files["root.json"], trust)
    profile = authority.checked()
    c.require(kits.coverage_pins(files) == trust.coverage
              and introduction.minimum_revision >= trust.activation, "reader coverage pins")
    origins = (trust.git_origin, trust.metadata_origin, trust.stop_origin, trust.kit_origin,
               *trust.resolvers)
    c.require(all(urlsplit(url).hostname.endswith(".invalid") == rehearsal for url in origins)
              and profile["dns"].endswith(".invalid") == rehearsal, "reader source mode mismatch")
    _, raw = records.make_package(profile, authority.anchor, verified.revision, verified.platform,
                                  {k: v for k, v in files.items() if k != "manifest.json"})
    c.require(records.H(raw) == introduction.archive_sha384, "reader archive pin mismatch")
    c.integer(introduction.minimum_revision)
    c.integer(introduction.minimum_kit)
    c.require(verified.revision >= introduction.minimum_kit
              and records.H(files["checker"]) == introduction.checker_sha384,
              "reader introduction mismatch")
    platform, abi = kits._runtime()
    layout = kits._installed_files(verified)
    c.require(layout["python/release_lab/reader_cli.py"] == Path(__file__).read_bytes(),
              "controller differs from reviewed checker")
    pins = asdict(trust)
    if trust.coverage is not None:
        # Pin the revision of the actual introduced archive even if its grant
        # happens to allow earlier kits for previously enrolled readers.
        pins["introduction"] = dict(asdict(introduction), minimum_kit=verified.revision)
    config = dict(trust=pins, introduction=asdict(introduction), rehearsal=rehearsal)
    with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted(layout.items()):
            if name not in {"ssh", "git-bolt"}:  # Only run helpers from the selected kit.
                archive.writestr(name, data)
        for name in ("profile.json", "root.json"):
            archive.writestr(name, files[name])
        archive.writestr("introduction.json", c.encode(config))
        archive.writestr("runtime", f"{platform}-{abi}")
        archive.writestr("__main__.py", _MAIN)
    return records.H(Path(output).read_bytes())


def _fetch(folder, origin, version):
    """Fetch only the selected tag without a checkout or ambient Git configuration."""
    ref = "refs/tags/" + version
    env = dict(PATH="/usr/bin:/bin", HOME=str(folder), LC_ALL="C", GIT_CONFIG_NOSYSTEM="1",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_ALLOW_PROTOCOL="https", GIT_TERMINAL_PROMPT="0")
    for args in (["init", "--bare", "--template="],
                 ["fetch", "--no-tags", "--no-recurse-submodules", "--", origin, f"{ref}:{ref}"]):
        try:
            subprocess.run(["/usr/bin/git", "-c", "core.hooksPath=/dev/null",
                            "-c", "http.followRedirects=false", *args], cwd=folder, env=env,
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=90, check=True)
        except (OSError, subprocess.SubprocessError):
            raise ValueError("could not fetch the selected Git tag") from None


def _progress(message):
    """Give a person at a terminal accurate progress without changing automation output."""
    if sys.stderr.isatty():
        print(message, file=sys.stderr, flush=True)


def _hint(error):
    """Return recovery guidance only for conditions the reader has established."""
    hints = {
        "authenticated kit update required": (
            "Check the current reader against the independent installation page. Keep your reader "
            "history. Run upgrade, then retry verify with a new destination."),
        "existing reader requires independent recovery": (
            "If you recognize this enrollment and know it is intact, use the returning-reader "
            "instructions. Otherwise preserve the history and get recovery help."),
        "public enrollment expired": (
            "Check the current independent instructions and the clock. Retry first only if you know "
            "enrollment did not finish. If unsure, preserve the state and get help."),
        "public enrollment selection mismatch": (
            "Check the reader against the current independent instructions. Stop if the mismatch "
            "persists or enrollment is uncertain."),
        "could not fetch the selected Git tag": (
            "No checkout was verified. Check the version and connection. If already enrolled, retry "
            "verify with a new destination."),
        "unsupported kit runtime": (
            "Compare your Python build and processor architecture with the current independent "
            "installation page."),
        "unsupported kit libc": (
            "Compare your Linux glibc version with the current independent installation page."),
        "destination already exists": (
            "Choose a destination that does not exist. Keep existing files and reader history."),
        "checkout destination already exists": (
            "Choose a destination that does not exist. Keep existing files and reader history."),
        "keep checkouts outside reader state": (
            "Choose a destination outside ~/.release-reader. Keep existing files and reader history."),
        "private reader directory required": (
            "Check the reader directory ownership and permissions. Preserve it and get help if its "
            "state is unexpected."),
        "invalid release version": (
            "Use the exact release tag listed on the independently confirmed installation page."),
        "approval window": (
            "The approval is outside its allowed time window. Check your clock and stop until "
            "approval can be confirmed."),
        "unapproved version": (
            "The available approval does not list this version. Check the exact release tag on "
            "the confirmed installation page. Do not run the checkout."),
        "withdrawn version": (
            "The selected release is withdrawn. Do not run the checkout. An upgrade cannot clear a "
            "withdrawal."),
        "retired generation": (
            "This generation is retired. Do not run the checkout or enroll again. Preserve the reader "
            "history and get recovery help."),
        "pending incident hold": (
            "A hold is active. Do not run the checkout or treat an upgrade as clearance."),
        "decision expired at handoff": (
            "The approval expired before verification finished. Do not run the checkout."),
    }
    if error in hints:
        return hints[error]
    if error in {"independent recovery required", "prior incident requires independent recovery", "independent recovery checkpoint required",
                 "independent recovery checker required"}:
        return ("Preserve the reader history and contact the maintainer through a trusted channel. "
                "Do not enroll again.")
    if (error in {"required history verifier unavailable", "missing or changed release companion",
                  "Bolt history digest mismatch", "companion signature did not verify",
                  "companion differs from approved release", "tag differs from approval",
                  "incomplete companion list", "invalid Bolt history result",
                  "Bolt requires complete ancestry", "unsupported release gitlinks",
                  "invalid local Git input or output"}
            or error.endswith(" history verification")
            or error.endswith(" checkout verification")
            or error.endswith(" rejected -Y")):
        return ("The required evidence did not verify. Do not run the checkout or substitute a weaker "
                "result. Preserve the error and seek help.")
    return None


def run(root, args):
    config = c.decode((root / "introduction.json").read_bytes())
    pins = config["trust"]
    trust = reader.Trust.unpack(pins)
    authority = reader.Authority((root / "profile.json").read_bytes(),
                                 (root / "root.json").read_bytes(), trust)
    authority.checked()
    platform, _ = kits._runtime()
    # Fixtures have a different state namespace and cannot be selected by
    # a command-line option on a public reader.
    fixture = None
    if config["rehearsal"]:
        fixture = Path(sys.argv[0]).absolute().with_name("rehearsal-site")
    home = Path.home() / (".release-rehearsal" if fixture else ".release-reader")
    home.mkdir(mode=0o700, exist_ok=True)
    info = home.lstat()
    c.require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
              and not info.st_mode & 0o077, "private reader directory required")
    if args.action != "upgrade":
        c.matches(args.version, c.VERSION, "invalid release version")
        c.require(not os.path.lexists(args.destination), "destination already exists")
        c.require(not args.destination.resolve().is_relative_to(home.resolve()),
                  "keep checkouts outside reader state")
    client = reader.InstalledReader(home, authority, fixture, platform)
    if args.action == "upgrade":
        _progress("Updating the verification tools…")
        revision = client.upgrade(int(time.time()))
        print("TEST ONLY" if fixture else "KIT", trust.project, "revision", revision)
        return
    if args.action == "first":
        intro = reader.PublicIntroduction(**config["introduction"])
        client.enroll_public(intro, int(time.time()))
        # Enrollment survives a failed fetch. Report it before the network
        # request so a returning user knows to keep the same history.
        print("Enrolled. Use verify for subsequent checkouts.", flush=True)
        _progress("Enrollment complete. Keep ~/.release-reader even if the checkout fails. "
                  "Verification is still in progress.")
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        if fixture:
            repo = fixture / "repository"
        else:
            _progress("Retrieving the signed release…")
            _fetch(repo, trust.git_origin, args.version)
        _progress("Checking the selected release…")
        release = client.checkout(args.version, repo, args.destination, int(time.time()))
    label = "TEST ONLY" if fixture else "VERIFIED"
    if release.get("history") is True:
        label += " HISTORY"
    print(label, trust.project, args.version, release["commit"])


def main(root):
    parser = argparse.ArgumentParser(
        description="Verify a selected release and create a new checkout without running it.",
        epilog=("Check the reader's fingerprint before each use. Require a successful exit and the "
               "full result shown for your version. Keep ~/.release-reader, even after a failed "
               "checkout."))
    actions = parser.add_subparsers(dest="action", required=True)
    for action, help_text in (("first", "Enroll this computer once, then verify a release in a new directory."),
                              ("verify", "Verify a release in a new directory using your saved reader history.")):
        command = actions.add_parser(action, help=help_text)
        command.add_argument("version", help="Release tag from the independently confirmed installation page.")
        command.add_argument("destination", type=Path,
                             help="A new directory outside ~/.release-reader that doesn't exist yet.")
    actions.add_parser("upgrade", help="Update the verification tools, keeping your reader history. "
                                       "No release is checked out.")
    try:
        run(root, parser.parse_args())
    except OSError:
        # OS exceptions can contain a user name or an arbitrary local path.
        # Keep those details out of the public CLI while retaining a stable refusal.
        parser.exit(1, "REFUSED local reader operation failed\n"
                    "A required local reader operation could not complete. Preserve the reader history and get help.\n")
    except ValueError as error:
        hint = _hint(str(error))
        parser.exit(1, f"REFUSED {error}\n" + (hint + "\n" if hint else ""))
