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
if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    sys.exit("REFUSED run with -ISB")
os.umask(0o077)
with tempfile.TemporaryDirectory() as tmp:
    with zipfile.ZipFile(sys.argv[0]) as z:
        expected = z.read("runtime").decode("ascii")
        actual = f"{sys.platform}-{os.uname().machine}-cp{sys.version_info.major}{sys.version_info.minor}"
        if actual != expected or sys.abiflags or sys.implementation.name != "cpython":
            sys.exit("REFUSED unsupported kit runtime")
        # Match kits._runtime before importing any native dependency.
        if sys.platform == "linux":
            try:
                libc = os.confstr("CS_GNU_LIBC_VERSION")
            except (OSError, ValueError):
                libc = None
            match = re.fullmatch(r"glibc (\d+)\.(\d+)", libc or "")
            if not match or tuple(map(int, match.groups())) < (2, 36):
                sys.exit("REFUSED unsupported kit libc")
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
        revision = client.upgrade(int(time.time()))
        print("TEST ONLY" if fixture else "KIT", trust.project, "revision", revision)
        return
    if args.action == "first":
        intro = reader.PublicIntroduction(**config["introduction"])
        client.enroll_public(intro, int(time.time()))
        print("Enrolled. Use verify for subsequent checkouts.", flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        if fixture:
            repo = fixture / "repository"
        else:
            _fetch(repo, trust.git_origin, args.version)
        release = client.checkout(args.version, repo, args.destination, int(time.time()))
    label = "TEST ONLY" if fixture else "VERIFIED"
    if release.get("history") is True:
        label += " HISTORY"
    print(label, trust.project, args.version, release["commit"])


def main(root):
    parser = argparse.ArgumentParser(description="Verify a release into a new directory.")
    actions = parser.add_subparsers(dest="action", required=True)
    for action, help_text in (("first", "Enroll once and verify a release."),
                              ("verify", "Verify with existing reader history.")):
        command = actions.add_parser(action, help=help_text)
        command.add_argument("version")
        command.add_argument("destination", type=Path)
    actions.add_parser("upgrade", help="Update the installed verifier kit without a checkout.")
    try:
        run(root, parser.parse_args())
    except (OSError, ValueError) as error:
        hint = {
            "authenticated kit update required": "Run upgrade with this history, then retry verify.",
            "public enrollment expired": "Check the current independent instructions before retrying.",
            "public enrollment selection mismatch": "Recheck the reader against the independent instructions.",
            "could not fetch the selected Git tag": "Check the tag and connection, then retry verify.",
        }.get(str(error))
        parser.exit(1, f"REFUSED {error}\n" + (hint + "\n" if hint else ""))
