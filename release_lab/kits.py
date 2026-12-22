"""Offline Candidate 02 executable kit assembly and supervised first verification."""

import argparse
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from types import MappingProxyType

from . import contract as c
from . import enrollment, records

ABIS = {
    "darwin-arm64": ("cp315",),
    "linux-x86_64": ("cp311", "cp312", "cp313", "cp314"),
}
DISTRIBUTIONS = frozenset({"cryptography", "pycparser", "securesystemslib", "tuf", "urllib3"})
ENTRY_POINTS = frozenset({
    "release_lab.installed_reader",
    "release_lab.kit_control",
    "release_lab.rehearsal",
})
MAX_UNPACKED_COMPONENT = 64 * 1024 * 1024


@dataclass(frozen=True)
class MeasuredInput:
    path: Path
    sha384: str
    provenance: str
    license: str


@dataclass(frozen=True)
class Introduction:
    """Values supplied through a recognized independent current source."""

    project: str
    platform: str
    authority_sha384: str
    archive_sha384: str
    minimum_kit: int


@dataclass(frozen=True)
class VerifiedKit:
    platform: str
    revision: int
    files: Mapping[str, bytes]


HISTORY_COMPONENTS = {"dep-bolt", "dep-coverage"}


def coverage_pins(files):
    """The kit issuer approves the same immutable boundary as the introduction."""
    if "dep-coverage" not in files:
        return None
    pins = records.decode(files["dep-coverage"])
    c.fields(pins, "kind legacy")
    c.require(pins["kind"] == "coverage-v1" and type(pins["legacy"]) is list
              and len(pins["legacy"]) <= 128, "invalid kit coverage")
    c.strings(pins["legacy"], "kit coverage")
    for pin in pins["legacy"]:
        c.matches(pin, records.SHA384, "kit legacy pin")
    return tuple(pins["legacy"])


def _component_names(platform, *, history=False):
    c.require(type(platform) is str and platform in ABIS, "unsupported kit platform")
    return (HISTORY_COMPONENTS if history else set()) | {"checker", "ssh", "instructions.txt"} | {
        f"dep-{name}" for name in DISTRIBUTIONS
    } | {f"dep-cffi-{abi}" for abi in ABIS[platform]}


def _measured(item):
    c.matches(item.sha384, records.SHA384, "independently supplied input SHA-384 required")
    c.require(bool(item.provenance.strip()) and bool(item.license.strip()),
              "input provenance and license required")
    with item.path.open("rb") as stream:
        raw = stream.read(enrollment.MAX_FILE + 1)
    c.require(0 < len(raw) <= enrollment.MAX_FILE and records.H(raw) == item.sha384,
              f"input size or measurement mismatch: {item.path.name}")
    return raw


def _permitted_root(root, component):
    if component == "checker":
        return root == "release_lab"
    name = component.removeprefix("dep-").split("-")[0]
    if name == "cffi" and root.startswith("_cffi_backend."):
        abi = component.removeprefix("dep-cffi-cp")
        return re.fullmatch(rf"_cffi_backend\.cpython-{abi}[-a-z0-9_]*\.so", root)
    return (root in {name, f"{name}.libs"}
            or re.fullmatch(rf"{name}-[a-zA-Z0-9_.+]+\.dist-info", root))


def _zip_files(raw, component):
    files = {}
    names = set()
    spellings = {}
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            infos = archive.infolist()
            c.require(0 < len(infos) <= 4096
                      and sum(info.file_size for info in infos) <= MAX_UNPACKED_COMPONENT,
                      "executable component size")
            for info in infos:
                name = info.filename.removesuffix("/")
                parts = PurePosixPath(name).parts
                mode = stat.S_IFMT(info.external_attr >> 16)
                c.require(info.orig_filename == info.filename and "/".join(parts) == name
                          and all(re.fullmatch(r"[a-zA-Z0-9_.+-]+", part)
                                  and part not in {".", "..", "__pycache__"}
                                  for part in parts)
                          and bool(parts) and name.casefold() not in names
                          and _permitted_root(parts[0], component)
                          and (len(parts) > 1 or info.is_dir()
                               or parts[0].startswith("_cffi_backend."))
                          and not parts[-1].endswith((".pyc", ".pth"))
                          and not info.flag_bits & 1
                          and mode in (0, stat.S_IFDIR if info.is_dir() else stat.S_IFREG),
                          "unsafe executable component member")
                names.add(name.casefold())
                for part in (PurePosixPath(name), *PurePosixPath(name).parents):
                    path = part.as_posix()
                    c.require(spellings.setdefault(path.casefold(), path) == path,
                              "executable component path case collision")
                if info.is_dir():
                    c.require(info.file_size == 0, "executable directory contents")
                else:
                    files[name] = archive.read(info)
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError) as exc:
        raise ValueError("invalid executable component ZIP") from exc
    files_casefold = {name.casefold() for name in files}
    c.require(files and all(
        all(parent.as_posix().casefold() not in files_casefold
            for parent in PurePosixPath(name).parents) for name in names
    ), "executable component path collision")
    return files


def _inspect_layout(files, platform):
    names = _component_names(platform, history=coverage_pins(files) is not None)
    c.require(set(files) == names | enrollment.REQUIRED | {enrollment.MANIFEST, "dep-provenance"},
              "missing or unexpected executable kit component")
    source = _zip_files(files["checker"], "checker")
    c.require("release_lab/__init__.py" in source, "missing checker package")
    if "dep-bolt" in names:
        c.require("release_lab/bolt.py" in source, "missing Bolt checker")
    for name in names - enrollment.REQUIRED - HISTORY_COMPONENTS:
        _zip_files(files[name], name)
    provenance = c.decode(files["dep-provenance"])
    c.fields(provenance, "inputs platform")
    c.require(provenance["platform"] == platform and type(provenance["inputs"]) is dict
              and set(provenance["inputs"]) == names, "kit provenance identity")
    for name, row in provenance["inputs"].items():
        c.fields(row, "sha384 provenance license")
        c.require(row["sha384"] == records.H(files[name])
                  and all(type(row[key]) is str and row[key].strip()
                          for key in ("provenance", "license")), "kit provenance row")
    return provenance


def assemble(plan, profile, anchor):
    """Return a kit archive and unsigned asset row for independent issuer review."""
    c.fields(plan, "platform revision inputs")
    platform, revision, inputs = plan["platform"], plan["revision"], plan["inputs"]
    c.integer(revision)
    c.require(type(inputs) is dict and set(inputs) == _component_names(
        platform, history="dep-coverage" in inputs),
              "missing or unexpected measured input")
    payload = {name: _measured(item) for name, item in sorted(inputs.items())}
    payload["dep-provenance"] = c.encode(dict(platform=platform, inputs={
        name: dict(sha384=item.sha384, provenance=item.provenance, license=item.license)
        for name, item in sorted(inputs.items())
    }))
    manifest, raw = records.make_package(profile, anchor, revision, platform, payload)
    c.require(len(raw) <= enrollment.MAX_PACKAGE, "package size")
    _inspect_layout({**payload, "profile.json": c.encode(profile), "root.json": anchor,
                     enrollment.MANIFEST: manifest}, platform)
    return raw, dict(platform=platform, manifest=records.H(manifest), size=len(raw),
                     sha384=records.H(raw))


def verify_archive(raw, profile_raw, anchor, grant_raw, introduction):
    """Verify using an already trusted code and cryptographic environment."""
    c.require(isinstance(introduction, Introduction), "independent introduction required")
    c.integer(introduction.minimum_kit)
    _component_names(introduction.platform)
    c.require(type(raw) is bytes and 0 < len(raw) <= enrollment.MAX_PACKAGE
              and records.H(raw) == introduction.archive_sha384, "introduced archive digest")
    c.require(type(profile_raw) is bytes and records.H(profile_raw) == introduction.authority_sha384,
              "introduced authority digest")
    profile = records.profile(profile_raw, c.digest(profile_raw), introduction.project, anchor)
    envelope = records.decode(grant_raw)
    files = enrollment.validate_package(profile, anchor, envelope, introduction.platform, raw)
    revision = envelope["body"]["revision"]
    c.require(revision >= introduction.minimum_kit, "kit below independent minimum")
    _inspect_layout(files, introduction.platform)
    return VerifiedKit(introduction.platform, revision, MappingProxyType(files))


def from_members(profile, platform, files, grant, anchor, *, coverage=None):
    """Reauthenticate flat members retained by Reader against the signed asset.

    Executable kits are emitted by assemble in the canonical padded format.
    Rebuild that representation to check the exact package and every member
    without requiring a second download after restart.
    """
    body = records.kit(profile, grant)
    asset = next((item for item in body["assets"] if item["platform"] == platform), None)
    c.require(asset is not None, "missing package for platform")
    manifest, raw = records.make_package(profile, anchor, body["revision"], platform, {
        name: content for name, content in files.items() if name != enrollment.MANIFEST
    })
    c.require(files.get(enrollment.MANIFEST) == manifest, "retained kit manifest mismatch")
    profile_raw = c.encode(profile)
    introduced = Introduction(profile["project"], platform, records.H(profile_raw),
                              asset["sha384"], body["minimum"])
    checked = verify_archive(raw, profile_raw, anchor, c.encode(grant), introduced)
    c.require(checked.files == files, "retained kit files mismatch")
    if coverage is not None:
        c.require(coverage_pins(files) == coverage, "installed coverage mismatch")
    return checked


def _runtime():
    machine = os.uname().machine
    platform = f"{sys.platform}-{machine}"
    abi = f"cp{sys.version_info.major}{sys.version_info.minor}"
    c.require(sys.implementation.name == "cpython" and not sys.abiflags
              and abi in ABIS.get(platform, ()), "unsupported kit runtime")
    if sys.platform == "linux":
        libc = os.confstr("CS_GNU_LIBC_VERSION") or ""
        version = re.fullmatch(r"glibc (\d+)\.(\d+)", libc)
        c.require(version and tuple(map(int, version.groups())) >= (2, 36),
                  "unsupported kit libc")
    return platform, abi


def _installed_files(verified):
    c.require(isinstance(verified, VerifiedKit), "verified executable kit required")
    platform, abi = _runtime()
    c.require(verified.platform == platform, "kit platform does not match this host")
    c.require(abi in ABIS[platform], "unsupported kit runtime")
    parts = verified.files
    result = {name: parts[name] for name in ("ssh", "instructions.txt", "dep-provenance")}
    if "dep-bolt" in parts:
        result.update({"git-bolt": parts["dep-bolt"], "coverage.json": parts["dep-coverage"]})
    folded = {name.casefold() for name in result}
    for component in ("checker", *(f"dep-{name}" for name in sorted(DISTRIBUTIONS)),
                      f"dep-cffi-{abi}"):
        c.require(component in parts, "missing runtime component")
        for name, raw in _zip_files(parts[component], component).items():
            target = f"python/{name}"
            c.require(target.casefold() not in folded, "runtime component collision")
            result[target] = raw
            folded.add(target.casefold())
    c.require(all(
        all(parent.as_posix().casefold() not in folded
            for parent in PurePosixPath(name).parents) for name in result
    ), "runtime path collision")
    return result


def _directories(files):
    return {parent.as_posix() for name in files for parent in PurePosixPath(name).parents} - {"."}


def _mode(name):
    return 0o700 if name in {"ssh", "git-bolt"} else 0o600


def install(verified, destination):
    """Populate a fresh private slot. Keep the previous installation separate."""
    files = _installed_files(verified)
    destination = Path(destination)
    destination.mkdir(mode=0o700, exist_ok=False)
    # Create each directory explicitly: mkdir(parents=True) applies its mode
    # only to the final directory, leaving intermediate ones to the umask.
    for name in sorted(_directories(files)):
        (destination / name).mkdir(mode=0o700)
    # A partially written slot cannot pass the complete installed tree check.
    for name, raw in files.items():
        path = destination / name
        with path.open("xb") as stream:
            stream.write(raw)
        path.chmod(_mode(name))


_CHILD = """
import os
import runpy
import sys

root, module, *args = sys.argv[1:]
sys.path.insert(0, os.path.join(root, "python"))
sys.argv[:] = [module, *args]
# Import native extensions explicitly so a missing or incompatible runtime fails
# before any requested checker operation.
import _cffi_backend
from cryptography.hazmat.primitives.asymmetric import mldsa
import pycparser
import securesystemslib
import tuf
import urllib3

runpy.run_module(module, run_name="__main__", alter_sys=True)
"""


def run_installed(verified, destination, module, args=(), *, timeout=120, data=None):
    """Recheck the selected slot and start an isolated child with bundled dependencies."""
    c.require(module in ENTRY_POINTS, "unrecognized installed checker entry point")
    files = _installed_files(verified)
    c.require(f"python/{module.replace('.', '/')}.py" in files,
              "installed checker entry point unavailable")
    root = Path(destination).absolute()
    root_stat = root.lstat()
    c.require(stat.S_ISDIR(root_stat.st_mode) and stat.S_IMODE(root_stat.st_mode) == 0o700
              and root_stat.st_uid == os.geteuid(), "expected a private installed directory")
    directories = _directories(files)
    owner = root_stat.st_uid
    seen = set()
    for dirname, children, leaves in os.walk(root, followlinks=False):
        for child in children:
            path = Path(dirname, child)
            observed = path.lstat()
            c.require(path.relative_to(root).as_posix() in directories
                      and stat.S_ISDIR(observed.st_mode)
                      and stat.S_IMODE(observed.st_mode) == 0o700
                      and observed.st_uid == owner, "unexpected installed directory")
        for leaf in leaves:
            path = Path(dirname, leaf)
            name = path.relative_to(root).as_posix()
            observed = path.lstat()
            mode = observed.st_mode
            c.require(name in files and stat.S_ISREG(mode) and stat.S_IMODE(mode) == _mode(name)
                      and observed.st_uid == owner and observed.st_size == len(files[name])
                      and path.read_bytes() == files[name], "installed component mismatch")
            seen.add(name)
    c.require(seen == files.keys(), "missing installed component")
    with tempfile.TemporaryDirectory(prefix="release-lab-kit-") as home:
        env = dict(HOME=home, TMPDIR=home, LC_ALL="C", PATH="/usr/bin:/bin",
                   LAB_SSH_KEYGEN=str(root / "ssh"))
        if "git-bolt" in files:
            env["LAB_GIT_BOLT"] = str(root / "git-bolt")
        return subprocess.run([sys.executable, "-ISB", "-c", _CHILD, str(root), module,
                               *map(str, args)], env=env, cwd=home, input=data, timeout=timeout,
                              capture_output=True, check=False)


def _read(path, limit):
    with Path(path).open("rb") as stream:
        raw = stream.read(limit + 1)
    c.require(len(raw) <= limit, "input exceeds size limit")
    return raw


def read_plan(path):
    plan = json.loads(_read(path, 65536))
    c.fields(plan, "platform revision inputs")
    c.require(type(plan["inputs"]) is dict, "measured plan inputs")
    inputs = {}
    for name, row in plan["inputs"].items():
        c.fields(row, "path sha384 provenance license")
        inputs[name] = MeasuredInput(Path(row["path"]), row["sha384"],
                                     row["provenance"], row["license"])
    return {**plan, "inputs": inputs}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("assemble")
    build.add_argument("plan", type=Path)
    build.add_argument("profile", type=Path)
    build.add_argument("root", type=Path)
    build.add_argument("output", type=Path)
    verify = commands.add_parser("verify")
    for name in ("archive", "profile", "root", "grant"):
        verify.add_argument(name, type=Path)
    for name in ("project", "platform", "authority-sha384", "archive-sha384"):
        verify.add_argument(f"--{name}", required=True)
    verify.add_argument("--minimum-kit", type=int, required=True)
    verify.add_argument("--install", type=Path)
    args = parser.parse_args()
    try:
        profile_raw = _read(args.profile, 65536)
        anchor = _read(args.root, 2**20)
        if args.command == "assemble":
            plan = read_plan(args.plan)
            profile = records.profile(profile_raw, c.digest(profile_raw),
                                      c.decode(profile_raw)["project"], anchor)
            raw, asset = assemble(plan, profile, anchor)
            with args.output.open("xb") as stream:
                stream.write(raw)
            print(c.encode(asset).decode("ascii"))
        else:
            introduction = Introduction(args.project, args.platform, args.authority_sha384,
                                        args.archive_sha384, args.minimum_kit)
            verified = verify_archive(_read(args.archive, enrollment.MAX_PACKAGE), profile_raw,
                                      anchor, _read(args.grant, 65536), introduction)
            if args.install is not None:
                install(verified, args.install)
            print(f"verified {verified.platform} kit {verified.revision}")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(1, f"kit refused: {exc}\n")


if __name__ == "__main__":
    main()
