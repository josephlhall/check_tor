"""Offline Git verification using independently authenticated release records.

The input is a disposable local Git object database. A live acquisition path
has a separate trust boundary and is outside this rehearsal.
"""

import base64
import binascii
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile


class GitRejected(ValueError):
    """A required Git or signature check failed."""


_PROJECT = re.compile(r"[a-z][a-z0-9-]{0,62}")
_VERSION = re.compile(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
_OID = re.compile(r"[0-9a-f]{40}")
_HEX = re.compile(r"[0-9a-f]{64}")
_HYBRID = "ssh-mldsa44-ed25519"
_BEGIN = b"-----BEGIN SSH SIGNATURE-----\n"
_END = b"-----END SSH SIGNATURE-----\n"
_TAGGER = re.compile(rb"tagger [^\x00-\x1f<>]+ <[^\x00-\x20<>]+> [0-9]+ [+-][0-9]{4}")
_PACK = re.compile(r"pack-[0-9a-f]{40}\.(?:idx|pack)")


def _require(ok, message):
    if not ok:
        raise GitRejected(message)


def _identity(project, version):
    _require(isinstance(project, str) and _PROJECT.fullmatch(project), "invalid project")
    _require(isinstance(version, str) and len(version) <= 80
             and _VERSION.fullmatch(version), "invalid version")


def _entry(project, entry):
    _require(isinstance(entry, dict) and entry.keys() == {"version", "signer", "tag", "commit"},
             "malformed release record")
    _identity(project, entry["version"])
    for name in ("tag", "commit"):
        oid = entry[name]
        _require(isinstance(oid, str) and _OID.fullmatch(oid), f"invalid {name} id")
    key = entry["signer"]
    _require(isinstance(key, str) and len(key) < 8192
             and re.fullmatch(r"ssh-mldsa44-ed25519 [A-Za-z0-9+/]+={0,2}", key),
             "authorized key must be a hybrid SSH public key")


def _command(program, args, cwd, home, *, data=None, action=None, timeout=30):
    _require(Path(program).is_absolute(), "an absolute trusted tool path is required")
    env = {
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home),
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "",
    }
    try:
        result = subprocess.run(
            [str(program), *map(str, args)], cwd=cwd, env=env,
            input=data, capture_output=True, timeout=timeout, check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise GitRejected("could not run trusted tool") from error
    _require(result.returncode == 0, f"{Path(program).name} rejected {action or args[0]}")
    # Preserve diagnostics inside the tool boundary. Referrers and Git object
    # strings are untrusted even when a command fails.
    return result.stdout


def _git(repo, home, *args, data=None):
    index = 0
    while args[index] == "-c":
        index += 2
    return _command("/usr/bin/git", [
        "-c", f"core.hooksPath={os.devnull}",
        "-c", f"core.attributesFile={os.devnull}",
        "-c", "core.fsmonitor=false",
        "-c", "core.autocrlf=false",
        "-c", "submodule.recurse=false",
        "-c", "protocol.allow=never",
        "-c", "gc.auto=0",
        *args,
    ], repo, home, data=data, action=args[index])


def _directory(path):
    _require(stat.S_ISDIR(path.lstat().st_mode), "expected a real Git directory")
    return path


def _read_file(path):
    """Open regular source objects and refs without following leaf symlinks."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    stream = os.fdopen(fd, "rb")
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        stream.close()
        raise GitRejected("expected an ordinary Git file")
    return stream


def _copy_file(source, destination):
    with _read_file(source) as src, destination.open("xb") as dst:
        shutil.copyfileobj(src, dst)


def _snapshot_objects(repo, target):
    """Import only regular object files without running Git in the source."""
    source = _directory(repo)
    if os.path.lexists(repo / ".git"):
        source = _directory(repo / ".git")
    objects = _directory(source / "objects")
    for directory in objects.iterdir():
        if re.fullmatch(r"[0-9a-f]{2}", directory.name):
            for part in _directory(directory).iterdir():
                if re.fullmatch(r"[0-9a-f]{38}", part.name):
                    dest = target / "objects" / directory.name
                    dest.mkdir(exist_ok=True)
                    _copy_file(part, dest / part.name)
    packs = objects / "pack"
    if os.path.lexists(packs):
        for part in _directory(packs).iterdir():
            if _PACK.fullmatch(part.name):
                _copy_file(part, target / "objects" / "pack" / part.name)
    return source


def _snapshot_source(repo, target, name):
    """Import objects and the exact tag ref without running Git in the source."""
    source = _snapshot_objects(repo, target)
    tags = source / "refs" / "tags"
    loose = tags / name
    if os.path.lexists(loose):
        _directory(source / "refs")
        _directory(tags)
        with _read_file(loose) as ref:
            raw = ref.read(42)
        _require(re.fullmatch(rb"[0-9a-f]{40}\n", raw), "invalid tag reference")
    else:
        with _read_file(source / "packed-refs") as refs:
            _require(os.fstat(refs.fileno()).st_size <= 16 * 1024 * 1024,
                     "packed refs exceed the offline limit")
            line_suffix = b" refs/tags/" + name.encode("ascii") + b"\n"
            matches = [
                line[:40] + b"\n"
                for line in refs
                if re.fullmatch(rb"[0-9a-f]{40}", line[:40]) and line[40:] == line_suffix
            ]
        _require(len(matches) == 1, "missing or ambiguous tag reference")
        raw = matches[0]
    (target / "refs" / "tags" / name).write_bytes(raw)


def _signed_bytes(raw, project, entry):
    headers, sep, body = raw.partition(b"\n\n")
    lines = headers.split(b"\n")
    required = [f"object {entry['commit']}".encode(), b"type commit",
                f"tag {entry['version']}".encode()]
    _require(sep and len(lines) == 4 and lines[:3] == required
             and _TAGGER.fullmatch(lines[3]), "unexpected signed tag headers")
    message = f"Release {project} {entry['version']}\n".encode("ascii")
    _require(body.startswith(message + _BEGIN), "wrong project, version or signature format")
    armor = body[len(message):]
    _require(armor.endswith(_END), "malformed signature armor")
    encoded = armor[len(_BEGIN):-len(_END)]
    _require(re.fullmatch(rb"(?:[A-Za-z0-9+/=]+\n)+", encoded), "ambiguous signature armor")
    try:
        base64.b64decode(encoded.replace(b"\n", b""), validate=True)
    except binascii.Error as error:
        raise GitRejected("malformed signature encoding") from error
    return headers + sep + message, armor


def _prepare_inputs(private, project, entry, revocation):
    allowed = private / "allowed_signers"
    allowed.write_text(f'release@{project} namespaces="git" {entry["signer"]}\n', encoding="ascii")
    if revocation is None:
        return allowed, []
    _require(isinstance(revocation, tuple) and len(revocation) == 2,
             "invalid authenticated revocation input")
    supplied, expected = revocation
    _require(isinstance(expected, str) and _HEX.fullmatch(expected), "invalid revocation digest")
    with _read_file(supplied) as stream:
        content = stream.read(16 * 1024 * 1024 + 1)
    _require(len(content) <= 16 * 1024 * 1024 and content.startswith(b"SSHKRL\n\x00")
             and hashlib.sha256(content).hexdigest() == expected,
             "bad revocation list or digest")
    copied = private / "revocation.krl"
    copied.write_bytes(content)
    return allowed, ["-r", copied]


def _materialize(work, commit_oid, home):
    _git(work, home, "checkout", "--no-recurse-submodules", "--detach", commit_oid, "--")
    _clean_detached(work, commit_oid, home)


def _clean_detached(work, commit_oid, home):
    _require(_git(work, home, "rev-parse", "--verify", "HEAD")
             == commit_oid.encode("ascii") + b"\n", "checkout resolved a different commit")
    _require((work / ".git" / "HEAD").read_text() == commit_oid + "\n",
             "checkout must be detached")
    _require(not _git(work, home, "status", "--porcelain=v1", "--untracked-files=all"),
             "checkout is dirty")


def checkout(repo: Path, destination: Path, project: str, entry: dict, ssh: Path, *,
             revocation: tuple[Path, str] | None = None, bolt_check=None) -> None:
    """Install the already authorized commit in a new destination after verification.

    If policy requires a KRL, supply its independently authenticated SHA-256.
    For covered releases, check history after the tag signature passes and
    compare the materialized files before they leave private staging.
    The destination parent and the SSH verifier must be trusted local inputs.
    """
    _entry(project, entry)
    repo, destination, ssh = Path(repo).absolute(), Path(destination).absolute(), Path(ssh)
    try:
        _require(not os.path.lexists(destination), "checkout destination already exists")
        with tempfile.TemporaryDirectory(prefix=".release-verify-", dir=destination.parent) as tmp:
            private = Path(tmp)
            allowed, revoke_args = _prepare_inputs(private, project, entry, revocation)
            work = private / "checkout"
            work.mkdir()
            _git(work, private, "init", "--template=", "--object-format=sha1", "--quiet")
            _snapshot_source(repo, work / ".git", entry["version"])
            ref = f"refs/tags/{entry['version']}"
            resolved = _git(work, private, "rev-parse", "--verify", ref).strip()
            _require(resolved == entry["tag"].encode("ascii"), "tag differs from approval")
            tag_oid = resolved.decode("ascii")
            commit_oid = entry["commit"]
            _require(_git(work, private, "cat-file", "-t", tag_oid) == b"tag\n",
                     "release reference must name an annotated tag")
            _require(_git(work, private, "cat-file", "-t", commit_oid) == b"commit\n",
                     "approved object must be a commit")
            _git(work, private, "fsck", "--strict", "--no-reflogs", "--no-dangling")
            size = int(_git(work, private, "cat-file", "-s", tag_oid))
            _require(size <= 64 * 1024, "release tag exceeds the offline limit")
            raw = _git(work, private, "cat-file", "tag", tag_oid)
            signed, armor = _signed_bytes(raw, project, entry)
            signature = private / "tag.sig"
            signature.write_bytes(armor)
            _command(ssh, [
                "-Y", "verify", "-f", allowed, "-I", f"release@{project}",
                "-n", "git", "-s", signature, *revoke_args,
            ], work, private, data=signed)
            if bolt_check is not None:
                bolt_check.history(work, commit_oid, private)
            _materialize(work, commit_oid, private)
            if bolt_check is not None:
                bolt_check.files(work, commit_oid, private)
            _require(not os.path.lexists(destination), "checkout destination already exists")
            work.rename(destination)
    except (OSError, TypeError) as error:
        raise GitRejected("invalid local Git input or output") from error


def prepare_fixture(folder: Path, project: str, version: str, ssh: Path) -> tuple[Path, str, str]:
    """Create a synthetic commit and key so an approver can inspect them before signing."""
    _identity(project, version)
    home = Path(folder).absolute()
    ssh = Path(ssh)
    home.mkdir(mode=0o700)
    repo = home / "repository"
    repo.mkdir()
    key = home / "disposable"
    _command(ssh, ["-q", "-t", "mldsa44-ed25519", "-N", "", "-f", key], home, home)
    _git(repo, home, "init", "--template=", "--object-format=sha1", "--quiet")
    (repo / "README.md").write_text(f"# Synthetic project {project}\n", encoding="ascii")
    identity = ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid")
    _git(repo, home, "add", "--", "README.md")
    _git(repo, home, *identity, "commit", "--quiet", "-m", "Synthetic release")
    algorithm, blob, *_ = (home / "disposable.pub").read_text().split()
    return repo, _git(repo, home, "rev-parse", "HEAD").decode("ascii").strip(), f"{algorithm} {blob}"


def sign_fixture(repo: Path, project: str, version: str, ssh: Path, *,
                 expected_commit: str | None = None, expected_signer: str | None = None) -> dict:
    """Sign a disposable fixture. The caller supplies the separately reviewed expected commit."""
    _identity(project, version)
    repo, ssh = Path(repo).absolute(), Path(ssh)
    home = repo.parent
    key = home / "disposable"
    commit = _git(repo, home, "rev-parse", "HEAD").decode("ascii").strip()
    algorithm, blob, *_ = (home / "disposable.pub").read_text().split()
    signer = f"{algorithm} {blob}"
    _require(expected_commit is None or commit == expected_commit, "reviewed commit changed")
    _require(expected_signer is None or signer == expected_signer, "reviewed signer changed")
    identity = ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid")
    _git(repo, home, *identity, "-c", "gpg.format=ssh", "-c", f"gpg.ssh.program={ssh}",
         "-c", f"user.signingKey={key}", "tag", "-s", "-m",
         f"Release {project} {version}", version, commit)
    return {
        "version": version, "signer": signer,
        "tag": _git(repo, home, "rev-parse", f"refs/tags/{version}").decode("ascii").strip(),
        "commit": commit,
    }


def make_fixture(folder: Path, project: str, version: str, ssh: Path) -> tuple[Path, dict]:
    """Create and sign one disposable Git fixture."""
    repo, commit, signer = prepare_fixture(folder, project, version, ssh)
    return repo, sign_fixture(repo, project, version, ssh,
                              expected_commit=commit, expected_signer=signer)
