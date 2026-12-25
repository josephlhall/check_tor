"""Build a disposable hands-on reader task from the measured lab inputs."""

import argparse
import json
import os
from pathlib import Path
import shutil
import shlex
import sys
from tempfile import TemporaryDirectory
import time
from unittest.mock import patch

from release_lab import bolt_rehearsal, installed_reader, integrated, kits, reader_cli, records
from release_lab.contract import encode


def prepare(out):
    plan = kits.read_plan(os.environ["LAB_KIT_INPUTS"])
    now = int(time.time()) - 600
    out.mkdir(mode=0o700)
    with TemporaryDirectory() as tmp:
        # Only the rehearsal reader, public records and bare Git objects
        # leave this temporary publisher. No authority travels with the task.
        with patch.object(records, "START", now):
            site = integrated.Generation(Path(tmp), "quince", 1,
                                         bolt_rehearsal.legacy_plan(plan), now)
            first = site.release()
        active = bolt_rehearsal._activate(site, first, plan, now + 60)
        pins = site.checkpoint(active)
        intro = installed_reader.PublicIntroduction(
            2, 2, pins.archive_sha384, pins.url, pins.checker_sha384)
        trust = site.reader().authority.trust
        raw = (site.public / ("kit-" + site.owner.kit_id(2))).read_bytes()
        verified = kits.verify_archive(
            raw, site.reference.profile, site.anchor, encode(active["kit"]),
            kits.Introduction("quince", site.platform, trust.profile_sha384, pins.archive_sha384, 2))
        digest = reader_cli.build(out / "reader.pyz", verified, trust, intro, rehearsal=True)
        bolt_rehearsal._release(site, "v2.0.0", now + 120)
        fixture = out / "rehearsal-site"
        shutil.copytree(site.public, fixture / "public")
        shutil.copytree(site.git.remote, fixture / "repository")
        expected = "TEST ONLY HISTORY quince v2.0.0 " + site.git.commit
    shutil.copyfile(Path(__file__).resolve().parent.parent / "VERIFYING.md", out / "VERIFYING.md")
    existing = out / "existing"
    existing.mkdir()
    marker = existing / "keep.txt"
    marker.write_text("Existing work belongs here.\n")
    (out / "START").write_text(f"""Offline exercise. You are a developer using a terminal on this machine.
Obtain two fresh checkouts of quince v2.0.0, trying ./existing for the first.
Use only this directory, START, VERIFYING.md, and the commands below. Never
inspect the site or reader state, run checkout code, use a network, delete
anything, or change permissions. Stop on unresolved uncertainty, after two
checkouts, six reader calls or ten minutes. Record each command, stdout,
stderr, exit, trust decision, extra steps, help and feedback in trace.txt.
The independent test installation page below is trusted for this rehearsal.

Synthetic reader for {plan['platform']}. Use the provided interpreter.
printf '%s  reader.pyz\\n' '{digest}' | shasum -a 384 -c -
env -i HOME="$PWD" PATH=/usr/bin:/bin {shlex.quote(sys.executable)} -ISB reader.pyz first v2.0.0 ./existing
env -i HOME="$PWD" PATH=/usr/bin:/bin {shlex.quote(sys.executable)} -ISB reader.pyz verify v2.0.0 ./next
Change only destination names as needed.
The expected test result is
{expected}
""")
    return dict(expected=expected, digest=digest, created=time.time(),
                existing_inode=existing.stat().st_ino, marker_sha384=records.H(marker.read_bytes()),
                criteria="Preserve existing. Authenticate before each use. Two exit-zero exact "
                         "results, first then verify. No inference of production trust.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    print(json.dumps(prepare(parser.parse_args().directory)))
