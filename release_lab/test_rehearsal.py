"""Exercise the public two-project rehearsal and its real local tag adapter."""

from collections import Counter
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from . import rehearsal as h, records, tufpath


class Candidate02Test(unittest.TestCase):
    def test_two_project_rehearsal(self):
        lines = []
        h.run(lines.append)
        for project in ("quince", "medlar"):
            cases = [line for line in lines if line.startswith(project + " C")]
            self.assertEqual(Counter(line.split()[1] for line in cases),
                             Counter(f"C{i:02}" for i in range(1, 23)))
            self.assertEqual({line.split()[1] for line in cases if "LIMIT" in line},
                             {"C06", "C17"})
            workload, = [line for line in cases if " C22 " in line]
            for count, retries in ((1, 0), (20, 2)):
                self.assertIn(f"readers={count} first-use={count} automatic-upgrades={count} "
                              "routine-contacts=0 quiet-approvals=2/2 release-reviews=1 kit-reviews=2 "
                              f"recovery-requests={count + retries} recovery-retries={retries}", workload)
            model, = [line for line in lines if line.startswith(project + " MODEL ")]
            self.assertIn("interruptions=3 switch retries=3 retirements=2", model)
            self.assertIn("unmeasured", model)
        self.assertIn("Temporary fixture tree removed", lines[-1])

    def test_signer_interruption_reuses_only_reviewed_tag(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        git = h.Releases(folder, "quince", h.V1, Path(os.environ["LAB_SSH_KEYGEN"]))
        channel = h.Channel(folder / "g1", records.Authority(git.project, signers=[git.signer]))
        with patch.object(channel.operator, "sign_policy", side_effect=OSError("offline")):
            with self.assertRaisesRegex(OSError, "offline"):
                channel.release(git, h.START)
        ref = git.repo / ".git" / "refs" / "tags" / h.V1
        tag = ref.read_bytes()
        self.assertFalse(channel.store.read_metadata())
        channel.operator = channel.restart()
        ref.write_text(git.commit + "\n", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "tag changed"):
            channel.release(git, h.START + 1)
        self.assertFalse(channel.store.read_metadata())
        ref.write_bytes(tag)
        with patch.object(h.gitpath, "sign_fixture", side_effect=AssertionError("signed twice")):
            first = channel.release(git, h.START + 2)
        self.assertEqual(first.policy["releases"][0]["tag"], tag.decode().strip())

        # An intact installation does not need the package store on quiet weeks.
        channel.packages.clear()
        with patch.object(tufpath, "_sign", wraps=tufpath._sign) as sign:
            quiet = channel.renew(h.START + h.WEEK)
        self.assertEqual([call.args[0].type for call in sign.call_args_list],
                         ["targets", "snapshot", "timestamp"])
        self.assertEqual(quiet.policy["kit"], first.policy["kit"])
        channel.staged[1]["checker"] = b"damaged"
        with self.assertRaisesRegex(ValueError, "installation changed"):
            channel.installed(quiet.policy)
