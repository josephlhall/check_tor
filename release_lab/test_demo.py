"""The same verifier must reject substitutions between two valid projects."""

import os
from dataclasses import replace
from pathlib import Path
import shutil
import tempfile
import unittest

from . import contract as c
from . import demo
from .fixtures import Authority, TUESDAY as T, measurements


class Integration(unittest.TestCase):
    def test_full_lifecycle(self):
        events = []
        demo.run(events.append)
        for project in ("fake-check-tor", "orchard"):
            for result in ("ALLOW", "EXPIRE", "STOP", "LIMIT", "RECOVER"):
                self.assertTrue(any(e.startswith(f"{project}  {result}") for e in events))

    def test_shared_version_never_grants_cross_project_access(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        ssh = Path(os.environ["LAB_SSH_KEYGEN"])
        tools = measurements(ssh)
        version = "v1.0.0"

        def setup(project):
            folder = base / project
            folder.mkdir()
            git = demo.Draft(folder, project, version, ssh)
            entry = git.sign(git.commit)
            git.draft(entry)
            owner = Authority(project, [git.signer], tools)
            policy = owner.policy([entry])
            source = owner.source(policy)
            reader = owner.client(base / "readers")
            reader.enroll()
            self.assertEqual(reader.verify(source, T, version), entry)
            return reader, owner, git, policy, source

        reader, a, git, policy, source = setup("fake-check-tor")
        other, b, wrong_git, wrong_policy, wrong_source = setup("orchard")
        self.assertNotEqual(reader.folder, other.folder)
        for swapped in (replace(a.trust, profile=b.trust.profile),
                        replace(a.trust, anchor=b.trust.anchor),
                        replace(b.trust, project=a.trust.project)):
            with self.assertRaises(ValueError):
                swapped.checked(tools)
        with self.assertRaisesRegex(ValueError, "metadata origin"):
            reader.verify(wrong_source, T, version)
        with self.assertRaisesRegex(ValueError, "TUF|timestamp|signature"):
            reader.verify(replace(source, objects=wrong_source.objects), T, version)
        with self.assertRaisesRegex(ValueError, "signature"):
            reader.verify(replace(source, notice=b.stop), T, version)
        with self.assertRaisesRegex(ValueError, "policy identity"):
            c.validate_policy(wrong_policy, a.profile, T)
        with self.assertRaisesRegex(ValueError, "unauthorized signer"):
            c.validate_policy(dict(policy, releases=wrong_policy["releases"]), a.profile, T)
        with self.assertRaisesRegex(ValueError, "signature"):
            c.authenticate(b.checkpoint(wrong_policy, b, wrong_policy), a.profile, "recovery")
        dest = base / "checkout"
        with self.assertRaisesRegex(ValueError, "Git origin"):
            demo.install(reader, source, T, b.profile["git_origin"], git.remote, version, ssh, dest)
        with self.assertRaisesRegex(ValueError, "tag differs"):
            demo.install(reader, source, T, a.profile["git_origin"], wrong_git.remote,
                         version, ssh, dest)
        self.assertFalse(dest.exists())
        demo.install(reader, source, T, a.profile["git_origin"], git.remote, version, ssh, dest)
        self.assertTrue((dest / "README.md").exists())
        shutil.copyfile(other.file, reader.file)
        with self.assertRaisesRegex(ValueError, "state identity"):
            reader.verify(source, T, version)
