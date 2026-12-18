"""Offline executable kit assembly, first verification and installed process controls."""

import io
import os
import stat
import tempfile
import unittest
import zipfile
from dataclasses import replace
from pathlib import Path
from unittest import mock

from . import contract as c
from . import kits
from . import records as r


def fixture_package(owner, revision, minimum, plan):
    raw, asset = kits.assemble({**plan, "revision": revision}, owner.profile, owner.anchor)
    grant_raw = _grant(owner, revision, minimum, [asset])
    profile = c.encode(owner.profile)
    introduction = kits.Introduction(owner.profile["project"], plan["platform"],
                                    r.H(profile), r.H(raw), minimum)
    return raw, grant_raw, kits.verify_archive(raw, profile, owner.anchor, grant_raw, introduction)


def _grant(owner, revision, minimum, assets):
    return c.seal(dict(kind="kit-v1", **r.scope(owner.profile), revision=revision,
                       minimum=minimum, state=1, assets=assets), owner.kits)


def _zip(files):
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return raw.getvalue()


class KitChecks(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.top = Path(work.name)
        self.owner = r.Authority()
        self.profile = c.encode(self.owner.profile)
        self.platform = "linux-x86_64"

    def measured(self, name, raw):
        path = self.top / name
        path.write_bytes(raw)
        return kits.MeasuredInput(path, r.H(raw), "synthetic test fixture", "fixture")

    def plan(self):
        inputs = {name: self.measured(name, _zip({name[4:] + "/__init__.py": b""}))
                  for name in kits._component_names(self.platform)
                  if name.startswith("dep-") and "-cffi-" not in name}
        for abi in kits.ABIS[self.platform]:
            name = f"dep-cffi-{abi}"
            inputs[name] = self.measured(name, _zip({
                f"_cffi_backend.cpython-{abi[2:]}-x86_64-linux-gnu.so": abi.encode(),
            }))
        inputs.update({
            "checker": self.measured("checker", _zip({
                "release_lab/__init__.py": b"",
                "release_lab/kit_control.py": b"raise ValueError('inert test checker')",
            })),
            "ssh": self.measured("ssh", b"inert ssh\n"),
            "instructions.txt": self.measured("instructions.txt", b"inert test fixture\n"),
        })
        return dict(platform=self.platform, revision=1, inputs=inputs)

    def verify(self, raw, grant, **changes):
        introduced = dict(project="quince", platform=self.platform, authority_sha384=r.H(self.profile),
                          archive_sha384=r.H(raw), minimum_kit=1)
        return kits.verify_archive(raw, self.profile, self.owner.anchor, grant,
                                   kits.Introduction(**(introduced | changes)))

    def test_reproducible_assembly_and_independent_measurement(self):
        plan = self.plan()
        raw, asset = kits.assemble(plan, self.owner.profile, self.owner.anchor)
        self.assertEqual((raw, asset), kits.assemble(plan, self.owner.profile, self.owner.anchor))
        item = plan["inputs"]["ssh"]
        item.path.write_bytes(b"replacement")
        with self.assertRaisesRegex(ValueError, "measurement mismatch"):
            kits.assemble(plan, self.owner.profile, self.owner.anchor)

    def test_whole_archive_and_current_introduction_before_use(self):
        raw, grant, verified = fixture_package(self.owner, 1, 1, self.plan())
        self.assertEqual(verified, self.verify(raw, grant))
        with mock.patch.object(kits.enrollment, "validate_package") as validator:
            with self.assertRaisesRegex(ValueError, "introduced archive digest"):
                self.verify(raw[:-1] + b"!", grant, archive_sha384=r.H(raw))
            validator.assert_not_called()
        for changes, reason in [
            ({"minimum_kit": 2}, "kit below independent minimum"),
            ({"project": "medlar"}, "authority identity"),
            ({"authority_sha384": "0" * 96}, "introduced authority digest"),
            ({"platform": "darwin-arm64"}, "missing package for platform"),
        ]:
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(ValueError, reason):
                    self.verify(raw, grant, **changes)
        # An authenticated old package can still match a completely replayed introduction.
        self.assertEqual(self.verify(raw, grant, minimum_kit=1).revision, 1)

    def test_each_required_signature(self):
        raw, valid, _ = fixture_package(self.owner, 1, 1, self.plan())
        for index in range(2):
            with self.subTest(signature=index):
                changed = c.decode(valid)
                old = changed["signatures"][index]["sig"]
                changed["signatures"][index]["sig"] = ("0" if old[0] != "0" else "1") + old[1:]
                with self.assertRaisesRegex(ValueError, "invalid signature"):
                    self.verify(raw, c.encode(changed))

    def test_signed_unsafe_top_level_path_and_untrusted_launcher(self):
        for name in ("../escape", "launcher.py"):
            with self.subTest(name=name):
                manifest, raw = r.make_package(self.owner.profile, self.owner.anchor, 1,
                                               self.platform, {name: b"untrusted\n"})
                asset = dict(platform=self.platform, size=len(raw), sha384=r.H(raw),
                             manifest=r.H(manifest))
                with self.assertRaisesRegex(ValueError, "unsafe or unexpected archive member"):
                    self.verify(raw, _grant(self.owner, 1, 1, [asset]))

    def test_rejects_nested_escape_symlink_and_shadowing(self):
        link = zipfile.ZipInfo("release_lab/link.py")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        for name in ("release_lab/../escape", "sitecustomize.py", link):
            with self.subTest(name=name):
                plan = self.plan()
                plan["inputs"]["checker"] = self.measured("checker", _zip({
                    "release_lab/__init__.py": b"",
                    name: b"untrusted\n",
                }))
                with self.assertRaisesRegex(ValueError, "unsafe executable component member"):
                    kits.assemble(plan, self.owner.profile, self.owner.anchor)

    def test_inert_fixture_stays_inert(self):
        grant, raw = self.owner.grant()
        with self.assertRaisesRegex(ValueError, "missing or unexpected executable kit"):
            self.verify(raw, c.encode(grant))

    def test_all_linux_abi_selections_and_incompatible_components(self):
        _, _, verified = fixture_package(self.owner, 1, 1, self.plan())
        for abi in kits.ABIS[self.platform]:
            with self.subTest(abi=abi), mock.patch.object(kits, "_runtime",
                                                        return_value=(self.platform, abi)):
                selected = kits._installed_files(verified)
                native = {name: raw for name, raw in selected.items() if name.endswith(".so")}
                self.assertEqual(list(native.values()), [abi.encode()])
                missing = {name: raw for name, raw in verified.files.items()
                           if name != f"dep-cffi-{abi}"}
                with self.assertRaisesRegex(ValueError, "missing runtime component"):
                    kits.install(replace(verified, files=missing), self.top / "must-not-exist")
                self.assertFalse((self.top / "must-not-exist").exists())
        with mock.patch.object(kits, "_runtime", return_value=("darwin-arm64", "cp315")):
            with self.assertRaisesRegex(ValueError, "kit platform does not match"):
                kits.install(verified, self.top / "must-not-exist")

    def test_refuses_unknown_child_and_changed_installed_tree(self):
        _, _, verified = fixture_package(self.owner, 1, 1, self.plan())
        slot = self.top / "slot"
        with mock.patch.object(kits, "_runtime", return_value=(self.platform, "cp311")):
            kits.install(verified, slot)
            with self.assertRaisesRegex(ValueError, "unrecognized installed"):
                kits.run_installed(verified, slot, "sitecustomize")
            with self.assertRaises(FileExistsError):
                kits.install(verified, slot)
            slot.chmod(0o770)
            with self.assertRaisesRegex(ValueError, "expected a private installed directory"):
                kits.run_installed(verified, slot, "release_lab.kit_control")
            slot.chmod(0o700)
            (slot / "ssh").write_bytes(b"replacement")
            with self.assertRaisesRegex(ValueError, "installed component mismatch"):
                kits.run_installed(verified, slot, "release_lab.kit_control")


class InstalledKitChecks(unittest.TestCase):
    def test_independent_processes_with_packaged_dependencies_and_ssh(self):
        supplied = os.environ.get("LAB_KIT_INPUTS")
        if not supplied:
            self.skipTest("set LAB_KIT_INPUTS to an independently measured local kit plan")
        plan = kits.read_plan(supplied)
        _, _, verified = fixture_package(r.Authority(), 1, 1, plan)
        with tempfile.TemporaryDirectory() as scratch:
            top = Path(scratch)
            kit = top / "kit"
            kits.install(verified, kit)
            ambient = top / "ambient"
            ambient.mkdir()
            (ambient / "sitecustomize.py").write_text("raise ValueError('ambient site')")
            (ambient / "tuf.py").write_text("raise ValueError('ambient module')")
            with mock.patch.dict(os.environ, {"PYTHONPATH": str(ambient),
                                               "LAB_SSH_KEYGEN": "/nonexistent"}):
                for _ in range(2):
                    process = kits.run_installed(verified, kit, "release_lab.kit_control")
                    self.assertEqual(process.returncode, 0, process.stderr.decode())
                    self.assertIn(b"hybrid signature accepted; unauthorized hybrid signer refused",
                                  process.stdout)


if __name__ == "__main__":
    unittest.main()
