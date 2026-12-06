from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from .harness import PACKAGE_ROOT


HELPER = PACKAGE_ROOT / "install" / "atomic-install.py"


def load_helper():
    spec = importlib.util.spec_from_file_location("fleet_marshal_atomic_install", HELPER)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class AtomicInstallTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.helper = load_helper()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def tree(self, name: str, value: str) -> Path:
        target = self.root / name
        target.mkdir()
        (target / "version").write_text(value, encoding="utf-8")
        return target

    @staticmethod
    def portable_exchange(left: Path, right: Path) -> None:
        """Test seam only; production deliberately requires Linux renameat2."""
        temporary = left.parent / ".test-exchange"
        left.rename(temporary)
        right.rename(left)
        temporary.rename(right)

    def test_complete_generation_swaps_and_rolls_back(self) -> None:
        live = self.tree("live", "old")
        staged = self.tree("staged", "new")
        backup = self.root / "rollback"
        with patch.object(self.helper, "_rename_exchange", self.portable_exchange):
            self.helper.swap(staged, live, backup)
        self.assertEqual((live / "version").read_text(), "new")
        self.assertEqual((backup / "version").read_text(), "old")
        with patch.object(self.helper, "_rename_exchange", self.portable_exchange):
            self.helper.rollback(backup, live)
        self.assertEqual((live / "version").read_text(), "old")
        self.assertFalse(backup.exists())

    def test_injected_exchange_failure_leaves_live_generation_untouched(self) -> None:
        live = self.tree("live", "old")
        staged = self.tree("staged", "new")
        backup = self.root / "rollback"
        with patch.object(
            self.helper,
            "_rename_exchange",
            side_effect=self.helper.AtomicInstallError("injected"),
        ):
            with self.assertRaisesRegex(self.helper.AtomicInstallError, "injected"):
                self.helper.swap(staged, live, backup)
        self.assertEqual((live / "version").read_text(), "old")
        self.assertEqual((staged / "version").read_text(), "new")
        self.assertFalse(backup.exists())

    def test_first_install_rolls_back_to_absence(self) -> None:
        staged = self.tree("staged", "new")
        live = self.root / "live"
        backup = self.root / "rollback"
        self.helper.swap(staged, live, backup)
        self.assertTrue(live.is_dir())
        self.helper.rollback(backup, live)
        self.assertFalse(live.exists())

    @unittest.skipUnless(sys.platform == "darwin", "Owner workstation installer contract targets Darwin")
    def test_workstation_installer_failure_restores_runtime_and_preserves_links(self) -> None:
        home = self.root / "workstation-home"
        config = home / ".config" / "ai-link"
        runtime = home / ".local" / "lib" / "ai-link"
        binary = home / ".local" / "bin"
        skill = home / ".agents" / "skills" / "ai-link"
        for path in (config, runtime, binary, skill):
            path.mkdir(parents=True)
        (runtime / "old-generation").write_text("still-live", encoding="utf-8")
        owner_key = config / "owner-ingress.key"
        owner_key.write_bytes(b"x" * 32)
        owner_key.chmod(0o600)
        links = {
            binary / "ai-link": runtime / "ai-link",
            binary / "alink": runtime / "bin" / "alink",
            skill / "SKILL.md": runtime / "SKILL.md",
        }
        for link, target in links.items():
            link.symlink_to(target)
        installer = PACKAGE_ROOT / "install" / "install-ai-link-owner-workstation"
        result = subprocess.run(
            ["bash", str(installer)],
            env={
                **os.environ,
                "HOME": str(home),
                "AI_LINK_INSTALL_TEST_FAIL_AFTER_RUNTIME": "1",
            },
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 70, result.stderr)
        self.assertEqual((runtime / "old-generation").read_text(), "still-live")
        self.assertFalse((binary / "marshal").is_symlink())
        for link, target in links.items():
            self.assertTrue(link.is_symlink())
            self.assertEqual(link.readlink(), target)
