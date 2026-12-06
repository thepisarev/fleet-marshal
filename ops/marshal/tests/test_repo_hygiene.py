"""Repository hygiene.

Running the suite in place produces `__pycache__` next to the sources. A commit
that carries bytecode is noise at best and a stale-artifact hazard at worst, so
this is checked rather than remembered.
"""

from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

from .harness import PACKAGE_ROOT


def git_output(*args: str, cwd: Path) -> str:
    result = subprocess.run(
        ["git", *args], cwd=str(cwd), text=True, capture_output=True, check=False
    )
    if result.returncode:
        raise unittest.SkipTest(f"git {' '.join(args)} unavailable here")
    return result.stdout


class TrackedFileTests(unittest.TestCase):
    def test_no_python_bytecode_is_tracked(self):
        toplevel = git_output("rev-parse", "--show-toplevel", cwd=PACKAGE_ROOT).strip()
        tracked = git_output("ls-files", cwd=Path(toplevel)).splitlines()
        self.assertTrue(tracked, "expected a non-empty file list")
        offenders = [
            path
            for path in tracked
            if "__pycache__" in path or path.endswith((".pyc", ".pyo"))
        ]
        self.assertEqual(offenders, [], f"bytecode must never be committed: {offenders[:10]}")

    def test_the_package_ignores_its_own_bytecode(self):
        ignore = PACKAGE_ROOT / ".gitignore"
        self.assertTrue(ignore.is_file())
        body = ignore.read_text(encoding="utf-8")
        self.assertIn("__pycache__/", body)
        self.assertIn("*.py[cod]", body)


if __name__ == "__main__":
    unittest.main()
