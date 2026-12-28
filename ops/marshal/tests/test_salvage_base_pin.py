"""The salvage bundle prerequisite stays reachable from the project."""
import subprocess
import tempfile
import unittest
from pathlib import Path

from fleet_marshal.pro_salvage import pin_salvage_base


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True,
                          capture_output=True, text=True).stdout.strip()


class SalvageBasePinTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name) / "project"
        self.repo.mkdir()
        git(self.repo, "init", "-q")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q",
            "--allow-empty", "-m", "base")
        self.base = git(self.repo, "rev-parse", "HEAD")

    def tearDown(self):
        self.tmp.cleanup()

    def test_pin_survives_branch_rewrite_and_gc(self):
        task = "task-00000000-0000-4000-8000-000000000000"
        self.assertTrue(pin_salvage_base(self.repo, self.base.encode(), task, 1))
        ref = f"refs/ai-link/salvage-base/{task}/attempt-1"
        self.assertEqual(git(self.repo, "rev-parse", ref), self.base)
        # Rewrite the only branch away from the base and collect garbage.
        git(self.repo, "checkout", "-q", "--orphan", "other")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q",
            "--allow-empty", "-m", "unrelated")
        branch = git(self.repo, "for-each-ref", "--format=%(refname)", "refs/heads/")
        for name in branch.splitlines():
            if name != "refs/heads/other":
                git(self.repo, "update-ref", "-d", name)
        git(self.repo, "reflog", "expire", "--expire=now", "--all")
        git(self.repo, "gc", "-q", "--prune=now")
        git(self.repo, "cat-file", "-e", f"{self.base}^{{commit}}")

    def test_missing_project_or_commit_is_not_pinned(self):
        task = "task-00000000-0000-4000-8000-000000000001"
        self.assertFalse(pin_salvage_base(Path(self.tmp.name) / "absent", self.base.encode(), task, 1))
        self.assertFalse(pin_salvage_base(self.repo, b"f" * 40, task, 1))


if __name__ == "__main__":
    unittest.main()
