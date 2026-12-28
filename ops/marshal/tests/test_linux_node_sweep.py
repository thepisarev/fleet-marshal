import fcntl
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fleet_marshal import linux_node_sweep as sweep


class LinuxNodeSweepTests(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory())
        self.home = Path(temporary).resolve()
        self.root = self.home / ".local/share/ai-link-codex"
        self.locks = self.root / "run/task-locks"
        for path in (self.locks, self.root / "tasks", self.root / "worktrees"):
            path.mkdir(parents=True)
        self.now = 1_800_000_000
        self.expired = self.now - sweep.RETENTION_SECONDS - 1

    def attempt(self, prefix, *, fresh=False):
        task = f"{prefix}000000-0000-4000-8000-000000000000"
        directory = self.root / "tasks" / f"task-{task}" / "attempt-1"
        tree = self.root / "worktrees" / task / "attempt-1"
        for path in (directory, tree):
            path.mkdir(parents=True)
            (path / "data").write_bytes(b"attempt")
            os.utime(path, (self.expired, self.now if fresh else self.expired))
        return task, directory, tree

    def test_sweep_removes_only_expired_unlocked_attempts(self):
        _, directory, tree = self.attempt("10")
        recent = self.attempt("20", fresh=True)
        locked = self.attempt("30")
        active = self.attempt("40")
        restore = self.attempt("50")
        (self.locks / f"{locked[0]}.attempt-1.lock").mkdir()
        (restore[1] / ".restore.lock").mkdir()
        os.utime(restore[1], (self.expired, self.expired))
        slot = self.locks / "sweep-40"
        slot.mkdir()
        credentials = self.home / ".codex/auth.json"
        checkout = self.home / "projects/example"
        for path in (credentials, checkout):
            path.parent.mkdir()
            path.write_bytes(b"keep")
        (tree / "external").symlink_to(credentials.parent, target_is_directory=True)
        os.utime(tree, (self.expired, self.expired))
        # Result snapshots are sealed by the endpoint before retention.
        directory.chmod(0o500)
        fd = os.open(slot, os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH)
            report = sweep.sweep(self.root, now=self.now, mounts=[])
        finally:
            os.close(fd)
        self.assertEqual(report["removed"], 2)
        self.assertEqual(report["busy"], 3)
        self.assertGreaterEqual(report["bytes"], len(b"attempt") * 2)
        self.assertFalse(directory.exists())
        self.assertFalse(tree.exists())
        for _, directory, tree in (recent, locked, active, restore):
            self.assertTrue(directory.exists())
            self.assertTrue(tree.exists())
        for path in (credentials, checkout):
            self.assertEqual(path.read_bytes(), b"keep")

    def test_sweep_keeps_attempts_waiting_for_finalisation(self):
        _, waiting, waiting_tree = self.attempt("60")
        (waiting / "needs-finalize.json").write_bytes(b"{}")
        os.utime(waiting, (self.expired, self.expired))
        _, done, done_tree = self.attempt("70")
        (done / "needs-finalize.json").write_bytes(b"{}")
        (done / "meta.json").write_bytes(b"{}")
        os.utime(done, (self.expired, self.expired))
        report = sweep.sweep(self.root, now=self.now, mounts=[])
        self.assertTrue(waiting.exists())
        self.assertTrue(waiting_tree.exists())
        self.assertEqual(report.get("kept"), 1)
        self.assertFalse(done.exists())
        self.assertFalse(done_tree.exists())

    def test_sweep_preserves_mounted_work_and_reports_failure(self):
        _, directory, tree = self.attempt("10")
        report = sweep.sweep(self.root, now=self.now, mounts=[tree / "mounted"])
        self.assertEqual(report["errors"], 1)
        self.assertEqual(report["removed"], 0)
        self.assertTrue(directory.exists())
        self.assertTrue(tree.exists())

    def test_last_sweep_summary_is_published_for_health(self):
        self.attempt("10")
        path = self.home / "last.json"
        with (patch.object(sweep, "report_path", return_value=path),
              patch.object(sweep, "mountpoints", return_value=[]),
              patch.object(sweep.time, "time", return_value=self.now)):
            self.assertIsNone(sweep.last_sweep("codex"))
            self.assertEqual(sweep.run_sweep(self.root, "codex"), 0)
            self.assertEqual(sweep.last_sweep("codex")["removed"], 2)
            path.unlink()
            path.symlink_to(self.home / "unrelated")
            self.assertIsNone(sweep.last_sweep("codex"))

    def test_daily_timer_install_and_removal_are_per_executor(self):
        def publish(path, data, mode):
            path.write_bytes(data)
            path.chmod(mode)

        self.enterContext(patch.object(sweep, "UNIT_DIR", self.home))
        run = self.enterContext(patch.object(sweep.subprocess, "run"))
        sweep.install_timer("claude", publish)
        sweep.install_timer("codex", publish)
        timer = self.home / "ai-link-codex-sweep.timer"
        service = self.home / "ai-link-codex-sweep.service"
        self.assertIn("OnCalendar=daily", timer.read_text())
        self.assertIn("User=ai-link-codex", service.read_text())
        self.assertIn("ai-link-codex-linux-task sweep-attempts", service.read_text())
        sweep.uninstall_timer("codex")
        self.assertFalse(timer.exists())
        self.assertFalse(service.exists())
        self.assertTrue((self.home / "ai-link-claude-sweep.timer").exists())
        run.assert_any_call(["systemctl", "disable", "--now", timer.name], check=True)
