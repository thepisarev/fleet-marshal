import importlib.machinery
import json
import os
import subprocess
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

REAL_RUN = subprocess.run

c = importlib.machinery.SourceFileLoader("dependency_cache", str(Path(__file__).with_name("worker-cache"))).load_module()


class CleanupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.task = "task-" + "a" * 8 + "-" + "b" * 4 + "-" + "c" * 4 + "-" + "d" * 4 + "-" + "e" * 12
        self.meta = self.root / "ai-link-codex/tasks" / self.task / "attempt-1/meta.json"
        self.tree = self.root / "ai-link-codex/worktrees" / self.task[5:] / "attempt-1"
        self.meta.parent.mkdir(parents=True)
        (self.tree / "node_modules").mkdir(parents=True)
        (self.tree / "node_modules/package.js").write_text("dependency")
        (self.tree / "source.ts").write_text("source")
        (self.tree / ".git").write_text("preserved git")
        (self.meta.parent / "result.patch").write_text("preserved result")
        self.set_meta()
        # Removal holds the endpoint claim guard and stages in the worker's
        # project directory.
        locks = self.root / "ai-link-codex/run/task-locks"
        locks.mkdir(parents=True)
        (locks / ".claim.guard").touch()
        (self.root / "claude-worker/projects").mkdir(parents=True)
        self.scope = patch.multiple(c, ACCOUNT_HOME=self.root, ROOT=self.root / "claude-worker")
        self.scope.start()
        self.addCleanup(self.scope.stop)
        self.git = patch.object(c.subprocess, "run", return_value=type("Result", (), {"returncode": 0, "stdout": b"", "stderr": b""})())
        self.git.start()
        self.addCleanup(self.git.stop)
        # The recovery gate demands its own open-directory canary in the lsof
        # scan (337f068). Feed the real parser a scan in which only this
        # process holds the target, i.e. nothing else uses the tree.
        real_tree_unused = c.tree_unused

        def scanned(target, fd, *, scan=None, roots=None):
            if scan is None:
                record = f"p{os.getpid()}\0f{fd}\0tDIR\0n{os.path.realpath(target)}\0"
                scan = type("Result", (), {"returncode": 0, "stdout": record.encode(), "stderr": b""})()
            return real_tree_unused(target, fd, scan=scan, roots=roots)

        self.lsof = patch.object(c, "tree_unused", side_effect=scanned)
        self.lsof.start()
        self.addCleanup(self.lsof.stop)

    def set_meta(self, state="done", code=0, age=180):
        self.meta.write_text(json.dumps({"state": state, "exit_code": code}))
        os.utime(self.meta, (time.time()-age, time.time()-age))

    def test_only_dependencies_removed_and_idempotent(self):
        self.assertEqual(c.prune_codex_dependencies(), 1)
        self.assertEqual(c.prune_codex_dependencies(), 0)
        for p in [self.tree/"source.ts", self.tree/".git", self.meta, self.meta.parent/"result.patch"]:
            self.assertTrue(p.exists())

    def test_nonterminal_and_finalize_preserved(self):
        # Since 47f4dc4/9649fb4 any terminal attempt sheds its dependencies
        # regardless of exit status; only live work and finalization keep them.
        for state in ("waiting", "running", "starting"):
            self.set_meta(state, 0, 180)
            self.assertEqual(c.prune_codex_dependencies(), 0)
        self.set_meta()
        (self.meta.parent/"needs-finalize.json").write_text("{}")
        self.assertEqual(c.prune_codex_dependencies(), 0)

    def test_terminal_attempt_pruned_without_exit_status(self):
        for state, code in (("failed", 1), ("crashed", None), ("cancelled", False)):
            (self.tree / "node_modules").mkdir(exist_ok=True)
            self.set_meta(state, code, 0)
            self.assertEqual(c.prune_codex_dependencies(), 1, state)
            self.assertTrue((self.tree / "source.ts").exists())

    def test_live_or_unreadable_pid_preserved(self):
        marker = self.meta.parent/"runner.pid"
        for value in [str(os.getpid()), "bad", "0"]:
            marker.write_text(value)
            self.assertEqual(c.prune_codex_dependencies(), 0)

    def test_tracked_and_failed_git_check_preserved(self):
        for rc, output in [(0, b"node_modules/source.js"), (1, b"")]:
            with patch.object(c.subprocess, "run", return_value=type("Result", (), {"returncode":rc,"stdout":output,"stderr":b""})()):
                self.assertEqual(c.prune_codex_dependencies(), 0)

    def test_symlink_target_and_symlink_metadata_preserved(self):
        dep=self.tree/"node_modules"
        outside=self.root/"outside"
        dep.rename(outside); dep.symlink_to(outside)
        self.assertEqual(c.prune_codex_dependencies(),0)
        dep.unlink(); outside.rename(dep)
        self.meta.rename(self.root/"meta.json");self.meta.symlink_to(self.root/"meta.json")
        self.assertEqual(c.prune_codex_dependencies(),0)

    def test_dead_pid_allows_cleanup(self):
        (self.meta.parent/"child.pid").write_text("999999")
        with patch.object(c.os, "kill", side_effect=ProcessLookupError):
            self.assertEqual(c.prune_codex_dependencies(),1)

    def test_dependencies_referenced_by_other_attempt_preserved(self):
        other = self.tree.parent / "attempt-2"
        other.mkdir()
        (other / "node_modules").symlink_to(self.tree / "node_modules")
        self.assertEqual(c.prune_codex_dependencies(), 0)
        self.assertTrue((other / "node_modules/package.js").exists())

    def test_invalid_metadata_preserved(self):
        self.meta.write_text("[]")
        os.utime(self.meta, (0, 0))
        self.assertEqual(c.prune_codex_dependencies(), 0)

    def test_git_is_bound_to_attempt_not_inherited_environment(self):
        (self.tree / ".git").unlink()
        REAL_RUN(["git", "init", "-q", str(self.tree)], check=True)
        projects = self.root / "registered-projects"
        project_objects = projects / "demo/.git/objects"
        project_objects.mkdir(parents=True)
        (self.tree / ".git/objects/info/alternates").write_bytes(os.fsencode(project_objects) + b"\n")
        self.meta.write_text(json.dumps({"state": "done", "project": "demo"}))
        REAL_RUN(["git", "-C", str(self.tree), "add", "node_modules"], check=True)
        helper = Path(__file__).resolve().parents[1] / "marshal/fleet_marshal/host_git.py"

        def invoke(argv, **options):
            if "--read-executor-profile" in argv:
                self.assertEqual(argv[2:], [str(c.ENDPOINT_PROFILE.with_name("ai-link-verify-capability")),
                                             "--read-executor-profile", str(c.ENDPOINT_PROFILE.with_suffix(""))])
                return subprocess.CompletedProcess(argv, 0, f"projects_dir\t{projects}\n", "")
            self.assertIn(argv[2], ("/usr/local/lib/ai-link/fleet_marshal/host_git.py",
                                    "/usr/local/lib/ai-link/ai_link/host_git.py"))
            return REAL_RUN([*argv[:2], str(helper), *argv[3:]], **options)

        with patch.dict(os.environ, HOME=str(self.root), GIT_DIR="/unrelated", GIT_WORK_TREE="/unrelated"), \
             patch.object(c.subprocess, "run", side_effect=invoke) as run:
            self.assertEqual(c.prune_codex_dependencies(), 0)
            self.assertEqual(run.call_args.args[0][3:], [
                "--expected-alternates", str(project_objects), str(self.tree), "ls-files", "--", "node_modules"])
            self.assertTrue((self.tree / "node_modules/package.js").exists())
            (self.tree / ".git").rename(self.tree / "saved-metadata")
            run.reset_mock()
            self.assertEqual(c.prune_codex_dependencies(), 0)
            run.assert_not_called()

    def test_codex_exception_does_not_block_worker_cleanup(self):
        for name in ("identities", "projects", "run"):
            (c.ROOT / name).mkdir(parents=True, exist_ok=True)
        leftover = c.ROOT / "projects/.pruned.123.456"
        leftover.mkdir()
        with patch.object(c, "prune_codex_dependencies", side_effect=FileNotFoundError("raced")):
            self.assertEqual(c.prune(), 1)
        self.assertFalse(leftover.exists())


if __name__ == "__main__":
    unittest.main()
