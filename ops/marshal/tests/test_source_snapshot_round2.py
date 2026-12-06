"""No-index source snapshots must still observe files outside .git."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from .session_loader import load_public_session


class NoIndexSourceSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Snapshot Test")
        self.git("remote", "add", "origin", "git@github.com:example/demo.git")
        (self.root / "tracked.txt").write_text("committed\n")
        self.git("add", "tracked.txt")
        self.git("commit", "-qm", "base")
        self.base = self.git("rev-parse", "HEAD").decode().strip()
        (self.root / ".git/index").unlink()
        (self.root / "tracked.txt").unlink()
        self.session = load_public_session("source_snapshot_round2", self)
        self.checkout = self.session.PinnedDirectory(
            self.root, os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        )
        self.addCleanup(self.checkout.close)
        self.queries = []

        def query(checkout, verb, *arguments):
            self.queries.append(arguments)
            return self.git(*arguments)

        self.query_patch = patch.object(self.session, "_git_export_query", side_effect=query)
        self.query_patch.start()
        self.addCleanup(self.query_patch.stop)

    def git(self, *arguments):
        return subprocess.check_output(
            ["git", "--no-optional-locks", "-C", str(self.root), *arguments],
            stderr=subprocess.PIPE,
        )

    def snapshot(self):
        return self.session._source_export_snapshot(
            self.checkout, "export-base", self.base, "github.com/example/demo"
        )

    def test_empty_no_checkout_skips_status(self):
        snapshot = self.snapshot()
        self.assertEqual(snapshot[1], ("absent",))
        self.assertEqual(snapshot[2][0], b"")
        self.assertFalse(any(query[0] == "status" for query in self.queries))

    def test_missing_index_with_files_observes_content_changes(self):
        for name in ("tracked.txt", "untracked.txt", ".hidden"):
            with self.subTest(name=name):
                path = self.root / name
                path.write_text("before\n")
                before = self.snapshot()
                path.write_text("after!\n")
                after = self.snapshot()
                self.assertNotEqual(before, after)
                self.assertIn(name.encode(), before[2][0])
                self.assertFalse((self.root / ".git/index").exists())
                path.unlink()

    def test_nonempty_root_always_runs_status(self):
        for name in ("empty-directory", ".hidden-directory"):
            with self.subTest(name=name):
                (self.root / name).mkdir()
                self.queries.clear()
                self.snapshot()
                self.assertTrue(any(query[0] == "status" for query in self.queries))
                (self.root / name).rmdir()

    def test_file_added_after_empty_snapshot_changes_evidence(self):
        before = self.snapshot()
        (self.root / "new.txt").write_text("appeared during export\n")
        self.assertNotEqual(before, self.snapshot())
