import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch

from fleet_marshal import pro_salvage


class AttemptArchiveTests(unittest.TestCase):
    task = "task-00000000-0000-4000-8000-000000000000"

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.tasks = self.root / "tasks"
        self.directory = self.tasks / self.task / "attempt-1"
        self.directory.mkdir(parents=True)
        self.receipt = self.directory / "salvage-receipt.json"

    def archive(self, claim=True):
        return pro_salvage.archive(self.root, "example", self.task, 1, "a" * 64,
                                   None, self.directory, claim, self.root)

    def test_failed_pin_restores_alternate_history_without_project(self):
        self.enterContext(patch.dict(os.environ, HOME=str(self.root)))

        def git(repo, *args):
            return subprocess.run(["git", "-C", str(repo), "-c", "user.name=test",
                                   "-c", "user.email=test@localhost", "-c", "commit.gpgsign=false",
                                   *args], check=True, capture_output=True, text=True).stdout.strip()

        project = self.root / "project"
        tree = self.root / "attempt-1"
        restored = self.root / "restored"
        for repo in (project, tree, restored):
            repo.mkdir()
            git(repo, "init", "-q")
        (project / "original").write_text("borrowed")
        git(project, "add", "original")
        git(project, "commit", "-qm", "base")
        base = git(project, "rev-parse", "HEAD")
        (tree / ".git/objects/info/alternates").write_text(str(project / ".git/objects") + "\n")
        tree.with_suffix(".isolated").write_text(json.dumps({"base_sha": base}))
        git(tree, "checkout", "-qb", "work", base)
        (tree / "new").write_text("local")
        git(tree, "add", "new")
        git(tree, "commit", "-qm", "attempt")

        def salvage(claim=True):
            return pro_salvage.archive(self.root, "example", self.task, 1, "a" * 64,
                                       tree, self.directory, claim, project)

        with patch.object(pro_salvage, "pin_salvage_base", return_value=False) as pin:
            record = salvage()
            pin.assert_called_once()
        bundle = self.root / "work.bundle"
        with tarfile.open(record["archive_path"]) as archive:
            bundle.write_bytes(archive.extractfile("work.bundle").read())
        git(restored, "bundle", "verify", str(bundle))
        git(restored, "fetch", str(bundle), "refs/heads/work")
        self.assertEqual(git(restored, "show", "FETCH_HEAD^:original"), "borrowed")
        self.assertEqual(git(restored, "show", "FETCH_HEAD:new"), "local")

        legacy = json.loads(self.receipt.read_text())
        del legacy["bundle_verified"]
        self.receipt.write_text(json.dumps(legacy))
        with self.assertRaisesRegex(ValueError, "unverified salvage bundle"):
            salvage([record])
        run_git = pro_salvage.host_git.run_task_git

        def reject_bundle(repo, *args, **kwargs):
            if args[:2] == ("bundle", "verify"):
                raise subprocess.CalledProcessError(1, args)
            return run_git(repo, *args, **kwargs)

        # Without a pinned base the bundle is verified inside the attempt tree.
        with patch.object(pro_salvage.host_git, "run_task_git", reject_bundle), \
                patch.object(pro_salvage, "pin_salvage_base", return_value=False):
            with self.assertRaisesRegex(ValueError, "salvage bundle verification failed"):
                salvage()
        self.assertEqual(json.loads(self.receipt.read_text()), legacy)
        self.assertEqual((tree / "new").read_text(), "local")

    def expired_archive(self, attempt):
        directory = self.directory.with_name(f"attempt-{attempt}")
        directory.mkdir(exist_ok=True)
        store = self.root / "salvage"
        store.mkdir(exist_ok=True)
        path = store / f"{self.task}-example-attempt-{attempt}-2026-01-01-{'a' * 16}.tar.gz"
        path.write_bytes(b"archive")
        old = time.time() - pro_salvage.ARCHIVE_TTL_SECONDS - 60
        os.utime(path, (old, old))
        receipt = directory / "salvage-receipt.json"
        receipt.write_text(json.dumps({"receipt": {"archive_path": str(path), "attempt": attempt}}))
        return path, receipt

    def test_full_attempt_and_second_phase_inventory(self):
        names = ("packet.txt", "finalizer.out", "stdout.raw", "stdout.log", "stderr.log",
                 "worktree-baseline.json", "acceptance.json", "restore.json", ".hidden",
                 "nested/payload", "terminal-1/final", "work.bundle", "attempt/worktree")
        for name in names:
            path = self.directory / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(name.encode())
        record = self.archive()
        with tarfile.open(record["archive_path"]) as tar:
            for name in names:
                member = "attempt/" + name if name in ("work.bundle", "attempt/worktree") else name
                self.assertEqual(tar.extractfile(member).read(), name.encode())
        changed = self.directory / "stdout.raw"
        changed.unlink()
        with self.assertRaisesRegex(ValueError, "work changed"):
            self.archive([record])
        changed.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "work changed"):
            self.archive([record])
        changed.write_bytes(b"stdout.raw")
        (self.directory / "new").touch()
        with self.assertRaisesRegex(ValueError, "work changed"):
            self.archive([record])

    def test_wrong_tar_member_bytes_preserve_untouched_source(self):
        packet = self.directory / "packet.txt"
        packet.write_bytes(b"good")
        original = tarfile.TarFile.addfile

        def substitute(tar, member, fileobj=None):
            if member.name == "packet.txt":
                fileobj = io.BytesIO(b"tampered")
            return original(tar, member, fileobj)

        with patch.object(tarfile.TarFile, "addfile", substitute):
            with self.assertRaisesRegex(ValueError, "changed while archiving"):
                self.archive()
        self.assertFalse(self.receipt.exists())
        self.assertEqual(packet.read_bytes(), b"good")

    def test_interrupted_tree_deletion_only_accepts_archived_remainder(self):
        tree = self.root / "attempt-1"
        tree.mkdir()
        (tree / "first").write_bytes(b"archived")
        (tree / "second").write_bytes(b"remaining")
        archive = self.root / "work.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(tree, "worktree")
        info = tree.stat()
        identity = [info.st_dev, info.st_ino, info.st_mode]
        pending = tree.with_suffix(".deleting")
        tree.rename(pending)
        (pending / "first").unlink()
        pro_salvage.verify_pending_tree(pending, identity, archive)
        (pending / "second").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "changed file"):
            pro_salvage.verify_pending_tree(pending, identity, archive)
        (pending / "second").unlink()
        (pending / "new").touch()
        with self.assertRaisesRegex(ValueError, "new file"):
            pro_salvage.verify_pending_tree(pending, identity, archive)

    def test_old_inventory_requires_fresh_archive(self):
        record = self.archive()
        saved = json.loads(self.receipt.read_bytes())
        del saved["inventory_version"]
        self.receipt.write_text(json.dumps(saved))
        with self.assertRaisesRegex(ValueError, "work changed"):
            self.archive([record])
        fresh = self.archive()
        self.assertNotEqual(fresh, record)
        self.assertEqual(self.archive([fresh]), fresh)

    def test_ttl_then_signed_cleanup_and_metadata_expiry(self):
        (self.directory / "packet.txt").write_text("packet")
        record = self.archive()
        self.archive([record])
        (self.directory / "cleaned.json").write_text('{"state":"cleaned"}')
        path = Path(record["archive_path"])
        pro_salvage.expire(self.root)
        self.assertTrue(path.exists())
        old = time.time() - 25 * 3600
        os.utime(path, (old, old))
        pro_salvage.expire(self.root)
        pro_salvage.expire(self.root)
        self.assertFalse(path.exists())
        self.assertFalse(self.receipt.exists())
        self.assertIsNone(self.archive([record]))
        pro_salvage.expire_archived_attempts(self.tasks, self.task, 1, [record], {})
        self.assertFalse(self.directory.exists())

    def test_bad_receipts_do_not_block_expired_archives_or_legacy_receipts(self):
        malformed, malformed_receipt = self.expired_archive(1)
        malformed_receipt.write_text("{")
        unreadable, unreadable_receipt = self.expired_archive(2)
        healthy, healthy_receipt = self.expired_archive(3)
        orphan, legacy_receipt = self.expired_archive(4)
        orphan.unlink()
        legacy = json.loads(legacy_receipt.read_text())
        legacy["expired_archive"] = legacy["receipt"]
        legacy_receipt.write_text(json.dumps(legacy))
        real_open = os.open

        def opening(path, flags):
            if path == unreadable_receipt:
                raise PermissionError("receipt is unreadable")
            return real_open(path, flags)

        with patch.object(pro_salvage.os, "open", side_effect=opening), \
                self.assertLogs(pro_salvage.__name__, "WARNING") as logs:
            pro_salvage.expire(self.root)
        for receipt in (malformed_receipt, unreadable_receipt):
            self.assertTrue(receipt.exists())
            self.assertTrue(any(str(receipt) in message for message in logs.output))
        for removed in (malformed, unreadable, healthy, healthy_receipt, legacy_receipt):
            self.assertFalse(removed.exists(), removed)
        self.assertEqual(list((self.root / "salvage").iterdir()), [])

    def test_expiry_retries_pending_archive_without_blocking_other_items(self):
        path, receipt = self.expired_archive(1)
        pending = path.with_name(pro_salvage.EXPIRING_ARCHIVE + path.name)
        path.rename(pending)
        os.utime(pending, None)
        other, _ = self.expired_archive(2)
        real_unlink = Path.unlink

        def unlinking(entry, *args, **kwargs):
            if entry == pending:
                raise PermissionError("temporarily unable to unlink pending archive")
            return real_unlink(entry, *args, **kwargs)

        with patch.object(Path, "unlink", unlinking), self.assertLogs(pro_salvage.__name__, "WARNING") as logs:
            pro_salvage.expire(self.root)
        self.assertIn(pending.name, logs.output[0])
        self.assertTrue(pending.exists())
        self.assertFalse(other.exists())
        self.assertFalse(receipt.exists())
        pro_salvage.expire(self.root)
        self.assertFalse(pending.exists())

    def test_expiry_requires_state_owner_even_without_archive_store(self):
        with patch.object(pro_salvage.os, "geteuid", return_value=self.root.stat().st_uid + 1):
            with self.assertRaisesRegex(PermissionError, "salvage expiry requires owner uid"):
                pro_salvage.expire(self.root)

    def test_premature_disappearance_preserves_attempt(self):
        record = self.archive()
        self.archive([record])
        (self.directory / "cleaned.json").write_text('{"state":"cleaned"}')
        Path(record["archive_path"]).unlink()
        with self.assertRaisesRegex(ValueError, "archive digest changed"):
            self.archive([record])
        with self.assertRaisesRegex(ValueError, "archive changed"):
            pro_salvage.expire_archived_attempts(self.tasks, self.task, 1, [record])
        self.assertTrue(self.directory.exists())
