"""File ledger capacity and explicit recovery of an interrupted append."""

import datetime as dt
import stat
from unittest import mock

from fleet_marshal.errors import AiLinkError
from fleet_marshal.ledger import utcnow
from fleet_marshal.util import canonical_json

from .harness import TempCase


class LedgerLimitTests(TempCase):
    def setUp(self):
        super().setUp()
        self.local = self.engine()
        self.ledger = self.local.ledger
        self.path = self.ledger.store.ledger
        self.task = self.submit(self.local, prompt="Review " + "x" * 4000).task
        self.prefix = self.path.read_bytes()

    def test_append_budget_includes_newline_and_preserves_compaction(self):
        args = ("task_cancelled", self.task.task_id,
                {"reason": "é", "cancelled_by": "owner"}, "cancel:0")
        with self.ledger.transaction(True) as txn, mock.patch.object(self.ledger, "write_record"):
            record = txn.append(*args)
        size = len(self.prefix) + len(canonical_json(record)) + 1
        with mock.patch("fleet_marshal.ledger.MAX_LEDGER_BYTES", size - 1):
            with self.ledger.transaction(True) as txn:
                with self.assertRaisesRegex(AiLinkError, "supported size"):
                    txn.append(*args)
                self.assertFalse(txn.has_key(self.task.task_id, "cancel:0"))
            self.assertEqual(self.path.read_bytes(), self.prefix)
            self.assertEqual(self.local.task(self.task.task_id).status, self.task.status)
        with mock.patch("fleet_marshal.ledger.MAX_LEDGER_BYTES", size):
            with self.ledger.transaction(True) as txn:
                txn.append(*args)
            self.assertEqual(self.path.stat().st_size, size)
            self.assertEqual(self.local.task(self.task.task_id).status, "cancelled")
            result = self.ledger.compact(execute=True, now=utcnow() + dt.timedelta(days=8))
            self.assertTrue(result["executed"])
            self.assertTrue(self.local.task(self.task.task_id).compacted)

    def test_early_compaction_respects_manual_migration_and_cooldown(self):
        self.local.cancel(self.task.task_id, "old")
        future = utcnow() + dt.timedelta(days=8)
        size = self.path.stat().st_size
        with mock.patch("fleet_marshal.ledger.MAX_LEDGER_BYTES", size), \
                mock.patch("fleet_marshal.ledger.utcnow", return_value=future), \
                mock.patch.object(self.ledger, "compact", wraps=self.ledger.compact) as compact:
            for _ in range(2):
                with self.ledger.transaction(True) as txn:
                    self.assertFalse(txn.task(self.task.task_id).compacted)
            compact.assert_called_once_with(scheduled=True, execute=True)

    def test_early_compaction_refreshes_projection_before_append(self):
        self.local.cancel(self.task.task_id, "old")
        future = utcnow() + dt.timedelta(days=8)
        self.ledger.compact(execute=True, now=future)
        task = self.submit(self.local, prompt="Second " + "x" * 4000).task
        self.local.cancel(task.task_id, "eligible")
        active = self.submit(self.local, prompt="new").task
        size = self.path.stat().st_size
        with mock.patch("fleet_marshal.ledger.MAX_LEDGER_BYTES", size), \
                mock.patch("fleet_marshal.ledger.utcnow", return_value=future):
            self.local.cancel(active.task_id, "fits after compaction")
            self.assertTrue(self.local.task(task.task_id).compacted)
            self.assertEqual(self.local.task(active.task_id).status, "cancelled")

    def test_disabled_retention_skips_early_compaction(self):
        with mock.patch("fleet_marshal.ledger.MAX_LEDGER_BYTES", len(self.prefix)), \
                mock.patch("fleet_marshal.ledger.retention_enabled", return_value=False), \
                mock.patch.object(self.ledger, "compact") as compact:
            with self.ledger.transaction(True):
                pass
            compact.assert_not_called()

    def test_recovery_requires_explicit_call_and_keeps_original_tail(self):
        tail = b'{"schema_version":2,"payload":"\xd0'
        self.path.write_bytes(self.prefix + tail)
        with self.assertRaisesRegex(AiLinkError, "truncated"):
            self.ledger.load()
        self.assertEqual(self.path.read_bytes(), self.prefix + tail)
        with mock.patch("fleet_marshal.ledger.MAX_LEDGER_BYTES", len(self.prefix)):
            backup = self.ledger.recover_truncated_tail()
        self.assertEqual(backup.read_bytes(), tail)
        self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o600)
        self.assertEqual(self.path.read_bytes(), self.prefix)
        self.assertEqual(self.local.task(self.task.task_id), self.task)
        with self.assertRaisesRegex(AiLinkError, "no truncated"):
            self.ledger.recover_truncated_tail()
        self.local.cancel(self.task.task_id, "after recovery")
        self.assertEqual(self.local.task(self.task.task_id).status, "cancelled")

    def test_recovery_refuses_corrupt_prefix_and_complete_bad_lines(self):
        for bad in (self.prefix + b"malformed\n", self.prefix + b"malformed\n{"):
            self.path.write_bytes(bad)
            with self.assertRaises(AiLinkError):
                self.ledger.recover_truncated_tail()
            self.assertEqual(self.path.read_bytes(), bad)

    def test_backup_sync_failure_leaves_source_intact(self):
        interrupted = self.prefix + b"{"
        self.path.write_bytes(interrupted)
        with mock.patch("fleet_marshal.ledger.os.fsync", side_effect=OSError("disk full")):
            with self.assertRaisesRegex(OSError, "disk full"):
                self.ledger.recover_truncated_tail()
        self.assertEqual(self.path.read_bytes(), interrupted)
        self.assertEqual(list(self.path.parent.glob("ledger-tail-*")), [])
