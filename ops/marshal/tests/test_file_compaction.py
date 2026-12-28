"""Retention changes the backing journal while preserving the task view."""
import datetime as dt
import json
from unittest import mock

from fleet_marshal.errors import AiLinkError
from fleet_marshal.ledger import utcnow

from .harness import TempCase


class FileCompactionTests(TempCase):
    def setUp(self):
        super().setUp()
        self.local = self.engine()
        self.ledger = self.local.ledger
        self.old = self.submit(self.local, dedupe_key="old-job").task
        self.local.cancel(self.old.task_id, "cancelled by operator")
        self.active = self.submit(self.local, prompt="Check current status").task
        self.future = utcnow() + dt.timedelta(days=8)

    def test_cutoff_dry_run_and_replay(self):
        before = self.local.snapshot()
        raw = self.ledger.store.ledger.read_bytes()
        self.assertEqual(self.ledger.compact()["compacted_tasks"], 0)
        plan = self.ledger.compact(now=self.future)
        self.assertEqual(self.ledger.store.ledger.read_bytes(), raw)
        self.assertEqual(plan["compacted_tasks"], 1)
        self.assertEqual(plan["compacted_records"], before[self.old.task_id].event_count)
        result = self.ledger.compact(now=self.future, execute=True)
        self.assertEqual(plan["bytes_after"], self.ledger.store.ledger.stat().st_size)
        self.assertTrue(result["executed"])
        after = self.local.snapshot()
        self.assertEqual(after[self.active.task_id], before[self.active.task_id])
        summary = after[self.old.task_id]
        self.assertEqual(summary.status, "cancelled")
        public = json.loads(self.run_cli("status", self.old.task_id, "--json", check=True).stdout)
        self.assertTrue(public["compacted"])
        self.assertEqual(public["dedupe_key"], "old-job")
        self.assertFalse({"prompt", "packet", "preflight", "live", "results"} & public.keys())
        row = next(r for r in self.ledger.read_verified() if r["event"] == "ledger_task_summary")
        self.assertLess(len(json.dumps(row["payload"], separators=(",", ":")).encode()), 1024)
        self.assertNotIn(self.old.packet["prompt"], json.dumps(row))
        self.assertEqual(summary.idempotency_keys, before[self.old.task_id].idempotency_keys)
        with self.ledger.transaction(True) as txn:
            self.assertIsNone(txn.append("task_cancelled", self.old.task_id, {},
                                         next(iter(summary.idempotency_keys))))
        self.assertFalse(self.ledger.compact(now=self.future, execute=True)["executed"])
        self.local.cancel(self.active.task_id, "completed after cutover")
        self.assertEqual(self.local.task(self.active.task_id).status, "cancelled")
        self.assertEqual(self.ledger.digest()["tasks"], 2)

    def test_recent_completion_and_expired_result_references(self):
        # Record the completion on day six so it survives the first cut.
        stamp = (self.future - dt.timedelta(days=2)).isoformat()
        with mock.patch("fleet_marshal.ledger.now_iso", return_value=stamp):
            task = self.claimed(self.local, prompt="Finish a separate task")
            self.write_result_file(task)
            self.local.execute(task.task_id, self.coordinator_executor())
        completed = self.local.task(task.task_id)
        self.assertEqual(completed.status, "completed")
        self.ledger.compact(now=self.future, execute=True)
        self.assertEqual(self.local.task(task.task_id), completed)
        self.ledger.compact(now=self.future + dt.timedelta(days=6), execute=True)
        summary = self.local.task(task.task_id)
        self.assertTrue(summary.compacted)
        self.assertEqual(summary.summary()["result_id"], completed.result["result_id"])
        self.assertEqual(summary.summary()["exit_code"], completed.result["exit_code"])
        self.assertFalse(summary.results)
        self.assertEqual(summary.idempotency_keys, completed.idempotency_keys)

    def test_interrupted_publish_and_disabled_retention(self):
        path = self.ledger.store.ledger
        before = path.read_bytes()
        with mock.patch("fleet_marshal.ledger.os.replace", side_effect=OSError("interrupted")):
            with self.assertRaisesRegex(OSError, "interrupted"):
                self.ledger.compact(now=self.future, execute=True)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(len(self.ledger.load()[1]), 2)
        with mock.patch("fleet_marshal.ledger.retention_enabled", return_value=False):
            self.assertFalse(self.ledger.compact(now=self.future, execute=True)["executed"])
        self.assertEqual(path.read_bytes(), before)

    def test_checkpoint_body_cannot_be_truncated(self):
        self.ledger.compact(now=self.future, execute=True)
        path = self.ledger.store.ledger
        path.write_bytes(path.read_bytes().splitlines(keepends=True)[0])
        with self.assertRaises(AiLinkError):
            self.ledger.load()
