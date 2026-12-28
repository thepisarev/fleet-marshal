"""Retention windows, result recovery and public state across multiple cuts."""
import datetime as dt
import json
from dataclasses import replace
from unittest.mock import patch

from fleet_marshal.adapters import CommandOutcome, FakeExecutor
from fleet_marshal.compaction import original_record
from fleet_marshal.delegation import MAC_CODEX
from fleet_marshal.results import recovery_hold
from fleet_marshal.util import parse_iso

from .test_pro_start_lifecycle import ProStartLifecycleCase


class CompactionSelectionTests(ProStartLifecycleCase):
    def completed(self, engine):
        claimed = self.claimed(engine, mode="ask", memory_policy="clean")
        self.write_result_file(claimed, commit=None)
        self.assertEqual(engine.execute(claimed.task_id, self.coordinator_executor()).status, "completed")
        return engine.task(claimed.task_id)

    def defer(self, engine, task, stamp, *, blocked=False):
        with patch("fleet_marshal.ledger.now_iso", return_value=stamp.isoformat()):
            with engine.ledger.transaction(True) as txn:
                txn.append("terminal_cleanup_deferred", task.task_id, {
                    "attempt": task.attempt, "failure_count": 1,
                    "next_retry_at": None if blocked else (stamp + dt.timedelta(hours=1)).isoformat(),
                    "detail": "endpoint unavailable",
                }, "late-cleanup")

    def test_blocked_cleanup_retains_full_history_until_owner_retry(self):
        engine = self.engine()
        task = self.completed(engine)
        self.assertTrue(task.prompt_accepted)
        self.assertIsNotNone(task.preflight)
        late = parse_iso(task.updated_at) + dt.timedelta(days=9)
        unrelated = self.submit(engine).task
        engine.cancel(unrelated.task_id, "retire")
        self.defer(engine, task, late, blocked=True)
        before = engine.task(task.task_id)
        plan = engine.ledger.compact(execute=True, now=late)
        self.assertEqual(plan["compacted_tasks"], 1)
        self.assertTrue(engine.task(unrelated.task_id).compacted)
        self.assertEqual(plan["recovery_tasks"][task.task_id], "blocked_cleanup")
        restored = engine.task(task.task_id)
        self.assertFalse(restored.compacted)
        self.assertEqual(restored, before)
        self.assertEqual(restored.terminal_cleanup["state"], "blocked")
        retried = engine.retry_terminal_cleanup(task.task_id)
        self.assertEqual(retried.terminal_cleanup["state"], "pending")
        outcome = engine.reconcile_terminal_cleanup(task.task_id, FakeExecutor())
        self.assertEqual(outcome.exit_code, 0)
        self.assertEqual(engine.task(task.task_id).terminal_cleanup["state"], "completed")

    def test_cleanup_event_on_already_summarized_task_folds_at_second_cut(self):
        engine = self.engine()
        task = self.completed(engine)
        late = parse_iso(task.updated_at) + dt.timedelta(days=9)
        self.assertTrue(engine.ledger.compact(execute=True, now=late)["executed"])
        second = self.submit(engine).task
        engine.cancel(second.task_id, "retire")
        self.defer(engine, task, late)
        before = engine.task(task.task_id).summary()
        self.assertTrue(engine.ledger.compact(execute=True, now=late)["executed"])
        originals = [r for p in engine.ledger.read_verified() if (r := original_record(p))]
        self.assertEqual(originals, [])
        self.assertEqual(engine.task(task.task_id).summary(), before)
        self.assertFalse(engine.ledger.compact(execute=True, now=late + dt.timedelta(days=8))["executed"])

    def test_protected_task_survives_and_transfer_rescue_can_still_append(self):
        engine = self.engine()
        task = self.codex_task(engine)
        engine.claim(MAC_CODEX, task_id=task.task_id)

        def handler(command):
            if command.purpose == "codex-start":
                return CommandOutcome(0, self.accepted_bytes(engine, task))
            if command.purpose == "codex-get":
                return CommandOutcome(75, b"", b"terminal snapshot freeze is busy; retry transfer only\n")
            return None

        engine.execute(task.task_id, FakeExecutor(handler=handler))
        engine.reconcile_terminal_transfer(task.task_id, FakeExecutor(), retry_attempts=20)
        failed = engine.task(task.task_id)
        self.assertEqual(failed.failure["stage"], "terminal-transfer")
        self.assertEqual(recovery_hold(replace(failed, unfinished_transfers=set())), "transfer_rescue")
        sibling = self.submit(engine).task
        engine.cancel(sibling.task_id, "retire")
        when = parse_iso(failed.updated_at) + dt.timedelta(days=10)
        for execute in (False, True):
            plan = engine.ledger.compact(now=when, execute=execute)
            self.assertEqual(plan["compacted_tasks"], 1)
            self.assertEqual(plan["recovery_tasks"], {task.task_id: "unfinished_transfer"})
        self.assertEqual(engine.task(task.task_id), failed)
        engine._append(task.task_id, "remote_terminal_transfer_pending", dict(failed.terminal_transfer),
                       f"transfer-rescue:{failed.attempt}")
        self.assertEqual(engine.task(task.task_id).status, "REMOTE_TERMINAL_TRANSFER_PENDING")

    def test_gc_protections_even_without_result_manifest(self):
        engine = self.engine()
        task = self.codex_task(engine)
        claimed = engine.claim(MAC_CODEX, task_id=task.task_id)
        engine._append(task.task_id, "task_failed", {
            "reason": "start failed", "stage": "provider-start", "exit_code": 69,
            "result_id": None, "attempt": claimed.attempt,
        }, "failed")
        failed = engine.task(task.task_id)
        plan = engine.ledger.compact(execute=True, now=parse_iso(failed.updated_at) + dt.timedelta(days=10))
        self.assertEqual(plan["compacted_tasks"], 1)
        self.assertTrue(engine.task(task.task_id).compacted)
        self.assertIsNone(engine._ensure_terminal_cleanup_requested(task.task_id).terminal_cleanup)
        engine = self.engine(clock=lambda: parse_iso(failed.updated_at) + dt.timedelta(days=10))
        requested = engine._ensure_terminal_cleanup_requested(task.task_id)
        self.assertEqual(requested.terminal_cleanup["session_id"], task.task_id)
        self.assertEqual(requested.terminal_cleanup["worktree"], failed.repo)
        receipt = {"state": "cleaned", "identity_retained": True,
                   "branch_kept": f"ai-link/{task.task_id[5:]}/attempt-{claimed.attempt}"}
        executor = FakeExecutor(default=CommandOutcome(0, json.dumps(receipt).encode()))
        outcome = engine.reconcile_terminal_cleanup(task.task_id, executor)
        self.assertEqual(outcome.exit_code, 0, outcome)
        self.assertEqual(engine.task(task.task_id).terminal_cleanup["state"], "completed")
        cancelled = replace(failed, status="cancelled", terminal_cleanup={"state": "completed"},
                            cancellation={"remote_state": "unconfirmed"})
        self.assertEqual(recovery_hold(cancelled), "unconfirmed_cancellation")

    def test_missing_pre_execution_memory_retains_only_affected_task(self):
        engine = self.engine()
        task = self.codex_task(engine, mode="implement")
        claimed = engine.claim(MAC_CODEX, task_id=task.task_id)
        engine._append(task.task_id, "task_failed", {
            "reason": "repository drift", "stage": "pre-execution-preflight", "exit_code": 65,
            "result_id": None, "attempt": claimed.attempt,
        }, "failed")
        failed = engine.task(task.task_id)
        self.assertIsNone(failed.memory)
        unrelated = self.submit(engine).task
        engine.cancel(unrelated.task_id, "retire")
        when = parse_iso(failed.updated_at) + dt.timedelta(days=10)
        for execute in (False, True):
            report = engine.ledger.compact(now=when, execute=execute)
            self.assertEqual(report["compacted_tasks"], 1)
            self.assertEqual(report["recovery_tasks"], {task.task_id: "summary_unavailable"})
            self.assertIn("memory decision", report["summary_errors"][task.task_id])
        self.assertEqual(engine.task(task.task_id), failed)
        self.assertTrue(engine.task(unrelated.task_id).compacted)
