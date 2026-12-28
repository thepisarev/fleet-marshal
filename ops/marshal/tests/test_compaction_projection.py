"""Task projection and historical cross-task checks on a second ledger segment."""
import datetime as dt
from unittest import mock

from fleet_marshal.compaction import original_record
from fleet_marshal.errors import AiLinkError
from fleet_marshal.util import parse_iso

from .harness import TempCase


class CompactionProjectionTests(TempCase):
    @mock.patch("fleet_marshal.compaction.INLINE_BYTES", 32)
    @mock.patch("fleet_marshal.compaction.PART_BYTES", 128)
    def test_scope_conflict_with_old_failed_task_and_second_cut(self):
        engine = self.engine()
        blocker = self.claimed(engine, scope=["src"], max_attempts=3)
        queued = self.approved(engine, scope=["src"], prompt="another change").task
        with engine.ledger.transaction(True) as txn:
            txn.append("task_scope_blocked", queued.task_id, {
                "repo": queued.repo, "scope": ["src"], "conflicting_task_ids": [blocker.task_id],
            }, "blocked")
            txn.append("task_failed", blocker.task_id, {
                "reason": "test failure", "stage": "provider-start", "exit_code": 69,
                "result_id": None, "attempt": blocker.attempt,
            }, "failure")
        before = engine.snapshot()
        failed_at = parse_iso(before[blocker.task_id].failure["failed_at"])
        cutoff = failed_at + dt.timedelta(days=7)
        self.assertFalse(engine.ledger.compact(execute=True, now=cutoff)["executed"])
        self.assertTrue(engine.ledger.compact(execute=True, now=cutoff + dt.timedelta(seconds=1))["executed"])
        self.assertIn("ledger_segment_part", [r["event"] for r in engine.ledger.read_verified()])
        self.assertEqual(engine.task(queued.task_id), before[queued.task_id])
        summary = engine.task(blocker.task_id).summary()
        self.assertTrue(summary["compacted"])
        self.assertIs(summary["prompt_available"], False)
        self.assertIs(summary["result_available"], False)
        self.assertEqual(engine.load_result(blocker.task_id),
                         {"task_id": blocker.task_id, "result": None, "task": summary})
        with self.assertRaisesRegex(AiLinkError, "Submit a new task"):
            engine.retry(blocker.task_id, "try again")
        active = self.submit(engine, prompt="keep my entire history").task
        engine.cancel(queued.task_id, "retire second task")
        active_history = [r for p in engine.ledger.read_verified() if (r := original_record(p))
                          and r["task_id"] == active.task_id]
        second = engine.ledger.compact(execute=True, now=cutoff + dt.timedelta(days=2))
        self.assertEqual(second["compacted_tasks"], 1)
        self.assertEqual(engine.task(queued.task_id).status, "cancelled")
        self.assertEqual(engine.task(blocker.task_id).idempotency_keys, before[blocker.task_id].idempotency_keys)
        # The scheduler reads every property of every state on each drain.
        from fleet_marshal.state import TaskState
        for compacted in (engine.task(blocker.task_id), engine.task(queued.task_id)):
            self.assertTrue(compacted.compacted)
            for name in dir(TaskState):
                if isinstance(getattr(TaskState, name), property):
                    getattr(compacted, name)
            self.assertLessEqual(compacted.max_attempts, max(compacted.attempt, 1))
        self.assertEqual(engine.task(active.task_id), active)
        self.assertEqual([r for p in engine.ledger.read_verified() if (r := original_record(p))
                          and r["task_id"] == active.task_id], active_history)


class CompactedParentTests(TempCase):
    def test_live_descendant_preserves_whole_family_until_all_can_fold(self):
        from .test_inherited_delegation import InheritedAuthorityTests

        family = InheritedAuthorityTests()
        engine = self.engine()
        root = family.make_root(engine)
        child = family.child(engine, root)
        grandchild = family.child(engine, child, index=2)
        sibling = family.child(engine, root, index=3)
        for task in (root, child, sibling):
            engine.cancel(task.task_id, "retire")
        retired = self.submit(engine, prompt="unrelated terminal task").task
        engine.cancel(retired.task_id, "retire")
        before = engine.snapshot()
        when = parse_iso(before[retired.task_id].updated_at) + dt.timedelta(days=8)
        report = engine.ledger.compact(now=when, execute=True)
        self.assertEqual(report["compacted_tasks"], 1)
        self.assertEqual(report["recovery_tasks"], {
            task.task_id: "retained_family" for task in (root, child, sibling)})
        for task in (root, child, sibling, grandchild):
            self.assertEqual(engine.task(task.task_id), before[task.task_id])
        engine.cancel(grandchild.task_id, "retire")
        self.assertEqual(engine.ledger.compact(now=when, execute=True)["compacted_tasks"], 4)
        self.assertTrue(all(state.compacted for state in engine.snapshot().values()))
