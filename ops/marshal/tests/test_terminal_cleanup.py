from __future__ import annotations

import json
import copy
import threading
import datetime as dt
from unittest import mock

from fleet_marshal.adapters import Command, CommandOutcome, FakeExecutor
from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.delegation import COORDINATOR_CLAUDE, MAC_CODEX
from fleet_marshal.scheduler import Scheduler
from fleet_marshal.errors import AiLinkError, UsageError
from fleet_marshal.engine import ExecutionOutcome

from .harness import TempCase


# The cleanup backoff recognizes this historical diagnostic verbatim.
CPU_BUSY_DIAGNOSTIC = b"Pro CPU busy: load1=72.00, threshold=16; waiting"


class TerminalCleanupTests(TempCase):
    def _historical_failed_macos(self, engine):
        claimed = self.claimed(engine, target_host=CODEX_MAC, target_agent="codex",
                               source_host=COORDINATOR, mode="ask", memory_policy="clean")
        # Model a ledger written before retention cleanup was introduced: a
        # failed prepare may have a private tree but no session or request.
        with engine.ledger.transaction(True) as txn:
            txn.append("task_failed", claimed.task_id, {
                "reason": "endpoint crashed before acceptance", "stage": "provider-start",
                "exit_code": 69, "result_id": None, "attempt": claimed.attempt,
            }, "fixture:historical-failure")
        return engine.task(claimed.task_id)

    @staticmethod
    def _codex_receipt(state):
        return CommandOutcome(0, json.dumps({
            "state": "cleaned", "identity_retained": True,
            "branch_kept": f"ai-link/{state.task_id.removeprefix('task-')}/attempt-{state.attempt}",
        }).encode())

    def test_historical_failed_prepare_without_session_is_selected_after_replay(self):
        initial = self.engine()
        state = self._historical_failed_macos(initial)
        self.assertIsNone(state.session)
        self.assertIsNone(state.terminal_cleanup)
        later = self.engine(clock=lambda: initial._clock() + dt.timedelta(days=8))
        selected = later.terminal_cleanup_pending(MAC_CODEX)
        self.assertEqual([item.task_id for item in selected], [state.task_id])
        requested = later._ensure_terminal_cleanup_requested(state.task_id)
        self.assertEqual(requested.terminal_cleanup["session_id"], state.task_id)
        self.assertEqual(requested.terminal_cleanup["worktree"], state.repo)
        self.assertEqual(requested.terminal_cleanup["terminal_status"], "failed")

    def test_historical_preservation_refusal_is_replayed_after_retention(self):
        from fleet_marshal.remote_capability import expected_remote_request, validate_mint_request
        from .test_endpoints import mint_request

        for reason in ("refusing to clean up Codex work awaiting finalization",
                       "refusing to clean up preserved Codex work",
                       "retaining attempt with an unconfirmed result transfer"):
            with self.subTest(reason=reason):
                initial = self.engine()
                old = self.engine(clock=lambda: initial._clock() + dt.timedelta(days=8))
                state = self._historical_failed_macos(initial)
                state = old._ensure_terminal_cleanup_requested(state.task_id)
                message = (f"ai-link-codex-task: {reason}; "
                           f"owner salvage is required: ai-link salvage {state.task_id} or use the owner console")
                refused = old._finish_terminal_cleanup(
                    state, state.terminal_cleanup, CommandOutcome(69, b"", message.encode()))
                self.assertIn("seven days after the task ends", refused.detail)
                blocked = old.task(state.task_id)
                self.assertTrue(initial.cleanup_needs_owner(blocked))
                self.assertFalse(initial._blocked_cleanup_replayable(blocked))
                self.assertFalse(old.cleanup_needs_owner(blocked))
                self.assertIn(state.task_id, [task.task_id for task in old.terminal_cleanup_pending(MAC_CODEX)])
                version = "4" * 64
                pending = old._ensure_terminal_cleanup_requested(state.task_id, version)
                request = mint_request(expected_remote_request(pending, old.registry, "cleanup"))
                self.assertNotIn("discard_work", validate_mint_request(request, pending, old.registry))
                pending.failure["failed_at"] = "2000-01-01T00:00:00Z"
                self.assertEqual(validate_mint_request(request, pending, old.registry)["discard_work"], {})
                pending.unfinished_transfers.add(pending.attempt)
                with self.assertRaisesRegex(AiLinkError, "transfer is unfinished"):
                    validate_mint_request(request, pending, old.registry)
                pending.unfinished_transfers.clear()
                pending.failure["stage"] = "terminal-transfer"
                self.assertNotIn("discard_work", validate_mint_request(request, pending, old.registry))
                pending.failure["stage"] = "provider-start"
                receipt = json.loads(self._codex_receipt(pending).stdout)
                receipt["discarded_work"] = {"1": 456}
                outcome = old._finish_terminal_cleanup(
                    pending, pending.terminal_cleanup, CommandOutcome(0, json.dumps(receipt).encode()))
                self.assertEqual(outcome.exit_code, 0)
                record = old.ledger.read_verified()[-1]
                self.assertEqual(record["event"], "terminal_cleanup_completed")
                self.assertRegex(record["idempotency_key"], r"^terminal-cleanup-discard:\d+:attempts-1:456-bytes$")
                self.assertEqual(old.task(state.task_id).terminal_cleanup["state"], "completed")

    def test_discard_audit_survives_cleanup_failure_and_is_not_duplicated(self):
        for code, reason, expected_state in (
            (75, b"another attempt is busy", "pending"),
            (69, b"legacy task worktree has no verified private identity; retained for inspection", "blocked"),
        ):
            with self.subTest(code=code):
                initial = self.engine()
                state = self._historical_failed_macos(initial)
                old = self.engine(clock=lambda: initial._clock() + dt.timedelta(days=8))
                state = old._ensure_terminal_cleanup_requested(state.task_id)
                audited = {"discarded_work": {str(state.attempt): 123}}
                partial = CommandOutcome(code, json.dumps(audited).encode(), reason)
                old._finish_terminal_cleanup(state, state.terminal_cleanup, partial)
                self.assertEqual(old.task(state.task_id).terminal_cleanup["state"], expected_state)
                replay = old.retry_terminal_cleanup(state.task_id) if code == 69 else old.task(state.task_id)
                reply = {**json.loads(self._codex_receipt(replay).stdout), **audited}
                old._finish_terminal_cleanup(replay, replay.terminal_cleanup, CommandOutcome(0, json.dumps(reply).encode()))
                records = [row for row in old.ledger.read_verified() if row["task_id"] == state.task_id
                           and row["idempotency_key"].endswith(":123-bytes")]
                self.assertEqual([row["event"] for row in records], ["terminal_cleanup_deferred"])

    def test_preserved_work_retention_uses_terminal_time_for_each_status(self):
        from fleet_marshal.state import pro_work_discard_due

        engine = self.engine()
        state = self._historical_failed_macos(engine)
        terminal_at = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
        for status, field, stamp in (
            ("completed", "result", "completed_at"),
            ("cancelled", "cancellation", "cancelled_at"),
            ("failed", "failure", "failed_at"),
        ):
            with self.subTest(status=status):
                state.status = status
                setattr(state, field, {stamp: terminal_at.isoformat()})
                self.assertFalse(pro_work_discard_due(state, terminal_at + dt.timedelta(days=7)))
                self.assertTrue(pro_work_discard_due(state, terminal_at + dt.timedelta(days=7, seconds=1)))
                state.unfinished_transfers.add(state.attempt)
                self.assertFalse(pro_work_discard_due(state, terminal_at + dt.timedelta(days=8)))
                state.unfinished_transfers.clear()

    def test_owner_can_recheck_completed_macos_cleanup_with_same_receipt(self):
        initial = self.engine()
        state = self._historical_failed_macos(initial)
        engine = self.engine(clock=lambda: initial._clock() + dt.timedelta(days=8))
        state = engine._ensure_terminal_cleanup_requested(state.task_id)
        reply = self._codex_receipt(state)
        engine._finish_terminal_cleanup(state, state.terminal_cleanup, reply)
        before = engine.task(state.task_id)
        retried = engine.retry_terminal_cleanup(state.task_id, idempotency_prefix="owner:backlog")
        self.assertEqual(retried.terminal_cleanup["state"], "pending")
        self.assertNotEqual(retried.terminal_cleanup["request_seq"], state.terminal_cleanup["request_seq"])
        for name in ("status", "attempt", "result", "results", "session"):
            self.assertEqual(getattr(retried, name), getattr(before, name))
        # A late ACK/refusal from the first request cannot complete or block
        # this explicit maintenance request, even for the identical attempt.
        for old_reply in (reply, CommandOutcome(69, b"", b"owner salvage is required")):
            outcome = engine._finish_terminal_cleanup(state, state.terminal_cleanup, old_reply)
            self.assertEqual(outcome.exit_code, 75)
        engine._finish_terminal_cleanup(retried, retried.terminal_cleanup, reply)
        self.assertEqual(engine.task(state.task_id).terminal_cleanup["state"], "completed")
        count = len(engine.ledger.read_verified())
        engine._finish_terminal_cleanup(retried, retried.terminal_cleanup, reply)
        engine.retry_terminal_cleanup(state.task_id, idempotency_prefix="owner:backlog")
        self.assertEqual(len(engine.ledger.read_verified()), count)

    def test_completed_coordinator_cleanup_cannot_be_reopened(self):
        engine = self.engine()
        state = self._completed(engine)
        engine._finish_terminal_cleanup(state, state.terminal_cleanup,
                                        CommandOutcome(0, self._receipt(state)))
        with self.assertRaises(UsageError):
            engine.retry_terminal_cleanup(state.task_id)

    def test_owner_recheck_clears_retry_delay_without_reusing_failure_keys(self):
        initial = self.engine()
        state = self._historical_failed_macos(initial)
        engine = self.engine(clock=lambda: initial._clock() + dt.timedelta(days=8))
        state = engine._ensure_terminal_cleanup_requested(state.task_id)
        state.terminal_cleanup["failure_count"] = 20
        engine._finish_terminal_cleanup(state, state.terminal_cleanup,
                                        CommandOutcome(69, b"", b"owner salvage is required"))
        retried = engine.retry_terminal_cleanup(state.task_id)
        self.assertIsNone(retried.terminal_cleanup["next_retry_at"])
        self.assertEqual(retried.terminal_cleanup["failure_count"], 21)
        self.assertEqual([s.task_id for s in engine.terminal_cleanup_pending(MAC_CODEX)], [state.task_id])
        # The explicit owner retry runs immediately, despite previous backoff.
        with mock.patch.object(engine, "_verified_node_cleanup_command") as command:
            executor = mock.Mock()
            executor.run.return_value = self._codex_receipt(retried)
            self.assertEqual(engine.reconcile_terminal_cleanup(state.task_id, executor).exit_code, 0)
            command.assert_called_once()
            executor.run.assert_called_once()

    def test_owner_cleanup_retry_keeps_task_and_results_and_does_not_reuse_failure_keys(self):
        engine = self.engine()
        state = self._completed(engine)
        state.active_lane = MAC_CODEX
        refusal = CommandOutcome(69, b'', b'owner salvage is required')
        engine._finish_terminal_cleanup(state, state.terminal_cleanup, refusal)
        before = engine.task(state.task_id)
        retried = engine.retry_terminal_cleanup(state.task_id, idempotency_prefix='owner:fixture')
        self.assertEqual(retried.terminal_cleanup['state'], 'pending')
        self.assertEqual(retried.terminal_cleanup['failure_count'], 1)
        for name in ('status', 'attempt', 'result', 'results', 'session'):
            self.assertEqual(getattr(retried, name), getattr(before, name))
        count = len(engine.ledger.read_verified())
        engine.retry_terminal_cleanup(state.task_id, idempotency_prefix='owner:fixture')
        self.assertEqual(len(engine.ledger.read_verified()), count)
        with self.assertRaises(UsageError):
            engine.retry_terminal_cleanup(state.task_id)
        retried.active_lane = MAC_CODEX
        engine._finish_terminal_cleanup(retried, retried.terminal_cleanup, refusal)
        self.assertEqual(engine.task(state.task_id).terminal_cleanup['state'], 'blocked')
        self.assertEqual(engine.task(state.task_id).terminal_cleanup['failure_count'], 2)

    def test_late_cleanup_reply_cannot_mutate_a_retried_attempt(self):
        for code in (0, 70, 75, 255):
            with self.subTest(code=code):
                engine = self.engine()
                claimed = self.claimed(engine, max_attempts=3)
                self.write_result_file(claimed, status='failed', commit=None)
                engine.execute(claimed.task_id, self.coordinator_executor())
                old = engine.task(claimed.task_id)
                with self.assertRaisesRegex(UsageError, r"finish terminal .+ session cleanup before retrying"):
                    engine.retry(old.task_id, 'must not forget old session')
                self.assertEqual(engine.task(old.task_id).session, old.session)
                engine._finish_terminal_cleanup(old, old.terminal_cleanup,
                    CommandOutcome(0, self._receipt(old), b''))
                engine.retry(old.task_id, 'fixture retry during cleanup RPC')
                new = engine.claim(COORDINATOR_CLAUDE)
                before = engine.ledger.read_verified()
                reply = CommandOutcome(code, self._receipt(old), b'old cleanup refusal')
                outcome = engine._finish_terminal_cleanup(old, old.terminal_cleanup, reply)
                self.assertEqual(outcome.exit_code, 75)
                self.assertIn('obsolete', outcome.detail)
                self.assertEqual(engine.ledger.read_verified(), before)
                current = engine.task(old.task_id)
                self.assertEqual(current.attempt, new.attempt)
                self.assertEqual(current.status, 'claimed')
                self.assertIsNone(current.terminal_cleanup)

    def test_failed_and_cancelled_cleanup_waits_seven_days_from_terminal_event(self):
        engine = self.engine()
        state = self._completed(engine)
        state.active_lane = MAC_CODEX
        terminal = dt.datetime(2026, 10, 1, tzinfo=dt.timezone.utc)
        for status in ('failed', 'cancelled'):
            state.status = status
            state.failure = {'failed_at': terminal.isoformat()}
            state.cancellation = {'cancelled_at': terminal.isoformat()}
            state.updated_at = '2026-10-10T00:00:00Z'  # A cleanup tick must not reset age.
            state.result = None
            state.results = {}
            for elapsed, eligible in ((dt.timedelta(days=7, microseconds=-1), False),
                                      (dt.timedelta(days=7), True), (dt.timedelta(days=30), True)):
                with mock.patch.object(engine, '_clock', return_value=terminal + elapsed):
                    self.assertEqual(engine._terminal_cleanup_eligible(state), eligible)
                    selected = engine.terminal_cleanup_outstanding(MAC_CODEX,
                        states={state.task_id: state})
                    self.assertEqual(bool(selected), eligible)
            state.failure = {}
            state.cancellation = {}
            self.assertFalse(engine._terminal_cleanup_eligible(state))

    def test_permanent_macos_cleanup_refusal_is_visible_and_not_retried(self):
        for code, detail in ((65, 'this task attempt is bound to a different project'),
                             (65, 'earlier cleanup attempt is bound to a different project'),
                             (70, 'additional private commits are not retained'),
                             (70, 'ai-link-codex-task: unbound private salvage tree 70'),
                             (70, 'ambiguous salvage tree'),
                             (70, 'missing read-only cleanup base'),
                             (70, 'read-only Git metadata is not task-owned'),
                             (70, 'ai-link-codex-task: attempt retention incomplete; exact retry is safe 70'),
                             (69, 'unknown repository: fixture-repo'),
                             (69, 'no attempt work to archive; use cleanup-retry'),
                             (69, 'retaining attempt with an unconfirmed result transfer; owner salvage is required'),
                             (70, 'refusing cleanup: private HEAD differs from verified task branch'),
                             (70, 'refusing cleanup: exact task commit is not retained in registered repository'),
                             (70, 'refusing cleanup: an unchanged attempt still holds a commit outside its branch'),
                             (70, 'refusing cleanup: task worktree has unsaved changes'),
                             (70, 'read-only task worktree changed after execution'),
                             (70, 'registered project is unavailable; owner salvage is required: '
                                  'ai-link salvage task-xyz or use the owner console'),
                             (69, 'owner salvage is required'),
                             (65, 'ai-link-codex-task: this task attempt is already bound to a different project or payload 65'),
                             (69, 'AiLinkError: unknown repository: fixture-repo'),
                             (69, 'refusing to clean up Codex work awaiting finalization; owner salvage is required'),
                             (69, 'refusing to clean up preserved Codex work; owner salvage is required'),
                             (69, 'task finalization state changed before cleanup; owner salvage is required'),
                             (70, 'refusing cleanup: prepared base identity is missing; owner salvage is required'),
                             (69, 'legacy task worktree has no verified private identity; retained for inspection'),
                             (70, 'refusing hidden private worktree modifications\n'
                                  'ai-link-codex-task: private task cleanup incomplete; preserved identity allows retry 70')):
            with self.subTest(code=code, detail=detail):
                engine = self.engine()
                state = self._completed(engine)
                state.active_lane = MAC_CODEX
                engine._finish_terminal_cleanup(state, state.terminal_cleanup,
                    CommandOutcome(code, b'', detail.encode()))
                saved = engine.task(state.task_id)
                saved.active_lane = MAC_CODEX
                self.assertEqual(saved.terminal_cleanup['state'], 'blocked')
                self.assertIsNone(saved.terminal_cleanup['next_retry_at'])
                self.assertIn(' '.join(detail.split()), saved.terminal_cleanup['detail'])
                self.assertEqual(engine.terminal_cleanup_pending(MAC_CODEX,
                    states={saved.task_id: saved}), [])
                executor = FakeExecutor()
                engine.reconcile_terminal_cleanup(saved.task_id, executor)
                self.assertEqual(executor.calls, [])

    def test_historical_signature_refusal_is_eligible_for_replay(self):
        engine = self.engine()
        task = self._historical_failed_macos(engine)
        task.terminal_cleanup = {
            "state": "blocked",
            "detail": "terminal cleanup unavailable (exit 69): ForbiddenError: agent capability signature is invalid",
        }
        self.assertTrue(engine._blocked_cleanup_replayable(task))
        task.terminal_cleanup["salvage"] = True
        self.assertFalse(engine._blocked_cleanup_replayable(task))

    def test_cleanup_after_retry_ignores_earlier_attempt_start_failure(self):
        from fleet_marshal.remote_capability import require_pro_service_replay
        engine = self.engine()
        task = self._historical_failed_macos(engine)
        task.attempt = 2
        task.terminal_cleanup = {"state": "pending", "attempt": 2, "lane": task.lane,
                                 "session_id": task.task_id, "worktree": "demo",
                                 "terminal_status": task.status}
        # The retried attempt finished; the record of the earlier failed start remains.
        task.cancellation = {"kind": "provider-start-failure", "attempt": task.attempt - 1}
        require_pro_service_replay(task, "cleanup")
        task.cancellation = {"kind": "provider-start-failure", "attempt": task.attempt - 1,
                             "remote_state": "unconfirmed"}
        require_pro_service_replay(task, "cleanup")
        # An unconfirmed cancellation of this very attempt still fences cleanup.
        task.cancellation = {"kind": "owner", "attempt": task.attempt, "remote_state": "unconfirmed"}
        with self.assertRaisesRegex(AiLinkError, "exact pending terminal attempt"):
            require_pro_service_replay(task, "cleanup")

    def test_blocked_identity_and_cancellation_replayed_once_per_wrapper_version(self):
        initial = self.engine()
        for code, message in ((70, b"ai-link-codex-task: corrupt attempt identity 70"),
                              (69, b"ForbiddenError: cancellation replay requires the exact cancelling attempt")):
            with self.subTest(message=message):
                task = self._historical_failed_macos(initial)
                now = initial._clock() + dt.timedelta(days=8)
                clock = lambda: now
                engine = self.engine(clock=clock)
                task = engine._ensure_terminal_cleanup_requested(task.task_id)
                refusal = CommandOutcome(code, b"", message)
                engine._finish_terminal_cleanup(task, task.terminal_cleanup, refusal)
                with engine.ledger.transaction(True) as txn:
                    txn.append("terminal_cleanup_requested", task.task_id, {
                        field: task.terminal_cleanup[field] for field in
                        ("attempt", "lane", "session_id", "worktree", "terminal_status")
                    }, f"pro-cleanup-replay:{task.attempt}")
                    historical = txn.task(task.task_id)
                engine._finish_terminal_cleanup(historical, historical.terminal_cleanup, refusal)
                self.assertIn(task.task_id, [s.task_id for s in engine.terminal_cleanup_pending(MAC_CODEX)])
                executor = FakeExecutor(responses={"codex-cleanup": refusal, "codex-health": CommandOutcome(0, b"{}")})
                engine.reconcile_terminal_cleanup(task.task_id, executor)
                self.assertEqual([call.purpose for call in executor.calls], ["codex-health"])
                self.assertNotIn(task.task_id, [s.task_id for s in engine.terminal_cleanup_pending(MAC_CODEX)])

                for version, expect_replay in (("a" * 64, True), ("a" * 64, False), ("b" * 64, True)):
                    now += dt.timedelta(minutes=6)
                    if not expect_replay:
                        engine = self.engine(clock=clock)
                    executor.calls.clear()
                    executor.responses["codex-health"] = CommandOutcome(
                        0, json.dumps({"endpoint_sha256": version}).encode())
                    engine.reconcile_terminal_cleanup(task.task_id, executor)
                    self.assertEqual([call.purpose for call in executor.calls],
                                     ["codex-health", "codex-cleanup"] if expect_replay else ["codex-health"])
                    saved = engine.task(task.task_id)
                    self.assertIn(f"pro-cleanup-replay:{task.attempt}:{version}", saved.idempotency_keys)
                    self.assertEqual(saved.terminal_cleanup["state"], "blocked")
                    self.assertNotIn(task.task_id, [s.task_id for s in engine.terminal_cleanup_pending(MAC_CODEX)])

    def test_unregistered_repository_uses_same_cleanup_operand_on_runner_and_issuer(self):
        from fleet_marshal.remote_capability import expected_remote_request

        initial = self.engine()
        task = self._historical_failed_macos(initial)
        engine = self.engine(clock=lambda: initial._clock() + dt.timedelta(days=8))
        task = engine._ensure_terminal_cleanup_requested(task.task_id)
        del engine.registry.repositories[task.repo]
        task.cleanup_launch_sha256 = "2" * 64
        request = expected_remote_request(task, engine.registry, "cleanup")
        command = engine._verified_node_cleanup_command(task)
        project = task.target_preflight["receipt"]["project"]
        self.assertEqual(request["operands"], [project, task.task_id, str(task.attempt), "2" * 64])
        self.assertIn(project, command.argv)
        task.target_preflight = None
        self.assertEqual(expected_remote_request(task, engine.registry, "cleanup")["operands"][0], task.repo)
        with self.assertRaisesRegex(AiLinkError, "unknown repository"):
            expected_remote_request(task, engine.registry, "start")

    def test_busy_and_transport_cleanup_refusals_remain_retryable(self):
        for code in (65, 69, 70, 75, 255):
            with self.subTest(code=code):
                engine = self.engine()
                state = self._completed(engine)
                state.active_lane = MAC_CODEX
                engine._finish_terminal_cleanup(state, state.terminal_cleanup,
                    CommandOutcome(code, b'', b'busy or transport unavailable'))
                saved = engine.task(state.task_id).terminal_cleanup
                self.assertEqual(saved['state'], 'pending')
                self.assertIsNotNone(saved['next_retry_at'])

    def test_git_timeout_and_helper_failure_do_not_permanently_block_cleanup(self):
        for detail in ('subprocess.TimeoutExpired: git timed out after 20 seconds',
                       "FileNotFoundError: '/tmp/corrupt attempt identity/file'",
                       'harvest failed while reading "refusing hidden private worktree modifications"',
                       'private task cleanup incomplete; preserved identity allows retry'):
            with self.subTest(detail=detail):
                engine = self.engine()
                state = self._completed(engine)
                state.active_lane = MAC_CODEX
                engine._finish_terminal_cleanup(state, state.terminal_cleanup,
                    CommandOutcome(70, b'', detail.encode()))
                cleanup = engine.task(state.task_id).terminal_cleanup
                self.assertEqual(cleanup['state'], 'pending')
                self.assertIsNotNone(cleanup['next_retry_at'])

    def test_transport_exit_with_semantic_marker_remains_retryable(self):
        for code in (75, 255):
            engine = self.engine()
            state = self._completed(engine)
            state.active_lane = MAC_CODEX
            engine._finish_terminal_cleanup(state, state.terminal_cleanup,
                CommandOutcome(code, b'', b'ai-link-codex-task: corrupt attempt identity 70'))
            self.assertEqual(engine.task(state.task_id).terminal_cleanup['state'], 'pending')

    def test_fresh_macos_results_precede_old_backlog_even_after_old_cleanup_retry(self):
        engine = self.engine()
        old = self._completed(engine)
        old.active_lane = MAC_CODEX
        fresh = copy.deepcopy(old)
        fresh.task_id = 'task-11111111-1111-4111-8111-111111111111'
        old.results[old.result['result_id']]['finished_at'] = '2026-10-10T10:00:00Z'
        fresh.results[fresh.result['result_id']]['finished_at'] = '2026-10-11T10:00:00Z'
        old.updated_at = '2026-10-12T10:00:00Z'  # Recent retry, not new result.
        selected = engine.terminal_cleanup_outstanding(MAC_CODEX,
            states={old.task_id: old, fresh.task_id: fresh})
        self.assertEqual([s.task_id for s in selected], [fresh.task_id, old.task_id])
        old.results[old.result['result_id']]['finished_at'] = '2026-10-11T10:00:00Z'
        fresh.results[fresh.result['result_id']]['finished_at'] = '2026-10-11T10:00:00.100+00:00'
        selected = engine.terminal_cleanup_outstanding(MAC_CODEX,
            states={old.task_id: old, fresh.task_id: fresh})
        self.assertEqual([s.task_id for s in selected], [fresh.task_id, old.task_id])
        old.results[old.result['result_id']].pop('finished_at')
        old.created_at = '2026-10-10T10:00:00Z'
        selected = engine.terminal_cleanup_outstanding(MAC_CODEX,
            states={old.task_id: old, fresh.task_id: fresh})
        self.assertEqual([s.task_id for s in selected], [fresh.task_id, old.task_id])
        fresh.terminal_cleanup = {'next_retry_at': '2999-01-01T00:00:00Z'}
        pending = engine.terminal_cleanup_pending(MAC_CODEX,
            states={old.task_id: old, fresh.task_id: fresh})
        self.assertEqual([s.task_id for s in pending], [old.task_id])

    def test_coordinator_cleanup_remains_oldest_first(self):
        engine = self.engine()
        old = self._completed(engine)
        fresh = copy.deepcopy(old)
        fresh.task_id = 'task-11111111-1111-4111-8111-111111111111'
        old.updated_at = '2026-10-10T10:00:00Z'
        fresh.updated_at = '2026-10-11T10:00:00Z'
        selected = engine.terminal_cleanup_outstanding(old.lane,
            states={old.task_id: old, fresh.task_id: fresh})
        self.assertEqual([s.task_id for s in selected], [old.task_id, fresh.task_id])

    def test_macos_cleanup_selects_only_successful_persisted_current_attempt(self):
        engine = self.engine()
        state = self._completed(engine)
        state.active_lane = MAC_CODEX
        self.assertTrue(engine._terminal_cleanup_eligible(state))
        for status in ("failed", "cancelled", "running", "REMOTE_TERMINAL_TRANSFER_PENDING"):
            state.status = status
            self.assertFalse(engine._terminal_cleanup_eligible(state))
        state.status = "completed"
        state.attempt += 1
        self.assertFalse(engine._terminal_cleanup_eligible(state))

    def test_macos_missing_durable_bytes_never_calls_cleanup_endpoint(self):
        engine = self.engine()
        state = self._completed(engine)
        state.active_lane = MAC_CODEX
        executor = FakeExecutor()
        with mock.patch.object(engine, "_ensure_terminal_cleanup_requested", return_value=state), \
             mock.patch.object(engine.results, "load_from_cas", side_effect=AiLinkError("missing CAS bytes")):
            outcome = engine.reconcile_terminal_cleanup(state.task_id, executor)
            self.assertEqual(outcome.exit_code, 69)
            self.assertEqual(engine.task(state.task_id).terminal_cleanup["failure_count"], 1)
        self.assertEqual(executor.calls, [])

    def test_macos_legacy_result_without_required_fields_is_not_cleaned(self):
        engine = self.engine()
        state = self._completed(engine)
        state.active_lane = MAC_CODEX
        result = state.results[state.result["result_id"]]
        for field in ("attempt", "exit_code"):
            value = result.pop(field)
            self.assertFalse(engine._terminal_cleanup_eligible(state))
            result[field] = value

    def test_macos_malformed_cleanup_ack_uses_backoff(self):
        engine = self.engine()
        state = self._completed(engine)
        state.active_lane = MAC_CODEX
        executor = mock.Mock()
        executor.run.return_value = CommandOutcome(0, b'{"state":"wrong"}')
        with mock.patch.object(engine, "_ensure_terminal_cleanup_requested", return_value=state), \
             mock.patch.object(engine, "_verified_node_cleanup_command"):
            outcome = engine.reconcile_terminal_cleanup(state.task_id, executor)
        self.assertEqual(outcome.exit_code, 69)
        saved = engine.task(state.task_id).terminal_cleanup
        self.assertEqual(saved["failure_count"], 1)
        self.assertTrue(saved["next_retry_at"])
        state.terminal_cleanup = saved
        self.assertEqual(engine.terminal_cleanup_pending(MAC_CODEX, states={state.task_id: state}), [])

    def test_macos_endpoint_receipt_finishes_exact_cleanup(self):
        engine = self.engine()
        state = self._completed(engine)
        state.active_lane = MAC_CODEX
        branch = f"ai-link/{state.task_id.removeprefix('task-')}/attempt-{state.attempt}"
        executor = mock.Mock()
        executor.run.return_value = CommandOutcome(0, json.dumps({
            "state": "cleaned", "identity_retained": True, "branch_kept": branch,
        }).encode())
        with mock.patch.object(engine, "_ensure_terminal_cleanup_requested", return_value=state), \
             mock.patch.object(engine, "_verified_node_cleanup_command"):
            outcome = engine.reconcile_terminal_cleanup(state.task_id, executor)
        self.assertEqual(outcome.exit_code, 0)
        saved = engine.task(state.task_id).terminal_cleanup
        self.assertEqual(saved["state"], "completed")
        self.assertEqual(saved["kzc_title"], branch)

    def test_macos_bad_legacy_artifact_and_executor_exception_back_off(self):
        for failed_stage, error in (("verify", KeyError("artifacts")), ("execute", OSError("transport"))):
            with self.subTest(stage=failed_stage):
                engine = self.engine()
                state = self._completed(engine)
                state.active_lane = MAC_CODEX
                executor = mock.Mock()
                executor.run.side_effect = error if failed_stage == "execute" else AssertionError("must not run")
                with mock.patch.object(engine, "_ensure_terminal_cleanup_requested", return_value=state), \
                     mock.patch.object(engine, "_verified_node_cleanup_command", side_effect=error if failed_stage == "verify" else None):
                    outcome = engine.reconcile_terminal_cleanup(state.task_id, executor)
                self.assertEqual(outcome.exit_code, 69)
                self.assertEqual(engine.task(state.task_id).terminal_cleanup["failure_count"], 1)

    def test_macos_persistent_refusal_eventually_backs_off_for_a_day(self):
        engine = self.engine()
        state = self._completed(engine)
        state.active_lane = MAC_CODEX
        state.terminal_cleanup["failure_count"] = 20
        outcome = engine._finish_terminal_cleanup(state, state.terminal_cleanup, CommandOutcome(69, b"", b"retained"))
        self.assertEqual(outcome.exit_code, 69)
        from fleet_marshal.util import parse_iso
        retry = parse_iso(engine.task(state.task_id).terminal_cleanup["next_retry_at"])
        self.assertGreater((retry - engine._clock()).total_seconds(), 86390)

    def test_a_cleanup_traceback_keeps_its_cause(self):
        engine = self.engine()
        state = self._completed(engine)
        state.active_lane = MAC_CODEX
        trace = (b'Traceback (most recent call last):\n  File "<stdin>", line 27, in <module>\n'
                 + b'  File "/usr/lib/python3.9/pathlib.py", line 1, in x\n' * 6
                 + b'FileNotFoundError: [Errno 2] No such file or directory: tree\n')
        engine._finish_terminal_cleanup(state, state.terminal_cleanup, CommandOutcome(70, b'', trace))
        detail = engine.task(state.task_id).terminal_cleanup.get('detail') or ''
        self.assertIn('FileNotFoundError', detail)

    def test_busy_cpu_cleanup_rechecks_in_a_minute_even_after_many_deferrals(self):
        engine = self.engine()
        state = self._completed(engine)
        state.active_lane = MAC_CODEX
        state.terminal_cleanup['failure_count'] = 20
        engine._finish_terminal_cleanup(state, state.terminal_cleanup, CommandOutcome(
            75, b'', CPU_BUSY_DIAGNOSTIC))
        from fleet_marshal.util import parse_iso
        cleanup = engine.task(state.task_id).terminal_cleanup
        self.assertEqual(cleanup['state'], 'pending')
        delay = (parse_iso(cleanup['next_retry_at']) - engine._clock()).total_seconds()
        self.assertGreater(delay, 58)
        self.assertLessEqual(delay, 60)

    def test_repeated_cpu_deferrals_never_block_cleanup(self):
        engine = self.engine()
        state = self._completed(engine)
        state.active_lane = MAC_CODEX
        from fleet_marshal.util import parse_iso
        for count in range(1, 31):
            engine._finish_terminal_cleanup(state, state.terminal_cleanup, CommandOutcome(
                75, b'', CPU_BUSY_DIAGNOSTIC))
            state = engine.task(state.task_id)
            state.active_lane = MAC_CODEX
            cleanup = state.terminal_cleanup
            self.assertEqual(cleanup['state'], 'pending')
            self.assertEqual(cleanup['failure_count'], count)
            delay = (parse_iso(cleanup['next_retry_at']) - engine._clock()).total_seconds()
            self.assertGreater(delay, 58)
            self.assertLessEqual(delay, 60)

    def test_macos_cleanup_is_background_and_single_flight(self):
        engine = self.engine()
        state = self._completed(engine)
        state.active_lane = MAC_CODEX
        backlog = [copy.deepcopy(state) for _ in range(185)]
        for index, pending in enumerate(backlog):
            pending.task_id = f'task-00000000-0000-0000-0000-{index:012d}'
        scheduler = Scheduler(engine, FakeExecutor, lanes=[state.lane])
        entered, release = threading.Event(), threading.Event()
        def slow(*args):
            entered.set()
            release.wait(5)
            return ExecutionOutcome(state.task_id, "completed", None, 0, "cleaned")
        with mock.patch.object(engine, "reconcile_terminal_cleanup", side_effect=slow) as cleanup:
            try:
                scheduler._start_pro_cleanup(state.lane, backlog)
                self.assertTrue(entered.wait(2))
                for _ in range(5):
                    scheduler._start_pro_cleanup(state.lane, backlog[1:])
                self.assertEqual(cleanup.call_count, 1)
                self.assertTrue(scheduler._background_has_kind(state.lane, "cleanup"))
            finally:
                release.set()
                scheduler._wait_background(state.lane)

    def test_macos_waiting_task_with_binding_is_never_cleanup_eligible(self):
        engine = self.engine()
        state = self._completed(engine)
        state.active_lane = MAC_CODEX
        state.status = 'waiting'
        self.assertFalse(engine._terminal_cleanup_eligible(state))
        self.assertEqual(engine.terminal_cleanup_pending(MAC_CODEX,
                         states={state.task_id: state}), [])

    def test_cleanup_lost_reply_rechecks_within_five_minutes_without_weakening_refusals(self):
        from fleet_marshal.util import parse_iso
        timeout = b"pinned node-a SSH control request timed out after 30 seconds"
        for diagnostic, transient in ((timeout, True),
                                     (timeout + b" " * 200 + b"permission denied", False)):
            with self.subTest(transient=transient):
                engine = self.engine()
                state = self._completed(engine)
                state.active_lane = MAC_CODEX
                state.terminal_cleanup["failure_count"] = 20
                before = engine._clock()
                engine._finish_terminal_cleanup(
                    state, state.terminal_cleanup, CommandOutcome(69, b"", diagnostic)
                )
                saved = engine.task(state.task_id)
                delay = (parse_iso(saved.terminal_cleanup["next_retry_at"]) - before).total_seconds()
                self.assertEqual(saved.status, "completed")
                self.assertEqual(saved.attempt, state.attempt)
                self.assertEqual(saved.terminal_cleanup["state"], "pending")
                if transient:
                    self.assertGreater(delay, 290)
                    self.assertLessEqual(delay, 301)
                    saved.active_lane = MAC_CODEX
                    engine._finish_terminal_cleanup(
                        saved, saved.terminal_cleanup, CommandOutcome(69, b"", diagnostic)
                    )
                    repeated = engine.task(state.task_id)
                    self.assertGreater((parse_iso(repeated.terminal_cleanup["next_retry_at"]) - before).total_seconds(), 86390)
                else:
                    self.assertGreater(delay, 86390)

    def test_macos_cleanup_requires_patch_and_every_artifact_before_launch(self):
        engine = self.engine()
        state = self._completed(engine)
        state.active_lane = MAC_CODEX
        state.packet["mode"] = "implement"
        result = state.results[state.result["result_id"]]
        result["provenance"] = {"changed_paths": ["changed.txt"]}
        result["artifacts"] = []
        with mock.patch.object(engine.results, "load_from_cas"), \
             mock.patch.object(engine, "_codex_managed_launch") as launch:
            with self.assertRaisesRegex(AiLinkError, "no persisted patch"):
                engine._verified_node_cleanup_command(state)
            result["artifacts"] = [{"path": "result.patch"}]
            with mock.patch.object(engine.results, "verify_artifact_in_cas", side_effect=AiLinkError("corrupt artifact")):
                with self.assertRaisesRegex(AiLinkError, "corrupt artifact"):
                    engine._verified_node_cleanup_command(state)
            launch.assert_not_called()

    def test_unconfirmed_cancellation_does_not_restart_automatic_cleanup(self):
        engine = self.engine()
        state = self._completed(engine)
        # Projection-only selection: local cancellation has no remote ACK.
        state.cancellation = {"remote_state": "unconfirmed"}
        self.assertEqual(engine.terminal_cleanup_outstanding(
            state.lane, states={state.task_id: state}
        ), [])

    def _completed(self, engine):
        claimed = self.claimed(engine, mode="ask", memory_policy="clean")
        self.write_result_file(claimed, commit=None)
        outcome = engine.execute(claimed.task_id, self.coordinator_executor())
        self.assertEqual(outcome.status, "completed")
        return engine.task(claimed.task_id)

    @staticmethod
    def _receipt(state) -> bytes:
        command = Command(
            purpose="terminal-cleanup",
            argv=(
                "fixture-endpoint",
                state.task_id,
                str(state.attempt),
                state.session["session_id"],
                state.session["workdir"],
                state.status,
            ),
        )
        return FakeExecutor().run(command).stdout

    def test_result_and_terminal_event_precede_exact_cleanup(self):
        engine = self.engine()
        state = self._completed(engine)
        events = [record["event"] for record in engine.ledger.read_verified()]
        self.assertLess(events.index("run_result_recorded"), events.index("task_completed"))
        self.assertLess(events.index("task_completed"), events.index("terminal_cleanup_requested"))
        before = engine.load_result(state.task_id)

        executor = FakeExecutor(
            responses={"terminal-cleanup": CommandOutcome(0, self._receipt(state))}
        )
        outcome = engine.reconcile_terminal_cleanup(state.task_id, executor)
        self.assertEqual(outcome.status, "completed")
        cleaned = engine.task(state.task_id)
        self.assertEqual(cleaned.terminal_cleanup["state"], "completed")
        self.assertEqual(engine.load_result(state.task_id), before)
        command = executor.calls[0]
        self.assertEqual(
            command.argv[-5:],
            (
                state.task_id,
                str(state.attempt),
                state.session["session_id"],
                state.session["workdir"],
                "completed",
            ),
        )

    def test_unavailable_inspect_keeps_terminal_and_retries_after_restart(self):
        engine = self.engine()
        state = self._completed(engine)
        unavailable = FakeExecutor(
            responses={"terminal-cleanup": CommandOutcome(69, b"", b"inspect unavailable")}
        )
        outcome = engine.reconcile_terminal_cleanup(state.task_id, unavailable)
        self.assertEqual(outcome.status, "completed")
        deferred = engine.task(state.task_id)
        self.assertEqual(deferred.status, "completed")
        self.assertEqual(deferred.terminal_cleanup["state"], "pending")
        self.assertEqual(deferred.terminal_cleanup["failure_count"], 1)

        later = self.engine(clock=lambda: engine._clock().replace(year=2027))
        executor = FakeExecutor(
            responses={"terminal-cleanup": CommandOutcome(0, self._receipt(deferred))}
        )
        Scheduler(later, lambda: executor, lanes=[COORDINATOR_CLAUDE]).tick()
        self.assertEqual(later.task(state.task_id).terminal_cleanup["state"], "completed")

    def test_outstanding_cleanup_blocks_a_fresh_claim_but_not_running_poll(self):
        engine = self.engine()
        terminal = self._completed(engine)
        queued = self.approved(engine, prompt="Update the next report.").task
        executor = FakeExecutor(
            responses={"terminal-cleanup": CommandOutcome(69, b"", b"offline")}
        )
        Scheduler(engine, lambda: executor, lanes=[COORDINATOR_CLAUDE]).tick()
        self.assertEqual(engine.task(terminal.task_id).status, "completed")
        self.assertEqual(engine.task(queued.task_id).status, "queued")

    def test_exact_retry_after_lost_reply_is_ledger_idempotent(self):
        engine = self.engine()
        state = self._completed(engine)
        receipt = self._receipt(state)
        executor = FakeExecutor(
            responses={"terminal-cleanup": CommandOutcome(0, receipt)}
        )
        engine.reconcile_terminal_cleanup(state.task_id, executor)
        # A repeated scheduler observation reads the durable receipt and does
        # not cross the dangerous boundary a second time.
        second = FakeExecutor()
        outcome = engine.reconcile_terminal_cleanup(state.task_id, second)
        self.assertEqual(outcome.detail, "terminal session already cleaned")
        self.assertEqual(second.calls, [])


# Names other test modules (test_control_plane) still use.
TerminalCleanupTests._historical_failed_pro = TerminalCleanupTests._historical_failed_macos
TerminalCleanupTests._pro_receipt = staticmethod(TerminalCleanupTests._codex_receipt)
