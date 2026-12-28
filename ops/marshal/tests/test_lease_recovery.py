"""An unanswered live question must not stop scheduler lease recovery."""

import datetime as dt
from unittest.mock import Mock, patch

from fleet_marshal.config import DEFAULT_QUESTION_TTL, load_question_ttl
from fleet_marshal.core_profile import CODEX_MAC, COORDINATOR
from fleet_marshal.delegation import MAC_CODEX
from fleet_marshal.errors import AiLinkError
from fleet_marshal.adapters import CommandOutcome
from fleet_marshal.state import QUESTION_UNANSWERED
from fleet_marshal.ledger import Transaction
from fleet_marshal.scheduler import PRO_RETENTION_SCAN_INTERVAL, Scheduler, read_status

from .harness import TempCase


class WaitingLeaseRecoveryTests(TempCase):
    def setUp(self):
        super().setUp()
        self.moment = dt.datetime(2026, 10, 28, 12, tzinfo=dt.timezone.utc)
        self.owner = self.engine(clock=lambda: self.moment, executor_id="old-runner")

    def running(self, prompt):
        claimed = self.claimed(
            self.owner, mode="review", prompt=prompt, target_agent="codex",
            target_host=CODEX_MAC, source_host=COORDINATOR, memory_policy="clean",
        )
        with self.owner.ledger.transaction(True) as txn:
            txn.append("execution_started", claimed.task_id, {
                "lease_id": claimed.lease["lease_id"], "executor": "live",
                "attempt": claimed.attempt, "plan_sha256": "c" * 64,
            }, "fixture:start")
            txn.append("session_started", claimed.task_id, {
                "adapter": "heavy-codex", "session_id": claimed.task_id,
                "workdir": "demo", "plan_sha256": "c" * 64, "executor": "live",
            }, "fixture:session")
        return self.owner.task(claimed.task_id)

    def waiting(self, *, kind="clarification"):
        task = self.running("Waiting for an owner decision")
        question = {
            "question_id": "q-0123456789abcdef", "text": "Which result should I use?",
            "kind": kind, "asked_by": "codex",
        }
        with self.owner.ledger.transaction(True) as txn:
            txn.append("task_live_updated", task.task_id, {
                "attempt": task.attempt, "thread_id": "thread-existing",
                "turn_id": "turn-existing", "phase": "waiting", "activity": "question",
                "deliveries": {}, "questions": [question],
            }, "fixture:live")
            txn.append("question_raised", task.task_id, question, "fixture:question")
        waiting = self.owner.task(task.task_id)
        self.assertEqual(waiting.status, "waiting")
        self.assertIsNotNone(waiting.lease)
        return waiting

    def recover(self, method):
        if method == "reap":
            self.moment += dt.timedelta(minutes=119)
            return self.owner.reap()
        return self.owner.release_scheduler_leases(MAC_CODEX)

    def test_reap_recovers_running_task_after_expired_waiting_task(self):
        waiting = self.waiting()
        running = self.running("Recover this running provider")
        recovered = self.recover("reap")
        self.assertIn(running.task_id, recovered)
        self.assertEqual(self.owner.task(running.task_id).status, "queued")
        self.assertIsNone(self.owner.task(running.task_id).lease)
        self.assertEqual(self.owner.task(waiting.task_id).status, "waiting")
        self.assertEqual(self.owner.reap(), [])

    def test_drain_releases_running_task_after_waiting_task_in_same_lane(self):
        waiting = self.waiting()
        running = self.running("Drain this running provider")
        released = self.recover("release")
        self.assertIn(running.task_id, released)
        self.assertEqual(self.owner.task(running.task_id).status, "queued")
        self.assertIsNone(self.owner.task(running.task_id).lease)
        self.assertEqual(self.owner.task(waiting.task_id).status, "waiting")
        self.assertEqual(self.owner.release_scheduler_leases(MAC_CODEX), [])

    def assert_answer_resumes_preserved_attempt(self, method):
        waiting = self.waiting()
        self.recover(method)
        recovered = self.owner.task(waiting.task_id)
        self.assertEqual(recovered.status, "waiting")
        self.assertIsNone(recovered.lease)
        self.assertEqual(recovered.open_questions(), waiting.open_questions())
        self.assertEqual(recovered.session, waiting.session)
        self.assertEqual(recovered.lease_recovery["lease_id"], waiting.lease["lease_id"])
        successor = self.engine(clock=lambda: self.moment, executor_id="new-runner")
        self.assertIsNone(successor.claim(MAC_CODEX, task_id=waiting.task_id))
        question_id = waiting.open_questions()[0].question_id
        successor.answer(waiting.task_id, question_id, "Use the measured result")
        self.assertEqual(successor.task(waiting.task_id).status, "queued")
        resumed = successor.claim(MAC_CODEX, task_id=waiting.task_id)
        self.assertEqual(resumed.attempt, waiting.attempt)
        self.assertEqual(resumed.session, waiting.session)
        self.assertEqual(resumed.packet, waiting.packet)
        self.assertEqual(resumed.approval, waiting.approval)
        self.assertNotEqual(resumed.lease["lease_id"], waiting.lease["lease_id"])
        self.assertEqual(resumed.lease["lease_owner"], "new-runner")
        self.assertIsNone(resumed.lease_recovery)
        with successor.ledger.transaction(True) as txn:
            txn.append("execution_started", resumed.task_id, {
                "lease_id": resumed.lease["lease_id"], "executor": "live",
                "attempt": resumed.attempt, "plan_sha256": "c" * 64,
            }, "fixture:resume")
            txn.append("task_live_updated", resumed.task_id, {
                "attempt": resumed.attempt, "thread_id": "thread-existing",
                "turn_id": "turn-next", "phase": "running", "activity": "resumed",
                "deliveries": {}, "questions": [], "answer_ids": [question_id],
            }, "fixture:continued")
        continued = successor.task(waiting.task_id)
        self.assertEqual(continued.status, "running")
        self.assertEqual(continued.questions[question_id].answer, "Use the measured result")
        self.assertGreater(continued.questions[question_id].delivered_seq, 0)

    def test_expired_question_can_be_answered_and_resume_with_fresh_lease(self):
        self.assert_answer_resumes_preserved_attempt("reap")

    def test_drained_question_can_be_answered_and_resume_with_fresh_lease(self):
        self.assert_answer_resumes_preserved_attempt("release")

    def test_question_policy_reads_seconds_and_defaults_when_absent(self):
        policy = self.root / "question-policy.json"
        with patch("fleet_marshal.config.QUESTION_POLICY_PATH", policy):
            self.assertEqual(load_question_ttl(), DEFAULT_QUESTION_TTL)
            policy.write_text('{"question_ttl": 1800}')
            self.assertEqual(load_question_ttl(), 1800)
            policy.write_text('{"question_ttl": true}')
            with self.assertLogs("fleet_marshal.config", "WARNING") as logged:
                self.assertEqual(load_question_ttl(), DEFAULT_QUESTION_TTL)
            self.assertEqual(len(logged.output), 1)
            policy.write_text('{broken')
            with self.assertLogs("fleet_marshal.config", "WARNING") as logged:
                self.assertEqual(self.engine().question_ttl, DEFAULT_QUESTION_TTL)
            self.assertEqual(len(logged.output), 1)

    def test_overdue_owner_questions_protect_the_task_even_with_a_clarification(self):
        stamp = lambda: self.moment.isoformat(timespec="seconds").replace("+00:00", "Z")
        with patch("fleet_marshal.ledger.now_iso", side_effect=stamp):
            for kind in ("destructive_request", "expansion_request"):
                with self.subTest(kind=kind):
                    waiting = self.waiting(kind=kind)
                    with self.owner.ledger.transaction(True) as txn:
                        txn.append("question_raised", waiting.task_id, {
                            "question_id": "q-fedcba9876543210", "text": "Clarify the filename.",
                            "kind": "clarification", "asked_by": "codex",
                        }, "fixture:another-question")
                    self.moment += dt.timedelta(hours=3)
                    self.owner.reap()
                    task = self.owner.task(waiting.task_id)
                    self.assertEqual(task.status, "waiting")
                    self.assertIsNone(task.lease)
                    self.assertEqual({q.kind for q in task.open_questions()}, {kind, "clarification"})

    def test_question_expiry_fences_live_lease_and_reconciles_exact_attempt(self):
        self.owner.question_ttl = 60
        stamp = lambda: self.moment.isoformat(timespec="seconds").replace("+00:00", "Z")
        with patch("fleet_marshal.ledger.now_iso", side_effect=stamp):
            waiting = self.waiting()
            self.moment += dt.timedelta(seconds=59)
            self.assertEqual(self.owner.reap(), [])
            self.moment += dt.timedelta(seconds=1)
            self.assertIn(waiting.task_id, self.owner.reap())
            stopping = self.owner.task(waiting.task_id)
            self.assertEqual(stopping.status, "cancelling")
            self.assertIsNone(stopping.lease)
            self.assertEqual(stopping.session, waiting.session)
            self.assertEqual(stopping.cancellation["reason"], QUESTION_UNANSWERED)
            self.assertEqual(stopping.cancellation["cancelled_by"], "expiry")
            record = self.owner.ledger.read_verified()[-1]
            self.assertEqual(record["event"], "task_cancel_requested")
            self.assertEqual(record["payload"]["cancelled_by"], "owner")
            self.assertNotIn(waiting.task_id, self.owner.reap())

            executor = Mock()
            executor.run.return_value = CommandOutcome(69, b"", b"unavailable")
            with patch.object(self.owner, "_recorded_memory"), \
                    patch.object(self.owner, "_codex_managed_launch", return_value=(b"", None, b"launch")):
                self.assertEqual(self.owner.reconcile_cancel(waiting.task_id, executor).status, "cancelling")
                executor.run.return_value = CommandOutcome(0, b'{"state":"cancelled"}')
                self.assertEqual(self.owner.reconcile_cancel(waiting.task_id, executor).status, "cancelled")
            command = executor.run.call_args.args[0]
            self.assertIn(waiting.task_id, command.argv)
            self.assertIn(str(waiting.attempt), command.argv)
            cancelled = self.owner.task(waiting.task_id)
            self.assertEqual(cancelled.cancellation["remote_state"], "cancelled")
            self.assertIn(waiting.open_questions()[0].text, cancelled.summary()["cancellation_notice"])

    def test_question_ttl_ignores_lease_release_and_stops_aged_question(self):
        stamp = lambda: self.moment.isoformat(timespec="seconds").replace("+00:00", "Z")
        with patch("fleet_marshal.ledger.now_iso", side_effect=stamp):
            waiting = self.waiting()
            self.moment += dt.timedelta(minutes=119)
            self.recover("release")
            self.assertNotIn(waiting.task_id, self.owner.reap())
            self.moment += dt.timedelta(minutes=1)
            self.assertIn(waiting.task_id, self.owner.reap())
            self.assertEqual(self.owner.task(waiting.task_id).status, "cancelling")

    def test_healthy_waiting_answer_retains_lease_and_owner_authority(self):
        waiting = self.waiting(kind="destructive_request")
        question_id = waiting.open_questions()[0].question_id
        self.assertEqual(self.owner.reap(), [])
        with self.assertRaisesRegex(AiLinkError, "only the owner"):
            with self.owner.ledger.transaction(True) as txn:
                txn.append("answer_provided", waiting.task_id, {
                    "question_id": question_id, "text": "Proceed", "answered_by": waiting.task_id,
                }, "fixture:forbidden-answer")
        self.owner.answer(waiting.task_id, question_id, "Keep the existing data")
        answered = self.owner.task(waiting.task_id)
        self.assertEqual(answered.status, "running")
        self.assertEqual(answered.lease, waiting.lease)
        self.assertEqual(answered.packet, waiting.packet)
        self.assertEqual(answered.approval, waiting.approval)
        self.assertEqual(answered.attempt, waiting.attempt)

    def assert_failure_does_not_block_other_task(self, method):
        failed = self.running("Transition rejected for this task")
        healthy = self.running("Recover despite the preceding failure")
        original = Transaction.append

        def reject_one(txn, event, task_id, *args, **kwargs):
            if event == "lease_expired" and task_id == failed.task_id:
                raise AiLinkError("injected transition rejection")
            return original(txn, event, task_id, *args, **kwargs)

        with patch.object(Transaction, "append", reject_one), self.assertLogs(level="ERROR") as logged:
            recovered = self.recover(method)
        self.assertEqual(recovered, [healthy.task_id])
        self.assertEqual(self.owner.task(healthy.task_id).status, "queued")
        self.assertEqual(self.owner.task(failed.task_id).lease, failed.lease)
        self.assertIn(failed.task_id, "\n".join(logged.output))
        self.assertIn("injected transition rejection", "\n".join(logged.output))

    def test_reap_logs_transition_failure_and_recovers_other_tasks(self):
        self.assert_failure_does_not_block_other_task("reap")

    def test_drain_logs_transition_failure_and_releases_other_tasks(self):
        self.assert_failure_does_not_block_other_task("release")

    def test_reaper_loop_logs_failures_as_well_as_publishing_status(self):
        logged = []
        scheduler = Scheduler(self.owner, lanes=[MAC_CODEX], log=logged.append)

        def fail_once():
            scheduler.request_stop()
            raise AiLinkError("ledger unavailable during recovery")

        with patch.object(self.owner, "reap", side_effect=fail_once):
            scheduler._reap_loop()
        status = read_status(self.owner.store.root)
        self.assertIn("ledger unavailable", status["lanes"]["_reap"]["detail"])
        self.assertIn("ledger unavailable", "\n".join(logged))

    def test_compaction_failure_preserves_reap_status_and_next_iteration(self):
        for failure in (OSError("disk full"), MemoryError()):
            with self.subTest(failure=type(failure).__name__):
                messages = []
                scheduler = Scheduler(self.owner, lanes=[MAC_CODEX], log=messages.append)
                clock = [0]
                def advance(_interval):
                    clock[0] += PRO_RETENTION_SCAN_INTERVAL
                    if clock[0] == 3 * PRO_RETENTION_SCAN_INTERVAL:
                        scheduler.request_stop()

                with patch.object(scheduler, "_monotonic", side_effect=lambda: clock[0]), \
                     patch.object(scheduler._stop, "wait", side_effect=advance), \
                     patch.object(self.owner, "reap", return_value=["expired"]) as reap, \
                     patch.object(self.owner.ledger, "compact", side_effect=failure) as compact:
                    scheduler._reap_loop()

                self.assertEqual(reap.call_count, 3)
                self.assertEqual(compact.call_count, 2)
                compact.assert_called_with(execute=True, scheduled=True)
                self.assertIn(f"[compaction] {type(failure).__name__}", "\n".join(messages))
                self.assertEqual(read_status(self.owner.store.root)["lanes"]["_reap"]["recovered"], 1)
